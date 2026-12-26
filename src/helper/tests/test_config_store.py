"""配置写路径：草稿校验、原子 apply、备份/revision、回滚与锁。

全部用例跑在 tmp 目录里（构造参数覆盖 ``config_target``/``revisions_dir``/
``drafts_dir``/``lock_path``），不需要 root、不需要 probe、不动 ``/xbits``。
"""

from __future__ import annotations

import errno
import fcntl
import json
import logging
import os
import re
import stat
import subprocess
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from probe_helper.configstore import (
    LOCK_TIMEOUT_S,
    MAX_CONTENT_BYTES,
    ConfigStore,
    effective_max_content_bytes,
    is_revision,
    sha256_hex,
)
from probe_helper.errors import (
    ApplyBusyError,
    ConfigInvalidError,
    InvalidContentError,
    InvalidParamsError,
    RevisionConflictError,
    UpstreamFailedError,
    UpstreamTimeoutError,
)
from probe_helper.protocol import MAX_FRAME_BYTES
from tests.conftest import FakeRunner

OLD = b'{"capture":{"interface":"any"}}\n'
NEW = b'{"capture":{"interface":"eth0"}}\n'
THIRD = b'{"capture":{"interface":"eth1"}}\n'
CREATED_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


@dataclass(frozen=True)
class StorePaths:
    config_dir: Path
    target: Path
    revisions: Path
    drafts: Path
    lock: Path


class SnapshotRunner(FakeRunner):
    """在校验调用发生的瞬间把草稿读下来（证明文件确实先写、后用、最后删）。"""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.snapshots: list[tuple[bytes, int]] = []

    def __call__(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        if len(argv) >= 3:
            candidate = Path(argv[2])
            if candidate.is_file():
                mode = stat.S_IMODE(candidate.stat().st_mode)
                self.snapshots.append((candidate.read_bytes(), mode))
        return super().__call__(argv, timeout=timeout, env=env)


@pytest.fixture
def paths(tmp_path: Path) -> StorePaths:
    config_dir = tmp_path / "xbits" / "etc"
    config_dir.mkdir(parents=True)
    target = config_dir / "probe.json"
    target.write_bytes(OLD)
    return StorePaths(
        config_dir=config_dir,
        target=target,
        revisions=config_dir / ".revisions",
        drafts=tmp_path / "run" / "probe-helper" / "drafts",
        lock=tmp_path / "run" / "probe-helper" / "apply.lock",
    )


def build_store(
    paths: StorePaths, runner: FakeRunner, **overrides: Any
) -> ConfigStore:
    options: dict[str, Any] = {
        "probe_bin": "/opt/probe/bin/probe",
        "config_target": str(paths.target),
        "revisions_dir": str(paths.revisions),
        "drafts_dir": str(paths.drafts),
        "lock_path": str(paths.lock),
        "runner": runner,
    }
    options.update(overrides)
    return ConfigStore(**options)


def list_names(directory: Path) -> list[str]:
    return sorted(entry.name for entry in directory.iterdir())


def dir_id(path: Path) -> tuple[int, int]:
    """目录的 (st_dev, st_ino)：用来断言“到底 fsync 了哪一个目录”。"""

    info = os.stat(path)
    return (info.st_dev, info.st_ino)


# ---- config.validate_content ------------------------------------------------


def test_validate_content_writes_a_then_deletes_the_draft(paths: StorePaths) -> None:
    runner = SnapshotRunner()
    result = build_store(paths, runner).validate_content(NEW.decode())

    assert result == {"valid": True, "exit_code": 0, "stderr_tail": ""}
    assert runner.last_argv[0] == "/opt/probe/bin/probe"
    assert runner.last_argv[1] == "--check-config"
    draft = Path(runner.last_argv[2])
    assert draft.parent == paths.drafts
    assert draft.suffix == ".json"
    assert draft.name.startswith("draft-")
    # 草稿在子进程执行时存在、内容就是请求正文、权限 0600
    assert runner.snapshots == [(NEW, 0o600)]
    # 返回后草稿被删除，暂存目录为空且是 0700
    assert not draft.exists()
    assert list_names(paths.drafts) == []
    assert stat.S_IMODE(paths.drafts.stat().st_mode) == 0o700
    # 校验不会碰正式文件
    assert paths.target.read_bytes() == OLD


def test_validate_content_reports_exit_2_as_a_normal_result(paths: StorePaths) -> None:
    runner = FakeRunner(returncode=2, stderr=b'{"error":"bad config"}')
    result = build_store(paths, runner).validate_content(NEW.decode())
    assert result["valid"] is False
    assert result["exit_code"] == 2
    assert "bad config" in result["stderr_tail"]
    assert list_names(paths.drafts) == []


def test_validate_content_unexpected_exit_is_upstream_failed(paths: StorePaths) -> None:
    runner = FakeRunner(returncode=3, stderr=b"boom")
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, runner).validate_content(NEW.decode())
    assert excinfo.value.code == "upstream_failed"
    assert excinfo.value.status == 502
    assert "boom" in excinfo.value.message
    assert list_names(paths.drafts) == []


def test_validate_content_timeout_is_upstream_timeout(paths: StorePaths) -> None:
    runner = FakeRunner(raises=subprocess.TimeoutExpired(cmd="probe", timeout=10))
    with pytest.raises(UpstreamTimeoutError) as excinfo:
        build_store(paths, runner).validate_content(NEW.decode())
    assert excinfo.value.status == 504
    assert list_names(paths.drafts) == []


def test_validate_content_missing_binary_is_upstream_failed(paths: StorePaths) -> None:
    runner = FakeRunner(raises=FileNotFoundError(2, "No such file or directory"))
    with pytest.raises(UpstreamFailedError):
        build_store(paths, runner).validate_content(NEW.decode())
    assert list_names(paths.drafts) == []


@pytest.mark.parametrize(
    ("content", "code"),
    [
        ("", "invalid_content"),
        ("x" * (effective_max_content_bytes(MAX_FRAME_BYTES) + 1), "invalid_content"),
        ("\ud800", "invalid_content"),
        (None, "invalid_params"),
        (b"{}", "invalid_params"),
        (123, "invalid_params"),
        (["{}"], "invalid_params"),
    ],
)
def test_validate_content_rejects_bad_content(paths: StorePaths, content: object, code: str) -> None:
    runner = FakeRunner()
    with pytest.raises(InvalidContentError if code == "invalid_content" else InvalidParamsError):
        build_store(paths, runner).validate_content(content)
    assert runner.calls == []
    assert not paths.drafts.exists()


def test_content_limit_counts_utf8_bytes_not_characters(paths: StorePaths) -> None:
    limit = effective_max_content_bytes(MAX_FRAME_BYTES)
    assert limit % 2 == 0  # 默认 64 KiB 帧 → 56448，便于用 'é' 精确压边界
    store = build_store(paths, FakeRunner())
    # 每个 'é' 是 2 字节：正好 limit 字节合法，再多一个字符就超限。
    at_limit = "é" * (limit // 2)
    assert len(at_limit.encode("utf-8")) == limit
    assert store.validate_content(at_limit)["valid"] is True
    with pytest.raises(InvalidContentError):
        store.validate_content(at_limit + "é")


def test_default_content_limit_is_derived_from_the_frame() -> None:
    limit = effective_max_content_bytes(MAX_FRAME_BYTES)
    assert limit == 56448
    assert 0 < limit < MAX_CONTENT_BYTES


@pytest.mark.parametrize("frame_bytes", [1024, 2048, MAX_FRAME_BYTES, 1024 * 1024])
def test_content_limit_fits_normal_pretty_printed_json(frame_bytes: int) -> None:
    """正常缩进 JSON（换行/引号）在上限内必须能装进一帧。"""

    limit = effective_max_content_bytes(frame_bytes)
    # 模拟真实配置：大量换行 + 引号，按 indent=2 的形态。
    body = '{\n' + ''.join(f'  "k{i}": "v{i}",\n' for i in range(max(1, limit // 24))) + '}\n'
    content = body[:limit]
    payload = {
        "id": "i" * 128,
        "action": "config.apply",
        "params": {
            "content": content,
            "expected_revision": "a" * 64,
            "restart": True,
        },
    }
    encoded = json.dumps(payload).encode("utf-8") + b"\n"
    assert len(encoded) <= frame_bytes


def test_content_limit_is_the_effective_boundary(paths: StorePaths) -> None:
    limit = effective_max_content_bytes(MAX_FRAME_BYTES)
    store = build_store(paths, FakeRunner())
    assert store.validate_content("x" * limit)["valid"] is True
    with pytest.raises(InvalidContentError) as excinfo:
        store.validate_content("x" * (limit + 1))
    assert str(limit) in excinfo.value.message


# ---- config.apply -----------------------------------------------------------


def test_apply_validates_backs_up_and_replaces_atomically(paths: StorePaths) -> None:
    runner = SnapshotRunner()
    result = build_store(paths, runner).apply(NEW.decode())

    assert result["path"] == str(paths.target)
    assert result["revision"] == sha256_hex(NEW)
    assert result["previous_revision"] == sha256_hex(OLD)
    assert result["backup"] == str(paths.revisions / sha256_hex(OLD) / "probe.json")
    assert result["restarted"] is False

    assert paths.target.read_bytes() == NEW
    assert stat.S_IMODE(paths.target.stat().st_mode) == 0o640
    assert paths.target.stat().st_uid == os.getuid()

    backup = Path(str(result["backup"]))
    assert backup.read_bytes() == OLD
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert stat.S_IMODE(paths.revisions.stat().st_mode) == 0o700

    # 校验对象只能是草稿：绝不能拿正式文件去 --check-config（那校验的是旧内容）。
    assert runner.last_argv[1] == "--check-config"
    assert Path(runner.last_argv[2]).parent == paths.drafts
    assert runner.snapshots == [(NEW, 0o600)]
    # 目录里不留 tmp，也没有多余的中间态
    assert list_names(paths.config_dir) == [".revisions", "probe.json"]
    assert list_names(paths.revisions) == [sha256_hex(OLD)]


def test_apply_accepts_matching_expected_revision(paths: StorePaths) -> None:
    result = build_store(paths, FakeRunner()).apply(
        NEW.decode(), expected_revision=sha256_hex(OLD)
    )
    assert result["previous_revision"] == sha256_hex(OLD)
    assert paths.target.read_bytes() == NEW


def test_apply_accepts_empty_expected_revision_for_the_first_write(
    paths: StorePaths,
) -> None:
    paths.target.unlink()
    result = build_store(paths, FakeRunner()).apply(NEW.decode(), expected_revision="")
    assert result["previous_revision"] == ""
    assert result["backup"] is None
    assert paths.target.read_bytes() == NEW


def test_apply_rejects_empty_expected_revision_on_the_second_write(
    paths: StorePaths,
) -> None:
    paths.target.unlink()
    store = build_store(paths, FakeRunner())
    first = store.apply(NEW.decode(), expected_revision="")
    # previous_revision="" 已经过时：目标存在，必须 409 而不是覆盖。
    runner = FakeRunner()
    with pytest.raises(RevisionConflictError) as excinfo:
        build_store(paths, runner).apply(
            THIRD.decode(), expected_revision=first["previous_revision"]
        )
    assert excinfo.value.code == "revision_conflict"
    assert paths.target.read_bytes() == NEW
    assert runner.calls == []


def test_apply_rejects_stale_expected_revision(paths: StorePaths) -> None:
    runner = FakeRunner()
    with pytest.raises(RevisionConflictError) as excinfo:
        build_store(paths, runner).apply(NEW.decode(), expected_revision="a" * 64)
    assert excinfo.value.code == "revision_conflict"
    assert excinfo.value.status == 409
    assert ("a" * 64) in excinfo.value.message
    assert paths.target.read_bytes() == OLD
    assert runner.calls == []
    assert not paths.revisions.exists()


@pytest.mark.parametrize(
    "bad_revision",
    ["A" * 64, "a" * 63, "a" * 65, "g" * 64, 42, ["a" * 64]],
)
def test_apply_rejects_malformed_expected_revision(
    paths: StorePaths, bad_revision: object
) -> None:
    runner = FakeRunner()
    with pytest.raises(InvalidParamsError) as excinfo:
        build_store(paths, runner).apply(
            NEW.decode(), expected_revision=bad_revision
        )
    assert excinfo.value.status == 400
    assert paths.target.read_bytes() == OLD
    assert runner.calls == []


def test_apply_invalid_content_keeps_the_target_and_leaves_no_trace(paths: StorePaths) -> None:
    runner = FakeRunner(returncode=2, stderr=b'{"error":"unknown field \\"nope\\""}')
    with pytest.raises(ConfigInvalidError) as excinfo:
        build_store(paths, runner).apply(NEW.decode())

    assert excinfo.value.code == "config_invalid"
    assert excinfo.value.status == 422
    assert excinfo.value.exit_code == 2
    assert "unknown field" in excinfo.value.stderr_tail
    assert "unknown field" in excinfo.value.message
    assert paths.target.read_bytes() == OLD
    assert list_names(paths.config_dir) == ["probe.json"]
    assert list_names(paths.drafts) == []


def test_config_invalid_message_only_keeps_the_stderr_tail(paths: StorePaths) -> None:
    runner = FakeRunner(returncode=2, stderr=b"e" * 5000)
    with pytest.raises(ConfigInvalidError) as excinfo:
        build_store(paths, runner).apply(NEW.decode())
    assert len(excinfo.value.stderr_tail) == 4096
    assert len(excinfo.value.message) < 2048


def test_config_invalid_masks_secret_lines(paths: StorePaths) -> None:
    stderr = (
        b'{"error":"invalid field"}\n'
        b"PROBE_API_TOKEN=token-value\n"
        b"password=hunter2\n"
        b"api-key=abc123\n"
        b"secret: s3cr3t\n"
    )
    with pytest.raises(ConfigInvalidError) as excinfo:
        build_store(paths, FakeRunner(returncode=2, stderr=stderr)).apply(NEW.decode())

    tail = excinfo.value.stderr_tail
    for secret in ("token-value", "hunter2", "abc123", "s3cr3t"):
        assert secret not in tail
        assert secret not in excinfo.value.message
    assert "invalid field" in tail
    assert tail.count("[redacted") == 4


def test_apply_upstream_failure_keeps_the_old_target(paths: StorePaths) -> None:
    runner = FakeRunner(raises=subprocess.TimeoutExpired(cmd="probe", timeout=10))
    with pytest.raises(UpstreamTimeoutError):
        build_store(paths, runner).apply(NEW.decode())
    assert paths.target.read_bytes() == OLD
    assert list_names(paths.config_dir) == ["probe.json"]
    assert list_names(paths.drafts) == []


def test_apply_failure_during_replace_cleans_tmp_and_backup(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_replace = os.replace

    def broken_replace(src: str, dst: str) -> None:
        # 只让正式目标的 replace 失败：备份写入仍然要成功，才能验证失败后的清理。
        if dst == str(paths.target):
            raise OSError(errno.EIO, "Input/output error")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, FakeRunner()).apply(NEW.decode())

    assert excinfo.value.status == 502
    assert paths.target.read_bytes() == OLD
    assert list_names(paths.config_dir) == [".revisions", "probe.json"]
    # 备份属于“本次新建”：replace 失败后必须被删掉，不能把半成品当成历史
    assert list_names(paths.revisions) == []
    assert list_names(paths.drafts) == []


def test_apply_failure_while_writing_the_backup_leaves_no_empty_revision(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_replace(_src: str, _dst: str) -> None:
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).apply(NEW.decode())

    assert paths.target.read_bytes() == OLD
    assert list_names(paths.config_dir) == [".revisions", "probe.json"]
    assert list_names(paths.revisions) == []


def test_apply_dir_fsync_failure_after_replace_keeps_backup(
    paths: StorePaths,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """replace 已成功：**正式目录**的 fsync 报 EIO 只能告警。

    备份目录的 fsync 是 replace **之前**的事，必须 fatal（见下一个用例）；
    这里只让配置目录的 fsync 失败，验证“写成功后不谎报 502、也不删回滚点”。
    预先建好 ``.revisions``：否则新建它的目录项时也要 fsync 一次配置目录，
    那一次是 replace 之前的致命路径，就测不到“提交点之后只告警”了。
    """

    paths.revisions.mkdir()
    real_fsync = os.fsync
    config_dir_stat = os.stat(paths.config_dir)
    target_dir_id = (config_dir_stat.st_dev, config_dir_stat.st_ino)

    def eio_on_config_dir(fd: int) -> None:
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == target_dir_id:
            raise OSError(errno.EIO, "Input/output error")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", eio_on_config_dir)
    with caplog.at_level(logging.WARNING, logger="probe_helper"):
        result = build_store(paths, FakeRunner()).apply(NEW.decode())

    assert result["revision"] == sha256_hex(NEW)
    assert result["previous_revision"] == sha256_hex(OLD)
    assert paths.target.read_bytes() == NEW
    backup = Path(str(result["backup"]))
    assert backup.read_bytes() == OLD
    assert list_names(paths.revisions) == [sha256_hex(OLD)]
    assert any("cannot fsync" in record.getMessage() for record in caplog.records)


def test_apply_fails_before_replace_when_the_backup_dir_cannot_be_opened(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``fatal=True`` 时连目录都打不开也必须 502（QA S2/S3）。

    旧实现把 ``os.open(directory)`` 失败当成“这个文件系统不支持目录 fsync”静默
    return：那是把“无法确认回滚点落盘”伪装成成功，随后照样 replace。
    """

    if not hasattr(os, "O_DIRECTORY"):  # pragma: no cover - 非 POSIX 平台
        pytest.skip("os.O_DIRECTORY is required to isolate directory opens")
    real_open = os.open

    def eio_on_directory_open(
        path: Any, flags: int, *args: Any, **kwargs: Any
    ) -> int:
        if flags & os.O_DIRECTORY:
            raise OSError(errno.EIO, "Input/output error")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", eio_on_directory_open)
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, FakeRunner()).apply(NEW.decode())

    assert excinfo.value.status == 502
    assert "cannot open" in excinfo.value.message
    # 一步都没走到 replace：目标仍是旧内容，也没有留下半成品备份
    assert paths.target.read_bytes() == OLD
    assert list_names(paths.config_dir) == [".revisions", "probe.json"]
    assert list_names(paths.revisions) == []


def test_apply_dir_fsync_open_failure_after_replace_only_warns(
    paths: StorePaths,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """replace 之后目录打不开只能告警：内容已落盘，不能谎报 502（QA S1/S2）。"""

    if not hasattr(os, "O_DIRECTORY"):  # pragma: no cover - 非 POSIX 平台
        pytest.skip("os.O_DIRECTORY is required to isolate directory opens")
    # 同内容备份预先放好：这样 apply 不会新建任何备份目录，也就不会在 replace 之前
    # 跑到 fatal 的目录 fsync。
    backup_dir = paths.revisions / sha256_hex(OLD)
    backup_dir.mkdir(parents=True)
    (backup_dir / "probe.json").write_bytes(OLD)

    real_open = os.open
    config_dir = str(paths.config_dir)

    def eio_on_config_dir_open(
        path: Any, flags: int, *args: Any, **kwargs: Any
    ) -> int:
        if path == config_dir and flags & os.O_DIRECTORY:
            raise OSError(errno.EIO, "Input/output error")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", eio_on_config_dir_open)
    with caplog.at_level(logging.WARNING, logger="probe_helper"):
        result = build_store(paths, FakeRunner()).apply(NEW.decode())

    assert result["revision"] == sha256_hex(NEW)
    assert result["previous_revision"] == sha256_hex(OLD)
    assert result["backup"] == str(backup_dir / "probe.json")
    assert paths.target.read_bytes() == NEW
    assert any("cannot open" in record.getMessage() for record in caplog.records)


def test_apply_fsyncs_new_revision_directory_entries_before_replace(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    """新建 ``.revisions``/``<sha256>`` 目录项必须在 replace 之前 fsync（QA P3/S2）。

    目录项没落盘就换正式文件，掉电会同时失去旧内容与回滚点；父目录链中任何一层
    漏 fsync，这个保证就是空的。
    """

    fsynced: list[tuple[int, int]] = []
    target_replace_at: list[int] = []
    real_fsync = os.fsync
    real_replace = os.replace

    def watched_fsync(fd: int) -> None:
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            fsynced.append((info.st_dev, info.st_ino))
        real_fsync(fd)

    def watched_replace(src: str, dst: str) -> None:
        if dst == str(paths.target):
            # 记下“正式 replace 发生的瞬间已经 fsync 过的目录”长度
            target_replace_at.append(len(fsynced))
        real_replace(src, dst)

    monkeypatch.setattr(os, "fsync", watched_fsync)
    monkeypatch.setattr(os, "replace", watched_replace)

    build_store(paths, FakeRunner()).apply(NEW.decode())

    assert len(target_replace_at) == 1
    before = set(fsynced[: target_replace_at[0]])
    assert dir_id(paths.config_dir) in before, ".revisions 的目录项没在 replace 前落盘"
    assert dir_id(paths.revisions) in before, "<sha256> 的目录项没在 replace 前落盘"
    assert dir_id(paths.revisions / sha256_hex(OLD)) in before
    # 提交点之后仍会对正式目录做一次 best-effort fsync。
    assert dir_id(paths.config_dir) in set(fsynced[target_replace_at[0] :])


def test_apply_fails_before_replace_when_the_backup_dir_fsync_fails(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    """备份目录的 fsync 在正式 replace 之前：必须 fatal，目标保持旧内容（QA P3）。

    反之（只告警）会在掉电时同时失去旧内容与回滚点：正式文件换了，而备份目录项
    可能根本没落盘。
    """

    real_fsync = os.fsync

    def eio_on_directories(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "Input/output error")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", eio_on_directories)
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, FakeRunner()).apply(NEW.decode())

    assert excinfo.value.status == 502
    assert "cannot fsync" in excinfo.value.message
    # 正式文件一步都没动，刚写的半成品备份也清掉了。
    assert paths.target.read_bytes() == OLD
    assert list_names(paths.revisions) == []
    assert list_names(paths.config_dir) == [".revisions", "probe.json"]
    assert list_names(paths.drafts) == []


def test_apply_refuses_a_missing_config_directory(paths: StorePaths) -> None:
    paths.target.unlink()
    paths.config_dir.rmdir()
    runner = FakeRunner()
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, runner).apply(NEW.decode())

    assert excinfo.value.status == 502
    assert "config directory does not exist" in excinfo.value.message
    assert not paths.config_dir.exists()
    assert runner.calls == []


def test_apply_creates_a_missing_target_without_a_backup(paths: StorePaths) -> None:
    paths.target.unlink()
    result = build_store(paths, FakeRunner()).apply(NEW.decode())
    assert result["previous_revision"] == ""
    assert result["backup"] is None
    assert paths.target.read_bytes() == NEW
    assert stat.S_IMODE(paths.target.stat().st_mode) == 0o640
    assert not paths.revisions.exists()


def test_apply_refuses_a_symlinked_target(paths: StorePaths, tmp_path: Path) -> None:
    secret = tmp_path / "secret.json"
    secret.write_bytes(b'{"keep":true}\n')
    paths.target.unlink()
    paths.target.symlink_to(secret)

    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).apply(NEW.decode())

    assert secret.read_bytes() == b'{"keep":true}\n'
    assert paths.target.is_symlink()


def test_apply_refuses_a_directory_as_target(paths: StorePaths) -> None:
    paths.target.unlink()
    paths.target.mkdir()
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, FakeRunner()).apply(NEW.decode())
    assert "regular file" in excinfo.value.message


def test_apply_refuses_an_oversized_existing_target(paths: StorePaths) -> None:
    paths.target.write_bytes(b"x" * (MAX_CONTENT_BYTES + 1))
    runner = FakeRunner()
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, runner).apply(NEW.decode())
    assert "larger than" in excinfo.value.message
    assert runner.calls == []


def test_apply_refuses_when_revisions_dir_is_a_file(paths: StorePaths) -> None:
    paths.revisions.write_bytes(b"not a directory")
    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).apply(NEW.decode())
    assert paths.target.read_bytes() == OLD


def test_apply_with_current_fails_honestly_when_revisions_is_a_file(
    paths: StorePaths,
) -> None:
    """有 current：备份在 replace **之前**，失败必须中止且目标不动（不是谎报）。"""

    paths.revisions.write_bytes(b"not a directory")
    runner = FakeRunner()
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, runner).apply(NEW.decode())

    assert excinfo.value.status == 502
    assert "non directory" in excinfo.value.message
    # 校验跑过一次，但落盘一步都没做：目标仍是旧内容
    assert len(runner.calls) == 1
    assert paths.target.read_bytes() == OLD
    assert list_names(paths.config_dir) == [".revisions", "probe.json"]
    assert paths.revisions.read_bytes() == b"not a directory"
    assert list_names(paths.drafts) == []


def test_apply_first_write_survives_an_unusable_revisions_dir(
    paths: StorePaths, caplog: pytest.LogCaptureFixture
) -> None:
    """QA S1：``current=None`` 时 prune 在 replace 之后，失败不得报 502。

    ``.revisions`` 是普通文件时没有任何备份可写，但裁剪会去 list 它；
    如果让那个错误穿出去，BFF 会以为首写没成功，而目标已经是新内容。
    """

    paths.target.unlink()
    paths.revisions.write_bytes(b"not a directory")

    with caplog.at_level(logging.WARNING, logger="probe_helper"):
        result = build_store(paths, FakeRunner()).apply(NEW.decode())

    assert result["path"] == str(paths.target)
    assert result["revision"] == sha256_hex(NEW)
    assert result["previous_revision"] == ""
    assert result["backup"] is None
    assert result["restarted"] is False
    assert paths.target.read_bytes() == NEW
    assert stat.S_IMODE(paths.target.stat().st_mode) == 0o640
    # 维护性失败只告警，且那个坏掉的 `.revisions` 文件没有被删/改
    assert any("cannot prune revisions" in record.getMessage() for record in caplog.records)
    assert list_names(paths.config_dir) == [".revisions", "probe.json"]
    assert paths.revisions.read_bytes() == b"not a directory"
    assert list_names(paths.drafts) == []


@pytest.mark.parametrize(
    "error",
    [
        UpstreamFailedError("boom while pruning"),
        OSError(errno.EACCES, "Permission denied"),
    ],
    ids=["upstream_failed", "os_error"],
)
def test_apply_swallows_any_prune_failure_after_replace(
    paths: StorePaths,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    error: Exception,
) -> None:
    """有 current 时 prune 抛错也只告警：备份与目标都已存在，必须回成功。"""

    def broken_prune(_self: ConfigStore, _revision: str) -> None:
        raise error

    monkeypatch.setattr(ConfigStore, "_prune_revisions", broken_prune)
    with caplog.at_level(logging.WARNING, logger="probe_helper"):
        result = build_store(paths, FakeRunner()).apply(NEW.decode())

    assert result["revision"] == sha256_hex(NEW)
    assert result["previous_revision"] == sha256_hex(OLD)
    assert paths.target.read_bytes() == NEW
    backup = Path(str(result["backup"]))
    assert backup.read_bytes() == OLD
    assert list_names(paths.revisions) == [sha256_hex(OLD)]
    assert any("cannot prune revisions" in record.getMessage() for record in caplog.records)


def test_apply_chains_previous_revision_on_second_write(paths: StorePaths) -> None:
    store = build_store(paths, FakeRunner())
    first = store.apply(NEW.decode())
    second = store.apply(THIRD.decode())
    assert second["previous_revision"] == first["revision"]
    assert Path(str(second["backup"])).read_bytes() == NEW
    assert paths.target.read_bytes() == THIRD


def test_apply_chowns_to_the_configured_group_when_root(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    chowns: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "getegid", lambda: 0)
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))

    store = build_store(paths, FakeRunner(), config_uid=0, config_gid=4321)
    store.apply(NEW.decode())
    assert chowns == [(0, 4321)]
    # fchown 是系统调用替身，真实属主仍是当前用户
    assert paths.target.stat().st_uid == os.getuid()


def test_apply_skips_chown_when_not_root(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.geteuid() == 0:
        pytest.skip("running as root: the non-root branch is unreachable")
    chowns: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))

    store = build_store(paths, FakeRunner(), config_gid=4321)
    store.apply(NEW.decode())
    assert chowns == []


def test_apply_prunes_old_revisions_beyond_the_keep_limit(paths: StorePaths) -> None:
    paths.revisions.mkdir(parents=True)
    old_names = []
    for index in range(4):
        name = f"{index:064x}"
        directory = paths.revisions / name
        directory.mkdir()
        (directory / "probe.json").write_bytes(b"{}\n")
        os.utime(directory / "probe.json", (1_000_000 + index, 1_000_000 + index))
        old_names.append(name)

    store = build_store(paths, FakeRunner(), keep_revisions=3)
    store.apply(NEW.decode())

    listed = [str(item["revision"]) for item in store.revisions()["revisions"]]
    assert len(listed) == 3
    assert set(listed) == {old_names[-2], old_names[-1], sha256_hex(OLD)}


def test_active_revision_is_not_pruned(paths: StorePaths) -> None:
    paths.revisions.mkdir(parents=True)
    active = sha256_hex(THIRD)
    newest = sha256_hex(NEW)
    # active 备份故意是最旧的一条：apply THIRD 后它仍必须留下。
    for index, name in enumerate(("1" * 64, active, newest)):
        directory = paths.revisions / name
        directory.mkdir()
        (directory / "probe.json").write_bytes(b"{}\n")
        stamp = 1_000_000 + index
        os.utime(directory / "probe.json", (stamp, stamp))

    store = build_store(paths, FakeRunner(), keep_revisions=2)
    result = store.apply(THIRD.decode())

    assert result["revision"] == active
    payload = store.revisions()
    assert payload["active"] == active
    listed = [str(item["revision"]) for item in payload["revisions"]]
    assert sorted(listed) == sorted([active, sha256_hex(OLD)])
    assert paths.target.read_bytes() == THIRD
    assert not (paths.revisions / ("1" * 64)).exists()
    assert not (paths.revisions / newest).exists()


def test_default_lock_budget_leaves_room_for_a_full_subprocess_run() -> None:
    assert LOCK_TIMEOUT_S == 15.0
    assert LOCK_TIMEOUT_S > 10.0


# ---- 锁 ---------------------------------------------------------------------


def test_apply_returns_apply_busy_when_the_lock_is_held(paths: StorePaths) -> None:
    paths.lock.parent.mkdir(parents=True)
    holder = os.open(paths.lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        runner = FakeRunner()
        with pytest.raises(ApplyBusyError) as excinfo:
            build_store(paths, runner, lock_timeout_s=0.0).apply(NEW.decode())
        assert excinfo.value.code == "apply_busy"
        assert excinfo.value.status == 409
        assert paths.target.read_bytes() == OLD
        assert runner.calls == []
    finally:
        os.close(holder)


def test_apply_lock_is_released_after_a_failed_validation(paths: StorePaths) -> None:
    runner = FakeRunner(returncode=2, stderr=b"bad")
    store = build_store(paths, runner, lock_timeout_s=0.0)
    with pytest.raises(ConfigInvalidError):
        store.apply(NEW.decode())
    runner.returncode = 0
    # 锁没泄漏：第二次调用能立刻拿到锁，而不是 409 apply_busy
    assert store.apply(NEW.decode())["revision"] == sha256_hex(NEW)


# ---- config.revisions -------------------------------------------------------


def test_revisions_without_a_revisions_dir_is_empty(paths: StorePaths) -> None:
    payload = build_store(paths, FakeRunner()).revisions()
    assert payload == {"revisions": [], "active": sha256_hex(OLD)}


def test_revisions_takes_the_apply_lock(paths: StorePaths) -> None:
    paths.lock.parent.mkdir(parents=True)
    holder = os.open(paths.lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        with pytest.raises(ApplyBusyError) as excinfo:
            build_store(paths, FakeRunner(), lock_timeout_s=0.0).revisions()
        assert excinfo.value.status == 409
    finally:
        os.close(holder)
    # 锁释放后同一个 store 仍然能读到一致快照
    assert build_store(paths, FakeRunner()).revisions()["active"] == sha256_hex(OLD)


def test_revisions_reports_empty_active_without_a_target(paths: StorePaths) -> None:
    paths.target.unlink()
    payload = build_store(paths, FakeRunner()).revisions()
    assert payload == {"revisions": [], "active": ""}


def test_revisions_are_sorted_by_created_at_desc(paths: StorePaths) -> None:
    paths.revisions.mkdir()
    names = ["1" * 64, "2" * 64, "3" * 64]
    for index, name in enumerate(names):
        directory = paths.revisions / name
        directory.mkdir()
        (directory / "probe.json").write_bytes(b"x" * index)
        stamp = 1_700_000_000 + index
        os.utime(directory / "probe.json", (stamp, stamp))

    payload = build_store(paths, FakeRunner()).revisions()
    entries = payload["revisions"]
    assert isinstance(entries, list)
    assert [item["revision"] for item in entries] == list(reversed(names))
    assert [item["size"] for item in entries] == [2, 1, 0]
    for item in entries:
        assert CREATED_AT.match(str(item["created_at"]))
    # 契约：不返回任何配置正文
    assert "content" not in str(payload)


def test_revisions_ignore_non_revision_entries(paths: StorePaths) -> None:
    paths.revisions.mkdir(parents=True)
    (paths.revisions / "not-a-revision").mkdir()
    (paths.revisions / "not-a-revision" / "probe.json").write_bytes(b"{}")
    (paths.revisions / "README").write_text("hello", encoding="utf-8")
    (paths.revisions / ("0" * 63)).mkdir()
    (paths.revisions / ("0" * 63) / "probe.json").write_bytes(b"{}")

    valid = "b" * 64
    (paths.revisions / valid).mkdir()
    (paths.revisions / valid / "probe.json").write_bytes(b"{}\n")

    shadowed = "c" * 64
    (paths.revisions / shadowed).mkdir()
    (paths.revisions / shadowed / "probe.json").symlink_to(paths.target)

    payload = build_store(paths, FakeRunner()).revisions()
    assert [item["revision"] for item in payload["revisions"]] == [valid]
    assert payload["active"] == sha256_hex(OLD)


# ---- config.rollback --------------------------------------------------------


def test_rollback_restores_the_backup_and_records_a_new_revision(paths: StorePaths) -> None:
    store = build_store(paths, FakeRunner())
    store.apply(NEW.decode())
    second = store.apply(THIRD.decode())

    result = store.rollback(sha256_hex(OLD))

    assert result["rolled_back_from"] == sha256_hex(OLD)
    assert result["revision"] == sha256_hex(OLD)
    assert result["previous_revision"] == second["revision"]
    assert paths.target.read_bytes() == OLD
    # 回滚本身又备份了回滚前的内容 → 三个 revision 都在
    listed = {str(item["revision"]) for item in store.revisions()["revisions"]}
    assert listed == {sha256_hex(OLD), sha256_hex(NEW), sha256_hex(THIRD)}


def test_rollback_rejects_malformed_revision(paths: StorePaths) -> None:
    runner = FakeRunner()
    store = build_store(paths, runner)
    for bad in ("", "UPPER", "z" * 64, "1" * 63, 42):
        with pytest.raises(InvalidParamsError):
            store.rollback(bad)
    assert runner.calls == []
    assert paths.target.read_bytes() == OLD


def test_rollback_unknown_revision_is_400(paths: StorePaths) -> None:
    runner = FakeRunner()
    with pytest.raises(InvalidParamsError) as excinfo:
        build_store(paths, runner).rollback("d" * 64)
    assert excinfo.value.status == 400
    assert "unknown revision" in excinfo.value.message
    assert paths.target.read_bytes() == OLD
    assert runner.calls == []


def test_rollback_refuses_a_symlinked_backup(paths: StorePaths) -> None:
    paths.revisions.mkdir(parents=True)
    name = "e" * 64
    directory = paths.revisions / name
    directory.mkdir()
    (directory / "probe.json").symlink_to(paths.target)

    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).rollback(name)
    assert paths.target.read_bytes() == OLD


def test_rollback_refuses_a_symlinked_revision_directory(
    paths: StorePaths, tmp_path: Path
) -> None:
    """回滚按名字直接定位：``.revisions/<sha256>`` 是符号链接时必须 502（QA S3）。

    列表会跳过符号链接条目，但回滚不看列表；少了这一道，攻击者指向自己可写目录的
    符号链接就能把那里选定的内容当“历史版本”写进正式落点（内容哈希也只会在对方
    配合下才不匹配）。
    """

    outside = tmp_path / "outside-revision"
    outside.mkdir()
    (outside / "probe.json").write_bytes(OLD)
    paths.revisions.mkdir(parents=True)
    (paths.revisions / sha256_hex(OLD)).symlink_to(outside, target_is_directory=True)

    runner = FakeRunner()
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, runner).rollback(sha256_hex(OLD))

    assert excinfo.value.status == 502
    assert "symlinked revision directory" in excinfo.value.message
    assert paths.target.read_bytes() == OLD
    assert runner.calls == []


def test_rollback_refuses_a_non_directory_revision_path(paths: StorePaths) -> None:
    paths.revisions.mkdir(parents=True)
    name = "f" * 64
    (paths.revisions / name).write_bytes(b"not a directory")

    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, FakeRunner()).rollback(name)

    assert excinfo.value.status == 502
    assert "non directory" in excinfo.value.message
    assert paths.target.read_bytes() == OLD


def test_apply_refuses_a_fifo_target_without_blocking(paths: StorePaths) -> None:
    """FIFO 必须先 lstat 拒绝（O_NONBLOCK）：直接 open 会把单线程 helper 挂死（QA P3）。"""

    if not hasattr(os, "mkfifo"):  # pragma: no cover - 非 POSIX 平台
        pytest.skip("os.mkfifo is required to build the FIFO case")
    paths.target.unlink()
    os.mkfifo(paths.target)

    errors: list[Exception] = []

    def run() -> None:
        try:
            build_store(paths, FakeRunner()).apply(NEW.decode())
        except Exception as exc:  # 交回主线程断言（阻塞会让 join 超时，而不是抛错）
            errors.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout=5.0)

    assert not worker.is_alive(), "apply blocked on a FIFO target"
    assert len(errors) == 1
    assert isinstance(errors[0], UpstreamFailedError)
    assert "regular file" in str(errors[0])
    assert stat.S_ISFIFO(os.lstat(paths.target).st_mode)


def test_revisions_refuses_a_symlinked_revisions_root(
    paths: StorePaths, tmp_path: Path
) -> None:
    outside = tmp_path / "outside-revisions"
    outside.mkdir()
    paths.revisions.symlink_to(outside, target_is_directory=True)

    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, FakeRunner()).revisions()
    assert "symlinked revisions directory" in excinfo.value.message


def test_apply_refuses_a_symlinked_revisions_root(
    paths: StorePaths, tmp_path: Path
) -> None:
    outside = tmp_path / "outside-revisions"
    outside.mkdir()
    paths.revisions.symlink_to(outside, target_is_directory=True)
    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).apply(NEW.decode())

    assert paths.target.read_bytes() == OLD
    assert list(outside.iterdir()) == []


def test_apply_refuses_a_symlinked_revision_directory_without_deleting_outside_files(
    paths: StorePaths, tmp_path: Path
) -> None:
    """`.revisions/<sha256>` 是符号链接：502，且失败清理不得穿过链接删外部文件。

    这是 QA S3 的回归点：回滚/列表已经拒绝符号链接目录，写入路径也必须拒绝；同时
    “清理本次半成品”的 unlink 只能作用于真目录，否则一个链接就能让 apply 删掉
    外部目录里的同名文件。
    """

    outside = tmp_path / "outside-revision"
    outside.mkdir()
    victim = outside / "probe.json"
    victim.write_bytes(OLD)
    paths.revisions.mkdir(parents=True)
    (paths.revisions / sha256_hex(OLD)).symlink_to(outside, target_is_directory=True)

    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, FakeRunner()).apply(NEW.decode())

    assert excinfo.value.status == 502
    assert "non directory" in excinfo.value.message
    assert paths.target.read_bytes() == OLD
    assert victim.read_bytes() == OLD


def test_revision_entries_ignore_symlinked_revision_directories(
    paths: StorePaths, tmp_path: Path
) -> None:
    """.revisions/<sha256> 必须是真目录；符号链接不参与列表也不是回滚点。"""

    real = tmp_path / "real-revision"
    real.mkdir()
    (real / "probe.json").write_bytes(OLD)
    paths.revisions.mkdir(parents=True)
    (paths.revisions / sha256_hex(OLD)).symlink_to(real, target_is_directory=True)

    result = build_store(paths, FakeRunner()).revisions()

    assert result["revisions"] == []
    assert result["active"] == sha256_hex(OLD)


def test_revision_entries_skip_only_entries_that_disappear(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    """只有 ENOENT 可以跳过：目录在 listdir 之后被裁掉是正常竞态（QA S3）。"""

    paths.revisions.mkdir()
    name = "a" * 64
    directory = paths.revisions / name
    directory.mkdir()
    (directory / "probe.json").write_bytes(OLD)

    real_lstat = os.lstat

    def gone(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if path == str(directory):
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", gone)
    result = build_store(paths, FakeRunner()).revisions()

    assert result["revisions"] == []
    assert result["active"] == sha256_hex(OLD)


@pytest.mark.parametrize("broken", ["directory", "file"], ids=["dir", "file"])
def test_revision_entries_permission_errors_are_502(
    paths: StorePaths, monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    """EACCES/EIO 不能当成“条目不存在”：备份目录读不了必须 502（QA S3）。"""

    paths.revisions.mkdir()
    name = "a" * 64
    directory = paths.revisions / name
    directory.mkdir()
    (directory / "probe.json").write_bytes(OLD)
    failing = str(directory) if broken == "directory" else str(directory / "probe.json")

    real_lstat = os.lstat

    def eacces(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if path == failing:
            raise OSError(errno.EACCES, "Permission denied")
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", eacces)
    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, FakeRunner()).revisions()

    assert excinfo.value.status == 502
    assert "cannot stat" in excinfo.value.message


def test_apply_prune_after_replace_tolerates_unreadable_revision_entries(
    paths: StorePaths,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """同一个 EACCES：在 ``config.revisions`` 是 502，在 replace 之后只能告警（QA S3）。

    实现上 ``_revision_entries`` 统一抛 ``UpstreamFailedError``，由
    ``_prune_revisions_best_effort`` 降级——配置已经落盘，不能因为裁剪读不了备份目录
    就谎报“没写成功”（QA S1）。
    """

    revision_dir = paths.revisions / sha256_hex(OLD)
    real_lstat = os.lstat
    real_install = ConfigStore._install
    broken = {"on": False}

    def eacces_after_replace(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if broken["on"] and path == str(revision_dir):
            raise OSError(errno.EACCES, "Permission denied")
        return real_lstat(path, *args, **kwargs)

    def install_then_break(store: ConfigStore, raw: bytes) -> None:
        real_install(store, raw)
        broken["on"] = True

    monkeypatch.setattr(ConfigStore, "_install", install_then_break)
    monkeypatch.setattr(os, "lstat", eacces_after_replace)
    with caplog.at_level(logging.WARNING, logger="probe_helper"):
        result = build_store(paths, FakeRunner()).apply(NEW.decode())

    assert result["revision"] == sha256_hex(NEW)
    assert paths.target.read_bytes() == NEW
    assert any(
        "cannot prune revisions" in record.getMessage() for record in caplog.records
    )


def test_rollback_rejects_a_backup_that_does_not_match_its_revision(
    paths: StorePaths,
) -> None:
    """内容寻址：读到的字节必须等于目录名（内容哈希），否则 502（QA P3）。"""

    name = sha256_hex(OLD)
    directory = paths.revisions / name
    directory.mkdir(parents=True)
    (directory / "probe.json").write_bytes(b'{"capture":{"interface":"evil"}}\n')
    runner = FakeRunner()

    with pytest.raises(UpstreamFailedError) as excinfo:
        build_store(paths, runner).rollback(name)

    assert excinfo.value.status == 502
    assert "does not match its content hash" in excinfo.value.message
    assert paths.target.read_bytes() == OLD
    # 校验发生在任何子进程/写盘之前。
    assert runner.calls == []


def test_rollback_refuses_a_fifo_backup_without_blocking(paths: StorePaths) -> None:
    if not hasattr(os, "mkfifo"):  # pragma: no cover - 非 POSIX 平台
        pytest.skip("os.mkfifo is required to build the FIFO case")
    name = sha256_hex(OLD)
    directory = paths.revisions / name
    directory.mkdir(parents=True)
    os.mkfifo(directory / "probe.json")

    errors: list[Exception] = []

    def run() -> None:
        try:
            build_store(paths, FakeRunner()).rollback(name)
        except Exception as exc:  # 交回主线程断言（阻塞会让 join 超时，而不是抛错）
            errors.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout=5.0)

    assert not worker.is_alive(), "rollback blocked on a FIFO backup"
    assert len(errors) == 1
    assert isinstance(errors[0], UpstreamFailedError)
    assert paths.target.read_bytes() == OLD


# ---- 启动期目录 -------------------------------------------------------------


def test_ensure_runtime_dirs_creates_private_staging(paths: StorePaths) -> None:
    store = build_store(paths, FakeRunner())
    store.ensure_runtime_dirs()
    assert stat.S_IMODE(paths.drafts.stat().st_mode) == 0o700
    assert paths.lock.parent.is_dir()
    assert not paths.lock.exists()
    assert not paths.revisions.exists()


def test_ensure_runtime_dirs_rejects_a_file_in_the_way(paths: StorePaths) -> None:
    paths.drafts.parent.mkdir(parents=True)
    paths.drafts.write_bytes(b"not a directory")
    with pytest.raises(UpstreamFailedError):
        build_store(paths, FakeRunner()).ensure_runtime_dirs()


# ---- revision 判定 ----------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("a" * 64, True),
        ("0123456789abcdef" * 4, True),
        ("A" * 64, False),
        ("a" * 63, False),
        ("a" * 65, False),
        ("g" * 64, False),
        (None, False),
        (42, False),
    ],
)
def test_is_revision(value: object, expected: bool) -> None:
    assert is_revision(value) is expected

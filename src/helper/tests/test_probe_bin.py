"""probe_bin 的安全判据（QA S3）：`lstat`/属主/权限/链接数。

生产要求（DESIGN §8.1）：

* 普通文件（符号链接 / FIFO / 目录 / 设备一律拒绝）；
* `st_nlink == 1`（拒硬链接）；
* `st_uid == 0`（root 所有）；
* 组/其他不可写（`st_mode & 0o022 == 0`）。

CI 与开发机**不是 root**，`chown` 无法使用，所以本文件的做法是：

* 文件类型、链接数、权限位用**真实文件**构造（symlink / `os.link` / `os.mkfifo` /
  `chmod`）——这些不依赖 root；
* “属主必须是 root”这一分支直接调 :func:`probe_helper.settings.check_probe_binary_stat`，
  它是纯函数（只吃 `lstat` 的 `mode/uid/nlink`），测试传入 `uid=0`/`uid=1000` 即可，
  既不 chown 也不放宽生产判据；
* `Settings.validate()` 与 `--check` 的集成路径用 `probe_bin_allow_nonroot=True`
  （等价 `HELPER_PROBE_BIN_ALLOW_NONROOT=1`），并单独断言这个放宽开关**只在非 root
  运行时**生效：helper 以 root 跑时它必须是无操作。
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from probe_helper.__main__ import main
from probe_helper.settings import (
    PROBE_BIN_ALLOW_NONROOT_ENV,
    ConfigError,
    Settings,
    check_probe_binary,
    check_probe_binary_stat,
    probe_bin_allowed_owner_uids,
)

MANAGED_ENV = (
    "HELPER_SOCKET_PATH",
    "HELPER_ALLOWED_UID",
    "HELPER_ALLOWED_GID",
    "HELPER_ALLOW_ROOT",
    "HELPER_PROBE_BIN",
    "HELPER_PROBE_BIN_ALLOW_NONROOT",
    "HELPER_ALLOW_RESTART",
    "HELPER_ALLOW_CONFIG_APPLY",
    "HELPER_ALLOW_UPGRADE",
    "HELPER_CONFIG_GROUP",
    "HELPER_MAX_FRAME_BYTES",
    "HELPER_REQUEST_TIMEOUT_S",
    "HELPER_SUBPROCESS_TIMEOUT_S",
    "HELPER_LOG_LEVEL",
)


def make_exec_stub(path: Path) -> Path:
    """可执行的普通文件（属主是当前用户；CI 里不是 root）。"""

    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)
    return path


@pytest.fixture
def probe_bin(short_dir: Path) -> Path:
    return make_exec_stub(short_dir / "probe-stub")


# ---- 合法文件 ----------------------------------------------------------------


def test_accepts_a_single_link_regular_file_owned_by_root(probe_bin: Path) -> None:
    # 真实的类型/链接数/权限位 + 构造出来的 uid=0：生产形态（root:root 0755）。
    info = os.lstat(probe_bin)
    check_probe_binary_stat(
        str(probe_bin),
        mode=info.st_mode,
        uid=0,
        nlink=info.st_nlink,
        allowed_owner_uids=(0,),
    )
    # check_probe_binary 返回 lstat 结果（供调用方记录/审计），不是跟随链接的 stat。
    # 这里只验证返回值：属主放行当前 euid（等价于 CI 的放宽开关），root 属主的判据
    # 已经由上面的纯函数断言覆盖。
    assert (
        check_probe_binary(str(probe_bin), allowed_owner_uids=(info.st_uid,)).st_nlink == 1
    )


def test_accepts_0750_root_owned_binary(probe_bin: Path) -> None:
    # DESIGN §14.4 的替换目标形态：0750 root:root（组/其他不可写且有执行位）。
    probe_bin.chmod(0o750)
    info = os.lstat(probe_bin)
    check_probe_binary_stat(
        str(probe_bin), mode=info.st_mode, uid=0, nlink=info.st_nlink, allowed_owner_uids=(0,)
    )


def test_settings_validate_accepts_the_nonroot_override(short_dir: Path, probe_bin: Path) -> None:
    settings = Settings(
        probe_bin=str(probe_bin),
        probe_bin_allow_nonroot=True,
        socket_path=str(short_dir / "h.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
        config_group=str(os.getgid()),
    )
    settings.validate()


# ---- 属主 --------------------------------------------------------------------


def test_rejects_a_non_root_owner(probe_bin: Path) -> None:
    info = os.lstat(probe_bin)
    with pytest.raises(ConfigError) as excinfo:
        check_probe_binary_stat(
            str(probe_bin), mode=info.st_mode, uid=1000, nlink=info.st_nlink, allowed_owner_uids=(0,)
        )
    message = str(excinfo.value)
    assert "owned by uid 0" in message
    assert "uid=1000" in message


def test_accepts_an_owner_from_the_override_set(probe_bin: Path) -> None:
    # 只有把该 uid 显式放进白名单（构造路径）才放行：等价于 CI 的
    # HELPER_PROBE_BIN_ALLOW_NONROOT=1，不是生产默认。
    info = os.lstat(probe_bin)
    check_probe_binary_stat(
        str(probe_bin),
        mode=info.st_mode,
        uid=4242,
        nlink=info.st_nlink,
        allowed_owner_uids={0, 4242},
    )


def test_allowed_owner_uids_default_to_root_only() -> None:
    assert probe_bin_allowed_owner_uids(allow_nonroot=False, euid=1000) == frozenset({0})


def test_allowed_owner_uids_add_the_current_euid_when_relaxed() -> None:
    assert probe_bin_allowed_owner_uids(allow_nonroot=True, euid=1000) == frozenset({0, 1000})


def test_the_relaxation_is_a_noop_for_root() -> None:
    # 关键性质：以 root 运行时 HELPER_PROBE_BIN_ALLOW_NONROOT=1 不起作用，生产无法
    # 借这个开关去执行别人拥有的二进制。
    assert probe_bin_allowed_owner_uids(allow_nonroot=True, euid=0) == frozenset({0})


@pytest.mark.skipif(os.geteuid() == 0, reason="需要非 root 运行才能构造非 root 属主")
def test_validate_rejects_a_non_root_owned_binary_without_the_override(short_dir: Path) -> None:
    # 显式的 --probe-bin/HELPER_PROBE_BIN 也不能绕过生产判据。
    probe = make_exec_stub(short_dir / "probe-other-owner")
    settings = Settings(
        probe_bin=str(probe),
        probe_bin_allow_nonroot=False,
        socket_path=str(short_dir / "h.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
        config_group=str(os.getgid()),
    )
    with pytest.raises(ConfigError) as excinfo:
        settings.validate()
    assert "owned by uid 0" in str(excinfo.value)


# ---- 文件类型 ----------------------------------------------------------------


def test_rejects_a_symlink_to_a_valid_binary(short_dir: Path, probe_bin: Path) -> None:
    link = short_dir / "probe-link"
    link.symlink_to(probe_bin)
    with pytest.raises(ConfigError) as excinfo:
        check_probe_binary(str(link), allowed_owner_uids=(0,))
    assert "must not be a symlink" in str(excinfo.value)


def test_rejects_a_dangling_symlink(short_dir: Path) -> None:
    link = short_dir / "probe-dangling"
    link.symlink_to(short_dir / "missing-probe")
    with pytest.raises(ConfigError) as excinfo:
        check_probe_binary(str(link), allowed_owner_uids=(0,))
    assert "must not be a symlink" in str(excinfo.value)


def test_rejects_a_directory(short_dir: Path) -> None:
    folder = short_dir / "probe-dir"
    folder.mkdir()
    folder.chmod(0o755)
    with pytest.raises(ConfigError) as excinfo:
        check_probe_binary(str(folder), allowed_owner_uids=(0,))
    assert "must be a regular file" in str(excinfo.value)


def test_rejects_a_fifo(short_dir: Path) -> None:
    if not hasattr(os, "mkfifo"):  # pragma: no cover - Linux/macOS 都有
        pytest.skip("os.mkfifo is not available on this platform")
    fifo = short_dir / "probe-fifo"
    os.mkfifo(fifo, 0o755)
    with pytest.raises(ConfigError) as excinfo:
        check_probe_binary(str(fifo), allowed_owner_uids=(0,))
    assert "must be a regular file" in str(excinfo.value)


def test_rejects_a_missing_file(short_dir: Path) -> None:
    with pytest.raises(ConfigError) as excinfo:
        check_probe_binary(str(short_dir / "no-such-probe"), allowed_owner_uids=(0,))
    assert "not found" in str(excinfo.value)


# ---- 链接数 / 权限位 ---------------------------------------------------------


def test_rejects_a_hard_link(short_dir: Path, probe_bin: Path) -> None:
    # 第二个名字可能在别处（BFF 可写目录）：校验的 inode 与之后执行的内容会分叉。
    alias = short_dir / "probe-hardlink"
    os.link(probe_bin, alias)
    assert os.lstat(alias).st_nlink == 2
    with pytest.raises(ConfigError) as excinfo:
        check_probe_binary(str(alias), allowed_owner_uids=(0,))
    assert "must not be a hard link" in str(excinfo.value)


@pytest.mark.parametrize("mode", [0o775, 0o757])
def test_rejects_group_or_other_writable(short_dir: Path, mode: int) -> None:
    probe = make_exec_stub(short_dir / "probe-writable")
    probe.chmod(mode)
    info = os.lstat(probe)
    with pytest.raises(ConfigError) as excinfo:
        check_probe_binary_stat(
            str(probe), mode=info.st_mode, uid=0, nlink=info.st_nlink, allowed_owner_uids=(0,)
        )
    message = str(excinfo.value)
    assert "group/other writable" in message
    assert "0o022" in message


def test_rejects_a_binary_without_exec_bits(short_dir: Path) -> None:
    probe = short_dir / "probe-noexec"
    probe.write_text("#!/bin/sh\n", encoding="utf-8")
    probe.chmod(0o644)
    with pytest.raises(ConfigError) as excinfo:
        check_probe_binary(str(probe), allowed_owner_uids=(0,))
    assert "not executable" in str(excinfo.value)


# ---- --check：同一套判据，退出 2 ----------------------------------------------


@pytest.fixture
def check_env(monkeypatch: pytest.MonkeyPatch, short_dir: Path) -> None:
    for name in MANAGED_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HELPER_SOCKET_PATH", str(short_dir / "helper.sock"))
    monkeypatch.setenv("HELPER_ALLOWED_UID", str(os.getuid()))
    monkeypatch.setenv("HELPER_ALLOWED_GID", str(os.getgid()))
    monkeypatch.setenv("HELPER_CONFIG_GROUP", str(os.getgid()))
    monkeypatch.setenv(PROBE_BIN_ALLOW_NONROOT_ENV, "1")


def test_check_rejects_a_symlinked_probe_bin(
    check_env: None,
    monkeypatch: pytest.MonkeyPatch,
    short_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = make_exec_stub(short_dir / "probe-target")
    link = short_dir / "probe-link"
    link.symlink_to(target)
    monkeypatch.setenv("HELPER_PROBE_BIN", str(link))
    assert main(["--check"]) == 2
    assert "must not be a symlink" in capsys.readouterr().err


def test_check_rejects_a_hardlinked_probe_bin(
    check_env: None,
    monkeypatch: pytest.MonkeyPatch,
    short_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = make_exec_stub(short_dir / "probe-target")
    alias = short_dir / "probe-alias"
    os.link(target, alias)
    monkeypatch.setenv("HELPER_PROBE_BIN", str(alias))
    assert main(["--check"]) == 2
    assert "must not be a hard link" in capsys.readouterr().err


def test_check_rejects_a_group_writable_probe_bin(
    check_env: None,
    monkeypatch: pytest.MonkeyPatch,
    short_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    probe = make_exec_stub(short_dir / "probe-writable")
    probe.chmod(0o775)
    monkeypatch.setenv("HELPER_PROBE_BIN", str(probe))
    assert main(["--check"]) == 2
    assert "group/other writable" in capsys.readouterr().err


@pytest.mark.skipif(os.geteuid() == 0, reason="需要非 root 运行才能构造非 root 属主")
def test_check_rejects_a_non_root_owned_probe_bin_in_strict_mode(
    check_env: None,
    monkeypatch: pytest.MonkeyPatch,
    short_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    probe = make_exec_stub(short_dir / "probe-strict")
    monkeypatch.setenv("HELPER_PROBE_BIN", str(probe))
    # 关掉测试用放宽：CI runner 的替身二进制（属主是 runner）也必须被拒绝。
    monkeypatch.setenv(PROBE_BIN_ALLOW_NONROOT_ENV, "0")
    assert main(["--check"]) == 2
    assert "owned by uid 0" in capsys.readouterr().err


# ---- env 解析 ----------------------------------------------------------------


@pytest.mark.parametrize(("raw", "expected"), [("1", True), ("0", False), ("true", True)])
def test_from_env_parses_the_nonroot_override(raw: str, expected: bool) -> None:
    settings = Settings.from_env({PROBE_BIN_ALLOW_NONROOT_ENV: raw})
    assert settings.probe_bin_allow_nonroot is expected


def test_from_env_rejects_an_unparseable_nonroot_override() -> None:
    with pytest.raises(ConfigError):
        Settings.from_env({PROBE_BIN_ALLOW_NONROOT_ENV: "maybe"})

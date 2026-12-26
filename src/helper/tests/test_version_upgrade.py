"""版本清单与升级骨架（T-41）：只读版本查询 + `upgrade.probe` 的参数/路径/501 契约。

本文件**不执行**任何真实替换：`upgrade.probe` 本期在完成只读校验后固定 501，
用例只断言“校验通过/被拒绝”的判断与错误码，以及“没有子进程、没有写盘”。
"""

from __future__ import annotations

import builtins
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest

from probe_helper import __version__
from probe_helper.actions import (
    MAX_PROBE_VERSION_CHARS,
    PROBE_VERSION_TIMEOUT_S,
    REGISTRY,
    SPECS,
    Actions,
)
from probe_helper.errors import InvalidParamsError, PathNotAllowedError, UnsupportedError
from probe_helper.settings import MAX_ARTIFACT_BYTES, UPDATES_DIR, Settings
from probe_helper.upgrade import (
    ALLOWLIST_NAME,
    allowlist_path,
    resolve_artifact_path,
    validate_artifact_shape,
    validate_artifact_size,
    validate_sha256,
)
from tests.conftest import FakeRunner

PROBE_BIN = "/opt/probe/bin/probe"
SOCKET_PATH = "/run/probe-helper.sock"
ARTIFACT_NAME = "probe-0.2.0-linux-amd64"
ARTIFACT_BYTES = b"\x7fELF fake probe binary\n"


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_actions(
    runner: FakeRunner,
    *,
    allow_upgrade: bool = False,
    updates_dir: Path | None = None,
    **overrides: Any,
) -> Actions:
    options: dict[str, Any] = {
        "probe_bin": PROBE_BIN,
        "socket_path": SOCKET_PATH,
        "allow_upgrade": allow_upgrade,
        "updates_dir": str(updates_dir) if updates_dir is not None else UPDATES_DIR,
        "runner": runner,
    }
    options.update(overrides)
    return Actions(**options)


@pytest.fixture
def updates_dir(tmp_path: Path) -> Path:
    """`/var/lib/probe-helper/updates` 的测试替身。"""

    directory = tmp_path / "probe-helper" / "updates"
    directory.mkdir(parents=True)
    return directory


def write_artifact(
    updates_dir: Path,
    *,
    name: str = ARTIFACT_NAME,
    data: bytes = ARTIFACT_BYTES,
) -> Path:
    artifact = updates_dir / name
    artifact.write_bytes(data)
    return artifact


def upgrade_params(artifact: Path, *, sha256: str | None = None, **extra: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
        "artifact_path": str(artifact),
        "sha256": sha256_of(ARTIFACT_BYTES) if sha256 is None else sha256,
    }
    params.update(extra)
    return params


# ---- version（只读版本清单） ------------------------------------------------


def test_version_reports_the_full_inventory(runner: FakeRunner) -> None:
    runner.stdout = b"probe 0.2.1 (contract v1)\n"
    result = make_actions(runner).invoke("version", {})

    assert set(result) == {
        "helper_version",
        "probe_bin",
        "probe_version",
        "probe_error",
        "socket",
        "actions",
        "apply_enabled",
        "restart_enabled",
        "upgrade_enabled",
    }
    assert result["helper_version"] == __version__
    assert result["probe_bin"] == PROBE_BIN
    assert result["probe_version"] == "probe 0.2.1 (contract v1)"
    assert result["probe_error"] is None
    assert result["socket"] == SOCKET_PATH
    assert result["actions"] == [spec.name for spec in SPECS]
    # 默认值（Settings 的默认）：写路径开着、重启与升级关着。
    assert result["apply_enabled"] is True
    assert result["restart_enabled"] is False
    assert result["upgrade_enabled"] is False


def test_version_reports_the_capability_switches_from_the_settings(
    runner: FakeRunner,
) -> None:
    """BFF 能力矩阵的来源：开关值必须**如实回显**，而不是靠 socket 是否存在猜。"""

    result = make_actions(runner, allow_config_apply=False, allow_restart=True).invoke(
        "version", {}
    )

    assert result["apply_enabled"] is False
    assert result["restart_enabled"] is True
    assert result["upgrade_enabled"] is False
    # 只读：除了固定的 probe --version 之外没有别的子进程（不会因开关变化去调
    # systemctl，也不会写盘）。
    assert [call.argv for call in runner.calls] == [[PROBE_BIN, "--version"]]


def test_version_reflects_the_env_overrides(runner: FakeRunner) -> None:
    """`HELPER_ALLOW_CONFIG_APPLY`/`HELPER_ALLOW_RESTART` → Settings → version 回显。"""

    settings = Settings.from_env(
        {"HELPER_ALLOW_CONFIG_APPLY": "0", "HELPER_ALLOW_RESTART": "1"}
    )
    result = make_actions(
        runner,
        allow_config_apply=settings.allow_config_apply,
        allow_restart=settings.allow_restart,
    ).invoke("version", {})

    assert result["apply_enabled"] is False
    assert result["restart_enabled"] is True


def test_version_uses_the_fixed_probe_argv(runner: FakeRunner) -> None:
    make_actions(runner).invoke("version", {})
    assert len(runner.calls) == 1
    assert runner.calls[0].argv == [PROBE_BIN, "--version"]
    # 短超时预算：min(HELPER_SUBPROCESS_TIMEOUT_S=10s, 3s) —— BFF 的读超时是 10s。
    assert PROBE_VERSION_TIMEOUT_S == 3.0
    assert runner.calls[0].timeout == 3.0
    # 子进程环境仍是白名单（PATH + PROBE_API_TOKEN），不继承 helper 的整套 env。
    assert set(runner.calls[0].env or {}) <= {"PATH", "PROBE_API_TOKEN"}
    assert "PATH" in (runner.calls[0].env or {})


def test_version_timeout_never_exceeds_the_short_budget(runner: FakeRunner) -> None:
    make_actions(runner, subprocess_timeout_s=1.5).invoke("version", {})
    assert runner.calls[0].timeout == 1.5


def test_version_does_not_raise_its_timeout_above_the_short_budget(
    runner: FakeRunner,
) -> None:
    # 即使运维把 HELPER_SUBPROCESS_TIMEOUT_S 调到 120s，version 仍然最多 3s。
    make_actions(runner, subprocess_timeout_s=120.0).invoke("version", {})
    assert runner.calls[0].timeout == PROBE_VERSION_TIMEOUT_S


def test_version_reports_the_upgrade_switch(runner: FakeRunner) -> None:
    result = make_actions(runner, allow_upgrade=True).invoke("version", {})
    assert result["upgrade_enabled"] is True


def test_version_keeps_only_the_first_stdout_line(runner: FakeRunner) -> None:
    runner.stdout = b"\nprobe 1.0.0\nwarning: later line\n"
    assert make_actions(runner).invoke("version", {})["probe_version"] == "probe 1.0.0"


def test_version_redacts_secrets_in_stdout(runner: FakeRunner) -> None:
    # stdout 与 stderr 同一条掩码路径：版本串也可能把 token 打出来。
    runner.stdout = b"probe 1.0.0 PROBE_API_TOKEN=deadbeef\nlater line\n"
    result = make_actions(runner).invoke("version", {})

    assert result["probe_error"] is None
    assert result["probe_version"] is not None
    assert "deadbeef" not in json.dumps(result)
    assert result["probe_version"].startswith("[redacted")


def test_version_redacts_secrets_but_keeps_a_clean_first_line(
    runner: FakeRunner,
) -> None:
    runner.stdout = b"probe 2.0.0\nPROBE_API_TOKEN=deadbeef\n"
    version = make_actions(runner).invoke("version", {})["probe_version"]
    assert version == "probe 2.0.0"


def test_version_truncates_a_long_version_string(runner: FakeRunner) -> None:
    runner.stdout = b"x" * 500 + b"\n"
    version = make_actions(runner).invoke("version", {})["probe_version"]
    assert version is not None
    assert len(version) == MAX_PROBE_VERSION_CHARS


def test_version_reports_a_probe_failure_without_failing_the_action(
    runner: FakeRunner,
) -> None:
    runner.returncode = 2
    runner.stderr = b'{"error":"unknown flag"}\nPROBE_API_TOKEN=deadbeef\n'
    result = make_actions(runner).invoke("version", {})

    assert result["probe_version"] is None
    error = result["probe_error"]
    assert error is not None
    assert error["code"] == "upstream_failed"
    assert "unknown flag" in error["message"]
    # stderr 只回掩码后的尾部：token 行整行替换。
    assert "deadbeef" not in json.dumps(result)


def test_version_reports_a_timeout_without_failing_the_action(runner: FakeRunner) -> None:
    runner.raises = subprocess.TimeoutExpired(cmd=PROBE_BIN, timeout=10)
    result = make_actions(runner).invoke("version", {})

    assert result["probe_version"] is None
    assert result["probe_error"] is not None
    assert result["probe_error"]["code"] == "upstream_timeout"


def test_version_reports_a_missing_binary(runner: FakeRunner) -> None:
    runner.raises = FileNotFoundError(2, "No such file or directory")
    result = make_actions(runner).invoke("version", {})

    assert result["probe_version"] is None
    assert result["probe_error"] is not None
    assert result["probe_error"]["code"] == "upstream_failed"
    assert "executable not found" in result["probe_error"]["message"]


def test_version_reports_empty_output(runner: FakeRunner) -> None:
    runner.stdout = b""
    result = make_actions(runner).invoke("version", {})

    assert result["probe_version"] is None
    assert result["probe_error"] is not None
    assert "no output" in result["probe_error"]["message"]


def test_version_takes_no_params(runner: FakeRunner) -> None:
    with pytest.raises(InvalidParamsError):
        make_actions(runner).invoke("version", {"verbose": True})
    assert runner.calls == []


# ---- upgrade.probe：登记与开关 ----------------------------------------------


def test_upgrade_spec_is_registered_with_a_closed_param_set() -> None:
    spec = REGISTRY["upgrade.probe"]
    assert spec.params == frozenset({"artifact_path", "sha256", "restart"})
    assert spec.required == frozenset({"artifact_path", "sha256"})
    assert spec.optional == frozenset({"restart"})
    # 本期不实现：--check 会把它列进 unsupported_actions。
    assert spec.implemented is False


def test_upgrade_is_disabled_by_default(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(UnsupportedError) as excinfo:
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact)
        )
    assert excinfo.value.code == "unsupported"
    assert excinfo.value.status == 501
    assert "HELPER_ALLOW_UPGRADE" in excinfo.value.message
    assert runner.calls == []


def test_upgrade_checks_the_switch_before_touching_the_filesystem(
    runner: FakeRunner, updates_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 形态合法但路径在 updates 之外：开关关闭时仍然 501。这里把文件系统入口全部
    # 换成“调用即失败”的桩，断言 os.stat / os.path.realpath / os.path.islink / open
    # 一次都没被调用 —— “某个 artifact 在不在”不是未开放动作的探测面。
    actions = make_actions(runner, updates_dir=updates_dir)
    touched: list[str] = []

    def forbid(name: str) -> Any:
        def _boom(*_args: object, **_kwargs: object) -> Any:
            touched.append(name)
            raise AssertionError(f"{name} must not be called with HELPER_ALLOW_UPGRADE=0")

        return _boom

    monkeypatch.setattr(os, "stat", forbid("os.stat"))
    monkeypatch.setattr(os.path, "realpath", forbid("os.path.realpath"))
    monkeypatch.setattr(os.path, "islink", forbid("os.path.islink"))
    monkeypatch.setattr(builtins, "open", forbid("open"))

    with pytest.raises(UnsupportedError) as excinfo:
        actions.invoke("upgrade.probe", {"artifact_path": "/etc/shadow", "sha256": "a" * 64})

    assert excinfo.value.status == 501
    assert "HELPER_ALLOW_UPGRADE" in excinfo.value.message
    assert touched == []


def test_upgrade_disabled_does_not_stat_a_valid_path_either(
    runner: FakeRunner, updates_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """开关关闭时，即使是 updates/ 内的真实 artifact，也不得 stat/realpath。"""

    artifact = write_artifact(updates_dir)
    actions = make_actions(runner, updates_dir=updates_dir)

    def _boom(*_args: object, **_kwargs: object) -> Any:
        raise AssertionError("filesystem must not be touched with HELPER_ALLOW_UPGRADE=0")

    monkeypatch.setattr(os.path, "realpath", _boom)
    monkeypatch.setattr(os, "stat", _boom)
    with pytest.raises(UnsupportedError):
        actions.invoke("upgrade.probe", upgrade_params(artifact))


def test_upgrade_validates_then_returns_501(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    actions = make_actions(runner, allow_upgrade=True, updates_dir=updates_dir)
    with pytest.raises(UnsupportedError) as excinfo:
        actions.invoke("upgrade.probe", upgrade_params(artifact))

    assert excinfo.value.code == "unsupported"
    assert excinfo.value.status == 501
    message = excinfo.value.message
    # 本期只验形态/大小：message 必须说清楚“内容哈希与签名都没验”，
    # 不能写成 “artifact validation passed”。
    assert "shape/size validated" in message
    assert "content sha256/signature not verified" in message
    assert "artifact validation passed" not in message
    assert "not implemented" in message
    assert "nothing was written" in message
    assert sha256_of(ARTIFACT_BYTES) in message
    # 没有任何子进程：不覆盖 probe、不 systemctl。
    assert runner.calls == []
    # 只读：updates 目录不变，也没有生成 releases 目录。
    assert [entry.name for entry in updates_dir.iterdir()] == [ARTIFACT_NAME]
    assert not (updates_dir.parent / "releases").exists()


def test_upgrade_restart_does_not_reach_systemctl(
    runner: FakeRunner, updates_dir: Path
) -> None:
    artifact = write_artifact(updates_dir)
    actions = make_actions(
        runner, allow_upgrade=True, allow_restart=True, updates_dir=updates_dir
    )
    with pytest.raises(UnsupportedError):
        actions.invoke("upgrade.probe", upgrade_params(artifact, restart=True))
    assert runner.calls == []


def test_upgrade_returns_501_for_a_legal_temporary_artifact(runner: FakeRunner) -> None:
    """合法临时 artifact（真实 tempfile 目录/单链接/大小在限内）也必须止于 501。

    QA P3：501 的**成功路径**也要有用例——否则“只有非法路径才被覆盖”，一旦
    501 之前多出一步写盘/子进程没人能发现。
    """

    with tempfile.TemporaryDirectory() as raw_root:
        root = Path(raw_root)
        updates = root / "probe-helper" / "updates"
        updates.mkdir(parents=True)
        artifact = write_artifact(updates)
        actions = make_actions(runner, allow_upgrade=True, updates_dir=updates)
        with pytest.raises(UnsupportedError) as excinfo:
            actions.invoke("upgrade.probe", upgrade_params(artifact))
        real = os.path.realpath(artifact)

    assert excinfo.value.status == 501
    assert excinfo.value.code == "unsupported"
    assert real in excinfo.value.message
    assert f"{len(ARTIFACT_BYTES)} bytes" in excinfo.value.message
    assert "restart=false" in excinfo.value.message
    assert "nothing was written" in excinfo.value.message
    assert runner.calls == []


# ---- 信任根（allowlist）：本期只钉位置，不读文件 ---------------------------------


def test_allowlist_path_is_the_documented_trust_root(updates_dir: Path) -> None:
    # 内容 sha256 的判据是运维维护的 <updates>/allowlist.json，不是 RPC 入参。
    assert ALLOWLIST_NAME == "allowlist.json"
    assert allowlist_path(str(updates_dir)) == str(updates_dir / "allowlist.json")
    assert allowlist_path() == "/var/lib/probe-helper/updates/allowlist.json"


def test_upgrade_does_not_read_the_allowlist_this_cycle(
    runner: FakeRunner, updates_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """本期 501 不下载、不读 allowlist、不比对内容哈希：事后的 open 必须为 0 次。"""

    artifact = write_artifact(updates_dir)
    (updates_dir / ALLOWLIST_NAME).write_text(
        json.dumps({"sha256": [sha256_of(ARTIFACT_BYTES)]}), encoding="utf-8"
    )
    actions = make_actions(runner, allow_upgrade=True, updates_dir=updates_dir)

    opened: list[str] = []
    real_open = builtins.open

    def tracking_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        opened.append(str(file))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", tracking_open)
    with pytest.raises(UnsupportedError) as excinfo:
        actions.invoke("upgrade.probe", upgrade_params(artifact))

    assert opened == []
    assert "content sha256/signature not verified" in excinfo.value.message
    assert "allowlist" in excinfo.value.message
    # 只 stat 了 artifact，没有动 allowlist。
    assert sorted(entry.name for entry in updates_dir.iterdir()) == sorted(
        [ARTIFACT_NAME, ALLOWLIST_NAME]
    )


# ---- upgrade.probe：入参形态（纯内存校验，先于开关） -------------------------


@pytest.mark.parametrize(
    "sha256",
    [
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        "a" * 63 + "Z",
        "",
        "  " + "a" * 64,
        "a" * 64 + "\n",
    ],
)
def test_upgrade_rejects_bad_sha256_before_the_switch(
    runner: FakeRunner, updates_dir: Path, sha256: str
) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(InvalidParamsError) as excinfo:
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact, sha256=sha256)
        )
    assert excinfo.value.code == "invalid_params"
    assert excinfo.value.status == 400
    assert runner.calls == []


@pytest.mark.parametrize("sha256", [123, None, True, ["a" * 64], {"digest": "a" * 64}])
def test_upgrade_rejects_non_string_sha256(
    runner: FakeRunner, updates_dir: Path, sha256: object
) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(InvalidParamsError):
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", {"artifact_path": str(artifact), "sha256": sha256}
        )


@pytest.mark.parametrize(
    "raw",
    [
        "relative/artifact",
        "../updates/artifact",
        "/var/lib/probe-helper/updates/../updates/probe",
        "/var/lib/probe-helper/updates/probe\n",
        "/var/lib/probe-helper/updates/probe\x00",
    ],
)
def test_upgrade_rejects_bad_artifact_path_shape_before_the_switch(
    runner: FakeRunner, updates_dir: Path, raw: str
) -> None:
    with pytest.raises(PathNotAllowedError) as excinfo:
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", {"artifact_path": raw, "sha256": "a" * 64}
        )
    assert excinfo.value.code == "path_not_allowed"
    assert excinfo.value.status == 400


@pytest.mark.parametrize("raw", [123, None, "", "/var/lib/probe-helper/updates/" + "a" * 5000])
def test_upgrade_rejects_non_string_and_overlong_artifact_path(
    runner: FakeRunner, updates_dir: Path, raw: object
) -> None:
    with pytest.raises(InvalidParamsError):
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", {"artifact_path": raw, "sha256": "a" * 64}
        )


@pytest.mark.parametrize("restart", [1, 0, "true", "false", None, [], {}])
def test_upgrade_restart_must_be_a_boolean(
    runner: FakeRunner, updates_dir: Path, restart: object
) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(InvalidParamsError):
        make_actions(runner, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact, restart=restart)
        )
    assert runner.calls == []


def test_upgrade_rejects_unknown_params(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(InvalidParamsError):
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact, unit="probe.service")
        )
    assert runner.calls == []


def test_upgrade_requires_both_required_params(runner: FakeRunner, updates_dir: Path) -> None:
    actions = make_actions(runner, allow_upgrade=True, updates_dir=updates_dir)
    with pytest.raises(InvalidParamsError):
        actions.invoke("upgrade.probe", {"sha256": "a" * 64})
    with pytest.raises(InvalidParamsError):
        actions.invoke("upgrade.probe", {"artifact_path": str(updates_dir / "x")})


# ---- upgrade.probe：路径与大小（开关打开后） ---------------------------------


def test_upgrade_rejects_a_path_outside_the_updates_dir(
    runner: FakeRunner, updates_dir: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "elsewhere" / ARTIFACT_NAME
    outside.parent.mkdir()
    outside.write_bytes(ARTIFACT_BYTES)
    with pytest.raises(PathNotAllowedError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(outside)
        )
    assert "inside" in excinfo.value.message


def test_upgrade_rejects_a_symlink_that_escapes_the_updates_dir(
    runner: FakeRunner, updates_dir: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.bin"
    outside.write_bytes(ARTIFACT_BYTES)
    escape = updates_dir / "escape.bin"
    escape.symlink_to(outside)
    with pytest.raises(PathNotAllowedError):
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(escape)
        )


def test_upgrade_rejects_a_symlink_inside_the_updates_dir(
    runner: FakeRunner, updates_dir: Path
) -> None:
    artifact = write_artifact(updates_dir)
    alias = updates_dir / "latest.bin"
    alias.symlink_to(artifact)
    with pytest.raises(PathNotAllowedError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(alias)
        )
    assert "symlink" in excinfo.value.message


def test_upgrade_rejects_a_hard_link(runner: FakeRunner, updates_dir: Path) -> None:
    # 硬链接：同一 inode 的第二个名字可以在 updates/ 之外（BFF 可写的目录），
    # 校验过的字节与稍后复制的字节会分叉，也等于绕过 allowlist。
    artifact = write_artifact(updates_dir)
    alias = updates_dir / "alias.bin"
    os.link(artifact, alias)
    with pytest.raises(PathNotAllowedError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(alias)
        )
    assert "hard link" in excinfo.value.message
    assert "st_nlink" in excinfo.value.message


def test_upgrade_rejects_a_hard_link_even_when_the_other_name_is_outside(
    runner: FakeRunner, updates_dir: Path, tmp_path: Path
) -> None:
    # 第二个名字放在 BFF 可写的目录里：内容可被随时改写。
    outside = tmp_path / "bff-writable.bin"
    outside.write_bytes(ARTIFACT_BYTES)
    artifact = updates_dir / ARTIFACT_NAME
    os.link(outside, artifact)
    with pytest.raises(PathNotAllowedError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact)
        )
    assert "hard link" in excinfo.value.message


def test_upgrade_rejects_a_directory(runner: FakeRunner, updates_dir: Path) -> None:
    folder = updates_dir / "artifact.bin"
    folder.mkdir()
    with pytest.raises(PathNotAllowedError):
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(folder)
        )


def test_upgrade_rejects_a_missing_artifact(runner: FakeRunner, updates_dir: Path) -> None:
    missing = updates_dir / "missing.bin"
    with pytest.raises(PathNotAllowedError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(missing)
        )
    assert "does not exist" in excinfo.value.message


def test_upgrade_rejects_the_updates_dir_itself(runner: FakeRunner, updates_dir: Path) -> None:
    with pytest.raises(PathNotAllowedError):
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe",
            {"artifact_path": str(updates_dir), "sha256": "a" * 64},
        )


def test_upgrade_rejects_an_empty_artifact(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir, data=b"")
    with pytest.raises(InvalidParamsError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", {"artifact_path": str(artifact), "sha256": "a" * 64}
        )
    assert "empty" in excinfo.value.message


def test_upgrade_rejects_an_oversized_artifact(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = updates_dir / "huge.bin"
    artifact.write_bytes(b"x")
    os.truncate(artifact, MAX_ARTIFACT_BYTES + 1)
    with pytest.raises(InvalidParamsError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact)
        )
    assert str(MAX_ARTIFACT_BYTES) in excinfo.value.message


def test_upgrade_accepts_an_artifact_at_the_size_limit(
    runner: FakeRunner, updates_dir: Path
) -> None:
    # 稀疏文件：只验证 stat 的大小边界，不真的写 64 MiB。
    artifact = updates_dir / "limit.bin"
    artifact.write_bytes(b"x")
    os.truncate(artifact, MAX_ARTIFACT_BYTES)
    with pytest.raises(UnsupportedError) as excinfo:
        make_actions(runner, allow_upgrade=True, updates_dir=updates_dir).invoke(
            "upgrade.probe", upgrade_params(artifact)
        )
    assert excinfo.value.status == 501


def test_upgrade_size_limit_is_injectable(runner: FakeRunner, updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    with pytest.raises(InvalidParamsError):
        make_actions(
            runner, allow_upgrade=True, updates_dir=updates_dir, max_artifact_bytes=4
        ).invoke("upgrade.probe", upgrade_params(artifact))


# ---- upgrade 校验函数（直接单测，便于锁定契约） -----------------------------


def test_validate_sha256_accepts_only_64_lowercase_hex() -> None:
    assert validate_sha256("0" * 64) == "0" * 64
    assert validate_sha256("f" * 64) == "f" * 64
    for bad in ("a" * 63, "a" * 65, "A" * 64, "z" * 64, ""):
        with pytest.raises(InvalidParamsError):
            validate_sha256(bad)
    with pytest.raises(InvalidParamsError):
        validate_sha256(0)


def test_validate_artifact_shape_only_checks_the_string() -> None:
    raw = "/var/lib/probe-helper/updates/probe.bin"
    assert validate_artifact_shape(raw) == raw
    # 纯内存：文件不存在也不影响形态校验。
    assert validate_artifact_shape(str(Path(UPDATES_DIR) / "missing.bin"))


def test_resolve_artifact_path_requires_the_real_file(updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    real = resolve_artifact_path(str(artifact), base=str(updates_dir))
    assert real == os.path.realpath(artifact)
    assert validate_artifact_size(real) == len(ARTIFACT_BYTES)


def test_resolve_artifact_path_requires_a_single_link(updates_dir: Path) -> None:
    artifact = write_artifact(updates_dir)
    assert os.stat(artifact).st_nlink == 1
    alias = updates_dir / "second-name.bin"
    os.link(artifact, alias)
    assert os.stat(artifact).st_nlink == 2
    with pytest.raises(PathNotAllowedError) as excinfo:
        resolve_artifact_path(str(artifact), base=str(updates_dir))
    assert "hard link" in excinfo.value.message

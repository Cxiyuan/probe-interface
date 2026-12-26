"""配置与 `--check` 契约：合法退出 0（不建 socket），配错退出 2。"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from probe_helper import __version__
from probe_helper.__main__ import describe, main
from probe_helper.configstore import effective_max_content_bytes
from probe_helper.peer import PeerPolicy, resolve_gid, resolve_uid
from probe_helper.settings import (
    CONFIG_DIR,
    CONFIG_TARGET,
    DRAFTS_DIR,
    MAX_ARTIFACT_BYTES,
    PROBE_UNIT,
    RELEASES_DIR,
    REVISIONS_DIR,
    SOCKET_PATH_DEFAULT,
    SYSTEMCTL_BIN,
    UPDATES_DIR,
    UPGRADE_STATE_DIR,
    ConfigError,
    Settings,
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

EXPECTED_ACTIONS = [
    "config.validate",
    "config.validate_content",
    "config.apply",
    "config.revisions",
    "config.rollback",
    "system.restart_probe",
    "version",
    "upgrade.probe",
    "ping",
]


@pytest.fixture
def valid_env(
    monkeypatch: pytest.MonkeyPatch, probe_stub: Path, short_dir: Path
) -> Iterator[str]:
    for name in MANAGED_ENV:
        monkeypatch.delenv(name, raising=False)
    socket_path = str(short_dir / "helper.sock")
    monkeypatch.setenv("HELPER_SOCKET_PATH", socket_path)
    monkeypatch.setenv("HELPER_ALLOWED_UID", str(os.getuid()))
    monkeypatch.setenv("HELPER_ALLOWED_GID", str(os.getgid()))
    monkeypatch.setenv("HELPER_CONFIG_GROUP", str(os.getgid()))
    monkeypatch.setenv("HELPER_PROBE_BIN", str(probe_stub))
    # CI/开发机不是 root：替身二进制由 runner 自己拥有。生产不得设这个开关
    # （helper 以 root 运行时它也是空操作），见 test_probe_bin.py。
    monkeypatch.setenv("HELPER_PROBE_BIN_ALLOW_NONROOT", "1")
    yield socket_path


def test_check_exits_zero_and_reports_summary(
    valid_env: str, probe_stub: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--check"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["service"] == "probe-helper"
    assert payload["phase"] == "T-41"
    assert payload["socket"]["path"] == valid_env
    assert payload["socket"]["mode"] == "0660"
    assert payload["peer"]["allowed_uid"] == os.getuid()
    assert payload["peer"]["allowed_gid"] == os.getgid()
    assert payload["peer"]["allow_root"] is True
    assert payload["probe"]["config_dir"] == CONFIG_DIR
    assert payload["probe"]["unit"] == PROBE_UNIT
    assert payload["actions"] == EXPECTED_ACTIONS
    # upgrade.probe 已登记、参数可校验，但本期固定 501（DESIGN §14）。
    assert payload["unsupported_actions"] == ["upgrade.probe"]
    assert payload["apply_enabled"] is True
    assert payload["restart_enabled"] is False
    assert payload["upgrade_enabled"] is False
    assert payload["versions"]["helper_version"] == __version__
    assert payload["versions"]["probe_bin"] == str(probe_stub)
    # --check 不调用 probe：probe 版本只在 version 动作里查（DESIGN §8）。
    assert payload["versions"]["probe_version"] is None
    assert payload["upgrade"] == {
        "enabled": False,
        "updates_dir": UPDATES_DIR,
        "releases_dir": RELEASES_DIR,
        "max_artifact_bytes": MAX_ARTIFACT_BYTES,
        "target_bin": str(probe_stub),
        "implemented": False,
    }
    assert payload["upgrade"]["updates_dir"] == "/var/lib/probe-helper/updates"
    assert payload["config"]["group"] == str(os.getgid())
    assert payload["config"]["group_gid"] == os.getgid()
    assert payload["config"]["target"] == CONFIG_TARGET == "/xbits/etc/probe.json"
    assert payload["config"]["revisions_dir"] == REVISIONS_DIR
    assert payload["config"]["revisions_dir"] == "/xbits/etc/.revisions"
    assert payload["config"]["drafts_dir"] == DRAFTS_DIR
    assert payload["config"]["keep_revisions"] == 20
    assert payload["config"]["max_content_bytes"] == effective_max_content_bytes(64 * 1024)
    assert payload["limits"]["max_frame_bytes"] == 64 * 1024


def test_check_reports_the_frame_derived_content_limit(
    valid_env: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for frame in (1024, 2048, 64 * 1024, 1024 * 1024):
        monkeypatch.setenv("HELPER_MAX_FRAME_BYTES", str(frame))
        assert main(["--check"]) == 0
        payload = json.loads(capsys.readouterr().out)
        expected = effective_max_content_bytes(frame)
        assert payload["config"]["max_content_bytes"] == expected
        assert payload["limits"]["max_frame_bytes"] == frame
        assert 0 < expected <= frame


def test_check_does_not_create_the_socket(
    valid_env: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--check"]) == 0
    capsys.readouterr()
    assert not os.path.exists(valid_env)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("HELPER_SOCKET_PATH", "relative.sock"),
        ("HELPER_PROBE_BIN", "/nonexistent/probe"),
        ("HELPER_ALLOWED_UID", "probe-helper-no-such-user"),
        ("HELPER_ALLOWED_GID", "probe-helper-no-such-group"),
        ("HELPER_CONFIG_GROUP", "probe-helper-no-such-group"),
        ("HELPER_MAX_FRAME_BYTES", "10"),
        ("HELPER_ALLOW_RESTART", "maybe"),
        ("HELPER_ALLOW_CONFIG_APPLY", "maybe"),
        ("HELPER_ALLOW_UPGRADE", "maybe"),
        ("HELPER_LOG_LEVEL", "TRACE"),
        ("HELPER_REQUEST_TIMEOUT_S", "0"),
    ],
)
def test_check_rejects_bad_configuration(
    valid_env: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
    value: str,
) -> None:
    monkeypatch.setenv(name, value)
    assert main(["--check"]) == 2
    captured = capsys.readouterr()
    assert "error:" in captured.err
    assert captured.out == ""
    assert not os.path.exists(valid_env)


def test_check_rejects_missing_socket_directory(
    valid_env: str,
    monkeypatch: pytest.MonkeyPatch,
    short_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("HELPER_SOCKET_PATH", str(short_dir / "missing" / "helper.sock"))
    assert main(["--check"]) == 2
    assert "socket directory" in capsys.readouterr().err


def test_socket_path_override_beats_env(
    valid_env: str, short_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    override = str(short_dir / "other.sock")
    assert main(["--check", "--socket-path", override]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["socket"]["path"] == override
    assert not os.path.exists(override)


def test_settings_defaults_are_conservative() -> None:
    settings = Settings()
    assert settings.socket_path == SOCKET_PATH_DEFAULT
    assert settings.socket_mode == 0o660
    assert settings.allow_restart is False
    assert settings.allow_config_apply is True
    assert settings.allow_upgrade is False
    assert settings.probe_bin_allow_nonroot is False
    assert settings.config_group == "probe"
    assert settings.config_dir == CONFIG_DIR
    assert settings.max_frame_bytes == 64 * 1024
    assert settings.request_timeout_s == 5.0
    assert settings.subprocess_timeout_s == 10.0


def test_from_env_parses_overrides(monkeypatch: pytest.MonkeyPatch, probe_stub: Path) -> None:
    for name in MANAGED_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HELPER_MAX_FRAME_BYTES", "2048")
    monkeypatch.setenv("HELPER_REQUEST_TIMEOUT_S", "1.5")
    monkeypatch.setenv("HELPER_SUBPROCESS_TIMEOUT_S", "20")
    monkeypatch.setenv("HELPER_ALLOW_ROOT", "0")
    monkeypatch.setenv("HELPER_ALLOW_CONFIG_APPLY", "0")
    monkeypatch.setenv("HELPER_ALLOW_UPGRADE", "1")
    monkeypatch.setenv("HELPER_CONFIG_GROUP", str(os.getgid()))
    monkeypatch.setenv("HELPER_LOG_LEVEL", "debug")
    monkeypatch.setenv("HELPER_PROBE_BIN", str(probe_stub))
    monkeypatch.setenv("HELPER_PROBE_BIN_ALLOW_NONROOT", "1")
    settings = Settings.from_env()
    assert settings.max_frame_bytes == 2048
    assert settings.request_timeout_s == 1.5
    assert settings.subprocess_timeout_s == 20.0
    assert settings.allow_root is False
    assert settings.allow_config_apply is False
    assert settings.allow_upgrade is True
    assert settings.probe_bin_allow_nonroot is True
    assert settings.config_group == str(os.getgid())
    assert settings.log_level == "DEBUG"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("HELPER_ALLOW_RESTART", "2"),
        ("HELPER_ALLOW_CONFIG_APPLY", "2"),
        ("HELPER_ALLOW_UPGRADE", "2"),
        ("HELPER_PROBE_BIN_ALLOW_NONROOT", "maybe"),
        ("HELPER_MAX_FRAME_BYTES", "abc"),
        ("HELPER_MAX_FRAME_BYTES", "1048577"),
        ("HELPER_REQUEST_TIMEOUT_S", "nan"),
        ("HELPER_SUBPROCESS_TIMEOUT_S", "0.1"),
    ],
)
def test_from_env_rejects_invalid_values(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    for managed in MANAGED_ENV:
        monkeypatch.delenv(managed, raising=False)
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError):
        Settings.from_env()


def test_validate_rejects_unknown_config_dir() -> None:
    with pytest.raises(ConfigError):
        Settings(config_dir="/etc").validate()


def test_validate_rejects_overlong_socket_path() -> None:
    settings = Settings(socket_path="/run/" + "a" * 120 + ".sock")
    with pytest.raises(ConfigError):
        settings.validate()


def test_validate_rejects_missing_probe_binary(tmp_path: Path, short_dir: Path) -> None:
    settings = Settings(
        probe_bin=str(tmp_path / "missing-probe"),
        socket_path=str(short_dir / "h.sock"),
    )
    with pytest.raises(ConfigError):
        settings.validate()


def test_validate_rejects_non_executable_probe(tmp_path: Path, short_dir: Path) -> None:
    binary = tmp_path / "probe"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o644)
    settings = Settings(probe_bin=str(binary), socket_path=str(short_dir / "h.sock"))
    with pytest.raises(ConfigError) as excinfo:
        settings.validate()
    assert "not executable" in str(excinfo.value)


def test_validate_checks_systemctl_only_when_restart_is_enabled(
    short_dir: Path, probe_stub: Path
) -> None:
    settings = Settings(
        probe_bin=str(probe_stub),
        probe_bin_allow_nonroot=True,
        socket_path=str(short_dir / "h.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
        config_group=str(os.getgid()),
        allow_restart=True,
    )
    if not os.access(SYSTEMCTL_BIN, os.X_OK):
        with pytest.raises(ConfigError):
            settings.validate()
    else:
        settings.validate()


def test_peer_policy_from_settings(short_dir: Path, probe_stub: Path) -> None:
    settings = Settings(
        probe_bin=str(probe_stub),
        socket_path=str(short_dir / "h.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
        allow_root=False,
    )
    policy = settings.peer_policy()
    assert policy == PeerPolicy(
        allowed_uid=resolve_uid(str(os.getuid())),
        allowed_gid=resolve_gid(str(os.getgid())),
        allow_root=False,
    )


def test_describe_reports_the_config_write_path(short_dir: Path, probe_stub: Path) -> None:
    settings = Settings(
        probe_bin=str(probe_stub),
        socket_path=str(short_dir / "h.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
        config_group=str(os.getgid()),
    )
    payload = describe(settings, settings.peer_policy())
    assert payload["unsupported_actions"] == ["upgrade.probe"]
    assert payload["apply_enabled"] is True
    assert payload["restart_enabled"] is False
    assert payload["upgrade_enabled"] is False
    assert payload["config"]["target"] == CONFIG_TARGET
    assert payload["config"]["revisions_dir"] == REVISIONS_DIR
    assert payload["config"]["group_gid"] == os.getgid()
    assert payload["limits"]["max_frame_bytes"] == 64 * 1024
    assert payload["upgrade"]["updates_dir"] == "/var/lib/probe-helper/updates"
    assert "token" not in json.dumps(payload).lower()


def test_check_reports_the_upgrade_switch(
    valid_env: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HELPER_ALLOW_UPGRADE", "1")
    assert main(["--check"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["upgrade_enabled"] is True
    assert payload["upgrade"]["enabled"] is True
    # 开关打开也只是“参数校验可用”：动作本身仍然是未实现（DESIGN §14）。
    assert payload["upgrade"]["implemented"] is False
    assert payload["unsupported_actions"] == ["upgrade.probe"]


def test_check_reports_the_apply_and_restart_switches_from_env(
    valid_env: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """两个能力开关都从 env 读：`--check` 必须回显**实际**值（默认见上一个用例）。"""

    monkeypatch.setenv("HELPER_ALLOW_CONFIG_APPLY", "0")
    # HELPER_ALLOW_RESTART=1 时 validate() 还要求 systemctl 可执行；CI/开发机未必
    # 有 systemd，这里只把常量指到当前解释器，验证 env → payload 的映射。
    monkeypatch.setattr("probe_helper.settings.SYSTEMCTL_BIN", sys.executable)
    monkeypatch.setenv("HELPER_ALLOW_RESTART", "1")

    assert main(["--check"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["apply_enabled"] is False
    assert payload["restart_enabled"] is True
    # 既有段不受影响：顶层三个开关字段仍同风格。
    assert payload["upgrade_enabled"] is False
    assert payload["upgrade"]["enabled"] is False


def test_describe_tolerates_an_unresolvable_group(short_dir: Path, probe_stub: Path) -> None:
    # describe() 只用于展示：--check 已经在 validate() 阶段拒绝过组名错误，
    # 但直接调用 describe 时不应该炸。
    settings = Settings(
        probe_bin=str(probe_stub),
        socket_path=str(short_dir / "h.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
        config_group="probe-helper-no-such-group",
    )
    payload = describe(settings, settings.peer_policy())
    assert payload["config"]["group_gid"] is None


def test_validate_rejects_an_unresolvable_config_group(short_dir: Path, probe_stub: Path) -> None:
    settings = Settings(
        probe_bin=str(probe_stub),
        probe_bin_allow_nonroot=True,
        socket_path=str(short_dir / "h.sock"),
        allowed_uid_spec=str(os.getuid()),
        allowed_gid_spec=str(os.getgid()),
        config_group="probe-helper-no-such-group",
    )
    with pytest.raises(ConfigError) as excinfo:
        settings.validate()
    assert "HELPER_CONFIG_GROUP" in str(excinfo.value)


@pytest.mark.skipif(
    os.path.exists(DRAFTS_DIR), reason="runtime directory already exists on this host"
)
def test_check_does_not_create_runtime_dirs(
    valid_env: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--check"]) == 0
    capsys.readouterr()
    assert not os.path.exists(DRAFTS_DIR)


@pytest.mark.skipif(
    os.path.exists(UPGRADE_STATE_DIR), reason="upgrade directory already exists on this host"
)
def test_check_does_not_create_the_upgrade_dirs(
    valid_env: str, capsys: pytest.CaptureFixture[str]
) -> None:
    # --check 只报告目录常量，绝不创建升级目录（DESIGN §8/§14）。
    assert main(["--check"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["upgrade"]["updates_dir"] == UPDATES_DIR
    assert not os.path.exists(UPGRADE_STATE_DIR)

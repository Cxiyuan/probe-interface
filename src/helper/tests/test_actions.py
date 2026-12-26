"""动作白名单：参数封闭、argv 常量、无 shell、开关与退出码映射。"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from probe_helper.actions import (
    REGISTRY,
    SPECS,
    Actions,
    ActionSpec,
    InvalidContentError,
    InvalidParamsError,
    PathNotAllowedError,
    UnknownActionError,
    UnsupportedError,
    UpstreamFailedError,
    UpstreamTimeoutError,
    run_command,
    subprocess_env,
    tail_text,
)
from probe_helper.configstore import effective_max_content_bytes, sha256_hex
from probe_helper.proc import redact_first_line, redact_secrets, redact_tail
from probe_helper.settings import PROBE_UNIT, SYSTEMCTL_BIN
from tests.conftest import FakeRunner, SequencedRunner

# conftest 的 ``config_dir`` 夹具初始化内容（作为“上一个 revision”）。
CONFIG_SEED = b'{"capture":{"interface":"any"}}\n'
COPIED_CONFIG = b'{"capture":{"interface":"eth0"}}\n'


def make_actions(
    config_dir: Path,
    runner: FakeRunner,
    *,
    allow_restart: bool = False,
    timeout: float = 10.0,
) -> Actions:
    return Actions(
        probe_bin="/opt/probe/bin/probe",
        allow_restart=allow_restart,
        config_dir=str(config_dir),
        subprocess_timeout_s=timeout,
        runner=runner,
    )


def make_store_actions(
    config_dir: Path,
    runner: FakeRunner,
    tmp_path: Path,
    **overrides: Any,
) -> Actions:
    """带临时写路径的 Actions：正式目标指到 tmp 的 ``probe.json``。"""

    options: dict[str, Any] = {
        "probe_bin": "/opt/probe/bin/probe",
        "config_dir": str(config_dir),
        "config_target": str(config_dir / "probe.json"),
        "revisions_dir": str(config_dir / ".revisions"),
        "drafts_dir": str(tmp_path / "run" / "drafts"),
        "lock_path": str(tmp_path / "run" / "apply.lock"),
        "runner": runner,
    }
    options.update(overrides)
    return Actions(**options)


def test_registry_is_exactly_the_whitelist() -> None:
    assert [spec.name for spec in SPECS] == [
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
    assert set(REGISTRY) == {spec.name for spec in SPECS}
    # upgrade.probe 已登记但本期固定 501（DESIGN §14）：--check 会列进 unsupported_actions。
    assert [spec.name for spec in SPECS if not spec.implemented] == ["upgrade.probe"]
    # 可选参数必须属于闭集合；required 才是真正的必填项。
    for spec in SPECS:
        assert spec.optional <= spec.params
    assert REGISTRY["config.apply"].required == frozenset({"content"})
    assert REGISTRY["config.apply"].optional == frozenset({"expected_revision", "restart"})
    assert REGISTRY["config.rollback"].required == frozenset({"revision"})
    assert REGISTRY["config.revisions"].required == frozenset()
    assert REGISTRY["version"].required == frozenset()
    assert REGISTRY["upgrade.probe"].required == frozenset({"artifact_path", "sha256"})
    assert REGISTRY["upgrade.probe"].optional == frozenset({"restart"})


@pytest.mark.parametrize(
    "action",
    ["", "Ping", "ping ", "config.validate2", "config.*", "system.restart", "shell"],
)
def test_unknown_actions_are_rejected(config_dir: Path, runner: FakeRunner, action: str) -> None:
    actions = make_actions(config_dir, runner)
    with pytest.raises(UnknownActionError) as excinfo:
        actions.invoke(action, {})
    assert excinfo.value.status == 404
    assert runner.calls == []


@pytest.mark.parametrize("implemented", [True, False], ids=["implemented", "reserved"])
def test_registered_but_undispatched_action_is_default_denied(
    config_dir: Path,
    runner: FakeRunner,
    monkeypatch: pytest.MonkeyPatch,
    implemented: bool,
) -> None:
    """登记了但分派链没覆盖：默认拒绝，绝不兜底调用 systemctl restart。

    ``implemented`` 只是 ``--check`` 的展示字段（QA S3）：无论真假，都只能落到
    “没有分派分支”这条默认拒绝上，不能因为它而提前 501 或跳过参数校验。
    """

    monkeypatch.setitem(
        REGISTRY,
        "config.future",
        ActionSpec(
            name="config.future",
            params=frozenset(),
            implemented=implemented,
            description="reserved for a later phase",
        ),
    )
    actions = make_actions(config_dir, runner, allow_restart=True)
    with pytest.raises(UnsupportedError) as excinfo:
        actions.invoke("config.future", {})
    assert excinfo.value.code == "unsupported"
    assert excinfo.value.status == 501
    assert "no dispatch branch" in excinfo.value.message
    assert runner.calls == []


def test_ping_has_no_subprocess(config_dir: Path, runner: FakeRunner) -> None:
    result = make_actions(config_dir, runner).invoke("ping", {})
    assert result["pong"] is True
    assert result["service"] == "probe-helper"
    assert "version" in result
    assert runner.calls == []


def test_config_apply_is_disabled_by_the_switch(config_dir: Path, runner: FakeRunner, tmp_path: Path) -> None:
    actions = make_store_actions(config_dir, runner, tmp_path, allow_config_apply=False)
    for action, params in (
        ("config.apply", {"content": "{}"}),
        ("config.rollback", {"revision": "a" * 64}),
    ):
        with pytest.raises(UnsupportedError) as excinfo:
            actions.invoke(action, params)
        assert excinfo.value.code == "unsupported"
        assert excinfo.value.status == 501
    assert runner.calls == []
    assert (config_dir / "probe.json").read_bytes() == CONFIG_SEED


def test_config_validate_uses_fixed_argv(config_dir: Path, runner: FakeRunner) -> None:
    target = config_dir / "probe.json"
    result = make_actions(config_dir, runner).invoke("config.validate", {"path": str(target)})
    assert runner.last_argv == ["/opt/probe/bin/probe", "--check-config", os.path.realpath(target)]
    assert runner.calls[0].timeout == 10.0
    assert result["path"] == os.path.realpath(target)
    assert result["exit_code"] == 0
    assert result["valid"] is True
    assert result["stderr_tail"] == ""


def test_config_validate_exit_2_is_a_normal_result(config_dir: Path) -> None:
    runner = FakeRunner(returncode=2, stderr=b'{"error":"bad config"}')
    result = make_actions(config_dir, runner).invoke(
        "config.validate", {"path": str(config_dir / "probe.json")}
    )
    assert result["exit_code"] == 2
    assert result["valid"] is False
    assert "bad config" in result["stderr_tail"]


def test_config_validate_masks_secret_lines(config_dir: Path) -> None:
    stderr = (
        b'{"error":"api_key=abc123 is invalid"}\n'
        b"token: token-value\n"
        b"a normal detail line\n"
    )
    runner = FakeRunner(returncode=2, stderr=stderr)
    result = make_actions(config_dir, runner).invoke(
        "config.validate", {"path": str(config_dir / "probe.json")}
    )
    tail = result["stderr_tail"]
    assert "abc123" not in tail
    assert "token-value" not in tail
    assert "a normal detail line" in tail
    assert tail.count("[redacted") == 2


def test_config_validate_unexpected_exit_raises_upstream_failed(config_dir: Path) -> None:
    runner = FakeRunner(returncode=1, stderr=b"boom")
    with pytest.raises(UpstreamFailedError) as excinfo:
        make_actions(config_dir, runner).invoke(
            "config.validate", {"path": str(config_dir / "probe.json")}
        )
    assert excinfo.value.code == "upstream_failed"
    assert excinfo.value.status == 502
    assert "boom" in str(excinfo.value)


def test_config_validate_timeout_raises_upstream_timeout(config_dir: Path) -> None:
    runner = FakeRunner(raises=subprocess.TimeoutExpired(cmd="probe", timeout=10))
    with pytest.raises(UpstreamTimeoutError) as excinfo:
        make_actions(config_dir, runner).invoke(
            "config.validate", {"path": str(config_dir / "probe.json")}
        )
    assert excinfo.value.code == "upstream_timeout"
    assert excinfo.value.status == 504


def test_config_validate_missing_binary_raises_upstream_failed(config_dir: Path) -> None:
    runner = FakeRunner(raises=FileNotFoundError(2, "No such file or directory"))
    with pytest.raises(UpstreamFailedError):
        make_actions(config_dir, runner).invoke(
            "config.validate", {"path": str(config_dir / "probe.json")}
        )


def test_config_validate_rejects_path_outside_base(config_dir: Path, runner: FakeRunner) -> None:
    with pytest.raises(PathNotAllowedError):
        make_actions(config_dir, runner).invoke("config.validate", {"path": "/etc/hostname.json"})
    assert runner.calls == []


def test_missing_and_extra_params_are_rejected(config_dir: Path, runner: FakeRunner) -> None:
    actions = make_actions(config_dir, runner)
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.validate", {})
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.validate", {"path": "x", "extra": "y"})
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.validate_content", {})
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.validate_content", {"content": "{}", "path": "/x.json"})
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.apply", {"content": "{}", "path": "/xbits/etc/probe.json"})
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.apply", {"content": "{}", "expected_revision": "a" * 64, "unit": "x"})
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.revisions", {"path": "/xbits/etc/probe.json"})
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.rollback", {"restart": True})
    with pytest.raises(InvalidParamsError):
        actions.invoke("ping", {"verbose": True})
    with pytest.raises(InvalidParamsError):
        actions.invoke("system.restart_probe", {"unit": "probe.service"})
    with pytest.raises(InvalidParamsError):
        actions.invoke("version", {"probe_bin": "/bin/true"})
    with pytest.raises(InvalidParamsError):
        actions.invoke("upgrade.probe", {"artifact_path": "/x", "sha256": "a" * 64, "unit": "x"})
    with pytest.raises(InvalidParamsError):
        actions.invoke("upgrade.probe", {"sha256": "a" * 64})
    assert runner.calls == []


def test_restart_is_disabled_by_default(config_dir: Path, runner: FakeRunner) -> None:
    with pytest.raises(UnsupportedError) as excinfo:
        make_actions(config_dir, runner).invoke("system.restart_probe", {})
    assert excinfo.value.code == "unsupported"
    assert excinfo.value.status == 501
    assert runner.calls == []


def test_restart_uses_fixed_command_when_enabled(config_dir: Path) -> None:
    runner = FakeRunner()
    result = make_actions(config_dir, runner, allow_restart=True).invoke(
        "system.restart_probe", {}
    )
    assert runner.last_argv == [SYSTEMCTL_BIN, "restart", PROBE_UNIT]
    assert SYSTEMCTL_BIN == "/usr/bin/systemctl"
    assert result == {"unit": "probe.service", "exit_code": 0, "stderr_tail": ""}


def test_restart_failure_is_reported(config_dir: Path) -> None:
    runner = FakeRunner(returncode=5, stderr=b"Job failed")
    with pytest.raises(UpstreamFailedError) as excinfo:
        make_actions(config_dir, runner, allow_restart=True).invoke("system.restart_probe", {})
    assert excinfo.value.status == 502
    assert "Job failed" in str(excinfo.value)


def test_stderr_tail_is_truncated(config_dir: Path) -> None:
    runner = FakeRunner(returncode=2, stderr=b"e" * 10_000)
    result = make_actions(config_dir, runner).invoke(
        "config.validate", {"path": str(config_dir / "probe.json")}
    )
    assert len(result["stderr_tail"]) == 4096
    assert result["stderr_tail"] == "e" * 4096


def test_stderr_tail_redacts_before_truncating(config_dir: Path) -> None:
    # 先 tail_text 会把这一行从中间切开：行首的 PROBE_API_TOKEN 关键词没了，掩码
    # 匹配不到整行，5000 字节的密钥就原样回给 BFF。必须先按行脱敏再截断。
    secret = "s" * 5000
    runner = FakeRunner(returncode=2, stderr=b"PROBE_API_TOKEN=" + secret.encode() + b"\n")
    result = make_actions(config_dir, runner).invoke(
        "config.validate", {"path": str(config_dir / "probe.json")}
    )
    tail = result["stderr_tail"]
    assert "s" * 200 not in tail
    assert secret not in tail
    assert "[redacted" in tail
    assert len(tail) <= 4096


def test_stderr_tail_keeps_a_cut_marker_at_the_start(config_dir: Path) -> None:
    # 脱敏后再截断，最多把 [redacted: ...] 标记切开，不会露出密钥本体。
    runner = FakeRunner(
        returncode=2,
        stderr=b"normal line\n" + b"x" * 4000 + b"\nPROBE_API_TOKEN=deadbeef\n",
    )
    tail = make_actions(config_dir, runner).invoke(
        "config.validate", {"path": str(config_dir / "probe.json")}
    )["stderr_tail"]
    assert "deadbeef" not in tail
    assert len(tail) <= 4096


def test_tail_text_handles_invalid_utf8() -> None:
    assert tail_text(b"\xff\xfeok") == "\ufffd\ufffdok"
    assert tail_text(b"abcdef", limit=3) == "def"


def test_redact_tail_masks_a_secret_line_cut_by_truncation() -> None:
    # 回归点（S3）：截断切断 token 行时，先截断再脱敏会漏掩码。
    secret = "s" * 5000
    redacted = redact_tail(b"PROBE_API_TOKEN=" + secret.encode() + b"\n")
    assert secret not in redacted
    assert "s" * 200 not in redacted
    assert redacted.startswith("[redacted")
    assert len(redacted) <= 4096


def test_redact_tail_keeps_short_output_and_masks_several_lines() -> None:
    raw = b"token=abc\nplain detail\nsecret: def\n"
    redacted = redact_tail(raw)
    assert "abc" not in redacted
    assert "def" not in redacted
    assert "plain detail" in redacted
    assert redacted.count("[redacted") == 2
    # 短输出不被截断，行数与换行保留（BFF 能定位第几行）。
    assert redacted.count("\n") == raw.count(b"\n")


def test_redact_tail_truncates_only_after_redaction() -> None:
    raw = b"a" * 10_000
    assert redact_tail(raw) == "a" * 4096
    assert redact_tail(raw, limit=100) == "a" * 100


def test_redact_first_line_masks_before_truncating() -> None:
    # 版本串：先截 200 字符会把行尾的 token 关键词切掉，前面的密钥片段就漏了。
    payload = b"v" * 300 + b" PROBE_API_TOKEN=deadbeef" + b"\n"
    line = redact_first_line(payload, limit=200)
    assert line.startswith("[redacted")
    assert "deadbeef" not in line
    assert len(line) <= 200


def test_redact_first_line_keeps_a_clean_first_line() -> None:
    payload = b"\nprobe 1.0.0\nPROBE_API_TOKEN=deadbeef\n"
    assert redact_first_line(payload, limit=200) == "probe 1.0.0"
    assert redact_first_line(b"", limit=200) == ""


@pytest.mark.parametrize(
    "line",
    [
        "PROBE_API_TOKEN=abc",
        "client_secret: abc",
        "PASSWORD=hunter2",
        "passwd=hunter2",
        "api_key=abc",
        "api-key=abc",
        "API-KEY=abc",
        "upstream said token expired",
        # QA P3：凭证类关键词扩展到请求头/会话/身份。
        "Authorization: Bearer abc",
        "authorization: Basic dXNlcjpwYXNz",
        "Bearer abc.def.ghi",
        "Cookie: PROBE_SESSION=abc",
        "Set-Cookie: session=abc",
        "credential=abc",
        "session_id=abc",
    ],
)
def test_redact_secrets_masks_matching_lines(line: str) -> None:
    redacted = redact_secrets(f"before\n{line}\nafter\n")
    assert redacted.startswith("before\n")
    assert redacted.endswith("after\n")
    assert line not in redacted
    assert "[redacted" in redacted


def test_redact_secrets_keeps_plain_probe_output() -> None:
    text = "probe: 12 packets dropped\nauth ok\ninterface eth0 up\n"
    assert redact_secrets(text) == text


def test_redact_secrets_keeps_line_count_and_empty_text() -> None:
    assert redact_secrets("") == ""
    text = "token=a\nplain\nsecret=b"
    redacted = redact_secrets(text)
    assert redacted.count("\n") == text.count("\n")
    assert "plain" in redacted


def test_subprocess_env_only_passes_allowlisted_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROBE_API_TOKEN", "token-value")
    monkeypatch.setenv("HOME", "/root")
    monkeypatch.setenv("HELPER_SECRET", "must-not-leak")
    env = subprocess_env()
    assert env["PROBE_API_TOKEN"] == "token-value"
    assert "HOME" not in env
    assert "HELPER_SECRET" not in env
    assert env["PATH"].startswith("/usr/local/sbin:")


def test_run_command_does_not_use_a_shell() -> None:
    # 空参数里的元字符必须原样成为 argv 的一部分，不能被 shell 解释。
    completed = run_command(
        [sys.executable, "-c", "import sys; print(sys.argv[1])", "$(id); rm -rf /"],
        timeout=30,
    )
    assert completed.returncode == 0
    assert completed.stdout.strip() == b"$(id); rm -rf /"


def test_run_command_rejects_nul_bytes() -> None:
    with pytest.raises(ValueError):
        run_command([sys.executable, "-c", "print(1)\x00"], timeout=5)


# ---- config.validate_content / config.apply / revisions / rollback ----------


def test_config_validate_content_returns_only_contract_fields(
    config_dir: Path, runner: FakeRunner, tmp_path: Path
) -> None:
    actions = make_store_actions(config_dir, runner, tmp_path)
    result = actions.invoke("config.validate_content", {"content": '{"a":1}\n'})
    assert set(result) == {"valid", "exit_code", "stderr_tail"}
    assert result["valid"] is True
    assert runner.last_argv[1] == "--check-config"
    # 正式文件不参与校验，也不会被改动
    assert (config_dir / "probe.json").read_bytes() == CONFIG_SEED


def test_config_validate_content_limit_follows_the_frame_limit(
    config_dir: Path, runner: FakeRunner, tmp_path: Path
) -> None:
    actions = make_store_actions(config_dir, runner, tmp_path, max_frame_bytes=2048)
    limit = effective_max_content_bytes(2048)
    assert actions.invoke("config.validate_content", {"content": "x" * limit})["valid"] is True
    with pytest.raises(InvalidContentError) as excinfo:
        actions.invoke("config.validate_content", {"content": "x" * (limit + 1)})
    assert str(limit) in excinfo.value.message


def test_config_apply_writes_only_the_fixed_target(
    config_dir: Path, runner: FakeRunner, tmp_path: Path
) -> None:
    actions = make_store_actions(config_dir, runner, tmp_path)
    result = actions.invoke("config.apply", {"content": COPIED_CONFIG.decode()})

    assert result["path"] == str(config_dir / "probe.json")
    assert result["revision"] == sha256_hex(COPIED_CONFIG)
    assert result["previous_revision"] == sha256_hex(CONFIG_SEED)
    assert result["restarted"] is False
    assert (config_dir / "probe.json").read_bytes() == COPIED_CONFIG
    assert runner.last_argv[1] == "--check-config"


def test_config_apply_accepts_optional_params(
    config_dir: Path, runner: FakeRunner, tmp_path: Path
) -> None:
    actions = make_store_actions(config_dir, runner, tmp_path)
    result = actions.invoke(
        "config.apply",
        {"content": COPIED_CONFIG.decode(), "expected_revision": sha256_hex(CONFIG_SEED)},
    )
    assert result["previous_revision"] == sha256_hex(CONFIG_SEED)


def test_config_apply_restart_requested_without_the_restart_switch(
    config_dir: Path, runner: FakeRunner, tmp_path: Path
) -> None:
    actions = make_store_actions(config_dir, runner, tmp_path)
    result = actions.invoke("config.apply", {"content": COPIED_CONFIG.decode(), "restart": True})
    assert result["restarted"] is False
    # 开关关闭时完全不会产生 systemctl 调用
    assert [call.argv[0] for call in runner.calls] == ["/opt/probe/bin/probe"]


def test_config_apply_restart_when_enabled(config_dir: Path, tmp_path: Path) -> None:
    runner = FakeRunner()
    actions = make_store_actions(config_dir, runner, tmp_path, allow_restart=True)
    result = actions.invoke("config.apply", {"content": COPIED_CONFIG.decode(), "restart": True})
    assert result["restarted"] is True
    assert runner.last_argv == [SYSTEMCTL_BIN, "restart", PROBE_UNIT]


def test_config_apply_restart_failure_reports_the_applied_revision(
    config_dir: Path, tmp_path: Path
) -> None:
    runner = SequencedRunner([0, 5], stderr=b"Job failed")
    actions = make_store_actions(config_dir, runner, tmp_path, allow_restart=True)
    with pytest.raises(UpstreamFailedError) as excinfo:
        actions.invoke("config.apply", {"content": COPIED_CONFIG.decode(), "restart": True})

    assert excinfo.value.status == 502
    assert "Job failed" in excinfo.value.message
    assert sha256_hex(COPIED_CONFIG) in excinfo.value.message
    # 配置已经落盘：错误信息必须说清楚，BFF 不能当成“没写”
    assert (config_dir / "probe.json").read_bytes() == COPIED_CONFIG


@pytest.mark.parametrize("restart", [1, 0, "true", None, [], {}])
def test_restart_flag_must_be_a_boolean(
    config_dir: Path, runner: FakeRunner, tmp_path: Path, restart: object
) -> None:
    actions = make_store_actions(config_dir, runner, tmp_path)
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.apply", {"content": "{}", "restart": restart})
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.rollback", {"revision": "a" * 64, "restart": restart})
    assert runner.calls == []


def test_config_revisions_needs_no_params(
    config_dir: Path, runner: FakeRunner, tmp_path: Path
) -> None:
    actions = make_store_actions(config_dir, runner, tmp_path)
    payload = actions.invoke("config.revisions", {})
    assert payload == {"revisions": [], "active": sha256_hex(CONFIG_SEED)}
    assert runner.calls == []


def test_config_rollback_requires_a_revision(
    config_dir: Path, runner: FakeRunner, tmp_path: Path
) -> None:
    actions = make_store_actions(config_dir, runner, tmp_path)
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.rollback", {})
    with pytest.raises(InvalidParamsError):
        actions.invoke("config.rollback", {"revision": "a" * 63})
    assert runner.calls == []
    assert (config_dir / "probe.json").read_bytes() == CONFIG_SEED


def test_config_rollback_reapplies_the_backup(
    config_dir: Path, runner: FakeRunner, tmp_path: Path
) -> None:
    actions = make_store_actions(config_dir, runner, tmp_path)
    applied = actions.invoke("config.apply", {"content": COPIED_CONFIG.decode()})
    result = actions.invoke("config.rollback", {"revision": applied["previous_revision"]})

    assert result["rolled_back_from"] == applied["previous_revision"]
    assert result["revision"] == sha256_hex(CONFIG_SEED)
    assert result["restarted"] is False
    assert (config_dir / "probe.json").read_bytes() == CONFIG_SEED

"""部署产物的静态守卫（QA S1/S2/S3）：升级 drop-in、主单元写权限、allowlist/目录权限文档。

这些用例不需要 root、不需要 systemd：只断言“随仓库发布的文件”与“验收脚本/清单”
里存在正确的约束。真机上的 `systemctl show` 由 `deploy/verify-helper.sh` 验收；
脚本里纯函数的比较逻辑由 `verify-helper.sh --self-test` 覆盖（CI 也跑）。
"""

from __future__ import annotations

import re
from pathlib import Path

DEPLOY_DIR = Path(__file__).resolve().parents[1] / "deploy"
HELPER_DIR = DEPLOY_DIR.parent
REPO_ROOT = HELPER_DIR.parents[1]
UNIT = DEPLOY_DIR / "probe-helper.service"
DROPIN = DEPLOY_DIR / "probe-helper-upgrade.conf"
VERIFY = DEPLOY_DIR / "verify-helper.sh"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "helper.yml"
ACCEPTANCE = HELPER_DIR / "ACCEPTANCE.md"
DESIGN = HELPER_DIR / "DESIGN.md"

PROBE_BIN_DIR = "/usr/local/bin"
STATE_DIR = "/var/lib/probe-helper"
RELEASES_DIR = f"{STATE_DIR}/releases"
UPDATES_DIR = f"{STATE_DIR}/updates"
DROPIN_INSTALL_PATH = (
    "/etc/systemd/system/probe-helper.service.d/10-probe-helper-upgrade.conf"
)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def active_lines(text: str) -> list[str]:
    """去掉空行与注释（`#`/`;`）后的配置行。"""

    lines: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped[0] in "#;":
            continue
        lines.append(stripped)
    return lines


def readwrite_paths(text: str) -> list[list[str]]:
    """取出所有生效 `ReadWritePaths=` 行的路径 token（原始写法，不做归一化）。"""

    values: list[list[str]] = []
    for line in active_lines(text):
        if not line.startswith("ReadWritePaths="):
            continue
        values.append(line.split("=", 1)[1].split())
    return values


def all_readwrite_tokens(text: str) -> set[str]:
    return {token for group in readwrite_paths(text) for token in group}


# ---- S1：升级 drop-in vs 主单元 ------------------------------------------------


def test_upgrade_dropin_widens_both_the_probe_bin_dir_and_releases() -> None:
    # 启用升级时必须安装的 drop-in：probe_bin 同目录（os.replace 同盘）+
    # releases（DESIGN §14.4 第 2 步备份旧二进制），别的一条都不加。
    assert DROPIN.is_file()
    lines = active_lines(read(DROPIN))
    assert lines == ["[Service]", f"ReadWritePaths={PROBE_BIN_DIR} {RELEASES_DIR}"]
    assert readwrite_paths(read(DROPIN)) == [[PROBE_BIN_DIR, RELEASES_DIR]]


def test_upgrade_dropin_never_grants_the_whole_state_dir() -> None:
    # 父目录里是 updates/allowlist.json（信任根）：放开整目录就等于让 helper 改写
    # “允许升级到哪些 sha256”，升级校验自我作废。
    text = read(DROPIN)
    tokens = all_readwrite_tokens(text)
    assert STATE_DIR not in tokens
    assert UPDATES_DIR not in tokens
    # 注释必须解释“为什么不放开父目录”，避免后来者顺手加上。
    assert STATE_DIR in text
    assert "allowlist.json" in text


def test_dropin_documents_the_install_path_and_missing_dir_semantics() -> None:
    text = read(DROPIN)
    assert DROPIN_INSTALL_PATH in text
    # ReadWritePaths 里的路径必须存在（systemd 会因缺失拒绝启动；不用 '-' 前缀掩盖）。
    assert "必须存在" in text
    assert "EROFS" in text


def test_main_unit_never_grants_write_access_to_upgrade_paths() -> None:
    # 默认部署不加写权限：主单元的 ReadWritePaths 只有配置与 runtime 目录。
    text = read(UNIT)
    paths = readwrite_paths(text)
    assert paths == [["/xbits/etc", "/run"]]
    tokens = all_readwrite_tokens(text)
    assert PROBE_BIN_DIR not in tokens
    assert RELEASES_DIR not in tokens
    assert STATE_DIR not in tokens
    # 注释必须指向 drop-in，避免后来者直接把权限加回主单元。
    assert "probe-helper-upgrade.conf" in text
    assert "allowlist.json" in text


def test_verify_script_reads_unit_files_instead_of_trusting_check_output() -> None:
    script = read(VERIFY)
    # 旧实现按 --check 的 upgrade_enabled 门控：helper 缺失时整段 SKIP。
    assert not re.search(r'if \[ "\$UPGRADE_ENABLED" != "true" \]', script)
    # 新实现：env 文件 + systemd Environment + --check 三处文件事实，任一为真就硬检查。
    assert "env_file_value HELPER_ALLOW_UPGRADE" in script
    assert "HELPER_ALLOW_UPGRADE=" in script
    assert "upgrade_checks_required" in script
    # drop-in 路径与文件名固定，按文件直读判 ReadWritePaths。
    assert "10-probe-helper-upgrade.conf" in script
    assert DROPIN_INSTALL_PATH in script
    assert "file_rw_value" in script
    # 两个路径都要检查，且生效值（systemctl show）也要检查。
    assert 'show_prop "$UNIT" ReadWritePaths' in script
    assert "RELEASES_DIR_PROTOCOL" in script


def test_verify_script_normalizes_readwrite_path_variants() -> None:
    # systemd 等价写法（'-' 前缀 / 尾随 '/' / 重复 '//'）不能让精确 token 比较绕过。
    script = read(VERIFY)
    assert "normalize_path_token()" in script
    assert "rw_has_path()" in script
    assert "assert_readwrite_paths()" in script
    # '-' 前缀与尾随斜杠都要显式处理。
    assert 'token=${token#-}' in script
    assert re.search(r'while \[ "\$\{#token\}" -gt 1 \]', script)
    # 归一化后仍要求“不多不少”：缺一个 -> FAIL，多一个 -> FAIL。
    assert "ReadWritePaths 缺少" in script
    assert "ReadWritePaths 多出" in script
    # 自检把变体写成断言，CI 直接跑。
    assert "--self-test" in script
    assert "run_self_test()" in script
    assert "'-/usr/local/bin'" in script
    assert "'/usr/local/bin/'" in script


def test_verify_script_rejects_the_whole_state_dir_in_readwrite_paths() -> None:
    script = read(VERIFY)
    assert "state_dir_conflict()" in script
    assert "assert_trust_root_not_writable()" in script
    assert "RELEASES_DIR_PROTOCOL" in script
    assert "UPDATES_DIR_PROTOCOL" in script
    # 自检里必须有“整目录 -> 冲突”“releases -> 不冲突”的正负例。
    assert f"{STATE_DIR}|yes" in script
    assert f"{RELEASES_DIR}|no" in script


def test_verify_script_checks_the_state_dirs_and_the_trust_root() -> None:
    script = read(VERIFY)
    assert "check_upgrade_state_dirs()" in script
    assert 'section "a2.' in script
    # 父目录 / releases / updates 都是 0700 root，allowlist 是 0600 root。
    assert 'assert_path_perms "$STATE_DIR" 700 0 0' in script
    assert 'assert_path_perms "$RELEASES_DIR_PROTOCOL" 700 0 0' in script
    assert 'assert_path_perms "$UPDATES_DIR_PROTOCOL" 700 0 0' in script
    assert 'ALLOWLIST_NAME" 600 0 0' in script
    # 符号链接不算“权限对了”。
    assert '[ -L "$path" ]' in script
    # 缺失/不符按启用状态给 FAIL 或 SKIP/WARN 的明确说明。
    assert "启用升级时必须由部署创建" in script
    assert "升级未启用" in script


def test_verify_script_reads_merged_hardening_properties() -> None:
    # 旧实现只查 8 项，NoNewPrivileges 只看主 unit 文件：drop-in 写空值/更宽的值
    # 时仍然全 PASS。现在一律读 systemctl show 的合并后生效值。
    script = read(VERIFY)
    assert "assert_effective_hardening()" in script
    assert "hardening_effective_table()" in script
    assert "hardening_bool_verdict()" in script
    assert "hardening_set_verdict()" in script
    assert "hardening_contains_verdict()" in script
    assert "check_dropin_hardening_resets()" in script
    # 生效值来自 systemctl show（合并主单元 + 所有 drop-in），不是文件 grep。
    assert 'show_prop "$UNIT" "$prop"' in script
    assert "systemctl show" in script
    # 覆盖旧实现完全没看的项。
    assert "NoNewPrivileges|yes" in script
    assert "PrivateTmp|yes" in script
    assert "PrivateDevices|yes" in script
    assert "ProtectHome|yes" in script
    assert "ProtectSystem|strict" in script
    assert "RestrictAddressFamilies|AF_UNIX" in script
    assert "CapabilityBoundingSet|CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER" in script
    assert "SystemCallFilter|@system-service" in script
    assert "UMask|0077" in script
    # 缺失/放宽都必须 FAIL，而不是空值当默认通过。
    assert "缺失/为空" in script
    assert "被放宽" in script
    # 自检把判定写成断言（CI 直接跑 --self-test）。
    assert "加固：布尔空值 → missing" in script
    assert "加固：能力多授权 → relaxed" in script


def test_verify_script_creates_a_private_backup_dir() -> None:
    # QA P1：/var/tmp 公共目录里的固定名字可被符号链接劫持；旧的
    # `mkdir -p /var/tmp/probe-helper-accept` + 不校验属主已被删除。
    script = read(VERIFY)
    assert "create_backup_dir()" in script
    assert "private_dir_ok()" in script
    assert "path_under_roots()" in script
    assert "resolve_backup_roots()" in script
    assert "BACKUP_ALLOWED_ROOTS" in script
    assert "mktemp -d" in script
    assert "realpath -e" in script
    # 旧的固定路径不再被当作默认备份根。
    assert "VERIFY_BACKUP_ROOT:-/var/tmp/probe-helper-accept" not in script
    assert "backup_root=" not in script
    # 自检必须有符号链接负例（否则只能靠真机 root 验收才能发现回归）。
    assert "备份目录：符号链接负例被拒" in script
    assert "备份根白名单：/xbits 下被拒" in script


def test_verify_script_never_bypasses_the_helper_for_restarts() -> None:
    # QA P1：旧实现在 helper 报 unsupported / 开关关闭时自己 systemctl restart
    # 然后 PASS；那验的是“脚本能重启”，不是“helper 能在加固下重启”。
    script = read(VERIFY)
    assert 'systemctl restart "$PROBE_UNIT"' not in script
    assert "restart_verdict()" in script
    assert "restart：helper ok=true → pass" in script
    assert "restart：开关关闭 → skip" in script
    assert "restart：helper unsupported → skip" in script


def test_verify_script_requires_the_helper_by_default() -> None:
    # QA P2：默认 helper 缺失只 warn 就跳过 --check，等于“装错也能验收通过”。
    script = read(VERIFY)
    assert "--skip-helper-check" in script
    assert "SKIP_HELPER_CHECK" in script
    assert "HELPER_CHECK_RAN" in script
    assert "helper 可执行文件不存在或不可执行" in script
    assert "跳过 --check 自检，使用回退期望值" not in script


def test_verify_script_pins_the_helper_bin_and_the_config_target() -> None:
    # QA S2/S3：不再从 PATH 里找 probe-helper（那可能和 systemd 启动的不是同一个）；
    # helper --check 的 config.target 与 systemd 的 ExecStart 必须与脚本自己验的
    # 二进制/配置对上，否则整份验收验的是别的东西。
    script = read(VERIFY)
    assert 'value=$(command -v probe-helper' not in script
    assert "exec_start_path()" in script
    assert "helper_path_verdict()" in script
    assert "config_target_verdict()" in script
    assert "canonical_path()" in script
    assert 'show_prop "$UNIT" ExecStart' in script
    assert "config.target 与 --config 指向同一个文件" in script
    assert 'same_path "$HELPER_TARGET" "$CONFIG_PATH"' in script
    # 自检必须把两条比较写成纯函数断言（CI 跑 --self-test）。
    assert "config.target：空值 → missing" in script
    assert "config.target：不同文件 → mismatch" in script
    assert "ExecStart：取 path= 字段" in script
    assert "helper 路径：不同文件 → mismatch" in script


def test_verify_script_never_falls_back_to_the_default_api_port() -> None:
    # QA P2：配置解析失败时静默回退 8787 会把“没验到”伪装成“验了”。
    script = read(VERIFY)
    assert 'derived="http://127.0.0.1:8787"' not in script
    assert 'port = api.get("port") or 8787' not in script
    assert "无法从 $CONFIG_PATH 的 api.host/api.port 推导" in script
    assert "api_url_valid()" in script
    assert "api url：缺 host 被拒" in script


def test_script_hardening_expectations_match_the_shipped_unit() -> None:
    # verify-helper.sh 的静态清单必须与仓库单元一致，否则真机上会误报“缺少加固指令”。
    block = read(VERIFY).split("hardening_expected_lines() {", 1)[1]
    body = block.split("cat <<'EOF'", 1)[1].split("\nEOF", 1)[0]
    expected = [line.strip() for line in body.splitlines() if "=" in line]
    assert len(expected) >= 20, expected
    unit_lines = read(UNIT).splitlines()
    for line in expected:
        assert line in unit_lines, (
            f"verify-helper.sh expects {line!r} but the shipped unit does not set it"
        )


def test_workflow_guard_requires_both_dropin_paths() -> None:
    text = read(WORKFLOW)
    assert f"ReadWritePaths={PROBE_BIN_DIR} {RELEASES_DIR}" in text
    # 守卫同时禁止主单元放开 probe 目录，以及禁止整目录写权限。
    assert f"must not grant write access to {PROBE_BIN_DIR}" in text
    assert "must not grant write access to the whole state dir" in text
    # CI 跑纯函数自检（不需要 root/systemd）。
    assert "--self-test" in text


# ---- 文档同步（S1/S3） --------------------------------------------------------


def test_acceptance_documents_the_dropin_requirement() -> None:
    text = read(ACCEPTANCE)
    assert "HA-05" in text
    assert "probe-helper-upgrade.conf" in text
    assert "systemd-analyze security" in text
    assert "EROFS" in text
    assert RELEASES_DIR in text


def test_acceptance_documents_the_upgrade_dirs_and_releases_permissions() -> None:
    text = read(ACCEPTANCE)
    assert "HA-28" in text
    assert "0700 root:root" in text
    assert RELEASES_DIR in text
    assert UPDATES_DIR in text
    # 父目录也要 0700：否则 allowlist.json 的“root-only”没有意义。
    assert f"`{STATE_DIR}`" in text
    # drop-in 必须同时放开两个路径，且不得放开整目录。
    assert DROPIN_INSTALL_PATH in text
    assert "同时" in text


def test_acceptance_documents_the_redaction_order() -> None:
    text = read(ACCEPTANCE)
    assert "HA-30" in text
    assert "redact_tail" in text
    assert "先按行脱敏" in text


def test_acceptance_documents_the_root_owned_allowlist() -> None:
    text = read(ACCEPTANCE)
    assert "HA-29" in text
    assert "allowlist.json" in text
    assert "0600 root:root" in text
    assert re.search(r"BFF\s*不写", text)


def test_acceptance_documents_the_hardlink_rejection() -> None:
    text = read(ACCEPTANCE)
    assert "st_nlink" in text
    assert "硬链接" in text


def test_design_freezes_the_trust_root_and_the_dropin() -> None:
    text = read(DESIGN)
    assert "allowlist.json" in text
    assert "0600 root:root" in text
    assert "probe-helper-upgrade.conf" in text
    # tmp 必须建在 probe_bin 同目录（同文件系统）——这是 S1 的核心结论。
    assert "同目录" in text
    assert "EROFS" in text
    # S1：releases 是第二个写路径，且整目录不能放开。
    assert f"ReadWritePaths={PROBE_BIN_DIR} {RELEASES_DIR}" in text
    assert "不要放开整个 `/var/lib/probe-helper`" in text
    # 501 文案不得再自称“校验通过”。
    assert "shape/size validated" in text
    assert "artifact validation passed" not in text


def test_design_documents_the_hardlink_and_openat2_closure() -> None:
    text = read(DESIGN)
    assert "st_nlink == 1" in text
    assert "硬链接" in text
    # 本期 501 只做 stat 级校验；实现期必须用 O_NOFOLLOW/openat2 闭环 TOCTOU。
    assert "O_NOFOLLOW" in text
    assert "openat2" in text
    assert "RESOLVE_NO_SYMLINKS" in text


def test_design_documents_the_redaction_order() -> None:
    text = read(DESIGN)
    assert "先脱敏后截断" in text
    assert "redact_tail" in text

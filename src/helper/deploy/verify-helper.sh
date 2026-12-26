#!/usr/bin/env bash
# probe-helper 真机验收脚本（T-38）。
#
# 在部署机以 root 运行，逐项验证：
#   0. helper --check 自检（socket 路径、probe 二进制、属组、动作清单、开关）；
#      默认**必须有**可执行的 helper（`--helper-bin` 或默认路径），否则 FAIL；
#      只有显式 `--skip-helper-check` 才降为 SKIP（输出原因，不能当交付验收）；
#   a. systemd 单元状态与加固项：读 `systemctl show` 的**合并后生效值**（主单元 +
#      所有 drop-in），逐项判“缺失/放宽”为 FAIL；另扫 drop-in 的复位行。
#      （User/Group/UMask/NoNewPrivileges/PrivateTmp/PrivateDevices/ProtectSystem/
#      ProtectHome/ProtectKernel*/ProtectControlGroups/ProtectClock/ProtectHostname/
#      RestrictAddressFamilies/RestrictNamespaces/RestrictRealtime/RestrictSUIDSGID/
#      LockPersonality/MemoryDenyWriteExecute/CapabilityBoundingSet/SystemCallFilter/
#      SystemCallErrorNumber/ReadWritePaths/ReadOnlyPaths）；
#      ReadWritePaths 按归一化 token 集合比较（认 systemd 的 '-' 前缀/尾随斜杠/重复斜杠）；
#   a1. 升级 drop-in：直接读 unit/drop-in 文件与 systemctl 生效值，**不依赖**
#      helper --check。HELPER_ALLOW_UPGRADE=1（env 文件 / systemd Environment /
#      --check 任一为真，helper 缺失也算）时硬检查 drop-in 的 ReadWritePaths
#      同时含 dirname(probe_bin) 与 /var/lib/probe-helper/releases，且不得放开
#      状态目录（否则 allowlist.json 变成 helper 可写）；默认 501 不要求 drop-in；
#   a2. 升级目录与信任根权限：/var/lib/probe-helper 0700、releases 0700、updates 0700、
#      updates/allowlist.json 0600，全部 root:root（启用升级时缺失直接 FAIL）；
#   b. /run/probe-helper.sock 的存在性、类型与 `0660 root:<allowed_gid>`；
#   b2. 文件属主（配置 0640 root:<HELPER_CONFIG_GROUP>、.revisions/drafts 0700 root）；
#   c. SO_PEERCRED：以 --user 身份 ping 成功，未授权身份被拒；
#   d. config.validate：合法配置 exit 0，越界/不存在路径返回 path_not_allowed；
#   e. config.validate_content：在 systemd 加固下跑通 probe --check-config；
#   f. config.revisions：active 与 sha256sum 一致；
#   g. --apply-test：备份 → 用同样内容 apply → 校验 revision/备份（可选）。备份根必须是
#      合法的绝对路径（默认 /var/tmp，realpath 后须在 /var/tmp|/tmp 内），备份目录由
#      `mktemp -d` 创建并校验 0700/属主/非符号链接（防 /var/tmp 符号链接劫持）；
#   h. --restart-test：经 helper 重启 probe → health（可选）。只有 helper 回 `ok=true`
#      才算 PASS；开关关闭或 helper 报 `unsupported` 只 WARN/SKIP，**绝不**由脚本代跑
#      `systemctl restart` 冒充验收；health 地址从配置推导失败时 FAIL（不回退 8787），
#      `--api-url` 是唯一的显式覆盖入口且必须形如 http(s)://host:port；
#   i. journalctl 最近 50 行的 traceback/EPERM（提示性，不判失败）；
#   j. version / upgrade 骨架（T-41）：版本清单可读，upgrade.probe 本期固定 501
#      （目录与 allowlist 权限见 a2：本期只检查，不下载、不读 allowlist）。
#
# `--self-test` 只跑纯函数（ReadWritePaths 归一化/匹配、双路径 drop-in、信任根边界、
# 加固项判定、restart 结论、备份目录白名单/符号链接负例、API URL 形状），
# 不需要 root、systemd 或 helper 二进制；CI 用它守住最容易退化的比较逻辑。
#
# 默认只读：不调用 config.apply / system.restart_probe。危险动作必须显式传
# --apply-test / --restart-test，并在终端里二次输入确认词（--yes 跳过确认，
# 只用于一次性验收机的自动化）。
#
# 依赖：bash、coreutils（stat/sha256sum/mktemp/realpath）、systemctl、python3
# （优先 /opt/probe-helper/venv/bin/python，其次系统 python3）；restart 用 curl。
# 不安装任何额外依赖；不 source 任何用户输入；不组合 shell 命令字符串
# （所有外部命令都是 list argv，用户输入只作为 argv 元素或 JSON 值传递）。
#
# Linux only（stat -c / systemctl / SO_PEERCRED）。退出码：0 全部通过（WARN/SKIP
# 不算失败），1 有 FAIL，2 用法/前置条件错误。

set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

SOCKET_PATH=/run/probe-helper.sock
UNIT=probe-helper.service
PROBE_UNIT=probe.service
HELPER_USER=probe-ui
PROBE_BIN=/usr/local/bin/probe
# 测试用放宽开关（CI/开发机）：生产部署不得开启，见 section 0b。
PROBE_BIN_ALLOW_NONROOT_NAME=HELPER_PROBE_BIN_ALLOW_NONROOT
CONFIG_PATH=/xbits/etc/probe.json
CONFIG_GROUP=""
HELPER_BIN=/opt/probe-helper/venv/bin/probe-helper
HELPER_ENV_FILE=/etc/probe-helper/env
UNIT_FILE=""
API_URL=""
TOKEN_FILE=""
APPLY_TEST=0
RESTART_TEST=0
SELF_TEST=0
SKIP_HELPER_CHECK=0
ASSUME_YES=0
VERBOSE=0
SOCKET_SET=0
USER_SET=0
PROBE_BIN_SET=0
CONFIG_GROUP_SET=0

PYTHON=""
TMPDIR_RUN=""
TMPDIR_READY=0
# helper --check 是否真的跑过：没跑过时下游必须显式 SKIP 而不是拿空值猜。
HELPER_CHECK_RAN=0
# 备份根白名单（realpath 后必须落在其中之一）：/var/tmp 与 /tmp 是 sticky 公共目录，
# 私有目录再用 mktemp -d 建在里面（0700 + 属主校验，挡 /var/tmp 符号链接劫持）。
BACKUP_ALLOWED_ROOTS="/var/tmp /tmp"
# 布尔型加固属性（drop-in 扫描用；空值/取反即视为放宽）。
HARDENING_BOOL_KEYS="NoNewPrivileges PrivateTmp PrivateDevices ProtectHome ProtectKernelTunables ProtectKernelLogs ProtectKernelModules ProtectControlGroups ProtectClock ProtectHostname RestrictNamespaces RestrictRealtime RestrictSUIDSGID LockPersonality MemoryDenyWriteExecute"
CLIENT_TIMEOUT=15
CLIENT_RC=0
CLIENT_ERR=""
RESP=""
JV=""

HELPER_TARGET=""
REVISIONS_DIR=/xbits/etc/.revisions
DRAFTS_DIR=/run/probe-helper/drafts
EXPECTED_UID=""
EXPECTED_GID=""
CONFIG_GID=""
MAX_CONTENT_BYTES=""
APPLY_ENABLED=""
RESTART_ENABLED=""
UPGRADE_ENABLED=""
# 升级协议的固定常量（settings.py 同源；--check 的 upgrade.* 只是把它们报出来）。
STATE_DIR=/var/lib/probe-helper
UPDATES_DIR_PROTOCOL="$STATE_DIR/updates"
RELEASES_DIR_PROTOCOL="$STATE_DIR/releases"
ALLOWLIST_NAME=allowlist.json
UPDATES_DIR_CHECK="$UPDATES_DIR_PROTOCOL"
# 升级开关的独立判据（section a1/a2 硬检查用；helper 缺失时也要能判）。
UPGRADE_ENABLED_ENV=""
UPGRADE_ENABLED_UNIT=""
UPGRADE_DROPIN_NAME=10-probe-helper-upgrade.conf
ALLOW_ROOT=""
ROOT_ALLOWED=1
CHECK_JSON=""

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0
SKIP_COUNT=0
FAILURES=()

usage() {
    cat <<'EOF'
用法：verify-helper.sh [选项]

只读验收（默认）：
  verify-helper.sh

一次性验收机上的完整验收（会写盘 / 重启 probe，需要二次确认）：
  verify-helper.sh --apply-test --restart-test

选项：
  --socket PATH         helper socket（默认 /run/probe-helper.sock，
                        未显式指定时尝试从 --env-file 的 HELPER_SOCKET_PATH 读取）
  --unit NAME           helper 的 systemd 单元（默认 probe-helper.service）
  --probe-unit NAME     probe 的 systemd 单元（默认 probe.service）
  --user NAME|UID       被允许调用 helper 的用户（默认 probe-ui）
  --probe-bin PATH      probe 二进制期望路径（默认 /usr/local/bin/probe）
  --config PATH         被校验的配置路径（默认 /xbits/etc/probe.json）
  --config-group GROUP  配置文件的属组期望（默认取 helper --check 的 HELPER_CONFIG_GROUP）
  --helper-bin PATH     probe-helper 可执行文件（默认 /opt/probe-helper/venv/bin/probe-helper；
                        不可执行时 FAIL）
  --skip-helper-check   显式跳过 helper --check（只验 socket/依赖；输出 SKIP 原因，
                        不能作为交付验收，也不能替代 HA-01/HA-05）
  --env-file PATH       helper 的 EnvironmentFile（默认 /etc/probe-helper/env，可不存在）
  --unit-file PATH      与线上单元比对的仓库副本（默认探测
                        /opt/probe-helper/deploy/probe-helper.service）
  --api-url URL         probe API 基地址（默认从配置的 api.host/api.port 推导；
                        推导失败即 FAIL，不回退 8787；URL 必须是 http(s)://host:port）
  --token-file PATH     probe Bearer token 文件（默认读 PROBE_API_TOKEN /
                        env 文件里的 PROBE_API_TOKEN；token 不进 argv）
  --apply-test          执行 config.apply 写路径验收（会写配置，默认关闭）
  --restart-test        执行 system.restart_probe + /api/v1/health 验收（默认关闭）
  --yes                 跳过危险动作的交互确认（仅用于一次性验收机）
  --verbose             打印每个请求/响应的摘要
  --self-test           只跑纯函数自检（ReadWritePaths 变体/双路径/信任根边界/加固判定/
                        restart 结论/备份目录/API URL/config.target 与 ExecStart 比较，
                        不需要 root；CI 与本地都能跑）
  -h, --help            显示本帮助

退出码：0 无 FAIL；1 至少一个 FAIL；2 用法或前置条件错误。
--self-test：0 全部断言通过；1 有断言失败。

升级 drop-in 的安装路径（启用 HELPER_ALLOW_UPGRADE=1 时才需要）：
  deploy/probe-helper-upgrade.conf →
  /etc/systemd/system/probe-helper.service.d/10-probe-helper-upgrade.conf
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 2
}

section() {
    printf '\n== %s ==\n' "$*"
}

note() {
    printf '         %s\n' "$*"
}

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '[PASS] %s\n' "$*"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    FAILURES+=("$*")
    printf '[FAIL] %s\n' "$*"
}

warn() {
    WARN_COUNT=$((WARN_COUNT + 1))
    printf '[WARN] %s\n' "$*"
}

skip() {
    SKIP_COUNT=$((SKIP_COUNT + 1))
    printf '[SKIP] %s\n' "$*"
}

# ---------------------------------------------------------------------------
# 参数
# ---------------------------------------------------------------------------

normalized=()
for arg in "$@"; do
    case "$arg" in
        --*=*)
            normalized+=("${arg%%=*}" "${arg#*=}")
            ;;
        *)
            normalized+=("$arg")
            ;;
    esac
done
if [ "${#normalized[@]}" -gt 0 ]; then
    set -- "${normalized[@]}"
else
    set --
fi

while [ "$#" -gt 0 ]; do
    case "$1" in
        --socket)
            [ "$#" -ge 2 ] || die "--socket 需要一个值"
            SOCKET_PATH="$2"
            SOCKET_SET=1
            shift 2
            ;;
        --unit)
            [ "$#" -ge 2 ] || die "--unit 需要一个值"
            UNIT="$2"
            shift 2
            ;;
        --probe-unit)
            [ "$#" -ge 2 ] || die "--probe-unit 需要一个值"
            PROBE_UNIT="$2"
            shift 2
            ;;
        --user)
            [ "$#" -ge 2 ] || die "--user 需要一个值"
            HELPER_USER="$2"
            USER_SET=1
            shift 2
            ;;
        --probe-bin)
            [ "$#" -ge 2 ] || die "--probe-bin 需要一个值"
            PROBE_BIN="$2"
            PROBE_BIN_SET=1
            shift 2
            ;;
        --config)
            [ "$#" -ge 2 ] || die "--config 需要一个值"
            CONFIG_PATH="$2"
            shift 2
            ;;
        --config-group)
            [ "$#" -ge 2 ] || die "--config-group 需要一个值"
            CONFIG_GROUP="$2"
            CONFIG_GROUP_SET=1
            shift 2
            ;;
        --helper-bin)
            [ "$#" -ge 2 ] || die "--helper-bin 需要一个值"
            HELPER_BIN="$2"
            shift 2
            ;;
        --env-file)
            [ "$#" -ge 2 ] || die "--env-file 需要一个值"
            HELPER_ENV_FILE="$2"
            shift 2
            ;;
        --unit-file)
            [ "$#" -ge 2 ] || die "--unit-file 需要一个值"
            UNIT_FILE="$2"
            shift 2
            ;;
        --api-url)
            [ "$#" -ge 2 ] || die "--api-url 需要一个值"
            API_URL="$2"
            shift 2
            ;;
        --token-file)
            [ "$#" -ge 2 ] || die "--token-file 需要一个值"
            TOKEN_FILE="$2"
            shift 2
            ;;
        --apply-test)
            APPLY_TEST=1
            shift
            ;;
        --self-test)
            SELF_TEST=1
            shift
            ;;
        --skip-helper-check)
            SKIP_HELPER_CHECK=1
            shift
            ;;
        --restart-test)
            RESTART_TEST=1
            shift
            ;;
        --yes)
            ASSUME_YES=1
            shift
            ;;
        --verbose)
            VERBOSE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "未知参数：$1"
            ;;
    esac
done

# ---------------------------------------------------------------------------
# 前置条件
# ---------------------------------------------------------------------------

if [ "$SELF_TEST" -eq 0 ]; then
    [ "$(id -u)" -eq 0 ] || die "必须以 root 运行（id -u = $(id -u)）"
fi

case "$SOCKET_PATH" in
    /*) ;;
    *) die "--socket 必须是绝对路径：$SOCKET_PATH" ;;
esac

if [ "$SELF_TEST" -eq 0 ]; then
    for tool in systemctl stat sha256sum mktemp realpath id date; do
        command -v "$tool" >/dev/null 2>&1 || die "缺少命令：$tool"
    done
fi

pick_python() {
    local candidate
    for candidate in /opt/probe-helper/venv/bin/python /usr/bin/python3 /usr/local/bin/python3; do
        if [ -x "$candidate" ]; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    candidate=$(command -v python3 2>/dev/null || true)
    if [ -n "$candidate" ]; then
        printf '%s' "$candidate"
        return 0
    fi
    return 1
}

if [ "$SELF_TEST" -eq 0 ]; then
    PYTHON=$(pick_python) || die "找不到 python3（/opt/probe-helper/venv/bin/python 或系统 python3）"
fi

TMPDIR_RUN=$(mktemp -d "${TMPDIR:-/tmp}/verify-helper.XXXXXX")
TMPDIR_READY=1
# shellcheck disable=SC2317,SC2329  # 由 trap 调用
cleanup() {
    if [ "$TMPDIR_READY" -eq 1 ] && [ -n "$TMPDIR_RUN" ]; then
        rm -rf "$TMPDIR_RUN"
    fi
}
trap cleanup EXIT

# 读 EnvironmentFile 里的单个键（不 source：env 文件是数据，不是脚本）。
# 只接受 KEY=VALUE 行，去掉成对引号。
env_file_value() {
    local key="$1" line value
    [ -f "$HELPER_ENV_FILE" ] && [ -r "$HELPER_ENV_FILE" ] || return 1
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            "$key"=*) ;;
            *) continue ;;
        esac
        value=${line#*=}
        case "$value" in
            \"*\") value=${value#\"}; value=${value%\"} ;;
            \'*\') value=${value#\'}; value=${value%\'} ;;
        esac
        printf '%s' "$value"
        return 0
    done < "$HELPER_ENV_FILE"
    return 1
}

# 部署参数以 EnvironmentFile 为准：命令行显式给定才覆盖。
if [ "$SOCKET_SET" -eq 0 ]; then
    value=$(env_file_value HELPER_SOCKET_PATH || true)
    if [ -n "$value" ]; then SOCKET_PATH="$value"; fi
fi
case "$SOCKET_PATH" in
    /*) ;;
    *) die "HELPER_SOCKET_PATH 必须是绝对路径：$SOCKET_PATH" ;;
esac
if [ "$PROBE_BIN_SET" -eq 0 ]; then
    value=$(env_file_value HELPER_PROBE_BIN || true)
    if [ -n "$value" ]; then PROBE_BIN="$value"; fi
fi
if [ "$USER_SET" -eq 0 ]; then
    value=$(env_file_value HELPER_ALLOWED_UID || true)
    if [ -n "$value" ]; then HELPER_USER="$value"; fi
fi
if [ "$CONFIG_GROUP_SET" -eq 0 ]; then
    value=$(env_file_value HELPER_CONFIG_GROUP || true)
    if [ -n "$value" ]; then CONFIG_GROUP="$value"; fi
fi

# S3：不再从 PATH 里找 probe-helper（`command -v probe-helper`）。那会把一台状态
# 未知的开发机上的同名脚本当成被测二进制，而它跟 systemd 实际启动的可能完全不是
# 同一个文件；现在只认 --helper-bin 或默认路径，不可执行一律 FAIL（允许显式
# --skip-helper-check 降级，但那不算验收）。

# ---------------------------------------------------------------------------
# 权限/命名解析（用 python 处理 “名字或数字” 的两种写法）
# ---------------------------------------------------------------------------

resolve_uid_spec() {
    "$PYTHON" -c 'import pwd, sys
spec = sys.argv[1].strip()
try:
    print(int(spec) if spec.isdigit() else pwd.getpwnam(spec).pw_uid)
except (KeyError, ValueError):
    raise SystemExit(1)' "$1" 2>/dev/null || true
}

resolve_gid_spec() {
    "$PYTHON" -c 'import grp, sys
spec = sys.argv[1].strip()
try:
    print(int(spec) if spec.isdigit() else grp.getgrnam(spec).gr_gid)
except (KeyError, ValueError):
    raise SystemExit(1)' "$1" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# 内嵌 helper 客户端：一行 JSON 帧，无第三方依赖
#   call 模式：python -c CLIENT <socket> <action> [query]，params 从 stdin 读
#              HELPER_CONTENT_FILE 非空时把文件文本塞进 params.content
#   query 模式：python -c CLIENT --query <expr>，从 stdin 读响应 JSON
# 退出码：0 有响应（ok/失败信封都算）；2 参数错误；3 连接错误；4 响应不是 JSON
# ---------------------------------------------------------------------------

PY_CLIENT=$(cat <<'PY'
"""最小 probe-helper 客户端（protocol: 单行 JSON，UTF-8，\n 结尾）。"""

from __future__ import annotations

import json
import os
import socket
import sys


def walk(payload: object, expr: str) -> object:
    current: object = payload
    for part in expr.strip(".").split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
        if current is None:
            return None
    return current


def emit_query(payload: object, expr: str) -> int:
    value = walk(payload, expr)
    if value is None:
        return 5
    if isinstance(value, str):
        sys.stdout.write(value if value.endswith("\n") else value + "\n")
    else:
        sys.stdout.write(json.dumps(value, ensure_ascii=False) + "\n")
    return 0


def read_params() -> dict[str, object]:
    raw = sys.stdin.read().strip()
    if not raw:
        params: dict[str, object] = {}
    else:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("params must be a JSON object")
        params = parsed
    content_file = os.environ.get("HELPER_CONTENT_FILE", "")
    if content_file:
        # newline=""：保留 CRLF/LF 原样，apply 同内容时 revision 才不会变。
        with open(content_file, "r", encoding="utf-8", newline="") as handle:
            params["content"] = handle.read()
    return params


def main() -> int:
    argv = sys.argv
    if len(argv) >= 3 and argv[1] == "--query":
        try:
            payload = json.loads(sys.stdin.read())
        except json.JSONDecodeError as exc:
            print(f"client_error query_json {exc}", file=sys.stderr)
            return 4
        return emit_query(payload, argv[2])
    if len(argv) < 3:
        print("usage: client <socket> <action> [query]", file=sys.stderr)
        return 2
    socket_path, action = argv[1], argv[2]
    query = argv[3] if len(argv) >= 4 else ""
    try:
        timeout = float(os.environ.get("HELPER_TIMEOUT_S", "10"))
    except ValueError:
        timeout = 10.0
    try:
        params = read_params()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"client_error params {exc}", file=sys.stderr)
        return 2
    request = {
        "id": f"verify-{os.getpid()}-{os.urandom(3).hex()}",
        "action": action,
        "params": params,
    }
    frame = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    chunks = bytearray()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(socket_path)
            connection.sendall(frame)
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                chunks.extend(chunk)
                if b"\n" in chunks:
                    break
                if len(chunks) > 2 * 1024 * 1024:
                    break
    except OSError as exc:
        errno = getattr(exc, "errno", None)
        print(
            "client_error connect "
            f"errno={errno if errno is not None else 0} "
            f"type={type(exc).__name__} message={exc}",
            file=sys.stderr,
        )
        return 3
    frame_bytes = bytes(chunks).split(b"\n", 1)[0]
    if not frame_bytes:
        print("client_error empty_response", file=sys.stderr)
        return 4
    try:
        payload = json.loads(frame_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"client_error bad_response {exc}", file=sys.stderr)
        return 4
    if query:
        return emit_query(payload, query)
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY
)

# 发送一帧：$1=action $2=params JSON $3=query（可空） $4=content 文件（可空）
# 结果写入 RESP / CLIENT_RC / CLIENT_ERR；函数本身总是返回 0。
helper_call() {
    local action="$1" params="${2:-}" query="${3:-}" content_file="${4:-}"
    local -a command=("$PYTHON" -c "$PY_CLIENT" "$SOCKET_PATH" "$action")
    local errfile="$TMPDIR_RUN/client.err"
    if [ -n "$query" ]; then
        command+=("$query")
    fi
    RESP=""
    CLIENT_ERR=""
    CLIENT_RC=0
    RESP=$(printf '%s' "$params" \
        | HELPER_TIMEOUT_S="$CLIENT_TIMEOUT" HELPER_CONTENT_FILE="$content_file" \
          "${command[@]}" 2>"$errfile") || CLIENT_RC=$?
    if [ -f "$errfile" ]; then
        CLIENT_ERR=$(cat -- "$errfile" 2>/dev/null || true)
    fi
    if [ "$VERBOSE" -eq 1 ]; then
        note "→ ${action} ${params} (rc=${CLIENT_RC})"
        if [ -n "$RESP" ]; then note "← ${RESP}"; fi
        if [ -n "$CLIENT_ERR" ]; then note "! ${CLIENT_ERR}"; fi
    fi
    return 0
}

run_as_user() {
    local user="$1"
    shift
    if command -v runuser >/dev/null 2>&1; then
        runuser -u "$user" -- "$@"
    elif command -v setpriv >/dev/null 2>&1; then
        setpriv --reuid="$user" --regid="$(id -g "$user")" --init-groups -- "$@"
    else
        return 127
    fi
}

# 以指定用户发一帧（用于 SO_PEERCRED 验收）；结果同上。
helper_call_as() {
    local user="$1" action="$2" params="${3:-}" query="${4:-}"
    local -a command=("$PYTHON" -c "$PY_CLIENT" "$SOCKET_PATH" "$action")
    local errfile="$TMPDIR_RUN/client-as.err"
    if [ -n "$query" ]; then
        command+=("$query")
    fi
    RESP=""
    CLIENT_ERR=""
    CLIENT_RC=0
    RESP=$(printf '%s' "$params" \
        | run_as_user "$user" env "HELPER_TIMEOUT_S=$CLIENT_TIMEOUT" "HELPER_CONTENT_FILE=" \
          "${command[@]}" 2>"$errfile") || CLIENT_RC=$?
    if [ -f "$errfile" ]; then
        CLIENT_ERR=$(cat -- "$errfile" 2>/dev/null || true)
    fi
    return 0
}

json_get() {
    local expr="$1" payload="$2"
    JV=""
    JV=$(printf '%s' "$payload" | "$PYTHON" -c "$PY_CLIENT" --query "$expr" 2>/dev/null) || return 1
    return 0
}

get_field() {
    local expr="$1" payload="$2"
    if json_get "$expr" "$payload"; then
        printf '%s' "$JV"
    fi
}

# 断言 JSON 字段等于期望值；总是返回 0（失败计数在 fail 里）。
assert_json_eq() {
    local label="$1" payload="$2" expr="$3" expected="$4"
    if ! json_get "$expr" "$payload"; then
        fail "$label（缺少字段 $expr）"
    elif [ "$JV" = "$expected" ]; then
        pass "$label"
    else
        fail "$label（期望 '$expected'，实际 '$JV'）"
    fi
}

assert_helper_error() {
    local label="$1" action="$2" params="$3" expected="$4"
    helper_call "$action" "$params"
    if [ "$CLIENT_RC" -ne 0 ]; then
        fail "$label（客户端失败：${CLIENT_ERR}）"
        return 0
    fi
    local code
    code=$(get_field "error.code" "$RESP")
    if json_get "ok" "$RESP" && [ "$JV" = "false" ] && [ "$code" = "$expected" ]; then
        pass "$label → $code"
    else
        fail "$label（期望 error.code=$expected，实际 ok=$(get_field "ok" "$RESP") code=${code:-<none>}）"
    fi
}

json_obj() {
    "$PYTHON" -c 'import json, sys
print(json.dumps({sys.argv[1]: sys.argv[2]}))' "$1" "$2"
}

sha256_file() {
    sha256sum "$1" | cut -d' ' -f1
}

# ---------------------------------------------------------------------------
# 部署路径比较（S2/S3）：canonicalize 后再比。
# 不 canon 就可能把 `/x/x/` 与 `/x/x`、带 `..` 的路径，或部署里常见的符号链接，
# 当成“不同的东西”报假 FAIL，也可能反过来把两个不同的文件验成 PASS。
# `realpath -m` 允许叶子不存在（配置可能还没落地）；不支持时退回逐字比较。
# ---------------------------------------------------------------------------

canonical_path() {  # $1=路径
    local value="$1" resolved=""
    if [ -z "$value" ]; then
        printf ''
        return 0
    fi
    if resolved=$(realpath -m -- "$value" 2>/dev/null); then
        printf '%s' "$resolved"
        return 0
    fi
    if resolved=$(realpath -e -- "$value" 2>/dev/null); then
        printf '%s' "$resolved"
        return 0
    fi
    printf '%s' "$value"
}

same_path() {  # $1 $2：canonicalize 之后是否同一路径
    [ -n "$1" ] && [ -n "$2" ] || return 1
    [ "$(canonical_path "$1")" = "$(canonical_path "$2")" ]
}

# `systemctl show -p ExecStart` 形如
#   { path=/opt/probe-helper/venv/bin/probe-helper ; argv[]=/opt/... ; ... }
# 取第一个 `path=` 字段；解析不出来就返回非 0（调用方必须 FAIL，不能猜）。
exec_start_path() {  # $1=ExecStart 值串
    local rest="$1" token
    while [ -n "$rest" ]; do
        token=${rest%%;*}
        if [ "$token" = "$rest" ]; then
            rest=""
        else
            rest=${rest#*;}
        fi
        token=${token#"${token%%[![:space:]]*}"}
        token=${token#\{}   # 第一个字段是 `{ path=...`
        token=${token#"${token%%[![:space:]]*}"}
        token=${token%"${token##*[![:space:]]}"}
        case "$token" in
            path=*)
                printf '%s' "${token#path=}"
                return 0
                ;;
        esac
    done
    return 1
}

# ExecStart 与 --helper-bin 必须指向**同一个可执行文件**（S3）：否则脚本 section 0
# 自检的是另一个二进制，整份验收都不成立。优先比 realpath（部署常用符号链接），
# realpath 不可用/悬空时退回逐字比较。
helper_path_verdict() {  # $1=ExecStart 解析出的路径 $2=--helper-bin
    local actual="$1" expected="$2" real_actual="" real_expected=""
    if [ -z "$actual" ]; then
        printf 'missing'
        return 0
    fi
    if [ -z "$expected" ]; then
        printf 'missing-helper'
        return 0
    fi
    if [ "$actual" = "$expected" ]; then
        printf 'match'
        return 0
    fi
    real_actual=$(realpath -e -- "$actual" 2>/dev/null || true)
    real_expected=$(realpath -e -- "$expected" 2>/dev/null || true)
    if [ -n "$real_actual" ] && [ -n "$real_expected" ] \
        && [ "$real_actual" = "$real_expected" ]; then
        printf 'match'
        return 0
    fi
    printf 'mismatch'
}

# config.target 必须存在且与 --config 指向同一个文件（S2）：空值/不一致都 FAIL。
# 旧实现在非 --apply-test 模式只 warn，等于把“验的不是 apply 落点”也报成验收通过。
config_target_verdict() {  # $1=config.target $2=--config
    if [ -z "$1" ]; then
        printf 'missing'
        return 0
    fi
    if [ -z "$2" ]; then
        printf 'missing-config'
        return 0
    fi
    if same_path "$1" "$2"; then
        printf 'match'
        return 0
    fi
    printf 'mismatch'
}

# ---------------------------------------------------------------------------
# k. helper --check 自检（同时给后续检查提供部署期望值）
# ---------------------------------------------------------------------------

load_helper_env() {
    HELPER_ENV=("PATH=$PATH")
    local line key value
    [ -f "$HELPER_ENV_FILE" ] && [ -r "$HELPER_ENV_FILE" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            ''|'#'*) continue ;;
            [A-Za-z_]*=*) ;;
            *) continue ;;
        esac
        key=${line%%=*}
        value=${line#*=}
        case "$key" in
            *[!A-Za-z0-9_]*) continue ;;
        esac
        case "$value" in
            \"*\") value=${value#\"}; value=${value%\"} ;;
            \'*\') value=${value#\'}; value=${value%\'} ;;
        esac
        HELPER_ENV+=("$key=$value")
    done < "$HELPER_ENV_FILE"
    return 0
}

check_helper_selfcheck() {
    section "0. helper 自检（--check）"
    if [ "$SKIP_HELPER_CHECK" -eq 1 ]; then
        skip "helper --check（--skip-helper-check：只验 socket/依赖，不验二进制与动作清单）"
        note "SKIP 原因：调用方显式要求跳过 helper 自检（$HELPER_BIN）。"
        note "该模式不能作为交付验收：HA-01/HA-05/HA-27（动作清单、开关、期望值）未覆盖。"
        return 0
    fi
    if [ ! -x "$HELPER_BIN" ]; then
        # 旧实现只 warn 然后跳过：helper 不在也能“验收通过”，把部署错变成静默。
        fail "helper 可执行文件不存在或不可执行：$HELPER_BIN"
        note "helper 缺失时无法验收动作清单/开关/期望值；修好部署（或 --helper-bin）后再跑。"
        note "确属'只验 socket'的排障场景：显式加 --skip-helper-check（会输出 SKIP 原因）。"
        return 0
    fi
    local output="" rc=0
    output=$(env "${HELPER_ENV[@]}" "$HELPER_BIN" --check \
        2>"$TMPDIR_RUN/check.err") || rc=$?
    if [ "$rc" -ne 0 ]; then
        fail "helper --check 退出码 $rc：$(tail -n 3 "$TMPDIR_RUN/check.err" 2>/dev/null | tr '\n' ' ')"
        note "常见原因：HELPER_PROBE_BIN 不存在、HELPER_CONFIG_GROUP/ALLOWED_UID 组名打错、"
        note "HELPER_ALLOW_RESTART=1 但 /usr/bin/systemctl 不可执行（见 ACCEPTANCE.md）。"
        return 0
    fi
    HELPER_CHECK_RAN=1
    CHECK_JSON="$output"
    pass "helper --check 退出 0"
    assert_json_eq "socket 路径与脚本一致" "$CHECK_JSON" "socket.path" "$SOCKET_PATH"
    HELPER_TARGET=$(get_field "config.target" "$CHECK_JSON")
    # S2：config.target 是 apply/rollback 的固定落点，必须存在且与 --config 指向同一个
    # 文件。空值/不一致一律 FAIL（旧实现在非 --apply-test 模式只 warn，等于没验）。
    case "$(config_target_verdict "$HELPER_TARGET" "$CONFIG_PATH")" in
        match)
            pass "config.target 与 --config 指向同一个文件（$HELPER_TARGET）"
            ;;
        missing)
            fail "helper --check 缺少 config.target：apply/rollback 的固定落点无法验收"
            note "helper --check 的 config.target 由 CONFIG_TARGET 常量提供；缺失说明二进制版本不对。"
            ;;
        missing-config)
            fail "--config 为空：无法与 apply 固定落点 $HELPER_TARGET 比较"
            ;;
        *)
            fail "config.target=$HELPER_TARGET 与 --config=$CONFIG_PATH 不是同一个文件（canonicalize 后仍不同）"
            note "验收必须作用于 apply 写的那份配置；请改成 --config=$HELPER_TARGET 后重跑。"
            ;;
    esac
    if [ "$PROBE_BIN_SET" -eq 1 ]; then
        assert_json_eq "probe 二进制与 --probe-bin 一致" "$CHECK_JSON" "probe.bin" "$PROBE_BIN"
    else
        PROBE_BIN=$(get_field "probe.bin" "$CHECK_JSON")
    fi
    local actions required missing=""
    actions=$(get_field "actions" "$CHECK_JSON")
    for required in ping config.validate config.validate_content config.apply \
        config.revisions config.rollback system.restart_probe version upgrade.probe; do
        case "$actions" in
            *"\"$required\""*) ;;
            *) missing="$missing $required" ;;
        esac
    done
    if [ -z "$missing" ]; then
        pass "动作清单包含全部 9 个动作"
    else
        fail "动作清单缺少：$missing"
    fi
    EXPECTED_UID=$(get_field "peer.allowed_uid" "$CHECK_JSON")
    EXPECTED_GID=$(get_field "peer.allowed_gid" "$CHECK_JSON")
    ALLOW_ROOT=$(get_field "peer.allow_root" "$CHECK_JSON")
    if [ "$ALLOW_ROOT" = "false" ]; then ROOT_ALLOWED=0; fi
    CONFIG_GID=$(get_field "config.group_gid" "$CHECK_JSON")
    MAX_CONTENT_BYTES=$(get_field "config.max_content_bytes" "$CHECK_JSON")
    APPLY_ENABLED=$(get_field "apply_enabled" "$CHECK_JSON")
    RESTART_ENABLED=$(get_field "restart_enabled" "$CHECK_JSON")
    UPGRADE_ENABLED=$(get_field "upgrade_enabled" "$CHECK_JSON")
    UPDATES_DIR_CHECK=$(get_field "upgrade.updates_dir" "$CHECK_JSON")
    REVISIONS_DIR=$(get_field "config.revisions_dir" "$CHECK_JSON")
    DRAFTS_DIR=$(get_field "config.drafts_dir" "$CHECK_JSON")
    if [ -z "$REVISIONS_DIR" ]; then REVISIONS_DIR=/xbits/etc/.revisions; fi
    if [ -z "$DRAFTS_DIR" ]; then DRAFTS_DIR=/run/probe-helper/drafts; fi
    if [ -z "$APPLY_ENABLED" ]; then
        fail "helper --check 缺少 apply_enabled"
    else
        pass "config.apply 开关（HELPER_ALLOW_CONFIG_APPLY）=$APPLY_ENABLED"
    fi
    if [ -z "$RESTART_ENABLED" ]; then
        fail "helper --check 缺少 restart_enabled"
    else
        pass "restart 开关（HELPER_ALLOW_RESTART）=$RESTART_ENABLED"
    fi
    if [ -z "$ALLOW_ROOT" ]; then
        fail "helper --check 缺少 peer.allow_root"
    fi
    if [ -z "$UPGRADE_ENABLED" ]; then
        fail "helper --check 缺少 upgrade_enabled"
    else
        pass "upgrade 开关（HELPER_ALLOW_UPGRADE）=$UPGRADE_ENABLED"
    fi
    if [ -z "$UPDATES_DIR_CHECK" ]; then
        fail "helper --check 缺少 upgrade.updates_dir"
    elif [ "$UPDATES_DIR_CHECK" = "$UPDATES_DIR_PROTOCOL" ]; then
        pass "upgrade.updates_dir=$UPDATES_DIR_CHECK"
    else
        fail "upgrade.updates_dir=$UPDATES_DIR_CHECK（协议常量是 $UPDATES_DIR_PROTOCOL）"
    fi
    note "apply_enabled=$APPLY_ENABLED restart_enabled=$RESTART_ENABLED upgrade_enabled=$UPGRADE_ENABLED allow_root=$ALLOW_ROOT"
    note "max_content_bytes=${MAX_CONTENT_BYTES:-?} revisions=$REVISIONS_DIR drafts=$DRAFTS_DIR"
    return 0
}

# ---------------------------------------------------------------------------
# 0b. probe_bin 文件安全（QA S3：lstat / 属主 / 权限 / 链接数）
#
# helper 以 **root** 执行 probe_bin：它必须由 root 拥有、单链接、组/其他不可写。
# 只看 `-x` 会让下面这些部署通过验收：
#   * 符号链接 / 悬空链接（实际执行的是另一个文件）；
#   * 硬链接（第二个名字在 BFF/本地用户可写的目录，校验与执行的不是同一份字节）；
#   * 组/其他可写的文件（同组用户/任何本地用户都能改掉 root 将要执行的二进制）。
# helper 启动时已经用 lstat 拒绝它们（settings.check_probe_binary）；这里独立再判
# 一次：`--skip-helper-check` 时也要能发现问题，且不依赖 helper 二进制在不在。
# stat 不带 -L 就是 lstat（GNU coreutils），所以符号链接看到的是链接本身。
# ---------------------------------------------------------------------------

# 纯函数：S_IFMT 数值（`stat -c '%f'` 的高 4 位）→ 类型名。
file_type_name() {  # $1=S_IFMT 数值
    case "$1" in
        1) printf 'fifo' ;;
        2) printf 'character device' ;;
        4) printf 'directory' ;;
        6) printf 'block device' ;;
        8) printf 'regular file' ;;
        10) printf 'symbolic link' ;;
        12) printf 'socket' ;;
        *) printf 'unknown type (%s)' "$1" ;;
    esac
}

# 纯函数：probe_bin 的 lstat 判据。
#   $1=`stat -c '%f'`（十六进制原始模式，空串=不存在） $2=uid $3=st_nlink
#   返回 ok|missing|symlink|notfile|nlink|noexec|owner|writable
probe_bin_verdict() {
    local raw="$1" uid="$2" nlink="$3" ftype mode
    [ -n "$raw" ] || { printf 'missing'; return 0; }
    ftype=$(( (0x$raw >> 12) & 0xF ))
    mode=$(( 0x$raw & 07777 ))
    if [ "$ftype" -eq 10 ]; then printf 'symlink'; return 0; fi
    if [ "$ftype" -ne 8 ]; then printf 'notfile'; return 0; fi
    if [ "$nlink" != "1" ]; then printf 'nlink'; return 0; fi
    if [ $(( mode & 0111 )) -eq 0 ]; then printf 'noexec'; return 0; fi
    if [ "$uid" != "0" ]; then printf 'owner'; return 0; fi
    if [ $(( mode & 022 )) -ne 0 ]; then printf 'writable'; return 0; fi
    printf 'ok'
}

# 纯函数：生产环境不得开启测试用放宽。
#   $1=env 文件里的值 $2=systemd Environment 里的值 → off|enabled|invalid
nonroot_override_verdict() {
    local from_env from_unit
    from_env=$(normalize_bool "$1")
    from_unit=$(normalize_bool "$2")
    if [ "$from_env" = "invalid" ] || [ "$from_unit" = "invalid" ]; then
        printf 'invalid'
        return 0
    fi
    if [ "$from_env" = "true" ] || [ "$from_unit" = "true" ]; then
        printf 'enabled'
        return 0
    fi
    printf 'off'
}

# 从 systemctl show 的 Environment 里取单个键（可能是多行/多条赋值，取最后一条）。
unit_env_value() {  # $1=键名
    local raw value
    raw=$(show_prop "$UNIT" Environment)
    value=$(printf '%s' "$raw" | tr ' ' '\n' | sed -n "s/^$1=//p" | tail -n 1)
    printf '%s' "$value"
}

check_probe_bin() {
    section "0b. probe_bin 文件安全（lstat/属主/权限/链接数）"
    local raw="" uid="" nlink="" mode ftype verdict
    case "$PROBE_BIN" in
        /*) ;;
        *)
            fail "probe_bin 必须是绝对路径：$PROBE_BIN"
            return 0
            ;;
    esac
    if [ -e "$PROBE_BIN" ] || [ -L "$PROBE_BIN" ]; then
        raw=$(stat -c '%f' "$PROBE_BIN" 2>/dev/null || true)
        uid=$(stat -c '%u' "$PROBE_BIN" 2>/dev/null || true)
        nlink=$(stat -c '%h' "$PROBE_BIN" 2>/dev/null || true)
    fi
    ftype=$(( (0x${raw:-0} >> 12) & 0xF ))
    mode=$(( 0x${raw:-0} & 07777 ))
    verdict=$(probe_bin_verdict "$raw" "$uid" "$nlink")
    case "$verdict" in
        ok)
            pass "probe_bin lstat：普通文件 0$(printf '%o' "$mode") root:root nlink=1（$PROBE_BIN）"
            ;;
        missing)
            fail "probe_bin 不存在或不可 lstat：$PROBE_BIN（装 probe 或用 --probe-bin/HELPER_PROBE_BIN 对齐）"
            ;;
        symlink)
            fail "probe_bin 是符号链接：$PROBE_BIN（helper 会拒绝启动；必须是真文件）"
            ;;
        notfile)
            fail "probe_bin 不是普通文件（$(file_type_name "$ftype")）：$PROBE_BIN"
            ;;
        nlink)
            fail "probe_bin 是硬链接（st_nlink=${nlink:-?}，要求 1）：$PROBE_BIN"
            note "第二个名字可能在 BFF/本地用户可写的目录：校验的字节与执行的字节会分叉。"
            ;;
        noexec)
            fail "probe_bin 没有可执行位（mode 0$(printf '%o' "$mode")）：$PROBE_BIN"
            ;;
        owner)
            fail "probe_bin 属主不是 root（uid=${uid:-?}）：$PROBE_BIN（chown root:root 后重试）"
            ;;
        writable)
            fail "probe_bin 组/其他可写（mode 0$(printf '%o' "$mode")）：$PROBE_BIN"
            note "任何本地用户都能改写 root 将要执行的二进制：chown root:root + chmod 0755/0750。"
            ;;
        *)
            fail "probe_bin 判定未知（verdict=$verdict）：$PROBE_BIN"
            ;;
    esac
    if [ "$verdict" = "ok" ]; then
        note "stat：$(stat -c '%a %U %G %h' "$PROBE_BIN" 2>/dev/null || true)（权限 属主 属组 链接数）"
    fi
    # 测试用放宽开关：生产不得开启。helper 以 root 运行时它本身是空操作（只看 root
    # 拥有的二进制），但写进部署就说明“这台机器在用 CI/开发机的假设”。
    local env_value unit_value override
    env_value=$(env_file_value "$PROBE_BIN_ALLOW_NONROOT_NAME" || true)
    unit_value=$(unit_env_value "$PROBE_BIN_ALLOW_NONROOT_NAME")
    override=$(nonroot_override_verdict "$env_value" "$unit_value")
    case "$override" in
        off)
            pass "生产未开启 $PROBE_BIN_ALLOW_NONROOT_NAME（测试用放宽）"
            ;;
        invalid)
            fail "$PROBE_BIN_ALLOW_NONROOT_NAME 的值无法解析（只接受 0/1/true/false/yes/no/on/off）"
            ;;
        *)
            fail "生产环境开启了 $PROBE_BIN_ALLOW_NONROOT_NAME（env 文件='${env_value:-<未设置>}' systemd='${unit_value:-<未设置>}'）：只允许 CI/开发机"
            ;;
    esac
    if [ "$HELPER_CHECK_RAN" -eq 0 ]; then
        note "helper --check 未运行：本节的 lstat 判据由脚本独立完成（不依赖 helper 二进制）。"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# a. systemd 单元与加固（**合并后的生效属性**）
#
# 旧实现只查 8 项，NoNewPrivileges 只 grep 主单元文件：drop-in 写
# `NoNewPrivileges=`（空值 = 复位）或 `ProtectSystem=full` 时仍然全 PASS。
# 现在统一读 `systemctl show` 的生效值（systemd 自己把主单元 + 所有 drop-in 叠加上），
# 逐项区分“缺失（未设置）/放宽（比要求弱）/不一致”，前两者对每一行都算 FAIL。
# ---------------------------------------------------------------------------

show_prop() {
    systemctl show --no-pager -p "$2" --value "$1" 2>/dev/null || true
}

normalize_words() {
    printf '%s\n' "$1" | tr ' ' '\n' | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//'
}

# 纯函数：布尔型加固项的判定（ok/missing/relaxed）。
hardening_bool_verdict() {  # $1=生效值（systemctl show --value）
    local value
    value=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
    case "$value" in
        '') printf 'missing' ;;
        yes|true|1|on) printf 'ok' ;;
        *) printf 'relaxed' ;;
    esac
}

# 纯函数：枚举型（ProtectSystem/SystemCallFilter/UMask/User...）的判定。
hardening_enum_verdict() {  # $1=期望值 $2=生效值
    local expected="$1" actual
    actual=$(printf '%s' "$2" | tr -d '[:space:]')
    if [ -z "$actual" ]; then
        printf 'missing'
    elif [ "$actual" = "$expected" ]; then
        printf 'ok'
    else
        printf 'relaxed'
    fi
}

# 纯函数：token 集合型（CapabilityBoundingSet/RestrictAddressFamilies）的判定。
#   生效集合多出项：多授权一份能力/地址族 → relaxed
#   生效集合少项：功能可能坏（不一致）→ mismatch
# 两者都是 FAIL，只是提示不同。
hardening_set_verdict() {  # $1=期望集合 $2=生效集合
    local want actual token extra="" missing=""
    want=$(normalize_words "$1")
    actual=$(normalize_words "$2")
    if [ -z "$actual" ]; then
        printf 'missing'
        return 0
    fi
    if [ "$want" = "$actual" ]; then
        printf 'ok'
        return 0
    fi
    for token in $actual; do
        case " $want " in
            *" $token "*) ;;
            *) extra="$extra $token" ;;
        esac
    done
    for token in $want; do
        case " $actual " in
            *" $token "*) ;;
            *) missing="$missing $token" ;;
        esac
    done
    if [ -n "$extra" ]; then
        printf 'relaxed'
        return 0
    fi
    printf 'mismatch'
}

# 纯函数：包含型（SystemCallFilter 允许 drop-in 追加更严的过滤规则）。
hardening_contains_verdict() {  # $1=期望 token $2=生效值
    local actual
    actual=$(normalize_words "$2")
    if [ -z "$actual" ]; then
        printf 'missing'
        return 0
    fi
    case " $actual " in
        *" $1 "*) printf 'ok' ;;
        *) printf 'mismatch' ;;
    esac
}

# 生效属性断言：$1=属性名 $2=期望值 $3=类型(bool|enum|set|paths|contains) $4=说明
assert_effective_hardening() {
    local prop="$1" expected="$2" kind="$3" hint="${4:-$1}" actual verdict
    actual=$(show_prop "$UNIT" "$prop")
    case "$kind" in
        bool) verdict=$(hardening_bool_verdict "$actual") ;;
        enum) verdict=$(hardening_enum_verdict "$expected" "$actual") ;;
        set) verdict=$(hardening_set_verdict "$expected" "$actual") ;;
        contains) verdict=$(hardening_contains_verdict "$expected" "$actual") ;;
        paths)
            if [ -z "$(printf '%s' "$actual" | tr -d '[:space:]')" ]; then
                verdict=missing
            elif rw_has_path "$actual" "$expected"; then
                verdict=ok
            else
                verdict=missing
            fi
            ;;
        *)
            verdict=missing
            ;;
    esac
    case "$verdict" in
        ok)
            pass "systemd $prop=$expected（生效值）"
            ;;
        missing)
            fail "systemd $prop 缺失/为空：期望 '$expected'（$hint；未设置就等于未加固）"
            note "drop-in 里写成 $prop= （空值）会把它复位；用 systemctl cat $UNIT 确认。"
            ;;
        relaxed)
            fail "systemd $prop 被放宽：期望 '$expected'，实际 '$actual'（$hint）"
            note "生效值来自主单元 + 所有 drop-in；用一个把值改回来的 drop-in 覆盖，或修主单元。"
            ;;
        *)
            fail "systemd $prop：期望 '$expected'，实际 '${actual:-<空>}'（$hint）"
            ;;
    esac
}

# 加固项的静态清单（主单元文件必须逐行写好；生效值另行断言）。
hardening_expected_lines() {
    cat <<'EOF'
User=root
Group=root
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
ReadWritePaths=/xbits/etc /run
ReadOnlyPaths=/opt/probe-helper
EOF
}

# 生效属性表：类型|属性|期望值
hardening_effective_table() {
    cat <<'EOF'
bool|NoNewPrivileges|yes
bool|PrivateTmp|yes
bool|PrivateDevices|yes
bool|ProtectHome|yes
bool|ProtectKernelTunables|yes
bool|ProtectKernelLogs|yes
bool|ProtectKernelModules|yes
bool|ProtectControlGroups|yes
bool|ProtectClock|yes
bool|ProtectHostname|yes
bool|RestrictNamespaces|yes
bool|RestrictRealtime|yes
bool|RestrictSUIDSGID|yes
bool|LockPersonality|yes
bool|MemoryDenyWriteExecute|yes
enum|ProtectSystem|strict
contains|SystemCallFilter|@system-service
enum|SystemCallErrorNumber|EPERM
enum|UMask|0077
enum|User|root
enum|Group|root
set|RestrictAddressFamilies|AF_UNIX
set|CapabilityBoundingSet|CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER
paths|ReadOnlyPaths|/opt/probe-helper
EOF
}

# drop-in 是把加固项弄丢的最常见位置（systemd 允许空值 = 复位）。生效值已经能
# 反映结果；这里额外把“哪一行”指出来，避免运维对着 `systemctl show` 盲猜。
# ReadWritePaths/ReadOnlyPaths 不在此列：升级 drop-in **应该**追加写路径。
check_dropin_hardening_resets() {
    local dir file line key value hits=""
    local bool_keys=" $HARDENING_BOOL_KEYS "
    dir=$(dropin_dir)
    if [ ! -d "$dir" ]; then
        pass "没有 drop-in 目录（$dir）：主单元加固项不会被 drop-in 覆盖"
        return 0
    fi
    for file in "$dir"/*.conf; do
        [ -f "$file" ] || continue
        if [ -L "$file" ]; then
            warn "drop-in 是符号链接：$file（权限/属主需人工确认）"
        fi
        while IFS= read -r line || [ -n "$line" ]; do
            line=${line#"${line%%[![:space:]]*}"}
            case "$line" in
                '#'*|';'*|''|'['*) continue ;;
                *=*) ;;
                *) continue ;;
            esac
            key=${line%%=*}
            value=${line#*=}
            value=${value#"${value%%[![:space:]]*}"}
            case " $bool_keys " in
                *" $key "*)
                    if [ -z "$value" ]; then
                        hits="$hits
  $file: $key= （空值 = 复位/取消加固）"
                    elif [ "$(hardening_bool_verdict "$value")" != "ok" ]; then
                        hits="$hits
  $file: $key=$value （放宽）"
                    fi
                    ;;
            esac
            case "$key" in
                ProtectSystem)
                    if [ -z "$value" ] || [ "$value" != "strict" ]; then
                        hits="$hits
  $file: ProtectSystem=${value:-<空>} （期望 strict）"
                    fi
                    ;;
                SystemCallFilter|SystemCallErrorNumber|CapabilityBoundingSet|RestrictAddressFamilies)
                    if [ -z "$value" ]; then
                        hits="$hits
  $file: $key= （空值 = 复位该加固项）"
                    fi
                    ;;
            esac
        done < "$file"
    done
    if [ -z "$hits" ]; then
        pass "drop-in 没有复位/放宽加固项（$dir）"
    else
        fail "drop-in 复位或放宽了加固项：$hits"
        note "正确做法：drop-in 只追加 ReadWritePaths（升级路径），不改安全属性。"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# ReadWritePaths 语义比较（S3-1：不能靠精确 token 比较绕过）
#
# systemd 的路径列表允许三种等价写法，验收必须都认：
#   * '-' 前缀（路径不存在时不失败）：`ReadWritePaths=-/usr/local/bin`
#   * 尾随斜杠：`ReadWritePaths=/usr/local/bin/`
#   * 重复斜杠：`ReadWritePaths=/usr//local/bin`
# 归一化只做这三件事；**不做** realpath（路径可能还没创建，实时解析会引入新风险）。
# ---------------------------------------------------------------------------

normalize_path_token() {
    local token="$1"
    token=${token#-}
    while [ "${token#*//}" != "$token" ]; do
        token=${token//\/\//\/}
    done
    while [ "${#token}" -gt 1 ] && [ "${token%/}" != "$token" ]; do
        token=${token%/}
    done
    printf '%s' "$token"
}

# 含 . 或 .. 段的路径一律不参与“信任根边界”判断：词法折叠后才能看到真实落点，
# 直接拒绝比猜测上游 systemd 如何归一化更安全（S3 follow-up）。
token_has_parent_segment() {
    case "$1" in
        ..|../*|*/..|*/../*) return 0 ;;
        .|./*|*/.|*/*/./*|*/./*) return 0 ;;
    esac
    return 1
}

# 把一整个 ReadWritePaths 值（可能多 token）摊成“一行一个归一化路径”。
rw_tokens() {
    local token
    printf '%s\n' "$1" | tr '[:space:]' '\n' | while IFS= read -r token; do
        [ -n "$token" ] || continue
        normalize_path_token "$token"
        printf '\n'
    done
}

# $1=ReadWritePaths 值串（可多 token） $2=期望路径；命中返回 0。
rw_has_path() {
    local value="$1" needle token tokens
    needle=$(normalize_path_token "$2")
    [ -n "$needle" ] || return 1
    # 先把 token 摊完再比较：命中就 return 会让上游 printf 收到 EPIPE（CI 日志里
    # 会冒出 "write error: Broken pipe"），也不利于排查。
    tokens=$(rw_tokens "$value")
    [ -n "$tokens" ] || return 1
    while IFS= read -r token; do
        [ -n "$token" ] || continue
        if [ "$token" = "$needle" ]; then
            return 0
        fi
    done <<< "$tokens"
    return 1
}

# 读单个 unit/drop-in 文件里所有 ReadWritePaths= 行（systemd 允许多行累加）。
file_rw_value() {
    local file="$1" value="" line
    [ -f "$file" ] && [ -r "$file" ] || return 1
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line#"${line%%[![:space:]]*}"}
        case "$line" in
            '#'*|';'*|'') continue ;;
            ReadWritePaths=*) value="$value ${line#ReadWritePaths=}" ;;
        esac
    done < "$file"
    printf '%s' "$value"
}

dropin_dir() {
    printf '/etc/systemd/system/%s.d' "$UNIT"
}

upgrade_dropin_path() {
    printf '%s/%s' "$(dropin_dir)" "$UPGRADE_DROPIN_NAME"
}

# 该单元目录下所有生效片段（运维可能用别的名字装 drop-in）。
dropin_files() {
    local dir file
    dir=$(dropin_dir)
    [ -d "$dir" ] || return 0
    for file in "$dir"/*.conf; do
        [ -f "$file" ] || continue
        printf '%s\n' "$file"
    done
}

# unit 文件：优先 systemctl 的 FragmentPath，其次 --unit-file，最后 /etc 默认位置。
unit_fragment_path() {
    local fragment
    fragment=$(show_prop "$UNIT" FragmentPath)
    if [ -n "$fragment" ] && [ -f "$fragment" ]; then
        printf '%s' "$fragment"
        return 0
    fi
    if [ -n "$UNIT_FILE" ] && [ -f "$UNIT_FILE" ]; then
        printf '%s' "$UNIT_FILE"
        return 0
    fi
    if [ -f "/etc/systemd/system/$UNIT" ]; then
        printf '/etc/systemd/system/%s' "$UNIT"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# 升级开关的**独立**判据（S3-1）
#
# 旧实现只看 --check 的 upgrade_enabled：helper 二进制缺失时整段变 SKIP，
# 而“drop-in 没装”恰恰是启用升级后最容易漏的部署错误。这里改用三处**文件事实**：
#   1. /etc/probe-helper/env 里的 HELPER_ALLOW_UPGRADE（部署意图）；
#   2. systemd 生效的 Environment= 里的 HELPER_ALLOW_UPGRADE（unit/drop-in 里写的）；
#   3. helper --check 的 upgrade_enabled（有 helper 时的自洽性补充）。
# 任一为真 → 硬检查，helper 在不在都一样。
# ---------------------------------------------------------------------------

normalize_bool() {
    local raw
    raw=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
    case "$raw" in
        1|true|yes|on) printf 'true' ;;
        0|false|no|off|'') printf 'false' ;;
        *) printf 'invalid' ;;
    esac
}

unit_env_upgrade_flag() {
    local env_line
    env_line=$(show_prop "$UNIT" Environment)
    case " $env_line " in
        *" HELPER_ALLOW_UPGRADE="*)
            local raw
            raw=$(printf '%s' "$env_line" | tr ' ' '\n' \
                | sed -n 's/^HELPER_ALLOW_UPGRADE=//p' | tail -n 1)
            normalize_bool "$raw"
            ;;
        *) printf 'false' ;;
    esac
}

resolve_upgrade_switch() {
    UPGRADE_ENABLED_ENV=$(normalize_bool "$(env_file_value HELPER_ALLOW_UPGRADE || true)")
    UPGRADE_ENABLED_UNIT=$(unit_env_upgrade_flag)
}

# 需要硬检查吗？（env 文件 / systemd Environment / helper --check 任一为真）
upgrade_checks_required() {
    [ "$UPGRADE_ENABLED_ENV" = "true" ] && return 0
    [ "$UPGRADE_ENABLED_UNIT" = "true" ] && return 0
    [ "$UPGRADE_ENABLED" = "true" ] && return 0
    return 1
}

upgrade_switch_summary() {
    printf 'env-file=%s systemd-env=%s check=%s' \
        "${UPGRADE_ENABLED_ENV:-<未读>}" \
        "${UPGRADE_ENABLED_UNIT:-<未知>}" \
        "${UPGRADE_ENABLED:-<未运行>}"
}

# /var/lib/probe-helper 本身（或它的上级、updates/）一旦进了 ReadWritePaths，
# helper 就能改写信任根 allowlist.json。releases/ 是唯一被允许的状态子目录。
STATE_CONFLICT_REASON=""
state_dir_conflict() {
    local token
    token=$(normalize_path_token "$1")
    STATE_CONFLICT_REASON=""
    [ -n "$token" ] || return 1
    if token_has_parent_segment "$token"; then
        STATE_CONFLICT_REASON="包含 .. 路径段（必须先词法折叠/拒绝）"
        return 0
    fi
    case "$token" in
        "$RELEASES_DIR_PROTOCOL"|"$RELEASES_DIR_PROTOCOL"/*) return 1 ;;
    esac
    case "$token" in
        /)
            STATE_CONFLICT_REASON="放开了整个文件系统"
            return 0
            ;;
        "$STATE_DIR"|"$STATE_DIR"/*)
            STATE_CONFLICT_REASON="覆盖了状态目录（updates/allowlist.json 会变成 helper 可写）"
            return 0
            ;;
    esac
    case "$STATE_DIR" in
        "$token"|"$token"/*)
            STATE_CONFLICT_REASON="是 $STATE_DIR 的上级目录"
            return 0
            ;;
    esac
    return 1
}

# 断言某个 ReadWritePaths 值没有放开信任根（allowlist.json 必须保持 root-only）。
assert_trust_root_not_writable() {
    local value="$1" label="$2" token conflicts=""
    while IFS= read -r token; do
        [ -n "$token" ] || continue
        if state_dir_conflict "$token"; then
            conflicts="$conflicts $token（$STATE_CONFLICT_REASON）"
        fi
    done < <(rw_tokens "$value")
    if [ -z "$conflicts" ]; then
        pass "$label 没有放开 $STATE_DIR 或其上级（allowlist.json 仍只 root 可写）"
    else
        fail "$label 放开了信任根：$conflicts"
        note "只允许 $RELEASES_DIR_PROTOCOL（旧二进制备份）与 probe_bin 同目录；"
        note "不要放开 $STATE_DIR 或 $UPDATES_DIR_PROTOCOL（信任根在 updates/ 里）。"
    fi
}

# 默认只写 /xbits/etc 与 /run；启用升级时 drop-in 追加 probe_bin 同目录与 releases。
expected_readwrite_paths() {
    if upgrade_checks_required; then
        printf '/xbits/etc /run %s %s' "$(dirname "$PROBE_BIN")" "$RELEASES_DIR_PROTOCOL"
    else
        printf '/xbits/etc /run'
    fi
}

# 归一化 token 集合比较：缺路径 → FAIL，多路径 → FAIL（多一条写路径就是多一条根写面）。
assert_readwrite_paths() {
    local expected="$1" actual="$2" token missing="" extra=""
    while IFS= read -r token; do
        [ -n "$token" ] || continue
        if ! rw_has_path "$actual" "$token"; then
            missing="$missing $token"
        fi
    done < <(rw_tokens "$expected")
    while IFS= read -r token; do
        [ -n "$token" ] || continue
        if token_has_parent_segment "$token"; then
            extra="$extra $token(..)"
        elif ! rw_has_path "$expected" "$token"; then
            extra="$extra $token"
        fi
    done < <(rw_tokens "$actual")
    if [ -n "$missing" ]; then
        fail "systemd ReadWritePaths 缺少：$missing（期望 '$expected'，实际 '${actual:-<空>}'）"
    elif [ -n "$extra" ]; then
        fail "systemd ReadWritePaths 多出：$extra（期望 '$expected'，实际 '$actual'）"
        note "多一个可写目录就是多一条 root 写路径；确属需要时同步 DESIGN/ACCEPTANCE。"
    else
        pass "systemd ReadWritePaths=$expected（归一化后一致）"
    fi
}

# ---------------------------------------------------------------------------
# a1. 升级 drop-in：文件直读，不依赖 helper --check（S3-1/S1）
# ---------------------------------------------------------------------------

check_main_unit_write_scope() {
    local fragment value
    fragment=$(unit_fragment_path)
    if [ -z "$fragment" ] || [ ! -f "$fragment" ]; then
        skip "主单元文件不可读（FragmentPath/--unit-file 都没有）：跳过主单元写权限检查"
        return 0
    fi
    value=$(file_rw_value "$fragment" || true)
    local probe_dir offenders=""
    probe_dir=$(dirname "$PROBE_BIN")
    if rw_has_path "$value" "$probe_dir"; then
        offenders="$offenders $probe_dir"
    fi
    if rw_has_path "$value" "$RELEASES_DIR_PROTOCOL"; then
        offenders="$offenders $RELEASES_DIR_PROTOCOL"
    fi
    if [ -n "$offenders" ]; then
        fail "主单元文件自行放开了写权限：$offenders（应只放在升级 drop-in 里）"
    else
        pass "主单元文件未放开 $probe_dir / $RELEASES_DIR_PROTOCOL（写权限只由 drop-in 追加）"
    fi
    assert_trust_root_not_writable "$value" "主单元文件（$fragment）"
    return 0
}

check_upgrade_dropin() {
    section "a1. 升级 drop-in（ReadWritePaths 双路径）"
    local probe_dir dropin value rw needle others other
    probe_dir=$(dirname "$PROBE_BIN")
    dropin=$(upgrade_dropin_path)
    note "升级开关：$(upgrade_switch_summary)"
    note "drop-in 安装路径：$dropin（来自 deploy/probe-helper-upgrade.conf）"
    if [ "$UPGRADE_ENABLED_ENV" = "invalid" ] || [ "$UPGRADE_ENABLED_UNIT" = "invalid" ]; then
        fail "HELPER_ALLOW_UPGRADE 的值无法解析（只接受 0/1/true/false/yes/no/on/off）；helper --check 会拒绝启动"
    fi
    if [ -n "$UPGRADE_ENABLED" ] && [ "$UPGRADE_ENABLED_ENV" != "invalid" ] \
        && [ "$UPGRADE_ENABLED" != "$UPGRADE_ENABLED_ENV" ]; then
        warn "升级开关不一致：env 文件=$UPGRADE_ENABLED_ENV，helper --check=$UPGRADE_ENABLED（改了 env 没重启？按任一为真硬检查）"
    fi
    if ! upgrade_checks_required; then
        skip "升级未启用（$(upgrade_switch_summary)）：不要求 drop-in（本期 501 不写 probe_bin/releases）"
        if [ -f "$dropin" ]; then
            warn "drop-in 已存在但升级未启用：$dropin（写权限比需要的大；确认是否有意保留）"
        fi
        check_main_unit_write_scope
        return 0
    fi
    note "升级已启用：暂存需要 $probe_dir 可写，备份旧二进制需要 $RELEASES_DIR_PROTOCOL 可写"
    note "（ProtectSystem=strict 下两者默认只读，缺 drop-in 会 EROFS，DESIGN §14.4/§14.5）"
    if [ -f "$dropin" ]; then
        pass "升级 drop-in 存在：$dropin"
        value=$(file_rw_value "$dropin" || true)
        if [ -z "$(printf '%s' "$value" | tr -d '[:space:]')" ]; then
            fail "升级 drop-in 没有生效的 ReadWritePaths= 行：$dropin"
        else
            if rw_has_path "$value" "$probe_dir"; then
                pass "drop-in 的 ReadWritePaths 含 probe_bin 目录 $probe_dir"
            else
                fail "drop-in 的 ReadWritePaths 不含 $probe_dir（改这一行或用 --probe-bin 对齐）"
            fi
            if rw_has_path "$value" "$RELEASES_DIR_PROTOCOL"; then
                pass "drop-in 的 ReadWritePaths 含 releases 目录 $RELEASES_DIR_PROTOCOL"
            else
                fail "drop-in 的 ReadWritePaths 不含 $RELEASES_DIR_PROTOCOL（备份旧二进制会 EROFS）"
            fi
            assert_trust_root_not_writable "$value" "升级 drop-in（$dropin）"
        fi
    else
        fail "缺少升级 drop-in：$dropin（启用 HELPER_ALLOW_UPGRADE 前必须安装 deploy/probe-helper-upgrade.conf）"
        # 运维可能用别的名字装过片段：列出来，避免“明明装了却判 FAIL”无从下手。
        others=$(dropin_files || true)
        if [ -n "$others" ]; then
            while IFS= read -r other; do
                [ -n "$other" ] || continue
                note "发现其它 drop-in 片段：$other（本脚本按 $UPGRADE_DROPIN_NAME 判定，确认这一个是等效的）"
            done <<< "$others"
        fi
    fi
    # 生效值：主单元 + 所有 drop-in 的合并结果（需要 daemon-reload + 重启）。
    rw=$(show_prop "$UNIT" ReadWritePaths)
    if [ -z "$(printf '%s' "$rw" | tr -d '[:space:]')" ]; then
        warn "读不到生效的 ReadWritePaths（systemctl show 无输出）：跳过生效值检查"
    else
        for needle in "$probe_dir" "$RELEASES_DIR_PROTOCOL"; do
            if rw_has_path "$rw" "$needle"; then
                pass "生效的 systemd ReadWritePaths 含 $needle"
            else
                fail "生效的 systemd ReadWritePaths 不含 $needle（实际 '${rw}'）：drop-in 未安装、未 daemon-reload 或未重启"
            fi
        done
        assert_trust_root_not_writable "$rw" "生效的 systemd ReadWritePaths"
    fi
    check_main_unit_write_scope
    note "drop-in 会让 systemd-analyze security 的暴露面分数变差（多两个可写目录）；"
    note "只在启用升级的机器上装，不要跟主单元一起默认下发（systemd-analyze security $UNIT）。"
    return 0
}

# ---------------------------------------------------------------------------
# a2. 升级目录与信任根权限（S3-2）：父目录/releases/updates 0700 root、allowlist 0600 root
# ---------------------------------------------------------------------------

# $1=path $2=期望模式(stat %a) $3=期望 uid $4=期望 gid $5=标签 $6=缺失策略 fail|skip
assert_path_perms() {
    local path="$1" want_mode="$2" want_uid="$3" want_gid="$4" label="$5" policy="${6:-skip}"
    if [ ! -e "$path" ]; then
        if [ "$policy" = "fail" ]; then
            fail "$label 缺失：$path（启用升级时必须由部署创建）"
        else
            skip "$label 不存在：$path（升级未启用，本期 501 不写盘；启用前必须创建）"
        fi
        return 0
    fi
    if [ -L "$path" ]; then
        # 权限检查会跟随符号链接，信任根/备份目录必须是真目录。
        if upgrade_checks_required; then
            fail "$label 不能是符号链接：$path"
        else
            warn "$label 是符号链接：$path（启用升级前必须换成真目录/文件）"
        fi
        return 0
    fi
    local mode uid gid detail
    mode=$(stat -c '%a' "$path" 2>/dev/null || true)
    uid=$(stat -c '%u' "$path" 2>/dev/null || true)
    gid=$(stat -c '%g' "$path" 2>/dev/null || true)
    detail="实际 ${mode:-?} uid=${uid:-?} gid=${gid:-?}"
    if [ "$mode" = "$want_mode" ] && [ "$uid" = "$want_uid" ] && [ "$gid" = "$want_gid" ]; then
        pass "$label：$want_mode root:root（$path）"
        return 0
    fi
    if upgrade_checks_required; then
        fail "$label：期望 $want_mode root:root，$detail（DESIGN §14.5）"
    else
        warn "$label：期望 $want_mode root:root，$detail"
        note "升级未启用（$(upgrade_switch_summary)）：本期不写该路径，不硬失败；启用升级前必须修正。"
    fi
    return 0
}

check_upgrade_state_dirs() {
    section "a2. 升级目录与信任根权限"
    local policy="skip"
    if upgrade_checks_required; then
        policy="fail"
    fi
    note "升级开关：$(upgrade_switch_summary)"
    note "部署要求：install -d -m 0700 -o root -g root $STATE_DIR{,/updates,/releases}；"
    note "          allowlist.json 由 root/运维用 install -m 0600 放进去（BFF 不写这个目录）"
    assert_path_perms "$STATE_DIR" 700 0 0 "$STATE_DIR 父目录" "$policy"
    assert_path_perms "$RELEASES_DIR_PROTOCOL" 700 0 0 "releases 目录（升级备份）" "$policy"
    assert_path_perms "$UPDATES_DIR_PROTOCOL" 700 0 0 "updates 目录（artifact 落盘）" "$policy"
    assert_path_perms "$UPDATES_DIR_PROTOCOL/$ALLOWLIST_NAME" 600 0 0 \
        "allowlist.json（内容 sha256 信任根）" "$policy"
    if [ "$policy" = "skip" ]; then
        note "allowlist.json 存在时必须 0600 root:root；本期 501 不读它，启用升级前是硬要求。"
    fi
    return 0
}

check_unit() {
    section "a. systemd 单元与加固（生效值 / 合并 drop-in）"
    local state load
    state=$(systemctl is-active "$UNIT" 2>/dev/null || true)
    if [ "$state" = "active" ]; then
        pass "unit $UNIT is-active=active"
    else
        fail "unit $UNIT is-active=${state:-<空>}（期望 active）"
    fi
    load=$(show_prop "$UNIT" LoadState)
    if [ "$load" = "loaded" ]; then
        pass "unit $UNIT LoadState=loaded"
    else
        fail "unit $UNIT LoadState=${load:-<空>}（期望 loaded）"
    fi
    # S3：ExecStart 必须就是脚本 section 0 自检的那个二进制。不对的话，后面所有
    # “helper --check / 开关 / 动作清单”验的都是另一个程序，整份验收不成立。
    local exec_start exec_path verdict
    exec_start=$(show_prop "$UNIT" ExecStart)
    exec_path=""
    if ! exec_path=$(exec_start_path "$exec_start"); then
        exec_path=""
    fi
    verdict=$(helper_path_verdict "$exec_path" "$HELPER_BIN")
    case "$verdict" in
        match)
            pass "unit $UNIT ExecStart 与 --helper-bin 指向同一个文件（$exec_path）"
            ;;
        missing)
            fail "unit $UNIT 的 ExecStart 无法解析（${exec_start:-<空>}）"
            note "期望形如 { path=/opt/probe-helper/venv/bin/probe-helper ; argv[]=... }。"
            ;;
        missing-helper)
            fail "--helper-bin 为空：无法与 unit $UNIT 的 ExecStart 比较"
            ;;
        *)
            fail "unit $UNIT 的 ExecStart=$exec_path 与 --helper-bin=$HELPER_BIN 不是同一个文件"
            note "section 0 自检的二进制必须就是 systemd 实际启动的那个；用 --helper-bin=$exec_path 重跑。"
            ;;
    esac
    note "以下加固项读自 systemctl show 的**合并后生效值**（主单元 + 所有 drop-in）"
    local kind prop expected
    while IFS='|' read -r kind prop expected; do
        [ -n "$prop" ] || continue
        assert_effective_hardening "$prop" "$expected" "$kind"
    done < <(hardening_effective_table)
    # 路径比较走归一化 token 集合：允许 systemd 的 '-' 前缀/尾随斜杠写法（S3-1）。
    assert_readwrite_paths "$(expected_readwrite_paths)" "$(show_prop "$UNIT" ReadWritePaths)"
    # drop-in 可以复位/放宽上面任何一项（空值 = 复位）：指出具体文件行。
    check_dropin_hardening_resets

    local fragment expected_line missing="" total=0
    fragment=$(show_prop "$UNIT" FragmentPath)
    if [ -z "$fragment" ] || [ ! -f "$fragment" ]; then
        fail "unit 文件：FragmentPath 不存在（${fragment:-<空>}）"
        return 0
    fi
    pass "unit 文件：$fragment"
    while IFS= read -r expected_line; do
        [ -n "$expected_line" ] || continue
        total=$((total + 1))
        if ! grep -qxF -- "$expected_line" "$fragment"; then
            missing="$missing
  $expected_line"
        fi
    done < <(hardening_expected_lines; printf 'RuntimeDirectory=probe-helper\n')
    if [ -z "$missing" ]; then
        pass "unit 文件含 $total/$total 加固指令"
    else
        fail "unit 文件缺少加固指令：$missing"
        note "生效值已单独断言：这里拦住'线上文件被手改、daemon-reload 后才发现'的情况。"
    fi

    local shipped=""
    if [ -n "$UNIT_FILE" ]; then
        shipped="$UNIT_FILE"
    elif [ -f /opt/probe-helper/deploy/probe-helper.service ]; then
        shipped=/opt/probe-helper/deploy/probe-helper.service
    fi
    if [ -z "$shipped" ]; then
        skip "与仓库单元副本比对（未提供 --unit-file，/opt 下也没有 deploy 副本）"
    elif [ ! -f "$shipped" ]; then
        fail "单元副本不存在：$shipped"
    elif cmp -s "$shipped" "$fragment"; then
        pass "线上单元与仓库副本逐字节一致（$shipped）"
    else
        warn "线上单元与仓库副本不同（$shipped）；请确认差异是有意的"
        note "diff：diff -u '$shipped' '$fragment'"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# b. socket 文件与权限
# ---------------------------------------------------------------------------

check_socket() {
    section "b. socket 文件与权限"
    if [ ! -e "$SOCKET_PATH" ]; then
        fail "socket 不存在：$SOCKET_PATH（helper 未启动或 HELPER_SOCKET_PATH 不一致）"
        return 0
    fi
    if [ -L "$SOCKET_PATH" ]; then
        fail "socket 路径是符号链接：$SOCKET_PATH"
        return 0
    fi
    local mode uid gid ftype
    mode=$(stat -c '%a' "$SOCKET_PATH" 2>/dev/null || true)
    uid=$(stat -c '%u' "$SOCKET_PATH" 2>/dev/null || true)
    gid=$(stat -c '%g' "$SOCKET_PATH" 2>/dev/null || true)
    ftype=$(stat -c '%F' "$SOCKET_PATH" 2>/dev/null || true)
    if [ "$ftype" = "socket" ]; then
        pass "socket 类型：socket"
    else
        fail "socket 类型：期望 socket，实际 '${ftype:-<空>}'"
    fi
    if [ "$mode" = "660" ]; then
        pass "socket 权限：0660"
    else
        fail "socket 权限：期望 0660，实际 ${mode:-<空>}"
    fi
    if [ -z "$EXPECTED_UID" ] || [ "$EXPECTED_UID" = "0" ]; then
        fail "socket 属主 uid：helper 的 allowed_uid 为 ${EXPECTED_UID:-<未知>}（期望非 root 的 ${HELPER_USER}）"
    elif [ "$uid" = "$EXPECTED_UID" ]; then
        pass "socket 属主 uid=$uid（$(stat -c '%U' "$SOCKET_PATH" 2>/dev/null || true)）"
    else
        fail "socket 属主 uid：期望 $EXPECTED_UID（$(stat -c '%U' "$SOCKET_PATH" 2>/dev/null || true)），实际 $uid"
    fi
    if [ -z "$EXPECTED_GID" ]; then
        warn "socket 属组：allowed_gid 未知，跳过（helper --check 未提供且无法解析 $HELPER_USER）"
    elif [ "$gid" = "$EXPECTED_GID" ]; then
        pass "socket 属组 gid=$gid（$(stat -c '%G' "$SOCKET_PATH" 2>/dev/null || true)）"
    else
        fail "socket 属组：期望 $EXPECTED_GID（$(stat -c '%G' "$SOCKET_PATH" 2>/dev/null || true)），实际 $gid"
    fi
    note "stat：$(stat -c '%a %U %G %F' "$SOCKET_PATH" 2>/dev/null || true)"
    return 0
}

# ---------------------------------------------------------------------------
# b2. 文件属主（chown）
# ---------------------------------------------------------------------------

check_ownership() {
    section "b2. 文件属主（chown）"
    if [ ! -e "$CONFIG_PATH" ]; then
        fail "配置文件不存在：$CONFIG_PATH（部署必须先提供）"
    else
        local mode uid gid
        mode=$(stat -c '%a' "$CONFIG_PATH" 2>/dev/null || true)
        uid=$(stat -c '%u' "$CONFIG_PATH" 2>/dev/null || true)
        gid=$(stat -c '%g' "$CONFIG_PATH" 2>/dev/null || true)
        if [ "$mode" = "640" ]; then
            pass "配置文件权限：0640"
        else
            fail "配置文件权限：期望 0640，实际 ${mode:-<空>}"
        fi
        if [ "$uid" = "0" ]; then
            pass "配置文件属主：root"
        else
            fail "配置文件属主：期望 root(0)，实际 uid=$uid"
        fi
        if [ -z "$CONFIG_GID" ]; then
            if [ "$HELPER_CHECK_RAN" -eq 0 ]; then
                skip "配置文件属组：无法得知 HELPER_CONFIG_GROUP（helper --check 未运行）"
            else
                fail "配置文件属组：无法解析 HELPER_CONFIG_GROUP（${CONFIG_GROUP:-<未配置>}）"
                note "组名不存在时 helper --check 会退出 2；apply 后 probe 读不到 0640 文件。"
            fi
        elif [ "$gid" = "$CONFIG_GID" ]; then
            pass "配置文件属组 gid=$gid（$(stat -c '%G' "$CONFIG_PATH" 2>/dev/null || true)）"
        else
            fail "配置文件属组：期望 $CONFIG_GID（$(stat -c '%G' "$CONFIG_PATH" 2>/dev/null || true)），实际 $gid"
            note "旧文件可能保留部署前的属组；下一次 config.apply 会重新 chown 到目标属组。"
        fi
        note "stat：$(stat -c '%a %U %G' "$CONFIG_PATH" 2>/dev/null || true)"
    fi

    if [ -d "$REVISIONS_DIR" ]; then
        local rev_mode rev_uid
        rev_mode=$(stat -c '%a' "$REVISIONS_DIR" 2>/dev/null || true)
        rev_uid=$(stat -c '%u' "$REVISIONS_DIR" 2>/dev/null || true)
        if [ "$rev_mode" = "700" ] && [ "$rev_uid" = "0" ]; then
            pass "revisions 目录：0700 root（$REVISIONS_DIR）"
        else
            fail "revisions 目录：期望 0700 root，实际 ${rev_mode:-?} uid=$rev_uid（$REVISIONS_DIR）"
        fi
    else
        skip "revisions 目录不存在（尚未执行过 apply，属正常）；$REVISIONS_DIR"
    fi

    if [ -d "$DRAFTS_DIR" ]; then
        local draft_mode draft_uid
        draft_mode=$(stat -c '%a' "$DRAFTS_DIR" 2>/dev/null || true)
        draft_uid=$(stat -c '%u' "$DRAFTS_DIR" 2>/dev/null || true)
        if [ "$draft_mode" = "700" ] && [ "$draft_uid" = "0" ]; then
            pass "drafts 目录：0700 root（$DRAFTS_DIR）"
        else
            fail "drafts 目录：期望 0700 root，实际 ${draft_mode:-?} uid=$draft_uid（$DRAFTS_DIR）"
        fi
    else
        warn "drafts 目录不存在：$DRAFTS_DIR（helper 启动时应创建；若单元未启动可忽略）"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# d. SO_PEERCRED
# ---------------------------------------------------------------------------

check_peer() {
    section "c. SO_PEERCRED 鉴权"
    local user_uid
    user_uid=$(resolve_uid_spec "$HELPER_USER")
    if [ -z "$user_uid" ]; then
        fail "用户不存在或无法解析：$HELPER_USER"
        return 0
    fi
    if ! id -u "$HELPER_USER" >/dev/null 2>&1; then
        warn "--user=$HELPER_USER 是数字 uid，无法用 runuser/setpriv 降权做 ping；跳过"
        skip "以 $HELPER_USER ping"
        skip "未授权身份被拒"
        return 0
    fi

    helper_call_as "$HELPER_USER" ping '{}'
    if [ "$CLIENT_RC" -eq 127 ]; then
        fail "无法降权到 $HELPER_USER：runuser/setpriv 不可用"
    elif [ "$CLIENT_RC" -ne 0 ]; then
        fail "以 $HELPER_USER ping 失败：${CLIENT_ERR}"
    elif json_get "ok" "$RESP" && [ "$JV" = "true" ] && [ "$(get_field "result.pong" "$RESP")" = "true" ]; then
        pass "以 $HELPER_USER ping 成功（version=$(get_field "result.version" "$RESP")）"
    else
        fail "以 $HELPER_USER ping 被拒：code=$(get_field "error.code" "$RESP") message=$(get_field "error.message" "$RESP")"
    fi

    local nobody="nobody"
    if ! id -u "$nobody" >/dev/null 2>&1; then
        skip "系统没有 $nobody 用户，跳过未授权对端检查"
    else
        helper_call_as "$nobody" ping '{}'
        if [ "$CLIENT_RC" -eq 0 ]; then
            local code
            code=$(get_field "error.code" "$RESP")
            if [ "$code" = "peer_not_allowed" ]; then
                pass "以 $nobody 连接被 SO_PEERCRED 拒绝（peer_not_allowed）"
            elif json_get "ok" "$RESP" && [ "$JV" = "true" ]; then
                fail "以 $nobody ping 竟然成功：peer 鉴权失效"
            else
                fail "以 $nobody 连接返回非预期结果：$(printf '%s' "$RESP" | cut -c1-200)"
            fi
        elif [ "$CLIENT_RC" -eq 127 ]; then
            fail "无法降权到 $nobody：runuser/setpriv 不可用"
        else
            case "$CLIENT_ERR" in
                *"client_error connect"*"errno=13 type="*|*"client_error connect"*"errno=1 type="*)
                    pass "以 $nobody 连接被 socket 模式 0660 拒绝（DAC：EACCES/EPERM）"
                    note "SO_PEERCRED 是第二道闸门；默认部署里未授权用户在 connect() 就被模式挡住，"
                    note "看不到 peer_not_allowed。要直接验证 peer 分支：见 ACCEPTANCE.md HA-16。"
                    ;;
                *"client_error connect"*"errno=2 type="*|*"client_error connect"*"errno=111 type="*)
                    fail "以 $nobody 连接失败：socket 不存在或 helper 未监听（${CLIENT_ERR}）"
                    ;;
                *)
                    fail "以 $nobody 连接出现非预期错误：${CLIENT_ERR}"
                    ;;
            esac
        fi
    fi

    # HELPER_ALLOW_ROOT=0 时，root 绕过 DAC 直接进 SO_PEERCRED 判定，可覆盖 peer 拒绝分支。
    if [ "$ALLOW_ROOT" = "false" ]; then
        helper_call ping '{}'
        if [ "$CLIENT_RC" -eq 0 ] && [ "$(get_field "error.code" "$RESP")" = "peer_not_allowed" ]; then
            pass "HELPER_ALLOW_ROOT=0：root 被 peer_not_allowed 拒绝（SO_PEERCRED 分支已覆盖）"
        else
            fail "HELPER_ALLOW_ROOT=0 但 root 调用未被 peer_not_allowed 拒绝（code=$(get_field "error.code" "$RESP")）"
        fi
    else
        skip "HELPER_ALLOW_ROOT=${ALLOW_ROOT:-<未知>}：root 属允许对端，不测 root 被拒分支（见 ACCEPTANCE.md HA-16）"
    fi
    if [ "$ROOT_ALLOWED" -eq 0 ]; then
        warn "HELPER_ALLOW_ROOT=0：脚本以 root 发起动作会被拒绝，d..h 节将 SKIP；"
        note "请按 ACCEPTANCE.md HA-11 用 probe-ui 身份手动验收，或临时把 HELPER_ALLOW_ROOT 设为 1。"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# e. config.validate
# ---------------------------------------------------------------------------

check_validate() {
    section "d. config.validate"
    if [ "$ROOT_ALLOWED" -eq 0 ]; then
        skip "HELPER_ALLOW_ROOT=0：以 root 调用会被 peer_not_allowed 拒绝，跳过本节"
        return 0
    fi
    local params
    params=$(json_obj path "$CONFIG_PATH")
    helper_call config.validate "$params"
    if [ "$CLIENT_RC" -ne 0 ]; then
        fail "config.validate $CONFIG_PATH（客户端失败：${CLIENT_ERR}）"
    else
        local code
        code=$(get_field "error.code" "$RESP")
        if json_get "ok" "$RESP" && [ "$JV" = "true" ] \
            && [ "$(get_field "result.valid" "$RESP")" = "true" ] \
            && [ "$(get_field "result.exit_code" "$RESP")" = "0" ]; then
            pass "config.validate $CONFIG_PATH → valid=true exit_code=0"
        else
            fail "config.validate $CONFIG_PATH → ok=$(get_field "ok" "$RESP") code=${code:-<none>} valid=$(get_field "result.valid" "$RESP") exit_code=$(get_field "result.exit_code" "$RESP")"
            if [ "$code" = "upstream_failed" ] || [ "$code" = "config_invalid" ]; then
                note "message：$(get_field "error.message" "$RESP" | cut -c1-300)"
                note "若 message 含 EPERM：先确认 probe 能在加固下执行（MemoryDenyWriteExecute/"
                note "SystemCallFilter）；见 ACCEPTANCE.md 的 EPERM 排查。"
            fi
        fi
    fi

    assert_helper_error "config.validate /etc/passwd → path_not_allowed" \
        config.validate "$(json_obj path /etc/passwd)" path_not_allowed
    assert_helper_error "config.validate ../etc/x.json → path_not_allowed" \
        config.validate "$(json_obj path ../etc/x.json)" path_not_allowed
    assert_helper_error "config.validate /xbits/etc/../probe.json → path_not_allowed" \
        config.validate "$(json_obj path /xbits/etc/../probe.json)" path_not_allowed
    assert_helper_error "config.validate 不存在文件 → path_not_allowed" \
        config.validate "$(json_obj path "/xbits/etc/verify-helper-missing-$$.json")" path_not_allowed
    return 0
}

# ---------------------------------------------------------------------------
# f. config.validate_content（验证 probe 子进程在 systemd 加固下可用）
# ---------------------------------------------------------------------------

check_validate_content() {
    section "e. config.validate_content"
    if [ "$ROOT_ALLOWED" -eq 0 ]; then
        skip "HELPER_ALLOW_ROOT=0：以 root 调用会被 peer_not_allowed 拒绝，跳过本节"
        return 0
    fi
    if [ ! -r "$CONFIG_PATH" ]; then
        fail "无法读取配置：$CONFIG_PATH"
        return 0
    fi
    local size=0
    size=$(stat -c '%s' "$CONFIG_PATH" 2>/dev/null || true)
    if [ -n "$MAX_CONTENT_BYTES" ] && [ -n "$size" ] && [ "$size" -gt "$MAX_CONTENT_BYTES" ]; then
        fail "配置 $size 字节超过 helper 正文上限 $MAX_CONTENT_BYTES 字节，无法经 validate_content 校验"
        return 0
    fi
    helper_call config.validate_content '{}' "" "$CONFIG_PATH"
    if [ "$CLIENT_RC" -ne 0 ]; then
        fail "config.validate_content（客户端失败：${CLIENT_ERR}）"
        return 0
    fi
    local code
    code=$(get_field "error.code" "$RESP")
    if json_get "ok" "$RESP" && [ "$JV" = "true" ] \
        && [ "$(get_field "result.valid" "$RESP")" = "true" ] \
        && [ "$(get_field "result.exit_code" "$RESP")" = "0" ]; then
        pass "config.validate_content（${size} 字节）→ valid=true exit_code=0"
        note "probe --check-config 在 MemoryDenyWriteExecute/SystemCallFilter 下可正常执行"
    else
        fail "config.validate_content → ok=$(get_field "ok" "$RESP") code=${code:-<none>} valid=$(get_field "result.valid" "$RESP") exit_code=$(get_field "result.exit_code" "$RESP")"
        note "message：$(get_field "error.message" "$RESP" | cut -c1-300)"
        if [ "$code" = "upstream_failed" ]; then
            note "EPERM/超时通常来自 systemd 加固或 probe 二进制缺失；见 ACCEPTANCE.md。"
        fi
    fi
    return 0
}

# ---------------------------------------------------------------------------
# g. config.revisions（只读）
# ---------------------------------------------------------------------------

check_revisions() {
    section "f. config.revisions"
    if [ "$ROOT_ALLOWED" -eq 0 ]; then
        skip "HELPER_ALLOW_ROOT=0：以 root 调用会被 peer_not_allowed 拒绝，跳过本节"
        return 0
    fi
    if [ ! -r "$CONFIG_PATH" ]; then
        fail "无法读取配置：$CONFIG_PATH"
        return 0
    fi
    helper_call config.revisions '{}'
    if [ "$CLIENT_RC" -ne 0 ]; then
        fail "config.revisions（客户端失败：${CLIENT_ERR}）"
        return 0
    fi
    if ! json_get "ok" "$RESP" || [ "$JV" != "true" ]; then
        fail "config.revisions → ok=$(get_field "ok" "$RESP") code=$(get_field "error.code" "$RESP")"
        return 0
    fi
    local active expected
    active=$(get_field "result.active" "$RESP")
    expected=$(sha256_file "$CONFIG_PATH")
    if [ "$active" = "$expected" ]; then
        pass "config.revisions active 与 sha256sum $CONFIG_PATH 一致（$active）"
    else
        fail "config.revisions active=${active:-<空>}，sha256sum=${expected}"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# h. --apply-test（破坏性，默认关闭）
# ---------------------------------------------------------------------------

confirm_action() {
    local word="$1" description="$2" answer=""
    printf '\n[warn] %s\n' "$description"
    printf '输入 %s 继续，其它任意输入取消：' "$word"
    read -r answer || true
    [ "$answer" = "$word" ]
}

# ---------------------------------------------------------------------------
# 备份目录（QA P1：/var/tmp 备份根可被符号链接劫持）
#
# 旧实现直接 `mkdir -p /var/tmp/probe-helper-accept` 再 `mktemp -d` 到里面：
# `/var/tmp` 是 1777 sticky 公共目录，尚未存在的固定名字可以被另一个本地用户
# 预先做成指向任意目录的符号链接；`mkdir -p` 会跟随它，备份（含令牌/完整配置）
# 就落到攻击者选定的位置。而且旧实现不校验属主/权限。
#
# 现在：
#   1. 备份根必须**已存在**且是目录，realpath 后落在 BACKUP_ALLOWED_ROOTS（/var/tmp|/tmp）
#      内，属主为 root 或当前用户（不跟随“尚未存在”的名字去创建）；
#   2. 真正归档的目录一律用 `mktemp -d` 在已验证的根下现建（0700），
#      建完再校验“真目录/非符号链接/属主=当前用户/组其他无任何权限”；
#   3. 备份文件的 realpath 仍必须在该私有目录内（挡中途被换成符号链接）。
# ---------------------------------------------------------------------------

# 纯函数：$1 是否等于/位于 $2（空格分隔的允许根）之下。
path_under_roots() {
    local path="$1" roots="${2:-$BACKUP_ALLOWED_ROOTS}" root
    [ -n "$path" ] || return 1
    for root in $roots; do
        case "$root" in
            /*) ;;
            *) continue ;;
        esac
        if [ "$root" = "/" ]; then
            return 0
        fi
        case "$path" in
            "$root"|"$root"/*) return 0 ;;
        esac
    done
    return 1
}

# 把允许根各自 realpath 化（例如 /var/tmp -> /private/var/tmp 这类挂载/软链接写法）：
# 备份根已经 realpath 过，两边必须用同一套坐标系比较。
resolve_backup_roots() {
    local root real out=""
    for root in $BACKUP_ALLOWED_ROOTS; do
        real=$(realpath -e -- "$root" 2>/dev/null || true)
        [ -n "$real" ] || real=$root
        out="$out $real"
    done
    printf '%s' "${out# }"
}

# 纯函数：私有目录 = 真目录 + 非符号链接 + 属主=当前用户 + 组/其他无任何权限。
private_dir_ok() {
    local path="$1" mode
    [ -d "$path" ] || return 1
    if [ -L "$path" ]; then
        return 1
    fi
    [ "$(stat -c '%u' "$path" 2>/dev/null || true)" = "$(id -u)" ] || return 1
    mode=$(stat -c '%a' "$path" 2>/dev/null || true)
    [ -n "$mode" ] || return 1
    # 组/其他只要有任何权限位就拒绝（算术按八进制：mode 前补 0）。
    if [ $(( 0$mode & 0077 )) -ne 0 ]; then
        return 1
    fi
    return 0
}

# 创建本次验收的私有备份目录；成功时打印目录路径（0700，属主=当前用户）。
create_backup_dir() {
    local base="${VERIFY_BACKUP_ROOT:-/var/tmp}" base_real dir owner
    case "$base" in
        /*) ;;
        *)
            printf '备份根必须是绝对路径：%s\n' "$base" >&2
            return 1
            ;;
    esac
    # 备份根必须**已存在**：同机其他用户可以在 1777 目录里预先用符号链接占住一个
    # 尚未存在的名字，`mkdir -p` 会跟着它建到别的目录去。只接受已经存在且解析后
    # 仍落在允许根内的目录（自定义根请预先 `install -d -m 0700 -o root -g root`）。
    if [ ! -d "$base" ]; then
        printf '备份根不存在或不是目录（需预先创建）：%s\n' "$base" >&2
        return 1
    fi
    base_real=$(realpath -e -- "$base" 2>/dev/null) || {
        printf '无法解析备份根：%s\n' "$base" >&2
        return 1
    }
    if [ -L "$base" ]; then
        printf '注意：备份根是符号链接，已按 realpath 校验落点：%s -> %s\n' \
            "$base" "$base_real" >&2
    fi
    if ! path_under_roots "$base_real" "$(resolve_backup_roots)"; then
        printf '备份根不在允许目录内（%s）：%s\n' "$BACKUP_ALLOWED_ROOTS" "$base_real" >&2
        return 1
    fi
    owner=$(stat -c '%u' "$base_real" 2>/dev/null || true)
    if [ "$owner" != "0" ] && [ "$owner" != "$(id -u)" ]; then
        printf '备份根属主不是 root/当前用户（uid=%s）：%s\n' "${owner:-?}" "$base_real" >&2
        return 1
    fi
    dir=$(mktemp -d "$base_real/probe-helper-accept.XXXXXX") || {
        printf '无法在 %s 下创建备份目录\n' "$base_real" >&2
        return 1
    }
    dir=$(realpath -e -- "$dir" 2>/dev/null) || {
        printf '无法解析新建的备份目录\n' >&2
        return 1
    }
    if ! path_under_roots "$dir" "$base_real" || ! private_dir_ok "$dir"; then
        printf '备份目录不是私有真目录（0700/属主/非符号链接）：%s\n' "$dir" >&2
        rm -rf -- "$dir" 2>/dev/null || true
        return 1
    fi
    printf '%s' "$dir"
    return 0
}

check_apply() {
    section "g. config.apply 写路径（--apply-test）"
    if [ "$APPLY_TEST" -eq 0 ]; then
        skip "config.apply 写路径（未指定 --apply-test）"
        return 0
    fi
    if [ "$ROOT_ALLOWED" -eq 0 ]; then
        skip "HELPER_ALLOW_ROOT=0：以 root 调用会被 peer_not_allowed 拒绝，跳过本节"
        return 0
    fi

    if [ -z "$HELPER_TARGET" ]; then
        if [ "$HELPER_CHECK_RAN" -eq 0 ]; then
            skip "config.target 未知（helper --check 未运行），拒绝写盘"
        else
            fail "helper --check 未提供 config.target，拒绝执行 apply 验收"
        fi
        return 0
    fi
    if ! same_path "$HELPER_TARGET" "$CONFIG_PATH"; then
        fail "config.apply 固定写 $HELPER_TARGET，与 --config=$CONFIG_PATH 不同，拒绝执行"
        return 0
    fi
    if [ ! -r "$CONFIG_PATH" ]; then
        fail "无法读取配置：$CONFIG_PATH"
        return 0
    fi
    if [ -z "$APPLY_ENABLED" ]; then
        if [ "$HELPER_CHECK_RAN" -eq 0 ]; then
            skip "无法确认 config.apply 开关（helper --check 未运行），拒绝写盘"
        else
            fail "无法确认 config.apply 开关（helper --check 未提供 apply_enabled），拒绝写盘"
        fi
        return 0
    fi
    if [ "$APPLY_ENABLED" != "true" ]; then
        warn "HELPER_ALLOW_CONFIG_APPLY=0：跳过 apply 写路径验收"
        return 0
    fi
    if [ "$ASSUME_YES" -ne 1 ] && [ ! -t 0 ]; then
        fail "--apply-test 需要交互确认；非交互环境请显式加 --yes"
        return 0
    fi
    if ! confirm_action "apply" "将把 $CONFIG_PATH 的当前内容重新 apply 一次（会写盘并新增一条 revision）。"; then
        skip "config.apply 测试已取消"
        return 0
    fi

    local backup_dir="" before
    if ! backup_dir=$(create_backup_dir); then
        fail "无法创建私有备份目录（根：${VERIFY_BACKUP_ROOT:-/var/tmp}；拒绝符号链接/非 root 属主/组其他可写）"
        note "可用 VERIFY_BACKUP_ROOT 指定另一个根（限 $BACKUP_ALLOWED_ROOTS）；不要用可被他人预置的固定路径。"
        return 0
    fi
    if ! cp -a "$CONFIG_PATH" "$backup_dir/probe.json"; then
        fail "无法备份配置到 $backup_dir/probe.json"
        return 0
    fi
    if [ -L "$backup_dir/probe.json" ] \
        || ! path_under_roots "$(realpath -e -- "$backup_dir/probe.json" 2>/dev/null || true)" "$backup_dir"; then
        fail "备份文件落点异常（可能是符号链接/被重定向）：$backup_dir/probe.json"
        return 0
    fi
    before=$(sha256_file "$CONFIG_PATH")
    note "已备份当前配置：$backup_dir/probe.json（sha256=$before，目录 0700）"

    local params
    params=$("$PYTHON" -c 'import json, sys
print(json.dumps({"expected_revision": sys.argv[1], "restart": False}))' "$before")
    CLIENT_TIMEOUT=45
    helper_call config.apply "$params" "" "$CONFIG_PATH"
    CLIENT_TIMEOUT=15
    if [ "$CLIENT_RC" -ne 0 ]; then
        fail "config.apply（客户端失败：${CLIENT_ERR}）"
        note "本地备份仍在：$backup_dir/probe.json"
        return 0
    fi
    if ! json_get "ok" "$RESP" || [ "$JV" != "true" ]; then
        fail "config.apply → ok=$(get_field "ok" "$RESP") code=$(get_field "error.code" "$RESP") message=$(get_field "error.message" "$RESP")"
        note "本地备份仍在：$backup_dir/probe.json"
        return 0
    fi
    local revision previous backup restarted after
    revision=$(get_field "result.revision" "$RESP")
    previous=$(get_field "result.previous_revision" "$RESP")
    backup=$(get_field "result.backup" "$RESP")
    restarted=$(get_field "result.restarted" "$RESP")
    after=$(sha256_file "$CONFIG_PATH")
    if [ "$revision" = "$before" ]; then
        pass "apply 同内容 → revision 未变（$revision）"
    else
        fail "apply 同内容 → revision 变了：before=$before after=$revision"
    fi
    if [ "$previous" = "$before" ]; then
        pass "apply 同内容 → previous_revision=$before"
    else
        fail "apply 同内容 → previous_revision=${previous:-<空>}（期望 $before）"
    fi
    if [ "$restarted" = "false" ]; then
        pass "apply restart=false → restarted=false（未触发重启）"
    else
        fail "apply restart=false → restarted=${restarted:-<空>}（期望 false）"
    fi
    if [ -n "$backup" ] && [ -f "$backup" ]; then
        if [ "$(sha256_file "$backup")" = "$before" ]; then
            pass "apply 备份文件内容正确（$backup）"
        else
            fail "apply 备份文件 sha256 与 before 不一致：$backup"
        fi
    else
        fail "apply 未返回可用备份：${backup:-<空>}"
    fi
    if [ "$after" = "$before" ]; then
        pass "apply 后配置字节未变（语义不变，sha256=$after）"
    else
        fail "apply 后配置内容变化：before=$before after=$after"
    fi

    helper_call config.revisions '{}'
    if [ "$CLIENT_RC" -eq 0 ] && json_get "ok" "$RESP" && [ "$JV" = "true" ]; then
        local active list
        active=$(get_field "result.active" "$RESP")
        list=$(get_field "result.revisions" "$RESP")
        if [ "$active" = "$before" ]; then
            pass "apply 后 config.revisions.active=$before"
        else
            fail "apply 后 config.revisions.active=${active:-<空>}（期望 $before）"
        fi
        case "$list" in
            *"\"$before\""*) pass "apply 后 revisions 列表包含 $before" ;;
            *) fail "apply 后 revisions 列表不含 $before" ;;
        esac
    else
        fail "apply 后读取 config.revisions 失败：code=$(get_field "error.code" "$RESP")"
    fi

    note "回滚命令（内容相同，通常无需执行）："
    note "  cp -a '$backup_dir/probe.json' '$CONFIG_PATH'"
    note "  或 BFF：POST /api/ui/v1/config/revisions/$before/rollback"
    return 0
}

# ---------------------------------------------------------------------------
# h. --restart-test + probe health
# ---------------------------------------------------------------------------

probe_api_url() {
    # 显式 --api-url 是唯一覆盖入口；只接受 http(s)://host[:port][/path] 形状，
    # 因为 URL 会进 curl 配置（空白/引号/控制字符 = 注入口）。
    if [ -n "$API_URL" ]; then
        printf '%s' "$API_URL"
        return 0
    fi
    # 推导失败不得静默回退 8787：那会把“配置读不出来”伪装成“health 连不上”，
    # 验收看着像跑过，其实没验到目标（QA）。
    local derived=""
    derived=$("$PYTHON" - "$CONFIG_PATH" <<'PY' 2>/dev/null || true
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        config = json.load(handle)
except Exception:
    raise SystemExit(1)
api = config.get("api")
if not isinstance(api, dict):
    raise SystemExit(1)
host = api.get("host")
port = api.get("port")
if not isinstance(host, str) or not host:
    raise SystemExit(1)
if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
    raise SystemExit(1)
print(f"http://{host}:{port}")
PY
)
    if [ -z "$derived" ]; then
        return 1
    fi
    printf '%s' "$derived"
    return 0
}

# 纯函数：URL 形状判定（--api-url 与推导值共用；拒绝空白/引号/控制字符）。
api_url_valid() {
    local url="$1"
    case "$url" in
        http://?*|https://?*) ;;
        *) return 1 ;;
    esac
    case "$url" in
        *[[:space:]]*|*'"'*|*"'"*|*'`'*|*'$'*|*'\\'*|*';'*|*'|'*|*'&'*) return 1 ;;
    esac
    return 0
}

check_health() {
    local url="$1"
    if ! command -v curl >/dev/null 2>&1; then
        fail "curl 不存在，无法检查 $url/api/v1/health"
        return 0
    fi
    local token="" body="$TMPDIR_RUN/health.json" config="$TMPDIR_RUN/curl.conf"
    if [ -n "$TOKEN_FILE" ]; then
        if [ ! -f "$TOKEN_FILE" ] || [ ! -r "$TOKEN_FILE" ]; then
            fail "token 文件不可读：$TOKEN_FILE"
            return 0
        fi
        token=$(tr -d '\r\n' < "$TOKEN_FILE")
    elif [ -n "${PROBE_API_TOKEN:-}" ]; then
        token="$PROBE_API_TOKEN"
    else
        token=$(env_file_value PROBE_API_TOKEN || true)
    fi
    "$PYTHON" - "$url" "$token" "$body" > "$config" <<'PY'
import sys

url, token, body = sys.argv[1], sys.argv[2], sys.argv[3]


def quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


lines = [
    f"url = {quote(url)}",
    "silent",
    "show-error",
    "max-time = 2",
    f"output = {quote(body)}",
    'write-out = "%{http_code}"',
]
if token:
    lines.append(f"header = {quote('Authorization: Bearer ' + token)}")
print("\n".join(lines))
PY
    local attempt=1 code="000"
    while [ "$attempt" -le 30 ]; do
        code="000"
        code=$(curl --config "$config" 2>"$TMPDIR_RUN/curl.err") || code="000"
        if [ "$code" = "200" ]; then break; fi
        sleep 0.5
        attempt=$((attempt + 1))
    done
    if [ "$code" != "200" ]; then
        local detail=""
        if [ -f "$TMPDIR_RUN/curl.err" ]; then detail=$(tail -n 2 "$TMPDIR_RUN/curl.err" | tr '\n' ' '); fi
        fail "probe health：HTTP $code（$url/api/v1/health）${detail:+— $detail}"
        note "401 表示 probe 需要 Bearer：用 --token-file 或 PROBE_API_TOKEN 提供。"
        return 0
    fi
    local payload="" status
    if [ -f "$body" ]; then payload=$(cat -- "$body" 2>/dev/null || true); fi
    status=$(get_field "status" "$payload")
    if [ "$status" = "ok" ]; then
        pass "probe health 200 status=ok version=$(get_field "version" "$payload")（$url）"
    else
        fail "probe health 返回 200 但不是预期 JSON（status=${status:-<空>}）：$(printf '%s' "$payload" | cut -c1-160)"
    fi
    return 0
}

# 纯函数：restart 验收结论（pass|skip|fail）。
# 旧实现：helper 报 unsupported 或 HELPER_ALLOW_RESTART=0 时，脚本自己
# `systemctl restart probe.service` 然后 PASS——那验的是“脚本能重启”，不是“helper
# 能在 seccomp/capability 限制下重启”，而且“一路绕过 helper”本身就不该算验收。
# 现在：只有 helper 真的回 `ok=true` 才算 PASS；其余一律 SKIP/WARN 或 FAIL。
restart_verdict() {  # $1=开关(true/false/空) $2=ok(true/false/空) $3=error.code
    case "$2" in
        true) printf 'pass'; return 0 ;;
    esac
    case "$3" in
        unsupported) printf 'skip'; return 0 ;;
    esac
    if [ "$1" != "true" ]; then
        printf 'skip'
        return 0
    fi
    printf 'fail'
}

check_restart() {
    section "h. restart 与 probe health（--restart-test）"
    if [ "$RESTART_TEST" -eq 0 ]; then
        skip "system.restart_probe / health（未指定 --restart-test）"
        return 0
    fi
    if [ "$ROOT_ALLOWED" -eq 0 ]; then
        skip "HELPER_ALLOW_ROOT=0：以 root 调用会被 peer_not_allowed 拒绝，跳过本节"
        return 0
    fi
    # 开关没开就不发请求、也不代跑 systemctl：只输出 SKIP 原因（验收不完整）。
    if [ "$RESTART_ENABLED" != "true" ]; then
        skip "system.restart_probe 未启用（restart_enabled=${RESTART_ENABLED:-<未知>}）：不代跑 systemctl restart"
        if [ "$HELPER_CHECK_RAN" -eq 0 ]; then
            note "helper --check 未运行，无法得知开关；先修好 helper 或去掉 --skip-helper-check。"
        else
            note "要验收重启路径：HELPER_ALLOW_RESTART=1（且 /usr/bin/systemctl 可执行）重启 helper 后再跑一次。"
        fi
        note "跳过的是 HA-18/HA-19（helper 重启 + health）；未验证不等于通过。"
        return 0
    fi

    if [ "$ASSUME_YES" -ne 1 ] && [ ! -t 0 ]; then
        fail "--restart-test 需要交互确认；非交互环境请显式加 --yes"
        return 0
    fi
    if ! confirm_action "restart" "将重启 $PROBE_UNIT（probe 抓包/API 会短暂中断）。"; then
        skip "restart 测试已取消"
        return 0
    fi

    CLIENT_TIMEOUT=30
    helper_call system.restart_probe '{}'
    CLIENT_TIMEOUT=15
    if [ "$CLIENT_RC" -ne 0 ]; then
        fail "system.restart_probe（客户端失败：${CLIENT_ERR}）"
        return 0
    fi
    local ok code message verdict
    ok=$(get_field "ok" "$RESP")
    code=$(get_field "error.code" "$RESP")
    message=$(get_field "error.message" "$RESP")
    verdict=$(restart_verdict "$RESTART_ENABLED" "$ok" "$code")
    case "$verdict" in
        pass)
            pass "system.restart_probe 成功（systemctl 在 seccomp/capability 限制下可用）"
            ;;
        skip)
            skip "system.restart_probe 未生效（code=${code:-<none>}）：不代跑 systemctl restart"
            note "message：$(printf '%s' "$message" | cut -c1-300)"
            note "HA-18/HA-19 未验证；启用 HELPER_ALLOW_RESTART=1 后重跑（不要靠脚本绕过 helper 凑 PASS）。"
            return 0
            ;;
        *)
            fail "system.restart_probe 失败：code=${code:-<none>} message=$(printf '%s' "$message" | cut -c1-300)"
            note "若含 EPERM：检查 SystemCallFilter=@system-service / RestrictAddressFamilies；"
            note "见 ACCEPTANCE.md 的 restart 开关 / seccomp 排查。"
            return 0
            ;;
    esac

    local url
    if ! url=$(probe_api_url); then
        fail "无法从 $CONFIG_PATH 的 api.host/api.port 推导 probe 地址（旧实现会静默回退 8787）"
        note "用 --api-url http://127.0.0.1:<port> 显式指定（唯一覆盖入口，URL 会被校验）。"
        return 0
    fi
    if ! api_url_valid "$url"; then
        fail "probe API 地址不合法：$url（只接受 http(s)://host[:port]，不含空白/引号/$/&/|/;）"
        return 0
    fi
    check_health "$url"
    return 0
}

# ---------------------------------------------------------------------------
# i. journal（提示性）
# ---------------------------------------------------------------------------

check_journal() {
    section "i. journal（提示性）"
    if ! command -v journalctl >/dev/null 2>&1; then
        skip "journalctl 不存在"
        return 0
    fi
    local log
    log=$(journalctl -u "$UNIT" -n 50 --no-pager 2>/dev/null || true)
    if [ -z "$log" ]; then
        warn "journalctl -u $UNIT 无输出（无日志或 journal 不可读）"
        return 0
    fi
    local hits
    hits=$(printf '%s\n' "$log" | grep -inE 'traceback|EPERM|permission denied' || true)
    if [ -z "$hits" ]; then
        pass "最近 50 行无 traceback/EPERM/Permission denied"
        return 0
    fi
    warn "journal 最近 50 行出现 traceback/EPERM（提示性，不判失败）："
    local line count=0
    while IFS= read -r line; do
        if [ "$count" -ge 5 ]; then break; fi
        note "$line"
        count=$((count + 1))
    done <<< "$hits"
    return 0
}

# ---------------------------------------------------------------------------
# j. version / upgrade 骨架（T-41，只读）
# ---------------------------------------------------------------------------

check_version() {
    section "j. version / upgrade 骨架（T-41）"
    if [ "$ROOT_ALLOWED" -eq 0 ]; then
        skip "HELPER_ALLOW_ROOT=0：以 root 调用会被 peer_not_allowed 拒绝，跳过本节"
        return 0
    fi
    helper_call version '{}'
    if [ "$CLIENT_RC" -ne 0 ]; then
        fail "version（客户端失败：${CLIENT_ERR}）"
    elif ! json_get "ok" "$RESP" || [ "$JV" != "true" ]; then
        fail "version → ok=$(get_field "ok" "$RESP") code=$(get_field "error.code" "$RESP")"
    else
        local helper_version probe_version probe_error
        helper_version=$(get_field "result.helper_version" "$RESP")
        probe_version=$(get_field "result.probe_version" "$RESP")
        probe_error=$(get_field "result.probe_error.code" "$RESP")
        if [ -n "$helper_version" ]; then
            pass "version → helper_version=$helper_version"
        else
            fail "version 缺少 result.helper_version"
        fi
        if [ -n "$probe_version" ]; then
            pass "version → probe_version=$probe_version"
        else
            warn "version → probe_version 为空（probe_error=${probe_error:-<none>}）；probe --version 失败不阻塞该动作"
        fi
    fi

    # upgrade.probe 本期固定 501：开关关闭时“开关先于文件系统”（越界路径也回 501）。
    # 期望码由**独立开关判据**决定（env 文件 / systemd Environment / --check 任一为真）：
    # 开关已开时，缺失 artifact 必须先撞 path_not_allowed，再谈 501。
    local updates_dir state_dir sha_sentinel="" params="" expected_code=unsupported
    updates_dir=${UPDATES_DIR_CHECK:-$UPDATES_DIR_PROTOCOL}
    state_dir=$(dirname "$updates_dir")
    if upgrade_checks_required; then
        expected_code=path_not_allowed
    fi
    printf -v sha_sentinel '%064d' 0
    params=$("$PYTHON" -c 'import json, sys
print(json.dumps({"artifact_path": sys.argv[1], "sha256": sys.argv[2]}))' \
        "$updates_dir/verify-missing-artifact" "$sha_sentinel")
    assert_helper_error \
        "upgrade.probe 缺失 artifact → $expected_code（开关：$(upgrade_switch_summary)；本期仍 501）" \
        upgrade.probe "$params" "$expected_code"
    # 目录与信任根（父目录/releases/updates 0700 root、allowlist.json 0600 root）
    # 统一在 section a2 检查：那里用文件事实判断开关，helper 缺失也照样硬检查。
    if [ -d "$updates_dir" ]; then
        note "updates 目录与 allowlist.json 的权限见 section a2（0700/0600 root:root）"
    elif upgrade_checks_required; then
        fail "升级已启用但 $updates_dir 不存在（见 section a2 / DESIGN §14.5）"
    else
        note "未安装 $state_dir（升级实现阶段再创建也是合法的）；权限见 section a2"
    fi
    return 0
}


# ---------------------------------------------------------------------------
# --self-test：纯函数自检（不需要 root / systemd / helper 二进制）
#
# 为什么要有它：ReadWritePaths 的等价写法（'-' 前缀、尾随斜杠、重复斜杠）与“信任根
# 不能被放开”的边界是本脚本最容易写错、也最容易被“精确 token 比较”绕过的部分。
# 这套断言跑在 CI（helper.yml）里，真机验收前就能证明比较逻辑不是空的。
# ---------------------------------------------------------------------------

SELF_TEST_FAILED=0

self_test_expect() {  # $1=标签 $2=实际 $3=期望
    if [ "$2" = "$3" ]; then
        printf '[ok]   %s\n' "$1"
        return 0
    fi
    printf '[FAIL] %s（期望 %s，实际 %s）\n' "$1" "$3" "$2"
    SELF_TEST_FAILED=1
    return 0
}

self_test_contains() {  # $1=标签 $2=ReadWritePaths 值串 $3=路径 $4=期望 yes|no
    local actual=no
    if rw_has_path "$2" "$3"; then
        actual=yes
    fi
    self_test_expect "$1" "$actual" "$4"
}

run_self_test() {
    printf 'verify-helper.sh 纯函数自检（--self-test；不需要 root）\n'
    self_test_expect "归一化：'-' 前缀" "$(normalize_path_token '-/usr/local/bin')" "/usr/local/bin"
    self_test_expect "归一化：尾随斜杠" "$(normalize_path_token '/usr/local/bin/')" "/usr/local/bin"
    self_test_expect "归一化：重复斜杠" "$(normalize_path_token '/usr//local//bin')" "/usr/local/bin"
    self_test_expect "归一化：根路径" "$(normalize_path_token '/')" "/"

    local value='-/usr/local/bin /var/lib/probe-helper/releases/'
    self_test_contains "匹配：'-' 前缀" "$value" "/usr/local/bin" yes
    self_test_contains "匹配：尾随斜杠" "$value" "$RELEASES_DIR_PROTOCOL" yes
    self_test_contains "匹配：期望值也带尾随斜杠" "$value" "/usr/local/bin/" yes
    self_test_contains "不匹配：同前缀的长路径" "$value" "/usr/local/binfoo" no
    self_test_contains "不匹配：上级目录" "$value" "/usr/local" no
    self_test_contains "不匹配：未列出的路径" "$value" "$UPDATES_DIR_PROTOCOL" no

    # ---- config.target / ExecStart（S2/S3：canonicalize 后比较，缺值/不一致都 FAIL） ----
    self_test_expect "config.target：空值 → missing" \
        "$(config_target_verdict '' '/xbits/etc/probe.json')" "missing"
    self_test_expect "config.target：--config 为空 → missing-config" \
        "$(config_target_verdict '/xbits/etc/probe.json' '')" "missing-config"
    self_test_expect "config.target：完全相同 → match" \
        "$(config_target_verdict '/xbits/etc/probe.json' '/xbits/etc/probe.json')" "match"
    self_test_expect "config.target：不同文件 → mismatch" \
        "$(config_target_verdict '/xbits/etc/probe.json' '/xbits/etc/backup.json')" "mismatch"
    self_test_expect "ExecStart：取 path= 字段" \
        "$(exec_start_path '{ path=/opt/probe-helper/venv/bin/probe-helper ; argv[]=/opt/probe-helper/venv/bin/probe-helper ; ignore_errors=no }')" \
        "/opt/probe-helper/venv/bin/probe-helper"
    self_test_expect "ExecStart：空串无法解析" \
        "$(exec_start_path '' && printf parsed || printf bad)" "bad"
    self_test_expect "ExecStart：没有 path= 字段 → 无法解析" \
        "$(exec_start_path '{ argv[]=/x ; ignore_errors=no }' && printf parsed || printf bad)" "bad"
    self_test_expect "helper 路径：逐字一致 → match" \
        "$(helper_path_verdict '/opt/probe-helper/venv/bin/probe-helper' '/opt/probe-helper/venv/bin/probe-helper')" \
        "match"
    self_test_expect "helper 路径：ExecStart 为空 → missing" \
        "$(helper_path_verdict '' '/opt/x')" "missing"
    self_test_expect "helper 路径：--helper-bin 为空 → missing-helper" \
        "$(helper_path_verdict '/opt/x' '')" "missing-helper"
    self_test_expect "helper 路径：不同文件 → mismatch" \
        "$(helper_path_verdict '/opt/a/probe-helper' '/opt/b/probe-helper')" "mismatch"

    # 信任根边界：releases 可以放开，状态目录本身/updates/上级一律不行。
    local path expected actual
    while IFS='|' read -r path expected; do
        [ -n "$path" ] || continue
        actual=no
        if state_dir_conflict "$path"; then
            actual=yes
        fi
        self_test_expect "信任根冲突判定：$path" "$actual" "$expected"
    done <<'EOF'
/var/lib/probe-helper|yes
/var/lib/probe-helper/updates|yes
/var/lib/probe-helper/releases|no
/var/lib/probe-helper/releases/abc123|no
/var/lib/probe-helper/releases/../updates|yes
/usr/local/bin/../lib|yes
/var/lib/probe-helper/./releases|yes
/usr/local/./bin|yes
/var|yes
/|yes
/usr/local/bin|no
EOF

    # unit/drop-in 文件解析：多行 ReadWritePaths 累加、'-' 前缀、注释/空行/缩进。
    local tmp unit_file merged
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/verify-helper-selftest.XXXXXX") || return 1
    unit_file="$tmp/10-probe-helper-upgrade.conf"
    {
        printf '# 注释行\n'
        printf '\n'
        printf '[Service]\n'
        printf '   ReadWritePaths=-/usr/local/bin\n'
        printf 'ReadWritePaths=%s/\n' "$RELEASES_DIR_PROTOCOL"
    } > "$unit_file"
    merged=$(file_rw_value "$unit_file" || true)
    self_test_contains "双路径 drop-in：probe_bin 目录" "$merged" "/usr/local/bin" yes
    self_test_contains "双路径 drop-in：releases" "$merged" "$RELEASES_DIR_PROTOCOL" yes
    if state_dir_conflict "$(printf '%s' "$merged" | tr ' ' '\n' | sed -n '2p')"; then
        actual=yes
    else
        actual=no
    fi
    self_test_expect "双路径 drop-in：releases 不算放开信任根" "$actual" "no"

    # 负例：只有 probe_bin 目录的旧 drop-in 必须被判缺 releases（S1 的回归点）。
    printf '[Service]\nReadWritePaths=/usr/local/bin\n' > "$unit_file"
    merged=$(file_rw_value "$unit_file" || true)
    self_test_contains "旧单路径 drop-in：probe_bin 目录" "$merged" "/usr/local/bin" yes
    self_test_contains "旧单路径 drop-in：缺 releases" "$merged" "$RELEASES_DIR_PROTOCOL" no

    # 负例：放开整目录（allowlist.json 变成可写）必须命中冲突。
    printf '[Service]\nReadWritePaths=/usr/local/bin %s\n' "$STATE_DIR" > "$unit_file"
    merged=$(file_rw_value "$unit_file" || true)
    self_test_contains "坏 drop-in：probe_bin 目录仍在" "$merged" "/usr/local/bin" yes
    if state_dir_conflict "$STATE_DIR"; then
        actual=yes
    else
        actual=no
    fi
    self_test_expect "坏 drop-in：整目录被判冲突" "$actual" "yes"

    # ---- probe_bin 文件安全（QA S3：symlink/硬链接/FIFO/属主/权限位） ----
    # 入参就是 `stat -c '%f'` 的十六进制原始模式：不用 chown/root 也能守住判定。
    self_test_expect "probe_bin：0755 root 单链接 → ok" "$(probe_bin_verdict 81ed 0 1)" "ok"
    self_test_expect "probe_bin：0750 root 单链接 → ok" "$(probe_bin_verdict 81e8 0 1)" "ok"
    self_test_expect "probe_bin：符号链接 → symlink" "$(probe_bin_verdict a1ff 0 1)" "symlink"
    self_test_expect "probe_bin：FIFO → notfile" "$(probe_bin_verdict 11ed 0 1)" "notfile"
    self_test_expect "probe_bin：目录 → notfile" "$(probe_bin_verdict 41ed 0 2)" "notfile"
    self_test_expect "probe_bin：硬链接 → nlink" "$(probe_bin_verdict 81ed 0 2)" "nlink"
    self_test_expect "probe_bin：无执行位 → noexec" "$(probe_bin_verdict 81a4 0 1)" "noexec"
    self_test_expect "probe_bin：非 root 属主 → owner" "$(probe_bin_verdict 81ed 1000 1)" "owner"
    self_test_expect "probe_bin：组可写 → writable" "$(probe_bin_verdict 81f5 0 1)" "writable"
    self_test_expect "probe_bin：其他可写 → writable" "$(probe_bin_verdict 81f7 0 1)" "writable"
    self_test_expect "probe_bin：stat 为空 → missing" "$(probe_bin_verdict '' '' '')" "missing"
    self_test_expect "probe_bin：类型名 10 → symbolic link" "$(file_type_name 10)" "symbolic link"
    self_test_expect "probe_bin：类型名 1 → fifo" "$(file_type_name 1)" "fifo"
    self_test_expect "放宽开关：都未设置 → off" "$(nonroot_override_verdict '' '')" "off"
    self_test_expect "放宽开关：env 文件=1 → enabled" "$(nonroot_override_verdict '1' '')" "enabled"
    self_test_expect "放宽开关：systemd=yes → enabled" "$(nonroot_override_verdict '' 'yes')" "enabled"
    self_test_expect "放宽开关：无法解析 → invalid" "$(nonroot_override_verdict 'maybe' '')" "invalid"

    # ---- 加固项判定（P1：生效值缺失/放宽都必须 FAIL） ----
    self_test_expect "加固：布尔 yes → ok" "$(hardening_bool_verdict yes)" "ok"
    self_test_expect "加固：布尔空值 → missing" "$(hardening_bool_verdict '')" "missing"
    self_test_expect "加固：布尔 no → relaxed" "$(hardening_bool_verdict no)" "relaxed"
    self_test_expect "加固：枚举一致 → ok" "$(hardening_enum_verdict strict strict)" "ok"
    self_test_expect "加固：枚举被换成 full → relaxed" \
        "$(hardening_enum_verdict strict full)" "relaxed"
    self_test_expect "加固：枚举缺失 → missing" "$(hardening_enum_verdict strict '')" "missing"
    self_test_expect "加固：能力集合一致（顺序无关）→ ok" \
        "$(hardening_set_verdict 'CAP_CHOWN CAP_FOWNER' 'CAP_FOWNER CAP_CHOWN')" "ok"
    self_test_expect "加固：能力多授权 → relaxed" \
        "$(hardening_set_verdict 'CAP_CHOWN' 'CAP_CHOWN CAP_SYS_ADMIN')" "relaxed"
    self_test_expect "加固：能力少授权 → mismatch" \
        "$(hardening_set_verdict 'CAP_CHOWN CAP_FOWNER' 'CAP_CHOWN')" "mismatch"
    self_test_expect "加固：地址族多开 AF_INET → relaxed" \
        "$(hardening_set_verdict AF_UNIX 'AF_UNIX AF_INET')" "relaxed"
    self_test_expect "加固：SystemCallFilter 追加更严规则 → ok" \
        "$(hardening_contains_verdict '@system-service' '@system-service ~@mount')" "ok"
    self_test_expect "加固：SystemCallFilter 被替换 → mismatch" \
        "$(hardening_contains_verdict '@system-service' '@clock')" "mismatch"
    self_test_expect "加固：SystemCallFilter 为空 → missing" \
        "$(hardening_contains_verdict '@system-service' '')" "missing"

    # ---- restart 结论（P1：只有 helper ok=true 才算 PASS，绝不代跑 systemctl） ----
    self_test_expect "restart：helper ok=true → pass" "$(restart_verdict true true '')" "pass"
    self_test_expect "restart：开关关闭 → skip" "$(restart_verdict false false '')" "skip"
    self_test_expect "restart：helper unsupported → skip" \
        "$(restart_verdict true false unsupported)" "skip"
    self_test_expect "restart：开关打开但失败 → fail" \
        "$(restart_verdict true false upstream_failed)" "fail"

    # ---- API URL（P2：不再静默回退 8787） ----
    self_test_expect "api url：http 合法" \
        "$(api_url_valid 'http://127.0.0.1:8787' && printf yes || printf no)" "yes"
    self_test_expect "api url：https 带路径合法" \
        "$(api_url_valid 'https://probe.example/api/v1/' && printf yes || printf no)" "yes"
    self_test_expect "api url：ftp 被拒" \
        "$(api_url_valid 'ftp://127.0.0.1:8787' && printf yes || printf no)" "no"
    self_test_expect "api url：缺 host 被拒" \
        "$(api_url_valid 'http://' && printf yes || printf no)" "no"
    self_test_expect "api url：含空白被拒" \
        "$(api_url_valid 'http://127.0.0.1:8787 x' && printf yes || printf no)" "no"
    self_test_expect "api url：含 & 被拒" \
        "$(api_url_valid 'http://127.0.0.1:8787/?a=1&b=2' && printf yes || printf no)" "no"

    # ---- 备份目录（P1：/var/tmp 备份根的符号链接劫持） ----
    # 目录属主/权限断言依赖 GNU stat（stat -c）；非 Linux 开发机跳过这一小段，
    # 路径白名单的纯字符串断言仍然跑（CI/真机都是 Linux）。
    if stat -c '%a' "$tmp" >/dev/null 2>&1; then
        mkdir -p "$tmp/private"
        chmod 700 "$tmp/private"
        self_test_expect "备份目录：0700 真目录通过" \
            "$(private_dir_ok "$tmp/private" && printf yes || printf no)" "yes"
        chmod 755 "$tmp/private"
        self_test_expect "备份目录：组/其他可读被拒" \
            "$(private_dir_ok "$tmp/private" && printf yes || printf no)" "no"
        ln -s "$tmp/private" "$tmp/private-link"
        self_test_expect "备份目录：符号链接负例被拒" \
            "$(private_dir_ok "$tmp/private-link" && printf yes || printf no)" "no"
        self_test_expect "备份目录：mktemp 现建的目录通过" \
            "$(private_dir_ok "$(mktemp -d "$tmp/accept.XXXXXX")" && printf yes || printf no)" "yes"
    else
        printf '[skip] 备份目录权限断言（本机 stat 不支持 -c，非 GNU coreutils）\n'
    fi
    self_test_expect "备份根白名单：/var/tmp 下允许" \
        "$(path_under_roots /var/tmp/probe-helper-accept.abc && printf yes || printf no)" "yes"
    self_test_expect "备份根白名单：/tmp 下允许" \
        "$(path_under_roots /tmp/probe-helper-accept.abc && printf yes || printf no)" "yes"
    self_test_expect "备份根白名单：/xbits 下被拒" \
        "$(path_under_roots /xbits/backup && printf yes || printf no)" "no"
    self_test_expect "备份根白名单：同前缀的兄弟目录不被认作子目录" \
        "$(path_under_roots /var/tmpfoo/x && printf yes || printf no)" "no"

    # ---- probe_bin 真实文件（symlink/硬链接/FIFO/目录；不需要 root） ----
    # 只在 GNU stat（-c）下跑：BSD stat 没有 %f/%h，非 Linux 开发机跳过这一小段。
    if stat -c '%f' "$tmp" >/dev/null 2>&1; then
        local real_file
        real_file="$tmp/probe-selftest"
        printf '#!/bin/sh\nexit 0\n' > "$real_file"
        chmod 755 "$real_file"
        self_test_expect "probe_bin：真实 0755 普通文件（属主正确时 ok）" \
            "$(probe_bin_verdict "$(stat -c '%f' "$real_file")" 0 \
                "$(stat -c '%h' "$real_file")")" "ok"
        ln -s "$real_file" "$tmp/probe-selftest-link"
        self_test_expect "probe_bin：真实符号链接被拒" \
            "$(probe_bin_verdict "$(stat -c '%f' "$tmp/probe-selftest-link")" 0 1)" "symlink"
        ln "$real_file" "$tmp/probe-selftest-hard"
        self_test_expect "probe_bin：真实硬链接被拒（st_nlink=2）" \
            "$(probe_bin_verdict "$(stat -c '%f' "$tmp/probe-selftest-hard")" 0 \
                "$(stat -c '%h' "$tmp/probe-selftest-hard")")" "nlink"
        mkdir -p "$tmp/probe-selftest-dir"
        self_test_expect "probe_bin：真实目录被拒" \
            "$(probe_bin_verdict "$(stat -c '%f' "$tmp/probe-selftest-dir")" 0 2)" "notfile"
        if command -v mkfifo >/dev/null 2>&1; then
            mkfifo "$tmp/probe-selftest-fifo"
            self_test_expect "probe_bin：真实 FIFO 被拒" \
                "$(probe_bin_verdict "$(stat -c '%f' "$tmp/probe-selftest-fifo")" 0 1)" "notfile"
        fi
        chmod 775 "$real_file"
        rm -f "$tmp/probe-selftest-hard"
        self_test_expect "probe_bin：真实 0775 单链接被拒（组可写）" \
            "$(probe_bin_verdict "$(stat -c '%f' "$real_file")" 0 \
                "$(stat -c '%h' "$real_file")")" "writable"
        chmod 644 "$real_file"
        self_test_expect "probe_bin：真实 0644 被拒（无执行位）" \
            "$(probe_bin_verdict "$(stat -c '%f' "$real_file")" 0 \
                "$(stat -c '%h' "$real_file")")" "noexec"
        # ExecStart 经常写符号链接路径（venv/bin 等）：指向同一文件的链接必须算 match。
        ln -s "$real_file" "$tmp/probe-helper-link"
        self_test_expect "helper 路径：符号链接指同一文件 → match" \
            "$(helper_path_verdict "$tmp/probe-helper-link" "$real_file")" "match"
        if realpath -m -- /usr/local/bin >/dev/null 2>&1; then
            self_test_expect "config.target：'.' 段/尾随斜杠仍算同一文件" \
                "$(config_target_verdict '/xbits/etc/probe.json' '/xbits/etc/./probe.json')" "match"
            self_test_expect "config.target：'..' 段解析后不同文件 → mismatch" \
                "$(config_target_verdict '/xbits/etc/probe.json' '/xbits/etc/../probe.json')" "mismatch"
        else
            printf '[skip] config.target canonicalize 断言（本机 realpath 不支持 -m）\n'
        fi
    else
        printf '[skip] probe_bin 真实文件断言（本机 stat 不支持 -c，非 GNU coreutils）\n'
    fi
    rm -rf "$tmp"

    if [ "$SELF_TEST_FAILED" -ne 0 ]; then
        printf '\n自检失败：ReadWritePaths 比较、信任根边界、加固判定、restart 结论、备份目录、API URL、probe_bin 判据或 config.target/ExecStart 比较有问题\n'
        return 1
    fi
    printf '\n自检通过：ReadWritePaths 变体/双路径/信任根边界/加固判定/restart 结论/备份目录/API URL/probe_bin 判据/config.target+ExecStart 比较\n'
    return 0
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

if [ "$SELF_TEST" -eq 1 ]; then
    run_self_test
    exit "$?"
fi

printf 'probe-helper 真机验收（T-38）\n'
printf '  socket   : %s\n' "$SOCKET_PATH"
printf '  unit     : %s\n' "$UNIT"
printf '  probe    : %s %s\n' "$PROBE_UNIT" "$PROBE_BIN"
printf '  user     : %s\n' "$HELPER_USER"
printf '  config   : %s\n' "$CONFIG_PATH"
printf '  helper   : %s\n' "$HELPER_BIN"
printf '  env file : %s\n' "$HELPER_ENV_FILE"
printf '  python   : %s\n' "$PYTHON"
flag_state() {
    if [ "$1" -eq 1 ]; then printf on; else printf off; fi
}
printf '  apply    : %s   restart: %s   yes: %s\n' \
    "$(flag_state "$APPLY_TEST")" "$(flag_state "$RESTART_TEST")" "$(flag_state "$ASSUME_YES")"
if [ "$SKIP_HELPER_CHECK" -eq 1 ]; then
    printf '  hcheck   : skipped (--skip-helper-check)\n'
else
    printf '  hcheck   : on\n'
fi

load_helper_env
# 升级开关的独立判据必须在 --check 之前/之后都能用：env 文件与 systemd Environment
# 是文件事实，helper 二进制缺失时依然要判（S3-1）。
resolve_upgrade_switch
check_helper_selfcheck
# probe_bin 的 lstat 判据独立于 helper --check（`--skip-helper-check` 时也要跑）。
check_probe_bin

if [ -z "$EXPECTED_UID" ]; then
    EXPECTED_UID=$(resolve_uid_spec "$HELPER_USER")
fi
if [ -z "$EXPECTED_GID" ]; then
    EXPECTED_GID=$(resolve_gid_spec "$HELPER_USER")
    if [ -z "$EXPECTED_GID" ] && id -u "$HELPER_USER" >/dev/null 2>&1; then
        EXPECTED_GID=$(id -g "$HELPER_USER")
    fi
fi
if [ -z "$CONFIG_GID" ] && [ -n "$CONFIG_GROUP" ]; then
    CONFIG_GID=$(resolve_gid_spec "$CONFIG_GROUP")
fi
if [ -z "$PROBE_BIN" ]; then PROBE_BIN=/usr/local/bin/probe; fi

check_unit
check_upgrade_dropin
check_upgrade_state_dirs
check_socket
check_ownership
check_peer
check_validate
check_validate_content
check_revisions
check_apply
check_restart
check_journal
check_version

printf '\n== 汇总 ==\n'
printf 'PASS %d  FAIL %d  WARN %d  SKIP %d\n' \
    "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT" "$SKIP_COUNT"
if [ "$FAIL_COUNT" -gt 0 ]; then
    printf '\n失败项：\n'
    if [ "${#FAILURES[@]}" -gt 0 ]; then
        for failure in "${FAILURES[@]}"; do
            printf '  - %s\n' "$failure"
        done
    fi
    printf '\n验收未通过：修复上面的 FAIL 后重跑；排查见 ACCEPTANCE.md。\n'
    exit 1
fi
if [ "$WARN_COUNT" -gt 0 ]; then
    printf '\n无 FAIL；WARN 需人工复核（见 ACCEPTANCE.md 对应条目）。\n'
else
    printf '\n验收通过：全部检查项 PASS（SKIP 项按说明确认即可）。\n'
fi
exit 0

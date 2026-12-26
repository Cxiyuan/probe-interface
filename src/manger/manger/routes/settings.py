"""设置页后端：只读运行参数 + 能力矩阵 + 管理口令修改。

P0 只开放「改自己的口令」；配置编辑/应用/重启经由 root helper（v2）执行，
BFF 不持 root；helper 不在线时对应端点返回 503，UI 按错误码提示。
用 capabilities 显式告知 UI 依赖什么，避免设置页出现点了没反应的按钮。

能力矩阵中的 helper 三项（``edit_config``/``apply_config``/``restart_probe``）是
**动态**的（QA S2/S3）：以前恒为 ``available=true``，helper 没装/没启/开关关闭时 UI 仍
显示可用，点下去只看到 503/501。现在分两层判定：

1. ``MANGER_HELPER_SOCKET`` 是否真的挂着 socket（只 ``stat``，不建连接）；
2. helper 的 ``version`` 动作回传的 ``apply_enabled``/``restart_enabled`` 开关
   （W35 新增；短超时探测，helper 掉线/卡死只让这三项降级，不阻塞 ``/settings`` 200）。

能力表把依赖写在 ``requires`` 里（``HELPER_ALLOW_CONFIG_APPLY``/``HELPER_ALLOW_RESTART``；
helper 不在线或不应答时是 ``MANGER_HELPER_SOCKET``）。
"""

from __future__ import annotations

import logging
import os
import stat
import time
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from manger import CONTRACT, PHASE, __version__
from manger.errors import ApiError
from manger.helper_client import (
    HelperClient,
    HelperError,
    HelperProtocolError,
    HelperRequestTooLarge,
    HelperTimeout,
    HelperUnavailable,
)
from manger.routes.auth import issue_session, session_payload, set_session_cookie
from manger.routes.deps import (
    client_ip,
    get_state,
    hash_password_guarded,
    raise_too_many,
    record_failure,
    require_csrf,
    reset_failure,
    verify_password_guarded,
)
from manger.schemas import ChangePasswordResponse, SettingsResponse
from manger.settings import Settings

logger = logging.getLogger("manger.routes.settings")

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["settings"],
    dependencies=[Depends(require_csrf)],
)

MAX_PASSWORD_BYTES = 4096

# 能力矩阵：UI 用它渲染「已开放 / 待开放 + 依赖什么」，不要在前端硬编码。
CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "change_password",
        "available": True,
        "path": "/api/ui/v1/settings/password",
        "requires": None,
    },
    {
        "id": "view_config",
        "available": True,
        "path": "/api/ui/v1/config",
        "requires": None,
    },
    {
        # 由 root helper v2 提供；`available`/`requires` 在 capabilities_for() 里按
        # helper 是否在线 + 它的 apply_enabled 开关改写（静态默认值只在探测失败时兜底）。
        "id": "edit_config",
        "available": True,
        "path": "/api/ui/v1/config/draft",
        "requires": None,
    },
    {
        # 同上：helper 不在线/不应答 → available=false + requires 指向 MANGER_HELPER_SOCKET；
        # 在线但 HELPER_ALLOW_CONFIG_APPLY 关闭 → available=false + requires 指向该变量。
        "id": "apply_config",
        "available": True,
        "path": "/api/ui/v1/config/apply",
        "requires": None,
    },
    {
        # helper 在线只代表“能调”：真正的重启开关是 helper 的 HELPER_ALLOW_RESTART
        # （version 的 restart_enabled；关闭时 helper 回 501 unsupported）。
        "id": "restart_probe",
        "available": True,
        "path": "/api/ui/v1/system/restart",
        "requires": None,
    },
    {
        "id": "engine_check",
        "available": True,
        "path": "/api/ui/v1/engines/zeek/check",
        "requires": None,
    },
    {
        # 日志页可接“实时尾随”：SSE 长连接，鉴权与过滤口径同 GET /logs。
        "id": "logs_stream",
        "available": True,
        "path": "/api/ui/v1/logs/stream",
        "requires": None,
    },
    {
        # 审计查询（T-43）：BFF 只记自己的写操作，helper 侧审计仍在 journald。
        "id": "audit",
        "available": True,
        "path": "/api/ui/v1/audit",
        "requires": None,
    },
    {
        # 版本清单（T-41 的 BFF 侧）：BFF/probe/helper 三方版本，任一侧不可用也 200。
        "id": "version",
        "available": True,
        "path": "/api/ui/v1/version",
        "requires": None,
    },
    {
        # 升级动作要等 T-41 的 release artifact 流程与 helper upgrade.probe 开关落地。
        "id": "upgrade",
        "available": False,
        "path": None,
        "requires": "release artifacts + helper upgrade.probe (T-41)",
    },
    {
        "id": "pcap_diagnostics",
        "available": False,
        "path": None,
        "requires": "probe limited capture session (P2)",
    },
)

# 由 root helper v2 提供的能力：socket 不在 = 未部署，动作不可用。
HELPER_CAPABILITIES: frozenset[str] = frozenset(
    {"edit_config", "apply_config", "restart_probe"}
)
HELPER_SOCKET_REQUIRES = "MANGER_HELPER_SOCKET (root helper socket is missing or not a socket)"
HELPER_PROBE_REQUIRES = "MANGER_HELPER_SOCKET (root helper did not answer the version probe)"
APPLY_REQUIRES = "HELPER_ALLOW_CONFIG_APPLY"
RESTART_REQUIRES = "HELPER_ALLOW_RESTART"

# 能力 → 打开它需要的 helper 环境变量（`requires` 的原样文案）。
# ``config.apply``/``config.rollback`` 受 HELPER_ALLOW_CONFIG_APPLY 控制，
# ``system.restart_probe`` 受 HELPER_ALLOW_RESTART 控制；两者在 helper 的 `version` 里
# 分别是 `apply_enabled`/`restart_enabled`（W35）。
HELPER_REQUIRES: dict[str, str] = {
    "edit_config": APPLY_REQUIRES,
    "apply_config": APPLY_REQUIRES,
    "restart_probe": RESTART_REQUIRES,
}

CAPABILITY_PROBE_TIMEOUT_S = 2.0
"""读 ``/settings`` 时探测 helper ``version`` 的超时上限（秒）。

设置页是读路径，不能被卡死的 helper 拖到 ``MANGER_HELPER_TIMEOUT_S``（默认 10s）：
两者取小，测试可以把它压到毫秒级。
"""


def helper_socket_ready(path: str) -> bool:
    """helper socket 是否已经挂上（只做 ``stat``，不建连接）。

    ``GET /settings`` 是设置页每次进入都要拉的读路径：先用一次 ``stat`` 把「没部署
    helper」的机器挡在连接探测之外（不为不存在的 socket 等超时），再对真挂着的 socket
    做一次短超时（``CAPABILITY_PROBE_TIMEOUT_S``）的 ``version`` 调用取开关。

    判定用 ``S_ISSOCK``：崩溃后残留的普通文件不应该被当成 helper。
    """

    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:  # ENOENT/EACCES/ENOTDIR 等：都当作“没有 helper”
        return False


@dataclass(frozen=True, slots=True)
class HelperState:
    """一次 helper ``version`` 探测的结果（能力矩阵的唯一输入）。

    - ``reachable=False``：socket 不在，或调用失败/超时/helper 报错——``requires``
      指出到底缺什么（socket 还是应答）；
    - ``reachable=True`` 且开关是 ``None``：老 helper（W35 之前）没这两个字段，
      回退到「socket 在就可用」的旧口径，开关状态未知。
    """

    reachable: bool
    apply_enabled: bool | None = None
    restart_enabled: bool | None = None
    requires: str = HELPER_SOCKET_REQUIRES


def _switch(result: dict[str, Any], key: str) -> bool | None:
    """从 helper 的 ``version`` 结果取布尔开关；缺失/类型不对就是 ``None``。"""

    value = result.get(key)
    return value if isinstance(value, bool) else None


async def helper_state(settings: Settings) -> HelperState:
    """探一次 helper：socket 是否挂上 + ``version`` 里的两个开关。

    调用失败（连不上/超时/非法帧/helper 报错）**不抛**：能力矩阵是只读观测，
    ``/settings`` 必须 200，降级信息写进 ``requires`` 即可。
    """

    if not helper_socket_ready(settings.helper_socket):
        return HelperState(reachable=False, requires=HELPER_SOCKET_REQUIRES)

    client = HelperClient(
        settings.helper_socket,
        timeout_s=min(CAPABILITY_PROBE_TIMEOUT_S, settings.helper_timeout_s),
    )
    try:
        result = await client.version()
    except (
        HelperUnavailable,
        HelperTimeout,
        HelperRequestTooLarge,
        HelperProtocolError,
        HelperError,
    ) as exc:
        # 读路径不 5xx：helper 在线但不应答（卡死/旧版本/被换掉）也只让三项降级。
        logger.warning("helper version probe failed; capabilities degraded: %s", exc)
        return HelperState(reachable=False, requires=HELPER_PROBE_REQUIRES)
    return HelperState(
        reachable=True,
        apply_enabled=_switch(result, "apply_enabled"),
        restart_enabled=_switch(result, "restart_enabled"),
    )


def _helper_capability(helper: HelperState, capability_id: str) -> tuple[bool, str]:
    """helper 依赖能力的 ``(available, requires)``。

    ``requires`` 始终写明打开它需要的环境变量（与 W31 的 ``restart_probe`` 口径一致）：
    在线且开关打开时它是提示信息，关闭时它就是运维要改的那一行。
    """

    requires = HELPER_REQUIRES[capability_id]
    if not helper.reachable:
        return False, helper.requires
    enabled = (
        helper.restart_enabled
        if capability_id == "restart_probe"
        else helper.apply_enabled
    )
    if enabled is None:
        # 老 helper 没有开关字段：回到「socket 在就可用」，不把能用的部署误判成不可用。
        return True, requires
    return enabled, requires


def render_capabilities(helper: HelperState) -> list[dict[str, Any]]:
    """把静态能力表按当前 helper 状态拍平成响应里的 ``capabilities``。

    每项结构保持不变（``id``/``available``/``path``/``requires``），UI 不需要改代码。
    """

    items: list[dict[str, Any]] = []
    for capability in CAPABILITIES:
        item = dict(capability)
        capability_id = str(item["id"])
        if capability_id in HELPER_CAPABILITIES:
            available, requires = _helper_capability(helper, capability_id)
            item["available"] = available
            item["requires"] = requires
        items.append(item)
    return items


async def capabilities_for(settings: Settings) -> list[dict[str, Any]]:
    """当前部署下的能力矩阵（helper 掉线/开关关闭都只降级，不抛异常）。"""

    return render_capabilities(await helper_state(settings))


class PasswordChangeBody(BaseModel):
    current_password: str = Field(min_length=1, max_length=MAX_PASSWORD_BYTES)
    new_password: str = Field(min_length=1, max_length=MAX_PASSWORD_BYTES)


@router.get("/settings", response_model=SettingsResponse)
async def read_settings(request: Request) -> dict[str, Any]:
    state = get_state(request)
    settings = state.settings
    return {
        "generated_at_ms": int(time.time() * 1000),
        "bff": {
            "version": __version__,
            "phase": PHASE,
            "contract": CONTRACT,
            "uptime_s": round(max(0.0, time.time() - state.started_at), 3),
            "host": settings.host,
            "port": settings.port,
            "db_path": settings.db_path,
        },
        "probe": {
            "base_url": settings.probe_url,
            "unit": settings.probe_unit,
            "api_scope": "loopback-only",
            "probe_auth": "bearer" if settings.probe_token else "none",
        },
        "security": {
            "admin_username": settings.admin_username,
            "cookie_name": settings.cookie_name,
            "cookie_secure": settings.cookie_secure,
            "session_ttl_s": settings.session_ttl_s,
            "min_password_len": settings.min_password_len,
            "password_initialized": state.store.password_hash() is not None,
            "active_sessions": state.store.count_sessions(),
        },
        "sampler": {
            "enabled": settings.enable_sampler,
            "interval_s": settings.sample_interval_s,
            "retention_s": settings.sample_retention_s,
            "persist_retention_s": settings.sample_persist_retention_s,
            "samples": len(state.sampler.snapshot()),
            "persisted_samples": state.store.count_samples(),
            "persist_errors": state.sampler.persist_errors,
        },
        "logs": {
            "source": "journald",
            "unit": settings.probe_unit,
            "limit_max": settings.log_limit_max,
            "query_max_len": 128,
            # SSE 名额：stream_max 是配置上限，active_streams 是当前占用（观测值）。
            "stream_max": settings.log_stream_max,
            "active_streams": state.log_streams_active,
        },
        "capabilities": await capabilities_for(settings),
    }


@router.post("/settings/password", response_model=ChangePasswordResponse)
async def change_password(
    request: Request,
    response: Response,
    body: PasswordChangeBody,
) -> dict[str, Any]:
    state = get_state(request)
    ip = client_ip(request)
    key = f"password:{ip}"
    if state.throttle.state(key).blocked_for_s > 0:
        raise_too_many(state, key)

    encoded = state.store.password_hash()
    if encoded is None:
        raise ApiError(409, "not_initialized", "admin password is not set")

    if not await verify_password_guarded(state, body.current_password, encoded):
        # 改口令不要求已登录口令验证以外的凭证，所以要跟登录共用滑窗限速。
        record_failure(state, key)
        raise ApiError(400, "invalid_password", "current password is incorrect")
    reset_failure(state, key)
    if len(body.new_password) < state.settings.min_password_len:
        raise ApiError(
            400,
            "weak_password",
            f"password must be at least {state.settings.min_password_len} characters",
        )
    if body.new_password == body.current_password:
        raise ApiError(
            400, "invalid_argument", "new password must differ from the current one"
        )

    # 改口令等于凭据轮换：换 hash 与作废旧会话在**同一个事务**里完成（QA P1）。
    # 以前两步各自提交，第二步失败就会留下「口令已换、旧会话仍可用」的半成品。
    # 失败时异常向上抛（500 internal_error），库里的旧口令与旧会话原封不动，
    # 不宣称成功也不下发新会话。
    revoked = state.store.rotate_password(
        await hash_password_guarded(state, body.new_password)
    )
    issued = issue_session(state, client_ip(request))
    set_session_cookie(response, state, issued.token)
    payload = session_payload(state, issued.row)
    payload["sessions_revoked"] = revoked
    return payload

"""设置页后端：只读运行参数 + 能力矩阵 + 管理口令修改。

P0 只开放「改自己的口令」；配置编辑/应用/重启经由 root helper（v2）执行，
BFF 不持 root；helper 不在线时对应端点返回 503，UI 按错误码提示。
用 capabilities 显式告知 UI 依赖什么，避免设置页出现点了没反应的按钮。

能力矩阵中的 helper 三项（``edit_config``/``apply_config``/``restart_probe``）是
**动态**的（QA S3）：以前恒为 ``available=true``，helper 没装/没启时 UI 仍显示可用，
点下去只看到 503。现在按 ``MANGER_HELPER_SOCKET`` 是否真的挂着 socket 判定；
``restart_probe`` 的“重启开关”仍然由 helper 自己表达（关闭时 501 ``unsupported``，
取决于 ``HELPER_ALLOW_RESTART``），能力表只把依赖写在 ``requires`` 里。
"""

from __future__ import annotations

import os
import stat
import time
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from manger import CONTRACT, PHASE, __version__
from manger.errors import ApiError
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
        # helper socket 是否挂上改写（默认值只在 helper 在线时生效）。
        "id": "edit_config",
        "available": True,
        "path": "/api/ui/v1/config/draft",
        "requires": None,
    },
    {
        # 同上：helper 不在线 → available=false + requires 指向 MANGER_HELPER_SOCKET。
        "id": "apply_config",
        "available": True,
        "path": "/api/ui/v1/config/apply",
        "requires": None,
    },
    {
        # helper 在线只代表“能调”：真正的重启开关是 helper 的 HELPER_ALLOW_RESTART
        # （关闭时 helper 回 501 unsupported），所以在线时 requires 仍然注明它。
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
RESTART_REQUIRES = "HELPER_ALLOW_RESTART"


def helper_socket_ready(path: str) -> bool:
    """helper socket 是否已经挂上（部署探测，不做连接）。

    只看 ``stat``：``GET /settings`` 是设置页每次进入都要拉的读路径，不能因为 helper
    卡死而连带变慢（连接探测要等超时），也不应该为了让 helper 多一条空连接而打扰它。
    真正的“它还活着吗”由调用时的 ``503 helper_unavailable`` 表达，误报方向也是保守的
    （socket 在但没人监听 → 按钮可点，点了得到 503 提示）。

    判定用 ``S_ISSOCK``：崩溃后残留的普通文件不应该被当成 helper。
    """

    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:  # ENOENT/EACCES/ENOTDIR 等：都当作“没有 helper”
        return False


def capabilities_for(settings: Settings) -> list[dict[str, Any]]:
    """把静态能力表按当前部署状态拍平成响应里的 ``capabilities``。

    每项结构保持不变（``id``/``available``/``path``/``requires``），UI 不需要改代码。
    """

    helper_ready = helper_socket_ready(settings.helper_socket)
    items: list[dict[str, Any]] = []
    for capability in CAPABILITIES:
        item = dict(capability)
        if item["id"] in HELPER_CAPABILITIES:
            if helper_ready:
                item["available"] = True
                # restart 的具体开关在 helper（HELPER_ALLOW_RESTART=0 → 501 unsupported），
                # 能力表只负责告知 UI 依赖什么。
                item["requires"] = (
                    RESTART_REQUIRES if item["id"] == "restart_probe" else None
                )
            else:
                item["available"] = False
                item["requires"] = HELPER_SOCKET_REQUIRES
        items.append(item)
    return items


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
        "capabilities": capabilities_for(settings),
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

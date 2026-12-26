"""设置页：只读参数、能力矩阵、管理口令修改与会话轮换。"""

from __future__ import annotations

import asyncio
import socket
import sqlite3
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger.app import create_app
from manger.probe_client import ProbeClient
from manger.routes.deps import state_of
from manger.routes.settings import capabilities_for
from manger.security import verify_password
from manger.settings import Settings
from tests.conftest import ADMIN_PASSWORD, API, CSRF_HEADER, FakeProbe
from tests.fake_helper import FakeHelper, default_result

NEW_PASSWORD = "brand-new-passphrase"

BLOCKED_CAPABILITIES = ("pcap_diagnostics",)
# 配置写路径由 root helper v2 支持：helper 在线时 available=true 并给出 BFF 路径。
HELPER_CAPABILITY_PATHS = {
    "edit_config": "/api/ui/v1/config/draft",
    "apply_config": "/api/ui/v1/config/apply",
    "restart_probe": "/api/ui/v1/system/restart",
}
HELPER_SOCKET_REQUIRES = "MANGER_HELPER_SOCKET (root helper socket is missing or not a socket)"
HELPER_PROBE_REQUIRES = "MANGER_HELPER_SOCKET (root helper did not answer the version probe)"
APPLY_REQUIRES = "HELPER_ALLOW_CONFIG_APPLY"
RESTART_REQUIRES = "HELPER_ALLOW_RESTART"


def version_result(**overrides: Any) -> dict[str, Any]:
    """helper ``version`` 的默认结果（W35 带上 apply_enabled/restart_enabled）。"""

    result = default_result("version", {})
    result.update(overrides)
    return result


def build_app(
    settings: Settings,
    fake_probe: FakeProbe,
    *,
    helper_socket: str,
    helper_timeout_s: float = 10.0,
) -> FastAPI:
    probe = ProbeClient(
        settings.probe_url, transport=httpx.MockTransport(fake_probe.handler)
    )
    return create_app(
        replace(
            settings,
            helper_socket=helper_socket,
            helper_timeout_s=helper_timeout_s,
        ),
        probe=probe,
    )


def login(client: TestClient) -> str:
    response = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 200, response.text
    token = response.json()["csrf_token"]
    assert isinstance(token, str)
    return token


@pytest.fixture()
def helperless_client(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> Iterator[TestClient]:
    """helper socket 确定不存在的实例（不用 ``/run`` 碰运气）。"""

    app = build_app(
        settings, fake_probe, helper_socket=str(tmp_path / "no-helper.sock")
    )
    with TestClient(app) as client:
        yield client


@pytest.fixture()
def helperless_csrf(helperless_client: TestClient) -> str:
    return login(helperless_client)


@pytest.fixture()
def helper_client(
    settings: Settings, fake_probe: FakeProbe, fake_helper: FakeHelper
) -> Iterator[TestClient]:
    """helper 真的挂着 Unix socket 的实例（conftest 负责短路径与清理）。"""

    app = build_app(settings, fake_probe, helper_socket=fake_helper.path)
    with TestClient(app) as client:
        yield client


@pytest.fixture()
def helper_csrf(helper_client: TestClient) -> str:
    return login(helper_client)


def _capabilities(client: TestClient) -> dict[str, dict[str, object]]:
    payload = client.get(f"{API}/settings").json()
    return {item["id"]: item for item in payload["capabilities"]}


def test_settings_shape(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/settings")
    assert response.status_code == 200
    payload = response.json()
    assert set(payload) == {
        "generated_at_ms",
        "bff",
        "probe",
        "security",
        "sampler",
        "logs",
        "capabilities",
    }
    assert payload["bff"]["phase"] == "P0"
    assert payload["bff"]["host"] == "127.0.0.1"
    assert payload["probe"]["base_url"] == "http://127.0.0.1:8787"
    assert payload["probe"]["api_scope"] == "loopback-only"
    assert payload["security"]["password_initialized"] is True
    assert payload["security"]["active_sessions"] == 1
    assert payload["security"]["min_password_len"] == 8
    assert payload["sampler"]["enabled"] is False
    assert payload["logs"]["limit_max"] == 500
    # SSE 并发名额：上限来自配置，活动数是当前在跟的流（空闲时为 0）。
    assert payload["logs"]["stream_max"] == 4
    assert payload["logs"]["active_streams"] == 0


def test_settings_capability_matrix(
    helperless_client: TestClient, helperless_csrf: str
) -> None:
    by_id = _capabilities(helperless_client)
    assert by_id["change_password"]["available"] is True
    assert by_id["change_password"]["path"] == "/api/ui/v1/settings/password"
    assert by_id["view_config"]["available"] is True
    assert by_id["view_config"]["path"] == "/api/ui/v1/config"
    assert by_id["engine_check"]["available"] is True
    assert by_id["engine_check"]["path"] == "/api/ui/v1/engines/zeek/check"
    # 审计查询（T-43）：BFF 侧写操作留痕，helper 侧仍看 journald。
    assert by_id["audit"]["available"] is True
    assert by_id["audit"]["path"] == "/api/ui/v1/audit"
    assert by_id["audit"]["requires"] is None
    # 版本清单（T-41 的 BFF 侧）：BFF/probe/helper 三方版本，任一侧不可用也 200。
    assert by_id["version"]["available"] is True
    assert by_id["version"]["path"] == "/api/ui/v1/version"
    assert by_id["version"]["requires"] is None
    # 升级依赖 release artifact 与 helper 的 upgrade.probe 开关（T-41），暂不开放。
    assert by_id["upgrade"]["available"] is False
    assert by_id["upgrade"]["path"] is None
    assert by_id["upgrade"]["requires"] == (
        "release artifacts + helper upgrade.probe (T-41)"
    )
    # QA S3：helper 三项是动态的。socket 不存在时不得再写死 available=true，
    # 而要告诉 UI 缺哪个环境变量（path 仍然保留，UI 据此拼按钮）。
    for capability, path in HELPER_CAPABILITY_PATHS.items():
        item = by_id[capability]
        assert item["path"] == path
        assert item["available"] is False
        assert item["requires"] == HELPER_SOCKET_REQUIRES
    for blocked in BLOCKED_CAPABILITIES:
        assert by_id[blocked]["available"] is False
        assert by_id[blocked]["path"] is None
        assert by_id[blocked]["requires"]


# ---- QA S2/S3：能力矩阵按 helper socket + version 开关动态计算 -------------------


def test_helper_capabilities_are_available_when_switches_are_on(
    helper_client: TestClient, helper_csrf: str, fake_helper: FakeHelper
) -> None:
    """helper 在线且两个开关都打开 → 三项 available=true；requires 写明开关变量名。"""

    fake_helper.results["version"] = version_result(
        apply_enabled=True, restart_enabled=True
    )
    by_id = _capabilities(helper_client)
    for capability, path in HELPER_CAPABILITY_PATHS.items():
        item = by_id[capability]
        assert item["available"] is True, capability
        assert item["path"] == path
    assert by_id["edit_config"]["requires"] == APPLY_REQUIRES
    assert by_id["apply_config"]["requires"] == APPLY_REQUIRES
    assert by_id["restart_probe"]["requires"] == RESTART_REQUIRES
    # 每次 GET /settings 只探一次 helper，且动作是白名单里的 version。
    assert len(fake_helper.calls("version")) == 1
    assert fake_helper.params_of("version") == [{}]


def test_helper_capabilities_follow_the_two_switches(
    helper_client: TestClient, helper_csrf: str, fake_helper: FakeHelper
) -> None:
    """开关单独关闭只影响对应能力（socket 仍在线，不得连带降级）。"""

    # apply 关闭、restart 打开：edit/apply 不可用，restart 可用。
    fake_helper.results["version"] = version_result(
        apply_enabled=False, restart_enabled=True
    )
    by_id = _capabilities(helper_client)
    for capability in ("edit_config", "apply_config"):
        assert by_id[capability]["available"] is False, capability
        assert by_id[capability]["requires"] == APPLY_REQUIRES
    assert by_id["restart_probe"]["available"] is True
    assert by_id["restart_probe"]["requires"] == RESTART_REQUIRES

    # 反过来：apply 打开、restart 关闭。默认 fixture 就是这个组合。
    fake_helper.results["version"] = version_result(
        apply_enabled=True, restart_enabled=False
    )
    by_id = _capabilities(helper_client)
    for capability in ("edit_config", "apply_config"):
        assert by_id[capability]["available"] is True, capability
        assert by_id[capability]["requires"] == APPLY_REQUIRES
    assert by_id["restart_probe"]["available"] is False
    assert by_id["restart_probe"]["requires"] == RESTART_REQUIRES
    # 其他能力不受 helper 开关影响。
    assert by_id["change_password"]["available"] is True
    assert by_id["view_config"]["available"] is True


def test_helper_capabilities_fall_back_to_socket_without_switch_fields(
    helper_client: TestClient, helper_csrf: str, fake_helper: FakeHelper
) -> None:
    """旧 helper（W35 之前）没有开关字段：回退到「socket 在就可用」，开关状态未知。"""

    fake_helper.results["version"] = {
        "helper_version": "0.0.9",
        "probe_version": None,
        "probe_error": None,
    }
    by_id = _capabilities(helper_client)
    for capability in HELPER_CAPABILITY_PATHS:
        assert by_id[capability]["available"] is True, capability
    # 未知不等于已打开：requires 仍然写明要打开哪个变量。
    assert by_id["edit_config"]["requires"] == APPLY_REQUIRES
    assert by_id["apply_config"]["requires"] == APPLY_REQUIRES
    assert by_id["restart_probe"]["requires"] == RESTART_REQUIRES


def test_helper_capabilities_timeout_degrades_without_blocking_settings(
    settings: Settings, fake_probe: FakeProbe, fake_helper: FakeHelper
) -> None:
    """helper 卡死：用短超时降级，/settings 仍然 200 且不被 10s 超时拖住。"""

    fake_helper.delay_s = 0.6
    app = build_app(
        settings,
        fake_probe,
        helper_socket=fake_helper.path,
        helper_timeout_s=0.15,
    )
    with TestClient(app) as client:
        login(client)
        started = time.monotonic()
        response = client.get(f"{API}/settings")
        elapsed = time.monotonic() - started
    assert response.status_code == 200
    by_id = {item["id"]: item for item in response.json()["capabilities"]}
    for capability in HELPER_CAPABILITY_PATHS:
        assert by_id[capability]["available"] is False, capability
        assert by_id[capability]["requires"] == HELPER_PROBE_REQUIRES
    assert elapsed < 3  # 用 0.15s 的配置超时，而不是 10s 默认值


def test_helper_capabilities_dead_socket_degrades_the_three(
    settings: Settings, fake_probe: FakeProbe, fake_helper: FakeHelper
) -> None:
    """socket 文件在但没人监听（崩溃残留）：三项降级，requires 说清是没人应答。"""

    dead = Path(fake_helper.path).with_name("dead-helper.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(dead))
    finally:
        server.close()  # 只留 socket 文件：再连就是 ECONNREFUSED
    app = build_app(settings, fake_probe, helper_socket=str(dead))
    with TestClient(app) as client:
        login(client)
        response = client.get(f"{API}/settings")
    assert response.status_code == 200
    by_id = {item["id"]: item for item in response.json()["capabilities"]}
    for capability in HELPER_CAPABILITY_PATHS:
        assert by_id[capability]["available"] is False, capability
        assert by_id[capability]["requires"] == HELPER_PROBE_REQUIRES


def test_helper_capabilities_ignore_a_stale_regular_file(
    settings: Settings, fake_probe: FakeProbe, tmp_path: Path
) -> None:
    """路径上是普通文件（崩溃残留）不算 helper：仍报缺 socket，不让按钮假可点。"""

    stale = tmp_path / "helper.sock"
    stale.write_text("not a socket", encoding="utf-8")
    app = build_app(settings, fake_probe, helper_socket=str(stale))
    with TestClient(app) as client:
        login(client)
        by_id = _capabilities(client)
    for capability in HELPER_CAPABILITY_PATHS:
        assert by_id[capability]["available"] is False
        assert by_id[capability]["requires"] == HELPER_SOCKET_REQUIRES


def test_capabilities_for_only_rewrites_helper_entries(
    settings: Settings, tmp_path: Path
) -> None:
    """纯函数层：没有 socket 时只有 helper 三项变化（不建连接），结构不变。"""

    missing = replace(settings, helper_socket=str(tmp_path / "none.sock"))
    items = asyncio.run(capabilities_for(missing))
    by_id = {item["id"]: item for item in items}
    assert by_id["change_password"]["available"] is True
    assert by_id["restart_probe"]["available"] is False
    assert by_id["restart_probe"]["requires"] == HELPER_SOCKET_REQUIRES
    assert by_id["upgrade"]["available"] is False
    # 每项字段集合固定，UI 的类型不会因为动态计算而漂。
    for item in items:
        assert set(item) == {"id", "available", "path", "requires"}


def test_settings_has_no_secrets(client: TestClient, csrf: str) -> None:
    text = client.get(f"{API}/settings").text
    assert ADMIN_PASSWORD not in text
    assert "scrypt$" not in text
    assert "password_hash" not in text


def test_change_password_requires_csrf(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/settings/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_invalid"


def test_change_password_wrong_current(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/settings/password",
        json={"current_password": "not-my-password", "new_password": NEW_PASSWORD},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_password"
    assert client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD}).status_code == 200


def test_change_password_is_throttled(client: TestClient, csrf: str) -> None:
    for _ in range(5):
        response = client.post(
            f"{API}/settings/password",
            json={"current_password": "not-my-password", "new_password": NEW_PASSWORD},
            headers={CSRF_HEADER: csrf},
        )
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_password"
    blocked = client.post(
        f"{API}/settings/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": NEW_PASSWORD},
        headers={CSRF_HEADER: csrf},
    )
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "too_many_attempts"
    assert blocked.headers["retry-after"].isdigit()
    # 被限速时不能把口令改掉。
    assert client.post(f"{API}/auth/login", json={"password": NEW_PASSWORD}).status_code == 401


def test_change_password_weak(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/settings/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": "short"},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "weak_password"


def test_change_password_same_as_current(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/settings/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": ADMIN_PASSWORD},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_argument"


def test_change_password_rotates_sessions(client: TestClient, csrf: str) -> None:
    old_csrf = csrf
    response = client.post(
        f"{API}/settings/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": NEW_PASSWORD},
        headers={CSRF_HEADER: old_csrf},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["authenticated"] is True
    assert payload["sessions_revoked"] == 1
    new_csrf = payload["csrf_token"]
    assert new_csrf != old_csrf

    stale = client.post(
        f"{API}/rules/delete", json={"ids": [1]}, headers={CSRF_HEADER: old_csrf}
    )
    assert stale.status_code == 403

    fresh = client.post(
        f"{API}/rules/delete", json={"ids": [1]}, headers={CSRF_HEADER: new_csrf}
    )
    assert fresh.status_code == 200

    assert client.post(f"{API}/auth/login", json={"password": NEW_PASSWORD}).status_code == 200
    assert client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD}).status_code == 401


# ---- QA P1：改口令与清会话必须原子 ----


def test_change_password_failure_keeps_old_credentials(
    app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """失败注入：单事务写入炸了 → 500，且**不得**宣称成功、不换口令、不吊销会话。"""

    state = state_of(app)

    def boom(encoded: str) -> int:
        raise sqlite3.OperationalError("disk is busy")

    monkeypatch.setattr(state.store, "rotate_password", boom)

    with TestClient(app, raise_server_exceptions=False) as client:
        login = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
        assert login.status_code == 200, login.text
        csrf = login.json()["csrf_token"]
        sessions_before = state.store.count_sessions()

        response = client.post(
            f"{API}/settings/password",
            json={"current_password": ADMIN_PASSWORD, "new_password": NEW_PASSWORD},
            headers={CSRF_HEADER: csrf},
        )
        assert response.status_code == 500
        assert response.json()["error"]["code"] == "internal_error"
        # 没有下发新会话 Cookie，也没有 sessions_revoked 字段。
        assert "sessions_revoked" not in response.json()
        assert state.store.count_sessions() == sessions_before

    # 口令没变：旧口令仍能登录，新口令不能。
    assert state.store.password_hash() is not None
    assert verify_password(ADMIN_PASSWORD, state.store.password_hash() or "") is True
    assert verify_password(NEW_PASSWORD, state.store.password_hash() or "") is False


def test_change_password_response_is_a_named_model(client: TestClient, app: FastAPI) -> None:
    """QA P2：端点已挂 response_model，OpenAPI 不再是对号入座的自由 dict。"""

    schema = app.openapi()["paths"][f"{API}/settings/password"]["post"]["responses"]["200"]
    content = schema["content"]["application/json"]["schema"]
    assert content["$ref"].endswith("/ChangePasswordResponse")
    model = app.openapi()["components"]["schemas"]["ChangePasswordResponse"]
    assert {"authenticated", "username", "csrf_token", "expires_at", "phase"} <= set(
        model["properties"]
    )
    assert model["properties"]["sessions_revoked"]["type"] == "integer"

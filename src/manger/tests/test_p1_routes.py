"""P1 只读/透传端点：有效配置、引擎 check、Bearer token。"""

from __future__ import annotations

from dataclasses import replace

import httpx
from fastapi.testclient import TestClient

from manger.app import create_app
from manger.probe_client import ProbeClient
from manger.settings import Settings
from tests.conftest import API, CONFIG_PAYLOAD, CSRF_HEADER, FakeProbe

TOKEN = "x" * 32


def test_effective_config_passthrough(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/config")
    assert response.status_code == 200
    assert response.json() == CONFIG_PAYLOAD


def test_engine_check_requires_csrf(client: TestClient, csrf: str) -> None:
    missing = client.post(f"{API}/engines/zeek/check")
    assert missing.status_code == 403
    assert missing.json()["error"]["code"] == "csrf_invalid"

    wrong = client.post(
        f"{API}/engines/zeek/check", headers={CSRF_HEADER: "nope"}
    )
    assert wrong.status_code == 403


def test_engine_check_passthrough(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/engines/zeek/check", headers={CSRF_HEADER: csrf}
    )
    assert response.status_code == 200
    assert response.json()["engines"][0]["state"] == "available"


def test_config_rejects_html_error_page(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """QA S2：probe 回 200 + HTML 时必须 502，不得把 HTML 当 ``data`` 透传给 UI。"""

    fake_probe.non_json_content_type = "text/html; charset=utf-8"
    response = client.get(f"{API}/config")
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "probe_invalid_response"
    assert "<!doctype html>" not in response.text

    check = client.post(f"{API}/engines/zeek/check", headers={CSRF_HEADER: csrf})
    assert check.status_code == 502
    assert check.json()["error"]["code"] == "probe_invalid_response"


def test_p1_routes_probe_down(client: TestClient, csrf: str, fake_probe: FakeProbe) -> None:
    fake_probe.down = True
    for method, path in (("GET", "config"), ("POST", "engines/zeek/check")):
        response = client.request(
            method,
            f"{API}/{path}",
            headers={CSRF_HEADER: csrf} if method != "GET" else None,
        )
        assert response.status_code == 502, path
        assert response.json()["error"]["code"] == "probe_unreachable"


def test_probe_token_is_injected_on_every_call(
    settings: Settings, fake_probe: FakeProbe
) -> None:
    token = "y" * 16
    probe = ProbeClient(
        settings.probe_url,
        transport=httpx.MockTransport(fake_probe.handler),
        token=token,
    )
    app = create_app(replace(settings, probe_token=token), probe=probe)
    with TestClient(app) as client:
        login = client.post(
            f"{API}/auth/login", json={"password": "correct-horse-battery-staple"}
        )
        assert login.status_code == 200
        assert client.get(f"{API}/stats").status_code == 200
    assert fake_probe.requests[-1].headers["authorization"] == f"Bearer {token}"


def test_probe_without_token_sends_no_authorization(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    assert client.get(f"{API}/stats").status_code == 200
    assert "authorization" not in fake_probe.requests[-1].headers


def test_settings_reports_bearer_without_leaking_token(
    settings: Settings, fake_probe: FakeProbe
) -> None:
    probe = ProbeClient(
        settings.probe_url,
        transport=httpx.MockTransport(fake_probe.handler),
        token=TOKEN,
    )
    app = create_app(replace(settings, probe_token=TOKEN), probe=probe)
    with TestClient(app) as client:
        login = client.post(
            f"{API}/auth/login", json={"password": "correct-horse-battery-staple"}
        )
        assert login.status_code == 200
        response = client.get(f"{API}/settings")
    assert response.status_code == 200
    assert response.json()["probe"]["probe_auth"] == "bearer"
    assert TOKEN not in response.text

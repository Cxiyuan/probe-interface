"""概览聚合、状态透传、采样历史。"""

from __future__ import annotations

import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger.routes.deps import state_of
from manger.sampler import build_sample
from tests.conftest import (
    API,
    BUSINESS_PAYLOAD,
    ENGINES_PAYLOAD,
    HEALTH_MODULES_PAYLOAD,
    LEGACY_HEALTH_PAYLOAD,
    STATS_PAYLOAD,
    FakeProbe,
)


def test_overview_healthy(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/overview")
    assert response.status_code == 200
    payload = response.json()

    probe = payload["probe"]
    assert probe["available"] is True
    assert probe["error"] is None
    assert probe["health"]["version"] == "v1.1.2"
    assert probe["health"]["contract"] == "contract-v1.5.0"
    # contract-v1.5.0 是纯加法：overview 原样透传 health.business / health.modules，
    # 不重命名、不丢字段、不补默认值（BFF 不复制 probe 的模块契约）。
    assert probe["health"]["business"] == BUSINESS_PAYLOAD
    assert probe["health"]["modules"] == HEALTH_MODULES_PAYLOAD
    assert probe["engines"]["engines"][0]["state"] == "available"
    assert probe["stats"]["captured"]["packets"] == 1000
    assert probe["stats"]["business"] == BUSINESS_PAYLOAD

    assert payload["bff"]["phase"] == "P0"
    assert payload["bff"]["version"]
    assert payload["bff"]["uptime_s"] >= 0
    assert payload["sampler"]["samples"] == 0
    assert "system" in payload


def test_overview_legacy_v14_health_still_passes_through(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """只带 v1.4.0 字段的 health（无 business/modules）必须继续透传。

    旧 probe 升级不同步时 BFF 不能因为缺字段就 500/补默认值：UI 只看它认识的键。
    """

    fake_probe.health_payload = LEGACY_HEALTH_PAYLOAD
    response = client.get(f"{API}/overview")
    assert response.status_code == 200
    payload = response.json()
    assert payload["probe"]["available"] is True
    assert payload["probe"]["health"] == LEGACY_HEALTH_PAYLOAD
    assert "business" not in payload["probe"]["health"]
    assert "modules" not in payload["probe"]["health"]


def test_overview_probe_down(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    fake_probe.down = True
    response = client.get(f"{API}/overview")
    assert response.status_code == 200
    payload = response.json()
    assert payload["probe"]["available"] is False
    assert payload["probe"]["health"] is None
    assert payload["probe"]["stats"] is None
    assert payload["probe"]["error"]["code"] == "probe_unreachable"


def test_stats_passthrough_shape(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/stats")
    assert response.status_code == 200
    assert response.json() == STATS_PAYLOAD


def test_engines_passthrough_shape(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/engines")
    assert response.status_code == 200
    assert response.json() == ENGINES_PAYLOAD


def test_stats_probe_down(client: TestClient, csrf: str, fake_probe: FakeProbe) -> None:
    fake_probe.down = True
    response = client.get(f"{API}/stats")
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "probe_unreachable"


def test_history_window(client: TestClient, app: FastAPI, csrf: str) -> None:
    sampler = state_of(app).sampler
    now_ms = int(time.time() * 1000)
    for index in range(5):
        sampler.record(
            build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, now_ms - (4 - index) * 1000)
        )

    response = client.get(f"{API}/stats/history", params={"window": "15m"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["window_s"] == 900
    assert payload["source"] == "sqlite"
    assert payload["count"] == 5
    stamps = [sample["ts_ms"] for sample in payload["samples"]]
    assert stamps == sorted(stamps)
    assert payload["samples"][0]["captured_packets"] == 1000
    assert payload["samples"][0]["engine_state"] == "available"


def test_history_default_window(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/stats/history")
    assert response.status_code == 200
    assert response.json()["window_s"] == 900


def test_history_invalid_window(client: TestClient, csrf: str) -> None:
    for window in ("abc", "0m", "-5m", "1d", ""):
        response = client.get(f"{API}/stats/history", params={"window": window})
        assert response.status_code == 400, window
        assert response.json()["error"]["code"] == "invalid_window", window


def test_history_clamps_to_retention(client: TestClient, csrf: str) -> None:
    response = client.get(f"{API}/stats/history", params={"window": "30h"})
    assert response.status_code == 200
    assert response.json()["window_s"] == 86400
    assert response.json()["retention_s"] == 86400


def test_overview_serves_cache_when_nothing_new(
    client: TestClient, app: FastAPI, fake_probe: FakeProbe, csrf: str
) -> None:
    now_ms = int(time.time() * 1000)
    state = state_of(app)
    state.sampler.record(build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, now_ms))

    first = client.get(f"{API}/overview")
    assert first.status_code == 200
    assert first.json()["cached"] is False
    calls = len(fake_probe.requests)

    second = client.get(
        f"{API}/overview", params={"since_ms": first.json()["generated_at_ms"]}
    )
    assert second.status_code == 200
    payload = second.json()
    assert payload["cached"] is True
    assert payload["generated_at_ms"] == first.json()["generated_at_ms"]
    # 命中缓存时不能再敲 probe。
    assert len(fake_probe.requests) == calls


@pytest.mark.parametrize(
    ("value", "code"),
    (("-1", "invalid_since"), ("abc", "invalid_argument")),
)
def test_overview_bad_since_ms(
    client: TestClient, csrf: str, value: str, code: str
) -> None:
    response = client.get(f"{API}/overview", params={"since_ms": value})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == code


# ---- QA P1：上游不可信响应 + 历史窗口降采样标识 ----


def test_overview_marks_invalid_probe_response_unavailable(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """probe 回 200 但正文不是 JSON：概览仍是 200，但必须明确 available=false。"""

    fake_probe.invalid_json = True
    response = client.get(f"{API}/overview")
    assert response.status_code == 200
    payload = response.json()
    assert payload["probe"]["available"] is False
    assert payload["probe"]["health"] is None
    assert payload["probe"]["error"]["code"] == "probe_invalid_response"


def test_stats_invalid_probe_response_is_502(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """透传端点同理：不可信响应是 502 probe_invalid_response，不是 200 + raw。"""

    fake_probe.invalid_json = True
    response = client.get(f"{API}/stats")
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "probe_invalid_response"


def test_overview_marks_non_json_probe_response_unavailable(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """QA S2：probe 回 200 + HTML（反代登录页）不能把概览当成在线。"""

    fake_probe.non_json_content_type = "text/html; charset=utf-8"
    response = client.get(f"{API}/overview")
    assert response.status_code == 200
    payload = response.json()
    assert payload["probe"]["available"] is False
    assert payload["probe"]["health"] is None
    assert payload["probe"]["engines"] is None
    assert payload["probe"]["stats"] is None
    assert payload["probe"]["error"]["code"] == "probe_invalid_response"
    # HTML 正文绝不能出现在响应里（那里可能是登录页/反代信息）。
    assert "<!doctype html>" not in response.text


def test_stats_non_json_probe_response_is_502(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """QA S2：透传端点见非 JSON 200 一律 502，不得包成 ``{"data": html}``。"""

    fake_probe.non_json_content_type = "text/html"
    response = client.get(f"{API}/stats")
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "probe_invalid_response"


def test_history_reports_sampling(
    client: TestClient,
    app: FastAPI,
    csrf: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """超过上限时响应必须带 sampled/stride，count 只是返回条数（不是窗口真值）。"""

    monkeypatch.setattr("manger.sampler.MAX_HISTORY_SAMPLES", 3)
    sampler = state_of(app).sampler
    now_ms = int(time.time() * 1000)
    for index in range(10):
        sampler.record(
            build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, now_ms - (9 - index) * 1000)
        )

    response = client.get(f"{API}/stats/history", params={"window": "15m"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["sampled"] is True
    assert payload["stride"] == 4
    assert payload["count"] == len(payload["samples"]) == 4
    assert payload["retention_s"] == 86400
    stamps = [sample["ts_ms"] for sample in payload["samples"]]
    assert stamps == sorted(stamps)
    assert stamps[0] == now_ms - 9000
    assert stamps[-1] == now_ms


def test_history_marks_not_sampled_when_small(
    client: TestClient, app: FastAPI, csrf: str
) -> None:
    sampler = state_of(app).sampler
    now_ms = int(time.time() * 1000)
    sampler.record(build_sample(STATS_PAYLOAD, ENGINES_PAYLOAD, now_ms))

    payload = client.get(f"{API}/stats/history", params={"window": "15m"}).json()
    assert payload["sampled"] is False
    assert payload["stride"] == 1

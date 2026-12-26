"""测试夹具：内存版 probe + 独立 SQLite + 免采样的应用实例。"""

from __future__ import annotations

import json
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from manger.app import create_app
from manger.probe_client import ProbeClient
from manger.settings import Settings
from tests.fake_helper import FakeHelper

ADMIN_PASSWORD = "correct-horse-battery-staple"
CSRF_HEADER = "X-CSRF-Token"
API = "/api/ui/v1"


def counter(packets: int = 0, byte_count: int = 0) -> dict[str, int]:
    return {"packets": packets, "bytes": byte_count}


# contract-v1.5.0 的 health 形状（字段名照 `src/framework/CONTRACT-v1.5.0.md` §3）：
# `business` 与 `/stats.business` 同形状，`modules` 是各模块状态/计数。BFF 只透传，
# 不建模模块内部字段，所以这里只需要一份「最小真实形状」供逐键透传断言。
BUSINESS_PAYLOAD: dict[str, Any] = {
    "state": "running",
    "reason": None,
    "since_ms": 1700000000000,
    "control_enabled": True,
    "last_error": None,
}

HANDOFF_PAYLOAD: dict[str, Any] = {
    "enabled": True,
    "dir": "/xbits/spool/handoff",
    "linked_segments": 0,
    "pending_links": 0,
    "errors": 0,
    "last_error": None,
}

SPOOL_MODULE: dict[str, Any] = {
    "enabled": True,
    "running": True,
    "state": "normal",
    "degraded": False,
    "frames_written": 0,
    "bytes_written": 0,
    "queue_drops": 0,
    "queue_drop_bytes": 0,
    "degraded_drops": 0,
    "degraded_drop_bytes": 0,
    "write_errors": 0,
    "short_writes": 0,
    "fsync_errors": 0,
    "segments_completed": 0,
    "evicted": {
        "budget_segments": 0,
        "budget_bytes": 0,
        "retention_segments": 0,
        "retention_bytes": 0,
    },
    "disk_low_events": 0,
    "disk_recovered_events": 0,
    "budget_warnings": 0,
    "startup": {"partials_removed": 0, "files_skipped": 0},
    "handoff": HANDOFF_PAYLOAD,
    "used_bytes": 0,
    "max_bytes": 1073741824,
    "watermark_bytes": 0,
    "segment_bytes": 67108864,
    "retention_ms": 3600000,
    "segment_count": 0,
    "current_segment_bytes": 0,
    "current_segment_started_ms": 0,
    "oldest_segment_started_ms": 0,
    "queue_depth": 0,
    "queue_bytes": 0,
    "free_bytes": 0,
    "min_free_bytes": 0,
}

CONNECTOR_MODULE: dict[str, Any] = {
    "enabled": True,
    "state": "A",
    "stale": False,
    "last_state": "A",
    "epoch": 7,
    "pid": 12345,
    "updated_at_ms": 1700000000000,
    "age_ms": 120,
    "reason": None,
    "detail": "fresh connector control state",
}

KAFKA_MODULE: dict[str, Any] = {
    "state": "available",
    "business": "running",
    "derived": True,
    "source": "connector_control_state",
    "detail": (
        "derived from connector control state (A=available/C=unavailable); "
        "kafka.business is connector's expected business state; "
        "not a live Kafka broker probe"
    ),
}

HEALTH_MODULES_PAYLOAD: dict[str, Any] = {
    "capture": {
        "state": "running",
        "runtime_state": "running",
        "interface": "eth1",
        "captured": counter(1000, 64000),
        "matched": counter(900, 57000),
        "filtered_out": counter(100, 7000),
        "accepted": counter(900, 57000),
        "queue_drops": counter(3, 300),
        "all_down_drops": counter(1, 120),
    },
    "flow": {
        "state": "running",
        "runtime_state": "running",
        "new_flows": 0,
        "hits": 0,
        "denied": 0,
        "deny_cache_hits": 0,
        "deny_cache_evictions": 0,
        "timeouts": 0,
        "evictions": 0,
        "capacity_drops": 0,
        "internal_errors": 0,
        "no_snapshot": 0,
        "dispatch_errors": 0,
        "malformed_frames": 0,
        "fragments": {
            "buffered": 0,
            "released": 0,
            "dropped": 0,
            "overflows": 0,
            "timeouts": 0,
        },
        "active_flows": 12,
        "deny_cache_entries": 4,
        "buffered_fragments": 0,
        "buffered_fragment_bytes": 0,
    },
    "spool": SPOOL_MODULE,
    "zeek": {
        "state": "available",
        "local_veth": "zeek-out",
        "peer_veth": "zeek-in",
        "available": True,
        "detail": "link up",
        "checked_at_ms": 1700000000000,
        "sent": counter(880, 56000),
        "send_errors": counter(2, 200),
        "unavailable_drops": counter(0, 0),
        "mtu_errors": counter(1, 100),
    },
    "suricata": {
        "enabled": True,
        "state": "active",
        "handoff": HANDOFF_PAYLOAD,
        "container": "not_observed",
        "detail": "handoff feed running; container health is not observed by probe",
    },
    "connector": CONNECTOR_MODULE,
    "kafka": KAFKA_MODULE,
}

HEALTH_PAYLOAD: dict[str, Any] = {
    "status": "ok",
    "version": "v1.1.2",
    "contract": "contract-v1.5.0",
    "uptime_ms": 123456,
    "business": BUSINESS_PAYLOAD,
    "spool": {"state": "normal", "degraded": False},
    "modules": HEALTH_MODULES_PAYLOAD,
}

# v1.5.0 之前的 health（纯 v1.4.0）：BFF 必须继续兼容，不要求 business/modules 存在。
LEGACY_HEALTH_PAYLOAD: dict[str, Any] = {
    "status": "ok",
    "version": "v1.1.1",
    "contract": "contract-v1.4.0",
    "uptime_ms": 123456,
}

ENGINES_PAYLOAD: dict[str, Any] = {
    "checked_at_ms": 1700000000000,
    "engines": [
        {
            "engine": "zeek",
            "veth": "zeek-out",
            "peer": "zeek-in",
            "state": "available",
            "available": True,
            "detail": "link up",
            "checked_at_ms": 1700000000000,
            "created_by_program": True,
            "peer_up_seen": True,
            "peer_in_netns": False,
            "effective_mtu": 1500,
            "mtu_errors": 0,
            "veth_status": "ok",
        }
    ],
}

STATS_PAYLOAD: dict[str, Any] = {
    "uptime_ms": 123456,
    "business": BUSINESS_PAYLOAD,
    "captured": counter(1000, 64000),
    "matched": counter(900, 57000),
    "filtered_out": counter(100, 7000),
    "accepted": counter(900, 57000),
    "queue_drops": counter(3, 300),
    "all_down_drops": counter(1, 120),
    "rates": {
        "captured": {
            "last_1s": counter(10, 640),
            "last_5s": counter(50, 3200),
            "last_60s": counter(600, 38400),
        }
    },
    "engines": [
        {
            "engine": "zeek",
            "sent": counter(880, 56000),
            "send_errors": counter(2, 200),
            "mtu_errors": counter(1, 100),
            "unavailable_drops": counter(0, 0),
            "rates": {
                "last_1s": counter(9, 576),
                "last_5s": counter(45, 2880),
                "last_60s": counter(540, 34560),
            },
        }
    ],
    "flow": HEALTH_MODULES_PAYLOAD["flow"],
    "spool": SPOOL_MODULE,
    "connector": CONNECTOR_MODULE,
    "kafka": KAFKA_MODULE,
}

CONFIG_PAYLOAD: dict[str, Any] = {
    "config": {
        "capture": {"interface": "eth1"},
        "api": {"token": "<redacted>"},
    },
    "redacted": True,
    "auth_enabled": True,
}

RULE_FIELDS = ("src_ip", "dst_ip", "dst_port", "proto")


class FakeProbe:
    """只实现 BFF 会调用的白名单端点。"""

    def __init__(self) -> None:
        self.down = False
        self.requests: list[httpx.Request] = []
        self.rules: dict[int, dict[str, Any]] = {}
        self.next_id = 1
        # 默认回 contract-v1.5.0 的 health；用例可换成 LEGACY_HEALTH_PAYLOAD 验证兼容性。
        self.health_payload: dict[str, Any] = HEALTH_PAYLOAD
        # 返回 200 + ``application/json`` 但正文不是 JSON（QA P1：截断/坏 JSON 不能当成功）。
        self.invalid_json = False
        # 返回 200 但 content-type 不是 JSON（反代/门户错误页的真实形状）。
        # QA S2：这种响应不得被当 ``available=true`` 的数据源，也不得被透传成 data。
        self.non_json_content_type: str | None = None
        # 覆盖 ``GET /api/v1/filters`` 的整个响应（QA P1：``rules`` 不是 list 时不得兜底空）。
        self.filters_payload: dict[str, Any] | None = None

    def clear(self) -> None:
        self.requests.clear()

    def calls(self, method: str, path: str) -> list[httpx.Request]:
        return [
            item
            for item in self.requests
            if item.method == method and item.url.path == path
        ]

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("probe is down", request=request)
        self.requests.append(request)
        if self.invalid_json:
            return httpx.Response(
                200,
                content=b'{"rules": [',
                headers={"content-type": "application/json"},
            )
        if self.non_json_content_type is not None:
            return httpx.Response(
                200,
                content=b"<!doctype html><title>probe login</title>",
                headers={"content-type": self.non_json_content_type},
            )
        path = request.url.path
        if path == "/api/v1/health":
            return httpx.Response(200, json=self.health_payload)
        if path == "/api/v1/engines":
            return httpx.Response(200, json=ENGINES_PAYLOAD)
        if path == "/api/v1/stats":
            return httpx.Response(200, json=STATS_PAYLOAD)
        if path == "/api/v1/config/effective":
            return httpx.Response(200, json=CONFIG_PAYLOAD)
        if path == "/api/v1/engines/zeek/check" and request.method == "POST":
            return httpx.Response(200, json=ENGINES_PAYLOAD)
        if path == "/api/v1/filters":
            return self._filters(request)
        if path == "/api/v1/filters/delete":
            return self._delete_batch(request)
        if path.startswith("/api/v1/filters/"):
            return self._rule_by_id(request, path)
        return httpx.Response(
            404,
            json={"error": {"code": "not_found", "message": f"unknown route {path}"}},
        )

    def _filters(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            if self.filters_payload is not None:
                return httpx.Response(200, json=self.filters_payload)
            return httpx.Response(
                200,
                json={"rules": list(self.rules.values()), "count": len(self.rules)},
            )
        body = self._json_body(request)
        if body is None:
            return httpx.Response(
                400,
                json={"error": {"code": "invalid_argument", "message": "body must be JSON"}},
            )
        proto = body.get("proto")
        if proto not in {"any", "tcp", "udp"}:
            return httpx.Response(
                400,
                json={
                    "error": {
                        "code": "invalid_argument",
                        "message": "proto must be any, tcp or udp",
                    }
                },
            )
        created: dict[str, Any] = {
            "id": self.next_id,
            "src_ip": body.get("src_ip", "any"),
            "dst_ip": body.get("dst_ip", "any"),
            "dst_port": body.get("dst_port", "any"),
            "proto": proto,
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-01-01T00:00:00Z",
        }
        self.rules[self.next_id] = created
        self.next_id += 1
        return httpx.Response(201, json={"rule": created})

    def _delete_batch(self, request: httpx.Request) -> httpx.Response:
        body = self._json_body(request)
        if body is None or not isinstance(body.get("ids"), list):
            return httpx.Response(
                400,
                json={"error": {"code": "invalid_argument", "message": "ids must be an array"}},
            )
        deleted = 0
        for rule_id in body["ids"]:
            if isinstance(rule_id, int) and self.rules.pop(rule_id, None) is not None:
                deleted += 1
        return httpx.Response(200, json={"deleted": deleted})

    def _rule_by_id(self, request: httpx.Request, path: str) -> httpx.Response:
        tail = path.rsplit("/", 1)[-1]
        if not tail.isdigit():
            return httpx.Response(
                404,
                json={"error": {"code": "not_found", "message": "unknown rule"}},
            )
        rule_id = int(tail)
        existing = self.rules.get(rule_id)
        if request.method == "GET":
            if existing is None:
                return httpx.Response(
                    404,
                    json={"error": {"code": "not_found", "message": "rule does not exist"}},
                )
            return httpx.Response(200, json={"rule": existing})
        if request.method == "PUT":
            if existing is None:
                return httpx.Response(
                    404,
                    json={"error": {"code": "not_found", "message": "rule does not exist"}},
                )
            body = self._json_body(request) or {}
            updated = {**existing, **{key: body.get(key, existing[key]) for key in RULE_FIELDS}}
            self.rules[rule_id] = updated
            return httpx.Response(200, json={"rule": updated})
        if request.method == "DELETE":
            if self.rules.pop(rule_id, None) is None:
                return httpx.Response(
                    404,
                    json={"error": {"code": "not_found", "message": "rule does not exist"}},
                )
            return httpx.Response(200, json={"deleted": 1})
        return httpx.Response(
            405,
            json={"error": {"code": "method_not_allowed", "message": "method not allowed"}},
        )

    @staticmethod
    def _json_body(request: httpx.Request) -> dict[str, Any] | None:
        try:
            parsed = json.loads(request.content or b"{}")
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None


@pytest.fixture()
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setenv("MANGER_ADMIN_PASSWORD", ADMIN_PASSWORD)
    return Settings(
        db_path=str(tmp_path / "manger.db"),
        enable_sampler=False,
        session_ttl_s=600,
        min_password_len=8,
        allowed_hosts=("127.0.0.1", "localhost", "::1", "testserver"),
    )


@pytest.fixture()
def fake_probe() -> FakeProbe:
    return FakeProbe()


@pytest.fixture()
def fake_helper() -> Iterator[FakeHelper]:
    # socket 路径要短（AF_UNIX sun_path 108 字节），所以不用 pytest 的 tmp_path。
    directory = tempfile.mkdtemp(prefix="mh-")
    helper = FakeHelper(directory)
    helper.start()
    try:
        yield helper
    finally:
        helper.stop()
        shutil.rmtree(directory, ignore_errors=True)


@pytest.fixture()
def app(settings: Settings, fake_probe: FakeProbe) -> FastAPI:
    probe = ProbeClient(settings.probe_url, transport=httpx.MockTransport(fake_probe.handler))
    return create_app(settings, probe=probe)


@pytest.fixture()
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def csrf(client: TestClient) -> str:
    response = client.post(f"{API}/auth/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 200, response.text
    token = response.json()["csrf_token"]
    assert isinstance(token, str)
    return token

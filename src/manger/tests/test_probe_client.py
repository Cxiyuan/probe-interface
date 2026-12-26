"""ProbeClient：路径白名单、错误映射、响应体上限与并发上限。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from manger.probe_client import ProbeClient, ProbeError, registered_path
from manger.upstream import safe_get

BASE_URL = "http://127.0.0.1:8787"


def _client(handler: Any, **kwargs: Any) -> ProbeClient:
    return ProbeClient(BASE_URL, transport=httpx.MockTransport(handler), **kwargs)


def _sync_handler(response: httpx.Response) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        return response

    return handler


def test_registered_path_whitelist() -> None:
    assert registered_path("GET", "/api/v1/health")
    assert registered_path("POST", "/api/v1/filters")
    assert registered_path("GET", "/api/v1/filters/42")
    assert registered_path("PUT", "/api/v1/filters/42")
    assert registered_path("DELETE", "/api/v1/filters/42")
    assert registered_path("POST", "/api/v1/filters/delete")
    assert registered_path("GET", "/api/v1/config/effective")
    assert registered_path("POST", "/api/v1/engines/zeek/check")


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("DELETE", "/api/v1/health"),
        ("GET", "/api/v1/filters/../health"),
        ("GET", "/api/v1//health"),
        ("GET", "/api/v1/health?probe=1"),
        ("GET", "/api/v1/health#frag"),
        ("GET", "/api/v1/filters/abc"),
        ("POST", "/api/v1/filters/1"),
        ("POST", "/api/v1/config/effective"),
        ("GET", "/api/v1/engines/zeek/check"),
        ("GET", "/other/v1/health"),
        ("GET", "api/v1/health"),
    ],
)
def test_registered_path_rejects(method: str, path: str) -> None:
    assert not registered_path(method, path)


def test_call_rejects_unregistered_path() -> None:
    client = _client(_sync_handler(httpx.Response(200, json={"ok": True})))
    with pytest.raises(ValueError):
        asyncio.run(client.call("GET", "/api/v1/filters/../health"))


def test_timeout_maps_to_504() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    client = _client(handler)
    with pytest.raises(ProbeError) as caught:
        asyncio.run(client.call("GET", "/api/v1/health"))
    assert caught.value.status_code == 504
    assert caught.value.code == "probe_timeout"


def test_connect_error_maps_to_502() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    client = _client(handler)
    with pytest.raises(ProbeError) as caught:
        asyncio.run(client.call("GET", "/api/v1/health"))
    assert caught.value.status_code == 502
    assert caught.value.code == "probe_unreachable"


@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        ("text/plain", b"plain text"),
        # 反代/门户的错误页：最常见的一类“200 但不是 probe 的 JSON”。
        ("text/html; charset=utf-8", b"<!doctype html><title>502</title>"),
        ("application/octet-stream", b"\x00\x01"),
    ],
)
def test_non_json_content_type_raises_probe_invalid_response(
    content_type: str, body: bytes
) -> None:
    """非 JSON content-type 同样 fail-closed：不再包成 ``{"raw": ...}`` 当成功。"""

    client = _client(
        _sync_handler(httpx.Response(200, content=body, headers={"content-type": content_type}))
    )
    with pytest.raises(ProbeError) as caught:
        asyncio.run(client.call("GET", "/api/v1/health"))
    assert caught.value.status_code == 502
    assert caught.value.code == "probe_invalid_response"
    # message 只说清坏了哪一环（content-type 是协议头，不是正文），不带正文。
    assert "non-JSON content-type" in caught.value.message
    assert body.decode("latin-1") not in caught.value.message


def test_missing_content_type_raises_probe_invalid_response() -> None:
    """没有 content-type 也是非 JSON：已登记端点必须声明 ``application/json``。"""

    client = _client(_sync_handler(httpx.Response(200, content=b'{"status": "ok"}')))
    with pytest.raises(ProbeError) as caught:
        asyncio.run(client.call("GET", "/api/v1/health"))
    assert caught.value.status_code == 502
    assert caught.value.code == "probe_invalid_response"
    assert "<missing>" in caught.value.message


def test_invalid_utf8_json_body_raises_probe_invalid_response() -> None:
    """``application/json`` + 非法 UTF-8：解码失败也是不可信响应，不是 500。"""

    client = _client(
        _sync_handler(
            httpx.Response(
                200,
                content=b'{"message": "\xff\xfe"}',
                headers={"content-type": "application/json"},
            )
        )
    )
    with pytest.raises(ProbeError) as caught:
        asyncio.run(client.call("GET", "/api/v1/health"))
    assert caught.value.status_code == 502
    assert caught.value.code == "probe_invalid_response"


def test_json_array_body_is_parsed_but_not_available_for_aggregates() -> None:
    """传输层不在乎 JSON 形状；但聚合端点只接受**对象**（QA S3）。

    以前数组也是 ``available=true``：概览拿不到任何字段，页面于是「假在线」。
    ``safe_get`` 现在把它降级成 ``probe_invalid_response``，数组/标量一视同仁。
    """

    client = _client(
        _sync_handler(
            httpx.Response(
                200,
                content=b"[1, 2]",
                headers={"content-type": "application/json"},
            )
        )
    )
    result = asyncio.run(client.call("GET", "/api/v1/health"))
    assert result.status == 200
    assert result.body == [1, 2]

    aggregate = asyncio.run(safe_get(client, "/api/v1/health"))
    assert aggregate["available"] is False
    assert aggregate["data"] is None
    assert aggregate["error"]["code"] == "probe_invalid_response"
    assert "JSON list" in aggregate["error"]["message"]


def test_scalar_json_body_is_not_available_for_aggregates() -> None:
    """标量（`"text"`/`42`/`null`）同理：合法 JSON 但不是可用数据源。"""

    for raw in (b'"text"', b"42", b"null"):
        client = _client(
            _sync_handler(
                httpx.Response(
                    200, content=raw, headers={"content-type": "application/json"}
                )
            )
        )
        aggregate = asyncio.run(safe_get(client, "/api/v1/stats"))
        assert aggregate["available"] is False, raw
        assert aggregate["error"]["code"] == "probe_invalid_response", raw
        assert "aggregate endpoints require a JSON object" in aggregate["error"][
            "message"
        ]


def test_json_object_body_is_available_for_aggregates() -> None:
    client = _client(
        _sync_handler(
            httpx.Response(
                200,
                content=b'{"status": "ok"}',
                headers={"content-type": "application/json"},
            )
        )
    )
    aggregate = asyncio.run(safe_get(client, "/api/v1/health"))
    assert aggregate == {
        "available": True,
        "data": {"status": "ok"},
        "error": None,
    }


def test_broken_json_raises_probe_invalid_response() -> None:
    """声明 JSON 却解析不出：502 probe_invalid_response，不再降级成 ``raw`` 当成功。"""

    client = _client(
        _sync_handler(
            httpx.Response(
                200,
                content=b"{not json",
                headers={"content-type": "application/json"},
            )
        )
    )
    with pytest.raises(ProbeError) as caught:
        asyncio.run(client.call("GET", "/api/v1/health"))
    assert caught.value.status_code == 502
    assert caught.value.code == "probe_invalid_response"
    # message 里不带上游正文（可能含敏感字段），只说清是哪个环节坏了。
    assert "not valid JSON" in caught.value.message


def test_json_content_type_with_charset_is_parsed() -> None:
    """``application/json; charset=utf-8`` 也得当 JSON 解析（子串判定，不是全等）。"""

    client = _client(
        _sync_handler(
            httpx.Response(
                200,
                content=b'{"status": "ok"}',
                headers={"content-type": "application/json; charset=utf-8"},
            )
        )
    )
    result = asyncio.run(client.call("GET", "/api/v1/health"))
    assert result.body == {"status": "ok"}


def test_truncated_body_raises_probe_invalid_response() -> None:
    """被 BFF 上限截断的正文是半截数据：不得伪装成 ``truncated`` 的成功响应。"""

    client = _client(
        _sync_handler(
            httpx.Response(
                200,
                content=b"x" * 5000,
                headers={"content-type": "application/json"},
            )
        ),
        max_body=1024,
    )
    with pytest.raises(ProbeError) as caught:
        asyncio.run(client.call("GET", "/api/v1/health"))
    assert caught.value.status_code == 502
    assert caught.value.code == "probe_invalid_response"
    assert "truncated" in caught.value.message


def test_truncated_text_body_also_raises() -> None:
    """非 JSON content-type 被截断同样不可信：截断检查先于 content-type 判定。"""

    client = _client(
        _sync_handler(
            httpx.Response(
                200,
                content=b"y" * 5000,
                headers={"content-type": "text/plain"},
            )
        ),
        max_body=1024,
    )
    with pytest.raises(ProbeError) as caught:
        asyncio.run(client.call("GET", "/api/v1/health"))
    assert caught.value.code == "probe_invalid_response"


def test_concurrency_limit() -> None:
    state = {"current": 0, "peak": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        state["current"] += 1
        state["peak"] = max(state["peak"], state["current"])
        await asyncio.sleep(0.02)
        state["current"] -= 1
        return httpx.Response(200, json={"ok": True})

    client = _client(handler, max_concurrency=2)

    async def scenario() -> None:
        await asyncio.gather(*(client.call("GET", "/api/v1/health") for _ in range(6)))
        await client.aclose()

    asyncio.run(scenario())
    assert state["peak"] <= 2


def test_token_header_is_sent() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["authorization"] = request.headers.get("authorization", "")
        return httpx.Response(200, json={"ok": True})

    token = "y" * 16
    client = _client(handler, token=token)
    asyncio.run(client.call("GET", "/api/v1/health"))
    assert seen["authorization"] == f"Bearer {token}"


def test_no_token_sends_no_authorization() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["authorization"] = request.headers.get("authorization", "")
        return httpx.Response(200, json={"ok": True})

    client = _client(handler)
    asyncio.run(client.call("GET", "/api/v1/health"))
    assert seen["authorization"] == ""

"""probe HTTP API 客户端。

只允许登记过的路径；不做通用反向代理，避免把 BFF 变成 open proxy。
传输错误映射：超时 → 504 probe_timeout，连接失败 → 502 probe_unreachable。
上游 4xx 不当成传输错误，交给路由按 probe 语义透传。

响应体被 BFF 上限截断、``content-type`` 不是 JSON、或 JSON 解析失败：三者都是
「probe 坏了/契约破了」，不是「probe 说了一个错误」，所以统一抛
``ProbeError(502, "probe_invalid_response")``，而不是把它包成 ``{"raw": ...}`` 让
上层当成功数据源（QA P1/S2）。

这里没有「合法的非 JSON 200」：本模块登记的每条 probe 路由（``/api/v1/health``、
``/engines``、``/stats``、``/config/effective``、``/engines/zeek/check``、``/filters*``）
在 probe 侧都走 ``write_json``（``src/modules/api/api_module.cpp``），连 401/404/405 的
错误封套也是 ``application/json``。所以在 ``call()`` 上见到 ``text/html`` 只能是反代/
门户错误页或探针被换成了别的服务——一律 fail-closed。

那为什么以前保留 ``raw``？``safe_get`` 会把任何 dict 当 ``available=true``：一张 HTML
错误页就能让概览「假在线」、让 ``/config`` 把 HTML 透传给 UI（QA S2）。
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import httpx

DEFAULT_MAX_BODY = 1048576
DEFAULT_MAX_CONCURRENCY = 4

# 逐条登记的 probe 路由（方法 + 路径）。这里不提供任何通配，
# 避免 BFF 变成 open proxy；规则单条操作只允许数字 id。
_FIXED_ROUTES: dict[str, frozenset[str]] = {
    "/api/v1/health": frozenset({"GET"}),
    "/api/v1/engines": frozenset({"GET"}),
    "/api/v1/stats": frozenset({"GET"}),
    "/api/v1/config/effective": frozenset({"GET"}),
    "/api/v1/engines/zeek/check": frozenset({"POST"}),
    "/api/v1/filters": frozenset({"GET", "POST"}),
    "/api/v1/filters/delete": frozenset({"POST"}),
}
_FILTER_PREFIX = "/api/v1/filters/"
_FILTER_METHODS = frozenset({"GET", "PUT", "DELETE"})
_FORBIDDEN_PATH_CHARS = frozenset("?#%\\")


def registered_path(method: str, path: str) -> bool:
    """白名单判断：不做路径归一化，含 ``..``/``//``/`?` 等一律拒绝。"""

    if not path.startswith("/") or not path.isascii():
        return False
    if any(char in path for char in _FORBIDDEN_PATH_CHARS):
        return False
    if "//" in path or ".." in path:
        return False
    methods = _FIXED_ROUTES.get(path)
    if methods is not None:
        return method in methods
    if path.startswith(_FILTER_PREFIX):
        tail = path[len(_FILTER_PREFIX) :]
        return method in _FILTER_METHODS and tail.isdigit()
    return False


class ProbeError(Exception):
    """探测侧不可用（连接失败 / 超时 / 响应不可解析）。"""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class ProbeResult:
    status: int
    body: Any


def _decode(content_type: str, raw: bytes, truncated: bool) -> Any:
    """把上游响应体变成 JSON；截断 / 非 JSON / 坏 JSON 一律 ``probe_invalid_response``。

    - ``truncated``：超过 ``max_body`` 被截断，下游拿到的是半截数据，不能当成功；
    - 非 JSON 的 content-type：已登记的 probe 端点全部声明 ``application/json``，
      所以这不是 probe 的合法响应，而是代理/门户错误页或「探针被换成别的服务」；
    - 声明 JSON 却解析失败（含非法 UTF-8、超长整数、嵌套过深）：同样无法信任。

    三者都不降级成 ``{"raw": ...}``：``safe_get`` 会把 dict 当 ``available=true``
    （概览假在线），``forward`` 会把 HTML 原样透传给 UI（QA S2）。
    """

    if truncated:
        raise ProbeError(
            502,
            "probe_invalid_response",
            "probe response was truncated by the BFF body limit; refusing to use a "
            "partial body as a successful response",
        )
    # 子串判定而不是全等：`application/json; charset=utf-8` 与 `application/problem+json`
    # 都是 JSON；媒体类型参数不影响正文解析。
    if "json" not in content_type.lower():
        declared = content_type.strip() or "<missing>"
        raise ProbeError(
            502,
            "probe_invalid_response",
            f"probe returned a non-JSON content-type ({declared}); "
            "registered probe endpoints always answer application/json",
        )
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        # JSONDecodeError / UnicodeDecodeError 都是 ValueError；超长整数也是。
        raise ProbeError(
            502,
            "probe_invalid_response",
            f"probe declared a JSON content-type but the body is not valid JSON: {exc}",
        ) from exc


class ProbeClient:
    def __init__(
        self,
        base_url: str,
        timeout_s: float = 3.0,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_connections: int = 8,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        max_body: int = DEFAULT_MAX_BODY,
        token: str = "",
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = httpx.Timeout(timeout_s, connect=min(timeout_s, 1.0))
        self._max_body = max(1024, max_body)
        self._semaphore = asyncio.Semaphore(max(1, max_concurrency))
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout,
            transport=transport,
            limits=httpx.Limits(
                max_connections=max(1, max_connections),
                max_keepalive_connections=4,
            ),
            headers=headers,
        )

    @property
    def base_url(self) -> str:
        return self._base_url

    async def aclose(self) -> None:
        await self._client.aclose()

    async def call(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
    ) -> ProbeResult:
        upper = method.upper()
        if not registered_path(upper, path):
            raise ValueError(f"unregistered probe path: {upper} {path}")
        request = self._client.build_request(
            upper,
            path,
            params=dict(params) if params else None,
            json=json_body,
        )
        try:
            async with self._semaphore:
                response = await self._client.send(request, stream=True)
                try:
                    status = response.status_code
                    content_type = response.headers.get("content-type", "")
                    raw, truncated = await self._read_limited(response)
                finally:
                    await response.aclose()
        except httpx.TimeoutException as exc:
            raise ProbeError(504, "probe_timeout", "probe API timed out") from exc
        except httpx.HTTPError as exc:
            raise ProbeError(502, "probe_unreachable", "probe API is unreachable") from exc
        return ProbeResult(status=status, body=_decode(content_type, raw, truncated))

    async def _read_limited(self, response: httpx.Response) -> tuple[bytes, bool]:
        """按上限读取响应体，防止上游超大/流式响应把 BFF 内存吃穿。"""

        chunks: list[bytes] = []
        total = 0
        async for chunk in response.aiter_bytes():
            if not chunk:
                continue
            remaining = self._max_body - total
            if remaining <= 0:
                return b"".join(chunks), True
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                return b"".join(chunks), True
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks), False

    async def health(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/health")

    async def engines(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/engines")

    async def stats(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/stats")

    async def config_effective(self) -> ProbeResult:
        return await self.call("GET", "/api/v1/config/effective")

    async def zeek_check(self) -> ProbeResult:
        return await self.call("POST", "/api/v1/engines/zeek/check")

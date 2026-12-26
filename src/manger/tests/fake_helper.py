"""测试用假 root helper：真的 Unix socket + 真的帧协议，可按动作给结果/错误/延迟。

不起外部进程，也不需要 root：``asyncio.start_unix_server`` 在后台线程跑一个
独立事件循环，BFF 侧用真实 ``HelperClient`` 连过去，因此帧编码、超时、断连、
错误封套这些路径都能被覆盖。
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import threading
from pathlib import Path
from typing import Any

from manger.helper_client import ACTIONS


class FakeHelper:
    def __init__(self, directory: Path | str) -> None:
        self.path = str(Path(directory) / "helper.sock")
        self.requests: list[dict[str, Any]] = []
        # 动作 → 成功结果；动作 → (error.code, error.message) 覆盖默认行为。
        self.results: dict[str, dict[str, Any]] = {}
        self.errors: dict[str, tuple[str, str]] = {}
        self.delay_s = 0.0
        # 读完请求直接关连接（模拟 helper 崩溃/被 kill）。
        self.drop_response = False
        # 原样写回的字节（模拟非法帧）；设了就不再编码 JSON。
        self.raw_response: bytes | None = None
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.AbstractServer | None = None
        self._ready = threading.Event()
        self._error: BaseException | None = None

    # ---- 生命周期 -------------------------------------------------------

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="fake-helper", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("fake helper did not become ready")
        if self._error is not None:
            raise RuntimeError(f"fake helper failed to start: {self._error}") from self._error

    def stop(self) -> None:
        loop = self._loop
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=5)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.path)

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        try:
            server = loop.run_until_complete(
                asyncio.start_unix_server(self._handle, path=self.path)
            )
        except Exception as exc:  # 交给 start() 在对端线程重新抛出
            self._error = exc
            self._ready.set()
            loop.close()
            return
        self._server = server
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            server.close()
            with contextlib.suppress(Exception):
                loop.run_until_complete(
                    asyncio.wait_for(server.wait_closed(), timeout=1)
                )
            loop.close()

    # ---- 协议 -----------------------------------------------------------

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            line = await reader.readline()
            if not line:
                return
            request = json.loads(line)
            if not isinstance(request, dict):
                return
            self.requests.append(request)
            if self.delay_s:
                await asyncio.sleep(self.delay_s)
            if self.drop_response:
                return
            if self.raw_response is not None:
                writer.write(self.raw_response)
            else:
                payload = self._respond(request)
                writer.write(json.dumps(payload, ensure_ascii=False).encode("utf-8") + b"\n")
            await writer.drain()
        except OSError:
            # BFF 超时后主动关连接是预期路径，不在测试输出里留未处理异常。
            return
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    def _respond(self, request: dict[str, Any]) -> dict[str, Any]:
        request_id = request.get("id")
        action = str(request.get("action", ""))
        params = request.get("params") or {}
        error = self.errors.get(action)
        if error is not None:
            code, message = error
            return {
                "id": request_id,
                "ok": False,
                "result": None,
                "error": {"code": code, "message": message},
            }
        result = self.results.get(action)
        if result is None:
            result = default_result(action, params)
        return {"id": request_id, "ok": True, "result": result, "error": None}

    # ---- 断言辅助 -------------------------------------------------------

    def calls(self, action: str) -> list[dict[str, Any]]:
        return [item for item in self.requests if item.get("action") == action]

    def params_of(self, action: str) -> list[dict[str, Any]]:
        return [item.get("params") or {} for item in self.calls(action)]


def default_result(action: str, params: dict[str, Any]) -> dict[str, Any]:
    """按 helper v2 的契约生成一份合理结果；测试用 ``results`` 覆盖。"""

    if action == "ping":
        return {"pong": True, "service": "probe-helper", "version": "0.1.0"}
    if action == "config.validate_content":
        content = str(params.get("content", ""))
        valid = content.strip() not in {"", "{}"}
        return {
            "valid": valid,
            "exit_code": 0 if valid else 2,
            "stderr_tail": "" if valid else "invalid config: capture.interface is required",
        }
    if action == "config.apply":
        content = str(params.get("content", ""))
        return {
            "path": "/xbits/etc/probe.json",
            "revision": hashlib.sha256(content.encode("utf-8")).hexdigest(),
            "previous_revision": "",
            "backup": None,
            "restarted": params.get("restart") is True,
        }
    if action == "config.rollback":
        content = str(params.get("content", ""))
        return {
            "path": "/xbits/etc/probe.json",
            "revision": hashlib.sha256(content.encode("utf-8")).hexdigest(),
            "previous_revision": "b" * 64,
            "backup": "/xbits/etc/.revisions/" + "b" * 64 + "/probe.json",
            "restarted": params.get("restart") is True,
            "rolled_back_from": str(params.get("revision", "")),
        }
    if action == "config.revisions":
        return {
            "revisions": [
                {"revision": "a" * 64, "size": 42, "created_at": "2024-01-01T00:00:00Z"}
            ],
            "active": "b" * 64,
        }
    if action == "system.restart_probe":
        return {"unit": "probe.service", "exit_code": 0, "stderr_tail": ""}
    if action == "version":
        # helper v2 的 version 动作（T-41 + W35）：probe --version 失败时仍成功，
        # 只回 probe_version=null + probe_error；升级开关默认关；两个写开关与
        # `helper --check` 同口径（apply 默认开、restart 默认关）。
        return {
            "helper_version": "0.1.0",
            "probe_bin": "/usr/local/bin/probe",
            "probe_version": "probe 0.2.1 (contract-v1.5.0)",
            "probe_error": None,
            "socket": "/run/probe-helper.sock",
            "actions": sorted(ACTIONS),
            "apply_enabled": True,
            "restart_enabled": False,
            "upgrade_enabled": False,
        }
    return {}

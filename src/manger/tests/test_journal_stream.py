"""journald 实时流：SSE 帧、过滤、心跳、退出与降级。

这里**不启动真实的 journalctl**：注入假进程（真的 ``asyncio.StreamReader`` +
假 ``terminate/kill/wait``），所以断连、心跳、异常退出都能在毫秒级复现。
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Sequence
from typing import Any

import pytest

from manger import journal_stream
from manger.journal import JournalUnavailable
from manger.journal_stream import (
    DEFAULT_HEARTBEAT_S,
    PING_FRAME,
    JournalStream,
    build_follow_command,
    start_journal_stream,
)


def record_line(
    *,
    message: str = "hello",
    priority: int = 6,
    unit: str = "probe.service",
    ts_usec: int = 1700000000000000,
) -> bytes:
    """一行 journald JSON + 换行（与 ``journalctl --output=json`` 同构）。"""

    return (
        json.dumps(
            {
                "__REALTIME_TIMESTAMP": str(ts_usec),
                "PRIORITY": str(priority),
                "MESSAGE": message,
                "_SYSTEMD_UNIT": unit,
            }
        )
        + "\n"
    ).encode("utf-8")


def _reader(*chunks: bytes, eof: bool = True) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    for chunk in chunks:
        reader.feed_data(chunk)
    if eof:
        reader.feed_eof()
    return reader


class FakeProcess:
    """假子进程：只实现 ``JournalProcess`` 用到的那几个方法。"""

    def __init__(
        self,
        stdout: asyncio.StreamReader | None,
        *,
        stderr: asyncio.StreamReader | None = None,
        exit_code: int = 0,
        running: bool = False,
    ) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = exit_code
        self.returncode: int | None = None if running else exit_code
        self.terminated = 0
        self.killed = 0
        self.waited = 0

    def terminate(self) -> None:
        self.terminated += 1
        self.returncode = -15

    def kill(self) -> None:
        self.killed += 1
        self.returncode = -9

    async def wait(self) -> int:
        self.waited += 1
        code = self.returncode
        if code is None:
            raise AssertionError("wait() 被调用时进程还在运行")
        return code


class StubbornProcess(FakeProcess):
    """忽略 SIGTERM 的进程：只有 SIGKILL 能带走它，用来验证升级路径。"""

    def terminate(self) -> None:
        self.terminated += 1

    async def wait(self) -> int:
        self.waited += 1
        while self.returncode is None:
            await asyncio.sleep(3600)  # 永远不返回：逼出 kill 分支
        return self.returncode


class SlowExitProcess(FakeProcess):
    """stdout 已 EOF，但 ``wait()`` 迟迟不返回（退出码未知，QA S3）。

    ``terminate()`` 之后才肯交出 ``-15``，所以 ``aclose()`` 不会卡在 TERM_GRACE_S。
    """

    async def wait(self) -> int:
        self.waited += 1
        while self.returncode is None:
            await asyncio.sleep(0.01)
        return self.returncode


class BrokenStdout(asyncio.StreamReader):
    """``readline`` 直接抛错的假 stdout（QA S3：读错误不是 EOF）。"""

    def __init__(self, *, error: BaseException, prefix: bytes = b"") -> None:
        super().__init__()
        self._prefix = prefix
        self._error = error

    async def readline(self) -> bytes:
        if self._prefix:
            data, self._prefix = self._prefix, b""
            return data
        raise self._error


def make_stream(
    process: FakeProcess,
    *,
    heartbeat_s: float = DEFAULT_HEARTBEAT_S,
    min_rank: int | None = None,
    needle: str = "",
) -> JournalStream:
    return JournalStream(
        process,
        unit="probe.service",
        min_rank=min_rank,
        needle=needle,
        heartbeat_s=heartbeat_s,
    )


async def _drain(stream: JournalStream) -> list[str]:
    frames: list[str] = []
    generator = stream.frames()
    try:
        async for frame in generator:
            frames.append(frame)
    finally:
        await generator.aclose()
    return frames


def _payload(frame: str) -> dict[str, Any]:
    assert frame.startswith("data: "), frame
    assert frame.endswith("\n\n")
    parsed = json.loads(frame[len("data: ") :])
    assert isinstance(parsed, dict)
    return parsed


def _error_payload(frame: str) -> dict[str, Any]:
    """解一帧 ``event: error``：封套是 ``{"error": {code, message}}``。"""

    assert frame.startswith("event: error\ndata: "), frame
    parsed = json.loads(frame.split("data: ", 1)[1])
    assert isinstance(parsed, dict)
    error = parsed["error"]
    assert isinstance(error, dict)
    return error


def test_frames_are_sse_data_lines() -> None:
    async def scenario() -> list[str]:
        stdout = _reader(
            record_line(message="first", ts_usec=1_700_000_000_000_000),
            record_line(message="启动完成 ✓", ts_usec=1_700_000_001_000_000),
        )
        return await _drain(make_stream(FakeProcess(stdout)))

    frames = asyncio.run(scenario())

    assert len(frames) == 2
    first, second = (_payload(frame) for frame in frames)
    assert first["message"] == "first"
    assert first["unit"] == "probe.service"
    assert first["level"] == "info"
    assert first["ts"] == "2023-11-14T22:13:20+00:00"
    # unit/message 原样透传（非 ASCII 也不转义）；只有帧尾有换行。
    assert second["message"] == "启动完成 ✓"
    assert "\n" not in frames[1][:-2]


def test_bad_json_lines_are_skipped_not_fatal() -> None:
    async def scenario() -> list[str]:
        stdout = _reader(
            b"not json at all\n",
            b"[1, 2]\n",
            b"\n",
            record_line(message="survived"),
        )
        return await _drain(make_stream(FakeProcess(stdout)))

    frames = asyncio.run(scenario())

    assert [payload["message"] for payload in map(_payload, frames)] == ["survived"]


def test_level_filter_keeps_at_least_the_requested_severity() -> None:
    async def scenario() -> list[str]:
        stdout = _reader(
            record_line(message="debug", priority=7),
            record_line(message="warning", priority=4),
            record_line(message="err", priority=3),
        )
        return await _drain(make_stream(FakeProcess(stdout), min_rank=4))

    frames = asyncio.run(scenario())

    assert [payload["message"] for payload in map(_payload, frames)] == ["warning", "err"]


def test_query_filter_matches_message_and_unit() -> None:
    async def scenario() -> list[str]:
        stdout = _reader(
            record_line(message="ENGINE startup", unit="probe.service"),
            record_line(message="nothing here", unit="starter.service"),
            record_line(message="unrelated", unit="other.service"),
        )
        return await _drain(make_stream(FakeProcess(stdout), needle="start"))

    frames = asyncio.run(scenario())

    assert [payload["message"] for payload in map(_payload, frames)] == [
        "ENGINE startup",
        "nothing here",
    ]


def test_heartbeat_pings_while_idle() -> None:
    async def scenario() -> tuple[list[str], FakeProcess]:
        # 永不 EOF 的 stdout：没有日志可发，只能靠心跳。
        process = FakeProcess(_reader(eof=False), running=True)
        frames = make_stream(process, heartbeat_s=0.02).frames()
        pings = [await asyncio.wait_for(frames.__anext__(), timeout=2) for _ in range(2)]
        await frames.aclose()
        return pings, process

    pings, process = asyncio.run(scenario())

    assert pings == [PING_FRAME, PING_FRAME]
    assert process.terminated == 1
    assert process.returncode == -15


def test_client_disconnect_stops_the_stream() -> None:
    async def scenario() -> tuple[list[str], FakeProcess]:
        process = FakeProcess(_reader(eof=False), running=True)
        calls = 0

        async def is_disconnected() -> bool:
            nonlocal calls
            calls += 1
            return calls > 1  # 第一轮先发一次心跳，第二轮说“人走了”

        frames: list[str] = []
        async for frame in make_stream(process, heartbeat_s=0.02).frames(
            is_disconnected=is_disconnected
        ):
            frames.append(frame)
        return frames, process

    frames, process = asyncio.run(scenario())

    assert frames == [PING_FRAME]
    assert process.terminated == 1


def test_cancel_between_frames_terminates_process() -> None:
    async def scenario() -> FakeProcess:
        process = FakeProcess(_reader(record_line(message="first"), eof=False), running=True)
        frames = make_stream(process).frames()
        first = await asyncio.wait_for(frames.__anext__(), timeout=2)
        assert first.startswith("data: ")
        await frames.aclose()
        return process

    process = asyncio.run(scenario())

    assert process.terminated == 1
    assert process.returncode == -15


def test_aclose_escalates_to_sigkill(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("manger.journal_stream.TERM_GRACE_S", 0.02)

    async def scenario() -> FakeProcess:
        process = StubbornProcess(_reader(eof=False), running=True)
        frames = make_stream(process, heartbeat_s=0.02).frames()
        await asyncio.wait_for(frames.__anext__(), timeout=2)
        await frames.aclose()
        return process

    process = asyncio.run(scenario())

    assert process.terminated == 1
    assert process.killed == 1
    assert process.returncode == -9


def test_stdout_read_error_emits_error_event() -> None:
    """QA S3：``readline`` 抛 OSError 是读错误，不是 EOF——先发 error 帧再收流。"""

    async def scenario() -> tuple[list[str], FakeProcess]:
        stdout = BrokenStdout(
            prefix=record_line(message="before io error"),
            error=OSError(5, "Input/output error"),
        )
        process = FakeProcess(stdout, running=True)
        return await _drain(make_stream(process)), process

    frames, process = asyncio.run(scenario())

    # 断开之前已经读到的日志仍然发出去，然后才是一条错误帧。
    assert len(frames) == 2
    assert _payload(frames[0])["message"] == "before io error"
    assert frames[1].startswith("event: error\ndata: ")
    error = _error_payload(frames[1])
    assert error["code"] == "logs_unavailable"
    assert "read failed" in error["message"]
    assert "Input/output error" in error["message"]
    # 流结束即收尾：不能留下跟随 journald 的孤儿进程。
    assert process.terminated == 1
    assert process.returncode == -15


def test_stdout_line_over_buffer_limit_is_reported_not_eof() -> None:
    """流被单行超限打断也要说清原因（LimitOverrunError 被包成 ValueError）。"""

    async def scenario() -> list[str]:
        stdout = BrokenStdout(
            error=ValueError("Separator is not found, and chunk exceed the limit")
        )
        return await _drain(make_stream(FakeProcess(stdout)))

    frames = asyncio.run(scenario())

    assert len(frames) == 1
    assert frames[0].startswith("event: error\ndata: ")
    error = _error_payload(frames[0])
    assert error["code"] == "logs_unavailable"
    assert "buffer limit" in error["message"]


def test_nonzero_exit_emits_error_event() -> None:
    async def scenario() -> list[str]:
        stdout = _reader(record_line(message="before crash"))
        stderr = _reader(b"Failed to connect to bus: Permission denied\n")
        process = FakeProcess(stdout, stderr=stderr, exit_code=1)
        return await _drain(make_stream(process))

    frames = asyncio.run(scenario())

    assert frames[0].startswith("data: ")
    assert frames[1].startswith("event: error\ndata: ")
    payload = json.loads(frames[1].split("data: ", 1)[1])
    assert payload["error"]["code"] == "logs_unavailable"
    assert "exited with 1" in payload["error"]["message"]
    assert "Permission denied" in payload["error"]["message"]


def test_clean_exit_emits_no_error_event() -> None:
    async def scenario() -> list[str]:
        process = FakeProcess(_reader(record_line(message="only")), exit_code=0)
        return await _drain(make_stream(process))

    frames = asyncio.run(scenario())

    assert len(frames) == 1
    assert "event: error" not in frames[0]


def test_exit_timeout_emits_error_event(monkeypatch: pytest.MonkeyPatch) -> None:
    """QA S3：stdout 已 EOF 但等不到退出码时也要发 error 帧，不能静默断流。"""

    # 把等待退出码的窗口压到 50ms：本用例不真等 EXIT_WAIT_S=2s。
    monkeypatch.setattr(journal_stream, "EXIT_WAIT_S", 0.05)

    async def scenario() -> tuple[list[str], FakeProcess]:
        process = SlowExitProcess(
            _reader(record_line(message="before exit timeout")), running=True
        )
        return await _drain(make_stream(process)), process

    frames, process = asyncio.run(scenario())

    # 已读到的日志照常发完，然后是一帧「退出码未知」。
    assert len(frames) == 2
    assert _payload(frames[0])["message"] == "before exit timeout"
    error = _error_payload(frames[1])
    assert error["code"] == "logs_unavailable"
    assert "did not exit" in error["message"]
    assert "timeout" in error["message"]
    assert "unknown" in error["message"]
    # 收流照常回收子进程。
    assert process.terminated == 1


def test_build_follow_command_whitelists_arguments() -> None:
    command = build_follow_command("probe.service", 50, "15m")

    assert command[:4] == ["journalctl", "--unit", "probe.service", "--output=json"]
    assert "--no-pager" in command
    assert "--follow" in command
    assert command[-2:] == ["--since", "15m"]
    without_since = build_follow_command("probe.service", 50, None)
    assert "--since" not in without_since
    assert without_since[-1] == "--follow"
    assert "50" in without_since


def test_start_stream_reports_missing_journalctl() -> None:
    async def missing(command: Sequence[str]) -> Any:
        raise FileNotFoundError("journalctl")

    with pytest.raises(JournalUnavailable, match="not installed"):
        asyncio.run(start_journal_stream("probe.service", lines=10, spawn=missing))


def test_start_stream_wraps_oserror() -> None:
    async def broken(command: Sequence[str]) -> Any:
        raise OSError("too many open files")

    with pytest.raises(JournalUnavailable, match="failed to start"):
        asyncio.run(start_journal_stream("probe.service", lines=10, spawn=broken))


def test_start_stream_returns_stream_with_injected_spawn() -> None:
    async def scenario() -> tuple[list[str], FakeProcess]:
        process = FakeProcess(_reader(record_line(message="live")))

        async def spawn(command: Sequence[str]) -> Any:
            assert command[0] == "journalctl"
            return process

        stream = await start_journal_stream(
            "probe.service", lines=5, since="1h", spawn=spawn
        )
        return await _drain(stream), process

    frames, process = asyncio.run(scenario())

    assert [payload["message"] for payload in map(_payload, frames)] == ["live"]
    assert process.waited == 1


def test_frames_without_stdout_is_unavailable() -> None:
    async def scenario() -> None:
        process = FakeProcess(_reader())
        process.stdout = None
        async for _ in make_stream(process).frames():
            pytest.fail("没有 stdout 时不应该产出任何帧")

    with pytest.raises(JournalUnavailable, match="stdout"):
        asyncio.run(scenario())

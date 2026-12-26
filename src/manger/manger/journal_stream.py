"""journald 实时日志流（SSE）：``journalctl --follow`` + 心跳 + 明确降级。

分工：``journal.py`` 负责一次性读取（``GET /logs``），本模块负责长连接
（``GET /logs/stream``）。两者共用 ``parse_record_line`` / ``entry_matches_level``，
字段口径只有一处定义。

生命周期约定（对应 AC-85 / AC-86）：

- 子进程在**返回响应之前**启动：起不来就是 503，绝不先 200 再报错。
- 每轮循环检查客户端是否已断开；断开即收尾，不留跟随 journald 的孤儿进程。
- 收尾一律 terminate → 等 2s → kill；即使收尾协程已被取消，定时器兜底也会落刀。
- 运行中非 0 退出、退出码超时未知、或 stdout 读错误（管道断开、单行超上限）发一条
  ``event: error`` 再关闭，不静默断流；真正的 EOF / 正常退出仍然安静结束。
- 坏 JSON 行跳过而不是断流：journalctl 偶发夹杂非 JSON 行，不能因此让日志页黑屏。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import AsyncGenerator, Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

from manger.errors import error_body
from manger.journal import (
    JournalUnavailable,
    LogEntry,
    entry_matches_level,
    parse_record_line,
)

logger = logging.getLogger("manger.journal_stream")

DEFAULT_HEARTBEAT_S = 15.0
"""SSE 心跳周期（秒）：这么久没有数据就发一行注释帧 ``: ping``。"""

TERM_GRACE_S = 2.0
"""SIGTERM 之后等这么久，进程还活着就 SIGKILL。"""

KILL_GRACE_S = 1.0
"""SIGKILL 之后最多等这么久让子进程被回收，避免收尾卡死。"""

EXIT_WAIT_S = 2.0
"""stdout 已 EOF 后再等这么久取退出码；僵着不走就当作未知。"""

STDERR_SETTLE_S = 0.5
"""非 0 退出时等这么久收 stderr，好把最后一行写进错误帧。"""

STDOUT_QUEUE_MAX = 256
"""stdout 行队列上限：消费者慢时压住子进程，而不是把内存堆爆。"""

STDERR_TAIL_MAX = 4096
"""stderr 只保留最后 N 字节：它只用于错误消息，不落库。"""

STREAM_BUFFER_LIMIT = 1 << 20
"""stdout/stderr 的 StreamReader 行长上限。

journald 的一行就是一条 JSON 记录；上限必须远大于常见日志长度，否则大段日志会让
``readline()`` 直接抛 ValueError（等于把流打断）。这里取 1 MiB，与上游 body 上限同量级。
"""

PING_FRAME = ": ping\n\n"
"""SSE 注释帧：EventSource 忽略它，但能让代理/防火墙看到连接活着。"""

ERROR_EVENT = "error"


@dataclass(frozen=True, slots=True)
class ReadFailure:
    """stdout 读错误（不是 EOF）：管道坏了，或单行超过 ``STREAM_BUFFER_LIMIT``。

    以前这两种异常被当成 EOF 处理：流安静地结束，前端只看到「日志停了」，
    运维也拿不到任何信号（QA S3）。现在把它作为队列里的一项送到消费者，
    由消费者发 ``event: error``（``logs_unavailable``）后收流。
    """

    message: str


class JournalProcess(Protocol):
    """``asyncio.subprocess.Process`` 中本模块用到的子集（测试注入假进程）。"""

    @property
    def returncode(self) -> int | None: ...

    @property
    def stdout(self) -> asyncio.StreamReader | None: ...

    @property
    def stderr(self) -> asyncio.StreamReader | None: ...

    def terminate(self) -> None: ...

    def kill(self) -> None: ...

    def wait(self) -> Awaitable[int]: ...


Spawn = Callable[[Sequence[str]], Awaitable[JournalProcess]]
"""启动子进程的方式：默认 ``create_subprocess_exec``，测试注入假实现。"""


def build_follow_command(unit: str, lines: int, since: str | None) -> list[str]:
    """拼 ``journalctl --follow`` 命令。

    参数只从白名单拼：``unit`` 来自配置、``lines`` 已做范围校验、``since`` 已过
    ``validate_since``。直接 exec 数组，不经过 shell 解释器。
    """

    command = [
        "journalctl",
        "--unit",
        unit,
        "--output=json",
        "--no-pager",
        "--lines",
        str(lines),
        "--follow",
    ]
    if since:
        command.extend(["--since", since])
    return command


def sse_frame(entry: LogEntry) -> str:
    """一条日志 → 一个 SSE data 帧（JSON 单行，换行只出现在帧尾）。"""

    payload = json.dumps(entry.to_dict(), ensure_ascii=False)
    return f"data: {payload}\n\n"


def error_frame(message: str, code: str = "logs_unavailable") -> str:
    """运行中终止的 SSE 错误帧：data 与 JSON 错误封套同构，前端一套解析即可。

    ``code`` 默认 ``logs_unavailable``（journalctl 中途失败）；会话失效与流到期也走
    同一个帧格式，只是换成 ``unauthenticated`` / ``stream_expired``。
    """

    payload = json.dumps(error_body(code, message), ensure_ascii=False)
    return f"event: {ERROR_EVENT}\ndata: {payload}\n\n"


async def spawn_journalctl(command: Sequence[str]) -> JournalProcess:
    """默认启动方式：直接 exec，不走 shell；stdin 关掉，避免 journalctl 等输入。"""

    return await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        limit=STREAM_BUFFER_LIMIT,
    )


class JournalStream:
    """一次 ``journalctl --follow`` 会话：解析 → SSE 帧，退出时保证回收子进程。"""

    def __init__(
        self,
        process: JournalProcess,
        *,
        unit: str,
        min_rank: int | None = None,
        needle: str = "",
        heartbeat_s: float = DEFAULT_HEARTBEAT_S,
    ) -> None:
        self.process = process
        self.unit = unit
        self.min_rank = min_rank
        self.needle = needle.strip().lower()
        self.heartbeat_s = heartbeat_s
        self._stderr_tail = b""
        self._escalator: asyncio.TimerHandle | None = None
        self._termed = False

    async def frames(
        self,
        *,
        is_disconnected: Callable[[], Awaitable[bool]] | None = None,
    ) -> AsyncGenerator[str, None]:
        """产出 SSE 帧；返回（或抛出）时子进程一定已经收尾。"""

        stdout = self.process.stdout
        stderr = self.process.stderr
        if stdout is None:  # 我们的启动方式一定带 PIPE；走到这里说明进程被换掉了
            await self.aclose()
            raise JournalUnavailable("journalctl stdout is not available")

        queue: asyncio.Queue[str | ReadFailure | None] = asyncio.Queue(
            maxsize=STDOUT_QUEUE_MAX
        )
        pumps: list[asyncio.Task[None]] = [
            asyncio.create_task(
                self._pump_stdout(stdout, queue), name="manger-journal-stdout"
            )
        ]
        drainer: asyncio.Task[None] | None = None
        if stderr is not None:
            drainer = asyncio.create_task(
                self._drain_stderr(stderr), name="manger-journal-stderr"
            )
            pumps.append(drainer)

        try:
            while True:
                if is_disconnected is not None and await is_disconnected():
                    logger.info("log stream client disconnected; closing journalctl")
                    return
                try:
                    line = await asyncio.wait_for(queue.get(), timeout=self.heartbeat_s)
                except TimeoutError:
                    yield PING_FRAME
                    continue
                if line is None:
                    break
                if isinstance(line, ReadFailure):
                    # 读错误不是 EOF：先发一帧错误再收流，UI 才能区分「没新日志」和「流坏了」。
                    logger.warning("closing journal stream: %s", line.message)
                    yield error_frame(line.message)
                    return
                entry = parse_record_line(line, self.unit)
                if entry is None or not self._accept(entry):
                    continue
                yield sse_frame(entry)

            code = await self._exit_code()
            if code is None or code != 0:
                await self._settle_stderr(drainer)
                yield error_frame(self._exit_message(code))
        finally:
            # 先同步发信号：本协程可能已被取消，之后任何 await 都可能立刻抛
            # CancelledError；只有同步的 terminate() 一定生效（kill 由定时器兜底）。
            self._terminate_now()
            for pump in pumps:
                pump.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.gather(*pumps, return_exceptions=True)
            await self.aclose()

    def stderr_text(self) -> str:
        """stderr 最后一行（journalctl 的失败原因通常就写在这一行）。"""

        lines = self._stderr_tail.decode("utf-8", errors="replace").strip().splitlines()
        return lines[-1] if lines else ""

    def _accept(self, entry: LogEntry) -> bool:
        if not entry_matches_level(entry.level, self.min_rank):
            return False
        if not self.needle:
            return True
        # 纯子串匹配（大小写不敏感），与 GET /logs 的 q 完全同口径。
        return self.needle in entry.message.lower() or self.needle in entry.unit.lower()

    def _exit_message(self, code: int | None) -> str:
        """退出帧的 message；``code is None`` = stdout 已 EOF 但等不到退出码。"""

        detail = self.stderr_text()
        if code is None:
            message = (
                "journalctl did not exit within "
                f"{EXIT_WAIT_S:g}s after stdout closed (timeout); exit status is unknown"
            )
        else:
            message = f"journalctl exited with {code}"
        return f"{message}: {detail}" if detail else message

    async def _pump_stdout(
        self,
        stdout: asyncio.StreamReader,
        queue: asyncio.Queue[str | ReadFailure | None],
    ) -> None:
        while True:
            try:
                raw = await stdout.readline()
            except ValueError as exc:
                # StreamReader 在行长超过 limit 时抛 LimitOverrunError（ValueError 子类）：
                # 这一行读不完整，剩下的字节流也无法再对齐，只能报错收流。
                await queue.put(
                    ReadFailure(
                        "journalctl stdout line exceeded the "
                        f"{STREAM_BUFFER_LIMIT}-byte buffer limit: {exc}"
                    )
                )
                return
            except OSError as exc:
                # 管道被对端异常关掉/读失败：这也不是 EOF，必须让用户看到原因。
                await queue.put(
                    ReadFailure(
                        "journalctl stdout read failed: "
                        f"{type(exc).__name__}: {exc}"
                    )
                )
                return
            if not raw:
                break
            await queue.put(raw.decode("utf-8", errors="replace"))
        await queue.put(None)

    async def _drain_stderr(self, stderr: asyncio.StreamReader) -> None:
        while True:
            chunk = await stderr.read(1024)
            if not chunk:
                return
            self._stderr_tail = (self._stderr_tail + chunk)[-STDERR_TAIL_MAX:]

    async def _settle_stderr(self, drainer: asyncio.Task[None] | None) -> None:
        if drainer is None:
            return
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait({drainer}, timeout=STDERR_SETTLE_S)

    async def _exit_code(self) -> int | None:
        """等退出码；等不到（``EXIT_WAIT_S`` 超时）返回 ``None``——调用方必须发错误帧。

        以前 ``None`` 被静默当成「正常结束」：日志页只看到流停了，运维拿不到任何
        信号（QA S3）。现在由 ``_exit_message(None)`` 拼一条 timeout 的 ``logs_unavailable``。
        """

        try:
            return await asyncio.wait_for(self.process.wait(), timeout=EXIT_WAIT_S)
        except TimeoutError:
            logger.warning("journalctl did not exit after stdout closed")
            return None

    async def aclose(self) -> None:
        """terminate → 等 2s → kill；可重复调用，已退出则立即返回。"""

        process = self.process
        if process.returncode is not None:
            self._cancel_escalator()
            return

        self._terminate_now()
        try:
            await asyncio.wait_for(process.wait(), timeout=TERM_GRACE_S)
        except TimeoutError:
            self._kill_now()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(process.wait(), timeout=KILL_GRACE_S)
        except asyncio.CancelledError:
            # 被取消也要落刀，然后把取消原样抛出去。
            self._kill_now()
            raise
        finally:
            self._cancel_escalator()

    def _terminate_now(self) -> None:
        process = self.process
        if process.returncode is not None:
            return
        if not self._termed:  # SIGTERM 只发一次，重复调用不会再补刀
            self._termed = True
            # ProcessLookupError 是 OSError 的子类：进程已经自己走掉时一并吞掉。
            with contextlib.suppress(OSError):
                process.terminate()
        self._schedule_kill()

    def _kill_now(self) -> None:
        process = self.process
        if process.returncode is not None:
            return
        with contextlib.suppress(OSError):
            process.kill()

    def _schedule_kill(self) -> None:
        """兜底定时器：收尾协程被取消时，2s 后仍然会补一刀 SIGKILL。"""

        if self._escalator is not None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # 没有事件循环就没有定时器；terminate 已经发出去了
            return
        self._escalator = loop.call_later(TERM_GRACE_S, self._kill_now)

    def _cancel_escalator(self) -> None:
        if self._escalator is not None:
            self._escalator.cancel()
            self._escalator = None


async def start_journal_stream(
    unit: str,
    *,
    lines: int,
    since: str | None = None,
    min_rank: int | None = None,
    needle: str = "",
    heartbeat_s: float = DEFAULT_HEARTBEAT_S,
    spawn: Spawn | None = None,
) -> JournalStream:
    """在开始发送响应体之前启动 journalctl；起不来抛 ``JournalUnavailable``。"""

    launcher: Spawn = spawn if spawn is not None else spawn_journalctl
    command = build_follow_command(unit, lines, since)
    try:
        process = await launcher(command)
    except FileNotFoundError as exc:
        raise JournalUnavailable("journalctl is not installed") from exc
    except OSError as exc:
        raise JournalUnavailable(f"journalctl failed to start: {exc}") from exc
    return JournalStream(
        process,
        unit=unit,
        min_rank=min_rank,
        needle=needle,
        heartbeat_s=heartbeat_s,
    )

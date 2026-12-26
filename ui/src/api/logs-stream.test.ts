import { act, renderHook } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import { useLogsStream, type LogsStreamFailure } from "@/api/logs-stream"
import type { LogEntry } from "@/api/types"
import { installFakeEventSource } from "@/test/event-source"

const QUERY = { limit: 100, level: "warning", since: "1h", q: "zeek" }

interface StreamProps {
  enabled: boolean
  paused: boolean
  query: typeof QUERY
  onFatal?: (failure: LogsStreamFailure) => void
  maxEntries?: number
}

function entry(ts: string, message: string): LogEntry {
  return { ts, level: "warning", unit: "probe.service", message }
}

function setup(overrides: Partial<StreamProps> = {}) {
  const onFatal = vi.fn()
  const initialProps: StreamProps = {
    enabled: true,
    paused: false,
    query: QUERY,
    onFatal,
    ...overrides,
  }
  const hook = renderHook((props: StreamProps) => useLogsStream(props), {
    initialProps,
  })
  return { ...hook, onFatal }
}

/**
 * W30 日志 SSE：用 EventSource 替身覆盖打开/消息/服务端错误帧/连接失败/关闭，
 * 不依赖 MSW（MSW 不拦截 EventSource）。
 */
describe("useLogsStream", () => {
  it("按当前筛选建流，追加日志并按 ts+message 去重回放", () => {
    const FakeEventSource = installFakeEventSource()
    const { result } = setup()

    expect(FakeEventSource.instances).toHaveLength(1)
    const source = FakeEventSource.instances[0]
    expect(source.url).toBe(
      "/api/ui/v1/logs/stream?lines=100&level=warning&since=1h&q=zeek"
    )
    expect(result.current.status).toBe("connecting")

    act(() => source.open())
    expect(result.current.status).toBe("open")

    const first = entry("2026-01-01T00:00:00Z", "queue depth above 60%")
    act(() => source.message(first))
    expect(result.current.entries).toHaveLength(1)

    // 重连会按 lines 回放同一批日志：重复帧必须丢弃，否则列表成倍增长。
    act(() => source.message(first))
    expect(result.current.entries).toHaveLength(1)

    act(() => source.message(entry("2026-01-01T00:00:01Z", "second")))
    expect(result.current.entries).toHaveLength(2)
    expect(result.current.entries[1].message).toBe("second")
  })

  it("服务端 error 帧（到期/会话失效）关闭流并回调 onFatal", () => {
    const FakeEventSource = installFakeEventSource()
    const { result, onFatal } = setup()
    const source = FakeEventSource.instances[0]

    act(() =>
      source.serverError({
        error: {
          code: "stream_expired",
          message: "log stream reached its maximum lifetime",
        },
      })
    )

    expect(source.closed).toBe(true)
    expect(result.current.status).toBe("error")
    expect(result.current.failure?.kind).toBe("expired")
    expect(result.current.failure?.message).toContain("maximum lifetime")
    expect(onFatal).toHaveBeenCalledTimes(1)
  })

  it("HTTP 429/503（error 无 data、连接已关闭）标记不可用并回调 onFatal", () => {
    const FakeEventSource = installFakeEventSource()
    const { result, onFatal } = setup()
    const source = FakeEventSource.instances[0]

    act(() => source.fail())

    expect(source.closed).toBe(true)
    expect(result.current.failure?.kind).toBe("closed")
    expect(result.current.status).toBe("error")
    expect(onFatal).toHaveBeenCalledTimes(1)
  })

  it("网络抖动只回到连接中，不当作失败", () => {
    const FakeEventSource = installFakeEventSource()
    const { result, onFatal } = setup()
    const source = FakeEventSource.instances[0]

    act(() => source.reconnect())

    expect(result.current.failure).toBeNull()
    expect(result.current.status).toBe("connecting")
    expect(onFatal).not.toHaveBeenCalled()
    expect(source.closed).toBe(false)
  })

  it("暂停关闭连接但保留条目，继续后按同一筛选重连；卸载一定关闭", () => {
    const FakeEventSource = installFakeEventSource()
    const { result, rerender, unmount } = setup()
    const first = FakeEventSource.instances[0]
    act(() => {
      first.open()
      first.message(entry("2026-01-01T00:00:00Z", "paused line"))
    })
    expect(result.current.entries).toHaveLength(1)

    rerender({
      enabled: true,
      paused: true,
      query: QUERY,
      onFatal: () => {},
    })
    expect(first.closed).toBe(true)
    expect(result.current.status).toBe("idle")
    expect(result.current.entries).toHaveLength(1)

    rerender({
      enabled: true,
      paused: false,
      query: QUERY,
      onFatal: () => {},
    })
    expect(FakeEventSource.instances).toHaveLength(2)
    expect(result.current.entries).toHaveLength(1)

    const second = FakeEventSource.instances[1]
    unmount()
    expect(second.closed).toBe(true)
  })

  it("筛选变化换流并清空旧条目；失败后 restart 重新连接", () => {
    const FakeEventSource = installFakeEventSource()
    const { result, rerender } = setup()
    const first = FakeEventSource.instances[0]
    act(() => {
      first.open()
      first.message(entry("2026-01-01T00:00:00Z", "old filter"))
    })
    expect(result.current.entries).toHaveLength(1)

    const nextQuery = { ...QUERY, level: "err" }
    rerender({
      enabled: true,
      paused: false,
      query: nextQuery,
      onFatal: () => {},
    })
    expect(first.closed).toBe(true)
    expect(result.current.entries).toHaveLength(0)
    expect(FakeEventSource.instances).toHaveLength(2)
    expect(FakeEventSource.instances[1].url).toContain("level=err")

    act(() => FakeEventSource.instances[1].fail())
    expect(result.current.failure?.kind).toBe("closed")

    act(() => result.current.restart())
    expect(result.current.failure).toBeNull()
    expect(FakeEventSource.instances).toHaveLength(3)
    expect(FakeEventSource.instances[2].url).toContain("level=err")
  })

  it("去重集合有界：只留与条目窗口同宽的 key，滑出窗口的日志能重新入列", () => {
    const FakeEventSource = installFakeEventSource()
    // 把窗口压到 3 条，用行为验证去重集合跟着窗口走（而不是一个无限增长的 Set）。
    const { result } = setup({ maxEntries: 3 })
    const source = FakeEventSource.instances[0]

    act(() => {
      source.open()
      ;["e1", "e2", "e3", "e4"].forEach((message, index) => {
        source.message(entry(`2026-01-01T00:00:0${index}Z`, message))
      })
    })
    expect(result.current.entries.map((item) => item.message)).toEqual([
      "e2",
      "e3",
      "e4",
    ])

    act(() => {
      // e1 已被挤出窗口，它的 key 也应从去重集合删掉 → 回放时重新入列（不是被
      // 无限增长的历史 key 永远挡掉）。
      source.message(entry("2026-01-01T00:00:00Z", "e1"))
      // e3 还在窗口里：重复帧仍然丢弃，窗口不重复也不超过上限。
      source.message(entry("2026-01-01T00:00:02Z", "e3"))
    })
    expect(result.current.entries.map((item) => item.message)).toEqual([
      "e3",
      "e4",
      "e1",
    ])
  })
})

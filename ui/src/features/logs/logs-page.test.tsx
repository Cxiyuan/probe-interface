import { act, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it } from "vitest"

import type { LogEntry, LogsResponse } from "@/api/types"
import { LogsPage } from "@/features/logs/logs-page"
import { installFakeEventSource } from "@/test/event-source"
import { mockFetch } from "@/test/fetch-mock"
import { settingsFixture } from "@/test/fixtures"
import { renderWithProviders } from "@/test/render"

const BASE_ENTRY: LogEntry = {
  ts: "2026-01-01T00:00:00Z",
  level: "info",
  unit: "probe.service",
  message: "probe started",
}

function logsPayload(entries: LogEntry[]): LogsResponse {
  return {
    unit: "probe.service",
    source: "journald",
    q: null,
    count: entries.length,
    entries,
  }
}

/**
 * W27 P2 #8：`logs_unavailable` 必须走独占分支。
 * 以前错误码还是 `logs_unavailable` 时 entries 为空，页面会同时渲染
 * “journald 不可用”和“没有匹配的日志”，把环境故障说成“没有日志”。
 */
describe("LogsPage 错误态", () => {
  it("journald 不可用时只渲染不可用提示，不同时显示空态", async () => {
    mockFetch({
      "/api/ui/v1/logs": {
        status: 503,
        body: {
          error: {
            code: "logs_unavailable",
            message: "journald is not available",
          },
        },
      },
      "/api/ui/v1/settings": { body: settingsFixture },
    })

    renderWithProviders(<LogsPage />, { route: "/logs" })

    expect(await screen.findByText("journald 不可用")).toBeInTheDocument()
    expect(screen.queryByText("没有匹配的日志")).not.toBeInTheDocument()
    // 也不该落到通用加载失败分支（那是给网络/5xx 用的）。
    expect(screen.queryByText("日志加载失败")).not.toBeInTheDocument()
  })

  it("其它错误按“日志加载失败 + 重试”渲染，不误报 journald 不可用", async () => {
    mockFetch({
      "/api/ui/v1/logs": {
        status: 500,
        body: {
          error: { code: "internal_error", message: "journald 读取超时" },
        },
      },
      "/api/ui/v1/settings": { body: settingsFixture },
    })

    renderWithProviders(<LogsPage />, { route: "/logs" })

    expect(await screen.findByText("日志加载失败")).toBeInTheDocument()
    expect(screen.getByText(/journald 读取超时/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "重试" })).toBeInTheDocument()
    expect(screen.queryByText("journald 不可用")).not.toBeInTheDocument()
    expect(screen.queryByText("没有匹配的日志")).not.toBeInTheDocument()
  })
})

describe("LogsPage 实时尾随", () => {
  it("开启后按筛选建流、追加日志，暂停/继续/停止都开合连接", async () => {
    const FakeEventSource = installFakeEventSource()
    mockFetch({
      "/api/ui/v1/logs": { body: logsPayload([BASE_ENTRY]) },
      "/api/ui/v1/settings": { body: settingsFixture },
    })

    renderWithProviders(<LogsPage />, { route: "/logs" })
    expect(await screen.findByText("probe started")).toBeInTheDocument()

    const user = userEvent.setup()
    await user.click(screen.getByRole("switch", { name: "实时尾随" }))

    expect(FakeEventSource.instances).toHaveLength(1)
    const source = FakeEventSource.instances[0]
    expect(source.url).toBe("/api/ui/v1/logs/stream?lines=100")

    act(() => {
      source.open()
      source.message({
        ts: "2026-01-01T00:00:05Z",
        level: "warning",
        unit: "probe.service",
        message: "streamed line",
      })
    })
    expect(await screen.findByText("streamed line")).toBeInTheDocument()
    // 流内条目替换一次性查询结果（不是叠加出两份）。
    expect(screen.queryByText("probe started")).not.toBeInTheDocument()

    // 暂停：连接关闭、条目保留；继续：按同一筛选重连。
    await user.click(screen.getByRole("button", { name: "暂停" }))
    expect(source.closed).toBe(true)
    expect(screen.getByText("streamed line")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "继续" }))
    expect(FakeEventSource.instances).toHaveLength(2)
    expect(FakeEventSource.instances[1].url).toBe(
      "/api/ui/v1/logs/stream?lines=100"
    )

    // 停止：关闭连接并回到一次性查询结果。
    await user.click(screen.getByRole("button", { name: "停止" }))
    expect(FakeEventSource.instances[1].closed).toBe(true)
    expect(await screen.findByText("probe started")).toBeInTheDocument()
    expect(screen.queryByText("streamed line")).not.toBeInTheDocument()
  })

  it("实时尾随追加的新行会把滚动容器贴到底部", async () => {
    const FakeEventSource = installFakeEventSource()
    mockFetch({
      "/api/ui/v1/logs": { body: logsPayload([BASE_ENTRY]) },
      "/api/ui/v1/settings": { body: settingsFixture },
    })

    renderWithProviders(<LogsPage />, { route: "/logs" })
    await screen.findByText("probe started")

    const user = userEvent.setup()
    await user.click(screen.getByRole("switch", { name: "实时尾随" }))
    const source = FakeEventSource.instances[0]

    act(() => {
      source.open()
      source.message({
        ts: "2026-01-01T00:00:05Z",
        level: "warning",
        unit: "probe.service",
        message: "first streamed line",
      })
    })

    const scroller = await screen.findByTestId("logs-stream-scroll")
    Object.defineProperty(scroller, "scrollHeight", {
      configurable: true,
      value: 2400,
    })
    scroller.scrollTop = 0

    act(() => {
      source.message({
        ts: "2026-01-01T00:00:06Z",
        level: "warning",
        unit: "probe.service",
        message: "second streamed line",
      })
    })
    expect(scroller.scrollTop).toBe(2400)
  })

  it("建流失败（429）且名额已满时提示“已达上限”并回退轮询", async () => {
    const FakeEventSource = installFakeEventSource()
    const fetchMock = mockFetch({
      "/api/ui/v1/logs": { body: logsPayload([BASE_ENTRY]) },
      "/api/ui/v1/settings": {
        body: {
          ...settingsFixture,
          logs: { ...settingsFixture.logs, stream_max: 8, active_streams: 8 },
        },
      },
    })

    renderWithProviders(<LogsPage />, { route: "/logs" })
    await screen.findByText("probe started")
    await waitFor(() =>
      expect(screen.getByTestId("logs-stream-capacity")).toHaveTextContent(
        "8 / 8"
      )
    )

    const user = userEvent.setup()
    await user.click(screen.getByRole("switch", { name: "实时尾随" }))
    const source = FakeEventSource.instances[0]

    act(() => source.fail())

    expect(await screen.findByText("实时尾随已达上限")).toBeInTheDocument()
    expect(screen.getByText(/已回退为每 10 秒轮询/)).toBeInTheDocument()
    // 回退到现成查询：失败后立刻重新拉一次 GET /logs。
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.filter(([input]) =>
          String(input).includes("/api/ui/v1/logs?")
        )
      ).toHaveLength(2)
    )
  })

  it("名额未满时按“实时尾随不可用”提示，而不是误报上限", async () => {
    const FakeEventSource = installFakeEventSource()
    mockFetch({
      "/api/ui/v1/logs": { body: logsPayload([BASE_ENTRY]) },
      "/api/ui/v1/settings": { body: settingsFixture },
    })

    renderWithProviders(<LogsPage />, { route: "/logs" })
    await screen.findByText("probe started")

    const user = userEvent.setup()
    await user.click(screen.getByRole("switch", { name: "实时尾随" }))
    const source = FakeEventSource.instances[0]
    act(() => source.fail())

    expect(await screen.findByText("实时尾随不可用")).toBeInTheDocument()
    expect(screen.queryByText("实时尾随已达上限")).not.toBeInTheDocument()
  })
})

import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, describe, expect, it, vi } from "vitest"

import { AuditPage } from "@/features/audit/audit-page"
import { mockFetch } from "@/test/fetch-mock"
import { auditEventsFixture } from "@/test/fixtures"
import { renderWithProviders } from "@/test/render"

function pageQuery(call: unknown): URLSearchParams {
  return new URLSearchParams(String(call).split("?")[1] ?? "")
}

// 时间窗冻结的用例会把 Date.now 钉住，用完必须还原，否则会影响下一个用例。
afterEach(() => {
  vi.restoreAllMocks()
})

describe("AuditPage", () => {
  it("渲染审计列，并按 (ts_ms, id) 游标追加更早的一页", async () => {
    const events = auditEventsFixture()
    const fetchMock = mockFetch({
      "/api/ui/v1/audit": (path) => {
        const params = new URLSearchParams(path.split("?")[1] ?? "")
        if (params.get("before_ts_ms") === null) {
          return {
            body: {
              count: 2,
              events: events.slice(0, 2),
              has_more: true,
              next_cursor: { ts_ms: events[1].ts_ms, id: events[1].id },
            },
          }
        }
        return {
          body: {
            count: 1,
            events: events.slice(2),
            has_more: false,
            next_cursor: null,
          },
        }
      },
    })

    renderWithProviders(<AuditPage />, { route: "/audit" })

    // 列：ts/actor/method/path/status/result/action/client_ip 都要出现。
    expect(await screen.findByText("config.apply")).toBeInTheDocument()
    expect(screen.getByText("/api/ui/v1/config/apply")).toBeInTheDocument()
    // 两行事件的客户端 IP 相同：用 getAllByText 断言列已渲染。
    expect(screen.getAllByText("127.0.0.1")).toHaveLength(2)
    expect(screen.getAllByRole("row")).toHaveLength(3)

    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "加载更多" }))

    expect(await screen.findByText("auth.login")).toBeInTheDocument()
    expect(screen.getAllByRole("row")).toHaveLength(4)
    expect(screen.getByText(/已加载 3 条 · 已到最早/)).toBeInTheDocument()
    expect(
      screen.queryByRole("button", { name: "加载更多" })
    ).not.toBeInTheDocument()

    // 第二页请求必须把上页的 next_cursor 原样带回（两项成对）。
    const second = pageQuery(fetchMock.mock.calls.at(-1)?.[0])
    expect(second.get("before_ts_ms")).toBe(String(events[1].ts_ms))
    expect(second.get("before_id")).toBe(String(events[1].id))
  })

  it("动作筛选重新发请求，默认只查最近 24 小时", async () => {
    const events = auditEventsFixture()
    const fetchMock = mockFetch({
      "/api/ui/v1/audit": (path) => {
        const params = new URLSearchParams(path.split("?")[1] ?? "")
        const action = params.get("action")
        const matched = action
          ? events.filter((event) => event.action === action)
          : events
        return {
          body: {
            count: matched.length,
            events: matched,
            has_more: false,
            next_cursor: null,
          },
        }
      },
    })

    renderWithProviders(<AuditPage />, { route: "/audit" })
    await screen.findByText("config.apply")

    const first = pageQuery(fetchMock.mock.calls[0]?.[0])
    expect(first.get("limit")).toBe("50")
    expect(first.get("since_ms")).not.toBeNull()

    const user = userEvent.setup()
    await user.type(screen.getByLabelText("动作"), "auth.login")
    await user.click(screen.getByRole("button", { name: "查询" }))

    expect(await screen.findByText("auth.login")).toBeInTheDocument()
    expect(screen.queryByText("config.apply")).not.toBeInTheDocument()
    const last = pageQuery(fetchMock.mock.calls.at(-1)?.[0])
    expect(last.get("action")).toBe("auth.login")
  })

  it("加载失败给重试入口，没有事件时是独立空态", async () => {
    const failing = mockFetch({
      "/api/ui/v1/audit": {
        status: 500,
        body: {
          error: { code: "internal_error", message: "审计库不可用" },
        },
      },
    })

    renderWithProviders(<AuditPage />, { route: "/audit" })

    expect(await screen.findByText("审计加载失败")).toBeInTheDocument()
    expect(screen.getByText(/审计库不可用/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "重试" })).toBeInTheDocument()
    expect(failing).toHaveBeenCalled()
    expect(screen.queryByText("没有匹配的审计事件")).not.toBeInTheDocument()

    mockFetch({
      "/api/ui/v1/audit": {
        body: { count: 0, events: [], has_more: false, next_cursor: null },
      },
    })

    renderWithProviders(<AuditPage />, { route: "/audit" })

    await waitFor(() =>
      expect(screen.getByText("没有匹配的审计事件")).toBeInTheDocument()
    )
  })

  it("翻页复用同一个冻结的 since_ms（时间在走也不重算）", async () => {
    const events = auditEventsFixture()
    const fetchMock = mockFetch({
      "/api/ui/v1/audit": (path) => {
        const params = new URLSearchParams(path.split("?")[1] ?? "")
        if (params.get("before_ts_ms") === null) {
          return {
            body: {
              count: 2,
              events: events.slice(0, 2),
              has_more: true,
              next_cursor: { ts_ms: events[1].ts_ms, id: events[1].id },
            },
          }
        }
        return {
          body: {
            count: 1,
            events: events.slice(2),
            has_more: false,
            next_cursor: null,
          },
        }
      },
    })

    const nowSpy = vi.spyOn(Date, "now")
    const loadedAt = 1_766_000_000_000
    nowSpy.mockReturnValue(loadedAt)

    renderWithProviders(<AuditPage />, { route: "/audit" })
    await screen.findByText("config.apply")

    // 用户看了 90 秒才翻页：旧实现每页各自重算 now - 24h，第二页的下界会向前滑
    // （1h 窗口下就是漏行），两页的 since_ms 必须完全一致。
    nowSpy.mockReturnValue(loadedAt + 90_000)
    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "加载更多" }))
    await screen.findByText("auth.login")

    const pages = fetchMock.mock.calls.map(([input]) => pageQuery(input))
    expect(pages).toHaveLength(2)
    expect(pages[0].get("since_ms")).toBe(String(loadedAt - 86_400_000))
    expect(pages[1].get("before_ts_ms")).not.toBeNull()
    expect(pages[1].get("since_ms")).toBe(pages[0].get("since_ms"))
  })

  it("手动刷新按新的 now 重算冻结窗口（不是沿用旧下界）", async () => {
    const fetchMock = mockFetch({
      "/api/ui/v1/audit": {
        body: { count: 0, events: [], has_more: false, next_cursor: null },
      },
    })

    const nowSpy = vi.spyOn(Date, "now")
    const loadedAt = 1_766_000_000_000
    nowSpy.mockReturnValue(loadedAt)

    renderWithProviders(<AuditPage />, { route: "/audit" })
    await screen.findByText("没有匹配的审计事件")

    nowSpy.mockReturnValue(loadedAt + 60_000)
    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "刷新" }))
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2))

    const pages = fetchMock.mock.calls.map(([input]) => pageQuery(input))
    expect(pages[0].get("since_ms")).toBe(String(loadedAt - 86_400_000))
    expect(pages[1].get("since_ms")).toBe(
      String(loadedAt + 60_000 - 86_400_000)
    )
  })

  it("已有页时刷新失败保留旧行，并给可重试的错误条", async () => {
    const events = auditEventsFixture()
    let failing = false
    const fetchMock = mockFetch({
      "/api/ui/v1/audit": () => {
        if (failing) {
          return {
            status: 500,
            body: {
              error: { code: "internal_error", message: "审计库不可用" },
            },
          }
        }
        return {
          body: {
            count: 2,
            events: events.slice(0, 2),
            has_more: false,
            next_cursor: null,
          },
        }
      },
    })

    renderWithProviders(<AuditPage />, { route: "/audit" })
    await screen.findByText("config.apply")
    expect(screen.getAllByRole("row")).toHaveLength(3)

    failing = true
    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "刷新" }))

    expect(
      await screen.findByText("刷新失败，仍显示上次结果")
    ).toBeInTheDocument()
    expect(screen.getByText(/审计库不可用/)).toBeInTheDocument()
    // 旧行必须保留：不能因为后台刷新失败就把已经加载的页顶掉。
    expect(screen.getAllByRole("row")).toHaveLength(3)
    expect(screen.getByText("config.apply")).toBeInTheDocument()

    failing = false
    await user.click(screen.getByRole("button", { name: "重试" }))
    await waitFor(() =>
      expect(
        screen.queryByText("刷新失败，仍显示上次结果")
      ).not.toBeInTheDocument()
    )
    expect(screen.getAllByRole("row")).toHaveLength(3)
    expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(3)
  })
})

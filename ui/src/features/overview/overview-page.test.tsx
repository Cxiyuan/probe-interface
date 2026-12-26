import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it } from "vitest"

import { OverviewPage } from "@/features/overview/overview-page"
import { mockFetch, type MockRoute } from "@/test/fetch-mock"
import {
  historyFixture,
  offlineOverviewFixture,
  overviewFixture,
  type OverviewBusinessFixture,
} from "@/test/fixtures"
import { renderWithProviders } from "@/test/render"

/**
 * 概览页的 contract-v1.5.0 用例（W26）：
 * - 业务五态徽标 + 文案；
 * - Kafka C（connector 报 C）时业务必须显示已停止，且 kafka 卡标注“期望态”；
 * - 模块卡关键字段；
 * - 离线保留上次成功数据 + “数据过期”标记；
 * - `since_ms` 增量轮询与 `cached=true` 不换基准。
 */

type OverviewRoute = MockRoute | ((path: string) => MockRoute)

function renderOverview(overview: OverviewRoute) {
  const fetchMock = mockFetch({
    "/api/ui/v1/overview": overview,
    "/api/ui/v1/stats/history": { body: historyFixture() },
  })
  return { fetchMock, ...renderWithProviders(<OverviewPage />) }
}

/** 模块卡带 `data-module` 标记：按 id 取卡片再断言，避免跨卡重名文本。 */
function cardOf(container: HTMLElement, id: string): HTMLElement {
  const card = container.querySelector<HTMLElement>(`[data-module="${id}"]`)
  if (!card) {
    throw new Error(`未渲染模块卡 ${id}`)
  }
  return card
}

const BUSINESS_CASES: {
  state: OverviewBusinessFixture["state"]
  label: string
  badgeClass: string
}[] = [
  // 契约 §3 的徽标映射：running→default、stopped/stopping→destructive、
  // starting→secondary、unknown→outline。
  { state: "running", label: "业务 运行中", badgeClass: "bg-primary" },
  { state: "stopped", label: "业务 已停止", badgeClass: "bg-destructive/10" },
  { state: "stopping", label: "业务 停止中", badgeClass: "bg-destructive/10" },
  { state: "starting", label: "业务 启动中", badgeClass: "bg-secondary" },
  { state: "unknown", label: "业务 未知", badgeClass: "border-border" },
]

describe("OverviewPage contract-v1.5.0", () => {
  it.each(BUSINESS_CASES)(
    "顶层 business.state=$state 渲染对应业务徽标",
    async ({ state, label, badgeClass }) => {
      renderOverview({
        body: overviewFixture({ business: { state, reason: null } }),
      })

      const badge = await screen.findByText(label)
      expect(badge).toHaveClass(badgeClass)
    }
  )

  it("connector 报 Kafka C 时业务显示已停止，不会显示“业务 运行中”", async () => {
    const { container } = renderOverview({
      body: overviewFixture({ kafkaStopped: true }),
    })

    expect(await screen.findByText("业务 已停止")).toBeInTheDocument()
    expect(screen.queryByText("业务 运行中")).not.toBeInTheDocument()
    // Alert 里带原因与状态开始时间（since_ms），Kafka C 有专门文案。
    expect(
      screen.getByText("业务已停止（connector 报告 Kafka C）")
    ).toBeInTheDocument()
    expect(screen.getByText(/原因：kafka_unavailable/)).toBeInTheDocument()
    expect(screen.getByText(/状态自/)).toBeInTheDocument()

    // Kafka C 下 capture/flow/spool/suricata 都是 stopped（不是 legacy 的 running）。
    for (const id of ["capture", "flow", "spool", "suricata"]) {
      expect(within(cardOf(container, id)).getByText("stopped")).toBeVisible()
    }
    expect(
      within(cardOf(container, "capture")).queryByText("running")
    ).toBeNull()
    // connector 卡展示 C / stale / age / reason。
    const connector = cardOf(container, "connector")
    expect(within(connector).getAllByText("C").length).toBeGreaterThan(0)
    expect(within(connector).getByText("fresh")).toBeInTheDocument()
    expect(
      within(connector).getByText("kafka unavailable: metadata timeout")
    ).toBeInTheDocument()
    // kafka 是期望态，不是 broker 探活：卡上明确标注。
    const kafka = cardOf(container, "kafka")
    expect(within(kafka).getByText("unavailable")).toBeInTheDocument()
    expect(
      within(kafka).getByText(
        "期望态，非 broker 探活（由 connector 控制状态派生）"
      )
    ).toBeInTheDocument()
  })

  it("模块卡展示 capture/flow/spool/zeek/connector/suricata 的关键字段", async () => {
    const { container } = renderOverview({ body: overviewFixture() })
    await screen.findByText("业务 运行中")

    const capture = cardOf(container, "capture")
    expect(within(capture).getByText("running")).toBeInTheDocument()
    expect(within(capture).getByText("eth1")).toBeInTheDocument()
    expect(within(capture).getByText("12,884,901")).toBeInTheDocument()

    const flow = cardOf(container, "flow")
    expect(within(flow).getByText("4,127")).toBeInTheDocument()
    expect(within(flow).getByText("63")).toBeInTheDocument()

    const spool = cardOf(container, "spool")
    expect(within(spool).getByText("normal")).toBeInTheDocument()
    expect(within(spool).getByText("12 段")).toBeInTheDocument()
    expect(within(spool).getByText(/3 条 · 192 KiB/)).toBeInTheDocument()

    const zeek = cardOf(container, "zeek")
    expect(within(zeek).getByText("available")).toBeInTheDocument()
    expect(within(zeek).getByText("zeek-out → zeek-in")).toBeInTheDocument()
    expect(within(zeek).getByText("3")).toBeInTheDocument()

    const connector = cardOf(container, "connector")
    expect(within(connector).getAllByText("A").length).toBeGreaterThan(0)
    expect(within(connector).getByText("fresh")).toBeInTheDocument()
    expect(within(connector).getByText("7 / 12,345")).toBeInTheDocument()

    const kafka = cardOf(container, "kafka")
    expect(within(kafka).getByText("available")).toBeInTheDocument()
    expect(within(kafka).getByText("running")).toBeInTheDocument()
    expect(
      within(kafka).getByText("connector_control_state")
    ).toBeInTheDocument()

    const suricata = cardOf(container, "suricata")
    expect(within(suricata).getByText("active")).toBeInTheDocument()
    expect(within(suricata).getByText("已启用")).toBeInTheDocument()
    expect(within(suricata).getByText("未观测")).toBeInTheDocument()
  })

  it("探针离线后保留上次成功的业务/模块/统计，并标记数据过期", async () => {
    let calls = 0
    const good = overviewFixture({ generated_at_ms: 1_766_000_000_000 })
    const offline = offlineOverviewFixture(1_766_000_060_000)
    const { container } = renderOverview(() => {
      calls += 1
      return { body: calls === 1 ? good : offline }
    })

    expect(await screen.findByText("业务 运行中")).toBeInTheDocument()
    const capture = cardOf(container, "capture")
    expect(within(capture).getByText("12,884,901")).toBeInTheDocument()

    await userEvent.setup().click(screen.getByRole("button", { name: "刷新" }))

    // 第二次响应 probe.available=false：数据不清空，改为“离线快照 + 过期时间”。
    expect(
      await screen.findByText("探针离线，展示上次成功数据")
    ).toBeInTheDocument()
    expect(screen.getByText(/数据过期/)).toBeInTheDocument()
    // 只匹配离线 Alert 里的“生成于”，不要撞上采样器卡片的“页面生成于 …”。
    expect(screen.getByText(/数据过期 · 生成于/)).toBeInTheDocument()
    expect(screen.getByText("离线（快照）")).toBeInTheDocument()
    // 上次成功的业务态、模块卡、统计都还在。
    expect(screen.getByText("业务 运行中")).toBeInTheDocument()
    expect(
      within(cardOf(container, "capture")).getByText("12,884,901")
    ).toBeInTheDocument()
    expect(
      within(cardOf(container, "capture")).getByText("eth1")
    ).toBeInTheDocument()
    expect(screen.getAllByText("12,884,901").length).toBeGreaterThan(1)
  })

  it("没有上次成功数据时离线走空态 Alert（不伪造业务/模块）", async () => {
    renderOverview({ body: offlineOverviewFixture() })

    expect(await screen.findByText("探针 API 不可达")).toBeInTheDocument()
    expect(screen.getByText("探针不可达")).toBeInTheDocument()
    // 从未成功过：没有业务徽标，模块区显示空态。
    expect(screen.queryByText(/^业务 /)).not.toBeInTheDocument()
    expect(screen.getByText("暂无模块健康数据")).toBeInTheDocument()
  })

  it("v1.4 旧 payload（无 business/modules）不猜业务态，模块区给空态", async () => {
    renderOverview({ body: overviewFixture({ v15: false }) })

    expect(await screen.findByText("v1.1.2-old")).toBeInTheDocument()
    expect(screen.queryByText(/^业务 /)).not.toBeInTheDocument()
    expect(screen.getByText("暂无模块健康数据")).toBeInTheDocument()
  })

  it("用上次成功响应的 generated_at_ms 作为 since_ms，cached 响应不换基准", async () => {
    const first = overviewFixture({ generated_at_ms: 1_766_000_000_000 })
    const cachedResponse = overviewFixture({
      generated_at_ms: 1_766_000_009_999,
      cached: true,
    })
    const third = overviewFixture({ generated_at_ms: 1_766_000_020_000 })
    let calls = 0
    const { fetchMock } = renderOverview(() => {
      calls += 1
      if (calls === 1) {
        return { body: first }
      }
      if (calls === 2) {
        return { body: cachedResponse }
      }
      return { body: third }
    })

    await screen.findByText("业务 运行中")
    // 只看 /overview 的请求：刷新同时会让 /stats/history 重新取数。
    const requestedUrls = () =>
      fetchMock.mock.calls
        .map(([input]) => String(input))
        .filter((url) => url.startsWith("/api/ui/v1/overview"))

    // 首屏没有基准，不带 since_ms。
    expect(requestedUrls()[0]).toBe("/api/ui/v1/overview")

    const user = userEvent.setup()
    await user.click(screen.getByRole("button", { name: "刷新" }))
    expect(await screen.findByText("缓存")).toBeInTheDocument()
    await waitFor(() => expect(requestedUrls()).toHaveLength(2))
    expect(requestedUrls()[1]).toBe(
      "/api/ui/v1/overview?since_ms=1766000000000"
    )

    // 第二次是 cached=true（generated_at_ms 不同也不采信），基准必须仍是 T1。
    await user.click(screen.getByRole("button", { name: "刷新" }))
    await waitFor(() => expect(requestedUrls()).toHaveLength(3))
    expect(requestedUrls()[2]).toBe(
      "/api/ui/v1/overview?since_ms=1766000000000"
    )
    // 非缓存响应会把基准推进到新的 generated_at_ms，缓存徽标随之消失。
    await waitFor(() =>
      expect(screen.queryByText("缓存")).not.toBeInTheDocument()
    )
    expect(screen.getByText("业务 运行中")).toBeInTheDocument()
  })

  it("采样历史请求失败时显示错误与重试，而不是“暂无采样”", async () => {
    // W27 P2 #6：以前 `data?.samples ?? []` 把失败吞成空态。
    let calls = 0
    mockFetch({
      "/api/ui/v1/overview": { body: overviewFixture() },
      "/api/ui/v1/stats/history": () => {
        calls += 1
        // useHistoryQuery 带 retry: 1：首次 + 一次重试都失败。
        if (calls <= 2) {
          return {
            status: 502,
            body: {
              error: { code: "upstream_error", message: "sampler 不可用" },
            },
          }
        }
        return { body: historyFixture() }
      },
    })

    renderWithProviders(<OverviewPage />)

    expect(
      await screen.findByText("采样趋势加载失败", {}, { timeout: 4000 })
    ).toBeInTheDocument()
    expect(screen.getByText(/sampler 不可用/)).toBeInTheDocument()
    expect(screen.queryByText("暂无采样")).not.toBeInTheDocument()

    await userEvent.setup().click(screen.getByRole("button", { name: "重试" }))
    await waitFor(
      () => expect(document.querySelector("[data-chart]")).not.toBeNull(),
      { timeout: 4000 }
    )
    expect(screen.queryByText("采样趋势加载失败")).not.toBeInTheDocument()
  })

  it("采样历史刷新失败时保留旧曲线并标注过期", async () => {
    let calls = 0
    mockFetch({
      "/api/ui/v1/overview": { body: overviewFixture() },
      "/api/ui/v1/stats/history": () => {
        calls += 1
        return calls === 1
          ? { body: historyFixture() }
          : {
              status: 502,
              body: {
                error: { code: "upstream_error", message: "sampler 不可用" },
              },
            }
      },
    })

    renderWithProviders(<OverviewPage />)
    await screen.findByText("业务 运行中")
    await waitFor(() =>
      expect(document.querySelector("[data-chart]")).not.toBeNull()
    )

    await userEvent.setup().click(screen.getByRole("button", { name: "刷新" }))

    expect(
      await screen.findByText("采样趋势可能已过期", {}, { timeout: 4000 })
    ).toBeInTheDocument()
    expect(screen.getByText(/上一次成功的数据/)).toBeInTheDocument()
    // 旧数据继续展示，而不是被清空成“暂无采样”。
    expect(document.querySelector("[data-chart]")).not.toBeNull()
    expect(screen.queryByText("暂无采样")).not.toBeInTheDocument()
  })

  // W32：`sampled=true` 的序列是等距子集，必须在趋势图标题旁标出 stride，
  // 否则用户会把抽稀后的 `count` 当成窗口里的真实条数（QA P1）。
  it("history.sampled=true 时在标题旁标出「已抽样 stride=N」", async () => {
    mockFetch({
      "/api/ui/v1/overview": { body: overviewFixture() },
      "/api/ui/v1/stats/history": {
        body: historyFixture({ sampled: true, stride: 12 }),
      },
    })

    renderWithProviders(<OverviewPage />)

    expect(await screen.findByText("已抽样 stride=12")).toBeInTheDocument()
    // 标记与标题同卡片，而不是落到别的统计卡里。
    const rateCard = screen.getByText("抓包速率").closest("[data-slot=card]")
    expect(rateCard).not.toBeNull()
    expect(
      within(rateCard as HTMLElement).getByText("已抽样 stride=12")
    ).toBeInTheDocument()
  })

  it("未抽样时不渲染抽样标记", async () => {
    mockFetch({
      "/api/ui/v1/overview": { body: overviewFixture() },
      "/api/ui/v1/stats/history": { body: historyFixture() },
    })

    renderWithProviders(<OverviewPage />)

    // 等曲线真正画出来再断言“没有标记”，避免把加载期当未抽样。
    await waitFor(() =>
      expect(document.querySelector("[data-chart]")).not.toBeNull()
    )
    expect(screen.queryByText(/已抽样/)).not.toBeInTheDocument()
  })
})

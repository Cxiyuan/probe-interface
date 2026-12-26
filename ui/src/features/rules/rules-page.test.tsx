import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it } from "vitest"

import { RulesPage } from "@/features/rules/rules-page"
import { mockFetch } from "@/test/fetch-mock"
import { renderWithProviders } from "@/test/render"

describe("RulesPage", () => {
  it("没有规则时展示空态，而不是渲染空表格", async () => {
    mockFetch({
      "/api/ui/v1/rules": { body: { rules: [], count: 0 } },
    })

    renderWithProviders(<RulesPage />, { route: "/rules" })

    expect(await screen.findByText("没有匹配的规则")).toBeInTheDocument()
    expect(screen.getByText(/共\s*0 条/)).toBeInTheDocument()
    expect(screen.queryByRole("table")).not.toBeInTheDocument()
  })

  it("有规则时按行渲染并标出协议与数量", async () => {
    mockFetch({
      "/api/ui/v1/rules": {
        body: {
          rules: [
            {
              id: 1,
              src_ip: "any",
              dst_ip: "198.51.100.10",
              dst_port: 443,
              proto: "tcp",
            },
          ],
          count: 1,
        },
      },
    })

    renderWithProviders(<RulesPage />, { route: "/rules" })

    expect(await screen.findByText("198.51.100.10")).toBeInTheDocument()
    expect(screen.getByText(/共\s*1 条/)).toBeInTheDocument()
    expect(screen.getAllByRole("row")).toHaveLength(2) // 表头 + 1 行
    expect(screen.getByRole("button", { name: "删除规则 1" })).toBeInTheDocument()
  })

  it("编辑 proto=any 的规则时下拉保留“任意”，保存仍提交 any", async () => {
    // W27 P1 #1 回归：以前表单初始值把 any 当成 tcp，编辑“不限制协议”的规则
    // 一保存就静默变成 TCP。这里同时锁住表单初始值与提交体。
    const rule = {
      id: 7,
      src_ip: "any",
      dst_ip: "198.51.100.10",
      dst_port: "any",
      proto: "any",
    }
    const fetchMock = mockFetch({
      "/api/ui/v1/rules": { body: { rules: [rule], count: 1 } },
      "/api/ui/v1/rules/7": (_path, init) =>
        init?.method === "PUT"
          ? { body: { rule } }
          : {
              status: 404,
              body: { error: { code: "not_found", message: "未知端点" } },
            },
    })

    renderWithProviders(<RulesPage />, { route: "/rules" })
    const user = userEvent.setup()

    await user.click(await screen.findByRole("button", { name: "编辑规则 7" }))
    const dialog = await screen.findByRole("dialog")

    // 下拉初始值就是 any（“任意”），而不是 TCP。
    expect(within(dialog).getByRole("combobox")).toHaveTextContent(/任意|any/)

    await user.click(within(dialog).getByRole("button", { name: "保存修改" }))

    await waitFor(() => {
      const put = fetchMock.mock.calls.find(([, init]) => init?.method === "PUT")
      expect(put).toBeDefined()
      expect(JSON.parse(String(put?.[1]?.body))).toMatchObject({
        proto: "any",
        dst_port: "any",
      })
    })
  })

  // W32：`dry_run=true` 时 BFF 只做形状校验、不调 probe，结果文案不能说成
  // “通过校验”，否则用户会以为试运行通过就等于正式导入能成功。
  it("试运行结果标为形状校验，不暗示 probe 语义通过", async () => {
    const fetchMock = mockFetch({
      "/api/ui/v1/rules": { body: { rules: [], count: 0 } },
      "/api/ui/v1/rules/import": {
        body: {
          dry_run: true,
          count: 2,
          validation: "shape_only",
          results: [
            { index: 0, ok: true, shape_ok: true },
            { index: 1, ok: true, shape_ok: true },
          ],
        },
      },
    })

    renderWithProviders(<RulesPage />, { route: "/rules" })
    const user = userEvent.setup()

    await user.click(await screen.findByRole("button", { name: "导入" }))
    const dialog = await screen.findByRole("dialog")
    fireEvent.change(within(dialog).getByLabelText("规则 JSON"), {
      target: {
        value: JSON.stringify({ schema: "probe.rules/v1", rules: [{}, {}] }),
      },
    })

    await user.click(within(dialog).getByRole("button", { name: "试运行" }))

    const note = await within(dialog).findByText(
      "2 条形状校验通过（probe 语义未校验）"
    )
    expect(note).toHaveAttribute("data-validation", "shape_only")
    // 旧文案“N 条通过校验”不能再出现（它是无保留的承诺）。
    expect(within(dialog).queryByText(/条通过校验/)).not.toBeInTheDocument()
    // 请求体不变：仍然是 dry_run=true。
    const post = fetchMock.mock.calls.find(
      ([, init]) => init?.method === "POST"
    )
    expect(JSON.parse(String(post?.[1]?.body))).toMatchObject({ dry_run: true })
  })

  it("响应缺 validation（旧 BFF/mock）时用同一句保守文案", async () => {
    mockFetch({
      "/api/ui/v1/rules": { body: { rules: [], count: 0 } },
      "/api/ui/v1/rules/import": {
        // 没有 validation/shape_ok：宁可少承诺，也不能让文案升级成语义校验。
        body: {
          dry_run: true,
          count: 1,
          results: [{ index: 0, ok: true }],
        },
      },
    })

    renderWithProviders(<RulesPage />, { route: "/rules" })
    const user = userEvent.setup()

    await user.click(await screen.findByRole("button", { name: "导入" }))
    const dialog = await screen.findByRole("dialog")
    fireEvent.change(within(dialog).getByLabelText("规则 JSON"), {
      target: { value: JSON.stringify({ rules: [{}] }) },
    })

    await user.click(within(dialog).getByRole("button", { name: "试运行" }))

    const note = await within(dialog).findByText(
      "1 条形状校验通过（probe 语义未校验）"
    )
    expect(note).toHaveAttribute("data-validation", "unknown")
  })
})

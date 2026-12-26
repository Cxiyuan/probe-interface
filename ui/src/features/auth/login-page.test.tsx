import { screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { Route, Routes } from "react-router"
import { describe, expect, it } from "vitest"

import type { SessionResponse } from "@/api/types"
import { LoginPage } from "@/features/auth/login-page"
import { mockFetch } from "@/test/fetch-mock"
import { anonymousSession } from "@/test/fixtures"
import { renderWithProviders } from "@/test/render"

describe("LoginPage", () => {
  const loggedInSession: SessionResponse = {
    authenticated: true,
    username: "admin",
    csrf_token: "csrf-after-login",
    expires_at: Math.floor(Date.now() / 1000) + 3600,
    phase: "P0",
  }

  it("渲染管理员登录表单，口令字段是必填的密码输入", async () => {
    mockFetch({ "/api/ui/v1/auth/session": { body: anonymousSession } })

    renderWithProviders(<LoginPage />, { route: "/login" })

    // CardTitle 渲染的是 div，不是 heading；按文本断言更贴近实际 DOM。
    expect(await screen.findByText("管理员登录")).toBeInTheDocument()

    const password = screen.getByLabelText("口令")
    expect(password).toHaveAttribute("type", "password")
    expect(password).toHaveAttribute("required")
    expect(screen.getByRole("button", { name: "登录" })).toBeEnabled()
  })

  it("口令被拒绝时展示错误提示，而不是跳转", async () => {
    const fetchMock = mockFetch({
      "/api/ui/v1/auth/session": { body: anonymousSession },
      "/api/ui/v1/auth/login": {
        status: 401,
        body: {
          error: { code: "invalid_credentials", message: "口令不正确" },
        },
      },
    })

    renderWithProviders(<LoginPage />, { route: "/login" })
    await screen.findByText("管理员登录")

    const user = userEvent.setup()
    await user.type(screen.getByLabelText("口令"), "bad-password")
    await user.click(screen.getByRole("button", { name: "登录" }))

    expect(await screen.findByText("口令不正确")).toBeInTheDocument()
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/ui/v1/auth/login",
      expect.objectContaining({ method: "POST" })
    )
    expect(screen.getByLabelText("口令")).toHaveAttribute(
      "aria-invalid",
      "true"
    )
  })

  it("登录成功后回到全局 401 写入的 ?from= 路径", async () => {
    mockFetch({
      "/api/ui/v1/auth/session": { body: anonymousSession },
      "/api/ui/v1/auth/login": { body: loggedInSession },
    })

    renderWithProviders(
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/rules" element={<p>规则页</p>} />
      </Routes>,
      { route: "/login?from=%2Frules%3Flimit%3D10" }
    )
    await screen.findByText("管理员登录")

    const user = userEvent.setup()
    await user.type(screen.getByLabelText("口令"), "probe-admin-2026")
    await user.click(screen.getByRole("button", { name: "登录" }))

    // `from` 带查询串也要原样回跳；外链/login 自身在 safeRedirectPath 里被丢弃。
    expect(await screen.findByText("规则页")).toBeInTheDocument()
  })
})

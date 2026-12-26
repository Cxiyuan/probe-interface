import { useMutation } from "@tanstack/react-query"
import { screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { Route, Routes, useLocation } from "react-router"
import { describe, expect, it } from "vitest"

import { apiFetch, getCsrfToken, setCsrfToken } from "@/api/client"
import { sessionQueryKey } from "@/api/session"
import { UnauthorizedBridge } from "@/components/unauthorized-bridge"
import { anonymousSession } from "@/test/fixtures"
import { mockFetch } from "@/test/fetch-mock"
import { renderWithProviders } from "@/test/render"

const expiredSession = {
  status: 401,
  body: { error: { code: "unauthorized", message: "会话已失效" } },
}

function ExpiredTrigger() {
  const mutation = useMutation({
    mutationFn: () => apiFetch<unknown>("/rules"),
  })
  return (
    <>
      <button onClick={() => mutation.mutate()}>触发 401</button>
      {mutation.isError ? <p>请求已失败</p> : null}
    </>
  )
}

function LocationLabel() {
  const location = useLocation()
  return <p data-testid="location">{`${location.pathname}${location.search}`}</p>
}

describe("UnauthorizedBridge", () => {
  it("401 时清 CSRF/session 缓存并带 from 跳登录页", async () => {
    mockFetch({ "/api/ui/v1/rules": expiredSession })
    setCsrfToken("csrf-before-401")
    const { queryClient } = renderWithProviders(
      <>
        <UnauthorizedBridge />
        <Routes>
          <Route
            path="/rules"
            element={
              <>
                <ExpiredTrigger />
                <LocationLabel />
              </>
            }
          />
          <Route
            path="/login"
            element={
              <>
                <p>管理员登录</p>
                <LocationLabel />
              </>
            }
          />
        </Routes>
      </>,
      { route: "/rules?limit=10" }
    )
    queryClient.setQueryData(sessionQueryKey, anonymousSession)

    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: "触发 401" }))

    expect(await screen.findByText("管理员登录")).toBeInTheDocument()
    expect(screen.getByTestId("location")).toHaveTextContent(
      "/login?from=%2Frules%3Flimit%3D10"
    )
    expect(getCsrfToken()).toBeNull()
    expect(queryClient.getQueryData(sessionQueryKey)).toBeUndefined()
  })

  it("已经在登录页时不再跳转（避免重定向循环）", async () => {
    mockFetch({ "/api/ui/v1/rules": expiredSession })
    renderWithProviders(
      <>
        <UnauthorizedBridge />
        <ExpiredTrigger />
        <LocationLabel />
      </>,
      { route: "/login" }
    )

    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: "触发 401" }))

    expect(await screen.findByText("请求已失败")).toBeInTheDocument()
    expect(screen.getByTestId("location").textContent).toBe("/login")
  })
})

import { afterEach, describe, expect, it } from "vitest"

import {
  ApiError,
  apiFetch,
  getCsrfToken,
  setCsrfToken,
  setUnauthorizedHandler,
} from "@/api/client"
import type { UnauthorizedInfo } from "@/api/client"
import { mockFetch } from "@/test/fetch-mock"

/** 断言 promise 以 ApiError 拒绝，并把错误实例交给调用方继续检查。 */
async function captureError(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise
  } catch (error) {
    if (error instanceof ApiError) {
      return error
    }
    throw error
  }
  throw new Error("期望 apiFetch 抛 ApiError，但请求成功了")
}

/**
 * W27 P1 #5：2xx 不再把「空正文 / 非 JSON」静默解析成 null。
 * 只有显式声明 `emptyBody` 的端点才允许 null，其余一律
 * `ApiError(502, "invalid_response")`，让页面的 pending/error/empty 分得开。
 */
describe("apiFetch 的 2xx 响应校验", () => {
  it("正常 JSON 响应原样返回", async () => {
    mockFetch({
      "/api/ui/v1/healthz": { body: { status: "ok", version: "test" } },
    })

    await expect(apiFetch("/healthz")).resolves.toEqual({
      status: "ok",
      version: "test",
    })
  })

  it("空正文的 2xx 抛 502 invalid_response，而不是回 null", async () => {
    mockFetch({ "/api/ui/v1/healthz": {} })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(502)
    expect(error.code).toBe("invalid_response")
    expect(error.message).toContain("空正文")
  })

  it("Content-Type 不是 JSON 的 2xx 抛 502 invalid_response", async () => {
    mockFetch({
      "/api/ui/v1/healthz": {
        rawBody: "<html><body>bad gateway</body></html>",
        contentType: "text/html",
      },
    })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(502)
    expect(error.code).toBe("invalid_response")
    expect(error.message).toContain("text/html")
  })

  it("Content-Type 缺失的 2xx 也算契约漂移", async () => {
    mockFetch({
      "/api/ui/v1/healthz": { rawBody: '{"status":"ok"}', contentType: null },
    })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(502)
    expect(error.code).toBe("invalid_response")
    expect(error.message).toContain("缺失")
  })

  it("JSON Content-Type 但正文畸形时抛 502 invalid_response", async () => {
    mockFetch({
      "/api/ui/v1/healthz": { rawBody: '{"status":', contentType: "application/json" },
    })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(502)
    expect(error.code).toBe("invalid_response")
  })

  it("只有显式声明 emptyBody 的端点才允许返回 null", async () => {
    mockFetch({ "/api/ui/v1/healthz": { status: 204 } })

    await expect(
      apiFetch("/healthz", { emptyBody: true })
    ).resolves.toBeNull()
  })

  it("非 JSON 的错误响应仍按 HTTP 状态抛 http_error（错误封套保持宽松）", async () => {
    mockFetch({
      "/api/ui/v1/healthz": {
        status: 502,
        rawBody: "upstream connect error",
        contentType: "text/plain",
      },
    })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(502)
    expect(error.code).toBe("http_error")
    expect(error.message).toBe("HTTP 502")
  })

  it("JSON 错误封套仍按 error.code/detail 透出", async () => {
    mockFetch({
      "/api/ui/v1/healthz": {
        status: 409,
        body: {
          error: {
            code: "helper_error",
            message: "another apply is running",
            detail: { helper_code: "apply_busy" },
          },
        },
      },
    })

    const error = await captureError(apiFetch("/healthz"))
    expect(error.status).toBe(409)
    expect(error.code).toBe("helper_error")
    expect(error.detail).toEqual({ helper_code: "apply_busy" })
  })
})

const expiredSession = {
  status: 401,
  body: { error: { code: "unauthorized", message: "会话已失效" } },
}

afterEach(() => {
  // 模块级状态（handler/CSRF/“已通知”标记）不能串到下一个用例。
  setUnauthorizedHandler(null)
  setCsrfToken(null)
})

/**
 * 全局 401：`apiFetch` 只负责通知“会话失效”，清理与跳转由 Router 内的
 * `UnauthorizedBridge` 完成；调用方仍然拿到 ApiError 用于就地展示。
 */
describe("apiFetch 的全局 401 处理", () => {
  it("401 触发一次全局处理，同时照常把 ApiError 抛给调用方", async () => {
    const seen: UnauthorizedInfo[] = []
    setUnauthorizedHandler((info) => seen.push(info))
    mockFetch({ "/api/ui/v1/rules": expiredSession })

    const error = await captureError(apiFetch("/rules"))
    expect(error.status).toBe(401)
    expect(error.code).toBe("unauthorized")
    // 并发/重试的第二个 401 不应该再 navigate 一次。
    await expect(apiFetch("/rules")).rejects.toBeInstanceOf(ApiError)

    expect(seen).toEqual([{ path: "/rules", code: "unauthorized" }])
  })

  it("重新拿到 CSRF（登录成功）后，下一次 401 会重新触发", async () => {
    const seen: UnauthorizedInfo[] = []
    setUnauthorizedHandler((info) => seen.push(info))
    mockFetch({ "/api/ui/v1/config": expiredSession })

    await expect(apiFetch("/config")).rejects.toBeInstanceOf(ApiError)
    // 处理器清掉 CSRF；登录成功后再写入非空 token，视为新的会话周期。
    setCsrfToken(null)
    setCsrfToken("csrf-after-login")
    await expect(apiFetch("/config")).rejects.toBeInstanceOf(ApiError)

    expect(seen).toHaveLength(2)
  })

  it("登录/初始化端点的 401 是凭据错误，不触发全局处理", async () => {
    const seen: UnauthorizedInfo[] = []
    setUnauthorizedHandler((info) => seen.push(info))
    mockFetch({
      "/api/ui/v1/auth/login": {
        status: 401,
        body: {
          error: { code: "invalid_credentials", message: "口令不正确" },
        },
      },
      "/api/ui/v1/auth/bootstrap": {
        status: 401,
        body: { error: { code: "invalid_bootstrap", message: "token 无效" } },
      },
    })

    await expect(apiFetch("/auth/login")).rejects.toBeInstanceOf(ApiError)
    await expect(apiFetch("/auth/bootstrap")).rejects.toBeInstanceOf(ApiError)

    expect(seen).toHaveLength(0)
  })

  it("非 401 错误不触发全局处理", async () => {
    const seen: UnauthorizedInfo[] = []
    setUnauthorizedHandler((info) => seen.push(info))
    mockFetch({
      "/api/ui/v1/config/validate": {
        status: 422,
        body: { error: { code: "config_invalid", message: "配置校验未通过" } },
      },
    })

    await expect(apiFetch("/config/validate")).rejects.toBeInstanceOf(ApiError)

    expect(seen).toHaveLength(0)
  })

  it("没有注册 handler 时 401 只抛 ApiError", async () => {
    mockFetch({ "/api/ui/v1/rules": expiredSession })

    await expect(apiFetch("/rules")).rejects.toMatchObject({ status: 401 })
    expect(getCsrfToken()).toBeNull()
  })

  it("handler 被注销后不再触发", async () => {
    const seen: UnauthorizedInfo[] = []
    setUnauthorizedHandler((info) => seen.push(info))
    setUnauthorizedHandler(null)
    mockFetch({ "/api/ui/v1/rules": expiredSession })

    await expect(apiFetch("/rules")).rejects.toBeInstanceOf(ApiError)

    expect(seen).toHaveLength(0)
  })
})

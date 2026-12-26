import { API_PREFIX } from "./contract"
import type { ApiPathArg } from "./contract"
import type { ApiErrorEnvelope } from "./types"

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly detail?: unknown

  constructor(status: number, code: string, message: string, detail?: unknown) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.code = code
    this.detail = detail
  }
}

let csrfToken: string | null = null

/** 一次 401 的上下文：调用方/全局处理器都需要知道是哪个请求失效了。 */
export interface UnauthorizedInfo {
  /** 触发 401 的相对路径（含查询串，例如 `/rules?limit=10`）。 */
  path: string
  /** BFF 错误封套里的 code；没有封套时是 `http_error`。 */
  code: string
}

export type UnauthorizedHandler = (info: UnauthorizedInfo) => void

let unauthorizedHandler: UnauthorizedHandler | null = null
// 并发请求可能同时收到 401：只通知一次，避免重复 navigate/重定向循环。
let unauthorizedNotified = false

/**
 * 注册全局 401 处理。必须在 Router 内注册（需要 `useNavigate`），见
 * `components/unauthorized-bridge.tsx`。注册新 handler 视为开启新的会话周期，
 * 会重置“已通知”状态；传 null 注销。
 */
export function setUnauthorizedHandler(
  handler: UnauthorizedHandler | null
): void {
  unauthorizedHandler = handler
  unauthorizedNotified = false
}

/**
 * 登录/初始化端点用 401 表达“凭据错误”，这是调用方要就地展示的业务错误，
 * 不是会话失效；交给全局处理器会导致登录页来回跳转。
 */
const UNAUTHORIZED_EXEMPT_PATHS = ["/auth/login", "/auth/bootstrap"] as const

function isUnauthorizedExempt(path: string): boolean {
  // 路径可能带查询串（目前 auth 端点没有），按 pathname 比较。
  const pathname = path.split("?")[0]
  return UNAUTHORIZED_EXEMPT_PATHS.some(
    (exempt) => pathname === exempt || pathname.startsWith(`${exempt}/`)
  )
}

function notifyUnauthorized(path: string, code: string): void {
  if (unauthorizedHandler === null || unauthorizedNotified) {
    return
  }
  if (isUnauthorizedExempt(path)) {
    return
  }
  unauthorizedNotified = true
  unauthorizedHandler({ path, code })
}

export function setCsrfToken(token: string | null): void {
  csrfToken = token
  // 重新拿到会话（登录/初始化/刷新 session）后，下一次 401 必须能再次触发跳转。
  if (token !== null) {
    unauthorizedNotified = false
  }
}

export function getCsrfToken(): string | null {
  return csrfToken
}

type ApiMethod = "GET" | "POST" | "PUT" | "DELETE"

interface ApiOptions {
  method?: ApiMethod
  body?: unknown
  signal?: AbortSignal
  /**
   * 已知会返回空正文（204 / 空 200）的端点必须显式声明；未声明时空正文按
   * `invalid_response` 处理，避免把 BFF/网关的故障静默当成 `null`。
   */
  emptyBody?: boolean
}

/** `application/json` 与 `application/xxx+json`（BFF 会带 `; charset=utf-8`）。 */
const JSON_CONTENT_TYPE = /^application\/(?:[\w.-]+\+)?json\b/i

function isJsonContentType(value: string | null): boolean {
  return value !== null && JSON_CONTENT_TYPE.test(value.trim())
}

function invalidResponse(message: string): ApiError {
  return new ApiError(502, "invalid_response", message)
}

/** 错误封套的宽松解析：网关可能回 HTML/空正文，此时退化成 `http_error`。 */
function parseErrorPayload(text: string): unknown {
  if (!text.trim()) {
    return null
  }
  try {
    return JSON.parse(text) as unknown
  } catch {
    return null
  }
}

/**
 * 2xx 的正文必须是非空 JSON：空正文只有端点显式声明 `emptyBody` 才允许回 null，
 * `Content-Type` 不是 JSON 或解析失败一律抛 `ApiError(502, "invalid_response")`。
 * 之前这里把两种失败都解析成 null，页面会把“BFF 挂了/回错东西”当成“没有数据”。
 */
function parseSuccessPayload(
  path: string,
  response: Response,
  text: string,
  emptyBody: boolean
): unknown {
  if (!text.trim()) {
    if (emptyBody) {
      return null
    }
    throw invalidResponse(
      `BFF 返回了空正文（${path} · HTTP ${response.status}），期望 JSON`
    )
  }
  const contentType = response.headers.get("Content-Type")
  if (!isJsonContentType(contentType)) {
    throw invalidResponse(
      `BFF 返回了非 JSON 响应（${path} · Content-Type: ${
        contentType ?? "缺失"
      }）`
    )
  }
  try {
    return JSON.parse(text) as unknown
  } catch {
    throw invalidResponse(`BFF 返回的 JSON 无法解析（${path}）`)
  }
}

/**
 * 唯一出口：路径必须来自生成契约（`ApiPath`），端点改名/删除会在这里编译失败。
 * Cookie、CSRF、错误封套的运行时行为保持不变；2xx 额外校验 Content-Type 与 JSON 正文
 * （见 `parseSuccessPayload`）。
 */
export async function apiFetch<T>(
  path: ApiPathArg,
  options: ApiOptions = {}
): Promise<T> {
  const { method = "GET", body, signal, emptyBody = false } = options
  const headers: Record<string, string> = { Accept: "application/json" }

  if (body !== undefined) {
    headers["Content-Type"] = "application/json"
  }
  if (method !== "GET" && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken
  }

  const response = await fetch(`${API_PREFIX}${path}`, {
    method,
    headers,
    credentials: "include",
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  })

  const text = await response.text()

  if (!response.ok) {
    const envelope = parseErrorPayload(
      text
    ) as Partial<ApiErrorEnvelope> | null
    const error = envelope?.error
    const code = error?.code ?? "http_error"
    // 会话失效统一交给全局处理器（清 CSRF/session 缓存 + 回登录页），调用方仍会
    // 收到 ApiError 用于就地展示；登录/初始化端点的 401 在 notify 里被豁免。
    if (response.status === 401) {
      notifyUnauthorized(path, code)
    }
    throw new ApiError(
      response.status,
      code,
      error?.message ?? `HTTP ${response.status}`,
      error?.detail
    )
  }

  return parseSuccessPayload(path, response, text, emptyBody) as T
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message
  }
  if (error instanceof Error) {
    return error.message
  }
  return "未知错误"
}

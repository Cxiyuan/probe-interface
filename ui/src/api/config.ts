import { useQuery } from "@tanstack/react-query"

import { ApiError, apiFetch, errorMessage } from "./client"
import type {
  ConfigApplyInput,
  ConfigApplyResult,
  ConfigDraft,
  ConfigDraftInput,
  ConfigRevision,
  ConfigRevisionsResponse,
  ConfigRollbackInput,
  ConfigRollbackResult,
  ConfigValidateInput,
  ConfigValidationResult,
  EffectiveConfigResponse,
  RestartResponse,
} from "./types"
import { formatIso, formatTime } from "@/lib/format"

// 与 BFF 的草稿上限保持一致：48 KiB（字节数按 UTF-8 计算，不是字符数）。
export const MAX_DRAFT_BYTES = 48 * 1024

/**
 * probe 的 `GET /api/v1/config/effective` 把 `api.token` 脱敏成这个占位符。
 * 把它原样存回/校验/应用就是用占位符覆盖真实 token。
 */
export const REDACTED_TOKEN = "<redacted>"

/**
 * 正文里出现 `api.token === "<redacted>"` 就说明它来自脱敏的有效配置（或升级前
 * 存下的草稿）。BFF 在保存/校验/应用三条路径上都会 400 `invalid_draft`，UI 先拦。
 */
export function hasRedactedToken(content: string | null): boolean {
  if (content === null || content.trim() === "") {
    return false
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(content) as unknown
  } catch {
    return false
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return false
  }
  const api = (parsed as Record<string, unknown>).api
  if (api === null || typeof api !== "object" || Array.isArray(api)) {
    return false
  }
  return (api as Record<string, unknown>).token === REDACTED_TOKEN
}

export const configQueryKey = ["config"] as const
export const effectiveConfigQueryKey = ["config", "effective"] as const
export const configDraftQueryKey = ["config", "draft"] as const
export const configRevisionsQueryKey = ["config", "revisions"] as const

export function useEffectiveConfigQuery() {
  return useQuery({
    queryKey: effectiveConfigQueryKey,
    queryFn: () => apiFetch<EffectiveConfigResponse>("/config"),
    retry: 1,
  })
}

/**
 * 最新草稿。`204`/`404 draft_not_found` 都是正常态（还没有草稿），
 * 统一归一成 null，避免页面把“无草稿”当成请求失败。
 */
export function useConfigDraftQuery() {
  return useQuery({
    queryKey: configDraftQueryKey,
    queryFn: async (): Promise<ConfigDraft | null> => {
      try {
        return await apiFetch<ConfigDraft>("/config/draft")
      } catch (error) {
        // 只有「BFF 明确回 404 draft_not_found」才是正常态（还没有草稿）。
        // 网络错误/5xx/其它 404 必须往上抛，页面不能拿有效配置顶替草稿。
        if (
          error instanceof ApiError &&
          error.status === 404 &&
          error.code === "draft_not_found"
        ) {
          return null
        }
        throw error
      }
    },
    retry: false,
  })
}

export function useConfigRevisionsQuery() {
  return useQuery({
    queryKey: configRevisionsQueryKey,
    queryFn: () => apiFetch<ConfigRevisionsResponse>("/config/revisions"),
    retry: 1,
  })
}

export function saveConfigDraft(content: string): Promise<ConfigDraft> {
  const body: ConfigDraftInput = { content }
  return apiFetch<ConfigDraft>("/config/draft", {
    method: "PUT",
    body,
  })
}

export function validateConfig(
  body: ConfigValidateInput
): Promise<ConfigValidationResult> {
  return apiFetch<ConfigValidationResult>("/config/validate", {
    method: "POST",
    body,
  })
}

export function applyConfig(
  body: ConfigApplyInput
): Promise<ConfigApplyResult> {
  return apiFetch<ConfigApplyResult>("/config/apply", {
    method: "POST",
    body,
  })
}

export function rollbackConfig(
  revision: string,
  restart: boolean
): Promise<ConfigRollbackResult> {
  const body: ConfigRollbackInput = { restart }
  return apiFetch<ConfigRollbackResult>(
    `/config/revisions/${encodeURIComponent(revision)}/rollback`,
    { method: "POST", body }
  )
}

export function restartProbe(): Promise<RestartResponse> {
  // 契约里 /system/restart 没有请求体；BFF 仍接受空 JSON 对象，保持既有运行时行为。
  return apiFetch<RestartResponse>("/system/restart", {
    method: "POST",
    body: {},
  })
}

/** UTF-8 字节数；BFF 按规范化后的文本计 size，编辑期间先按原文本提示上限。 */
export function draftByteSize(content: string): number {
  return new TextEncoder().encode(content).length
}

export function shortRevision(revision: string | null | undefined): string {
  return revision ? revision.slice(0, 12) : "—"
}

/** Unix 秒与 Unix 毫秒的分界（1e12 ms ≈ 2001-09），只用于 `revisionTime` 的量级判断。 */
const UNIX_MS_THRESHOLD = 1_000_000_000_000

/**
 * 时间格式化：草稿的 `created_at` 是 **Unix 秒**（BFF 用 `int(time.time())` 写入），
 * 历史版本是 ISO 字符串。旧版本/历史数据里出现过毫秒，所以数字分支按量级兼容两种：
 * 小于 `UNIX_MS_THRESHOLD` 的值当作秒、乘 1000，否则原样当毫秒（行为不变）。
 */
export function revisionTime(
  value: string | number | null | undefined
): string {
  if (value === undefined || value === null) {
    return "—"
  }
  if (typeof value === "string") {
    return formatIso(value)
  }
  // 1e12 ms ≈ 2001-09：真实时间戳的秒值远小于它，毫秒值远大于它。
  return formatTime(value < UNIX_MS_THRESHOLD ? value * 1000 : value)
}

function detailRecord(error: ApiError): Record<string, unknown> | null {
  if (!error.detail || typeof error.detail !== "object") {
    return null
  }
  return error.detail as Record<string, unknown>
}

/** helper 的原始错误码；BFF 内部的 `error.code` 可能已被映射过。 */
function helperCode(error: unknown): string | null {
  if (!(error instanceof ApiError)) {
    return null
  }
  const value = detailRecord(error)?.helper_code
  return typeof value === "string" ? value : null
}

/** 契约里校验失败把 probe 的 stderr 尾巴放在 error.detail.stderr_tail。 */
export function configStderrTail(error: unknown): string | null {
  if (!(error instanceof ApiError)) {
    return null
  }
  const value = detailRecord(error)?.stderr_tail
  return typeof value === "string" && value.trim() ? value : null
}

/** 校验/应用失败时优先展示 stderr_tail，没有才退回 error.message。 */
export function configFailureDetail(error: unknown): string {
  return configStderrTail(error) ?? errorMessage(error)
}

/**
 * 配置已落盘但 restart 失败：BFF 在错误封套里带 detail.applied=true。
 * 这不是“完全失败”，页面应显示警告而不是 destructive 失败。
 */
export function appliedButRestartFailed(error: unknown): boolean {
  if (!(error instanceof ApiError)) {
    return false
  }
  return detailRecord(error)?.applied === true
}

export function isHelperUnavailable(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    (error.code === "helper_unavailable" || error.status === 503)
  )
}

export function isHelperUnsupported(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    (error.code === "helper_unsupported" || error.status === 501)
  )
}

export function isRevisionConflict(error: unknown): boolean {
  // 只认这两个信号：以前按 status===409 判断，会把 helper 的 apply_busy
  // （同样映射成 409）误报成“活动版本已变化”。
  return (
    error instanceof ApiError &&
    (error.code === "revision_conflict" ||
      helperCode(error) === "revision_conflict")
  )
}

/**
 * helper 同一时间只允许一个 apply/rollback：BFF 把它映射成
 * `409 helper_error` + `detail.helper_code="apply_busy"`。语义是可重试，
 * 不是版本冲突，页面要给单独的提示。
 */
export function isApplyBusy(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    (error.code === "apply_busy" || helperCode(error) === "apply_busy")
  )
}

/** 历史版本按时间新→旧排列；契约里 `RevisionEntry.created_at` 是 ISO 字符串。 */
export function sortRevisions(
  revisions: ConfigRevision[] | undefined
): ConfigRevision[] {
  if (!revisions) {
    return []
  }
  const milliseconds = (value: string): number => {
    const parsed = Date.parse(value)
    return Number.isNaN(parsed) ? 0 : parsed
  }
  return [...revisions].sort(
    (left, right) =>
      milliseconds(right.created_at) - milliseconds(left.created_at)
  )
}

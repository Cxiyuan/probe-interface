import { useInfiniteQuery } from "@tanstack/react-query"
import { useRef } from "react"

import { apiFetch } from "./client"
import type { AuditCursor, AuditListResponse } from "./types"

/**
 * `GET /audit`（T-43）：BFF 只记**已登记写操作**的留痕，按 `(ts_ms, id)` 倒序。
 *
 * 翻页是逆向游标：上页的 `next_cursor` 原样回传给 `before_ts_ms` + `before_id`
 * （BFF 要求两者同时给）。所以页面用 `useInfiniteQuery` 累积 “更早” 的页，
 * 而不是用 offset —— 审计表持续增长，offset 分页会漏行/重复。
 */

/** BFF 的结果分类：2xx/3xx=ok、401/403=denied、其余 4xx=failed、5xx=error。 */
export type AuditResult = "ok" | "denied" | "failed" | "error"

export const AUDIT_RESULTS: AuditResult[] = ["ok", "denied", "failed", "error"]

/** 时间窗：与 `since_ms` 的换算集中在一处，页面只选标签。 */
export type AuditSince = "15m" | "1h" | "24h" | "all"

export const AUDIT_SINCE_ITEMS: { label: string; value: AuditSince }[] = [
  { label: "最近 15 分钟", value: "15m" },
  { label: "最近 1 小时", value: "1h" },
  { label: "最近 24 小时", value: "24h" },
  { label: "全部时间", value: "all" },
]

const SINCE_MS: Record<Exclude<AuditSince, "all">, number> = {
  "15m": 15 * 60_000,
  "1h": 60 * 60_000,
  "24h": 24 * 60 * 60_000,
}

/** 时间窗 → `since_ms`（`all` 为 null，表示不传这个参数）。 */
export function auditSinceMs(
  since: AuditSince,
  now: number = Date.now()
): number | null {
  return since === "all" ? null : now - SINCE_MS[since]
}

export interface AuditFilters {
  /** BFF 允许 1..500。 */
  limit: number
  /** 精确匹配的 action（BFF 只接受 1..64 字符）；空串表示不过滤。 */
  action: string
  result: AuditResult | ""
  since: AuditSince
}

export const DEFAULT_AUDIT_FILTERS: AuditFilters = {
  limit: 50,
  action: "",
  result: "",
  since: "24h",
}

export const auditQueryKey = ["audit"] as const

/**
 * 筛选身份：查询缓存的 key 与“冻结时间窗”的身份都只看它。
 * `since_ms` 的绝对时间**不进** key —— 时间在走，放进去等于每次渲染都换 key。
 */
export function auditFilterKey(filters: AuditFilters): string {
  return JSON.stringify([
    filters.limit,
    filters.action.trim(),
    filters.result,
    filters.since,
  ])
}

/**
 * 拼查询串。`sinceMs` 是**冻结**的绝对下界（`all` 为 null）：同一个筛选组合下
 * 所有游标页必须复用同一个值，否则翻页时下界跟着 `now` 往前滑，第 2 页会漏掉
 * 第 1 页窗口里已经存在的行。冻结由 `useAuditQuery` 负责，默认值只给单次调用用。
 */
export function buildAuditPath(
  filters: AuditFilters,
  cursor: AuditCursor | null,
  sinceMs: number | null = auditSinceMs(filters.since)
): `/audit?${string}` {
  const params = new URLSearchParams()
  params.set("limit", String(filters.limit))
  const action = filters.action.trim()
  if (action) {
    params.set("action", action)
  }
  if (filters.result) {
    params.set("result", filters.result)
  }
  if (sinceMs !== null) {
    params.set("since_ms", String(sinceMs))
  }
  if (cursor) {
    params.set("before_ts_ms", String(cursor.ts_ms))
    params.set("before_id", String(cursor.id))
  }
  return `/audit?${params.toString()}`
}

interface FrozenWindow {
  filterKey: string
  sinceMs: number | null
}

/** 审计列表：第一页 + “加载更多”累积更早的页，页面只在 `has_more` 时给按钮。 */
export function useAuditQuery(filters: AuditFilters) {
  const filterKey = auditFilterKey(filters)
  const frozen = useRef<FrozenWindow | null>(null)

  /**
   * 当前筛选的绝对下界：同一筛选只按 `now` 换算一次，翻页/翻页重试都复用。
   *
   * 只在 `queryFn` 里调用（渲染期不读 ref、不调 `Date.now`）：手动刷新先用
   * `refresh()` 丢掉冻结值，下一页请求就会按新的 `now` 重算；读 ref 而不是读
   * 渲染闭包，才能保证“刷新”立刻用上新窗口。
   */
  const frozenSinceMs = (): number | null => {
    const current = frozen.current
    if (current !== null && current.filterKey === filterKey) {
      return current.sinceMs
    }
    const sinceMs = auditSinceMs(filters.since)
    frozen.current = { filterKey, sinceMs }
    return sinceMs
  }

  const query = useInfiniteQuery({
    // key 只带筛选身份；`since_ms` 的绝对时间在 queryFn 里冻结（见上）。
    queryKey: [...auditQueryKey, filterKey],
    queryFn: ({ pageParam }) =>
      apiFetch<AuditListResponse>(
        buildAuditPath(filters, pageParam, frozenSinceMs())
      ),
    initialPageParam: null as AuditCursor | null,
    getNextPageParam: (last) =>
      last.has_more && last.next_cursor ? last.next_cursor : undefined,
    retry: false,
  })

  return {
    ...query,
    /**
     * 手动刷新：丢掉冻结窗口再重取（时间窗按现在的 `now` 重新换算），已加载的
     * 游标页一起重取；失败时 react-query 保留旧页（页面用 `isRefetchError` 给
     * 可重试的错误条，而不是静默停在旧数据上）。
     */
    refresh: () => {
      frozen.current = null
      return query.refetch()
    },
  }
}

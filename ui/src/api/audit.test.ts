import { describe, expect, it } from "vitest"

import {
  auditFilterKey,
  auditSinceMs,
  buildAuditPath,
  DEFAULT_AUDIT_FILTERS,
} from "@/api/audit"

/**
 * 游标/时间窗的纯逻辑：`since_ms` 只按**冻结**值传（同一筛选的翻页复用它，不随
 * 请求时间滑动），翻页把 `next_cursor` 原样回传成 `before_ts_ms` + `before_id`
 * （BFF 要求成对给）。
 */
describe("审计查询参数", () => {
  const now = 1_766_000_000_000

  it("时间窗换算成 since_ms，all 不传", () => {
    expect(auditSinceMs("15m", now)).toBe(now - 15 * 60_000)
    expect(auditSinceMs("1h", now)).toBe(now - 3_600_000)
    expect(auditSinceMs("24h", now)).toBe(now - 86_400_000)
    expect(auditSinceMs("all", now)).toBeNull()
  })

  it("默认参数包含 limit 与 24h 窗口，空筛选不落成空参数", () => {
    const sinceMs = auditSinceMs(DEFAULT_AUDIT_FILTERS.since, now)
    const path = buildAuditPath(DEFAULT_AUDIT_FILTERS, null, sinceMs)
    const params = new URLSearchParams(path.split("?")[1])
    expect(path.startsWith("/audit?")).toBe(true)
    expect(params.get("limit")).toBe("50")
    expect(params.get("since_ms")).toBe(String(now - 86_400_000))
    expect(params.get("action")).toBeNull()
    expect(params.get("result")).toBeNull()
    expect(params.get("before_ts_ms")).toBeNull()
    expect(params.get("before_id")).toBeNull()
  })

  it("action 去空白、result 直传，游标拆成 before_ts_ms/before_id", () => {
    const path = buildAuditPath(
      {
        limit: 200,
        action: "  config.apply  ",
        result: "denied",
        since: "all",
      },
      { ts_ms: 1_765_999_000_000, id: 42 },
      null
    )
    const params = new URLSearchParams(path.split("?")[1])
    expect(params.get("limit")).toBe("200")
    expect(params.get("action")).toBe("config.apply")
    expect(params.get("result")).toBe("denied")
    expect(params.get("since_ms")).toBeNull()
    expect(params.get("before_ts_ms")).toBe("1765999000000")
    expect(params.get("before_id")).toBe("42")
  })

  it("同一个冻结窗口拼出的游标页 since_ms 完全一致", () => {
    const sinceMs = auditSinceMs("15m", now)
    const first = buildAuditPath(DEFAULT_AUDIT_FILTERS, null, sinceMs)
    const second = buildAuditPath(
      DEFAULT_AUDIT_FILTERS,
      { ts_ms: 1_765_999_500_000, id: 7 },
      sinceMs
    )
    const firstParams = new URLSearchParams(first.split("?")[1])
    const secondParams = new URLSearchParams(second.split("?")[1])
    // 只差游标：下界是同一个绝对值（不是各自按请求时刻重算的 now - 15m）。
    expect(firstParams.get("since_ms")).toBe(String(now - 900_000))
    expect(secondParams.get("since_ms")).toBe(firstParams.get("since_ms"))
    expect(secondParams.get("before_id")).toBe("7")
  })

  it("筛选身份只看已提交的字段（action 去空白），绝对时间不在里面", () => {
    const base = {
      limit: 50,
      action: "config.apply",
      result: "",
      since: "24h",
    } as const
    expect(auditFilterKey({ ...base, action: "  config.apply " })).toBe(
      auditFilterKey(base)
    )
    const variants = [
      { ...base, limit: 100 },
      { ...base, action: "auth.login" },
      { ...base, result: "ok" as const },
      { ...base, since: "15m" as const },
    ]
    const keys = new Set(variants.map((item) => auditFilterKey(item)))
    expect(keys.size).toBe(variants.length)
    expect(keys.has(auditFilterKey(base))).toBe(false)
  })
})

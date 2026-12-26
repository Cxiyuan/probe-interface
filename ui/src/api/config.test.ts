import { describe, expect, it } from "vitest"

import { ApiError } from "@/api/client"
import {
  hasRedactedToken,
  isApplyBusy,
  isRevisionConflict,
  revisionTime,
} from "@/api/config"
import { formatTime } from "@/lib/format"

/**
 * W27 P2 #7：`revision_conflict` 只能由错误码或 `detail.helper_code` 判定。
 * 以前 `status===409` 也算冲突，会把 helper 的 `apply_busy`（同样是 409
 * helper_error）误报成“活动版本已变化”，让用户去重新确认一个没变化的版本。
 */
describe("配置错误分类", () => {
  it("revision_conflict 只认错误码或 detail.helper_code", () => {
    expect(
      isRevisionConflict(new ApiError(409, "revision_conflict", "冲突"))
    ).toBe(true)
    expect(
      isRevisionConflict(
        new ApiError(409, "helper_error", "冲突", {
          helper_code: "revision_conflict",
        })
      )
    ).toBe(true)
    // 409 但不是冲突：不能按冲突处理。
    expect(
      isRevisionConflict(
        new ApiError(409, "helper_error", "忙", { helper_code: "apply_busy" })
      )
    ).toBe(false)
    expect(isRevisionConflict(new ApiError(409, "helper_error", "忙"))).toBe(
      false
    )
    expect(
      isRevisionConflict(new ApiError(400, "invalid_argument", "参数"))
    ).toBe(false)
    expect(isRevisionConflict(new Error("network down"))).toBe(false)
  })

  it("apply_busy 单独识别为可重试的 helper 忙", () => {
    expect(
      isApplyBusy(
        new ApiError(409, "helper_error", "忙", { helper_code: "apply_busy" })
      )
    ).toBe(true)
    // BFF 已经映射成 helper_error，没有 detail 时无法确认是 busy。
    expect(isApplyBusy(new ApiError(409, "helper_error", "忙"))).toBe(false)
    expect(isApplyBusy(new ApiError(409, "revision_conflict", "冲突"))).toBe(
      false
    )
    expect(isApplyBusy(new Error("network down"))).toBe(false)
  })
})

/**
 * 脱敏 token（AC-95 / W25）：probe 把 `api.token` 脱敏成 `<redacted>`，BFF 对
 * 保存/校验/应用三条路径都回 400；UI 必须在发请求前就拦住。
 */
describe("脱敏 token 检测", () => {
  it("只认 api.token === <redacted>", () => {
    expect(
      hasRedactedToken(JSON.stringify({ api: { token: "<redacted>" } }))
    ).toBe(true)
    expect(
      hasRedactedToken(
        JSON.stringify({ capture: {}, api: { token: "<redacted>" } })
      )
    ).toBe(true)
    // 真 token（包括像占位符的名字）不拦。
    expect(
      hasRedactedToken(JSON.stringify({ api: { token: "real-token" } }))
    ).toBe(false)
    expect(
      hasRedactedToken(
        JSON.stringify({
          api: { token: "redacted" },
          nested: { api: { token: "<redacted>" } },
        })
      )
    ).toBe(false)
  })

  it("空正文/非法 JSON/非对象/无 api 段都不误报", () => {
    expect(hasRedactedToken(null)).toBe(false)
    expect(hasRedactedToken("")).toBe(false)
    expect(hasRedactedToken("{ not json")).toBe(false)
    expect(hasRedactedToken(JSON.stringify(["<redacted>"]))).toBe(false)
    expect(hasRedactedToken(JSON.stringify({ api: "<redacted>" }))).toBe(false)
    expect(hasRedactedToken(JSON.stringify({ api: { token: null } }))).toBe(
      false
    )
  })
})

/**
 * W32：草稿 `created_at` 的单位是 Unix **秒**（BFF 写 `int(time.time())`），不是 epoch
 * 毫秒。`revisionTime` 必须两种都认得，且不改变已有展示行为（秒值乘 1000 后格式化）。
 */
describe("草稿/历史版本的时间格式化", () => {
  it("Unix 秒与兼容的毫秒值渲染成同一时刻", () => {
    const seconds = 1_798_192_800
    // 秒值必须乘 1000 后再格式化（不能当 1970 年的时间戳）；时区无关断言。
    expect(revisionTime(seconds)).toBe(formatTime(seconds * 1000))
    expect(revisionTime(seconds * 1000)).toBe(formatTime(seconds * 1000))
    expect(revisionTime(seconds)).not.toBe("—")
  })

  it("ISO 字符串走 formatIso，不按数字处理", () => {
    expect(revisionTime("2026-12-20T08:00:00Z")).toBe(
      revisionTime(Date.parse("2026-12-20T08:00:00Z"))
    )
  })

  it("缺失值显示占位符", () => {
    expect(revisionTime(null)).toBe("—")
    expect(revisionTime(undefined)).toBe("—")
  })
})

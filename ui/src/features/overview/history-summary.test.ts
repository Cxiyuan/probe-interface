import { describe, expect, it } from "vitest"

import type { HistoryResponse } from "@/api/types"
import { historySamplingMark } from "@/features/overview/history-summary"

/**
 * W32：`/stats/history` 的 `sampled`/`stride` 必须在标题旁画出来。
 * 以前 `count` 被当成窗口真实条数、抽稀后无任何标记，用户会误读曲线（QA P1）。
 */
describe("采样趋势的抽样标识", () => {
  it("sampled=true 时给出「已抽样 stride=N」", () => {
    expect(historySamplingMark({ sampled: true, stride: 5 })).toBe(
      "已抽样 stride=5"
    )
    expect(historySamplingMark({ sampled: true, stride: 1 })).toBe(
      "已抽样 stride=1"
    )
  })

  it("未抽样不返回文案（页面不渲染标记）", () => {
    expect(historySamplingMark({ sampled: false, stride: 1 })).toBeNull()
    expect(historySamplingMark({ sampled: false, stride: 7 })).toBeNull()
    expect(historySamplingMark(null)).toBeNull()
    expect(historySamplingMark(undefined)).toBeNull()
  })

  it("stride 缺失/非正数按契约默认值 1 处理，不显示 NaN", () => {
    // 运行时可能缺字段（旧 BFF / 手写 mock），类型上补一个让它走默认值分支。
    const missingStride = { sampled: true } as unknown as Pick<
      HistoryResponse,
      "sampled" | "stride"
    >
    expect(historySamplingMark(missingStride)).toBe("已抽样 stride=1")
    expect(historySamplingMark({ sampled: true, stride: 0 })).toBe(
      "已抽样 stride=1"
    )
    expect(historySamplingMark({ sampled: true, stride: Number.NaN })).toBe(
      "已抽样 stride=1"
    )
  })

  it("stride 取整数部分（契约是 ceil，不应出现小数）", () => {
    expect(historySamplingMark({ sampled: true, stride: 2.5 })).toBe(
      "已抽样 stride=2"
    )
  })
})

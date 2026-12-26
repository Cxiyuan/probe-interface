/**
 * 采样趋势图的抽样标识（`GET /stats/history` 的 `sampled` / `stride`）。
 *
 * 契约（`HistoryResponse`）：`sampled=true` 时序列是窗口内 `n` 条样本的等距子集
 * （`stride = ceil(n / 5000)`，含首尾），`count` 只是**本次返回**的条数，不是窗口里的
 * 真实条数。客户端必须把 `sampled` 画成「抽样」标记（QA P1）——否则用户会把被抽稀的
 * 曲线当成完整采样，误读峰值与频次。未抽样时返回 `null`，页面不渲染任何标记。
 */
import type { HistoryResponse } from "@/api/types"

/**
 * 抽样标记文案：`已抽样 stride=5`；未抽样返回 `null`。
 *
 * `stride` 缺失或非正数时按 1 处理（契约默认值 `1`），避免把 `stride=NaN` 画到
 * 标题旁边；`sampled=false` 时一律不显示，哪怕 BFF 给了怪值。
 */
export function historySamplingMark(
  history: Pick<HistoryResponse, "sampled" | "stride"> | null | undefined
): string | null {
  if (!history?.sampled) {
    return null
  }
  const stride =
    Number.isFinite(history.stride) && history.stride >= 1
      ? Math.trunc(history.stride)
      : 1
  return `已抽样 stride=${stride}`
}

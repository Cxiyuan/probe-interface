/**
 * 规则导入（`POST /rules/import`）的结果文案与校验口径。
 *
 * `dry_run=true` 时 BFF **只做形状校验**、不调用 probe，响应带
 * `validation="shape_only"`，逐条 `ImportItemResult.shape_ok=true`（`ok` 保持原义以兼容
 * 旧客户端）。所以试运行结果不能说成「通过校验」——那只证明 JSON 形状能解析，probe 的
 * 语义校验（字段取值、重复规则、落库限制）一条都没跑过。
 */
import type { ImportResult } from "@/api/types"

/** 试运行声明的校验口径；除契约值 `shape_only` 外一律按未知处理。 */
export type ImportValidationScope = "shape_only" | "unknown"

/**
 * `validation` 字段 → 口径。字段缺失（旧 BFF、MSW/Playwright 的 mock）或将来出现别的
 * 取值都归到 `unknown`：UI 只把它画成 `data-validation` 供断言/排查，不影响文案。
 */
export function importValidationScope(
  validation: string | null | undefined
): ImportValidationScope {
  return validation === "shape_only" ? "shape_only" : "unknown"
}

/**
 * `dry_run` 的计数文案：`N 条形状校验通过（probe 语义未校验）`。
 *
 * `validation` 为 `shape_only` 时用这句；缺失/未知时仍是同一句保守文案——宁可少承诺，
 * 也不能让用户以为「点正式导入就一定成功」。
 */
export function importDryRunSummary(
  result: Pick<ImportResult, "count">
): string {
  return `${result.count ?? 0} 条形状校验通过（probe 语义未校验）`
}

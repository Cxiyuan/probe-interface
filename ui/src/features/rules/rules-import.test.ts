import { describe, expect, it } from "vitest"

import {
  importDryRunSummary,
  importValidationScope,
} from "@/features/rules/rules-import"

/**
 * W32：试运行（`dry_run=true`）只过 BFF 的形状校验，文案不能说「通过校验」。
 * BFF 回 `validation="shape_only"` 时用形状口径；缺失/未知时保守同文案。
 */
describe("导入试运行的结果文案", () => {
  const SHAPE_ONLY = "5 条形状校验通过（probe 语义未校验）"

  it("validation=shape_only 时外显「形状校验通过（probe 语义未校验）」", () => {
    expect(importDryRunSummary({ count: 5 })).toBe(SHAPE_ONLY)
    expect(importValidationScope("shape_only")).toBe("shape_only")
  })

  it("validation 缺失（旧 BFF / mock）时仍用同一句保守文案", () => {
    expect(importDryRunSummary({ count: 5 })).toBe(SHAPE_ONLY)
    expect(importValidationScope(undefined)).toBe("unknown")
    expect(importValidationScope(null)).toBe("unknown")
  })

  it("未知取值不冒充语义校验", () => {
    expect(importValidationScope("probe")).toBe("unknown")
    expect(importDryRunSummary({ count: 5 })).toBe(SHAPE_ONLY)
    // 旧文案「N 条通过校验」不能再出现（它把形状校验说成了无保留的承诺）。
    expect(importDryRunSummary({ count: 5 })).not.toContain("条通过校验")
  })

  it("count 缺失按 0 条，不渲染 NaN/undefined", () => {
    expect(importDryRunSummary({})).toBe("0 条形状校验通过（probe 语义未校验）")
    expect(importDryRunSummary({ count: 0 })).toBe(
      "0 条形状校验通过（probe 语义未校验）"
    )
  })
})

import { renderHook } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import type { LogEntry } from "@/api/types"
import { useStickToBottom } from "@/features/logs/auto-scroll"

interface ScrollProps {
  entries: LogEntry[]
  enabled: boolean
}

function entry(message: string): LogEntry {
  return {
    ts: "2026-01-01T00:00:00Z",
    level: "info",
    unit: "probe.service",
    message,
  }
}

/** jsdom 没有布局：scrollHeight 自己钉死，只验证“把 scrollTop 推到最底”。 */
function scroller(scrollHeight: number) {
  const element = document.createElement("div")
  Object.defineProperty(element, "scrollHeight", {
    configurable: true,
    value: scrollHeight,
  })
  element.scrollTop = 0
  return element
}

/**
 * W30 SSE 尾随的贴底：追加判定不能只看 `entries.length` —— 条目窗口到上限
 * （2000 条）后长度不再变化，按长度做依赖会让新行停在视口外。
 */
describe("实时尾随自动滚动", () => {
  it("有新条目就贴到底，窗口已满（长度不变）时同样滚", () => {
    const element = scroller(1200)
    const ref = { current: element }
    const { rerender } = renderHook(
      (props: ScrollProps) =>
        useStickToBottom(ref, props.entries, props.enabled),
      { initialProps: { entries: [entry("a"), entry("b")], enabled: true } }
    )
    expect(element.scrollTop).toBe(1200)

    // 窗口已满：长度相同（2 条），只有数组引用/最后一条变了。
    element.scrollTop = 0
    rerender({ entries: [entry("b"), entry("c")], enabled: true })
    expect(element.scrollTop).toBe(1200)

    // 关闭自动滚动（暂停/用户手动滚开）后不再抢滚动位置。
    element.scrollTop = 10
    rerender({ entries: [entry("c"), entry("d")], enabled: false })
    expect(element.scrollTop).toBe(10)
  })
})

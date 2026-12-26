import { useEffect, type RefObject } from "react"

import type { LogEntry } from "@/api/types"

/**
 * 实时尾随的“贴到底部”：只要来了**新条目**就把滚动位置推到最底。
 *
 * 不能只看 `entries.length`：条目窗口有上限（`useLogsStream` 默认 2000 条），
 * 到上限后长度不再变化，新行会被静默丢在视口外。依赖数组**引用**能覆盖这种
 * “窗口已满但仍在追加”（每次追加都是 `[...prev, entry]`，引用必变）。
 *
 * `enabled=false`（未尾随 / 已暂停 / 用户手动滚开）时完全不碰滚动位置，
 * 免得把用户正在翻看的旧日志抢回去。
 */
export function useStickToBottom(
  ref: RefObject<HTMLDivElement | null>,
  entries: LogEntry[],
  enabled: boolean
): void {
  useEffect(() => {
    if (!enabled) {
      return
    }
    const element = ref.current
    if (element) {
      element.scrollTop = element.scrollHeight
    }
  }, [ref, entries, enabled])
}

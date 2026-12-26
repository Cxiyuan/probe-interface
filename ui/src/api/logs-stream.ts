import { useEffect, useRef, useState, useSyncExternalStore } from "react"

import { API_PREFIX } from "./contract"
import { logsStreamPath, type LogQuery } from "./logs"
import type { LogEntry } from "./types"

/**
 * 日志页「实时尾随」：`GET /logs/stream` 的 SSE 客户端。
 *
 * 三条不可退让的约束（与 BFF 的 `routes/logs.py` 对应）：
 *
 * - **只读 + 显式失败**：HTTP 层 429（名额满）/503（journald 不可用）发生在建流之前，
 *   EventSource 的 `error` 事件读不到响应体，所以连接被彻底关闭（`readyState=CLOSED`）
 *   时统一按“不可用”处理；页面再用 `settings.logs.stream_max/active_streams` 解释
 *   到底是“已达上限”还是“不可用”，并回退到现成的 `GET /logs` 轮询。
 * - **去重回放**：SSE 重连会按 `lines` 回放最近若干条，暂停/恢复也会重连；重复帧
 *   直接丢弃，否则列表会成倍增长。去重集合与 `entries` 窗口同宽（有界），
 *   长连接跑几小时也不会把内存涨爆。
 * - **卸载即关**：effect cleanup 一定 `close()`，不留后台连接（StrictMode 的双挂载
 *   也只会留下一条）。
 *
 * EventSource 是 React 之外的 mutable 数据源，状态放 `LogsStreamClient` 里，组件用
 * `useSyncExternalStore` 订阅 —— effect 只负责“订阅/退订外部系统”，不直接 setState。
 */

export type LogsStreamStatus = "idle" | "connecting" | "open" | "error"

export type LogsStreamFailureKind =
  "closed" | "unavailable" | "expired" | "unauthenticated"

export interface LogsStreamFailure {
  kind: LogsStreamFailureKind
  message: string
}

export interface LogsStreamSnapshot {
  /** 快照属于哪条流（筛选 + 重试轮次）；不匹配就按空列表/无失败渲染。 */
  streamId: string
  entries: LogEntry[]
  failure: LogsStreamFailure | null
  connected: boolean
}

interface StreamErrorPayload {
  error?: { code?: unknown; message?: unknown }
}

function parseServerError(
  data: string
): { code: string; message: string } | null {
  try {
    const parsed = JSON.parse(data) as StreamErrorPayload | null
    const error = parsed?.error
    if (!error) {
      return null
    }
    return {
      code: typeof error.code === "string" ? error.code : "",
      message: typeof error.message === "string" ? error.message : "",
    }
  } catch {
    return null
  }
}

/** 服务端 `event: error` 帧 → 页面可展示的失败态。 */
export function failureFromServerError(
  code: string,
  message: string
): LogsStreamFailure {
  if (code === "stream_expired") {
    return {
      kind: "expired",
      message:
        message ||
        "实时尾随已达单条流的最大时长（30 分钟），重新开启即可继续。",
    }
  }
  if (code === "unauthenticated") {
    return {
      kind: "unauthenticated",
      message: message || "会话已失效，请重新登录后再开启实时尾随。",
    }
  }
  return {
    kind: "unavailable",
    message: message || "journald 实时流不可用。",
  }
}

function entryKey(entry: LogEntry): string {
  return `${entry.ts}|${entry.level}|${entry.unit}|${entry.message}`
}

function isLogEntry(value: unknown): value is LogEntry {
  if (value === null || typeof value !== "object") {
    return false
  }
  const entry = value as Partial<LogEntry>
  return (
    typeof entry.ts === "string" &&
    typeof entry.level === "string" &&
    typeof entry.unit === "string" &&
    typeof entry.message === "string"
  )
}

const EMPTY_SNAPSHOT: LogsStreamSnapshot = {
  streamId: "",
  entries: [],
  failure: null,
  connected: false,
}

/**
 * EventSource 的外部 store：`connect()` 返回清理函数（关闭连接），store 自己维护
 * `entries`/`failure`/`connected` 并在变化时通知 `useSyncExternalStore`。
 */
export class LogsStreamClient {
  private state: LogsStreamSnapshot = EMPTY_SNAPSHOT
  private listeners = new Set<() => void>()
  /**
   * 去重集合：**只保留当前条目窗口**里的 key（Map 插入序 = 到达顺序）。
   * 无限 `Set` 会随长连接一直涨（每条日志一个 key，几小时就几十万，重连也
   * 清不掉）；与 `entries` 同步淘汰最老的一条才是有界的。
   */
  private seen = new Map<string, true>()
  private connection = 0

  /** 稳定引用：`useSyncExternalStore` 要求 subscribe/getSnapshot 不变。 */
  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  getSnapshot = (): LogsStreamSnapshot => this.state

  private update(patch: Partial<LogsStreamSnapshot>): void {
    this.state = { ...this.state, ...patch }
    this.listeners.forEach((listener) => listener())
  }

  /** 记住已接收的 key，并把去重集合裁到与条目窗口一致的长度（至少 1 条）。 */
  private remember(key: string, maxEntries: number): void {
    this.seen.set(key, true)
    const limit = Math.max(1, maxEntries)
    // 插入序就是从老到新：每次只多一条，通常淘汰一条就够了。
    while (this.seen.size > limit) {
      const oldest = this.seen.keys().next()
      if (oldest.done === true) {
        return
      }
      this.seen.delete(oldest.value)
    }
  }

  /** 建流并返回清理函数；换流（streamId 变化）时清空旧条目与去重集合。 */
  connect(url: string, streamId: string, maxEntries: number): () => void {
    if (this.state.streamId !== streamId) {
      this.seen = new Map()
      this.update({
        streamId,
        entries: [],
        failure: null,
        connected: false,
      })
    } else {
      // 暂停恢复/失败重试：清失败态并等 open，但保留同一筛选下的已有条目。
      this.update({ failure: null, connected: false })
    }

    this.connection += 1
    const connection = this.connection
    const source = new EventSource(url)
    let disposed = false
    const active = () => !disposed && this.connection === connection

    const fail = (failure: LogsStreamFailure) => {
      if (!active()) {
        return
      }
      disposed = true
      // 失败后不再依赖 EventSource 的自动重连：页面给出提示并回退轮询。
      source.close()
      this.update({ failure, connected: false })
    }

    const onOpen = () => {
      if (active()) {
        this.update({ connected: true })
      }
    }

    const onData = (event: Event) => {
      if (!active()) {
        return
      }
      const data = (event as MessageEvent<string>).data
      if (typeof data !== "string" || data.length === 0) {
        return
      }
      let parsed: unknown
      try {
        parsed = JSON.parse(data) as unknown
      } catch {
        // 坏行/心跳不当作日志，也不断流（BFF 对坏 JSON 行的处理同口径）。
        return
      }
      if (!isLogEntry(parsed)) {
        return
      }
      // 固定成局部 const：闭包里的 `let parsed` 会被 TS 还原成 unknown。
      const entry: LogEntry = parsed
      const key = entryKey(entry)
      if (this.seen.has(key)) {
        // SSE 重连会按 lines 回放最近若干条：重复帧必须丢弃。
        return
      }
      this.remember(key, maxEntries)
      const next = [...this.state.entries, entry]
      this.update({
        connected: true,
        entries:
          next.length > maxEntries
            ? next.slice(next.length - maxEntries)
            : next,
      })
    }

    const onError = (event: Event) => {
      if (!active()) {
        return
      }
      const data = (event as MessageEvent<string>).data
      if (typeof data === "string" && data.length > 0) {
        // BFF 主动收流（journalctl 失败 / 会话失效 / 30min 到期）：帧里带 data。
        const parsed = parseServerError(data)
        fail(failureFromServerError(parsed?.code ?? "", parsed?.message ?? ""))
        return
      }
      if (source.readyState === 2) {
        // CLOSED：HTTP 429/503（建流失败）或浏览器判定无法重连，读不到 body。
        fail({
          kind: "closed",
          message: "实时尾随连接失败（429/503 或网络中断）",
        })
        return
      }
      // CONNECTING：浏览器会自动重连，保持过渡态，不打扰用户。
      this.update({ connected: false })
    }

    source.addEventListener("open", onOpen)
    source.addEventListener("message", onData)
    source.addEventListener("error", onError)

    return () => {
      disposed = true
      source.close()
    }
  }
}

export interface LogsStreamOptions {
  enabled: boolean
  paused: boolean
  query: LogQuery
  /** 连接失败/服务端收流时回调一次：页面据此回退轮询并给重试入口。 */
  onFatal?: (failure: LogsStreamFailure) => void
  /** 只保留最近 N 条，避免长连接把内存涨爆。 */
  maxEntries?: number
}

export interface LogsStreamView {
  status: LogsStreamStatus
  entries: LogEntry[]
  failure: LogsStreamFailure | null
  /** 重试：换一个 streamId，丢弃旧失败态与旧条目后重连。 */
  restart: () => void
}

export function useLogsStream({
  enabled,
  paused,
  query,
  onFatal,
  maxEntries = 2000,
}: LogsStreamOptions): LogsStreamView {
  const [client] = useState(() => new LogsStreamClient())
  const [attempt, setAttempt] = useState(0)
  const onFatalRef = useRef(onFatal)
  const lastFailureRef = useRef<LogsStreamFailure | null>(null)

  useEffect(() => {
    onFatalRef.current = onFatal
  }, [onFatal])

  // 筛选/重试轮次共同决定流的身份：换流 = 清空条目与去重集合。
  const queryKey = JSON.stringify([
    query.level,
    query.since,
    query.q.trim(),
    query.limit,
  ])
  const streamId = `${queryKey}#${attempt}`
  const snapshot = useSyncExternalStore(
    client.subscribe,
    client.getSnapshot,
    client.getSnapshot
  )

  useEffect(() => {
    if (!enabled || paused) {
      return
    }
    return client.connect(
      `${API_PREFIX}${logsStreamPath(query)}`,
      streamId,
      maxEntries
    )
  }, [client, enabled, paused, streamId, query, maxEntries])

  const failure =
    enabled && snapshot.streamId === streamId ? snapshot.failure : null
  const entries =
    enabled && snapshot.streamId === streamId ? snapshot.entries : []
  const connected =
    enabled && !paused && snapshot.streamId === streamId && snapshot.connected

  // 失败回调只在“出现新失败”时触发一次（onFatal 换引用不会重复触发）。
  useEffect(() => {
    if (failure && lastFailureRef.current !== failure) {
      lastFailureRef.current = failure
      onFatalRef.current?.(failure)
    } else if (!failure) {
      lastFailureRef.current = null
    }
  }, [failure])

  const status: LogsStreamStatus = !enabled
    ? "idle"
    : paused
      ? "idle"
      : failure
        ? "error"
        : connected
          ? "open"
          : "connecting"

  return {
    status,
    entries,
    failure,
    restart: () => setAttempt((value) => value + 1),
  }
}

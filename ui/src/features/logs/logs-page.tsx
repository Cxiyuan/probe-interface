import { useRef, useState } from "react"
import { useQueryClient } from "@tanstack/react-query"
import {
  CircleAlertIcon,
  PauseIcon,
  PlayIcon,
  RadioIcon,
  RefreshCwIcon,
  ScrollTextIcon,
  SearchIcon,
  SquareIcon,
  TriangleAlertIcon,
} from "lucide-react"

import { ApiError, errorMessage } from "@/api/client"
import { LOGS_FALLBACK_POLL_MS, useLogsQuery, type LogQuery } from "@/api/logs"
import { useLogsStream, type LogsStreamFailure } from "@/api/logs-stream"
import { useSettingsQuery } from "@/api/settings"
import type { LogEntry } from "@/api/types"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Switch } from "@/components/ui/switch"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"

import { useStickToBottom } from "./auto-scroll"

const LEVEL_ITEMS = [
  { label: "全部级别", value: "all" },
  { label: "emerg", value: "emerg" },
  { label: "alert", value: "alert" },
  { label: "crit", value: "crit" },
  { label: "err", value: "err" },
  { label: "warning", value: "warning" },
  { label: "notice", value: "notice" },
  { label: "info", value: "info" },
  { label: "debug", value: "debug" },
]

const SINCE_ITEMS = [
  { label: "全部时间", value: "all" },
  { label: "最近 15 分钟", value: "15m" },
  { label: "最近 1 小时", value: "1h" },
  { label: "最近 6 小时", value: "6h" },
  { label: "最近 1 天", value: "1d" },
  { label: "今天", value: "today" },
]

const LIMIT_ITEMS = ["50", "100", "200", "500"].map((value) => ({
  label: `${value} 条`,
  value,
}))

const DEFAULT_QUERY: LogQuery = {
  limit: 100,
  level: "all",
  since: "all",
  q: "",
}

function levelVariant(
  level: string
): "default" | "secondary" | "destructive" | "outline" {
  if (["emerg", "alert", "crit", "err"].includes(level)) {
    return "destructive"
  }
  if (level === "warning") {
    return "secondary"
  }
  if (level === "debug") {
    return "outline"
  }
  return "default"
}

function LogRow({ entry }: { entry: LogEntry }) {
  return (
    <TableRow>
      <TableCell className="font-mono text-xs whitespace-nowrap text-muted-foreground">
        {entry.ts.replace("T", " ").replace("+00:00", "Z")}
      </TableCell>
      <TableCell>
        <Badge variant={levelVariant(entry.level)}>{entry.level}</Badge>
      </TableCell>
      <TableCell className="font-mono text-xs whitespace-nowrap">
        {entry.unit}
      </TableCell>
      <TableCell className="max-w-[52ch] font-mono text-xs break-words whitespace-pre-wrap">
        {entry.message}
      </TableCell>
    </TableRow>
  )
}

function LogTable({ entries }: { entries: LogEntry[] }) {
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead className="w-48">时间</TableHead>
          <TableHead className="w-24">级别</TableHead>
          <TableHead className="w-40">unit</TableHead>
          <TableHead>消息</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {entries.map((entry, index) => (
          <LogRow key={`${entry.ts}-${entry.unit}-${index}`} entry={entry} />
        ))}
      </TableBody>
    </Table>
  )
}

/**
 * 失败标题：HTTP 429/503 在读不到的 body 里，只能结合设置页的名额推断。
 * `active_streams >= stream_max` 说明多半是“并发名额已满”，否则按不可用处理。
 */
export function logsStreamFailureTitle(
  failure: LogsStreamFailure,
  atCapacity: boolean
): string {
  if (failure.kind === "unauthenticated") {
    return "实时尾随会话已失效"
  }
  if (failure.kind === "expired") {
    return "实时尾随已到期"
  }
  if (failure.kind === "closed" && atCapacity) {
    return "实时尾随已达上限"
  }
  return "实时尾随不可用"
}

export function LogsPage() {
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState<LogQuery>(DEFAULT_QUERY)
  const [query, setQuery] = useState<LogQuery>(DEFAULT_QUERY)
  const [streamEnabled, setStreamEnabled] = useState(false)
  const [streamPaused, setStreamPaused] = useState(false)
  const [autoScroll, setAutoScroll] = useState(true)
  // 实时尾随失败后回退到一次性查询的轮询（不静默停在旧数据上）。
  const [fallback, setFallback] = useState(false)
  const scrollRef = useRef<HTMLDivElement | null>(null)

  const logsQuery = useLogsQuery(query, { polling: fallback })
  const settingsQuery = useSettingsQuery()
  const stream = useLogsStream({
    enabled: streamEnabled,
    paused: streamPaused,
    query,
    onFatal: () => {
      setFallback(true)
      void logsQuery.refetch()
    },
  })

  const streamMax = settingsQuery.data?.logs.stream_max ?? null
  const activeStreams = settingsQuery.data?.logs.active_streams ?? null
  const atCapacity =
    streamMax !== null && activeStreams !== null && activeStreams >= streamMax
  const streaming = streamEnabled && stream.failure === null
  const streamEntries = stream.entries
  const displayEntries = streaming
    ? streamEntries
    : (logsQuery.data?.entries ?? [])
  const unavailable =
    !streaming &&
    logsQuery.error instanceof ApiError &&
    logsQuery.error.code === "logs_unavailable"

  // 有新条目就贴到底（见 auto-scroll.ts）：不能只看长度，条目窗口满 2000 条后
  // 长度不再变化。
  useStickToBottom(scrollRef, streamEntries, streaming && autoScroll)

  const startStream = () => {
    setFallback(false)
    setStreamPaused(false)
    setAutoScroll(true)
    // 换一轮流：丢弃上次失败态与旧条目，重新从空列表开始尾随。
    stream.restart()
    setStreamEnabled(true)
  }

  const stopStream = () => {
    stream.restart()
    setStreamEnabled(false)
    setStreamPaused(false)
    setFallback(false)
  }

  const retryStream = () => {
    setFallback(false)
    stream.restart()
  }

  const entriesCardTitle = streaming
    ? `实时尾随 · 已接收 ${streamEntries.length} 条`
    : logsQuery.data
      ? `${logsQuery.data.count} 条 · 来源 ${logsQuery.data.source}${
          logsQuery.data.q ? ` · 过滤 “${logsQuery.data.q}”` : ""
        }`
      : "按条件查询 journald"

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">日志</h1>
          <p className="text-sm text-muted-foreground">
            只读 journald；关键字为纯子串匹配（大小写不敏感），不支持正则。
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() =>
            void queryClient.invalidateQueries({ queryKey: ["logs"] })
          }
        >
          <RefreshCwIcon data-icon="inline-start" />
          刷新
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>查询</CardTitle>
          <CardDescription>
            先按条件抓取，再做级别与关键字过滤；limit 是抓取上限（默认最大
            500）。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form
            onSubmit={(event) => {
              event.preventDefault()
              setQuery(draft)
            }}
          >
            <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-end">
              <Field className="w-40">
                <FieldLabel>级别</FieldLabel>
                <Select
                  items={LEVEL_ITEMS}
                  value={draft.level}
                  onValueChange={(value) =>
                    setDraft({ ...draft, level: String(value) })
                  }
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {LEVEL_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Field className="w-40">
                <FieldLabel>时间窗</FieldLabel>
                <Select
                  items={SINCE_ITEMS}
                  value={draft.since}
                  onValueChange={(value) =>
                    setDraft({ ...draft, since: String(value) })
                  }
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {SINCE_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Field className="w-56">
                <FieldLabel htmlFor="log-q">关键字</FieldLabel>
                <Input
                  id="log-q"
                  value={draft.q}
                  onChange={(event) =>
                    setDraft({ ...draft, q: event.target.value })
                  }
                  placeholder="例如 zeek 或 error"
                  maxLength={128}
                  spellCheck={false}
                />
              </Field>
              <Field className="w-28">
                <FieldLabel>条数</FieldLabel>
                <Select
                  items={LIMIT_ITEMS}
                  value={String(draft.limit)}
                  onValueChange={(value) =>
                    setDraft({ ...draft, limit: Number(value) })
                  }
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {LIMIT_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Button type="submit" variant="secondary">
                <SearchIcon data-icon="inline-start" />
                查询
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={() => {
                  setDraft(DEFAULT_QUERY)
                  setQuery(DEFAULT_QUERY)
                }}
              >
                重置
              </Button>
            </div>
          </form>
          <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-3 border-t pt-4">
            <Field orientation="horizontal" className="w-auto">
              <Switch
                id="logs-stream"
                checked={streamEnabled}
                onCheckedChange={(checked) => {
                  if (checked) {
                    startStream()
                  } else {
                    stopStream()
                  }
                }}
              />
              <FieldLabel htmlFor="logs-stream">实时尾随</FieldLabel>
            </Field>
            <p className="text-xs text-muted-foreground">
              SSE 长连接；按已提交的级别/时间窗/关键字建流，改筛选后自动重连。
            </p>
            <p
              className="text-xs text-muted-foreground"
              data-testid="logs-stream-capacity"
            >
              实时名额 {activeStreams ?? "—"} / {streamMax ?? "—"}
            </p>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            {streaming ? (
              <RadioIcon className="size-4" />
            ) : (
              <ScrollTextIcon className="size-4" />
            )}
            日志条目
            {streaming ? (
              <Badge
                variant={stream.status === "open" ? "default" : "secondary"}
              >
                {stream.status === "open"
                  ? "实时"
                  : streamPaused
                    ? "已暂停"
                    : "连接中"}
              </Badge>
            ) : null}
          </CardTitle>
          <CardDescription>{entriesCardTitle}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {streamEnabled ? (
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => setStreamPaused((value) => !value)}
              >
                {streamPaused ? (
                  <PlayIcon data-icon="inline-start" />
                ) : (
                  <PauseIcon data-icon="inline-start" />
                )}
                {streamPaused ? "继续" : "暂停"}
              </Button>
              {stream.failure ? (
                <Button variant="outline" size="sm" onClick={retryStream}>
                  <RefreshCwIcon data-icon="inline-start" />
                  重新连接
                </Button>
              ) : null}
              <Button variant="ghost" size="sm" onClick={stopStream}>
                <SquareIcon data-icon="inline-start" />
                停止
              </Button>
              {streaming ? (
                <Field orientation="horizontal" className="ml-auto w-auto">
                  <Switch
                    id="logs-autoscroll"
                    size="sm"
                    checked={autoScroll}
                    onCheckedChange={(checked) =>
                      setAutoScroll(checked === true)
                    }
                  />
                  <FieldLabel htmlFor="logs-autoscroll">自动滚动</FieldLabel>
                </Field>
              ) : null}
            </div>
          ) : null}

          {streamEnabled && stream.failure ? (
            <Alert
              variant={
                stream.failure.kind === "unauthenticated"
                  ? "destructive"
                  : "default"
              }
            >
              {stream.failure.kind === "expired" ? (
                <TriangleAlertIcon />
              ) : (
                <CircleAlertIcon />
              )}
              <AlertTitle>
                {logsStreamFailureTitle(stream.failure, atCapacity)}
              </AlertTitle>
              <AlertDescription className="flex flex-col gap-1">
                <span>{stream.failure.message}</span>
                <span>
                  已回退为每 {LOGS_FALLBACK_POLL_MS / 1000} 秒轮询（GET
                  /logs），仍可手动查询/刷新；当前名额 {activeStreams ?? "—"} /{" "}
                  {streamMax ?? "—"}。
                </span>
              </AlertDescription>
            </Alert>
          ) : null}

          {streaming && streamPaused ? (
            <p className="text-xs text-muted-foreground">
              已暂停接收新日志（连接已关闭）；继续会按当前筛选重新建流。
            </p>
          ) : null}

          {streaming ? (
            streamEntries.length === 0 ? (
              <Empty className="border-0">
                <EmptyHeader>
                  <EmptyTitle>正在等待新日志</EmptyTitle>
                  <EmptyDescription>
                    已建立 SSE 流；journald 无新行时每 15 秒发一次心跳。
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <div
                ref={scrollRef}
                data-testid="logs-stream-scroll"
                className="max-h-[60vh] overflow-y-auto"
                onScroll={(event) => {
                  const element = event.currentTarget
                  setAutoScroll(
                    element.scrollHeight -
                      element.scrollTop -
                      element.clientHeight <
                      24
                  )
                }}
              >
                <LogTable entries={streamEntries} />
              </div>
            )
          ) : logsQuery.isPending ? (
            <div className="flex flex-col gap-2">
              {Array.from({ length: 8 }).map((_, index) => (
                <Skeleton key={index} className="h-9 w-full" />
              ))}
            </div>
          ) : unavailable ? (
            // journald 不可用是独立状态：不能再落到“没有匹配的日志”空态。
            <Alert variant="destructive">
              <ScrollTextIcon />
              <AlertTitle>journald 不可用</AlertTitle>
              <AlertDescription>
                {errorMessage(logsQuery.error)}。确认 probe-ui 已加入
                systemd-journal 组，且宿主使用 systemd。
              </AlertDescription>
            </Alert>
          ) : logsQuery.isError ? (
            <Empty className="border-0">
              <EmptyHeader>
                <EmptyTitle>日志加载失败</EmptyTitle>
                <EmptyDescription>
                  {errorMessage(logsQuery.error)}
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent>
                <Button
                  variant="outline"
                  onClick={() => void logsQuery.refetch()}
                >
                  重试
                </Button>
              </EmptyContent>
            </Empty>
          ) : displayEntries.length === 0 ? (
            <Empty className="border-0">
              <EmptyHeader>
                <EmptyTitle>没有匹配的日志</EmptyTitle>
                <EmptyDescription>
                  放宽时间窗或去掉关键字后重试；统计仍可在概览页查看。
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <div className="overflow-x-auto">
              <LogTable entries={displayEntries} />
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

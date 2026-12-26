import { useState } from "react"
import {
  CircleAlertIcon,
  ClipboardListIcon,
  ListFilterIcon,
  RefreshCwIcon,
  SearchIcon,
} from "lucide-react"

import { errorMessage } from "@/api/client"
import {
  AUDIT_RESULTS,
  AUDIT_SINCE_ITEMS,
  DEFAULT_AUDIT_FILTERS,
  useAuditQuery,
  type AuditFilters,
  type AuditResult,
} from "@/api/audit"
import type { AuditEvent } from "@/api/types"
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
import { Spinner } from "@/components/ui/spinner"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { formatNumber, formatTime } from "@/lib/format"

const RESULT_LABELS: Record<AuditResult, string> = {
  ok: "成功 (ok)",
  denied: "拒绝 (denied)",
  failed: "失败 (failed)",
  error: "错误 (error)",
}

const RESULT_ITEMS = [
  { label: "全部结果", value: "all" },
  ...AUDIT_RESULTS.map((result) => ({
    label: RESULT_LABELS[result],
    value: result,
  })),
]

const LIMIT_ITEMS = ["50", "100", "200"].map((value) => ({
  label: `每页 ${value} 条`,
  value,
}))

function resultVariant(
  result: string
): "default" | "secondary" | "destructive" | "outline" {
  if (result === "ok") {
    return "default"
  }
  if (result === "denied" || result === "error") {
    return "destructive"
  }
  if (result === "failed") {
    return "secondary"
  }
  return "outline"
}

function statusClass(status: number): string {
  if (status >= 500) {
    return "text-destructive"
  }
  if (status >= 400) {
    return "text-muted-foreground"
  }
  return ""
}

function AuditRow({ event }: { event: AuditEvent }) {
  return (
    <TableRow>
      <TableCell className="font-mono text-xs whitespace-nowrap text-muted-foreground">
        {formatTime(event.ts_ms)}
      </TableCell>
      <TableCell className="max-w-[16ch] truncate font-mono text-xs">
        {event.actor}
      </TableCell>
      <TableCell className="font-mono text-xs">{event.method}</TableCell>
      <TableCell className="max-w-[34ch] truncate font-mono text-xs">
        {event.path}
      </TableCell>
      <TableCell
        className={`font-mono text-xs tabular-nums ${statusClass(event.status)}`}
      >
        {event.status}
      </TableCell>
      <TableCell>
        <Badge variant={resultVariant(event.result)}>{event.result}</Badge>
      </TableCell>
      <TableCell className="max-w-[20ch] truncate font-mono text-xs">
        {event.action}
      </TableCell>
      <TableCell className="font-mono text-xs whitespace-nowrap">
        {event.client_ip}
      </TableCell>
    </TableRow>
  )
}

function AuditTable({ events }: { events: AuditEvent[] }) {
  return (
    <div className="overflow-x-auto">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="w-40">时间</TableHead>
            <TableHead className="w-32">操作者</TableHead>
            <TableHead className="w-20">方法</TableHead>
            <TableHead>路径</TableHead>
            <TableHead className="w-20">状态码</TableHead>
            <TableHead className="w-24">结果</TableHead>
            <TableHead className="w-36">动作</TableHead>
            <TableHead className="w-32">客户端 IP</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {events.map((event) => (
            <AuditRow key={event.id} event={event} />
          ))}
        </TableBody>
      </Table>
    </div>
  )
}

export function AuditPage() {
  const [draft, setDraft] = useState<AuditFilters>(DEFAULT_AUDIT_FILTERS)
  const [filters, setFilters] = useState<AuditFilters>(DEFAULT_AUDIT_FILTERS)
  const auditQuery = useAuditQuery(filters)

  const pages = auditQuery.data?.pages ?? []
  const events = pages.flatMap((page) => page.events)
  const hasNextPage = auditQuery.hasNextPage === true
  const firstPageError = auditQuery.isError && pages.length === 0
  const firstPagePending = auditQuery.isPending && pages.length === 0
  // 已有页时手动刷新失败：react-query 保留旧页（isRefetchError），不能静默停在
  // 旧数据上——旧行继续显示，但必须给出可重试的错误条。
  const refreshError = auditQuery.isRefetchError

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">审计</h1>
          <p className="text-sm text-muted-foreground">
            管理后台的写操作留痕（登录、规则、配置、重启、改口令、引擎自检）；
            只读，保留 90 天，不含请求体与凭据。
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => void auditQuery.refresh()}
        >
          <RefreshCwIcon data-icon="inline-start" />
          刷新
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>筛选</CardTitle>
          <CardDescription>
            结果分类由 BFF 判定：2xx/3xx=ok，401/403=denied，其余
            4xx=failed，5xx=error；动作为精确匹配，留空表示全部动作。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form
            onSubmit={(event) => {
              event.preventDefault()
              setFilters({ ...draft, action: draft.action.trim() })
            }}
          >
            <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-end">
              <Field className="w-56">
                <FieldLabel htmlFor="audit-action">动作</FieldLabel>
                <Input
                  id="audit-action"
                  value={draft.action}
                  onChange={(event) =>
                    setDraft({ ...draft, action: event.target.value })
                  }
                  placeholder="例如 config.apply"
                  maxLength={64}
                  spellCheck={false}
                />
              </Field>
              <Field className="w-44">
                <FieldLabel>结果</FieldLabel>
                <Select
                  items={RESULT_ITEMS}
                  value={draft.result || "all"}
                  onValueChange={(value) =>
                    setDraft({
                      ...draft,
                      result:
                        value === "all" ? "" : (String(value) as AuditResult),
                    })
                  }
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {RESULT_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Field className="w-44">
                <FieldLabel>时间窗</FieldLabel>
                <Select
                  items={AUDIT_SINCE_ITEMS}
                  value={draft.since}
                  onValueChange={(value) =>
                    setDraft({
                      ...draft,
                      since: String(value) as AuditFilters["since"],
                    })
                  }
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {AUDIT_SINCE_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Field className="w-40">
                <FieldLabel>每页条数</FieldLabel>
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
                  setDraft(DEFAULT_AUDIT_FILTERS)
                  setFilters(DEFAULT_AUDIT_FILTERS)
                }}
              >
                重置
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ClipboardListIcon className="size-4" />
            审计事件
          </CardTitle>
          <CardDescription>
            {firstPagePending
              ? "正在加载审计事件…"
              : `已加载 ${formatNumber(events.length)} 条 · ${
                  hasNextPage ? "还有更早的事件" : "已到最早"
                } · 按时间倒序（同毫秒按 id）`}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {refreshError ? (
            <Alert variant="destructive">
              <CircleAlertIcon />
              <AlertTitle>刷新失败，仍显示上次结果</AlertTitle>
              <AlertDescription className="flex flex-col gap-2">
                <span>{errorMessage(auditQuery.error)}</span>
                <Button
                  variant="outline"
                  size="sm"
                  className="self-start"
                  onClick={() => void auditQuery.refresh()}
                >
                  重试
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}
          {firstPagePending ? (
            <div className="flex flex-col gap-2">
              {Array.from({ length: 8 }).map((_, index) => (
                <Skeleton key={index} className="h-9 w-full" />
              ))}
            </div>
          ) : firstPageError ? (
            <Empty className="border-0">
              <EmptyHeader>
                <EmptyTitle>审计加载失败</EmptyTitle>
                <EmptyDescription>
                  {errorMessage(auditQuery.error)}
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent>
                <Button
                  variant="outline"
                  onClick={() => void auditQuery.refetch()}
                >
                  重试
                </Button>
              </EmptyContent>
            </Empty>
          ) : events.length === 0 ? (
            <Empty className="border-0">
              <EmptyHeader>
                <EmptyTitle>没有匹配的审计事件</EmptyTitle>
                <EmptyDescription>
                  只有已登记的写操作会落库；放宽时间窗或清空动作/结果筛选再试。
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <>
              <AuditTable events={events} />
              {auditQuery.isFetchNextPageError ? (
                <Alert variant="destructive">
                  <CircleAlertIcon />
                  <AlertTitle>加载更多失败</AlertTitle>
                  <AlertDescription className="flex flex-col gap-2">
                    <span>{errorMessage(auditQuery.error)}</span>
                    <Button
                      variant="outline"
                      size="sm"
                      className="self-start"
                      onClick={() => void auditQuery.fetchNextPage()}
                    >
                      重试
                    </Button>
                  </AlertDescription>
                </Alert>
              ) : null}
              {hasNextPage ? (
                <Button
                  variant="outline"
                  className="self-start"
                  disabled={auditQuery.isFetchingNextPage}
                  onClick={() => void auditQuery.fetchNextPage()}
                >
                  {auditQuery.isFetchingNextPage ? (
                    <Spinner data-icon="inline-start" />
                  ) : (
                    <ListFilterIcon data-icon="inline-start" />
                  )}
                  加载更多
                </Button>
              ) : (
                <p className="text-xs text-muted-foreground">
                  已到最早一条；内容由 BFF 审计表保留 90 天。
                </p>
              )}
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

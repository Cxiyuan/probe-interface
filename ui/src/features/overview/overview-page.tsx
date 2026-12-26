import type { ComponentType } from "react"
import { useQueryClient } from "@tanstack/react-query"
import {
  ActivityIcon,
  CircleAlertIcon,
  FilterIcon,
  InboxIcon,
  RefreshCwIcon,
  SendIcon,
  TriangleAlertIcon,
} from "lucide-react"
import { CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts"

import { useHistoryQuery, useOverviewQuery } from "@/api/overview"
import { errorMessage } from "@/api/client"
import type {
  BusinessPayload,
  EnginesPayload,
  HealthPayload,
  OverviewResponse,
  ProbeErrorInfo,
  StatsPayload,
} from "@/api/types"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import { Separator } from "@/components/ui/separator"
import { Skeleton } from "@/components/ui/skeleton"
import {
  formatBytes,
  formatClock,
  formatDuration,
  formatNumber,
  formatRelative,
  formatTime,
} from "@/lib/format"

import { historySamplingMark } from "./history-summary"
import { OverviewModules } from "./module-cards"
import {
  businessLabel,
  businessNotice,
  businessVariant,
  normalizeBusinessState,
  resolveBusiness,
  resolveModules,
} from "./overview-health"

const chartConfig = {
  pps: {
    label: "包/秒",
    color: "var(--chart-1)",
  },
} satisfies ChartConfig

/**
 * `probe.health/engines/stats/error` 在契约里还是自由 dict（`ProbeOverview` 未给这几块
 * 建模），概览页按 UI 视图读取已知字段；字段缺失仍是 undefined，展示逻辑不变。
 * health 的 v1.5.0 子结构（business/modules）见 `api/types.ts` 的 `HealthPayload`。
 */
function probeView<T>(value: { [key: string]: unknown } | null | undefined) {
  return (value ?? null) as T | null
}

function StatCard({
  label,
  value,
  hint,
  icon: Icon,
}: {
  label: string
  value: string
  hint: string
  icon: ComponentType<{ className?: string }>
}) {
  return (
    <Card data-stat={label}>
      <CardHeader>
        <CardDescription className="flex items-center gap-1.5">
          <Icon className="size-3.5" />
          {label}
        </CardDescription>
        <CardTitle className="text-2xl tabular-nums">{value}</CardTitle>
      </CardHeader>
      <CardContent>
        <p className="text-xs text-muted-foreground">{hint}</p>
      </CardContent>
    </Card>
  )
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="truncate text-right font-medium tabular-nums">{value}</dd>
    </div>
  )
}

function OverviewSkeleton() {
  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
      {Array.from({ length: 4 }).map((_, index) => (
        <Card key={index}>
          <CardHeader>
            <Skeleton className="h-3 w-16" />
            <Skeleton className="h-7 w-24" />
          </CardHeader>
          <CardContent>
            <Skeleton className="h-3 w-32" />
          </CardContent>
        </Card>
      ))}
    </div>
  )
}

function probeState(stale: boolean, overview: OverviewResponse) {
  if (stale) {
    // 在线数据和 offline 响应不可得，但上一次成功的数据还在：徽标直接标快照，
    // 避免把“上次成功时可达”说成现在可达。
    return { variant: "secondary" as const, label: "离线（快照）" }
  }
  if (!overview.probe.available) {
    return {
      variant: "destructive" as const,
      label: "探针不可达",
    }
  }
  const engine = probeView<EnginesPayload>(overview.probe.engines)?.engines?.[0]
  if (engine?.state && engine.state !== "available") {
    return { variant: "secondary" as const, label: `引擎 ${engine.state}` }
  }
  // 只表达「探针 API 可达」；业务是否在跑由顶层 business 徽标负责（Kafka C 时
  // probe 进程仍可达，但业务是 stopped，不能在这里显示“运行中”）。
  return { variant: "outline" as const, label: "探针可达" }
}

/** 时间 + 相对时间：「12-24 20:00:00（3 分钟前）」；两者相同时不重复。 */
function timeWithRelative(ms: number | undefined | null): string {
  if (ms === undefined || ms === null) {
    return "—"
  }
  const absolute = formatTime(ms)
  // formatRelative 超过 1 分钟就回落成绝对时间，重复时只显示一次。
  const relative = formatRelative(ms)
  return relative === absolute ? absolute : `${absolute}（${relative}）`
}

function BusinessAlert({ business }: { business: BusinessPayload }) {
  const notice = businessNotice(business)
  if (!notice) {
    return null
  }
  return (
    <Alert variant={notice.tone}>
      <CircleAlertIcon />
      <AlertTitle>{notice.title}</AlertTitle>
      <AlertDescription>
        {notice.detail ? `${notice.detail} · ` : ""}
        状态自 {timeWithRelative(business.since_ms)}
      </AlertDescription>
    </Alert>
  )
}

export function OverviewPage() {
  const queryClient = useQueryClient()
  const overviewQuery = useOverviewQuery()
  const historyQuery = useHistoryQuery()

  if (overviewQuery.isPending) {
    return (
      <div className="flex flex-col gap-4">
        <Skeleton className="h-8 w-40" />
        <OverviewSkeleton />
        <Skeleton className="h-64 w-full" />
      </div>
    )
  }

  const overview = overviewQuery.data
  // 从来没有成功拿到过 payload（首次就 5xx/网络错误）：只能给空态。
  if (!overview) {
    return (
      <Empty className="border">
        <EmptyHeader>
          <EmptyTitle>无法加载概览</EmptyTitle>
          <EmptyDescription>
            {errorMessage(overviewQuery.error)}
          </EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          <Button
            variant="outline"
            onClick={() => void overviewQuery.refetch()}
          >
            重试
          </Button>
        </EmptyContent>
      </Empty>
    )
  }

  // 离线保留（W26）：`retained` 由 useOverviewQuery 在 probe 不可达时打上，数据本身
  // 是上一次成功快照；查询失败时 react-query 也会保留上一次的 data，同样算过期。
  const stale =
    overview.retained === true ||
    (overviewQuery.isError && overview.probe.available)
  const health = probeView<HealthPayload>(overview.probe.health)
  const stats = probeView<StatsPayload>(overview.probe.stats)
  const probeError = probeView<ProbeErrorInfo>(overview.probe.error)
  const business = resolveBusiness(health, stats)
  const businessState = business ? normalizeBusinessState(business.state) : null
  const modules = resolveModules(health, stats)
  const engineStats = stats?.engines?.[0]
  const state = probeState(stale, overview)
  const history = historyQuery.data ?? null
  const samples = history?.samples ?? []
  const chartData = samples.map((sample) => ({
    ts_ms: sample.ts_ms,
    pps: sample.captured_pps_1s,
  }))
  // 采样趋势单独一套 pending/error/empty：以前 `?? []` 把请求失败当成
  // “没有采样”，用户看不到错误也无法重试。旧数据在 error 时标过期。
  const historyError: unknown = historyQuery.isError ? historyQuery.error : null
  const historyStale = historyError !== null && history !== null
  // 抽样标记：`sampled=true` 时曲线是等距子集，必须画在标题旁（QA P1）。
  const samplingMark = historySamplingMark(history)
  const lastRate = stats?.rates?.captured?.last_1s
  const liveError = overviewQuery.isError
    ? errorMessage(overviewQuery.error)
    : `${probeError?.code ?? "probe_unreachable"} · ${
        probeError?.message ?? "无法连接 probe"
      }`

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">概览</h1>
          <p className="text-sm text-muted-foreground">
            探针实时状态与采样趋势 · 每 5 秒刷新
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {businessState ? (
            <Badge
              variant={businessVariant(businessState)}
              title={`business.state=${businessState}${
                business?.control_enabled === false ? " · 仅观测/未接管" : ""
              }`}
            >
              {`业务 ${businessLabel(businessState)}`}
            </Badge>
          ) : null}
          {business?.control_enabled === false ? (
            <Badge variant="outline">仅观测/未接管</Badge>
          ) : null}
          <Badge variant={state.variant}>{state.label}</Badge>
          {overview.cached && !stale ? (
            <Badge variant="secondary">缓存</Badge>
          ) : null}
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void queryClient.invalidateQueries({ queryKey: ["overview"] })
              void queryClient.invalidateQueries({ queryKey: ["history"] })
            }}
          >
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
        </div>
      </div>

      {business ? <BusinessAlert business={business} /> : null}

      {stale ? (
        <Alert>
          <CircleAlertIcon />
          <AlertTitle>探针离线，展示上次成功数据</AlertTitle>
          <AlertDescription>
            {`数据过期 · 生成于 ${timeWithRelative(
              overview.generated_at_ms
            )} · ${liveError}。恢复后自动刷新，业务/模块/统计在恢复前保持这一份快照。`}
          </AlertDescription>
        </Alert>
      ) : !overview.probe.available ? (
        <Alert variant="destructive">
          <CircleAlertIcon />
          <AlertTitle>探针 API 不可达</AlertTitle>
          <AlertDescription>
            {probeError?.code ?? "probe_unreachable"} ·{" "}
            {probeError?.message ?? "无法连接 probe"}
            。管理后台仍在运行，已隐藏探针实时数据。
          </AlertDescription>
        </Alert>
      ) : null}

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="抓包"
          value={formatNumber(stats?.captured?.packets)}
          hint={`${formatBytes(stats?.captured?.bytes)} · ${formatNumber(
            lastRate?.packets
          )} pps`}
          icon={InboxIcon}
        />
        <StatCard
          label="命中规则"
          value={formatNumber(stats?.matched?.packets)}
          hint={`已过滤 ${formatNumber(stats?.filtered_out?.packets)} 包`}
          icon={FilterIcon}
        />
        <StatCard
          label="送入引擎"
          value={formatNumber(stats?.accepted?.packets)}
          hint={`队列丢弃 ${formatNumber(stats?.queue_drops?.packets)} 包`}
          icon={SendIcon}
        />
        <StatCard
          label="引擎发送"
          value={formatNumber(engineStats?.sent?.packets)}
          hint={`错误 ${formatNumber(engineStats?.send_errors?.packets)} · MTU ${formatNumber(
            engineStats?.mtu_errors?.packets
          )}`}
          icon={ActivityIcon}
        />
      </div>

      <section className="flex flex-col gap-3">
        <div>
          <h2 className="text-base font-semibold tracking-tight">模块健康</h2>
          <p className="text-sm text-muted-foreground">
            contract-v1.5.0 modules · 状态取自 probe 上报
            {stale ? "（离线快照）" : ""}
          </p>
        </div>
        <OverviewModules modules={modules} />
      </section>

      <Card>
        <CardHeader>
          <CardTitle>抓包速率</CardTitle>
          {samplingMark ? (
            <CardAction>
              <Badge
                variant="secondary"
                title="history.sampled=true · 序列是窗口内等距子集，count 不是窗口里的真实条数"
              >
                {samplingMark}
              </Badge>
            </CardAction>
          ) : null}
          <CardDescription>
            {history
              ? `最近 ${history.requested} · 来源 ${
                  history.source === "sqlite" ? "落库采样" : "内存采样"
                }`
              : "采样趋势按 15 分钟窗口加载"}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {historyQuery.isPending ? (
            <Skeleton className="h-60 w-full" />
          ) : history === null && historyError !== null ? (
            <Alert variant="destructive">
              <CircleAlertIcon />
              <AlertTitle>采样趋势加载失败</AlertTitle>
              <AlertDescription className="flex flex-col gap-2">
                <span>{errorMessage(historyError)}</span>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void historyQuery.refetch()}
                >
                  重试
                </Button>
              </AlertDescription>
            </Alert>
          ) : (
            <div className="flex flex-col gap-3">
              {historyStale ? (
                <Alert>
                  <TriangleAlertIcon />
                  <AlertTitle>采样趋势可能已过期</AlertTitle>
                  <AlertDescription className="flex flex-col gap-2">
                    <span>
                      最近一次采样请求失败：{errorMessage(historyError)}
                      ；下图仍是上一次成功的数据。
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => void historyQuery.refetch()}
                    >
                      重试
                    </Button>
                  </AlertDescription>
                </Alert>
              ) : null}
              {chartData.length === 0 ? (
                <Empty className="border-0">
                  <EmptyHeader>
                    <EmptyTitle>暂无采样</EmptyTitle>
                    <EmptyDescription>
                      采样器启动后每 5 秒记录一次；等待一个周期后再看。
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <ChartContainer config={chartConfig} className="h-60 w-full">
                  <LineChart data={chartData} margin={{ left: 0, right: 12 }}>
                    <CartesianGrid vertical={false} />
                    <XAxis
                      dataKey="ts_ms"
                      type="number"
                      domain={["dataMin", "dataMax"]}
                      tickLine={false}
                      axisLine={false}
                      tickMargin={8}
                      minTickGap={32}
                      tickFormatter={(value: unknown) =>
                        formatClock(Number(value))
                      }
                    />
                    <YAxis
                      width={48}
                      tickLine={false}
                      axisLine={false}
                      tickFormatter={(value: unknown) =>
                        formatNumber(Number(value))
                      }
                    />
                    <ChartTooltip
                      cursor={false}
                      content={
                        <ChartTooltipContent
                          labelFormatter={(value: unknown) =>
                            formatTime(Number(value))
                          }
                        />
                      }
                    />
                    <Line
                      dataKey="pps"
                      type="monotone"
                      stroke="var(--color-pps)"
                      strokeWidth={2}
                      dot={false}
                      isAnimationActive={false}
                    />
                  </LineChart>
                </ChartContainer>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>探针版本</CardTitle>
            <CardDescription>{overview.probe.base_url}</CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="flex flex-col gap-2 text-sm">
              <InfoRow label="probe 版本" value={health?.version ?? "—"} />
              <InfoRow label="契约" value={health?.contract ?? "—"} />
              <InfoRow
                label="运行时长"
                value={formatDuration(health?.uptime_ms)}
              />
              <InfoRow
                label="BFF 版本"
                value={`${overview.bff.version} (${overview.bff.phase})`}
              />
              <InfoRow
                label="BFF 运行时长"
                value={formatDuration(overview.bff.uptime_s * 1000)}
              />
            </dl>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>系统状态</CardTitle>
            <CardDescription>{overview.probe.unit}</CardDescription>
          </CardHeader>
          <CardContent>
            {overview.system.degraded ? (
              <Alert className="mb-3">
                <CircleAlertIcon />
                <AlertTitle>部分信息不可读</AlertTitle>
                <AlertDescription>
                  systemctl 或 /proc 不可用，对应字段显示为 “—”。
                </AlertDescription>
              </Alert>
            ) : null}
            <dl className="flex flex-col gap-2 text-sm">
              <InfoRow
                label="unit"
                value={
                  overview.system.unit
                    ? `${overview.system.unit.active_state}/${overview.system.unit.sub_state}`
                    : "—"
                }
              />
              <InfoRow
                label="PID"
                value={formatNumber(overview.system.process?.pid)}
              />
              <InfoRow
                label="重启次数"
                value={formatNumber(overview.system.unit?.restarts)}
              />
              <InfoRow
                label="线程"
                value={formatNumber(overview.system.process?.threads)}
              />
              <InfoRow
                label="RSS"
                value={formatBytes(overview.system.process?.rss_bytes)}
              />
            </dl>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>采样器</CardTitle>
            <CardDescription>
              每 {overview.sampler.interval_s}s 采样
            </CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="flex flex-col gap-2 text-sm">
              <InfoRow
                label="内存样本"
                value={formatNumber(overview.sampler.samples)}
              />
              <InfoRow
                label="内存保留"
                value={formatDuration(overview.sampler.retention_s * 1000)}
              />
              <InfoRow
                label="落库保留"
                value={formatDuration(
                  overview.sampler.persist_retention_s * 1000
                )}
              />
              <InfoRow
                label="最近采样"
                value={formatRelative(overview.sampler.last_ts_ms)}
              />
              <InfoRow
                label="采样/落库错误"
                value={`${overview.sampler.errors} / ${overview.sampler.persist_errors}`}
              />
            </dl>
            <Separator className="my-3" />
            <p className="text-xs text-muted-foreground">
              页面生成于 {formatTime(overview.generated_at_ms)}
            </p>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}

import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import {
  DownloadIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react"
import { toast } from "sonner"

import { errorMessage } from "@/api/client"
import {
  createRule,
  deleteRule,
  deleteRules,
  exportRules,
  importRules,
  updateRule,
  useRulesQuery,
  type RuleInput,
} from "@/api/rules"
import type { ImportResult, Rule, RuleFilters } from "@/api/types"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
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
import { Switch } from "@/components/ui/switch"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { formatIso } from "@/lib/format"

import { importDryRunSummary, importValidationScope } from "./rules-import"

const PROTO_ITEMS = [
  { label: "任意", value: "any" },
  { label: "TCP", value: "tcp" },
  { label: "UDP", value: "udp" },
]

const EMPTY_FILTERS: RuleFilters = { src_ip: "", dst_ip: "", proto: "any" }

function RuleForm({ initial, onDone }: { initial?: Rule; onDone: () => void }) {
  const queryClient = useQueryClient()
  const [srcIp, setSrcIp] = useState(initial?.src_ip ?? "any")
  const [dstIp, setDstIp] = useState(initial?.dst_ip ?? "any")
  const [dstPort, setDstPort] = useState(String(initial?.dst_port ?? "any"))
  // 初始值必须原样保留 `any`：以前把 any 当成 tcp，编辑“不限制协议”的规则
  // 一保存就静默变成 TCP 规则。
  const [proto, setProto] = useState(initial?.proto ?? "any")

  const mutation = useMutation({
    mutationFn: () => {
      const body: RuleInput = {
        src_ip: srcIp.trim() || "any",
        dst_ip: dstIp.trim() || "any",
        dst_port: /^\d+$/.test(dstPort.trim())
          ? Number(dstPort.trim())
          : dstPort.trim() || "any",
        proto,
      }
      return initial ? updateRule(initial.id, body) : createRule(body)
    },
    onSuccess: (result) => {
      toast.success(initial ? "规则已更新" : "规则已创建", {
        description: `#${result.rule.id} ${result.rule.src_ip} → ${result.rule.dst_ip}:${result.rule.dst_port} ${result.rule.proto}`,
      })
      void queryClient.invalidateQueries({ queryKey: ["rules"] })
      onDone()
    },
    onError: (error) => {
      toast.error("保存规则失败", { description: errorMessage(error) })
    },
  })

  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => {
        event.preventDefault()
        mutation.mutate()
      }}
    >
      <FieldGroup>
        <Field>
          <FieldLabel htmlFor="rule-src">源 IP</FieldLabel>
          <Input
            id="rule-src"
            value={srcIp}
            onChange={(event) => setSrcIp(event.target.value)}
            placeholder="any 或 192.0.2.10"
            spellCheck={false}
          />
          <FieldDescription>填 any 表示不限制源地址。</FieldDescription>
        </Field>
        <Field>
          <FieldLabel htmlFor="rule-dst">目的 IP</FieldLabel>
          <Input
            id="rule-dst"
            value={dstIp}
            onChange={(event) => setDstIp(event.target.value)}
            placeholder="any 或 198.51.100.0/24"
            spellCheck={false}
          />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field>
            <FieldLabel htmlFor="rule-port">目的端口</FieldLabel>
            <Input
              id="rule-port"
              value={dstPort}
              onChange={(event) => setDstPort(event.target.value)}
              placeholder="any 或 443"
              spellCheck={false}
            />
          </Field>
          <Field>
            <FieldLabel>协议</FieldLabel>
            <Select
              items={PROTO_ITEMS}
              value={proto}
              onValueChange={(value) => setProto(String(value))}
            >
              <SelectTrigger className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {PROTO_ITEMS.map((item) => (
                    <SelectItem key={item.value} value={item.value}>
                      {item.label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </Field>
        </div>
      </FieldGroup>
      <DialogFooter>
        <Button
          type="button"
          variant="outline"
          onClick={onDone}
          disabled={mutation.isPending}
        >
          取消
        </Button>
        <Button type="submit" disabled={mutation.isPending}>
          {mutation.isPending ? <Spinner data-icon="inline-start" /> : null}
          {initial ? "保存修改" : "创建规则"}
        </Button>
      </DialogFooter>
    </form>
  )
}

function RuleDialog({
  open,
  onOpenChange,
  rule,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  rule?: Rule
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            {rule ? `编辑规则 #${rule.id}` : "新建规则"}
          </DialogTitle>
          <DialogDescription>
            规则写操作经 probe 的 /api/v1/filters 串行落库，BFF 不直接改
            filters.db。
          </DialogDescription>
        </DialogHeader>
        {open ? (
          <RuleForm initial={rule} onDone={() => onOpenChange(false)} />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}

function ImportDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const queryClient = useQueryClient()
  const [text, setText] = useState("")
  const [dryRun, setDryRun] = useState(true)
  const [result, setResult] = useState<ImportResult | null>(null)

  const mutation = useMutation({
    mutationFn: () => {
      const parsed: unknown = JSON.parse(text)
      const rules = Array.isArray(parsed)
        ? parsed
        : (parsed as { rules?: unknown[] }).rules
      if (!Array.isArray(rules)) {
        throw new Error("JSON 必须是规则数组，或含 rules 数组的对象")
      }
      return importRules(rules, dryRun)
    },
    onSuccess: (payload) => {
      setResult(payload)
      if (!payload.dry_run) {
        void queryClient.invalidateQueries({ queryKey: ["rules"] })
        toast.success("导入完成", {
          description: `创建 ${payload.created ?? 0} 条，失败 ${payload.failed ?? 0} 条`,
        })
      }
    },
    onError: (error) => {
      toast.error("导入失败", { description: errorMessage(error) })
    },
  })

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>导入规则</DialogTitle>
          <DialogDescription>
            粘贴导出文件内容（probe.rules/v1），先试运行校验再正式导入。
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-4">
          <Field>
            <FieldLabel htmlFor="import-json">规则 JSON</FieldLabel>
            <Textarea
              id="import-json"
              value={text}
              onChange={(event) => setText(event.target.value)}
              rows={8}
              className="font-mono text-xs"
              placeholder='{"schema":"probe.rules/v1","rules":[...]}'
            />
          </Field>
          <Field orientation="horizontal">
            <Switch
              id="import-dry-run"
              checked={dryRun}
              onCheckedChange={setDryRun}
            />
            <FieldLabel htmlFor="import-dry-run">
              只试运行（不写 probe）
            </FieldLabel>
          </Field>
          {result ? (
            <div className="flex flex-col gap-2 rounded-lg border p-3 text-sm">
              <div className="flex items-center gap-2">
                <Badge variant={result.dry_run ? "secondary" : "default"}>
                  {result.dry_run ? "试运行" : "已导入"}
                </Badge>
                <span
                  className="text-muted-foreground"
                  data-validation={
                    result.dry_run
                      ? importValidationScope(result.validation)
                      : undefined
                  }
                >
                  {result.dry_run
                    ? importDryRunSummary(result)
                    : `成功 ${result.created ?? 0} · 失败 ${result.failed ?? 0}`}
                </span>
              </div>
              {result.results?.some((item) => !item.ok) ? (
                <ul className="flex flex-col gap-1 text-xs text-destructive">
                  {result.results
                    .filter((item) => !item.ok)
                    .map((item) => (
                      <li key={item.index}>
                        第 {item.index + 1} 条：{item.error?.message ?? "失败"}
                      </li>
                    ))}
                </ul>
              ) : null}
            </div>
          ) : null}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
          <Button
            onClick={() => mutation.mutate()}
            disabled={mutation.isPending || !text.trim()}
          >
            {mutation.isPending ? <Spinner data-icon="inline-start" /> : null}
            {dryRun ? "试运行" : "正式导入"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function RulesPage() {
  const queryClient = useQueryClient()
  const [filters, setFilters] = useState<RuleFilters>(EMPTY_FILTERS)
  const [draft, setDraft] = useState<RuleFilters>(EMPTY_FILTERS)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [editing, setEditing] = useState<Rule | undefined>(undefined)
  const [importOpen, setImportOpen] = useState(false)
  const [deleting, setDeleting] = useState<Rule | null>(null)
  const [batchOpen, setBatchOpen] = useState(false)
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const rulesQuery = useRulesQuery(filters)
  const rules = rulesQuery.data?.rules ?? []

  const singleDelete = useMutation({
    mutationFn: (id: number) => deleteRule(id),
    onSuccess: () => {
      toast.success("规则已删除")
      setDeleting(null)
      void queryClient.invalidateQueries({ queryKey: ["rules"] })
    },
    onError: (error) => {
      toast.error("删除失败", { description: errorMessage(error) })
    },
  })

  const batchDelete = useMutation({
    mutationFn: (ids: number[]) => deleteRules(ids),
    onSuccess: (result) => {
      toast.success("批量删除完成", {
        description: `删除 ${result.deleted} 条`,
      })
      setSelected(new Set())
      setBatchOpen(false)
      void queryClient.invalidateQueries({ queryKey: ["rules"] })
    },
    onError: (error) => {
      toast.error("批量删除失败", { description: errorMessage(error) })
    },
  })

  const exportMutation = useMutation({
    mutationFn: exportRules,
    onSuccess: (payload) => {
      const blob = new Blob([JSON.stringify(payload, null, 2)], {
        type: "application/json",
      })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement("a")
      anchor.href = url
      anchor.download = "probe-rules.json"
      anchor.click()
      URL.revokeObjectURL(url)
      toast.success("已导出规则", {
        description: `${payload.count} 条（${payload.schema}）`,
      })
    },
    onError: (error) => {
      toast.error("导出失败", { description: errorMessage(error) })
    },
  })

  const allSelected =
    rules.length > 0 && rules.every((rule) => selected.has(rule.id))

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">规则</h1>
          <p className="text-sm text-muted-foreground">
            过滤规则经 probe 落库；BFF 只做契约适配与导入导出。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => exportMutation.mutate()}
            disabled={exportMutation.isPending}
          >
            <DownloadIcon data-icon="inline-start" />
            导出
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={() => setImportOpen(true)}
          >
            <UploadIcon data-icon="inline-start" />
            导入
          </Button>
          <Button
            size="sm"
            onClick={() => {
              setEditing(undefined)
              setDialogOpen(true)
            }}
          >
            <PlusIcon data-icon="inline-start" />
            新建规则
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>筛选</CardTitle>
          <CardDescription>
            只把这些字段透传给 probe；其它查询参数会被丢弃。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(event) => {
              event.preventDefault()
              setFilters(draft)
              setSelected(new Set())
            }}
          >
            <Field className="w-44">
              <FieldLabel htmlFor="filter-src">源 IP</FieldLabel>
              <Input
                id="filter-src"
                value={draft.src_ip}
                onChange={(event) =>
                  setDraft({ ...draft, src_ip: event.target.value })
                }
                placeholder="任意"
                spellCheck={false}
              />
            </Field>
            <Field className="w-44">
              <FieldLabel htmlFor="filter-dst">目的 IP</FieldLabel>
              <Input
                id="filter-dst"
                value={draft.dst_ip}
                onChange={(event) =>
                  setDraft({ ...draft, dst_ip: event.target.value })
                }
                placeholder="任意"
                spellCheck={false}
              />
            </Field>
            <Field className="w-28">
              <FieldLabel>协议</FieldLabel>
              <Select
                items={PROTO_ITEMS}
                value={draft.proto}
                onValueChange={(value) =>
                  setDraft({ ...draft, proto: String(value) })
                }
              >
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {PROTO_ITEMS.map((item) => (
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
              筛选
            </Button>
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                setDraft(EMPTY_FILTERS)
                setFilters(EMPTY_FILTERS)
                setSelected(new Set())
              }}
            >
              重置
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              aria-label="刷新规则"
              onClick={() => void rulesQuery.refetch()}
            >
              <RefreshCwIcon />
            </Button>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2">
          <div>
            <CardTitle>规则列表</CardTitle>
            <CardDescription>
              共 {rulesQuery.data?.count ?? rules.length} 条
              {selected.size > 0 ? ` · 已选 ${selected.size} 条` : ""}
            </CardDescription>
          </div>
          {selected.size > 0 ? (
            <Button
              variant="destructive"
              size="sm"
              onClick={() => setBatchOpen(true)}
            >
              <Trash2Icon data-icon="inline-start" />
              删除选中
            </Button>
          ) : null}
        </CardHeader>
        <CardContent>
          {rulesQuery.isPending ? (
            <div className="flex flex-col gap-2">
              {Array.from({ length: 5 }).map((_, index) => (
                <Skeleton key={index} className="h-10 w-full" />
              ))}
            </div>
          ) : rulesQuery.isError ? (
            <Empty className="border-0">
              <EmptyHeader>
                <EmptyTitle>规则加载失败</EmptyTitle>
                <EmptyDescription>
                  {errorMessage(rulesQuery.error)}
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent>
                <Button
                  variant="outline"
                  onClick={() => void rulesQuery.refetch()}
                >
                  重试
                </Button>
              </EmptyContent>
            </Empty>
          ) : rules.length === 0 ? (
            <Empty className="border-0">
              <EmptyHeader>
                <EmptyTitle>没有匹配的规则</EmptyTitle>
                <EmptyDescription>
                  调整筛选条件，或新建第一条规则。
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-10">
                      <Checkbox
                        checked={allSelected}
                        onCheckedChange={(checked) =>
                          setSelected(
                            checked
                              ? new Set(rules.map((rule) => rule.id))
                              : new Set()
                          )
                        }
                        aria-label="全选"
                      />
                    </TableHead>
                    <TableHead className="w-16">ID</TableHead>
                    <TableHead>源 IP</TableHead>
                    <TableHead>目的 IP</TableHead>
                    <TableHead>端口</TableHead>
                    <TableHead>协议</TableHead>
                    <TableHead>更新时间</TableHead>
                    <TableHead className="w-24 text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rules.map((rule) => (
                    <TableRow key={rule.id}>
                      <TableCell>
                        <Checkbox
                          checked={selected.has(rule.id)}
                          onCheckedChange={(checked) => {
                            const next = new Set(selected)
                            if (checked) {
                              next.add(rule.id)
                            } else {
                              next.delete(rule.id)
                            }
                            setSelected(next)
                          }}
                          aria-label={`选择规则 ${rule.id}`}
                        />
                      </TableCell>
                      <TableCell className="tabular-nums">{rule.id}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {rule.src_ip}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {rule.dst_ip}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {String(rule.dst_port)}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline">
                          {rule.proto.toUpperCase()}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {formatIso(rule.updated_at ?? rule.created_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex justify-end gap-1">
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            aria-label={`编辑规则 ${rule.id}`}
                            onClick={() => {
                              setEditing(rule)
                              setDialogOpen(true)
                            }}
                          >
                            <PencilIcon />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            aria-label={`删除规则 ${rule.id}`}
                            onClick={() => setDeleting(rule)}
                          >
                            <Trash2Icon />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
          {rulesQuery.isFetching && !rulesQuery.isPending ? (
            <p className="mt-2 flex items-center gap-1.5 text-xs text-muted-foreground">
              <Spinner className="size-3" /> 正在刷新…
            </p>
          ) : null}
        </CardContent>
      </Card>

      <RuleDialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        rule={editing}
      />
      <ImportDialog open={importOpen} onOpenChange={setImportOpen} />

      <AlertDialog
        open={deleting !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleting(null)
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除规则 #{deleting?.id}？</AlertDialogTitle>
            <AlertDialogDescription>
              删除后 probe 会重建内存快照；此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (deleting) {
                  singleDelete.mutate(deleting.id)
                }
              }}
            >
              删除
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={batchOpen} onOpenChange={setBatchOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              删除选中的 {selected.size} 条规则？
            </AlertDialogTitle>
            <AlertDialogDescription>
              批量删除会逐条交给 probe；已删除的规则无法恢复。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => batchDelete.mutate(Array.from(selected))}
            >
              删除
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

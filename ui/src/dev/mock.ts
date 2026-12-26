import { http, HttpResponse } from "msw"
import { setupWorker } from "msw/browser"

import { API_PREFIX } from "@/api/contract"
import type { MockApiPath } from "@/api/contract"
import type {
  AuditEvent,
  AuditListResponse,
  BusinessPayload,
  ConfigApplyResult,
  ConfigDraft,
  ConfigRevision,
  ConfigRevisionsResponse,
  ConfigRollbackResult,
  ConfigValidationResult,
  EffectiveConfigResponse,
  EnginesPayload,
  HistoryResponse,
  LogEntry,
  LogsResponse,
  ModulesPayload,
  OverviewResponse,
  Rule,
  RuleInput,
  RulesResponse,
  SessionResponse,
  SettingsResponse,
  StatsSample,
  VersionResponse,
} from "@/api/types"

/**
 * mock 的路由名同样来自生成契约（`paths`）：端点改名/删除会让 e2e 的 mock 直接
 * 编译失败，而不是静默返回 404。
 */
function apiRoute(path: MockApiPath): string {
  return `${API_PREFIX}${path}`
}

const counter = (packets: number, bytes: number) => ({ packets, bytes })

const session: SessionResponse = {
  authenticated: true,
  username: "admin",
  csrf_token: "mock-csrf-token",
  expires_at: Math.floor(Date.now() / 1000) + 3600,
  phase: "P0",
}

// mock 登录态放在 localStorage 里，让 e2e 能在页面加载前用 initScript 置成匿名：
// - 键不存在（默认）：已登录，`VITE_MOCK=1 npm run dev` 的人工预览体验不变；
// - "0"：匿名，`/auth/session` 返回 authenticated:false，访问 `/` 会被守卫送到 /login；
// - 登录/初始化写入 "1"，登出写回 "0"（真实 BFF 里这是 HttpOnly Cookie 的语义）。
const AUTH_STORAGE_KEY = "probe-ui-mock-auth"
// 只为了让 e2e 有一条稳定的失败路径：口令短于真实 BFF 的最小长度时返回 401。
const MIN_PASSWORD_LEN = 12

function authStorage(): Storage | null {
  try {
    return window.localStorage
  } catch {
    return null
  }
}

function isAuthenticated(): boolean {
  return authStorage()?.getItem(AUTH_STORAGE_KEY) !== "0"
}

function setAuthenticated(value: boolean): void {
  authStorage()?.setItem(AUTH_STORAGE_KEY, value ? "1" : "0")
}

function sessionPayload(authenticated: boolean): SessionResponse {
  if (authenticated) {
    return { ...session, authenticated: true }
  }
  return {
    authenticated: false,
    username: null,
    csrf_token: null,
    expires_at: null,
    phase: session.phase,
  }
}

// `?mock=offline` 断言「从来没有成功数据」的离线空态；本批还新增两种模式：
// - `?mock=business-stopped`：connector 上报 Kafka C，probe 业务已停止（业务/模块卡都要变）；
// - `?mock=offline-after-good`：先返回成功态，置 `probe-ui-mock-probe-down=1` 后不可达，
//   用来断言「离线保留上次成功数据 + 过期标记」。
function pageMockMode(): string {
  if (typeof window === "undefined") {
    return ""
  }
  return new URLSearchParams(window.location.search).get("mock") ?? ""
}

// 与 `AUTH_STORAGE_KEY` 同样放 localStorage：e2e 可以在页面加载后把 mock 切成不可达，
// 不需要刷新 URL（刷新会卸载概览页，丢掉“上次成功数据”的组件内快照）。
const PROBE_DOWN_KEY = "probe-ui-mock-probe-down"

function probeDownRequested(): boolean {
  try {
    return window.localStorage.getItem(PROBE_DOWN_KEY) === "1"
  } catch {
    return false
  }
}

const MOCK_CONTRACT = "contract-v1.5.0"
const MOCK_UPTIME_MS = 42_300_000

/** v1.5.0 顶层 `business`：Kafka C 时 probe 业务是 stopped（不是 running）。 */
function healthBusiness(kafkaStopped: boolean, now: number): BusinessPayload {
  if (kafkaStopped) {
    return {
      state: "stopped",
      reason: "kafka_unavailable",
      since_ms: now - 90_000,
      control_enabled: true,
      last_error: null,
    }
  }
  return {
    state: "running",
    reason: null,
    since_ms: now - 3_600_000,
    control_enabled: true,
    last_error: null,
  }
}

/**
 * v1.5.0 顶层 `modules`：Kafka C 时 capture/flow/spool/suricata 都停，connector 报 C，
 * kafka 派生为 unavailable（期望态），legacy `capture.state`/`flow.state` 仍固定 running。
 */
function healthModules(kafkaStopped: boolean, now: number): ModulesPayload {
  const runtime = kafkaStopped ? "stopped" : "running"
  const handoff = {
    enabled: true,
    dir: "/var/lib/probe/spool/handoff",
    linked_segments: kafkaStopped ? 10 : 12,
    pending_links: kafkaStopped ? 0 : 1,
    errors: 0,
    last_error: null,
  }
  return {
    capture: {
      state: "running",
      runtime_state: runtime,
      interface: "eth1",
      captured: counter(12_884_901, 8_120_445_120),
      matched: counter(11_902_441, 7_540_223_001),
      filtered_out: counter(982_460, 580_222_119),
      accepted: counter(11_902_441, 7_540_223_001),
      queue_drops: counter(128, 81_920),
      all_down_drops: counter(12, 7_680),
    },
    flow: {
      state: "running",
      runtime_state: runtime,
      active_flows: kafkaStopped ? 0 : 4_127,
      deny_cache_entries: kafkaStopped ? 0 : 63,
      buffered_fragments: 0,
      buffered_fragment_bytes: 0,
      fragments: {
        buffered: 0,
        released: 1_201,
        dropped: 4,
        overflows: 2,
        timeouts: 11,
      },
    },
    spool: {
      enabled: true,
      running: !kafkaStopped,
      state: kafkaStopped ? "stopped" : "normal",
      degraded: false,
      used_bytes: kafkaStopped ? 734_003_200 : 812_000_000,
      max_bytes: 4_294_967_296,
      segment_bytes: 67_108_864,
      segment_count: kafkaStopped ? 10 : 12,
      current_segment_bytes: kafkaStopped ? 0 : 12_845_056,
      queue_depth: kafkaStopped ? 0 : 3,
      queue_bytes: kafkaStopped ? 0 : 196_608,
      queue_drops: 128,
      write_errors: 0,
      fsync_errors: 0,
      handoff,
    },
    zeek: {
      state: "available",
      local_veth: "zeek-out",
      peer_veth: "zeek-in",
      available: true,
      detail: "link up",
      checked_at_ms: now - 1_200,
      sent: counter(11_902_441, 7_540_223_001),
      send_errors: counter(3, 1_920),
      mtu_errors: counter(0, 0),
      unavailable_drops: counter(0, 0),
    },
    connector: {
      enabled: true,
      state: kafkaStopped ? "C" : "A",
      stale: false,
      last_state: kafkaStopped ? "C" : "A",
      epoch: kafkaStopped ? 8 : 7,
      pid: 12_345,
      updated_at_ms: now - 900,
      age_ms: 900,
      reason: kafkaStopped ? "kafka unavailable: metadata timeout" : null,
      detail: kafkaStopped
        ? "connector 状态文件 fresh=C"
        : "connector 状态文件 fresh=A",
    },
    kafka: {
      state: kafkaStopped ? "unavailable" : "available",
      business: kafkaStopped ? "stopped" : "running",
      derived: true,
      source: "connector_control_state",
      detail: "connector 期望业务态，非真实 Kafka broker 探活",
    },
    suricata: {
      enabled: true,
      state: kafkaStopped ? "stopped" : "active",
      handoff,
      container: "not_observed",
      detail: kafkaStopped
        ? "业务已停止，feed 暂停；容器不受 probe 管理"
        : "handoff 正常，feed 活跃；容器未观测",
    },
  }
}

function overview(kafkaStopped = false): OverviewResponse {
  const now = Date.now()
  const uptime = MOCK_UPTIME_MS
  return {
    generated_at_ms: now,
    cached: false,
    bff: {
      version: "0.0.0-dev+mock",
      phase: "P0",
      contract: "ui/v1",
      uptime_s: 3600,
    },
    probe: {
      available: true,
      base_url: "http://127.0.0.1:8787",
      unit: "probe.service",
      health: {
        status: "ok",
        version: "v1.1.2-mock",
        contract: MOCK_CONTRACT,
        uptime_ms: uptime,
        business: healthBusiness(kafkaStopped, now),
        modules: healthModules(kafkaStopped, now),
      },
      engines: {
        checked_at_ms: now,
        engines: [
          {
            engine: "zeek",
            veth: "zeek-out",
            peer: "zeek-in",
            state: "available",
            available: true,
            detail: "link up",
            effective_mtu: 1500,
            mtu_errors: 0,
          },
        ],
      },
      stats: {
        uptime_ms: uptime,
        captured: counter(12_884_901, 8_120_445_120),
        matched: counter(11_902_441, 7_540_223_001),
        filtered_out: counter(982_460, 580_222_119),
        accepted: counter(11_902_441, 7_540_223_001),
        queue_drops: counter(128, 81_920),
        all_down_drops: counter(12, 7_680),
        rates: {
          captured: {
            last_1s: counter(18_420, 11_468_800),
            last_5s: counter(92_100, 57_344_000),
            last_60s: counter(1_105_200, 688_128_000),
          },
        },
        engines: [
          {
            engine: "zeek",
            sent: counter(11_902_441, 7_540_223_001),
            send_errors: counter(3, 1_920),
            mtu_errors: counter(0, 0),
            unavailable_drops: counter(0, 0),
            rates: {
              last_1s: counter(18_400, 11_468_000),
              last_5s: counter(92_000, 57_340_000),
              last_60s: counter(1_104_000, 688_000_000),
            },
          },
        ],
      },
      error: null,
    },
    system: {
      unit: {
        unit: "probe.service",
        active_state: "active",
        sub_state: "running",
        main_pid: 812,
        restarts: 2,
        exec_main_start: "Thu 2026-12-24 20:00:00 UTC",
      },
      process: {
        pid: 812,
        state: "S",
        threads: 6,
        rss_bytes: 48_234_496,
      },
      degraded: false,
    },
    sampler: {
      interval_s: 5,
      retention_s: 3600,
      samples: 720,
      errors: 0,
      last_ts_ms: now - 1200,
      persist_retention_s: 86_400,
      persist_errors: 0,
    },
  }
}

// 与 BFF 的 `_cache_is_fresh` 同语义：since 之后没有新采样、且缓存还新，就回缓存
// （`cached=true`，`generated_at_ms` 不变）。按 mock 模式分开缓存，避免切模式串味。
const overviewCache = new Map<string, OverviewResponse>()

function overviewForRequest(request: Request): OverviewResponse {
  const mode = pageMockMode()
  if (mode === "offline") {
    return offlineOverview()
  }
  if (mode === "offline-after-good" && probeDownRequested()) {
    return offlineOverview()
  }
  const payload = overview(mode === "business-stopped")
  const raw = new URL(request.url).searchParams.get("since_ms")
  const since = raw === null ? null : Number(raw)
  const cached = overviewCache.get(mode)
  if (
    cached &&
    since !== null &&
    Number.isFinite(since) &&
    since >= cached.generated_at_ms &&
    Date.now() - cached.generated_at_ms <= 10_000
  ) {
    return { ...cached, cached: true }
  }
  overviewCache.set(mode, payload)
  return payload
}

function history(): HistoryResponse {
  const now = Date.now()
  const samples: StatsSample[] = []
  for (let index = 179; index >= 0; index -= 1) {
    const ts = now - index * 5_000
    const wave =
      Math.sin((ts / 5_000) * 0.25) * 1_800 + Math.sin(ts / 47_000) * 900
    const pps = Math.round(17_500 + wave)
    samples.push({
      ts_ms: ts,
      uptime_ms: 42_300_000 - index * 5_000,
      captured_packets: 12_884_901 - index * 18_420,
      captured_bytes: 8_120_445_120 - index * 11_468_800,
      matched_packets: 11_902_441 - index * 18_000,
      filtered_out_packets: 982_460 - index * 420,
      accepted_packets: 11_902_441 - index * 18_000,
      queue_drops: 128,
      all_down_drops: 12,
      captured_pps_1s: Math.max(0, pps),
      engine: "zeek",
      engine_state: "available",
      engine_sent_packets: 11_902_441 - index * 18_000,
      engine_send_errors: 3,
      engine_mtu_errors: 0,
    })
  }
  return {
    window_s: 900,
    requested: "15m",
    retention_s: 86_400,
    interval_s: 5,
    source: "sqlite",
    count: samples.length,
    sampled: false,
    stride: 1,
    samples,
  }
}

let nextRuleId = 4
const rules: Rule[] = [
  {
    id: 1,
    src_ip: "any",
    dst_ip: "198.51.100.10",
    dst_port: 443,
    proto: "tcp",
    created_at: "2026-12-20T08:00:00Z",
    updated_at: "2026-12-24T09:12:00Z",
  },
  {
    id: 2,
    src_ip: "192.0.2.0/24",
    dst_ip: "any",
    dst_port: 53,
    proto: "udp",
    created_at: "2026-12-21T10:30:00Z",
    updated_at: "2026-12-21T10:30:00Z",
  },
  {
    id: 3,
    src_ip: "any",
    dst_ip: "203.0.113.55",
    dst_port: "any",
    proto: "any",
    created_at: "2026-12-23T15:45:00Z",
    updated_at: "2026-12-23T15:45:00Z",
  },
]

const LOG_ENTRIES: LogEntry[] = [
  ["info", "probe.service", "probe started (contract-v1.5.0)"],
  ["info", "probe.service", "capture interface eth1 up, promisc on"],
  ["notice", "probe.service", "rule snapshot loaded: 3 rules"],
  ["info", "probe.service", "engine zeek available, veth zeek-out/zeek-in"],
  ["warning", "probe.service", "queue depth above 60%, dropping oldest"],
  ["info", "probe.service", "stats sampler tick 720"],
  ["err", "probe.service", "send error: EMSGSIZE (mtu window)"],
  ["warning", "probe.service", "mtu mismatch hint: offload may be enabled"],
  ["notice", "probe.service", "filter reloaded after rule create #4"],
  ["info", "probe.service", "healthz ok, uptime 11h45m"],
  ["debug", "probe.service", "dispatch loop wakeup (timer)"],
  ["warning", "probe.service", "journald read degraded: permission"],
].map(([level, unit, message], index) => ({
  ts: new Date(Date.now() - (12 - index) * 60_000).toISOString(),
  level,
  unit,
  message,
}))

// ---- 审计（GET /audit）mock 数据 ----
// 120 条覆盖最近 2 小时：默认每页 50 条 → e2e 能点两次“加载更多”走完逆向游标；
// 结果按 ok/denied/failed/error 轮转，方便编筛选用例。
const AUDIT_BASE_MS = Date.now()
const AUDIT_SEEDS: Array<{
  action: string
  method: string
  path: string
}> = [
  { action: "auth.login", method: "POST", path: "/api/ui/v1/auth/login" },
  { action: "config.draft", method: "PUT", path: "/api/ui/v1/config/draft" },
  {
    action: "config.validate",
    method: "POST",
    path: "/api/ui/v1/config/validate",
  },
  { action: "config.apply", method: "POST", path: "/api/ui/v1/config/apply" },
  { action: "rules.create", method: "POST", path: "/api/ui/v1/rules" },
  { action: "rules.delete", method: "POST", path: "/api/ui/v1/rules/delete" },
  {
    action: "system.restart",
    method: "POST",
    path: "/api/ui/v1/system/restart",
  },
  {
    action: "engines.check",
    method: "POST",
    path: "/api/ui/v1/engines/zeek/check",
  },
]
const AUDIT_RESULT_CYCLE: Array<{ result: string; status: number }> = [
  { result: "ok", status: 200 },
  { result: "ok", status: 200 },
  { result: "ok", status: 200 },
  { result: "denied", status: 403 },
  { result: "failed", status: 400 },
  { result: "error", status: 500 },
]
const AUDIT_EVENTS: AuditEvent[] = Array.from({ length: 120 }, (_, index) => {
  const seed = AUDIT_SEEDS[index % AUDIT_SEEDS.length]
  const outcome = AUDIT_RESULT_CYCLE[index % AUDIT_RESULT_CYCLE.length]
  return {
    id: 120 - index,
    ts_ms: AUDIT_BASE_MS - index * 60_000,
    actor: index % 9 === 0 ? "root@localhost" : "admin",
    method: seed.method,
    path: seed.path,
    status: outcome.status,
    result: outcome.result,
    action: seed.action,
    client_ip: index % 9 === 0 ? "::1" : "127.0.0.1",
  }
})

// ---- 配置管理（草稿/校验/应用/回滚/重启）mock 状态 ----
// 状态放模块变量：dev 预览与 e2e 的多次请求共享同一份“探针”。
const CONFIG_TEMPLATE = {
  schema: "probe.config/v1",
  capture: {
    interface: "eth1",
    snaplen: 262144,
    promisc: true,
    bpf: "not port 22",
  },
  queue: { max_packets: 65536, all_down_drop: true },
  engines: [{ name: "zeek", enabled: true, veth: "zeek-out", peer: "zeek-in" }],
  filters: { path: "/xbits/etc/filters.db" },
  // contract-v1.5.0：connector 状态文件观测 + Suricata sidecar 声明。
  connector_state: {
    enabled: true,
    state_file: "/run/probe/egress/connector-state.json",
    stale_ms: 5000,
    control_business: true,
  },
  spool: {
    enabled: true,
    handoff_enabled: true,
    handoff_dir: "/var/lib/probe/spool/handoff",
  },
  suricata: { enabled: false },
  api: {
    bind: "127.0.0.1",
    port: 8787,
    auth: "bearer",
    token: "<redacted>",
  },
}

const CONFIG_TEMPLATE_TEXT = JSON.stringify(CONFIG_TEMPLATE, null, 2)
const DRAFT_LIMIT_BYTES = 48 * 1024

const configRevisions: ConfigRevision[] = [
  {
    revision:
      "9f2c4e7a1b3d5c6e8f0a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d9e",
    size: new TextEncoder().encode(CONFIG_TEMPLATE_TEXT).length,
    created_at: "2026-12-20T08:00:00Z",
  },
]
let configActive = configRevisions[0].revision
let configDraft: ConfigDraft | null = null

/** mock 只需要 64 位小写 hex 的 revision 形状，不追求真 sha256。 */
function configRevisionOf(text: string): string {
  const hex = "0123456789abcdef"
  let state = 0x811c9dc5
  let out = ""
  for (let index = 0; index < 64; index += 1) {
    const code = text.length > 0 ? text.charCodeAt(index % text.length) : 0
    state ^= code + index * 31
    state = Math.imul(state, 0x01000193) >>> 0
    out += hex[state & 0xf]
  }
  return out
}

function configByteSize(text: string): number {
  return new TextEncoder().encode(text).length
}

function normalizeConfigText(text: string): string | null {
  try {
    const parsed: unknown = JSON.parse(text)
    if (
      parsed === null ||
      typeof parsed !== "object" ||
      Array.isArray(parsed)
    ) {
      return null
    }
    return JSON.stringify(parsed, null, 2)
  } catch {
    return null
  }
}

function configValidation(text: string): {
  valid: boolean
  exit_code: number
  stderr_tail: string
} {
  const normalized = normalizeConfigText(text)
  if (normalized === null) {
    return {
      valid: false,
      exit_code: 2,
      stderr_tail: "probe: config parse error: invalid JSON object",
    }
  }
  const parsed = JSON.parse(normalized) as Record<string, unknown>
  if (!("capture" in parsed)) {
    return {
      valid: false,
      exit_code: 2,
      stderr_tail:
        "probe: config validation failed: missing required section 'capture'",
    }
  }
  return { valid: true, exit_code: 0, stderr_tail: "" }
}

function helperOfflineMode(): boolean {
  return pageMockMode() === "offline"
}

function helperUnavailableResponse() {
  return HttpResponse.json(
    {
      error: {
        code: "helper_unavailable",
        message: "特权 helper 未连接（mock ?mock=offline）",
      },
    },
    { status: 503 }
  )
}

function settingsPayload(): SettingsResponse {
  return {
    generated_at_ms: Date.now(),
    bff: {
      version: "0.0.0-dev+mock",
      phase: "P0",
      contract: "ui/v1",
      uptime_s: 3600,
      host: "127.0.0.1",
      port: 8080,
      db_path: "/var/lib/probe-ui/manger.db",
    },
    probe: {
      base_url: "http://127.0.0.1:8787",
      unit: "probe.service",
      api_scope: "loopback-only",
      probe_auth: "none",
    },
    security: {
      admin_username: "admin",
      cookie_name: "probe_ui_session",
      cookie_secure: false,
      session_ttl_s: 28800,
      min_password_len: 12,
      password_initialized: true,
      active_sessions: 1,
    },
    sampler: {
      enabled: true,
      interval_s: 5,
      retention_s: 3600,
      persist_retention_s: 86_400,
      samples: 720,
      persisted_samples: 7140,
      persist_errors: 0,
    },
    logs: {
      source: "journald",
      unit: "probe.service",
      limit_max: 500,
      query_max_len: 128,
      stream_max: 8,
      active_streams: 0,
    },
    // W5 配置契约：edit/apply/restart 都可用；helper 不在线时端点返回 503，由 UI 提示。
    capabilities: [
      {
        id: "change_password",
        available: true,
        path: "/api/ui/v1/settings/password",
        requires: null,
      },
      {
        id: "view_config",
        available: true,
        path: "/api/ui/v1/config",
        requires: null,
      },
      {
        id: "edit_config",
        available: true,
        path: "/api/ui/v1/config/draft",
        requires: null,
      },
      {
        id: "apply_config",
        available: true,
        path: "/api/ui/v1/config/apply",
        requires: null,
      },
      {
        id: "restart_probe",
        available: true,
        path: "/api/ui/v1/system/restart",
        requires: null,
      },
      {
        id: "engine_check",
        available: true,
        path: "/api/ui/v1/engines/zeek/check",
        requires: null,
      },
      {
        id: "logs_stream",
        available: true,
        path: "/api/ui/v1/logs/stream",
        requires: null,
      },
      {
        id: "audit",
        available: true,
        path: "/api/ui/v1/audit",
        requires: null,
      },
      {
        id: "version",
        available: true,
        path: "/api/ui/v1/version",
        requires: null,
      },
      {
        id: "upgrade",
        available: false,
        path: null,
        requires: "release artifacts + helper upgrade.probe (T-41)",
      },
      {
        id: "pcap_diagnostics",
        available: false,
        path: null,
        requires: "probe limited capture session (P2)",
      },
    ],
  }
}

/** probe 是否被 mock 成不可达（?mock=offline 或 e2e 中途切换的 localStorage）。 */
function probeDown(): boolean {
  const mode = pageMockMode()
  return (
    mode === "offline" ||
    (mode === "offline-after-good" && probeDownRequested())
  )
}

/**
 * `GET /version`：probe/helper 都不可用时也是 200（各段自带 reachable/available）。
 * `?mock=offline` 下演示降级渲染（probe 不可达 + helper 不可用）。
 */
function versionPayload(): VersionResponse {
  if (probeDown()) {
    return {
      bff: { version: "0.0.0-dev+mock", phase: "P0", contract: "ui/v1" },
      probe: {
        reachable: false,
        version: null,
        contract: null,
        error: {
          code: "probe_unreachable",
          message: "probe API is unreachable",
        },
      },
      helper: {
        available: false,
        version: null,
        probe_version: null,
        upgrade_enabled: null,
        error: {
          code: "helper_unavailable",
          message: "privileged helper is not available",
        },
      },
      connector: { version: null, reason: "not exposed by probe/helper yet" },
    }
  }
  return {
    bff: { version: "0.0.0-dev+mock", phase: "P0", contract: "ui/v1" },
    probe: {
      reachable: true,
      version: "v1.1.2-dev+mock",
      contract: MOCK_CONTRACT,
      error: null,
    },
    helper: {
      available: true,
      version: "1.2.0-mock",
      probe_version: "v1.1.2-dev+mock",
      upgrade_enabled: false,
      error: null,
    },
    connector: { version: null, reason: "not exposed by probe/helper yet" },
  }
}

function probeUnavailableResponse() {
  return HttpResponse.json(
    {
      error: {
        code: "probe_unreachable",
        message: "probe API is unreachable",
      },
    },
    { status: 502 }
  )
}

function offlineOverview(): OverviewResponse {
  const base = overview()
  return {
    ...base,
    probe: {
      ...base.probe,
      available: false,
      health: null,
      engines: null,
      stats: null,
      error: {
        code: "probe_unreachable",
        message: "mock 离线态（?mock=offline）",
      },
    },
    system: { unit: null, process: null, degraded: true },
  }
}

function parseBody<T>(request: Request): Promise<T> {
  return request.json() as Promise<T>
}

const LOG_LEVEL_RANKS = [
  "emerg",
  "alert",
  "crit",
  "err",
  "warning",
  "notice",
  "info",
  "debug",
]

/** `GET /logs` 与 `GET /logs/stream` 共用同一套过滤口径（级别是“最低级别”）。 */
function filterLogEntries(url: URL, limit: number): LogEntry[] {
  const level = url.searchParams.get("level")
  const q = url.searchParams.get("q")?.toLowerCase() ?? ""
  const minRank = level ? LOG_LEVEL_RANKS.indexOf(level) : -1
  return LOG_ENTRIES.filter((entry) => {
    const rank = LOG_LEVEL_RANKS.indexOf(entry.level)
    return (
      (minRank < 0 || rank <= minRank) &&
      (!q ||
        entry.message.toLowerCase().includes(q) ||
        entry.unit.toLowerCase().includes(q))
    )
  }).slice(-limit)
}

export const worker = setupWorker(
  http.get(apiRoute("/auth/session"), () =>
    HttpResponse.json(sessionPayload(isAuthenticated()))
  ),
  http.post(apiRoute("/auth/login"), async ({ request }) => {
    const body = await parseBody<{ password?: string }>(request)
    const password = body.password ?? ""
    if (!password.trim()) {
      return HttpResponse.json(
        { error: { code: "invalid_password", message: "请输入口令" } },
        { status: 400 }
      )
    }
    if (password.length < MIN_PASSWORD_LEN) {
      return HttpResponse.json(
        {
          error: {
            code: "invalid_credentials",
            message: `口令不正确（mock 要求至少 ${MIN_PASSWORD_LEN} 位）`,
          },
        },
        { status: 401 }
      )
    }
    setAuthenticated(true)
    return HttpResponse.json(sessionPayload(true))
  }),
  http.post(apiRoute("/auth/bootstrap"), () => {
    setAuthenticated(true)
    return HttpResponse.json(sessionPayload(true))
  }),
  http.post(apiRoute("/auth/logout"), () => {
    setAuthenticated(false)
    return HttpResponse.json(sessionPayload(false))
  }),
  http.get(apiRoute("/overview"), ({ request }) =>
    HttpResponse.json(overviewForRequest(request))
  ),
  http.get(apiRoute("/stats/history"), () => {
    if (pageMockMode() === "offline") {
      return HttpResponse.json<HistoryResponse>({
        window_s: 900,
        requested: "15m",
        retention_s: 86_400,
        interval_s: 5,
        source: "memory",
        count: 0,
        sampled: false,
        stride: 1,
        samples: [],
      })
    }
    return HttpResponse.json(history())
  }),
  http.get(apiRoute("/rules/export"), () =>
    HttpResponse.json({
      schema: "probe.rules/v1",
      exported_at: new Date().toISOString(),
      count: rules.length,
      rules,
    })
  ),
  http.post(apiRoute("/rules/delete"), async ({ request }) => {
    const body = await parseBody<{ ids: number[] }>(request)
    let deleted = 0
    for (const id of body.ids) {
      const index = rules.findIndex((rule) => rule.id === id)
      if (index >= 0) {
        rules.splice(index, 1)
        deleted += 1
      }
    }
    return HttpResponse.json({ deleted })
  }),
  http.post(apiRoute("/rules/import"), async ({ request }) => {
    const body = await parseBody<{ rules: RuleInput[]; dry_run: boolean }>(
      request
    )
    if (body.dry_run) {
      // 与 BFF 对齐：试运行只做形状校验，带 `validation="shape_only"` 与逐条 `shape_ok`，
      // 不调 probe、不承诺语义可导入。
      return HttpResponse.json({
        dry_run: true,
        count: body.rules.length,
        validation: "shape_only",
        results: body.rules.map((_, index) => ({
          index,
          ok: true,
          shape_ok: true,
        })),
      })
    }
    let created = 0
    const results = body.rules.map((item, index) => {
      if (!item.proto || !item.src_ip) {
        return {
          index,
          ok: false,
          error: { code: "invalid_import", message: "缺少字段" },
        }
      }
      const rule: Rule = {
        id: nextRuleId,
        ...item,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }
      nextRuleId += 1
      rules.push(rule)
      created += 1
      return { index, ok: true, rule }
    })
    return HttpResponse.json({
      dry_run: false,
      created,
      failed: results.length - created,
      results,
    })
  }),
  http.get(apiRoute("/rules"), ({ request }) => {
    const url = new URL(request.url)
    const proto = url.searchParams.get("proto")
    const src = url.searchParams.get("src_ip")
    const dst = url.searchParams.get("dst_ip")
    const filtered = rules.filter(
      (rule) =>
        (!proto || rule.proto === proto) &&
        (!src || rule.src_ip === src) &&
        (!dst || rule.dst_ip === dst)
    )
    return HttpResponse.json<RulesResponse>({
      rules: filtered,
      count: filtered.length,
    })
  }),
  http.post(apiRoute("/rules"), async ({ request }) => {
    const body = await parseBody<RuleInput>(request)
    const rule: Rule = {
      id: nextRuleId,
      ...body,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    }
    nextRuleId += 1
    rules.push(rule)
    return HttpResponse.json({ rule }, { status: 201 })
  }),
  http.put(apiRoute("/rules/:rule_id"), async ({ request, params }) => {
    const id = Number(params.rule_id)
    const body = await parseBody<RuleInput>(request)
    const index = rules.findIndex((rule) => rule.id === id)
    if (index < 0) {
      return HttpResponse.json(
        { error: { code: "not_found", message: "rule does not exist" } },
        { status: 404 }
      )
    }
    const rule: Rule = {
      ...rules[index],
      ...body,
      updated_at: new Date().toISOString(),
    }
    rules[index] = rule
    return HttpResponse.json({ rule })
  }),
  http.delete(apiRoute("/rules/:rule_id"), ({ params }) => {
    const id = Number(params.rule_id)
    const index = rules.findIndex((rule) => rule.id === id)
    if (index < 0) {
      return HttpResponse.json(
        { error: { code: "not_found", message: "rule does not exist" } },
        { status: 404 }
      )
    }
    rules.splice(index, 1)
    return HttpResponse.json({ deleted: 1 })
  }),
  http.get(apiRoute("/logs"), ({ request }) => {
    const url = new URL(request.url)
    const limit = Number(url.searchParams.get("limit") ?? "100")
    const q = url.searchParams.get("q")?.toLowerCase() ?? ""
    const entries = filterLogEntries(url, limit)
    return HttpResponse.json<LogsResponse>({
      unit: "probe.service",
      source: "journald",
      q: q || null,
      count: entries.length,
      entries,
    })
  }),
  http.get(apiRoute("/logs/stream"), ({ request }) => {
    // 名额满：真实 BFF 在建流前回 429（EventSource 读不到 body），UI 按设置页的名额
    // 解释成“已达上限”并回退轮询。`?mock=stream-full` 用来手动复现该分支。
    if (pageMockMode() === "stream-full") {
      return HttpResponse.json(
        {
          error: {
            code: "too_many_streams",
            message: "too many concurrent log streams: max 8, active 8",
          },
        },
        { status: 429 }
      )
    }
    const url = new URL(request.url)
    const lines = Number(url.searchParams.get("lines") ?? "50")
    // mock 只回放一小段（过滤前上限）然后结束：EventSource 会重连，前端按
    // ts+message 去重，所以 dev 预览里能验证追加/暂停/停止，且列表不会膨胀。
    const entries = filterLogEntries(url, Math.max(1, Math.min(lines, 500)))
    const frames = entries
      .map((entry) => `data: ${JSON.stringify(entry)}\n\n`)
      .join("")
    return HttpResponse.text(`${frames}: ping\n\n`, {
      headers: {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
      },
    })
  }),
  http.get(apiRoute("/audit"), ({ request }) => {
    const url = new URL(request.url)
    const limit = Number(url.searchParams.get("limit") ?? "100")
    const action = url.searchParams.get("action")
    const result = url.searchParams.get("result")
    const sinceMs = url.searchParams.get("since_ms")
    const beforeTs = url.searchParams.get("before_ts_ms")
    const beforeId = url.searchParams.get("before_id")
    const events = AUDIT_EVENTS.filter((event) => {
      if (action && event.action !== action) {
        return false
      }
      if (result && event.result !== result) {
        return false
      }
      if (sinceMs && event.ts_ms < Number(sinceMs)) {
        return false
      }
      if (beforeTs && beforeId) {
        const ts = Number(beforeTs)
        const id = Number(beforeId)
        if (event.ts_ms > ts || (event.ts_ms === ts && event.id >= id)) {
          return false
        }
      }
      return true
    })
    const page = events.slice(0, limit)
    const hasMore = events.length > limit
    const tail = page[page.length - 1]
    return HttpResponse.json<AuditListResponse>({
      count: page.length,
      events: page,
      has_more: hasMore,
      next_cursor: hasMore && tail ? { ts_ms: tail.ts_ms, id: tail.id } : null,
    })
  }),
  http.get(apiRoute("/version"), () => HttpResponse.json(versionPayload())),
  http.post(apiRoute("/engines/zeek/check"), () => {
    if (probeDown()) {
      return probeUnavailableResponse()
    }
    return HttpResponse.json<EnginesPayload>({
      checked_at_ms: Date.now(),
      engines: [
        {
          engine: "zeek",
          veth: "zeek-out",
          peer: "zeek-in",
          state: "available",
          available: true,
          detail: "link up (mock check_once)",
          effective_mtu: 1500,
          mtu_errors: 0,
          checked_at_ms: Date.now(),
        },
      ],
    })
  }),
  http.get(apiRoute("/settings"), () => HttpResponse.json(settingsPayload())),
  http.get(apiRoute("/config"), () =>
    HttpResponse.json<EffectiveConfigResponse>({
      config: CONFIG_TEMPLATE,
      redacted: true,
      auth_enabled: true,
    })
  ),
  http.get(apiRoute("/config/draft"), () => {
    if (!configDraft) {
      return HttpResponse.json(
        { error: { code: "draft_not_found", message: "还没有草稿" } },
        { status: 404 }
      )
    }
    return HttpResponse.json(configDraft)
  }),
  http.put(apiRoute("/config/draft"), async ({ request }) => {
    const body = await parseBody<{ content?: string }>(request)
    const content = body.content ?? ""
    const size = configByteSize(content)
    const normalized = normalizeConfigText(content)
    if (size === 0 || size > DRAFT_LIMIT_BYTES || normalized === null) {
      return HttpResponse.json(
        {
          error: {
            code: "invalid_draft",
            message: `草稿必须是 JSON 对象，且不超过 48 KiB（当前 ${size} 字节）`,
          },
        },
        { status: 400 }
      )
    }
    if (configDraft && configDraft.content === normalized) {
      return HttpResponse.json(configDraft)
    }
    const revision = configRevisionOf(normalized)
    const draft: ConfigDraft = {
      revision,
      sha256: revision,
      size: configByteSize(normalized),
      // 契约里 `DraftResponse.created_at` 是 Unix 秒（BFF 写 `int(time.time())`）。
      created_at: Math.floor(Date.now() / 1000),
      content: normalized,
    }
    configDraft = draft
    return HttpResponse.json(draft)
  }),
  http.post(apiRoute("/config/validate"), async ({ request }) => {
    if (helperOfflineMode()) {
      return helperUnavailableResponse()
    }
    const body = await parseBody<{ content?: string; revision?: string }>(
      request
    )
    let content = body.content
    if (content === undefined && body.revision) {
      if (configDraft && configDraft.revision === body.revision) {
        content = configDraft.content
      } else {
        content = CONFIG_TEMPLATE_TEXT
      }
    }
    if (content === undefined) {
      return HttpResponse.json(
        { error: { code: "draft_not_found", message: "revision 不存在" } },
        { status: 404 }
      )
    }
    const outcome = configValidation(content)
    if (!outcome.valid) {
      return HttpResponse.json(
        {
          error: {
            code: "config_invalid",
            message: "配置校验未通过",
            detail: {
              stderr_tail: outcome.stderr_tail,
              exit_code: outcome.exit_code,
            },
          },
        },
        { status: 422 }
      )
    }
    const normalized = normalizeConfigText(content) ?? content
    const revision =
      configDraft && configDraft.content === normalized
        ? configDraft.revision
        : configRevisionOf(normalized)
    return HttpResponse.json<ConfigValidationResult>({
      revision,
      valid: true,
      exit_code: 0,
      stderr_tail: "",
    })
  }),
  http.post(apiRoute("/config/apply"), async ({ request }) => {
    if (helperOfflineMode()) {
      return helperUnavailableResponse()
    }
    const body = await parseBody<{
      revision?: string
      expected_revision?: string
      restart?: boolean
    }>(request)
    if (!configDraft || body.revision !== configDraft.revision) {
      return HttpResponse.json(
        { error: { code: "draft_not_found", message: "草稿不存在或已变化" } },
        { status: 404 }
      )
    }
    const draft = configDraft
    if (body.expected_revision && body.expected_revision !== configActive) {
      return HttpResponse.json(
        {
          error: {
            code: "revision_conflict",
            message: "活动版本已变化",
            detail: { active: configActive },
          },
        },
        { status: 409 }
      )
    }
    const previous = configActive
    const existing = configRevisions.find(
      (revision) => revision.revision === draft.revision
    )
    if (existing) {
      configActive = existing.revision
    } else {
      configRevisions.unshift({
        revision: draft.revision,
        size: draft.size,
        created_at: new Date().toISOString(),
      })
      configActive = draft.revision
    }
    return HttpResponse.json<ConfigApplyResult>({
      path: "/xbits/etc/probe.json",
      revision: configActive,
      previous_revision: previous,
      backup: `/xbits/etc/probe.json.bak.${previous.slice(0, 12)}`,
      restarted: body.restart === true,
      draft_revision: draft.revision,
    })
  }),
  http.get(apiRoute("/config/revisions"), () => {
    if (helperOfflineMode()) {
      return helperUnavailableResponse()
    }
    return HttpResponse.json<ConfigRevisionsResponse>({
      revisions: configRevisions,
      active: configActive,
    })
  }),
  http.post(
    apiRoute("/config/revisions/:revision/rollback"),
    async ({ request, params }) => {
      if (helperOfflineMode()) {
        return helperUnavailableResponse()
      }
      const revision = String(params.revision)
      const target = configRevisions.find((item) => item.revision === revision)
      if (!target) {
        return HttpResponse.json(
          { error: { code: "not_found", message: "revision 不存在" } },
          { status: 404 }
        )
      }
      const body = await parseBody<{ restart?: boolean }>(request)
      const previous = configActive
      configActive = target.revision
      return HttpResponse.json<ConfigRollbackResult>({
        path: "/xbits/etc/probe.json",
        revision: target.revision,
        previous_revision: previous,
        backup: `/xbits/etc/probe.json.bak.${previous.slice(0, 12)}`,
        restarted: body.restart === true,
        rolled_back_from: previous,
      })
    }
  ),
  http.post(apiRoute("/system/restart"), () => {
    if (helperOfflineMode()) {
      return helperUnavailableResponse()
    }
    return HttpResponse.json({
      unit: "probe.service",
      exit_code: 0,
      stderr_tail: "",
    })
  }),
  http.post(apiRoute("/settings/password"), () => {
    setAuthenticated(true)
    return HttpResponse.json({
      ...sessionPayload(true),
      csrf_token: "mock-csrf-token-rotated",
      sessions_revoked: 1,
    })
  })
)

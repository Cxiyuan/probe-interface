import type {
  AuditEvent,
  ConfigDraft,
  ConfigRevision,
  EffectiveConfigResponse,
  HistoryResponse,
  OverviewResponse,
  SessionResponse,
  SettingsResponse,
  VersionResponse,
} from "@/api/types"

export const anonymousSession: SessionResponse = {
  authenticated: false,
  username: null,
  csrf_token: null,
  expires_at: null,
  phase: "P0",
}

/**
 * 组件测试用最小但完整的设置负载：
 * 一项已开放（改口令）、一项未开放（改探针配置），用于断言能力矩阵标识。
 */
export const settingsFixture: SettingsResponse = {
  generated_at_ms: 1_766_000_000_000,
  bff: {
    version: "0.0.0-test",
    phase: "P0",
    contract: "ui/v1",
    uptime_s: 3600,
    host: "127.0.0.1",
    port: 8080,
    db_path: "/tmp/manger.db",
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
    // W20 契约：`SettingsLogs` 多了 SSE 名额的观测值。
    stream_max: 8,
    active_streams: 0,
  },
  capabilities: [
    {
      id: "change_password",
      available: true,
      path: "/api/ui/v1/settings/password",
      requires: null,
    },
    {
      id: "edit_config",
      available: false,
      path: null,
      requires: "probe --check-config + root helper (P1)",
    },
  ],
}

// 配置页：能力全开（W5 契约里 edit/apply/restart 都 available=true）。
export const configSettingsFixture: SettingsResponse = {
  ...settingsFixture,
  capabilities: [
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
  ],
}

// probe 的有效配置形状（与 dev/probe-config.ts 的 CONFIG_TEMPLATE 同源）：只含
// config.cpp 允许的根键，`capture.promiscuous`、引擎在 `dispatch.engines.zeek` 下。
const configDocument = {
  capture: { interface: "eth1", snaplen: 131072, promiscuous: true },
  filter: { default_allow_when_empty: false, max_rules: 1000 },
  store: { path: "/xbits/data/filters.db" },
  dispatch: {
    engines: { zeek: { veth: "zeek-out", peer: "zeek-in" } },
    queue_capacity: 65536,
    create_veth: true,
  },
  // contract-v1.5.0 新段：默认 connector 控制开启、Suricata 关闭。
  connector_state: {
    enabled: true,
    state_file: "/run/probe/egress/connector-state.json",
    stale_ms: 5000,
    control_business: true,
  },
  spool: {
    enabled: true,
    path: "/var/lib/probe/spool",
    handoff_enabled: true,
    handoff_dir: "/var/lib/probe/spool/handoff",
    max_bytes: 1073741824,
    segment_bytes: 16777216,
  },
  suricata: { enabled: false },
  api: { host: "127.0.0.1", port: 8787, max_body_bytes: 1048576 },
  platform: { sysfs_root: "/sys" },
  log: { level: "info" },
}

export const configTemplateFixture: EffectiveConfigResponse = {
  config: {
    ...configDocument,
    capture: { ...configDocument.capture, snaplen: 262144 },
  },
  redacted: true,
  auth_enabled: true,
}

/** `GET /config` 的脱敏形态：`api.token` 是占位符，UI 必须拦住回存。 */
export const redactedConfigTemplateFixture: EffectiveConfigResponse = {
  config: {
    ...configDocument,
    capture: { ...configDocument.capture, snaplen: 262144 },
    api: {
      host: "127.0.0.1",
      port: 8787,
      max_body_bytes: 1048576,
      token: "<redacted>",
    },
  },
  redacted: true,
  auth_enabled: true,
}

export const configDraftFixture: ConfigDraft = {
  revision: "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809",
  sha256: "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809",
  size: 168,
  // 契约里 `DraftResponse.created_at` 是 Unix 秒（BFF 写 `int(time.time())`），
  // 历史版本才是 ISO 字符串。这里与 `activeRevisionFixture` 是同一个时刻。
  created_at: 1_798_192_800,
  content: JSON.stringify(configDocument, null, 2),
}

export const activeRevisionFixture: ConfigRevision = {
  revision: "9f2c4e7a1b3d5c6e8f0a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d9e",
  size: 512,
  created_at: "2026-12-20T08:00:00Z",
}

// ——— 审计（GET /audit） ———

/** 三条倒序审计事件：ok / denied / failed，默认每页 2 条用来测游标分页。 */
export function auditEventsFixture(): AuditEvent[] {
  return [
    {
      id: 3,
      ts_ms: 1_766_000_300_000,
      actor: "admin",
      method: "POST",
      path: "/api/ui/v1/config/apply",
      status: 200,
      result: "ok",
      action: "config.apply",
      client_ip: "127.0.0.1",
    },
    {
      id: 2,
      ts_ms: 1_766_000_240_000,
      actor: "admin",
      method: "POST",
      path: "/api/ui/v1/rules/delete",
      status: 403,
      result: "denied",
      action: "rules.delete",
      client_ip: "127.0.0.1",
    },
    {
      id: 1,
      ts_ms: 1_766_000_180_000,
      actor: "127.0.0.1",
      method: "POST",
      path: "/api/ui/v1/auth/login",
      status: 401,
      result: "failed",
      action: "auth.login",
      client_ip: "127.0.0.1",
    },
  ]
}

// ——— 版本（GET /version） ———

/** BFF/probe/helper 全部可用，helper 升级动作未开启（T-41）。 */
export const versionFixture: VersionResponse = {
  bff: { version: "0.0.0-test", phase: "P0", contract: "ui/v1" },
  probe: {
    reachable: true,
    version: "v1.1.2-test",
    contract: "contract-v1.5.0",
    error: null,
  },
  helper: {
    available: true,
    version: "1.2.0-test",
    probe_version: "v1.1.2-test",
    upgrade_enabled: false,
    error: null,
  },
  connector: { version: null, reason: "not exposed by probe/helper yet" },
}

/** probe 不可达 + helper 不可用：`/version` 仍 200，页面走降级展示。 */
export const degradedVersionFixture: VersionResponse = {
  bff: { version: "0.0.0-test", phase: "P0", contract: "ui/v1" },
  probe: {
    reachable: false,
    version: null,
    contract: null,
    error: { code: "probe_unreachable", message: "probe API is unreachable" },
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

/** 能力全开（含 engine_check / logs_stream / audit / version），upgrade 仍不可用。 */
export const fullSettingsFixture: SettingsResponse = {
  ...settingsFixture,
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
  ],
}

// ——— 概览（contract-v1.5.0：business / modules） ———

export interface OverviewBusinessFixture {
  state: "running" | "stopped" | "stopping" | "starting" | "unknown"
  reason?: string | null
  since_ms?: number
  control_enabled?: boolean
  last_error?: string | null
}

export interface OverviewFixtureOptions {
  generated_at_ms?: number
  cached?: boolean
  /** 自定义业务态；默认按 `kafkaStopped` 推导成 running/stopped。 */
  business?: OverviewBusinessFixture
  /** true：connector `C` / kafka `unavailable`，capture/spool/suricata 全部停。 */
  kafkaStopped?: boolean
  /** false：模拟 v1.4 旧 probe（health 没有 business/modules 两个新块）。 */
  v15?: boolean
}

const OVERVIEW_CAPTURED = 12_884_901

/** v1.5.0 health：business + 7 块 modules（字段尽量覆盖卡片展示的键）。 */
function overviewHealth(
  generatedAtMs: number,
  business: OverviewBusinessFixture,
  kafkaStopped: boolean
) {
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
    status: "ok",
    version: "v1.1.2-test",
    contract: "contract-v1.5.0",
    uptime_ms: 3_600_000,
    business,
    modules: {
      capture: {
        // legacy 字段在业务停止时仍固定 running，页面必须用 runtime_state。
        state: "running",
        runtime_state: runtime,
        interface: "eth1",
        captured: { packets: OVERVIEW_CAPTURED, bytes: 8_120_445_120 },
        matched: { packets: 11_902_441, bytes: 7_540_223_001 },
        filtered_out: { packets: 982_460, bytes: 580_222_119 },
        accepted: { packets: 11_902_441, bytes: 7_540_223_001 },
        queue_drops: { packets: 128, bytes: 81_920 },
        all_down_drops: { packets: 12, bytes: 7_680 },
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
        checked_at_ms: generatedAtMs - 1_200,
        sent: { packets: 11_902_441, bytes: 7_540_223_001 },
        send_errors: { packets: 3, bytes: 1_920 },
        mtu_errors: { packets: 0, bytes: 0 },
        unavailable_drops: { packets: 0, bytes: 0 },
      },
      connector: {
        enabled: true,
        state: kafkaStopped ? "C" : "A",
        stale: false,
        last_state: kafkaStopped ? "C" : "A",
        epoch: kafkaStopped ? 8 : 7,
        pid: 12_345,
        updated_at_ms: generatedAtMs - 900,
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
    },
  }
}

/**
 * 概览 fixture：默认是“v1.5.0 + 业务 running + 七个模块健康”。
 * 业务态/离线/增量轮询的用例都从它派生，避免每个用例各写一大坨 payload。
 */
export function overviewFixture({
  generated_at_ms = 1_766_000_000_000,
  cached = false,
  business,
  kafkaStopped = false,
  v15 = true,
}: OverviewFixtureOptions = {}): OverviewResponse {
  const resolvedBusiness: OverviewBusinessFixture =
    business ??
    (kafkaStopped
      ? {
          state: "stopped",
          reason: "kafka_unavailable",
          since_ms: generated_at_ms - 90_000,
          control_enabled: true,
          last_error: null,
        }
      : {
          state: "running",
          reason: null,
          since_ms: generated_at_ms - 3_600_000,
          control_enabled: true,
          last_error: null,
        })

  return {
    generated_at_ms,
    cached,
    bff: {
      version: "0.0.0-test",
      phase: "P0",
      contract: "ui/v1",
      uptime_s: 3600,
    },
    probe: {
      available: true,
      base_url: "http://127.0.0.1:8787",
      unit: "probe.service",
      // v1.4 旧 probe：只有保留字段，没有 business/modules。
      health: v15
        ? overviewHealth(generated_at_ms, resolvedBusiness, kafkaStopped)
        : {
            status: "ok",
            version: "v1.1.2-old",
            contract: "contract-v1.4.0",
            uptime_ms: 3_600_000,
          },
      engines: {
        checked_at_ms: generated_at_ms,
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
        uptime_ms: 3_600_000,
        captured: { packets: OVERVIEW_CAPTURED, bytes: 8_120_445_120 },
        matched: { packets: 11_902_441, bytes: 7_540_223_001 },
        filtered_out: { packets: 982_460, bytes: 580_222_119 },
        accepted: { packets: 11_902_441, bytes: 7_540_223_001 },
        queue_drops: { packets: 128, bytes: 81_920 },
        all_down_drops: { packets: 12, bytes: 7_680 },
        rates: {
          captured: {
            last_1s: { packets: 18_420, bytes: 11_468_800 },
            last_5s: { packets: 92_100, bytes: 57_344_000 },
            last_60s: { packets: 1_105_200, bytes: 688_128_000 },
          },
        },
        engines: [
          {
            engine: "zeek",
            sent: { packets: 11_902_441, bytes: 7_540_223_001 },
            send_errors: { packets: 3, bytes: 1_920 },
            mtu_errors: { packets: 0, bytes: 0 },
            unavailable_drops: { packets: 0, bytes: 0 },
            rates: {
              last_1s: { packets: 18_400, bytes: 11_468_000 },
              last_5s: { packets: 92_000, bytes: 57_340_000 },
              last_60s: { packets: 1_104_000, bytes: 688_000_000 },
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
      last_ts_ms: generated_at_ms - 1_200,
      persist_retention_s: 86_400,
      persist_errors: 0,
    },
  }
}

/** probe 不可达时的 /overview（BFF 仍 200）：三个 data 字段为 null。 */
export function offlineOverviewFixture(
  generated_at_ms = 1_766_000_060_000
): OverviewResponse {
  return {
    ...overviewFixture({ generated_at_ms }),
    probe: {
      available: false,
      base_url: "http://127.0.0.1:8787",
      unit: "probe.service",
      health: null,
      engines: null,
      stats: null,
      error: { code: "probe_unreachable", message: "probe API is unreachable" },
    },
    system: { unit: null, process: null, degraded: true },
  }
}

/**
 * `/stats/history`：一条采样足够让趋势图渲染（组件测试不关心曲线形状）。
 * 默认未抽样；要测抽样标识（W32）就传 `sampled`/`stride` 覆盖。
 */
export function historyFixture(
  overrides: Partial<HistoryResponse> = {}
): HistoryResponse {
  return {
    window_s: 900,
    requested: "15m",
    retention_s: 86_400,
    interval_s: 5,
    source: "sqlite",
    count: 1,
    sampled: false,
    stride: 1,
    samples: [
      {
        ts_ms: 1_766_000_000_000,
        uptime_ms: 3_600_000,
        captured_packets: OVERVIEW_CAPTURED,
        captured_bytes: 8_120_445_120,
        matched_packets: 11_902_441,
        filtered_out_packets: 982_460,
        accepted_packets: 11_902_441,
        queue_drops: 128,
        all_down_drops: 12,
        captured_pps_1s: 18_420,
        engine: "zeek",
        engine_state: "available",
        engine_sent_packets: 11_902_441,
        engine_send_errors: 3,
        engine_mtu_errors: 0,
      },
    ],
    ...overrides,
  }
}

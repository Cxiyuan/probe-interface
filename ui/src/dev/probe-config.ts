/**
 * dev/e2e mock 用的 probe 配置模板与 `--check-config` 结构校验。
 *
 * 根键与各分段键必须和 `src/framework/src/config.cpp` 里的 `only_keys(...)`
 * 保持一致：probe 对未知键是硬错误（`config: unknown key "<key>"`），模板里留下
 * 旧的 `schema`/`queue`/`engines`/`filters`/`api.bind`/`api.auth` 会让 mock 的
 * “校验通过”变成假绿，真实 helper 一跑就 422。
 *
 * 这里只做**结构/类型/白名单**校验（mock 的定位），数值区间、路径可写性等真正的
 * 语义仍以 helper 的 `probe --check-config` 为准。
 */

/** probe `apply_json` 允许的顶层键（顺序与 config.cpp 一致，便于对照）。 */
export const PROBE_ROOT_KEYS = [
  "capture",
  "filter",
  "flow",
  "store",
  "dispatch",
  "spool",
  "connector_state",
  "suricata",
  "api",
  "platform",
  "log",
] as const

export type ProbeRootKey = (typeof PROBE_ROOT_KEYS)[number]

export type ProbeConfigValidation = {
  valid: boolean
  exit_code: number
  stderr_tail: string
}

type FieldKind = "string" | "bool" | "uint" | "engines"

interface SectionSpec {
  /**
   * mock 的最小结构：capture/filter/api 是模板的核心三段，缺任意一段基本可以
   * 认定草稿被截断（probe 对 filter/api 有内置默认值，但模板不应该省略它们）。
   */
  required?: boolean
  fields: Record<string, FieldKind>
}

const SECTION_SPECS: Record<string, SectionSpec> = {
  capture: {
    required: true,
    fields: { interface: "string", snaplen: "uint", promiscuous: "bool" },
  },
  filter: {
    required: true,
    fields: { default_allow_when_empty: "bool", max_rules: "uint" },
  },
  flow: {
    fields: {
      max_flows: "uint",
      tcp_idle_timeout_ms: "uint",
      udp_idle_timeout_ms: "uint",
      deny_cache_ttl_ms: "uint",
      deny_cache_max_entries: "uint",
      capacity_policy: "string",
      internal_error_policy: "string",
      fragment_window_ms: "uint",
      fragment_max_entries: "uint",
      fragment_max_bytes: "uint",
    },
  },
  store: { fields: { path: "string" } },
  dispatch: {
    fields: {
      engines: "engines",
      queue_capacity: "uint",
      health_interval_ms: "uint",
      send_error_degrade_threshold: "uint",
      veth_mtu: "uint",
      create_veth: "bool",
    },
  },
  spool: {
    fields: {
      enabled: "bool",
      path: "string",
      handoff_enabled: "bool",
      handoff_dir: "string",
      handoff_gid: "uint",
      max_bytes: "uint",
      segment_bytes: "uint",
      segment_interval_ms: "uint",
      retention_ms: "uint",
      min_free_bytes: "uint",
      queue_capacity: "uint",
      queue_bytes: "uint",
      recovery_interval_ms: "uint",
    },
  },
  connector_state: {
    fields: {
      enabled: "bool",
      state_file: "string",
      stale_ms: "uint",
      control_business: "bool",
    },
  },
  suricata: { fields: { enabled: "bool" } },
  api: {
    required: true,
    fields: {
      host: "string",
      port: "uint",
      max_body_bytes: "uint",
      token: "string",
    },
  },
  platform: { fields: { sysfs_root: "string" } },
  log: { fields: { level: "string" } },
}

/** `dispatch.engines` 目前只允许 zeek，字段与 `apply_engine_endpoints` 同步。 */
const ENGINE_KEYS = ["veth", "peer", "netns", "netns_pidfile"] as const

/** `logger.cpp` 的 `parse_log_level`（大小写不敏感）。 */
const LOG_LEVELS = ["trace", "debug", "info", "warn", "warning", "error"]

/**
 * 有效配置模板（等价于 `probe --print-config` 的形状）。
 * `api.token` 保留 BFF 的脱敏占位符：它**不是**可回存的草稿，UI 的
 * `hasRedactedToken` 会拦住保存/校验/应用。
 */
export const CONFIG_TEMPLATE: Record<string, unknown> = {
  capture: {
    interface: "eth1",
    snaplen: 262144,
    promiscuous: true,
  },
  filter: {
    default_allow_when_empty: false,
    max_rules: 1000,
  },
  flow: {
    max_flows: 200000,
    tcp_idle_timeout_ms: 300000,
    udp_idle_timeout_ms: 60000,
    deny_cache_ttl_ms: 60000,
    deny_cache_max_entries: 20000,
    capacity_policy: "fail_closed",
    internal_error_policy: "fail_open",
    fragment_window_ms: 30000,
    fragment_max_entries: 4096,
    fragment_max_bytes: 8388608,
  },
  store: { path: "/xbits/data/filters.db" },
  dispatch: {
    engines: { zeek: { veth: "zeek-out", peer: "zeek-in" } },
    queue_capacity: 65536,
    health_interval_ms: 1000,
    send_error_degrade_threshold: 10,
    veth_mtu: 1500,
    create_veth: true,
  },
  spool: {
    enabled: true,
    path: "/var/lib/probe/spool",
    handoff_enabled: true,
    handoff_dir: "/var/lib/probe/spool/handoff",
    handoff_gid: 0,
    max_bytes: 1073741824,
    segment_bytes: 16777216,
    segment_interval_ms: 1000,
    retention_ms: 3600000,
    min_free_bytes: 1073741824,
    queue_capacity: 1024,
    queue_bytes: 4194304,
    recovery_interval_ms: 1000,
  },
  // contract-v1.5.0：connector 状态文件观测 + Suricata sidecar 声明。
  connector_state: {
    enabled: true,
    state_file: "/run/probe/egress/connector-state.json",
    stale_ms: 5000,
    control_business: true,
  },
  suricata: { enabled: false },
  api: {
    host: "127.0.0.1",
    port: 8787,
    max_body_bytes: 1048576,
    token: "<redacted>",
  },
  platform: { sysfs_root: "/sys" },
  log: { level: "info" },
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function matchesKind(value: unknown, kind: FieldKind): boolean {
  switch (kind) {
    case "string":
      return typeof value === "string"
    case "bool":
      return typeof value === "boolean"
    case "uint":
      return typeof value === "number" && Number.isInteger(value) && value >= 0
    case "engines":
      return isRecord(value)
  }
}

function kindDescription(kind: FieldKind): string {
  switch (kind) {
    case "string":
      return "a string"
    case "bool":
      return "a boolean"
    case "uint":
      return "an integer"
    case "engines":
      return "an object"
  }
}

function invalid(detail: string): ProbeConfigValidation {
  return {
    valid: false,
    exit_code: 2,
    stderr_tail: `probe: config validation failed: ${detail}`,
  }
}

/** `dispatch.engines`：只允许 zeek，字段白名单与 probe 的 `apply_engine_endpoints` 一致。 */
function validateEngines(value: Record<string, unknown>): string | null {
  for (const engine of Object.keys(value)) {
    if (engine !== "zeek") {
      return `config.dispatch.engines: unknown engine "${engine}"`
    }
    const endpoint = value[engine]
    if (!isRecord(endpoint)) {
      return `config.dispatch.engines.${engine} must be an object`
    }
    for (const key of Object.keys(endpoint)) {
      if (!(ENGINE_KEYS as readonly string[]).includes(key)) {
        return `config.dispatch.engines.${engine}: unknown key "${key}"`
      }
      if (typeof endpoint[key] !== "string") {
        return `config.dispatch.engines.${engine}.${key} must be a string`
      }
    }
  }
  return null
}

function validateSection(
  name: string,
  spec: SectionSpec,
  section: Record<string, unknown>
): string | null {
  const context = `config.${name}`
  for (const key of Object.keys(section)) {
    const kind = spec.fields[key] as FieldKind | undefined
    if (kind === undefined) {
      return `${context}: unknown key "${key}"`
    }
    if (!matchesKind(section[key], kind)) {
      return `${context}.${key} must be ${kindDescription(kind)}`
    }
  }
  if (name === "dispatch" && section.engines !== undefined) {
    return validateEngines(section.engines as Record<string, unknown>)
  }
  return null
}

/**
 * `probe --check-config` 的 mock 版：JSON 对象 + 根键/分段键白名单 + 必填段 +
 * 基础类型。返回与 BFF 的 `ConfigValidationResult` 同形的
 * `{valid, exit_code, stderr_tail}`，供 `/config/validate` 直接回错误封套。
 */
export function validateProbeConfig(text: string): ProbeConfigValidation {
  let parsed: unknown
  try {
    parsed = JSON.parse(text) as unknown
  } catch {
    return {
      valid: false,
      exit_code: 2,
      stderr_tail: "probe: config parse error: invalid JSON object",
    }
  }
  if (!isRecord(parsed)) {
    return {
      valid: false,
      exit_code: 2,
      stderr_tail: "probe: config parse error: config root must be a JSON object",
    }
  }

  for (const key of Object.keys(parsed)) {
    if (!(PROBE_ROOT_KEYS as readonly string[]).includes(key)) {
      return invalid(`config: unknown key "${key}"`)
    }
  }

  for (const [name, spec] of Object.entries(SECTION_SPECS)) {
    if (!(name in parsed)) {
      if (spec.required) {
        return invalid(`missing required section '${name}'`)
      }
      continue
    }
    const section = parsed[name]
    if (!isRecord(section)) {
      return invalid(`config.${name} must be an object`)
    }
    const problem = validateSection(name, spec, section)
    if (problem !== null) {
      return invalid(problem)
    }
  }

  const capture = parsed.capture as Record<string, unknown>
  const interfaceName = capture.interface
  if (typeof interfaceName !== "string" || interfaceName.trim() === "") {
    return invalid(
      "capture interface is required: use --iface <name|any> or set capture.interface in the config file"
    )
  }

  const api = parsed.api as Record<string, unknown>
  if (api.host !== undefined && api.host !== "127.0.0.1") {
    return invalid("api.host must be 127.0.0.1: v1 API only listens on loopback")
  }

  const spool = parsed.spool
  if (isRecord(spool) && spool.handoff_enabled === true && spool.enabled !== true) {
    return invalid(
      "spool.handoff_enabled requires spool.enabled (handoff mirrors spool segments)"
    )
  }

  const log = parsed.log
  if (isRecord(log) && typeof log.level === "string") {
    if (!LOG_LEVELS.includes(log.level.toLowerCase())) {
      return invalid(`config.log.level: unknown level "${log.level}"`)
    }
  }

  return { valid: true, exit_code: 0, stderr_tail: "" }
}

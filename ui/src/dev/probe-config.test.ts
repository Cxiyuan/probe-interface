import { describe, expect, it } from "vitest"

import {
  CONFIG_TEMPLATE,
  PROBE_ROOT_KEYS,
  validateProbeConfig,
} from "@/dev/probe-config"

type Json = Record<string, unknown>

/** 模板的深拷贝，用来做“改一处”的负例。 */
function doc(): Json {
  return JSON.parse(JSON.stringify(CONFIG_TEMPLATE)) as Json
}

function validate(root: unknown) {
  return validateProbeConfig(JSON.stringify(root))
}

describe("CONFIG_TEMPLATE", () => {
  it("只含 probe 允许的根键，且自身通过 mock 校验", () => {
    // 根键集合必须与 config.cpp 的 only_keys 完全一致：多一个旧键（schema/queue/
    // engines/filters）真实 --check-config 就会 unknown key，少一个则模板不完整。
    expect([...Object.keys(CONFIG_TEMPLATE)].sort()).toEqual(
      [...(PROBE_ROOT_KEYS as readonly string[])].sort()
    )
    expect(validateProbeConfig(JSON.stringify(CONFIG_TEMPLATE))).toEqual({
      valid: true,
      exit_code: 0,
      stderr_tail: "",
    })
  })

  it("引擎在 dispatch.engines.zeek 下，capture 用 promiscuous 而不是 promisc", () => {
    const dispatch = CONFIG_TEMPLATE.dispatch as Json
    expect(dispatch.engines).toEqual({
      zeek: { veth: "zeek-out", peer: "zeek-in" },
    })
    expect(CONFIG_TEMPLATE.capture).toMatchObject({ promiscuous: true })
  })

  it("每个允许的根键都有分段字段规则（白名单与校验表不能各说各话）", () => {
    for (const key of PROBE_ROOT_KEYS) {
      const root = doc()
      root[key] = {}
      const result = validate(root)
      expect(result.stderr_tail).not.toContain(
        `config: unknown key "${key}"`
      )
    }
  })
})

describe("validateProbeConfig", () => {
  it("拒绝旧的顶层键", () => {
    for (const key of ["schema", "queue", "engines", "filters", "bpf"]) {
      const root = doc()
      root[key] = key === "schema" ? "probe.config/v1" : {}
      const result = validate(root)
      expect(result.valid).toBe(false)
      expect(result.exit_code).toBe(2)
      expect(result.stderr_tail).toContain(`config: unknown key "${key}"`)
    }
  })

  it("拒绝 api.bind / api.auth 等非法分段键", () => {
    const root = doc()
    root.api = {
      host: "127.0.0.1",
      port: 8787,
      bind: "127.0.0.1",
      auth: "bearer",
    }
    const result = validate(root)
    expect(result.valid).toBe(false)
    expect(result.stderr_tail).toContain('config.api: unknown key "bind"')
  })

  it("拒绝缺失 capture/filter/api 结构", () => {
    for (const section of ["capture", "filter", "api"]) {
      const root = doc()
      delete root[section]
      const result = validate(root)
      expect(result.valid).toBe(false)
      expect(result.stderr_tail).toContain(
        `missing required section '${section}'`
      )
    }
  })

  it("拒绝缺失/空的 capture.interface", () => {
    const missing = doc()
    missing.capture = { snaplen: 262144, promiscuous: true }
    expect(validate(missing).stderr_tail).toContain(
      "capture interface is required"
    )

    const empty = doc()
    empty.capture = { interface: "  ", snaplen: 262144 }
    expect(validate(empty).valid).toBe(false)
  })

  it("拒绝分段类型错误（旧 promisc 布尔键也算未知键）", () => {
    const wrongType = doc()
    wrongType.capture = { interface: "eth1", snaplen: "262144" }
    expect(validate(wrongType).stderr_tail).toContain(
      "config.capture.snaplen must be an integer"
    )

    const legacyPromisc = doc()
    legacyPromisc.capture = {
      interface: "eth1",
      snaplen: 262144,
      promisc: true,
    }
    expect(validate(legacyPromisc).stderr_tail).toContain(
      'config.capture: unknown key "promisc"'
    )
  })

  it("校验 dispatch.engines 的形状（对象、只允许 zeek、字段白名单）", () => {
    const asArray = doc()
    asArray.dispatch = { engines: [] }
    expect(validate(asArray).stderr_tail).toContain(
      "config.dispatch.engines must be an object"
    )

    const unknownEngine = doc()
    unknownEngine.dispatch = {
      engines: { suricata: { veth: "suri-out", peer: "suri-in" } },
    }
    expect(validate(unknownEngine).stderr_tail).toContain(
      'unknown engine "suricata"'
    )

    const unknownField = doc()
    unknownField.dispatch = {
      engines: { zeek: { veth: "zeek-out", peer: "zeek-in", enabled: true } },
    }
    expect(validate(unknownField).stderr_tail).toContain(
      'config.dispatch.engines.zeek: unknown key "enabled"'
    )
  })

  it("拒绝非 loopback 的 api.host 和未知日志级别", () => {
    const api = doc()
    api.api = { host: "0.0.0.0", port: 8787 }
    expect(validate(api).stderr_tail).toContain(
      "api.host must be 127.0.0.1"
    )

    const log = doc()
    log.log = { level: "verbose" }
    expect(validate(log).stderr_tail).toContain(
      'config.log.level: unknown level "verbose"'
    )
  })

  it("spool.handoff_enabled 必须配合 spool.enabled", () => {
    const root = doc()
    root.spool = { enabled: false, handoff_enabled: true }
    expect(validate(root).stderr_tail).toContain(
      "spool.handoff_enabled requires spool.enabled"
    )
  })

  it("非 JSON / 非对象正文按解析错误处理", () => {
    expect(validateProbeConfig("{")).toMatchObject({
      valid: false,
      exit_code: 2,
    })
    expect(validateProbeConfig("[]").stderr_tail).toContain(
      "config root must be a JSON object"
    )
    expect(validateProbeConfig("null").valid).toBe(false)
  })
})

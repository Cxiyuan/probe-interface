import { describe, expect, expectTypeOf, it } from "vitest"

import type {
  ApiPathArg,
  IsFreeForm,
  OpCreated,
  OpOk,
  OpRequest,
  SchemaOf,
  ValidationErrorBody,
} from "@/api/contract"
import type {
  AuditEvent,
  AuditListResponse,
  BootstrapResponse,
  Capability,
  ConfigApplyResult,
  ConfigDraft,
  ConfigRevisionsResponse,
  ConfigRollbackResult,
  ConfigValidateInput,
  ConfigValidationResult,
  EffectiveConfigProjection,
  EffectiveConfigResponse,
  EngineCheckResponse,
  EnginesPayload,
  EnginesResponse,
  ExportDocument,
  HealthzResponse,
  HistoryResponse,
  ImportResult,
  LoginInput,
  LoginResponse,
  LogEntry,
  LogoutResponse,
  LogsResponse,
  OverviewResponse,
  PasswordChangeResponse,
  RestartResponse,
  Rule,
  RuleCreated,
  RuleResponse,
  RulesDeleteResult,
  RulesResponse,
  SessionResponse,
  SettingsResponse,
  StatsPayload,
  StatsResponse,
  StatsSample,
  SystemState,
  VersionResponse,
} from "@/api/types"

// 编译期契约测试：`npm run typecheck`（CI typecheck）失败即说明生成契约和前端假设脱节。
// 运行时只跑几条占位断言 —— 真正的内容在类型层。

const overviewPath: ApiPathArg = "/overview"
const paramPath: ApiPathArg = "/rules/42"
const queryPath: ApiPathArg = "/logs?limit=200"

describe("契约派生（T-50）", () => {
  it("路径模板来自 paths，并拒绝契约里不存在的端点", () => {
    expect([overviewPath, paramPath, queryPath]).toEqual([
      "/overview",
      "/rules/42",
      "/logs?limit=200",
    ])

    // @ts-expect-error /nope 不在生成契约的 paths 里
    const unknownPath: ApiPathArg = "/nope"
    expect(unknownPath).toBe("/nope")
  })

  it("请求体直接来自 components[schemas]（字段缺失/多余会编译失败）", () => {
    expectTypeOf<LoginInput>().toEqualTypeOf<SchemaOf<"LoginBody">>()
    expectTypeOf<
      OpRequest<"save_draft_api_ui_v1_config_draft_put">
    >().toEqualTypeOf<SchemaOf<"DraftBody">>()
    // 契约里 /system/restart 没有请求体。
    expectTypeOf<
      OpRequest<"restart_probe_api_ui_v1_system_restart_post">
    >().toEqualTypeOf<never>()
    // 规则写请求体仍是裸 dict（没有 `RuleBody`），`RuleInput` 只能从 `Rule` 取字段。
    expectTypeOf<
      OpRequest<"create_rule_api_ui_v1_rules_post">
    >().toEqualTypeOf<{ [key: string]: unknown }>()

    // @ts-expect-error password 在登录体里是必填
    const missingPassword: LoginInput = {}
    expect(missingPassword).toEqual({})
    // @ts-expect-error /config/validate 要求 content、revision 二选一
    const emptyValidate: ConfigValidateInput = {}
    expect(emptyValidate).toEqual({})
  })

  it("422 校验错误来自 HTTPValidationError", () => {
    expectTypeOf<ValidationErrorBody>().toHaveProperty("detail")
  })

  // W16/W20：BFF 为这些端点补上 `response_model` 后，生成类型不再是自由 dict，
  // `types.ts` 里对应的 *Projection 已删除，响应类型直接派生 `OpOk<operation>`。
  it("会话端点 2xx 来自契约模型，四个端点共用同一份 SessionResponse", () => {
    expectTypeOf<
      IsFreeForm<OpOk<"session_info_api_ui_v1_auth_session_get">>
    >().toEqualTypeOf<false>()

    expectTypeOf<LoginResponse>().toEqualTypeOf<SessionResponse>()
    expectTypeOf<BootstrapResponse>().toEqualTypeOf<SessionResponse>()
    expectTypeOf<LogoutResponse>().toEqualTypeOf<SessionResponse>()

    expectTypeOf<SessionResponse["authenticated"]>().toEqualTypeOf<boolean>()
    expectTypeOf<SessionResponse["csrf_token"]>().toEqualTypeOf<
      string | null | undefined
    >()
    expectTypeOf<SessionResponse["expires_at"]>().toEqualTypeOf<
      number | null | undefined
    >()
  })

  it("GET /overview 2xx 来自契约模型，顶层字段都有具体类型", () => {
    expectTypeOf<
      IsFreeForm<OpOk<"overview_api_ui_v1_overview_get">>
    >().toEqualTypeOf<false>()

    expectTypeOf<OverviewResponse["generated_at_ms"]>().toEqualTypeOf<number>()
    expectTypeOf<OverviewResponse["cached"]>().toEqualTypeOf<boolean>()
    expectTypeOf<OverviewResponse["bff"]["version"]>().toEqualTypeOf<string>()
    expectTypeOf<OverviewResponse["bff"]["uptime_s"]>().toEqualTypeOf<number>()
    expectTypeOf<
      OverviewResponse["probe"]["available"]
    >().toEqualTypeOf<boolean>()
    expectTypeOf<
      OverviewResponse["system"]["degraded"]
    >().toEqualTypeOf<boolean>()
    expectTypeOf<
      OverviewResponse["sampler"]["interval_s"]
    >().toEqualTypeOf<number>()
  })

  it("配置端点 2xx 来自契约模型（草稿/校验/应用/回滚/历史版本）", () => {
    // `GET` 与 `PUT /config/draft` 共用 DraftResponse。
    expectTypeOf<
      OpOk<"save_draft_api_ui_v1_config_draft_put">
    >().toEqualTypeOf<ConfigDraft>()
    expectTypeOf<ConfigDraft["content"]>().toEqualTypeOf<string>()
    // 契约里草稿 `created_at` 是 Unix 秒（BFF 写 `int(time.time())`），历史版本才是 ISO 字符串。
    expectTypeOf<ConfigDraft["created_at"]>().toEqualTypeOf<number>()

    expectTypeOf<ConfigValidationResult["valid"]>().toEqualTypeOf<boolean>()
    expectTypeOf<
      ConfigValidationResult["stderr_tail"]
    >().toEqualTypeOf<string>()

    expectTypeOf<ConfigApplyResult["draft_revision"]>().toEqualTypeOf<string>()
    expectTypeOf<ConfigApplyResult["path"]>().toEqualTypeOf<string>()
    // 回滚是独立模型（多一个 rolled_back_from，没有 draft_revision）。
    expectTypeOf<
      ConfigRollbackResult["rolled_back_from"]
    >().toEqualTypeOf<string>()

    expectTypeOf<ConfigRevisionsResponse["active"]>().toEqualTypeOf<string>()
    expectTypeOf<
      ConfigRevisionsResponse["revisions"][number]["created_at"]
    >().toEqualTypeOf<string>()
  })

  // W20：`/rules*` 全部补了 `response_model`，RulesProjection / ExportProjection /
  // ImportProjection 已删除。
  it("规则端点 2xx 来自契约模型（列表/单条/导出/导入/删除）", () => {
    expectTypeOf<
      IsFreeForm<OpOk<"list_rules_api_ui_v1_rules_get">>
    >().toEqualTypeOf<false>()

    expectTypeOf<RulesResponse["rules"][number]>().toEqualTypeOf<Rule>()
    expectTypeOf<RulesResponse["count"]>().toEqualTypeOf<number>()
    // `dst_port` 在契约里是 number | string（`"any"` 也是合法值）。
    expectTypeOf<Rule["dst_port"]>().toEqualTypeOf<number | string>()
    expectTypeOf<Rule["created_at"]>().toEqualTypeOf<
      string | null | undefined
    >()
    expectTypeOf<Rule>().toEqualTypeOf<SchemaOf<"Rule">>()

    // 单条规则封套：`POST /rules`（201）与 `GET`/`PUT /rules/{id}`（200）同模型。
    expectTypeOf<RuleResponse["rule"]>().toEqualTypeOf<Rule>()
    expectTypeOf<RuleResponse>().toEqualTypeOf<SchemaOf<"RuleResponse">>()
    expectTypeOf<
      OpCreated<"create_rule_api_ui_v1_rules_post">
    >().toEqualTypeOf<RuleResponse>()
    expectTypeOf<RuleCreated>().toEqualTypeOf<RuleResponse>()
    expectTypeOf<
      OpOk<"update_rule_api_ui_v1_rules__rule_id__put">
    >().toEqualTypeOf<RuleResponse>()

    // 导出文件（`schema` 与 BaseModel.schema 撞名，走 alias）。
    expectTypeOf<ExportDocument["schema"]>().toEqualTypeOf<string>()
    expectTypeOf<ExportDocument["rules"][number]>().toEqualTypeOf<Rule>()

    // 导入：试运行只回 count，真导入回 created/failed；results 是必填数组。
    expectTypeOf<ImportResult["dry_run"]>().toEqualTypeOf<boolean>()
    expectTypeOf<ImportResult["count"]>().toEqualTypeOf<
      number | null | undefined
    >()
    expectTypeOf<
      ImportResult["results"][number]["ok"]
    >().toEqualTypeOf<boolean>()
    expectTypeOf<ImportResult["results"][number]["rule"]>().toEqualTypeOf<
      Rule | null | undefined
    >()
    expectTypeOf<ImportResult["results"][number]["error"]>().toEqualTypeOf<
      { code: string; message: string } | null | undefined
    >()

    // 删除只回删掉的条数。
    expectTypeOf<RulesDeleteResult["deleted"]>().toEqualTypeOf<number>()
    expectTypeOf<RulesDeleteResult>().toEqualTypeOf<SchemaOf<"DeleteResult">>()
  })

  it("日志与历史采样 2xx 来自契约模型", () => {
    expectTypeOf<
      IsFreeForm<OpOk<"logs_api_ui_v1_logs_get">>
    >().toEqualTypeOf<false>()
    expectTypeOf<LogsResponse["entries"][number]>().toEqualTypeOf<LogEntry>()
    // 关键字没给时是 null（字段本身可缺省）。
    expectTypeOf<LogsResponse["q"]>().toEqualTypeOf<string | null | undefined>()
    expectTypeOf<LogEntry["message"]>().toEqualTypeOf<string>()

    expectTypeOf<
      IsFreeForm<OpOk<"stats_history_api_ui_v1_stats_history_get">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      HistoryResponse["samples"][number]
    >().toEqualTypeOf<StatsSample>()
    expectTypeOf<StatsSample>().toEqualTypeOf<SchemaOf<"StatsSample">>()
    expectTypeOf<StatsSample["ts_ms"]>().toEqualTypeOf<number>()
    // 契约里 `source` 只是 string（"sqlite" | "memory" 的收窄在 UI 侧）。
    expectTypeOf<HistoryResponse["source"]>().toEqualTypeOf<string>()
  })

  it("设置/系统/重启/审计 2xx 来自契约模型", () => {
    expectTypeOf<
      IsFreeForm<OpOk<"read_settings_api_ui_v1_settings_get">>
    >().toEqualTypeOf<false>()
    // 设置页的段与能力矩阵都是具名模型。
    expectTypeOf<
      SettingsResponse["capabilities"][number]
    >().toEqualTypeOf<Capability>()
    expectTypeOf<
      SettingsResponse["logs"]["active_streams"]
    >().toEqualTypeOf<number>()
    expectTypeOf<
      SettingsResponse["logs"]["stream_max"]
    >().toEqualTypeOf<number>()
    // `path`/`requires` 在契约里可缺省且可空。
    expectTypeOf<Capability["path"]>().toEqualTypeOf<
      string | null | undefined
    >()
    expectTypeOf<Capability["requires"]>().toEqualTypeOf<
      string | null | undefined
    >()

    expectTypeOf<
      IsFreeForm<OpOk<"system_info_api_ui_v1_system_get">>
    >().toEqualTypeOf<false>()
    expectTypeOf<SystemState["degraded"]>().toEqualTypeOf<boolean>()
    expectTypeOf<SystemState["bff"]["probe_url"]>().toEqualTypeOf<string>()
    expectTypeOf<SystemState["unit"]>().toEqualTypeOf<
      SchemaOf<"SystemUnit"> | null | undefined
    >()

    expectTypeOf<
      IsFreeForm<OpOk<"restart_probe_api_ui_v1_system_restart_post">>
    >().toEqualTypeOf<false>()
    expectTypeOf<RestartResponse["exit_code"]>().toEqualTypeOf<number>()
    expectTypeOf<RestartResponse["stderr_tail"]>().toEqualTypeOf<string>()

    expectTypeOf<
      IsFreeForm<OpOk<"read_audit_api_ui_v1_audit_get">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      AuditListResponse["events"][number]
    >().toEqualTypeOf<AuditEvent>()
    expectTypeOf<AuditEvent["status"]>().toEqualTypeOf<number>()
    // W30：翻页游标与 has_more 是追加字段（审计页的“加载更多”依赖它们）。
    expectTypeOf<AuditListResponse["has_more"]>().toEqualTypeOf<boolean>()
    expectTypeOf<AuditListResponse["next_cursor"]>().toEqualTypeOf<
      SchemaOf<"AuditCursor"> | null | undefined
    >()

    // W30：版本清单是具名模型；三段可用性字段决定降级展示。
    expectTypeOf<
      IsFreeForm<OpOk<"version_info_api_ui_v1_version_get">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      VersionResponse["probe"]["reachable"]
    >().toEqualTypeOf<boolean>()
    expectTypeOf<
      VersionResponse["helper"]["available"]
    >().toEqualTypeOf<boolean>()
    expectTypeOf<VersionResponse["helper"]["upgrade_enabled"]>().toEqualTypeOf<
      boolean | null | undefined
    >()
    expectTypeOf<VersionResponse["connector"]["version"]>().toEqualTypeOf<
      string | null | undefined
    >()

    expectTypeOf<
      IsFreeForm<OpOk<"healthz_api_ui_v1_healthz_get">>
    >().toEqualTypeOf<false>()
    expectTypeOf<HealthzResponse["service"]>().toEqualTypeOf<string>()
  })

  // 兜底扫描：已建模端点的 2xx 一律不能是自由 dict（自由 dict 只允许出现在下面
  // 那条「未建模端点」用例里枚举的五个端点上）。
  it("已建模端点 2xx 都不是自由 dict", () => {
    // 公开存活 + 会话
    expectTypeOf<
      IsFreeForm<OpOk<"login_api_ui_v1_auth_login_post">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      IsFreeForm<OpOk<"bootstrap_api_ui_v1_auth_bootstrap_post">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      IsFreeForm<OpOk<"logout_api_ui_v1_auth_logout_post">>
    >().toEqualTypeOf<false>()
    // 配置写路径
    expectTypeOf<
      IsFreeForm<OpOk<"read_draft_api_ui_v1_config_draft_get">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      IsFreeForm<OpOk<"validate_config_api_ui_v1_config_validate_post">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      IsFreeForm<OpOk<"apply_config_api_ui_v1_config_apply_post">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      IsFreeForm<OpOk<"list_revisions_api_ui_v1_config_revisions_get">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      IsFreeForm<
        OpOk<"rollback_config_api_ui_v1_config_revisions__revision__rollback_post">
      >
    >().toEqualTypeOf<false>()
    // 规则写路径（其余见上面的规则用例）
    expectTypeOf<
      IsFreeForm<OpOk<"export_rules_api_ui_v1_rules_export_get">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      IsFreeForm<OpOk<"import_rules_api_ui_v1_rules_import_post">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      IsFreeForm<OpOk<"delete_rules_api_ui_v1_rules_delete_post">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      IsFreeForm<OpOk<"get_rule_api_ui_v1_rules__rule_id__get">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      IsFreeForm<OpOk<"delete_rule_api_ui_v1_rules__rule_id__delete">>
    >().toEqualTypeOf<false>()
  })

  it("未建模端点仍然回落到 UI 侧投影（BFF 补模型后再删）", () => {
    // probe 透传：`GET /stats`、`GET /engines`、`POST /engines/zeek/check` 与
    // `GET /config`（有效配置）在 BFF 里没有 response_model，2xx 仍是自由 dict，
    // `SchemaOr` 继续使用 types.ts 里的手写投影；等这些端点有了模型，下面会失败，
    // 提醒删除投影。
    expectTypeOf<
      IsFreeForm<OpOk<"stats_api_ui_v1_stats_get">>
    >().toEqualTypeOf<true>()
    expectTypeOf<
      IsFreeForm<OpOk<"engines_api_ui_v1_engines_get">>
    >().toEqualTypeOf<true>()
    expectTypeOf<
      IsFreeForm<OpOk<"engine_check_api_ui_v1_engines_zeek_check_post">>
    >().toEqualTypeOf<true>()
    expectTypeOf<
      IsFreeForm<OpOk<"effective_config_api_ui_v1_config_get">>
    >().toEqualTypeOf<true>()

    expectTypeOf<StatsResponse>().toEqualTypeOf<StatsPayload>()
    expectTypeOf<EnginesResponse>().toEqualTypeOf<EnginesPayload>()
    expectTypeOf<EngineCheckResponse>().toEqualTypeOf<EnginesPayload>()
    expectTypeOf<EffectiveConfigResponse>().toEqualTypeOf<EffectiveConfigProjection>()

    // 改口令已建模：`SessionResponse + sessions_revoked`，不是自由 dict。
    expectTypeOf<
      IsFreeForm<OpOk<"change_password_api_ui_v1_settings_password_post">>
    >().toEqualTypeOf<false>()
    expectTypeOf<
      PasswordChangeResponse["sessions_revoked"]
    >().toEqualTypeOf<number>()
  })
})

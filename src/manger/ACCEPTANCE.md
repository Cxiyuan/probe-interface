# probe-ui 验收功能标准

每条标准都必须是**可机检**的：标注自动化手段（pytest 用例名或 CI 步骤）。
人工验收项单独标注"人工"。

约定：

- 错误封套统一为 `{"error": {"code": "...", "message": "..."}}`。
- 契约前缀 `/api/ui/v1`。
- 所有响应 `Content-Type: application/json`，导出接口除外。
- 探针不可达不算 5xx：UI 必须拿到 200 + `available=false`，以便渲染离线态。

## 当前实测（随 CI 更新）

- `manger` workflow 全绿：`ruff` / `mypy` / `compileall` / `--check` 冒烟 / `pytest`。
- **当前（W36 QA S2/S3，PR #138，代码 head `22afc5d`，2026-12-26）**：486 个测试通过
  （+8：能力矩阵开关/超时/死 socket、流退出码超时、上游对象形状、规则 query），总覆盖率
  94.93%（2898 行 / 147 未覆盖；门禁 65%）。证据：run 52004602042（push）与
  52004636736（pull_request），`ruff`/`mypy`/`compileall`/`--check` 全过。
  本批：S2 能力矩阵再推进一层——`GET /settings` 调 helper `version`（短超时）取 W35 的
  `apply_enabled`/`restart_enabled`（AC-109，改写 AC-107）；S3 日志流退出码超时也发
  `event: error`（AC-110）、`safe_get` 只接受 JSON 对象（AC-111）、`GET /rules` 的五个过滤
  参数进 OpenAPI `parameters`（AC-112）。
  `ui` workflow：`ui-ci` 与 `ui-real-bff` 绿；**`openapi-contract` 已知红**——只有
  `schema.d.ts` 的 `list_rules_api_ui_v1_rules_get.query` 从 `never` 飘成
  `{id?,src_ip?,dst_ip?,dst_port?,proto?}`（+ 随之出现的 422 声明），本 PR 按纪律不改
  `ui/`，由下一个 UI PR 随 `npm run sync:openapi` 同步。
- 上一批（W31 QA S1/S2/S3，PR #132，head `b4ba773`）：478 个测试 / 94.71%，run
  51941159083（push）/ 51941164310（PR）；W31 的 `openapi-contract` 当时绿，`ui-real-bff`
  的「无 helper」用例那时已知红，本批已随 UI 同步转绿。再上一批（W31 QA S2/S3，head
  `3fce713`）：474 个测试 / 94.71%，run 51938140514（push）/ 51938169956（PR）；再上一批
  （W28，PR #126，head `2aa948a`）：460 个测试 / 94.58%，run
  51917867132（push）/ 51917871997（PR）；W30 只改 `ui/`，`manger` 计数不变。再上一批：
  W25（PR #122，head `ca31e25`）：413 个测试，总覆盖率 94.30%（2718 行 / 155 未覆盖）。
  `manger/routes/config.py`（165 行，含脱敏 token 防护）、`manger/schemas.py`（256 行，
  含 `VersionResponse` 及四个嵌套模型）、`routes/audit.py`、`routes/logs.py`、
  `routes/auth.py` 为 100%；`routes/system.py` 97%（`GET /version`，2 行防御分支未覆盖）、
  `routes/overview.py` 97%、`routes/rules.py` 96%、`helper_client.py` 95%、`store.py` 98%。
  证据：run 51908900555（push）与 51908906661（pull_request），head `ca31e25`；
  含 contract-v1.5.0 测试契约、`GET /version`（AC-94）、脱敏 token 防护（AC-95）。
  当时 `openapi-contract` 因新增 `/version` 已知红（`schema.d.ts` 由下一个 UI PR 同批
  `npm run sync:openapi` 同步，详见 TASKS T-45）。
- 上一批：W24 审计收紧 run 51831825980 / 51831906642（389 tests / 94.18%，head `05b7ccc`，
  PR #115）、W18 审计 run 51806612297 / 51806618800（349 tests，PR #104）、
  W17 建模 run 51806111981 / 51806153437（321 tests / 93.87%，head `203e705`）、
  W15 SSE 并发上限 51784910053 / 51784915791（AC-91）、
  W12 QA S2 51776717528 / 51777147311（AC-87..AC-89）、
  W8 日志 SSE 51765843532 / 51765848596、W7 加固 51755525764 / 51755533034（T-69）、
  配置写路径 51751891031 / 51751896658（T-36..T-38）、T.2 P0 加固 51606170874、
  鉴权边界 51605069854。
- W18 审计（PR #104）：`routes/audit.py` 39 行 100%、新增 18 个用例函数/38 case；
  单独 CI 为 349 tests / 93.75%（run 51806612297 / 51806618800）。合并后的计数以 rebase 后 CI 为准。
- W24 审计收紧（PR #115）：`audit_action` 改精确/受限匹配（固定路径 method+path 全等，
  `/rules/{id}` 与 `/config/revisions/{sha}/rollback` 两条受限正则），未登记写路径
  （多一段 / 缺 `/rollback` / 方法不对的 404/405）不落库；新增 2 个用例函数、
  action 映射表 19→31（`test_audit.py` 25 个用例函数 / 64 case）。
  单独 CI 为 389 tests / 94.18%（run 51831825980 / 51831906642，head `05b7ccc`）。

## A. 配置与进程

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-01 | `python -m manger --check` 在合法配置下退出码 0，并输出含 `host/port/probe_url/db_path/phase/version` 的 JSON | CI step `Config smoke` |
| AC-02 | 非法配置退出码 2 且 stderr 含 `error:`：`MANGER_HOST=0.0.0.0`、`probe_url` 指向非回环地址、`MANGER_PORT=0`、`MANGER_SESSION_TTL_S=10` | `tests/test_settings.py::test_validate_rejects_*`、CI step |
| AC-03 | `--check` 不创建数据库、不需要写权限 | `tests/test_settings.py::test_check_mode_does_not_touch_db`、CI step（只读目录） |
| AC-04 | 非回环 `Host` 头请求被拒：`400 host_not_allowed`；回环通过 | `tests/test_app.py::test_host_guard_*` |

## B. 身份与会话

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-05 | 未设置口令且未提供 `MANGER_ADMIN_PASSWORD` 时，启动生成一次性 bootstrap token 并写 stderr；`--check` 不生成 | `tests/test_auth.py::test_bootstrap_flow` |
| AC-06 | 口令长度 < `min_password_len` → `400 weak_password`，且不写入哈希 | `tests/test_auth.py::test_bootstrap_rejects_short_password` |
| AC-07 | 口令已设置后再次 bootstrap → `409 already_initialized`；错误 token → `401 bootstrap_invalid` | `tests/test_auth.py::test_bootstrap_twice_is_conflict` |
| AC-08 | 数据库中只出现 `scrypt$16384$8$1$...` 形式哈希，不含明文口令（测试断言 DB 文本） | `tests/test_auth.py::test_password_hash_not_plaintext` |
| AC-09 | 正确口令登录 → 200，`Set-Cookie` 含 `HttpOnly`、`SameSite=strict`，响应含 `csrf_token` | `tests/test_auth.py::test_login_success` |
| AC-10 | 错误口令 → `401 unauthenticated`；连续 5 次失败后第 6 次 `429 too_many_attempts` | `tests/test_auth.py::test_login_throttle` |
| AC-11 | `GET /auth/session` 未登录返回 200 + `authenticated=false`（不是 401） | `tests/test_auth.py::test_session_anonymous` |
| AC-12 | 会话过期后 `GET /auth/session` 返回 `authenticated=false`，且该会话行被清理 | `tests/test_auth.py::test_session_expires` |
| AC-13 | 已认证的写请求缺失/错误 `X-CSRF-Token` → `403 csrf_invalid`；GET 不校验 | `tests/test_auth.py::test_csrf_required_for_writes` |
| AC-14 | `POST /auth/logout` 后旧 Cookie 失效（同一会话再访问写端点 → 401） | `tests/test_auth.py::test_logout_revokes_session` |

## C. 探针状态与聚合

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-15 | `GET /overview` 在探针可达时 200，含 `probe.available=true`、`probe.health.version`、`probe.health.contract`、`probe.engines.engines[0].state`、`probe.stats.captured.packets`、`bff.version` | `tests/test_overview.py::test_overview_healthy` |
| AC-16 | 探针不可达时 `GET /overview` 仍 200，`probe.available=false`、`probe.error.code=probe_unreachable` | `tests/test_overview.py::test_overview_probe_down` |
| AC-17 | `GET /stats`、`GET /engines` 报文与 probe 原始报文逐键一致（不做字段改名） | `tests/test_overview.py::test_stats_passthrough_shape` |
| AC-18 | `GET /stats/history?window=15m` 的 `samples` 按 `ts_ms` 递增、数量 ≤ `window/interval`、含 `captured_packets` 等计数字段 | `tests/test_overview.py::test_history_window` |
| AC-19 | `window` 非法（`abc`、`0m`、`-5m`、`1d`）→ `400 invalid_window`；超过保留期夹到 `retention_s` 并返回实际 `window_s` | `tests/test_overview.py::test_history_invalid_window` |
| AC-20 | 采样协程在探针报错时不退出，下一次采样继续 | `tests/test_sampler.py::test_sampler_survives_probe_errors` |

## D. 规则

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-21 | `POST /rules` → 201，响应体与 probe 返回一致，`id` 由 probe 分配 | `tests/test_rules.py::test_create_rule` |
| AC-22 | `GET /rules?src_ip=...` 只把白名单参数 `id/src_ip/dst_ip/dst_port/proto` 转给 probe，其它参数被丢弃 | `tests/test_rules.py::test_list_drops_unknown_params` |
| AC-23 | `GET/PUT/DELETE /rules/{id}` 语义与 probe 一致；不存在 id → `404 not_found` | `tests/test_rules.py::test_rule_crud` |
| AC-24 | 上游校验失败（probe 返回 `400 invalid_argument`）**原样透传**状态码与 code，不变成 502 | `tests/test_rules.py::test_upstream_validation_passthrough` |
| AC-25 | `POST /rules/delete` 的 `ids` 为空或含非整数 → `400 invalid_argument`，且不调用 probe | `tests/test_rules.py::test_batch_delete_validation` |
| AC-26 | `GET /rules/export` → 200 + `application/json` + `Content-Disposition: attachment`，body 含 `schema=probe.rules/v1` 与全量 `rules`；文件先经 `ExportDocument` 校验再用 `model_dump_json(by_alias, indent=2)` 序列化（不再直接返回手工 dict 的 `Response`）：字段严格是 `schema/exported_at/count/rules`，`rules` 按 `Rule` 白名单丢弃 probe 多给的字段（如 `comment`/`token`），导出文件可被 `ExportDocument.model_validate` 反序列化 | `tests/test_rules.py::test_export`、`test_export_matches_export_document`、`test_export_drops_unknown_rule_fields` |
| AC-27 | `POST /rules/import` 的 `dry_run=true` 不调用 probe 写接口，返回每条校验结论 | `tests/test_rules.py::test_import_dry_run` |
| AC-28 | 导入项含未知字段或缺字段 → `400 invalid_import`，响应 `detail.index` 指明第几条 | `tests/test_rules.py::test_import_shape_error` |
| AC-29 | 正式导入返回 `created` / `failed` 计数与逐条结果，部分失败不影响已创建条目 | `tests/test_rules.py::test_import_partial_failure` |

## E. 日志与系统

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-30 | `GET /logs?limit=10` 返回 ≤ 10 条，字段 `ts/level/unit/message` 齐全 | `tests/test_logs.py::test_logs_limit` |
| AC-31 | `level=warning` 只返回严重度 ≥ warning（`emerg..warning`），不返回 notice/info/debug | `tests/test_logs.py::test_logs_level_filter` |
| AC-32 | journalctl 不可用 → `503 logs_unavailable`，不是 500 | `tests/test_logs.py::test_logs_unavailable` |
| AC-33 | `limit` 越界（`0`、`> log_limit_max`）→ `400 invalid_limit`；`limit` 非整数 → `400 invalid_argument`（统一封套）；`since` 非法格式 → `400 invalid_since`；`level` 未知 → `400 invalid_argument` | `tests/test_logs.py::test_logs_bad_params` |
| AC-34 | `systemctl`/`journalctl`/`/proc` 缺失时 `GET /system` 仍 200，`degraded=true` 且对应字段为 `null` | `tests/test_system.py::test_system_degrades` |
| AC-35 | `GET /system` 含 `bff.version`、`bff.phase`、`bff.uptime_s`、`probe_process.pid`（有进程时） | `tests/test_system.py::test_system_shape` |

## F. 契约与门禁

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-36 | `GET /api/ui/v1/openapi.json` 200，且 P0 端点集合完整（33 个操作，固定列表比对：`tests/test_contract.py::EXPECTED_OPERATIONS`；操作数在 `test_operation_count_matches_acceptance_doc` 与 `EXPECTED_OPERATION_COUNT` 双向锁死） | `tests/test_contract.py::test_openapi_has_p0_endpoints`、`test_operation_count_matches_acceptance_doc` |
| AC-37 | 未知路由 404 与请求体校验失败 422 均使用统一错误封套 `{"error":{"code",...}}` | `tests/test_app.py::test_error_envelope_*` |
| AC-38 | 免鉴权端点仅 `GET /healthz` 与 `/auth/*`、`/openapi.json`；其余未登录一律 401 | `tests/test_app.py::test_endpoints_require_session` |
| AC-39 | 生产代码（`src/manger/manger/*.py`）中不存在 `shell=True`、`os.setuid/setgid/seteuid/setegid`、`/etc/sudoers`；systemd 单元非 root 且以 `User=probe-ui` 运行 | CI step `Privilege guard` |
| AC-40 | `ruff check` 0 问题；`mypy` 0 错误；`pytest` 全绿；`--cov-fail-under=65` | CI steps `Ruff`、`Mypy`、`Pytest` |
| AC-41 | `src/manger` 下只允许 `.py/.md/.toml/.txt/.service/.example` 被跟踪（禁止 `__pycache__`、`.venv`、构建产物） | CI step `Repo hygiene (manger)` |
| AC-42 | mypy 与 ruff 仅看 `src/manger`；C++ CI（`build-test` 等）不受影响 | CI：`ci` 与 `manger` 两个 workflow 独立 |

## H. 设置（第五个闭环）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-48 | `GET /settings` 200，含 `bff/probe/security/sampler/logs/capabilities` 六段；`security.password_initialized=true`、`active_sessions` 与会话表一致 | `tests/test_settings_api.py::test_settings_shape` |
| AC-49 | `capabilities` 中 `change_password.available=true` 且给出 `path`；`pcap_diagnostics` 为 `false` 且 `requires` 非空（P2 依赖显式暴露给 UI） | `tests/test_settings_api.py::test_settings_capability_matrix` |
| AC-50 | 设置响应不含明文口令、`scrypt$` 哈希或 `password_hash` 字段 | `tests/test_settings_api.py::test_settings_has_no_secrets` |
| AC-51 | `POST /settings/password`：缺 CSRF → `403 csrf_invalid`；当前口令错 → `400 invalid_password`；新口令过短 → `400 weak_password`；新旧相同 → `400 invalid_argument`（失败均不改动口令） | `tests/test_settings_api.py::test_change_password_*` |
| AC-52 | 改口令成功 → 200 + 新 `csrf_token` + `sessions_revoked`；旧 CSRF 立即失效（403），新会话可用；新口令可登录、旧口令 401 | `tests/test_settings_api.py::test_change_password_rotates_sessions` |

## G. 人工验收（部署侧，不在 CI）

| 编号 | 验收标准 |
| --- | --- |
| AC-43 | `systemctl status probe-ui` 显示 `User=probe-ui`、`Restart=on-failure`、bind 于 `127.0.0.1:<port>`（`ss -ltnp`） |
| AC-44 | BFF 进程 `ps -o user=` 不是 root；`id probe-ui` 无 `sudo`/`docker` 组成员 |
| AC-45 | 从另一台机器直接访问该端口失败；经 SSH 端口转发可正常登录 |
| AC-46 | 静态 UI（P0 由前端提供）能完成六个闭环：登录 → 概览 → 规则 → 日志 → 设置（改口令）→ 配置（草稿/校验/应用/回滚） |
| AC-47 | 停掉 probe 进程后 UI 显示离线态且不报 500；恢复后自动回到在线 |


## I. P0 加固（T.2）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-53 | `GET /logs?q=START` 只返回 message 或 unit 含该子串（大小写不敏感）的条目；`q` 为空/全空白/超 128 字符 → `400 invalid_argument` | `tests/test_logs.py::test_logs_query_filter`、`test_logs_bad_query` |
| AC-54 | `GET /overview?since_ms=<上次 generated_at_ms>` 且期间无新采样 → 200 + `cached=true`，且**不再调用 probe**（测试断言 FakeProbe 请求数不变） | `tests/test_overview.py::test_overview_serves_cache_when_nothing_new` |
| AC-55 | `since_ms` 为负 → `400 invalid_since`；非整数 → `400 invalid_argument` | `tests/test_overview.py::test_overview_bad_since_ms` |
| AC-56 | 采样同时落 `stats_samples`；新实例（模拟重启）没有内存样本也能从库里查出同样的样本 | `tests/test_sampler.py::test_history_reads_persisted_samples` |
| AC-57 | `GET /stats/history` 超过保留期时夹到 `retention_s`（默认 86400），响应含 `source`=`sqlite`；库不可用时回退 `memory` 并计数 | `tests/test_overview.py::test_history_clamps_to_retention`、`tests/test_sampler.py::test_history_falls_back_to_memory_on_store_error` |
| AC-58 | 登录失败 5 次后重启 BFF，同 IP 首次登录即 `429`；登录成功会清掉内存桶与库记录 | `tests/test_auth.py::test_login_throttle_survives_restart`、`test_successful_login_clears_persisted_failures` |
| AC-59 | 写请求 body 非 `application/json` → `415 unsupported_media_type`（chunked 也算有正文，见 AC-89）；`Origin` 不在回环白名单 → `403 origin_not_allowed` | `tests/test_app.py::test_write_requires_json_content_type`、`test_cross_origin_write_rejected` |
| AC-60 | 未预期异常返回 `500` + `internal_error` 封套（不泄漏异常文本），且不是 PlainText | `tests/test_app.py::test_error_envelope_internal` |
| AC-61 | 后台维护一次清掉：过期会话、超 `sample_persist_retention_s` 的采样、超滑窗的登录失败记录 | `tests/test_store.py::test_run_maintenance_purges_expired_rows` |
| AC-62 | 限速桶数上限 1024（超限淘汰最旧），过期桶可被 `sweep()` 回收；scrypt 参数超上限的库行一律校验失败 | `tests/test_security.py::test_throttle_caps_bucket_count`、`test_throttle_sweep_expires_buckets`、`test_verify_rejects_expensive_params` |
| AC-63 | 库文件权限 0600；自建目录 0700，已存在的公共目录不改权限 | `tests/test_store.py::test_store_file_permissions`、`test_store_keeps_preexisting_parent_permissions` |
| AC-64 | probe 客户端：未登记方法/路径（含 `..`/`//`/`?`）直接 `ValueError`；超时→504、连接失败→502、非 JSON content-type→`raw` 摘要、超大 body（被截断）或声明 JSON 却解析不出→`502 probe_invalid_response`；并发不超上限 | `tests/test_probe_client.py` |
| AC-65 | `GET /logs` 的 `limit` 是过滤前抓取上限（文档口径），因此带 `q` 时返回条数可小于 `limit` | 约定项（接口文档 + FEATURES F-1B） |


## J. P1 接入（probe PR #58）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-66 | `GET /config` 原样透传 probe `config/effective`（含 `config/redacted/auth_enabled`）；探针不可达 → `502 probe_unreachable` | `tests/test_p1_routes.py::test_effective_config_passthrough`、`test_p1_routes_probe_down` |
| AC-67 | `POST /engines/zeek/check` 缺/错 CSRF → `403 csrf_invalid`；带 CSRF → 200 且 `engines[].state` 与 probe 一致 | `tests/test_p1_routes.py::test_engine_check_requires_csrf`、`test_engine_check_passthrough` |
| AC-68 | 配置 `MANGER_PROBE_TOKEN` 后，所有 probe 调用都带 `Authorization: Bearer <token>`；未配置时不发送该头 | `tests/test_p1_routes.py::test_probe_token_is_injected_on_every_call`、`test_probe_without_token_sends_no_authorization`、`tests/test_probe_client.py::test_token_header_is_sent` |
| AC-69 | token 不出现在 `/settings` 响应与 `--check` 输出；非法 token（长度/空白/非 ASCII）→ 启动失败 | `tests/test_p1_routes.py::test_settings_reports_bearer_without_leaking_token`、`tests/test_settings.py::test_check_mode_never_prints_probe_token`、`test_validate_probe_token` |
| AC-70 | `capabilities` 中 `view_config`、`engine_check` 为 `available=true` 且给出 BFF 路径 | `tests/test_settings_api.py::test_settings_capability_matrix` |

## K. 配置写路径（root helper v2，P1）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-71 | `PUT /config/draft` 把正文规范化为 `json.dumps(obj, indent=2, ensure_ascii=False)`，响应含 `revision/sha256/size/created_at/content`；同内容（含不同空白）幂等、不新增行且保留首次 `created_at` | `tests/test_config_routes.py::test_save_draft_normalizes_and_is_idempotent` |
| AC-72 | 草稿正文按 UTF-8 字节限制 1..48 KiB；空/非 JSON/非对象/原始或规范化后超限 → `400 invalid_draft`（message 写清 49152 与 65536）；缺 `content` → `400 invalid_argument` | `test_save_draft_rejects_invalid_content`、`test_save_draft_rejects_missing_content`、`test_save_draft_enforces_48_kib_utf8_limit`、`test_save_draft_rejects_normalized_growth` |
| AC-73 | `GET /config/draft`：无草稿 → `404 draft_not_found`；有草稿返回最新一份；`config_drafts` 只保留最新 20 份（同 revision 幂等） | `test_read_draft_404_before_first_save`、`test_read_draft_returns_latest`、`test_drafts_keep_latest_20`、`tests/test_store.py::test_draft_lifecycle` |
| AC-74 | 配置写端点缺/错 CSRF → `403 csrf_invalid`；未登录读 `GET /config`、`/config/draft`、`/config/revisions` → `401 unauthenticated` | `test_draft_writes_require_csrf`、`test_validate_requires_csrf`、`test_apply_requires_csrf`、`test_rollback_requires_csrf`、`test_restart_requires_csrf`、`test_config_reads_require_session` |
| AC-75 | `POST /config/validate` 只接受 `content` 或 `revision` 恰一（否则 `400 invalid_argument`），返回 `{revision,valid,exit_code,stderr_tail}`；probe 拒绝是 **200 + valid=false**；helper `config_invalid` → `422 config_invalid` 且 `detail.stderr_tail` = helper message；`invalid_params` → `400 invalid_argument` 且 detail 保留 helper code/message；`path_not_allowed`（helper 拒绝越界路径）同样 → `400 invalid_argument` 且 detail 保留 helper code/message；未登记错误 → `502 helper_error` | `test_validate_by_content_calls_helper`、`test_validate_by_revision_uses_draft`、`test_validate_requires_exactly_one_argument`、`test_validate_reports_probe_rejection_as_data`、`test_validate_config_invalid_maps_to_422_with_stderr`、`test_validate_invalid_params_maps_to_400`、`test_validate_path_not_allowed_maps_to_400`、`test_validate_unknown_helper_error_maps_to_502`、`test_validate_unknown_revision_is_404` |
| AC-76 | `POST /config/apply` 用草稿正文、透传 `expected_revision`/`restart`（空串省略）、响应加 `draft_revision` 且成功后保留草稿；草稿不存在 → `404 draft_not_found`；`revision_conflict` → `409`；`apply_busy` → `409 helper_error`；`unsupported` → `501 helper_unsupported` | `test_apply_uses_draft_and_keeps_it`、`test_apply_omits_empty_expected_revision`、`test_apply_unknown_draft_is_404`、`test_apply_revision_conflict_maps_to_409`、`test_apply_busy_maps_to_409`、`test_apply_unsupported_maps_to_501` |
| AC-77 | apply/rollback 在“配置已落盘、仅重启失败”时返回 `502 helper_error`，message 保留，`detail.applied=true`；写路径失败的 502 不带 `applied`（不谎报已写入） | `test_apply_restart_failure_reports_applied`、`test_apply_write_failure_does_not_claim_applied`、`test_rollback_restart_failure_reports_applied` |
| AC-78 | `GET /config/revisions` 原样透传 helper 结果；`POST /config/revisions/{rev}/rollback` 的 revision 必须是 64 位小写 hex（否则 `400 invalid_argument` 且不调用 helper），成功时透传 `rolled_back_from` | `test_revisions_passthrough`、`test_rollback_passthrough`、`test_rollback_rejects_bad_revision_format` |
| AC-79 | helper 不在线 → `503 helper_unavailable`（detail.socket）；超时 → `504 helper_timeout`（按 `MANGER_HELPER_TIMEOUT_S`，不是默认 10s）；非法帧/断连 → `502 helper_error`；客户端另测请求/响应帧上限与未登记动作 | `test_helper_offline_maps_to_503`、`test_helper_timeout_maps_to_504`、`test_helper_garbage_response_maps_to_502`、`test_helper_dropped_connection_maps_to_502`、`tests/test_helper_client.py` |
| AC-80 | `capabilities` 中 `view_config/edit_config/apply_config/restart_probe` 均 `available=true` 且给出 BFF 路径（helper 依赖由运行时 503 表达） | `tests/test_settings_api.py::test_settings_capability_matrix` |
| AC-81 | `POST /system/restart` 透传 helper `{unit,exit_code,stderr_tail}`；helper `unsupported` → `501 helper_unsupported` 且 message 保留开关说明 | `test_restart_probe_passthrough`、`test_restart_unsupported_maps_to_501` |
| AC-82 | `GET /config` 从 overview 移到 `routes/config.py` 后契约不变（仍透传 `config/effective`），OpenAPI 中只注册一次（总操作数 33，含 `GET /logs/stream` 与 `GET /version`） | `test_effective_config_passthrough`、`tests/test_contract.py::test_openapi_has_p0_endpoints` |

## L. W7 加固（静态托管的 API 前缀 + helper 语义对齐）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-83 | 静态托管对 API 前缀做路径归一化（折叠空段/`.`、首段大小写不敏感）：`/API/x`、`/./api/x`、`//api/x` 一律 JSON `404 not_found`，不得回 `index.html`；全小写 `/api/**` 的路由排除、307/405、未知路径 404 语义不变；普通 SPA 路径（`/rules`）与 `assets/*` 仍正常 | `test_api_lookalike_paths_are_json_404`、`test_api_lookalike_never_reads_index_from_disk`、`test_is_api_path_normalises_before_comparing`、`test_spa_paths_survive_api_normalisation`、`test_unknown_api_path_is_json_404`、`test_spa_fallback_serves_index` |
| AC-84 | 配置路由兼容 helper 的两个边界语义：`expected_revision=""`（目标不存在）只省略不送空串（两代 helper 都接受的唯一写法），非空值原样透传；恰 48 KiB 正文能过 BFF 闸门与 helper 帧/内容上限，helper 的 `max_content_bytes` 小于 1 MiB 时其 `invalid_content` 映射成 `400 invalid_draft`（带 `detail.helper_code`） | `test_apply_omits_empty_expected_revision`、`test_apply_forwards_nonempty_expected_revision_verbatim`、`test_boundary_draft_passes_helper_frame_and_content_gates`、`test_helper_content_limit_maps_to_invalid_draft` |

## M. W8 日志 SSE（T-3A）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-85 | `GET /api/ui/v1/logs/stream` 鉴权与参数与 `GET /logs` 同口径：未登录 `401 unauthenticated`（GET 免 CSRF）；`lines` 允许 1..`MANGER_LOG_LIMIT_MAX`（默认 50），越界 `400 invalid_limit`；未知 `level`/空或超 128 字符的 `q` → `400 invalid_argument`；非法 `since` → `400 invalid_since`。校验顺序与错误码不因“这是流式端点”而放宽 | `tests/test_logs.py::test_logs_stream_requires_session`、`test_logs_stream_bad_params` |
| AC-86 | SSE 行为：响应头 `text/event-stream` + `Cache-Control: no-cache` + `X-Accel-Buffering: no`；每条命中日志一个 `data: {ts,level,unit,message}` 帧（与 `/logs` 的 entry 同构，单行 JSON）；`level` 严重度与 `q` 子串（message/unit，大小写不敏感）在 BFF 侧过滤，坏 JSON 行跳过不断流；无数据时按心跳周期发 `: ping`（生产 15s，可注入）；journalctl 缺失/启动失败在**开始发送流之前** `503 logs_unavailable`，运行中非 0 退出补发 `event: error` + 同构错误封套后关闭；客户端断开或被取消时 terminate → 2s → kill 回收子进程（`create_subprocess_exec`，参数只从白名单拼，不走 shell） | `tests/test_journal_stream.py`、`tests/test_logs.py::test_logs_stream_returns_sse`、`test_logs_stream_unavailable` |

## N. W12 QA S2 修复（错误码映射 / Unicode 边界 / chunked JSON 门）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-87 | helper 的**子进程**超时 `upstream_timeout`（`probe --check-config` / `systemctl` 太慢）映射为 `504 helper_timeout`，不落到默认 502；`detail.helper_code` 保留 `upstream_timeout`，apply 路径同样 504 且**不**标 `detail.applied` | `tests/test_config_routes.py::test_helper_upstream_timeout_maps_to_504`、`test_apply_upstream_timeout_maps_to_504_without_applied` |
| AC-88 | 正文含孤立代理项（无法编成 UTF-8）时 `PUT /config/draft` 与 `POST /config/validate` 一律 `400 invalid_draft`（message 含 `UTF-8` 与 `U+D800`），不得 500，也不落盘/不调 helper；两种形态都覆盖：正文直接带代理项、正文里的 `\ud800` 转义解码后再 `ensure_ascii=False` 编码失败。纯 ASCII 的 `\ud800` 转义文本不被拦（内容合法性归 probe 判） | `test_save_draft_rejects_lone_surrogate`、`test_validate_rejects_lone_surrogate`、`test_validate_accepts_escaped_surrogate_as_plain_text` |
| AC-89 | 写请求的 JSON 门按「是否可能带正文」判定：`Content-Length` 非 `0` **或** `Transfer-Encoding` 含 `chunked` 都要求 `Content-Type: application/json`，否则 `415 unsupported_media_type`（chunked 不再绕过 JSON 门）；chunked + `application/json` 仍正常解出 body 进入处理器 | `tests/test_app.py::test_request_has_body_counts_chunked_as_body`、`test_chunked_write_requires_json_content_type`、`test_chunked_json_write_reaches_the_handler` |

## O. W14 关键端点建模（response_model）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-90 | 关键端点（`POST /auth/login`、`POST /auth/bootstrap`、`POST /auth/logout`、`GET /auth/session`、`GET /overview`、`GET`/`PUT /config/draft`、`POST /config/validate`、`POST /config/apply`、`GET /config/revisions`、`POST /config/revisions/{rev}/rollback`）的 OpenAPI 2xx JSON schema 必须是 `$ref` → `components.schemas` 的具名模型，模型 `properties` 非空且不是整段 `additionalProperties`；`overview.bff/probe/system/sampler` 与 `config/revisions[]` 等需要收窄的嵌套对象同样是具名模型；模型字段集合与现行响应逐字段一致（响应体不变，FastAPI 按模型过滤，漏字段由既有响应用例打红）；模型名稳定（`ui` 生成类型依赖）。`ui/` 与 `schema.d.ts` 不在本 PR 同步 | `tests/test_openapi_models.py::test_key_endpoints_use_named_response_models`、`test_session_model_fields_are_nullable_not_missing`、`test_overview_nested_objects_are_modelled`、`test_config_models_cover_nested_fields`、`test_models_declared_in_components` |

## P. W15 SSE 并发上限（T-72）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-91 | `GET /api/ui/v1/logs/stream` 有**全局**并发上限 `MANGER_LOG_STREAM_MAX`（默认 4，校验 1..32，`--check` 的 `logs.stream_max` 回显）：名额满时返回普通 JSON `429 too_many_streams`，message 含上限与当前活动数（`max N`/`active M`），且**不启动** journalctl；名额在启动失败 `503 logs_unavailable`、启动时意外异常/取消、流正常结束、客户端断开时都归还（不泄漏、重复 release 不会把上限“还”大）；`GET /settings` 的 `logs` 段给出 `stream_max` 与 `active_streams`（`source`/`unit`/`limit_max`/`query_max_len` 不变） | `tests/test_logs.py::test_logs_stream_rejects_when_slot_taken`、`test_logs_stream_start_failure_releases_slot`、`test_logs_stream_unexpected_start_error_releases_slot`、`test_stream_slot_helpers_guard_double_release`、`tests/test_settings.py::test_validate_rejects_bad_log_stream_max`、`tests/test_settings_api.py::test_settings_shape` |

## Q. W17 BFF 自有端点建模（T-73）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-92 | BFF **自有**响应的 2xx 全部是具名模型：`GET /rules`→`RulesResponse`、`POST /rules`（仍 201）与 `GET`/`PUT /rules/{rule_id}`→`RuleResponse`、`GET /rules/export`→`ExportDocument`、`POST /rules/import`→`ImportResult`（逐条 `ImportItemResult`/`ImportItemError`）、`POST /rules/delete` 与 `DELETE /rules/{rule_id}`→`DeleteResult`、`GET /logs`→`LogsResponse`（`LogEntry`）、`GET /stats/history`→`HistoryResponse`（`StatsSample` 与 `sampler.StatsSample.to_dict()` 逐字段一致）、`GET /system`→`SystemState`（`SystemBffInfo`/`SystemProbeInfo`，`unit`/`process` 可为 null 但仍具名）、`GET /settings`→`SettingsResponse`（bff/probe/security/sampler/logs 六段 + 具名 `Capability` 列表）、`POST /system/restart`→`RestartResponse`、`GET /healthz`→`HealthzResponse`；这些 2xx 的 schema 是 `$ref` → `components.schemas`，`properties` 非空且不是整段 `additionalProperties`，模型名稳定；字段集合与现行响应逐字段一致（响应体不变，FastAPI 按模型过滤，漏字段由既有响应用例打红）。`GET /logs/stream` 只声明 `text/event-stream`，不挂 JSON 模型；**探针透传**的 `GET /stats`、`GET /engines`、`GET /config` 保持自由 dict（BFF 不复制 probe 契约）。`ui/` 与 `ui/src/api/schema.d.ts` 已由同 PR 内的 `61760ef` 同步（`npm run sync:openapi`），`openapi-contract` 绿 | `tests/test_openapi_models_more.py::test_own_endpoints_use_named_response_models`、`test_created_rule_documents_201_and_keeps_the_envelope`、`test_import_result_models_every_item`、`test_nested_responses_are_modelled`、`test_system_and_logs_nested_models`、`test_history_samples_mirror_the_sampler`、`test_probe_passthrough_endpoints_stay_free_form`、`test_logs_stream_is_documented_as_sse`、`test_models_declared_in_components`、`test_own_endpoints_are_all_registered` |

## R. W18 BFF 操作审计（T-43）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-93 | BFF 自己的**写**操作（POST/PUT/PATCH/DELETE）落 `audit_events`（schema v4：`id/ts_ms/actor/method/path/status/client_ip/result/action`，`ts_ms` 索引），GET 与 SSE `GET /logs/stream` 不记录；`actor` = 有会话时的管理员用户名、无会话 `anonymous`（登录/bootstrap 成功按刚认证的管理员记，logout 在删会话前取 actor）；`result` = 2xx/3xx `ok`、401/403 `denied`、其余 4xx `failed`、5xx `error`；只审计**已登记**的写路径（action 按方法+路径规范化：固定路径 method+path 全等，`PUT|DELETE /rules/{id}` 与 `POST /config/revisions/{sha}/rollback` 两条受限正则**整段**匹配（`[^/]+` 只吃一段）；动作名 `auth.login`/`auth.logout`/`rules.create`/`rules.update`/`rules.delete`/`rules.import`/`config.draft`/`config.validate`/`config.apply`/`config.rollback`/`system.restart`/`settings.password`/`engines.check`），未登记写路径**不落库**（不再是 `http.<method>` 兜底，也不按前缀放行任意子路径：`PUT /rules/7/extra`、`POST /config/revisions/x`（缺 `/rollback`）、`POST /config/revisions/x/rollback/extra`、方法不对的 `DELETE /rules` 等 404/405 都不落库；本机进程可用 404/415 请求灌满 90 天表）；已登记路径被 Host/Origin/JSON 门拒绝的请求仍留痕，`path` 不含 query。未处理异常由中间件先记 `500/error` 再把原异常抛给 `ServerErrorMiddleware`（审计失败不替换原异常）。查询 `GET /api/ui/v1/audit`（session 必需）按 `ts_ms DESC, id DESC` 返回 `{count, events[], has_more, next_cursor}`（`events` 形状不变，`next_cursor` 为 `{ts_ms,id}` 或 `null`），支持 `limit` 1..500（默认 100）、`since_ms` 0..2^63-1（超界 → `400 invalid_since`，避免 SQLite OverflowError 500）、`before_ts_ms`+`before_id` 成对逆向游标（只给一半或越界 → `400 invalid_argument`；取 `limit+1` 判断 `has_more`，>500 条后可继续翻更早事件）、`action` 1..64 字符、`result` ∈ `ok\|denied\|failed\|error`，非法参数回 `400 invalid_limit`/`invalid_since`/`invalid_argument`（不新增错误码）。审计**不**保存请求体、口令、Cookie、CSRF token、Authorization（响应字段是白名单，无 `detail`）；`append_audit` 抛错时原请求的状态码与响应体不变（只记 warning）；保留期固定 90 天（`AUDIT_RETENTION_S`），维护协程 `purge_audit` 清理；`GET /settings` 的 `capabilities` 含 `audit`（`available=true`，路径同上） | `tests/test_audit.py::test_login_failure_is_audited`、`test_login_success_is_audited_as_admin`、`test_logout_keeps_session_actor`、`test_rule_delete_denied_and_allowed_are_audited`、`test_config_apply_error_is_audited`、`test_unknown_write_path_is_not_audited`、`test_unregistered_write_subpaths_are_not_audited`、`test_registered_dynamic_write_paths_are_audited`、`test_get_requests_are_not_audited`、`test_audit_filters_and_order`、`test_audit_limit_bounds`、`test_audit_rejects_bad_filters`、`test_audit_requires_session`、`test_audit_response_has_no_extra_fields`、`test_audit_cursor_pagination`、`test_audit_cursor_breaks_ties_on_id`、`test_unhandled_exception_is_audited_as_500`、`test_gate_rejections_on_registered_paths_are_audited`、`test_audit_path_excludes_query`、`test_audit_never_stores_request_body_or_secrets`、`test_audit_write_failure_does_not_change_response`、`test_purge_audit_enforces_retention`、`test_purge_audit_store_method`、`test_audit_action_mapping`、`test_audit_result_mapping`；`tests/test_contract.py::test_openapi_has_p0_endpoints`（新增 `GET /api/ui/v1/audit` 已登记）、`tests/test_settings_api.py::test_settings_capability_matrix` |

## S. W25 对接 contract-v1.5.0（版本端点 / 脱敏 token 防护）

背景：probe 已合并 contract-v1.5.0（FEAT-06a/06b），`/health` 新增 `business` 与
`modules{capture,flow,spool,zeek,suricata,connector,kafka}`，`/stats` 新增
`business/connector/kafka`。BFF **只透传**这些字段，不复制 probe 的模块契约；
测试 fixture 与 contract 断言同批升级到 v1.5.0，并保留旧 v1.4.0 health 的兼容性用例。
本 PR 按纪律不改 `ui/`；新增 `GET /version` 会让 `ui` 的 `openapi-contract` 抓到
`schema.d.ts` 漂移（已知红），由下一个 UI PR 随 `npm run sync:openapi` 同批同步。

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-94 | `GET /api/ui/v1/version`（会话必需，GET 免 CSRF）并行取 probe `/api/v1/health` 与 helper `version` 动作，返回 `{bff{version,phase,contract}, probe{reachable,version,contract,error}, helper{available,version,probe_version,upgrade_enabled,error}, connector{version:null,reason}}`；**任一侧失败仍是 200**：probe 不可达 → `probe.reachable=false` + `error.code=probe_unreachable`；helper 不在线/超时/helper 报错/非法帧 → `helper.available=false` + 对应 `error.code`（`helper_unavailable`/`helper_timeout`/helper 原始 code/`helper_error`），一侧掉线不连坐另一侧；helper 回 `ok=true` 但缺 `helper_version` 也按 `helper_error` 降级（不自造版本号）；`probe --version` 查不到只是 `probe_version=null`（helper 仍 `available=true`）；响应是具名模型 `VersionResponse`（`VersionBff`/`VersionProbe`/`VersionHelper`/`VersionConnector`）；`GET /settings` 的 `capabilities` 新增 `version`（`available=true`，path 同上）与 `upgrade`（`available=false`，`requires="release artifacts + helper upgrade.probe (T-41)"`）；helper `ACTIONS` 白名单含 `version`，`HelperClient.version()` 不带参数 | `tests/test_version.py`（13 个用例函数，含 OpenAPI 结构、审计与脱敏断言）、`tests/test_helper_client.py::test_version_action_is_registered_and_round_trips`、`tests/test_openapi_models_more.py::test_own_endpoints_use_named_response_models`、`tests/test_settings_api.py::test_settings_capability_matrix`、`tests/test_contract.py::test_openapi_has_p0_endpoints`/`test_operation_count_matches_acceptance_doc` |
| AC-95 | probe `config/effective` 的脱敏值 `api.token="<redacted>"` **不得原样回存/校验/应用**：`PUT /config/draft`、`POST /config/validate`（content 或 revision）、`POST /config/apply`（草稿）在解析 JSON 后一律 `400 invalid_draft`，message 含 `<redacted>` 并提示重新输入真 token 或删除该字段；这三条路径都不得落库、不得调用 helper（升级前存下的脱敏草稿同样在校验/应用时被拦）；其它 token（含真实 token）不受影响，草稿仍可保存/校验/应用 | `tests/test_config_routes.py::test_save_draft_rejects_redacted_token`、`test_validate_rejects_redacted_token_by_content`、`test_validate_rejects_redacted_token_in_existing_draft`、`test_apply_rejects_redacted_token_in_draft`、`test_non_redacted_token_is_still_accepted` |
| AC-96 | contract-v1.5.0 的 health 透传：`GET /overview` 的 `probe.health.business` 与 `probe.health.modules` 与 probe 响应逐键一致（BFF 不重命名、不补默认值、不建模模块内部字段）；fixture 同时覆盖 v1.5.0（含 `business`/`spool`/`modules`）与只有旧字段的 v1.4.0 health，后者仍原样透传（不因缺字段 500） | `tests/test_overview.py::test_overview_healthy`、`test_overview_legacy_v14_health_still_passes_through`、`test_stats_passthrough_shape` |
| AC-97 | 历史窗口不再静默截断：`GET /stats/history` 在窗口内样本数 `n > 5000` 时按 `stride = ceil(n/5000)` **等距降采样**（第 0 条起每 stride 条一条，**恒保留最后一条**），响应新增 `sampled: bool` 与 `stride: int`（`count` 仍是本次返回条数、`retention_s` 语义不变）；`sampled=false`/`stride=1` 表示没有丢点。落库与内存回退两条路径同口径；`store.list_samples(..., stride=k)` 用窗口函数取 `rn % k = 0 OR rn = total-1`，`store.count_samples_since(from_ms)` 给出降采样前的真实条数。24h（17280 条 → stride 4）与 7d（120960 条 → stride 25）两个窗口都覆盖，首尾样本必须保留 | `tests/test_sampler.py::test_history_downsamples_24h_and_7d_windows`、`test_history_small_window_is_not_marked_sampled`、`test_downsample_keeps_first_and_last`、`test_stride_for_rounds_up`、`test_history_memory_window_is_downsampled_too`、`tests/test_store.py::test_count_and_stride_listing`、`tests/test_overview.py::test_history_reports_sampling`、`test_history_marks_not_sampled_when_small` |
| AC-98 | 上游不可信响应不得当成功：`ProbeClient.call()` 遇到响应体被 `MANGER_MAX_UPSTREAM_BODY` 截断、`content-type` 不是 JSON（含缺失头、`text/plain`、`text/html`）、或声明 JSON 却解析不出 JSON（含非法 UTF-8、超长整数、嵌套过深）时抛 `ProbeError(502, "probe_invalid_response")`（冻结错误码；message 不带上游正文，非 JSON 时只回显 content-type 头），**没有任何 `{"raw": …}` 降级**（W31 QA S2 收紧；旧版本对非 JSON content-type 保留 raw 摘要，会被 `safe_get` 当 `available=true`、被 `/config` 透传成 `data`）。已登记端点（`/api/v1/health`、`/engines`、`/stats`、`/config/effective`、`/engines/zeek/check`、`/filters`、`/filters/delete`、`/filters/{id}`）在 probe 侧全部走 `write_json`（`src/modules/api/api_module.cpp`，连 401/404/405 的错误封套也是 `application/json`），**不存在合法的非 JSON 200**，因此全部 fail-closed。所有透传端点因此回 `502 probe_invalid_response`，`GET /overview` 仍 200 但 `probe.available=false`、`probe.error.code=probe_invalid_response`、三个 data 段为 `null`，`/version` 的 `probe.reachable=false` 同理 | `tests/test_probe_client.py::test_broken_json_raises_probe_invalid_response`、`test_truncated_body_raises_probe_invalid_response`、`test_truncated_text_body_also_raises`、`test_json_content_type_with_charset_is_parsed`、`test_non_json_content_type_raises_probe_invalid_response`（3 case）、`test_missing_content_type_raises_probe_invalid_response`、`test_invalid_utf8_json_body_raises_probe_invalid_response`、`test_json_array_body_is_parsed_but_not_available_for_aggregates`、`tests/test_overview.py::test_overview_marks_invalid_probe_response_unavailable`、`test_overview_marks_non_json_probe_response_unavailable`、`test_stats_invalid_probe_response_is_502`、`test_stats_non_json_probe_response_is_502`、`tests/test_p1_routes.py::test_config_rejects_html_error_page`、`tests/test_rules.py::test_list_rules_rejects_non_json_probe_response` |
| AC-99 | probe 的 `rules` 必须是数组：`GET /rules` 与 `GET /rules/export` 在 `rules` 不是 list（对象/字符串/null/缺失）时回 `502 probe_invalid_response`（`detail={upstream_field:"rules", expected:"list"}`），**不得**用 `count=0`/空数组兜底（导出文件会让用户误以为规则被清空）；正常数组仍原样透传（`count` 与 `rules` 不变） | `tests/test_rules.py::test_list_rules_rejects_non_list`、`test_export_rejects_non_list`、`test_list_rules_still_passes_through_a_list` |
| AC-100 | 改口令与清会话是**单事务**：`store.rotate_password(encoded)` 在一个事务里写 `password_hash` + `DELETE FROM sessions` 并返回吊销数；路由 `POST /settings/password` 只用这个方法，任一步失败整体回滚（旧口令 + 旧会话保持原样），异常上抛成 `500 internal_error`，不返回 `sessions_revoked`、不下发新会话 Cookie | `tests/test_store.py::test_rotate_password_updates_hash_and_revokes_sessions`、`test_rotate_password_rolls_back_when_session_delete_fails`、`tests/test_settings_api.py::test_change_password_failure_keeps_old_credentials`、`test_change_password_rotates_sessions` |
| AC-101 | 审计动态正则按真实路由参数形状收紧：`AUDIT_RULES_ITEM` 只匹配 `/rules/[0-9]+`，`AUDIT_CONFIG_ROLLBACK` 只匹配 `/config/revisions/[0-9a-f]{64}/rollback`；`PUT/DELETE /rules/foo`、`/rules/7abc`、`/rules/-1`、`POST /config/revisions/foo/rollback`、`…/abc/rollback`、63/65 位、大写 hex、非 hex 一律 `audit_action=None`（不落库），形状正确的仍记 `rules.update`/`rules.delete`/`config.rollback` | `tests/test_audit.py::test_audit_action_mapping`、`test_unregistered_write_subpaths_are_not_audited` |
| AC-102 | `POST /rules/import` 的 `dry_run=true` 只做 BFF 形状校验：响应带 `validation="shape_only"`，逐条 `ImportItemResult` 带 `shape_ok=true`（`ok` 保持原义以兼容 UI），**不调用** probe，也不暗示 probe 语义校验通过；真导入响应不含 `validation`/`shape_ok`（`response_model_exclude_none`） | `tests/test_rules.py::test_import_dry_run`、`test_import_dry_run_does_not_promise_semantic_validity`、`tests/test_openapi_models_more.py::test_import_result_models_every_item` |
| AC-103 | `POST /settings/password` 挂 `response_model=ChangePasswordResponse`（`SessionResponse` 全部字段 + `sessions_revoked: int`），OpenAPI 2xx 是 `$ref` → `components.schemas.ChangePasswordResponse`，并纳入 `test_openapi_models_more.py::OWN_ENDPOINTS` 门禁；响应体字段不变（仍是会话字段 + `sessions_revoked`） | `tests/test_openapi_models_more.py::test_own_endpoints_use_named_response_models`、`test_models_declared_in_components`、`tests/test_settings_api.py::test_change_password_response_is_a_named_model` |
| AC-104 | 配置正文的 JSON 解析统一捕获 `ValueError`：`NaN`/`Infinity`/`-Infinity`（`json.loads(parse_constant=…)` 拒绝）与超长整数（`int` 转换上限）以及 `1e400` 这类溢出成 `inf` 的浮点（`json.dumps(allow_nan=False)` 兜底）在 `PUT /config/draft`、`POST /config/validate`（content 或 revision）、`POST /config/apply` 都是 `400 invalid_draft`（不落库、不调 helper、不 500）；普通 JSON 语法错仍归 probe 判（`200 + valid=false`） | `tests/test_config_routes.py::test_save_draft_rejects_non_json_numbers`、`test_validate_rejects_non_json_numbers_by_content`、`test_validate_leaves_plain_syntax_errors_to_probe`、`test_save_draft_rejects_invalid_content` |
| AC-105 | SSE 流内的会话生命周期：`GET /logs/stream` 建流后按 `SESSION_RECHECK_S=60s` 复查会话是否仍有效（`lookup_session`；查库失败按失效处理），失效发 `event: error`（`code="unauthenticated"`）并结束流，不再向已登出的浏览器推日志；单条流最长 `MAX_STREAM_LIFETIME_S=30min`，到期发 `event: error`（`code="stream_expired"`，新冻结码）后关闭。两种结束都照常归还并发名额，OpenAPI 的 200 描述同步写明；`StreamWatchdog` 的时间/会话判定可注入，短 TTL 用例不等待 | `tests/test_logs.py::test_logs_stream_ends_when_session_is_revoked`、`test_logs_stream_ends_at_max_lifetime`、`test_stream_watchdog_rechecks_at_interval`、`test_stream_watchdog_reports_expiry_codes`、`test_logs_stream_returns_sse`、`tests/test_openapi_models_more.py::test_logs_stream_is_documented_as_sse` |

## T. W31 BFF QA 收尾（导出→导入 round-trip / 非 JSON 200 / 日志读错误 / 能力矩阵动态）

背景：QA S1 发现 `GET /rules/export` 每条规则带 `id/created_at/updated_at`，`POST /rules/import`
把它们当未知字段 `400 invalid_import`，于是「导出 → 导入」100% 失败（AC-108）。QA S2 发现
`ProbeClient.call()` 对非 JSON 的 200 仍返回 `{"raw": …}`，`safe_get`
会判 `available=true`（概览假在线）、`/config` 会把一张 HTML 页透传成 `data`；AC-98 已在
本批收紧为「已登记端点统一要求 JSON」（见上）。S3 两项：SSE 日志流的 stdout 读错误被当成
EOF 静默收流；`/settings` 的 `edit_config`/`apply_config`/`restart_probe` 恒为
`available=true`，helper 没装/没启时 UI 仍显示可点。

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-106 | SSE 日志流区分「stdout 读错误」与「EOF」：`JournalStream` 的 `readline()` 抛 `OSError`（管道断开/读失败）或 `ValueError`（单行超过 `STREAM_BUFFER_LIMIT=1MiB`，`LimitOverrunError` 包装）时不再当成 EOF，而是向队列投递 `ReadFailure`，消费者在已读到的日志之后发**一帧** `event: error`（`code="logs_unavailable"`，message 含错误类型与原因；超限时含 `buffer limit`）然后结束流；真正的 EOF/正常退出仍然安静结束（不发 error 帧），非 0 退出的既有 `event: error` 不变；两种情况都照常 terminate→kill 回收 journalctl，不留孤儿进程 | `tests/test_journal_stream.py::test_stdout_read_error_emits_error_event`、`test_stdout_line_over_buffer_limit_is_reported_not_eof`、`test_nonzero_exit_emits_error_event`、`test_clean_exit_emits_no_error_event` |
| AC-107 | `GET /settings` 的 `capabilities` 中 helper 三项（`edit_config`/`apply_config`/`restart_probe`）按部署状态**动态**计算，结构与字段集合不变（`id`/`available`/`path`/`requires`，`path` 恒有值）：`MANGER_HELPER_SOCKET` 不存在（含崩溃后残留的普通文件）→ `available=false` 且 `requires="MANGER_HELPER_SOCKET (root helper socket is missing or not a socket)"`。**W36 升级（AC-109）**：socket 真挂着时不再直接 `available=true`，而要再调 helper 的 `version` 取 `apply_enabled`/`restart_enabled`——本条的「只看 socket」只保留为 socket 不在/探测失败时的兜底判据 | `tests/test_settings_api.py::test_settings_capability_matrix`、`test_helper_capabilities_ignore_a_stale_regular_file`、`test_capabilities_for_only_rewrites_helper_entries` |
| AC-108 | 导出→导入 round-trip 必须成功：`POST /rules/import` 的每条规则允许并**剥离**只读字段 `id/created_at/updated_at`（它们只出现在 `GET /rules/export` 的文件里），**不**下发给 probe（probe 的 `parse_rule_input` 只认 `src_ip/dst_ip/dst_port/proto`，多键即 400 unknown field）；把导出文件的 `rules` 回灌 `dry_run=true` 与正式导入均 200——dry_run 仍是 `validation="shape_only"` + 逐条 `shape_ok=true` 且不调 probe，正式导入 `created` = 文件条数、`failed=0`，每个 probe 写请求的 JSON 键集合严格是 `{src_ip,dst_ip,dst_port,proto}` 且值与原规则逐字段相同；整个导出文件（含顶层 `schema/exported_at/count`）直接当导入体也接受（顶层额外键被忽略）。只读字段是唯一豁免：混进其它未知字段仍然 `400 invalid_import`，`detail.unknown` 只列真正的入侵字段（不含 `id/created_at/updated_at`） | `tests/test_rules.py::test_import_round_trips_export_document`、`test_import_dry_run_accepts_export_document`、`test_import_dry_run_accepts_the_whole_export_file`、`test_import_still_rejects_unknown_fields_beside_read_only_ones` |

## U. W36 BFF 能力矩阵/流超时/上游对象/规则 query（QA S2/S3）

背景：W31 让能力矩阵按 socket 存在与否动态（AC-107），但「socket 在」不等于「能调」——
`HELPER_ALLOW_CONFIG_APPLY=0` / `HELPER_ALLOW_RESTART=0` 时按钮仍然可点，点下去只看到
`501 helper_unsupported`。W35 给 helper 的 `version` 动作加了 `apply_enabled`/
`restart_enabled`，本批据此把能力表推进到「真开关」。另外三项 S3：日志流在 stdout 已
EOF 但等不到退出码时静默收流；`safe_get` 对 JSON 数组/标量判 `available=true`（概览假
在线）；`GET /rules` 的过滤参数只从 `request.query_params` 手工挑键，OpenAPI 里没有
`parameters`，生成的前端类型把查询参数当 `never`。

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| AC-109 | `GET /settings` 的 helper 三项按 **socket 存在 + helper `version` 开关** 两层判定，结构与字段集合不变（`id`/`available`/`path`/`requires`，`path` 恒有值）：socket 不在（含崩溃残留的普通文件）→ `available=false` + `requires="MANGER_HELPER_SOCKET (root helper socket is missing or not a socket)"`，**不**建连接；socket 在 → 用短超时 `min(2s, MANGER_HELPER_TIMEOUT_S)` 调一次 `version`（动作在白名单内、无参数）：`edit_config`/`apply_config` 的 `available=apply_enabled`，`restart_probe` 的 `available=restart_enabled`，`requires` 分别是 `HELPER_ALLOW_CONFIG_APPLY` / `HELPER_ALLOW_RESTART`（开关打开时是提示、关闭时就是运维要改的那一行）；调用失败/超时/非法帧/helper 报错 → 三项 `available=false` + `requires="MANGER_HELPER_SOCKET (root helper did not answer the version probe)"`，`/settings` 仍 200 且不被 10s 默认超时拖住；旧 helper（W35 之前）`version` 没有这两个字段 → 回退「socket 在即可用」，`requires` 仍写开关名（状态未知）；`available` 判定不改变端点层 `503 helper_unavailable` / `501 helper_unsupported` 的既有语义 | `tests/test_settings_api.py::test_settings_capability_matrix`、`test_helper_capabilities_are_available_when_switches_are_on`、`test_helper_capabilities_follow_the_two_switches`、`test_helper_capabilities_fall_back_to_socket_without_switch_fields`、`test_helper_capabilities_timeout_degrades_without_blocking_settings`、`test_helper_capabilities_dead_socket_degrades_the_three`、`test_helper_capabilities_ignore_a_stale_regular_file`、`test_capabilities_for_only_rewrites_helper_entries` |
| AC-110 | SSE 日志流在 stdout 已 EOF 但 `EXIT_WAIT_S=2s` 内等不到退出码（`_exit_code()` 返回 `None`）时，不再静默结束：先照常发完已读到的日志，再发**一帧** `event: error`（`code="logs_unavailable"`，message 含 `did not exit`/`timeout`/`unknown`，有 stderr 尾部就附上）后关闭并照常 `terminate→kill` 回收子进程；正常退出（0）仍然安静结束，非 0 退出的既有错误帧不变 | `tests/test_journal_stream.py::test_exit_timeout_emits_error_event`、`test_nonzero_exit_emits_error_event`、`test_clean_exit_emits_no_error_event` |
| AC-111 | `safe_get` 只有**JSON 对象**才是 `available=true`：probe 回 200 但正文是数组/标量（`[1,2]`、`"text"`、`42`、`null`）→ `available=false`、`data=null`、`error.code="probe_invalid_response"`（message 写清形状与「aggregate endpoints require a JSON object」），聚合端点（overview/system/version）据此渲染离线态而不是全 `None` 的「假在线」；`ProbeClient.call()` 的传输层不变（合法 JSON 原样返回，形状判定只在 `safe_get`） | `tests/test_probe_client.py::test_json_array_body_is_parsed_but_not_available_for_aggregates`、`test_scalar_json_body_is_not_available_for_aggregates`、`test_json_object_body_is_available_for_aggregates` |
| AC-112 | `GET /rules` 的五个过滤参数用 FastAPI `Query` 显式声明（`id`/`src_ip`/`dst_ip`/`dst_port`/`proto`，全部可选、`string|null`），OpenAPI 的该操作出现 `parameters`（`in="query"`、`required=false`），生成的前端类型不再把查询参数当 `never`；过滤/透传语义不变：未声明的键丢弃、空串不转发、值原样交给 probe（端口/协议合法性由 probe 判并透传 400） | `tests/test_contract.py::test_get_rules_declares_query_parameters`、`tests/test_rules.py::test_list_drops_unknown_params` |

# probe-ui 功能点实现表

本目录实现的是**与 probe 同机部署的本机管理后台（BFF）**：给本机 Web UI 用的后端，
只服务这一台探针。它不是中心管理平台。

## 范围与非目标

范围（做）：

- 单机、单探针、单管理员；绑定 `127.0.0.1`。
- 把 probe 已有的只读状态（health / engines / stats）和规则 CRUD 包装成 UI 契约。
- BFF 自己能造的东西：登录会话、概览聚合、stats 采样历史、规则导入导出、
  运行日志读取、进程/服务状态、管理口令与运行参数（设置页）。
- UI 的六个闭环（owner 定稿）：**登录 → 概览 → 规则 → 日志 → 设置 → 配置**。

非目标（不做，且不得以"顺手实现"的方式混进来）：

- 多探针注册、资产库、心跳、期望状态下发、告警平台、时序数据库、多租户。
- BFF 直接打开 probe 的 `/xbits/data/filters.db`（单写者，规则写必须走 probe HTTP API）。
- BFF 直接执行 `ip`、`tcpdump`、`systemctl restart`、`docker` 等特权命令。
- 浏览器直连 probe `127.0.0.1:8787`（probe 无鉴权）。

## 架构约束（硬）

| 编号 | 约束 |
| --- | --- |
| C-1 | 独立进程，普通用户 `probe-ui` 运行；禁止 root 运行（CI 扫描特权调用）。 |
| C-2 | 默认绑定 `127.0.0.1`；`Host` 头必须是回环主机名，防 DNS rebinding。 |
| C-3 | P0 阶段不要求任何 probe 改动；probe API 只当只读 + 规则写使用。 |
| C-4 | 唯一边界：BFF 的 SQLite 只存会话/草稿/统计样本，不存 probe 规则真身。 |
| C-5 | 本仓纪律：本地只写代码；构建、测试、镜像全部由 GitHub Actions 执行。 |

## P0（本期实现）

| 编号 | 功能点 | 归属 | 端点 | 数据来源 | 状态 |
| --- | --- | --- | --- | --- | --- |
| F-01 | 进程骨架与配置校验（`--check` 不建库） | BFF | `python -m manger --check` | 环境变量 | 已实现 |
| F-02 | 回环绑定 + `Host` 头白名单中间件 | BFF | 全局 | 配置 | 已实现 |
| F-03 | 管理口令初始化（env 或一次性 bootstrap token） | BFF | `POST /api/ui/v1/auth/bootstrap` | scrypt 哈希 | 已实现 |
| F-04 | 登录 / 登出 / 会话查询 | BFF | `POST /auth/login`、`POST /auth/logout`、`GET /auth/session` | `sessions` 表 | 已实现 |
| F-05 | CSRF 双提交校验（`X-CSRF-Token`） | BFF | 所有非 GET 端点 | 会话行 | 已实现 |
| F-06 | 登录失败限速（5 次 / 300s） | BFF | `POST /auth/login` | 内存滑窗 | 已实现 |
| F-07 | 探针状态透传 | BFF | `GET /stats`、`GET /engines` | probe `/api/v1/stats`、`/engines` | 已实现 |
| F-08 | 概览聚合与探针离线降级 | BFF | `GET /overview` | probe health/engines/stats + `/proc` + `systemctl show` | 已实现 |
| F-09 | stats 采样环形缓冲与历史查询（超 5000 条等距降采样并回 `sampled`/`stride`） | BFF | `GET /stats/history?window=` | 采样协程（默认 5s） | 已实现 |
| F-10 | 规则列表/单条/新增/更新/删除/批量删除 | BFF 透传 | `/api/ui/v1/rules*` | probe `/api/v1/filters*` | 已实现 |
| F-11 | 规则导出 / 导入（含 `dry_run`；试运行只验形状 → `validation="shape_only"`） | BFF | `GET /rules/export`、`POST /rules/import` | 逐条调用 probe | 已实现 |
| F-12 | 运行日志读取（journald） | BFF | `GET /logs` | `journalctl --output=json` | 已实现 |
| F-13 | 进程 / 服务状态只读 | BFF | `GET /system` | `/proc/<pid>/stat`、`systemctl show` | 已实现 |
| F-14 | 统一错误封套与上游错误透传 | BFF | 所有端点 | — | 已实现 |
| F-15 | OpenAPI 契约输出（文档端点，不进 `paths` 集合） | BFF | `GET /api/ui/v1/openapi.json` | FastAPI | 已实现 |
| F-16 | BFF 自检端点（免鉴权） | BFF | `GET /healthz` | 进程内 | 已实现 |
| F-17 | CI 门禁：ruff / mypy / pytest / 覆盖率 / 特权调用扫描 | CI | `.github/workflows/manger.yml` | — | 已实现 |
| F-18 | systemd 单元与环境变量样例 | 部署 | `deploy/probe-ui.service`、`deploy/env.example` | — | 已实现 |
| F-19 | 设置页只读运行参数 + 能力矩阵 | BFF | `GET /settings` | 进程内配置 + 能力表 | 已实现 |
| F-1A | 管理口令修改 + 全量吊销旧会话 | BFF | `POST /settings/password` | scrypt 哈希 + `sessions` 表 | 已实现 |
| F-1B | 日志关键字过滤（纯子串，大小写不敏感，1..128 字符） | BFF | `GET /logs?q=` | journald | 已实现 |
| F-1C | 概览增量轮询（`since_ms` 后无新采样则回缓存，不敲 probe） | BFF | `GET /overview?since_ms=` | 进程内聚合缓存 | 已实现 |
| F-1D | stats 采样落库与 24h 保留（历史查询优先读库；窗口超上限时明确降采样） | BFF | `GET /stats/history` | `stats_samples` 表 | 已实现 |
| F-1E | 登录/改口令失败记录持久化（重启不清零，成功即清） | BFF | `POST /auth/login`、`POST /settings/password` | `login_failures` 表 | 已实现 |
| F-1F | probe 调用并发上限 + 响应体上限 + 逐条路径白名单 | BFF | 所有 probe 调用 | 配置 | 已实现 |
| F-1G | 写请求 JSON/Origin 门禁、未预期异常统一封套 | BFF | 所有写端点 | — | 已实现 |

## P1（需 probe 配合或 root helper）

| 编号 | 功能点 | 归属 | 依赖 |
| --- | --- | --- | --- |
| F-20 | 有效配置只读（脱敏） | probe 新增 | `GET /api/v1/config/effective` |
| F-21 | 配置草稿 + 校验 | BFF + root helper | `PUT/GET /api/ui/v1/config/draft`、`POST /api/ui/v1/config/validate` → helper `config.validate_content` |
| F-22 | 配置应用 / 回滚 / 重启 | root helper | `POST /config/apply`、`GET /config/revisions`、`POST /config/revisions/{rev}/rollback`、`POST /system/restart` → helper v2 |
| F-23 | 引擎安全 `check`（幂等重试建链） | probe 新增 | `POST /api/v1/engines/zeek/check` → `dispatch_->check_once()` |
| F-24 | 日志 SSE 流 | BFF | journald `--follow` |
| F-25 | stats 历史落库与保留策略 | BFF | 已提前到 P0（F-1D），本行仅留记录 |
| F-26 | probe 本地 API 鉴权（Bearer token） | probe 新增 | 现任何本机进程均可改规则 |

### P1 已接入（依赖 probe PR #58）

| 编号 | 功能点 | 归属 | 端点 | 状态 |
| --- | --- | --- | --- | --- |
| F-1H | 有效配置只读透传（脱敏由 probe 保证） | BFF 透传 | `GET /api/ui/v1/config` → `GET /api/v1/config/effective` | 已实现 |
| F-1I | 引擎安全 `check` 透传（同步 check_once） | BFF 透传 | `POST /api/ui/v1/engines/zeek/check` | 已实现 |
| F-1J | probe Bearer token 统一注入 | BFF | 所有 probe 调用（`MANGER_PROBE_TOKEN`） | 已实现 |
| F-1K | 三方版本清单（BFF/probe/helper；任一侧不可用仍 200） | BFF | `GET /api/ui/v1/version` | 已实现 |

> 2026-12-25：probe PR #58 交付 F-20/F-23/F-26；BFF 已接入上述三项。
> root helper v2（PR #87）交付配置写路径：`config.validate_content` / `config.apply` /
> `config.revisions` / `config.rollback` 已可用，`system.restart_probe` 仍受
> `HELPER_ALLOW_RESTART` 控制（默认关闭 → BFF 501 `helper_unsupported`）。

### P1 版本清单与脱敏 token 防护（W25）

- `GET /api/ui/v1/version`（会话必需，GET 免 CSRF）：并行取 probe `/api/v1/health`
  与 root helper 的 `version` 动作，回 `{bff{version,phase,contract},
  probe{reachable,version,contract,error},
  helper{available,version,probe_version,upgrade_enabled,error},
  connector{version:null,reason}}`。**任一侧失败都仍是 200**：probe 不可达 →
  `probe.reachable=false` + `probe.error.code=probe_unreachable`；helper 不在线/超时/
  helper 报错/非法帧 → `helper.available=false` + 对应 `error.code`。
  `probe_version` 只是 helper 跑 `probe --version` 的结果，查不到是 `null` 而不是降级。
  connector 的版本 probe/helper 都还没暴露，固定 `null` + `reason`。
- `GET /settings` 的 `capabilities` 新增 `version`（`available=true`）与 `upgrade`
  （`available=false`，`requires="release artifacts + helper upgrade.probe (T-41)"`），
  UI 不要渲染可点击的升级按钮。
- 脱敏 token（P1 #8 的后端部分）：probe `config/effective` 的 `api.token="<redacted>"`
  不能原样回存/校验/应用——`PUT /config/draft`、`POST /config/validate`、
  `POST /config/apply` 都回 `400 invalid_draft`，message 提示重新输入真 token 或删除该字段，
  且不落库、不调 helper。

### P1 操作审计日志（BFF 自足，已接入）

| 编号 | 功能点 | 归属 | 端点 | 状态 |
| --- | --- | --- | --- | --- |
| F-33 | 写操作审计（谁、何时、对什么、做了什么、结果） | BFF | 写入：中间件；查询：`GET /api/ui/v1/audit` | 已实现 |

口径（QA 可切片：`audit_events` 表 + `manger/app.py::audit_writes`）：

- **只记写方法**（`POST`/`PUT`/`PATCH`/`DELETE`）：`GET /logs`、SSE `GET /logs/stream`
  天然不在审计范围；`POST /auth/login`、`POST /auth/bootstrap`（含失败）明确记录。
- 字段白名单：`ts_ms`、`actor`、`method`、`path`（**不含 query**）、`status`、
  `client_ip`（复用 `routes/deps.py::client_ip`）、`result`、`action`。
  **不记**请求体、Cookie、CSRF token、Authorization；不存 `detail`，所以没有夹带正文的列。
  不复制 probe 规则真身：`path` 只是 BFF 路径名，规则内容仍在 probe 库里。
- `actor`：请求进入时已有会话 → 管理员用户名；否则 `anonymous`；登录/bootstrap 在本请求里
  才建立会话，成功时按刚认证成功的管理员记；logout 在删会话行之前取 actor。
- `result`：2xx/3xx → `ok`；401/403 → `denied`；其余 4xx → `failed`；5xx → `error`。
- 动作名（按 方法+路径 映射）：固定路径要求 **方法 + 路径全等**；`/rules/{id}`（只吃
  `[0-9]+`，与路由的 `rule_id: int` 对齐）与 `/config/revisions/{rev}/rollback`（只吃
  `[0-9a-f]{64}`，与路由的 revision 校验对齐）用受限正则 `fullmatch` 整段匹配。
  **其它一律不审计**，没有 `http.<method>` 兜底：

  | 方法 | 路径 | action |
  | --- | --- | --- |
  | POST | `/auth/login` | `auth.login` |
  | POST | `/auth/bootstrap` | `auth.bootstrap` |
  | POST | `/auth/logout` | `auth.logout` |
  | POST | `/rules` | `rules.create` |
  | PUT | `/rules/{id}` | `rules.update` |
  | DELETE | `/rules/{id}`、`POST /rules/delete` | `rules.delete` |
  | POST | `/rules/import` | `rules.import` |
  | PUT | `/config/draft` | `config.draft` |
  | POST | `/config/validate` | `config.validate` |
  | POST | `/config/apply` | `config.apply` |
  | POST | `/config/revisions/{rev}/rollback` | `config.rollback` |
  | POST | `/system/restart` | `system.restart` |
  | POST | `/settings/password` | `settings.password` |
  | POST | `/engines/zeek/check` | `engines.check` |

  未登记写路径**不落库**：`PUT /rules/7/extra`、`PUT /rules/foo`（非数字 id）、
  `POST /config/revisions/foo/rollback`（非 64 位小写 hex）、`POST /config/revisions/x`
  （缺 `/rollback`）、`POST /config/revisions/x/rollback/extra`、方法不对的 `DELETE /rules`
  等 400/404/405 都不写审计（否则本机进程可用 400/404/415 请求灌满 90 天表）。

- **写失败不影响原请求**：actor 解析与落库都有兜底，`append_audit` 抛错只记 `warning`，
  响应状态码与响应体保持原样（不能因为审计把 200 变 500、把 403 吞掉）。
- **保留期固定 90 天**（`store.AUDIT_RETENTION_S`，不做成配置项），由维护协程调用
  `purge_audit(now - 90d)`；`audit_events` 建 `ts_ms` 索引，查询按 `ts_ms` 倒序。
- 查询端点 `GET /api/ui/v1/audit`：session 必需（GET 免 CSRF），参数 `limit`（1..500，
  默认 100）、`since_ms`（0..2^63-1）、`action`（1..64 字符）、`result`（`ok|denied|failed|error`）、
  翻页游标 `before_ts_ms`+`before_id`（成对，逆向），非法回既有错误码
  `invalid_limit`/`invalid_since`/`invalid_argument`（不新增错误码）。
  响应 `{count, events:[{id, ts_ms, actor, method, path, status, result, action, client_ip}],
  has_more, next_cursor}`（`next_cursor` 为 `{ts_ms,id}` 或 `null`，`events` 形状不变）。
  `GET /settings` 的 `capabilities` 增加 `audit`（`available=true`，路径同上）。
- helper 侧的审计仍走 journald（`src/helper`），本表只覆盖 BFF 自己的写操作。

### P1 日志 SSE（BFF 自足，已接入）

| 编号 | 功能点 | 归属 | 端点 | 状态 |
| --- | --- | --- | --- | --- |
| F-24 | 日志 SSE 流（`journalctl --follow`，15s 心跳，断连即回收子进程） | BFF | `GET /api/ui/v1/logs/stream` | 已实现 |

参数与 `GET /logs` 完全同口径（`level`/`since`/`q`/`lines`），只是把「一次性读取」
换成「先回放 `lines` 行再尾随」。降级也同口径：journalctl 起不来时**在开始发送流之前**
返回 `503 logs_unavailable`；运行中非 0 退出、stdout 读错误（管道断开 / 单行超过
1 MiB 缓冲上限）、或 stdout 已 EOF 但等不到退出码（`EXIT_WAIT_S=2s` 超时）都发一条
`event: error`（`code="logs_unavailable"`，message 带错误原因 / `timeout`）再关闭，
不会假装流还在，也不会把读错误/未知退出当成 EOF 静默收流（QA S3）。

并发口径（QA S3）：整个 BFF 同时最多 `MANGER_LOG_STREAM_MAX` 条流（默认 4，校验
1..32），每条流对应一个 `journalctl --follow` 子进程；名额满时新请求直接
`429 too_many_streams`（message 含上限与当前活动数），**不**启动子进程，所以已登录
会话反复刷新日志页也不会把跟随进程堆起来。名额在启动失败/意外异常/流结束/客户端断开
时都会归还；`GET /settings` 的 `logs.stream_max` 与 `logs.active_streams` 是同一份口径
（配置上限 + 当前占用），UI 可据此决定是否还允许再开一条流。

会话生命周期（QA P2）：建流时的鉴权只管一次不够，流内还有两道闸门：

- **按心跳周期复查会话**（`SESSION_RECHECK_S = 60s`）：改口令会吊销全部会话，旧流
  最迟 60s 内发 `event: error`（`code="unauthenticated"`）并关闭，不再继续向已登出的
  浏览器推日志；会话查库失败按失效处理（fail-closed）。
- **最大生命周期**（`MAX_STREAM_LIFETIME_S = 30min`）：到期发 `event: error`
  （`code="stream_expired"`）再关闭，客户端重连即续看（`EventSource` 默认就会重连，
  未登录时重连拿到 `401`）。

### P1 配置写路径（root helper v2，BFF 已接入）

| 编号 | 功能点 | 归属 | 端点 | 状态 |
| --- | --- | --- | --- | --- |
| F-21 | 配置草稿 + 校验 | BFF + root helper | `PUT/GET /api/ui/v1/config/draft`、`POST /config/validate` | 已实现 |
| F-22 | 配置应用 / 回滚 / 重启 | root helper | `POST /config/apply`、`GET /config/revisions`、`POST /config/revisions/{rev}/rollback`、`POST /system/restart` | 已实现 |

BFF → root helper 的映射（白名单，无通配）：

| BFF | helper 动作 | 说明 |
| --- | --- | --- |
| `POST /config/validate` | `config.validate_content` | helper 写临时草稿跑 `probe --check-config`，随即删除 |
| `POST /config/apply` | `config.apply` | 校验 → 备份 → 原子替换；`expected_revision` 做乐观锁 |
| `GET /config/revisions` | `config.revisions` | 只列备份元数据，不返回正文 |
| `POST /config/revisions/{rev}/rollback` | `config.rollback` | 把备份当新内容再 apply 一次 |
| `POST /system/restart` | `system.restart_probe` | unit 固定 `probe.service`；开关关闭 → 501 |

约束：草稿正文上限 **48 KiB（UTF-8 字节）**——helper 的帧上限是 64 KiB，正文嵌进
JSON 字符串后还要算转义开销。BFF 只存规范化后的 `json.dumps(obj, indent=2, ensure_ascii=False)`，
`revision = sha256(规范化文本)`，同内容幂等。应用成功后保留草稿（便于再校验/回滚展示）。

helper 侧还有一道 `max_content_bytes` 闸门（由 helper 的帧上限推导，可被
`HELPER_MAX_FRAME_BYTES` 调到**小于 1 MiB**）：默认 64 KiB 帧下它仍远大于 48 KiB，
所以 BFF 放行的正文一定能过；若运维把 helper 帧上限压到 48 KiB 以下，helper 回
`invalid_content`，BFF 映射成 `400 invalid_draft`（不截断、不落盘）。

## P2（诊断与运维，前置依赖未完成前不做）

| 编号 | 功能点 | 归属 | 依赖 |
| --- | --- | --- | --- |
| F-30 | 限时限额 pcap 诊断会话与导出 | probe 新增 | 放 M4 性能基线之后，避免干扰 500M/1G 验证 |
| F-31 | 版本查询与升级 | root helper | artifact 校验 + 替换 + 重启（骨架：`version` 已实现，`upgrade.probe` 501 + DESIGN §14） |
| F-32 | 单规则命中统计 | probe 新增 | stats 只有聚合计数 |
| F-33 | 操作审计日志 | BFF + helper | 谁在什么时候改了什么规则/配置（BFF 侧已实现，见「P1 操作审计日志」；helper 侧仍走 journald） |
| F-34 | 多管理员 / RBAC | BFF | 单管理员够用时不做 |

## UI 消费约定（前端协作）

- 契约来源：`GET /api/ui/v1/openapi.json`；错误处理只依赖
  `{"error":{"code","message","detail?"}}`，不要按 HTTP 状态码猜语义。
- 鉴权：`POST /auth/login` 拿 Cookie + `csrf_token`；所有写请求带 `X-CSRF-Token`，
  请求体必须是 `application/json`（否则 415）；`Content-Length` 非 `0` 或
  `Transfer-Encoding: chunked` 都算「有正文」，chunked 写请求同样必须带 JSON 头。
- 离线态：探针不可达时 `GET /overview` 仍是 200，`probe.available=false`、
  `probe.error.code` 为 `probe_unreachable` / `probe_timeout` / `probe_invalid_response`
  （后者= probe 回了 200 但正文被截断、content-type 不是 JSON（如反代/门户的 HTML
  错误页）、**不是合法 JSON**、或**不是 JSON 对象**（数组/标量）：**不可信**，不是
  「数据为空」；透传端点遇到同样情况回 502，不把 HTML 当 `data` 交给 UI）。
  UI **保留上次成功数据**，
  打「离线/过期标记」（不清空页面、不跳错误页）；恢复后下一次轮询自动回在线。
  同一条规则适用于 `/version`：probe/helper 任一侧掉线仍 200，按 `probe.reachable`
  与 `helper.available` 显示降级，不要把整个页面当错误页。
- 增量轮询：把上次响应的 `generated_at_ms` 作为 `since_ms`；返回 `cached=true` 时
  直接复用上次渲染，不要用新的时间戳覆盖基准。
- 历史图：`GET /stats/history?window=15m` 的 `source` 指出数据来自 `sqlite` 还是
  `memory`；`count` 是**返回条数**，`sampled=true` 时 `stride=ceil(n/5000)` 表示这是窗口内
  `n` 条样本的等距子集（含首尾），UI 要画「抽样」标记；`limit`/`window` 不得当作分页游标。
- 日志：`limit` 是过滤前的抓取上限，带 `q` 时返回条数可以更少；
  `limit` 也有上限（默认 500）。
- 设置页：只按 `capabilities` 渲染；`available=false` 的项显示 `requires` 文案，
  不渲染可点击按钮。`view_config` 恒可用；`edit_config`/`apply_config`/`restart_probe`
  是**动态**的：先看 `MANGER_HELPER_SOCKET` 是否挂着 socket，再调 helper 的 `version`
  （短超时 2s）取 `apply_enabled`/`restart_enabled`。helper 不在线/不应答时三项都是
  `available=false` + `requires` 指向 `MANGER_HELPER_SOCKET`；在线时
  `available=apply_enabled`（edit/apply）或 `restart_enabled`（restart），`requires`
  分别是 `HELPER_ALLOW_CONFIG_APPLY` / `HELPER_ALLOW_RESTART`（开关关闭时就是让运维
  去打开的那一行）。旧 helper 没有这两个字段时回退到「socket 在即可用」，`requires`
  仍写明开关名。`/settings` 永远 200：helper 卡死只会让这三项降级，不会拖住整页
  （探测超时 `min(2s, MANGER_HELPER_TIMEOUT_S)`）。端点层面的 helper 掉线仍是
  `503 helper_unavailable`，由 UI 提示。
- 配置页（第六个闭环）：
  - 草稿正文上限 48 KiB（UTF-8 字节）；超限/非 JSON/非对象 → `400 invalid_draft`。
  - 校验失败是 **200 + `valid=false`**（probe 的 `--check-config` 退出 2）；只有 helper
    报 `config_invalid` 才是 `422`，stderr 尾部在 `error.detail.stderr_tail`。
  - `POST /config/apply` 与 `rollback` 必须显式传 `restart: bool`；`expected_revision`
    用 `GET /config/revisions` 的 `active`（空串会被 BFF 省略，表示无基线）。
    省略是刻意的：helper 新语义把空串当「目标不存在」，老版本当非法 revision（400），
    只有「省略字段」两代都接受（详见 `ACCEPTANCE.md` AC-84）。
  - `502 helper_error` 且 `error.detail.applied=true` 表示**配置已落盘、仅重启失败**，
    不要提示“未写入”；`501 helper_unsupported` 表示 helper 的 apply/restart 开关关闭。

## 规则导入 / 导出口径（W28 QA + W31 QA S1 + W36 QA S3）

- `GET /rules` 的五个过滤参数（`id/src_ip/dst_ip/dst_port/proto`）用 FastAPI `Query`
  显式声明：它们出现在 OpenAPI 的 `parameters` 里（全部可选、类型 `string|null`），生成
  的前端类型不再是 `never`。过滤/透传语义不变：未声明的键丢弃、空串不转发，值原样
  交给 probe（端口/协议合法性由 probe 判并透传 400）。

- `GET /rules` 与 `GET /rules/export` 都要求 probe 的 `rules` 是**数组**：不是数组
  （对象/字符串/null/缺字段）一律 `502 probe_invalid_response`，
  `error.detail={"upstream_field":"rules","expected":"list"}`。导出不再用 `count=0`
  兜底——那会让用户以为规则被清空了。
- 导出文件里的每条规则带 `id/created_at/updated_at`。`POST /rules/import` 把这三个当
  **只读字段**：接受但剥离，**不**发给 probe（probe 的 `parse_rule_input` 只认
  `src_ip/dst_ip/dst_port/proto`，多一个键就 400 unknown field）。因此「导出 → 导入」
  可以原样回灌（整个导出文件直接当导入体也行，顶层 `schema/exported_at/count` 被忽略）：
  正式导入 `created` = 文件条数，probe 每个写请求只有四字段。
- 只读字段是**唯一**的豁免；其它未知字段仍然 `400 invalid_import`，`detail.unknown`
  只列真正的入侵字段（不含 `id/created_at/updated_at`）。
- `POST /rules/import` 的 `dry_run=true` **只**跑 BFF 的形状校验（字段白名单/`dst_port`
  类型），不调 probe：响应带 `validation="shape_only"`，逐条 `{"index","ok","shape_ok"}`。
  `ok` 保持原义以兼容现有 UI，但它**不**代表 probe 的语义校验会放行（`proto` 白名单等
  只有真导入时由 probe 判定）。真导入响应不带 `validation`/`shape_ok`。
- `id` 不回写：导入永远是**新建**规则（probe 分配新 id），不按导出文件里的旧 id 覆盖。

## 与 probe 主线的顺序关系

1. nDPI M1 已完成并合并；BFF P0 并行（互不阻塞，P0 零 probe 改动）。
2. P1 的 probe 小改动（`config/effective`、`--check-config`、`engines/check`、本地 token）独立插入。
3. M1（Zeek 内 nDPI）已合并（PR #54，`abccd0d`）；nDPI 插件状态（是否加载 / API 版本 / 健康）
   已确认由 probe 在 M2/M3 并入 `/health` 或 `/engines`，UI 直接展示，BFF 不加端点。
4. M4 之后再做 pcap 诊断与升级相关 UI。

## 端点到 probe 的映射（白名单）

| BFF | probe | 说明 |
| --- | --- | --- |
| `GET /api/ui/v1/stats` | `GET /api/v1/stats` | 原样透传 |
| `GET /api/ui/v1/engines` | `GET /api/v1/engines` | 原样透传 |
| `GET /api/ui/v1/rules` | `GET /api/v1/filters` | 只透传 `id/src_ip/dst_ip/dst_port/proto` |
| `POST /api/ui/v1/rules` | `POST /api/v1/filters` | 201 透传 |
| `GET/PUT/DELETE /api/ui/v1/rules/{id}` | `/api/v1/filters/{id}` | 语义一致 |
| `POST /api/ui/v1/rules/delete` | `POST /api/v1/filters/delete` | 本地先校验 ids |
| `GET /api/ui/v1/rules/export` | `GET /api/v1/filters` | 全量包装 |
| `POST /api/ui/v1/rules/import` | `POST /api/v1/filters` × N | 逐条，返回每条结果；剥离只读字段 `id/created_at/updated_at`，下发只有四字段 |
| `GET /api/ui/v1/overview` | health + engines + stats | 聚合 |
| `GET /api/ui/v1/version` | `GET /api/v1/health` + helper `version` 动作 | 并行取，任一侧失败仍 200 |
| `GET /api/ui/v1/config` | `GET /api/v1/config/effective` | 只读透传（脱敏） |
| `POST /api/ui/v1/engines/zeek/check` | `POST /api/v1/engines/zeek/check` | 同步 check_once |

不允许任何形式的通用反向代理：路径与方法必须逐个登记。

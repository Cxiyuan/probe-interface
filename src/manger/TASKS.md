# probe-ui 任务清单

状态图例：`[x]` 已完成并进仓 / `[ ]` 待做 / `[~]` 需外部配合（probe 侧或 root helper）。

纪律：本地只写代码；构建、测试、镜像产出全部由 GitHub Actions 执行
（`gh run list` / `gh run view --log-failed` 只读查看）。本地不执行
`pip install`、`pytest`、`ruff`、`mypy`、`python -m manger`。

## T.0 决策记录

- [x] T-00 后端语言定为 Python（owner 决定），落 `src/manger`，不新增仓库。
- [x] T-01 架构定为独立非 root BFF + 反向调用 probe `127.0.0.1:8787`；
      不把 UI 后端做进 probe 的 `api` 模块，避免与 nDPI M1–M4 耦合。
- [x] T-02 P0 零 probe 改动；probe 侧最小改动排到 P1。
- [x] T-03 规则写只走 probe HTTP API，BFF 不碰 `/xbits/data/filters.db`。
- [x] T-04 特权动作（配置应用/重启/升级）留给 P1 的 root helper，BFF 不持 root。
- [x] T-05 会话库维持「每请求短连接 + WAL + busy_timeout」；不做长连接。单管理员本机
      UI 的并发量很小，短连接天然线程安全；维护改由后台协程每 60s 扫一次。
- [x] T-06 `GET /overview?since_ms=` 的语义：`since_ms` 传 UI 上次 `generated_at_ms`；
      若上次之后没有新采样且聚合缓存未超两个采样周期，直接回缓存（`cached=true`、不敲 probe）；
      否则重新采集。口径见 AC-54。
- [x] T-07 stats 采样落库保留期默认 86400s（`MANGER_SAMPLE_PERSIST_RETENTION_S`，上限 7d），
      内存环形缓冲仍按 `sample_retention_s` 保留 1h，历史查询窗口按落库保留期夹取。
- [x] T-08 `MANGER_TRUST_PROXY` 默认关闭；只有本机反向代理确实重写 `X-Forwarded-For` 时才打开，
      否则任何人可伪造来源 IP 绕过登录限速。
- [x] T-09 写请求统一要求 `application/json` 且 `Origin`（若存在）必须在回环白名单内；
      错误码新增 `unsupported_media_type`（415）与 `origin_not_allowed`（403）。
- [x] T-0A 配置草稿正文上限定 **48 KiB（UTF-8 字节）**：helper 的帧上限是 64 KiB，
      正文作为 JSON 字符串还要算转义开销，BFF 留 16 KiB 余量；`PUT /config/draft` 与
      `POST /config/validate` 都在同一口径上拒绝（`400 invalid_draft`，message 写清字节数）。
- [x] T-0B helper 错误码映射冻结：`unsupported`→501 `helper_unsupported`、
      `invalid_params`→400 `invalid_argument`（detail 保留 helper code/message）、
      `invalid_content`→400 `invalid_draft`、`config_invalid`→422 `config_invalid`
      （detail.stderr_tail = helper message）、`revision_conflict`→409 `revision_conflict`、
      `apply_busy`→409 `helper_error`（detail.helper_code 保留原码）、其它→502 `helper_error`。
- [x] T-0C apply/rollback 的 `502 upstream_failed` 只在 helper message 以
      `config applied as revision ` 开头时标 `detail.applied=true`（已落盘、仅重启失败），
      写路径其它 502 不谎报已应用；helper 的 `restart` 只认 JSON bool。

## T.1 P0 骨架（本期）

- [x] T-10 `src/manger` 目录骨架、`pyproject.toml`、`requirements*.txt`。
- [x] T-11 `settings.py`：环境变量解析 + 回环校验 + `--check` 可用的纯校验路径。
- [x] T-12 `errors.py`：统一错误封套 `{"error":{"code","message"}}`。
- [x] T-13 `security.py`：scrypt 口令哈希（stdlib）、token、登录失败滑窗限速。
- [x] T-14 `store.py`：会话表、meta 表、`stats_samples`（P0 建表不写）。
- [x] T-15 `probe_client.py`：白名单调用 + 超时/不可达映射（504/502）。
- [x] T-16 `sampler.py`：5s 采样环形缓冲 + 历史窗口查询。
- [x] T-17 `journal.py`：`journalctl --output=json` 读取、级别过滤、不可用降级。
- [x] T-18 `sysinfo.py`：`systemctl show` 与 `/proc/<pid>/stat` 只读解析。
- [x] T-19 `app.py`：lifespan、Host 头中间件、异常处理器、路由挂载。
- [x] T-1A 路由：auth / overview / rules / logs / system / healthz。
- [x] T-1B `__main__.py`：`--check` 与 uvicorn 启动。
- [x] T-1C 测试套件（auth / rules / overview / logs / system / sampler / settings / contract）。
- [x] T-1D `.github/workflows/manger.yml`：ruff + mypy + compileall + `--check` 冒烟 + pytest 覆盖率 + 特权调用扫描 + 路径卫生。
- [x] T-1E `deploy/probe-ui.service` 与 `deploy/env.example`。
- [x] T-1F `manger` workflow 全绿：93 个测试、总覆盖率 87.67%、ruff/mypy/冒烟全过
      （run 51591051323，2026-12-24）。首个红→绿循环修了 6 处：特权扫描误报、
      stdlib 类型下标化、B009/UP041、forward 返回类型、**POST /rules 漏 CSRF**、
      限速口径与空桶回收。
- [x] T-1G 打开 PR #55，`ci`（C++）与 `manger` 两个 workflow 全绿。
- [x] T-1H 设置闭环后端：`GET /settings`（只读参数 + 能力矩阵）、
      `POST /settings/password`（改口令 + 全量吊销旧会话）。

## T.2 P0 加固（本期已全部完成，接口只增不改）

- [x] T-20 后台维护协程（`manger.app.maintenance_loop`，60s 一次）：清理过期会话、
      超保留期采样、过期登录失败记录，并回收限速桶。会话连接模型保持短连接（T-05）。
- [x] T-21 `GET /logs?q=` 纯子串过滤（大小写不敏感，1..128 字符，不用 PCRE）。
      过滤在读取后做，所以 `limit` 是过滤前的抓取上限。
- [x] T-22 `GET /overview?since_ms=` 增量轮询：命中缓存时不调用 probe，返回 `cached=true`；
      负值 → `400 invalid_since`。
- [x] T-23 采样落 `stats_samples`（每 5s 一行 JSON），24h 保留；`GET /stats/history` 优先读库，
      库不可用/无数据回退内存，响应含 `source`（`sqlite` / `memory`）与 `retention_s`。
- [x] T-24 登录/改口令失败记录落 `login_failures`，重启后仍在滑窗内的失败继续生效；
      登录成功或改口令验证通过会同时清掉内存桶与库记录。
- [x] T-25 `ProbeClient` 并发上限（默认 4，`MANGER_PROBE_MAX_CONCURRENCY`）+ 响应体上限
      （`MANGER_MAX_UPSTREAM_BODY`；超出被截断，或声明 JSON 却解析不出 →
      `502 probe_invalid_response`，W28 QA 改为不再降级成 `raw`；W31 把**非 JSON
      content-type** 也纳入同一口径，全部 fail-closed，见 AC-98）；白名单改为逐条
      `(method, path)` 登记并拒绝 `..`、`//`、`?`、`#`、`%`。
- [x] T-26 覆盖率：新增 probe 客户端、持久化、维护、写请求门禁用例；
      146 个测试、总覆盖率 89.77%（门禁 65%），run 51606170874。

## T.3 P1（需 probe 或 root helper 配合）

> 归属声明（2026-12-24 由「探针开发」会话确认）：T-30..T-33 是 **probe 数据面的 C++ 改动**，
> 由「探针开发」会话实现；本分支（Python BFF）只在这些端点就绪后调用，
> 不改 `src/framework`、`src/modules`。
>
> 已确认的排期：1) `config/effective` 与 2) `--check-config` 插在 M1–M2 之间；
> 3) `engines/zeek/check` 跟 M3 前后；4) 本地 Bearer token 独立、随时可插。当前 M1 不做。

- [x] T-30 probe 新增 `GET /api/v1/config/effective`（脱敏）——探针开发会话，PR #58（19ac98f）已交付并经 QA 复核。
- [x] T-31 probe 新增 `probe --check-config <path>`——探针开发会话，PR #58。
- [x] T-32 probe 新增 `POST /api/v1/engines/zeek/check`——探针开发会话，PR #58。
- [x] T-33 probe 本地 API 加 Bearer token 鉴权——探针开发会话，PR #58；BFF 侧 `MANGER_PROBE_TOKEN`
      已对所有 probe 调用注入 `Authorization: Bearer`（`ProbeClient(token=...)`）。
- [x] T-34 root helper 骨架：`/run/probe-helper.sock`、`root:probe-ui 0660`、`SO_PEERCRED` 校验、固定动作白名单。
      `src/helper/`（PR #83）。本期只有 `ping`、`config.validate`、`system.restart_probe`
      （需 `HELPER_ALLOW_RESTART=1`，默认关闭）可用；`config.apply` 返回 `unsupported`（501），
      原子替换/备份/revision 协议见 `src/helper/DESIGN.md` §7，BFF 侧接入在 T-36..T-38。
      （后续：helper v2，PR #87 已交付 `config.validate_content`、`config.apply`、
      `config.revisions`、`config.rollback`，对应的 BFF 接入见 T-36/T-37/T-38。）
- [x] T-35 BFF `GET /config`：只读透传 probe `config/effective`；T-36 把路由从 overview
      移到 `routes/config.py`（契约不变、避免重复注册）。
- [x] T-36 配置草稿与校验（`routes/config.py`）：`PUT /config/draft` 规范化
      `json.dumps(obj, indent=2, ensure_ascii=False)` 后存 SQLite（schema v3 `config_drafts`，
      `revision = sha256(正文)`，同内容幂等，保留最新 20 份）；`GET /config/draft` 取最新；
      `POST /config/validate` 支持 `content` 或 `revision`（恰一），经 helper
      `config.validate_content` 跑 `probe --check-config`，返回
      `{revision,valid,exit_code,stderr_tail}`（`valid=false` 仍是 200）。
- [x] T-37 应用/列表/回滚：`POST /config/apply` 从草稿表取正文，传
      `expected_revision`/`restart` 给 helper `config.apply`，响应加 `draft_revision`，
      应用成功后保留草稿；`GET /config/revisions` 透传；
      `POST /config/revisions/{rev}/rollback` 先校验 64 位小写 hex（否则 400）再透传。
- [x] T-38 `POST /system/restart`：经 helper `system.restart_probe`；开关关闭时
      helper 回 `unsupported` → BFF 501 `helper_unsupported`。
- [x] T-39 BFF `POST /engines/zeek/check` 透传给 probe（CSRF 校验，同步返回 check_once 结果）。
- [x] T-3B 配置草稿的前置校验一律来自 probe（经 helper `config.validate_content`），
      BFF 只做 JSON 对象/字节上限形态检查，不复刻配置 schema。
- [x] T-3C `helper_client.py`：asyncio Unix socket 客户端，连接超时 2s、整请求超时
      `MANGER_HELPER_TIMEOUT_S`（默认 10s）、响应帧上限 1 MiB；连接失败→
      `HelperUnavailable`、超时→`HelperTimeout`、`ok:false`→`HelperError(code,message,status)`、
      帧异常→`HelperProtocolError`。socket 不存在不阻止 BFF 启动（只影响写端点）。
- [x] T-3D 测试：`asyncio.start_unix_server` 假 helper（可按 action 返回成功/错误/延迟/
      断连/非法帧），覆盖全部新端点、CSRF、草稿幂等与保留 20、503/504/501/409/422/400、
      rollback revision 格式与 `detail.applied` 语义。
- [x] T-3E 能力矩阵：`view_config/edit_config/apply_config/restart_probe` 均
      `available=true` 并给出 BFF 路径（helper 不在线由端点 503 表达）。
- [x] T-3F CI 取证：`manger` workflow 全绿（`ruff` / `mypy` / `compileall` / `--check`
      冒烟 / `pytest`），265 个测试、总覆盖率 91.40%；新代码 `routes/config.py` 100%、
      `helper_client.py` 95%、`store.py` 98%。run 51751891031（push）/ 51751896658（PR）。
- [x] T-3A BFF `GET /logs/stream`（SSE，journald `--follow`）：新
      `manger/journal_stream.py`（asyncio 子进程 + 行队列 + 15s 心跳 + terminate→2s→kill
      收尾）+ `routes/logs.py::logs_stream`；参数校验与 `/logs` 共用
      `parse_filters`（`level`/`since`/`q`/`lines`），记录解析与严重度判定共用
      `journal.parse_record_line` / `entry_matches_level`；journalctl 起不来在开始流之前
      503，运行中非 0 退出补 `event: error`，客户端断开按 `request.is_disconnected()`
      收尾。`capabilities` 增加 `logs_stream`。AC-85/AC-86。
      291 个测试、总覆盖率 93%（`journal_stream.py` 94%、`routes/logs.py` 100%），
      run 51765843532（push）/ 51765848596（PR），head `4d47c3a`，PR #92。
- [x] T-69（W7 加固，PR #88 追加）：
      1. 静态入口先归一化路径再判 API 前缀（`manger/static_ui.py::is_api_path`）：
         `/API/x`、`/./api/x`、`//api/x` 以前会落进 SPA 返回 `index.html`，现在一律
         JSON 404；全小写 `/api/**`、307/405、普通 SPA 路径行为不变（AC-83）。
      2. 配置路由与 helper 新语义对齐：`expected_revision=""` 只省略不送空串（新 helper
         当「目标不存在」、老版本回 400，仅「省略」两代都接受）；恰好 48 KiB 正文仍能
         过 helper 的帧/内容上限，helper `max_content_bytes` < 1 MiB 时的 `invalid_content`
         映射成 `400 invalid_draft`（AC-84）。不改端点/字段/错误码。
      272 个测试、总覆盖率 91%（`static_ui.py` / `routes/config.py` 均 100%），
      run 51755525764（push）/ 51755533034（PR），head `4bcb6c0`。
- [x] T-70（W12 QA S2 修复，AC-87..AC-89）：不改端点/字段，只修错误码与请求门：
      1. `_HELPER_ERROR_MAP` 登记 `upstream_timeout → (504, helper_timeout)`：helper 的
         子进程超时（probe `--check-config` / `systemctl` 太慢）以前落到默认 502，UI 会
         把可重试的「上游慢」当成 helper 故障。
      2. 正文的 UTF-8 编码统一走 `routes/config.py::_content_bytes`：孤立代理项
         （`"\ud800"`，含 `\ud800` 转义被 `json.loads` 解出后 `ensure_ascii=False` 写回）
         以前在 `check_content_size` / `normalize_draft` 抛 `UnicodeEncodeError` 变成 500，
         现在统一 `400 invalid_draft`，且不落盘、不调 helper。
      3. 写请求 JSON 门改看 `manger/app.py::request_has_body`：
         `Content-Length` 非 `0` **或** `Transfer-Encoding` 含 `chunked` 都要求
         `application/json`，堵住「chunked + text/plain」绕过 415 的口子。
      本轮范围外（已记入 PR 说明）：BFF 全量 `response_model`、真实 BFF UI e2e、
      SSE 并发上限。
      300 个测试、总覆盖率 93.12%（`routes/config.py` 仍 100%，新增
      `request_has_body` 的全部分支被覆盖，`manger/app.py` 与改动前同为 91%），
      run 51776717528（push）/ 51777147311（PR），head `6885a3a`，PR #98。
- [x] T-71（W14，AC-90）：给 QA 点名的关键端点补 `response_model`，新建
      `manger/schemas.py`（14 个模型）并挂到 11 个操作上：
      1. 会话：`SessionResponse`（`authenticated/username/csrf_token/expires_at/phase`，
         logout 与匿名态没值的字段是 null 而不是缺失）挂到 `POST /auth/login`、
         `POST /auth/bootstrap`、`POST /auth/logout`、`GET /auth/session`。
      2. 概览：`OverviewResponse` + `BffInfo`/`ProbeOverview`/`SystemOverview`
         （`SystemUnit`/`SystemProcess`）/`SamplerOverview`，顶层与一层嵌套都是具名模型；
         `probe.health/engines/stats` 保持 `dict[str, Any] | None`（探针契约不复制）。
      3. 配置：`DraftResponse`（GET/PUT `/config/draft`）、`ValidateResponse`、
         `ApplyResponse`（含 `draft_revision`）、`RevisionsResponse`（`RevisionEntry`）、
         `RollbackResponse`（含 `rolled_back_from`）；`GET /config` 是 probe 透传，不建模。
      字段集合与现行响应逐字段一致，所以响应体不变（FastAPI 按模型过滤，漏字段由
      既有响应测试抓到）。新增 `tests/test_openapi_models.py`（5 条）解析 `app.openapi()`，
      断言 2xx 是 `$ref` → `components.schemas`、`properties` 非空、不是整段
      `additionalProperties`，并锁模型名（UI 生成类型依赖）。
      本轮不做全量 31 个操作建模，也不碰 rules/logs/settings/system 与 `ui/`。
      305 个测试、总覆盖率 93.39%（新增 `manger/schemas.py` 100%、
      `tests/test_openapi_models.py` 5 条），ruff/mypy/compileall/`--check` 冒烟全过，
      run 51784257325（push）/ 51784262221（PR），head `c7f2a3a`，PR #101。

- [x] T-72（W15 SSE 并发上限，AC-91）：给 `GET /logs/stream` 加全局并发名额：
      1. `Settings.log_stream_max`（`MANGER_LOG_STREAM_MAX`，默认 4，校验 1..32），
         `python -m manger --check` 新增 `logs.stream_max` 回显。
      2. `AppState.log_stream_semaphore`（`create_app` 按上限创建）+ `log_streams_active`
         计数（单事件循环内不加锁，只做观测）。
      3. 路由在启动 journalctl **之前**非阻塞取名额：`locked()` 为假时 `acquire()` 走
         CPython 快路径（只做 `_value -= 1`，不让出事件循环），所以「检查 + 获取」在单
         事件循环里是原子的；取不到就 `429 too_many_streams`（message 含 `max`/`active`），
         且不启动子进程。503（journalctl 缺失）、启动时意外异常/取消、流正常结束、
         客户端断开都归还名额；`release_stream_slot` 是唯一幂等点（计数归零后 no-op），
         「启动失败」与「生成器 finally」互斥，每个名额恰好归还一次。
      4. `GET /settings` 的 `logs` 段新增 `stream_max`、`active_streams`，原有字段不动。
      并发用例做法：上限设 1 的 app + 注入「阻塞的启动点」（`await asyncio.sleep` 轮询
      `threading.Event`）：第一个 `GET /logs/stream` 在后台线程停在启动点（名额已占、
      响应未返回），主线程发第二个请求断言 429 且启动点只被调用 1 次；放行并 join 后
      再请求 200，`active_streams` 回到 0。
      306 个测试（本轮 +6）、总覆盖率 93.21%（`routes/logs.py` 78 行为 100%），
      run 51784910053（push）/ 51784915791（PR），head `6ff34a7`，PR #102。
- [x] T-73（W17，AC-92）：把 BFF **自有响应**全部补 `response_model`（在 T-71 的
      `manger/schemas.py` 续写，模型 14 → 38 个），rules/logs/history/system/settings/
      restart/healthz 共 14 个操作不再整段自由 dict：
      1. 规则：`Rule`（`dst_port` 保留「数字或 `"any"`」联合类型）+ `RuleResponse`
         封套（`POST /rules` 仍是 201）+ `RulesResponse`、`ExportDocument`（`schema` 键用
         `Field(alias="schema")`，避开 `BaseModel.schema` 撞名）、`DeleteResult`
         （`{deleted}`），以及导入的 `ImportResult`/`ImportItemResult`/`ImportItemError`；
         导入路由用 `response_model_exclude_none=True`，试运行（只有 `count`）与真导入
         （`created`/`failed`）共用一个模型而响应体逐字段不变。
      2. 日志：`LogEntry`/`LogsResponse` 挂 `GET /logs`；`GET /logs/stream` 是 SSE，
         保持只有 `text/event-stream` 的声明，不挂 JSON 模型。
      3. 历史：`StatsSample`（逐字段镜像 `sampler.StatsSample.to_dict()`）/
         `HistoryResponse` 挂 `GET /stats/history`。
      4. 系统：`SystemState` + `SystemBffInfo`/`SystemProbeInfo`（`unit`/`process` 复用
         `SystemUnit`/`SystemProcess`，可为 null 但仍是具名模型）挂 `GET /system`；
         `GET /healthz` 用 `HealthzResponse`。
      5. 设置：`SettingsResponse` + `SettingsBff`/`SettingsProbe`/`SettingsSecurity`/
         `SettingsSampler`/`SettingsLogs` 与具名 `Capability` 列表挂 `GET /settings`。
      6. 配置：`POST /system/restart` 的 helper 结果用 `RestartResponse`
         （`unit`/`exit_code`/`stderr_tail`）；已有 config 模型不动。
      探针透传端点（`GET /stats`、`/engines`、`/config`）**故意不建模**：深层结构由
      probe 的 HTTP 契约定义，BFF 不复制影子 schema。
      新增 `tests/test_openapi_models_more.py`（10 条）解析 `app.openapi()`：逐端点锁
      模型名与必填字段、锁嵌套（settings 六段/capabilities、system 的 bff/probe/unit/
      process、logs entries、history samples、import 逐条结果与错误）、断言 SSE 只有
      `text/event-stream`，并反向断言三个透传端点仍是自由 dict。
      321 个测试（本轮 +10，基线 311）、总覆盖率 93.87%（2463 行 / 151 未覆盖，
      `--cov` 显示 94%；`manger/schemas.py` 233 行仍 100%，`routes/system.py` 21 行
      100%），ruff/mypy/compileall/`--check` 冒烟全过，
      run 51806111981（push）/ 51806153437（PR），head `203e705`，PR #105。

## T.6 探针侧状态（外部依赖，不在本分支实现）

- [x] M1（Zeek 内 nDPI 集成）已完成并合并：PR #54 → merge `abccd0d`；
      `conn.log` 输出 `ndpi_master/app/category/confidence/guessed` 五列，
      TLS 1.2/1.3、HTTP、DNS 的 pcap 回归通过。合并前后 CI 全绿。
- [ ] nDPI 插件状态（是否加载、nDPI API 版本、插件健康）由 probe 在 **M2/M3**
      并入 `/api/v1/health` 或 `/api/v1/engines`；届时 BFF 直接在概览/引擎页展示，
      无需新增 BFF 端点。
- [ ] 真实 zeek 消费链路的端到端验证（probe 侧 M3 计划内）。

## T.4 P2

- [ ] T-40 限时/限额 pcap 诊断会话（先由 probe 实现，BFF 只暴露状态与下载）。
- [x] T-41 版本清单与升级骨架（PR #106）：`version` 只读动作（helper/probe 版本、
      socket、动作表、upgrade_enabled）；`upgrade.probe` 本期 501，但参数/路径/hash/size
      校验与 DESIGN §14 协议已固定（staged artifact、sha256、原子替换、备份、可选 restart、
      不下载）。真实替换/签名/回滚待发布产物与验收机。
      302 tests / 92.05%（helper CI run 51808764827）。
- [x] T-45（W25）BFF 对接 contract-v1.5.0（T-41 的 BFF 侧；只改 `src/manger/**`）：
      1. 测试契约升级：`tests/conftest.py` 的 health fixture 改为 `contract-v1.5.0`，补
         `business` 与 `modules{capture,flow,spool,zeek,suricata,connector,kafka}` 的最小
         真实形状（字段名照契约，计数为 0），`STATS_PAYLOAD` 补 `business/connector/kafka`；
         `test_overview.py` 断言 overview 逐键透传 `health.business`/`health.modules`；
         `LEGACY_HEALTH_PAYLOAD` 覆盖只有 v1.4.0 字段的旧 probe 兼容路径（不补字段、不 500）。
         BFF **不建模** health.modules 的内部字段，避免复制 probe 契约。
      2. 版本清单：`helper_client.ACTIONS` 加 `version` 与 `HelperClient.version()`；新端点
         `GET /api/ui/v1/version`（session 必需，GET 免 CSRF）并行取 probe `/health` 与
         helper `version`，任一侧失败都 200（`probe.reachable`/`helper.available` + `error`），
         connector 固定 `null` + reason；具名模型 `VersionResponse`（嵌套 `VersionBff`/
         `VersionProbe`/`VersionHelper`/`VersionConnector`）；`capabilities` 加 `version`
         （available=true）与 `upgrade`（available=false，requires "release artifacts +
         helper upgrade.probe (T-41)"）；契约操作数 32→33。
      3. 脱敏 token 防护（P1 #8 的后端部分）：`PUT /config/draft`、`POST /config/validate`
         （content 或 revision）、`POST /config/apply`（草稿）解析 JSON，发现
         `api.token == "<redacted>"` 即回 `400 invalid_draft`（message 提示重新输入真 token
         或删除该字段），不落库、不调 helper；其它 token 不受影响。
      4. 文档口径：AC-36/AC-82 的操作数改为实计 33，新增 AC-94（version 端点/降级）、
         AC-95（redacted token 拒绝）与 AC-96（v1.5.0 health 透传）；UI.md 改「六个闭环」，
         FEATURES/UI.md 的离线行为统一为「保留上次成功数据 + 离线/过期标记」。
      **阶段标签待管理端统一升级**：`PHASE` 仍为 `P0`（跨 UI 断言 `bff.phase == "P0"`
      未同批修改，本 PR 不动 `ui/`）。
      413 passed / 94.30%（基线 389 @ `05b7ccc`，本轮 +24：`tests/test_version.py` 13、
      config 路由 +8（含 3 个非对象/非 JSON 参数化 case）、`test_helper_client` +1、
      `test_contract` +1、`test_overview` +1），`routes/config.py` 与 `manger/schemas.py`
      回到 100%、`routes/system.py` 97%；ruff/mypy/compileall/`--check` 全过，
      run 51908900555（push）/ 51908906661（PR），head `ca31e25`，PR #122。
      `ui` workflow：`ui-ci`/`ui-real-bff` 绿，`openapi-contract` 因新增 `/version`
      已知红（本 PR 不改 `ui/`，`schema.d.ts` 由下一个 UI PR 同批
      `npm run sync:openapi` 同步；与 W24 的漂移处理方式一致）。
- [x] T-46（W28 BFF QA 第四轮，PR #126）BFF QA P1 4 项 + 关键 P2/P3 5 项；只改
      `src/manger/**`（`ui/`、helper、probe 未动），基于 `main ffcfcc0`：
      1. 历史窗口不再 `LIMIT 5000` 静默截断：`n > 5000` 时 `stride = ceil(n/5000)`
         等距降采样（第 0 条 + 每 stride 条 + **恒保留末条**），响应新增
         `sampled`/`stride`（`count` 仍是返回条数）；`store.count_samples_since()` 给真实
         条数、`store.list_samples(..., stride=k)` 用 `ROW_NUMBER() … WHERE rn % k = 0
         OR rn = total-1`；落库与内存回退同口径（`sampler.HistoryPage`）。24h（17280 →
         stride 4）与 7d（120960 → stride 25）都有用例。
      2. `ProbeClient.call()`：响应被 BFF 上限**截断**，或声明 `application/json` 却解析
         不出（含超长整数 `ValueError`）→ `ProbeError(502, "probe_invalid_response")`
         （新冻结码，message 不带正文），不再降级成 `{"raw": …}` 当成功；非 JSON
         content-type 当时仍保留 raw（**W31/T-47 已收紧为全部 fail-closed**，见 AC-98）。
         透传端点回 502、overview 回 `available=false` +
         该 code、`/version` 的 `probe.reachable=false` 同理。
      3. `GET /rules` 与 `/rules/export` 要求 probe 的 `rules` 是数组，否则
         `502 probe_invalid_response`（`detail={upstream_field,expected}`），导出不再
         `count=0` 兜底。
      4. `store.rotate_password()` 单事务「换 password_hash + 清 sessions」，
         `POST /settings/password` 只走它；任一步失败整体回滚、异常上抛 500，不返回
         `sessions_revoked`、不下发新会话（SQLite trigger 失败注入用例）。
      5. 审计动态正则按真实参数形状收紧：`/rules/[0-9]+`、
         `/config/revisions/[0-9a-f]{64}/rollback`；`/rules/foo`、`/rules/7abc`、
         `/revisions/foo/rollback`、63/65 位、大写 hex 不落库（纯函数 + 端到端）。
      6. 导入 `dry_run` 明确 `validation="shape_only"` + 逐条 `shape_ok`（只做形状校验，
         不暗示 probe 语义校验），`ok` 保持原义兼容 UI；真导入不带这两字段。
      7. `POST /settings/password` 补 `response_model=ChangePasswordResponse`
         （`SessionResponse` + `sessions_revoked`），进 `OWN_ENDPOINTS` 门禁。
      8. `routes/config.py` 捕获 `ValueError`：`NaN`/`Infinity`/`-Infinity`
         （`parse_constant` 拒绝）、超长整数、`1e400` 溢出成 inf（`allow_nan=False`）
         在 draft/validate/apply 统一 `400 invalid_draft`，不落库不调 helper。
      9. SSE 流内生命周期（`routes/logs.py::StreamWatchdog`）：按 `SESSION_RECHECK_S=60s`
         复查会话（失效发 `event: error` + `unauthenticated` 后收流，查库失败
         fail-closed）；单条流最长 `MAX_STREAM_LIFETIME_S=30min`（到期
         `event: error` + `stream_expired`，新冻结码）；提前结束用 `aclosing` 立即回收
         journalctl。时钟/会话判定可注入，短 TTL 用例不等待。
      460 passed / 94.58%（基线 413 @ `ffcfcc0`，本轮 +47），ruff/mypy/compileall/`--check`
      全过，run 51917867132（push）/ 51917871997（PR），head `2aa948a`，PR #126。
      `ui` workflow：`ui-ci`/`ui-real-bff` 绿，`openapi-contract` 因
      `ChangePasswordResponse`/`HistoryResponse`（`sampled`/`stride`）/`ImportResult`
      的 `validation`/`shape_ok`/SSE 描述漂移**已知红**（本 PR 不改 `ui/`，由下一个 UI
      PR 随 `npm run sync:openapi` 同步；与 W24/W25 同口径）。文档：AC-97..AC-105 新增、
      AC-64 口径更新、T-51 错误码与 T-25 截断口径同步、FEATURES/UI.md 的 history 抽样与
      SSE 断流语义。
- [x] T-47（W31 BFF QA 收尾，S2/S3；只改 `src/manger/**`，基于 `main 92729c8`）：
      1. S2 非 JSON 200 fail-closed：`probe_client._decode()` 删掉 `{"raw": …}` 回退，
         截断 / `content-type` 非 JSON（含缺失、`text/plain`、`text/html`）/ JSON
         解析失败（含非法 UTF-8、超长整数、嵌套过深）统一抛
         `ProbeError(502, "probe_invalid_response")`，message 只回显 content-type 头
         不带正文；核查确认已登记端点（health/engines/stats/config-effective/
         filters×3/zeek-check）在 probe 侧全部 `write_json`（401/404/405 也是 JSON），
         没有「合法的非 JSON 200」，因此全部 fail-closed：概览 `available=false`、
         透传端点（含 `/config`、`/rules`、`/rules/export`、`/stats`、引擎 check）502。
      2. S3 日志流读错误不再当 EOF（`journal_stream.ReadFailure`）：`readline()` 的
         `OSError` / `ValueError`（单行超 `STREAM_BUFFER_LIMIT`）→ 在已发日志之后发一帧
         `event: error`（`logs_unavailable`，message 带错误原因）再收流；真实 EOF /
         正常退出仍静默结束，非 0 退出口径不变；两种结束都照常回收子进程。
      3. S3 能力矩阵动态：`routes/settings.py::capabilities_for()` 按
         `MANGER_HELPER_SOCKET` 是否挂着 Unix socket（`stat().S_ISSOCK`，只 stat 不连）
         改写 `edit_config`/`apply_config`/`restart_probe`：缺 socket →
         `available=false` + `requires="MANGER_HELPER_SOCKET (root helper socket is not
         present)"`；在线 → `available=true`，restart 仍注明 `HELPER_ALLOW_RESTART`
         （开关由 helper 501 表达）。结构/字段集合不变，UI 无需改代码。
      4. 文档：AC-98 改写为「全部 fail-closed + 端点清单」，新增 AC-106（读错误帧）与
         AC-107（能力矩阵动态）；UI.md 的能力门禁改为「按 available 渲染」并标注
         `ui/e2e-real/real-bff.spec.ts` 的待同步点。
      474 passed / 94.71%（基线 460 @ `92729c8`，本轮 +14：probe_client +5 case、
      overview +2、p1 routes +1、rules +1、journal_stream +2、settings_api +3），
      ruff/mypy/compileall/`--check` 全过，run 51938140514（push）/ 51938169956（PR），
      head `3fce713`，PR #132。`ui` workflow：`ui-ci` 与 `openapi-contract` 绿，
      `ui-real-bff` 的「无 probe / 无 helper」用例**已知红**（它仍期待配置编辑器可编辑，
      而 `edit_config.available=false` 时 UI 按能力表置只读；本 PR 不改 `ui/`，由下一个
      UI PR 同步 spec）。
- [x] T-48（W31 BFF QA S1，PR #132；只改 `src/manger/**`）导出→导入 round-trip：
      `GET /rules/export` 的每条规则带 `id/created_at/updated_at`，而
      `POST /rules/import` 把这三个当未知字段回 `400 invalid_import`，导出→导入 100% 失败。
      1. `routes/rules.py` 新增 `READ_ONLY_FIELDS = ("id", "created_at", "updated_at")`，
         `_validate_rule` **接受但剥离**这三个只读字段，只回写
         `src_ip/dst_ip/dst_port/proto`（probe 的 `parse_rule_input` 写契约，多一个键就
         `400 unknown field`）；其余未知字段仍 `400 invalid_import` 且 `detail.unknown`
         不再列只读字段；混合非法时仍报真正入侵的字段。
      2. 顶层额外键（`schema`/`exported_at`/`count`）按模型默认忽略，所以整个导出文件
         也能直接当导入体；`id` **不**回写（导入永远是新建，probe 分配新 id）。
      3. `tests/test_rules.py` +4：export→dry_run、整文件 dry_run、export→正式导入（逐条
         断言 probe 收到的 JSON 键集合严格是四字段且值与原规则一致）、只读字段不放过其它
         未知字段。
      478 passed / 94.71%（基线 474 @ `3fce713`，本轮 +4），ruff/mypy/compileall/`--check`
      全过，run 51941159083（push）/ 51941164310（PR），head `b4ba773`，PR #132。
      文档：新增 AC-108、ACCEPTANCE「当前实测」更新、FEATURES 导入/导出口径。
- [x] T-49（W36 BFF QA S2/S3，只改 `src/manger/**`，基于 `main ef15655`）：
      1. S2 能力矩阵进一步动态：`routes/settings.py` 先 `stat` socket，再短超时
         （`CAPABILITY_PROBE_TIMEOUT_S=2s` 与 `MANGER_HELPER_TIMEOUT_S` 取小）调一次
         helper `version`，取 W35 新增的 `apply_enabled`/`restart_enabled`：
         `edit_config`/`apply_config` 的 `available=apply_enabled`、`restart_probe` 的
         `available=restart_enabled`，`requires` 分别写 `HELPER_ALLOW_CONFIG_APPLY`/
         `HELPER_ALLOW_RESTART`；调用失败/超时/非法帧/helper 报错 → 三项
         `available=false` + `requires="MANGER_HELPER_SOCKET (root helper did not answer
         the version probe)"`，`/settings` 仍 200；旧 helper 无字段时回退 socket 口径。
      2. S3 `journal_stream`：`_exit_code()` 超时返回 `None` 时不再静默收流，发一帧
         `event: error`（`logs_unavailable`，message 含 did-not-exit/timeout/unknown）
         再关闭，回收路径不变。
      3. S3 `upstream.safe_get`：只有 JSON 对象才 `available=true`，数组/标量 →
         `available=false` + `error.code="probe_invalid_response"`；`ProbeClient.call()`
         的传输层口径不变。
      4. S3 `GET /rules` 用 FastAPI `Query` 声明 `id/src_ip/dst_ip/dst_port/proto`
         （可选、`string|null`），OpenAPI 出现 `parameters`；过滤/透传/丢弃未声明键的
         语义不变。
      5. 测试：`test_settings_api.py` +4（开关组合/开关关闭/缺字段/超时/死 socket，
         其中 socket 开关用例替换了原「socket 在就 available」那一条），
         `test_journal_stream.py` +1（退出码超时错误帧）、`test_probe_client.py` 改1 加2
         （数组/标量/对象三种形状）、`test_contract.py` +1（rules query parameters）；
         `tests/fake_helper.py` 的 `version` 默认结果补上两个开关字段。
      文档：AC-107 改写为「W36 升级，见 AC-109」+ 新增 AC-109..AC-112，
      FEATURES（设置页能力矩阵/日志 SSE 降级/离线态/规则 query）与 UI.md 能力门禁同步。
      486 passed / 94.93%（基线 478 @ `b4ba773`，本轮 +8），ruff/mypy/compileall/`--check`
      全过，run 52004602042（push）/ 52004636736（PR），head `22afc5d`，PR #138。
      `ui` workflow：`ui-ci`/`ui-real-bff` 绿，`openapi-contract` 已知红（只差
      `list_rules_api_ui_v1_rules_get.query` 从 `never` 飘成五个可选参数 + 伴随的 422 声明；
      本 PR 不改 `ui/`，由下一个 UI PR 随 `npm run sync:openapi` 同步）。
- [ ] T-42 单规则命中统计（先由 probe 加计数）。
- [x] T-43 审计日志表与查询端点（W18，AC-93）：
      1. `store.py` schema v4 新增 `audit_events(id AUTOINCREMENT, ts_ms, actor, method,
         path, status, client_ip, result, action)` + `ts_ms` 索引，方法是 `append_audit` /
         `list_audit(limit, since_ms?, action?, result?)` / `purge_audit(before_ms)`；
         `CREATE TABLE IF NOT EXISTS` 让 v3 库直接升级，不改既有表。
      2. `manger/app.py::audit_writes` 中间件（注册在 `request_guard` 之后 → 位于其外层）：
         只记写方法，GET/SSE 天然排除；路径不带 query，**不记**请求体/Cookie/CSRF/
         Authorization；`actor` 在处理器之前从会话取（logout 会删行），登录/bootstrap
         成功时按刚认证的管理员记；`result` = 2xx/3xx `ok`、401/403 `denied`、
         其余 4xx `failed`、5xx `error`；未知路径回 `http.<method>`
         （W22 的 T-43.1 第 5 条已取消该兜底，改为只审计已登记的写路径）。
      3. 审计写失败只记 warning，原请求状态码/响应体不变（`append_audit` 抛错用例覆盖
         200/403/404 三条路径）。
      4. `GET /api/ui/v1/audit`（session 必需，GET 免 CSRF）：`limit` 1..500（默认 100）、
         `since_ms` ≥0、`action` 1..64 字符、`result` ∈ `ok|denied|failed|error`；
         非法回既有 `invalid_limit`/`invalid_since`/`invalid_argument`（不新增错误码）。
         响应模型 `AuditEvent`/`AuditListResponse` 定义在 `routes/audit.py`，
         未改 `manger/schemas.py`、未改既有路由的 `response_model`。
      5. 维护协程追加 `purge_audit(now - AUDIT_RETENTION_S)`，保留期固定 90 天；
         `GET /settings` 的 `capabilities` 增加 `audit`。
      新增 `tests/test_audit.py`（18 个用例函数 / 38 个 case）：登录成功/失败、规则删除
      403/200、配置 apply 503、logout、GET 不记录、未知写路径回退、过滤/倒序/limit 边界、
      参数非法、未登录 401、响应字段白名单、不泄密（正文/口令/CSRF 不入库）、审计写失败
      不影响原请求、保留期与 action/result 映射表（映射表 18 个路径逐项锁死）。
      349 个测试（本轮 +38，基线 311）、总覆盖率 93.75%（`routes/audit.py` 39 行为 100%，
      `store.py` 98%、`manger/app.py` 92%），ruff/mypy/compileall/`--check` 冒烟全过，
      run 51806612297（push）/ 51806618800（PR），head `153dc56`，PR #104。
- [x] T-43.1（W22 BFF QA 第二轮，AC-26/AC-75/AC-93 补强）：不改端点集合、不改既有字段：
      1. `.github/workflows/ui.yml` 的 `push`/`pull_request` paths 增加 `src/manger/**`：
         BFF 模型/端点变化也会跑 `openapi-contract`/typecheck，杜绝契约静默漂移。
      2. 审计补 500：`audit_writes` 的 `await call_next` 包 try/except，未处理异常先记
         `500/error` 再**原样** raise（`/boom` 用例用 `raise_server_exceptions=False`）。
      3. `since_ms` 上限 2^63-1：超界回 `400 invalid_since`（否则 SQLite 绑定抛
         OverflowError 变成 500）。
      4. 审计翻页：`(ts_ms, id)` 逆向游标 `before_ts_ms`+`before_id`（成对才生效），
         取 `limit+1` 判 `has_more`；响应追加 `has_more`/`next_cursor`（`events` 不变），
         非法/只给一半 → `400 invalid_argument`。
      5. 只审计**已登记** action 的写路径：未知写路径不再兜底 `http.<method>`、不落库
         （本机进程可用 404/415 灌满表）；已登记路径被 Host/Origin/415 门拒绝仍留痕。
      6. `/rules/export` 先 `ExportDocument.model_validate` 再
         `model_dump_json(by_alias, indent=2)`：probe 多给的字段被 `Rule` 白名单丢弃，
         导出文件保证能被模型反序列化（`Content-Disposition`/`application/json` 不变）。
      7. helper `path_not_allowed` → `400 invalid_argument`（detail 保留 helper code/message）。
      S3 顺手补：带 query 的写请求 `path` 断言、Host/Origin/415 门的 `audit_events` 断言、
      v3 老库 → `initialize()` 升级用例。
      375 passed / 94.18% 覆盖率（基线 359 @ `fc9fb31`，本轮 +16：新增 9 个用例函数 + 7 个参数化 case），ruff/mypy/compileall/`--check` 全过，
      首轮 run 51820281901（push）/ 51820316320（PR），head `6d12978`，PR #112；
      ci 51820281911（push）/ 51820316360（PR）全绿。
      本轮把 `src/manger/**` 纳入 ui.yml 触发面后**第一次真的抓到契约漂移**：新增
      `has_more`/`next_cursor` 让 `ui/src/api/schema.d.ts` 漂移，`ui` 的 `openapi-contract`
      在 `6d12978` 上红（51820281931/51820316309）；已在同 PR 内由 `61760ef`
      （UI 侧 `npm run sync:openapi`）同步，`ui` 转绿（ui run 51823554 push /
      51825228525 PR），`ui-ci`/`ui-real-bff` 全绿，运行时旧客户端不受影响
      （`events` 形状不变）。PR #112 最终 head `2a025fa`（已合并进 main）：
      manger 51827006989 / ui 51827006883 全绿。
- [x] T-43.2（W24 BFF QA 第三轮，AC-93 收紧，PR #115）：只改 `src/manger/**`，
      不改端点集合、不改响应字段：
      1. `audit_action` 原按 `startswith` 前缀族放行：`PUT /rules/7/extra` 被记成
         `rules.update`、任意 `POST /config/revisions/x` 被记成 `config.rollback`，
         不存在的子路径也能灌 90 天审计表。改为：固定路径 `AUDIT_ACTIONS` 的
         method+path 全等；动态族只认 `PUT|DELETE /api/ui/v1/rules/[^/]+` 与
         `POST /api/ui/v1/config/revisions/[^/]+/rollback` 两条受限正则的 `fullmatch`
         （`[^/]+` 只吃一段）；其它一律 `None`（不审计，也无 `http.<method>` 兜底）。
      2. 负例：`PUT /rules/7/extra`、`POST /config/revisions/x`（缺 `/rollback`）、
         `POST /config/revisions/x/rollback/extra`、`DELETE /rules`（405）、
         `PUT /system/restart`（405）、未知 404 写路径均不落库；正例：
         `PUT /rules/{id}`、`DELETE /rules/{id}`、`POST /config/revisions/<sha>/rollback`
         （helper 缺失 503）正常留痕，`action/path/result` 逐条锁死。
      3. 文档口径：T-43.1 的「`openapi-contract` 已知红 / head `6d12978`」改为最终事实
         （`61760ef` 同步 UI schema 后 ui 转绿，PR #112 最终 head `2a025fa` 已合并）；
         AC-92 的「`ui/` 与 `schema.d.ts` 不在本 PR 同步」改为「已由 `61760ef` 同步，
         `openapi-contract` 绿」；AC-93 补精确/受限匹配口径与两个新用例名；
         `FEATURES.md` 的「未命中回 `http.<method>`」与旧查询响应形状
         （缺 `has_more`/`next_cursor`）一并改为现行口径。
      389 passed / 94.18% 覆盖率（基线 375 @ `6d12978`，本轮 +14：新增 2 个用例函数 +
      映射表 19→31 即 +12 个参数化 case），`test_audit.py` 25 个用例函数 / 64 case；
      ruff/mypy（50 files）/compileall/`--check` 全过，run 51831825980（push）/
      51831906642（PR），head `05b7ccc`，PR #115 → `53b5066`（已合并）；ui 51831825990（push）/
      51831907216（PR）全绿（本轮不动 OpenAPI，`openapi-contract` 无漂移）。
- [ ] T-44 多管理员与角色（单管理员够用时不做）。

## T.5 前端协作交付物

- [x] T-53 五个闭环的契约就绪（owner 定稿）：登录 → 概览 → 规则 → 日志 → 设置。
      设置页只用 `GET /settings` 渲染，能力未开放项必须显示 `requires` 而不是灰按钮。

- [x] T-50 OpenAPI 作为前端契约来源：`ui/src/api/schema.d.ts` 由 BFF 生成，`openapi-contract`
      job 做漂移门禁；路径、请求体与 422 错误体全部从生成类型派生（`ui/src/api/contract.ts`），
      `apiFetch` 的 path 收紧为契约白名单。响应体暂用 `SchemaOr<端点, 投影>` 兜底：BFF 尚未声明
      Pydantic `response_model`，OpenAPI 的 2xx 响应多为 `{[k: string]: unknown}`；补模型后
      删除 `types.ts` 的 `*Projection` 即可（后续优化，不阻塞）。
      进展：W14/W17 已把 BFF **自有**响应全部建模（T-71/T-73，AC-90/AC-92；只剩 probe 透传的
      `GET /stats`/`/engines`/`/config` 是自由 dict），`*Projection` 的删除留给下一个 UI PR
      随 `npm run sync:openapi` 一起做。
- [x] T-51 错误码表：`unauthenticated`、`csrf_invalid`、`too_many_attempts`、
      `weak_password`、`invalid_password`、`bootstrap_invalid`、`already_initialized`、`not_initialized`、`probe_unreachable`、
      `probe_timeout`、`invalid_window`、`invalid_limit`、`invalid_since`、`invalid_import`、
      `logs_unavailable`、`host_not_allowed`、`origin_not_allowed`、`unsupported_media_type`、
      `not_found`、`method_not_allowed`、`http_error`、`invalid_argument`、`internal_error`
      （已随代码冻结，新增需走本节）。
      P1 配置写路径新增：`helper_unavailable`(503)、`helper_timeout`(504)、
      `helper_unsupported`(501)、`helper_error`(502，apply_busy 复用为 409)、
      `revision_conflict`(409)、`config_invalid`(422，detail.stderr_tail)、
      `draft_not_found`(404)、`invalid_draft`(400)；helper 的 `invalid_params` 映射到现有
      `invalid_argument`(400)，detail 保留 `helper_code`/`helper_message`。
      `invalid_since` 同时覆盖 `/logs?since=` 字符串与 `/overview?since_ms=` 整数。
      W28 QA 新增：`probe_invalid_response`（502，probe 回 200 但正文被 BFF 上限截断，
      或声明 `application/json` 却解析不出 JSON）、`stream_expired`（SSE 流到最大
      生命周期 30min，作为 `event: error` 帧的 code 后关闭，重连即可）。
- [x] T-52 离线态约定：`overview.probe.available=false` 时 UI 保留上次成功数据并打标记
      （见 FEATURES「UI 消费约定」）。

## T.7 前端实现（ui/，本期）

- [x] T-60 `ui/` 骨架：Vite + React + TS + Tailwind v4 + shadcn base/base-nova。
- [x] T-61 应用壳（Sidebar + 路由 + 鉴权守卫）、登录/首次初始化、概览（离线态 + 趋势）。
- [x] T-65 `.github/workflows/ui.yml`：lint / typecheck / vitest / build / artifact。
- [x] T-62 规则页：列表、创建/编辑、批量删除、导入导出。
- [x] T-63 日志页：level/since/q/limit 查询与降级。
- [x] T-64 设置页：只读参数、capabilities、改口令。
- [x] T-66 BFF 静态托管 `ui/dist`（`MANGER_UI_DIR` + SPA fallback）：`manger/static_ui.py`
      在现有路由之后挂载 GET/HEAD 的 SPA；自定义路径转换器把 `/api/**` 从静态路由正则里排除，
      所以未知 API 路径仍是 JSON 404、405 与尾部斜杠 307 语义不变。路径按段拒绝 `..`/`%2e`/NUL，
      `resolve()` 后必须仍在 `ui_dir` 后代（越界符号链接同样 404），目录不列清单；
      `index.html` 为 `no-cache`、`assets/*` 长缓存，静态响应不带 Cookie；目录缺失或无
      `index.html` 只告警降级，`--check` 回显 `ui_dir` 且不建目录。
      187 个测试、总覆盖率 90.26%（门禁 65%），ruff/mypy/compileall/`--check` 冒烟全过
      （run 51725046025，PR #81）。W7 追加 T-69 的路径归一化硬化（AC-83）。
- [x] T-67 OpenAPI 类型生成与漂移检查：`ui/scripts/sync-openapi.mjs` + `openapi-contract`
      job（临时起 BFF 重新生成 `src/api/schema.d.ts`，`git diff --exit-code`），PR #82。
- [x] T-68 Playwright 五闭环 e2e 与截图产物：6 条用例（chromium，MSW）+ 截图/report
      artifact；同 PR #82 增加 9 条 jsdom 组件测试。

纪律例外（owner 批准）：前端线本地允许 `npm install` 与 `npm run dev`
（可用 Orca 内置浏览器截图）；lint/typecheck/test/build 仍在 CI 执行。
详见 `src/manger/UI.md`。

## 依赖图（P0）

```text
settings ─┬─ errors ── security ── store ──┬─ app ── routes ── main
          │                                │
probe_client ── sampler ────────────────────┤
journal ── sysinfo ─────────────────────────┘
```

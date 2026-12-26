# probe-ui 前端（ui/）

与 BFF（`src/manger`）配套的本机管理 UI。仓库根目录 `ui/` 存放 Vite SPA；
BFF 提供 `/api/ui/v1/**`，并可在设置 `MANGER_UI_DIR` 后同端口托管 `ui/dist`
（生产默认做法，见下文「生产托管」）。

## 技术栈

- Vite + React + TypeScript，Tailwind CSS v4（`@tailwindcss/vite`，无 `tailwind.config`）
- shadcn/ui：`base`（Base UI）+ `base-nova` 预设，包管理器 npm
- 路由 `react-router`；数据 `@tanstack/react-query`；图标 `lucide-react`
- 开发期 mock：MSW（仅 `VITE_MOCK=1` 时启动，产物不含 mock 代码）

## 目录

```text
ui/
├─ components.json        # shadcn 配置（base/base-nova/别名）
├─ src/
│  ├─ api/                # fetch 封装、会话、概览类型
│  ├─ components/         # app shell、鉴权守卫、ui/*（shadcn 生成）
│  ├─ features/           # auth / overview / rules / logs / settings
│  ├─ dev/                # MSW mock（dev only）
│  └─ lib/                # 格式化等纯函数
└─ public/mockServiceWorker.js
```

## 命令

```bash
cd ui
npm ci                    # 依赖（CI/本地均可用）
npm run dev               # 默认代理 /api -> 127.0.0.1:8080
VITE_MOCK=1 npm run dev   # 无 BFF 时用 MSW 假数据预览（截图/走查）
npm run lint              # CI
npm run typecheck         # CI（tsc -b）
npm run test              # CI（vitest）
npm run build             # CI（tsc -b + vite build）
```

纪律（owner 2026-12-25 批准的本条线例外）：本地允许 `npm install` 与
`npm run dev`（含用 Orca 内置浏览器截图自查）；**lint/typecheck/test/build
仍只在 GitHub Actions 跑**，本地不执行。其余仓库纪律不变。

## shadcn/ui 使用约定

官方 skill 装在用户级 `~/.agents/skills/shadcn`（不进仓库）：

```bash
npx skills add shadcn/ui --skill shadcn -a pi -g --bypass-audit
```

每个任务先跑 `npx shadcn@latest info --json` 取 `base/aliases/tailwindVersion`，
再用 `docs/search/view` 查 API；`add` 后必须读生成文件并按官方 rules 校验
（`FieldGroup`+`Field`、语义色、`gap-*`、`data-icon`、Dialog 必须有 Title）。
更新组件只走 `add --dry-run` + `add --diff`，禁止手拉 GitHub 源文件、禁止未经
批准 `--overwrite`。

可选 MCP（非必需）：`.pi/mcp.json` 配 `npx shadcn@latest mcp`，`cwd` 指到 `ui/`。

## 生产托管（`MANGER_UI_DIR`）

生产环境由同一个 `python -m manger` 进程同时提供 UI 与 API，不引入 Node、
不需要第二个静态服务器：

```bash
# /etc/probe-ui/env
MANGER_UI_DIR=/opt/probe-ui/ui
```

- `dist` 来源：CI（`.github/workflows/ui.yml`）构建后上传 `ui-dist` artifact，
  发布时把产物解到 `/opt/probe-ui/ui`（目录里必须有 `index.html`）。
- 留空 = 不托管任何静态资源，BFF 行为与之前完全一致（只有 API）。
- 启动时只解析 `Path(...).expanduser().resolve()`；目录不存在或没有 `index.html`
  **只写日志告警**并退化为纯 API 模式（`GET /` 是 JSON 404），不创建目录、不退出。
- 只服务 `GET`/`HEAD`；`/api/**` 永远先命中 FastAPI 路由（未知 API 路径仍是 JSON 封套 404，
  `/api/ui/v1/healthz`、`/api/ui/v1/openapi.json` 不被遮蔽），写方法保持原有 404/405。
- History 路由（`/`、`/login`、`/rules`、`/logs`、`/settings`、`/config`）命中不到文件时回退
  `index.html`；`resolve()` 后必须仍在 `ui_dir` 内，`..`、绝对路径注入、越界符号链接
  一律拒绝，目录不列清单。
- 缓存：`index.html` 为 `no-cache`（保证发版即生效），`assets/*` 可长缓存。
- 静态响应不带 Cookie，也不经过会话/CSRF 依赖。

反向代理（可选）：Nginx 也可以自己托管 `dist` 并把 `/api/` 反代到 BFF；
两者选一即可，同时开启时以 Nginx 优先（BFF 那份静态就不用了，把 `MANGER_UI_DIR` 留空）。

`python -m manger --check` 会回显 `ui_dir`（只回显配置值，不要求目录存在、也不创建目录）。

## 六个闭环状态

| 页面            | 路由        | 状态                                                 |
| --------------- | ----------- | ---------------------------------------------------- |
| 登录/首次初始化 | `/login`    | 已实现（口令 + bootstrap token）                     |
| 概览            | `/`         | 已实现（离线态、5s 轮询、15m 趋势、系统/采样器信息） |
| 规则            | `/rules`    | 已实现（列表/筛选/增删改/批量/导入导出）             |
| 日志            | `/logs`     | 已实现（level/since/q/limit + 503 降级；实时尾随端点已就绪） |
| 设置            | `/settings` | 已实现（只读参数 + capabilities + 改口令）           |
| 配置            | `/config`   | 已实现（草稿/校验/应用/历史版本/回滚/重启，需 helper） |

## 配置页与 root helper 依赖

配置写路径不在 BFF 进程里执行特权动作：BFF 只做正文规范化、草稿存储和错误码映射，
实际写 `/xbits/etc/probe.json` 与 `systemctl restart` 由 root helper
（`probe-helper.service`，socket `/run/probe-helper.sock`，默认 `root:probe-ui 0660`）完成。

```text
编辑正文 ──PUT /config/draft──▶ SQLite config_drafts（revision = sha256(规范化文本)）
   │                                        │
   ├──POST /config/validate {revision}──▶ helper config.validate_content ──▶ probe --check-config
   │        ↳ 200 {valid,exit_code,stderr_tail}；helper config_invalid → 422 detail.stderr_tail
   ├──POST /config/apply {revision,restart,expected_revision?}──▶ helper config.apply
   │        ↳ 200 {revision,previous_revision,backup,restarted,draft_revision}（草稿保留）
   ├──GET /config/revisions ──▶ helper config.revisions（只有备份元数据，无正文）
   └──POST /config/revisions/{rev}/rollback {restart} ──▶ helper config.rollback
```

- 正文上限 **48 KiB（UTF-8 字节）**：helper 的帧上限是 64 KiB，正文作为 JSON 字符串
  还要算转义开销；超限/非 JSON/非对象/`NaN`/`Infinity`/超长整数 → `400 invalid_draft`，
  message 写清字节数或具体原因（`NaN` 与 `1e400` 这种不是合法 JSON 的值不得落库，
  也不得送给 helper 让它报错）。
  helper 自己的 `max_content_bytes` 由它的帧上限推导、可小于 1 MiB，默认配置下仍大于
  48 KiB；运维把 helper 帧上限压到 48 KiB 以下时，helper 回 `invalid_content`，BFF 映射成
  同一个 `400 invalid_draft`（不截断、不落盘）。
- 校验失败分两种：probe 拒绝配置是 `200 + valid=false`（`stderr_tail` 在响应体）；
  helper 判定 `config_invalid` 才是 `422`，`stderr_tail` 在 `error.detail.stderr_tail`。
- `expected_revision` 用 `GET /config/revisions` 的 `active`（空串表示无基线，BFF 省略）。
  省略是唯一同时兼容两代 helper 的写法：新 helper 把空串当「目标不存在」，老版本按非法
  revision 回 400；BFF 不把「无基线」升级成「必须不存在」，否则 UI 会收到没预期的 409。
- `502 helper_error` + `error.detail.applied=true` = **已落盘、仅重启失败**，UI 不要提示
  “未写入”；`501 helper_unsupported` = helper 的 `HELPER_ALLOW_CONFIG_APPLY` /
  `HELPER_ALLOW_RESTART` 开关关闭；`503 helper_unavailable` = helper 没装/没起。
- 部署前置：`probe-helper.service` 运行中、BFF 用户 `probe-ui` 在 helper socket 的组里、
  `/xbits/etc` 与 `/xbits/etc/.revisions` 可写（均由 helper 以 root 完成）。
- 能力门禁：`GET /settings` 的 `capabilities` 中 `edit_config/apply_config/restart_probe`
  是**动态**的（W31/AC-107，W36/AC-109 升级）：先看 `MANGER_HELPER_SOCKET` 是否挂着
  socket，再调 helper `version`（短超时 2s）取 `apply_enabled`/`restart_enabled`。
  helper 不在线/不应答 → 三项 `available=false` 且 `requires` 指向
  `MANGER_HELPER_SOCKET`；在线时 `edit_config`/`apply_config` 的 `available=apply_enabled`
  （关闭时 `requires=HELPER_ALLOW_CONFIG_APPLY`），`restart_probe` 的
  `available=restart_enabled`（`requires=HELPER_ALLOW_RESTART`）。旧 helper 没有开关字段时
  回退到「socket 在即可用」，`requires` 仍写开关名（状态未知）。UI 必须按 `available`
  渲染：不可用时隐藏/禁用对应按钮（配置页草稿编辑器只读），不要“点了才看到 503/501”；
  端点层面的 `503 helper_unavailable` 仍然可能（探测之后 helper 才掉线），按错误码提示即可。
  **已知待同步**：`ui/e2e-real/real-bff.spec.ts` 的「无 helper」用例仍期待配置编辑器
  可编辑（旧的硬编码 `available=true`），需在下一个 UI PR 随能力表改为「只读 + 提示」。
  另：`GET /rules` 的 `id/src_ip/dst_ip/dst_port/proto` 已在 OpenAPI 声明为可选 query
  参数（W36/AC-112），下一个 UI PR `npm run sync:openapi` 后可直接用生成类型，不要再
  手写参数名。

## 契约与数据

- 唯一契约：BFF `GET /api/ui/v1/openapi.json` → `npm run sync:openapi` 生成
  `src/api/schema.d.ts`；CI `openapi-contract` 做漂移检查。路径/请求体/422 从生成类型派生
  （`src/api/contract.ts`），响应体用 `SchemaOr<端点, 投影>` 等 BFF 补 `response_model` 后收窄。
- **W14 已为关键端点建模**（T-71 / AC-90）：会话（login/bootstrap/logout/session）、
  `GET /overview`、配置草稿/校验/应用/revisions/回滚共 11 个操作的 2xx 响应现在是
  `components.schemas` 里的具名模型（`SessionResponse`/`OverviewResponse`/
  `DraftResponse`/`ValidateResponse`/`ApplyResponse`/`RevisionsResponse`/
  `RollbackResponse` 等），不再整段 `Record<string, unknown>`。`ui/src/api/*` 里的
  `*Projection` 仍是手写投影，可**在下一个 UI PR** 用 `npm run sync:openapi` 重新生成
  `schema.d.ts` 后收窄到模型类型。本 PR 不动 `ui/`；`ui.yml` 只在 `ui/**` 变更时触发，
  所以下一个碰 `ui/` 的 PR 必须同批跑 `npm run sync:openapi`，否则 `openapi-contract`
  的 `git diff --exit-code` 会红。
  `probe.health/engines/stats` 内部仍是 probe 的自由 JSON（BFF 不复制探针契约）。
- **W17 已把其余自有响应也建模**（T-73 / AC-92）：`/rules*`、`GET /logs`、
  `GET /stats/history`、`GET /system`、`GET /settings`、`POST /system/restart`、
  `GET /healthz` 的 2xx 同样是具名模型（`RulesResponse`/`RuleResponse`/`Rule`/
  `ExportDocument`/`ImportResult`/`DeleteResult`/`LogsResponse`/`HistoryResponse`/
  `SystemState`/`SettingsResponse`/`Capability`/`RestartResponse`/`HealthzResponse`…）。
  `ui/src/api/types.ts` 里剩下的手写投影（`Rule`/`RulesProjection`/`ExportProjection`/
  `ImportProjection`/`LogsProjection`/`HistoryProjection`/`SettingsProjection`/
  `SystemRestartProjection`）可在**下一个 UI PR** 随 `npm run sync:openapi` 收窄成生成
  类型；本 PR 不动 `ui/`。`GET /stats`、`/engines`、`/config` 是 probe 透传，继续保持
  自由 dict（BFF 不复制探针契约）。
- **W28 QA 又补了两处模型**：`POST /settings/password` 的 2xx 现在是
  `ChangePasswordResponse`（`SessionResponse` + `sessions_revoked`），`GET /stats/history`
  的 `HistoryResponse` 新增 `sampled`/`stride`（超 5000 条时等距降采样，`count` 是返回条数）。
  `schema.d.ts` 因此有漂移，由下一个 UI PR 随 `npm run sync:openapi` 同步；本 PR 不动 `ui/`。
- 会话：HttpOnly Cookie + `X-CSRF-Token`；CSRF token 只存内存，不落 localStorage。
- 轮询：概览 5s；后续接入 `?since_ms=` 与 `cached` 语义复用上次数据。
- 日志实时尾随（可选，BFF 已就绪）：`GET /api/ui/v1/logs/stream` 是 SSE，参数与
  `GET /logs` 同口径（`level`/`since`/`q`/`lines`，默认回放 50 行）。每条命中日志是
  `data: {"ts","level","unit","message"}`；无数据 15s 一条 `: ping`；运行中失败是
  `event: error` + 与错误封套同构的 `data`，客户端应在收到后重连或退回轮询。
  **流有寿命**：会话每 60s 复查一次，被吊销（改口令/登出）后流内会收到
  `event: error`（`code="unauthenticated"`）并断开；单条流最长 30min，到期是
  `code="stream_expired"`，重连即续看。不要把断流当成“日志服务死了”。
  日志页接“实时尾随”开关时用 `EventSource` + Cookie 即可（GET 不需要 CSRF），
  未登录会得到普通 JSON `401`，先渲染登录态再连流。
  并发是全局的：同时最多 `log_stream_max` 条流（`MANGER_LOG_STREAM_MAX`，默认 4，1..32），
  超出返回普通 JSON `429 too_many_streams`（message 带 `max`/`active`，且**不会**启动
  journalctl）。`GET /settings` 的 `logs.stream_max` / `logs.active_streams` 给出上限与当前
  占用：EventSource 对非 200 只会静默重试，所以重连前先看这两个值，或直接退回轮询；
  同一页面重开流之前先 `EventSource.close()`，否则旧流还占着名额。
- 版本页（BFF 已就绪，UI 待接）：`GET /api/ui/v1/version`（session 必需）回
  `bff/probe/helper/connector` 四段；probe 或 helper 任一侧不可用**仍是 200**，按
  `probe.reachable`/`helper.available` + `error.code` 显示降级（保留已渲染内容），
  `connector.version` 固定 `null`（probe/helper 都还没暴露该版本）。`capabilities` 里
  `version` 可点、`upgrade` 不可点（只展示 `requires` 文案）。
- 离线态：`probe.available=false` 时**保留上次成功数据** + 打「离线/过期标记」
  （显示错误码），不清空页面、不跳错误页；恢复后下一次轮询自动回在线。
- 操作审计（BFF 已就绪，UI 页面待接）：`GET /api/ui/v1/audit?limit=&since_ms=&action=&result=`
  （session 必需，GET 免 CSRF）返回 `{count, events:[{id, ts_ms, actor, method, path,
  status, result, action, client_ip}]}`，按 `ts_ms` 倒序。`limit` 1..500（默认 100），
  `since_ms` ≥0，`action` 1..64 字符，`result` ∈ `ok|denied|failed|error`；非法参数是
  统一封套 `400 invalid_limit`/`invalid_since`/`invalid_argument`，未登录 401。
  口径：只记**写**操作（GET/SSE 不在表内）；`path` 不带 query；**没有**请求体/凭据字段，
  所以页面上不要期待能看到“改了什么值”，需要细节就看 journald。保留期 90 天。
  `GET /settings` 的 `capabilities` 里有 `audit`，UI 按能力表渲染入口即可。

## CI

`.github/workflows/ui.yml`（path filter `ui/**` 与 `src/manger/**`）：repo hygiene →
`npm ci` → lint → typecheck → vitest（jsdom 组件）→ Playwright e2e（六闭环，MSW）→
build → 上传 `ui-dist` 与 `playwright-report`。另有 `openapi-contract` job：临时启动
BFF，`npm run sync:openapi` 重新生成 `src/api/schema.d.ts` 后 `git diff --exit-code`。
BFF 端点/模型变更会让它红，schema 必须在同批 UI PR 里同步（W25 新增 `GET /version`
即属此类：BFF PR 不改 `ui/`，`openapi-contract` 已知红，由下一个 UI PR 收敛）。
与 `ci.yml`、`manger.yml`、`helper.yml` 相互独立。

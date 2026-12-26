# probe-helper 设计（T-34 骨架 → T-37 配置写路径 → T-41 版本/升级骨架）

> 状态：**T-37 已交付**。`ping`、`config.validate`、`config.validate_content`、
> `config.apply`、`config.revisions`、`config.rollback` 可用；`system.restart_probe`
> 仍默认关闭（`HELPER_ALLOW_RESTART=0` → 501）。写路径统一受
> `HELPER_ALLOW_CONFIG_APPLY`（默认 `1`）控制，协议见 §7。
> T-38 的验收入口是 `deploy/verify-helper.sh`（root 在部署机执行）与
> `ACCEPTANCE.md`（清单/排查/结果记录）。
> **T-41 只交付骨架**：`version` 可读（helper/probe 版本）；`upgrade.probe` 已登记并
> 完成入参/路径/校验和/大小校验，但本期固定 `501 unsupported`——不下载、不替换
> 二进制、不重启，见 §14。
>
> 归属：`src/helper/**` 只有本会话维护；BFF（`src/manger`）侧调用在 T-35..T-38 接入，
> 版本/升级的 BFF 侧接入见 §14.7。

## 1. 为什么需要它

`probe-ui.service`（BFF）以 `probe-ui` 普通用户运行，`ProtectSystem=strict`、只写
`/var/lib/probe-ui`。而配置应用、`systemctl restart probe.service` 必须以 root 执行。
把 BFF 抬成 root 会把整个 HTTP 攻击面变成 root 攻击面，直接违反 C-1。

因此引入**独立进程** `probe-helper`：

- 唯一以 root 运行的组件，代码面只有一个 socket server + 9 个固定动作
  （其中 `upgrade.probe` 本期固定 501，见 §14）；
- 不做 HTTP、不做认证、不做业务；BFF 仍然是唯一对外的管理入口；
- 与 BFF 之间只通过 `/run/probe-helper.sock` 通信，内核用 `SO_PEERCRED` 判定身份。

非目标（本文件明确排除，后续也不要长出来）：

- 不提供 shell、不提供任意命令/参数、不提供任意路径读写、不监听 TCP 端口；
- 不做配置 schema 复刻（校验一律委托 `probe --check-config`，防漂移）；
- 不存会话、不存规则真身；配置正文只在单次请求内处理（草稿文件用后即删），
  唯一长期留下的是 `/xbits/etc/.revisions` 里供回滚用的备份（§7）；
- 不实现 BFF 侧调用（T-35..T-38）。

## 2. 传输与帧

| 项 | 值 |
| --- | --- |
| 地址 | `/run/probe-helper.sock`（`HELPER_SOCKET_PATH` 可覆盖，必须是绝对路径） |
| 类型 | `AF_UNIX` / `SOCK_STREAM`，不监听任何 `AF_INET*` |
| 目录 | 0755（默认 `/run`；`RuntimeDirectory=probe-helper` 另外提供 0755 私有目录） |
| socket 文件 | `0660 root:probe-ui`，由进程 `bind` 后立即 `chmod` + `chown` |
| 帧 | 单请求单响应，JSON 一行，`\n` 结尾，UTF-8 |
| 帧上限 | 64 KiB（`HELPER_MAX_FRAME_BYTES`，允许 1 KiB..1 MiB） |
| 正文上限 | `min(1 MiB, (帧上限 - 1024 B) × 7/8)`；默认 64 KiB 帧 → 56448 B（§7） |
| 连接语义 | 一个连接一个请求；响应写完即关（不给流水线/长连接留状态） |
| 读超时 | 5s（`HELPER_REQUEST_TIMEOUT_S`）：**整帧总预算**，不是每次 `recv` 的单次超时 |
| 动作硬上限 | 10s（`HELPER_SUBPROCESS_TIMEOUT_S`）：子进程总时长 |

> 5s 是对端的**读帧**预算，动作本身最多 10s；apply/rollback 还可能排队等锁
> （锁预算 15s），所以 BFF 侧 apply/rollback 的客户端超时应取 30s，其余动作 15s。
> 否则排队中的写请求会被客户端先掐断，而 helper 稍后才完成写入。
>
> 读帧用**单调时钟的整帧 deadline**（`protocol.read_frame(timeout_s=..., prepare=conn.settimeout)`）：
> 每次 `recv` 之前重算剩余时间并交给 socket。慢速分片（每个字节都在“单次超时”内到达，
> 但整帧永远读不完）无法把单线程 helper 拖成永久半开——预算耗尽回 `408 request_timeout`
> 并关闭连接（QA S4）。

请求：

```json
{"id":"9f1c4a2e","action":"config.validate","params":{"path":"/xbits/etc/probe.json"}}
```

响应：

```json
{"id":"9f1c4a2e","ok":true,"result":{"path":"/xbits/etc/probe.json","exit_code":0,"valid":true,"stderr_tail":""},"error":null}
```

失败：

```json
{"id":"9f1c4a2e","ok":false,"result":null,"error":{"code":"unknown_action","message":"unknown action 'config.write'"}}
```

不变量（`probe_helper/protocol.py` 强制）：

- `id`：字符串，1..128 字符，不可有前后空白、不可含控制字符；服务端原样回传。
- `action`：`[a-z][a-z0-9_.]*`，长度 ≤ 64；**不允许通配、不允许把参数塞进动作名**。
- `params`：JSON 对象，缺省 `{}`；动作层再校验键集合，多一个键就 400。
- 顶层出现未知字段 → `invalid_request`：宁可拒绝，也不要“客户端以为生效了”。
- `ok=true` ⟺ `error=null`；`ok=false` ⟺ `result=null`。
- 错误体只有 `{code,message}`，**不回显**请求原文/配置正文/token。
- 响应编码后超过帧上限 → 退化为 `response_too_large` 错误信封。

错误码（稳定契约，BFF 按 `code` 分支）：

| code | status | 触发 |
| --- | --- | --- |
| `bad_json` | 400 | 帧不是合法 UTF-8 / JSON |
| `frame_too_large` | 413 | 超过 64 KiB |
| `invalid_request` | 400 | 顶层字段/`id`/`action` 形态错误、帧未以 `\n` 结束 |
| `unknown_action` | 404 | 不在白名单 |
| `invalid_params` | 400 | 参数缺失/多余/类型错；`content` 非字符串；`revision`/`sha256` 不是 64 位小写 hex；artifact 为空或超过 64 MiB |
| `invalid_content` | 400 | `content` 为空 / 超过帧推导的有效上限（默认 56448 B）/ 不是合法 UTF-8 文本 |
| `revision_conflict` | 409 | `expected_revision` 与当前内容不符 |
| `config_invalid` | 422 | `probe --check-config` 拒绝新内容（`stderr_tail` 拼进 message） |
| `apply_busy` | 409 | 15s 内拿不到 `/run/probe-helper/apply.lock` |
| `path_not_allowed` | 400 | 路径越界、`..`、非 `.json`、不存在、非普通文件（升级 artifact 另见 §14：末段不得是符号链接） |
| `peer_not_allowed` | 403 | `SO_PEERCRED` 判定失败 |
| `request_timeout` | 408 | 读帧超时 |
| `unsupported` | 501 | 动作存在但本期未实现 / 开关关闭（含 `upgrade.probe`：协议已定、实现待发布产物） |
| `upstream_failed` | 502 | 子进程非预期退出码、无法执行 |
| `upstream_timeout` | 504 | 子进程超时 |
| `internal_error` | 500 | 未预期异常 |
| `response_too_large` | 500 | 响应超过帧上限 |

## 3. 鉴权（`SO_PEERCRED`）

客户端不提供任何身份字段；内核在 `connect()` 时记录对端凭据，服务端
`getsockopt(SOL_SOCKET, SO_PEERCRED)` 读到 `struct ucred {pid,uid,gid}`：

- 放行条件：`uid == HELPER_ALLOWED_UID`（默认解析 `probe-ui`）
  **或** `gid == HELPER_ALLOWED_GID`（默认 `probe-ui` 组）；
- `uid == 0` 额外放行（`HELPER_ALLOW_ROOT=1`，默认开启）：root 本来可以无视
  文件权限直接写 `/xbits`，拦 socket 只是安全剧场；保留它是为了排障方便；
- 其它对端：**在读取请求之前**返回 `403 peer_not_allowed` 并关闭连接，
  不消耗解析/子进程预算；
- `getsockopt` 失败按拒绝处理（fail closed）。

文件权限与凭据校验是两道独立闸门：`0660 root:probe-ui` 挡住无关用户，
`SO_PEERCRED` 挡住“同组但不是 probe-ui”的情况（例如被误加进组的进程），
也挡住 socket 被误 `chmod 0666` 时的横向访问。

## 4. 动作白名单 v3

白名单只有这 9 个名字，登记在 `probe_helper/actions.py::SPECS`；未知动作 404，
不做前缀/正则匹配，不接受“动作名 + 参数内联”。`params` 是闭集合，`optional` 才是可省略键。

| 动作 | 参数 | 行为 | 语义 |
| --- | --- | --- | --- |
| `ping` | `{}` | 已实现 | `{"pong":true,"service":"probe-helper","version":"0.1.0"}` |
| `config.validate` | `{"path": "/xbits/etc/*.json"}` | 已实现 | `probe --check-config <realpath>` → `{path,exit_code,valid,stderr_tail}` |
| `config.validate_content` | `{"content": "<json text>"}` | 已实现 | 草稿 → `--check-config` → 删草稿；`{valid,exit_code,stderr_tail}` |
| `config.apply` | `{"content", "expected_revision"?, "restart"?}` | 已实现，受 `HELPER_ALLOW_CONFIG_APPLY` | 校验 → 备份 → 原子替换 → `{path,revision,previous_revision,backup,restarted}`（§7.2） |
| `config.revisions` | `{}` | 已实现 | `{revisions:[{revision,size,created_at}],active}`（不返回正文） |
| `config.rollback` | `{"revision": "<sha256>", "restart"?}` | 已实现，受 `HELPER_ALLOW_CONFIG_APPLY` | 备份当新内容 apply，结果多 `rolled_back_from` |
| `system.restart_probe` | `{}` | 已实现但默认关闭 | `{unit,exit_code,stderr_tail}`（`HELPER_ALLOW_RESTART=1` 才可用） |
| `version` | `{}` | 已实现（只读） | 版本清单：`helper_version/probe_bin/probe_version/probe_error/socket/actions/apply_enabled/restart_enabled/upgrade_enabled`（§14.1） |
| `upgrade.probe` | `{"artifact_path", "sha256", "restart"?}` | 登记且校验入参，**本期固定 501** | 入参/路径/校验和/大小校验 → `501 unsupported`；不下载、不替换（§14.2） |

补充约定：

- `config.validate` / `config.validate_content` 的 `exit_code` 原样回传 `0`（通过）/
  `2`（配置非法），两者都算“调用成功”，由 BFF 决定 200 还是 422；其余退出码视为
  helper 或 probe 异常 → `upstream_failed`（502）。`stderr_tail` 截取尾部 4096 字符。
- `config.apply` / `config.rollback` **没有** `path` 参数：正式落点固定，越界无处可传。
- `restart` 只接受 JSON `true`/`false`；省略等价于 `false`，`1`/`"true"`/`null` 一律
  `invalid_params`（不做宽松转换）。
- 写路径的 `content` 上限由帧上限推导：`min(1 MiB, (HELPER_MAX_FRAME_BYTES -
  1024 B) × 7/8)`（1024 B 是帧封套预算，1/8 留给缩进/换行/引号等正常转义），默认
  64 KiB 帧 → 56448 B。BFF 要推大草稿必须调大 `HELPER_MAX_FRAME_BYTES`；只调
  `MAX_CONTENT_BYTES` 没有意义，有效值见 `--check` 的 `config.max_content_bytes`。
- `system.restart_probe` 的 argv 是常量 `["/usr/bin/systemctl","restart","probe.service"]`，
  unit 名不可由参数覆盖；重启开关关闭时**完全没有子进程**产生。
- `ping` 不触发任何子进程，可用于 BFF 启动时的自检（T-38 之后接入）。
- `version` 是唯一的**版本真源**：`helper_version` 来自包 `__version__`，`probe_version`
  来自固定 argv `[probe_bin, "--version"]`；probe 不可用不影响动作成功（§14.1）。
  它不写盘、不重启，可用于部署后自检与设置页的“版本”卡片。
- `upgrade.probe` 本期**只校验不实施**：参数集合封闭、错误码固定，全部校验通过后回
  `501 unsupported`；`ActionSpec.implemented` 只用于让 `--check` 的 `unsupported_actions`
  如实列出它，**不参与分派**：动作自己的分支负责“先校验、后 501”（§14.2），登记了却
  没有分派分支的动作由 `invoke` 末尾的默认拒绝兜底（501，“registered but has no
  dispatch branch”），绝不因为 `implemented=False` 就跳过入参校验或兜底调 restart。
- 每个动作的参数集合是封闭的：`frozenset` 比对缺失/多余键，错误信息只列键名。

## 5. 路径校验（`config.validate` 的 `path`）

只有 `config.validate` 接受 `path`；`config.apply`/`rollback` 的落点是常量（§7）。
请求里的 `path` 依次过这些检查（`validate_config_path`），任一失败 → `path_not_allowed`：

1. 必须是字符串、非空、≤ 4096 字符，不含 `\x00`、换行、制表符；
2. 必须绝对路径（`/` 开头）；
3. 按 `PurePosixPath(raw).parts` 检查，含 `..` 段直接拒绝（不做 “归一化后再放行”，
   避免“看起来合法”的写法掩盖越界意图）；
4. 字面量必须以 `.json` 结尾；
5. `realpath(path)` 必须以 `realpath("/xbits/etc")` 为前缀（`commonpath` 语义，
   不是字符串 `startswith` 的近似判断）；等于目录本身也拒绝；
6. `realpath` 结果同样必须以 `.json` 结尾（防止 `.json` 符号链接指向 `/etc/shadow`）；
7. 目标必须是**已存在的普通文件**（`S_ISREG`），目录/FIFO/设备一律拒绝。

因此：

- `/xbits/etc/probe.json` ✅
- `/xbits/etc/../etc/passwd` ❌（`..`）
- `/xbits/etc/link.json -> /etc/shadow` ❌（realpath 越界且非 `.json`）
- `/tmp/probe.json` ❌（不在白名单目录）
- `/xbits/etc/probe.conf` ❌（后缀）
- `/xbits/etc` ❌（不是文件）

`/xbits/etc` 是**协议常量**，不接受环境变量覆盖；`Settings.validate()` 即使收到
其它值也会拒绝启动。

## 6. 子进程纪律

```python
subprocess.run(argv_list, capture_output=True, timeout=10, check=False, env=allowlisted_env)
```

- 只用 list argv，**禁止** `shell=True`、禁止 `str` 命令、禁止字符串拼接；
- argv 元素来自常量 + 已校验的 `realpath`，不接受用户提供的可执行文件或 flag；
- 环境变量白名单：`PATH` 固定，只透传 `PROBE_API_TOKEN`（probe 的
  `--check-config` 支持该 env 覆盖）；`systemctl` 只透传 `SYSTEMD_LOG_LEVEL`/`LANG`；
- 输出只回尾部 4096 字符，避免把整份 stderr 塞进 64 KiB 帧；**先脱敏后截断**
  （`proc.redact_tail()`）：先 `tail_text` 会把某行从中间切开，行首的
  `token`/`secret` 关键词随之消失，整行就不再命中掩码规则；更细的关键词表见 §7.4；
- 超时 → `upstream_timeout`（504）；`FileNotFoundError`/`OSError` → `upstream_failed`。
- `argument injection` 风险面：`path` 已 realpath 且以 `/` 开头，不会被当成 flag；
  动作参数集合封闭，也不存在“额外 flag”通道。

日志（stderr → journald）只写：动作名、请求 `id`、对端 uid、错误码、退出码、
stderr 尾部（截断）。**不写**配置正文、不写 `PROBE_API_TOKEN`、不写请求原文。

## 7. 配置写路径（`config.validate_content` / `config.apply` / `config.revisions` / `config.rollback`）

新内容由**请求携带**（BFF 的草稿正文），helper 不再去某个路径找文件：这样“校验的
字节”和“写入的字节”是同一次请求里的同一份内容，没有 TOCTOU 窗口。

| 动作 | 参数 | 结果 |
| --- | --- | --- |
| `config.validate_content` | `{"content": "<raw json text>"}` | `{valid, exit_code, stderr_tail}` |
| `config.apply` | `{"content", "expected_revision"?, "restart"?}` | `{path, revision, previous_revision, backup, restarted}` |
| `config.revisions` | `{}` | `{revisions:[{revision,size,created_at}], active}` |
| `config.rollback` | `{"revision": "<sha256>", "restart"?}` | `config.apply` 的结果 + `rolled_back_from` |

`content`：1 B..`config.max_content_bytes`（按 UTF-8 字节计；默认 64 KiB 帧时
56448 B，即 §2 的帧推导上限）。空/超限 → `invalid_content`(400)；
不是字符串 → `invalid_params`(400)。helper 不做 JSON 语义解析——那是 probe 的职责，
helper 只把它安全地交给 `probe --check-config`，从而不可能与 probe 的 schema 漂移。

### 7.1 `config.validate_content`

1. 写草稿 `/run/probe-helper/drafts/draft-<pid>-<rand>.json`：目录 `0700`、文件
   `0600`、`O_CREAT|O_EXCL|O_NOFOLLOW`、`fsync(fd)`；
2. `[probe_bin, "--check-config", <draft>]`（list argv、白名单 env，见 §6）；
3. **无论结果**都删草稿（草稿里是完整配置正文）；
4. 退出码 `0`（`valid=true`）/ `2`（`valid=false`）原样返回，其它 → `upstream_failed`(502)。

草稿目录由 helper 启动时创建（`0700 root:root`，`RuntimeDirectory=probe-helper` 之下）；
`--check` 不创建任何目录或文件。

### 7.2 `config.apply`

目标**固定** `/xbits/etc/probe.json`（`CONFIG_TARGET`）：动作参数里没有 `path`，
传了就 `invalid_params`（参数集合是闭集）。序列（全程在 helper 内，无 shell）：

1. 取 `/run/probe-helper/apply.lock`（`0600`）的 `flock(LOCK_EX)`，等待上限 15s
   （比子进程硬上限 10s 多 5s，正常排队应能等到前一个 apply 做完），
   拿不到 → `409 apply_busy`（阻塞但有界，不用无限期等）；
2. 确认 `/xbits/etc` **已存在**（部署提供；缺失 → 502，helper 绝不用 0700 自动创建，
   否则非 root 的 probe 无法遍历）；读当前内容（先 `lstat` 只接受普通文件，再用
   `O_NOFOLLOW|O_NONBLOCK` 打开：FIFO 必须**不阻塞**才能拒绝，否则一个 BFF 可写的
   路径就能把单线程 helper 挂死；`O_NONBLOCK` 同时关掉 `lstat`→`open` 的 TOCTOU 窗口；
   >1 MiB 直接 502），`current_revision = sha256(current)`；目标不存在时
   `current_revision=""` 且不产生备份；
3. 传了 `expected_revision` 且 ≠ `current_revision` → `409 revision_conflict`（不落盘，
   不调用 probe）；`expected_revision=""` 的语义是“目标必须不存在”，与
   `previous_revision=""` 对称，供首 apply 使用；
4. 按 §7.1 校验新内容；`valid=false` → `422 config_invalid`，`stderr_tail` 拼进
   `error.message`（封套只有 `{code,message}`，这是唯一能带出定位信息的位置），**不落盘**；
5. 备份当前内容到 `/xbits/etc/.revisions/<current_revision>/probe.json`
   （目录 `0700`、文件 `0600`、`O_EXCL|O_NOFOLLOW` + `fsync(文件)` + `fsync(目录)`；
   同一 revision 重复出现时只刷新 mtime，不重写内容）。**备份目录的 fsync 是致命的**：
   它发生在正式 replace 之前，目录项没落盘就去换正式文件，掉电会同时失去旧内容与
   回滚点（QA P3）；`fsync` 失败（包括 `os.open(dir)` 打不开——那同样意味着“无法确认
   目录项落盘”，旧实现静默 return 是个漏洞）→ 502，本次新建的备份文件与目录一并清掉，
   目标不动。**新建目录项**同样要落盘：`.revisions` 与 `<sha256>` 两层里凡是由这次
   apply 新建的，都要 `fsync` 目录本身 + 父目录（父目录链也是 replace 前 fatal），
   否则“目录项在页缓存里、目标已换”就是掉电后同时失去旧内容与回滚点（QA S2/S3）；
6. 写 `<dir>/.probe.json.tmp-<pid>-<rand>`（`0600`、`O_EXCL|O_NOFOLLOW`、`fsync`），
   **在 tmp 上**先 `fchown(0, HELPER_CONFIG_GROUP)` + `fchmod(0640)`，再 `os.replace`
   原子替换，最后 `fsync(目录)`。权限在替换前就设好，目标从出现的第一刻就是
   `0640 root:<HELPER_CONFIG_GROUP>`，不存在“先 0600 再 chmod”的窗口；replace
   成功后的目录 fsync 失败（EIO/文件系统不支持）**只告警不抛**：内容已经落盘，
   此时回 502 会让调用方删掉刚记录的旧内容备份；
7. `.revisions/` 只保留最新 20 个（按备份文件 mtime 排序；只数 64 位小写 hex 目录名，
   其它条目一律忽略、不删）；**active revision 永不裁剪**，否则 apply A→B→A 后
   唯一可回滚的 A 备份会被当成最旧条目删掉。裁剪在第 6 步 replace **之后**跑，因此是
   **best-effort**：`.revisions/` 被换成普通文件、不可读等维护性错误只记 warning，
   不影响 apply 的返回值——被裁剪的只是历史备份，配置本身已经落盘（QA S1）。因此也
   **不做** `.revisions/` 的事前预检：首写（`current=None`）本来就不写备份，让备份目录
   的坏状态把它挡成 502 没有收益；
8. `restart=true` 且 `HELPER_ALLOW_RESTART=1` → 执行 §4 的固定 restart；
   否则 `restarted=false`（请求了但开关关着**不是**错误，且不产生任何子进程）；
9. 失败：tmp 删掉、本次新建的备份删掉、目标保持旧内容。这条管到 replace 之前
   （校验、备份、写 tmp/replace 本身）。备份的**目录 fsync** 也在这个范围内（致命）；
   replace 是**提交点**，之后只剩 best-effort 维护，一律不得把“已落盘”报成 502：
   第 6 步（正式目标）的目录 fsync 失败只告警；第 7 步的裁剪失败只告警
   （`UpstreamFailedError`/`OSError` 都被吞掉）；第 8 步 restart 是唯一例外
   ——配置已经落盘而服务没起来，会回 `502 upstream_failed`，message 里带新 revision
   和“已应用”的事实，BFF 不能把它当成“没写成功”。
   同理**提交点之前**的失败必须诚实：有 current 时若 `.revisions` 已是普通文件/
   符号链接，备份写不了 → 直接 502 且目标不动（此时报错是真的没写，不是谎报）。

`revision` = 内容的 `sha256` 小写 hex（不含时间戳），同内容同 revision，因此备份是
**内容寻址**的，rollback 可以按内容定位。

### 7.3 `config.revisions` / `config.rollback`

- `config.revisions` 与 apply **共用同一把 apply 锁**（拿不到同样 409 `apply_busy`）：
  保证 `active` 与列表来自同一时刻，不会读到“新备份 + 旧 active”的中间态。
  它只列 `.revisions/` 下形如 `<sha256>/probe.json` 的条目，按
  `created_at`（备份文件 mtime，UTC ISO8601，秒精度）倒序；`size` 是备份字节数；
  `active` 是当前 `/xbits/etc/probe.json` 的 sha256（不存在时 `""`）；**不返回任何配置正文**。
  `.revisions/` 本身与 `<sha256>/` 子目录都必须用 `lstat` 确认为**真目录**：符号链接
  一律不算条目（列表/裁剪/回滚都只信真目录），`.revisions/` 被换成符号链接时整个
  动作回 502（`refusing to use a symlinked revisions directory`）。只对末段做
  `O_NOFOLLOW` 不够：中间层被换成攻击者可写的目录时，列表与回滚都会读到别人选定的内容。
  列表只跳过**真的不在了**的条目（`ENOENT`：listdir 之后被裁剪掉是正常竞态）；
  `EACCES`/`EIO` 这类真故障必须 502 —— 把“备份目录读不了”静默当成“没有历史”会让
  BFF 判定不可回滚（QA S3）。`_prune_revisions_best_effort` 在 replace 之后调用同一
  段逻辑，那里的同类错误按提交点纪律降级为 warning（见 §7.2 第 9 步）。
- `config.rollback` 的 `revision` 必须是 64 位小写 hex（否则 `invalid_params`）；
  备份不存在也按 `invalid_params`(400) 返回（BFF 重新拉列表再试，语义上不是“服务端坏了”）；
  **回滚必须自己再判一次 `.revisions/<sha256>` 是真目录**：列表/裁剪会跳过符号链接，
  但回滚按名字直接读文件，少这一道的话一个指向 BFF 可写目录的符号链接就能把攻击者
  选定的内容当“历史版本”写进正式落点（QA S3）；
  **读到内容后必须校验 `sha256(content) == revision`**：备份是内容寻址的，字节与目录名
  不符说明它被改写/损坏（`.revisions` 是 `0700 root`，只有 helper 与 root 能写），
  此时回 `502 upstream_failed` 并拒绝回滚——绝不把一个“不是它声称的版本”的配置写进
  正式落点（QA P3）；
  随后把备份内容当新内容走一遍 §7.2（会**再产生**一条 revision 记录），
  结果里多一个 `rolled_back_from`。

### 7.4 开关与审计

- `HELPER_ALLOW_CONFIG_APPLY=0` → `config.apply` 与 `config.rollback` 都回
  `501 unsupported`。同一个开关管同一条写路径，避免“关了 apply 但还能回滚”的口子。
- 每次 apply/rollback 在 journald 追加一行：动作、目标、旧/新 revision、备份路径、
  是否重启；不落单独审计文件（F-33 再决定）。配置正文与 `PROBE_API_TOKEN` 永不入日志。
- 返回给 BFF 的 `stderr_tail` 在离开 helper 前按行掩码：行内出现
  `token|secret|password|passwd|api[_-]?key|authorization|bearer|cookie|credential|session`
  （大小写不敏感）就整行替换为 `[redacted: ...]`，保留行数与换行；probe 的 422 报错
  经常把配置值原样打出来，也可能把请求头（`Authorization: Bearer ...`、`Cookie: ...`）
  带出来，所以凭证类关键词必须覆盖请求头/会话/身份（QA P3）；宁可多掩一行，也不漏一个
  `Bearer`。
  **顺序是“先脱敏、后截断”**（`proc.redact_tail()`）：先截尾部会把被切断的那一行
  从中间切开，行首的关键词随之消失，整行就不再命中掩码规则——密钥会原样回传。
- 对端 uid/pid 由 §3 的鉴权日志行（`action=... peer_uid=...`）给出，不与配置内容同行。

## 8. `--check` 契约

`probe-helper --check`（以及 `python -m probe_helper --check`）：

- 校验 socket 路径（绝对、≤100 字节、父目录存在）、uid/gid 可解析、
  `HELPER_CONFIG_GROUP` 可解析（组名写错必须在这里失败，否则 apply 出来的
  `0640 root:<group>` probe 读不到）、`probe` 二进制的 **lstat 级安全判据**（见下）、
  `HELPER_ALLOW_RESTART`/`HELPER_ALLOW_CONFIG_APPLY` 合法（重启开启时还要求
  `/usr/bin/systemctl` 可执行）、帧上限/超时范围、日志级别；
- 通过 → 退出 0 并在 stdout 打印配置摘要 JSON（`status/service/version/socket/
  peer/probe/config/versions/upgrade/limits/actions/unsupported_actions/
  apply_enabled/restart_enabled/upgrade_enabled`），
  其中 `config` 含 `group/group_gid/target/revisions_dir/drafts_dir/lock/
  keep_revisions/max_content_bytes`，`max_content_bytes` 是按当前
  `HELPER_MAX_FRAME_BYTES` 推导出的**有效**上限（§2/§7）；
  `versions` 与 `upgrade` 两段见 §14.6（`versions.probe_version` 恒为 `null`，
  `upgrade.implemented` 恒为 `false`）；**不创建 socket、不建目录、不调用 probe**；
  顶层 `apply_enabled`/`restart_enabled` 是 `HELPER_ALLOW_CONFIG_APPLY`/
  `HELPER_ALLOW_RESTART` 的取值快照（与 `version` 动作同源）：BFF 能力矩阵据此判断
  “写配置/重启”是否开放，而不是看 socket 在不在；
- 失败 → stderr 一行 `error: ...`，退出 2（与 BFF 的 `manger --check` 对齐）。

### 8.1 `probe_bin` 的安全判据（QA S3）

helper 以 **root** 执行 `probe_bin`，所以它不能只看 `-x`（只查可执行会放过下面
这些部署形态）：`settings.check_probe_binary()` 用 **`lstat`**（不跟随符号链接）逐项判：

| 判据 | 拒绝的部署形态 |
| --- | --- |
| `S_ISREG` | 符号链接 / 悬空链接（实际执行另一个文件）、FIFO、目录、设备 |
| `st_nlink == 1` | 硬链接（第二个名字可能在 BFF/本地用户可写的目录，校验的字节与执行的字节会分叉） |
| `st_uid == 0` | 非 root 属主（别人能替换/改写这份二进制） |
| `(st_mode & 0o022) == 0` | 组/其他可写（同组用户或任何本地用户能改掉 root 将要执行的二进制） |
| `st_mode & 0o111` 且有 `X_OK` | 没有执行位（旧行为保留） |

判据分两层：`check_probe_binary_stat()` 只读 `lstat` 结果（纯函数，测试可构造 `st_uid`
而不需要 root/chown），`check_probe_binary()` 负责 `lstat` + `os.access(X_OK)`。

`HELPER_PROBE_BIN_ALLOW_NONROOT=1` 是**测试/开发专用**放宽：只在 `geteuid() != 0` 时
把当前 euid 追加进合法属主集合（CI 用 runner 自己 uid 建的替身二进制）。helper 以
root 运行时它是**空操作**：生产无法用 env 让 root 去执行别人拥有的二进制。真机验收
（`verify-helper.sh` section `0b`）仍然只接受 root 属主，并把部署里出现这个开关
（env 文件或 systemd `Environment`）判成 FAIL。

`--check` 与真实启动走同一套判据（§8 开头），并且 **`--skip-helper-check` 时脚本仍
自己判一次**：验收不依赖 helper 二进制存不存在。

## 9. 部署

```text
/opt/probe-helper/                 # 只读（ReadOnlyPaths）
├─ DESIGN.md
├─ ACCEPTANCE.md                   # T-38 验收清单/排查/结果记录
├─ deploy/probe-helper.service
├─ deploy/probe-helper-upgrade.conf  # 启用升级时才装的 drop-in（§14.5；双路径）
├─ deploy/verify-helper.sh         # T-38 真机验收脚本（root 运行，默认只读）
└─ venv/                           # 只装标准库包，无第三方运行时依赖
/etc/probe-helper/env              # EnvironmentFile=-，仅 root 可读
/run/probe-helper.sock             # 0660 root:probe-ui
/run/probe-helper/                 # RuntimeDirectory，0755，root 私有内容
├─ drafts/                         # 0700，校验用草稿（用完即删）
└─ apply.lock                      # 0600，flock 串行化 apply
/xbits/etc/probe.json              # 唯一可写落点：0640 root:probe
/xbits/etc/.revisions/<sha256>/    # 0700，备份 probe.json（0600），保留最新 20 个
/var/lib/probe-helper/             # 升级骨架（T-41）：部署创建，0700 root:root
├─ updates/                        # 0700 root:root，root/运维落盘 artifact（helper 只读）
│  ├─ allowlist.json               # 0600 root:root，允许升级的内容 sha256（信任根，§14.5）
│  └─ probe-<version>-<arch>       # 名字随意，只认内容；末段不得是符号链接/硬链接
└─ releases/                       # 0700 root:root，实现期写旧二进制备份（本期不写）
```

`/xbits/etc` 本身由部署/安装脚本创建（probe 需要能遍历），helper **不创建**它：
目录缺失时 apply/rollback 直接 502，避免用 0700 root 建出一个 probe 读不到的上层目录。
`--check` 也不创建任何目录。

安装顺序：`probe.service` → `probe-helper.service` → `probe-ui.service`
（unit 里 `After=probe.service`、`Before=probe-ui.service`）。

升级目录 `/var/lib/probe-helper/{updates,releases}` 也由部署创建
（`install -d -m 0700 -o root -g root`），helper **不创建**它们；目录缺失时
`upgrade.probe` 的路径校验会回 `path_not_allowed`（§14.5）。artifact 与
`allowlist.json`（`0600 root:root`）**只由 root/运维落盘**，BFF 不写这个目录。

启用升级（`HELPER_ALLOW_UPGRADE=1`）前必须额外安装 drop-in
（`deploy/probe-helper-upgrade.conf` →
`/etc/systemd/system/probe-helper.service.d/10-probe-helper-upgrade.conf`），它把
`dirname(probe_bin)` 与 `/var/lib/probe-helper/releases` **一起**加进可写集合；
主单元文件本身保持只读路径集合不变（§14.5）。

真机验收：`sudo /opt/probe-helper/deploy/verify-helper.sh` 只做只读检查；
完整验收（含 `config.apply` 写路径与 `system.restart_probe`）只在一次性验收机加
`--apply-test --restart-test` 执行。清单、预期输出与失败排查见 `ACCEPTANCE.md`。

`RuntimeDirectoryMode` 保持 `0755`：该目录里只有 `drafts/`（0700）与 `apply.lock`
（0600），文件名是 `draft-<pid>-<rand>.json`/`apply.lock`，不含任何敏感内容；
socket 在 `/run/probe-helper.sock`，不依赖这个目录的权限。收紧到 0700 没有安全收益，
只会在排障时多一层权限门槛。

部署参数全部走 `/etc/probe-helper/env`（`EnvironmentFile`），默认值如下：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `HELPER_SOCKET_PATH` | `/run/probe-helper.sock` | 必须是绝对路径，≤100 字节 |
| `HELPER_ALLOWED_UID` | `probe-ui` | 用户名或数字 uid |
| `HELPER_ALLOWED_GID` | `probe-ui` | 组名或数字 gid |
| `HELPER_ALLOW_ROOT` | `1` | root 自身是否放行 |
| `HELPER_PROBE_BIN` | `/usr/local/bin/probe` | probe 二进制绝对路径；装在别处必须覆盖；必须 **root 所有 + 单链接 + 组/其他不可写**（§8.1） |
| `HELPER_CONFIG_GROUP` | `probe` | 配置文件的属组（`0640 root:<group>`）；组名必须存在 |
| `HELPER_PROBE_BIN_ALLOW_NONROOT` | `0` | **仅 CI/开发机**：非 root 运行时额外接受“当前 euid 拥有的”probe 二进制；root 运行时无效，生产部署不得设置（§8.1，验收脚本判 FAIL） |
| `HELPER_ALLOW_CONFIG_APPLY` | `1` | 是否开放 `config.apply`/`config.rollback`（同一个开关） |
| `HELPER_ALLOW_UPGRADE` | `0` | 是否开放 `upgrade.probe` 的入参/路径校验（本期通过校验也仍回 501，§14） |
| `HELPER_ALLOW_RESTART` | `0` | 是否开放 `system.restart_probe`（也是 apply 的 `restart=true` 前提） |
| `HELPER_MAX_FRAME_BYTES` | `65536` | 帧上限，允许 1 KiB..1 MiB；同时决定 `content` 有效上限 |
| `HELPER_REQUEST_TIMEOUT_S` | `5` | 读帧超时（**整帧总预算**，不是每次 recv） |
| `HELPER_SUBPROCESS_TIMEOUT_S` | `10` | 子进程硬上限 |
| `HELPER_LOG_LEVEL` | `INFO` | DEBUG/INFO/WARNING/ERROR/CRITICAL |

`HELPER_SOCKET_PATH`、`HELPER_ALLOWED_*`、`HELPER_CONFIG_GROUP`、
`HELPER_ALLOW_RESTART`、`HELPER_ALLOW_CONFIG_APPLY`、`HELPER_ALLOW_UPGRADE` 的取值限制写在
`settings.py::Settings.validate()`；`HELPER_PROBE_BIN_ALLOW_NONROOT` 只用于 CI/开发机
（§8.1：root 运行时是空操作）；`--check` 与启动共用同一套校验。
`/xbits/etc`、`.revisions`、草稿目录、锁路径以及升级目录
`/var/lib/probe-helper/{updates,releases}` 都是**协议常量**，不提供环境变量覆盖；
测试通过 `Actions`/`ConfigStore` 的构造参数注入临时路径，生产环境无法用 env 放宽。

systemd 加固与理由（`verify-helper.sh` 按 `systemctl show` 的**合并后生效值**逐项断言，
缺失/放宽都是 FAIL，并单独扫 drop-in 的复位行；只看主 unit 文件的 grep 会漏掉 drop-in 覆盖）：

| 指令 | 理由 |
| --- | --- |
| `User=root` | 唯一需要特权的动作（写 `/xbits/etc`、`systemctl restart`） |
| `ProtectSystem=strict` + `ReadWritePaths=/xbits/etc /run` | 除配置与 socket 外全只读；`/etc`、`/usr` 不可写。升级目录（`/var/lib/probe-helper`）与 probe_bin 目录（`/usr/local/bin`）**都不在主单元里**：`upgrade.probe` 是 501、不写盘，而 `ReadWritePaths=` 指向不存在的目录会让 unit 起不来。启用升级的机器才安装 `deploy/probe-helper-upgrade.conf`（drop-in 追加 `ReadWritePaths=<probe_bin 目录> /var/lib/probe-helper/releases`，§14.4）|
| `ProtectHome=yes` / `PrivateTmp=yes` | 不碰用户目录，tmp 私有 |
| `ReadOnlyPaths=/opt/probe-helper` | 代码目录不可被自己改写 |
| `RestrictAddressFamilies=AF_UNIX` | 不监听、不外连；`systemctl` 也只走 UNIX socket |
| `CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER` | chown socket/配置 + 原子替换够用；`systemctl` 以 uid 0 走 systemd 的 UNIX socket，不需要额外 capability |
| `SystemCallFilter=@system-service` | 屏蔽 mount/ptrace 等无关系统调用（`SystemCallErrorNumber=EPERM`） |
| `NoNewPrivileges=yes` / `RestrictSUIDSGID=yes` | 不产生新的提权面 |
| `UMask=0077` | 新建文件默认 0600，显式 chmod 才放宽 |

> `SystemCallFilter` 与 capability 限制在真机上必须用 T-38 的重启路径验收一次；
> 若 `systemctl` 因 seccomp/权限失败，先放宽 `SystemCallFilter`，不要放弃加固项。

## 10. 威胁模型

| 威胁 | 处置 |
| --- | --- |
| BFF 被拿下 | 攻击者最多能调用 9 个动作：validate 任意 `/xbits/etc/*.json`、validate_content（有效上限随帧上限推导，默认 56448 B）、apply/rollback（固定主配置 + 备份 + revision）、revisions（只列元数据）、restart（默认关闭）、version（只读）、upgrade.probe（默认关闭；打开也只做只读校验后 501）、ping；无 shell、无任意路径读写 |
| 本机其它用户 | socket `0660 root:probe-ui` + `SO_PEERCRED` 双闸门；未授权直接 403 |
| 同组恶意进程伪装 BFF | 能调用白名单动作（设计上无法区分同 uid 的两个进程）；因此 apply/rollback 做备份 + revision（可审计、可回滚），BFF 侧再加 CSRF/会话校验 |
| 路径穿越 / 符号链接 | `config.validate`：realpath + 前缀比较 + `.json` 双重校验，`..` 直接拒绝；写路径：落点是常量 + `O_NOFOLLOW`（目标/备份/锁都是），符号链接直接 502；`upgrade.probe`：artifact 必须在 `/var/lib/probe-helper/updates` 内，末段符号链接与硬链接（`st_nlink != 1`）一律拒绝（§14.2/§14.5） |
| probe 二进制被别名/改写 | helper 以 root 执行 `probe_bin`：启动与 `--check` 都用 `lstat` 要求**单链接普通文件 + 属主 root + 组/其他不可写**，符号链接/FIFO/目录/硬链接直接拒绝（§8.1）；`verify-helper.sh` section `0b` 独立再判一次（`--skip-helper-check` 也判）；实现期的替换仍按 §14.4 的 `O_NOFOLLOW`/`openat2` 闭环 |
| 参数注入 | 动作参数封闭集合，argv 常量，草稿路径由 helper 自己生成（`--check-config <tmp>`，前缀 `-` 不可能出现在首字符），无 shell |
| 大帧/慢连接 DoS | 64 KiB 帧上限（可配到 1 MiB）、正文上限由帧上限推导、5s 读超时、单线程串行、apply 锁 15s 有界等待 |
| apply 并发 | `flock(LOCK_EX)` 串行化（revisions 也拿同一把锁）；等不到 → 409 `apply_busy`，不做队列/重试 |
| 日志注入/泄密 | 不记录请求原文与配置正文；stderr 先按行掩码 token/secret/password/api_key，**再**截取尾部 4096 字符（先截断会切断关键词所在行、导致漏掩码）；备份路径只含 sha256 |
| 重放 | 无状态；validate/ping/version 幂等；apply 用 `expected_revision` 做乐观并发，restart 由 BFF 会话 + CSRF 控制（T-38） |
| 升级 artifact 投毒 | 只接受**已由 root/运维落盘**的本地文件（不下载、不接受 URL、**BFF 不写 updates/**），路径限定常量目录、末段不得是符号链接/硬链接、大小 ≤ 64 MiB；`sha256` 必须 64 位小写 hex。实现期的内容哈希判据是 root-owned `updates/allowlist.json`（`0600 root:root`）而不是 RPC 入参，“哈希不命中 allowlist 即拒绝”写成提交点之前的硬失败；签名/受控上传列为未来项（§14.4/§14.5） |

## 11. 模块结构

```text
src/helper/
├─ pyproject.toml             # setuptools + ruff/mypy/pytest 配置（无运行时依赖）
├─ requirements-dev.txt
├─ DESIGN.md                  # 本文件
├─ probe_helper/
│  ├─ __init__.py             # 版本 / 服务名 / 协议标识
│  ├─ __main__.py             # serve / --check
│  ├─ settings.py             # env → Settings，validate()（--check 与启动共用）
│  ├─ protocol.py             # 帧编解码、64 KiB/超时、错误码与信封
│  ├─ peer.py                 # SO_PEERCRED 读取 + PeerPolicy（可注入）
│  ├─ errors.py               # 动作层错误类型（code/status 与 protocol 对齐）
│  ├─ proc.py                 # 唯一的子进程出口（list argv / 白名单 env / 超时）
│  ├─ upgrade.py              # 升级骨架（T-41）：artifact 路径/校验和/大小校验 + allowlist 位置（只读）
│  ├─ configstore.py          # 草稿校验、原子 apply、备份/revision、rollback、flock
│  ├─ actions.py              # 白名单 registry、路径校验、restart、动作分派
│  └─ server.py               # 单线程 selectors accept 循环、socket 权限
├─ tests/                     # 不需要 root：临时 socket、注入 peer、mock subprocess
└─ deploy/
   ├─ probe-helper.service
   ├─ probe-helper-upgrade.conf  # 启用升级时才安装的 drop-in（追加 probe_bin 目录的写权限）
   └─ verify-helper.sh        # T-38 真机验收脚本
```

比 T-34 骨架多出的 `settings.py`：`--check` 与启动必须共用同一套解析/校验，
放进 `__main__` 会让它不可测、容易被复制成两份。

T-37 拆出的三个模块：`proc.py` 让“只有一个子进程出口”成为文件级事实（privilege
guard 只扫它）；`errors.py` 让 `actions` 与 `configstore` 不互相 import；`configstore.py`
把写路径从动作分派里隔离出来，可以用构造参数注入临时目录做完整测试。
T-41 新增 `upgrade.py`：artifact 的路径/校验和/大小校验与“本期 501”分开，
`actions.py` 只负责“纯内存形态 → 开关 → 文件系统”的顺序（§14.2）；
`upgrade.allowlist_path()` 只固定信任根的位置（本期不读）。

W33（QA S3）在 `settings.py` 内加了 `probe_bin` 的 lstat 判据
（`check_probe_binary_stat` / `check_probe_binary` / `probe_bin_allowed_owner_uids`，
§8.1）：判定本身是纯函数，`lstat` 与 `X_OK` 留在外层，测试可以在非 root 环境下构造
`st_uid`/`st_nlink` 覆盖全部分支。

## 12. 测试与 CI

`tests/`（不需要 root、不需要 probe、不建系统 socket）：

| 文件 | 覆盖 |
| --- | --- |
| `test_protocol.py` | 编解码、未知字段、坏 JSON、超长帧、`\n` 缺失、错误封套不变量、响应超限降级；`read_frame` 的**整帧总预算**（慢速分片：每次 recv 都在单次超时内但整帧读不完 → `TimeoutError`）、剩余预算交给 socket（`prepare`）的单调递减、无 deadline 时不碰 socket 超时 |
| `test_peer.py` | uid/gid/root 允许与拒绝、`struct ucred` 布局、名字解析失败 |
| `test_paths.py` | 合法路径、`..`、符号链接越界、非 `.json`、目录外、目录本身、缺失文件 |
| `test_actions.py` | 白名单现在 9 个名字（`version`/`upgrade.probe` 的登记与升级参数在 `test_version_upgrade.py`）、拒绝未知动作、参数缺失/多余/可选键、登记未分派的行为**默认拒绝**（`implemented` 真假都落到同一条“no dispatch branch” 501，绝不兜底 restart，QA S3）、写开关（`HELPER_ALLOW_CONFIG_APPLY`）、content 上限随帧上限推导、`restart` 开关与失败语义、mock subprocess 断言 argv 与 env、退出码映射、超时映射、stderr 截断与密钥掩码（`token|secret|password|passwd|api_key|authorization|bearer|cookie|credential|session`，QA P3）、**先脱敏后截断**的顺序（被截断切断的 token 行不得漏掩码）、干净输出不被误掩 |
| `test_config_store.py` | validate_content 成功/exit2/异常退出/超时/临时文件清理、content 边界（帧推导上限、UTF-8 字节计数）、apply（校验→备份→原子替换→`0640`/`0600`/`0700`、revision 语义）、expected_revision 冲突（含 `""` 首次/再次写）、非法内容不动目标、replace 失败清理、**备份目录 fsync 在正式 replace 之前失败 → 502 且目标不动**（含 `os.open` 失败：QA P3/S2）、**新建 `.revisions`/`<sha256>` 目录项在 replace 前 fsync 目录本身+父目录链**、正式 replace 后目录 fsync EIO/`os.open` 失败只告警并保留旧备份、replace 后 prune 失败只告警（`current=None` 首写与有 current 两种场景，`UpstreamFailedError`/`OSError`/条目 `EACCES` 都覆盖，QA S1/S3）、配置目录缺失不自动创建、符号链接/目录/超大目标拒绝、chown 分支、保留 20 个且跳过 active、锁冲突 `apply_busy`（含 revisions）与锁释放、revisions 列表/排序/忽略非 revision 条目/**只跳过 ENOENT、EACCES 一律 502**、revisions 根/`<sha256>` 子目录的符号链接拒绝（`lstat` 真目录，QA P3/S3）、FIFO 目标/备份不阻塞即 502（`O_NONBLOCK`+`lstat`）、rollback（新 revision + 格式/未知/符号链接文件/**符号链接 `<sha256>` 目录**/非目录条目 + **`sha256(content) != revision` → 502**）、422 stderr 密钥掩码 |
| `test_server.py` | 真实临时 UNIX socket 端到端：ping、config.validate、config.validate_content、config.apply + `revision_conflict`、config.revisions、version（含 `socket` 回显）、upgrade.probe（默认 501 / 非法 sha256 400）、未知动作、坏帧、超大帧、peer 拒绝（注入 fake `SO_PEERCRED`）、socket 权限 0660、读超时 408、**慢速分片在整帧预算内被 408 切断**（每 < timeout 发 1 字节）、SIGTERM 式 shutdown |
| `test_check.py` | `--check` 合法 → 0 + JSON 摘要（含 `config`/`apply_enabled`/`restart_enabled`/帧推导的 `max_content_bytes`/`version`/`upgrade`/`upgrade_enabled`；两开关默认 `true`/`false`，`HELPER_ALLOW_CONFIG_APPLY=0`/`HELPER_ALLOW_RESTART=1` 的 env 覆盖如实回显）；非法 probe/uid/gid/组名/socket/开关 → 2；不创建 socket、runtime 目录与升级目录 |
| `test_probe_bin.py` | `probe_bin` 的 lstat 判据（QA S3，§8.1）：单链接普通文件 + root 属主 + 组/其他不可写才通过；**符号链接（含悬空）、硬链接（`st_nlink=2`）、FIFO、目录、非 root 属主、组/其他可写、无执行位、缺失**逐项拒绝；`Settings.validate()` 与 `--check`（退出 2 + 文案）走同一套判据；`HELPER_PROBE_BIN_ALLOW_NONROOT` 的 env 解析与“**root 运行时是空操作**”的性质。非 root CI 下不 chown：属主分支用构造的 `stat`（只替换 `st_uid`），类型/链接数/权限位用真实文件（`symlink`/`os.link`/`os.mkfifo`/`chmod`） |
| `test_deploy.py` | 部署产物静态守卫（QA S1/S2/S3）：drop-in 只含 `[Service]` + `ReadWritePaths=<probe_bin 目录> /var/lib/probe-helper/releases`（**双路径**；负例：主单元不得出现任一，也不得出现整目录 `/var/lib/probe-helper`），主单元 `ReadWritePaths` 恒为 `/xbits/etc /run` 且注释指向 drop-in；`verify-helper.sh` 用文件事实判开关（`HELPER_ALLOW_UPGRADE=1` 时 helper 缺失也硬检查）、`ReadWritePaths` 归一化变体（`-` 前缀/尾随斜杠）、parent/`releases`/`updates` 0700 root 与 `allowlist.json` 0600 root 检查、`--self-test` 存在；加固项按 `systemctl show` **合并后生效值**逐项判缺失/放宽（含 `NoNewPrivileges`/`PrivateTmp`/`ProtectHome`/`ProtectSystem`/`UMask` 等，并扫 drop-in 复位行）、备份目录私有化（`create_backup_dir`/`private_dir_ok`/`path_under_roots`，负例：符号链接）、restart **绝不代跑 `systemctl restart`**（`restart_verdict`）、默认要求 helper 可执行（`--skip-helper-check` 才 SKIP）且**不再从 `PATH` 回退找 helper**、`config.target` 空值/与 `--config` 不一致 FAIL（`config_target_verdict` + `same_path`/`canonical_path`）、`ExecStart` 必须与 `--helper-bin` 同一文件（`exec_start_path`/`helper_path_verdict`）、health 地址推导失败不回退 8787（`api_url_valid`）；`ACCEPTANCE.md`/`DESIGN.md` 写着 drop-in/EROFS/`systemd-analyze security`/`allowlist.json` 0600 root:root/`releases` 0700 与“BFF 不写” |
| `test_version_upgrade.py` | `version` 动作的固定 argv/env（含 `min(subprocess_timeout, 3s)` 的短超时）、首行截断、stdout 密钥掩码、`probe --version` 失败/超时/缺失/空输出（动作仍成功 + `probe_error`）、`apply_enabled`/`restart_enabled`/`upgrade_enabled` 回显（默认 `true`/`false`/`false`，构造参数与 `HELPER_ALLOW_CONFIG_APPLY`/`HELPER_ALLOW_RESTART` env 覆盖）；`allowlist_path()` 指向 `<updates>/allowlist.json` 且本期一次 `open` 都没有；`upgrade.probe` 的登记/闭集参数、sha256 格式（大小写/长度/非字符串）、artifact 路径（相对/`..`/越界/符号链接越界/末段符号链接/硬链接（`st_nlink != 1`）/目录/缺失/目录本身）、大小（空/上限/超限/可注入上限）、`restart` 布尔、开关先于文件系统（monkeypatch `os.stat`/`realpath`/`open` 断言 0 次调用）、**合法临时 artifact（真实 tempfile 目录、单链接、限内大小）也只到 501**（不写盘），校验通过后 501（message 明确“shape/size validated；content sha256/signature not verified”）且无子进程无写盘 |

`.github/workflows/helper.yml`：path filter `src/helper/**`，ubuntu-24.04、Python 3.12，
守卫（tracked 文件后缀含 `.py/.md/.toml/.txt/.service/.conf/.sh`、无
`shell=True`/`setuid`、只许 `AF_UNIX`、unit 必须 `User=root`、主单元不得放开
`/usr/local/bin`、drop-in 必须同时有 `/usr/local/bin` 与 `releases` 那一行）→
脚本语法与纯函数自检（`bash -n` + `bash deploy/verify-helper.sh --self-test`，runner 自带
`shellcheck` 时 `--severity=warning -x`）→ `ruff check .` → `mypy` → `compileall`
→ `--check` 冒烟（含 `probe_bin` 的四条负例：非 root 属主 / 组可写 / symlink /
hardlink，替身二进制靠 `HELPER_PROBE_BIN_ALLOW_NONROOT=1` 放行——见 §8.1）
→ 真实 socket ping 冒烟 → `pytest --cov=probe_helper`（覆盖率门槛 85%）。CI 不执行
需要 root 的集成测试（真实 chown 到 `probe-ui`、真实 `systemctl restart` 由 T-38
在验收机执行 `deploy/verify-helper.sh`）。
本机若是非 Linux，`SO_PEERCRED` 用例自动 skip——helper 只部署 Linux，CI 才是判据。

本期 helper workflow 实跑（PR #97，run 51776183638）：**238 个用例通过，覆盖率
91.55%**（门槛 85%），ruff/mypy/compileall、`--check` 冒烟（含 `config` 字段、
帧推导的 `max_content_bytes` 与非法 `HELPER_CONFIG_GROUP` 反向断言）、真实 socket
ping 冒烟均通过；需要 root 的部分（真实 chown 到 `probe` 组、真实
`systemctl restart probe.service`）留给 T-38 在验收机执行。

QA S1 回归（PR #97）：新增 4 个用例——`current=None` 首写遇到不可用的 `.revisions`
（普通文件）必须 apply 成功且目标即新内容；有 current 的同类场景必须 502 且目标不动；
`_prune_revisions` 抛 `UpstreamFailedError`/`OSError` 的两种情形都只告警。

T-38 交付（本 PR）：`deploy/verify-helper.sh` + `ACCEPTANCE.md`，CI 追加
`Verify script syntax`（`bash -n`，runner 自带 `shellcheck` 时
`--severity=warning -x`）；脚本的 root/systemd 检查不在 CI 执行，验收记录按
`ACCEPTANCE.md` §7 回填。

T-41 骨架（本 PR）：新增 `version` 动作、`upgrade.probe` 的注册/校验/501、
`probe_helper/upgrade.py`、`--check` 的 `version`/`upgrade` 段、验收脚本 section `j`
与 `ACCEPTANCE.md` HA-24..HA-28。真实下载/替换/回滚仍未实现（§14.4），
因此 CI 的 `pytest` 里没有任何写 `/usr/local/bin` 的用例。

QA 第二轮（本 PR，W21）：升级写路径的前置条件补齐——`deploy/probe-helper-upgrade.conf`
（drop-in）、§14.4/§14.5 的“tmp 必须在 probe_bin 同目录 + 装 drop-in 才可升级 +
`systemd-analyze security` 影响”、§14.5 的信任根（`updates/` 0700 root:root、
`allowlist.json` 0600 root:root、BFF 不落盘）、`version` 的短超时
（`min(subprocess_timeout, 3s)`）与 stdout 掩码、501 文案改成
“shape/size validated; content sha256/signature not verified”。测试补
“开关关闭时 `os.stat`/`realpath`/`open` 零调用”、allowlist 路径、短超时与 501 文案断言。

QA 第四轮（本 PR，W33）：`probe_bin` 的 `--check` 校验从 `isfile + X_OK` 改成
`lstat` 判据（普通文件 + `st_nlink == 1` + `st_uid == 0` + 组/其他不可写，§8.1），
`verify-helper.sh` 新增 section `0b` 用 `stat -c '%f/%u/%h'` 独立再判一次（`--skip-helper-check`
时也判），并把部署里出现 `HELPER_PROBE_BIN_ALLOW_NONROOT=1`（env 文件或 systemd
`Environment`）判成 FAIL；CI 的 `--check` 冒烟补四条负例（非 root 属主 / 组可写 /
symlink / hardlink），socket 冒烟用 `HELPER_PROBE_BIN_ALLOW_NONROOT=1` 放行 runner
自己建的替身二进制；新增 `tests/test_probe_bin.py`（23 个测试函数 / 26 个用例：非 root
下用构造的 `stat` 字段覆盖属主分支，类型/链接数/权限位用真实文件，不 chown、也不
放宽生产判据），`tests/test_check.py` 追加 1 个参数化负例（非法的
`HELPER_PROBE_BIN_ALLOW_NONROOT` 值 → 退出 2）。

QA 第三轮（W23）：`drop-in` 补上第二个写路径
`/var/lib/probe-helper/releases`（§14.4 第 2 步备份旧二进制会 `EROFS`），并把
“不要放开整个 `/var/lib/probe-helper`（`allowlist.json` 信任根）”写成验收硬条件；
`verify-helper.sh` 的升级检查改成**文件事实驱动**（env 文件 / `systemctl show
Environment` / `--check` 任一为真，helper 缺失也硬检查），`ReadWritePaths` 按归一化
token 比较（`-` 前缀、尾随 `/`、`//`），新增 section `a2`（父目录/`releases`/`updates`
0700 root、`allowlist.json` 0600 root、拒绝符号链接）与 `--self-test`；`proc.py` 的
脱敏改为**先按行脱敏完整输出、再截断尾部**（`redact_tail` / `redact_first_line`，
避免截断切断 `token` 关键词导致漏掩码）；`upgrade.probe` 拒绝 `st_nlink != 1` 的硬链接
（实现期仍需 `O_NOFOLLOW`/`openat2` 闭环）。

## 13. 交接（T-35..T-38）

- **T-35**：无 helper 依赖，已完成。
- **T-36**：BFF `POST /config/validate` 走 `config.validate`；客户端超时 ≥ 15s
  （apply/rollback ≥ 30s，见 §2），把 `exit_code`/`valid`/`stderr_tail` 原样映射给
  前端（不要复刻 schema）。
- **T-37**：helper 侧已完成（§7）。BFF 侧要做的：
  `PUT /config/draft` 拿草稿 → `POST /config/validate`（可用 `config.validate_content`，
  免去 BFF 写临时文件）→ `POST /config/apply`（带 `content` 与最近一次读到的
  `expected_revision`，把 `409 revision_conflict` 映射成“配置已被别人改过，请刷新”；
  首 apply 可传 `""` = 目标必须不存在，正好对上上次返回的 `previous_revision`）
  → `GET /config/revisions` → `POST /config/revisions/{rev}/rollback`。
  `501 unsupported` 只在 `HELPER_ALLOW_CONFIG_APPLY=0` 时出现，BFF 要透传成明确提示。
- **T-38**：`POST /system/restart` 走 `system.restart_probe`；部署时设
  `HELPER_ALLOW_RESTART=1` 并在真机验收 seccomp/capability 限制（含 apply 的
  `restart=true` 路径）。验收脚本 `deploy/verify-helper.sh` 与清单
  `ACCEPTANCE.md` 已交付；CI 只校验脚本语法（`bash -n`/可选 `shellcheck`），
  真实 root/systemd 项由 owner/QA 在验收机执行并按 `ACCEPTANCE.md` §7 留档。
- 任何新增动作都必须先改 §4 表格 + `SPECS`，并补 `test_actions.py` 用例；
  不接受“临时多加一个 action”。
- **T-41**：helper 侧只交付骨架（§14）。BFF 侧：设置页“版本”卡片读 `version`
  （`probe_error` 非空只展示“版本不可用”，不要 5xx）；“升级”只把 `501` 透传成
  “升级未开放”的**能力开关**（类似 `restart_enabled=false`）而不是错误页。
  **BFF 不写** `/var/lib/probe-helper/updates/`：artifact 与 allowlist 只由 root/运维
  落盘（§14.5/§14.7）。

## 14. 版本清单与升级骨架（T-41）

本节冻结 `version` / `upgrade.probe` 的**协议**。本期只有 `version` 真正查询版本；
`upgrade.probe` 用来把“参数、路径、校验和、目录、上限、错误码”钉死，校验通过后固定
返回 `501 unsupported`——**不下载、不备份、不替换 `/usr/local/bin/probe`、不重启**。

不做的四件事（本期，也写进 ACCEPTANCE 的“未实现”说明）：

- 不下载、不接受 URL：artifact 由 **root/运维** 落盘到 `updates/`，BFF 没有写权限；
- 不复刻二进制校验（不跑 `<artifact> --version`）：那是实现阶段在**暂存**文件上做的；
- 不比对 artifact 内容的 sha256：本期只校验 `sha256` **参数格式**（§14.2 末段）；
- 不读 allowlist：内容哈希的信任根（`updates/allowlist.json`，`0600 root:root`）本期
  只钉位置与文件权限，比对属于实现阶段（§14.4/§14.5）。

### 14.1 `version`（只读）

```json
{"id":"v1","action":"version","params":{}}
```

```json
{"id":"v1","ok":true,"result":{
  "helper_version":"0.1.0",
  "probe_bin":"/usr/local/bin/probe",
  "probe_version":"probe 0.1.0 (contract v1)",
  "probe_error":null,
  "socket":"/run/probe-helper.sock",
  "actions":["config.validate","...","ping"],
  "apply_enabled":true,
  "restart_enabled":false,
  "upgrade_enabled":false
},"error":null}
```

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `helper_version` | string | 包 `__version__`（`probe_helper/__init__.py`），与 `--check` 的 `versions.helper_version` 同源 |
| `probe_bin` | string | `HELPER_PROBE_BIN`（`Settings.validate()` 已保证绝对路径 + 可执行） |
| `probe_version` | string \| null | `[probe_bin, "--version"]` 的**第一行** stdout（去空白、过 `redact_secrets()`、≤200 字符） |
| `probe_error` | object \| null | `{code,message}`，`code` ∈ `upstream_failed` / `upstream_timeout`；成功时恒为 `null`（字段始终存在） |
| `socket` | string | 当前 socket 路径（`HELPER_SOCKET_PATH`），方便 BFF 确认自己连的是哪个实例 |
| `actions` | string[] | 白名单顺序（与 `--check` 的 `actions` 一致） |
| `apply_enabled` | bool | `HELPER_ALLOW_CONFIG_APPLY` 的取值快照（写路径是否开放；默认 `true`） |
| `restart_enabled` | bool | `HELPER_ALLOW_RESTART` 的取值快照（`system.restart_probe` 与 apply 的 `restart=true` 是否开放；默认 `false`） |
| `upgrade_enabled` | bool | `HELPER_ALLOW_UPGRADE` |

纪律：

- argv 固定 `[probe_bin, "--version"]`，list argv、白名单 env（§6）、**短超时预算**
  `min(HELPER_SUBPROCESS_TIMEOUT_S, 3s)`（默认即 3s）：BFF 的读超时是 10s，helper 若
  也用 10s，只会在 BFF 已经 504 之后才回一个 `upstream_timeout`；不拼 shell、不接受
  参数覆盖。
- 超时 / 非 0 退出 / 无法执行 / 空输出：动作**仍然成功**（`ok=true`），
  `probe_version=null` 且带 `probe_error`。版本查询失败不是 helper 故障，BFF 不应因此
  5xx；设置页只展示“probe 版本不可用”。
- 非 0 退出的 message 带掩码后的 stderr 尾部（≤512 字符）；只取 stdout 第一行，
  stdout 也走**同一条**“先按行脱敏、再截断”的路径（`proc.redact_first_line()`，
  版本串也可能带 token）：先把**整段** stdout 按行掩码，再取第一个非空行截到 200 字符。
  反过来（先截 200 字符再掩码）会把行尾的关键词切掉，前面的密钥片段就原样回给 BFF。
- 该动作不写盘、不重启、没有除 `probe --version` 之外的子进程。
- `apply_enabled`/`restart_enabled`/`upgrade_enabled` 是**只读快照**（值来自
  `Actions` 的构造参数，即 `Settings`）：不新增权限，也不改变各动作自己的 501 判定；
  BFF 只用它画能力矩阵——否则“socket 在”会被误读成“写配置/重启可用”。

### 14.2 `upgrade.probe`（本期 501）

入参是闭集合：

| 参数 | 必填 | 约束 | 违反时的 code |
| --- | --- | --- | --- |
| `artifact_path` | 是 | 字符串、非空、≤4096 字符、无控制字符、绝对路径、无 `..` 段 | `invalid_params`（类型/空/超长）、`path_not_allowed`（相对/控制字符/`..`） |
| `sha256` | 是 | 64 位**小写** hex | `invalid_params` |
| `restart` | 否 | JSON 布尔；省略等价 `false`；`1`/`"true"`/`null` 一律拒绝 | `invalid_params` |

校验顺序（本期与实现期一致，BFF 可以照着做预检）：

1. **参数键集合**（闭集，多一个键就 400）→ `invalid_params`；
2. **纯内存形态校验**：`artifact_path` 类型/空/长度/控制字符/绝对/`..`、`sha256` 格式、
   `restart` 布尔 → `invalid_params` / `path_not_allowed`。**不碰文件系统**；
3. **开关**：`HELPER_ALLOW_UPGRADE=0` → `501 unsupported`（此时**不** `realpath`/`stat`
   调用方给的路径，避免把“某个 artifact 在不在”变成未开放动作的探测面）；
4. **路径**：`realpath(artifact_path)` 必须落在 `realpath(UPDATES_DIR)` 内、不能是目录本身、
   末段**不得是符号链接**、必须是已存在的普通文件、且**不得是硬链接**（`st_nlink == 1`）
   → 否则 `path_not_allowed`。硬链接意味着同一 inode 还有第二个名字，第二个名字可以在
   `updates/` 之外（BFF 可写的目录里），“校验的字节”与“稍后复制的字节”就不再是同一份，
   也等于绕过 allowlist。实现期还要用 `O_NOFOLLOW` / `openat2(RESOLVE_NO_SYMLINKS)` 在
   **打开时**闭环（`realpath`/`stat` 与 `open` 之间仍有 TOCTOU 窗口，本期 501 不做）。
5. **大小**：1 B..64 MiB（`MAX_ARTIFACT_BYTES`）→ 空文件/超限都是 `invalid_params`；
6. 以上全过 → `501 unsupported`，message 固定为“**shape/size validated**（带
   `realpath`/字节数/`sha256` 参数/`restart`），但 **content sha256/signature not
   verified**、replacement **not implemented**、nothing was written”。不写“artifact
   validation passed”：本期没有比对内容哈希，也没有签名校验，措辞不能让人以为已经验过。

错误码（稳定契约，BFF 按 code 分支）：

| code | status | 触发 |
| --- | --- | --- |
| `invalid_params` | 400 | 键集合/类型/`sha256` 格式/`restart` 非布尔/空 artifact/超过 64 MiB |
| `path_not_allowed` | 400 | 相对路径、控制字符、`..`、realpath 越界、目录本身、末段符号链接、硬链接（`st_nlink != 1`）、不是普通文件、不存在 |
| `unsupported` | 501 | 开关关闭；或校验全过但本期未实现 |

**本期不读 artifact 内容**：`sha256` 参数只校验格式，不比对文件哈希——比对属于实现阶段
（§14.4 第 1 步）。这条写死，避免把“501 前做了一半校验”误当成安全承诺。
**信任根是实现阶段的 root-owned allowlist**：内容 sha256 的判据是
`updates/allowlist.json`（`0600 root:root`，运维维护），RPC 入参的 `sha256` 只是
“请求方声明”。本期只固定 `upgrade.allowlist_path()` 这个名字，不读文件、不下载。

### 14.3 常量与开关

| 名称 | 值 | 可覆盖 |
| --- | --- | --- |
| `HELPER_ALLOW_UPGRADE` | `0` | 是（`_parse_bool`，与其它开关同一套解析） |
| `UPDATES_DIR` | `/var/lib/probe-helper/updates` | **否**（协议常量） |
| `RELEASES_DIR` | `/var/lib/probe-helper/releases` | **否**（实现期备份目录） |
| `MAX_ARTIFACT_BYTES` | `67108864`（64 MiB） | **否**（实现期也不放大：artifact 是单个二进制） |
| `ALLOWLIST_NAME` / `upgrade.allowlist_path()` | `<UPDATES_DIR>/allowlist.json` | **否**（信任根位置，`0600 root:root`） |
| `PROBE_VERSION_TIMEOUT_S` | `3.0`（`version` 超时取 `min(subprocess_timeout, 3s)`） | **否**（常量） |
| `HELPER_PROBE_BIN` | `/usr/local/bin/probe` | 是（既有行为；替换目标就是它） |

> 部署 env 里**没有** `HELPER_UPDATES_DIR`：这里的语义就是“固定常量”。
> `settings.UPDATES_DIR` 的值写死在代码里（与 `CONFIG_DIR` 同一纪律），`--check`
> 的 `upgrade.updates_dir` 只是把这个常量报出来；换目录需要改代码 + 本文件，
> 不是改 `/etc/probe-helper/env`。

### 14.4 实现期要做的写路径（本期未实现，协议先定）

有发布产物 + 签名/校验策略后，按下面顺序补实现（每一步都要先补 `test_*` 用例）：

0. **安装升级 drop-in（前置条件，不是代码步骤）**：`HELPER_ALLOW_UPGRADE=1` 的机器必须
   先装 `deploy/probe-helper-upgrade.conf` → `[Service] ReadWritePaths=<probe_bin 同目录>
   /var/lib/probe-helper/releases`，否则第 2 步（备份旧二进制）与第 3 步（暂存 + 原子
   替换）在 `ProtectSystem=strict` 下都会 `EROFS`。**两个路径缺一不可**：
   probe_bin 同目录是 `os.replace` 的同盘前提，`releases/` 是旧二进制备份的落点。
   drop-in 只加这两个目录，不把 `/usr/local/bin` 变成默认可写，也**绝不**放开整个
   `/var/lib/probe-helper`（父目录里是 `updates/allowlist.json` 信任根）；
   安装路径固定为
   `/etc/systemd/system/probe-helper.service.d/10-probe-helper-upgrade.conf`。
   影响见 §14.5。
1. **校验内容哈希**：流式算 `sha256(artifact)`（不把 64 MiB 读进内存），并**只**接受
   `updates/allowlist.json` 里登记过的摘要（`0600 root:root`，root/运维写）。RPC 入参的
   `sha256` 必须与 allowlist 命中值一致 → 否则 `400 invalid_params`，不备份、不落盘。
   复制到暂存文件时**再算一次**，两次都匹配才算通过（消除 `realpath`→读取之间的 TOCTOU
   窗口）。allowlist 缺失/属主不是 root/模式宽于 `0600` → `400 path_not_allowed`（配置
   错误，不是用户错误）。签名与受控上传列为未来项。
2. **备份当前二进制**：把 `probe_bin` 复制到 `RELEASES_DIR/<当前 sha256>/probe`
   （目录 `0700`、文件 `0750 root:root`，`fsync` 文件与目录）；同内容只写一次
   （内容寻址，与 `.revisions` 同思路）。这一步**写** `RELEASES_DIR`，所以它必须在
   drop-in 的 `ReadWritePaths=` 里（第 0 步），否则 `open()` 直接 `EROFS`。
   `RELEASES_DIR` 是协议常量（`settings.RELEASES_DIR`），不随部署改。
3. **暂存 + 原子替换**：artifact → `probe_bin` **同目录**（同文件系统）的
   `.<name>.tmp-<pid>-<rand>`（`O_CREAT|O_EXCL|O_NOFOLLOW`、`0600`、`fsync`），
   **在 tmp 上**先 `fchown(0,0)` + `fchmod(0750)`，再 `os.replace` 到 `probe_bin`，
   最后 `fsync(目录)`；权限在替换前就设好，目标从出现的第一刻就是最终权限。
   **tmp 绝不能建在别处**（`/tmp`/`PrivateTmp`/`/var/lib/probe-helper`）：跨文件系统
   `os.replace` 会 `EXDEV`，非原子复制又会在 `probe_bin` 目录留下半成品。
   `ProtectSystem=strict` 只给 `ReadWritePaths` 里的目录写权限，因此这一步完全依赖
   第 0 步的 drop-in；没有 drop-in 时 `open()` 就是 `EROFS`（本期 §14.5 把它写成
   验收硬条件，而不是默认部署就放开 `/usr/local/bin`）。
   **同盘与 staged 文件**：`updates/` 可能在另一个挂载点（`/var` 独立分区），所以
   artifact → tmp 是“读 + 复制 + 二次哈希”，不是 `rename`；如果运维选择“预 staged”
   （避免 helper 读大文件），staged 源文件也必须由 **root/运维**放在 **probe_bin
   同盘目录**（建议 `dirname(probe_bin)/.probe-staging/`，`0700 root:root`），且同样
   受 allowlist 校验；helper 不接受 BFF 提供的 staged 路径，也绝不会在 BFF 可写的
   目录里创建 tmp。
4. **暂存校验**（可选但推荐）：在 tmp 上跑 `[tmp, "--version"]`（固定 argv、超时
   `HELPER_SUBPROCESS_TIMEOUT_S`），失败 → 删 tmp、旧二进制不动、回
   `502 upstream_failed`。这一步不跑用户提供的参数，只有常量 `--version`。
5. **可选 restart**：`restart=true` 且 `HELPER_ALLOW_RESTART=1` → §4 的固定 restart；
   否则 `restarted=false`（与 `config.apply` 的语义完全一致：请求了但开关关着不是错误，
   也不产生子进程）。
6. **失败语义**：`os.replace` 是提交点。提交点之前的任何失败都保持旧二进制并如实报错
   （`400`/`502`）；提交点之后只剩 best-effort 维护（目录 fsync、清理暂存、restart），
   restart 失败回 `502` 但 message 必须写清“二进制已替换 + 新 sha256”，BFF 不能当成
   “没升级”。
7. **回滚**：`RELEASES_DIR/<sha256>/probe` 是内容寻址的旧二进制；实现期再加
   `upgrade.rollback {sha256, restart?}`（同一套替换逻辑，只是源是备份目录）。
   **本期不登记**这个动作：白名单只加协议需要的名字（§4/§13）。

`/usr/local/bin/probe` 的权限：`0750 root:root` 是基线；若部署让 `probe.service`
以非 root 运行，改由实现期引入 `HELPER_PROBE_GROUP`（`0640 root:<group>`），
不要在没有该 env 的情况下偷偷改属组。

### 14.5 部署要求

**信任根与落盘方（本期就冻结，不等实现）**：`updates/` 是 `0700 root:root`，artifact 与
allowlist 只由 **root/运维**写入；**BFF（`probe-ui`）不写这个目录**，也不接受 URL/
上传接口。`updates/allowlist.json`（`0600 root:root`）是内容 sha256 的唯一判据：
RPC 入参的 `sha256` 只是“请求方声明”，实现期必须命中 allowlist 才允许替换。签名文件 /
受控上传通道列为**未来项**，不在本期也不在下一期的前置条件里。

```text
/var/lib/probe-helper/            # 0700 root:root，部署创建（helper 不创建）
├─ updates/                       # 0700 root:root，root/运维落盘；helper 只读，BFF 不可写
│  ├─ allowlist.json              # 0600 root:root，允许升级的内容 sha256（信任根）
│  └─ probe-<version>-<arch>      # 名字随意，只认内容；末段不得是符号链接/硬链接
└─ releases/                      # 0700 root:root：实现期写旧二进制备份（本期不写）
   └─ <sha256>/probe              # 备份文件 0750 root:root（内容寻址）
/usr/local/bin/                   # probe_bin 目录：缺省只读；升级时由 drop-in 加进可写集合
└─ .probe-staging/                # 可选（实现期），0700 root:root：运维预 staged 的同盘源文件
```

- 由部署脚本 `install -d -m 0700 -o root -g root /var/lib/probe-helper{,/updates,/releases}`
  创建；`install -m 0600 -o root -g root` 放 allowlist。缺失时 `upgrade.probe` 的路径
  校验回 `path_not_allowed`（`--check` 不要求它存在，也不创建任何目录）。
- **权限矩阵（验收硬条件）**：父目录 `0700 root:root`、`updates/` `0700 root:root`、
  `releases/` `0700 root:root`、`updates/allowlist.json` `0600 root:root`。
  四个都不能是符号链接。启用升级时缺任何一个/权限不对 → `verify-helper.sh` 直接 FAIL；
  默认部署（501）缺失是 SKIP、权限不对是 WARN（本期不写盘，但启用前必须修正）。
  **只有 `releases/` 会被 drop-in 加进可写集合**；`updates/` 与 `allowlist.json`
  对 helper 始终只读（否则信任根自我作废）。
- **同盘纪律**：`updates/` 与 `probe_bin` 可能不在同一个文件系统。实现期只能从
  `updates/`（或运维预 staged 的 `dirname(probe_bin)/.probe-staging/`，同样 `0700
  root:root`、同样过 allowlist）读源文件，再**复制**到 `probe_bin` 同目录的 tmp 后
  `os.replace`；不要试图 `rename` 跨盘，也不要让 BFF 指定 staged 路径。
- **升级必须装 drop-in**：`ProtectSystem=strict` 下 `/usr/local/bin` 只读，而暂存文件
  必须建在 `probe_bin` 同目录（同文件系统）才能 `os.replace` 原子替换。因此
  `HELPER_ALLOW_UPGRADE=1` 的机器必须先装
  `deploy/probe-helper-upgrade.conf`：

  ```ini
  # /etc/systemd/system/probe-helper.service.d/10-probe-helper-upgrade.conf
  [Service]
  ReadWritePaths=/usr/local/bin /var/lib/probe-helper/releases
  ```

  **两个路径必须同时出现**：`/usr/local/bin`（暂存 tmp 要与 `probe_bin` 同盘同目录，
  才能 `os.replace` 原子替换）与 `/var/lib/probe-helper/releases`（§14.4 第 2 步把旧
  二进制备份到这里）。少一个就会在对应步骤 `EROFS`。
  `ReadWritePaths=` 里的路径**必须已存在**（systemd 默认会因不存在的路径拒绝启动，
  除非写成 `-<path>` 静默降级；这里刻意不用 `-`：缺目录就该在 `systemctl start` 时
  暴露），所以先建目录、再装 drop-in。

  安装：
  `install -d -m 0700 -o root -g root /var/lib/probe-helper{,/updates,/releases}` →
  `install -D -m 0644 -o root -g root deploy/probe-helper-upgrade.conf \
  /etc/systemd/system/probe-helper.service.d/10-probe-helper-upgrade.conf` →
  `systemctl daemon-reload && systemctl restart probe-helper.service`。
  `HELPER_PROBE_BIN` 不在 `/usr/local/bin` 时把**第一个**路径改成 `<dirname(probe_bin)>`；
  `releases` 是协议常量，不改。
- **不要放开整个 `/var/lib/probe-helper`**：父目录里是 `updates/allowlist.json`
  （内容 sha256 信任根）。把父目录加进 `ReadWritePaths=` 等于让 helper —— 以及任何
  拿下 helper 的人 —— 改写“允许升级到哪些摘要”，升级校验就自我作废。`verify-helper.sh`
  对 drop-in、生效值与主单元文件都断言这一点（含父目录/上级目录/`updates/`）。
- **硬链接**：artifact 只接受 `st_nlink == 1` 的普通文件。`updates/` 之外再挂一个
  名字（硬链接）会让“校验的字节”与“复制的字节”分叉，并绕过 allowlist。本期用
  `realpath` + `islink` + `st_nlink` 做 501 前的只读校验；实现期在**打开时**用
  `O_NOFOLLOW`（必要时 `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH)`）把这条纪律
  闭环，并消除 `stat`→`open` 的 TOCTOU 窗口。
- **主单元文件不加写权限**：`deploy/probe-helper.service` 的
  `ReadWritePaths=/xbits/etc /run` 保持不变（其注释指向这个 drop-in），`verify-helper.sh`
  会额外断言主单元文件本身**没有**放开 probe_bin 目录。默认部署（升级关闭）不装
  drop-in、不加任何写权限。
- **`systemd-analyze security` 影响**：多一个 `ReadWritePaths=` 目录 = 给 root helper
  多一条写路径（被拿下后可篡改 `PATH` 目录里的任何二进制，包括 `probe` 自身；`releases/`
  里是历史二进制，可写也意味着能改回滚目标）。
  `systemd-analyze security probe-helper.service` 的暴露面分数会变差（`ProtectSystem`
  仍为 `strict`，变化只在 “writable path” 那一项），所以：
  1. 只在**确实要升级**的机器上装 drop-in，不随主单元默认下发；
  2. 更彻底的方案是把 probe 装到专用目录（例如 `/usr/local/libexec/probe/`）只放开它，
     本期不改变部署路径，因此先接受 `/usr/local/bin` 整目录可写；
  3. 验收时记录分数，升级完成后可选择卸掉 drop-in 再重启（本期没实现替换，不存在
     “平滑窗口”，无需为此放宽）。
- `deploy/verify-helper.sh` 的对应检查（section `0` / `a` / `a1` / `a2` / `j`）：
  - `0`：helper `--check` 默认**必须可执行**（`--helper-bin` 或默认路径不可执行 → FAIL）；
    **不再从 `PATH` 里找 `probe-helper`**（`command -v probe-helper` 已删除：那可能和
    systemd 启的那个不是同一个文件）；只有显式 `--skip-helper-check` 才降级为 SKIP 并打印
    原因（“只验 socket”的排障模式，不能当交付验收：HA-01/HA-05/HA-27 未覆盖）。
    `--check` 的 `config.target` 为空 → FAIL；非空时必须与 `--config` **canonicalize 后**
    是同一个文件，不一致也 FAIL（旧实现非 `--apply-test` 模式只 WARN，等于验证了另一份配置）；
  - `a`：加固项读 `systemctl show` 的**合并后生效值**（主单元 + 全部 drop-in）：
    `User`/`Group`/`UMask`/`NoNewPrivileges`/`PrivateTmp`/`PrivateDevices`/`ProtectSystem`/
    `ProtectHome`/`ProtectKernel*`/`ProtectControlGroups`/`ProtectClock`/`ProtectHostname`/
    `RestrictAddressFamilies`/`RestrictNamespaces`/`RestrictRealtime`/`RestrictSUIDSGID`/
    `LockPersonality`/`MemoryDenyWriteExecute`/`CapabilityBoundingSet`/`SystemCallFilter`/
    `SystemCallErrorNumber`/`ReadWritePaths`/`ReadOnlyPaths`；**缺失/为空 → FAIL**
    （未设置不等于默认安全）、**比要求宽 → FAIL**（布尔取反、枚举被换成 `full`、
    capability/地址族多授权），并单独扫 `<unit>.d/*.conf` 的复位行（`Key=` 空值/取反）；
    `ExecStart` 必须与 `--helper-bin` 指向**同一个可执行文件**（`realpath -e` 后比较；
    解析不出 `path=` 也 FAIL）——section 0 自检的必须就是 systemd 启的那个二进制；
    `ReadWritePaths`（生效值）按**归一化 token 集合**比较——认 systemd 的
    `-` 前缀（路径不存在时不失败）、尾随 `/`、重复 `//`；缺路径或多路径都是 FAIL
    （精确 token 比较会被这些等价写法绕过）；主单元文件仍逐行比对静态清单
    （`hardening_expected_lines`，含 `RuntimeDirectory=probe-helper`）；
  - `a1`：**直接读 unit/drop-in 文件**，不依赖 `--check`。开关由三处文件事实判定：
    `/etc/probe-helper/env` 的 `HELPER_ALLOW_UPGRADE`、`systemctl show Environment=`、
    以及 helper `--check` 的 `upgrade_enabled`；任一为真就硬检查，**helper 二进制缺失
    也照样检查**（旧实现会整段 SKIP）。要求：
    drop-in 文件 `/etc/systemd/system/<unit>.d/10-probe-helper-upgrade.conf` 存在、
    其 `ReadWritePaths=` **同时**含 `dirname(probe_bin)` 与 `releases/`、生效值
    （`systemctl show`）也同时含两者、drop-in 与主单元都**没有**放开
    `/var/lib/probe-helper`（或其上级/`updates/`）；
  - 默认（`0`）→ 上述 drop-in 要求为 SKIP（本期 501，不写 probe_bin/releases），但
    “主单元/信任根不得被放开”这条仍会检查；
  - `a2`：父目录 `/var/lib/probe-helper` 0700 root、`releases/` 0700 root、
    `updates/` 0700 root、`updates/allowlist.json` 0600 root:root，且都不是符号链接；
    启用升级时缺失/不符 → FAIL；默认 501 时缺失 → SKIP、不符 → WARN（本期不写盘）。
  - `j`：`version`/`upgrade.probe` 的 501 行为；缺失 artifact 的期望错误码由**独立
    开关判据**决定（开关已开 → 先撞 `path_not_allowed`）；目录与 allowlist 权限统一在 `a2`。
  - `g`（`--apply-test`）：备份目录用 `mktemp -d` 在已验证的根下现建（0700 + 属主 +
    非符号链接），备份根 realpath 必须落在 `/var/tmp|/tmp` 内；旧的固定路径
    `/var/tmp/probe-helper-accept` 不再使用（1777 目录里的固定名字可被符号链接劫持）。
  - `h`（`--restart-test`）：**只有** helper 回 `ok=true` 才算 PASS；`HELPER_ALLOW_RESTART=0`
    或 helper 报 `unsupported` 时只 SKIP/WARN，脚本**绝不**代跑 `systemctl restart` 冒充验收。
    health 基地址从配置的 `api.host`/`api.port` 推导，推导失败直接 FAIL（不再静默回退
    8787 把“没验到”伪装成“验了”）；`--api-url` 是唯一显式覆盖入口，且必须是
    `http(s)://host[:port]`（空白/引号/`$`/`&`/`|`/`;` 一律拒绝）。
  - `--self-test`：纯函数自检（归一化/匹配、双路径 drop-in、信任根边界、加固项判定、
    restart 结论、备份目录白名单与**符号链接负例**、API URL 形状），不需要
    root/systemd，CI 里跑（`helper.yml`）。
- 同步点：`ACCEPTANCE.md` HA-05（drop-in/ReadWritePaths）与 HA-28/HA-29（目录、
  releases、allowlist 与硬链接），以及 `deploy/verify-helper.sh` 的
  `expected_readwrite_paths` / `assert_readwrite_paths` / `check_upgrade_dropin` /
  `check_upgrade_state_dirs` / `run_self_test`。

### 14.6 `--check` 增补（§8 的增量）

```json
"versions": {
  "helper_version": "0.1.0",
  "probe_bin": "/usr/local/bin/probe",
  "probe_version": null
},
"upgrade": {
  "enabled": false,
  "updates_dir": "/var/lib/probe-helper/updates",
  "releases_dir": "/var/lib/probe-helper/releases",
  "max_artifact_bytes": 67108864,
  "target_bin": "/usr/local/bin/probe",
  "implemented": false
},
"apply_enabled": true,
"restart_enabled": false,
"upgrade_enabled": false
```

- 段名是 `versions`（复数）而不是 `version`：顶层的 `version` 字段已经是 **service
  版本字符串**（既有 `--check` 契约），同一个字典不能有重复键；也不把它从 string
  改成 object 去打破已有消费者。`versions.helper_version` 与顶层 `version` 同源。
- `versions.probe_version` 恒为 `null`：`--check` **不调用** probe（§8），否则部署自检
  会依赖 probe 可执行；真实 probe 版本只在 `version` 动作里查。
- `upgrade.implemented=false` 是明确信号：动作已登记、参数可校验，但本期仍 501；
  因此 `unsupported_actions` 从 `[]` 变成 `["upgrade.probe"]`（BFF/脚本据此禁用按钮）。
- `apply_enabled`/`restart_enabled`/`upgrade_enabled` 是顶层的三个开关快照（分别对应
  `HELPER_ALLOW_CONFIG_APPLY`/`HELPER_ALLOW_RESTART`/`HELPER_ALLOW_UPGRADE`），
  `describe()` 直接读 `Settings`，不向 helper 探活。BFF/部署脚本只能据此判断
  “是否开放”，不能据此跳过 helper 自己的 501 判定；`version` 动作回的是同名字段（§14.1）。

### 14.7 BFF 侧（F-31 交接）

- 设置页“版本”卡片：`version` 拿 `helper_version` / `probe_version` / `probe_bin`；
  `probe_error` 非空时显示“probe 版本不可用（code）”，**不要**当 5xx。
- 能力矩阵的“写配置/重启/升级”开关直接读 `version` 的 `apply_enabled`/
  `restart_enabled`/`upgrade_enabled`（不要再按“socket 是否存在”或自己读 env 推断）：
  这三个字段就是 helper 当前进程的实际取值。
- **BFF 不落盘升级 artifact、也不写 allowlist**：`/var/lib/probe-helper/updates/` 属于
  root/运维，BFF 进程（`probe-ui`）没有写权限；升级流程是“运维把 artifact 放到
  `updates/` 并在 `allowlist.json` 登记 sha256” → BFF 只传 **已落盘** 的
  `artifact_path` + `sha256`。需要上传入口时再单独立项（受控上传 + 签名，未来项）。
- “升级”按钮：本期把 `501 unsupported` 透传成“升级未开放（需要发布产物）”的**能力
  开关**（类似 `restart_enabled=false`），而不是错误页/红色 toast。message 只能转述
  helper 的原文：本期是“shape/size validated；content sha256/signature not verified；
  nothing was written”，**不得**在 UI/日志里写成“校验通过/已验签”。
  `invalid_params` / `path_not_allowed` 说明入参或落盘/allowlist 配错了，属于部署或 BFF
  bug，不是用户操作问题（不要提示用户“重试”）。
- 不要在 BFF 里复刻 64 MiB / hex / 路径前缀 / allowlist 校验：helper 是唯一判据；
  BFF 只需要把 `error.code` 映射成用户可读的提示，并保留 helper 的 `message` 作为展开
  详情。

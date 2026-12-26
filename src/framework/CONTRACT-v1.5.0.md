# probe 控制面契约 contract-v1.5.0（FEAT-06a / FEAT-06b / nDPI M2b）

> 范围：FEAT-06a（issue #72 的配置/健康/控制契约基础切片）、FEAT-06b（Kafka
> C 态停/恢复 + `modules.suricata` 健康 + 契约增补）与 nDPI M2b（`NDPI::Zeek`
> 插件健康文件观测）。版本字符串仍为 `contract-v1.5.0`（只做加法，不升版本）。
> 状态：additive（加法）版本；v1.4.0 的端点、字段名与类型全部保留。
> 决策依据：ADR-0001 D8.1（控制面 contract v1.5.0/BFF 范围）、D12（probe 是传感器）、
> D13/D8.3（Kafka egress 与故障状态）。本文件不入 `docs/`，只随 `src/` 交付。

## 1. 版本与兼容性

- `probe::kContractVersion` 由 `contract-v1.4.0` 升为 **`contract-v1.5.0`**；
  `probe --version`、启动日志与 `/api/v1/health.contract` 同步。
- 本版本**只新增**字段/配置段，不删除、不重命名、不改变既有字段类型和语义。
- 旧配置文件（没有 `connector_state` 段）可直接启动，新段取内置默认值。
- BFF/UI 需要接受 `contract-v1.5.0`：管理端若对 `health.contract` 做精确匹配
  （`src/manger/tests/test_overview.py`、`ui/src/dev/mock.ts` 等当前写死 v1.4.0），
  需在下一次管理端变更时同步；本 PR 不修改 `src/manger/`、`ui/`。

## 2. 配置：顶层 `connector_state`、`ndpi` 与 `suricata` 段

```json
{
  "connector_state": {
    "enabled": true,
    "state_file": "/run/probe/egress/connector-state.json",
    "stale_ms": 5000,
    "control_business": true
  },
  "ndpi": {
    "enabled": true,
    "health_file": "/run/probe/egress/ndpi-health.json",
    "stale_ms": 5000
  },
  "suricata": {"enabled": false}
}
```

| 键 | 类型 | 默认值 | 校验 |
| --- | --- | --- | --- |
| `connector_state.enabled` | bool | `true` | 关闭时不读取状态文件，健康报 `unknown`，业务控制不动作 |
| `connector_state.state_file` | string | `/run/probe/egress/connector-state.json` | 绝对路径、无控制字符、不得以 `/` 结尾、最长 4096 B；`enabled=true` 时不得为空 |
| `connector_state.stale_ms` | uint | `5000` | `[100, 3600000]` |
| `connector_state.control_business` | bool | `true` | `false` 时只观测/展示 connector 状态，不执行停/恢复动作 |
| `ndpi.enabled` | bool | `true` | 关闭时不读取健康文件，健康报 `disabled`；不影响 Zeek 侧插件 |
| `ndpi.health_file` | string | `/run/probe/egress/ndpi-health.json` | 绝对路径、无控制字符、不得以 `/` 结尾、最长 4096 B；`enabled=true` 时不得为空 |
| `ndpi.stale_ms` | uint | `5000` | `[100, 3600000]`；插件心跳约 1 s 一次 |
| `suricata.enabled` | bool | `false` | 表示部署中存在 Suricata sidecar、以 `spool.handoff` 为输入；probe 不启动/不监控容器 |

约束：

- 未知键拒绝（三个新段内与根对象均沿用现有 `only_keys` 校验）。
- `--check-config` 只解析/校验，不创建目录、不读取状态文件/健康文件、不建库、不要求 root。
- `config_to_json`（`--print-config`、`GET /api/v1/config/effective`）包含三个新段；
  默认配置生成结果与内置默认值完全一致（CI `runtime-verification` 全量断言）。
- **不复制** connector 的 Kafka 阈值/凭据配置（仍归 connector 的
  `probe.*`/`kafka.*`/SASL 环境变量）；probe 只观测其状态文件。
- `suricata` 段**只允许** `enabled`；容器镜像、EVE 输出、资源限制等仍归部署
  （FEAT-03 sidecar compose/Helm），不进入 probe 配置。
- `suricata.enabled=true` 且 `spool.handoff_enabled=false` 是**允许**的配置组合：
  `--check-config` 通过、进程正常启动，健康报 `modules.suricata.state=misconfigured`。

## 3. `GET /api/v1/health`（保留 + 加法）

保留的顶层字段（名字/类型/语义不变）：`status`、`version`、`contract`、
`uptime_ms`、`spool.{state,degraded}`。

新增顶层 `business` 对象（与 `/api/v1/stats.business` **同形状**）：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `state` | string | probe 业务状态机：`running` / `stopping` / `stopped` / `starting` |
| `reason` | string \| null | 停业务原因；当前只可能是 `kafka_unavailable`（fresh C 触发），否则为 null |
| `since_ms` | number | 进入当前状态的 Unix epoch ms（同状态内的重试失败不刷新） |
| `control_enabled` | bool | `connector_state.enabled && connector_state.control_business`；false 表示只观测、不动业务 |
| `last_error` | string \| null | 最近一次停/恢复失败原因（脱敏，≤512 B）；恢复成功后清空 |

状态机与动作边界（FEAT-06b，D8.3）：

| 观测（共享状态文件判定） | 当前状态 | 动作 |
| --- | --- | --- |
| fresh `C` + 控制启用 | `running` / `starting` | `running→stopping→stopped`：停 capture 线程并 join/close、`spool.stop()` finalize 当前段（不 kill 外部容器、不缓存、不回放） |
| fresh `A` + 控制启用 | `stopped` | `stopped→starting→running`：`spool.start()`（失败只降级 spool，不阻断 capture）、重建 capture 并 `open()`/启动线程 |
| fresh `A` + 控制启用 | `starting` | 按 `retry_interval_ms`（固定 5 s，无新增配置键）重试 capture open，不忙循环 |
| `unknown` / `unavailable` / stale | 任意 | **不动作**；stopped 保持 stopped，只有 fresh A 才恢复（无 connector 部署不得误停业务） |
| 任意 | 控制关闭 | 只观测/展示，不动作 |

启动时只读一次状态：fresh C + 控制启用 → 以 `stopped` 启动（不创建 capture、不启动
spool、API/health/admin 正常）；其余情况正常启动。每次状态变化/失败都会更新
`/api/v1/stats.business`，API 在 Kafka C 期间仍保持 HTTP 200。停止/恢复的审计日志
包含原因、前后状态与恢复耗时；`spool` 恢复后重新扫描目录对账，不重复登记段。

新增顶层 `modules` 对象：

### 3.1 `modules.capture`

| 字段 | 说明 |
| --- | --- |
| `state` | **legacy 兼容字段，固定 `running`**：该字段在 v1.5.0 之前已存在；端点只在进程存活时提供，故进程存活期间不随业务状态机变化。旧客户端只断言 `state=="running"` 时，在 Kafka C（业务 stopped）下仍成立 |
| `runtime_state` | capture 运行时真实状态：`starting` / `running` / `stopping` / `stopped`（由业务状态机在动作前后发布，不伪造；与顶层 `business.state` 同名对应：business starting/running/stopping/stopped ↔ capture runtime_state starting/running/stopping/stopped） |
| `interface` | 运行期抓包接口名（来自 `capture.interface`） |
| `captured` / `matched` / `filtered_out` / `accepted` / `queue_drops` / `all_down_drops` | 与 `/api/v1/stats` 同名的 `{packets,bytes}` 计数 |

### 3.2 `modules.flow`

| 字段 | 说明 |
| --- | --- |
| `state` | **legacy 兼容字段，固定 `running`**（同 §3.1；不要用它判断业务是否停止） |
| `runtime_state` | 跟随业务状态机（`running` / `stopping` / `stopped` / `starting`）：flow 只在 capture 交付帧时工作，业务停止后没有输入 |
| `active_flows` / `deny_cache_entries` | 流表 / deny cache gauge |
| `buffered_fragments` / `buffered_fragment_bytes` | 分片缓存 gauge |
| `new_flows` / `hits` / `denied` / `deny_cache_hits` / `deny_cache_evictions` / `timeouts` / `evictions` / `capacity_drops` / `internal_errors` / `no_snapshot` / `dispatch_errors` / `malformed_frames` | 与 stats 同名计数 |
| `fragments.{buffered,released,dropped,overflows,timeouts}` | 分片审计计数 |

### 3.3 `modules.spool`

与 `/api/v1/stats.spool` **同一形状**：`enabled`、`running`、`state`、`degraded`、
`used_bytes`、`max_bytes`、`segment_bytes`、`retention_ms`、`segment_count`、
`current_segment_bytes`、`queue_depth`、`queue_bytes`、`queue_drops`、
`degraded_drops`、`write_errors`、`fsync_errors`、`evicted.*`、`startup.*` 等。
降级/丢弃按原因分开，不与 egress cache 审计混用。

新增 `handoff` 子对象（FEAT-03 侧车交接，FEAT-06b 暴露；health 与 stats 同形状）：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `enabled` | bool | `spool.handoff_enabled` |
| `dir` | string | handoff ready 目录（脱敏、≤4096 B） |
| `linked_segments` | number | 当前完整段中已成功建立 ready 硬链接（或确认已被容器移入 quarantine）的段数 |
| `pending_links` | number | 当前完整段中尚未链接、等待周期重试的段数 |
| `errors` | number | 进程启动以来链接/删除/扫描失败累计次数（只增不减） |
| `last_error` | string \| null | 最近一次 handoff 错误（脱敏，≤512 B） |

`linked_segments`/`pending_links` 只统计当前完整段，淘汰后同步下降；不改变
FEAT-02/03 的保留/预算/审计语义。

### 3.4 `modules.zeek`

| 字段 | 说明 |
| --- | --- |
| `state` | `EngineState`（`available` / `peer_down` / `local_missing` / …），语义仍是 **dispatch veth/peer 链路状态**，不代表 Zeek 进程存活；业务 stopped 期间链路探测继续，但不再有新帧送入 |
| `local_veth` / `peer_veth` | 配置的 veth 名 |
| `available` | `state == available` 的布尔快捷方式 |
| `detail` / `checked_at_ms` | 最近一次 health check 的人读说明与时间（仅诊断） |
| `sent` / `send_errors` / `unavailable_drops` / `mtu_errors` | `{packets,bytes}` 计数；`mtu_errors` 仍单列，不计入 `send_errors` |
| `ndpi` | 对象：`NDPI::Zeek` 插件健康（M2b，见 §3.8）。与 veth 链路状态相互独立；`state` 字段语义不受它影响 |

### 3.5 `modules.connector`（状态文件观测）

来源：connector 原子写的单行 JSON（`src/connector/DESIGN.md` §5）：

```json
{"state":"A|C","epoch":7,"pid":12345,"boot_id":"...","updated_monotonic_ms":123456,"reason":"..."}
```

输出字段：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `enabled` | bool | 是否启用观测（`connector_state.enabled`） |
| `state` | string | `A` / `C` / `unknown` / `unavailable` |
| `stale` | bool | 是否缺少新鲜可信状态（无文件/过期/非法/不可判定均为 `true`） |
| `last_state` | string \| null | 文件里报告过的 `A`/`C`（即使已 stale/不可信） |
| `epoch` | number \| null | connector 状态 epoch |
| `pid` | number \| null | 写状态的 connector PID |
| `updated_at_ms` | number \| null | 由 `updated_monotonic_ms` 与当前时钟推算的 Unix epoch ms（跨 boot 不可比时为 null） |
| `age_ms` | number \| null | 状态文件年龄（`CLOCK_MONOTONIC` 差值） |
| `reason` | string \| null | connector 的脱敏原因（控制字符移除、限长 200 B） |
| `detail` | string | probe 侧的降级/解析说明（限长 512 B） |

判定与降级（任何情况都不得让健康端点失败，HTTP 始终 200）：

| 场景 | `state` | `stale` | 说明 |
| --- | --- | --- | --- |
| 合法且 `age_ms <= stale_ms` | `A`/`C` | `false` | 采信 |
| 文件不存在 | `unavailable` | `true` | connector 未部署/未启动 |
| 打开/读取失败、路径不是普通文件（含 FIFO/目录） | `unavailable` | `true` | 权限/路径错误；FIFO 用 `O_NONBLOCK` 打开，不得阻塞 API |
| 文件 > 8192 B、嵌套 > 32 层、非法 JSON、缺字段 | `unknown` | `true` | 解析边界（8192 B 本身可接受） |
| 文件含 raw NUL 字节（含“合法 JSON + NUL + 垃圾”） | `unknown` | `true` | vendored nlohmann 把 NUL 当 `end_of_input`，必须在 parse 前拒绝 |
| 状态文件任意位置含 raw 非法 UTF-8（ill-formed/overlong/surrogate/>U+10FFFF/截断） | `unknown` | `true` | lexer 在 parse 阶段拒绝，整份文档无效，`reason=null` |
| `age_ms > stale_ms` | `unknown` | `true` | 旧 A/C 不再采信 |
| `updated_monotonic_ms` 在未来 | `unknown` | `true` | 时钟异常 |
| `boot_id` 与本机不匹配 | `unknown` | `true` | 重启后的旧文件 |
| `connector_state.enabled=false` | `unknown` | `true` | 显式关闭观测 |

读取边界：只接受普通文件（`O_NONBLOCK`，避免 FIFO 阻塞 API 线程）、上限 8 KiB
（恰好 8192 B 可接受，8193 B 起降级）、parse 前拒绝 raw NUL、做嵌套深度护栏、
解析使用 `third_party/nlohmann/json.hpp` 的 `allow_exceptions=false`；读取/解析异常
按 30 秒限频写 warn 审计日志，文件不存在不写日志（避免 connector 未部署时刷屏）。
状态文件内的字符串由解析器保证 UTF-8 合法：任意位置含 raw 非法 UTF-8 即整份
文档无效（`unknown`、`reason=null`）。probe 自己生成/回显的字符串（`detail`、
`reason`、审计日志等）在输出前经完整 UTF-8 校验脱敏（overlong/surrogate/
>U+10FFFF/截断均替换为 `?`），响应序列化另用 `error_handler_t::replace` + 兜底，
任何读取错误都不得变成 500。

### 3.6 `modules.kafka`（控制状态派生，不是 broker 探活）

| 字段 | 值 |
| --- | --- |
| `state` | connector `A` → `available`；`C` → `unavailable`；其它 → `unknown` |
| `business` | connector 侧的**期望**业务态：`A` → `running`；`C` → `stopped`；其它 → `unknown`。它是状态文件的派生值，不是 probe 实际业务态；`control_business=false` 时可能与顶层 `business.state` 不同 |
| `derived` | 固定 `true` |
| `source` | 固定 `connector_control_state` |
| `detail` | 固定说明：connector 期望业务态，非真实 Kafka broker 探活；`control_business=false` 时可能与顶层业务态不同 |

**不得**把该字段当作真实 Kafka 探活结果。v1 的 Kafka 可用性判定只有一条来源：
connector 控制状态文件（由 connector 自己的阈值/去抖决定 A/C）。真实 metadata/admin
探活、真实 producer 与 SASL/TLS 仍**不在 v1**；本版本也**不**新增 probe 侧阈值。

FEAT-06b 已交付 D8.3 的 C 态动作（动作由 probe 业务控制器执行，见第 3 节顶层
`business`）：

- fresh C + 控制启用 → 停 capture/Zeek 送帧/Suricata feed（`spool.stop()`）/pcap spool；
  **不 kill 外部 Suricata 容器**、**不缓存**、**不回放**；connector/BFF/UI/health/admin
  继续可用。
- fresh A → 自动恢复（spool 重启、capture 重建）；恢复失败可在 health 观察到并按
  5 s 间隔重试。
- unknown/unavailable/stale 不动作；没有 connector 部署时不得误停业务。

已知限制（FEAT-06b 交付范围，v1 不修复；均已在此列明而不是隐藏）：

- **`modules.kafka.business` 是 connector 期望态，不是实际业务态**：字段名保持
  v1.5.0 既有形状以维持纯加法；`control_business=false` 时它可能报 `stopped` 而顶层
  `business.state` 仍为 `running`。需要实际态时只读顶层 `business`。
- **去抖/驻留由 connector 负责**：probe 在下一次 500 ms 轮询应用 fresh A/C，不做
  二次阈值或 dwell（D8.3）；连接器抖动可能带来最多一个轮询周期的状态切换。
- **停止动作失败仍进入 `stopped`**：停 capture/关 spool 失败时以可用性优先，状态机
  仍落 `stopped` 并写入 `business.last_error`；不自动重试停止。下一次 fresh A 会先
  清理残留 capture 再完整重建并 `open()`。
- **spool finalize 错误不阻断 stopped**：`ISpool::stop()` 为 `void`，finalize 失败只能
  通过 `modules.spool.write_errors`/`last_error` 类 gauge 与审计日志观察，不改变业务
  状态机结果（已注册的完整段可被恢复扫描重新登记）。
- **监控线程创建失败仅记日志**：极端资源耗尽时业务控制器无法启动，进程仍提供
  API/health/admin（人工操作可用），但不会自动停/恢复；该情况通过启动错误日志诊断，
  health 中的 `business` 保持启动时的状态。

### 3.7 `modules.suricata`（只报告 probe 可观测事实）

`suricata.enabled` 只表示“部署中存在以 `spool.handoff` 为输入的 sidecar”。probe
**不启动/不重启/不监控容器，也不读取 EVE**：`container` 固定 `not_observed`，
`state` 是“喂给侧车的数据通路”状态，不是 Suricata 进程存活探针。

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `enabled` | bool | `suricata.enabled` |
| `state` | string | `disabled` / `misconfigured` / `stopped` / `starting` / `degraded` / `active` |
| `handoff` | object | 与 `modules.spool.handoff` 同形状（含 `enabled`/`dir`/`linked_segments`/`pending_links`/`errors`/`last_error`） |
| `container` | string | 固定 `not_observed` |
| `detail` | string | 人读说明（为什么处于该状态；不含容器推断） |

状态判定（自上而下，先匹配者生效）：

| 条件 | `state` |
| --- | --- |
| `suricata.enabled=false` | `disabled` |
| enabled 且 `spool.handoff_enabled=false` | `misconfigured`（可见、不崩、`--check-config` 通过） |
| 业务 `stopped`/`stopping`（Kafka C） | `stopped`（feed 暂停，容器不受 probe 管理） |
| 业务 `starting` 或 spool `starting` | `starting` |
| spool 未运行/`unavailable` | `degraded` |
| spool `disk_low`/`write_error` 等降级态 | `degraded` |
| `handoff.errors > 0` | `degraded`（附 `handoff.last_error`） |
| 其余（业务 running + spool normal + handoff 正常） | `active` |

### 3.8 `modules.zeek.ndpi`（nDPI 插件健康文件观测，M2b）

来源：Zeek 容器内的 `NDPI::Zeek` 插件在 `InitPostScript()` 成功后原子写
（tmp 0600 + fsync + rename）并在运行期约 1 s 心跳刷新的 JSON 单行文件：

```json
{"schema":1,"loaded":true,"plugin":"NDPI::Zeek","plugin_version":"0.2.0",
 "ndpi_api_version":3,"ndpi_revision":"...","license_tier":"not_for_profit_lgpl",
 "pid":123,"boot_id":"...","updated_monotonic_ms":123456}
```

示例中的 `ndpi_api_version` 是 `ndpi_get_api_version()` 原值，随 nDPI 构建方式而定
（nDPI 的 `NDPI_API_VERSION` 由 configure 依据 git 历史计算，浅克隆构建下可能是
较小的整数）；probe 不做具体值域假设，只要求为 `>0` 的整数并原样透出。

probe 只读该文件；`/api/v1/health.modules.zeek.ndpi`、`/api/v1/stats.ndpi` 与
`/api/v1/engines[].ndpi` **同源同形状**（每次请求读取一次，不缓存、不伪造）。
probe 不启动/不监控 Zeek 容器，也不探活 Zeek 进程：该对象只证明“插件最近一次
成功写出健康记录”，缺失/过期不得被表述为“插件健康”。

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `enabled` | bool | `ndpi.enabled` |
| `state` | string | `disabled` / `unavailable` / `unknown` / `stale` / `loaded` / `unloaded` |
| `loaded` | bool | 仅当文件新鲜、来源可信且声明 `loaded=true` 时为 true；stale/unknown/unavailable 一律 false |
| `plugin_version` | string \| null | 插件版本（如 `0.2.0`） |
| `ndpi_api_version` | number \| null | `ndpi_get_api_version()` 返回值 |
| `ndpi_revision` | string \| null | `ndpi_revision()` 返回值（脱敏、≤200 B） |
| `license_tier` | string \| null | 当前固定 `not_for_profit_lgpl` |
| `age_ms` | number \| null | 心跳年龄（`CLOCK_MONOTONIC` 差值）；跨 boot/不可判定为 null |
| `stale` | bool | 是否缺少新鲜可信记录（无文件/过期/非法/禁用均为 true；`unloaded` 为 false） |
| `detail` | string | probe 侧降级/解析说明（脱敏、≤512 B） |
| `checked_at_ms` | number | probe 本次观测的 Unix epoch ms（`CLOCK_REALTIME`，不可用时 0） |

判定与降级（自上而下；任何情况健康端点都返回 HTTP 200）：

| 场景 | `state` | `loaded` | `stale` | 说明 |
| --- | --- | --- | --- | --- |
| 合法且 `age_ms <= stale_ms`，文件 `loaded=true` | `loaded` | true | false | 采信 |
| 合法且新鲜，文件 `loaded=false` | `unloaded` | false | false | 插件显式声明未加载 |
| 文件不存在 | `unavailable` | false | true | 插件未部署/未启动（默认部署常见） |
| 打开/读取失败、路径不是普通文件（含 FIFO/目录） | `unavailable` | false | true | FIFO 用 `O_NONBLOCK` 打开，不阻塞 API |
| 文件 > 8192 B、嵌套 > 32 层、非法 JSON、缺字段/类型错误 | `unknown` | false | true | 解析边界（8192 B 本身可接受） |
| raw NUL 字节（含“合法 JSON + NUL + 垃圾”） | `unknown` | false | true | parse 前拒绝 |
| 任意位置 raw 非法 UTF-8 | `unknown` | false | true | lexer 整份拒绝，回显字符串为 null |
| `plugin` 不是 `NDPI::Zeek` | `unknown` | false | true | 拒绝误读其它插件的健康文件 |
| `age_ms > stale_ms` | `stale` | false | true | 心跳过期；不得当作插件健康 |
| `updated_monotonic_ms` 在未来 / 本地单调时钟不可用 | `unknown` | false | true | 时钟异常 |
| `boot_id` 与本机不匹配 / 本机 boot_id 不可读 | `unknown` | false | true | 重启后的旧文件 |
| `ndpi.enabled=false` | `disabled` | false | true | 显式关闭观测 |

读取边界与 `modules.connector` 共用 `state_file.hpp`：只接受普通文件、
`O_NONBLOCK`、上限 8 KiB（8192 B 可接受，8193 B 起降级）、parse 前拒绝 raw NUL、
嵌套深度护栏、`allow_exceptions=false` 解析。读取/解析/过期降级按 30 秒限频写
warn 审计日志；文件不存在不写日志（避免未部署 nDPI 插件时刷屏）。

部署约束：`ndpi.health_file` 必须与 Zeek 容器写出的路径在 probe 侧可见（同机
共享 `/run/probe/egress` 或挂载同一目录）；容器内可用环境变量
`PROBE_NDPI_HEALTH_FILE` 覆盖插件写出路径（空值关闭写出）。probe 不主动创建该
文件，也不管理 Zeek 容器生命周期。

## 4. `GET /api/v1/stats`（保留 + 加法）

保留：`uptime_ms`、`captured`、`matched`、`filtered_out`、`accepted`、
`queue_drops`、`all_down_drops`、`rates.captured`、`engines[]`、`flow`、`spool`。

新增：

- `business`：与 `health.business` **同形状**（`state`/`reason`/`since_ms`/
  `control_enabled`/`last_error`）。
- `connector`：与 `health.modules.connector` **同形状**的控制态摘要
  （`state`/`stale`/`epoch`/`updated_at_ms`/`age_ms`/`reason`/`detail`/`last_state`）。
- `kafka`：与 `health.modules.kafka` 同形状的派生摘要。
- `spool.handoff`：与 `health.modules.spool.handoff` 同形状（见 §3.3）。
- `ndpi`：与 `health.modules.zeek.ndpi` **同源同形状**的插件健康摘要（M2b，见 §3.8）；
  `engines[]` 既有计数器不变，`engines[0].ndpi`（仅 `/api/v1/engines`）同形状。

不把 connector 内部计数器伪造成 probe 计数；stats 只展示控制态与新鲜度。

## 5. BFF / 管理端边界（D8.1/D12）

- BFF 只承载：运行状态、配置、健康、升级、日志；可展示 connector/Kafka
  健康度、积压、最近错误（脱敏）。
- **不做**安全告警展示/查询、告警内容、规则命中详情、跨层关联；这些归分析平台。
- 本版本不新增告警查询/展示 API，不新增平台消费/关联。
- `GET /api/v1/health` 在 Kafka 不可达（connector `C`）时仍返回 200；
  管理面可用性不受影响。
- BFF/UI 需要接受 `contract-v1.5.0`（当前管理端测试/前端 mock 仍写死 v1.4.0，
  见第 1 节；本 PR 按要求不修改管理端）。

## 6. 明确不在本版本（后续）

- 真实 Kafka metadata/admin 探活、真实 producer、SASL/TLS：v1 只接受 connector
  写的 mock 状态文件，**不得**声称 probe 做了真实 broker 探活。
- Suricata 容器管理/重启、EVE 摄取计数进入 probe API、E5–E8 检测项。
- connector 进程崩溃缓存、combined watermark、恢复去重/水位（SPK-04/WP5 后续）。
- 平台联调、告警展示、真实 Kafka 消费验证。

## 7. 验收与证据（本 PR）

- 配置：默认值、范围、未知键、旧配置启动、`control_business`、`suricata.enabled`
  （含 enabled+handoff 关闭的 misconfigured 组合）、`--check-config` 无副作用、
  `config_to_json` 包含新段（`src/framework/tests/test_framework.cpp`）。
- 健康：无状态文件、合法 A/C、非法 JSON、NUL 后缀、截断多字节、raw 非法 UTF-8
  （ill-formed/overlong/surrogate/>U+10FFFF → 整份 `unknown`、`reason=null`）、
  8192/8193 边界、深嵌套、目录/FIFO、probe 生成 `detail` 含非法 UTF-8 仍 200
  且脱敏、过期 stale、超大文件、读取失败、boot_id 不匹配、reason 脱敏；端点始终
  200 且字段可解析（`tests/unit/api/api_test.cpp`）。
- 业务状态机：启动即 fresh C、fresh A、unknown/stale 不动作、stopped 仅 fresh A
  恢复、control 关闭不动作、capture open 失败重试与失败清理、stop 失败仍 stopped、
  重试用单调时钟、`since_ms`/恢复耗时按动作完成时刻、每次状态发布到 stats
  （`tests/unit/business/business_test.cpp`）。
- 健康加法：`business`、`modules.capture.runtime_state`/`modules.flow.runtime_state`
  全状态矩阵、legacy `modules.capture.state`/`modules.flow.state` 在 stopped/starting/
  stopping 下仍固定 `running`（旧客户端兼容）、`modules.suricata` 全状态矩阵、
  `spool.handoff`/`modules.spool.handoff` 同形状（`tests/unit/api/api_test.cpp`）。
- nDPI 插件健康（M2b）：配置默认/范围/未知键/旧配置/`--check-config` 无副作用/
  `config_to_json`（`src/framework/tests/test_framework.cpp`）；健康文件合法/缺失/
  目录/FIFO/8192/8193/非法 JSON/raw NUL/非法 UTF-8/深嵌套/过期/未来时间/boot_id
  不匹配/插件名不匹配/缺字段/loaded=false/配置关闭，health/stats/engines 同源且
  始终 200（`tests/unit/api/api_test.cpp`）；Zeek 镜像内真实写出健康文件
  （`.github/workflows/zeek-ndpi.yml` 新增容器级冒烟）。
- spool：handoff 链接/失败重试/淘汰后的 gauge 与重启对账不重复计数；worker 异常
  退出后的 stop→start 生命周期与残留队列 drain；淘汰先段后链接（段删除失败不提前
  释放/丢链接，链接删除失败按 orphan 重试记账）（`tests/unit/spool/spool_test.cpp`）。
- CI：`build-test`（单元/集成）、`runtime-verification`（真实 root 启动；默认配置
  A/C 停止/恢复、运行中非法/ NUL/深嵌套/8 KiB 状态不误停、停止后计数冻结、
  stale/非法/缺失不误恢复、fresh A 恢复收包；短段配置下 fresh-C 启动停业务、
  fresh A 后 spool 出段且 handoff 链接、Suricata health=active、再次 fresh C 停止、
  stopped 状态 SIGTERM 正常退出且断言退出码）、
  `contract-tests`、`connector-e2e`、`connector-image`、suricata-*、clang-tidy、
  sanitizer 等既有 job 不回归。

# SPK-04：Kafka 故障状态机 / connector 缓存 / 磁盘水位（WP0 草案）

> 状态：WP0 设计草案（§1–§10 行为决策已冻结）；**slice 1 实现已回填见 §11**。
> 关联：issue #65 / ADR-0001 第 4.8、4.10.1b、4.10.2 节。
> 约束：所有构建/测试走 GitHub Actions，本地不编译。
> 本切片范围：Zeek writer 在 B 状态写加密磁盘缓存、connector 恢复后按序排空、
> C 状态绝不写缓存、密钥不可用时降级。Suricata EVE reader、健康/指标接口、
> combined watermark 具体数值、KEK 轮换、Kafka TLS/SASL 未实现（§11.8）。

## 1. 两个必须分开的状态

| 状态 | 判定 | 业务 | 缓存 |
| --- | --- | --- | --- |
| A. 正常 | connector 可用，Kafka 可写 | capture/Zeek/Suricata/spool/connector 正常 | 否 |
| B. connector 崩溃/不可用 | UDS 连接拒绝/断开，进程不在 | Zeek/Suricata 写有界缓存；connector 恢复后直写 + 排空 | **是** |
| C. Kafka 不可达 | connector 活着，metadata/admin 连续失败 | 停 capture/Zeek/Suricata/pcap spool；保留 connector/BFF/UI/健康/管理面 | **否** |

**禁止**把 C 判成 B，也禁止在 C 期间写缓存。C 期间接受数据缺口并审计/告警。

### 1.1 C 状态控制信号（已冻结）

仅靠“数据 UDS 断连/拒绝”无法区分 B（connector 崩溃）与 C（connector 活着但 Kafka 不可达）。v1 用数据面 `ACK/ERROR` 响应帧（#74 §4.1）+ 独立控制面双重信号，writer 不猜：

- **控制 UDS**：`/run/probe/egress/connector.ctl`（与数据 UDS 分开）。connector 启动后保持监听/订阅；状态帧为一行 JSON：`{"state":"A|C","epoch":<单调递增>,"pid":...,"boot_id":"...","updated_monotonic_ms":...,"reason":"..."}`。v1 不定义 `DRAINING` 控制状态；优雅停机用数据面 `CONNECTOR_STOPPING` 错误帧（#74 §4.1）表达，按 B 处理并写有界缓存，不得记成 C。
- **状态文件**：`/run/probe/egress/connector-state.json`，原子写（tmp+rename+fsync）；字段同上。它是排序锚点：connector 先把状态切到 C 并落盘，再发 `KAFKA_UNAVAILABLE` 错误帧，最后拒绝数据写入（数据 UDS 保持打开）。
- **数据面拒绝帧**：C 期间 connector 不关闭数据 UDS，而是对每个写入返回显式 `KAFKA_UNAVAILABLE` 错误帧（带 epoch/seq，见 #74 §4.1），不得静默接收后丢弃。writer 收到该帧即走 C，不写缓存；该帧是 C 的权威信号，控制面缺失时仍按 C。
- **心跳/TTL**：connector 每 1s 更新状态文件/控制帧；writer 超过 3 个周期未更新视为控制面失效。`pid`/`boot_id` 不匹配视为旧状态。
- **writer 判定顺序（冻结，按优先级，不得跳序）**：
  1. 收到 `KAFKA_UNAVAILABLE` 错误帧 → C；不缓存、停业务。最高优先级，覆盖“数据 UDS 可写/控制状态非 C”。
  2. 控制状态新鲜 C → C；停止写入、不缓存。若数据 UDS 仍可写，审计 `CONNECTOR_CONTRACT_VIOLATION`（C 期间本应拒绝），不得继续直写。
  3. 数据 UDS 可写且控制状态非 C（A 或缺失/过期）→ A 直写，不缓存；控制面缺失/过期只审计 `CONTROL_PLANE_DEGRADED`。
  4. 数据 UDS 写入失败/拒绝，且无 `KAFKA_UNAVAILABLE`：
     - 控制状态新鲜 A → B 缓存，审计 `CLASSIFIED_B`。
     - 控制状态新鲜 C → 已由规则 2 覆盖，按 C，不缓存。
     - 控制状态缺失/过期/不匹配 → B 缓存，审计 `STATE_UNKNOWN`。**该不可判定窗口已由用户于 2026-12-25 明确接受**：正常 Kafka 不可达必须先发 `KAFKA_UNAVAILABLE`，因此此分支只覆盖“connector 连错误帧都发不出”的 connector 故障；极端双故障（Kafka 不可达 + 控制面失效 + connector 无法发错误帧）仍可能写缓存，属于已接受的残余风险。
- **唯一缓存入口 + C 优先级**：只有“数据 UDS 写入失败/拒绝且未收到 `KAFKA_UNAVAILABLE`”才允许缓存；收到 `KAFKA_UNAVAILABLE` 或控制状态新鲜 C 时一律不缓存。数据 UDS 可写且控制非 C 时不得缓存。优先级固定为 `KAFKA_UNAVAILABLE` > 新鲜控制 C > 数据可写（A）> 数据失败后的 A/未知分类。
- **connector 义务**：Kafka 探测失败后必须先在数据面发送 `KAFKA_UNAVAILABLE`（并更新控制状态），再拒绝数据写入、保持连接打开；违反此顺序属于 connector 缺陷，由 F10 覆盖。控制面自身故障不得被当成 C。

## 2. 阈值与恢复（已拍板）

- 失败：连续失败 **6 次或 5 分钟**（可配置）→ 进入 C，停业务。
- 恢复：metadata/admin 连续成功 **3 次且稳定 30 秒**（可配置）→ 自动拉起业务。
- 探活使用 Kafka metadata/admin，不依赖 producer 是否有消息。
- 拉起实现（systemd/supervisor/独立 controller）、权限、防抖、重启顺序由 probe 团队设计；未设计/测试前不得验收“自动停/自动拉起”。

## 3. 缓存适用范围

- 仅 connector 进程崩溃/不可用。
- 路径：`/xbits/data/cache/kafka-logs-push/`
  - `zeek/<stream>/`
  - `suricata/alerts/`
- 只保留待投递事件，不是查询库；投递后删除。
- 缓存写入者：v1 由共享 egress cache writer 库写入（见 §10.3）；本文件定义接口、加密与清理要求。
- Suricata 常开 file 只允许 alert，不是全量日志；不得改变 Zeek 正常路径不落盘。

## 4. 缓存写协议（草案）

每个事件至少包含：

- `event_id`（全局唯一，去重）
- `sequence`（单 writer/stream 单调递增）
- `observed_at` / `event_type` / `stream`
- `payload`（与 UDS 帧一致的 JSON 或可转换格式）

建议：

- 分段追加，段状态固定为 `open` / `committed` / `delivered`；manifest 记录段号、字节数、事件数、`last_sequence`、状态、`key_id`、校验和。
- 写入流程：写临时文件 → fsync → rename/原子提交 → 更新 manifest；崩溃恢复只认 `committed` 段。`open` 段是“未提交段”：**不得为腾空间删除**；崩溃恢复时直接截断/丢弃（不投递、不计数为已投递）。
- **清理与满盘（冻结，解决“覆盖最旧”与“不得删除未提交段”的冲突）**：
  1. 正常清理只删 `delivered` 段（已确认投递）。
  2. 空间不足时，先删最旧的 `committed + delivered` 段。
  3. 若没有可删的已投递段，按 bounded delivery 淘汰最旧的 `committed + undelivered` 段，审计 `CACHE_EVICT_UNDELIVERED`（计数 + 最旧 `observed_at`）；这是允许的溢出丢弃，不是删除未提交段。
  4. 若只剩 `open` 段或仍无法释放空间：停止缓存写入，丢弃新事件并审计 `CACHE_DROP_NEW`；**不得删除 `open` 段，不得反压 capture**。
  5. 任何淘汰/丢弃都必须可区分、可告警，不得只报一个 `drop`。
- **缓存 at-rest 加密（v1 必选，已冻结）**：
  - 算法：AES-256-GCM；每段随机 DEK，DEK 由 KEK 以 AES-256-GCM 包装后存段头；段头另含 `key_id`/nonce；manifest 只存元数据，不存明文 payload。
  - KEK：`/xbits/etc/probe/cache-key`（root:probe 0640，32 字节）或部署注入的 KMS 包装密钥；`key_id` = KEK 的 SHA-256 前 8 字节；密钥不得进仓库/日志/镜像。
  - 目录 `0700 probe:probe`，文件 `0600`；缓存根 `/xbits/data/cache/kafka-logs-push/` 不与其他用户共享。
  - 轮换：新段用新 `key_id`；旧段排空或重加密后删旧密钥；支持 active/previous 两把 KEK。
  - 密钥不可用：**禁止明文降级**；缓存关闭、健康报 `cache_unavailable`、审计并按 bounded delivery 丢新事件；B 状态“尽力不丢”承诺同时失效并明示。
- **Kafka 传输保护（v1 必选，已冻结）**：`security.protocol=SASL_SSL`（或 mTLS），TLS 1.2+（优先 1.3），校验 CA 与主机名；SASL/SCRAM-SHA-512 或 mTLS；topic ACL 仅授予 `probe.zeek.v1`、`probe.suricata.alert.v1` 的 Write/Describe；retention/删除策略必须显式配置并写入验收，不得留空或无限期。缓存与 Kafka 的保护方案一起评审，不能只加密一边。

## 5. 磁盘预算与降级

已拍板口径：

- 缓存与 pcap spool **同盘**。
- 20% 是整盘 cache 上限，**不是安全余量**。
- 总预算 = pcap spool + egress cache + OS 预留 < combined watermark。
- 同盘会互相挤占；必须定义谁先降级/丢弃并分开审计。

**设计默认（WP0 可调）**：

1. 保 capture（绝不因磁盘反压收包）。
2. pcap spool 优先保留；spool 自身按段轮转/删最旧。
3. egress cache 可丢；按 §4 先淘汰已投递/已提交段，再 `CACHE_DROP_NEW`，审计/告警分开。
4. OS 预留不得被侵蚀。

WP0 需给出：

- combined watermark 具体值/计算公式（按盘容量、写入速率、15 分钟 spool 估算）。
- spool/cache 各自上限与触发顺序。
- 淘汰/丢弃的审计字段（状态、段号、事件数、最旧 `observed_at`、`CLASSIFIED_B`/`STATE_UNKNOWN`/`CACHE_DROP_NEW`）。
- 与 spool 切段丢弃的区分（不能只报一个“drop”）。

## 6. 恢复顺序与去重

- connector 恢复：先健康检查，再直写新数据；同时按 sequence 排空旧缓存。
- 允许新数据先于旧缓存到达 Kafka 时，消费端必须能按 `event_id` 去重、按 `observed_at`/sequence 处理乱序；probe 不承诺全局有序。
- 排空失败：默认保留缓存、重试；**仅磁盘满时**按 §4 的 bounded delivery 淘汰 `committed + undelivered` 段，必须审计 `CACHE_EVICT_UNDELIVERED`；正常排空失败不得删除未确认投递的事件。
- **仅 connector 崩溃缓存路径**：在缓存保留期内，已缓存且未超过投递窗口的事件尽力不丢（bounded at-least-once）；允许重复投递优先于丢失，但不得写成端到端绝对 at-least-once。
- **Kafka 不可达路径不承诺**：按已拍板停业务、不缓存、不补送，接受数据缺口并审计；不得把“at-least-once”套到该路径。
- 整体是 **bounded delivery**：producer delivery report 只是 broker ack，不等于分析平台消费；队列满/缓存溢出/超时允许丢弃并审计。
- 缓存与直写的切换点必须有 watermark/checkpoint，避免同一事件重复写两份。

## 7. 审计/健康

- 字段：状态 A/B/C、连续失败次数、最近错误（脱敏）、缓存字节/事件数、最旧事件时间、丢弃/覆盖计数、排空进度、watermark。
- BFF 只展示系统健康；不做安全告警内容（D12）。
- 日志限频；状态变化必须记录，不能每轮刷屏。
- 任何“停止采集/停止转发”必须可由健康接口和审计日志解释。

## 8. 测试矩阵

| 编号 | 场景 | 期望 |
| --- | --- | --- |
| F1 | connector 正常 | 不写缓存 |
| F2 | 杀 connector | writer 进入 B，缓存有界写入 |
| F3 | connector 恢复 | 直写 + 排空；无未提交删除 |
| F4 | Kafka 不可达（connector 活） | 进入 C；停 capture/Zeek/Suricata/spool；**不写缓存** |
| F5 | Kafka 恢复 | 3 次/30 秒后自动拉起；顺序/健康正确 |
| F6 | 缓存盘满 | 按顺序淘汰：已投递 → 已提交未投递（审计）→ `CACHE_DROP_NEW`；`open` 段不删；capture 不被反压 |
| F7 | 缓存写失败/只读 | 停止缓存、上报；不崩溃 |
| F8 | 崩溃恢复（manifest 半写） | 只恢复 `committed` 段；`open` 段截断丢弃、不投递；无重复/损坏 |
| F9 | 同盘 spool 挤占 | 按默认顺序降级；审计分开 |
| F10 | Kafka 不可达但 connector 活着 | 控制面先发 C，数据面返回 `KAFKA_UNAVAILABLE`；writer 不写缓存，停业务 |
| F11 | 控制面缺失/过期，数据 UDS 拒绝且无 `KAFKA_UNAVAILABLE` | 归 B 缓存并审计 `STATE_UNKNOWN`（用户已接受该窗口）；不得误报 C |
| F12 | 控制面缺失/过期，数据 UDS 仍可写 | 继续直写、不缓存，审计 `CONTROL_PLANE_DEGRADED` |
| F13 | 控制面缺失/过期，数据 UDS 拒绝但先收到 `KAFKA_UNAVAILABLE` | 按 C，不缓存；错误帧优先于控制面缺失 |
| F14 | connector 优雅停机（`CONNECTOR_STOPPING`） | 按 B 有界缓存，不误判 C |
| F15 | 缓存密钥缺失/错误 | 禁止明文降级；`cache_unavailable`；丢新事件并审计 |

## 9. WP0 退出标准

- [ ] 三状态判定条件、阈值、恢复条件可测试。
- [ ] C 期间不写缓存有测试/证据（F4/F10）。
- [ ] 控制 UDS/状态文件/拒绝帧契约可执行；B/C 误判有测试（F10/F11/F12/F13/F14）。
- [ ] 未知态归 B 的不可判定窗口有用户决策记录（2026-12-25 已接受），且 F11 覆盖。
- [ ] 数据面 `KAFKA_UNAVAILABLE`/`CONNECTOR_STOPPING` 响应帧与 #74 §4.1 协议一致，跨 PR 无冲突。
- [ ] 缓存格式/manifest/原子写/fsync/清理明确。
- [ ] 满盘淘汰顺序与 `open` 段保护有测试（F6/F8）。
- [ ] 缓存 AES-256-GCM、密钥管理/轮换、目录/文件权限与 Kafka TLS/SASL/ACL/retention 是 v1 交付与验收项（F15），不留“是否加密”待定。
- [ ] 磁盘预算公式和降级顺序明确；数值可实测。
- [ ] 恢复乱序/重复/去重方案明确。
- [ ] 审计/健康字段可供 BFF 使用。
- [ ] 未验证项不得写成已验收。

## 10. 实现参数（不改变已冻结行为）

1. connector 崩溃检测：egress writer 对缓存判定负责（§1.1）；supervisor/控制器只负责进程重启与健康上报，不替代 writer 的 B/C 判定。
2. C 期间数据面：connector 保持数据 UDS 打开，返回显式 `KAFKA_UNAVAILABLE` 拒绝帧，不静默接收。
3. 缓存写入者：v1 由共享 egress cache writer 库写入；Zeek writer 与 Suricata EVE reader 复用同一实现，不引入独立 relay 进程。
4. `event_id` 生成：见 OCSF 契约 §9（ULID/UUIDv7 待定），cache 只消费不生成。
5. combined watermark 的具体数值/公式：WP0 按盘容量、写入速率、15 分钟 spool 估算实测，不改变“保 capture、spool 优先、cache 可丢”的顺序。

## 11. slice 1 实现回填（Zeek writer B 缓存 + 排空）

### 11.1 代码位置与构建约束

- 实现在 `docker/zeek-ndpi/writer-plugin/src/cache/`：`CacheStore.{h,cc}`（分段/manifest/恢复/淘汰）
  与 `Crypto.{h,cc}`（AES-256-GCM / SHA-256，OpenSSL EVP）。
- **为什么不放在本目录**：Zeek 镜像构建上下文是 `docker/zeek-ndpi/`（`Dockerfile` 只 COPY
  该目录），无法引用 `src/egress/cache/`。因此库先随 writer 插件构建，接口不依赖 Zeek，
  仅有 C++17 + OpenSSL 依赖，可原样提取。
- **提取为后续**：把上述四个文件迁到 `src/egress/cache/`（或独立 target：`probe_egress_cache`），
  writer 插件通过构建参数/子模块引用；Suricata EVE reader 复用同一 target。属于构建结构调整，
  不改变本文件的磁盘格式与行为，单列 PR。
- writer 接入：`writer/UdsClient.{h,cc}`（发送线程内）、`writer/Config.{h,cc}`（可选配置项）。
  `ProbeUdsWriter.cc` 未改：`DoFinish()` 已调用 `finish()`，`DoHeartbeat()` 调用
  `emit_periodic_audit()`。
- 测试：`docker/zeek-ndpi/tests/writer/{crypto_test.cc,cache_store_test.cc,uds_client_test.cc,
  protocol_test.cc}`（ASan/UBSan 的 `writer-core`）与 `docker/zeek-ndpi/tests/writer_e2e.py`
  （`writer-e2e` 真链路）。

### 11.2 磁盘格式（已实现）

每 stream 一个目录（默认 `/xbits/data/cache/kafka-logs-push/zeek/<stream>/`）：

```
<dir>/manifest                         原子文本 manifest
<dir>/seg-<16位十进制 id>.open         正在追加（永不投递）
<dir>/seg-<16位十进制 id>.seg          已提交（可投递）
```

- 段头 80 字节：`PROBCSEG`(8) + version u8=1 + flags u8=0 + `key_id`(8) + DEK 包装 nonce(12)
  + u16 包装长度(=48) + 包装后的 DEK(48)。
- 记录：u32 长度（=12 nonce + 密文 + 16 tag）+ nonce(12) + AES-256-GCM 封印的
  `(u64 sequence, u64 observed_ms, u32 payload_len, payload)`；AAD = u64 段号。
  `observed_ms` 取自 Zeek JSON 的 `ts`（缺失时为 0，不影响写入）。
- `sequence` 由 cache 在 append 时按 stream 单调分配并持久化（不是 UDS 的 per-connection
  `seq`）；manifest 记录 `first_sequence`/`last_sequence`、事件数、字节数、`oldest/newest_observed_ms`、
  `key_id` 与整段 SHA-256。无 `event_id`（writer/缓存都不生成，connector 逐帧生成）。
- 提交：`fsync(open)` → `close` → 计算 SHA-256 → `rename(.open → .seg)` → fsync 目录 →
  写 manifest（tmp 0600 + fsync + rename + fsync 目录）。**manifest 的 `rename(tmp → manifest)`
  成功才是提交点**：rename 成功前不把该段发布进内存可投递状态（`segments_`/`undelivered_*`），
  也不清空 `open_*`/`open_dek_`。
  - manifest 在 rename **之前**失败（open/write/fsync/close/rename 失败）：把 `.seg` rename 回
    `.open` 并重新打开 append fd，段保持可重试（close/下次 rotate 再提交），事件不计 dropped；
    **只有回退 rename 也失败**时才把整段 events/bytes 一次性计入 `dropped_new_events/bytes`、
    审计 `CACHE_OPEN_TAIL_LOST`（segment/events/bytes/原因，尽力 unlink 文件），绝不留下未入
    manifest、下次恢复会被无计数丢弃的 `.seg`。段要么可投递、要么计入 dropped，二者只取其一。
  - manifest rename **已成功**、仅其后的目录 fsync 失败：rename 已对所有读者可见，按已提交处理
    （发布内存段、保持 available、绝不回退 `.open`），审计 `CACHE_MANIFEST_DIR_FSYNC_FAILED`
    （segment/events/bytes/error）。最坏崩溃后果是 manifest 目录项未持久化（旧 manifest 保留）→
    恢复时 `.seg` 成孤儿，按恢复规则审计解码出的 events/bytes 后删除；绝不会出现 manifest 指向
    `.open` 的矛盾状态。`mark_delivered`/`delete_segment`/`recover` 重写 manifest 遇到该 warning
    同样审计，不静默。
  崩溃只可能留下：`.open`（丢弃）、已 rename 但未入 manifest 的 `.seg`（孤儿，删除前审计解码出的
  events/bytes）、旧 manifest（tmp 被清理）。
- 恢复：只信任 manifest 中“文件存在且大小精确匹配”的段；`.open` 删除并审计
  `CACHE_DISCARD_OPEN`；无 manifest 条目的 `.seg`（崩溃窗口孤儿）先用段内 DEK 解码，
  删除前审计 `CACHE_DISCARD_ORPHAN segments=N known_events=… known_bytes=…
  unknown_segments=… unknown_bytes=…`：可解码段给出精确事件/字节，不可解码段给出 stat 文件大小。
  `open()` 同对象重试（上次 append/commit 失败后）在恢复开头关闭并清零遗留的 open fd/计数，
  再从 manifest 重建；否则 append 会写进恢复已 unlink 的 `.open` inode。
  manifest 损坏则清空该 stream 目录重置并审计 `CACHE_MANIFEST_CORRUPT`（manifest 是唯一权威，
  不投递不可信数据）。manifest 中 `state=delivered` 但文件尚在（崩溃在 unlink 前）的段
  **不会重放**，`close()` 正常清理时删除。大小与 manifest 不符的段视为缺失：审计
  `CACHE_SEGMENT_SIZE_MISMATCH`（expected/actual）后**立即 unlink**，避免下次启动再被当作
  孤儿重新走一遍删除流程。
- **恢复的 I/O 错误一律 fail closed**：manifest 读取区分“不存在 / 损坏 / I/O 错误”三类。
  不存在（ENOENT）视为新目录；解析失败或超过 8 MiB 视为损坏（清空重置 + `CACHE_MANIFEST_CORRUPT`，
  超限时 detail 记录 `manifest exceeds 8388608 bytes`）；其余 open/fstat/read/close 错误
  （EACCES/ELOOP/EMFILE/EIO/非普通文件等）视为 I/O 错误：**不删除任何文件、不改写 manifest**，
  store 置 unavailable（`CACHE_UNAVAILABLE reason=manifest_io`），`open()` 返回 false，可重试。
  段文件 `stat` 只有 ENOENT 才按缺失删除 manifest 条目并审计 `CACHE_SEGMENT_MISSING`；
  其他 errno 审计 `CACHE_SEGMENT_STAT_FAILED`（segment + errno/strerror）并 fail closed
  （条目与文件都保留），避免瞬时 EMFILE/EIO 把未投递数据当成损坏清掉。cache 目录内的
  manifest、manifest.tmp、`.open`、`.seg` 与 KEK 全部以 `O_NOFOLLOW` 打开，目录本身用
  `lstat` 拒绝符号链接；`cache_root=/` 在配置解析期直接拒绝（否则会被规范化成空串，缓存落入
  `/zeek/<stream>`）。注意 `ensure_directory` 只对**最终路径分量**做 `lstat` 拒绝 symlink，
  上级路径前缀不逐级校验，必须由部署保证可信（见 §11.5 部署注记）。
- `open` 段崩溃语义：硬崩溃直接丢弃，不投递；进程正常 `close()`/`DoFinish()`/析构时
  `close()` 会把 open 段提交为 committed，**即使 store 已因淘汰/磁盘错误 unavailable** 也提交
  完整前缀并审计 `CACHE_CLOSE_COMMITTED`；提交失败时先按上一条回退为 `.open` 重试，仍失败
  （rename/回退/写 manifest 失败，或记录写入失败后 `ftruncate` 也失败导致段不可提交）则尾部事件
  计入 `dropped_new_events/bytes` 并审计 `CACHE_OPEN_TAIL_LOST`（segment/events/bytes/reason），
  不再静默消失。单条记录写失败后先
  `ftruncate` 回退到上一条记录边界，使段仍以完整记录结尾；`ftruncate` 失败则标记该 open 段
  不可提交（审计 `CACHE_OPEN_TRUNCATE_FAILED`，拒绝后续 append 与 rotate），绝不把半条记录
  写进 committed 段。header-only 的 `.open` 在 close/rotate 时直接 unlink。

### 11.3 加密与密钥（已实现）

- 每段随机 32 字节 DEK；KEK（32 字节）以 AES-256-GCM 包装 DEK，AAD 为 `key_id`；
  `key_id = SHA-256(KEK) 前 8 字节`；段头与 manifest 都记录 `key_id`。
- 每条记录随机 12 字节 nonce，AAD 为段号；密文与 tag 一并落盘。manifest 只存元数据，
  不含 payload。段文件内不存在明文（e2e/单测用 marker 校验）。
- KEK 来源：`CacheConfig.key_file`（默认 `/xbits/etc/probe/cache-key`），要求普通文件、
  恰好 32 字节、无 world 权限位（`mode & 0007 == 0`，即 0600/0640 均可）、打开用 `O_NOFOLLOW`；
  或仅测试用的 `injected_key`（不从 Zeek filter config 解析，避免密钥进脚本表/日志）。
- 密钥缺失/长度错误/world 可读：`open()` 失败、`available=false`，审计
  `CACHE_UNAVAILABLE reason=key`，**不写任何明文/段**；writer 降级为有界内存队列。
- `key_id` 与已有 manifest 不一致（换错钥匙）：`available=false`，审计
  `CACHE_UNAVAILABLE reason=key_mismatch`，**保留旧段不删除、不尝试用错钥匙解密**；
  恢复正确 KEK 后可直接继续排空。
- 目录 `0700`、manifest/段文件 `0600`（显式 fchmod，不受 umask 影响）。
- **未实现**：active/previous 双 KEK 轮换、KMS 包装、按段重加密；`root:probe 0640` 的属主/属组
  由部署负责（插件只做权限位检查，不 chown）。

### 11.4 B/C 判定与写入（已实现）

- **B（写缓存）触发**：数据 UDS 连接失败/断开且未收到 `KAFKA_UNAVAILABLE`，含
  `CONNECTOR_STOPPING`、`INTERNAL`、`PROTOCOL` 错误帧后的断链。每 episode 审计一次
  `CLASSIFIED_B trigger=<connection_lost|connect_failed|connector_stopping|...>
  control=<A|C|unknown> <cache 字段>`。B 期间内存队列按批（≤64）在锁外加密落盘；队列排空即
  `commit_open()`，使事件在进程崩溃前可投递。缓存被配置关闭（`cache_enabled=0`）时不判定
  B/C、不读状态文件、不发 `CLASSIFIED_B`，与 #114 的内存语义完全一致。启动后尚未发起第一次
  连接（fd 未建立但 episode 未开始）不算 B、不落盘；只有连接失败或已建立的连接断链才开启
  episode，避免健康 writer 在首连前被误判为 B 并把队列提前写盘。
- **C（绝不写缓存）**：收到数据面 `KAFKA_UNAVAILABLE` 即 C（权威，优先级最高）；清空内存队列、
  丢弃新事件、审计 `kafka_unavailable` / `c_state_drop_new`，不触碰缓存。C 中即使还有
  已提交段也不排空、不标记投递；等状态文件恢复 A 后重新连接再排空。
- **B 期间的新鲜控制 C**：数据连接已断、未收到错误帧时，读取状态文件（`state_max_age_ms`
  内为新鲜）；新鲜 C 则完全不写缓存，保留有界内存队列并审计
  `CACHE_SUPPRESSED_CONTROL_C`；状态回到 A/unknown 后审计 `CACHE_CONTROL_C_CLEARED` 并恢复缓存。
  过期/缺失状态视为 unknown，按 B 缓存（用户 2026-12-25 已接受该不可判定窗口）。
- **排空顺序**：重连后先把最旧的 committed 段加载到内存并逐条发送（段内按持久化 sequence
  递增），全部 ACK 后用累计 ACK 映射删除该段，再加载下一段；**同一连接上缓存段全部排空后才发送
  新事件**（不并行直写），以保证首次投递顺序。允许重复：断链重发未 ACK 的记录（段保持
  undelivered，重连后从首个未 ACK 记录继续）。排空失败（load/mark_delivered 失败）保留段并
  重试，审计 `CACHE_DRAIN_FAILED`（1s 限频）；不会为了重试而删除段。
- **写盘期间的控制面复查**：`cache_pump` 每批（≤64）落盘前都重新读取控制状态（绕过
  `cache_state_check_ms` 节流）：新鲜 C 时设置 `cache_control_c_`、审计
  `CACHE_SUPPRESSED_CONTROL_C` 并停止后续批次，控制面恢复 A/unknown 后审计
  `CACHE_CONTROL_C_CLEARED`。已写批次留在磁盘（A 恢复后照常排空），剩余事件留在有界内存队列。
  `wait_for_backoff` 先分类再 pump，避免“先写一批再发现 C”。
- **控制状态文件的信任边界（已知残余风险）**：只校验 `state` 字段与 mtime 新鲜度
  （`state_max_age_ms`，默认 3000 ms）；文件中的 `pid`/`boot_id`/`epoch` **不校验**。
  若该文件被替换为新鲜 `state=C`，writer 会在一个状态检查周期（默认 500 ms）内停写缓存；
  被替换为 `state=A` 则会在下一次分类或批次复查时恢复缓存写入。缓解：状态文件由 connector
  以 0600 写在同一 connector/writer 共享卷内，writer 只读；部署须保证该路径不能被其他进程
  写入（pid/boot_id 校验列在 §11.8）。读取上限为 64 KiB（`read_state_file`）：更大的文件会被
  截断，JSON 解析失败按 unknown 处理（即按 B 缓存），不会把截断内容误判成新鲜的 C/A。
- **关闭**：`finish()` 只有在“最后分类为 B + 缓存可用 + 非控制 C”时把内存残留追加到缓存并
  审计 `CACHE_FINISH_FLUSH`；A 或 C 一律丢弃（计入 `dropped_finish`）。已提交段留在磁盘，
  下次启动 `CACHE_RECOVERED` + 排空。
- **缓存不可用**（KEK/磁盘/权限）：`CACHE_DEGRADED`（60s 限频）+ `CACHE_UNAVAILABLE`（一次），
  每 30s 重开一次；B 降级为有界内存队列 + drop-new，绝不阻塞 capture、绝不崩溃。
- **与冻结设计 §1.1 的差异（记录在案）**：
  1. 未实现“数据 UDS 仍可写 + 新鲜控制 C → 停写 + CONNECTOR_CONTRACT_VIOLATION”。连接正常时
     writer 不轮询状态文件，仍以数据面 `KAFKA_UNAVAILABLE` 作为唯一 C 入口（与 #114 一致）；
     控制面新鲜 C 只在已经处于 B（断链）时用于抑制缓存。connector 先发错误帧的契约由 F10/e2e 覆盖。
  2. 未单独发 `STATE_UNKNOWN` / `CONTROL_PLANE_DEGRADED`：未知态直接按 B，`CLASSIFIED_B` 的
     `control=unknown` 字段承载同一信息（F11 用重命名后的事件验收）。
  3. 控制 UDS（`connector.ctl`）未实现；只用状态文件 + 数据面错误帧。

### 11.5 淘汰与磁盘预算（已实现）

- 正常清理：`mark_delivered()` 先持久化 `delivered` 再 unlink 文件与 manifest 条目；unlink 失败
  保留 `delivered` 状态，`close()`/恢复时再清理（`CACHE_REAP_DELIVERED_FAILED` 审计）。
- 空间不足（`total + open + projected > cache_max_bytes` 或低于 `min_free_bytes` 的 statvfs 余量）：
  1. 先删最旧的 `delivered` 段（只有崩溃残留才会存在）；
  2. 再按段号淘汰最旧的 `committed + undelivered` 段，逐段审计 `CACHE_EVICT_UNDELIVERED`
     （segment/events/bytes/oldest_observed_ms/累计淘汰数）；
  3. 只剩 `open` 段仍不够：停止写入、丢弃新事件，store 审计 `CACHE_DROP_NEW reason=no_space`
     （1/1024 限频），writer 追加 `CACHE_DROP_NEW dropped=<n>`（1/64 限频）；
  4. **永不删除 `open` 段，永不反压 capture**；`open` 段本身超过预算时也只能丢弃后续新事件，
     直到 `commit_open()` 把它变成可淘汰的 committed 段。
- statvfs 失败（拿不到文件系统余量）不等于空间充足：此时只跳过 `min_free_bytes` 检查，
  `cache_max_bytes` 预算仍强制生效；首次与之后每 1024 次审计 `CACHE_STATVFS_FAILED`
  （目录/failures/max_bytes），让运维能看到正处于弱约束状态。
- 预算默认值（provisional）：每 stream `max_bytes=64 MiB`（可配 1 MiB–4 GiB）、
  `segment_bytes=1 MiB`（4 KiB–16 MiB）、`segment_events=4096`、`min_free_bytes=64 MiB`。
- **未实现**：整盘 20% combined watermark、与 pcap spool 的同盘协调/优先级、按盘而非按 stream
  的预算。数值仍是 WP0 工作；本切片只保证单 stream 有界与淘汰顺序（F6）。
- **部署注记**：`cache_enabled` 默认开启，目录默认 `/xbits/data/cache/kafka-logs-push`，
  KEK 默认 `/xbits/etc/probe/cache-key`。若部署未挂载 `/xbits`，缓存会落在容器可写层：
  pod 重启即丢失、且占用容器磁盘（KEK 缺失时则 `CACHE_UNAVAILABLE reason=key`，降级为
  有界内存队列）。生产部署必须挂载 `/xbits` 并保证 KEK 就位。目录创建只对最终分量做
  symlink 检查（§11.2），因此 `/xbits` 及其上级前缀必须由部署正确挂载且不可被其他进程替换
  （不要把它放在攻击者可写的符号链接路径下）。

### 11.6 审计事件（已实现）

- B/C：`CLASSIFIED_B`（每 episode 一次，含 trigger/control/cache 字段）、
  `CACHE_SUPPRESSED_CONTROL_C`、`CACHE_CONTROL_C_CLEARED`，以及既有
  `kafka_unavailable`、`kafka_recovered`、`connector_stopping`、`disconnect`、`connect_failed`。
- 缓存生命周期：store 级 `CACHE_OPEN`，writer 级 `CACHE_OPENED`、`CACHE_RECOVERED`、`CACHE_DEGRADED`（60s 限频）、
  `CACHE_UNAVAILABLE`（每 store 实例一次）、`CACHE_STORED`（1s 限频）、
  `CACHE_FINISH_FLUSH`、`CACHE_COMMIT_FAILED`、`CACHE_MANIFEST_WRITE_FAILED`。
- 排空：`CACHE_DRAIN_START`、`CACHE_DRAIN_PROGRESS`（每段）、`CACHE_DRAIN_COMPLETE`（每 episode）、
  `CACHE_DRAIN_FAILED`（1s 限频）、`CACHE_DRAIN_ABORT`。
- 完整性/淘汰：`CACHE_SEGMENT_DELIVERED`（每段）、`CACHE_EVICT_UNDELIVERED`（每段）、
  `CACHE_DROP_NEW`（store 1/1024，writer 1/64）、`CACHE_DISCARD_OPEN`、
  `CACHE_DISCARD_ORPHAN`（segments/known_events/known_bytes/unknown_segments/unknown_bytes）、
  `CACHE_MANIFEST_CORRUPT`、`CACHE_SEGMENT_MISSING`、`CACHE_CORRUPT_SEGMENT`。
- 故障与恢复细节：`CACHE_SEGMENT_STAT_FAILED`（fail closed，含 segment/errno）、
  `CACHE_SEGMENT_SIZE_MISMATCH`（expected/actual，立即删除）、`CACHE_OPEN_TRUNCATE_FAILED`、
  `CACHE_CLOSE_COMMITTED`、`CACHE_OPEN_TAIL_LOST`（events/bytes/reason；既覆盖 close 时不可提交
  的 open 尾部，也覆盖 manifest 写失败且 `.seg → .open` 回退失败时的整段丢弃）、
  `CACHE_MANIFEST_DIR_FSYNC_FAILED`（manifest rename 已成功、仅目录 fsync 失败；段按 committed
  处理，不回退；rotate/deliver/delete/recover 重写各处均审计）、
  `CACHE_STATVFS_FAILED`（1/1024 限频）。
- `stats`/`final`/`CLASSIFIED_B` 行内含 cache 字节/事件/最旧 `observed_at`/淘汰/丢弃/排空计数。
- **未实现**：健康接口/指标端点（BFF 可用的 `cache_unavailable` 字段）。当前只能从审计日志解释，
  健康/统计暴露单列后续。

### 11.7 测试与 F1–F15 覆盖

CI：`zeek-writer`（writer-core ASan/UBSan + writer-e2e）、`zeek-ndpi`、`ci`；运行链接见 PR 描述。
实现 head `bba4eab` 的实测结果（其后仅回填本节与 F 表，不改代码）：

- `zeek-writer` run [52001281100](https://github.com/Cxiyuan/probe/actions/runs/52001281100)：
  writer-core（共 74 个用例：crypto 8、cache 26、writer 28（含 11 个缓存场景）、protocol 12；
  非 sanitized 与 ASan/UBSan 两轮）✅、writer-e2e（真实 Zeek → connector → mock Kafka，
  B/C/恢复三阶段）✅。PR 触发的同一 head run
  [52001286798](https://github.com/Cxiyuan/probe/actions/runs/52001286798) 同样全绿。
- `zeek-ndpi` run [52001281139](https://github.com/Cxiyuan/probe/actions/runs/52001281139)：
  image-smoke、plugin-sanitizer（ASan+UBSan）、plugin-clang-tidy ✅（PR run
  [52001286794](https://github.com/Cxiyuan/probe/actions/runs/52001286794) 同）。
- `ci` run [52001281140](https://github.com/Cxiyuan/probe/actions/runs/52001281140)：全部 16 个 job ✅
  （含 sanitizer、clang-tidy、secret-scan、connector-e2e；PR run
  [52001286886](https://github.com/Cxiyuan/probe/actions/runs/52001286886) 同）。

| 编号 | 本切片覆盖 | 证据（单测/ e2e） |
| --- | --- | --- |
| F1 | 是 | `client_healthy_connection_does_not_write_the_cache`；正常连接 ACK 后无 append/段 |
| F2 | 是 | `client_b_connect_failure_caches_and_drains_in_order`、`client_disconnect_caches_unacked_and_restart_drains`；e2e connector stop → `CLASSIFIED_B`/`CACHE_STORED` + `.seg` 文件 |
| F3 | 是 | 同上 + `CACHE_DRAIN_START/COMPLETE`、段删除、seq 连续；e2e 重启后 `check_contiguous` + 首投递有序 |
| F4 | 是 | `client_c_state_never_writes_the_cache`；e2e C 窗口 sink 不变、无新段、无 `CACHE_STORED`/`CACHE_DRAIN_*` |
| F5 | 否（connector 侧 3 次/30s 自动拉起） | 不在本切片；e2e 只验证状态文件恢复 A 后 writer 继续 |
| F6 | 是 | `cache_evicts_oldest_undelivered_under_pressure`、`cache_eviction_deletes_delivered_segments_before_undelivered`、`cache_never_deletes_the_open_segment_and_drops_new` |
| F7 | 部分（ENOSPC 注入未做） | 密钥/相对路径/淘汰失败 → unavailable；`cache_manifest_io_error_fails_closed`、`cache_segment_stat_error_fails_closed`、`cache_manifest_failure_after_rename_keeps_segment_retryable`（manifest 在 rename 前失败 → 回退 `.open` 重试，close 提交）、`cache_manifest_dir_fsync_failure_keeps_segment_committed`（manifest rename 成功后目录 fsync 失败 → 段保持 committed、审计、重启可恢复）、`cache_manifest_dir_fsync_warning_is_audited_on_deliver_and_evict`、`cache_manifest_dir_fsync_warning_is_audited_on_recover_rewrite`、`cache_open_retry_after_append_failure_rebuilds_open_state`、`cache_close_commits_prefix_after_eviction_failure`、`cache_close_accounts_lost_open_tail`（只读目录）；系统调用级 ENOSPC 注入未做 |
| F8 | 是 | `cache_discards_open_segment_on_crash`、`cache_manifest_corruption_resets_the_directory`、`cache_manifest_io_error_fails_closed`、`cache_segment_stat_error_fails_closed`、`cache_segment_size_mismatch_is_removed_immediately`、`cache_discard_orphan_reports_decodable_events`（孤儿按解码 events/bytes 审计）、`cache_append_commit_recover_and_deliver`、`cache_reaps_delivered_segments_left_by_a_crash` |
| F9 | 否（同盘 spool 挤占） | 依赖 spool/watermark，未实现 |
| F10 | 部分 | e2e C：connector 先置 C 再回 `KAFKA_UNAVAILABLE`，writer 不写缓存；单测 `client_fresh_control_c_suppresses_cache_until_it_clears`、`client_stale_control_c_does_not_suppress_cache`、`client_fresh_control_c_stops_the_cache_between_batches`（排空中途复查）；连接正常时仍只认数据面 C（§11.4 差异 1） |
| F11 | 是（审计名调整） | `client_stale_control_c_does_not_suppress_cache`：过期 C → B，`CLASSIFIED_B control=unknown` |
| F12 | 否 | 连接正常时不轮询控制面；`CONTROL_PLANE_DEGRADED` 未实现（§11.4 差异 1/2） |
| F13 | 是 | `client_c_state_never_writes_the_cache`：无状态文件时错误帧仍判 C；e2e C 同理 |
| F14 | 是 | `client_connector_stopping_caches_the_unacked_frame`；e2e connector stop |
| F15 | 是 | `cache_key_missing_wrong_size_or_public_fails_closed`、`cache_wrong_key_detected_without_deleting_segments`、`cache_segments_are_encrypted_and_tamper_is_detected`、`client_cache_unavailable_degrades_to_the_memory_queue`、`client_cache_unavailable_bounded_queue_drops_new` |

### 11.8 后续（本切片明确不做）

1. 缓存库提取到 `src/egress/cache/`，writer 与 Suricata reader 共用（§11.1）。
2. Suricata EVE alert 缓存与排空（同一库；本 PR 不含）。
3. 健康/指标接口：`cache_unavailable`、缓存字节/事件/最旧时间/排空进度（§7）；当前仅审计。
4. combined watermark 具体数值、与 pcap spool 的同盘预算/降级顺序（F9）。
5. KEK 轮换（active/previous、按段重加密）、KMS；属主/属组 `probe:probe`、`root:probe 0640` 部署化。
6. Kafka TLS/SASL/ACL/retention（connector 侧；e2e 目前仍是 mock Kafka 明文）。
7. F5 自动恢复阈值（3 次/30s）与 F12 控制面降级直写判定。
8. 只读目录/ENOSPC 故障注入（F7 完整化）：已补只读目录下的 close 前缀提交、open 尾部丢失计数、
   manifest/段文件 I/O fail-closed、manifest rename 前写失败的回退与整段丢失计数、manifest
   rename 后目录 fsync 失败的 warning 审计与重启恢复用例；ENOSPC 注入仍未做。进程内 reopen
   已改为先 close 旧 store（不再丢弃 open 尾部）；同对象 `open()` 重试会重置 open 状态（硬崩溃
   丢弃 `.open` 仍按 §11.2 设计）。rename 与 manifest 写入之间的硬崩溃窗口仍只做审计（孤儿
   解码 events/bytes），不计入 `dropped_new`；manifest rename 成功但目录项未持久化的崩溃窗口
   同样只表现为孤儿审计（不会出现 manifest 指向 `.open`）。
9. 控制状态文件的 `pid`/`boot_id`/`epoch` 校验（§11.4 残余风险）：当前只校验 `state` 字段与
   mtime 新鲜度。

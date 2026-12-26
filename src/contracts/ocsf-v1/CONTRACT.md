# probe OCSF v1 契约（FEAT-05 实现）

> 状态：实现层正式文档，落实 `DESIGN.md`（SPK-03）的 probe-owned provisional 决策；不重开
> OCSF 1.10.0、topic、envelope、class/profile 的已定选择。整体契约仍待平台确认。
> 范围：核心 class 的可执行映射、JSON Schema、validator、fixture、mock consumer 与 CI
> 契约测试。**不声称平台端到端交付**；Oracle TNS / Elasticsearch 只保留扩展位（WP10/WP11）。

## 1. 版本与 artifact

| 项 | 值 |
| --- | --- |
| contract version | `1.1.0` |
| event version | `1.1.0` |
| OCSF pin | `1.10.0` |
| owner（provisional） | probe 团队代管 |
| 平台 owner | 平台启动后确认；变更走 contract version |

artifact（均在本目录，允许跟踪）：

| 文件 | 用途 |
| --- | --- |
| `DESIGN.md` | SPK-03 设计（冻结决策），本目录的上级依据 |
| `CONTRACT.md` | 本文件：实现契约、validator 行为、未知字段/raw 策略、版本兼容 |
| `MAPPING.md` | 逐 stream 字段映射表与 no-silent-drop 规则 |
| `contract.json` | 机器可读 pin：版本、topic、event_type、扩展命名空间、已知属性、分区键 |
| `schema/event.schema.json` | JSON Schema 2020-12：envelope + 六个 event_type 的 payload |
| `fixtures/raw/` | 原始 Zeek / Suricata EVE 输入：嵌套 `id` 回归样例 + Zeek 9.0.2 JSON formatter 扁平 `id.*` 真实形状（`*-flat.json`）+ fallback |
| `fixtures/events/` | 六个核心示例事件 + raw fallback + unknown-attribute 审计样例 + 四个扁平形状 golden |
| `fixtures/topics/` | `probe.zeek.v1.ndjson` / `probe.suricata.alert.v1.ndjson` 两个 topic 流 |
| `fixtures/invalid/cases.json` | 负例：对 golden event 做显式 mutation，声明期望 finding code |
| `tools/probe_ocsf/` | 可执行库：contract / ids / mapper / validator / mock consumer / CLI |
| `tests/` | CI 契约测试（pytest） |
| `requirements.txt` | validator 运行时依赖（`jsonschema==4.23.0`） |

CI job：`.github/workflows/ci.yml` 的 `contract-tests (OCSF 1.10.0)`，只依赖 Python 3.12 +
上述 requirements，不依赖本地服务、Kafka 或平台，可重复运行。

## 2. Topic / key / envelope（实现摘要）

| topic | source | event_type |
| --- | --- | --- |
| `probe.zeek.v1` | `zeek` | `zeek.conn` / `zeek.dns` / `zeek.http` / `zeek.ssl` / `zeek.files` |
| `probe.suricata.alert.v1` | `suricata` | `suricata.alert` |

envelope 必填（键必须存在）：`probe_id`、`source`、`event_type`、`event_version`、`event_id`、
`observed_at`、`payload`；`community_id`、`zeek_uid`、`flow_id`、`raw` 允许为 null 但键必须存在。
envelope 与 `payload.metadata` 的字段归属按 DESIGN §3 冻结：`probe_id`/`event_id`/`source`/
`event_type`/`event_version`/`observed_at`/`community_id`/`zeek_uid`/`flow_id` 只在 envelope；
`metadata` 只允许 `version`、`product`、`profiles`（schema 对其 `additionalProperties:false`）。

partition key 优先级（`contract.partition_key`）：`community_id` → `probe_id + event_id`（分隔符
`:`）→ 空键。v1 中 `probe_id`/`event_id` 都是必填，因此第三档对合法事件不可达；保留实现仅为
向前兼容旧/残缺 producer。mock broker 使用确定性 crc32 取模 4 分区，**不是** Kafka 生产
partitioner，只用于展示同一 key 落到同一分区。

## 3. Payload pin

| event_type | class_uid | class_name | category_uid | category_name | type_uid | activity_id | severity_id |
| --- | ---: | --- | ---: | --- | ---: | ---: | --- |
| `zeek.conn` | 4001 | Network Activity | 4 | Network Activity | 400100 | 0 | 0 |
| `zeek.dns` | 4003 | DNS Activity | 4 | Network Activity | 400300 | 0 | 0 |
| `zeek.http` | 4002 | HTTP Activity | 4 | Network Activity | 400200 | 0 | 0 |
| `zeek.ssl` | 4001 | Network Activity | 4 | Network Activity | 400100 | 0 | 0 |
| `zeek.files` | 4001 | Network Activity | 4 | Network Activity | 400100 | 0 | 0 |
| `suricata.alert` | 2004 | Detection Finding | 2 | Findings | 200400 | 0 | 0–5（Suricata severity，未知 0） |

`metadata.version="1.10.0"`、`product.name="probe"`、`product.vendor_name="probe"`、
`profiles=[]`。`payload.time` 必须等于 `observed_at` 的 epoch 毫秒。

## 4. Validator

两层校验，均可执行（`tools/probe_ocsf/validator.py`）：

1. **JSON Schema 2020-12**（`schema/event.schema.json`）：envelope 形状与必填、event_type 与
   source 对应、class/category/type/activity/severity pin、metadata、时间与 event_id 格式、
   `payload=null ⇒ raw` 非空对象、`payload` 为 object ⇒ `raw=null`、各 class 追加必填
   （`src_endpoint.ip`、`dst_endpoint.ip`、
   conn/ssl 的 `connection_info.protocol_num`、`tls.version`、`http_request.http_method`、
   `http_request.url.url_string`/`scheme`/`hostname`/`port`/`path`/`query_string`、
   `query.hostname`、`query.type`、
   `rcode`、`finding_info.uid`、`finding_info.title` 等）。`http_response` 出现时 `code`
   必填且为 100–599。`zeek.files` 单独放宽：至少一个端点、`connection_info` 可选
   （`protocol_num` 可空）、`initiator_id=0`、`probe.file.tx_hosts/rx_hosts` 必须存在。
2. **语义校验**（JSON Schema 无法表达的部分）：

| code | 级别 | 规则 |
| --- | --- | --- |
| `envelope.observed_at.invalid` | error | 形如 `...T..:..:..sssZ` 但日期不存在 |
| `payload.time.mismatch` | error | `payload.time != observed_at` epoch ms |
| `payload_raw_conflict` | error | `payload` 非 null 且 `raw` 非 null（双份保留） |
| `payload.reserved_field` | error | envelope 字段被写进 payload |
| `metadata.reserved_field` | error | metadata 重复 probe/envelope 字段 |
| `connection_info.community.duplicated` | error | `connection_info.community_id`/`community_uid` 出现（community id 只在 envelope） |
| `conn.start_time.mismatch` | error | conn `start_time != payload.time` |
| `conn.end_time.before_start` | error | conn `end_time < start_time` |
| `files.initiator_id.unknown_required` | error | files `initiator_id != 0` |
| `files.hosts.empty` | error | `tx_hosts` 与 `rx_hosts` 都为空 |
| `files.representative.mismatch` | error | 代表性端点不等于 `tx_hosts[0]`/`rx_hosts[0]` |
| `raw.oversize` | error | raw 序列化超过 64 KiB |
| `raw.truncated` | warning | producer 标记 `_probe_truncated` |
| `envelope.unknown_field` | warning | envelope 出现契约外键（审计，不拒绝） |
| `payload.unknown_attribute` | warning | payload 出现未登记属性（审计，不拒绝） |
| `probe.unregistered_namespace` | warning | `probe.<domain>` 未登记（审计，不拒绝） |
| `payload.unmapped.present` | warning | payload 带 `unmapped`，逐字段审计 |
| `topic.unknown` | error | 消费到未登记 topic |
| `topic.event_type.mismatch` | error | event_type 不允许出现在该 topic |

未知字段按 DESIGN §5 “validator 不因未知字段失败，但必须可审计”：只产生 warning，并在
`ValidationResult` 的 audit 字段（`unknown_envelope_fields`、`unknown_payload_attributes`、
`unregistered_namespaces`、`unmapped_fields`）中列出。

DESIGN §2.1 明确不使用的 deprecated 字段 `is_src_dst_assignment_known` **不在**
`known_payload_attributes.network_activity` 白名单：payload 携带它时产生
`payload.unknown_attribute` warning 并进入 `unknown_payload_attributes` 审计，不会被当作
已知属性静默接受；schema 的 `additionalProperties=true` 只保证不拒绝，不构成认可。

## 5. 未知字段、扩展与 raw fallback（不静默丢字段）

映射遵守一条总规则：**每条原始记录的所有叶子字段要么被映射，要么被显式保留**。更强的
可执行约束是“consume 必须有输出”：mapper 标记为已消费的来源叶子必须出现在 envelope/
OCSF/`probe.*` 的最终字段上，否则必须原样留在 `unmapped`；`tests/test_no_silent_drop.py`
通过 `EXPECTED_OUTPUT` 逐叶子解析最终输出路径强制该不变量（见 `MAPPING.md` §9）。
`null`/`""`/`"-"` 按 Zeek unset 约定视为缺失，不输出也不进 `unmapped`。

1. 已知且 OCSF 1.10.0 有稳定位置 → 映射到标准字段（见 `MAPPING.md`）。
2. 已知但 OCSF 无稳定位置 → `probe.<domain>.<field>` 命名空间（`probe.zeek`、
   `probe.http`、`probe.tls`、`probe.file`、`probe.suricata`）。
3. 未在映射表中的来源字段 → payload 的 OCSF base-event `unmapped` 对象，按原始 dotted path
   原样保留（如 `history`、`proto`、`alert.gid`）。已在映射表内但类型无法按契约转换的值
   （如负数计数、非字符串 host、非字符串 `uid`/`community_id`）同样留在 `unmapped`，不得
   静默丢弃。HTTP 的保留策略：`status_code` 缺失或越界时不输出 `http_response`，越界的
   `status_code`、全部 body length、`status_msg`/`status`、`content_type` 原值留在
   `unmapped`；两个 body length 别名同时存在时
   只有一个进 `http_response.length`，另一个留在 `unmapped`；`resp_mime_types` 为空或没有
   可用值时整个原值留在 `unmapped`；非法 URL percent-encoding/UTF-8 时仍输出保守 URL，
   同时把 `uri` 原值留在 `unmapped`；绝对 URI 与 `host` 冲突时 `host` 留在 `unmapped`。
   `username`、`version`、`orig_fuids`/`resp_fuids`、`content_type` 均有显式落点
   （`probe.http.*` 或 `http_response.content_type`）或 `unmapped` 兜底。
   `unmapped` 是 OCSF 1.10.0 为
   source-specific 数据提供的标准容器；DESIGN §5 要求“保留原始 payload + raw 标记”，而
   `raw` 不得与 `payload` 重复堆同一字段，因此部分映射的事件用 `unmapped` 落原始字段，
   而非重复整条 raw。此为实现层解释，不改 §5 的“不得静默丢弃”决策。`payload` 为非 null
   对象时 `raw` 必须为 null；两者同时非 null 由 schema 反向条件与语义
   `payload_raw_conflict` 双重拒绝。
4. 已登记 stream 整条映射失败（缺 `ts` 以外的必需来源字段、类型异常、`files` 无主机集合等）
   → `payload=null`、`raw=<原始记录>`；validator 只要求 raw 为非空对象，不用 class 必填去
   拒绝合法 fallback。缺 `ts`/EVE `timestamp` 时无法生成 `observed_at`，mapper 抛
   `MappingError` 交由 connector 审计并丢弃（不得伪造时间）。
5. 未登记 stream（例如 `notice`）不得动态拼出 `event_type`：mapper 抛
   `UnknownStreamError`，由 connector 审计/丢弃。
6. 扩展命名空间登记在 `contract.json`：`probe.oracle`、`probe.es` 为 `reserved`，v1 不实现
   Oracle TNS / ES 解析器，也不声称支持。

## 6. 实现参数（DESIGN §9 待定项，本契约定值）

1. **event_id**：ULID（Crockford base32，26 字符，48-bit 毫秒时间戳 + 80-bit 随机）。
   生成时机由 connector 决定；参考 mapper 在未显式给 id 时用 `observed_at` 毫秒生成。
   去重键 `probe_id:event_id`（全局唯一性边界）。Kafka 至少一次投递可能重复，consumer
   按去重键去重并输出 `event.duplicate_id` warning。
2. **raw 上限/截断**：raw 序列化上限 64 KiB。producer 超限时必须截断并以
   `_probe_truncated: true`（及可审计的原始大小/原因）标记；validator 对超限 raw 报
   `raw.oversize` error，对截断标记报 `raw.truncated` warning。参考 mapper 不截断
   （Zeek/EVE 单条记录远小于上限）。
3. **缓存密钥部署/KMS/retention**：仍按 SPK-04 #77 §4 执行（AES-256-GCM、每段 DEK + KEK、
   目录 0700/文件 0600、禁止明文降级），具体 KMS/retention 值不在本契约范围，本契约不
   参与缓存实现。

## 7. Mock consumer

`tools/probe_ocsf/mock_consumer.py` 提供进程内分区 log（`MockBroker`）与 consumer
（`MockConsumer`），fixture 以 NDJSON 形式发布到两个 topic，不依赖真实 Kafka/平台：

- 逐条执行完整 validator（schema + 语义 + topic 耦合）；
- 计数 `produced/consumed/duplicates/errors/warnings/raw_fallback/event_types/partitions`；
- 按 `probe_id:event_id` 去重并给出 warning；
- `consume_topic_dir()` 要求两个 `<topic>.ndjson` 都存在；
- CLI：`python -m probe_ocsf.cli consume --topics-dir fixtures/topics`，有 error 时退出 1。

## 8. 版本与兼容策略

- OCSF pin **1.10.0**；升级 OCSF 必须升 contract version，禁止静默跟版本。
- `contract_version` 独立于 probe 二进制版本；`event_version` 独立于 contract version。
- 新增可选字段 / 新扩展属性：minor；删除字段、改语义、改类型、改 pin：major。
- 平台字段变更走 contract version 问询；平台未启动不构成冻结完整平台映射的理由。
- 任何 breaking change 必须同时更新 `contract.json`、schema、golden fixture、validator、
  mock consumer、`MAPPING.md`/`CONTRACT.md` 与 release notes；不得只改一处。
- 扩展命名空间随 contract version 版本化；`probe.oracle`/`probe.es` 在 WP10/WP11 完成前
  始终为 `reserved`。

### 变更记录

| 版本 | 日期 | 变更 |
| --- | --- | --- |
| `1.1.0` | 2026-12-27 | minor（additive，无新 event_type/topic）：<br>1. mapper 接受 Zeek 9.0.2 JSON formatter 的扁平 `id.*` 形状，与嵌套 `id` 等价；新增 conn/dns/http/ssl flat raw fixture、golden 与 topic 条目。<br>2. HTTP URL 显式输出 `url_string`/`scheme`/`hostname`/`port`/`path`/`query_string`，并定义 host 小写、默认端口移除、path/query 拆分、单层 percent-decoding；新 `version`→`http_request.version`、`status_msg`/`status`→`http_response.status`、`content_type`→`http_response.content_type`、`username`/`orig_fuids`/`resp_fuids`→`probe.http.*`、headers→`http_request.http_headers`。<br>3. TLS `curve`/`resumed`/`established`/`next_protocol`/`cert_chain_fps`（SHA-256）落 `probe.tls.*`；停止映射/伪造 `tls.ja3_hash`/`ja3s_hash`（Zeek 9.0.2 默认日志无来源）。<br>4. schema/validator/`contract.json`/fixtures/MAPPING/CONTRACT 同步；`event_version` 升 `1.1.0`。 |
| `1.0.0` | 2026-12-24 | 初版：六个 pin、两个 topic、envelope/schema/validator/mock consumer 与嵌套 fixture 基线。 |

## 9. 与 DESIGN 的已知偏差/解释（提请 QA/平台确认，不擅自重开）

1. **`http_request.headers`**：DESIGN §4.1 写 `http_request.headers`，但 OCSF 1.10.0 的
   HTTP Request 对象只有 `http_headers`。按 DESIGN 自身规则“字段名以 OCSF 1.10.0 class
   schema 为准”，实现/schema 用 `http_headers`；建议下一轮 DESIGN 勘误。
2. **`resp_body_len`**：Zeek 实际字段名为 `response_body_len`。mapper 两者都接受
   （优先实际名），fixture 使用 `response_body_len`；`resp_body_len` 作为兼容别名。
3. **DNS qtype/rcode**：Zeek 实际是数值（`qtype:1`、`rcode:0`）+ `*_name`。mapper 优先用
   `qtype_name`/`rcode_name`，否则用 IANA 表归一为 OCSF 的字符串 `query.type`/`rcode`。
4. **`community_uid`**：OCSF connection_info 的标准字段名是 `community_uid`；为实现
   envelope-only 不重复，validator 同时拒绝 `community_id` 与 `community_uid`。
5. **Detection Finding 端点**：DESIGN §4.1 把 Suricata `src_ip/dest_ip` 映射到
   `src_endpoint`/`dst_endpoint`；OCSF 1.10.0 Detection Finding 类本身不定义这两个属性
   （通常放 `evidences` 等）。v1 按 DESIGN 输出为 probe 自有扩展语义（`profiles=[]`，
   未启用 OCSF profile），建议平台确认；未改 DESIGN 决策。
6. **Suricata severity 1–5**：按 DESIGN 原值写入 OCSF `severity_id`。OCSF 语义是 1
   Informational…5 Critical，与 Suricata 的 1 高/3 中方向不同；这是已冻结的 provisional
   选择，本实现不翻转，提请平台确认。
7. **`unmapped` vs raw**：见 §5.3。
8. **Zeek 扁平 `id.*`**：DESIGN 的示例按嵌套 `id` 对象书写；Zeek 9.0.2 JSON formatter 实际
   输出 `id.orig_h` 等 dotted key。mapper 两种形状都接受且结果一致（v1.1.0），避免参考
   实现与真实 writer 输出脱节。嵌套形状保留为回归 fixture。
9. **HTTP URL scheme**：`http.log` 只有明文 HTTP，相对 URI 因此默认 `http://`；绝对
   request-target 的 scheme 优先（`http`/`https`）。`https` 仅可能来自绝对 URI，不表示
   probe 解出 TLS 内层 HTTP。`url` 的六个字段始终输出；默认端口移除后 `port=null`，
   无 query 时 `query_string=null`。`url_string` 保留原始 percent-encoding，
   `path`/`query_string` 只解码一层；非法编码保留原 component 并审计 `uri`。
10. **HTTP `status_msg`/`status`**：Zeek 实际字段是 `status_msg`，写入 OCSF
    `http_response.status`；`status` 仅作兼容别名，冲突时 `status_msg` 优先、`status` 留在
    `unmapped`。无有效 `status_code` 时不输出 `http_response`，这些响应侧字段全部留在
    `unmapped`。
11. **HTTP `username`/`content_type`/fuid**：OCSF 1.10.0 HTTP Request 无 basic-auth username
    字段，`username` 落 `probe.http.username`；`content_type` 只在 raw 明确提供时写入
    `http_response.content_type`（Zeek 9.0.2 默认 `http.log` 无此列）；`orig_fuids`/
    `resp_fuids` 是 Zeek `http/entities.zeek` 的向量，落 `probe.http.*`。
12. **TLS 扩展属性与 ja3**：OCSF 1.10.0 `tls` 无 `curve`/`resumed`/`established`/
    `next_protocol`，这些落 `probe.tls`；`cert_chain_fps` 是 SHA-256 指纹向量，扩展字段名
    明确为 `cert_chain_fps_sha256`（OCSF `certificate_chain` 是证书序列号，不能复用）。
    Zeek 9.0.2 默认 `ssl.log` 无 `ja3`/`ja3s` 列，参考 mapper **不映射、不伪造**
    `tls.ja3_hash`/`tls.ja3s_hash`；raw 若带这两个键则原值进 `unmapped`。
13. **扁平 fixture 的真实性**：`fixtures/raw/zeek/*-flat.json` 的字段集按 Zeek 9.0.2 默认
    writer/脚本输出构造（`include_unset_fields=false`、`TS_EPOCH`），值本身是合成的测试数据；
    它们验证的是 JSON 形状与字段集合，不是抓包内容。

## 10. 使用

```sh
export PYTHONPATH=src/contracts/ocsf-v1/tools
python -m probe_ocsf.cli validate src/contracts/ocsf-v1/fixtures/events/conn.json
python -m probe_ocsf.cli consume --topics-dir src/contracts/ocsf-v1/fixtures/topics
python -m probe_ocsf.cli map --stream conn --record src/contracts/ocsf-v1/fixtures/raw/zeek/conn.json
python -m pytest src/contracts/ocsf-v1/tests -q
```

库接口（供 FEAT-04 connector 接入/对齐）：`probe_ocsf.contract.CONTRACT`、
`probe_ocsf.mapper.map_record`、`probe_ocsf.validator.validate_event`、
`probe_ocsf.mock_consumer.MockBroker/MockConsumer`。connector 进程、Kafka producer、重试与
缓存由 FEAT-04 负责，本目录不实现。

## 11. 明确未做

- 不实现 Oracle TNS / Elasticsearch 解析器（WP10/WP11）。
- 不做平台 schema owner 决策、不做平台端到端联调、不声称消费端 UI。
- HTTP v1 仅明文；HTTPS 不承诺 body/auth。
- 不实现真实 Kafka 分区器；mock 分区的 hash 仅用于契约测试。

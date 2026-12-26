# probe OCSF v1 字段映射（FEAT-05 实现）

> 本文件是 `DESIGN.md` §4 映射表的实现展开；`tools/probe_ocsf/mapper.py` 是它的可执行
> 参考实现，`fixtures/events/*.json` 是 golden 输出。字段名以 OCSF 1.10.0 为准。
> 本文件不改变 DESIGN 的 class/topic/envelope 决策。当前契约版本 `1.1.0`（见
> `CONTRACT.md` §8）。

## 1. 通用规则

| 来源 | 目标 | 说明 |
| --- | --- | --- |
| Zeek `ts`（秒，float） | envelope `observed_at`（RFC3339 UTC，固定毫秒）+ `payload.time` | `int(round(ts*1000))`；conn 另做 `start_time` |
| Zeek `uid` | envelope `zeek_uid` | files 无 `uid` 时取 `conn_uids[0]` |
| Zeek `community_id` | envelope `community_id` | 不写 `payload.connection_info`，不写 `metadata` |
| Suricata `timestamp` | envelope `observed_at` + `payload.time` | 支持 `...+0000` / `...Z`，截到毫秒 |
| Suricata `flow_id` | envelope `flow_id`（字符串） | 整数转字符串，不写 payload |
| Zeek `flow_id` | envelope `flow_id=null` | Zeek 日志无原生 flow_id；参考 mapper 不伪造，writer/connector 如有来源可另行填充 |
| writer 提供的 stream 名 | envelope `event_type` | `conn→zeek.conn` …；未登记 stream 不得动态拼 event_type |
| `id.orig_h` / `id.orig_p` | `src_endpoint.ip` / `src_endpoint.port` | conn/dns/http/ssl；同时接受嵌套 `id` 对象与扁平 `id.*` 两种 JSON 形状 |
| `id.resp_h` / `id.resp_p` | `dst_endpoint.ip` / `dst_endpoint.port` | 端口缺失时省略；未知端口允许 null |
| `proto` = tcp/udp | `connection_info.protocol_num` = 6/17 | conn/dns/http；其他协议 → `protocol_num=null` 且原值放 `probe.zeek.proto` |
| 其他来源字段 | payload `unmapped` | 原始 dotted path 原样保留，逐字段审计 |
| 映射表内但类型/范围不合法的值 | payload `unmapped` | 例：负数计数、非字符串 host、EVE `proto`；不得静默丢弃 |
| `uid` / `community_id` 非字符串 | payload `unmapped` | envelope 只能承载字符串；不得先 consume 再无输出 |
| `null` / `""` / `"-"` | 视为缺失，不写 payload，也不进 `unmapped` | Zeek unset 约定；不构成静默丢弃 |

**Zeek JSON 实际形状**：Zeek 9.0.2 的 JSON formatter 在 probe writer 的
`include_unset_fields=false` 配置下把嵌套 record 拍平成 dotted key（`id.orig_h`、`id.resp_h`），
而不是嵌套 `id` 对象。mapper 两种形状都接受，并记到同一来源路径 `id.*`；同一记录的扁平/嵌套
两种写法映射结果完全一致，见 `tests/test_mapper.py::test_flat_and_nested_id_shapes_map_identically`。
`fixtures/raw/zeek/*-flat.json` 按真实 9.0.2 字段集构造；旧嵌套 fixture 保留用于回归与等价断言。

**HTTP URL 归一化**（仅 `zeek.http`，`http_request.url` 必须输出 `url_string`/`scheme`/
`hostname`/`path`）：

| 规则 | 行为 |
| --- | --- |
| 输出形状 | `url_string`/`scheme`/`hostname`/`port`/`path`/`query_string` 六个键始终存在；无端口（含默认端口被移除）/无 query 时为 `null` |
| scheme | 相对 `uri` + `host` 默认 `http`；绝对 `http://`/`https://` request-target 优先（大小写不敏感） |
| 冲突 | 绝对 URI 的 authority 与 `host` 不一致时绝对 URI 胜出，`host` 原值进 `unmapped` |
| hostname | IPv4/域名小写；IPv6 在 `hostname` 去掉方括号，`url_string` 保留 `[...]` |
| 默认端口 | `http:80` / `https:443` 从 `url_string` 与 `port` 同时移除；其他端口保留 |
| path | 无 path 时写 `/`；`url_string` 保留原始 percent-encoding 与 fragment |
| query | 按第一个 `?` 拆到 `query_string`；多个参数原样保留顺序 |
| percent-decoding | `path`/`query_string` 只解码一层，严格 UTF-8；`+` 不转空格 |
| 非法编码 | `%zz`、截断 `%4`、非法 UTF-8（如 `%FF`）时保留原始 component，并把 `uri` 原值留在 `unmapped` |
| 不做 | URL 模板化/归一化到同一资源不在 v1 范围 |

“先 consume 后无输出”是本实现明确禁止的路径：被 mapper 标记为已消费的字段，要么出现在
envelope/OCSF/`probe.*` 的最终字段上，要么原样留在 `unmapped`。`tests/test_no_silent_drop.py`
用 `EXPECTED_OUTPUT` 逐叶子解析最终输出路径来强制这一点，而不只比较源叶子集合。

`payload.metadata` 固定：

```json
{"version": "1.10.0", "product": {"name": "probe", "vendor_name": "probe"}, "profiles": []}
```

**端点映射是契约下限的超集**：DESIGN 的 DNS/HTTP 表只列 IP；实现同时保留端口与可确定的
`connection_info.protocol_num`（OCSF Network 子类的稳定位置）。这不影响 DESIGN 的必填下限。

## 2. Zeek `conn.log` → Network Activity（4001 / 400100）

| Zeek 字段 | 目标路径 | 说明 |
| --- | --- | --- |
| `id.orig_h` / `id.orig_p` | `src_endpoint.ip` / `.port` | 必填 ip |
| `id.resp_h` / `id.resp_p` | `dst_endpoint.ip` / `.port` | 必填 ip |
| `proto` | `connection_info.protocol_num` | tcp=6、udp=17；其他 → null + `probe.zeek.proto` |
| `ts` | `observed_at`、`payload.time`、`start_time` | 三者同为 epoch ms |
| `ts + duration` | `end_time` | 仅在 duration 存在时；`end_time >= start_time` |
| `orig_bytes` + `resp_bytes` | `traffic.bytes` | 两者都是合法非负整数才求和，否则 null |
| `orig_pkts` + `resp_pkts` | `traffic.packets` | 同上 |
| `orig_bytes` / `resp_bytes` | `probe.zeek.orig_bytes` / `resp_bytes` | 方向拆分 |
| `orig_pkts` / `resp_pkts` | `probe.zeek.orig_pkts` / `resp_pkts` | 方向拆分 |
| `duration` | `probe.zeek.duration` | 秒 |
| `uid` / `community_id` | envelope `zeek_uid` / `community_id` | |
| 其余（`history`、`missed_bytes`、`service`、`conn_state` 等） | payload `unmapped.<原名>` | fixture 中为 `history`、`missed_bytes` |

## 3. Zeek `http.log` → HTTP Activity（4002 / 400200）

v1 仅明文 HTTP；HTTPS 不承诺 body/auth。

| Zeek 字段 | 目标路径 | 说明 |
| --- | --- | --- |
| `method` | `http_request.http_method` | 必填 |
| `host` + `uri` | `http_request.url.*` | 归一化规则见 §1；六个 URL 字段始终存在，无端口/query 时为 `null` |
| `version` | `http_request.version` | Zeek `version`（如 `1.1`） |
| `user_agent` / `referrer` | `http_request.user_agent` / `.referrer` | `null`/`-` 省略 |
| `headers` / `http_headers`（若 writer 提供） | `http_request.http_headers`（数组） | 接受对象或 OCSF `[{name,value}]`；两者同时存在时 `headers` 优先，另一份进 `unmapped`；**OCSF 字段名是 `http_headers`**，见 CONTRACT §9.1 |
| `request_body_len` | `http_request.body_length` | OCSF 1.10.0 标准字段 |
| `request_body`（若提供） | `probe.http.request_body` | OCSF 无稳定 body 字段 |
| `status_code` | `http_response.code` | 仅 100–599 写 `http_response`；缺失不写 `http_response`，越界原值留在 `unmapped` |
| `status_msg` / `status` | `http_response.status` | Zeek 实际字段 `status_msg` 优先；仅有 `status` 别名时作为回退；两者不同则 `status` 留在 `unmapped` |
| `content_type`（若 raw 提供） | `http_response.content_type` | 仅在存在有效 `status_code` 时写；否则原值留在 `unmapped` |
| `resp_body_len` / `response_body_len` | `http_response.length` | 有有效 `status_code` 时才进标准字段；Zeek 实际字段为 `response_body_len`，两名都接受 |
| `resp_mime_types[0]` | `probe.http.response_mime_type` | 取第一个可用值；空数组/空串/`"-"` 等不可用时整个原值留在 `unmapped` |
| `response_body`（若提供） | `probe.http.response_body` | |
| `username` | `probe.http.username` | OCSF 1.10.0 HTTP Request 无 basic-auth 用户名字段 |
| `orig_fuids` / `resp_fuids` | `probe.http.orig_fuids` / `.resp_fuids` | Zeek 文件 fuid 向量；malformed/空元素整体留在 `unmapped` |
| `proto` | `connection_info.protocol_num` | tcp=6 |
| 其余（`trans_depth`、`tags`、`resp_filenames` 等） | payload `unmapped.<原名>` | fixture：嵌套为 `trans_depth`；flat 为 `trans_depth`、`tags`、`resp_filenames` |

HTTP 保留策略（无静默丢弃）：

- `status_code` 缺失或不在 100–599：不输出 `http_response`；越界的 `status_code`、所有
  body length 字段（`response_body_len`、`resp_body_len`）、`status_msg`/`status`、
  `content_type` 均按原名留在 `unmapped`。
- `response_body_len` 与 `resp_body_len` 同时存在：优先 `response_body_len` 写
  `http_response.length`，另一个别名留在 `unmapped`，不静默丢弃。
- `resp_mime_types` 无法产出可用值时（空数组、全为空串/`"-"`/`null`），整个原值留在
  `unmapped`；类型非法（既非字符串也非数组）仍按整条记录 raw fallback。
- 非法 URL percent-encoding/UTF-8：仍输出保守 URL（component 保持原始文本），
  `uri` 原值进 `unmapped`；绝对 URI 与 `host` 冲突时 `host` 进 `unmapped`。
- `username`、`version`、`orig_fuids`/`resp_fuids`、`content_type` 均有显式落点或
  `unmapped` 兜底，不静默丢弃。

## 4. Zeek `dns.log` → DNS Activity（4003 / 400300）

| Zeek 字段 | 目标路径 | 说明 |
| --- | --- | --- |
| `query` | `query.hostname` | 必填 |
| `qtype_name` / `qtype` | `query.type`（字符串） | 优先 `qtype_name`；否则 IANA 表（1→A、28→AAAA…） |
| `rcode_name` / `rcode` | `rcode`（字符串） | 优先 `rcode_name`；否则 NOERROR/FORMERR/… |
| `answers[]` / `TTLs[]` | `answers[].rdata` / `.ttl` | 按下标对齐；空答案省略 `answers` |
| `trans_id` | `transaction_id` | OCSF 1.10.0 标准字段 |
| `id.orig_h` / `id.resp_h` | `src_endpoint.ip` / `dst_endpoint.ip` | 同时保留端口 |
| `proto` | `connection_info.protocol_num` | udp=17 |
| 其余（`qclass`、`qclass_name`、`rejected`、`rtt` 等） | payload `unmapped.<原名>` | fixture 中为 `qclass`、`qclass_name`、`rejected` |

DNS 数值字段归一化说明：

- `qtype` / `rcode` 的数值按 IANA 表归一为 OCSF 字符串（见 CONTRACT §9.3）；`*_name` 优先。
  未收录的数值原样保留为字符串。
- `qclass` / `qclass_name` 不在 v1 映射表内，按原名进 `unmapped`，不做数值归一。
- `TTLs` 与 `answers` 按下标对齐。只有全部 TTL 都是非负整数且数量不超过 answers 时才写入
  `answers[].ttl`；否则（多余、负数、非整数、非数组）整个 `TTLs` 原值留在 `unmapped`，
  `answers` 不带 `ttl`（不放一半、也不静默丢弃）。

## 5. Zeek `ssl.log` → Network Activity + `tls`（4001 / 400100）

| Zeek 字段 | 目标路径 | 说明 |
| --- | --- | --- |
| `server_name` | `tls.sni` | |
| `version` | `tls.version` | OCSF TLS 对象的必填字段；缺失时整条记录 raw fallback |
| `cipher` | `tls.cipher` | |
| `subject` / `issuer` | `tls.certificate.subject` / `.issuer` | |
| `curve` | `probe.tls.curve` | OCSF 1.10.0 `tls` 无 curve 属性 |
| `resumed` / `established` | `probe.tls.resumed` / `.established` | JSON boolean；非 boolean 原值留在 `unmapped` |
| `next_protocol` | `probe.tls.next_protocol` | ALPN（如 `h2`）；OCSF 无稳定字段 |
| `cert_chain_fps` | `probe.tls.cert_chain_fps_sha256` | Zeek 记录 SHA-256 指纹向量；扩展字段名显式标注算法 |
| `validation_status` | `probe.tls.validation_status` | OCSF 无稳定字段 |
| `ja3` / `ja3s` | **不映射** | Zeek 9.0.2 默认 `ssl.log` 无 ja3/ja3s 来源，参考 mapper 不伪造 `tls.ja3_hash`/`ja3s_hash`；raw 若带这两个键则原值留在 `unmapped` |
| `id.orig_h` / `id.orig_p` | `src_endpoint.ip` / `.port` | |
| `id.resp_h` / `id.resp_p` | `dst_endpoint.ip` / `.port` | |
| 无 `proto` | `connection_info.protocol_num = 6` | TLS 固定 TCP |
| 其余（`client_cert_chain_fps`、`sni_matches_cert` 等） | payload `unmapped.<原名>` | flat fixture 中为这两个字段 |

## 6. Zeek `files.log` → Network Activity + `probe.file.*`（4001 / 400100）

`files.log` 不是单流日志；代表性端点不是精确流身份。

| Zeek 字段 | 目标路径 | 说明 |
| --- | --- | --- |
| `fuid` | `probe.file.fuid` | |
| `filename` | `probe.file.name` | |
| `mime_type` | `probe.file.mime_type` | |
| `total_bytes` | `probe.file.size` | |
| `md5` / `sha1` / `sha256` | `probe.file.hashes.*` | 仅存在的算法 |
| `tx_hosts` / `rx_hosts` | `probe.file.tx_hosts` / `.rx_hosts`（完整数组） | 必填，不得只留代表值 |
| `conn_uids` | `probe.file.conn_uids` | 原样保留 |
| `tx_hosts[0]` / `rx_hosts[0]` | `src_endpoint.ip` / `dst_endpoint.ip` | 代表性兜底；至少一个端点；`initiator_id=0` |
| `uid` | envelope `zeek_uid` | 缺失时取 `conn_uids[0]` |
| `connection_info.protocol_num` | 可选 | 仅在能解析唯一连接协议时填；参考 mapper 不解析 conn_uids，故不填 |
| 其余（`source`、`depth`、`analyzers`、`seen_bytes` 等） | payload `unmapped.<原名>` | fixture 中为 4 个字段 |

## 7. Suricata EVE alert → Detection Finding（2004 / 200400）

| EVE 字段 | 目标路径 | 说明 |
| --- | --- | --- |
| `timestamp` | envelope `observed_at` + `payload.time` | |
| `flow_id` | envelope `flow_id`（字符串） | 原始 int 转字符串 |
| `community_id` | envelope `community_id` | |
| `src_ip` / `src_port` | `src_endpoint.ip` / `.port` | 可选；有 port 无 ip 视为映射失败 → raw fallback |
| `dest_ip` / `dest_port` | `dst_endpoint.ip` / `.port` | 同上 |
| `alert.signature` | `finding_info.title` | 必填 |
| `alert.signature_id` | `probe.suricata.signature_id` | finding uid 使用 |
| `alert.rev` | `probe.suricata.rev` | |
| `alert.category` / `alert.action` | `probe.suricata.category` / `.action` | |
| `alert.severity` | `severity_id`（1–5，未知 0） | 按 DESIGN 原值；语义方向见 CONTRACT §9.6 |
| `alert.payload` | `probe.suricata.payload` | |
| `event_type` | envelope `event_type`（`suricata.alert`） | EVE 的 `alert` 仅作分发 |
| — | `finding_info.uid` = `suricata:<flow_id>:<signature_id>` | 与 DESIGN 示例一致 |
| `proto` | payload `unmapped.proto` | Detection Finding 无稳定协议字段，原值保留 |
| 其余（`alert.gid`、`in_iface` 等） | payload `unmapped.<原名>` | fixture 中为 `alert.gid` |

## 8. Raw fallback

已登记 stream 的记录映射失败时：

```json
{
  "event_type": "zeek.conn",
  "payload": null,
  "raw": {"ts": 1798202096.789, "uid": "C6", "proto": "tcp", "...": "原样"}
}
```

- `raw` 与 `payload` 严格二选一，validator 双向强制：
  - `payload=null` ⇒ `raw` 必须是非空 JSON object；
  - `payload` 为 object ⇒ `raw` 必须为 null（schema 反向条件，并由语义 code
    `payload_raw_conflict` 单独审计）。
  部分映射事件的原始未映射字段放 `payload.unmapped`，不得同时保留整条 raw，不得重复堆同一字段。
- 负例门禁：`fixtures/invalid/cases.json` 的 `payload-and-raw-both-present`，由
  `tests/test_validator_negative.py::test_payload_and_raw_are_mutually_exclusive` 断言拒绝。
- 缺 `ts`/`timestamp` 的记录无法生成 `observed_at`，mapper 抛 `MappingError`，connector
  审计并丢弃；不得伪造时间。
- 未登记 stream 抛 `UnknownStreamError`；不得产出未登记 `event_type`。

## 9. No-silent-drop 证据（fixture）

`tests/test_no_silent_drop.py` 对每条 raw fixture 做三层断言：

1. **叶子分区**：原始叶子 = 已映射来源字段 ∪ `payload.unmapped` 键（精确相等）；
2. **实际输出路径**：每个有值的已映射来源叶子必须解析到 `EXPECTED_OUTPUT` 声明的最终
   envelope/payload 路径——只把字段标记为 consumed 不再算通过；
3. **unmapped 逐字**：`payload.unmapped` 的值与原始记录对应叶子完全相等。

`null` / `""` / `"-"` 是 Zeek unset 约定，视为缺失，不要求输出也不进 `unmapped`。
HTTP 缺/越界 `status_code` 的 body length、`status_msg`/`content_type`、空/不可用
`resp_mime_types`、重复 body length 别名、非法 URL percent-encoding/DNS 多余 TTL 都有独立
回归用例，确保“先 consume 后无输出”的路径被显式保留。

| stream | fixture 中显式进入 `unmapped` 的来源字段 |
| --- | --- |
| conn | `history`、`missed_bytes` |
| dns | `qclass`、`qclass_name`、`rejected` |
| http | `trans_depth` |
| ssl | （无） |
| files | `source`、`depth`、`analyzers`、`seen_bytes` |
| alert | `proto`、`alert.gid` |
| conn-flat | `service`、`conn_state`、`local_orig`、`local_resp`、`missed_bytes`、`history`、`orig_ip_bytes`、`resp_ip_bytes`、`ip_proto` |
| dns-flat | `rtt`、`qclass`、`qclass_name`、`AA`、`TC`、`RD`、`RA`、`Z`、`rejected` |
| http-flat | `trans_depth`、`tags`、`resp_filenames` |
| ssl-flat | `client_cert_chain_fps`、`sni_matches_cert` |

扁平 fixture 与嵌套 fixture 使用同一套期望：`tests/test_mapper.py` 对每条 flat fixture 额外断言
“扁平 `id.*` 版本与嵌套 `id` 版本映射结果完全相等”，防止两种 JSON 形状行为漂移。

## 10. 扩展命名空间登记

| 命名空间 | 状态 | 内容 |
| --- | --- | --- |
| `probe.zeek` | active | `orig_bytes`/`resp_bytes`/`orig_pkts`/`resp_pkts`/`duration`；未知 proto 的 `proto` |
| `probe.http` | active | `request_body`/`response_body`/`response_mime_type`/`username`/`orig_fuids`/`resp_fuids` |
| `probe.tls` | active | `validation_status`/`curve`/`resumed`/`established`/`next_protocol`/`cert_chain_fps_sha256` |
| `probe.file` | active | `fuid`/`name`/`mime_type`/`size`/`hashes`/`tx_hosts`/`rx_hosts`/`conn_uids` |
| `probe.suricata` | active | `signature_id`/`rev`/`category`/`action`/`payload` |
| `probe.oracle` | reserved | WP10 扩展位，v1 无 Oracle TNS 解析器，不声称支持 |
| `probe.es` | reserved | WP11 扩展位，v1 无 Elasticsearch 解析器，不声称支持 |

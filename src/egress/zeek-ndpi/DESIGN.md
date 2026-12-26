# NDPI::Zeek M2a：TLS/QUIC 元数据与 risk 字段设计

> 状态：M2a 实现记录（2026-12-26）。分支 `feat/ndpi-m2a-metadata`。所有构建、
> Clang-Tidy、ASan/UBSan 与 pcap 回归都在 GitHub Actions 完成，本地不编译。
> 范围仅 `conn.log` 的 nDPI 可选列；M2b 的 health/engines 不在本文范围，
> M1 的五个基础列（`ndpi_master/app/category/confidence/guessed`）语义不变。

## 1. 目标与非目标

M2a 在 M1 五列之外增加可选列，回答三类问题：

1. 这条流被 nDPI 标了哪些 risk（原始 bitmask、分值、可读名称与 nDPI 给出的
   风险细节）；
2. TLS/DTLS/QUIC 握手中可观测到的版本、协商 cipher、SNI；
3. TLS 证书中 nDPI 实际解析出的 subject、issuer、notBefore/notAfter。

非目标：

- 不校验证书链、不验证签名、不做信任判定；输出的是 nDPI 的观测结果。
- 不解密应用数据；TLS 1.3 证书不会出现（nDPI 6.0 在 ServerHello 后即把
  `certificate_processed` 置位，证书在加密握手内）。
- 不做 IETF QUIC v1 的 Initial 解密验证（字段已实现，见 §6 未覆盖项）。
- 不改变五列、不改变 M1 pcap，也不承诺 1 Gbps 或 M2b 的 health/engines。

固定输入：nDPI 6.0，commit `1a5293396337f9a72dfee1fa070b2c4b0a0a3aaf`
（`docker/zeek-ndpi/versions.env`），license tier
`NDPI_LICENSE_NOT_FOR_PROFIT_LGPL`（TLS/DNS/QUIC dissector 启用）。
以下字段与 API 均按该 commit 的头文件/源码核对，未使用猜测字段。

## 2. 字段表

所有列都同时加在 `connection` 与 `Conn::Info` 上，均为 `&optional &log`：
值不存在时 Zeek 在 conn.log 中写 `-`，不会出现空串或默认值冒充真实观测。

| conn.log 列 | Zeek 类型 | nDPI 6.0 来源 | 语义 / 赋值条件 |
| --- | --- | --- | --- |
| `ndpi_risk` | `count` | `flow->risk`（`ndpi_risk`，`u_int64_t`） | `ndpi_risk_enum` 的 bitmask；只要该流至少交给 nDPI 处理过一个包就赋值，包括 0 |
| `ndpi_risk_score` | `count` | `ndpi_risk2score(flow->risk, &client, &server)` 的返回值 | nDPI 风险分值总和（按 severity 权重，0–65535）；与 bitmask 一起赋值 |
| `ndpi_risk_names` | `string` | 对每个置位 bit 调 `ndpi_risk2str()` | 分号分隔的可读名称，按 bit 升序；例：`Self-signed Cert`；risk=0 时为空/不写 |
| `ndpi_risk_info` | `string` | `ndpi_get_flow_risk_info(flow, buf, len, 0)` | nDPI 收集的风险细节（分号分隔）；没有细节时不写 |
| `ndpi_tls_version` | `string` | `flow->protos.tls_quic.ssl_version` → `ndpi_ssl_version2str()` | 仅在 TLS/DTLS/QUIC 协议族且版本非 0 时赋值；例：`TLSv1.2`、`TLSv1.3`、`DTLSv1.2` |
| `ndpi_tls_cipher` | `string` | `flow->protos.tls_quic.server_cipher` → `ndpi_cipher2str()` | 仅当观测到 ServerHello 的协商 cipher（非 0）；例：`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` |
| `ndpi_sni` | `string` | `flow->host_server_name[80]` | 仅 TLS/DTLS/QUIC 协议族；TLS/QUIC 的 SNI。非 TLS 流的 HTTP Host/DNS 名不会写入该列 |
| `ndpi_tls_subject` | `string` | `flow->protos.tls_quic.subjectDN` | 仅当 nDPI 解析出证书 subject；证书缺失或 TLS 1.3 时为空 |
| `ndpi_tls_issuer` | `string` | `flow->protos.tls_quic.issuerDN` | 同上 |
| `ndpi_tls_not_before` | `time` | `flow->protos.tls_quic.notBefore`（u32 epoch） | 仅当非 0；pcap 时间参与 nDPI 的过期判断 |
| `ndpi_tls_not_after` | `time` | `flow->protos.tls_quic.notAfter`（u32 epoch） | 仅当非 0 |
| `ndpi_quic_version` | `string` | `flow->protos.tls_quic.quic_version` → `ndpi_quic_version2str()` | 仅当 QUIC 流且版本非 0；例：`V-1`、`Q046` |

对照的 nDPI 6.0 源码位置（commit `1a52933`）：

- `src/include/ndpi_typedefs.h`
  - `host_server_name[80]`：约 1705 行；
  - `ndpi_risk risk` 与 `risk_infos`：约 1709–1712 行；
  - `protos.tls_quic`（`issuerDN/subjectDN/notBefore/notAfter/server_cipher/
    ssl_version/quic_version`）：约 1812–1836 行；
  - `NDPI_TLS_SELFSIGNED_CERTIFICATE = 6`、`NDPI_SCORE_RISK_HIGH = 100`。
- `src/include/ndpi_api.h`：`ndpi_risk2str`/`ndpi_risk2score`（约 2045–2050 行）、
  `ndpi_get_flow_risk_info`（约 2468 行）、`ndpi_cipher2str`、
  `ndpi_ssl_version2str`、`ndpi_quic_version2str`（约 1308–1311 行）。
- `src/lib/ndpi_config.c`：TLS 证书元数据默认开关
  （`metadata.cert_server_names/cert_validity/cert_issuer/cert_subject`、
  `metadata.cipher` 等默认 `enable`，约 127–137 行）。
- `src/lib/protocols/tls.c`：证书解析 `processCertificate` /
  `processCertificateElements`（约 675、1152 行）；证书字段由 30/0x17
  时间模式与 2.5.4.x OID 扫描得到，不做签名校验。
- `src/lib/protocols/quic.c`：`quic_version` 在识别 Initial 时写入；
  `process_tls` 仅在实际取到 ClientHello 时设置 QUIC 的 `ssl_version`。

## 3. C++ 侧边界与失败语义

- **协议族门控**：`protos` 是 union。只有 nDPI 最终 master/app 协议为
  `NDPI_PROTOCOL_TLS`、`NDPI_PROTOCOL_DTLS` 或 `NDPI_PROTOCOL_QUIC` 时才读
  `protos.tls_quic`（`NdpiTap.cc::IsTlsLike`）。端口猜测为 TLS 但从未解析到
  TLS 的流（如半开连接）不会被读出未初始化内存。
- **空值 = 未观测**：字符串只在非空时 `Assign`；时间只在非 0 时
  `AssignTime`；证书/QUIC 字段没有值时不写列。绝不构造占位内容。
- **risk 0 是有效观测**：只要流交给 nDPI 处理过（`packets_ > 0`），
  `ndpi_risk`/`ndpi_risk_score` 即使为 0 也写出，便于区分“无风险”和“未处理”。
- **限长与清洗**：所有字符串在写入前截断到 512 字节，并把 ASCII 控制字符
  （`< 0x20`、`0x7f`）替换为 `?`；risk 名称拼接本身也在 512 字节内截断。
- **生命周期**：所有元数据在 `Done()` 中、`ndpi_free_flow()` 之前
  `SnapshotResult()` 拷贝为 `std::string`/标量；`UpdateConnVal()` 不再访问
  nDPI 对象。nDPI 指针（`subjectDN`/`issuerDN`/`risk_info`）都做 NULL 检查。
- **解析时机**：nDPI 对 TLS 开启 extra dissection 时会把流保持为
  “未 CLASSIFIED”，本插件继续按包喂给 nDPI，直到 nDPI 自己结束 extra
  dissection（证书被处理或达到 nDPI 的包数上限）。M1 已有的
  `NDPI_STATE_CLASSIFIED` 短路未改动。
- 版本字符串采用 nDPI 自己的格式化结果（包括未知版本的 `TLS (XXXX)`），
  不额外解释；cipher 未知时使用 nDPI 的 `unknown_cipher[8]` 输出。

## 4. Zeek 侧

`docker/zeek-ndpi/scripts/main.zeek` 扩展 `connection` 与 `Conn::Info`，并在
`connection_state_remove` 中沿用 M1 的逐字段 `c?$field` 拷贝。列顺序为 M1
五列在前、M2a 新列追加在后，不改变既有列的偏移与语义。

## 5. 回归证据

`make_m1_pcap.py` 现在生成三个 capture：

- `m1.pcap`：与改动前**逐字节相同**（本地用原脚本与现脚本生成后
  `cmp`/SHA-256 对比确认）。因此 writer e2e 的 “31 envelopes”（17 conn +
  3 http + 2 dns + 7 ssl + 2 files）与五列断言保持不变。注意：m1 的 TCP
  SYN 不带选项，nDPI 6.0 会把它识别为扫描器指纹并加
  `NDPI_MALICIOUS_FINGERPRINT`（bit 28）；m1 已冻结，故 M2a 对 m1 的 risk
  断言只用“包含指定 bit”的语义，不锁定完整 mask。
- `m2a.pcap`：单独一条 TLS 1.2 连接（客户端端口 42001，服务端 443），
  ClientHello（SNI `www.cloudflare.com`）→ ServerHello（cipher `0xC02F`）→
  Certificate。SYN 带常规 TCP 选项（MSS/SACK/timestamp/window scale），
  避免上述扫描器指纹风险，使 risk 只反映证书。证书是脚本用纯 Python
  生成的 DER（结构可被 `openssl x509` 解析）：`C=US, O=ndpi-zeek,
  CN=www.cloudflare.com`，subject == issuer，SAN `DNS:www.cloudflare.com`，
  有效期 2023-01-01–2024-01-01（pcap 时间为 1700000000，落在窗口内且不
  触发“过期/即将过期/有效期过长”）。选择 Cloudflare 而非 Google 作为
  SNI：nDPI 6.0 对 Google/Apple/Microsoft/Meta 应用出现在非该厂商 IP 段时
  会加 `NDPI_MISMATCHING_PROTOCOL_WITH_IP`，而 Cloudflare 不在该检查内，
  这样 42001 的 risk 只来自自签证书，断言聚焦且确定。
- `empty.pcap`：保持“插件可加载、空输入不崩溃”的冒烟路径。

断言（`check_m1_pcap.py`）：

| 流 | 断言 |
| --- | --- |
| m1 40001 / 41001 / 41002 | `TLSv1.2` + `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` + SNI；证书列与 QUIC 列为 `-` |
| m1 40002 | `TLSv1.3` + `TLS_AES_128_GCM_SHA256` + SNI；无证书列 |
| m1 41003（无 SNI） | TLS 列存在且 `ndpi_sni=-`；risk 至少包含 bit 24（`TLS_MISSING_SNI`） |
| m1 41005（DTLS） | `DTLSv1.2`，无 cipher/SNI |
| m1 41006（QUIC v1 skeleton） | `ndpi_quic_version=V-1`，无 SNI/TLS 版本 |
| m1 40001 | risk 至少包含 bit 21（`MISMATCHING_PROTOCOL_WITH_IP`：Google 应用 + TEST-NET 服务端 IP，nDPI 的 IP 段检查所致）；m1 的 SYN 无选项还会触发 bit 28（扫描器指纹），不断言完整 mask |
| m2a 42001 | 五列 `TLS/Cloudflare/Web/DPI/F`；`TLSv1.2`、cipher、SNI；subject/issuer 均为 `C=US, O=ndpi-zeek, CN=www.cloudflare.com`；notBefore=`1672531200`、notAfter=`1704067200`；`ndpi_risk=64`（仅 self-signed；SYN 带 TCP 选项，无扫描器指纹）、score=100、名称 `Self-signed Cert`、细节等于 subject |

所有行还会检查：新增列存在于 `#fields`；字符串 ≤512 字节且不含控制字符；
risk/score/时间可解析为数字。M2a 套件的成功标记为
`NDPI::Zeek M2a metadata assertions passed`，M1 标记保持不变。

CI 实测（代码提交 `8f1349e`，全部在 GitHub Actions 执行，本地不构建）：

- `zeek-ndpi` run 51910887444：image-smoke、plugin-clang-tidy、
  plugin-sanitizer 全绿；image-smoke 与 sanitizer 日志均出现
  `NDPI::Zeek M1 pcap assertions passed` 与
  `NDPI::Zeek M2a metadata assertions passed`。
- `zeek-writer` run 51910887486：writer-core、writer-e2e 全绿；writer-e2e
  输出 `pcap envelopes validated: 31 records`，M1/M2a 断言均通过。
- `ci` run 51910887655：17 个 job 全绿（clang-tidy、sanitizer ASan+UBSan、
  build-test、coverage、connector-e2e、e2e-veth-harness、suricata-e2e 等）。
- push 事件对应 run 51910883549 / 51910883609 / 51910883565 同样全绿。

首次 run 51909286575 曾失败：m2a 的 SYN 没有 TCP 选项，nDPI 6.0 将其判为
扫描器指纹（`NDPI_MALICIOUS_FINGERPRINT`，bit 28），使 risk=268435520、
score=200。m2a fixture 改为让 SYN 携带常规 TCP 选项后，risk 恢复为仅
self-signed 的 64/100，上述 run 全绿。本文档的回填提交只修改 DESIGN.md。

## 6. 未覆盖 / 未实现

| 能力 | 状态 | 原因 |
| --- | --- | --- |
| TLS 1.3 证书 subject/issuer/notAfter | 不输出 | 证书在加密握手内；nDPI 6.0 在 ServerHello 后标记 `certificate_processed`，不会解析 |
| IETF QUIC v1 的 SNI 回归 | 字段实现，未做 pcap 证据 | 需要构造可被 nDPI 解密的 QUIC Initial（Initial protection / HKDF / AEAD）；M2a fixture 只覆盖 `quic_version` |
| gQUIC CHLO 的 SNI | 未覆盖 | nDPI 6.0 的 QUIC crypto 重组要求 TLS-handshake 形状的 4 字节头，普通 `CHLO` 无法通过 |
| 证书链第 2 张及以后 | 不输出 | nDPI `processCertificate` 只解析第一张证书 |
| 证书签名/链校验、信任状态 | 不做 | nDPI 只提取字段；本插件不引入 OpenSSL 校验 |
| OCSP/SCT/CT、JA3/JA4、ALPN 协商 | 不输出 | M2a 范围外；nDPI 有对应字段但未纳入本次列 |
| risk 的 client/server 分值拆分 | 不输出 | 只导出 `ndpi_risk2score` 的总分；拆分留待后续需求 |
| M2b health/engines | 不涉及 | 并行任务负责；本插件不新增 health 字段 |

## 7. writer → connector → mock Kafka

新增列与 M1 五列走同一条路径：`Conn::Info` 的 `&log &optional` 字段由 Zeek
logging 框架传给 `PROBE_UDS` writer；writer 用 Zeek 的 JSON formatter
（`include_unset_fields=false`）把已赋值字段序列化为 JSON 键，connector 原样
放进 envelope 的 raw/unmapped 视图。因为列是普通可选日志字段，不需要修改
writer、connector 或 schema；未赋值的列不会出现在 JSON 中，已赋值的列（包括
`ndpi_risk=0`）会原样出现。

约束说明：本轮任务明确禁止修改 `tests/writer_e2e.py` 和 `tests/writer/**`，
因此没有新增“新列逐个字段到达 mock Kafka”的断言。现有 writer e2e 仍会对
m1.pcap 的 31 个 envelope 与五列做逐字段断言；m1.pcap 未改动、新列是额外的
JSON 键，所以该断言继续成立。若后续需要逐字段的 Kafka 断言，应在允许修改
writer e2e 的任务中补充。

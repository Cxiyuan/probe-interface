# NDPI::Zeek M2a + W34：TLS/QUIC 元数据、risk 与指纹/ALPN 字段设计

> 状态：M2a 实现记录（2026-12-26，分支 `feat/ndpi-m2a-metadata`）+
> W34 P0 追加记录（分支 `Cxiyuan/w34-ndpi-p0`，基于 `origin/main` `5e4a659`）。
> 所有构建、Clang-Tidy、ASan/UBSan 与 pcap 回归都在 GitHub Actions 完成，
> 本地不编译。范围仅 `conn.log` 的 nDPI 可选列；M2b 的 health/engines 不在本文
> 范围，M1 的五个基础列（`ndpi_master/app/category/confidence/guessed`）语义不变。
> W34 追加的 6 列（JA3S/JA3C/JA4C/证书 SHA-1/ALPN）见 §8；它们不改 M2a 任何
> 既有列的语义，也不进 probe API 契约。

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

M2a 的列见下表；W34 追加的 6 列（指纹与 ALPN）单独列在 §8.1，同样都是
`&optional &log`，未观测时写 `-`。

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
| OCSP/SCT/CT | 不输出 | nDPI 没有对应的结构化字段，本插件不解析 TLS 消息体 |
| Zeek `x509.log` 的 SAN / `validation_status` | 不输出 | 需要 `validate-certs`/CA 与新的 x509 事件字段；本轮（W34）只交付 nDPI 可得字段 |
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

## 8. W34（P0）：TLS 指纹与 ALPN 列

> 分支 `Cxiyuan/w34-ndpi-p0`，基于 `origin/main` `5e4a659`（已含 M2a）。
> 只改 `docker/zeek-ndpi/**` 与本文件。这 6 列是 Zeek conn.log 的可选列，raw
> 记录原样带给平台；不改 connector/OCSF mapper，也不进 probe API 契约
> （`src/framework/CONTRACT-v1.5.0.md` 不变）。平台字段矩阵如需引用由平台侧维护。

### 8.1 字段表

| conn.log 列 | Zeek 类型 | nDPI 6.0 来源 / 算法 | 语义与赋值条件 |
| --- | --- | --- | --- |
| `ndpi_ja3s` | `string` | `protos.tls_quic.ja3_server[33]` | nDPI 自己算的 JA3S，32 位小写 hex（MD5）。缓冲区在没解析到 ServerHello 时是全 0，因此只有非空字符串才赋值 |
| `ndpi_ja3c` | `string` | 自算，输入 `protos.tls_quic.ja_client` | JA3 前像 `version,ciphers,extensions,groups,point_formats`：十进制、用 `-` 连接、组件间用 `,`；`ndpi_md5()` 后转 32 位小写 hex |
| `ndpi_ja4c` | `string` | `protos.tls_quic.ja4_client[37]` | nDPI 渲染的 JA4 client 字符串，36 字符（不是纯 hex，格式见 §8.5） |
| `ndpi_tls_cert_sha1` | `string` | `protos.tls_quic.sha1_certificate_fingerprint[20]` | 第一张证书 DER 的 SHA-1，40 位小写 hex；全 0（未解析到证书）不赋值 |
| `ndpi_tls_alpn` | `string` | `protos.tls_quic.negotiated_alpn` | ServerHello 选中的 ALPN；服务器没回 ALPN 或握手不完整时不赋值 |
| `ndpi_tls_alpn_offered` | `string` | `protos.tls_quic.advertised_alpns` | ClientHello 的 ALPN 列表，nDPI 用 `,` 连接，例：`h2,http/1.1` |

六列都是 `&optional &log`：未观测时 conn.log 写 `-`，插件不会写空串，也不会
把全 0 摘要当指纹写出去。

### 8.2 实现

- `plugin/src/NdpiTap.h`：新增 6 个 `std::string` 成员。值一旦出现必然是"看起来
  像指纹/协议名"的 token，所以空串本身就可以当"未观测"，没有额外 known 标志。
- `plugin/src/NdpiTap.cc::SnapshotTls()`：仍在 `IsTlsLike()` 协议族门控之后读
  `protos.tls_quic`（`protos` 是 union，语义与 M2a 相同），所有取值在
  `Done()`/`SnapshotResult()` 里拷贝成字符串，`UpdateConnVal()` 不再访问 nDPI
  对象。
  - 字符串统一走 `SanitizeString()`（512 字节上限、控制字符换 `?`）。W34 给它
    加了可选的 `capacity` 参数，`ja3_server[33]` / `ja4_client[37]` 按数组长度
    截断，不会读到字段之外的字节。
  - JA3C：`ja_client == nullptr`、`tls_handshake_version == 0` 或
    `num_ciphers == 0` 时完全不赋值（不产出"半条指纹"）；每个列表长度都按
    `MAX_NUM_JA`（=128）夹紧后再遍历，不越界。前像严格按 JA3 顺序拼接，空
    组件保留为相邻逗号（`771,4865-4866,,29-23,0`）。
  - SHA-1：20 字节全 0 视为"未解析到证书"，不赋值。
- `plugin/src/Plugin.cc`：nDPI 6.0 的 `tls.metadata.ja_data` 默认是 `disable`，
  而 `ja_client` 只在它使能时才分配。`InitPostScript()` 在
  `ndpi_finalize_initialization()` 之前调用
  `ndpi_set_config(ndpi, "tls", "metadata.ja_data", "enable")`（nDPI 要求配置
  在 finalize 前设置）。设置失败只 `reporter->Warning()`，不 Fatal：这 6 列是
  元数据，不该让探针退出；CI 的"m2a 六列必须有值"断言会立刻暴露这种退化。
  其余依赖项（`ja3s_fingerprint`、`ja4c_fingerprint`、`sha1_fingerprint`、
  `alpn_negotiated`）在 nDPI 6.0 里默认就是 `enable`，不额外设置。
- `scripts/main.zeek`：`connection` / `Conn::Info` 各加 6 个
  `string &optional` / `string &log &optional`，并在 `connection_state_remove`
  里沿用 M1 的逐字段 `c?$field` 拷贝。列追加在 M1/M2a 列之后，既有列偏移与
  语义不变。

### 8.3 nDPI 侧依据（commit `1a52933`）

- `src/include/ndpi_typedefs.h`：`server_names/advertised_alpns/negotiated_alpn`
  与 `ja3_server[33]`、`ja4_client[37]`、`sha1_certificate_fingerprint[20]`
  （约 1813–1817 行）；`ndpi_tls_client_info *ja_client`（约 1834 行）；
  `ndpi_tls_client_info` 结构（约 1592–1602 行）。
- `src/include/ndpi_define.h.in`：`MAX_NUM_JA = 128`、`MAX_JA_STRLEN = 256`
  （约 396–397 行）。
- `src/include/ndpi_api.h`：`ndpi_md5()`（约 1950 行）、`ndpi_set_config()`
  （约 2542 行）与 `ndpi_cfg_error`（`NDPI_CFG_OK = 0`）。
- `src/lib/ndpi_config.c`：`tls.metadata.sha1_fingerprint`（127 行）、
  `alpn_negotiated`（129 行）、`ja3s_fingerprint`（136 行）、
  `ja4c_fingerprint`（137 行）默认 `enable`；`ja_data`（139 行）默认
  `disable`。
- `src/lib/protocols/tls.c`：SHA-1 只对第一张证书计算（`SHA1Final`，1231 行）；
  ServerHello 的 `negotiated_alpn`（2765 行）；JA3S 前像与 MD5
  （2864–2905 行）；ClientHello 的 `advertised_alpns`（3495 行）；`ja_client`
  拷贝（3721–3727 行）；JA4 渲染与 `ja4_client` 截断（2303 行起）。

### 8.4 回归证据

`make_m1_pcap.py` 只有两处行为变化：

1. `tls_server_hello(tls13, alpn=None)` 新增可选 ALPN 扩展，只有 m2a 传
   `alpn="h2"`。m1.pcap 与 empty.pcap 与改动前**逐字节相同**（本地用改动前后
   的脚本各生成一次后 `cmp` 验证），所以 writer e2e 的 "31 envelopes" 与五列
   断言不变。
2. m2a 的 ServerHello 现在协商 `h2`，于是 `ndpi_tls_alpn` 有真实可观测值；
   ClientHello 仍然 offer `h2,http/1.1`（`ndpi_tls_alpn_offered`）。这个 ALPN
   扩展不产生任何 risk bit（`h2` 属于 common ALPN，且 ServerHello 分支在
   `advertised_alpns != NULL` 时不会再跑 uncommon 检查），
   m2a 的 `ndpi_risk=64 / score=100 / names=Self-signed Cert` 断言不受影响。

`check_m1_pcap.py`：

- 6 个新列加入 `FIELDS`（必须出现在 `#fields`）与 `STRING_FIELDS`（≤512 字节、
  不含控制字符）。
- 每一行都过一遍"格式闸门"（`check_fingerprints`）：出现即必须是合法编码 ——
  `ndpi_ja3s`/`ndpi_ja3c` = `^[0-9a-f]{32}$`，
  `ndpi_tls_cert_sha1` = `^[0-9a-f]{40}$`，
  `ndpi_ja4c` =
  `^[tdq](13|12|11|10|s3|s2|d1|d2|d3|00)[di][0-9]{2}[0-9]{2}[A-Za-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`；
  同时禁止空串与全 0 占位（`NONZERO_FINGERPRINTS`），ALPN 必须是可打印且不含
  空格的列表。未观测时只允许 `-`。
- m2a 用例（42001）额外要求 6 列全部有值，且
  `ndpi_tls_alpn=h2`、`ndpi_tls_alpn_offered=h2,http/1.1`。
- 只校验格式不校验摘要值：nDPI 在算 JA4 时会对 `ja_client` 的
  cipher/extension 数组做升序排序（§8.5），JA3C 前像不是 ClientHello 原始顺序，
  钉一个 golden MD5 等于把一个 nDPI 内部细节冻结进测试，反而更脆。摘要语义
  改用下面的 CI 观测值 + 前像反推给出可复核证据，不进断言。
- 已有 M1 断言未放宽：`M1_METADATA` 一字未改，只多了上面的全局格式检查。

CI 实测（PR #136，代码提交 `6ebad75`）：`zeek-ndpi` run **51998849102**
（image-smoke / plugin-clang-tidy / plugin-sanitizer(ASan+UBSan) 全绿，日志同时出现
`NDPI::Zeek M1 pcap assertions passed` 与 `NDPI::Zeek M2a metadata assertions passed`）；
`zeek-writer` run **51998849134**（writer-core / writer-e2e 全绿，仍为 31 envelopes）；
`ci` run **51998849110** 16 个 job 全绿。push 事件对应 run 51998823666 /
51998823608 / 51998823701 同样全绿。

image-smoke 实际写出的值（`conn.log` 摘要，未赋值的列 Zeek 写 `-`）：

| 流 | 场景 | `ndpi_ja3s` | `ndpi_ja3c` | `ndpi_ja4c` | `ndpi_tls_cert_sha1` | `ndpi_tls_alpn` / `_offered` |
| --- | --- | --- | --- | --- | --- | --- |
| 40001 | TLS1.2 + SNI | `174e7e49…` | `a86cacd8…` | `t12d0406h2_93657e4f18b9_64360b09012c` | `-` | `-` / `h2,http/1.1` |
| 40002 | TLS1.3 + SNI | `cce84e7a…` | `7b7d8f57…` | `t13d0406h2_77f0cd3447db_64360b09012c` | `-` | `-` / `h2,http/1.1` |
| 41003 | TLS1.2 无 SNI | `174e7e49…` | `be9f6ed5…` | `t12i0405h2_93657e4f18b9_64360b09012c` | `-` | `-` / `h2,http/1.1` |
| 41005 | DTLS 单包 | `-` | `-` | `-` | `-` | `-` / `-` |
| 41006 | QUIC v1 skeleton | `-` | `-` | `-` | `-` | `-` / `-` |
| 41007 | 半开（无 CH/SH） | `-` | `-` | `-` | `-` | `-` / `-` |
| 42001 | m2a TLS1.2 + 自签证书 + ALPN h2 | `89641561…` | `a86cacd8…` | `t12d0406h2_93657e4f18b9_64360b09012c` | `c0cfd3ca4528f85c46588be44e32ef93b5bf3a9f` | `h2` / `h2,http/1.1` |

这些值可以互相印证，也把 §8.5 的排序限制变成可观测量：

- 42001 与 40001 的 `ndpi_ja3c` 相同（两条 ClientHello 只差 SNI 字符串，而 JA3
  不含 SNI 内容）；41003 少了 SNI 扩展，值就变了 —— 说明 JA3C 确实由 ClientHello
  内容决定，不是常量。
- 用 CI 观测值反推前像：
  `md5("771,156-157-49199-49200,0-10-11-13-16-43,29-23-24,0")` =
  `a86cacd8cbd10d8450c36eae4cc4e57a`（与 40001/41001/41002/41011/42001 一致）；
  若按 ClientHello 原始顺序（cipher `49199-49200-156-157`、extension
  `0-16-10-11-13-43`）算则是 `6c873ddd289fd3d51defb7fb14e63a5d` —— 差就差在
  nDPI 的 `qsort`。41003 同理：
  `md5("771,156-157-49199-49200,10-11-13-16-43,29-23-24,0")` =
  `be9f6ed5059ff38883a28ce22a6e7f5a`。
- 42001 的 `ndpi_ja3s`（`89641561…`）与 40001（`174e7e49…`）不同：m2a 的
  ServerHello 多了 ALPN 扩展，JA3S 前像从 `771,49295,` 变成 `771,49295,16`。
- 41005/41006/41007 的三类指纹列全为 `-`：DTLS/QUIC 的握手在这个 fixture 里
  没有走到 `ja_client` 拷贝（也没有可解密的 QUIC Initial），半开连接根本没有
  握手 —— 未观测就保持 unset，没有伪造值。

本文档的回填提交只修改 DESIGN.md，不改代码、fixture 或断言。

### 8.5 限制与语义

| 限制 | 影响 | 处理 |
| --- | --- | --- |
| TLS 1.3 的 Certificate 在加密握手内 | `ndpi_tls_cert_sha1` 只在 TLS 1.2 及以下/DTLS 可得 | 不赋值，不伪造 |
| QUIC 1.x Initial 不解密 | 没有结构化 ClientHello 就既无 `ja_client` 也无证书；`ja3_server` 需要可解密的握手 | 字段实现，可观测性取决于 nDPI 是否解密；缺失即写 `-` |
| nDPI 在算 JA4 时 `qsort` 了 `ja_client->cipher` / `tls_extension`（tls.c 2342–2343 行），且拷贝发生在排序之后 | `ndpi_ja3c` 的 cipher/extension 段是升序，不是 ClientHello 原始顺序；拿它和真实客户端 JA3 做等值匹配时可能不命中（JA3S 不受影响：nDPI 自己算的就是 SH 顺序） | 文档化，不在插件里"反排序"（排序后的数组就是唯一可用的数据源，且反排序会与 JA4 数据源冲突） |
| `MAX_NUM_JA = 128` | cipher/extension 超过 128 时 nDPI 置 `invalid_ja` 并**跳过** `ja_client` 分配 | 该流没有 `ndpi_ja3c`，不会越界读 |
| `ja4_client` 是 nDPI 的渲染结果 | 36 字符：`t`/`d`/`q` + 2 位版本 + `d`/`i` + 2 位 cipher 数 + 2 位 extension 数 + ALPN 首尾字符 + `_` + 12 位 hex + `_` + 12 位 hex；与官方 JA4 字典写法绑定 nDPI 实现 | 原样输出，不二次规范化 |
| ALPN 缺失 | 服务器不回 ALPN、QUIC 未解密、老式 TLS 时 `ndpi_tls_alpn` 为空；ClientHello 没有 ALPN 扩展时 offered 也为空 | 空 = 未观测，写 `-` |
| `ja_data` 的内存成本 | 每条并发 TLS/DTLS/QUIC 流多一个 `ndpi_tls_client_info`（约 2 KB：7×128 个 `u_int16_t` 列表 + 2 个 256 字节缓冲） | 由 nDPI 在 `ndpi_free_flow()` 里释放；这是拿到 JA3C 的必要代价 |
| DTLS | ALPN/JA3C 与 TLS 共用同一套字段；M1 的 DTLS fixture 是单个 ClientHello，nDPI 在这个形态下没有走到 `ja_client` 拷贝 | 与 TLS 同语义；观测不到就写 `-`（CI 实测 41005 的 6 列全为 `-`） |
| 证书链第 2 张及以后、信任状态 | 不在本轮 | 见 §6 |

### 8.6 M2a 之后的待办

- 平台侧字段矩阵（viperfish `docs/https-rules-and-field-matrix.md`）如果要引用
  这 6 列，由平台仓库维护；本仓库不改 `CONTRACT-v1.5.0.md`。
- Zeek `x509.log` 的 SAN / `validation_status` 需要 `validate-certs`/CA 与新的
  x509 事件字段，单独任务。
- 如果确认要和外部 JA3 库做等值匹配，需要上游 nDPI 提供未排序的 ClientHello
  列表（或 `tls.metadata.ja4r_fingerprint` 之外的新原始字段），届时可再加一列
  "canonical JA3C"，不与本列混用。

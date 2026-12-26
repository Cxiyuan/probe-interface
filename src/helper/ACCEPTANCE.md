# probe-helper 真机验收（T-38）

本文件是 root helper（`src/helper/`，PR #83/#87/#90）的**部署侧验收清单**。
可执行部分在 `deploy/verify-helper.sh`；需要 root / systemd / 真实 probe / 重启
动作的条目**不能在 CI 复现**，由 owner/QA 在验收机执行并在本文件“结果记录”处留档。

> 适用系统：Linux + systemd。脚本使用 `stat -c`、`systemctl`、`SO_PEERCRED`，
> 不支持 macOS/FreeBSD。
>
> 安全前提：`verify-helper.sh` 只以 root 在验收机本地运行。默认**只读**；
> `config.apply` 与 `system.restart_probe` 必须显式传 `--apply-test` /
> `--restart-test`，并在终端二次输入确认词（`--yes` 仅用于一次性验收机）。
>
> helper 二进制默认**必须**存在且可执行（`--helper-bin` 或
> `/opt/probe-helper/venv/bin/probe-helper`）：缺失直接 FAIL，不再“warn 后跳过”，
> 也**不再从 `PATH` 里找 `probe-helper`**（那可能和 systemd 启的不是同一个文件）。
> `systemctl show` 的 `ExecStart` 必须与 `--helper-bin` 指向同一个可执行文件。
> 只验 socket 的排障场景用显式 `--skip-helper-check`，它会输出 SKIP 原因，且
> **不能**作为交付验收（HA-01/HA-05/HA-27 未覆盖）。
>
> 只有 helper 回 `ok=true` 才算通过；脚本**绝不**绕过 helper 直接
> `systemctl restart probe.service` 来凑一个 PASS。

## 1. 一键执行

### 1.1 只读验收（生产机可随时跑）

```bash
sudo /opt/probe-helper/deploy/verify-helper.sh
```

覆盖：`helper --check`（缺失即 FAIL；不从 `PATH` 回退，`config.target` 空或与
`--config` 不一致也 FAIL）、systemd 单元与**合并后的生效加固属性**
（`systemctl show`：`NoNewPrivileges`/`ProtectSystem`/`PrivateTmp`/`ProtectHome`/
`RestrictAddressFamilies`/`CapabilityBoundingSet`/`SystemCallFilter`/`ReadWritePaths` 等，
含 drop-in 覆盖；缺失/放宽都 FAIL；`ExecStart` 必须与 `--helper-bin` 同一个文件）、
socket 文件与权限、配置/备份目录 chown、
`ping`（probe-ui 与未授权身份）、`config.validate`（合法与越界路径）、
`config.validate_content`（加固下的 `probe --check-config`）、`config.revisions`
（active 与 `sha256sum`）、journal 提示性扫描。
**不调用** `config.apply` / `system.restart_probe`。

### 1.2 完整验收（仅一次性验收机）

```bash
sudo /opt/probe-helper/deploy/verify-helper.sh --apply-test --restart-test
```

脚本会：

1. 把当前配置备份到 `/var/tmp/probe-helper-accept.<随机>/probe.json`：目录由
   `mktemp -d` 在已验证的根（默认 `/var/tmp`，或 `VERIFY_BACKUP_ROOT`，realpath 必须
   落在 `/var/tmp|/tmp` 内）下现建，随后校验 **0700 / 属主=root / 非符号链接**；
   备份文件 realpath 必须仍在该私有目录内（`cp -a` 保留属主/权限），并打印回滚命令；
2. 用**同样的内容**调 `config.apply`（`restart=false`），校验返回的
   `revision` / `previous_revision` / `backup`、磁盘字节与 `revisions` 列表
   ——语义不变，只新增一条内容相同的 revision；
3. 经 `system.restart_probe` 重启 `probe.service`，然后本机 curl
   `http://<api.host>:<api.port>/api/v1/health` 直到 200 且 `status=ok`；
   **只有 helper 回 `ok=true` 才算 PASS**。`HELPER_ALLOW_RESTART=0` 或 helper 返回
   `unsupported` 时输出 **SKIP**（不代跑 `systemctl restart`，那不是 helper 的验收）；
   地址从配置推导失败时直接 FAIL（不再静默回退 `:8787`），显式 `--api-url` 可覆盖且会被校验。

非交互自动化（一次性机）加 `--yes`：

```bash
sudo /opt/probe-helper/deploy/verify-helper.sh --apply-test --restart-test --yes
```

### 1.3 参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--socket PATH` | `/run/probe-helper.sock`（未显式给出时取 env 文件） | helper socket |
| `--unit NAME` | `probe-helper.service` | helper 的 systemd 单元 |
| `--probe-unit NAME` | `probe.service` | probe 的 systemd 单元 |
| `--user NAME\|UID` | `probe-ui`（未显式给出时取 env 文件 `HELPER_ALLOWED_UID`） | 被允许调用 helper 的用户 |
| `--probe-bin PATH` | `/usr/local/bin/probe` | probe 二进制期望路径；必须由 root 拥有、单链接、组/其他不可写（HA-36 / 脚本 `0b`） |
| `--config PATH` | `/xbits/etc/probe.json` | `config.validate*` 的目标（必须与 `--check` 的 `config.target` canonicalize 后一致，否则 FAIL） |
| `--config-group GROUP` | env 文件 `HELPER_CONFIG_GROUP` / `probe` | 配置文件的属组期望 |
| `--helper-bin PATH` | `/opt/probe-helper/venv/bin/probe-helper` | helper 可执行文件（不可执行即 FAIL；不再回退 PATH，且必须与 unit 的 `ExecStart` 一致） |
| `--skip-helper-check` | 关 | 显式跳过 `helper --check`（只验 socket/依赖，输出 SKIP 原因；不能当交付验收） |
| `--env-file PATH` | `/etc/probe-helper/env` | systemd EnvironmentFile（可不存在） |
| `--unit-file PATH` | 自动探测 `/opt/probe-helper/deploy/probe-helper.service` | 与线上单元比对的副本 |
| `--api-url URL` | 从配置的 `api.host`/`api.port` 推导（推导失败即 FAIL） | health 基地址，唯一显式覆盖入口，必须是 `http(s)://host[:port]` |
| `--token-file PATH` | `PROBE_API_TOKEN` / env 文件 | probe Bearer token（不进 argv） |
| `--apply-test` | 关 | 执行写路径验收（会写配置） |
| `--restart-test` | 关 | 执行重启 + health 验收 |
| `--yes` | 关 | 跳过危险动作的交互确认 |
| `--verbose` | 关 | 打印每个请求/响应 |

### 1.4 输出与退出码

- `[PASS]`：通过；`[FAIL]`：硬失败；`[WARN]`：需人工复核但不判失败；
  `[SKIP]`：未启用/环境不满足（例如未传 `--apply-test`、没有 `nobody` 用户、
  `HELPER_ALLOW_RESTART=0`、或传了 `--skip-helper-check`）——**SKIP 不等于通过**，
  验收记录里必须写清跳过了哪一条。
- 退出码：`0` 无 FAIL；`1` 至少一个 FAIL（末尾汇总失败项）；`2` 用法/前置条件错误
  （非 root、缺命令、socket 路径非绝对路径等）。
- 脚本只读 `/etc/probe-helper/env`（按 `KEY=VALUE` 解析，不 `source`），
  所有用户输入只作为 argv 元素或 JSON 值传递，不拼接 shell 命令。

## 2. 验收清单

每条标准都标注自动化手段：脚本 section、CI step，或“人工”。脚本 section
编号与 `verify-helper.sh` 的输出一致。

### A. 前置（部署与自检）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| HA-01 | helper 二进制存在且可执行（缺失/不可执行 → FAIL，不再 warn 后跳过，也不从 `PATH` 回退找 `probe-helper`）；`helper --check` 退出 0：socket 路径、`config.target` **有值**且与 `--config` **canonicalize 后**是同一个文件（空值/不一致都 FAIL）、`probe.bin` 可执行且通过 lstat 判据（HA-36）、`HELPER_CONFIG_GROUP` 与 `HELPER_ALLOWED_UID/GID` 可解析、9 个动作全部登记（含 `version`/`upgrade.probe`）、`apply_enabled`/`restart_enabled`/`upgrade_enabled` 与 `upgrade.updates_dir` 有值。显式 `--skip-helper-check` 时整段 SKIP（打印原因），不得据此判“验收通过” | 脚本 section `0` + `--self-test`（`config.target：...`） |
| HA-02 | 非法部署参数必须让 `--check` 退出 2（组名不存在、probe 不存在、相对 socket、restart=1 但无 systemctl） | 既有 `tests/test_check.py` + CI `Config smoke` |
| HA-03 | 危险动作默认关闭：不带 `--apply-test`/`--restart-test` 时脚本不发出 `config.apply` / `system.restart_probe` | 人工审查脚本代码（默认分支） |

### B. systemd 加固（section a）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| HA-04 | `systemctl is-active probe-helper.service` = `active`，`LoadState=loaded` | 脚本 a |
| HA-05 | `systemctl show` 的**合并后生效值**（主单元 + 所有 drop-in）逐项断言：`User=root`、`Group=root`、`UMask=0077`、`NoNewPrivileges=yes`、`PrivateTmp=yes`、`PrivateDevices=yes`、`ProtectSystem=strict`、`ProtectHome=yes`、`ProtectKernel{Tunables,Logs,Modules}=yes`、`ProtectControlGroups=yes`、`ProtectClock=yes`、`ProtectHostname=yes`、`RestrictAddressFamilies={AF_UNIX}`（集合比较，多开地址族 FAIL）、`RestrictNamespaces=yes`、`RestrictRealtime=yes`、`RestrictSUIDSGID=yes`、`LockPersonality=yes`、`MemoryDenyWriteExecute=yes`、`SystemCallFilter` 含 `@system-service`、`SystemCallErrorNumber=EPERM`、`CapabilityBoundingSet={CAP_CHOWN,CAP_DAC_OVERRIDE,CAP_FOWNER}`（多授权 capability FAIL）、`ReadOnlyPaths` 含 `/opt/probe-helper`、`ReadWritePaths={/xbits/etc,/run}`（默认部署；按归一化 token 比较，认 systemd 的 `-` 前缀/尾随 `/`/`//`，缺一个或多一个都 FAIL）；**生效值为空（缺失）或比要求宽（放宽）都是 FAIL**，另外单扫 `<unit>.d/*.conf` 里把加固项写成空值/取反的行；`HELPER_ALLOW_UPGRADE=1` 时额外要求：升级 drop-in `/etc/systemd/system/probe-helper.service.d/10-probe-helper-upgrade.conf` 存在、其 `ReadWritePaths=` **同时**含 `dirname(probe_bin)` 与 `/var/lib/probe-helper/releases`、生效值也同时含两者、主单元文件没自行放开这些目录，且 drop-in/生效值都**没有**放开 `/var/lib/probe-helper`（整目录或其上级，否则 `updates/allowlist.json` 会变成 helper 可写）。开关由文件事实判定（env 文件 / `systemctl show Environment` / `--check` 任一为真，**helper 缺失也硬检查**）；默认 501 时 drop-in 相关项 SKIP，但“主单元/信任根不得被放开”仍检查 | 脚本 a/a1（`assert_readwrite_paths` / `check_upgrade_dropin`） |
| HA-06 | 线上单元文件（`FragmentPath`）逐行含 `hardening_expected_lines` 的**全部**加固指令（含 `NoNewPrivileges`/`PrivateTmp`/`ProtectHome`/`ProtectKernel*`/`UMask=0077`/`SystemCallErrorNumber=EPERM`/`ReadOnlyPaths=/opt/probe-helper` 与 `RuntimeDirectory=probe-helper`）；`systemctl show` 的 `ExecStart` 必须与 `--helper-bin` 指向同一个可执行文件（`realpath -e` 后比较；解析不出 `path=` 也 FAIL）；与仓库副本逐字节一致（不一致为 WARN，需说明差异） | 脚本 a + `src/helper/deploy/probe-helper.service` + `--self-test`（`ExecStart：...` / `helper 路径：...`） |
| HA-07 | 重启后加固项仍然生效（systemd 解析的不是旧 drop-in） | 人工：`systemctl cat probe-helper` + 脚本 a |

### C. socket 与 SO_PEERCRED（section b / c）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| HA-08 | socket 存在、是 `socket` 类型、不是符号链接、权限 `0660`、属主 uid=`HELPER_ALLOWED_UID`（非 root）、属组 gid=`HELPER_ALLOWED_GID` | 脚本 b |
| HA-09 | 以 `probe-ui` 身份 `ping` 返回 `ok=true`、`result.pong=true`，带 `version` | 脚本 c |
| HA-10 | 以 `nobody` 身份**连接被拒**：默认部署是 socket 模式 `0660` 的 DAC 拒绝（`EACCES`）；若能看到 helper 响应，则必须是 `error.code=peer_not_allowed` | 脚本 c（两种拒绝都算通过，并打印实际闸门） |
| HA-11 | `HELPER_ALLOW_ROOT=0` 时 root 调用被 `peer_not_allowed` 拒绝（SO_PEERCRED 分支本身） | 人工/条件，见 §4.2 的一次性 helper；脚本 c 节在 allow_root=0 时自动覆盖 |

### D. 配置校验（section d / e）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| HA-12 | `config.validate /xbits/etc/probe.json` → `ok=true`、`result.valid=true`、`result.exit_code=0` | 脚本 d |
| HA-13 | `/etc/passwd`、`../etc/x.json`、`/xbits/etc/../probe.json`、不存在的 `/xbits/etc/*.json` → `ok=false`、`error.code=path_not_allowed` | 脚本 d |
| HA-14 | `config.validate_content` 用当前配置正文 → `valid=true`、`exit_code=0`：证明 `MemoryDenyWriteExecute=yes` / `SystemCallFilter=@system-service` / `CapabilityBoundingSet` 没有阻断 `probe --check-config` 子进程 | 脚本 e |
| HA-15 | `config.revisions` 可读，`result.active` 等于 `sha256sum <config>`（helper 与磁盘看到同一份配置） | 脚本 f |

### E. 写路径与重启（一次性验收机）

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| HA-16 | `config.apply` 同内容：`revision` 未变、`previous_revision` = apply 前 sha256、`backup` 文件内容等于 apply 前内容、apply 后配置字节不变、`revisions.active` 与列表都含该 revision | 脚本 g（`--apply-test`） |
| HA-17 | apply 失败时目标文件保持旧内容（`revision_conflict` / `config_invalid` / `apply_busy` 不写盘） | 既有 `tests/test_config_store.py` + 人工注入 |
| HA-18 | `HELPER_ALLOW_RESTART=1` 时 `system.restart_probe` 返回 `{unit, exit_code:0}`；`systemctl` 在 seccomp/capability 限制下可用。**只有 helper `ok=true` 才 PASS**；开关关闭（`restart_enabled=false`）或 helper 回 `unsupported` 时脚本只输出 SKIP/WARN，**不代跑** `systemctl restart`（代跑验的是脚本，不是 helper，旧实现会因此假 PASS） | 脚本 h（`--restart-test`） |
| HA-19 | 重启后本机 `GET /api/v1/health` 返回 200 且 `status=ok`（需要 Bearer 时用 `--token-file`）；基地址从配置 `api.host`/`api.port` 推导，**推导失败直接 FAIL**（不再静默回退 `8787`），`--api-url` 是唯一显式覆盖且必须是 `http(s)://host[:port]` | 脚本 h |
| HA-20 | helper journal 最近 50 行无 `Traceback` / `EPERM` / `Permission denied`（提示性，不硬失败） | 脚本 i |

### F. CI 与本地

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| HA-21 | `verify-helper.sh` 是 executable，`bash -n` 通过，`--self-test`（纯函数：ReadWritePaths 归一化/匹配、双路径 drop-in、信任根边界、**加固项缺失/放宽判定**、**restart 结论**、**备份目录白名单与符号链接负例**、**API URL 形状**）全部通过；runner 自带 `shellcheck` 时 `shellcheck --severity=warning -x` 通过 | `helper.yml` step `Verify script syntax` |
| HA-22 | 既有 helper 质量门禁不变：ruff / mypy / compileall / `--check` 冒烟 / socket ping 冒烟 / pytest（覆盖率 ≥ 85%） | `helper.yml` |
| HA-23 | CI **不执行**需要 root 的检查（真实 chown 到 `probe-ui`、`systemctl restart probe.service`、health） | 人工审查 workflow |

### G. 版本与升级骨架（T-41，只读）

本期**没有**任何替换 `/usr/local/bin/probe` 的路径：`upgrade.probe` 只做只读校验后
返回 `501 unsupported`（DESIGN §14）。因此下面全部条目都不会写二进制。
启用升级时需要额外装 drop-in（HA-05/HA-28），它必须**同时**放开 `dirname(probe_bin)` 与
`/var/lib/probe-helper/releases`（暂存 `os.replace` + 旧二进制备份），但**不得**放开整个
`/var/lib/probe-helper`（`updates/allowlist.json` 是信任根）；本期默认部署不装、不放开任何写权限。
验收脚本的升级检查在 section `a1`（drop-in/生效值，文件事实驱动）与 section `a2`
（父目录/releases/updates 0700 root、allowlist.json 0600 root）。

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| HA-24 | `version` 动作返回 `helper_version`/`probe_bin`/`probe_version`/`probe_error`/`socket`/`actions`/`apply_enabled`/`restart_enabled`/`upgrade_enabled`（`apply_enabled`/`restart_enabled` 默认 `true`/`false`，如实回显 `HELPER_ALLOW_CONFIG_APPLY`/`HELPER_ALLOW_RESTART`，供 BFF 能力矩阵使用）；`probe --version` 用 `min(HELPER_SUBPROCESS_TIMEOUT_S, 3s)` 的短预算（不拖到 BFF 10s 超时）；失败/超时/空输出时动作**仍成功**（`probe_version=null` + `probe_error.code`），且不改任何文件；stdout 与 stderr 同样过密钥掩码 | 脚本 section `j` + `tests/test_version_upgrade.py` |
| HA-25 | `upgrade.probe` 默认（`HELPER_ALLOW_UPGRADE=0`）回 `501 unsupported`，不产生子进程、不写盘；开关打开后**仍是 501**，message 必须同时含“shape/size validated”与“content sha256/signature not verified / not implemented / nothing was written”，**不包含**“artifact validation passed”；**合法临时 artifact**（真实 tempfile 目录、单链接、大小在限内）也只到 501，且不写盘、不产生子进程 | `tests/test_version_upgrade.py` |
| HA-26 | `upgrade.probe` 入参错误码：`sha256` 非 64 位小写 hex / 非字符串 / `restart` 非布尔 / 空 artifact / > 64 MiB → `invalid_params`（400）；相对路径、`..`、realpath 越界、末段符号链接、**硬链接（`st_nlink != 1`）**、目录本身、文件缺失 → `path_not_allowed`（400）。硬链接的第二个名字可以在 `updates/` 之外（BFF 可写目录），会让“校验的字节”与“复制的字节”分叉并绕过 allowlist；实现期仍需 `O_NOFOLLOW`/`openat2` 在打开时闭环（DESIGN §14.2/§14.4） | `tests/test_version_upgrade.py` |
| HA-27 | `--check` 含 `versions`/`upgrade` 段与顶层 `apply_enabled`/`restart_enabled`/`upgrade_enabled`：`versions.probe_version=null`、`upgrade.implemented=false`、`unsupported_actions=["upgrade.probe"]`；两个能力开关默认 `true`/`false`，env 覆盖后如实回显；不创建升级目录、不调用 probe | `tests/test_check.py` + 脚本 section `0` |
| HA-28 | 部署侧（人工）：`/var/lib/probe-helper`、`{updates,releases}` 由部署创建为 `0700 root:root`（父目录也要 0700，三者都不是符号链接）；启用升级（`HELPER_ALLOW_UPGRADE=1`）必须先安装 `deploy/probe-helper-upgrade.conf` → `/etc/systemd/system/probe-helper.service.d/10-probe-helper-upgrade.conf` 并 `daemon-reload` + 重启；drop-in 必须**同时**放开 `dirname(probe_bin)`（暂存 tmp 同盘、`os.replace` 原子替换）与 `/var/lib/probe-helper/releases`（备份旧二进制），否则对应步骤 `EROFS`（DESIGN §14.4/§14.5）。**不得**放开整个 `/var/lib/probe-helper`（否则信任根 `updates/allowlist.json` 变成 helper 可写）；主单元文件不加写权限，默认部署不装 drop-in | 脚本 a1/a2 + `src/helper/deploy/probe-helper-upgrade.conf` |
| HA-29 | 信任根：`/var/lib/probe-helper/updates/allowlist.json` 必须是 `0600 root:root`，由 **root/运维**维护，**BFF 不写**该目录；本期只检查存在与权限（501 不下载、不读 allowlist、不比对 artifact 内容 sha256），启用升级时缺失/权限不符直接 FAIL，默认 501 时 SKIP/WARN | 脚本 a2 + `tests/test_version_upgrade.py`（`allowlist_path()` 与“本期零 `open`”） |
| HA-30 | 回传给 BFF 的 `stderr_tail` 与 `version` 的版本串**先按行脱敏、再截断**（`proc.redact_tail` / `proc.redact_first_line`）：截断不能发生在掩码之前——先 `tail_text` 会把某行从中间切开，行首的 `token`/`secret` 关键词随之消失，整行不再命中掩码规则，密钥就原样回传（DESIGN §6/§14.1）。关键词表覆盖凭证类：`token/secret/password/passwd/api_key/authorization/bearer/cookie/credential/session`（区分大小写不敏感，整行掩码） | `tests/test_actions.py`（截断切断场景 + 关键字表） |

### H. QA 收口（W29）

P1/P2/P3 的加固项：脚本“假通过”与本地临时目录/回滚完整性。审计类条目需要真机
（root/systemd）复跑；纯函数部分由 `--self-test` 在 CI 里守住。

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| HA-31 | `--apply-test` 的本地备份目录是**私有临时目录**：`mktemp -d` 建在已验证的根下（默认 `/var/tmp`，`VERIFY_BACKUP_ROOT` 的 realpath 必须落在 `/var/tmp|/tmp` 内、属主 root 或当前用户），建完校验 `0700`/属主/非符号链接，备份文件 realpath 仍在同一目录内。旧实现用固定名 `/var/tmp/probe-helper-accept`（1777 公共目录）且不校验属主——本地用户可以预先把它做成符号链接，让 root 把完整配置（可能含 token）写到任意位置 | 脚本 g + `--self-test`（`备份目录：符号链接负例被拒`） |
| HA-32 | `--restart-test` 只有 helper 回 `ok=true` 才 PASS：`HELPER_ALLOW_RESTART=0` 或 helper 报 `unsupported` 时脚本输出 SKIP（含原因），**不代跑** `systemctl restart probe.service`。旧实现在这两种情况下自己重启并 PASS，等于用“脚本能重启”冒充“helper 能在加固下重启” | 脚本 h + `--self-test`（`restart：...` 四条判定） |
| HA-33 | health 基地址从配置的 `api.host`/`api.port` 推导；`api` 段缺失/字段类型不对时**直接 FAIL**（SKIP 也不是“验过”），不再静默回退 `:8787`。`--api-url` 是唯一显式覆盖入口且必须形如 `http(s)://host[:port]`（含空白/引号/`$`/`&`/`|`/`;` 一律拒绝——URL 会进 curl 配置） | 脚本 h + `--self-test`（`api url：...`） |
| HA-34 | 默认必须有可执行的 helper：`--helper-bin`/默认路径不可执行 → FAIL（旧实现只是 warn 后跳过节 0，还会从 `PATH` 里回退找一个同名脚本）。`--skip-helper-check` 是唯一的降级入口，输出 SKIP 原因，且明确不能替代 HA-01/HA-05/HA-27 | 脚本 section `0` |
| HA-35 | 备份/回滚的完整性（P3）：`.revisions` 根与 `<sha256>` 子目录必须 `lstat` 为**真目录**（符号链接不算条目、根是符号链接直接 502，**`config.rollback` 也按名字再判一次**）；列表只跳过 `ENOENT`（`EACCES`/`EIO` → 502，不能把不可读的备份目录当成“没有历史”）；`config.rollback` 读到内容后校验 `sha256(content) == revision`，不符回 `502 upstream_failed` 并拒绝回滚；`_read_file` 先 `lstat` 再用 `O_NONBLOCK` 打开——FIFO 不会把单线程 helper 挂住；备份目录的 `fsync`（含 `os.open(dir)` 失败）在正式 replace **之前**失败是致命的（502 + 目标不动）；**新建 `.revisions`/`<sha256>` 目录项**也要在 replace 前 fsync 目录本身与父目录链；正式 replace 之后的目录 `fsync` 仍只告警（同上错误在 replace 之后只能降级为 warning） | `tests/test_config_store.py` + `tests/test_protocol.py` + `tests/test_actions.py` |

### I. QA 收口（W33）：`probe_bin` 的文件安全

helper 以 root 执行 `probe_bin`，只查 `-x` 会把“符号链接/硬链接指向别处”“组/其他可写”
的二进制放进生产。判据与实现见 DESIGN §8.1。

| 编号 | 验收标准 | 自动化 |
| --- | --- | --- |
| HA-36 | `probe_bin` 必须通过 **lstat** 判据：`S_ISREG`（符号链接/悬空链接/FIFO/目录/设备一律拒绝）、`st_nlink == 1`（拒硬链接）、`st_uid == 0`（root 所有）、`st_mode & 0o022 == 0`（组/其他不可写）、有可执行位且当前进程可执行。`probe-helper --check` 与真实启动共用这套判据（`settings.check_probe_binary`）；`verify-helper.sh` section `0b` 用 `stat -c '%f/%u/%h'` 独立再判一次（**`--skip-helper-check` 时也判**），并把部署里出现 `HELPER_PROBE_BIN_ALLOW_NONROOT=1`（env 文件或 systemd `Environment`）判成 FAIL——它只是 CI/开发机在**非 root 运行**时的放宽（root 运行时是空操作，生产无法借它执行别人拥有的二进制）。CI 的 `--check` 冒烟跑四条负例（非 root 属主 / 组可写 / symlink / hardlink） | `tests/test_probe_bin.py` + 脚本 `0b` + `helper.yml` `Config smoke` |

## 3. 预期输出（摘要）

只读验收成功时大致如下（顺序可变）：

```text
probe-helper 真机验收（T-38）
  socket   : /run/probe-helper.sock
  ...
== 0. helper 自检（--check） ==
[PASS] helper --check 退出 0
[PASS] socket 路径与脚本一致
[PASS] 动作清单包含全部 9 个动作
[PASS] config.apply 开关（HELPER_ALLOW_CONFIG_APPLY）=true
[PASS] restart 开关（HELPER_ALLOW_RESTART）=false
[PASS] upgrade 开关（HELPER_ALLOW_UPGRADE）=false
[PASS] upgrade.updates_dir=/var/lib/probe-helper/updates
...
== 0b. probe_bin 文件安全（lstat/属主/权限/链接数） ==
[PASS] probe_bin lstat：普通文件 0755 root:root nlink=1（/usr/local/bin/probe）
[PASS] 生产未开启 HELPER_PROBE_BIN_ALLOW_NONROOT（测试用放宽）
== a. systemd 单元与加固 ==
[PASS] unit probe-helper.service is-active=active
[PASS] systemd ProtectSystem=strict
[PASS] systemd CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER
[PASS] systemd ReadWritePaths=/xbits/etc /run（归一化后一致）
== a1. 升级 drop-in（ReadWritePaths 双路径） ==
[SKIP] 升级未启用（env-file=false systemd-env=false check=false）：不要求 drop-in
[PASS] 主单元文件未放开 /usr/local/bin /var/lib/probe-helper/releases（写权限只由 drop-in 追加）
[PASS] 主单元文件（/etc/systemd/system/probe-helper.service）没有放开 /var/lib/probe-helper 或其上级
== a2. 升级目录与信任根权限 ==
[SKIP] /var/lib/probe-helper 父目录 不存在：/var/lib/probe-helper（升级未启用，本期 501 不写盘；启用前必须创建）
[SKIP] releases 目录（升级备份） 不存在：/var/lib/probe-helper/releases（...）
[SKIP] updates 目录（artifact 落盘） 不存在：/var/lib/probe-helper/updates（...）
[SKIP] allowlist.json（内容 sha256 信任根） 不存在：/var/lib/probe-helper/updates/allowlist.json（...）
...
== c. SO_PEERCRED 鉴权 ==
[PASS] 以 probe-ui ping 成功（version=0.1.0）
[PASS] 以 nobody 连接被 socket 模式 0660 拒绝（DAC：EACCES/EPERM）
...
== 汇总 ==
PASS 32  FAIL 0  WARN 1  SKIP 5
```

未开 `--restart-test` 时 `restart_enabled=false` 与 `skip` 是预期；WARN 需按
§4 逐条确认。`--apply-test` / `--restart-test` 追加 section g / h。

## 4. 失败排查

### 4.1 socket 不存在 / 权限不对

```bash
systemctl status probe-helper.service --no-pager
journalctl -u probe-helper.service -n 50 --no-pager
ls -l /run/probe-helper.sock
stat -c '%a %U %G %F' /run/probe-helper.sock   # 期望 660 root probe-ui socket
```

- **socket 不存在**：helper 没起来。看 `journalctl` 第一条错误；常见是
  `HELPER_ALLOWED_UID/GID`、`HELPER_CONFIG_GROUP` 写了不存在的名字（`--check` 退出 2），
  或 `HELPER_SOCKET_PATH` 的父目录不存在。
- **权限不是 0660**：`server._bind()` 先 `umask 0177` 再 `chmod` + `chown`；出现 0600
  说明进程在 `chmod` 前失败（看 journal），或用 `--check` 确认 `socket.mode`。
- **属主/属组不对**：非 root 运行时 helper 只告警、不 chown（`server._chown_if_allowed`）。
  生产必须以 root 启动（`User=root`）。
- **socket 路径是普通文件**：helper 拒绝替换非 socket 路径（`refusing to replace
  non-socket path`），人工确认后删除。

### 4.2 未授权对端（为什么 `nobody` 常看到 EACCES 而不是 `peer_not_allowed`）

helper 有两道闸门：

1. **文件系统**：socket `0660 root:probe-ui`。不在 `probe-ui` 组的进程在
   `connect()` 就被内核拒绝（`EACCES`），根本到不了 SO_PEERCRED。
2. **SO_PEERCRED**：连接建立后按内核记录的 euid/egid 判定，允许 `probe-ui`
   （`HELPER_ALLOWED_UID/GID`）与 root（`HELPER_ALLOW_ROOT=1`）。

因此默认部署里 `nobody` 触发的是第 1 道闸门，脚本按“连接被拒”判 PASS。
要直接覆盖第 2 道闸门，在验收机用**独立 socket** 起一个临时 helper（不影响生产实例）：

```bash
SOCK=/run/probe-helper-accept.sock
env HELPER_SOCKET_PATH="$SOCK" HELPER_ALLOW_ROOT=0 \
    /opt/probe-helper/venv/bin/probe-helper &
helper_pid=$!
for _ in $(seq 1 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
printf '{"id":"peer","action":"ping"}\n' | python3 -c '
import socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
    conn.settimeout(5)
    conn.connect(sys.argv[1])
    conn.sendall(sys.stdin.buffer.read())
    print(conn.recv(4096).decode().strip())
' "$SOCK"
kill -TERM "$helper_pid"; wait "$helper_pid" || true
```

预期（拒绝发生在读帧之前，所以 `id=null`）：

```json
{"id":null,"ok":false,"result":null,"error":{"code":"peer_not_allowed","message":"peer credentials are not allowed"}}
```

> 临时实例与生产实例共用 `/run/probe-helper/{drafts,apply.lock}`；只做 `ping`
> 不会写配置。若不想共用，先停生产 helper 再测。

**脚本身份约定**：`verify-helper.sh` 以 root 运行，并用 root 身份发起
`config.validate*` / `config.revisions` / `config.apply` / `system.restart_probe`
（与 BFF 的 `HELPER_ALLOW_ROOT=1` 默认部署一致）。如果生产设了
`HELPER_ALLOW_ROOT=0`，脚本的 c 节会验证“root 被 peer_not_allowed 拒绝”，
但 d../h 节会 SKIP；此时请用 `probe-ui` 身份手动执行这些动作（或临时把
`HELPER_ALLOW_ROOT` 设为 1 完成验收后再改回）。

### 4.3 `probe --check-config` 被加固阻断（EPERM / 超时）

症状：`config.validate` 或 `config.validate_content` 返回
`error.code=upstream_failed`，message 含 `EPERM`、`Operation not permitted`、
`timed out`，或 `exit 2` 但 `stderr_tail` 为空。

```bash
systemctl show probe-helper.service -p MemoryDenyWriteExecute,SystemCallFilter,CapabilityBoundingSet,ReadWritePaths --no-pager
/usr/local/bin/probe --check-config /xbits/etc/probe.json; echo "exit=$?"
```

- 先在**加固之外**验证 probe 本身能跑（上一行命令）。若直接跑也失败，是配置/probe
  的问题，不是 seccomp。
- `MemoryDenyWriteExecute=yes` 会阻止 `PROT_WRITE|PROT_EXEC`；probe 是 C++，正常不需要
  JIT。若确认是它导致，先临时改 `no`，记录后再决定是否保留。
- `SystemCallFilter=@system-service` 是白名单。用 `journalctl -k | tail`、
  `ausearch` 或 `dmesg` 看被拒 syscall；临时放宽为 `SystemCallFilter=` 验证，
  再把缺的 syscall 补进过滤集合，**不要直接删掉加固**。
- `ReadWritePaths=/xbits/etc /run` 之外 helper 只能读；`probe --check-config` 读草稿
  （`/run/probe-helper/drafts`，0600 root）与配置，不需要额外写权限。
- `CapabilityBoundingSet` 只有 `CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER`：写
  `/xbits/etc` 够用；不要加 `CAP_SYS_ADMIN` 之类。

### 4.4 chown 属组不存在（`HELPER_CONFIG_GROUP`）

```bash
getent group probe || echo "组不存在"
grep HELPER_CONFIG_GROUP /etc/probe-helper/env
/opt/probe-helper/venv/bin/probe-helper --check; echo "exit=$?"   # 组名错 → exit 2
```

- 组名写错时 `--check` 直接退出 2（**故意**：不要等到 apply 时才发现 probe 读不到）。
- 修复：`groupadd probe` 或在 `/etc/probe-helper/env` 改成实际组名，然后
  `systemctl daemon-reload && systemctl restart probe-helper`。
- 已经存在的 `/xbits/etc/probe.json` 不会被启动流程重 chown；下一次
  `config.apply` 才会按 `0640 root:<group>` 重写。手动修复：

  ```bash
  chown root:probe /xbits/etc/probe.json
  chmod 640 /xbits/etc/probe.json
  ```

- 脚本 section b2 会分别检查配置文件（640 root:<group>）、`.revisions`（0700 root）、
  `drafts`（0700 root）。

### 4.5 restart 开关 / seccomp（`system.restart_probe`）

```bash
grep HELPER_ALLOW_RESTART /etc/probe-helper/env
ls -l /usr/bin/systemctl
systemctl cat probe-helper.service | grep -E 'RestrictAddressFamilies|SystemCallFilter|CapabilityBoundingSet'
journalctl -u probe-helper -n 50 --no-pager
```

- `error.code=unsupported`：`HELPER_ALLOW_RESTART` 不是 `1/true/yes/on`，或改动 env
  后没重启 helper。改完 `systemctl restart probe-helper` 再验。
- 脚本在这两种情况下**只给 SKIP**（不再代跑 `systemctl restart probe.service`）：
  HA-18/HA-19 必须由 helper 自己完成才算数。若你要的是“probe 重启本身”，那是
  运维动作，不是 helper 的验收项。
- `error.code=upstream_failed` 且 message 含 `EPERM`：`systemctl` 通过 systemd 的
  UNIX socket 提交作业，需要 `RestrictAddressFamilies=AF_UNIX`（单元已设置）与
  `@system-service` 允许相关 syscall；先临时放宽 `SystemCallFilter` 定位，再收窄。
- `HELPER_ALLOW_RESTART=1` 但 `/usr/bin/systemctl` 不存在 → `--check` 退出 2。
- `probe.service` 名字不是常量 `probe.service` 时 helper 固定重启该名字；改名需要
  改代码常量（不是部署参数）。

### 4.6 `helper --check` 退出 2

stderr 一行 `error: ...`，逐项对照：

| 消息关键词 | 处理 |
| --- | --- |
| `HELPER_SOCKET_PATH must be absolute` / `at most 100 bytes` | 改 env 文件；socket 路径 ≤100 字节 |
| `socket directory does not exist` | 部署先建 `/run` 或自定义父目录；`RuntimeDirectory` 只提供 `/run/probe-helper` |
| `unknown user/group` / `HELPER_CONFIG_GROUP` | 建用户/组或改 env |
| `probe binary not found` / `not executable` | 装 probe 或用 `HELPER_PROBE_BIN` 指向真实路径 |
| `probe binary must not be a symlink` / `must be a regular file` | `HELPER_PROBE_BIN` 必须指向**真文件**（不能是符号链接/FIFO/目录） |
| `probe binary must not be a hard link` | 去掉多余的硬链接（`st_nlink` 必须是 1）；二进制应由部署 `install` 落盘 |
| `probe binary must be owned by uid 0` | `chown root:root /usr/local/bin/probe`；CI/开发机才用 `HELPER_PROBE_BIN_ALLOW_NONROOT=1`（且只在非 root 运行时有效） |
| `probe binary must not be group/other writable` | `chmod 0755`（或 DESIGN §14.4 的 `0750`）：组/其他写位等于让本地用户改写 root 要执行的二进制 |
| `HELPER_ALLOW_RESTART=1 but /usr/bin/systemctl is not executable` | 装 systemd 工具链或关掉重启开关 |
| `max_frame_bytes` / `request_timeout_s` / `subprocess_timeout_s` | 取值范围见 DESIGN §9 |

### 4.7 health 检查失败（401 / 000 / 非 JSON）

- `401`：probe 开了 Bearer。用 `--token-file /path/to/token` 或导出 `PROBE_API_TOKEN`
  （脚本把 token 写进 0600 的 curl 配置，不出现在 argv）。token 必须与 probe 的
  `PROBE_API_TOKEN`（或配置 `api.token`）一致。
- `000`：连不上。确认 `probe.service` 已起来、`api.host=127.0.0.1`、
  `api.port` 与配置一致；`--api-url` 可显式覆盖（脚本会校验 URL 形状）。
- 报“无法从 `/xbits/etc/probe.json` 的 `api.host`/`api.port` 推导 probe 地址”：
  配置里没有完整的 `api.host` + `api.port`（或类型不对）。脚本**不会**替你猜 8787
  ——用 `--api-url http://127.0.0.1:<port>` 显式指定。
- 200 但 `status` 不是 `ok`：确认打的是 probe（不是反代/别的服务）。
- 重启后 probe 可能需要几秒；脚本轮询约 15s，仍失败时看
  `journalctl -u probe.service -n 50`。

### 4.8 `version` / `upgrade.probe`（T-41 骨架）

```bash
# helper --check 的版本/升级段（本期 probe_version 恒为 null：--check 不跑 probe）
/opt/probe-helper/venv/bin/probe-helper --check | jq '.versions, .upgrade, .unsupported_actions'
# 真实 probe 的版本输出：helper 的 version 动作跑的就是这一条
/usr/local/bin/probe --version; echo "exit=$?"
# 默认部署：主单元只写 /xbits/etc 与 /run，不装升级 drop-in
systemctl show probe-helper.service -p ReadWritePaths --no-pager
# 升级目录与信任根权限：父目录/releases/updates 都要 0700 root:root，allowlist 0600 root:root
ls -ld /var/lib/probe-helper /var/lib/probe-helper/releases /var/lib/probe-helper/updates 2>&1 || true
ls -l /var/lib/probe-helper/updates/allowlist.json 2>&1 || true
stat -c '%a %U %G %n' /var/lib/probe-helper{,/releases,/updates} /var/lib/probe-helper/updates/allowlist.json 2>&1 || true
# 启用升级（HELPER_ALLOW_UPGRADE=1）时必须看到 drop-in，且 ReadWritePaths 同时含
# probe 同目录与 /var/lib/probe-helper/releases
systemctl cat probe-helper.service | sed -n '/systemd\/system.*\.d/,/^$/p'
systemd-analyze security probe-helper.service | tail -n 5
# 脚本侧只看这几项（不需要 root；CI 也跑）
bash deploy/verify-helper.sh --self-test
```

- `versions.probe_version` 为空且 `probe_error.code=upstream_failed`：probe `--version`
  非 0 退出或没有输出（例如装了个不认 `--version` 的旧二进制）。`--check` 的
  `probe.bin` 只校验“存在 + 可执行”，不会跑它。
- `probe_error.code=upstream_timeout`：probe 在
  `min(HELPER_SUBPROCESS_TIMEOUT_S, 3s)`（默认 3s）内没有返回；这不影响 `version`
  动作本身成功，也保证 BFF 的 10s 读超时不会先到（否则前端只能看到 504）。
- `upgrade.probe → 501 unsupported` 是**本期预期**（DESIGN §14）：开关关闭时 message 是
  “upgrade.probe is disabled; set HELPER_ALLOW_UPGRADE=1”；开关打开时是
  “shape/size validated … content sha256/signature not verified … not implemented …
  nothing was written”——两种都不代表已经验签/验哈希。
- `path_not_allowed`：artifact 不在 `/var/lib/probe-helper/updates/`、末段是符号链接、
  **是硬链接（`st_nlink != 1`，第二个名字可能在 BFF 可写目录里）**、不是普通文件或
  不存在。`invalid_params`：`sha256` 不是 64 位小写 hex、`restart` 非布尔、文件为空
  或超过 64 MiB。
- 启用升级后报 `path_not_allowed` / 升级实现阶段报 `EROFS`：先查 drop-in。
  `HELPER_ALLOW_UPGRADE=1` 但**暂存** `open()` 得到 `EROFS` → drop-in 没装/没
  `daemon-reload`/没重启，或没放开 `dirname(HELPER_PROBE_BIN)`；**备份**旧二进制
  `EROFS` → 没放开 `/var/lib/probe-helper/releases`。两个路径必须在同一条
  `ReadWritePaths=` 里，且目录必须先存在（systemd 会因不存在的路径拒绝启动）。
  脚本 section `a1` 把每一项分开报；如果 drop-in 里写了整个 `/var/lib/probe-helper`，
  `a1` 会直接 FAIL（那会让 `updates/allowlist.json` 变成 helper 可写，信任根自我作废）。
  `systemd-analyze security` 的 writable-path 项会因 drop-in 变差，这是预期代价
  （DESIGN §14.5）。
- 信任根：`allowlist.json` 必须 `0600 root:root` 且由 root/运维维护；**BFF 不写**
  `updates/`。本期 501 不读它、不下载、不比对内容 sha256（DESIGN §14.5/§14.7）。
- **不要在验收机上为了“试试升级”而真的替换** `/usr/local/bin/probe`：本期没有任何
  替换路径；出现替换行为说明跑的不是本版本。

## 5. 破坏性测试（仅限一次性验收机）

`config.apply` 的写路径验收**不要在生产机执行**。脚本即使 apply 相同内容，
也会新增一条 revision 并重写文件（原子替换），仅用于一次性验收机。

脚本自动备份到 `/var/tmp/probe-helper-accept.<随机>/probe.json`（`mktemp -d`，0700，属主 root，非符号链接；路径会打印在输出里）
（0700 目录，`cp -a`）。手动等价操作：

```bash
install -d -m 700 /root/probe-helper-accept-backup
cp -a /xbits/etc/probe.json /root/probe-helper-accept-backup/probe.json
sha256sum /xbits/etc/probe.json
```

回滚（任选其一）：

```bash
# 1) 直接从本机备份恢复（保留属主/权限）
cp -a /root/probe-helper-accept-backup/probe.json /xbits/etc/probe.json
systemctl restart probe.service

# 2) 走 BFF（用 apply 前 config.revisions 的 active revision）
curl -fsS -X POST -b cookie.txt -H 'X-CSRF-Token: ...' \
    http://127.0.0.1:8080/api/ui/v1/config/revisions/<sha256>/rollback

# 3) 用 helper 的 config.rollback（脚本打印的 revision 即 apply 前 active）
```

注意：

- helper 的 apply 是“校验 → 备份旧内容 → 原子替换”；apply 失败（422/409）时目标文件
  保持旧内容，不会留下 tmp。
- `restart` 参数必须显式布尔；脚本固定传 `restart=false`，不触发重启。
- 备份按内容寻址：`/xbits/etc/.revisions/<sha256>/probe.json`，只保留最新 20 个，
  active revision 不会被裁掉。
- 本脚本的 apply 测试不会改变配置语义（内容字节相同），因此即使不恢复也不影响
  probe 行为；但为可审计性仍应保留备份。

## 6. CI 与真机边界（本 PR 实际执行范围）

| 检查 | 开发机 | CI（`helper.yml`） | 验收机（root/systemd） |
| --- | --- | --- | --- |
| `bash -n` + shellcheck | 仅静态检查 | ✅ `Verify script syntax` | — |
| 既有 helper 单测/质量门禁 | 不跑（本任务约束） | ✅ ruff/mypy/compileall/冒烟/pytest | — |
| `helper --check` 真实部署 | 不跑 | 用 stub 冒烟 | ✅ 脚本 0 |
| 真实 socket `0660 root:probe-ui` + chown | 不跑 | 只验证同 uid 下的 0660 | ✅ 脚本 a/b/b2 |
| `SO_PEERCRED` 未授权拒绝 | 不跑 | 注入 fake peer | ✅ 脚本 c / HA-11 |
| `probe --check-config` 在 seccomp 下 | 不跑 | stub probe | ✅ 脚本 e |
| `config.apply` 写真实 `/xbits/etc` | 不跑 | 临时目录注入 | ✅ 脚本 g（一次性机） |
| `systemctl restart probe.service` | 不跑 | 不跑 | ✅ 脚本 h（一次性机） |
| probe `/api/v1/health` | 不跑 | 不跑 | ✅ 脚本 h（一次性机） |
| `version` 动作（`probe --version`） | 不跑 | ✅ pytest（fake runner）+ socket 冒烟 | ✅ 脚本 j（真实 probe） |
| `upgrade.probe` 参数校验与 501 | 不跑 | ✅ pytest（临时目录，不写盘） | ✅ 脚本 j（开关关闭时 501） |
| 升级 drop-in / `ReadWritePaths` 双路径（probe 同目录 + `releases`） | 不跑 | ✅ `--self-test`（归一化/双路径/信任根边界） | ✅ 脚本 a/a1（`HELPER_ALLOW_UPGRADE=1` 时硬检查，helper 缺失也检查） |
| 父目录/`releases/`/`updates/` 0700 root:root 与 `allowlist.json` 0600 root:root | 不跑 | 不跑（需真实 root） | ✅ 脚本 a2（只检查，不下载/不读内容） |
| `probe_bin` 的 lstat 判据（单链接普通文件 / root 属主 / 组其他不可写） | 不跑 | ✅ pytest（构造 `stat` + 真实 symlink/hardlink/FIFO）+ `--check` 四条负例 | ✅ 脚本 `0b`（`stat -c`，`--skip-helper-check` 也判） |
| 真实替换 `/usr/local/bin/probe` | 不跑 | 不跑（未实现） | 不跑（未实现） |

说明：`.github/workflows/helper.yml` 只做脚本语法（`bash -n`）、纯函数自检
（`bash deploy/verify-helper.sh --self-test`）与既有质量门禁，**不执行**任何需要 root
的真实检查；真实条目由本文件 §2 E 节在验收机执行。

## 7. 结果记录

执行后把下表填进本文件（或附在 PR 评论）：

```text
日期：____-__-__
验收机：<hostname / OS / probe 版本>
helper commit：<sha>
命令：sudo deploy/verify-helper.sh [--apply-test --restart-test --yes]
结果：PASS __  FAIL __  WARN __  SKIP __
HA-04..HA-15：____
HA-16..HA-19（一次性机）：____（restart/health 必须是 helper 完成的；SKIP 要写明原因）
HA-20：____（journal 摘要）
HA-31..HA-35（QA 加固项）：____
HA-36（probe_bin lstat/属主/权限/链接数，脚本 0b）：____（stat：____；HELPER_PROBE_BIN_ALLOW_NONROOT 未设置 __）
劫持/放宽类自查：drop-in 是否有复位行 __；revisions 根是否符号链接 __
备份路径 / revision：____
异常与处理：____
验收人：____
```

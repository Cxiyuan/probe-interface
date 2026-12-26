"""环境变量配置：显式、可校验、默认值安全。

开关语义：

* ``HELPER_ALLOW_RESTART`` 默认 ``0``：重启动作实现了但**默认不开放**（apply 的
  ``restart=true`` 也依赖它）。
* ``HELPER_ALLOW_CONFIG_APPLY`` 默认 ``1``：写路径是 T-37 的主路径，默认开启；
  置 0 时 ``config.apply``/``config.rollback`` 都回 501（不写盘）。
* ``HELPER_ALLOW_UPGRADE`` 默认 ``0``：升级骨架（T-41）的开关；打开也只是走到
  “校验通过后 501”，真正的替换要等发布产物（DESIGN §14）。
* 白名单路径 ``/xbits/etc``、正式落点、``.revisions``、草稿目录、probe 单元名以及
  升级目录 ``/var/lib/probe-helper/{updates,releases}`` 都是常量，不接受环境变量
  覆盖：它们属于协议契约，不是部署参数。升级 artifact 只由 **root/运维** 落盘到
  ``updates/``（`0700 root:root`）；BFF 不写该目录（DESIGN §14.5）。

``--check`` 与真正启动走同一套 ``validate()``，避免“启动时才发现配错”。

``probe_bin`` 的校验是 **lstat 级**的（``check_probe_binary``）：必须是单链接普通文件、
属主 root、组/其他不可写。``HELPER_PROBE_BIN_ALLOW_NONROOT=1`` 是给 CI/开发机
（非 root 运行）用的放宽开关，它**只在 ``geteuid() != 0`` 时**追加当前 euid 为合法
属主：helper 以 root 运行时该开关是空操作，生产无法借此执行别人拥有的二进制。
"""

from __future__ import annotations

import os
import stat
from collections.abc import Collection, Mapping
from dataclasses import dataclass, replace
from typing import Final

from .peer import PeerLookupError, PeerPolicy, resolve_gid, resolve_uid
from .protocol import MAX_FRAME_BYTES

# 契约常量（不可通过 env 覆盖）。
CONFIG_DIR: Final = "/xbits/etc"
CONFIG_SUFFIX: Final = ".json"
# 唯一可写的正式落点：config.apply/rollback 只写这个文件，请求里没有 path 参数。
CONFIG_TARGET: Final = "/xbits/etc/probe.json"
# 备份目录：按内容寻址，<sha256>/probe.json；不开放 env 覆盖。
REVISIONS_DIR: Final = "/xbits/etc/.revisions"
# 草稿与 apply 锁同在 RuntimeDirectory 下（systemd 保证 /run/probe-helper 存在）。
DRAFTS_DIR: Final = "/run/probe-helper/drafts"
APPLY_LOCK_PATH: Final = "/run/probe-helper/apply.lock"
PROBE_UNIT: Final = "probe.service"
SYSTEMCTL_BIN: Final = "/usr/bin/systemctl"
# 升级骨架（T-41）：artifact 只能来自固定目录（发布产物由 root/运维预先落盘，
# helper 不下载、BFF 不写该目录）；内容 sha256 的判据是 root-owned
# ``updates/allowlist.json``（0600），见 upgrade.py / DESIGN §14.5。旧二进制备份
# 目录与大小上限同理，都是协议常量，不接受 env 覆盖。
UPGRADE_STATE_DIR: Final = "/var/lib/probe-helper"
UPDATES_DIR: Final = "/var/lib/probe-helper/updates"
RELEASES_DIR: Final = "/var/lib/probe-helper/releases"
MAX_ARTIFACT_BYTES: Final = 64 * 1024 * 1024
MAX_ARTIFACT_PATH_CHARS: Final = 4096

# 默认值。
SOCKET_PATH_DEFAULT: Final = "/run/probe-helper.sock"
SOCKET_MODE_DEFAULT: Final = 0o660
SOCKET_DIR_MODE_DEFAULT: Final = 0o755
SOCKET_PATH_MAX: Final = 100  # sun_path 是 108 字节，留余量
PROBE_BIN_DEFAULT: Final = "/usr/local/bin/probe"
# probe_bin 的安全判据（QA S3）：属主必须是 root、单链接、组/其他不可写。
# CI/开发机用自己 uid 建替身二进制，才有 ``HELPER_PROBE_BIN_ALLOW_NONROOT=1``；
# 它只在非 root 运行时生效（见 ``probe_bin_allowed_owner_uids``）。
PROBE_BIN_OWNER_UID: Final = 0
PROBE_BIN_ALLOW_NONROOT_ENV: Final = "HELPER_PROBE_BIN_ALLOW_NONROOT"
# 组/其他写位：出现了就说明“别人能改写 root 将要执行的二进制”。
PROBE_BIN_FORBIDDEN_MODE_BITS: Final = 0o022
ALLOWED_USER_DEFAULT: Final = "probe-ui"
# 配置文件的属组默认 ``probe``：0640 root:probe 让 probe 进程读得到、其它人读不到。
CONFIG_GROUP_DEFAULT: Final = "probe"
MAX_FRAME_MIN: Final = 1024
MAX_FRAME_MAX: Final = 1024 * 1024
LOG_LEVELS: Final = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})

_TRUE_VALUES: Final = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES: Final = frozenset({"0", "false", "no", "off", ""})


class ConfigError(ValueError):
    """配置不可用：``--check`` 退出 2，启动时直接拒绝起来。"""


def _parse_bool(raw: str, *, name: str) -> bool:
    text = raw.strip().lower()
    if text in _TRUE_VALUES:
        return True
    if text in _FALSE_VALUES:
        return False
    raise ConfigError(f"{name} must be one of 0/1/true/false, got {raw!r}")


def _parse_int(raw: str, *, name: str, minimum: int, maximum: int) -> int:
    try:
        value = int(raw.strip(), 10)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be within [{minimum}, {maximum}], got {value}")
    return value


def _parse_float(raw: str, *, name: str, minimum: float, maximum: float) -> float:
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be within [{minimum}, {maximum}], got {value}")
    return value


def probe_bin_allowed_owner_uids(
    *, allow_nonroot: bool, euid: int | None = None
) -> frozenset[int]:
    """probe 二进制允许的属主 uid 集合：生产只有 root（``{0}``）。

    ``allow_nonroot``（``HELPER_PROBE_BIN_ALLOW_NONROOT=1``）只服务于 CI/开发机：
    runner 用自己 uid 建的替身二进制要能让 ``--check`` 跑起来。它**只在非 root
    运行时**把当前 euid 追加进白名单，因此以 root 运行的 helper 永远只接受
    root 拥有的 probe 二进制——即使 env 文件被写进这一行，生产也放宽不了。
    """

    current = os.geteuid() if euid is None else euid
    allowed = {PROBE_BIN_OWNER_UID}
    if allow_nonroot and current != PROBE_BIN_OWNER_UID:
        allowed.add(current)
    return frozenset(allowed)


def check_probe_binary_stat(
    path: str,
    *,
    mode: int,
    uid: int,
    nlink: int,
    allowed_owner_uids: Collection[int] = (PROBE_BIN_OWNER_UID,),
) -> None:
    """纯判定 probe 二进制：只读 ``lstat`` 的 ``st_mode``/``st_uid``/``st_nlink``。

    判据（DESIGN §8，QA S3）：

    * 必须是**普通文件**：符号链接/FIFO/目录/设备一律拒绝。用的是 ``lstat``，
      符号链接不会跟到目标——“校验的字节”与“执行的字节”不允许是两回事；
    * ``st_nlink == 1``：硬链接的第二个名字可能在别处（BFF 可写的目录），
      同 inode 的内容会被 root 之外的进程改写；
    * 属主在 ``allowed_owner_uids`` 里（生产恒为 root，见
      :func:`probe_bin_allowed_owner_uids`）；
    * 不允许组/其他写（``st_mode & 0o022 == 0``）：否则同组用户/任何本地用户
      都能改写 root 将要执行的二进制；
    * 至少有可执行位（``st_mode & 0o111``）；能否真正执行由
      :func:`check_probe_binary` 再用 ``os.access(X_OK)`` 补一层。
    """

    # 文件类型与权限位都在 st_mode 里；先取 S_IMODE，后面只看权限位。
    perms = stat.S_IMODE(mode)
    if stat.S_ISLNK(mode):
        raise ConfigError(f"probe binary must not be a symlink: {path!r}")
    if not stat.S_ISREG(mode):
        raise ConfigError(
            f"probe binary must be a regular file (got mode {perms:04o}, "
            f"type={stat.S_IFMT(mode):#o}): {path!r}"
        )
    if nlink != 1:
        raise ConfigError(
            f"probe binary must not be a hard link (st_nlink={nlink}): {path!r}"
        )
    if (perms & 0o111) == 0:
        raise ConfigError(f"probe binary is not executable (mode {perms:04o}): {path!r}")
    if uid not in allowed_owner_uids:
        owners = "/".join(str(allowed) for allowed in sorted(allowed_owner_uids))
        raise ConfigError(
            f"probe binary must be owned by uid {owners}, got uid={uid}: {path!r}"
        )
    if perms & PROBE_BIN_FORBIDDEN_MODE_BITS:
        raise ConfigError(
            f"probe binary must not be group/other writable (mode {perms:04o}, "
            f"forbidden 0o{PROBE_BIN_FORBIDDEN_MODE_BITS:03o}): {path!r}"
        )


def check_probe_binary(
    path: str,
    *,
    allowed_owner_uids: Collection[int] = (PROBE_BIN_OWNER_UID,),
) -> os.stat_result:
    """``lstat`` + :func:`check_probe_binary_stat`，返回 ``lstat`` 结果。

    ``lstat`` 失败一律当“不存在/不可达”：dangling symlink 也走这里，错误文案不泄露
    目标是否存在。执行性另用 ``os.access(X_OK)`` 确认（与旧行为一致；以 root
    运行时它等价于“任意可执行位”）。
    """

    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        raise ConfigError(f"probe binary not found: {path!r}") from None
    except OSError as exc:
        raise ConfigError(f"probe binary is not accessible: {path!r} ({exc})") from exc
    check_probe_binary_stat(
        path,
        mode=info.st_mode,
        uid=info.st_uid,
        nlink=info.st_nlink,
        allowed_owner_uids=allowed_owner_uids,
    )
    if not os.access(path, os.X_OK):
        # 非 root 运行（CI/开发机）时可能因属组/其他位缺失而不可执行：仍然拒绝。
        raise ConfigError(f"probe binary is not executable: {path!r}")
    return info


@dataclass(frozen=True)
class Settings:
    socket_path: str = SOCKET_PATH_DEFAULT
    socket_mode: int = SOCKET_MODE_DEFAULT
    socket_dir_mode: int = SOCKET_DIR_MODE_DEFAULT
    allowed_uid_spec: str = ALLOWED_USER_DEFAULT
    allowed_gid_spec: str = ALLOWED_USER_DEFAULT
    allow_root: bool = True
    probe_bin: str = PROBE_BIN_DEFAULT
    # 测试用放宽：只在非 root 运行时允许“当前 euid 拥有”的 probe_bin（见模块 docstring）。
    probe_bin_allow_nonroot: bool = False
    config_dir: str = CONFIG_DIR
    config_group: str = CONFIG_GROUP_DEFAULT
    allow_config_apply: bool = True
    allow_restart: bool = False
    allow_upgrade: bool = False
    max_frame_bytes: int = MAX_FRAME_BYTES
    request_timeout_s: float = 5.0
    subprocess_timeout_s: float = 10.0
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        source = os.environ if env is None else env
        defaults = cls()
        allow_restart = defaults.allow_restart
        if "HELPER_ALLOW_RESTART" in source:
            allow_restart = _parse_bool(source["HELPER_ALLOW_RESTART"], name="HELPER_ALLOW_RESTART")
        allow_config_apply = defaults.allow_config_apply
        if "HELPER_ALLOW_CONFIG_APPLY" in source:
            allow_config_apply = _parse_bool(
                source["HELPER_ALLOW_CONFIG_APPLY"], name="HELPER_ALLOW_CONFIG_APPLY"
            )
        allow_upgrade = defaults.allow_upgrade
        if "HELPER_ALLOW_UPGRADE" in source:
            allow_upgrade = _parse_bool(
                source["HELPER_ALLOW_UPGRADE"], name="HELPER_ALLOW_UPGRADE"
            )
        allow_nonroot_probe_bin = defaults.probe_bin_allow_nonroot
        if PROBE_BIN_ALLOW_NONROOT_ENV in source:
            allow_nonroot_probe_bin = _parse_bool(
                source[PROBE_BIN_ALLOW_NONROOT_ENV], name=PROBE_BIN_ALLOW_NONROOT_ENV
            )
        max_frame = defaults.max_frame_bytes
        if "HELPER_MAX_FRAME_BYTES" in source:
            max_frame = _parse_int(
                source["HELPER_MAX_FRAME_BYTES"],
                name="HELPER_MAX_FRAME_BYTES",
                minimum=MAX_FRAME_MIN,
                maximum=MAX_FRAME_MAX,
            )
        request_timeout = defaults.request_timeout_s
        if "HELPER_REQUEST_TIMEOUT_S" in source:
            request_timeout = _parse_float(
                source["HELPER_REQUEST_TIMEOUT_S"],
                name="HELPER_REQUEST_TIMEOUT_S",
                minimum=0.5,
                maximum=60.0,
            )
        subprocess_timeout = defaults.subprocess_timeout_s
        if "HELPER_SUBPROCESS_TIMEOUT_S" in source:
            subprocess_timeout = _parse_float(
                source["HELPER_SUBPROCESS_TIMEOUT_S"],
                name="HELPER_SUBPROCESS_TIMEOUT_S",
                minimum=1.0,
                maximum=120.0,
            )
        return cls(
            socket_path=source.get("HELPER_SOCKET_PATH", defaults.socket_path),
            allowed_uid_spec=source.get("HELPER_ALLOWED_UID", defaults.allowed_uid_spec),
            allowed_gid_spec=source.get("HELPER_ALLOWED_GID", defaults.allowed_gid_spec),
            allow_root=_parse_bool(
                source.get("HELPER_ALLOW_ROOT", "1"), name="HELPER_ALLOW_ROOT"
            ),
            probe_bin=source.get("HELPER_PROBE_BIN", defaults.probe_bin),
            probe_bin_allow_nonroot=allow_nonroot_probe_bin,
            config_group=source.get("HELPER_CONFIG_GROUP", defaults.config_group),
            allow_config_apply=allow_config_apply,
            allow_restart=allow_restart,
            allow_upgrade=allow_upgrade,
            max_frame_bytes=max_frame,
            request_timeout_s=request_timeout,
            subprocess_timeout_s=subprocess_timeout,
            log_level=source.get("HELPER_LOG_LEVEL", defaults.log_level).strip().upper(),
        )

    def with_overrides(
        self, *, socket_path: str | None = None, log_level: str | None = None
    ) -> Settings:
        if socket_path is None and log_level is None:
            return self
        return replace(
            self,
            socket_path=self.socket_path if socket_path is None else socket_path,
            log_level=self.log_level if log_level is None else log_level.strip().upper(),
        )

    def peer_policy(self) -> PeerPolicy:
        try:
            uid = resolve_uid(self.allowed_uid_spec)
            gid = resolve_gid(self.allowed_gid_spec)
        except PeerLookupError as exc:
            raise ConfigError(str(exc)) from exc
        return PeerPolicy(allowed_uid=uid, allowed_gid=gid, allow_root=self.allow_root)

    def config_gid(self) -> int:
        """解析 ``HELPER_CONFIG_GROUP``；组名打错时 ``--check`` 就失败。"""

        try:
            return resolve_gid(self.config_group)
        except PeerLookupError as exc:
            raise ConfigError(f"HELPER_CONFIG_GROUP: {exc}") from exc

    def probe_bin_owner_uids(self) -> frozenset[int]:
        """probe 二进制允许的属主 uid 集合（生产恒为 ``{0}``）。"""

        return probe_bin_allowed_owner_uids(allow_nonroot=self.probe_bin_allow_nonroot)

    def validate(self) -> None:
        """结构性校验 + 依赖可执行性校验。不创建任何文件。"""

        if not os.path.isabs(self.socket_path):
            raise ConfigError(f"HELPER_SOCKET_PATH must be absolute, got {self.socket_path!r}")
        if len(self.socket_path.encode("utf-8")) > SOCKET_PATH_MAX:
            raise ConfigError(
                f"HELPER_SOCKET_PATH must be at most {SOCKET_PATH_MAX} bytes "
                f"(AF_UNIX sun_path limit), got {self.socket_path!r}"
            )
        if self.socket_path.endswith("/"):
            raise ConfigError(f"HELPER_SOCKET_PATH must not end with '/', got {self.socket_path!r}")
        socket_dir = os.path.dirname(self.socket_path) or "/"
        if not os.path.isdir(socket_dir):
            raise ConfigError(f"socket directory does not exist: {socket_dir!r}")
        if not 0 <= self.socket_mode <= 0o777:
            raise ConfigError(f"socket_mode out of range: {self.socket_mode:o}")
        if not os.path.isabs(self.config_dir):
            raise ConfigError(f"config directory must be absolute, got {self.config_dir!r}")
        if self.config_dir != CONFIG_DIR:
            raise ConfigError(
                f"config directory is a protocol constant ({CONFIG_DIR}), "
                f"got {self.config_dir!r}"
            )
        if not os.path.isabs(self.probe_bin):
            raise ConfigError(f"HELPER_PROBE_BIN must be absolute, got {self.probe_bin!r}")
        # lstat 级校验：普通文件 + 单链接 + root 所有 + 组/其他不可写（DESIGN §8）。
        check_probe_binary(self.probe_bin, allowed_owner_uids=self.probe_bin_owner_uids())
        if self.allow_restart and not os.access(SYSTEMCTL_BIN, os.X_OK):
            raise ConfigError(f"HELPER_ALLOW_RESTART=1 but {SYSTEMCTL_BIN} is not executable")
        if self.log_level not in LOG_LEVELS:
            raise ConfigError(
                f"HELPER_LOG_LEVEL must be one of {sorted(LOG_LEVELS)}, got {self.log_level!r}"
            )
        if not MAX_FRAME_MIN <= self.max_frame_bytes <= MAX_FRAME_MAX:
            raise ConfigError(
                f"max_frame_bytes must be within [{MAX_FRAME_MIN}, {MAX_FRAME_MAX}], "
                f"got {self.max_frame_bytes}"
            )
        if not 0.5 <= self.request_timeout_s <= 60.0:
            raise ConfigError(f"request_timeout_s out of range: {self.request_timeout_s}")
        if not 1.0 <= self.subprocess_timeout_s <= 120.0:
            raise ConfigError(f"subprocess_timeout_s out of range: {self.subprocess_timeout_s}")
        # 配置写路径的属组必须能解析：名字打错时宁可在 --check 就失败，也不要等到
        # 真正 apply 时才发现写出的文件 probe 读不到。
        self.config_gid()
        # uid/gid 必须能解析：配错名字时宁可在启动/--check 阶段就失败。
        self.peer_policy()
        # ``HELPER_ALLOW_UPGRADE`` 只做布尔解析（上面 from_env），不校验
        # ``UPDATES_DIR`` 是否存在：升级目录由部署创建，本期 upgrade.probe 不写盘、
        # ``--check`` 也不得创建或要求任何目录（DESIGN §8/§14）。


__all__ = [
    "APPLY_LOCK_PATH",
    "CONFIG_DIR",
    "CONFIG_GROUP_DEFAULT",
    "CONFIG_SUFFIX",
    "CONFIG_TARGET",
    "DRAFTS_DIR",
    "MAX_ARTIFACT_BYTES",
    "MAX_ARTIFACT_PATH_CHARS",
    "PROBE_BIN_ALLOW_NONROOT_ENV",
    "PROBE_BIN_DEFAULT",
    "PROBE_BIN_FORBIDDEN_MODE_BITS",
    "PROBE_BIN_OWNER_UID",
    "PROBE_UNIT",
    "RELEASES_DIR",
    "REVISIONS_DIR",
    "SOCKET_PATH_DEFAULT",
    "SYSTEMCTL_BIN",
    "UPDATES_DIR",
    "UPGRADE_STATE_DIR",
    "ConfigError",
    "Settings",
    "check_probe_binary",
    "check_probe_binary_stat",
    "probe_bin_allowed_owner_uids",
]

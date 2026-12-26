"""配置写路径：草稿校验、原子 apply、revision 备份/列表/回滚。

纪律（改这里之前先读 DESIGN §7）：

* 正式落点只有 ``config_target`` 一个；请求里**没有** path 参数，越界无处可传。
  构造参数里的路径只给测试用，生产由 ``settings`` 的常量注入。
* 临时文件一律 ``O_CREAT|O_EXCL|O_NOFOLLOW``、0600、带随机后缀，``os.replace``
  才改名；失败路径必须让“目标仍是旧内容”且不留 tmp。
* 校验一律交给 ``probe --check-config``，helper 不复刻配置语义（防漂移）。
* 备份按内容寻址：``.revisions/<sha256>/probe.json``，只保留最新 20 个；
  ``.revisions`` 与 ``<sha256>`` 都必须是**真目录**（``lstat`` 校验，符号链接一律
  502；回滚按名字定位，因此回滚自己也要再判一次），回滚读到的字节必须与目录名
  （内容哈希）一致，否则 502。列表只跳过“真的不在了”（ENOENT）的条目；EIO/EACCES
  这类真故障必须 502，不能把不可读的备份目录静默当成“没有历史”。
* 任何一步失败都不动正式文件：先校验、再备份、最后 replace。
* 一旦成功 **replace**，后续就没有“能失败的动作”：目录 fsync 与裁剪备份都是
  best-effort，失败只能记日志。配置已经落盘，此时抛 502 会让 BFF 把“写成功”
  当成“没写成功”（QA S1）。
* 但**备份**的目录 fsync 是 replace **之前**的事，必须 fatal：备份目录项没落盘就
  去替换正式文件，一旦掉电会同时失去旧内容与回滚点（QA P3）。这条也包含
  “**新建** ``.revisions``/``<sha256>`` 目录项”这一步：新目录要先 fsync 自己与父
  目录（``os.open`` 打不开也算失败），确认目录项落盘后才允许 replace。
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import logging
import os
import secrets
import stat
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any, Final

from .errors import (
    ApplyBusyError,
    ConfigInvalidError,
    InvalidContentError,
    InvalidParamsError,
    RevisionConflictError,
    UpstreamFailedError,
)
from .proc import Runner, execute, redact_tail, run_command, subprocess_env
from .protocol import MAX_FRAME_BYTES
from .settings import APPLY_LOCK_PATH, CONFIG_TARGET, DRAFTS_DIR, REVISIONS_DIR

LOG = logging.getLogger("probe_helper")

# 单个草稿/配置正文的硬上限；有效上限还要受帧上限约束（见
# ``effective_max_content_bytes``），否则这个数字只是不可达的装饰。
MAX_CONTENT_BYTES: Final = 1024 * 1024
# 帧里除正文外的固定开销：id/action/params 键、expected_revision、restart 与换行。
FRAME_ENVELOPE_BYTES: Final = 1024
# JSON 字符串最坏情况转义：一个控制字符（1 字节 UTF-8）→ ``\u00XX``（6 字节）。
# 保留的备份个数（只数 sha256 目录名，其它条目一律忽略）。
KEEP_REVISIONS: Final = 20
# apply 锁的等待预算：默认比子进程硬上限（10s）多 5s，正常排队应当等到前一个
# apply 做完，而不是必然 409；真等不到才回 409 apply_busy 让 BFF 稍后重试。
LOCK_TIMEOUT_S: Final = 15.0
REVISION_HEX_LEN: Final = 64
REVISION_FILE: Final = "probe.json"
_REVISION_HEX_CHARS: Final = frozenset("0123456789abcdef")
_BACKUP_FILE_MODE: Final = 0o600
_TARGET_FILE_MODE: Final = 0o640
_DIR_MODE: Final = 0o700
_LOCK_POLL_S: Final = 0.05
_CHECK_OK_EXIT_CODES: Final = frozenset({0, 2})
_READ_CHUNK: Final = 65536
# 409/422 的 message 里最多带这么多 stderr 尾部，避免把整段日志塞进帧。
_STDERR_IN_MESSAGE: Final = 1024


def is_revision(value: object) -> bool:
    """revision 只接受 64 位小写 hex（sha256）；大小写不敏感一律拒绝。"""

    return (
        isinstance(value, str)
        and len(value) == REVISION_HEX_LEN
        and all(char in _REVISION_HEX_CHARS for char in value)
    )


def sha256_hex(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def effective_max_content_bytes(max_frame_bytes: int) -> int:
    """把帧上限换算成正文上限（按 UTF-8 字节）。

    ``FRAME_ENVELOPE_BYTES`` 留给 id/action/params 键与 expected_revision。
    正文是 JSON 文本，缩进/换行只会产生 ``\\n`` 这类 2 字节转义；这里再按
    帧余量的 7/8 估算，给正常转义留出空间。极端“全是控制字符”的正文仍可能
    被协议层按 ``frame_too_large``(413) 拒绝，这是有意保留的第二道闸门。
    默认 64 KiB 帧 → 56448 字节。
    """

    usable = max_frame_bytes - FRAME_ENVELOPE_BYTES
    # 再留 1/8 给缩进/换行/引号等正常 JSON 转义；极端转义仍由协议层 413 兜底。
    return max(1, min(MAX_CONTENT_BYTES, usable * 7 // 8))


def utc_timestamp(timestamp: float) -> str:
    """秒级 UTC ISO8601（``created_at`` 只用于排序/展示，不带本地时区）。"""

    return datetime.fromtimestamp(timestamp, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def invalid_config_message(exit_code: int, stderr_tail: str) -> str:
    detail = stderr_tail[-_STDERR_IN_MESSAGE:] if stderr_tail else "(no stderr)"
    return (
        f"probe --check-config rejected the new content (exit {exit_code}): {detail}"
    )


class ConfigStore:
    """配置文件的唯一写入者；线程/进程安全靠 ``flock``，不靠内存状态。"""

    def __init__(
        self,
        *,
        probe_bin: str,
        config_target: str = CONFIG_TARGET,
        revisions_dir: str = REVISIONS_DIR,
        drafts_dir: str = DRAFTS_DIR,
        lock_path: str = APPLY_LOCK_PATH,
        config_uid: int = 0,
        config_gid: int | None = None,
        subprocess_timeout_s: float = 10.0,
        lock_timeout_s: float = LOCK_TIMEOUT_S,
        # 默认值直接从默认帧上限推导：1 MiB 的硬顶在一帧里根本装不下。
        max_content_bytes: int = effective_max_content_bytes(MAX_FRAME_BYTES),
        keep_revisions: int = KEEP_REVISIONS,
        runner: Runner | None = None,
        mono: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._probe_bin = probe_bin
        self._config_target = config_target
        self._revisions_dir = revisions_dir
        self._drafts_dir = drafts_dir
        self._lock_path = lock_path
        self._config_uid = config_uid
        self._config_gid = config_gid
        self._timeout_s = subprocess_timeout_s
        self._lock_timeout_s = lock_timeout_s
        self._max_content_bytes = max_content_bytes
        self._keep_revisions = keep_revisions
        self._runner: Runner = run_command if runner is None else runner
        self._mono = mono
        self._sleeper = sleeper

    # ---- 启动期（``--check`` 不调用） ------------------------------------

    def ensure_runtime_dirs(self) -> None:
        """创建 ``/run/probe-helper``（0700）暂存目录；失败由调用方决定是否致命。"""

        self._ensure_dir(self._drafts_dir)
        self._ensure_dir(os.path.dirname(self._lock_path) or "/")

    # ---- 动作实现 -------------------------------------------------------

    def validate_content(self, content: object) -> dict[str, Any]:
        """``config.validate_content``：写草稿 → ``probe --check-config`` → 删草稿。"""

        return self._check_draft(self._encode_content(content))

    def apply(self, content: object, *, expected_revision: object = None) -> dict[str, Any]:
        """``config.apply``：校验通过才落盘，落盘前先备份旧内容。"""

        return self._apply_bytes(
            self._encode_content(content),
            self._optional_revision(expected_revision),
        )

    def _apply_bytes(self, raw: bytes, expected: str | None) -> dict[str, Any]:
        """写路径本体：rollback 把备份字节直接交到这里，不重新编码/不再限长。"""

        with self._apply_lock():
            # ``/xbits/etc`` 是部署提供的：目录缺失时用 0700 建出来会让非 root 的
            # probe 无法遍历，所以这里直接 502，绝不自动创建。
            self._require_dir(os.path.dirname(self._config_target) or "/")
            current = self._read_file(self._config_target)
            current_revision = "" if current is None else sha256_hex(current)
            if expected is not None and expected != current_revision:
                raise RevisionConflictError(
                    "expected revision "
                    f"{expected} does not match the current revision "
                    f"{current_revision or '(none)'}"
                )
            check = self._check_draft(raw)
            if not check["valid"]:
                exit_code = int(check["exit_code"])
                stderr_tail = str(check["stderr_tail"])
                raise ConfigInvalidError(
                    invalid_config_message(exit_code, stderr_tail),
                    stderr_tail=stderr_tail,
                    exit_code=exit_code,
                )
            backup: str | None = None
            backup_is_new = False
            if current is not None:
                backup, backup_is_new = self._record_revision(current_revision, current)
            try:
                self._install(raw)
            except BaseException:
                if backup_is_new and backup is not None:
                    self._discard_revision_file(backup)
                raise
            # replace 已经成功（目标就是 NEW）：裁剪只是维护动作，绝不能改写结果。
            self._prune_revisions_best_effort(sha256_hex(raw))
        result: dict[str, Any] = {
            "path": self._config_target,
            "revision": sha256_hex(raw),
            "previous_revision": current_revision,
            "backup": backup,
            "restarted": False,
        }
        LOG.info(
            "config applied target=%s revision=%s previous=%s backup=%s",
            self._config_target,
            result["revision"],
            current_revision or "(none)",
            backup or "(none)",
        )
        return result

    def revisions(self) -> dict[str, Any]:
        """``config.revisions``：按 created_at 倒序，不返回任何内容。

        与 apply 共用同一把锁：否则列表与 active 可能来自两个不同时刻（apply 在
        备份与 replace 之间被读到，就会看到“新备份 + 旧 active”的不一致快照）。
        """

        with self._apply_lock():
            current = self._read_file(self._config_target)
            active = "" if current is None else sha256_hex(current)
            return {"revisions": self._list_revisions(), "active": active}

    def rollback(self, revision: object) -> dict[str, Any]:
        """``config.rollback``：把备份内容当新内容 apply 一次（产生新 revision 记录）。"""

        name = self._required_revision(revision)
        backup = os.path.join(self._revisions_dir, name, REVISION_FILE)
        self._require_revisions_root()
        # 列表会跳过符号链接条目，但回滚是**直接按名字**定位的：少了这一步，一个
        # 指向 BFF 可写目录的 ``<sha256>`` 符号链接就能把攻击者选定的内容当成
        # “历史版本”写进正式落点（QA S3）。
        self._require_revision_dir(name)
        content = self._read_file(backup)
        if content is None:
            raise InvalidParamsError(
                f"unknown revision {name}: no backup under {self._revisions_dir}"
            )
        # 内容寻址：备份文件名就是内容哈希。字节对不上名字说明备份被改写/损坏
        # （.revisions 是 0700 root，只有 helper 与 root 能写），宁可 502 也不把
        # 一个“不是它声称的版本”的配置写进正式落点（QA P3）。
        actual = sha256_hex(content)
        if actual != name:
            LOG.error(
                "revision %s content hashes to %s; refusing to roll back", name, actual
            )
            raise UpstreamFailedError(
                f"revision {name} does not match its content hash ({actual}): "
                "the backup was modified or corrupted, refusing to roll back"
            )
        result = self._apply_bytes(content, None)
        result["rolled_back_from"] = name
        LOG.info(
            "config rolled back from=%s revision=%s previous=%s",
            name,
            result["revision"],
            result["previous_revision"] or "(none)",
        )
        return result

    # ---- 草稿校验 -------------------------------------------------------

    def _encode_content(self, content: object) -> bytes:
        if not isinstance(content, str):
            raise InvalidParamsError("content must be a string")
        try:
            raw = content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise InvalidContentError("content must be valid UTF-8 text") from exc
        if not raw:
            raise InvalidContentError("content must not be empty")
        if len(raw) > self._max_content_bytes:
            raise InvalidContentError(
                f"content must be at most {self._max_content_bytes} bytes, got {len(raw)}"
            )
        return raw

    def _check_draft(self, raw: bytes) -> dict[str, Any]:
        draft = self._write_draft(raw)
        try:
            completed = execute(
                self._runner,
                [self._probe_bin, "--check-config", draft],
                timeout=self._timeout_s,
                env=subprocess_env(),
            )
            exit_code = completed.returncode
            # 回传前按行掩码疑似密钥：probe 的报错经常把值原样打出来。
            stderr_tail = redact_tail(completed.stderr or b"")
            if exit_code not in _CHECK_OK_EXIT_CODES:
                raise UpstreamFailedError(
                    f"probe --check-config exited with {exit_code}: {stderr_tail[-512:]}"
                )
            return {
                "valid": exit_code == 0,
                "exit_code": exit_code,
                "stderr_tail": stderr_tail,
            }
        finally:
            # 无论校验成败都不留草稿：草稿里是完整配置正文。
            with contextlib.suppress(OSError):
                os.unlink(draft)

    def _write_draft(self, raw: bytes) -> str:
        self._ensure_dir(self._drafts_dir)
        name = f"draft-{os.getpid()}-{secrets.token_hex(8)}.json"
        path = os.path.join(self._drafts_dir, name)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(path, flags, _BACKUP_FILE_MODE)
        except OSError as exc:
            raise UpstreamFailedError(
                f"cannot create draft under {self._drafts_dir}: {exc.strerror or exc}"
            ) from exc
        written = False
        try:
            self._write_all(fd, raw)
            os.fchmod(fd, _BACKUP_FILE_MODE)
            os.fsync(fd)
            written = True
        except OSError as exc:
            raise UpstreamFailedError(
                f"cannot write draft {path}: {exc.strerror or exc}"
            ) from exc
        finally:
            os.close(fd)
            if not written:
                with contextlib.suppress(OSError):
                    os.unlink(path)
        return path

    # ---- 落盘 -----------------------------------------------------------

    def _install(self, raw: bytes) -> None:
        directory = os.path.dirname(self._config_target) or "/"
        self._require_dir(directory)
        self._write_atomic(
            directory=directory,
            name=os.path.basename(self._config_target),
            content=raw,
            mode=_TARGET_FILE_MODE,
            chown=True,
        )

    def _write_atomic(
        self,
        *,
        directory: str,
        name: str,
        content: bytes,
        mode: int,
        chown: bool,
        durable: bool = False,
    ) -> str:
        """写 tmp → fsync → chmod → ``os.replace``。

        ``durable=True``：目录项 fsync 是**前置条件**（备份必须先确认落盘，再去
        替换正式文件）；``durable=False``：replace 已经完成，目录 fsync 只能
        best-effort（失败只告警，绝不把“写成功”报成 502）。
        """
        target = os.path.join(directory, name)
        tmp = os.path.join(directory, f".{name}.tmp-{os.getpid()}-{secrets.token_hex(6)}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(tmp, flags, _BACKUP_FILE_MODE)
        except OSError as exc:
            raise UpstreamFailedError(
                f"cannot create temporary file in {directory}: {exc.strerror or exc}"
            ) from exc
        try:
            try:
                self._write_all(fd, content)
                os.fsync(fd)
                if chown:
                    self._chown(fd)
                # 权限在 tmp 上就设好：replace 之后目标立刻是 0640，不存在 0600 窗口。
                os.fchmod(fd, mode)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, target)
        except OSError as exc:
            raise UpstreamFailedError(f"cannot write {target}: {exc.strerror or exc}") from exc
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        # replace 已经成功：此后目录 fsync 失败最多只丢“目录项持久化”的保证，
        # 目标内容已经由上面的 fsync(fd) 落盘，绝不能再抛错让调用方回滚记账。
        # 备份路径（durable=True）是唯一例外：它跑在正式 replace **之前**，
        # 落盘失败必须 fatal（QA P3）。
        self._fsync_dir(directory, fatal=durable)
        return target

    def _chown(self, fd: int) -> None:
        if self._config_gid is None:
            return
        target = (self._config_uid, self._config_gid)
        if os.geteuid() != 0 and target != (os.geteuid(), os.getegid()):
            # 非 root 只可能是测试/开发环境；生产里 helper 一定是 root。
            LOG.warning(
                "not running as root: config stays owned by %d:%d instead of %d:%d",
                os.geteuid(),
                os.getegid(),
                *target,
            )
            return
        try:
            os.fchown(fd, *target)
        except OSError as exc:
            raise UpstreamFailedError(
                f"cannot chown config to {target[0]}:{target[1]}: {exc.strerror or exc}"
            ) from exc

    @staticmethod
    def _write_all(fd: int, content: bytes) -> None:
        view = memoryview(content)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise UpstreamFailedError("short write while saving config")
            view = view[written:]

    @staticmethod
    def _fsync_dir(directory: str, *, fatal: bool) -> None:
        """fsync 目录；``fatal=False`` 表示 replace 已成功，失败只能告警。

        ``os.replace`` 之后磁盘上的目标已经是新内容。此时若抛错，``_apply_bytes``
        的失败清理会删掉刚记录的旧内容备份，把“写成功但报 502”变成“既没回滚又丢了
        回滚点”。所以这一步只能是尽力而为（EIO/文件系统不支持都只记日志）。

        备份目录（``fatal=True``）是另一个方向：它发生在正式 replace **之前**，
        目录项没落盘就意味着“正式文件换了、回滚点却可能不在”，必须让调用方中止。
        此时 ``_apply_bytes`` 会删掉这次新建的备份并把错误变成 502，目标仍是旧内容。
        """

        try:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError as exc:
            message = f"cannot open {directory} to fsync it: {exc.strerror or exc}"
            if fatal:
                # 打不开目录就**无法确认**目录项落盘。fatal 路径跑在正式 replace
                # 之前，这里必须当作失败（QA P3）：继续下去就是“目标换了、回滚点
                # 可能不在”。best-effort 路径（replace 之后）仍只告警。
                raise UpstreamFailedError(message) from exc
            # 目录 fsync 在少数文件系统上不支持；写入本身已经完成，不因此回滚。
            LOG.warning("%s (the config was already replaced; continuing)", message)
            return
        try:
            os.fsync(fd)
        except OSError as exc:
            message = f"cannot fsync {directory}: {exc.strerror or exc}"
            if fatal:
                raise UpstreamFailedError(message) from exc
            LOG.warning("%s (the config was already replaced; continuing)", message)
        finally:
            os.close(fd)

    # ---- 备份/revision ---------------------------------------------------

    def _record_revision(self, revision: str, content: bytes) -> tuple[str, bool]:
        """把 ``content`` 备份到 ``.revisions/<revision>/probe.json``。

        返回 ``(路径, 是否新建文件)``；新建的文件在后续失败时需要删掉。

        新建的目录链（``.revisions`` 与 ``<sha256>``）要用 ``_ensure_dir_durable``：
        目录项先 fsync 自己与父目录，之后才允许调用方 replace 正式文件（QA S3）。
        """

        if not is_revision(revision):
            raise UpstreamFailedError(
                f"refusing to record a non sha256 revision name: {revision!r}"
            )
        # 新建的目录项必须先落盘：它们跑在正式 replace 之前，掉电丢了 ``.revisions``
        # 或 ``<sha256>`` 的目录项，就等于“目标换了、回滚点不在”（QA S3）。
        self._ensure_dir_durable(self._revisions_dir)
        directory = os.path.join(self._revisions_dir, revision)
        directory_existed = self._is_real_dir(directory)
        target = os.path.join(directory, REVISION_FILE)
        try:
            self._ensure_dir_durable(directory)
        except BaseException:
            # 建目录这一步失败时 **不能** 按名字 unlink：``.revisions/<sha256>`` 可能是
            # 符号链接（``_ensure_dir`` 正要拒绝它），按路径删文件会穿过链接删掉外部
            # 目录里的同名文件。只清理“刚建出来、现在确实是真目录”的空壳。
            if not directory_existed and self._is_real_dir(directory):
                with contextlib.suppress(OSError):
                    os.rmdir(directory)
            raise
        existing = self._read_file(target)
        if existing == content:
            # 内容寻址：同一 revision 只刷新时间戳，否则会被当作最旧条目立刻裁掉。
            with contextlib.suppress(OSError):
                os.utime(target, None)
            return target, False
        try:
            self._write_atomic(
                directory=directory,
                name=REVISION_FILE,
                content=content,
                mode=_BACKUP_FILE_MODE,
                chown=False,
                # 备份必须在正式 replace 之前确认落盘：否则掉电可能同时失去旧内容
                # 与回滚点（QA P3）。
                durable=True,
            )
        except BaseException:
            if not directory_existed:
                # 刚建的备份目录里只有本次的半成品（或什么都没有）：连文件一起清掉，
                # 别让一次失败的 apply 留下“历史备份”，也别留空壳让列表看着像有历史。
                with contextlib.suppress(OSError):
                    os.unlink(target)
                with contextlib.suppress(OSError):
                    os.rmdir(directory)
            raise
        return target, True

    def _list_revisions(self) -> list[dict[str, Any]]:
        entries = self._revision_entries()
        entries.sort(key=lambda item: (item[1].st_mtime, item[0]), reverse=True)
        return [
            {
                "revision": name,
                "size": info.st_size,
                "created_at": utc_timestamp(info.st_mtime),
            }
            for name, info in entries
        ]

    def _revision_entries(self) -> list[tuple[str, os.stat_result]]:
        self._require_revisions_root()
        try:
            names = os.listdir(self._revisions_dir)
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise UpstreamFailedError(
                f"cannot list {self._revisions_dir}: {exc.strerror or exc}"
            ) from exc
        entries: list[tuple[str, os.stat_result]] = []
        for name in sorted(names):
            if not is_revision(name):
                continue
            directory = os.path.join(self._revisions_dir, name)
            try:
                dir_info = os.lstat(directory)
            except FileNotFoundError:
                # listdir 之后被裁掉/回滚删掉：正常的竞态，不是故障。
                continue
            except OSError as exc:
                # EIO/EACCES 这类故障不能当成“这条不存在”：那会把“读不了备份目录”
                # 伪装成“历史是空的”，BFF 会据此判定没有可回滚版本（QA S3）。
                raise UpstreamFailedError(
                    f"cannot stat {directory}: {exc.strerror or exc}"
                ) from exc
            if not stat.S_ISDIR(dir_info.st_mode):
                # lstat 下符号链接是 S_IFLNK：`<sha256>` 必须是真目录，否则
                # 列表/裁剪/回滚都会跟着别名跑到 .revisions 之外（QA P3）。
                continue
            path = os.path.join(directory, REVISION_FILE)
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise UpstreamFailedError(
                    f"cannot stat {path}: {exc.strerror or exc}"
                ) from exc
            if not stat.S_ISREG(info.st_mode):
                continue
            entries.append((name, info))
        return entries

    def _require_revision_dir(self, name: str) -> None:
        """``.revisions/<sha256>`` 必须是真目录：缺失 → 400，符号链接/普通文件 → 502。

        列表/裁剪只看真目录，回滚却按名字直接读文件。攻击者只要把
        ``.revisions/<sha256>`` 换成指向自己可写目录的符号链接，回滚就会把那边的内容
        当“历史版本”写进 ``/xbits/etc/probe.json``——所以最后一道判据必须在这里。
        """

        directory = os.path.join(self._revisions_dir, name)
        try:
            info = os.lstat(directory)
        except FileNotFoundError as exc:
            raise InvalidParamsError(
                f"unknown revision {name}: no backup under {self._revisions_dir}"
            ) from exc
        except OSError as exc:
            raise UpstreamFailedError(
                f"cannot stat {directory}: {exc.strerror or exc}"
            ) from exc
        if stat.S_ISLNK(info.st_mode):
            raise UpstreamFailedError(
                f"refusing to roll back from a symlinked revision directory: {directory}"
            )
        if not stat.S_ISDIR(info.st_mode):
            raise UpstreamFailedError(
                f"refusing to use a non directory path: {directory}"
            )

    def _require_revisions_root(self) -> None:
        """``.revisions`` 必须是真目录（或缺席）：符号链接/普通文件一律 502。

        只对最后一段做 ``O_NOFOLLOW`` 是不够的：``.revisions`` 本身被换成指向
        BFF 可写目录的符号链接时，列表与回滚都会读到攻击者选定的内容。
        """

        try:
            info = os.lstat(self._revisions_dir)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise UpstreamFailedError(
                f"cannot stat {self._revisions_dir}: {exc.strerror or exc}"
            ) from exc
        if stat.S_ISLNK(info.st_mode):
            raise UpstreamFailedError(
                f"refusing to use a symlinked revisions directory: {self._revisions_dir}"
            )
        if not stat.S_ISDIR(info.st_mode):
            raise UpstreamFailedError(
                f"refusing to use a non directory path: {self._revisions_dir}"
            )

    def _prune_revisions_best_effort(self, active_revision: str) -> None:
        """``replace`` 之后的裁剪：失败只告警，绝不改变 RPC 结果。

        裁剪要先读 ``.revisions/``；它若被换成普通文件、不可读，或将来实现里
        出现别的维护性错误，配置本身**已经**是本次要写的新内容了。这时回 502 就是
        谎报（BFF 会以为没写成功并丢掉刚提交的配置），所以这里把 ``OSError``/
        ``UpstreamFailedError`` 一律降级为 warning。
        """

        try:
            self._prune_revisions(active_revision)
        except (OSError, UpstreamFailedError) as exc:
            LOG.warning(
                "cannot prune revisions under %s: %s "
                "(the config was already replaced; continuing)",
                self._revisions_dir,
                exc,
            )

    def _prune_revisions(self, active_revision: str) -> None:
        """只保留最新 ``keep_revisions`` 个，但 active revision 永远是回滚点。

        active 是当前 ``/xbits/etc/probe.json`` 的内容哈希；如果它恰好是最旧的备份
        （例如 apply A → B → A），按 mtime 裁剪会把它删掉，等于把唯一的回滚点丢掉。

        调用方必须是 ``_prune_revisions_best_effort``：本方法跑在 ``os.replace``
        之后，任何抛错都只能告警，不能变成 502。
        """

        entries = self._revision_entries()
        surplus = len(entries) - self._keep_revisions
        if surplus <= 0:
            return
        entries.sort(key=lambda item: (item[1].st_mtime, item[0]))
        removed = 0
        for name, _info in entries:
            if removed >= surplus:
                break
            if name == active_revision:
                LOG.info("keeping active revision %s while pruning", name)
                continue
            if self._remove_revision(name):
                removed += 1

    def _remove_revision(self, name: str) -> bool:
        """删一条备份；返回“备份文件已经不在”（用于裁剪计数）。"""

        directory = os.path.join(self._revisions_dir, name)
        file_gone = False
        try:
            os.unlink(os.path.join(directory, REVISION_FILE))
            file_gone = True
        except FileNotFoundError:
            file_gone = True
        except OSError as exc:
            LOG.warning("cannot prune revision %s: %s", name, exc.strerror or exc)
        try:
            os.rmdir(directory)
        except OSError as exc:
            LOG.warning("cannot prune revision %s: %s", name, exc.strerror or exc)
        else:
            LOG.info("pruned revision %s", name)
        return file_gone

    @staticmethod
    def _discard_revision_file(path: str) -> None:
        with contextlib.suppress(OSError):
            os.unlink(path)
        with contextlib.suppress(OSError):
            os.rmdir(os.path.dirname(path))

    # ---- 锁 -------------------------------------------------------------

    @contextlib.contextmanager
    def _apply_lock(self) -> Iterator[None]:
        directory = os.path.dirname(self._lock_path)
        if directory:
            self._ensure_dir(directory)
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(self._lock_path, flags, _BACKUP_FILE_MODE)
        except OSError as exc:
            raise UpstreamFailedError(
                f"cannot open lock {self._lock_path}: {exc.strerror or exc}"
            ) from exc
        try:
            self._acquire_lock(fd)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _acquire_lock(self, fd: int) -> None:
        """``flock(LOCK_EX)`` + 超时：拿不到就 409 apply_busy（阻塞但不无限期）。"""

        deadline = self._mono() + self._lock_timeout_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    raise UpstreamFailedError(
                        f"cannot lock {self._lock_path}: {exc.strerror or exc}"
                    ) from exc
            if self._mono() >= deadline:
                raise ApplyBusyError(
                    "another config write holds "
                    f"{self._lock_path} (waited {self._lock_timeout_s:g}s)"
                )
            self._sleeper(_LOCK_POLL_S)

    # ---- 文件系统原语 ---------------------------------------------------

    def _read_file(self, path: str) -> bytes | None:
        """读普通文件；不存在 → ``None``；符号链接/非普通文件/超限 → 502。

        先 ``lstat`` 再 ``os.open(O_NOFOLLOW|O_NONBLOCK)``：FIFO 必须**不阻塞**才能
        拒绝——直接 ``open(FIFO)`` 会一直等写端，helper 就卡在单线程 accept 循环里
        （一个 BFF 可写的目录就能做出 DoS，QA P3）。``O_NONBLOCK`` 也顺带关掉
        ``lstat`` → ``open`` 之间被换成 FIFO 的 TOCTOU 窗口。
        """

        try:
            link_info = os.lstat(path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise UpstreamFailedError(f"cannot read {path}: {exc.strerror or exc}") from exc
        if stat.S_ISLNK(link_info.st_mode):
            raise UpstreamFailedError(f"refusing to read a symlink: {path}")
        if not stat.S_ISREG(link_info.st_mode):
            raise UpstreamFailedError(f"refusing to read a non regular file: {path}")
        try:
            fd = os.open(
                path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            )
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise UpstreamFailedError(f"cannot read {path}: {exc.strerror or exc}") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise UpstreamFailedError(f"refusing to read a non regular file: {path}")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, _READ_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_CONTENT_BYTES:
                    raise UpstreamFailedError(
                        f"{path} is larger than {MAX_CONTENT_BYTES} bytes"
                    )
                chunks.append(chunk)
            return b"".join(chunks)
        except OSError as exc:
            raise UpstreamFailedError(f"cannot read {path}: {exc.strerror or exc}") from exc
        finally:
            os.close(fd)

    @staticmethod
    def _ensure_dir(path: str) -> None:
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            try:
                os.makedirs(path, mode=_DIR_MODE, exist_ok=True)
                os.chmod(path, _DIR_MODE)
            except OSError as exc:
                raise UpstreamFailedError(
                    f"cannot create directory {path}: {exc.strerror or exc}"
                ) from exc
            return
        except OSError as exc:
            raise UpstreamFailedError(f"cannot stat {path}: {exc.strerror or exc}") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise UpstreamFailedError(f"refusing to use a non directory path: {path}")

    @classmethod
    def _ensure_dir_durable(cls, path: str) -> None:
        """建目录（缺哪层建哪层），并 fsync **本次新建**的目录项与父目录。

        只 fsync 新建的层：已存在的目录早就落盘了，多一次 fsync 只会拉长 apply 的
        临界区。任何一次 fsync（含 ``os.open``）失败都 fatal——调用方是备份路径，跑在
        正式 replace **之前**（QA P3）。
        """

        created = cls._missing_dirs(path)
        cls._ensure_dir(path)
        for directory in created:
            # 目录本身（mode 等元数据）与它的父目录（新目录项）都要落盘。
            cls._fsync_dir(directory, fatal=True)
            cls._fsync_dir(os.path.dirname(directory) or "/", fatal=True)

    @staticmethod
    def _missing_dirs(path: str) -> list[str]:
        """``path`` 上本次需要新建的目录层，从最浅到最深。"""

        missing: list[str] = []
        current = path
        while True:
            try:
                os.lstat(current)
                break
            except FileNotFoundError:
                missing.append(current)
            except OSError as exc:
                raise UpstreamFailedError(
                    f"cannot stat {current}: {exc.strerror or exc}"
                ) from exc
            parent = os.path.dirname(current)
            if not parent or parent == current:
                break
            current = parent
        missing.reverse()
        return missing

    @staticmethod
    def _is_real_dir(path: str) -> bool:
        """``lstat`` 级判断：符号链接指向目录也**不算**目录（与 ``_ensure_dir`` 一致）。"""

        try:
            return stat.S_ISDIR(os.lstat(path).st_mode)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise UpstreamFailedError(f"cannot stat {path}: {exc.strerror or exc}") from exc

    @staticmethod
    def _require_dir(path: str) -> None:
        """``/xbits/etc`` 必须已经存在：由 helper 建 0700 目录会挡住 probe 遍历。"""

        try:
            info = os.lstat(path)
        except FileNotFoundError as exc:
            raise UpstreamFailedError(
                f"config directory does not exist: {path} (it is deployment-provided, "
                "the helper must not create it)"
            ) from exc
        except OSError as exc:
            raise UpstreamFailedError(f"cannot stat {path}: {exc.strerror or exc}") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise UpstreamFailedError(f"refusing to use a non directory path: {path}")

    # ---- 参数校验 -------------------------------------------------------

    @staticmethod
    def _required_revision(value: object) -> str:
        if not isinstance(value, str) or not is_revision(value):
            raise InvalidParamsError(
                f"revision must be a 64 character lowercase sha256 hex string, got {value!r}"
            )
        return value

    @classmethod
    def _optional_revision(cls, value: object) -> str | None:
        if value is None:
            return None
        if value == "":
            # ``previous_revision`` 在目标不存在时是 ""；把它对称地定义为
            # “目标必须不存在”，BFF 才能把首 apply 的返回值直接用于下一次写。
            return ""
        return cls._required_revision(value)


__all__ = [
    "FRAME_ENVELOPE_BYTES",
    "KEEP_REVISIONS",
    "LOCK_TIMEOUT_S",
    "MAX_CONTENT_BYTES",
    "ConfigStore",
    "effective_max_content_bytes",
    "invalid_config_message",
    "is_revision",
    "sha256_hex",
    "utc_timestamp",
]

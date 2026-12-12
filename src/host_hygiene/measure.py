"""One pressure reading per path: bytes by the df formula, inodes, a quota and the device."""

from __future__ import annotations

import ctypes
import errno
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any, Literal

import psutil

from host_hygiene import proof

MOUNTINFO = "/proc/self/mountinfo"
QUOTA_TIMEOUT_SECONDS = 3
QUOTA_BLOCK_BYTES = 1024
MOUNTINFO_MIN_FIELDS = 6
MOUNTINFO_MIN_TAIL = 2
QUOTA_ROW_FIELDS = 4
_Q_GETQUOTA = 0x800007
USRQUOTA = 0
GRPQUOTA = 1
_TYPE_OPTIONS = {
    USRQUOTA: frozenset({"quota", "usrquota", "usrjquota", "uquota"}),
    GRPQUOTA: frozenset({"grpquota", "grpjquota", "gquota"}),
}
_FALLBACK_ERRNOS = frozenset(
    getattr(errno, name)
    for name in ("ENOTBLK", "ENODEV", "ENOENT", "EINVAL")
    if hasattr(errno, name)
)
_ABSENT_ERRNOS = frozenset({errno.ESRCH, errno.ENOSYS})
_WINDOWS_ENOENT = frozenset({2, 3})

QuotaStatus = Literal["ok", "unsupported", "unreadable"]


@dataclass(frozen=True)
class QuotaReading:
    status: QuotaStatus
    kind: Literal["user", "group"]
    id: int
    reason: str = ""
    method: str = ""
    used_bytes: int = 0
    soft_bytes: int = 0
    hard_bytes: int = 0

    @property
    def limit_bytes(self) -> int:
        return min((v for v in (self.soft_bytes, self.hard_bytes) if v > 0), default=0)

    @property
    def pct(self) -> float | None:
        if self.status != "ok" or self.limit_bytes <= 0:
            return None
        return 100.0 * self.used_bytes / self.limit_bytes


@dataclass(frozen=True)
class Reading:
    path: str
    device: int | None
    status: Literal["ok", "unknown"]
    reason: str
    bytes_total: int
    bytes_used: int
    bytes_avail: int
    bytes_pct: float
    inodes_pct: float | None
    quota: QuotaReading = field(
        default_factory=lambda: QuotaReading("unreadable", "user", -1, "not-measured")
    )

    @property
    def pressure_pct(self) -> float:
        if self.status != "ok" or self.quota.status == "unreadable":
            return 100.0
        values = [self.bytes_pct]
        if self.inodes_pct is not None:
            values.append(self.inodes_pct)
        if self.quota.pct is not None:
            values.append(self.quota.pct)
        return max(values)

    def as_json(self) -> dict[str, object]:
        return {
            "path": self.path,
            "status": self.status,
            "reason": self.reason,
            "device": self.device,
            "bytes_total": self.bytes_total,
            "bytes_used": self.bytes_used,
            "bytes_avail": self.bytes_avail,
            "bytes_pct": round(self.bytes_pct, 3),
            "inodes_pct": None if self.inodes_pct is None else round(self.inodes_pct, 3),
            "quota_pct": None if self.quota.pct is None else round(self.quota.pct, 3),
            "quota_status": self.quota.status,
            "quota_reason": self.quota.reason,
            "pressure_pct": round(self.pressure_pct, 3),
        }


@dataclass(frozen=True)
class MemoryReading:
    status: Literal["ok", "unknown"]
    reason: str = ""
    available_pct: float | None = None
    swap_pct: float | None = None
    top: tuple[dict[str, Any], ...] = ()

    def as_json(self) -> dict[str, object]:
        return {
            "status": self.status,
            "reason": self.reason,
            "available_pct": None if self.available_pct is None else round(self.available_pct, 3),
            "swap_pct": None if self.swap_pct is None else round(self.swap_pct, 3),
            "top": list(self.top),
        }


def read_memory(top: int) -> MemoryReading:
    """Available memory and used swap in percent, and the *top* same-user processes (never this
    one) by resident plus swapped bytes. A reading that fails is ``unknown``."""
    try:
        virtual = psutil.virtual_memory()
        swap = psutil.swap_memory()
        available_pct = 100.0 * virtual.available / virtual.total
        swap_pct = 100.0 * swap.used / swap.total if swap.total else 0.0
    except (psutil.Error, OSError, ArithmeticError, AttributeError) as error:
        return MemoryReading("unknown", type(error).__name__)
    return MemoryReading("ok", "", available_pct, swap_pct, _largest(top) if top else ())


def _largest(count: int) -> tuple[dict[str, Any], ...]:
    own = os.getpid()
    me: object = psutil.Process().username() if sys.platform == "win32" else os.getuid()
    rows = []
    for process in proof.PROCESS_SOURCE():
        if process.pid == own or proof._same_user(process, me) is not True:
            continue
        try:
            rss = process.memory_info().rss
        except psutil.Error:
            continue
        rows.append(
            {
                "pid": process.pid,
                "name": proof._label(process),
                "rss": rss,
                "swap": _swap_bytes(process.pid),
            }
        )
    rows.sort(key=lambda row: (-(row["rss"] + row["swap"]), row["pid"]))
    return tuple(rows[:count])


def _swap_bytes(pid: int) -> int:
    """A process's swapped bytes from ``/proc/<pid>/status`` (Linux); 0 where it cannot be read."""
    if not sys.platform.startswith("linux"):
        return 0
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmSwap:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return 0
    return 0


def errno_name(error: OSError) -> str:
    return errno.errorcode.get(error.errno or 0, "io-error")


def read(
    path: str | os.PathLike[str], *, uid: int | None = None, gid: int | None = None
) -> Reading:
    if uid is not None and gid is not None:
        raise ValueError("read takes a uid or a gid, not both")
    text = os.fspath(path)
    kind: Literal["user", "group"] = "group" if gid is not None else "user"
    qid = gid if gid is not None else (uid if uid is not None else _caller_uid())
    platform = sys.platform
    if platform == "win32":
        return _read_windows(text, qid)
    try:
        stats = os.statvfs(text)
    except OSError as error:
        return _unknown(text, errno_name(error), kind, qid)
    block = stats.f_frsize or stats.f_bsize
    total = stats.f_blocks * block
    used = (stats.f_blocks - stats.f_bfree) * block
    avail = stats.f_bavail * block
    if total <= 0 or used < 0 or avail < 0 or used + avail <= 0 or stats.f_ffree > stats.f_files:
        return _unknown(text, "invalid-counters", kind, qid)
    inodes_pct = None
    if stats.f_files > 0 and platform != "darwin":
        inodes_pct = 100.0 * (stats.f_files - stats.f_ffree) / stats.f_files
    if platform.startswith("linux"):
        quota = _linux_quota(text, kind, qid)
    else:
        quota = QuotaReading("unsupported", kind, qid, f"no-quota-reader-on-{platform}")
    return Reading(
        path=text,
        device=_device_of(text),
        status="ok",
        reason="",
        bytes_total=total,
        bytes_used=used,
        bytes_avail=avail,
        bytes_pct=100.0 * used / (used + avail),
        inodes_pct=inodes_pct,
        quota=quota,
    )


def _caller_uid() -> int:
    return os.getuid() if hasattr(os, "getuid") else -1


def _device_of(path: str) -> int | None:
    try:
        return os.stat(path).st_dev
    except OSError:
        return None


def _unknown(path: str, reason: str, kind: Literal["user", "group"], qid: int) -> Reading:
    return Reading(
        path=path,
        device=_device_of(path),
        status="unknown",
        reason=reason,
        bytes_total=0,
        bytes_used=0,
        bytes_avail=0,
        bytes_pct=0.0,
        inodes_pct=None,
        quota=QuotaReading("unreadable", kind, qid, "statvfs-failed"),
    )


@dataclass(frozen=True)
class Mount:
    point: str
    source: str
    fstype: str
    options: frozenset[str]


def _unescape(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)


def parse_mountinfo(text: str) -> list[Mount]:
    rows = []
    for line in text.splitlines():
        if " - " not in line:
            raise ValueError("malformed mountinfo row")
        left, right = line.split(" - ", 1)
        fields, tail = left.split(), right.split()
        if len(fields) < MOUNTINFO_MIN_FIELDS or len(tail) < MOUNTINFO_MIN_TAIL:
            raise ValueError("malformed mountinfo row")
        point = _unescape(fields[4])
        if not point.startswith("/"):
            raise ValueError("mountinfo point is not absolute")
        super_options = tail[2].split(",") if len(tail) > MOUNTINFO_MIN_TAIL else []
        rows.append(
            Mount(
                point,
                _unescape(tail[1]),
                _unescape(tail[0]),
                frozenset(fields[5].split(",")) | frozenset(super_options),
            )
        )
    if not rows:
        raise ValueError("empty mountinfo")
    return rows


def enclosing_mount(path: str, mounts: list[Mount]) -> Mount | None:
    resolved = os.path.realpath(path)
    found: Mount | None = None
    for mount in mounts:
        point = mount.point.rstrip("/") or "/"
        prefix = point if point.endswith("/") else point + "/"
        inside = resolved == point or resolved.startswith(prefix)
        if inside and (found is None or len(point) >= len(found.point.rstrip("/") or "/")):
            found = mount
    return found


def _read_mountinfo() -> str:
    with open(MOUNTINFO, encoding="utf-8") as handle:
        return handle.read()


def _linux_quota(path: str, kind: Literal["user", "group"], qid: int) -> QuotaReading:
    qtype = GRPQUOTA if kind == "group" else USRQUOTA
    try:
        mount = enclosing_mount(path, parse_mountinfo(_read_mountinfo()))
    except (OSError, ValueError):
        return QuotaReading("unreadable", kind, qid, "mountinfo-unreadable")
    if mount is None:
        return QuotaReading("unreadable", kind, qid, "no-enclosing-mount")
    if mount.fstype == "tmpfs" and not (mount.options & (_TYPE_OPTIONS[qtype] | {"quota"})):
        return QuotaReading("unsupported", kind, qid, "tmpfs-quota-not-mounted")
    special = mount.source if mount.source.startswith("/") else mount.point
    try:
        hard, soft, used = _quotactl(special, qtype, qid)
    except OSError as error:
        name = errno_name(error)
        if error.errno in _ABSENT_ERRNOS:
            return QuotaReading("unsupported", kind, qid, name)
        if error.errno not in _FALLBACK_ERRNOS:
            return QuotaReading("unreadable", kind, qid, name)
        return _quota_tool(mount.point, kind, qid, name)
    return QuotaReading(
        "ok", kind, qid, "", "quotactl", used, soft * QUOTA_BLOCK_BYTES, hard * QUOTA_BLOCK_BYTES
    )


class _Dqblk(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_uint64)
        for name in ("hard", "soft", "space", "ihard", "isoft", "inodes", "btime", "itime")
    ] + [("valid", ctypes.c_uint32)]


def _quotactl(special: str, qtype: int, qid: int) -> tuple[int, int, int]:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        query = libc.quotactl
    except (OSError, AttributeError) as error:
        raise OSError(errno.ENOSYS, "quotactl unavailable") from error
    query.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
    query.restype = ctypes.c_int
    quota = _Dqblk()
    command = ctypes.c_int(((_Q_GETQUOTA << 8) | qtype) - (1 << 32))
    if query(command, os.fsencode(special), qid, ctypes.byref(quota)):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return quota.hard, quota.soft, quota.space


def _quota_tool(
    mount: str, kind: Literal["user", "group"], qid: int, syscall_reason: str
) -> QuotaReading:
    flag = "-g" if kind == "group" else "-u"
    try:
        result = subprocess.run(
            ["quota", flag, "-w", "-f", mount, str(qid)],
            capture_output=True,
            text=True,
            timeout=QUOTA_TIMEOUT_SECONDS,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except FileNotFoundError:
        return QuotaReading("unreadable", kind, qid, f"{syscall_reason}+quota-missing")
    except (OSError, subprocess.SubprocessError):
        return QuotaReading("unreadable", kind, qid, f"{syscall_reason}+quota-failed")
    if result.returncode not in (0, 1):
        return QuotaReading(
            "unreadable", kind, qid, f"{syscall_reason}+quota-exit-{result.returncode}"
        )
    rows = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) >= QUOTA_ROW_FIELDS and all(v.rstrip("*").isdigit() for v in fields[1:4]):
            rows.append(tuple(int(v.rstrip("*")) * QUOTA_BLOCK_BYTES for v in fields[1:4]))
    if not rows and result.stdout.rstrip().endswith(": none"):
        return QuotaReading("ok", kind, qid, "", "quota(1)")
    if len(rows) != 1:
        return QuotaReading("unreadable", kind, qid, f"{syscall_reason}+quota-no-unique-row")
    used, soft, hard = rows[0]
    return QuotaReading("ok", kind, qid, "", "quota(1)", used, soft, hard)


def _read_windows(path: str, qid: int) -> Reading:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    caller_free = ctypes.c_ulonglong(0)
    total = ctypes.c_ulonglong(0)
    total_free = ctypes.c_ulonglong(0)
    ok = kernel32.GetDiskFreeSpaceExW(
        ctypes.c_wchar_p(path),
        ctypes.byref(caller_free),
        ctypes.byref(total),
        ctypes.byref(total_free),
    )
    if not ok or not os.path.exists(path):
        code = ctypes.get_last_error()
        missing = code in _WINDOWS_ENOENT or not os.path.exists(path)
        reason = "ENOENT" if missing else f"winerror-{code}"
        return _unknown(path, reason, "user", qid)
    used = total.value - total_free.value
    avail = caller_free.value
    if total.value <= 0 or used < 0 or used + avail <= 0:
        return _unknown(path, "invalid-counters", "user", qid)
    return Reading(
        path=path,
        device=_device_of(path),
        status="ok",
        reason="",
        bytes_total=total.value,
        bytes_used=used,
        bytes_avail=avail,
        bytes_pct=100.0 * used / (used + avail),
        inodes_pct=None,
        quota=QuotaReading("unsupported", "user", qid, "windows-quota-in-caller-bytes"),
    )

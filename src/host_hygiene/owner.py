"""Owner records (schema 2) and process liveness by pid plus start token on every OS."""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Literal

import psutil

from host_hygiene import state

SCHEMA = 2
OWNER_FILE = ".host-hygiene-owner.json"
ROOT_PREFIX = "hh-"
PROC_ROOT = Path("/proc")
LABEL_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}")
STARTTIME_FIELD = 19
STATE_FIELD = 0


class Liveness(Enum):
    ALIVE = "alive"
    DEAD = "dead"
    UNKNOWN = "unknown"


class OwnerError(ValueError):
    pass


@dataclass(frozen=True)
class OwnerRecord:
    schema: Literal[2]
    pid: int
    start_token: int
    boot_id: str | None
    label: str
    created_at: float
    producer: str
    sid: int | None = None
    broker_ref: dict | None = None

    def as_json(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ProcessProbe:
    state: Liveness
    start_token: int | None
    reason: str


def boot_id() -> str | None:
    if not sys.platform.startswith("linux"):
        return None
    try:
        value = (PROC_ROOT / "sys" / "kernel" / "random" / "boot_id").read_text().strip()
    except OSError:
        return None
    return value or None


def _linux_probe(pid: int) -> ProcessProbe | None:
    if not (PROC_ROOT / "self").exists():
        return None
    try:
        text = (PROC_ROOT / str(pid) / "stat").read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ProcessProbe(Liveness.DEAD, None, "no-such-process")
    except PermissionError:
        return ProcessProbe(Liveness.UNKNOWN, None, "access-denied")
    except OSError:
        return ProcessProbe(Liveness.UNKNOWN, None, "proc-unreadable")
    try:
        fields = text[text.rindex(")") + 2 :].split()
        state, token = fields[STATE_FIELD], int(fields[STARTTIME_FIELD])
    except (ValueError, IndexError):
        return ProcessProbe(Liveness.UNKNOWN, None, "proc-malformed")
    if state in ("Z", "X", "x"):
        return ProcessProbe(Liveness.DEAD, token, "zombie")
    return ProcessProbe(Liveness.ALIVE, token, "")


def probe(pid: int) -> ProcessProbe:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return ProcessProbe(Liveness.DEAD, None, "invalid-pid")
    if sys.platform.startswith("linux"):
        found = _linux_probe(pid)
        if found is not None:
            return found
    try:
        process = psutil.Process(pid)
        token = int(round(process.create_time() * 1_000_000))
        if process.status() == psutil.STATUS_ZOMBIE:
            return ProcessProbe(Liveness.DEAD, token, "zombie")
    except psutil.ZombieProcess:
        return ProcessProbe(Liveness.DEAD, None, "zombie")
    except psutil.NoSuchProcess:
        return ProcessProbe(Liveness.DEAD, None, "no-such-process")
    except psutil.AccessDenied:
        return ProcessProbe(Liveness.UNKNOWN, None, "access-denied")
    except (psutil.Error, OSError):
        return ProcessProbe(Liveness.UNKNOWN, None, "probe-failed")
    return ProcessProbe(Liveness.ALIVE, token, "")


def start_token(pid: int) -> int | None:
    found = probe(pid)
    return found.start_token if found.state is Liveness.ALIVE else None


def liveness(record: OwnerRecord) -> Liveness:
    current_boot = boot_id()
    if record.boot_id and current_boot and record.boot_id != current_boot:
        return Liveness.DEAD
    found = probe(record.pid)
    if found.state is not Liveness.ALIVE:
        return found.state
    return Liveness.ALIVE if found.start_token == record.start_token else Liveness.DEAD


def _write_atomic(path: Path, value: dict[str, object]) -> None:
    staging = path.with_name(f".{path.name}.{os.getpid()}.staging")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(staging, flags, 0o600)
    try:
        os.write(descriptor, json.dumps(value, sort_keys=True).encode("utf-8") + b"\n")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    state.replace_file(staging, path)


def _record_for(pid: int, label: str, producer: str, broker_ref: dict | None = None) -> OwnerRecord:
    if not isinstance(label, str) or LABEL_PATTERN.fullmatch(label) is None:
        raise OwnerError(f"label must match {LABEL_PATTERN.pattern}")
    if broker_ref is not None and not isinstance(broker_ref, dict):
        raise OwnerError("broker_ref must be a JSON object")
    found = probe(pid)
    if found.state is not Liveness.ALIVE or found.start_token is None:
        raise OwnerError(f"pid {pid} is not a live readable process ({found.reason})")
    return OwnerRecord(
        SCHEMA,
        pid,
        found.start_token,
        boot_id(),
        label,
        time.time(),
        producer,
        session_id(pid),
        broker_ref,
    )


def session_id(pid: int) -> int | None:
    if not hasattr(os, "getsid"):
        return None
    try:
        return os.getsid(pid)
    except OSError:
        return None


def write_record(
    root: Path, *, pid: int, label: str, producer: str, broker_ref: dict | None = None
) -> OwnerRecord:
    record = _record_for(pid, label, producer, broker_ref)
    _write_atomic(Path(root) / OWNER_FILE, record.as_json())
    return record


def create_root(
    base: Path, *, label: str, pid: int, producer: str, broker_ref: dict | None = None
) -> Path:
    record = _record_for(pid, label, producer, broker_ref)
    root = Path(tempfile.mkdtemp(prefix=f"{ROOT_PREFIX}{label}-", dir=base))
    _write_atomic(root / OWNER_FILE, record.as_json())
    return root


def read_record(root: Path) -> OwnerRecord | None:
    try:
        value = json.loads((Path(root) / OWNER_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(value, dict) or value.get("schema") != SCHEMA:
        return None
    try:
        record = OwnerRecord(
            schema=SCHEMA,
            pid=value["pid"],
            start_token=value["start_token"],
            boot_id=value.get("boot_id"),
            label=value["label"],
            created_at=float(value["created_at"]),
            producer=str(value.get("producer", "")),
            sid=value.get("sid"),
            broker_ref=value.get("broker_ref"),
        )
    except (KeyError, TypeError, ValueError):
        return None
    ints = (record.pid, record.start_token)
    if any(isinstance(v, bool) or not isinstance(v, int) for v in ints):
        return None
    if record.boot_id is not None and not isinstance(record.boot_id, str):
        return None
    if record.broker_ref is not None and not isinstance(record.broker_ref, dict):
        return None
    if record.sid is not None and (isinstance(record.sid, bool) or not isinstance(record.sid, int)):
        return None
    return record

"""JSON state files in the state dir: atomic writes, and corrupt files read as unknown."""

from __future__ import annotations

import contextlib
import json
import os
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from host_hygiene._trace import mark

SCHEDULER_RECORD = "scheduler.json"
DEFERRED_FILE = "deferred.json"
BACKENDS = ("native", "cron", "hook")


@dataclass(frozen=True)
class StateRead:
    path: Path
    value: Any
    problem: str = ""

    @property
    def corrupt(self) -> bool:
        return bool(self.problem)


def read_json(path: Path, *, expect: type = dict) -> StateRead:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return StateRead(Path(path), None)
    except OSError as error:
        return StateRead(Path(path), None, f"unreadable-{error.errno}")
    try:
        value = json.loads(text)
    except ValueError:
        return StateRead(Path(path), None, "malformed")
    if not isinstance(value, expect):
        return StateRead(Path(path), None, "malformed")
    return StateRead(Path(path), value)


def replace_file(source: Path, target: Path) -> None:
    os.replace(source, target)


def write_json(path: Path, value: Any) -> bool:
    path = Path(path)
    mark(f"write_json:start {path.name}")
    current = read_json(path, expect=object)
    mark("write_json:read")
    if current.corrupt:
        return False
    if current.value is not None and current.value == value:
        return True
    staging = path.with_name(f".{path.name}.{os.getpid()}.staging")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        mark("write_json:mkdir")
        staging.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
        mark("write_json:written")
        replace_file(staging, path)
        mark("write_json:replaced")
    except OSError as error:
        mark(f"write_json:error {error!r}")
        return False
    return True


def scheduler_record(state_dir: Path) -> StateRead:
    return read_json(Path(state_dir) / SCHEDULER_RECORD)


def backend(config) -> str:
    if config.package.scheduler == "hook":
        return "hook"
    record = scheduler_record(config.package.state_dir)
    if isinstance(record.value, dict) and record.value.get("backend") in BACKENDS:
        return record.value["backend"]
    return config.package.scheduler


def _try_lock(descriptor: int) -> bool:
    if sys.platform == "win32":
        import msvcrt

        try:
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    import fcntl

    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock(descriptor: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        return
    import fcntl

    fcntl.flock(descriptor, fcntl.LOCK_UN)


@contextlib.contextmanager
def single_flight(path: Path, *, wait_seconds: float = 0.0) -> Iterator[bool]:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    deadline = time.monotonic() + wait_seconds
    try:
        while not _try_lock(descriptor):
            if time.monotonic() >= deadline:
                yield False
                return
            time.sleep(0.02)
        try:
            yield True
        finally:
            _unlock(descriptor)
    finally:
        os.close(descriptor)

"""JSON state files in the state dir: atomic writes, and corrupt files read as unknown."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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
    current = read_json(path, expect=object)
    if current.corrupt:
        return False
    if current.value is not None and current.value == value:
        return True
    staging = path.with_name(f".{path.name}.{os.getpid()}.staging")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        staging.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
        replace_file(staging, path)
    except OSError:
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

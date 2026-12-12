"""Bounded JSONL run history per mechanism, ENOSPC-tolerant, rotated by rename."""

from __future__ import annotations

import errno
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from host_hygiene._trace import mark
from host_hygiene.state import replace_file

SCHEMA = 1
ROTATE_BYTES = 1024 * 1024
KEEP_GENERATIONS = 2
MAX_LINE_BYTES = 256 * 1024
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def _path(mechanism: str, root: Path) -> Path:
    if not _NAME.fullmatch(mechanism):
        raise ValueError(f"invalid mechanism name {mechanism!r}")
    return Path(root) / f"{mechanism}.jsonl"


@dataclass
class HistoryRead:
    mechanism: str
    records: list[dict] = field(default_factory=list)
    malformed: int = 0
    error: str = ""


def _ends_without_newline(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                return False
            handle.seek(-1, os.SEEK_END)
            return handle.read(1) != b"\n"
    except FileNotFoundError:
        return False


def _rotate(path: Path) -> None:
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return
    if size < ROTATE_BYTES:
        return
    for generation in range(KEEP_GENERATIONS, 1, -1):
        older = path.with_name(f"{path.name}.{generation - 1}")
        if older.exists():
            replace_file(older, path.with_name(f"{path.name}.{generation}"))
    replace_file(path, path.with_name(f"{path.name}.1"))


def record_run(mechanism: str, run: Mapping[str, object], *, root: Path) -> OSError | None:
    path = _path(mechanism, root)
    record = {"schema": SCHEMA, "mechanism": mechanism, **run}
    line = json.dumps(record, sort_keys=True, default=str).encode("utf-8") + b"\n"
    if len(line) > MAX_LINE_BYTES:
        trimmed = {key: record[key] for key in record if key not in {"classes", "details"}}
        trimmed["truncated"] = True
        line = json.dumps(trimmed, sort_keys=True, default=str).encode() + b"\n"
    try:
        mark("history:start")
        path.parent.mkdir(parents=True, exist_ok=True)
        mark("history:mkdir")
        _rotate(path)
        mark("history:rotate")
        prefix = b"\n" if _ends_without_newline(path) else b""
        mark("history:tail-read")
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags, 0o644)
        mark("history:opened")
        try:
            os.write(descriptor, prefix + line)
            mark("history:wrote")
        finally:
            os.close(descriptor)
            mark("history:closed")
    except OSError as error:
        return error
    return None


def _stamp(record: dict) -> object:
    return record.get("ended", record.get("started"))


def _read_lines(path: Path, result: HistoryRead, since: float) -> None:
    with open(path, "rb") as handle:
        for raw in handle:
            text = raw.strip()
            if not text:
                continue
            try:
                record = json.loads(text)
            except ValueError:
                result.malformed += 1
                continue
            if (
                not isinstance(record, dict)
                or record.get("schema") != SCHEMA
                or isinstance(_stamp(record), bool)
                or not isinstance(_stamp(record), int | float)
            ):
                result.malformed += 1
                continue
            if float(_stamp(record)) >= since:
                result.records.append(record)


def recent(mechanism: str, *, root: Path, since: float = 0.0) -> HistoryRead:
    path = _path(mechanism, root)
    result = HistoryRead(mechanism)
    generations = [path.with_name(f"{path.name}.{n}") for n in range(KEEP_GENERATIONS, 0, -1)]
    for candidate in [*generations, path]:
        try:
            _read_lines(candidate, result, since)
        except FileNotFoundError:
            continue
        except OSError as error:
            result.error = errno.errorcode.get(error.errno or 0, "io-error")
    result.records.sort(key=lambda r: float(_stamp(r)))
    return result

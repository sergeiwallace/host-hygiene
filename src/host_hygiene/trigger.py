"""The event entry: persist or coalesce one queue item, then run the passes it names in budget."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from host_hygiene import classes, health, state
from host_hygiene.config import Config
from host_hygiene.run import PassResult, record, run_pass
from host_hygiene.state import single_flight

SCHEMA = 1
LOCK_SECONDS = 1.5
MAX_CLAIM_ROUNDS = 3
KIND = re.compile(r"[a-z][a-z0-9-]{0,31}")
_SLUG = re.compile(r"[^a-z0-9-]+")

INSTALL = "install"
HOOK_DUE = "hook-due"

EXIT_OK = 0
EXIT_NOT_QUEUED = 1
EXIT_REFUSED = 2


@dataclass
class TriggerResult:
    status: str
    kind: str
    key: str = ""
    count: int = 0
    reason: str = ""
    passes: list[dict[str, Any]] = field(default_factory=list)

    @property
    def acknowledged(self) -> bool:
        return self.status in {"queued", "coalesced"}

    @property
    def exit_code(self) -> int:
        if self.acknowledged:
            return EXIT_OK
        if self.status == "unknown-kind":
            return EXIT_REFUSED
        return EXIT_NOT_QUEUED

    def as_json(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "kind": self.kind,
            "key": self.key,
            "count": self.count,
            "reason": self.reason,
            "passes": self.passes,
        }


def events_root(config: Config) -> Path:
    return config.package.state_dir / "events"


def item_name(kind: str, source: str) -> str:
    slug = _SLUG.sub("-", source.lower()).strip("-")[:40] or "none"
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:8]
    return f"{kind}.{slug}.{digest}.json"


def _fsync_dir(directory: Path) -> None:
    flag = getattr(os, "O_DIRECTORY", None)
    if flag is None:
        return
    descriptor = os.open(directory, os.O_RDONLY | flag)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_atomic(staging: Path, target: Path, value: dict) -> None:
    payload = json.dumps(value, sort_keys=True).encode("utf-8") + b"\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(staging, flags, 0o600)
    try:
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    state.replace_file(staging, target)
    _fsync_dir(target.parent)


def _read_item(path: Path) -> dict | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(value, dict) or value.get("schema") != SCHEMA:
        return None
    return value


def _dirs(root: Path) -> dict[str, Path]:
    dirs = {name: root / name for name in ("pending", "staging", "claimed", "done")}
    for directory in dirs.values():
        directory.mkdir(parents=True, exist_ok=True)
    return dirs


def _persist(
    kind: str, source: str, root: Path, instant: float, ready: float | None = None
) -> TriggerResult:
    name = item_name(kind, source)
    dirs = _dirs(root)
    with single_flight(root / "queue.lock", wait_seconds=LOCK_SECONDS) as held:
        if not held:
            return TriggerResult("lock-timeout", kind, key=name, reason="lock")
        target = dirs["pending"] / name
        existing = _read_item(target) if target.exists() else None
        if existing is None:
            item = {
                "schema": SCHEMA,
                "kind": kind,
                "source": source,
                "first": instant,
                "last": instant,
                "count": 1,
            }
            if ready is not None:
                item["ready"] = ready
            status = "queued"
        else:
            item = {
                **existing,
                "first": min(float(existing.get("first", instant)), instant),
                "last": max(float(existing.get("last", instant)), instant),
                "count": int(existing.get("count", 1)) + 1,
            }
            readies = [r for r in (_ready(existing), ready) if r is not None]
            if readies:
                item["ready"] = max(readies)
            status = "coalesced"
        _write_atomic(dirs["staging"] / name, target, item)
    return TriggerResult(status, kind, key=name, count=int(item["count"]))


def _ready(item: dict) -> float | None:
    value = item.get("ready")
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def _longest_grace(config: Config) -> float:
    owners = classes.exit_owner_classes(config)
    return max((klass.grace_seconds for klass in owners), default=0.0)


def _wait_for_grace(items: list[dict], allowance: float) -> float:
    readies = [r for r in (_ready(item) for item in items) if r is not None]
    if not readies:
        return 0.0
    target = max(readies)
    tick = sum(time.get_clock_info(clock).resolution for clock in ("time", "monotonic"))
    started = time.monotonic()
    limit = started + allowance + tick
    while (now := time.time()) <= target and (left := limit - time.monotonic()) > 0:
        time.sleep(min(max(target - now, tick), left))
    return time.monotonic() - started


def _ready_by(path: Path, horizon: float) -> bool:
    if path.suffix != ".json":
        return False
    value = _read_item(path)
    ready = None if value is None else _ready(value)
    return ready is None or ready <= horizon


def _ready_pending(dirs: dict[str, Path], horizon: float) -> bool:
    return any(_ready_by(item, horizon) for item in dirs["pending"].iterdir())


def _claim(root: Path, dirs: dict[str, Path], horizon: float) -> list[dict]:
    claimed = []
    with single_flight(root / "queue.lock", wait_seconds=LOCK_SECONDS) as held:
        if not held:
            return claimed
        for item in sorted(dirs["pending"].iterdir()):
            if _ready_by(item, horizon):
                _move(item, dirs["claimed"] / item.name)
        for path in sorted(dirs["claimed"].iterdir()):
            value = _read_item(path)
            kind = value.get("kind") if value else None
            if not isinstance(kind, str) or KIND.fullmatch(kind) is None:
                kind = "malformed"
            if _move(path, dirs["done"] / f"{kind}.json") and value is not None:
                claimed.append(value)
    return claimed


def _move(source: Path, target: Path) -> bool:
    try:
        state.replace_file(source, target)
    except FileNotFoundError:
        return False
    return True


def _due(config: Config, kinds: set[str], ran: set[str], now: float) -> list[tuple[str, str]]:
    install = INSTALL in kinds
    deferred = [] if install else read_deferred(config)
    due = [(name, "deferred") for name in deferred if name in config.passes]
    hook = state.backend(config) == "hook" and not install
    for item in config.passes.values():
        if item.name in ran or any(name == item.name for name, _ in due):
            continue
        matched = sorted(kinds & set(item.on))
        if matched:
            due.append((item.name, matched[0]))
        elif hook and health.overdue(config, item, now):
            due.append((item.name, HOOK_DUE))
    return due


def deferred_path(config: Config) -> Path:
    return events_root(config) / state.DEFERRED_FILE


def read_deferred(config: Config) -> list[str]:
    value = state.read_json(deferred_path(config), expect=list).value or []
    return [name for name in value if isinstance(name, str)]


def _errname(error: OSError) -> str:
    return errno.errorcode.get(error.errno or 0, "io-error")


def _defer(config: Config, name: str, kind: str, reason: str = "event-budget") -> None:
    pending = read_deferred(config)
    if name not in pending:
        state.write_json(deferred_path(config), [*pending, name])
    record(config, PassResult(name, "deferred", kind, False, time.time(), reason=reason))


def _ran(config: Config, name: str) -> None:
    pending = read_deferred(config)
    if name in pending:
        state.write_json(deferred_path(config), [n for n in pending if n != name])


def _run_due(
    config: Config, due: list[tuple[str, str]], ran: set[str], deadline: float, results: list
) -> None:
    for name, kind in due:
        if name in ran:
            continue
        ran.add(name)
        if time.monotonic() >= deadline:
            _defer(config, name, kind)
            results.append({"pass": name, "outcome": "deferred", "trigger": kind})
            continue
        try:
            result = run_pass(
                config, name, trigger=kind, deadline=deadline, event_bound=kind != HOOK_DUE
            )
        except OSError as error:
            reason = _errname(error)
            record(config, PassResult(name, "error", kind, False, time.time(), reason=reason))
            results.append({"pass": name, "outcome": "error", "trigger": kind, "reason": reason})
            for rest, rest_kind in due:
                if rest not in ran:
                    ran.add(rest)
                    _defer(config, rest, rest_kind, reason=f"drain-{reason}")
                    results.append({"pass": rest, "outcome": "deferred", "trigger": rest_kind})
            raise
        if result.outcome != "skipped-busy":
            _ran(config, name)
        results.append({"pass": name, "outcome": result.outcome, "trigger": kind})


def drain(
    config: Config,
    *,
    budget: float,
    now: float | None = None,
    results: list[dict[str, Any]] | None = None,
    wait: bool = True,
    skip: str | None = None,
) -> tuple[str, list]:
    root = events_root(config)
    dirs = _dirs(root)
    results = [] if results is None else results
    longest = min(_longest_grace(config), budget) if wait else 0.0
    started = time.monotonic()
    ceiling = started + longest + budget
    waited = 0.0
    deadline = started + budget
    rounds = 0
    status = "worker-busy"
    while True:
        with single_flight(root / "worker.lock") as held:
            if not held:
                return status, results
            status = "drained"
            while rounds < MAX_CLAIM_ROUNDS and time.monotonic() < deadline:
                rounds += 1
                allowance = min(longest, ceiling - time.monotonic())
                items = _claim(root, dirs, time.time() + allowance)
                if not items:
                    break
                waited += _wait_for_grace(items, allowance)
                deadline = min(started + waited + budget, ceiling)
                kinds = {item["kind"] for item in items if isinstance(item.get("kind"), str)}
                ran: set[str] = set() if skip is None else {skip}
                due = _due(config, kinds, ran, time.time() if now is None else now)
                _run_due(config, due, ran, deadline, results)
        if rounds >= MAX_CLAIM_ROUNDS or time.monotonic() >= deadline:
            return status, results
        if not _ready_pending(dirs, time.time() + min(longest, ceiling - time.monotonic())):
            return status, results


def drain_ready(config: Config, *, skip: str | None = None) -> dict[str, Any]:
    passes: list[dict[str, Any]] = []
    budget = config.package.event_budget_seconds
    try:
        status, _ = drain(config, budget=budget, results=passes, wait=False, skip=skip)
    except OSError as error:
        return {"status": "partial", "reason": f"drain-{_errname(error)}", "passes": passes}
    return {"status": status, "reason": "", "passes": passes}


def run_deferred(config: Config, *, skip: str | None = None) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    names = [n for n in read_deferred(config) if n in config.passes and n != skip]
    if skip is not None:
        _ran(config, skip)
    deadline = time.monotonic() + config.package.event_budget_seconds
    _run_due(config, [(n, "deferred") for n in names], set(), deadline, results)
    return results


def on_event(
    kind: str,
    *,
    config: Config,
    path: str | None = None,
    pid: int | None = None,
    source: str | None = None,
    now: float | None = None,
) -> TriggerResult:
    if KIND.fullmatch(kind or "") is None or kind not in config.event_kinds:
        return TriggerResult("unknown-kind", kind, reason="kind")
    origin = source or path or (f"pid:{pid}" if pid is not None else "none")
    instant = time.time() if now is None else now
    try:
        ready = classes.record_exit(config, kind=kind, pid=pid, path=path, instant=instant)
        result = _persist(kind, origin, events_root(config), instant, ready)
    except OSError as error:
        return TriggerResult("persist-failed", kind, reason=_errname(error))
    if not result.acknowledged:
        return result
    try:
        budget = config.package.event_budget_seconds
        state, result.passes = drain(config, budget=budget, now=now, results=result.passes)
    except OSError as error:
        result.status = "partial"
        result.reason = f"drain-{_errname(error)}"
        return result
    result.reason = state
    return result

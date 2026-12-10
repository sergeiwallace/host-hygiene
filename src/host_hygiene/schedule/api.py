"""Scheduler entry points the CLI calls, over the native and crontab backends."""

from __future__ import annotations

import math
import os
import sys
from dataclasses import asdict
from typing import Any

from host_hygiene import state
from host_hygiene.config import Config
from host_hygiene.schedule import cron, native
from host_hygiene.schedule.model import InstallResult, PassSpec, PassStatus

CRON = "cron"
EXIT_FAILED = 1
EXIT_UNAVAILABLE = 3
RUNNING = ("installed", "unchanged")


def pass_specs(config: Config) -> tuple[PassSpec, ...]:
    tail: list[str] = []
    if config.source is not None:
        tail += ["--config", os.path.abspath(config.source)]
    if config.profile:
        tail += ["--profile", config.profile]
    return tuple(
        PassSpec(
            name=item.name,
            every_seconds=math.ceil(item.every_seconds),
            argv=(sys.executable, "-m", "host_hygiene", "run", "--pass", item.name, *tail),
            on_low_disk="low-disk" in item.on,
            on_logon=True,
        )
        for item in config.passes.values()
    )


def _target(config: Config, platform: str | None) -> str:
    return platform or config.platform or native.current_platform()


def _uses_cron(config: Config) -> bool:
    return state.backend(config) == CRON


def _result(backend: str, platform: str, result: InstallResult, **extra: Any) -> dict[str, Any]:
    value: dict[str, Any] = {
        "backend": backend,
        "platform": platform,
        "state": result.state,
        "written": list(result.written),
        "removed": list(result.removed),
        "reason": result.reason,
        "exit_code": 0,
        **extra,
    }
    if result.state == "unavailable":
        value["state"] = f"unavailable({result.reason})"
        value["exit_code"] = EXIT_UNAVAILABLE
    elif result.state == "failed":
        value["exit_code"] = EXIT_FAILED
    return value


def _retired(result: InstallResult) -> dict[str, Any]:
    return {"state": result.state, "removed": list(result.removed), "reason": result.reason}


def render(config: Config, *, platform: str | None = None) -> dict[str, str]:
    target = _target(config, platform)
    if target == CRON:
        return {"crontab": "".join(cron.render_lines(pass_specs(config)))}
    return native.render(pass_specs(config), target)


def install(config: Config, *, platform: str | None = None) -> dict[str, Any]:
    target = _target(config, platform)
    if target == CRON:
        result = cron.install(pass_specs(config))
        if result.state not in RUNNING:
            return _result(CRON, CRON, result)
        return _result(CRON, CRON, result, retired=_retired(native.remove()))
    result = native.install(pass_specs(config), target)
    if result.state not in RUNNING or target == "windows":
        return _result("native", target, result)
    return _result("native", target, result, retired=_retired(cron.remove()))


def remove(config: Config) -> dict[str, Any]:
    if _uses_cron(config):
        return _result(CRON, CRON, cron.remove())
    target = _target(config, None)
    return _result("native", target, native.remove(target))


def _status_value(
    config: Config, backend: str, platform: str, rows: list[PassStatus], reason: str
) -> dict[str, Any]:
    found = {row.name: row for row in rows}
    passes = [asdict(row) for row in rows]
    missing = [name for name in config.passes if name not in found]
    passes += [
        asdict(PassStatus(name, "", False, "not-installed", "no unit for this pass"))
        for name in missing
    ]
    value: dict[str, Any] = {"backend": backend, "platform": platform, "passes": passes}
    if reason:
        value.update(state=f"unavailable({reason})", exit_code=EXIT_UNAVAILABLE)
    elif missing or any(not row.loaded for row in rows):
        value.update(state="incomplete", exit_code=EXIT_FAILED)
    else:
        value.update(state="scheduled", exit_code=0)
    return value


def status(config: Config) -> dict[str, Any]:
    if _uses_cron(config):
        reason, rows = cron.status()
        return _status_value(config, CRON, CRON, rows, reason)
    target = _target(config, None)
    rows = native.status(target)
    unreachable = next((row.detail for row in rows if row.state == "unavailable"), "")
    return _status_value(config, "native", target, rows, unreachable)


def kick(config: Config, pass_name: str) -> dict[str, Any]:
    if pass_name not in config.passes:
        raise ValueError(f"unknown pass {pass_name!r}")
    if _uses_cron(config):
        spec = next(spec for spec in pass_specs(config) if spec.name == pass_name)
        result = cron.kick(spec)
        backend, platform = CRON, CRON
    else:
        platform = _target(config, None)
        result = native.kick(pass_name, platform)
        backend = "native"
    value: dict[str, Any] = {"backend": backend, "platform": platform, **asdict(result)}
    if result.state == "unavailable":
        value.update(state=f"unavailable({result.reason})", exit_code=EXIT_UNAVAILABLE)
    else:
        value["exit_code"] = 0 if result.state == "started" else EXIT_FAILED
    return value

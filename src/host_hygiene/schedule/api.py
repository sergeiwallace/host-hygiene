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
RUNNING = ("installed", "unchanged", "unchanged-unverified")
GONE = ("removed", "unchanged")
LINGER_WARNING = (
    "linger is off for this user: systemd user timers stop at logout;"
    " run `loginctl enable-linger` to keep them running"
)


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
            argv=(
                sys.executable,
                "-m",
                "host_hygiene",
                "run",
                "--pass",
                item.name,
                "--scheduled",
                *tail,
            ),
            on_low_disk="low-disk" in item.on,
            on_logon=True,
            timeout_seconds=math.ceil(
                item.time_budget_seconds + config.package.unit_timeout_margin_seconds
            ),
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


def _install_cron(config: Config) -> dict[str, Any]:
    specs = pass_specs(config)
    cron.render_lines(specs)
    reachable = cron.read()
    if reachable.reason:
        return _result(CRON, CRON, InstallResult("unavailable", reason=reachable.reason))
    retired = native.remove()
    if retired.state not in ("removed", "unchanged"):
        refused = InstallResult(
            "failed",
            reason="native units this package installed are still on disk and could not be"
            f" removed, so cron does not take over: {retired.reason}",
        )
        return _result(CRON, CRON, refused, retired=_retired(retired))
    return _result(CRON, CRON, cron.install(specs), retired=_retired(retired))


def install(config: Config, *, platform: str | None = None) -> dict[str, Any]:
    target = _target(config, platform)
    if target == CRON:
        return _install_cron(config)
    result = native.install(pass_specs(config), target)
    if result.state not in RUNNING or target == "windows":
        return _result("native", target, result)
    retired = cron.remove()
    value = _result("native", target, result, retired=_retired(retired))
    if retired.state == "failed":
        value.update(
            exit_code=EXIT_FAILED,
            reason=f"native units installed, but the old crontab lines remain: {retired.reason}",
        )
    return value


def native_units(config: Config) -> list[str]:
    return native.installed_units(_target(config, None))


def remove(config: Config) -> dict[str, Any]:
    target = _target(config, None)
    native_result = native.remove(target)
    cron_result = cron.remove()
    problems = []
    if native_result.state not in GONE:
        problems.append(f"native units remain: {native_result.reason}")
    cron_owed = _uses_cron(config) or cron_result.state == "failed"
    if cron_result.state not in GONE and cron_owed:
        problems.append(f"crontab lines remain: {cron_result.reason}")
    removed = [*native_result.removed, *cron_result.removed]
    if problems:
        state_name, exit_code = "failed", EXIT_FAILED
    else:
        state_name, exit_code = ("removed" if removed else "unchanged"), 0
    return {
        "backend": state.backend(config),
        "platform": target,
        "state": state_name,
        "removed": removed,
        "reason": "; ".join(problems),
        "mechanisms": {"native": _retired(native_result), "cron": _retired(cron_result)},
        "exit_code": exit_code,
    }


def _status_value(
    config: Config, backend: str, platform: str, rows: list[PassStatus], reason: str
) -> dict[str, Any]:
    value: dict[str, Any] = {"backend": backend, "platform": platform, "warnings": []}
    if reason:
        value["passes"] = [
            asdict(PassStatus(name, "", False, "unknown", reason)) for name in config.passes
        ]
        value.update(state="unknown", reason=reason, exit_code=EXIT_FAILED)
        return value
    found = {row.name: row for row in rows}
    passes = [asdict(row) for row in rows]
    missing = [name for name in config.passes if name not in found]
    passes += [
        asdict(PassStatus(name, "", False, "not-installed", "no unit for this pass"))
        for name in missing
    ]
    value["passes"] = passes
    if missing or any(not row.loaded for row in rows):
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
    value = _status_value(config, "native", target, rows, unreachable)
    if target == "linux" and native.linux_lingering() is False:
        value["warnings"].append(LINGER_WARNING)
    return value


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

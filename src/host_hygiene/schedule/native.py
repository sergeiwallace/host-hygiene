"""The PassSpec engine: render one pass table to the native per-user scheduler and manage it."""

from __future__ import annotations

import getpass
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from host_hygiene import delete, state
from host_hygiene.schedule.backend import Backend
from host_hygiene.schedule.linux import LinuxBackend
from host_hygiene.schedule.macos import MacosBackend
from host_hygiene.schedule.model import (
    DEFAULT_LABEL_PREFIX,
    CommandResult,
    InstallResult,
    KickResult,
    PassSpec,
    PassStatus,
    Platform,
    Runner,
    describe_failure,
    validate_label_prefix,
    validate_name,
    validate_passes,
)
from host_hygiene.schedule.windows import WindowsBackend

COMMAND_TIMEOUT_SECONDS = 60
LINGER_DIR = Path("/var/lib/systemd/linger")


def subprocess_runner(argv: Sequence[str]) -> CommandResult:
    try:
        completed = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        return CommandResult(127, "", f"{argv[0]}: command not found")
    except subprocess.TimeoutExpired:
        return CommandResult(124, "", f"timed out after {COMMAND_TIMEOUT_SECONDS}s")
    except OSError as error:
        return CommandResult(126, "", str(error))
    return CommandResult(completed.returncode, completed.stdout or "", completed.stderr or "")


_runner: Runner = subprocess_runner


def set_runner(runner: Runner) -> Runner:
    global _runner
    previous = _runner
    _runner = runner
    return previous


def linux_lingering() -> bool | None:
    user = getpass.getuser()
    result = _runner(("loginctl", "show-user", user, "--property=Linger"))
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            if line.startswith("Linger="):
                return line.split("=", 1)[1].strip() == "yes"
    if LINGER_DIR.is_dir():
        return (LINGER_DIR / user).exists()
    return None


def current_platform() -> Platform:
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform in ("win32", "cygwin"):
        return "windows"
    raise ValueError(f"no scheduler backend for platform {sys.platform!r}")


def _backend(platform: Platform | None) -> Backend:
    target = platform if platform is not None else current_platform()
    if target == "linux":
        return LinuxBackend()
    if target == "macos":
        return MacosBackend()
    if target == "windows":
        return WindowsBackend()
    raise ValueError(f"unknown platform {target!r}")


def _prefix(backend: Backend, label_prefix: str) -> str:
    prefix = backend.effective_prefix(label_prefix)
    validate_label_prefix(prefix)
    return prefix


def _render(backend: Backend, passes: Sequence[PassSpec], prefix: str) -> dict[str, str]:
    validate_passes(passes)
    rendered: dict[str, str] = {}
    for spec in passes:
        rendered.update(backend.render_pass(spec, prefix))
    return rendered


def render(
    passes: Sequence[PassSpec], platform: Platform, *, label_prefix: str = DEFAULT_LABEL_PREFIX
) -> dict[str, str]:
    backend = _backend(platform)
    return _render(backend, passes, _prefix(backend, label_prefix))


def _write(path: Path, content: bytes) -> None:
    staging = path.with_name(f".{path.name}.tmp")
    staging.write_bytes(content)
    state.replace_file(staging, path)


def _reconcile(
    backend: Backend, passes: Sequence[PassSpec], prefix: str, *, dry_run: bool, changed_state: str
) -> InstallResult:
    rendered = _render(backend, passes, prefix)
    directory = backend.unit_dir()
    wanted = {spec.name for spec in passes}
    existing = backend.installed(prefix)
    stale_names = sorted(set(existing) - wanted)
    stale_paths = [path for name in stale_names for path in existing[name]]

    pending: dict[Path, bytes] = {}
    changed_names: list[str] = []
    for spec in passes:
        for filename in backend.filenames(spec.name, prefix):
            path = directory / filename
            content = backend.encode(rendered[filename])
            if not path.is_file() or path.read_bytes() != content:
                pending[path] = content
                if spec.name not in changed_names:
                    changed_names.append(spec.name)

    if not pending and not stale_paths and not passes:
        return InstallResult("unchanged")

    probe = backend.probe()
    reachable = _runner(probe)
    if reachable.returncode != 0:
        reason = describe_failure(probe, reachable)
        if not passes or not existing:
            return InstallResult("unavailable", reason=reason)
        if not pending and not stale_paths:
            return InstallResult("unchanged-unverified", reason=reason)
        return InstallResult(
            "failed",
            reason="this package's units on disk differ from the pass table and the user"
            f" scheduler did not answer, so nothing was changed: {reason}",
        )
    if not pending and not stale_paths:
        return InstallResult("unchanged")

    written = tuple(str(path) for path in pending)
    removed = tuple(str(path) for path in stale_paths)
    if dry_run:
        return InstallResult(changed_state, written, removed, reason="dry-run")

    for command in backend.deactivate(stale_names, prefix):
        _runner(command.argv)
    removed = tuple(str(path) for path in stale_paths if delete.remove_state_file(path, directory))

    for extra in (directory, *backend.extra_dirs()):
        extra.mkdir(parents=True, exist_ok=True)
    for path, content in pending.items():
        _write(path, content)

    for command in backend.activate(changed_names, prefix):
        result = _runner(command.argv)
        if command.must_succeed and result.returncode != 0:
            return InstallResult("failed", written, removed, describe_failure(command.argv, result))
    return InstallResult(changed_state, written, removed)


def install(
    passes: Sequence[PassSpec],
    platform: Platform | None = None,
    *,
    label_prefix: str = DEFAULT_LABEL_PREFIX,
    dry_run: bool = False,
) -> InstallResult:
    backend = _backend(platform)
    return _reconcile(
        backend, passes, _prefix(backend, label_prefix), dry_run=dry_run, changed_state="installed"
    )


def remove(
    platform: Platform | None = None,
    *,
    label_prefix: str = DEFAULT_LABEL_PREFIX,
    dry_run: bool = False,
) -> InstallResult:
    backend = _backend(platform)
    return _reconcile(
        backend, (), _prefix(backend, label_prefix), dry_run=dry_run, changed_state="removed"
    )


def installed_units(
    platform: Platform | None = None, *, label_prefix: str = DEFAULT_LABEL_PREFIX
) -> list[str]:
    backend = _backend(platform)
    found = backend.installed(_prefix(backend, label_prefix))
    return sorted(str(path) for paths in found.values() for path in paths)


def status(
    platform: Platform | None = None, *, label_prefix: str = DEFAULT_LABEL_PREFIX
) -> list[PassStatus]:
    backend = _backend(platform)
    prefix = _prefix(backend, label_prefix)
    names = sorted(backend.installed(prefix))
    if not names:
        return []
    probe = backend.probe()
    reachable = _runner(probe)
    if reachable.returncode != 0:
        reason = describe_failure(probe, reachable)
        return [
            PassStatus(name, backend.label(name, prefix), False, "unavailable", reason)
            for name in names
        ]
    statuses = []
    for name in names:
        loaded, state, detail = backend.parse_status(_runner(backend.status_command(name, prefix)))
        statuses.append(PassStatus(name, backend.label(name, prefix), loaded, state, detail))
    return statuses


def kick(
    name: str, platform: Platform | None = None, *, label_prefix: str = DEFAULT_LABEL_PREFIX
) -> KickResult:
    validate_name(name)
    backend = _backend(platform)
    prefix = _prefix(backend, label_prefix)
    if name not in backend.installed(prefix):
        return KickResult(
            name, "not-installed", f"no unit file for pass {name!r} in {backend.unit_dir()}"
        )
    command = backend.kick_command(name, prefix)
    result = _runner(command)
    if result.returncode != 0:
        return KickResult(name, "failed", describe_failure(command, result))
    return KickResult(name, "started")

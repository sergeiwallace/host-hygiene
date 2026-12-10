"""Per-user crontab lines, the fallback where no native user scheduler answers."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import zlib
from collections.abc import Sequence
from dataclasses import dataclass

from host_hygiene.schedule.model import (
    DEFAULT_LABEL_PREFIX,
    InstallResult,
    KickResult,
    PassSpec,
    PassStatus,
    validate_label_prefix,
    validate_name,
    validate_passes,
)

CRONTAB_TIMEOUT_SECONDS = 30
NO_CRONTAB = b"no crontab for"
MINUTE = 60
HOUR = 60 * MINUTE
DAY = 24 * HOUR


@dataclass(frozen=True)
class CrontabRead:
    content: bytes
    reason: str = ""


def _crontab(*args: str, stdin: bytes | None = None) -> tuple[int, bytes, bytes]:
    if os.name == "nt":
        return 127, b"", b"cron is not available on Windows"
    executable = shutil.which("crontab")
    if executable is None:
        return 127, b"", b"crontab: command not found"
    try:
        completed = subprocess.run(
            [executable, *args],
            input=stdin if stdin is not None else b"",
            capture_output=True,
            timeout=CRONTAB_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return 124, b"", f"crontab timed out after {CRONTAB_TIMEOUT_SECONDS}s".encode()
    except OSError as error:
        return 126, b"", str(error).encode()
    return completed.returncode, completed.stdout, completed.stderr


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace").strip()


def read() -> CrontabRead:
    code, out, err = _crontab("-l")
    if code == 0:
        return CrontabRead(out)
    if code == 1 and NO_CRONTAB in err:
        return CrontabRead(b"")
    message = _text(err or out)
    reason = f"crontab -l: exit {code}: {message}" if message else f"crontab -l: exit {code}"
    return CrontabRead(b"", reason)


def _marker(prefix: str) -> re.Pattern[bytes]:
    return re.compile(rb" # " + re.escape(prefix.encode()) + rb":([a-z0-9-]+)\r?\n?\Z")


def own_name(line: bytes, prefix: str) -> str | None:
    found = _marker(prefix).search(line)
    return found.group(1).decode() if found else None


def expression(spec: PassSpec) -> str:
    spread = zlib.crc32(spec.name.encode())
    if spec.every_seconds < HOUR:
        return f"*/{max(1, spec.every_seconds // MINUTE)} * * * *"
    minute = spread % 60
    if spec.every_seconds < DAY:
        return f"{minute} */{spec.every_seconds // HOUR} * * *"
    hour = (spread // 60) % 24
    days = spec.every_seconds // DAY
    return f"{minute} {hour} {'*' if days == 1 else f'*/{days}'} * *"


def command(argv: Sequence[str]) -> str:
    return shlex.join(argv).replace("%", "\\%")


def render_lines(passes: Sequence[PassSpec], prefix: str = DEFAULT_LABEL_PREFIX) -> list[str]:
    validate_passes(passes)
    validate_label_prefix(prefix)
    if any("\n" in part or "\r" in part for spec in passes for part in spec.argv):
        raise ValueError("a crontab line cannot carry a newline in argv")
    return [f"{expression(spec)} {command(spec.argv)} # {prefix}:{spec.name}\n" for spec in passes]


def _write(content: bytes) -> str:
    code, out, err = _crontab("-", stdin=content)
    if code == 0:
        return ""
    message = _text(err or out)
    return f"crontab -: exit {code}: {message}" if message else f"crontab -: exit {code}"


def _reconcile(
    rendered: list[str], prefix: str, *, dry_run: bool, changed_state: str
) -> InstallResult:
    current = read()
    if current.reason:
        return InstallResult("unavailable", reason=current.reason)
    lines = current.content.splitlines(keepends=True)
    owned = {name: line for line in lines if (name := own_name(line, prefix)) is not None}
    kept = [line for line in lines if own_name(line, prefix) is None]
    if kept and not kept[-1].endswith(b"\n"):
        kept[-1] += b"\n"
    wanted = {own_name(line.encode(), prefix): line.encode() for line in rendered}
    content = b"".join(kept) + b"".join(wanted.values())
    if content == current.content:
        return InstallResult("unchanged")
    written = tuple(f"crontab:{name}" for name, line in wanted.items() if owned.get(name) != line)
    removed = tuple(f"crontab:{name}" for name in owned if name not in wanted)
    if dry_run:
        return InstallResult(changed_state, written, removed, reason="dry-run")
    failure = _write(content)
    if failure:
        return InstallResult("failed", written, removed, failure)
    return InstallResult(changed_state, written, removed)


def install(
    passes: Sequence[PassSpec], *, label_prefix: str = DEFAULT_LABEL_PREFIX, dry_run: bool = False
) -> InstallResult:
    rendered = render_lines(passes, label_prefix)
    return _reconcile(rendered, label_prefix, dry_run=dry_run, changed_state="installed")


def remove(*, label_prefix: str = DEFAULT_LABEL_PREFIX, dry_run: bool = False) -> InstallResult:
    validate_label_prefix(label_prefix)
    return _reconcile([], label_prefix, dry_run=dry_run, changed_state="removed")


def status(*, label_prefix: str = DEFAULT_LABEL_PREFIX) -> tuple[str, list[PassStatus]]:
    validate_label_prefix(label_prefix)
    current = read()
    if current.reason:
        return current.reason, []
    rows = []
    for line in current.content.splitlines(keepends=True):
        name = own_name(line, label_prefix)
        if name is not None:
            schedule = " ".join(line.decode("utf-8", errors="replace").split()[:5])
            rows.append(PassStatus(name, f"{label_prefix}:{name}", True, "scheduled", schedule))
    return "", sorted(rows, key=lambda row: row.name)


def kick(spec: PassSpec, *, label_prefix: str = DEFAULT_LABEL_PREFIX) -> KickResult:
    validate_name(spec.name)
    reason, rows = status(label_prefix=label_prefix)
    if reason:
        return KickResult(spec.name, "unavailable", reason)
    if spec.name not in {row.name for row in rows}:
        return KickResult(spec.name, "not-installed", f"no crontab line for pass {spec.name!r}")
    try:
        subprocess.Popen(
            list(spec.argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as error:
        return KickResult(spec.name, "failed", str(error))
    return KickResult(spec.name, "started")

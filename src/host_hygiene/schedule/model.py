"""Value types shared by the scheduler API and its per-OS backends."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal

Platform = Literal["linux", "macos", "windows"]

DEFAULT_LABEL_PREFIX = "host-hygiene"
MINIMUM_EVERY_SECONDS = 60
PASS_NAME = re.compile(r"[a-z0-9-]+")
LABEL_PREFIX = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


@dataclass(frozen=True)
class PassSpec:
    name: str
    every_seconds: int
    argv: tuple[str, ...]
    on_low_disk: bool = False
    on_logon: bool = False
    timeout_seconds: int | None = None

    @property
    def stop_after_seconds(self) -> int:
        """How long the OS scheduler lets one run take before it stops it."""
        return self.every_seconds if self.timeout_seconds is None else self.timeout_seconds


@dataclass(frozen=True)
class InstallResult:
    state: str
    written: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    reason: str = ""


@dataclass(frozen=True)
class PassStatus:
    name: str
    label: str
    loaded: bool
    state: str
    detail: str = ""


@dataclass(frozen=True)
class KickResult:
    name: str
    state: str
    reason: str = ""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


@dataclass(frozen=True)
class Command:
    argv: tuple[str, ...]
    must_succeed: bool = True


Runner = Callable[[Sequence[str]], CommandResult]


def validate_name(name: str) -> None:
    if not isinstance(name, str) or not PASS_NAME.fullmatch(name):
        raise ValueError(f"pass name {name!r} must match [a-z0-9-]+")


def validate_label_prefix(prefix: str) -> None:
    if not isinstance(prefix, str) or not LABEL_PREFIX.fullmatch(prefix):
        raise ValueError(f"label prefix {prefix!r} must match [A-Za-z0-9][A-Za-z0-9._-]*")


def validate_passes(passes: Sequence[PassSpec]) -> None:
    seen: set[str] = set()
    for spec in passes:
        validate_name(spec.name)
        if spec.name in seen:
            raise ValueError(f"pass name {spec.name!r} appears more than once")
        seen.add(spec.name)
        every = spec.every_seconds
        if isinstance(every, bool) or not isinstance(every, int) or every < MINIMUM_EVERY_SECONDS:
            raise ValueError(
                f"pass {spec.name!r}: every_seconds must be an integer >= {MINIMUM_EVERY_SECONDS}"
            )
        if not spec.argv or not all(isinstance(part, str) for part in spec.argv):
            raise ValueError(f"pass {spec.name!r}: argv must be a non-empty tuple of strings")
        if any("\0" in part for part in spec.argv):
            raise ValueError(f"pass {spec.name!r}: argv must not contain NUL")


def describe_failure(argv: Sequence[str], result: CommandResult) -> str:
    message = (result.stderr or result.stdout).strip()
    text = f"{' '.join(argv)}: exit {result.returncode}"
    return f"{text}: {message}" if message else text

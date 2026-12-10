"""launchd LaunchAgent property lists."""

from __future__ import annotations

import os
import plistlib
import posixpath
import re
from collections.abc import Sequence
from pathlib import Path

from host_hygiene.schedule.backend import Backend
from host_hygiene.schedule.model import DEFAULT_LABEL_PREFIX, Command, CommandResult, PassSpec

MACOS_DEFAULT_LABEL_PREFIX = "io.github.host-hygiene"
PACKAGE_DIR_NAME = "host-hygiene"
LAUNCHD_STATE = re.compile(r"^\s*state = (.+)$", re.MULTILINE)
LAUNCHD_LAST_EXIT = re.compile(r"^\s*last exit code = (.+)$", re.MULTILINE)


def gui_domain() -> str:
    getuid = getattr(os, "getuid", None)
    return f"gui/{getuid() if getuid is not None else 0}"


def state_dir() -> str:
    return posixpath.join(str(Path.home()), "Library", "Application Support", PACKAGE_DIR_NAME)


def log_dir() -> str:
    return posixpath.join(state_dir(), "logs")


class MacosBackend(Backend):
    def effective_prefix(self, label_prefix: str) -> str:
        return MACOS_DEFAULT_LABEL_PREFIX if label_prefix == DEFAULT_LABEL_PREFIX else label_prefix

    def unit_dir(self) -> Path:
        return Path.home() / "Library" / "LaunchAgents"

    def extra_dirs(self) -> tuple[Path, ...]:
        return (Path(log_dir()),)

    def separator(self) -> str:
        return "."

    def suffixes(self) -> tuple[str, ...]:
        return (".plist",)

    def filenames(self, name: str, prefix: str) -> tuple[str, ...]:
        return (f"{self.label(name, prefix)}.plist",)

    def label(self, name: str, prefix: str) -> str:
        return f"{prefix}.{name}"

    def render_pass(self, spec: PassSpec, prefix: str) -> dict[str, str]:
        label = self.label(spec.name, prefix)
        document = {
            "Label": label,
            "ProgramArguments": list(spec.argv),
            "StartInterval": spec.every_seconds,
            "RunAtLoad": True,
            "LowPriorityIO": True,
            "Nice": 10,
            "ProcessType": "Background",
            "StandardOutPath": posixpath.join(log_dir(), f"{label}.out.log"),
            "StandardErrorPath": posixpath.join(log_dir(), f"{label}.err.log"),
        }
        text = plistlib.dumps(document, sort_keys=False).decode("utf-8")
        return {self.filenames(spec.name, prefix)[0]: text}

    def probe(self) -> tuple[str, ...]:
        return ("launchctl", "print", gui_domain())

    def activate(self, names: Sequence[str], prefix: str) -> list[Command]:
        commands: list[Command] = []
        for name in names:
            plist = str(self.unit_dir() / self.filenames(name, prefix)[0])
            commands.append(
                Command(
                    ("launchctl", "bootout", f"{gui_domain()}/{self.label(name, prefix)}"),
                    must_succeed=False,
                )
            )
            commands.append(Command(("launchctl", "bootstrap", gui_domain(), plist)))
        return commands

    def deactivate(self, names: Sequence[str], prefix: str) -> list[Command]:
        return [
            Command(
                ("launchctl", "bootout", f"{gui_domain()}/{self.label(name, prefix)}"),
                must_succeed=False,
            )
            for name in names
        ]

    def status_command(self, name: str, prefix: str) -> tuple[str, ...]:
        return ("launchctl", "print", f"{gui_domain()}/{self.label(name, prefix)}")

    def parse_status(self, result: CommandResult) -> tuple[bool, str, str]:
        if result.returncode != 0:
            return False, "not-loaded", (result.stderr or result.stdout).strip()
        state = LAUNCHD_STATE.search(result.stdout)
        last_exit = LAUNCHD_LAST_EXIT.search(result.stdout)
        detail = f"last exit code = {last_exit.group(1).strip()}" if last_exit else ""
        return True, state.group(1).strip() if state else "loaded", detail

    def kick_command(self, name: str, prefix: str) -> tuple[str, ...]:
        return ("launchctl", "kickstart", f"{gui_domain()}/{self.label(name, prefix)}")

"""systemd user timer and service units."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from host_hygiene.schedule.backend import Backend
from host_hygiene.schedule.model import Command, CommandResult, PassSpec

SYSTEMCTL = ("systemctl", "--user")
RANDOMIZED_DELAY_CAP_SECONDS = 30


def quote_exec_argument(argument: str) -> str:
    escaped = (
        argument.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("%", "%%")
        .replace("$", "$$")
    )
    return f'"{escaped}"'


class LinuxBackend(Backend):
    def unit_dir(self) -> Path:
        config_home = os.environ.get("XDG_CONFIG_HOME", "")
        base = (
            Path(config_home)
            if config_home and os.path.isabs(config_home)
            else Path.home() / ".config"
        )
        return base / "systemd" / "user"

    def suffixes(self) -> tuple[str, ...]:
        return (".service", ".timer")

    def filenames(self, name: str, prefix: str) -> tuple[str, ...]:
        return (f"{prefix}-{name}.service", f"{prefix}-{name}.timer")

    def label(self, name: str, prefix: str) -> str:
        return f"{prefix}-{name}.timer"

    def render_pass(self, spec: PassSpec, prefix: str) -> dict[str, str]:
        service_name, timer_name = self.filenames(spec.name, prefix)
        exec_start = " ".join(quote_exec_argument(part) for part in spec.argv)
        delay = min(RANDOMIZED_DELAY_CAP_SECONDS, spec.every_seconds // 10)
        service = (
            "[Unit]\n"
            f"Description={prefix} pass {spec.name}\n"
            "\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"ExecStart={exec_start}\n"
            "Nice=10\n"
            "IOSchedulingClass=idle\n"
            f"TimeoutStartSec={spec.stop_after_seconds}s\n"
        )
        timer = (
            "[Unit]\n"
            f"Description={prefix} pass {spec.name} schedule\n"
            "\n"
            "[Timer]\n"
            "OnActiveSec=2min\n"
            f"OnUnitActiveSec={spec.every_seconds}s\n"
            "Persistent=true\n"
            f"RandomizedDelaySec={delay}s\n"
            f"Unit={service_name}\n"
            "\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
        )
        return {service_name: service, timer_name: timer}

    def probe(self) -> tuple[str, ...]:
        return (*SYSTEMCTL, "show", "--property=Version")

    def activate(self, names: Sequence[str], prefix: str) -> list[Command]:
        commands = [Command((*SYSTEMCTL, "daemon-reload"))]
        commands += [
            Command((*SYSTEMCTL, "enable", "--now", self.label(name, prefix))) for name in names
        ]
        return commands

    def deactivate(self, names: Sequence[str], prefix: str) -> list[Command]:
        return [
            Command((*SYSTEMCTL, "disable", "--now", self.label(name, prefix)), must_succeed=False)
            for name in names
        ]

    def status_command(self, name: str, prefix: str) -> tuple[str, ...]:
        return (
            *SYSTEMCTL,
            "show",
            self.label(name, prefix),
            "--property=LoadState",
            "--property=ActiveState",
            "--property=UnitFileState",
        )

    def parse_status(self, result: CommandResult) -> tuple[bool, str, str]:
        if result.returncode != 0:
            return False, "unknown", (result.stderr or result.stdout).strip()
        fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        loaded = fields.get("LoadState") == "loaded"
        detail = f"UnitFileState={fields.get('UnitFileState', '')}"
        return loaded, fields.get("ActiveState", "unknown"), detail

    def kick_command(self, name: str, prefix: str) -> tuple[str, ...]:
        return (*SYSTEMCTL, "start", "--no-block", f"{prefix}-{name}.service")

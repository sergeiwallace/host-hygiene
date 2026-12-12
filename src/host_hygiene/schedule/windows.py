"""Windows Task Scheduler task definitions."""

from __future__ import annotations

import codecs
import csv
import getpass
import io
import os
import subprocess
from collections.abc import Sequence
from pathlib import Path
from xml.sax.saxutils import escape

from host_hygiene.schedule.backend import Backend
from host_hygiene.schedule.model import Command, CommandResult, PassSpec

TASK_NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"
START_BOUNDARY = "2026-01-01T00:00:00"
BELOW_NORMAL_PRIORITY = 7
MAXIMUM_REPETITION_SECONDS = 31 * 24 * 60 * 60
PACKAGE_DIR_NAME = "host-hygiene"


def windows_user_id() -> str:
    username = os.environ.get("USERNAME") or getpass.getuser()
    domain = os.environ.get("USERDOMAIN", "")
    return f"{domain}\\{username}" if domain else username


def state_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA", "")
    base = Path(local) if local else Path.home() / "AppData" / "Local"
    return base / PACKAGE_DIR_NAME


class WindowsBackend(Backend):
    def unit_dir(self) -> Path:
        return state_dir() / "schedule"

    def suffixes(self) -> tuple[str, ...]:
        return (".xml",)

    def filenames(self, name: str, prefix: str) -> tuple[str, ...]:
        return (f"{prefix}-{name}.xml",)

    def label(self, name: str, prefix: str) -> str:
        return f"\\{prefix}\\{name}"

    def encode(self, text: str) -> bytes:
        return codecs.BOM_UTF16_LE + text.encode("utf-16-le")

    def render_pass(self, spec: PassSpec, prefix: str) -> dict[str, str]:
        if spec.every_seconds > MAXIMUM_REPETITION_SECONDS:
            raise ValueError(f"pass {spec.name!r}: Task Scheduler repeats at most every 31 days")
        interval = f"PT{spec.every_seconds}S"
        triggers = [
            "    <TimeTrigger>\n"
            "      <Enabled>true</Enabled>\n"
            f"      <StartBoundary>{START_BOUNDARY}</StartBoundary>\n"
            "      <Repetition>\n"
            f"        <Interval>{interval}</Interval>\n"
            "        <StopAtDurationEnd>false</StopAtDurationEnd>\n"
            "      </Repetition>\n"
            "    </TimeTrigger>\n",
            "    <RegistrationTrigger>\n"
            "      <Enabled>true</Enabled>\n"
            "    </RegistrationTrigger>\n",
        ]
        if spec.on_logon:
            triggers.append(
                "    <LogonTrigger>\n"
                "      <Enabled>true</Enabled>\n"
                f"      <UserId>{escape(windows_user_id())}</UserId>\n"
                "    </LogonTrigger>\n"
            )
        arguments = subprocess.list2cmdline(spec.argv[1:])
        text = (
            '<?xml version="1.0" encoding="UTF-16"?>\n'
            f'<Task version="1.2" xmlns="{TASK_NAMESPACE}">\n'
            "  <RegistrationInfo>\n"
            f"    <Description>{escape(prefix)} pass {spec.name}</Description>\n"
            f"    <URI>{escape(self.label(spec.name, prefix))}</URI>\n"
            "  </RegistrationInfo>\n"
            "  <Triggers>\n"
            f"{''.join(triggers)}"
            "  </Triggers>\n"
            "  <Principals>\n"
            '    <Principal id="Author">\n'
            "      <LogonType>InteractiveToken</LogonType>\n"
            "      <RunLevel>LeastPrivilege</RunLevel>\n"
            "    </Principal>\n"
            "  </Principals>\n"
            "  <Settings>\n"
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
            "    <StartWhenAvailable>true</StartWhenAvailable>\n"
            "    <Enabled>true</Enabled>\n"
            f"    <ExecutionTimeLimit>PT{spec.stop_after_seconds}S</ExecutionTimeLimit>\n"
            f"    <Priority>{BELOW_NORMAL_PRIORITY}</Priority>\n"
            "  </Settings>\n"
            '  <Actions Context="Author">\n'
            "    <Exec>\n"
            f"      <Command>{escape(spec.argv[0])}</Command>\n"
            + (f"      <Arguments>{escape(arguments)}</Arguments>\n" if arguments else "")
            + "    </Exec>\n"
            "  </Actions>\n"
            "</Task>\n"
        )
        return {self.filenames(spec.name, prefix)[0]: text}

    def probe(self) -> tuple[str, ...]:
        return ("schtasks", "/Query", "/FO", "CSV", "/NH")

    def activate(self, names: Sequence[str], prefix: str) -> list[Command]:
        return [
            Command(
                (
                    "schtasks",
                    "/Create",
                    "/XML",
                    str(self.unit_dir() / self.filenames(name, prefix)[0]),
                    "/TN",
                    self.label(name, prefix),
                    "/F",
                )
            )
            for name in names
        ]

    def deactivate(self, names: Sequence[str], prefix: str) -> list[Command]:
        return [
            Command(
                ("schtasks", "/Delete", "/TN", self.label(name, prefix), "/F"), must_succeed=False
            )
            for name in names
        ]

    def status_command(self, name: str, prefix: str) -> tuple[str, ...]:
        return ("schtasks", "/Query", "/TN", self.label(name, prefix), "/FO", "CSV", "/NH")

    def parse_status(self, result: CommandResult) -> tuple[bool, str, str]:
        if result.returncode != 0:
            return False, "not-registered", (result.stderr or result.stdout).strip()
        rows = [row for row in csv.reader(io.StringIO(result.stdout)) if len(row) >= 3]
        if not rows:
            return True, "unknown", result.stdout.strip()
        _task, next_run, task_state = rows[0][:3]
        return True, task_state.strip().lower(), f"next run {next_run.strip()}"

    def kick_command(self, name: str, prefix: str) -> tuple[str, ...]:
        return ("schtasks", "/Run", "/TN", self.label(name, prefix))

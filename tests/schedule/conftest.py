"""Shared pass table, isolated home and recording scheduler runner."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from host_hygiene.schedule import CommandResult, PassSpec, set_runner

PYTHON = "/opt/example/bin/python3"
CONFIG = "/srv/example config/host-hygiene.toml"

PASS_TABLE = (
    PassSpec(
        name="fast",
        every_seconds=300,
        argv=(PYTHON, "-m", "host_hygiene", "run", "--pass", "fast", "--config", CONFIG),
        on_low_disk=True,
    ),
    PassSpec(
        name="daily",
        every_seconds=86400,
        argv=(PYTHON, "-m", "host_hygiene", "run", "--pass", "daily", "--config", CONFIG),
        on_logon=True,
    ),
)


@dataclass
class RecordingRunner:
    calls: list[tuple[str, ...]] = field(default_factory=list)
    responses: dict[tuple[str, ...], CommandResult] = field(default_factory=dict)

    def respond(self, argv: Sequence[str], result: CommandResult) -> None:
        self.responses[tuple(argv)] = result

    def __call__(self, argv: Sequence[str]) -> CommandResult:
        key = tuple(argv)
        self.calls.append(key)
        return self.responses.get(key, CommandResult(0))


@pytest.fixture
def pass_table() -> tuple[PassSpec, ...]:
    return PASS_TABLE


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setenv("USERPROFILE", str(home_dir))
    monkeypatch.setenv("LOCALAPPDATA", str(home_dir / "AppData" / "Local"))
    monkeypatch.setenv("USERDOMAIN", "EXAMPLE-HOST")
    monkeypatch.setenv("USERNAME", "example-user")
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    return home_dir


@pytest.fixture
def runner() -> Iterator[RecordingRunner]:
    recording = RecordingRunner()
    previous = set_runner(recording)
    try:
        yield recording
    finally:
        set_runner(previous)

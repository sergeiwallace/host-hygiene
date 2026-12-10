"""Shared pass table, isolated home and recording scheduler runner."""

from __future__ import annotations

import os
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from host_hygiene.schedule import native
from host_hygiene.schedule.native import CommandResult, PassSpec, set_runner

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


FAKE_CRONTAB = """#!/bin/sh
store="$HOST_HYGIENE_TEST_CRONTAB"
echo "$*" >> "$store.calls"
if [ -n "$HOST_HYGIENE_TEST_CRONTAB_FAIL" ]; then
  echo "$HOST_HYGIENE_TEST_CRONTAB_FAIL" >&2
  exit 1
fi
if [ "$1" = "-" ] && [ -n "$HOST_HYGIENE_TEST_CRONTAB_WRITE_FAIL" ]; then
  cat > /dev/null
  echo "$HOST_HYGIENE_TEST_CRONTAB_WRITE_FAIL" >&2
  exit 1
fi
case "$1" in
  -l)
    if [ -f "$store" ]; then cat "$store"; exit 0; fi
    echo "no crontab for example-user" >&2
    exit 1
    ;;
  -) cat > "$store" ;;
  *) exit 2 ;;
esac
"""


@dataclass
class FakeCrontab:
    store: Path
    bin_dir: Path

    def calls(self) -> list[str]:
        calls = self.store.with_name(self.store.name + ".calls")
        return calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []

    def content(self) -> bytes:
        return self.store.read_bytes() if self.store.exists() else b""


@pytest.fixture
def fake_crontab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeCrontab:
    if os.name == "nt":
        pytest.skip("cron is not used on Windows")
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir()
    executable = bin_dir / "crontab"
    executable.write_text(FAKE_CRONTAB, encoding="utf-8")
    executable.chmod(0o755)
    store = tmp_path / "crontab-store"
    monkeypatch.setenv("PATH", os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"]))
    monkeypatch.setenv("HOST_HYGIENE_TEST_CRONTAB", str(store))
    monkeypatch.delenv("HOST_HYGIENE_TEST_CRONTAB_FAIL", raising=False)
    monkeypatch.delenv("HOST_HYGIENE_TEST_CRONTAB_WRITE_FAIL", raising=False)
    return FakeCrontab(store, bin_dir)


@pytest.fixture
def isolated_crontab(request: pytest.FixtureRequest) -> FakeCrontab | None:
    return None if os.name == "nt" else request.getfixturevalue("fake_crontab")


@pytest.fixture
def no_crontab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))


@pytest.fixture(autouse=True)
def linger_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "linger"
    monkeypatch.setattr(native, "LINGER_DIR", directory)
    return directory

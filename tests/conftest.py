"""Shared helpers: real child processes and configs rooted in tmp_path."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import psutil
import pytest

from host_hygiene import config as hh_config
from host_hygiene import history, owner, proof, run, state, trigger

CHILD = textwrap.dedent(
    """
    import os, sys, time
    args = sys.argv[1:]
    if "--setsid" in args:
        os.setsid()
    held = []
    for flag in ("--open", "--flock"):
        if flag in args:
            handle = open(args[args.index(flag) + 1], "a")
            held.append(handle)
            if flag == "--flock":
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    print("ready", flush=True)
    time.sleep(120)
    """
)


CHILD_PYTHON = (
    getattr(sys, "_base_executable", sys.executable) if os.name == "nt" else sys.executable
)
START_GAP_SECONDS = 0.03
TIME_SCALE = float(os.environ.get("HOST_HYGIENE_TEST_TIME_SCALE", "1"))
BUDGET_SECONDS = 3 * TIME_SCALE
SLOW_SECONDS = 4 * TIME_SCALE


class Children:
    def __init__(self) -> None:
        self.started: list[subprocess.Popen] = []

    def start(
        self,
        *args: str,
        cwd: Path | None = None,
        marker: Path | None = None,
    ) -> subprocess.Popen:
        env = dict(os.environ)
        if marker is not None:
            for name in ("TMPDIR", "TEMP", "TMP"):
                env[name] = str(marker)
        time.sleep(START_GAP_SECONDS)
        child = subprocess.Popen(
            [CHILD_PYTHON, "-c", CHILD, *args],
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.started.append(child)
        assert child.stdout.readline().strip() == "ready"
        return child

    def stop(self, child: subprocess.Popen) -> None:
        if child.poll() is None:
            child.kill()
        child.wait()

    def cleanup(self) -> None:
        for child in self.started:
            self.stop(child)
            if child.stdout is not None:
                child.stdout.close()


@pytest.fixture
def children():
    tracker = Children()
    yield tracker
    tracker.cleanup()


def alive(child: subprocess.Popen) -> bool:
    return child.poll() is None


def toml_path(path: Path) -> str:
    return Path(path).as_posix()


def _own_tree() -> list[psutil.Process]:
    me = psutil.Process()
    return [me, *me.children(recursive=True)]


@pytest.fixture(autouse=True)
def own_process_tree(monkeypatch):
    monkeypatch.setattr(proof, "PROCESS_SOURCE", _own_tree)


@pytest.fixture(autouse=True)
def visible_host(request, monkeypatch):
    if request.node.get_closest_marker("real_visibility") is None:
        monkeypatch.setattr(proof, "scan_visibility", lambda: proof.Visibility("visible", "", 1, 0))


class StateIoClock:
    """Seconds spent in state and history file I/O, which no event deadline bounds.

    The event budget starts when the drain holds its worker lock and cuts subprocesses, but
    the writes that persist the event before it and record the cut after it run to
    completion. Windows runners have stalled these for up to 3.9 s, so a wall-clock bound on
    an event subtracts this measured time rather than a guessed allowance.
    """

    def __init__(self) -> None:
        self.seconds = 0.0
        self._depth = 0

    @contextlib.contextmanager
    def _timing(self):
        self._depth += 1
        started = time.monotonic()
        try:
            yield
        finally:
            self._depth -= 1
            if self._depth == 0:
                self.seconds += time.monotonic() - started

    def call(self, real):
        def timed(*args, **kwargs):
            with self._timing():
                return real(*args, **kwargs)

        return timed

    def lock(self, real):
        @contextlib.contextmanager
        def timed(*args, **kwargs):
            with contextlib.ExitStack() as stack:
                with self._timing():
                    held = stack.enter_context(real(*args, **kwargs))
                yield held

        return timed


@pytest.fixture
def state_io(monkeypatch):
    clock = StateIoClock()
    for module, name in (
        (state, "read_json"),
        (state, "write_json"),
        (state, "replace_file"),
        (history, "replace_file"),
        (history, "record_run"),
        (trigger, "_write_atomic"),
        (trigger, "_read_item"),
    ):
        monkeypatch.setattr(module, name, clock.call(getattr(module, name)))
    for module in (state, trigger, run):
        monkeypatch.setattr(module, "single_flight", clock.lock(module.single_flight))
    return clock


class Setup:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.root = tmp_path / "root"
        self.state = tmp_path / "state"
        self.root.mkdir()
        self.file = tmp_path / "host-hygiene.toml"

    def write(self, body: str, *, apply: bool = True, package: str = "") -> Path:
        head = textwrap.dedent(
            f"""
            [package]
            apply = {"true" if apply else "false"}
            state_dir = "{toml_path(self.state)}"
            event_budget_seconds = 120
            {package}

            [[root]]
            name = "tmp"
            path = "{toml_path(self.root)}"
            """
        )
        self.file.write_text(head + textwrap.dedent(body), encoding="utf-8")
        return self.file

    def load(self, profile: str | None = None) -> hh_config.Config:
        return hh_config.load(self.file, profile=profile)

    def script(self, name: str, code: str) -> str:
        path = self.tmp_path / name
        path.write_text(textwrap.dedent(code), encoding="utf-8")
        return toml_path(path)


@pytest.fixture
def setup(tmp_path):
    return Setup(tmp_path)


def dead_owner_root(setup: Setup, children: Children, label: str = "t") -> tuple[Path, object]:
    owner_process = children.start()
    root = owner.create_root(setup.root, label=label, pid=owner_process.pid, producer="test")
    return root, owner_process


def run_cli(capsys, *argv: str) -> tuple[int, str, str]:
    from host_hygiene.cli import main

    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def cli_json(capsys, *argv: str) -> tuple[int, dict]:
    code, out, _ = run_cli(capsys, *argv)
    return code, json.loads(out)


OWNER_ROOT_PASS = """
[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = 0

[[pass]]
name = "fast"
classes = ["scratch"]
every_seconds = 300
on = ["session-end"]
"""

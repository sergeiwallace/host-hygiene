"""`{tmp}` is the host temp dir, even when the run's TMPDIR is a session's owner root."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest
from conftest import OWNER_ROOT_PASS, cli_json, toml_path

from host_hygiene import owner


def _host_temp() -> Path:
    if sys.platform == "win32":
        return Path(os.environ["LOCALAPPDATA"]) / "Temp"
    if sys.platform == "darwin":
        found = subprocess.run(
            ["getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True, check=True
        )
        return Path(found.stdout.strip())
    return Path("/tmp")


def _point_temp_at(monkeypatch, path: Path) -> None:
    for name in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(name, str(path))
    monkeypatch.setattr(tempfile, "tempdir", None)


@pytest.fixture
def host_roots(children):
    made: list[Path] = []

    def make(label: str, *, dead: bool) -> Path:
        process = children.start()
        root = owner.create_root(_host_temp(), label=label, pid=process.pid, producer="test")
        made.append(root)
        if dead:
            children.stop(process)
        return root

    yield make
    for root in made:
        (root / owner.OWNER_FILE).unlink(missing_ok=True)
        root.rmdir()


def _config(tmp_path: Path) -> Path:
    file = tmp_path / "host-hygiene.toml"
    head = textwrap.dedent(
        f"""
        [package]
        apply = false
        state_dir = "{toml_path(tmp_path / "state")}"
        event_budget_seconds = 120

        [[root]]
        name = "tmp"
        path = "{{tmp}}"
        """
    )
    file.write_text(head + OWNER_ROOT_PASS, encoding="utf-8")
    return file


def _dry_run(capsys, file: Path) -> list[Path]:
    code, value = cli_json(capsys, "run", "--pass", "fast", "--dry-run", "--config", str(file))
    assert code == 0
    return [Path(item).resolve() for item in value["classes"][0]["plan"]]


@pytest.mark.parametrize("nested_leg", [False, True], ids=["session", "leg-in-session"])
def test_given_a_session_tmpdir_when_a_dry_run_runs_then_it_plans_a_sibling_sessions_dead_root(
    tmp_path, host_roots, children, capsys, monkeypatch, nested_leg
):
    session = host_roots("session", dead=False)
    sibling = host_roots("session", dead=True)
    tmpdir = session
    if nested_leg:
        tmpdir = owner.create_root(session, label="cx", pid=children.start().pid, producer="test")
    file = _config(tmp_path)
    _point_temp_at(monkeypatch, tmpdir)

    try:
        plan = _dry_run(capsys, file)
    finally:
        if nested_leg:
            (tmpdir / owner.OWNER_FILE).unlink()
            tmpdir.rmdir()

    assert sibling.resolve() in plan
    assert session.resolve() not in plan
    assert sibling.exists() and session.exists()


def test_given_a_tmpdir_that_is_no_owner_root_when_a_dry_run_runs_then_it_scans_that_dir(
    tmp_path, children, capsys, monkeypatch
):
    plain = Path(tempfile.mkdtemp(prefix="host-hygiene-test-", dir=_host_temp()))
    process = children.start()
    dead = owner.create_root(plain, label="session", pid=process.pid, producer="test")
    children.stop(process)
    file = _config(tmp_path)
    _point_temp_at(monkeypatch, plain)

    try:
        plan = _dry_run(capsys, file)
    finally:
        (dead / owner.OWNER_FILE).unlink()
        dead.rmdir()
        plain.rmdir()

    assert plan == [dead.resolve()]

"""Owner records and liveness by pid plus start token."""

from __future__ import annotations

import dataclasses
import json
import os
import sys
from pathlib import Path

import psutil
from conftest import OWNER_ROOT_PASS, run_cli

from host_hygiene import owner


def test_given_a_live_pid_when_scratch_root_runs_then_it_prints_a_root_with_a_schema_2_record(
    setup, children, capsys
):
    setup.write(OWNER_ROOT_PASS)
    sleeper = children.start()

    code, out, _ = run_cli(
        capsys,
        "scratch-root",
        "--config",
        str(setup.file),
        "--label",
        "session",
        "--owner-pid",
        str(sleeper.pid),
    )

    root = Path(out.strip())
    assert code == 0
    assert root.parent == setup.root
    record = json.loads((root / owner.OWNER_FILE).read_text())
    assert record["schema"] == 2
    assert record["pid"] == sleeper.pid
    assert record["start_token"] == owner.start_token(sleeper.pid)
    assert record["label"] == "session"


def test_given_a_dead_pid_when_scratch_root_runs_then_it_exits_2_and_creates_nothing(
    setup, children, capsys
):
    setup.write(OWNER_ROOT_PASS)
    sleeper = children.start()
    children.stop(sleeper)

    code, out, _ = run_cli(
        capsys,
        "scratch-root",
        "--config",
        str(setup.file),
        "--label",
        "session",
        "--owner-pid",
        str(sleeper.pid),
    )

    assert code == 2
    assert out == ""
    assert list(setup.root.iterdir()) == []


def test_given_a_recorded_sleeper_when_it_is_killed_then_liveness_turns_dead(tmp_path, children):
    sleeper = children.start()
    record = owner.write_record(tmp_path, pid=sleeper.pid, label="t", producer="test")
    assert owner.liveness(record) is owner.Liveness.ALIVE

    children.stop(sleeper)

    assert owner.liveness(owner.read_record(tmp_path)) is owner.Liveness.DEAD


def test_given_a_record_whose_start_token_no_longer_matches_then_liveness_is_dead(
    tmp_path, children
):
    sleeper = children.start()
    record = owner.write_record(tmp_path, pid=sleeper.pid, label="t", producer="test")

    reused = dataclasses.replace(record, start_token=record.start_token + 1)

    assert owner.liveness(reused) is owner.Liveness.DEAD
    assert alive_pid(sleeper.pid)


def alive_pid(pid: int) -> bool:
    return psutil.pid_exists(pid)


def test_given_an_unreadable_process_when_liveness_is_read_then_it_is_unknown(
    tmp_path, children, monkeypatch
):
    sleeper = children.start()
    record = owner.write_record(tmp_path, pid=sleeper.pid, label="t", producer="test")

    def denied(self):
        raise psutil.AccessDenied(self.pid)

    monkeypatch.setattr(psutil.Process, "create_time", denied)
    if sys.platform.startswith("linux"):
        fake = tmp_path / "proc"
        (fake / "self").mkdir(parents=True)
        (fake / str(sleeper.pid) / "stat").mkdir(parents=True)
        monkeypatch.setattr(owner, "PROC_ROOT", fake)

    assert owner.liveness(record) is owner.Liveness.UNKNOWN


def test_given_a_posix_owner_when_recorded_then_the_record_carries_its_session_id(
    tmp_path, children
):
    sleeper = children.start()

    record = owner.write_record(tmp_path, pid=sleeper.pid, label="t", producer="test")

    if hasattr(os, "getsid"):
        assert record.sid == os.getsid(sleeper.pid)
    else:
        assert record.sid is None

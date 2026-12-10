"""An exit event with no owner pid reaps only owner roots whose owner is proved dead past grace."""

from __future__ import annotations

import time

from conftest import TIME_SCALE, cli_json

from host_hygiene import owner

GRACE = 1.0 * TIME_SCALE
NO_OWNER_PASS = f"""
[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = {GRACE}

[[pass]]
name = "fast"
classes = ["scratch"]
every_seconds = 300
on = ["session-end"]
"""


def _root(setup, children, label: str):
    process = children.start()
    root = owner.create_root(setup.root, label=label, pid=process.pid, producer="test")
    (root / "left.txt").write_text("left by a run")
    return root, process


def _unreadable(monkeypatch, pid: int) -> None:
    probe = owner.probe

    def denied(found: int) -> owner.ProcessProbe:
        if found == pid:
            return owner.ProcessProbe(owner.Liveness.UNKNOWN, None, "access-denied")
        return probe(found)

    monkeypatch.setattr(owner, "probe", denied)


def _event(capsys, setup):
    return cli_json(capsys, "event", "session-end", "--config", str(setup.file))


def test_given_no_owner_pid_when_an_exit_event_runs_then_only_owners_dead_past_grace_are_reaped(
    setup, children, capsys, monkeypatch
):
    setup.write(NO_OWNER_PASS)
    live_root, _ = _root(setup, children, "live")
    fresh_root, fresh = _root(setup, children, "fresh")
    unknown_root, unknown = _root(setup, children, "unknown")
    stale_root, stale = _root(setup, children, "stale")
    _unreadable(monkeypatch, unknown.pid)
    assert owner.liveness(owner.read_record(unknown_root)) is owner.Liveness.UNKNOWN
    children.stop(stale)

    first_code, first = _event(capsys, setup)

    assert first_code == 0
    assert first["passes"] == [{"pass": "fast", "outcome": "completed", "trigger": "session-end"}]
    assert stale_root.exists()
    time.sleep(GRACE)
    children.stop(fresh)

    code, value = _event(capsys, setup)

    assert code == 0
    assert value["passes"] == [{"pass": "fast", "outcome": "completed", "trigger": "session-end"}]
    assert not stale_root.exists()
    assert (live_root / "left.txt").exists()
    assert (fresh_root / "left.txt").exists()
    assert (unknown_root / "left.txt").exists()

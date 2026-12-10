"""A pass held by pre_run still measures its volumes and fires the pressure pass on pressure."""

from __future__ import annotations

import json
import os
import sys
import time

import pytest
from conftest import cli_json, toml_path

from host_hygiene import history, measure, owner

PERCENT = {"below": 50.0, "act": 92.0, "critical": 97.0}


def _exe() -> str:
    return sys.executable.replace(os.sep, "/")


def _reading(path, level: str) -> measure.Reading:
    if level == "unknown":
        return measure.Reading(str(path), None, "unknown", "ENOENT", 0, 0, 0, 100.0, None)
    total = 1000
    used = int(total * PERCENT[level] / 100)
    return measure.Reading(
        str(path),
        1,
        "ok",
        "",
        total,
        used,
        total - used,
        PERCENT[level],
        None,
        measure.QuotaReading("unsupported", "user", 0),
    )


def _quota_reading(path, quota: measure.QuotaReading) -> measure.Reading:
    return measure.Reading(str(path), 1, "ok", "", 1000, 500, 500, 50.0, None, quota)


def _write(setup, pre_run_exit: int | None) -> None:
    relief = setup.tmp_path / "relief"
    relief.mkdir()
    package = ""
    if pre_run_exit is not None:
        package = f'pre_run = ["{_exe()}", "-c", "raise SystemExit({pre_run_exit})"]'
    setup.write(
        f"""
        [[root]]
        name = "relief"
        path = "{toml_path(relief)}"

        [[volume]]
        name = "work"
        path = "{toml_path(setup.root)}"

        [pressure]
        warn_pct = 80
        act_pct = 90
        critical_pct = 95
        exit_margin_pct = 5

        [[class]]
        name = "scratch"
        kind = "owner-root"
        roots = ["tmp"]
        grace_seconds = 0

        [[class]]
        name = "relief-scratch"
        kind = "owner-root"
        roots = ["relief"]
        grace_seconds = 0

        [[pass]]
        name = "fast"
        classes = ["scratch"]
        every_seconds = 300
        on = ["session-end"]

        [[pass]]
        name = "relief"
        classes = ["relief-scratch"]
        every_seconds = 3600
        on = ["pressure"]
        """,
        package=package,
    )


def _dead_roots(setup, children):
    roots = []
    for parent in (setup.root, setup.tmp_path / "relief"):
        process = children.start()
        roots.append(owner.create_root(parent, label="t", pid=process.pid, producer="test"))
        children.stop(process)
    return roots


def _scenario(setup, children, monkeypatch, *, pre_run_exit, level):
    _write(setup, pre_run_exit)
    own, relief = _dead_roots(setup, children)
    monkeypatch.setattr(measure, "read", lambda path: _reading(path, level))
    return own, relief


def _history(setup, pass_name: str) -> list[dict]:
    path = setup.state / "history" / f"pass-{pass_name}.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def _run(capsys, setup, *extra):
    return cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file), *extra)


@pytest.mark.parametrize("level", ["act", "critical"])
def test_given_a_held_pass_with_a_volume_under_pressure_when_it_runs_then_the_pressure_pass_reaps(
    setup, children, monkeypatch, capsys, level
):
    own, relief = _scenario(setup, children, monkeypatch, pre_run_exit=75, level=level)

    code, value = _run(capsys, setup)

    assert code == 0
    assert value["outcome"] == "held"
    assert value["classes"] == []
    assert own.exists()
    assert not relief.exists()
    assert [r["outcome"] for r in _history(setup, "relief")] == ["completed"]
    assert _history(setup, "relief")[0]["trigger"] == "pressure"


def test_given_a_held_pass_under_pressure_when_it_runs_then_its_record_carries_the_readings(
    setup, children, monkeypatch, capsys
):
    _scenario(setup, children, monkeypatch, pre_run_exit=75, level="act")

    _run(capsys, setup)

    held = [r for r in _history(setup, "fast") if r["outcome"] == "held"]
    assert len(held) == 1
    assert held[0]["pressure"] is True
    [volume] = held[0]["volumes"]
    assert (volume["name"], volume["tier"], volume["bytes_pct"]) == ("work", "act", 92.0)


@pytest.mark.parametrize("level", ["below", "unknown"])
def test_given_a_held_pass_without_real_pressure_when_it_runs_then_nothing_is_deleted(
    setup, children, monkeypatch, capsys, level
):
    own, relief = _scenario(setup, children, monkeypatch, pre_run_exit=75, level=level)

    code, value = _run(capsys, setup)

    assert code == 0
    assert value["outcome"] == "held"
    assert value["pressure"] is False
    assert own.exists()
    assert relief.exists()
    assert _history(setup, "relief") == []


def test_given_a_failing_pre_run_under_pressure_when_it_runs_then_no_pressure_pass_runs(
    setup, children, monkeypatch, capsys
):
    own, relief = _scenario(setup, children, monkeypatch, pre_run_exit=1, level="critical")

    code, value = _run(capsys, setup)

    assert code == 1
    assert value["outcome"] == "failing"
    assert value["reason"] == "pre-run-exit-1"
    assert own.exists()
    assert relief.exists()
    assert _history(setup, "relief") == []


@pytest.mark.parametrize(
    ("level", "fires"), [("below", False), ("act", True), ("critical", True), ("unknown", True)]
)
def test_given_an_unheld_pass_when_it_runs_then_pressure_follows_acting_or_unknown_volumes(
    setup, children, monkeypatch, capsys, level, fires
):
    own, relief = _scenario(setup, children, monkeypatch, pre_run_exit=None, level=level)

    code, value = _run(capsys, setup)

    assert code == 0
    assert value["outcome"] == "completed"
    assert value["pressure"] is fires
    assert not own.exists()
    assert relief.exists() is not fires


@pytest.mark.parametrize("pre_run_exit", [75, None])
def test_given_a_dry_run_with_a_volume_at_act_when_it_runs_then_nothing_is_deleted_anywhere(
    setup, children, monkeypatch, capsys, pre_run_exit
):
    own, relief = _scenario(setup, children, monkeypatch, pre_run_exit=pre_run_exit, level="act")

    code, value = _run(capsys, setup, "--dry-run")

    assert code == 0
    assert value["dry_run"] is True
    assert value["pressure"] is True
    assert own.exists()
    assert relief.exists()
    assert _history(setup, "relief") == []
    assert [r["pressure"] for r in _history(setup, "fast")] == [True]


def test_given_a_held_pass_whose_act_is_now_unreadable_when_it_runs_then_no_pressure_pass_runs(
    setup, children, monkeypatch, capsys
):
    _write(setup, 75)
    relief_root = setup.tmp_path / "relief"
    over = measure.QuotaReading("ok", "user", 0, used_bytes=92, soft_bytes=100)
    monkeypatch.setattr(measure, "read", lambda path: _quota_reading(path, over))
    first = children.start()
    owner.create_root(relief_root, label="t", pid=first.pid, producer="test")
    children.stop(first)
    _run(capsys, setup)
    assert [r["outcome"] for r in _history(setup, "relief")] == ["completed"]

    second = children.start()
    relief = owner.create_root(relief_root, label="u", pid=second.pid, producer="test")
    children.stop(second)
    unreadable = measure.QuotaReading("unreadable", "user", 0, "EIO")
    monkeypatch.setattr(measure, "read", lambda path: _quota_reading(path, unreadable))

    code, value = _run(capsys, setup)

    assert code == 0
    assert value["outcome"] == "held"
    assert value["volumes"][0]["tier"] == "act"
    assert value["pressure"] is False
    assert relief.exists()
    assert len(_history(setup, "relief")) == 1


def test_given_a_held_pass_with_a_filling_volume_when_it_runs_then_the_pressure_pass_reaps(
    setup, children, monkeypatch, capsys
):
    own, relief = _scenario(setup, children, monkeypatch, pre_run_exit=75, level="below")
    path = str(setup.load().volumes[0].path)
    earlier = {"path": path, "status": "ok", "bytes_used": 400, "bytes_avail": 600}
    history.record_run(
        "pass-fast",
        {"pass": "fast", "outcome": "completed", "ended": time.time() - 600, "volumes": [earlier]},
        root=setup.state / "history",
    )

    code, value = _run(capsys, setup)

    assert code == 0
    assert value["outcome"] == "held"
    [volume] = value["volumes"]
    assert volume["tier"] == "below_warn"
    assert volume["time_to_full_seconds"] < 120 * 60
    assert value["pressure"] is True
    assert own.exists()
    assert not relief.exists()
    assert [r["trigger"] for r in _history(setup, "relief")] == ["pressure"]

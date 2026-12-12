"""A drain never sleeps out a grace past the event budget, and a scheduled pass drains the rest."""

from __future__ import annotations

import json
import threading
import time

from conftest import BUDGET_SECONDS, TIME_SCALE, cli_json, toml_path

from host_hygiene import owner, trigger
from host_hygiene.state import single_flight

SHORT = 1.0 * TIME_SCALE
HOUR = 3600.0
TWO_CLASSES = """
[[root]]
name = "slow"
path = "{slow}"

[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = {short}

[[class]]
name = "attest"
kind = "owner-root"
roots = ["slow"]
grace_seconds = {long}

[[pass]]
name = "fast"
classes = ["scratch", "attest"]
every_seconds = 300
on = ["pytest-end"]

[[pass]]
name = "daily"
classes = ["attest"]
every_seconds = 86400
"""


def _write(setup, *, long: float) -> None:
    slow = setup.tmp_path / "slow"
    slow.mkdir(exist_ok=True)
    setup.write(TWO_CLASSES.format(slow=toml_path(slow), short=SHORT, long=long))
    text = setup.file.read_text().replace(
        "event_budget_seconds = 120", f"event_budget_seconds = {BUDGET_SECONDS}"
    )
    setup.file.write_text(text)


def _dead_root(setup, children, parent):
    process = children.start()
    root = owner.create_root(parent, label="t", pid=process.pid, producer="test")
    children.stop(process)
    return root, process


def _pending(setup) -> list[dict]:
    folder = setup.state / "events" / "pending"
    if not folder.is_dir():
        return []
    return [json.loads(path.read_text()) for path in sorted(folder.glob("*.json"))]


def _event(setup, pid: int) -> trigger.TriggerResult:
    return trigger.on_event("pytest-end", config=setup.load(), pid=pid)


def _scheduled(capsys, setup) -> tuple[int, dict]:
    return cli_json(capsys, "run", "--pass", "daily", "--config", str(setup.file))


def test_given_an_item_ready_in_an_hour_when_a_second_event_arrives_then_it_is_not_worker_busy(
    setup, children
):
    _write(setup, long=HOUR)
    long_root, long_owner = _dead_root(setup, children, setup.tmp_path / "slow")
    short_root, short_owner = _dead_root(setup, children, setup.root)
    first: list[trigger.TriggerResult] = []
    worker = threading.Thread(
        target=lambda: first.append(_event(setup, long_owner.pid)), daemon=True
    )
    started = time.monotonic()
    worker.start()
    worker.join(timeout=BUDGET_SECONDS + 2 * TIME_SCALE)
    returned = time.monotonic() - started

    second = _event(setup, short_owner.pid)

    assert (second.status, second.reason) == ("queued", "drained")
    assert second.passes == [{"pass": "fast", "outcome": "completed", "trigger": "pytest-end"}]
    assert not short_root.exists()
    assert not worker.is_alive()
    assert returned < BUDGET_SECONDS + 2 * TIME_SCALE
    assert (first[0].status, first[0].reason, first[0].passes) == ("queued", "drained", [])
    assert long_root.exists()
    waiting = _pending(setup)
    assert len(waiting) == 1
    assert waiting[0]["ready"] > time.time() + HOUR - 60


def test_given_a_now_ready_pending_item_when_a_scheduled_pass_runs_then_it_drains_the_item(
    setup, children, capsys
):
    _write(setup, long=HOUR)
    root, process = _dead_root(setup, children, setup.root)
    with single_flight(setup.state / "events" / "worker.lock") as held:
        assert held
        queued = _event(setup, process.pid)
    assert queued.reason == "worker-busy"
    ready = _pending(setup)[0]["ready"]
    assert ready <= time.time() + SHORT
    while time.time() <= ready:
        time.sleep(0.05)

    code, value = _scheduled(capsys, setup)

    assert code == 0
    assert value["outcome"] == "completed"
    assert value["events"]["status"] == "drained"
    assert value["events"]["passes"] == [
        {"pass": "fast", "outcome": "completed", "trigger": "pytest-end"}
    ]
    assert not root.exists()
    assert _pending(setup) == []


def test_given_a_busy_worker_when_a_scheduled_pass_runs_then_it_skips_the_drain_and_completes(
    setup, children, capsys
):
    _write(setup, long=HOUR)
    root, process = _dead_root(setup, children, setup.root)
    with single_flight(setup.state / "events" / "worker.lock") as held:
        assert held
        _event(setup, process.pid)
        started = time.monotonic()
        code, value = _scheduled(capsys, setup)
        elapsed = time.monotonic() - started

    assert code == 0
    assert value["outcome"] == "completed"
    assert value["events"] == {"status": "worker-busy", "reason": "", "passes": []}
    assert elapsed < BUDGET_SECONDS
    assert len(_pending(setup)) == 1
    assert root.exists()


def test_given_an_item_queued_while_a_drain_holds_the_lock_then_the_next_scheduled_pass_drains_it(
    setup, children, capsys
):
    late = BUDGET_SECONDS + 5 * TIME_SCALE
    _write(setup, long=late)
    first_root, first = _dead_root(setup, children, setup.root)
    late_root, late_owner = _dead_root(setup, children, setup.tmp_path / "slow")
    results: list[trigger.TriggerResult] = []
    worker = threading.Thread(target=lambda: results.append(_event(setup, first.pid)))
    worker.start()
    claimed = setup.state / "events" / "done" / "pytest-end.json"
    deadline = time.monotonic() + 5 * TIME_SCALE
    while not claimed.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    time.sleep(SHORT / 2)

    busy = _event(setup, late_owner.pid)
    draining = worker.is_alive()
    worker.join()

    assert (busy.status, busy.reason) == ("queued", "worker-busy")
    assert draining
    assert results[0].reason == "drained"
    assert not first_root.exists()
    ready = _pending(setup)[0]["ready"]
    assert ready <= time.time() + late
    while time.time() <= ready:
        time.sleep(0.05)

    code, value = _scheduled(capsys, setup)

    assert code == 0
    assert value["events"]["status"] == "drained"
    assert {"pass": "fast", "outcome": "completed", "trigger": "pytest-end"} in value["events"][
        "passes"
    ]
    assert _pending(setup) == []
    assert not late_root.exists()

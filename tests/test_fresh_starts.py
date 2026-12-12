"""An install event, a deferred rerun or a scheduled timer run does not start a pass that other
passes yield to while its last success is fresh, so a daily backstop does not run back to back."""

from __future__ import annotations

import time

from conftest import cli_json, dead_owner_root, run_cli

from host_hygiene import history, state, trigger
from host_hygiene.run import history_root, mechanism, run_pass

PASSES = """
[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = 0

[[pass]]
name = "fast"
classes = ["scratch"]
every_seconds = 300
on = ["install", "agent-end"]
yield_to = ["daily"]

[[pass]]
name = "daily"
classes = ["scratch"]
every_seconds = 86400
on = ["install"]
"""


def _outcomes(result: trigger.TriggerResult) -> dict[str, str]:
    return {row["pass"]: row["outcome"] for row in result.passes}


def _daily_runs(setup) -> int:
    path = setup.state / "history" / "pass-daily.jsonl"
    return len(path.read_text(encoding="utf-8").splitlines()) if path.exists() else 0


def test_given_daily_succeeded_within_its_interval_when_install_arrives_then_daily_waits(setup):
    setup.write(PASSES)
    config = setup.load()
    assert run_pass(config, "daily").outcome == "completed"

    result = trigger.on_event("install", config=config)

    assert _outcomes(result) == {"fast": "completed", "daily": "skipped-fresh"}
    assert _daily_runs(setup) == 1


def test_given_daily_never_succeeded_when_install_arrives_then_daily_runs(setup):
    setup.write(PASSES)

    result = trigger.on_event("install", config=setup.load())

    assert _outcomes(result) == {"fast": "completed", "daily": "completed"}


def test_given_a_fresh_deferred_daily_when_an_event_drains_then_it_is_dropped_not_rerun(setup):
    setup.write(PASSES)
    config = setup.load()
    assert run_pass(config, "daily").outcome == "completed"
    state.write_json(trigger.deferred_path(config), ["daily"])

    result = trigger.on_event("agent-end", config=config)

    assert _outcomes(result) == {"daily": "skipped-fresh", "fast": "completed"}
    assert trigger.read_deferred(config) == []
    assert _daily_runs(setup) == 1


def test_given_a_fresh_fast_pass_when_install_arrives_then_fast_still_runs(setup):
    setup.write(PASSES)
    config = setup.load()
    assert run_pass(config, "fast").outcome == "completed"

    result = trigger.on_event("install", config=config)

    assert _outcomes(result)["fast"] == "completed"


def test_given_start_when_fresh_set_true_when_install_arrives_then_a_fresh_daily_runs(setup):
    setup.write(PASSES.replace('on = ["install"]\n', 'on = ["install"]\nstart_when_fresh = true\n'))
    config = setup.load()
    assert run_pass(config, "daily").outcome == "completed"

    result = trigger.on_event("install", config=config)

    assert _outcomes(result)["daily"] == "completed"


def test_given_start_when_fresh_not_a_boolean_when_config_is_checked_then_it_is_refused(
    setup, capsys
):
    setup.write(PASSES.replace('on = ["install"]\n', 'on = ["install"]\nstart_when_fresh = 1\n'))

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "start_when_fresh must be true or false" in err


DAILY_BUDGET_SECONDS = 3600
UNIT_MARGIN_SECONDS = 60
SCHEDULED_WINDOW = 86400 - DAILY_BUDGET_SECONDS - UNIT_MARGIN_SECONDS


def _succeeded(config, ago: float) -> None:
    ended = time.time() - ago
    record = {"pass": "daily", "outcome": "completed", "started": ended - 60, "ended": ended}
    assert history.record_run(mechanism("daily"), record, root=history_root(config)) is None


def _scheduled_daily(setup, capsys) -> dict:
    code, value = cli_json(
        capsys, "run", "--pass", "daily", "--scheduled", "--config", str(setup.file)
    )
    assert code == 0
    return value


def _timed_passes() -> str:
    return PASSES.replace(
        "every_seconds = 86400\n",
        f"every_seconds = 86400\ntime_budget_seconds = {DAILY_BUDGET_SECONDS}\n",
    )


def _dead_root(setup, children):
    root, holder = dead_owner_root(setup, children)
    children.stop(holder)
    return root


def test_given_daily_succeeded_an_hour_ago_when_its_timer_fires_then_it_skips_as_fresh(
    setup, children, capsys
):
    setup.write(_timed_passes())
    _succeeded(setup.load(), 3600)
    root = _dead_root(setup, children)

    value = _scheduled_daily(setup, capsys)

    assert (value["outcome"], value["reason"], value["trigger"]) == (
        "skipped-fresh",
        "fresh",
        "schedule",
    )
    assert root.exists()
    assert _daily_runs(setup) == 2


def test_given_daily_succeeded_a_day_ago_when_its_timer_fires_then_it_runs(setup, children, capsys):
    setup.write(_timed_passes())
    _succeeded(setup.load(), 86400 + 60)
    root = _dead_root(setup, children)

    value = _scheduled_daily(setup, capsys)

    assert (value["outcome"], value["trigger"]) == ("completed", "schedule")
    assert not root.exists()


def test_given_a_daily_run_that_used_its_whole_budget_when_the_next_timer_fires_then_it_runs(
    setup, capsys
):
    setup.write(_timed_passes())
    _succeeded(setup.load(), SCHEDULED_WINDOW + 5)

    value = _scheduled_daily(setup, capsys)

    assert value["outcome"] == "completed"


def test_given_daily_succeeded_an_hour_ago_when_run_by_hand_then_it_runs(setup, capsys):
    setup.write(_timed_passes())
    _succeeded(setup.load(), 3600)

    code, value = cli_json(capsys, "run", "--pass", "daily", "--config", str(setup.file))

    assert code == 0
    assert (value["outcome"], value["trigger"]) == ("completed", "manual")

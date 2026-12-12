"""An install event or a deferred rerun does not start a pass that other passes yield to while
its last success is within its every_seconds, so a daily backstop does not run back to back."""

from __future__ import annotations

from conftest import run_cli

from host_hygiene import state, trigger
from host_hygiene.run import run_pass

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

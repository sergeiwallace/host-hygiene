"""A pass whose `yield_to` names a running pass of the same config skips its classes and
records why, so two passes over the same roots never walk them at the same time."""

from __future__ import annotations

from conftest import cli_json, dead_owner_root, run_cli

from host_hygiene.state import single_flight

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
yield_to = ["daily"]

[[pass]]
name = "daily"
classes = ["scratch"]
every_seconds = 86400
"""


def _run(capsys, setup, name: str) -> dict:
    code, value = cli_json(capsys, "run", "--pass", name, "--config", str(setup.file))
    assert code == 0
    return value


def _dead_root(setup, children):
    root, holder = dead_owner_root(setup, children)
    children.stop(holder)
    return root


def test_given_the_daily_pass_running_when_the_fast_pass_starts_then_it_skips_and_says_why(
    setup, children, capsys
):
    setup.write(PASSES)
    root = _dead_root(setup, children)

    with single_flight(setup.state / "locks" / "daily.lock") as held:
        assert held
        value = _run(capsys, setup, "fast")

    assert (value["outcome"], value["reason"]) == ("partial-deferred", "yield-to-daily")
    assert value["classes"] == [{"class": "scratch", "status": "skipped-busy"}]
    assert root.exists()


def test_given_the_daily_pass_idle_when_the_fast_pass_starts_then_it_runs(setup, children, capsys):
    setup.write(PASSES)
    root = _dead_root(setup, children)

    value = _run(capsys, setup, "fast")

    assert value["outcome"] == "completed"
    assert value["classes"][0]["reclaimed"] == 1
    assert not root.exists()


def test_given_the_fast_pass_running_when_the_daily_pass_starts_then_it_runs(
    setup, children, capsys
):
    setup.write(PASSES)
    root = _dead_root(setup, children)

    with single_flight(setup.state / "locks" / "fast.lock") as held:
        assert held
        value = _run(capsys, setup, "daily")

    assert value["outcome"] == "completed"
    assert not root.exists()


def test_given_yield_to_an_unknown_pass_when_config_is_checked_then_it_is_refused(setup, capsys):
    setup.write(PASSES.replace('yield_to = ["daily"]', 'yield_to = ["weekly"]'))

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "yield_to names unknown pass 'weekly'" in err

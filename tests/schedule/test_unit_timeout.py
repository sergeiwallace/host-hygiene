"""A native unit stops a pass at its time budget plus the configured margin, never at its
interval, so a pass that keeps to its budget is never killed by its own scheduler."""

from __future__ import annotations

import pytest
from conftest import cli_json, run_cli


def _config(setup, *, every: int, budget: int, package: str = "") -> None:
    setup.write(
        f"""
        [[class]]
        name = "scratch"
        kind = "owner-root"
        roots = ["tmp"]

        [[pass]]
        name = "fast"
        classes = ["scratch"]
        every_seconds = {every}
        time_budget_seconds = {budget}
        """,
        package=package,
    )


def _render(setup, capsys, platform: str) -> str:
    code, value = cli_json(
        capsys, "schedule", "render", "--platform", platform, "--config", str(setup.file)
    )
    assert code == 0
    return next(text for name, text in value.items() if not name.endswith(".timer"))


@pytest.mark.parametrize(
    ("platform", "line"),
    [("linux", "TimeoutStartSec=260s"), ("windows", "<ExecutionTimeLimit>PT260S<")],
)
def test_given_a_200_s_budget_and_no_margin_key_when_rendered_then_the_stop_is_260_s(
    setup, capsys, home, platform, line
):
    _config(setup, every=300, budget=200)

    assert line in _render(setup, capsys, platform)


@pytest.mark.parametrize(
    ("platform", "line"),
    [("linux", "TimeoutStartSec=300s"), ("windows", "<ExecutionTimeLimit>PT300S<")],
)
def test_given_an_interval_shorter_than_the_budget_when_rendered_then_the_stop_follows_the_budget(
    setup, capsys, home, platform, line
):
    _config(setup, every=60, budget=240)

    assert line in _render(setup, capsys, platform)


def test_given_a_configured_margin_when_rendered_then_the_stop_is_budget_plus_that_margin(
    setup, capsys, home
):
    _config(setup, every=300, budget=240, package="unit_timeout_margin_seconds = 90")

    assert "TimeoutStartSec=330s" in _render(setup, capsys, "linux")


@pytest.mark.parametrize("value", ["-1", '"60"', "inf"])
def test_given_a_bad_margin_when_config_is_checked_then_it_is_refused(setup, capsys, value):
    _config(setup, every=300, budget=240, package=f"unit_timeout_margin_seconds = {value}")

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "unit_timeout_margin_seconds must be a finite number >= 0" in err

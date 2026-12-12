"""The shipped template exercises every 0.2.0, 0.2.4 and 0.2.5 key and checks clean on every
profile."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import cli_json

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "host-hygiene.toml"


@pytest.mark.parametrize(
    "profile", [None, "example-linux", "example-macos", "example-windows-hook"]
)
def test_given_the_template_when_config_check_runs_then_trim_budget_and_memory_are_present(
    capsys, profile
):
    argv = ["config", "check", "--config", str(EXAMPLE)]
    if profile:
        argv += ["--profile", profile]

    code, value = cli_json(capsys, *argv)

    assert code == 0
    effective = value["effective"]
    assert effective["apply"] is False
    assert effective["pressure"]["trim_pct"] == 70
    assert effective["memory"] == {
        "available_min_pct": 15.0,
        "swap_max_pct": 50.0,
        "top_processes": 5,
    }
    classes = effective["classes"]
    budgeted = [c for c in classes.values() if c["kind"] == "age-residue" and "max_bytes" in c]
    assert budgeted and all("trim_min_age_seconds" in c for c in budgeted)
    assert [n for n, c in classes.items() if c.get("target") == "trim"] == ["uv-cache-trim"]
    assert (effective["veto_batch"], effective["veto_timeout_seconds"]) == (200, 60.0)
    assert effective["unit_timeout_margin_seconds"] == 60.0
    assert "not-argv" in classes["tmp-residue"]["require"]
    passes = effective["passes"]
    assert "memory-pressure" in passes["fast"]["on"]
    assert passes["fast"]["yield_to"] == ["daily"]
    assert passes["cache-trim"]["classes"] == ["uv-cache-trim"]

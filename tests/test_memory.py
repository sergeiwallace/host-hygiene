"""The memory dimension: a pass reads memory and swap, fires memory-pressure once when either is
past its limit, lists the largest same-user processes, and signals none of them for size.

The memory and swap totals are the one seam; the process table is the test's own tree.
"""

from __future__ import annotations

import json
from collections import namedtuple

import psutil
import pytest
from conftest import alive, cli_json, run_cli

Virtual = namedtuple("Virtual", "total available percent")
Swap = namedtuple("Swap", "total used percent")
GIB = 1 << 30


def seam_memory(monkeypatch, *, available_pct: float = 60.0, swap_pct: float = 0.0) -> None:
    monkeypatch.setattr(
        psutil,
        "virtual_memory",
        lambda: Virtual(16 * GIB, int(16 * GIB * available_pct / 100), 100 - available_pct),
    )
    monkeypatch.setattr(
        psutil, "swap_memory", lambda: Swap(4 * GIB, int(4 * GIB * swap_pct / 100), swap_pct)
    )


def write(setup, memory: str = "available_min_pct = 15\nswap_max_pct = 50\ntop_processes = 2"):
    setup.write(
        f"""
        [memory]
        {memory}

        [[class]]
        name = "scratch"
        kind = "owner-root"
        roots = ["tmp"]
        grace_seconds = 0

        [[pass]]
        name = "fast"
        classes = ["scratch"]
        every_seconds = 300
        on = []

        [[pass]]
        name = "relief"
        classes = ["scratch"]
        every_seconds = 3600
        on = ["memory-pressure"]
        """
    )


def run(capsys, setup, *extra, pass_name="fast"):
    return cli_json(capsys, "run", "--pass", pass_name, "--config", str(setup.file), *extra)


def history(setup, pass_name: str) -> list[dict]:
    path = setup.state / "history" / f"pass-{pass_name}.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


@pytest.mark.parametrize(
    ("available_pct", "swap_pct"),
    [(10.0, 0.0), (60.0, 61.0)],
    ids=["available-below-floor", "swap-above-ceiling"],
)
def test_given_memory_past_a_limit_when_a_pass_runs_then_memory_pressure_fires_once(
    setup, monkeypatch, capsys, available_pct, swap_pct
):
    write(setup)
    seam_memory(monkeypatch, available_pct=available_pct, swap_pct=swap_pct)

    code, value = run(capsys, setup)

    assert code == 0
    memory = value["memory"]
    assert memory["status"] == "ok"
    assert memory["pressure"] is True
    assert memory["available_pct"] == pytest.approx(available_pct)
    assert memory["swap_pct"] == pytest.approx(swap_pct)
    relief = history(setup, "relief")
    assert [row["trigger"] for row in relief] == ["memory-pressure"]
    assert relief[0]["memory"]["pressure"] is True
    assert list((setup.state / "events" / "pending").iterdir()) == []


def test_given_memory_within_limits_when_a_pass_runs_then_no_event_fires(
    setup, monkeypatch, capsys
):
    write(setup)
    seam_memory(monkeypatch, available_pct=60.0, swap_pct=10.0)

    code, value = run(capsys, setup)

    assert code == 0
    assert value["memory"]["pressure"] is False
    assert history(setup, "relief") == []


def test_given_a_pass_started_by_memory_pressure_when_it_reads_pressure_then_it_does_not_refire(
    setup, monkeypatch, capsys
):
    write(setup)
    seam_memory(monkeypatch, available_pct=5.0)

    code, value = cli_json(capsys, "event", "memory-pressure", "--config", str(setup.file))

    assert code == 0
    relief = history(setup, "relief")
    assert len(relief) == 1
    assert relief[0]["memory"]["pressure"] is True
    assert list((setup.state / "events" / "pending").iterdir()) == []


def test_given_a_memory_reading_when_a_pass_runs_then_top_processes_listed_and_none_signalled(
    setup, monkeypatch, capsys, children
):
    write(setup)
    seam_memory(monkeypatch, available_pct=5.0)
    started = [children.start() for _ in range(3)]

    code, value = run(capsys, setup)

    assert code == 0
    top = value["memory"]["top"]
    assert len(top) == 2
    assert {row["pid"] for row in top} <= {child.pid for child in started}
    sizes = [row["rss"] + row["swap"] for row in top]
    assert sizes == sorted(sizes, reverse=True)
    assert all(row["rss"] > 0 and row["name"] for row in top)
    assert all(alive(child) for child in started)


def test_given_memory_that_cannot_be_read_when_a_pass_runs_then_unknown_and_no_event(
    setup, monkeypatch, capsys
):
    write(setup)

    def broken():
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(psutil, "virtual_memory", broken)

    code, value = run(capsys, setup)

    assert code == 0
    assert value["memory"]["status"] == "unknown"
    assert value["memory"]["pressure"] is False
    assert history(setup, "relief") == []


def test_given_memory_pressure_when_dry_run_then_no_event_fires(setup, monkeypatch, capsys):
    write(setup)
    seam_memory(monkeypatch, available_pct=5.0)

    code, value = run(capsys, setup, "--dry-run")

    assert code == 0
    assert value["memory"]["pressure"] is True
    assert history(setup, "relief") == []


def test_given_no_memory_table_when_a_pass_runs_then_no_memory_dimension(
    setup, monkeypatch, capsys
):
    setup.write(
        """
        [[pass]]
        name = "fast"
        classes = ["*"]
        every_seconds = 300
        """
    )
    seam_memory(monkeypatch, available_pct=5.0)

    code, out, _ = run_cli(capsys, "run", "--pass", "fast", "--config", str(setup.file))

    assert code == 0
    assert json.loads(out)["memory"] is None


def test_given_a_memory_reading_when_status_runs_then_the_last_reading_is_shown(
    setup, monkeypatch, capsys
):
    write(setup)
    seam_memory(monkeypatch, available_pct=40.0)
    run(capsys, setup)

    code, value = cli_json(capsys, "status", "--json", "--config", str(setup.file))

    fast = next(row for row in value["passes"] if row["pass"] == "fast")
    assert fast["memory"]["available_pct"] == pytest.approx(40.0)


@pytest.mark.parametrize(
    ("memory", "named"),
    [
        ("available_min_pct = 150", "available_min_pct"),
        ("swap_max_pct = -1", "swap_max_pct"),
        ("top_processes = -2", "top_processes"),
        ("swap_limit = 3", "swap_limit"),
    ],
)
def test_given_an_invalid_memory_key_when_config_check_then_refused_naming_it(
    setup, capsys, memory, named
):
    write(setup, memory=memory)

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert named in err


def test_given_a_profile_memory_table_when_loaded_then_it_overrides_the_base(setup):
    write(setup)
    setup.file.write_text(
        setup.file.read_text()
        + '\n[profile.lean]\nplatform = "linux"\n\n[profile.lean.memory]\nswap_max_pct = 20\n'
    )

    config = setup.load(profile="lean")

    assert config.memory.swap_max_pct == 20
    assert config.memory.available_min_pct == 15

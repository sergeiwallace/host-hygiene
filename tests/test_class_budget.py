"""An age-residue class with max_bytes holds its selected entries under that budget, oldest
first, whatever the disk reads; a size walk cut short claims nothing beyond what it counted."""

from __future__ import annotations

import os
import time

import pytest
from conftest import cli_json, run_cli, toml_path

from host_hygiene import classes

HOUR = 3600
FAR = float("inf")


def aged(path, seconds: float) -> None:
    stamp = time.time() - seconds
    for directory, _, files in os.walk(path):
        for name in files:
            os.utime(os.path.join(directory, name), (stamp, stamp))
        os.utime(directory, (stamp, stamp))
    if os.utime in os.supports_follow_symlinks:
        os.utime(path, (stamp, stamp), follow_symlinks=False)
    else:
        os.utime(path, (stamp, stamp))


def entry(setup, name: str, hours: float, size: int = 64 * 1024):
    path = setup.root / name
    path.mkdir()
    (path / "data.bin").write_bytes(b"x" * size)
    aged(path, hours * HOUR)
    return path


def file_entry(setup, name: str, hours: float, size: int = 8 * 1024):
    path = setup.root / name
    path.write_bytes(b"y" * size)
    aged(path, hours * HOUR)
    return path


def sized(*paths) -> int:
    return sum(classes.tree_size(path, FAR).bytes for path in paths)


def write(setup, *, max_bytes: int, scan: float = 30, extra: str = "") -> None:
    setup.write(
        f"""
        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*"]
        min_age_seconds = 86400
        max_bytes = {max_bytes}
        budget_min_age_seconds = 3600
        budget_scan_seconds = {scan}
        require = ["not-resident", "no-flock", "visible"]

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        on = []
        {extra}
        """
    )


def run(capsys, setup, *extra):
    return cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file), *extra)


def left(setup) -> list[str]:
    return sorted(name for name in os.listdir(setup.root) if name.startswith("job-"))


def report_of(value):
    return next(row for row in value["classes"] if row["class"] == "residue")


def test_given_a_complete_walk_over_budget_when_the_pass_runs_then_oldest_go_until_under(
    setup, children, capsys
):
    held = entry(setup, "job-held", 20)
    a = entry(setup, "job-a", 10)
    b = entry(setup, "job-b", 9)
    c = entry(setup, "job-c", 8)
    d = entry(setup, "job-d", 7)
    young = entry(setup, "job-young", 0.2)
    log = file_entry(setup, "job-f.log", 0.1)
    keep = sized(held, c, d, young, log)
    total = keep + sized(a, b)
    children.start("--open", str(held / "data.bin"))
    write(setup, max_bytes=keep)

    code, value = run(capsys, setup)

    assert code == 0
    assert left(setup) == ["job-c", "job-d", "job-f.log", "job-held", "job-young"]
    report = report_of(value)
    assert report["reclaimed"] == 2
    assert report["budget"] == {
        "max_bytes": keep,
        "measured_bytes": total,
        "measured_partial": False,
        "state": "under_budget",
        "evicted": 2,
        "would_evict": 0,
    }
    reasons = {os.path.basename(r["target"]): r["reason"] for r in report["details"]}
    assert reasons["job-held"] == "resident"


def test_given_a_budget_that_only_young_entries_exceed_when_the_pass_runs_then_over_budget(
    setup, capsys
):
    entry(setup, "job-a", 0.5)
    entry(setup, "job-b", 0.4)
    write(setup, max_bytes=1)

    code, value = run(capsys, setup)

    assert code == 0
    assert left(setup) == ["job-a", "job-b"]
    budget = report_of(value)["budget"]
    assert budget["state"] == "over_budget"
    assert budget["evicted"] == 0


def test_given_a_class_under_budget_when_the_pass_runs_then_nothing_is_evicted(setup, capsys):
    a = entry(setup, "job-a", 10)
    write(setup, max_bytes=sized(a) + 1)

    code, value = run(capsys, setup)

    assert code == 0
    assert left(setup) == ["job-a"]
    assert report_of(value)["budget"]["state"] == "under_budget"


def slow_on(monkeypatch, name: str, seconds: float) -> None:
    real = classes.tree_size

    def walk(path, deadline):
        size = real(path, deadline)
        if os.path.basename(path) == name:
            time.sleep(seconds)
        return size

    monkeypatch.setattr(classes, "tree_size", walk)


@pytest.mark.parametrize(
    ("budget_in_entries", "expected_left", "evicted"),
    [
        (1.5, ["job-b", "job-c", "job-d"], 1),
        (3, ["job-a", "job-b", "job-c", "job-d"], 0),
    ],
)
def test_given_a_walk_cut_short_when_the_pass_runs_then_state_unknown_and_only_counted_go(
    setup, monkeypatch, capsys, budget_in_entries, expected_left, evicted
):
    a = entry(setup, "job-a", 10)
    b = entry(setup, "job-b", 9)
    entry(setup, "job-c", 8)
    entry(setup, "job-d", 7)
    one, counted = sized(a), sized(a, b)
    write(setup, max_bytes=int(one * budget_in_entries), scan=0.3)
    slow_on(monkeypatch, "job-b", 0.6)

    code, value = run(capsys, setup)

    assert code == 0
    assert left(setup) == expected_left
    budget = report_of(value)["budget"]
    assert budget["measured_partial"] is True
    assert budget["state"] == "unknown"
    assert budget["measured_bytes"] == counted
    assert budget["evicted"] == evicted


def test_given_budget_evictions_when_dry_run_then_listed_as_would_remove_and_kept(setup, capsys):
    a = entry(setup, "job-a", 10)
    b = entry(setup, "job-b", 9)
    c = entry(setup, "job-c", 8)
    write(setup, max_bytes=sized(c))

    code, value = run(capsys, setup, "--dry-run")

    assert code == 0
    assert left(setup) == ["job-a", "job-b", "job-c"]
    report = report_of(value)
    assert report["would_remove"] == 2
    assert sorted(report["plan"]) == sorted([str(a), str(b)])
    assert report["budget"]["would_evict"] == 2
    assert report["budget"]["evicted"] == 0


def test_given_apply_false_when_over_budget_then_nothing_is_deleted(setup, capsys):
    entry(setup, "job-a", 10)
    c = entry(setup, "job-c", 8)
    write(setup, max_bytes=sized(c))
    text = setup.file.read_text().replace("apply = true", "apply = false")
    setup.file.write_text(text)

    code, value = run(capsys, setup)

    assert code == 0
    assert left(setup) == ["job-a", "job-c"]
    assert report_of(value)["would_remove"] == 1


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("max_bytes", "0"),
        ("budget_min_age_seconds", "300"),
        ("budget_scan_seconds", "0"),
    ],
)
def test_given_an_invalid_budget_key_when_config_check_then_refused_naming_it(
    setup, capsys, key, value
):
    write(setup, max_bytes=1000)
    lines = [
        f"{key} = {value}" if line.strip().startswith(f"{key} =") else line
        for line in setup.file.read_text().splitlines()
    ]
    setup.file.write_text("\n".join(lines))

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert key in err


def test_given_a_budget_key_on_a_tool_command_when_config_check_then_refused(setup, capsys):
    write(
        setup,
        max_bytes=1000,
        extra="""
        [[class]]
        name = "cache"
        kind = "tool-command"
        run = ["true"]
        max_bytes = 1000
        """,
    )

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "'cache'" in err
    assert "max_bytes" in err


def test_given_no_budget_floor_when_loaded_then_it_defaults_to_the_trim_or_age_floor(setup):
    root = toml_path(setup.root)
    setup.write(
        f"""
        [[volume]]
        name = "work"
        path = "{root}"

        [pressure]
        trim_pct = 70

        [[class]]
        name = "trimmed"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["a-*"]
        min_age_seconds = 86400
        trim_min_age_seconds = 7200
        max_bytes = 100
        require = ["visible"]

        [[class]]
        name = "plain"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["b-*"]
        min_age_seconds = 43200
        max_bytes = 100
        require = ["visible"]
        """
    )

    config = setup.load()

    assert config.classes["trimmed"].budget_min_age_seconds == 7200
    assert config.classes["plain"].budget_min_age_seconds == 43200
    assert config.classes["plain"].budget_scan_seconds == 30


def test_given_an_entry_whose_lstat_fails_when_the_budget_walks_then_unknown_and_nothing_evicted(
    setup, capsys, monkeypatch
):
    hidden = entry(setup, "job-x", 12)
    a = entry(setup, "job-a", 10)
    b = entry(setup, "job-b", 9)
    write(setup, max_bytes=sized(b))
    real = os.lstat

    def lstat(path, *args, **kwargs):
        if os.fspath(path) == str(hidden):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)

    code, value = run(capsys, setup)

    assert code == 0
    assert a.exists() and b.exists()
    budget = report_of(value)["budget"]
    assert budget["measured_partial"] is True
    assert budget["state"] == "unknown"
    assert budget["evicted"] == 0

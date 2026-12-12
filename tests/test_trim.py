"""The trim tier: below warn_pct, age-residue takes its oldest entries sooner and stops at the
trim exit, and a target = "trim" tool-command runs down to the trim exit.

The volume reading is the one seam: its percentage is computed from the real entries left
in the root, so a removal lowers the next reading the way it would on a real disk.
"""

from __future__ import annotations

import math
import os
import sys
import time

import pytest
from conftest import cli_json, run_cli, toml_path

from host_hygiene import measure

HOUR = 3600
TOTAL = 1_000_000


def _exe() -> str:
    return sys.executable.replace(os.sep, "/")


def aged(path, seconds: float) -> None:
    stamp = time.time() - seconds
    for directory, _, files in os.walk(path):
        for name in files:
            os.utime(os.path.join(directory, name), (stamp, stamp))
        os.utime(directory, (stamp, stamp))


def entry(setup, name: str, hours: float):
    path = setup.root / name
    path.mkdir()
    (path / "data.bin").write_bytes(b"x" * 64)
    aged(path, hours * HOUR)
    return path


def seam_volume(monkeypatch, setup, *, base: float, per_entry: float = 0.0, device=None):
    """Volume percent = base + per_entry for each job-* entry still in the root."""

    def read(path, **_):
        count = sum(1 for name in os.listdir(setup.root) if name.startswith("job-"))
        pct = base + per_entry * count
        used = int(TOTAL * pct / 100)
        dev = os.stat(setup.root).st_dev if device is None else device
        return measure.Reading(
            str(path),
            dev,
            "ok",
            "",
            TOTAL,
            used,
            TOTAL - used,
            100.0 * used / TOTAL,
            None,
            measure.QuotaReading("unsupported", "user", 0),
        )

    monkeypatch.setattr(measure, "read", read)


def unknown_volume(monkeypatch, setup):
    def read(path, **_):
        return measure.Reading(
            str(path), os.stat(setup.root).st_dev, "unknown", "EACCES", 0, 0, 0, 0.0, None
        )

    monkeypatch.setattr(measure, "read", read)


def write(setup, *, trim_pct: int = 70, class_extra: str = "", extra: str = "") -> None:
    setup.write(
        f"""
        [[volume]]
        name = "work"
        path = "{toml_path(setup.root)}"

        [pressure]
        trim_pct = {trim_pct}
        warn_pct = 80
        act_pct = 90
        critical_pct = 95
        exit_margin_pct = 5

        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*"]
        min_age_seconds = 86400
        trim_min_age_seconds = 7200
        require = ["not-resident", "no-flock", "visible"]
        {class_extra}

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        on = []
        {extra}
        """
    )


def run(capsys, setup, *extra, pass_name="fast"):
    return cli_json(capsys, "run", "--pass", pass_name, "--config", str(setup.file), *extra)


def left(setup) -> list[str]:
    return sorted(name for name in os.listdir(setup.root) if name.startswith("job-"))


def report_of(value, name="residue"):
    return next(row for row in value["classes"] if row["class"] == name)


def kept_reasons(report):
    return {
        os.path.basename(row["target"]): row["reason"]
        for row in report["details"]
        if row["action"] == "kept"
    }


def test_given_a_volume_at_trim_when_the_pass_runs_then_oldest_go_first_until_the_trim_exit(
    setup, monkeypatch, capsys
):
    write(setup)
    for name, hours in [
        ("job-old", 48),
        ("job-6h", 6),
        ("job-5h", 5),
        ("job-4h", 4),
        ("job-3h", 3),
        ("job-young", 0.5),
    ]:
        entry(setup, name, hours)
    seam_volume(monkeypatch, setup, base=50, per_entry=4)

    code, value = run(capsys, setup)

    assert code == 0
    assert left(setup) == ["job-3h", "job-4h", "job-young"]
    report = report_of(value)
    assert report["reclaimed"] == 3
    assert report["trim"]["active"] is True
    assert report["trim"]["min_age_seconds"] == 7200
    assert report["trim"]["roots"]["tmp"] == {"volume": "work", "state": "active"}
    reasons = kept_reasons(report)
    assert reasons["job-3h"] == reasons["job-4h"] == "below-exit"
    assert reasons["job-young"] == "too-young"
    volume = value["volumes"][0]
    assert volume["tier"] == "trim"
    assert volume["trim_exit_pct"] == 65.0


def test_given_a_volume_below_trim_when_the_pass_runs_then_only_min_age_applies(
    setup, monkeypatch, capsys
):
    write(setup)
    for name, hours in [("job-old", 48), ("job-6h", 6), ("job-3h", 3)]:
        entry(setup, name, hours)
    seam_volume(monkeypatch, setup, base=60)

    code, value = run(capsys, setup)

    assert code == 0
    assert left(setup) == ["job-3h", "job-6h"]
    report = report_of(value)
    assert report["trim"]["active"] is False
    assert report["trim"]["min_age_seconds"] == 86400
    assert report["trim"]["roots"]["tmp"]["state"] == "trim/below-trim"
    assert set(kept_reasons(report).values()) == {"too-young"}
    assert value["volumes"][0]["tier"] == "below_warn"


def test_given_a_root_on_no_configured_volume_when_the_pass_runs_then_no_trim_effect(
    setup, monkeypatch, capsys
):
    write(setup)
    for name, hours in [("job-old", 48), ("job-6h", 6)]:
        entry(setup, name, hours)
    seam_volume(monkeypatch, setup, base=90, device=os.stat(setup.root).st_dev + 1)

    code, value = run(capsys, setup)

    assert code == 0
    assert left(setup) == ["job-6h"]
    report = report_of(value)
    assert report["trim"]["active"] is False
    assert report["trim"]["roots"]["tmp"] == {"volume": None, "state": "trim/no-volume"}


def test_given_a_trim_plan_when_dry_run_then_nothing_is_deleted(setup, monkeypatch, capsys):
    write(setup)
    for name, hours in [("job-6h", 6), ("job-5h", 5)]:
        entry(setup, name, hours)
    seam_volume(monkeypatch, setup, base=66, per_entry=4)

    code, value = run(capsys, setup, "--dry-run")

    assert code == 0
    assert left(setup) == ["job-5h", "job-6h"]
    assert report_of(value)["would_remove"] == 2


TOOL = """
[[class]]
name = "cache-trim"
kind = "tool-command"
volume = "work"
target = "trim"
run = ["{exe}", "-c", "import sys; open('{out}', 'w').write(repr(sys.argv[1:]))",
       "{{volume}}", "{{shortfall_bytes}}"]

[[pass]]
name = "trim"
classes = ["cache-trim"]
every_seconds = 3600
on = []
"""


def tool(setup) -> str:
    out = toml_path(setup.tmp_path / "argv.txt")
    write(setup, extra=TOOL.format(exe=_exe(), out=out))
    return out


def test_given_a_trim_target_at_trim_when_it_runs_then_shortfall_is_to_the_trim_exit(
    setup, monkeypatch, capsys
):
    out = tool(setup)
    seam_volume(monkeypatch, setup, base=74)

    code, value = run(capsys, setup, pass_name="trim")

    assert code == 0
    report = report_of(value, "cache-trim")
    assert report["status"] == "completed"
    used = int(TOTAL * 74 / 100)
    expected = max(0, math.ceil(used - 65 / 100.0 * TOTAL))
    assert open(out).read() == repr([str(setup.root), str(expected)])


def test_given_a_trim_target_below_trim_when_it_runs_then_skipped_not_needed(
    setup, monkeypatch, capsys
):
    out = tool(setup)
    seam_volume(monkeypatch, setup, base=69)

    code, value = run(capsys, setup, pass_name="trim")

    assert code == 0
    assert report_of(value, "cache-trim")["status"] == "skipped-not-needed"
    assert not os.path.exists(out)


def test_given_a_trim_target_whose_volume_is_unreadable_when_it_runs_then_runs_nothing(
    setup, monkeypatch, capsys
):
    out = tool(setup)
    unknown_volume(monkeypatch, setup)

    code, value = run(capsys, setup, pass_name="trim")

    report = report_of(value, "cache-trim")
    assert report["status"] == "skipped-unknown-reading"
    assert report["reason"] == "EACCES"
    assert not os.path.exists(out)


@pytest.mark.parametrize(
    ("trim_pct", "class_extra", "named"),
    [
        (80, "", "trim_pct"),
        (85, "", "trim_pct"),
        (70, "", None),
    ],
)
def test_given_trim_pct_against_warn_pct_when_config_check_then_refused_naming_the_key(
    setup, capsys, trim_pct, class_extra, named
):
    write(setup, trim_pct=trim_pct, class_extra=class_extra)

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    if named is None:
        assert code == 0
    else:
        assert code == 2
        assert named in err


def test_given_a_trim_floor_under_600_when_config_check_then_refused_naming_the_key(setup, capsys):
    write(setup)
    text = setup.file.read_text().replace(
        "trim_min_age_seconds = 7200", "trim_min_age_seconds = 300"
    )
    setup.file.write_text(text)

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "trim_min_age_seconds" in err


def test_given_a_trim_target_without_a_volume_when_config_check_then_refused_naming_the_class(
    setup, capsys
):
    write(
        setup,
        extra="""
        [[class]]
        name = "cache-trim"
        kind = "tool-command"
        target = "trim"
        run = ["true"]
        """,
    )

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "'cache-trim'" in err
    assert "volume" in err


def test_given_an_unknown_target_when_config_check_then_refused(setup, capsys):
    write(
        setup,
        extra="""
        [[class]]
        name = "cache-trim"
        kind = "tool-command"
        volume = "work"
        target = "warn"
        run = ["true"]
        """,
    )

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "target" in err


def test_given_a_trim_key_on_another_kind_when_config_check_then_refused(setup, capsys):
    write(
        setup,
        extra="""
        [[class]]
        name = "scratch"
        kind = "owner-root"
        roots = ["tmp"]
        trim_min_age_seconds = 7200
        """,
    )

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "trim_min_age_seconds" in err


def test_given_a_profile_that_retunes_trim_when_loaded_then_the_overlay_applies(setup, capsys):
    write(
        setup,
        extra="""
        [profile.small]
        platform = "linux"

        [profile.small.pressure]
        trim_pct = 60

        [[profile.small.class]]
        name = "residue"
        trim_min_age_seconds = 3600
        """,
    )

    config = setup.load(profile="small")

    assert config.pressure.trim_pct == 60
    assert config.classes["residue"].trim_min_age_seconds == 3600

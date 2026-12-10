"""tool-command placeholders: {volume} and {shortfall_bytes} from the same reading policy uses."""

from __future__ import annotations

import dataclasses
import os
import sys

from host_hygiene import classes, measure
from host_hygiene.classes import DeadSince, RunContext, ToolCommandClass
from host_hygiene.proof import Visibility


def _config(setup, *, act_pct: int, dry: bool = False):
    exe = sys.executable.replace(os.sep, "/")
    out = (setup.tmp_path / "argv.txt").as_posix()
    setup.write(
        f"""
        [[volume]]
        name = "home"
        path = "{setup.root.as_posix()}"

        [pressure]
        warn_pct = {act_pct - 2}
        act_pct = {act_pct}
        critical_pct = {act_pct + 1}
        exit_margin_pct = 5

        [[class]]
        name = "thin"
        kind = "tool-command"
        volume = "home"
        run = ["{exe}", "-c", "import sys; open('{out}', 'w').write(repr(sys.argv[1:]))",
               "{{volume}}", "{{shortfall_bytes}}"]

        [[pass]]
        name = "relief"
        classes = ["thin"]
        every_seconds = 3600
        on = ["pressure"]
        """
    )
    return setup.load()


def _run(config, readings=None):
    ctx = RunContext(
        config,
        0.0,
        Visibility("visible", "", 1, 0),
        False,
        DeadSince.load(config.package.state_dir),
        readings or {},
    )
    return ToolCommandClass(config.classes["thin"]).execute(ctx)


def test_given_a_volume_over_act_when_the_class_runs_then_both_placeholders_render(setup):
    config = _config(setup, act_pct=3)
    reading = measure.read(setup.root)

    report = _run(config, {"home": reading})

    expected = classes.shortfall_bytes(reading, config)
    argv = (setup.tmp_path / "argv.txt").read_text()
    assert report.status == "completed"
    assert expected > 0
    assert argv == repr([reading.path, str(expected)])


def test_given_no_shortfall_when_the_class_runs_then_it_records_skipped_not_needed(setup):
    config = _config(setup, act_pct=98)
    reading = dataclasses.replace(
        measure.read(setup.root), bytes_used=1, bytes_avail=10**12, bytes_pct=0.0
    )

    report = _run(config, {"home": reading})

    assert report.status == "skipped-not-needed"
    assert not (setup.tmp_path / "argv.txt").exists()


def test_given_an_unknown_reading_when_the_class_runs_then_it_skips_with_the_reason(setup):
    config = _config(setup, act_pct=3)

    report = _run(config, {"home": measure.read(setup.tmp_path / "missing")})

    assert report.status == "skipped-unknown-reading"
    assert report.reason == "ENOENT"
    assert not (setup.tmp_path / "argv.txt").exists()


def test_given_a_reading_when_shortfall_is_computed_then_it_reaches_act_minus_margin(setup):
    config = _config(setup, act_pct=50)
    reading = dataclasses.replace(
        measure.read(setup.root), bytes_used=80, bytes_avail=20, bytes_pct=80.0
    )

    assert classes.shortfall_bytes(reading, config) == 35

"""config check: the template passes, and each refusal the design lists is refused."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import cli_json, run_cli

from host_hygiene import owner
from host_hygiene.config import ConfigError, load

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "host-hygiene.toml"


@pytest.mark.parametrize(
    "profile", [None, "example-linux", "example-macos", "example-windows-hook"]
)
def test_given_the_template_config_when_checked_then_it_exits_0(capsys, profile):
    argv = ["config", "check", "--config", str(EXAMPLE)]
    if profile:
        argv += ["--profile", profile]

    code, value = cli_json(capsys, *argv)

    assert code == 0
    assert value["ok"] is True


def test_given_the_macos_profile_when_loaded_then_local_snapshots_runs_only_on_pressure():
    config = load(EXAMPLE, profile="example-macos")

    holders = [p for p in config.passes.values() if "local-snapshots" in p.classes]

    assert [p.name for p in holders] == ["pressure-relief"]
    assert "pressure" in holders[0].on
    assert config.classes["local-snapshots"].volume == "home"


def test_given_placeholders_when_loaded_then_they_expand_per_os(setup):
    setup.write(
        """
        [[volume]]
        name = "tmp"
        path = "{tmp}"
        [[volume]]
        name = "home"
        path = "{home}"
        """
    )

    config = setup.load()

    assert config.volumes[0].path == Path(owner.host_temp_dir())
    assert config.volumes[1].path == Path.home()


REFUSALS = {
    "class root names no root": (
        """
        [[class]]
        name = "a"
        kind = "owner-root"
        roots = ["nowhere"]
        """,
        "names no [[root]]",
    ),
    "age-residue without require": (
        """
        [[class]]
        name = "a"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["x*"]
        min_age_seconds = 3600
        """,
        "require",
    ),
    "age-residue under 600 seconds": (
        """
        [[class]]
        name = "a"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["x*"]
        min_age_seconds = 599
        require = ["not-resident"]
        """,
        "min_age_seconds",
    ),
    "pass naming an unknown class": (
        """
        [[pass]]
        name = "fast"
        classes = ["ghost"]
        every_seconds = 300
        """,
        "unknown class",
    ),
    "profile with a bad platform": (
        """
        [profile.example-host]
        platform = "plan9"
        """,
        "platform",
    ),
    "unknown key": (
        """
        [[class]]
        name = "a"
        kind = "owner-root"
        roots = ["tmp"]
        colour = "blue"
        """,
        "unknown key",
    ),
    "hook scheduler without a reason": (
        """
        [profile.example-host]
        platform = "windows"
        scheduler = "hook"
        """,
        "reason",
    ),
    "shortfall placeholder without a volume": (
        """
        [[class]]
        name = "thin"
        kind = "tool-command"
        run = ["tool", "{shortfall_bytes}"]
        """,
        "no volume key",
    ),
    "busy_output that is not a list": (
        """
        [[class]]
        name = "uv-cache"
        kind = "tool-command"
        run = ["uv", "cache", "prune"]
        busy_output = "lock"
        """,
        "busy_output must be a list",
    ),
    "busy_output that is not a regular expression": (
        """
        [[class]]
        name = "uv-cache"
        kind = "tool-command"
        run = ["uv", "cache", "prune"]
        busy_output = ["Timeout ("]
        """,
        "is not a regular expression",
    ),
    "overlay changing a proof rule": (
        """
        [[class]]
        name = "a"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["x*"]
        require = ["not-resident"]

        [profile.example-host]
        platform = "linux"
        [[profile.example-host.class]]
        name = "a"
        require = []
        """,
        "may not change",
    ),
}


@pytest.mark.parametrize("case", sorted(REFUSALS))
def test_given_an_invalid_config_when_checked_then_it_is_refused(setup, capsys, case):
    body, needle = REFUSALS[case]
    setup.write(body)
    argv = ["config", "check", "--config", str(setup.file)]
    if "[profile.example-host]" in body:
        argv += ["--profile", "example-host"]

    code, _, err = run_cli(capsys, *argv)

    assert code == 2
    assert needle in err


def test_given_a_top_level_hook_scheduler_when_loaded_then_it_is_refused(setup):
    setup.write("", package='scheduler = "hook"')

    with pytest.raises(ConfigError, match="profile overlay"):
        setup.load()


def test_given_an_undefined_profile_when_loaded_then_it_is_refused(setup):
    setup.write("")

    with pytest.raises(ConfigError, match="not defined"):
        setup.load(profile="missing")


def test_given_a_quarantine_grace_under_the_floor_when_checked_then_it_is_refused(setup, capsys):
    setup.write("", package="quarantine_grace_seconds = 599")

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "quarantine_grace_seconds" in err

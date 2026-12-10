"""install, remove, status and kick through the injected scheduler runner."""

from __future__ import annotations

import codecs
import os
from pathlib import Path

import pytest

from host_hygiene.schedule.native import (
    CommandResult,
    PassSpec,
    install,
    kick,
    remove,
    render,
    status,
)


def _uid() -> int:
    getuid = getattr(os, "getuid", None)
    return getuid() if getuid is not None else 0


def _units(home: Path) -> Path:
    return home / ".config" / "systemd" / "user"


def _agents(home: Path) -> Path:
    return home / "Library" / "LaunchAgents"


def _tasks(home: Path) -> Path:
    return home / "AppData" / "Local" / "host-hygiene" / "schedule"


SYSTEMCTL_PROBE = ("systemctl", "--user", "show", "--property=Version")
SCHTASKS_PROBE = ("schtasks", "/Query", "/FO", "CSV", "/NH")


def _probe_for(platform: str) -> tuple[str, ...]:
    if platform == "macos":
        return ("launchctl", "print", f"gui/{_uid()}")
    return SYSTEMCTL_PROBE if platform == "linux" else SCHTASKS_PROBE


def test_given_linux_when_installed_then_units_written_reloaded_and_timers_enabled(
    home, runner, pass_table
):
    result = install(pass_table, "linux")

    units = _units(home)
    assert result.state == "installed"
    assert sorted(Path(path).name for path in result.written) == [
        "host-hygiene-daily.service",
        "host-hygiene-daily.timer",
        "host-hygiene-fast.service",
        "host-hygiene-fast.timer",
    ]
    assert result.removed == ()
    for filename, text in render(pass_table, "linux").items():
        assert (units / filename).read_text(encoding="utf-8") == text
    assert runner.calls == [
        SYSTEMCTL_PROBE,
        ("systemctl", "--user", "daemon-reload"),
        ("systemctl", "--user", "enable", "--now", "host-hygiene-fast.timer"),
        ("systemctl", "--user", "enable", "--now", "host-hygiene-daily.timer"),
    ]


def test_given_xdg_config_home_when_installed_on_linux_then_units_go_under_it(
    home, runner, pass_table, monkeypatch, tmp_path
):
    config_home = tmp_path / "xdg-config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))

    install(pass_table, "linux")

    assert (config_home / "systemd" / "user" / "host-hygiene-fast.timer").is_file()
    assert not _units(home).exists()


def test_given_macos_when_installed_then_plists_written_booted_out_and_bootstrapped(
    home, runner, pass_table
):
    result = install(pass_table, "macos")

    agents = _agents(home)
    domain = f"gui/{_uid()}"
    assert result.state == "installed"
    assert sorted(Path(path).name for path in result.written) == [
        "io.github.host-hygiene.daily.plist",
        "io.github.host-hygiene.fast.plist",
    ]
    assert (home / "Library" / "Application Support" / "host-hygiene" / "logs").is_dir()
    assert runner.calls == [
        ("launchctl", "print", domain),
        ("launchctl", "bootout", f"{domain}/io.github.host-hygiene.fast"),
        ("launchctl", "bootstrap", domain, str(agents / "io.github.host-hygiene.fast.plist")),
        ("launchctl", "bootout", f"{domain}/io.github.host-hygiene.daily"),
        ("launchctl", "bootstrap", domain, str(agents / "io.github.host-hygiene.daily.plist")),
    ]


def test_given_macos_agent_not_loaded_when_installed_then_failed_bootout_is_tolerated(
    home, runner, pass_table
):
    domain = f"gui/{_uid()}"
    runner.respond(
        ("launchctl", "bootout", f"{domain}/io.github.host-hygiene.fast"),
        CommandResult(3, "", "No such process"),
    )

    assert install(pass_table, "macos").state == "installed"


def test_given_windows_when_installed_then_utf16_xml_written_and_tasks_created(
    home, runner, pass_table
):
    result = install(pass_table, "windows")

    tasks = _tasks(home)
    assert result.state == "installed"
    rendered = render(pass_table, "windows")
    for filename, text in rendered.items():
        content = (tasks / filename).read_bytes()
        assert content.startswith(codecs.BOM_UTF16_LE)
        assert content[len(codecs.BOM_UTF16_LE) :].decode("utf-16-le") == text
    assert runner.calls == [
        SCHTASKS_PROBE,
        (
            "schtasks",
            "/Create",
            "/XML",
            str(tasks / "host-hygiene-fast.xml"),
            "/TN",
            "\\host-hygiene\\fast",
            "/F",
        ),
        (
            "schtasks",
            "/Create",
            "/XML",
            str(tasks / "host-hygiene-daily.xml"),
            "/TN",
            "\\host-hygiene\\daily",
            "/F",
        ),
    ]


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
def test_given_installed_table_when_installed_again_then_unchanged_and_nothing_written(
    platform, home, runner, pass_table
):
    install(pass_table, platform)
    snapshot = {path: path.stat().st_mtime_ns for path in home.rglob("*") if path.is_file()}
    runner.calls.clear()

    result = install(pass_table, platform)

    assert result.state == "unchanged"
    assert result.written == () and result.removed == ()
    assert runner.calls == [_probe_for(platform)]
    assert {path: path.stat().st_mtime_ns for path in home.rglob("*") if path.is_file()} == snapshot


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
def test_given_matching_units_and_scheduler_down_when_installed_then_unchanged_unverified(
    platform, home, runner, pass_table
):
    install(pass_table, platform)
    snapshot = {path: path.stat().st_mtime_ns for path in home.rglob("*") if path.is_file()}
    runner.respond(_probe_for(platform), CommandResult(1, "", "no user scheduler"))

    result = install(pass_table, platform)

    assert result.state == "unchanged-unverified"
    assert "no user scheduler" in result.reason
    assert {path: path.stat().st_mtime_ns for path in home.rglob("*") if path.is_file()} == snapshot


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
def test_given_differing_units_and_scheduler_down_when_installed_then_failed_and_untouched(
    platform, home, runner, pass_table
):
    install(pass_table, platform)
    snapshot = {path: path.read_bytes() for path in home.rglob("*") if path.is_file()}
    runner.respond(_probe_for(platform), CommandResult(1, "", "no user scheduler"))

    result = install(pass_table[:1], platform)

    assert result.state == "failed"
    assert "differ from the pass table" in result.reason
    assert {path: path.read_bytes() for path in home.rglob("*") if path.is_file()} == snapshot


def test_given_one_pass_changed_when_installed_again_then_only_that_pass_is_rewritten(
    home, runner, pass_table
):
    install(pass_table, "linux")
    runner.calls.clear()
    fast, daily = pass_table
    moved = PassSpec(
        fast.name, fast.every_seconds, (*fast.argv[:-1], "/srv/moved.toml"), on_low_disk=True
    )

    result = install((moved, daily), "linux")

    assert result.state == "installed"
    assert sorted(Path(path).name for path in result.written) == ["host-hygiene-fast.service"]
    assert runner.calls == [
        SYSTEMCTL_PROBE,
        ("systemctl", "--user", "daemon-reload"),
        ("systemctl", "--user", "enable", "--now", "host-hygiene-fast.timer"),
    ]


def test_given_pass_dropped_from_table_when_installed_then_its_units_are_disabled_and_removed(
    home, runner, pass_table
):
    install(pass_table, "linux")
    runner.calls.clear()

    result = install(pass_table[:1], "linux")

    units = _units(home)
    assert result.state == "installed"
    assert sorted(Path(path).name for path in result.removed) == [
        "host-hygiene-daily.service",
        "host-hygiene-daily.timer",
    ]
    assert not (units / "host-hygiene-daily.timer").exists()
    assert (units / "host-hygiene-fast.timer").exists()
    assert runner.calls == [
        SYSTEMCTL_PROBE,
        ("systemctl", "--user", "disable", "--now", "host-hygiene-daily.timer"),
        ("systemctl", "--user", "daemon-reload"),
    ]


@pytest.mark.parametrize(
    ("platform", "probe", "failure"),
    [
        (
            "linux",
            SYSTEMCTL_PROBE,
            CommandResult(1, "", "Failed to connect to bus: No medium found"),
        ),
        ("macos", None, CommandResult(113, "", "Could not find domain for port identifier")),
        ("windows", SCHTASKS_PROBE, CommandResult(1, "", "ERROR: Access is denied.")),
    ],
)
def test_given_unreachable_user_scheduler_when_installed_then_unavailable_and_nothing_written(
    platform, probe, failure, home, runner, pass_table
):
    runner.respond(probe or ("launchctl", "print", f"gui/{_uid()}"), failure)

    result = install(pass_table, platform)

    assert result.state == "unavailable"
    assert failure.stderr in result.reason
    assert result.written == () and result.removed == ()
    assert [path for path in home.rglob("*") if path.is_file()] == []
    assert len(runner.calls) == 1


def test_given_missing_scheduler_binary_when_installed_with_real_runner_then_unavailable(
    home, pass_table, monkeypatch
):
    monkeypatch.setenv("PATH", str(home / "empty-bin"))

    result = install(pass_table, "linux")

    assert result.state == "unavailable"
    assert "not found" in result.reason
    assert not _units(home).exists()


def test_given_enable_fails_when_installed_then_failed_with_reason(home, runner, pass_table):
    runner.respond(
        ("systemctl", "--user", "enable", "--now", "host-hygiene-fast.timer"),
        CommandResult(1, "", "Unit host-hygiene-fast.timer has a bad setting"),
    )

    result = install(pass_table, "linux")

    assert result.state == "failed"
    assert "bad setting" in result.reason


def test_given_dry_run_when_installed_then_plan_reported_and_nothing_written_or_activated(
    home, runner, pass_table
):
    result = install(pass_table, "linux", dry_run=True)

    assert result.state == "installed"
    assert result.reason == "dry-run"
    assert len(result.written) == 4
    assert not _units(home).exists()
    assert runner.calls == [SYSTEMCTL_PROBE]


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
def test_given_invalid_table_when_installed_then_value_error_and_nothing_written(
    platform, home, runner
):
    with pytest.raises(ValueError):
        install([PassSpec("Bad_Name", 300, ("/bin/true",))], platform)
    with pytest.raises(ValueError):
        install([PassSpec("fast", 30, ("/bin/true",))], platform)
    assert runner.calls == []
    assert [path for path in home.rglob("*") if path.is_file()] == []


def test_given_installed_units_when_removed_then_every_prefixed_unit_goes_and_foreign_files_stay(
    home, runner, pass_table
):
    install(pass_table, "linux")
    units = _units(home)
    foreign = [
        units / "other-app.timer",
        units / "host-hygiene.timer",
        units / "host-hygiene-notes.txt",
        units / "host-hygienefast.service",
        units / "host-hygiene-Upper.timer",
    ]
    for path in foreign:
        path.write_text("keep\n", encoding="utf-8")
    runner.calls.clear()

    result = remove("linux")

    assert result.state == "removed"
    assert sorted(Path(path).name for path in result.removed) == [
        "host-hygiene-daily.service",
        "host-hygiene-daily.timer",
        "host-hygiene-fast.service",
        "host-hygiene-fast.timer",
    ]
    assert sorted(path.name for path in units.iterdir()) == sorted(path.name for path in foreign)
    assert runner.calls == [
        SYSTEMCTL_PROBE,
        ("systemctl", "--user", "disable", "--now", "host-hygiene-daily.timer"),
        ("systemctl", "--user", "disable", "--now", "host-hygiene-fast.timer"),
        ("systemctl", "--user", "daemon-reload"),
    ]


def test_given_macos_agents_when_removed_then_booted_out_and_foreign_plists_stay(
    home, runner, pass_table
):
    install(pass_table, "macos")
    agents = _agents(home)
    foreign = agents / "com.example.other.plist"
    foreign.write_text("keep\n", encoding="utf-8")
    runner.calls.clear()

    result = remove("macos")

    domain = f"gui/{_uid()}"
    assert result.state == "removed"
    assert [path.name for path in agents.iterdir()] == [foreign.name]
    assert runner.calls == [
        ("launchctl", "print", domain),
        ("launchctl", "bootout", f"{domain}/io.github.host-hygiene.daily"),
        ("launchctl", "bootout", f"{domain}/io.github.host-hygiene.fast"),
    ]


def test_given_windows_tasks_when_removed_then_deleted_by_task_name(home, runner, pass_table):
    install(pass_table, "windows")
    runner.calls.clear()

    result = remove("windows")

    assert result.state == "removed"
    assert list(_tasks(home).iterdir()) == []
    assert runner.calls == [
        SCHTASKS_PROBE,
        ("schtasks", "/Delete", "/TN", "\\host-hygiene\\daily", "/F"),
        ("schtasks", "/Delete", "/TN", "\\host-hygiene\\fast", "/F"),
    ]


def test_given_other_prefix_installed_when_removed_with_default_prefix_then_other_units_stay(
    home, runner, pass_table
):
    install(pass_table, "linux", label_prefix="acme")

    result = remove("linux")

    assert result.state == "unchanged"
    assert sorted(path.name for path in _units(home).iterdir())[0] == "acme-daily.service"


def test_given_nothing_installed_when_removed_then_unchanged_without_scheduler_calls(home, runner):
    assert remove("linux").state == "unchanged"
    assert runner.calls == []


def test_given_installed_linux_units_when_status_then_each_pass_reports_timer_state(
    home, runner, pass_table
):
    install(pass_table, "linux")
    runner.respond(
        (
            "systemctl",
            "--user",
            "show",
            "host-hygiene-fast.timer",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=UnitFileState",
        ),
        CommandResult(0, "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n"),
    )
    runner.respond(
        (
            "systemctl",
            "--user",
            "show",
            "host-hygiene-daily.timer",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=UnitFileState",
        ),
        CommandResult(0, "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n"),
    )

    statuses = status("linux")

    assert [(item.name, item.label, item.loaded, item.state) for item in statuses] == [
        ("daily", "host-hygiene-daily.timer", False, "inactive"),
        ("fast", "host-hygiene-fast.timer", True, "active"),
    ]
    assert statuses[1].detail == "UnitFileState=enabled"


def test_given_installed_macos_agent_when_status_then_launchctl_print_is_parsed(
    home, runner, pass_table
):
    install(pass_table, "macos")
    domain = f"gui/{_uid()}"
    runner.respond(
        ("launchctl", "print", f"{domain}/io.github.host-hygiene.fast"),
        CommandResult(
            0, "io.github.host-hygiene.fast = {\n\tstate = not running\n\tlast exit code = 0\n}\n"
        ),
    )
    runner.respond(
        ("launchctl", "print", f"{domain}/io.github.host-hygiene.daily"),
        CommandResult(113, "", "Could not find service"),
    )

    statuses = status("macos")

    assert [(item.name, item.loaded, item.state, item.detail) for item in statuses] == [
        ("daily", False, "not-loaded", "Could not find service"),
        ("fast", True, "not running", "last exit code = 0"),
    ]


def test_given_installed_windows_task_when_status_then_schtasks_csv_is_parsed(
    home, runner, pass_table
):
    install(pass_table, "windows")
    runner.respond(
        ("schtasks", "/Query", "/TN", "\\host-hygiene\\fast", "/FO", "CSV", "/NH"),
        CommandResult(0, '"\\host-hygiene\\fast","12/10/2026 10:05:00 AM","Ready"\n'),
    )

    statuses = status("windows")

    assert [(item.name, item.label, item.loaded, item.state) for item in statuses] == [
        ("daily", "\\host-hygiene\\daily", True, "unknown"),
        ("fast", "\\host-hygiene\\fast", True, "ready"),
    ]
    assert statuses[1].detail == "next run 12/10/2026 10:05:00 AM"


def test_given_unreachable_scheduler_when_status_then_each_installed_pass_is_unavailable(
    home, runner, pass_table
):
    install(pass_table, "linux")
    runner.respond(SYSTEMCTL_PROBE, CommandResult(1, "", "Failed to connect to bus"))

    statuses = status("linux")

    assert {item.state for item in statuses} == {"unavailable"}
    assert all("Failed to connect to bus" in item.detail for item in statuses)


def test_given_nothing_installed_when_status_then_empty_list(home, runner):
    assert status("linux") == []
    assert runner.calls == []


@pytest.mark.parametrize(
    ("platform", "command"),
    [
        ("linux", ("systemctl", "--user", "start", "--no-block", "host-hygiene-fast.service")),
        ("macos", ("launchctl", "kickstart", f"gui/{_uid()}/io.github.host-hygiene.fast")),
        ("windows", ("schtasks", "/Run", "/TN", "\\host-hygiene\\fast")),
    ],
)
def test_given_installed_pass_when_kicked_then_native_start_command_runs(
    platform, command, home, runner, pass_table
):
    install(pass_table, platform)
    runner.calls.clear()

    result = kick("fast", platform)

    assert result.state == "started"
    assert runner.calls == [command]


def test_given_kick_command_fails_when_kicked_then_failed_with_reason(home, runner, pass_table):
    install(pass_table, "linux")
    runner.respond(
        ("systemctl", "--user", "start", "--no-block", "host-hygiene-fast.service"),
        CommandResult(5, "", "Unit host-hygiene-fast.service not found."),
    )

    result = kick("fast", "linux")

    assert result.state == "failed"
    assert "not found" in result.reason


def test_given_pass_not_installed_when_kicked_then_not_installed_and_no_command(home, runner):
    result = kick("fast", "linux")

    assert result.state == "not-installed"
    assert runner.calls == []


def test_given_invalid_name_when_kicked_then_value_error(home, runner):
    with pytest.raises(ValueError, match="pass name"):
        kick("../fast", "linux")

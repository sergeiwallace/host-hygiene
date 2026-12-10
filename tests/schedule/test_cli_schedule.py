"""host-hygiene schedule through the real api, native and crontab backends."""

from __future__ import annotations

import json
import os
import sys

import pytest
from conftest import OWNER_ROOT_PASS, cli_json, run_cli

from host_hygiene.schedule import api, cron
from host_hygiene.schedule.native import CommandResult, current_platform

PROBES = {
    "linux": ("systemctl", "--user", "show", "--property=Version"),
    "windows": ("schtasks", "/Query", "/FO", "CSV", "/NH"),
}


def _probe() -> tuple[str, ...]:
    platform = current_platform()
    if platform == "macos":
        return ("launchctl", "print", f"gui/{os.getuid()}")
    return PROBES[platform]


@pytest.fixture
def native_unreachable(runner):
    runner.respond(_probe(), CommandResult(1, "", "no user scheduler on this host"))
    return runner


def _schedule(setup, capsys, *argv: str) -> tuple[int, str, str]:
    return run_cli(capsys, "schedule", *argv, "--config", str(setup.file))


def _record(setup) -> dict:
    return json.loads((setup.state / "scheduler.json").read_text(encoding="utf-8"))


def test_given_native_scheduler_when_installed_then_units_cover_every_pass(
    setup, capsys, home, runner, isolated_crontab
):
    setup.write(OWNER_ROOT_PASS)

    code, out, _ = _schedule(setup, capsys, "install")

    value = json.loads(out)
    assert code == 0
    assert value["backend"] == "native"
    assert value["state"] == "installed"
    assert value["written"]
    assert _record(setup)["backend"] == "native"
    spec = api.pass_specs(setup.load())[0]
    assert spec.argv == (
        sys.executable,
        "-m",
        "host_hygiene",
        "run",
        "--pass",
        "fast",
        "--config",
        os.path.abspath(setup.file),
    )


@pytest.mark.skipif(os.name == "nt", reason="cron is not used on Windows")
def test_given_no_native_scheduler_when_cron_answers_then_install_falls_back_to_cron(
    setup, capsys, home, native_unreachable, fake_crontab
):
    setup.write(OWNER_ROOT_PASS)
    fake_crontab.store.write_bytes(b"0 1 * * * /usr/bin/true\n")

    code, out, _ = _schedule(setup, capsys, "install", "--fallback", "cron,hook")
    status_code, value = cli_json(capsys, "schedule", "status", "--config", str(setup.file))

    assert code == 0
    assert out.startswith("state=fallback-cron reason=unavailable(")
    assert "no user scheduler on this host" in out
    assert _record(setup)["backend"] == "cron"
    lines = fake_crontab.content().splitlines(keepends=True)
    assert lines[0] == b"0 1 * * * /usr/bin/true\n"
    assert [cron.own_name(line, "host-hygiene") for line in lines[1:]] == ["fast"]
    assert status_code == 0
    assert value["backend"] == "cron"
    assert value["state"] == "scheduled"
    assert [row["name"] for row in value["passes"]] == ["fast"]


@pytest.mark.skipif(os.name == "nt", reason="cron is not used on Windows")
def test_given_cron_fallback_when_removed_then_only_own_crontab_lines_go(
    setup, capsys, home, native_unreachable, fake_crontab
):
    setup.write(OWNER_ROOT_PASS)
    fake_crontab.store.write_bytes(b"0 1 * * * /usr/bin/true\n")
    _schedule(setup, capsys, "install", "--fallback", "cron")

    code, out, _ = _schedule(setup, capsys, "remove")

    assert code == 0
    assert json.loads(out)["removed"] == ["crontab:fast"]
    assert fake_crontab.content() == b"0 1 * * * /usr/bin/true\n"


def test_given_neither_native_nor_cron_then_fallback_hook_and_status_degraded(
    setup, capsys, home, native_unreachable, no_crontab
):
    setup.write(OWNER_ROOT_PASS)

    code, out, _ = _schedule(setup, capsys, "install", "--fallback", "cron,hook")
    status_code, value = cli_json(capsys, "status", "--json", "--config", str(setup.file))

    assert code == 0
    assert out.startswith("state=fallback-hook")
    assert value["backend"] == "hook"
    assert value["state"] == "degraded-no-schedule"
    assert status_code == 1


def test_given_no_native_scheduler_and_no_fallback_then_install_exits_3_and_writes_nothing(
    setup, capsys, home, native_unreachable, no_crontab
):
    setup.write(OWNER_ROOT_PASS)

    code, out, _ = _schedule(setup, capsys, "install")

    assert code == 3
    assert out.startswith("unavailable(")
    assert [path for path in home.rglob("*") if path.is_file()] == []
    assert not (setup.state / "scheduler.json").exists()


@pytest.mark.skipif(os.name == "nt", reason="cron is not used on Windows")
def test_given_cron_fallback_when_native_returns_then_install_retires_the_cron_lines(
    setup, capsys, home, runner, fake_crontab
):
    setup.write(OWNER_ROOT_PASS)
    runner.respond(_probe(), CommandResult(1, "", "no user scheduler on this host"))
    _schedule(setup, capsys, "install", "--fallback", "cron")
    runner.responses.clear()

    code, out, _ = _schedule(setup, capsys, "install")

    value = json.loads(out)
    assert code == 0
    assert value["backend"] == "native"
    assert value["retired"]["removed"] == ["crontab:fast"]
    assert fake_crontab.content() == b""
    assert _record(setup)["backend"] == "native"


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
def test_given_a_platform_when_rendered_then_the_native_units_are_printed(
    setup, capsys, home, platform
):
    setup.write(OWNER_ROOT_PASS)

    code, value = cli_json(
        capsys, "schedule", "render", "--platform", platform, "--config", str(setup.file)
    )

    assert code == 0
    assert len(value) == (2 if platform == "linux" else 1)
    assert all("fast" in name for name in value)


def test_given_installed_units_when_status_then_every_configured_pass_is_listed(
    setup, capsys, home, runner, isolated_crontab
):
    setup.write(OWNER_ROOT_PASS)
    _schedule(setup, capsys, "install")

    _, value = cli_json(capsys, "schedule", "status", "--config", str(setup.file))

    assert value["backend"] == "native"
    assert [row["name"] for row in value["passes"]] == ["fast"]
    assert value["passes"][0]["label"]


def test_given_nothing_installed_when_status_then_each_pass_is_not_installed_and_exit_1(
    setup, capsys, home, runner
):
    setup.write(OWNER_ROOT_PASS)

    code, value = cli_json(capsys, "schedule", "status", "--config", str(setup.file))

    assert code == 1
    assert value["state"] == "incomplete"
    assert value["passes"][0]["state"] == "not-installed"


def test_given_installed_unit_when_kicked_then_the_native_start_runs(
    setup, capsys, home, runner, isolated_crontab
):
    setup.write(OWNER_ROOT_PASS)
    _schedule(setup, capsys, "install")
    runner.calls.clear()

    code, out, _ = _schedule(setup, capsys, "kick", "--pass", "fast")

    assert code == 0
    assert json.loads(out)["state"] == "started"
    assert len(runner.calls) == 1

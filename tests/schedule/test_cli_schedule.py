"""host-hygiene schedule through the real api, native and crontab backends."""

from __future__ import annotations

import getpass
import json
import os
import sys

import pytest
from conftest import OWNER_ROOT_PASS, cli_json, run_cli

from host_hygiene.schedule import api, cron, native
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
        "--scheduled",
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


POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="cron is not used on Windows")
BUS_DOWN = CommandResult(1, "", "no user scheduler on this host")


def _files(home) -> list:
    return sorted(path for path in home.rglob("*") if path.is_file())


@POSIX_ONLY
def test_given_crontab_write_fails_when_falling_back_then_hook_takes_over_and_it_is_reported(
    setup, capsys, home, native_unreachable, fake_crontab, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    monkeypatch.setenv("HOST_HYGIENE_TEST_CRONTAB_WRITE_FAIL", "crontab: write refused")

    code, out, err = _schedule(setup, capsys, "install", "--fallback", "cron,hook")

    assert code == 0
    assert out.startswith("state=fallback-hook")
    assert "fallback cron failed" in err and "write refused" in err
    assert _record(setup)["backend"] == "hook"
    assert fake_crontab.content() == b""


@POSIX_ONLY
def test_given_crontab_write_fails_and_no_hook_fallback_then_install_exits_3_unrecorded(
    setup, capsys, home, native_unreachable, fake_crontab, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    monkeypatch.setenv("HOST_HYGIENE_TEST_CRONTAB_WRITE_FAIL", "crontab: write refused")

    code, out, err = _schedule(setup, capsys, "install", "--fallback", "cron")

    assert code == 3
    assert out.startswith("unavailable(")
    assert "write refused" in err
    assert not (setup.state / "scheduler.json").exists()


def test_given_matching_units_and_bus_down_when_installed_then_native_is_kept_unverified(
    setup, capsys, home, runner, isolated_crontab
):
    setup.write(OWNER_ROOT_PASS)
    _schedule(setup, capsys, "install")
    units = _files(home)
    runner.respond(_probe(), BUS_DOWN)

    code, out, _ = _schedule(setup, capsys, "install", "--fallback", "cron,hook")
    status_code, status = cli_json(capsys, "schedule", "status", "--config", str(setup.file))

    value = json.loads(out)
    assert code == 0
    assert value["state"] == "unchanged-unverified"
    assert "no user scheduler on this host" in value["reason"]
    assert _record(setup)["backend"] == "native"
    assert _files(home) == units
    if isolated_crontab is not None:
        assert "-" not in isolated_crontab.calls()
    assert status_code == 1
    assert [(row["name"], row["state"]) for row in status["passes"]] == [("fast", "unknown")]


def test_given_differing_units_and_bus_down_when_installed_then_refused_without_fallback(
    setup, capsys, home, runner, isolated_crontab
):
    setup.write(OWNER_ROOT_PASS)
    _schedule(setup, capsys, "install")
    units = {path: path.read_bytes() for path in _files(home)}
    before = _record(setup)
    setup.write(OWNER_ROOT_PASS.replace("every_seconds = 300", "every_seconds = 600"))
    runner.respond(_probe(), BUS_DOWN)

    code, out, _ = _schedule(setup, capsys, "install", "--fallback", "cron,hook")

    value = json.loads(out)
    assert code == 1
    assert value["state"] == "failed"
    assert "differ from the pass table" in value["reason"]
    assert "no user scheduler on this host" in value["reason"]
    assert {path: path.read_bytes() for path in _files(home)} == units
    assert _record(setup) == before
    if isolated_crontab is not None:
        assert "-" not in isolated_crontab.calls()


def test_given_units_on_disk_when_the_hook_fallback_is_tried_then_it_refuses(
    setup, capsys, home, runner, isolated_crontab, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    _schedule(setup, capsys, "install")
    before = _record(setup)
    monkeypatch.setattr(
        api, "install", lambda *_a, **_k: {"state": "unavailable(test)", "exit_code": 3}
    )

    code, out, err = _schedule(setup, capsys, "install", "--fallback", "hook")

    assert code == 3
    assert out.startswith("unavailable(")
    assert "fallback hook refused" in err and "still on disk" in err
    assert _record(setup) == before


def test_given_hook_fallback_when_native_answers_again_then_install_moves_back_to_native(
    setup, capsys, home, runner, no_crontab
):
    setup.write(OWNER_ROOT_PASS)
    runner.respond(_probe(), BUS_DOWN)
    _, out, _ = _schedule(setup, capsys, "install", "--fallback", "cron,hook")
    assert out.startswith("state=fallback-hook")
    runner.responses.clear()

    code, out, _ = _schedule(setup, capsys, "install", "--fallback", "cron,hook")
    _, health = cli_json(capsys, "status", "--json", "--config", str(setup.file))

    assert code == 0
    assert json.loads(out)["state"] == "installed"
    assert _record(setup)["backend"] == "native"
    assert health["backend"] == "native"
    assert health["state"] != "degraded-no-schedule"
    assert _files(home)


@POSIX_ONLY
def test_given_every_mechanism_present_when_removed_then_all_go_and_foreign_lines_stay(
    setup, capsys, home, runner, fake_crontab
):
    setup.write(OWNER_ROOT_PASS)
    _schedule(setup, capsys, "install")
    own_line = cron.render_lines(api.pass_specs(setup.load()))[0].encode()
    fake_crontab.store.write_bytes(b"0 1 * * * /usr/bin/true\n" + own_line)
    (setup.state / "scheduler.json").write_text(json.dumps({"backend": "hook"}))

    code, out, _ = _schedule(setup, capsys, "remove")

    value = json.loads(out)
    assert code == 0
    assert value["state"] == "removed"
    assert "crontab:fast" in value["removed"]
    assert value["record_removed"] is True
    assert _files(home) == []
    assert fake_crontab.content() == b"0 1 * * * /usr/bin/true\n"
    assert not (setup.state / "scheduler.json").exists()


def test_given_units_and_bus_down_when_removed_then_exit_1_and_everything_is_kept(
    setup, capsys, home, runner, isolated_crontab
):
    setup.write(OWNER_ROOT_PASS)
    _schedule(setup, capsys, "install")
    units = _files(home)
    runner.respond(_probe(), BUS_DOWN)

    code, out, err = _schedule(setup, capsys, "remove")

    assert code == 1
    assert json.loads(out)["state"] == "failed"
    assert "native units remain" in err and "no user scheduler on this host" in err
    assert _files(home) == units
    assert _record(setup)["backend"] == "native"


def test_given_nothing_installed_when_removed_then_unchanged_and_exit_0(
    setup, capsys, home, runner, isolated_crontab
):
    setup.write(OWNER_ROOT_PASS)

    code, out, _ = _schedule(setup, capsys, "remove")

    assert code == 0
    assert json.loads(out)["state"] == "unchanged"


@POSIX_ONLY
def test_given_old_cron_lines_when_native_install_cannot_retire_them_then_it_exits_1(
    setup, capsys, home, runner, fake_crontab, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    runner.respond(_probe(), BUS_DOWN)
    _schedule(setup, capsys, "install", "--fallback", "cron")
    runner.responses.clear()
    monkeypatch.setenv("HOST_HYGIENE_TEST_CRONTAB_WRITE_FAIL", "crontab: write refused")

    code, out, _ = _schedule(setup, capsys, "install")

    value = json.loads(out)
    assert code == 1
    assert value["retired"]["state"] == "failed"
    assert "old crontab lines remain" in value["reason"]
    assert [
        cron.own_name(line, "host-hygiene") for line in fake_crontab.content().splitlines()
    ] == ["fast"]


def test_given_installed_units_and_bus_down_when_status_then_every_pass_unknown_and_exit_1(
    setup, capsys, home, runner, isolated_crontab
):
    setup.write(OWNER_ROOT_PASS)
    _schedule(setup, capsys, "install")
    runner.respond(_probe(), BUS_DOWN)

    code, value = cli_json(capsys, "schedule", "status", "--config", str(setup.file))

    assert code == 1
    assert value["state"] == "unknown"
    assert [(row["name"], row["state"]) for row in value["passes"]] == [("fast", "unknown")]
    assert "no user scheduler on this host" in value["passes"][0]["detail"]


@POSIX_ONLY
def test_given_cron_backend_and_crontab_refused_when_status_then_every_pass_unknown(
    setup, capsys, home, native_unreachable, fake_crontab, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    _schedule(setup, capsys, "install", "--fallback", "cron")
    monkeypatch.setenv("HOST_HYGIENE_TEST_CRONTAB_FAIL", "crontab: not allowed")

    code, value = cli_json(capsys, "schedule", "status", "--config", str(setup.file))

    assert code == 1
    assert value["backend"] == "cron"
    assert [(row["name"], row["state"]) for row in value["passes"]] == [("fast", "unknown")]
    assert "not allowed" in value["reason"]


LINUX_PROFILE = """
[profile.example-host]
platform = "linux"
"""


@pytest.mark.parametrize(("linger", "warned"), [("no", True), ("yes", False)])
def test_given_linux_linger_state_when_status_then_logout_warning_only_without_linger(
    setup, capsys, home, runner, linger, warned
):
    setup.write(OWNER_ROOT_PASS + LINUX_PROFILE)
    runner.respond(
        ("loginctl", "show-user", getpass.getuser(), "--property=Linger"),
        CommandResult(0, f"Linger={linger}\n"),
    )

    _, value = cli_json(
        capsys,
        "schedule",
        "status",
        "--profile",
        "example-host",
        "--config",
        str(setup.file),
    )

    assert value["platform"] == "linux"
    assert any("timers stop at logout" in item for item in value["warnings"]) is warned


def test_given_loginctl_unavailable_when_status_then_the_linger_directory_decides(
    setup, capsys, home, runner, linger_dir
):
    setup.write(OWNER_ROOT_PASS + LINUX_PROFILE)
    linger_dir.mkdir()
    assert native.LINGER_DIR == linger_dir
    runner.respond(
        ("loginctl", "show-user", getpass.getuser(), "--property=Linger"),
        CommandResult(127, "", "loginctl: command not found"),
    )
    argv = ("schedule", "status", "--profile", "example-host", "--config", str(setup.file))

    _, without = cli_json(capsys, *argv)
    (linger_dir / getpass.getuser()).write_text("", encoding="utf-8")
    _, with_linger = cli_json(capsys, *argv)

    assert any("timers stop at logout" in item for item in without["warnings"])
    assert with_linger["warnings"] == []

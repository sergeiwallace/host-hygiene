"""The per-user crontab fallback, against a fake crontab executable on PATH."""

from __future__ import annotations

import os
import sys
import time

import pytest

from host_hygiene.schedule import cron
from host_hygiene.schedule.native import PassSpec

POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="cron is not used on Windows")
KICK_WAIT_SECONDS = 20

FOREIGN = (
    b"MAILTO=someone@example.com\n"
    b"# a comment the user wrote\n"
    b"*/7 * * * * /usr/bin/backup --to /srv/backup # host-hygiene: not ours, no pass name\n"
    b"0 3 * * * echo caf\xe9 \\% done\n"
)


def _own_lines(content: bytes) -> list[bytes]:
    lines = content.splitlines(keepends=True)
    return [line for line in lines if cron.own_name(line, "host-hygiene") is not None]


def test_given_no_crontab_when_installed_then_one_labelled_line_per_pass(fake_crontab, pass_table):
    result = cron.install(pass_table)

    assert result.state == "installed"
    assert result.written == ("crontab:fast", "crontab:daily")
    assert fake_crontab.content().decode() == "".join(cron.render_lines(pass_table))
    assert fake_crontab.calls() == ["-l", "-"]


def test_given_rendered_line_then_schedule_command_and_marker_follow_crontab_syntax(pass_table):
    fast, daily = cron.render_lines(pass_table)

    assert fast == (
        "*/5 * * * * /opt/example/bin/python3 -m host_hygiene run --pass fast"
        " --config '/srv/example config/host-hygiene.toml' # host-hygiene:fast\n"
    )
    assert daily.endswith(" # host-hygiene:daily\n")
    minute, hour, day, month, weekday = daily.split()[:5]
    assert 0 <= int(minute) < 60 and 0 <= int(hour) < 24
    assert (day, month, weekday) == ("*", "*", "*")


@pytest.mark.parametrize(
    ("every", "pattern"),
    [
        (60, "*/1 * * * *"),
        (900, "*/15 * * * *"),
        (6 * 3600, "M */6 * * *"),
        (3 * 86400, "M H */3 * *"),
    ],
)
def test_given_interval_when_rendered_then_cron_fields_match(every, pattern):
    line = cron.render_lines([PassSpec("job", every, ("/bin/true",))])[0]

    fields = line.split()[:5]
    for got, want in zip(fields, pattern.split(), strict=True):
        if want == "M":
            assert 0 <= int(got) < 60
        elif want == "H":
            assert 0 <= int(got) < 24
        else:
            assert got == want


def test_given_percent_in_argv_when_rendered_then_escaped_for_cron():
    line = cron.render_lines([PassSpec("job", 300, ("/bin/echo", "100%"))])[0]

    assert " /bin/echo 100\\% # host-hygiene:job\n" in line


def test_given_newline_in_argv_when_rendered_then_value_error():
    with pytest.raises(ValueError, match="newline"):
        cron.render_lines([PassSpec("job", 300, ("/bin/echo", "a\nb"))])


def test_given_foreign_lines_when_installed_then_they_are_kept_byte_for_byte(
    fake_crontab, pass_table
):
    fake_crontab.store.write_bytes(FOREIGN)

    result = cron.install(pass_table)

    content = fake_crontab.content()
    assert result.state == "installed"
    assert content.startswith(FOREIGN)
    assert content[len(FOREIGN) :].decode() == "".join(cron.render_lines(pass_table))


def test_given_foreign_last_line_without_newline_when_installed_then_a_newline_is_added(
    fake_crontab, pass_table
):
    fake_crontab.store.write_bytes(b"0 1 * * * /usr/bin/true")

    cron.install(pass_table)

    assert fake_crontab.content().startswith(b"0 1 * * * /usr/bin/true\n*/5 ")


def test_given_installed_table_when_installed_again_then_unchanged_and_crontab_not_written(
    fake_crontab, pass_table
):
    fake_crontab.store.write_bytes(FOREIGN)
    cron.install(pass_table)
    before = fake_crontab.content()

    result = cron.install(pass_table)

    assert result.state == "unchanged"
    assert fake_crontab.content() == before
    assert fake_crontab.calls() == ["-l", "-", "-l"]


def test_given_changed_table_when_installed_then_only_own_lines_are_replaced(
    fake_crontab, pass_table
):
    fake_crontab.store.write_bytes(FOREIGN)
    cron.install(pass_table)
    fast = pass_table[0]
    slower = PassSpec(fast.name, 600, fast.argv)

    result = cron.install([slower])

    content = fake_crontab.content()
    assert result.written == ("crontab:fast",)
    assert result.removed == ("crontab:daily",)
    assert content.startswith(FOREIGN)
    assert [line.split()[0] for line in _own_lines(content)] == [b"*/10"]


def test_given_own_and_foreign_lines_when_removed_then_only_labelled_lines_go(
    fake_crontab, pass_table
):
    other = b"*/5 * * * * /usr/bin/other # acme:fast\n"
    fake_crontab.store.write_bytes(FOREIGN + other)
    cron.install(pass_table)

    result = cron.remove()

    assert result.state == "removed"
    assert result.removed == ("crontab:fast", "crontab:daily")
    assert fake_crontab.content() == FOREIGN + other


def test_given_nothing_of_ours_when_removed_then_unchanged_and_not_written(fake_crontab):
    fake_crontab.store.write_bytes(FOREIGN)

    assert cron.remove().state == "unchanged"
    assert fake_crontab.calls() == ["-l"]


@POSIX_ONLY
def test_given_crontab_absent_when_installed_then_unavailable(no_crontab, pass_table):
    result = cron.install(pass_table)

    assert result.state == "unavailable"
    assert "crontab: command not found" in result.reason


def test_given_crontab_list_refused_when_installed_then_unavailable_with_reason_and_no_write(
    fake_crontab, pass_table, monkeypatch
):
    monkeypatch.setenv(
        "HOST_HYGIENE_TEST_CRONTAB_FAIL", "You (example-user) are not allowed to use this program"
    )

    result = cron.install(pass_table)

    assert result.state == "unavailable"
    assert "not allowed to use this program" in result.reason
    assert fake_crontab.calls() == ["-l"]
    assert not fake_crontab.store.exists()


def test_given_dry_run_when_installed_then_plan_reported_and_crontab_not_written(
    fake_crontab, pass_table
):
    result = cron.install(pass_table, dry_run=True)

    assert result.state == "installed"
    assert result.reason == "dry-run"
    assert fake_crontab.calls() == ["-l"]


def test_given_installed_lines_when_status_then_each_pass_is_listed(fake_crontab, pass_table):
    cron.install(pass_table)

    reason, rows = cron.status()

    assert reason == ""
    assert [(row.name, row.label, row.loaded, row.state) for row in rows] == [
        ("daily", "host-hygiene:daily", True, "scheduled"),
        ("fast", "host-hygiene:fast", True, "scheduled"),
    ]
    assert rows[1].detail == "*/5 * * * *"


@pytest.mark.skipif(os.name != "nt", reason="the Windows refusal only applies on Windows")
def test_given_windows_when_cron_installed_then_unavailable_without_running_crontab(pass_table):
    result = cron.install(pass_table)

    assert result.state == "unavailable"
    assert "cron is not available on Windows" in result.reason


@POSIX_ONLY
def test_given_crontab_absent_when_status_then_reason_and_no_rows(no_crontab):
    reason, rows = cron.status()

    assert "not found" in reason
    assert rows == []


def test_given_installed_line_when_kicked_then_the_pass_command_runs(fake_crontab, tmp_path):
    marker = tmp_path / "kicked"
    script = f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran')"
    spec = PassSpec("job", 300, (sys.executable, "-c", script))
    cron.install([spec])

    result = cron.kick(spec)

    deadline = time.monotonic() + KICK_WAIT_SECONDS
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert result.state == "started"
    assert marker.read_text() == "ran"


def test_given_crontab_write_refused_when_installed_then_failed_and_crontab_unchanged(
    fake_crontab, pass_table, monkeypatch
):
    fake_crontab.store.write_bytes(FOREIGN)
    monkeypatch.setenv("HOST_HYGIENE_TEST_CRONTAB_WRITE_FAIL", "crontab: write refused")

    result = cron.install(pass_table)

    assert result.state == "failed"
    assert "write refused" in result.reason
    assert fake_crontab.content() == FOREIGN
    assert fake_crontab.calls() == ["-l", "-"]


def test_given_no_line_when_kicked_then_not_installed(fake_crontab):
    result = cron.kick(PassSpec("job", 300, ("/bin/true",)))

    assert result.state == "not-installed"

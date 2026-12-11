"""A tool-command whose tool reports a lock held by another process is busy, not failing."""

from __future__ import annotations

import os
import sys

from conftest import cli_json

UV_LOCK_TIMEOUT = (
    "Cache is currently in-use, waiting for other uv processes to finish "
    "(use `--force` to override)\n"
    "error: Timeout (300s) when waiting for lock on `/cache/uv` at `/cache/uv/.lock`, "
    "is another uv process running? You can set `UV_LOCK_TIMEOUT` to increase the timeout.\n"
)
UV_OTHER_ERROR = "error: failed to remove `/cache/uv/archive-v0/x`: Permission denied\n"
BUSY_PATTERN = r"Timeout \\(\\d+s\\) when waiting for lock"


def _exe() -> str:
    return sys.executable.replace(os.sep, "/")


def _fake_uv(setup, stderr: str, code: int) -> str:
    return setup.script(
        "uv.py",
        f"""
        import sys
        sys.stderr.write({stderr!r})
        sys.exit({code})
        """,
    )


def _config(setup, stderr: str, code: int, *, busy: bool = True) -> None:
    uv = _fake_uv(setup, stderr, code)
    after = (setup.tmp_path / "after.txt").as_posix()
    busy_line = f'busy_output = ["{BUSY_PATTERN}"]' if busy else ""
    setup.write(
        f"""
        [[class]]
        name = "uv-cache"
        kind = "tool-command"
        run = ["{_exe()}", "{uv}", "cache", "prune"]
        {busy_line}

        [[class]]
        name = "after"
        kind = "tool-command"
        run = ["{_exe()}", "-c", "open('{after}', 'w').write('ran')"]

        [[pass]]
        name = "daily"
        classes = ["uv-cache", "after"]
        every_seconds = 86400
        """
    )


def _class(value: dict, name: str) -> dict:
    return next(row for row in value["classes"] if row["class"] == name)


def _daily(setup, capsys) -> tuple[int, dict]:
    return cli_json(capsys, "run", "--pass", "daily", "--config", str(setup.file))


def test_given_uv_lock_held_elsewhere_when_daily_runs_then_uv_cache_is_busy_and_unit_exits_0(
    setup, capsys
):
    _config(setup, UV_LOCK_TIMEOUT, 2)

    code, value = _daily(setup, capsys)

    assert code == 0
    assert value["outcome"] == "partial-deferred"
    row = _class(value, "uv-cache")
    assert row["status"] == "skipped-busy"
    assert row["reason"] == "busy"
    assert row["command"]["exit"] == 2
    assert _class(value, "after")["status"] == "completed"
    assert (setup.tmp_path / "after.txt").read_text() == "ran"


def test_given_uv_lock_held_and_no_busy_output_when_daily_runs_then_the_pass_fails(setup, capsys):
    _config(setup, UV_LOCK_TIMEOUT, 2, busy=False)

    code, value = _daily(setup, capsys)

    assert code == 1
    assert value["outcome"] == "failing"
    assert value["reason"] == "uv-cache:exit-2"


def test_given_uv_exits_2_with_another_error_when_daily_runs_then_the_pass_fails(setup, capsys):
    _config(setup, UV_OTHER_ERROR, 2)

    code, value = _daily(setup, capsys)

    assert code == 1
    assert value["outcome"] == "failing"
    assert value["reason"] == "uv-cache:exit-2"
    assert _class(value, "uv-cache")["status"] == "failing"


def test_given_the_lock_message_with_exit_0_when_daily_runs_then_uv_cache_completes(setup, capsys):
    _config(setup, UV_LOCK_TIMEOUT, 0)

    code, value = _daily(setup, capsys)

    assert code == 0
    assert value["outcome"] == "completed"
    assert _class(value, "uv-cache")["status"] == "completed"


def test_given_uv_cannot_be_spawned_when_daily_runs_then_the_pass_fails(setup, capsys):
    missing = (setup.tmp_path / "no-such-uv").as_posix()
    setup.write(
        f"""
        [[class]]
        name = "uv-cache"
        kind = "tool-command"
        run = ["{missing}", "cache", "prune"]
        busy_output = ["{BUSY_PATTERN}"]

        [[pass]]
        name = "daily"
        classes = ["uv-cache"]
        every_seconds = 86400
        """
    )

    code, value = _daily(setup, capsys)

    assert code == 1
    assert value["outcome"] == "failing"
    assert value["reason"].startswith("uv-cache:spawn-")


def test_given_uv_busy_and_a_later_class_failing_when_daily_runs_then_the_later_failure_shows(
    setup, capsys
):
    uv = _fake_uv(setup, UV_LOCK_TIMEOUT, 2)
    setup.write(
        f"""
        [[class]]
        name = "uv-cache"
        kind = "tool-command"
        run = ["{_exe()}", "{uv}", "cache", "prune"]
        busy_output = ["{BUSY_PATTERN}"]

        [[class]]
        name = "after"
        kind = "tool-command"
        run = ["{_exe()}", "-c", "raise SystemExit(3)"]

        [[pass]]
        name = "daily"
        classes = ["uv-cache", "after"]
        every_seconds = 86400
        """
    )

    code, value = _daily(setup, capsys)

    assert code == 1
    assert value["outcome"] == "failing"
    assert value["reason"] == "after:exit-3"
    assert _class(value, "uv-cache")["status"] == "skipped-busy"

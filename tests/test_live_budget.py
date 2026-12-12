"""A live owner root over its class's live_budget_bytes is reported and its owner told."""

from __future__ import annotations

import itertools
import json
import os
import sys
import time
import types

from conftest import cli_json, run_cli

from host_hygiene import classes, owner

MIB = 1024 * 1024


def _exe() -> str:
    return sys.executable.replace(os.sep, "/")


def _config(setup, *, budget: int | None = MIB, scan: str = "", profile: str = ""):
    notice = (setup.tmp_path / "notice.json").as_posix()
    notifier = setup.script(
        "notify.py",
        f"""
        import sys
        open("{notice}", "w").write(sys.stdin.read())
        """,
    )
    budget_line = "" if budget is None else f"live_budget_bytes = {budget}"
    setup.write(
        f"""
        [[class]]
        name = "scratch"
        kind = "owner-root"
        roots = ["tmp"]
        grace_seconds = 0
        nested_depth = 1
        {budget_line}
        {scan}

        [[pass]]
        name = "fast"
        classes = ["scratch"]
        every_seconds = 300
        {profile}
        """,
        package=f'over_budget_notify = ["{_exe()}", "{notifier}"]',
    )
    return setup.tmp_path / "notice.json"


def _write(path, size: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(os.urandom(size))


def _live_session(setup, children):
    session = children.start()
    root = owner.create_root(setup.root, label="session", pid=session.pid, producer="test")
    _write(root / "pytest-of-me" / "run-1" / "big.bin", 2 * MIB)
    _write(root / "cache" / "small.bin", 64 * 1024)
    (root / "note.txt").write_text("in use")
    leg = children.start()
    dead = owner.create_root(root, label="cx", pid=leg.pid, producer="test")
    (dead / "leg.log").write_text("left by a killed leg")
    children.stop(leg)
    return session, root, dead


def _files(root) -> set[str]:
    return {
        os.path.relpath(os.path.join(top, name), root)
        for top, _, names in os.walk(root)
        for name in names
    }


def _run(capsys, setup, *extra: str) -> dict:
    code, value = cli_json(capsys, "run", "--pass", "fast", *extra, "--config", str(setup.file))
    assert code == 0, value
    return value


def test_given_a_live_root_over_budget_when_the_pass_runs_then_its_owner_is_told_and_it_is_kept(
    setup, children, capsys
):
    notice = _config(setup)
    session, root, dead = _live_session(setup, children)
    inner = os.path.relpath(dead, root)
    before = {name for name in _files(root) if not name.startswith(inner)}

    value = _run(capsys, setup)

    report = value["classes"][0]
    (found,) = report["over_budget"]
    assert found["path"] == str(root)
    assert found["owner"]["pid"] == session.pid
    assert found["owner"]["label"] == "session"
    assert found["budget_bytes"] == MIB
    assert found["bytes"] > 2 * MIB
    assert found["measured_partial"] is False
    assert found["largest"][0]["path"] == str(root / "pytest-of-me")
    assert found["largest"][0]["bytes"] >= 2 * MIB
    sizes = [row["bytes"] for row in found["largest"]]
    assert sizes == sorted(sizes, reverse=True)
    sent = json.loads(notice.read_text())
    assert sent["pass"] == "fast"
    assert sent["over_budget"] == [found]
    assert value["over_budget_notice"]["status"] == "sent"
    assert root.is_dir()
    assert _files(root) == before
    assert not dead.exists()
    assert report["reclaimed"] == 1


def test_given_a_live_root_under_budget_when_the_pass_runs_then_no_notice_is_sent(
    setup, children, capsys
):
    notice = _config(setup, budget=16 * MIB)
    _, root, _ = _live_session(setup, children)

    value = _run(capsys, setup)

    assert value["classes"][0]["over_budget"] == []
    assert not notice.exists()
    assert value["over_budget_notice"] is None
    assert root.is_dir()


def test_given_no_budget_key_when_the_pass_runs_then_the_root_is_not_measured(
    setup, children, capsys
):
    notice = _config(setup, budget=None)
    _live_session(setup, children)

    value = _run(capsys, setup)

    assert value["classes"][0]["over_budget"] == []
    assert not notice.exists()


def test_given_a_dry_run_over_budget_then_it_reports_the_root_and_sends_no_notice(
    setup, children, capsys
):
    notice = _config(setup)
    _, root, dead = _live_session(setup, children)

    value = _run(capsys, setup, "--dry-run")

    (found,) = value["classes"][0]["over_budget"]
    assert found["path"] == str(root)
    assert not notice.exists()
    assert dead.exists()


def test_given_a_scan_bound_that_runs_out_when_already_over_then_the_reading_is_partial(
    setup, children, capsys, monkeypatch
):
    ticks = itertools.count()
    real = time.monotonic
    monkeypatch.setattr(
        classes, "time", types.SimpleNamespace(monotonic=lambda: real() + next(ticks) * 0.01)
    )
    _config(setup, scan="live_budget_scan_seconds = 0.000001")
    session = children.start()
    root = owner.create_root(setup.root, label="session", pid=session.pid, producer="test")
    _write(root / "big.bin", 2 * MIB)
    _write(root / "deep" / "more.bin", 64 * 1024)

    value = _run(capsys, setup)

    (found,) = value["classes"][0]["over_budget"]
    assert found["measured_partial"] is True
    assert found["bytes"] >= 2 * MIB
    assert (root / "deep" / "more.bin").exists()


def test_given_a_profile_overlay_lowering_the_budget_then_only_that_profile_reports_the_root(
    setup, children, capsys
):
    _config(
        setup,
        budget=16 * MIB,
        profile="""
        [profile.tight]
        platform = "linux"
        class = [{ name = "scratch", live_budget_bytes = 1048576 }]
        """,
    )
    _, root, _ = _live_session(setup, children)

    plain = _run(capsys, setup, "--dry-run")
    tight = _run(capsys, setup, "--dry-run", "--profile", "tight")

    assert plain["classes"][0]["over_budget"] == []
    assert [row["path"] for row in tight["classes"][0]["over_budget"]] == [str(root)]


def test_given_a_failing_notifier_when_a_root_is_over_budget_then_the_pass_is_failing(
    setup, children, capsys
):
    _config(setup)
    text = setup.file.read_text()
    setup.file.write_text(
        text.replace("over_budget_notify = [", 'over_budget_notify = ["/no/such", ')
    )
    _live_session(setup, children)

    code, value = cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file))

    assert code == 1
    assert value["outcome"] == "failing"
    assert value["over_budget_notice"]["status"] == "failing"
    assert value["reason"].startswith("over-budget-notice:")


def test_given_a_non_positive_budget_then_config_check_refuses_it(setup, capsys):
    _config(setup, budget=0)

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "live_budget_bytes must be a positive integer" in err


def test_given_a_live_root_over_budget_when_the_pass_runs_then_its_owner_record_is_not_listed(
    setup, children, capsys
):
    _config(setup)
    _, root, _ = _live_session(setup, children)
    assert (root / owner.OWNER_FILE).is_file()

    value = _run(capsys, setup)

    (found,) = value["classes"][0]["over_budget"]
    listed = {row["path"] for row in found["largest"]}
    assert str(root / owner.OWNER_FILE) not in listed
    assert str(root / "note.txt") in listed

"""A fast pass reaps a dead owner's root only when every proof holds."""

from __future__ import annotations

import os
import sys
import time

import pytest
from conftest import OWNER_ROOT_PASS, cli_json, dead_owner_root

from host_hygiene.proof import Visibility
from host_hygiene.run import run_pass


def _refusals(result, name: str) -> dict:
    return next(c for c in result.classes if c["class"] == name)["refused"]


def test_given_a_dead_owner_root_when_a_fast_pass_runs_then_it_is_reaped(setup, children):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    (root / "data.bin").write_bytes(b"x" * 4096)
    (root / "nested").mkdir()
    (root / "nested" / "more.txt").write_text("y")
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert result.outcome == "completed"
    assert not root.exists()
    report = result.classes[0]
    assert report["reclaimed"] == 1
    assert report["bytes_freed"] >= 4096


def test_given_a_live_owner_when_a_fast_pass_runs_then_the_root_is_kept(setup, children):
    setup.write(OWNER_ROOT_PASS)
    root, _ = dead_owner_root(setup, children)

    result = run_pass(setup.load(), "fast")

    assert root.exists()
    assert _refusals(result, "scratch") == {"owner/alive": 1}


def test_given_an_owner_dead_within_grace_when_a_pass_runs_then_the_root_is_kept(setup, children):
    setup.write(OWNER_ROOT_PASS.replace("grace_seconds = 0", "grace_seconds = 3600"))
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert root.exists()
    assert _refusals(result, "scratch") == {"owner/within-grace": 1}


def test_given_a_resident_process_in_a_dead_owner_root_then_the_root_is_kept_by_residency(
    setup, children
):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    children.start(cwd=root)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert root.exists()
    assert _refusals(result, "scratch") == {"residency/resident": 1}


def test_given_a_process_holding_a_file_open_in_the_root_then_the_root_is_kept(setup, children):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    held = root / "held.log"
    held.write_text("open")
    children.start("--open", str(held))
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert root.exists()
    assert _refusals(result, "scratch") == {"residency/resident": 1}


def test_given_a_lock_held_on_a_file_in_the_root_then_the_root_is_kept_by_the_flock_stage(
    setup, children
):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    locked = root / "lock"
    locked.write_text("")
    children.stop(owner_process)
    handle = open(locked, "a")
    try:
        if sys.platform != "win32":
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        result = run_pass(setup.load(), "fast")
    finally:
        handle.close()

    assert root.exists()
    assert _refusals(result, "scratch") == {"flock/held": 1}


def test_given_blind_visibility_when_a_pass_runs_then_everything_is_kept(setup, children):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)

    blind = Visibility("blind", "child-user-namespace", 0, 0)
    result = run_pass(setup.load(), "fast", visibility=blind)

    assert root.exists()
    assert _refusals(result, "scratch") == {"visibility/child-user-namespace": 1}


AGE_PASS = """
[[class]]
name = "residue"
kind = "age-residue"
roots = ["tmp"]
match = ["tmp*"]
exclude = ["tmp-keep*"]
min_age_seconds = 600
require = ["not-resident", "no-flock", "visible"]

[[pass]]
name = "fast"
classes = ["residue"]
every_seconds = 300
on = ["session-end"]
"""


def _age(path, seconds: float) -> None:
    then = time.time() - seconds
    for directory, dirs, files in os.walk(path):
        for name in dirs + files:
            os.utime(os.path.join(directory, name), (then, then))
    os.utime(path, (then, then))


def test_given_young_residue_when_a_pass_runs_then_it_is_kept(setup):
    setup.write(AGE_PASS)
    young = setup.root / "tmpyoung"
    young.mkdir()

    result = run_pass(setup.load(), "fast")

    assert young.exists()
    assert _refusals(result, "residue") == {"age/too-young": 1}


def test_given_old_unowned_residue_when_a_pass_runs_then_it_is_reaped(setup):
    setup.write(AGE_PASS)
    old = setup.root / "tmpold"
    old.mkdir()
    (old / "f").write_text("z")
    kept = setup.root / "tmp-keep-me"
    kept.mkdir()
    unmatched = setup.root / "other"
    unmatched.mkdir()
    for path in (old, kept, unmatched):
        _age(path, 7200)

    run_pass(setup.load(), "fast")

    assert not old.exists()
    assert kept.exists()
    assert unmatched.exists()


def test_given_a_tool_command_class_when_it_runs_then_its_exit_is_recorded(setup, capsys):
    setup.write(
        f"""
        [[class]]
        name = "tool"
        kind = "tool-command"
        run = ["{sys.executable.replace(os.sep, "/")}", "-c", "raise SystemExit(3)"]

        [[pass]]
        name = "daily"
        classes = ["tool"]
        every_seconds = 86400
        on = ["install"]
        """
    )

    code, value = cli_json(capsys, "run", "--pass", "daily", "--config", str(setup.file))

    assert code == 1
    tool = value["classes"][0]
    assert tool["command"]["exit"] == 3
    assert tool["status"] == "failing"


def test_given_a_dead_owner_root_when_the_cli_dry_run_runs_then_it_plans_and_deletes_nothing(
    setup, children, capsys
):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)

    code, value = cli_json(
        capsys, "run", "--pass", "fast", "--dry-run", "--config", str(setup.file)
    )

    assert code == 0
    assert root.exists()
    assert value["classes"][0]["plan"] == [str(root)]


def test_given_apply_false_when_a_pass_runs_then_it_deletes_nothing_and_reports_the_plan(
    setup, children
):
    setup.write(OWNER_ROOT_PASS, apply=False)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert root.exists()
    assert result.classes[0]["would_remove"] == 1


@pytest.mark.real_visibility
def test_given_the_real_visibility_read_when_a_pass_runs_then_its_verdict_gates_the_reap(
    setup, children
):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert result.visibility["readable"] > 0
    assert result.visibility["state"] in ("visible", "blind")
    assert root.exists() is (result.visibility["state"] == "blind")

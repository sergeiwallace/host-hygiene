"""The quarantine purge removes a leftover only when every owner record in it is dead past grace."""

from __future__ import annotations

import os
import stat
import sys
import time
from pathlib import Path

import pytest
from conftest import OWNER_ROOT_PASS, dead_owner_root
from test_quarantine import AGE_PASS, GRACE, _later, _purge_report, _quarantine

from host_hygiene import classes, delete, owner
from host_hygiene.run import run_pass

POSIX_UNREADABLE = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX permission bits that bind the running user",
)


def _held(root: Path) -> list[Path]:
    quarantine = root / delete.QUARANTINE_DIR
    return [
        quarantine / holder / name
        for holder in os.listdir(quarantine)
        for name in os.listdir(quarantine / holder)
    ]


def _leave_with_a_record_written_after_the_reproof(setup, children, monkeypatch):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    writer = children.start()
    real = classes.OwnerRootClass.prove

    def reprove_then_write(self, candidate, ctx, *, path=None, snapshot=None):
        proof = real(self, candidate, ctx, path=path, snapshot=snapshot)
        if path is not None and proof.proved:
            owner.create_root(path, label="late", pid=writer.pid, producer="test")
        return proof

    with monkeypatch.context() as patch:
        patch.setattr(classes.OwnerRootClass, "prove", reprove_then_write)
        first = run_pass(setup.load(), "fast")

    assert not root.exists()
    assert first.classes[0]["reclaimed"] == 0
    (moved,) = _held(setup.root)
    (late,) = [p for p in moved.iterdir() if p.name.startswith(owner.ROOT_PREFIX)]
    assert owner.read_record(late).pid == writer.pid
    return moved, late, writer


def _leftover(root: Path) -> Path:
    moved = _quarantine(root) / "q-0123456789abcdef0123456789abcdef" / "0123456789abcdef"
    (moved / "sub").mkdir(parents=True)
    (moved / "sub" / "left.txt").write_text("left")
    return moved


def _dead_record(directory: Path, children) -> None:
    gone = children.start()
    owner.write_record(directory, pid=gone.pid, label="gone", producer="test")
    children.stop(gone)


def _live_record(directory: Path, children):
    live = children.start()
    owner.write_record(directory, pid=live.pid, label="live", producer="test")
    return live


def _wrap_purge_reproof(monkeypatch, before) -> None:
    real = classes.QuarantinePurge.prove

    def reprove(self, candidate, ctx, *, path=None, snapshot=None):
        if path is not None:
            before(path)
        return real(self, candidate, ctx, path=path, snapshot=snapshot)

    monkeypatch.setattr(classes.QuarantinePurge, "prove", reprove)


def test_given_a_live_owner_record_written_after_the_reproof_when_the_purge_runs_then_it_is_kept(
    setup, children, monkeypatch
):
    moved, late, _ = _leave_with_a_record_written_after_the_reproof(setup, children, monkeypatch)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert late.exists()
    assert (late / owner.OWNER_FILE).exists()
    report = _purge_report(result)
    assert (report["reclaimed"], report["refused"]) == (0, {"owner/nested-owner": 1})
    assert report["details"][0]["detail"] == str(late)


def test_given_that_leftover_after_its_owner_died_when_a_later_pass_runs_then_it_is_purged(
    setup, children, monkeypatch
):
    moved, late, writer = _leave_with_a_record_written_after_the_reproof(
        setup, children, monkeypatch
    )
    _later(monkeypatch, GRACE + 60)
    kept = run_pass(setup.load(), "fast")
    children.stop(writer)
    _later(monkeypatch, GRACE + 120)

    purged = run_pass(setup.load(), "fast")

    assert _purge_report(kept)["refused"] == {"owner/nested-owner": 1}
    assert not moved.exists()
    assert os.listdir(setup.root / delete.QUARANTINE_DIR) == []
    assert (_purge_report(purged)["reclaimed"], _purge_report(purged)["refused"]) == (1, {})


@pytest.mark.parametrize("where", ["holder", "moved"])
def test_given_a_live_owner_record_at_the_leftover_top_when_the_purge_runs_then_it_is_kept(
    setup, children, monkeypatch, where
):
    setup.write(OWNER_ROOT_PASS)
    moved = _leftover(setup.root)
    _live_record(moved.parent if where == "holder" else moved, children)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert (moved / "sub" / "left.txt").exists()
    assert _purge_report(result)["refused"] == {"owner/nested-owner": 1}


def test_given_an_unreadable_owner_record_in_a_leftover_when_the_purge_runs_then_it_is_kept(
    setup, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    moved = _leftover(setup.root)
    (moved / "sub" / owner.OWNER_FILE).write_text("not a record")
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert (moved / "sub" / owner.OWNER_FILE).exists()
    assert _purge_report(result)["refused"] == {"owner/nested-unproven": 1}


def test_given_a_leftover_past_the_entry_bound_when_the_purge_runs_then_it_is_kept_unscanned(
    setup, children, monkeypatch
):
    setup.write(
        OWNER_ROOT_PASS.replace(
            "grace_seconds = 0", "grace_seconds = 0\nnested_scan_max_entries = 3"
        )
    )
    moved = _leftover(setup.root)
    _dead_record(moved, children)
    for name in ("a", "b", "c"):
        (moved / "sub" / name).write_text(name)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert moved.exists()
    assert _purge_report(result)["refused"] == {"owner/nested-unscanned": 1}


def test_given_the_same_leftover_within_the_entry_bound_when_the_purge_runs_then_it_is_purged(
    setup, children, monkeypatch
):
    setup.write(
        OWNER_ROOT_PASS.replace(
            "grace_seconds = 0", "grace_seconds = 0\nnested_scan_max_entries = 30"
        )
    )
    moved = _leftover(setup.root)
    _dead_record(moved, children)
    for name in ("a", "b", "c"):
        (moved / "sub" / name).write_text(name)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert not moved.exists()
    assert _purge_report(result)["reclaimed"] == 1


@POSIX_UNREADABLE
def test_given_a_directory_unreadable_at_the_purge_reproof_then_the_leftover_is_kept_unscanned(
    setup, children, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    moved = _leftover(setup.root)
    _dead_record(moved, children)
    _wrap_purge_reproof(monkeypatch, lambda path: os.chmod(path / moved.name / "sub", 0))
    _later(monkeypatch, GRACE + 60)

    try:
        result = run_pass(setup.load(), "fast")
    finally:
        os.chmod(moved / "sub", stat.S_IRWXU)

    assert (moved / "sub" / "left.txt").exists()
    assert _purge_report(result)["refused"] == {"owner/nested-unscanned": 1}


@POSIX_UNREADABLE
def test_given_a_live_record_in_a_read_only_unsearchable_directory_then_the_leftover_is_kept(
    setup, children, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    moved = _leftover(setup.root)
    (moved / "sub" / "left.txt").unlink()

    def write_then_lock(path):
        _live_record(path / moved.name / "sub", children)
        os.chmod(path / moved.name / "sub", 0o444)

    _wrap_purge_reproof(monkeypatch, write_then_lock)
    _later(monkeypatch, GRACE + 60)

    try:
        result = run_pass(setup.load(), "fast")
    finally:
        os.chmod(moved / "sub", stat.S_IRWXU)

    assert (moved / "sub" / owner.OWNER_FILE).exists()
    assert _purge_report(result)["refused"] == {"owner/nested-unscanned": 1}


def test_given_a_larger_owner_root_grace_on_the_root_then_a_dead_record_waits_for_it(
    setup, children, monkeypatch
):
    setup.write(
        OWNER_ROOT_PASS.replace('classes = ["scratch"]', 'classes = ["scratch", "slow"]')
        + """
        [[class]]
        name = "slow"
        kind = "owner-root"
        roots = ["tmp"]
        grace_seconds = 3600
        """
    )
    moved = _leftover(setup.root)
    _dead_record(moved / "sub", children)
    _later(monkeypatch, GRACE + 60)
    within = run_pass(setup.load(), "fast")
    _later(monkeypatch, GRACE + 60 + 3600 + 60)

    past = run_pass(setup.load(), "fast")

    assert _purge_report(within)["refused"] == {"owner/nested-owner": 1}
    assert not moved.exists()
    assert _purge_report(past)["reclaimed"] == 1


def test_given_a_root_no_owner_root_class_covers_then_a_dead_record_waits_sixty_seconds(
    setup, children, monkeypatch
):
    setup.write(AGE_PASS)
    moved = _leftover(setup.root)
    _dead_record(moved / "sub", children)
    _later(monkeypatch, GRACE + 60)
    within = run_pass(setup.load(), "fast")
    _later(monkeypatch, GRACE + 60 + 59)
    still = run_pass(setup.load(), "fast")
    _later(monkeypatch, GRACE + 60 + 61)

    past = run_pass(setup.load(), "fast")

    assert _purge_report(within)["refused"] == {"owner/nested-owner": 1}
    assert _purge_report(still)["refused"] == {"owner/nested-owner": 1}
    assert not moved.exists()
    assert _purge_report(past)["reclaimed"] == 1


def test_given_the_pass_deadline_expires_during_the_purge_proof_then_the_leftover_is_kept(
    setup, children, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    moved = _leftover(setup.root)
    _dead_record(moved, children)
    real = classes.QuarantinePurge.prove

    def expire_then_prove(self, candidate, ctx, *, path=None, snapshot=None):
        ctx.deadline = time.monotonic() - 1
        return real(self, candidate, ctx, path=path, snapshot=snapshot)

    monkeypatch.setattr(classes.QuarantinePurge, "prove", expire_then_prove)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert moved.exists()
    assert _purge_report(result)["refused"] == {"owner/nested-unscanned": 1}


def test_given_a_leftover_with_a_dead_record_past_grace_then_it_is_purged(
    setup, children, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    moved = _leftover(setup.root)
    _dead_record(moved, children)
    _dead_record(moved / "sub", children)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert not moved.exists()
    assert (_purge_report(result)["reclaimed"], _purge_report(result)["refused"]) == (1, {})


def test_given_a_dry_run_then_the_purge_plans_the_same_owner_verdicts(setup, children, monkeypatch):
    setup.write(OWNER_ROOT_PASS)
    live = _leftover(setup.root)
    _live_record(live / "sub", children)
    dead = live.parent.parent / "q-fedcba9876543210fedcba9876543210" / "fedcba9876543210"
    (dead / "sub").mkdir(parents=True)
    _dead_record(dead / "sub", children)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast", dry_run=True)

    assert live.exists() and dead.exists()
    report = _purge_report(result)
    assert report["refused"] == {"owner/nested-owner": 1}
    assert report["plan"] == [str(dead.parent)]

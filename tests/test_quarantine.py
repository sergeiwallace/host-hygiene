"""A later pass purges stale quarantine content; freed bytes count allocated blocks."""

from __future__ import annotations

import os
import sys
import time
import types
from pathlib import Path

import pytest
from conftest import OWNER_ROOT_PASS, dead_owner_root, toml_path

from host_hygiene import classes, delete, run
from host_hygiene.run import run_pass

GRACE = 86400
WINDOWS_ONLY = pytest.mark.skipif(sys.platform != "win32", reason="junctions are Windows only")
UNLISTABLE_ENTRY = (
    "residency/restart-manager-unknown" if sys.platform == "win32" else "flock/unknown"
)
AGE_PASS = """
[[class]]
name = "residue"
kind = "age-residue"
roots = ["tmp"]
match = ["tmp*"]
min_age_seconds = 600
require = ["not-resident", "no-flock", "visible"]

[[pass]]
name = "fast"
classes = ["residue"]
every_seconds = 300
on = ["session-end"]
"""


def _purge_report(result) -> dict:
    return next(c for c in result.classes if c["class"] == "quarantine-purge")


def _quarantine(root: Path) -> Path:
    quarantine = root / delete.QUARANTINE_DIR
    quarantine.mkdir(mode=delete.QUARANTINE_MODE)
    os.chmod(quarantine, delete.QUARANTINE_MODE)
    return quarantine


def _half_removed(root: Path) -> Path:
    quarantine = _quarantine(root)
    entry = quarantine / "q-0123456789abcdef0123456789abcdef" / "0123456789abcdef"
    (entry / "sub").mkdir(parents=True)
    (entry / "sub" / "left.bin").write_bytes(b"x" * 4096)
    isolation = quarantine / "iso-0123456789abcdef0123456789abcdef"
    isolation.mkdir(mode=0o700)
    (isolation / "fedcba9876543210fedcba9876543210").write_text("partly gone")
    return quarantine


def _later(monkeypatch, seconds: float) -> None:
    clock = types.SimpleNamespace(
        time=lambda: time.time() + seconds, monotonic=time.monotonic, sleep=time.sleep
    )
    monkeypatch.setattr(run, "time", clock)


def _age(path: Path, seconds: float) -> None:
    then = time.time() - seconds
    for directory, dirs, files in os.walk(path):
        for name in dirs + files:
            os.utime(os.path.join(directory, name), (then, then))
    os.utime(path, (then, then))


def _symlink(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=target.is_dir())
    except OSError as error:
        pytest.skip(f"this user cannot create symlinks here: {error}")


def test_given_a_half_removed_quarantine_entry_past_grace_when_a_pass_runs_then_it_is_removed(
    setup, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    quarantine = _half_removed(setup.root)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert os.listdir(quarantine) == []
    report = _purge_report(result)
    assert report["reclaimed"] == 2
    assert report["bytes_freed"] > 0


def test_given_quarantine_content_within_grace_when_a_pass_runs_then_it_is_kept(setup):
    setup.write(OWNER_ROOT_PASS)
    quarantine = _half_removed(setup.root)

    result = run_pass(setup.load(), "fast")

    assert len(os.listdir(quarantine)) == 2
    assert _purge_report(result)["refused"] == {"age/within-grace": 2}


def test_given_a_dry_run_when_stale_quarantine_content_exists_then_it_is_planned_not_removed(
    setup, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    quarantine = _half_removed(setup.root)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast", dry_run=True)

    assert len(os.listdir(quarantine)) == 2
    assert _purge_report(result)["would_remove"] == 2


def test_given_old_content_left_in_quarantine_by_a_pass_then_grace_counts_from_the_quarantine(
    setup, monkeypatch
):
    setup.write(AGE_PASS)
    old = setup.root / "tmpold"
    (old / "sub").mkdir(parents=True)
    (old / "sub" / "data.bin").write_bytes(b"x" * 4096)
    _age(old, 2 * GRACE)
    real_verify = delete._verify
    interrupted = []

    def verify_once(*args):
        if not interrupted:
            interrupted.append(True)
            raise delete._Changed()
        return real_verify(*args)

    monkeypatch.setattr(delete, "_verify", verify_once)
    quarantine = setup.root / delete.QUARANTINE_DIR

    first = run_pass(setup.load(), "fast")

    assert not old.exists()
    assert len(os.listdir(quarantine)) == 1
    assert _purge_report(first)["refused"] == {"age/within-grace": 1}

    _later(monkeypatch, GRACE / 2)
    inside = run_pass(setup.load(), "fast")

    assert len(os.listdir(quarantine)) == 1
    assert _purge_report(inside)["refused"] == {"age/within-grace": 1}

    _later(monkeypatch, GRACE + 60)
    past = run_pass(setup.load(), "fast")

    assert os.listdir(quarantine) == []
    assert _purge_report(past)["reclaimed"] == 1


def test_given_a_root_covered_only_by_apply_false_classes_then_its_quarantine_is_planned_only(
    setup, monkeypatch
):
    setup.write(OWNER_ROOT_PASS, apply=False)
    quarantine = _half_removed(setup.root)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert len(os.listdir(quarantine)) == 2
    report = _purge_report(result)
    assert report["would_remove"] == 2
    assert report["reclaimed"] == 0


def test_given_a_root_no_path_class_covers_then_its_quarantine_is_never_purged(setup, monkeypatch):
    other = setup.tmp_path / "other"
    other.mkdir()
    setup.write(
        f"""
        [[root]]
        name = "other"
        path = "{toml_path(other)}"
        """
        + OWNER_ROOT_PASS
    )
    quarantine = _half_removed(other)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert len(os.listdir(quarantine)) == 2
    report = _purge_report(result)
    assert (report["reclaimed"], report["would_remove"], report["refused"]) == (0, 0, {})


def test_given_more_entries_than_the_age_walk_cap_then_the_quarantine_entry_is_kept(
    setup, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    quarantine = _quarantine(setup.root)
    entry = quarantine / "q-cap"
    for name in ("a", "b", "c", "d"):
        (entry / name).mkdir(parents=True)
    monkeypatch.setattr(classes, "AGE_ENTRY_LIMIT", 3)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert entry.exists()
    assert _purge_report(result)["refused"] == {"age/unknown": 1}


def test_given_a_subdirectory_changed_within_grace_then_the_quarantine_entry_is_kept(
    setup, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    quarantine = _quarantine(setup.root)
    entry = quarantine / "q-recent"
    (entry / "outer" / "inner").mkdir(parents=True)
    (entry / "outer" / "old.txt").write_text("old")
    recent = time.time() + GRACE + 30
    os.utime(entry / "outer" / "inner", (recent, recent))
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert entry.exists()
    assert _purge_report(result)["refused"] == {"age/within-grace": 1}


def test_given_a_symlinked_quarantine_entry_then_its_target_is_never_followed(setup, monkeypatch):
    setup.write(OWNER_ROOT_PASS)
    outside = setup.tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    quarantine = _quarantine(setup.root)
    _symlink(quarantine / "q-link", outside)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert (outside / "keep.txt").read_text() == "keep"
    report = _purge_report(result)
    assert (report["reclaimed"], report["refused"]) == (0, {UNLISTABLE_ENTRY: 1})


def test_given_a_symlinked_quarantine_dir_then_the_purge_does_not_follow_it(setup, monkeypatch):
    setup.write(OWNER_ROOT_PASS)
    outside = setup.tmp_path / "outside"
    (outside / "q-elsewhere").mkdir(parents=True)
    (outside / "q-elsewhere" / "keep.txt").write_text("keep")
    _symlink(setup.root / delete.QUARANTINE_DIR, outside)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert (outside / "q-elsewhere" / "keep.txt").read_text() == "keep"
    report = _purge_report(result)
    assert (report["reclaimed"], report["would_remove"], report["refused"]) == (0, 0, {})


@pytest.mark.skipif(sys.platform == "win32", reason="Windows counts the file size, not blocks")
def test_given_a_sparse_file_when_a_pass_reaps_it_then_freed_bytes_count_allocated_blocks(setup):
    setup.write(AGE_PASS)
    victim = setup.root / "tmpsparse"
    victim.mkdir()
    sparse = victim / "sparse.bin"
    with open(sparse, "wb") as handle:
        handle.truncate(64 * 1024 * 1024)
        handle.write(b"x")
    info = os.lstat(sparse)
    allocated = info.st_blocks * 512
    _age(victim, 7200)

    result = run_pass(setup.load(), "fast")

    assert allocated < info.st_size
    assert not victim.exists()
    report = next(c for c in result.classes if c["class"] == "residue")
    assert report["bytes_freed"] == allocated


def _junction(link: Path, target: Path) -> None:
    import _winapi

    _winapi.CreateJunction(str(target), str(link))


def _outside(setup) -> Path:
    outside = setup.tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    return outside


@WINDOWS_ONLY
def test_given_a_junction_as_a_quarantine_entry_then_nothing_outside_the_root_is_deleted(
    setup, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    outside = _outside(setup)
    _junction(_quarantine(setup.root) / "q-junction", outside)
    _later(monkeypatch, GRACE + 60)

    result = run_pass(setup.load(), "fast")

    assert sorted(os.listdir(outside)) == ["keep.txt"]
    assert (outside / "keep.txt").read_text() == "keep"
    report = _purge_report(result)
    assert (report["reclaimed"], report["refused"]) == (0, {UNLISTABLE_ENTRY: 1})


@WINDOWS_ONLY
def test_given_a_junction_inside_a_reaped_root_then_only_the_junction_is_removed(setup, children):
    setup.write(OWNER_ROOT_PASS)
    outside = _outside(setup)
    root, owner_process = dead_owner_root(setup, children)
    _junction(root / "link", outside)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert not root.exists()
    assert result.classes[0]["reclaimed"] == 1
    assert sorted(os.listdir(outside)) == ["keep.txt"]
    assert (outside / "keep.txt").read_text() == "keep"


@WINDOWS_ONLY
def test_given_the_quarantine_holder_swapped_for_a_junction_then_nothing_leaves_the_root(
    setup, children, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    outside = _outside(setup)
    roots = []
    for label in ("first", "second"):
        root, owner_process = dead_owner_root(setup, children, label)
        (root / "data.txt").write_text("data")
        children.stop(owner_process)
        roots.append(root)
    real_isolation = delete._PathTree.isolation
    swaps = []

    def swap_the_first_holder(self, quarantine, prefix="iso"):
        ref, name, identity = real_isolation(self, quarantine, prefix)
        if prefix == delete.HOLDER_PREFIX and not swaps:
            os.rmdir(ref)
            _junction(Path(ref), outside)
            swaps.append(ref)
        return ref, name, identity

    monkeypatch.setattr(delete._PathTree, "isolation", swap_the_first_holder)

    result = run_pass(setup.load(), "fast")

    assert sorted(os.listdir(outside)) == ["keep.txt"]
    assert len(swaps) == 1
    left = [root for root in roots if root.exists()]
    assert len(left) == 1, result.classes[0]["details"]
    assert (left[0] / "data.txt").read_text() == "data"
    assert result.classes[0]["reclaimed"] == 1
    assert result.classes[0]["refused"] == {"quarantine/holder-unverified": 1}

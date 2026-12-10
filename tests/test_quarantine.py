"""A later pass purges stale quarantine content; freed bytes count allocated blocks."""

from __future__ import annotations

import os
import sys
import time
import types
from pathlib import Path

import pytest
from conftest import OWNER_ROOT_PASS

from host_hygiene import delete, run
from host_hygiene.proof import PROVED, Candidate, bind
from host_hygiene.run import run_pass

GRACE = 86400


def _purge_report(result) -> dict:
    return next(c for c in result.classes if c["class"] == "quarantine-purge")


def _half_removed(root: Path) -> Path:
    quarantine = root / delete.QUARANTINE_DIR
    quarantine.mkdir(mode=delete.QUARANTINE_MODE)
    os.chmod(quarantine, delete.QUARANTINE_MODE)
    entry = quarantine / "0123456789abcdef0123456789abcdef"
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


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX counts allocated blocks")
def test_given_a_sparse_file_when_reclaimed_then_freed_bytes_count_allocated_blocks(tmp_path):
    root = tmp_path / "root"
    victim = root / "victim"
    victim.mkdir(parents=True)
    sparse = victim / "sparse.bin"
    with open(sparse, "wb") as handle:
        handle.truncate(64 * 1024 * 1024)
        handle.write(b"x")
    allocated = os.lstat(sparse).st_blocks * 512
    if allocated >= os.lstat(sparse).st_size:
        pytest.skip("this filesystem does not keep sparse files sparse")
    candidate = bind(Candidate(victim, root, "test"))

    outcome = delete.reclaim(candidate, lambda _path: PROVED, apply=True)

    assert outcome.action == "removed"
    assert outcome.bytes_freed == allocated

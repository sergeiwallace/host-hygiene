"""The flock probe on top-level candidates that are not directories."""

from __future__ import annotations

import os
import socket
import sys
import time

import pytest

from host_hygiene import proof
from host_hygiene.run import run_pass

POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file types and flock only")


def _age_pass(require: str) -> str:
    return f"""
[[class]]
name = "residue"
kind = "age-residue"
roots = ["tmp"]
match = ["tmp*"]
min_age_seconds = 600
require = {require}

[[pass]]
name = "fast"
classes = ["residue"]
every_seconds = 300
on = ["session-end"]
"""


ALL_PROOFS = _age_pass('["not-resident", "no-flock", "visible"]')
FLOCK_ONLY = _age_pass('["no-flock", "visible"]')
RESIDENCY_ONLY = _age_pass('["not-resident", "visible"]')


def _age(path, seconds: float = 7200) -> None:
    then = time.time() - seconds
    if os.utime in os.supports_follow_symlinks:
        os.utime(path, (then, then), follow_symlinks=False)
    else:
        os.utime(path, (then, then))


def _residue(result) -> dict:
    return result.classes[0]


def test_given_an_old_unlocked_file_candidate_when_a_pass_runs_then_it_is_removed(setup):
    setup.write(ALL_PROOFS)
    old = setup.root / "tmpfile.txt"
    old.write_text("old")
    _age(old)

    result = run_pass(setup.load(), "fast")

    assert _residue(result)["refused"] == {}
    assert not old.exists(), _residue(result)
    assert _residue(result)["reclaimed"] == 1


def test_given_an_old_file_candidate_under_residency_only_when_a_pass_runs_then_it_is_removed(
    setup,
):
    setup.write(RESIDENCY_ONLY)
    old = setup.root / "tmpresident.txt"
    old.write_text("old")
    _age(old)

    result = run_pass(setup.load(), "fast")

    assert _residue(result)["refused"] == {}
    assert not old.exists()
    assert _residue(result)["reclaimed"] == 1


@POSIX
def test_given_an_old_file_locked_by_a_live_child_when_a_pass_runs_then_it_is_kept_held(
    setup, children
):
    setup.write(FLOCK_ONLY)
    locked = setup.root / "tmplock"
    locked.write_text("")
    _age(locked)
    children.start("--flock", str(locked))
    _age(locked)

    result = run_pass(setup.load(), "fast")

    assert locked.exists()
    assert _residue(result)["refused"] == {"flock/held": 1}


@POSIX
def test_given_an_old_unix_socket_and_fifo_when_a_pass_runs_then_both_are_kept(setup, monkeypatch):
    setup.write(ALL_PROOFS)
    monkeypatch.chdir(setup.root)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listener.bind("tmpsock")
        listener.listen(1)
        fifo = setup.root / "tmpfifo"
        os.mkfifo(fifo)
        for path in (setup.root / "tmpsock", fifo):
            _age(path)

        result = run_pass(setup.load(), "fast")

        assert (setup.root / "tmpsock").exists()
        assert fifo.exists()
        assert _residue(result)["refused"] == {"flock/unknown": 2}
    finally:
        listener.close()


@POSIX
def test_given_old_symlink_candidates_when_a_pass_runs_then_they_are_kept(setup):
    setup.write(ALL_PROOFS)
    target = setup.root / "target"
    target.mkdir()
    (target / "keep.txt").write_text("keep")
    to_dir = setup.root / "tmplink-dir"
    dangling = setup.root / "tmplink-dangling"
    os.symlink(target, to_dir, target_is_directory=True)
    os.symlink(setup.root / "missing", dangling)
    for path in (to_dir, dangling):
        _age(path)

    result = run_pass(setup.load(), "fast")

    assert os.path.islink(to_dir) and os.path.islink(dangling)
    assert (target / "keep.txt").read_text() == "keep"
    assert _residue(result)["refused"] == {"flock/unknown": 2}


@POSIX
def test_given_a_file_candidate_swapped_for_a_directory_before_the_open_then_it_is_kept(
    setup, monkeypatch
):
    setup.write(FLOCK_ONLY)
    old = setup.root / "tmpswapped"
    old.write_text("old")
    _age(old)
    real_candidate_files = proof._candidate_files

    def swap_after_the_type_check(path, limit, deadline=None):
        found = real_candidate_files(path, limit, deadline)
        if os.fspath(path) == os.fspath(old) and old.is_file():
            old.unlink()
            old.mkdir()
            (old / "keep.txt").write_text("keep")
        return found

    monkeypatch.setattr(proof, "_candidate_files", swap_after_the_type_check)

    result = run_pass(setup.load(), "fast")

    assert (old / "keep.txt").read_text() == "keep"
    assert _residue(result)["refused"] == {"flock/unknown": 1}

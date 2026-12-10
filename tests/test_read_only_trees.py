"""Read-only directory trees: owner rwx is granted inside the quarantined candidate only."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from host_hygiene import delete
from host_hygiene.proof import PROVED, Candidate, bind, refused
from host_hygiene.run import run_pass

POSIX_USER = pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0,
    reason="POSIX modes as a non-root user: Windows has no mode bits and root ignores them",
)
pytestmark = POSIX_USER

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


@pytest.fixture(autouse=True)
def writable_again(tmp_path):
    yield
    for directory, dirs, _files in os.walk(tmp_path):
        for name in dirs:
            path = os.path.join(directory, name)
            if not os.path.islink(path):
                os.chmod(path, stat.S_IMODE(os.lstat(path).st_mode) | stat.S_IRWXU)


def _bound(path: Path, root: Path) -> Candidate:
    candidate = bind(Candidate(path, root, "test"))
    assert candidate is not None
    return candidate


def _proved(_path: Path):
    return PROVED


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _modes(top: Path) -> dict[str, int]:
    found = {".": _mode(top)}
    for directory, dirs, files in os.walk(top):
        for name in dirs + files:
            path = Path(directory, name)
            found[str(path.relative_to(top))] = _mode(path)
    return found


def _module_cache(root: Path, name: str = "victim") -> Path:
    victim = root / name
    package = victim / "mod@v1" / "pkg"
    package.mkdir(parents=True)
    (package / "a.go").write_text("a")
    (victim / "mod@v1" / "go.mod").write_text("m")
    (victim / "top.txt").write_text("t")
    os.chmod(victim / "top.txt", 0o644)
    for path in (package / "a.go", victim / "mod@v1" / "go.mod"):
        os.chmod(path, 0o444)
    for path in (package, victim / "mod@v1"):
        os.chmod(path, 0o555)
    return victim


def _quarantine(root: Path) -> Path:
    return Path(os.path.realpath(root)) / delete.QUARANTINE_DIR


def _age(path: Path, seconds: float = 7200) -> None:
    import time

    then = time.time() - seconds
    for directory, dirs, files in os.walk(path):
        for name in dirs + files:
            os.utime(os.path.join(directory, name), (then, then), follow_symlinks=False)
    os.utime(path, (then, then), follow_symlinks=False)


def test_given_a_stale_tree_with_a_nested_read_only_directory_when_reclaimed_then_it_is_removed(
    tmp_path,
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _module_cache(root)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert outcome.action == "removed", outcome.as_json()
    assert not victim.exists()
    assert os.listdir(_quarantine(root)) == []


def test_given_a_stale_candidate_whose_root_is_read_only_when_reclaimed_then_it_is_removed(
    tmp_path,
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _module_cache(root)
    os.chmod(victim, 0o555)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert outcome.action == "removed", outcome.as_json()
    assert not victim.exists()
    assert os.listdir(_quarantine(root)) == []


def test_given_a_nested_unreadable_directory_when_a_pass_runs_then_it_is_kept_and_no_mode_changes(
    setup,
):
    setup.write(AGE_PASS)
    victim = setup.root / "tmpcache"
    locked = victim / "locked"
    (locked / "inner").mkdir(parents=True)
    (locked / "inner" / "f").write_text("f")
    (victim / "open.txt").write_text("o")
    _age(victim)
    os.chmod(locked, 0o000)
    before = {"victim": _modes(victim), "locked": _mode(locked)}

    result = run_pass(setup.load(), "fast")

    assert result.classes[0]["refused"] == {"manifest/unknown": 1}
    assert {"victim": _modes(victim), "locked": _mode(locked)} == before
    assert _mode(locked) == 0
    os.chmod(locked, 0o700)
    assert (locked / "inner" / "f").read_text() == "f"


def test_given_a_read_only_root_that_fails_its_reproof_then_it_is_returned_with_its_mode(
    tmp_path,
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _module_cache(root)
    os.chmod(victim, 0o555)
    before = _modes(victim)
    seen = []

    def resident_after_the_move(moved: Path):
        real = Path(os.path.realpath(moved))
        seen.append((real.parent.parent == _quarantine(root), victim.exists()))
        return refused("residency", "resident")

    outcome = delete.reclaim(_bound(victim, root), resident_after_the_move, apply=True)

    assert seen == [(True, False)], outcome.as_json()
    assert (outcome.action, outcome.proof.reason) == ("kept", "resident")
    assert _modes(victim) == before
    assert _mode(victim) == 0o555
    assert (victim / "mod@v1" / "pkg" / "a.go").read_text() == "a"
    assert os.listdir(_quarantine(root)) == []


def test_given_a_read_only_root_whose_move_fails_then_it_stays_in_place_with_its_mode(
    tmp_path, monkeypatch
):
    if not delete._dir_fd_supported():
        pytest.skip("no dir_fd support: the root grant runs on the descriptor walk only")
    root = tmp_path / "root"
    root.mkdir()
    victim = _module_cache(root)
    os.chmod(victim, 0o555)
    before = _modes(victim)
    at_move = []

    def refuse_the_move(src_dir, src_name, dst_dir, dst_name):
        at_move.append(_mode(victim))
        raise delete._MoveRefused(delete.RENAME_FAILED, "test")

    monkeypatch.setattr(delete, "_rename_posix", refuse_the_move)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert at_move == [0o755], outcome.as_json()
    assert (outcome.action, outcome.proof.reason) == ("kept", delete.RENAME_FAILED)
    assert _modes(victim) == before
    assert os.listdir(_quarantine(root)) == []


def test_given_another_effective_uid_when_reclaimed_then_no_mode_changes_and_it_is_kept(
    tmp_path, monkeypatch
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _module_cache(root)
    os.chmod(victim, 0o555)
    candidate = _bound(victim, root)
    before = _modes(victim)
    other = os.geteuid() + 1
    monkeypatch.setattr(delete.os, "geteuid", lambda: other)

    outcome = delete.reclaim(candidate, _proved, apply=True)

    assert (outcome.action, outcome.proof.reason) == ("kept", delete.RENAME_DENIED)
    assert _modes(victim) == before
    assert os.listdir(_quarantine(root)) == []


def test_given_the_holder_moved_after_the_move_then_the_tree_is_returned_with_every_mode(
    tmp_path, monkeypatch
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _module_cache(root)
    os.chmod(victim, 0o555)
    before = _modes(victim)
    monkeypatch.setattr(delete, "_holder_intact", lambda *_args: False)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert (outcome.action, outcome.proof.reason) == ("kept", delete.HOLDER_MOVED)
    assert outcome.moved_to is None
    assert _modes(victim) == before


def test_given_a_symlink_inside_to_an_outside_directory_then_the_target_and_its_mode_survive(
    tmp_path,
):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    (outside / "deep").mkdir(parents=True)
    (outside / "deep" / "keep.txt").write_text("keep")
    os.chmod(outside / "deep", 0o555)
    os.chmod(outside, 0o555)
    outside_before = _modes(outside)
    victim = _module_cache(root)
    package = victim / "mod@v1" / "pkg"
    os.chmod(package, 0o755)
    os.symlink(outside, package / "link", target_is_directory=True)
    os.chmod(package, 0o555)
    os.chmod(victim, 0o555)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert outcome.action == "removed", outcome.as_json()
    assert not victim.exists()
    assert _modes(outside) == outside_before
    assert (outside / "deep" / "keep.txt").read_text() == "keep"


def test_given_read_only_files_inside_and_outside_then_each_keeps_its_mode_until_unlinked(
    tmp_path, monkeypatch
):
    if not delete._dir_fd_supported():
        pytest.skip("no dir_fd support: the removal walk observed here is the descriptor walk")
    root = tmp_path / "root"
    root.mkdir()
    victim = _module_cache(root)
    inside = victim / "mod@v1" / "pkg" / "a.go"
    twin = tmp_path / "twin.go"
    os.link(inside, twin)
    separate = tmp_path / "separate.go"
    separate.write_text("s")
    os.chmod(separate, 0o444)
    real_remove = delete._FdTree.remove_isolated
    unlinked = []

    def record_then_remove(self, isolation, name, expected, is_dir):
        if not is_dir:
            unlinked.append(stat.S_IMODE(os.lstat(name, dir_fd=isolation).st_mode))
        return real_remove(self, isolation, name, expected, is_dir)

    monkeypatch.setattr(delete._FdTree, "remove_isolated", record_then_remove)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert outcome.action == "removed", outcome.as_json()
    assert sorted(unlinked) == [0o444, 0o444, 0o644]
    assert (_mode(twin), _mode(separate)) == (0o444, 0o444)
    assert twin.read_text() == "a"


def test_given_a_candidate_swapped_after_its_proof_then_no_mode_changes(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = _module_cache(root)
    os.chmod(victim, 0o555)
    candidate = _bound(victim, root)
    aside = root / "aside"
    victim.rename(aside)
    replacement = _module_cache(root)
    os.chmod(replacement, 0o555)
    before = {"aside": _modes(aside), "replacement": _modes(replacement)}

    outcome = delete.reclaim(candidate, _proved, apply=True)

    assert (outcome.action, outcome.proof.reason) == ("kept", delete.CHANGED)
    assert {"aside": _modes(aside), "replacement": _modes(replacement)} == before


def test_given_a_dry_run_over_a_read_only_tree_then_no_mode_changes_and_nothing_is_deleted(setup):
    setup.write(AGE_PASS)
    victim = _module_cache(setup.root, "tmpcache")
    os.chmod(victim, 0o555)
    _age(victim)
    before = _modes(victim)

    result = run_pass(setup.load(), "fast", dry_run=True)

    assert result.classes[0]["plan"] == [str(victim)]
    assert _modes(victim) == before
    assert (victim / "mod@v1" / "pkg" / "a.go").read_text() == "a"

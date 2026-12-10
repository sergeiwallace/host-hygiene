"""The one delete choke point refuses anything it did not prove."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from conftest import OWNER_ROOT_PASS, dead_owner_root

from host_hygiene import delete
from host_hygiene.proof import PROVED, Candidate, bind
from host_hygiene.run import run_pass


def _bound(path: Path, root: Path) -> Candidate:
    candidate = bind(Candidate(path, root, "test"))
    assert candidate is not None
    return candidate


def _proved(_path: Path):
    return PROVED


def _tree(root: Path, name: str = "victim") -> Path:
    path = root / name
    (path / "sub").mkdir(parents=True)
    (path / "a.txt").write_text("a")
    (path / "sub" / "b.txt").write_text("b")
    return path


def test_given_a_symlink_pointing_out_of_the_root_when_reclaimed_then_it_is_refused(tmp_path):
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "precious").write_text("keep")
    link = root / "link"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except OSError:
        pytest.skip("Windows without symlink privilege: cannot create the symlink under test")

    outcome = delete.reclaim(_bound(link, root), _proved, apply=True)

    assert outcome.action == "kept"
    assert outcome.proof.reason == "symlink-out-of-root"
    assert (outside / "precious").read_text() == "keep"


def test_given_a_candidate_outside_its_root_when_constructed_then_it_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        Candidate(tmp_path / "elsewhere", tmp_path / "root", "test")


def test_given_a_candidate_on_another_filesystem_when_reclaimed_then_it_is_refused():
    if sys.platform == "win32":
        pytest.skip("Windows: no unprivileged mount point to test a mount boundary against")
    root = Path("/")
    mount = Path("/proc") if sys.platform.startswith("linux") else Path("/dev")
    candidate = Candidate(mount, root, "test", (0, 0), (0, 0), frozenset())

    outcome = delete.reclaim(candidate, _proved, apply=False)

    assert outcome.action == "kept"
    assert outcome.proof.reason == "mount-boundary"


def test_given_a_dry_run_when_reclaimed_then_nothing_is_deleted_and_the_plan_is_reported(
    tmp_path,
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=False)

    assert outcome.action == "planned"
    assert (victim / "sub" / "b.txt").exists()


def test_given_a_proved_tree_when_reclaimed_then_it_is_removed(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert outcome.action == "removed"
    assert not victim.exists()
    assert outcome.inodes == 4


def test_given_the_candidate_is_replaced_before_the_rename_then_it_is_refused_untouched(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    candidate = _bound(victim, root)
    victim.rename(root / "moved-away")
    victim.mkdir()
    (victim / "replacement.txt").write_text("new")

    outcome = delete.reclaim(candidate, _proved, apply=True)

    assert outcome.action == "kept"
    assert outcome.proof.reason == "changed-after-proof"
    assert (victim / "replacement.txt").read_text() == "new"


def test_given_the_quarantined_entry_is_swapped_after_the_rename_then_it_is_refused(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    candidate = _bound(victim, root)
    survivors = []

    def swap(moved: Path):
        moved.rename(root / "original")
        moved.mkdir()
        (moved / "intruder.txt").write_text("i")
        survivors.append(moved / "intruder.txt")
        return PROVED

    outcome = delete.reclaim(candidate, swap, apply=True)

    assert outcome.action == "kept"
    assert outcome.proof.reason == "changed-after-proof"
    assert survivors[0].exists()


def test_given_a_new_file_appears_before_the_final_removal_then_it_survives(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    candidate = _bound(victim, root)
    added = []

    def add_file(moved: Path):
        late = moved / "sub" / "late.txt"
        late.write_text("late")
        added.append(late)
        return PROVED

    outcome = delete.reclaim(candidate, add_file, apply=True)

    assert outcome.action == "kept"
    assert outcome.proof.reason == "changed-after-proof"
    assert added[0].read_text() == "late"


def test_given_an_entry_swapped_inside_the_tree_before_removal_then_the_swapped_entry_survives(
    tmp_path,
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    candidate = _bound(victim, root)
    swapped = []

    def swap_entry(moved: Path):
        target = moved / "a.txt"
        target.rename(moved / "a.old")
        target.write_text("swapped-in")
        swapped.append(target)
        return PROVED

    outcome = delete.reclaim(candidate, swap_entry, apply=True)

    assert outcome.action == "kept"
    assert swapped[0].read_text() == "swapped-in"


def test_given_a_descendant_swapped_between_its_compare_and_removal_then_the_swap_survives(
    tmp_path, monkeypatch
):
    if not delete._dir_fd_supported():
        pytest.skip("no dir_fd support: removal runs through the handle-bound path tree")
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    candidate = _bound(victim, root)
    rename = delete._FdTree.rename

    def swap_then_rename(self, src, src_name, dst, dst_name):
        if src_name == "a.txt":
            os.rename("a.txt", "a.old", src_dir_fd=src, dst_dir_fd=src)
            fd = os.open("a.txt", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=src)
            os.write(fd, b"swapped-in")
            os.close(fd)
        rename(self, src, src_name, dst, dst_name)

    monkeypatch.setattr(delete._FdTree, "rename", swap_then_rename)

    outcome = delete.reclaim(candidate, _proved, apply=True)

    survivors = [p for p in root.rglob("*") if p.is_file() and p.read_bytes() == b"swapped-in"]
    assert outcome.action == "kept"
    assert outcome.proof.reason == "changed-after-proof"
    assert len(survivors) == 1


def test_given_a_tree_over_the_manifest_bound_when_bound_then_the_proof_is_unknown(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)

    assert bind(Candidate(victim, root, "test"), limit=2) is None


def test_given_a_failed_reproof_after_quarantine_then_the_candidate_is_restored(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    from host_hygiene.proof import refused

    outcome = delete.reclaim(
        _bound(victim, root), lambda _path: refused("residency", "resident"), apply=True
    )

    assert outcome.action == "kept"
    assert (victim / "a.txt").exists()


def _veto_config(setup, script: str) -> None:
    exe = sys.executable.replace(os.sep, "/")
    setup.write(OWNER_ROOT_PASS, package=f'delete_veto = ["{exe}", "{script}"]')


def test_given_a_veto_that_prints_a_path_when_a_pass_runs_then_that_path_is_kept(setup, children):
    first, first_owner = dead_owner_root(setup, children, "first")
    second, second_owner = dead_owner_root(setup, children, "second")
    script = setup.script(
        "veto.py",
        f"""
        import sys
        for line in sys.stdin:
            if line.strip().endswith("{first.name}"):
                print(line.strip())
        """,
    )
    _veto_config(setup, script)
    children.stop(first_owner)
    children.stop(second_owner)

    result = run_pass(setup.load(), "fast")

    assert first.exists()
    assert not second.exists()
    assert result.classes[0]["refused"] == {"veto/kept-by-veto": 1}


def test_given_a_veto_that_exits_1_when_a_pass_runs_then_the_whole_batch_is_kept(setup, children):
    first, first_owner = dead_owner_root(setup, children, "first")
    second, second_owner = dead_owner_root(setup, children, "second")
    script = setup.script("veto.py", "import sys\nsys.stdin.read()\nraise SystemExit(1)\n")
    _veto_config(setup, script)
    children.stop(first_owner)
    children.stop(second_owner)

    result = run_pass(setup.load(), "fast")

    assert first.exists() and second.exists()
    assert result.classes[0]["refused"] == {"veto/kept-by-veto": 2}

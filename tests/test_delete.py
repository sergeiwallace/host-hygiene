"""The one delete choke point refuses anything it did not prove."""

from __future__ import annotations

import ctypes
import errno
import os
import stat
import sys
from ctypes import wintypes
from pathlib import Path

import pytest
from conftest import OWNER_ROOT_PASS, dead_owner_root

from host_hygiene import classes, delete
from host_hygiene.proof import (
    PROVED,
    Candidate,
    Outcome,
    SharingViolation,
    Unbound,
    bind,
    path_identity,
    refused,
)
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
        moved = Path(os.path.realpath(moved))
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
        late = Path(os.path.realpath(moved)) / "sub" / "late.txt"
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
        moved = Path(os.path.realpath(moved))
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


def test_given_the_isolation_dir_swapped_after_its_contents_are_freed_then_the_bytes_are_counted(
    tmp_path, monkeypatch
):
    if not delete._dir_fd_supported():
        pytest.skip("no dir_fd support: removal runs through the handle-bound path tree")
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    expected = sum(
        delete.allocated_bytes(os.lstat(path)) for path in (victim / "a.txt", victim / "sub/b.txt")
    )
    candidate = _bound(victim, root)
    delete_entry = delete._FdTree.delete
    swapped = []

    def swap_isolation_then_delete(self, parent, name, expected_identity, is_dir):
        if name.startswith("iso-"):
            os.rename(name, f"{name}.old", src_dir_fd=parent, dst_dir_fd=parent)
            os.mkdir(name, dir_fd=parent)
            swapped.append(name)
        delete_entry(self, parent, name, expected_identity, is_dir)

    monkeypatch.setattr(delete._FdTree, "delete", swap_isolation_then_delete)

    outcome = delete.reclaim(candidate, _proved, apply=True)

    assert swapped
    assert outcome.action == "removed"
    assert outcome.bytes_freed == expected > 0
    assert not victim.exists()


def test_given_a_tree_over_the_manifest_bound_when_bound_then_it_is_unbound_over_limit(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)

    assert bind(Candidate(victim, root, "test"), limit=2) == Unbound("over-limit")


def _quarantine_of(root: Path) -> Path:
    return Path(os.path.realpath(root)) / delete.QUARANTINE_DIR


def test_given_a_failed_reproof_after_quarantine_then_the_candidate_is_restored(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    seen = []

    def refuse_after_the_move(moved: Path):
        real = Path(os.path.realpath(moved))
        seen.append((real, victim.exists(), (moved / "a.txt").read_text()))
        return refused("residency", "resident")

    outcome = delete.reclaim(_bound(victim, root), refuse_after_the_move, apply=True)

    assert len(seen) == 1, outcome.as_json()
    [(moved, left_in_place, content)] = seen
    assert moved.parent.parent == _quarantine_of(root)
    assert (left_in_place, content) == (False, "a")
    assert outcome.action == "kept"
    assert outcome.proof.reason == "resident"
    assert (victim / "a.txt").read_text() == "a"
    assert (victim / "sub" / "b.txt").read_text() == "b"
    assert os.listdir(_quarantine_of(root)) == []


def _tree_class():
    return delete._FdTree if delete._dir_fd_supported() else delete._PathTree


def test_given_an_entry_created_at_the_original_name_during_the_restore_then_it_survives(
    tmp_path, monkeypatch
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    tree_class = _tree_class()
    real_pin = tree_class.pin
    pins = []

    def squat_then_pin(self, ref, expected):
        pins.append(ref)
        if len(pins) == 2:
            victim.mkdir()
        return real_pin(self, ref, expected)

    monkeypatch.setattr(tree_class, "pin", squat_then_pin)

    outcome = delete.reclaim(
        _bound(victim, root), lambda _path: refused("residency", "resident"), apply=True
    )

    assert len(pins) >= 2, outcome.as_json()
    assert outcome.action == "kept"
    assert outcome.proof.reason == "restore-target-exists"
    assert os.listdir(victim) == []
    moved = Path(outcome.moved_to)
    assert (moved / "a.txt").read_text() == "a"
    assert (moved / "sub" / "b.txt").read_text() == "b"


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


def test_given_a_veto_that_exits_1_when_a_pass_runs_then_the_whole_batch_is_kept_unjudged(
    setup, children
):
    first, first_owner = dead_owner_root(setup, children, "first")
    second, second_owner = dead_owner_root(setup, children, "second")
    script = setup.script("veto.py", "import sys\nsys.stdin.read()\nraise SystemExit(1)\n")
    _veto_config(setup, script)
    children.stop(first_owner)
    children.stop(second_owner)

    result = run_pass(setup.load(), "fast")

    assert first.exists() and second.exists()
    assert result.classes[0]["refused"] == {"veto/unjudged": 2}


def test_given_a_veto_that_times_out_when_a_pass_runs_then_the_whole_batch_is_kept_unjudged(
    setup, children, monkeypatch
):
    first, first_owner = dead_owner_root(setup, children, "first")
    second, second_owner = dead_owner_root(setup, children, "second")
    script = setup.script("veto.py", "import sys, time\nsys.stdin.read()\ntime.sleep(60)\n")
    _veto_config(setup, script)
    children.stop(first_owner)
    children.stop(second_owner)
    run_command = delete.process.run_command
    results = []

    def short_timeout(argv, *, timeout, stdin_text=None):
        result = run_command(argv, timeout=0.5, stdin_text=stdin_text)
        results.append(result)
        return result

    monkeypatch.setattr(delete.process, "run_command", short_timeout)

    result = run_pass(setup.load(), "fast")

    assert [(r.returncode, r.reason) for r in results] == [(None, "timeout")]
    assert first.exists() and second.exists()
    assert result.classes[0]["refused"] == {"veto/unjudged": 2}


def test_given_a_veto_that_cannot_be_spawned_when_a_pass_runs_then_the_whole_batch_is_kept_unjudged(
    setup, children
):
    first, first_owner = dead_owner_root(setup, children, "first")
    second, second_owner = dead_owner_root(setup, children, "second")
    missing = (setup.tmp_path / "no-such-veto").as_posix()
    setup.write(OWNER_ROOT_PASS, package=f'delete_veto = ["{missing}"]')
    children.stop(first_owner)
    children.stop(second_owner)

    result = run_pass(setup.load(), "fast")

    assert first.exists() and second.exists()
    assert result.classes[0]["refused"] == {"veto/unjudged": 2}


def test_given_a_windows_entry_replaced_before_its_handle_delete_then_the_replacement_survives(
    tmp_path, monkeypatch
):
    if sys.platform != "win32":
        pytest.skip("Windows only: the handle-bound path tree deletes there")
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    candidate = _bound(victim, root)
    delete_entry = delete._PathTree.delete
    replaced = []

    def replace_then_delete(self, parent, name, expected, is_dir):
        if name == "a.txt":
            path = Path(parent) / name
            path.rename(Path(parent) / "a.old")
            path.write_text("replacement")
            replaced.append(path)
        delete_entry(self, parent, name, expected, is_dir)

    monkeypatch.setattr(delete._PathTree, "delete", replace_then_delete)

    outcome = delete.reclaim(candidate, _proved, apply=True)

    assert outcome.action == "kept"
    assert outcome.proof.reason == "changed-after-proof"
    assert replaced[0].read_text() == "replacement"


def _directory_link(link: Path, target: Path) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
        return
    os.symlink(target, link, target_is_directory=True)


def _outside(tmp_path: Path) -> Path:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    return outside


def test_given_the_holder_swapped_for_a_link_before_the_rename_then_nothing_leaves_the_root(
    tmp_path, monkeypatch
):
    root = tmp_path / "root"
    root.mkdir()
    outside = _outside(tmp_path)
    victim = _tree(root)
    candidate = _bound(victim, root)
    monkeypatch.setattr(delete, "_dir_fd_supported", lambda: False)
    rename_into = delete._rename_into
    swapped = []

    def swap_holder_then_rename(src_path, expected, pin, name, **kwargs):
        if Path(src_path) == victim:
            holder = Path(delete._PathTree().pin_path(pin))
            try:
                os.rmdir(holder)
                _directory_link(holder, outside)
                swapped.append(holder)
            except OSError:
                pass
        rename_into(src_path, expected, pin, name, **kwargs)

    monkeypatch.setattr(delete, "_rename_into", swap_holder_then_rename)

    outcome = delete.reclaim(candidate, _proved, apply=True)

    assert sorted(entry.name for entry in outside.iterdir()) == ["keep.txt"]
    assert (outside / "keep.txt").read_text() == "keep"
    if sys.platform == "win32":
        assert not swapped
        assert outcome.action == "removed", outcome.as_json()
        assert not victim.exists()
    else:
        assert swapped
        assert outcome.action == "kept"
        assert outcome.proof.reason == delete.HOLDER_UNVERIFIED
        assert outcome.proof.detail == f"rename:errno-{errno.ENOENT}"
        assert (victim / "a.txt").read_text() == "a"
        assert (victim / "sub" / "b.txt").read_text() == "b"


def test_given_the_holder_moved_after_the_rename_then_the_kept_outcome_records_where_it_went(
    tmp_path, monkeypatch
):
    if sys.platform == "win32":
        pytest.skip("Windows: the pinned holder cannot be renamed while the move holds it")
    root = tmp_path / "root"
    root.mkdir()
    outside = _outside(tmp_path)
    victim = _tree(root)
    candidate = _bound(victim, root)
    monkeypatch.setattr(delete, "_dir_fd_supported", lambda: False)
    rename_into = delete._rename_into
    elsewhere = root / delete.QUARANTINE_DIR / "q-elsewhere"

    def rename_then_move_holder(src_path, expected, pin, name, **kwargs):
        rename_into(src_path, expected, pin, name, **kwargs)
        if Path(src_path) == victim:
            holder = Path(delete._PathTree().pin_path(pin))
            holder.rename(elsewhere)
            _directory_link(holder, outside)

    monkeypatch.setattr(delete, "_rename_into", rename_then_move_holder)

    outcome = delete.reclaim(candidate, _proved, apply=True)

    assert outcome.action == "kept"
    assert outcome.target == str(victim)
    assert outcome.proof.reason == delete.HOLDER_MOVED
    moved = Path(outcome.moved_to)
    assert moved.parent == elsewhere
    assert (moved / "a.txt").read_text() == "a"
    assert (moved / "sub" / "b.txt").read_text() == "b"
    assert outcome.as_json()["moved_to"] == outcome.moved_to
    assert sorted(entry.name for entry in outside.iterdir()) == ["keep.txt"]


def test_given_the_holder_fails_its_check_after_the_move_then_the_candidate_is_moved_back(
    tmp_path, monkeypatch
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    monkeypatch.setattr(delete, "_holder_intact", lambda *_args: False)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert outcome.action == "kept", outcome.as_json()
    assert (outcome.proof.stage, outcome.proof.reason) == ("identity", delete.HOLDER_MOVED)
    assert outcome.moved_to is None
    assert (victim / "a.txt").read_text() == "a"
    assert (victim / "sub" / "b.txt").read_text() == "b"


def _restore_refused(*_args):
    raise delete._Changed("restore-target-exists")


def test_given_the_holder_fails_its_check_and_the_move_back_fails_then_moved_to_is_the_holder(
    tmp_path, monkeypatch
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    monkeypatch.setattr(delete, "_holder_intact", lambda *_args: False)
    monkeypatch.setattr(delete, "_restore", _restore_refused)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert outcome.action == "kept", outcome.as_json()
    assert outcome.proof.reason == delete.HOLDER_MOVED
    assert outcome.proof.detail == "restore-target-exists"
    moved = Path(outcome.moved_to)
    assert os.path.samefile(moved.parent.parent, root / delete.QUARANTINE_DIR)
    assert (moved / "a.txt").read_text() == "a"
    assert outcome.as_json()["moved_to"] == outcome.moved_to


def test_given_the_pinned_holder_path_cannot_be_read_then_moved_to_records_why(
    tmp_path, monkeypatch
):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)

    def unreadable(_pin):
        raise OSError(errno.EBADF, "unreadable")

    monkeypatch.setattr(delete, "_holder_intact", lambda *_args: False)
    monkeypatch.setattr(delete, "_restore", _restore_refused)
    monkeypatch.setattr(delete, "_fd_path", unreadable)
    monkeypatch.setattr(delete, "_pin_path", unreadable)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert outcome.action == "kept"
    assert outcome.moved_to == f"unresolved:errno-{errno.EBADF}"


def _fd_tree_only() -> None:
    if not delete._dir_fd_supported():
        pytest.skip("no dir_fd support: the path tree moves the candidate")


def _holder_dir(root: Path) -> Path:
    [holder] = [p for p in _quarantine_of(root).iterdir() if p.name.startswith("q-")]
    return holder


def _files_under(path: Path) -> list[str]:
    return sorted(str(p.relative_to(path)) for p in path.rglob("*") if p.is_file())


def test_given_the_holder_moved_out_of_the_root_at_the_move_then_nothing_is_left_outside(
    tmp_path, monkeypatch
):
    _fd_tree_only()
    root = tmp_path / "root"
    root.mkdir()
    outside = _outside(tmp_path)
    victim = _tree(root)
    candidate = _bound(victim, root)
    rename_posix = delete._rename_posix
    stolen = outside / "stolen"

    def steal_holder_then_rename(src_dir, src_name, dst_dir, dst_name):
        if src_name == victim.name and not stolen.exists():
            holder = _holder_dir(root)
            holder.rename(stolen)
            os.symlink(stolen, holder, target_is_directory=True)
        rename_posix(src_dir, src_name, dst_dir, dst_name)

    monkeypatch.setattr(delete, "_rename_posix", steal_holder_then_rename)

    outcome = delete.reclaim(candidate, _proved, apply=True)

    assert stolen.is_dir()
    assert _files_under(outside) == ["keep.txt"]
    assert outcome.action == "kept", outcome.as_json()
    assert (outcome.proof.stage, outcome.proof.reason) == ("identity", delete.HOLDER_MOVED)
    assert outcome.moved_to is None
    assert (victim / "a.txt").read_text() == "a"
    assert (victim / "sub" / "b.txt").read_text() == "b"


def test_given_the_holder_moved_out_during_a_failed_reproof_then_moved_to_is_where_the_data_is(
    tmp_path, monkeypatch
):
    _fd_tree_only()
    root = tmp_path / "root"
    root.mkdir()
    outside = _outside(tmp_path)
    victim = _tree(root)
    stolen = outside / "stolen"

    def steal_holder_and_squat(_moved: Path):
        holder = _holder_dir(root)
        holder.rename(stolen)
        os.symlink(stolen, holder, target_is_directory=True)
        victim.mkdir()
        return refused("residency", "resident")

    outcome = delete.reclaim(_bound(victim, root), steal_holder_and_squat, apply=True)

    assert outcome.action == "kept", outcome.as_json()
    assert outcome.proof.reason == "restore-target-exists"
    moved = Path(outcome.moved_to)
    assert os.path.realpath(moved.parent) == os.path.realpath(stolen)
    assert not moved.parent.is_symlink()
    assert (moved / "a.txt").read_text() == "a"
    assert (moved / "sub" / "b.txt").read_text() == "b"


def test_given_a_decoy_swapped_in_at_the_holder_path_during_the_reproof_then_it_reads_the_held_tree(
    tmp_path,
):
    if not (sys.platform.startswith("linux") and delete._dir_fd_supported()):
        pytest.skip("Linux only: the re-proof reads the held tree through /proc/self/fd")
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    aside = root / "aside"
    seen = []

    def swap_decoy_in_and_back(moved: Path):
        holder = _holder_dir(root)
        [qname] = os.listdir(holder)
        holder.rename(aside)
        (holder / qname).mkdir(parents=True)
        (holder / qname / "a.txt").write_text("decoy")
        seen.append((moved / "a.txt").read_text())
        os.unlink(holder / qname / "a.txt")
        os.rmdir(holder / qname)
        os.rmdir(holder)
        aside.rename(holder)
        return PROVED

    outcome = delete.reclaim(_bound(victim, root), swap_decoy_in_and_back, apply=True)

    assert seen == ["a"]
    assert outcome.action == "removed", outcome.as_json()
    assert not victim.exists()


def test_given_more_kept_outcomes_than_the_detail_limit_then_a_moved_one_is_still_reported():
    report = classes.ClassReport("residue", "age-residue")
    for index in range(classes.DETAIL_LIMIT):
        report.record(Outcome(f"kept-{index}", refused("identity", "changed"), "kept"))
    report.record(Outcome("moved", refused("identity", "changed"), "kept", moved_to="q/x"))

    details = report.as_json()["details"]

    assert [detail.get("moved_to") for detail in details if "moved_to" in detail] == ["q/x"]


@pytest.mark.parametrize("dir_fd", [True, False])
def test_given_a_candidate_that_vanishes_at_the_move_then_it_is_kept_as_vanished_with_no_holder(
    tmp_path, monkeypatch, dir_fd
):
    if dir_fd and not delete._dir_fd_supported():
        pytest.skip("no dir_fd support: the path tree moves the candidate")
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    candidate = _bound(victim, root)
    gone = tmp_path / "gone"
    if not dir_fd:
        monkeypatch.setattr(delete, "_dir_fd_supported", lambda: False)
    hook = "_open_for_delete" if sys.platform == "win32" else "_rename_posix"
    real = getattr(delete, hook)

    def vanish_then_call(*args):
        if victim.exists():
            victim.rename(gone)
        return real(*args)

    monkeypatch.setattr(delete, hook, vanish_then_call)

    outcome = delete.reclaim(candidate, _proved, apply=True)

    assert outcome.action == "kept"
    assert outcome.proof.reason == "vanished"
    assert (gone / "a.txt").read_text() == "a"
    assert os.listdir(_quarantine_of(root)) == []


_STATUS_INVALID_PARAMETER = 0xC000000D - (1 << 32)
_STATUS_ACCESS_DENIED = 0xC0000022 - (1 << 32)
_STATUS_OBJECT_NAME_COLLISION = 0xC0000035 - (1 << 32)


class _FakeNtdll:
    def __init__(self, status: int) -> None:
        self.status = status
        self.calls = []

    def NtSetInformationFile(self, handle, io_status, info, size, info_class):
        self.calls.append((handle, info_class, info._obj, size))
        return self.status

    def RtlNtStatusToDosError(self, status):
        return {
            _STATUS_INVALID_PARAMETER: 87,
            _STATUS_ACCESS_DENIED: 5,
            _STATUS_OBJECT_NAME_COLLISION: 183,
        }[status]


def test_given_a_holder_handle_when_renamed_by_handle_then_the_call_is_relative_to_that_handle():
    ntdll = _FakeNtdll(0)

    delete._rename_by_handle(ntdll, 11, 22, "0123abcd")

    [(handle, info_class, info, size)] = ntdll.calls
    assert (handle, info_class) == (11, delete._FILE_RENAME_INFORMATION)
    assert (info.Flags, info.RootDirectory, info.FileName) == (0, 22, "0123abcd")
    assert info.FileNameLength == 8 * ctypes.sizeof(wintypes.WCHAR)
    assert size == ctypes.sizeof(info)


def test_given_the_rename_by_handle_fails_when_called_then_the_status_and_error_are_recorded():
    with pytest.raises(delete._MoveRefused) as refusal:
        delete._rename_by_handle(_FakeNtdll(_STATUS_INVALID_PARAMETER), 11, 22, "0123abcd")

    assert refusal.value.reason == delete.RENAME_FAILED
    assert refusal.value.detail == "NtSetInformationFile:winerror-87:ntstatus-0xc000000d"


def test_given_the_rename_by_handle_is_denied_when_called_then_it_is_recorded_as_rename_denied():
    with pytest.raises(delete._MoveRefused) as refusal:
        delete._rename_by_handle(_FakeNtdll(_STATUS_ACCESS_DENIED), 11, 22, "0123abcd")

    assert refusal.value.reason == delete.RENAME_DENIED
    assert refusal.value.detail == "NtSetInformationFile:winerror-5:ntstatus-0xc0000022"


def test_given_the_rename_target_exists_when_renamed_by_handle_then_it_is_not_replaced():
    with pytest.raises(FileExistsError):
        delete._rename_by_handle(_FakeNtdll(_STATUS_OBJECT_NAME_COLLISION), 11, 22, "0123abcd")


def _windows_only() -> None:
    if sys.platform != "win32":
        pytest.skip("Windows only: the handle rename runs there")


def test_given_windows_when_the_rename_info_is_built_then_it_has_the_native_layout():
    _windows_only()
    info = delete._rename_info(22, "0123abcd")
    layout = type(info)
    pointer = ctypes.sizeof(ctypes.c_void_p)
    name_at = 2 * pointer + 4

    offsets = [layout.Flags.offset, layout.RootDirectory.offset, layout.FileNameLength.offset]
    raw = ctypes.string_at(ctypes.addressof(info), ctypes.sizeof(info))

    assert offsets + [layout.FileName.offset] == [0, pointer, 2 * pointer, name_at]
    assert ctypes.sizeof(info) == -(-(name_at + 18) // pointer) * pointer
    assert int.from_bytes(raw[pointer : 2 * pointer], "little") == 22
    assert int.from_bytes(raw[2 * pointer : name_at], "little") == 16
    assert raw[name_at : name_at + 18] == "0123abcd\0".encode("utf-16-le")


def test_given_windows_when_a_proved_tree_is_reclaimed_then_the_real_handle_rename_moves_it_first(
    tmp_path, monkeypatch
):
    _windows_only()
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    renamed, seen = [], []
    real_rename = delete._rename_by_handle

    def recording(ntdll, source, holder, name):
        real_rename(ntdll, source, holder, name)
        renamed.append(name)

    def reprove(moved: Path):
        seen.append((moved.name, victim.exists(), (moved / "a.txt").read_text()))
        return PROVED

    monkeypatch.setattr(delete, "_rename_by_handle", recording)

    outcome = delete.reclaim(_bound(victim, root), reprove, apply=True)

    assert outcome.action == "removed", outcome.as_json()
    [(name, left_in_place, content)] = seen
    assert renamed == [name]
    assert (left_in_place, content) == (False, "a")
    assert not victim.exists()
    assert os.listdir(_quarantine_of(root)) == []


def test_given_a_read_only_file_in_a_proved_tree_when_reclaimed_then_it_is_removed(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    os.chmod(victim / "a.txt", stat.S_IREAD)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert outcome.action == "removed"
    assert not victim.exists()


def test_given_a_file_held_open_without_delete_sharing_then_the_delete_retries_once_and_refuses(
    tmp_path, monkeypatch
):
    if sys.platform != "win32":
        pytest.skip("Windows only: POSIX has no sharing modes")
    held = tmp_path / "held.txt"
    held.write_text("open")
    opens = []
    open_entry = delete._open_entry

    def counting(kernel32, path, access):
        opens.append(path)
        return open_entry(kernel32, path, access)

    monkeypatch.setattr(delete, "_open_entry", counting)
    monkeypatch.setattr(delete, "SHARING_RETRY_SECONDS", 0.0)

    with open(held) as handle, pytest.raises(SharingViolation):
        delete._delete_by_handle(str(held), path_identity(held))
        handle.read()

    assert len(opens) == 2
    assert held.read_text() == "open"


def _posix_only() -> None:
    if not hasattr(os, "getuid"):
        pytest.skip("Windows: the quarantine owner and mode check is POSIX only")


def test_given_a_quarantine_dir_with_a_loose_mode_when_reclaimed_then_the_delete_is_refused(
    tmp_path,
):
    _posix_only()
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    quarantine = root / delete.QUARANTINE_DIR
    quarantine.mkdir()
    os.chmod(quarantine, 0o755)

    outcome = delete.reclaim(_bound(victim, root), _proved, apply=True)

    assert outcome.action == "kept"
    assert outcome.proof.reason == "quarantine-unusable"
    assert (victim / "a.txt").exists()


def test_given_a_quarantine_dir_owned_by_another_user_when_reclaimed_then_it_is_not_reused(
    tmp_path, monkeypatch
):
    _posix_only()
    root = tmp_path / "root"
    root.mkdir()
    victim = _tree(root)
    candidate = _bound(victim, root)
    (root / delete.QUARANTINE_DIR).mkdir(mode=0o700)
    other = os.getuid() + 1
    monkeypatch.setattr(delete.os, "getuid", lambda: other)

    outcome = delete.reclaim(candidate, _proved, apply=True)

    assert outcome.action == "kept"
    assert outcome.proof.reason == "quarantine-unusable"
    assert (victim / "a.txt").exists()


def test_given_a_read_only_entry_whose_delete_fails_then_its_read_only_bit_is_restored(tmp_path):
    if sys.platform != "win32":
        pytest.skip("Windows only: the read-only attribute is cleared through the handle")
    directory = tmp_path / "full"
    directory.mkdir()
    (directory / "inside.txt").write_text("keep")
    os.chmod(directory, stat.S_IREAD)
    readonly = stat.FILE_ATTRIBUTE_READONLY

    try:
        with pytest.raises(OSError):
            delete._delete_by_handle(str(directory), path_identity(directory))
        attributes = os.stat(directory).st_file_attributes
    finally:
        os.chmod(directory, stat.S_IWRITE | stat.S_IREAD)

    assert attributes & readonly
    assert (directory / "inside.txt").read_text() == "keep"

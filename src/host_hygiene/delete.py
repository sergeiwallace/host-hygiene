"""The only module that removes files: identity-bound quarantine, re-proof, removal and veto."""

from __future__ import annotations

import os
import stat
import sys
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from host_hygiene import process
from host_hygiene.proof import (
    Candidate,
    Identity,
    Outcome,
    ProofResult,
    Verdict,
    identity_of,
    refused,
)

QUARANTINE_DIR = ".host-hygiene-quarantine"
VETO_BATCH = 200
VETO_TIMEOUT_SECONDS = 60.0
CHANGED = "changed-after-proof"
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _dir_fd_supported() -> bool:
    if sys.platform == "win32":
        return False
    needed = (os.open, os.stat, os.unlink, os.rmdir, os.rename)
    return all(f in os.supports_dir_fd for f in needed) and os.listdir in os.supports_fd


@dataclass(frozen=True)
class Containment:
    ok: bool
    reason: str = ""
    device: int | None = None


def _within(path: str, root: str) -> bool:
    if sys.platform == "win32":
        path, root = os.path.normcase(path), os.path.normcase(root)
    return path != root and path.startswith(root.rstrip(os.sep) + os.sep)


def check_containment(path: Path, root: Path) -> Containment:
    lexical_root = os.path.abspath(root)
    lexical = os.path.abspath(path)
    if not _within(lexical, lexical_root):
        return Containment(False, "outside-root")
    real_root = os.path.realpath(lexical_root)
    real_parent = os.path.realpath(os.path.dirname(lexical))
    if real_parent != real_root and not _within(real_parent, real_root):
        return Containment(False, "parent-outside-root")
    try:
        info = os.lstat(lexical)
        root_info = os.stat(real_root)
    except FileNotFoundError:
        return Containment(False, "vanished")
    except OSError as error:
        return Containment(False, f"lstat-{error.errno}")
    if stat.S_ISLNK(info.st_mode):
        if not _within(os.path.realpath(lexical), real_root):
            return Containment(False, "symlink-out-of-root")
        return Containment(True, "", root_info.st_dev)
    if info.st_dev != root_info.st_dev or os.path.ismount(lexical):
        return Containment(False, "mount-boundary")
    return Containment(True, "", root_info.st_dev)


class _Changed(Exception):
    def __init__(self, reason: str = CHANGED) -> None:
        super().__init__(reason)
        self.reason = reason


class _FdTree:
    def open_dir(self, parent: int, name: str) -> int:
        return os.open(name, _DIR_FLAGS, dir_fd=parent)

    def ref_identity(self, ref: int) -> os.stat_result:
        return os.fstat(ref)

    def lstat(self, parent: int, name: str) -> os.stat_result:
        return os.lstat(name, dir_fd=parent)

    def listdir(self, ref: int) -> list[str]:
        return os.listdir(ref)

    def unlink(self, parent: int, name: str) -> None:
        os.unlink(name, dir_fd=parent)

    def rmdir(self, parent: int, name: str) -> None:
        os.rmdir(name, dir_fd=parent)

    def rename(self, src: int, src_name: str, dst: int, dst_name: str) -> None:
        os.rename(src_name, dst_name, src_dir_fd=src, dst_dir_fd=dst)

    def close(self, ref: int) -> None:
        os.close(ref)


def _make_writable(path: str) -> None:
    try:
        mode = os.lstat(path).st_mode
        if not stat.S_ISLNK(mode):
            os.chmod(path, mode | stat.S_IWRITE)
    except OSError:
        pass


class _PathTree:
    def open_dir(self, parent: str, name: str) -> str:
        return os.path.join(parent, name)

    def ref_identity(self, ref: str) -> os.stat_result:
        info = os.lstat(ref)
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise _Changed()
        return info

    def lstat(self, parent: str, name: str) -> os.stat_result:
        return os.lstat(os.path.join(parent, name))

    def listdir(self, ref: str) -> list[str]:
        return os.listdir(ref)

    def _retry(self, action: Callable[[str], None], path: str) -> None:
        try:
            action(path)
        except PermissionError:
            if sys.platform != "win32":
                raise
            _make_writable(path)
            action(path)

    def unlink(self, parent: str, name: str) -> None:
        self._retry(os.unlink, os.path.join(parent, name))

    def rmdir(self, parent: str, name: str) -> None:
        self._retry(os.rmdir, os.path.join(parent, name))

    def rename(self, src: str, src_name: str, dst: str, dst_name: str) -> None:
        os.rename(os.path.join(src, src_name), os.path.join(dst, dst_name))

    def close(self, ref: str) -> None:
        return None


def _is_dir(info: os.stat_result) -> bool:
    return stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)


def _verify(tree, parent, name: str, manifest: frozenset[Identity], device: int) -> int:
    info = tree.lstat(parent, name)
    if identity_of(info) not in manifest:
        raise _Changed()
    if info.st_dev != device:
        raise _Changed("mount-boundary")
    count = 1
    if _is_dir(info):
        ref = tree.open_dir(parent, name)
        try:
            if identity_of(tree.ref_identity(ref)) != identity_of(info):
                raise _Changed()
            for child in tree.listdir(ref):
                count += _verify(tree, ref, child, manifest, device)
        finally:
            tree.close(ref)
    return count


def _remove(tree, parent, name: str, manifest: frozenset[Identity], device: int) -> int:
    info = tree.lstat(parent, name)
    if identity_of(info) not in manifest or info.st_dev != device:
        raise _Changed()
    freed = 0 if _is_dir(info) else info.st_size
    if _is_dir(info):
        ref = tree.open_dir(parent, name)
        try:
            if identity_of(tree.ref_identity(ref)) != identity_of(info):
                raise _Changed()
            for child in tree.listdir(ref):
                freed += _remove(tree, ref, child, manifest, device)
        finally:
            tree.close(ref)
        if identity_of(tree.lstat(parent, name)) != identity_of(info):
            raise _Changed()
        tree.rmdir(parent, name)
    else:
        tree.unlink(parent, name)
    return freed


def _open_quarantine(tree, real_root: str, device: int):
    directory = os.path.join(real_root, QUARANTINE_DIR)
    try:
        os.mkdir(directory, 0o700)
    except FileExistsError:
        pass
    info = os.lstat(directory)
    if not _is_dir(info) or info.st_dev != device:
        raise _Changed("quarantine-unusable")
    if isinstance(tree, _FdTree):
        ref = os.open(directory, _DIR_FLAGS)
        if identity_of(os.fstat(ref)) != identity_of(info):
            os.close(ref)
            raise _Changed("quarantine-unusable")
        return ref
    return directory


def _open_parent(tree, path: Path):
    if isinstance(tree, _FdTree):
        return os.open(path.parent, _DIR_FLAGS)
    return str(path.parent)


def _kept(target: str, stage: str, reason: str) -> Outcome:
    return Outcome(target, refused(stage, reason), "kept")


def reclaim(
    candidate: Candidate,
    reprove: Callable[[Path], ProofResult],
    *,
    apply: bool,
) -> Outcome:
    target = str(candidate.path)
    if not candidate.bound:
        return _kept(target, "identity", "unbound")
    contained = check_containment(candidate.path, candidate.root)
    if not contained.ok:
        return _kept(target, "containment", contained.reason)
    if not apply:
        proof = reprove(candidate.path)
        return Outcome(target, proof, "planned" if proof.proved else "kept")
    tree = _FdTree() if _dir_fd_supported() else _PathTree()
    name = candidate.path.name
    qname = uuid.uuid4().hex
    real_root = os.path.realpath(candidate.root)
    parent = quarantine = None
    try:
        parent = _open_parent(tree, candidate.path)
        parent_info = os.fstat(parent) if isinstance(tree, _FdTree) else os.lstat(parent)
        if identity_of(parent_info) != candidate.parent_identity:
            return _kept(target, "identity", CHANGED)
        if identity_of(tree.lstat(parent, name)) != candidate.identity:
            return _kept(target, "identity", CHANGED)
        quarantine = _open_quarantine(tree, real_root, contained.device)
        try:
            tree.rename(parent, name, quarantine, qname)
        except PermissionError:
            return _kept(target, "quarantine", "rename-denied")
        moved = Path(real_root) / QUARANTINE_DIR / qname
        if identity_of(tree.lstat(quarantine, qname)) != candidate.identity:
            return Outcome(str(moved), refused("identity", CHANGED), "kept")
        proof = reprove(moved)
        if not proof.proved:
            _restore(tree, quarantine, qname, parent, name)
            return Outcome(target, proof, "kept")
        if identity_of(tree.lstat(quarantine, qname)) != candidate.identity:
            return Outcome(str(moved), refused("identity", CHANGED), "kept")
        inodes = _verify(tree, quarantine, qname, candidate.manifest, contained.device)
        freed = _remove(tree, quarantine, qname, candidate.manifest, contained.device)
    except _Changed as change:
        return _kept(target, "identity", change.reason)
    except FileNotFoundError:
        return _kept(target, "identity", "vanished")
    except RecursionError:
        return _kept(target, "remove", "too-deep")
    except OSError as error:
        reason = f"os-{getattr(error, 'winerror', None) or error.errno}"
        return Outcome(target, ProofResult(Verdict.ERROR, "remove", reason), "error")
    finally:
        for ref in (parent, quarantine):
            if isinstance(ref, int):
                os.close(ref)
    return Outcome(target, proof, "removed", inodes, freed)


def _restore(tree, quarantine, qname: str, parent, name: str) -> None:
    try:
        tree.lstat(parent, name)
    except FileNotFoundError:
        tree.rename(quarantine, qname, parent, name)
        return
    raise _Changed("restore-target-exists")


def veto(
    paths: Sequence[str], argv: Sequence[str], *, timeout: float = VETO_TIMEOUT_SECONDS
) -> set[str]:
    kept: set[str] = set()
    if not argv:
        return kept
    for start in range(0, len(paths), VETO_BATCH):
        batch = list(paths[start : start + VETO_BATCH])
        result = process.run_command(argv, timeout=timeout, stdin_text="\n".join(batch) + "\n")
        if result.returncode != 0:
            kept.update(batch)
            continue
        printed = {line.strip() for line in result.stdout.splitlines() if line.strip()}
        kept.update(path for path in batch if path in printed)
    return kept


def remove_state_file(path: Path, state_dir: Path) -> bool:
    lexical = os.path.abspath(path)
    if not _within(lexical, os.path.abspath(state_dir)):
        return False
    try:
        if stat.S_ISREG(os.lstat(lexical).st_mode):
            os.unlink(lexical)
            return True
    except FileNotFoundError:
        return False
    return False

"""The only module that removes files: identity-bound quarantine, re-proof, removal and veto."""

from __future__ import annotations

import contextlib
import os
import stat
import sys
import time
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
    SharingViolation,
    Verdict,
    identity_of,
    is_reparse,
    path_identity,
    real_dir,
    refused,
)

QUARANTINE_DIR = ".host-hygiene-quarantine"
QUARANTINE_MODE = 0o700
BLOCK_BYTES = 512
HOLDER_PREFIX = "q"
SHARING_RETRY_SECONDS = 0.2
VETO_BATCH = 200
VETO_TIMEOUT_SECONDS = 60.0
CHANGED = "changed-after-proof"
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


if sys.platform == "win32":
    import ctypes

    from host_hygiene.proof import (
        _ByHandleFileInformation,
        _file_kernel32,
        _handle_identity,
        _open_entry,
    )

    _DELETE = 0x00010000
    _FILE_READ_ATTRIBUTES = 0x0080
    _FILE_WRITE_ATTRIBUTES = 0x0100
    _FILE_DISPOSITION_INFO = 4
    _FILE_DISPOSITION_INFO_EX = 21
    _DISPOSITION_FLAGS = 0x1 | 0x2 | 0x10

    class _DispositionInfo(ctypes.Structure):
        _fields_ = [("DeleteFile", ctypes.c_ubyte)]

    class _DispositionInfoEx(ctypes.Structure):
        _fields_ = [("Flags", ctypes.c_ulong)]

    class _BasicInfo(ctypes.Structure):
        _fields_ = [
            ("CreationTime", ctypes.c_longlong),
            ("LastAccessTime", ctypes.c_longlong),
            ("LastWriteTime", ctypes.c_longlong),
            ("ChangeTime", ctypes.c_longlong),
            ("FileAttributes", ctypes.c_ulong),
        ]

    _FILE_BASIC_INFO = 0
    _ATTRIBUTE_READONLY = 0x1
    _ATTRIBUTE_NORMAL = 0x80

    def _open_for_delete(kernel32, path: str):
        access = _DELETE | _FILE_READ_ATTRIBUTES | _FILE_WRITE_ATTRIBUTES
        try:
            return _open_entry(kernel32, path, access)
        except SharingViolation:
            time.sleep(SHARING_RETRY_SECONDS)
            return _open_entry(kernel32, path, access)

    def _set_attributes(kernel32, handle, attributes: int) -> bool:
        basic = _BasicInfo(0, 0, 0, 0, attributes or _ATTRIBUTE_NORMAL)
        return bool(
            kernel32.SetFileInformationByHandle(
                handle, _FILE_BASIC_INFO, ctypes.byref(basic), ctypes.sizeof(basic)
            )
        )

    def _clear_readonly(kernel32, handle) -> int | None:
        info = _ByHandleFileInformation()
        if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            return None
        if not info.dwFileAttributes & _ATTRIBUTE_READONLY:
            return None
        original = info.dwFileAttributes
        if not _set_attributes(kernel32, handle, original & ~_ATTRIBUTE_READONLY):
            return None
        return original

    def _set_disposition(kernel32, handle) -> bool:
        set_info = kernel32.SetFileInformationByHandle
        extended = _DispositionInfoEx(_DISPOSITION_FLAGS)
        if set_info(
            handle, _FILE_DISPOSITION_INFO_EX, ctypes.byref(extended), ctypes.sizeof(extended)
        ):
            return True
        plain = _DispositionInfo(1)
        return bool(
            set_info(handle, _FILE_DISPOSITION_INFO, ctypes.byref(plain), ctypes.sizeof(plain))
        )

    def _delete_by_handle(path: str, expected: Identity) -> None:
        kernel32 = _file_kernel32()
        handle = _open_for_delete(kernel32, path)
        try:
            if _handle_identity(kernel32, handle) != expected:
                raise _Changed()
            original = _clear_readonly(kernel32, handle)
            if _set_disposition(kernel32, handle):
                return
            error = ctypes.get_last_error()
            if original is not None:
                _set_attributes(kernel32, handle, original)
            raise PermissionError(f"winerror-{error}")
        finally:
            kernel32.CloseHandle(handle)

else:

    def _delete_by_handle(path: str, expected: Identity) -> None:
        raise OSError("handle delete is Windows only")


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
    if stat.S_ISLNK(info.st_mode) or is_reparse(info):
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

    def open_path(self, path: str) -> int:
        return os.open(path, _DIR_FLAGS)

    def ref_identity(self, ref: int) -> Identity:
        return identity_of(os.fstat(ref))

    def lstat(self, parent: int, name: str) -> os.stat_result:
        return os.lstat(name, dir_fd=parent)

    def identity(self, parent: int, name: str) -> Identity:
        return identity_of(os.lstat(name, dir_fd=parent))

    def listdir(self, ref: int) -> list[str]:
        return os.listdir(ref)

    def delete(self, parent: int, name: str, expected: Identity, is_dir: bool) -> None:
        if self.identity(parent, name) != expected:
            raise _Changed()
        if is_dir:
            os.rmdir(name, dir_fd=parent)
        else:
            os.unlink(name, dir_fd=parent)

    def rename(self, src: int, src_name: str, dst: int, dst_name: str) -> None:
        os.rename(src_name, dst_name, src_dir_fd=src, dst_dir_fd=dst)

    def isolation(self, quarantine: int, prefix: str = "iso") -> tuple[int, str, Identity]:
        name = f"{prefix}-{uuid.uuid4().hex}"
        os.mkdir(name, 0o700, dir_fd=quarantine)
        expected = identity_of(os.lstat(name, dir_fd=quarantine))
        ref = self.open_dir(quarantine, name)
        if self.ref_identity(ref) != expected:
            os.close(ref)
            raise _Changed()
        return ref, name, expected

    def remove_isolated(self, isolation: int, name: str, expected: Identity, is_dir: bool) -> int:
        info = os.lstat(name, dir_fd=isolation)
        if identity_of(info) != expected or _is_dir(info) != is_dir:
            raise _Changed()
        if is_dir:
            try:
                os.rmdir(name, dir_fd=isolation)
            except OSError as error:
                raise _Changed() from error
            return 0
        os.unlink(name, dir_fd=isolation)
        return allocated_bytes(info)

    def close(self, ref: int) -> None:
        os.close(ref)


class _PathTree:
    def open_dir(self, parent: str, name: str) -> str:
        return os.path.join(parent, name)

    def open_path(self, path: str) -> str:
        return path

    def ref_identity(self, ref: str) -> Identity:
        info = os.lstat(ref)
        if not _is_dir(info):
            raise _Changed()
        return path_identity(ref)

    def lstat(self, parent: str, name: str) -> os.stat_result:
        return os.lstat(os.path.join(parent, name))

    def identity(self, parent: str, name: str) -> Identity:
        return path_identity(os.path.join(parent, name))

    def listdir(self, ref: str) -> list[str]:
        return os.listdir(ref)

    def delete(self, parent: str, name: str, expected: Identity, is_dir: bool) -> None:
        path = os.path.join(parent, name)
        if sys.platform == "win32":
            _delete_by_handle(path, expected)
            return
        if self.identity(parent, name) != expected:
            raise _Changed()
        if is_dir:
            os.rmdir(path)
        else:
            os.unlink(path)

    def rename(self, src: str, src_name: str, dst: str, dst_name: str) -> None:
        os.rename(os.path.join(src, src_name), os.path.join(dst, dst_name))

    def isolation(self, quarantine: str, prefix: str = "iso") -> tuple[str, str, Identity]:
        name = f"{prefix}-{uuid.uuid4().hex}"
        path = os.path.join(quarantine, name)
        os.mkdir(path, 0o700)
        return path, name, self.ref_identity(path)

    def close(self, ref: str) -> None:
        return None


def allocated_bytes(info: os.stat_result) -> int:
    blocks = getattr(info, "st_blocks", None)
    return info.st_size if blocks is None else blocks * BLOCK_BYTES


def _is_dir(info: os.stat_result) -> bool:
    return real_dir(info)


def _entry(tree, parent, name: str, manifest: frozenset[Identity], device: int):
    info = tree.lstat(parent, name)
    if info.st_dev != device:
        raise _Changed("mount-boundary")
    identity = tree.identity(parent, name)
    if identity not in manifest:
        raise _Changed()
    return info, identity


def _verify(tree, parent, name: str, manifest: frozenset[Identity], device: int) -> int:
    info, identity = _entry(tree, parent, name, manifest, device)
    count = 1
    if _is_dir(info):
        ref = tree.open_dir(parent, name)
        try:
            if tree.ref_identity(ref) != identity:
                raise _Changed()
            for child in tree.listdir(ref):
                count += _verify(tree, ref, child, manifest, device)
        finally:
            tree.close(ref)
    return count


def _isolated_remove(
    tree: _FdTree, parent: int, name: str, manifest: frozenset[Identity], device: int, iso: int
) -> int:
    info, identity = _entry(tree, parent, name, manifest, device)
    freed = 0
    if _is_dir(info):
        ref = tree.open_dir(parent, name)
        try:
            if tree.ref_identity(ref) != identity:
                raise _Changed()
            for child in tree.listdir(ref):
                freed += _isolated_remove(tree, ref, child, manifest, device, iso)
        finally:
            tree.close(ref)
    isolated = uuid.uuid4().hex
    tree.rename(parent, name, iso, isolated)
    return freed + tree.remove_isolated(iso, isolated, identity, _is_dir(info))


def _remove(tree, parent, name: str, manifest: frozenset[Identity], device: int) -> int:
    if isinstance(tree, _FdTree):
        iso, iso_name, iso_identity = tree.isolation(parent)
        try:
            freed = _isolated_remove(tree, parent, name, manifest, device, iso)
        finally:
            tree.close(iso)
        with contextlib.suppress(_Changed):
            tree.delete(parent, iso_name, iso_identity, True)
        return freed
    info, identity = _entry(tree, parent, name, manifest, device)
    freed = 0 if _is_dir(info) else allocated_bytes(info)
    if _is_dir(info):
        ref = tree.open_dir(parent, name)
        try:
            if tree.ref_identity(ref) != identity:
                raise _Changed()
            for child in tree.listdir(ref):
                freed += _remove(tree, ref, child, manifest, device)
        finally:
            tree.close(ref)
    tree.delete(parent, name, identity, _is_dir(info))
    return freed


def _open_quarantine(tree, real_root: str, device: int):
    directory = os.path.join(real_root, QUARANTINE_DIR)
    try:
        os.mkdir(directory, QUARANTINE_MODE)
    except FileExistsError:
        pass
    info = os.lstat(directory)
    if not _is_dir(info) or info.st_dev != device:
        raise _Changed("quarantine-unusable")
    if hasattr(os, "getuid") and (
        info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != QUARANTINE_MODE
    ):
        raise _Changed("quarantine-unusable")
    expected = path_identity(directory)
    ref = tree.open_path(directory)
    try:
        if tree.ref_identity(ref) != expected:
            raise _Changed("quarantine-unusable")
    except BaseException:
        tree.close(ref)
        raise
    return ref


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
    parent = quarantine = holder = None
    try:
        parent = tree.open_path(str(candidate.path.parent))
        if tree.ref_identity(parent) != candidate.parent_identity:
            return _kept(target, "identity", CHANGED)
        if tree.identity(parent, name) != candidate.identity:
            return _kept(target, "identity", CHANGED)
        quarantine = _open_quarantine(tree, real_root, contained.device)
        holder, hname, held = tree.isolation(quarantine, HOLDER_PREFIX)
        if tree.ref_identity(holder) != held:
            raise _Changed()
        try:
            tree.rename(parent, name, holder, qname)
        except PermissionError:
            _drop_holder(tree, quarantine, hname, held)
            return _kept(target, "quarantine", "rename-denied")
        if tree.ref_identity(holder) != held:
            raise _Changed()
        moved = Path(real_root) / QUARANTINE_DIR / hname / qname
        if tree.identity(holder, qname) != candidate.identity:
            return Outcome(str(moved), refused("identity", CHANGED), "kept")
        proof = reprove(moved)
        if not proof.proved:
            _restore(tree, holder, qname, parent, name)
            _drop_holder(tree, quarantine, hname, held)
            return Outcome(target, proof, "kept")
        if tree.identity(holder, qname) != candidate.identity:
            return Outcome(str(moved), refused("identity", CHANGED), "kept")
        inodes = _verify(tree, holder, qname, candidate.manifest, contained.device)
        freed = _remove(tree, holder, qname, candidate.manifest, contained.device)
        _drop_holder(tree, quarantine, hname, held)
    except _Changed as change:
        return _kept(target, "identity", change.reason)
    except FileNotFoundError:
        return _kept(target, "identity", "vanished")
    except RecursionError:
        return _kept(target, "remove", "too-deep")
    except SharingViolation:
        return _kept(target, "remove", "sharing-violation")
    except OSError as error:
        reason = f"os-{getattr(error, 'winerror', None) or error.errno}"
        return Outcome(target, ProofResult(Verdict.ERROR, "remove", reason), "error")
    finally:
        for ref in (parent, holder, quarantine):
            if ref is not None:
                tree.close(ref)
    return Outcome(target, proof, "removed", inodes, freed)


def _drop_holder(tree, quarantine, hname: str, held: Identity) -> None:
    try:
        tree.delete(quarantine, hname, held, True)
    except (_Changed, OSError):
        return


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

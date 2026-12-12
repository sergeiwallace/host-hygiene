"""The only module that removes files: identity-bound quarantine, re-proof, removal and veto."""

from __future__ import annotations

import contextlib
import ctypes
import errno
import os
import stat
import sys
import time
import uuid
from collections.abc import Callable, Sequence
from ctypes import wintypes
from dataclasses import dataclass, replace
from pathlib import Path
from typing import NoReturn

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
CHANGED = "changed-after-proof"
HOLDER_MOVED = "holder-moved"
HOLDER_UNVERIFIED = "holder-unverified"
RENAME_DENIED = "rename-denied"
RENAME_FAILED = "rename-failed"
_FILE_RENAME_INFORMATION = 10
_ALREADY_EXISTS = (80, 183)
_ACCESS_DENIED = (5,)
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


class _MoveRefused(Exception):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason, detail)
        self.reason = reason
        self.detail = detail


class _HolderUnverified(_MoveRefused):
    def __init__(self, detail: str = "") -> None:
        super().__init__(HOLDER_UNVERIFIED, detail)


class _IoStatusBlock(ctypes.Structure):
    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]


def _rename_info(root, name: str) -> ctypes.Structure:
    class _RenameInfo(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("RootDirectory", wintypes.HANDLE),
            ("FileNameLength", wintypes.DWORD),
            ("FileName", wintypes.WCHAR * (len(name) + 1)),
        ]

    return _RenameInfo(0, root, len(name) * ctypes.sizeof(wintypes.WCHAR), name)


def _rename_by_handle(ntdll, source, root, name: str) -> None:
    info = _rename_info(root, name)
    status = ntdll.NtSetInformationFile(
        source,
        ctypes.byref(_IoStatusBlock()),
        ctypes.byref(info),
        ctypes.sizeof(info),
        _FILE_RENAME_INFORMATION,
    )
    if status >= 0:
        return
    code = ntdll.RtlNtStatusToDosError(status)
    detail = f"NtSetInformationFile:winerror-{code}:ntstatus-0x{status & 0xFFFFFFFF:08x}"
    if code in _ALREADY_EXISTS:
        raise FileExistsError(errno.EEXIST, detail)
    if code in _ACCESS_DENIED:
        raise _MoveRefused(RENAME_DENIED, detail)
    raise _MoveRefused(RENAME_FAILED, detail)


def _missing(name: str, dir_fd: int | None = None) -> bool:
    try:
        os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _raise_refusal(error: OSError, call: str, src_name: str, src_dir: int | None) -> NoReturn:
    detail = f"{call}:errno-{error.errno}"
    if isinstance(error, FileNotFoundError):
        if _missing(src_name, src_dir):
            raise error
        raise _HolderUnverified(detail) from error
    if isinstance(error, PermissionError):
        raise _MoveRefused(RENAME_DENIED, detail) from error
    raise _MoveRefused(RENAME_FAILED, detail) from error


def _rename_posix(src_dir: int | None, src_name: str, dst_dir: int, dst_name: str) -> None:
    try:
        os.rename(src_name, dst_name, src_dir_fd=src_dir, dst_dir_fd=dst_dir)
    except OSError as error:
        _raise_refusal(error, "rename", src_name, src_dir)


def _rename_exclusive(src_dir: int | None, src_name: str, dst_dir: int, dst_name: str) -> None:
    if sys.platform == "darwin":
        call, flag, cwd = "renameatx_np", 0x4, -2
    else:
        call, flag, cwd = "renameat2", 0x1, -100
    function = getattr(ctypes.CDLL(None, use_errno=True), call, None)
    if function is None:
        raise _MoveRefused(RENAME_FAILED, f"{call}:unavailable")
    function.argtypes = [ctypes.c_int, ctypes.c_char_p] * 2 + [ctypes.c_uint]
    function.restype = ctypes.c_int
    source = cwd if src_dir is None else src_dir
    if function(source, os.fsencode(src_name), dst_dir, os.fsencode(dst_name), flag) == 0:
        return
    code = ctypes.get_errno()
    if code == errno.EEXIST:
        raise FileExistsError(code, f"{call}:errno-{code}")
    _raise_refusal(OSError(code, os.strerror(code)), call, src_name, src_dir)


if sys.platform == "win32":
    from host_hygiene.proof import (
        _INVALID_HANDLE,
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
    _ATTRIBUTE_DIRECTORY = 0x10
    _ATTRIBUTE_NORMAL = 0x80
    _ATTRIBUTE_REPARSE = 0x400
    _PIN_ACCESS = 0x0020 | _FILE_READ_ATTRIBUTES
    _SHARE_NO_DELETE = 0x1 | 0x2
    _OPEN_EXISTING = 3
    _PIN_FLAGS = 0x00200000 | 0x02000000
    _PATH_PREFIXES = (("\\\\?\\UNC\\", "\\\\"), ("\\\\?\\", ""))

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

    def _win_detail(call: str) -> str:
        return f"{call}:winerror-{ctypes.get_last_error()}"

    def _ntdll():
        library = ctypes.WinDLL("ntdll")
        library.NtSetInformationFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.c_int,
        ]
        library.NtSetInformationFile.restype = wintypes.LONG
        library.RtlNtStatusToDosError.argtypes = [wintypes.LONG]
        library.RtlNtStatusToDosError.restype = wintypes.ULONG
        return library

    def _open_pin(path: str):
        kernel32 = _file_kernel32()
        handle = kernel32.CreateFileW(
            path, _PIN_ACCESS, _SHARE_NO_DELETE, None, _OPEN_EXISTING, _PIN_FLAGS, None
        )
        if handle in (None, _INVALID_HANDLE):
            raise _HolderUnverified(_win_detail("CreateFileW"))
        return handle

    def _pin_identity(pin) -> Identity:
        kernel32 = _file_kernel32()
        info = _ByHandleFileInformation()
        if not kernel32.GetFileInformationByHandle(pin, ctypes.byref(info)):
            raise _HolderUnverified(_win_detail("GetFileInformationByHandle"))
        attributes = info.dwFileAttributes
        if attributes & _ATTRIBUTE_REPARSE or not attributes & _ATTRIBUTE_DIRECTORY:
            raise _HolderUnverified(f"attributes-0x{attributes:x}")
        return (info.dwVolumeSerialNumber, (info.nFileIndexHigh << 32) | info.nFileIndexLow)

    def _rename_into(
        src_path: str, expected: Identity, pin, name: str, exclusive: bool = False
    ) -> None:
        kernel32 = _file_kernel32()
        try:
            source = _open_for_delete(kernel32, src_path)
        except FileNotFoundError:
            raise
        except PermissionError as error:
            raise _MoveRefused(RENAME_DENIED, f"CreateFileW:{error.strerror}") from error
        try:
            try:
                found = _handle_identity(kernel32, source)
            except PermissionError as error:
                detail = f"GetFileInformationByHandle:{error.strerror}"
                raise _MoveRefused(RENAME_DENIED, detail) from error
            if found != expected:
                raise _Changed()
            _rename_by_handle(_ntdll(), source, pin, name)
        finally:
            kernel32.CloseHandle(source)

    def _pin_path(pin) -> str:
        kernel32 = _file_kernel32()
        final_path = kernel32.GetFinalPathNameByHandleW
        final_path.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
        final_path.restype = wintypes.DWORD
        buffer = ctypes.create_unicode_buffer(32768)
        if not final_path(pin, buffer, len(buffer), 0):
            raise ctypes.WinError(ctypes.get_last_error())
        path = buffer.value
        for prefix, replacement in _PATH_PREFIXES:
            if path.startswith(prefix):
                return replacement + path[len(prefix) :]
        return path

    def _close_pin(pin) -> None:
        _file_kernel32().CloseHandle(pin)

else:

    def _delete_by_handle(path: str, expected: Identity) -> None:
        raise OSError("handle delete is Windows only")

    def _open_pin(path: str) -> int:
        try:
            return os.open(path, _DIR_FLAGS)
        except OSError as error:
            raise _HolderUnverified(f"open:errno-{error.errno}") from error

    def _pin_identity(pin: int) -> Identity:
        info = os.fstat(pin)
        if not _is_dir(info):
            raise _HolderUnverified("not-a-directory")
        return identity_of(info)

    def _rename_into(
        src_path: str, expected: Identity, pin: int, name: str, exclusive: bool = False
    ) -> None:
        if os.rename not in os.supports_dir_fd:
            raise _HolderUnverified("rename-dir-fd-unsupported")
        if path_identity(src_path) != expected:
            raise _Changed()
        if exclusive:
            _rename_exclusive(None, src_path, pin, name)
        else:
            _rename_posix(None, src_path, pin, name)

    def _pin_path(pin: int) -> str:
        return _fd_path(pin)

    def _close_pin(pin: int) -> None:
        os.close(pin)


def _fd_path(fd: int) -> str:
    if sys.platform.startswith("linux"):
        return os.readlink(f"/proc/self/fd/{fd}")
    import fcntl

    if hasattr(fcntl, "F_GETPATH"):
        return os.fsdecode(fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).rstrip(b"\0"))
    raise OSError(errno.ENOTSUP, "no-fd-path")


def _location_detail(error: OSError) -> str:
    winerror = getattr(error, "winerror", None)
    return f"winerror-{winerror}" if winerror else f"errno-{error.errno}"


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
    identity: Identity | None = None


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
        root_identity = path_identity(real_root)
    except FileNotFoundError:
        return Containment(False, "vanished")
    except OSError as error:
        return Containment(False, f"lstat-{error.errno}")
    if stat.S_ISLNK(info.st_mode) or is_reparse(info):
        if not _within(os.path.realpath(lexical), real_root):
            return Containment(False, "symlink-out-of-root")
        return Containment(True, "", root_info.st_dev, root_identity)
    if info.st_dev != root_info.st_dev or os.path.ismount(lexical):
        return Containment(False, "mount-boundary")
    return Containment(True, "", root_info.st_dev, root_identity)


class _Changed(Exception):
    def __init__(self, reason: str = CHANGED) -> None:
        super().__init__(reason)
        self.reason = reason


class _FdTree:
    def open_dir(self, parent: int, name: str) -> int:
        return os.open(name, _DIR_FLAGS, dir_fd=parent)

    def mkdir(self, parent: int, name: str, mode: int) -> None:
        os.mkdir(name, mode, dir_fd=parent)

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

    def pin(self, ref: int, expected: Identity) -> int:
        if self.ref_identity(ref) != expected:
            raise _HolderUnverified("identity-mismatch")
        return ref

    def move_into(
        self, src: int, src_name: str, expected: Identity, pin: int, name: str, exclusive=False
    ) -> None:
        if self.identity(src, src_name) != expected:
            raise _Changed()
        if exclusive:
            _rename_exclusive(src, src_name, pin, name)
        else:
            _rename_posix(src, src_name, pin, name)

    def pin_path(self, pin: int) -> str:
        return _fd_path(pin)

    def unpin(self, pin: int) -> None:
        return None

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

    def mkdir(self, parent: str, name: str, mode: int) -> None:
        os.mkdir(os.path.join(parent, name), mode)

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

    def pin(self, ref: str, expected: Identity):
        pin = _open_pin(ref)
        try:
            if _pin_identity(pin) != expected:
                raise _HolderUnverified("identity-mismatch")
        except BaseException:
            _close_pin(pin)
            raise
        return pin

    def move_into(
        self, src: str, src_name: str, expected: Identity, pin, name: str, exclusive=False
    ) -> None:
        _rename_into(os.path.join(src, src_name), expected, pin, name, exclusive=exclusive)

    def pin_path(self, pin) -> str:
        return _pin_path(pin)

    def unpin(self, pin) -> None:
        _close_pin(pin)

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


def _grant(fd: int, identity: Identity, device: int, bits: int) -> int | None:
    if sys.platform == "win32":
        return None
    try:
        info = os.fstat(fd)
    except OSError:
        return None
    if (
        not stat.S_ISDIR(info.st_mode)
        or identity_of(info) != identity
        or info.st_dev != device
        or info.st_uid != os.geteuid()
    ):
        return None
    mode = stat.S_IMODE(info.st_mode)
    if mode | bits == mode:
        return None
    try:
        os.fchmod(fd, mode | bits)
    except OSError:
        return None
    return mode


@dataclass
class _RootGrant:
    fd: int | None = None
    mode: int | None = None

    def take(self, tree, parent, name: str, identity: Identity, device: int) -> None:
        if not isinstance(tree, _FdTree):
            return
        try:
            self.fd = os.open(name, _DIR_FLAGS, dir_fd=parent)
        except OSError:
            return
        self.mode = _grant(self.fd, identity, device, stat.S_IWUSR)

    def restore(self) -> None:
        if self.fd is not None and self.mode is not None:
            with contextlib.suppress(OSError):
                os.fchmod(self.fd, self.mode)
        self.mode = None

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
        self.fd = None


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
            _grant(ref, identity, device, stat.S_IRWXU)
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


def _open_quarantine(tree, root, device: int):
    with contextlib.suppress(FileExistsError):
        tree.mkdir(root, QUARANTINE_DIR, QUARANTINE_MODE)
    info = tree.lstat(root, QUARANTINE_DIR)
    if not _is_dir(info) or info.st_dev != device:
        raise _Changed("quarantine-unusable")
    if hasattr(os, "getuid") and (
        info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != QUARANTINE_MODE
    ):
        raise _Changed("quarantine-unusable")
    expected = tree.identity(root, QUARANTINE_DIR)
    ref = tree.open_dir(root, QUARANTINE_DIR)
    try:
        if tree.ref_identity(ref) != expected:
            raise _Changed("quarantine-unusable")
    except BaseException:
        tree.close(ref)
        raise
    return ref, expected


def _kept(target: str, stage: str, reason: str, detail: str = "", moved_to=None) -> Outcome:
    proof = replace(refused(stage, reason), detail=detail)
    return Outcome(target, proof, "kept", moved_to=moved_to)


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
    parent = root = quarantine = holder = None
    grant = _RootGrant()
    removing = False
    try:
        parent = tree.open_path(str(candidate.path.parent))
        if tree.ref_identity(parent) != candidate.parent_identity:
            return _kept(target, "identity", CHANGED)
        if tree.identity(parent, name) != candidate.identity:
            return _kept(target, "identity", CHANGED)
        root = tree.open_path(real_root)
        if tree.ref_identity(root) != contained.identity:
            return _kept(target, "identity", CHANGED)
        quarantine, quarantined = _open_quarantine(tree, root, contained.device)
        holder, hname, held = tree.isolation(quarantine, HOLDER_PREFIX)
        chain = ((root, QUARANTINE_DIR, quarantined), (quarantine, hname, held))
        back = _Back(tree, holder, qname, parent, candidate, name, target)
        try:
            kept = _move_to_holder(back, held, chain, grant, contained.device)
        except _MoveRefused as refusal:
            _drop_holder(tree, quarantine, hname, held)
            return _kept(target, "quarantine", refusal.reason, refusal.detail)
        except PermissionError as error:
            _drop_holder(tree, quarantine, hname, held)
            return _kept(target, "quarantine", RENAME_DENIED, _location_detail(error))
        except (_Changed, FileNotFoundError):
            _drop_holder(tree, quarantine, hname, held)
            raise
        if kept is not None:
            return kept
        moved = Path(real_root) / QUARANTINE_DIR / hname / qname
        if tree.identity(holder, qname) != candidate.identity:
            return Outcome(str(moved), refused("identity", CHANGED), "kept")
        proof = _reprove_held(tree, holder, qname, candidate, moved, reprove)
        if not proof.proved:
            try:
                _restore(tree, holder, qname, parent, candidate, name)
            except _MoveRefused as refusal:
                location = _held_location(tree, holder, held, qname)
                return _kept(target, "quarantine", refusal.reason, refusal.detail, location)
            except _Changed as change:
                location = _held_location(tree, holder, held, qname)
                return _kept(target, "identity", change.reason, moved_to=location)
            _drop_holder(tree, quarantine, hname, held)
            return Outcome(target, proof, "kept")
        if tree.identity(holder, qname) != candidate.identity:
            return Outcome(str(moved), refused("identity", CHANGED), "kept")
        if not _holder_intact(tree, chain):
            return back.run(lambda: _held_location(tree, holder, held, qname))
        inodes = _verify(tree, holder, qname, candidate.manifest, contained.device)
        removing = True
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
        if not removing:
            grant.restore()
        grant.close()
        for ref in (parent, holder, quarantine, root):
            if ref is not None:
                tree.close(ref)
    return Outcome(target, proof, "removed", inodes, freed)


def _holder_intact(tree, chain) -> bool:
    try:
        for parent, name, expected in chain:
            if not _is_dir(tree.lstat(parent, name)) or tree.identity(parent, name) != expected:
                return False
    except (_Changed, OSError):
        return False
    return True


def _pinned_location(tree, pin, qname: str) -> str:
    try:
        return os.path.join(tree.pin_path(pin), qname)
    except OSError as error:
        return f"unresolved:{_location_detail(error)}"


def _held_location(tree, holder, held: Identity, qname: str) -> str:
    try:
        pin = tree.pin(holder, held)
    except _MoveRefused as refusal:
        return f"unresolved:{refusal.reason}"
    try:
        return _pinned_location(tree, pin, qname)
    finally:
        tree.unpin(pin)


def _held_path(tree, holder, qname: str, moved: Path) -> Path:
    if not isinstance(tree, _FdTree):
        return moved
    if sys.platform.startswith("linux"):
        return Path(f"/proc/self/fd/{holder}", qname)
    return Path(_fd_path(holder), qname)


def _reprove_held(tree, holder, qname: str, candidate: Candidate, moved: Path, reprove):
    try:
        where = _held_path(tree, holder, qname, moved)
        if path_identity(where) != candidate.identity:
            return refused("identity", CHANGED)
    except OSError as error:
        return replace(refused("quarantine", HOLDER_UNVERIFIED), detail=_location_detail(error))
    return reprove(where)


@dataclass(frozen=True)
class _Back:
    tree: object
    holder: object
    qname: str
    parent: object
    candidate: Candidate
    name: str
    target: str

    def run(self, locate: Callable[[], str]) -> Outcome:
        try:
            _restore(self.tree, self.holder, self.qname, self.parent, self.candidate, self.name)
        except (_MoveRefused, _Changed, OSError) as error:
            detail = getattr(error, "reason", None) or _location_detail(error)
            return _kept(self.target, "identity", HOLDER_MOVED, detail, locate())
        return _kept(self.target, "identity", HOLDER_MOVED)


def _move_to_holder(
    back: _Back, held: Identity, chain, grant: _RootGrant, device: int
) -> Outcome | None:
    tree = back.tree
    pin = tree.pin(back.holder, held)
    try:
        grant.take(tree, back.parent, back.name, back.candidate.identity, device)
        tree.move_into(back.parent, back.name, back.candidate.identity, pin, back.qname)
        if _holder_intact(tree, chain):
            return None
        return back.run(lambda: _pinned_location(tree, pin, back.qname))
    finally:
        tree.unpin(pin)


def _drop_holder(tree, quarantine, hname: str, held: Identity) -> None:
    try:
        tree.delete(quarantine, hname, held, True)
    except (_Changed, OSError):
        return


def _restore(tree, holder, qname: str, parent, candidate: Candidate, name: str) -> None:
    try:
        tree.lstat(parent, name)
    except FileNotFoundError:
        pin = tree.pin(parent, candidate.parent_identity)
        try:
            tree.move_into(holder, qname, candidate.identity, pin, name, exclusive=True)
        except FileExistsError:
            raise _Changed("restore-target-exists") from None
        finally:
            tree.unpin(pin)
        return
    raise _Changed("restore-target-exists")


@dataclass(frozen=True)
class VetoVerdict:
    """One veto call's answer: the paths it printed, or a whole batch it never judged."""

    kept: frozenset[str] = frozenset()
    unjudged: frozenset[str] = frozenset()
    reason: str = ""

    def refusal(self, path: str) -> ProofResult | None:
        if path in self.unjudged:
            return replace(refused("veto", "unjudged"), detail=self.reason)
        if path in self.kept:
            return refused("veto", "kept-by-veto")
        return None


def veto(
    paths: Sequence[str],
    argv: Sequence[str],
    *,
    timeout: float,
    deadline: float | None = None,
) -> VetoVerdict:
    """Ask *argv* once about *paths*, one per stdin line. An exit 0 keeps exactly the printed
    paths; a call that cannot start, runs past *timeout* or exits non-zero judges none of them.
    """
    if not argv or not paths:
        return VetoVerdict()
    batch = list(paths)
    budget = process.bounded_timeout(timeout, deadline)
    if budget is None:
        return VetoVerdict(unjudged=frozenset(batch), reason="not-started")
    stdin_text = "\n".join(batch) + "\n"
    result = process.run_command(argv, timeout=budget[0], stdin_text=stdin_text)
    if result.returncode != 0:
        reason = result.reason or f"exit-{result.returncode}"
        return VetoVerdict(unjudged=frozenset(batch), reason=reason)
    printed = {line.strip() for line in result.stdout.splitlines() if line.strip()}
    return VetoVerdict(kept=frozenset(path for path in batch if path in printed))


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

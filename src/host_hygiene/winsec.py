"""Windows file trust: owned by SYSTEM, Administrators or TrustedInstaller; not user-writable."""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

TRUSTED_INSTALLER_SID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
_READ_CONTROL = 0x00020000
_SHARE_ALL = 0x1 | 0x2 | 0x4
_OPEN_EXISTING = 3
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_SE_FILE_OBJECT = 1
_OWNER_GROUP_DACL = 0x1 | 0x2 | 0x4
_WIN_LOCAL_SYSTEM_SID = 22
_WIN_BUILTIN_ADMINISTRATORS_SID = 26
_TOKEN_QUERY = 0x0008
_TOKEN_DUPLICATE = 0x0002
_SECURITY_IMPERSONATION = 2
_FILE_GENERIC_READ = 0x00120089
_FILE_GENERIC_WRITE = 0x00120116
_FILE_GENERIC_EXECUTE = 0x001200A0
_FILE_ALL_ACCESS = 0x001F01FF
_WRITE_RIGHTS = 0x0002 | 0x0004 | 0x0010 | 0x0100 | 0x00010000 | 0x00040000 | 0x00080000
_PRIVILEGE_BUFFER = 1024
_INVALID_HANDLE = ctypes.c_void_p(-1).value


class _GenericMapping(ctypes.Structure):
    _fields_ = [
        ("GenericRead", wintypes.DWORD),
        ("GenericWrite", wintypes.DWORD),
        ("GenericExecute", wintypes.DWORD),
        ("GenericAll", wintypes.DWORD),
    ]


def _libraries():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    pointer = ctypes.POINTER(ctypes.c_void_p)
    advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.DWORD,
        pointer,
        pointer,
        pointer,
        pointer,
        pointer,
    ]
    advapi32.GetSecurityInfo.restype = wintypes.DWORD
    advapi32.IsWellKnownSid.argtypes = [ctypes.c_void_p, ctypes.c_int]
    advapi32.IsWellKnownSid.restype = wintypes.BOOL
    advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, pointer]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    advapi32.EqualSid.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.DuplicateToken.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.DuplicateToken.restype = wintypes.BOOL
    advapi32.MapGenericMask.argtypes = [
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(_GenericMapping),
    ]
    advapi32.MapGenericMask.restype = None
    advapi32.AccessCheck.argtypes = [
        ctypes.c_void_p,
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(_GenericMapping),
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.BOOL),
    ]
    advapi32.AccessCheck.restype = wintypes.BOOL
    return kernel32, advapi32


def normal(path: str) -> str:
    if path.startswith("\\\\?\\UNC\\"):
        path = "\\\\" + path[len("\\\\?\\UNC\\") :]
    elif path.startswith("\\\\?\\"):
        path = path[len("\\\\?\\") :]
    return os.path.normcase(os.path.normpath(path))


def _final_path(kernel32, handle) -> str | None:
    size = 1024
    while True:
        buffer = ctypes.create_unicode_buffer(size)
        length = kernel32.GetFinalPathNameByHandleW(handle, buffer, size, 0)
        if length == 0:
            return None
        if length < size:
            return buffer.value
        size = length + 1


def _trusted_owner(kernel32, advapi32, owner: ctypes.c_void_p) -> bool:
    for known in (_WIN_LOCAL_SYSTEM_SID, _WIN_BUILTIN_ADMINISTRATORS_SID):
        if advapi32.IsWellKnownSid(owner, known):
            return True
    installer = ctypes.c_void_p()
    if not advapi32.ConvertStringSidToSidW(TRUSTED_INSTALLER_SID, ctypes.byref(installer)):
        return False
    try:
        return bool(advapi32.EqualSid(owner, installer))
    finally:
        kernel32.LocalFree(installer)


def _user_can_write(kernel32, advapi32, descriptor: ctypes.c_void_p) -> bool | None:
    token = wintypes.HANDLE()
    access = _TOKEN_QUERY | _TOKEN_DUPLICATE
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), access, ctypes.byref(token)):
        return None
    try:
        impersonation = wintypes.HANDLE()
        if not advapi32.DuplicateToken(token, _SECURITY_IMPERSONATION, ctypes.byref(impersonation)):
            return None
        try:
            mapping = _GenericMapping(
                _FILE_GENERIC_READ, _FILE_GENERIC_WRITE, _FILE_GENERIC_EXECUTE, _FILE_ALL_ACCESS
            )
            desired = wintypes.DWORD(_FILE_GENERIC_WRITE)
            advapi32.MapGenericMask(ctypes.byref(desired), ctypes.byref(mapping))
            privileges = ctypes.create_string_buffer(_PRIVILEGE_BUFFER)
            length = wintypes.DWORD(_PRIVILEGE_BUFFER)
            granted = wintypes.DWORD()
            status = wintypes.BOOL()
            for wanted in (desired.value, *_single_rights()):
                if not advapi32.AccessCheck(
                    descriptor,
                    impersonation,
                    wanted,
                    ctypes.byref(mapping),
                    privileges,
                    ctypes.byref(length),
                    ctypes.byref(granted),
                    ctypes.byref(status),
                ):
                    return None
                if status.value:
                    return True
            return False
        finally:
            kernel32.CloseHandle(impersonation)
    finally:
        kernel32.CloseHandle(token)


def _single_rights() -> tuple[int, ...]:
    return tuple(bit for bit in (1 << shift for shift in range(32)) if _WRITE_RIGHTS & bit)


def trusted_exe(path: str) -> bool:
    try:
        kernel32, advapi32 = _libraries()
    except (OSError, AttributeError):
        return False
    handle = kernel32.CreateFileW(
        path, _READ_CONTROL, _SHARE_ALL, None, _OPEN_EXISTING, _FILE_FLAG_OPEN_REPARSE_POINT, None
    )
    if handle in (None, _INVALID_HANDLE):
        return False
    try:
        final = _final_path(kernel32, handle)
        if final is None or normal(final) != normal(path):
            return False
        owner, group, dacl = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        result = advapi32.GetSecurityInfo(
            handle,
            _SE_FILE_OBJECT,
            _OWNER_GROUP_DACL,
            ctypes.byref(owner),
            ctypes.byref(group),
            ctypes.byref(dacl),
            None,
            ctypes.byref(descriptor),
        )
        if result != 0:
            return False
        try:
            if not owner.value or not _trusted_owner(kernel32, advapi32, owner):
                return False
            return _user_can_write(kernel32, advapi32, descriptor) is False
        finally:
            kernel32.LocalFree(descriptor)
    finally:
        kernel32.CloseHandle(handle)

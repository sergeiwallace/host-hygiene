"""The only module that signals a process: one proved pid through a race-free handle."""

from __future__ import annotations

import json
import os
import select
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from host_hygiene import owner
from host_hygiene._trace import mark
from host_hygiene.proof import Outcome, ProofResult, refused

KILL_WAIT_SECONDS = 5.0
BROKER_TIMEOUT_SECONDS = 60.0
STDERR_EXCERPT_BYTES = 400
WINDOWS_TOKEN_TOLERANCE_US = 2


@dataclass(frozen=True)
class ProcessCandidate:
    pid: int
    start_token: int
    root: Path
    klass: str
    owner_record: dict[str, Any] | None = None
    fence: dict[str, Any] | None = None


def signal_route(platform: str | None = None) -> str:
    platform = sys.platform if platform is None else platform
    if platform.startswith("linux") and hasattr(os, "pidfd_open"):
        return "pidfd"
    if platform == "win32":
        return "handle"
    return "broker"


def _pidfd_exited(descriptor: int, seconds: float) -> bool:
    poller = select.poll()
    poller.register(descriptor, select.POLLIN)
    return bool(poller.poll(max(0, int(seconds * 1000))))


def _terminate_pidfd(
    candidate: ProcessCandidate, reprove: Callable[[], ProofResult], term_seconds: float
) -> Outcome:
    target = f"pid:{candidate.pid}"
    try:
        descriptor = os.pidfd_open(candidate.pid)
    except ProcessLookupError:
        return Outcome(target, refused("process", "gone"), "kept")
    except OSError as error:
        return Outcome(target, refused("signal", f"pidfd-open-{error.errno}"), "kept")
    try:
        found = owner.probe(candidate.pid)
        if found.state is not owner.Liveness.ALIVE or found.start_token != candidate.start_token:
            return Outcome(target, refused("process", "token-changed"), "kept")
        proof = reprove()
        if not proof.proved:
            return Outcome(target, proof, "kept")
        signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        if _pidfd_exited(descriptor, term_seconds):
            return Outcome(target, proof, "terminated")
        again = reprove()
        if not again.proved:
            return Outcome(target, again, "kept")
        signal.pidfd_send_signal(descriptor, signal.SIGKILL)
        if _pidfd_exited(descriptor, KILL_WAIT_SECONDS):
            return Outcome(target, again, "killed")
        return Outcome(target, refused("signal", "still-running-after-kill"), "kept")
    except ProcessLookupError:
        return Outcome(target, refused("process", "exited-before-signal"), "kept")
    except OSError as error:
        return Outcome(target, refused("signal", f"pidfd-{error.errno}"), "kept")
    finally:
        os.close(descriptor)


def broker_request(candidate: ProcessCandidate) -> dict[str, Any]:
    return {
        "pid": candidate.pid,
        "start_token": candidate.start_token,
        "owner": candidate.owner_record,
    }


def _root_unchanged(candidate: ProcessCandidate) -> bool:
    fence = candidate.fence or {}
    try:
        info = os.lstat(candidate.root)
    except OSError:
        return False
    return (info.st_dev, info.st_ino) == (fence.get("st_dev"), fence.get("st_ino"))


def _brokered(candidate: ProcessCandidate) -> bool:
    record = candidate.owner_record or {}
    return isinstance(record.get("broker_ref"), dict) and candidate.fence is not None


def bounded_timeout(configured: float, deadline: float | None) -> tuple[float, bool] | None:
    if deadline is None:
        return configured, False
    left = deadline - time.monotonic()
    if left <= 0:
        return None
    if left < configured:
        return left, True
    return configured, False


def _terminate_broker(
    candidate: ProcessCandidate,
    reprove: Callable[[], ProofResult],
    broker: Sequence[str],
    timeout: float,
) -> Outcome:
    target = f"pid:{candidate.pid}"
    mark("broker:reprove-start")
    proof = reprove()
    mark("broker:reprove-end")
    if not proof.proved:
        return Outcome(target, proof, "kept")
    if not _root_unchanged(candidate):
        return Outcome(target, refused("identity", "root-changed"), "kept")
    result = run_command(
        broker,
        timeout=timeout,
        stdin_text=json.dumps(broker_request(candidate), sort_keys=True),
    )
    if result.returncode != 0:
        reason = result.reason or f"broker-exit-{result.returncode}"
        return Outcome(target, refused("signal", reason), "kept")
    return Outcome(target, proof, "terminated")


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _PROCESS_TERMINATE = 0x0001
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _SYNCHRONIZE = 0x00100000
    _WAIT_OBJECT_0 = 0
    _EPOCH_AS_FILETIME = 116444736000000000

    def _kernel32():
        library = ctypes.WinDLL("kernel32", use_last_error=True)
        library.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        library.OpenProcess.restype = wintypes.HANDLE
        library.GetProcessTimes.argtypes = [wintypes.HANDLE] + [
            ctypes.POINTER(wintypes.FILETIME)
        ] * 4
        library.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        library.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        library.WaitForSingleObject.restype = wintypes.DWORD
        library.CloseHandle.argtypes = [wintypes.HANDLE]
        return library

    def _creation_us(kernel32, handle) -> int | None:
        times = [wintypes.FILETIME() for _ in range(4)]
        if not kernel32.GetProcessTimes(handle, *[ctypes.byref(t) for t in times]):
            return None
        created = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        return (created - _EPOCH_AS_FILETIME) // 10

    def _terminate_handle(
        candidate: ProcessCandidate, reprove: Callable[[], ProofResult], term_seconds: float
    ) -> Outcome:
        target = f"pid:{candidate.pid}"
        kernel32 = _kernel32()
        access = _PROCESS_TERMINATE | _PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE
        handle = kernel32.OpenProcess(access, False, candidate.pid)
        if not handle:
            return Outcome(target, refused("signal", "open-process-failed"), "kept")
        try:
            created = _creation_us(kernel32, handle)
            if created is None or abs(created - candidate.start_token) > WINDOWS_TOKEN_TOLERANCE_US:
                return Outcome(target, refused("process", "token-changed"), "kept")
            proof = reprove()
            if not proof.proved:
                return Outcome(target, proof, "kept")
            if not kernel32.TerminateProcess(handle, 1):
                return Outcome(target, refused("signal", "terminate-failed"), "kept")
            wait_ms = int(term_seconds * 1000)
            if kernel32.WaitForSingleObject(handle, wait_ms) == _WAIT_OBJECT_0:
                return Outcome(target, proof, "terminated")
            again = reprove()
            if not again.proved:
                return Outcome(target, again, "kept")
            kernel32.TerminateProcess(handle, 1)
            wait_ms = int(KILL_WAIT_SECONDS * 1000)
            if kernel32.WaitForSingleObject(handle, wait_ms) == _WAIT_OBJECT_0:
                return Outcome(target, again, "killed")
            return Outcome(target, refused("signal", "still-running-after-kill"), "kept")
        finally:
            kernel32.CloseHandle(handle)

else:

    def _terminate_handle(
        candidate: ProcessCandidate, reprove: Callable[[], ProofResult], term_seconds: float
    ) -> Outcome:
        return Outcome(f"pid:{candidate.pid}", refused("signal", "no-handle-api"), "kept")


def terminate(
    candidate: ProcessCandidate,
    reprove: Callable[[], ProofResult],
    *,
    apply: bool,
    term_seconds: float,
    broker: Sequence[str] = (),
    platform: str | None = None,
    broker_timeout: float = BROKER_TIMEOUT_SECONDS,
) -> Outcome:
    target = f"pid:{candidate.pid}"
    mark("terminate:reprove-start")
    proof = reprove()
    mark("terminate:reprove-end")
    if not proof.proved:
        return Outcome(target, proof, "kept")
    route = signal_route(platform)
    if route == "broker" and not (broker and _brokered(candidate)):
        return Outcome(target, refused("signal", "legacy-unbrokered"), "kept")
    if not apply:
        return Outcome(target, proof, "planned")
    if route == "pidfd":
        return _terminate_pidfd(candidate, reprove, term_seconds)
    if route == "handle":
        return _terminate_handle(candidate, reprove, term_seconds)
    return _terminate_broker(candidate, reprove, broker, broker_timeout)


@dataclass(frozen=True)
class CommandResult:
    returncode: int | None
    stdout: str
    stderr: str
    reason: str = ""

    @property
    def stderr_excerpt(self) -> str:
        return self.stderr.encode("utf-8", "replace")[:STDERR_EXCERPT_BYTES].decode(
            "utf-8", "replace"
        )


def _end_own_child(child: subprocess.Popen) -> None:
    if child.poll() is not None:
        return
    if sys.platform == "win32":
        mark("end_own_child:start")
        try:
            tree = psutil.Process(child.pid).children(recursive=True)
        except psutil.Error:
            tree = []
        mark(f"end_own_child:children n={len(tree)} {[m.pid for m in tree]}")
        for member in tree:
            try:
                member.kill()
            except psutil.Error:
                pass
        mark("end_own_child:members-killed")
        child.kill()
        mark("end_own_child:child-killed")
        return
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        if child.poll() is None:
            raise


def run_command(
    argv: Sequence[str], *, timeout: float, stdin_text: str | None = None
) -> CommandResult:
    options: dict[str, object] = {
        "stdin": subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
    }
    if sys.platform == "win32":
        options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        options["start_new_session"] = True
    mark(f"run_command:popen timeout={timeout:.3f}")
    try:
        child = subprocess.Popen(list(argv), **options)
    except OSError as error:
        return CommandResult(None, "", str(error), f"spawn-{type(error).__name__}")
    mark(f"run_command:spawned pid={child.pid}")
    try:
        stdout, stderr = child.communicate(input=stdin_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        mark("run_command:timeout")
        _end_own_child(child)
        try:
            stdout, stderr = child.communicate(timeout=KILL_WAIT_SECONDS)
        except subprocess.TimeoutExpired:
            stdout, stderr = "", ""
        mark(f"run_command:reaped rc={child.returncode}")
        return CommandResult(None, stdout or "", stderr or "", "timeout")
    return CommandResult(child.returncode, stdout or "", stderr or "")

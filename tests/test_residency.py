"""An unreadable same-user process keeps a root unless a declared allow entry matches it."""

from __future__ import annotations

import os
import shutil
import sys
import types

import psutil
import pytest
from conftest import OWNER_ROOT_PASS, dead_owner_root, run_cli

from host_hygiene import proof
from host_hygiene.run import run_pass

CHILD_PID = 4_000_000
PARENT_PID = 4_000_001
POSIX_ONLY = pytest.mark.skipif(
    sys.platform == "win32", reason="Windows: the allow list refuses both forms"
)


class FakeProcess:
    def __init__(
        self,
        pid: int,
        name: str,
        *,
        uid: int,
        started: float,
        parent: int = 0,
        exe: str | None = None,
    ) -> None:
        self.pid = pid
        self._name = name
        self._uid = uid
        self._started = started
        self._parent = parent
        self._exe = exe

    def name(self) -> str:
        return self._name

    def uids(self):
        return types.SimpleNamespace(real=self._uid)

    def username(self) -> str:
        return "NT AUTHORITY\\SYSTEM" if self._uid == 0 else psutil.Process().username()

    def ppid(self) -> int:
        return self._parent

    def create_time(self) -> float:
        return self._started

    def exe(self) -> str:
        if self._exe is None:
            raise psutil.AccessDenied(self.pid)
        return self._exe

    def cwd(self) -> str:
        raise psutil.AccessDenied(self.pid)

    def open_files(self) -> list:
        raise psutil.AccessDenied(self.pid)


class VanishedProcess(FakeProcess):
    def cwd(self) -> str:
        raise psutil.NoSuchProcess(self.pid)


def _user() -> int:
    return os.getuid() if hasattr(os, "getuid") else 1000


def _child(name: str = "helper", *, exe: str | None = None, started: float = 200.0):
    return FakeProcess(CHILD_PID, name, uid=_user(), started=started, parent=PARENT_PID, exe=exe)


def _parent(name: str = "launcher", *, uid: int = 0, started: float = 100.0):
    return FakeProcess(PARENT_PID, name, uid=uid, started=started, parent=7)


@pytest.fixture
def source(monkeypatch):
    def install(*processes) -> None:
        monkeypatch.setattr(proof, "PROCESS_SOURCE", lambda: list(processes))

    return install


def _run(setup, children, allow: str = "[]"):
    setup.write(OWNER_ROOT_PASS, package=f"residency_unreadable_allow = {allow}")
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    result = run_pass(setup.load(), "fast")
    return root, next(c for c in result.classes if c["class"] == "scratch")


def _kept(root, report) -> None:
    assert root.exists()
    assert report["refused"] == {"residency/unreadable-same-user-process": 1}


def _root_owned_exe() -> str:
    found = shutil.which("sh")
    if found is None:
        pytest.skip("no sh on PATH to stand in for a root-owned executable")
    path = os.path.realpath(found)
    if os.stat(path).st_uid != 0 or os.access(path, os.W_OK):
        pytest.skip("sh here is not root-owned and read-only for this user")
    return path


def test_given_an_unreadable_process_with_no_entry_then_the_root_is_kept(setup, children, source):
    source(_child(), _parent())

    root, report = _run(setup, children)

    _kept(root, report)
    assert report["details"][0]["detail"] == f"pid {CHILD_PID} (helper)"


def test_given_a_process_that_vanished_mid_read_then_it_does_not_keep_the_root(
    setup, children, source
):
    source(VanishedProcess(CHILD_PID, "gone", uid=_user(), started=1.0))

    root, report = _run(setup, children)

    assert not root.exists()
    assert report["reclaimed"] == 1


@POSIX_ONLY
def test_given_a_matching_root_owned_exe_entry_then_the_root_is_reaped(setup, children, source):
    exe = _root_owned_exe()
    source(_child(exe=exe), _parent())

    root, report = _run(setup, children, f'[{{ exe = "{exe}" }}]')

    assert not root.exists()
    assert report["reclaimed"] == 1


@POSIX_ONLY
def test_given_an_exe_entry_at_a_user_writable_path_then_the_root_is_kept(setup, children, source):
    exe = setup.tmp_path / "helper"
    exe.write_text("#!/bin/sh\n")
    source(_child(exe=str(exe)), _parent())

    root, report = _run(setup, children, f'[{{ exe = "{exe.as_posix()}" }}]')

    _kept(root, report)


@POSIX_ONLY
def test_given_an_exe_entry_and_an_unreadable_exe_then_the_root_is_kept(setup, children, source):
    exe = _root_owned_exe()
    source(_child(exe=None), _parent())

    root, report = _run(setup, children, f'[{{ exe = "{exe}" }}]')

    _kept(root, report)


ROOT_PARENT = '[{ name = "helper", root_parent = "launcher" }]'


@POSIX_ONLY
def test_given_a_name_entry_with_a_root_owned_older_parent_then_the_root_is_reaped(
    setup, children, source
):
    source(_child(), _parent())

    root, report = _run(setup, children, ROOT_PARENT)

    assert not root.exists()
    assert report["reclaimed"] == 1


@POSIX_ONLY
def test_given_a_spoofed_name_with_a_non_root_parent_then_the_root_is_kept(setup, children, source):
    source(_child(), _parent(uid=_user() or 1000))

    root, report = _run(setup, children, ROOT_PARENT)

    _kept(root, report)


@POSIX_ONLY
def test_given_a_parent_that_started_after_the_child_then_the_root_is_kept(setup, children, source):
    source(_child(started=100.0), _parent(started=300.0))

    root, report = _run(setup, children, ROOT_PARENT)

    _kept(root, report)


@POSIX_ONLY
def test_given_a_parent_missing_from_the_snapshot_then_the_root_is_kept(setup, children, source):
    source(_child())

    root, report = _run(setup, children, ROOT_PARENT)

    _kept(root, report)


@pytest.mark.parametrize(
    "allow",
    ['["sshd"]', '[{ name = "sshd" }]', '[{ exe = "/usr/sbin/x", name = "x" }]', "[{ cmd = 1 }]"],
)
def test_given_a_malformed_allow_entry_when_checked_then_config_check_refuses_it(
    setup, capsys, allow
):
    setup.write(OWNER_ROOT_PASS, package=f"residency_unreadable_allow = {allow}")

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "residency_unreadable_allow[0]" in err


def test_given_a_windows_profile_with_an_exe_entry_when_checked_then_it_is_refused(setup, capsys):
    setup.write(
        OWNER_ROOT_PASS + '\n[profile.example-host]\nplatform = "windows"\n',
        package='residency_unreadable_allow = [{ exe = "C:/Tools/helper.exe" }]',
    )

    code, _, err = run_cli(
        capsys, "config", "check", "--config", str(setup.file), "--profile", "example-host"
    )

    assert code == 2
    assert "not supported on Windows" in err

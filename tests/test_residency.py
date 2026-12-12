"""An unreadable same-user process keeps a root unless a declared allow entry matches it."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import types
from pathlib import Path

import psutil
import pytest
from conftest import OWNER_ROOT_PASS, cli_json, dead_owner_root, run_cli

from host_hygiene import config, proof
from host_hygiene.run import run_pass

CHILD_PID = 4_000_000
PARENT_PID = 4_000_001
POSIX_ONLY = pytest.mark.skipif(
    sys.platform == "win32", reason="Windows: only the exe form is accepted"
)
WINDOWS_ONLY = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
LINUX_ONLY = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux maps read")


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
        owner_denied: bool = False,
    ) -> None:
        self.pid = pid
        self._owner_denied = owner_denied
        self._name = name
        self._uid = uid
        self._started = started
        self._parent = parent
        self._exe = exe

    def name(self) -> str:
        return self._name

    def uids(self):
        if self._owner_denied:
            raise psutil.AccessDenied(self.pid)
        return types.SimpleNamespace(real=self._uid)

    def username(self) -> str:
        if self._owner_denied:
            raise psutil.AccessDenied(self.pid)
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


def _windows_cmd() -> str:
    return os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "cmd.exe")


def _trusted_exe() -> str:
    if sys.platform == "win32":
        return _windows_cmd()
    return _root_owned_exe()


def _entry(key: str, value: str) -> str:
    return f'[{{ {key} = "{Path(value).as_posix()}" }}]'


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
    assert report["details"][0]["detail"] == (
        f"pid {CHILD_PID} (helper, unreadable, denied cwd);"
        " see [package] residency_unreadable_allow"
    )


def test_given_a_process_that_vanished_mid_read_then_it_does_not_keep_the_root(
    setup, children, source
):
    source(VanishedProcess(CHILD_PID, "gone", uid=_user(), started=1.0))

    root, report = _run(setup, children)

    assert not root.exists()
    assert report["reclaimed"] == 1


@LINUX_ONLY
def test_given_a_process_that_exits_during_the_maps_read_then_the_snapshot_skips_it(
    source, monkeypatch
):
    gone, alive = CHILD_PID, CHILD_PID + 1
    source(
        ReadableProcess(gone, "gone", uid=_user(), started=1.0),
        ReadableProcess(alive, "alive", uid=_user(), started=1.0),
    )

    def maps(pid: int) -> list[str]:
        if pid == gone:
            raise ProcessLookupError(3, "No such process")
        return []

    monkeypatch.setattr(proof, "_maps_linux", maps)

    snapshot = proof.ResidencySnapshot.take()

    assert [view.pid for view in snapshot.views] == [alive]
    assert snapshot.unreadable == ()


def test_given_a_matching_root_owned_exe_entry_then_the_root_is_reaped(setup, children, source):
    exe = _trusted_exe()
    source(_child(exe=exe), _parent())

    root, report = _run(setup, children, _entry("exe", exe))

    assert not root.exists()
    assert report["reclaimed"] == 1


def test_given_an_exe_entry_at_a_user_writable_path_then_the_root_is_kept(setup, children, source):
    exe = setup.tmp_path / "helper.exe"
    if sys.platform == "win32":
        shutil.copyfile(_windows_cmd(), exe)
    else:
        exe.write_text("#!/bin/sh\n")
    source(_child(exe=str(exe)), _parent())

    root, report = _run(setup, children, _entry("exe", str(exe)))

    _kept(root, report)


def _spy_write_check(monkeypatch) -> list:
    from host_hygiene import winsec

    seen = []
    real = winsec._user_can_write

    def spy(*args):
        seen.append(real(*args))
        return seen[-1]

    monkeypatch.setattr(winsec, "_user_can_write", spy)
    return seen


def _owner_passes(monkeypatch) -> None:
    from host_hygiene import winsec

    monkeypatch.setattr(winsec, "_trusted_owner", lambda *args: True)


def _local_copy(setup) -> str:
    exe = setup.tmp_path / "helper.exe"
    shutil.copyfile(_windows_cmd(), exe)
    return str(exe.resolve())


@WINDOWS_ONLY
def test_given_a_trusted_owner_and_a_user_writable_exe_then_the_write_check_keeps_the_root(
    setup, children, source, monkeypatch
):
    exe = _local_copy(setup)
    _owner_passes(monkeypatch)
    seen = _spy_write_check(monkeypatch)
    source(_child(exe=exe), _parent())

    root, report = _run(setup, children, _entry("exe", exe))

    _kept(root, report)
    assert seen and all(answer is True for answer in seen)


@WINDOWS_ONLY
def test_given_the_system_cmd_exe_then_the_write_check_denies_the_user_and_the_entry_matches(
    setup, children, source, monkeypatch
):
    exe = _windows_cmd()
    seen = _spy_write_check(monkeypatch)
    source(_child(exe=exe), _parent())

    root, report = _run(setup, children, _entry("exe", exe))

    assert seen and all(answer is False for answer in seen)
    assert not root.exists()
    assert report["reclaimed"] == 1


def _owner_line(path: str) -> str:
    done = subprocess.run(
        ["cmd", "/c", "dir", "/q", path], check=True, capture_output=True, text=True
    )
    name = os.path.basename(path)
    lines = [line for line in done.stdout.splitlines() if line.rstrip().endswith(name)]
    assert len(lines) == 1, done.stdout
    return lines[0]


@WINDOWS_ONLY
def test_given_a_file_created_by_this_runner_then_the_owner_check_follows_its_real_owner(
    tmp_path, monkeypatch
):
    import ctypes

    from host_hygiene import winsec

    if not ctypes.windll.shell32.IsUserAnAdmin():
        pytest.skip("the runner is not elevated, so its files are owned by the user")
    created = tmp_path / "made.bin"
    created.write_bytes(b"x")
    made = str(created.resolve())
    monkeypatch.setattr(winsec, "_user_can_write", lambda *args: False)

    by_administrators = "\\administrators" in _owner_line(made).casefold()

    assert winsec.trusted_exe(made) is by_administrators


def test_given_an_exe_entry_and_an_unreadable_exe_then_the_root_is_kept(setup, children, source):
    exe = _trusted_exe()
    source(_child(exe=None), _parent())

    root, report = _run(setup, children, _entry("exe", exe))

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


class ReadableProcess(FakeProcess):
    def cwd(self) -> str:
        return os.sep

    def open_files(self) -> list:
        return []


START_WINDOW = 0.5


def _parent_exe_entry(parent_exe: str, window: float = START_WINDOW) -> str:
    path = Path(parent_exe).as_posix()
    return f'[{{ name = "helper", parent_exe = "{path}", started_within_seconds = {window} }}]'


def _user_manager(exe: str, *, pid: int = PARENT_PID, started: float = 100.0):
    return ReadableProcess(pid, "systemd", uid=_user(), started=started, parent=7, exe=exe)


def _helper_of(parent_pid: int, *, started: float = 100.03):
    return FakeProcess(CHILD_PID, "helper", uid=_user(), started=started, parent=parent_pid)


def _kept_for_the_helper(root, report) -> None:
    _kept(root, report)
    assert report["details"][0]["detail"] == (
        f"pid {CHILD_PID} (helper, unreadable, denied cwd);"
        " see [package] residency_unreadable_allow"
    )


@POSIX_ONLY
def test_given_a_parent_exe_entry_and_a_child_started_in_the_window_then_the_root_is_reaped(
    setup, children, source
):
    exe = _root_owned_exe()
    source(_helper_of(PARENT_PID), _user_manager(exe))

    root, report = _run(setup, children, _parent_exe_entry(exe))

    assert not root.exists()
    assert report["reclaimed"] == 1


@POSIX_ONLY
def test_given_a_parent_exe_entry_and_a_parent_with_another_exe_then_the_root_is_kept(
    setup, children, source
):
    exe = _root_owned_exe()
    source(_helper_of(PARENT_PID), _user_manager(_sibling(exe)))

    root, report = _run(setup, children, _parent_exe_entry(exe))

    _kept_for_the_helper(root, report)


@POSIX_ONLY
def test_given_a_parent_exe_entry_and_a_child_started_after_the_window_then_the_root_is_kept(
    setup, children, source
):
    exe = _root_owned_exe()
    source(_helper_of(PARENT_PID, started=100.0 + START_WINDOW + 0.1), _user_manager(exe))

    root, report = _run(setup, children, _parent_exe_entry(exe))

    _kept_for_the_helper(root, report)


@POSIX_ONLY
def test_given_a_parent_exe_entry_and_a_child_started_before_its_parent_then_the_root_is_kept(
    setup, children, source
):
    exe = _root_owned_exe()
    source(_helper_of(PARENT_PID, started=99.9), _user_manager(exe))

    root, report = _run(setup, children, _parent_exe_entry(exe))

    _kept_for_the_helper(root, report)


@POSIX_ONLY
def test_given_a_parent_exe_entry_and_a_child_with_another_name_then_the_root_is_kept(
    setup, children, source
):
    exe = _root_owned_exe()
    other = FakeProcess(CHILD_PID, "other", uid=_user(), started=100.03, parent=PARENT_PID)
    source(other, _user_manager(exe))

    root, report = _run(setup, children, _parent_exe_entry(exe))

    _kept(root, report)
    assert report["details"][0]["detail"] == (
        f"pid {CHILD_PID} (other, unreadable, denied cwd); see [package] residency_unreadable_allow"
    )


@POSIX_ONLY
def test_given_a_parent_exe_entry_at_a_user_writable_path_then_the_root_is_kept(
    setup, children, source
):
    exe = setup.tmp_path / "manager"
    exe.write_text("#!/bin/sh\n")
    source(_helper_of(PARENT_PID), _user_manager(str(exe)))

    root, report = _run(setup, children, _parent_exe_entry(str(exe)))

    _kept_for_the_helper(root, report)


@POSIX_ONLY
def test_given_a_parent_exe_entry_and_pid_1_as_the_parent_then_the_root_is_kept(
    setup, children, source
):
    exe = _root_owned_exe()
    source(_helper_of(1), FakeProcess(1, "systemd", uid=0, started=100.0, exe=exe))

    root, report = _run(setup, children, _parent_exe_entry(exe))

    _kept_for_the_helper(root, report)


@pytest.mark.parametrize(
    "allow",
    [
        '[{ name = "helper", parent_exe = "/usr/bin/x", started_within_seconds = 11 }]',
        '[{ name = "helper", parent_exe = "/usr/bin/x", started_within_seconds = -1 }]',
        '[{ name = "helper", parent_exe = "/usr/bin/x", started_within_seconds = "1" }]',
        '[{ name = "helper", parent_exe = "bin/x", started_within_seconds = 1 }]',
        '[{ name = "helper", parent_exe = "/usr/bin/x" }]',
    ],
)
def test_given_a_malformed_parent_exe_entry_when_checked_then_config_check_refuses_it(
    setup, capsys, allow
):
    setup.write(OWNER_ROOT_PASS, package=f"residency_unreadable_allow = {allow}")

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "residency_unreadable_allow[0]" in err


@POSIX_ONLY
def test_given_parent_exe_entries_at_the_window_bounds_when_checked_then_config_check_accepts(
    setup, capsys
):
    entries = (
        '[{ name = "a", parent_exe = "/usr/bin/x", started_within_seconds = 0 },'
        ' { name = "b", parent_exe = "/usr/bin/x", started_within_seconds = 10 }]'
    )
    setup.write(OWNER_ROOT_PASS, package=f"residency_unreadable_allow = {entries}")

    code, _, _ = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 0


@WINDOWS_ONLY
def test_given_a_parent_exe_entry_on_windows_when_checked_then_config_check_refuses_it(
    setup, capsys
):
    entry = '[{ name = "helper", parent_exe = "C:/x.exe", started_within_seconds = 1 }]'
    setup.write(OWNER_ROOT_PASS, package=f"residency_unreadable_allow = {entry}")

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "the name and parent_exe form is POSIX only" in err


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


def test_given_an_exe_prefix_entry_when_checked_then_it_is_refused_as_an_unknown_form(
    setup, capsys
):
    setup.write(OWNER_ROOT_PASS, package='residency_unreadable_allow = [{ exe_prefix = "/usr/" }]')

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "residency_unreadable_allow[0] has keys ['exe_prefix']" in err


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only: the SIP restricted flag")
def test_given_a_root_owned_exe_without_the_sip_flag_then_the_exe_entry_does_not_match(
    setup, children, source, monkeypatch
):
    exe = _trusted_exe()
    monkeypatch.setattr(proof, "_file_flags", lambda path: 0)
    source(_child(exe=exe), _parent())

    root, report = _run(setup, children, _entry("exe", exe))

    _kept(root, report)


def _sibling(exe: str) -> str:
    directory = os.path.dirname(exe)
    for name in sorted(os.listdir(directory)):
        candidate = os.path.join(directory, name)
        if os.path.realpath(candidate) == candidate and candidate != exe:
            if os.path.isfile(candidate) and not os.path.islink(candidate):
                return candidate
    pytest.skip("no sibling executable next to the trusted one")


def test_given_a_sibling_of_a_trusted_exe_then_the_exact_entry_does_not_match(
    setup, children, source, monkeypatch
):
    exe = _trusted_exe()
    sibling = _sibling(exe)
    monkeypatch.setattr(proof, "_file_flags", lambda path: proof.SF_RESTRICTED)
    source(_child(exe=sibling), _parent())

    root, report = _run(setup, children, _entry("exe", exe))

    _kept(root, report)


def test_given_a_process_whose_owner_cannot_be_read_and_no_entry_then_the_root_is_kept(
    setup, children, source
):
    source(FakeProcess(CHILD_PID, "service", uid=0, started=1.0, owner_denied=True))

    root, report = _run(setup, children)

    assert root.exists()
    assert report["refused"] == {"residency/unreadable-process-owner-unknown": 1}


def test_given_an_owner_unknown_process_with_a_matching_exe_entry_then_it_is_released(
    setup, children, source
):
    exe = _trusted_exe()
    source(FakeProcess(CHILD_PID, "service", uid=0, started=1.0, exe=exe, owner_denied=True))

    root, _ = _run(setup, children, _entry("exe", exe))

    assert not root.exists()


def test_given_unreadable_processes_then_run_and_status_name_them_with_a_cap(
    setup, children, source, capsys
):
    many = [
        FakeProcess(CHILD_PID + index, f"helper{index}", uid=_user(), started=1.0)
        for index in range(25)
    ]
    source(*many)
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")
    _, value = cli_json(capsys, "status", "--json", "--config", str(setup.file))
    _, text, _ = run_cli(capsys, "status", "--config", str(setup.file))

    cause = result.residency_unknown
    assert root.exists()
    assert len(cause["processes"]) == 20
    assert cause["more"] == 5
    assert cause["processes"][0] == {
        "pid": CHILD_PID,
        "name": "helper0",
        "exe": "unreadable",
        "owner": "same-user",
        "denied": "cwd",
    }
    assert "residency_unreadable_allow" in cause["hint"]
    assert value["passes"][0]["residency_unknown"] == cause
    assert f"pid {CHILD_PID}\thelper0\tunreadable" in text
    assert "and 5 more" in text
    assert "residency_unreadable_allow" in text


def _unit_cgroup(unit: str, *, uid: int | None = None, manager: str | None = None) -> str:
    uid = _user() if uid is None else uid
    manager = f"user@{uid}.service" if manager is None else manager
    return f"0::/user.slice/user-{uid}.slice/{manager}/app.slice/{unit}\n"


def _unit_entry(unit: str) -> str:
    return f'[{{ systemd_user_unit = "{unit}" }}]'


@LINUX_ONLY
def test_given_a_process_in_the_declared_user_unit_then_the_root_is_reaped(
    setup, children, source, monkeypatch
):
    source(_child(), _parent())
    text = _unit_cgroup("airflow-scheduler.service")
    monkeypatch.setattr(proof, "CGROUP_READER", lambda pid: text)

    root, report = _run(setup, children, _unit_entry("airflow-scheduler.service"))

    assert not root.exists()
    assert report["reclaimed"] == 1


@LINUX_ONLY
@pytest.mark.parametrize(
    "text",
    [
        _unit_cgroup("other.service"),
        _unit_cgroup("airflow-scheduler.service.d"),
        _unit_cgroup("airflow-scheduler.service", uid=_user() + 1),
        _unit_cgroup("airflow-scheduler.service", manager="user@0.service"),
        "0::/system.slice/airflow-scheduler.service\n",
        "12:cpu:/user.slice/x\n",
        "",
    ],
)
def test_given_a_cgroup_outside_the_declared_unit_then_the_root_is_kept(
    setup, children, source, monkeypatch, text
):
    source(_child(), _parent())
    monkeypatch.setattr(proof, "CGROUP_READER", lambda pid: text)

    root, report = _run(setup, children, _unit_entry("airflow-scheduler.service"))

    _kept(root, report)


@LINUX_ONLY
def test_given_an_unreadable_cgroup_then_the_declared_unit_does_not_match(
    setup, children, source, monkeypatch
):
    source(_child(), _parent())
    monkeypatch.setattr(proof, "CGROUP_READER", lambda pid: None)

    root, report = _run(setup, children, _unit_entry("airflow-scheduler.service"))

    _kept(root, report)


@LINUX_ONLY
@pytest.mark.parametrize(
    "allow",
    [
        '[{ systemd_user_unit = "airflow-scheduler" }]',
        '[{ systemd_user_unit = "airflow.timer" }]',
        '[{ systemd_user_unit = "a/b.service" }]',
        "[{ systemd_user_unit = 1 }]",
        '[{ systemd_user_unit = "x.service", name = "x" }]',
    ],
)
def test_given_a_malformed_systemd_user_unit_entry_when_checked_then_config_check_refuses_it(
    setup, capsys, allow
):
    setup.write(OWNER_ROOT_PASS, package=f"residency_unreadable_allow = {allow}")

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "residency_unreadable_allow[0]" in err


@LINUX_ONLY
def test_given_a_systemd_user_unit_entry_when_checked_on_linux_then_config_check_accepts_it(
    setup, capsys
):
    setup.write(
        OWNER_ROOT_PASS,
        package=f"residency_unreadable_allow = {_unit_entry('airflow-scheduler.service')}",
    )

    code, _, _ = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 0


_REAL_PYTHON = os.path.realpath(sys.executable)


class FdDeniedProcess(FakeProcess):
    """A non-dumpable process: exe and cwd read, the open files do not."""

    def cwd(self) -> str:
        return os.sep


def _denied(report) -> str:
    return report["details"][0]["detail"]


@POSIX_ONLY
def test_given_a_process_whose_open_files_are_denied_then_the_refusal_names_that_read(
    setup, children, source
):
    source(FdDeniedProcess(CHILD_PID, "worker", uid=_user(), started=200.0, exe=_REAL_PYTHON))

    root, report = _run(setup, children)

    _kept(root, report)
    assert f"pid {CHILD_PID} (worker, {_REAL_PYTHON}, denied open_files)" in _denied(report)


def test_given_a_process_whose_cwd_is_denied_then_the_refusal_names_the_cwd_read(
    setup, children, source
):
    source(_child())

    root, report = _run(setup, children)

    _kept(root, report)
    assert f"pid {CHILD_PID} (helper, unreadable, denied cwd)" in _denied(report)


@POSIX_ONLY
def test_given_a_process_with_a_denied_read_then_the_status_cause_names_that_read(
    setup, children, source
):
    source(FdDeniedProcess(CHILD_PID, "worker", uid=_user(), started=200.0, exe=_REAL_PYTHON))
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert root.exists()
    assert result.residency_unknown["processes"] == [
        {
            "pid": CHILD_PID,
            "name": "worker",
            "exe": _REAL_PYTHON,
            "owner": "same-user",
            "denied": "open_files",
        }
    ]


def test_given_a_process_whose_owner_is_denied_then_the_refusal_names_the_owner_read(
    setup, children, source
):
    source(FakeProcess(CHILD_PID, "worker", uid=_user(), started=200.0, owner_denied=True))

    root, report = _run(setup, children)

    assert root.exists()
    assert f"pid {CHILD_PID} (worker, unreadable, denied owner)" in _denied(report)


@pytest.mark.parametrize("platform", ["macos", "windows"])
def test_given_a_systemd_user_unit_entry_on_another_os_when_checked_then_config_check_refuses_it(
    setup, capsys, monkeypatch, platform
):
    monkeypatch.setattr(config, "current_platform", lambda: platform)
    setup.write(OWNER_ROOT_PASS, package=f"residency_unreadable_allow = {_unit_entry('x.service')}")

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "the systemd_user_unit form is Linux only" in err

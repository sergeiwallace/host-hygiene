"""Owner records never read a live owner as dead, and untrusted records and roots are refused."""

from __future__ import annotations

import json
import os
import stat
import sys
import threading
import time
import types
from pathlib import Path

import pytest
from conftest import OWNER_ROOT_PASS, dead_owner_root, run_cli, toml_path

from host_hygiene import owner
from host_hygiene import pytest_plugin as hh_plugin
from host_hygiene.run import run_pass

LINUX_ONLY = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux pid namespaces")
POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX file owners and FIFOs")
READ_SECONDS = 5
RECORD_LIMIT = 4096
OLD_SECONDS = 3600

OWNER_AND_RESIDUE_PASS = """
[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = 0

[[class]]
name = "residue"
kind = "age-residue"
roots = ["tmp"]
match = ["hh-*"]
min_age_seconds = 600
require = ["not-resident"]

[[pass]]
name = "fast"
classes = ["scratch", "residue"]
every_seconds = 300
on = ["session-end"]
"""


def _refusals(result, name: str) -> dict:
    return next(c for c in result.classes if c["class"] == name)["refused"]


def _rewrite(root: Path, **changes) -> None:
    path = root / owner.OWNER_FILE
    value = json.loads(path.read_text(encoding="utf-8"))
    for key, item in changes.items():
        if item is None:
            value.pop(key, None)
        else:
            value[key] = item
    path.write_text(json.dumps(value), encoding="utf-8")


def _current_pid_ns() -> str:
    return os.readlink("/proc/self/ns/pid")


def _read_bounded(root: Path) -> tuple[bool, list]:
    found: list = []
    worker = threading.Thread(target=lambda: found.append(owner.read_record(root)), daemon=True)
    worker.start()
    worker.join(READ_SECONDS)
    return worker.is_alive(), found


def _age(*paths: Path) -> None:
    old = time.time() - OLD_SECONDS
    own = {"follow_symlinks": False} if os.utime in os.supports_follow_symlinks else {}
    for path in paths:
        os.utime(path, (old, old), **own)


@LINUX_ONLY
def test_given_a_record_from_another_pid_namespace_when_read_then_unknown_and_the_pass_keeps_it(
    setup, children
):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    _rewrite(root, pid_ns="pid:[1]")
    record = owner.read_record(root)
    assert record.pid == owner_process.pid
    assert record.start_token == owner.start_token(owner_process.pid)

    assert owner.liveness(record) is owner.Liveness.UNKNOWN

    children.stop(owner_process)
    result = run_pass(setup.load(), "fast")

    assert root.exists()
    assert _refusals(result, "scratch") == {"owner/unknown": 1}


@LINUX_ONLY
def test_given_a_record_without_a_pid_namespace_then_it_is_kept_until_the_boot_id_differs(
    setup, children
):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    _rewrite(root, pid_ns=None)
    children.stop(owner_process)

    assert owner.liveness(owner.read_record(root)) is owner.Liveness.UNKNOWN
    kept = run_pass(setup.load(), "fast")
    assert root.exists()
    assert _refusals(kept, "scratch") == {"owner/unknown": 1}

    _rewrite(root, boot_id="00000000-0000-0000-0000-000000000000")
    assert owner.liveness(owner.read_record(root)) is owner.Liveness.DEAD
    reaped = run_pass(setup.load(), "fast")

    assert not root.exists()
    assert next(c for c in reaped.classes if c["class"] == "scratch")["reclaimed"] == 1


def _symlinked(root: Path, record: Path, monkeypatch) -> None:
    target = root.parent.parent / "elsewhere.json"
    record.replace(target)
    try:
        os.symlink(target, record)
    except OSError as error:
        pytest.skip(f"symlinks unavailable: {error}")


def _fifo(root: Path, record: Path, monkeypatch) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("no FIFOs on this OS")
    record.unlink()
    os.mkfifo(record)


def _directory(root: Path, record: Path, monkeypatch) -> None:
    record.unlink()
    record.mkdir()


def _oversized(root: Path, record: Path, monkeypatch) -> None:
    _rewrite(root, broker_ref={"pad": "x" * RECORD_LIMIT})


def _other_uid(root: Path, record: Path, monkeypatch) -> None:
    if not hasattr(os, "geteuid"):
        pytest.skip("Windows: no POSIX file owners")
    other = os.geteuid() + 1
    monkeypatch.setattr(os, "geteuid", lambda: other)


UNTRUSTED = {
    "symlink": (_symlinked, True),
    "fifo": (_fifo, True),
    "directory": (_directory, True),
    "oversized": (_oversized, False),
    "other-uid": (_other_uid, False),
}


@pytest.mark.parametrize("case", list(UNTRUSTED))
def test_given_an_untrusted_record_file_when_a_pass_runs_then_the_root_is_kept_as_missing_record(
    setup, children, monkeypatch, case
):
    setup.write(OWNER_AND_RESIDUE_PASS)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    record = root / owner.OWNER_FILE
    make, residue_matters = UNTRUSTED[case]
    make(root, record, monkeypatch)
    if residue_matters:
        _age(record, root)

    blocked, found = _read_bounded(root)
    assert not blocked
    assert found == [None]

    result = run_pass(setup.load(), "fast")

    assert root.exists()
    assert _refusals(result, "scratch") == {"owner/missing-record": 1}
    if residue_matters:
        assert os.path.lexists(record)
        assert next(c for c in result.classes if c["class"] == "residue")["reclaimed"] == 0


def test_given_a_record_over_the_cap_when_written_then_it_is_refused_and_nothing_is_made(
    tmp_path, children
):
    sleeper = children.start()
    root = tmp_path / "root"
    root.mkdir()
    base = tmp_path / "base"
    base.mkdir()
    large = {"pad": "x" * RECORD_LIMIT}

    with pytest.raises(owner.OwnerError):
        owner.write_record(root, pid=sleeper.pid, label="t", producer="test", broker_ref=large)
    with pytest.raises(owner.OwnerError):
        owner.create_root(base, label="t", pid=sleeper.pid, producer="test", broker_ref=large)

    assert list(root.iterdir()) == []
    assert list(base.iterdir()) == []


def test_given_a_record_exactly_at_the_cap_then_it_is_written_and_read_and_one_byte_more_is_refused(
    tmp_path, children, monkeypatch
):
    sleeper = children.start()
    monkeypatch.setattr(owner, "time", types.SimpleNamespace(time=lambda: 1700000000.25))
    encode = owner._encode
    counted: list[int] = []

    def counting(record):
        data = encode(record)
        counted.append(len(data))
        return data

    monkeypatch.setattr(owner, "_encode", counting)
    probe_root = tmp_path / "probe"
    probe_root.mkdir()
    owner.write_record(
        probe_root, pid=sleeper.pid, label="t", producer="test", broker_ref={"pad": ""}
    )
    assert (probe_root / owner.OWNER_FILE).stat().st_size == counted[-1]
    pad = RECORD_LIMIT - counted[-1]
    at_cap = tmp_path / "at-cap"
    at_cap.mkdir()
    over = tmp_path / "over"
    over.mkdir()

    owner.write_record(
        at_cap, pid=sleeper.pid, label="t", producer="test", broker_ref={"pad": "x" * pad}
    )
    assert counted[-1] == RECORD_LIMIT
    assert (at_cap / owner.OWNER_FILE).stat().st_size == counted[-1]
    assert owner.read_record(at_cap).broker_ref == {"pad": "x" * pad}

    with pytest.raises(owner.OwnerError):
        owner.write_record(
            over, pid=sleeper.pid, label="t", producer="test", broker_ref={"pad": "x" * (pad + 1)}
        )
    assert counted[-1] == RECORD_LIMIT + 1
    assert list(over.iterdir()) == []


@LINUX_ONLY
def test_given_a_live_owner_when_scratch_root_runs_then_the_record_carries_the_current_pid_ns(
    setup, children, capsys
):
    setup.write(OWNER_ROOT_PASS)
    sleeper = children.start()

    code, out, _ = run_cli(
        capsys,
        "scratch-root",
        "--config",
        str(setup.file),
        "--label",
        "session",
        "--owner-pid",
        str(sleeper.pid),
    )

    root = Path(out.strip())
    assert code == 0
    record = owner.read_record(root)
    assert record.pid_ns == _current_pid_ns()
    assert owner.liveness(record) is owner.Liveness.ALIVE


def _symlinked_root(tmp_path: Path) -> Path:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        os.symlink(real, link, target_is_directory=True)
    except OSError as error:
        pytest.skip(f"symlinks unavailable: {error}")
    return link


def _file_root(tmp_path: Path) -> Path:
    path = tmp_path / "file"
    path.write_text("not a directory", encoding="utf-8")
    return path


def _recorded_root(tmp_path: Path) -> Path:
    path = tmp_path / "recorded"
    path.mkdir()
    (path / owner.OWNER_FILE).write_text("{}", encoding="utf-8")
    return path


@pytest.mark.parametrize("make", [_symlinked_root, _file_root, _recorded_root])
def test_given_an_untrusted_root_when_a_record_is_written_then_it_raises_and_changes_nothing(
    tmp_path, children, make
):
    sleeper = children.start()
    root = make(tmp_path)
    before = sorted(p.name for p in tmp_path.rglob("*"))
    content = (root / owner.OWNER_FILE).read_bytes() if root.name == "recorded" else None

    with pytest.raises(owner.OwnerError):
        owner.write_record(root, pid=sleeper.pid, label="t", producer="test")

    assert sorted(p.name for p in tmp_path.rglob("*")) == before
    if content is not None:
        assert (root / owner.OWNER_FILE).read_bytes() == content


@POSIX_ONLY
def test_given_an_owner_pid_of_another_user_when_a_record_is_written_then_it_raises(
    tmp_path, children, monkeypatch
):
    sleeper = children.start()
    other = os.geteuid() + 1
    monkeypatch.setattr(owner, "process_uid", lambda pid: other)
    root = tmp_path / "root"
    root.mkdir()
    base = tmp_path / "base"
    base.mkdir()

    with pytest.raises(owner.OwnerError):
        owner.write_record(root, pid=sleeper.pid, label="t", producer="test")
    with pytest.raises(owner.OwnerError):
        owner.create_root(base, label="t", pid=sleeper.pid, producer="test")

    assert list(root.iterdir()) == []
    assert list(base.iterdir()) == []


@POSIX_ONLY
def test_given_a_record_replaced_by_a_fifo_when_read_then_it_returns_none_without_blocking(
    tmp_path, children
):
    sleeper = children.start()
    owner.write_record(tmp_path, pid=sleeper.pid, label="t", producer="test")
    record = tmp_path / owner.OWNER_FILE
    record.unlink()
    os.mkfifo(record)

    blocked, found = _read_bounded(tmp_path)

    assert not blocked
    assert found == [None]


def _sticky_tmp() -> Path:
    if os.name == "nt":
        pytest.skip("POSIX sticky directories")
    info = os.lstat("/tmp")
    if info.st_uid != 0 or not info.st_mode & stat.S_ISVTX or not stat.S_ISDIR(info.st_mode):
        pytest.skip("/tmp is not a root-owned sticky directory here")
    return Path("/tmp")


def _remove_root(root: Path) -> None:
    os.unlink(root / owner.OWNER_FILE)
    os.rmdir(root)


def test_given_a_root_owned_sticky_base_when_roots_are_created_then_each_succeeds(
    tmp_path, children, capsys, monkeypatch
):
    base = _sticky_tmp()
    sleeper = children.start()
    config = tmp_path / "host-hygiene.toml"
    config.write_text(
        f'[package]\napply = false\nstate_dir = "{toml_path(tmp_path / "state")}"\n\n'
        f'[[root]]\nname = "tmp"\npath = "{toml_path(base)}"\n',
        encoding="utf-8",
    )
    created: list[Path] = []
    try:
        direct = owner.create_root(base, label="sticky", pid=sleeper.pid, producer="test")
        created.append(direct)
        code, out, err = run_cli(
            capsys,
            "scratch-root",
            "--config",
            str(config),
            "--label",
            "sticky",
            "--owner-pid",
            str(sleeper.pid),
            "--root",
            "tmp",
        )
        assert code == 0, err
        created.append(Path(out.strip()))
        monkeypatch.setattr(hh_plugin.tempfile, "tempdir", str(base))
        plugin_config = types.SimpleNamespace(option=types.SimpleNamespace(basetemp=None))
        hh_plugin.pytest_configure(plugin_config)
        session_root = hh_plugin.owner_root(plugin_config)
        assert session_root is not None
        created.append(session_root)

        assert [p.parent for p in created] == [base, base, base]
        assert all(owner.read_record(p) is not None for p in created)
        assert plugin_config.option.basetemp == str(session_root / hh_plugin.BASETEMP)
    finally:
        for root in created:
            _remove_root(root)


def test_given_a_base_that_is_a_symlink_when_roots_are_created_then_each_lands_in_its_directory(
    tmp_path, children, capsys
):
    base = _symlinked_root(tmp_path)
    real = tmp_path / "real"
    sleeper = children.start()
    config = tmp_path / "host-hygiene.toml"
    config.write_text(
        f'[package]\napply = false\nstate_dir = "{toml_path(tmp_path / "state")}"\n\n'
        f'[[root]]\nname = "tmp"\npath = "{toml_path(base)}"\n',
        encoding="utf-8",
    )

    direct = owner.create_root(base, label="linked", pid=sleeper.pid, producer="test")
    code, out, err = run_cli(
        capsys,
        "scratch-root",
        "--config",
        str(config),
        "--label",
        "linked",
        "--owner-pid",
        str(sleeper.pid),
        "--root",
        "tmp",
    )

    assert code == 0, err
    created = [direct, Path(out.strip())]
    assert [p.parent for p in created] == [base, base]
    for root in created:
        landed = real / root.name
        assert stat.S_ISDIR(os.lstat(landed).st_mode)
        assert stat.S_ISREG(os.lstat(landed / owner.OWNER_FILE).st_mode)
        assert owner.read_record(landed).pid == sleeper.pid

"""not-tmpdir: an age-residue candidate is kept while a same-user process's TMPDIR, TEMP or TMP
is the candidate or lies inside it, and kept as unknown when an environment cannot be read."""

from __future__ import annotations

import os
import sys
import time

import psutil
import pytest
from conftest import cli_json, toml_path

HOUR = 3600


def old_entry(setup, name: str):
    path = setup.root / name
    (path / "sub").mkdir(parents=True)
    (path / "sub" / "data.bin").write_bytes(b"x" * 128)
    stamp = time.time() - 48 * HOUR
    for directory, _, files in os.walk(path):
        for item in files:
            os.utime(os.path.join(directory, item), (stamp, stamp))
        os.utime(directory, (stamp, stamp))
    return path


def write(setup, require: str = '["not-resident", "no-flock", "visible", "not-tmpdir"]'):
    setup.write(
        f"""
        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*"]
        min_age_seconds = 86400
        require = {require}

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        on = []
        """
    )


def run(capsys, setup):
    return cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file))


def outcomes(value):
    report = next(row for row in value["classes"] if row["class"] == "residue")
    return {
        os.path.basename(row["target"]): (row["action"], f"{row['stage']}/{row['reason']}")
        for row in report["details"]
    }


@pytest.mark.parametrize("inner", ["", "sub"])
def test_given_a_process_whose_tmpdir_is_the_candidate_or_inside_it_when_run_then_kept(
    setup, children, capsys, inner
):
    marked = old_entry(setup, "job-marked")
    other = old_entry(setup, "job-other")
    children.start(marker=marked / inner if inner else marked)
    write(setup)

    code, value = run(capsys, setup)

    assert code == 0
    assert marked.exists()
    assert not other.exists()
    assert outcomes(value)["job-marked"] == ("kept", "tmpdir/in-use")


def test_given_a_process_whose_tmpdir_is_the_parent_root_when_run_then_the_entry_goes(
    setup, children, capsys
):
    entry = old_entry(setup, "job-a")
    children.start(marker=setup.root)
    write(setup)

    code, _ = run(capsys, setup)

    assert code == 0
    assert not entry.exists()


def test_given_a_marked_candidate_without_not_tmpdir_when_run_then_the_proof_does_not_apply(
    setup, children, capsys
):
    marked = old_entry(setup, "job-marked")
    children.start(marker=marked)
    write(setup, require='["not-resident", "no-flock", "visible"]')

    code, _ = run(capsys, setup)

    assert code == 0
    assert not marked.exists()


def test_given_a_same_user_process_whose_environment_is_unreadable_when_run_then_unknown_keeps(
    setup, children, capsys, monkeypatch
):
    entry = old_entry(setup, "job-a")
    child = children.start()
    real = psutil.Process.environ

    def environ(self):
        if self.pid == child.pid:
            raise psutil.AccessDenied(self.pid)
        return real(self)

    monkeypatch.setattr(psutil.Process, "environ", environ)
    write(setup)

    code, value = run(capsys, setup)

    assert code == 0
    assert entry.exists()
    assert outcomes(value)["job-a"] == ("kept", "tmpdir/unknown")


def test_given_not_tmpdir_in_require_when_config_check_then_accepted(setup, capsys):
    write(setup)

    code, value = cli_json(capsys, "config", "check", "--config", toml_path(setup.file))

    assert code == 0
    assert value["ok"] is True


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zombies only")
def test_given_a_zombie_same_user_process_when_run_then_it_does_not_make_tmpdir_unknown(
    setup, children, capsys
):
    entry = old_entry(setup, "job-a")
    child = children.start()
    child.kill()
    deadline = time.monotonic() + 5
    while psutil.Process(child.pid).status() != psutil.STATUS_ZOMBIE:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    write(setup, require='["not-tmpdir"]')

    code, value = run(capsys, setup)

    assert code == 0
    assert not entry.exists(), outcomes(value)


@pytest.mark.parametrize("name", ["TMPDIR", "TEMP", "TMP"])
def test_given_the_pass_own_temp_dir_is_a_candidate_when_dry_run_then_kept_in_use(
    setup, capsys, monkeypatch, name
):
    entry = old_entry(setup, "job-own")
    for other in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.delenv(other, raising=False)
    monkeypatch.setenv(name, str(entry / "sub"))
    write(setup)

    code, value = cli_json(
        capsys, "run", "--pass", "fast", "--dry-run", "--config", str(setup.file)
    )

    assert code == 0
    assert entry.exists()
    assert outcomes(value)["job-own"] == ("kept", "tmpdir/in-use")

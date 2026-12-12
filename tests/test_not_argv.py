"""not-argv: an age-residue candidate is kept while a same-user process names it, or a path
inside it, on its command line, so a live `pytest --basetemp=<dir>` run that holds no open
file in its base temp keeps that tree. An unreadable owner, command line or needed working
directory keeps every candidate as argv/unknown, whatever the residency allow list says."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import time

import psutil
import pytest
from conftest import CHILD_PYTHON, cli_json, toml_path

from host_hygiene import classes

HOUR = 3600
REQUIRE = '["not-resident", "no-flock", "visible", "not-argv"]'

SCRIPT_CHILD = textwrap.dedent(
    """
    import time
    print("ready", flush=True)
    time.sleep(120)
    """
)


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


def write(setup, require: str = REQUIRE, package: str = ""):
    setup.write(
        f"""
        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*", "run-*"]
        min_age_seconds = 86400
        require = {require}

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        on = []
        """,
        package=package,
    )


def run(capsys, setup, *extra):
    return cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file), *extra)


def outcomes(value):
    report = next(row for row in value["classes"] if row["class"] == "residue")
    return {
        os.path.basename(row["target"]): (
            row["action"],
            f"{row['stage']}/{row['reason']}",
            row.get("detail", ""),
        )
        for row in report["details"]
    }


class ScriptChild:
    """A child whose whole command line is absolute: python, a script path, then *args*."""

    def __init__(self, setup) -> None:
        self.script = setup.tmp_path / "child.py"
        self.script.write_text(SCRIPT_CHILD, encoding="utf-8")
        self.started: list[subprocess.Popen] = []

    def start(self, *args: str) -> subprocess.Popen:
        child = subprocess.Popen(
            [CHILD_PYTHON, str(self.script), *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.started.append(child)
        assert child.stdout.readline().strip() == "ready"
        return child

    def cleanup(self) -> None:
        for child in self.started:
            if child.poll() is None:
                child.kill()
            child.wait()
            child.stdout.close()


@pytest.fixture
def script_children(setup):
    tracker = ScriptChild(setup)
    yield tracker
    tracker.cleanup()


def unreadable(monkeypatch, pid: int, method: str) -> None:
    """The one OS reading a test cannot deny on its own child: one psutil read for *pid*."""
    real = getattr(psutil.Process, method)

    def denied(self, *args, **kwargs):
        if self.pid == pid:
            raise psutil.AccessDenied(self.pid)
        return real(self, *args, **kwargs)

    monkeypatch.setattr(psutil.Process, method, denied)


def alias_to(setup, target):
    alias = setup.tmp_path / "alias"
    try:
        os.symlink(target, alias, target_is_directory=True)
    except OSError:
        pytest.skip("Windows without symlink privilege: cannot create the alias under test")
    return alias


@pytest.mark.parametrize(
    "shape",
    ["--basetemp={dir}", "--basetemp={dir}/sub", "{dir}", "{dir}/sub/data.bin"],
)
def test_given_a_process_naming_the_candidate_when_applied_then_named_kept_and_stale_removed(
    setup, children, capsys, shape
):
    named = old_entry(setup, "job-named")
    stale = old_entry(setup, "job-stale")
    child = children.start(shape.format(dir=named))
    write(setup)

    code, value = run(capsys, setup)

    assert code == 0, value
    assert named.exists()
    assert not stale.exists()
    assert outcomes(value)["job-named"] == ("kept", "argv/named", f"pid={child.pid}")


@pytest.mark.parametrize(
    ("arg", "cwd"),
    [("--basetemp=.", "{named}"), ("job-named", "{root}"), ("--basetemp=job-named/sub", "{root}")],
)
def test_given_a_relative_argument_when_applied_then_it_is_resolved_against_the_process_cwd(
    setup, children, capsys, arg, cwd
):
    named = old_entry(setup, "job-named")
    stale = old_entry(setup, "job-stale")
    child = children.start(arg, cwd=cwd.format(named=named, root=setup.root))
    write(setup, require='["not-argv"]')

    code, value = run(capsys, setup)

    assert code == 0, value
    assert named.exists()
    assert not stale.exists()
    assert outcomes(value)["job-named"] == ("kept", "argv/named", f"pid={child.pid}")


def test_given_a_symlink_alias_of_the_candidate_when_applied_then_the_alias_names_it(
    setup, children, capsys
):
    named = old_entry(setup, "job-named")
    alias = alias_to(setup, named)
    child = children.start(f"--basetemp={alias}")
    write(setup)

    code, value = run(capsys, setup)

    assert code == 0, value
    assert named.exists()
    assert outcomes(value)["job-named"] == ("kept", "argv/named", f"pid={child.pid}")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows paths compare without case")
def test_given_a_case_variant_of_the_candidate_on_windows_when_applied_then_it_names_it(
    setup, children, capsys
):
    named = old_entry(setup, "job-named")
    child = children.start(f"--basetemp={str(named).upper()}")
    write(setup)

    code, value = run(capsys, setup)

    assert code == 0, value
    assert outcomes(value)["job-named"] == ("kept", "argv/named", f"pid={child.pid}")


def test_given_a_process_naming_only_the_parent_root_when_applied_then_the_entry_goes(
    setup, children, capsys
):
    entry = old_entry(setup, "job-a")
    children.start(f"--basetemp={setup.root}")
    write(setup)

    code, value = run(capsys, setup)

    assert code == 0, value
    assert not entry.exists(), outcomes(value)


def test_given_a_named_candidate_without_not_argv_when_applied_then_the_proof_does_not_apply(
    setup, children, capsys
):
    named = old_entry(setup, "job-named")
    children.start(f"--basetemp={named}")
    write(setup, require='["not-resident", "no-flock", "visible"]')

    code, _ = run(capsys, setup)

    assert code == 0
    assert not named.exists()


def test_given_a_live_basetemp_run_when_dry_run_then_kept_and_after_it_exits_would_remove(
    setup, children, capsys
):
    run_a = old_entry(setup, "run-a")
    child = children.start(f"--basetemp={run_a}")
    write(setup)

    code, value = run(capsys, setup, "--dry-run")

    assert code == 0, value
    assert outcomes(value)["run-a"] == ("kept", "argv/named", f"pid={child.pid}")
    children.stop(child)

    code, value = run(capsys, setup, "--dry-run")

    assert code == 0, value
    assert outcomes(value)["run-a"][0] == "planned"
    assert run_a.exists()


def test_given_an_unreadable_command_line_when_applied_then_argv_unknown_despite_the_allow_list(
    setup, children, capsys, monkeypatch
):
    entry = old_entry(setup, "job-a")
    child = children.start()
    exe = toml_path(psutil.Process(child.pid).exe())
    unreadable(monkeypatch, child.pid, "cmdline")
    write(setup, package=f'residency_unreadable_allow = [{{ exe = "{exe}" }}]')

    code, value = run(capsys, setup)

    assert code == 0, value
    assert entry.exists()
    assert outcomes(value)["job-a"] == ("kept", "argv/unknown", f"pid={child.pid} field=cmdline")


def test_given_an_unreadable_owner_when_applied_then_argv_unknown_names_the_owner_field(
    setup, children, capsys, monkeypatch
):
    entry = old_entry(setup, "job-a")
    child = children.start()
    unreadable(monkeypatch, child.pid, "username" if sys.platform == "win32" else "uids")
    write(setup, require='["not-argv"]')

    code, value = run(capsys, setup)

    assert code == 0, value
    assert entry.exists()
    assert outcomes(value)["job-a"] == ("kept", "argv/unknown", f"pid={child.pid} field=owner")


def test_given_basetemp_dot_from_an_unreadable_cwd_when_applied_then_argv_unknown_names_cwd(
    setup, script_children, capsys, monkeypatch
):
    entry = old_entry(setup, "job-a")
    child = script_children.start("--basetemp=.")
    unreadable(monkeypatch, child.pid, "cwd")
    write(setup, require='["not-argv"]')

    code, value = run(capsys, setup)

    assert code == 0, value
    assert entry.exists()
    assert outcomes(value)["job-a"] == ("kept", "argv/unknown", f"pid={child.pid} field=cwd")


def test_given_an_absolute_alias_from_an_unreadable_cwd_when_applied_then_named_and_rest_go(
    setup, script_children, capsys, monkeypatch
):
    named = old_entry(setup, "job-named")
    stale = old_entry(setup, "job-stale")
    alias = alias_to(setup, named)
    child = script_children.start(f"--basetemp={alias}", "-v")
    unreadable(monkeypatch, child.pid, "cwd")
    write(setup, require='["not-argv"]')

    code, value = run(capsys, setup)

    assert code == 0, value
    assert named.exists()
    assert not stale.exists(), outcomes(value)
    assert outcomes(value)["job-named"] == ("kept", "argv/named", f"pid={child.pid}")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zombies only")
def test_given_a_zombie_that_named_the_candidate_when_applied_then_it_counts_as_gone(
    setup, children, capsys, monkeypatch
):
    entry = old_entry(setup, "job-a")
    child = children.start(f"--basetemp={entry}")
    child.kill()
    deadline = time.monotonic() + 5
    while psutil.Process(child.pid).status() != psutil.STATUS_ZOMBIE:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    unreadable(monkeypatch, child.pid, "cmdline")
    write(setup, require='["not-argv"]')

    code, value = run(capsys, setup)

    assert code == 0, value
    assert not entry.exists(), outcomes(value)


@pytest.mark.parametrize("dry_run", [False, True], ids=["apply", "dry-run"])
def test_given_a_process_that_names_the_candidate_after_the_first_proof_then_the_reproof_keeps_it(
    setup, children, capsys, monkeypatch, dry_run
):
    entry = old_entry(setup, "job-late")
    real = classes.AgeResidueClass.prove
    reproofs = []

    def prove(self, candidate, ctx, *, path=None, **options):
        if path is not None and not reproofs:
            reproofs.append(path)
            children.start(f"--basetemp={candidate.path}")
        return real(self, candidate, ctx, path=path, **options)

    monkeypatch.setattr(classes.AgeResidueClass, "prove", prove)
    write(setup)

    code, value = run(capsys, setup, *(["--dry-run"] if dry_run else []))

    assert code == 0, value
    assert len(reproofs) == 1
    if not dry_run:
        assert reproofs[0] != entry, "apply re-proves the moved path, after quarantine"
    assert entry.exists()
    assert (entry / "sub" / "data.bin").exists()
    action, stage, _ = outcomes(value)["job-late"]
    assert (action, stage) == ("kept", "argv/named")


def test_given_the_pass_own_command_line_when_it_names_a_candidate_then_kept_and_its_config_not(
    setup, capsys, tmp_path
):
    own = old_entry(setup, "job-own")
    other = old_entry(setup, "job-other")
    write(setup)
    code = textwrap.dedent(
        """
        import json, sys, psutil
        from host_hygiene import proof
        me = psutil.Process()
        proof.PROCESS_SOURCE = lambda: [me]
        from host_hygiene.cli import main
        raise SystemExit(main(["run", "--pass", "fast", "--config", sys.argv[1]]))
        """
    )
    done = subprocess.run(
        [sys.executable, "-c", code, setup.file.name, f"--note={own}"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert done.returncode == 0, done.stderr
    value = json.loads(done.stdout)
    assert own.exists()
    assert not other.exists(), outcomes(value)
    assert outcomes(value)["job-own"][:2] == ("kept", "argv/named")


def test_given_not_argv_in_require_when_config_check_then_accepted(setup, capsys):
    write(setup)

    code, value = cli_json(capsys, "config", "check", "--config", str(setup.file))

    assert code == 0
    assert value["ok"] is True

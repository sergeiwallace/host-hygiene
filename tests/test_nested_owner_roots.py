"""An owner-root class with `nested = true` reaps dead owner roots inside a live owner root."""

from __future__ import annotations

from conftest import OWNER_ROOT_PASS, cli_json, run_cli

from host_hygiene import owner, pytest_plugin

NESTED_PASS = OWNER_ROOT_PASS.replace("grace_seconds = 0", "grace_seconds = 0\nnested = true")


def _session_with_nested_roots(setup, children):
    session = children.start()
    parent = owner.create_root(setup.root, label="session", pid=session.pid, producer="test")
    leg = children.start()
    dead = owner.create_root(parent, label="cx", pid=leg.pid, producer="host-hygiene-cli")
    (dead / "leg.log").write_text("left by a killed leg")
    children.stop(leg)
    runner = children.start()
    live = owner.create_root(
        parent, label=pytest_plugin.LABEL, pid=runner.pid, producer=pytest_plugin.PRODUCER
    )
    (live / "basetemp.txt").write_text("in use")
    return parent, dead, live


def _run(capsys, setup, *extra: str) -> dict:
    code, value = cli_json(capsys, "run", "--pass", "fast", *extra, "--config", str(setup.file))
    assert code == 0
    return value["classes"][0]


def test_given_nested_true_when_a_pass_runs_then_only_the_dead_nested_root_is_reaped(
    setup, children, capsys
):
    setup.write(NESTED_PASS)
    parent, dead, live = _session_with_nested_roots(setup, children)

    report = _run(capsys, setup)

    assert not dead.exists()
    assert live.exists()
    assert parent.exists()
    assert report["reclaimed"] == 1
    assert report["refused"] == {"owner/alive": 2}


def test_given_nested_true_when_the_cli_dry_run_runs_then_it_plans_only_the_dead_nested_root(
    setup, children, capsys
):
    setup.write(NESTED_PASS)
    parent, dead, live = _session_with_nested_roots(setup, children)

    report = _run(capsys, setup, "--dry-run")

    assert report["plan"] == [str(dead)]
    assert dead.exists() and live.exists() and parent.exists()


def test_given_no_nested_key_when_a_pass_runs_then_nested_roots_are_not_candidates(
    setup, children, capsys
):
    setup.write(OWNER_ROOT_PASS)
    parent, dead, live = _session_with_nested_roots(setup, children)

    report = _run(capsys, setup)

    assert dead.exists() and live.exists() and parent.exists()
    assert report["reclaimed"] == 0
    assert report["refused"] == {"owner/alive": 1}


def test_given_a_resident_process_in_a_dead_nested_root_then_it_is_kept_by_residency(
    setup, children, capsys
):
    setup.write(NESTED_PASS)
    parent, dead, _ = _session_with_nested_roots(setup, children)
    children.start(cwd=dead)

    report = _run(capsys, setup)

    assert dead.exists() and parent.exists()
    assert report["refused"] == {"owner/alive": 2, "residency/resident": 1}


def test_given_an_exit_event_naming_a_nested_owner_then_it_reaps_that_root(setup, children, capsys):
    setup.write(NESTED_PASS.replace("grace_seconds = 0", "grace_seconds = 1"))
    session = children.start()
    parent = owner.create_root(setup.root, label="session", pid=session.pid, producer="test")
    leg = children.start()
    dead = owner.create_root(parent, label="cx", pid=leg.pid, producer="host-hygiene-cli")
    children.stop(leg)

    code, value = cli_json(
        capsys, "event", "session-end", "--pid", str(leg.pid), "--config", str(setup.file)
    )

    assert code == 0
    assert value["passes"][0]["outcome"] == "completed"
    assert not dead.exists()
    assert parent.exists()


def test_given_a_non_boolean_nested_key_then_config_check_refuses_it(setup, capsys):
    setup.write(NESTED_PASS.replace("nested = true", 'nested = "yes"'))

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "nested must be true or false" in err

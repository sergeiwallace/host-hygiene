"""Leftover processes of a dead owner, ended one proved pid at a time."""

from __future__ import annotations

import dataclasses
import json
import os
import sys

import psutil
import pytest
from conftest import alive, dead_owner_root, toml_path

from host_hygiene import owner, process
from host_hygiene.classes import DeadSince, OwnerProcessClass, RunContext
from host_hygiene.proof import Visibility
from host_hygiene.run import run_pass

LEFTOVERS = """
[[class]]
name = "leftovers"
kind = "owner-process"
roots = ["tmp"]
grace_seconds = 0
term_seconds = 5

[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = 0

[[pass]]
name = "fast"
classes = ["leftovers", "scratch"]
every_seconds = 300
on = ["session-end"]
"""

NO_BROKER_ON_MACOS = "macOS: no race-free process handle; signalling needs a broker"


def _refused(result, name: str) -> dict:
    return next(c for c in result.classes if c["class"] == name)["refused"]


def _context(config) -> RunContext:
    visible = Visibility("visible", "", 1, 0)
    return RunContext(
        config, __import__("time").time(), visible, False, DeadSince.load(config.package.state_dir)
    )


def test_given_a_marked_sleeper_in_a_dead_owner_root_then_it_is_ended_and_the_root_reaped(
    setup, children
):
    if sys.platform == "darwin":
        pytest.skip(NO_BROKER_ON_MACOS)
    setup.write(LEFTOVERS)
    root, owner_process = dead_owner_root(setup, children)
    leftover = children.start(cwd=root, marker=root)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    leftover.wait(timeout=10)
    assert not alive(leftover)
    assert not root.exists()
    assert next(c for c in result.classes if c["class"] == "leftovers")["reclaimed"] == 1


def test_given_a_resident_sleeper_without_the_marker_then_it_and_the_root_are_kept(setup, children):
    setup.write(LEFTOVERS)
    root, owner_process = dead_owner_root(setup, children)
    resident = children.start(cwd=root)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert alive(resident)
    assert root.exists()
    assert _refused(result, "leftovers") == {"process/no-marker": 1}
    assert _refused(result, "scratch") == {"residency/resident": 1}


def test_given_a_live_owner_with_a_marked_sleeper_then_the_sleeper_is_left_running(setup, children):
    setup.write(LEFTOVERS)
    root, _ = dead_owner_root(setup, children)
    leftover = children.start(cwd=root, marker=root)

    run_pass(setup.load(), "fast")

    assert alive(leftover)
    assert root.exists()


def test_given_a_candidate_whose_start_token_is_altered_then_it_is_left_running(setup, children):
    setup.write(LEFTOVERS)
    root, owner_process = dead_owner_root(setup, children)
    leftover = children.start(cwd=root, marker=root)
    children.stop(owner_process)
    config = setup.load()
    engine = OwnerProcessClass(config.classes["leftovers"])
    ctx = _context(config)
    found = [c for c in engine.candidates(ctx) if c.pid == leftover.pid]
    altered = dataclasses.replace(found[0], start_token=found[0].start_token + 1)

    outcome = process.terminate(
        altered, lambda: engine.prove(altered, ctx), apply=True, term_seconds=1
    )

    assert outcome.action == "kept"
    assert outcome.proof.reason == "token-changed"
    assert alive(leftover)


def test_given_a_process_of_another_user_then_it_is_left_running_and_refused(setup, children):
    if sys.platform == "win32":
        pytest.skip("Windows: no stable other-user process with a readable start time")
    init = psutil.Process(1)
    if init.uids().real == os.getuid():
        pytest.skip("pid 1 runs as this user here, so there is no other-user process to test")
    setup.write(LEFTOVERS)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    config = setup.load()
    engine = OwnerProcessClass(config.classes["leftovers"])
    candidate = process.ProcessCandidate(1, owner.start_token(1) or 0, root, "leftovers")

    proof = engine.prove(candidate, _context(config))

    assert proof.reason == "other-user"
    assert psutil.pid_exists(1)


def test_given_a_marked_sleeper_that_left_the_owner_session_then_it_and_the_root_are_kept(
    setup, children
):
    if not hasattr(os, "setsid"):
        pytest.skip("Windows: no POSIX sessions")
    setup.write(LEFTOVERS)
    root, owner_process = dead_owner_root(setup, children)
    daemon = children.start("--setsid", cwd=root, marker=root)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert alive(daemon)
    assert root.exists()
    assert _refused(result, "leftovers") == {"process/left-session": 1}


def test_given_a_marked_sleeper_whose_exe_is_on_the_keep_list_then_it_is_kept(setup, children):
    keep = toml_path(psutil.Process().exe())
    setup.write(LEFTOVERS, package=f'signal_keep_exe = ["{keep}"]')
    root, owner_process = dead_owner_root(setup, children)
    leftover = children.start(cwd=root, marker=root)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert alive(leftover)
    assert root.exists()
    assert _refused(result, "leftovers") == {"process/keep-exe": 1}


def test_given_the_macos_route_without_a_brokered_owner_then_nothing_is_signalled(setup, children):
    setup.write(LEFTOVERS)
    root, owner_process = dead_owner_root(setup, children)
    leftover = children.start(cwd=root, marker=root)
    children.stop(owner_process)
    config = setup.load()
    engine = OwnerProcessClass(config.classes["leftovers"])
    ctx = _context(config)
    candidate = next(c for c in engine.candidates(ctx) if c.pid == leftover.pid)

    outcome = process.terminate(
        candidate,
        lambda: engine.prove(candidate, ctx),
        apply=True,
        term_seconds=1,
        broker=[sys.executable, "-c", "raise SystemExit(0)"],
        platform="darwin",
    )

    assert outcome.action == "kept"
    assert outcome.proof.reason == "legacy-unbrokered"
    assert alive(leftover)


def test_given_the_macos_route_with_a_brokered_owner_then_the_broker_gets_the_full_request(
    setup, children, tmp_path
):
    setup.write(LEFTOVERS)
    owner_process = children.start()
    root = owner.create_root(
        setup.root,
        label="brokered",
        pid=owner_process.pid,
        producer="test",
        broker_ref={"job": "opaque"},
    )
    leftover = children.start(cwd=root, marker=root)
    children.stop(owner_process)
    config = setup.load()
    engine = OwnerProcessClass(config.classes["leftovers"])
    ctx = _context(config)
    candidate = next(c for c in engine.candidates(ctx) if c.pid == leftover.pid)
    request = tmp_path / "request.json"
    broker = [
        sys.executable,
        "-c",
        f"import sys; open({str(request)!r}, 'w').write(sys.stdin.read())",
    ]

    outcome = process.terminate(
        candidate,
        lambda: engine.prove(candidate, ctx),
        apply=True,
        term_seconds=1,
        broker=broker,
        platform="darwin",
    )

    sent = json.loads(request.read_text())
    assert outcome.action == "terminated"
    assert sent["pid"] == leftover.pid
    assert sent["start_token"] == candidate.start_token
    assert sent["owner"]["broker_ref"] == {"job": "opaque"}
    assert sorted(sent) == ["owner", "pid", "start_token"]
    assert alive(leftover)


def test_given_the_root_replaced_before_the_broker_call_then_the_broker_is_not_called(
    setup, children, tmp_path
):
    setup.write(LEFTOVERS)
    owner_process = children.start()
    root = owner.create_root(
        setup.root, label="brokered", pid=owner_process.pid, producer="test", broker_ref={}
    )
    leftover = children.start(cwd=root, marker=root)
    children.stop(owner_process)
    config = setup.load()
    engine = OwnerProcessClass(config.classes["leftovers"])
    ctx = _context(config)
    candidate = next(c for c in engine.candidates(ctx) if c.pid == leftover.pid)
    moved = candidate.fence | {"st_ino": candidate.fence["st_ino"] + 1}
    replaced = dataclasses.replace(candidate, fence=moved)
    request = tmp_path / "request.json"
    broker = [sys.executable, "-c", f"open({str(request)!r}, 'w').write('called')"]

    outcome = process.terminate(
        replaced,
        lambda: engine.prove(replaced, ctx),
        apply=True,
        term_seconds=1,
        broker=broker,
        platform="darwin",
    )

    assert outcome.action == "kept"
    assert outcome.proof.reason == "root-changed"
    assert not request.exists()


def test_given_an_owner_record_without_a_session_id_then_the_candidate_is_refused(setup, children):
    if not hasattr(os, "getsid"):
        pytest.skip("Windows: no POSIX sessions")
    setup.write(LEFTOVERS)
    root, owner_process = dead_owner_root(setup, children)
    record = root / owner.OWNER_FILE
    value = json.loads(record.read_text())
    value["sid"] = None
    record.write_text(json.dumps(value))
    leftover = children.start(cwd=root, marker=root)
    children.stop(owner_process)

    result = run_pass(setup.load(), "fast")

    assert alive(leftover)
    assert root.exists()
    assert _refused(result, "leftovers") == {"process/owner-sid-unknown": 1}

"""A large age-residue candidate costs one walk to prove, and a tree over an entry limit is
walked once and then kept by its remembered reason until it changes."""

from __future__ import annotations

import json
import os
import time

import pytest

from host_hygiene import classes, proof
from host_hygiene.run import run_pass

AGE_PASS = """
[[class]]
name = "residue"
kind = "age-residue"
roots = ["tmp"]
match = ["tmp*"]
min_age_seconds = 600
require = ["not-resident", "no-flock", "visible"]

[[pass]]
name = "fast"
classes = ["residue"]
every_seconds = 300
"""


def _age(path, seconds: float = 7200) -> None:
    then = time.time() - seconds
    os.utime(path, (then, then))


def _tree(top, files: int):
    (top / "sub").mkdir(parents=True)
    for index in range(files):
        (top / "sub" / f"f{index}").write_text("x")
    for path in [*top.rglob("*"), top / "sub", top]:
        _age(path)
    return top


def _residue(result) -> dict:
    return result.classes[0]


@pytest.fixture
def scans(monkeypatch):
    """Every directory listed, by path, so a test can tell whether a pass walked a tree."""
    seen: list[str] = []
    real = os.scandir

    def recording(path="."):
        seen.append(os.fspath(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", recording)
    return seen


def _walked(scans: list[str], top) -> bool:
    return any(path == str(top) or path.startswith(str(top) + os.sep) for path in scans)


def _memory(setup) -> dict:
    return json.loads((setup.state / "over-limit" / "residue.json").read_text(encoding="utf-8"))


def test_given_an_old_candidate_over_the_age_walk_limit_when_a_pass_runs_then_it_is_removed(
    setup, monkeypatch
):
    monkeypatch.setattr(classes, "AGE_ENTRY_LIMIT", 20)
    setup.write(AGE_PASS)
    big = _tree(setup.root / "tmpbig", 60)

    result = run_pass(setup.load(), "fast")

    assert _residue(result)["refused"] == {}
    assert _residue(result)["reclaimed"] == 1
    assert not big.exists()


def test_given_a_candidate_over_the_manifest_limit_when_passes_repeat_then_it_is_walked_once(
    setup, scans
):
    setup.write(AGE_PASS, package="manifest_limit = 10")
    big = _tree(setup.root / "tmpbig", 30)

    first = run_pass(setup.load(), "fast")
    scans.clear()
    started = time.monotonic()
    second = run_pass(setup.load(), "fast")
    took = time.monotonic() - started

    assert _residue(first)["refused"] == {"manifest/over-limit": 1}
    assert _residue(second)["refused"] == {"manifest/over-limit": 1}
    assert not _walked(scans, big)
    assert took < 1.0
    assert _memory(setup)[str(big)]["stage"] == "manifest"
    assert big.exists()


def test_given_a_remembered_over_limit_candidate_when_its_top_changes_then_it_is_walked_again(
    setup, scans
):
    setup.write(AGE_PASS, package="manifest_limit = 10")
    big = _tree(setup.root / "tmpbig", 30)
    run_pass(setup.load(), "fast")
    for name in os.listdir(big / "sub")[:25]:
        (big / "sub" / name).unlink()
    _age(big / "sub")
    os.utime(big, (time.time() - 7000, time.time() - 7000))
    scans.clear()

    result = run_pass(setup.load(), "fast")

    assert _walked(scans, big)
    assert _residue(result)["reclaimed"] == 1
    assert not big.exists()
    assert _memory(setup) == {}


def test_given_a_remembered_over_limit_candidate_when_the_limit_is_raised_then_it_is_removed(
    setup,
):
    setup.write(AGE_PASS, package="manifest_limit = 10")
    big = _tree(setup.root / "tmpbig", 30)
    run_pass(setup.load(), "fast")
    setup.write(AGE_PASS, package="manifest_limit = 1000")

    result = run_pass(setup.load(), "fast")

    assert _residue(result)["reclaimed"] == 1
    assert not big.exists()


def test_given_a_candidate_over_the_flock_file_limit_when_passes_repeat_then_it_is_walked_once(
    setup, scans, monkeypatch
):
    monkeypatch.setattr(proof, "FLOCK_FILE_LIMIT", 10)
    setup.write(AGE_PASS)
    big = _tree(setup.root / "tmpbig", 30)

    first = run_pass(setup.load(), "fast")
    scans.clear()
    second = run_pass(setup.load(), "fast")

    assert _residue(first)["refused"] == {"flock/over-limit": 1}
    assert _residue(second)["refused"] == {"flock/over-limit": 1}
    assert not _walked(scans, big)
    assert big.exists()


def test_given_an_unreadable_tree_when_passes_repeat_then_it_is_walked_every_pass(setup, scans):
    if not hasattr(os, "getuid") or os.getuid() == 0:
        pytest.skip("POSIX permissions as a non-root user")
    setup.write(AGE_PASS)
    big = _tree(setup.root / "tmpbig", 3)
    os.chmod(big / "sub", 0o000)
    try:
        run_pass(setup.load(), "fast")
        scans.clear()
        second = run_pass(setup.load(), "fast")
    finally:
        os.chmod(big / "sub", 0o700)

    assert _residue(second)["refused"] == {"manifest/unknown": 1}
    assert _walked(scans, big)

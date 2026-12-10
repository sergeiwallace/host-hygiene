"""The pytest plugin: an inner run gets an owner root, and a fast pass reaps it after exit."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

from conftest import OWNER_ROOT_PASS, toml_path

from host_hygiene import owner
from host_hygiene.run import run_pass

INNER = """
import json, os

def test_inner(tmp_path):
    with open(os.environ["HH_REPORT"], "w") as handle:
        json.dump({"pid": os.getpid(), "tmp_path": str(tmp_path)}, handle)
"""


def test_given_an_inner_pytest_run_then_its_owner_root_is_owned_by_it_and_reaped_after_exit(
    setup,
):
    scratch = setup.root
    project = setup.tmp_path / "inner"
    project.mkdir()
    (project / "pytest.ini").write_text("[pytest]\n")
    (project / "test_inner.py").write_text(textwrap.dedent(INNER))
    report = setup.tmp_path / "report.json"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "HH_"))}
    env.update({"TMPDIR": str(scratch), "TEMP": str(scratch), "TMP": str(scratch)})
    env["HH_REPORT"] = str(report)

    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(project)],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert done.returncode == 0, done.stdout + done.stderr
    seen = json.loads(report.read_text())
    root = Path(seen["tmp_path"]).parents[1]
    assert root.parent == scratch
    record = owner.read_record(root)
    assert record is not None
    assert record.pid == seen["pid"]
    setup.write(OWNER_ROOT_PASS)
    assert toml_path(scratch) in setup.file.read_text()

    result = run_pass(setup.load(), "fast")

    assert result.outcome == "completed"
    assert not root.exists()

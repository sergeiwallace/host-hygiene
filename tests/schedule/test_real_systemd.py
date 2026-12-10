"""Read-only checks against a real systemd user manager, when this host has one."""

from __future__ import annotations

import shutil
import subprocess
import sys

import pytest

from host_hygiene.schedule.native import install


def _user_bus_reason() -> str:
    if not sys.platform.startswith("linux"):
        return "not a Linux host"
    if shutil.which("systemctl") is None:
        return "systemctl is not installed"
    probe = subprocess.run(
        ["systemctl", "--user", "show", "--property=Version"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return (
        "" if probe.returncode == 0 else f"systemctl --user reaches no bus: {probe.stderr.strip()}"
    )


@pytest.fixture
def isolated_config(tmp_path, monkeypatch):
    reason = _user_bus_reason()
    if reason:
        pytest.skip(reason)
    config_home = tmp_path / "xdg-config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))
    return config_home


def test_given_real_user_bus_when_dry_run_installed_then_probe_passes_and_nothing_written(
    isolated_config, pass_table
):
    result = install(pass_table, "linux", label_prefix="host-hygiene-test", dry_run=True)

    assert result.state == "installed"
    assert result.reason == "dry-run"
    assert all(path.startswith(str(isolated_config)) for path in result.written)
    assert not isolated_config.exists()

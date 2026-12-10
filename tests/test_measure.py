"""measure.read gives df-formula bytes and fails to unknown with pressure 100."""

from __future__ import annotations

import os
import shutil
import sys

from conftest import cli_json

from host_hygiene import measure


def test_given_a_real_directory_when_read_then_bytes_follow_the_df_formula(tmp_path):
    reading = measure.read(tmp_path)

    assert reading.status == "ok"
    if sys.platform == "win32":
        usage = shutil.disk_usage(tmp_path)
        assert reading.bytes_total == usage.total
    else:
        stats = os.statvfs(tmp_path)
        block = stats.f_frsize or stats.f_bsize
        used = (stats.f_blocks - stats.f_bfree) * block
        avail = stats.f_bavail * block
        assert abs(reading.bytes_pct - 100.0 * used / (used + avail)) < 1.0
    assert 0.0 <= reading.bytes_pct <= 100.0


def test_given_a_reading_when_pressure_is_asked_then_it_is_the_max_of_supported_dimensions(
    tmp_path,
):
    reading = measure.read(tmp_path)

    dimensions = [reading.bytes_pct]
    if reading.inodes_pct is not None:
        dimensions.append(reading.inodes_pct)
    if reading.quota.pct is not None:
        dimensions.append(reading.quota.pct)
    if reading.quota.status == "unreadable":
        assert reading.pressure_pct == 100.0
    else:
        assert reading.pressure_pct == max(dimensions)


def test_given_a_missing_path_when_read_then_status_is_unknown_with_errno_and_pressure_100(
    tmp_path,
):
    reading = measure.read(tmp_path / "missing")

    assert reading.status == "unknown"
    assert reading.reason == "ENOENT"
    assert reading.pressure_pct == 100.0


def test_given_the_cli_when_measure_runs_on_a_missing_path_then_it_exits_1_with_unknown(
    tmp_path, capsys
):
    code, value = cli_json(capsys, "measure", str(tmp_path / "missing"), "--json")

    assert code == 1
    assert value["status"] == "unknown"
    assert value["pressure_pct"] == 100.0

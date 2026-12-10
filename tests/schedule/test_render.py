"""Golden renders of one pass table for every platform."""

from __future__ import annotations

from pathlib import Path

import pytest

from host_hygiene.schedule.native import PassSpec, render

GOLDEN = Path(__file__).parent / "golden"
EXPECTED_FILES = {
    "linux": [
        "host-hygiene-daily.service",
        "host-hygiene-daily.timer",
        "host-hygiene-fast.service",
        "host-hygiene-fast.timer",
    ],
    "macos": ["io.github.host-hygiene.daily.plist", "io.github.host-hygiene.fast.plist"],
    "windows": ["host-hygiene-daily.xml", "host-hygiene-fast.xml"],
}


def _normalised(text: str, home: Path) -> bytes:
    return text.replace(str(home), "{home}").encode("utf-8")


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
def test_given_shared_pass_table_when_rendered_then_matches_golden_bytes(
    platform, home, pass_table
):
    rendered = render(pass_table, platform)

    assert sorted(rendered) == EXPECTED_FILES[platform]
    for filename, text in rendered.items():
        assert _normalised(text, home) == (GOLDEN / platform / filename).read_bytes(), filename


def test_given_special_argv_when_rendered_for_linux_then_exec_start_quoted_per_systemd(
    home,
):
    spec = PassSpec("quoted", 60, ("/opt/x y/python", 'say "hi"', "back\\slash", "100%", "$HOME"))

    service = render([spec], "linux")["host-hygiene-quoted.service"]

    assert (
        'ExecStart="/opt/x y/python" "say \\"hi\\"" "back\\\\slash" "100%%" "$$HOME"\n' in service
    )


def test_given_special_argv_when_rendered_for_windows_then_arguments_xml_escaped(
    home,
):
    spec = PassSpec("quoted", 60, ("C:\\Program Files\\py.exe", "a b", "x&y", 'q"t'))

    task = render([spec], "windows")["host-hygiene-quoted.xml"]

    assert "<Command>C:\\Program Files\\py.exe</Command>" in task
    assert '<Arguments>"a b" x&amp;y q\\"t</Arguments>' in task


def test_given_custom_prefix_when_rendered_then_every_platform_uses_it(home):
    spec = PassSpec("one", 600, ("/bin/true",))

    assert sorted(render([spec], "linux", label_prefix="acme")) == [
        "acme-one.service",
        "acme-one.timer",
    ]
    assert list(render([spec], "macos", label_prefix="com.example.acme")) == [
        "com.example.acme.one.plist"
    ]
    assert list(render([spec], "windows", label_prefix="acme")) == ["acme-one.xml"]


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
@pytest.mark.parametrize("bad_name", ["Fast", "fast_pass", "fast pass", "", "../escape"])
def test_given_invalid_pass_name_when_rendered_then_value_error(platform, bad_name, home):
    with pytest.raises(ValueError, match="pass name"):
        render([PassSpec(bad_name, 300, ("/bin/true",))], platform)


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
@pytest.mark.parametrize("every", [59, 0, -1, True])
def test_given_interval_below_sixty_seconds_when_rendered_then_value_error(platform, every, home):
    with pytest.raises(ValueError, match="every_seconds"):
        render([PassSpec("fast", every, ("/bin/true",))], platform)


def test_given_duplicate_pass_names_when_rendered_then_value_error(home):
    spec = PassSpec("fast", 300, ("/bin/true",))
    with pytest.raises(ValueError, match="more than once"):
        render([spec, spec], "linux")


def test_given_empty_argv_when_rendered_then_value_error(home):
    with pytest.raises(ValueError, match="argv"):
        render([PassSpec("fast", 300, ())], "linux")


def test_given_interval_over_31_days_when_rendered_for_windows_then_value_error(home):
    with pytest.raises(ValueError, match="31 days"):
        render([PassSpec("slow", 32 * 86400, ("/bin/true",))], "windows")


def test_given_invalid_label_prefix_when_rendered_then_value_error(home):
    with pytest.raises(ValueError, match="label prefix"):
        render([PassSpec("fast", 300, ("/bin/true",))], "linux", label_prefix="../evil")

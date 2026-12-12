"""Every backend schedules a pass's first run relative to its own activation, never to boot.

A systemd timer whose only first-run trigger is ``OnBootSec`` and whose repeat is
``OnUnitActiveSec`` never fires when the timer starts after its boot offset (a user manager
started late, a reboot followed by a later login): the boot offset has already passed and the
service has never been active, so the timer reads ``elapsed`` with no next elapse.
"""

from __future__ import annotations

import plistlib
import xml.etree.ElementTree as ET

import pytest

from host_hygiene.schedule.native import PassSpec, render

ACTIVATION_RELATIVE = ("OnActiveSec", "OnStartupSec")
TASK = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
DEFECTIVE_TIMER = (
    "[Timer]\nOnBootSec=2min\nOnUnitActiveSec=300s\nPersistent=true\nUnit=x.service\n"
)


def _timer_settings(text: str) -> dict[str, str]:
    section = ""
    found: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("["):
            section = line
        elif section == "[Timer]" and "=" in line:
            key, value = line.split("=", 1)
            found[key] = value
    return found


def activation_triggers(timer_text: str) -> list[str]:
    settings = _timer_settings(timer_text)
    return [f"{key}={settings[key]}" for key in ACTIVATION_RELATIVE if key in settings]


def test_given_a_pass_when_linux_renders_its_timer_then_it_has_an_activation_relative_trigger(
    home, pass_table
):
    rendered = render(pass_table, "linux")

    timers = {name: text for name, text in rendered.items() if name.endswith(".timer")}
    assert timers
    for name, text in timers.items():
        assert activation_triggers(text) == ["OnActiveSec=2min"], name
        assert "OnBootSec" not in _timer_settings(text), name
        assert _timer_settings(text)["OnUnitActiveSec"].endswith("s"), name


def test_given_a_timer_with_only_boot_and_unit_active_triggers_when_checked_then_it_fails():
    assert activation_triggers(DEFECTIVE_TIMER) == []


def test_given_a_pass_when_macos_renders_it_then_the_first_run_is_at_load(home, pass_table):
    for name, text in render(pass_table, "macos").items():
        document = plistlib.loads(text.encode("utf-8"))

        assert document["RunAtLoad"] is True, name
        assert isinstance(document["StartInterval"], int), name


@pytest.mark.parametrize("on_logon", [False, True])
def test_given_a_pass_when_windows_renders_it_then_the_first_run_is_at_registration(
    home, on_logon
):
    spec = PassSpec("fast", 300, ("C:\\py.exe", "-m", "host_hygiene"), on_logon=on_logon)

    text = render([spec], "windows")["host-hygiene-fast.xml"]
    triggers = ET.fromstring(text.replace('encoding="UTF-16"', "")).find(f"{TASK}Triggers")

    names = [child.tag.removeprefix(TASK) for child in triggers]
    assert "RegistrationTrigger" in names
    assert "BootTrigger" not in names
    registration = triggers.find(f"{TASK}RegistrationTrigger")
    assert registration.findtext(f"{TASK}Enabled") == "true"

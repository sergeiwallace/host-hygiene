"""Scheduler entry points the CLI calls; the native renderers implement them."""

from __future__ import annotations

from host_hygiene.config import Config

NOT_BUILT = "native scheduler renderers are not part of this build"


def render(config: Config, *, platform: str | None = None) -> dict[str, str]:
    raise NotImplementedError(NOT_BUILT)


def install(config: Config, *, platform: str | None = None) -> dict[str, object]:
    raise NotImplementedError(NOT_BUILT)


def remove(config: Config) -> dict[str, object]:
    raise NotImplementedError(NOT_BUILT)


def status(config: Config) -> dict[str, object]:
    raise NotImplementedError(NOT_BUILT)


def kick(config: Config, pass_name: str) -> dict[str, object]:
    raise NotImplementedError(NOT_BUILT)

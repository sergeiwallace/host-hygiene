"""Proof-gated host hygiene for Linux, macOS and Windows."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("host-hygiene")
except PackageNotFoundError:
    __version__ = "0.0.0"

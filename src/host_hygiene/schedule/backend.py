"""The interface each OS scheduler backend implements."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from pathlib import Path

from host_hygiene.schedule.model import PASS_NAME, Command, CommandResult, PassSpec


class Backend(ABC):
    def effective_prefix(self, label_prefix: str) -> str:
        return label_prefix

    @abstractmethod
    def unit_dir(self) -> Path: ...

    @abstractmethod
    def filenames(self, name: str, prefix: str) -> tuple[str, ...]: ...

    @abstractmethod
    def render_pass(self, spec: PassSpec, prefix: str) -> dict[str, str]: ...

    @abstractmethod
    def label(self, name: str, prefix: str) -> str: ...

    @abstractmethod
    def probe(self) -> tuple[str, ...]: ...

    @abstractmethod
    def activate(self, names: Sequence[str], prefix: str) -> list[Command]: ...

    @abstractmethod
    def deactivate(self, names: Sequence[str], prefix: str) -> list[Command]: ...

    @abstractmethod
    def status_command(self, name: str, prefix: str) -> tuple[str, ...]: ...

    @abstractmethod
    def parse_status(self, result: CommandResult) -> tuple[bool, str, str]: ...

    @abstractmethod
    def kick_command(self, name: str, prefix: str) -> tuple[str, ...]: ...

    def encode(self, text: str) -> bytes:
        return text.encode("utf-8")

    def extra_dirs(self) -> tuple[Path, ...]:
        return ()

    def installed(self, prefix: str) -> dict[str, list[Path]]:
        directory = self.unit_dir()
        found: dict[str, list[Path]] = {}
        if not directory.is_dir():
            return found
        for path in sorted(directory.iterdir()):
            name = self.name_of(path.name, prefix)
            if name is not None and path.is_file():
                found.setdefault(name, []).append(path)
        return found

    def name_of(self, filename: str, prefix: str) -> str | None:
        for suffix in self.suffixes():
            head = f"{prefix}{self.separator()}"
            if filename.startswith(head) and filename.endswith(suffix):
                name = filename[len(head) : len(filename) - len(suffix)]
                if PASS_NAME.fullmatch(name) and filename in self.filenames(name, prefix):
                    return name
        return None

    @abstractmethod
    def suffixes(self) -> tuple[str, ...]: ...

    def separator(self) -> str:
        return "-"

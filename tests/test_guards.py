"""Static guards: only delete.py removes files, only process.py signals, nothing selects by name."""

from __future__ import annotations

import ast
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "host_hygiene"
REMOVERS = {"unlink", "rmdir", "rmtree", "removedirs", "SetFileInformationByHandle"}
REMOVER_NAMES = REMOVERS | {"remove", "DeleteFileW", "RemoveDirectoryW"}
SIGNALLERS = {"kill", "killpg", "terminate", "send_signal", "pidfd_send_signal"}
SIGNALLER_NAMES = SIGNALLERS | {"TerminateProcess"}
SELECTORS = {"name", "cmdline"}
PATTERN_TOOLS = {"pkill", "pgrep", "killall", "taskkill"}
SANCTIONED_ENTRIES = {("process", "terminate")}
RESIDENCY_NAME_READS = {
    ("proof.py", "_named_child"),
    ("proof.py", "_parent_matches"),
    ("proof.py", "_label"),
    ("classes.py", "_command_line"),
}


def _modules():
    for path in sorted(PACKAGE.rglob("*.py")):
        yield path, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _called(node: ast.Call) -> tuple[str | None, str | None]:
    func = node.func
    if isinstance(func, ast.Attribute):
        owner = func.value.id if isinstance(func.value, ast.Name) else None
        return owner, func.attr
    if isinstance(func, ast.Name):
        return None, func.id
    return None, None


def _attribute_names(tree: ast.AST) -> set[str]:
    return {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}


def _hits(tree: ast.AST, attributes: set[str], names: set[str]) -> list[str]:
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            owner, called = _called(node)
            if (owner, called) in SANCTIONED_ENTRIES:
                continue
            if called in attributes or (called == "remove" and owner == "os"):
                hits.append(f"{owner}.{called}:{node.lineno}")
            elif owner is None and called in names:
                hits.append(f"{called}:{node.lineno}")
        if isinstance(node, ast.ImportFrom):
            hits.extend(f"import {a.name}" for a in node.names if a.name in names)
        if isinstance(node, ast.Attribute) and node.attr in names - attributes - {"remove"}:
            hits.append(f".{node.attr}:{node.lineno}")
    return hits


def test_given_every_module_but_delete_when_parsed_then_none_removes_a_file():
    found = {
        str(path.relative_to(PACKAGE)): _hits(tree, REMOVERS, REMOVER_NAMES)
        for path, tree in _modules()
        if path.name != "delete.py"
    }

    assert {k: v for k, v in found.items() if v} == {}


def test_given_every_module_but_process_when_parsed_then_none_signals_a_process():
    found = {
        str(path.relative_to(PACKAGE)): _hits(tree, SIGNALLERS, SIGNALLER_NAMES)
        for path, tree in _modules()
        if path.name != "process.py"
    }

    assert {k: v for k, v in found.items() if v} == {}


def _inside(tree: ast.AST, file: str, functions: set[tuple[str, str]]) -> set[int]:
    return {
        id(node)
        for function in ast.walk(tree)
        if isinstance(function, ast.FunctionDef) and (file, function.name) in functions
        for node in ast.walk(function)
    }


def test_given_every_module_when_parsed_then_none_selects_a_process_by_name_or_pattern():
    hits = []
    for path, tree in _modules():
        allowed = _inside(tree, path.name, RESIDENCY_NAME_READS)
        for node in ast.walk(tree):
            if id(node) in allowed:
                continue
            if isinstance(node, ast.Call) and not node.args:
                _, called = _called(node)
                if called in SELECTORS and isinstance(node.func, ast.Attribute):
                    hits.append(f"{path.name}:{node.lineno}:{called}()")
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value in PATTERN_TOOLS:
                    hits.append(f"{path.name}:{node.lineno}:{node.value}")

    assert hits == []


def test_given_the_process_module_when_parsed_then_no_group_signal_reaches_a_candidate():
    tree = ast.parse((PACKAGE / "process.py").read_text(encoding="utf-8"))
    offenders = []
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef) or function.name == "_end_own_child":
            continue
        for node in ast.walk(function):
            if isinstance(node, ast.Call) and _called(node)[1] == "killpg":
                offenders.append(f"{function.name}:{node.lineno}")

    assert offenders == []
    assert "killpg" in _attribute_names(tree)


RENAMERS = {"replace", "rename", "renames"}
STATE_REPLACE = {("state.py", "replace_file")}


def test_given_every_module_but_delete_when_parsed_then_only_the_state_helper_renames_files():
    hits = []
    for path, tree in _modules():
        if path.name == "delete.py":
            continue
        allowed = _inside(tree, path.name, STATE_REPLACE)
        for node in ast.walk(tree):
            if id(node) in allowed or not isinstance(node, ast.Call):
                continue
            owner, called = _called(node)
            if (owner, called) in {("os", name) for name in RENAMERS} | {("shutil", "move")}:
                hits.append(f"{path.name}:{node.lineno}:{owner}.{called}")

    assert hits == []

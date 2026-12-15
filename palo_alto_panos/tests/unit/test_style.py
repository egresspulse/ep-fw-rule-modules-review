"""Unit tests for the house rules on the text of the module itself.

PYTHON.md and A.3 of the statement of work bind every Python line of the
source and of the tests to 88 characters, and the repository rules bind every
file to ASCII. Both are checked here as well as by the linters, so that a
plain `pytest` run fails on a breach without any tool configuration.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Iterator

MODULE_ROOT = Path(__file__).resolve().parents[2]
MAX_LINE = 88


def _files(*patterns: str) -> Iterator[Path]:
    """Yield the files of the module folder that match the patterns."""
    for pattern in patterns:
        for path in sorted(MODULE_ROOT.rglob(pattern)):
            if "__pycache__" in path.parts or ".pytest_cache" in path.parts:
                continue
            yield path


def test_every_python_line_is_at_most_88_characters() -> None:
    """A.3 and PYTHON.md: no line of src or tests is longer than 88."""
    long_lines = []
    for folder in ("src", "tests"):
        for path in sorted((MODULE_ROOT / folder).rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for number, line in enumerate(text.splitlines(), start=1):
                if len(line) > MAX_LINE:
                    long_lines.append(f"{path.name}:{number} ({len(line)})")
    assert long_lines == []


def test_every_file_of_the_module_is_ascii() -> None:
    """Repository rule: every file of the module holds ASCII only."""
    offenders = []
    for path in _files("*.py", "*.md", "*.json", "*.toml", "*.txt", ".flake8"):
        data = path.read_bytes()
        if not data.isascii():
            offenders.append(str(path.relative_to(MODULE_ROOT)))
    assert offenders == []


def test_every_function_and_class_has_a_docstring() -> None:
    """PYTHON.md (PEP 257), conformance finding 21: nested ones included."""
    missing = []
    for folder in ("src", "tests"):
        for path in sorted((MODULE_ROOT / folder).rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                kinds = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                if isinstance(node, kinds) and ast.get_docstring(node) is None:
                    missing.append(f"{path.name}:{node.lineno} {node.name}")
    assert missing == []


def test_annotations_use_the_typing_forms() -> None:
    """PYTHON.md: `List[str]`, `FrozenSet[str]`, `Optional[X]`, not builtins."""
    builtin = re.compile(r"(?<![\w.])(frozenset|list|dict|tuple|set|type)\[")
    union_none = re.compile(r"\w \| None\b")
    found = []
    for folder in ("src", "tests"):
        for path in sorted((MODULE_ROOT / folder).rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for number, line in enumerate(text.splitlines(), start=1):
                code = line.split("#", 1)[0]
                if builtin.search(code) or union_none.search(code):
                    found.append(f"{path.name}:{number}")
    assert found == []


def test_the_module_carries_its_own_pinned_test_requirements() -> None:
    """A.3, conformance C15: the module folder stands alone.

    The pinned test and lint tools live in the module's requirements-dev.txt;
    the repository's file only includes it.
    """
    pinned = (MODULE_ROOT / "requirements-dev.txt").read_text(encoding="ascii")
    lines = [line for line in pinned.splitlines() if line and line[0] != "#"]
    tools = {line.split("==")[0] for line in lines}
    assert {
        "pytest",
        "pytest-cov",
        "mypy",
        "ruff",
        "black",
        "flake8",
        "bandit",
    } <= tools
    assert all("==" in line for line in lines)
    root = MODULE_ROOT.parent / "requirements-dev.txt"
    if root.exists():
        # The repository's file pins nothing itself: every line includes one
        # module's own file, and this module's file is one of them.
        root_lines = root.read_text(encoding="ascii").splitlines()
        includes = [line.split() for line in root_lines if line.strip()]
        assert all(
            len(parts) == 2
            and parts[0] == "-r"
            and parts[1].endswith("/requirements-dev.txt")
            and parts[1].count("/") == 1
            for parts in includes
        ), includes
        assert ["-r", f"{MODULE_ROOT.name}/requirements-dev.txt"] in includes

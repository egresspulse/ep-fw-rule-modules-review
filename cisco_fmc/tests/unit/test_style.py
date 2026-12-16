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
from typing import Iterator, List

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
    # The pins are those of the Palo Alto module (the task's instruction);
    # the two modules stand alone and carry the same tool versions.
    sibling = MODULE_ROOT.parent / "palo_alto_panos" / "requirements-dev.txt"
    if sibling.exists():
        theirs = sibling.read_text(encoding="ascii").splitlines()
        assert [line for line in theirs if line and line[0] != "#"] == lines
    root = MODULE_ROOT.parent / "requirements-dev.txt"
    if _in_the_repository():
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
        # Each module folder that carries its own file is included exactly
        # once, and nothing else is: no missing module, no folder that does
        # not exist, no "./", "../" or "/" include, no duplicate line.
        included = sorted(parts[1].split("/")[0] for parts in includes)
        modules = sorted(
            path.parent.name
            for path in MODULE_ROOT.parent.glob("*/requirements-dev.txt")
        )
        assert included == modules, (included, modules)


REPO_ROOT = MODULE_ROOT.parent
# A --config or --append-config argument that names a .flake8 file: from
# the module folder flake8 reads the module's own .flake8, and the
# repository's .flake8 ignores E501 (review A2).
ROOT_FLAKE8_CONFIG = re.compile(r"--(?:append-)?config[= ]+\S*\.flake8")
SEMGREP_GATE = (
    "semgrep scan --config auto --severity WARNING --severity ERROR"
    " --error src tests"
)
# The pre-push checks of CONTRIBUTING.md item 6, exactly as documented.
PRE_PUSH_CHECKS = (
    "git -c core.quotePath=false diff --no-color --no-renames --text"
    " --no-ext-diff --no-textconv --submodule=short --ignore-submodules=none"
    " origin/main...HEAD"
    " | LC_ALL=C perl -ne 'print \"$.: $_\" if /^\\+.*[^\\x00-\\x7F]/'",
    "git log --encoding=UTF-8 origin/main..HEAD --format='%B'"
    " | LC_ALL=C perl -ne 'print \"$.: $_\" if /[^\\x00-\\x7F]/'",
    "git log origin/main..HEAD --format='%B'"
    " | grep -inE 'co-authored|generated (by|with)|session_'",
    "git log origin/main..HEAD --format='%an %ae %cn %ce' | sort -u",
)
# The sentences of item 6 that say how to read those checks.
PRE_PUSH_SENTENCES = (
    "The first three must print nothing; the fourth must print only the"
    " assigned identity, once:",
    "the name of every new or renamed file that has content",
    "the exit status is not the result",
    "Before posting a pull request, check its text the same way, from the"
    ' file that holds it: `LC_ALL=C perl -ne \'print "$.: $_" if'
    " /[^\\x00-\\x7F]/' <file>`.",
)
ROOT_MARKERS = (
    "requirements-dev.txt",
    "README.md",
    "CONTRIBUTING.md",
    ".semgrepignore",
)


def _in_the_repository() -> bool:
    """Whether the module sits in its repository: one of its root files is there.

    Inside the repository every check of the repository's files asserts, and
    a missing file fails. A module folder copied out alone has none of them
    and stands alone (C15).
    """
    return any((REPO_ROOT / name).exists() for name in ROOT_MARKERS)


def _stripped_lines(path: Path) -> List[str]:
    """Return the lines of a text file without their surrounding spaces."""
    return [line.strip() for line in path.read_text(encoding="ascii").splitlines()]


def _joined_text(path: Path) -> str:
    """Return a text file with every run of white space made one space."""
    return " ".join(path.read_text(encoding="ascii").split())


def _missing_readme_paths(readme: Path) -> List[str]:
    """Return the backticked paths of a README that are wrong.

    Checked tokens are those that hold "/" or end in .md, .txt or .py; other
    tokens, dotfiles included, are not checked. A token that starts with "/"
    or holds ".." is always reported. In a layout-table row that starts with
    a folder, the row's other tokens name what that folder holds; any other
    token is looked up from the repository root, then from each module
    folder.
    """
    modules = [path.parent for path in REPO_ROOT.glob("*/requirements-dev.txt")]
    row_folder = re.compile(r"^\| `([^`]+/)` \|")
    missing = []
    for line in readme.read_text(encoding="ascii").splitlines():
        head = row_folder.match(line)
        for index, token in enumerate(re.findall(r"`([^`\s]+)`", line)):
            if "/" not in token and not token.endswith((".md", ".txt", ".py")):
                continue
            if token.startswith("/") or ".." in token:
                missing.append(token)
                continue
            if head and index > 0 and not token.startswith(head.group(1)):
                bases = [REPO_ROOT / head.group(1)]
            else:
                bases = [REPO_ROOT] + modules
            if not any((base / token.rstrip("/")).exists() for base in bases):
                missing.append(token)
    return missing


def test_the_repository_readme_names_only_paths_that_exist() -> None:
    """Every path the repository's README.md names exists (review A1)."""
    if _in_the_repository():
        assert _missing_readme_paths(REPO_ROOT / "README.md") == []


def test_documented_flake8_gates_read_the_module_config() -> None:
    """No document names a .flake8 file in a --config or --append-config.

    Review A2: from the module folder, `flake8 src tests` reads the module's
    own .flake8; the repository's .flake8 ignores E501. This module's
    documents and the repository's are checked; other config files and other
    spellings are not.
    """
    documents = list(_files("*.md"))
    if _in_the_repository():
        documents += [REPO_ROOT / "README.md", REPO_ROOT / "CONTRIBUTING.md"]
    offenders = [
        str(path)
        for path in documents
        if ROOT_FLAKE8_CONFIG.search(path.read_text(encoding="ascii"))
    ]
    assert offenders == []


def test_the_contributing_checks_cannot_read_clean_on_a_dirty_change() -> None:
    """The pre-push command lines of CONTRIBUTING.md stay as documented.

    The diff check turns color, external diff tools and text conversion off,
    reads binary files as text, shows submodule changes, prints file names
    raw and shows a rename as a new file; commit messages are read as UTF-8;
    grep -P is not used (macOS grep lacks it). Each command line is pinned
    whole; the reading rules listed in PRE_PUSH_SENTENCES must be present.
    """
    if _in_the_repository():
        contributing = REPO_ROOT / "CONTRIBUTING.md"
        lines = _stripped_lines(contributing)
        assert [check for check in PRE_PUSH_CHECKS if check not in lines] == []
        text = _joined_text(contributing)
        assert [rule for rule in PRE_PUSH_SENTENCES if rule not in text] == []
        assert "grep -P" not in text and "grep -nP" not in text


def test_the_semgrep_gate_scans_src_and_tests() -> None:
    """The documented semgrep gate covers the tests too (review B-6).

    semgrep's built-in ignore list skips tests/ folders; the repository's
    .semgrepignore replaces that list and lists nothing. The README says how
    to read the semgrep version for a review report.
    """
    if _in_the_repository():
        readme = REPO_ROOT / "README.md"
        assert SEMGREP_GATE in _stripped_lines(readme)
        assert "`--json` added and read its `version` field" in _joined_text(readme)
        ignore = (REPO_ROOT / ".semgrepignore").read_text(encoding="ascii")
        patterns = [
            line.strip()
            for line in ignore.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        assert patterns == []

"""The mutation probes of A.9: each one must turn a named test red.

A.9 says a test is evidence only when it fails if the behavior it names is
absent, and that the Client may check any test by disabling that behavior.
These twelve probes do that for the behaviors a quiet regression would most
likely remove. They are adapted from the mutation proofs of the Palo Alto
module (reviews/round-2-report.md, rounds 1 and 2: fourteen mutants, of
which eleven have a Management Center counterpart) plus one probe for the
Cisco-specific core, the pending changes of other users.

Run from cisco_fmc/ with the virtual environment's Python:

    python tests/mutation_probes.py

For each probe the script copies src/ and tests/ to a scratch folder,
replaces one exact text of the source, runs the named tests there, and
reports whether they failed. It first runs the same tests on the module as
it is, which must pass. The script exits 1 when any probe survives. It is
not collected by pytest (its name does not begin with test_).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = "src/cisco_fmc/adapter.py"
UNIT = "tests/unit/"


@dataclass(frozen=True)
class Probe:
    """One mutation: where, what is replaced, and the tests it must break."""

    ident: str
    behavior: str
    path: str
    old: str
    new: str
    tests: Tuple[str, ...]


PROBES: List[Probe] = [
    Probe(
        "M1",
        "the read-back compares the deployed rule's content",
        ADAPTER,
        'self._require_match(call, rule, found, "deployed")',
        "pass",
        (UNIT + "test_mutations.py::test_m1_the_read_back_compares_content",),
    ),
    Probe(
        "M2",
        "activate() finds an allow rule above a managed block rule",
        ADAPTER,
        "reason = _batch_position_fault(views, view)",
        "reason = None",
        (UNIT + "test_mutations.py::test_m2_activate_finds_an_allow_rule_above",),
    ),
    Probe(
        "M3",
        "the pass rule must sit directly ahead of its deny rule",
        ADAPTER,
        "if at + 1 >= len(names) or names[at + 1] != plan.deny.name:",
        "if False:",
        (UNIT + "test_rules.py::test_a_pass_rule_moved_away_is_conflict",),
    ),
    Probe(
        "M4",
        "the task wait stops at the deadline",
        ADAPTER,
        "if call.deadline.remaining() < TASK_POLL_SECONDS + MIN_ATTEMPT_SECONDS:",
        "if False:",
        (UNIT + "test_mutations.py::test_m4_the_task_wait_stops_at_the_deadline",),
    ),
    Probe(
        "M5",
        "a list that does not add up to its count is a fault",
        ADAPTER,
        "if len(items) != stated:",
        "if False:",
        (UNIT + "test_health.py::test_a_list_that_does_not_add_up_is_a_fault",),
    ),
    Probe(
        "M6",
        "the undo runs on the whole deadline (OD-UNDO-BUDGET)",
        ADAPTER,
        "        call.deadline = call.overall\n        left: List[str] = []",
        "        left: List[str] = []",
        (UNIT + "test_mutations.py::test_m6_the_undo_gets_the_share_kept_for_it",),
    ),
    Probe(
        "M7",
        "the read-back runs on the whole deadline",
        ADAPTER,
        "        call.deadline = call.overall\n        try:\n            check()",
        "        try:\n            check()",
        (UNIT + "test_mutations.py::test_m7_the_read_back_gets_the_whole_deadline",),
    ),
    Probe(
        "M8",
        "the position is checked after the create, before any deployment",
        ADAPTER,
        '            self._require_match(call, rule, created, "created")\n'
        "            self._require_position(call, views, rule.name, traffic, None)",
        '            self._require_match(call, rule, created, "created")',
        (
            UNIT
            + "test_rules.py::"
            + "test_an_allow_rule_above_is_conflict_and_the_rule_goes_again",
        ),
    ),
    Probe(
        "M9",
        "an empty exempt list deletes the pass rule",
        ADAPTER,
        "        elif pass_view is not None:\n"
        "            self._delete_rule(call, pass_view)",
        "        elif False:\n            self._delete_rule(call, pass_view)",
        (UNIT + "test_rules.py::test_an_empty_exempt_list_deletes_the_pass_rule",),
    ),
    Probe(
        "M10",
        "a list page that states no count is a fault",
        ADAPTER,
        "            if total is None:\n"
        '                detail = f"{request.label}: the answer states no count"\n'
        "                raise _Abort(_Failure(VENDOR_ERROR, False, detail))",
        "            if total is None:\n                total = len(found)",
        (UNIT + "test_mutations.py::test_m10_a_page_without_a_count_is_a_fault",),
    ),
    Probe(
        "M11",
        "a pass rule pairs with a deny rule of the same destination only",
        ADAPTER,
        "            and above.destinations == view.destinations\n",
        "",
        (
            UNIT
            + "test_mutations.py::"
            + "test_m11_a_pass_rule_pairs_only_with_its_destination",
        ),
    ),
    Probe(
        "M12",
        "another user's pending change blocks the deployment",
        ADAPTER,
        "others = _other_users(pending, call.settings.username)",
        "others: List[str] = []",
        (
            UNIT
            + "test_deploy.py::"
            + "test_another_user_s_change_blocks_and_the_call_is_undone",
        ),
    ),
]


def _run(folder: Path, tests: Tuple[str, ...]) -> bool:
    """Run the tests in a folder; return True when they all passed."""
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "-W",
        "error",
        "-p",
        "no:cacheprovider",
        *tests,
    ]
    done = subprocess.run(  # nosec B603: a fixed command, no shell, no input
        command, cwd=folder, capture_output=True, text=True, check=False
    )
    return done.returncode == 0


def _scratch(base: Path) -> Path:
    """Copy the module to a scratch folder and return the copy."""
    target = base / "cisco_fmc"
    shutil.copytree(
        ROOT,
        target,
        ignore=shutil.ignore_patterns(
            "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"
        ),
    )
    return target


def main() -> int:
    """Run every probe; print one line each; return 1 if one survived."""
    survived = 0
    with tempfile.TemporaryDirectory() as base:
        clean = _scratch(Path(base) / "clean")
        for probe in PROBES:
            source = (ROOT / probe.path).read_text(encoding="ascii")
            if source.count(probe.old) != 1:
                print(f"{probe.ident}: the text to replace is not found once")
                return 2
            if not _run(clean, probe.tests):
                print(f"{probe.ident}: the tests fail without the mutation")
                return 2
            folder = _scratch(Path(base) / probe.ident)
            mutated = folder / probe.path
            mutated.write_text(source.replace(probe.old, probe.new), encoding="ascii")
            red = not _run(folder, probe.tests)
            survived += 0 if red else 1
            verdict = "killed" if red else "SURVIVED"
            print(f"{probe.ident}: {verdict} ({probe.behavior}) by {probe.tests[0]}")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())

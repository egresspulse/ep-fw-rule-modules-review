"""Unit tests for the parse of a partial commit blocked by other administrators.

The text is the answer measured on PAN-OS 11.1.15 (lab firewall,
2026-10-11): XML API status "error", code "13", while another administrator
had uncommitted changes in the same rulebase.
"""

from __future__ import annotations

from typing import Optional, Tuple

import pytest

from palo_alto_panos import contract, xmlapi
from palo_alto_panos.classify import (
    BLOCKED_PREFIX,
    BlockingChange,
    classify_xml,
    parse_blocked_commit,
)

HEADER = (
    "This operation is blocked because of following changes by other " "administrators:"
)
CHANGE = (
    "lab-allow-outbound modified by ep-firewall-svc-wide in vsys vsys1 "
    "rulebase security rules"
)
ADVICE = "To proceed with the operation, please select all of these administrators."


def answer_xml(*lines: str, code: str = "13") -> bytes:
    """Build the device's answer, one `line` element per line."""
    body = "".join(f"<line>{line}</line>" for line in lines)
    return (
        f'<response status="error" code="{code}"><msg>{body}</msg></response>'
    ).encode("utf-8")


def classify_answer(body: bytes) -> Tuple[object, ...]:
    """Parse and classify an answer as the adapter does."""
    answer = xmlapi.parse_answer(body)
    verdict = classify_xml(200, answer.status, answer.code, answer.text)
    return verdict.error_class, verdict.retryable, verdict.blocked


def test_the_measured_answer_is_blocked_by_other_admin() -> None:
    """Code 13 with the measured text: the class, retryable, the change."""
    error_class, retryable, blocked = classify_answer(
        answer_xml(HEADER, CHANGE, ADVICE)
    )
    assert error_class == contract.BLOCKED_BY_OTHER_ADMIN
    assert retryable is True
    assert blocked is not None
    assert blocked.changes == (
        BlockingChange(
            raw=CHANGE,
            rule="lab-allow-outbound",
            admin="ep-firewall-svc-wide",
            location="vsys vsys1 rulebase security rules",
        ),
    )
    assert blocked.administrators == ("ep-firewall-svc-wide",)


def test_the_measured_text_in_one_element_with_line_breaks() -> None:
    """The same text in one `msg` element, its lines split by line breaks."""
    text = "\n".join(
        (
            HEADER,
            CHANGE,
            "other rule modified by admin2 in vsys vsys1 " "rulebase security rules",
            ADVICE,
        )
    )
    error_class, _, blocked = classify_answer(answer_xml(text))
    assert error_class == contract.BLOCKED_BY_OTHER_ADMIN
    assert blocked is not None
    assert [change.rule for change in blocked.changes] == [
        "lab-allow-outbound",
        "other rule",
    ]
    assert blocked.administrators == ("ep-firewall-svc-wide", "admin2")


def test_an_administrator_named_twice_is_listed_once() -> None:
    """Two rules of one administrator: two changes, one administrator."""
    second = "r2 modified by ep-firewall-svc-wide in vsys vsys1 rulebase security rules"
    _, _, blocked = classify_answer(answer_xml(HEADER, CHANGE, second, ADVICE))
    assert blocked is not None
    assert len(blocked.changes) == 2
    assert blocked.administrators == ("ep-firewall-svc-wide",)
    detail = blocked.describe()
    assert "ep-firewall-svc-wide" in detail
    assert "'lab-allow-outbound'" in detail and "'r2'" in detail


def test_an_unparsable_tail_keeps_the_class_and_the_raw_line() -> None:
    """A line that does not parse: the class is set, the line kept raw."""
    odd = "something the module has never seen"
    error_class, retryable, blocked = classify_answer(answer_xml(HEADER, odd))
    assert error_class == contract.BLOCKED_BY_OTHER_ADMIN
    assert retryable is True
    assert blocked is not None
    assert blocked.changes == (BlockingChange(raw=odd),)
    assert blocked.administrators == ()
    assert f"unparsed line: {odd}" in blocked.describe()
    assert "(not named)" in blocked.describe()


def test_the_prefix_alone_still_sets_the_class() -> None:
    """No line after the prefix: the class is set, nothing listed."""
    error_class, _, blocked = classify_answer(answer_xml(HEADER))
    assert error_class == contract.BLOCKED_BY_OTHER_ADMIN
    assert blocked is not None and blocked.changes == ()
    assert "no change listed" in blocked.describe()


@pytest.mark.parametrize("code", ["12", "17", None])
def test_the_text_with_another_code_is_not_blocked(code: Optional[str]) -> None:
    """Only code 13 with the prefix is the blocked commit."""
    assert parse_blocked_commit(code, f"{HEADER}; {CHANGE}") is None


def test_code_13_with_another_text_stays_not_found() -> None:
    """Code 13 without the prefix keeps its row of the table."""
    error_class, _, blocked = classify_answer(answer_xml("No such node"))
    assert error_class == contract.NOT_FOUND
    assert blocked is None


def test_the_prefix_is_the_measured_text() -> None:
    """The constant is the measured first line without its colon."""
    assert HEADER == f"{BLOCKED_PREFIX}:"

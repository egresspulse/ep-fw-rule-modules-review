"""Security item R2-S-F10: an AssertionError from a seam is VENDOR_ERROR.

The pilot re-raised an AssertionError out of every method, so that test
doubles failed loudly; a Client's wire or resolver that asserts then broke
A.7 (no exception for a vendor fault) and skipped the undo. It is now
VENDOR_ERROR after the undo steps, like every other exception. Test
doubles record their refusals instead (tests/conftest.py).
"""

from __future__ import annotations

from typing import Any

from fakefw import FakeFirewall
from support import RULE, adapter_with, block_payload, make_context


def test_assertion_in_the_wire_is_vendor_error_after_the_undo() -> None:
    """The rule create asserts; the objects already created are undone."""
    fw = FakeFirewall()

    def asserting(request: Any) -> Any:
        """A Client wire whose own check fails."""
        raise AssertionError("the Client's wire refused its own state")

    fw.fail(lambda r: r.method == "POST" and f"name={RULE}" in r.url, asserting)
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert "AssertionError" in (result.error_detail or "")
    assert fw.candidate.addresses == {} and fw.candidate.services == {}
    assert fw.commits() == []

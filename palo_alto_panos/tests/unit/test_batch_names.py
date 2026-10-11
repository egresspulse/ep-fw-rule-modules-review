"""Conformance R2-C7: a failed proof of activate() names the rules.

After a commit that succeeded, a proof read that failed returned
`in_force_unproven` without naming any managed rule, and a proof that found
a fault named only the first in prose. The list of managed rules read
before the commit is now passed to the proof; a failed proof names every
rule it did not prove in `error_detail` ("not proved: ...") and in
`created_objects`.
"""

from __future__ import annotations

from typing import Any

from fakefw import FakeFirewall, allow_rule, unreachable
from support import adapter_with, block_payload, make_context

NAMES = ["EP-r-a", "EP-r-b"]


def _two_staged(fw: FakeFirewall) -> None:
    """Stage two managed block rules."""
    adapter = adapter_with(fw)
    for index, name in enumerate(NAMES):
        payload = block_payload(
            activate=False,
            rule_name=name,
            source={
                "kind": "ip",
                "value": f"10.0.1.{11 + index}",
                "object_name": f"EP-src-{index}",
            },
        )
        assert adapter.apply_block_rule(make_context(), payload).state == "staged"


def test_proof_that_did_not_complete_names_every_rule_of_the_batch() -> None:
    """R2-C7: in_force_unproven, every rule named."""
    fw = FakeFirewall()
    _two_staged(fw)
    commit = fw._commit

    def then_fail(admin: str, cmd: str) -> Any:
        """Commit, then refuse every read in force."""
        answer = commit(admin, cmd)
        fw.fail(lambda r: r.is_xml("op", "<running>"), unreachable())
        return answer

    fw._commit = then_fail  # type: ignore[method-assign]
    result = adapter_with(fw).activate(make_context())
    assert result.state == "in_force_unproven"
    assert sorted(result.created_objects) == NAMES
    for name in NAMES:
        assert name in (result.error_detail or "")
    assert "not proved: " in (result.error_detail or "")


def test_proof_that_found_a_fault_names_the_rule() -> None:
    """R2-C7: a CONFLICT names its rule in created_objects too."""
    fw = FakeFirewall()
    _two_staged(fw)
    for config in (fw.candidate, fw.running):
        config.rules.insert(0, allow_rule("customer-allow"))
    result = adapter_with(fw).activate(make_context())
    assert result.error_class == "CONFLICT"
    assert sorted(result.created_objects) == NAMES
    assert "not proved: " in (result.error_detail or "")

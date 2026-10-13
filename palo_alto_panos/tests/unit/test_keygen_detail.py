"""Security item R2-S-F5: no answer text of the key request reaches a result.

The pilot put the raw body of a key answer the XML guard refused into
`error_detail`; shapes the redaction does not know (a key in an attribute,
an unclosed `<key>`, `</ key>`) then carried the new key out. At the key
request the detail is now a fixed text with the HTTP status only.
"""

from __future__ import annotations

import json

import pytest
import support

from palo_alto_panos import PaloAltoPanosAdapter
from palo_alto_panos.transport import WireResponse

KEY = "LUFRPT1FAKEprobe0keyZZZ=="
BODIES = {
    "attribute key": f"<response status='success'><result><entry key=\"{KEY}\"/>"
    "</result></response>\x00",
    "attribute apikey": f"<response status='success'><result apikey='{KEY}'/>"
    "</response>\x00",
    "unclosed key": f"<response status='success'><result><key>{KEY}</result>"
    "</response>",
    "spaced end tag": f"<response status='success'><result><key>{KEY}</ key>"
    "</result></response>",
    "proxy page": f"<html><body>token {KEY}</body></html>",
    "error with key": f"<response status='error'><msg>bad {KEY}</msg></response>",
}


class OneAnswer:
    """A wire that gives every request the same answer."""

    def __init__(self, body: str) -> None:
        """Keep the body."""
        self.body = body

    def send(self, *args: object) -> WireResponse:
        """Answer with the body."""
        return WireResponse(200, {}, self.body.encode())


@pytest.mark.parametrize("label", sorted(BODIES))
def test_key_answer_text_never_reaches_a_result(label: str) -> None:
    """R2-S-F5: authenticate and an apply that signs in."""
    for call in ("authenticate", "apply"):
        adapter = PaloAltoPanosAdapter(
            lambda ca, addr: OneAnswer(BODIES[label]),
            deadline_seconds=5.0,
            resolver=support.fake_resolver,
        )
        ctx = support.password_context()
        if call == "authenticate":
            result = adapter.authenticate(ctx)
        else:
            result = adapter.apply_block_rule(ctx, support.block_payload())
        assert result.succeeded is False
        assert KEY not in json.dumps(result.to_dict()), (label, call)

"""Security item R2-S-F1: CPU work after the answers is bounded by the deadline.

The reviewer's pathological answers, each under the 4 MiB ceiling, held a
call far past its deadline on the real clock: a refused 4 MiB XML answer
was redacted twice (health_check, deadline 1 s: 6 s); one allow rule with
69,871 IPv6 range members above the block (verify_status, deadline 5 s:
21 s); 5,000 allow rules above 5,000 managed rules (activate, deadline 5 s:
15 s). Each now returns within its deadline plus 0.5 s.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Callable, List, Optional, Tuple
from urllib.parse import unquote

import support
from support import DST_OBJECT, RULE, SRC_OBJECT, SVC_OBJECT

from palo_alto_panos import PaloAltoPanosAdapter
from palo_alto_panos.limits import MAX_ANSWER_BYTES
from palo_alto_panos.transport import WireResponse

Router = Callable[[str], WireResponse]


class InstantWire:
    """A wire that answers at once from a router, on the real clock."""

    def __init__(self, router: Router) -> None:
        """Keep the router; nothing is sent yet."""
        self.router = router
        self.sent: List[Tuple[str, str]] = []

    def send(
        self,
        url: str,
        method: str,
        headers: Any,
        body: Optional[bytes],
        timeout: float,
    ) -> WireResponse:
        """Answer from the router."""
        self.sent.append((method, url))
        return self.router(unquote(url))


def _adapter(wire: InstantWire, deadline: float) -> PaloAltoPanosAdapter:
    """An adapter on the real clock whose V1.21 proof is already held."""
    adapter = PaloAltoPanosAdapter(
        lambda ca_pem, address: wire,
        deadline_seconds=deadline,
        resolver=support.fake_resolver,
    )
    digest = hashlib.sha256(support.FAKE_API_KEY.encode()).hexdigest()
    adapter._proven.add((support.BASE_URL, digest, support.FAKE_USER))
    return adapter


def _ok(inner: str) -> WireResponse:
    """A success answer of the XML API."""
    text = f"<response status='success'><result>{inner}</result></response>"
    return WireResponse(200, {}, text.encode())


def _timed(call: Callable[[], Any]) -> Tuple[Any, float]:
    """Run a call; return its result and the seconds it took."""
    started = time.monotonic()
    result = call()
    return result, time.monotonic() - started


def test_refused_four_mib_answer_is_redacted_once_within_the_deadline() -> None:
    """health_check, deadline 1 s: a 4 MiB answer the XML guard refuses."""
    big = ("<key>" + "<" * MAX_ANSWER_BYTES)[: MAX_ANSWER_BYTES - 16].encode()

    def router(url: str) -> WireResponse:
        """REST list empty; the system information answer is the filler."""
        if "/restapi/" in url:
            return support.rest_entries([])
        return WireResponse(200, {}, big)

    adapter = _adapter(InstantWire(router), 1.0)
    result, seconds = _timed(lambda: adapter.health_check(support.make_context()))
    assert result.succeeded is False
    assert seconds <= 1.5, seconds


RANGE_MEMBER = "<member>::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe</member>"
MINE = (
    f"<entry name='{RULE}'><from><member>any</member></from>"
    "<to><member>any</member></to>"
    f"<source><member>{SRC_OBJECT}</member></source>"
    f"<destination><member>{DST_OBJECT}</member></destination>"
    "<application><member>any</member></application>"
    f"<service><member>{SVC_OBJECT}</member></service>"
    "<action>drop</action><log-end>yes</log-end>"
    "<description>ticket=1234 ttl=none</description></entry>"
)


def test_many_ipv6_range_members_are_checked_within_the_deadline() -> None:
    """verify_status, deadline 5 s: one allow rule with 69,871 range members."""
    count = (MAX_ANSWER_BYTES - 2000) // len(RANGE_MEMBER)
    above = (
        "<entry name='other-allow'><from><member>any</member></from>"
        "<to><member>any</member></to>"
        f"<source>{RANGE_MEMBER * count}</source>"
        "<destination><member>any</member></destination>"
        "<service><member>any</member></service><action>allow</action></entry>"
    )
    node = _ok(f"<rules>{above}{MINE}</rules>")
    objects = {
        SRC_OBJECT: "<ip-netmask>10.0.1.10/32</ip-netmask>",
        DST_OBJECT: "<fqdn>blocked-a.lab.example</fqdn>",
        SVC_OBJECT: "<protocol><tcp><port>443</port></tcp></protocol>",
    }

    def router(url: str) -> WireResponse:
        """The rule, its objects, and the rulebase node."""
        if f"rules/entry[@name='{RULE}']" in url:
            return _ok(MINE)
        for name, fields in objects.items():
            if f"/entry[@name='{name}']" in url:
                return _ok(f"<entry name='{name}'>{fields}</entry>")
        return node

    adapter = _adapter(InstantWire(router), 5.0)
    result, seconds = _timed(
        lambda: adapter.verify_status(support.make_context(), support.block_payload())
    )
    assert seconds <= 5.5, seconds
    assert result.error_class in (None, "TIMEOUT")


def test_a_large_batch_is_proved_or_ends_within_the_deadline() -> None:
    """activate, deadline 5 s: 5,000 allow rules above 5,000 managed rules."""
    managed = [f"EP-r{i:05d}" for i in range(5000)]
    zone = {"from": {"member": ["z2"]}}
    entries = [dict({"@name": name, "action": "drop"}, **zone) for name in managed]
    result_body = {
        "@count": str(len(entries)),
        "@total-count": str(len(entries)),
        "entry": entries,
    }
    rest = json.dumps({"@status": "success", "result": result_body}).encode()
    allow = "".join(
        f"<entry name='ZZ-a{i:05d}'><from><member>z1</member></from>"
        "<action>allow</action></entry>"
        for i in range(5000)
    )
    mine = "".join(
        f"<entry name='{name}'><from><member>z2</member></from>"
        "<action>drop</action></entry>"
        for name in managed
    )
    node = _ok(f"<rules>{allow}{mine}</rules>")
    nothing = WireResponse(
        200,
        {},
        b"<response status='success'><msg>There are no changes to commit.</msg>"
        b"</response>",
    )

    def router(url: str) -> WireResponse:
        """The REST list, the commit, and the rulebase node."""
        if "/restapi/" in url:
            return WireResponse(200, {}, rest)
        if "type=commit" in url:
            return nothing
        return node

    adapter = _adapter(InstantWire(router), 5.0)
    result, seconds = _timed(lambda: adapter.activate(support.make_context()))
    assert seconds <= 5.5, seconds
    assert result.succeeded is False or result.state == "enforced"

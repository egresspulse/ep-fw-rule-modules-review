"""F4: an API key echoed by the firewall survives redaction in part or whole.

Lower-trust party: the firewall answer (hostile or broken device). Control
that should stop it: A.2.12 (no key in a result or a log line) and the
redaction function. `_remember` cuts the body to 300 bytes before redaction
and the DEBUG log cuts it to 4096 bytes before redaction, so a key that
straddles the cut is no longer a whole value and keeps no closing tag or
quote for the by-name patterns. A key written in JSON with an escaped slash
(a legal JSON spelling) is not one of the forms redaction looks for.
"""

import logging

from conftest import FakeWire, fake_factory, json_answer, make_context

from palo_alto_panos import Credentials, PaloAltoPanosAdapter

KEY = "DUMMYKEYabcdefghijklmnopqrstuvwxyz0123456789"
SLASH_KEY = "DUMMY/KEY/abcdefghijklmnop"  # gitleaks:allow (synthetic fixture for the redaction proof)


def _body_with_key_at(offset: int, key_text: str) -> str:
    prefix = '{"code":3,"message":"'
    pad = "x" * (offset - len(prefix))
    return prefix + pad + key_text + '"}'


def test_key_cut_at_the_result_excerpt_boundary():
    wire = FakeWire([json_answer(400, _body_with_key_at(280, KEY))])
    result = PaloAltoPanosAdapter(fake_factory(wire)).health_check(make_context())
    excerpt = result.vendor_response.excerpt
    print(f"excerpt tail: {excerpt[-30:]!r}")
    assert KEY[:20] in excerpt


def test_slash_escaped_key_in_the_result_excerpt():
    ctx = make_context(credentials=Credentials(kind="api_key", api_key=SLASH_KEY))
    escaped = SLASH_KEY.replace("/", "\\/")
    wire = FakeWire([json_answer(400, _body_with_key_at(40, escaped))])
    result = PaloAltoPanosAdapter(fake_factory(wire)).health_check(ctx)
    print(f"excerpt: {result.vendor_response.excerpt!r}")
    assert escaped in result.vendor_response.excerpt


def test_key_cut_at_the_debug_log_boundary(caplog):
    wire = FakeWire([json_answer(400, _body_with_key_at(4080, KEY))])
    with caplog.at_level(logging.DEBUG, logger="palo_alto_panos"):
        PaloAltoPanosAdapter(fake_factory(wire)).health_check(make_context())
    debug_lines = [r.getMessage() for r in caplog.records if r.levelno == logging.DEBUG]
    assert any(KEY[:16] in line for line in debug_lines)

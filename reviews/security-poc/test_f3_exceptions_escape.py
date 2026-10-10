"""F3: numeric edge values make public methods raise instead of returning.

Lower-trust party: the tenant, through the context or a rule id. Control that
should stop it: A.7 ("an exception is allowed only for a programming error in
the caller (a missing required field of the context)"). `_run` catches only
`ValidationFailure` and `_Abort`.
"""

import json

import pytest

from conftest import FakeWire, fake_factory, make_context

from palo_alto_panos import Context, PaloAltoPanosAdapter


def _context_from_json(text: str) -> Context:
    return Context.from_mapping(json.loads(text))


CONTEXT_JSON = (
    '{"vendor": "palo_alto_panos", "mgmt_url": "https://192.0.2.10",'
    ' "credentials": {"kind": "api_key", "api_key": "DUMMYKEY"},'
    ' "ca_pem": "-----BEGIN CERTIFICATE-----\\nZHVtbXk=\\n-----END CERTIFICATE-----\\n",'
    ' "vendor_options": {"rest_version": "v11.1", "commit_admin": "ep-svc"},'
    ' "deadline_seconds": 1' + "0" * 400 + "}"
)


def test_large_deadline_from_json_escapes_every_method():
    ctx = _context_from_json(CONTEXT_JSON)
    wire = FakeWire([])
    adapter = PaloAltoPanosAdapter(fake_factory(wire))
    for call in (adapter.health_check, adapter.activate, adapter.close):
        with pytest.raises(OverflowError) as raised:
            call(ctx)
        print(f"{call.__name__}: {type(raised.value).__name__}: {raised.value}")
    assert wire.sent == []


def test_long_digit_rule_id_escapes_remove_provider_block():
    wire = FakeWire([])
    adapter = PaloAltoPanosAdapter(fake_factory(wire))
    with pytest.raises(ValueError) as raised:
        adapter.remove_provider_block(make_context(), "1" * 5000)
    print(f"remove_provider_block: {type(raised.value).__name__}: {raised.value}")
    assert wire.sent == []


def test_huge_ttl_in_a_payload_dict_escapes_apply_block_rule():
    payload = {
        "schema_version": "1.0",
        "request_id": "poc-1",
        "rule_name": "EP-poc-rule",
        "action": "block",
        "source": {"kind": "ip", "value": "198.51.100.7", "object_name": "EP-src"},
        "destination": {
            "kind": "fqdn", "value": "poc.example", "object_name": "EP-dst"
        },
        "service": {"protocol": "tcp", "port": 443, "object_name": "EP-svc"},
        "ttl_seconds": 10**5000,
        "comment": "poc",
        "tags": [],
        "activate": False,
    }
    wire = FakeWire([])
    with pytest.raises(ValueError):
        PaloAltoPanosAdapter(fake_factory(wire)).apply_block_rule(
            make_context(), payload
        )
    assert wire.sent == []

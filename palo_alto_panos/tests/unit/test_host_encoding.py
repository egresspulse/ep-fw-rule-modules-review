"""Change log N4: a host name that cannot be encoded is VALIDATION.

A name with an empty label (`fw..example`) or a label over 63 characters
passes the host pattern, but the resolver must encode it before any lookup
and raises `UnicodeError` (a `ValueError`). In the pilot that exception left
every network method. The module now encodes the host when it reads the
context and returns VALIDATION (A.7) before any lookup or request.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List

import pytest
from support import (
    block_payload,
    make_context,
    password_context,
    provider_payload,
    refuse,
)

from palo_alto_panos import PaloAltoPanosAdapter, translate
from palo_alto_panos.translate import ValidationFailure

HOSTS = ["fw..lab.example", "a" * 64 + ".lab.example"]


def _refuse_lookup(host: str, port: int, seconds_left: float) -> List[str]:
    """A resolver that fails the test when it is called."""
    raise refuse(f"lookup of {host!r} was not expected")


def _refuse_wire(ca_pem: str, address: str) -> Any:
    """A wire factory that fails the test when it is called."""
    raise refuse("no wire may be built")


def _calls(url: str) -> Dict[str, Callable[[PaloAltoPanosAdapter], Any]]:
    """Return every public network method bound to a context with `url`."""
    ctx = make_context(mgmt_url=url)
    signed = password_context(mgmt_url=url)
    return {
        "authenticate": lambda a: a.authenticate(signed),
        "health_check": lambda a: a.health_check(ctx),
        "apply_block_rule": lambda a: a.apply_block_rule(ctx, block_payload()),
        "apply_provider_block": lambda a: a.apply_provider_block(
            ctx, provider_payload(["10.0.1.20"])
        ),
        "verify_status": lambda a: a.verify_status(ctx, block_payload()),
        "remove_block_rule": lambda a: a.remove_block_rule(ctx, "EP-x"),
        "remove_provider_block": lambda a: a.remove_provider_block(
            ctx, "EP-x-deny", "EP-x-pass"
        ),
        "list_managed_rules": lambda a: a.list_managed_rules(ctx),
        "activate": lambda a: a.activate(ctx),
    }


@pytest.mark.parametrize("host", HOSTS)
def test_unencodable_host_is_validation_from_every_network_method(host: str) -> None:
    """A.7: VALIDATION, no exception, no lookup and no request."""
    url = f"https://{host}"
    for name, call in _calls(url).items():
        adapter = PaloAltoPanosAdapter(_refuse_wire, resolver=_refuse_lookup)
        result = call(adapter)
        assert (name, result.succeeded, result.error_class) == (
            name,
            False,
            "VALIDATION",
        )
        assert result.retryable is False


@pytest.mark.parametrize("host", HOSTS)
def test_settings_refuse_an_unencodable_host(host: str) -> None:
    """The check sits where the context is read."""
    with pytest.raises(ValidationFailure, match="cannot be encoded"):
        translate.settings_from_context(make_context(mgmt_url=f"https://{host}"))

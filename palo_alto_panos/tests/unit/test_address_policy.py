"""OD-ADDR: which addresses the host of `mgmt_url` may resolve to.

Security item NV1: the pilot connected to whatever `mgmt_url` named, the
loopback interface included, and returned part of the answer in the result.
The module now resolves the host once per call inside the deadline, refuses
loopback, link-local, unspecified and multicast addresses and any address
outside the allow-list given to the adapter's constructor (VALIDATION, before
any connection), connects to that same resolved address, and verifies the
certificate against the host name.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any, Iterator, List, Sequence

import pytest
from loopback import SlowTlsServer, scratch_folder
import support
from support import (
    ScriptedWire,
    make_context,
    rest_entries,
    xml_answer,
)

from palo_alto_panos import PaloAltoPanosAdapter, transport
from palo_alto_panos.adapter import fixed_rule_refusal
from palo_alto_panos.transport import UrllibWire, WireResponse

SYSTEM_INFO = xml_answer(
    "<response status='success'><result><system><model>PA-VM</model>"
    "</system></result></response>"
)


class Recorder:
    """A wire factory and a resolver that record how they were used."""

    def __init__(self, addresses: List[str]) -> None:
        """Keep the addresses to answer with."""
        self.addresses = addresses
        self.lookups: List[str] = []
        self.built: List[str] = []
        self.wire = ScriptedWire([rest_entries([]), SYSTEM_INFO], repeat_last=True)

    def resolve(self, host: str, port: int, seconds_left: float) -> List[str]:
        """Answer every lookup with the configured addresses."""
        self.lookups.append(host)
        return list(self.addresses)

    def factory(self, ca_pem: str, address: str) -> ScriptedWire:
        """Record the address the wire is built for."""
        self.built.append(address)
        return self.wire


def _adapter(recorder: Recorder, allow: Sequence[str] = ()) -> PaloAltoPanosAdapter:
    """Return an adapter whose network seams are the recorder."""
    return PaloAltoPanosAdapter(
        recorder.factory,
        resolver=recorder.resolve,
        address_allow_list=allow,
        sleep=lambda seconds: None,
    )


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "127.10.0.1",
        "::1",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "::ffff:127.0.0.1",
    ],
)
def test_forbidden_address_of_a_name_is_validation_before_any_connection(
    address: str,
) -> None:
    """OD-ADDR: the fixed rule refuses these addresses, whatever the list."""
    recorder = Recorder([address])
    result = _adapter(recorder).health_check(make_context())
    assert result.error_class == "VALIDATION"
    assert result.retryable is False
    assert recorder.built == []
    assert recorder.wire.sent == []


@pytest.mark.parametrize("url", ["https://127.0.0.1", "https://[::1]:8443"])
def test_forbidden_address_literal_is_validation_before_any_connection(
    url: str,
) -> None:
    """OD-ADDR: an IP literal in `mgmt_url` meets the same rule."""
    recorder = Recorder(["192.0.2.10"])
    adapter = PaloAltoPanosAdapter(recorder.factory)
    result = adapter.health_check(make_context(mgmt_url=url))
    assert result.error_class == "VALIDATION"
    assert recorder.built == []


def test_address_outside_the_allow_list_is_validation() -> None:
    """OD-ADDR: with an allow-list, an address outside it is refused."""
    recorder = Recorder(["192.0.2.10"])
    result = _adapter(recorder, ["10.0.0.0/8"]).health_check(make_context())
    assert result.error_class == "VALIDATION"
    assert "allow-list" in (result.error_detail or "")
    assert recorder.built == []


def test_address_inside_the_allow_list_is_used() -> None:
    """OD-ADDR: an address inside the allow-list is connected to."""
    recorder = Recorder(["10.20.30.40"])
    _adapter(recorder, ["10.20.0.0/16"]).health_check(make_context())
    assert recorder.built == ["10.20.30.40"]


def test_empty_allow_list_allows_what_the_fixed_rule_allows() -> None:
    """OD-ADDR: an empty list allows every address the fixed rule allows."""
    recorder = Recorder(["198.51.100.7"])
    _adapter(recorder).health_check(make_context())
    assert recorder.built == ["198.51.100.7"]


def test_host_is_resolved_once_per_call_and_every_request_uses_it() -> None:
    """OD-ADDR: one lookup per call; the wire is built for that address."""
    recorder = Recorder(["198.51.100.7", "198.51.100.8"])
    result = _adapter(recorder).health_check(make_context())
    assert len(recorder.wire.sent) >= 2
    assert recorder.lookups == ["fw.lab.example"]
    assert recorder.built == ["198.51.100.7"]
    assert result.error_class != "VALIDATION"


def test_name_that_does_not_resolve_is_unreachable() -> None:
    """A failed lookup is UNREACHABLE, retryable, and nothing is built."""

    def failing(host: str, port: int, seconds_left: float) -> List[str]:
        """Fail every lookup."""
        raise OSError("no such name")

    built: List[str] = []
    adapter = PaloAltoPanosAdapter(
        lambda ca_pem, address: built.append(address) or ScriptedWire([]),
        resolver=failing,
    )
    result = adapter.health_check(make_context())
    assert result.error_class == "UNREACHABLE"
    assert result.retryable is True
    assert built == []


def test_allow_list_entries_must_be_networks() -> None:
    """A wrong allow-list is a programming error at construction."""
    with pytest.raises(ValueError):
        PaloAltoPanosAdapter(address_allow_list=["not a network"])


@pytest.fixture()
def folder() -> Iterator[Path]:
    """A scratch folder for a loopback certificate."""
    yield from scratch_folder()


def _ok(raw: Any, server: SlowTlsServer) -> None:
    """Answer one request with a small JSON body."""
    tls = server.handshake(raw)
    if tls is not None:
        tls.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
        )


def test_wire_connects_to_the_given_address_and_checks_the_host_name(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OD-ADDR: the wire connects to the resolved address, not to a lookup.

    The system resolver is replaced by one that fails; the request still
    reaches the server at the given address, and the certificate (made for
    "localhost") is checked against the host name of the URL.
    """

    def no_lookup(*args: Any, **kwargs: Any) -> Any:
        """Fail the test: no lookup may happen."""
        raise support.refuse("the wire must not resolve the host again")

    server = SlowTlsServer(folder, _ok)
    monkeypatch.setattr(transport.socket, "getaddrinfo", no_lookup)
    try:
        wire = UrllibWire(server.ca_pem, server.address)
        outcome = wire.send(server.url("localhost") + "/x", "GET", {}, None, 5.0)
    finally:
        server.stop()
    assert isinstance(outcome, WireResponse)
    assert outcome.status == 200
    assert b"Host: localhost" in server.requests[0]


def test_loopback_service_is_never_contacted_through_the_real_adapter(
    folder: Path,
) -> None:
    """Security item NV1: a loopback `mgmt_url` gets no connection at all.

    The pilot connected to such a service, sent the key and returned the
    first 300 bytes of its page in the result.
    """
    server = SlowTlsServer(folder, _ok)
    try:
        ctx = make_context(mgmt_url=f"https://127.0.0.1:{server.port}")
        result = PaloAltoPanosAdapter().health_check(ctx)
    finally:
        server.stop()
    assert result.error_class == "VALIDATION"
    assert server.connections == 0


@pytest.mark.parametrize(
    "address",
    [
        "::127.0.0.1",
        "::169.254.169.254",
        "::224.0.0.1",
        "2002:7f00:1::1",
        "2002:a9fe:a9fe::",
        "64:ff9b::127.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::e000:1",
    ],
)
def test_ipv6_forms_carrying_a_refused_ipv4_address_are_refused(address: str) -> None:
    """S-I1: IPv4-compatible, 6to4 and NAT64 forms of refused addresses."""
    refusal = fixed_rule_refusal(ipaddress.ip_address(address))
    assert refusal is not None, address


@pytest.mark.parametrize(
    "address",
    ["::198.51.100.7", "2002:c633:6407::1", "64:ff9b::c633:6407", "2001:db8::1"],
)
def test_ipv6_forms_carrying_an_allowed_address_are_not_refused(address: str) -> None:
    """S-I1: no blanket refusal of reserved ranges."""
    assert fixed_rule_refusal(ipaddress.ip_address(address)) is None


@pytest.mark.parametrize(
    "address",
    [
        "::ffff:0:127.0.0.1",
        "::ffff:0:169.254.169.254",
        "2001:0:7f00:1::",
        "2001:0:c633:6407::80ff:fffe",
    ],
)
def test_ipv4_translated_and_teredo_forms_of_refused_addresses(address: str) -> None:
    """R2-S-F8: ::ffff:0:a.b.c.d and both IPv4 addresses of a Teredo address."""
    assert fixed_rule_refusal(ipaddress.ip_address(address)) is not None, address


def test_teredo_with_two_public_addresses_is_not_refused() -> None:
    """R2-S-F8: no blanket refusal of the Teredo prefix."""
    assert (
        fixed_rule_refusal(ipaddress.ip_address("2001:0:c633:6407::3cf6:f8f8")) is None
    )

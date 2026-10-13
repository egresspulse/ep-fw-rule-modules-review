"""Shared test doubles: a controllable clock and stand-ins for the wire.

Nothing in this file talks to a network. `ScriptedWire` answers from a list
written in the test; the fake Management Center of `fakefmc.py` answers from
its model. Every credential here is an obvious fake.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from fakefmc import ADMIN, DEVICE, PASSWORD, POLICY

from cisco_fmc import CiscoFmcAdapter, Context
from cisco_fmc.transport import WireOutcome, WireResponse

RECORDINGS = Path(__file__).parent / "recordings" / "synthetic"

# The adapter turns every exception of a call into VENDOR_ERROR, an
# AssertionError of a test double included. So a double that refuses a
# request records the refusal here as well; the autouse fixture of
# tests/conftest.py fails a test that left one behind.
REFUSALS: List[str] = []


def refuse(message: str) -> AssertionError:
    """Record a refusal of a test double and return the error to raise."""
    REFUSALS.append(message)
    return AssertionError(message)


def take_refusals() -> List[str]:
    """Return the refusals recorded so far and forget them."""
    taken = list(REFUSALS)
    REFUSALS.clear()
    return taken


MARKER = "***REDACTED***"

BASE_URL = "https://fmc.lab.example"
FAKE_USER = ADMIN
FAKE_PASSWORD = PASSWORD
FAKE_TOKEN = "FAKE-TOKEN-not-real"
FAKE_API_KEY = "FAKE-API-KEY-not-a-real-key"
# Not a certificate: the test doubles never build a TLS context from it.
FAKE_CA_PEM = (
    "-----BEGIN CERTIFICATE-----\nRkFLRS1ub3QtYS1jZXJ0aWZpY2F0ZQ==\n"
    "-----END CERTIFICATE-----\n"
)
# A real certificate with no use: a self-signed CA made once for the tests of
# the Palo Alto module, whose private key was deleted when it was made.
LOADABLE_CA_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBgzCCASmgAwIBAgIUNFyC0fJHjhBzWqOx9MEUfCGo14EwCgYIKoZIzj0EAwIw\n"
    "FzEVMBMGA1UEAwwMdGVzdC1vbmx5LWNhMB4XDTI2MTAxMTE4NDc1NVoXDTM2MTAw\n"
    "ODE4NDc1NVowFzEVMBMGA1UEAwwMdGVzdC1vbmx5LWNhMFkwEwYHKoZIzj0CAQYI\n"
    "KoZIzj0DAQcDQgAEngz1ZOmfa3DbkV3dZDIXz7bnzzsc4m2q2LMZqLc4p5euIL3i\n"
    "Mdh/8GhkbQE/n/5lYirLXKOdmT6UXYZ/t0jHqqNTMFEwHQYDVR0OBBYEFJ0LiEEA\n"
    "ZIVESDVund8u4eRpuPq3MB8GA1UdIwQYMBaAFJ0LiEEAZIVESDVund8u4eRpuPq3\n"
    "MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgazDadyN3zk8bAuSQ\n"
    "O/aO/xbgTh+pXuAYSX/xc7sRB0kCIQDXUcDDAr3mlc18T/PmCvfNk2SH5fSK3aiT\n"
    "cFvKAn0JvA==\n"
    "-----END CERTIFICATE-----\n"
)
REQUEST_ID = "11111111-2222-4333-8444-555555555555"

RULE = "EP-10.0.1.10-t1-a1b2c3d4"
SRC_OBJECT = "EP-src-10.0.1.10"
DST_OBJECT = "EP-dst-blocked-a.lab.example"
SVC_OBJECT = "EP-svc-tcp-443"


def options(**changes: Any) -> Dict[str, Any]:
    """Return the `vendor_options` of the tests with changes applied."""
    values: Dict[str, Any] = {"access_policy": POLICY, "target_devices": [DEVICE]}
    values.update(changes)
    return values


def make_context(**changes: Any) -> Context:
    """Return a valid context; keyword arguments replace fields."""
    data: Dict[str, Any] = {
        "vendor": "cisco_fmc",
        "mgmt_url": BASE_URL,
        "credentials": {
            "kind": "user_password",
            "username": FAKE_USER,
            "password": FAKE_PASSWORD,
        },
        "ca_pem": FAKE_CA_PEM,
        "managed_prefix": "EP-",
        "placement": {"mode": "top"},
        "vendor_options": options(),
    }
    data.update(changes)
    return Context.from_mapping(data)


def block_payload(**changes: Any) -> Dict[str, Any]:
    """Return a valid `apply_block_rule` payload with neutral values."""
    payload: Dict[str, Any] = {
        "schema_version": "1.0",
        "request_id": REQUEST_ID,
        "rule_name": RULE,
        "action": "block",
        "source": {"kind": "ip", "value": "10.0.1.10", "object_name": SRC_OBJECT},
        "destination": {
            "kind": "fqdn",
            "value": "blocked-a.lab.example",
            "object_name": DST_OBJECT,
        },
        "service": {"protocol": "tcp", "port": 443, "object_name": SVC_OBJECT},
        "ttl_seconds": None,
        "comment": "ticket=1234",
        "tags": ["t1"],
        "activate": True,
    }
    payload.update(changes)
    return payload


def provider_payload(exempt: Sequence[str], **changes: Any) -> Dict[str, Any]:
    """Return a valid provider block payload exempting the given hosts."""
    payload = block_payload(
        rule_name="EP-provider-a-deny",
        pass_rule_name="EP-provider-a-pass",
        exempt_sources=[
            {"kind": "ip", "value": address, "object_name": "EP-src-" + address}
            for address in exempt
        ],
    )
    del payload["source"]
    payload.update(changes)
    return payload


class FakeClock:
    """A clock that moves only when a test or a fake sleep moves it."""

    def __init__(self) -> None:
        """Start at an arbitrary moment."""
        self.now = 1000.0
        self.sleeps: List[float] = []

    def __call__(self) -> float:
        """Return the current fake time."""
        return self.now

    def sleep(self, seconds: float) -> None:
        """Record a wait and move the clock by it."""
        self.sleeps.append(seconds)
        self.now += seconds


Sent = Tuple[str, str, Dict[str, str], Optional[bytes]]
Step = Union[WireOutcome, Callable[[], WireOutcome]]


class ScriptedWire:
    """Answer requests from a list and remember what was sent.

    `cost` seconds pass on the clock for every request, at most its timeout
    as a real wire would, which lets a test spend a deadline budget without
    waiting.
    """

    def __init__(
        self,
        steps: Sequence[Step],
        clock: Optional[FakeClock] = None,
        cost: float = 0.0,
        repeat_last: bool = False,
    ) -> None:
        """Keep what the double needs; nothing is sent yet."""
        self.steps = list(steps)
        self.sent: List[Sent] = []
        self.timeouts: List[float] = []
        self._clock = clock
        self._cost = cost
        self._repeat_last = repeat_last

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Record the request and return the next scripted outcome."""
        self.sent.append((method, url, dict(headers), body))
        self.timeouts.append(timeout)
        if self._clock is not None:
            self._clock.now += min(self._cost, max(timeout, 0.0))
        if not self.steps:
            raise refuse(f"unexpected request: {method} {url}")
        step = self.steps[0] if self._repeat_last and len(self.steps) == 1 else None
        if step is None:
            step = self.steps.pop(0)
        return step() if callable(step) else step

    def targets(self) -> List[Tuple[str, str]]:
        """Return (method, path-and-query) of every request sent."""
        return [(method, url[len(BASE_URL) :]) for method, url, _, _ in self.sent]


def json_answer(status: int, body: Any, **headers: str) -> WireResponse:
    """Build a JSON answer."""
    return WireResponse(status, dict(headers), json.dumps(body).encode("utf-8"))


def xml_answer(text: str, status: int = 200) -> WireResponse:
    """Build a text answer (the transport tests reuse it)."""
    return WireResponse(status, {}, text.encode("utf-8"))


# The address every test host name resolves to: TEST-NET-1 (RFC 5737), which
# the address rules of OD-ADDR accept and which no test ever connects to.
TEST_ADDRESS = "192.0.2.10"


def fake_resolver(host: str, port: int, seconds_left: float) -> List[str]:
    """Resolve every host name of the tests without a lookup."""
    return [TEST_ADDRESS]


class LoopbackAdapter(CiscoFmcAdapter):
    """An adapter that may connect to the loopback address, for loopback tests.

    OD-ADDR makes the module refuse loopback addresses. Tests that run a TLS
    server on the loopback address use this subclass; the module offers no
    switch for it, in a context or otherwise.
    """

    def _address_refusal(self, address: Any) -> Optional[str]:
        """Accept a loopback address; apply the module's rules otherwise."""
        if address.is_loopback:
            return None
        return super()._address_refusal(address)


def adapter_with(
    wire: Any,
    clock: Optional[FakeClock] = None,
    deadline_seconds: float = 120.0,
) -> CiscoFmcAdapter:
    """Return an adapter bound to a test wire and a fake clock.

    The jitter always draws the upper bound, so a test sees the longest
    wait the retry rules allow.
    """
    clock = clock or FakeClock()
    return CiscoFmcAdapter(
        lambda ca_pem, address: wire,
        deadline_seconds=deadline_seconds,
        resolver=fake_resolver,
        clock=clock,
        sleep=clock.sleep,
        jitter=lambda low, high: high,
    )

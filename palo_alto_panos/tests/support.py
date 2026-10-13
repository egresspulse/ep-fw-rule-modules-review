"""Shared test doubles: a controllable clock and two stand-ins for the wire.

Nothing in this file talks to a network. `ScriptedWire` answers from a list
written in the test; `ReplayWire` answers from a recorded exchange file and
fails the test on the first request that differs from the recording.

Every credential here is an obvious fake.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qsl, urlsplit

from palo_alto_panos import Context, PaloAltoPanosAdapter
from palo_alto_panos.transport import WireFailure, WireOutcome, WireResponse

RECORDINGS = Path(__file__).parent / "recordings" / "synthetic"

# Security item R2-S-F10: the adapter turns every exception of a call into
# VENDOR_ERROR, an AssertionError of a test double included. So a double
# that refuses a request records the refusal here as well; the autouse
# fixture of tests/conftest.py fails a test that left one behind.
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

BASE_URL = "https://fw.lab.example"
FAKE_API_KEY = "FAKE-API-KEY-not-a-real-key"
FAKE_USER = "ep-firewall-svc"
FAKE_PASSWORD = "FAKE-PASSWORD-not-real"
FAKE_TOKEN = "FAKE-TOKEN-not-real"
# Not a certificate: the test doubles never build a TLS context from it.
FAKE_CA_PEM = (
    "-----BEGIN CERTIFICATE-----\nRkFLRS1ub3QtYS1jZXJ0aWZpY2F0ZQ==\n"
    "-----END CERTIFICATE-----\n"
)
# A real certificate with no use: a self-signed CA made once for these tests,
# whose private key was deleted when it was made. Tests that need the TLS
# library to load a bundle use it; nothing ever connects with it.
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

RULE = "EP-10-0-1-10-t1-a1b2c3d4"
SRC_OBJECT = "EP-src-10-0-1-10"
DST_OBJECT = "EP-dst-blocked-a-lab-example"
SVC_OBJECT = "EP-svc-tcp-443"


def make_context(**changes: Any) -> Context:
    """Return a valid API key context; keyword arguments replace fields."""
    data: Dict[str, Any] = {
        "vendor": "palo_alto_panos",
        "mgmt_url": BASE_URL,
        "credentials": {"kind": "api_key", "api_key": FAKE_API_KEY},
        "ca_pem": FAKE_CA_PEM,
        "managed_prefix": "EP-",
        "placement": {"mode": "top"},
        "vendor_options": {"rest_version": "v11.1", "commit_admin": FAKE_USER},
    }
    data.update(changes)
    return Context.from_mapping(data)


def password_context(**changes: Any) -> Context:
    """Return a valid context that signs in with a user and password."""
    credentials = {
        "kind": "user_password",
        "username": FAKE_USER,
        "password": FAKE_PASSWORD,
    }
    options = {"rest_version": "v11.1"}
    return make_context(credentials=credentials, vendor_options=options, **changes)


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
            {
                "kind": "ip",
                "value": address,
                "object_name": "EP-src-" + address.replace(".", "-"),
            }
            for address in exempt
        ],
    )
    del payload["source"]
    payload.update(changes)
    return payload


class FakeClock:
    """A clock that moves only when a test or a fake sleep moves it."""

    def __init__(self) -> None:
        """Keep what the double needs; nothing is sent yet."""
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
            # A real wire never takes longer than its timeout (OD-DEADLINE).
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
    """Build an XML answer."""
    return WireResponse(status, {}, text.encode("utf-8"))


def rest_error(
    code: int,
    message: str,
    cause: Optional[int] = None,
    module: str = "panui_mgmt",
    status: int = 400,
) -> WireResponse:
    """Build a REST error answer in the vendor's documented shape."""
    body: Dict[str, Any] = {"code": code, "message": message}
    if cause is not None:
        causes = [{"code": cause, "module": module, "description": message}]
        body["details"] = [{"@type": "CauseInfo", "causes": causes}]
    return json_answer(status, body)


def rest_absent() -> WireResponse:
    """Build the assumed answer of a read by name that finds nothing."""
    return rest_error(5, "Object Not Present", 7, status=404)


def rest_entries(entries: Sequence[Dict[str, Any]]) -> WireResponse:
    """Build a successful read answer holding the given entries."""
    count = str(len(entries))
    result = {"@count": count, "@total-count": count, "entry": list(entries)}
    return json_answer(200, {"@status": "success", "@code": "19", "result": result})


def rest_done() -> WireResponse:
    """Build the documented answer of a successful write."""
    body = {"@status": "success", "@code": "20", "msg": "command succeeded"}
    return json_answer(200, body)


class ReplayWire:
    """Serve one recorded exchange file and refuse any other request.

    The recording holds the fixed marker wherever a secret travelled. The
    wire checks that the request carried the secret the test expects in that
    place, and puts a fake key where a recorded answer delivers one.
    """

    def __init__(self, name: str, api_key: Optional[str] = FAKE_API_KEY) -> None:
        """Keep what the double needs; nothing is sent yet."""
        path = RECORDINGS / name
        self.recording = json.loads(path.read_text(encoding="ascii"))
        self.exchanges: List[Dict[str, Any]] = list(self.recording["exchanges"])
        self.position = 0
        self.sent: List[Sent] = []
        self.key = api_key
        self._issued = 0

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Compare the request with the recording and return its answer.

        A difference is recorded as a refusal (R2-S-F10) and raised.
        """
        try:
            return self._compare(url, method, headers, body)
        except AssertionError as error:
            raise refuse(str(error)) from None

    def _compare(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
    ) -> WireOutcome:
        """Check one request against the recording; return its answer."""
        self.sent.append((method, url, dict(headers), body))
        where = f"request {self.position + 1}"
        assert self.position < len(self.exchanges), f"{where}: not in the recording"
        exchange = self.exchanges[self.position]
        self.position += 1
        expected = exchange["request"]
        parts = urlsplit(url)
        assert f"{parts.scheme}://{parts.netloc}" == BASE_URL, where
        assert method == expected["method"], f"{where}: method {method}"
        assert parts.path == expected["path"], f"{where}: path {parts.path}"
        query = [list(pair) for pair in parse_qsl(parts.query, keep_blank_values=True)]
        assert query == expected.get("query", []), f"{where}: query {query}"
        self._check_headers(headers, expected.get("headers", {}), where)
        self._check_body(body, expected, where)
        return self._answer(exchange["response"])

    def _check_headers(
        self, headers: Dict[str, str], expected: Dict[str, str], where: str
    ) -> None:
        """Check the key header and the content type against the recording."""
        if "X-PAN-KEY" in expected:
            assert expected["X-PAN-KEY"] == MARKER, f"{where}: unredacted recording"
            assert headers.get("X-PAN-KEY") == self.key, f"{where}: key header"
        else:
            assert "X-PAN-KEY" not in headers, f"{where}: key sent where none belongs"
        wanted_type = expected.get("Content-Type")
        assert headers.get("Content-Type") == wanted_type, f"{where}: content type"

    def _check_body(
        self, body: Optional[bytes], expected: Dict[str, Any], where: str
    ) -> None:
        """Check the request body against the recording."""
        if "json" in expected:
            assert body is not None, f"{where}: body missing"
            assert json.loads(body) == expected["json"], f"{where}: body {body!r}"
        elif "form" in expected:
            assert body is not None, f"{where}: body missing"
            form = [list(pair) for pair in parse_qsl(body.decode("ascii"))]
            wanted = [
                [name, FAKE_PASSWORD if value == MARKER else value]
                for name, value in expected["form"]
            ]
            assert form == wanted, f"{where}: form body differs"
        else:
            assert body is None, f"{where}: unexpected body {body!r}"

    def _answer(self, response: Dict[str, Any]) -> WireOutcome:
        """Build the recorded answer, issuing a fake key where one is due."""
        if "failure" in response:
            return WireFailure(response["failure"], "recorded failure")
        if "json" in response:
            payload = json.dumps(response["json"])
        else:
            payload = response.get("text", "")
        if f"<key>{MARKER}</key>" in payload:
            self._issued += 1
            self.key = f"FAKE-SESSION-KEY-{self._issued}"
            payload = payload.replace(MARKER, self.key)
        headers = {k.lower(): v for k, v in response.get("headers", {}).items()}
        return WireResponse(response["status"], headers, payload.encode("utf-8"))

    def assert_finished(self) -> None:
        """Fail unless every recorded exchange was used."""
        assert self.position == len(
            self.exchanges
        ), f"{len(self.exchanges) - self.position} recorded exchanges were not sent"

    def methods_and_paths(self) -> List[Tuple[str, str]]:
        """Return (method, path-and-query) of every request sent."""
        return [(method, url[len(BASE_URL) :]) for method, url, _, _ in self.sent]


# The address every test host name resolves to: TEST-NET-1 (RFC 5737), which
# the address rules of OD-ADDR accept and which no test ever connects to.
TEST_ADDRESS = "192.0.2.10"


def fake_resolver(host: str, port: int, seconds_left: float) -> List[str]:
    """Resolve every host name of the tests without a lookup."""
    return [TEST_ADDRESS]


class LoopbackAdapter(PaloAltoPanosAdapter):
    """An adapter that may connect to the loopback address, for loopback tests.

    OD-ADDR makes the module refuse loopback addresses. Tests that run a TLS
    server on the loopback address use this subclass, which lets that address
    through; the module offers no switch for it, in a context or otherwise.
    """

    def _address_refusal(self, address: Any) -> Optional[str]:
        """Accept a loopback address; apply the module's rules to anything else."""
        if address.is_loopback:
            return None
        return super()._address_refusal(address)


def adapter_with(
    wire: Any,
    clock: Optional[FakeClock] = None,
    deadline_seconds: float = 25.0,
    proven: bool = True,
) -> PaloAltoPanosAdapter:
    """Return an adapter bound to a test wire and a fake clock.

    The jitter always draws the upper bound, so a test sees the longest
    wait the retry rules allow. With `proven` the adapter holds the V1.21
    proof for the test key and administrator already, as it would after its
    first commit in a process; the tests of that proof pass `proven=False`.
    """
    clock = clock or FakeClock()
    adapter = PaloAltoPanosAdapter(
        lambda ca_pem, address: wire,
        deadline_seconds=deadline_seconds,
        resolver=fake_resolver,
        clock=clock,
        sleep=clock.sleep,
        jitter=lambda low, high: high,
    )
    if proven:
        digest = hashlib.sha256(FAKE_API_KEY.encode("utf-8")).hexdigest()
        adapter._proven.add((BASE_URL, digest, FAKE_USER))
    return adapter


def deleted_names(pairs: Sequence[Tuple[str, str]]) -> List[str]:
    """Return the names of everything a DELETE was sent for, in order."""
    return [t.rsplit("name=", 1)[1] for method, t in pairs if method == "DELETE"]


def is_write(method: str, target: str) -> bool:
    """Tell whether a request changes the firewall.

    A REST request that is not a GET is a write, and so is a commit. The
    XML API requests of type `op`, `config` (action `show`) and `keygen`
    read or sign in and change nothing.
    """
    if target.startswith("/restapi/"):
        return method != "GET"
    return "type=commit" in target

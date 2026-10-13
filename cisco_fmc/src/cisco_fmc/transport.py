"""The HTTPS transport of the module, on `urllib` from the standard library.

Three layers, each small enough to test alone:

* `build_tls_context` builds the only TLS configuration the module uses:
  verification always on, against the CA bundle of the context and nothing
  else (A.2.12). There is no parameter that turns verification off.
* `UrllibWire` sends one request and reports one outcome. Its opener holds
  no redirect handler and no proxy handler, so a 3xx answer comes back as an
  answer and proxy settings of the environment are never read (A.2.13).
  Its connection class bounds every blocking step of the exchange by one
  moment, the end of the request's share of the deadline (OD-DEADLINE).
* `Transport` applies the retry rules of A.7 inside a deadline budget
  (A.2.11) and writes one structured log line per attempt (A.8).

The module opens a new connection for every request. That costs a TLS
handshake each time and keeps the transport free of connection state.
"""

from __future__ import annotations

import email.utils
import http.client
import io
import ipaddress
import json
import logging
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Optional,
    Protocol,
    Set,
    Tuple,
    Union,
    cast,
)
from urllib.parse import quote, urlencode

from . import assumptions
from .classify import (
    FAILURE_ADDRESS,
    FAILURE_DEADLINE,
    FAILURE_INVALID,
    FAILURE_OVERSIZE,
    FAILURE_TIMEOUT,
    FAILURE_TLS,
    FAILURE_UNREACHABLE,
)
from .limits import MAX_ANSWER_BYTES
from .redact import redact, redact_and_cut

LOGGER_NAME = "cisco_fmc"

# Retry rules of A.7: at most three attempts, exponential backoff with full
# jitter, base 1 second, factor 2, cap 8 seconds.
MAX_ATTEMPTS = 3
BACKOFF_BASE_SECONDS = 1.0
BACKOFF_FACTOR = 2.0
BACKOFF_CAP_SECONDS = 8.0

# The least time worth starting an attempt with. Below it the budget cannot
# cover a TLS handshake and an answer, and the call returns TIMEOUT instead.
MIN_ATTEMPT_SECONDS = 0.25

# The time kept free at the end of every attempt for the module to classify
# the outcome and build its result, so that the call itself returns before
# its deadline and not merely the socket (OD-DEADLINE).
RETURN_MARGIN_SECONDS = 0.05

# Answers are read in chunks of this size. An answer larger than
# `limits.MAX_ANSWER_BYTES` is refused, never cut (OD-SIZE).
_READ_CHUNK_BYTES = 64 * 1024

# The longest response body a DEBUG log line carries, after redaction.
DEBUG_BODY_CHARACTERS = 4096

# The label of the token requests (generatetoken, refreshtoken), whose
# answers are never logged.
TOKEN_LABEL = "token"

# TLS 1.3 only, with no option (OD-TLS, decided by the Client on 2026-10-11).
# Whether the Management Center negotiates TLS 1.3 on its web interface is
# not recorded yet; one that cannot is error class TLS.
TLS_VERSION = ssl.TLSVersion.TLSv1_3

# What reading a `Retry-After` date can raise.
_NOT_A_DATE = (TypeError, ValueError, OverflowError, OSError)
# A `Retry-After` value in seconds: a few ASCII digits and nothing else.
_SECONDS = re.compile(r"^[0-9]{1,9}$")

Pairs = Tuple[Tuple[str, str], ...]


@dataclass(frozen=True)
class HttpRequest:
    """One request the module sends, as data.

    `retry_ambiguous` is False for the one request that must not be sent
    twice when nobody knows whether the first copy arrived (the commit).
    `label` names the request in log lines.
    """

    method: str
    path: str
    query: Pairs = ()
    json_body: Optional[Dict[str, Any]] = None
    # The form of the key request holds the password; keep it out of `repr`.
    form: Optional[Pairs] = field(default=None, repr=False)
    retry_ambiguous: bool = True
    label: str = ""

    def target(self) -> str:
        """Return the path with its encoded query string."""
        if not self.query:
            return self.path
        return f"{self.path}?{urlencode(self.query, quote_via=quote)}"

    def encoded_body(self) -> Tuple[Optional[bytes], Optional[str]]:
        """Return the body bytes and their content type, or (None, None)."""
        if self.json_body is not None:
            text = json.dumps(self.json_body, separators=(",", ":"))
            return text.encode("utf-8"), "application/json"
        if self.form is not None:
            encoded = urlencode(self.form).encode("ascii")
            return encoded, "application/x-www-form-urlencoded"
        return None, None


@dataclass(frozen=True)
class WireResponse:
    """An HTTP answer as received. Header names are lower case."""

    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""


@dataclass(frozen=True)
class WireFailure:
    """A request that produced no HTTP answer.

    `sent` is False only when the request provably never left: the
    connection was refused or the name did not resolve.
    """

    kind: str
    detail: str
    sent: bool = True


WireOutcome = Union[WireResponse, WireFailure]


class Wire(Protocol):
    """The seam between the retry logic and the network."""

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Send one request once and report what happened."""
        ...


def build_tls_context(ca_pem: str) -> ssl.SSLContext:
    """Build the TLS client context for one firewall.

    Parameters:
        ca_pem: the CA bundle of the connection context, PEM text.

    Returns:
        A context that trusts the given bundle only (the system trust store
        is not loaded), verifies the certificate chain and the host name, and
        speaks TLS 1.3 and nothing else (A.2.12, OD-TLS). There is no
        parameter that lowers the version or turns verification off.

    Raises:
        ssl.SSLError: `ca_pem` holds no certificate the library can load.
    """
    # With `cadata` given, create_default_context loads that bundle and does
    # not load the system trust store.
    context = ssl.create_default_context(cadata=ca_pem)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = TLS_VERSION
    context.maximum_version = TLS_VERSION
    return context


class UnsentTimeoutError(TimeoutError):
    """The deadline passed before the request could have left: during name
    resolution, the connection or the TLS handshake."""


def _left(end: float) -> float:
    """Return the seconds left until `end`; raise once none are left."""
    left = end - time.monotonic()
    if left <= 0:
        raise TimeoutError("the deadline of the call has passed")
    return left


def resolve(host: str, port: int, end: float) -> List[Tuple[Any, ...]]:
    """Return the socket addresses of a host, as `getaddrinfo` gives them.

    An IP literal needs no resolution and is returned as it is. For a name,
    `getaddrinfo` is the only resolver of the standard library and it takes
    no timeout; a thread to bound it is not allowed (A.2.11). The module
    checks the deadline before the lookup and again after it, and fails the
    request as TIMEOUT when the lookup ended past it. What is bounded: the
    call never starts a lookup after its deadline and never connects after a
    lookup that outlasted it. What is not bounded: one lookup in progress,
    which the system resolver ends by its own timeout (on Linux with glibc,
    `timeout` and `attempts` of resolv.conf; by default 5 seconds per try).
    A Client that needs the bound to be exact gives `mgmt_url` an IP literal.
    """
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        family = socket.AF_INET6 if literal.version == 6 else socket.AF_INET
        sockaddr: Tuple[Any, ...] = (host, port)
        if literal.version == 6:
            sockaddr = (host, port, 0, 0)
        return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]
    if end - time.monotonic() <= 0:
        raise UnsentTimeoutError("no time was left for name resolution")
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if end - time.monotonic() <= 0:
        raise UnsentTimeoutError("name resolution outlasted the deadline")
    return [tuple(info) for info in found]


def _connect(host: str, port: int, end: float) -> socket.socket:
    """Open a TCP connection to the first address of the host, by `end`.

    `host` is an IP literal when the adapter has resolved the name already
    (OD-ADDR); then no lookup happens here.
    """
    family, kind, proto, _, sockaddr = resolve(host, port, end)[0]
    sock = socket.socket(family, kind, proto)
    try:
        sock.settimeout(_left(end))
        sock.connect(sockaddr)
    except TimeoutError as error:
        sock.close()
        raise UnsentTimeoutError("the connection was not made in time") from error
    except BaseException:
        sock.close()
        raise
    return sock


class BoundedSocket:
    """A connected TLS socket whose every blocking step ends by one moment.

    Before each send and each receive the socket timeout is set to the time
    left until `end`; once nothing is left the step fails with TimeoutError.
    A peer that sends its status line, its headers or its body one byte at a
    time therefore cannot hold a call past its deadline (security finding
    F1, conformance finding 4). `makefile` and the reference count mirror
    `socket.socket`, so that `http.client` can close the connection while
    the answer is still being read from it.
    """

    def __init__(self, sock: ssl.SSLSocket, end: float) -> None:
        """Wrap a connected socket; `end` is a `time.monotonic` moment."""
        self._sock = sock
        self._end = end
        self._io_refs = 0
        self._closed = False

    def _arm(self) -> None:
        """Set the socket timeout to the time left, or fail."""
        self._sock.settimeout(_left(self._end))

    def sendall(self, data: bytes) -> None:
        """Send all of `data` by the deadline."""
        self._arm()
        self._sock.sendall(data)

    def send(self, data: bytes) -> int:
        """Send part of `data` by the deadline."""
        self._arm()
        return self._sock.send(data)

    def recv_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> int:
        """Receive into a buffer by the deadline."""
        self._arm()
        return self._sock.recv_into(buffer, nbytes, flags)

    def makefile(self, mode: str = "rb", *args: Any, **kwargs: Any) -> Any:
        """Return a buffered reader over this socket (reading only)."""
        if mode != "rb":
            raise ValueError("only reading in binary mode is supported")
        self._io_refs += 1
        return io.BufferedReader(socket.SocketIO(cast(Any, self), "rb"))

    def fileno(self) -> int:
        """Return the file descriptor of the wrapped socket."""
        return self._sock.fileno()

    def _decref_socketios(self) -> None:
        """Close for real once the last reader and the owner let go."""
        self._io_refs -= 1
        if self._closed and self._io_refs <= 0:
            self._sock.close()

    def close(self) -> None:
        """Close now, or once the last open reader is closed."""
        self._closed = True
        if self._io_refs <= 0:
            self._sock.close()


class BoundedHTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection whose whole exchange ends by one moment.

    `timeout` (the request's share of the deadline) is turned into an end
    moment when the connection is built. Name resolution is checked against
    it (`resolve`), the TCP connection and the TLS handshake each get the
    time left as their timeout (both are bounded as a whole by the socket
    layer), and the connected socket is a `BoundedSocket`.
    """

    def __init__(
        self,
        host: str,
        /,
        *,
        port: Optional[int] = None,
        timeout: float = 0.0,
        source_address: Optional[Tuple[str, int]] = None,
        blocksize: int = 8192,
        context: Optional[ssl.SSLContext] = None,
        address: Optional[str] = None,
    ) -> None:
        """Build the connection; nothing is sent before `connect`.

        `context` is required; it has a default only to keep the signature
        `urllib` expects of a connection class. `address`, when given, is the
        IP address to connect to in place of resolving `host` (OD-ADDR); the
        certificate is still verified against `host`.
        """
        if context is None:
            raise ValueError("a TLS context is required")
        super().__init__(host, port, timeout=timeout, context=context)
        self._tls = context
        self._address = address
        self._end = time.monotonic() + float(timeout)

    def connect(self) -> None:
        """Resolve, connect and shake hands, each by the end moment."""
        raw = _connect(self._address or self.host, self.port, self._end)
        try:
            raw.settimeout(_left(self._end))
            tls = self._tls.wrap_socket(raw, server_hostname=self.host)
        except TimeoutError as error:
            raw.close()
            raise UnsentTimeoutError(
                "the TLS handshake was not done in time"
            ) from error
        except BaseException:
            raw.close()
            raise
        self.sock = cast(Any, BoundedSocket(tls, self._end))


class BoundedHTTPSHandler(urllib.request.HTTPSHandler):
    """The HTTPS handler of `urllib`, opening `BoundedHTTPSConnection`."""

    def __init__(self, context: ssl.SSLContext, address: Optional[str] = None) -> None:
        """Keep the one TLS context and the address to connect to."""
        super().__init__(context=context)
        self._tls = context
        self._address = address

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        """Open the request on a bounded connection."""
        return self.do_open(
            BoundedHTTPSConnection, req, context=self._tls, address=self._address
        )


def _failure_from(error: BaseException) -> WireFailure:
    """Map a transport exception to the failure kinds of the classifier."""
    if isinstance(error, UnsentTimeoutError):
        return WireFailure(FAILURE_TIMEOUT, str(error), False)
    if isinstance(error, ssl.SSLCertVerificationError):
        reason = getattr(error, "verify_message", None) or "verification failed"
        return WireFailure(FAILURE_TLS, f"certificate did not verify: {reason}", False)
    if isinstance(error, ssl.SSLError):
        # A handshake that fails for another reason (no shared protocol
        # version, no shared cipher) is a configuration fault of the TLS
        # layer as well; repeating it does not help.
        reason = getattr(error, "reason", None) or type(error).__name__
        return WireFailure(FAILURE_TLS, f"TLS handshake failed: {reason}", False)
    if isinstance(error, TimeoutError):
        return WireFailure(FAILURE_TIMEOUT, "no answer within the socket timeout")
    if isinstance(error, (ConnectionRefusedError, socket.gaierror)):
        name = type(error).__name__
        return WireFailure(FAILURE_UNREACHABLE, f"no connection: {name}", False)
    return WireFailure(FAILURE_UNREACHABLE, f"connection lost: {type(error).__name__}")


class UrllibWire:
    """Send requests with `urllib`, pinned to one CA bundle.

    The opener is assembled by hand instead of with `build_opener`, which
    would add a proxy handler fed from the environment and a redirect
    handler. Without a redirect handler a 3xx answer reaches the default
    error handler and is returned as an answer, never followed. The HTTPS
    handler opens `BoundedHTTPSConnection`, so `timeout` of `send` bounds the
    whole exchange, not each step of it.
    """

    def __init__(self, ca_pem: str, address: Optional[str] = None) -> None:
        """Build the opener for one CA bundle (see `build_tls_context`).

        `address` is the IP address the adapter resolved for the host of
        `mgmt_url` and checked (OD-ADDR); every connection goes to it, and
        the certificate is verified against the host name of the URL.
        Without it the wire resolves the host itself.
        """
        context = build_tls_context(ca_pem)
        self._opener = urllib.request.OpenerDirector()
        self.handlers: Tuple[urllib.request.BaseHandler, ...] = (
            BoundedHTTPSHandler(context, address),
            urllib.request.HTTPDefaultErrorHandler(),
            urllib.request.HTTPErrorProcessor(),
            urllib.request.UnknownHandler(),
        )
        for handler in self.handlers:
            self._opener.add_handler(handler)

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Send one request once; never raises for a transport fault."""
        if not url.lower().startswith("https://"):
            # The adapter validates `mgmt_url` first; this guard keeps the
            # transport safe if it is ever used without that validation.
            return WireFailure(FAILURE_UNREACHABLE, "only https is spoken", False)
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        started = time.monotonic()
        try:
            with self._opener.open(request, timeout=timeout) as answer:
                payload = _read_bounded(answer, started, timeout)
                return WireResponse(answer.status, _lower(answer.headers), payload)
        except urllib.error.HTTPError as error:
            # A status outside 2xx still is an answer; its body carries the
            # vendor's error code.
            with error:
                try:
                    payload = _read_bounded(error, started, timeout)
                except (OSError, http.client.HTTPException) as broken:
                    return _failure_from(broken)
                except _OversizeError:
                    detail = f"the answer is larger than {MAX_ANSWER_BYTES} bytes"
                    return WireFailure(FAILURE_OVERSIZE, detail)
                return WireResponse(error.code, _lower(error.headers), payload)
        except urllib.error.URLError as error:
            reason = error.reason
            if isinstance(reason, BaseException):
                return _failure_from(reason)
            return WireFailure(FAILURE_UNREACHABLE, "no connection", False)
        except (OSError, http.client.HTTPException) as error:
            return _failure_from(error)
        except _OversizeError:
            detail = f"the answer is larger than {MAX_ANSWER_BYTES} bytes"
            return WireFailure(FAILURE_OVERSIZE, detail)
        except ValueError:
            # The HTTP library refuses a header or URL it cannot send, and its
            # message quotes the value, which may be a key. Nothing of the
            # message is kept (security item N3); nothing was sent.
            return WireFailure(FAILURE_INVALID, "the request could not be sent", False)


def _lower(headers: Any) -> Dict[str, str]:
    """Return response headers as a plain dict with lower-case names."""
    return {str(name).lower(): str(value) for name, value in headers.items()}


def _read_bounded(answer: Any, started: float, timeout: float) -> bytes:
    """Read a body in chunks, bounded in size and in total time.

    The socket timeout bounds one read; a peer that sends a byte at a time
    could stretch the body far past it. Checking the clock between chunks
    keeps the whole request inside its share of the budget.

    Raises:
        _OversizeError: the answer announces, or delivers, more than
            `MAX_ANSWER_BYTES`; it is refused, never cut (OD-SIZE).
    """
    declared = answer.headers.get("Content-Length") if answer.headers else None
    if declared is not None and declared.strip().isdigit():
        if len(declared.strip()) > 12 or int(declared) > MAX_ANSWER_BYTES:
            raise _OversizeError()
    chunks = []
    size = 0
    while True:
        chunk = answer.read(_READ_CHUNK_BYTES)
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_ANSWER_BYTES:
            raise _OversizeError()
        if time.monotonic() - started > timeout:
            raise TimeoutError("the answer did not finish in time")
    return b"".join(chunks)


class _OversizeError(Exception):
    """An answer over the ceiling of OD-SIZE; never leaves this module."""


class Deadline:
    """The time budget of one call (A.2.11), on an injected clock."""

    def __init__(self, clock: Callable[[], float], seconds: float) -> None:
        """Start the budget now, on the given clock."""
        self._clock = clock
        self._end = clock() + seconds

    def remaining(self) -> float:
        """Return the seconds left; negative once the budget is spent."""
        return self._end - self._clock()

    def shortened(self, seconds: float) -> "Deadline":
        """Return a deadline that ends `seconds` earlier than this one."""
        return Deadline(self._clock, self.remaining() - seconds)


def backoff_ceiling(attempt: int) -> float:
    """Return the upper bound of the wait after failed attempt `attempt`.

    Attempt 1 gives 1 second, attempt 2 gives 2, then 4, capped at 8.
    """
    ceiling = BACKOFF_BASE_SECONDS * (BACKOFF_FACTOR ** (attempt - 1))
    return min(BACKOFF_CAP_SECONDS, ceiling)


def parse_retry_after(value: Optional[str], now: float) -> Optional[float]:
    """Read a `Retry-After` header as seconds from now.

    Parameters:
        value: the header value, either a number of seconds or an HTTP date.
        now: the current wall-clock time in seconds since the epoch.

    Returns:
        The wait in seconds (never negative), or None when the header is
        absent or cannot be read.
    """
    if value is None:
        return None
    text = value.strip()
    if _SECONDS.fullmatch(text):
        return float(text)
    try:
        moment = email.utils.parsedate_to_datetime(text)
        return max(0.0, moment.timestamp() - now)
    except _NOT_A_DATE:
        return None


def retry_delay(
    attempt: int,
    retry_after: Optional[float],
    jitter: Callable[[float, float], float],
) -> float:
    """Return the wait before the next attempt.

    A `Retry-After` value is honoured as given. Otherwise the wait is drawn
    uniformly between zero and the backoff ceiling (full jitter), so that
    several callers that failed together do not retry together.
    """
    if retry_after is not None:
        return retry_after
    return jitter(0.0, backoff_ceiling(attempt))


def should_retry(outcome: WireOutcome, request: HttpRequest) -> bool:
    """Tell whether an outcome is a transient fault worth another attempt.

    A request whose first copy may have arrived is repeated only when the
    request allows it (`retry_ambiguous`); a request that provably never
    left, and one the vendor refused for rate, is always safe to repeat.
    """
    if isinstance(outcome, WireFailure):
        if outcome.kind in (
            FAILURE_TLS,
            FAILURE_INVALID,
            FAILURE_OVERSIZE,
            FAILURE_ADDRESS,
        ):
            return False
        return (not outcome.sent) or request.retry_ambiguous
    if outcome.status == assumptions.HTTP_STATUS_RATE_LIMITED:
        return True
    return outcome.status >= 500 and request.retry_ambiguous


@dataclass(frozen=True)
class Reply:
    """The final outcome of one request after the retry rules were applied.

    Exactly one of `status` and `failure` is set. `attempts` is the number
    of copies sent; a create that was sent more than once and then meets
    "already exists" may be looking at its own first copy. `delivered` is
    False only when no copy can have reached the firewall.
    """

    status: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    failure: Optional[str] = None
    detail: str = ""
    attempts: int = 0
    delivered: bool = False

    def fate_unknown(self) -> bool:
        """Tell whether the firewall may have applied the request unseen.

        True when a copy may have arrived and no answer says what became of
        it: no answer at all, or a server fault.
        """
        return self.delivered and (self.status is None or self.status >= 500)


class Transport:
    """Send requests to one firewall with retries inside a deadline."""

    def __init__(
        self,
        wire: Wire,
        base_url: str,
        *,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        jitter: Callable[[float, float], float],
        secrets: Set[str],
        log_fields: Dict[str, Any],
        log_secrets: Iterable[str] = (),
    ) -> None:
        """Bind the transport to one call.

        Parameters:
            wire: the object that performs the network exchange.
            base_url: scheme, host and optional port of `mgmt_url`.
            clock: a monotonic clock; injected so tests control time.
            sleep: the function that waits between attempts.
            jitter: draws the wait between two bounds.
            secrets: the secret values of the call, shared with the adapter,
                which adds a key obtained during the call.
            log_fields: fields every log line of the call carries
                (`request_id`, `method`).
            log_secrets: values kept out of log lines only, not out of
                results: the user name of a user and password (A.5 lists
                it as a secret field; security item S-N6). A result keeps
                it, because the user name is also the commit administrator
                and may be part of a rule description.
        """
        self._wire = wire
        self._base_url = base_url
        self._clock = clock
        self._sleep = sleep
        self._jitter = jitter
        self._secrets = secrets
        self._log_secrets = frozenset(value for value in log_secrets if value)
        self._log_fields = log_fields
        self._logger = logging.getLogger(LOGGER_NAME)

    def send(
        self, request: HttpRequest, deadline: Deadline, headers: Dict[str, str]
    ) -> Reply:
        """Send one request, repeating it as A.7 allows.

        Returns:
            The last outcome. When the budget cannot cover an attempt, or the
            wait before the next one, the failure kind is `deadline`, which
            the classifier maps to TIMEOUT; the transport never sleeps past
            the deadline.
        """
        body, content_type = request.encoded_body()
        all_headers = dict(headers)
        if content_type is not None:
            all_headers["Content-Type"] = content_type
        url = self._base_url + request.target()
        attempt = 0
        delivered = False
        while True:
            attempt += 1
            remaining = deadline.remaining()
            if remaining < MIN_ATTEMPT_SECONDS:
                detail = "the deadline budget cannot cover another attempt"
                return Reply(
                    failure=FAILURE_DEADLINE,
                    detail=detail,
                    attempts=attempt - 1,
                    delivered=delivered,
                )
            started = self._clock()
            share = remaining - RETURN_MARGIN_SECONDS
            outcome = _within_ceiling(
                self._wire.send(url, request.method, all_headers, body, share)
            )
            elapsed_ms = int((self._clock() - started) * 1000)
            self._log_attempt(request, outcome, attempt, elapsed_ms)
            delivered = delivered or isinstance(outcome, WireResponse) or outcome.sent
            if attempt >= MAX_ATTEMPTS or not should_retry(outcome, request):
                return _reply_from(outcome, attempt, delivered)
            delay = retry_delay(attempt, _retry_after(outcome), self._jitter)
            if delay + MIN_ATTEMPT_SECONDS > deadline.remaining():
                detail = "the deadline budget cannot cover the wait before a retry"
                return Reply(
                    failure=FAILURE_DEADLINE,
                    detail=detail,
                    attempts=attempt,
                    delivered=delivered,
                )
            self._sleep(delay)

    def _log_attempt(
        self, request: HttpRequest, outcome: WireOutcome, attempt: int, elapsed_ms: int
    ) -> None:
        """Write the structured log line of one attempt (A.8).

        The line at INFO carries the path without its query. Bodies and the
        query are written at DEBUG only, after redaction.
        """
        fields: Dict[str, Any] = dict(self._log_fields)
        fields.update(
            {
                "event": "http",
                "step": request.label,
                "http_method": request.method,
                "path": request.path,
                "attempt": attempt,
                "elapsed_ms": elapsed_ms,
            }
        )
        if isinstance(outcome, WireResponse):
            fields["status"] = outcome.status
        else:
            fields["status"] = None
            fields["failure"] = outcome.kind
        hidden = set(self._secrets) | self._log_secrets
        self._logger.info(json.dumps(redact(fields, hidden), sort_keys=True))
        if self._logger.isEnabledFor(logging.DEBUG):
            debug: Dict[str, Any] = dict(fields)
            debug["event"] = "http_body"
            debug["target"] = request.target()
            debug["request_body"] = request.json_body or dict(request.form or ())
            if request.label == TOKEN_LABEL:
                # The answer of a token request carries the tokens: its body
                # is never logged, redaction or not (security item S-N8).
                debug["response_body"] = "(omitted: answer of a token request)"
            elif isinstance(outcome, WireResponse):
                # Redacted whole, then cut (A.8, security finding F4).
                debug["response_body"] = redact_and_cut(
                    outcome.body.decode("utf-8", errors="replace"),
                    hidden,
                    DEBUG_BODY_CHARACTERS,
                )
            self._logger.debug(json.dumps(redact(debug, hidden), sort_keys=True))


def _within_ceiling(outcome: WireOutcome) -> WireOutcome:
    """Refuse an answer over the ceiling, whatever wire delivered it."""
    if isinstance(outcome, WireResponse) and len(outcome.body) > MAX_ANSWER_BYTES:
        detail = f"the answer is larger than {MAX_ANSWER_BYTES} bytes"
        return WireFailure(FAILURE_OVERSIZE, detail)
    return outcome


def _reply_from(outcome: WireOutcome, attempts: int, delivered: bool) -> Reply:
    """Turn the outcome of the last attempt into a reply."""
    if isinstance(outcome, WireResponse):
        return Reply(
            status=outcome.status,
            headers=outcome.headers,
            body=outcome.body,
            attempts=attempts,
            delivered=True,
        )
    return Reply(
        failure=outcome.kind,
        detail=outcome.detail,
        attempts=attempts,
        delivered=delivered,
    )


def _retry_after(outcome: WireOutcome) -> Optional[float]:
    """Return the `Retry-After` wait of an answer, if it carries one."""
    if isinstance(outcome, WireResponse):
        return parse_retry_after(outcome.headers.get("retry-after"), time.time())
    return None

"""The HTTPS transport of the module, on `urllib` from the standard library.

Three layers, each small enough to test alone:

* `build_tls_context` builds the only TLS configuration the module uses:
  verification always on, against the CA bundle of the context and nothing
  else (A.2.12). There is no parameter that turns verification off.
* `UrllibWire` sends one request and reports one outcome. Its opener holds
  no redirect handler and no proxy handler, so a 3xx answer comes back as an
  answer and proxy settings of the environment are never read (A.2.13).
* `Transport` applies the retry rules of A.7 inside a deadline budget
  (A.2.11) and writes one structured log line per attempt (A.8).

The module opens a new connection for every request. That costs a TLS
handshake each time and keeps the transport free of connection state.
"""

from __future__ import annotations

import email.utils
import http.client
import json
import logging
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional, Protocol, Set, Tuple, Union
from urllib.parse import quote, urlencode

from . import assumptions
from .classify import (
    FAILURE_DEADLINE,
    FAILURE_INVALID,
    FAILURE_OVERSIZE,
    FAILURE_TIMEOUT,
    FAILURE_TLS,
    FAILURE_UNREACHABLE,
)
from .limits import MAX_ANSWER_BYTES
from .redact import redact, redact_and_cut

LOGGER_NAME = "palo_alto_panos"

# Retry rules of A.7: at most three attempts, exponential backoff with full
# jitter, base 1 second, factor 2, cap 8 seconds.
MAX_ATTEMPTS = 3
BACKOFF_BASE_SECONDS = 1.0
BACKOFF_FACTOR = 2.0
BACKOFF_CAP_SECONDS = 8.0

# The least time worth starting an attempt with. Below it the budget cannot
# cover a TLS handshake and an answer, and the call returns TIMEOUT instead.
MIN_ATTEMPT_SECONDS = 0.25

# Answers are read in chunks of this size. An answer larger than
# `limits.MAX_ANSWER_BYTES` is refused, never cut (OD-SIZE).
_READ_CHUNK_BYTES = 64 * 1024

# The longest response body a DEBUG log line carries, after redaction.
DEBUG_BODY_CHARACTERS = 4096

# TLS 1.3 only, with no option (OD-TLS, decided by the Client on 2026-10-11).
# PAN-OS 11.1.15 negotiates TLS 1.3 on its management interface (VERIFIED
# 2026-10-09). A firewall that cannot negotiate it is error class TLS.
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


def _failure_from(error: BaseException) -> WireFailure:
    """Map a transport exception to the failure kinds of the classifier."""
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
    error handler and is returned as an answer, never followed.
    """

    def __init__(self, ca_pem: str) -> None:
        """Build the opener for one CA bundle (see `build_tls_context`)."""
        context = build_tls_context(ca_pem)
        self._opener = urllib.request.OpenerDirector()
        self.handlers: Tuple[urllib.request.BaseHandler, ...] = (
            urllib.request.HTTPSHandler(context=context),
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
        if outcome.kind in (FAILURE_TLS, FAILURE_INVALID, FAILURE_OVERSIZE):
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
        """
        self._wire = wire
        self._base_url = base_url
        self._clock = clock
        self._sleep = sleep
        self._jitter = jitter
        self._secrets = secrets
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
            outcome = _within_ceiling(
                self._wire.send(url, request.method, all_headers, body, remaining)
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
        self._logger.info(json.dumps(redact(fields, self._secrets), sort_keys=True))
        if self._logger.isEnabledFor(logging.DEBUG):
            debug: Dict[str, Any] = dict(fields)
            debug["event"] = "http_body"
            debug["target"] = request.target()
            debug["request_body"] = request.json_body or dict(request.form or ())
            if isinstance(outcome, WireResponse):
                # Redacted whole, then cut (A.8, security finding F4).
                debug["response_body"] = redact_and_cut(
                    outcome.body.decode("utf-8", errors="replace"),
                    self._secrets,
                    DEBUG_BODY_CHARACTERS,
                )
            self._logger.debug(json.dumps(redact(debug, self._secrets), sort_keys=True))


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

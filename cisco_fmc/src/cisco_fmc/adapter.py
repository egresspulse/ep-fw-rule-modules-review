"""The adapter: every method of the plug-in interface, for the Management Center.

The adapter owns the order of requests and nothing else. What a request
looks like and what an answer holds are decided in `translate`, what an
answer means in `classify`, how a request travels in `transport`, and
which unverified vendor facts all of that rests on in `assumptions`.

How a call is kept safe:

* Reads come first. Nothing is written until the policy, the lock state,
  the rule and every object have been read and compared (A.2.5).
* Every write registers its own undo. When a call fails before a
  deployment has been accepted, the undo steps run in reverse order
  (A.2.8), inside the share of the deadline kept for them (OD-UNDO-BUDGET).
* A deployment carries every pending change of a device. The module reads
  who made each pending change first and follows `deploy_policy` and the
  blocked-commit policy of Part A (docs/design.md).
* A transient fault is returned as a result, never raised (A.7). The
  private exception `_Abort` only carries a classified failure from the
  step that met it to the public method that turns it into a result.

One adapter object serves one caller at a time: it sends one request at a
time per Management Center and starts no thread.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import ipaddress
import json
import logging
import math
import secrets
import ssl
import time
import uuid
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Deque,
    Dict,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)
from urllib.parse import urlsplit

from . import assumptions, translate
from .classify import (
    FAILURE_ADDRESS,
    FAILURE_INVALID,
    FAILURE_TIMEOUT,
    FAILURE_UNREACHABLE,
    Verdict,
    classify,
    classify_failure,
)
from .contract import (
    AUTH_FAILED,
    NOT_FOUND,
    RATE_LIMITED,
    STATE_ABSENT,
    STATE_FAILED,
    VALIDATION,
    VENDOR_ERROR,
    VENDOR_TAG,
    AuthResult,
    Capabilities,
    Context,
    HealthResult,
    ObservedRule,
    RuleResult,
    VendorResponse,
)
from .limits import MAX_LIST_ENTRIES, MAX_RETURNED_CHARACTERS
from .redact import redact_and_cut
from .translate import Settings, ValidationFailure
from .transport import (
    LOGGER_NAME,
    Deadline,
    HttpRequest,
    Reply,
    Transport,
    UrllibWire,
    Wire,
    WireFailure,
    WireOutcome,
    resolve,
)

# The hard bound on one call when the Client sets none (OD-DEADLINE).
DEFAULT_DEADLINE_SECONDS = 30.0

# OD-UNDO-BUDGET: the share of the deadline every writing call keeps for its
# undo steps when the Client sets none.
DEFAULT_UNDO_SHARE = 0.2

# As OD-COMMIT-UNKNOWN of Part 1: the time after which the Client's platform
# settles a deployment request of unknown fate with verify_status.
DEFAULT_RETRY_AFTER_SECONDS = 900

# The wait between two reads of a deployment task. A choice of the module.
TASK_POLL_SECONDS = 5.0

# The excerpt of the last answer is one returned string of OD-SIZE.
EXCERPT_CHARACTERS = MAX_RETURNED_CHARACTERS

# The window of the module's own request count (section 2.5).
_RATE_WINDOW_SECONDS = 60.0

# What reading a body as JSON can raise: a decode error, an integer of more
# digits than Python converts, and a nesting deeper than the parser allows.
_NOT_JSON = (ValueError, RecursionError)

# Builds the network seam of one call from the CA bundle and the IP address
# the call connects to.
WireFactory = Callable[[str, str], Wire]

# Resolves a host name: (host, port, seconds left) to IP address strings.
Resolver = Callable[[str, int, float], List[str]]

IpAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


@dataclass(frozen=True)
class _Failure:
    """A classified failure on its way to becoming a result.

    `settled` marks a failure of a read-back whose read completed and
    showed a difference; any other failure of a read-back means the read
    did not complete, which after a successful deployment is state
    `in_force_unproven` (A.7, decision D2).
    """

    error_class: str
    retryable: bool
    detail: str
    state: str = STATE_FAILED
    activation_id: Optional[str] = None
    settled: bool = False
    retry_after_seconds: Optional[int] = None
    # Names that stay staged and are named in `created_objects`.
    staged: Optional[Tuple[str, ...]] = None


class _Abort(Exception):
    """Carries a `_Failure` from a step to the public method. Never escapes."""

    def __init__(self, failure: _Failure) -> None:
        """Keep the failure that ends the call."""
        super().__init__(failure.detail)
        self.failure = failure


@dataclass(frozen=True)
class _Undo:
    """How to take back one write of the current call."""

    name: str
    requests: Tuple[HttpRequest, ...]
    created_object: bool = False


@dataclass
class _Token:
    """The tokens held for one account on one Management Center (A.2.10)."""

    access: str = field(repr=False)
    refresh: str = field(repr=False)
    domain: str
    obtained: float
    refreshes: int = 0


@dataclass
class _Call:
    """Everything one public method call carries from step to step."""

    settings: Settings
    method: str
    request_id: str
    overall: Deadline
    deadline: Deadline
    transport: Transport
    secrets: Set[str] = field(repr=False)
    rule_name: Optional[str] = None
    renewed: bool = False
    keep_staged: bool = False
    domain: Optional[str] = None
    policy_id: Optional[str] = None
    committing: Tuple[str, ...] = ()
    committed_for_others: Optional[List[str]] = None
    undo: List[_Undo] = field(default_factory=list)
    last: VendorResponse = field(default_factory=VendorResponse)
    observed: Optional[ObservedRule] = None


class CiscoFmcAdapter:
    """Applies and removes block rules through one Management Center per call."""

    def __init__(
        self,
        wire_factory: Optional[WireFactory] = None,
        *,
        deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
        undo_share: float = DEFAULT_UNDO_SHARE,
        retry_after_seconds: int = DEFAULT_RETRY_AFTER_SECONDS,
        address_allow_list: Sequence[str] = (),
        resolver: Optional[Resolver] = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Optional[Callable[[float, float], float]] = None,
    ) -> None:
        """Create an adapter.

        Parameters:
            wire_factory: builds the network seam from a CA bundle and an
                address; tests pass one that replays recorded exchanges.
            deadline_seconds: the hard bound on every call of this adapter,
                from entry to return, counting name resolution, connection,
                handshake, every slow read, every wait and every undo step
                (A.2.11, OD-DEADLINE). Set by the Client at integration.
            undo_share: the share of the deadline every writing call keeps
                for its undo steps, between 0 and 1 (OD-UNDO-BUDGET).
            retry_after_seconds: the time after which the caller settles a
                deployment request of unknown fate with `verify_status`.
            address_allow_list: the networks (CIDR text) the address of
                `mgmt_url` must fall in (OD-ADDR). Empty allows every
                address the fixed rule does not refuse.
            resolver: resolves the host of `mgmt_url` to IP addresses.
            clock: a monotonic clock, injected so tests control time.
            sleep: waits between retries and task reads.
            jitter: draws a wait between two bounds.
        """
        self._deadline_seconds = _positive_seconds(deadline_seconds, "deadline_seconds")
        self._undo_share = _share(undo_share, "undo_share")
        self._retry_after_seconds = _whole_number(
            retry_after_seconds, "retry_after_seconds"
        )
        self._wire_factory: WireFactory = wire_factory or UrllibWire
        self._allow = tuple(
            ipaddress.ip_network(entry, strict=False) for entry in address_allow_list
        )
        self._resolver: Resolver = resolver or _system_resolver
        self._clock = clock
        self._sleep = sleep
        self._jitter = jitter or secrets.SystemRandom().uniform
        self._logger = logging.getLogger(LOGGER_NAME)
        # Tokens held in memory only (A.2.10), by Management Center, user and
        # a digest of the password.
        self._tokens: Dict[Tuple[str, str, str], _Token] = {}
        # The times of the requests sent in the last minute, by Management
        # Center (section 2.5: the module keeps its own count).
        self._sent: Dict[str, Deque[float]] = {}

    # ------------------------------------------------------------------
    # Interface of A.4
    # ------------------------------------------------------------------

    def capabilities(self) -> Capabilities:
        """Describe the module; no network call (A.4.1)."""
        return Capabilities(
            vendor=VENDOR_TAG,
            supported_versions=list(assumptions.SUPPORTED_VERSIONS),
            destination_kinds=["fqdn", "ip", "cidr"],
            max_rule_name_length=assumptions.RULE_NAME_MAX_LENGTH,
            max_object_name_length=assumptions.OBJECT_NAME_MAX_LENGTH,
            max_comment_length=assumptions.COMMENT_MAX_LENGTH,
            allowed_name_characters=assumptions.NAME_ALLOWED_CHARACTERS,
            activation_model="deploy",
            activation_scoped_to_own_changes=False,
            fqdn_max_resolved_addresses=assumptions.FQDN_MAX_RESOLVED_ADDRESSES,
        )

    def authenticate(self, ctx: Context) -> AuthResult:
        """Obtain a token with the user and password (A.4.2, section 2.3).

        One token request is sent; `verified` is true when it was accepted.
        """
        return self._session(ctx, "authenticate", refresh=False)

    def refresh_session(self, ctx: Context) -> AuthResult:
        """Renew the token (A.4.2): refresh while refreshes are left.

        A held token is refreshed while fewer than three refreshes were
        made; otherwise, and when no token is held, a new one is requested.
        """
        return self._session(ctx, "refresh_session", refresh=True)

    def health_check(self, ctx: Context) -> HealthResult:
        """Prove reachability, TLS, sign-in and read access (A.4.3).

        Read-only. The token request; the server version; the policy found
        by name; the device record of each target device; and the two reads
        the read-back uses: the complete rule list of the policy and the
        deployable-devices list. Nothing is written, nothing is deployed and
        no lock is taken. The rights to write objects and rules and to
        deploy cannot be proved by a read and are not proved here.
        """
        info: Dict[str, Optional[str]] = {}

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            version = self._get(call, translate.server_version_request())
            info["software_version"] = _version_of(version)
            self._policy_id(call)
            devices = self._list(call, assumptions.DEVICE_RECORDS_PATH)
            first: Optional[Any] = None
            for name in call.settings.target_devices:
                found = translate.find_by_name(devices, name)
                if len(found) != 1:
                    raise _not_found(f"target device {name} is not on the list")
                first = first if first is not None else found[0]
            info["model"] = translate.text_field(first, assumptions.DEVICE_MODEL_KEY)
            info["serial"] = translate.text_field(first, assumptions.DEVICE_SERIAL_KEY)
            self._rules(call)
            self._list(call, translate.DEPLOYABLE_PATH)
            return self._done(call, STATE_ABSENT)

        result = self._run(ctx, "health_check", None, body, reserve=False)
        returned = {
            key: (
                None
                if value is None
                else redact_and_cut(value, set(), MAX_RETURNED_CHARACTERS)
            )
            for key, value in info.items()
        }
        ok = result.succeeded
        return HealthResult(
            model=returned.get("model") if ok else None,
            serial=returned.get("serial") if ok else None,
            software_version=returned.get("software_version") if ok else None,
            **_outcome(result),
        )

    def close(self, ctx: Context) -> None:
        """Forget the tokens held for this Management Center (A.4.10).

        The module depends on no logout request (section 2.2); nothing is
        sent. Calling it twice, or with a context that is not valid, does
        nothing.
        """
        try:
            base_url = translate.settings_from_context(ctx).base_url
        except ValidationFailure:
            return
        for holder in [key for key in self._tokens if key[0] == base_url]:
            del self._tokens[holder]

    # ------------------------------------------------------------------
    # The frame around every call
    # ------------------------------------------------------------------

    def _run(
        self,
        ctx: Context,
        method: str,
        request_id: Optional[str],
        body: Callable[[_Call], RuleResult],
        *,
        reserve: bool = True,
    ) -> RuleResult:
        """Validate the context, run one method body and classify its end.

        Parameters:
            ctx: the connection context.
            method: the public method name, for log lines.
            request_id: the id of the payload, when the method has one.
            body: the steps of the method; it returns the success result or
                raises `_Abort` or `ValidationFailure`.
            reserve: hold back part of the budget for undo steps; False for
                the methods that write nothing.
        """
        call_id = request_id or _context_request_id(ctx) or str(uuid.uuid4())
        try:
            settings = translate.settings_from_context(ctx)
        except ValidationFailure as refused:
            return _refused(call_id, refused.detail)
        seconds = self._deadline_seconds
        held_back = seconds * self._undo_share if reserve else 0.0
        overall = Deadline(self._clock, seconds)
        secret_values = settings.secrets()
        call = _Call(
            settings=settings,
            method=method,
            request_id=call_id,
            overall=overall,
            deadline=overall.shortened(held_back),
            transport=Transport(
                _CallWire(self, settings, overall),
                settings.base_url,
                clock=self._clock,
                sleep=self._sleep,
                jitter=self._jitter,
                secrets=secret_values,
                log_fields={"request_id": call_id, "method": method},
                log_secrets=[settings.username],
            ),
            secrets=secret_values,
        )
        try:
            result = body(call)
        except ValidationFailure as refused:
            result = self._failed(call, _Failure(VALIDATION, False, refused.detail))
        except _Abort as stop:
            result = self._failed(call, stop.failure)
        except Exception as error:
            # A.7: no vendor answer may make a method raise. Only the type
            # name is kept; the message of an exception may quote a secret.
            detail = f"the module could not read an answer ({type(error).__name__})"
            result = self._failed(call, _Failure(VENDOR_ERROR, False, detail))
        self._log_call(call, result)
        return result

    def _failed(self, call: _Call, failure: _Failure) -> RuleResult:
        """Undo what the call staged, then build the failure result.

        Nothing is undone once a deployment may have run (`keep_staged`) or
        when the state says the change stays (`activating`,
        `in_force_unproven`, `staged`).
        """
        detail = failure.detail
        tail = ""
        created = [step.name for step in call.undo if step.created_object]
        if failure.staged is not None:
            created = list(failure.staged)
        kept = failure.state != STATE_FAILED
        undone = not call.keep_staged and not kept
        if not undone and call.undo:
            stays = [step.name for step in call.undo]
            created += [name for name in stays if name not in created]
            tail = "; not undone, stays staged or in force: " + ", ".join(stays)
        if undone and call.undo:
            left = self._undo_all(call)
            if failure.staged is None:
                created = left
            else:
                created += [name for name in left if name not in created]
            if left:
                tail = f"; not undone: {', '.join(left)}"
        return RuleResult(
            request_id=call.request_id,
            succeeded=False,
            state=failure.state,
            rule_name=call.rule_name,
            retryable=failure.retryable,
            error_class=failure.error_class,
            error_detail=_with_tail(detail, tail, call.secrets),
            activation_id=failure.activation_id,
            created_objects=created,
            retry_after_seconds=failure.retry_after_seconds,
            vendor_response=call.last,
            observed=call.observed,
            committed_for_others=call.committed_for_others,
            may_include_unlisted=_unlisted(call),
        )

    def _done(
        self,
        call: _Call,
        state: str,
        *,
        rule_id: Optional[str] = None,
        already_present: bool = False,
        activation_id: Optional[str] = None,
    ) -> RuleResult:
        """Build the success result of a call."""
        return RuleResult(
            request_id=call.request_id,
            succeeded=True,
            state=state,
            rule_id=rule_id,
            rule_name=call.rule_name,
            already_present=already_present,
            activation_id=activation_id,
            created_objects=[s.name for s in call.undo if s.created_object],
            vendor_response=call.last,
            observed=call.observed,
            committed_for_others=call.committed_for_others,
            may_include_unlisted=_unlisted(call),
        )

    def _undo_all(self, call: _Call) -> List[str]:
        """Run the undo steps in reverse order; return what is left behind.

        The steps run against the whole budget, including the part held
        back from the forward steps. An answer that the entry is already
        gone counts as undone.
        """
        call.deadline = call.overall
        left: List[str] = []
        for step in reversed(call.undo):
            done = True
            for request in step.requests:
                try:
                    verdict, _, reply = self._send(call, request)
                except _Abort:
                    done = False
                    break
                gone = reply.status == 404
                if not verdict.ok and not gone:
                    done = False
                    break
            if not done:
                left.append(step.name)
        call.undo.clear()
        return left

    def _session(self, ctx: Context, method: str, *, refresh: bool) -> AuthResult:
        """Run authenticate or refresh_session and report `verified`."""
        verified: List[bool] = []

        def body(call: _Call) -> RuleResult:
            """Obtain or renew the token; nothing else is sent."""
            holder = _token_holder(call.settings)
            held = self._tokens.get(holder)
            if refresh and held is not None:
                self._refresh(call, holder, held)
            else:
                self._obtain(call, holder)
            verified.append(True)
            return self._done(call, STATE_ABSENT)

        result = self._run(ctx, method, None, body, reserve=False)
        return AuthResult(
            verified=bool(verified) and result.succeeded, **_outcome(result)
        )

    def _log_call(self, call: _Call, result: RuleResult) -> None:
        """Write the closing log line of a call (A.8); no detail, no secret."""
        fields = {
            "event": "call",
            "request_id": call.request_id,
            "method": call.method,
            "state": result.state,
            "succeeded": result.succeeded,
            "error_class": result.error_class,
            "elapsed_ms": int(
                (self._deadline_seconds - call.overall.remaining()) * 1000
            ),
        }
        self._logger.info(json.dumps(fields, sort_keys=True))

    # ------------------------------------------------------------------
    # Tokens (section 2.3)
    # ------------------------------------------------------------------

    def _token(self, call: _Call) -> _Token:
        """Return a usable token: held, refreshed before its age, or new."""
        holder = _token_holder(call.settings)
        held = self._tokens.get(holder)
        if held is None:
            return self._obtain(call, holder)
        age = self._clock() - held.obtained
        if age >= assumptions.TOKEN_REFRESH_AFTER_SECONDS:
            return self._refresh(call, holder, held)
        call.secrets.update({held.access, held.refresh})
        return held

    def _obtain(self, call: _Call, holder: Tuple[str, str, str]) -> _Token:
        """Request a new token with the user and password (section 2.3)."""
        settings = call.settings
        raw = f"{settings.username}:{settings.password}".encode("utf-8")
        basic = "Basic " + base64.b64encode(raw).decode("ascii")
        call.secrets.add(basic)
        call.secrets.add(basic.split(" ", 1)[1])
        reply = call.transport.send(
            translate.token_request(), call.deadline, {"Authorization": basic}
        )
        token = self._read_token(call, reply, None)
        self._tokens[holder] = token
        return token

    def _refresh(
        self, call: _Call, holder: Tuple[str, str, str], held: _Token
    ) -> _Token:
        """Refresh a held token, or obtain a new one after three refreshes."""
        call.secrets.update({held.access, held.refresh})
        if held.refreshes >= assumptions.TOKEN_MAX_REFRESHES:
            return self._obtain(call, holder)
        headers = {
            translate.ACCESS_HEADER: held.access,
            translate.REFRESH_HEADER: held.refresh,
        }
        reply = call.transport.send(translate.refresh_request(), call.deadline, headers)
        if reply.status is not None and not 200 <= reply.status < 300:
            # A refused refresh is no reason to give up: a new token may be
            # granted with the user and password.
            del self._tokens[holder]
            return self._obtain(call, holder)
        token = self._read_token(call, reply, held)
        self._tokens[holder] = token
        return token

    def _read_token(self, call: _Call, reply: Reply, held: Optional[_Token]) -> _Token:
        """Read the token headers of a token answer (section 2.3).

        A refusal is `AUTH_FAILED`; an answer without usable token headers
        is `VENDOR_ERROR`. The answer's body is never logged (transport).
        """
        if reply.status is None:
            verdict = classify_failure(reply.failure or "", reply.detail)
            raise _stop(verdict, "token request")
        if not 200 <= reply.status < 300:
            verdict = classify(reply.status, None)
            if reply.status == assumptions.HTTP_STATUS_STALE_TOKEN:
                verdict = Verdict(
                    ok=False,
                    error_class=AUTH_FAILED,
                    detail=f"the token request was refused (HTTP {reply.status})",
                )
            raise _stop(verdict, "token request")
        access = reply.headers.get(translate.ACCESS_HEADER.lower(), "")
        refresh = reply.headers.get(translate.REFRESH_HEADER.lower(), "")
        domain = reply.headers.get(translate.DOMAIN_HEADER.lower(), "")
        if held is not None and not domain:
            domain = held.domain
        if not (translate.header_safe(access) and translate.header_safe(refresh)):
            detail = "the token answer carried no usable token headers"
            raise _Abort(_Failure(VENDOR_ERROR, False, detail))
        call.secrets.update({access, refresh})
        return _Token(
            access=access,
            refresh=refresh,
            domain=domain,
            obtained=self._clock() if held is None else self._clock(),
            refreshes=0 if held is None else held.refreshes + 1,
        )

    # ------------------------------------------------------------------
    # One request and its answer
    # ------------------------------------------------------------------

    def _send(self, call: _Call, request: HttpRequest) -> Tuple[Verdict, Any, Reply]:
        """Send one request with the token; apply the renewal rule of A.4.2.

        A 401 is answered with one new token and one repeat per call; a
        second refusal stands as classified. The module's own count of
        requests in the last minute holds the request back, inside the
        deadline, when the documented rate would be passed (section 2.5).
        """

        def send_once() -> Reply:
            """Send the request once with the token held now."""
            token = self._token(call)
            self._pace(call)
            headers = {
                translate.ACCESS_HEADER: token.access,
                "Accept": "application/json",
            }
            return call.transport.send(request, call.deadline, headers)

        reply = send_once()
        verdict, parsed = self._read(call, reply)
        if verdict.stale_token and not call.renewed:
            call.renewed = True
            self._tokens.pop(_token_holder(call.settings), None)
            reply = send_once()
            verdict, parsed = self._read(call, reply)
        return verdict, parsed, reply

    def _pace(self, call: _Call) -> None:
        """Keep the module under the documented request rate (section 2.5).

        When the count of the last minute is full, the module waits for the
        oldest request to leave the window, if the deadline allows it;
        otherwise the call ends with `RATE_LIMITED`, retryable.
        """
        now = self._clock()
        sent = self._sent.setdefault(call.settings.base_url, collections.deque())
        while sent and now - sent[0] >= _RATE_WINDOW_SECONDS:
            sent.popleft()
        if len(sent) >= assumptions.REQUESTS_PER_MINUTE:
            wait = _RATE_WINDOW_SECONDS - (now - sent[0])
            if wait >= call.deadline.remaining():
                detail = (
                    "the module's own count of requests in the last minute is "
                    f"at the documented limit of {assumptions.REQUESTS_PER_MINUTE}"
                )
                raise _Abort(_Failure(RATE_LIMITED, True, detail))
            self._sleep(wait)
            now = self._clock()
            sent.popleft()
        sent.append(now)

    def _read(self, call: _Call, reply: Reply) -> Tuple[Verdict, Any]:
        """Classify one answer and remember it for the result.

        UTF-8 only: a body that is not UTF-8 or holds a NUL byte is not
        read; on a 2xx answer it is `VENDOR_ERROR` (the step decides).
        """
        if reply.status is None:
            verdict = classify_failure(reply.failure or "", reply.detail)
            call.last = VendorResponse(None, None, "")
            return verdict, None
        body = _json_body(reply.body)
        verdict = classify(reply.status, body)
        text = ""
        if reply.body and b"\x00" not in reply.body:
            raw = reply.body.decode("utf-8", errors="replace")
            text = redact_and_cut(raw, call.secrets, EXCERPT_CHARACTERS)
        call.last = VendorResponse(reply.status, None, text)
        return verdict, body

    def _get(self, call: _Call, request: HttpRequest) -> Any:
        """Send a read; return its JSON body or end the call with its class."""
        verdict, body, _ = self._send(call, request)
        if not verdict.ok:
            raise _stop(verdict, request.label)
        if body is None:
            detail = f"{request.label}: the answer is not UTF-8 JSON"
            raise _Abort(_Failure(VENDOR_ERROR, False, detail))
        return body

    def _domain(self, call: _Call) -> str:
        """Return the domain of the call: the context's or the token's."""
        if call.domain is None:
            configured = call.settings.domain_uuid
            if configured is not None:
                call.domain = configured
            else:
                domain = self._token(call).domain
                if not domain or not translate.header_safe(domain):
                    detail = "the token answer named no domain"
                    raise _Abort(_Failure(VENDOR_ERROR, False, detail))
                call.domain = domain
        return call.domain

    def _list(
        self, call: _Call, resource: str, extra: Tuple[Tuple[str, str], ...] = ()
    ) -> List[Any]:
        """Read a whole list, page by page (A.4.8, section 2.5).

        The list is complete only when the items read add up to the count
        the answer states. A list that does not, or one over the ceiling of
        OD-SIZE, ends the call: a partial list is never a short answer.
        """
        domain = self._domain(call)
        items: List[Any] = []
        stated: Optional[int] = None
        while True:
            request = translate.list_page(domain, resource, len(items), extra=extra)
            page = translate.page_items(self._get(call, request))
            if page is None:
                detail = f"{request.label}: the answer is not a list"
                raise _Abort(_Failure(VENDOR_ERROR, False, detail))
            found, total = page
            if total is None:
                detail = f"{request.label}: the answer states no count"
                raise _Abort(_Failure(VENDOR_ERROR, False, detail))
            if stated is not None and total != stated:
                detail = f"{request.label}: the count changed while reading"
                raise _Abort(_Failure(VENDOR_ERROR, False, detail))
            stated = total
            if total > MAX_LIST_ENTRIES:
                detail = f"{request.label}: more than {MAX_LIST_ENTRIES} entries"
                raise _Abort(_Failure(VENDOR_ERROR, False, detail))
            items.extend(found)
            if len(items) >= total or not found:
                break
        if len(items) != stated:
            detail = (
                f"{resource}: {len(items)} entries read of {stated} stated, "
                "a partial list (A.4.8)"
            )
            raise _Abort(_Failure(VENDOR_ERROR, False, detail))
        return items

    def _policy_id(self, call: _Call) -> str:
        """Find the access policy of the context by name (section 2.2).

        The complete policy list is read and the name compared exactly; a
        name the list does not hold is `NOT_FOUND`.
        """
        if call.policy_id is None:
            name = call.settings.access_policy
            found = translate.find_by_name(
                self._list(call, translate.POLICIES_PATH), name
            )
            if len(found) != 1:
                raise _not_found(f"access policy {name} is not on the list")
            policy_id = translate.entry_id(found[0])
            if policy_id is None:
                detail = f"access policy {name} has no usable id"
                raise _Abort(_Failure(VENDOR_ERROR, False, detail))
            call.policy_id = policy_id
        return call.policy_id

    def _rules(self, call: _Call) -> List[Any]:
        """Read the complete rule list of the policy, in rule order."""
        policy = self._policy_id(call)
        resource = f"{translate.POLICIES_PATH}/{policy}/accessrules"
        return self._list(call, resource)

    def _address_refusal(self, address: IpAddress) -> Optional[str]:
        """Say why the module refuses to connect to an address, or None.

        The fixed rule of OD-ADDR first, then the allow-list of the
        constructor. A test that serves on the loopback interface overrides
        this method in a subclass of its own; nothing in a context reaches it.
        """
        reason = fixed_rule_refusal(address)
        if reason is not None:
            return reason
        if self._allow and not any(address in net for net in self._allow):
            return "it is outside the address allow-list of the adapter"
        return None


# ---------------------------------------------------------------------------
# Helpers without state
# ---------------------------------------------------------------------------


def _json_body(raw: bytes) -> Any:
    """Parse a UTF-8 JSON body; None for anything else (UTF-8 only)."""
    if not raw or b"\x00" in raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except _NOT_JSON:
        return None


def _version_of(body: Any) -> Optional[str]:
    """Return the server version of the version answer (assumed shape)."""
    items = body.get("items") if isinstance(body, dict) else None
    if isinstance(items, list) and items:
        return translate.text_field(items[0], assumptions.SERVER_VERSION_KEY)
    return None


def _stop(verdict: Verdict, step: str) -> _Abort:
    """Turn a failed verdict into the exception that ends the call."""
    error_class = verdict.error_class or VENDOR_ERROR
    detail = f"{step}: {verdict.detail}" if verdict.detail else step
    return _Abort(_Failure(error_class, verdict.retryable, detail))


def _not_found(detail: str) -> _Abort:
    """Build the end of a call that met a configured name the list lacks."""
    return _Abort(_Failure(NOT_FOUND, False, detail))


def _token_holder(settings: Settings) -> Tuple[str, str, str]:
    """Return what a held token belongs to: Management Center, user, password.

    A digest of the password is part of it, so that a context with another
    password for the same user never rides on a token someone else's
    password obtained; the password itself is not kept in the key.
    """
    digest = hashlib.sha256(settings.password.encode("utf-8")).hexdigest()
    return (settings.base_url, settings.username, digest)


def _context_request_id(ctx: Context) -> Optional[str]:
    """Return the request id of the context when it is usable."""
    return translate.peek_request_id({"request_id": ctx.request_id})


def _refused(request_id: str, detail: str) -> RuleResult:
    """Build the result of a context that was refused before any request."""
    return RuleResult(
        request_id=request_id,
        succeeded=False,
        state=STATE_FAILED,
        error_class=VALIDATION,
        error_detail=redact_and_cut(detail, (), MAX_RETURNED_CHARACTERS),
    )


def _outcome(result: RuleResult) -> Dict[str, Any]:
    """Return the fields every kind of result shares with a `RuleResult`."""
    return {
        "request_id": result.request_id,
        "succeeded": result.succeeded,
        "retryable": result.retryable,
        "error_class": result.error_class,
        "error_detail": result.error_detail,
    }


def _unlisted(call: _Call) -> Optional[bool]:
    """Return `may_include_unlisted`: true whenever others' changes went along."""
    return True if call.committed_for_others is not None else None


def _with_tail(detail: str, tail: str, secret_values: Set[str]) -> str:
    """Redact and cut a detail so that its tail survives the cut (OD-SIZE)."""
    end = redact_and_cut(tail, secret_values, MAX_RETURNED_CHARACTERS)
    room = MAX_RETURNED_CHARACTERS - len(end)
    return redact_and_cut(detail, secret_values, room) + end


def fixed_rule_refusal(address: IpAddress) -> Optional[str]:
    """Return why the fixed rule of OD-ADDR refuses an address, or None.

    Loopback, link-local, unspecified and multicast addresses are refused,
    also when an IPv6 address carries such an IPv4 address (mapped,
    IPv4-compatible, 6to4, NAT64, IPv4-translated, Teredo).
    """
    candidates: List[IpAddress] = [address]
    if isinstance(address, ipaddress.IPv6Address):
        candidates.extend(_embedded_ipv4(address))
    for candidate in candidates:
        if candidate.is_loopback:
            return "it is a loopback address"
        if candidate.is_link_local:
            return "it is a link-local address"
        if candidate.is_unspecified:
            return "it is the unspecified address"
        if candidate.is_multicast:
            return "it is a multicast address"
    return None


_IPV4_COMPATIBLE = ipaddress.ip_network("::/96")
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_IPV4_TRANSLATED = ipaddress.ip_network("::ffff:0:0:0/96")


def _embedded_ipv4(address: ipaddress.IPv6Address) -> List[IpAddress]:
    """Return the IPv4 addresses an IPv6 address carries, by its prefix."""
    found: List[IpAddress] = []
    low = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address.ipv4_mapped is not None:
        found.append(address.ipv4_mapped)
    if address.sixtofour is not None:
        found.append(address.sixtofour)
    if address in _IPV4_COMPATIBLE or address in _NAT64_WELL_KNOWN:
        found.append(low)
    if address in _IPV4_TRANSLATED:
        found.append(low)
    if address.teredo is not None:
        found.extend(address.teredo)
    return found


def _system_resolver(host: str, port: int, seconds_left: float) -> List[str]:
    """Resolve with the system resolver, inside the deadline (OD-DEADLINE)."""
    found = resolve(host, port, time.monotonic() + seconds_left)
    return [str(info[4][0]) for info in found]


class _CallWire:
    """The wire of one call: resolves the host once, then sends (OD-ADDR).

    On its first request it resolves the host of `mgmt_url` inside the
    deadline, checks the first address against the rules of OD-ADDR, builds
    the real wire for that address and keeps both for the rest of the call.
    A refusal is a failure of class VALIDATION before any connection.
    """

    def __init__(
        self, adapter: CiscoFmcAdapter, settings: Settings, deadline: Deadline
    ) -> None:
        """Keep what the first request needs; nothing happens yet."""
        self._adapter = adapter
        self._settings = settings
        self._deadline = deadline
        self._wire: Optional[Wire] = None
        self._refusal: Optional[WireFailure] = None

    def _prepare(self) -> Optional[WireFailure]:
        """Resolve and check the address once; build the real wire."""
        if self._refusal is not None or self._wire is not None:
            return self._refusal
        parts = urlsplit(self._settings.base_url)
        host = parts.hostname or ""
        port = parts.port or 443
        try:
            addresses = self._adapter._resolver(host, port, self._deadline.remaining())
        except TimeoutError:
            detail = "the name of mgmt_url was not resolved before the deadline"
            return WireFailure(FAILURE_TIMEOUT, detail, False)
        except OSError:
            detail = "the name of mgmt_url could not be resolved"
            return WireFailure(FAILURE_UNREACHABLE, detail, False)
        first = addresses[0] if addresses else ""
        try:
            address = ipaddress.ip_address(first)
        except ValueError:
            detail = "the name of mgmt_url resolved to no usable address"
            return WireFailure(FAILURE_UNREACHABLE, detail, False)
        reason = self._adapter._address_refusal(address)
        if reason is not None:
            detail = f"mgmt_url resolves to {address}, refused because {reason}"
            self._refusal = WireFailure(FAILURE_ADDRESS, detail, False)
            return self._refusal
        try:
            self._wire = self._adapter._wire_factory(
                self._settings.ca_pem, str(address)
            )
        except ssl.SSLError:
            detail = "ca_pem holds no certificate that can be loaded"
            self._refusal = WireFailure(FAILURE_INVALID, detail, False)
            return self._refusal
        return None

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Send through the wire of the resolved address."""
        refused = self._prepare()
        if refused is not None:
            return refused
        wire = self._wire
        if wire is None:
            raise RuntimeError("the wire of the call was not built")
        return wire.send(url, method, headers, body, timeout)


def _whole_number(value: int, name: str) -> int:
    """Check a positive whole number given to the constructor."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be a whole number")
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    return value


def _share(value: float, name: str) -> float:
    """Check a share given to the constructor: more than 0, less than 1."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    share = float(value)
    if not 0.0 < share < 1.0:
        raise ValueError(f"{name} must be more than 0 and less than 1")
    return share


def _positive_seconds(value: float, name: str) -> float:
    """Check a duration given to the constructor: positive and finite.

    A wrong constructor argument is a programming error of the integration,
    raised at once, never a result of a call.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number of seconds")
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError(f"{name} must be positive and finite")
    return seconds

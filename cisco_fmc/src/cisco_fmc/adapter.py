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
import dataclasses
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
    TASK_FAILED,
    TASK_OK,
    Verdict,
    classify,
    classify_failure,
    classify_task,
)
from .contract import (
    ACTIVATION_BLOCKED,
    ACTIVATION_FAILED,
    AUTH_FAILED,
    CONFLICT,
    LOCKED,
    NOT_FOUND,
    RATE_LIMITED,
    STATE_ABSENT,
    STATE_ACTIVATING,
    STATE_ENFORCED,
    STATE_FAILED,
    STATE_IN_FORCE_UNPROVEN,
    STATE_STAGED,
    TIMEOUT,
    VALIDATION,
    VENDOR_ERROR,
    VENDOR_TAG,
    AuthResult,
    Capabilities,
    Context,
    HealthResult,
    ListResult,
    ManagedRule,
    ObservedRule,
    RuleResult,
    VendorResponse,
)
from .limits import MAX_LIST_ENTRIES, MAX_RETURNED_CHARACTERS
from .redact import redact_and_cut
from .translate import Settings, ValidationFailure
from .transport import (
    LOGGER_NAME,
    MIN_ATTEMPT_SECONDS,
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
    """How to take back one write of the current call.

    `run` sends what takes the write back and says whether it worked; it
    is a function, not a fixed request, because restoring a deleted rule
    must name the ids its objects have at that moment.
    """

    name: str
    run: Callable[["_Call"], bool]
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
    # Rule entries as read, by id; object references by name; the new ids
    # of objects an undo re-created, by their old id.
    raw_rules: Dict[str, Any] = field(default_factory=dict)
    object_refs: Dict[str, Tuple[str, str]] = field(default_factory=dict)
    restored_ids: Dict[str, str] = field(default_factory=dict)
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

    def apply_block_rule(
        self, ctx: Context, rule_payload: Dict[str, Any]
    ) -> RuleResult:
        """Create one block rule from the payload of A.6 (A.4.4, 2.2).

        Order: find the policy; read its lock state; read the complete rule
        list and compare a rule of that name (A.2.5, A.2.14); read each
        object and create the missing ones; create the rule at its
        placement; check its content and position in the policy; deploy
        when `activate` is true (docs/design.md); read it back. `rule_id`
        is the rule's UUID (2.2).
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            plan = translate.plan_block(rule_payload, call.settings)
            call.rule_name = plan.rule.name
            rule = plan.rule
            traffic = translate.traffic_of(rule, call.settings)
            self._policy_id(call)
            self._check_lock(call)
            views = self._views(call)
            existing = _named(views, rule.name)
            if existing is not None:
                call.observed = _observed(existing, call)
                self._require_match(call, rule, existing, "present")
                self._require_objects(call, plan.objects)
                self._require_position(call, views, rule.name, traffic, None)
                return self._present(call, [rule], existing.rule_id, plan.activate)
            zones = self._zone_refs(call)
            placement = self._placement(call, views)
            ids = self._ensure_objects(call, plan.objects)
            body_ = translate.rule_body(rule, ids, zones)
            rule_id = self._create_rule(call, body_, placement, rule.name)
            views = self._views(call)
            created = _named(views, rule.name)
            if created is None or created.rule_id != rule_id:
                raise _incomplete(
                    f"rule {rule.name} is not in the policy after its create"
                )
            self._require_match(call, rule, created, "created")
            self._require_position(call, views, rule.name, traffic, None)
            if not plan.activate:
                return self._done(call, STATE_STAGED, rule_id=rule_id)
            return self._activate_rules(call, [rule], rule_id, traffic=traffic)

        request_id = translate.peek_request_id(rule_payload)
        return self._run(ctx, "apply_block_rule", request_id, body)

    def apply_provider_block(
        self, ctx: Context, block_payload: Dict[str, Any]
    ) -> RuleResult:
        """Block one destination for all but the exempt sources (A.4.7, 2.2).

        One BLOCK rule with no source restriction and, directly ahead of it,
        one ALLOW rule for the exempt sources. A changed exempt list is one
        `PUT` of the pass rule; the deny rule is never removed for that. An
        empty list means the deny rule alone. `rule_id` is the deny rule's
        name (OD-PROVIDER-ID).
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            plan = translate.plan_provider_block(block_payload, call.settings)
            call.rule_name = plan.deny.name
            self._policy_id(call)
            self._check_lock(call)
            return self._apply_provider(call, plan)

        request_id = translate.peek_request_id(block_payload)
        return self._run(ctx, "apply_provider_block", request_id, body)

    def remove_block_rule(self, ctx: Context, rule_id: str) -> RuleResult:
        """Delete one rule by its UUID and the objects only it used (A.4.5).

        A rule the complete list does not hold is absent; its deletion is
        deployed when a target device still lists pending changes. A rule
        whose name lacks the managed prefix is never touched (A.2.4).
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            if not isinstance(rule_id, str) or not translate.header_safe(rule_id):
                raise ValidationFailure("rule_id must be the UUID of a rule")
            self._policy_id(call)
            self._check_lock(call)
            views = self._views(call)
            found = [view for view in views if view.rule_id == rule_id]
            if found and not found[0].name.startswith(call.settings.prefix):
                raise ValidationFailure("the rule does not bear the managed prefix")
            call.rule_name = found[0].name if found else None
            return self._remove(call, [view.name for view in found], rule_id)

        return self._run(ctx, "remove_block_rule", None, body)

    def remove_provider_block(
        self, ctx: Context, rule_name: str, pass_rule_name: str
    ) -> RuleResult:
        """Remove both rules of a provider block by name (OD-PROVIDER-ID)."""

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            limit = assumptions.RULE_NAME_MAX_LENGTH
            prefix = call.settings.prefix
            deny = translate.check_name(rule_name, "rule_name", prefix, limit)
            allow = translate.check_name(
                pass_rule_name, "pass_rule_name", prefix, limit
            )
            if deny == allow:
                raise ValidationFailure("rule_name and pass_rule_name are the same")
            call.rule_name = deny
            self._policy_id(call)
            self._check_lock(call)
            return self._remove(call, [allow, deny], deny)

        return self._run(ctx, "remove_provider_block", None, body)

    def verify_status(self, ctx: Context, rule_payload: Dict[str, Any]) -> RuleResult:
        """Report the state of one rule against its payload (A.4.6, 2.2).

        Read-only. `absent` when the complete rule list of the policy does
        not hold the name (the proof of absence). A rule found is compared
        in content, object values and position (A.2.14); a difference is
        `CONFLICT` with `observed`. Then `activating` while a target device
        is deploying, `staged` while one lists pending changes, else
        `enforced`. The payload's `activate` is ignored.
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            payload = dict(rule_payload) if isinstance(rule_payload, dict) else {}
            if isinstance(rule_payload, dict) and "activate" in rule_payload:
                payload["activate"] = False
            plan = translate.plan_block(payload or rule_payload, call.settings)
            rule = plan.rule
            call.rule_name = rule.name
            views = self._views(call)
            existing = _named(views, rule.name)
            if existing is None:
                return self._done(call, STATE_ABSENT)
            call.observed = _observed(existing, call)
            self._require_match(call, rule, existing, "present")
            self._require_objects(call, plan.objects)
            traffic = translate.traffic_of(rule, call.settings)
            self._require_position(call, views, rule.name, traffic, None)
            state = self._device_state(call)
            return self._done(call, state, rule_id=existing.rule_id)

        request_id = translate.peek_request_id(rule_payload)
        return self._run(ctx, "verify_status", request_id, body, reserve=False)

    def list_managed_rules(self, ctx: Context) -> ListResult:
        """List every rule with the managed prefix (A.4.8, OD-LIST-FAULT).

        The list reads the policy as saved on the Management Center: staged
        rules are included. It is complete when the paged reads add up to
        the stated count; a fault is a failed result with no rules.
        """
        rules: List[ManagedRule] = []

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            for view in translate.managed(self._views(call), call.settings.prefix):
                rules.append(
                    ManagedRule(
                        rule_id=view.rule_id,
                        name=_cut(view.name, call),
                        source=[_cut(item, call) for item in view.sources],
                        destination=[_cut(item, call) for item in view.destinations],
                        action=_cut(view.action, call),
                        enabled=view.enabled,
                    )
                )
            return self._done(call, STATE_ABSENT)

        result = self._run(ctx, "list_managed_rules", None, body, reserve=False)
        return ListResult(
            rules=rules if result.succeeded else [],
            vendor_response=result.vendor_response,
            **_outcome(result),
        )

    def activate(self, ctx: Context) -> RuleResult:
        """Deploy everything staged for the target devices (A.4.9).

        One deployment under the rules of docs/design.md, then the proof of
        OD-ACTIVATE: every managed rule is read back from the policy, its
        content checked against what the module writes and its position
        checked; `enforced` only when every one holds and no target device
        lists pending changes. When the deployment fails or is blocked, the
        batch stays staged and the result names it (OD-BATCH).
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            if call.settings.deploy_policy == translate.DEPLOY_STAGE_ONLY:
                raise ValidationFailure(
                    "activate cannot deploy under vendor_options.deploy_policy "
                    "stage_only"
                )
            self._policy_id(call)
            staged = translate.managed(self._views(call), call.settings.prefix)
            call.committing = tuple(view.name for view in staged)
            try:
                task = self._deploy(call)
            except _Abort as stop:
                raise self._batch_failure(call, stop.failure, staged) from None
            self._prove_batch(call, task, staged)
            return self._done(call, STATE_ENFORCED, activation_id=task)

        return self._run(ctx, "activate", None, body)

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
            try:
                done = step.run(call)
            except _Abort:
                done = False
            if not done:
                left.append(step.name)
        call.undo.clear()
        return left

    def _undo_request(self, request: HttpRequest) -> Callable[["_Call"], bool]:
        """Return an undo step that sends one request; a 404 counts as done."""

        def run(call: _Call) -> bool:
            """Send the request; tell whether the write is taken back."""
            verdict, _, reply = self._send(call, request)
            return verdict.ok or reply.status == 404

        return run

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
        self,
        call: _Call,
        resource: str,
        extra: Tuple[Tuple[str, str], ...] = (),
        *,
        expanded: bool = True,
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
            request = translate.list_page(
                domain, resource, len(items), expanded=expanded, extra=extra
            )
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
        return self._list(call, translate.rules_resource(self._policy_id(call)))

    # ------------------------------------------------------------------
    # Policy, lock, rules, zones and placement
    # ------------------------------------------------------------------

    def _views(self, call: _Call) -> List[translate.RuleView]:
        """Read the complete rule list of the policy, in rule order.

        The raw entries are kept by id: restoring a deleted rule sends back
        what was read.
        """
        entries = self._rules(call)
        try:
            views = translate.rule_views(entries)
        except ValueError:
            raise _incomplete("a rule of the policy has no name or no id") from None
        call.raw_rules.update(
            {view.rule_id: entry for view, entry in zip(views, entries)}
        )
        return views

    def _check_lock(self, call: _Call) -> None:
        """End the call with LOCKED when another user holds the policy lock.

        The module sets no lock and never overrides one (2.5, A.2.7). A lock
        entry whose user cannot be read counts as another user's (V2.5).
        """
        policy = self._policy_id(call)
        for entry in self._list(call, assumptions.LOCK_PATH, expanded=False):
            if not isinstance(entry, dict):
                continue
            target = entry.get("policy")
            if not isinstance(target, dict) or target.get("id") != policy:
                continue
            if str(entry.get("status", "")).upper() != assumptions.LOCK_STATUS_LOCKED:
                continue
            holder = _locked_by(entry)
            if holder != call.settings.username:
                who = holder or "a user the answer does not name"
                detail = (
                    f"access policy {call.settings.access_policy} is locked by {who}"
                )
                raise _Abort(_Failure(LOCKED, True, detail))

    def _zone_refs(
        self, call: _Call
    ) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
        """Return the references of the configured zones; NOT_FOUND if missing."""
        settings = call.settings
        if not settings.source_zones and not settings.destination_zones:
            return [], []
        zones = self._list(call, assumptions.ZONES_PATH)

        def refs(names: Sequence[str]) -> List[Dict[str, str]]:
            """Return the references of the named zones."""
            found: List[Dict[str, str]] = []
            for name in names:
                matches = translate.find_by_name(zones, name)
                zone_id = translate.entry_id(matches[0]) if len(matches) == 1 else None
                if zone_id is None:
                    raise _not_found(f"security zone {name} is not on the list")
                found.append(
                    {"id": zone_id, "name": name, "type": assumptions.ZONE_TYPE}
                )
            return found

        return refs(settings.source_zones), refs(settings.destination_zones)

    def _placement(
        self, call: _Call, views: Sequence[translate.RuleView]
    ) -> Tuple[Tuple[str, str], ...]:
        """Return the placement query of a new rule (2.2); NOT_FOUND first.

        Every name the placement needs is checked before any write, so a
        missing anchor or category leaves nothing behind.
        """
        settings = call.settings
        if settings.placement_mode == "top":
            return (("insertBefore", str(assumptions.FIRST_RULE_INDEX)),)
        if settings.placement_mode == "before":
            anchor = _named(views, settings.anchor or "")
            if anchor is None:
                raise _not_found(f"anchor rule {settings.anchor} is not in the policy")
            if anchor.index is None:
                raise _incomplete(f"anchor rule {anchor.name} has no rule index")
            return (("insertBefore", str(anchor.index)),)
        resource = f"{translate.rules_resource(self._policy_id(call))}"
        resource = resource.rsplit("/", 1)[0] + "/" + assumptions.CATEGORIES_RESOURCE
        names = [translate.entry_name(item) for item in self._list(call, resource)]
        if settings.container not in names:
            raise _not_found(f"category {settings.container} is not in the policy")
        return (("category", settings.container or ""),)

    # ------------------------------------------------------------------
    # Objects
    # ------------------------------------------------------------------

    def _find_object(
        self, call: _Call, spec: translate.ObjectSpec
    ) -> Optional[Dict[str, Any]]:
        """Find one object by its exact name in a filtered read (V2.4).

        The filter narrows the answer and the module compares the names
        itself; an empty answer is not proof of absence (M4), which is why
        a create that meets "already exists" is CONFLICT.
        """
        request = translate.object_lookup(self._domain(call), spec.kind, spec.name)
        page = translate.page_items(self._get(call, request))
        if page is None:
            raise _incomplete(f"{request.label}: the answer is not a list")
        found = translate.find_by_name(page[0], spec.name)
        if len(found) > 1:
            raise _conflict(f"two {spec.kind} objects are named {spec.name}")
        if not found:
            return None
        entry = found[0]
        if not isinstance(entry, dict) or translate.entry_id(entry) is None:
            raise _incomplete(f"object {spec.name} has no usable id")
        return entry

    def _require_objects(
        self, call: _Call, specs: Sequence[translate.ObjectSpec]
    ) -> Dict[str, str]:
        """Read every object a found rule names and compare its value.

        Used where the rule exists: an object the filtered read does not
        return cannot be checked, and the call ends without a verdict.
        """
        ids: Dict[str, str] = {}
        for spec in specs:
            entry = self._find_object(call, spec)
            if entry is None:
                raise _incomplete(
                    f"object {spec.name} could not be read by name (V2.4)"
                )
            self._require_same(spec, entry)
            ids[spec.name] = str(translate.entry_id(entry))
        return ids

    def _require_same(self, spec: translate.ObjectSpec, entry: Any) -> None:
        """End the call with CONFLICT when an object differs (A.6)."""
        differing = translate.object_differences(spec, entry)
        if differing:
            names = ", ".join(differing)
            raise _conflict(f"object {spec.name} exists and differs in: {names}")

    def _ensure_objects(
        self, call: _Call, specs: Sequence[translate.ObjectSpec]
    ) -> Dict[str, str]:
        """Find each object, compare it, and create the missing ones."""
        ids: Dict[str, str] = {}
        for spec in specs:
            entry = self._find_object(call, spec)
            if entry is not None:
                self._require_same(spec, entry)
                ids[spec.name] = str(translate.entry_id(entry))
                continue
            ids[spec.name] = self._create_object(call, spec)
        return ids

    def _create_object(self, call: _Call, spec: translate.ObjectSpec) -> str:
        """Create one object and register its undo; return its id."""
        domain = self._domain(call)
        verdict, body, reply = self._send(call, translate.create_object(domain, spec))
        if not verdict.ok:
            if verdict.duplicate:
                raise _conflict(
                    f"object {spec.name} exists although the read by name did "
                    "not return it"
                )
            raise self._write_failure(call, verdict, reply, f"create {spec.name}")
        object_id = translate.entry_id(body)
        if object_id is None:
            raise _incomplete(f"the create of {spec.name} returned no id")
        request = translate.delete_object(domain, spec.kind, object_id)
        call.undo.append(
            _Undo(spec.name, self._undo_request(request), created_object=True)
        )
        return object_id

    def _write_failure(
        self, call: _Call, verdict: Verdict, reply: Reply, step: str
    ) -> _Abort:
        """End a call whose write failed; a write of unknown fate is named.

        A create that may have arrived unseen is not repeated (transport);
        its name is reported as possibly staged, since the undo cannot find
        an id it never received.
        """
        failure = _stop(verdict, step).failure
        if reply.fate_unknown():
            detail = f"{failure.detail}; the write may have arrived and stays unseen"
            return _Abort(_Failure(failure.error_class, True, detail))
        return _Abort(failure)

    # ------------------------------------------------------------------
    # Rules
    # ------------------------------------------------------------------

    def _create_rule(
        self,
        call: _Call,
        body: Dict[str, Any],
        placement: Tuple[Tuple[str, str], ...],
        name: str,
    ) -> str:
        """Create one access rule and register its undo; return its UUID."""
        domain = self._domain(call)
        policy = self._policy_id(call)
        request = translate.create_rule(domain, policy, body, placement)
        verdict, answer, reply = self._send(call, request)
        if not verdict.ok:
            if verdict.duplicate:
                raise _conflict(f"rule {name} exists although the rule list lacks it")
            raise self._write_failure(call, verdict, reply, f"create rule {name}")
        rule_id = translate.entry_id(answer)
        if rule_id is None:
            raise _incomplete(f"the create of rule {name} returned no id")
        undo = translate.delete_rule(domain, policy, rule_id)
        call.undo.append(_Undo(name, self._undo_request(undo)))
        return rule_id

    def _require_match(
        self,
        call: _Call,
        plan: translate.RulePlan,
        view: translate.RuleView,
        where: str,
    ) -> None:
        """End the call with CONFLICT when a rule differs from the plan."""
        expected = translate.expected_view(plan, call.settings)
        differing = translate.rule_differences(expected, view)
        if differing:
            names = ", ".join(differing)
            raise _conflict(f"rule {plan.name} is {where} and differs in: {names}")

    def _require_position(
        self,
        call: _Call,
        views: Sequence[translate.RuleView],
        name: str,
        traffic: translate.Traffic,
        exempt: Optional[str],
    ) -> None:
        """End the call with CONFLICT when a rule above may pass the traffic."""
        blocker = translate.blocker_above(views, name, traffic, exempt)
        if blocker is not None:
            raise _conflict(
                f"rule {name} sits below {blocker}, which may pass its traffic"
            )

    def _present(
        self,
        call: _Call,
        rules: Sequence[translate.RulePlan],
        rule_id: str,
        activate: bool,
    ) -> RuleResult:
        """Report a rule found as asked; nothing is written (A.2.5, D4).

        `enforced` when no target device lists pending changes; with
        `activate` true and changes pending, the deployment and the
        read-back run in this call; otherwise `staged` or `activating`.
        """
        state = self._device_state(call)
        if state == STATE_ENFORCED or not activate or state == STATE_ACTIVATING:
            return self._done(call, state, rule_id=rule_id, already_present=True)
        call.committing = tuple(rule.name for rule in rules)
        return self._activate_rules(call, rules, rule_id, already_present=True)

    # ------------------------------------------------------------------
    # Provider block
    # ------------------------------------------------------------------

    def _apply_provider(self, call: _Call, plan: translate.ProviderPlan) -> RuleResult:
        """Write and check the two rules of a provider block (A.4.7)."""
        settings = call.settings
        views = self._views(call)
        deny_view = _named(views, plan.deny.name)
        pass_view = _named(views, plan.pass_rule_name)
        zones = self._zone_refs(call)
        written = False
        if pass_view is not None:
            self._note_refs(call, pass_view)
        if deny_view is not None:
            self._require_match(call, plan.deny, deny_view, "present")
        if pass_view is not None and plan.allow is not None:
            expected = translate.expected_view(plan.allow, settings)
            differing = translate.rule_differences(expected, pass_view)
            if [key for key in differing if key != "sources"]:
                self._require_match(call, plan.allow, pass_view, "present")
        ids = self._ensure_objects(call, plan.objects)
        if deny_view is None:
            placement = self._placement(call, views)
            body = translate.rule_body(plan.deny, ids, zones)
            self._create_rule(call, body, placement, plan.deny.name)
            written = True
            views = self._views(call)
        deny_view = _named(views, plan.deny.name)
        if deny_view is None or deny_view.index is None:
            raise _incomplete(f"rule {plan.deny.name} has no place in the policy")
        if plan.allow is not None:
            body = translate.rule_body(plan.allow, ids, zones)
            if pass_view is None:
                at = (("insertBefore", str(deny_view.index)),)
                self._create_rule(call, body, at, plan.pass_rule_name)
                written = True
            elif translate.rule_differences(
                translate.expected_view(plan.allow, settings), pass_view
            ):
                self._change_rule(call, pass_view, body)
                written = True
        elif pass_view is not None:
            self._delete_rule(call, pass_view)
            written = True
        if pass_view is not None:
            dropped = set(pass_view.sources) - {s.name for s in plan.objects}
            self._drop_unused(call, sorted(dropped))
        views = self._views(call)
        self._provider_positions(call, views, plan)
        if not written:
            return self._present(
                call, _provider_rules(plan), plan.deny.name, plan.activate
            )
        if not plan.activate:
            return self._done(call, STATE_STAGED, rule_id=plan.deny.name)
        call.committing = tuple(rule.name for rule in _provider_rules(plan))
        return self._activate_rules(call, _provider_rules(plan), plan.deny.name)

    def _provider_positions(
        self,
        call: _Call,
        views: Sequence[translate.RuleView],
        plan: translate.ProviderPlan,
    ) -> None:
        """Check both rules of a provider block (A.4.7, A.2.14)."""
        traffic = translate.traffic_of(plan.deny, call.settings)
        exempt = plan.pass_rule_name if plan.allow is not None else None
        for rule in _provider_rules(plan):
            found = _named(views, rule.name)
            if found is None:
                raise _incomplete(f"rule {rule.name} is not in the policy")
            self._require_match(call, rule, found, "in the policy")
        self._require_position(call, views, plan.deny.name, traffic, exempt)
        if plan.allow is not None:
            names = [view.name for view in views]
            at = names.index(plan.pass_rule_name)
            if at + 1 >= len(names) or names[at + 1] != plan.deny.name:
                raise _conflict(
                    f"pass rule {plan.pass_rule_name} is not directly ahead of "
                    f"{plan.deny.name}"
                )

    def _change_rule(
        self, call: _Call, view: translate.RuleView, body: Dict[str, Any]
    ) -> None:
        """Change a rule in place (`PUT`) and register the change back."""
        domain = self._domain(call)
        policy = self._policy_id(call)
        before = _writable(call.raw_rules.get(view.rule_id, {}))
        request = translate.change_rule(domain, policy, view.rule_id, body)
        verdict, _, reply = self._send(call, request)
        if not verdict.ok:
            raise self._write_failure(call, verdict, reply, f"change rule {view.name}")
        back = translate.change_rule(domain, policy, view.rule_id, before)
        call.undo.append(_Undo(view.name, self._undo_request(back)))

    def _delete_rule(self, call: _Call, view: translate.RuleView) -> None:
        """Delete a rule; register its restore at its former index."""
        domain = self._domain(call)
        policy = self._policy_id(call)
        raw = call.raw_rules.get(view.rule_id, {})
        verdict, _, reply = self._send(
            call, translate.delete_rule(domain, policy, view.rule_id)
        )
        if not verdict.ok:
            raise self._write_failure(call, verdict, reply, f"delete rule {view.name}")

        def restore(call_: _Call) -> bool:
            """Create the rule again at its index, with its objects' ids now."""
            body = _remapped(_writable(raw), call_.restored_ids)
            place = (("insertBefore", str(view.index or assumptions.FIRST_RULE_INDEX)),)
            request = translate.create_rule(domain, policy, body, place)
            verdict_, _, _ = self._send(call_, request)
            return verdict_.ok

        call.undo.append(_Undo(view.name, restore))

    def _drop_unused(self, call: _Call, names: Sequence[str]) -> None:
        """Delete managed objects no rule of the policy uses any more (A.4.5).

        A delete refused because the object is still in use is no failure:
        the object stays. A name without the managed prefix is never
        touched.
        """
        if not names:
            return
        views = self._views(call)
        used = {
            member
            for view in views
            for member in view.sources + view.destinations + view.ports
        }
        for name in names:
            if not name.startswith(call.settings.prefix) or name in used:
                continue
            ref = call.object_refs.get(name)
            if ref is None:
                continue
            self._delete_object(call, name, ref)

    def _delete_object(self, call: _Call, name: str, ref: Tuple[str, str]) -> None:
        """Delete one object; register its re-creation (A.2.8)."""
        kind, object_id = ref
        domain = self._domain(call)
        read = HttpRequest(
            "GET",
            translate.config_path(domain, f"object/{kind}", object_id),
            label=f"read {kind}",
        )
        verdict, entry, _ = self._send(call, read)
        if not verdict.ok or not isinstance(entry, dict):
            return
        verdict, _, reply = self._send(
            call, translate.delete_object(domain, kind, object_id)
        )
        if not verdict.ok:
            if verdict.in_use:
                return
            raise self._write_failure(call, verdict, reply, f"delete {name}")
        body = _writable(entry)

        def restore(call_: _Call) -> bool:
            """Create the object again; remember its new id for the rules."""
            request = HttpRequest(
                "POST",
                translate.config_path(domain, f"object/{kind}"),
                json_body=body,
                retry_ambiguous=False,
                label=f"restore {kind}",
            )
            verdict_, answer, _ = self._send(call_, request)
            new_id = translate.entry_id(answer) if verdict_.ok else None
            if new_id is not None:
                call_.restored_ids[object_id] = new_id
            return new_id is not None

        call.undo.append(_Undo(name, restore))

    # ------------------------------------------------------------------
    # Removal
    # ------------------------------------------------------------------

    def _remove(self, call: _Call, names: Sequence[str], rule_id: str) -> RuleResult:
        """Delete rules and the objects only they used; deploy; confirm."""
        views = self._views(call)
        found = [
            view for view in views if view.name in names or view.rule_id == rule_id
        ]
        for view in found:
            if not view.name.startswith(call.settings.prefix):
                raise ValidationFailure("the rule does not bear the managed prefix")
            self._note_refs(call, view)
        for view in found:
            self._delete_rule(call, view)
        members = sorted(
            {m for view in found for m in view.sources + view.destinations + view.ports}
        )
        self._drop_unused(call, members)
        if call.settings.deploy_policy == translate.DEPLOY_STAGE_ONLY:
            return self._done(call, STATE_STAGED, rule_id=rule_id)
        call.committing = tuple(view.name for view in found)
        state = self._device_state(call)
        if not found and state == STATE_ENFORCED:
            return self._done(call, STATE_ABSENT, rule_id=rule_id)
        task = self._deploy(call)
        removed = [view.name for view in found] or list(names)
        self._read_back(call, task, lambda: self._require_absent(call, removed))
        return self._done(call, STATE_ABSENT, rule_id=rule_id, activation_id=task)

    def _note_refs(self, call: _Call, view: translate.RuleView) -> None:
        """Remember the kind and id of every object a rule references."""
        raw = call.raw_rules.get(view.rule_id, {})
        for key in ("sourceNetworks", "destinationNetworks", "destinationPorts"):
            field_ = raw.get(key) if isinstance(raw, dict) else None
            for ref in (
                (field_ or {}).get("objects", []) if isinstance(field_, dict) else []
            ):
                name = translate.entry_name(ref)
                ref_id = translate.entry_id(ref)
                kind = _KIND_OF_TYPE.get(str(ref.get("type")))
                if name and ref_id and kind:
                    call.object_refs[name] = (kind, ref_id)

    def _require_absent(self, call: _Call, names: Sequence[str]) -> None:
        """Prove absence: the complete rule list holds none of the names."""
        views = self._views(call)
        left = [name for name in names if _named(views, name) is not None]
        if left:
            raise _conflict(f"still in the policy after the removal: {', '.join(left)}")

    # ------------------------------------------------------------------
    # Deployment (2.5, docs/design.md)
    # ------------------------------------------------------------------

    def _device_state(self, call: _Call) -> str:
        """Return enforced, staged or activating from the target devices."""
        pending = self._targets_pending(call)
        if any(entry.get("isDeploying") is True for entry in pending):
            return STATE_ACTIVATING
        return STATE_STAGED if pending else STATE_ENFORCED

    def _targets_pending(self, call: _Call) -> List[Dict[str, Any]]:
        """Return the deployable-device entries of the target devices."""
        entries = self._list(call, translate.DEPLOYABLE_PATH)
        targets = set(call.settings.target_devices)
        found: List[Dict[str, Any]] = []
        for entry in entries:
            device = entry.get("device") if isinstance(entry, dict) else None
            name = translate.entry_name(device)
            if name in targets and isinstance(entry, dict):
                found.append(entry)
        return found

    def _deploy(self, call: _Call) -> Optional[str]:
        """Deploy the target devices that list pending changes; return the task.

        None when nothing is pending. Before it deploys, the module reads
        who made each pending change: another user's change blocks the
        deployment (ACTIVATION_BLOCKED, the blocked-commit policy) unless
        the consent of OD-COMMIT-BLOCKED is given.
        """
        if call.settings.deploy_policy == translate.DEPLOY_STAGE_ONLY:
            raise ValidationFailure("stage_only never deploys")
        pending = self._targets_pending(call)
        if not pending:
            return None
        others = _other_users(pending, call.settings.username)
        if others:
            if not self._consented(call):
                raise self._blocked(call, others)
            call.committed_for_others = [_cut(name, call) for name in others]
        devices: List[str] = []
        versions: List[str] = []
        for entry in pending:
            device_id = translate.entry_id(entry.get("device"))
            version = entry.get("version")
            if device_id is None or not isinstance(version, str):
                raise _incomplete("a deployable device has no id or no version")
            devices.append(device_id)
            versions.append(version)
        version = max(versions, key=lambda value: (len(value), value))
        request = translate.deploy_request(
            self._domain(call), version, devices, call.rule_name or call.method
        )
        verdict, answer, reply = self._send(call, request)
        if not verdict.ok or answer is None:
            if reply.fate_unknown() or (verdict.ok and answer is None):
                call.keep_staged = True
                raise self._unknown_fate(call, verdict.error_class or VENDOR_ERROR)
            call.committed_for_others = None
            failed = _Failure(
                ACTIVATION_FAILED, True, f"deployment request: {verdict.detail}"
            )
            raise _Abort(failed)
        task = translate.task_id(answer)
        call.keep_staged = True
        if task is None:
            raise self._unknown_fate(
                call, VENDOR_ERROR, "the deployment returned no task id"
            )
        self._await_task(call, task)
        return task

    def _consented(self, call: _Call) -> bool:
        """Tell whether the call may deploy other users' changes (OD-COMMIT-BLOCKED)."""
        settings = call.settings
        return (
            call.method in _BLOCKED_POLICY_METHODS
            and settings.blocked_commit_policy == translate.BLOCKED_FULL_COMMIT
            and settings.blocked_commit_consent
        )

    def _blocked(self, call: _Call, others: Sequence[str]) -> _Abort:
        """End a call whose deployment other users' pending changes block.

        The class is ACTIVATION_BLOCKED, the Management Center's equivalent
        of BLOCKED_BY_OTHER_ADMIN (A.7): the device does not refuse; the
        module refuses to deploy changes that are not its own. The
        blocked-commit policy of Part A decides what stays: `keep_staged`
        leaves the change (state staged), `undo_and_retry` takes the call's
        own change back (state failed). The removals always restore.
        """
        names = ", ".join(others)
        head = (
            "deployment withheld: the target devices hold pending changes of "
            f"other users ({names}); a deployment would deploy them too"
        )
        policy = call.settings.blocked_commit_policy
        applies = call.method in _BLOCKED_POLICY_METHODS
        if applies and policy == translate.BLOCKED_KEEP_STAGED:
            call.keep_staged = True
            detail = (
                f"{head}; blocked_commit_policy keep_staged: the change stays "
                "staged; the next call with activate true retries"
            )
            return _Abort(_Failure(ACTIVATION_BLOCKED, True, detail, STATE_STAGED))
        note = ""
        if applies and policy == translate.BLOCKED_FULL_COMMIT:
            note = (
                "blocked_commit_policy full_commit_with_consent without "
                "vendor_options.blocked_commit_consent true behaves as "
                "undo_and_retry; "
            )
        elif not applies and policy != translate.BLOCKED_UNDO_AND_RETRY:
            note = f"{call.method} always behaves as undo_and_retry; "
        own = {step.name for step in call.undo}
        taken = (
            "the change of this call is taken back"
            if own
            else "nothing of this call is staged to take back"
        )
        before = [name for name in call.committing if name not in own]
        kept = ""
        staged: Optional[Tuple[str, ...]] = None
        if before and call.method != "activate":
            kept = "; staged before this call and left staged: " + ", ".join(before)
            staged = tuple(before)
        detail = (
            f"{head}; {note}blocked_commit_policy undo_and_retry: no deployment "
            f"is sent and {taken}{kept}; retry once those users have deployed or "
            "discarded their changes"
        )
        return _Abort(_Failure(ACTIVATION_BLOCKED, True, detail, staged=staged))

    def _unknown_fate(self, call: _Call, error_class: str, what: str = "") -> _Abort:
        """End a call whose deployment request has an unknown fate.

        Not repeated and nothing undone; `retryable: true`, the names in
        `created_objects` and `error_detail`, and `retry_after_seconds`,
        after which the caller settles the state with `verify_status`.
        """
        names = ", ".join(call.committing) or "none"
        reason = what or "the deployment request got no readable answer"
        detail = (
            f"{reason}; the fate of the deployment is unknown: it is not repeated "
            f"and nothing is undone; staged: {names}; settle with verify_status "
            f"after {self._retry_after_seconds} seconds"
        )
        if call.committed_for_others is not None:
            detail += "; it may also deploy the changes of: " + ", ".join(
                call.committed_for_others
            )
        return _Abort(
            _Failure(
                error_class,
                True,
                detail,
                retry_after_seconds=self._retry_after_seconds,
                staged=call.committing,
            )
        )

    def _await_task(self, call: _Call, task: str) -> None:
        """Read the deployment task until it has finished (V2.8).

        Ends the call with state `activating` and the task id when the
        budget is spent first or the task cannot be read, and with
        `ACTIVATION_FAILED` when it finished in failure; only then is the
        call's own change undone (carry-over F20).
        """
        while True:
            verdict, answer, _ = self._send(
                call, translate.task_request(self._domain(call), task)
            )
            status = translate.text_field(answer, "status") if verdict.ok else None
            if status is None:
                error_class = verdict.error_class or VENDOR_ERROR
                detail = f"task {task} could not be read: {verdict.detail}"
                raise _Abort(
                    _Failure(error_class, True, detail, STATE_ACTIVATING, task)
                )
            outcome = classify_task(status)
            if outcome == TASK_OK:
                return
            if outcome == TASK_FAILED:
                call.keep_staged = False
                call.committed_for_others = None
                detail = (
                    f"deployment task {task} ended in failure ({_cut(status, call)})"
                )
                raise _Abort(
                    _Failure(ACTIVATION_FAILED, True, detail, activation_id=task)
                )
            if call.deadline.remaining() < TASK_POLL_SECONDS + MIN_ATTEMPT_SECONDS:
                detail = f"deployment task {task} is still running"
                raise _Abort(_Failure(TIMEOUT, True, detail, STATE_ACTIVATING, task))
            self._sleep(TASK_POLL_SECONDS)

    def _read_back(
        self, call: _Call, task: Optional[str], check: Callable[[], None]
    ) -> None:
        """Run the read-back after a deployment that succeeded (A.2.6, D2).

        The check, then no target device may list pending changes. A
        read-back that completed and showed a difference ends the call with
        that failure; one that did not complete is `in_force_unproven`.
        """
        call.deadline = call.overall
        try:
            check()
            if self._targets_pending(call):
                raise _Abort(
                    _Failure(
                        VENDOR_ERROR,
                        True,
                        "a target device still lists pending changes",
                    )
                )
        except _Abort as stop:
            failure = stop.failure
            if failure.settled:
                raise _Abort(dataclasses.replace(failure, activation_id=task)) from None
            done = f"task {task}" if task is not None else "nothing was pending"
            detail = (
                f"the deployment succeeded ({done}) and the proof is missing: "
                f"{failure.detail}"
            )
            raise _Abort(
                _Failure(
                    failure.error_class, True, detail, STATE_IN_FORCE_UNPROVEN, task
                )
            ) from None

    def _activate_rules(
        self,
        call: _Call,
        rules: Sequence[translate.RulePlan],
        rule_id: str,
        *,
        traffic: Optional[translate.Traffic] = None,
        already_present: bool = False,
    ) -> RuleResult:
        """Deploy, then read the rules back in content and position."""
        call.committing = call.committing or tuple(rule.name for rule in rules)
        task = self._deploy(call)

        def check() -> None:
            """Read each rule back from the policy and compare it."""
            views = self._views(call)
            for rule in rules:
                found = _named(views, rule.name)
                if found is None:
                    raise _conflict(f"rule {rule.name} is gone after the deployment")
                self._require_match(call, rule, found, "deployed")
                if rule.action == assumptions.ACTION_BLOCK:
                    exempt = next(
                        (r.name for r in rules if r.action == assumptions.ACTION_ALLOW),
                        None,
                    )
                    self._require_position(
                        call,
                        views,
                        rule.name,
                        traffic or translate.traffic_of(rule, call.settings),
                        exempt,
                    )

        self._read_back(call, task, check)
        return self._done(
            call,
            STATE_ENFORCED,
            rule_id=rule_id,
            activation_id=task,
            already_present=already_present,
        )

    def _batch_failure(
        self, call: _Call, failure: _Failure, staged: Sequence[translate.RuleView]
    ) -> _Abort:
        """Name the managed rules a failed activation leaves staged (OD-BATCH)."""
        if failure.retry_after_seconds is not None or failure.state == STATE_ACTIVATING:
            return _Abort(failure)
        if failure.error_class not in (ACTIVATION_FAILED, ACTIVATION_BLOCKED, LOCKED):
            return _Abort(failure)
        names = tuple(view.name for view in staged)
        listed = ", ".join(names) or "none"
        detail = f"{failure.detail}; the batch stays staged: {listed}"
        return _Abort(dataclasses.replace(failure, detail=detail, staged=names))

    def _prove_batch(
        self,
        call: _Call,
        task: Optional[str],
        before: Sequence[translate.RuleView],
    ) -> None:
        """Read every managed rule back after the activation (OD-ACTIVATE).

        Content: what the module writes (enabled, BLOCK or ALLOW, no field
        that narrows it, the zones of the context). Position: no enabled
        rule that may pass traffic sits above a managed BLOCK rule, except a
        managed ALLOW rule directly above it. `activate` has no payload, so
        the traffic of a rule is not known: every passing rule above counts.
        """

        def check() -> None:
            """Check each managed rule; name every one not proved."""
            views = self._views(call)
            faults: List[str] = []
            for view in translate.managed(views, call.settings.prefix):
                reason = _own_write_fault(view, call.settings)
                if reason is None and view.action == assumptions.ACTION_BLOCK:
                    reason = _batch_position_fault(views, view)
                if reason is not None:
                    faults.append(f"{view.name}: {reason}")
            if faults:
                raise _conflict("not proved: " + "; ".join(faults))

        self._read_back(call, task, check)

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


_BLOCKED_POLICY_METHODS = frozenset(
    {"apply_block_rule", "apply_provider_block", "activate"}
)
_KIND_OF_TYPE = {kind_type: kind for kind, kind_type in translate.OBJECT_TYPES.items()}
# Keys of a read entry that a write must not send back.
_READ_ONLY_KEYS = ("id", "metadata", "links", "commentHistoryList")


def _named(
    views: Sequence[translate.RuleView], name: str
) -> Optional[translate.RuleView]:
    """Return the rule of that exact name, or None."""
    for view in views:
        if view.name == name:
            return view
    return None


def _cut(value: str, call: _Call) -> str:
    """Redact a string read from the Management Center, then cut it (A.8)."""
    return redact_and_cut(value, call.secrets, MAX_RETURNED_CHARACTERS)


def _observed(view: translate.RuleView, call: _Call) -> ObservedRule:
    """Return the `observed` value of a rule read (A.7): object names."""
    if len(view.sources) + len(view.destinations) + len(view.ports) > MAX_LIST_ENTRIES:
        raise _incomplete(f"rule {view.name} holds more members than OD-SIZE allows")
    return ObservedRule(
        source=[_cut(item, call) for item in view.sources],
        destination=[_cut(item, call) for item in view.destinations],
        service=[_cut(item, call) for item in view.ports],
        action=_cut(view.action, call),
        enabled=view.enabled,
    )


def _incomplete(detail: str) -> _Abort:
    """Build the end of a call whose read could not be completed or read."""
    return _Abort(_Failure(VENDOR_ERROR, False, detail))


def _conflict(detail: str) -> _Abort:
    """Build the end of a call that met different content under a name.

    The read that found the difference completed: the failure is settled.
    """
    return _Abort(_Failure(CONFLICT, False, detail, settled=True))


def _locked_by(entry: Dict[str, Any]) -> Optional[str]:
    """Return the user a lock entry names, or None (V2.5, assumed shape)."""
    metadata = entry.get("metadata")
    user = metadata.get("lockedByUser") if isinstance(metadata, dict) else None
    return translate.entry_name(user)


def _writable(entry: Any) -> Dict[str, Any]:
    """Return a read entry as a body a write may send back."""
    if not isinstance(entry, dict):
        return {}
    return {key: value for key, value in entry.items() if key not in _READ_ONLY_KEYS}


def _remapped(body: Dict[str, Any], ids: Dict[str, str]) -> Dict[str, Any]:
    """Point the object references of a rule body at re-created objects."""
    changed = dict(body)
    for key in ("sourceNetworks", "destinationNetworks", "destinationPorts"):
        field_ = changed.get(key)
        if not isinstance(field_, dict):
            continue
        refs = []
        for ref in field_.get("objects") or []:
            if isinstance(ref, dict) and ref.get("id") in ids:
                ref = dict(ref, id=ids[str(ref["id"])])
            refs.append(ref)
        changed[key] = dict(field_, objects=refs)
    return changed


def _provider_rules(plan: translate.ProviderPlan) -> List[translate.RulePlan]:
    """Return the rules of a provider block: the pass rule first."""
    return ([plan.allow] if plan.allow is not None else []) + [plan.deny]


def _other_users(entries: Sequence[Dict[str, Any]], user: str) -> List[str]:
    """Return the users other than `user` with pending changes (V2.7).

    A pending entry with no readable user counts as another user's: the
    module never deploys what it cannot attribute (fail closed).
    """
    others: List[str] = []
    for entry in entries:
        names: List[str] = []
        statuses = entry.get(assumptions.PENDING_POLICY_LIST_KEY)
        for status in statuses if isinstance(statuses, list) else []:
            users = (
                status.get(assumptions.PENDING_USER_LIST_KEY)
                if isinstance(status, dict)
                else None
            )
            for item in users if isinstance(users, list) else []:
                name = (
                    item.get(assumptions.PENDING_USER_NAME_KEY)
                    if isinstance(item, dict)
                    else None
                )
                if isinstance(name, str) and name:
                    names.append(name)
        if not names:
            names = ["(a user the answer does not name)"]
        others.extend(name for name in names if name != user)
    return sorted(set(others))


def _own_write_fault(view: translate.RuleView, settings: Settings) -> Optional[str]:
    """Say how a managed rule differs from what the module writes, or None."""
    if not view.enabled:
        return "disabled"
    if view.action not in (assumptions.ACTION_BLOCK, assumptions.ACTION_ALLOW):
        return f"action {view.action}"
    if view.narrowing:
        return "narrowed by " + ", ".join(view.narrowing)
    if view.source_zones != tuple(sorted(settings.source_zones)):
        return "source zones differ"
    if view.destination_zones != tuple(sorted(settings.destination_zones)):
        return "destination zones differ"
    return None


def _batch_position_fault(
    views: Sequence[translate.RuleView], view: translate.RuleView
) -> Optional[str]:
    """Say which rule above a managed BLOCK rule may pass traffic, or None."""
    names = [item.name for item in views]
    index = names.index(view.name)
    for position, above in enumerate(views[:index]):
        if not above.enabled or above.action not in assumptions.ACTIONS_THAT_PASS:
            continue
        paired = (
            position == index - 1
            and above.action == assumptions.ACTION_ALLOW
            and above.name.startswith(view.name[:1])
            and above.destinations == view.destinations
        )
        if not paired:
            return f"below {above.name}"
    return None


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

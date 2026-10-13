"""The adapter: every method of the plug-in interface, for PAN-OS.

The adapter owns the order of requests and nothing else. What a request
looks like is decided in `translate` and `xmlapi`, what an answer means in
`classify`, how a request travels in `transport`, and which unverified
vendor facts all of that rests on in `assumptions`.

How a call is kept safe:

* Reads come first. Nothing is written until the rule and every object have
  been read by name and compared with the payload (A.2.5).
* Every write registers its own undo. When a call fails before a commit has
  been accepted, the undo steps run in reverse order, so the candidate
  configuration is left as the call found it (A.2.8).
* The module commits with the partial commit of its own administrator
  (section 1.5); the full commit is sent only under blocked_commit_policy
  "full_commit_with_consent" with the consent field, after the partial
  commit was refused with code 13. The module sets and removes no lock, and a
  lock held by someone else ends the call with `LOCKED` (A.2.7).
* A transient fault is returned as a result, never raised (A.7). The private
  exception `_Abort` only carries a classified failure from the step that
  met it to the public method that turns it into a result.

One adapter object serves one caller at a time: it sends one request at a
time per firewall and starts no thread.
"""

from __future__ import annotations

import dataclasses
import hashlib
import ipaddress
import json
import logging
import math
import re
import secrets
import ssl
import time
import uuid
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    TypeVar,
    Union,
    cast,
)
from urllib.parse import urlsplit

from . import assumptions, translate, xmlapi
from .classify import (
    CAUSE_REFERENCE_COUNT,
    FAILURE_ADDRESS,
    FAILURE_INVALID,
    FAILURE_TIMEOUT,
    FAILURE_UNREACHABLE,
    JOB_FAILED,
    JOB_OK,
    JOB_RUNNING,
    BlockedCommit,
    Verdict,
    activation_failed,
    classify_failure,
    classify_job,
    classify_rest,
    classify_xml,
)
from .contract import (
    ACTIVATION_FAILED,
    AUTH_FAILED,
    BLOCKED_BY_OTHER_ADMIN,
    CONFLICT,
    LOCKED,
    NOT_FOUND,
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
from .redact import redact, redact_and_cut
from .translate import (
    KIND_ADDRESS,
    KIND_SERVICE,
    ObjectSpec,
    RuleSpec,
    RuleView,
    Settings,
    ValidationFailure,
)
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

# The releases the statement of work names as supported (section 1.1).
SUPPORTED_VERSIONS = ("11.1", "11.2", "12.1")

# OD-UNDO-BUDGET: the share of the deadline every writing call keeps for its
# undo steps when the Client sets none. The forward steps stop when only this
# share is left (A.2.8 within A.2.11).
DEFAULT_UNDO_SHARE = 0.2

# OD-COMMIT-UNKNOWN: the time, in seconds, after which the Client's platform
# settles a commit of unknown fate with verify_status, when it sets none.
DEFAULT_RETRY_AFTER_SECONDS = 900

# OD-REMOVE-UNDO: a removal's refused commit is tried this many times in all,
# waiting the first delay and then each wait times the factor, when the
# Client sets nothing else.
DEFAULT_REMOVE_COMMIT_ATTEMPTS = 3
DEFAULT_REMOVE_COMMIT_FIRST_DELAY = 2.0
DEFAULT_REMOVE_COMMIT_FACTOR = 2.0

# The wait between two reads of a commit job. A choice of the module.
JOB_POLL_SECONDS = 2.0

# The excerpt of the last answer is one returned string of OD-SIZE.
EXCERPT_CHARACTERS = MAX_RETURNED_CHARACTERS

# What reading a body as JSON can raise. ValueError covers a decode error and
# also an integer of more digits than Python converts (security item N2),
# which is a plain ValueError and not a JSONDecodeError. Named once, in the
# parenthesised form every tool of the build can parse.
_NOT_JSON = (ValueError, RecursionError)
KEY_HEADER = "X-PAN-KEY"

# Builds the network seam of one call from the CA bundle and the IP address
# the call connects to.
WireFactory = Callable[[str, str], Wire]

# Resolves a host name: (host, port, seconds left) to IP address strings, in
# the order to use them.
Resolver = Callable[[str, int, float], List[str]]


# The methods that read blocked_commit_policy; the removals always take
# their change back when other administrators block the commit.
_BLOCKED_POLICY_METHODS = frozenset(
    {"apply_block_rule", "apply_provider_block", "activate"}
)


@dataclass(frozen=True)
class _Failure:
    """A classified failure on its way to becoming a result.

    `settled` marks a failure of a read-back whose read completed and
    showed a difference; any other failure of a read-back means the read
    did not complete, which after a successful activation is state
    `in_force_unproven` (A.7, decision D2).
    """

    error_class: str
    retryable: bool
    detail: str
    state: str = STATE_FAILED
    activation_id: Optional[str] = None
    settled: bool = False
    # OD-COMMIT-UNKNOWN: the time after which to settle with verify_status,
    # and the names this call staged, which stay staged.
    retry_after_seconds: Optional[int] = None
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
class _Call:
    """Everything one public method call carries from step to step."""

    settings: Settings
    method: str
    request_id: str
    started: float
    overall: Deadline
    deadline: Deadline
    transport: Transport
    secrets: Set[str] = field(repr=False)
    rule_name: Optional[str] = None
    renewed: bool = False
    keep_staged: bool = False
    # The names the last commit request was sent for (OD-COMMIT-UNKNOWN).
    committing: Tuple[str, ...] = ()
    # The administrators the device named in its refusal, once a full commit
    # may have run (blocked_commit_policy full_commit_with_consent); the full
    # commit takes every pending change along, listed or not.
    committed_for_others: Optional[List[str]] = None
    undo: List[_Undo] = field(default_factory=list)
    last: VendorResponse = field(default_factory=VendorResponse)
    observed: Optional[ObservedRule] = None


@dataclass(frozen=True)
class _Position:
    """What the position check of one rule demands (A.2.14, A.4.7).

    `traffic` is set for a deny rule: no enabled allow rule that may match
    that traffic may sit above it, except the rule named `exempt_above`
    directly above it (the pass rule of a provider block). `ahead_of` is set
    for a pass rule: it must sit directly ahead of that deny rule.
    """

    name: str
    traffic: Optional[translate.Traffic] = None
    exempt_above: Optional[str] = None
    ahead_of: Optional[str] = None


class PaloAltoPanosAdapter:
    """Applies and removes drop rules on one PAN-OS firewall per call."""

    def __init__(
        self,
        wire_factory: Optional[WireFactory] = None,
        *,
        deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
        undo_share: float = DEFAULT_UNDO_SHARE,
        retry_after_seconds: int = DEFAULT_RETRY_AFTER_SECONDS,
        remove_commit_attempts: int = DEFAULT_REMOVE_COMMIT_ATTEMPTS,
        remove_commit_first_delay: float = DEFAULT_REMOVE_COMMIT_FIRST_DELAY,
        remove_commit_factor: float = DEFAULT_REMOVE_COMMIT_FACTOR,
        address_allow_list: Sequence[str] = (),
        resolver: Optional[Resolver] = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Optional[Callable[[float, float], float]] = None,
    ) -> None:
        """Create an adapter.

        Parameters:
            wire_factory: builds the network seam from a CA bundle; tests
                pass one that replays recorded exchanges.
            deadline_seconds: the hard bound on every call of this adapter,
                from entry to return, counting name resolution, connection,
                handshake, every slow read, every wait and every undo step
                (A.2.11, OD-DEADLINE). Set by the Client at integration;
                no context can lengthen it.
            undo_share: the share of the deadline that every call that
                writes keeps for its undo steps, between 0 and 1, default
                0.2 (OD-UNDO-BUDGET). The forward steps stop when only this
                share is left; what the undo cannot finish is named in
                `error_detail` and `created_objects`.
            retry_after_seconds: the time after which the caller should
                settle with `verify_status` a commit request whose fate is
                unknown (OD-COMMIT-UNKNOWN), default 900; it is returned as
                `retry_after_seconds` of such a result.
            remove_commit_attempts, remove_commit_first_delay,
                remove_commit_factor: how often a removal repeats a commit
                that a lock refused or whose job failed, the first wait in
                seconds and the factor of each further wait (OD-REMOVE-UNDO;
                defaults 3, 2.0 and 2.0). Within the deadline only.
            address_allow_list: the networks (CIDR text, for example
                "10.20.0.0/16") the address of `mgmt_url` must fall in
                (OD-ADDR). Empty allows every address the fixed rule does
                not refuse; the fixed rule refuses loopback, link-local,
                unspecified and multicast addresses whatever the list says.
            resolver: resolves the host of `mgmt_url` to IP addresses; the
                default uses the system resolver (see `transport.resolve`
                for what of it is bounded). A Client may pass its own, for
                example one with a hard timeout; its answer is checked
                against the same rules.
            clock: a monotonic clock, injected so tests control time.
            sleep: waits between retries and job reads.
            jitter: draws a wait between two bounds; the default uses the
                operating system's random source.
        """
        self._deadline_seconds = _positive_seconds(deadline_seconds, "deadline_seconds")
        self._undo_share = _share(undo_share, "undo_share")
        self._retry_after_seconds = _whole_seconds(
            retry_after_seconds, "retry_after_seconds"
        )
        self._remove_attempts = _whole_seconds(
            remove_commit_attempts, "remove_commit_attempts"
        )
        self._remove_first_delay = _positive_seconds(
            remove_commit_first_delay, "remove_commit_first_delay"
        )
        self._remove_factor = _positive_seconds(
            remove_commit_factor, "remove_commit_factor"
        )
        self._wire_factory: WireFactory = wire_factory or UrllibWire
        self._allow = tuple(
            ipaddress.ip_network(entry, strict=False) for entry in address_allow_list
        )
        self._resolver: Resolver = resolver or _system_resolver
        # Proofs of V1.21 held for this process: firewall, key digest, admin.
        self._proven: Set[Tuple[str, str, str]] = set()
        self._clock = clock
        self._sleep = sleep
        self._jitter = jitter or secrets.SystemRandom().uniform
        self._logger = logging.getLogger(LOGGER_NAME)
        # API keys obtained with a user and password, held in memory only
        # (A.2.10), by firewall, user and password.
        self._keys: Dict[Tuple[str, str, str], str] = {}

    # ------------------------------------------------------------------
    # Interface of A.4
    # ------------------------------------------------------------------

    def capabilities(self) -> Capabilities:
        """Describe the module; no network call (A.4.1)."""
        return Capabilities(
            vendor=VENDOR_TAG,
            supported_versions=list(SUPPORTED_VERSIONS),
            destination_kinds=["fqdn", "ip", "cidr"],
            max_rule_name_length=assumptions.NAME_MAX_LENGTH,
            max_object_name_length=assumptions.NAME_MAX_LENGTH,
            max_comment_length=assumptions.RULE_DESCRIPTION_MAX_LENGTH,
            allowed_name_characters=assumptions.NAME_ALLOWED_CHARACTERS,
            activation_model="commit",
            activation_scoped_to_own_changes=True,
            fqdn_max_resolved_addresses=assumptions.FQDN_MAX_RESOLVED_ADDRESSES,
        )

    def authenticate(self, ctx: Context) -> AuthResult:
        """Obtain the API key (A.4.2).

        With a user and password the key request is sent and the key is held
        in memory. An API key supplied in the context is accepted without a
        request; the result then says `verified: false`.
        """
        return self._session(ctx, "authenticate", renew_only=False)

    def refresh_session(self, ctx: Context) -> AuthResult:
        """Renew the API key (A.4.2).

        Repeats the key request when the context holds a user and password;
        otherwise there is nothing to renew with and the result is
        `AUTH_FAILED` (section 1.3).
        """
        return self._session(ctx, "refresh_session", renew_only=True)

    def health_check(self, ctx: Context) -> HealthResult:
        """Prove reachability, TLS, sign-in and read access (A.4.3).

        Three requests, all read-only (section 1.2): one REST list call, the
        system information request of the XML API, and the read of the
        rulebase node of the running configuration with the operational
        command of section 1.3, which is the read the read-back uses.
        Nothing is written, nothing is staged and no lock is taken. The
        right to write through the REST API and the right to commit cannot
        be proved by a read and are not proved here.
        """
        info: Dict[str, Optional[str]] = {}

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            request = translate.list_rules(call.settings)
            verdict, _, _ = self._rest(call, request)
            if not verdict.ok:
                raise self._stop(verdict, "REST list call")
            verdict, answer, _ = self._xml(call, xmlapi.system_info_request())
            if not verdict.ok or answer is None:
                raise self._stop(verdict, "system information request")
            for name, value in xmlapi.parse_system_info(answer).items():
                info[name] = _returned(value, call)
            # The read the read-back and the proof of absence rest on (A.4.3):
            # an account that cannot do it fails here, not after its first
            # block.
            self._rules_in_force(call)
            return self._done(call, STATE_ABSENT)

        result = self._run(ctx, "health_check", None, body, reserve=False)
        return HealthResult(
            model=info.get("model"),
            serial=info.get("serial"),
            software_version=info.get("software_version"),
            **_outcome(result),
        )

    def apply_block_rule(
        self, ctx: Context, rule_payload: Dict[str, Any]
    ) -> RuleResult:
        """Create one drop rule from the payload of A.6 (A.4.4).

        Order: read the rule and its three objects; compare; create what is
        missing; create the rule; move it to its place; commit when
        `activate` is true; read the rule back from the running
        configuration. A rule already present with the same content is
        success with `already_present: true` and nothing is written.
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            plan = translate.plan_block(rule_payload, call.settings)
            call.rule_name = plan.rule.name
            if plan.activate:
                self._require_admin(call)
            positions = [
                _Position(plan.rule.name, translate.block_traffic(call.settings, plan))
            ]
            existing = self._read_rule(call, plan.rule.name)
            missing = self._missing_objects(call, plan.objects)
            if existing is not None:
                view = translate.rule_view(existing)
                call.observed = self._observed(call, view)
                self._require_match(call, plan.rule, view, "present")
                planned = [plan.rule.name] + [spec.name for spec in plan.objects]
                return self._present(
                    call,
                    [plan.rule],
                    [],
                    plan.rule.name,
                    positions,
                    plan.activate,
                    planned,
                    plan.objects,
                )
            self._require_anchor(call)
            for spec in missing:
                self._create_object(call, spec)
            self._create_rule(call, plan.rule)
            self._place(call, plan.rule.name)
            # Section 1.2 step 4: after the move and before any commit the
            # position is checked in the candidate configuration.
            self._check_staged_positions(call, positions, placed=plan.rule.name)
            if not plan.activate:
                return self._done(call, STATE_STAGED, rule_id=plan.rule.name)
            staged = [step.name for step in call.undo]
            return self._activate(
                call,
                [plan.rule],
                [],
                plan.rule.name,
                positions,
                staged,
                objects=plan.objects,
            )

        request_id = translate.peek_request_id(rule_payload)
        return self._run(ctx, "apply_block_rule", request_id, body)

    def remove_block_rule(self, ctx: Context, rule_id: str) -> RuleResult:
        """Delete one rule and the objects no other rule uses (A.4.5).

        A rule that is already absent is success. A rule that is gone from
        the candidate configuration and still in force (an earlier removal
        that was staged and never committed) is committed and confirmed.
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            name = translate.check_name(rule_id, "rule_id", call.settings.prefix)
            call.rule_name = name
            self._require_admin(call)
            return self._remove_rules(call, [name], name)

        return self._run(ctx, "remove_block_rule", None, body)

    def verify_status(self, ctx: Context, rule_payload: Dict[str, Any]) -> RuleResult:
        """Report the state of one rule, read-only (A.4.6, OD-VERIFY-INPUT).

        The method takes the rule payload of A.6 and compares the rule it
        finds with what the module would write for that payload; the
        payload's `activate` is ignored. `enforced` when the running
        configuration holds the rule as asked; else `staged` when the
        candidate configuration holds it as asked, or `activating` when a
        commit job of the module's administrator is still running; else
        `absent`, and that only by the proof of absence of section 1.3. A
        rule that is present and differs, a disabled rule included, is
        `CONFLICT` with `observed` filled.
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            plan = translate.plan_block(rule_payload, call.settings)
            name = plan.rule.name
            call.rule_name = name
            positions = [_Position(name, translate.block_traffic(call.settings, plan))]
            running = self._read_running(call, name)
            if running is not None:
                call.observed = self._observed(call, running)
                self._require_match(call, plan.rule, running, "in force")
                self._require_objects_in_force(call, plan.objects)
                order = self._rules_in_force(call)
                self._check_positions(call, order, positions, "in force")
                return self._done(call, STATE_ENFORCED, rule_id=name)
            candidate = self._read_rule(call, name)
            if candidate is None:
                return self._done(call, STATE_ABSENT, rule_id=name)
            view = translate.rule_view(candidate)
            call.observed = self._observed(call, view)
            self._require_match(call, plan.rule, view, "staged")
            self._require_objects_staged(call, plan.objects)
            self._check_staged_positions(call, positions)
            job = self._own_commit_job(call)
            state = STATE_STAGED if job is None else STATE_ACTIVATING
            return self._done(call, state, rule_id=name, activation_id=job)

        request_id = translate.peek_request_id(rule_payload)
        return self._run(ctx, "verify_status", request_id, body, reserve=False)

    def _require_match(
        self, call: _Call, spec: RuleSpec, view: RuleView, where: str
    ) -> None:
        """End the call with CONFLICT when a rule differs from the plan.

        Every field of section 1.2 "Match on PAN-OS" is compared (A.2.14,
        decision D3); the fields that differ are named in the detail.
        """
        differing = self._differences(call, spec, view)
        if differing:
            names = ", ".join(differing)
            raise _conflict(f"rule {spec.name} is {where} and differs in: {names}")

    def _differences(self, call: _Call, spec: RuleSpec, view: RuleView) -> List[str]:
        """Return the match fields in which a rule differs from the plan."""
        expected = translate.expected_view(call.settings, spec)
        return translate.rule_differences(expected, view)

    def list_managed_rules(self, ctx: Context) -> ListResult:
        """List every rule whose name begins with the managed prefix (A.4.8).

        The list is read from the candidate configuration, which is what the
        REST API serves: it holds rules that are staged and not yet in
        force, and not a rule whose deletion is staged (section 1.2). A
        fault is a `ListResult` with `succeeded: false` and no rules
        (OD-LIST-FAULT); nothing is raised.
        """
        rules: List[ManagedRule] = []

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            prefix = call.settings.prefix
            for view in self._list_rules(call):
                if view.name.startswith(prefix):
                    rules.append(_returned(translate.managed_rule(view), call))
            return self._done(call, STATE_ABSENT)

        result = self._run(ctx, "list_managed_rules", None, body, reserve=False)
        return ListResult(
            rules=rules if result.succeeded else [],
            vendor_response=result.vendor_response,
            **_outcome(result),
        )

    def apply_provider_block(
        self, ctx: Context, block_payload: Dict[str, Any]
    ) -> RuleResult:
        """Block one destination for every source but the exempt ones (A.4.7).

        One drop rule for all sources and, directly ahead of it, one allow
        rule for the exempt sources. A changed exempt list changes the allow
        rule in place with one `PUT`; the drop rule is never touched for
        that. An empty exempt list means the drop rule alone.
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            plan = translate.plan_provider_block(block_payload, call.settings)
            call.rule_name = plan.deny.name
            if plan.activate:
                self._require_admin(call)
            return self._apply_provider(call, plan)

        request_id = translate.peek_request_id(block_payload)
        return self._run(ctx, "apply_provider_block", request_id, body)

    def remove_provider_block(
        self, ctx: Context, rule_name: str, pass_rule_name: str
    ) -> RuleResult:
        """Remove both rules of a provider block and their unused objects.

        OD-PROVIDER-ID: the Rules Engine names both rules; the `rule_id` of
        the result is the name of the deny rule.
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            prefix = call.settings.prefix
            deny = translate.check_name(rule_name, "rule_name", prefix)
            allow = translate.check_name(pass_rule_name, "pass_rule_name", prefix)
            if deny == allow:
                raise ValidationFailure("rule_name and pass_rule_name are the same")
            call.rule_name = deny
            self._require_admin(call)
            return self._remove_rules(call, [allow, deny], deny)

        return self._run(ctx, "remove_provider_block", None, body)

    def activate(self, ctx: Context) -> RuleResult:
        """Commit everything the module's administrator has staged (A.4.9).

        One partial commit, one job, then the proof of OD-ACTIVATE: the
        managed rules are listed and each is read back from the running
        configuration (content against the staged rule, and position);
        `enforced` only when every managed rule is in force and in its
        place, otherwise the first fault, with every managed rule that is
        not proved named. "There are no changes to commit." gets the same
        proof. When the activation step fails (OD-BATCH) the batch stays
        staged and the result names every managed rule that is staged and
        not in force, in `error_detail` and `created_objects`.
        """

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            self._require_admin(call)
            staged = self._managed_candidates(call)
            names = [rule.name for rule in staged]
            try:
                job = self._commit(call, names)
                if job is not None:
                    self._await_job(call, job)
            except _Abort as stop:
                raise self._batch_failure(call, stop.failure, staged) from None
            self._prove_batch(call, job, staged)
            return self._done(call, STATE_ENFORCED, activation_id=job)

        return self._run(ctx, "activate", None, body)

    def _managed_candidates(self, call: _Call) -> List[RuleView]:
        """Return the managed rules of the candidate configuration, in order."""
        prefix = call.settings.prefix
        return [rule for rule in self._list_rules(call) if rule.name.startswith(prefix)]

    def _batch_failure(
        self, call: _Call, failure: _Failure, staged: Sequence[RuleView]
    ) -> _Abort:
        """Name the managed rules a failed activation leaves staged (OD-BATCH).

        A refused commit (a lock) or a failed job leaves the batch staged;
        the Rules Engine removes or retries the rules. A commit of unknown
        fate and a job still running keep their own result.
        """
        # blocked_commit_policy keep_staged ends in state `staged`.
        named_states = (STATE_FAILED, STATE_STAGED)
        if failure.state not in named_states or failure.retry_after_seconds is not None:
            return _Abort(failure)
        if failure.error_class not in (
            LOCKED,
            ACTIVATION_FAILED,
            BLOCKED_BY_OTHER_ADMIN,
        ):
            return _Abort(failure)
        call.deadline = call.overall
        try:
            in_force = {rule.name: rule for rule in self._rules_in_force(call)}
            names = [
                rule.name
                for rule in staged
                if rule.name not in in_force
                or translate.rule_differences(rule, in_force[rule.name])
            ]
            which = "staged and not in force"
        except _Abort:
            names = [rule.name for rule in staged]
            which = "staged (the rules in force could not be read)"
        listed = ", ".join(names) or "none"
        detail = f"{failure.detail}; the batch stays staged; {which}: {listed}"
        return _Abort(
            dataclasses.replace(
                failure, retryable=True, detail=detail, staged=tuple(names)
            )
        )

    def _prove_batch(
        self, call: _Call, job: Optional[str], before: Sequence[RuleView] = ()
    ) -> None:
        """Read every managed rule back after the activation (OD-ACTIVATE).

        `before` is the list of managed rules read before the commit. A proof
        that fails names the rules it did not prove, in `error_detail` and
        `created_objects` (conformance R2-C7): every rule of `before` when
        the proof did not complete, the faulted ones otherwise.

        Content: the rule in force equals the staged rule in every match
        field. Position: no enabled allow rule that may match sits above a
        managed rule that drops, except a managed allow rule directly above
        it (the pass rule of a provider block). A read that does not
        complete is `in_force_unproven`.
        """
        call.deadline = call.overall
        try:
            staged = self._managed_candidates(call)
            order = self._rules_in_force(call)
            faults = self._batch_faults(call, staged, order)
        except _Abort as stop:
            if stop.failure.settled:
                raise
            done = f"job {job}" if job is not None else "nothing left to commit"
            names = [rule.name for rule in before]
            detail = (
                f"the activation succeeded ({done}) and the proof of the managed "
                f"rules is missing: {stop.failure.detail}; not proved: "
                + (", ".join(names) or "none")
            )
            raise _Abort(
                _Failure(
                    stop.failure.error_class,
                    True,
                    detail,
                    STATE_IN_FORCE_UNPROVEN,
                    job,
                    staged=tuple(names),
                )
            ) from None
        if faults:
            listed = "; ".join(f"{name}: {why}" for _, name, why in faults)
            names = list(dict.fromkeys(name for _, name, _ in faults))
            detail = (
                f"not every managed rule is proved in force: {listed}; "
                f"not proved: {', '.join(names)}"
            )
            raise _Abort(
                _Failure(
                    faults[0][0],
                    False,
                    detail,
                    activation_id=job,
                    settled=True,
                    staged=tuple(names),
                )
            )

    def _own_write_differences(self, call: _Call, running: RuleView) -> str:
        """Name the fields in which a rule differs from the module's write."""
        action = running.action
        if action not in (assumptions.RULE_ACTION_DROP, assumptions.RULE_ACTION_ALLOW):
            action = assumptions.RULE_ACTION_DROP
        spec = RuleSpec(
            name=running.name,
            sources=running.sources,
            destinations=running.destinations,
            services=running.services,
            action=action,
            description="",
        )
        expected = translate.expected_view(call.settings, spec)
        return "/".join(translate.rule_differences(expected, running))

    def _batch_faults(
        self, call: _Call, staged: Sequence[RuleView], order: Sequence[RuleView]
    ) -> List[Tuple[str, str, str]]:
        """Return (class, rule, reason) for every managed rule not proved.

        The loop is CPU work over the whole rulebase; it stops with an
        unsettled TIMEOUT when the deadline runs out (R2-S-F1).
        """
        in_force = {rule.name: rule for rule in order}
        as_staged = {rule.name: rule for rule in staged}
        index_of = {rule.name: index for index, rule in enumerate(order)}
        prefix = call.settings.prefix
        check = _deadline_check(call)
        faults: List[Tuple[str, str, str]] = []
        for rule in staged:
            _within_deadline(call, check)
            running = in_force.get(rule.name)
            if running is None:
                faults.append((VENDOR_ERROR, rule.name, "not in force"))
                continue
            differing = translate.rule_differences(rule, running)
            if differing:
                faults.append(
                    (CONFLICT, rule.name, "differs in " + "/".join(differing))
                )
                continue
            # Conformance R2-C1 (OD-ACTIVATE, M2): candidate and running may
            # agree on a rule a person narrowed or switched off in both. The
            # rule in force is also compared with what the module itself
            # writes for its names: zones of the context, any application
            # and user, no negation, no schedule, enabled, drop (or allow,
            # for the pass rule of a provider block).
            own = self._own_write_differences(call, running)
            if own:
                faults.append(
                    (CONFLICT, rule.name, "differs from the module's rule in " + own)
                )
                continue
            index = index_of[rule.name]
            if running.action == assumptions.RULE_ACTION_ALLOW:
                # Conformance C4: a managed allow rule is the pass rule of a
                # provider block and must sit directly ahead of its deny rule.
                after = order[index + 1] if index + 1 < len(order) else None
                if (
                    after is None
                    or not after.name.startswith(prefix)
                    or not translate.pairs_as_pass_rule(running, after)
                ):
                    faults.append(
                        (CONFLICT, rule.name, "not directly ahead of its deny rule")
                    )
                continue
            # Only the paired pass rule, as staged, directly above is exempt.
            above = order[index - 1] if index > 0 else None
            exempt: Optional[str] = None
            if (
                above is not None
                and above.name.startswith(prefix)
                and translate.pairs_as_pass_rule(above, running)
                and above.name in as_staged
                and not translate.rule_differences(as_staged[above.name], above)
            ):
                exempt = above.name
            blocker = _within_deadline(
                call,
                lambda: translate.allow_rule_above(
                    order,
                    rule.name,
                    translate.rule_traffic(running),
                    exempt,
                    _deadline_check(call),
                ),
            )
            if blocker is not None:
                faults.append((CONFLICT, rule.name, f"below allow rule {blocker}"))
        return faults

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

    def close(self, ctx: Context) -> None:
        """Forget the keys held for this firewall (A.4.10).

        PAN-OS has no sign-out request for an API key, so nothing is sent.
        Calling it twice, or with a context that is not valid, does nothing.
        """
        try:
            base_url = translate.settings_from_context(ctx).base_url
        except ValidationFailure:
            return
        for holder in [key for key in self._keys if key[0] == base_url]:
            del self._keys[holder]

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
        started = self._clock()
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
            started=started,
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
                log_secrets=[settings.username or ""],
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
            # A.7: no vendor answer may make a method raise. Whatever escaped
            # the steps above is an answer the module could not read: it is
            # VENDOR_ERROR, returned after the undo steps. Only the type name
            # is kept; the message of an exception may quote a secret.
            detail = f"the module could not read an answer ({type(error).__name__})"
            result = self._failed(call, _Failure(VENDOR_ERROR, False, detail))
        self._log_call(call, result)
        return result

    def _failed(self, call: _Call, failure: _Failure) -> RuleResult:
        """Undo what the call staged, then build the failure result.

        Nothing is undone once a commit has been accepted: the staged
        changes may already be in force, and deleting them from the
        candidate configuration would make the two configurations disagree.
        """
        detail = failure.detail
        # What stays staged or was not undone is the tail of the detail and
        # survives the cut of OD-SIZE (round 3, S4/C5).
        tail = ""
        created = [step.name for step in call.undo if step.created_object]
        if failure.staged is not None:
            created = list(failure.staged)
        # Once an activation may have run, its changes stay (A.2.6, D2).
        kept = (STATE_IN_FORCE_UNPROVEN, STATE_ACTIVATING)
        undone = not call.keep_staged and failure.state not in kept
        if not undone and failure.staged is None and call.undo:
            # Conformance C3: after a commit nothing is undone; name every
            # rule and object of the call that stays staged or in force.
            stays = [step.name for step in call.undo]
            created += [name for name in stays if name not in created]
            tail = "; not undone, stays staged or in force: " + ", ".join(stays)
        if undone:
            left = self._undo_all(call)
            # OD-UNDO-BUDGET: whatever could not be undone, rule or object,
            # is named in both places. A failure that names what stays
            # staged (OD-BATCH) keeps those names.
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
        back from the forward steps. "Not found" counts as undone.
        """
        call.deadline = call.overall
        left: List[str] = []
        for step in reversed(call.undo):
            for request in step.requests:
                try:
                    verdict, _, _ = self._rest(call, request)
                except _Abort:
                    left.append(step.name)
                    break
                # "Not found" for a delete and "already exists" for the
                # re-creation of something deleted both mean: as it was.
                done = verdict.error_class == NOT_FOUND or (
                    request.method == "POST" and verdict.error_class == CONFLICT
                )
                if not verdict.ok and not done:
                    left.append(step.name)
                    break
        call.undo.clear()
        return left

    def _log_call(self, call: _Call, result: RuleResult) -> None:
        """Write the closing log line of a call (A.8)."""
        fields = {
            "event": "call",
            "request_id": call.request_id,
            "method": call.method,
            "http_method": None,
            "path": None,
            "status": result.vendor_response.http_status,
            "elapsed_ms": int((self._clock() - call.started) * 1000),
            "succeeded": result.succeeded,
            "state": result.state,
            "error_class": result.error_class,
        }
        self._logger.info(json.dumps(redact(fields, call.secrets), sort_keys=True))

    # ------------------------------------------------------------------
    # Sign-in
    # ------------------------------------------------------------------

    def _session(self, ctx: Context, method: str, *, renew_only: bool) -> AuthResult:
        """Shared body of `authenticate` and `refresh_session`."""
        verified = [False]

        def body(call: _Call) -> RuleResult:
            """Run the steps of this method; `_run` classifies how they end."""
            if call.settings.credential_kind == "user_password":
                refusal = self._obtain_key(call)
                if refusal is not None:
                    raise self._stop(refusal, "key request")
                verified[0] = True
            elif renew_only:
                detail = "an API key cannot be renewed without a user and password"
                raise _Abort(_Failure(AUTH_FAILED, False, detail))
            return self._done(call, STATE_ABSENT)

        result = self._run(ctx, method, None, body, reserve=False)
        return AuthResult(
            verified=verified[0],
            **_outcome(result),
        )

    def _obtain_key(self, call: _Call) -> Optional[Verdict]:
        """Request a key with user and password; None means it is stored.

        The answer is never excerpted into a result, because a successful
        one holds the key.
        """
        settings = call.settings
        request = xmlapi.keygen_request(
            settings.username or "", settings.password or ""
        )
        reply = call.transport.send(request, call.deadline, {})
        verdict, answer = self._read_xml(call, reply, at_keygen=True, excerpt=False)
        if not verdict.ok or answer is None:
            return verdict
        key = xmlapi.extract_key(answer)
        if key is None or not translate.header_safe(key):
            detail = "the key answer holds no usable key"
            return Verdict(ok=False, error_class=VENDOR_ERROR, detail=detail)
        call.secrets.add(key)
        self._keys[_key_holder(settings)] = key
        return None

    def _key(self, call: _Call) -> str:
        """Return the key for this call, obtaining one when none is held."""
        settings = call.settings
        if settings.api_key is not None:
            return settings.api_key
        holder = _key_holder(settings)
        if holder not in self._keys:
            refusal = self._obtain_key(call)
            if refusal is not None:
                raise self._stop(refusal, "key request")
        key = self._keys[holder]
        call.secrets.add(key)
        return key

    # ------------------------------------------------------------------
    # One request and its answer
    # ------------------------------------------------------------------

    def _rest(self, call: _Call, request: HttpRequest) -> Tuple[Verdict, Any, Reply]:
        """Send a REST request; renew the key once if the answer asks for it."""

        def read(reply: Reply) -> Tuple[Verdict, Any]:
            """Read one answer of this API into a verdict."""
            return self._read_rest(call, reply)

        return self._exchange(call, request, read, {"Accept": "application/json"})

    def _xml(
        self, call: _Call, request: HttpRequest
    ) -> Tuple[Verdict, Optional[xmlapi.XmlAnswer], Reply]:
        """Send an XML API request; renew the key once if the answer asks."""

        def read(reply: Reply) -> Tuple[Verdict, Optional[xmlapi.XmlAnswer]]:
            """Read one answer of this API into a verdict."""
            return self._read_xml(call, reply)

        return self._exchange(call, request, read, {})

    def _exchange(
        self,
        call: _Call,
        request: HttpRequest,
        read: Callable[[Reply], Tuple[Verdict, Any]],
        headers: Dict[str, str],
    ) -> Tuple[Verdict, Any, Reply]:
        """Send one request with the key; apply the renewal rule of A.4.2.

        A refusal that a new key may cure is answered with one renewal and
        one repeat per call. A second refusal stands as classified. Without
        a user and password there is nothing to renew with, and the first
        refusal stands.
        """

        def send() -> Reply:
            """Send the request once with the key held now."""
            keyed = dict(headers)
            keyed[KEY_HEADER] = self._key(call)
            return call.transport.send(request, call.deadline, keyed)

        reply = send()
        verdict, parsed = read(reply)
        can_renew = call.settings.credential_kind == "user_password"
        if verdict.stale_key and not call.renewed:
            call.renewed = True
            if can_renew:
                refusal = self._obtain_key(call)
                if refusal is not None:
                    return refusal, None, reply
                reply = send()
                verdict, parsed = read(reply)
        return verdict, parsed, reply

    def _read_rest(self, call: _Call, reply: Reply) -> Tuple[Verdict, Any]:
        """Classify a REST reply and remember it for the result."""
        if reply.status is None:
            verdict = classify_failure(reply.failure or "", reply.detail)
            call.last = VendorResponse(None, None, "")
            return verdict, None
        try:
            body = json.loads(reply.body.decode("utf-8"))
        except _NOT_JSON:
            # Not JSON, or nested so deeply that it cannot be a real answer.
            body = None
        verdict = classify_rest(reply.status, body)
        self._remember(call, reply, verdict)
        return verdict, body

    def _read_xml(
        self,
        call: _Call,
        reply: Reply,
        *,
        at_keygen: bool = False,
        excerpt: bool = True,
    ) -> Tuple[Verdict, Optional[xmlapi.XmlAnswer]]:
        """Classify an XML API reply and remember it for the result.

        An answer the guard refuses is classified by its HTTP status alone,
        which makes a refused 2xx answer `VENDOR_ERROR` (section 1.5).
        """
        if reply.status is None:
            verdict = classify_failure(reply.failure or "", reply.detail)
            call.last = VendorResponse(None, None, "")
            return verdict, None
        answer: Optional[xmlapi.XmlAnswer]
        try:
            answer = xmlapi.parse_answer(reply.body)
        except xmlapi.XmlRefusedError as refused:
            # An answer the guard refuses is classified by its HTTP status and
            # its text: the verified role refusal is plain text with HTTP 403
            # (section 1.5). The body is redacted and cut once, here, and
            # that one text serves the detail and the excerpt: a 4 MiB body
            # is never redacted twice (security item R2-S-F1).
            answer = None
            raw = reply.body.decode("utf-8", errors="replace")
            redacted = redact_and_cut(raw, call.secrets, MAX_RETURNED_CHARACTERS)
            verdict = classify_xml(
                reply.status, None, None, f"{refused}: {redacted}", at_keygen=at_keygen
            )
            self._remember(call, reply, verdict, excerpt=excerpt, text=redacted)
            return verdict, answer
        else:
            verdict = classify_xml(
                reply.status,
                answer.status,
                answer.code,
                answer.text,
                at_keygen=at_keygen,
            )
        self._remember(call, reply, verdict, excerpt=excerpt)
        return verdict, answer

    def _remember(
        self,
        call: _Call,
        reply: Reply,
        verdict: Verdict,
        *,
        excerpt: bool = True,
        text: Optional[str] = None,
    ) -> None:
        """Keep the last vendor answer, redacted and cut, for the result.

        `text` is the body already redacted and cut, when the caller has it.
        """
        if text is not None:
            call.last = VendorResponse(
                reply.status,
                _vendor_code(verdict.vendor_code),
                text[:EXCERPT_CHARACTERS] if excerpt else "",
            )
            return
        text = ""
        if excerpt:
            # The whole body is redacted before it is cut (A.8, finding F4).
            raw = reply.body.decode("utf-8", errors="replace")
            text = redact_and_cut(raw, call.secrets, EXCERPT_CHARACTERS)
        call.last = VendorResponse(
            reply.status, _vendor_code(verdict.vendor_code), text
        )

    def _observed(self, call: _Call, view: RuleView) -> ObservedRule:
        """Return a rule as read, its strings redacted and bounded (OD-SIZE)."""
        return _returned(translate.observed_rule(view), call)

    def _stop(self, verdict: Verdict, step: str) -> _Abort:
        """Turn a failed verdict into the exception that ends the call.

        A commit blocked by other administrators' changes (code 13) names
        the administrators and the rule names the device listed, in every
        method that meets it.
        """
        error_class = verdict.error_class or VENDOR_ERROR
        text = verdict.detail
        if verdict.blocked is not None:
            text = verdict.blocked.describe()
        detail = f"{step}: {text}" if text else step
        return _Abort(_Failure(error_class, verdict.retryable, detail))

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------

    def _read_entry(
        self, call: _Call, request: HttpRequest, name: str
    ) -> Optional[Dict[str, Any]]:
        """Read one entry by name; None when the firewall has none."""
        verdict, body, _ = self._rest(call, request)
        if verdict.ok:
            return translate.find_entry(body, name)
        if verdict.error_class == NOT_FOUND:
            return None
        raise self._stop(verdict, request.label)

    def _read_rule(self, call: _Call, name: str) -> Optional[Dict[str, Any]]:
        """Read one rule from the candidate configuration."""
        return self._read_entry(call, translate.read_rule(call.settings, name), name)

    def _read_object(
        self, call: _Call, kind: str, name: str
    ) -> Optional[Dict[str, Any]]:
        """Read one address or service object."""
        request = translate.read_object(call.settings, kind, name)
        return self._read_entry(call, request, name)

    def _missing_objects(
        self, call: _Call, specs: Sequence[ObjectSpec]
    ) -> List[ObjectSpec]:
        """Read every object of a plan; return the ones to create.

        An object that exists with another value ends the call with
        `CONFLICT` before anything is written (A.6).
        """
        missing: List[ObjectSpec] = []
        for spec in specs:
            entry = self._read_object(call, spec.kind, spec.name)
            if entry is None:
                missing.append(spec)
            elif not translate.object_matches(spec, entry):
                raise _conflict(f"object {spec.name} exists with another value")
        return missing

    def _read_running(self, call: _Call, name: str) -> Optional[RuleView]:
        """Read one rule from the running configuration (V1.4, decision D1).

        Returns the rule, or None only when its absence is proved: the read
        of the rule found nothing ("No such node", which a wrong path answers
        as well) and the read of the rulebase node succeeded and does not
        list the name (section 1.3). Any other outcome ends the call with
        the class of the fault; it is never taken for absence (M4).
        """
        request = xmlapi.running_rule_request(call.settings.vsys, name)
        verdict, answer, _ = self._xml(call, request)
        if answer is None:
            raise self._stop(verdict, request.label)
        if verdict.ok:
            view = xmlapi.parse_running_rule(answer, name)
            if view is not None:
                return view
        elif not xmlapi.no_such_node(answer):
            raise self._stop(verdict, request.label)
        in_force = self._rules_in_force(call)
        if any(rule.name == name for rule in in_force):
            detail = (
                f"the rulebase in force lists {name}, but the read of the rule "
                "did not return it"
            )
            raise _Abort(_Failure(VENDOR_ERROR, False, detail))
        return None

    def _rules_in_force(self, call: _Call) -> List[RuleView]:
        """Read the rulebase node of the running configuration, in order.

        The proof of absence of section 1.3, the order of the rules in force
        (A.2.14) and the read of `health_check` (A.4.3). "No such node" on
        the node is a fault here, never an empty rulebase (V1.16).
        """
        request = xmlapi.rules_node_request(call.settings.vsys)
        verdict, answer, _ = self._xml(call, request)
        if not verdict.ok or answer is None:
            if answer is not None and xmlapi.no_such_node(answer):
                detail = (
                    f"{request.label}: No such node: the virtual system "
                    f"{call.settings.vsys} or its rulebase was not found (V1.16)"
                )
                raise _Abort(_Failure(VENDOR_ERROR, False, detail))
            raise self._stop(verdict, request.label)
        rules = xmlapi.parse_rules_node(answer)
        if rules is None:
            detail = f"{request.label}: the answer holds no rulebase node (V1.16)"
            raise _Abort(_Failure(VENDOR_ERROR, False, detail))
        if len(rules) > MAX_LIST_ENTRIES:
            detail = f"the rulebase in force holds more than {MAX_LIST_ENTRIES} rules"
            raise _Abort(_Failure(VENDOR_ERROR, False, detail))
        return rules

    def _list_rules(self, call: _Call) -> List[RuleView]:
        """Read every rule of the virtual system (candidate), or fail.

        One documented list call (section 1.2). The list is complete only
        when the entries received number exactly the total the answer
        states (`@total-count`), and `@count` agrees; any other answer is a
        partial list and an error, never a short answer (A.4.8). Whether
        PAN-OS pages a long list is verification item V1.14; the module
        sends no paging parameter it has not seen documented.
        """
        request = translate.list_rules(call.settings)
        verdict, body, _ = self._rest(call, request)
        if not verdict.ok:
            raise self._stop(verdict, request.label)
        entries = translate.entries(body)
        count, stated = translate.list_counts(body)
        if len(entries) > MAX_LIST_ENTRIES or (stated or 0) > MAX_LIST_ENTRIES:
            # OD-SIZE: a list over the ceiling is refused, never cut.
            detail = f"the rule list holds more than {MAX_LIST_ENTRIES} entries"
            raise _Abort(_Failure(VENDOR_ERROR, False, detail))
        if stated is None or len(entries) != stated or count not in (None, stated):
            raise _incomplete(
                f"the list answer holds {len(entries)} entries and states "
                f"{stated} in total: a partial list (A.4.8, V1.14)"
            )
        names = [str(entry.get("@name")) for entry in entries]
        if len(set(names)) != len(names):
            raise _incomplete("the list answer names one rule twice")
        return [translate.rule_view(entry) for entry in entries]

    def _own_commit_job(self, call: _Call) -> Optional[str]:
        """Return the id of a running commit job of the module's account."""
        admin = call.settings.commit_admin
        request = xmlapi.jobs_request()
        verdict, answer, _ = self._xml(call, request)
        if not verdict.ok or answer is None:
            raise self._stop(verdict, request.label)
        for job in xmlapi.parse_jobs(answer):
            commit = job.job_type in assumptions.JOB_TYPES_COMMIT
            running = classify_job(job.status, job.result) == JOB_RUNNING
            if commit and running and job.user == admin:
                return job.job_id
        return None

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------

    def _require_admin(self, call: _Call) -> None:
        """Prove, before the first commit, that the key is `commit_admin`'s.

        OD-COMMIT-ADMIN: `commit_admin` is required with an API key and must
        equal the user with a user and password (checked with the context).
        With an API key the module proves once per process, by the read of
        V1.21, that the key belongs to that administrator, and fails closed
        when the read does not prove it: no commit and nothing staged, as
        this runs before the first write of a call that commits. The proof
        is held in memory only, for this firewall, key and administrator.
        """
        settings = call.settings
        if settings.credential_kind != "api_key" or settings.api_key is None:
            return
        digest = hashlib.sha256(settings.api_key.encode("utf-8")).hexdigest()
        held = (settings.base_url, digest, settings.commit_admin)
        if held in self._proven:
            return
        request = xmlapi.admin_proof_request()
        verdict, answer, _ = self._xml(call, request)
        if not verdict.ok or answer is None:
            stop = self._stop(verdict, f"{request.label} (V1.21)")
            raise stop
        if not xmlapi.admin_proven(answer, settings.commit_admin):
            detail = (
                f"vendor_options.commit_admin {settings.commit_admin} is not proved "
                "to own the API key by the read of verification item V1.21; no "
                "commit is sent (OD-COMMIT-ADMIN)"
            )
            raise _Abort(_Failure(VALIDATION, False, detail))
        self._proven.add(held)

    def _require_anchor(self, call: _Call) -> None:
        """End the call with `NOT_FOUND` when the anchor rule is missing.

        Checked before the first write, so that a missing anchor leaves
        nothing staged.
        """
        anchor = call.settings.anchor
        if anchor is not None and self._read_rule(call, anchor) is None:
            detail = f"placement.anchor {anchor} does not exist"
            raise _Abort(_Failure(NOT_FOUND, False, detail))

    def _create(
        self,
        call: _Call,
        request: HttpRequest,
        name: str,
        undo: _Undo,
        reread: Callable[[], bool],
    ) -> None:
        """Send one create request and register its undo.

        A create whose outcome nobody knows (no answer, or a 5xx) registers
        its undo as well, because the firewall may have applied it. A create
        answered with "already exists" after an earlier copy was sent is
        the module's own first copy when the entry now reads back equal.
        """
        verdict, body, reply = self._rest(call, request)
        if verdict.ok:
            call.undo.append(undo)
            return
        # A 2xx answer the module cannot read may still mean the write was
        # applied; it is treated like a write whose fate is unknown.
        status = reply.status
        unreadable = body is None and status is not None and 200 <= status < 300
        unknown = reply.fate_unknown() or unreadable
        if unknown:
            call.undo.append(undo)
        elif verdict.error_class == CONFLICT and reread():
            if reply.attempts > 1:
                call.undo.append(undo)
            return
        raise self._stop(verdict, f"{request.label} {name}")

    def _create_object(self, call: _Call, spec: ObjectSpec) -> None:
        """Create one address or service object."""
        settings = call.settings

        def reread() -> bool:
            """Tell whether a create of unknown fate left the planned entry."""
            entry = self._read_object(call, spec.kind, spec.name)
            return entry is not None and translate.object_matches(spec, entry)

        delete = translate.delete_object(settings, spec.kind, spec.name)
        undo = _Undo(spec.name, (delete,), created_object=True)
        self._create(
            call, translate.create_object(settings, spec), spec.name, undo, reread
        )

    def _create_rule(self, call: _Call, spec: RuleSpec) -> None:
        """Create one security rule."""
        settings = call.settings

        def reread() -> bool:
            """Tell whether a create of unknown fate left the planned entry."""
            entry = self._read_rule(call, spec.name)
            if entry is None:
                return False
            return not self._differences(call, spec, translate.rule_view(entry))

        undo = _Undo(spec.name, (translate.delete_rule(settings, spec.name),))
        self._create(
            call, translate.create_rule(settings, spec), spec.name, undo, reread
        )

    def _move(self, call: _Call, name: str, mode: str, anchor: Optional[str]) -> None:
        """Move a rule to the top or directly ahead of another rule.

        A refusal that says the move changes nothing is accepted only after
        the rule order has been read and shows the rule where it belongs.
        """
        request = translate.move_rule(call.settings, name, mode, anchor)
        verdict, _, _ = self._rest(call, request)
        if verdict.ok:
            return
        if set(verdict.cause_codes) & set(assumptions.MOVE_NOOP_CAUSE_CODES):
            order = [view.name for view in self._list_rules(call)]
            if translate.placement_holds(order, name, mode, anchor):
                return
        raise self._stop(verdict, f"{request.label} {name}")

    def _place(self, call: _Call, name: str) -> None:
        """Move a new rule to the placement of the context (section 1.2)."""
        settings = call.settings
        self._move(call, name, settings.placement_mode, settings.anchor)

    def _delete(self, call: _Call, request: HttpRequest, *, in_use_ok: bool) -> bool:
        """Send one delete; "not found" is success. True when it deleted.

        With `in_use_ok`, an object the firewall refuses to delete because
        something still refers to it is left in place without an error: the
        module deletes only what nothing uses any more (A.4.5, OD-ERRTABLE
        cause 10).
        """
        verdict, _, _ = self._rest(call, request)
        if verdict.ok:
            return True
        if verdict.error_class == NOT_FOUND:
            return False
        if in_use_ok and CAUSE_REFERENCE_COUNT in verdict.cause_codes:
            return False
        raise self._stop(verdict, request.label)

    def _commit(self, call: _Call, staged: Sequence[str]) -> Optional[str]:
        """Send the partial commit; return the job id, or None for no-op.

        From the moment a commit may have been accepted the call keeps what
        it staged: `keep_staged` stops the undo steps.

        OD-COMMIT-UNKNOWN: a commit request whose fate is unknown (sent, and
        no answer, a 5xx, or a 2xx the module cannot read) is not repeated
        and nothing is undone. The call returns the fault with `retryable:
        true`, the names it staged (`staged`) in `created_objects` and
        `error_detail`, and `retry_after_seconds`, after which the caller
        settles the state with `verify_status`.
        """
        admin = call.settings.commit_admin
        call.committing = tuple(staged)
        return self._send_commit(call, xmlapi.commit_request(admin), "commit")

    def _send_commit(
        self, call: _Call, request: HttpRequest, step: str
    ) -> Optional[str]:
        """Send one commit request; return the job id, or None for no-op.

        A partial commit refused because of other administrators' changes
        (code 13) follows blocked_commit_policy (`_blocked`); only
        "full_commit_with_consent" with the consent field sends the full
        commit, once, and records whose changes it committed.
        """
        verdict, answer, reply = self._xml(call, request)
        if not verdict.ok or answer is None:
            status = reply.status
            unreadable = answer is None and status is not None and 200 <= status < 300
            if reply.fate_unknown() or unreadable:
                call.keep_staged = True
                error_class = verdict.error_class or VENDOR_ERROR
                raise self._unknown_fate(call, error_class, f"{step}: {verdict.detail}")
            if verdict.blocked is not None:
                if step == "commit" and self._full_commit_consented(call):
                    withheld = _full_commit_withheld(verdict.blocked)
                    if withheld is None:
                        return self._full_commit(call, verdict.blocked)
                    raise self._blocked(call, verdict, step, withheld)
                raise self._blocked(call, verdict, step)
            raise self._stop(verdict, step)
        if xmlapi.nothing_to_commit(answer):
            return None
        job = xmlapi.extract_job_id(answer)
        call.keep_staged = True
        if job is None:
            # Conformance C3: accepted, but nothing says which job runs it or
            # how it ends: the fate of the commit is unknown.
            detail = "the commit was accepted without a job id"
            raise self._unknown_fate(call, VENDOR_ERROR, detail)
        return job

    def _full_commit(self, call: _Call, blocked: BlockedCommit) -> Optional[str]:
        """Send the full commit: every pending change on the device.

        The consent covers all pending changes, listed or not (decided by
        the owner on round-3 findings S7 and C2 part B).
        `committed_for_others` names the administrators the device listed,
        redacted and cut (A.8, OD-SIZE), once the full commit may have run:
        accepted, or of unknown fate (the detail then says so); the result
        then carries `may_include_unlisted: true`. It is null after a
        refusal, after "There are no changes to commit." and after a failed
        job (round 3, S1, S6, C3).
        """
        others = [
            redact_and_cut(admin, call.secrets, MAX_RETURNED_CHARACTERS)
            for admin in blocked.administrators
        ]
        try:
            job = self._send_commit(call, xmlapi.full_commit_request(), "full commit")
        except _Abort as stop:
            if stop.failure.retry_after_seconds is None:
                raise
            call.committed_for_others = others
            detail = (
                f"{stop.failure.detail}; the full commit may also have committed "
                f"the changes of: {', '.join(others)}, and any other change "
                "pending on the device"
            )
            raise _Abort(dataclasses.replace(stop.failure, detail=detail)) from None
        call.committed_for_others = others if job is not None else None
        return job

    def _full_commit_consented(self, call: _Call) -> bool:
        """Tell whether this call may send the full commit (policy and consent)."""
        settings = call.settings
        return (
            call.method in _BLOCKED_POLICY_METHODS
            and settings.blocked_commit_policy == translate.BLOCKED_FULL_COMMIT
            and settings.blocked_commit_consent
        )

    def _blocked(
        self,
        call: _Call,
        verdict: Verdict,
        step: str = "commit",
        withheld: Optional[str] = None,
    ) -> _Abort:
        """End a call whose commit other administrators block.

        blocked_commit_policy (decided by the Client on 2026-10-12), read by
        apply_block_rule, apply_provider_block and activate:

        * "undo_and_retry" (the default): no further commit is sent and the
          change of this call is taken back through the clean-failure path
          (`_failed`); state `failed`. activate() stages nothing itself:
          its batch stays staged and is named (`_batch_failure`). What the
          call met already staged (an earlier keep_staged call) is not its
          own: it stays staged and is named (round 3, S8).
        * "keep_staged": no commit is sent and the change stays in the
          candidate; state `staged`. The next call with activate true
          retries the commit.
        * "full_commit_with_consent" without `blocked_commit_consent: true`
          behaves as "undo_and_retry" and says so; with it, the full commit
          is withheld (`withheld` says why) when the device's list is empty
          or a line did not parse, and a refused full commit ends here too.

        Every case is `BLOCKED_BY_OTHER_ADMIN`, `retryable: true`. The
        detail puts the policy outcome before the device's list, so that
        the cut of OD-SIZE takes the list first (round 3, S4/C5). The
        removals keep "undo_and_retry" whatever the policy: they restore
        what they deleted.
        """
        blocked = verdict.blocked
        if blocked is None:
            return self._stop(verdict, step)
        head = f"{step}: {blocked.summary()}"
        listed = f"listed: {blocked.listing()}"
        policy = call.settings.blocked_commit_policy
        applies = call.method in _BLOCKED_POLICY_METHODS
        if applies and policy == translate.BLOCKED_KEEP_STAGED:
            call.keep_staged = True
            detail = (
                f"{head}; blocked_commit_policy keep_staged: no commit is sent "
                "and the change stays staged; the next call with activate true "
                f"retries the commit; {listed}"
            )
            return _Abort(_Failure(BLOCKED_BY_OTHER_ADMIN, True, detail, STATE_STAGED))
        note = ""
        if step == "full commit":
            note = (
                "blocked_commit_policy full_commit_with_consent: the full commit "
                "was refused too, so the call behaves as undo_and_retry; "
            )
        elif withheld is not None:
            note = (
                "blocked_commit_policy full_commit_with_consent: the full commit "
                f"is withheld because {withheld}, so the call behaves as "
                "undo_and_retry; "
            )
        elif applies and policy == translate.BLOCKED_FULL_COMMIT:
            note = (
                "blocked_commit_policy full_commit_with_consent without "
                "vendor_options.blocked_commit_consent true behaves as "
                "undo_and_retry; "
            )
        elif not applies and policy != translate.BLOCKED_UNDO_AND_RETRY:
            note = f"{call.method} always behaves as undo_and_retry; "
        own = {step_.name for step_ in call.undo}
        taken = (
            "the change of this call is taken back"
            if own and call.method != "activate"
            else "nothing of this call is staged to take back"
        )
        before = [name for name in call.committing if name not in own]
        kept = ""
        if before and call.method != "activate":
            kept = "; staged before this call and left staged: " + ", ".join(before)
        detail = (
            f"{head}; {note}blocked_commit_policy undo_and_retry: no other "
            f"commit is sent and {taken}{kept}; retry once those administrators "
            f"have committed or reverted their changes; {listed}"
        )
        staged = tuple(before) if before and call.method != "activate" else None
        return _Abort(_Failure(BLOCKED_BY_OTHER_ADMIN, True, detail, staged=staged))

    def _unknown_fate(
        self, call: _Call, error_class: str, what: str, job: Optional[str] = None
    ) -> _Abort:
        """End a call whose commit has an unknown fate (OD-COMMIT-UNKNOWN).

        Not repeated, nothing undone; `retryable: true`, the names the
        commit was for in `created_objects` and `error_detail`, and
        `retry_after_seconds`, after which the caller settles the state with
        `verify_status`.
        """
        names = ", ".join(call.committing) or "none"
        detail = (
            f"{what}; the fate of the commit is unknown: it is not repeated and "
            f"nothing is undone; staged: {names}; settle with verify_status "
            f"after {self._retry_after_seconds} seconds"
        )
        return _Abort(
            _Failure(
                error_class,
                True,
                detail,
                activation_id=job,
                retry_after_seconds=self._retry_after_seconds,
                staged=call.committing,
            )
        )

    def _await_job(self, call: _Call, job: str) -> None:
        """Read the commit job until it has finished.

        Ends the call with state `activating` and the job id when the budget
        is spent first or the job cannot be read (section 1.3), and with
        `ACTIVATION_FAILED` when the job finished with a failure; only then
        may the staged changes be undone again (section 1.5).
        """
        while True:
            verdict, answer, _ = self._xml(call, xmlapi.job_request(job))
            view = None if answer is None else xmlapi.parse_job(answer, job)
            if not verdict.ok or view is None:
                error_class = verdict.error_class or VENDOR_ERROR
                detail = f"job {job} could not be read: {verdict.detail}"
                raise _Abort(
                    _Failure(
                        error_class, verdict.retryable, detail, STATE_ACTIVATING, job
                    )
                )
            outcome = classify_job(view.status, view.result)
            if outcome == JOB_OK:
                return
            if outcome == JOB_FAILED:
                call.keep_staged = False
                # A failed job committed nobody's changes.
                call.committed_for_others = None
                failed = activation_failed(f"commit job {job} failed: {view.details}")
                raise self._stop(failed, "activation")
            if outcome != JOB_RUNNING:
                # Conformance C3: the job ended and its result says neither
                # success nor failure: the fate of the commit is unknown.
                detail = f"job {job} finished with an unknown result"
                raise self._unknown_fate(call, VENDOR_ERROR, detail, job)
            if call.deadline.remaining() < JOB_POLL_SECONDS + MIN_ATTEMPT_SECONDS:
                detail = f"commit job {job} is still running"
                raise _Abort(_Failure(TIMEOUT, True, detail, STATE_ACTIVATING, job))
            self._sleep(JOB_POLL_SECONDS)

    # ------------------------------------------------------------------
    # Sequences shared by several methods
    # ------------------------------------------------------------------

    def _in_force(
        self,
        call: _Call,
        present: Sequence[RuleSpec],
        absent: Sequence[str],
        objects: Sequence[ObjectSpec] = (),
    ) -> bool:
        """Tell whether the running configuration holds the plan as asked.

        The rules and also the values of their objects (conformance C1): a
        rule in force whose address object another administrator changed
        and committed does not block what the plan asks.
        """
        for spec in present:
            running = self._read_running(call, spec.name)
            if running is None or self._differences(call, spec, running):
                return False
        if not all(self._read_running(call, name) is None for name in absent):
            return False
        return all(self._object_in_force_fault(call, spec) is None for spec in objects)

    def _object_in_force_fault(self, call: _Call, spec: ObjectSpec) -> Optional[str]:
        """Say how an object in force differs from the plan, or None.

        Read with the operational read of 1.3 (C1, assumed xpath). "No such
        node" answers a missing object and a wrong path alike (V1.4), and
        the object xpath is not verified, so it proves nothing: it is an
        unsettled VENDOR_ERROR (conformance R2-C4), which after a commit
        makes the result `in_force_unproven`.
        """
        request = xmlapi.running_object_request(
            call.settings.vsys, spec.kind, spec.name
        )
        verdict, answer, _ = self._xml(call, request)
        if answer is None:
            raise self._stop(verdict, request.label)
        if not verdict.ok:
            if xmlapi.no_such_node(answer):
                detail = (
                    f"the read of object {spec.name} in force answered No such "
                    "node; the path may be wrong (object_node_xpath, V1.4)"
                )
                raise _Abort(_Failure(VENDOR_ERROR, False, detail))
            raise self._stop(verdict, request.label)
        entry = xmlapi.parse_running_object(answer, spec.name)
        if entry is None:
            return f"object {spec.name} is not in force"
        if not translate.object_matches(spec, entry):
            return f"object {spec.name} is in force with another value"
        return None

    def _require_objects_in_force(
        self, call: _Call, objects: Sequence[ObjectSpec]
    ) -> None:
        """End the call with CONFLICT when an object in force differs (C1)."""
        for spec in objects:
            fault = self._object_in_force_fault(call, spec)
            if fault is not None:
                raise _conflict(fault)

    def _require_objects_staged(
        self, call: _Call, objects: Sequence[ObjectSpec]
    ) -> None:
        """End the call with CONFLICT when a staged object differs (C1)."""
        for spec in objects:
            entry = self._read_object(call, spec.kind, spec.name)
            if entry is None:
                raise _conflict(f"object {spec.name} is not in the candidate")
            if not translate.object_matches(spec, entry):
                raise _conflict(f"object {spec.name} is staged with another value")

    def _read_back(
        self,
        call: _Call,
        present: Sequence[RuleSpec],
        absent: Sequence[str],
        positions: Sequence[_Position] = (),
        objects: Sequence[ObjectSpec] = (),
    ) -> None:
        """Read the result of an activation back and compare it (A.2.6).

        Content: a rule that is in force and differs from the plan is
        CONFLICT with `observed` filled; a rule that is not in force, or a
        rule that should be gone and is not, is VENDOR_ERROR. Position: one
        read of the rulebase in force, and the checks of A.2.14 and A.4.7.
        """
        for index, spec in enumerate(present):
            running = self._read_running(call, spec.name)
            if running is None:
                detail = f"rule {spec.name} is not in force after the activation"
                raise _Abort(_Failure(VENDOR_ERROR, False, detail, settled=True))
            if index == 0:
                call.observed = self._observed(call, running)
            self._require_match(call, spec, running, "in force")
        self._require_objects_in_force(call, objects)
        for name in absent:
            if self._read_running(call, name) is not None:
                detail = f"rule {name} is still in force after the activation"
                raise _Abort(_Failure(VENDOR_ERROR, False, detail, settled=True))
        if positions:
            order = self._rules_in_force(call)
            self._check_positions(call, order, positions, "in force")

    def _check_staged_positions(
        self,
        call: _Call,
        positions: Sequence[_Position],
        placed: Optional[str] = None,
    ) -> None:
        """Check positions in the candidate configuration (the REST list).

        For a rule this call has just placed, the placement of the context
        must hold as well (section 1.2 step 4); a failed check is CONFLICT
        and the undo of the call removes what it staged (A.2.8).
        """
        order = self._list_rules(call)
        if placed is not None:
            settings = call.settings
            names = [rule.name for rule in order]
            mode, anchor = settings.placement_mode, settings.anchor
            if not translate.placement_holds(names, placed, mode, anchor):
                where = "first" if mode == "top" else f"directly ahead of {anchor}"
                raise _conflict(f"rule {placed} is not {where} after the move")
        self._check_positions(call, order, positions, "staged")

    def _check_positions(
        self,
        call: _Call,
        order: Sequence[RuleView],
        positions: Sequence[_Position],
        where: str,
    ) -> None:
        """Apply the position rules of A.2.14 and A.4.7 to one rule order."""
        names = [rule.name for rule in order]
        for position in positions:
            if position.name not in names:
                detail = (
                    f"the rule order {where} does not list {position.name}, "
                    "which the read of the rule returned"
                )
                raise _Abort(_Failure(VENDOR_ERROR, False, detail))
            traffic = position.traffic
            if traffic is not None:
                above = _within_deadline(
                    call,
                    lambda: translate.allow_rule_above(
                        order,
                        position.name,
                        traffic,
                        position.exempt_above,
                        _deadline_check(call),
                    ),
                )
                if above is not None:
                    raise _conflict(
                        f"rule {position.name} is {where} below rule {above}, an "
                        "enabled allow rule that may match the same traffic"
                    )
            if position.ahead_of is not None:
                index = names.index(position.name)
                other = position.ahead_of
                if other not in names or names.index(other) != index + 1:
                    raise _conflict(
                        f"pass rule {position.name} is {where} and not directly "
                        f"ahead of rule {other}"
                    )

    def _present(
        self,
        call: _Call,
        present: Sequence[RuleSpec],
        absent: Sequence[str],
        rule_id: str,
        positions: Sequence[_Position],
        activate: bool,
        staged: Sequence[str],
        objects: Sequence[ObjectSpec] = (),
    ) -> RuleResult:
        """Report a rule that was found as asked; no rule or object is written.

        `enforced` when the running configuration holds it as asked and in
        its place. Otherwise its place in the candidate configuration must
        hold, and then: with `activate` true the activation step and the
        read-back run in this same call (A.2.5, decision D4: the result is
        `enforced`, `in_force_unproven` or a failure, never `staged`); with
        `activate` false the state is `staged`, or `activating` while a
        commit job of the module's administrator runs. A misplaced rule is
        CONFLICT (A.2.14).
        """
        if self._in_force(call, present, absent, objects):
            order = self._rules_in_force(call)
            self._check_positions(call, order, positions, "in force")
            return self._done(
                call, STATE_ENFORCED, rule_id=rule_id, already_present=True
            )
        self._check_staged_positions(call, positions)
        if activate:
            return self._activate(
                call,
                present,
                absent,
                rule_id,
                positions,
                staged,
                already_present=True,
                objects=objects,
            )
        job = self._own_commit_job(call)
        state = STATE_STAGED if job is None else STATE_ACTIVATING
        return self._done(
            call, state, rule_id=rule_id, already_present=True, activation_id=job
        )

    def _activate(
        self,
        call: _Call,
        present: Sequence[RuleSpec],
        absent: Sequence[str],
        rule_id: str,
        positions: Sequence[_Position],
        staged: Sequence[str],
        *,
        already_present: bool = False,
        objects: Sequence[ObjectSpec] = (),
    ) -> RuleResult:
        """Commit, wait for the job, and read the result back (A.2.6).

        `staged` names what this activation is for, for a commit of unknown
        fate: what the call staged, or the plan's rules and objects when the
        call met them staged already (decision D4).
        """
        job = self._commit(call, list(staged))
        if job is not None:
            self._await_job(call, job)
        self._read_back_after(call, job, present, absent, positions, objects)
        return self._done(
            call,
            STATE_ENFORCED,
            rule_id=rule_id,
            activation_id=job,
            already_present=already_present,
        )

    def _read_back_after(
        self,
        call: _Call,
        job: Optional[str],
        present: Sequence[RuleSpec],
        absent: Sequence[str],
        positions: Sequence[_Position] = (),
        objects: Sequence[ObjectSpec] = (),
    ) -> None:
        """Run the read-back of an activation; a failure names the job.

        The activation has finished successfully, so nothing is undone any
        more and the read-back may use the whole deadline. A read-back that
        completed and showed a difference ends the call with that failure.
        A read-back that did not complete (refused, timed out, a transport
        fault, an answer that proves nothing) is state `in_force_unproven`,
        `succeeded: false`, `retryable: true` (call verify_status again),
        with the class of the failed read (A.7, decision D2).
        """
        call.deadline = call.overall
        try:
            self._read_back(call, present, absent, positions, objects)
        except _Abort as stop:
            failure = stop.failure
            if failure.settled:
                raise _Abort(dataclasses.replace(failure, activation_id=job)) from None
            done = f"job {job}" if job is not None else "nothing left to commit"
            what = "absence" if not present else "the rule in force"
            detail = (
                f"the activation succeeded ({done}) and the proof of {what} is "
                f"missing: {failure.detail}"
            )
            unproven = _Failure(
                failure.error_class, True, detail, STATE_IN_FORCE_UNPROVEN, job
            )
            raise _Abort(unproven) from None

    def _remove_rules(
        self, call: _Call, names: Sequence[str], rule_id: str
    ) -> RuleResult:
        """Delete rules and the objects only they used; commit; confirm.

        The rule content is taken from the candidate configuration or, for
        a rule whose deletion is already staged, from the running one, so
        that a repeated removal still finds the objects to clean up.

        Every delete registers its undo first (OD-REMOVE-UNDO): the entry
        is read before it is deleted, and a rule's place is kept as the
        name of the rule that followed it in the candidate order. A failed
        step before the commit restores what the call deleted (A.2.8). A
        commit that is refused (a lock) or whose job fails is repeated with
        an incremental backoff inside the deadline; when the attempts are
        used up, the rules are restored at their former positions and the
        objects re-created, and the result is LOCKED or ACTIVATION_FAILED,
        retryable. A person's lock is never taken or broken.
        """
        settings = call.settings
        staged: List[Dict[str, Any]] = []
        views: List[RuleView] = []
        for name in names:
            entry = self._read_rule(call, name)
            if entry is not None:
                staged.append(entry)
                views.append(translate.rule_view(entry))
                continue
            running = self._read_running(call, name)
            if running is not None:
                views.append(running)
        if not views:
            return self._done(call, STATE_ABSENT, rule_id=rule_id)
        order = self._list_rules(call)
        others = [view for view in order if view.name not in names]
        addresses = [n for view in views for n in view.sources + view.destinations]
        services = [n for view in views for n in view.services]
        prefix = settings.prefix
        deleted: List[str] = []
        for entry in staged:
            name = str(entry.get("@name"))
            successor = translate.rule_after(order, name)
            restore = translate.restore_rule(settings, entry, successor)
            request = translate.delete_rule(settings, name)
            if self._delete_with_undo(call, request, name, restore):
                deleted.append(name)
        for kind, used in ((KIND_ADDRESS, addresses), (KIND_SERVICE, services)):
            for name in translate.unreferenced(used, others, prefix, kind):
                if self._delete_object_with_undo(call, kind, name):
                    deleted.append(name)
        job = self._commit_removal(call, deleted or list(names))
        self._read_back_after(call, job, [], names)
        return self._done(call, STATE_ABSENT, rule_id=rule_id, activation_id=job)

    def _delete_with_undo(
        self,
        call: _Call,
        request: HttpRequest,
        name: str,
        restore: Tuple[HttpRequest, ...],
        *,
        in_use_ok: bool = False,
    ) -> bool:
        """Delete one entry and register how to restore it; True when gone.

        The undo is registered when the delete succeeded, and also when its
        fate is unknown. "Not found" deletes nothing; with `in_use_ok` an
        object still in use stays without an error (A.4.5, cause 10).
        """
        verdict, _, reply = self._rest(call, request)
        if verdict.ok:
            call.undo.append(_Undo(name, restore))
            return True
        if verdict.error_class == NOT_FOUND:
            return False
        if in_use_ok and CAUSE_REFERENCE_COUNT in verdict.cause_codes:
            return False
        if reply.fate_unknown():
            call.undo.append(_Undo(name, restore))
        raise self._stop(verdict, f"{request.label} {name}")

    def _delete_object_with_undo(self, call: _Call, kind: str, name: str) -> bool:
        """Delete one object nothing else uses, read first so it can return."""
        settings = call.settings
        entry = self._read_object(call, kind, name)
        if entry is None:
            return False
        restore = (translate.restore_entry(settings, _resource(kind), "POST", entry),)
        request = translate.delete_object(settings, kind, name)
        return self._delete_with_undo(call, request, name, restore, in_use_ok=True)

    def _commit_removal(self, call: _Call, staged: Sequence[str]) -> Optional[str]:
        """Commit a removal, repeating a refused commit (OD-REMOVE-UNDO).

        A commit refused because of a lock, or whose job failed, is sent
        again after a wait that starts at the first delay and grows by the
        factor, as long as the attempts last and the deadline (without the
        share kept for the undo) can cover the wait and another attempt.
        When they are used up the last failure ends the call, retryable,
        and the undo restores what the removal deleted.
        """
        delay = self._remove_first_delay
        attempt = 1
        while True:
            try:
                job = self._commit(call, staged)
                if job is not None:
                    self._await_job(call, job)
                return job
            except _Abort as stop:
                failure = stop.failure
                refused = failure.error_class in (LOCKED, ACTIVATION_FAILED)
                if not refused or failure.state != STATE_FAILED:
                    raise
                room = call.deadline.remaining() >= delay + MIN_ATTEMPT_SECONDS
                if attempt >= self._remove_attempts or not room:
                    detail = (
                        f"{failure.detail}; the commit was tried {attempt} time(s); "
                        "the removal is taken back: rules restored at their former "
                        "positions and objects re-created"
                    )
                    raise _Abort(
                        dataclasses.replace(failure, retryable=True, detail=detail)
                    ) from None
                call.keep_staged = False
                self._sleep(delay)
                delay *= self._remove_factor
                attempt += 1

    def _apply_provider(self, call: _Call, plan: translate.ProviderPlan) -> RuleResult:
        """Bring the two rules of a provider block to the planned content."""
        # OD-PROVIDER-ID: the rule id of a provider block is its deny rule.
        rule_id = plan.deny.name
        deny_entry = self._read_rule(call, plan.deny.name)
        pass_entry = self._read_rule(call, plan.pass_rule_name)
        missing = self._missing_objects(call, plan.shared_objects + plan.exempt_objects)
        if deny_entry is not None:
            view = translate.rule_view(deny_entry)
            call.observed = self._observed(call, view)
            self._require_match(call, plan.deny, view, "present")
        pass_view: Optional[RuleView] = None
        if pass_entry is not None:
            pass_view = translate.rule_view(pass_entry)
            # Only the sources of the pass rule may differ from the plan;
            # they are what a changed exempt list changes in place.
            expected = RuleSpec(
                name=plan.pass_rule_name,
                sources=pass_view.sources,
                destinations=plan.deny.destinations,
                services=plan.deny.services,
                action=assumptions.RULE_ACTION_ALLOW,
                description="",
            )
            self._require_match(call, expected, pass_view, "present")
        if deny_entry is None:
            self._require_anchor(call)
        before = len(call.undo)
        for spec in missing:
            self._create_object(call, spec)
        if deny_entry is None:
            self._create_rule(call, plan.deny)
            self._place(call, plan.deny.name)
        dropped = self._settle_pass_rule(call, plan, pass_entry, pass_view)
        self._drop_unused_addresses(call, dropped)
        present = [plan.deny] + ([plan.allow] if plan.allow is not None else [])
        absent = [] if plan.allow is not None else [plan.pass_rule_name]
        positions = _provider_positions(call.settings, plan)
        if len(call.undo) == before:
            planned = [spec.name for spec in present]
            planned += [spec.name for spec in plan.shared_objects + plan.exempt_objects]
            return self._present(
                call,
                present,
                absent,
                rule_id,
                positions,
                plan.activate,
                planned,
                plan.shared_objects + plan.exempt_objects,
            )
        # A.4.7: on every call the pass rule must sit directly ahead of the
        # deny rule, and no other allow rule may sit above the deny rule.
        # A new block sits where the placement asks: its pass rule, when it
        # has one, directly ahead of the deny rule and itself in that place.
        placed: Optional[str] = None
        if deny_entry is None:
            first = plan.pass_rule_name if plan.allow is not None else plan.deny.name
            placed = first
        self._check_staged_positions(call, positions, placed=placed)
        if not plan.activate:
            return self._done(call, STATE_STAGED, rule_id=rule_id)
        staged = [step.name for step in call.undo]
        return self._activate(
            call,
            present,
            absent,
            rule_id,
            positions,
            staged,
            objects=plan.shared_objects + plan.exempt_objects,
        )

    def _settle_pass_rule(
        self,
        call: _Call,
        plan: translate.ProviderPlan,
        entry: Optional[Mapping[str, Any]],
        view: Optional[RuleView],
    ) -> List[str]:
        """Create, change or delete the pass rule; return sources it lost.

        A changed exempt list is one `PUT` of the pass rule; its undo puts
        the rule back exactly as it was read.
        """
        settings = call.settings
        name = plan.pass_rule_name
        resource = translate.RULE_RESOURCE
        if plan.allow is not None and (entry is None or view is None):
            self._create_rule(call, plan.allow)
            self._move(call, name, "before", plan.deny.name)
            return []
        if entry is None or view is None:
            return []
        if plan.allow is not None:
            if set(view.sources) == set(plan.allow.sources):
                return []
            request = translate.replace_rule(settings, plan.allow)
            verdict, _, reply = self._rest(call, request)
            restore = translate.restore_entry(settings, resource, "PUT", entry)
            # Conformance C2 (A.2.8): a PUT whose fate is unknown may have
            # changed the rule, so its undo is registered as well.
            if verdict.ok or reply.fate_unknown():
                call.undo.append(_Undo(name, (restore,)))
            if not verdict.ok:
                raise self._stop(verdict, f"{request.label} {name}")
            return [s for s in view.sources if s not in plan.allow.sources]
        restore = translate.restore_entry(settings, resource, "POST", entry)
        ahead = translate.move_rule(settings, name, "before", plan.deny.name)
        request = translate.delete_rule(settings, name)
        self._delete_with_undo(call, request, name, (restore, ahead))
        return list(view.sources)

    def _drop_unused_addresses(self, call: _Call, names: Sequence[str]) -> None:
        """Delete address objects a changed pass rule no longer uses.

        No object of the module outlives the last rule that uses it (A.2.8).
        Each object is read first, so that its undo can re-create it.
        """
        if not names:
            return
        settings = call.settings
        others = self._list_rules(call)
        unused = translate.unreferenced(names, others, settings.prefix, KIND_ADDRESS)
        for name in unused:
            # Read first, undo registered also for a delete of unknown fate
            # (conformance C2); undone before the pass rule is restored.
            self._delete_object_with_undo(call, KIND_ADDRESS, name)


_Returned = TypeVar("_Returned")


def _returned(value: _Returned, call: _Call) -> _Returned:
    """Redact every string of a value read from the firewall, then cut it.

    Strings, lists of strings and the dataclasses `ObservedRule` and
    `ManagedRule` are handled; every string ends at the ceiling of OD-SIZE,
    and the cut comes after the redaction (A.8).
    """
    if isinstance(value, str):
        return cast(
            _Returned, redact_and_cut(value, call.secrets, MAX_RETURNED_CHARACTERS)
        )
    if isinstance(value, list):
        if len(value) > MAX_LIST_ENTRIES:
            # Security item R2-S-F6, OD-SIZE: a member list over the ceiling
            # is refused, never returned whole and never cut.
            detail = f"a rule read holds a member list of more than {MAX_LIST_ENTRIES}"
            raise _Abort(_Failure(VENDOR_ERROR, False, detail))
        return cast(_Returned, [_returned(item, call) for item in value])
    if isinstance(value, (ObservedRule, ManagedRule)):
        changes = {
            name: _returned(getattr(value, name), call)
            for name in value.__dataclass_fields__
            if isinstance(getattr(value, name), (str, list))
        }
        return cast(_Returned, dataclasses.replace(value, **changes))
    return value


# A vendor code the module returns: digits only (security item S-N5). Any
# other value of a code field (text, an echoed key, a structure) is not
# returned at all, instead of being cut or redacted.
_VENDOR_CODE = re.compile(r"^[0-9]{1,9}$")


def _vendor_code(value: Optional[str]) -> Optional[str]:
    """Return a vendor code that is a short number, else None."""
    if value is None or not _VENDOR_CODE.fullmatch(value):
        return None
    return value


IpAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


def fixed_rule_refusal(address: IpAddress) -> Optional[str]:
    """Return why the fixed rule of OD-ADDR refuses an address, or None.

    Loopback, link-local, unspecified and multicast addresses are refused,
    also when an IPv6 address carries such an IPv4 address: mapped
    (::ffff:a.b.c.d), IPv4-compatible (::a.b.c.d), 6to4 (2002::/16) or the
    NAT64 well-known prefix (64:ff9b::/96) (security item S-I1). Nothing
    else is refused here; the allow-list of the adapter does the rest.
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
    # Security item R2-S-F8: the IPv4-translated prefix and both IPv4
    # addresses of a Teredo address.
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
    Every later request of the call goes to the same address. A refusal is
    returned as a failure of class VALIDATION before any connection, and is
    returned again for every later request of the call.
    """

    def __init__(
        self, adapter: "PaloAltoPanosAdapter", settings: Settings, deadline: Deadline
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


def _provider_positions(
    settings: Settings, plan: translate.ProviderPlan
) -> List[_Position]:
    """Return the position rules of a provider block (A.4.7, A.2.14)."""
    traffic = translate.provider_traffic(settings, plan)
    if plan.allow is None:
        return [_Position(plan.deny.name, traffic)]
    return [
        _Position(plan.deny.name, traffic, exempt_above=plan.pass_rule_name),
        _Position(plan.pass_rule_name, ahead_of=plan.deny.name),
    ]


def _resource(kind: str) -> str:
    """Return the REST resource of an object kind."""
    if kind == KIND_ADDRESS:
        return translate.ADDRESS_RESOURCE
    return assumptions.SERVICE_RESOURCE


def _whole_seconds(value: int, name: str) -> int:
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


def _unlisted(call: _Call) -> Optional[bool]:
    """Return `may_include_unlisted`: true whenever a full commit may have run.

    The full commit commits every pending change on the device, not only
    the changes the device listed in its refusal (round 3, S7 and C2 B).
    """
    return True if call.committed_for_others is not None else None


def _with_tail(detail: str, tail: str, secrets: Set[str]) -> str:
    """Redact and cut a detail so that its tail survives the cut (OD-SIZE).

    The tail names what stays staged or was not undone (A.2.8); the head,
    which may hold a long list a device sent, is cut to the room left.
    """
    end = redact_and_cut(tail, secrets, MAX_RETURNED_CHARACTERS)
    room = MAX_RETURNED_CHARACTERS - len(end)
    return redact_and_cut(detail, secrets, room) + end


def _full_commit_withheld(blocked: BlockedCommit) -> Optional[str]:
    """Say why the full commit must not be sent for this list, or None.

    The full commit names in `committed_for_others` the administrators the
    device listed; it is sent only when that list can be read whole: at
    least one change, every line parsed, and no more entries than OD-SIZE
    allows (round 3, S1, S2, S3, C2).
    """
    if not blocked.changes:
        return "the device listed no change"
    if not blocked.complete:
        return "a line of the device's list could not be read"
    if len(blocked.changes) > MAX_LIST_ENTRIES:
        return f"the device listed more than {MAX_LIST_ENTRIES} changes"
    return None


def _outcome(result: RuleResult) -> Dict[str, Any]:
    """Return the fields every kind of result shares with a `RuleResult`."""
    return {
        "request_id": result.request_id,
        "succeeded": result.succeeded,
        "retryable": result.retryable,
        "error_class": result.error_class,
        "error_detail": result.error_detail,
    }


def _key_holder(settings: Settings) -> Tuple[str, str, str]:
    """Return what a held key belongs to: firewall, user and password.

    The password is part of it so that a context with another password for
    the same user never rides on a key that someone else's password obtained.
    """
    return (settings.base_url, settings.username or "", settings.password or "")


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
        # Security item R2-S-F6: a detail that names fields of the context
        # is cut like every other returned text.
        error_detail=redact_and_cut(detail, (), MAX_RETURNED_CHARACTERS),
    )


def _deadline_check(call: _Call) -> Callable[[], None]:
    """Return a check that stops a long computation when the deadline ends.

    Security item R2-S-F1: the position checks on a large rulebase are CPU
    work after the answers arrived; they are bounded by the same deadline.
    """

    def check() -> None:
        """Raise OutOfTime once no time is left."""
        if call.deadline.remaining() <= 0:
            raise translate.OutOfTime()

    return check


_Found = TypeVar("_Found")


def _within_deadline(call: _Call, work: Callable[[], _Found]) -> _Found:
    """Run CPU work under the deadline; TIMEOUT when it runs out.

    The failure is not settled: after a successful commit it becomes
    `in_force_unproven` (the proof did not complete), before one TIMEOUT.
    """
    try:
        return work()
    except translate.OutOfTime:
        detail = "the deadline ran out while the rule order was checked"
        raise _Abort(_Failure(TIMEOUT, True, detail)) from None


def _conflict(detail: str) -> _Abort:
    """Build the end of a call that met different content under a name.

    The read that found the difference completed: the failure is settled.
    """
    return _Abort(_Failure(CONFLICT, False, detail, settled=True))


def _incomplete(detail: str) -> _Abort:
    """Build the end of a call whose rule list could not be completed."""
    return _Abort(_Failure(VENDOR_ERROR, False, detail))

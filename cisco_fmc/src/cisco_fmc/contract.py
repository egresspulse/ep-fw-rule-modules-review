"""Types of the common contract between the Rules Engine and a vendor module.

Everything here mirrors Part A of the statement of work: the connection
context (A.5), the result (A.7), the error classes (A.7), the capability
descriptor (A.4.1) and the plug-in interface (A.4). Nothing in this file is
specific to one firewall vendor and nothing here performs input or output.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Protocol, Tuple

VENDOR_TAG = "cisco_fmc"

# Result states of A.7.
STATE_ENFORCED = "enforced"
STATE_STAGED = "staged"
STATE_ACTIVATING = "activating"
STATE_ABSENT = "absent"
STATE_IN_FORCE_UNPROVEN = "in_force_unproven"
STATE_FAILED = "failed"

# Error classes of A.7.
AUTH_FAILED = "AUTH_FAILED"
PERMISSION_DENIED = "PERMISSION_DENIED"
VALIDATION = "VALIDATION"
CONFLICT = "CONFLICT"
NOT_FOUND = "NOT_FOUND"
LOCKED = "LOCKED"
RATE_LIMITED = "RATE_LIMITED"
QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
TIMEOUT = "TIMEOUT"
UNREACHABLE = "UNREACHABLE"
TLS = "TLS"
ACTIVATION_FAILED = "ACTIVATION_FAILED"
ACTIVATION_BLOCKED = "ACTIVATION_BLOCKED"
# The device refused the activation scoped to the module's administrator
# because of other administrators' uncommitted changes (Part A,
# OD-COMMIT-BLOCKED). The Management Center does not refuse; see ACTIVATION_BLOCKED.
BLOCKED_BY_OTHER_ADMIN = "BLOCKED_BY_OTHER_ADMIN"
VENDOR_ERROR = "VENDOR_ERROR"

# The `retryable` column of the error class table in A.7. VENDOR_ERROR is
# absent on purpose: its answer depends on the HTTP status (5xx is retryable,
# the rest is not), so `is_retryable` decides it.
RETRYABLE_BY_CLASS: Dict[str, bool] = {
    AUTH_FAILED: False,
    PERMISSION_DENIED: False,
    VALIDATION: False,
    CONFLICT: False,
    NOT_FOUND: False,
    LOCKED: True,
    RATE_LIMITED: True,
    QUOTA_EXCEEDED: False,
    TIMEOUT: True,
    UNREACHABLE: True,
    TLS: False,
    ACTIVATION_FAILED: True,
    ACTIVATION_BLOCKED: True,
    BLOCKED_BY_OTHER_ADMIN: True,
}


def is_retryable(error_class: str, http_status: Optional[int]) -> bool:
    """Return the `retryable` value A.7 assigns to an error class.

    VENDOR_ERROR is retryable only when the HTTP status is 5xx; every other
    class has a fixed answer.
    """
    if error_class == VENDOR_ERROR:
        return http_status is not None and http_status >= 500
    return RETRYABLE_BY_CLASS.get(error_class, False)


class ContextError(ValueError):
    """A required field of the connection context is missing.

    This is the one exception A.7 allows: a programming error in the caller.
    Values that are present but not acceptable are returned as `VALIDATION`.
    """


@dataclass(frozen=True)
class Credentials:
    """The credential block of the connection context (A.5).

    The secret fields are excluded from `repr` so that a context that ends up
    in a traceback or a log line by accident does not carry a secret.
    """

    kind: str
    api_key: Optional[str] = field(default=None, repr=False)
    token: Optional[str] = field(default=None, repr=False)
    username: Optional[str] = None
    password: Optional[str] = field(default=None, repr=False)


@dataclass(frozen=True)
class Placement:
    """Where a new rule is placed in the rulebase (A.5)."""

    mode: str = "top"
    anchor: Optional[str] = None
    container: Optional[str] = None


# The keys A.5 names, at each level of the context object.
CONTEXT_KEYS = frozenset(
    {
        "vendor",
        "mgmt_url",
        "credentials",
        "ca_pem",
        "managed_prefix",
        "request_id",
        "placement",
        "vendor_options",
    }
)
CREDENTIAL_KEYS = frozenset({"kind", "api_key", "token", "username", "password"})
PLACEMENT_KEYS = frozenset({"mode", "anchor", "container"})


@dataclass(frozen=True)
class Context:
    """The connection context of A.5.

    `request_id` serves the methods that take no payload (A.5); when neither
    the payload nor the context carries one, the module generates one.

    `unknown_fields` lists, by name only, every key of the JSON object that
    A.5 does not name, `deadline_seconds` included: the deadline is set when
    the adapter is built (OD-DEADLINE). The adapter returns `VALIDATION` for
    a context that carries any of them.

    `type_faults` names the fields that are present with the wrong JSON type
    (conformance C13): A.7 allows an exception only for a missing field, so
    the adapter returns these as `VALIDATION` too.
    """

    vendor: str
    mgmt_url: str
    credentials: Credentials
    ca_pem: str = field(repr=False)
    managed_prefix: str = "EP-"
    placement: Placement = field(default_factory=Placement)
    vendor_options: Dict[str, Any] = field(default_factory=dict)
    request_id: Optional[str] = None
    unknown_fields: Tuple[str, ...] = ()
    type_faults: Tuple[str, ...] = ()

    @staticmethod
    def from_mapping(data: Mapping[str, Any]) -> "Context":
        """Build a context from the JSON object of A.5.

        Raises:
            ContextError: a required field is missing (A.7). A field that is
                present with the wrong JSON type is recorded in
                `type_faults`, and unacceptable values are not judged here;
                the adapter returns both as `VALIDATION`.
        """
        if not isinstance(data, Mapping):
            raise ContextError("the connection context must be an object")
        for key in ("vendor", "mgmt_url", "credentials", "ca_pem"):
            if key not in data:
                raise ContextError(f"the connection context lacks '{key}'")
        faults: List[str] = []
        raw_credentials = data["credentials"]
        if not isinstance(raw_credentials, Mapping):
            faults.append("credentials")
            raw_credentials = {"kind": ""}
        elif "kind" not in raw_credentials:
            raise ContextError("the connection context lacks 'credentials.kind'")
        raw_placement = data.get("placement", {})
        if not isinstance(raw_placement, Mapping):
            faults.append("placement")
            raw_placement = {}
        raw_options = data.get("vendor_options", {})
        if not isinstance(raw_options, Mapping):
            faults.append("vendor_options")
            raw_options = {}
        unknown = _unknown(data, CONTEXT_KEYS, "")
        unknown += _unknown(raw_credentials, CREDENTIAL_KEYS, "credentials.")
        unknown += _unknown(raw_placement, PLACEMENT_KEYS, "placement.")
        return Context(
            vendor=data["vendor"],
            mgmt_url=data["mgmt_url"],
            credentials=Credentials(
                kind=raw_credentials["kind"],
                api_key=raw_credentials.get("api_key"),
                token=raw_credentials.get("token"),
                username=raw_credentials.get("username"),
                password=raw_credentials.get("password"),
            ),
            ca_pem=data["ca_pem"],
            managed_prefix=data.get("managed_prefix", "EP-"),
            placement=Placement(
                mode=raw_placement.get("mode", "top"),
                anchor=raw_placement.get("anchor"),
                container=raw_placement.get("container"),
            ),
            vendor_options=dict(raw_options),
            request_id=data.get("request_id"),
            unknown_fields=unknown,
            type_faults=tuple(faults),
        )


def _unknown(
    data: Mapping[str, Any], known: FrozenSet[str], where: str
) -> Tuple[str, ...]:
    """Return the names of the keys of `data` that `known` does not hold."""
    return tuple(sorted(f"{where}{key}" for key in data if key not in known))


@dataclass(frozen=True)
class VendorResponse:
    """The last vendor answer behind a result (A.7), already redacted."""

    http_status: Optional[int] = None
    vendor_code: Optional[str] = None
    excerpt: str = ""


@dataclass(frozen=True)
class ObservedRule:
    """The `observed` field of A.7: a rule as read from the firewall.

    `{"source": [...], "destination": [...], "service": [...], "action":
    "...", "enabled": true}`. On the Management Center a rule holds object
    references, so the lists are the object names and are not resolved to
    addresses.
    """

    source: List[str]
    destination: List[str]
    service: List[str]
    action: str
    enabled: bool


@dataclass(frozen=True)
class RuleResult:
    """The result of A.7, its fields in the order A.7 shows them.

    `retry_after_seconds` is set only when the fate of a commit request is
    unknown (OD-COMMIT-UNKNOWN); `observed` is set whenever a rule was read.
    `committed_for_others` is set only when a deployment that carries other
    users' pending changes may have run under blocked_commit_policy
    "full_commit_with_consent": the users the deployable-devices answer named.
    A deployment deploys every pending change of a device, also changes no
    answer named, so `may_include_unlisted` is true whenever
    `committed_for_others` is set, and null otherwise (Part A, OD-COMMIT-
    BLOCKED).
    """

    request_id: str
    succeeded: bool
    state: str
    rule_id: Optional[str] = None
    rule_name: Optional[str] = None
    already_present: bool = False
    retryable: bool = False
    error_class: Optional[str] = None
    error_detail: Optional[str] = None
    activation_id: Optional[str] = None
    created_objects: List[str] = field(default_factory=list)
    observed: Optional[ObservedRule] = None
    retry_after_seconds: Optional[int] = None
    vendor_response: VendorResponse = field(default_factory=VendorResponse)
    committed_for_others: Optional[List[str]] = None
    may_include_unlisted: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        """Return the JSON object of A.7."""
        return asdict(self)


@dataclass(frozen=True)
class AuthResult:
    """The result of `authenticate` and `refresh_session` (A.4.11).

    `verified` is true only when the firewall accepted the credential in
    this call. With an API key the module has nothing to obtain, sends no
    request and says `verified: false` (section 1.2).
    """

    request_id: str
    succeeded: bool
    retryable: bool = False
    error_class: Optional[str] = None
    error_detail: Optional[str] = None
    verified: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Return the result as a JSON object."""
        return asdict(self)


@dataclass(frozen=True)
class HealthResult:
    """The result of `health_check` (A.4.11)."""

    request_id: str
    succeeded: bool
    retryable: bool = False
    error_class: Optional[str] = None
    error_detail: Optional[str] = None
    model: Optional[str] = None
    serial: Optional[str] = None
    software_version: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Return the result as a JSON object."""
        return asdict(self)


@dataclass(frozen=True)
class ManagedRule:
    """One rule with the managed prefix, as listed by A.4.8."""

    rule_id: str
    name: str
    source: List[str]
    destination: List[str]
    action: str
    enabled: bool


@dataclass(frozen=True)
class ListResult:
    """The result of `list_managed_rules` (A.4.11, OD-LIST-FAULT).

    `rules` holds every managed rule when `succeeded` is true and is empty
    otherwise; a fault is never raised and never a short list.
    """

    request_id: str
    succeeded: bool
    retryable: bool = False
    error_class: Optional[str] = None
    error_detail: Optional[str] = None
    vendor_response: VendorResponse = field(default_factory=VendorResponse)
    rules: List[ManagedRule] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Return the result as a JSON object."""
        return asdict(self)


@dataclass(frozen=True)
class Capabilities:
    """The static descriptor of A.4.1, field by field as A.4.11 names it."""

    vendor: str
    supported_versions: List[str]
    destination_kinds: List[str]
    max_rule_name_length: int
    max_object_name_length: int
    max_comment_length: int
    allowed_name_characters: str
    activation_model: str
    activation_scoped_to_own_changes: bool
    # The one field this vendor part adds (section 2.5): how many addresses
    # a device keeps for one FQDN object (V2.6).
    fqdn_max_resolved_addresses: int


class FirewallAdapter(Protocol):
    """The plug-in interface of A.4. Method names are normative."""

    def capabilities(self) -> Capabilities:
        """Describe the module without a network call (A.4.1)."""
        ...

    def authenticate(self, ctx: Context) -> AuthResult:
        """Obtain the vendor session or token (A.4.2)."""
        ...

    def refresh_session(self, ctx: Context) -> AuthResult:
        """Renew the vendor session or token (A.4.2)."""
        ...

    def health_check(self, ctx: Context) -> HealthResult:
        """Prove reachability, TLS, sign-in and privilege, read-only (A.4.3)."""
        ...

    def apply_block_rule(
        self, ctx: Context, rule_payload: Dict[str, Any]
    ) -> RuleResult:
        """Create one deny rule from the payload of A.6 (A.4.4)."""
        ...

    def remove_block_rule(self, ctx: Context, rule_id: str) -> RuleResult:
        """Delete one rule and the objects only it used (A.4.5)."""
        ...

    def verify_status(self, ctx: Context, rule_payload: Dict[str, Any]) -> RuleResult:
        """Report the state of one rule against its payload (A.4.6)."""
        ...

    def list_managed_rules(self, ctx: Context) -> ListResult:
        """List every rule with the managed prefix (A.4.8, OD-LIST-FAULT)."""
        ...

    def apply_provider_block(
        self, ctx: Context, block_payload: Dict[str, Any]
    ) -> RuleResult:
        """Block one destination for all but the exempt sources (A.4.7)."""
        ...

    def remove_provider_block(
        self, ctx: Context, rule_name: str, pass_rule_name: str
    ) -> RuleResult:
        """Remove a provider block by its two rule names (A.4.7)."""
        ...

    def activate(self, ctx: Context) -> RuleResult:
        """Run the activation step once for everything staged (A.4.9)."""
        ...

    def close(self, ctx: Context) -> None:
        """End the vendor session; safe to call twice (A.4.10)."""
        ...

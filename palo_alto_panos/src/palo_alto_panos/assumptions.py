"""Every vendor fact this module rests on that is not settled by the vendor.

Each block below carries a verification item of the statement of work
(section 1.6, V1.1 to V1.21) or UNNUMBERED when the statement of work names
none, and one of three marks:

* VERIFIED: seen on the lab firewall (VM-Series, PAN-OS 11.1.15) on
  2026-10-09, as recorded in `device-facts/palo-alto-lab-2026-10-09/` and the
  fact sheet version 2. Verified on 11.1.15 only; 11.2 and 12.1 are open.
* CONTRADICTED: the pilot assumed something the device showed to be wrong;
  the block says what replaced it.
* NOT VERIFIED (assumed): a best guess with its source. The acceptance suite
  (`tests/acceptance/`) records what the device answers.

No other file of the module may hard-code one of these values. A lab answer
is therefore a change to this file and to the recorded exchanges, and to
nothing else. `docs/verification-report.md` lists the same items.

Values that the vendor's documentation shows (the request envelope, the
`fqdn` key, the member lists of a rule, the partial commit command, the
`@count` and `@total-count` of a list) are not assumptions and live next to
the code that uses them.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

# ---------------------------------------------------------------------------
# V1.1  The REST version segment each supported PAN-OS release accepts.
# ---------------------------------------------------------------------------
# VERIFIED for PAN-OS 11.1 (11.1.15, 2026-10-09): `/restapi/v11.1/` answers.
# NOT VERIFIED for 11.2 and 12.1. The module never guesses the segment:
# `vendor_options.rest_version` is required, and this pattern only refuses a
# value that could not be a version segment.
REST_VERSION_PATTERN = r"^v[0-9]{1,2}\.[0-9]{1,2}$"

# ---------------------------------------------------------------------------
# V1.2  The JSON keys and values of a drop rule.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): a security rule takes the keys below, with the
# action value "drop" for a silent discard. Source: the vendor's only rule
# example shows "action": "allow"; "log-setting" appears in the vendor's
# Panorama pre-rule example; "drop", "log-end" and "description" appear in no
# vendor example and are taken from the statement of work, section 1.4. The
# lab rule `lab-allow-outbound` shows "action" and "log-end" in the XML of the
# running configuration (lab-config.sanitized.xml), not in a REST body.
RULE_ACTION_KEY = "action"
RULE_ACTION_DROP = "drop"
RULE_ACTION_ALLOW = "allow"
RULE_LOG_END_KEY = "log-end"
RULE_LOG_END_ON = "yes"
RULE_DESCRIPTION_KEY = "description"
RULE_LOG_SETTING_KEY = "log-setting"

# ---------------------------------------------------------------------------
# V1.3  The REST resource and body of a service object.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): the resource is "Objects/Services" and the body
# nests the port under the protocol name, with the port as a string. The REST
# role item `objects/services` exists (VERIFIED, V1.8); the resource path and
# body do not appear in any vendor page read for this module.
SERVICE_RESOURCE = "Objects/Services"
SERVICE_PROTOCOL_KEY = "protocol"
SERVICE_PORT_KEY = "port"
# Assumed: a service entry that also restricts the source port carries this
# key. An existing object that holds it does not equal the object of a payload.
SERVICE_SOURCE_PORT_KEY = "source-port"


def service_fields(protocol: str, port: int) -> Dict[str, object]:
    """Return the vendor fields of a service object (V1.3, assumed shape)."""
    return {SERVICE_PROTOCOL_KEY: {protocol: {SERVICE_PORT_KEY: str(port)}}}


# ---------------------------------------------------------------------------
# V1.4  The call that reads a rule from the running configuration.
# ---------------------------------------------------------------------------
# VERIFIED on PAN-OS 11.1.15, 2026-10-09 (fact sheet v2, item 11; device
# facts, result-narrow.txt): the operational command "show config running"
# with an xpath returns one rule of the running configuration under the
# narrow role (XML API `commit` and `op` only). The xpath has no leading
# "/config/" and names the device "localhost.localdomain" (VERIFIED).
# CONTRADICTED on the same device: the pilot's request "type=config,
# action=show" with "/config/..." is refused under the narrow role with HTTP
# 403 "API Error: Type [config] not authorized for user role." The module
# never sends a request of type "config" (decision D1).
RUNNING_DEVICE_NAME = "localhost.localdomain"
OP_RUNNING_READ = (
    "<show><config><running><xpath>{xpath}</xpath></running></config></show>"
)


def rules_node_xpath(vsys: str) -> str:
    """Return RULES of section 1.3: the security rulebase node of a vsys.

    The caller has already confirmed that `vsys` holds only characters that
    need no quoting inside an xpath literal or an XML command.
    """
    return (
        f"devices/entry[@name='{RUNNING_DEVICE_NAME}']/vsys/entry[@name='{vsys}']"
        "/rulebase/security/rules"
    )


def running_rule_query(vsys: str, rule_name: str) -> Tuple[Tuple[str, str], ...]:
    """Return the query that reads one rule as it is in force (V1.4).

    The caller has already confirmed that both names hold only characters
    that need no quoting inside an xpath literal or an XML command.
    """
    xpath = f"{rules_node_xpath(vsys)}/entry[@name='{rule_name}']"
    return (("type", "op"), ("cmd", OP_RUNNING_READ.format(xpath=xpath)))


def rules_node_query(vsys: str) -> Tuple[Tuple[str, str], ...]:
    """Return the query that reads the rulebase node in force (V1.4, V1.16)."""
    return (
        ("type", "op"),
        ("cmd", OP_RUNNING_READ.format(xpath=rules_node_xpath(vsys))),
    )


def object_node_xpath(vsys: str, kind: str, name: str) -> str:
    """Return the xpath of one address or service object of a vsys.

    NOT VERIFIED (assumed, conformance C1): the same operational read of 1.3
    returns an object in force when the xpath names
    `.../vsys/entry[@name='<vsys>']/address/entry[@name='<name>']` (or
    `service`), answering with the object's `entry` element, whose children
    carry the names of the REST object body (`ip-netmask`, `fqdn`,
    `protocol/tcp/port`). Source: the lab export shows objects under these
    nodes (lab-config.sanitized.xml); no object read was measured. The
    caller has already confirmed that the names need no quoting.
    """
    vsys_node = rules_node_xpath(vsys)[: -len("/rulebase/security/rules")]
    return f"{vsys_node}/{kind}/entry[@name='{name}']"


def running_object_query(
    vsys: str, kind: str, name: str
) -> Tuple[Tuple[str, str], ...]:
    """Return the query that reads one object as it is in force (C1)."""
    xpath = object_node_xpath(vsys, kind, name)
    return (("type", "op"), ("cmd", OP_RUNNING_READ.format(xpath=xpath)))


# NOT VERIFIED: where the fields of an XML API request travel. The module
# sends `type`, `action` and `cmd` in the query string of a POST to /api/,
# with the key in the header X-PAN-KEY (VERIFIED: the key header). The fact
# sheet v2 states that in the lab the fields were sent in the form body; the
# lab files do not record the request form (section 1.3). Setting this to
# False sends them in the form body instead; the acceptance suite records
# which form the device takes.
XML_API_FIELDS_IN_QUERY = True

# NOT VERIFIED (assumed): a rule as the operational read returns it is an
# `entry` element whose children carry the same names as the keys of the REST
# rule body, each list with `member` elements. Source: the lab configuration
# export shows this shape (lab-config.sanitized.xml); the answer of the
# operational read itself was recorded by size only (496 bytes).
RUNNING_ENTRY_TAG = "entry"
RUNNING_MEMBER_TAG = "member"

# VERIFIED on PAN-OS 11.1.15, 2026-10-09: a rule that does not exist and a
# path that is wrong both answer HTTP 200, status "error", the text "No such
# node" and no code (72 bytes).
# CONTRADICTED: the pilot read the codes 7 and 13 ("Object not present",
# "Object not found") and the text "No such node" as absence. The device
# sends no code, and the text answers a wrong path too, so the module never
# reads it as absence: it only sends the module to the read of the rulebase
# node (section 1.3, V1.16).
NO_SUCH_NODE_TEXT = "no such node"

# ---------------------------------------------------------------------------
# V1.5  The answers when another administrator holds a lock.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): a write or a commit refused because of a config
# lock or a commit lock carries one of these fragments in its message.
# Source: one vendor knowledge base article quotes the web interface error
# "Other administrators are holding device-wide commit locks."; it does not
# say the API returns that text. The other fragments are guesses. Matching is
# case-insensitive. REST code 10 is LOCKED by the table of section 1.5.
LOCK_TEXT_MARKERS = (
    "commit lock",
    "commit-lock",
    "config lock",
    "config-lock",
    "configuration is locked",
    "is locked by",
)

# ---------------------------------------------------------------------------
# V1.6  The job status fields and values of a finished commit.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): a finished job has status "FIN" and result "OK" or
# "FAIL". Source: the vendor's only job example is a running job (status
# "ACT", result "PEND"). No commit was sent in the lab.
JOB_STATUS_FINISHED = ("FIN",)
JOB_RESULT_OK = ("OK",)
JOB_RESULT_FAILED = ("FAIL",)

# ---------------------------------------------------------------------------
# V1.7  The HTTP status that accompanies each REST error code.
# ---------------------------------------------------------------------------
# The module classifies on the error code in the body and needs no table of
# statuses. Three status values are used only when an answer carries no code.
# NOT VERIFIED (assumed): a request refused for rate uses 429; the vendor
# documents no rate limit and no such answer.
HTTP_STATUS_RATE_LIMITED = 429
# NOT VERIFIED (assumed): an answer of HTTP 401 without a body code is a key
# the firewall no longer accepts, worth one renewal (A.4.2).
HTTP_STATUS_STALE_KEY = 401
# VERIFIED in part on PAN-OS 11.1.15, 2026-10-09: a REST request for a
# resource the role disables (NAT rules, zones, tags) was answered with HTTP
# 403 (fact sheet v2, item 5); its body was not recorded. Without a body
# code, 403 is taken as a missing privilege.
HTTP_STATUS_FORBIDDEN = 403
# NOT VERIFIED (assumed): a REST read by name of something that does not
# exist is answered with the REST error code 5 (NOT_FOUND, read as "none");
# the vendor's error table names code 5 "Not found". V1.16 asks the lab.

# ---------------------------------------------------------------------------
# V1.8  The item names of the Admin Role profile.
# ---------------------------------------------------------------------------
# VERIFIED on PAN-OS 11.1.15, 2026-10-09: the REST API items the module needs
# are `objects/addresses`, `objects/services` and `policies/security-rules`
# (each enable, read-only or disable); the XML API items it needs are
# `commit` and `op`. The item `config` is not needed (decision D1). Not used
# by the code; held here so that docs/admin-role.md and a lab change touch
# one place.
ADMIN_ROLE_REST_ITEMS = (
    "objects/addresses",
    "objects/services",
    "policies/security-rules",
)
ADMIN_ROLE_XML_ITEMS = ("commit", "op")

# ---------------------------------------------------------------------------
# V1.9  Whether a drop rule ends a connection that is already established.
# ---------------------------------------------------------------------------
# NOT VERIFIED. Not used by the code: A.4.11 gives `capabilities()` no field
# for it. None means "not confirmed"; the lab records the answer.
DROP_ENDS_ESTABLISHED_SESSIONS: Optional[bool] = None

# ---------------------------------------------------------------------------
# V1.10  The characters PAN-OS accepts in a rule name and an object name.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): exactly the documented set (letters, digits,
# spaces, hyphens and underscores), at most 63 characters; a dot is refused
# until a lab shows it is accepted (section 1.4). Source: the vendor's web
# interface help for address objects and security rules, which also gives
# the limit of a rule description.
NAME_MAX_LENGTH = 63
NAME_PATTERN = r"^[A-Za-z0-9 _-]+$"
NAME_ALLOWED_CHARACTERS = "letters, digits, spaces, hyphens, underscores"
RULE_DESCRIPTION_MAX_LENGTH = 1024

# ---------------------------------------------------------------------------
# V1.11  The request that returns model, serial number and software version.
# ---------------------------------------------------------------------------
# VERIFIED in part on PAN-OS 11.1.15, 2026-10-09: the operational command
# below answers status "success" under the narrow role (2274 bytes).
# NOT VERIFIED (assumed): the answer holds a `system` element with these
# three child elements; their names were not recorded.
SYSTEM_INFO_CMD = "<show><system><info></info></system></show>"
SYSTEM_INFO_PATH = "./result/system"
SYSTEM_INFO_MODEL = "model"
SYSTEM_INFO_SERIAL = "serial"
SYSTEM_INFO_VERSION = "sw-version"

# ---------------------------------------------------------------------------
# V1.12  The XML API answer to an invalid, an expired and a revoked key.
# ---------------------------------------------------------------------------
# Not recorded on any device. The role refusal ("not authorized for user
# role", HTTP 403, plain text) is VERIFIED and lives in classify.py.
# NOT VERIFIED (assumed), as the candidate for the second text of section
# 1.5: an XML answer of HTTP 403 whose text holds this fragment is a key the
# firewall does not accept (AUTH_FAILED, renewed once with a user and
# password). Source: the vendor's error table describes 403 as "including
# invalid key or insufficient admin access rights" and gives no text; the
# fragment is a guess to be replaced by the text the lab records. Any other
# XML 403 is VENDOR_ERROR. Whether a dead key gets REST code 16 or 7 is open.
INVALID_KEY_MARKERS = ("invalid credential",)

# ---------------------------------------------------------------------------
# V1.13  The answer when a rule names a zone or a log profile that does not
#        exist.
# ---------------------------------------------------------------------------
# NOT VERIFIED. The module does not guess (section 1.5): until the lab
# answers it follows the table, so the vendor's published answer for a rule
# that names something missing (REST code 3, cause 12) is VALIDATION. No
# value of the module depends on it; the acceptance suite records the class.

# ---------------------------------------------------------------------------
# V1.14  The paging of a REST list, and the largest list one answer returns.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): one answer of the documented list call holds the
# whole list, and its `@total-count` states how many entries exist. The
# module sends no paging parameter (none is documented); a list whose entries
# do not number exactly `@total-count` is a partial list and an error
# (section 1.2). If the lab shows that a long list is paged, the paging is
# added here and in `adapter._list_rules`. The ceiling of 10,000 entries
# (OD-SIZE) applies.
LIST_IS_ONE_ANSWER = True

# ---------------------------------------------------------------------------
# V1.15  The keys of a disabled rule, a negated source and destination, and a
#        schedule.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed), in the REST body and in the XML of the running
# configuration alike: a rule that is switched off carries "disabled": "yes";
# a rule that matches everything except its listed sources (destinations)
# carries "negate-source" ("negate-destination"): "yes"; a rule limited in
# time names a schedule object under "schedule". Absent, or "no", means not
# disabled, not negated, no schedule. Source: none of the vendor's examples
# shows these keys; the names follow the vendor's configuration schema as
# the web interface labels it.
RULE_DISABLED_KEY = "disabled"
RULE_DISABLED_ON = "yes"
RULE_NEGATE_SOURCE_KEY = "negate-source"
RULE_NEGATE_DESTINATION_KEY = "negate-destination"
RULE_NEGATE_ON = "yes"
RULE_SCHEDULE_KEY = "schedule"
# NOT VERIFIED (assumed), conformance C5: a rule limited to traffic within
# one zone or between zones carries "rule-type" ("intrazone", "interzone");
# absent means "universal", the type the module writes. A rule that answers
# a dropped packet with ICMP "unreachable" carries "icmp-unreachable": "yes";
# absent means no. Both change what a rule blocks and are compared.
RULE_TYPE_KEY = "rule-type"
RULE_TYPE_UNIVERSAL = "universal"
RULE_ICMP_UNREACHABLE_KEY = "icmp-unreachable"
RULE_ICMP_UNREACHABLE_ON = "yes"
# NOT VERIFIED (assumed): these member lists, when a rule does not carry
# them, mean "any". Source: the lab's rule `lab-allow-outbound` in the
# exported configuration has no `source-user`, `category`, `source-hip` or
# `destination-hip`, and the web interface shows "any" for each.
RULE_FIELDS_ANY_WHEN_ABSENT = (
    "source-user",
    "category",
    "source-hip",
    "destination-hip",
)

# ---------------------------------------------------------------------------
# V1.16  The read of the rulebase node, a read by name that finds nothing,
#        and an empty rulebase.
# ---------------------------------------------------------------------------
# Stated in the lab notes, not among the measured requests: the read of the
# rulebase node succeeds and lists the rule names.
# NOT VERIFIED (assumed): its answer holds a `rules` element under `result`
# whose `entry` children are the rules in force, in rulebase order (the order
# of evaluation; see docs/sow-findings.md for why the module takes the order
# from here). An answer of success without a `rules` element proves nothing
# and is VENDOR_ERROR. What the node answers when the rulebase holds no rule,
# and whether "No such node" on it means a missing virtual system or an empty
# rulebase, is open: the module reads "No such node" on the node as a fault,
# never as absence.
RULES_NODE_PATH = "./result/rules"

# ---------------------------------------------------------------------------
# V1.17  The answer to a move that changes nothing.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): moving a rule to the place it already occupies may
# be refused with this module-level code. Source: the vendor's error table
# gives code 14 "Operation not possible" with the example of moving a rule up
# when it is already at the top. The module then reads the rule order and
# accepts the refusal only when the rule is where it belongs.
MOVE_NOOP_CAUSE_CODES = (14,)

# ---------------------------------------------------------------------------
# V1.18  The operational command that lists the jobs, and its fields.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): "show jobs all" holds one `job` element per job
# with the fields of a single job (`id`, `user`, `type`, `status`,
# `result`), and the type of a commit job is one of these. Source: the
# vendor's single-job example shows the type "Commit"; the list request
# appears in no vendor page read. Used only to tell `activating` from
# `staged` (section 1.2, `verify_status`).
JOBS_ALL_CMD = "<show><jobs><all></all></jobs></show>"
JOB_TYPES_COMMIT = ("Commit",)

# ---------------------------------------------------------------------------
# V1.19  How the order of the rules is read.
# ---------------------------------------------------------------------------
# VERIFIED on PAN-OS 11.1.15, 2026-10-09: "show running security-policy"
# answers status "success" under the narrow role; the lab rulebase held one
# rule, so how its answer gives the order was not observed. The module does
# not send it. For the rules in force it takes the order of the `entry`
# children of the rulebase node (V1.16), which the module reads anyway for
# the proof of absence and the health check (docs/sow-findings.md).
# NOT VERIFIED (assumed): the REST list of security rules returns the
# candidate rules in rulebase order; the module reads the order of a staged
# rule from it.
REST_LIST_IN_RULEBASE_ORDER = True

# ---------------------------------------------------------------------------
# V1.20  TLS 1.3 on the management interface of each supported release.
# ---------------------------------------------------------------------------
# VERIFIED on PAN-OS 11.1.15, 2026-10-09: with TLS 1.3 as minimum and maximum
# of the SSL/TLS service profile the management interface answered a client
# that demanded TLS 1.3. NOT VERIFIED for 11.2 and 12.1, nor what a firewall
# without a profile negotiates. The module speaks TLS 1.3 only (OD-TLS, in
# transport.py); a firewall that cannot is error class TLS.

# ---------------------------------------------------------------------------
# V1.21  Which administrator owns the API key in use.
# ---------------------------------------------------------------------------
# VERIFIED on the lab firewall (PAN-OS 11.1.15, 2026-10-11) for the read
# half. OD-COMMIT-ADMIN: before its first commit in a process the module
# proves by a read that the API key belongs to `commit_admin`, and fails
# closed (no commit, VALIDATION naming V1.21) when the read does not prove
# it. The read is the operational command that lists the administrators
# with a session. MEASURED answer under an API key: one `entry` per
# session, each with `admin` (the account), `from` (the address), `type`
# (an API-key session reads "XML API"; a browser session "Web"),
# `session-start`, `idle-for`, `session-expiry`; the entry of the session
# that made the request carries an empty `self` child, and no other entry
# does. The proof therefore holds when the entry marked `self` names
# `commit_admin` and its type is the API-key session type; that proves
# ownership directly, whoever else is signed in (security item S-N2). When
# no entry is marked `self` (an older release might not mark it), the
# weaker rule applies: the answer lists `commit_admin` and every session
# it lists for that name is an API-key session. A user and password needs
# no such read: the key the module obtained with them is that user's key.
# Whether PAN-OS runs a partial commit that names another administrator
# than the one signed in is the other half of V1.21 (the acceptance suite
# settles it). The role must keep the web item
# commit/commit-for-other-admins disabled (the lab role has it disabled,
# lab-config.sanitized.xml), so the key cannot commit another person's
# changes even if the proof were wrong.
ADMIN_PROOF_CMD = "<show><admins></admins></show>"
ADMIN_PROOF_SESSION_TYPE_TAG = "type"
ADMIN_PROOF_API_SESSION = "xml api"
ADMIN_PROOF_SELF_TAG = "self"


def admin_proof_query() -> Tuple[Tuple[str, str], ...]:
    """Return the query of the V1.21 candidate read (assumed)."""
    return (("type", "op"), ("cmd", ADMIN_PROOF_CMD))


def admin_proof_holds(root: Any, admin: str) -> bool:
    """Tell whether an answer of the read proves the key's owner.

    `root` is the parsed `response` element. Entries sit under
    `result/admins`, each with an `admin` child holding the account name and
    a `type` child holding the session type (measured, see above). When an
    entry is marked `self`, the proof holds exactly when that entry names
    `admin` and is an API-key session. Without a `self` mark the proof holds
    when at least one entry names `admin` and every entry that names it is an
    API-key session (security item S-N2); a missing type fails it.
    """
    entries = root.findall("./result/admins/entry")
    own = [entry for entry in entries if entry.find(ADMIN_PROOF_SELF_TAG) is not None]
    if own:
        entry = own[0]
        name = (entry.findtext("admin") or "").strip()
        kind = (entry.findtext(ADMIN_PROOF_SESSION_TYPE_TAG) or "").strip().lower()
        return len(own) == 1 and name == admin and kind == ADMIN_PROOF_API_SESSION
    sessions = []
    for entry in entries:
        name = entry.findtext("admin")
        if name is not None and name.strip() == admin:
            kind = entry.findtext(ADMIN_PROOF_SESSION_TYPE_TAG)
            sessions.append((kind or "").strip().lower())
    return bool(sessions) and all(kind == ADMIN_PROOF_API_SESSION for kind in sessions)


# ---------------------------------------------------------------------------
# UNNUMBERED  Facts the statement of work lists no verification item for.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): the "ip-netmask" key is accepted on create as it is
# returned on read. Source: the vendor shows the key in a read answer only;
# the lab export shows it in the XML of an address object.
ADDRESS_IP_NETMASK_KEY = "ip-netmask"

# NOT VERIFIED (assumed): the predefined service objects of PAN-OS that the
# position check resolves (protocol and destination ports). Source: the
# vendor's web interface help lists "service-http" (TCP 80 and 8080) and
# "service-https" (TCP 443) as predefined. Any other service name counts as a
# possible match (section 1.2).
PREDEFINED_SERVICES: Dict[str, Tuple[str, Tuple[int, ...]]] = {
    "service-http": ("tcp", (80, 8080)),
    "service-https": ("tcp", (443,)),
}

# NOT VERIFIED (assumed): the number of addresses one FQDN object resolves
# to. Source: a vendor knowledge base article written for PAN-OS 7.1 and
# higher; not re-confirmed for the supported releases.
FQDN_MAX_RESOLVED_ADDRESSES = 32

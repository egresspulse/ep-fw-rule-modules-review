# Integration notes for the Client's platform

These notes are the whole contract between the module and the platform that calls it: how to build the adapter, what every result field and state means, what the platform must do for each, the retry record it must keep for a commit of unknown fate (OD-COMMIT-UNKNOWN), and the notification hooks it implements. They follow the statement of work version 2 (Part A and Part 1, with the 16 decisions marked DECIDED) and the module as it is in this branch. Where the module goes beyond the text, the note says so and `docs/sow-findings.md` gives the reason.

## 1. What the module guarantees and what it leaves to the platform

The module guarantees:

- **Stateless between calls.** It keeps no record of any call. The only things an adapter object holds in memory are: API keys it obtained with a user and password (A.2.10), and the fact that it has proved, for one firewall, one API key and one `commit_admin`, that the key belongs to that administrator (V1.21, OD-COMMIT-ADMIN). Both are lost when the object is dropped or the process ends; both are rebuilt by the next call.
- **No thread, no timer, no disk, no network but the firewall.** It starts no thread, schedules nothing, writes no file, sends no notification, and connects only to the address it resolved for the host of `mgmt_url` (OD-ADDR).
- **Bounded calls, with one exception.** Every method returns within the adapter's `deadline_seconds` (OD-DEADLINE), counting connection, TLS handshake, every read, every wait and every undo step. **Exception: name resolution.** When `mgmt_url` names a host and no `resolver` is passed, the lookup runs in `getaddrinfo`, which takes no timeout; the module only checks the deadline before and after it, so a slow resolver can hold a call past the deadline (by the system resolver's own timeout, on Linux with glibc 5 seconds per try by default). Give `mgmt_url` an IP literal, or pass a `resolver` with its own timeout, to keep the bound exact. This is a documented deviation from OD-DEADLINE, for the Client to decide (`docs/sow-findings.md`, B5).
- **No exception for a vendor fault.** Every method returns a result object. The only exception is `ContextError` from `Context.from_mapping` when a required context field is missing (A.7).
- **One request at a time, one call at a time.** An adapter object is not safe for concurrent calls. Use one adapter object per worker, or serialise calls per firewall.
- **Firewalls Panorama does not manage.** The target must not receive security rules pushed from Panorama: the module reads the firewall's own rulebase only, so an allow pre-rule pushed from Panorama above the block is not seen and the block may read as `enforced` while that pre-rule passes the traffic (conformance C7).
- **Scope of writes.** Every name it creates, changes or deletes begins with `managed_prefix`. It never takes, breaks or reads a person's lock. It commits only its own administrator's changes (a partial commit naming `commit_admin`), with one exception: the full commit of section 9, sent only under `blocked_commit_policy: full_commit_with_consent` with `blocked_commit_consent: true`. It has no code that builds a forced commit.

The platform must:

- store every result it needs later (the module forgets it);
- keep the rule payload of every block, because `verify_status` takes the payload (OD-VERIFY-INPUT);
- schedule the settlement of uncertain results (section 5) and send notifications (section 6);
- serialise calls per firewall if it runs several workers, because a commit of the module's administrator commits everything that administrator has staged.

## 2. Building the adapter

```python
from palo_alto_panos import PaloAltoPanosAdapter

adapter = PaloAltoPanosAdapter(
    deadline_seconds=30.0,
    undo_share=0.2,
    retry_after_seconds=900,
    remove_commit_attempts=3,
    remove_commit_first_delay=2.0,
    remove_commit_factor=2.0,
    address_allow_list=("10.20.0.0/16",),
)
```

| Argument | Default | Meaning |
|---|---|---|
| `wire_factory` | the module's `UrllibWire` | Builds the transport from `(ca_pem, address)`. Tests pass a fake; the platform leaves it out. |
| `deadline_seconds` | `30.0` | Hard bound on every call (OD-DEADLINE). No context can change it; a context that carries `deadline_seconds` is `VALIDATION`. A commit on a busy firewall can take longer than 30 seconds: the call then ends `activating` (section 4) and the platform settles it. |
| `undo_share` | `0.2` | Share of the deadline every writing call keeps for its undo steps (OD-UNDO-BUDGET). The forward steps stop when only this share is left. |
| `retry_after_seconds` | `900` | Returned as `retry_after_seconds` when the fate of a commit is unknown (OD-COMMIT-UNKNOWN); the platform settles the result after that many seconds. |
| `remove_commit_attempts` | `3` | How often a removal repeats a commit refused by a lock or a failed job (OD-REMOVE-UNDO). |
| `remove_commit_first_delay` | `2.0` | First wait in seconds between those attempts. |
| `remove_commit_factor` | `2.0` | Each further wait is the last one times this factor. All waits stay inside the deadline. |
| `address_allow_list` | `()` | Networks (CIDR text) the address of `mgmt_url` must fall in. Empty allows every address the fixed rule allows; the fixed rule always refuses loopback, link-local, unspecified and multicast addresses (OD-ADDR). A refused address is `VALIDATION` before any connection. An empty allow-list permits private, unique-local and cloud metadata addresses such as `fd00:ec2::254` and `100.100.100.200`: set a non-empty allow-list in production (R2-S-F8). |
| `resolver` | the system resolver, bounded only by deadline checks before and after the lookup | `Callable[[host, port, seconds_left], List[str]]` returning IP addresses. Pass one with a hard timeout if name lookups must be bounded exactly. Its answer goes through the same address policy. |
| `clock`, `sleep`, `jitter` | `time.monotonic`, `time.sleep`, a system random source | Injection points for tests. Leave them out. |

## 3. Calling it

```python
from palo_alto_panos import Context, ContextError

ctx = Context.from_mapping(context_json)      # A.5; ContextError if a required field is missing
result = adapter.apply_block_rule(ctx, payload)  # A.6 payload
record = result.to_dict()                        # A.7, JSON-ready
```

Context keys (A.5): `vendor` (`palo_alto_panos`), `mgmt_url` (`https://host[:port]` only), `credentials` (`{"kind": "api_key", "api_key": ...}` or `{"kind": "user_password", "username": ..., "password": ...}`; `token` is `VALIDATION`), `ca_pem`, `managed_prefix` (default `EP-`, at most 32 characters), `placement` (`{"mode": "top"}` or `{"mode": "before", "anchor": "<rule>"}`), `vendor_options`, `request_id` (optional; the methods without a payload use it as their request id). Any other key is `VALIDATION`.

`vendor_options`: `rest_version` (required, for example `v11.1`), `vsys` (default `vsys1`), `from_zones` and `to_zones` (default `["any"]`), `log_setting` (optional), `commit_admin` (required with `api_key`; with `user_password` it may be left out and, if given, must equal `username`), `blocked_commit_policy` (`undo_and_retry`, the default; `keep_staged`; `full_commit_with_consent`) and `blocked_commit_consent` (a bool, default false), see section 9. Any other key is `VALIDATION`, `tls_min_version` included (OD-TLS: TLS 1.3 only).

Methods (A.4): `capabilities()`, `authenticate(ctx)`, `refresh_session(ctx)`, `health_check(ctx)`, `apply_block_rule(ctx, payload)`, `remove_block_rule(ctx, rule_id)`, `verify_status(ctx, payload)`, `list_managed_rules(ctx)`, `apply_provider_block(ctx, payload)`, `remove_provider_block(ctx, rule_name, pass_rule_name)`, `activate(ctx)`, `close(ctx)`.

## 4. Results: every field, every state, every class

### RuleResult (A.7)

| Field | Meaning | What the platform does with it |
|---|---|---|
| `request_id` | The payload's `request_id`, else the context's, else a generated UUID | Correlates the result with its request and with the module's log lines. |
| `succeeded` | True only for the success states of the method | Never use it alone: read `state`. |
| `state` | One of `enforced`, `staged`, `activating`, `absent`, `in_force_unproven`, `failed` | See the state table. |
| `rule_id` | The rule name for a block; the deny rule's name for a provider block (OD-PROVIDER-ID) | Store it; `remove_block_rule` takes it. |
| `rule_name` | The rule name the call was about | Display. |
| `already_present` | The rule was found as asked; nothing was written (a commit may still have run, decision D4) | Informational. |
| `retryable` | The same call may be repeated later | See the class table; for `in_force_unproven` it means "call `verify_status` again", not "repeat the write". |
| `error_class` | One of the classes of A.7 (`BLOCKED_BY_OTHER_ADMIN`: section 9), or null | See the class table. |
| `error_detail` | One line for a person: the failed step, the vendor's text (redacted, at most 1,024 characters), what was undone and what was not | Log and show it; never parse it. |
| `activation_id` | The commit job id when a commit was started | Store it with the record; show it to a person who looks at the firewall's job list. |
| `created_objects` | On success: the objects this call created. On failure: what the call could not undo, or what stays staged (OD-UNDO-BUDGET, OD-COMMIT-UNKNOWN, OD-BATCH) | On a failure a non-empty list means "names of ours are staged on the firewall": keep them in the record. |
| `observed` | The rule as read from the firewall (`source`, `destination`, `service` as object names, `action`, `enabled`), or null. `verify_status` fills it whenever it found the rule; every `CONFLICT` under A.2.14 fills it | Show it to the person resolving a conflict. |
| `retry_after_seconds` | Set only when the fate of a commit is unknown (OD-COMMIT-UNKNOWN): the adapter's `retry_after_seconds` | Create a retry record (section 5). |
| `vendor_response` | `http_status`, `vendor_code`, `excerpt` (redacted, cut to 1,024 characters after redaction) of the last answer | Diagnostics only. |
| `committed_for_others` | Null, except after a full commit sent under `blocked_commit_policy: full_commit_with_consent` with the consent field (section 9): the administrators the device listed when it refused the partial commit, redacted and cut like every returned string; also set when the full commit's fate is unknown (it may have run) | Record it and notify the owner of the firewall (section 9). |
| `may_include_unlisted` | Null, except when `committed_for_others` is set; then `true`: the full commit committed every pending change on the device, also changes the device did not list (section 9) | Tell the owner of the firewall that the list may be incomplete (section 9). |

`AuthResult` holds `request_id`, `succeeded`, `retryable`, `error_class`, `error_detail` and `verified` (true only when the call proved the credentials: a key request that succeeded; an API key is accepted without a request and gives `verified: false`). `HealthResult` holds the same common fields and `model`, `serial`, `software_version`. `ListResult` holds the common fields, `vendor_response` and `rules` (a list of `ManagedRule`: `rule_id`, `name`, `source`, `destination`, `action`, `enabled`); on a fault `rules` is empty and `succeeded` is false (OD-LIST-FAULT). `Capabilities` holds the fields of A.4.11 and `fqdn_max_resolved_addresses`.

### States

| `state` | `succeeded` | Meaning | Platform action |
|---|---|---|---|
| `enforced` | true | The rule (or the set of rules, for `activate`) was read back from the running configuration, with the content and the position asked for. | Mark the block in force. |
| `staged` | true | The rule is in the candidate configuration as asked and not in force (`activate: false`, or `verify_status` of a staged rule). | Call `activate(ctx)`, or repeat the apply with `activate: true` (decision D4 commits it in that call). |
| `staged` | false | Only with `BLOCKED_BY_OTHER_ADMIN` under `blocked_commit_policy: keep_staged` (section 9): the commit was refused and the change stays in the candidate. | Section 9. |
| `activating` | false | A commit job of the module's administrator was still running when the deadline ran out, or the job could not be read. `error_class` is `TIMEOUT` (or the class of the failed job read), `retryable: true`, `activation_id` set. | Create a retry record with a short interval (60 seconds is reasonable) and settle with `verify_status` (section 5). Do not repeat the write. |
| `absent` | true | `verify_status`: the rule is proved absent (section 1.3: the read of the rulebase node succeeded and does not list it). A removal: the rule is gone and the proof of absence holds. | Mark the block removed. |
| `in_force_unproven` | false | The commit finished successfully and the read that proves the result did not complete (D2). `retryable: true`, `error_class` is the class of the failed read, `activation_id` names the job. Nothing was undone. After a removal it means the removal was activated and the proof of absence is missing. | Treat the block as possibly in force (for a removal: possibly still in force). Create a retry record with a short interval and settle with `verify_status`. Never repeat the write because of this state. |
| `failed` | false | The call did not reach its goal. Unless `created_objects` names leftovers or `retry_after_seconds` is set, nothing of the call remains staged (A.2.8). | Act on `error_class` (next table). |

### Error classes

| `error_class` | `retryable` | Platform action |
|---|---|---|
| `AUTH_FAILED` | false | Credentials refused (after one renewal when the module holds a user and password). Alert the owner of the firewall account; do not retry until the credentials change. |
| `PERMISSION_DENIED` | false | The account lacks a privilege (for example the role of `docs/admin-role.md` is incomplete). Alert; do not retry. |
| `VALIDATION` | false | The payload or context is not acceptable, or a vendor refused it as invalid. Also: an address `mgmt_url` may not use (OD-ADDR), a host name that cannot be encoded, and a `commit_admin` not proved to own the API key (V1.21; `error_detail` names V1.21). Fix the input; do not retry as is. |
| `CONFLICT` | false | A rule or object of that name exists with other content, or the rule's position does not hold (an allow rule for the same traffic above it, or the pass rule of a provider block not directly ahead of its deny rule). `observed` is filled and `error_detail` names the field or the rule. A person must decide; the module never overwrites. |
| `NOT_FOUND` | false | A configured anchor, virtual system or object does not exist. Fix the configuration. (A missing zone may come back as `VALIDATION`: V1.13 is open.) |
| `LOCKED` | true | A person holds a configuration or commit lock. The module did not take or break it and undid what it staged (a removal restored the rules at their former positions and the objects). Retry later with backoff. |
| `RATE_LIMITED` | true | The firewall asked to slow down. Retry after a delay. |
| `QUOTA_EXCEEDED` | false | A capacity limit of the firewall is reached. Alert. |
| `TIMEOUT` | true | The deadline ran out. If `state` is `activating` or `retry_after_seconds` is set, settle (section 5); otherwise retry later. |
| `UNREACHABLE` | true | No connection, DNS failure, connection refused. Same rule as `TIMEOUT`. |
| `TLS` | false | The certificate did not verify against `ca_pem`, or the firewall does not speak TLS 1.3. Fix the CA bundle or the firewall's SSL/TLS service profile. |
| `ACTIVATION_FAILED` | true | The commit job reported failure. The module undid what the call staged (a removal: restored). For `activate()` the batch stays staged and `created_objects` names it (OD-BATCH). Retry later; if it repeats, a person looks at the job in the firewall. |
| `BLOCKED_BY_OTHER_ADMIN` | true | The partial commit was refused (XML code 13) because other administrators have uncommitted changes in the same rulebase. `error_detail` names them and their rules. What stays staged depends on `blocked_commit_policy`. | Section 9. |
| `VENDOR_ERROR` | false | An answer the module could not read, or a vendor fault no other class fits (also: an answer over 4 MiB, a list over 10,000 entries). Alert. |

## 5. The retry record (OD-COMMIT-UNKNOWN, `activating`, `in_force_unproven`)

The module returns an uncertain result and forgets it. The platform keeps a retry record and settles it with `verify_status`. A result needs a record when **any** of these holds: `retry_after_seconds` is not null; `state` is `activating`; `state` is `in_force_unproven`.

### Fields

| Field | Content |
|---|---|
| `record_key` | `mgmt_url` + `vsys` + `rule_id` (for a provider block, the deny rule's name). The key, unique among open records. |
| `intent` | `present` for an apply or `activate`, `absent` for a removal. |
| `method` | The method that returned the result. |
| `request_id` | From the result. |
| `payload` | The rule payload of the block (A.6), needed by `verify_status`. For a removal, the payload of the block that is being removed. For a provider block, the provider payload. |
| `pass_rule_name` | Provider blocks only. |
| `first_seen_at` | When the platform received the result. |
| `settle_after` | `first_seen_at + retry_after_seconds` (default 900 seconds) when `retry_after_seconds` is set; `first_seen_at + 60 seconds` for `activating` and `in_force_unproven`. |
| `error_class`, `error_detail`, `activation_id`, `created_objects` | From the result, kept for the person who may have to look. |
| `attempts` | Settlement calls made so far. |
| `last_state` | The state of the last settlement call. |
| `status` | `open`, `settled` or `escalated`. |

### Idempotency

- One open record per `record_key`. A second uncertain result for the same key updates the open record: keep the earliest `first_seen_at`, take the later `settle_after`, add the new `created_objects` and `activation_id`.
- While a record is open, the platform sends no new write for that rule (no apply, no removal), except the settlement calls below. This keeps the module from staging a second change on top of one whose fate is unknown.
- Settlement calls are safe to repeat: `verify_status` is read-only; `apply_block_rule`, `apply_provider_block` and the removals write nothing when the firewall already holds what they ask for.

### Settling

At `settle_after`, call `verify_status(ctx, payload)` with the stored payload. For a provider block, `verify_status` cannot be used (it takes the payload of one rule, A.4.6): repeat the same `apply_provider_block` (intent `present`) or `remove_provider_block` (intent `absent`) call instead; it writes nothing when the block is already as asked, and commits a staged block (decision D4).

Interpret the answer:

| Answer of `verify_status` | Intent `present` | Intent `absent` |
|---|---|---|
| `enforced` | Settled: the block is in force. Notify `block_enforced`. | The removal is not in force. Call `remove_block_rule` again (it commits a deletion that is still staged, and confirms); settle by its result. |
| `staged` | The commit did not happen or did not take. Call `apply_block_rule` again with the stored payload and `activate: true` (D4 commits it), or `activate(ctx)`; settle by that result. | Not expected (a staged rule means it was re-created); call `remove_block_rule` again. |
| `activating` | The job still runs. Set `settle_after` to now + 60 seconds; keep the record open. | Same. |
| `absent` | Nothing of the block is in force or staged (the job failed, or someone discarded the change). Decide by policy: apply again, or close the record and notify `needs_attention`. | Settled: the block is removed. Notify `block_removed`. |
| `failed`, `CONFLICT` | Someone changed the rule. Escalate (`needs_attention`); never overwrite. | Escalate. |
| `failed`, retryable class (`UNREACHABLE`, `TIMEOUT`, `LOCKED`, `RATE_LIMITED`) | Try again with backoff: `settle_after` = now + min(60 seconds x 2^attempts, 1 hour). | Same. |
| `failed`, other class | Escalate with the result. | Escalate. |

### When to give up

Escalate (`status: escalated`, notify `needs_attention`) when any of these holds:

- 6 settlement attempts without a settled answer, or 24 hours since `first_seen_at`, whichever comes first;
- a non-retryable failure (`CONFLICT`, `AUTH_FAILED`, `PERMISSION_DENIED`, `VALIDATION`, `NOT_FOUND`, `QUOTA_EXCEEDED`, `VENDOR_ERROR`);
- an `activating` state that lasts longer than 1 hour (a stuck commit job: a person reads job `activation_id` on the firewall).

An escalated record names the rule, the firewall, `activation_id`, `created_objects` and the last result. A person resolves it on the firewall; the platform then closes the record or opens a new request.

These numbers are the platform's to set; the module needs none of them.

## 6. Notification hooks

The module sends no notification (OD-COMMIT-UNKNOWN). The platform implements these hooks; the no-op default lets it start without any.

```python
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Protocol

from palo_alto_panos import RuleResult


@dataclass
class RetryRecord:
    """The record of section 5 of docs/integration-notes.md."""

    record_key: str
    intent: str
    method: str
    request_id: str
    payload: Dict[str, Any]
    first_seen_at: datetime
    settle_after: datetime
    pass_rule_name: Optional[str] = None
    error_class: Optional[str] = None
    error_detail: Optional[str] = None
    activation_id: Optional[str] = None
    created_objects: List[str] = field(default_factory=list)
    attempts: int = 0
    last_state: Optional[str] = None
    status: str = "open"


class BlockNotifications(Protocol):
    """Hooks the platform calls; the module calls none of them."""

    def block_enforced(self, record_key: str, result: RuleResult) -> None:
        """A block is proved in force (state `enforced`)."""
        ...

    def block_removed(self, record_key: str, result: RuleResult) -> None:
        """A block is proved absent after a removal."""
        ...

    def settlement_scheduled(self, record: RetryRecord) -> None:
        """An uncertain result was stored; settlement is due at `settle_after`."""
        ...

    def needs_attention(
        self, record: RetryRecord, result: Optional[RuleResult], reason: str
    ) -> None:
        """A person must look: conflict, persistent fault, or attempts used up."""
        ...


class NoNotifications:
    """The default: every hook does nothing."""

    def block_enforced(self, record_key: str, result: RuleResult) -> None:
        """Do nothing."""

    def block_removed(self, record_key: str, result: RuleResult) -> None:
        """Do nothing."""

    def settlement_scheduled(self, record: RetryRecord) -> None:
        """Do nothing."""

    def needs_attention(
        self, record: RetryRecord, result: Optional[RuleResult], reason: str
    ) -> None:
        """Do nothing."""


DEFAULT_NOTIFICATIONS: BlockNotifications = NoNotifications()
```

## 7. Methods in short, for the platform

| Method | Success | Notes |
|---|---|---|
| `apply_block_rule` | `enforced` (activate true) or `staged` (activate false) | A rule already as asked is success with `already_present: true` and no write; if it is only staged and `activate` is true, the call commits it (D4). |
| `apply_provider_block` | as above; `rule_id` is the deny rule | The pass rule must sit directly ahead of the deny rule; a changed exempt list is one `PUT` of the pass rule. |
| `verify_status` | `enforced`, `staged`, `activating` or `absent` | Takes the rule payload; compares every match field and the position (A.2.14). Read-only. |
| `remove_block_rule` / `remove_provider_block` | `absent` | Repeating is safe; an absent rule is success with no write. A refused removal commit is retried inside the call, then the removal is restored and the result is `LOCKED` or `ACTIVATION_FAILED`, retryable. |
| `list_managed_rules` | `ListResult` with `succeeded: true` | The candidate configuration: staged rules included. Complete or failed, never short. |
| `activate` | `enforced` after every managed rule is read back (OD-ACTIVATE) | On a failed job or a lock the batch stays staged and `created_objects` names it (OD-BATCH). A failed proof names every rule it did not prove. The reference of the proof is the candidate configuration and the module's own write (the rule fields, with the zones and options of the context passed to `activate`, and the position test of A.2.14), not the values of the objects and not the index a rule had when it was staged: `activate` has no payload. The Rules Engine settles object values with `verify_status(ctx, payload)` for each rule of the batch (conformance R2-C11). Call `activate` with the same `vendor_options` (zones, log setting) the rules were applied with. |
| `health_check` | `succeeded: true` | Read-only: a REST list, system information and the rulebase node read the read-back uses. |
| `authenticate`, `refresh_session` | `verified: true` with a user and password | With an API key: no request, `verified: false`; `refresh_session` is then `AUTH_FAILED`. |
| `close` | (nothing returned) | Forgets keys held for that firewall; sends nothing. |

Log lines go to the logger `palo_alto_panos` as JSON (A.8): at INFO one line per request (with `request_id`, method, HTTP method and path, status, attempt and duration) and one closing line per call (with `state`, `succeeded`, `error_class` and `elapsed_ms`); at DEBUG also the request target and body and the answer body, the answer cut to 4,096 characters after redaction. Secrets are redacted in every form of A.8 before a line is written. Attach a handler to that logger to collect them.

## 8. Lab proof

Nothing of the module has run against a firewall yet. The acceptance suite in `tests/acceptance/` drives every scenario against a PAN-OS 11.1 firewall. Run it from `palo_alto_panos/`:

```
PANOS_LAB_URL=https://<address> PANOS_LAB_CA_FILE=<lab CA PEM> PANOS_LAB_KEY_FILE=<narrow key file> PANOS_LAB_WIDE_KEY_FILE=<wide key file> pytest -m lab -W error -p no:cacheprovider tests/acceptance
```

Until it has run and passed, these stay unproven on a device: every item of `assumptions.py` marked NOT VERIFIED (V1.2, V1.3, V1.5, V1.6, V1.7 in part, V1.9, V1.10, V1.11 field names, V1.12 to V1.19 in part, V1.20 for 11.2 and 12.1, V1.21, and the UNNUMBERED items); in particular the V1.21 proof of the key's owner, the lock answers that make `LOCKED`, the job fields, the REST bodies of a drop rule and a service object, and the class a missing zone produces. The suite writes what the device answered to `tests/recordings/lab/<run id>/`, `notes.json` included (V1.13, V1.21, P13).

## 9. Blocked by another administrator

**The measured fact** (PAN-OS 11.1.15, lab firewall, 2026-10-11). The module commits with a partial commit scoped to its own administrator (`<commit><partial><admin><member>ep-firewall-svc</member></admin></partial></commit>`). While another administrator has uncommitted changes in the same rulebase, the firewall refuses it: XML API status `error`, code `13`, and the text

```
This operation is blocked because of following changes by other administrators:
<rule name> modified by <administrator> in vsys vsys1 rulebase security rules
To proceed with the operation, please select all of these administrators.
```

Only a commit that includes those administrators proceeds. The module classifies code 13 with that first line as `BLOCKED_BY_OTHER_ADMIN` (`retryable: true`) and reads each "`<rule>` modified by `<administrator>` in `<location>`" line; a line it cannot read is kept as it came and the class is still set.

**The policy** (decided by the Client on 2026-10-12): `vendor_options.blocked_commit_policy`. Any other value, and a `blocked_commit_consent` that is not a bool, is `VALIDATION` before any request.

| `blocked_commit_policy` | What the module does | Result |
|---|---|---|
| `undo_and_retry` (default, also when absent) | Takes its own staged change of this call back through the clean-failure path (A.2.8); sends no further commit. | `succeeded: false`, `state: failed`, `BLOCKED_BY_OTHER_ADMIN`, `retryable: true`. Nothing of the call is left in the candidate unless `created_objects` names it (OD-UNDO-BUDGET). |
| `keep_staged` | Leaves the change in the candidate; sends no further commit. | `succeeded: false`, `state: staged`, `BLOCKED_BY_OTHER_ADMIN`, `retryable: true`; `created_objects` names what stays staged. The next call with `activate: true` (the same apply, or `activate(ctx)`) retries the commit. |
| `full_commit_with_consent` with `vendor_options.blocked_commit_consent: true` | Sends one full commit (`<commit></commit>`), waits for its job and reads the rule back, as after a partial commit. | As for any activation (`enforced`, `in_force_unproven`, a failure), plus `committed_for_others`: the administrators the device named in its refusal, and `may_include_unlisted: true`, since the full commit commits every pending change on the device, listed or not. Both are null after a refused full commit, after "There are no changes to commit." and after a failed job; it is set when the full commit's fate is unknown. The full commit is withheld (the call behaves as `undo_and_retry` and says why) when the device listed no change or a line of its list cannot be read. |
| `full_commit_with_consent` without the consent field (or with it false) | Behaves as `undo_and_retry`. | As `undo_and_retry`; `error_detail` says that the consent field was missing. |

The module never sends a full commit under `undo_and_retry` or `keep_staged`, and never without the consent field.

Where it applies: `apply_block_rule`, `apply_provider_block` and `activate()` read the policy. `activate()` stages nothing itself, so under `undo_and_retry` there is nothing of that call to take back: the batch stays staged, `state: failed`, and `created_objects` names it (OD-BATCH); under `keep_staged` the same with `state: staged`. `verify_status()` sends no commit; if any answer it reads is the code 13 refusal, it returns the same class and detail. The removals (`remove_block_rule`, `remove_provider_block`) always behave as `undo_and_retry`: they restore the rules and objects they deleted. A removal refused with code 13 is restored at once, without the retries of OD-REMOVE-UNDO, which names a lock and a failed job only; whether the Client wants the retries for code 13 too is open (round 3 review, C8).

`error_detail` names the administrators and the rule names the device listed, for example `commit: the partial commit is blocked by uncommitted changes of other administrators (admin2): rule 'change-of-admin2' modified by admin2 in vsys vsys1 rulebase security rules; blocked_commit_policy undo_and_retry: ...`. It is redacted like every detail (A.8) and cut to 1,024 characters. Do not parse it; the class is the signal.

**What the platform must do**

- `undo_and_retry` (`state: failed`): create a retry record (section 5) with intent `present`, keyed as usual, and repeat the same call later with backoff (`settle_after` = now + min(60 seconds x 2^attempts, 1 hour)). Nothing of the call is staged, so the repeat is a fresh apply; what an earlier call left staged (for example under `keep_staged`) stays staged and is named in `created_objects` and `error_detail`. Notify `needs_attention` with reason `blocked_by_other_admin` and the detail on the first occurrence, so that the owner of the firewall asks the named administrators to commit or revert; escalate under the rules of section 5 ("When to give up").
- `keep_staged` (`state: staged`, `succeeded: false`): create a retry record with intent `present`; at `settle_after` repeat the apply with `activate: true` (or call `activate(ctx)`) and settle by that result. While the record is open the change sits in the candidate under the module's administrator. Whether a partial commit of the named administrators is then refused in turn because of the module's staged change (as the fake firewall models it) is not verified on a device; a commit that selects all administrators takes the module's change along, and the repeated apply then finds it in force. Notify `needs_attention` as above.
- `full_commit_with_consent`: set `blocked_commit_consent: true` only after the owner of the firewall agreed that the module may commit other administrators' pending work. The consent covers every pending change on the device: the full commit commits all of them, whoever staged them and whether or not the device listed them. When a result carries `committed_for_others`, record it with the request and notify the owner of the firewall (`needs_attention`, reason `committed_for_others`) naming those administrators and `activation_id`: their changes are now in force. The list is what the device named in its refusal; a change another administrator staged after that refusal, or a pending change the device did not list, was committed too and is not named, which is why the result carries `may_include_unlisted: true` and the notification must say the list may be incomplete (decided by the owner on round 3 review findings S7 and C2 part B).

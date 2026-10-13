# Integration notes for the Client's platform

For the builder of the platform that calls `cisco_fmc`. The contract is
Part A of the statement of work version 2; this file says what the module
guarantees, what it leaves to the platform, and how to read each result.

## 1. What the module guarantees and what it leaves to the platform

- **One call, one Management Center, one deadline.** Every method returns
  before the deadline of the adapter (OD-DEADLINE). A deployment takes
  minutes on a Threat Defense device: build the adapter with a deadline
  that covers one (300 to 600 seconds), or expect `activating` and settle
  with `verify_status`.
- **Scope of writes.** Every name it creates, changes or deletes begins with
  `managed_prefix`. It never takes, breaks or overrides a policy lock. It
  deploys only the target devices of the context, and only when no other
  user's change is pending on them, unless the consent of OD-COMMIT-BLOCKED
  is given (section 4).
- **Nothing is kept between calls** except the token, in memory. The
  platform keeps every record the module returns.
- **The account is the module's alone.** A person who signs in to the web
  interface with it ends the module's token without warning (2.3).

## 2. Building the adapter

```python
adapter = CiscoFmcAdapter(
    deadline_seconds=600.0,          # OD-DEADLINE: covers one deployment
    undo_share=0.2,                  # OD-UNDO-BUDGET
    retry_after_seconds=900,         # unknown fate of a deployment request
    address_allow_list=["10.20.0.0/16"],  # OD-ADDR; empty allows every address the fixed rule does not refuse
)
```

One adapter object serves one caller at a time; use one per worker. It
counts its own requests per Management Center (120 a minute) and waits
inside the deadline when the count is full.

## 3. Results: fields, states, classes

The result fields are those of A.7. On this vendor:

| Field | Meaning on the Management Center |
|---|---|
| `rule_id` | The access rule's UUID for a block; the deny rule's name for a provider block (OD-PROVIDER-ID). `remove_block_rule` takes the UUID. A rule an undo restored has a new UUID. |
| `activation_id` | The deployment task id |
| `created_objects` | On success the objects this call created; on failure what stays staged or could not be undone |
| `observed` | The rule as read: object names, not addresses |
| `vendor_response.vendor_code` | Always null: the Management Center sends no numeric code |
| `committed_for_others`, `may_include_unlisted` | Set only when a deployment that carried other users' changes may have run (section 4) |

| `state` | When |
|---|---|
| `enforced` | The task succeeded (or nothing was pending) and the read-back holds: the rule in the policy as asked, in its place, no target device pending |
| `staged` | Written, not deployed: `activate: false`, `keep_staged`, `stage_only`, or a device still pending (`verify_status`) |
| `activating` | A deployment runs at the deadline; `activation_id` is the task |
| `absent` | The complete rule list of the policy does not hold the name |
| `in_force_unproven` | The task succeeded and the read-back did not complete, or a target device still lists pending changes after it; nothing undone |
| `failed` | Any other end; nothing of the call stays unless `created_objects` names it |

| `error_class` | On this vendor | Platform action |
|---|---|---|
| `AUTH_FAILED` | The token request was refused, or a 401 again after one new token | Alert the owner of the account; do not retry until it changes |
| `PERMISSION_DENIED` | HTTP 403: the role lacks a permission (`docs/admin-role.md`) | Alert; do not retry |
| `VALIDATION` | The context or payload is not acceptable, or HTTP 400 or 422 | Fix the input |
| `CONFLICT` | A rule or object of the name exists with other content, or the rule's position does not hold | A person decides; the module never overwrites |
| `NOT_FOUND` | The policy, a target device, a zone, the category or the anchor is not on its complete list | Fix the configuration |
| `LOCKED` | Another user holds the policy lock | Retry later with backoff |
| `RATE_LIMITED` | HTTP 429 after the retries, or the module's own count is full and the deadline cannot wait | Retry after a minute |
| `ACTIVATION_BLOCKED` | Another user's change is pending on a target device (section 4) | Section 4 |
| `ACTIVATION_FAILED` | The deployment request was refused or the task ended in failure; the call's change is undone (`activate()`: the batch stays staged and is named) | Retry later; a person looks at the deployment history if it repeats |
| `TIMEOUT`, `UNREACHABLE` | As A.7 | If `state` is `activating` or `retry_after_seconds` is set, settle (section 5); otherwise retry later |
| `TLS` | The certificate did not verify, or the Management Center does not speak TLS 1.3 | Fix the CA bundle or the server |
| `VENDOR_ERROR` | An answer the module could not read, a bare 404, a 5xx, a list that does not add up | Alert |

## 4. Another user's pending changes (`deploy_policy`, OD-COMMIT-BLOCKED)

A REST deployment deploys every pending change of a device. The Management
Center does not refuse; the module refuses to deploy changes that are not
its own, and returns `ACTIVATION_BLOCKED` (the Cisco equivalent of
`BLOCKED_BY_OTHER_ADMIN`, `docs/sow-findings.md` F1) with the users named in
`error_detail`. A pending change whose user the answer does not name counts
as another user's.

| `deploy_policy` | `blocked_commit_policy` | Result | Platform action |
|---|---|---|---|
| `own_only` (default) | `undo_and_retry` (default) | `failed`, `ACTIVATION_BLOCKED`, `retryable: true`; the call's change taken back | Retry record with intent `present`; repeat the call with backoff; notify `needs_attention` (reason `blocked_by_other_admin`) on the first occurrence so that the owner asks the named users to deploy or discard |
| `own_only` | `keep_staged` | `staged`, `succeeded: false`, `ACTIVATION_BLOCKED`; the rule stays in the policy | Retry record; repeat the apply with `activate: true` (or `activate()`); the next deployment by anyone also puts it in force (`verify_status` sees it) |
| `own_only` or `deploy_all` | `full_commit_with_consent` and `blocked_commit_consent: true` | The deployment runs; `committed_for_others` names the users; `may_include_unlisted: true` | Record the names with the request and notify the owner (`needs_attention`, reason `committed_for_others`): their changes are now in force |
| `deploy_all` | anything else | `VALIDATION` | Give the consent or use `own_only` |
| `stage_only` | (not read) | `staged`; `activate: true` and `activate()` are `VALIDATION` | The customer deploys; settle with `verify_status` |

The removals always take their change back when blocked (they restore what
they deleted), whatever the policy.

## 5. Settling uncertain results

A result needs a retry record when `retry_after_seconds` is set (a
deployment request with no readable answer), `state` is `activating`, or
`state` is `in_force_unproven`. At `settle_after` (first seen plus
`retry_after_seconds`, or plus 60 seconds for the other two), call
`verify_status(ctx, payload)`: `enforced` settles; `staged` means the
deployment did not take, so apply again with `activate: true`; `activating`
waits; `absent` or `CONFLICT` escalates to a person. A provider block is
settled by repeating `apply_provider_block` (it writes nothing when the
block is as asked). Escalate after 6 attempts or 24 hours; the numbers are
the platform's to set.

## 6. Notification hooks

The module sends no notification. The platform implements at least:
`block_enforced`, `block_removed`, `settlement_scheduled`, and
`needs_attention(record, result, reason)` with the reasons
`blocked_by_other_admin`, `committed_for_others`, `conflict`,
`attempts_used_up`.

## 7. Log lines

The logger `cisco_fmc` writes JSON lines (A.8): one per request at INFO
(`request_id`, method, HTTP method and path, status, attempt, elapsed
milliseconds) and one closing line per call; bodies at DEBUG only, after
redaction. The password, the Basic header and the tokens reach no log
line, result or exception text; the answers of the token requests are never
logged.

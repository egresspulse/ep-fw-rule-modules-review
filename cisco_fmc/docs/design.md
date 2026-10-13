# Design: the Cisco Secure Firewall Management Center rule module

One page. The contract is Part A of the version 2 statement of work; the
vendor part is Part 2 (Cisco) at version 1 with the Part 1 carry-over
(`sow/version-2-carry-over-parts-2-to-4.md`). Where the two clash, Part A wins
and `docs/sow-findings.md` records the clash. Every vendor value the
vendor's documentation does not settle is in `src/cisco_fmc/assumptions.py`.

## Object model

| Payload element | Management Center object | Endpoint (under `/api/fmc_config/v1/domain/{domain}`) |
|---|---|---|
| `source` (`ip`) | Host object | `/object/hosts` |
| `destination` (`fqdn`) | FQDN object, `dnsResolution` from `vendor_options` | `/object/fqdns` |
| `destination` (`ip`) | Host object | `/object/hosts` |
| `destination` (`cidr`) | Network object | `/object/networks` |
| `service` | Port object (`ProtocolPortObject`) | `/object/protocolportobjects` (V2.3, assumed) |
| the block | Access rule `rule_name`: action `BLOCK`, enabled, the three objects, `logBegin`, `sendEventsToFMC`, the comment | `/policy/accesspolicies/{policy}/accessrules` |
| the provider block | One `ALLOW` pass rule (exempt Host objects as source) directly ahead of one `BLOCK` rule with no source | same |

An object is found by a filtered list (`filter=nameOrValue:<name>`) and an
exact comparison of the name in the module; the filter result is a hint and
never proof of absence (M4). A rule is found in the full, paged rule list of
the policy (`expanded=true`, `limit=1000`), which is also the list the
position check reads; a list that does not add up to its stated total is a
fault, never "absent".

## Rule placement

`top` sends `insertBefore=1`; `before` reads the anchor rule's
`metadata.ruleIndex` from the rule list and sends `insertBefore=<index>`;
`container` sends `category=<name>`. After the create and before any
deployment the module reads the rule list again and checks the position
(A.2.14): no enabled `ALLOW` or `TRUST` rule above the block rule may match
the same traffic. A rule above counts as a possible match unless one of its
source, destination or port fields is made only of literals the module can
show to differ, or its zones exclude the block's zones. The pass rule of a
provider block, directly above its deny rule, is the one exemption.

## Deployment model

A write changes the policy on the Management Center only. The module's
activation step is a deployment request for the target devices that list
pending changes (`/deployment/deployabledevices?expanded=true`), followed by
polling the task (`/job/taskstatuses/{id}`). A REST deployment deploys every
pending change of a device, other users' changes included; the module cannot
limit it to its own (`capabilities().activation_scoped_to_own_changes` is
false). Before it deploys, the module reads who made each pending change:

| `deploy_policy` | Another user's pending change on a target device |
|---|---|
| `own_only` (default) | The deployment is blocked: class `ACTIVATION_BLOCKED` (the Cisco equivalent of `BLOCKED_BY_OTHER_ADMIN`), and `blocked_commit_policy` of OD-COMMIT-BLOCKED decides: `undo_and_retry` (default) takes the call's change back, state `failed`; `keep_staged` leaves it, state `staged`; `full_commit_with_consent` with `blocked_commit_consent: true` deploys and names the other users in `committed_for_others`, with `may_include_unlisted: true` |
| `deploy_all` | Accepted only with `full_commit_with_consent` and the consent (Part A: no activation that includes others' changes without the consent); otherwise `VALIDATION` |
| `stage_only` | The module never deploys; `activate: true` is `VALIDATION` (A.2.5 forbids success with `staged`), `activate: false` stages |

A pending change whose user the answer does not name counts as another
user's (fail closed). `forceDeploy` and `ignoreWarning` are always false.

## What a read-back is on Management Center

The Management Center REST API serves the policy as saved on the Management
Center, not the configuration running on a device. The read-back of A.2.6 is
therefore three facts, all read after the deployment task finished
successfully: the rule read back from the policy list matches the payload in
content and position (A.2.14); every target device is absent from the
deployable-devices list, or listed as up to date for the policy; and the
deployment task that carried the change ended in success. A read that does
not complete after a successful task is `in_force_unproven`; a read that
completes and shows a difference is `CONFLICT` (rule) or `staged` (device
still pending).

## The states

| State | When |
|---|---|
| `enforced` | Task succeeded (or nothing was pending) and the read-back above holds |
| `staged` | The rule is in the policy as asked and a target device still lists pending changes; also `activate: false`, `keep_staged`, `stage_only` |
| `activating` | A deployment is running at the deadline (the task, or a target device `isDeploying`); `activation_id` is the task id |
| `absent` | The complete rule list of the policy does not hold the name (the proof of absence) |
| `in_force_unproven` | Task succeeded and the read-back did not complete; nothing is undone |
| `failed` | Every other end; nothing of the call stays unless `created_objects` names it |

A deployment request with no readable answer is not repeated and nothing is
undone (`retry_after_seconds`, as OD-COMMIT-UNKNOWN). A deployment that ends
in failure is `ACTIVATION_FAILED`, and the call's own change is undone
(Part 2 carry-over F20); `activate()` leaves the batch staged and names it
(OD-BATCH). The deadline is a hard bound on the whole call, with a share kept
for the undo steps (OD-UNDO-BUDGET).

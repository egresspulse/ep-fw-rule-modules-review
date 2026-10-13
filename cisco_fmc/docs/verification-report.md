# Verification report

Status of each verification item of Part 2 (section 2.6, V2.1 to V2.11) and
of every other vendor value the module assumes. The values live in
`src/cisco_fmc/assumptions.py`, one block per item, with the same marks:

- **DOCUMENTED**: the vendor's documentation states it (source in
  `sow/vendor-facts-cisco-management-center.md`); not yet seen on a device.
- **NOT VERIFIED**: the fact sheet marks it so or names no source; a best
  guess with its reason.

Nothing is VERIFIED: no Management Center has been contacted by this build.
No recorded exchange from a Management Center exists in this repository.
The files under `tests/recordings/synthetic/` are generated from the fake
Management Center (`tests/synthetic.py`) and marked `SYNTHETIC`; they are
not evidence for an acceptance criterion (A.9.3). The lab suite writes
`tests/recordings/lab/<run id>/`, marked "RECEIVED FROM A MANAGEMENT
CENTER", when it runs (NOT RUN in this build).

## Verification items of Part 2

| # | Item | Status | In `assumptions.py` | The module's guess | How the lab suite closes it |
|---|---|---|---|---|---|
| V2.1 | Length and characters of a rule and an object name | Object names DOCUMENTED in part (at most 64, no leading space, no trailing semicolon); the rest NOT VERIFIED | `OBJECT_NAME_MAX_LENGTH`, `RULE_NAME_MAX_LENGTH`, `NAME_PATTERN`, `COMMENT_MAX_LENGTH` | Letters, digits, dots, hyphens, underscores; at most 64; comment at most 1,024 | Every scenario writes names of that set; a lab run that is refused shows the limit |
| V2.2 | Body of a BLOCK rule with Host, FQDN and port objects; logging that gives a connection event | Keys DOCUMENTED; the Host and FQDN entry types and the event NOT VERIFIED | `RULE_TYPE`, `ACTION_*`, `OBJECT_TYPE_*`, `LOG_*`, `SEND_EVENTS_TO_FMC` | The body of `translate.rule_body` | `test_c1_apply` writes and reads back the rule; the event needs a workload (out of reach, see below) |
| V2.3 | Endpoint and body of a port object | NOT VERIFIED | `PORT_OBJECT_PATH`, `PORT_OBJECT_TYPE`, `PORT_*_KEY` | `object/protocolportobjects`, `{"protocol": "TCP", "port": "443"}` | `test_c1_apply` creates one; `test_c5_remove` deletes it |
| V2.4 | Whether the name filters match exactly | `nameOrValue` on hosts DOCUMENTED; exactness and the other kinds NOT VERIFIED | `OBJECT_NAME_FILTER` | Substring (the module compares names itself; rules are never found by filter) | Every object lookup; the module is correct either way |
| V2.5 | Answers to a write into a locked policy and to a duplicate name; a delete refused because the object is used | NOT VERIFIED | `DUPLICATE_TEXT_MARKERS`, `IN_USE_TEXT_MARKERS`, `IN_USE_STATUSES`, `LOCK_PATH`, `LOCK_STATUS_LOCKED` | 400 with "already exists"; 400 or 409 with "in use"; the lock list shaped like the POST answer | `test_c3_conflict` (duplicate); `test_c5_remove` keeps a shared object; the lock case needs a second administrator (F29) |
| V2.6 | Addresses kept for one FQDN; re-resolution interval | 100 per FQDN DOCUMENTED for cdFMC; on-premises NOT VERIFIED | `FQDN_MAX_RESOLVED_ADDRESSES` | 100 | Not in the suite: it needs the device CLI (`show fqdn`) |
| V2.7 | Fields of the pending changes that name the user | Field names DOCUMENTED (`policyStatusList`, `modifiedUserInfoList`); the user key NOT VERIFIED | `PENDING_*` | `modifiedUserInfoList[].name`; an entry with no readable user counts as another user's | Every deployment of the suite records the deployable-devices answer |
| V2.8 | Status values of a deployment task | NOT VERIFIED (tool summary only) | `TASK_STATUS_OK`, `TASK_STATUS_FAILED` | SUCCESS, COMPLETED, DEPLOYED; FAILED, FAILURE, ERROR; anything else is running | Every deployment records the task answers |
| V2.9 | Whether `selectedPoliciesforDevices` is honoured | NOT VERIFIED | `SELECTIVE_DEPLOYMENT_USED` (False) | Never sent | Not needed: even where it works it selects policy types, not users |
| V2.10 | Whether a second token ends the first; a fourth refresh | Lifetime and three refreshes DOCUMENTED; the rest NOT VERIFIED | `TOKEN_*` | One token per account, refreshed before 25 minutes, new after three refreshes | `test_v210_refreshes` refreshes three times, then once more (a new token), and records each answer status |
| V2.11 | The first rule's index; `insertBefore` across sections | NOT VERIFIED | `FIRST_RULE_INDEX` | Index 1; `insertBefore=1` puts the rule first in the mandatory section | `test_c4_placement` reads the index back |

## Unnumbered assumptions

| In `assumptions.py` | Status | Guess |
|---|---|---|
| `REQUESTS_PER_MINUTE` | 300 (7.6+) and 120 (before) DOCUMENTED; Retry-After NOT VERIFIED | The module counts every request against 120 |
| `HTTP_STATUS_STALE_TOKEN`, `HTTP_STATUS_FORBIDDEN` | DOCUMENTED (401 Invalid Session; 403 on the cdFMC reference); bodies NOT VERIFIED | 401 renews once; 403 is `PERMISSION_DENIED` |
| `HTTP_STATUSES_VALIDATION`, `MAX_REQUEST_BODY_BYTES` | 422 for size DOCUMENTED; 400 versus 422 NOT VERIFIED | Both `VALIDATION` |
| `PAGE_LIMIT`, `PAGING_*` | Page sizes DOCUMENTED; the paging fields NOT VERIFIED | `paging.count` is the total |
| `SERVER_VERSION_PATH`, `DEVICE_RECORDS_PATH`, `DEVICE_*_KEY` | NOT VERIFIED (no endpoint in the fact sheet) | `info/serverversion`, `devices/devicerecords` with `model`, `deviceSerialNumber`, `sw_version` |
| `ZONES_PATH`, `CATEGORIES_RESOURCE` | NOT VERIFIED | `object/securityzones`; the policy's `categories` |
| `SUPPORTED_VERSIONS` | NOT VERIFIED from Cisco | 7.4, 7.6, 7.7 |
| `ROLE_PERMISSIONS` | DOCUMENTED per endpoint; the minimal set NOT VERIFIED | `docs/admin-role.md` |

## Mutation probes (A.9)

A.9: a test is evidence only when it fails if the behavior it names is
absent. `tests/mutation_probes.py` applies each probe to a scratch copy of
the module and runs the named test there, after proving the same test
green on the unchanged module.

Where the probes come from: this module was asked to adapt "the 12
mutation probes of palo_alto_panos/docs/verification-report.md". That file
holds no list of mutation probes, in any version of its history. The
nearest source is the mutation proofs of the Palo Alto module in
`reviews/round-2-report.md` (round 1: five mutants; round 2: nine). Eleven
of those fourteen have a Management Center counterpart (M1 to M11 below;
the three without one are two further deadline sites that this module
folds into the read-back, and the nested XML entry). The twelfth probe (M12)
covers the Cisco-specific core: the pending changes of other users.

Run on the commit that added this report (`python tests/mutation_probes.py`
from `cisco_fmc/`, exit status 0):

| Probe | Behavior removed | Palo Alto counterpart | Killed by | Result |
|---|---|---|---|---|
| M1 | The read-back compares the deployed rule's content | Round 1: `_in_force` ignores content | `test_mutations.py::test_m1_the_read_back_compares_content` | killed |
| M2 | `activate()` finds an allow rule above a managed block rule | Round 1: `activate()` ignores the allow rule above | `test_mutations.py::test_m2_activate_finds_an_allow_rule_above` | killed |
| M3 | The pass rule must sit directly ahead of its deny rule | Round 1: no `ahead_of` check | `test_rules.py::test_a_pass_rule_moved_away_is_conflict` | killed |
| M4 | The task wait stops at the deadline | Round 1: job wait ignores the deadline | `test_mutations.py::test_m4_the_task_wait_stops_at_the_deadline` | killed |
| M5 | A list that does not add up to its count is a fault | Round 1: rulebase "No such node" read as empty | `test_health.py::test_a_list_that_does_not_add_up_is_a_fault` | killed |
| M6 | The undo runs on the whole deadline (OD-UNDO-BUDGET) | Round 2: the undo deadline site | `test_mutations.py::test_m6_the_undo_gets_the_share_kept_for_it` | killed |
| M7 | The read-back runs on the whole deadline | Round 2: the read-back deadline site | `test_mutations.py::test_m7_the_read_back_gets_the_whole_deadline` | killed |
| M8 | The position is checked after the create, before any deployment | Round 2: the placement check after the move | `test_rules.py::test_an_allow_rule_above_is_conflict_and_the_rule_goes_again` | killed |
| M9 | An empty exempt list deletes the pass rule | Round 2: the provider absence check | `test_rules.py::test_an_empty_exempt_list_deletes_the_pass_rule` | killed |
| M10 | A list page that states no count is a fault | Round 2: a success answer without a rulebase node | `test_mutations.py::test_m10_a_page_without_a_count_is_a_fault` | killed |
| M11 | A pass rule pairs only with a deny rule of the same destination | Round 2: the pass-rule destination check | `test_mutations.py::test_m11_a_pass_rule_pairs_only_with_its_destination` | killed |
| M12 | Another user's pending change blocks the deployment | (Cisco only) | `test_deploy.py::test_another_user_s_change_blocks_and_the_call_is_undone` | killed |

## What the tests prove today, and what they do not

- The unit and replay tests prove that the module sends what it means to
  send and reads the answers it was built for, on a model of the
  Management Center built from the fact sheet.
- The loopback tests prove the transport's TLS 1.3 floor, CA pinning,
  host-name check and deadline on a local TLS server.
- The logic of the lab tests themselves was exercised once against the fake
  Management Center, through a scratch harness kept outside the repository
  that replaces the wire: 14 passed (the two transport tests of C12 need the
  real wire and were NOT RUN). That checks the tests, not the vendor.
- None of that shows that a Management Center accepts a single write of the
  module. That is what the lab suite is for (`tests/acceptance/`, NOT RUN);
  until it has run on 7.4 and on the newest release, every NOT VERIFIED item
  above stays open.
- Out of reach of the lab suite as delivered: the traffic proof of C1 and
  C10 (no workload), the connection event of C1 (V2.2), C8 and the
  permission proof of A.9.5 (a second account), the rate burst of C11
  (F19), and the export comparison of C13 (A.9.4; the suite compares the
  rule list and the object lists by name and content, not a full export).

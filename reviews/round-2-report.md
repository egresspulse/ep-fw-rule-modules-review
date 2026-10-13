# Round 2: PAN-OS module against version 2 of the contract

Branch `fix/palo-alto-round-2`, started from `input/sow-v2-and-lab-facts`
(commit 619c037). Scope: the version 2 draft of the statement of work
(`sow/statement-of-work-v2-DRAFT-common-contract-and-palo-alto.md`), its change
log, and the module `palo_alto_panos/`. Nothing in this round contacted a
firewall. Every acceptance criterion stays unproven until the lab suite of
section 9 runs on the PAN-OS 11.1.15 lab firewall.

Python: `Python 3.14.6` (uv, virtual environment built from it; tools from
`requirements-dev.txt` only).

## 1. How the round was run

| Phase | What | Result |
|---|---|---|
| 1 | Three independent checks of the version 2 draft: traceability of the 90 change-log rows, unsupported content, device behaviour against `device-facts/` | 26 discrepancies; one refuter per discrepancy; 25 survived in whole or in part, 1 refuted; corrections in commit 6423b44 |
| 1 | The 16 open decisions put to the owner in four groups | All answered; written into the draft where each block stood, commit 41af226 |
| 2 | One builder: every confirmed finding of the two earlier reviews, D1 to D4, the 16 decisions, M1 to M3, a lab acceptance suite | 33 commits; every fix with a regression test that fails on the old code |
| 3, round 1 | New conformance and security reviewers (without the builder's report); one refuter per finding | 23 findings; 2 refuted, 2 kept as documented deviations, the rest fixed in 22 commits |
| 3, round 2 | Two more new reviewers; one refuter per finding | 21 findings; parts refuted, the rest fixed in 19 commits. Round 2 was the last round the brief allows, so no third review ran |
| 4 | Gates, this report, delivery | Section 8 |

## 2. Decisions applied

### Owner decisions given at the start

| Id | Decision | Where in the module |
|---|---|---|
| D1 | Keep the narrow role (XML API `commit` and `op` only). Read back with `<show><config><running><xpath>...</xpath></running></config></show>`; never `type=config`. "No such node" answers a missing rule and a wrong path alike, so absence is proved by reading the parent node | `adapter.py` `_read_running`, `_rules_in_force`; `xmlapi.py` op-read builders; no `type=config` request anywhere in `src` |
| D2 | A commit that succeeded with a read-back that failed returns a distinct state; the block stays | State `in_force_unproven`, `retryable: true` (meaning: call `verify_status` again), nothing undone; `health_check` sends the same parent-node read |
| D3 | "Already present" and "enforced" compare content and position; any difference is `CONFLICT` | Every match field of 1.2, the object values, the narrowing keys, and the position test of A.2.14, in apply, `verify_status`, the read-back and `activate()` |
| D4 | A staged rule requested again with `activate: true` is committed in that call | `_present`; acceptance scenario 5 |

### The 16 open decisions (owner, 2026-10-11)

| Id | Answer | Note |
|---|---|---|
| OD-DEADLINE | Hard bound; easy to configure, default 30 s | Clarified as "do 3": the deadline is a constructor argument of the adapter (default 30 s); a context that carries `deadline_seconds` is `VALIDATION` |
| OD-VERIFY-INPUT | (a) `verify_status` takes the rule payload | |
| OD-LIST-FAULT | (a) `ListResult` | |
| OD-PROVIDER-ID | (b) two parameters | |
| OD-ACTIVATE | (a) read back every managed rule | |
| OD-COMMIT-ADMIN | (a) required or equal to the user name, proved by a read | The proof read is V1.21, unverified (section 7) |
| OD-REMOVE-UNDO | Retry with incremental backoff, easy to configure | Clarified as "do 3": retry inside the deadline, then restore the rule at its position and the objects; no later retry by the module |
| OD-ERRTABLE | (a) the top-level code decides | |
| OD-COMMIT-UNKNOWN | Store for a later retry every 15 minutes (configurable), notification functions stubbed | Clarified as "do 3": the module stays stateless (A.2.10). The result carries `retry_after_seconds` (default 900) and the staged names; the Client's platform stores, retries and notifies. `palo_alto_panos/docs/integration-notes.md` gives the platform builder the full contract, the retry record and the notification stub signatures |
| OD-UNDO-BUDGET | (a) a reserved share (default 20 percent) | |
| OD-BATCH | (a) the module names the staged rules | |
| OD-ADDR | (a) resolve once, refuse by rule and allow-list, connect to that address | |
| OD-TLS | (a) TLS 1.3 only | The device speaks TLS 1.3 and accepts it as its minimum |
| OD-SIZE | (a) fixed ceilings: 4 MiB per answer, 10,000 entries per list, 1,024 characters per returned string | |
| OD-XML | (a) UTF-8 only | |
| OD-LAB | (a) both labs | |

The three "do 3" readings are the owner's answer to three follow-up
questions; the owner may correct any of them.

## 3. Phase 1: corrections to the version 2 draft

Surviving discrepancies (R01 to R26; R25 refuted), applied in 6423b44:

| Id | Discrepancy | Verdict |
|---|---|---|
| R01 | Change-log rows security N1 to N7: no such series in the security review | Stands; labelled "source not in this repository" |
| R02 | R4 row says "refuted"; the review lists R4 as a rejected candidate (the guard held) | Partly: the attribution stands; the UTF-16 bypass itself is real on the pilot code (refuter reproduced it); OD-XML reworded |
| R03 | M1 to M5 have no source in the repository | Stands; labelled; each reproducible on the pilot code |
| R04 | Security F1 "rated high" (it is medium); OD-DEADLINE's "16.22 s on 0.5 s" is in no input | Stands; figures replaced with 6.02 s on 1 s and 3.01 s on 2 s |
| R05 | OD-SIZE's "16 MiB cost 992 MB" and "5,000,016 characters" are in no input | Stands; replaced with the measured 4 MiB to about 101 MiB |
| R06 | OD-ADDR's "reported the state of any port" | Stands; replaced with the 300-byte excerpt the review showed |
| R07 | OD-ACTIVATE's "once while `verify_status` said `staged`" | Partly: possible on the pilot code, shown by no review; reworded |
| R08 | Rows for conformance 7, conformance 6 and builder F6 misstate their sources | Partly: 7 and F6 stand; 6 refuted (the finding title asserts it and the lab confirmed it) |
| R09 | "Pilot results, section 5" exists nowhere; `PYTHON.md` has no non-ASCII byte | Stands |
| R10 | NV3 row omits that `op` alone reads the whole configuration; D1 row wording | Partly: NV3 stands; D1 refuted |
| R11 | File names in the change log, the draft and the notes; Parts 2 to 4 are in neither file | Stands; draft and change log corrected (fact sheet and device notes left as found) |
| R12 | `retryable: true` "whatever the class" contradicts the error-class table | Partly: no logical contradiction, but the meaning was undefined; defined |
| R13 | `in_force_unproven` after a removal goes beyond D2 | Stands; marked as a proposal |
| R14 | "An allow rule for the same traffic" | Partly: zones, address groups in force and the cost of two order reads corrected; the rest refuted |
| R16 | A.4.11 field names differ from the pilot and from version 1 | Stands; `allowed_name_characters`, `ManagedRule.name` |
| R17 | P14 cannot be produced by role alone; its `health_check` clause could not fail | Partly: a password change between poll and read can produce it; clause replaced |
| R18 | "Every rule in force, in order, with its index": the lab rulebase held one rule | Partly: the request form is verified; the order claim is not |
| R19 | The interim comparison of A.4.6 adopted an undecided option | Partly: labelled as required by D3 |
| R20 | The parent-node read was not among the measured requests | Stands; the vsys mapping left to V1.16 |
| R21 | The 737-character key: certificate and lifetime were set in the same step | Partly: cause not isolated |
| R22 | Form-encoded body is in no device-facts file | Stands; marked NOT VERIFIED |
| R23 | "Cannot look a zone up": `op` reads the zones in force | Partly; corrected |
| R24 | "Cannot change the configuration outside the three REST items" is untested | Stands; reworded |
| R25 | OD-TLS and V1.20 statements | REFUTED: the device offers TLS 1.3 and served under a TLS 1.3-only profile |
| R26 | The commit answer in the sample is the vendor's example, not a lab answer | Partly: stands; the date question refuted (local time) |

Not changed, because the files are measurements or attachments: the wrong file
names inside `sow/vendor-facts-palo-alto-pan-os-v2.md` and
`device-facts/palo-alto-lab-2026-10-09/observations.md`.

## 4. Phase 2: the fix round

Findings fixed (conformance review of 3e1c6b0, security review of 3e1c6b0, and
the owner's change-log items):

| Finding | Fix | Commit |
|---|---|---|
| Conformance 1 (blocker) | P9 fault holds for every attempt; the test fails on success; the candidate proves the objects are gone | 2938e66 |
| Conformance 2 (blocker) | Lab acceptance suite delivered ready to run; no lab evidence exists yet | 2938e66 |
| Conformance 3 / D4 | Staged rule committed in the same call | f98ff2a |
| Conformance 4 / security F1 | Deadline is a hard bound on every socket step | 7e1f17c |
| Conformance 5 / OD-REMOVE-UNDO | Removal commit retried, then the removal restored | 35a894f |
| Conformance 6 / D1 | Op read and parent-node proof | f588bc4 |
| Conformance 7 | Test lines fit 88 characters; flake8 passes both ways | 6c1e890 |
| Conformance 8 | P13 compares the whole export outside the run | 2938e66 |
| Conformance 9 | P8 proves the candidate by REST read by name | 2938e66 |
| Conformance 10 | P10, P11, P12 check their criteria (as far as two keys allow) | 2938e66 |
| Security F2 / OD-TLS | TLS 1.3 only | caf78fd |
| Security F3, N2 | Unexpected values are `VALIDATION` or `VENDOR_ERROR` after the undo | aefc79e |
| Security F4 | Redact whole, then cut | 817f524 |
| Security F5 / OD-SIZE | 4 MiB, 10,000 entries | c2e8595 |
| Security NV1 / OD-ADDR | Resolve once, refuse, connect there | 71ee8bc |
| N1 / OD-XML | UTF-8 only, refused before parsing | 77fd96d |
| N3 | Key ending in a line break is `VALIDATION`, never printed | aeef004 |
| M1 / D2 | `in_force_unproven` | a0f9637 |
| M2 | Every match field compared | 434a53a |
| M3 | Position checked wherever content is | 43ed8e1 |
| The decisions | One commit each (`ListResult`, provider names, A.4.11 types, verify input, commit admin, undo budget, unknown commit fate, activate proof) | 300099c, 5e84ea7, fe3b166, 0082ac5, bbaddfa, 733aace, b0f5efb, e26f83d |

Revert proof, phase 2: each fix's source change reverted alone, its tests run.

| Fix | Commit | Red on revert | First failing line |
|---|---|---|---|
| C7 flake8 | 6c1e890 | yes, 1 failed | line-length list not empty |
| OD-TLS | caf78fd | yes, 2 failed | DID NOT RAISE ValidationFailure |
| OD-XML / N1 | 77fd96d | yes, 7 failed | DID NOT RAISE XmlRefusedError |
| N3 | aeef004 | yes, 2 failed | unexpected request |
| F4 / A.8 | 817f524 | yes, 9 failed | secret fragment found |
| N2 / F3 | aefc79e | yes, 6 failed | ValueError: Exceeds the limit (4300 digits) |
| OD-SIZE | c2e8595 | yes, 8 failed | ImportError: limits |
| OD-DEADLINE | 7e1f17c | yes, 9 failed | assert False |
| OD-ADDR | 71ee8bc | yes, 19 failed | unexpected keyword argument 'resolver' |
| OD-ERRTABLE | 4bcf7ba | yes, 4 failed | 'NOT_FOUND' == 'VENDOR_ERROR' |
| D1 / M4 | f588bc4 | yes, 6 failed | (False,'failed') == (True,'enforced') |
| OD-LIST-FAULT | 300099c | yes, 2 failed | unexpected request |
| OD-PROVIDER-ID | 5e84ea7 | yes, 2 failed | JSON id != deny rule name |
| A.4.11 | fe3b166 | yes, 3 failed | field list mismatch |
| OD-VERIFY-INPUT | 0082ac5 | yes, 4 failed | (False,'failed') == (True,'enforced') |
| M2 | 434a53a | yes, 24 failed | (True,'enforced') == (False,'failed') |
| M3 | 43ed8e1 | yes, 5 failed | (True, None) == (False,'CONFLICT') |
| D2 / M1 | a0f9637 | yes, 4 failed | 'failed' == 'in_force_unproven' |
| D4 | f98ff2a | yes, 2 failed | (True,'staged') == (True,'enforced') |
| OD-COMMIT-ADMIN | bbaddfa | yes, 4 failed | no attribute '_proven' |
| OD-UNDO-BUDGET | 733aace | yes, 3 failed | KeyError: 'undo_share' |
| OD-COMMIT-UNKNOWN | b0f5efb | yes, 4 failed | None == 900 |
| OD-REMOVE-UNDO | 35a894f | yes, 5 failed | 1 == 3 |
| OD-ACTIVATE / BATCH | e26f83d | yes, 6 failed | assert False |
| Assumptions audit | 887e277 | yes, 2 failed | V1.13 has no block |
| N4 | 7603577 | yes, 4 failed | unexpected lookup |
| Unknown nested fields | 328ed19 | yes, 4 failed | DID NOT RAISE ValidationFailure |
| C21 docstrings | 1ccf8d4 | yes, 2 failed | functions without docstring |
| C18 (test only) | adca814 | yes, by a no-op `close()` | request 1 not expected |
| C1 (test only) | 2938e66 | yes, fault held once | BenchError "did not hold" |
| C8 (test only) | 2938e66 | yes, outside change mid-run | assertion failed |

## 5. Phase 3: independent review, counterarguments, resolution

### Round 1 (HEAD 522471a)

| Id | Finding | Refuter verdict | Resolution |
|---|---|---|---|
| S-N1 | Two redaction patterns quadratic: 12,000 newlines held a 2 s call for 8 to 10 s | CONFIRMED (high) | Fixed, 93437a2 |
| S-N2 | `commit_admin` proof passes for any signed-in administrator | CONFIRMED | Tightened (API sessions only, fail closed), 2e9b186 |
| S-N3 | Lab recording would hold the whole export with hashes; folder not ignored | CONFIRMED | Fixed, 999ae15 |
| S-N4 / C8 | Name resolution not bounded by the deadline | Fact confirmed; the proposed hand-written resolver judged out of proportion | Documented deviation, a6b1d55; for the owner (section 7) |
| S-N5 / C12 | Vendor code and job id returned uncut | CONFIRMED | Fixed, 1dfc403 |
| S-N6 | User name in DEBUG lines | PARTLY (literal A.5) | Fixed for logs, 10b3ab9 |
| S-N7 | Lower-case percent escapes | PARTLY (not required by A.8) | Hardening, fd13124 |
| S-N8 | Key request answer logged before the key is a known secret | CONFIRMED (low) | Fixed, 566959b |
| S-I1 | Embedded IPv4 forms | PARTLY (not a breach of OD-ADDR) | Hardening, fb139a0 |
| S-I2 | Excerpt reflects any accepted host | REFUTED: the reflection is bounded by the Client's allow-list (OD-ADDR) and OD-SIZE; the device's verified 403 text is plain text, so excerpting only recognised answers would hide it | No change |
| C1 | Object values not compared: a changed address value still read enforced | CONFIRMED (blocker) | Fixed, 625ca7c |
| C2 | Pass-rule change of unknown fate left staged, unnamed | CONFIRMED | Fixed, a4bd6ba |
| C3 | Failures after a commit did not say what stays | PARTLY (in_force_unproven not applicable to completed reads) | Fixed, d77a3ae |
| C4 | `activate()` exempted any prefixed rule above a block | CONFIRMED | Fixed, 810e191 |
| C5 | `rule-type`, `icmp-unreachable` not compared | PARTLY (outside 1.2's list, but M2) | Fixed, e658aac |
| C6 | Object named like an address read as a literal | CONFIRMED | Fixed, 25383a1 |
| C7 | Order read from the rulebase node; Panorama pre-rules not seen | PARTLY: documented deviation; Panorama out of scope | Documented, 39585f3 |
| C9 | Five mutations survived the suite | CONFIRMED | Five killing tests, 3d34ca2 |
| C10 | Lab suite gaps against 1.6 | PARTLY: P1 traffic and P11 renewal need a workload, a password or a third account | Reachable parts added, 24fd1c4 |
| C11 | P13 stripped prefixed members at any depth | CONFIRMED | Fixed, 0ee4859 |
| C13 | Mistyped context fields raised | CONFIRMED (low) | Fixed, 7529b96 |
| C15 | Requirements outside the module folder; A.4.3 against 1.2 | PARTLY: the V1.21 part refuted | Fixed (b), noted (a), 0a85611 |

Revert proof, round 1:

| Fix | Commit | Red on revert | First failing line |
|---|---|---|---|
| S-N1 | 93437a2 | yes, 1 failed | redaction of 4 MiB did not end within 60 s |
| S-N2 | 2e9b186 | yes, 2 failed | 'VENDOR_ERROR' == 'VALIDATION' |
| S-N3 | 999ae15 | yes, 5 failed | DUMMYHASH found |
| S-N5 | 1dfc403 | yes, 4 failed | long code is not None |
| S-N6 | 10b3ab9 | yes, 1 failed | DEBUG line holds the user name |
| S-N7 | fd13124 | yes, 1 failed | '%2f' form found |
| S-N8 | 566959b | yes, 1 failed | body logged |
| S-I1 | fb139a0 | yes, 8 failed | ::127.0.0.1 accepted |
| C1 | 625ca7c | yes, 6 failed | (True, None) == (False,'CONFLICT') |
| C2 | a4bd6ba | yes, 3 failed | candidate snapshot differs |
| C3 | d77a3ae | yes, 3 failed | retryable False |
| C4 | 810e191 | yes, 2 failed | (True, None) == (False,'CONFLICT') |
| C5 | e658aac | yes, 6 failed | (True,'enforced') == (False,'failed') |
| C6 | 25383a1 | yes, 2 failed | assert False is True |
| C11 | 0ee4859 | yes, 2 failed | DID NOT RAISE BenchError |
| C13 | 7529b96 | yes, 5 failed | ContextError raised |
| C15 | 0a85611 | yes, 1 failed | requirements file missing |

Mutation proof, round 1 (each run on a scratch copy of the whole suite):

| Mutation | Without the new test | With it |
|---|---|---|
| `_in_force` ignores content | survived | killed |
| `activate()` ignores the allow rule above | survived | killed |
| no `ahead_of` check | survived | killed |
| job wait ignores the deadline | survived | killed |
| rulebase "No such node" read as empty | survived | killed |

### Round 2 (HEAD 774ddd6)

| Id | Finding | Refuter verdict | Resolution |
|---|---|---|---|
| R2-S-F1 | CPU work after an answer not bounded: 6.1 s on 1 s, 21.6 s on 5 s, 14.8 s on 5 s | PARTLY (medium; "make the batch proof linear" refuted, no member cap) | Fixed, 91359b4: 0.68 s, 0.62 s, 5.01 s |
| R2-S-F2 | The V1.21 proof does not tie the key to its owner | PARTLY: the module follows the decided text; the device side unverified | No module change; lab checks of both halves of V1.21, e39935f |
| R2-S-F3 | User name of `user_password` can reach results | PARTLY (low; A.5 literal) | Documented for the owner, 70ec5de |
| R2-S-F4 | Name resolution | Same as S-N4 | Documented deviation |
| R2-S-F5 | A refused key answer puts the new key into `error_detail` | CONFIRMED (low) | Fixed, ab7b634 |
| R2-S-F6 | Member lists and refusal details uncapped | PARTLY | Fixed, 9f7ff97 |
| R2-S-F7 | Slash-keeping percent encoding | PARTLY (hardening; normalisation refuted) | 98686f5 |
| R2-S-F8 | IPv4-translated and Teredo forms | PARTLY (private and metadata ranges allowed by decision) | bb73c17 |
| R2-S-F9 | Bench cuts before it redacts; exact-tag check | PARTLY ((c) record dir refuted) | a710cf5 |
| R2-S-F10 | AssertionError re-raised out of public methods, undo skipped | CONFIRMED (low) | 0ca2201 |
| R2-C1 | `activate()` enforced a disabled or narrowed rule | CONFIRMED (high) | 454dcc4 |
| R2-C2 | Unknown narrowing keys ignored | PARTLY (fail-closed allow-list refuted) | db68136 |
| R2-C3 | Lab V1.21 probe passes on any answer | PARTLY (order already first) | e39935f |
| R2-C4 | "No such node" on an object read taken as a settled `CONFLICT` | CONFIRMED | f1d71e7 |
| R2-C5 | Nine mutations survive | CONFIRMED | 276a39a |
| R2-C6 | Lab evidence gaps | PARTLY: P1 traffic and P11 legs out of reach | c5a0de6 |
| R2-C7 | A failed batch proof named no rule | CONFIRMED | 6f49ec8 |
| R2-C8 | Missing-zone name longer than PAN-OS allows | CONFIRMED (note) | cca1f82 |
| R2-C9 | Bench lock release unchecked; P7 shares the run prefix | CONFIRMED (note) | 47dbd33 |
| R2-C10 | Name resolution | Same as S-N4 | Documented deviation |
| R2-C11 | `activate()` object values; order source; staged index | PARTLY: (b) refuted (documented in sow-findings B1 and the verification report) | Documented, b4755c9 |

Revert proof, round 2:

| Fix | Commit | Red on revert | First failing line |
|---|---|---|---|
| R2-S-F1 | 91359b4 | yes, 3 failed | seconds over the limit |
| R2-S-F5 | ab7b634 | yes, 6 failed | key shape leaked |
| R2-S-F6 | 9f7ff97 | yes, 3 failed | (False,'CONFLICT') == (False,'VENDOR_ERROR') |
| R2-S-F7 | 98686f5 | yes, 1 failed | slash-kept form found |
| R2-S-F8 | bb73c17 | yes, 4 failed | ::ffff:0:127.0.0.1 accepted |
| R2-S-F9 | a710cf5 | yes, 4 failed | DID NOT RAISE BenchError |
| R2-S-F10 | 0ca2201 | yes, 1 failed | AssertionError escaped |
| R2-S-F2 | e39935f | yes, 1 failed | DID NOT RAISE BenchError |
| R2-C1 | 454dcc4 | yes, 5 failed | (True, None) == (False,'CONFLICT') |
| R2-C2 | db68136 | yes, 12 failed | (True,'enforced') == (False,'failed') |
| R2-C4 | f1d71e7 | yes, 2 failed | 'failed' == 'in_force_unproven' |
| R2-C7 | 6f49ec8 | yes, 2 failed | [] == ['EP-r-a','EP-r-b'] |
| R2-C8 | cca1f82 | yes, 1 failed | KeyError: 'zone' |
| R2-C9 | 47dbd33 | yes, 3 failed | DID NOT RAISE BenchError |
| R2-C6 | c5a0de6 | yes, collection error | the helpers are the fix |

Mutation proof, round 2: nine mutants (the four `call.deadline = call.overall`
sites, the placement check after the move, the provider absence check, the
missing rulebase node, the pass-rule destination check, nested entries)
survived the suite before 276a39a and are killed by it.

## 6. Gates (HEAD b0c4506, from `palo_alto_panos/`, Python 3.14.6)

```
$ pytest -W error -q
899 passed, 32 deselected in 19.84s
(0 failed, 0 skipped; the 32 deselected are the lab tests, marker `lab`)

$ pytest -W error -q --cov --cov-branch --cov-report=term-missing
src/palo_alto_panos/adapter.py 1109 39 386 17 96%
src/palo_alto_panos/assumptions.py 88 0 4 0 100%
src/palo_alto_panos/classify.py 140 0 66 0 100%
src/palo_alto_panos/contract.py 181 1 16 0 99%
src/palo_alto_panos/redact.py 63 1 30 1 98%
src/palo_alto_panos/translate.py 646 9 252 5 98%
src/palo_alto_panos/transport.py 359 14 84 5 96%
src/palo_alto_panos/xmlapi.py 169 5 56 4 96%
TOTAL 2763 69 894 32 97%
899 passed, 32 deselected in 20.40s

$ mypy --strict src
Success: no issues found in 10 source files
$ ruff check .
All checks passed!
$ black --check -l 88 .
66 files would be left unchanged.
$ flake8 src tests                 (the repository's .flake8)
exit 0
$ flake8 --isolated --max-line-length 88 --extend-ignore E203 src tests
exit 0
$ bandit -r src --severity-level medium
No issues identified.  (Low: 1 below the threshold, B405; 1 nosec B314 with its reason)
$ pytest -m lab --collect-only -q tests/acceptance
32 tests collected
$ semgrep scan --config auto --severity WARNING --severity ERROR --error src
NOT RUN: the rule download from semgrep.dev was refused
(ProxyError: Tunnel connection failed: 403 Forbidden)
```

The repository's `.flake8` ignores E501; the second flake8 run without that
ignore also passes, so every line is at most 88 characters.

## 7. What stays unproven until the lab run, and what the owner decides

Unproven (every item is marked NOT VERIFIED in
`palo_alto_panos/src/palo_alto_panos/assumptions.py` and listed in
`palo_alto_panos/docs/verification-report.md`):

- V1.2 drop-rule keys; V1.3 service resource and body; V1.5 lock answers;
  V1.6 job fields; V1.7 status fallbacks; V1.9; V1.10 name characters; V1.11
  system information field names.
- V1.12 invalid-key answer; V1.13 missing-zone class; V1.14 list paging;
  V1.15 disabled, negate, schedule, `rule-type`, `icmp-unreachable` and the
  narrowing keys; V1.16 node answer shape and empty rulebase; V1.17 move
  no-op; V1.18 job list; V1.19 REST list order; V1.20 on 11.2 and 12.1.
- V1.21: the candidate proof read `<show><admins>` (the session type field
  and the value "API"), whether PAN-OS refuses a partial commit naming another
  administrator, and the job-user read of `<validate><full>`. If PAN-OS does
  not list API-key sessions as assumed, every commit with an API key is
  refused (`VALIDATION`, naming V1.21) until the proof read is replaced; the
  lab test `test_v121_probe` runs first and fails with that message.
- The object read xpath (`.../address/entry`, `.../service/entry`) and its
  answer shape; the request form (fields in the query); the policy-match
  answer shape used by the suite.
- Out of reach of the suite with the lab as given: P1 traffic and traffic log
  (no workload), P11 renewal, role minus one privilege and `close()` re-keygen
  (no password, no third account), PAN-OS 12.1.

For the owner to decide:

1. Name resolution: OD-DEADLINE counts it in the hard bound; `getaddrinfo`
   has no timeout and A.2.11 forbids threads. Amend OD-DEADLINE, or require a
   bounded resolver or an IP literal (documented in
   `palo_alto_panos/docs/sow-findings.md` B5).
2. The user name of `user_password` is kept out of logs but can appear in a
   result when firewall text names the account (B20).
3. A.4.3 "every privilege a read can prove" against 1.2's three requests of
   `health_check` (N1).
4. 1.2's list of match fields should name `rule-type`, `icmp-unreachable` and
   the narrowing keys (B19).
5. The three "do 3" readings in section 2.

## 8. The lab command

From `palo_alto_panos/`:

```
PANOS_LAB_URL=https://<address> PANOS_LAB_CA_FILE=<lab CA PEM> PANOS_LAB_KEY_FILE=<file with the narrow key> PANOS_LAB_WIDE_KEY_FILE=<file with the wide key> pytest -m lab -W error -p no:cacheprovider tests/acceptance
```

The optional variables and their defaults are in the docstring of
`tests/acceptance/test_lab.py` and in `palo_alto_panos/README.md`. The suite
reads the keys only from the two files, never prints them, names every object
`EP-ACCEPT-<run id>`, removes everything it created at the end even after a
failure, never touches another object, and fails (never skips) when a variable
is missing. Nobody may use the wide account during a run. Recordings, the
sanitized before-and-after exports and the comparison are written to
`palo_alto_panos/tests/recordings/lab/<run id>/`, which git ignores.

## 9. Round-1 conformance findings 11 to 21

Added 2026-10-13. Section 4 maps conformance findings 1 to 10 of
`reviews/conformance-palo-alto.md` (round 1, review of 3e1c6b0); this table
maps the other eleven. Every commit named here was checked with
`git log -1 <commit>`. They are commits of the round-2 branch (the head of
pull request 4); `main` carries them squashed in 439b86b, so they are not
ancestors of `main` and are reached through `refs/pull/4/head`.

"On the device" refers to the acceptance runs 3 and 5 of 2026-10-11 on
PAN-OS 11.1.15: 29 of the 33 lab tests passed; the four others were the lock
scenario in its two cases, P8 and the p12 closed-port leg
(`sow/vendor-facts-palo-alto-pan-os-v2.md`, item 12 (e)).

| Finding | Subject | Resolved by | Commit | State |
|---|---|---|---|---|
| 11 | A revoked key answered with REST code 7 becomes `PERMISSION_DENIED` with no renewal | The error table follows OD-ERRTABLE; the answer to a dead key is verification item V1.12, kept as an isolated assumption; P11 counts the key requests | 4bcf7ba, 2938e66 | Partly proven: P11 (authentication) passes on the device; the renewal leg needs a user and password and an expired key, and is not yet lab-proven |
| 12 | With an API key the commit administrator is required and never checked | OD-COMMIT-ADMIN: `commit_admin` required with `api_key`, equal to `username` otherwise, and proved by a read before the first commit (V1.21); the proof reads the `self`-marked entry the lab firewall answers | bbaddfa, e19d8ee | Resolved; V1.21 VERIFIED for the owner of the key on 2026-10-11 |
| 13 | `activate()` reports `enforced` without reading anything back | OD-ACTIVATE: `activate()` lists the managed rules and proves every one; a failed batch is named (OD-BATCH) | e26f83d | Resolved |
| 14 | `list_managed_rules` raises for transient faults | OD-LIST-FAULT: `ListResult`, a fault is `succeeded: false` with no rules | 300099c | Resolved |
| 15 | `verify_status` returns a failed `CONFLICT` for a disabled rule | OD-VERIFY-INPUT: `verify_status` takes the payload and compares every field; a disabled copy is `CONFLICT` with `observed` filled, as A.2.14 now states; the lab suite covers the disabled copy | 0082ac5, 24fd1c4 | Resolved; the edited copy "disabled" passes on the device |
| 16 | A missing zone or log profile will most likely be `VALIDATION`, not `NOT_FOUND` | The error table of OD-ERRTABLE; scenario 9 records what the device answers (V1.13) with a zone name PAN-OS could hold | 4bcf7ba, cca1f82 | Resolved; scenario 9 (missing zone) passes on the device |
| 17 | Two unverified HTTP status mappings live outside `assumptions.py` | The status fallbacks moved to `assumptions.py` under V1.7; every assumption sits in its V1.x block marked VERIFIED, CONTRADICTED or NOT VERIFIED, as the lab confirmed | 4bcf7ba, 887e277 | Resolved |
| 18 | The close test passes when `close()` does nothing | After `close` the adapter must begin its next call with a key request | adca814 | Resolved |
| 19 | An existing pass rule's position is never checked | The position is checked wherever the content is (A.2.14, D3) | 43ed8e1 | Resolved |
| 20 | The integration teardown removes every managed rule on the lab firewall | The clean-up of the lab suite touches only names with the run's own prefix, in the candidate and the running configuration | 2938e66 | Resolved |
| 21 | Small deviations from the PYTHON.md forms and the SOW tables | Every function has a docstring; annotations use the `typing` forms; a style test keeps both | 1ccf8d4 | Resolved |

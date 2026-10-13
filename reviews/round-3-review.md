# Round 3: independent review of the blocked-commit policy

Scope: the six commits of round 3 (d55511a..36d8775 on the head of pull
request 6), which `main` carries squashed as 4ae1386: the diff
`git diff 19cd19e..4ae1386 -- palo_alto_panos`. Contract: the version 2 draft
of the statement of work as updated on 2026-10-13
(`sow/statement-of-work-v2-DRAFT-common-contract-and-palo-alto.md`: A.2.7
OD-COMMIT-BLOCKED, A.2.8, A.2.13, A.7, A.8, 1.3, 1.5, 1.6). Date: 2026-10-13.
Nothing in this review contacted a firewall; every probe ran against the
fake firewall of `palo_alto_panos/tests/fakefw.py` or on 127.0.0.1, with
Python 3.14.6.

## 1. How the review was run

- Two reviewers, started at the same time, neither seeing the other: one
  for conformance against the contract, one for security. Each was told to
  read only the round-3 diff and the contract text, to back every finding
  with a probe it ran, and to change no file of the repository.
- One refuter per finding, told to prove the finding wrong with a probe of
  its own (two refuters each took a pair or a group of closely related
  findings and judged each one separately: S7 and S8; C5 to C9). No
  refuter saw the reviewer's probes or another refuter's work.
- Verdicts: CONFIRMED when the refuter could not refute the finding;
  PARTLY when the behaviour reproduced and the refuter showed that the
  finding overstates the contract breach or its reach; REFUTED when the
  refuter disproved it with evidence. No finding was refuted.
- Each confirmed finding is either fixed, with a regression test that fails
  on 4ae1386, or waits for a stated reason. The fixes are in commit 86454ad
  (with the guard of the next commit); the regression tests are
  `palo_alto_panos/tests/unit/test_round3_review.py`.

## 2. Totals

| | Count |
|---|---|
| Findings | 18 (security S1 to S9, conformance C1 to C9) |
| CONFIRMED | 13 (S1, S2, S3, S4, S5, S9, C1, C2, C3, C4, C5, C7, C9) |
| PARTLY | 5 (S6, S7, S8, C6, C8) |
| REFUTED | 0 |
| Fixed in this round | 15 (S1, S2, S3, S4, S5, S6, S8, S9, C2 part A, C3, C4, C5, C6 test and doc, C7, C9) |
| Resolved after the round by the owner's decision | 2 (S7 and C2 part B, commit e32b0f9) |
| Waiting, with the reason | 3 (C1; C6 lab scenario; C8) |

Several findings are the same defect seen twice: S3 and C2 part A, S4 and
C5, S6 part a and C3, S7 and C2 part B. Each keeps its own row below.

Revert proof: with `adapter.py` and `classify.py` of 4ae1386 put back and the
new test file kept, `pytest tests/unit/test_round3_review.py` gave
`19 failed in 0.24s` (every case of the file at that time; the C6 test,
added after, tests the fake's model and the docs, not a code fix, and
passes on both). With the fixes: `20 passed in 0.12s`.

## 3. Findings

| Id | Finding | Severity | Verdict and evidence of the refuter | Outcome |
|---|---|---|---|---|
| S1 | `committed_for_others` was returned without redaction and without any bound (A.8, OD-SIZE) | medium-high | CONFIRMED. On 4ae1386, under consent, an administrator name equal to the API key or the password came back verbatim (`['FAKE-API-KEY-not-a-real-key']`), a 200,000-character name and 20,000 entries came back whole | FIXED: each name is redacted and cut; an administrator name over 63 characters leaves its line unread, and a list over 10,000 entries or with an unread line withholds the full commit. Tests `test_s1_*` |
| S2 | A rule name chosen by another administrator could hide or misname whose changes the full commit took along | medium | CONFIRMED. The names "To proceed with the operation" and "x modified by bob in z" are legal (63 characters of letters, digits, spaces, hyphens, underscores); the result was `committed_for_others=[]` and `['bob']` while admin2's rule went into force | FIXED: the advice line is skipped only when it equals the device's sentence; the greedy rule part takes the last "modified by <admin> in". Test `test_s2_*` |
| S3 | The full commit was sent when the device's list was empty or no line parsed | medium | CONFIRMED. Unparsed and empty listings each gave `state=enforced committed_for_others=[] full_commits=1` | FIXED: the full commit is withheld and the call behaves as `undo_and_retry`, saying why. Test `test_s3_c2_*` |
| S4 | Device text pushed the policy statement and the "not undone" names out of the 1,024-character `error_detail` | medium | CONFIRMED, and from 10 listed changes on, not 15. keep_staged, missing consent and OD-UNDO-BUDGET text were all cut | FIXED: the policy outcome comes before the device's list, and what stays staged or was not undone is a tail that survives the cut. Tests `test_s4_c5_*` |
| S5 | `repr()` of a rule name re-spelled a secret so that the redaction missed it (A.8) | medium | CONFIRMED. A password holding both quotes, NBSP or DEL, echoed as a rule name, reached `error_detail` nearly whole; the module accepts such a password | FIXED: the rule name is written as it came. Test `test_s5_*` |
| S6 | `committed_for_others` was wrong at two ends of the full commit: null when its fate was unknown, set after "There are no changes to commit." | low-medium | PARTLY. Both reproduce; "nothing tells the caller" overstated (the detail began "full commit:"), and the contract does not literally require the field for an unknown fate | FIXED: set when the full commit may have run, and the detail names whose changes it may have taken along; null after a refusal, after no-changes, after a failed job. Tests `test_s6_*` |
| S7 | Changes staged by a third administrator between the refusal and the full commit are committed and not named | low | PARTLY. Reproduces; the contract fixes the request as `<commit></commit>` and no verified read says afterwards whose changes it took, so the module cannot close it | RESOLVED in e32b0f9 by the owner's decision of 2026-10-13: the consent covers every pending change on the device; `committed_for_others` lists the administrators the device named in its refusal and the result carries `may_include_unlisted: true`. Result type, tests, `docs/integration-notes.md` section 9, README, OD-COMMIT-BLOCKED and A.7 in the version 2 draft and its change log updated |
| S8 | A change an earlier keep_staged call left staged was neither undone nor named by a later `undo_and_retry` call, which said "taken back" | low | PARTLY. Reproduces, also after a plain `activate: false`; the contract does not literally require the names, but the module's own text was false | FIXED: the detail says nothing of the call was staged to take back and names what was left staged, also in `created_objects`. Test `test_s8_*` |
| S9 | A refused full commit was reported as "without ... blocked_commit_consent true" and labelled "commit:" | low | CONFIRMED, and wider: the detail also said no other commit was sent | FIXED: the step is passed through; the detail begins "full commit:" and says the full commit was refused too. Test `test_s9_*` |
| C1 | The P12 lab test accepts TIMEOUT for the closed-port leg when `PANOS_LAB_REFUSING_URL` is not set, so it passes when the behaviour P12 names is absent | blocker | CONFIRMED. With the transport mutated to answer TIMEOUT on a refused connection, the lab test still passed with the variable unset (it failed with the variable set); two offline tests catch the mutation | WAITS for the owner: round 3 accepted TIMEOUT on the owner's instruction (the lab's security group drops). Options: require `PANOS_LAB_REFUSING_URL` (or a port 1 that refuses) and accept UNREACHABLE only, recording a dropping port as an observation not counted for P12; or have the Client amend P12 |
| C2 | `committed_for_others` left out administrators the full commit took along: (A) an unread line dropped its administrator; (B) pending changes the refusal did not list (for example a third administrator's address object) | should-fix | CONFIRMED on both parts; part B in the fake only (whether the device lists object changes is not verified) | Part A FIXED with S3. Part B RESOLVED with S7 in e32b0f9 (owner's decision of 2026-10-13): a change the device did not list is committed under the consent, and the result says so with `may_include_unlisted: true`; test `test_full_commit_takes_an_unlisted_change_along_and_says_so` |
| C3 | A full commit of unknown fate named nobody, while a full-commit job still running named the administrators | should-fix | CONFIRMED (no answer, 503, and an accepted commit without a job id) | FIXED with S6 |
| C4 | A code-13 refusal became LOCKED when a listed rule name held a lock word ("test-commit-lock-rule") | should-fix | CONFIRMED; the refuter found no lock text that starts with the blocked prefix, so the swapped order has no reverse risk | FIXED: the blocked check runs before the lock check. Test `test_c4_*` |
| C5 | The 1,024-character cut removed the "says so" note and the undo outcome | should-fix | CONFIRMED (from about 10 to 12 listed changes) | FIXED with S4 |
| C6 | The P8 keep_staged leg never has the other administrator commit (the lab scenario reverts, the unit test bypasses the fake's code-13 model), and section 9 said a partial commit of the named administrators "does not take it along" | should-fix | PARTLY. The tests prove "reverted", not "committed"; the doc sentence was literally true but hid that the other administrator's own partial commit is refused in the fake's model | FIXED in part: `test_c6_*` has the other administrator's partial commit refused and a commit of all administrators accepted through the fake's commit path, then `enforced`; section 9 corrected. The lab scenario WAITS for a lab run: whether the device refuses the other administrator's partial commit while the module's change is staged is not verified, and P8's wording may need the Client to say "committed or reverted" |
| C7 | README, integration notes and the adapter's docstring still said no full commit exists | should-fix | CONFIRMED | FIXED: all three state the consent exception |
| C8 | A removal refused with code 13 is restored at once, while a lock is retried with backoff first | note | PARTLY. Facts correct; OD-REMOVE-UNDO names a lock and a failed job only, so the retry is not required | WAITS for the Client's reading; the behaviour is recorded in `docs/integration-notes.md` section 9 |
| C9 | Integration notes said "One of the 13 classes of A.7 or BLOCKED_BY_OTHER_ADMIN"; A.7 lists 15 classes, that one among them | note | CONFIRMED | FIXED: the row no longer counts and places the class inside A.7 |

What the two reviewers checked and found conforming: any other value of
either field is VALIDATION before any request, in every method; a full
commit is sent only by `apply_block_rule`, `apply_provider_block` and
`activate()` under the policy with a true bool consent, never by the
removals and never on consent alone; `undo_and_retry` and `keep_staged`
give the states, classes and `created_objects` of OD-COMMIT-BLOCKED;
`verify_status` returns the class and sends no commit; a failed full-commit
job undoes the call and leaves `committed_for_others` null; the parser runs
in linear time on a 4 MiB hostile answer; log lines carry neither the
detail nor the list.

## 4. Gates after the fixes

From `palo_alto_panos/`, at e378cc4 (the fixes and the guard; the commit
that adds this report changes no code). Output as printed; the pytest run
had 0 failed and 0 skipped (`-rs` printed no skip), and the 33 deselected
tests are the lab suite and the retired integration marker.

```
$ python --version
Python 3.14.6
$ pytest -W error -q -p no:cacheprovider -rs
959 passed, 33 deselected in 19.68s
$ mypy --strict src
Success: no issues found in 10 source files
$ ruff check src tests
All checks passed!
$ black --check -q src tests; echo exit $?
exit 0
$ flake8 --config ../.flake8 src tests; echo exit $?
exit 0
$ bandit -r src --severity-level medium
Test results:
	No issues identified.

Code scanned:
	Total lines of code: 5554
	Total issues (by severity):
		Undefined: 0
		Low: 1
		Medium: 0
		High: 0
```

# Version 2 carry-over for Parts 2 to 4

Taken from the version 2 change log (2026-10-10). Each item is a defect fixed in Part 1 that the named part still carries; a builder treats each as a requirement.


The same class of defect as something fixed in Part 1. Named here and not fixed; Parts 2 to 4 are rebuilt later.

Cisco (Part 2):

- 2.2 `apply_block_rule` and `verify_status`: no comparison of content and position (decision D3); `verify_status` reports `enforced` from the name and the deployment state alone.
- 2.2 steps 6 and 7, 2.5 "Deployment request": no state for a deployment that succeeded with the read-back not completed (decision D2); `health_check` does not send the read that the read-back uses.
- 2.2 and 2.6 (C2): a staged rule met again with `activate: true` is not covered (decision D4); C2 demands "no deployment" without that case.
- 2.2 `remove_block_rule`: "objects no other managed rule uses" (builder F28); a failed deployment leaves the deletion staged (builder F20).
- 2.2 and 2.5: no rule for a budget that runs out while the deployment task runs (builder F19), nor for a deployment request that gets no answer (builder F18).
- 2.2 `apply_provider_block`: the position of an existing pass rule is not checked (conformance 19).
- 2.4 sample: names with dots (builder F7, against V2.1); the port object `EP-svc-tcp-443` is referenced and its create is not shown (builder F9).
- 2.5 Idempotency: an empty result of a filter that is not documented as exact is taken for "absent" (M4).
- 2.5 error table: classes by HTTP status alone (403, 404), with no rule for a missing zone against a refused request (builder F6, F30, F35).
- 2.6 role document: "candidates", untested, against the reads the module needs (builder F2).
- 2.6 acceptance: C8 "no write" and C4 "nothing left behind" without a stated proof (conformance 9); C9 injected fault (conformance 1); C10 "as P10" (conformance 10); C11 without the evidence of the renewals (conformance 10); C12 "within the deadline" not measured (conformance 10); C13 names only (conformance 8); C7 failed batch (M5).
- 2.1 "7.4 and later" with tests on "the newest release": an open-ended supported set (builder F10).
- 2.7 "The Builder provides the lab" (OD-LAB).

Fortinet (Part 3):

- 3.2 `verify_status`: `enforced` when a policy of that name exists and is enabled, with no comparison of content or position; a disabled policy is reported as `absent`, which decision D3 makes `CONFLICT` (also F6 of 3.6).
- 3.2 step 5: "compare every field" has no position; `apply_provider_block` does not check the position of an existing accept policy (conformance 19).
- 3.2 `remove_block_rule`: "no other managed policy uses" (builder F28); 3.5 error table sends error -23 (entry is used) on a delete to `VENDOR_ERROR`, where Part 1 now leaves the object without a failure.
- 3.2 `health_check`: does not send the read that the read-back uses (decision D2); 3.2 has no state for a write that succeeded with the read-back not completed.
- 3.3 "List policies": no paging and no test of completeness (builder F8).
- 3.3 "Find a policy by name" with `filter=name==`: an empty result is taken for "absent" before V3.3 is answered (M4).
- 3.4 sample: names with dots (builder F7; no verification item covers the characters of a name); the custom service is referenced and its create is not shown (builder F9); the host mask form is stated in the sample only (builder F36).
- 3.5 error table: HTTP statuses and error numbers joined in one row with no rule for which decides (builder F35).
- 3.6 profile document: a "candidate", untested (builder F2).
- 3.6 acceptance: F4 and F8 without a stated proof of "removed again" and "untouched" (conformance 9); F9 injected fault (conformance 1); F10 "as P10" (conformance 10); F12 "within the deadline" not measured (conformance 10); F13 names only (conformance 8).
- 3.7 "The Builder provides the lab" (OD-LAB).

Check Point (Part 4):

- 4.2 `apply_block_rule` and `verify_status`: no comparison of content and position (decision D3); `verify_status` reports from the name and the installation state alone.
- 4.2 step 7, 4.5 "Installation result": no state for an installation that succeeded with the read-back not completed (decision D2); `health_check` signs in read-only and does not send the read that the read-back uses.
- 4.2 and 4.6 (K2): a published, not installed rule met again with `activate: true` is not covered (decision D4).
- 4.2 `activate`: nothing says what it reads back (OD-ACTIVATE); K7 failed batch (M5).
- 4.2 `apply_provider_block`: the position of an existing accept rule is not checked (conformance 19).
- 4.2 and 4.5: no rule for a budget that runs out while a publish or installation task runs (builder F19), nor for a publish or installation request that gets no answer (builder F18).
- 4.3 "Find a rule by name" with a filter and `limit: 50`: an empty or cut result is taken for "absent" (M4, builder F8).
- 4.4 sample: names with dots (builder F7, against V4.1); the service object is referenced and its create is not shown (builder F9).
- 4.5 "Installation result" and "Locks": a removal that fails after the publish leaves the deletion published and not installed (builder F20).
- 4.6 profile document: "candidates", untested (builder F2).
- 4.6 acceptance: K4 and K8 without a stated proof (conformance 9); no clean-failure criterion with an injected fault at all (conformance 1); K10 "as P10" (conformance 10); K12 "within the deadline" not measured (conformance 10); K13 names only (conformance 8).
- 4.7 "The Builder provides the lab" (OD-LAB).

All three parts: the open decisions of Part A apply to them as they stand (deadline, addresses, TLS, answer size, list fault, provider block identifier, `activate()`, failed batch, the input of `verify_status`). Each part also needs its own statement of how the module decides that a rule above allows the same traffic (A.2.14), of the proof of absence (A.4.6), of which configuration the list reads (A.4.8) and of the privileges a read cannot prove (A.4.3).

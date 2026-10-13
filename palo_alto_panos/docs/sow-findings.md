# Findings about the statement of work, version 2

Builder notes from round 2, against `sow/statement-of-work-v2-DRAFT-common-contract-and-palo-alto.md` (all 16 open decisions DECIDED), its change log, `sow/PYTHON.md`, the fact sheet version 2 and the device facts of 2026-10-09. None of those files was changed. Where the text allowed more than one reading, the module follows the reading most faithful to the contract text; each such choice is listed below with its reason.

## Builder notes

| # | Where | Note | What the module does |
|---|---|---|---|
| B1 | 1.2 (Match on PAN-OS), 1.3, A.2.14, V1.19 | **Source of the rule order in force, on firewalls Panorama does not manage.** Pushed pre-rules and post-rules are not part of the local rulebase node, so this note holds only for a firewall that receives no security rules from Panorama (conformance C7; README and integration notes state the requirement). Section 1.2 says the rules in force are read "with the operational command of 1.3". Two commands could serve: `show running security-policy` (VERIFIED to answer `success` under the role; the form of its answer, and how it gives the order and the index, was not observed: V1.19) and `show config running` with the xpath of the rulebase node (the read 1.3 already requires for the proof of absence and that `health_check` sends). The second returns the rule entries in rulebase order, which is the order of evaluation. | The order in force is taken from the `entry` children of the rulebase node read. `show running security-policy` is never sent. For a rule that is only staged the REST list (candidate order) is used before the commit, and the order in force again after it (`REST_LIST_IN_RULEBASE_ORDER`, NOT VERIFIED). |
| B2 | OD-COMMIT-ADMIN, V1.21 | The proof that the key belongs to `commit_admin` is required "before its first commit in a process". A user and password give the module the key of that user by construction. | The V1.21 read runs only with an API key, once per process for each firewall, key and administrator, held in memory (keyed by a SHA-256 digest of the key, never the key). With a user and password, `commit_admin` must equal `username` and no proof read is sent. The candidate read is `<show><admins></admins></show>` in `assumptions.py`, replaceable in one place. |
| B3 | OD-COMMIT-ADMIN | The decision makes `commit_admin` required with an API key without saying "for the methods that commit". | Required with an API key for every method (the context is validated once, the same way for all methods). This keeps one rule for the Client and refuses a misconfigured context early. |
| B4 | OD-ADDR | "Resolve once inside the deadline ... connect to that same address" does not say what to do when the host resolves to several addresses. | Every resolved address is checked against the policy; the call connects to the first one only, for every request of the call. No fallback to another address. |
| B5 | OD-DEADLINE (name resolution) | `getaddrinfo` takes no timeout and threads are not allowed. | The deadline is checked before and after the lookup: no lookup starts after the deadline, no connection follows a lookup that outlasted it. One lookup in progress is bounded only by the system resolver (glibc: `timeout` and `attempts` of resolv.conf). An IP literal needs no lookup, and the constructor takes a `resolver` with its own timeout. **For the Client to decide:** amend OD-DEADLINE to exempt a name lookup in progress, or make a bounded `resolver` (or an IP literal in `mgmt_url`) required (security item S-N4, conformance C8). |
| B6 | 1.5 (lock rows), OD-ERRTABLE | "Top-level code decides" and the lock rows of the table (a text that names a lock) can disagree when a lock answer carries another code. | A text that names a configuration or commit lock is `LOCKED` whatever the code; it is a condition of the table, applied before the codes. The texts are NOT VERIFIED (V1.5). |
| B7 | A.4.11 | `AuthResult` and `HealthResult` are defined field by field without `vendor_response`. | They carry exactly the fields A.4.11 lists; `vendor_response` is not added. `ListResult` carries it, as OD-LIST-FAULT names it. |
| B8 | OD-BATCH, A.4.9 | OD-BATCH speaks of "a failed activate() job". A commit refused by a lock leaves the batch staged in the same way. | A refused commit (`LOCKED`) in `activate()` is treated like a failed job: the batch stays staged, and every managed rule that is staged and not in force is named in `error_detail` and in `created_objects`. |
| B9 | A.2.8, OD-REMOVE-UNDO | A rule restored after a refused removal is re-created with `POST`. The entry as read carries the firewall's own attributes (`@uuid` and others). | `@` attributes other than `@name`, `@location` and `@vsys` are removed before the `POST`; the restored rule gets a new uuid. Its position is restored before the rule that followed it, or at the bottom. |
| B10 | OD-SIZE | "1,024 characters per returned firewall string". | Every string the module returns from a firewall answer (`error_detail`'s vendor text, `vendor_response.excerpt`, names in `observed` and in the list) is redacted first and then cut to 1,024 characters (the cut carries no mark: the decision asks only for the cut after the redaction). An answer over 4 MiB or a list over 10,000 entries is `VENDOR_ERROR`, never cut and read. |
| B11 | A.3, conformance finding 7 | The repository's `.flake8` lies outside the module and ignores E501. | A `.flake8` in `palo_alto_panos/` (88 characters, E203 ignored) makes `flake8 src tests` from the module folder pass with the line limit, and the isolated command of the brief passes too. |
| B12 | A.7 (`in_force_unproven` after a removal) | A.7 calls the meaning after a removal "a drafting proposal beyond decision D2, for the Client to confirm". | Implemented as written: a removal whose commit finished and whose proof of absence did not complete returns `in_force_unproven`, nothing undone. |
| B13 | A.7, change log N4 | A host name with an empty label or a label over 63 characters passes a host pattern and makes the resolver raise. | The host is encoded (IDNA) when the context is read; failure is `VALIDATION`. |
| B14 | A.4.6 | `verify_status` takes "the rule payload"; a provider block has two rules and a payload `verify_status` does not accept (`exempt_sources`, `pass_rule_name` are unknown fields of a block payload, so `VALIDATION`). | Unchanged. `docs/integration-notes.md` tells the platform to settle a provider block by repeating `apply_provider_block` (it writes nothing when the block is as asked). The Client may want a `verify_provider_block`. |
| B15 | A.4.11, A.7 | `retry_after_seconds` has no type. | An integer number of seconds. |
| B16 | V1.4 (where the XML API fields travel) | The fact sheet says the lab sent the fields in the form body; the device facts do not record the request form. | The module keeps sending `type`, `action` and `cmd` in the query string of a POST (the key in the header), behind `XML_API_FIELDS_IN_QUERY` (NOT VERIFIED). The acceptance suite records which form the device takes. |
| B18 | A.2.14, D3, conformance C1 | An object's value is part of what a rule blocks. When the rule in force matches and an object in force differs while the candidate holds the planned value, the change is staged, not in conflict. | `verify_status` reports `CONFLICT` naming the object (what is in force differs). An apply of a rule already present takes it as not in force: with `activate` true it commits and the read-back compares the objects again (`CONFLICT` naming the object if they still differ); with `activate` false it is `staged`. The object read in force uses the operational read with an object xpath (NOT VERIFIED). |
| B19 | 1.2 (Match on PAN-OS), conformance C5 | The list of fields does not name `rule-type` (universal, intrazone, interzone) or `icmp-unreachable`, yet a rule of another type, or one that answers a drop with ICMP unreachable, blocks other traffic or blocks it differently. | Both are compared: an absent `rule-type` means universal (what the module writes), an absent `icmp-unreachable` means no; any other value is `CONFLICT` naming the field. 1.2's list should name these two. Keys NOT VERIFIED (V1.15). Conformance R2-C2 extends this: `source-device`, `destination-device`, `source-imsi`, `source-imei`, `source-nw-slice` and `target` are never written by the module, and a rule that carries one with a value other than empty or `any` (for `target`, other than a lone `negate: no`) is `CONFLICT` naming the field; 1.2's list should name them too. |
| B20 | A.5, A.8, P12, security item R2-S-F3 | A.5 lists the user name of `user_password` as a secret field. The module keeps it out of every log line (by name and by value), but not out of results: `error_detail` and `vendor_response.excerpt` carry vendor text, which may name the account, and the user name is also the commit administrator, which results and rule descriptions may name. Redacting it by value in results would mangle any text that holds the same letters. | Deviation, **for the Client to decide:** amend A.5 and P12 to exempt results, or have the module redact the user name by whole word in `error_detail` and `excerpt`. |
| B17 | A.2.11, OD-UNDO-BUDGET | After a commit succeeded nothing is undone any more. | The read-back after a successful activation may use the whole deadline (the undo share is released), so a slow read-back is less often `in_force_unproven`. |

## Contract notes

| # | Where | Note |
|---|---|---|
| N1 | A.4.3, 1.2 (health check), conformance C15 (a) | A.4.3 asks `health_check` to prove "every privilege a read can prove", while 1.2 lists three requests (a REST list of rules, system information, the rulebase node read). A read of an address and of a service object would also prove the REST items `objects/addresses` and `objects/services`; the module sends the three requests of 1.2. For the Client to reconcile. |

## Choices in the acceptance suite

| # | Choice | Reason |
|---|---|---|
| T1 | The scenarios live once in `tests/scenarios.py` and run on a bench both against the lab and, in every default run, against `FakeFirewall` (`tests/unit/test_scenarios_offline.py`). | The brief asks that unit and replay tests cover the same logic without a network; running the same functions proves the suite's own logic (bench, recorder, clean-up) before it meets a firewall. |
| T2 | P10 judges traffic with the firewall's `test security-policy-match` (op command, wide key), not with workloads. | No workload or probe command is part of the lab inputs. The command's answer form is NOT VERIFIED; the suite reads the first `rules/entry` by its name attribute, or the text before ";". |
| T3 | P11 uses a key that is not valid (`AUTH_FAILED`, no keygen) and an unknown account (`AUTH_FAILED` after exactly one keygen). | The lab inputs are two API keys; the renewal leg of P11 (a user and password whose key the lab expires) needs a password the suite does not get. It stays covered by the replay test `auth_expired_key.json`, not by a device. |
| T4 | P12's refusing address has no default. | `PANOS_LAB_REFUSING_URL` is required: the lab names a port the firewall refuses (`https://<management address>:8443`), and the closed-port leg accepts `UNREACHABLE` only, never `TIMEOUT` (round-3 finding C1, decided by the owner). |
| T5 | P13 keeps SHA-256 digests of the exports, not the exports. | The whole running configuration holds password hashes and encrypted private keys (device facts). |
| T6 | The second administrator moves and edits rules through REST and takes locks with `request config-lock add` / `request commit-lock add` (op); it commits with a partial commit naming itself. | The same calls the module uses where possible; the lock command forms are NOT VERIFIED and are recorded. |
| T7 | Each scenario removes its own rules in a `finally`; the session finalizer is the safety net and touches only names with the run prefix. | Conformance finding 20. |
| T8 | The `integration` marker stays registered and deselected. | A stray marker of an old branch cannot then run by accident; the pilot's suite is deleted. |

## The version 1 findings and where version 2 settled them

| Version 1 finding | Settled by |
|---|---|
| F1 (list raises) | OD-LIST-FAULT: `ListResult` |
| F2 (role and read-back) | D1 and V1.4 (VERIFIED): `show config running` under `op` |
| F3 (clean failure vs budget) | OD-UNDO-BUDGET |
| F4, F5, F35 (cause codes) | OD-ERRTABLE |
| F6 (XML 403) | 1.5: role text is `PERMISSION_DENIED`, any other 403 `VENDOR_ERROR` (B6 for locks) |
| F8 (paging), F31 (unnumbered items) | V1.14 to V1.19 |
| F12 (`commit_admin`) | OD-COMMIT-ADMIN, V1.21 (B2, B3) |
| F14 (`observed`) | A.7 `observed` |
| F16 (provider id) | OD-PROVIDER-ID |
| F18 (unknown commit) | OD-COMMIT-UNKNOWN |
| F20 (removal undo) | OD-REMOVE-UNDO |
| F25 (TLS option) | OD-TLS: TLS 1.3 only, no option |
| F26 (addresses) | OD-ADDR |
| F32 (staged and activate) | D4 |
| F33, F34 (what is compared; disabled rule) | D3, A.2.14: every match field; a disabled rule is `CONFLICT` with `observed` |
| F36 (host mask) | A.6: host mask equivalence |

The remaining version 1 notes (F7 dots in names, F10 PAN-OS 12.2, F22 ttl format, F37 object description, F40 to F42) are unchanged and still apply.

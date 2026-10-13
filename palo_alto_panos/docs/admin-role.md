# Admin Role profile for the module's administrator

**Status: the role exists on the lab firewall and was measured there (device facts of 2026-10-09, PAN-OS 11.1.15).** The item names and the reads below are VERIFIED on that device. That the module's writes and commits work under it is NOT VERIFIED until the acceptance suite (`tests/acceptance/`) has run.

## Account

- One dedicated administrator, used by the module and by nothing and nobody else. The partial commit names this administrator and commits everything it has staged (statement of work 1.7, OD-COMMIT-ADMIN).
- Type: role-based administrator with a role profile scoped to the device (the lab role is `ep-fw-api`, the lab account `ep-firewall-svc`).
- Credentials: an API key generated for the account (the lab used an API key certificate, so keys are 737 characters long; key lifetime 43200 minutes), or the account's user and password. With an API key, `vendor_options.commit_admin` must name this account; before its first commit in a process the module proves by a read that the key belongs to it (V1.21, NOT VERIFIED; it fails closed when the proof does not hold).

## The role

The role is created with every item written out; anything not listed is `disable` (device facts: a role created through the XML API holds only what is written into it; the lab wrote all 231 web items and all REST items but three as `disable`).

XML API tab (item names VERIFIED, V1.8):

| Item | Setting | Why |
|---|---|---|
| `commit` | enable | The partial commit (`type=commit&action=partial`, naming the module's administrator) |
| `op` | enable | The read of the running configuration (`show config running` with an xpath; decision D1), the job status and job list, system information, the V1.21 proof read |
| `config`, `export`, `import`, `iot`, `log`, `report`, `user-id` | disable | Not used. `config` in particular is not needed: the module never sends `type=config` (decision D1); under this role it is refused with HTTP 403 "API Error: Type [config] not authorized for user role." (VERIFIED) |

REST API tab (item names VERIFIED, V1.8; each item takes enable, read-only or disable):

| Item | Setting | Why |
|---|---|---|
| `objects/addresses` | enable | Read, create, delete address objects |
| `objects/services` | enable | Read, create, delete service objects |
| `policies/security-rules` | enable | Read, list, create, replace, move, delete security rules |
| every other item (90 in all) | disable | Not used. NAT rules, zones and tags answered HTTP 403 under this role (VERIFIED) |

Web interface tab: everything `disable`. In particular `commit` > `commit-for-other-admins` must stay `disable` (it is in the lab role, lab-config.sanitized.xml): the module's partial commit names `commit_admin`, and with this item disabled the key cannot commit another person's changes even if the V1.21 proof were fooled (security item S-N2).

## What this role can read: everything

`op` is not a narrow permission for reading (VERIFIED, device facts): with it alone the account can read the entire running configuration with `show config running` and no xpath, the password hashes of every administrator and the encrypted private keys included. For this role, least privilege means "cannot change the configuration except through the three REST items and a partial commit of its own changes"; it does not mean "cannot read it".

**Treat the module's API key as an administrator secret** of the same weight as a full administrator's password: store it in the Client's secret store, never in a log, a ticket or a repository; rotate it on the same schedule; revoke it (set the account's password hash, which invalidates its key at once, device facts) when it may have leaked. The module redacts it from every log line and result (A.8), sends it only in the `X-PAN-KEY` header and never in a URL.

## The second account of the lab

The lab also holds `ep-fw-api-wide` (the same role plus XML `config`) for the account `ep-firewall-svc-wide`. It is not for the module. The acceptance suite uses its key as "a second administrator": it takes and releases locks, moves and edits rules of its own run, commits its own changes, and answers the V1.21 probe with its own key (to compare with the module's key).

## Least-privilege check (A.9.5)

The narrow role was measured with both keys on 2026-10-09 (device facts, `result-narrow.txt` and `result-wide.txt`): the reads the module uses succeed, `type=config` is refused. The suite's P11 checks a key that is not valid (`AUTH_FAILED`, no keygen) and an unknown account (`AUTH_FAILED` after one keygen). A role with one REST item lowered to read-only was not available as a third key; the class it produces (`PERMISSION_DENIED` by the table of 1.5) stays unproven on a device.

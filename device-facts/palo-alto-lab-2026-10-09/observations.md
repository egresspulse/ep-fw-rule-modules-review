## 10. What the device showed (fill in at the first run)

| Item | Observed |
|---|---|
| Decision on the coverage check (section 1) | Accept the report: the lab is stopped between sessions, not destroyed, so its VPC is reported on every day it exists |
| Whether the listing's free trial applied, and to how many instances | Not known yet: read it in Cost Explorer after the first bill. The subscription was made on 2026-10-09 |
| `ep:ephemeral` was already an active cost-allocation tag | NO: `aws ce list-cost-allocation-tags --tag-keys ep:ephemeral` answered `Inactive` at the first run. It is now activated by Terraform (section 2); spend counts from the activation on |
| Minutes from launch until SSH answered | Port open after 12 minutes; `admin` accepted after 24 minutes |
| SSH host key fingerprint at the first login; whether the console output printed one to compare | RSA 2048, `SHA256:pAsnRVyyKMZwCDHCl+XfsyTC/R2OMKqy5VqFSCDt6NM` (the only key type offered). The console output printed no fingerprint, so the first connection could not be verified |
| Key type accepted for the first login | RSA 4096. ED25519 was not tried |
| Certificate import: unencrypted PEM key accepted, or the passphrase-protected file needed | Neither was needed: the key pair and the signing request were generated on the firewall, and only the signed certificate was imported (section 12) |
| Minimum TLS versions offered by the SSL/TLS service profile | `tls1-0`, `tls1-1`, `tls1-2` (the default), `tls1-3`. Set to TLS 1.3 as minimum and maximum. Before any profile was set, the management interface also accepted TLS 1.2 with `ECDHE-RSA-AES256-SHA` |
| SHA-256 fingerprint of the server certificate in use | `14:24:70:69:98:4D:FF:24:EA:1A:42:95:BA:1A:99:0C:1B:24:E4:2C:62:28:CE:A5:8C:32:A8:D3:4C:34:C6:6D` (valid until 2026-11-09) |
| Where the configuration log is, and that it showed only your own changes after section 5 | Read through the XML API (`type=log&log-type=config`): 13 entries, all by `admin` from the one allowed address |
| Menu names that differ from this runbook on the release in use | Not checked: the first run used SSH and the XML API, not the web interface |
| Both dataplane links up after the first commit, or a reboot needed | Both up with `10.210.0.74` and `10.210.0.138` after the first commit; no reboot |
| DNS: already set from DHCP, or set by hand; an FQDN address object resolves after a commit | The configuration held no DNS server; `10.210.0.2` was set by hand. Resolution of an FQDN address object was not tested |
| Minutes until the test workload appeared in Systems Manager | Online within 9 minutes of the base configuration's commit; its sessions matched `lab-allow-outbound` |
| Exact item names on the role's XML API tab and REST API tab | XML API: `commit`, `config`, `export`, `import`, `iot`, `log`, `op`, `report`, `user-id`. REST API, the three in use: `objects/addresses`, `objects/services`, `policies/security-rules` (each enable, read-only or disable); 90 REST items and 231 web items in all |
| Whether the role could be created without the web interface | Yes, through the XML API, with every item written out (section 12) |
| REST version segment listed at `https://<address>/restapi-doc` | The page redirects to the login. `/restapi/v11.1/` answers |
| Configuration intact after a stop and start | |
| Software price billed while stopped (Cost Explorer, next day) | |
| The Marketplace software charge appears under the tag `ep:ephemeral=paloalto-vmseries-lab` in Cost Explorer | |
| Any charge after teardown with the subscription still active | |
| After a bootstrap (section 11): configuration as exported; certificate, accounts and an earlier API key still valid | |

## 11. S3 bootstrap (built, not wired)

The module can also create a private S3 bucket with the VM-Series bootstrap
layout (`config/init-cfg.txt`, and empty `content/`, `license/`, `software/`)
and an IAM role that can read exactly that bucket: add
`paloalto_lab_enable_s3_bootstrap = true` to `sandbox.auto.tfvars`. Creating them
changes nothing on the firewall.

To make a firewall load its whole configuration at first boot:

1. Configure one firewall by hand (sections 4 to 7), then export its running
   configuration (Device -> Setup -> Operations -> Export named configuration
   snapshot -> `running-config.xml`) into `~/.ssh/ep/paloalto-lab-pki/`, never
   into the repository.
2. Rename the file to `bootstrap.xml` and upload it to `config/` in the bucket.
   It carries password hashes and the whole rule base: upload it from your
   machine, never commit it. The bucket lets only the firewall's own role read
   an `.xml` file under `config/` back, so check the upload with a listing
   (`aws s3 ls`), not with a download.
3. Only then add `paloalto_lab_attach_s3_bootstrap = true`. `[doc]` PAN-OS reads
   the bucket at FIRST boot only, when it is in its factory state, so the
   firewall has to be a new instance. **The plan for this change therefore
   shows the firewall being replaced.** The replaced firewall's root volume,
   with its hand-made configuration, is destroyed; what survives is what is in
   `bootstrap.xml`. Switching the setting off again replaces the firewall once
   more, with an empty one.
4. `[confirm]` After the new firewall has booted, check that its configuration
   is the exported one, then redo section 5's check and section 8: whether the
   certificate, the accounts and a previously issued API key come through a
   bootstrap was not found in the vendor's documentation.

The certificate of section 5 names one address. The module keeps the management
address across a replacement, so the certificate stays valid for it; a lab that
was destroyed and created again gets a new address and needs a new certificate.

## 12. The first run (2026-10-09): what was done, and what the device showed

The first run did sections 4 to 8 over SSH and the XML API instead of the web
interface. The result is the same configuration; three steps are safer this
way and are worth keeping.

**Certificate without exporting a private key.** Section 5 creates the server
key on your machine and sends it through the one unverified session. Instead:

1. Set the temporary `admin` password over SSH (key login).
2. Ask the firewall to create the key pair and a signing request (operational
   command `request certificate generate` with `signed-by external`, ECDSA
   P-256, the management address as an IP attribute).
3. Export the request (`type=export&category=certificate&format=pkcs10`), sign
   it with the lab authority as in section 5, delete the authority's key, and
   import the signed certificate (`type=import&category=certificate`).
4. Create the SSL/TLS service profile, select it, commit, and run section 5's
   check.

The private key never leaves the firewall. What still crosses the unverified
session is the temporary password, exactly as in section 5, and it is replaced
right after the check passes. In that session the client trusted only the
public key it saw first.

**Roles with nothing left open.** A role created through the XML API holds only
what is written into it. The first run read the role's whole schema from the
device and wrote every item: all 231 web items and all REST items but three as
`disable`. Two roles exist:

| Role | XML API | Account |
|---|---|---|
| `ep-fw-api` | `commit` and `op` enabled, the rest disabled | `ep-firewall-svc` |
| `ep-fw-api-wide` | the same plus `config` | `ep-firewall-svc-wide`, kept only to compare the two |

**Stronger API keys.** The device reports key generation "with the deprecated
algorithm" until an API key certificate is configured (Device -> Setup ->
Management -> Authentication Settings). The first run created a self-signed RSA
4096 certificate on the device for it and set a key lifetime of 43200 minutes.
Keys are then 737 characters long instead of 164. Changing that certificate
invalidates every existing key at the commit.

**What the narrow role can and cannot read.** Measured with both keys:

| Request | `ep-fw-api` (narrow) | `ep-fw-api-wide` |
|---|---|---|
| `type=config&action=show`, one rule | HTTP 403, "Type [config] not authorized for user role" | the rule |
| `type=config&action=get`, one rule | HTTP 403, the same message | the rule |
| `type=op`, `show config running` with an xpath to one rule | the rule | the rule |
| The same for a rule that does not exist | status `error`, "No such node" | the same |
| The same with a wrong path | status `error`, "No such node" | the same |
| `type=op`, `show config running` with no xpath | the whole running configuration | the same |
| `type=op`, `show running security-policy` | every rule in force, in order, with its index | the same |
| REST: security rules, addresses, services | 200 | 200 |
| REST: NAT rules, zones, tags | 403 | 403 |

Three consequences:

- A read of the running configuration does not need the `config` feature: the
  operational command with an xpath is enough, so the rule module's role can
  stay at `commit` and `op`.
- A rule that does not exist and a path that is wrong give the same answer.
  Reading the parent node (`.../rulebase/security/rules`) tells them apart: it
  succeeds and lists the rule names.
- **`op` is not a narrow permission for reading.** With it alone the account
  can read the entire running configuration, the password hashes of every
  administrator and the encrypted private keys included. For this role, least
  privilege means "cannot change the configuration", not "cannot read it".
  Treat its API key as a secret of the same weight as an administrator's.

**Other behaviour worth knowing.**

- Setting an account's password hash invalidates that account's API key at
  once, before the commit.
- The device has two built-in accounts besides `admin`: `__vm_series` and
  `__telemetryuser`.
- The first run's configuration, with every password hash, private key and
  certificate removed, is in `paloalto-vmseries-lab-config.sanitized.xml`
  beside this file. The full export stays on the machine of whoever ran the
  session, under `~/.ssh/ep/paloalto-lab-pki/`, and is never committed.

# Admin Role profile for the module's administrator

**Status: not tested.** No firewall was available. The settings below are derived from the statement of work (section 1.6), the vendor fact sheet (item 8) and the requests the module sends. Lines marked ASSUMED rest on a fact nobody has verified; the verification item is named.

## Account

- One dedicated administrator, used by the module and by nothing and nobody else. The partial commit by administrator depends on that (statement of work, 1.7).
- Type: role-based administrator. Role scope: Device, or Virtual System when the firewall has more than one virtual system and the module works in one. ASSUMED that a Virtual System role can run the partial commit and the read of the running configuration; not verified.
- Authentication: local account with a password, or an API key generated for it. Set the API key lifetime (Device > Setup > Management > Authentication Settings) to the customer's policy; an expired key is renewed by the module only when it holds the user and password.

## Steps

1. Device > Admin Roles > Add. Name it, for example `ep-rule-module` (at most 31 characters, documented).
2. Web UI tab: disable everything. The account does not use the web interface.
3. XML API tab:

| Feature | Setting | Why |
|---|---|---|
| Commit | Enable | The partial commit (`type=commit&action=partial`) |
| Operational Requests | Enable | Job status (`type=op`, `show jobs id`), job list, system information |
| Configuration | Enable. ASSUMED needed (V1.4) | The module reads the running configuration with `type=config&action=show`, which is the documented way to read the active configuration. The statement of work does not grant this feature. See the warning below. |
| Report, Log, User-ID Agent, Export, Import | Disable | Not used |

4. REST API tab (item names ASSUMED, V1.8; the vendor's pages list only the categories Objects, Policies, Network, Device):

| Item | Setting | Why |
|---|---|---|
| Objects > Addresses | Enable | Read, create, delete address objects |
| Objects > Services | Enable | Read, create, delete service objects (resource ASSUMED, V1.3) |
| Policies > Security Rules | Enable | Read, list, create, change, move, delete security rules |
| Everything else | Disable | Not used |

5. Device > Administrators > Add: the account, Administrator Type "Role Based", the profile above.
6. Commit.

## Warning: the Configuration feature widens the role

The statement of work (1.6) fixes the XML API tab at "Commit and Operational Requests enabled, everything else disabled". The only documented call that reads the running configuration, as distinct from the candidate configuration, is `type=config&action=show`. If that call needs the XML API feature "Configuration", then:

- the role of the statement of work cannot pass the read-back of A.2.6, and
- enabling "Configuration" also permits configuration changes through the XML API (the feature has Enable and Disable only, no read-only setting), which is more than the module needs.

Two ways out, to be settled in the lab (V1.4):

1. An operational command that reads one rule from the running configuration (for example `show config running` with an xpath). It would need only "Operational Requests". It is in no vendor page read for this module. If it works, change `running_rule_query` in `assumptions.py` and set Configuration back to Disable.
2. Accept "Configuration: Enable" and record the wider privilege as a known exposure of the account.

## Least-privilege test (A.9.5, P11)

The integration test `test_p11_authentication` signs in with a second account (`PANOS_LAB_LOW_USER`) whose role is the one above minus one privilege and expects `PERMISSION_DENIED`. Suggested removed privilege: "Policies > Security Rules" set to Read Only. Not run.

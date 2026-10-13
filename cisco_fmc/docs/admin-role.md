# The Management Center user role of the module (A.9.5, Part 2 section 2.6)

Status: CANDIDATE, NOT VERIFIED. No Management Center has been used by this
build. The permission names below are those the vendor documents for each
endpoint (fact sheet 7, QSG-70-OBJ); that this set is the smallest one that
passes the acceptance suite on 7.4 and later is not proven. The acceptance
suite proves it when it runs with an account that holds exactly this role.

## The account

- One local user for the module, used by the module alone: the vendor
  states that an account used by the web interface and the API at the same
  time is logged out without warning (Part 2, 2.3; `docs/sow-findings.md`
  F31). Nobody signs in to the web interface with it.
- Authentication: the user and password in the module's context
  (`credentials.kind = user_password`, the only kind of Part 2).
- Domain: the domain that holds the access control policy; the module uses
  the `DOMAIN_UUID` of the token answer unless `vendor_options.domain_uuid`
  names one.

## The role

Create a custom user role (System > Users > User Roles > Create User
Role) with these permissions and nothing else:

| Permission (as the vendor names it) | Needed for | Endpoints |
|---|---|---|
| Object Manager > Modify Object Manager (with Object Manager) | Reading, creating and deleting the Host, Network, FQDN and port objects | `object/hosts`, `object/networks`, `object/fqdns`, `object/protocolportobjects`, `object/securityzones` (read) |
| Policies > Access Control > Access Control Policy > Modify Access Control Policy (with Access Control Policy) | Reading the policy, its rules, categories and lock state; creating, changing and deleting rules | `policy/accesspolicies`, `.../accessrules`, `.../categories`, `policy/operational/policylocks` (read) |
| Deploy Configuration to Devices | Reading the deployable devices and their pending changes; requesting a deployment | `deployment/deployabledevices`, `deployment/deploymentrequests` |
| Modify Devices/Deployment | Reading the deployment task | `job/taskstatuses` |

Not granted, on purpose:

- "Override Access Control Policy Lock": the module never overrides a lock
  (A.2.7). Without it a lock held by a person cannot be broken even by
  mistake.
- Any permission on users, platform settings, intrusion, SSL, identity,
  prefilter or NAT policies (Part 2, 2.7 out of scope).

Open (NOT VERIFIED): which permission the device record read and the server
version read of `health_check` need (`assumptions.DEVICE_RECORDS_PATH`,
`assumptions.SERVER_VERSION_PATH`); whether the policy lock read needs more
than Access Control Policy read; and whether predefined roles map as the
fact sheet says (Network Admin is the smallest predefined role that covers
objects, policy edit and deploy).

## Less privilege gives PERMISSION_DENIED (A.9.5)

A request the role does not allow is answered HTTP 403, which the module
returns as `PERMISSION_DENIED`, not retryable (`classify.py`; unit test
`test_health.py::test_a_refused_read_is_permission_denied`). The lab proof,
a run with one permission removed, is not in the lab suite (it needs a
second account; `docs/sow-findings.md` F29) and stays open.

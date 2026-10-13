# cisco_fmc: rule module for Cisco Secure Firewall Management Center

The module turns one block decision of the Rules Engine into one access rule
in an access control policy of a Management Center, deploys it to the
managed Threat Defense devices, proves the result, and removes it on
request. It implements the plug-in interface of Part A of the statement of
work (version 2) for Part 2 (Cisco). Python 3.14, standard library only at
run time. It contacts nothing but the Management Center named in the
context.

Status: built and unit-tested against a fake Management Center modelled
from the vendor fact sheet. No Management Center has been contacted; every
vendor value the documentation does not settle is in
`src/cisco_fmc/assumptions.py` and `docs/verification-report.md`.

## Layout

| Path | What |
|---|---|
| `src/cisco_fmc/adapter.py` | `CiscoFmcAdapter`: every method of A.4, the order of requests |
| `src/cisco_fmc/translate.py` | Pure translation: context and payload validation, bodies, reading answers, comparisons |
| `src/cisco_fmc/classify.py` | The error table of 2.5 |
| `src/cisco_fmc/transport.py` | HTTPS on `urllib`: TLS 1.3 only, CA pinning, no redirect, no proxy, the deadline as a hard bound, retries of A.7 |
| `src/cisco_fmc/redact.py` | The one redaction function (A.8) |
| `src/cisco_fmc/contract.py`, `limits.py` | The result types of Part A; the ceilings of OD-SIZE |
| `src/cisco_fmc/assumptions.py` | Every unsettled vendor value, by verification item |
| `tests/fakefmc.py` | The fake Management Center |
| `tests/unit/` | Unit tests, replay tests, mutation-killing tests |
| `tests/synthetic.py`, `tests/recordings/synthetic/` | Synthetic recordings (marked SYNTHETIC) |
| `tests/mutation_probes.py` | The twelve mutation probes of A.9 |
| `tests/acceptance/` | The lab suite, marked `lab`, deselected by default |
| `docs/` | This file, the design, the integration notes, the findings on the statement of work, the verification report, the user role |

## Use

```python
from cisco_fmc import CiscoFmcAdapter, Context

adapter = CiscoFmcAdapter(deadline_seconds=300.0)
ctx = Context.from_mapping({
    "vendor": "cisco_fmc",
    "mgmt_url": "https://fmc.example.net",
    "credentials": {"kind": "user_password", "username": "...", "password": "..."},
    "ca_pem": "-----BEGIN CERTIFICATE-----\n...",
    "managed_prefix": "EP-",
    "placement": {"mode": "top"},
    "vendor_options": {"access_policy": "Branch-ACP", "target_devices": ["ftd-1"]},
})
result = adapter.apply_block_rule(ctx, payload)   # payload of A.6
```

A deployment to a Threat Defense device takes minutes; set the deadline of
the adapter (OD-DEADLINE) to cover it, or expect `activating` and settle
with `verify_status`.

## Configuration

Constructor arguments: `deadline_seconds` (default 30), `undo_share`
(default 0.2), `retry_after_seconds` (default 900), `address_allow_list`
(OD-ADDR), `resolver`, and the clock, sleep and jitter seams for tests.

Context keys (A.5): `vendor` (`cisco_fmc`), `mgmt_url` (`https://host[:port]`
only), `credentials` (`user_password` only), `ca_pem`, `managed_prefix`
(default `EP-`, at most 32 characters), `placement` (`top`, `before` with
`anchor`, `container` with `container`), `vendor_options`, `request_id`.
Any other key is `VALIDATION`, `deadline_seconds` included.

`vendor_options`:

| Key | Default | Meaning |
|---|---|---|
| `access_policy` | required | Name of the access control policy |
| `target_devices` | required | Names of the devices the policy is deployed to |
| `domain_uuid` | the `DOMAIN_UUID` of the token answer | Domain that holds the policy |
| `source_zones`, `destination_zones` | none | Names of existing security zones |
| `dns_resolution` | `IPV4_AND_IPV6` | `dnsResolution` of an FQDN object |
| `deploy_policy` | `own_only` | `own_only`, `deploy_all` (only with the consent below), `stage_only` |
| `blocked_commit_policy` | `undo_and_retry` | `undo_and_retry`, `keep_staged`, `full_commit_with_consent` (Part A, OD-COMMIT-BLOCKED) |
| `blocked_commit_consent` | `false` | Must be `true` for a deployment that carries other users' changes |

## Request sequence of each method

All paths under `/api/fmc_config/v1/domain/{domain}` unless named.

- Every call: `POST /api/fmc_platform/v1/auth/generatetoken` (Basic) when no
  token is held; `POST .../refreshtoken` before 25 minutes; a new token after
  three refreshes; one new token on a 401 mid-call.
- `apply_block_rule`: `GET policy/accesspolicies` (complete, paged; the name
  compared exactly); `GET policy/operational/policylocks`; `GET
  .../accessrules?expanded=true` (complete list); for each object `GET
  object/<kind>?filter=nameOrValue:<name>` and `POST object/<kind>` when
  missing; zones (`GET object/securityzones`) and the category list when
  configured; `POST .../accessrules?insertBefore=<index>` or
  `?category=<name>`; `GET .../accessrules` again (content and position);
  with `activate: true`: `GET deployment/deployabledevices?expanded=true`
  (who made each pending change), `POST deployment/deploymentrequests`,
  `GET job/taskstatuses/{id}` until it ends, then the rule list and the
  deployable devices again (the read-back).
- `apply_provider_block`: the same, with a BLOCK rule of no source and an
  ALLOW pass rule inserted at the deny rule's index; a changed exempt list
  is one `PUT` of the pass rule; an empty list deletes it.
- `remove_block_rule` (by UUID) and `remove_provider_block` (by names):
  the rule list, `DELETE` of the rules, `GET` and `DELETE` of each managed
  object no rule references any more, the deployment, the proof of
  absence.
- `verify_status`: the rule list, the objects by name, the deployable
  devices. Read-only.
- `list_managed_rules`: the complete rule list.
- `activate`: the rule list, the deployment, the proof of every managed rule.
- `health_check`: the token, `GET /api/fmc_platform/v1/info/serverversion`,
  the policy list, `GET devices/devicerecords`, the rule list and the
  deployable devices. Read-only.
- `close`: nothing is sent; the tokens are forgotten.

## The three deployment behaviors

A REST deployment deploys every pending change of a device, other users'
included; selective deployment is not available through the REST API
(2.5). Before it deploys, the module reads who made each pending change of
the target devices.

- `own_only` (default): only the module's own changes pending: it deploys.
  Another user's change pending: the deployment is withheld with
  `ACTIVATION_BLOCKED`, `retryable: true`, the users named; then
  `blocked_commit_policy` decides: `undo_and_retry` takes the call's change
  back (`state: failed`), `keep_staged` leaves it (`state: staged`), and
  `full_commit_with_consent` with `blocked_commit_consent: true` deploys and
  names the users in `committed_for_others` with `may_include_unlisted`.
- `deploy_all`: deploys whatever is pending; accepted only with the consent
  of OD-COMMIT-BLOCKED (`docs/sow-findings.md` F2).
- `stage_only`: never deploys. `activate: true` and `activate()` are
  `VALIDATION`; `verify_status` reports `enforced` once someone's
  deployment has brought the devices up to date.

## Failure handling

- Every write registers its undo first; a call that fails before a
  deployment was accepted undoes in reverse order inside the share of the
  deadline kept for it (OD-UNDO-BUDGET); what could not be undone is named
  in `error_detail` and `created_objects`.
- A deployment request with no readable answer is not repeated and nothing
  is undone: `retry_after_seconds` is set.
- A task still running at the deadline is `activating` with the task id.
- A task that ends in failure is `ACTIVATION_FAILED`; the call's own change
  is undone; `activate()` leaves the batch staged and names it.
- A successful task whose read-back does not complete is
  `in_force_unproven`; nothing is undone.

## Limits

- Names: letters, digits, dots, hyphens, underscores, at most 64
  characters (V2.1 NOT VERIFIED); comment at most 1,024 characters.
- At most 100 exempt sources in a provider block.
- Answers over 4 MiB, lists over 10,000 entries: `VENDOR_ERROR`; returned
  strings are cut to 1,024 characters after redaction (OD-SIZE).
- The module's own request count: 120 a minute per Management Center.
- A new block rule does not end established connections (2.5).

## Tests

From `cisco_fmc/`, in a virtual environment made with Python 3.14 and the
tools of `requirements-dev.txt`:

```
pytest -W error -q -p no:cacheprovider          # unit and replay tests; the lab suite is deselected
python tests/synthetic.py                      # rewrite the synthetic recordings
python tests/mutation_probes.py                # the twelve mutation probes of A.9
mypy --strict src; ruff check .; black --check -l 88 .; flake8 --config ../.flake8 src tests
bandit -r src --severity-level medium
```

## The lab suite

`tests/acceptance/` drives a real Management Center. It is marked `lab`,
deselected by default, and never skips: with the marker selected and a
variable missing, every test fails with the list of what is missing.

```
FMC_LAB_URL=https://<address> FMC_LAB_CA_FILE=<CA PEM> \
FMC_LAB_USER_FILE=<file with the user name> FMC_LAB_PASSWORD_FILE=<file with the password> \
pytest -m lab -W error -p no:cacheprovider tests/acceptance
```

Optional: `FMC_LAB_POLICY` (default `EP-Lab-Policy`), `FMC_LAB_DEVICES`
(comma-separated, default `ftd-1`), `FMC_LAB_CATEGORY` (default
`EP-Lab-Category`), `FMC_LAB_DEADLINE_SECONDS` (default 600),
`FMC_LAB_REFUSING_URL` (default the lab host on port 1; it must
refuse, not drop), `FMC_LAB_RECORD_DIR`. The user and password are read
only from their files (one trailing line break removed), never printed,
logged or put in a URL. Every rule and object the suite makes is named
`EP-ACCEPT-<run id>-...`; the session clean-up removes all of it through the
module and touches nothing else. The C6 test reads the rule list in pages
of 10 (it lowers `assumptions.PAGE_LIMIT` for itself) so that 26 rules
need three pages. The address of `FMC_LAB_REFUSING_URL` must not be a
loopback, link-local or other address the fixed rule of OD-ADDR refuses.

## Building the lab

A virtual Management Center (7.4, and the newest release you can license)
and one virtual Threat Defense device registered to it, with an access
control policy assigned to the device (its name in `FMC_LAB_POLICY`) that
holds a category named as in `FMC_LAB_CATEGORY`, DNS
configured in the device's platform settings, and a dedicated user with
the role of `docs/admin-role.md`. The Management Center's certificate must
be signed by the CA in `FMC_LAB_CA_FILE` and match the host of
`FMC_LAB_URL`.

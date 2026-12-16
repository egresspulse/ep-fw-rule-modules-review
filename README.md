# Firewall rule integration modules

Private working repository for vendor plug-in modules that create, verify and
remove firewall drop rules. One independent Python module per vendor, built
against a written statement of work. Delivery order (SOW A.10): Palo Alto
Networks, then Cisco, then Fortinet, then Check Point; work on a module starts
when the previous one is accepted.

## Layout

| Path | Content |
|---|---|
| `sow/statement-of-work-v2-DRAFT-common-contract-and-palo-alto.md` | The statement of work, version 2 (binding): Part A (the common contract for every module) and Part 1 (Palo Alto Networks PAN-OS) |
| `sow/statement-of-work-v2-change-log.md` | What changed in version 2, and the decisions taken (D1 to D4 and others) |
| `sow/statement-of-work-part-2-cisco-v1.md` | Part 2 (Cisco Secure Firewall Management Center), version 1; binding where it does not contradict Part A |
| `sow/version-2-carry-over-parts-2-to-4.md` | Defects fixed in Part 1 that Parts 2 to 4 still carry; each is treated as a requirement |
| `sow/vendor-facts-palo-alto-pan-os-v2.md` | Vendor facts for PAN-OS with their sources (version 2) |
| `sow/vendor-facts-cisco-management-center.md` | Vendor facts for the Cisco Management Center with their sources |
| `sow/statement-of-work-common-contract-and-palo-alto.md`, `sow/vendor-facts-palo-alto-pan-os.md` | Version 1 of the statement of work and the PAN-OS fact sheet, kept for history; superseded by the version 2 files |
| `sow/PYTHON.md` | The Python coding conventions the statement of work makes binding |
| `palo_alto_panos/` | The PAN-OS module: `src/`, `tests/` (unit, replay, lab acceptance, synthetic recordings), `docs/`, `README.md`, `requirements-dev.txt` |
| `cisco_fmc/` | The Cisco Management Center module: `src/`, `tests/` (unit, replay, mutation probes, lab acceptance, synthetic recordings), `docs/` (`docs/README.md` with the module's commands, design, SOW findings F1 to F32, verification report, candidate role), `requirements-dev.txt` |
| `device-facts/` | What the lab devices showed, one folder per lab session |
| `requirements-dev.txt` | Includes the `requirements-dev.txt` of every module |
| `.semgrepignore` | Replaces semgrep's built-in ignore list (which skips `tests/` folders) and lists nothing, so the semgrep gate scans the tests too |
| `reviews/` | Review reports, one file per review; index in `reviews/README.md` |
| `CONTRIBUTING.md` | The rules every change follows |

## State of the modules

- `palo_alto_panos`: built and reviewed through round 3. What the lab showed on
  2026-10-09 is built in; every other vendor fact is isolated in
  `palo_alto_panos/src/palo_alto_panos/assumptions.py`.
- `cisco_fmc`: round 1 built (pull request 12). No request has reached a
  Management Center yet: every vendor fact is DOCUMENTED or NOT VERIFIED in
  `cisco_fmc/docs/verification-report.md` and isolated in
  `cisco_fmc/src/cisco_fmc/assumptions.py`.

In both modules the recordings under `tests/recordings/synthetic/` are
synthetic, and the lab acceptance suite (`tests/acceptance/`, marker `lab`) is
deselected by default and never skipped; its one command is in
`palo_alto_panos/README.md` and `cisco_fmc/docs/README.md`.

## Running the gates

Python 3.14. From the module's folder (`palo_alto_panos/` or `cisco_fmc/`):

```
python3 -m venv ../venv && . ../venv/bin/activate
pip install -r requirements-dev.txt
pytest -W error -q
pytest -W error -q --cov --cov-branch --cov-report=term-missing
mypy --strict src
ruff check .
black --check -l 88 .
bandit -r src --severity-level medium
semgrep scan --config auto --severity WARNING --severity ERROR --error src tests
```

flake8, per module (unchanged from each module's own gate list):

```
# palo_alto_panos/
flake8 src tests
flake8 --max-line-length 88 --extend-ignore E203 --isolated src tests
# cisco_fmc/ (reads cisco_fmc/.flake8, which enforces E501)
flake8 src tests
```

`cisco_fmc` adds its mutation probes: `python tests/mutation_probes.py`.
`semgrep` is the natively installed binary, not a Python package: it is not in
any `requirements-dev.txt`. It must be on `PATH` (the gate fails when it is
missing). It scans only files git tracks, so run it after `git add`. Its
built-in ignore list skips `tests/` folders; the repository's `.semgrepignore`
replaces that list, so inside the repository the gate scans `src` and `tests`. Its version and the
`--config auto` rule set are not pinned, so every review report records the
semgrep version and the date of the run: run the scan above once more with
`--json` added and read its `version` field.

## Rules of this repository

See `CONTRIBUTING.md`. In short: no credential, key, certificate or lab capture
is ever committed; ASCII only in every file; changes arrive on a branch and a
pull request, and nothing is pushed straight to the default branch.

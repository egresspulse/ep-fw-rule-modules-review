# Firewall rule integration modules

Private working repository for vendor plug-in modules that create, verify and
remove firewall drop rules. One independent Python module per vendor, built
against a written statement of work.

## Layout

| Path | Content |
|---|---|
| `sow/statement-of-work-common-contract-and-palo-alto.md` | The statement of work: Part A (the common contract for every module) and Part 1 (Palo Alto Networks PAN-OS). Working draft |
| `sow/PYTHON.md` | The Python coding conventions the statement of work makes binding |
| `sow/vendor-facts-palo-alto-pan-os.md` | Vendor facts for PAN-OS with their sources, and the items that were not verified |
| `palo_alto_panos/` | The PAN-OS module: `src/`, `tests/` (unit, replay, lab acceptance, synthetic recordings), `docs/`, `README.md`, `requirements-dev.txt` (its test and lint tools, pinned) |
| `requirements-dev.txt` | One line that includes `palo_alto_panos/requirements-dev.txt` |
| `reviews/` | Review reports, one file per review |

## State of the PAN-OS module

Built and tested without a lab firewall. No request has reached a PAN-OS
device. What the lab showed on 2026-10-09 is built in; every other vendor fact
is isolated in `palo_alto_panos/src/palo_alto_panos/assumptions.py`, the
recordings under `palo_alto_panos/tests/recordings/synthetic/` are synthetic,
and the lab acceptance suite (`palo_alto_panos/tests/acceptance/`, marker
`lab`) is deselected by default and never skipped; see
`palo_alto_panos/README.md` for its one command.

## Running the gates

Python 3.14. From `palo_alto_panos/`:

```
python3 -m venv ../venv && . ../venv/bin/activate
pip install -r requirements-dev.txt
pytest -W error -q
pytest -W error -q --cov --cov-branch --cov-report=term-missing
mypy --strict src
ruff check .
black --check -l 88 .
flake8 src tests
flake8 --max-line-length 88 --extend-ignore E203 --isolated src tests
bandit -r src --severity-level medium
semgrep scan --config auto --severity WARNING --severity ERROR --error src
```

## Rules of this repository

- No credential, key, certificate or lab capture is ever committed.
- ASCII only in every file.
- Changes arrive on a branch and a pull request; nothing is pushed straight to
  the default branch.

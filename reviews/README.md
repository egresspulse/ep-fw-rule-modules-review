# Reviews

One Markdown file per review. Findings carry a file and a line.

## Reports

| Report | Round | Date | Of what |
|---|---|---|---|
| `conformance-palo-alto.md` | Round 1 | 2026-10-10 (run 01:39 to 01:52 UTC, section 5 of the report) | Conformance of `palo_alto_panos` at 3e1c6b0 against version 1 of the statement of work |
| `security-palo-alto.md` | Round 1 | 2026-10-12 (date of its commit, 1514ad8; the report itself carries no date) | Security of `palo_alto_panos/src` at 3e1c6b0; its proof tests are in `security-poc/` |
| `round-2-report.md` | Round 2 | 2026-10-11 (commit f219af5); section 9 added 2026-10-13 | The module against version 2 of the statement of work: decisions applied, fixes, two internal review rounds, gates; section 9 maps round-1 conformance findings 11 to 21 |
| `round-3-review.md` | Round 3 | 2026-10-13 | Independent conformance and security review of round 3 (the blocked-commit policy and the p12 closed-port leg, 19cd19e..4ae1386) |

## Other files

| Path | Round | What |
|---|---|---|
| `security-poc/` | Round 1 | The proof tests of the security review, one per item (F1 to F5, NV) |

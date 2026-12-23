# Workflow and evidence gates

Stage mechanics — owner roles, hard checks, required artifacts and resumable state — are implemented by `auditctl.py` and documented in `docs/ORCHESTRATION.md`.

| Stage | Action | Mandatory output | Exit condition |
|---|---|---|---|
| 0. Environment | Doctor, tool versions, self-tests | CLI inventory | Self-tests green; resource envelope recorded |
| 1. Scope | Read official rules, in-scope assets and exclusions | target.json + scope notes | Explicit permission and allowed assets independently reviewed |
| 2. Provenance | Clone source, pin full SHA, confirm repo origin, check fixes | baseline.json | `gate`/`freeze` pass; deployment mapping recorded as separately verified or unknown |
| 3. Recon (code-only) | Entry points, privilege transitions, dependencies, money flows | attack-surface.md | Critical paths mapped |
| 4. Threat model | Asset, trust boundary, invariants and failure conditions | invariants.md | At least one testable hypothesis per critical boundary |
| 5. Candidate triage | Registered offline scans (`scan-semgrep`, `scan-codeql`, `scan-slither`) + manual review + version history | hypothesis notes, scanner evidence | Repro path identified, known false positives rejected; scanner leads stay `CANDIDATE` until reproduced |
| 6. Local PoC | Sandboxed, deterministic tests on pinned source | poc and logs | Positive & negative control; repeatable, no live targets |
| 7. Patch | Minimal fix and regression | before/after test evidence | PoC fails as expected after patch; legitimate behavior preserved |
| 8. Duplicate | Search repository issues, advisories, PRs and fixes | duplicate analysis | Existing fixes and duplicate disclosures considered; disclosure duplication cannot be guaranteed |
| 9. Report | Impact, prerequisites, root cause, steps, evidence | F-xxx.md, report | Claims match measured evidence; submit via permitted channel only |

## Test quality checklist

- Real production code or pinned released source (not recreated hand-wavy logic).
- Deterministic test initialization and exact commit.
- At least one positive reproduction and one negative control.
- Repeatability evidence across clean setup where practical.
- Explicit attack assumptions and privileges.
- No claim of production exploitability without deployment evidence.
- Severity follows program policy, not guessed from a lab test.

## Local evidence convention

`workspaces/<slug>/` contains `repo/`, `notes/`, `poc/`, `evidence/`, `findings/`, `snapshots/`, `reports/`. Keep raw secrets and personal data out of evidence. Use `python3 auditctl.py checkpoint <slug> <stage> --note "..."` regularly. Evidence stays local by default.

## Registered scanners

`python3 auditctl.py scan-semgrep|scan-codeql|scan-slither <slug>` is available to
the runner roles only and requires a passing scope gate plus a frozen baseline that
matches a clean `HEAD`. Runs write hash-stamped evidence under
`workspaces/<slug>/evidence/scanners/`; `python3 auditctl.py scan-status <slug>`
re-verifies it. Scanner hits are `CANDIDATE` leads with `NOT_A_SEVERITY_CLAIM` and
never satisfy a reproduction or regression gate on their own. See
`docs/SCANNERS.md`.

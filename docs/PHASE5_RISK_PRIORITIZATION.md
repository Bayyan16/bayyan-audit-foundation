# Risk-first audit prioritization workflow (Phase 5)

Prioritization answers **what to test next**, not **how severe a bug is**.
Severity is only assigned from the program's policy and measured impact.

## 1. Invariant catalog

`config/prioritization.json` maps each ecosystem to the invariants worth testing:

- **web/api** - authentication boundary, authorization boundary, privilege
  escalation, sensitive data access, server-side input validation
- **evm** - asset conservation, access control, withdrawal accounting,
  liquidation/oracle dependencies, upgrade/proxy authorization
- **solana** - signer requirements, account owner validation, PDA authority, CPI
  trust boundaries, account lifecycle/state invariants
- **rust** - privilege boundaries, state-machine transitions, unsafe trust
  assumptions, cross-module authorization

A custom invariant is accepted only with an `invariant_description`; it is flagged
as outside the declared catalog.

## 2. Scoring

Each hypothesis is scored 0-3 on six factors with fixed weights (sum 100):

| Factor | Weight | Direction |
|---|---|---|
| `asset_impact` | 30 | higher = more value at risk |
| `privilege_required` | 15 | inverted: 3 = unprivileged attacker |
| `reachability` | 20 | higher = realistic attacker path |
| `deployment_relevance` | 15 | higher = evidence the code is deployed as analyzed |
| `reproduction_feasibility` | 10 | higher = deterministic isolated control is feasible |
| `duplicate_risk` | 10 | inverted: 3 = likely already known/fixed |

`score = Σ weight × (inverted ? (3-v)/3 : v/3)`, rounded to one decimal. Tiers:
`P1_RESEARCH_FIRST` >= 70, `P2` >= 55, `P3` >= 40, otherwise `P4_DEFER`.

## 3. Evidence rules

- Any non-inverted factor scored >= 2 needs a workspace evidence reference that
  resolves to an existing file (or `path#Lx-Ly`).
- References may not contain home paths; a missing file blocks the hypothesis.
- A permission/path error is a blocker, never a warning.

## 4. Severity guardrails

A `claimed_severity` is rejected (and surfaced as a blocker) unless:

1. the target declares a program severity policy reference,
2. status is at least `LOCALLY_REPRODUCED`,
3. a `severity_basis` maps the finding to the program policy,
4. `notes/poc-log.md` records both positive and negative controls,
5. PoC artifacts exist under `poc/`,
6. `notes/regression.md` exists for `REGRESSION_CONFIRMED` or higher.

No severity is inferred from a scanner alert, a public repository or a lab test.

## 5. Duplicate and fix handling

- `known_fix_ref` adds a warning and caps the tier at `P4_DEFER`.
- `duplicate_status: duplicate | fixed_in_head` excludes the hypothesis from the
  ranked list and records the reason in `excluded`.
- Absence of a public report never proves novelty; document search limits.

## 6. Commands and files

```bash
python3 auditctl.py prioritize example-target --template   # scaffold notes/hypotheses.json
python3 auditctl.py prioritize example-target              # table + exit 2 if blocked
python3 auditctl.py prioritize example-target --write --json
```

- Input: `notes/hypotheses.json` (schema `bayyan.hypotheses.v1`)
- Derived output: `notes/prioritization.json`
- Run during the `hypothesis` stage after `notes/invariants.md` and
  `notes/attack-surface.md` exist; feed the ranked list into PoC planning.

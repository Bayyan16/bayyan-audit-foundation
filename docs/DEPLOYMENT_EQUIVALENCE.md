# Deployment equivalence checklist (Phase 5)

A public repository proves that source exists. It never proves that the analyzed
commit is the code, configuration or state that is deployed. This ladder keeps
those claims separate and evidence-backed.

## 1. The seven states

Defined in `config/deployment_equivalence.json`, evaluated in order:

| # | State | Requires | Evidence kinds | Meaning |
|---|---|---|---|---|
| 1 | `SOURCE_COMMIT_VERIFIED` | - | `baseline`, `commit_check` | repo HEAD equals the pinned SHA, tree clean, baseline frozen, scope gate passing |
| 2 | `DEPLOYED_BINARY_VERIFIED` | 1 | `artifact_hash`, `provenance_note` | independently measured artifact sha256, not inferred from GitHub HEAD |
| 3 | `CONFIGURATION_VERIFIED` | 1 | `config_snapshot`, `config_note` | deployed parameters (network, roles, limits, oracle addresses) match |
| 4 | `STATE_SNAPSHOT_VERIFIED` | 2 | `state_snapshot`, `state_note` | recorded state at a known block/slot supports the preconditions |
| 5 | `LOCAL_POC_REPRODUCED` | 1 | `poc_log`, `poc_artifact` | positive reproduction **and** negative control recorded locally |
| 6 | `REGRESSION_CONFIRMED` | 5 | `regression_record`, `regression_note` | minimal patch makes the PoC fail as expected, legitimate behaviour preserved |
| 7 | `PRODUCTION_RELEVANCE_VERIFIED` | 1-6 | `production_review`, `user_approval` | all earlier states verified plus explicit human approval |

Every recorded entry stores the evidence path, its sha256, the pinned commit and a
timestamp. `equivalence check` re-hashes evidence and re-runs the source-commit
check, so editing evidence or moving the repository HEAD invalidates the claim.

## 2. Commands

```bash
python3 auditctl.py equivalence init example-target

python3 auditctl.py equivalence record example-target SOURCE_COMMIT_VERIFIED \
  --evidence notes/source-verification.md --kind baseline --kind commit_check \
  --note "HEAD equals pinned SHA abc123; baseline frozen; gate passing"

python3 auditctl.py equivalence record example-target DEPLOYED_BINARY_VERIFIED \
  --evidence notes/deployed-artifact.md --kind artifact_hash --kind provenance_note \
  --method onchain_code_hash --artifact-sha256 <64-hex> --confirm-not-github-head \
  --note "Implementation address 0x... code hash measured from an independent node"

python3 auditctl.py equivalence record example-target LOCAL_POC_REPRODUCED \
  --evidence notes/poc-log.md --kind poc_log --kind poc_artifact \
  --controls positive+negative --note "Failing unauthorized-path test and passing controls"

python3 auditctl.py equivalence check example-target
```

`--confirm-not-github-head` is a deliberate speed bump: the command refuses a
deployment claim without it, and refuses `--artifact-sha256` that is not a full
sha256. `PRODUCTION_RELEVANCE_VERIFIED` additionally requires
`notes/production-relevance-approval.md` containing `APPROVED` and
`approved_by:`, plus `--user-approved`.

## 3. Refusals and invalidations

The tool refuses to:

- claim deployed-code states without recorded deployment identifiers
- record a state whose prerequisites are not `VERIFIED`
- confirm a PoC without both controls, a PoC log and PoC artifacts
- confirm a regression without the PoC state and `notes/regression.md`
- promote production relevance without all six earlier states, the approval
  record and `--user-approved`
- let a `synthetic_local` workspace claim deployment or production relevance
- rewrite a recorded state with different evidence in the same workspace

`equivalence check` returns exit code `2` when any recorded state is
`INVALIDATED` (evidence changed, HEAD drifted or approval disappeared).

## 4. Forbidden inferences

- GitHub HEAD equals the deployed commit.
- A public repository implies production relevance.
- A local test implies program severity.
- A scanner alert implies exploitability.

No local finding becomes `PRODUCTION_RELEVANCE_VERIFIED` merely because the
repository is public. Absent evidence, the state stays `UNVERIFIED` or `BLOCKED`.

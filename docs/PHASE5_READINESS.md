# Phase 5 readiness report — real source audit readiness

Recorded: 2026-12-22 (local, offline). Model: OpenKodo / DeepSeek V4.1 Flash 1214.
Repository: `/home/bayyan/bayyan-audit-foundation` (branch `main`, no commit created).

## 0. Scope and boundaries

Phase 5 prepared reusable machinery. No real target was selected, cloned, scanned
or contacted. No package was installed, no image pulled, no container started, no
transaction signed, no Git commit/push and no report submitted.

## 1. Verified baseline (Phase A)

| Item | Result |
|---|---|
| Pre-change unit tests | 123 tests, OK |
| Pre-change sandbox evidence | 37/37 records verified |
| Workflow stage graph | 11 stages, complete Phase 4 run |
| Synthetic Rust PoC | reproduced (`SYNTHETIC_LOCAL_POC_REPRODUCED`), patch + regression confirmed |
| Agent runtime exports | 8/8 roles executed from local evidence |

Working tree before Phase 5 changes: `README.md`, `auditctl.py`,
`docs/ORCHESTRATION.md`, `opencode.json`, `tests/test_orchestration.py` modified;
Phase 3.5/3.6/4 docs, evidence, agent definitions and tests untracked. No commits
were made by this phase.

**Gate review:** the real-target `gate_conditions` path is byte-identical to the
committed version; the only change is a separate, fail-closed synthetic-lab branch
that requires an explicit fixture identity, `file://` repository inside the
workspace and `local-fixture:` assets. No check was removed or relaxed.

**Legacy regression test review:** `tests/test_orchestration.py` gained three
tests (recoverable failed completion, preserved evidence/checkpoints, interrupted
stage resume hint). No assertion was weakened or deleted.

**Credential/sensitive-path scan:**

- no API keys, private keys, `.env`, `.pem`, `.key` or token files found
- `workspaces/` is ignored by `.gitignore`, so target repos and raw evidence are
  not committed
- one sanitized session export still leaks a local path:
  `evidence/phase36_sessions/security-reporter.json` contains
  `/home/bayyan/bayyan-audit-foundation/...` inside a tool error message; the
  evidence registry already flags it. Re-export before external sharing/commit.
  Session IDs (`ses_*`) also appear in evidence manifests and are not secrets, but
  should not be published with reports.

**Evidence preservation:** sha256 manifests of `evidence/` (24 files) and
`workspaces/` (165 files, excluding `.git`/`target`) were captured before changes
and re-computed after; both are identical. No prior evidence was modified or
deleted (one dry-run plan file created during development was removed; it was not
prior evidence).

## 2. What was implemented

### Phase B — Target onboarding

- `config/onboarding.json`: 25 field rules, 3 authorization bases, deployment
  states, placeholders, user-confirmation requirement.
- `bayyan_phase5.py`: `validate_onboarding`, `create_target_workspace`,
  `onboard check|create`.
- `templates/target-onboarding.json`, `docs/TARGET_ONBOARDING.md`.

Fail-closed behavior: creation without complete metadata, a placeholder commit,
home-path evidence, empty exclusions, an EVM/Solana target without a network, a
deployment claim without identifiers, a missing user confirmation or an existing
workspace is refused. Creation never clones; the operator clones manually and then
runs `gate`/`freeze`.

### Phase C — Risk-first prioritization

- `config/prioritization.json`: 24 invariants across web, api, evm, solana, rust;
  six weighted factors summing to 100; tiers P1-P4.
- `templates/hypotheses.json`, `docs/PHASE5_RISK_PRIORITIZATION.md`.
- `prioritize <slug> [--template|--write|--json]`.

High scores require workspace-resolving evidence. Severity claims are rejected
without a program policy reference, recorded positive+negative controls, PoC
artifacts and (where applicable) regression evidence. Known fixes cap the tier at
`P4_DEFER`; declared duplicates are excluded with a reason.

### Phase D — Sandbox execution profiles

- `config/sandbox_profiles.json`: `WEB_LOCAL`, `EVM_LOCAL_FORK`,
  `SOLANA_LOCAL_VALIDATOR`, `RUST_OFFLINE`.
- `sandbox profiles|profile|plan`; `sandbox run --profile`.
- `docs/SANDBOX_PROFILES.md`.

Only `RUST_OFFLINE` is implemented and it delegates to the preserved Phase 4
runner. The other three are declared contracts with readiness checks and dry-run
plans; execution is refused. Every profile forbids egress and mainnet broadcast.
Plans are additive files under `evidence/sandbox/plans/` with unique run IDs.

### Phase E — Deployment equivalence

- `config/deployment_equivalence.json`: the seven-state ladder.
- `equivalence init|record|check|status`, `docs/DEPLOYMENT_EQUIVALENCE.md`.

Each recorded state stores evidence path + sha256 + pinned commit + timestamp.
Checks re-hash evidence and re-verify HEAD/baseline/gate. Deployment claims require
target deployment identifiers, a measured artifact sha256, a method and
`--confirm-not-github-head`. Production relevance requires all six earlier states,
an approval record with `APPROVED`/`approved_by:` and `--user-approved`, and is
refused for synthetic workspaces.

### Phase F — Autonomous orchestration

- `config/autonomy.json`, `autonomy` command, `docs/AUTONOMY_POLICY.md`.

Auto-approval covers only four sandbox-only commands scoped to
`synthetic_local_only` with synthetic-gate + frozen-baseline preconditions. The
validator checks the eight registered agents, sandbox-only templates, required
preconditions, required denies/asks in `opencode.json`, absence of unrestricted
shell/web allows and the invariant list. It found no issue and changed no
permission.

## 3. Measured results (Phase G)

| Check | Result |
|---|---|
| Full regression suite | **171 tests, OK** (123 pre-existing + 48 new) |
| New Phase 5 tests | 48, deterministic, offline, no Docker/network |
| Sandbox evidence re-verify | **37/37 records PASS** |
| `auditctl.py selfcheck` | PASS, including 5 new Phase 5 checks |
| `auditctl.py autonomy` | PASS (4 auto approvals, 10 deny rules, 8 agents) |
| Sandbox profiles | 4 declared, 1 implemented (`RUST_OFFLINE`) |
| Onboarding template | correctly BLOCKED (5 blockers, exit 2) |
| Phase 4 evidence hashes | unchanged before/after Phase 5 |
| Workflow graph | unchanged at 11 stages |

New tests cover: missing authorization blocks creation; placeholder/home-path
evidence rejected; commit mismatches block deployment claims; failed controls block
PoC confirmation; missing evidence blocks severity claims; known fixes flagged and
tier-capped; duplicates excluded; evidence tampering invalidates equivalence;
synthetic workspaces cannot claim deployment; unimplemented adapters cannot
execute; autonomy cannot auto-approve network/real-target actions; partial work
resumes from persisted state; Phase 4 hashes and gate behavior remain intact.

## 4. Deliverables

1. This readiness report.
2. `docs/TARGET_ONBOARDING.md` + `config/onboarding.json` + `templates/target-onboarding.json`.
3. `docs/DEPLOYMENT_EQUIVALENCE.md` + `config/deployment_equivalence.json`.
4. `docs/PHASE5_RISK_PRIORITIZATION.md` + `config/prioritization.json` + `templates/hypotheses.json`.
5. `docs/SANDBOX_PROFILES.md` + `config/sandbox_profiles.json`; `docs/AUTONOMY_POLICY.md` + `config/autonomy.json`.
6. Test results: 171/171 pass; 37/37 sandbox records verified.
7. Remaining blockers below.

## 5. Remaining blockers

1. **No real target.** By design, no workspace exists for an unspecified target.
   Onboarding requires an in-scope repository, verified rules URL and explicit
   user confirmation.
2. ~~Three adapters are declared, not executable.~~ Resolved 2026-12-22: all four
   profiles are implemented and measured against synthetic fixtures
   (`synth-web-authz`, `synth-evm-vault`, `synth-solana-signer`). See
   `docs/PHASE51_LABS_RESULTS.md`. Residual limitations: the EVM and Solana lanes
   run as host processes with offline flags rather than a network namespace, the
   EVM lane covers offline compilation/tests only (no RPC, fork snapshot or
   deployment), and the Solana lane executes in LiteSVM rather than a validator.
3. **Deployment states 2-7 cannot be populated** without a selected target and
   independent deployment evidence. No production claim exists.
4. **Evidence commit hygiene.** Re-export
   `evidence/phase36_sessions/security-reporter.json` without the local path before
   committing or sharing evidence.
5. **Agent permission verification** remains 0/8 in the Phase 4 registry
   (execution evidence only). This is a pre-existing limitation, not a Phase 5
   regression, and is not promoted by this work.
6. **No Git commit/push.** Awaiting explicit user approval; no report submission.

## 6. Proposed commit split (not executed)

Commit A — Phase 3.5/3.6/4 foundation already in the tree:

```
.opencode/agents/  evidence/  docs/PHASE35_AGENT_INTEGRATION.md
docs/PHASE36_EVIDENCE_REGISTRY.md  docs/PHASE4_*.md
tests/test_phase35_agents.py  tests/test_phase36_evidence.py
tests/test_phase4_agent_evidence.py  tests/test_phase4_sandbox.py
tests/fixtures/  auditctl.py  opencode.json  README.md
docs/ORCHESTRATION.md  tests/test_orchestration.py
```

Commit B — Phase 5 readiness:

```
bayyan_phase5.py  config/onboarding.json  config/prioritization.json
config/deployment_equivalence.json  config/sandbox_profiles.json
config/autonomy.json  templates/hypotheses.json  templates/target-onboarding.json
docs/TARGET_ONBOARDING.md  docs/DEPLOYMENT_EQUIVALENCE.md
docs/PHASE5_RISK_PRIORITIZATION.md  docs/SANDBOX_PROFILES.md
docs/AUTONOMY_POLICY.md  docs/PHASE5_READINESS.md  tests/test_phase5.py
README.md  docs/ORCHESTRATION.md
```

`workspaces/` stays ignored. Re-export the leaking session file before committing
`evidence/`. No `git add`, `git commit` or `git push` has been run.

## 7. Next safe commands

```bash
python3 auditctl.py selfcheck
python3 auditctl.py autonomy
python3 auditctl.py sandbox verify synth-rust-authz
python3 auditctl.py onboard check drafts/<program>.json
python3 auditctl.py doctor
```

A real audit starts only after the user supplies an authorized repository, the
official rules and a scope review, then follows:

```bash
python3 auditctl.py onboard check drafts/<program>.json
python3 auditctl.py onboard create <slug> --draft drafts/<program>.json --confirm-scope-reviewed
# manual clone into workspaces/<slug>/repo and checkout the pinned commit
python3 auditctl.py gate <slug>
python3 auditctl.py freeze <slug>
python3 auditctl.py stage start <slug> scope
```

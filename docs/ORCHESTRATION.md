# Orchestration model (Phase 2)

Eight coordinated roles, one declarative stage graph, one append-only evidence trail. Everything here is local: `auditctl.py` never contacts a target, never executes target code and never installs tools.

```
config/roles/*.json     role specs (mission, responsibilities, must-not, handoff)
config/workflow.json    stage graph: owner role, hard checks, required artifacts
config/toolchain.json   presence-only tool matrix per ecosystem
.opencode/agents/*.md   eight project-local OpenCode V2 agent definitions
```

## Roles

| Role | Owns stages | Core guarantee |
|---|---|---|
| `master-coordinator` | environment, closed | Sequential gating; no stage out of order; resume from ledger |
| `scope-provenance-analyst` | scope, baseline | No target-specific testing before the scope gate passes and a baseline is frozen |
| `source-code-analyst` | source, threat-model | Value-at-risk paths mapped from pinned source only |
| `vulnerability-researcher` | hypothesis | Scanner/LLM output is a lead, never a finding |
| `poc-validator` | poc | Positive **and** negative control, deterministic, isolated; may run the registered scanners |
| `regression-engineer` | regression | PoC fails as expected after patch; legitimate behaviour preserved; may re-run the registered scanners |
| `duplicate-analyst` | dedup | Duplicate / fixed-in-head / uncertain separated with evidence |
| `security-reporter` | report | Claims and severity match measured evidence; no self-submission |

Inspect with `python3 auditctl.py roles` or `python3 auditctl.py roles poc-validator`.

Registered scanners (`scan-semgrep`, `scan-codeql`, `scan-slither`) are runner
operations: only `poc-validator` and `regression-engineer` hold shell authority.
`master-coordinator` can read `scanners` and `scan-status` but cannot execute a
scan; every other role has no scanner shell authority. Scanner evidence lives in
`workspaces/<slug>/evidence/scanners/` and is always a `CANDIDATE` lead. See
`docs/SCANNERS.md`.

## Stage graph

`environment → scope → baseline → source → threat-model → hypothesis → poc → regression → dedup → report → (closed*)`

\* `closed` is the only optional stage and may be skipped with a recorded reason.

A stage can only start when every earlier stage is `complete` or `skipped`, so scope and baseline gates cannot be bypassed.

### Hard checks (evaluated against local metadata only)

| Check | Meaning |
|---|---|
| `scope_gate` | Re-runs the existing scope gate over `target.json` + local git state |
| `baseline_frozen` | `snapshots/baseline.json` exists (written by `freeze`) |
| `repo_present` | `repo/.git` exists |
| `repo_clean` | `git status --porcelain` is empty |
| `no_live_probing` | `production_probing_allowed` is `false` |

### Artifact gates

Each stage declares expected evidence files. `stage start` scaffolds them from `templates/` when absent (never overwrites), and `stage complete` refuses to run until the files exist. Artifact checks confirm **existence**, not truthfulness of content — human review is still required.

## Commands

```bash
python3 auditctl.py readiness                     # presence-only tool matrix, no installs
python3 auditctl.py roles [role_id] [--json]      # role registry
python3 auditctl.py workflow <slug> [--json]      # stage table, blockers, next command
python3 auditctl.py resume <slug> [--json]        # last checkpoint + next stage + blockers
python3 auditctl.py stage start <slug> <stage>    # begin stage, scaffold evidence files
python3 auditctl.py stage complete <slug> <stage> # enforce hard checks + artifacts
python3 auditctl.py stage skip <slug> <stage> --reason "..."   # optional stages only
python3 auditctl.py checkpoint <slug> <stage> --note "..." [--role R] [--status S]
python3 auditctl.py status <slug> [--json]        # scope + gate + stage progress
python3 auditctl.py probe [--json]                # local version/readiness probe; no installs/network
python3 auditctl.py agents [--json]               # declarative roles vs executable OpenCode bindings
python3 auditctl.py selfcheck [--json]            # validate role/workflow/probe/template config
python3 auditctl.py onboard check|create ...      # Phase 5 fail-closed target intake
python3 auditctl.py prioritize <slug> ...         # Phase 5 research-order ranking (never severity)
python3 auditctl.py equivalence init|record|check # Phase 5 deployment evidence ladder
python3 auditctl.py sandbox profiles|profile|plan # Phase 5 adapter profiles (no execution)
python3 auditctl.py autonomy [--json]             # Phase 5 auto-approval boundary validation
python3 auditctl.py scanners [--json]             # registered offline scanners, presence only
python3 auditctl.py scan-status <slug> [--json]   # re-hash scanner evidence, read-only
python3 auditctl.py scan-semgrep|scan-codeql|scan-slither <slug>   # runners only
```

Existing commands `doctor`, `init`, `gate`, `freeze`, `finding` are unchanged.

## Declarative roles vs executable subagents

`config/roles/*.json` are coordination documents. Their executable bindings are the project-local OpenCode V2 agent definitions in `.opencode/agents/<role>.md` (Phase 3.5). `master-coordinator` is the `primary` agent and `default_agent`; the other seven roles are `subagent`s that inherit the parent session model. `poc-validator` and `regression-engineer` have scoped edit permissions; `security-reporter` may edit only `findings/` and `reports/`; the four read-only analysis roles deny edit, shell, execute, web and external-directory actions. `python3 auditctl.py agents [--json]` checks project-local V2 bindings (file/JSONC validity, modes, V2 permissions and safety boundaries), and separately reports `Runtime-tested` only from recorded local evidence in `evidence/phase35_agent_runtime.json` (real executed sessions with transcripts). Registration alone never counts as runtime execution. It never creates or edits agent configuration. See `docs/PHASE35_AGENT_INTEGRATION.md`.

## Toolchain probe semantics

`probe` runs only the version/help commands declared in `config/toolchain.json` under `probes`, with a per-probe timeout. It reports installed state, extracted version line, exit status, missing prerequisite binaries and ecosystem mapping. Semgrep probes disable its update/metadata checks via environment. A passing probe means the binary answered locally — it is not a full functional validation; deeper offline smokes live in `docs/SANDBOX_SMOKE_TEST.md`.

## State and evidence (interruption / resume)

| File | Semantics |
|---|---|
| `workspaces/<slug>/notes/orchestration.json` | Current snapshot: per-stage state, timestamps, owner, history. Atomically replaced. |
| `workspaces/<slug>/notes/orchestration.jsonl` | Append-only transition ledger (`start`, `complete`, `skip`). Never rewritten. |
| `workspaces/<slug>/notes/checkpoints.jsonl` | Append-only human checkpoint trail, now with optional `--role` and `--status`. |

Resume procedure after an interruption or an agent handover:

1. `python3 auditctl.py status <slug>`
2. `python3 auditctl.py resume <slug>`
3. Resolve the listed blockers; then `stage start`/`stage complete` the indicated stage.

Nothing is auto-advanced and no prior evidence is deleted or rewritten.

## Status vocabulary

`UNVERIFIED → CANDIDATE → LOCALLY_REPRODUCED → REGRESSION_CONFIRMED → PRODUCTION_RELEVANCE_VERIFIED`

Use it in checkpoints and findings; never skip a level without recorded evidence.

## Phase 5 readiness layer

`onboard`, `prioritize`, `equivalence` and the sandbox profiles are additional local
contracts, not new stages: the eleven-stage graph is unchanged. Onboarding only
creates a workspace from a fully validated, user-confirmed draft (never a clone).
The equivalence ladder keeps `SOURCE_COMMIT_VERIFIED` separate from
`PRODUCTION_RELEVANCE_VERIFIED`, and only `RUST_OFFLINE` of the four declared
adapters executes, through the existing restricted synthetic-lab runner. See
`docs/TARGET_ONBOARDING.md`, `docs/DEPLOYMENT_EQUIVALENCE.md`,
`docs/PHASE5_RISK_PRIORITIZATION.md`, `docs/SANDBOX_PROFILES.md` and
`docs/AUTONOMY_POLICY.md`.

## Boundaries this model does not remove

- A passing gate proves declared metadata consistency, not third-party authorization.
- A frozen baseline pins a local commit, not the deployed artifact.
- Artifact existence is not evidence quality.
- Role specs are coordination documents; they grant no privileges and execute nothing.

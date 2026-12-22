# Orchestration model (Phase 2)

Eight coordinated roles, one declarative stage graph, one append-only evidence trail. Everything here is local: `auditctl.py` never contacts a target, never executes target code and never installs tools.

```
config/roles/*.json     role specs (mission, responsibilities, must-not, handoff)
config/workflow.json    stage graph: owner role, hard checks, required artifacts
config/toolchain.json   presence-only tool matrix per ecosystem
```

## Roles

| Role | Owns stages | Core guarantee |
|---|---|---|
| `master-coordinator` | environment, closed | Sequential gating; no stage out of order; resume from ledger |
| `scope-provenance-analyst` | scope, baseline | No target-specific testing before the scope gate passes and a baseline is frozen |
| `source-code-analyst` | source, threat-model | Value-at-risk paths mapped from pinned source only |
| `vulnerability-researcher` | hypothesis | Scanner/LLM output is a lead, never a finding |
| `poc-validator` | poc | Positive **and** negative control, deterministic, isolated |
| `regression-engineer` | regression | PoC fails as expected after patch; legitimate behaviour preserved |
| `duplicate-analyst` | dedup | Duplicate / fixed-in-head / uncertain separated with evidence |
| `security-reporter` | report | Claims and severity match measured evidence; no self-submission |

Inspect with `python3 auditctl.py roles` or `python3 auditctl.py roles poc-validator`.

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
```

Existing commands `doctor`, `init`, `gate`, `freeze`, `finding` are unchanged.

## Declarative roles vs executable subagents

`config/roles/*.json` are coordination documents. They do **not** register OpenCode subagents by themselves. `python3 auditctl.py agents` checks project-local bindings (`opencode.json` `agent` entries and `.opencode/agent*/<role>.md` files) and reports `MISSING_INTEGRATION` when absent. It never creates or edits agent configuration.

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

## Boundaries this model does not remove

- A passing gate proves declared metadata consistency, not third-party authorization.
- A frozen baseline pins a local commit, not the deployed artifact.
- Artifact existence is not evidence quality.
- Role specs are coordination documents; they grant no privileges and execute nothing.

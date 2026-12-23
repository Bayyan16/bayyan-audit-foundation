# Phase 5.3 — Full Auto Local Lab Mode

Date: 2026-12-23 (UTC) · Scope: local synthetic fixtures only ·
Mode: one real sandbox pipeline run plus deterministic offline tests ·
Production claim: none.

Phase 5.3 adds a **dedicated isolated executor** for uninterrupted, already
authorised local security research. It does not add shell access, network access
or new capability. Every automatic step is a named entry in a small operation
registry, and every execution step delegates to an operation that was already
registered in the restricted synthetic-lab runner.

- Executor: `bayyan_phase53.py`
- Surface: `python3 auditctl.py sandbox auto*` (five actions)
- Policy: `config/autonomy.json` (four new sandbox-only auto-approvals)
- Tests: `tests/test_phase53_auto_lab.py` (48 deterministic, offline tests)

---

## 1. What "full auto" means here

Nine capabilities are requested. Each maps to a registered operation or guard,
not to a new permission:

| Requested capability | How it is provided |
|---|---|
| automatic source analysis and local scanning | `source-map`, `static-scan` (hard-coded heuristic rules) |
| automatic scoped code editing | `patch-apply` diffs the frozen file against the pinned fixed file **in memory**; the repository is never written |
| automatic sandbox PoC and fuzzing | `poc` → `test-vulnerable`; `fuzz-lite` → `repeat-vulnerable`; `fuzz-corpus` → deterministic boundary corpus |
| automatic local EVM/Solana fork testing | `offline-fork` → the lab's `isolation` operation (offline flags, no RPC, no mainnet) |
| automatic patch and regression execution | `regression` → `test-patched`; `regression-controls`; `fuzz-regression` → `repeat-patched` |
| automatic evidence and checkpoint generation | `delegate`, `checkpoint`, `evidence-bundle` + `evidence/auto/index.jsonl` |
| automatic delegation to registered agents | `delegate` writes one orchestration event per stage, owner from `STAGE_OWNER` (validated against `REGISTERED_AGENT_ROLES`) |
| automatic sandboxed production-exploitation simulation | `exploit-sim`, classified `SANDBOXED_EXPLOITATION_SIMULATION` with `production_impact: NOT_EVALUATED` |
| no repeated approval for approved lab operations | the four `auto*` commands are auto-approvals in `config/autonomy.json`, scope `synthetic_local_only` |

`sandbox auto` still requires the explicit `--sandbox-only` flag. The flag is a
deliberate acknowledgement, not a prompt: after it, the pipeline runs to the end
without asking again.

## 2. Operation registry (16 entries)

| id | kind | sandbox operation | owner | workflow stage |
|---|---|---|---|---|
| `source-map` | analysis | – | source-code-analyst | source |
| `static-scan` | analysis | – | source-code-analyst | source |
| `invariants` | analysis | – | source-code-analyst | threat-model |
| `fuzz-corpus` | analysis | – | poc-validator | hypothesis |
| `poc` | sandbox | `test-vulnerable` | poc-validator | poc |
| `controls` | sandbox | `test-controls-vulnerable` | poc-validator | poc |
| `fuzz-lite` | sandbox | `repeat-vulnerable` | poc-validator | poc |
| `offline-fork` | sandbox | `isolation` | poc-validator | poc |
| `patch-apply` | analysis | – | regression-engineer | regression |
| `regression` | sandbox | `test-patched` | regression-engineer | regression |
| `regression-controls` | sandbox | `test-controls-patched` | regression-engineer | regression |
| `fuzz-regression` | sandbox | `repeat-patched` | regression-engineer | regression |
| `exploit-sim` | derive | – | vulnerability-researcher | poc |
| `delegate` | record | – | master-coordinator | report |
| `checkpoint` | record | – | master-coordinator | report |
| `evidence-bundle` | bundle | – | security-reporter | report |

Selection rules (all enforced in `LabExecutor.resolve_selection`):

- only exact registered ids; unknown ids, empty entries and more than 32 entries
  are refused;
- dependencies are closed automatically, then operations run in canonical order;
- a workspace **narrows** the allowlist through `lab.json`; it can never broaden
  it. An operation whose sandbox operation is not declared in `lab.json` is
  recorded as `SKIP / NOT_APPLICABLE`, never executed.

## 3. Refusal rules (fail before any write)

`LabExecutor.__init__` refuses when:

- `workspace_kind != synthetic_local`;
- `authorization_status != synthetic_local_fixture`;
- `production_probing_allowed is not False`;
- a live-RPC/credential environment variable is set (`RPC_URL`, `ETH_RPC_URL`,
  `SOLANA_URL`, `ANCHOR_PROVIDER_URL`, `INFURA`, `ALCHEMY`, `QUICKNODE`,
  `PRIVATE_KEY`, `MNEMONIC`, `KEYPAIR`, `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`,
  `GH_TOKEN`, `OPENAI_API_KEY`, and `NAME_*` variants) — empty values are ignored;
- the reusable synthetic gate fails (gate PASS, frozen baseline == repo HEAD,
  `lab.json` subset of the registered spec, no build hooks, no symlinked
  fixtures) — this is delegated to `auditctl._sandbox_lab_context`, so the two
  entry points cannot diverge.

Write confinement (`LabExecutor._confined`) allows only:

- `workspaces/<slug>/evidence/auto/**`
- `workspaces/<slug>/notes/checkpoints.jsonl`
- `workspaces/<slug>/notes/orchestration.jsonl`

Anything else — including `repo/**` and any other file under `notes/` — raises
`AutoLabRefused`. Role write boundaries are then applied on top
(`enforce_role_write_boundary`).

## 4. Role boundaries

- `sandbox auto` (write path) requires an active role in `RUNNER_AGENT_ROLES`
  (`poc-validator`, `regression-engineer`). `master-coordinator`, the read-only
  analysts and unknown roles are denied.
- `sandbox auto-status`, `auto-plan`, `auto-verify` and `auto-operations` are
  read-only, never run a sandbox operation and never write; the coordinator is
  allowed to use them.
- The shell allowlists were extended accordingly:
  - `SANDBOX_SHELL_ALLOWS` += `python3 auditctl.py sandbox auto *`
  - `COORDINATOR_SANDBOX_SHELL_ALLOWS` += the four read-only `auto*` commands
  - mirrored in `.opencode/agents/master-coordinator.md`, `poc-validator.md`,
    `regression-engineer.md`
- `_tokens_match_read_only_auditctl` accepts `sandbox auto` only as
  `--sandbox-only` plus an optional `--operations` list whose every entry is a
  registered id.

The autonomy invariant that every auto-approval template contains `sandbox`
still holds, so `tests/test_phase521b_hardening.py` was not weakened.

## 5. Honesty boundaries

- `static-scan` output is labelled `HEURISTIC_STATIC_PATTERN_NOT_A_FINDING`; every
  hit carries `confidence: HEURISTIC`, `status: CANDIDATE`, and
  `production_claim: NONE`. A hit is a lead, never a severity.
- `fuzz-corpus` states `mode: deterministic_property_corpus`,
  `coverage_guided: False`. It is a bounded, reproducible boundary set, not
  coverage-guided fuzzing.
- `invariants` rows are written at the threat-model stage, before reproduction,
  so they remain `CANDIDATE`; the reproduction evidence lives in the later
  `poc`/`fuzz-lite`/`regression` receipts of the same run.
- `exploit-sim` is `SANDBOXED_EXPLOITATION_SIMULATION` with
  `real_target_contacted: false`, `network_used: false`,
  `mainnet_broadcast: false`, `production_impact: NOT_EVALUATED`.
- Every artifact and every receipt carries
  `classification: SYNTHETIC_LOCAL_ONLY` and `production_claim: NONE`.
- `verify()` fails a receipt whose classification or production claim changed.

## 6. Evidence

Per run, under `workspaces/<slug>/evidence/auto/<run_id>/`:

- one `<operation>.json` per executed operation, each hashed;
- `receipt.json` — scope, guard, per-operation status/verdict/hash, sandbox
  records with their own hashes, timestamps, limits.

Plus two append-only ledgers:

- `evidence/auto/index.jsonl` — one line per run: receipt path + receipt hash;
- `notes/orchestration.jsonl` — `auto-lab-delegate` events;
- `notes/checkpoints.jsonl` — one line per executed workflow stage.

`python3 auditctl.py sandbox auto-verify <slug>` re-hashes the receipt, every
evidence file and every sandbox `record.json`, and fails closed on mismatch.

## 7. Measured results (this session)

Deterministic tests (no container, no network, injected fake runner):

```
python3 -m unittest discover -s tests -q
Ran 307 tests in 11.645s
OK
```

307 = 259 pre-change + 48 new Phase 5.3 tests. The pre-existing 259 tests were
not edited to force a pass.

Real end-to-end run on `synth-rust-authz` (containers, no RPC, no broadcast):

```
python3 auditctl.py sandbox auto synth-rust-authz --sandbox-only
=== AUTO-LAB RUN: rust-authz / auto-20261223T015349Z-5883e47e ===
  source-map           PASS  SOURCE_MAP_RECORDED
  static-scan          PASS  STATIC_SCAN_RECORDED
  invariants           PASS  INVARIANTS_RECORDED
  fuzz-corpus          PASS  FUZZ_CORPUS_RECORDED
  poc                  PASS  SYNTHETIC_LOCAL_POC_REPRODUCED
  controls             PASS  NEGATIVE_CONTROLS_OK
  fuzz-lite            PASS  SYNTHETIC_LOCAL_POC_REPRODUCED
  offline-fork         PASS  ISOLATION_VERIFIED
  patch-apply          PASS  PATCH_PREPARED
  regression           PASS  PATCH_VERIFIED
  regression-controls  PASS  PATCH_CONTROLS_OK
  fuzz-regression      PASS  PATCH_VERIFIED
  exploit-sim          PASS  SANDBOX_EXPLOITATION_SIMULATED
  delegate             PASS  DELEGATION_RECORDED
  checkpoint           PASS  CHECKPOINTS_APPENDED
  evidence-bundle      PASS  EVIDENCE_BUNDLED
RESULT    : PASS
```

Observed facts from that run:

- baseline `be426fbe358065e1c30a6e18d8275a3a60afe628`, `role: standalone`,
  `executor: container`, `forbidden_env_present: []`, `repo_modified: false`;
- `static-scan` produced 3 heuristic hits (lines 20, 21, 30 of `src/lib.rs`) and
  recorded `hit_count: 3` with classification `HEURISTIC_STATIC_PATTERN_NOT_A_FINDING`;
- 11 sandbox records (each with its own record/stdout/stderr hash) are attached to
  the receipt: `test-vulnerable`, `test-controls-vulnerable`, 3 ×
  `repeat-vulnerable`, `isolation`, `test-patched`, `test-controls-patched`,
  3 × `repeat-patched`;
- 6 checkpoint lines were appended (source, threat-model, hypothesis, poc,
  regression, report) and 13 delegation events; historical lines 1–12 of that
  workspace's `checkpoints.jsonl` are unchanged.

Verification:

```
python3 auditctl.py sandbox auto-verify synth-rust-authz
Verified 1/1 receipt(s): receipt, evidence and sandbox record hashes match.

python3 auditctl.py sandbox verify synth-rust-authz
Verified 61/61 record(s): record/stdout/stderr hashes and input artifact hashes match.

python3 auditctl.py selfcheck
RESULT: PASS        (autonomy policy valid: 9 auto approvals, 10 deny rules)

python3 auditctl.py autonomy
RESULT: PASS        (includes the five new sandbox-only auto* templates)
```

## 8. Fix carried in this phase

`auditctl.py sandbox list` crashed for host-process labs because it formatted
`spec["image"]` with a text format spec while `image` is `None`
(`TypeError: unsupported format string passed to NoneType.__format__`). It now
prints `host-process`. Covered by
`test_phase53_auto_lab.WiringTests.test_sandbox_list_handles_host_labs`.

## 9. Not claimed

- No third-party/production target was contacted; no bounty rules were exercised.
- No deployed-code equivalence is claimed: the patch is applied only inside the
  sandbox's temporary copy, the repository source is untouched.
- The synthetic PoC reproduction is not a severity, exploitability or
  production-impact statement (`production_impact: NOT_EVALUATED`).
- Host-process labs (`evm-vault`, `solana-signer`) are process-isolated only —
  no network namespace, no fork snapshot; their `offline-fork` evidence is a
  posture check, not a fork test.
- `PERMISSION_RUNTIME_VERIFIED` remains `0/8`; Phase 5.2 runtime permission
  evidence was not re-measured or rewritten in this phase.
- Only `synth-rust-authz` was run end-to-end; the other three labs are covered by
  the deterministic fixture tests, not by a new real run.
- `python3 auditctl.py sandbox verify synth-evm-vault` still reports the
  pre-existing `poc/evm/test/Vault.t.sol` "input artifact changed since run"
  failures (31 records verified, 12 stale). This is historical: the harness file
  changed after those records were written, and Phase 5.3 leaves the workspace
  untouched (`sandbox auto-status synth-evm-vault` → `Runs: 0`). No historical
  record was edited or re-pinned.

## 10. Usage

```bash
python3 auditctl.py sandbox auto-operations              # registry, no execution
python3 auditctl.py sandbox auto-plan <slug>             # dry run
python3 auditctl.py sandbox auto-status <slug>           # runs + refusal reasons
python3 auditctl.py sandbox auto <slug> --sandbox-only   # full registered pipeline
python3 auditctl.py sandbox auto <slug> --sandbox-only --operations poc,controls
python3 auditctl.py sandbox auto-verify <slug>           # re-verify hashes
```

# BAYYAN Audit Foundation — Visual Workflow Architecture

> **Repository-grounded diagram set.** This document maps the current implementation in `auditctl.py`, `bayyan_phase5.py`, `bayyan_phase52.py`, `bayyan_phase53.py`, `bayyan_scanners.py`, `config/workflow.json`, `config/autonomy.json`, `config/sandbox_profiles.json`, `config/scanners.json`, and `.opencode/agents/`. GitHub renders the Mermaid diagrams below directly.
>
> **Important boundary:** the executable autonomous pipeline is for **synthetic local workspaces**, not unreviewed production systems. A passing local gate is a metadata check, not third-party authorization. No mainnet transaction broadcast, production exploitation, target network scanning, or automatic bounty submission is implemented or claimed here.

## 1. System architecture — who controls what

```mermaid
flowchart TB
    USER["Researcher / official program rules"] --> INTAKE["Phase 5: target onboarding<br/>onboard check / create"]
    INTAKE --> GOVERN["Scope, provenance and version gates<br/>target.json / git HEAD / freeze"]
    GOVERN --> COORD["OpenCode V2 master-coordinator<br/>DeepSeek via configured parent model"]
    COORD --> GRAPH["auditctl.py orchestration<br/>11 ordered stages / checkpoints / resume"]
    GRAPH --> ROLES["Seven specialist subagents<br/>scope / source / hypothesis / PoC / regression / dedup / report"]
    COORD --> STATUS["Read-only audit views<br/>roles / workflow / status / agents / selfcheck"]
    GRAPH --> SCAN["Phase 6: registered offline scanners<br/>Semgrep / CodeQL / Slither"]
    GRAPH --> LAB["Phase 4–5.3: restricted local labs<br/>registered operations only"]
    LAB --> AUTO["bayyan_phase53.py<br/>16-operation automatic synthetic-lab pipeline"]
    SCAN --> EVID["Workspace evidence<br/>hashes / stdout / stderr / manifests"]
    AUTO --> EVID
    ROLES --> EVID
    EVID --> REVIEW["Human review of reproducibility,<br/>duplicates, scope and report claims"]
    REVIEW --> DRAFT["Draft report (no auto-submission)"]
    GOVERN -->|fails| STOP["FAIL CLOSED / no target execution"]
    LAB -->|unregistered / out of bounds| STOP
```

### Source-to-component map

| Component | Implementation / contract | Runtime responsibility |
|---|---|---|
| Primary orchestrator | `auditctl.py`, `config/workflow.json` | Stage order, hard checks, evidence gates, checkpoint/resume |
| OpenCode orchestration | `opencode.json`, `.opencode/agents/*.md` | Primary/subagent role configuration and permissions |
| Declared role registry | `config/roles/*.json` | Eight roles, stage ownership and hand-off constraints |
| Target intake, prioritization, equivalence | `bayyan_phase5.py`, `config/onboarding.json`, `config/prioritization.json`, `config/deployment_equivalence.json` | Fail-closed metadata, hypothesis ranking, evidence-backed deployment ladder |
| Sandbox lab runner | `auditctl.py`, `config/sandbox_profiles.json` | Fixed, validated lab operations and sandbox receipts |
| Auto local-lab engine | `bayyan_phase53.py`, `config/autonomy.json` | Dependency-ordered, sandbox-only operation pipeline |
| Static scanners | `bayyan_scanners.py`, `config/scanners.json`, `config/scanner_rules/` | Offline scans, candidate leads and hash-stamped results |
| Runtime-permission evidence | `bayyan_phase52.py`, `docs/PHASE52_PERMISSION_VALIDATION.md` | Measured allowed/denied actions, deviations, no unsupported promotion |

## 2. The actual 11-stage audit state machine

Each `stage start` requires preceding stages to be resolved. A `stage complete` is blocked by declared hard checks or missing required artifacts. Artifact existence is **not** an independent proof that its content is true.

```mermaid
flowchart TD
    S0["0 environment<br/>master-coordinator"] --> S1["1 scope<br/>scope-provenance-analyst"]
    S1 --> S2["2 baseline<br/>scope-provenance-analyst"]
    S2 --> S3["3 source<br/>source-code-analyst"]
    S3 --> S4["4 threat-model<br/>source-code-analyst"]
    S4 --> S5["5 hypothesis<br/>vulnerability-researcher"]
    S5 --> S6["6 poc<br/>poc-validator"]
    S6 --> S7["7 regression<br/>regression-engineer"]
    S7 --> S8["8 dedup<br/>duplicate-analyst"]
    S8 --> S9["9 report<br/>security-reporter"]
    S9 --> S10["10 closed<br/>master-coordinator / optional"]
    S1 -.-> G1{"scope_gate + no_live_probing"}
    S2 -.-> G2{"repo_present + frozen baseline"}
    S5 -.-> G1
    S6 -.-> G1
    S6 -.-> G2
    G1 -->|fail| BLOCK["BLOCKED: no promotion"]
    G2 -->|fail| BLOCK
    S10 --> DONE["11/11 resolved / optional closed may be skipped with reason"]
```

**Stage outputs:** `notes/scope-notes.md` → `snapshots/baseline.json` → `notes/attack-surface.md` → `notes/invariants.md` → `notes/hypotheses.md` → `notes/poc-log.md` and PoC artifacts → regression evidence → duplicate analysis → findings/report draft. The exact required artifacts and ownership are authoritative in [config/workflow.json](../config/workflow.json).

```mermaid
flowchart LR
    START["stage start"] --> ORDER{"Earlier stages resolved?"}
    ORDER -->|no| REJECT["Reject transition"]
    ORDER -->|yes| SCAFFOLD["Scaffold missing templates<br/>never overwrite existing evidence"]
    SCAFFOLD --> WORK["Role works inside its permitted boundary"]
    WORK --> COMPLETE["stage complete"]
    COMPLETE --> HARD{"Hard checks pass?"}
    HARD -->|no| REJECT
    HARD -->|yes| FILES{"Required artifacts present?"}
    FILES -->|no| REJECT
    FILES -->|yes| LEDGER["Record completed state / checkpoint"]
    LEDGER --> NEXT["Next stage or resume"]
```

## 3. Eight agents — ownership and delegation

The coordinator manages the graph; it is not itself the unlimited executor. The two runner roles own registered sandbox and scanner execution; other roles have narrower access.

```mermaid
flowchart TD
    M["PRIMARY: master-coordinator<br/>environment / closed / dispatch / checkpoints"]
    M --> SP["scope-provenance-analyst<br/>scope + baseline"]
    M --> SA["source-code-analyst<br/>source + threat-model"]
    M --> VR["vulnerability-researcher<br/>hypothesis"]
    M --> PV["poc-validator<br/>PoC / sandbox runner / offline scanners"]
    M --> RE["regression-engineer<br/>patch verification / sandbox runner / offline scanners"]
    M --> DA["duplicate-analyst<br/>duplicate / fixed-in-head review"]
    M --> SR["security-reporter<br/>draft evidence-backed report"]
    SP -->|scope evidence| SA
    SA -->|mapped trust boundaries| VR
    VR -->|falsifiable candidates| PV
    PV -->|positive / negative controls| RE
    RE -->|verified before / after| DA
    DA -->|duplication uncertainty| SR
    SR -->|draft only| M
```

| Permission boundary | Documented behaviour |
|---|---|
| Four analytic roles: scope, source, vulnerability, duplicate | Read-focused; no general shell, host writes, or external network authority |
| `poc-validator`, `regression-engineer` | Registered, constrained sandbox/scanner operations and scoped workspace edit permissions |
| `security-reporter` | Scoped findings/report edits, not report submission |
| `master-coordinator` | Delegation and read-only orchestration/verification; no unrestricted project edits |
| Runtime validation | Config-valid or runtime-executed **does not imply** `PERMISSION_RUNTIME_VERIFIED`; see the Phase 5.2 findings |

## 4. Target onboarding, hard gates and production equivalence

The repository supports an authorization-aware target **intake** process, but the presently implemented automatic executor is **not** a real-target attack mode.

```mermaid
flowchart TD
    A["Official bounty program rules<br/>user-reviewed scope and exclusions"] --> B["onboard check / create<br/>target.json metadata"]
    B --> C{"Authorized scope documented?"}
    C -->|no / unknown| STOP["BLOCK: record missing authorization"]
    C -->|yes, declared| D["Manually obtain approved source<br/>pin full commit SHA / origin"]
    D --> E{"Clean HEAD and baseline frozen?"}
    E -->|no| STOP
    E -->|yes| F["Source-only mapping and registered offline review"]
    F --> H["Hypothesis + controls + local reproduction"]
    H --> I["Equivalence records / independently verified evidence"]
    I --> J{"All required deployment states<br/>and human approval verified?"}
    J -->|no| LOCAL["Local conclusion only;<br/>production relevance remains unverified"]
    J -->|yes| RELEVANT["PRODUCTION_RELEVANCE_VERIFIED<br/>evidence state, not authority to attack"]
    RELEVANT --> REPORT["Evidence-based draft; disclosure is separate"]
```

The equivalence ladder in [docs/DEPLOYMENT_EQUIVALENCE.md](DEPLOYMENT_EQUIVALENCE.md) has seven separately evidenced states:

1. `SOURCE_COMMIT_VERIFIED`
2. `DEPLOYED_BINARY_VERIFIED`
3. `CONFIGURATION_VERIFIED`
4. `STATE_SNAPSHOT_VERIFIED`
5. `LOCAL_POC_REPRODUCED`
6. `REGRESSION_CONFIRMED`
7. `PRODUCTION_RELEVANCE_VERIFIED`

A public GitHub source tree or locally reproduced test does **not** establish deployed-code equivalence. The real-target intake gate is not a substitute for written third-party authorization.

## 5. Scanner execution and lead triage

```mermaid
flowchart TD
    INPUT["Pinned workspace repository"] --> PRE{"Gate PASS?<br/>Frozen baseline matches HEAD?<br/>Clean tree?"}
    PRE -->|no| DENY["Refuse scan"]
    PRE -->|yes| LANG{"Source language / supported scanner?"}
    LANG -->|supported code pattern| SG["Semgrep<br/>fixed offline local rule pack"]
    LANG -->|Python / JS / TS / Go / Ruby| CQ["CodeQL<br/>local queries / build-mode=none"]
    LANG -->|Solidity| SL["Slither<br/>reviewed .sol + local solc"]
    LANG -->|not supported| NA["NOT_APPLICABLE"]
    SG --> REC["Scanner output + SHA-256 evidence"]
    CQ --> REC
    SL --> REC
    REC --> CHECK["Re-check clean tree and scanner evidence"]
    CHECK --> LEAD["TOOL_REPORTED_LEAD<br/>CANDIDATE / NOT_A_SEVERITY_CLAIM"]
    LEAD --> VERIFY{"Independent local PoC<br/>positive + negative controls?"}
    VERIFY -->|no| RETAIN["Retain candidate or reject false positive"]
    VERIFY -->|yes| REPRO["LOCALLY_REPRODUCED<br/>then separate regression and impact review"]
```

Command family: `auditctl.py scanners`, `scan-semgrep <slug>`, `scan-codeql <slug>`, `scan-slither <slug>`, `scan-status <slug>`. Inputs, rule packs, resource bounds and argv are specified by [docs/SCANNERS.md](SCANNERS.md). Scanner execution does not install tools or contact targets.

## 6. Four implemented local-lab adapters — real isolation differences

```mermaid
flowchart TD
    PROFILE["sandbox profile + registered lab spec<br/>workspace may only narrow allowed operations"] --> CHOOSE{"Profile"}
    CHOOSE --> WEB["WEB_LOCAL<br/>synthetic web-authz<br/>pinned container / no external egress"]
    CHOOSE --> EVM["EVM_LOCAL_FORK<br/>synthetic evm-vault<br/>offline local host process"]
    CHOOSE --> SOL["SOLANA_LOCAL_VALIDATOR<br/>synthetic solana-signer<br/>offline SBF + LiteSVM host process"]
    CHOOSE --> RUST["RUST_OFFLINE<br/>synthetic rust-authz<br/>pinned container / network none"]
    WEB --> BASE["Restricted operation registry<br/>fixed argv / validated lab.json"]
    EVM --> BASE
    SOL --> BASE
    RUST --> BASE
    BASE --> RUN["run / verify / plan / status"]
    RUN --> HASH["Sandbox records + output hashes"]
```

| Profile | Actual tested mode | What is **not** claimed |
|---|---|---|
| `WEB_LOCAL` | Local synthetic container | No production web penetration |
| `EVM_LOCAL_FORK` | Offline local Solidity compilation/tests in host process | No live RPC or actual fork snapshot |
| `SOLANA_LOCAL_VALIDATOR` | Offline SBF program tests via LiteSVM in host process | No validator process, mainnet execution or broadcast |
| `RUST_OFFLINE` | Restricted Docker container | No external target access |

Container safeguards include `--pull=never`, `--network none`, read-only root, dropped capabilities, no-new-privileges and non-root execution. **Host-process EVM/Solana labs have weaker isolation** (offline flags + time/resource bounds), not a container network namespace. See [docs/SANDBOX_PROFILES.md](SANDBOX_PROFILES.md).

## 7. Phase 5.3 — registered full-auto synthetic-lab pipeline

This is a dependency-ordered **16-operation registry** in `bayyan_phase53.py`. An operation is chosen only from registered IDs, dependency closure is computed, and allowed operations are intersected with the workspace's `lab.json`. Unavailable ones become `SKIP/NOT_APPLICABLE`, never silently executed.

```mermaid
flowchart TD
    CMD["sandbox auto &lt;slug&gt; --sandbox-only"] --> GATE{"synthetic_local?<br/>authorization_status = synthetic_local_fixture?<br/>network off + baseline frozen?"}
    GATE -->|no| REFUSE["REFUSED, before write"]
    GATE -->|yes| SEL["Resolve selected operation IDs<br/>max 32 / dependency closure / canonical order"]
    SEL --> SOURCE["source-map → static-scan → invariants"]
    SOURCE --> FUZZ["fuzz-corpus: deterministic property corpus"]
    FUZZ --> POC["poc → controls → fuzz-lite → offline-fork"]
    POC --> PATCH["patch-apply: in-memory diff only"]
    PATCH --> REG["regression → regression-controls → fuzz-regression"]
    REG --> SIM["exploit-sim:<br/>SANDBOXED_EXPLOITATION_SIMULATION"]
    SIM --> RECORD["delegate → checkpoint → evidence-bundle"]
    RECORD --> RECEIPT["Receipt + evidence hashes + append-only index"]
    RECEIPT --> VERIFY["sandbox auto-verify: hash/claim verification"]
    VERIFY -->|hash mismatch / altered claims| REFUSE
    VERIFY -->|match| LOCAL["SYNTHETIC_LOCAL_ONLY<br/>production_impact: NOT_EVALUATED"]
```

**Operations by class:**

| Analysis / derive | Sandboxed execution | Evidence management |
|---|---|---|
| `source-map`, `static-scan`, `invariants`, `fuzz-corpus`, `patch-apply`, `exploit-sim` | `poc`, `controls`, `fuzz-lite`, `offline-fork`, `regression`, `regression-controls`, `fuzz-regression` | `delegate`, `checkpoint`, `evidence-bundle` |

`static-scan` in this auto-pipeline is a **bounded heuristic analysis** and is distinct from the Phase 6 Semgrep/CodeQL/Slither CLI runners. `fuzz-corpus` is **not coverage-guided fuzzing**. `offline-fork` is a sandbox isolation posture check for host-process lanes, **not an RPC fork**. `patch-apply` does **not** rewrite the analyzed repository. `delegate` records orchestration events; it is not automatically proof that an external OpenCode child session ran.

The write-capable `sandbox auto` operation is restricted to the registered runner roles (`poc-validator`, `regression-engineer`). Coordinator access to `auto-plan`, `auto-status`, `auto-operations`, and `auto-verify` is read-only. See [docs/PHASE53_FULL_AUTO_LAB.md](PHASE53_FULL_AUTO_LAB.md).

## 8. Control plane and auto-approval decision tree

```mermaid
flowchart TD
    ASK["Agent requests operation"] --> PARSE["Exact command / operation / argument validation"]
    PARSE --> VALID{"Registered operation, valid scope,<br/>safe arguments and permission role?"}
    VALID -->|no| DENY["DENY / refuse + record reason"]
    VALID -->|yes| MODE{"Within approved synthetic-lab<br/>auto-approval policy?"}
    MODE -->|yes| PRE{"Synthetic gate + baseline +<br/>operation allowlist satisfied?"}
    PRE -->|no| DENY
    PRE -->|yes| EXEC["AUTO: restricted local executor"]
    MODE -->|no| MANUAL["ASK / independent approval or deny;<br/>never interpret silence as approval"]
    EXEC --> AUDIT["Capture logs, hashes, limits and status"]
    AUDIT --> CHECK["Re-verify records; no production claim"]
```

The implementation contains **nine** narrowly specified sandbox-only auto-approval entries and **ten** explicit deny rules in `config/autonomy.json`. Generic shell, network, package installs, Git push, reporting, and target contact are **not** auto-approved. OpenCode prompts/permissions are defense-in-depth, **not** OS-level sandboxing. Phase 5.2 documented historical permission deviations; later regression fixes do not retroactively convert historical probe results to `PERMISSION_RUNTIME_VERIFIED`.

## 9. Evidence lineage, integrity and resumability

```mermaid
flowchart LR
    HEAD["Pinned repo HEAD / baseline snapshot"] --> RUN["Restricted sandbox operation"]
    RUN --> STD["stdout / stderr / exit / timing"]
    RUN --> INPUT["Hashed source and inputs"]
    STD --> REC["Sandbox record.json + SHA-256"]
    INPUT --> REC
    REC --> AGG["Run receipt / aggregate"]
    AGG --> INDEX["Append-only evidence index.jsonl"]
    AGG --> CPK["Stage checkpoint notes / resume ledger"]
    INDEX --> VERIFY["verify: re-hash files and compare claims"]
    CPK --> RESUME["resume: stage + next action + blockers"]
    VERIFY -->|valid| PROOF["Local evidence preserved"]
    VERIFY -->|mismatch| INVALID["INVALIDATED / fail closed"]
```

**Evidence classes must not be merged:**

| Label | Exact meaning |
|---|---|
| `UNVERIFIED` | Hypothesis / deployment correspondence not established |
| `CANDIDATE` | Scanner or analysis lead, not yet reproduced |
| `LOCALLY_REPRODUCED` | Reproduction claimed only with required local test evidence |
| `REGRESSION_CONFIRMED` | Before/after patch behaviour and controls documented |
| `PRODUCTION_RELEVANCE_VERIFIED` | Separate seven-state equivalence review plus recorded human approval |
| `SYNTHETIC_LOCAL_ONLY` | Runtime provenance of a synthetic lab result; never a real-world severity claim |

A synthetic lab may be `SYNTHETIC_LOCAL_POC_REPRODUCED` and `PATCH_VERIFIED` without creating an authorized bounty finding. Negative controls and duplicate/release checks are separate gates. Raw scanner streams or sessions may include local paths; sanitize before sharing externally.

## 10. Canonical CLI walkthrough (offline / synthetic example)

```bash
# Read-only foundation inspection
python3 auditctl.py doctor
python3 auditctl.py roles
python3 auditctl.py workflow synth-rust-authz
python3 auditctl.py selfcheck
python3 auditctl.py autonomy

# See four registered local profiles, scanners and allowed auto operations
python3 auditctl.py sandbox profiles
python3 auditctl.py scanners
python3 auditctl.py sandbox auto-operations

# Inspect a pre-existing synthetic fixture; do not confuse this with a real target
python3 auditctl.py sandbox auto-plan synth-rust-authz
python3 auditctl.py sandbox auto-status synth-rust-authz

# Execution ONLY in the registered synthetic fixture, by an authorized runner role:
python3 auditctl.py sandbox auto synth-rust-authz --sandbox-only

# Verify proof after the run
python3 auditctl.py sandbox auto-verify synth-rust-authz
python3 auditctl.py sandbox verify synth-rust-authz
python3 -m unittest discover -s tests -q
```

The `sandbox auto` example requires the local fixture and a correctly authorized runner context; in a coordinator/read-only session it must refuse. It is intentionally not an autonomous production-target command.

## 11. Source of truth / documentation change discipline

- **Workflow order and artifacts:** [config/workflow.json](../config/workflow.json), [docs/ORCHESTRATION.md](ORCHESTRATION.md).
- **Role permissions:** [`.opencode/agents/`](../.opencode/agents/), [config/roles/](../config/roles/), [`opencode.json`](../opencode.json).
- **Autonomy and refusals:** [config/autonomy.json](../config/autonomy.json), [docs/AUTONOMY_POLICY.md](AUTONOMY_POLICY.md).
- **Synthetic execution and receipts:** [`bayyan_phase53.py`](../bayyan_phase53.py), [docs/PHASE53_FULL_AUTO_LAB.md](PHASE53_FULL_AUTO_LAB.md).
- **Scanner registry and candidates:** [`bayyan_scanners.py`](../bayyan_scanners.py), [docs/SCANNERS.md](SCANNERS.md).
- **Deployment proof:** [docs/DEPLOYMENT_EQUIVALENCE.md](DEPLOYMENT_EQUIVALENCE.md).
- **Measured permission limitations:** [docs/PHASE52_PERMISSION_VALIDATION.md](PHASE52_PERMISSION_VALIDATION.md).

This is a **visual map of the implemented system**, not a claim that every documented adapter has been exercised against every real bug-bounty target. Whenever CLI rules or status vocabularies change, update this document alongside the source and its regression tests.

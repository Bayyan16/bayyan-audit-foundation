# BAYYAN Audit Foundation v0.1.0

**Goal:** a reproducible, offline-first bug bounty research workspace for Web, API, EVM/DeFi, Solana and Rust programs. The foundation creates workflow structure and safety gates; it does **not** claim to find vulnerabilities by itself.

## Visual workflow architecture

The [**detailed BAYYAN workflow diagrams**](docs/WORKFLOW_VISUAL.md) map the code-backed system from authorization and scope gates through the 8-agent orchestration, 11 sequential stages, offline scanners, four sandbox profiles, Phase 5.3's 16-operation synthetic auto-lab, evidence verification, and report boundaries.

```mermaid
flowchart LR
    S["Scope + provenance"] --> B["Pinned baseline"]
    B --> O["OpenCode / DeepSeek<br/>8 agent roles + 11 stages"]
    O --> A["Offline Semgrep / CodeQL / Slither"]
    O --> L["Restricted synthetic labs<br/>Web / EVM / Solana / Rust"]
    L --> P["Phase 5.3<br/>16 auto-lab operations"]
    A --> E["Candidate + hash-stamped evidence"]
    P --> E
    E --> V["PoC controls / regression / dedup"]
    V --> R["Evidence-based draft report"]
```

**Scope note:** automatic execution is restricted to allowlisted **synthetic local** operations; diagrams do not imply authorization for production scanning, mainnet broadcasts, or automated disclosure.

## Design principles

- Local source review first; no production traffic, target cloning, Docker image download, or automatic package installs.
- Exact commit pinning, frozen baseline and provenance tracked per target.
- Hypothesis → positive/negative controls → isolated PoC → regression → duplicate checks.
- Keep target sources and evidence out of public git by default.
- Zero third-party Python dependencies for foundation commands.

## Quick start in Ubuntu / WSL

```bash
cd ~/bayyan-audit-foundation
python3 auditctl.py doctor
python3 -m unittest discover -s tests -v
```

**Optional OpenKodo / OpenCode setup:** From official https://openkodo.ai/docs/cli install and authenticate `ok`, then run:

```bash
ok doctor
ok models
ok opencode --dry-run --model deepseek-v4.1-flash-1214
ok opencode --model deepseek-v4.1-flash-1214
opencode
```

Do not paste your API key in source files or chats. `ok opencode` adjusts the **global** OpenCode config. The `opencode.json` file here holds **project-specific V2 permissions**; the model/provider remains governed by the global config. OpenCode V1 configurations differ, so confirm `opencode --version` if config validation fails.

## DeepSeek Harness (optional runtime)

DeepSeek Harness is supported as an **alternative agent interface** alongside OpenCode. It uses this repository as its workspace; the existing `auditctl.py`, target gates, pinned-baseline requirements, evidence rules and safety policy remain authoritative. Harness does **not** automatically inherit `opencode.json` permissions or the eight executable OpenCode agents.

```bash
cd ~/bayyan-audit-foundation
python3 scripts/harness_readiness.py --json   # passive, offline PATH inventory
python3 auditctl.py doctor
python3 -m unittest discover -s tests -v
npx @deepseek-ai/dsh@0.3.0-rc.4 web --no-open  # explicit user-approved install/start
```

Select the Linux workspace `/home/bayyan/bayyan-audit-foundation` in the Web UI and configure the OpenKodo model through **Settings → Models** (not in the repository). In the session, start with [the Stage 0 Harness prompt](prompts/DEEPSEEK_HARNESS_STAGE0.md). See [DeepSeek Harness setup, limitations and safety gates](docs/DEEPSEEK_HARNESS.md).

**Never commit** the API key, local Web UI login token, model credentials, target workspaces, or unredacted audit artifacts. Running the Harness installer may download code; do so only with explicit approval.

## Commands

```bash
python3 auditctl.py doctor
python3 auditctl.py init example-target --ecosystem evm
python3 auditctl.py status example-target
python3 auditctl.py gate example-target
python3 auditctl.py freeze example-target
python3 auditctl.py checkpoint example-target threat-model --note "Mapped money-flow invariants"
python3 auditctl.py finding example-target F-001
```

### Orchestration commands (Phase 2)

```bash
python3 auditctl.py readiness                  # presence-only tool matrix; installs nothing
python3 auditctl.py roles                      # 8 coordinated audit roles
python3 auditctl.py roles source-code-analyst  # one role spec
python3 auditctl.py workflow example-target    # stage table, blockers, next command
python3 auditctl.py resume example-target      # last checkpoint + next stage
python3 auditctl.py stage start example-target scope
python3 auditctl.py stage complete example-target scope
python3 auditctl.py stage skip example-target closed --reason "awaiting program response"
python3 auditctl.py probe                      # local version probe; no installs or network
python3 auditctl.py agents                     # declarative roles vs executable subagents
python3 auditctl.py selfcheck                  # validate config coherence
```

### Phase 5 real-target readiness (still offline)

```bash
python3 auditctl.py onboard check drafts/program.json        # validate metadata, create nothing
python3 auditctl.py onboard create example-target --draft drafts/program.json --confirm-scope-reviewed
python3 auditctl.py prioritize example-target --template     # scaffold hypothesis ledger
python3 auditctl.py prioritize example-target                # research order, never severity
python3 auditctl.py equivalence init example-target
python3 auditctl.py equivalence record example-target SOURCE_COMMIT_VERIFIED --evidence ... --kind ...
python3 auditctl.py equivalence check example-target
python3 auditctl.py sandbox profiles                         # four adapters, all implemented
python3 auditctl.py sandbox plan synth-rust-authz --profile RUST_OFFLINE
python3 auditctl.py sandbox run  synth-solana-signer test-vulnerable   # offline SBF build + LiteSVM
python3 auditctl.py autonomy                                 # validate auto-approval boundaries
```

### Phase 6 registered offline scanners

```bash
python3 auditctl.py scanners                  # 3 registered scanners, presence only
python3 auditctl.py scan-semgrep <slug>       # runners only: local rule pack
python3 auditctl.py scan-codeql <slug>        # runners only: interpreted languages, build-mode=none
python3 auditctl.py scan-slither <slug>       # runners only: one Solidity file per local solc
python3 auditctl.py scan-status <slug>        # re-hash scanner evidence, read-only
```

Scans require a passing scope gate, a frozen baseline matching `HEAD` and a clean
pinned tree. Command lines are fixed argv arrays; no scanner flag or path comes
from an agent, workspace file or CLI string. Every run writes hash-stamped
evidence under `workspaces/<slug>/evidence/scanners/`, and every hit is a
`CANDIDATE` lead with `NOT_A_SEVERITY_CLAIM`. See `docs/SCANNERS.md`.

No command clones a target, pulls a container image, installs a package or
contacts a target. Registered scanners run offline against the pinned local tree
only. See `docs/TARGET_ONBOARDING.md`, `docs/DEPLOYMENT_EQUIVALENCE.md`,
`docs/PHASE5_RISK_PRIORITIZATION.md`, `docs/SANDBOX_PROFILES.md`,
`docs/AUTONOMY_POLICY.md` and `docs/SCANNERS.md`.

Stages are sequential (`environment → scope → baseline → source → threat-model → hypothesis → poc → regression → dedup → report → closed`). A stage cannot start until earlier stages resolve, and completion is refused while declared hard checks (scope gate, frozen baseline, clean pinned repo, live probing disabled) or required evidence artifacts fail. See `docs/ORCHESTRATION.md`.

After `init`, populate `workspaces/example-target/target.json` with **verified official scope, an evidence reference, in-scope assets, and a full SHA**. Clone the approved repository manually into `workspaces/example-target/repo/` and check out the exact SHA. `gate` will fail intentionally until all prerequisites are satisfied. No fake authorization is issued by the tool.

## Workflow files

- `AGENTS.md` — persistent instructions for OpenCode main agent
- `opencode.json` — project-level V2 permissions: `default_agent` = `master-coordinator`, shell/edit/web asks, deny list for installs, cleanup, network tools, push and submission commands
- `.opencode/agents/` — eight project-local V2 agent definitions (Phase 3.5): primary `master-coordinator` plus seven subagents
- `evidence/` — sanitized local evidence of real Phase 3.5 OpenCode delegation and permission-boundary sessions
- `auditctl.py` — doctor, workspace initialization, gate, freeze, checkpoint, finding, roles, workflow, stage, resume, readiness, agents, scanners, selfcheck
- `config/roles/` — eight version-controlled role specifications
- `config/workflow.json` — declarative stage graph: owner role, hard checks, required artifacts
- `config/toolchain.json` — presence-only per-ecosystem tool matrix plus validated local probe specs
- `config/onboarding.json`, `config/prioritization.json`, `config/deployment_equivalence.json`,
  `config/sandbox_profiles.json`, `config/autonomy.json` — Phase 5 declarative contracts
- `docs/WORKFLOW.md` — rigorous end-to-end workflow and exit criteria
- `docs/ORCHESTRATION.md` — role coordination, stage gates, interruption and resume protocol
- `docs/SANDBOX_SMOKE_TEST.md` — offline sandbox smoke-test plan using local resources only
- `docs/PHASE3_READINESS.md` — Phase 3 toolchain and orchestration readiness report
- `docs/PHASE35_AGENT_INTEGRATION.md` — Phase 3.5 executable agent integration report and test evidence
- `docs/TARGET_ONBOARDING.md` — Phase 5 authorized-target metadata specification and fail-closed intake
- `docs/DEPLOYMENT_EQUIVALENCE.md` — Phase 5 seven-state deployment evidence ladder
- `docs/PHASE5_RISK_PRIORITIZATION.md` — Phase 5 invariant catalog, scoring and severity guardrails
- `docs/SANDBOX_PROFILES.md` — Phase 5 WEB_LOCAL / EVM_LOCAL_FORK / SOLANA_LOCAL_VALIDATOR / RUST_OFFLINE adapters
- `docs/PHASE51_LABS_RESULTS.md` — measured results for the three new local labs (synthetic fixtures)
- `docs/AUTONOMY_POLICY.md` — Phase 5 auto-approval matrix and escalation rules
- `docs/SCANNERS.md` — Phase 6 registered offline scanners: registry, gate, fixed argv, evidence and limits
- `docs/PHASE5_READINESS.md` — Phase 5 readiness report, measured results and remaining blockers
- `docs/TOOLCHAIN.md` — tools and resource profiles
- `docs/SECURITY.md` — isolation boundaries, what these controls can/cannot guarantee
- `templates/` — target surface, invariant, finding and report templates
- `tests/` — offline unit tests

> Keep `opencode` running from **this project's root** so its `AGENTS.md` and permission rules are loaded. OpenCode tool permissions are not a substitute for OS/container isolation.

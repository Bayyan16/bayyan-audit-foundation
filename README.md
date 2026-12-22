# BAYYAN Audit Foundation v0.1.0

**Goal:** a reproducible, offline-first bug bounty research workspace for Web, API, EVM/DeFi, Solana and Rust programs. The foundation creates workflow structure and safety gates; it does **not** claim to find vulnerabilities by itself.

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

Stages are sequential (`environment → scope → baseline → source → threat-model → hypothesis → poc → regression → dedup → report → closed`). A stage cannot start until earlier stages resolve, and completion is refused while declared hard checks (scope gate, frozen baseline, clean pinned repo, live probing disabled) or required evidence artifacts fail. See `docs/ORCHESTRATION.md`.

After `init`, populate `workspaces/example-target/target.json` with **verified official scope, an evidence reference, in-scope assets, and a full SHA**. Clone the approved repository manually into `workspaces/example-target/repo/` and check out the exact SHA. `gate` will fail intentionally until all prerequisites are satisfied. No fake authorization is issued by the tool.

## Workflow files

- `AGENTS.md` — persistent instructions for OpenCode main agent
- `opencode.json` — project permissions: shell asks, pushes denied, no silent external directory edits
- `auditctl.py` — doctor, workspace initialization, gate, freeze, checkpoint, finding, roles, workflow, stage, resume, readiness
- `config/roles/` — eight version-controlled role specifications
- `config/workflow.json` — declarative stage graph: owner role, hard checks, required artifacts
- `config/toolchain.json` — presence-only per-ecosystem tool matrix plus validated local probe specs
- `docs/WORKFLOW.md` — rigorous end-to-end workflow and exit criteria
- `docs/ORCHESTRATION.md` — role coordination, stage gates, interruption and resume protocol
- `docs/SANDBOX_SMOKE_TEST.md` — offline sandbox smoke-test plan using local resources only
- `docs/PHASE3_READINESS.md` — Phase 3 toolchain and orchestration readiness report
- `docs/TOOLCHAIN.md` — tools and resource profiles
- `docs/SECURITY.md` — isolation boundaries, what these controls can/cannot guarantee
- `templates/` — target surface, invariant, finding and report templates
- `tests/` — offline unit tests

> Keep `opencode` running from **this project's root** so its `AGENTS.md` and permission rules are loaded. OpenCode tool permissions are not a substitute for OS/container isolation.

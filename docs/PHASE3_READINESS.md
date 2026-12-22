# Phase 3 readiness report — toolchain and offline environment validation

Date: 2026-12-22 (UTC) · Host: Linux 6.18.33.2-microsoft-standard-WSL2 (WSL2), x86_64 · Python 3.14.4
Git baseline: `9742ece820301da42dab98a6722b4c91be317daf` on `main`, working tree clean at start, no remotes configured.
No target workspace existed; `workspaces/` contains only `.gitkeep`.

## Overall verdict: DEGRADED

The local toolchain is installed and the core offline workflows execute successfully. Degradations are limited to missing optional tools (CodeQL, cargo-fuzz), unexercised deep runtime checks (fuzzer campaigns, Solana validator startup), and the deliberate absence of executable OpenCode subagent bindings. No target audit has been run.

| Area | Verdict | Evidence |
|---|---|---|
| Git baseline inspection | PASS | commit `9742ece`, branch `main`, no remotes, clean tree at start |
| Local binary version probe (23 probes) | PASS (22 installed / 1 missing) | `python3 auditctl.py probe` |
| Docker offline sandbox smoke | PASS | offline `docker run --pull=never --network none ...` exit 0, uid 65534, root not writable |
| Rust offline build/test | PASS | `cargo test --offline` in zero-dependency crate, exit 0 |
| Foundry offline compile | PASS | `forge build --offline --use ~/.local/bin/solc`, Solc 0.8.24, exit 0 |
| Slither local analysis | PASS | analyzed Counter.sol, 0 findings, exit 0 |
| Semgrep offline local rule scan | PASS | 1 expected match, 0 errors, exit 0 |
| Solana CLI / build-sbf | PASS (version) / validator start NOT_RUN | `solana --version`, `cargo build-sbf --version` exit 0 |
| Echidna / Medusa | DEGRADED | version only; no fuzz campaign exercised |
| Web/API toolchain | DEGRADED | `codeql` missing (optional); Semgrep present |
| EVM toolchain | DEGRADED | Foundry/Solc/Slither PASS; fuzzers version-only |
| Solana toolchain | DEGRADED | CLI/anchor/build-sbf present; validator start not run; cargo-fuzz missing |
| Rust toolchain | DEGRADED | cargo/rustc PASS offline test; cargo-fuzz missing |
| Roles loaded & stage ownership | PASS | 8 roles, 11 stages, ownership validated by `selfcheck` and tests |
| Executable OpenCode subagents | FAIL / MISSING_INTEGRATION | 0/8 roles bound (`python3 auditctl.py agents`) |
| Orchestration controls | PASS | ordering, resume, failure recovery, scope gate, evidence preservation tests |
| Full regression suite | PASS | 63 tests, OK |

### Toolchain readiness matrix

Functional test column: "version" = local version/help responder returned exit 0 within timeout; deeper tests listed separately below. Probe results came from `python3 auditctl.py probe --json`.

| Tool | Installed | Version | Probe / functional test | Missing deps | Ecosystem | Status |
|---|---|---|---|---|---|---|
| git | yes | 2.53.0 | PASS version | - | shared | PASS |
| python3 | yes | 3.14.4 | PASS version | - | shared | PASS |
| docker | yes | 29.10.1 (daemon 29.10.1) | PASS version + daemon + offline sandbox run | - | shared | PASS |
| docker-compose | yes | v5.8.1 | PASS version | - | shared | PASS |
| opencode | yes | v2.4.5 | PASS version | - | shared | PASS (no executable subagent bindings) |
| ok | yes | 0.1.15 | PASS version | - | shared | PASS |
| node | yes | v24.23.0 | PASS version | - | web | PASS |
| pnpm | yes | 9.15.9 | PASS version | - | web | PASS |
| semgrep | yes | 1.188.0 | PASS version (update check disabled) + offline local rule scan | - | web | PASS |
| codeql | **no** | - | MISSING | - | web | DEGRADED |
| solc | yes | 0.8.24 | PASS version | - | evm | PASS |
| slither | yes | 0.11.6 | PASS version + local contract analysis | solc (present) | evm | PASS |
| forge | yes | 1.7.1 | PASS version + offline compile | solc (present) | evm | PASS |
| cast | yes | 1.7.1 | PASS version (runtime not exercised) | - | evm | PASS |
| anvil | yes | 1.7.1 | PASS version (runtime not exercised) | - | evm | PASS |
| echidna | yes | 2.4.0 | PASS version; campaign NOT_RUN | - | evm | DEGRADED |
| medusa | yes | 1.5.1 | PASS version; campaign NOT_RUN | - | evm | DEGRADED |
| cargo | yes | 1.98.1 | PASS version + offline crate test | - | rust, solana | PASS |
| rustc | yes | 1.98.1 | PASS version + offline crate test | - | rust, solana | PASS |
| solana | yes | 2.3.0 (Agave) | PASS version | - | solana | PASS |
| anchor | yes | 0.32.1 | PASS version (build not exercised) | - | solana | PASS (shallow) |
| cargo-build-sbf | yes | 2.3.0 (platform-tools v1.48) | PASS version | - | solana | PASS (shallow) |
| solana-test-validator | yes | 2.3.0 | PASS version; validator start NOT_RUN | - | solana | DEGRADED |

Semgrep note: one early manual `semgrep --version` call printed Semgrep's own "new version available" banner before metrics/version-check disabling was applied. All auditctl probe runs pass `SEMGREP_ENABLE_VERSION_CHECK=0` and `SEMGREP_SEND_METRICS=off`; no target or production traffic occurred.

## Commands executed

```bash
# inspection
git rev-parse --show-toplevel; git status --short --branch; git log --oneline -5; git remote -v
# local version probes (timeout 15-20s each)
git --version; python3 --version; docker --version; docker compose version; docker info --format '{{.ServerVersion}}'
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}'    # local images only; no pulls
opencode --version; node --version; pnpm --version; semgrep --version; slither --version
forge --version; cast --version; anvil --version; cargo --version; rustc --version
solana --version; anchor --version; ok --version; cargo build-sbf --version
solc --version; echidna --version; medusa --version; solana-test-validator --version
# functional smokes (scratch under /tmp/opencode/phase3-smoke)
docker run --rm --pull=never --network none --read-only --tmpfs /tmp:rw,nosuid,noexec,size=16m \
  --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 --memory 256m --cpus 1 \
  --pids-limit 64 rust:1.100.1-bookworm sh -c 'echo sandbox-ok uid=$(id -u) root_writable=$(test -w / && echo yes || echo no)'
CARGO_NET_OFFLINE=true cargo new --vcs none --bin hello && cd hello && CARGO_NET_OFFLINE=true cargo test --offline --quiet
forge build --root /tmp/opencode/phase3-smoke/foundry --offline --use /home/bayyan/.local/bin/solc
slither src/Counter.sol --solc /home/bayyan/.local/bin/solc
SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off semgrep scan --disable-version-check --metrics=off --config rule.yml --json target.py
# orchestration / config validation
python3 auditctl.py selfcheck
python3 auditctl.py probe --json
python3 auditctl.py agents --json
python3 auditctl.py readiness
python3 -m unittest discover -s tests -v
```

Observed smoke results: Docker `sandbox-ok uid=65534 root_writable=no` (exit 0); Rust `test result: ok. 0 passed` (exit 0); Forge `Compiler run successful!` Solc 0.8.24 (exit 0); Slither `1 contracts with 102 detectors, 0 result(s) found` (exit 0); Semgrep `findings=1 ids=['smoke-eval-use'] errors=0` (exit 0).

## Orchestration validation

- **Stage ordering:** PASS — out-of-order starts rejected; unresolved prior stages block advancement (tests: `test_cannot_start_out_of_order`, `test_downstream_stages_blocked_before_scope`).
- **Checkpoint and resume:** PASS — checkpoints append-only; `resume`/`workflow` report last checkpoint, current stage and blockers (tests: `test_checkpoints_are_append_only`, `test_resume_reports_checkpoint_and_next`, `test_interrupted_stage_resumes_with_complete_hint`).
- **Failure recovery:** PASS — failed completion leaves the stage `in_progress`, writes no `complete` event, and succeeds after the missing condition is fixed (tests: `test_failed_completion_leaves_stage_recoverable`, `test_unauthorized_scope_cannot_complete`).
- **Scope authorization gate:** PASS — unauthorized target, live-probing-enabled target and unfrozen baseline all block (tests: `test_unauthorized_scope_cannot_complete`, `test_live_probing_enabled_blocks_scope`, `test_baseline_requires_freeze`).
- **Evidence preservation:** PASS — existing artifacts/checkpoints/ledger prefixes unchanged across failed transitions (tests: `test_failed_completion_preserves_existing_evidence`, `test_scaffold_never_overwrites_existing_evidence`).
- **Roles vs executable agents:** `python3 auditctl.py agents` reports 8 declarative roles and 0/8 executable bindings; `opencode.json` has no `agent` section and no `.opencode/agent*/` files exist. Treated as missing integration, not as operational subagents. Global OpenCode config was not inspected to avoid credential exposure and was not modified.

## Test evidence

`python3 -m unittest discover -s tests -v` → **Ran 63 tests in ~4s — OK**
- `tests/test_auditctl.py`: 6 (legacy, unchanged)
- `tests/test_orchestration.py`: 37 (34 Phase 2 + 3 Phase 3 recovery/evidence tests)
- `tests/test_phase3.py`: 20 (probe pass/fail/timeout/missing/requires/env/match/config validation, agent binding detection, selfcheck, CLI JSON shape)

All probe tests use fake shell scripts and a controlled `PATH`, so they are deterministic and need no network or installed toolchains.

## Local changes (uncommitted — review before committing)

- `auditctl.py` — added `probe`, `agents`, `selfcheck` commands and match-line selector; existing commands unchanged.
- `config/toolchain.json` — added validated `probes` list (23 entries).
- `tests/test_phase3.py` — new deterministic tests; `tests/test_orchestration.py` — 3 recovery/evidence tests.
- `docs/SANDBOX_SMOKE_TEST.md`, `docs/PHASE3_READINESS.md` — new; README/ORCHESTRATION updated with new commands.

Git status after work: M `auditctl.py`, M `config/toolchain.json`, M `tests/test_orchestration.py`, ?? `tests/test_phase3.py`, plus docs changes. Nothing staged, committed or pushed.

## Remaining blockers

1. `codeql` is not installed (Web/API dataflow analysis is degraded; Semgrep covers basic static checks).
2. No executable OpenCode subagents: the 8 roles are declarative specs; enabling subagents requires explicit user approval to edit agent configuration.
3. `cargo-fuzz` absent; Echidna/Medusa and Anvil/Cast runtime campaigns not exercised (version-only).
4. Solana local validator startup and full Anchor build were not run.
5. No real target workspace exists yet; stage engine and gates were validated only against synthetic fixtures and local toolchain smokes.
6. Phase 3 changes are uncommitted.

## Recommended next actions

1. Review the diff and commit Phase 3 locally (no push).
2. Optionally install CodeQL via an approved method, or accept Semgrep-only Web/API reviews.
3. Decide whether to bind the 8 declarative roles to executable OpenCode subagents (needs approval to modify project agent config; keep global config untouched).
4. Provide a legitimate in-scope repository and program rules, then run `init → target.json → gate → freeze → stage start scope`; only after that advance to source analysis.
5. When a Solana or EVM target is selected, run the corresponding unexecuted smoke steps (validator startup, fuzz campaign) under the documented resource caps before claiming those capabilities ready.

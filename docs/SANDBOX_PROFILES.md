# Sandbox execution profiles (Phase 5)

Four reusable adapter profiles are declared in `config/sandbox_profiles.json`:

| Profile | Ecosystem | Lab | Runner state | Executor | Network | Mainnet broadcast |
|---|---|---|---|---|---|---|
| `WEB_LOCAL` | web, api | `web-authz` | **implemented, measured** | pinned container | loopback in-container only | forbidden |
| `EVM_LOCAL_FORK` | evm | `evm-vault` | **implemented, measured** | host process (offline flags) | none | forbidden |
| `SOLANA_LOCAL_VALIDATOR` | solana | `solana-signer` | **implemented, measured** | host process + LiteSVM | none | forbidden |
| `RUST_OFFLINE` | rust | `rust-authz` | **implemented, measured** | pinned container | none | forbidden |

Every profile delegates to the same Phase 4/5.1 restricted runner
(`auditctl.py sandbox run`), which only accepts `synthetic_local` workspaces with
a passing declared-metadata gate, a clean pinned repo and a frozen baseline. Each
lab has a hard-coded operation allowlist; a workspace `lab.json` may narrow it but
never add to it.

The three adapters graduated on 2026-12-22 with executed, hash-backed evidence
(`docs/PHASE51_LABS_RESULTS.md`). Two of them are **host-process** lanes: they get
offline flags, `prlimit` and a wall-clock timeout, not a network namespace, and
every record states this weaker isolation explicitly.

Titles are deliberately narrower than the profile ids: `EVM_LOCAL_FORK` performs
offline compilation and tests with a local `solc` (no RPC, no fork snapshot, no
deployment) and `SOLANA_LOCAL_VALIDATOR` executes in LiteSVM (no validator
process, no ledger). Both limitations are recorded in the profile config.

## Commands

```bash
python3 auditctl.py sandbox profiles
python3 auditctl.py sandbox profile EVM_LOCAL_FORK
python3 auditctl.py sandbox plan synth-web-authz --profile WEB_LOCAL
python3 auditctl.py sandbox run synth-web-authz test-vulnerable --profile WEB_LOCAL
python3 auditctl.py sandbox run synth-evm-vault test-vulnerable
python3 auditctl.py sandbox run synth-solana-signer test-vulnerable
python3 auditctl.py sandbox verify synth-solana-signer
```

`sandbox plan` writes `evidence/sandbox/plans/<utc>-<profile>.json` and starts
nothing. `sandbox run --profile` refuses an unimplemented profile, a profile whose
`lab_id` does not match the workspace, and any operation outside the intersection
of profile, registered lab and workspace allowlists.

## Common requirements

All profiles declare:

- deterministic setup (fixed block/slot, seed, timezone, fresh directories)
- evidence fields: record/stdout/stderr hashes, exit code, artifact hashes,
  image/state identifiers
- positive and negative controls
- forbidden operations (egress, credential use, mainnet writes, host writes)
- refusal rules (no image pull, no remote RPC, no non-synthetic workspace)

## Execution boundary

Phase 5 adapter execution remains limited to `synthetic_local` workspaces that
pass the explicit synthetic-lab gate, have a frozen baseline and a registered
lab manifest. A real target workspace is refused with an explanation; enabling a
real adapter requires a separate reviewed change with its own tests and scope
gate, not a flag.

## Preserved Phase 4 runner

The restricted runner is unchanged in its isolation properties:

- `--pull=never`, `--network none`, `--read-only`, `--cap-drop ALL`,
  `no-new-privileges`, `65534:65534`, pids/memory/CPU limits
- no Docker socket, no host home, no writable host mount
- read-only input binds and tmpfs work directories
- hard-coded operation allowlist per lab, never a command string from an agent

`python3 auditctl.py sandbox verify <slug>` re-hashes every record, stdout,
stderr and input artifact. The Phase 4 lab remains at 37/37 verified records.

## Adding a real adapter later

An adapter graduates from `declared_unverified_adapter` to `implemented` only with:
a pinned local runtime, a deterministic plan, executable isolation tests,
positive and negative controls, hash-backed evidence, refusal tests and a
regression run. All four profiles met that bar on 2026-12-22; the evidence and the
recorded limitations are in `docs/PHASE51_LABS_RESULTS.md`. A profile whose
runtime is missing locally still reports `ready_for_execution: false` from the
presence-only readiness check — graduation is not a claim that the toolchain
exists on every host.

# Offline sandbox smoke-test plan

Scope: validate local audit tooling on synthetic fixtures **without** live targets, image pulls, package installs or target network traffic. Everything runs under `/tmp/opencode` with `--pull=never` / offline flags where available.

## Preconditions

- Local Docker daemon reachable and the image named below already present (`docker image inspect` succeeds). Never substitute an unpulled image; if missing, mark the step `NOT_RUN` and record the blocker.
- `solc` available locally (Foundry/Slither offline compile uses `--use`/`--solc`, no compiler download).
- Scratch root: `/tmp/opencode/phase3-smoke` (do not delete before capturing evidence).

## Step 0 — presence and version probe

```bash
python3 auditctl.py selfcheck
python3 auditctl.py probe [--json]
```

Expected: `selfcheck` PASS; `probe` reports installed/version for each tool, `MISSING` only for absent optional tools.

## Step 1 — Docker offline sandbox confinement (local image only)

```bash
docker run --rm --pull=never --network none --read-only \
  --tmpfs /tmp:rw,nosuid,noexec,size=16m --cap-drop ALL \
  --security-opt no-new-privileges --user 65534:65534 \
  --memory 256m --cpus 1 --pids-limit 64 \
  rust:1.100.1-bookworm sh -c 'echo sandbox-ok uid=$(id -u) root_writable=$(test -w / && echo yes || echo no)'
```

Expected: `sandbox-ok uid=65534 root_writable=no`, exit 0. Proves: non-root, read-only rootfs, no network, capability drop, PID/memory caps. Does not prove kernel isolation; use a VM for hostile build steps.

## Step 2 — Rust offline build/test crate

```bash
cd /tmp/opencode/phase3-smoke
CARGO_NET_OFFLINE=true cargo new --vcs none --bin hello
cd hello && CARGO_NET_OFFLINE=true cargo test --offline --quiet
```

Expected: zero-dependency crate compiles and `cargo test` reports ok with no registry access.

## Step 3 — Foundry offline compile with local solc

```bash
mkdir -p /tmp/opencode/phase3-smoke/foundry/src
# write foundry.toml (src=src, out=out, libs=[]) and src/Counter.sol (pragma 0.8.24)
timeout 120 forge build --root /tmp/opencode/phase3-smoke/foundry --offline --use /home/bayyan/.local/bin/solc
```

Expected: `Compiler run successful!` using Solc 0.8.24, no compiler download.

## Step 4 — Slither local analysis

```bash
cd /tmp/opencode/phase3-smoke/foundry
timeout 120 slither src/Counter.sol --solc /home/bayyan/.local/bin/solc
```

Expected: `1 contracts with N detectors, 0 result(s) found`, exit 0 on the clean fixture.

## Step 5 — Semgrep offline local rule scan

```bash
cd /tmp/opencode/phase3-smoke/semgrep
# rule.yml: local id smoke-eval-use, pattern eval(...), languages [python]
# target.py: def f(x): return eval(x)
SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off \
  timeout 90 semgrep scan --disable-version-check --metrics=off --config rule.yml --json target.py
```

Expected: 1 result `smoke-eval-use`, 0 errors, local ruleset only. Always pass the env flags so Semgrep does not perform its own update check.

## Step 6 — Solana toolchain (not yet fully exercised)

```bash
solana --version
cargo build-sbf --version
solana-test-validator --version
```

Expected: version strings only. Starting `solana-test-validator` binds loopback ports and is **NOT_RUN** in Phase 3; schedule it only when a Solana target requires it, with an explicit resource cap and no remote RPC.

## Step 7 — EVM fuzzers (version-only)

```bash
echidna --version
medusa --version
```

Runtime campaigns on a contract are **NOT_RUN** in Phase 3. Record as unverified functional capability until a real target harness exists.

## Recording rules

- Save exact command, exit code, timestamp, tool version and output under the target's `evidence/`/`poc/` once a target exists; project-level scratch stays in `/tmp/opencode`.
- A failing smoke step is evidence about the environment, not a product vulnerability.
- Remove nothing in `/tmp/opencode/phase3-smoke` or any workspace before evidence is archived and the user approves cleanup.

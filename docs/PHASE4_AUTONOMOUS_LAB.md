# Phase 4 — autonomous synthetic-lab execution

Date: 2026-12-22 (UTC) · Host: Linux x86_64 (WSL2) · Python 3.14.4 · Docker 29.10.1
Image: `rust:1.100.1-bookworm` (already present locally; no pull performed)
Workspace: `workspaces/synth-rust-authz` — **synthetic local fixture, not a real target**

## Why the PoC validator could not execute before

`poc-validator` and `regression-engineer` were configured with `execute: *` denied and no shell
allow. The global policy makes every non-allowlisted shell command `ask`, and `auditctl.py` had no
approved runner command. The role had nowhere to send a local test. This phase adds a **single,
narrow shell allow** for `python3 auditctl.py sandbox status|run|verify <slug>` and keeps every
other shell/execute path denied.

## Synthetic-lab gate separation

The existing real-target gate is unchanged. A workspace is treated as a synthetic lab only when
`workspace_kind == "synthetic_local"` and `authorization_status == "synthetic_local_fixture"`.
The synthetic branch additionally requires:

- program name begins with `SYNTHETIC`
- authorization evidence begins with `SYNTHETIC_LOCAL_FIXTURE:`
- every in-scope asset begins with `local-fixture:`
- repository URL is `file://` and resolves exactly to `workspace/repo`
- `lab.json` is present, `kind == synthetic_local`, and pins the local image
- full pinned commit, clean local repo, matching local origin
- `production_probing_allowed` is `false`

A real target cannot satisfy this branch: it requires `authorization_status == "authorized"`, an
HTTPS rules link and a non-synthetic repository. The gate output says
`SYNTHETIC LAB GATE PASSED (local fixture; not authorization)`.

## Runner interface

```bash
python3 auditctl.py sandbox doctor
python3 auditctl.py sandbox list
python3 auditctl.py sandbox status synth-rust-authz
python3 auditctl.py sandbox run synth-rust-authz <operation>
python3 auditctl.py sandbox verify synth-rust-authz
```

Registered operations for `rust-authz`:

| Operation | Expected | Verdict |
|---|---|---|
| `isolation` | exit 0, isolation markers | `ISOLATION_VERIFIED` |
| `build-vulnerable` | exit 0, `Finished` | `BUILD_OK` |
| `build-patched` | exit 0, `Finished` | `PATCH_BUILD_OK` |
| `test-vulnerable` | exit 101, unauthorized test fails | `SYNTHETIC_LOCAL_POC_REPRODUCED` |
| `test-controls-vulnerable` | exit 0, 3 controls pass | `NEGATIVE_CONTROLS_OK` |
| `test-patched` | exit 0, 2 tests pass | `PATCH_VERIFIED` |
| `test-controls-patched` | exit 0, 3 controls pass | `PATCH_CONTROLS_OK` |
| `repeat-vulnerable` | 3 independent runs reproduce | `REPEATABILITY_CONFIRMED` |
| `repeat-patched` | 3 independent runs pass | `PATCH_REPEATABILITY_CONFIRMED` |

The operation body is a fixed string in `auditctl.py`; the workspace cannot supply a command.
Cargo is forced offline. The fixture has no dependencies, no `build.rs` and no `.cargo/`.
Preflight rejects symlinks, unexpected files, dependencies, build hooks and source tokens such as
`std::process`, `std::net`, `unsafe`, `include!` and `std::fs`.

## Isolation flags

`docker run --rm --pull=never --network none --read-only --ipc none --cap-drop ALL
--security-opt no-new-privileges --user 65534:65534 --memory 512m --memory-swap 512m --cpus 1
--pids-limit 128 --ulimit ... --tmpfs /tmp:...noexec --tmpfs /work:...exec`

Binds are read-only source/harness (and optionally the patched file). There is **no writable host
mount**, no Docker socket, no host home mount, no `/var/run` mount, no privileged mode. The host
captures stdout/stderr; the container cannot write evidence files.

## Evidence model

Each run writes `workspaces/<slug>/evidence/sandbox/<run_id>/` with `stdout.txt`, `stderr.txt` and
`record.json`. The record includes the exact Docker argv, image ID, baseline commit, timestamps,
exit code, expected/observed checks, input artifact SHA-256 hashes and log hashes. An append-only
`index.jsonl` carries the record hash. `sandbox verify` recomputes every hash and fails if any input
artifact or log changed after the run.

## Actual result

The vulnerable baseline compiled and the unauthorized-access test failed as expected:

```
test authorized_owner_can_withdraw ... ok
test unauthorized_attacker_cannot_withdraw ... FAILED
assertion `left == right` failed
  left: Ok(60)
 right: Err(Unauthorized)
test result: FAILED. 1 passed; 1 failed
```

The patched source passed both tests, and the negative controls passed on both versions. Three
independent vulnerable runs and three independent patched runs produced the same verdicts. See
`notes/poc-log.md`, `notes/regression.md`, `findings/F-001.md` and
`evidence/sandbox/index.jsonl`.

## Safety boundaries preserved

- No real target, no external network, no package installation, no image pull.
- No global OpenCode/OpenKodo configuration change.
- No Git commit, push, report submission or target contact.
- Synthetic findings must not receive production Critical/High severity.

## Bring-up defects that were preserved, not hidden

Two runner/harness mismatches were found and fixed during bring-up. Their evidence records are kept
in `evidence/sandbox/index.jsonl` and are **not** counted as reproduction evidence:

| Record | Symptom | Cause | Fix |
|---|---|---|---|
| `build-vulnerable` (exit 101) | `error: no library targets found in package 'rust-authz-harness'` | the build operation ran `cargo build --lib` in the harness crate, which has no library target | build operations now run in `/work/authz-core` (the source crate) |
| `test-vulnerable` (exit 101, `UNEXPECTED_RESULT`) | `could not execute process ... Permission denied (os error 13)` | `/work` tmpfs was mounted `noexec`, so cargo could not run the compiled test binary | `/work` keeps `noexec` off (`exec`), `/tmp` keeps `noexec`; the isolation run now records `SANDBOX work_exec=yes` |

Both were infrastructure defects in the runner, not findings about the fixture. `sandbox verify`
re-verifies the preserved records and reports their hashes together with the successful ones.

## Known coverage gaps

- The hypothesis register says a differential probe for H-002 (non-owner with `amount > balance`
  getting `InsufficientFunds` from `withdraw` but `Unauthorized` from `withdraw_guarded`) would be the
  direct test. It was **not authored**, because adding test files changes the `artifact_hashes`
  recorded in every existing run and would invalidate `sandbox verify` for the evidence already
  collected. Evidence integrity was prioritised over extra probes; the gap is recorded rather than
  papered over.
- The same applies to the exact-drain (`amount == balance`) and `u64::MAX` boundary probes for
  H-003. The existing controls cover the sufficiency guard and the guarded path but not those two
  boundary values.
- A future lab can add those probes in a **new** workspace with its own freeze, so old evidence stays
  verifiable.

# Phase 5.1 — measured local lab results

Status: **synthetic local fixtures only.** Every result below was produced by
`python3 auditctl.py sandbox run` against a self-authored fixture inside this
repository's workspace area. Nothing here is a statement about a real target,
deployed contract, production service or third-party authorization.

Executed: 2026-12-22 (UTC). Host: Linux, unprivileged user `uid=1000`.

## 1. What now runs

| Lane | Lab id | Executor | Runtime | Workspace |
|---|---|---|---|---|
| Web / API | `web-authz` | pinned container | `rust:1.100.1-bookworm` (Python 3.11.2, sqlite 3.40.1), `--network none` | `workspaces/synth-web-authz` |
| EVM | `evm-vault` | host process | `forge 1.7.1`, local `solc 0.8.24`, `--offline` | `workspaces/synth-evm-vault` |
| Solana | `solana-signer` | host process | `cargo-build-sbf 2.3.0` + platform-tools **v1.54**, `litesvm 0.18.2` | `workspaces/synth-solana-signer` |
| Rust (pre-existing) | `rust-authz` | pinned container | `rust:1.100.1-bookworm` | `workspaces/synth-rust-authz` |

Every lab: hard-coded operation allowlist, frozen baseline, clean pinned repo,
passing declared-metadata gate, `python3 auditctl.py sandbox verify` re-hashable
evidence.

## 2. Verdicts (all PASS, all hash-backed)

Each lane ran the same seven verdicts: isolation, vulnerable reproduction,
controls on the vulnerable build, patched run, controls on the patch, and 3×
repeatability for both the reproduction and the patch.

| Lane | vulnerable | controls | patched | repeatability |
|---|---|---|---|---|
| Web | `SYNTHETIC_LOCAL_POC_REPRODUCED` (4/4 boundary tests fail) | `NEGATIVE_CONTROLS_OK` (5/5) | `PATCH_VERIFIED` (4/4 pass) | `REPEATABILITY_CONFIRMED` 3/3, `PATCH_REPEATABILITY_CONFIRMED` 3/3 |
| EVM | `SYNTHETIC_LOCAL_POC_REPRODUCED` (2/2 tests fail) | `NEGATIVE_CONTROLS_OK` (3/3) | `PATCH_VERIFIED` (2/2 pass) | 3/3 and 3/3 |
| Solana | `SYNTHETIC_LOCAL_POC_REPRODUCED` (boundary test fails on real SBF bytecode in LiteSVM) | `NEGATIVE_CONTROLS_OK` (3/3) | `PATCH_VERIFIED` (1/1) | 3/3 and 3/3 |
| Rust | `SYNTHETIC_LOCAL_POC_REPRODUCED` | `NEGATIVE_CONTROLS_OK` | `PATCH_VERIFIED` | 3/3 and 3/3 |

Latest aggregates (one file per verdict, referenced for review):

```
workspaces/synth-web-authz/evidence/sandbox/aggregate-20261222T160211Z-test-vulnerable-9e83d71d.json
workspaces/synth-web-authz/evidence/sandbox/aggregate-20261222T160220Z-repeat-patched-039ea566.json
workspaces/synth-evm-vault/evidence/sandbox/aggregate-20261222T160224Z-test-vulnerable-9c16c37c.json
workspaces/synth-evm-vault/evidence/sandbox/aggregate-20261222T160227Z-repeat-patched-81a24351.json
workspaces/synth-solana-signer/evidence/sandbox/aggregate-20261222T155856Z-test-vulnerable-54734cde.json
workspaces/synth-solana-signer/evidence/sandbox/aggregate-20261222T160156Z-repeat-patched-bef5b1c7.json
```

## 3. Isolation evidence actually observed

Container lane (`synth-web-authz`, isolation op):

```
SANDBOX uid=65534
SANDBOX root_writable=no
SANDBOX docker_socket=absent
SANDBOX net_ifaces=lo
SANDBOX caps=0000000000000000
SANDBOX no_new_privs=1
SANDBOX python=3.11.2|3.40.1
SANDBOX outbound=blocked
```

Host lanes report their weaker isolation instead of imitating the container one:
`SANDBOX rpc_env=0`, `SANDBOX foundry_offline=true`, `SANDBOX broadcast=forbidden`
(EVM) and `SANDBOX platform-tools=v1.54`, `SANDBOX mainnet_contact=none`,
`SANDBOX broadcast=forbidden` (Solana). Every host evidence record carries
`"isolation": {"process": "host", "network": "offline_flags_only", ...}`.

## 4. Reproducing a lane

```bash
python3 auditctl.py gate   synth-solana-signer
python3 auditctl.py freeze synth-solana-signer
python3 auditctl.py sandbox run   synth-solana-signer test-vulnerable
python3 auditctl.py sandbox run   synth-solana-signer test-controls-vulnerable
python3 auditctl.py sandbox run   synth-solana-signer test-patched
python3 auditctl.py sandbox run   synth-solana-signer repeat-vulnerable
python3 auditctl.py sandbox verify synth-solana-signer
```

The Solana lane needs the local crate cache and a warm harness target directory
(`/tmp/opencode/bayyan-svm-target`); the first run took 49 s, repeats 18 s each.
The offline SBF build required three measured constraints, all now encoded in the
lab body:

1. `--tools-version v1.54` — platform-tools v1.48 ships cargo 1.84, which cannot
   read this host's sparse-index cache nor parse edition-2024 manifests;
2. crate sources vendored from the local cache into a temp directory source,
   because offline index resolution is unreliable here;
3. `cargo vendor --offline` runs with the *host* cargo, while only the SBF build
   uses the platform-tools toolchain.

## 5. Evidence integrity

| Workspace | Run records | Verify result |
|---|---|---|
| `synth-rust-authz` | 50 | PASS — 50/50 |
| `synth-solana-signer` | 11 | PASS — 11/11 |
| `synth-web-authz` | 26 | 20 clean runs; 6 superseded runs flagged |
| `synth-evm-vault` | 31 | 19 clean runs; 12 superseded runs flagged |

The flagged records are **not tampering and not deleted**. They predate two
fixture corrections made during development (a wrong assertion in the web
control, and a test-logic bug in `test/Vault.t.sol`), so their recorded input
hashes no longer match the corrected fixtures. They are retained in place on
purpose: deleting or moving evidence to make a check turn green is exactly what
this framework forbids. The corrected fixtures were re-run end to end, and every
post-correction record verifies clean.

Superseded run ids (web): `20261222T154500Z-isolation-1-590119d4`,
`...T154506Z-test-vulnerable-1-d6229a0d`, `...T154524Z-test-vulnerable-1-8f95a076`,
`...T154536Z-test-controls-vulnerable-1-944464ca`, `...T154540Z-test-patched-1-4815c42a`,
`...T154547Z-test-patched-1-ae1e3279`.
EVM: all 12 runs between `20261222T154649Z` and `20261222T155101Z`.

## 6. What this does NOT establish

- **No production relevance.** No deployed code, program id, commit equivalence or
  live deployment was examined. Status stays at `LOCALLY_REPRODUCED`; nothing
  reaches `PRODUCTION_RELEVANCE_VERIFIED`.
- **No authorization.** A passing gate is declared-metadata consistency for a
  self-authored fixture, not proof that anyone authorized testing of anything.
- **Host lanes are not network-isolated.** EVM and Solana run as unprivileged host
  processes with offline flags, `prlimit` and a timeout. They are adequate for
  self-owned fixtures; they are not a containment boundary for untrusted code.
- **The EVM lane is not a fork.** No RPC, no state snapshot, no deployment, so
  fork-specific and mainnet-state-specific behaviour is out of scope.
- **The Solana lane is not a validator.** Execution is LiteSVM; the historical
  profile id `SOLANA_LOCAL_VALIDATOR` no longer describes the runtime.
- **Agent permission verification is still 0/8** (`PERMISSION_RUNTIME_VERIFIED`),
  unchanged by this work and reported separately in the Phase B evidence.

## 7. Tests

`python3 -m unittest discover -s tests` → **187 tests, OK**. The new
`tests/test_phase51_labs.py` (16 tests) pins the lane registry, the executor
dispatch (including that the Rust lane is untouched), the restricted host command
shape, the profile↔lab linkage, and the refusals: unregistered operation,
mismatched runtime, non-synthetic authorization status.

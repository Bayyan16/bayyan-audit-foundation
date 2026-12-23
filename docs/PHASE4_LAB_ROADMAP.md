# Phase 4 — subsequent controlled lab designs (NOT EXECUTED)

These labs are **designs only**. None of them is enabled, and `auditctl.py sandbox` has no
operation for them. Each requires a new hard-coded registry entry, a new synthetic workspace,
a fresh synthetic-lab gate/freeze, and a separate evidence review before execution.

Common rules for every lab:

- Local synthetic fixtures only; no production endpoint, no third-party account, no real user data.
- Image must already be present locally; the runner never pulls.
- `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`,
  non-root user, no Docker socket, no host home mount, no writable host mount.
- Operations are hard-coded in `auditctl.py`; workspace files cannot add an operation.
- The runner records exact command, exit code, timestamps, image ID, stdout/stderr SHA-256 and
  input artifact hashes; `sandbox verify` re-checks them.
- Do not assign production severity to a synthetic fixture. A synthetic reproduction is
  `SYNTHETIC_LOCAL_POC_REPRODUCED`; production relevance stays `UNVERIFIED`.

## WEB_LAB — authentication and authorization

- Fixture: a tiny local HTTP service with two roles and one protected route.
- Positive test: role A can read A's resource; role B is denied A's resource.
- Positive reproduction: a request with a forged role header or missing ownership check is accepted.
- Controls: legitimate role path, malformed token, expired token.
- Isolation: loopback inside a container with `--network none`; the client and server run in the
  same container namespace. No host port publishing, no external DNS.
- Extra guard: fixed request corpus; no fuzzing against a live service.

## SQL_LAB — local database input validation

- Fixture: SQLite or an embedded Postgres fixture with a small schema and synthetic rows.
- Positive test: parameterized query returns only the caller's row.
- Positive reproduction: string-concatenated query changes predicate or returns extra rows.
- Controls: legitimate parameterized query, escaped input, empty result set.
- Isolation: database file inside the container tmpfs; no host database, no network database.
- Extra guard: only fixed SQL inputs; no credential attacks, no external DB.

## RCE_LAB — harmless marker execution

- Fixture: a local parser/serializer that evaluates a fixed synthetic input.
- Positive test: a safe input produces a marker file in the container tmpfs.
- Positive reproduction: an unsafe input executes a harmless `printf`/marker command inside the
  container only; no host command, no network, no persistence.
- Controls: safe input, rejected input, marker absence.
- Extra guard: the only permitted command is a fixed `printf` marker; no arbitrary payloads.

## EVM_LAB — Foundry accounting and access control

- Fixture: a Foundry project with a synthetic token/vault and an access-control bug.
- Positive test: authorized account can withdraw its own balance.
- Positive reproduction: unauthorized account withdraws another account's balance or breaks an
  accounting invariant.
- Controls: authorized withdrawal, insufficient balance, zero-address rejection.
- Isolation: `forge test --offline` with a locally present solc; no RPC, no fork, no broadcasting.
- Extra guard: no private keys, no mainnet fork, no deployment.

## SOLANA_LAB — signer, owner, PDA and CPI validation

- Fixture: a local Rust/Anchor program with synthetic accounts and a missing signer or owner check.
- Positive test: authorized signer succeeds; wrong signer fails.
- Positive reproduction: missing signer/owner check permits an unauthorized state transition.
- Controls: correct signer, wrong owner, wrong PDA seeds, CPI account substitution.
- Isolation: LiteSVM/Surfpool local validator with no remote RPC, no real funds, no deployment.
- Extra guard: local keypairs generated for the fixture only; never reuse real keys.

## Gate for any future real-code research

Before moving from a synthetic lab to deployed-code research, require all of the following:

1. Written authorization and official program rules reviewed by the user.
2. Exact source/commit/binary equivalence verification, not inferred from GitHub HEAD.
3. A local state snapshot or deterministic fork of the deployed state.
4. Explicit scope for the asset, network and technique.
5. A separate review of the evidence before any report is drafted or submitted.

Until then, Phase 4 remains a synthetic, local-only capability demonstration.

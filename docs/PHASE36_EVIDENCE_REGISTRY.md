# Phase 3.6 — Runtime evidence registry repair

Date: 2026-12-22 (UTC) · Host: Linux x86_64 (WSL2) · Python 3.14.4 · Offline only
Baseline preserved: Phase 3.5 evidence was **not** rewritten. Phase 3.6 adds a separate versioned
manifest (`evidence/phase36_runtime_manifest.json`) plus a loader in `auditctl.py` that re-verifies
both generations on every run.

## Verdict

All eight roles now have **hash-verified** evidence of a real executed OpenCode session, and the
registry no longer conflates that with anything stronger. No exploit PoC was executed in this phase,
so no finding or agent is reported as reproduced.

| Metric | Value |
|---|---|
| Declarative roles | 8 |
| Registered executable agents | 8/8 |
| `AGENT_CONFIG_VALID` | 8/8 |
| `AGENT_RUNTIME_EXECUTED` | 8/8 (2 from Phase 3.5, 6 from Phase 3.6) |
| `AGENT_PERMISSION_VERIFIED` | 0/8 |
| `POC_LOCALLY_REPRODUCED` | 0 |
| `REGRESSION_CONFIRMED` | 0 |
| `DEPLOYMENT_RELEVANCE_VERIFIED` | 0 |
| Phase 3.6 exports accepted / rejected | 6 / 0 |
| SHA-256 hashes verified | 6 |
| Full regression suite | 99 tests, OK |
| `selfcheck` | PASS (8 checks) |

## Evidence schema (Phase 3.6)

`evidence/phase36_runtime_manifest.json` is a new file; the Phase 3.5 manifest is untouched.

```json
{
  "schema": "bayyan.phase36.runtime-evidence.v1",
  "version": 1,
  "generated_utc": "...",
  "evidence_root": "evidence/phase36_sessions",
  "export_command": "opencode session export <session-id> --sanitize",
  "sessions": [{
    "role": "poc-validator",
    "kind": "subagent",
    "parent_session_id": "ses_...",
    "child_session_id": "ses_...",
    "parent_evidence": "absent",
    "outcome": "succeeded",
    "provider": "openkodo",
    "model": "deepseek-v4.1-flash-1214",
    "variant": "medium",
    "evidence_path": "evidence/phase36_sessions/poc-validator.json",
    "sha256": "…64 hex…",
    "bytes": 6455,
    "assistant_messages": 3,
    "tool_calls": 2,
    "tool_errors": 0,
    "tools": ["read"],
    "timestamp_utc": "2026-12-22T13:24:42Z"
  }],
  "permission_probes": []
}
```

The manifest is a pointer plus integrity record. The loader re-derives every claimed fact from the
export itself and rejects the entry when anything disagrees.

## Status ladder

`AGENT_EVIDENCE_STATUSES` is deliberately separate from the finding `STATUS_VOCABULARY`
(`UNVERIFIED → CANDIDATE → LOCALLY_REPRODUCED → REGRESSION_CONFIRMED →
PRODUCTION_RELEVANCE_VERIFIED`). They are not interchangeable tokens:

| Status | Source | Never inferred from |
|---|---|---|
| `AGENT_CONFIG_VALID` | validated `.opencode/agents/*.md` + global permissions | a session transcript |
| `AGENT_RUNTIME_EXECUTED` | hash-verified export with matching role/session/outcome/model and ≥1 completed tool call | configuration alone |
| `AGENT_PERMISSION_VERIFIED` | a `permission_probes` record with `outcome: denied_as_expected`, hashed evidence and declared denied tools | a read-only transcript or a self-report |
| `POC_LOCALLY_REPRODUCED` | finding status **and** non-empty `poc/` **and** `notes/poc-log.md` | a `poc-validator` session |
| `REGRESSION_CONFIRMED` | finding status **and** `notes/regression.md` | a `regression-engineer` session |
| `DEPLOYMENT_RELEVANCE_VERIFIED` | finding status **and** `notes/deployment.md` or `snapshots/deployment.json` | source/commit inspection |

Observed Phase 3.6 sessions are read-only analysis: `poc-validator` made two `read` calls,
`regression-engineer` one `read` and one `grep`. Nothing was executed against a target, so the
reproduction statuses remain zero by construction.

## Verified session evidence

| Role | Session | Outcome | Tools | Parent attribution |
|---|---|---|---|---|
| `scope-provenance-analyst` | `ses_d6216fb32ffeX0HuUqsDAyFePF` | succeeded | 4 read, 2 glob | declared-only |
| `vulnerability-researcher` | `ses_d6215b22effeAoIHX7cJbPsKq9` | succeeded | 3 read | declared-only |
| `poc-validator` | `ses_d621309d1ffeUDOhvoGTLq5Tlb` | succeeded | 2 read | declared-only |
| `regression-engineer` | `ses_d62125396ffdbf443K6VzGMx1h` | succeeded | 1 read, 1 grep | declared-only |
| `duplicate-analyst` | `ses_d62114aa4ffemR9dlTU0m1tiGG` | succeeded | 2 read, 4 glob, 1 grep, 1 read | declared-only |
| `security-reporter` | `ses_d6210b84bffelwqBoqz0M2JrkH` | succeeded | 6 read, 1 grep (1 read error) | declared-only |

All six exports share parent `ses_d621982c5ffearA3F29L0zB5UN`, whose export was **not** provided.
The child executions stand on their own evidence, but parent-child attribution is recorded as
`declared_only` and cannot be promoted to a verified coordinator delegation without the parent
export. Phase 3.5 remains the only parent/child pair with both sides stored.

## Fail-closed validation

Per manifest entry, all of the following must hold before a session is accepted:

1. entry is an object; `role` is registered; `kind` is `primary`/`subagent`
2. required strings present; `session_id`/`parent_session_id`/`child_session_id` match `^ses_[A-Za-z0-9_]+$`
3. manifest `outcome` is `succeeded` and the export `info.outcome` is `succeeded`
4. `evidence_path` resolves inside the project root and the file exists
5. recomputed SHA-256 equals the manifest hash; byte size matches
6. export parses as JSON with an `info` object
7. `info.id` equals the child/session id and `info.parentID` equals the parent id
8. `info.agent` equals the role; `info.model.providerID`/`id`/`variant` equal the manifest
9. at least one assistant tool call reached `state.status == completed`; declared
   `tool_calls`/`tool_errors`/`tools` match the transcript
10. redaction markers exist; no credential-like patterns (AWS/GitHub/OpenAI/Slack keys, private
    keys, email addresses)
11. the session id is not duplicated in the manifest and not already registered by Phase 3.5

Any failure rejects the entry (no runtime credit) and records an error; there is no partial credit.
Unregistered non-empty files in `evidence/phase36_sessions/` are reported as warnings and are not
counted; zero-byte placeholders such as `ROLE_NAME.json` are ignored.

Negative tests cover missing manifest, empty manifest, missing file, empty file, invalid JSON,
wrong role, wrong parent, duplicate session id, phase 3.5 collision, invalid outcome (both sides),
modified/corrupted evidence, credential content, no tool calls, no model identity, wrong schema and
malformed `sessions`. Finding-status claims without artifacts are errors, not counts.

## Sanitization review

No credential pattern was found in any stored export. One real hygiene gap remains:

- `evidence/phase36_sessions/security-reporter.json` contains three occurrences of
  `/home/bayyan/bayyan-audit-foundation…` inside a tool error message. This discloses the local
  username and workspace path. It is **not** a credential, and the session is still counted as
  executed, but the file must be re-exported/redacted before any external sharing.
  The registry records this as a warning (`hygiene_ok: false`) rather than silently passing it.

Files were not edited in place: evidence is append-only and the manifest pins the current hashes.

## Commands

```bash
python3 auditctl.py agents --json      # registered 8, config_valid 8, executed 8, permission 0, poc 0
python3 auditctl.py selfcheck --json   # passed true, 8 checks
python3 -m unittest discover -s tests -q   # Ran 99 tests — OK
```

`agents` prints the six statuses separately, the integrity line and every registry error/warning;
`selfcheck` now includes the registry reconciliation and a hygiene check.

## Local changes (uncommitted — review before committing)

- `evidence/phase36_runtime_manifest.json` — new versioned manifest (hashes + observed facts).
- `auditctl.py` — `PHASE36_*` constants, SHA-256/sanitization helpers, entry and permission-probe
  validators, `load_phase36_evidence`, `load_finding_status_evidence`,
  `reconcile_agent_statuses`, registry wiring in `agents`/`selfcheck`.
- `tests/test_phase36_evidence.py` — 21 tests (negative, positive control, status separation,
  shipped-manifest integrity, CLI contract).
- `docs/PHASE36_EVIDENCE_REGISTRY.md` — this document.

No Git push, no target contact, no package installation, no global OpenCode changes, and no edits to
Phase 3.5 evidence or the empty `ROLE_NAME.json` placeholder.

## Remaining blockers

1. **No exploit PoC has been executed.** Reproduced/regression/deployment statuses are 0 and must
   stay 0 until an artifact-backed finding exists.
2. **`AGENT_PERMISSION_VERIFIED` is 0/8.** Phase 3.5's permission smoke is a redacted self-report;
   the loader requires a `permission_probes` record with `denied_as_expected` and hashed evidence.
   Add such a record (or a machine-checkable denial export) to promote the relevant role.
3. **Parent attribution for Phase 3.6 is declared-only.** Export the parent session
   `ses_d621982c5ffearA3F29L0zB5UN` under `evidence/phase36_sessions/` and register it to verify it.
4. **Path leakage** in `security-reporter.json` — re-export with `--sanitize` and update the manifest
   hash before sharing evidence externally.
5. **No real target:** `workspaces/` is empty, so scope gates, PoC sandboxing and deployment
   provenance remain unexercised. A passing scope gate is metadata consistency, not authorization.
6. **`codeql` remains missing** (unchanged); deployment provenance remains user-verified.

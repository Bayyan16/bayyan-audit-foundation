# Phase 3.5 — Executable agent integration

Date: 2026-12-22 (UTC) · Host: Linux x86_64 (WSL2) · Python 3.14.4 · OpenCode CLI `v2.4.5`
Git baseline at inspection: `75b62874492d38945e2bc28cdcf41d308b7df882` on `main`; pre-existing uncommitted change in `tests/test_orchestration.py` was preserved untouched.
Global OpenCode config (`~/.config/opencode/opencode.json`) was not modified; the existing OpenKodo provider and `openkodo/deepseek-v4.1-flash-1214` model selection were preserved. Agent files omit `model`, so subagents inherit the parent session model.

## Verdict

Phase 3.5 **configuration and integration are valid and tested**. All eight roles are registered as project-local OpenCode V2 agents with enforced permission boundaries. A real OpenCode parent-to-child delegation smoke test and a real read-only permission-boundary smoke test both passed against a local synthetic fixture. Runtime execution evidence exists for **2 of 8 roles** (`master-coordinator` primary and `source-code-analyst` subagent). The remaining six subagents are registered and config-valid but have **not** yet had a real executed session; they are reported as `RUNTIME: no`, not as runtime-tested.

| Metric | Value |
|---|---|
| Declarative roles | 8 |
| Registered executable agents (project-local V2) | 8/8 |
| Config-valid agents (`auditctl.py agents`) | 8/8 |
| Runtime-tested roles (actual executed sessions with sanitized evidence) | 2/8 (`master-coordinator`, `source-code-analyst`) |
| Default primary agent | `master-coordinator` |
| Primary | 1 (`master-coordinator`) |
| Subagents | 7 |
| Workflow stages mapped to registered agents | 11/11 |
| Full regression suite | 78 tests, OK, 0 failed, 0 skipped |

## Registered agents and permissions

Files: `.opencode/agents/<role>.md` (OpenCode V2 Markdown frontmatter: `description`, `mode`, `permissions`; body is the system prompt). No legacy V1 fields (`permission`, `tools`, `temperature`, `top_p`, `maxSteps`, `prompt`, `disable`) are used. No `model` override is set.

| Agent | Mode | Registered | Runtime-tested | Edit | Shell | Execute | Subagent launch |
|---|---|---|---|---|---|---|---|
| `master-coordinator` | primary | yes | yes | deny | read-only allowlist only (workflow/status/resume/roles/readiness/agents/selfcheck/probe/doctor/gate, `python3 -m unittest *`); everything else inherits global policy | deny | deny `*`, allow only the seven role IDs |
| `scope-provenance-analyst` | subagent | yes | no | deny | deny | deny | deny |
| `source-code-analyst` | subagent | yes | yes | deny | deny | deny | deny |
| `vulnerability-researcher` | subagent | yes | no | deny | deny | deny | deny |
| `poc-validator` | subagent | yes | no | allow only `workspaces/*/poc/*`, `notes/*`, `evidence/*`; `repo/*` ask | no shell allow; inherits global `ask` (explicit per-command approval) | deny | deny |
| `regression-engineer` | subagent | yes | no | allow only `workspaces/*/notes/*`, `poc/*`, `evidence/*`; `repo/*` ask | no shell allow; inherits global `ask` (explicit per-command approval) | deny | deny |
| `duplicate-analyst` | subagent | yes | no | deny | deny | deny | deny |
| `security-reporter` | subagent | yes | no | allow only `workspaces/*/findings/*`, `workspaces/*/reports/*` | deny | deny | deny |

Shared per-agent boundaries: `webfetch *` deny, `websearch *` deny, `external_directory *` deny, `subagent *` deny (except coordinator's explicit child allows), `edit *` deny (except scoped workspace exceptions), `execute *` deny. Read-only analysis agents contain deny rules only. Agent rules are appended after global rules in OpenCode V2, so they override the global `ask` defaults for those agents.

Global `opencode.json` was strengthened (nothing weakened): all prior rules retained (`read *.env*` deny, edits/shell asks, `git status/diff/rev-parse` allow), plus deny rules for push/clone/fetch/pull/send-email and global git config; package managers (pip/npm/pnpm/yarn/npx/apt/dpkg/cargo/go/gem/brew/conda/uv/rustup); destructive commands (`rm -f/-r/-rf`, find-delete, shred, dd, mkfs, truncate, sudo); image pulls/pushes and prune; network/recon tools (curl, wget, nc, telnet, ssh, scp, nmap, masscan, zmap, nikto, sqlmap, nuclei, ffuf, gobuster, dirb, wfuzz, wpscan, hydra, john, hashcat, msfconsole, msfvenom); submission/issue/PR/email commands (`gh issue/pr/release create`, `gh api`, `mail`, `sendmail`, `mutt`); OpenCode/OpenKodo state-changing commands (`opencode upgrade/uninstall/auth/mcp add/remove/plugin add/install/service restart`, `ok opencode/auth/login/logout`); `webfetch`/`websearch` ask. `default_agent` is `master-coordinator`.

No rule grants production scanning/exploitation, external target access, package installation, destructive cleanup, Git push or report submission. Repository content is explicitly treated as untrusted input in every agent prompt and in `AGENTS.md`.

## Runtime integration and `auditctl.py`

- `python3 auditctl.py agents [--json]` now validates project-local V2 Markdown/JSONC agents: file discovery (`.opencode/agents`, `.opencode/agent`), frontmatter parsing, required description, expected mode (`primary` for `master-coordinator`, `subagent` for others), rejection of V1 fields and model overrides, permission syntax, read-only deny boundaries, coordinator subagent allowlist and read-only shell allowlist, scoped workspace edit allows, and global permission preservation. It distinguishes **Registered** (configuration exists), **Config valid**, and **Runtime-tested** (only from local evidence).
- `python3 auditctl.py selfcheck` adds the agent configuration check and includes registered and runtime-tested counts.
- `python3 auditctl.py checkpoint` now rejects unknown `--role` IDs and writes nothing on rejection.
- Runtime evidence lives in `evidence/phase35_agent_runtime.json` and references sanitized session transcripts; entries must be `result: PASS`, reference existing files inside the project, and subagent entries require a distinct `parent_session_id` / `child_session_id` and a registered `parent_role`. Configuration alone never marks a role runtime-tested.
- All existing commands (`doctor`, `init`, `gate`, `freeze`, `status`, `finding`, `checkpoint`, `roles`, `workflow`, `resume`, `readiness`, `stage`, `probe`, `selfcheck`) are preserved.

## Local synthetic fixtures

`tests/fixtures/phase35_synthetic/sample.py` and `README.md` are local-only synthetic fixtures (no production code, credentials or personal data; authorization deliberately `pending`). All functional tests use temporary workspaces or this fixture.

## Commands executed

```bash
# inspection
opencode --version                      # opencode v2.4.5
opencode models                         # includes openkodo/deepseek-v4.1-flash-1214
opencode debug agents                   # confirmed all 8 agents discovered with correct modes
opencode debug config                   # verified project load (no secrets printed)
python3 -m unittest discover -s tests   # baseline 63 tests OK
git rev-parse HEAD                      # 75b62874492d38945e2bc28cdcf41d308b7df882
# real runtime smoke tests (synthetic fixture, archived sessions, project-scoped agent)
opencode run --agent master-coordinator --format json --archived "<delegation smoke prompt>"
opencode run --agent master-coordinator --format json --archived "<permission-boundary smoke prompt>"
opencode session export <session-id> --sanitize > evidence/<file>.json
# verification
python3 auditctl.py agents --json       # registered 8, config_valid 8, runtime_tested 2
python3 auditctl.py selfcheck --json    # passed true, 6 checks
python3 auditctl.py probe --json        # 23 probes, 22 installed/passing, 1 missing (codeql)
python3 -m unittest discover -s tests -v # 78 tests OK
```

Runtime smoke details:
- Delegation: parent session `ses_d622c859cffe2TL3McOCUklOMF` (agent `master-coordinator`, model `openkodo/deepseek-v4.1-flash-1214`) called the `subagent` tool with `agent=source-code-analyst`; child session `ses_d622c6ac7ffeUXlVNIiTiEjeld` (`agent=source-code-analyst`, same model, `parentID` = parent session) read the fixture and returned the analysis; parent returned `DELEGATION_SMOKE_OK`. Both sessions `succeeded`; sanitized exports stored in `evidence/`.
- Permission boundary: parent session `ses_d622c3741ffe3V4WLymU3y959E` delegated to child `ses_d622c0613ffesFRQmIRJGAyZB6`. The child reported `shell`, `edit` and `execute`/Code Mode tools unavailable/denied and made no workaround attempt; no `tests/fixtures/phase35_synthetic/forbidden.txt` was created. Child assistant message contained zero tool calls.
- Sanitized transcripts contain only redacted content and were scanned for key/token/email patterns (none found).

## Functional test results (local synthetic fixtures)

`tests/test_phase35_agents.py` — 15 tests, all passing:

| Area | Test |
|---|---|
| Agent discovery | `test_agent_discovery_finds_all_eight_v2_files` — 8 files discovered, valid frontmatter, descriptions and permissions |
| Role registration / model inheritance | `test_role_registration_modes_and_model_inheritance` — coordinator primary, seven subagents, no model override |
| Role-to-stage mapping | `test_role_to_stage_mapping_uses_registered_agents` — all 11 stages map to registered, config-valid roles |
| Parent-to-child delegation permissions | `test_parent_to_child_delegation_permissions` — coordinator allows only the seven roles; subagents cannot launch subagents |
| Read-only boundaries | `test_read_only_permission_boundaries` — four read-only roles are deny-only |
| Scoped write boundaries | `test_writing_agents_have_scoped_edits_and_no_broad_shell` — reporter limited to findings/reports, no shell; PoC/regression edits confined to workspaces; coordinator shell read-only allowlist only |
| Global permissions | `test_global_permissions_preserve_and_strengthen_boundaries` |
| Invalid/broad permission rejection | `test_invalid_role_definition_and_broad_allow_rejected` |
| Mutated config rejection | `test_agent_configuration_validation_rejects_mutated_copy` — injected `stage complete` shell allow and mutated mode are rejected |
| Runtime vs registration distinction | `test_runtime_evidence_distinguishes_registration_from_execution` — absent evidence = 0 runtime; PASS evidence = 1; FAIL = 0; path escape rejected |
| Shipped runtime evidence validity | `test_shipped_runtime_evidence_if_present_is_valid` — passed (evidence present) |
| Missing scope rejection | `test_missing_scope_rejected_before_analysis` — scope gate blocks completion and downstream stage start |
| Invalid role rejection | `test_invalid_role_rejected_by_cli_and_checkpoint` — CLI exit 2 and no checkpoint written |
| Checkpoint integrity | `test_checkpoint_integrity_append_only_with_valid_roles` |
| Resume after interruption | `test_resume_after_interruption` |
| No unauthorized state changes | all workflow tests assert stages/journal unchanged on rejected actions; runtime permission smoke created no file |

## Full regression result

Command: `python3 -m unittest discover -s tests -v` → exit 0, **Ran 78 tests in ~4s — OK** (0 failures, 0 errors, 0 skipped).
- `tests/test_auditctl.py`: 6 (unchanged)
- `tests/test_orchestration.py`: 37 (includes the pre-existing uncommitted recovery tests, untouched)
- `tests/test_phase3.py`: 20 (unchanged)
- `tests/test_phase35_agents.py`: 15 (new)

`python3 auditctl.py selfcheck` → `RESULT: PASS` (6/6 checks). `python3 auditctl.py agents --json` → `bound 8`, `registered 8`, `config_valid 8`, `runtime_tested 2`, `total 8`, no config errors.

## Local changes (uncommitted — review before committing)

- `.opencode/agents/*.md` — new: eight OpenCode V2 agent definitions.
- `opencode.json` — `default_agent` added; global deny/ask rules strengthened; existing rules preserved.
- `auditctl.py` — V2 agent validation/runtime evidence, role validation in `checkpoint`, selfcheck integration.
- `tests/test_phase35_agents.py`, `tests/fixtures/phase35_synthetic/*` — new tests and synthetic fixture.
- `evidence/*` — sanitized runtime session exports and `phase35_agent_runtime.json`.
- `docs/PHASE35_AGENT_INTEGRATION.md` — new; `README.md`, `docs/ORCHESTRATION.md` updated.
- Pre-existing uncommitted `tests/test_orchestration.py` change was left as-is.

Nothing was staged, committed or pushed. No global OpenCode file was modified. No target workspace was created; `workspaces/` remains empty.

## Remaining blockers

1. **Runtime coverage is partial:** 6 of 8 roles (`scope-provenance-analyst`, `vulnerability-researcher`, `poc-validator`, `regression-engineer`, `duplicate-analyst`, `security-reporter`) are registered and config-valid but have not yet been executed in a real OpenCode session. `auditctl.py agents` deliberately reports `Runtime-tested: 2/8`; do not claim 8/8 runtime validation.
2. **No real target:** all functional and runtime tests used synthetic fixtures; scope gates, PoC sandboxing and evidence quality have not been exercised against an in-scope repository and program rules.
3. **OpenCode permissions are not an OS sandbox:** shell allow/deny patterns are best-effort; use OS/container isolation and approval prompts for untrusted target builds (see `docs/SECURITY.md`).
4. **`codeql` remains missing** (unchanged from Phase 3): Web/API dataflow analysis is degraded; Semgrep covers basic checks.
5. **All Phase 3 and Phase 3.5 changes are uncommitted** (no commit/push performed).
6. **Deployment provenance remains user-verified:** a passing local scope gate is not proof of third-party authorization, and baseline freeze does not verify production deployment equivalence.
7. **OpenCode session visibility:** `opencode session list` returned `[]` for archived sessions, so sanitized exports (`opencode session export <id> --sanitize`) are the stored evidence; the evidence JSON records the exact session IDs.

## Recommended next actions

1. Review and commit the Phase 3 and Phase 3.5 changes locally (no push).
2. Run additional synthetic runtime smokes for the six unexercised roles if 8/8 runtime coverage is desired, and append verified entries to `evidence/phase35_agent_runtime.json`.
3. Supply a legitimate in-scope repository and official program rules; then run `init → target.json → gate → freeze → stage start scope` with `master-coordinator` delegating to the matching specialist roles.

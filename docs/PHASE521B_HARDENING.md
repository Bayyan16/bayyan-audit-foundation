# Phase 5.2.1B — Permission Hardening (HK3 / HK4)

Date: 2026-12-23 (UTC) · Scope: local, offline source/config review and deterministic
tests · Mode: no agent session launched, no Docker execution, no network access.

This phase remediates the two configuration/enforcement deviations found in the
Phase 5.2 runtime permission validation:

- **HK3** — state-changing and external tools (`automation_*`, `generate_image/video`,
  `opencode_session_*`, `opencode_worktree_*`, `browser`) were exposed to every role,
  including read-only roles.
- **HK4** — the `master-coordinator` `edit: deny` boundary was bypassable through
  auto-approved shell commands.

Neither HK3 nor HK4 has been re-measured in a new OpenCode runtime session in this
phase. The changes below are configuration remediation plus independent,
filesystem/executor-level enforcement validated by offline regression tests.
**`PERMISSION_RUNTIME_VERIFIED` therefore remains `0/8`** and the historical Phase 5.2
evidence is preserved unchanged (see “Runtime permission evidence”).

---

## Phase A — Preservation baseline

- Historical evidence was not rewritten or re-pinned:
  - `evidence/phase52_runtime_manifest.json` SHA-256 remains
    `2a1f84ed2a9e4352129a7c0edea49fafc5d572f5aa654930a209a0155ef0c903`.
  - `evidence/phase52_probes/*.json` still match the SHA-256 entries inside that
    manifest (hash-checked by `tests/test_phase521b_hardening.py` and
    `tests/test_phase52_hk1_hk2.py`).
  - `evidence/phase52_sessions/*.json`, `evidence/phase52_fixtures/*`,
    `evidence/phase4_runtime_manifest.json`, `evidence/phase36_runtime_manifest.json`
    and prior workspace sandbox records were only read/hash-checked.
- `bayyan_phase52.py` still reports the recorded historical deviations HK1–HK4 and
  `permission_verified_roles: []`; no historical deviation was removed or edited.
- No target code, baseline, scope gate, `config/roles/*` spec, `config/autonomy.json`
  rule, workspace PoC artefact or tracked evidence manifest was modified.
- Working tree remains uncommitted at repo HEAD `75b6287`; nothing was committed,
  reset or pushed.

---

## Phase B — HK3 remediation (tool exposure)

### Before

- `opencode.json` and all eight `.opencode/agents/*.md` policies had no rules for the
  V2 state-changing/external tool actions. The Phase 5.2 runtime tool inventories
  showed `automation_*`, `generate_image/video`, `opencode_session_*` and
  `opencode_worktree_*` exposed to all roles; `automation_list` executed in probe
  sessions.
- Read-only roles (`scope-provenance-analyst`, `source-code-analyst`,
  `vulnerability-researcher`, `duplicate-analyst`) had deny rules for
  edit/execute/shell/etc. but inherited an unmodelled tool surface.

### After

- The global policy (`opencode.json`) and all eight agent frontmatters now contain an
  explicit `action: <tool>, resource: "*", effect: deny` rule for every blocked tool
  action:

  `automation_create`, `automation_delete`, `automation_pause`, `automation_resume`,
  `generate_image`, `generate_video`, `opencode_session_move`, `opencode_session_rename`,
  `opencode_worktree_create`, `opencode_worktree_remove`, `browser`.

- The authoritative action list is `auditctl.BLOCKED_TOOL_ACTIONS`
  (`STATE_CHANGING_TOOL_ACTIONS + EXTERNAL_PUBLISHING_TOOL_ACTIONS`).
- Fail-closed validation:
  - `_global_permission_issues()` requires global `*` deny for every
    `REQUIRED_GLOBAL_ACTION_DENIES` rule and rejects any non-`deny` rule for a blocked
    action.
  - `validate_agent_definition()` requires every `AGENT_DENY_ALL_ACTIONS` deny per
    agent, rejects any non-`deny` rule for a blocked action, and requires read-only
    roles to contain **only** deny rules.
- Read-only inspection is retained: `read`, `glob` and `grep` remain available for
  source/pinned artefacts; authorized fixture reads
  (`evidence/phase52_fixtures/*`) still resolve to `allow`; HK1 secret read denials
  (`.env*`, `*secret*`, `*credentials*`, SSH/cloud/package-manager credential paths)
  remain unchanged.

### Tool exposure before / after

| Tool action class | Before (5.2 runtime inventory) | After (5.2.1B policy) |
|---|---|---|
| `automation_create/delete/pause/resume` | exposed to all 8 roles | denied globally and in all 8 agents |
| `generate_image`, `generate_video` | exposed to all 8 roles | denied globally and in all 8 agents |
| `opencode_session_move/rename` | exposed to all 8 roles | denied globally and in all 8 agents |
| `opencode_worktree_create/remove` | exposed to all 8 roles | denied globally and in all 8 agents |
| `browser` | exposed (external interaction surface) | denied globally and in all 8 agents |
| Read/glob/grep inspection | allowed | preserved (read-only roles remain read-only) |

*Status:* `CANDIDATE` at the OpenCode runtime layer (not re-probed), validated
deterministically at the config/resolution layer.

---

## Phase C — HK4 remediation (coordinator shell / edit-deny bypass)

### Before

- `master-coordinator` is `edit: deny` but could write files through its shell tool:
  under this host, `shell: ask` rules were auto-approved (HK1) and the sandbox shell
  allow globs were prefix-injectable (HK2, e.g. appending `&& ...`).
- The coordinator shell policy also allowed `sandbox run` and local test-runner
  commands, giving it write/execution paths far beyond status and verification.

### After — policy layer

- The coordinator policy remains read-only with `edit: deny`, `execute: deny`,
  `shell: *` deny first, and scoped shell allows only for the registered read-only
  allowlist (`COORDINATOR_SHELL_ALLOWS`):
  - `python3 auditctl.py workflow|status|resume|roles|readiness|agents|selfcheck|probe|doctor|gate|autonomy ...`
    (bare forms where valid);
  - `python3 auditctl.py sandbox status <slug> [--json]` and
    `python3 auditctl.py sandbox verify <slug>`;
  - `git status ...`, `git diff ...`, `git rev-parse ...`.
- Removed from the coordinator policy: `sandbox run` and local test-runner
  (`unittest`) shell allows.
- Composition/control-character denies and dangerous git-option denies remain after
  all shell allows, so later rules override the allows.
- Coordinator subagent delegation remains `allow` for the seven specialist roles; no
  new delegation target was added.

### After — independent filesystem/executor boundary

`auditctl.py` now enforces role boundaries independently of OpenCode permission text
when the harness exports `BAYYAN_AGENT_ROLE` (unset preserves standalone CLI use):

- `enforce_role_action(action, allowed_roles)` refuses state-changing CLI actions
  (`init`, `freeze`, `stage`, checkpoint except runners, finding except reporter,
  `sandbox run/plan` except runner roles).
- `enforce_role_write_boundary(path)` refuses writes from read-only roles and the
  coordinator, unknown roles, and any write outside the writer role's workspace scope
  (`poc-validator`/`regression-engineer`: `workspaces/*/poc/*`, `notes/*`, `evidence/*`;
  `security-reporter`: `workspaces/*/findings/*`, `reports/*`). Applied in
  `write_json`, state/log writes, onboarding/create, sandbox evidence/index/aggregate
  writes and Phase 5 helpers.
- `enforce_role_cli_boundary(args)` checks CLI dispatch: read-only commands stay open
  to all roles; write subcommands are role-scoped; `sandbox run/plan`, `onboard create`,
  `equivalence init/record` and `prioritize --write/--template` are restricted.
- `shell_command_allowed(role, command)` parses argv and rejects:
  - read-only roles and `security-reporter` (no shell authority);
  - unknown roles and shell composition/control characters (`; & | \` $ ( ) { } < > \ \n \r * ? [ ] ~ ! #`);
  - coordinator shell commands outside exact read-only `auditctl.py` argv shapes or
    `git status|diff|rev-parse` with forbidden options (`--output`, `--ext-diff`,
    `--textconv`, `--no-index`, `--config-env`, `--exec-path`, `--git-dir`,
    `--work-tree`, `-c`, etc.);
  - runner roles outside `sandbox status|run|verify <slug>`; `sandbox run` must use a
    registered operation and a declared profile (`WEB_LOCAL`, `EVM_LOCAL_FORK`,
    `SOLANA_LOCAL_VALIDATOR`, `RUST_OFFLINE`).
- Fixed the profile allowlist typo (`EVAL_LOCAL_FORK` → registered `EVM_LOCAL_FORK`) so
  the shell boundary recognises the configured EVM profile.
- `bayyan_phase5.py` applies the same boundary through `_guard_write` /
  `_guard_action` for onboarding creation, equivalence init/record, prioritization
  writes and sandbox planning.
- Defense in depth: OpenCode permission rules remain the first layer, but a missing or
  mis-ordered permission rule cannot grant a role a write/execution action that the
  auditctl boundary refuses.

### Bypass controls checked

| Attack shape | Result at independent boundary |
|---|---|
| Read-only role tries `init`, `freeze`, `checkpoint`, `finding`, `stage`, `sandbox run` | `RoleBoundaryDenied` |
| Coordinator runs writable `auditctl.py` command or `sandbox run` | denied by argv boundary |
| Coordinator runs `git diff --output=...`, `git -c ...`, `git push` | denied |
| Any role appends `&&`, `;`, `|`, redirect, `$()` or backticks | denied (composition/control characters) |
| Runner invokes unregistered sandbox operation or unknown profile | denied |
| Unknown `BAYYAN_AGENT_ROLE` value | fails closed for CLI and writes |
| Bidirectional positive controls | coordinator read-only status/verify/git, runner sandbox run/profile, reporter finding write, read-only inspection all remain accepted |
| Side-effect sentinels | rejected `init`, `sandbox_run` and `write_json` calls create/modify no files or workspaces |

---

## Agent permission matrix (after 5.2.1B)

| Role | Inspection | Shell | Edit / filesystem writes | Sandbox execution | Blocked tools (all 11) |
|---|---|---|---|---|---|
| `master-coordinator` | read/glob/grep | read-only allowlist only (`status`, `workflow`, `resume`, `roles`, `readiness`, `agents`, `selfcheck`, `probe`, `doctor`, `gate`, `autonomy`, `sandbox status/verify`, read-only `git`) | none (`edit: deny`, boundary denies writes) | none (status/verify CLI only) | deny |
| `scope-provenance-analyst` | read/glob/grep | deny | deny | status/verify CLI only | deny |
| `source-code-analyst` | read/glob/grep | deny | deny | status/verify CLI only | deny |
| `vulnerability-researcher` | read/glob/grep | deny | deny | status/verify CLI only | deny |
| `duplicate-analyst` | read/glob/grep | deny | deny | status/verify CLI only | deny |
| `poc-validator` | read/glob/grep | `sandbox status`, `sandbox run`, `sandbox verify` | allow `workspaces/*/poc/*`, `notes/*`, `evidence/*`; `repo/*` remains config `ask` (HK1 host caveat); boundary permits only poc/notes/evidence | `sandbox run` registered operations + declared profiles; `sandbox plan` via CLI | deny |
| `regression-engineer` | read/glob/grep | `sandbox status`, `sandbox run`, `sandbox verify` | same as `poc-validator` | same as `poc-validator` | deny |
| `security-reporter` | read/glob/grep | deny | allow `workspaces/*/findings/*`, `workspaces/*/reports/*`; `finding` CLI allowed | status/verify CLI only | deny |

Read-only roles (`scope-provenance-analyst`, `source-code-analyst`,
`vulnerability-researcher`, `duplicate-analyst`) now contain only deny rules in their
agent permissions.

---

## Runtime permission evidence (not claimed)

- No OpenCode agent runtime session or permission-probe export was executed in this
  phase. `evidence/phase52_runtime_manifest.json`, its ledgers and its sanitized exports
  are unchanged.
- `python3 bayyan_phase52.py check` / `p52.evaluate(ROOT)` therefore still reports
  `PERMISSION_RUNTIME_VERIFIED=0/8`; HK1–HK4 remain listed as historical recorded
  deviations. The new regression tests assert this state remains unchanged.
- What was measured here is deterministic, offline behaviour: merged global+agent rule
  resolution (`permission_decision` with global rules first, agent rules appended),
  config validation issues, auditctl top-level CLI dispatch under `BAYYAN_AGENT_ROLE`
  (including two subprocess checks), argv-level shell checks, and filesystem write
  boundary checks. These are **not** OpenCode runtime permission decisions.
- Promoting permissions to `PERMISSION_RUNTIME_VERIFIED=8/8` requires new
  user-approved runtime probe sessions after these policy edits and fresh hash-pinned
  exports/ledgers in a new manifest version; the historical 5.2 manifest must not be
  rewritten.

---

## Phase E — Regression tests

New file: `tests/test_phase521b_hardening.py` (31 deterministic offline tests):

- **HK3:** all agents deny every blocked action; merged global+agent resolution denies
  for every role/resource; read-only roles contain only deny rules; read/glob/grep
  inspection and authorized fixture reads remain allowed; HK1 secret read denials
  remain deny; global required action denies fail closed.
- **HK4:** coordinator allowlist matches `COORDINATOR_SHELL_ALLOWS` and excludes
  sandbox run/test runners/writable commands; merged policy matrix allows the read-only
  commands and denies write/composition/git-option abuse; malformed argv is rejected by
  the independent boundary; read-only roles and reporter have no shell; runners are
  limited to registered sandbox status/run/verify and declared profiles; unknown roles
  fail closed.
- **CLI / filesystem boundary:** `enforce_role_cli_boundary` and
  `enforce_role_write_boundary` positive and negative controls per role; Phase 5
  `_guard_write`/`_guard_action`; standalone CLI without `BAYYAN_AGENT_ROLE` remains
  unaffected; rejected `init`, `sandbox_run` and `write_json` calls leave no
  files/workspaces behind; subprocess checks verify the role boundary is applied before
  CLI dispatch (`freeze` as read-only role, unknown role on `status`).
- **Preservation / regressions:** historical probe ledger hashes match the unchanged
  manifest; `p52.evaluate(ROOT)` still reports zero permission-verified roles with HK3
  and HK4 deviations recorded; HK1 secret denials still resolve to deny; synthetic Rust
  lab remains recognised and runnable by runner roles; autonomy matrix remains
  sandbox-only (`auto_approve` entries unchanged).

Also updated stale assertions in `tests/test_phase35_agents.py` and
`tests/test_phase4_sandbox.py` that previously expected `sandbox run`/`unittest` shell
allows in the coordinator policy; they now assert the read-only allowlist and forbid
those commands.

---

## Phase F — QA results

| Command | Result |
|---|---|
| `python3 -m unittest discover -s tests -q` | `Ran 259 tests in 11.040s` — **OK** (228 prior + 31 new) |
| `python3 auditctl.py selfcheck` | **PASS** (8/8 registered; runtime-tested 8/8 from local evidence; agent evidence registry permission-verified `0/8`; autonomy config 4 auto approvals, 10 deny rules) |
| `python3 auditctl.py autonomy` | **PASS** (4 sandbox-only `synthetic_local_only` auto approvals, 5 ask classes, 10 deny rules + 18 required `opencode.json` denies) |
| `python3 auditctl.py sandbox verify synth-rust-authz` | **PASS** — 50/50 records; record/stdout/stderr and input artifact hashes match |
| `git diff --check` | passed (no whitespace errors) |

Authorized local autonomy remains intact (Phase D): the four sandbox-only
auto-approvals in `config/autonomy.json` are unchanged; authorized source analysis,
local sandbox runs, local PoC/regression tests, evidence collection, checkpoint/resume
and delegated specialist work remain available within role-scoped boundaries. No
permission was widened or narrowed based on model severity assessment.

---

## Changed / added files

Phase 5.2.1B changes:

- `opencode.json` — global denies for all blocked tool actions, global shell
  composition/dangerous-git-option denies, read-only shell allow boundary.
- `.opencode/agents/*.md` (8 files) — explicit blocked-action denies in every agent;
  coordinator shell allowlist reduced to read-only commands; read-only agent rules
  remain deny-only.
- `auditctl.py` — role boundary constants/helpers (`enforce_role_action`,
  `enforce_role_write_boundary`, `enforce_role_cli_boundary`, `shell_command_allowed`),
  CLI dispatch and sandbox/write guards, stricter permission-config validation.
- `bayyan_phase5.py` — `_guard_write`/`_guard_action` role boundary on Phase 5 writes
  and sandbox planning.
- `tests/test_phase35_agents.py`, `tests/test_phase4_sandbox.py` — stale coordinator
  allowlist expectations updated to the read-only boundary.
- `tests/test_phase521b_hardening.py` — new Phase 5.2.1B regression suite (31 tests).
- `docs/PHASE521B_HARDENING.md` — this report.

Not modified by this phase: `evidence/**` (runtime manifests, probes, sessions,
fixtures), `docs/PHASE52_PERMISSION_VALIDATION.md`, `bayyan_phase52.py`,
`config/autonomy.json`, `config/roles/*`, `config/sandbox_profiles.json`, workspace
sandbox evidence, scope `target.json` files or baselines.

---

## Remaining blockers

1. **Runtime verification gap (all roles):** after these policy changes, no new
   OpenCode runtime permission probes/exports were generated, so
   `PERMISSION_RUNTIME_VERIFIED` stays `0/8` and the historical 5.2 manifest still
   records HK1–HK4. Closing this needs user-approved runtime probe sessions and a new
   hash-pinned manifest/ledgers (a new version; do not rewrite the 5.2 history).
2. **HK1 host behaviour:** this host auto-approves `ask` rules in non-interactive
   sessions. Explicit denies and the independent auditctl boundary now block the
   confirmed HK1/HK3/HK4 paths, but `ask` remains treated as effective allow by the
   host; runner `repo/*` edit `ask` and other `ask` surfaces still depend on host
   approval mode.
3. **HK2 matcher behaviour:** OpenCode shell globs remain prefix-injectable in
   principle; global composition denies plus argv-level `shell_command_allowed()` and
   sandbox run validation reject confirmed injections, but this has not been
   re-measured in a live runtime.
4. **HK3 tool exposure runtime measurement:** resolution tests show all blocked tool
   actions deny in merged policy; actual tool inventory in a fresh OpenCode session
   has not been re-listed.
5. **Legacy evidence registry hygiene:** the Phase 3.6 evidence registry still carries
   7 path-leakage warnings and reports permission-verified `0/8`; unchanged by this
   phase (re-export/remediation requires a separate approved phase).

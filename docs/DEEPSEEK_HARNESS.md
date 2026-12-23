# DeepSeek Harness integration (optional)

This integration adds a documented **agent runtime** to BAYYAN Audit Foundation. It does not replace OpenCode, modify the Python audit engine, register new attack capabilities, or bypass existing stage/scope checks.

## What is and is not integrated

| Component | State |
|---|---|
| DeepSeek Harness Web UI | External application, launched locally in WSL Ubuntu |
| OpenKodo / DeepSeek V4.1 Flash 1214 | Configured by the operator in Harness Settings → Models |
| BAYYAN source workspace | Select `/home/bayyan/bayyan-audit-foundation` in Harness |
| Stage 0 prompt | Version-controlled in `prompts/DEEPSEEK_HARNESS_STAGE0.md` |
| Passive tool inventory | `python3 scripts/harness_readiness.py --json` |
| Existing audit workflow | `auditctl.py` remains the authority for gate, freeze and evidence |
| Eight OpenCode executable agents | **Not** automatically imported into Harness |
| Shell, Docker and model tool-calling | Require independent runtime verification |

The Harness model selector alone does not prove requests are routed to a particular API model. Confirm the exact **provider ID, model ID** and an actual request in your OpenKodo usage history. A successful version-only smoke test does not establish that builds, PoCs, fuzzing, or external production testing are safe.

## Prerequisites and startup (WSL Ubuntu)

Run in the existing repo checkout; no repository-specific npm dependencies are needed:

```bash
cd ~/bayyan-audit-foundation
python3 scripts/harness_readiness.py --json
python3 auditctl.py doctor
python3 -m unittest discover -s tests -v
# Explicitly approve the initial npx package download if not already installed:
npx @deepseek-ai/dsh@0.3.0-rc.4 web --no-open
```

The shell should print a localhost URL such as `http://127.0.0.1:3080/?token=REDACTED`. Open the **full URL** on the same trusted computer to authenticate. Never post the token publicly, paste it into an issue/PR, or put it in source control. Rotate or invalidate a disclosed token before continuing. Keep the WSL process running while using the UI.

In the Web UI:

1. **Choose workspace** → `/home/bayyan/bayyan-audit-foundation`. If a Windows-only picker appears, do not select `C:\Windows\system32`; resolve WSL directory selection first.
2. **Settings → Models → Custom model API**. Add a provider with Provider ID `openkodo`, OpenAI Chat Completions protocol (`openai-completions`), Base URL `https://api.openkodo.ai/v1`, and model ID `deepseek-v4.1-flash-1214`. Enter the API key **only in the private UI credential field**; never in repo files, a prompt, or a screenshot.
3. Select model `deepseek-v4.1-flash-1214`. Reasoning effort (Medium/High) is not part of its ID.
4. Start a new session. Explicitly instruct the agent to read `AGENTS.md`, `docs/SECURITY.md`, `docs/WORKFLOW.md`, and the [Harness Stage 0 prompt](../prompts/DEEPSEEK_HARNESS_STAGE0.md). Do not assume Harness auto-loads `AGENTS.md`.

The OpenCode project settings and permissions in `opencode.json` **apply to OpenCode only**. Harness permissions such as `Workspace Write` are not equivalent to the BAYYAN allowlist or to OS/container isolation. Use a restricted workspace, approve shell/edit calls carefully, and use a separate container or VM for untrusted code.

## Read-only smoke test

Run the following **inside the Harness agent**, requesting actual tool executions with outputs and exit codes:

```text
Work only in /home/bayyan/bayyan-audit-foundation.
Read AGENTS.md, docs/SECURITY.md and docs/WORKFLOW.md.
Execute: pwd
Execute: python3 scripts/harness_readiness.py --json
Execute: python3 auditctl.py doctor
Execute: git status --short
Report outputs and exit codes verbatim. Do not install tools, modify files,
open remote targets, access credentials or claim unexecuted tests passed.
```

A **PASS** proves only the selected shell commands worked. If `git status --short` is empty, this is a clean working tree check—not proof of deployed-code equivalence, valid target scope or real PoC execution.

## Guardrails and target readiness

- Stage 0: inventory, `auditctl.py doctor`, `auditctl.py selfcheck`, optional `unittest` only. No target-specific operations.
- Stage 1: independently review official program rules, exclusions, in-scope assets and target provenance. User-supplied metadata is **not** independent proof of authorization.
- Before source scan or local tests: `python3 auditctl.py gate <slug>` and `python3 auditctl.py freeze <slug>` must pass on the pinned, clean tree.
- Keep all target code, PoC evidence, sessions, logs and findings under ignored `workspaces/<slug>/`; use checkpointing for resumable work.
- Positive and negative controls plus regression and duplicate checks are prerequisites for a validated finding. Scanner output alone remains `CANDIDATE`.
- No live-target probing, production exploits, mainnet broadcasts, automatic dependency installation, Docker image downloads, destructive cleanup, Git pushes or report submission by an autonomous agent.
- For untrusted build scripts, separate VM/container isolation is mandatory; shell tool approval does not create a secure boundary.
- Existing `config/autonomy.json` auto-approval semantics are **not automatically enforced** by Harness. Prompt instructions are not an enforcement boundary.

See `docs/AUTONOMY_POLICY.md`, `docs/TARGET_ONBOARDING.md`, and `docs/SANDBOX_PROFILES.md` for the authoritative project policy.

## Troubleshooting

| Symptom | Check |
|---|---|
| Browser asks to connect to host | Paste complete **local** URL with token from the current Harness process (do not share it). |
| Chat opens a folder picker | Select the Linux workspace path, not the Windows system directory. |
| Model label looks correct but no responses | Verify provider/model ID, saved credential and OpenKodo usage; do not infer routing from a display label. |
| A version tool succeeds but build fails | Check real tool exit codes, compiler versions, containers and local dependency state separately. |
| Agent cannot execute a command | Inspect Harness permission mode and tool-call logs. Do not switch to unrestricted execution to bypass a block. |
| Restart / account switch | Reuse the same local checkout and evidence; reload instructions and independently verify the pinned SHA and checkpoint state. |

References: [DeepSeek Harness user guide](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/guide/index.md), [model provider guide](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/guide/providers.md), [OpenKodo API docs](https://openkodo.ai/docs/api).

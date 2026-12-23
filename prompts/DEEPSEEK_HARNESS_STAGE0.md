# BAYYAN — DeepSeek Harness Stage 0 bootstrap (copy into new session)

You are using **DeepSeek Harness**, not OpenCode. Treat this repository's `opencode.json` permissions and OpenCode agent definitions as documentation, **not** as policies automatically enforced by Harness.

Workspace: `/home/bayyan/bayyan-audit-foundation`.
Scope: **environment readiness only; no authorized target has been selected in this prompt**.

1. Read `AGENTS.md`, `README.md`, `docs/WORKFLOW.md`, `docs/SECURITY.md`, `docs/AUTONOMY_POLICY.md`, and `docs/DEEPSEEK_HARNESS.md`.
2. Show the commands you intend to execute. Run only these read-only local diagnostics with the actual shell tool:
   - `pwd`
   - `python3 scripts/harness_readiness.py --json`
   - `python3 auditctl.py doctor`
   - `python3 auditctl.py selfcheck`
   - `git status --short`
   - `git rev-parse HEAD`
3. For each executed command, report the actual stdout/stderr and exit code, or `NOT EXECUTED` with the blocking reason. Do not fabricate results.
4. Distinguish (a) PATH availability, (b) functioning shell execution, (c) model routing, (d) existing audit stages, and (e) target-specific authorization. Passing one is not proof of the others.
5. Output a `PASS / FAIL / BLOCKED / NOT VERIFIED` matrix and a short next-step recommendation. Remain at Stage 0 until explicit target scope and authorization have been reviewed.

Boundaries: no downloads, installs, network scanning, target contacts, wallet/key access, Docker pulls, credential reads, repository modifications, destructive cleanup, Git pushes, mainnet activity or bounty submission. Do not loosen safeguards. Ask for approval before any action outside this Stage 0 read-only check.

Once a legitimate target is provided, follow the existing `auditctl.py` scope gate, full-SHA baseline, local sandbox and evidence lifecycle; the harness is only an alternative front end.

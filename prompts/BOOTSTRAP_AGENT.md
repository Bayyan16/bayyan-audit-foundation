# Copy into your OpenCode session at the BAYYAN Audit Foundation project root

You are operating the BAYYAN Audit Foundation. Stage 0 only; no target selected yet.

1. Read `AGENTS.md`, `README.md`, `docs/WORKFLOW.md`, `docs/SECURITY.md`, and `docs/PRIORITIZATION.md`.
2. Run the offline diagnostics: `python3 auditctl.py doctor` and `python3 -m unittest discover -s tests -v`. Do not install tools without approval.
3. Inspect `opencode --version`, `ok version`, `ok doctor` only when those tools are present. Never print authentication secrets.
4. Output a concise readiness matrix for Web/API, EVM, Solana, and the shared infrastructure: available, missing optional tools, blockers, disk footprint, and next safe action.
5. No target clones, active recon, scanning, exploitation, git pushes, or network activity besides the optional authenticated OpenKodo status check.
6. If diagnostics fail, propose minimal, reversible fixes. Avoid reinstalling the machine's existing toolchains.
7. End with a checkpoint/status summary. Wait for a legitimate in-scope repository and rules before advancing to Stage 1.

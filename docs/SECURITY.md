# Operational boundary

1. `auditctl.py` never initiates requests to targets and never executes target source. It only reads local Git metadata, checks declared scope metadata and prepares evidence structure.
2. `target.json` is user-declared metadata; passing `gate` is **not** independent proof of permission.
3. `baseline.json` verifies a local Git HEAD. It does **not** verify the deployed production source matches that commit.
4. Docker containers are not equivalent to a VM security boundary. Use a VM or dedicated test environment for untrusted build steps. Prefer `--network none`, nonroot UID, readonly mounts, resource limits and no Docker socket mount. Do not run arbitrary repository install scripts until reviewed.
5. Project `opencode.json` uses V2 permissions as documented. These ask/deny controls reduce accidents but do not guarantee malicious commands cannot escape. Launch from project root and approve only understood shell calls.
6. Keep private scope metadata, PoC evidence, logs, access tokens and test user data out of public repositories. `.gitignore` excludes all `workspaces/<target>` paths.
7. No automated active reconnaissance, live exploitation or submission is provided in this foundation.
8. Before deleting any workspace or cache, require explicit review of exact paths and backup evidence.

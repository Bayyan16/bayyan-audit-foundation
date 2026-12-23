# Registered offline scanners (Phase 6)

BAYYAN integrates three static analyzers as **registered operations**. They are
deliberately narrow: a fixed command line per scanner, a fixed rule/query set, no
agent-supplied flags, no registry access and no package installation.

Scanner output is a **lead**, never a finding. Every result is stamped
`classification: TOOL_REPORTED_LEAD` and `severity_claim: NOT_A_SEVERITY_CLAIM`.
A lead only becomes a finding after an isolated, repeatable reproduction with
positive and negative controls.

## Registry

| Operation | Binary | Kind | Languages | Fixed inputs |
|---|---|---|---|---|
| `scan-semgrep` | `semgrep` | pattern SAST | python, javascript, typescript, go, rust, solidity, java, ruby, csharp | `config/scanner_rules/bayyan-offline.yml` |
| `scan-codeql` | `codeql` | dataflow | python, javascript, typescript, go, ruby | `codeql/<lang>-queries:codeql-suites/<lang>-security-extended.qls` from the local bundle |
| `scan-slither` | `slither` | symbolic | solidity | one reviewed file per invocation with an explicit local `solc` |

The contract lives in `config/scanners.json` (`schema: bayyan.scanners.v1`) and is
validated on every load: the scanner set must be exactly these three ids, unknown
fields are rejected, `network_allowed`/`install_allowed` must be `false`,
`offline_only` must be `true`, and the Semgrep rule pack must live under
`config/scanner_rules/`.

## Selecting a scanner

Choose by language, then by depth:

1. **Any language with a reviewed rule** → `scan-semgrep`. Cheapest signal; use it
   on every source workspace.
2. **Interpreted languages** (Python, JavaScript/TypeScript, Go, Ruby) → add
   `scan-codeql` for interprocedural dataflow. CodeQL runs with
   `--build-mode=none`, so no package manager or build hook executes.
3. **Solidity** → add `scan-slither`. Slither compiles each reviewed file with a
   local `solc` and `--compile-force-framework solc`; it never contacts a mainnet
   RPC and never installs dependencies.

A scan is **not applicable** when the reviewed tree has no file for the scanner's
languages. That is a recorded `NOT_APPLICABLE` result, not a failure.

## Preflight (fail closed)

A scan refuses to start unless all of these hold:

- the slug is a valid workspace slug and `target.json` exists;
- the scope gate passes (`python3 auditctl.py gate <slug>`): an explicitly
  synthetic local fixture or a target with declared authorization;
- `snapshots/baseline.json` exists and its `head_commit` equals `git rev-parse HEAD`;
- `git status --porcelain` is empty;
- the scanner binary resolves on `PATH`;
- for Slither, a working local `solc` exists (native artifact first, `PATH`
  last; a `solc-select` wrapper without its module is rejected).

The repository tree is re-checked after the run. If it changed, the run is marked
`FAIL` and the first dirty path is recorded. Scanners are only ever pointed at
files inside `workspaces/<slug>/repo/`.

## What is scanned

`bayyan_scanners.py` walks the pinned tree deterministically and skips:

- vendored/generated/cache directories (`.git`, `node_modules`, `target`,
  `dist`, `build`, `out`, `vendor`, `third_party`, `venv`, `__pycache__`, …);
- symlinks;
- files above `max_file_bytes` (1 MiB by default);
- files that look like host secrets (`.env*`, `*.pem`, `*.key`, `id_rsa*`,
  `*secret*`, `*credential*`, `*token*`, `.netrc`, `.git-credentials`, …).

Only extension-matched files for the scanner's registered languages are passed on
the command line, capped at `max_files` (500 by default). Each analysed file is
hashed (SHA-256) before execution.

## Fixed command lines

No user or workspace input reaches these argv arrays.

```text
semgrep scan --disable-version-check --metrics=off --quiet --json \
  --timeout 30 --timeout-threshold 1 \
  --config <root>/config/scanner_rules/bayyan-offline.yml <files...>

codeql database create <run>/database-<lang> --language=<lang> \
  --source-root=<repo> --build-mode=none --threads=1 --ram=2048 --overwrite
codeql database analyze <run>/database-<lang> \
  codeql/<lang>-queries:codeql-suites/<lang>-security-extended.qls \
  --format=sarif-latest --output <run>/database-<lang>/results.sarif \
  --threads=1 --ram=2048

slither <repo>/<file> --solc <local-solc> --compile-force-framework solc \
  --json <run>/slither-<n>.json --disable-color --exclude-dependencies \
  --no-fail-pedantic
```

Scan processes run with a scrubbed environment: evidence-scoped `HOME`/`TMPDIR`,
`LANG=C.UTF-8`, `NO_COLOR=1`, `SEMGREP_SEND_METRICS=off`,
`SEMGREP_ENABLE_VERSION_CHECK=0`, and no inherited credentials. Metrics and
version checks are disabled; there is no `--config auto` and no remote rule pack.

## Evidence

Each run writes to `workspaces/<slug>/evidence/scanners/<UTC-stamp>-<scanner>-<id>/`:

| File | Content |
|---|---|
| `run.json` | `schema: bayyan.scanner.run.v1`: gate rows, pinned/baseline commit, scanned files + SHA-256, argv, exit codes, durations, normalized leads, hashes of artifacts |
| `stdout.raw` / `stderr.raw` | capped at 4 MiB; truncation is recorded with total/stored byte counts |
| `database-<lang>/results.sarif` | CodeQL SARIF report |
| `slither-<n>.json` | Slither JSON report per file |

`evidence/scanners/index.jsonl` appends a one-line summary per run (status,
commit, run path, run SHA-256, lead count). `python3 auditctl.py scan-status <slug>`
re-hashes every recorded artifact and fails when any byte changed.

## Status vocabulary

| Status | Meaning |
|---|---|
| `PASS` | scanner completed and its output parsed |
| `FAIL` | scanner exited non-zero, timed out, or the repo changed |
| `NOT_APPLICABLE` | no reviewed file matches the scanner's languages |
| `INCOMPLETE` | scanner output could not be parsed |

`PASS` means "the tool ran", not "the code is safe" and not "the leads are real".

## Commands and role authority

Runner roles only (`poc-validator`, `regression-engineer`):

```bash
python3 auditctl.py scan-semgrep <slug>
python3 auditctl.py scan-codeql <slug>
python3 auditctl.py scan-slither <slug>
```

Read-only visibility for `master-coordinator`:

```bash
python3 auditctl.py scanners
python3 auditctl.py scanners --json
python3 auditctl.py scan-status <slug>
python3 auditctl.py scan-status <slug> --json
```

Unknown scanner ids, extra positional arguments, composition characters and
redirects are rejected by the shell-allowlist matcher before anything runs.
Read-only roles have no scanner shell authority; direct calls are further blocked
by the role CLI boundary.

## Verification

```bash
python3 auditctl.py scanners          # registry + binary presence
python3 auditctl.py selfcheck         # config, rule pack, binary presence
python3 -m unittest discover -s tests -v
```

Real end-to-end smoke runs are opt-in and only target the repository's synthetic
fixtures:

```bash
BAYYAN_RUN_SCANNER_SMOKE=1 python3 -m unittest tests.test_phase6_scanners -v
```

## Limits and non-goals

- No secrets, binaries or vendored code are analysed.
- Raw scanner streams and CodeQL/Slither reports may contain absolute local paths;
  evidence stays inside the git-ignored workspace and must be sanitized before it
  is shared externally. Normalized leads always use repo-relative paths.
- CodeQL is restricted to interpreted languages; compiled-language builds are out
  of scope because they would execute project build hooks.
- Slither analyses one file at a time; cross-file Solidity reasoning is limited.
- Scanners do not replace manual review, do not prove absence of bugs, and do not
  establish production relevance.
- The rule pack is reviewed source: adding rules is a code change that must be
  reviewed and regression-tested like any other scanner contract change.

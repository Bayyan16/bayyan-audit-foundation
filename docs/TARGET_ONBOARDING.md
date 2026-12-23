# Target onboarding specification (Phase 5)

Reusable intake for an authorized real-world target. The process is deliberately
fail-closed: no workspace is created from a partial, placeholder or unconfirmed
record, and onboarding never clones, fetches, scans or contacts anything.

```
draft JSON  ->  onboard check  ->  manual rules review  ->  onboard create
            ->  manual clone + checkout  ->  gate  ->  freeze  ->  stage start scope
```

## 1. Required metadata

The authoritative field list lives in `config/onboarding.json` and is validated by
`python3 auditctl.py onboard check <draft.json>`. A draft carries:

| Section | Required content |
|---|---|
| `program` | official name, HTTPS rules URL, disclosure channel, severity policy reference |
| `authorization` | basis (`public_bug_bounty_program`, `private_invite`, `written_permission`), evidence reference, reviewer, review date |
| `repository` | HTTPS repository URL and origin, full 40/64-char commit, branch/tag |
| `scope` | non-empty in-scope assets and explicit exclusions |
| `testing` | allowed techniques and prohibited techniques |
| `deployment` | state (`SOURCE_ONLY`, `DEPLOYED_IDENTIFIERS_DECLARED`, `DEPLOYED_BINARY_VERIFIED`), identifiers, network/chain |
| `disclosures` | known fixes, advisories, previous submissions |
| `ecosystem` | `web`, `api`, `evm`, `solana` or `rust` |
| confirmation | `confirmed_scope_review: true` plus a review note (>= 20 chars) |

Additional rules:

- EVM and Solana targets must name the supported network or chain.
- Any deployment claim needs at least one explicit identifier (address, program ID,
  image digest or release).
- `DEPLOYED_BINARY_VERIFIED` needs an independent artifact sha256 and is still
  recorded through `equivalence record`, not declared in the draft.
- Evidence references must be local, relative, secret-free and not a home path.
- `production_probing_allowed` must be `false`.

Start from `templates/target-onboarding.json`. The template is intentionally
blocked until every `FILL` marker is replaced.

## 2. Commands

```bash
python3 auditctl.py onboard check drafts/program.json
python3 auditctl.py onboard create example-target --draft drafts/program.json --confirm-scope-reviewed
```

`onboard create` writes only:

```
workspaces/<slug>/target.json          # gate-compatible declared metadata
workspaces/<slug>/notes/onboarding.json # draft + sha256 + validation summary
workspaces/<slug>/notes/scope-notes.md  # human-readable scope record
workspaces/<slug>/{repo,notes,poc,evidence,findings,snapshots,reports}/
```

It never clones the repository. The operator must clone manually, check out the
exact commit and then run `gate` / `freeze`.

## 3. What onboarding refuses

- missing or placeholder authorization evidence
- short/abbreviated/placeholder commit SHA
- home paths, private-key text or placeholder references
- empty in-scope asset or exclusion lists
- EVM/Solana targets without a network
- deployment claims without identifiers
- creation without `--confirm-scope-reviewed`
- creation over an existing workspace (prior evidence is never overwritten)

## 4. Boundaries

- `onboard check` proves declared-metadata consistency. It does **not** prove that
  a third party authorized testing; the user must review the official program
  rules manually.
- A pass does not verify deployed-code equivalence. Use the ladder in
  `docs/DEPLOYMENT_EQUIVALENCE.md`.
- Onboarding cannot create a synthetic-lab workspace or set `workspace_kind`;
  the synthetic gate remains a separate, explicit fixture branch.
- The `scope` stage still requires the scope gate and `no_live_probing` check, and
  the baseline stage still requires `repo_present` + `baseline_frozen`.

## 5. Handoff

After creation the normal pipeline applies:

```bash
python3 auditctl.py workflow example-target
python3 auditctl.py stage start example-target scope
python3 auditctl.py checkpoint example-target scope --note "Onboarding metadata validated" --role scope-provenance-analyst
```

Keep the onboarding draft hash in `notes/onboarding.json`; later edits to scope
require a new review note and a fresh checkpoint rather than silent mutation.

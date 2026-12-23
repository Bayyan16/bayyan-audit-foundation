# Autonomous orchestration policy (Phase 5)

The eight registered agents are reused unchanged. Autonomy is deliberately narrow:
automatic approval covers **only** already authorized, allowlisted local
synthetic-lab operations. Everything else asks the user, and dangerous
capabilities are denied at the OpenCode permission layer.

`config/autonomy.json` is the policy; `python3 auditctl.py autonomy` validates it
against `opencode.json`, the role registry and `.opencode/agents/*.md`.

## Auto-approved (local synthetic lab only)

| Command | Preconditions | Evidence required |
|---|---|---|
| `sandbox run <slug> <operation>` | synthetic gate, frozen baseline, allowlisted operation | record/stdout/stderr hashes, exit code, artifact hashes |
| `sandbox verify <slug>` | synthetic gate, frozen baseline | hashes verified |
| `sandbox plan <slug> --profile <profile>` | synthetic gate, frozen baseline | plan JSON |
| `sandbox status <slug>` | synthetic gate, frozen baseline | none |
| `sandbox auto <slug> --sandbox-only` | synthetic gate, frozen baseline, allowlisted operation | receipt/evidence/record/stdout/stderr hashes, exit code |
| `sandbox auto-plan <slug>` | synthetic gate, frozen baseline | plan JSON |
| `sandbox auto-status <slug>` | synthetic gate, frozen baseline | none |
| `sandbox auto-verify <slug>` | synthetic gate, frozen baseline | receipt/evidence/record hashes |
| `sandbox auto-operations` | synthetic gate, frozen baseline | none |

The Phase 5.3 `auto*` entries run the registered-operation pipeline described in
`docs/PHASE53_FULL_AUTO_LAB.md`. `sandbox auto` is the only write-capable one,
requires the explicit `--sandbox-only` acknowledgement, and is restricted to the
two runner roles; the other four are read-only and available to the coordinator.

Every auto-approval is scoped `synthetic_local_only` and the validator refuses
templates containing network, clone, install, push, submission or email tokens.

## Interactive (ask)

`edit`, general `shell`, `external_directory`, `webfetch`, `websearch`.

## Denied

`git push`, `git send-email`, `docker pull/push`, `curl`, `wget`, `nc`, `nmap`,
`sqlmap`, `hydra`, `rm -rf`, `sudo`, package installs, `gh issue/pr create`,
`mail`. The validator fails if a required deny disappears from `opencode.json`.

## Escalation

The coordinator stops and asks the user before:

- any action outside an allowlisted local sandbox operation
- external network access, clone, image pull or package install
- Git push, bounty submission or target contact
- destructive cleanup or baseline rewrite
- any attempt to weaken scope, sandbox or autonomy gates

## Verification

```bash
python3 auditctl.py autonomy
python3 auditctl.py selfcheck
```

The validator checks:

- exactly the eight registered role IDs,
- sandbox-only auto-approval command templates,
- required preconditions and `synthetic_local_only` scope,
- all required denies/asks present in `opencode.json`,
- no unrestricted shell/web/external-directory allow,
- all eight executable agent files present,
- the invariant list (`no_network_egress`, `no_git_push`,
  `no_report_submission`, `no_production_contact`, `no_mainnet_broadcast`,
  `no_gate_weakening`, ...).

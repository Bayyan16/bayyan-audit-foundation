# Local PoC log

Target: {{TARGET}}
Stage: {{STAGE}}
Role: {{ROLE}}
Recorded: {{DATE_UTC}}

> Isolated, deterministic, pinned source only. No live targets, no unreviewed installers, no downloaded images.

## Environment
- Host OS / kernel:
- Isolation (VM / container, network mode, user):
- Toolchain versions:
- Pinned commit:
- Workspace path:

## Positive control (invariant violated)
- Objective:
- Command:
- Exit code:
- Observed result:
- Log artifact (path under poc/):
- Timestamp (UTC):

## Negative control (precondition removed)
- Objective:
- Command:
- Exit code:
- Observed result:
- Log artifact:
- Timestamp (UTC):

## Repeatability
- Clean rerun performed: yes / no
- Nondeterminism observed:
- Flaky steps and mitigation:

## Scope compliance
- Any network access during the run: none / justified
- Any production asset touched: no
- Secrets used: none

## Status
LOCALLY_REPRODUCED only when both controls are repeatable. Otherwise UNVERIFIED.

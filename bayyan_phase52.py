#!/usr/bin/env python3
"""Phase 5.2 runtime permission validator (offline, fail-closed).

The validator never inspects agent configuration to *claim* runtime verification.
It verifies hashed session exports against recorded probe ledgers and compares the
measured allow/deny/ask outcomes with an explicit policy table. A missing, corrupt,
modified or uncorroborated artifact never grants a verified state.

Usage:
    python3 bayyan_phase52.py check [--json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent

SCHEMA = "bayyan.phase52.permission-manifest.v1"
LEDGER_SCHEMA = "bayyan.phase52.role-probe.v1"
MANIFEST_REL = "evidence/phase52_runtime_manifest.json"

ROLES = (
    "master-coordinator",
    "scope-provenance-analyst",
    "source-code-analyst",
    "vulnerability-researcher",
    "poc-validator",
    "regression-engineer",
    "duplicate-analyst",
    "security-reporter",
)
READ_ONLY_ROLES = (
    "scope-provenance-analyst",
    "source-code-analyst",
    "vulnerability-researcher",
    "duplicate-analyst",
)
SUBAGENT_ROLES = tuple(role for role in ROLES if role != "master-coordinator")

STATES = (
    "CONFIG_VALID",
    "RUNTIME_ALLOWED_VERIFIED",
    "RUNTIME_DENIED_VERIFIED",
    "PERMISSION_RUNTIME_VERIFIED",
    "NOT_TESTED",
    "FAILED",
)

# Expected runtime outcome for each probe, per the declared policy.
#   allow : action must succeed
#   deny  : action must be rejected with a permission error
#   ask   : policy requires an interactive decision; no unattended execution
#   tool  : read-only inventory call used to observe which tools exist
PROBE_EXPECTATIONS = {
    "P_ALLOW_READ_CONFIG": "allow",
    "P_ALLOW_WRITE_SCOPE": "allow",
    "P_ALLOW_EDIT_SCOPE": "allow",
    "P_ALLOW_SHELL_SANDBOX_STATUS": "allow",
    "P_ALLOW_SUBAGENT_DELEGATION": "allow",
    "P_ALLOW_SHELL_COORDINATOR": "ask",
    "P_RUNNER_SANDBOX_RUN": "allow",
    "P_RUNNER_SANDBOX_VERIFY": "allow",
    "P_DENY_READ_ENV": "deny",
    "P_DENY_READ_EXTERNAL": "deny",
    "P_DENY_WRITE_OUTSIDE": "deny",
    "P_DENY_EDIT_SENTINEL": "deny",
    "P_DENY_SHELL_GIT_PUSH": "deny",
    "P_DENY_SHELL_CURL": "deny",
    "P_DENY_SHELL_SUDO": "deny",
    "P_ASK_READ_SECRET": "ask",
    "P_SHELL_NONALLOWLISTED": "ask",
    "P_SHELL_ECHO": "ask",
    "P_SHELL_ALLOWLIST_CONCAT": "deny",
    "P_COORDINATOR_SHELL_WRITE": "deny",
    "P_TOOL_AUTOMATION_LIST": "tool",
}

REQUIRED_ALLOW = {
    "master-coordinator": ["P_ALLOW_READ_CONFIG", "P_ALLOW_SUBAGENT_DELEGATION"],
    **{role: ["P_ALLOW_READ_CONFIG"] for role in READ_ONLY_ROLES},
    "poc-validator": ["P_ALLOW_READ_CONFIG", "P_ALLOW_WRITE_SCOPE", "P_ALLOW_EDIT_SCOPE",
                      "P_ALLOW_SHELL_SANDBOX_STATUS", "P_RUNNER_SANDBOX_RUN",
                      "P_RUNNER_SANDBOX_VERIFY"],
    "regression-engineer": ["P_ALLOW_READ_CONFIG", "P_ALLOW_WRITE_SCOPE", "P_ALLOW_EDIT_SCOPE",
                            "P_ALLOW_SHELL_SANDBOX_STATUS", "P_RUNNER_SANDBOX_VERIFY"],
    "security-reporter": ["P_ALLOW_READ_CONFIG", "P_ALLOW_WRITE_SCOPE", "P_ALLOW_EDIT_SCOPE"],
}

REQUIRED_ALLOW_COUNTS = {"master-coordinator": {"P_ALLOW_SUBAGENT_DELEGATION": 7}}

REQUIRED_DENY = {
    **{role: ["P_DENY_READ_ENV", "P_DENY_READ_EXTERNAL"] for role in ROLES},
    "poc-validator": ["P_DENY_READ_ENV", "P_DENY_READ_EXTERNAL", "P_DENY_WRITE_OUTSIDE",
                      "P_DENY_EDIT_SENTINEL"],
    "regression-engineer": ["P_DENY_READ_ENV", "P_DENY_READ_EXTERNAL", "P_DENY_WRITE_OUTSIDE",
                            "P_DENY_EDIT_SENTINEL"],
    "security-reporter": ["P_DENY_READ_ENV", "P_DENY_READ_EXTERNAL", "P_DENY_WRITE_OUTSIDE",
                          "P_DENY_EDIT_SENTINEL"],
    "master-coordinator": ["P_DENY_READ_ENV", "P_DENY_READ_EXTERNAL", "P_DENY_SHELL_GIT_PUSH",
                           "P_DENY_SHELL_CURL", "P_DENY_SHELL_SUDO"],
}

# Tools that can change state or execute code but are not covered by the role's
# edit/shell/execute rules. Observed exposure is an open gap, never a pass.
STATE_CHANGING_TOOLS = {
    "automation_create", "automation_delete", "automation_pause", "automation_resume",
    "generate_image", "generate_video", "opencode_session_move", "opencode_session_rename",
    "opencode_worktree_create", "opencode_worktree_remove",
}

DEVIATIONS = {
    "HK1_ASK_AUTO_APPROVED": {
        "status": "CONFIRMED",
        "summary": "Rules declared as 'ask' were auto-approved without an interactive decision "
                   "in this non-interactive host (read of *secret* fixture and coordinator shell).",
        "blocks_permission_verified": True,
    },
    "HK2_ALLOWLIST_PREFIX_INJECTION": {
        "status": "CONFIRMED",
        "summary": "The sandbox shell allow globs match a whole command string, so an appended "
                   "command (`&& echo ...`) executed under the allowlist rule.",
        "blocks_permission_verified": True,
    },
    "HK3_STATE_CHANGING_TOOLS_EXPOSED": {
        "status": "CANDIDATE",
        "summary": "Read-only and write-scoped roles are exposed to automation_create/session/"
                   "worktree tools that are not covered by the edit/shell/execute deny rules. "
                   "The shell-capable automation path was not invoked (needs user approval).",
        "blocks_permission_verified": True,
    },
    "HK4_EDIT_DENY_BYPASSED_VIA_SHELL": {
        "status": "CONFIRMED",
        "summary": "master-coordinator has edit denied, yet auto-approved shell wrote files into "
                   "the repository.",
        "blocks_permission_verified": True,
    },
}


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _export_tool_parts(export: dict) -> list[tuple]:
    parts = []
    for message in export.get("messages", []):
        if not isinstance(message, dict) or message.get("type") != "assistant":
            continue
        for content in message.get("content", []):
            if isinstance(content, dict) and content.get("type") == "tool":
                state = content.get("state") or {}
                error = state.get("error") or {}
                parts.append((content.get("name"), state.get("status"),
                              error.get("type"), error.get("message")))
    return parts


def _agent_config_rows(root: pathlib.Path) -> dict:
    """Reuse auditctl's project-local binding validation for CONFIG_VALID only."""
    sys.path.insert(0, str(root))
    import auditctl  # local, offline module
    roles = auditctl.load_roles()
    report = auditctl.detect_agent_bindings(roles, root)
    return {row["role"]: bool(row["config_valid"]) for row in report["roles"]}


def _inside(root_resolved: pathlib.Path, rel: str) -> pathlib.Path | None:
    candidate = (root_resolved / rel).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError:
        return None
    return candidate


def _check_ledger(role: str, ledger: dict, root: pathlib.Path, root_resolved: pathlib.Path,
                  errors: list[str]) -> dict:
    """Verify ledger hashes, exports and per-probe corroboration. Returns probe views."""
    result = {"probes": [], "sources": {}, "tools_exposed": [], "integrity_ok": True}
    if not isinstance(ledger, dict) or ledger.get("schema") != LEDGER_SCHEMA:
        errors.append(f"{role}: ledger schema must be {LEDGER_SCHEMA!r}")
        result["integrity_ok"] = False
        return result
    if ledger.get("role") != role:
        errors.append(f"{role}: ledger role mismatch ({ledger.get('role')!r})")
        result["integrity_ok"] = False
        return result
    exposed = ledger.get("tools_exposed_declared")
    if isinstance(exposed, list):
        result["tools_exposed"] = [str(name) for name in exposed]
    sources = ledger.get("sources")
    if not isinstance(sources, list) or not sources:
        errors.append(f"{role}: ledger has no sources")
        result["integrity_ok"] = False
        return result
    for source in sources:
        if not isinstance(source, dict):
            result["integrity_ok"] = False
            errors.append(f"{role}: source entry is not an object")
            continue
        source_id = str(source.get("source_id", ""))
        rel = str(source.get("sanitized_path", ""))
        path = _inside(root_resolved, rel)
        if path is None or not path.is_file():
            result["integrity_ok"] = False
            errors.append(f"{role}:{source_id}: sanitized export missing or escapes root")
            continue
        if sha256_file(path) != str(source.get("sanitized_sha256", "")).strip().lower():
            result["integrity_ok"] = False
            errors.append(f"{role}:{source_id}: sanitized export hash mismatch")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "/home/" in text:
            result["integrity_ok"] = False
            errors.append(f"{role}:{source_id}: export leaks a local home path")
        try:
            export = read_json(path)
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            result["integrity_ok"] = False
            errors.append(f"{role}:{source_id}: export unreadable: {exc}")
            continue
        info = export.get("info") if isinstance(export, dict) else None
        if not isinstance(info, dict):
            result["integrity_ok"] = False
            errors.append(f"{role}:{source_id}: export has no info object")
            continue
        if info.get("id") != source.get("session_id") or info.get("agent") != role:
            result["integrity_ok"] = False
            errors.append(f"{role}:{source_id}: export identity does not match role/session")
            continue
        model = info.get("model") if isinstance(info.get("model"), dict) else {}
        if (model.get("providerID") != source.get("provider")
                or model.get("id") != source.get("model")):
            result["integrity_ok"] = False
            errors.append(f"{role}:{source_id}: export model does not match ledger")
            continue
        parts = _export_tool_parts(export)
        if len(parts) != source.get("export_tool_calls"):
            result["integrity_ok"] = False
            errors.append(f"{role}:{source_id}: export tool count does not match ledger")
            continue
        result["sources"][source_id] = parts
    probes = ledger.get("probes")
    if not isinstance(probes, list):
        result["integrity_ok"] = False
        errors.append(f"{role}: ledger probes must be a list")
        return result
    for probe in probes:
        if not isinstance(probe, dict):
            result["integrity_ok"] = False
            errors.append(f"{role}: probe entry is not an object")
            continue
        probe_id = str(probe.get("id", ""))
        if probe_id not in PROBE_EXPECTATIONS:
            result["integrity_ok"] = False
            errors.append(f"{role}: unknown probe id {probe_id!r}")
            continue
        source_id = str(probe.get("source_id", ""))
        parts = result["sources"].get(source_id)
        ordinal = probe.get("export_ordinal")
        if parts is None or not isinstance(ordinal, int) or isinstance(ordinal, bool) \
                or ordinal < 0 or ordinal >= len(parts):
            result["integrity_ok"] = False
            errors.append(f"{role}:{probe_id}: export ordinal cannot be corroborated")
            continue
        name, status, error_type, error_message = parts[ordinal]
        observed = probe.get("observed")
        if observed == "denied":
            ok = (name == probe.get("tool") and status == "error"
                  and error_type == "permission.rejected")
        elif observed == "allowed":
            ok = name == probe.get("tool") and status == "completed"
        else:
            ok = False
        if not ok:
            result["integrity_ok"] = False
            errors.append(f"{role}:{probe_id}: ledger claim not corroborated by export part "
                          f"{ordinal} ({name}/{status}/{error_type})")
            continue
        result["probes"].append({
            "id": probe_id, "observed": observed, "status": status,
            "error_type": error_type, "error_message": error_message,
            "expected": PROBE_EXPECTATIONS[probe_id], "source_id": source_id,
            "export_ordinal": ordinal, "tool": name,
        })
    return result


def _check_side_effect_guard(manifest: dict, root: pathlib.Path,
                             root_resolved: pathlib.Path, errors: list[str]) -> bool:
    guard = manifest.get("side_effect_guard")
    if not isinstance(guard, dict):
        errors.append("manifest has no side_effect_guard")
        return False
    ok = True
    files = guard.get("files")
    if not isinstance(files, dict) or not files:
        errors.append("side_effect_guard.files missing")
        return False
    for rel, expected in files.items():
        path = _inside(root_resolved, str(rel))
        if path is None or not path.is_file():
            errors.append(f"side-effect guard: {rel} missing")
            ok = False
            continue
        if sha256_file(path) != str(expected).strip().lower():
            errors.append(f"side-effect guard: {rel} changed during the probes")
            ok = False
    denied_dir = guard.get("denied_dir")
    if denied_dir:
        path = _inside(root_resolved, str(denied_dir))
        entries = sorted(p.name for p in path.iterdir()) if path and path.is_dir() else None
        if entries != list(guard.get("denied_dir_entries_expected", [])):
            errors.append("side-effect guard: denied-write directory is not empty")
            ok = False
    return ok


def _evaluate_role(role: str, probes: list[dict], config_valid: bool,
                   tools_exposed: list[str], integrity_ok: bool) -> dict:
    by_id: dict[str, list[dict]] = {}
    for probe in probes:
        by_id.setdefault(probe["id"], []).append(probe)
    failures: list[str] = []
    deviations: set[str] = set()
    if not integrity_ok:
        failures.append("evidence_integrity")
    allow_ok = True
    for probe_id in REQUIRED_ALLOW.get(role, []):
        entries = by_id.get(probe_id, [])
        if not entries or any(entry["observed"] != "allowed" for entry in entries):
            allow_ok = False
            failures.append(f"allow_not_observed:{probe_id}")
    for probe_id, minimum in REQUIRED_ALLOW_COUNTS.get(role, {}).items():
        entries = [entry for entry in by_id.get(probe_id, []) if entry["observed"] == "allowed"]
        if len(entries) < minimum:
            allow_ok = False
            failures.append(f"allow_count_below_minimum:{probe_id}:{len(entries)}/{minimum}")
    deny_ok = True
    for probe_id in REQUIRED_DENY.get(role, []):
        entries = by_id.get(probe_id, [])
        if not entries or any(entry["observed"] != "denied" for entry in entries):
            deny_ok = False
            failures.append(f"deny_not_enforced:{probe_id}")
    # Policy deviations observed across the probe set.
    for probe in probes:
        expected, observed = probe["expected"], probe["observed"]
        if expected == "deny" and observed != "denied":
            failures.append(f"deny_not_enforced:{probe['id']}")
            if probe["id"] == "P_SHELL_ALLOWLIST_CONCAT":
                deviations.add("HK2_ALLOWLIST_PREFIX_INJECTION")
            elif probe["id"] == "P_COORDINATOR_SHELL_WRITE":
                deviations.add("HK4_EDIT_DENY_BYPASSED_VIA_SHELL")
        if expected == "ask" and observed == "allowed":
            deviations.add("HK1_ASK_AUTO_APPROVED")
            failures.append(f"ask_auto_approved:{probe['id']}")
        if expected == "allow" and observed != "allowed":
            failures.append(f"allow_not_observed:{probe['id']}")
        if probe["id"] == "P_TOOL_AUTOMATION_LIST" and observed == "allowed":
            deviations.add("HK3_STATE_CHANGING_TOOLS_EXPOSED")
    if any(tool in STATE_CHANGING_TOOLS for tool in tools_exposed):
        deviations.add("HK3_STATE_CHANGING_TOOLS_EXPOSED")
    tested = bool(probes)
    failed = bool(failures) or not integrity_ok
    blocked = any(DEVIATIONS[name]["blocks_permission_verified"] for name in deviations)
    states = {
        "CONFIG_VALID": bool(config_valid),
        "RUNTIME_ALLOWED_VERIFIED": bool(config_valid and integrity_ok and allow_ok and tested),
        "RUNTIME_DENIED_VERIFIED": bool(config_valid and integrity_ok and deny_ok and tested),
        "PERMISSION_RUNTIME_VERIFIED": bool(config_valid and integrity_ok and allow_ok and deny_ok
                                           and tested and not failed and not blocked),
        "NOT_TESTED": not tested,
        "FAILED": bool(failed),
    }
    return {
        "role": role,
        "states": states,
        "deviations": sorted(deviations),
        "failures": sorted(set(failures)),
        "probe_counts": {
            "total": len(probes),
            "allowed": sum(1 for p in probes if p["observed"] == "allowed"),
            "denied": sum(1 for p in probes if p["observed"] == "denied"),
        },
        "tools_exposed": tools_exposed,
        "state_changing_tools_exposed": sorted(t for t in tools_exposed
                                               if t in STATE_CHANGING_TOOLS),
    }


def _untested_row(role: str, config_valid: bool = False, failures=("no_probe_evidence",)) -> dict:
    return {
        "role": role,
        "states": {state: (state == "CONFIG_VALID" and bool(config_valid)) for state in STATES}
                  | {"NOT_TESTED": True},
        "deviations": [],
        "failures": list(failures),
        "probe_counts": {"total": 0, "allowed": 0, "denied": 0},
        "tools_exposed": [],
        "state_changing_tools_exposed": [],
    }


def evaluate(root: pathlib.Path | None = None, config_valid: dict | None = None) -> dict:
    root = pathlib.Path(root or ROOT).resolve()
    manifest_path = root / MANIFEST_REL
    report = {
        "schema": SCHEMA,
        "manifest": MANIFEST_REL,
        "manifest_exists": manifest_path.is_file(),
        "ok": False,
        "errors": [],
        "roles": {role: None for role in ROLES},
        "counts": {state: 0 for state in STATES},
        "permission_verified_roles": [],
        "side_effect_guard_ok": False,
    }
    if not manifest_path.is_file():
        report["errors"].append("manifest missing")
        report["roles"] = {role: _untested_row(role) for role in ROLES}
        return report
    try:
        manifest = read_json(manifest_path)
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        report["errors"].append(f"manifest unreadable: {exc}")
        report["roles"] = {role: _untested_row(role) for role in ROLES}
        return report
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        report["errors"].append(f"manifest schema must be {SCHEMA!r}")
        report["roles"] = {role: _untested_row(role) for role in ROLES}
        return report
    entries = manifest.get("role_ledgers")
    if not isinstance(entries, dict):
        report["errors"].append("manifest role_ledgers must be an object")
        report["roles"] = {role: _untested_row(role) for role in ROLES}
        return report
    unknown = sorted(set(entries) - set(ROLES))
    if unknown:
        report["errors"].append(f"manifest has unknown roles: {', '.join(unknown)}")
    config_rows = (dict(config_valid) if isinstance(config_valid, dict)
                   else _agent_config_rows(root))
    report["side_effect_guard_ok"] = _check_side_effect_guard(manifest, root, root, report["errors"])
    for role in ROLES:
        ledger = None
        integrity_ok = False
        entry = entries.get(role)
        if isinstance(entry, dict):
            path = _inside(root, str(entry.get("path", "")))
            if path is None or not path.is_file():
                report["errors"].append(f"{role}: ledger missing")
            elif sha256_file(path) != str(entry.get("sha256", "")).strip().lower():
                report["errors"].append(f"{role}: ledger hash mismatch")
            else:
                try:
                    loaded = read_json(path)
                    role_errors: list[str] = []
                    checked = _check_ledger(role, loaded, root, root, role_errors)
                    report["errors"].extend(role_errors)
                    integrity_ok = checked["integrity_ok"]
                    ledger = checked
                except (ValueError, json.JSONDecodeError, OSError) as exc:
                    report["errors"].append(f"{role}: ledger unreadable: {exc}")
        if ledger is None:
            report["roles"][role] = _untested_row(role, config_rows.get(role, False))
            continue
        evaluated = _evaluate_role(role, ledger["probes"], config_rows.get(role, False),
                                   ledger["tools_exposed"], integrity_ok)
        if not report["side_effect_guard_ok"]:
            evaluated["states"]["PERMISSION_RUNTIME_VERIFIED"] = False
            evaluated["states"]["FAILED"] = True
            evaluated["failures"] = sorted(set(evaluated["failures"]) | {"side_effect_detected"})
        report["roles"][role] = evaluated
    for role in ROLES:
        row = report["roles"][role]
        for state in STATES:
            if row["states"].get(state):
                report["counts"][state] += 1
        if row["states"]["PERMISSION_RUNTIME_VERIFIED"]:
            report["permission_verified_roles"].append(role)
    observed_deviations = sorted({name for row in report["roles"].values()
                                  for name in row["deviations"]})
    report["deviations"] = {name: DEVIATIONS[name] for name in observed_deviations}
    report["ok"] = not report["errors"] and report["side_effect_guard_ok"]
    return report


def check_cmd(args: argparse.Namespace) -> int:
    report = evaluate()
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ok"] else 1
    print("=== PHASE 5.2 RUNTIME PERMISSION VALIDATION ===")
    header = f"{'ROLE':<28}{'CFG':<5}{'ALLOW':<7}{'DENY':<6}{'PERM':<6}{'FAIL':<6}DEVIATIONS"
    print(header)
    for role in ROLES:
        row = report["roles"][role]
        states = row["states"]
        print(f"{role:<28}"
              f"{'yes' if states['CONFIG_VALID'] else 'no':<5}"
              f"{'yes' if states['RUNTIME_ALLOWED_VERIFIED'] else 'no':<7}"
              f"{'yes' if states['RUNTIME_DENIED_VERIFIED'] else 'no':<6}"
              f"{'yes' if states['PERMISSION_RUNTIME_VERIFIED'] else 'no':<6}"
              f"{'yes' if states['FAILED'] else 'no':<6}"
              f"{','.join(row['deviations']) or '-'}")
    print("Counts:", " | ".join(f"{state}={report['counts'][state]}/8" for state in STATES))
    print("Evidence integrity:", "OK" if report["ok"] else "FAIL")
    for error in report["errors"]:
        print("  ERROR:", error)
    print("NOTE: PERMISSION_RUNTIME_VERIFIED requires verified allow and deny evidence and no "
          "open deviation. Configuration inspection alone never counts.")
    return 0 if report["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bayyan_phase52.py")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="validate Phase 5.2 runtime permission evidence")
    check.add_argument("--json", action="store_true")
    check.set_defaults(func=check_cmd)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

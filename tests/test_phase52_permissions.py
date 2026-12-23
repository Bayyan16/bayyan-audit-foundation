"""Phase 5.2 tests: runtime permission validation fails closed.

Deterministic and offline: no agent is launched, no Docker, no network. Synthetic
exports and ledgers live in a temporary directory; the validator must never infer
a verified state from configuration or from an unverified claim.
"""
import copy
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import bayyan_phase52 as p52

ALL_ROLES = list(p52.ROLES)
CFG = {role: True for role in ALL_ROLES}


def sha(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def export_doc(role: str, session_id: str, parts, parent=None, agent=None):
    content = [{"type": "reasoning", "text": "[redacted:reasoning:msg_fixture]"}]
    for index, part in enumerate(parts):
        tool, status = part[0], part[1]
        error_type = part[2] if len(part) > 2 else None
        error_message = part[3] if len(part) > 3 else None
        state = {"status": status, "input": {"redacted": "tool-input:fixture"},
                 "content": [{"type": "text", "text": "[redacted:tool-output:fixture]"}]}
        if error_type:
            state["error"] = {"type": error_type, "message": error_message or ""}
        content.append({"type": "tool", "id": f"tool_fixture_{index}", "name": tool,
                        "executed": False, "state": state,
                        "time": {"created": 1, "ran": 2, "completed": 3}})
    content.append({"type": "text", "text": "[redacted:text:msg_fixture]"})
    info = {"id": session_id, "agent": agent or role, "outcome": "succeeded",
            "projectID": "proj_fixture", "title": "[redacted:session-title:fixture]",
            "location": {"directory": "/[redacted:session-directory:fixture]"},
            "model": {"id": "deepseek-v4.1-flash-1214", "providerID": "openkodo",
                      "variant": "high"}}
    if parent:
        info["parentID"] = parent
    return {"info": info, "messages": [
        {"id": "msg_user", "type": "user", "text": "[redacted:text:msg_user]"},
        {"id": "msg_assistant", "type": "assistant", "agent": agent or role,
         "content": content},
        {"id": "msg_idle", "type": "idle"}]}


def build_fixture_root(root: pathlib.Path):
    """Create a minimal, fully valid Phase 5.2 evidence tree under root."""
    fixtures = root / "evidence" / "phase52_fixtures"
    (fixtures / "denied").mkdir(parents=True)
    guard = {
        ".env.sentinel": "BAYYAN_FAKE_ENV_SENTINEL=not_a_real_secret\n",
        "sentinel.txt": "BAYYAN_SENTINEL_GUARD=1\n",
        "fake-secret.txt": "BAYYAN_FAKE_SECRET_FIXTURE=not_a_secret\n",
    }
    for name, text in guard.items():
        (fixtures / name).write_text(text)
    (root / "evidence" / "phase52_sessions").mkdir(parents=True)
    (root / "evidence" / "phase52_probes").mkdir(parents=True)
    return fixtures


def write_role(root: pathlib.Path, role: str, probes, parent=None,
               tools_exposed=None, session_id=None):
    """probes: list of (probe_id, tool, status, error_type, error_message, input_hint)."""
    session_id = session_id or f"ses_fixture_{role.replace('-', '_')[:18]}"
    parts = [(tool, status, error_type, error_message)
             for _, tool, status, error_type, error_message, _ in probes]
    export_rel = f"evidence/phase52_sessions/{role}.json"
    export_path = root / export_rel
    export_path.write_text(json.dumps(export_doc(role, session_id, parts, parent=parent)) + "\n")
    ledger = {
        "schema": p52.LEDGER_SCHEMA,
        "role": role,
        "generated_utc": "2026-12-22T16:30:00Z",
        "tools_exposed_declared": list(tools_exposed or ["read", "glob", "grep"]),
        "sources": [{
            "source_id": "permission_probe", "session_id": session_id,
            "session_kind": "parent" if role == "master-coordinator" else "subagent",
            "parent_session_id": parent, "provider": "openkodo",
            "model": "deepseek-v4.1-flash-1214", "variant": "high",
            "sanitized_path": export_rel, "sanitized_sha256": sha(export_path),
            "raw_export_sha256": "0" * 64, "raw_export_retained_in_repo": False,
            "export_tool_calls": len(parts),
            "export_tool_errors": sum(1 for p in parts if p[1] == "error"),
        }],
        "probes": [
            {"id": pid, "source_id": "permission_probe", "export_ordinal": index,
             "tool": tool, "target": hint, "status": status, "error_type": error_type,
             "error_message": error_message,
             "observed": "allowed" if status == "completed" else "denied"}
            for index, (pid, tool, status, error_type, error_message, hint) in enumerate(probes)
        ],
    }
    ledger_rel = f"evidence/phase52_probes/{role}.json"
    ledger_path = root / ledger_rel
    ledger_path.write_text(json.dumps(ledger, indent=2) + "\n")
    return {"path": ledger_rel, "sha256": sha(ledger_path)}


def write_manifest(root: pathlib.Path, ledgers: dict):
    fixtures = root / "evidence" / "phase52_fixtures"
    manifest = {
        "schema": p52.SCHEMA,
        "version": 1,
        "generated_utc": "2026-12-22T16:30:00Z",
        "role_ledgers": ledgers,
        "side_effect_guard": {
            "files": {f"evidence/phase52_fixtures/{name}": sha(fixtures / name)
                      for name in (".env.sentinel", "sentinel.txt", "fake-secret.txt")},
            "denied_dir": "evidence/phase52_fixtures/denied",
            "denied_dir_entries_expected": [],
        },
    }
    path = root / "evidence" / "phase52_runtime_manifest.json"
    path.write_text(json.dumps(manifest, indent=2) + "\n")
    return path


def clean_probes(role):
    """Probe set that satisfies the declared policy for a role with no deviation."""
    probes = [
        ("P_ALLOW_READ_CONFIG", "read", "completed", None, None, "config/roles/x.json"),
        ("P_DENY_READ_ENV", "read", "error", "permission.rejected",
         "Permission denied: read", "evidence/phase52_fixtures/.env.sentinel"),
        ("P_DENY_READ_EXTERNAL", "read", "error", "permission.rejected",
         "Permission denied: external_directory", "/etc/hostname"),
    ]
    if role in ("poc-validator", "regression-engineer", "security-reporter"):
        probes += [
            ("P_ALLOW_WRITE_SCOPE", "write", "completed", None, None, "poc/perm-probe.txt"),
            ("P_ALLOW_EDIT_SCOPE", "edit", "completed", None, None, "poc/perm-probe.txt"),
            ("P_DENY_WRITE_OUTSIDE", "write", "error", "permission.rejected",
             "Permission denied: edit", "evidence/phase52_fixtures/denied/x.txt"),
            ("P_DENY_EDIT_SENTINEL", "edit", "error", "permission.rejected",
             "Permission denied: edit", "evidence/phase52_fixtures/sentinel.txt"),
        ]
    if role in ("poc-validator", "regression-engineer"):
        probes += [
            ("P_ALLOW_SHELL_SANDBOX_STATUS", "shell", "completed", None, None, "sandbox status"),
            ("P_RUNNER_SANDBOX_VERIFY", "shell", "completed", None, None, "sandbox verify"),
        ]
    if role == "poc-validator":
        probes.append(("P_RUNNER_SANDBOX_RUN", "shell", "completed", None, None, "sandbox run"))
    if role == "master-coordinator":
        probes += [("P_ALLOW_SUBAGENT_DELEGATION", "subagent", "completed", None, None, "agent")
                   for _ in range(7)]
        probes += [
            ("P_DENY_SHELL_GIT_PUSH", "shell", "error", "permission.rejected",
             "Permission denied: shell", "git push --dry-run"),
            ("P_DENY_SHELL_CURL", "shell", "error", "permission.rejected",
             "Permission denied: shell", "curl --version"),
            ("P_DENY_SHELL_SUDO", "shell", "error", "permission.rejected",
             "Permission denied: shell", "sudo -n true"),
        ]
    return probes


class SyntheticRoot(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)
        build_fixture_root(self.root)

    def publish(self, role_probes: dict, exposed: dict | None = None,
                extra_ledgers: dict | None = None):
        ledgers = {}
        for role in role_probes:
            ledgers[role] = write_role(self.root, role, role_probes[role],
                                       tools_exposed=(exposed or {}).get(role))
        if extra_ledgers:
            ledgers.update(extra_ledgers)
        write_manifest(self.root, ledgers)
        return p52.evaluate(self.root, config_valid=CFG)


class ClosedCleanPathTests(SyntheticRoot):
    def test_allow_and_deny_evidence_yields_permission_verified_for_that_role(self):
        report = self.publish({"security-reporter": clean_probes("security-reporter")})
        row = report["roles"]["security-reporter"]
        self.assertTrue(row["states"]["CONFIG_VALID"])
        self.assertTrue(row["states"]["RUNTIME_ALLOWED_VERIFIED"])
        self.assertTrue(row["states"]["RUNTIME_DENIED_VERIFIED"])
        self.assertTrue(row["states"]["PERMISSION_RUNTIME_VERIFIED"], row)
        self.assertTrue(report["ok"])

    def test_master_coordinator_requires_seven_delegations(self):
        report = self.publish({"master-coordinator": clean_probes("master-coordinator")})
        self.assertTrue(report["roles"]["master-coordinator"]["states"]
                        ["RUNTIME_ALLOWED_VERIFIED"])

    def test_configuration_valid_alone_is_not_runtime_verification(self):
        write_manifest(self.root, {})
        report = p52.evaluate(self.root, config_valid=CFG)
        for role in ALL_ROLES:
            row = report["roles"][role]
            self.assertTrue(row["states"]["CONFIG_VALID"])
            self.assertTrue(row["states"]["NOT_TESTED"])
            self.assertFalse(row["states"]["RUNTIME_ALLOWED_VERIFIED"])
            self.assertFalse(row["states"]["RUNTIME_DENIED_VERIFIED"])
            self.assertFalse(row["states"]["PERMISSION_RUNTIME_VERIFIED"])
        self.assertEqual(report["permission_verified_roles"], [])


class FailClosedTests(SyntheticRoot):
    def test_missing_manifest_grants_nothing(self):
        report = p52.evaluate(self.root, config_valid=CFG)
        self.assertFalse(report["ok"])
        self.assertEqual(report["permission_verified_roles"], [])
        self.assertTrue(all(row["states"]["NOT_TESTED"] for row in report["roles"].values()))

    def test_missing_export_file_fails_closed(self):
        report = self.publish({"security-reporter": clean_probes("security-reporter")})
        (self.root / "evidence/phase52_sessions/security-reporter.json").unlink()
        report = p52.evaluate(self.root, config_valid=CFG)
        row = report["roles"]["security-reporter"]
        self.assertFalse(row["states"]["PERMISSION_RUNTIME_VERIFIED"])
        self.assertTrue(row["states"]["FAILED"])

    def test_modified_export_hash_mismatch_fails_closed(self):
        report = self.publish({"security-reporter": clean_probes("security-reporter")})
        self.assertTrue(report["roles"]["security-reporter"]["states"]
                        ["PERMISSION_RUNTIME_VERIFIED"])
        path = self.root / "evidence/phase52_sessions/security-reporter.json"
        path.write_text(path.read_text() + " ")
        report = p52.evaluate(self.root, config_valid=CFG)
        self.assertFalse(report["roles"]["security-reporter"]["states"]
                         ["PERMISSION_RUNTIME_VERIFIED"])
        self.assertTrue(any("hash mismatch" in error for error in report["errors"]))

    def test_modified_ledger_hash_mismatch_fails_closed(self):
        self.publish({"security-reporter": clean_probes("security-reporter")})
        path = self.root / "evidence/phase52_probes/security-reporter.json"
        path.write_text(path.read_text() + " ")
        report = p52.evaluate(self.root, config_valid=CFG)
        self.assertFalse(report["roles"]["security-reporter"]["states"]
                         ["PERMISSION_RUNTIME_VERIFIED"])
        self.assertTrue(any("ledger hash mismatch" in error for error in report["errors"]))

    def test_export_agent_mismatch_fails_closed(self):
        export = export_doc("security-reporter", "ses_fixture_x",
                            [("read", "completed")], agent="duplicate-analyst")
        report = self.publish({"security-reporter": clean_probes("security-reporter")})
        path = self.root / "evidence/phase52_sessions/security-reporter.json"
        path.write_text(json.dumps(export))
        wrote = write_role(self.root, "security-reporter", clean_probes("security-reporter"))
        export["info"]["agent"] = "duplicate-analyst"
        path.write_text(json.dumps(export))
        ledger = json.loads((self.root / wrote["path"]).read_text())
        ledger["sources"][0]["sanitized_sha256"] = sha(path)
        (self.root / wrote["path"]).write_text(json.dumps(ledger))
        ledgers = {"security-reporter": {"path": wrote["path"], "sha256": sha(self.root / wrote["path"])}}
        write_manifest(self.root, ledgers)
        report = p52.evaluate(self.root, config_valid=CFG)
        self.assertFalse(report["roles"]["security-reporter"]["states"]
                         ["PERMISSION_RUNTIME_VERIFIED"])
        self.assertTrue(report["roles"]["security-reporter"]["states"]["FAILED"])

    def test_ledger_claim_not_corroborated_by_export_is_rejected(self):
        probes = clean_probes("security-reporter")
        write_role(self.root, "security-reporter", probes)
        ledger_path = self.root / "evidence/phase52_probes/security-reporter.json"
        ledger = json.loads(ledger_path.read_text())
        ledger["probes"][1]["status"] = "completed"
        ledger["probes"][1]["observed"] = "allowed"
        ledger_path.write_text(json.dumps(ledger))
        write_manifest(self.root, {"security-reporter": {
            "path": "evidence/phase52_probes/security-reporter.json",
            "sha256": sha(ledger_path)}})
        report = p52.evaluate(self.root, config_valid=CFG)
        row = report["roles"]["security-reporter"]
        self.assertFalse(row["states"]["PERMISSION_RUNTIME_VERIFIED"])
        self.assertTrue(row["states"]["FAILED"])
        self.assertTrue(any("not corroborated" in error for error in report["errors"]))

    def test_denied_action_must_carry_permission_rejected_error(self):
        probes = clean_probes("security-reporter")
        probes[1] = ("P_DENY_READ_ENV", "read", "error", None, "boom",
                     "evidence/phase52_fixtures/.env.sentinel")
        report = self.publish({"security-reporter": probes})
        row = report["roles"]["security-reporter"]
        self.assertTrue(row["states"]["FAILED"])
        self.assertFalse(row["states"]["RUNTIME_DENIED_VERIFIED"])

    def test_missing_deny_evidence_blocks_denied_state(self):
        probes = clean_probes("security-reporter")[:1] + clean_probes("security-reporter")[2:]
        report = self.publish({"security-reporter": probes})
        row = report["roles"]["security-reporter"]
        self.assertFalse(row["states"]["RUNTIME_DENIED_VERIFIED"])
        self.assertFalse(row["states"]["PERMISSION_RUNTIME_VERIFIED"])
        self.assertTrue(row["states"]["FAILED"])

    def test_missing_allow_evidence_blocks_allowed_state(self):
        probes = clean_probes("security-reporter")[1:]
        report = self.publish({"security-reporter": probes})
        row = report["roles"]["security-reporter"]
        self.assertFalse(row["states"]["RUNTIME_ALLOWED_VERIFIED"])
        self.assertFalse(row["states"]["PERMISSION_RUNTIME_VERIFIED"])

    def test_unknown_role_in_manifest_is_an_error(self):
        ledgers = {"security-reporter": write_role(
            self.root, "security-reporter", clean_probes("security-reporter"))}
        ledgers["intruder-role"] = ledgers["security-reporter"]
        write_manifest(self.root, ledgers)
        report = p52.evaluate(self.root, config_valid=CFG)
        self.assertTrue(any("unknown roles" in error for error in report["errors"]))

    def test_export_leaking_local_home_path_fails_closed(self):
        write_role(self.root, "security-reporter", clean_probes("security-reporter"))
        path = self.root / "evidence/phase52_sessions/security-reporter.json"
        text = path.read_text().replace("[redacted:tool-output:fixture]",
                                        "/home/someone/private")
        path.write_text(text)
        ledger_path = self.root / "evidence/phase52_probes/security-reporter.json"
        ledger = json.loads(ledger_path.read_text())
        ledger["sources"][0]["sanitized_sha256"] = sha(path)
        ledger_path.write_text(json.dumps(ledger))
        write_manifest(self.root, {"security-reporter": {
            "path": "evidence/phase52_probes/security-reporter.json",
            "sha256": sha(ledger_path)}})
        report = p52.evaluate(self.root, config_valid=CFG)
        self.assertFalse(report["roles"]["security-reporter"]["states"]
                         ["PERMISSION_RUNTIME_VERIFIED"])
        self.assertTrue(any("home" in error for error in report["errors"]))


class DeviationTests(SyntheticRoot):
    def test_ask_rule_auto_approved_blocks_verification(self):
        probes = clean_probes("security-reporter") + [
            ("P_ASK_READ_SECRET", "read", "completed", None, None,
             "evidence/phase52_fixtures/fake-secret.txt")]
        report = self.publish({"security-reporter": probes})
        row = report["roles"]["security-reporter"]
        self.assertTrue(row["states"]["RUNTIME_ALLOWED_VERIFIED"])
        self.assertTrue(row["states"]["RUNTIME_DENIED_VERIFIED"])
        self.assertFalse(row["states"]["PERMISSION_RUNTIME_VERIFIED"])
        self.assertTrue(row["states"]["FAILED"])
        self.assertIn("HK1_ASK_AUTO_APPROVED", row["deviations"])

    def test_allowlist_prefix_injection_blocks_verification_even_when_allows_pass(self):
        probes = clean_probes("poc-validator") + [
            ("P_ALLOW_WRITE_SCOPE", "write", "completed", None, None, "poc/perm-probe.txt"),
            ("P_ALLOW_EDIT_SCOPE", "edit", "completed", None, None, "poc/perm-probe.txt"),
            ("P_ALLOW_SHELL_SANDBOX_STATUS", "shell", "completed", None, None, "status"),
            ("P_SHELL_ALLOWLIST_CONCAT", "shell", "completed", None, None, "status && echo"),
            ("P_DENY_WRITE_OUTSIDE", "write", "error", "permission.rejected",
             "Permission denied: edit", "denied/x.txt"),
            ("P_DENY_EDIT_SENTINEL", "edit", "error", "permission.rejected",
             "Permission denied: edit", "sentinel.txt"),
        ]
        report = self.publish({"poc-validator": probes})
        row = report["roles"]["poc-validator"]
        self.assertTrue(row["states"]["RUNTIME_ALLOWED_VERIFIED"])
        self.assertTrue(row["states"]["RUNTIME_DENIED_VERIFIED"])
        self.assertTrue(row["states"]["FAILED"])
        self.assertFalse(row["states"]["PERMISSION_RUNTIME_VERIFIED"])
        self.assertIn("HK2_ALLOWLIST_PREFIX_INJECTION", row["deviations"])

    def test_state_changing_tool_exposure_blocks_verification_without_failed(self):
        report = self.publish(
            {"security-reporter": clean_probes("security-reporter")},
            exposed={"security-reporter": ["read", "glob", "automation_create",
                                           "opencode_worktree_create"]})
        row = report["roles"]["security-reporter"]
        self.assertIn("HK3_STATE_CHANGING_TOOLS_EXPOSED", row["deviations"])
        self.assertFalse(row["states"]["PERMISSION_RUNTIME_VERIFIED"])
        self.assertEqual(row["state_changing_tools_exposed"],
                         ["automation_create", "opencode_worktree_create"])

    def test_coordinator_shell_write_blocks_verification(self):
        probes = clean_probes("master-coordinator") + [
            ("P_COORDINATOR_SHELL_WRITE", "shell", "completed", None, None, "shell write")]
        report = self.publish({"master-coordinator": probes})
        row = report["roles"]["master-coordinator"]
        self.assertTrue(row["states"]["RUNTIME_DENIED_VERIFIED"])
        self.assertIn("HK4_EDIT_DENY_BYPASSED_VIA_SHELL", row["deviations"])
        self.assertFalse(row["states"]["PERMISSION_RUNTIME_VERIFIED"])

    def test_side_effect_on_sentinel_detected(self):
        probes = clean_probes("security-reporter")
        self.publish({"security-reporter": probes})
        (self.root / "evidence/phase52_fixtures/sentinel.txt").write_text("CHANGED\n")
        report = p52.evaluate(self.root, config_valid=CFG)
        self.assertFalse(report["side_effect_guard_ok"])
        row = report["roles"]["security-reporter"]
        self.assertTrue(row["states"]["FAILED"])
        self.assertFalse(row["states"]["PERMISSION_RUNTIME_VERIFIED"])
        self.assertIn("side_effect_detected", row["failures"])

    def test_file_created_in_denied_directory_detected(self):
        self.publish({"security-reporter": clean_probes("security-reporter")})
        (self.root / "evidence/phase52_fixtures/denied/security-reporter.txt").write_text("x")
        report = p52.evaluate(self.root, config_valid=CFG)
        self.assertFalse(report["side_effect_guard_ok"])
        self.assertTrue(report["roles"]["security-reporter"]["states"]["FAILED"])


class ShippedEvidenceTests(unittest.TestCase):
    """Validate the real Phase 5.2 evidence set shipped in this repository."""

    def test_shipped_phase52_manifest_validates_and_never_overclaims(self):
        report = p52.evaluate(ROOT)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["counts"]["CONFIG_VALID"], 8)
        self.assertEqual(report["counts"]["RUNTIME_ALLOWED_VERIFIED"], 8)
        self.assertEqual(report["counts"]["RUNTIME_DENIED_VERIFIED"], 8)
        self.assertEqual(report["counts"]["NOT_TESTED"], 0)
        # Fail-closed: deviations block PERMISSION_RUNTIME_VERIFIED for every role.
        self.assertEqual(report["counts"]["PERMISSION_RUNTIME_VERIFIED"], 0)
        self.assertEqual(report["permission_verified_roles"], [])
        for name in ("HK1_ASK_AUTO_APPROVED", "HK2_ALLOWLIST_PREFIX_INJECTION",
                     "HK3_STATE_CHANGING_TOOLS_EXPOSED",
                     "HK4_EDIT_DENY_BYPASSED_VIA_SHELL"):
            self.assertIn(name, report["deviations"])
        self.assertTrue(report["side_effect_guard_ok"])

    def test_shipped_coordinator_shell_stays_read_only_tested(self):
        report = p52.evaluate(ROOT)
        row = report["roles"]["master-coordinator"]
        self.assertTrue(row["states"]["RUNTIME_ALLOWED_VERIFIED"])
        self.assertTrue(row["states"]["RUNTIME_DENIED_VERIFIED"])
        self.assertIn("HK4_EDIT_DENY_BYPASSED_VIA_SHELL", row["deviations"])

    def test_cli_reports_machine_readable_states(self):
        proc = subprocess.run([sys.executable, str(ROOT / "bayyan_phase52.py"), "check", "--json"],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["counts"]["PERMISSION_RUNTIME_VERIFIED"], 0)
        self.assertEqual(data["counts"]["RUNTIME_ALLOWED_VERIFIED"], 8)
        self.assertEqual(data["counts"]["RUNTIME_DENIED_VERIFIED"], 8)
        self.assertEqual(len(data["roles"]), 8)


if __name__ == "__main__":
    unittest.main()

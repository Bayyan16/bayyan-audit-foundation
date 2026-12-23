"""Phase 4 tests: hash-verified agent execution evidence for the synthetic-lab cycle."""
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
import auditctl

MANIFEST = ROOT / "evidence" / "phase4_runtime_manifest.json"
SCHEMA = "bayyan.phase4.runtime-evidence.v1"
EXPECTED_ROLES = {
    "scope-provenance-analyst",
    "source-code-analyst",
    "vulnerability-researcher",
    "poc-validator",
    "regression-engineer",
    "duplicate-analyst",
    "security-reporter",
}
EXECUTION_ROLES = {"poc-validator", "regression-engineer"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@unittest.skipUnless(MANIFEST.is_file(), "phase 4 runtime manifest not present")
class Phase4RuntimeEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        cls.sessions = cls.manifest.get("sessions", [])

    def test_manifest_shape_and_schema(self):
        self.assertEqual(self.manifest.get("schema"), SCHEMA)
        self.assertTrue(self.sessions, "manifest must record at least one session")
        self.assertEqual(self.manifest.get("evidence_root"), "evidence/phase4_sessions")

    def test_every_phase4_role_is_recorded(self):
        roles = {entry.get("role") for entry in self.sessions}
        self.assertEqual(roles, EXPECTED_ROLES)

    def test_each_export_hash_and_identity_match(self):
        for entry in self.sessions:
            with self.subTest(role=entry.get("role"), path=entry.get("evidence_path")):
                path = ROOT / entry["evidence_path"]
                self.assertTrue(path.is_file(), entry["evidence_path"])
                self.assertRegex(entry["sha256"], SHA256_RE)
                self.assertEqual(auditctl.sha256_file(path), entry["sha256"],
                                 "export changed after the manifest was written")
                self.assertEqual(path.stat().st_size, entry["bytes"])
                export = json.loads(path.read_text(encoding="utf-8"))
                info = export["info"]
                self.assertEqual(info["id"], entry["session_id"])
                self.assertEqual(info["agent"], entry["role"])
                self.assertEqual(info["outcome"], "succeeded")
                self.assertEqual(info["model"]["providerID"], entry["provider"])
                self.assertEqual(info["model"]["id"], entry["model"])

    def test_execution_roles_show_real_tool_calls(self):
        for entry in self.sessions:
            if entry["role"] not in EXECUTION_ROLES:
                continue
            with self.subTest(role=entry["role"]):
                export = json.loads((ROOT / entry["evidence_path"]).read_text(encoding="utf-8"))
                parts = [part for message in export["messages"]
                         for part in message.get("content", [])
                         if isinstance(part, dict) and part.get("type") == "tool"]
                completed = [part for part in parts
                             if (part.get("state") or {}).get("status") == "completed"]
                self.assertTrue(completed, f"{entry['role']} recorded no completed tool call")
                shell_calls = [part for part in parts if part.get("name") == "shell"]
                self.assertTrue(shell_calls, f"{entry['role']} recorded no shell execution")
                self.assertEqual(len(parts), entry["tool_calls"])
                self.assertGreaterEqual(entry["shell_calls"], 1)

    def test_read_only_roles_did_not_run_shell(self):
        for entry in self.sessions:
            if entry["role"] in EXECUTION_ROLES or entry["role"] == "security-reporter":
                continue
            with self.subTest(role=entry["role"]):
                self.assertEqual(entry.get("shell_calls"), 0,
                                 f"{entry['role']} is read-only but recorded shell execution")

    def test_exports_are_sanitized(self):
        for entry in self.sessions:
            text = (ROOT / entry["evidence_path"]).read_text(encoding="utf-8", errors="replace")
            self.assertIn("[redacted:", text, f"{entry['evidence_path']} has no redaction markers")
            self.assertNotIn("/home/", text, f"{entry['evidence_path']} leaks local paths")

    def test_no_session_claims_production_status(self):
        for entry in self.sessions:
            self.assertNotIn("PRODUCTION_RELEVANCE_VERIFIED", json.dumps(entry))


if __name__ == "__main__":
    unittest.main()

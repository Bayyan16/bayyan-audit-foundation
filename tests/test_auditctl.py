import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import auditctl


class AuditctlTests(unittest.TestCase):
    def test_slug_path_traversal_rejected(self):
        for slug in ["../escape", "/tmp", "A-B", "a", "a_foo", "a/b"]:
            with self.subTest(slug=slug):
                with self.assertRaises(ValueError):
                    auditctl.workspace(slug)

    def test_scope_defaults_to_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            folder = pathlib.Path(d)
            (folder / "repo").mkdir()
            data = {"authorization_status": "pending", "production_probing_allowed": False}
            checks = auditctl.gate_conditions(folder, data)
            self.assertFalse(all(x for x, _ in checks))

    def test_finding_template_placeholders(self):
        text = (ROOT / "templates" / "finding.md").read_text(encoding="utf-8")
        self.assertIn("{{FINDING_ID}}", text)
        self.assertIn("{{TARGET}}", text)

    def test_remote_normalization(self):
        self.assertEqual(auditctl.normalized_remote("git@github.com:Example/Repo.git"),
                         auditctl.normalized_remote("https://github.com/example/repo"))

    def test_cli_doctor(self):
        r = subprocess.run([sys.executable, str(ROOT / "auditctl.py"), "doctor"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Free disk", r.stdout)

    def test_clean_git_and_commit_gate(self):
        if not __import__("shutil").which("git"):
            self.skipTest("Git not installed")
        with tempfile.TemporaryDirectory() as d:
            folder = pathlib.Path(d)
            repo = folder / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "--allow-empty", "-qm", "test"], check=True)
            subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "git@github.com:example/test-repo.git"], check=True)
            sha = auditctl.git(repo, "rev-parse", "HEAD")
            scope = {
                "authorization_status": "authorized",
                "program_rules_url": "https://example.test/rules",
                "authorization_evidence": "local-reference: permission-letter",
                "allowed_assets": ["example.test/test-repo"],
                "repository_url": "https://github.com/example/test-repo",
                "pinned_commit": sha,
                "production_probing_allowed": False
            }
            self.assertTrue(all(ok for ok, _ in auditctl.gate_conditions(folder, scope)))
            scope["pinned_commit"] = "0" * 40
            self.assertFalse(all(ok for ok, _ in auditctl.gate_conditions(folder, scope)))


if __name__ == "__main__":
    unittest.main()

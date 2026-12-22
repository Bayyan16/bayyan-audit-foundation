"""Phase 3 offline tests: local probe, declarative-vs-executable agent bindings, config selfcheck."""
import argparse
import contextlib
import io
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import auditctl

HAS_SH = bool(shutil.which("sh"))


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.bin = pathlib.Path(self._tmp.name) / "bin"
        self.bin.mkdir()

    def script(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        path.chmod(0o755)
        return path

    def test_pass_extracts_clean_version(self):
        if not HAS_SH:
            self.skipTest("sh not installed")
        self.script("faketool", "printf '\\033[32m1.2.3\\033[0m\\n'")
        spec = {"id": "faketool", "binary": "faketool", "args": ["--version"], "ecosystems": ["shared"]}
        row = auditctl.probe_one(spec, path_env=str(self.bin))
        self.assertTrue(row["installed"])
        self.assertEqual(row["probe"], "PASS")
        self.assertEqual(row["version"], "1.2.3")
        self.assertEqual(row["exit_code"], 0)

    def test_match_selector_picks_requested_line(self):
        if not HAS_SH:
            self.skipTest("sh not installed")
        self.script("bannertool", "printf 'banner line\\nnoise\\nVersion: 9.9.9\\n'")
        spec = {"id": "bannertool", "binary": "bannertool", "args": ["--version"],
                "match": "Version:", "ecosystems": ["shared"]}
        row = auditctl.probe_one(spec, path_env=str(self.bin))
        self.assertEqual(row["version"], "Version: 9.9.9")

    def test_failing_probe_reports_exit_and_stderr(self):
        if not HAS_SH:
            self.skipTest("sh not installed")
        self.script("badtool", "echo 'boom' >&2; exit 3")
        spec = {"id": "badtool", "binary": "badtool", "args": ["--version"], "ecosystems": ["shared"]}
        row = auditctl.probe_one(spec, path_env=str(self.bin))
        self.assertEqual(row["probe"], "FAIL")
        self.assertEqual(row["exit_code"], 3)
        self.assertEqual(row["detail"], "boom")

    def test_timeout_is_bounded(self):
        if not HAS_SH or not pathlib.Path("/bin/sleep").exists():
            self.skipTest("sh or /bin/sleep not installed")
        self.script("slowtool", "exec /bin/sleep 5")
        spec = {"id": "slowtool", "binary": "slowtool", "args": [], "timeout": 1, "ecosystems": ["shared"]}
        row = auditctl.probe_one(spec, path_env=str(self.bin))
        self.assertEqual(row["probe"], "FAIL")
        self.assertIn("timeout after 1s", row["detail"])

    def test_missing_binary_reported_without_execution(self):
        spec = {"id": "ghost", "binary": "no-such-binary-xyz", "args": [], "ecosystems": ["shared"]}
        row = auditctl.probe_one(spec, path_env=str(self.bin))
        self.assertFalse(row["installed"])
        self.assertEqual(row["probe"], "MISSING")
        self.assertIsNone(row["exit_code"])

    def test_missing_dependencies_are_reported(self):
        if not HAS_SH:
            self.skipTest("sh not installed")
        self.script("toolx", "echo 1.0")
        spec = {"id": "toolx", "binary": "toolx", "args": [], "requires": ["depy"], "ecosystems": ["shared"]}
        row = auditctl.probe_one(spec, path_env=str(self.bin))
        self.assertEqual(row["requires_missing"], ["depy"])
        self.script("depy", "echo dep")
        row = auditctl.probe_one(spec, path_env=str(self.bin))
        self.assertEqual(row["requires_missing"], [])

    def test_probe_env_is_passed(self):
        if not HAS_SH:
            self.skipTest("sh not installed")
        self.script("envtool", "printf '%s\\n' \"$MY_PROBE_FLAG\"")
        spec = {"id": "envtool", "binary": "envtool", "args": [], "env": {"MY_PROBE_FLAG": "on"},
                "ecosystems": ["shared"]}
        row = auditctl.probe_one(spec, path_env=str(self.bin))
        self.assertEqual(row["version"], "on")

    def test_toolchain_probe_reports_all_missing_in_empty_path(self):
        report = auditctl.probe_toolchain(path_env=str(self.bin))
        self.assertGreater(report["summary"]["total"], 0)
        self.assertEqual(report["summary"]["installed"], 0)
        self.assertEqual(report["summary"]["missing"], report["summary"]["total"])

    def test_shipped_probe_config_valid_and_unique(self):
        probes = auditctl.load_probes()
        ids = [p["id"] for p in probes]
        self.assertEqual(len(ids), len(set(ids)))
        configured = set(auditctl.load_toolchain()["ecosystems"]) | {"shared"}
        for spec in probes:
            self.assertTrue(set(spec.get("ecosystems", ["shared"])) <= configured, spec["id"])

    def test_probe_config_rejects_bad_spec(self):
        base = auditctl.load_toolchain()
        bad = dict(base)
        bad["probes"] = [{"id": "bad", "args": []}]
        with mock.patch.object(auditctl, "load_toolchain", return_value=bad):
            with self.assertRaises(ValueError):
                auditctl.load_probes()
        bad2 = dict(base)
        bad2["probes"] = [{"id": "bad", "binary": "git", "ecosystems": ["martian"]}]
        with mock.patch.object(auditctl, "load_toolchain", return_value=bad2):
            with self.assertRaises(ValueError):
                auditctl.load_probes()


class AgentBindingTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)
        self.roles = auditctl.load_roles()

    def test_no_bindings_means_missing_integration(self):
        report = auditctl.detect_agent_bindings(self.roles, root=self.root)
        self.assertEqual(report["total"], len(self.roles))
        self.assertEqual(report["bound"], 0)
        self.assertTrue(all(r["declarative"] for r in report["roles"]))
        self.assertTrue(all(r["integration_status"] == "MISSING_INTEGRATION" for r in report["roles"]))

    def test_detects_config_and_file_bindings(self):
        (self.root / "opencode.json").write_text(
            json.dumps({"agent": {"poc-validator": {"mode": "subagent"}}}), encoding="utf-8")
        (self.root / ".opencode" / "agent").mkdir(parents=True)
        (self.root / ".opencode" / "agent" / "security-reporter.md").write_text("# agent\n", encoding="utf-8")
        (self.root / ".opencode" / "agents").mkdir(parents=True)
        (self.root / ".opencode" / "agents" / "duplicate-analyst.md").write_text("# agent\n", encoding="utf-8")
        report = auditctl.detect_agent_bindings(self.roles, root=self.root)
        self.assertEqual(report["bound"], 3)
        by_role = {r["role"]: r for r in report["roles"]}
        self.assertEqual(by_role["poc-validator"]["source"], "opencode.json#agent.poc-validator")
        self.assertEqual(by_role["security-reporter"]["source"], ".opencode/agent/security-reporter.md")
        self.assertEqual(by_role["duplicate-analyst"]["source"], ".opencode/agents/duplicate-analyst.md")
        self.assertEqual(by_role["master-coordinator"]["integration_status"], "MISSING_INTEGRATION")

    def test_invalid_opencode_json_is_reported_not_hidden(self):
        (self.root / "opencode.json").write_text("{not json", encoding="utf-8")
        report = auditctl.detect_agent_bindings(self.roles, root=self.root)
        self.assertIsNotNone(report["config_error"])
        self.assertEqual(report["bound"], 0)


class SelfcheckTests(unittest.TestCase):
    def test_shipped_configuration_passes(self):
        results = auditctl.selfcheck_results()
        self.assertTrue(results)
        for passed, detail in results:
            self.assertTrue(passed, detail)
        joined = " | ".join(detail for _, detail in results)
        self.assertIn(f"{len(auditctl.load_roles())} roles", joined)
        self.assertIn(f"{len(auditctl.load_workflow()['_order'])} stages", joined)

    def test_bad_stage_criteria_or_template_detected(self):
        workflow = auditctl.load_workflow()
        broken = {k: v for k, v in workflow.items() if not k.startswith("_")}
        stages = json.loads(json.dumps(workflow["stages"]))
        stages[3]["artifacts"][0]["template"] = "does-not-exist.md"
        broken["stages"] = stages
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "workflow.json"
            path.write_text(json.dumps(broken), encoding="utf-8")
            with mock.patch.object(auditctl, "WORKFLOW_PATH", path):
                results = auditctl.selfcheck_results()
        failures = [detail for passed, detail in results if not passed]
        self.assertTrue(any("does-not-exist.md" in f for f in failures), failures)

    def test_duplicate_stage_ids_detected(self):
        workflow = auditctl.load_workflow()
        broken = {k: v for k, v in workflow.items() if not k.startswith("_")}
        stages = json.loads(json.dumps(workflow["stages"]))
        stages[1]["id"] = stages[0]["id"]
        broken["stages"] = stages
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "workflow.json"
            path.write_text(json.dumps(broken), encoding="utf-8")
            with mock.patch.object(auditctl, "WORKFLOW_PATH", path):
                results = auditctl.selfcheck_results()
                ok = quiet(auditctl.selfcheck_cmd, argparse.Namespace(json=True))
        self.assertFalse(ok)
        self.assertTrue(any(not passed for passed, _ in results))

    def test_bad_probe_config_detected_by_selfcheck(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "toolchain.json"
            path.write_text(json.dumps({
                "ecosystems": {"web": {"required": ["git"], "optional": []}},
                "probes": [{"id": "bad", "args": []}],
            }), encoding="utf-8")
            with mock.patch.object(auditctl, "TOOLCHAIN_PATH", path):
                results = auditctl.selfcheck_results()
        failures = [detail for passed, detail in results if not passed]
        self.assertTrue(any("probe configuration" in f for f in failures), failures)


class Phase3CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "auditctl.py"), *args],
                              capture_output=True, text=True, timeout=180)

    def test_probe_json(self):
        result = self.run_cli("probe", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertIn("summary", data)
        self.assertEqual(data["summary"]["total"], len(auditctl.load_probes()))
        for row in data["probes"]:
            self.assertIn(row["probe"], ("PASS", "FAIL", "MISSING"))

    def test_agents_json_shape(self):
        result = self.run_cli("agents", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["total"], len(auditctl.load_roles()))
        for row in data["roles"]:
            self.assertTrue(row["declarative"])
            self.assertIn(row["integration_status"], ("BOUND", "MISSING_INTEGRATION"))

    def test_selfcheck_cli(self):
        result = self.run_cli("selfcheck")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RESULT: PASS", result.stdout)


if __name__ == "__main__":
    unittest.main()

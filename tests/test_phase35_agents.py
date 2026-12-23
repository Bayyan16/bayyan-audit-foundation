"""Phase 3.5 offline tests: executable OpenCode V2 agents, permissions, delegation and safety gates."""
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

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import auditctl


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


def agent_file(role_id):
    return ROOT / ".opencode" / "agents" / f"{role_id}.md"


def agent_meta(role_id):
    meta, error = auditctl.parse_agent_frontmatter(agent_file(role_id).read_text(encoding="utf-8"))
    if error:
        raise AssertionError(f"{role_id}: {error}")
    return meta


def has_rule(rules, action, resource, effect):
    return any(r.get("action") == action and r.get("resource") == resource and r.get("effect") == effect
               for r in rules)


class AgentConfigTests(unittest.TestCase):
    def setUp(self):
        self.roles = auditctl.load_roles()
        self.report = auditctl.detect_agent_bindings(self.roles)
        self.rows = {row["role"]: row for row in self.report["roles"]}

    def test_agent_discovery_finds_all_eight_v2_files(self):
        self.assertEqual(self.report["total"], 8)
        self.assertEqual(self.report["registered"], 8)
        self.assertEqual(self.report["bound"], 8)
        self.assertEqual(self.report["config_valid"], 8)
        self.assertIsNone(self.report["config_error"])
        for role_id in self.roles:
            row = self.rows[role_id]
            self.assertTrue(row["registered"], role_id)
            self.assertEqual(row["integration_status"], "BOUND", role_id)
            self.assertEqual(row["source"], f".opencode/agents/{role_id}.md")
            self.assertEqual(row["source_kind"], "markdown")
            self.assertTrue(row["description"] and row["description"].strip(), role_id)
            self.assertTrue(row["permissions_count"] > 0, role_id)
            self.assertEqual(row["config_issues"], [], role_id)
            self.assertTrue(row["config_valid"], role_id)

    def test_role_registration_modes_and_model_inheritance(self):
        self.assertEqual(self.report["default_agent"], "master-coordinator")
        self.assertEqual(self.rows["master-coordinator"]["mode"], "primary")
        self.assertEqual(self.rows["master-coordinator"]["expected_mode"], "primary")
        for role_id in self.roles:
            if role_id != "master-coordinator":
                self.assertEqual(self.rows[role_id]["mode"], "subagent", role_id)
            self.assertIsNone(self.rows[role_id]["model"], role_id)
            self.assertTrue(self.rows[role_id]["inherits_parent_model"], role_id)
            meta = agent_meta(role_id)
            self.assertNotIn("model", meta)

    def test_role_to_stage_mapping_uses_registered_agents(self):
        workflow = auditctl.load_workflow()
        self.assertEqual(len(workflow["stages"]), 11)
        expected_owners = {
            "environment": "master-coordinator",
            "scope": "scope-provenance-analyst",
            "baseline": "scope-provenance-analyst",
            "source": "source-code-analyst",
            "threat-model": "source-code-analyst",
            "hypothesis": "vulnerability-researcher",
            "poc": "poc-validator",
            "regression": "regression-engineer",
            "dedup": "duplicate-analyst",
            "report": "security-reporter",
            "closed": "master-coordinator",
        }
        for stage in workflow["stages"]:
            self.assertEqual(stage["role"], expected_owners[stage["id"]])
            self.assertIn(stage["role"], self.roles)
            self.assertTrue(self.rows[stage["role"]]["registered"], stage["id"])
            self.assertTrue(self.rows[stage["role"]]["config_valid"], stage["id"])

    def test_parent_to_child_delegation_permissions(self):
        coordinator_rules = agent_meta("master-coordinator")["permissions"]
        self.assertTrue(has_rule(coordinator_rules, "subagent", "*", "deny"))
        for role_id in self.roles:
            if role_id == "master-coordinator":
                continue
            self.assertTrue(has_rule(coordinator_rules, "subagent", role_id, "allow"), role_id)
            sub_rules = agent_meta(role_id)["permissions"]
            self.assertTrue(has_rule(sub_rules, "subagent", "*", "deny"), role_id)
            self.assertFalse(any(r["action"] == "subagent" and r["effect"] == "allow" for r in sub_rules), role_id)
        for unlisted in ("build", "plan", "general", "explore"):
            self.assertFalse(has_rule(coordinator_rules, "subagent", unlisted, "allow"), unlisted)

    def test_read_only_permission_boundaries(self):
        self.assertEqual(set(auditctl.READ_ONLY_AGENT_ROLES),
                         {"scope-provenance-analyst", "source-code-analyst",
                          "vulnerability-researcher", "duplicate-analyst"})
        for role_id in auditctl.READ_ONLY_AGENT_ROLES:
            rules = agent_meta(role_id)["permissions"]
            self.assertTrue(all(rule["effect"] == "deny" for rule in rules), role_id)
            for action in ("edit", "execute", "shell", "subagent", "webfetch", "websearch", "external_directory"):
                self.assertTrue(has_rule(rules, action, "*", "deny"), f"{role_id}: {action}")
            self.assertFalse(any(rule["effect"] == "allow" for rule in rules), role_id)

    def test_writing_agents_have_scoped_edits_and_no_broad_shell(self):
        coordinator = agent_meta("master-coordinator")["permissions"]
        self.assertTrue(has_rule(coordinator, "edit", "*", "deny"))
        for rule in coordinator:
            if rule["action"] == "shell" and rule["effect"] == "allow":
                self.assertIn(rule["resource"], auditctl.COORDINATOR_SHELL_ALLOWS)
                for state_changing in ("stage", "checkpoint", "finding", "freeze", "init"):
                    self.assertNotIn(f"auditctl.py {state_changing}", rule["resource"])

        reporter = agent_meta("security-reporter")["permissions"]
        self.assertTrue(has_rule(reporter, "shell", "*", "deny"))
        reporter_edits = [r["resource"] for r in reporter if r["action"] == "edit" and r["effect"] == "allow"]
        self.assertEqual(set(reporter_edits),
                         {"workspaces/*/findings/*", "workspaces/*/reports/*"})

        for role_id in ("poc-validator", "regression-engineer"):
            rules = agent_meta(role_id)["permissions"]
            self.assertTrue(has_rule(rules, "edit", "*", "deny"), role_id)
            shell_allows = [r["resource"] for r in rules if r["action"] == "shell" and r["effect"] == "allow"]
            self.assertTrue(set(shell_allows) <= set(auditctl.RUNNER_ALLOWED_SHELL_ALLOWS), role_id)
            self.assertTrue(has_rule(rules, "shell", "python3 auditctl.py sandbox run *", "allow"), role_id)
            self.assertFalse(has_rule(rules, "shell", "*", "allow"), role_id)
            edit_allows = [r["resource"] for r in rules if r["action"] == "edit" and r["effect"] == "allow"]
            self.assertTrue(edit_allows, role_id)
            self.assertTrue(all(res.startswith("workspaces/") for res in edit_allows), role_id)
            self.assertTrue(has_rule(rules, "edit", "workspaces/*/repo/*", "ask"), role_id)
        for resource in auditctl.COORDINATOR_SANDBOX_SHELL_ALLOWS:
            self.assertTrue(has_rule(coordinator, "shell", resource, "allow"), resource)
        for forbidden in ("python3 auditctl.py sandbox run *", "python3 -m unittest *",
                          "python3 auditctl.py stage complete *", "python3 auditctl.py checkpoint *"):
            self.assertFalse(has_rule(coordinator, "shell", forbidden, "allow"), forbidden)

    def test_global_permissions_preserve_and_strengthen_boundaries(self):
        self.assertEqual(auditctl._global_permission_issues(ROOT), [])
        data = auditctl.read_json(ROOT / "opencode.json")
        rules = data["permissions"]
        for action, resource in auditctl.REQUIRED_GLOBAL_ASKS:
            self.assertTrue(has_rule(rules, action, resource, "ask"), f"{action} {resource}")
        for resource in auditctl.REQUIRED_GLOBAL_SHELL_DENIES:
            self.assertTrue(has_rule(rules, "shell", resource, "deny"), resource)
        self.assertTrue(has_rule(rules, "read", "*.env*", "deny"))
        self.assertTrue(has_rule(rules, "shell", "git push *", "deny"))
        self.assertTrue(has_rule(rules, "shell", "git clean *", "deny"))
        self.assertFalse(any(r["action"] == "shell" and r["resource"] == "*" and r["effect"] == "allow" for r in rules))

    def test_invalid_role_definition_and_broad_allow_rejected(self):
        base = agent_meta("source-code-analyst")
        bad = dict(base)
        bad["mode"] = "primary"
        bad["model"] = "openkodo/some-other-model"
        bad["permissions"] = list(base["permissions"]) + [
            {"action": "edit", "resource": "*", "effect": "allow"},
            {"action": "shell", "resource": "*", "effect": "allow"},
        ]
        issues = auditctl.validate_agent_definition("source-code-analyst", bad, set(self.roles))
        joined = " | ".join(issues)
        self.assertIn("mode must be 'subagent'", joined)
        self.assertIn("model override", joined)
        self.assertIn("read-only role may contain only deny permissions", joined)
        self.assertIn("broad allow rule not permitted", joined)

    def test_agent_configuration_validation_rejects_mutated_copy(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            shutil.copy2(ROOT / "opencode.json", root / "opencode.json")
            shutil.copytree(ROOT / ".opencode" / "agents", root / ".opencode" / "agents")
            valid = auditctl.validate_agent_configuration(self.roles, root=root)
            self.assertTrue(valid["ok"], valid["issues"])

            path = root / ".opencode" / "agents" / "master-coordinator.md"
            text = path.read_text(encoding="utf-8")
            injected = text.replace(
                "\n---\n\nYou are",
                "  - action: shell\n    resource: \"python3 auditctl.py stage complete *\"\n"
                "    effect: allow\n---\n\nYou are",
                1,
            )
            path.write_text(injected, encoding="utf-8")
            invalid = auditctl.validate_agent_configuration(self.roles, root=root)
            self.assertFalse(invalid["ok"])
            self.assertTrue(any("stage complete" in issue for issue in invalid["issues"]), invalid["issues"])

    def test_runtime_evidence_distinguishes_registration_from_execution(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "evidence").mkdir()
            (root / "evidence" / "smoke.txt").write_text("synthetic session evidence\n", encoding="utf-8")
            (root / ".opencode" / "agents").mkdir(parents=True)
            for role_id in self.roles:
                shutil.copy2(agent_file(role_id), root / ".opencode" / "agents" / f"{role_id}.md")

            report = auditctl.detect_agent_bindings(self.roles, root=root)
            self.assertEqual(report["registered"], 8)
            self.assertEqual(report["runtime_tested"], 0)
            self.assertFalse(any(row["runtime_tested"] for row in report["roles"]))

            session = {
                "role": "source-code-analyst",
                "kind": "subagent",
                "parent_role": "master-coordinator",
                "parent_session_id": "ses_parent_fixture",
                "child_session_id": "ses_child_fixture",
                "result": "PASS",
                "timestamp_utc": "2026-12-22T00:00:00+00:00",
                "evidence_path": "evidence/smoke.txt",
            }
            evidence = {"version": 1, "sessions": [session]}
            (root / "evidence" / "phase35_agent_runtime.json").write_text(
                json.dumps(evidence), encoding="utf-8")
            report = auditctl.detect_agent_bindings(self.roles, root=root)
            self.assertEqual(report["runtime_tested"], 1)
            row = next(r for r in report["roles"] if r["role"] == "source-code-analyst")
            self.assertTrue(row["runtime_tested"])
            self.assertEqual(row["runtime_sessions"][0]["child_session_id"], "ses_child_fixture")

            session["result"] = "FAIL"
            (root / "evidence" / "phase35_agent_runtime.json").write_text(
                json.dumps(evidence), encoding="utf-8")
            report = auditctl.detect_agent_bindings(self.roles, root=root)
            self.assertEqual(report["runtime_tested"], 0)

            session["result"] = "PASS"
            session["evidence_path"] = "../../etc/passwd"
            (root / "evidence" / "phase35_agent_runtime.json").write_text(
                json.dumps(evidence), encoding="utf-8")
            report = auditctl.detect_agent_bindings(self.roles, root=root)
            self.assertEqual(report["runtime_tested"], 0)
            self.assertIn("escapes project root", report["runtime_evidence"]["error"])

    def test_shipped_runtime_evidence_if_present_is_valid(self):
        evidence = self.report["runtime_evidence"]
        if not evidence["exists"]:
            self.skipTest("no local runtime delegation evidence recorded yet")
        self.assertIsNone(evidence["error"])
        self.assertGreaterEqual(self.report["runtime_tested"], 1)
        for row in self.report["roles"]:
            for session in row["runtime_sessions"]:
                self.assertEqual(session["result"], "PASS")
                self.assertTrue((ROOT / session["evidence_path"]).is_file())
                if session["kind"] == "subagent":
                    self.assertNotEqual(session["parent_session_id"], session["child_session_id"])


class WorkflowSafetyTests(unittest.TestCase):
    slug = "synthetic-target"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = pathlib.Path(self._tmp.name)
        workspaces = base / "workspaces"
        workspaces.mkdir()
        original = auditctl.WORKSPACES
        self.addCleanup(setattr, auditctl, "WORKSPACES", original)
        auditctl.WORKSPACES = workspaces
        quiet(auditctl.init_target, argparse.Namespace(slug=self.slug, ecosystem="rust"))
        self.folder = workspaces / self.slug
        self.workflow = auditctl.load_workflow()

    def state(self):
        return auditctl.load_state(self.folder, self.workflow)

    def journal(self):
        path = self.folder / "notes" / "orchestration.jsonl"
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def test_missing_scope_rejected_before_analysis(self):
        quiet(auditctl.start_stage, self.slug, "environment")
        quiet(auditctl.complete_stage, self.slug, "environment")
        quiet(auditctl.start_stage, self.slug, "scope")
        with self.assertRaises(ValueError) as ctx:
            quiet(auditctl.complete_stage, self.slug, "scope")
        self.assertIn("scope_gate", str(ctx.exception))
        self.assertEqual(self.state()["stages"]["scope"]["state"], "in_progress")
        with self.assertRaises(ValueError) as ctx:
            quiet(auditctl.start_stage, self.slug, "source")
        self.assertIn("scope", str(ctx.exception))
        self.assertEqual(self.state()["stages"]["source"]["state"], "pending")
        view = auditctl.workflow_view(self.folder, auditctl.read_json(self.folder / "target.json"),
                                      self.workflow, self.state())
        self.assertEqual(view["next_stage"], "scope")
        self.assertEqual(self.state()["stages"]["scope"]["state"], "in_progress")
        with self.assertRaises(ValueError):
            quiet(auditctl.start_stage, self.slug, "source")

    def test_invalid_role_rejected_by_cli_and_checkpoint(self):
        result = subprocess.run([sys.executable, str(ROOT / "auditctl.py"), "roles", "rogue-agent"],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Unknown role", result.stderr)
        with self.assertRaises(ValueError):
            quiet(auditctl.checkpoint, argparse.Namespace(
                slug=self.slug, stage="scope", note="invalid role", role="rogue-agent", status=None))
        self.assertFalse((self.folder / "notes" / "checkpoints.jsonl").exists())

    def test_checkpoint_integrity_append_only_with_valid_roles(self):
        quiet(auditctl.checkpoint, argparse.Namespace(
            slug=self.slug, stage="environment", note="first", role="master-coordinator", status="UNVERIFIED"))
        path = self.folder / "notes" / "checkpoints.jsonl"
        before = path.read_text(encoding="utf-8")
        quiet(auditctl.checkpoint, argparse.Namespace(
            slug=self.slug, stage="scope", note="second", role="scope-provenance-analyst", status="CANDIDATE"))
        after = path.read_text(encoding="utf-8")
        self.assertTrue(after.startswith(before))
        rows = [json.loads(line) for line in after.splitlines()]
        self.assertEqual([row["note"] for row in rows], ["first", "second"])
        self.assertEqual(rows[1]["role"], "scope-provenance-analyst")
        self.assertEqual(rows[1]["status"], "CANDIDATE")

    def test_resume_after_interruption(self):
        quiet(auditctl.start_stage, self.slug, "environment")
        quiet(auditctl.complete_stage, self.slug, "environment")
        quiet(auditctl.start_stage, self.slug, "scope")
        quiet(auditctl.checkpoint, argparse.Namespace(
            slug=self.slug, stage="scope", note="paused before scope gate", role="scope-provenance-analyst",
            status="UNVERIFIED"))
        reloaded = auditctl.load_state(self.folder, auditctl.load_workflow())
        data = auditctl.read_json(self.folder / "target.json")
        view = auditctl.workflow_view(self.folder, data, self.workflow, reloaded)
        self.assertEqual(view["next_stage"], "scope")
        self.assertIn("stage complete", view["next_command"])
        resume = auditctl.resume_view(self.folder, data, self.workflow, reloaded)
        self.assertEqual(resume["last_checkpoint"]["note"], "paused before scope gate")
        self.assertEqual(resume["current_stage"]["state"], "in_progress")
        self.assertEqual([e["action"] for e in self.journal() if e["stage"] == "scope"], ["start"])
        self.assertEqual(self.state()["stages"]["source"]["state"], "pending")


if __name__ == "__main__":
    unittest.main()

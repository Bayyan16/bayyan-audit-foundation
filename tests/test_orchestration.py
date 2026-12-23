"""Offline tests for the Phase 2 orchestration layer (roles, stage gates, resume)."""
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

HAS_GIT = bool(shutil.which("git"))


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


class OrchestrationBase(unittest.TestCase):
    slug = "demo-target"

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

    # helpers -----------------------------------------------------------------
    def state(self):
        return auditctl.load_state(self.folder, self.workflow)

    def authorize(self, url="https://github.com/example/repo", origin="git@github.com:example/repo.git"):
        repo = self.folder / "repo"
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=t@example.test",
                        "commit", "--allow-empty", "-qm", "baseline"], check=True)
        subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", origin], check=True)
        sha = auditctl.git(repo, "rev-parse", "HEAD")
        scope = auditctl.read_json(self.folder / "target.json")
        scope.update({
            "authorization_status": "authorized",
            "program_rules_url": "https://example.test/rules",
            "authorization_evidence": "local-reference: program-invite",
            "allowed_assets": ["example.test/repo"],
            "repository_url": url,
            "pinned_commit": sha,
            "production_probing_allowed": False,
        })
        auditctl.write_json(self.folder / "target.json", scope)
        return sha

    def resolve(self, *stages):
        for stage in stages:
            quiet(auditctl.start_stage, self.slug, stage)
            quiet(auditctl.complete_stage, self.slug, stage)

    def journal(self):
        return [json.loads(line) for line in
                (self.folder / "notes" / "orchestration.jsonl").read_text(encoding="utf-8").splitlines()]


class ConfigurationTests(OrchestrationBase):
    def test_role_registry_loads_and_validates(self):
        roles = auditctl.load_roles()
        self.assertEqual(len(roles), 8)
        self.assertIn("master-coordinator", roles)
        self.assertIn("security-reporter", roles)
        for role_id, spec in roles.items():
            self.assertTrue(spec["mission"].strip(), role_id)
            self.assertIsInstance(spec["stage_ownership"], list, role_id)

    def test_workflow_stage_order_and_roles(self):
        order = self.workflow["_order"]
        self.assertEqual(order[0], "environment")
        self.assertEqual(order[-1], "closed")
        self.assertEqual(len(order), len(set(order)))
        roles = auditctl.load_roles()
        for stage in self.workflow["stages"]:
            self.assertIn(stage["role"], roles)
            self.assertIn(stage["id"], roles[stage["role"]]["stage_ownership"])

    def test_unknown_stage_rejected(self):
        with self.assertRaises(ValueError):
            auditctl.stage_by_id(self.workflow, "flying")

    def test_report_requires_scope_gate(self):
        stage = auditctl.stage_by_id(self.workflow, "report")
        self.assertIn("scope_gate", stage["hard_checks"])


class StageTransitionTests(OrchestrationBase):
    def test_environment_stage_start_and_complete(self):
        quiet(auditctl.start_stage, self.slug, "environment")
        self.assertEqual(self.state()["stages"]["environment"]["state"], "in_progress")
        quiet(auditctl.complete_stage, self.slug, "environment")
        state = self.state()
        self.assertEqual(state["stages"]["environment"]["state"], "complete")
        self.assertEqual(len(state["history"]), 2)
        self.assertEqual(len(self.journal()), 2)
        self.assertEqual(auditctl.next_stage(state, self.workflow), "scope")

    def test_cannot_complete_without_start(self):
        with self.assertRaises(ValueError) as ctx:
            quiet(auditctl.complete_stage, self.slug, "scope")
        self.assertIn("not started", str(ctx.exception))

    def test_cannot_start_out_of_order(self):
        with self.assertRaises(ValueError) as ctx:
            quiet(auditctl.start_stage, self.slug, "poc")
        self.assertIn("environment", str(ctx.exception))

    def test_start_is_idempotent_while_in_progress(self):
        quiet(auditctl.start_stage, self.slug, "environment")
        quiet(auditctl.start_stage, self.slug, "environment")
        self.assertEqual(self.state()["stages"]["environment"]["state"], "in_progress")

    def test_complete_twice_rejected(self):
        quiet(auditctl.start_stage, self.slug, "environment")
        quiet(auditctl.complete_stage, self.slug, "environment")
        with self.assertRaises(ValueError):
            quiet(auditctl.complete_stage, self.slug, "environment")

    def test_state_survives_reload(self):
        self.resolve("environment")
        reloaded = auditctl.load_state(self.folder, auditctl.load_workflow())
        self.assertEqual(reloaded["stages"]["environment"]["state"], "complete")

    def test_invalid_state_file_rejected(self):
        state = self.state()
        state["stages"]["scope"]["state"] = "doneish"
        (self.folder / auditctl.STATE_FILE).write_text(json.dumps(state), encoding="utf-8")
        with self.assertRaises(ValueError):
            auditctl.load_state(self.folder, self.workflow)


class ScopeBlockingTests(OrchestrationBase):
    def test_unauthorized_scope_cannot_complete(self):
        self.resolve("environment")
        quiet(auditctl.start_stage, self.slug, "scope")
        self.assertTrue((self.folder / "notes" / "scope-notes.md").is_file())
        with self.assertRaises(ValueError) as ctx:
            quiet(auditctl.complete_stage, self.slug, "scope")
        self.assertIn("scope_gate", str(ctx.exception))
        self.assertEqual(self.state()["stages"]["scope"]["state"], "in_progress")

    def test_downstream_stages_blocked_before_scope(self):
        self.resolve("environment")
        for stage in ("baseline", "hypothesis", "poc", "report"):
            with self.subTest(stage=stage):
                with self.assertRaises(ValueError):
                    quiet(auditctl.start_stage, self.slug, stage)

    def test_live_probing_enabled_blocks_scope(self):
        self.authorize()
        scope = auditctl.read_json(self.folder / "target.json")
        scope["production_probing_allowed"] = True
        auditctl.write_json(self.folder / "target.json", scope)
        self.resolve("environment")
        quiet(auditctl.start_stage, self.slug, "scope")
        with self.assertRaises(ValueError) as ctx:
            quiet(auditctl.complete_stage, self.slug, "scope")
        self.assertIn("no_live_probing", str(ctx.exception))

    def test_authorized_flow_through_baseline(self):
        if not HAS_GIT:
            self.skipTest("git not installed")
        self.authorize()
        self.resolve("environment", "scope")
        quiet(auditctl.freeze, argparse.Namespace(slug=self.slug))
        self.assertTrue((self.folder / "snapshots" / "baseline.json").is_file())
        self.resolve("baseline")
        self.assertEqual(auditctl.next_stage(self.state(), self.workflow), "source")

    def test_baseline_requires_freeze(self):
        if not HAS_GIT:
            self.skipTest("git not installed")
        self.authorize()
        self.resolve("environment", "scope")
        quiet(auditctl.start_stage, self.slug, "baseline")
        with self.assertRaises(ValueError) as ctx:
            quiet(auditctl.complete_stage, self.slug, "baseline")
        self.assertIn("baseline_frozen", str(ctx.exception))


class ArtifactGateTests(OrchestrationBase):
    def test_missing_artifact_blocks_completion(self):
        if not HAS_GIT:
            self.skipTest("git not installed")
        self.authorize()
        self.resolve("environment", "scope")
        quiet(auditctl.freeze, argparse.Namespace(slug=self.slug))
        self.resolve("baseline")
        quiet(auditctl.start_stage, self.slug, "source")
        target = self.folder / "notes" / "attack-surface.md"
        target.unlink()
        with self.assertRaises(ValueError) as ctx:
            quiet(auditctl.complete_stage, self.slug, "source")
        self.assertIn("Attack-surface", str(ctx.exception))
        target.write_text("# restored evidence\n", encoding="utf-8")
        quiet(auditctl.complete_stage, self.slug, "source")
        self.assertEqual(self.state()["stages"]["source"]["state"], "complete")

    def test_scaffold_never_overwrites_existing_evidence(self):
        stage = auditctl.stage_by_id(self.workflow, "source")
        target = self.folder / "notes" / "attack-surface.md"
        target.write_text("custom analysis\n", encoding="utf-8")
        created = auditctl.scaffold_artifacts(self.folder, self.workflow, stage)
        self.assertNotIn("notes/attack-surface.md", created)
        self.assertEqual(target.read_text(encoding="utf-8"), "custom analysis\n")

    def test_template_placeholders_rendered(self):
        self.resolve("environment")
        quiet(auditctl.start_stage, self.slug, "scope")
        text = (self.folder / "notes" / "scope-notes.md").read_text(encoding="utf-8")
        self.assertIn(self.slug, text)
        self.assertNotIn("{{TARGET}}", text)


class SkipAndResumeTests(OrchestrationBase):
    def _complete_all_but(self, last="closed"):
        state = self.state()
        for stage in self.workflow["_order"]:
            if stage != last:
                state["stages"][stage]["state"] = "complete"
        auditctl.save_state(self.folder, state)

    def test_required_stage_cannot_be_skipped(self):
        with self.assertRaises(ValueError) as ctx:
            quiet(auditctl.skip_stage, self.slug, "scope", "not now")
        self.assertIn("required", str(ctx.exception))

    def test_optional_stage_skip_records_reason(self):
        self._complete_all_but("closed")
        quiet(auditctl.skip_stage, self.slug, "closed", " awaiting program response ")
        state = self.state()
        self.assertEqual(state["stages"]["closed"]["state"], "skipped")
        self.assertEqual(state["stages"]["closed"]["skip_reason"], "awaiting program response")
        self.assertIsNone(auditctl.next_stage(state, self.workflow))
        self.assertTrue(any(e["action"] == "skip" for e in self.journal()))

    def test_skip_requires_reason(self):
        self._complete_all_but("closed")
        with self.assertRaises(ValueError):
            quiet(auditctl.skip_stage, self.slug, "closed", "   ")

    def test_resume_reports_checkpoint_and_next(self):
        self.resolve("environment")
        quiet(auditctl.checkpoint, argparse.Namespace(
            slug=self.slug, stage="scope", note="rules reviewed offline", role="scope-provenance-analyst", status=None))
        view = auditctl.resume_view(self.folder, auditctl.read_json(self.folder / "target.json"),
                                    self.workflow, self.state())
        self.assertEqual(view["next_stage"], "scope")
        self.assertEqual(view["last_checkpoint"]["note"], "rules reviewed offline")
        self.assertFalse(view["frozen"])
        self.assertIn(view["gate"], ("PASS", "BLOCKED"))

    def test_checkpoints_are_append_only(self):
        for index in range(3):
            quiet(auditctl.checkpoint, argparse.Namespace(
                slug=self.slug, stage="environment", note=f"note-{index}", role=None, status="UNVERIFIED"))
        lines = (self.folder / "notes" / "checkpoints.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual([json.loads(line)["note"] for line in lines],
                         ["note-0", "note-1", "note-2"])
        self.assertEqual(json.loads(lines[-1])["status"], "UNVERIFIED")

    def test_checkpoint_rejects_unknown_stage(self):
        with self.assertRaises(ValueError):
            quiet(auditctl.checkpoint, argparse.Namespace(
                slug=self.slug, stage="vibes", note="x", role=None, status=None))


class ViewTests(OrchestrationBase):
    def test_workflow_view_reports_blockers(self):
        self.resolve("environment")
        quiet(auditctl.start_stage, self.slug, "scope")
        view = auditctl.workflow_view(self.folder, auditctl.read_json(self.folder / "target.json"),
                                      self.workflow, self.state())
        self.assertEqual(view["next_stage"], "scope")
        scope_row = next(row for row in view["stages"] if row["id"] == "scope")
        gate_check = next(c for c in scope_row["hard_checks"] if c["check"] == "scope_gate")
        self.assertFalse(gate_check["ok"])
        self.assertEqual(view["stage_count"], len(self.workflow["_order"]))

    def test_next_command_matches_stage_state(self):
        self.resolve("environment")
        quiet(auditctl.start_stage, self.slug, "scope")
        view = auditctl.workflow_view(self.folder, auditctl.read_json(self.folder / "target.json"),
                                      self.workflow, self.state())
        self.assertIn("stage complete", view["next_command"])
        self.assertIn("scope", view["next_command"])

    def test_scope_gate_detail_reports_counts(self):
        self.resolve("environment")
        quiet(auditctl.start_stage, self.slug, "scope")
        data = auditctl.read_json(self.folder / "target.json")
        ok, detail = auditctl.hard_check_status("scope_gate", self.folder, data)
        self.assertFalse(ok)
        self.assertIn("checks pass", detail)

    def test_readiness_matrix_shape(self):
        matrix = auditctl.readiness_matrix()
        self.assertIn("python", matrix["environment"])
        for eco in ("web", "evm", "solana", "rust"):
            self.assertIn(eco, matrix["ecosystems"])
            self.assertIn(matrix["ecosystems"][eco]["verdict"], ("READY", "DEGRADED", "BLOCKED"))
        self.assertIn("Presence-only", matrix["note"])


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "auditctl.py"), *args],
                              capture_output=True, text=True, timeout=120)

    def test_roles_cli_lists_registry(self):
        result = self.run_cli("roles")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("master-coordinator", result.stdout)

    def test_roles_cli_detail(self):
        result = self.run_cli("roles", "poc-validator")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Local PoC Validator", result.stdout)

    def test_readiness_cli(self):
        result = self.run_cli("readiness")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("READINESS", result.stdout)

    def test_workflow_missing_target_exits_nonzero(self):
        result = self.run_cli("workflow", "no-such-target")
        self.assertEqual(result.returncode, 2)
        self.assertIn("ERROR", result.stderr)

    def test_invalid_stage_name_rejected_by_cli(self):
        result = self.run_cli("stage", "start", "demo-target", "not-a-stage")
        self.assertEqual(result.returncode, 2)


class RecoveryAndEvidenceTests(OrchestrationBase):
    def test_failed_completion_leaves_stage_recoverable(self):
        if not HAS_GIT:
            self.skipTest("git not installed")
        self.resolve("environment")
        quiet(auditctl.start_stage, self.slug, "scope")
        with self.assertRaises(ValueError):
            quiet(auditctl.complete_stage, self.slug, "scope")
        self.assertEqual(self.state()["stages"]["scope"]["state"], "in_progress")
        self.assertEqual([e["action"] for e in self.journal() if e["stage"] == "scope"], ["start"])
        self.authorize()
        quiet(auditctl.complete_stage, self.slug, "scope")
        self.assertEqual(self.state()["stages"]["scope"]["state"], "complete")
        self.assertEqual([e["action"] for e in self.journal() if e["stage"] == "scope"], ["start", "complete"])

    def test_failed_completion_preserves_existing_evidence(self):
        if not HAS_GIT:
            self.skipTest("git not installed")
        self.resolve("environment")
        notes = self.folder / "notes" / "scope-notes.md"
        notes.write_text("custom human notes\n", encoding="utf-8")
        quiet(auditctl.checkpoint, argparse.Namespace(
            slug=self.slug, stage="scope", note="pre-flight", role=None, status=None))
        cp_before = (self.folder / "notes" / "checkpoints.jsonl").read_text(encoding="utf-8")
        journal_before = (self.folder / "notes" / "orchestration.jsonl").read_text(encoding="utf-8")
        quiet(auditctl.start_stage, self.slug, "scope")
        self.assertEqual(notes.read_text(encoding="utf-8"), "custom human notes\n")
        self.assertTrue((self.folder / "notes" / "orchestration.jsonl").read_text(encoding="utf-8")
                        .startswith(journal_before))
        with self.assertRaises(ValueError):
            quiet(auditctl.complete_stage, self.slug, "scope")
        self.assertEqual((self.folder / "notes" / "checkpoints.jsonl").read_text(encoding="utf-8"), cp_before)
        self.assertEqual(notes.read_text(encoding="utf-8"), "custom human notes\n")
        post = (self.folder / "notes" / "orchestration.jsonl").read_text(encoding="utf-8")
        self.assertTrue(post.startswith(journal_before))
        self.assertEqual([json.loads(line)["action"] for line in post.splitlines()
                          if json.loads(line)["stage"] == "scope"], ["start"])

    def test_interrupted_stage_resumes_with_complete_hint(self):
        self.resolve("environment")
        quiet(auditctl.start_stage, self.slug, "scope")
        reloaded = auditctl.load_state(self.folder, auditctl.load_workflow())
        view = auditctl.workflow_view(self.folder, auditctl.read_json(self.folder / "target.json"),
                                      self.workflow, reloaded)
        self.assertEqual(view["next_stage"], "scope")
        self.assertIn("stage complete", view["next_command"])


if __name__ == "__main__":
    unittest.main()

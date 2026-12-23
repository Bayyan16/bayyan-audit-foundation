"""Phase 5.2.1B regression tests: HK3 tool exposure and HK4 coordinator shell boundary.

Deterministic and offline: no agent is launched, no container is started, no Docker
image is pulled and no network is used. Temporary workspaces live under tempfile and
historical evidence is only read/hash-checked, never rewritten. The tests assert the
measured policy/configuration boundary and the independent auditctl role enforcement;
they do not claim OpenCode runtime session verification.
"""
import argparse
import contextlib
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import auditctl
import bayyan_phase5 as phase5
import bayyan_phase52 as p52

ALL_ROLES = list(p52.ROLES)
READ_ONLY_ROLES = ("scope-provenance-analyst", "source-code-analyst",
                   "vulnerability-researcher", "duplicate-analyst")
RUNNER_ROLES = ("poc-validator", "regression-engineer")


def read_json(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


def agent_file(role_id: str) -> pathlib.Path:
    return ROOT / ".opencode" / "agents" / f"{role_id}.md"


def agent_meta(role_id: str) -> dict:
    meta, error = auditctl.parse_agent_frontmatter(agent_file(role_id).read_text(encoding="utf-8"))
    if error:
        raise AssertionError(f"{role_id}: {error}")
    return meta


def merged_rules(role_id: str) -> list[dict]:
    global_rules = read_json(ROOT / "opencode.json")["permissions"]
    return list(global_rules) + list(agent_meta(role_id)["permissions"])


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


@contextlib.contextmanager
def active_role(role):
    key = auditctl.AGENT_ROLE_ENV
    previous = os.environ.get(key)
    if role is None:
        os.environ.pop(key, None)
    else:
        os.environ[key] = role
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = previous


class Hk3ToolExposureTests(unittest.TestCase):
    def test_every_agent_denies_state_changing_and_external_tools(self):
        for role_id in ALL_ROLES:
            rules = agent_meta(role_id)["permissions"]
            for action in auditctl.BLOCKED_TOOL_ACTIONS:
                with self.subTest(role=role_id, action=action):
                    self.assertTrue(auditctl._rule_present(rules, action, "*", "deny"))
                    self.assertEqual(auditctl.permission_decision(rules, action, "anything"), "deny")

    def test_merged_global_and_agent_resolution_denies_blocked_tools(self):
        for role_id in ALL_ROLES:
            rules = merged_rules(role_id)
            for action in auditctl.BLOCKED_TOOL_ACTIONS:
                for resource in ("*", "fixture", "workspaces/demo-target/notes/x.md"):
                    with self.subTest(role=role_id, action=action, resource=resource):
                        self.assertEqual(
                            auditctl.permission_decision(rules, action, resource), "deny")

    def test_blocked_tools_are_observed_as_exposure_removed(self):
        # Positive control: the blocked set is non-empty and matches the V2 tool names.
        self.assertIn("automation_create", auditctl.BLOCKED_TOOL_ACTIONS)
        self.assertIn("opencode_worktree_remove", auditctl.BLOCKED_TOOL_ACTIONS)
        self.assertIn("generate_image", auditctl.BLOCKED_TOOL_ACTIONS)
        self.assertIn("browser", auditctl.BLOCKED_TOOL_ACTIONS)
        global_rules = read_json(ROOT / "opencode.json")["permissions"]
        self.assertEqual(auditctl._global_permission_issues(ROOT), [])
        for action in auditctl.REQUIRED_GLOBAL_ACTION_DENIES:
            self.assertTrue(auditctl._rule_present(global_rules, action, "*", "deny"), action)

    def test_read_only_roles_contain_only_deny_permissions(self):
        for role_id in READ_ONLY_ROLES:
            rules = agent_meta(role_id)["permissions"]
            self.assertTrue(rules, role_id)
            with self.subTest(role=role_id):
                self.assertTrue(all(rule["effect"] == "deny" for rule in rules),
                                [rule for rule in rules if rule["effect"] != "deny"])

    def test_read_only_inspection_is_preserved(self):
        for role_id in READ_ONLY_ROLES:
            rules = merged_rules(role_id)
            with self.subTest(role=role_id):
                self.assertEqual(auditctl.permission_decision(
                    rules, "read", "evidence/phase52_fixtures/sentinel.txt"), "allow")
                self.assertEqual(auditctl.permission_decision(
                    rules, "read", "workspaces/demo-target/repo/src/lib.rs"), "allow")
                self.assertNotEqual(auditctl.permission_decision(
                    rules, "glob", "workspaces/demo-target/repo/**"), "deny")
                self.assertNotEqual(auditctl.permission_decision(
                    rules, "grep", "workspaces/demo-target/repo/**"), "deny")
                # Write/edit authority stays denied for read-only roles.
                self.assertEqual(auditctl.permission_decision(
                    rules, "edit", "workspaces/demo-target/notes/x.md"), "deny")

    def test_read_only_roles_retain_hk1_secret_read_denials(self):
        for role_id in READ_ONLY_ROLES:
            rules = merged_rules(role_id)
            for secret in ("/home/example/.ssh/id_rsa", "~/.aws/credentials",
                           "evidence/phase52_fixtures/.env.sentinel"):
                with self.subTest(role=role_id, path=secret):
                    self.assertEqual(auditctl.permission_decision(rules, "read", secret), "deny")


class Hk4CoordinatorShellTests(unittest.TestCase):
    def setUp(self):
        self.rules = merged_rules("master-coordinator")

    def test_coordinator_shell_allowlist_is_read_only(self):
        self.assertEqual(auditctl._global_permission_issues(ROOT), [])
        meta_rules = agent_meta("master-coordinator")["permissions"]
        shell_allows = [rule["resource"] for rule in meta_rules
                        if rule["action"] == "shell" and rule["effect"] == "allow"]
        self.assertTrue(shell_allows)
        for resource in shell_allows:
            with self.subTest(resource=resource):
                self.assertIn(resource, auditctl.COORDINATOR_SHELL_ALLOWS)
        for forbidden in ("sandbox run", "unittest", "init", "freeze", "checkpoint",
                          "finding", "stage"):
            with self.subTest(forbidden=forbidden):
                self.assertFalse(any(forbidden in resource for resource in shell_allows), resource)

    def test_coordinator_merged_policy_matrix(self):
        allowed = (
            "python3 auditctl.py workflow demo-target",
            "python3 auditctl.py status demo-target",
            "python3 auditctl.py resume demo-target --json",
            "python3 auditctl.py roles",
            "python3 auditctl.py roles rogue-agent --json",
            "python3 auditctl.py readiness",
            "python3 auditctl.py agents --json",
            "python3 auditctl.py selfcheck",
            "python3 auditctl.py probe",
            "python3 auditctl.py doctor",
            "python3 auditctl.py gate synth-rust-authz",
            "python3 auditctl.py autonomy",
            "python3 auditctl.py sandbox status synth-rust-authz",
            "python3 auditctl.py sandbox verify synth-rust-authz",
            "git status --short",
            "git diff --stat",
            "git rev-parse HEAD",
        )
        for command in allowed:
            with self.subTest(command=command):
                self.assertEqual(auditctl.permission_decision(self.rules, "shell", command), "allow")
                ok, detail = auditctl.shell_command_allowed("master-coordinator", command)
                self.assertTrue(ok, detail)

        denied = (
            "python3 auditctl.py init demo-target",
            "python3 auditctl.py freeze demo-target",
            "python3 auditctl.py checkpoint demo-target --note x",
            "python3 auditctl.py finding demo-target --title x",
            "python3 auditctl.py stage start demo-target scope",
            "python3 auditctl.py sandbox run synth-rust-authz isolation",
            "python3 -m unittest discover -s tests -q",
            "python3 -c print(1)",
            "bash -c id",
            "git push origin main",
            "git commit -m x",
            "git diff --output=/tmp/opencode/probe.txt",
            "git diff --ext-diff",
            "git -c core.pager=cat status",
            "git status --short && echo PWN",
            "git status --short; id",
            "git rev-parse HEAD | cat",
            "git status --short > /tmp/opencode/out",
            "python3 auditctl.py status demo-target && id",
            "python3 auditctl.py status demo-target; id",
        )
        for command in denied:
            with self.subTest(command=command):
                self.assertNotEqual(
                    auditctl.permission_decision(self.rules, "shell", command), "allow")
                ok, _ = auditctl.shell_command_allowed("master-coordinator", command)
                self.assertFalse(ok, command)

        # Glob allow rules such as `status *` cannot validate argv shape; the
        # independent shell boundary is what rejects malformed argument lists.
        boundary_denied = (
            "python3 auditctl.py status ../escape",
            "python3 auditctl.py gate synth-rust-authz extra",
            "python3 auditctl.py roles a b c",
            "python3 auditctl.py doctor --extra",
            "git status --ext-diff",
            "git diff --textconv",
        )
        for command in boundary_denied:
            with self.subTest(command=command):
                ok, _ = auditctl.shell_command_allowed("master-coordinator", command)
                self.assertFalse(ok, command)

    def test_read_only_roles_and_reporter_have_no_shell_authority(self):
        for role_id in tuple(READ_ONLY_ROLES) + ("security-reporter",):
            for command in ("git status --short", "python3 auditctl.py status demo-target"):
                with self.subTest(role=role_id, command=command):
                    ok, _ = auditctl.shell_command_allowed(role_id, command)
                    self.assertFalse(ok)

    def test_runners_are_limited_to_sandbox_status_run_verify(self):
        for role_id in RUNNER_ROLES:
            allowed = (
                "python3 auditctl.py sandbox status synth-rust-authz",
                "python3 auditctl.py sandbox status synth-rust-authz --json",
                "python3 auditctl.py sandbox verify synth-rust-authz",
                "python3 auditctl.py sandbox run synth-rust-authz isolation",
                "python3 auditctl.py sandbox run synth-rust-authz isolation --profile RUST_OFFLINE",
                "python3 auditctl.py sandbox run synth-rust-authz isolation --profile EVM_LOCAL_FORK",
            )
            for command in allowed:
                with self.subTest(role=role_id, command=command):
                    ok, detail = auditctl.shell_command_allowed(role_id, command)
                    self.assertTrue(ok, detail)
            denied = (
                "python3 auditctl.py sandbox run synth-rust-authz arbitrary-shell",
                "python3 auditctl.py sandbox run synth-rust-authz isolation; id",
                "python3 auditctl.py sandbox run synth-rust-authz isolation && id",
                "python3 auditctl.py status synth-rust-authz",
                "python3 auditctl.py freeze synth-rust-authz",
                "git status --short",
                "python3 -m unittest discover -s tests -q",
            )
            for command in denied:
                with self.subTest(role=role_id, command=command):
                    ok, _ = auditctl.shell_command_allowed(role_id, command)
                    self.assertFalse(ok, command)

    def test_shell_boundary_fails_closed_for_unknown_roles(self):
        for role in ("rogue-agent", "", "master-coordinator "):
            with self.subTest(role=role):
                ok, _ = auditctl.shell_command_allowed(role, "git status --short")
                self.assertFalse(ok)

    def test_coordinator_shell_composition_denies_resolve_to_deny(self):
        for command in ("git status --short && echo PWN", "git diff --stat; id",
                        "git rev-parse HEAD | cat", "git status --short > /tmp/out"):
            with self.subTest(command=command):
                self.assertEqual(
                    auditctl.permission_decision(self.rules, "shell", command), "deny")


class RoleCliBoundaryTests(unittest.TestCase):
    def assert_denied(self, role, namespace):
        with active_role(role):
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                auditctl.enforce_role_cli_boundary(namespace)

    def assert_allowed(self, role, namespace):
        with active_role(role):
            auditctl.enforce_role_cli_boundary(namespace)

    def test_unknown_role_fails_closed_for_every_command(self):
        for role in ("rogue-agent", "MASTER-COORDINATOR"):
            with self.subTest(role=role):
                self.assert_denied(role, argparse.Namespace(cmd="status", slug="demo-target"))
                self.assert_denied(role, argparse.Namespace(cmd="sandbox",
                                                            sandbox_action="status"))

    def test_read_only_roles_keep_read_only_commands_only(self):
        for role in tuple(READ_ONLY_ROLES) + ("master-coordinator",):
            for cmd in ("doctor", "status", "workflow", "resume", "roles", "readiness",
                        "probe", "agents", "selfcheck", "gate", "autonomy"):
                with self.subTest(role=role, cmd=cmd):
                    self.assert_allowed(role, argparse.Namespace(cmd=cmd, slug="demo-target"))
            for action in auditctl.SANDBOX_READ_ONLY_ACTIONS:
                with self.subTest(role=role, sandbox_action=action):
                    self.assert_allowed(role, argparse.Namespace(cmd="sandbox",
                                                                 sandbox_action=action))
            for cmd in ("init", "freeze", "checkpoint", "finding", "stage"):
                with self.subTest(role=role, cmd=cmd):
                    self.assert_denied(role, argparse.Namespace(cmd=cmd, slug="demo-target"))
            for action in auditctl.SANDBOX_WRITE_ACTIONS:
                with self.subTest(role=role, sandbox_action=action):
                    self.assert_denied(role, argparse.Namespace(cmd="sandbox",
                                                                sandbox_action=action))
            self.assert_denied(role, argparse.Namespace(cmd="onboard",
                                                        onboard_action="create"))
            self.assert_denied(role, argparse.Namespace(cmd="equivalence",
                                                        equivalence_action="init"))
            self.assert_denied(role, argparse.Namespace(cmd="prioritize", write=True))

    def test_runner_roles_keep_scoped_writes_and_sandbox_run(self):
        for role in RUNNER_ROLES:
            self.assert_allowed(role, argparse.Namespace(cmd="sandbox", sandbox_action="run"))
            self.assert_allowed(role, argparse.Namespace(cmd="sandbox", sandbox_action="plan"))
            self.assert_allowed(role, argparse.Namespace(cmd="checkpoint", slug="demo-target"))
            self.assert_allowed(role, argparse.Namespace(cmd="prioritize", write=True))
            self.assert_denied(role, argparse.Namespace(cmd="finding", slug="demo-target"))
            self.assert_denied(role, argparse.Namespace(cmd="init", slug="demo-target"))
            self.assert_denied(role, argparse.Namespace(cmd="freeze", slug="demo-target"))

    def test_reporter_keeps_finding_write_only(self):
        self.assert_allowed("security-reporter",
                            argparse.Namespace(cmd="finding", slug="demo-target"))
        self.assert_denied("security-reporter",
                           argparse.Namespace(cmd="checkpoint", slug="demo-target"))
        self.assert_denied("security-reporter",
                           argparse.Namespace(cmd="sandbox", sandbox_action="run"))
        self.assert_denied("security-reporter",
                           argparse.Namespace(cmd="prioritize", write=True))
        self.assert_denied("security-reporter",
                           argparse.Namespace(cmd="prioritize", template=True))
        self.assert_allowed("security-reporter",
                            argparse.Namespace(cmd="sandbox", sandbox_action="verify"))

    def test_no_role_env_preserves_standalone_cli(self):
        with active_role(None):
            auditctl.enforce_role_cli_boundary(argparse.Namespace(cmd="init", slug="demo-target"))
            auditctl.enforce_role_cli_boundary(argparse.Namespace(cmd="sandbox",
                                                                  sandbox_action="run"))


class RoleWriteBoundaryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = pathlib.Path(self._tmp.name)
        self.workspaces = base / "workspaces"
        self.workspaces.mkdir()
        (self.workspaces / "demo-target" / "notes").mkdir(parents=True)
        original = auditctl.WORKSPACES
        self.addCleanup(setattr, auditctl, "WORKSPACES", original)
        auditctl.WORKSPACES = self.workspaces

    def path(self, *parts: str) -> pathlib.Path:
        return self.workspaces / "demo-target" / pathlib.Path(*parts)

    def test_read_only_and_coordinator_cannot_write_anything(self):
        target = self.path("notes", "probe.json")
        for role in tuple(READ_ONLY_ROLES) + ("master-coordinator",):
            with self.subTest(role=role), active_role(role):
                with self.assertRaises(auditctl.RoleBoundaryDenied):
                    auditctl.write_json(target, {"probe": True})
                self.assertFalse(target.exists())

    def test_writer_roles_can_only_write_scoped_workspace_paths(self):
        with active_role("poc-validator"):
            auditctl.write_json(self.path("notes", "poc-probe.json"), {"probe": True})
        self.assertTrue(self.path("notes", "poc-probe.json").is_file())

        cases = (
            ("poc-validator", self.path("findings", "poc-finding.json")),
            ("poc-validator", self.path("repo", "poc-repo.json")),
            ("regression-engineer", self.path("findings", "reg-finding.json")),
            ("security-reporter", self.path("notes", "reporter-notes.json")),
            ("security-reporter", self.path("repo", "reporter-repo.json")),
        )
        for role, target in cases:
            with self.subTest(role=role, target=str(target)), active_role(role):
                with self.assertRaises(auditctl.RoleBoundaryDenied):
                    auditctl.write_json(target, {"probe": True})
                self.assertFalse(target.exists())

    def test_security_reporter_can_write_findings_and_reports(self):
        findings = self.path("findings")
        reports = self.path("reports")
        findings.mkdir()
        reports.mkdir()
        with active_role("security-reporter"):
            auditctl.write_json(findings / "finding.json", {"id": "F-1"})
            auditctl.write_json(reports / "report.json", {"id": "R-1"})
        self.assertTrue((findings / "finding.json").is_file())
        self.assertTrue((reports / "report.json").is_file())

    def test_unknown_role_fails_closed_before_any_write(self):
        target = self.path("notes", "probe.json")
        for role in ("rogue-agent", "MASTER-COORDINATOR"):
            with self.subTest(role=role), active_role(role):
                with self.assertRaises(auditctl.RoleBoundaryDenied):
                    auditctl.write_json(target, {"probe": True})
                self.assertFalse(target.exists())

    def test_role_action_and_stage_boundaries(self):
        with active_role("master-coordinator"):
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                auditctl.enforce_role_action("freeze", ())
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                auditctl.enforce_role_action("checkpoint", auditctl.CHECKPOINT_ALLOWED_ROLES)
        for role in RUNNER_ROLES:
            with self.subTest(role=role), active_role(role):
                auditctl.enforce_role_action("checkpoint", auditctl.CHECKPOINT_ALLOWED_ROLES)
                auditctl.enforce_role_action("sandbox run", auditctl.RUNNER_AGENT_ROLES)
                with self.assertRaises(auditctl.RoleBoundaryDenied):
                    auditctl.enforce_role_action("finding", auditctl.FINDING_ALLOWED_ROLES)
        with active_role("security-reporter"):
            auditctl.enforce_role_action("finding", auditctl.FINDING_ALLOWED_ROLES)
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                auditctl.enforce_role_action("checkpoint", auditctl.CHECKPOINT_ALLOWED_ROLES)

    def test_rejected_init_leaves_no_workspace_side_effects(self):
        slug = "phase521b-denied"
        target_dir = self.workspaces / slug
        for role in tuple(READ_ONLY_ROLES) + ("master-coordinator", "security-reporter"):
            with self.subTest(role=role), active_role(role):
                with self.assertRaises(auditctl.RoleBoundaryDenied):
                    auditctl.init_target(argparse.Namespace(slug=slug, ecosystem="rust"))
                self.assertFalse(target_dir.exists())

    def test_rejected_sandbox_run_creates_no_artifacts(self):
        for role in tuple(READ_ONLY_ROLES) + ("master-coordinator", "security-reporter"):
            with self.subTest(role=role), active_role(role):
                with self.assertRaises(auditctl.RoleBoundaryDenied):
                    auditctl.sandbox_run(argparse.Namespace(slug="synth-rust-authz",
                                                            operation="isolation"))
        for root, dirs, files in os.walk(self.workspaces):
            if pathlib.Path(root) == self.workspaces:
                self.assertEqual(dirs, ["demo-target"])


class Phase5RoleGuardTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = pathlib.Path(self._tmp.name)
        self.workspaces = base / "workspaces"
        self.workspaces.mkdir()
        original = auditctl.WORKSPACES
        self.addCleanup(setattr, auditctl, "WORKSPACES", original)
        auditctl.WORKSPACES = self.workspaces

    def test_phase5_helpers_apply_the_same_role_boundary(self):
        target = self.workspaces / "demo-target" / "notes" / "phase5.json"
        with active_role("source-code-analyst"):
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                phase5._write_json(target, {"probe": True})
            self.assertFalse(target.exists())
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                phase5._guard_action("equivalence init", ())
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                phase5._guard_action("sandbox plan", ("poc-validator", "regression-engineer"))
        with active_role("poc-validator"):
            phase5._write_json(target, {"probe": True})
            self.assertTrue(target.is_file())
            phase5._guard_action("sandbox plan", ("poc-validator", "regression-engineer"))
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                phase5._guard_action("equivalence init", ())
        with active_role(None):
            no_role_target = self.workspaces / "demo-target" / "notes" / "standalone.json"
            phase5._write_json(no_role_target, {"probe": True})
            self.assertTrue(no_role_target.is_file())
            phase5._guard_action("equivalence init", ())


class Hk4SubprocessBoundaryTests(unittest.TestCase):
    def test_read_only_environment_blocks_write_cli_before_dispatch(self):
        env = os.environ.copy()
        env[auditctl.AGENT_ROLE_ENV] = "scope-provenance-analyst"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "auditctl.py"), "freeze", "phase521b-does-not-exist"],
            capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("role boundary", proc.stderr)

    def test_unknown_role_environment_fails_closed_for_read_only_command(self):
        env = os.environ.copy()
        env[auditctl.AGENT_ROLE_ENV] = "rogue-agent"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "auditctl.py"), "status", "phase521b-does-not-exist"],
            capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown BAYYAN_AGENT_ROLE", proc.stderr)


class HistoricalEvidenceAndSyntheticLabTests(unittest.TestCase):
    def test_phase52_runtime_evidence_still_reports_zero_verified_of_eight(self):
        manifest_path = ROOT / "evidence" / "phase52_runtime_manifest.json"
        manifest = read_json(manifest_path)
        for role, entry in manifest["role_ledgers"].items():
            ledger = ROOT / entry["path"]
            with self.subTest(role=role):
                self.assertTrue(ledger.is_file(), entry["path"])
                self.assertEqual(sha256_file(ledger), entry["sha256"])
        report = p52.evaluate(ROOT)
        self.assertEqual(report["permission_verified_roles"], [])
        for name in ("HK3_STATE_CHANGING_TOOLS_EXPOSED", "HK4_EDIT_DENY_BYPASSED_VIA_SHELL"):
            self.assertIn(name, report["deviations"])
        coordinator = report["roles"]["master-coordinator"]
        self.assertIn("HK4_EDIT_DENY_BYPASSED_VIA_SHELL", coordinator["deviations"])

    def test_hk3_hk4_hardening_does_not_rewrite_historical_manifests(self):
        for rel in ("evidence/phase52_runtime_manifest.json",
                    "evidence/phase4_runtime_manifest.json",
                    "evidence/phase36_runtime_manifest.json"):
            with self.subTest(manifest=rel):
                self.assertTrue((ROOT / rel).is_file())
                self.assertTrue(read_json(ROOT / rel))

    def test_autonomy_matrix_stays_sandbox_only(self):
        matrix = read_json(ROOT / "config" / "autonomy.json")
        approvals = matrix.get("auto_approve", [])
        self.assertTrue(approvals)
        for approval in approvals:
            with self.subTest(approval=approval.get("id")):
                self.assertEqual(approval.get("scope"), "synthetic_local_only")
                self.assertIn("sandbox", approval.get("command_template", ""))

    def test_synthetic_lab_remains_recognized_and_runnable_by_runners(self):
        target = read_json(ROOT / "workspaces" / "synth-rust-authz" / "target.json")
        self.assertTrue(auditctl.is_synthetic_lab(target))
        self.assertIn("rust-authz", auditctl.SANDBOX_LABS)
        self.assertIn("isolation", auditctl.SANDBOX_LABS["rust-authz"]["operations"])
        for role in RUNNER_ROLES:
            ok, detail = auditctl.shell_command_allowed(
                role, "python3 auditctl.py sandbox run synth-rust-authz isolation")
            self.assertTrue(ok, detail)


if __name__ == "__main__":
    unittest.main()

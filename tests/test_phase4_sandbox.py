"""Phase 4 tests: synthetic-lab gate separation, restricted runner, evidence integrity."""
import argparse
import contextlib
import io
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
import auditctl


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


def docker_available():
    return bool(shutil.which("docker"))


class GateSeparationTests(unittest.TestCase):
    def setUp(self):
        self.real = ROOT / "workspaces" / "synth-rust-authz"

    def test_synthetic_gate_passes_only_for_local_fixture(self):
        data = auditctl.read_json(self.real / "target.json")
        self.assertTrue(auditctl.is_synthetic_lab(data))
        self.assertTrue(all(ok for ok, _ in auditctl.gate_conditions(self.real, data)))

    def test_synthetic_gate_rejects_remote_repository(self):
        data = auditctl.read_json(self.real / "target.json")
        data["repository_url"] = "https://example.invalid/repo.git"
        rows = auditctl.gate_conditions(self.real, data)
        self.assertFalse(all(ok for ok, _ in rows))
        self.assertTrue(any("file://" in msg for ok, msg in rows if not ok))

    def test_synthetic_gate_rejects_non_local_assets(self):
        data = auditctl.read_json(self.real / "target.json")
        data["allowed_assets"] = ["example.com"]
        rows = auditctl.gate_conditions(self.real, data)
        self.assertFalse(all(ok for ok, _ in rows))

    def test_real_gate_is_not_weakened_by_synthetic_status(self):
        data = auditctl.read_json(self.real / "target.json")
        data.pop("workspace_kind", None)
        rows = auditctl.gate_conditions(self.real, data)
        self.assertFalse(all(ok for ok, _ in rows))
        self.assertTrue(any("authorization status" in msg.lower() for ok, msg in rows if not ok))


class RunnerUnitTests(unittest.TestCase):
    def test_docker_command_has_required_isolation_flags(self):
        ctx = {
            "folder": pathlib.Path("/tmp/opencode/example-workspace"),
            "spec": {"lab_id": "rust-authz"},
            "source": pathlib.Path("/tmp/opencode/source"),
            "harness": pathlib.Path("/tmp/opencode/harness"),
            "patched": pathlib.Path("/tmp/opencode/patched.rs"),
        }
        op = {"name": "test-vulnerable", "patched": False}
        cmd, name = auditctl._sandbox_docker_command(ctx, op, "true", "run-1")
        joined = " ".join(cmd)
        self.assertTrue(name.startswith("bayyan-lab-"))
        self.assertIn("--pull=never", cmd)
        self.assertIn("--read-only", cmd)
        self.assertIn("--network", cmd)
        self.assertEqual(cmd[cmd.index("--network") + 1], "none")
        self.assertIn("--cap-drop", cmd)
        self.assertEqual(cmd[cmd.index("--cap-drop") + 1], "ALL")
        self.assertIn("--security-opt", cmd)
        self.assertEqual(cmd[cmd.index("--security-opt") + 1], "no-new-privileges")
        self.assertIn("--user", cmd)
        self.assertEqual(cmd[cmd.index("--user") + 1], "65534:65534")
        self.assertIn("--ipc", cmd)
        self.assertEqual(cmd[cmd.index("--ipc") + 1], "none")
        self.assertIn("--memory", cmd)
        self.assertIn("--cpus", cmd)
        self.assertIn("--pids-limit", cmd)
        self.assertNotIn("--privileged", cmd)
        self.assertNotIn("docker.sock", joined)
        self.assertNotIn("/home/", joined)
        self.assertIn("exec", " ".join(cmd[cmd.index("--tmpfs") + 1:cmd.index("--tmpfs") + 2]))
        mounts = [cmd[i + 1] for i, value in enumerate(cmd) if value == "--mount"]
        self.assertTrue(mounts)
        self.assertTrue(all(m.endswith(",readonly") for m in mounts), mounts)

    def test_patched_command_adds_read_only_patch_mount(self):
        ctx = {
            "folder": pathlib.Path("/tmp/opencode/example-workspace"),
            "spec": {"lab_id": "rust-authz"},
            "source": pathlib.Path("/tmp/opencode/source"),
            "harness": pathlib.Path("/tmp/opencode/harness"),
            "patched": pathlib.Path("/tmp/opencode/patched.rs"),
        }
        op = {"name": "test-patched", "patched": True}
        cmd, _ = auditctl._sandbox_docker_command(ctx, op, "true", "run-2")
        mounts = [cmd[i + 1] for i, value in enumerate(cmd) if value == "--mount"]
        self.assertEqual(len(mounts), 3)
        self.assertTrue(any("patched-lib.rs" in m and m.endswith(",readonly") for m in mounts))

    def test_unknown_operation_is_rejected_before_execution(self):
        args = argparse.Namespace(slug="synth-rust-authz", operation="arbitrary-shell")
        with self.assertRaises(ValueError):
            quiet(auditctl.sandbox_run, args)

    def test_manifest_rejects_dependencies_and_forbidden_source(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            cargo = root / "Cargo.toml"
            cargo.write_text('[package]\nname = "authz-core"\nversion = "0.1.0"\nedition = "2021"\n'
                             'publish = false\n\n[dependencies]\nreqwest = "0.12"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                auditctl._check_cargo_manifest(cargo, "authz-core", allow_path_dep=False)
            source = root / "lib.rs"
            source.write_text("pub fn f() { let _ = std::process::Command::new(\"sh\"); }\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                auditctl._scan_rust_source(source, "repo")

    def test_fixture_walk_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
            outside = root.parent / "outside.txt"
            outside.write_text("x", encoding="utf-8")
            (root / "link.rs").symlink_to(outside)
            with self.assertRaises(ValueError):
                auditctl._walk_fixture_files(root, ("Cargo.toml",), "fixture")

    def test_agent_shell_allow_is_limited_to_sandbox_runner(self):
        meta, error = auditctl.parse_agent_frontmatter(
            (ROOT / ".opencode" / "agents" / "poc-validator.md").read_text(encoding="utf-8"))
        self.assertIsNone(error)
        roles = set(auditctl.load_roles())
        bad = dict(meta)
        bad["permissions"] = list(meta["permissions"]) + [
            {"action": "shell", "resource": "python3 auditctl.py stage complete *", "effect": "allow"}]
        issues = auditctl.validate_agent_definition("poc-validator", bad, roles)
        self.assertTrue(any("sandbox runner allowlist" in issue for issue in issues), issues)
        good = dict(meta)
        good["permissions"] = list(meta["permissions"])
        self.assertEqual(auditctl.validate_agent_definition("poc-validator", good, roles), [])

    def test_coordinator_allowlist_covers_only_readonly_sandbox_commands(self):
        for resource in auditctl.COORDINATOR_SANDBOX_SHELL_ALLOWS:
            self.assertIn(resource, auditctl.COORDINATOR_SHELL_ALLOWS)
        for resource in auditctl.SANDBOX_RUN_SHELL_ALLOWS:
            self.assertNotIn(resource, auditctl.COORDINATOR_SHELL_ALLOWS)

    def test_registered_operations_never_use_production_statuses(self):
        lab = auditctl.SANDBOX_LABS["rust-authz"]
        verdicts = set()
        for name, operation in lab["operations"].items():
            self.assertIn(operation["verdict"], verdicts | {operation["verdict"]}, name)
            verdicts.add(operation["verdict"])
            aggregate = operation.get("aggregate_verdict")
            if aggregate:
                verdicts.add(aggregate)
            self.assertNotIn(operation["verdict"], auditctl.STATUS_VOCABULARY, name)
            if aggregate:
                self.assertNotIn(aggregate, auditctl.STATUS_VOCABULARY, name)
        self.assertIn("SYNTHETIC_LOCAL_POC_REPRODUCED", verdicts)

    def test_every_operation_has_a_finite_expectation_and_timeout(self):
        lab = auditctl.SANDBOX_LABS["rust-authz"]
        for name, operation in lab["operations"].items():
            expect = operation["expect"]
            self.assertTrue(expect["exit_codes"], name)
            self.assertTrue(all(isinstance(code, int) for code in expect["exit_codes"]), name)
            self.assertLessEqual(operation["timeout"], 600, name)
            self.assertIn("must_not_contain", expect, name)
            self.assertTrue(operation.get("cargo") or operation.get("body"), name)

    def test_lab_manifest_cannot_declare_an_unregistered_operation(self):
        ctx = auditctl._sandbox_lab_context("synth-rust-authz")
        declared = set(ctx["lab"].get("operations") or [])
        registered = set(ctx["spec"]["operations"])
        self.assertTrue(declared)
        self.assertTrue(declared <= registered)
        self.assertEqual(registered, set(auditctl.SANDBOX_LABS["rust-authz"]["operations"]))


@unittest.skipUnless(docker_available(), "docker CLI is required for the Phase 4 integration test")
class SandboxIntegrationTests(unittest.TestCase):
    slug = "synth-rust-authz-test"

    def setUp(self):
        if not docker_available():
            self.skipTest("docker CLI unavailable")
        probe = subprocess.run(["docker", "image", "inspect", auditctl.SANDBOX_IMAGE],
                               capture_output=True, text=True, timeout=30, check=False)
        if probe.returncode != 0:
            self.skipTest(f"local image {auditctl.SANDBOX_IMAGE} is absent; no pull is attempted")
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.old_root = auditctl.ROOT
        self.old_workspaces = auditctl.WORKSPACES
        auditctl.ROOT = self.root
        auditctl.WORKSPACES = self.root / "workspaces"
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(setattr, auditctl, "ROOT", self.old_root)
        self.addCleanup(setattr, auditctl, "WORKSPACES", self.old_workspaces)

        real = ROOT / "workspaces" / "synth-rust-authz"
        self.ws = self.root / "workspaces" / self.slug
        for sub in ("notes", "evidence", "findings", "reports", "snapshots", "poc"):
            (self.ws / sub).mkdir(parents=True)
        shutil.copytree(real / "repo", self.ws / "repo")
        shutil.copytree(real / "poc" / "rust-authz", self.ws / "poc" / "rust-authz")
        shutil.copytree(real / "poc" / "patches", self.ws / "poc" / "patches")
        subprocess.run(["git", "-C", str(self.ws / "repo"), "remote", "set-url", "origin",
                        "file://" + str(self.ws / "repo")], check=True, capture_output=True, text=True)
        sha = subprocess.check_output(["git", "-C", str(self.ws / "repo"), "rev-parse", "HEAD"],
                                      text=True).strip()
        target = {
            "name": self.slug,
            "workspace_kind": "synthetic_local",
            "lab_id": "rust-authz",
            "program_name": "SYNTHETIC LOCAL FIXTURE - integration test",
            "program_rules_url": "local-fixture://synthetic/integration",
            "authorization_status": "synthetic_local_fixture",
            "authorization_evidence": "SYNTHETIC_LOCAL_FIXTURE: unittest temp workspace",
            "allowed_assets": ["local-fixture:rust-authz-source"],
            "excluded_assets": ["production systems"],
            "repository_url": "file://" + str(self.ws / "repo"),
            "pinned_commit": sha,
            "ecosystem": "rust",
            "production_probing_allowed": False,
            "notes": "temporary integration fixture",
        }
        (self.ws / "target.json").write_text(json.dumps(target), encoding="utf-8")
        shutil.copy2(real / "lab.json", self.ws / "lab.json")
        baseline = {
            "created_utc": auditctl.stamp(),
            "target": self.slug,
            "head_commit": sha,
            "declared_repo_url": target["repository_url"],
            "remote_origin": target["repository_url"],
            "program_rules_url": target["program_rules_url"],
            "production_deployment_match": "NOT_APPLICABLE_SYNTHETIC",
            "scope_authorization": "SYNTHETIC_LOCAL_FIXTURE_NOT_THIRD_PARTY_AUTHORIZATION",
            "workspace_kind": "synthetic_local",
            "workspace_state": "clean-at-freeze",
        }
        (self.ws / "snapshots" / "baseline.json").write_text(json.dumps(baseline), encoding="utf-8")

    def run_op(self, operation):
        args = argparse.Namespace(slug=self.slug, operation=operation)
        return quiet(auditctl.sandbox_run, args)

    def test_full_cycle_and_evidence_verification(self):
        self.assertEqual(self.run_op("isolation"), 0, "isolation markers must pass")
        self.assertEqual(self.run_op("build-vulnerable"), 0)
        self.assertEqual(self.run_op("test-vulnerable"), 0, "vulnerable baseline must reproduce the authz failure")
        self.assertEqual(self.run_op("test-controls-vulnerable"), 0)
        self.assertEqual(self.run_op("build-patched"), 0)
        self.assertEqual(self.run_op("test-patched"), 0)
        self.assertEqual(self.run_op("test-controls-patched"), 0)
        args = argparse.Namespace(slug=self.slug)
        self.assertEqual(quiet(auditctl.sandbox_verify, args), 0)

        index = self.ws / "evidence" / "sandbox" / "index.jsonl"
        records = [json.loads(line) for line in index.read_text(encoding="utf-8").splitlines() if line.strip()]
        verdicts = {(r["operation"], r["verdict"]) for r in records}
        self.assertIn(("test-vulnerable", "SYNTHETIC_LOCAL_POC_REPRODUCED"), verdicts)
        self.assertIn(("test-patched", "PATCH_VERIFIED"), verdicts)

    def test_verify_detects_changed_input_artifact(self):
        self.assertEqual(self.run_op("isolation"), 0)
        harness_test = self.ws / "poc" / "rust-authz" / "tests" / "controls.rs"
        original = harness_test.read_text(encoding="utf-8")
        harness_test.write_text(original + "\n// drift\n", encoding="utf-8")
        args = argparse.Namespace(slug=self.slug)
        self.assertEqual(quiet(auditctl.sandbox_verify, args), 2,
                         "changing a hashed input artifact must invalidate verification")

    def test_verify_detects_tampered_log(self):
        self.assertEqual(self.run_op("isolation"), 0)
        index = self.ws / "evidence" / "sandbox" / "index.jsonl"
        first = json.loads(index.read_text(encoding="utf-8").splitlines()[0])
        stdout_path = auditctl.ROOT / first["evidence"]["stdout"]
        with stdout_path.open("a", encoding="utf-8") as handle:
            handle.write("tampered\n")
        args = argparse.Namespace(slug=self.slug)
        self.assertEqual(quiet(auditctl.sandbox_verify, args), 2)


if __name__ == "__main__":
    unittest.main()

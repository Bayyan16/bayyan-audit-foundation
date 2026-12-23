"""Phase 5.3 tests: Full Auto Local Lab Mode (dedicated isolated executor).

Deterministic and offline. Sandbox *execution* is injected with a deterministic
fake runner so no container, compiler, validator, network or package manager is
used here. The real runner path is covered by the existing Phase 4/5.1 suites and
by ``test_default_runner_delegates_to_the_registered_sandbox_executor``.
"""
import argparse
import contextlib
import hashlib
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
import bayyan_phase5 as phase5
import bayyan_phase53 as phase53

HAS_GIT = bool(shutil.which("git"))
LABS = ("rust-authz", "web-authz", "evm-vault", "solana-signer")
REAL_WORKSPACE = {
    "rust-authz": "synth-rust-authz",
    "web-authz": "synth-web-authz",
    "evm-vault": "synth-evm-vault",
    "solana-signer": "synth-solana-signer",
}
SANDBOX_VERDICTS = {
    "test-vulnerable": "SYNTHETIC_LOCAL_POC_REPRODUCED",
    "test-controls-vulnerable": "NEGATIVE_CONTROLS_OK",
    "repeat-vulnerable": "SYNTHETIC_LOCAL_POC_REPRODUCED",
    "isolation": "ISOLATION_VERIFIED",
    "test-patched": "PATCH_VERIFIED",
    "test-controls-patched": "PATCH_CONTROLS_OK",
    "repeat-patched": "PATCH_VERIFIED",
}


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def read_json(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


@contextlib.contextmanager
def active_role(role):
    previous = auditctl.os.environ.get(auditctl.AGENT_ROLE_ENV)
    if role is None:
        auditctl.os.environ.pop(auditctl.AGENT_ROLE_ENV, None)
    else:
        auditctl.os.environ[auditctl.AGENT_ROLE_ENV] = role
    try:
        yield
    finally:
        if previous is None:
            auditctl.os.environ.pop(auditctl.AGENT_ROLE_ENV, None)
        else:
            auditctl.os.environ[auditctl.AGENT_ROLE_ENV] = previous


class FixtureMixin(unittest.TestCase):
    """Builds a throwaway synthetic workspace that mirrors a registered lab."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = pathlib.Path(self._tmp.name)
        self.workspaces = base / "workspaces"
        self.workspaces.mkdir()
        original = auditctl.WORKSPACES
        self.addCleanup(setattr, auditctl, "WORKSPACES", original)
        auditctl.WORKSPACES = self.workspaces

    def make_workspace(self, lab_id="rust-authz", *, operations=None,
                       authorization_status=auditctl.SYNTHETIC_AUTH_STATUS,
                       production_probing_allowed=False):
        if not HAS_GIT:
            self.skipTest("git is required to freeze a synthetic fixture")
        spec = auditctl.SANDBOX_LABS[lab_id]
        real = ROOT / "workspaces" / REAL_WORKSPACE[lab_id]
        slug = f"phase53-{lab_id}"
        folder = self.workspaces / slug
        repo = folder / "repo"
        repo.mkdir(parents=True)
        for rel in spec["repo_files"]:
            dest = repo / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(real / "repo" / rel, dest)
        harness = folder / spec["harness_dir"]
        for rel in spec["harness_files"]:
            dest = harness / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(real / spec["harness_dir"] / rel, dest)
        for rel in (spec["patched_file"], spec["patch_diff"]):
            dest = folder / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(real / rel, dest)
        self._git(repo, "init", "-q", "-b", "main", ".")
        self._git(repo, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "add", ".")
        self._git(repo, "-c", "user.name=t", "-c", "user.email=t@t.invalid",
                  "commit", "-q", "-m", "seed")
        head = self._git(repo, "rev-parse", "HEAD").strip()
        self._git(repo, "remote", "add", "origin", "file://" + str(repo.resolve()))
        for sub in ("snapshots", "poc", "notes", "evidence"):
            (folder / sub).mkdir(parents=True, exist_ok=True)
        auditctl.write_json(folder / "target.json", {
            "name": slug, "workspace_kind": "synthetic_local", "lab_id": lab_id,
            "program_name": "SYNTHETIC LOCAL FIXTURE - phase 5.3 test",
            "program_rules_url": "local-fixture://synthetic/phase53",
            "authorization_status": authorization_status,
            "authorization_evidence": "SYNTHETIC_LOCAL_FIXTURE: unit test only",
            "allowed_assets": ["local-fixture:repo"], "repository_url": repo.resolve().as_uri(),
            "pinned_commit": head, "ecosystem": spec.get("kind", "other"),
            "production_probing_allowed": production_probing_allowed})
        auditctl.write_json(folder / "snapshots" / "baseline.json", {
            "target": slug, "head_commit": head, "workspace_kind": "synthetic_local",
            "workspace_state": "clean-at-freeze"})
        auditctl.write_json(folder / "lab.json", {
            "schema": "bayyan.synthetic-lab.v1", "lab_id": lab_id,
            "kind": "synthetic_local", "title": spec["title"],
            "language": spec["language"], "image": spec["image"],
            "source_dir": spec["source_dir"], "harness_dir": spec["harness_dir"],
            "patched_file": spec["patched_file"], "patch_diff": spec["patch_diff"],
            "operations": operations if operations is not None else sorted(spec["operations"])})
        return slug, folder, spec

    def _git(self, repo: pathlib.Path, *args: str) -> str:
        result = subprocess.run(["git", "-C", str(repo), *args],
                                capture_output=True, text=True, check=True)
        return result.stdout

    def fake_runner_factory(self):
        def runner(slug, sandbox_operation):
            folder = auditctl.WORKSPACES / slug
            run_id = f"fake-{sandbox_operation}-{len(list(folder.glob('evidence/sandbox/*')))}"
            out = folder / "evidence" / "sandbox" / run_id
            out.mkdir(parents=True, exist_ok=False)
            record = {
                "schema": auditctl.SANDBOX_SCHEMA, "run_id": run_id,
                "workspace": slug, "operation": sandbox_operation,
                "status": "PASS", "verdict": SANDBOX_VERDICTS[sandbox_operation],
                "injected_runner": True,
            }
            path = out / "record.json"
            path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            return [{
                "run_id": run_id, "operation": sandbox_operation, "status": "PASS",
                "verdict": SANDBOX_VERDICTS[sandbox_operation], "exit_code": 0,
                "record": str(path), "record_sha256": sha256(path),
                "stdout_sha256": "0" * 64, "stderr_sha256": "0" * 64,
            }]
        return runner

    def run_pipeline(self, slug, operations=None):
        executor = phase53.LabExecutor(slug, sandbox_runner=self.fake_runner_factory())
        return executor, executor.execute(operations)


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

class RegistryTests(unittest.TestCase):
    def test_every_operation_is_registered_and_ordered(self):
        self.assertEqual(tuple(phase53.OPERATION_ORDER), tuple(phase53.OPERATIONS))
        self.assertEqual(len(phase53.OPERATIONS), 16)
        for op_id in phase53.OPERATION_ORDER:
            self.assertRegex(op_id, phase53.OPERATION_ID_RE)

    def test_dependencies_exist_and_run_earlier(self):
        seen = []
        for op_id in phase53.OPERATION_ORDER:
            for dep in phase53.OPERATIONS[op_id]["requires"]:
                self.assertIn(dep, phase53.OPERATIONS, op_id)
                self.assertIn(dep, seen, f"{op_id} requires {dep} after it")
            seen.append(op_id)

    def test_stage_owners_are_registered_agents(self):
        registered = set(auditctl.REGISTERED_AGENT_ROLES)
        for op_id, op in phase53.OPERATIONS.items():
            self.assertIn(op["owner"], registered, op_id)
            self.assertEqual(op["owner"], phase53.STAGE_OWNER[op_id])

    def test_workflow_stages_are_declared(self):
        declared = set(auditctl.load_workflow()["_order"])
        for op_id, op in phase53.OPERATIONS.items():
            self.assertIn(op["workflow_stage"], declared, op_id)

    def test_sandbox_operations_exist_in_the_registered_runner(self):
        registered = auditctl._registered_operation_names()
        used = {op["sandbox_operation"] for op in phase53.OPERATIONS.values()
                if op["sandbox_operation"]}
        self.assertTrue(used)
        self.assertTrue(used <= registered)
        self.assertIn("test-vulnerable", used)
        self.assertIn("repeat-patched", used)

    def test_registry_view_is_synthetic_only(self):
        view = phase53.registry_view()
        self.assertEqual(view["schema"], phase53.REGISTRY_SCHEMA)
        self.assertEqual(view["operation_count"], len(phase53.OPERATIONS))
        self.assertEqual(view["classification"], phase53.CLASSIFICATION)
        self.assertEqual(view["production_claim"], phase53.PRODUCTION_CLAIM)
        self.assertTrue(view["limits"])

    def test_module_has_no_network_or_shell_execution(self):
        source = (ROOT / "bayyan_phase53.py").read_text(encoding="utf-8")
        for token in ("import socket", "import requests", "import urllib",
                      "import subprocess", "from subprocess", "shell=True",
                      "os.system", "subprocess.run(", "subprocess.Popen("):
            self.assertNotIn(token, source, token)

    def test_constant_classification_is_honest(self):
        self.assertEqual(phase53.CLASSIFICATION, "SYNTHETIC_LOCAL_ONLY")
        self.assertEqual(phase53.PRODUCTION_CLAIM, "NONE")

    def test_rust_lab_declares_a_repo_file_patch_target(self):
        spec = auditctl.SANDBOX_LABS["rust-authz"]
        self.assertEqual(spec["patch_target"], "src/lib.rs")
        self.assertIn(spec["patch_target"], spec["repo_files"])


# ---------------------------------------------------------------------------
# Refusals and hardening of the new execution path
# ---------------------------------------------------------------------------

class RefusalTests(FixtureMixin):
    def test_real_target_workspace_is_refused(self):
        slug, _folder, _spec = self.make_workspace(
            "rust-authz", authorization_status="public_bug_bounty_program")
        with self.assertRaises(phase53.AutoLabRefused):
            phase53.LabExecutor(slug)

    def test_production_probing_flag_is_refused(self):
        slug, _folder, _spec = self.make_workspace(
            "rust-authz", production_probing_allowed=True)
        with self.assertRaises(phase53.AutoLabRefused):
            phase53.LabExecutor(slug)

    def test_forbidden_environment_is_refused_before_any_write(self):
        slug, folder, _spec = self.make_workspace("rust-authz")
        for name in ("ETH_RPC_URL", "SOLANA_URL", "PRIVATE_KEY", "GITHUB_TOKEN"):
            with self.subTest(name=name):
                with self.assertRaises(phase53.AutoLabRefused):
                    phase53.LabExecutor(slug, environ={name: "value"})
        self.assertFalse((folder / "evidence" / "auto").exists())

    def test_forbidden_environment_helper_ignores_empty_values(self):
        self.assertEqual(phase53._forbidden_env_present({}), [])
        self.assertEqual(phase53._forbidden_env_present({"ETH_RPC_URL": ""}), [])
        self.assertEqual(phase53._forbidden_env_present({"ETH_RPC_URL": "x"}),
                         ["ETH_RPC_URL"])

    def test_unknown_slug_and_unknown_operation_are_refused(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        with self.assertRaises(phase53.AutoLabRefused):
            phase53.LabExecutor("../escape")
        executor = phase53.LabExecutor(slug)
        with self.assertRaises(ValueError):
            executor.resolve_selection(["arbitrary-shell"])
        with self.assertRaises(ValueError):
            executor.resolve_selection(["source-map", ""])

    def test_write_confinement_rejects_repo_and_unrelated_notes(self):
        slug, folder, _spec = self.make_workspace("rust-authz")
        executor = phase53.LabExecutor(slug)
        with self.assertRaises(phase53.AutoLabRefused):
            executor._confined(folder / "repo" / "src" / "lib.rs")
        with self.assertRaises(phase53.AutoLabRefused):
            executor._confined(folder / "notes" / "other.json")
        with self.assertRaises(phase53.AutoLabRefused):
            executor._confined(folder / ".." / "outside.json")
        self.assertTrue(str(executor._confined(folder / "evidence" / "auto" / "x" / "y.json")))
        self.assertTrue(str(executor._confined(folder / "notes" / "checkpoints.jsonl")))
        self.assertTrue(str(executor._confined(folder / "notes" / "orchestration.jsonl")))

    def test_read_only_and_coordinator_roles_cannot_run_the_pipeline(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        for role in ("master-coordinator", "source-code-analyst", "security-reporter"):
            with self.subTest(role=role), active_role(role):
                executor = phase53.LabExecutor(slug, sandbox_runner=self.fake_runner_factory())
                with self.assertRaises(auditctl.RoleBoundaryDenied):
                    executor.execute(["source-map"])

    def test_unknown_role_fails_closed_for_the_pipeline(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        with active_role("rogue-agent"):
            executor = phase53.LabExecutor(slug, sandbox_runner=self.fake_runner_factory())
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                executor.execute(["source-map"])

    def test_runner_role_can_execute_scoped_operations(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        with active_role("poc-validator"):
            executor = phase53.LabExecutor(slug, sandbox_runner=self.fake_runner_factory())
            result = executor.execute(["source-map", "static-scan"])
        self.assertEqual(result["status"], "PASS")

    def test_narrowed_lab_json_skips_unregistered_operation(self):
        slug, _folder, spec = self.make_workspace(
            "rust-authz", operations=["source-map" and "isolation", "test-vulnerable"])
        executor = phase53.LabExecutor(slug, sandbox_runner=self.fake_runner_factory())
        applicable, reason = executor.applicable("fuzz-lite")
        self.assertFalse(applicable)
        self.assertIn("not declared in lab.json", reason)


# ---------------------------------------------------------------------------
# Selection and execution
# ---------------------------------------------------------------------------

class ExecutionTests(FixtureMixin):
    def test_selection_closes_dependencies_in_canonical_order(self):
        slug, _folder, _spec = self.make_workspace("evm-vault")
        executor = phase53.LabExecutor(slug)
        selection = executor.resolve_selection(["regression"])
        self.assertEqual(selection,
                         ["source-map", "static-scan", "poc", "patch-apply", "regression"])

    def test_selection_cap_is_enforced(self):
        slug, _folder, _spec = self.make_workspace("evm-vault")
        executor = phase53.LabExecutor(slug)
        with self.assertRaises(ValueError):
            executor.resolve_selection([f"op-{index}" for index in
                                        range(phase53.MAX_OPERATIONS + 1)])

    def test_full_pipeline_writes_a_verifiable_receipt(self):
        slug, folder, spec = self.make_workspace("rust-authz")
        before_repo = {rel: sha256(folder / "repo" / rel) for rel in spec["repo_files"]}
        executor, result = self.run_pipeline(slug)
        receipt = result["receipt"]
        self.assertEqual(receipt["status"], "PASS")
        self.assertEqual(receipt["operation_count"], len(phase53.OPERATIONS))
        self.assertEqual(receipt["classification"], phase53.CLASSIFICATION)
        self.assertEqual(receipt["production_claim"], phase53.PRODUCTION_CLAIM)
        self.assertTrue(receipt["scope"]["synthetic_local_only"])
        self.assertFalse(receipt["scope"]["network_used"])
        self.assertFalse(receipt["scope"]["mainnet_broadcast"])
        self.assertFalse(receipt["guard"]["repo_modified"])
        ids = [row["id"] for row in receipt["operations"]]
        self.assertEqual(ids, list(phase53.OPERATION_ORDER))
        for row in receipt["operations"]:
            self.assertIn(row["status"], ("PASS", "SKIP"))
            path = phase53._resolve_rel(row["evidence"])
            self.assertTrue(path.is_file(), row["id"])
            self.assertEqual(sha256(path), row["evidence_sha256"])
        after_repo = {rel: sha256(folder / "repo" / rel) for rel in spec["repo_files"]}
        self.assertEqual(before_repo, after_repo)
        self.assertEqual(phase53.verify(slug)["ok"], True)

    def test_pipeline_appends_checkpoints_and_delegation_events(self):
        slug, folder, _spec = self.make_workspace("rust-authz")
        executor, result = self.run_pipeline(slug)
        run_id = result["receipt"]["run_id"]
        checkpoints = [json.loads(line) for line in
                       (folder / "notes" / "checkpoints.jsonl").read_text(
                           encoding="utf-8").splitlines() if line.strip()]
        self.assertTrue(checkpoints)
        self.assertTrue(all(run_id in row["note"] for row in checkpoints))
        self.assertTrue(all(row["stage"] in auditctl.load_workflow()["_order"]
                            for row in checkpoints))
        events = [json.loads(line) for line in
                  (folder / "notes" / "orchestration.jsonl").read_text(
                      encoding="utf-8").splitlines() if line.strip()]
        delegated = [row for row in events if row["action"] == "auto-lab-delegate"]
        self.assertTrue(delegated)
        registered = set(auditctl.REGISTERED_AGENT_ROLES)
        self.assertTrue(all(row["role"] in registered for row in delegated))

    def test_sandbox_evidence_paths_are_receipt_hashed(self):
        slug, _folder, _spec = self.make_workspace("evm-vault")
        executor, result = self.run_pipeline(slug, ["poc"])
        row = next(r for r in result["receipt"]["operations"] if r["id"] == "poc")
        self.assertEqual(row["status"], "PASS")
        self.assertEqual(row["verdict"], "SYNTHETIC_LOCAL_POC_REPRODUCED")
        self.assertEqual(len(row["sandbox"]), 1)
        record = phase53._resolve_rel(row["sandbox"][0]["record"])
        self.assertTrue(record.is_file())
        self.assertEqual(sha256(record), row["sandbox"][0]["record_sha256"])

    def test_exploit_simulation_is_classified_as_sandbox_only(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        executor, result = self.run_pipeline(slug)
        value = read_json(executor.evidence_paths["exploit-sim"])
        self.assertEqual(value["status"], "PASS")
        self.assertEqual(value["classification"], "SANDBOXED_EXPLOITATION_SIMULATION")
        self.assertTrue(value["sandbox_reproduced"])
        self.assertFalse(value["real_target_contacted"])
        self.assertFalse(value["network_used"])
        self.assertFalse(value["mainnet_broadcast"])
        self.assertEqual(value["production_impact"], "NOT_EVALUATED")
        self.assertEqual(value["production_claim"], "NONE")

    def test_static_scan_hits_are_heuristics_not_findings(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        executor, _result = self.run_pipeline(slug, ["static-scan"])
        value = read_json(executor.evidence_paths["static-scan"])
        self.assertEqual(value["classification"], "HEURISTIC_STATIC_PATTERN_NOT_A_FINDING")
        self.assertEqual(value["production_claim"], "NONE")
        self.assertGreater(value["hit_count"], 0)
        self.assertIn("BAY-RUST-AUTHZ-002", {hit["rule_id"] for hit in value["hits"]})
        for hit in value["hits"]:
            self.assertEqual(hit["confidence"], "HEURISTIC")
            self.assertEqual(hit["status"], "CANDIDATE")

    def test_source_map_hashes_match_the_fixture(self):
        slug, folder, spec = self.make_workspace("web-authz")
        executor, _result = self.run_pipeline(slug, ["source-map"])
        value = read_json(executor.evidence_paths["source-map"])
        by_path = {row["path"]: row for row in value["files"]}
        for rel in spec["repo_files"]:
            self.assertIn(rel, by_path)
            self.assertEqual(by_path[rel]["sha256"], sha256(folder / "repo" / rel))

    def test_fuzz_corpus_is_deterministic(self):
        slug, _folder, _spec = self.make_workspace("solana-signer")
        executor, _result = self.run_pipeline(slug, ["fuzz-corpus"])
        first = read_json(executor.evidence_paths["fuzz-corpus"])
        second = phase53._fuzz_corpus(executor.ctx)
        self.assertEqual(first["cases"], second["cases"])
        self.assertFalse(first["coverage_guided"])
        self.assertEqual(first["mode"], "deterministic_property_corpus")
        self.assertTrue(first["cases"])

    def test_patch_is_computed_without_touching_the_repo(self):
        slug, folder, spec = self.make_workspace("evm-vault")
        before = sha256(folder / "repo" / spec["patch_target"])
        executor, _result = self.run_pipeline(slug, ["patch-apply"])
        value = read_json(executor.evidence_paths["patch-apply"])
        self.assertNotEqual(value["baseline_sha256"], value["patched_sha256"])
        self.assertIn("withdrawAll", value["diff"])
        self.assertIn("temporary copy", value["applied_in"])
        self.assertEqual(before, sha256(folder / "repo" / spec["patch_target"]))

    def test_plan_is_a_dry_run(self):
        slug, folder, _spec = self.make_workspace("rust-authz")
        before = sorted(str(p.relative_to(folder)) for p in folder.rglob("*"))
        view = phase53.plan_view(slug)
        after = sorted(str(p.relative_to(folder)) for p in folder.rglob("*"))
        self.assertEqual(before, after)
        self.assertTrue(view["dry_run"])
        self.assertEqual(view["operation_count"], len(phase53.OPERATIONS))
        self.assertEqual({row["id"] for row in view["operations"]},
                         set(phase53.OPERATIONS))

    def test_status_before_and_after_a_run(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        self.assertEqual(phase53.status_view(slug)["run_count"], 0)
        self.run_pipeline(slug, ["source-map"])
        view = phase53.status_view(slug)
        self.assertEqual(view["run_count"], 1)
        self.assertEqual(view["last_run"]["status"], "PASS")

    def test_run_command_requires_the_sandbox_only_flag(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = phase53.run_cmd(argparse.Namespace(slug=slug, operations=None,
                                                      sandbox_only=False))
        self.assertEqual(code, 2)
        self.assertIn("--sandbox-only", stderr.getvalue())

    def test_operations_command_lists_the_registry(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = phase53.operations_cmd(argparse.Namespace(json=False))
        self.assertEqual(code, 0)
        text = stdout.getvalue()
        for op_id in phase53.OPERATION_ORDER:
            self.assertIn(op_id, text)


# ---------------------------------------------------------------------------
# Evidence integrity
# ---------------------------------------------------------------------------

class EvidenceIntegrityTests(FixtureMixin):
    def test_verify_fails_without_evidence(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        view = phase53.verify(slug)
        self.assertFalse(view["ok"])
        self.assertEqual(view["checked"], 0)

    def test_verify_detects_tampered_evidence(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        executor, _result = self.run_pipeline(slug, ["source-map"])
        path = executor.evidence_paths["source-map"]
        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        view = phase53.verify(slug)
        self.assertFalse(view["ok"])
        self.assertTrue(any("evidence hash mismatch" in failure for failure in view["failures"]))

    def test_verify_detects_tampered_receipt(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        executor, result = self.run_pipeline(slug, ["source-map"])
        receipt_path = result["receipt_path"]
        receipt_path.write_text(receipt_path.read_text(encoding="utf-8") + "\n",
                                encoding="utf-8")
        view = phase53.verify(slug)
        self.assertFalse(view["ok"])
        self.assertTrue(any("receipt hash mismatch" in failure for failure in view["failures"]))

    def test_verify_cmd_exit_codes(self):
        slug, _folder, _spec = self.make_workspace("rust-authz")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(phase53.verify_cmd(argparse.Namespace(slug=slug)), 2)
        self.run_pipeline(slug, ["source-map"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(phase53.verify_cmd(argparse.Namespace(slug=slug)), 0)


# ---------------------------------------------------------------------------
# Runner / CLI / permission wiring
# ---------------------------------------------------------------------------

class WiringTests(unittest.TestCase):
    def test_auto_actions_are_registered_on_both_sides(self):
        self.assertEqual(set(phase53.AUTO_ACTIONS),
                         {"auto", "auto-status", "auto-plan", "auto-verify",
                          "auto-operations"})
        self.assertEqual(set(phase53.AUTO_ACTIONS),
                         set(auditctl.SANDBOX_AUTO_READ_ONLY_ACTIONS)
                         | set(auditctl.SANDBOX_AUTO_WRITE_ACTIONS))
        self.assertTrue(set(phase53.AUTO_ACTIONS) <= set(auditctl.SANDBOX_ACTION_FIELDS))

    def test_sandbox_list_handles_host_labs(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(auditctl.sandbox_list(), 0)
        text = stdout.getvalue()
        for lab_id in LABS:
            self.assertIn(lab_id, text)
        self.assertIn("host-process", text)

    def test_default_runner_delegates_to_the_registered_executor(self):
        calls = []

        def fake_execute(slug, operation):
            calls.append((slug, operation))
            return {"records": [{
                "run_id": "fake-run", "operation": operation, "status": "PASS",
                "verdict": "ISOLATION_VERIFIED", "observed": {"exit_code": 0},
                "evidence": {"record": "workspaces/x/evidence/sandbox/r/record.json",
                             "record_sha256": "b" * 64, "stdout_sha256": "c" * 64,
                             "stderr_sha256": "d" * 64},
            }]}

        original = auditctl._sandbox_execute
        try:
            auditctl._sandbox_execute = fake_execute
            rows = phase53._default_sandbox_runner("phase53-rust-authz", "isolation")
        finally:
            auditctl._sandbox_execute = original
        self.assertEqual(calls, [("phase53-rust-authz", "isolation")])
        self.assertEqual(rows[0]["record_sha256"], "b" * 64)
        self.assertEqual(rows[0]["status"], "PASS")

    def test_injected_runner_output_is_validated(self):
        with self.assertRaises(ValueError):
            phase53._normalize_sandbox_rows([])
        with self.assertRaises(ValueError):
            phase53._normalize_sandbox_rows([{"status": "PASS"}])
        with self.assertRaises(ValueError):
            phase53._normalize_sandbox_rows([{"status": "PASS", "record": "x"}])
        ok = phase53._normalize_sandbox_rows([{
            "status": "PASS", "record": "x", "record_sha256": "a" * 64}])
        self.assertEqual(len(ok), 1)

    def test_runner_shell_boundary_requires_sandbox_only(self):
        role = "poc-validator"
        ok, _detail = auditctl.shell_command_allowed(
            role, "python3 auditctl.py sandbox auto synth-rust-authz --sandbox-only")
        self.assertTrue(ok)
        ok, _detail = auditctl.shell_command_allowed(
            role, "python3 auditctl.py sandbox auto synth-rust-authz")
        self.assertFalse(ok)
        ok, _detail = auditctl.shell_command_allowed(
            role, "python3 auditctl.py sandbox auto synth-rust-authz --sandbox-only "
                  "--operations source-map,static-scan")
        self.assertTrue(ok)
        ok, _detail = auditctl.shell_command_allowed(
            role, "python3 auditctl.py sandbox auto synth-rust-authz --sandbox-only "
                  "--operations arbitrary-shell")
        self.assertFalse(ok)

    def test_coordinator_shell_boundary_stays_read_only(self):
        role = "master-coordinator"
        for command in ("python3 auditctl.py sandbox auto-operations",
                        "python3 auditctl.py sandbox auto-status synth-rust-authz",
                        "python3 auditctl.py sandbox auto-plan synth-rust-authz",
                        "python3 auditctl.py sandbox auto-verify synth-rust-authz"):
            with self.subTest(command=command):
                ok, detail = auditctl.shell_command_allowed(role, command)
                self.assertTrue(ok, detail)
        ok, _detail = auditctl.shell_command_allowed(
            role, "python3 auditctl.py sandbox auto synth-rust-authz --sandbox-only")
        self.assertFalse(ok)

    def test_role_cli_boundary_routes_auto_actions(self):
        for action in ("auto-status", "auto-plan", "auto-verify", "auto-operations"):
            with active_role("master-coordinator"):
                auditctl.enforce_role_cli_boundary(
                    argparse.Namespace(cmd="sandbox", sandbox_action=action))
        with active_role("master-coordinator"):
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                auditctl.enforce_role_cli_boundary(
                    argparse.Namespace(cmd="sandbox", sandbox_action="auto"))
        with active_role("poc-validator"):
            auditctl.enforce_role_cli_boundary(
                argparse.Namespace(cmd="sandbox", sandbox_action="auto"))

    def test_namespace_validation_rejects_missing_sandbox_only(self):
        with self.assertRaises(ValueError):
            auditctl._validate_sandbox_namespace(
                argparse.Namespace(slug="synth-rust-authz", operations=None,
                                   sandbox_only=False, json=False), "auto")
        with self.assertRaises(ValueError):
            auditctl._validate_sandbox_namespace(
                argparse.Namespace(slug="synth-rust-authz", operations="arbitrary-shell",
                                   sandbox_only=True, json=False), "auto")
        self.assertEqual(auditctl._validate_sandbox_namespace(
            argparse.Namespace(slug="synth-rust-authz", operations=None,
                               sandbox_only=True, json=False), "auto"),
            "synth-rust-authz")

    def test_autonomy_matrix_covers_the_pipeline_but_stays_synthetic(self):
        cfg = phase5.load_autonomy_config()
        by_id = {entry["id"]: entry for entry in cfg["auto_approve"]}
        for entry_id in ("auto-lab-run-registered-pipeline", "auto-lab-plan-dry-run",
                         "auto-lab-status-readonly", "auto-lab-verify-evidence",
                         "auto-lab-operations-registry"):
            with self.subTest(entry=entry_id):
                entry = by_id[entry_id]
                self.assertEqual(entry["scope"], "synthetic_local_only")
                self.assertIn("sandbox", entry["command_template"])
                self.assertIn("synthetic_lab_gate", entry["preconditions"])
                self.assertIn("baseline_frozen", entry["preconditions"])
        self.assertEqual(by_id["auto-lab-run-registered-pipeline"]["max_iterations"], 1)
        self.assertEqual(by_id["auto-lab-run-registered-pipeline"]["action"], "auto-run")
        self.assertTrue(phase5.validate_autonomy()["ok"])

    def test_agent_definitions_bind_the_new_shell_allows(self):
        for role in ("poc-validator", "regression-engineer"):
            meta, error = auditctl.parse_agent_frontmatter(
                (ROOT / ".opencode" / "agents" / f"{role}.md").read_text(encoding="utf-8"))
            self.assertIsNone(error)
            allows = {rule["resource"] for rule in meta["permissions"]
                      if rule["action"] == "shell" and rule["effect"] == "allow"}
            self.assertIn("python3 auditctl.py sandbox auto *", allows)
            self.assertTrue(allows <= set(auditctl.RUNNER_ALLOWED_SHELL_ALLOWS))
        meta, error = auditctl.parse_agent_frontmatter(
            (ROOT / ".opencode" / "agents" / "master-coordinator.md").read_text(encoding="utf-8"))
        self.assertIsNone(error)
        allows = {rule["resource"] for rule in meta["permissions"]
                  if rule["action"] == "shell" and rule["effect"] == "allow"}
        self.assertTrue(set(auditctl.AUTO_LAB_COORDINATOR_SHELL_ALLOWS) <= allows)
        self.assertTrue(allows <= set(auditctl.COORDINATOR_SHELL_ALLOWS))
        self.assertNotIn("python3 auditctl.py sandbox auto *", allows)

    def test_sandbox_execute_is_shared_by_both_entry_points(self):
        import inspect
        source = inspect.getsource(auditctl.sandbox_run)
        self.assertIn("_sandbox_execute", source)


if __name__ == "__main__":
    unittest.main()

"""Phase 5.1 tests: WEB_LOCAL, EVM_LOCAL_FORK and SOLANA_LOCAL adapters.

Deterministic and offline: no container execution, no image pull, no network,
no SBF build. They assert the *contract* of the new lanes: registered labs,
hard-coded allowlists, executor dispatch, restricted host command shape and the
refusals that keep the runner away from real targets.
"""
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import auditctl
import bayyan_phase5 as phase5

HAS_GIT = bool(__import__("shutil").which("git"))
LANES = ("web-authz", "evm-vault", "solana-signer")


class LabRegistryTests(unittest.TestCase):
    def test_lanes_registered_with_measured_executors(self):
        expected = {
            "web-authz": ("web", "container", auditctl.SANDBOX_IMAGE),
            "evm-vault": ("evm", "host", None),
            "solana-signer": ("solana", "host", None),
        }
        for lab_id, (kind, executor, image) in expected.items():
            with self.subTest(lab=lab_id):
                spec = auditctl.SANDBOX_LABS[lab_id]
                self.assertEqual(spec["kind"], kind)
                self.assertEqual(auditctl._spec_executor(spec), executor)
                self.assertEqual(spec["image"], image)
                self.assertEqual(spec["source_dir"], "repo")

    def test_every_operation_is_fully_specified(self):
        for lab_id in LANES:
            spec = auditctl.SANDBOX_LABS[lab_id]
            self.assertTrue(spec["operations"])
            for name, op in spec["operations"].items():
                with self.subTest(lab=lab_id, op=name):
                    self.assertTrue(op.get("body") or op.get("argv"),
                                    "operation needs a body or an argv list")
                    self.assertFalse(op.get("body") and op.get("argv"),
                                     "operation must not mix body and argv")
                    self.assertIsInstance(op.get("patched", False), bool)
                    self.assertGreater(int(op.get("timeout", 0)), 0)
                    self.assertTrue(op.get("verdict"))
                    if op.get("repeat", 1) > 1:
                        self.assertTrue(op.get("aggregate_verdict"))

    def test_patch_target_is_a_declared_repo_file(self):
        for lab_id in LANES:
            spec = auditctl.SANDBOX_LABS[lab_id]
            with self.subTest(lab=lab_id):
                self.assertIn(spec["patch_target"], spec["repo_files"])
                self.assertIn("patched_file", spec)
                self.assertTrue(spec["patched_file"].endswith((".fixed",)))
                self.assertTrue(spec["harness_files"])
                patched_ops = [n for n, op in spec["operations"].items() if op.get("patched")]
                self.assertTrue(patched_ops, "each lane needs a patched operation")

    def test_no_operation_can_reach_a_network_or_broadcast(self):
        banned = ("--broadcast", "--rpc-url", "anvil", "solana-test-validator",
                  "curl ", "wget ", "nc -", "ssh ", "docker pull")
        for lab_id in LANES:
            for name, op in auditctl.SANDBOX_LABS[lab_id]["operations"].items():
                payload = " ".join(op.get("argv") or []) + "\n" + (op.get("body") or "")
                for token in banned:
                    with self.subTest(lab=lab_id, op=name, token=token):
                        self.assertNotIn(token, payload)


class ExecutorDispatchTests(unittest.TestCase):
    def ctx(self, lab_id):
        spec = auditctl.SANDBOX_LABS[lab_id]
        return {"spec": spec, "folder": pathlib.Path("/nonexistent"),
                "source": pathlib.Path("/src"), "harness": pathlib.Path("/harn"),
                "patched": pathlib.Path("/patched")}

    def test_container_lane_builds_a_copy_then_runs_argv(self):
        body = auditctl._sandbox_body(self.ctx("web-authz"),
                                      {"argv": ["python3", "-m", "unittest"], "patched": False})
        self.assertIn("cp -a /input/source/. /work/app/", body)
        self.assertIn("cd /work/app", body)
        self.assertIn("exec python3 -m unittest", body)
        self.assertNotIn("mktemp", body)

    def test_container_lane_overlays_the_patched_target_when_asked(self):
        spec = auditctl.SANDBOX_LABS["web-authz"]
        body = auditctl._sandbox_body(self.ctx("web-authz"),
                                      {"argv": ["true"], "patched": True})
        self.assertIn(f"cp /input/patched-target /work/app/{spec['patch_target']}", body)

    def test_host_lane_runs_in_an_ephemeral_copy_without_login_shell(self):
        body = auditctl._sandbox_body(self.ctx("evm-vault"),
                                      {"argv": ["forge", "test", "--offline"], "patched": False})
        self.assertIn("mktemp -d", body)
        self.assertIn("trap cleanup EXIT", body)
        self.assertIn('"$INPUT_SOURCE/."', body)
        self.assertIn("forge test --offline", body)

    def test_rust_lane_is_unchanged(self):
        self.assertEqual(auditctl.SANDBOX_LABS["rust-authz"].get("harness_style"), "rust")
        op = {"cargo": ["test", "--offline"], "patched": False}
        self.assertEqual(auditctl._sandbox_body(self.ctx("rust-authz"), op),
                         auditctl._rust_sandbox_body(op))
        self.assertIn("cargo test --offline", auditctl._rust_sandbox_body(op))

    def test_host_command_is_resource_limited_and_wall_clock_bounded(self):
        ctx = self.ctx("evm-vault")
        cmd = auditctl._sandbox_host_command(ctx, {"timeout": 240}, "echo hi", "run-1")
        self.assertEqual(cmd[0], "prlimit")
        self.assertIn("--as=4294967296", cmd)
        self.assertIn("--core=0:0", cmd)
        self.assertIn("timeout", cmd)
        self.assertIn("240s", cmd)
        # Non-login shell: this host's login profile forces a non-zero exit.
        self.assertIn("bash", cmd)
        self.assertIn("-c", cmd)
        self.assertNotIn("-lc", cmd)

    def test_host_env_exposes_only_declared_inputs(self):
        env = auditctl._host_env_map(self.ctx("solana-signer"))
        self.assertEqual(env["INPUT_SOURCE"], "/src")
        self.assertEqual(env["INPUT_HARNESS"], "/harn")
        self.assertEqual(env["PATCHED_FILE"], "/patched")
        for leaked in ("AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "OPENAI_API_KEY"):
            self.assertNotIn(leaked, env)


@unittest.skipUnless(HAS_GIT, "git is required for workspace fixtures")
class LabContextRefusalTests(unittest.TestCase):
    slug = "phase51-target"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = pathlib.Path(self._tmp.name)
        (base / "workspaces").mkdir()
        original = auditctl.WORKSPACES
        self.addCleanup(setattr, auditctl, "WORKSPACES", original)
        auditctl.WORKSPACES = base / "workspaces"
        self.workspaces = auditctl.WORKSPACES

    def make_workspace(self, lab_id="web-authz", operations=None, image="__spec__",
                       authorization_status=auditctl.SYNTHETIC_AUTH_STATUS):
        self.slug = f"phase51-{lab_id}"
        self.folder = self.workspaces / self.slug
        repo = self.folder / "repo"
        repo.mkdir(parents=True)
        (repo / "seed.txt").write_text("seed\n", encoding="utf-8")
        git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True,
                                        text=True, check=True)
        git("init", "-q", "-b", "main", ".")
        git("-c", "user.name=t", "-c", "user.email=t@t.invalid", "add", "seed.txt")
        git("-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-q", "-m", "seed")
        url = "file://" + str(repo.resolve())
        git("remote", "add", "origin", url)
        head = git("rev-parse", "HEAD").stdout.strip()
        spec = auditctl.SANDBOX_LABS[lab_id]
        for sub in ("snapshots", "poc", "notes", "evidence"):
            (self.folder / sub).mkdir(parents=True, exist_ok=True)
        auditctl.write_json(self.folder / "target.json", {
            "name": self.slug, "workspace_kind": "synthetic_local", "lab_id": lab_id,
            "program_name": "SYNTHETIC LOCAL FIXTURE - phase 5.1 test",
            "program_rules_url": "local-fixture://synthetic/phase51",
            "authorization_status": authorization_status,
            "authorization_evidence": "SYNTHETIC_LOCAL_FIXTURE: unit test only",
            "allowed_assets": ["local-fixture:repo"], "repository_url": url,
            "pinned_commit": head, "ecosystem": spec["kind"],
            "production_probing_allowed": False})
        auditctl.write_json(self.folder / "snapshots" / "baseline.json", {
            "target": self.slug, "head_commit": head, "workspace_kind": "synthetic_local",
            "workspace_state": "clean-at-freeze"})
        auditctl.write_json(self.folder / "lab.json", {
            "schema": "bayyan.synthetic-lab.v1", "lab_id": lab_id,
            "kind": "synthetic_local", "title": spec["title"],
            "language": spec["language"],
            "image": spec["image"] if image == "__spec__" else image,
            "source_dir": spec["source_dir"], "harness_dir": spec["harness_dir"],
            "patched_file": spec["patched_file"], "patch_diff": spec["patch_diff"],
            "operations": operations or sorted(spec["operations"])})
        return spec

    def test_registered_workspace_context_is_built_without_execution(self):
        for lab_id in LANES:
            with self.subTest(lab=lab_id):
                spec = self.make_workspace(lab_id)
                ctx = auditctl._sandbox_lab_context(self.slug)
                self.assertEqual(ctx["spec"]["lab_id"], lab_id)
                self.assertEqual(auditctl._spec_executor(ctx["spec"]),
                                 auditctl._spec_executor(spec))

    def test_workspace_cannot_declare_an_unregistered_operation(self):
        self.make_workspace("web-authz", operations=["isolation", "exfiltrate"])
        with self.assertRaises(ValueError) as ctx:
            auditctl._sandbox_lab_context(self.slug)
        self.assertIn("subset of the registered operations", str(ctx.exception))

    def test_workspace_runtime_must_match_the_registered_lab(self):
        self.make_workspace("evm-vault", image="attacker/image:latest")
        with self.assertRaises(ValueError) as ctx:
            auditctl._sandbox_lab_context(self.slug)
        # The declared-metadata gate rejects a runtime that is not the registered one.
        self.assertIn("registered lab runtime", str(ctx.exception))

    def test_real_target_authorization_status_is_refused(self):
        self.make_workspace("web-authz", authorization_status="public_bug_bounty_program")
        with self.assertRaises(ValueError) as ctx:
            auditctl._sandbox_lab_context(self.slug)
        self.assertIn("synthetic", str(ctx.exception).lower())


class ProfileLinkTests(unittest.TestCase):
    def test_implemented_profiles_point_at_registered_labs(self):
        cfg = phase5.load_sandbox_profiles()
        for profile in cfg["profiles"]:
            with self.subTest(profile=profile["id"]):
                self.assertEqual(profile["state"], "implemented")
                spec = auditctl.SANDBOX_LABS[profile["lab_id"]]
                self.assertTrue(set(profile["operations"]) <= set(spec["operations"]))
                self.assertFalse(profile["runtime"]["mainnet_broadcast"])
                self.assertIn(profile["runtime"]["network"], ("none", "loopback_only"))

    def test_profile_lab_ids_are_distinct(self):
        cfg = phase5.load_sandbox_profiles()
        lab_ids = [profile["lab_id"] for profile in cfg["profiles"]]
        self.assertEqual(len(lab_ids), len(set(lab_ids)))


if __name__ == "__main__":
    unittest.main()

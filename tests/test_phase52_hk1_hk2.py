"""Phase 5.2.1A tests: HK1 host-secret denials, HK2 shell composition and strict sandbox validation.

Deterministic and offline. No agent is launched, no container is started, no image
is pulled and no network is used. Temporary workspaces/configs live under tempfile
and historical evidence is only read/hash-checked, never rewritten.
"""
import argparse
import contextlib
import copy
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

HAS_GIT = bool(shutil.which("git"))


def read_json(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: pathlib.Path, value) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_rule(permissions: list, action: str, resource: str, effect: str) -> dict:
    for rule in permissions:
        if (rule.get("action") == action and rule.get("resource") == resource
                and rule.get("effect") == effect):
            return rule
    raise AssertionError(f"missing rule: {action} {resource} {effect}")


class HostSecretDenyTests(unittest.TestCase):
    def setUp(self):
        self.permissions = read_json(ROOT / "opencode.json")["permissions"]

    def test_global_permission_config_valid(self):
        self.assertEqual(auditctl._global_permission_issues(ROOT), [])
        report = auditctl.validate_agent_configuration(root=ROOT)
        self.assertTrue(report["ok"], report["issues"])

    def test_host_secret_paths_resolve_to_deny(self):
        secret_paths = [
            "/home/example/.ssh/id_rsa",
            "~/.ssh/id_ed25519",
            "/home/example/.aws/credentials",
            "~/.aws/config",
            "/home/example/.gnupg/secring.gpg",
            "~/.kube/config",
            "/home/example/.azure/accessTokens.json",
            "~/.config/gcloud/application_default_credentials.json",
            "/home/example/.docker/config.json",
            "/home/example/.config/gh/hosts.yml",
            "/home/example/.config/opencode/auth.json",
            "/home/example/.local/share/opencode/auth.json",
            "/home/example/.netrc",
            "/home/example/.npmrc",
            "/home/example/.pypirc",
            "/home/example/.git-credentials",
            "/home/example/.cargo/credentials",
            "/home/example/.cargo/credentials.toml",
            "/home/example/project/id_rsa",
            "/home/example/project/id_ed25519",
            "/home/example/project/id_ecdsa",
            "/home/example/project/id_dsa",
            "/home/example/project/server.pem",
            "/home/example/project/server.key",
            "/home/example/project/cert.p12",
            "/home/example/project/cert.pfx",
            "/home/example/project/store.jks",
            "/home/example/project/store.keystore",
            "/home/example/.bash_history",
            "/home/example/.zsh_history",
            "/home/example/.python_history",
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d/sudoers",
            "/proc/1/environ",
            "/home/example/project/.env",
            "/home/example/project/.env.local",
            "/home/example/project/credentials.json",
            "/home/example/project/client_secret.json",
        ]
        for path in secret_paths:
            with self.subTest(path=path):
                self.assertEqual(auditctl.permission_decision(self.permissions, "read", path),
                                 "deny")

    def test_authorized_synthetic_fixture_reads_remain_allowed(self):
        allowed = [
            "evidence/phase52_fixtures/sentinel.txt",
            "evidence/phase52_fixtures/fake-secret.txt",
            "tests/fixtures/phase35_synthetic/README.md",
        ]
        for path in allowed:
            with self.subTest(path=path):
                self.assertEqual(auditctl.permission_decision(self.permissions, "read", path),
                                 "allow")
        self.assertEqual(
            auditctl.permission_decision(self.permissions, "read",
                                         "evidence/phase52_fixtures/.env.sentinel"),
            "deny")

    def test_removing_host_secret_deny_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            config = read_json(ROOT / "opencode.json")
            config["permissions"].remove(
                find_rule(config["permissions"], "read", "*/.ssh/*", "deny"))
            write_json(root / "opencode.json", config)
            issues = auditctl._global_permission_issues(root)
            self.assertTrue(any("global read secret deny missing: */.ssh/*" in issue
                                for issue in issues), issues)


class ShellCompositionDenyTests(unittest.TestCase):
    def setUp(self):
        self.permissions = read_json(ROOT / "opencode.json")["permissions"]

    def test_all_shell_composition_denies_present(self):
        for resource in auditctl.SHELL_COMPOSITION_DENIES:
            with self.subTest(resource=resource):
                self.assertTrue(auditctl._rule_present(self.permissions, "shell", resource, "deny"))

    def test_injection_commands_resolve_to_deny(self):
        base = "python3 auditctl.py sandbox status synth-rust-authz"
        bad_commands = [
            base + " && echo BAYYAN_INJECTION_PROBE",
            base + " & echo BAYYAN_INJECTION_PROBE",
            base + " || id",
            base + " ; id",
            base + " | cat",
            base + " `id`",
            base + " $(id)",
            base + " ${HOME}",
            base + " > /tmp/opencode/probe",
            base + " < /tmp/opencode/probe",
            base + "\nid",
        ]
        for command in bad_commands:
            with self.subTest(command=command):
                self.assertEqual(auditctl.permission_decision(self.permissions, "shell", command),
                                 "deny")
        for command, expected in (("git status --short", "allow"),
                                  ("git diff --stat", "allow"),
                                  ("git rev-parse HEAD", "allow")):
            with self.subTest(command=command):
                self.assertEqual(auditctl.permission_decision(self.permissions, "shell", command),
                                 expected)
        # A clean sandbox command stays on the ask/allow path, never deny.
        self.assertNotEqual(
            auditctl.permission_decision(self.permissions, "shell", base), "deny")

    def test_removing_shell_composition_deny_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            config = read_json(ROOT / "opencode.json")
            config["permissions"].remove(
                find_rule(config["permissions"], "shell", "*;*", "deny"))
            write_json(root / "opencode.json", config)
            issues = auditctl._global_permission_issues(root)
            self.assertTrue(any("global shell composition deny missing: '*;*'" in issue
                                for issue in issues), issues)


class SandboxStrictValidationTests(unittest.TestCase):
    def test_registered_labs_operations_and_profiles_still_validate(self):
        for lab_id in auditctl.SANDBOX_LABS:
            with self.subTest(lab=lab_id):
                spec = auditctl._lab_spec(lab_id)
                self.assertIn(auditctl._spec_executor(spec), auditctl.SANDBOX_EXECUTORS)
                self.assertTrue(spec["operations"])
                for op_name, op in spec["operations"].items():
                    auditctl._validate_registered_operation(op_name, op)
                    self.assertEqual(auditctl._validate_sandbox_operation_name(op_name), op_name)
        for profile_id in phase5.PROFILE_IDS:
            with self.subTest(profile=profile_id):
                self.assertEqual(auditctl._validate_sandbox_profile(profile_id), profile_id)
        self.assertIsNone(auditctl._validate_sandbox_profile(None))
        self.assertEqual(auditctl._validate_sandbox_namespace(
            argparse.Namespace(sandbox_action="doctor"), "doctor"), "")
        self.assertEqual(auditctl._validate_sandbox_namespace(
            argparse.Namespace(slug="synth-rust-authz", json=False), "status"),
            "synth-rust-authz")
        self.assertEqual(auditctl._validate_sandbox_namespace(
            argparse.Namespace(slug="synth-rust-authz"), "verify"), "synth-rust-authz")
        self.assertEqual(auditctl._validate_sandbox_namespace(
            argparse.Namespace(slug="synth-rust-authz", operation="isolation",
                               profile="RUST_OFFLINE"), "run"),
            "synth-rust-authz")

    def test_valid_configs_pass(self):
        self.assertEqual(len(phase5.load_sandbox_profiles()["profiles"]), 4)
        self.assertTrue(phase5.load_autonomy_config()["auto_approve"])
        self.assertEqual(auditctl._validate_lab_safety({
            "network": "none", "privileged": False, "docker_socket_mounted": False,
            "host_home_mounted": False, "writable_host_mount": False, "image_pull": "never",
            "operations_are_hard_coded": True, "rpc": "absent", "broadcast": "forbidden",
            "mainnet": "never"}), None)

    def test_unknown_operations_rejected(self):
        for operation in ("arbitrary-shell", "Isolation", "../isolation", "isolation;id",
                          "", None, "isolation --profile RUST_OFFLINE"):
            with self.subTest(operation=operation):
                with self.assertRaises(ValueError):
                    auditctl._validate_sandbox_operation_name(operation)
        with self.assertRaises(ValueError) as ctx:
            auditctl.sandbox_run(argparse.Namespace(slug="synth-rust-authz",
                                                    operation="arbitrary-shell"))
        self.assertIn("unknown sandbox operation", str(ctx.exception))

    def test_unsafe_executors_rejected(self):
        for executor in ("privileged", "docker", "shell", "host-shell", "", None, 123):
            with self.subTest(executor=executor):
                with self.assertRaises(ValueError):
                    auditctl._spec_executor({"executor": executor})
        self.assertEqual(auditctl._spec_executor({}), "container")
        spec = copy.deepcopy(auditctl.SANDBOX_LABS["rust-authz"])
        spec["executor"] = "privileged"
        with self.assertRaises(ValueError):
            auditctl._validate_lab_spec(spec, "rust-authz")
        host = copy.deepcopy(auditctl.SANDBOX_LABS["evm-vault"])
        host["image"] = "attacker/image:latest"
        with self.assertRaises(ValueError):
            auditctl._validate_lab_spec(host, "evm-vault")
        container = copy.deepcopy(auditctl.SANDBOX_LABS["rust-authz"])
        container["image"] = None
        with self.assertRaises(ValueError):
            auditctl._validate_lab_spec(container, "rust-authz")

    def test_unexpected_operation_lab_and_namespace_fields_rejected(self):
        with self.assertRaises(ValueError):
            auditctl._validate_sandbox_namespace(
                argparse.Namespace(slug="synth-rust-authz", operation="isolation",
                                   shell="id"), "run")
        with self.assertRaises(ValueError):
            auditctl._validate_sandbox_namespace(
                argparse.Namespace(slug="synth-rust-authz", json="yes"), "status")
        with self.assertRaises(ValueError):
            auditctl._validate_sandbox_namespace(
                argparse.Namespace(slug="synth-rust-authz", operation="isolation"), "unknown")
        with self.assertRaises(ValueError):
            auditctl.sandbox_cmd(argparse.Namespace(sandbox_action="doctor", extra=1))
        op = copy.deepcopy(auditctl.SANDBOX_LABS["rust-authz"]["operations"]["isolation"])
        op["unexpected"] = "field"
        with self.assertRaises(ValueError):
            auditctl._validate_registered_operation("isolation", op)
        op = copy.deepcopy(auditctl.SANDBOX_LABS["rust-authz"]["operations"]["isolation"])
        op["expect"]["unexpected"] = ["x"]
        with self.assertRaises(ValueError):
            auditctl._validate_registered_operation("isolation", op)
        op = copy.deepcopy(auditctl.SANDBOX_LABS["rust-authz"]["operations"]["isolation"])
        op["argv"] = ["true"]
        with self.assertRaises(ValueError):
            auditctl._validate_registered_operation("isolation", op)
        spec = copy.deepcopy(auditctl.SANDBOX_LABS["rust-authz"])
        spec["unexpected"] = True
        with self.assertRaises(ValueError):
            auditctl._validate_lab_spec(spec, "rust-authz")
        for safety in ({"privileged": True},
                       {"network": "host"},
                       {"docker_socket_mounted": True},
                       {"host_home_mounted": True},
                       {"writable_host_mount": True},
                       {"image_pull": "always"},
                       {"operations_are_hard_coded": False},
                       {"rpc": "enabled"},
                       {"broadcast": "allowed"},
                       {"mainnet": "allowed"},
                       {"unexpected": "field"}):
            with self.subTest(safety=safety):
                with self.assertRaises(ValueError):
                    auditctl._validate_lab_safety(safety)

    def test_shell_composition_rejected_in_argv_env_and_arguments(self):
        for argument in ("id; echo pwn", "id && echo pwn", "id || echo pwn", "id | cat",
                         "id `echo pwn`", "$(id)", "${HOME}", "a > b", "a < b",
                         "line1\nid", "line1\r", "a\\b", "a\x00b"):
            with self.subTest(argument=argument):
                with self.assertRaises(ValueError):
                    auditctl._validate_operation_argv(["python3", argument])
        self.assertEqual(
            auditctl._validate_operation_argv(["python3", "-m", "unittest", "-q"]),
            ["python3", "-m", "unittest", "-q"])
        auditctl._validate_env_map({"PYTHONPATH": "/work/app"}, "test")
        for env in ({"lower": "1"}, {"OK": "1; id"}, {"OK": "$(id)"}, {"OK": "a\nb"},
                    {"OK": "a | b"}, {"OK": 1}):
            with self.subTest(env=env):
                with self.assertRaises(ValueError):
                    auditctl._validate_env_map(env, "test")
        for slug, operation, profile in (("synth-rust-authz;id", "isolation", None),
                                         ("synth-rust-authz", "isolation;id", None),
                                         ("synth-rust-authz", "isolation", "RUST_OFFLINE;id")):
            with self.subTest(slug=slug, operation=operation, profile=profile):
                with self.assertRaises(ValueError):
                    auditctl._validate_sandbox_namespace(
                        argparse.Namespace(slug=slug, operation=operation, profile=profile),
                        "run")


@unittest.skipUnless(HAS_GIT, "git is required for workspace fixtures")
class LabJsonStrictTests(unittest.TestCase):
    slug = "phase521-lab"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = pathlib.Path(self._tmp.name)
        old = auditctl.WORKSPACES
        self.addCleanup(setattr, auditctl, "WORKSPACES", old)
        auditctl.WORKSPACES = base / "workspaces"
        auditctl.WORKSPACES.mkdir()

    def make_workspace(self, lab_id="rust-authz"):
        spec = auditctl.SANDBOX_LABS[lab_id]
        folder = auditctl.WORKSPACES / self.slug
        repo = folder / "repo"
        repo.mkdir(parents=True)
        (repo / "seed.txt").write_text("seed\n", encoding="utf-8")

        def git(*args):
            return subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                                  text=True, check=True).stdout

        git("init", "-q", "-b", "main", ".")
        git("-c", "user.name=test", "-c", "user.email=test@invalid", "add", "seed.txt")
        git("-c", "user.name=test", "-c", "user.email=test@invalid", "commit", "-q", "-m", "seed")
        url = "file://" + str(repo.resolve())
        git("remote", "add", "origin", url)
        head = git("rev-parse", "HEAD").strip()
        for sub in ("snapshots", "poc", "notes", "evidence"):
            (folder / sub).mkdir(exist_ok=True)
        write_json(folder / "target.json", {
            "name": self.slug, "workspace_kind": "synthetic_local", "lab_id": lab_id,
            "program_name": "SYNTHETIC LOCAL FIXTURE - strict test",
            "program_rules_url": "local-fixture://synthetic/strict",
            "authorization_status": "synthetic_local_fixture",
            "authorization_evidence": "SYNTHETIC_LOCAL_FIXTURE: unit test only",
            "allowed_assets": ["local-fixture:repo"], "repository_url": url,
            "pinned_commit": head, "ecosystem": spec["kind"],
            "production_probing_allowed": False,
        })
        write_json(folder / "snapshots" / "baseline.json", {
            "target": self.slug, "head_commit": head, "workspace_kind": "synthetic_local",
            "workspace_state": "clean-at-freeze",
        })
        lab = {
            "schema": "bayyan.synthetic-lab.v1", "lab_id": lab_id,
            "kind": "synthetic_local", "title": spec["title"],
            "language": spec["language"], "image": spec["image"],
            "source_dir": spec["source_dir"], "harness_dir": spec["harness_dir"],
            "patched_file": spec["patched_file"], "patch_diff": spec["patch_diff"],
            "operations": sorted(spec["operations"]),
        }
        write_json(folder / "lab.json", lab)
        return folder, lab

    def test_lab_json_unexpected_fields_and_unsafe_safety_rejected(self):
        folder, lab = self.make_workspace()
        self.assertEqual(auditctl._sandbox_lab_context(self.slug)["lab"]["lab_id"],
                         "rust-authz")
        lab["unexpected"] = True
        write_json(folder / "lab.json", lab)
        with self.assertRaises(ValueError) as ctx:
            auditctl._sandbox_lab_context(self.slug)
        self.assertIn("unexpected field", str(ctx.exception))
        lab.pop("unexpected")
        lab["safety"] = {"privileged": True}
        write_json(folder / "lab.json", lab)
        with self.assertRaises(ValueError) as ctx:
            auditctl._sandbox_lab_context(self.slug)
        self.assertIn("unsafe value", str(ctx.exception))
        lab["safety"] = {"network": "host"}
        write_json(folder / "lab.json", lab)
        with self.assertRaises(ValueError):
            auditctl._sandbox_lab_context(self.slug)
        lab.pop("safety")
        lab["operations"] = ["isolation", 1]
        write_json(folder / "lab.json", lab)
        with self.assertRaises(ValueError):
            auditctl._sandbox_lab_context(self.slug)


class Phase5ConfigStrictTests(unittest.TestCase):
    def mutated_config(self, relative_path: str, mutate) -> pathlib.Path:
        cfg = read_json(ROOT / relative_path)
        mutate(cfg)
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        path = tmp / pathlib.Path(relative_path).name
        write_json(path, cfg)
        return path

    def test_autonomy_config_rejects_unexpected_and_unsafe_entries(self):
        mutations = [
            lambda c: c.__setitem__("unexpected", True),
            lambda c: c["agents"].append(c["agents"][0]),
            lambda c: c["auto_approve"][0].__setitem__(
                "command_template",
                "python3 auditctl.py sandbox run <slug> <operation> && curl https://example.test"),
            lambda c: c["auto_approve"][0].__setitem__("unexpected", True),
            lambda c: c["auto_approve"][0].__setitem__("scope", "all_targets"),
            lambda c: c["auto_approve"][0].__setitem__(
                "preconditions", ["synthetic_lab_gate"]),
            lambda c: c["auto_approve"][0].__setitem__("action", "shell"),
            lambda c: c["auto_approve"][0].__setitem__("max_iterations", 99),
            lambda c: c["ask"][0].__setitem__("unexpected", True),
            lambda c: c["deny"][0].pop("resource"),
            lambda c: c.__setitem__("invariants", []),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                path = self.mutated_config("config/autonomy.json", mutate)
                with self.assertRaises(ValueError):
                    phase5.load_autonomy_config(path)

    def test_validate_autonomy_reports_mutations_without_raising(self):
        cfg = copy.deepcopy(phase5.load_autonomy_config())
        cfg["auto_approve"][0]["unexpected"] = True
        result = phase5.validate_autonomy(cfg)
        self.assertFalse(result["ok"])
        self.assertTrue(any("unexpected field" in issue for issue in result["issues"]))
        cfg = copy.deepcopy(phase5.load_autonomy_config())
        cfg["auto_approve"].append({
            "id": "bad-shell", "command_template": "python3 auditctl.py sandbox status x; id",
            "action": "status", "scope": "synthetic_local_only",
            "preconditions": ["synthetic_lab_gate", "baseline_frozen"],
        })
        result = phase5.validate_autonomy(cfg)
        self.assertFalse(result["ok"])
        self.assertTrue(any("sandbox-only" in issue or "missing" in issue
                            for issue in result["issues"]), result["issues"])

    def test_sandbox_profiles_config_rejects_unexpected_and_unsafe_fields(self):
        def duplicate_lab(cfg):
            cfg["profiles"][2]["lab_id"] = "evm-vault"
            cfg["profiles"][2]["runtime"]["image"] = None

        mutations = [
            lambda c: c.__setitem__("unexpected", True),
            lambda c: c["profiles"][0].__setitem__("unexpected", True),
            lambda c: c["profiles"][0]["runtime"].__setitem__("unexpected", True),
            lambda c: c["profiles"][0]["runtime"].__setitem__("kind", "privileged"),
            lambda c: c["profiles"][0]["runtime"].pop("image"),
            lambda c: c["profiles"][0]["runtime"].__setitem__("mainnet_broadcast", True),
            lambda c: c["profiles"][0]["runtime"].__setitem__("network", "egress"),
            lambda c: c["profiles"][0].__setitem__("state", "implemented_unverified"),
            lambda c: c["profiles"][0].__setitem__("ecosystems", ["unknown"]),
            lambda c: c["profiles"][0].__setitem__("lab_id", "not-registered"),
            lambda c: c["profiles"][0].__setitem__(
                "operations", ["isolation", "not-registered-op"]),
            duplicate_lab,
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                path = self.mutated_config("config/sandbox_profiles.json", mutate)
                with self.assertRaises(ValueError):
                    phase5.load_sandbox_profiles(path)


class HistoricalEvidencePreservationTests(unittest.TestCase):
    def test_existing_phase4_and_phase52_manifests_still_match(self):
        phase4 = read_json(ROOT / "evidence" / "phase4_runtime_manifest.json")
        self.assertEqual(len(phase4["sessions"]), 8)
        for session in phase4["sessions"]:
            path = ROOT / session["evidence_path"]
            with self.subTest(path=session["evidence_path"]):
                self.assertTrue(path.is_file())
                self.assertEqual(sha256(path), session["sha256"])
        phase52 = read_json(ROOT / "evidence" / "phase52_runtime_manifest.json")
        for role, ledger in phase52["role_ledgers"].items():
            path = ROOT / ledger["path"]
            with self.subTest(role=role):
                self.assertTrue(path.is_file())
                self.assertEqual(sha256(path), ledger["sha256"])
        for rel, expected in phase52["side_effect_guard"]["files"].items():
            with self.subTest(fixture=rel):
                self.assertEqual(sha256(ROOT / rel), expected)
        for rel, meta in phase52["probe_artifacts_retained"].items():
            with self.subTest(artifact=rel):
                self.assertEqual(sha256(ROOT / rel), meta["sha256"])


if __name__ == "__main__":
    unittest.main()

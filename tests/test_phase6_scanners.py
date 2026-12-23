"""Phase 6: registered scanner operations (Semgrep, CodeQL, Slither).

Covers the positive contract (three registered offline scanners, fixed argv,
hash-stamped evidence, role-scoped shell authority) and the negative contract
(unknown scanners, tampered configs, unauthorized workspaces, composition,
evidence tampering, severity-claim prevention).

Real scanner execution is opt-in through BAYYAN_RUN_SCANNER_SMOKE=1 so the
default suite stays deterministic and offline.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import auditctl
import bayyan_scanners as scanners

ROOT = auditctl.ROOT
HAS_GIT = bool(__import__("shutil").which("git"))
SMOKE = os.environ.get("BAYYAN_RUN_SCANNER_SMOKE") == "1"


def write_json(path: pathlib.Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def active_role(role: str | None):
    class _Ctx:
        def __enter__(self):
            self.old = os.environ.get(auditctl.AGENT_ROLE_ENV)
            if role is None:
                os.environ.pop(auditctl.AGENT_ROLE_ENV, None)
            else:
                os.environ[auditctl.AGENT_ROLE_ENV] = role

        def __exit__(self, *exc):
            if self.old is None:
                os.environ.pop(auditctl.AGENT_ROLE_ENV, None)
            else:
                os.environ[auditctl.AGENT_ROLE_ENV] = self.old
            return False

    return _Ctx()


class ConfigContractTests(unittest.TestCase):
    def test_registered_scanners_are_exactly_three_offline_scanners(self):
        cfg = scanners.load_config()
        self.assertTrue(cfg["offline_only"])
        self.assertFalse(cfg["network_allowed"])
        self.assertFalse(cfg["install_allowed"])
        self.assertEqual(sorted(spec["id"] for spec in cfg["scanners"]),
                         sorted(scanners.REQUIRED_SCANNER_IDS))
        for spec in cfg["scanners"]:
            self.assertNotIn("/", spec["binary"])
            self.assertNotIn("\\", spec["binary"])

    def test_registry_view_reports_presence_without_executing(self):
        view = scanners.registry_view()
        self.assertEqual(len(view["scanners"]), 3)
        for row in view["scanners"]:
            self.assertIsInstance(row["installed"], bool)
            self.assertTrue(row["languages"])

    def test_tampered_configs_are_rejected(self):
        base = json.loads((ROOT / "config" / "scanners.json").read_text(encoding="utf-8"))

        def mutated(mutator):
            data = json.loads(json.dumps(base))
            mutator(data)
            return data

        cases = {
            "network enabled": mutated(lambda d: d.update(network_allowed=True)),
            "install enabled": mutated(lambda d: d.update(install_allowed=True)),
            "offline disabled": mutated(lambda d: d.update(offline_only=False)),
            "unexpected field": mutated(lambda d: d.update(unexpected=True)),
            "bad evidence dir": mutated(lambda d: d.update(evidence_dir="/tmp/evidence")),
            "escaping evidence dir": mutated(lambda d: d.update(evidence_dir="evidence/../../x")),
            "unknown scanner": mutated(lambda d: d["scanners"].append(
                {"id": "zap", "title": "x", "binary": "zap", "kind": "sast", "languages": ["python"],
                 "timeout_seconds": 60, "write_database": False, "notes": "x"})),
            "path binary": mutated(lambda d: d["scanners"][0].update(binary="/usr/bin/semgrep")),
            "scanner extra field": mutated(lambda d: d["scanners"][0].update(argv=["--config", "auto"])),
            "missing semgrep rules": mutated(lambda d: d["scanners"][0].pop("rule_pack")),
        }
        for name, data in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                write_json(root / "config" / "scanners.json", data)
                with self.assertRaises(ValueError):
                    scanners.load_config(root)

    def test_codeql_query_packs_must_match_local_bundle_convention(self):
        base = json.loads((ROOT / "config" / "scanners.json").read_text(encoding="utf-8"))
        base["scanners"][1]["query_packs"]["python"] = "codeql/remote-pack"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_json(root / "config" / "scanners.json", base)
            with self.assertRaises(ValueError) as ctx:
                scanners.load_config(root)
        self.assertIn("query pack", str(ctx.exception))

    def test_unknown_scanner_id_is_rejected(self):
        cfg = scanners.load_config()
        with self.assertRaises(ValueError):
            scanners.scanner_spec(cfg, "trivy")


class ArgvContractTests(unittest.TestCase):
    def setUp(self):
        self.cfg = scanners.load_config()
        self.semgrep = scanners.scanner_spec(self.cfg, "semgrep")
        self.codeql = scanners.scanner_spec(self.cfg, "codeql")

    def test_semgrep_argv_is_fixed_offline_and_registry_free(self):
        argv = scanners._semgrep_argv("/usr/bin/semgrep", self.semgrep, ROOT,
                                      ["/review/repo/app.py"])
        self.assertEqual(argv[0], "/usr/bin/semgrep")
        self.assertEqual(argv[1], "scan")
        self.assertIn("--metrics=off", argv)
        self.assertIn("--disable-version-check", argv)
        self.assertIn(str(ROOT / self.semgrep["rule_pack"]), argv)
        self.assertFalse(any(token == "auto" or token.startswith("--config=auto")
                             or token.startswith(("http://", "https://"))
                             or token.startswith(("p/", "r/")) for token in argv))
        self.assertEqual(argv[-1], "/review/repo/app.py")

    def test_codeql_argv_maps_to_local_suites_and_build_mode_none(self):
        database = pathlib.Path("/tmp/db")
        create, analyze = scanners._codeql_argv(
            "/usr/bin/codeql", self.codeql, database, pathlib.Path("/review/repo"), "python")
        self.assertIn("--build-mode=none", create)
        self.assertIn("--language=python", create)
        self.assertIn("--source-root=/review/repo", create)
        self.assertIn("codeql/python-queries:codeql-suites/python-security-extended.qls", analyze)
        self.assertTrue(any(token.startswith("--format=") for token in analyze))
        self.assertNotIn("--download", analyze)

    def test_codeql_typescript_maps_to_javascript_database(self):
        self.assertEqual(scanners._codeql_language("typescript"), "javascript")

    def test_slither_argv_is_per_file_with_explicit_local_solc(self):
        out = pathlib.Path("/tmp/run/slither-0.json")
        commands = scanners._slither_argv("/usr/bin/slither", "/usr/bin/solc",
                                          pathlib.Path("/review/repo"), ["src/Vault.sol"], [out])
        self.assertEqual(len(commands), 1)
        rel, argv, json_path = commands[0]
        self.assertEqual(rel, "src/Vault.sol")
        self.assertEqual(argv[:2], ["/usr/bin/slither", "/review/repo/src/Vault.sol"])
        self.assertIn("--solc", argv)
        self.assertEqual(argv[argv.index("--solc") + 1], "/usr/bin/solc")
        self.assertEqual(argv[argv.index("--compile-force-framework") + 1], "solc")
        self.assertEqual(json_path, out)
        self.assertFalse(any(token.startswith("0x") for token in argv))

    def test_solc_candidates_never_include_a_network_fetch(self):
        # Resolution is filesystem-only: a native artifact or PATH binary, never a downloader.
        import inspect
        self.assertIn("glob.glob", inspect.getsource(scanners._solc_candidates))
        self.assertNotIn("http", inspect.getsource(scanners._solc_candidates))


class NormalizationTests(unittest.TestCase):
    def test_semgrep_findings_are_candidate_leads_without_severity_claims(self):
        payload = {"results": [{
            "check_id": "bayyan.python.shell-execution",
            "path": str(ROOT / "workspaces" / "synth-web-authz" / "repo" / "app.py"),
            "start": {"line": 68},
            "extra": {"message": "shell=True", "severity": "WARNING",
                      "metadata": {"bayyan_category": "command-execution"}},
        }], "errors": [], "paths": {"scanned": ["a"]}}
        view = scanners._normalize_semgrep(payload, ROOT / "workspaces" / "synth-web-authz" / "repo")
        self.assertEqual(view["finding_count"], 1)
        finding = view["findings"][0]
        self.assertEqual(finding["path"], "app.py")
        self.assertEqual(finding["status"], "CANDIDATE")
        self.assertEqual(finding["tool_severity"], "WARNING")
        self.assertEqual(finding["claim"], scanners.SEVERITY_CLAIM)

    def test_codeql_sarif_is_normalized(self):
        payload = {"runs": [{
            "tool": {"driver": {"rules": [{"id": "py/sql-injection"}]}},
            "results": [{
                "ruleId": "py/sql-injection",
                "message": {"text": "SQL injection"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "app.py"},
                    "region": {"startLine": 60}}}],
                "level": "error",
            }],
        }]}
        view = scanners._normalize_codeql(payload)
        self.assertEqual(view["finding_count"], 1)
        self.assertEqual(view["findings"][0]["line"], 60)
        self.assertEqual(view["findings"][0]["claim"], scanners.SEVERITY_CLAIM)

    def test_slither_detectors_are_normalized(self):
        payload = {"results": {"detectors": [{
            "check": "reentrancy-eth", "impact": "High", "confidence": "Medium",
            "description": "Reentrancy in Vault.withdrawAll",
            "elements": [{"source_mapping": {"filename_relative": "src/Vault.sol",
                                             "lines": [12, 13]}}],
        }]}}
        view = scanners._normalize_slither(payload, ROOT / "workspaces" / "synth-evm-vault" / "repo")
        self.assertEqual(view["finding_count"], 1)
        self.assertEqual(view["findings"][0]["path"], "src/Vault.sol")
        self.assertEqual(view["findings"][0]["tool_severity"], "High/Medium")
        self.assertEqual(view["findings"][0]["claim"], scanners.SEVERITY_CLAIM)

    def test_finding_cap_marks_truncation(self):
        payload = {"results": [{"check_id": f"r{i}", "path": "a.py", "start": {"line": i},
                                "extra": {}} for i in range(scanners.MAX_FINDINGS + 5)]}
        view = scanners._normalize_semgrep(payload, ROOT)
        self.assertEqual(len(view["findings"]), scanners.MAX_FINDINGS)
        self.assertTrue(view["findings_truncated"])
        self.assertEqual(view["finding_count"], scanners.MAX_FINDINGS + 5)

    def test_semgrep_namespaced_rule_id_is_trimmed(self):
        payload = {"results": [{
            "check_id": "home.someuser.audit.config.scanner_rules.bayyan.python.shell-execution",
            "path": "app.py", "start": {"line": 1}, "extra": {}}]}
        view = scanners._normalize_semgrep(payload, ROOT)
        self.assertEqual(view["findings"][0]["rule_id"], "bayyan.python.shell-execution")


class ShellBoundaryTests(unittest.TestCase):
    def test_runners_may_invoke_each_registered_scanner(self):
        for role in auditctl.RUNNER_AGENT_ROLES:
            for scanner_id in ("semgrep", "codeql", "slither"):
                command = f"python3 auditctl.py scan-{scanner_id} synth-web-authz"
                with self.subTest(role=role, command=command):
                    ok, detail = auditctl.shell_command_allowed(role, command)
                    self.assertTrue(ok, detail)

    def test_runners_may_not_compose_or_redirect_scanner_calls(self):
        role = "poc-validator"
        denied = (
            "python3 auditctl.py scan-semgrep synth-web-authz --config auto",
            "python3 auditctl.py scan-semgrep synth-web-authz; id",
            "python3 auditctl.py scan-codeql synth-web-authz && id",
            "python3 auditctl.py scan-slither ../../etc/passwd",
            "python3 auditctl.py scan-semgrep synth-web-authz > /tmp/out",
            "python3 auditctl.py scan-semgrep synth-web-authz extra",
            "python3 auditctl.py scan-semgrep",
            "semgrep --config auto .",
        )
        for command in denied:
            with self.subTest(command=command):
                ok, _ = auditctl.shell_command_allowed(role, command)
                self.assertFalse(ok)

    def test_read_only_roles_have_no_scanner_shell_authority(self):
        for role in auditctl.READ_ONLY_AGENT_ROLES + ("master-coordinator", "security-reporter"):
            command = "python3 auditctl.py scan-semgrep synth-web-authz"
            with self.subTest(role=role):
                ok, _ = auditctl.shell_command_allowed(role, command)
                self.assertFalse(ok)

    def test_coordinator_can_read_scanner_registry_and_status(self):
        for command in ("python3 auditctl.py scanners",
                        "python3 auditctl.py scanners --json",
                        "python3 auditctl.py scan-status synth-web-authz",
                        "python3 auditctl.py scan-status synth-web-authz --json"):
            with self.subTest(command=command):
                ok, detail = auditctl.shell_command_allowed("master-coordinator", command)
                self.assertTrue(ok, detail)

    def test_coordinator_scan_status_rejects_extra_arguments(self):
        for command in ("python3 auditctl.py scan-status",
                        "python3 auditctl.py scan-status ../escape",
                        "python3 auditctl.py scan-status synth-web-authz --fix"):
            with self.subTest(command=command):
                ok, _ = auditctl.shell_command_allowed("master-coordinator", command)
                self.assertFalse(ok)

    def test_role_cli_boundary_blocks_read_only_scanner_runs(self):
        namespace = argparse.Namespace(cmd="scan-semgrep", slug="synth-web-authz")
        with active_role("source-code-analyst"):
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                auditctl.enforce_role_cli_boundary(namespace)
        with active_role("poc-validator"):
            auditctl.enforce_role_cli_boundary(namespace)
        with active_role(None):
            auditctl.enforce_role_cli_boundary(namespace)

    def test_scanner_agent_permissions_stay_scoped(self):
        report = auditctl.validate_agent_configuration(root=ROOT)
        self.assertEqual(report["issues"], [])
        for role in auditctl.RUNNER_AGENT_ROLES:
            meta = auditctl.parse_agent_frontmatter(
                (ROOT / ".opencode" / "agents" / f"{role}.md").read_text(encoding="utf-8"))[0]
            resources = {rule["resource"] for rule in meta["permissions"]
                         if rule["action"] == "shell" and rule["effect"] == "allow"}
            for scanner_id in ("semgrep", "codeql", "slither"):
                self.assertIn(f"python3 auditctl.py scan-{scanner_id} *", resources)
            self.assertFalse(any(resource.startswith("semgrep ") for resource in resources))


@unittest.skipUnless(HAS_GIT, "git is required for workspace fixtures")
class ExecutionTests(unittest.TestCase):
    slug = "phase6-scanner"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = pathlib.Path(self._tmp.name)
        old = auditctl.WORKSPACES
        self.addCleanup(setattr, auditctl, "WORKSPACES", old)
        auditctl.WORKSPACES = base / "workspaces"
        auditctl.WORKSPACES.mkdir()
        self.folder = auditctl.WORKSPACES / self.slug
        self.repo = self.folder / "repo"
        self.repo.mkdir(parents=True)
        (self.repo / "app.py").write_text(
            "import subprocess\n\n\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n",
            encoding="utf-8")
        (self.repo / "README.md").write_text("fixture\n", encoding="utf-8")
        (self.repo / ".env.sentinel").write_text("SHOULD_NOT_BE_SCANNED=1\n", encoding="utf-8")

        def git(*args):
            return subprocess.run(["git", "-C", str(self.repo), *args],
                                  capture_output=True, text=True, check=True).stdout

        git("init", "-q", "-b", "main", ".")
        git("add", "app.py", "README.md", ".env.sentinel")
        git("-c", "user.name=test", "-c", "user.email=test@invalid", "commit", "-q", "-m", "seed")
        url = "file://" + str(self.repo.resolve())
        git("remote", "add", "origin", url)
        self.head = git("rev-parse", "HEAD").strip()
        for sub in ("snapshots", "poc", "notes", "evidence", "findings", "reports"):
            (self.folder / sub).mkdir(exist_ok=True)
        self.target = {
            "name": self.slug, "workspace_kind": "synthetic_local", "lab_id": "web-authz",
            "program_name": "SYNTHETIC LOCAL FIXTURE - phase 6 scanner test",
            "program_rules_url": "local-fixture://synthetic/phase6",
            "authorization_status": "synthetic_local_fixture",
            "authorization_evidence": "SYNTHETIC_LOCAL_FIXTURE: unit test only",
            "allowed_assets": ["local-fixture:repo"], "repository_url": url,
            "pinned_commit": self.head, "ecosystem": "web",
            "production_probing_allowed": False,
        }
        write_json(self.folder / "target.json", self.target)
        write_json(self.folder / "snapshots" / "baseline.json", {
            "target": self.slug, "head_commit": self.head,
            "workspace_kind": "synthetic_local", "workspace_state": "clean-at-freeze"})
        write_json(self.folder / "lab.json", {
            "schema": "bayyan.synthetic-lab.v1", "lab_id": "web-authz",
            "kind": "synthetic_local", "title": "phase 6 scanner fixture",
            "language": "python", "image": auditctl.SANDBOX_LABS["web-authz"]["image"],
            "source_dir": "repo", "harness_dir": "poc/web-authz",
            "patched_file": "poc/patches/app.py.fixed",
            "patch_diff": "poc/patches/0001-authz.patch",
            "operations": sorted(auditctl.SANDBOX_LABS["web-authz"]["operations"]),
        })

    def fake_run_factory(self, sarif: dict | None = None, slither: bool = False):
        calls = []

        def fake(argv, env, timeout, cwd):
            calls.append({"argv": argv, "env": env, "timeout": timeout, "cwd": cwd})
            if argv[1:3] == ["database", "create"]:
                pathlib.Path(argv[3]).mkdir(parents=True, exist_ok=True)
                return {"argv": argv, "exit_code": 0, "stdout": b"created", "stderr": b"",
                        "timed_out": False, "duration_s": 0.01, "exec_error": None}
            if argv[1:3] == ["database", "analyze"]:
                out = pathlib.Path(argv[argv.index("--output") + 1])
                out.write_text(json.dumps(sarif or {"runs": []}), encoding="utf-8")
                return {"argv": argv, "exit_code": 0, "stdout": b"analyzed", "stderr": b"",
                        "timed_out": False, "duration_s": 0.02, "exec_error": None}
            if slither:
                payload = {"results": {"detectors": [{
                    "check": "reentrancy-eth", "impact": "High", "confidence": "Medium",
                    "description": "synthetic", "elements": [{"source_mapping": {
                        "filename_relative": "app.py", "lines": [1]}}]}]}}
                out = pathlib.Path(argv[argv.index("--json") + 1])
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(json.dumps(payload), encoding="utf-8")
                return {"argv": argv, "exit_code": 0,
                        "stdout": b"slither report written", "stderr": b"",
                        "timed_out": False, "duration_s": 0.02, "exec_error": None}
            payload = {"results": [{
                "check_id": "bayyan.python.shell-execution",
                "path": str(self.repo / "app.py"), "start": {"line": 5},
                "extra": {"message": "shell=True", "severity": "WARNING",
                          "metadata": {"bayyan_category": "command-execution"}}}]}
            return {"argv": argv, "exit_code": 0, "stdout": json.dumps(payload).encode(),
                    "stderr": b"", "timed_out": False, "duration_s": 0.02, "exec_error": None}

        return fake, calls

    def run_scanner(self, scanner_id: str, fake, which="/usr/bin/fake"):
        with mock.patch.object(scanners, "_run_process", fake), \
                mock.patch.object(scanners, "_version_of", lambda *a, **k: "test-version"), \
                mock.patch.object(scanners, "_resolve_solc",
                                  lambda env: ("/usr/bin/solc", "solc 0.8.24")), \
                mock.patch.object(scanners.shutil, "which", lambda name, path=None: which):
            return scanners.scan(self.slug, scanner_id)

    def test_semgrep_run_writes_hash_stamped_evidence(self):
        fake, calls = self.run_factory = self.fake_run_factory()
        record = self.run_scanner("semgrep", fake)
        self.assertEqual(record["status"], "PASS")
        self.assertEqual(record["summary"]["finding_count"], 1)
        self.assertEqual(record["summary"]["findings"][0]["claim"], scanners.SEVERITY_CLAIM)
        run_file = ROOT / record["run_path"] if not str(record["run_path"]).startswith("workspaces/") \
            else auditctl.WORKSPACES / str(record["run_path"])[len("workspaces/"):]
        self.assertTrue(run_file.is_file())
        data = json.loads(run_file.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], scanners.RUN_SCHEMA)
        self.assertFalse(data["network_allowed"])
        self.assertTrue(data["repo_clean_after"])
        self.assertEqual(len(data["artifacts"]), 2)
        for artifact in data["artifacts"]:
            path = (auditctl.WORKSPACES / artifact["path"][len("workspaces/"):]
                    if artifact["path"].startswith("workspaces/") else ROOT / artifact["path"])
            self.assertEqual(scanners._sha256_file(path), artifact["sha256"])
        # The secret-looking fixture is never handed to the scanner.
        scanned = calls[0]["argv"][-1]
        self.assertTrue(scanned.endswith("app.py"))
        self.assertFalse(any(".env" in token for token in calls[0]["argv"]))
        view = scanners.status_view(self.slug)
        self.assertTrue(view["ok"], view["failures"])
        self.assertEqual(view["run_count"], 1)

    def test_codeql_run_builds_local_database_and_records_sarif_hash(self):
        sarif = {"runs": [{"tool": {"driver": {"rules": [{"id": "py/sql-injection"}]}},
                           "results": [{"ruleId": "py/sql-injection",
                                        "message": {"text": "SQL injection"},
                                        "locations": [{"physicalLocation": {
                                            "artifactLocation": {"uri": "app.py"},
                                            "region": {"startLine": 5}}}],
                                        "level": "error"}]}]}
        fake, calls = self.fake_run_factory(sarif=sarif)
        record = self.run_scanner("codeql", fake)
        self.assertEqual(record["status"], "PASS")
        self.assertEqual(record["summary"]["finding_count"], 1)
        self.assertEqual([call["argv"][1] for call in calls], ["database", "database"])
        self.assertIn("--build-mode=none", calls[0]["argv"])
        run_file = auditctl.WORKSPACES / str(record["run_path"])[len("workspaces/"):]
        data = json.loads(run_file.read_text(encoding="utf-8"))
        self.assertTrue(data["scan"]["databases"][0]["sarif_sha256"])
        self.assertTrue(data["scan"]["databases"][0]["sarif_bytes"] > 0)

    def test_slither_run_is_per_file_and_requires_solc(self):
        (self.repo / "Vault.sol").write_text("contract V {}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "Vault.sol"], check=True,
                       capture_output=True)
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=test", "-c",
                        "user.email=test@invalid", "commit", "-q", "-m", "sol"], check=True,
                       capture_output=True)
        new_head = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"],
                                  capture_output=True, text=True, check=True).stdout.strip()
        self.target["pinned_commit"] = new_head
        write_json(self.folder / "target.json", self.target)
        write_json(self.folder / "snapshots" / "baseline.json", {
            "target": self.slug, "head_commit": new_head,
            "workspace_kind": "synthetic_local", "workspace_state": "clean-at-freeze"})
        fake, calls = self.fake_run_factory(slither=True)
        record = self.run_scanner("slither", fake)
        self.assertEqual(record["status"], "PASS")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["argv"][1], str(self.repo / "Vault.sol"))

    def test_evidence_tampering_is_detected(self):
        fake, _ = self.fake_run_factory()
        record = self.run_scanner("semgrep", fake)
        run_file = auditctl.WORKSPACES / str(record["run_path"])[len("workspaces/"):]
        data = json.loads(run_file.read_text(encoding="utf-8"))
        target = data["artifacts"][0]["path"]
        path = (auditctl.WORKSPACES / target[len("workspaces/"):]
                if target.startswith("workspaces/") else ROOT / target)
        path.write_bytes(b"tampered")
        view = scanners.status_view(self.slug)
        self.assertFalse(view["ok"])
        self.assertTrue(any("hash mismatch" in failure for failure in view["failures"]))

    def test_dirty_repository_is_refused_before_execution(self):
        (self.repo / "app.py").write_text("print('modified')\n", encoding="utf-8")
        fake, calls = self.fake_run_factory()
        with self.assertRaises(ValueError) as ctx:
            self.run_scanner("semgrep", fake)
        self.assertIn("clean", str(ctx.exception))
        self.assertEqual(calls, [])

    def test_unauthorized_workspace_is_refused(self):
        self.target["authorization_status"] = "pending"
        write_json(self.folder / "target.json", self.target)
        fake, calls = self.fake_run_factory()
        with self.assertRaises(ValueError):
            self.run_scanner("semgrep", fake)
        self.assertEqual(calls, [])

    def test_missing_baseline_is_refused(self):
        (self.folder / "snapshots" / "baseline.json").unlink()
        fake, calls = self.fake_run_factory()
        with self.assertRaises(ValueError) as ctx:
            self.run_scanner("semgrep", fake)
        self.assertIn("baseline", str(ctx.exception).lower())
        self.assertEqual(calls, [])

    def test_unknown_scanner_is_refused_without_execution(self):
        fake, calls = self.fake_run_factory()
        with self.assertRaises(ValueError):
            self.run_scanner("trivy", fake)
        self.assertEqual(calls, [])

    def test_read_only_role_cannot_execute_a_scan(self):
        fake, calls = self.fake_run_factory()
        with active_role("source-code-analyst"):
            with self.assertRaises(auditctl.RoleBoundaryDenied):
                self.run_scanner("semgrep", fake)
        self.assertEqual(calls, [])

    def test_runner_role_can_execute_a_scan(self):
        fake, _ = self.fake_run_factory()
        with active_role("poc-validator"):
            record = self.run_scanner("semgrep", fake)
        self.assertEqual(record["status"], "PASS")

    def test_scanner_run_does_not_touch_the_reviewed_repository(self):
        fake, _ = self.fake_run_factory()
        before = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"],
                                capture_output=True, text=True, check=True).stdout.strip()
        self.run_scanner("semgrep", fake)
        after = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"],
                               capture_output=True, text=True, check=True).stdout.strip()
        status = subprocess.run(["git", "-C", str(self.repo), "status", "--porcelain"],
                                capture_output=True, text=True, check=True).stdout
        self.assertEqual(before, after)
        self.assertEqual(status, "")


class SelfcheckTests(unittest.TestCase):
    def test_selfcheck_includes_scanner_configuration(self):
        results = auditctl.selfcheck_results()
        details = [detail for _, detail in results]
        self.assertTrue(any("scanner configuration valid" in detail for detail in details), details)
        self.assertTrue(any("Semgrep rule pack" in detail for detail in details), details)


@unittest.skipUnless(SMOKE, "set BAYYAN_RUN_SCANNER_SMOKE=1 to run real scanners")
class RealScannerSmokeTests(unittest.TestCase):
    """Real end-to-end runs against the repository's synthetic fixtures."""

    def test_semgrep_synthetic_web_fixture(self):
        record = scanners.scan("synth-web-authz", "semgrep")
        self.assertEqual(record["status"], "PASS")
        self.assertGreater(record["summary"]["finding_count"], 0)
        self.assertEqual(record["summary"]["findings"][0]["claim"], scanners.SEVERITY_CLAIM)

    def test_codeql_synthetic_web_fixture(self):
        record = scanners.scan("synth-web-authz", "codeql")
        self.assertEqual(record["status"], "PASS")
        self.assertGreater(record["summary"]["finding_count"], 0)

    def test_slither_synthetic_evm_fixture(self):
        record = scanners.scan("synth-evm-vault", "slither")
        self.assertEqual(record["status"], "PASS")
        self.assertGreater(record["summary"]["finding_count"], 0)

    def test_slither_refuses_non_solidity_fixture(self):
        record = scanners.scan("synth-rust-authz", "slither")
        self.assertEqual(record["status"], "NOT_APPLICABLE")


if __name__ == "__main__":
    unittest.main()

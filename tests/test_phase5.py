"""Phase 5 tests: onboarding, prioritization, deployment equivalence, sandbox profiles, autonomy.

Deterministic and offline: no network, no image pulls, no container execution, no target access.
"""
import argparse
import contextlib
import hashlib
import io
import json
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


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout


class Phase5Base(unittest.TestCase):
    slug = "phase5-target"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = pathlib.Path(self._tmp.name)
        workspaces = self.base / "workspaces"
        workspaces.mkdir()
        original = auditctl.WORKSPACES
        self.addCleanup(setattr, auditctl, "WORKSPACES", original)
        auditctl.WORKSPACES = workspaces
        self.folder = workspaces / self.slug

    # helpers ---------------------------------------------------------------
    def ensure_folder(self):
        self.folder.mkdir(exist_ok=True)
        for sub in ("repo", "notes", "poc", "evidence", "findings", "snapshots", "reports"):
            (self.folder / sub).mkdir(exist_ok=True)
        return self.folder

    def draft(self, **overrides):
        draft = {
            "program": {
                "name": "Example authorized program",
                "rules_url": "https://example.test/security/rules",
                "disclosure_channel": "https://example.test/security/report",
                "severity_policy_ref": "rules section 4",
            },
            "authorization": {
                "basis": "public_bug_bounty_program",
                "evidence_reference": "notes/program-rules-review.md",
                "reviewed_by": "bayyan",
                "reviewed_date": "2026-12-22",
            },
            "repository": {
                "url": "https://example.test/org/repo",
                "origin": "https://example.test/org/repo.git",
                "commit": "0123456789abcdef0123456789abcdef01234567",
                "branch": "main",
            },
            "scope": {
                "in_scope": ["example.test/org/repo"],
                "exclusions": ["third-party dependencies"],
            },
            "testing": {
                "allowed": ["read-only source review", "local isolated reproduction"],
                "prohibited": ["live exploitation", "denial of service", "credential attacks"],
            },
            "deployment": {
                "state": "SOURCE_ONLY",
                "identifiers": [],
                "network": "ethereum-mainnet",
                "binary_artifact_sha256": "",
            },
            "disclosures": {
                "known_fixes": [],
                "advisories": [],
                "previous_submissions": [],
            },
            "ecosystem": "rust",
            "production_probing_allowed": False,
            "confirmed_scope_review": True,
            "scope_review_note": "Reviewed the official rules and exclusions manually on 2026-12-22.",
        }
        for key, value in overrides.items():
            if isinstance(value, dict) and isinstance(draft.get(key), dict):
                draft[key] = {**draft[key], **value}
            else:
                draft[key] = value
        return draft

    def write_target(self, **overrides):
        self.ensure_folder()
        target = {
            "name": self.slug,
            "ecosystem": "rust",
            "severity_policy_ref": "rules section 4",
            "onboarding": {"program": {"severity_policy_ref": "rules section 4"}},
            "production_probing_allowed": False,
        }
        target.update(overrides)
        auditctl.write_json(self.folder / "target.json", target)
        return target

    def make_git_repo(self):
        self.ensure_folder()
        repo = self.folder / "repo"
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=t@example.test",
                        "commit", "--allow-empty", "-qm", "baseline"], check=True)
        subprocess.run(["git", "-C", str(repo), "remote", "add", "origin",
                        "https://example.test/org/repo"], check=True)
        return git(repo, "rev-parse", "HEAD").strip()

    def make_gated_target(self, commit=None):
        commit = commit or self.make_git_repo()
        target = self.write_target(
            authorization_status="authorized",
            program_rules_url="https://example.test/security/rules",
            authorization_evidence="local-reference: program-rules-review",
            allowed_assets=["example.test/org/repo"],
            repository_url="https://example.test/org/repo",
            pinned_commit=commit,
            deployment={"state": "DEPLOYED_IDENTIFIERS_DECLARED",
                        "identifiers": ["0xabc"], "network": "ethereum-mainnet"},
        )
        auditctl.write_json(self.folder / "snapshots" / "baseline.json", {
            "created_utc": "2026-12-22T00:00:00+00:00",
            "target": self.slug,
            "head_commit": commit,
            "declared_repo_url": "https://example.test/org/repo",
            "remote_origin": "https://example.test/org/repo",
            "workspace_kind": "target",
            "workspace_state": "clean-at-freeze",
        })
        return commit, target

    def add_poc_evidence(self, controls=True):
        self.ensure_folder()
        text = "# PoC log\n\nPositive control: authorized request reproduced.\n"
        if controls:
            text += "Negative control: unauthorized request is rejected.\n"
        (self.folder / "notes" / "poc-log.md").write_text(text, encoding="utf-8")
        (self.folder / "poc" / "repro.rs").write_text("fn main() {}\n", encoding="utf-8")
        (self.folder / "notes" / "regression.md").write_text("# Regression\n\npatch applied\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# B. Onboarding
# ---------------------------------------------------------------------------

class OnboardingTests(Phase5Base):
    def test_valid_draft_passes_but_is_not_authorization(self):
        result = phase5.validate_onboarding(self.draft())
        self.assertTrue(result["ok"], result["blockers"])
        self.assertIn("not third-party authorization", result["note"].lower())

    def test_missing_authorization_blocks_creation(self):
        draft = self.draft()
        del draft["authorization"]
        result = phase5.validate_onboarding(draft)
        self.assertFalse(result["ok"])
        with self.assertRaises(ValueError):
            phase5.create_target_workspace(self.slug, draft, confirm=True)
        self.assertFalse((self.folder / "target.json").exists())

    def test_creation_requires_confirmation_and_never_clones(self):
        draft = self.draft()
        with self.assertRaises(ValueError) as ctx:
            phase5.create_target_workspace(self.slug, draft, confirm=False)
        self.assertIn("confirm-scope-reviewed", str(ctx.exception))
        folder = phase5.create_target_workspace(self.slug, draft, confirm=True)
        self.assertTrue((folder / "target.json").is_file())
        self.assertFalse(any((folder / "repo").iterdir()))
        target = auditctl.read_json(folder / "target.json")
        self.assertEqual(target["authorization_status"], "authorized")
        self.assertFalse(target["production_probing_allowed"])
        self.assertEqual(target["pinned_commit"], draft["repository"]["commit"])
        record = auditctl.read_json(folder / "notes" / "onboarding.json")
        self.assertEqual(record["draft_sha256"],
                         hashlib.sha256(json.dumps(draft, sort_keys=True).encode()).hexdigest())
        self.assertTrue((folder / "notes" / "scope-notes.md").is_file())

    def test_unconfirmed_review_blocks(self):
        draft = self.draft(confirmed_scope_review=False)
        self.assertFalse(phase5.validate_onboarding(draft)["ok"])
        draft = self.draft(scope_review_note="too short")
        self.assertFalse(phase5.validate_onboarding(draft)["ok"])

    def test_short_or_placeholder_commit_blocks(self):
        for commit in ("abc123", "FILL_COMMIT", "0" * 39):
            draft = self.draft(repository={"commit": commit})
            self.assertFalse(phase5.validate_onboarding(draft)["ok"], commit)

    def test_home_path_and_secret_reference_rejected(self):
        for reference in ("/home/bayyan/notes/evidence.md", "PRIVATE KEY: abc", "FILL_ME"):
            draft = self.draft(authorization={"evidence_reference": reference})
            self.assertFalse(phase5.validate_onboarding(draft)["ok"], reference)

    def test_evm_requires_network_and_deployment_claims_need_identifiers(self):
        draft = self.draft(ecosystem="evm", deployment={"network": ""})
        self.assertFalse(phase5.validate_onboarding(draft)["ok"])
        draft = self.draft(ecosystem="evm", deployment={
            "state": "DEPLOYED_BINARY_VERIFIED", "identifiers": [], "network": "ethereum-mainnet",
            "binary_artifact_sha256": "a" * 64})
        result = phase5.validate_onboarding(draft)
        self.assertFalse(result["ok"])
        self.assertTrue(any("deployment.identifiers" in row["path"] for row in result["blockers"]))

    def test_verified_binary_needs_artifact_hash(self):
        draft = self.draft(deployment={
            "state": "DEPLOYED_BINARY_VERIFIED", "identifiers": ["0xabc"],
            "network": "ethereum-mainnet", "binary_artifact_sha256": ""})
        self.assertFalse(phase5.validate_onboarding(draft)["ok"])

    def test_origin_mismatch_is_a_warning_not_a_creation_blocker(self):
        draft = self.draft(repository={"origin": "https://mirror.test/org/repo.git"})
        result = phase5.validate_onboarding(draft)
        self.assertTrue(result["ok"])
        self.assertTrue(any("origin" in row["path"] for row in result["warnings"]))

    def test_workspace_creation_refuses_existing_workspace(self):
        draft = self.draft()
        phase5.create_target_workspace(self.slug, draft, confirm=True)
        with self.assertRaises(FileExistsError):
            phase5.create_target_workspace(self.slug, draft, confirm=True)

    def test_cli_check_blocks_template(self):
        args = argparse.Namespace(onboard_action="check",
                                  draft=str(ROOT / "templates" / "target-onboarding.json"), json=False)
        self.assertEqual(quiet(phase5.onboard_cmd, args), 2)


# ---------------------------------------------------------------------------
# C. Prioritization
# ---------------------------------------------------------------------------

class PrioritizationTests(Phase5Base):
    def setUp(self):
        super().setUp()
        self.write_target()
        (self.folder / "notes" / "attack-surface.md").write_text("# surface\n", encoding="utf-8")
        (self.folder / "repo" / "src").mkdir(parents=True)
        (self.folder / "repo" / "src" / "lib.rs").write_text("fn f() {}\n", encoding="utf-8")

    def hypothesis(self, hid="H-001", **overrides):
        base = {
            "id": hid,
            "title": "Unauthorized caller can withdraw recorded funds",
            "invariant": "rust:privilege_boundary",
            "status": "CANDIDATE",
            "scores": {"asset_impact": 3, "privilege_required": 3, "reachability": 3,
                       "deployment_relevance": 3, "reproduction_feasibility": 3,
                       "duplicate_risk": 0},
            "evidence": {
                "asset_impact": "notes/attack-surface.md",
                "reachability": "repo/src/lib.rs",
                "deployment_relevance": "notes/attack-surface.md",
                "reproduction_feasibility": "notes/attack-surface.md",
            },
            "known_fix_ref": None,
            "duplicate_status": "unknown",
            "claimed_severity": None,
            "severity_basis": "",
        }
        base.update(overrides)
        return base

    def ledger(self, hypotheses):
        path = self.folder / "notes" / "hypotheses.json"
        auditctl.write_json(path, {"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                   "hypotheses": hypotheses})
        return path

    def test_weighted_score_and_ranking(self):
        high = self.hypothesis("H-001")
        low = self.hypothesis("H-002", title="Theoretical rounding note", scores={
            "asset_impact": 0, "privilege_required": 0, "reachability": 0,
            "deployment_relevance": 0, "reproduction_feasibility": 0, "duplicate_risk": 3})
        payload = phase5.validate_hypotheses({"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                              "hypotheses": [low, high]},
                                             auditctl.read_json(self.folder / "target.json"), self.folder)
        self.assertEqual([row["id"] for row in payload["ranking"]], ["H-001", "H-002"])
        self.assertEqual(payload["ranking"][0]["score"], 85.0)
        self.assertEqual(payload["ranking"][0]["tier"], "P1_RESEARCH_FIRST")
        self.assertEqual(payload["ranking"][1]["score"], 15.0)
        self.assertEqual(payload["ranking"][1]["tier"], "P4_DEFER")
        self.assertFalse(payload["severity_policy"]["assigned"])

    def test_missing_evidence_blocks_high_score(self):
        hypo = self.hypothesis()
        hypo["evidence"] = {"asset_impact": "notes/attack-surface.md"}
        payload = phase5.validate_hypotheses({"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                              "hypotheses": [hypo]},
                                             auditctl.read_json(self.folder / "target.json"), self.folder)
        self.assertEqual(payload["blocked"], ["H-001"])
        self.assertTrue(payload["ranking"][0]["blockers"])

    def test_missing_evidence_file_blocks(self):
        hypo = self.hypothesis()
        hypo["evidence"]["reachability"] = "repo/src/missing.rs"
        payload = phase5.validate_hypotheses({"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                              "hypotheses": [hypo]},
                                             auditctl.read_json(self.folder / "target.json"), self.folder)
        self.assertIn("missing workspace path", payload["ranking"][0]["blockers"][0])

    def test_severity_claim_requires_controls_and_poc_artifacts(self):
        self.add_poc_evidence(controls=False)
        hypo = self.hypothesis(status="LOCALLY_REPRODUCED", claimed_severity="HIGH",
                               severity_basis="Maps to program rubric section 4 high impact")
        payload = phase5.validate_hypotheses({"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                              "hypotheses": [hypo]},
                                             auditctl.read_json(self.folder / "target.json"), self.folder)
        self.assertIsNone(payload["ranking"][0]["severity"])
        self.assertTrue(any("controls" in item for item in payload["ranking"][0]["blockers"]))

        self.add_poc_evidence(controls=True)
        payload = phase5.validate_hypotheses({"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                              "hypotheses": [hypo]},
                                             auditctl.read_json(self.folder / "target.json"), self.folder)
        self.assertIsNotNone(payload["ranking"][0]["severity"])
        self.assertEqual(payload["ranking"][0]["severity"]["value"], "HIGH")

    def test_severity_claim_without_policy_reference_is_rejected(self):
        self.add_poc_evidence()
        self.write_target(severity_policy_ref="", onboarding={})
        hypo = self.hypothesis(status="LOCALLY_REPRODUCED", claimed_severity="CRITICAL",
                               severity_basis="Maps to program rubric section 4 critical impact")
        payload = phase5.validate_hypotheses({"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                              "hypotheses": [hypo]},
                                             auditctl.read_json(self.folder / "target.json"), self.folder)
        self.assertIsNone(payload["ranking"][0]["severity"])
        self.assertTrue(any("policy" in item for item in payload["ranking"][0]["blockers"]))

    def test_known_fix_caps_tier_and_flags(self):
        hypo = self.hypothesis(known_fix_ref="repo/CHANGELOG.md#fix")
        payload = phase5.validate_hypotheses({"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                              "hypotheses": [hypo]},
                                             auditctl.read_json(self.folder / "target.json"), self.folder)
        row = payload["ranking"][0]
        self.assertEqual(row["tier"], "P4_DEFER")
        self.assertTrue(any("known fix" in warning for warning in row["warnings"]))

    def test_duplicate_status_excluded_from_ranking(self):
        hypo = self.hypothesis(duplicate_status="fixed_in_head")
        payload = phase5.validate_hypotheses({"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                              "hypotheses": [hypo]},
                                             auditctl.read_json(self.folder / "target.json"), self.folder)
        self.assertEqual(payload["ranking"], [])
        self.assertEqual(payload["excluded"][0]["id"], "H-001")

    def test_custom_invariant_needs_description(self):
        hypo = self.hypothesis(invariant="rust:custom_boundary")
        payload = phase5.validate_hypotheses({"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                              "hypotheses": [hypo]},
                                             auditctl.read_json(self.folder / "target.json"), self.folder)
        self.assertEqual(payload["blocked"], ["H-001"])
        hypo["invariant_description"] = "Custom boundary documented from the pinned source"
        payload = phase5.validate_hypotheses({"schema": "bayyan.hypotheses.v1", "ecosystem": "rust",
                                              "hypotheses": [hypo]},
                                             auditctl.read_json(self.folder / "target.json"), self.folder)
        self.assertFalse(payload["ranking"][0]["blockers"])

    def test_template_scaffold_never_overwrites(self):
        self.ledger([self.hypothesis()])
        original = (self.folder / "notes" / "hypotheses.json").read_text(encoding="utf-8")
        with self.assertRaises(FileExistsError):
            quiet(phase5.prioritize_cmd, argparse.Namespace(
                slug=self.slug, template=True, write=False, json=False))
        self.assertEqual((self.folder / "notes" / "hypotheses.json").read_text(encoding="utf-8"), original)

    def test_cli_writes_derived_ranking_and_returns_blocked(self):
        self.ledger([self.hypothesis()])
        rc = quiet(phase5.prioritize_cmd, argparse.Namespace(
            slug=self.slug, template=False, write=True, json=False))
        self.assertEqual(rc, 0)
        payload = auditctl.read_json(self.folder / "notes" / "prioritization.json")
        self.assertEqual(payload["ranking"][0]["id"], "H-001")
        self.assertFalse(payload["severity_policy"]["assigned"])


# ---------------------------------------------------------------------------
# E. Deployment equivalence
# ---------------------------------------------------------------------------

class EquivalenceTests(Phase5Base):
    def setUp(self):
        super().setUp()
        self.commit, self.target = self.make_gated_target()
        (self.folder / "notes" / "source.md").write_text("source verified\n", encoding="utf-8")
        (self.folder / "notes" / "deploy.md").write_text("artifact measured\n", encoding="utf-8")
        (self.folder / "notes" / "config.md").write_text("config snapshot\n", encoding="utf-8")
        (self.folder / "notes" / "state.json").write_text('{"block": 1}\n', encoding="utf-8")
        self.add_poc_evidence()
        (self.folder / "notes" / "final.txt").write_text("production review\n", encoding="utf-8")

    def rargs(self, state, evidence, kinds, **overrides):
        values = {"slug": self.slug, "state": state, "evidence": evidence,
                  "note": "Verified locally with recorded independent evidence on 2026-12-22.",
                  "kind": list(kinds), "method": None, "artifact_sha256": None,
                  "controls": None, "confirm_not_github_head": False, "user_approved": False}
        values.update(overrides)
        return argparse.Namespace(**values)

    def record_source(self):
        return phase5.record_equivalence(self.rargs(
            "SOURCE_COMMIT_VERIFIED", "notes/source.md", ["baseline", "commit_check"]))

    def test_ladder_starts_unverified(self):
        path = phase5.init_equivalence(self.folder)
        self.assertTrue(path.is_file())
        view = phase5.equivalence_view(self.folder, self.target)
        self.assertEqual([row["status"] for row in view["states"]], ["UNVERIFIED"] * 7)
        with self.assertRaises(FileExistsError):
            phase5.init_equivalence(self.folder)

    def test_source_commit_requires_pinned_head(self):
        phase5.init_equivalence(self.folder)
        subprocess.run(["git", "-C", str(self.folder / "repo"), "-c", "user.name=Test",
                        "-c", "user.email=t@example.test", "commit", "--allow-empty", "-qm", "drift"],
                       check=True)
        with self.assertRaises(ValueError) as ctx:
            self.record_source()
        self.assertIn("HEAD", str(ctx.exception))

    def test_evidence_tamper_invalidates(self):
        phase5.init_equivalence(self.folder)
        self.record_source()
        (self.folder / "notes" / "source.md").write_text("tampered\n", encoding="utf-8")
        view = phase5.equivalence_view(self.folder, self.target)
        self.assertEqual(view["states"][0]["status"], "INVALIDATED")
        rc = quiet(phase5.equivalence_cmd, argparse.Namespace(
            slug=self.slug, equivalence_action="check", json=False))
        self.assertEqual(rc, 2)

    def test_deployment_claim_requires_prerequisite_and_not_github_head(self):
        phase5.init_equivalence(self.folder)
        args = self.rargs("DEPLOYED_BINARY_VERIFIED", "notes/deploy.md",
                          ["artifact_hash", "provenance_note"], method="release_checksum",
                          artifact_sha256="b" * 64)
        with self.assertRaises(ValueError) as ctx:
            phase5.record_equivalence(args)
        self.assertIn("SOURCE_COMMIT_VERIFIED", str(ctx.exception))
        self.record_source()
        with self.assertRaises(ValueError) as ctx:
            phase5.record_equivalence(args)
        self.assertIn("github-head", str(ctx.exception).lower())
        args.confirm_not_github_head = True
        args.artifact_sha256 = "not-a-sha"
        with self.assertRaises(ValueError):
            phase5.record_equivalence(args)
        args.artifact_sha256 = "b" * 64
        entry = phase5.record_equivalence(args)
        self.assertTrue(entry["not_inferred_from_github_head"])
        self.assertEqual(entry["artifact_sha256"], "b" * 64)

    def test_source_only_target_cannot_claim_deployment(self):
        self.target["deployment"] = {"state": "SOURCE_ONLY", "identifiers": []}
        auditctl.write_json(self.folder / "target.json", self.target)
        phase5.init_equivalence(self.folder)
        self.record_source()
        with self.assertRaises(ValueError) as ctx:
            phase5.record_equivalence(self.rargs(
                "DEPLOYED_BINARY_VERIFIED", "notes/deploy.md",
                ["artifact_hash", "provenance_note"], method="release_checksum",
                artifact_sha256="b" * 64, confirm_not_github_head=True))
        self.assertIn("SOURCE_ONLY", str(ctx.exception))

    def test_failed_controls_block_poc_confirmation(self):
        phase5.init_equivalence(self.folder)
        self.record_source()
        self.add_poc_evidence(controls=False)
        with self.assertRaises(ValueError) as ctx:
            phase5.record_equivalence(self.rargs(
                "LOCAL_POC_REPRODUCED", "notes/poc-log.md",
                ["poc_log", "poc_artifact"], controls="positive+negative"))
        self.assertIn("controls", str(ctx.exception).lower())
        self.add_poc_evidence(controls=True)
        with self.assertRaises(ValueError):
            phase5.record_equivalence(self.rargs(
                "LOCAL_POC_REPRODUCED", "notes/poc-log.md",
                ["poc_log", "poc_artifact"], controls="positive"))
        entry = phase5.record_equivalence(self.rargs(
            "LOCAL_POC_REPRODUCED", "notes/poc-log.md",
            ["poc_log", "poc_artifact"], controls="positive+negative"))
        self.assertEqual(entry["controls"], "positive+negative")

    def test_regression_requires_poc_state_and_record(self):
        phase5.init_equivalence(self.folder)
        self.record_source()
        with self.assertRaises(ValueError):
            phase5.record_equivalence(self.rargs(
                "REGRESSION_CONFIRMED", "notes/regression.md", ["regression_record", "regression_note"]))
        phase5.record_equivalence(self.rargs(
            "LOCAL_POC_REPRODUCED", "notes/poc-log.md",
            ["poc_log", "poc_artifact"], controls="positive+negative"))
        entry = phase5.record_equivalence(self.rargs(
            "REGRESSION_CONFIRMED", "notes/regression.md", ["regression_record", "regression_note"]))
        self.assertEqual(entry["state"], "VERIFIED")

    def test_production_relevance_requires_everything_and_approval(self):
        phase5.init_equivalence(self.folder)
        self.record_source()
        phase5.record_equivalence(self.rargs(
            "DEPLOYED_BINARY_VERIFIED", "notes/deploy.md", ["artifact_hash", "provenance_note"],
            method="release_checksum", artifact_sha256="b" * 64, confirm_not_github_head=True))
        phase5.record_equivalence(self.rargs(
            "CONFIGURATION_VERIFIED", "notes/config.md", ["config_snapshot", "config_note"]))
        phase5.record_equivalence(self.rargs(
            "STATE_SNAPSHOT_VERIFIED", "notes/state.json", ["state_snapshot", "state_note"]))
        phase5.record_equivalence(self.rargs(
            "LOCAL_POC_REPRODUCED", "notes/poc-log.md", ["poc_log", "poc_artifact"],
            controls="positive+negative"))
        phase5.record_equivalence(self.rargs(
            "REGRESSION_CONFIRMED", "notes/regression.md", ["regression_record", "regression_note"]))
        args = self.rargs("PRODUCTION_RELEVANCE_VERIFIED", "notes/final.txt",
                          ["production_review", "user_approval"])
        with self.assertRaises(ValueError) as ctx:
            phase5.record_equivalence(args)
        self.assertIn("user-approved", str(ctx.exception))
        args.user_approved = True
        with self.assertRaises(ValueError):
            phase5.record_equivalence(args)
        (self.folder / "notes" / "production-relevance-approval.md").write_text(
            "APPROVED\napproved_by: bayyan\n", encoding="utf-8")
        entry = phase5.record_equivalence(args)
        self.assertTrue(entry["user_approved"])
        view = phase5.equivalence_view(self.folder, self.target)
        self.assertTrue(all(row["status"] == "VERIFIED" for row in view["states"]), view)

    def test_synthetic_workspace_cannot_claim_deployment(self):
        self.target["workspace_kind"] = "synthetic_local"
        auditctl.write_json(self.folder / "target.json", self.target)
        phase5.init_equivalence(self.folder)
        with self.assertRaises(ValueError):
            phase5.record_equivalence(self.rargs(
                "DEPLOYED_BINARY_VERIFIED", "notes/deploy.md",
                ["artifact_hash", "provenance_note"], method="release_checksum",
                artifact_sha256="b" * 64, confirm_not_github_head=True))


# ---------------------------------------------------------------------------
# D. Sandbox profiles
# ---------------------------------------------------------------------------

class SandboxProfileTests(Phase5Base):
    def make_synthetic(self, ecosystem="rust", lab_id="rust-authz"):
        commit = self.make_git_repo()
        repo_url = "file://" + str((self.folder / "repo").resolve())
        subprocess.run(["git", "-C", str(self.folder / "repo"), "remote", "set-url", "origin", repo_url],
                       check=True)
        lab = {
            "schema": "bayyan.synthetic-lab.v1", "lab_id": lab_id, "kind": "synthetic_local",
            "title": "Synthetic Rust authorization fixture", "language": "rust",
            "image": "rust:1.100.1-bookworm", "source_dir": "repo",
            "harness_dir": "poc/rust-authz", "patched_file": "poc/patches/lib.rs.fixed",
            "patch_diff": "poc/patches/0001-authz.patch",
            "operations": ["isolation", "build-vulnerable", "test-vulnerable"],
        }
        auditctl.write_json(self.folder / "lab.json", lab)
        target = {
            "name": self.slug, "workspace_kind": "synthetic_local", "lab_id": lab_id,
            "program_name": "SYNTHETIC LOCAL FIXTURE - profile test",
            "program_rules_url": "local-fixture://synthetic/profile",
            "authorization_status": "synthetic_local_fixture",
            "authorization_evidence": "SYNTHETIC_LOCAL_FIXTURE: test only",
            "allowed_assets": ["local-fixture:repo"], "repository_url": repo_url,
            "pinned_commit": commit, "ecosystem": ecosystem,
            "production_probing_allowed": False,
        }
        auditctl.write_json(self.folder / "target.json", target)
        auditctl.write_json(self.folder / "snapshots" / "baseline.json", {
            "target": self.slug, "head_commit": commit, "workspace_kind": "synthetic_local",
            "workspace_state": "clean-at-freeze"})
        return target

    def plan(self, profile):
        return quiet(phase5.sandbox_plan, argparse.Namespace(
            slug=self.slug, profile=profile, json=False))

    def latest_plan(self):
        plans = sorted((self.folder / "evidence" / "sandbox" / "plans").glob("*.json"))
        return auditctl.read_json(plans[-1])

    def plan_payload(self, profile):
        """Return the plan for this exact call (uuid-named, so the file order is not a clock)."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            phase5.sandbox_plan(argparse.Namespace(slug=self.slug, profile=profile, json=True))
        return json.loads(buf.getvalue())

    def test_four_profiles_all_implemented_with_egress_disabled(self):
        cfg = phase5.load_sandbox_profiles()
        self.assertEqual(sorted(p["id"] for p in cfg["profiles"]),
                         ["EVM_LOCAL_FORK", "RUST_OFFLINE", "SOLANA_LOCAL_VALIDATOR", "WEB_LOCAL"])
        implemented = sorted(p["id"] for p in cfg["profiles"] if p["state"] == "implemented")
        self.assertEqual(implemented, ["EVM_LOCAL_FORK", "RUST_OFFLINE",
                                       "SOLANA_LOCAL_VALIDATOR", "WEB_LOCAL"])
        for profile in cfg["profiles"]:
            self.assertFalse(profile["runtime"]["mainnet_broadcast"])
            self.assertIn(profile["runtime"]["network"], ("none", "loopback_only"))
            # Graduation must not have widened the allowlist beyond the registered lab.
            lab = auditctl.SANDBOX_LABS[profile["lab_id"]]
            self.assertTrue(set(profile["operations"]) <= set(lab["operations"]),
                            f"{profile['id']} declares operations the runner does not implement")

    def test_plan_rust_offline_is_dry_run_and_network_free(self):
        self.make_synthetic()
        self.assertEqual(self.plan("RUST_OFFLINE"), 0)
        plan = self.latest_plan()
        self.assertEqual(plan["execution"], "ENABLED_VIA_RESTRICTED_RUNNER")
        self.assertEqual(plan["network"], "none")
        self.assertFalse(plan["mainnet_broadcast"])
        self.assertEqual(sorted(plan["allowlisted_operations"]),
                         ["build-vulnerable", "isolation", "test-vulnerable"])

    def test_implemented_profile_plan_enables_only_registered_operations(self):
        self.make_synthetic(ecosystem="web", lab_id="web-authz")
        plan = self.plan_payload("WEB_LOCAL")
        self.assertEqual(plan["execution"], "ENABLED_VIA_RESTRICTED_RUNNER")
        self.assertIn("--profile WEB_LOCAL", plan["execution_command"])
        # The effective allowlist is profile ops ∩ registered lab ops ∩ workspace lab.json ops,
        # so the fixture's narrower lab.json must win over the full registered set.
        self.assertEqual(sorted(plan["allowlisted_operations"]), ["isolation", "test-vulnerable"])
        self.assertTrue(set(plan["allowlisted_operations"])
                        <= set(auditctl.SANDBOX_LABS["web-authz"]["operations"]))
        # A narrowed workspace lab.json may remove operations but never add them.
        narrow = auditctl.read_json(self.folder / "lab.json")
        narrow["operations"] = ["isolation"]
        auditctl.write_json(self.folder / "lab.json", narrow)
        narrowed = self.plan_payload("WEB_LOCAL")
        self.assertEqual(narrowed["allowlisted_operations"], ["isolation"])
        self.assertEqual(narrowed["profile_state"], "implemented")

    def test_plan_refuses_real_target_and_ecosystem_mismatch(self):
        self.write_target()
        with self.assertRaises(ValueError) as ctx:
            self.plan("RUST_OFFLINE")
        self.assertIn("synthetic", str(ctx.exception).lower())
        self.make_synthetic()
        with self.assertRaises(ValueError):
            self.plan("EVM_LOCAL_FORK")

    def test_run_refuses_unknown_lab_or_wrong_profile_before_any_execution(self):
        self.make_synthetic(ecosystem="web")  # lab_id stays "rust-authz"
        args = argparse.Namespace(slug=self.slug, operation="test-vulnerable", profile="WEB_LOCAL")
        with self.assertRaises(ValueError) as ctx:
            auditctl.sandbox_run(args)
        self.assertIn("does not implement lab", str(ctx.exception))
        runs = [p for p in (self.folder / "evidence" / "sandbox").glob("[0-9]*")]
        self.assertEqual(runs, [], "no sandbox run may start for a mismatched profile")

    def test_profile_readiness_is_presence_only(self):
        profile = phase5.profile_by_id(phase5.load_sandbox_profiles(), "EVM_LOCAL_FORK")
        readiness = phase5.profile_readiness(profile)
        # Presence-only: readiness must never execute the toolchain to answer.
        self.assertEqual(set(readiness["binaries"]), set(profile["required_binaries"]))
        self.assertIn("auditctl sandbox doctor", readiness["image_check"])
        self.assertIs(readiness["ready_for_execution"], all(readiness["binaries"].values())
                      and readiness["docker_cli"])


# ---------------------------------------------------------------------------
# F. Autonomy policy
# ---------------------------------------------------------------------------

class AutonomyTests(unittest.TestCase):
    def test_repository_policy_is_valid(self):
        result = phase5.validate_autonomy()
        self.assertTrue(result["ok"], result["issues"])
        self.assertEqual(result["stats"]["agents"], 8)

    def test_auto_approval_cannot_cover_network_targets_or_installs(self):
        cfg = json.loads(json.dumps(phase5.load_autonomy_config()))
        cfg["auto_approve"].append({
            "id": "bad-network", "command_template": "python3 auditctl.py sandbox run x op && curl https://example.test",
            "action": "run", "scope": "synthetic_local_only",
            "preconditions": ["synthetic_lab_gate", "baseline_frozen"]})
        result = phase5.validate_autonomy(cfg)
        self.assertFalse(result["ok"])
        self.assertTrue(any("sandbox-only" in issue or "forbidden capability" in issue
                            for issue in result["issues"]))

    def test_auto_approval_requires_scope_and_preconditions(self):
        cfg = json.loads(json.dumps(phase5.load_autonomy_config()))
        cfg["auto_approve"].append({
            "id": "bad-scope", "command_template": "python3 auditctl.py sandbox status x",
            "action": "status", "scope": "all_targets", "preconditions": []})
        result = phase5.validate_autonomy(cfg)
        self.assertFalse(result["ok"])
        self.assertTrue(any("synthetic_local_only" in issue for issue in result["issues"]))

    def test_missing_opencode_deny_is_detected(self):
        cfg = json.loads(json.dumps(phase5.load_autonomy_config()))
        cfg["required_denies"].append({"action": "shell", "resource": "nc -l *"})
        result = phase5.validate_autonomy(cfg)
        self.assertFalse(result["ok"])
        self.assertTrue(any("nc -l" in issue for issue in result["issues"]))

    def test_agent_list_must_match_registered_roles(self):
        cfg = json.loads(json.dumps(phase5.load_autonomy_config()))
        cfg["agents"].append("invented-agent")
        result = phase5.validate_autonomy(cfg)
        self.assertFalse(result["ok"])
        self.assertTrue(any("eight registered roles" in issue for issue in result["issues"]))


# ---------------------------------------------------------------------------
# G. Phase 4 preservation and gate non-regression
# ---------------------------------------------------------------------------

class Phase4PreservationTests(unittest.TestCase):
    def test_phase4_sandbox_evidence_still_verifies(self):
        rc = quiet(auditctl.sandbox_verify, argparse.Namespace(slug="synth-rust-authz"))
        self.assertEqual(rc, 0)

    def test_phase4_manifests_and_sessions_present(self):
        manifest = auditctl.read_json(ROOT / "evidence" / "phase4_runtime_manifest.json")
        self.assertEqual(manifest["schema"], "bayyan.phase4.runtime-evidence.v1")
        self.assertEqual(len(manifest["sessions"]), 8)
        summary = auditctl.read_json(ROOT / "evidence" / "phase4" / "execution_summary.json")
        self.assertEqual(summary["records_total"], 37)
        for session in manifest["sessions"]:
            path = ROOT / session["evidence_path"]
            self.assertTrue(path.is_file(), path)
            self.assertTrue(auditctl.read_json(path))
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), session["sha256"],
                             f"phase 4 evidence changed: {path}")

    def test_workflow_stage_graph_unchanged(self):
        workflow = auditctl.load_workflow()
        self.assertEqual(workflow["_order"], [
            "environment", "scope", "baseline", "source", "threat-model", "hypothesis",
            "poc", "regression", "dedup", "report", "closed"])
        self.assertEqual(len(workflow["stages"]), 11)

    def test_real_scope_gate_still_requires_authorization(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder = pathlib.Path(tmp.name) / "workspaces" / "t"
        folder.mkdir(parents=True)
        (folder / "repo").mkdir()
        target = auditctl.read_json(ROOT / "workspaces" / "synth-rust-authz" / "target.json")
        target.pop("workspace_kind")
        rows = auditctl.gate_conditions(folder, target)
        self.assertFalse(all(ok for ok, _ in rows))
        self.assertTrue(any("authorization status" in message.lower()
                            for ok, message in rows if not ok))

    def test_onboarding_created_target_cannot_pass_the_synthetic_gate(self):
        draft = {
            "program": {"name": "Example authorized program",
                        "rules_url": "https://example.test/security/rules",
                        "disclosure_channel": "https://example.test/report",
                        "severity_policy_ref": "rules section 4"},
            "authorization": {"basis": "public_bug_bounty_program",
                              "evidence_reference": "notes/program-rules-review.md",
                              "reviewed_by": "bayyan", "reviewed_date": "2026-12-22"},
            "repository": {"url": "https://example.test/org/repo",
                           "origin": "https://example.test/org/repo.git",
                           "commit": "0123456789abcdef0123456789abcdef01234567", "branch": "main"},
            "scope": {"in_scope": ["example.test/org/repo"],
                      "exclusions": ["third-party dependencies"]},
            "testing": {"allowed": ["read-only source review"],
                        "prohibited": ["live exploitation", "denial of service"]},
            "deployment": {"state": "SOURCE_ONLY", "identifiers": [], "network": ""},
            "disclosures": {"known_fixes": [], "advisories": [], "previous_submissions": []},
            "ecosystem": "rust",
            "production_probing_allowed": False,
            "confirmed_scope_review": True,
            "scope_review_note": "Reviewed the official rules and exclusions manually.",
        }
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp) / "workspaces"
            base.mkdir()
            original = auditctl.WORKSPACES
            try:
                auditctl.WORKSPACES = base
                folder = phase5.create_target_workspace("onboarded", draft, confirm=True)
                target = auditctl.read_json(folder / "target.json")
                self.assertNotIn("workspace_kind", target)
                # Flipping the synthetic markers is not enough: the synthetic branch requires a
                # file:// repository inside the workspace and local-fixture-only assets.
                target.update({"workspace_kind": "synthetic_local",
                               "authorization_status": "synthetic_local_fixture",
                               "program_name": "SYNTHETIC forged",
                               "program_rules_url": "local-fixture://forged",
                               "authorization_evidence": "SYNTHETIC_LOCAL_FIXTURE: forged",
                               "allowed_assets": ["local-fixture:repo"]})
                auditctl.write_json(folder / "target.json", target)
                rows = auditctl.gate_conditions(folder, target)
                self.assertFalse(all(ok for ok, _ in rows))
                self.assertTrue(any("file://" in message for ok, message in rows if not ok))
            finally:
                auditctl.WORKSPACES = original


class ResumeTests(Phase5Base):
    def test_partial_equivalence_can_resume_in_a_new_session(self):
        self.make_gated_target()
        (self.folder / "notes" / "source.md").write_text("source verified\n", encoding="utf-8")
        (self.folder / "notes" / "deploy.md").write_text("artifact measured\n", encoding="utf-8")
        phase5.init_equivalence(self.folder)
        phase5.record_equivalence(argparse.Namespace(
            slug=self.slug, state="SOURCE_COMMIT_VERIFIED", evidence="notes/source.md",
            note="Verified locally against the pinned commit and frozen baseline.",
            kind=["baseline", "commit_check"], method=None, artifact_sha256=None,
            controls=None, confirm_not_github_head=False, user_approved=False))
        # New session: reload ledger and continue from the persisted state.
        target = auditctl.read_json(self.folder / "target.json")
        view = phase5.equivalence_view(self.folder, target)
        self.assertEqual(view["states"][0]["status"], "VERIFIED")
        phase5.record_equivalence(argparse.Namespace(
            slug=self.slug, state="DEPLOYED_BINARY_VERIFIED", evidence="notes/deploy.md",
            note="Independently measured release artifact checksum from the recorded release.",
            kind=["artifact_hash", "provenance_note"], method="release_checksum",
            artifact_sha256="c" * 64, controls=None, confirm_not_github_head=True,
            user_approved=False))
        view = phase5.equivalence_view(self.folder, auditctl.read_json(self.folder / "target.json"))
        self.assertEqual(view["states"][1]["status"], "VERIFIED")

    def test_repeated_plans_are_additive_not_destructive(self):
        commit = self.make_git_repo()
        repo_url = "file://" + str((self.folder / "repo").resolve())
        subprocess.run(["git", "-C", str(self.folder / "repo"), "remote", "set-url", "origin", repo_url],
                       check=True)
        auditctl.write_json(self.folder / "lab.json", {
            "schema": "bayyan.synthetic-lab.v1", "lab_id": "rust-authz", "kind": "synthetic_local",
            "title": "Synthetic Rust authorization fixture", "language": "rust",
            "image": "rust:1.100.1-bookworm", "source_dir": "repo",
            "harness_dir": "poc/rust-authz", "patched_file": "poc/patches/lib.rs.fixed",
            "patch_diff": "poc/patches/0001-authz.patch", "operations": ["isolation"]})
        auditctl.write_json(self.folder / "target.json", {
            "name": self.slug, "workspace_kind": "synthetic_local", "lab_id": "rust-authz",
            "program_name": "SYNTHETIC LOCAL FIXTURE - resume test",
            "program_rules_url": "local-fixture://synthetic/resume",
            "authorization_status": "synthetic_local_fixture",
            "authorization_evidence": "SYNTHETIC_LOCAL_FIXTURE: test only",
            "allowed_assets": ["local-fixture:repo"], "repository_url": repo_url,
            "pinned_commit": commit, "ecosystem": "rust", "production_probing_allowed": False})
        auditctl.write_json(self.folder / "snapshots" / "baseline.json", {
            "target": self.slug, "head_commit": commit, "workspace_kind": "synthetic_local",
            "workspace_state": "clean-at-freeze"})
        args = argparse.Namespace(slug=self.slug, profile="RUST_OFFLINE", json=False)
        quiet(phase5.sandbox_plan, args)
        quiet(phase5.sandbox_plan, args)
        plans = list((self.folder / "evidence" / "sandbox" / "plans").glob("*.json"))
        self.assertEqual(len(plans), 2)
        self.assertTrue(all(auditctl.read_json(path)["mainnet_broadcast"] is False for path in plans))

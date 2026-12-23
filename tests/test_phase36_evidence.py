"""Phase 3.6 offline tests: versioned runtime evidence registry that fails closed."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import auditctl

ROLE = "poc-validator"
OTHER_ROLE = "regression-engineer"
CHILD = "ses_fixture_child01"
PARENT = "ses_fixture_parent01"
PROVIDER = "openkodo"
MODEL = "deepseek-v4.1-flash-1214"
VARIANT = "medium"
REL = "evidence/phase36_fixture.json"


def make_export(session_id=CHILD, parent=PARENT, agent=ROLE, outcome="succeeded",
                provider=PROVIDER, model=MODEL, variant=VARIANT, tools=("read",),
                tool_status="completed", text="[redacted:text:msg_fixture]",
                include_model=True):
    content = [{"type": "reasoning", "text": "[redacted:reasoning:msg_fixture]"}]
    for index, name in enumerate(tools):
        content.append({
            "type": "tool",
            "id": f"tool_fixture_{index}",
            "name": name,
            "executed": False,
            "state": {
                "status": tool_status,
                "input": {"redacted": "tool-input:fixture"},
                "content": [{"type": "text", "text": "[redacted:tool-output:fixture]"}],
            },
            "time": {"created": 1, "ran": 2, "completed": 3},
        })
    content.append({"type": "text", "text": text})
    info = {"id": session_id, "parentID": parent, "agent": agent, "outcome": outcome,
            "time": {"created": 1797945882161}}
    if include_model:
        info["model"] = {"id": model, "providerID": provider, "variant": variant}
    return {"info": info, "messages": [{"id": "msg_fixture", "type": "assistant",
                                        "agent": agent, "content": content}]}


def file_entry(root, rel=REL, **overrides):
    raw = (root / rel).read_bytes()
    entry = {
        "role": ROLE,
        "kind": "subagent",
        "parent_session_id": PARENT,
        "child_session_id": CHILD,
        "outcome": "succeeded",
        "provider": PROVIDER,
        "model": MODEL,
        "variant": VARIANT,
        "evidence_path": rel,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "timestamp_utc": "2026-12-22T13:24:42Z",
    }
    entry.update(overrides)
    return entry


class Phase36RegistryTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)
        self.roles = auditctl.load_roles()
        self.rows = [{"role": role, "config_valid": True} for role in sorted(self.roles)]

    # -- helpers ---------------------------------------------------------
    def write_export(self, data=None, rel=REL):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data if data is not None else make_export(), indent=2),
                        encoding="utf-8")
        return path

    def write_manifest(self, entries, probes=None, schema=auditctl.PHASE36_SCHEMA):
        manifest = {"schema": schema, "version": 1, "sessions": entries,
                    "permission_probes": probes if probes is not None else []}
        path = self.root / auditctl.PHASE36_MANIFEST_REL
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    def registry(self):
        return auditctl.reconcile_agent_statuses(self.roles, self.rows, self.root)

    def executed(self, registry):
        return registry["summary"]["AGENT_RUNTIME_EXECUTED"]

    def errors_of(self, registry):
        return registry["errors"]

    # -- negative cases: every one must fail closed ----------------------
    def test_missing_manifest_grants_no_runtime_and_no_error(self):
        registry = self.registry()
        self.assertFalse(registry["phase36"]["exists"])
        self.assertEqual(self.executed(registry), 0)
        self.assertEqual(self.errors_of(registry), [])

    def test_empty_manifest_grants_no_runtime(self):
        self.write_manifest([])
        registry = self.registry()
        self.assertTrue(registry["phase36"]["exists"])
        self.assertEqual(self.executed(registry), 0)
        self.assertEqual(self.errors_of(registry), [])

    def test_missing_referenced_file_fails_closed(self):
        self.write_export()
        entry = file_entry(self.root)
        (self.root / REL).unlink()
        self.write_manifest([entry])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertEqual(registry["phase36"]["rejected_sessions"], 1)
        self.assertTrue(any("evidence file missing" in e for e in self.errors_of(registry)))

    def test_empty_evidence_file_fails_closed(self):
        path = self.root / REL
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"")
        entry = file_entry(self.root, sha256=hashlib.sha256(b"").hexdigest(), bytes=0)
        self.write_manifest([entry])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("invalid evidence JSON" in e for e in self.errors_of(registry)))

    def test_invalid_json_evidence_fails_closed(self):
        path = self.root / REL
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{not json", encoding="utf-8")
        self.write_manifest([file_entry(self.root)])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("invalid evidence JSON" in e for e in self.errors_of(registry)))

    def test_incorrect_role_fails_closed(self):
        self.write_export(make_export(agent=ROLE))
        self.write_manifest([file_entry(self.root, role=OTHER_ROLE)])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertFalse(registry["by_role"][OTHER_ROLE]["AGENT_RUNTIME_EXECUTED"])
        self.assertTrue(any("does not match role" in e for e in self.errors_of(registry)))

    def test_incorrect_parent_session_fails_closed(self):
        self.write_export(make_export(parent="ses_actual_parent"))
        self.write_manifest([file_entry(self.root, parent_session_id=PARENT)])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("parentID" in e for e in self.errors_of(registry)))

    def test_duplicate_session_record_fails_closed(self):
        self.write_export(rel="evidence/a.json")
        self.write_export(rel="evidence/b.json")
        self.write_manifest([file_entry(self.root, "evidence/a.json"),
                             file_entry(self.root, "evidence/b.json")])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertEqual(registry["phase36"]["rejected_sessions"], 2)
        self.assertTrue(any("duplicate session id" in e for e in self.errors_of(registry)))

    def test_session_id_already_registered_in_phase35_fails_closed(self):
        (self.root / "evidence").mkdir(parents=True, exist_ok=True)
        (self.root / "evidence" / "smoke.txt").write_text("synthetic\n", encoding="utf-8")
        phase35 = {"version": 1, "sessions": [{
            "role": "master-coordinator", "kind": "primary", "session_id": CHILD,
            "result": "PASS", "timestamp_utc": "2026-12-22T00:00:00+00:00",
            "evidence_path": "evidence/smoke.txt",
        }]}
        (self.root / "evidence" / "phase35_agent_runtime.json").write_text(
            json.dumps(phase35), encoding="utf-8")
        self.write_export()
        self.write_manifest([file_entry(self.root)])
        registry = self.registry()
        self.assertFalse(registry["by_role"][ROLE]["AGENT_RUNTIME_EXECUTED"])
        self.assertEqual(registry["phase36"]["rejected_sessions"], 1)
        self.assertTrue(any("already registered in phase 3.5" in e for e in self.errors_of(registry)))

    def test_invalid_outcome_fails_closed(self):
        self.write_export(make_export(outcome="error"))
        self.write_manifest([file_entry(self.root)])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("outcome must be 'succeeded'" in e for e in self.errors_of(registry)))

        self.write_export(make_export(outcome="succeeded"))
        self.write_manifest([file_entry(self.root, outcome="failed")])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("outcome must be 'succeeded'" in e for e in self.errors_of(registry)))

    def test_corrupted_or_modified_evidence_fails_closed(self):
        path = self.write_export()
        entry = file_entry(self.root)
        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        self.write_manifest([entry])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("sha256 mismatch" in e for e in self.errors_of(registry)))

    def test_credential_like_content_fails_closed(self):
        self.write_export(make_export(text="leaked sk-" + "a" * 32))
        self.write_manifest([file_entry(self.root)])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("credential-like content" in e for e in self.errors_of(registry)))

    def test_export_without_tool_calls_fails_closed(self):
        self.write_export(make_export(tools=()))
        self.write_manifest([file_entry(self.root, tool_calls=0, tools=[])])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("no completed tool call" in e for e in self.errors_of(registry)))

    def test_export_without_model_identity_fails_closed(self):
        self.write_export(make_export(include_model=False))
        self.write_manifest([file_entry(self.root)])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("no model identity" in e for e in self.errors_of(registry)))

    def test_unsupported_schema_and_bad_sessions_shape_fail_closed(self):
        self.write_export()
        self.write_manifest([file_entry(self.root)], schema="bayyan.phase36.unknown.v9")
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("schema" in e for e in self.errors_of(registry)))

        self.write_manifest([file_entry(self.root)], schema=auditctl.PHASE36_SCHEMA)
        path = self.root / auditctl.PHASE36_MANIFEST_REL
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["sessions"] = {"not": "a list"}
        path.write_text(json.dumps(payload), encoding="utf-8")
        registry = self.registry()
        self.assertEqual(self.executed(registry), 0)
        self.assertTrue(any("'sessions' must be a list" in e for e in self.errors_of(registry)))

    # -- positive controls and status separation -------------------------
    def test_valid_export_registers_runtime_execution_only(self):
        self.write_export()
        self.write_manifest([file_entry(self.root)])
        registry = self.registry()
        self.assertEqual(self.executed(registry), 1)
        self.assertEqual(self.errors_of(registry), [])
        statuses = registry["by_role"][ROLE]
        self.assertTrue(statuses["AGENT_RUNTIME_EXECUTED"])
        self.assertFalse(statuses["AGENT_PERMISSION_VERIFIED"])
        self.assertEqual(registry["summary"]["POC_LOCALLY_REPRODUCED"], 0)
        self.assertEqual(registry["summary"]["REGRESSION_CONFIRMED"], 0)
        self.assertEqual(registry["summary"]["DEPLOYMENT_RELEVANCE_VERIFIED"], 0)
        self.assertEqual(registry["phase36"]["hashes_verified"], 1)

    def test_permission_status_requires_a_valid_hashed_probe(self):
        self.write_export()
        path = self.root / REL
        probe = {"role": ROLE, "session_id": CHILD, "outcome": "denied_as_expected",
                 "denied_tools": ["shell", "edit"], "evidence_path": REL,
                 "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        self.write_manifest([file_entry(self.root)], probes=[probe])
        registry = self.registry()
        self.assertTrue(registry["by_role"][ROLE]["AGENT_PERMISSION_VERIFIED"])
        self.assertEqual(registry["summary"]["AGENT_PERMISSION_VERIFIED"], 1)
        self.assertFalse(registry["by_role"][ROLE]["POC_LOCALLY_REPRODUCED"]
                         if "POC_LOCALLY_REPRODUCED" in registry["by_role"][ROLE] else False)
        self.assertEqual(registry["summary"]["POC_LOCALLY_REPRODUCED"], 0)

        tampered = dict(probe, sha256="0" * 64)
        self.write_manifest([file_entry(self.root)], probes=[tampered])
        registry = self.registry()
        self.assertFalse(registry["by_role"][ROLE]["AGENT_PERMISSION_VERIFIED"])
        self.assertTrue(any("sha256 mismatch" in e for e in self.errors_of(registry)))

    def test_finding_status_requires_supporting_artifacts(self):
        folder = self.root / "workspaces" / "synthetic-target"
        (folder / "findings").mkdir(parents=True)
        (folder / "notes").mkdir()
        (folder / "findings" / "f-01.md").write_text(
            "# f-01 — fixture\n\n**Status:** LOCALLY_REPRODUCED\n", encoding="utf-8")
        registry = self.registry()
        self.assertEqual(registry["summary"]["POC_LOCALLY_REPRODUCED"], 0)
        self.assertTrue(any("lacks supporting artifacts" in e for e in self.errors_of(registry)))

        (folder / "poc").mkdir()
        (folder / "poc" / "repro.py").write_text("print('control')\n", encoding="utf-8")
        (folder / "notes" / "poc-log.md").write_text("# poc log\n", encoding="utf-8")
        registry = self.registry()
        self.assertEqual(self.errors_of(registry), [])
        self.assertEqual(registry["summary"]["POC_LOCALLY_REPRODUCED"], 1)
        self.assertEqual(registry["summary"]["REGRESSION_CONFIRMED"], 0)

    def test_unregistered_export_is_flagged_not_counted(self):
        self.write_export()
        self.write_manifest([file_entry(self.root)])
        (self.root / "evidence" / "phase36_sessions").mkdir(parents=True, exist_ok=True)
        (self.root / "evidence" / "phase36_sessions" / "ROLE_NAME.json").write_bytes(b"")
        (self.root / "evidence" / "phase36_sessions" / "stray.json").write_text(
            json.dumps(make_export(session_id="ses_stray01")), encoding="utf-8")
        registry = self.registry()
        self.assertEqual(self.executed(registry), 1)
        self.assertTrue(any("not registered in the phase 3.6 manifest" in w
                            for w in registry["warnings"]))
        self.assertFalse(any("ROLE_NAME.json" in w for w in registry["warnings"]))

    def test_shipped_phase36_manifest_is_fully_verified(self):
        registry = auditctl.reconcile_agent_statuses(
            self.roles, [{"role": r, "config_valid": True} for r in sorted(self.roles)], ROOT)
        self.assertTrue(registry["phase36"]["exists"])
        self.assertEqual(registry["phase36"]["schema"], auditctl.PHASE36_SCHEMA)
        self.assertEqual(registry["phase36"]["valid_sessions"], 6)
        self.assertEqual(registry["phase36"]["rejected_sessions"], 0)
        self.assertEqual(self.errors_of(registry), [])
        self.assertEqual(registry["summary"]["AGENT_CONFIG_VALID"], 8)
        self.assertEqual(registry["summary"]["AGENT_RUNTIME_EXECUTED"], 8)
        self.assertEqual(registry["summary"]["AGENT_PERMISSION_VERIFIED"], 0)
        findings = auditctl.load_finding_status_evidence(ROOT)
        self.assertEqual(findings["errors"], [])
        for key in ("POC_LOCALLY_REPRODUCED", "REGRESSION_CONFIRMED", "DEPLOYMENT_RELEVANCE_VERIFIED"):
            self.assertEqual(registry["summary"][key], findings["counts"][key], key)
        self.assertEqual(registry["summary"]["DEPLOYMENT_RELEVANCE_VERIFIED"], 0,
                         "the synthetic lab fixture must never claim production relevance")
        self.assertEqual(registry["status_sequence"], list(auditctl.AGENT_EVIDENCE_STATUSES))
        for record in registry["sessions_by_role"]["poc-validator"]:
            if record["source"] != "phase36":
                continue
            self.assertEqual(record["result"], "PASS")
            self.assertEqual(record["model"], f"{PROVIDER}/{MODEL}")
            self.assertGreaterEqual(record["tool_calls"], 1)
            path = ROOT / record["evidence_path"]
            self.assertTrue(path.is_file())
            self.assertEqual(record["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        sources = {record["source"] for records in registry["sessions_by_role"].values()
                   for record in records}
        self.assertEqual(sources, {"phase35", "phase36"})

    def test_cli_reports_distinct_statuses(self):
        result = subprocess.run([sys.executable, str(ROOT / "auditctl.py"), "agents", "--json"],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["registered"], 8)
        self.assertEqual(report["config_valid"], 8)
        self.assertEqual(report["runtime_tested"], 8)
        summary = report["evidence_registry"]["summary"]
        self.assertEqual(summary["AGENT_RUNTIME_EXECUTED"], 8)
        self.assertEqual(summary["AGENT_PERMISSION_VERIFIED"], 0)
        self.assertEqual(summary["POC_LOCALLY_REPRODUCED"], 0)
        self.assertEqual(report["evidence_registry"]["phase36"]["valid_sessions"], 6)


if __name__ == "__main__":
    unittest.main()

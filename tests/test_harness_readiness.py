"""Offline tests for DeepSeek Harness PATH readiness, no external tools needed."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "harness_readiness.py"
spec = importlib.util.spec_from_file_location("harness_readiness", MODULE_PATH)
assert spec is not None and spec.loader is not None
harness_readiness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness_readiness)


class HarnessReadinessTests(unittest.TestCase):
    def test_all_present(self):
        result = harness_readiness.inspect(lambda name: f"/example/{name}")
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["missing_required"], [])
        self.assertEqual(result["groups"]["evm"]["echidna"], "FOUND")

    def test_missing_required_blocks(self):
        result = harness_readiness.inspect(lambda name: None if name == "node" else "/bin/test")
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["missing_required"], ["node"])

    def test_optional_tool_missing_does_not_block(self):
        result = harness_readiness.inspect(
            lambda name: None if name in ("sqlmap", "mysql", "echidna") else "/bin/test"
        )
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["groups"]["web"]["sqlmap"], "MISSING")
        self.assertEqual(result["groups"]["evm"]["echidna"], "MISSING")

    def test_each_tool_only_listed_once(self):
        names = [n for group in harness_readiness.TOOL_GROUPS.values() for n in group]
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main()

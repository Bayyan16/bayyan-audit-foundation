#!/usr/bin/env python3
"""Passive, offline PATH inventory for a DeepSeek Harness audit workspace.

No shell commands, network access, package installation, or file writes.
"""
from __future__ import annotations

import argparse
import json
import shutil
from typing import Callable

TOOL_GROUPS: dict[str, tuple[str, ...]] = {
    "core": ("git", "python3", "node", "npm", "pnpm", "docker"),
    "evm": ("forge", "cast", "anvil", "slither", "echidna"),
    "solana": ("cargo", "rustc", "solana", "anchor"),
    "web": ("semgrep", "sqlmap", "nuclei", "sqlite3", "psql", "mysql"),
    "dlt": ("go",),
}
REQUIRED = frozenset(("git", "python3", "node"))


def inspect(which: Callable[[str], str | None] = shutil.which) -> dict:
    """Return only tool names and availability; don't expose host paths/secrets."""
    groups: dict[str, dict[str, str]] = {}
    for group, names in TOOL_GROUPS.items():
        groups[group] = {name: "FOUND" if which(name) else "MISSING" for name in names}
    missing_required = sorted(
        name for name in REQUIRED if all(
            group.get(name) != "FOUND" for group in groups.values()
        )
    )
    return {
        "status": "PASS" if not missing_required else "BLOCKED",
        "required": sorted(REQUIRED),
        "missing_required": missing_required,
        "groups": groups,
        "note": "PATH presence only: versions, tool-calling, Docker daemon and sandbox not verified",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print machine-readable status")
    args = parser.parse_args(argv)
    report = inspect()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for group, tools in report["groups"].items():
            print(f"[{group}]")
            for name, status in tools.items():
                print(f"  {status:7} {name}")
        print(f"Overall: {report['status']}")
        print(report["note"])
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())

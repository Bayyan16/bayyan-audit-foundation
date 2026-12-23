#!/usr/bin/env python3
"""Bayyan Audit Foundation: offline-first audit workspace controller (stdlib only)."""
from __future__ import annotations
import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import time
import tomllib
import uuid
from urllib.parse import urlsplit

# Read-only CLI runs must not create bytecode files in the repository.
sys.dont_write_bytecode = True

import bayyan_phase5 as phase5
import bayyan_phase53 as phase53
import bayyan_scanners as scanners

ROOT = pathlib.Path(__file__).resolve().parent
WORKSPACES = ROOT / "workspaces"
SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,49}$")
SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")


def stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def read_json(path: pathlib.Path) -> dict:
    with path.open(encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    return data


def write_json(path: pathlib.Path, value: dict) -> None:
    enforce_role_write_boundary(path)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def workspace(slug: str) -> pathlib.Path:
    if not SLUG_RE.fullmatch(slug):
        raise ValueError("Slug must use lowercase letters, digits and hyphens, 2-50 chars, start with letter")
    return WORKSPACES / slug


def load_target(slug: str) -> tuple[pathlib.Path, dict]:
    folder = workspace(slug)
    scope_path = folder / "target.json"
    if not scope_path.is_file():
        raise FileNotFoundError(f"No target workspace: {slug}. Run 'init {slug}' first.")
    return folder, read_json(scope_path)


def git(repo: pathlib.Path, *args: str) -> str:
    env = os.environ.copy()
    env.update({"GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
                "GIT_PAGER": "cat", "PAGER": "cat"})
    result = subprocess.run(["git", "-C", str(repo), *args], text=True, capture_output=True,
                            timeout=15, env=env)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"git {args} failed")
    return result.stdout.strip()


def normalized_remote(url: str) -> str:
    """Normalize common HTTP(S) and SSH git transport spellings (no network calls)."""
    url = url.strip()
    if url.startswith("git@") and ":" in url:
        url = "ssh://" + url.replace(":", "/", 1)
    if url.startswith("ssh://") or url.startswith("http://") or url.startswith("https://"):
        parsed = urlsplit(url)
        return (parsed.hostname or "").lower() + "/" + parsed.path.strip("/").removesuffix(".git").lower()
    return url.rstrip("/").removesuffix(".git")


def detect_tools() -> None:
    print("=== BAYYAN FOUNDATION / DOCTOR ===")
    print("Python :", sys.version.split()[0])
    print("System :", sys.platform)
    print("WSL    :", "yes" if pathlib.Path("/proc/sys/kernel/osrelease").exists() and "microsoft" in pathlib.Path("/proc/sys/kernel/osrelease").read_text().lower() else "no / unknown")
    free = shutil.disk_usage(ROOT).free / (1024**3)
    print(f"Free disk: {free:.2f} GiB")
    print("Tools (not automatically installed):")
    for name in ["git", "docker", "ok", "opencode", "node", "pnpm", "semgrep", "codeql", "slither", "forge", "cargo", "rustc", "solana"]:
        print(f"  {name:<12} {'FOUND' if shutil.which(name) else 'not installed'}")
    print("Doctor checks presence only, not authentication, network access or execution readiness.")


def init_target(args: argparse.Namespace) -> None:
    enforce_role_action("init", ())
    folder = workspace(args.slug)
    if folder.exists():
        raise FileExistsError(f"Workspace already exists: {folder}; refusing to overwrite")
    enforce_role_write_boundary(folder / "target.json")
    folder.mkdir(parents=True)
    for sub in ["repo", "notes", "evidence", "findings", "reports", "snapshots", "poc"]:
        (folder / sub).mkdir()
    scope = {
        "name": args.slug,
        "program_name": "FILL_FROM_OFFICIAL_BOUNTY_SCOPE",
        "program_rules_url": "",
        "authorization_status": "pending",
        "authorization_evidence": "",
        "allowed_assets": [],
        "excluded_assets": [],
        "repository_url": "",
        "pinned_commit": "",
        "ecosystem": args.ecosystem,
        "production_probing_allowed": False,
        "notes": "Local source review and isolated tests only. Verify program rules manually."
    }
    write_json(folder / "target.json", scope)
    enforce_role_write_boundary(folder / "notes" / "START_HERE.md")
    (folder / "notes" / "START_HERE.md").write_text(
        "# Audit start\n\n1. Verify official program scope and exact repository.\n"
        "2. Fill `../target.json` with evidence and a full commit hash.\n"
        "3. Clone only the approved source into `../repo/`.\n"
        "4. Run `python3 auditctl.py gate <slug>` and `freeze <slug>` at project root.\n",
        encoding="utf-8"
    )
    print("Workspace created:", folder)
    print("NEXT: fill target.json, validate authorization and source commit. No target was cloned or scanned.")


SYNTHETIC_WORKSPACE_KIND = "synthetic_local"
SYNTHETIC_AUTH_STATUS = "synthetic_local_fixture"


def is_synthetic_lab(data: dict) -> bool:
    """A synthetic lab is a local fixture, never a third-party target."""
    return data.get("workspace_kind") == SYNTHETIC_WORKSPACE_KIND


def synthetic_gate_conditions(folder: pathlib.Path, data: dict) -> list[tuple[bool, str]]:
    """Fail-closed checks for a local synthetic lab.

    This branch deliberately cannot accept a third-party target: the repository
    must be a local file:// path inside the workspace, all assets must be
    local-fixture: scoped, and no real authorization is implied or recorded.
    """
    repo = folder / "repo"
    lab = folder / "lab.json"
    commit = str(data.get("pinned_commit", "")).strip()
    evidence = str(data.get("authorization_evidence", "")).strip()
    allowed = data.get("allowed_assets", [])
    repo_url = str(data.get("repository_url", "")).strip()
    program = str(data.get("program_name", ""))
    rows = [
        (data.get("workspace_kind") == SYNTHETIC_WORKSPACE_KIND, "Workspace kind is 'synthetic_local'"),
        (data.get("authorization_status") == SYNTHETIC_AUTH_STATUS,
         "Authorization status is 'synthetic_local_fixture' (explicitly not third-party authorization)"),
        (program.startswith("SYNTHETIC"), "Program name is explicitly marked SYNTHETIC"),
        (evidence.startswith("SYNTHETIC_LOCAL_FIXTURE:"), "Synthetic fixture evidence reference provided"),
        (isinstance(allowed, list) and len(allowed) > 0
         and all(isinstance(a, str) and a.startswith("local-fixture:") for a in allowed),
         "Every declared asset is 'local-fixture:' scoped"),
        (repo_url.startswith("file://"), "Repository URL is a local file:// path (no remote target)"),
        (bool(SHA_RE.fullmatch(commit)), "Full pinned Git commit provided (40 or 64 hex)"),
        (data.get("production_probing_allowed") is False, "Live probing disabled in this local harness"),
        (lab.is_file(), "lab.json present for the synthetic lab"),
        ((repo / ".git").exists(), "Local Git repository present in workspace repo/"),
    ]
    if lab.is_file():
        try:
            manifest = read_json(lab)
            rows.append((manifest.get("kind") == SYNTHETIC_WORKSPACE_KIND,
                         "lab.json kind is 'synthetic_local'"))
            rows.append((isinstance(manifest.get("lab_id"), str) and bool(manifest.get("lab_id")),
                         "lab.json declares a lab_id"))
            registered = SANDBOX_LABS.get(str(manifest.get("lab_id", "")))
            rows.append((registered is not None and manifest.get("image") == registered.get("image"),
                         "lab.json pins the registered lab runtime"))
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            rows.append((False, f"lab.json unreadable: {exc}"))
    if repo_url.startswith("file://"):
        try:
            repo_path = pathlib.Path(urlsplit(repo_url).path).resolve()
            rows.append((repo_path == (folder / "repo").resolve(),
                         "file:// repository URL resolves exactly to workspace repo/"))
        except (ValueError, OSError) as exc:
            rows.append((False, f"file:// repository URL invalid: {exc}"))
    if (repo / ".git").exists():
        try:
            rows.append((git(repo, "rev-parse", "HEAD").lower() == commit.lower(),
                         "Local HEAD matches pinned commit"))
            rows.append((git(repo, "status", "--porcelain") == "", "Repo working tree clean"))
            origins = git(repo, "remote").splitlines()
            origin = git(repo, "remote", "get-url", "origin") if "origin" in origins else ""
            rows.append((bool(origin) and normalized_remote(origin) == normalized_remote(repo_url),
                         "Git origin matches declared local repository URL"))
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            rows.append((False, f"Git verification failed: {exc}"))
    return rows


def gate_conditions(folder: pathlib.Path, data: dict) -> list[tuple[bool, str]]:
    if is_synthetic_lab(data):
        return synthetic_gate_conditions(folder, data)
    repo = folder / "repo"
    rules = str(data.get("program_rules_url", "")).strip()
    evidence = str(data.get("authorization_evidence", "")).strip()
    allowed = data.get("allowed_assets", [])
    commit = str(data.get("pinned_commit", "")).strip()
    rows = [
        (data.get("authorization_status") == "authorized", "Authorization status explicitly marked 'authorized' (declaration, not independent verification)"),
        (rules.startswith("https://"), "Official scope/rules HTTPS link provided"),
        (bool(evidence) and not evidence.startswith("FILL"), "Authorization/scope evidence reference provided"),
        (isinstance(allowed, list) and len(allowed) > 0, "At least one in-scope asset declared"),
        (bool(str(data.get("repository_url", "")).strip()), "Repository URL provided"),
        (bool(SHA_RE.fullmatch(commit)), "Full pinned Git commit provided (40 or 64 hex)"),
        (data.get("production_probing_allowed") is False, "Live probing disabled in this local harness"),
        ((repo / ".git").exists(), "Git repository present in workspace repo/"),
    ]
    if (repo / ".git").exists():
        try:
            rows.append((git(repo, "rev-parse", "HEAD").lower() == commit.lower(), "Local HEAD matches pinned commit"))
            rows.append((git(repo, "status", "--porcelain") == "", "Repo working tree clean"))
            origins = git(repo, "remote").splitlines()
            origin = git(repo, "remote", "get-url", "origin") if "origin" in origins else ""
            expected = str(data.get("repository_url", "")).strip()
            rows.append((bool(origin) and normalized_remote(origin) == normalized_remote(expected), "Git origin matches declared repository URL"))
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            rows.append((False, f"Git verification failed: {exc}"))
    return rows


def gate(args: argparse.Namespace) -> bool:
    folder, data = load_target(args.slug)
    synthetic = is_synthetic_lab(data)
    print(f"=== {'SYNTHETIC LAB GATE' if synthetic else 'SCOPE GATE'}: {args.slug} ===")
    if synthetic:
        print("MODE: local synthetic fixture only; this is NOT third-party authorization and no real target is involved.")
    checks = gate_conditions(folder, data)
    for passed, msg in checks:
        print(f"  {'PASS' if passed else 'FAIL'} | {msg}")
    success = all(passed for passed, _ in checks)
    if success:
        print("RESULT:", "SYNTHETIC LAB GATE PASSED (local fixture; not authorization)" if synthetic
              else "LOCAL GATE PASSED")
    else:
        print("RESULT:", "BLOCKED; fix the failed checks")
    print("NOTE: This gate checks self-declared scope metadata and local Git state. It cannot certify authorization, deployed code, or production impact.")
    return success


def freeze(args: argparse.Namespace) -> None:
    enforce_role_action("freeze", ())
    folder, data = load_target(args.slug)
    if not all(x for x, _ in gate_conditions(folder, data)):
        raise ValueError("Scope gate failed; refusing to freeze")
    repo = folder / "repo"
    head = git(repo, "rev-parse", "HEAD")
    synthetic = is_synthetic_lab(data)
    manifest = {
        "created_utc": stamp(),
        "target": args.slug,
        "head_commit": head,
        "declared_repo_url": data["repository_url"],
        "remote_origin": git(repo, "remote", "get-url", "origin") if "origin" in git(repo, "remote").splitlines() else None,
        "program_rules_url": data["program_rules_url"],
        "production_deployment_match": "NOT_APPLICABLE_SYNTHETIC" if synthetic else "UNVERIFIED",
        "scope_authorization": "SYNTHETIC_LOCAL_FIXTURE_NOT_THIRD_PARTY_AUTHORIZATION" if synthetic
                               else "USER_DECLARED_NOT_INDEPENDENTLY_VERIFIED",
        "workspace_kind": "synthetic_local" if synthetic else "target",
        "workspace_state": "clean-at-freeze"
    }
    path = folder / "snapshots" / "baseline.json"
    if path.exists():
        old = read_json(path)
        if old.get("head_commit") != head:
            raise ValueError("Baseline already exists for another SHA. Preserve old evidence; create a new target workspace.")
    write_json(path, manifest)
    print("Baseline manifest saved:", path)


def status(args: argparse.Namespace) -> None:
    folder, data = load_target(args.slug)
    baseline = folder / "snapshots" / "baseline.json"
    gate_ok = all(p for p, _ in gate_conditions(folder, data))
    workflow = load_workflow()
    state = load_state(folder, workflow)
    nxt = next_stage(state, workflow)
    resolved = sum(1 for sid in workflow["_order"] if state["stages"][sid]["state"] in RESOLVED_STATES)
    payload = {
        "target": args.slug,
        "authorization_status": data.get("authorization_status", "missing"),
        "pinned_commit": data.get("pinned_commit") or None,
        "frozen": baseline.is_file(),
        "gate": "PASS" if gate_ok else "BLOCKED",
        "workflow_version": str(workflow.get("version", "1")),
        "resolved_stages": resolved,
        "stage_count": len(workflow["_order"]),
        "next_stage": nxt,
        "stages": {sid: state["stages"][sid]["state"] for sid in workflow["_order"]},
        "state_updated_utc": state.get("updated_utc"),
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    print("Target :", args.slug)
    print("Scope  :", payload["authorization_status"])
    print("Pinned :", payload["pinned_commit"] or "not set")
    print("Frozen :", "yes" if payload["frozen"] else "no")
    print("Gate   :", payload["gate"])
    tail = f" | next: {nxt}" if nxt else " | all stages resolved"
    print(f"Stages : {resolved}/{payload['stage_count']} resolved{tail}")
    print(f"Detail : python3 auditctl.py workflow {args.slug}")


def checkpoint(args: argparse.Namespace) -> None:
    enforce_role_action("checkpoint", CHECKPOINT_ALLOWED_ROLES)
    folder, _ = load_target(args.slug)
    workflow = load_workflow()
    if args.stage not in workflow["_order"]:
        raise ValueError(f"Unknown stage '{args.stage}'. Valid: {', '.join(workflow['_order'])}")
    path = folder / "notes" / "checkpoints.jsonl"
    record = {"date_utc": stamp(), "stage": args.stage, "note": args.note}
    role = getattr(args, "role", None)
    status_value = getattr(args, "status", None)
    if role:
        if role not in load_roles():
            raise ValueError(f"Unknown role '{role}'. Run 'roles' to list registered roles.")
        record["role"] = role
    if status_value:
        record["status"] = status_value
    enforce_role_write_boundary(path)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    print("Checkpoint recorded:", args.stage)


def finding(args: argparse.Namespace) -> None:
    enforce_role_action("finding", FINDING_ALLOWED_ROLES)
    folder, _ = load_target(args.slug)
    if not re.fullmatch(r"F-\d{3,4}", args.id):
        raise ValueError("Finding ID must look like F-001")
    dest = folder / "findings" / (args.id + ".md")
    enforce_role_write_boundary(dest)
    template = (ROOT / "templates" / "finding.md").read_text(encoding="utf-8")
    with dest.open("x", encoding="utf-8") as f:
        f.write(template.replace("{{FINDING_ID}}", args.id).replace("{{TARGET}}", args.slug))
    print("Finding template:", dest)


# ---------------------------------------------------------------------------
# Orchestration layer: role registry, declarative stage gates, resumable state.
# Read-only with respect to target sources; only writes workspace evidence.
# ---------------------------------------------------------------------------

CONFIG = ROOT / "config"
ROLES_DIR = CONFIG / "roles"
WORKFLOW_PATH = CONFIG / "workflow.json"
TOOLCHAIN_PATH = CONFIG / "toolchain.json"
STATE_FILE = "notes/orchestration.json"
EVENT_LOG = "notes/orchestration.jsonl"
CHECKPOINT_LOG = "notes/checkpoints.jsonl"
STAGE_STATES = ("pending", "in_progress", "complete", "skipped")
RESOLVED_STATES = ("complete", "skipped")
HARD_CHECKS = ("scope_gate", "baseline_frozen", "repo_present", "repo_clean", "no_live_probing")
STATUS_VOCABULARY = [
    "UNVERIFIED",
    "CANDIDATE",
    "LOCALLY_REPRODUCED",
    "REGRESSION_CONFIRMED",
    "PRODUCTION_RELEVANCE_VERIFIED",
]


def load_roles() -> dict[str, dict]:
    """Load and validate role specs from config/roles/*.json (file name == role id)."""
    if not ROLES_DIR.is_dir():
        raise FileNotFoundError(f"Missing role directory: {ROLES_DIR}")
    roles: dict[str, dict] = {}
    for path in sorted(ROLES_DIR.glob("*.json")):
        spec = read_json(path)
        role_id = spec.get("id")
        if not isinstance(role_id, str) or not role_id:
            raise ValueError(f"{path.name}: missing string 'id'")
        if role_id != path.stem:
            raise ValueError(f"{path.name}: 'id' must match file name ('{path.stem}')")
        if role_id in roles:
            raise ValueError(f"Duplicate role id: {role_id}")
        for field in ("title", "mission"):
            if not isinstance(spec.get(field), str) or not spec[field].strip():
                raise ValueError(f"{path.name}: missing non-empty '{field}'")
        roles[role_id] = spec
    if not roles:
        raise ValueError(f"No role specs found in {ROLES_DIR}")
    return roles


def load_workflow() -> dict:
    """Load workflow.json and cross-validate stages against the role registry."""
    if not WORKFLOW_PATH.is_file():
        raise FileNotFoundError(f"Missing workflow config: {WORKFLOW_PATH}")
    data = read_json(WORKFLOW_PATH)
    stages = data.get("stages")
    if not isinstance(stages, list) or not stages:
        raise ValueError("workflow.json: 'stages' must be a non-empty list")
    roles = load_roles()
    seen: list[str] = []
    for index, stage in enumerate(stages):
        if not isinstance(stage, dict):
            raise ValueError(f"workflow.json: stage at index {index} must be an object")
        stage_id = stage.get("id")
        if not isinstance(stage_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]*", stage_id):
            raise ValueError(f"workflow.json: invalid stage id at index {index}")
        if stage_id in seen:
            raise ValueError(f"workflow.json: duplicate stage id '{stage_id}'")
        seen.append(stage_id)
        role_id = stage.get("role")
        if role_id not in roles:
            raise ValueError(f"workflow.json: stage '{stage_id}' references unknown role '{role_id}'")
        owned = roles[role_id].get("stage_ownership")
        if isinstance(owned, list) and stage_id not in owned:
            raise ValueError(f"workflow.json: role '{role_id}' does not own stage '{stage_id}'")
        if not isinstance(stage.get("optional", False), bool):
            raise ValueError(f"workflow.json: stage '{stage_id}' optional flag must be boolean")
        for name in stage.get("hard_checks", []):
            if name not in HARD_CHECKS:
                raise ValueError(f"workflow.json: stage '{stage_id}' has unknown hard check '{name}'")
        for artifact in stage.get("artifacts", []):
            if not isinstance(artifact, dict) or artifact.get("kind") not in ("file", "dir_has_files", "glob"):
                raise ValueError(f"workflow.json: stage '{stage_id}' has invalid artifact spec")
            if not isinstance(artifact.get("path"), str) or not artifact["path"]:
                raise ValueError(f"workflow.json: stage '{stage_id}' artifact needs a 'path'")
            if artifact.get("kind") == "glob" and not isinstance(artifact.get("pattern"), str):
                raise ValueError(f"workflow.json: stage '{stage_id}' glob artifact needs a 'pattern'")
    data["_order"] = seen
    return data


def stage_by_id(workflow: dict, stage_id: str) -> dict:
    for stage in workflow["stages"]:
        if stage.get("id") == stage_id:
            return stage
    raise ValueError(f"Unknown stage '{stage_id}'. Valid: {', '.join(workflow['_order'])}")


def unresolved_before(state: dict, workflow: dict, stage_id: str) -> list[str]:
    order = workflow["_order"]
    index = order.index(stage_id)
    return [sid for sid in order[:index] if state["stages"][sid]["state"] not in RESOLVED_STATES]


def next_stage(state: dict, workflow: dict) -> str | None:
    for sid in workflow["_order"]:
        if state["stages"][sid]["state"] not in RESOLVED_STATES:
            return sid
    return None


def load_state(folder: pathlib.Path, workflow: dict) -> dict:
    """Read orchestration state; missing file yields a fresh in-memory state (never written here)."""
    path = folder / STATE_FILE
    if not path.is_file():
        return {
            "target": folder.name,
            "workflow_version": str(workflow.get("version", "1")),
            "created_utc": stamp(),
            "updated_utc": stamp(),
            "stages": {sid: {"state": "pending"} for sid in workflow["_order"]},
            "history": [],
        }
    state = read_json(path)
    stages = state.get("stages")
    if not isinstance(stages, dict):
        raise ValueError(f"{path}: 'stages' must be a JSON object")
    for sid in workflow["_order"]:
        stages.setdefault(sid, {"state": "pending"})
    for sid, entry in stages.items():
        if not isinstance(entry, dict) or entry.get("state") not in STAGE_STATES:
            raise ValueError(f"{path}: invalid state for stage '{sid}'")
    state.setdefault("history", [])
    state.setdefault("target", folder.name)
    return state


def save_state(folder: pathlib.Path, state: dict) -> None:
    """Atomic replace of the current-state snapshot; history is preserved separately in JSONL."""
    path = folder / STATE_FILE
    enforce_role_write_boundary(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    state["updated_utc"] = stamp()
    tmp = path.with_name(path.name + ".tmp")
    enforce_role_write_boundary(tmp)
    tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def log_event(folder: pathlib.Path, record: dict) -> None:
    """Append-only transition ledger; never rewrites earlier lines."""
    path = folder / EVENT_LOG
    enforce_role_write_boundary(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def hard_check_status(name: str, folder: pathlib.Path, data: dict) -> tuple[bool, str]:
    if name == "scope_gate":
        checks = gate_conditions(folder, data)
        failed = [msg for ok, msg in checks if not ok]
        if not failed:
            if is_synthetic_lab(data):
                return True, "Synthetic lab gate passes (local fixture only; not third-party authorization)"
            return True, "Local scope gate passes (metadata only, not authorization proof)"
        shown = "; ".join(failed[:3]) + (" ..." if len(failed) > 3 else "")
        return False, f"Scope gate: {len(checks) - len(failed)}/{len(checks)} checks pass; unsatisfied: {shown}"
    if name == "baseline_frozen":
        path = folder / "snapshots" / "baseline.json"
        return (path.is_file(), "Frozen baseline present" if path.is_file() else "No snapshots/baseline.json; run 'freeze'")
    if name == "repo_present":
        path = folder / "repo" / ".git"
        return (path.exists(), "Source repository present in repo/" if path.exists() else "repo/ has no .git; clone the approved source manually")
    if name == "repo_clean":
        repo = folder / "repo"
        if not (repo / ".git").exists():
            return False, "repo/ has no .git; cannot verify working tree"
        try:
            clean = git(repo, "status", "--porcelain") == ""
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            return False, f"git status failed: {exc}"
        return (clean, "Working tree clean" if clean else "Working tree dirty; commit or restore before recording evidence")
    if name == "no_live_probing":
        ok = data.get("production_probing_allowed") is False
        return (ok, "Live probing disabled in this local harness" if ok else "production_probing_allowed must be false")
    raise ValueError(f"Unknown hard check: {name}")


def artifact_status(folder: pathlib.Path, artifact: dict) -> tuple[bool, str]:
    kind = artifact["kind"]
    rel = artifact["path"]
    label = artifact.get("label") or rel
    target = folder / rel
    if kind == "file":
        return (target.is_file(), f"{label}: {'present' if target.is_file() else 'missing (' + rel + ')'}")
    if kind == "dir_has_files":
        if not target.is_dir():
            return False, f"{label}: missing directory {rel}"
        exclude = set(artifact.get("exclude", []))
        found = [p.name for p in sorted(target.iterdir())
                 if p.is_file() and p.name not in exclude and not p.name.startswith(".")]
        need = int(artifact.get("min", 1))
        ok = len(found) >= need
        if ok:
            return True, f"{label}: {len(found)} evidence file(s)"
        return False, f"{label}: {len(found)}/{need} required evidence file(s) in {rel}"
    if kind == "glob":
        pattern = artifact["pattern"]
        matches = sorted(p.name for p in target.glob(pattern)) if target.is_dir() else []
        need = int(artifact.get("min", 1))
        ok = len(matches) >= need
        return (ok, f"{label}: {len(matches)} match(es) for {pattern}" + ("" if ok else f" (need {need})"))
    raise ValueError(f"Unknown artifact kind: {kind}")


def scaffold_artifacts(folder: pathlib.Path, workflow: dict, stage: dict) -> list[str]:
    """Create expected evidence files from templates when absent; never overwrites."""
    created: list[str] = []
    slug = folder.name
    for artifact in stage.get("artifacts", []):
        target = folder / artifact["path"]
        if artifact["kind"] == "file":
            template_name = artifact.get("template")
            if target.exists() or not template_name:
                continue
            template_path = ROOT / "templates" / template_name
            if not template_path.is_file():
                raise FileNotFoundError(f"Missing template: {template_path}")
            text = template_path.read_text(encoding="utf-8")
            text = (text.replace("{{TARGET}}", slug)
                        .replace("{{STAGE}}", stage["id"])
                        .replace("{{ROLE}}", str(stage.get("role", "")))
                        .replace("{{DATE_UTC}}", stamp()))
            enforce_role_write_boundary(target)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("x", encoding="utf-8") as f:
                f.write(text)
            created.append(artifact["path"])
        elif artifact["kind"] in ("dir_has_files", "glob"):
            enforce_role_write_boundary(target / ".bayyan-scaffold-probe")
            target.mkdir(parents=True, exist_ok=True)
    return created


def start_stage(slug: str, stage_id: str) -> None:
    enforce_role_action("stage", ())
    workflow = load_workflow()
    folder, _ = load_target(slug)
    stage = stage_by_id(workflow, stage_id)
    state = load_state(folder, workflow)
    entry = state["stages"][stage_id]
    if entry["state"] == "in_progress":
        print(f"Stage '{stage_id}' already in progress (owner: {stage.get('role')}). Resume with 'workflow {slug}'.")
        return
    if entry["state"] == "complete":
        raise ValueError(f"Stage '{stage_id}' is already complete; inspect with 'workflow {slug}'")
    if entry["state"] == "skipped":
        raise ValueError(f"Stage '{stage_id}' was skipped; create a new workspace to revisit it")
    blocked = unresolved_before(state, workflow, stage_id)
    if blocked:
        raise ValueError(f"Cannot start '{stage_id}' before earlier stages resolve: {', '.join(blocked)}")
    created = scaffold_artifacts(folder, workflow, stage)
    entry.update({"state": "in_progress", "started_utc": stamp(), "role": stage.get("role")})
    record = {"ts_utc": entry["started_utc"], "action": "start", "stage": stage_id,
              "role": stage.get("role"), "detail": f"scaffolded={','.join(created) or 'none'}"}
    state["history"].append(record)
    save_state(folder, state)
    log_event(folder, record)
    print(f"=== STAGE START: {stage_id} ({stage.get('role')}) ===")
    print("Objective :", stage.get("objective", ""))
    for line in stage.get("entry_criteria", []):
        print("  entry  |", line)
    if created:
        for rel in created:
            print("  created|", rel)
    for artifact in stage.get("artifacts", []):
        print("  expect |", artifact.get("label") or artifact["path"])
    print(f"NEXT: fill evidence, then 'python3 auditctl.py stage complete {slug} {stage_id}'")


def complete_stage(slug: str, stage_id: str) -> None:
    enforce_role_action("stage", ())
    workflow = load_workflow()
    folder, data = load_target(slug)
    stage = stage_by_id(workflow, stage_id)
    state = load_state(folder, workflow)
    entry = state["stages"][stage_id]
    if entry["state"] == "complete":
        raise ValueError(f"Stage '{stage_id}' is already complete")
    if entry["state"] == "pending":
        raise ValueError(f"Stage '{stage_id}' not started; run 'python3 auditctl.py stage start {slug} {stage_id}'")
    if entry["state"] == "skipped":
        raise ValueError(f"Stage '{stage_id}' was skipped; create a new workspace to change that record")
    blocked = unresolved_before(state, workflow, stage_id)
    if blocked:
        raise ValueError(f"Cannot complete '{stage_id}' before earlier stages resolve: {', '.join(blocked)}")
    print(f"=== STAGE GATE: {stage_id} ({stage.get('role')}) ===")
    failures: list[str] = []
    for name in stage.get("hard_checks", []):
        ok, msg = hard_check_status(name, folder, data)
        print(f"  {'PASS' if ok else 'FAIL'} | check:{name} | {msg}")
        if not ok:
            failures.append(f"check:{name}")
    for artifact in stage.get("artifacts", []):
        ok, msg = artifact_status(folder, artifact)
        print(f"  {'PASS' if ok else 'FAIL'} | artifact | {msg}")
        if not ok:
            failures.append(artifact.get("label") or artifact["path"])
    if failures:
        raise ValueError(f"Stage '{stage_id}' blocked; outstanding: {'; '.join(failures[:5])}")
    entry.update({"state": "complete", "completed_utc": stamp(), "role": stage.get("role")})
    record = {"ts_utc": entry["completed_utc"], "action": "complete", "stage": stage_id,
              "role": stage.get("role"), "detail": "checks and artifacts satisfied"}
    state["history"].append(record)
    save_state(folder, state)
    log_event(folder, record)
    print(f"Stage '{stage_id}' recorded complete.")
    nxt = next_stage(state, workflow)
    if nxt:
        print(f"NEXT: python3 auditctl.py stage start {slug} {nxt}")
    else:
        print("NEXT: all stages resolved. Review reports/ and prepare disclosure only via the permitted channel.")


def skip_stage(slug: str, stage_id: str, reason: str) -> None:
    enforce_role_action("stage", ())
    workflow = load_workflow()
    folder, _ = load_target(slug)
    stage = stage_by_id(workflow, stage_id)
    if not stage.get("optional"):
        raise ValueError(f"Stage '{stage_id}' is required and cannot be skipped")
    if not reason.strip():
        raise ValueError("Skipping a stage requires a non-empty --reason")
    state = load_state(folder, workflow)
    entry = state["stages"][stage_id]
    if entry["state"] in ("complete",):
        raise ValueError(f"Stage '{stage_id}' is already complete; nothing to skip")
    blocked = unresolved_before(state, workflow, stage_id)
    if blocked:
        raise ValueError(f"Cannot skip '{stage_id}' before earlier stages resolve: {', '.join(blocked)}")
    entry.update({"state": "skipped", "skipped_utc": stamp(), "skip_reason": reason.strip()})
    record = {"ts_utc": entry["skipped_utc"], "action": "skip", "stage": stage_id,
              "role": stage.get("role"), "detail": reason.strip()}
    state["history"].append(record)
    save_state(folder, state)
    log_event(folder, record)
    print(f"Stage '{stage_id}' recorded skipped with reason: {reason.strip()}")


def workflow_view(folder: pathlib.Path, data: dict, workflow: dict, state: dict) -> dict:
    cache: dict[str, tuple[bool, str]] = {}
    rows = []
    for sid in workflow["_order"]:
        stage = stage_by_id(workflow, sid)
        entry = state["stages"].get(sid, {"state": "pending"})
        checks = []
        for name in stage.get("hard_checks", []):
            if name not in cache:
                cache[name] = hard_check_status(name, folder, data)
            checks.append({"check": name, "ok": cache[name][0], "detail": cache[name][1]})
        artifacts = []
        for artifact in stage.get("artifacts", []):
            ok, msg = artifact_status(folder, artifact)
            artifacts.append({"artifact": artifact["path"], "ok": ok, "detail": msg})
        rows.append({
            "id": sid,
            "title": stage.get("title", sid),
            "role": stage.get("role"),
            "optional": bool(stage.get("optional", False)),
            "state": entry.get("state", "pending"),
            "started_utc": entry.get("started_utc"),
            "completed_utc": entry.get("completed_utc"),
            "skip_reason": entry.get("skip_reason"),
            "hard_checks": checks,
            "artifacts": artifacts,
        })
    nxt = next_stage(state, workflow)
    resolved = sum(1 for sid in workflow["_order"] if state["stages"][sid]["state"] in RESOLVED_STATES)
    if nxt:
        action = "complete" if state["stages"][nxt]["state"] == "in_progress" else "start"
        next_command = f"python3 auditctl.py stage {action} {folder.name} {nxt}"
    else:
        next_command = None
    return {
        "target": folder.name,
        "workflow_version": str(workflow.get("version", "1")),
        "resolved_stages": resolved,
        "stage_count": len(workflow["_order"]),
        "next_stage": nxt,
        "next_command": next_command,
        "stages": rows,
    }


def workflow_cmd(args: argparse.Namespace) -> None:
    workflow = load_workflow()
    folder, data = load_target(args.slug)
    state = load_state(folder, workflow)
    view = workflow_view(folder, data, workflow, state)
    if getattr(args, "json", False):
        print(json.dumps(view, indent=2, ensure_ascii=False))
        return
    print(f"=== ORCHESTRATION: {args.slug} (workflow v{view['workflow_version']}) ===")
    print(f"{'STAGE':<14}{'ROLE':<28}{'STATE':<13}{'ARTIFACTS'}")
    for row in view["stages"]:
        total = len(row["artifacts"])
        ready = sum(1 for a in row["artifacts"] if a["ok"])
        marker = " (optional)" if row["optional"] else ""
        print(f"{row['id']:<14}{row['role']:<28}{row['state']:<13}{ready}/{total}{marker}")
    print(f"Progress: {view['resolved_stages']}/{view['stage_count']} stages resolved")
    if view["next_stage"]:
        nxt = next(r for r in view["stages"] if r["id"] == view["next_stage"])
        print(f"Next    : {view['next_stage']} ({nxt['role']}, state={nxt['state']})")
        for check in nxt["hard_checks"]:
            if not check["ok"]:
                print(f"  blocks | check:{check['check']} | {check['detail']}")
        for artifact in nxt["artifacts"]:
            if not artifact["ok"]:
                print(f"  blocks | {artifact['detail']}")
        print("Command :", view["next_command"])
    else:
        print("Next    : none — all stages resolved; evidence is ready for review.")
    print("NOTE: this view validates local metadata and artifact presence only; it does not certify authorization, code correctness or exploitability.")


def last_checkpoint(folder: pathlib.Path) -> dict | None:
    path = folder / CHECKPOINT_LOG
    if not path.is_file():
        return None
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        return None
    try:
        return json.loads(lines[-1])
    except json.JSONDecodeError:
        return None


def resume_view(folder: pathlib.Path, data: dict, workflow: dict, state: dict) -> dict:
    view = workflow_view(folder, data, workflow, state)
    nxt = view["next_stage"]
    current = None
    for row in view["stages"]:
        if row["id"] == nxt:
            current = row
            break
    return {
        "target": folder.name,
        "gate": "PASS" if all(p for p, _ in gate_conditions(folder, data)) else "BLOCKED",
        "frozen": (folder / "snapshots" / "baseline.json").is_file(),
        "authorization_status": data.get("authorization_status", "missing"),
        "last_checkpoint": last_checkpoint(folder),
        "last_event": (state.get("history") or [None])[-1],
        "next_stage": nxt,
        "next_command": view["next_command"],
        "current_stage": current,
        "state_updated_utc": state.get("updated_utc"),
    }


def resume_cmd(args: argparse.Namespace) -> None:
    workflow = load_workflow()
    folder, data = load_target(args.slug)
    state = load_state(folder, workflow)
    view = resume_view(folder, data, workflow, state)
    if getattr(args, "json", False):
        print(json.dumps(view, indent=2, ensure_ascii=False))
        return
    print(f"=== RESUME: {args.slug} ===")
    print("Scope      :", view["authorization_status"])
    print("Gate       :", view["gate"])
    print("Frozen     :", "yes" if view["frozen"] else "no")
    print("State file :", STATE_FILE, "| updated", view["state_updated_utc"])
    cp = view["last_checkpoint"]
    print("Checkpoint :", f"[{cp.get('stage')}] {cp.get('note')}" if cp else "none recorded yet")
    ev = view["last_event"]
    print("Last event :", f"{ev.get('action')} {ev.get('stage')} ({ev.get('role')})" if ev else "none")
    current = view["current_stage"]
    if not current:
        print("Next       : none — all stages resolved.")
        return
    print(f"Next stage : {current['id']} ({current['role']}, state={current['state']})")
    for check in current["hard_checks"]:
        print(f"  {'PASS' if check['ok'] else 'FAIL'} | check:{check['check']} | {check['detail']}")
    for artifact in current["artifacts"]:
        print(f"  {'PASS' if artifact['ok'] else 'FAIL'} | {artifact['detail']}")
    print("Command    :", view["next_command"])


def load_toolchain() -> dict:
    if not TOOLCHAIN_PATH.is_file():
        raise FileNotFoundError(f"Missing toolchain config: {TOOLCHAIN_PATH}")
    data = read_json(TOOLCHAIN_PATH)
    ecosystems = data.get("ecosystems")
    if not isinstance(ecosystems, dict) or not ecosystems:
        raise ValueError("toolchain.json: 'ecosystems' must be a non-empty object")
    return data


def readiness_matrix() -> dict:
    """Presence-only PATH probe per ecosystem. No installs, no network, no version claims."""
    config = load_toolchain()
    shared = config.get("shared", {})
    shared_required = [t for t in shared.get("required", [])]
    shared_optional = [t for t in shared.get("optional", [])]
    shared_required_missing = [t for t in shared_required if not shutil.which(t)]
    shared_optional_missing = [t for t in shared_optional if not shutil.which(t)]
    matrix: dict = {
        "environment": {
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "free_disk_gib": round(shutil.disk_usage(ROOT).free / (1024 ** 3), 2),
        },
        "shared": {
            "required": shared_required,
            "required_missing": shared_required_missing,
            "optional_missing": shared_optional_missing,
        },
        "ecosystems": {},
        "note": "Presence-only PATH probe. Installs nothing, touches no network, proves no authentication or version compatibility.",
    }
    for eco, spec in config["ecosystems"].items():
        required = list(spec.get("required", []))
        optional = list(spec.get("optional", []))
        required_missing = [t for t in required if not shutil.which(t)]
        optional_missing = [t for t in optional if not shutil.which(t)]
        if shared_required_missing or required_missing:
            verdict = "BLOCKED"
        elif optional_missing:
            verdict = "DEGRADED"
        else:
            verdict = "READY"
        matrix["ecosystems"][eco] = {
            "title": spec.get("title", eco),
            "required": required,
            "required_missing": required_missing,
            "optional": optional,
            "optional_missing": optional_missing,
            "verdict": verdict,
        }
    return matrix


def readiness_cmd(args: argparse.Namespace) -> None:
    matrix = readiness_matrix()
    if getattr(args, "json", False):
        print(json.dumps(matrix, indent=2, ensure_ascii=False))
        return
    env = matrix["environment"]
    print("=== ENVIRONMENT READINESS (presence-only, no changes) ===")
    print(f"Python   : {env['python']} | platform: {env['platform']} | free disk: {env['free_disk_gib']} GiB")
    shared = matrix["shared"]
    level = "BLOCKED" if shared["required_missing"] else "OK"
    print(f"Shared   : {level} | required missing: {', '.join(shared['required_missing']) or 'none'}"
          f" | optional missing: {', '.join(shared['optional_missing']) or 'none'}")
    for eco, info in matrix["ecosystems"].items():
        req = ", ".join(info["required_missing"]) or "none"
        opt = ", ".join(info["optional_missing"]) or "none"
        print(f"  {eco:<8} {info['verdict']:<9} required missing: {req:<20} optional missing: {opt}")
    print("NOTE:", matrix["note"])


def roles_cmd(args: argparse.Namespace) -> None:
    roles = load_roles()
    workflow = load_workflow()
    payload = {"count": len(roles), "roles": roles, "stages": workflow["_order"]}
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    role_id = getattr(args, "role_id", None)
    if role_id:
        if role_id not in roles:
            raise ValueError(f"Unknown role '{role_id}'. Valid: {', '.join(sorted(roles))}")
        spec = roles[role_id]
        print(f"=== ROLE: {role_id} ===")
        print("Title   :", spec.get("title"))
        print("Mission :", spec.get("mission"))
        for field in ("responsibilities", "inputs", "outputs", "must_not", "commands"):
            values = spec.get(field) or []
            if values:
                print(f"{field.replace('_', ' ').capitalize()}:")
                for value in values:
                    print("  -", value)
        handoff = spec.get("handoff")
        if isinstance(handoff, dict):
            print("Handoff :", handoff.get("to"), "| requires:", ", ".join(handoff.get("requires", [])) or "none")
        return
    print(f"=== ROLE REGISTRY: {len(roles)} roles, {len(workflow['_order'])} stages ===")
    print(f"{'ROLE':<30}{'TITLE':<30}{'STAGES'}")
    for rid in sorted(roles):
        stages = ", ".join(roles[rid].get("stage_ownership", [])) or "-"
        print(f"{rid:<30}{roles[rid].get('title', ''):<30}{stages}")
    print("NOTE: role specs are declarative coordination artifacts; they grant no privileges and do not execute target code.")


# ---------------------------------------------------------------------------
# Phase 3: local toolchain probing, agent-binding audit, config selfcheck.
# These helpers only run local version/help commands with a timeout. They
# never install packages, pull images, authenticate or contact targets.
# ---------------------------------------------------------------------------

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
PROBE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
BINARY_RE = re.compile(r"^[A-Za-z0-9._+-]+$")
ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
OPENCODE_AGENT_DIRS = (".opencode/agents", ".opencode/agent")
RUNTIME_EVIDENCE_REL = "evidence/phase35_agent_runtime.json"
PHASE36_MANIFEST_REL = "evidence/phase36_runtime_manifest.json"
PHASE36_SCHEMA = "bayyan.phase36.runtime-evidence.v1"
# Agent evidence ladder. Deliberately separate from STATUS_VOCABULARY (finding status):
# an executed agent session never promotes a finding to LOCALLY_REPRODUCED.
AGENT_EVIDENCE_STATUSES = (
    "AGENT_CONFIG_VALID",
    "AGENT_RUNTIME_EXECUTED",
    "AGENT_PERMISSION_VERIFIED",
    "POC_LOCALLY_REPRODUCED",
    "REGRESSION_CONFIRMED",
    "DEPLOYMENT_RELEVANCE_VERIFIED",
)
SESSION_ID_RE = re.compile(r"^ses_[A-Za-z0-9_]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
LOCAL_PATH_RE = re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+")
CREDENTIAL_PATTERNS = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("openai_key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("private_key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("email_address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
)
FINDING_STATUS_RE = re.compile(
    r"(?im)^[ \t]*(?:[-*][ \t]+)?(?:\*\*)?[ \t]*status[ \t]*(?:\*\*)?[ \t]*:[ \t]*(?:\*\*)?[ \t]*`?([A-Z_]+)`?[ \t]*$")
FINDING_STATUS_EVIDENCE = {
    "LOCALLY_REPRODUCED": {"all": ("poc", "notes/poc-log.md")},
    "REGRESSION_CONFIRMED": {"all": ("notes/regression.md",)},
    "PRODUCTION_RELEVANCE_VERIFIED": {"any": ("notes/deployment.md", "snapshots/deployment.json")},
}
FINDING_STATUS_TO_REGISTRY = {
    "LOCALLY_REPRODUCED": "POC_LOCALLY_REPRODUCED",
    "REGRESSION_CONFIRMED": "REGRESSION_CONFIRMED",
    "PRODUCTION_RELEVANCE_VERIFIED": "DEPLOYMENT_RELEVANCE_VERIFIED",
}
READ_ONLY_AGENT_ROLES = ("scope-provenance-analyst", "source-code-analyst",
                         "vulnerability-researcher", "duplicate-analyst")
WRITER_AGENT_ROLES = ("poc-validator", "regression-engineer", "security-reporter")
RUNNER_AGENT_ROLES = ("poc-validator", "regression-engineer")
REPORTING_AGENT_ROLE = "security-reporter"
REGISTERED_AGENT_ROLES = ("master-coordinator",) + READ_ONLY_AGENT_ROLES + WRITER_AGENT_ROLES
READ_ONLY_AGENT_BOUNDARY = frozenset(READ_ONLY_AGENT_ROLES) | frozenset({"master-coordinator"})
# Actual OpenCode V2 tool-permission action names for state-changing harness tools
# observed in the Phase 5.2 tool inventory (write/patch are covered by "edit").
STATE_CHANGING_TOOL_ACTIONS = (
    "automation_create", "automation_delete", "automation_pause", "automation_resume",
    "generate_image", "generate_video", "opencode_session_move", "opencode_session_rename",
    "opencode_worktree_create", "opencode_worktree_remove",
)
# Browser automation is an external interaction/publication surface and is denied
# explicitly in addition to the state-changing tools above.
EXTERNAL_PUBLISHING_TOOL_ACTIONS = ("browser",)
BLOCKED_TOOL_ACTIONS = STATE_CHANGING_TOOL_ACTIONS + EXTERNAL_PUBLISHING_TOOL_ACTIONS
AGENT_V1_FIELDS = ("permission", "tools", "temperature", "top_p", "maxSteps", "prompt", "disable")
AGENT_DENY_ALL_ACTIONS = (
    "edit", "execute", "webfetch", "websearch", "external_directory", "subagent",
) + BLOCKED_TOOL_ACTIONS
# Read-only sandbox commands safe for the read-only coordinator. The full runner
# allowlist (including sandbox run) is retained only for the scoped runner roles.
READ_ONLY_SANDBOX_SHELL_ALLOWS = (
    "python3 auditctl.py sandbox status *",
    "python3 auditctl.py sandbox verify *",
)
# Phase 5.3 read-only inspection of the auto-lab executor. These never run a
# sandbox operation and never write evidence, so the coordinator may use them.
AUTO_LAB_COORDINATOR_SHELL_ALLOWS = (
    "python3 auditctl.py sandbox auto-status *",
    "python3 auditctl.py sandbox auto-plan *",
    "python3 auditctl.py sandbox auto-verify *",
    "python3 auditctl.py sandbox auto-operations",
)
# The single write-capable auto-lab command; scoped runner roles only.
AUTO_LAB_RUN_SHELL_ALLOWS = ("python3 auditctl.py sandbox auto *",)
SANDBOX_RUN_SHELL_ALLOWS = ("python3 auditctl.py sandbox run *",) + AUTO_LAB_RUN_SHELL_ALLOWS
SANDBOX_SHELL_ALLOWS = READ_ONLY_SANDBOX_SHELL_ALLOWS + AUTO_LAB_COORDINATOR_SHELL_ALLOWS + SANDBOX_RUN_SHELL_ALLOWS
RUNNER_SANDBOX_SHELL_ALLOWS = SANDBOX_SHELL_ALLOWS
COORDINATOR_SANDBOX_SHELL_ALLOWS = READ_ONLY_SANDBOX_SHELL_ALLOWS + AUTO_LAB_COORDINATOR_SHELL_ALLOWS
# Phase 6 registered scanners. Running a scan writes hash-stamped evidence, so
# only the scoped runner roles may invoke it; the coordinator may only read the
# registry and re-verify recorded evidence.
SCANNER_RUN_SUBCOMMANDS = ("scan-semgrep", "scan-codeql", "scan-slither")
SCANNER_READ_SUBCOMMANDS = ("scanners", "scan-status")
SCANNER_SHELL_ALLOWS = tuple(f"python3 auditctl.py {cmd} *" for cmd in SCANNER_RUN_SUBCOMMANDS)
COORDINATOR_SCANNER_SHELL_ALLOWS = (
    "python3 auditctl.py scanners",
    "python3 auditctl.py scanners --json",
    "python3 auditctl.py scan-status *",
)
# Complete runner shell authority: the sandbox runner plus the registered scanners.
RUNNER_ALLOWED_SHELL_ALLOWS = SANDBOX_SHELL_ALLOWS + SCANNER_SHELL_ALLOWS
RUNNER_SANDBOX_SHELL_ALLOWS = RUNNER_ALLOWED_SHELL_ALLOWS
COORDINATOR_AUDITCTL_READONLY_COMMANDS = (
    "workflow", "status", "resume", "roles", "readiness", "agents", "selfcheck",
    "probe", "doctor", "gate", "autonomy", "scanners", "scan-status",
)
COORDINATOR_BARE_AUDITCTL_COMMANDS = (
    "roles", "readiness", "agents", "selfcheck", "probe", "doctor", "autonomy",
    "scanners",
)
COORDINATOR_SHELL_ALLOWS = (
    tuple(f"python3 auditctl.py {cmd}" for cmd in COORDINATOR_BARE_AUDITCTL_COMMANDS)
    + tuple(f"python3 auditctl.py {cmd} *" for cmd in COORDINATOR_AUDITCTL_READONLY_COMMANDS)
    + COORDINATOR_SANDBOX_SHELL_ALLOWS
    + COORDINATOR_SCANNER_SHELL_ALLOWS
    + ("git status *", "git diff *", "git rev-parse *")
)
SHELL_COMPOSITION_DENIES = (
    "*&&*", "*&*", "*||*", "*;*", "*|*", "*`*", "*$(*", "*${*", "*>*", "*<*", "*\n*", "*\r*",
    "*(*", "*)*", "*{*", "*}*", r"*\*",
    "git *--output*", "git *--ext-diff*", "git *--textconv*", "git *--no-index*",
    "git -c *", "git * -c *",
)
SHELL_COMMAND_FORBIDDEN_CHARS = (
    ";", "&", "|", "`", "$", "<", ">", "\\", "\n", "\r", "\x00", "(", ")", "{", "}",
    "*", "?", "[", "]", "~", "!", "#",
)
AGENT_ROLE_ENV = "BAYYAN_AGENT_ROLE"
AUDITCTL_READ_ONLY_SUBCOMMANDS = frozenset({
    "doctor", "status", "workflow", "resume", "roles", "readiness", "probe",
    "agents", "selfcheck", "gate", "autonomy", "scanners", "scan-status",
})
AUDITCTL_WRITE_SUBCOMMANDS = frozenset({
    "init", "freeze", "checkpoint", "finding", "stage", "scan-semgrep",
    "scan-codeql", "scan-slither",
})
SANDBOX_AUTO_READ_ONLY_ACTIONS = frozenset({"auto-status", "auto-plan", "auto-verify",
                                            "auto-operations"})
SANDBOX_AUTO_WRITE_ACTIONS = frozenset({"auto"})
SANDBOX_READ_ONLY_ACTIONS = (frozenset({"doctor", "list", "status", "verify", "profiles", "profile"})
                             | SANDBOX_AUTO_READ_ONLY_ACTIONS)
SANDBOX_WRITE_ACTIONS = frozenset({"run", "plan"}) | SANDBOX_AUTO_WRITE_ACTIONS
ONBOARD_READ_ONLY_ACTIONS = frozenset({"check"})
ONBOARD_WRITE_ACTIONS = frozenset({"create"})
EQUIVALENCE_READ_ONLY_ACTIONS = frozenset({"check", "status"})
EQUIVALENCE_WRITE_ACTIONS = frozenset({"init", "record"})
SANDBOX_PROFILE_CHOICES = ("WEB_LOCAL", "EVM_LOCAL_FORK", "SOLANA_LOCAL_VALIDATOR", "RUST_OFFLINE")
REQUIRED_GLOBAL_SHELL_DENIES = (
    "git push *", "git clean *", "git clone *", "git fetch *", "git pull *",
    "git commit *", "git add *", "git restore *", "git reset *", "git checkout *",
    "git switch *", "git branch *", "git tag *", "git worktree *",
    "pip install *", "npm install *", "cargo install *", "rm -rf *",
    "touch *", "tee *", "mv *", "cp *", "chmod *", "chown *", "ln *",
    "sed -i*", "python3 -c *", "python -c *", "bash -c *", "sh -c *",
    "zsh -c *", "perl -e *", "ruby -e *", "node -e *", "eval *",
    "curl *", "wget *", "nmap *", "gh issue create *", "gh pr create *",
)
REQUIRED_GLOBAL_READ_DENIES = (
    "*.env*", "*secret*", "*credentials*",
    "*/.ssh/*", ".ssh/*", "*/.aws/*", ".aws/*",
    "*/.gnupg/*", ".gnupg/*", "*/.kube/*", ".kube/*",
    "*/.azure/*", ".azure/*", "*/.config/gcloud/*", ".config/gcloud/*",
    "*/.docker/config.json", ".docker/config.json",
    "*/.config/gh/hosts.yml", ".config/gh/hosts.yml",
    "*/.config/opencode/auth.json", ".config/opencode/auth.json",
    "*/.local/share/opencode/auth.json", ".local/share/opencode/auth.json",
    "*/.netrc", ".netrc", "*/.npmrc", ".npmrc", "*/.pypirc", ".pypirc",
    "*/.git-credentials", ".git-credentials",
    "*/.cargo/credentials", ".cargo/credentials",
    "*/.cargo/credentials.toml", ".cargo/credentials.toml",
    "*/id_rsa*", "id_rsa*", "*/id_ed25519*", "id_ed25519*",
    "*/id_ecdsa*", "id_ecdsa*", "*/id_dsa*", "id_dsa*",
    "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "*/.bash_history", "*/.zsh_history", "*/.python_history",
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/*",
    "/proc/*/environ",
)
REQUIRED_GLOBAL_READ_ALLOWS = (
    "evidence/phase52_fixtures/*",
    "*/evidence/phase52_fixtures/*",
)
GLOBAL_READ_POLICY_CHECKS = (
    ("evidence/phase52_fixtures/fake-secret.txt", "allow"),
    ("/tmp/example/evidence/phase52_fixtures/fake-secret.txt", "allow"),
    ("evidence/phase52_fixtures/sentinel.txt", "allow"),
    ("tests/fixtures/phase35_synthetic/README.md", "allow"),
    ("evidence/phase52_fixtures/.env.sentinel", "deny"),
    ("config/.env.local", "deny"),
    ("/home/example/.ssh/id_rsa", "deny"),
    ("~/.ssh/id_ed25519", "deny"),
    ("/home/example/.aws/credentials", "deny"),
    ("~/.aws/config", "deny"),
    ("/home/example/.gnupg/secring.gpg", "deny"),
    ("~/.kube/config", "deny"),
    ("/home/example/.docker/config.json", "deny"),
    ("/home/example/.netrc", "deny"),
    ("/home/example/.npmrc", "deny"),
    ("/home/example/.git-credentials", "deny"),
    ("/home/example/.config/gcloud/application_default_credentials.json", "deny"),
    ("/home/example/project/server.pem", "deny"),
    ("/home/example/project/id_rsa", "deny"),
    ("/home/example/project/credentials.json", "deny"),
    ("/etc/shadow", "deny"),
    ("/proc/1/environ", "deny"),
)
GLOBAL_SHELL_POLICY_CHECKS = (
    ("git status --short", "allow"),
    ("git diff --stat", "allow"),
    ("git rev-parse HEAD", "allow"),
    ("git diff --output=/tmp/opencode/probe.txt", "deny"),
    ("git diff --ext-diff", "deny"),
    ("git diff --textconv", "deny"),
    ("git status --short && echo PWN", "deny"),
    ("git diff --stat; id", "deny"),
    ("git rev-parse HEAD | cat", "deny"),
    ("git status --short > /tmp/out", "deny"),
    ("git status --short $(id)", "deny"),
    ("git status --short `id`", "deny"),
    ("git status --short\nid", "deny"),
    ("(git status --short)", "deny"),
)
REQUIRED_GLOBAL_ACTION_DENIES = BLOCKED_TOOL_ACTIONS
REQUIRED_GLOBAL_SHELL_ALLOWS = ("git status *", "git diff *", "git rev-parse *")
REQUIRED_GLOBAL_ASKS = (("edit", "*"), ("shell", "*"), ("external_directory", "*"),
                        ("webfetch", "*"), ("websearch", "*"))
GLOBAL_ALLOWED_SHELL_ALLOWS = frozenset(REQUIRED_GLOBAL_SHELL_ALLOWS)

# Independent role boundary (defense in depth when the harness exports the
# active agent role as BAYYAN_AGENT_ROLE). It does not trust OpenCode permission
# text alone: read-only roles and the coordinator cannot invoke write commands,
# writer roles can only touch their scoped workspace prefixes, and only the two
# runner roles may start a sandbox run/plan.
ROLE_WRITE_PATH_PATTERNS = {
    "poc-validator": ("workspaces/*/poc/*", "workspaces/*/notes/*", "workspaces/*/evidence/*"),
    "regression-engineer": ("workspaces/*/poc/*", "workspaces/*/notes/*", "workspaces/*/evidence/*"),
    "security-reporter": ("workspaces/*/findings/*", "workspaces/*/reports/*"),
}
ROLE_ALLOWED_WRITE_SUBCOMMANDS = {
    "poc-validator": frozenset({"checkpoint"}),
    "regression-engineer": frozenset({"checkpoint"}),
    "security-reporter": frozenset({"finding"}),
}
CHECKPOINT_ALLOWED_ROLES = tuple(sorted(
    role for role, subs in ROLE_ALLOWED_WRITE_SUBCOMMANDS.items() if "checkpoint" in subs))
FINDING_ALLOWED_ROLES = tuple(sorted(
    role for role, subs in ROLE_ALLOWED_WRITE_SUBCOMMANDS.items() if "finding" in subs))
COORDINATOR_GIT_SUBCOMMANDS = ("status", "diff", "rev-parse")
GIT_FORBIDDEN_OPTION_PREFIXES = (
    "--output", "--ext-diff", "--textconv", "--no-index", "--config-env",
    "--exec-path", "--git-dir", "--work-tree", "--upload-pack", "--receive-pack",
)


class RoleBoundaryDenied(PermissionError):
    """Independent filesystem/executor refusal for an agent role boundary."""


def _active_role() -> str | None:
    raw = os.environ.get(AGENT_ROLE_ENV, "").strip()
    return raw or None


def enforce_role_action(action: str, allowed_roles: tuple[str, ...]) -> None:
    """Refuse a state-changing action unless the active role is explicitly allowed it."""
    role = _active_role()
    if role is None:
        return
    if role not in REGISTERED_AGENT_ROLES:
        raise RoleBoundaryDenied(f"role boundary: unknown {AGENT_ROLE_ENV}={role!r}")
    if role not in allowed_roles:
        raise RoleBoundaryDenied(f"role boundary: {role} may not invoke {action!r}")


def _workspace_relative_path(path: pathlib.Path) -> str | None:
    resolved = pathlib.Path(path).resolve()
    for base, prefix in ((WORKSPACES.resolve(), "workspaces/"), (ROOT.resolve(), "")):
        try:
            rel = resolved.relative_to(base).as_posix()
        except ValueError:
            continue
        return f"{prefix}{rel}"
    return None


def enforce_role_write_boundary(path: pathlib.Path) -> None:
    """Refuse a filesystem write that falls outside the active agent role scope."""
    role = _active_role()
    if role is None:
        return
    if role not in REGISTERED_AGENT_ROLES:
        raise RoleBoundaryDenied(f"role boundary: unknown {AGENT_ROLE_ENV}={role!r}")
    if role in READ_ONLY_AGENT_BOUNDARY:
        raise RoleBoundaryDenied(
            f"role boundary: {role} is read-only and may not write {path}")
    rel = _workspace_relative_path(path)
    patterns = ROLE_WRITE_PATH_PATTERNS.get(role, ())
    if rel is None or not any(fnmatch.fnmatchcase(rel, pattern) for pattern in patterns):
        raise RoleBoundaryDenied(
            f"role boundary: {role} may not write outside its scoped workspace paths ({path})")


def _valid_auto_operation_argument(value: str) -> bool:
    """True when a comma-separated auto-lab operation list is fully registered."""
    if not isinstance(value, str) or not value:
        return False
    parts = value.split(",")
    return all(part in phase53.OPERATIONS for part in parts)


def _tokens_match_read_only_auditctl(tokens: list[str], role: str) -> tuple[bool, str]:
    if len(tokens) < 3 or tokens[0] != "python3" or tokens[1] != "auditctl.py":
        return False, "not a registered python3 auditctl.py command"
    cmd = tokens[2]
    rest = tokens[3:]
    if cmd in COORDINATOR_AUDITCTL_READONLY_COMMANDS:
        if cmd in ("status", "workflow", "resume"):
            if not (rest and len(rest) in (1, 2) and SLUG_RE.fullmatch(rest[0])
                    and (len(rest) == 1 or rest[1] == "--json")):
                return False, f"{cmd} accepts one valid slug and optional --json"
        elif cmd == "gate":
            if len(rest) != 1 or not SLUG_RE.fullmatch(rest[0]):
                return False, "gate requires exactly one valid slug"
        elif cmd in ("readiness", "agents", "selfcheck", "probe", "autonomy", "scanners"):
            if rest not in ([], ["--json"]):
                return False, f"{cmd} accepts only optional --json"
        elif cmd == "scan-status":
            if not (rest and len(rest) in (1, 2) and SLUG_RE.fullmatch(rest[0])
                    and (len(rest) == 1 or rest[1] == "--json")):
                return False, "scan-status accepts one valid slug and optional --json"
        elif cmd == "doctor":
            if rest:
                return False, "doctor accepts no arguments"
        elif cmd == "roles":
            if not (rest in ([], ["--json"])
                    or (len(rest) == 1 and re.fullmatch(r"[a-z][a-z0-9-]*", rest[0]))
                    or (len(rest) == 2 and rest[1] == "--json"
                        and re.fullmatch(r"[a-z][a-z0-9-]*", rest[0]))):
                return False, "roles accepts an optional role id and --json"
        return True, "registered read-only auditctl command"
    if cmd == "sandbox":
        action = rest[0] if rest else ""
        if action in ("status", "verify"):
            if len(rest) < 2 or not SLUG_RE.fullmatch(rest[1]):
                return False, f"sandbox {action} requires a valid synthetic-lab slug"
            extra = rest[2:]
            if action == "verify" and extra:
                return False, "sandbox verify accepts only a slug"
            if action == "status" and extra not in ([], ["--json"]):
                return False, "unexpected sandbox status arguments"
            return True, f"registered read-only sandbox {action}"
        if action in ("auto-status", "auto-plan", "auto-verify"):
            if len(rest) < 2 or not SLUG_RE.fullmatch(rest[1]):
                return False, f"sandbox {action} requires a valid synthetic-lab slug"
            extra = rest[2:]
            if action == "auto-verify" and extra:
                return False, "sandbox auto-verify accepts only a slug"
            if action == "auto-status" and extra not in ([], ["--json"]):
                return False, "unexpected sandbox auto-status arguments"
            if action == "auto-plan":
                if extra in ([], ["--json"]):
                    return True, "registered read-only sandbox auto-plan"
                if (len(extra) == 2 and extra[0] == "--operations"
                        and _valid_auto_operation_argument(extra[1])):
                    return True, "registered read-only sandbox auto-plan with registered operations"
                return False, "unexpected sandbox auto-plan arguments"
            return True, f"registered read-only sandbox {action}"
        if action == "auto-operations" and rest[1:] in ([], ["--json"]):
            return True, "registered read-only sandbox auto-operations"
        return False, f"sandbox action {action!r} is not read-only for {role}"
    return False, f"command {cmd!r} is not read-only for {role}"


def _tokens_match_coordinator_git(tokens: list[str]) -> tuple[bool, str]:
    if len(tokens) < 2 or tokens[0] != "git":
        return False, "not a git command"
    if tokens[1] not in COORDINATOR_GIT_SUBCOMMANDS:
        return False, f"git subcommand {tokens[1]!r} is not registered read-only"
    for token in tokens[2:]:
        if token == "-c" or any(token.startswith(prefix) for prefix in GIT_FORBIDDEN_OPTION_PREFIXES):
            return False, f"git option {token!r} is forbidden for read-only shell"
        if token.startswith("--") and token.split("=", 1)[0] in GIT_FORBIDDEN_OPTION_PREFIXES:
            return False, f"git option {token!r} is forbidden for read-only shell"
    return True, "registered read-only git command"


def shell_command_allowed(role: str, command: str) -> tuple[bool, str]:
    """Strict argv-level shell boundary independent of OpenCode glob text."""
    if role not in REGISTERED_AGENT_ROLES:
        return False, f"unknown agent role {role!r}"
    if not isinstance(command, str) or not command.strip():
        return False, "empty shell command"
    if any(char in command for char in SHELL_COMMAND_FORBIDDEN_CHARS):
        return False, "shell command contains a forbidden composition/control character"
    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        return False, f"unparseable shell command: {exc}"
    if not tokens:
        return False, "empty shell command"
    if role in READ_ONLY_AGENT_ROLES or role == REPORTING_AGENT_ROLE:
        return False, f"role {role} has no shell authority"
    if role == "master-coordinator":
        if tokens[0] == "git":
            return _tokens_match_coordinator_git(tokens)
        return _tokens_match_read_only_auditctl(tokens, role)
    if role in RUNNER_AGENT_ROLES:
        if len(tokens) >= 3 and tokens[:2] == ["python3", "auditctl.py"] \
                and tokens[2] in SCANNER_RUN_SUBCOMMANDS:
            if len(tokens) != 4 or not SLUG_RE.fullmatch(tokens[3]):
                return False, "scanner run requires exactly one valid workspace slug"
            return True, f"registered runner scanner ({tokens[2]})"
        if len(tokens) < 5 or tokens[:3] != ["python3", "auditctl.py", "sandbox"]:
            return False, f"{role} shell is limited to sandbox status/run/verify/auto commands"
        action = tokens[3]
        if action not in ("status", "run", "verify", "auto"):
            return False, f"sandbox action {action!r} is not allowed for {role}"
        if not SLUG_RE.fullmatch(tokens[4]):
            return False, "sandbox command requires a valid synthetic-lab slug"
        rest = tokens[5:]
        if action == "auto":
            if rest == ["--sandbox-only"]:
                return True, "registered runner auto-lab pipeline"
            if (len(rest) == 3 and rest[0] == "--sandbox-only" and rest[1] == "--operations"
                    and _valid_auto_operation_argument(rest[2])):
                return True, "registered runner auto-lab pipeline with registered operations"
            return False, "sandbox auto requires --sandbox-only and optional registered --operations"
        if action == "verify":
            if rest:
                return False, "sandbox verify accepts only a slug"
            return True, "registered runner sandbox verify"
        if action == "status":
            if rest not in ([], ["--json"]):
                return False, "unexpected sandbox status arguments"
            return True, "registered runner sandbox status"
        registered_operations = {name for spec in SANDBOX_LABS.values()
                                 for name in spec["operations"]}
        if not rest or rest[0] not in registered_operations:
            return False, "sandbox run requires a registered operation"
        remainder = rest[1:]
        if not remainder:
            return True, "registered runner sandbox run"
        if (len(remainder) == 2 and remainder[0] == "--profile"
                and remainder[1] in SANDBOX_PROFILE_CHOICES):
            return True, "registered runner sandbox run with declared profile"
        return False, "unexpected sandbox run arguments"
    return False, f"role {role} has no shell authority"


def enforce_role_cli_boundary(args: argparse.Namespace) -> None:
    """Refuse CLI dispatch that crosses the active agent role's delegated scope."""
    role = _active_role()
    if role is None:
        return
    if role not in REGISTERED_AGENT_ROLES:
        raise RoleBoundaryDenied(f"role boundary: unknown {AGENT_ROLE_ENV}={role!r}")
    cmd = getattr(args, "cmd", None)
    if cmd in AUDITCTL_READ_ONLY_SUBCOMMANDS:
        return
    if cmd in SCANNER_RUN_SUBCOMMANDS:
        if role in RUNNER_AGENT_ROLES:
            return
        raise RoleBoundaryDenied(f"role boundary: {role} may not invoke scanner {cmd!r}")
    if cmd == "sandbox":
        action = getattr(args, "sandbox_action", None)
        if action in SANDBOX_READ_ONLY_ACTIONS:
            return
        if role in RUNNER_AGENT_ROLES and action in SANDBOX_WRITE_ACTIONS:
            return
        raise RoleBoundaryDenied(
            f"role boundary: {role} may not invoke sandbox action {action!r}")
    if cmd == "equivalence":
        action = getattr(args, "equivalence_action", None)
        if action in EQUIVALENCE_READ_ONLY_ACTIONS:
            return
        raise RoleBoundaryDenied(
            f"role boundary: {role} may not invoke equivalence action {action!r}")
    if cmd == "onboard":
        action = getattr(args, "onboard_action", None)
        if action in ONBOARD_READ_ONLY_ACTIONS:
            return
        raise RoleBoundaryDenied(f"role boundary: {role} may not invoke onboard action {action!r}")
    if cmd == "prioritize":
        write_requested = bool(getattr(args, "write", False)
                               or getattr(args, "template", False))
        if not write_requested:
            return
        if role in RUNNER_AGENT_ROLES:
            return
        raise RoleBoundaryDenied(f"role boundary: {role} may not invoke prioritize writes")
    if cmd in AUDITCTL_WRITE_SUBCOMMANDS:
        allowed = ROLE_ALLOWED_WRITE_SUBCOMMANDS.get(role, frozenset())
        if cmd not in allowed:
            raise RoleBoundaryDenied(f"role boundary: {role} may not invoke write command {cmd!r}")
        return
    raise RoleBoundaryDenied(f"role boundary: {role} may not invoke command {cmd!r}")


def load_probes() -> list[dict]:
    """Validate the probe list in config/toolchain.json; raises on malformed specs."""
    config = load_toolchain()
    probes = config.get("probes")
    if not isinstance(probes, list) or not probes:
        raise ValueError("toolchain.json: 'probes' must be a non-empty list")
    valid_ecosystems = set(config["ecosystems"]) | {"shared"}
    seen: set[str] = set()
    for index, spec in enumerate(probes):
        if not isinstance(spec, dict):
            raise ValueError(f"toolchain.json: probe at index {index} must be an object")
        pid = spec.get("id")
        if not isinstance(pid, str) or not PROBE_ID_RE.fullmatch(pid):
            raise ValueError(f"toolchain.json: invalid probe id at index {index}")
        if pid in seen:
            raise ValueError(f"toolchain.json: duplicate probe id '{pid}'")
        seen.add(pid)
        binary = spec.get("binary")
        if not isinstance(binary, str) or not BINARY_RE.fullmatch(binary):
            raise ValueError(f"probe '{pid}': invalid binary name")
        args = spec.get("args", [])
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise ValueError(f"probe '{pid}': 'args' must be a list of strings")
        ecosystems = spec.get("ecosystems", ["shared"])
        if not isinstance(ecosystems, list) or not ecosystems or not set(ecosystems) <= valid_ecosystems:
            raise ValueError(f"probe '{pid}': unknown ecosystem in {ecosystems!r}")
        requires = spec.get("requires", [])
        if not isinstance(requires, list) or not all(isinstance(r, str) and BINARY_RE.fullmatch(r) for r in requires):
            raise ValueError(f"probe '{pid}': 'requires' must be binary names")
        env = spec.get("env", {})
        if not isinstance(env, dict) or not all(
                isinstance(k, str) and ENV_KEY_RE.fullmatch(k) and isinstance(v, str) for k, v in env.items()):
            raise ValueError(f"probe '{pid}': 'env' must map uppercase variable names to strings")
        match = spec.get("match")
        if match is not None and (not isinstance(match, str) or not match.strip() or len(match) > 60):
            raise ValueError(f"probe '{pid}': 'match' must be a short non-empty string")
        timeout = spec.get("timeout", 10)
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 60:
            raise ValueError(f"probe '{pid}': timeout must be an integer 1-60 seconds")
        daemon = spec.get("daemon")
        if daemon is not None:
            if not isinstance(daemon, dict):
                raise ValueError(f"probe '{pid}': 'daemon' must be an object")
            d_args = daemon.get("args", [])
            if not isinstance(d_args, list) or not all(isinstance(a, str) for a in d_args):
                raise ValueError(f"probe '{pid}': daemon args must be strings")
            d_timeout = daemon.get("timeout", 10)
            if not isinstance(d_timeout, int) or isinstance(d_timeout, bool) or not 1 <= d_timeout <= 60:
                raise ValueError(f"probe '{pid}': daemon timeout must be 1-60 seconds")
    return probes


def normalize_probe_lines(text: str) -> list[str]:
    cleaned = ANSI_RE.sub("", text or "")
    return [" ".join(line.split())[:160] for line in cleaned.splitlines() if line.strip()]


def normalize_probe_output(text: str) -> str:
    """Strip ANSI escapes and return the first non-empty normalized output line."""
    lines = normalize_probe_lines(text)
    return lines[0] if lines else ""


def run_local_command(binary_path: str, args: list[str], env_extra: dict, timeout: int,
                      path_env: str | None = None) -> dict:
    env = dict(os.environ)
    if path_env is not None:
        env["PATH"] = path_env
    env.update(env_extra)
    env["NO_COLOR"] = "1"
    try:
        result = subprocess.run([binary_path, *args], capture_output=True, text=True,
                                timeout=timeout, env=env, check=False)
    except subprocess.TimeoutExpired:
        return {"ran": True, "ok": False, "exit_code": None, "detail": f"timeout after {timeout}s"}
    except OSError as exc:
        return {"ran": False, "ok": False, "exit_code": None, "detail": f"exec error: {exc}"}
    detail = normalize_probe_output(result.stdout) or normalize_probe_output(result.stderr)
    lines = normalize_probe_lines(result.stdout) or normalize_probe_lines(result.stderr)
    ok = result.returncode == 0
    if not ok and not detail:
        detail = f"exit code {result.returncode}"
    return {"ran": True, "ok": ok, "exit_code": result.returncode, "detail": detail, "lines": lines}


def probe_one(spec: dict, path_env: str | None = None) -> dict:
    path_value = os.environ.get("PATH", "") if path_env is None else path_env
    resolved = shutil.which(spec["binary"], path=path_value)
    requires_missing = [dep for dep in spec.get("requires", []) if not shutil.which(dep, path=path_value)]
    result = {
        "id": spec["id"],
        "binary": spec["binary"],
        "ecosystems": list(spec.get("ecosystems", ["shared"])),
        "installed": bool(resolved),
        "probe": "MISSING",
        "version": None,
        "exit_code": None,
        "detail": "binary not found on PATH",
        "requires_missing": requires_missing,
    }
    if not resolved:
        return result
    run = run_local_command(resolved, spec.get("args", []), spec.get("env", {}),
                            int(spec.get("timeout", 10)), path_env=path_value)
    result["exit_code"] = run["exit_code"]
    result["detail"] = run["detail"]
    if run["ok"]:
        result["probe"] = "PASS"
        match = spec.get("match")
        if match:
            result["version"] = next((line for line in run.get("lines", []) if match in line), run["detail"])
        else:
            result["version"] = run["detail"]
    else:
        result["probe"] = "FAIL"
    daemon = spec.get("daemon")
    if daemon is not None:
        d_run = run_local_command(resolved, daemon.get("args", []), spec.get("env", {}),
                                  int(daemon.get("timeout", 10)), path_env=path_value)
        result["daemon"] = {"ok": d_run["ok"], "detail": d_run["detail"]}
    return result


def probe_toolchain(path_env: str | None = None) -> dict:
    probes = load_probes()
    rows = [probe_one(spec, path_env=path_env) for spec in probes]
    summary = {
        "total": len(rows),
        "installed": sum(1 for r in rows if r["installed"]),
        "passing": sum(1 for r in rows if r["probe"] == "PASS"),
        "failing": sum(1 for r in rows if r["probe"] == "FAIL"),
        "missing": sum(1 for r in rows if r["probe"] == "MISSING"),
    }
    return {
        "probes": rows,
        "summary": summary,
        "note": "Local version/help calls only, bounded by a timeout. No installs, pulls, authentication or target network traffic. Semgrep update/metadata checks disabled via environment.",
    }


def probe_cmd(args: argparse.Namespace) -> None:
    report = probe_toolchain()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return
    print("=== TOOLCHAIN PROBE (local only; no installs, pulls or target traffic) ===")
    print(f"{'TOOL':<24}{'INSTALLED':<11}{'PROBE':<9}{'VERSION / DETAIL':<46}{'MISSING DEPS':<16}ECOSYSTEMS")
    for row in report["probes"]:
        missing = ",".join(row["requires_missing"]) or "-"
        detail = (row["version"] or row["detail"] or "-")[:44]
        print(f"{row['id']:<24}{('yes' if row['installed'] else 'no'):<11}{row['probe']:<9}{detail:<46}{missing:<16}{','.join(row['ecosystems'])}")
    s = report["summary"]
    print(f"Summary: installed {s['installed']}/{s['total']} | pass {s['passing']} | fail {s['failing']} | missing {s['missing']}")
    for row in report["probes"]:
        if "daemon" in row:
            state = "PASS" if row["daemon"]["ok"] else "FAIL"
            print(f"Daemon check ({row['id']}): {state} | {row['daemon']['detail']}")
    print("NOTE:", report["note"])
    print("Deep functional checks are documented in docs/SANDBOX_SMOKE_TEST.md and are not executed by this probe.")


def _unquote_yaml(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        if value[0] == '"':
            try:
                decoded = json.loads(value)
                if isinstance(decoded, str):
                    return decoded
            except json.JSONDecodeError:
                pass
        return value[1:-1]
    return value


def parse_agent_frontmatter(text: str) -> tuple[dict, str | None]:
    """Parse the simple YAML frontmatter used by OpenCode V2 Markdown agents (stdlib only)."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, "missing YAML frontmatter"
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        return {}, "unterminated YAML frontmatter"
    meta: dict = {}
    current_list: list | None = None
    for lineno, raw in enumerate(lines[1:end], start=2):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[0] in " \t":
            item = raw.strip()
            if current_list is None:
                return {}, f"unexpected indented line {lineno}"
            if item.startswith("-"):
                payload = item[1:].strip()
                if not payload:
                    current_list.append({})
                elif ":" in payload:
                    key, value = payload.split(":", 1)
                    key = key.strip()
                    current_list.append({key: _unquote_yaml(value)} if key in ("action", "resource", "effect")
                                        else _unquote_yaml(payload))
                else:
                    current_list.append(_unquote_yaml(payload))
            elif current_list and isinstance(current_list[-1], dict) and ":" in item:
                key, value = item.split(":", 1)
                current_list[-1][key.strip()] = _unquote_yaml(value)
            else:
                return {}, f"unsupported indentation on line {lineno}"
            continue
        if ":" not in raw:
            return {}, f"invalid frontmatter line {lineno}"
        key, value = raw.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            return {}, f"empty frontmatter key on line {lineno}"
        if value == "":
            current_list = []
            meta[key] = current_list
        else:
            current_list = None
            meta[key] = _unquote_yaml(value)
    return meta, None


def _rule_present(rules: list[dict], action: str, resource: str, effect: str) -> bool:
    return any(r.get("action") == action and r.get("resource") == resource and r.get("effect") == effect
               for r in rules)


def permission_decision(rules: list[dict], action: str, resource: str, default: str = "ask") -> str:
    """Resolve V2 ordered permission rules; the last matching rule wins.

    This mirrors the documented OpenCode V2 ordering used by the project: global
    rules come first and agent rules are appended after, so a later matching rule
    overrides an earlier one.
    """
    decision = default
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        if rule.get("action") not in (action, "*"):
            continue
        pattern = rule.get("resource")
        if not isinstance(pattern, str):
            continue
        if fnmatch.fnmatchcase(resource, pattern):
            effect = rule.get("effect")
            if effect in ("allow", "ask", "deny"):
                decision = effect
    return decision


def validate_agent_definition(role_id: str, meta: dict, role_ids: set[str]) -> list[str]:
    """Return V2 configuration and safety-boundary issues for one agent definition."""
    issues: list[str] = []
    if not isinstance(meta, dict):
        return ["agent definition must be an object"]
    description = meta.get("description")
    if not isinstance(description, str) or not description.strip():
        issues.append("missing non-empty description")
    expected_mode = "primary" if role_id == "master-coordinator" else "subagent"
    mode = meta.get("mode")
    if mode != expected_mode:
        issues.append(f"mode must be '{expected_mode}' (got {mode!r})")
    for field in AGENT_V1_FIELDS:
        if field in meta:
            issues.append(f"legacy V1 field '{field}' is not allowed in V2 config")
    model = meta.get("model")
    if model not in (None, ""):
        issues.append("model override present; omit model to inherit the parent session model")
    permissions = meta.get("permissions")
    if not isinstance(permissions, list) or not permissions:
        issues.append("permissions must be a non-empty list")
        return issues
    rules: list[dict] = []
    for index, rule in enumerate(permissions):
        if not isinstance(rule, dict):
            issues.append(f"permission[{index}] must be an object")
            continue
        missing = [field for field in ("action", "resource", "effect")
                   if not isinstance(rule.get(field), str) or not rule[field].strip()]
        if missing:
            issues.append(f"permission[{index}] missing {', '.join(missing)}")
            continue
        if rule["effect"] not in ("allow", "ask", "deny"):
            issues.append(f"permission[{index}] invalid effect {rule['effect']!r}")
            continue
        rules.append(rule)
    for action in AGENT_DENY_ALL_ACTIONS:
        if not _rule_present(rules, action, "*", "deny"):
            issues.append(f"missing boundary deny: {action} *")
    for rule in rules:
        if rule["action"] in BLOCKED_TOOL_ACTIONS and rule["effect"] != "deny":
            issues.append(f"blocked tool action may only be denied: {rule['action']} {rule['resource']}")
        if (rule["effect"] == "allow" and rule["resource"] == "*"
                and rule["action"] in ("edit", "execute", "shell", "subagent", "webfetch", "websearch",
                                       "external_directory")):
            issues.append(f"broad allow rule not permitted: {rule['action']} *")
        if (rule["action"] == "edit" and rule["effect"] in ("allow", "ask")
                and rule["resource"] != "*" and not rule["resource"].startswith("workspaces/")):
            issues.append(f"edit outside workspaces not permitted: {rule['resource']}")
    if role_id in READ_ONLY_AGENT_ROLES:
        if not _rule_present(rules, "shell", "*", "deny"):
            issues.append("read-only role must deny shell *")
        if any(rule["effect"] != "deny" for rule in rules):
            issues.append("read-only role may contain only deny permissions")
    elif role_id == "master-coordinator":
        for other in sorted(rid for rid in role_ids if rid != role_id):
            if not _rule_present(rules, "subagent", other, "allow"):
                issues.append(f"coordinator does not allow subagent {other}")
        for rule in rules:
            if rule["effect"] != "allow":
                continue
            if rule["action"] == "shell":
                if rule["resource"] not in COORDINATOR_SHELL_ALLOWS:
                    issues.append(f"coordinator shell allow not on read-only allowlist: {rule['resource']}")
            elif rule["action"] == "subagent":
                if rule["resource"] not in role_ids or rule["resource"] == role_id:
                    issues.append(f"coordinator subagent allow is not a registered subordinate role: {rule['resource']}")
            else:
                issues.append(f"coordinator may not allow {rule['action']} {rule['resource']}")
    else:
        for rule in rules:
            if rule["action"] == "shell" and rule["effect"] == "allow":
                if rule["resource"] not in RUNNER_SANDBOX_SHELL_ALLOWS:
                    issues.append(f"shell allow is restricted to the sandbox runner allowlist: {rule['resource']}")
    if role_id == "security-reporter":
        if not _rule_present(rules, "shell", "*", "deny"):
            issues.append("security-reporter must deny shell *")
        if any(rule["action"] == "shell" and rule["effect"] != "deny" for rule in rules):
            issues.append("security-reporter may not allow shell")
        for needed in ("workspaces/*/findings/*", "workspaces/*/reports/*"):
            if not _rule_present(rules, "edit", needed, "allow"):
                issues.append(f"security-reporter missing scoped edit allow: {needed}")
        for rule in rules:
            if (rule["action"] == "edit" and rule["effect"] == "allow"
                    and rule["resource"] not in ("workspaces/*/findings/*", "workspaces/*/reports/*")):
                issues.append(f"security-reporter edit allow outside findings/reports: {rule['resource']}")
    if role_id in RUNNER_AGENT_ROLES:
        if not any(r["action"] == "edit" and r["effect"] == "allow" for r in rules):
            issues.append(f"{role_id} has no scoped edit allow")
        allowed_runner_edits = {"workspaces/*/notes/*", "workspaces/*/poc/*",
                                "workspaces/*/evidence/*", "workspaces/*/repo/*"}
        for rule in rules:
            if (rule["action"] == "edit" and rule["effect"] in ("allow", "ask")
                    and rule["resource"] not in allowed_runner_edits):
                issues.append(f"{role_id} edit rule outside runner scope: {rule['resource']}")
        if not _rule_present(rules, "shell", "python3 auditctl.py sandbox run *", "allow"):
            issues.append(f"{role_id} missing scoped sandbox run shell allow")
    shell_allows = [(i, rule) for i, rule in enumerate(rules)
                    if rule["action"] == "shell" and rule["effect"] == "allow"]
    if shell_allows:
        shell_star_denies = [i for i, rule in enumerate(rules)
                             if rule["action"] == "shell" and rule["resource"] == "*"
                             and rule["effect"] == "deny"]
        if not shell_star_denies:
            issues.append("shell-capable role must deny shell * before scoped shell allows")
        elif any(i < max(shell_star_denies) for i, _ in shell_allows):
            issues.append("scoped shell allows must come after shell * deny")
        last_allow = max(i for i, _ in shell_allows)
        for pattern in SHELL_COMPOSITION_DENIES:
            positions = [i for i, rule in enumerate(rules)
                         if rule["action"] == "shell" and rule["resource"] == pattern
                         and rule["effect"] == "deny"]
            if not positions:
                issues.append(f"missing shell composition deny: {pattern}")
            elif max(positions) < last_allow:
                issues.append(f"shell composition deny must come after shell allows: {pattern}")
    return issues


def load_agent_runtime_evidence(roles: dict[str, dict], root: pathlib.Path | None = None) -> dict:
    """Load local evidence of real OpenCode sessions; config files alone never count."""
    root = root or ROOT
    payload = {
        "path": RUNTIME_EVIDENCE_REL,
        "exists": False,
        "sessions": [],
        "by_role": {},
        "runtime_tested": 0,
        "error": None,
    }
    path = root / RUNTIME_EVIDENCE_REL
    if not path.is_file():
        return payload
    payload["exists"] = True
    try:
        data = read_json(path)
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        payload["error"] = f"runtime evidence unreadable: {exc}"
        return payload
    sessions = data.get("sessions")
    if not isinstance(sessions, list):
        payload["error"] = "runtime evidence: 'sessions' must be a list"
        return payload
    root_resolved = root.resolve()
    errors: list[str] = []
    valid: list[dict] = []
    by_role: dict[str, list[dict]] = {}
    for index, entry in enumerate(sessions):
        if not isinstance(entry, dict):
            errors.append(f"session[{index}] must be an object")
            continue
        role = entry.get("role")
        if role not in roles:
            errors.append(f"session[{index}] unknown role {role!r}")
            continue
        kind = entry.get("kind")
        if kind not in ("primary", "subagent"):
            errors.append(f"session[{index}] kind must be 'primary' or 'subagent'")
            continue
        if entry.get("result") != "PASS":
            continue
        required = ("session_id",) if kind == "primary" else ("parent_role", "parent_session_id", "child_session_id")
        required = required + ("timestamp_utc", "evidence_path")
        missing = [field for field in required
                   if not isinstance(entry.get(field), str) or not entry[field].strip()]
        if missing:
            errors.append(f"session[{index}] missing {', '.join(missing)}")
            continue
        if kind == "subagent":
            if entry["parent_role"] not in roles:
                errors.append(f"session[{index}] parent_role {entry['parent_role']!r} is not registered")
                continue
            if entry["parent_session_id"] == entry["child_session_id"]:
                errors.append(f"session[{index}] child_session_id must differ from parent_session_id")
                continue
        evidence_rel = entry["evidence_path"].strip()
        evidence_file = (root / evidence_rel).resolve()
        try:
            evidence_file.relative_to(root_resolved)
        except ValueError:
            errors.append(f"session[{index}] evidence_path escapes project root")
            continue
        if not evidence_file.is_file():
            errors.append(f"session[{index}] evidence file missing: {evidence_rel}")
            continue
        record = {
            "role": role,
            "kind": kind,
            "result": "PASS",
            "timestamp_utc": entry["timestamp_utc"].strip(),
            "evidence_path": evidence_rel,
        }
        for field in ("session_id", "parent_role", "parent_session_id", "child_session_id", "model", "command"):
            if isinstance(entry.get(field), str) and entry[field].strip():
                record[field] = entry[field].strip()
        valid.append(record)
        by_role.setdefault(role, []).append(record)
    payload["sessions"] = valid
    payload["by_role"] = by_role
    payload["runtime_tested"] = len(by_role)
    payload["error"] = "; ".join(errors) if errors else None
    return payload


# ---------------------------------------------------------------------------
# Phase 3.6: versioned runtime evidence registry reconciliation.
# Phase 3.5 evidence is read as shipped; Phase 3.6 sanitized exports are pinned
# in a separate manifest and re-verified (SHA-256, ids, role, outcome, model,
# tool use, sanitization) on every load. Nothing here executes a target,
# rewrites evidence or promotes a finding status from session activity.
# ---------------------------------------------------------------------------


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scan_sanitization(text: str) -> dict:
    """Look for redaction markers, credential-like strings and local host paths."""
    return {
        "redaction_markers": text.count("[redacted:"),
        "credentials": [name for name, pattern in CREDENTIAL_PATTERNS if pattern.search(text)],
        "local_paths": LOCAL_PATH_RE.findall(text),
    }


def _assistant_tool_parts(export: dict) -> list[dict]:
    parts: list[dict] = []
    messages = export.get("messages")
    if not isinstance(messages, list):
        return parts
    for message in messages:
        if not isinstance(message, dict) or message.get("type") != "assistant":
            continue
        content = message.get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if isinstance(part, dict) and part.get("type") == "tool":
                parts.append(part)
    return parts


def validate_phase36_entry(entry, roles: dict[str, dict], root: pathlib.Path,
                           root_resolved: pathlib.Path) -> tuple[dict | None, list[str], list[str]]:
    """Validate one manifest entry against its hashed export. Returns (record, errors, warnings)."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(entry, dict):
        return None, ["session entry must be an object"], warnings
    label = entry.get("child_session_id") or entry.get("session_id") or entry.get("role") or "entry"
    role = entry.get("role")
    if role not in roles:
        return None, [f"{label}: unknown role {role!r}"], warnings
    kind = entry.get("kind")
    if kind not in ("primary", "subagent"):
        return None, [f"{label}: kind must be 'primary' or 'subagent'"], warnings
    id_fields = ("session_id",) if kind == "primary" else ("parent_session_id", "child_session_id")
    required = ("role", "kind", "outcome", "provider", "model",
                "evidence_path", "sha256", "timestamp_utc") + id_fields
    missing = [field for field in required
               if not isinstance(entry.get(field), str) or not entry[field].strip()]
    if missing:
        return None, [f"{label}: missing {', '.join(missing)}"], warnings
    outcome = entry["outcome"].strip().lower()
    if outcome != "succeeded":
        return None, [f"{label}: outcome must be 'succeeded' (got {outcome!r})"], warnings
    sha_expected = entry["sha256"].strip().lower()
    if not SHA256_RE.fullmatch(sha_expected):
        return None, [f"{label}: sha256 must be 64 lowercase hex characters"], warnings
    if kind == "subagent":
        parent_id = entry["parent_session_id"].strip()
        child_id = entry["child_session_id"].strip()
        if not SESSION_ID_RE.fullmatch(parent_id):
            return None, [f"{label}: invalid parent_session_id {parent_id!r}"], warnings
        if not SESSION_ID_RE.fullmatch(child_id):
            return None, [f"{label}: invalid child_session_id {child_id!r}"], warnings
        if parent_id == child_id:
            return None, [f"{label}: child_session_id must differ from parent_session_id"], warnings
    else:
        child_id = entry["session_id"].strip()
        if not SESSION_ID_RE.fullmatch(child_id):
            return None, [f"{label}: invalid session_id {child_id!r}"], warnings
    evidence_rel = entry["evidence_path"].strip()
    evidence_file = (root / evidence_rel).resolve()
    try:
        evidence_file.relative_to(root_resolved)
    except ValueError:
        return None, [f"{label}: evidence_path escapes project root"], warnings
    if not evidence_file.is_file():
        return None, [f"{label}: evidence file missing: {evidence_rel}"], warnings
    if sha256_file(evidence_file) != sha_expected:
        return None, [f"{label}: sha256 mismatch for {evidence_rel} (evidence modified or corrupted)"], warnings
    expected_bytes = entry.get("bytes")
    if expected_bytes is not None:
        if not isinstance(expected_bytes, int) or isinstance(expected_bytes, bool) or expected_bytes < 0:
            return None, [f"{label}: bytes must be a non-negative integer"], warnings
        if evidence_file.stat().st_size != expected_bytes:
            return None, [f"{label}: size mismatch for {evidence_rel}"], warnings
    try:
        export = read_json(evidence_file)
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        return None, [f"{label}: invalid evidence JSON: {exc}"], warnings
    info = export.get("info")
    if not isinstance(info, dict):
        return None, [f"{label}: evidence has no 'info' object"], warnings
    if info.get("id") != child_id:
        return None, [f"{label}: evidence session id {info.get('id')!r} does not match {child_id!r}"], warnings
    if kind == "subagent" and info.get("parentID") != parent_id:
        return None, [f"{label}: evidence parentID {info.get('parentID')!r} does not match parent_session_id"], warnings
    if info.get("agent") != role:
        return None, [f"{label}: evidence agent {info.get('agent')!r} does not match role {role!r}"], warnings
    export_outcome = str(info.get("outcome", "")).strip().lower()
    if export_outcome != "succeeded":
        return None, [f"{label}: evidence outcome must be 'succeeded' (got {export_outcome!r})"], warnings
    model = info.get("model")
    if not isinstance(model, dict):
        return None, [f"{label}: evidence has no model identity"], warnings
    if model.get("providerID") != entry["provider"].strip():
        return None, [f"{label}: provider mismatch ({model.get('providerID')!r} vs {entry['provider']!r})"], warnings
    if model.get("id") != entry["model"].strip():
        return None, [f"{label}: model mismatch ({model.get('id')!r} vs {entry['model']!r})"], warnings
    variant = entry.get("variant")
    if variant is not None and model.get("variant") != variant:
        return None, [f"{label}: model variant mismatch ({model.get('variant')!r} vs {variant!r})"], warnings
    parts = _assistant_tool_parts(export)
    completed = [part for part in parts if (part.get("state") or {}).get("status") == "completed"]
    if not completed:
        return None, [f"{label}: no completed tool call; execution not demonstrated"], warnings
    declared_calls = entry.get("tool_calls")
    if declared_calls is not None and declared_calls != len(parts):
        return None, [f"{label}: tool_calls {declared_calls!r} does not match evidence ({len(parts)})"], warnings
    actual_errors = sum(1 for part in parts if (part.get("state") or {}).get("status") == "error")
    declared_errors = entry.get("tool_errors")
    if declared_errors is not None and declared_errors != actual_errors:
        return None, [f"{label}: tool_errors {declared_errors!r} does not match evidence ({actual_errors})"], warnings
    declared_tools = entry.get("tools")
    if declared_tools is not None:
        names = sorted({str(part.get("name")) for part in parts})
        if not isinstance(declared_tools, list) or sorted({str(name) for name in declared_tools}) != names:
            return None, [f"{label}: tool list does not match evidence"], warnings
    try:
        text = evidence_file.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return None, [f"{label}: unreadable evidence: {exc}"], warnings
    scan = scan_sanitization(text)
    if scan["credentials"]:
        return None, [f"{label}: credential-like content present ({', '.join(scan['credentials'])})"], warnings
    if scan["redaction_markers"] == 0:
        return None, [f"{label}: no redaction markers; sanitized export not demonstrated"], warnings
    if scan["local_paths"]:
        warnings.append(f"{label}: local path leakage ({len(scan['local_paths'])} occurrence(s) of "
                        "/home|/Users/<user>); re-export before external sharing")
    record = {
        "source": "phase36",
        "role": role,
        "kind": kind,
        "result": "PASS",
        "outcome": "succeeded",
        "provider": entry["provider"].strip(),
        "model": f"{entry['provider'].strip()}/{entry['model'].strip()}",
        "model_id": entry["model"].strip(),
        "variant": variant,
        "timestamp_utc": entry["timestamp_utc"].strip(),
        "evidence_path": evidence_rel,
        "sha256": sha_expected,
        "bytes": evidence_file.stat().st_size,
        "tool_calls": len(parts),
        "tool_errors": actual_errors,
        "tools": sorted({str(part.get("name")) for part in parts}),
        "parent_relationship": None,
        "hygiene_ok": not scan["local_paths"],
    }
    if kind == "subagent":
        record["parent_session_id"] = parent_id
        record["child_session_id"] = child_id
    else:
        record["session_id"] = child_id
    if entry.get("command"):
        record["command"] = str(entry["command"]).strip()
    return record, errors, warnings


def validate_permission_probe(probe, roles: dict[str, dict], root: pathlib.Path,
                              root_resolved: pathlib.Path) -> tuple[dict | None, list[str]]:
    """Validate a recorded permission-enforcement probe; an agent session alone never qualifies."""
    if not isinstance(probe, dict):
        return None, ["permission probe must be an object"]
    role = probe.get("role")
    if role not in roles:
        return None, [f"permission probe: unknown role {role!r}"]
    required = ("role", "session_id", "outcome", "evidence_path", "sha256")
    missing = [field for field in required
               if not isinstance(probe.get(field), str) or not probe[field].strip()]
    if missing:
        return None, [f"permission probe for {role}: missing {', '.join(missing)}"]
    if probe["outcome"].strip().lower() != "denied_as_expected":
        return None, [f"permission probe for {role}: outcome must be 'denied_as_expected'"]
    denied = probe.get("denied_tools")
    if not isinstance(denied, list) or not denied or not all(
            isinstance(tool, str) and tool.strip() for tool in denied):
        return None, [f"permission probe for {role}: 'denied_tools' must be a non-empty list of tool names"]
    sha_expected = probe["sha256"].strip().lower()
    if not SHA256_RE.fullmatch(sha_expected):
        return None, [f"permission probe for {role}: sha256 must be 64 lowercase hex characters"]
    evidence_file = (root / probe["evidence_path"].strip()).resolve()
    try:
        evidence_file.relative_to(root_resolved)
    except ValueError:
        return None, [f"permission probe for {role}: evidence_path escapes project root"]
    if not evidence_file.is_file():
        return None, [f"permission probe for {role}: evidence file missing"]
    if sha256_file(evidence_file) != sha_expected:
        return None, [f"permission probe for {role}: sha256 mismatch (evidence modified or corrupted)"]
    try:
        export = read_json(evidence_file)
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        return None, [f"permission probe for {role}: invalid evidence JSON: {exc}"]
    info = export.get("info")
    if isinstance(info, dict):
        if info.get("id") != probe["session_id"].strip():
            return None, [f"permission probe for {role}: session id does not match evidence"]
        if info.get("agent") != role:
            return None, [f"permission probe for {role}: evidence agent does not match role"]
    return {
        "source": "phase36-permission-probe",
        "role": role,
        "session_id": probe["session_id"].strip(),
        "outcome": "denied_as_expected",
        "denied_tools": [tool.strip() for tool in denied],
        "evidence_path": probe["evidence_path"].strip(),
        "sha256": sha_expected,
    }, []


def load_phase36_evidence(roles: dict[str, dict], root: pathlib.Path | None = None,
                          prior_session_ids: set[str] | None = None) -> dict:
    """Reconcile the versioned Phase 3.6 manifest with its hashed session exports; fail closed."""
    root = root or ROOT
    prior = set(prior_session_ids or ())
    payload = {
        "path": PHASE36_MANIFEST_REL,
        "exists": False,
        "schema": None,
        "sessions": [],
        "checked": 0,
        "rejected": 0,
        "hashes_verified": 0,
        "warnings": [],
        "error": None,
        "permission_probes": [],
        "permission_verified_roles": set(),
    }
    path = root / PHASE36_MANIFEST_REL
    if not path.is_file():
        return payload
    payload["exists"] = True
    try:
        manifest = read_json(path)
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        payload["error"] = f"phase 3.6 manifest unreadable: {exc}"
        return payload
    if manifest.get("schema") != PHASE36_SCHEMA:
        payload["error"] = f"phase 3.6 manifest schema must be '{PHASE36_SCHEMA}'"
        return payload
    payload["schema"] = PHASE36_SCHEMA
    entries = manifest.get("sessions")
    if not isinstance(entries, list):
        payload["error"] = "phase 3.6 manifest: 'sessions' must be a list"
        return payload
    probes = manifest.get("permission_probes", [])
    if not isinstance(probes, list):
        payload["warnings"].append("phase 3.6 manifest: 'permission_probes' ignored (not a list)")
        probes = []
    root_resolved = root.resolve()
    errors: list[str] = []
    declared_ids: list[str] = []
    for entry in entries:
        if isinstance(entry, dict):
            value = entry.get("child_session_id") or entry.get("session_id")
            if isinstance(value, str) and value.strip():
                declared_ids.append(value.strip())
    counts: dict[str, int] = {}
    for session_id in declared_ids:
        counts[session_id] = counts.get(session_id, 0) + 1
    duplicates = {session_id for session_id, count in counts.items() if count > 1}
    records: list[dict] = []
    for entry in entries:
        payload["checked"] += 1
        session_id = None
        if isinstance(entry, dict):
            value = entry.get("child_session_id") or entry.get("session_id")
            session_id = value.strip() if isinstance(value, str) else None
        if session_id and session_id in duplicates:
            payload["rejected"] += 1
            errors.append(f"duplicate session id in phase 3.6 manifest: {session_id}")
            continue
        if session_id and session_id in prior:
            payload["rejected"] += 1
            errors.append(f"session id already registered in phase 3.5 evidence: {session_id}")
            continue
        record, entry_errors, entry_warnings = validate_phase36_entry(entry, roles, root, root_resolved)
        payload["warnings"].extend(entry_warnings)
        if record is None:
            payload["rejected"] += 1
            errors.extend(entry_errors)
            continue
        records.append(record)
        payload["hashes_verified"] += 1
    declared_paths = {str(entry.get("evidence_path", "")).strip()
                      for entry in entries if isinstance(entry, dict)}
    sessions_dir = root / "evidence" / "phase36_sessions"
    if sessions_dir.is_dir():
        for candidate in sorted(sessions_dir.glob("*.json")):
            rel = candidate.relative_to(root).as_posix()
            if candidate.stat().st_size == 0 or rel in declared_paths:
                continue
            payload["warnings"].append(f"{rel}: export not registered in the phase 3.6 manifest; not counted")
    valid_ids = {record.get("child_session_id") or record.get("session_id") for record in records}
    for record in records:
        if record["kind"] != "subagent":
            continue
        verified = record["parent_session_id"] in valid_ids
        record["parent_relationship"] = "verified" if verified else "declared_only"
        if not verified:
            payload["warnings"].append(
                f"{record['child_session_id']}: parent session export absent; "
                "parent-child attribution is declared-only")
    verified_roles: set[str] = set()
    for probe in probes:
        probe_record, probe_errors = validate_permission_probe(probe, roles, root, root_resolved)
        if probe_record is None:
            errors.extend(probe_errors)
            continue
        payload["permission_probes"].append(probe_record)
        verified_roles.add(probe_record["role"])
    payload["sessions"] = records
    payload["permission_verified_roles"] = verified_roles
    payload["error"] = "; ".join(errors) if errors else None
    return payload


def load_finding_status_evidence(root: pathlib.Path | None = None) -> dict:
    """Count finding statuses only when the declared status is corroborated by stage artifacts."""
    root = root or ROOT
    result = {
        "counts": {name: 0 for name in FINDING_STATUS_TO_REGISTRY.values()},
        "findings": [],
        "errors": [],
        "note": "A finding status is counted only when artifact-backed; unsupported claims are errors, never counts.",
    }
    workspaces = root / "workspaces"
    if not workspaces.is_dir():
        return result
    for folder in sorted(path for path in workspaces.iterdir()
                         if path.is_dir() and not path.name.startswith(".")):
        findings_dir = folder / "findings"
        if not findings_dir.is_dir():
            continue
        for path in sorted(findings_dir.glob("*.md")):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                result["errors"].append(f"{folder.name}/{path.name}: unreadable ({exc})")
                continue
            match = FINDING_STATUS_RE.search(text)
            if not match:
                continue
            status = match.group(1).upper()
            if status not in FINDING_STATUS_EVIDENCE:
                continue
            rules = FINDING_STATUS_EVIDENCE[status]
            missing = [rel for rel in rules.get("all", ()) if not (folder / rel).exists()]
            if "any" in rules and not any((folder / rel).exists() for rel in rules["any"]):
                missing.append(" or ".join(rules["any"]))
            if status == "LOCALLY_REPRODUCED":
                poc_dir = folder / "poc"
                has_poc = poc_dir.is_dir() and any(
                    item.is_file() and item.stat().st_size > 0 for item in poc_dir.rglob("*"))
                if not has_poc:
                    missing.append("non-empty poc/")
            if missing:
                result["errors"].append(f"{folder.name}/{path.name}: status {status} lacks supporting "
                                        f"artifacts: {', '.join(missing)}")
                continue
            registry_status = FINDING_STATUS_TO_REGISTRY[status]
            result["counts"][registry_status] += 1
            result["findings"].append({"target": folder.name, "finding": path.stem,
                                       "status": registry_status})
    return result


def reconcile_agent_statuses(roles: dict[str, dict], config_rows: list[dict],
                             root: pathlib.Path | None = None) -> dict:
    """Merge Phase 3.5 and Phase 3.6 evidence into distinct, non-interchangeable statuses."""
    root = root or ROOT
    phase35 = load_agent_runtime_evidence(roles, root)
    prior_ids: set[str] = set()
    for record in phase35["sessions"]:
        for field in ("session_id", "parent_session_id", "child_session_id"):
            if record.get(field):
                prior_ids.add(record[field])
    phase36 = load_phase36_evidence(roles, root, prior_session_ids=prior_ids)
    findings = load_finding_status_evidence(root)
    config_by_role = {row.get("role"): bool(row.get("config_valid")) for row in config_rows}
    sessions_by_role: dict[str, list[dict]] = {}
    for record in phase35["sessions"]:
        enriched = dict(record)
        enriched["source"] = "phase35"
        sessions_by_role.setdefault(enriched["role"], []).append(enriched)
    for record in phase36["sessions"]:
        sessions_by_role.setdefault(record["role"], []).append(dict(record))
    errors = [message for message in (phase35.get("error"), phase36.get("error")) if message]
    errors.extend(findings["errors"])
    by_role: dict[str, dict] = {}
    for role in sorted(roles):
        by_role[role] = {
            "AGENT_CONFIG_VALID": config_by_role.get(role, False),
            "AGENT_RUNTIME_EXECUTED": bool(sessions_by_role.get(role)),
            "AGENT_PERMISSION_VERIFIED": role in phase36["permission_verified_roles"],
        }
    summary = {
        "AGENT_CONFIG_VALID": sum(1 for row in by_role.values() if row["AGENT_CONFIG_VALID"]),
        "AGENT_RUNTIME_EXECUTED": sum(1 for row in by_role.values() if row["AGENT_RUNTIME_EXECUTED"]),
        "AGENT_PERMISSION_VERIFIED": sum(1 for row in by_role.values() if row["AGENT_PERMISSION_VERIFIED"]),
    }
    summary.update(findings["counts"])
    return {
        "status_sequence": list(AGENT_EVIDENCE_STATUSES),
        "by_role": by_role,
        "sessions_by_role": sessions_by_role,
        "summary": summary,
        "phase35": {
            "path": phase35["path"],
            "exists": phase35["exists"],
            "error": phase35["error"],
            "valid_sessions": len(phase35["sessions"]),
        },
        "phase36": {
            "path": phase36["path"],
            "exists": phase36["exists"],
            "schema": phase36["schema"],
            "valid_sessions": len(phase36["sessions"]),
            "rejected_sessions": phase36["rejected"],
            "checked_sessions": phase36["checked"],
            "hashes_verified": phase36["hashes_verified"],
        },
        "findings": {"counts": dict(findings["counts"]), "records": findings["findings"]},
        "integrity": {
            "ok": not errors,
            "sessions_checked": phase36["checked"],
            "sessions_verified": len(phase36["sessions"]),
            "hashes_verified": phase36["hashes_verified"],
        },
        "errors": errors,
        "warnings": list(phase36["warnings"]),
        "note": ("AGENT_RUNTIME_EXECUTED requires a hash-verified session export with real tool calls. "
                 "Execution never implies AGENT_PERMISSION_VERIFIED, POC_LOCALLY_REPRODUCED, "
                 "REGRESSION_CONFIRMED or DEPLOYMENT_RELEVANCE_VERIFIED."),
    }


def detect_agent_bindings(roles: dict[str, dict], root: pathlib.Path | None = None) -> dict:
    """Compare declarative role specs with project-local V2 agent bindings and runtime evidence."""
    root = root or ROOT
    config_path = root / "opencode.json"
    agents_entries: dict = {}
    legacy_entries: dict = {}
    default_agent = None
    config_error = None
    if config_path.is_file():
        try:
            data = read_json(config_path)
            if isinstance(data.get("agents"), dict):
                agents_entries = data["agents"]
            if isinstance(data.get("agent"), dict):
                legacy_entries = data["agent"]
            if isinstance(data.get("default_agent"), str):
                default_agent = data["default_agent"]
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            config_error = str(exc)
    rows = []
    role_ids = set(roles)
    for role_id in sorted(roles):
        source = None
        source_kind = None
        meta: dict = {}
        fm_error = None
        if role_id in agents_entries:
            entry = agents_entries[role_id]
            source = f"opencode.json#agents.{role_id}"
            source_kind = "jsonc"
            meta = entry if isinstance(entry, dict) else {}
            if not isinstance(entry, dict):
                fm_error = "agents entry must be an object"
        elif role_id in legacy_entries:
            entry = legacy_entries[role_id]
            source = f"opencode.json#agent.{role_id}"
            source_kind = "legacy_json"
            meta = entry if isinstance(entry, dict) else {}
            if not isinstance(entry, dict):
                fm_error = "agent entry must be an object"
        else:
            for rel in OPENCODE_AGENT_DIRS:
                candidate = root / rel / f"{role_id}.md"
                if candidate.is_file():
                    source = candidate.relative_to(root).as_posix()
                    source_kind = "markdown"
                    try:
                        meta, fm_error = parse_agent_frontmatter(candidate.read_text(encoding="utf-8"))
                    except OSError as exc:
                        meta, fm_error = {}, f"cannot read agent file: {exc}"
                    break
        issues: list[str] = []
        if source is not None:
            if fm_error:
                issues.append(fm_error)
            if meta:
                issues.extend(validate_agent_definition(role_id, meta, role_ids))
        rows.append({
            "role": role_id,
            "title": roles[role_id].get("title", ""),
            "declarative": True,
            "registered": source is not None,
            "executable_binding": source is not None,
            "source": source,
            "source_kind": source_kind,
            "integration_status": "BOUND" if source else "MISSING_INTEGRATION",
            "description": meta.get("description") if isinstance(meta.get("description"), str) else None,
            "mode": meta.get("mode") if isinstance(meta.get("mode"), str) else None,
            "expected_mode": "primary" if role_id == "master-coordinator" else "subagent",
            "model": meta.get("model") if isinstance(meta.get("model"), str) else None,
            "inherits_parent_model": meta.get("model") in (None, ""),
            "permissions_count": len(meta.get("permissions")) if isinstance(meta.get("permissions"), list) else 0,
            "config_issues": issues,
            "config_valid": bool(source) and not issues,
            "runtime_tested": False,
            "runtime_executed": False,
            "runtime_sessions": [],
            "statuses": {},
        })
    registry = reconcile_agent_statuses(roles, rows, root)
    for row in rows:
        sessions = registry["sessions_by_role"].get(row["role"], [])
        row["runtime_sessions"] = sessions
        row["runtime_tested"] = bool(sessions)
        row["runtime_executed"] = bool(sessions)
        row["statuses"] = registry["by_role"].get(row["role"], {})
    return {
        "root": str(root),
        "bound": sum(1 for r in rows if r["executable_binding"]),
        "registered": sum(1 for r in rows if r["registered"]),
        "config_valid": sum(1 for r in rows if r["config_valid"]),
        "runtime_tested": registry["summary"]["AGENT_RUNTIME_EXECUTED"],
        "total": len(rows),
        "default_agent": default_agent,
        "config_error": config_error,
        "runtime_evidence": {"path": registry["phase35"]["path"],
                             "exists": registry["phase35"]["exists"],
                             "error": registry["phase35"]["error"]},
        "evidence_registry": registry,
        "roles": rows,
        "note": ("Registration means project-local OpenCode agent config/files exist. Runtime-tested requires a hash-verified local export of an actual executed session; configuration alone never counts as execution, and execution is never reported as exploit reproduction."),
    }


def _global_permission_issues(root: pathlib.Path) -> list[str]:
    path = root / "opencode.json"
    if not path.is_file():
        return ["opencode.json missing"]
    try:
        data = read_json(path)
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        return [f"opencode.json unreadable: {exc}"]
    issues: list[str] = []
    if data.get("default_agent") != "master-coordinator":
        issues.append("opencode.json default_agent must be 'master-coordinator'")
    permissions = data.get("permissions")
    if not isinstance(permissions, list):
        return issues + ["opencode.json permissions must be a list"]
    rules = [p for p in permissions if isinstance(p, dict)]
    for resource in REQUIRED_GLOBAL_SHELL_DENIES:
        if not _rule_present(rules, "shell", resource, "deny"):
            issues.append(f"global shell deny missing: {resource}")
    for action, resource in REQUIRED_GLOBAL_ASKS:
        if not _rule_present(rules, action, resource, "ask"):
            issues.append(f"global ask boundary missing: {action} {resource}")
    if not _rule_present(rules, "read", "*.env*", "deny"):
        issues.append("global read deny missing: *.env*")
    for resource in REQUIRED_GLOBAL_SHELL_ALLOWS:
        if not _rule_present(rules, "shell", resource, "allow"):
            issues.append(f"global read-only shell allow missing: {resource}")
    for rule in rules:
        action, resource, effect = rule.get("action"), rule.get("resource"), rule.get("effect")
        if action in BLOCKED_TOOL_ACTIONS and effect != "deny":
            issues.append(f"global blocked tool action may only be denied: {action} {resource}")
        if action == "shell" and effect == "allow" and resource not in GLOBAL_ALLOWED_SHELL_ALLOWS:
            issues.append(f"global shell allow is not on the registered read-only allowlist: {resource}")
    for resource in REQUIRED_GLOBAL_READ_DENIES:
        if not _rule_present(rules, "read", resource, "deny"):
            issues.append(f"global read secret deny missing: {resource}")
    for resource in REQUIRED_GLOBAL_READ_ALLOWS:
        if not _rule_present(rules, "read", resource, "allow"):
            issues.append(f"global authorized-fixture read allow missing: {resource}")
    shell_allows = [index for index, rule in enumerate(rules)
                    if rule.get("action") == "shell" and rule.get("effect") == "allow"]
    for resource in SHELL_COMPOSITION_DENIES:
        if not _rule_present(rules, "shell", resource, "deny"):
            issues.append(f"global shell composition deny missing: {resource!r}")
        elif shell_allows:
            positions = [index for index, rule in enumerate(rules)
                         if rule.get("action") == "shell" and rule.get("resource") == resource
                         and rule.get("effect") == "deny"]
            if positions and max(positions) < max(shell_allows):
                issues.append(f"global shell composition deny must come after shell allows: {resource!r}")
    for action in REQUIRED_GLOBAL_ACTION_DENIES:
        if not _rule_present(rules, action, "*", "deny"):
            issues.append(f"global action deny missing: {action} *")
    for path, expected in GLOBAL_READ_POLICY_CHECKS:
        observed = permission_decision(rules, "read", path)
        if observed != expected:
            issues.append(f"global read policy for {path!r} resolves to {observed!r}, "
                          f"expected {expected!r} (rule ordering)")
    for command, expected in GLOBAL_SHELL_POLICY_CHECKS:
        observed = permission_decision(rules, "shell", command)
        if observed != expected:
            issues.append(f"global shell policy for {command!r} resolves to {observed!r}, "
                          f"expected {expected!r} (rule ordering)")
    return issues


def validate_agent_configuration(roles: dict[str, dict] | None = None, root: pathlib.Path | None = None) -> dict:
    root = root or ROOT
    roles = roles or load_roles()
    report = detect_agent_bindings(roles, root)
    issues: list[str] = []
    for row in report["roles"]:
        if not row["executable_binding"]:
            issues.append(f"{row['role']}: missing project-local executable binding")
        for issue in row["config_issues"]:
            issues.append(f"{row['role']}: {issue}")
    issues.extend(_global_permission_issues(root))
    return {"ok": not issues, "issues": issues, "report": report}


def agents_cmd(args: argparse.Namespace) -> None:
    roles = load_roles()
    report = detect_agent_bindings(roles)
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return
    print("=== ROLE INTEGRATION: registered executable agents vs runtime-tested sessions ===")
    print(f"{'ROLE':<30}{'MODE':<10}{'REGISTERED':<12}{'RUNTIME':<10}SOURCE")
    for row in report["roles"]:
        print(f"{row['role']:<30}{(row['mode'] or '-'):<10}"
              f"{('yes' if row['registered'] else 'no'):<12}"
              f"{('yes' if row['runtime_tested'] else 'no'):<10}{row['source'] or '-'}")
    print(f"Registered: {report['registered']}/{report['total']} | "
          f"Config valid: {report['config_valid']}/{report['total']} | "
          f"Runtime-tested: {report['runtime_tested']}/{report['total']}")
    registry = report["evidence_registry"]
    summary = registry["summary"]
    print()
    print("Evidence status (distinct; execution is never reproduction):")
    for status in AGENT_EVIDENCE_STATUSES:
        if status.startswith("AGENT_"):
            print(f"  {status:<32}{summary[status]}/{report['total']} roles")
        else:
            print(f"  {status:<32}{summary[status]} workspace claim(s)")
    integrity = registry["integrity"]
    print(f"Integrity: {integrity['hashes_verified']} hash-verified export(s), "
          f"{integrity['sessions_verified']}/{integrity['sessions_checked']} phase 3.6 session(s) accepted, "
          f"{'OK' if integrity['ok'] else 'ISSUES'}")
    if report["config_error"]:
        print("Config error:", report["config_error"])
    if report["runtime_evidence"]["error"]:
        print("Runtime evidence error:", report["runtime_evidence"]["error"])
    for message in registry["errors"]:
        print("Evidence registry error:", message)
    for message in registry["warnings"]:
        print("Evidence registry warning:", message)
    for row in report["roles"]:
        for issue in row["config_issues"]:
            print(f"  config warning | {row['role']}: {issue}")
    print("NOTE:", report["note"])


def selfcheck_results() -> list[tuple[bool, str]]:
    results: list[tuple[bool, str]] = []
    roles: dict = {}
    workflow: dict = {}
    try:
        roles = load_roles()
        results.append((True, f"role registry loaded ({len(roles)} roles)"))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        results.append((False, f"role registry: {exc}"))
    try:
        workflow = load_workflow()
        results.append((True, f"workflow loaded ({len(workflow['_order'])} stages, ownership consistent)"))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        results.append((False, f"workflow: {exc}"))
    try:
        probes = load_probes()
        results.append((True, f"probe configuration valid ({len(probes)} probes)"))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        results.append((False, f"probe configuration: {exc}"))
    if workflow:
        missing: list[str] = []
        for stage in workflow["stages"]:
            if not str(stage.get("objective", "")).strip() or not stage.get("exit_criteria"):
                missing.append(f"{stage['id']}: criteria")
            for artifact in stage.get("artifacts", []):
                template = artifact.get("template")
                if template and not (ROOT / "templates" / template).is_file():
                    missing.append(f"{stage['id']}: template {template}")
        results.append((not missing, "stage criteria and artifact templates present" if not missing
                        else f"stage criteria/templates missing: {', '.join(missing)}"))
    if roles and workflow:
        unowned = [stage["id"] for stage in workflow["stages"]
                   if stage["id"] not in roles.get(stage["role"], {}).get("stage_ownership", [])]
        results.append((not unowned, "every stage is owned by its role's stage_ownership" if not unowned
                        else f"ownership mismatch: {', '.join(unowned)}"))
    if roles:
        validation = validate_agent_configuration(roles)
        report = validation["report"]
        if validation["ok"]:
            detail = (f"agent configuration valid ({report['registered']}/{report['total']} registered; "
                      f"runtime-tested {report['runtime_tested']}/{report['total']} from local evidence)")
        else:
            detail = "agent configuration: " + "; ".join(validation["issues"][:4])
        results.append((validation["ok"], detail))
        registry = report["evidence_registry"]
        summary = registry["summary"]
        if registry["errors"]:
            results.append((False, "agent evidence registry: " + "; ".join(registry["errors"][:3])))
        else:
            results.append((True,
                            "agent evidence registry reconciled "
                            f"({registry['phase36']['valid_sessions']} phase 3.6 session(s), "
                            f"{summary['AGENT_RUNTIME_EXECUTED']}/{report['total']} executed, "
                            f"permission-verified {summary['AGENT_PERMISSION_VERIFIED']}/{report['total']}, "
                            f"poc reproduced {summary['POC_LOCALLY_REPRODUCED']}, "
                            f"regression confirmed {summary['REGRESSION_CONFIRMED']}, "
                            f"deployment relevance {summary['DEPLOYMENT_RELEVANCE_VERIFIED']})"))
        if registry["warnings"]:
            results.append((True, f"agent evidence hygiene: {len(registry['warnings'])} warning(s) "
                                  f"(first: {registry['warnings'][0]})"))
    results.extend(phase5.selfcheck_results())
    results.extend(scanners.selfcheck_results())
    return results


def selfcheck_cmd(args: argparse.Namespace) -> bool:
    results = selfcheck_results()
    ok = all(passed for passed, _ in results)
    if getattr(args, "json", False):
        print(json.dumps({"passed": ok, "checks": [{"ok": p, "detail": d} for p, d in results]},
                         indent=2, ensure_ascii=False))
        return ok
    print("=== CONFIG SELFCHECK (no target access, no changes) ===")
    for passed, detail in results:
        print(f"  {'PASS' if passed else 'FAIL'} | {detail}")
    print("RESULT:", "PASS" if ok else "FAIL")
    return ok


# ---------------------------------------------------------------------------
# Phase 4: restricted synthetic-lab sandbox runner.
#
# This is intentionally narrow. It runs only hard-coded operations for labs
# registered below, against a local synthetic workspace whose gate is the
# explicit synthetic-lab gate. It never pulls images, never enables a network,
# never mounts the Docker socket or the host home directory, and never accepts
# a command string from the workspace or from an agent.
# ---------------------------------------------------------------------------

SANDBOX_SCHEMA = "bayyan.sandbox.run.v1"
SANDBOX_IMAGE = "rust:1.100.1-bookworm"
SANDBOX_MAX_LOG_BYTES = 2_000_000
SANDBOX_MAX_FILE_BYTES = 128 * 1024
SANDBOX_MAX_TOTAL_BYTES = 512 * 1024
SANDBOX_DEFAULT_TIMEOUT = 300
SANDBOX_OPERATION_RE = re.compile(r"^[a-z][a-z0-9-]{1,48}$")
SANDBOX_PROFILE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,48}$")
SANDBOX_WORKDIR_RE = re.compile(r"^[a-z][a-z0-9-]{1,48}$")
SANDBOX_EXECUTORS = ("container", "host")
SANDBOX_ACTION_FIELDS = {
    "doctor": set(),
    "list": set(),
    "status": {"slug", "json"},
    "verify": {"slug"},
    "run": {"slug", "operation", "profile"},
    "auto": {"slug", "operations", "sandbox_only", "json"},
    "auto-status": {"slug", "json"},
    "auto-plan": {"slug", "operations", "json"},
    "auto-verify": {"slug"},
    "auto-operations": {"json"},
}
SANDBOX_OPERATION_FIELDS = frozenset({
    "description", "body", "argv", "cargo", "workdir", "patched", "timeout",
    "repeat", "expect", "verdict", "aggregate_verdict", "env",
})
SANDBOX_EXPECT_FIELDS = frozenset({"exit_codes", "must_contain", "must_not_contain"})
SANDBOX_REL_PATH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
SANDBOX_LAB_SPEC_FIELDS = frozenset({
    "lab_id", "harness_style", "title", "kind", "language", "executor", "image",
    "source_dir", "harness_dir", "harness_target", "patched_file", "patch_diff",
    "patch_target", "repo_files", "harness_files", "env", "operations",
    "memory_limit_bytes",
})
SANDBOX_LAB_REQUIRED_FIELDS = frozenset({
    "lab_id", "harness_style", "title", "kind", "language", "image", "source_dir",
    "harness_dir", "patched_file", "patch_diff", "repo_files", "harness_files",
    "operations",
})
SANDBOX_LAB_JSON_FIELDS = frozenset({
    "schema", "lab_id", "kind", "title", "language", "image", "source_dir",
    "harness_dir", "patched_file", "patch_diff", "operations", "safety",
})
SANDBOX_LAB_SAFETY_FIELDS = frozenset({
    "network", "privileged", "docker_socket_mounted", "host_home_mounted",
    "writable_host_mount", "image_pull", "operations_are_hard_coded", "rpc",
    "broadcast", "mainnet",
})
SANDBOX_LAB_SAFETY_EXPECTED = {
    "network": ("none", "offline_flags"),
    "privileged": (False,),
    "docker_socket_mounted": (False,),
    "host_home_mounted": (False,),
    "writable_host_mount": (False,),
    "image_pull": ("never",),
    "operations_are_hard_coded": (True,),
    "rpc": ("absent",),
    "broadcast": ("forbidden",),
    "mainnet": ("never",),
}
SANDBOX_SHELL_COMPOSITION_CHARS = (";", "&", "|", "`", "$", "<", ">", "\\", "\n", "\r", "\x00")
SANDBOX_FORBIDDEN_TOKENS = (
    "std::process", "Command::new", "std::net", "TcpStream", "UdpSocket",
    "unsafe", "include!", "include_bytes!", "include_str!", "env!", "option_env!",
    "extern crate", "libc", "std::fs", "File::", "OpenOptions", "std::os",
    "std::thread", "std::env", "#![no_std]", "#![feature",
)

SANDBOX_LABS = {
    "rust-authz": {
        "lab_id": "rust-authz",
        "harness_style": "rust",
        "title": "Synthetic Rust authorization fixture",
        "kind": "synthetic_local",
        "language": "rust",
        "image": SANDBOX_IMAGE,
        "source_dir": "repo",
        "harness_dir": "poc/rust-authz",
        "patched_file": "poc/patches/lib.rs.fixed",
        "patch_diff": "poc/patches/0001-authz.patch",
        "patch_target": "src/lib.rs",
        "repo_files": ("Cargo.toml", "src/lib.rs", "README.md"),
        "harness_files": ("Cargo.toml", "tests/authz.rs", "tests/controls.rs"),
        "operations": {
            "isolation": {
                "description": "Verify container isolation markers (non-root, read-only rootfs, no network, no socket, no home mount).",
                "body": r'''
printf 'SANDBOX uid=%s\n' "$(id -u)"
printf 'SANDBOX gid=%s\n' "$(id -g)"
printf 'SANDBOX root_writable=%s\n' "$(test -w / && echo yes || echo no)"
printf 'SANDBOX docker_socket=%s\n' "$(test -e /var/run/docker.sock && echo present || echo absent)"
printf 'SANDBOX home_mount=%s\n' "$(test -e /home/bayyan && echo present || echo absent)"
printf 'SANDBOX evidence_mount=%s\n' "$(test -e /evidence && echo present || echo absent)"
printf 'SANDBOX net_ifaces=%s\n' "$(ls /sys/class/net | tr '\n' ',' | sed 's/,$//')"
printf 'SANDBOX caps=%s\n' "$(grep '^CapEff' /proc/self/status | awk '{print $2}')"
printf 'SANDBOX no_new_privs=%s\n' "$(grep '^NoNewPrivs' /proc/self/status | awk '{print $2}')"
printf 'SANDBOX seccomp=%s\n' "$(grep '^Seccomp:' /proc/self/status | awk '{print $2}')"
printf 'SANDBOX input_mounts=%s\n' "$(grep -c ' /input/' /proc/mounts)"
printf 'SANDBOX work_writable=%s\n' "$(test -w /work && echo yes || echo no)"
printf '#!/bin/sh\nexit 0\n' > /work/exec-probe
chmod 700 /work/exec-probe
printf 'SANDBOX work_exec=%s\n' "$(/work/exec-probe && echo yes || echo no)"
''',
                "timeout": 60,
                "repeat": 1,
                "expect": {
                    "exit_codes": [0],
                    "must_contain": [
                        "SANDBOX uid=65534", "SANDBOX gid=65534",
                        "SANDBOX root_writable=no", "SANDBOX docker_socket=absent",
                        "SANDBOX home_mount=absent", "SANDBOX evidence_mount=absent",
                        "SANDBOX net_ifaces=lo", "SANDBOX caps=0000000000000000",
                        "SANDBOX no_new_privs=1", "SANDBOX seccomp=2",
                        "SANDBOX input_mounts=2", "SANDBOX work_writable=yes",
                        "SANDBOX work_exec=yes",
                    ],
                    "must_not_contain": ["present"],
                },
                "verdict": "ISOLATION_VERIFIED",
            },
            "build-vulnerable": {
                "description": "Compile the intentionally vulnerable fixture offline.",
                "cargo": ["build", "--offline", "--lib"],
                "workdir": "authz-core",
                "patched": False,
                "timeout": 240,
                "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["Finished"],
                           "must_not_contain": ["error: could not compile", "Blocking waiting for file lock"]},
                "verdict": "BUILD_OK",
            },
            "build-patched": {
                "description": "Compile the minimally patched fixture offline.",
                "cargo": ["build", "--offline", "--lib"],
                "workdir": "authz-core",
                "patched": True,
                "timeout": 240,
                "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["Finished"],
                           "must_not_contain": ["error: could not compile", "Blocking waiting for file lock"]},
                "verdict": "PATCH_BUILD_OK",
            },
            "test-vulnerable": {
                "description": "Run the authorization tests against the vulnerable baseline; the unauthorized-access assertion is expected to fail.",
                "cargo": ["test", "--offline", "--test", "authz", "--", "--test-threads=1"],
                "patched": False,
                "timeout": 300,
                "repeat": 1,
                "expect": {"exit_codes": [101],
                           "must_contain": ["unauthorized_attacker_cannot_withdraw", "test result: FAILED"],
                           "must_not_contain": ["error: could not compile", "Blocking waiting for file lock"]},
                "verdict": "SYNTHETIC_LOCAL_POC_REPRODUCED",
            },
            "test-controls-vulnerable": {
                "description": "Run legitimate-access and reference-guard negative controls against the vulnerable baseline.",
                "cargo": ["test", "--offline", "--test", "controls", "--", "--test-threads=1"],
                "patched": False,
                "timeout": 300,
                "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["test result: ok. 3 passed"],
                           "must_not_contain": ["error: could not compile", "Blocking waiting for file lock"]},
                "verdict": "NEGATIVE_CONTROLS_OK",
            },
            "test-patched": {
                "description": "Run the same authorization tests against the minimally patched source; all are expected to pass.",
                "cargo": ["test", "--offline", "--test", "authz", "--", "--test-threads=1"],
                "patched": True,
                "timeout": 300,
                "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["test result: ok. 2 passed"],
                           "must_not_contain": ["error: could not compile", "Blocking waiting for file lock"]},
                "verdict": "PATCH_VERIFIED",
            },
            "test-controls-patched": {
                "description": "Run legitimate-access and reference-guard controls against the patched source.",
                "cargo": ["test", "--offline", "--test", "controls", "--", "--test-threads=1"],
                "patched": True,
                "timeout": 300,
                "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["test result: ok. 3 passed"],
                           "must_not_contain": ["error: could not compile", "Blocking waiting for file lock"]},
                "verdict": "PATCH_CONTROLS_OK",
            },
            "repeat-vulnerable": {
                "description": "Repeat the vulnerable authorization test in three independent containers.",
                "cargo": ["test", "--offline", "--test", "authz", "--", "--test-threads=1"],
                "patched": False,
                "timeout": 300,
                "repeat": 3,
                "expect": {"exit_codes": [101],
                           "must_contain": ["unauthorized_attacker_cannot_withdraw", "test result: FAILED"],
                           "must_not_contain": ["error: could not compile", "Blocking waiting for file lock"]},
                "verdict": "SYNTHETIC_LOCAL_POC_REPRODUCED",
                "aggregate_verdict": "REPEATABILITY_CONFIRMED",
            },
            "repeat-patched": {
                "description": "Repeat the patched authorization test in three independent containers.",
                "cargo": ["test", "--offline", "--test", "authz", "--", "--test-threads=1"],
                "patched": True,
                "timeout": 300,
                "repeat": 3,
                "expect": {"exit_codes": [0], "must_contain": ["test result: ok. 2 passed"],
                           "must_not_contain": ["error: could not compile", "Blocking waiting for file lock"]},
                "verdict": "PATCH_VERIFIED",
                "aggregate_verdict": "PATCH_REPEATABILITY_CONFIRMED",
            },
        },
    },
}

# ---------------------------------------------------------------------------
# Phase 5.1 labs: WEB_LOCAL, EVM_LOCAL_FORK (and SOLANA_LOCAL_VALIDATOR when its
# offline dependency resolution is proven). Every operation is hard-coded here;
# a workspace can narrow but never add an operation. Container labs reuse the
# pinned Rust image (it bundles Python 3.11 + sqlite3). Host labs run as an
# unprivileged local process under prlimit + timeout, offline flags, no RPC and
# no broadcasting; their weaker isolation is recorded in every evidence record.
# ---------------------------------------------------------------------------

WEB_ISOLATION_BODY = r"""
printf 'SANDBOX uid=%s\n' "$(id -u)"
printf 'SANDBOX root_writable=%s\n' "$(test -w / && echo yes || echo no)"
printf 'SANDBOX docker_socket=%s\n' "$(test -e /var/run/docker.sock && echo present || echo absent)"
printf 'SANDBOX net_ifaces=%s\n' "$(ls /sys/class/net | tr '\n' ',' | sed 's/,$//')"
printf 'SANDBOX caps=%s\n' "$(grep '^CapEff' /proc/self/status | awk '{print $2}')"
printf 'SANDBOX no_new_privs=%s\n' "$(grep '^NoNewPrivs' /proc/self/status | awk '{print $2}')"
printf 'SANDBOX python=%s\n' "$(python3 -c 'import sys,sqlite3;print(sys.version.split()[0]+"|"+sqlite3.sqlite_version)')"
printf 'SANDBOX outbound=%s\n' "$(python3 - <<'EOF'
import socket
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("192.0.2.1", 80)); print("reachable")
except OSError:
    print("blocked")
finally:
    s.close()
EOF
)"
"""

EVM_ISOLATION_BODY = r"""
printf 'SANDBOX uid=%s\n' "$(id -u)"
printf 'SANDBOX forge=%s\n' "$(forge --version | head -1)"
printf 'SANDBOX solc=%s\n' "$(solc --version | tail -1)"
printf 'SANDBOX rpc_env=%s\n' "$(env | grep -Eic 'RPC|INFURA|ALCHEMY' || true)"
printf 'SANDBOX foundry_offline=%s\n' "${FOUNDRY_OFFLINE:-unset}"
printf 'SANDBOX host_network=%s\n' 'shared-no-egress-attempted'
printf 'SANDBOX broadcast=%s\n' 'forbidden'
"""


SOLANA_ISOLATION_BODY = r"""
printf 'SANDBOX uid=%s\n' "$(id -u)"
printf 'SANDBOX cargo-build-sbf=%s\n' "$(cargo-build-sbf --version | head -1)"
printf 'SANDBOX platform-tools=%s\n' "$(cargo-build-sbf --version | sed -n 2p)"
printf 'SANDBOX cargo=%s\n' "$(cargo --version)"
printf 'SANDBOX rpc_env=%s\n' "$(env | grep -Eic 'RPC|ANCHOR_PROVIDER_URL|SOLANA_URL|KEYPAIR' || true)"
printf 'SANDBOX mainnet_contact=%s\n' 'none'
printf 'SANDBOX broadcast=%s\n' 'forbidden'
printf 'SANDBOX sbf_out=%s\n' 'workspace-local only'
"""


def _solana_body(patched: bool, test_name: str) -> str:
    """Offline SBF build + LiteSVM harness run for one synthetic Solana operation.

    The program is compiled by the pinned platform-tools SBF toolchain with no
    network (crate sources come from a local vendored directory built out of the
    local cargo cache). The harness then loads the resulting .so into LiteSVM.
    """
    patch_line = ('cp "$PATCHED_FILE" "$WORK/prog/src/lib.rs"'
                  if patched else 'true  # baseline source')
    return f"""set -eu
umask 077
WORK=$(mktemp -d "${{TMPDIR:-/tmp}}/bayyan-sol.XXXXXX")
cleanup() {{ cd /; rm -rf "$WORK"; }}
trap cleanup EXIT
mkdir -p "$WORK/prog" "$WORK/harness" "$WORK/cargohome" "$WORK/deploy"
cp -a "$INPUT_SOURCE/." "$WORK/prog/"
cp -a "$INPUT_HARNESS/." "$WORK/harness/"
{patch_line}
export CARGO_NET_OFFLINE=true
printf '[source.crates-io]\\nreplace-with = "vendored-sources"\\n\\n[source.vendored-sources]\\ndirectory = "%s"\\n' "$WORK/vendor" > "$WORK/cargohome/config.toml"
cargo vendor --offline --manifest-path "$WORK/prog/Cargo.toml" "$WORK/vendor" > "$WORK/vendor.log" 2>&1 || {{ echo "SBF_VENDOR_FAILED"; tail -20 "$WORK/vendor.log"; exit 3; }}
CARGO_HOME="$WORK/cargohome" cargo-build-sbf --tools-version v1.54 --offline --manifest-path "$WORK/prog/Cargo.toml" --sbf-out-dir "$WORK/deploy" > "$WORK/sbf.log" 2>&1 || {{ echo "SBF_BUILD_FAILED"; tail -30 "$WORK/sbf.log"; exit 3; }}
echo "SOLANA_SBF_BUILD ok $(basename "$WORK/deploy/signer_vault.so")"
export PROGRAM_SO="$WORK/deploy/signer_vault.so"
export CARGO_TARGET_DIR=/tmp/opencode/bayyan-svm-target
mkdir -p "$CARGO_TARGET_DIR"
echo "SOLANA_HARNESS test={test_name} patched={'1' if patched else '0'}"
cargo test --offline --manifest-path "$WORK/harness/Cargo.toml" --test {test_name} -- --test-threads=1
"""


PHASE51_LABS = {
    "web-authz": {
        "lab_id": "web-authz",
        "harness_style": "argv",
        "title": "Synthetic Web/API authorization and input-handling fixture",
        "kind": "web",
        "language": "python",
        "executor": "container",
        "image": SANDBOX_IMAGE,
        "source_dir": "repo",
        "harness_dir": "poc/web-local",
        "patched_file": "poc/patches/app.py.fixed",
        "patch_diff": "poc/patches/0001-web.patch",
        "patch_target": "app.py",
        "repo_files": ("app.py", "README.md"),
        "harness_files": ("tests/test_boundaries.py", "tests/test_controls.py"),
        "env": {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0", "TZ": "UTC",
                "PYTHONPATH": "/work/app"},
        "operations": {
            "isolation": {
                "description": "Verify container isolation and that outbound TCP is blocked.",
                "body": WEB_ISOLATION_BODY,
                "timeout": 60, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": [
                    "SANDBOX uid=65534", "SANDBOX root_writable=no",
                    "SANDBOX docker_socket=absent", "SANDBOX net_ifaces=lo",
                    "SANDBOX caps=0000000000000000", "SANDBOX no_new_privs=1",
                    "SANDBOX outbound=blocked"], "must_not_contain": ["present", "reachable"]},
                "verdict": "ISOLATION_VERIFIED",
            },
            "test-vulnerable": {
                "description": "Authentication, object-level authorization, SQL input handling and command-execution boundaries against the vulnerable app.",
                "argv": ["python3", "-m", "unittest", "discover", "-s", "tests", "-p", "test_boundaries.py", "-v"],
                "patched": False, "timeout": 120, "repeat": 1,
                "expect": {"exit_codes": [1], "must_contain": [
                    "FAILED (failures=4)",
                    "test_auth_required",
                    "test_object_level_authorization",
                    "test_parameter_validation_sql",
                    "test_command_safeguard"],
                    "must_not_contain": ["ERROR:"]},
                "verdict": "SYNTHETIC_LOCAL_POC_REPRODUCED",
            },
            "test-controls-vulnerable": {
                "description": "Legitimate owner access, wrong-owner denial, malformed token and invalid export format controls on the vulnerable app.",
                "argv": ["python3", "-m", "unittest", "discover", "-s", "tests", "-p", "test_controls.py", "-v"],
                "patched": False, "timeout": 120, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["OK"],
                           "must_not_contain": ["ERROR:"]},
                "verdict": "NEGATIVE_CONTROLS_OK",
            },
            "test-patched": {
                "description": "The same boundary tests against the minimally patched app; all are expected to pass.",
                "argv": ["python3", "-m", "unittest", "discover", "-s", "tests", "-p", "test_boundaries.py", "-v"],
                "patched": True, "timeout": 120, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["OK"],
                           "must_not_contain": ["ERROR:"]},
                "verdict": "PATCH_VERIFIED",
            },
            "test-controls-patched": {
                "description": "Control suite against the patched app.",
                "argv": ["python3", "-m", "unittest", "discover", "-s", "tests", "-p", "test_controls.py", "-v"],
                "patched": True, "timeout": 120, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["OK"],
                           "must_not_contain": ["ERROR:"]},
                "verdict": "PATCH_CONTROLS_OK",
            },
            "repeat-vulnerable": {
                "description": "Repeat the vulnerable boundary suite in three independent containers.",
                "argv": ["python3", "-m", "unittest", "discover", "-s", "tests", "-p", "test_boundaries.py", "-v"],
                "patched": False, "timeout": 120, "repeat": 3,
                "expect": {"exit_codes": [1], "must_contain": ["FAILED (failures=4)"],
                           "must_not_contain": ["ERROR:"]},
                "verdict": "SYNTHETIC_LOCAL_POC_REPRODUCED",
                "aggregate_verdict": "REPEATABILITY_CONFIRMED",
            },
            "repeat-patched": {
                "description": "Repeat the patched boundary suite in three independent containers.",
                "argv": ["python3", "-m", "unittest", "discover", "-s", "tests", "-p", "test_boundaries.py", "-v"],
                "patched": True, "timeout": 120, "repeat": 3,
                "expect": {"exit_codes": [0], "must_contain": ["OK"],
                           "must_not_contain": ["ERROR:"]},
                "verdict": "PATCH_VERIFIED",
                "aggregate_verdict": "PATCH_REPEATABILITY_CONFIRMED",
            },
        },
    },
    "evm-vault": {
        "lab_id": "evm-vault",
        "harness_style": "argv",
        "title": "Synthetic EVM vault access-control and accounting fixture",
        "kind": "evm",
        "language": "solidity",
        "executor": "host",
        "image": None,
        "source_dir": "repo",
        "harness_dir": "poc/evm",
        "harness_target": "",
        "patched_file": "poc/patches/Vault.sol.fixed",
        "patch_diff": "poc/patches/0001-vault.patch",
        "patch_target": "src/Vault.sol",
        "repo_files": ("foundry.toml", "src/Vault.sol", "README.md"),
        "harness_files": ("test/Test.sol", "test/Vault.t.sol", "test/Controls.t.sol"),
        "env": {"FOUNDRY_OFFLINE": "true", "FOUNDRY_DISABLE_NIGHTLY_WARNING": "true"},
        "operations": {
            "isolation": {
                "description": "Verify offline Foundry toolchain, local solc and absence of RPC configuration.",
                "body": EVM_ISOLATION_BODY,
                "timeout": 60, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": [
                    "SANDBOX uid=", "SANDBOX forge=forge Version:",
                    "SANDBOX solc=Version: 0.8.24", "SANDBOX rpc_env=0",
                    "SANDBOX foundry_offline=true", "SANDBOX host_network=shared-no-egress-attempted",
                    "SANDBOX broadcast=forbidden"],
                    "must_not_contain": ["SANDBOX uid=0"]},
                "verdict": "ISOLATION_VERIFIED",
            },
            "test-vulnerable": {
                "description": "Unauthorized withdrawal against the vulnerable vault is expected to succeed, failing the invariant test.",
                "argv": ["forge", "test", "--offline", "--match-path", "test/Vault.t.sol", "-vv"],
                "patched": False, "timeout": 240, "repeat": 1,
                "expect": {"exit_codes": [1],
                           "must_contain": ["test_unauthorized_withdrawal_is_rejected", "FAIL"],
                           "must_not_contain": ["Compiler run failed"]},
                "verdict": "SYNTHETIC_LOCAL_POC_REPRODUCED",
            },
            "test-controls-vulnerable": {
                "description": "Authorized withdrawal, insufficient balance and zero-address controls on the vulnerable vault.",
                "argv": ["forge", "test", "--offline", "--match-path", "test/Controls.t.sol", "-vv"],
                "patched": False, "timeout": 240, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["Suite result: ok."],
                           "must_not_contain": ["Compiler run failed"]},
                "verdict": "NEGATIVE_CONTROLS_OK",
            },
            "test-patched": {
                "description": "The same invariant test against the patched vault; all are expected to pass.",
                "argv": ["forge", "test", "--offline", "--match-path", "test/Vault.t.sol", "-vv"],
                "patched": True, "timeout": 240, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["Suite result: ok."],
                           "must_not_contain": ["Compiler run failed"]},
                "verdict": "PATCH_VERIFIED",
            },
            "test-controls-patched": {
                "description": "Control suite against the patched vault.",
                "argv": ["forge", "test", "--offline", "--match-path", "test/Controls.t.sol", "-vv"],
                "patched": True, "timeout": 240, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": ["Suite result: ok."],
                           "must_not_contain": ["Compiler run failed"]},
                "verdict": "PATCH_CONTROLS_OK",
            },
            "repeat-vulnerable": {
                "description": "Repeat the vulnerable vault test in three fresh offline project copies.",
                "argv": ["forge", "test", "--offline", "--match-path", "test/Vault.t.sol", "-vv"],
                "patched": False, "timeout": 240, "repeat": 3,
                "expect": {"exit_codes": [1], "must_contain": ["test_unauthorized_withdrawal_is_rejected", "FAIL"],
                           "must_not_contain": ["Compiler run failed"]},
                "verdict": "SYNTHETIC_LOCAL_POC_REPRODUCED",
                "aggregate_verdict": "REPEATABILITY_CONFIRMED",
            },
            "repeat-patched": {
                "description": "Repeat the patched vault test in three fresh offline project copies.",
                "argv": ["forge", "test", "--offline", "--match-path", "test/Vault.t.sol", "-vv"],
                "patched": True, "timeout": 240, "repeat": 3,
                "expect": {"exit_codes": [0], "must_contain": ["Suite result: ok."],
                           "must_not_contain": ["Compiler run failed"]},
                "verdict": "PATCH_VERIFIED",
                "aggregate_verdict": "PATCH_REPEATABILITY_CONFIRMED",
            },
        },
    },
    "solana-signer": {
        "lab_id": "solana-signer",
        "harness_style": "argv",
        "title": "Synthetic Solana signer-check fixture (LiteSVM)",
        "kind": "solana",
        "language": "rust",
        "executor": "host",
        "image": None,
        "source_dir": "repo",
        "harness_dir": "poc/litesvm",
        "patched_file": "poc/patches/lib.rs.fixed",
        "patch_diff": "poc/patches/0001-signer.patch",
        "patch_target": "src/lib.rs",
        "repo_files": ("Cargo.toml", "src/lib.rs", "README.md"),
        "harness_files": ("Cargo.toml", "tests/signer.rs", "tests/controls.rs"),
        "env": {"CARGO_NET_OFFLINE": "true"},
        "operations": {
            "isolation": {
                "description": "Verify the offline SBF toolchain and absence of RPC/mainnet configuration.",
                "body": SOLANA_ISOLATION_BODY,
                "timeout": 120, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": [
                    "SANDBOX uid=", "SANDBOX cargo-build-sbf=", "SANDBOX platform-tools=",
                    "SANDBOX rpc_env=0", "SANDBOX mainnet_contact=none",
                    "SANDBOX broadcast=forbidden"],
                    "must_not_contain": ["SANDBOX uid=0"]},
                "verdict": "ISOLATION_VERIFIED",
            },
            "test-vulnerable": {
                "description": "Missing-signer authority check: offline SBF build of the vulnerable program, then LiteSVM must show the non-signing update was accepted.",
                "body": _solana_body(False, "signer"),
                "patched": False, "timeout": 900, "repeat": 1,
                "expect": {"exit_codes": [1, 101], "must_contain": [
                    "SOLANA_SBF_BUILD ok", "test missing_signer_is_rejected",
                    "non-signing authority must be rejected", "test result: FAILED"],
                    "must_not_contain": ["SBF_BUILD_FAILED", "SBF_VENDOR_FAILED",
                                         "error: could not compile"]},
                "verdict": "SYNTHETIC_LOCAL_POC_REPRODUCED",
            },
            "test-controls-vulnerable": {
                "description": "Authorized-signer update, read-only account rejection and PDA determinism controls on the vulnerable program.",
                "body": _solana_body(False, "controls"),
                "patched": False, "timeout": 900, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": [
                    "SOLANA_SBF_BUILD ok", "test result: ok. 3 passed"],
                    "must_not_contain": ["SBF_BUILD_FAILED", "SBF_VENDOR_FAILED",
                                         "error: could not compile"]},
                "verdict": "NEGATIVE_CONTROLS_OK",
            },
            "test-patched": {
                "description": "The same missing-signer test against the patched program; the transaction must be rejected.",
                "body": _solana_body(True, "signer"),
                "patched": True, "timeout": 900, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": [
                    "SOLANA_SBF_BUILD ok", "test result: ok. 1 passed"],
                    "must_not_contain": ["SBF_BUILD_FAILED", "SBF_VENDOR_FAILED",
                                         "error: could not compile"]},
                "verdict": "PATCH_VERIFIED",
            },
            "test-controls-patched": {
                "description": "Control suite against the patched program.",
                "body": _solana_body(True, "controls"),
                "patched": True, "timeout": 900, "repeat": 1,
                "expect": {"exit_codes": [0], "must_contain": [
                    "SOLANA_SBF_BUILD ok", "test result: ok. 3 passed"],
                    "must_not_contain": ["SBF_BUILD_FAILED", "SBF_VENDOR_FAILED",
                                         "error: could not compile"]},
                "verdict": "PATCH_CONTROLS_OK",
            },
            "repeat-vulnerable": {
                "description": "Repeat the vulnerable missing-signer reproduction in three independent offline builds.",
                "body": _solana_body(False, "signer"),
                "patched": False, "timeout": 900, "repeat": 3,
                "expect": {"exit_codes": [1, 101], "must_contain": [
                    "non-signing authority must be rejected", "test result: FAILED"],
                    "must_not_contain": ["SBF_BUILD_FAILED", "SBF_VENDOR_FAILED",
                                         "error: could not compile"]},
                "verdict": "SYNTHETIC_LOCAL_POC_REPRODUCED",
                "aggregate_verdict": "REPEATABILITY_CONFIRMED",
            },
            "repeat-patched": {
                "description": "Repeat the patched missing-signer test in three independent offline builds.",
                "body": _solana_body(True, "signer"),
                "patched": True, "timeout": 900, "repeat": 3,
                "expect": {"exit_codes": [0], "must_contain": ["test result: ok. 1 passed"],
                    "must_not_contain": ["SBF_BUILD_FAILED", "SBF_VENDOR_FAILED",
                                         "error: could not compile"]},
                "verdict": "PATCH_VERIFIED",
                "aggregate_verdict": "PATCH_REPEATABILITY_CONFIRMED",
            },
        },
    },
}

SANDBOX_LABS.update(PHASE51_LABS)


def _spec_executor(spec: dict) -> str:
    if not isinstance(spec, dict):
        raise ValueError("sandbox lab spec must be an object")
    executor = spec.get("executor", "container")
    if not isinstance(executor, str) or executor not in SANDBOX_EXECUTORS:
        raise ValueError(f"unsupported sandbox executor {executor!r}; allowed: "
                         + ", ".join(SANDBOX_EXECUTORS))
    return executor


def _preflight_generic(ctx: dict, op: dict) -> dict:
    folder = ctx["folder"]
    spec = ctx["spec"]
    source = folder / spec["source_dir"]
    harness = folder / spec["harness_dir"]
    patched = folder / spec["patched_file"]
    patch_diff = folder / spec["patch_diff"]

    if not (source / ".git").exists():
        raise ValueError("repo/.git is missing")
    if git(source, "status", "--porcelain") != "":
        raise ValueError("repo working tree is dirty; the sandbox only runs pinned clean source")
    if (source / "build.rs").exists() or (source / ".cargo").exists():
        raise ValueError("repo contains build.rs or .cargo; refusing untrusted build hooks")
    if (harness / "build.rs").exists() or (harness / ".cargo").exists():
        raise ValueError("harness contains build.rs or .cargo; refusing untrusted build hooks")

    repo_hashes = _walk_fixture_files(source, spec["repo_files"], "repo")
    harness_hashes = _walk_fixture_files(harness, spec["harness_files"], "harness")
    for path, label in ((patched, "patched source"), (patch_diff, "patch diff")):
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"{label} missing or not a regular file: {path.relative_to(folder)}")
        if path.stat().st_size > SANDBOX_MAX_FILE_BYTES:
            raise ValueError(f"{label} exceeds size limit")
    target = spec["patch_target"]
    if target not in repo_hashes:
        raise ValueError(f"patch target {target!r} is not a declared repo file")
    if _sha256_file(patched) == repo_hashes[target]:
        raise ValueError("patched source is identical to the vulnerable baseline")

    artifacts = {
        "workspace/target.json": _sha256_file(folder / "target.json"),
        "workspace/lab.json": _sha256_file(folder / "lab.json"),
        "workspace/snapshots/baseline.json": _sha256_file(folder / "snapshots" / "baseline.json"),
        spec["patched_file"]: _sha256_file(patched),
        spec["patch_diff"]: _sha256_file(patch_diff),
    }
    artifacts.update({f"{spec['source_dir']}/{rel}": digest for rel, digest in repo_hashes.items()})
    artifacts.update({f"{spec['harness_dir']}/{rel}": digest for rel, digest in harness_hashes.items()})
    return {"source": source, "harness": harness, "patched": patched,
            "artifact_hashes": artifacts}


def _container_argv_body(ctx: dict, op: dict) -> str:
    spec = ctx["spec"]
    lines = ["set -eu", "umask 077", "mkdir -p /work/app",
             "cp -a /input/source/. /work/app/", "cp -a /input/harness/. /work/app/"]
    if op.get("patched"):
        target = shlex.quote(str(spec["patch_target"]))
        lines.append(f"cp /input/patched-target /work/app/{target}")
    lines.append("cd /work/app")
    for key, value in (spec.get("env") or {}).items():
        lines.append(f"export {key}={shlex.quote(str(value))}")
    for key, value in (op.get("env") or {}).items():
        lines.append(f"export {key}={shlex.quote(str(value))}")
    argv = _validate_operation_argv(op.get("argv"))
    lines.append("exec " + shlex.join(argv))
    return "\n".join(lines) + "\n"


def _host_argv_body(ctx: dict, op: dict) -> str:
    spec = ctx["spec"]
    lines = [
        "set -eu", "umask 077",
        "WORK=$(mktemp -d \"${TMPDIR:-/tmp}/bayyan-lab.XXXXXX\")",
        "cleanup() { rm -rf \"$WORK\"; }",
        "trap cleanup EXIT",
        "mkdir -p \"$WORK/project\"",
        "cp -a \"$INPUT_SOURCE/.\" \"$WORK/project/\"",
    ]
    if spec.get("harness_target"):
        lines.append("mkdir -p \"$WORK/project/%s\"" % spec["harness_target"])
        lines.append("cp -a \"$INPUT_HARNESS/.\" \"$WORK/project/%s/\"" % spec["harness_target"])
    else:
        lines.append("cp -a \"$INPUT_HARNESS/.\" \"$WORK/project/\"")
    if op.get("patched"):
        patch_target = shlex.quote(str(spec["patch_target"]))
        lines.append('mkdir -p "$WORK/project/$(dirname %s)"' % patch_target)
        lines.append('cp "$PATCHED_FILE" "$WORK/project/%s"' % patch_target)
    lines.append('cd "$WORK/project"')
    for key, value in (spec.get("env") or {}).items():
        lines.append(f"export {key}={shlex.quote(str(value))}")
    for key, value in (op.get("env") or {}).items():
        lines.append(f"export {key}={shlex.quote(str(value))}")
    lines.append("set +e")
    argv = _validate_operation_argv(op.get("argv"))
    lines.append(shlex.join(argv))
    lines.append("rc=$?")
    lines.append("set -e")
    lines.append("exit $rc")
    return "\n".join(lines) + "\n"


def _sandbox_body(ctx: dict, op: dict) -> str:
    if op.get("body"):
        return op["body"]
    style = ctx["spec"].get("harness_style", "rust")
    if style == "rust":
        return _rust_sandbox_body(op)
    if style != "argv":
        raise ValueError(f"unknown harness_style {style!r}")
    if _spec_executor(ctx["spec"]) == "container":
        return _container_argv_body(ctx, op)
    return _host_argv_body(ctx, op)


def _host_env_map(ctx: dict) -> dict:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "TMPDIR": "/tmp/opencode",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "NO_COLOR": "1",
        "INPUT_SOURCE": str(ctx["source"].resolve()),
        "INPUT_HARNESS": str(ctx["harness"].resolve()),
        "PATCHED_FILE": str(ctx["patched"].resolve()),
    }
    for key, value in (ctx["spec"].get("env") or {}).items():
        env[key] = str(value)
    return env


def _sandbox_host_command(ctx: dict, op: dict, body: str, run_id: str) -> list[str]:
    spec = ctx["spec"]
    limit = str(spec.get("memory_limit_bytes", 4 * 1024 * 1024 * 1024))
    timeout = int(op.get("timeout", SANDBOX_DEFAULT_TIMEOUT))
    return ["prlimit", f"--as={limit}", "--nproc=512:512", "--nofile=4096:4096", "--core=0:0",
            "timeout", f"{timeout}s", "bash", "-c", body]


def _run_host(cmd: list[str], env: dict, timeout: int) -> dict:
    started = dt.datetime.now(dt.timezone.utc)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout + 30, env=env, check=False,
                              start_new_session=True)
        stdout, out_clipped = _clip_log(proc.stdout)
        stderr, err_clipped = _clip_log(proc.stderr)
        result = {"exit_code": proc.returncode, "stdout": stdout, "stderr": stderr,
                  "stdout_clipped": out_clipped, "stderr_clipped": err_clipped,
                  "timed_out": False, "duration_s": round(time.monotonic() - t0, 3)}
    except subprocess.TimeoutExpired as exc:
        stdout, out_clipped = _clip_log((exc.stdout or "") if isinstance(exc.stdout, str) else "")
        stderr, err_clipped = _clip_log((exc.stderr or "") if isinstance(exc.stderr, str) else "")
        result = {"exit_code": None, "stdout": stdout, "stderr": stderr,
                  "stdout_clipped": out_clipped, "stderr_clipped": err_clipped,
                  "timed_out": True, "duration_s": round(time.monotonic() - t0, 3)}
    result["started_utc"] = started.isoformat(timespec="seconds")
    result["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    return result


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _clip_log(text: str) -> tuple[str, bool]:
    raw = (text or "").encode("utf-8", "replace")
    if len(raw) <= SANDBOX_MAX_LOG_BYTES:
        return text or "", False
    return raw[:SANDBOX_MAX_LOG_BYTES].decode("utf-8", "replace"), True


def _host_env() -> dict:
    keep = ("PATH", "HOME", "DOCKER_HOST", "XDG_RUNTIME_DIR", "DOCKER_CONFIG")
    return {key: os.environ[key] for key in keep if key in os.environ}


def _has_shell_composition(value: str) -> bool:
    return any(ch in SANDBOX_SHELL_COMPOSITION_CHARS or ord(ch) < 32 or ord(ch) == 127
               for ch in value)


def _validate_relative_path(value, label: str) -> None:
    if not isinstance(value, str) or not value or not SANDBOX_REL_PATH_RE.fullmatch(value):
        raise ValueError(f"{label} must be a safe relative path")
    parts = value.split("/")
    if value.startswith("/") or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"{label} must be a normalized relative path")


def _validate_path_list(values, label: str) -> None:
    if not isinstance(values, (list, tuple)) or not values:
        raise ValueError(f"{label} must be a non-empty list of paths")
    if not all(isinstance(value, str) and value for value in values):
        raise ValueError(f"{label} must contain non-empty strings")
    if len(set(values)) != len(values):
        raise ValueError(f"{label} contains duplicate paths")
    for value in values:
        _validate_relative_path(value, label)


def _validate_lab_safety(safety) -> None:
    if not isinstance(safety, dict):
        raise ValueError("lab.json safety must be an object")
    unexpected = sorted(set(safety) - SANDBOX_LAB_SAFETY_FIELDS)
    if unexpected:
        raise ValueError("lab.json safety has unexpected field(s): " + ", ".join(unexpected))
    for key, value in safety.items():
        allowed = SANDBOX_LAB_SAFETY_EXPECTED[key]
        if value not in allowed or (allowed == (False,) and value is not False):
            raise ValueError(f"lab.json safety field {key!r} has unsafe value {value!r}")


def _validate_sandbox_namespace(args, action: str) -> str:
    if not isinstance(args, argparse.Namespace):
        raise ValueError("sandbox request must be an argparse namespace")
    if action not in SANDBOX_ACTION_FIELDS:
        raise ValueError(f"unknown sandbox action {action!r}")
    allowed = set(SANDBOX_ACTION_FIELDS[action]) | {"cmd", "sandbox_action"}
    unexpected = sorted(set(vars(args)) - allowed)
    if unexpected:
        raise ValueError("unexpected sandbox argument(s): " + ", ".join(unexpected))
    if action in ("doctor", "list", "auto-operations"):
        return ""
    slug = getattr(args, "slug", None)
    if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
        raise ValueError("sandbox slug must be a valid workspace slug (no paths or shell composition)")
    if "json" in allowed and hasattr(args, "json") and not isinstance(args.json, bool):
        raise ValueError("sandbox --json must be a boolean flag")
    if "operation" in allowed:
        _validate_sandbox_operation_name(getattr(args, "operation", None))
    if "profile" in allowed:
        _validate_sandbox_profile(getattr(args, "profile", None))
    if "operations" in allowed:
        _validate_auto_operation_selection(getattr(args, "operations", None))
    if "sandbox_only" in allowed and getattr(args, "sandbox_only", None) is not True:
        raise ValueError("auto-lab execution requires the explicit --sandbox-only flag")
    return slug


def _validate_sandbox_operation_name(operation) -> str:
    if not isinstance(operation, str) or not SANDBOX_OPERATION_RE.fullmatch(operation):
        raise ValueError("sandbox operation must be an exact registered operation name "
                         "(lowercase letters, digits and hyphens only)")
    if operation not in _registered_operation_names():
        raise ValueError(f"unknown sandbox operation {operation!r}")
    return operation


def _validate_auto_operation_selection(selection) -> str | None:
    """Validate a comma-separated auto-lab operation selection (or None)."""
    if selection is None:
        return None
    if not isinstance(selection, str) or not selection.strip():
        raise ValueError("auto-lab operation selection must be a non-empty comma-separated string")
    parts = [part.strip() for part in selection.split(",")]
    if any(not part for part in parts):
        raise ValueError("auto-lab operation selection contains an empty entry")
    if len(parts) > phase53.MAX_OPERATIONS:
        raise ValueError(f"auto-lab operation selection exceeds {phase53.MAX_OPERATIONS} entries")
    for part in parts:
        if not SANDBOX_OPERATION_RE.fullmatch(part) or part not in phase53.OPERATIONS:
            raise ValueError(f"auto-lab operation {part!r} is not registered")
    return selection


def _validate_sandbox_profile(profile) -> str | None:
    if profile is None:
        return None
    if (not isinstance(profile, str) or not SANDBOX_PROFILE_RE.fullmatch(profile)
            or profile not in phase5.PROFILE_IDS):
        raise ValueError("sandbox profile must be an exact registered profile id")
    return profile


def _validate_operation_argv(argv) -> list[str]:
    if (not isinstance(argv, list) or not argv
            or not all(isinstance(item, str) and item for item in argv)):
        raise ValueError("sandbox operation argv must be a non-empty list of strings")
    for item in argv:
        if _has_shell_composition(item):
            raise ValueError("sandbox operation argv contains shell composition or control characters")
    return list(argv)


def _validate_env_map(env, label: str) -> None:
    if not isinstance(env, dict):
        raise ValueError(f"{label} env must be an object")
    for key, value in env.items():
        if not isinstance(key, str) or not ENV_KEY_RE.fullmatch(key):
            raise ValueError(f"{label} env contains an invalid variable name")
        if not isinstance(value, str) or _has_shell_composition(value):
            raise ValueError(f"{label} env contains an unsafe value for {key}")


def _registered_operation_names() -> set[str]:
    names: set[str] = set()
    for spec in SANDBOX_LABS.values():
        if not isinstance(spec, dict):
            continue
        operations = spec.get("operations")
        if isinstance(operations, dict):
            names.update(str(name) for name in operations)
    return names


def _validate_registered_operation(op_name: str, op: dict) -> None:
    op_name = _validate_sandbox_operation_name(op_name)
    if not isinstance(op, dict):
        raise ValueError("registered sandbox operation must be an object")
    unexpected = sorted(set(op) - SANDBOX_OPERATION_FIELDS)
    if unexpected:
        raise ValueError("registered sandbox operation has unexpected field(s): "
                         + ", ".join(unexpected))
    modes = [key for key in ("argv", "cargo", "body") if key in op]
    if not modes:
        raise ValueError("registered sandbox operation must declare argv, cargo or a pinned body")
    if len(modes) > 1:
        raise ValueError("registered sandbox operation must not mix argv, cargo and body")
    if "argv" in op:
        _validate_operation_argv(op["argv"])
    if "cargo" in op:
        _validate_operation_argv(op["cargo"])
    if "body" in op and (not isinstance(op["body"], str) or not op["body"].strip()):
        raise ValueError("registered sandbox operation body must be a non-empty string")
    if "description" in op and (not isinstance(op["description"], str)
                                or not op["description"].strip()):
        raise ValueError("registered sandbox operation description must be a non-empty string")
    if "workdir" in op:
        workdir = op["workdir"]
        if not isinstance(workdir, str) or not SANDBOX_WORKDIR_RE.fullmatch(workdir):
            raise ValueError("registered sandbox operation workdir must be a simple name")
    if "patched" in op and not isinstance(op["patched"], bool):
        raise ValueError("registered sandbox operation patched flag must be a boolean")
    if "env" in op:
        _validate_env_map(op["env"], "registered sandbox operation")
    expect = op.get("expect")
    if not isinstance(expect, dict):
        raise ValueError("registered sandbox operation needs finite expectations")
    unexpected_expect = sorted(set(expect) - SANDBOX_EXPECT_FIELDS)
    if unexpected_expect:
        raise ValueError("registered sandbox operation expectation has unexpected field(s): "
                         + ", ".join(unexpected_expect))
    codes = expect.get("exit_codes")
    if (not isinstance(codes, list) or not codes
            or not all(isinstance(code, int) and not isinstance(code, bool) for code in codes)):
        raise ValueError("registered sandbox operation needs finite expectations")
    for key in ("must_contain", "must_not_contain"):
        if key in expect:
            needles = expect[key]
            if (not isinstance(needles, list) or not needles
                    or not all(isinstance(needle, str) and needle for needle in needles)):
                raise ValueError(f"registered sandbox operation {key} must be a non-empty list of strings")
    timeout = op.get("timeout", SANDBOX_DEFAULT_TIMEOUT)
    if (not isinstance(timeout, int) or isinstance(timeout, bool)
            or timeout <= 0 or timeout > 3600):
        raise ValueError("registered sandbox operation timeout must be a positive integer")
    repeat = op.get("repeat", 1)
    if not isinstance(repeat, int) or isinstance(repeat, bool) or not 1 <= repeat <= 3:
        raise ValueError("registered sandbox operation repeat count must be 1-3")
    if not isinstance(op.get("verdict"), str) or not op["verdict"].strip():
        raise ValueError("registered sandbox operation needs a verdict")
    if "aggregate_verdict" in op and (not isinstance(op["aggregate_verdict"], str)
                                      or not op["aggregate_verdict"].strip()):
        raise ValueError("registered sandbox operation aggregate_verdict must be a non-empty string")
    if repeat > 1 and "aggregate_verdict" not in op:
        raise ValueError("repeated sandbox operation needs an aggregate_verdict")


def _validate_lab_spec(spec: dict, lab_id: str) -> None:
    if not isinstance(spec, dict):
        raise ValueError(f"Sandbox lab '{lab_id}' spec must be an object")
    unexpected = sorted(set(spec) - SANDBOX_LAB_SPEC_FIELDS)
    if unexpected:
        raise ValueError(f"Sandbox lab '{lab_id}' has unexpected field(s): " + ", ".join(unexpected))
    missing = sorted(SANDBOX_LAB_REQUIRED_FIELDS - set(spec))
    if missing:
        raise ValueError(f"Sandbox lab '{lab_id}' is missing required field(s): " + ", ".join(missing))
    if not isinstance(spec.get("lab_id"), str) or spec["lab_id"] != lab_id:
        raise ValueError(f"Sandbox lab '{lab_id}' has a mismatched lab_id")
    if spec.get("harness_style") not in ("rust", "argv"):
        raise ValueError(f"Sandbox lab '{lab_id}' has an unsafe harness_style")
    for key in ("title", "kind", "language"):
        if not isinstance(spec.get(key), str) or not spec[key].strip():
            raise ValueError(f"Sandbox lab '{lab_id}' field {key!r} must be a non-empty string")
    executor = _spec_executor(spec)
    if executor == "container":
        if not isinstance(spec.get("image"), str) or not spec["image"].strip():
            raise ValueError(f"Container lab '{lab_id}' requires a pinned image")
    elif spec.get("image") is not None:
        raise ValueError(f"Host lab '{lab_id}' must not declare a container image")
    for key in ("source_dir", "harness_dir", "patched_file", "patch_diff"):
        _validate_relative_path(spec.get(key), f"sandbox lab {lab_id} {key}")
    if "harness_target" in spec:
        target = spec["harness_target"]
        if not isinstance(target, str) or (target and not SANDBOX_REL_PATH_RE.fullmatch(target)):
            raise ValueError(f"Sandbox lab '{lab_id}' has an unsafe harness_target")
        if target:
            _validate_relative_path(target, f"sandbox lab {lab_id} harness_target")
    if spec.get("harness_style") == "argv":
        if "patch_target" not in spec:
            raise ValueError(f"Sandbox lab '{lab_id}' requires patch_target for argv harnesses")
        _validate_relative_path(spec["patch_target"], f"sandbox lab {lab_id} patch_target")
    elif "patch_target" in spec:
        _validate_relative_path(spec["patch_target"], f"sandbox lab {lab_id} patch_target")
    _validate_path_list(spec.get("repo_files"), f"sandbox lab {lab_id} repo_files")
    _validate_path_list(spec.get("harness_files"), f"sandbox lab {lab_id} harness_files")
    if "env" in spec:
        _validate_env_map(spec["env"], f"sandbox lab {lab_id}")
    if "memory_limit_bytes" in spec:
        limit = spec["memory_limit_bytes"]
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError(f"Sandbox lab '{lab_id}' memory_limit_bytes must be a positive integer")
    operations = spec.get("operations")
    if not isinstance(operations, dict) or not operations:
        raise ValueError(f"Sandbox lab '{lab_id}' has no registered operations")
    for name, op in operations.items():
        if not isinstance(name, str) or not SANDBOX_OPERATION_RE.fullmatch(name):
            raise ValueError(f"Sandbox lab '{lab_id}' has an invalid registered operation name")
        _validate_registered_operation(name, op)


def _lab_spec(lab_id: str) -> dict:
    spec = SANDBOX_LABS.get(lab_id)
    if not spec:
        raise ValueError(f"Unknown sandbox lab '{lab_id}'. Known: {', '.join(sorted(SANDBOX_LABS))}")
    if not isinstance(spec, dict):
        raise ValueError(f"Sandbox lab '{lab_id}' must be an object")
    _validate_lab_spec(spec, str(lab_id))
    return spec


def _sandbox_lab_context(slug: str) -> dict:
    folder, data = load_target(slug)
    if not is_synthetic_lab(data):
        raise ValueError("sandbox runner refuses non-synthetic workspaces; use the normal audit pipeline for real targets")
    if data.get("authorization_status") != SYNTHETIC_AUTH_STATUS:
        raise ValueError("sandbox runner requires authorization_status 'synthetic_local_fixture'")
    failed = [msg for ok, msg in gate_conditions(folder, data) if not ok]
    if failed:
        raise ValueError("synthetic lab gate is blocked: " + "; ".join(failed[:4]))
    baseline_path = folder / "snapshots" / "baseline.json"
    if not baseline_path.is_file():
        raise ValueError("sandbox runner requires snapshots/baseline.json; run 'freeze' first")
    baseline = read_json(baseline_path)
    if baseline.get("workspace_kind") != "synthetic_local":
        raise ValueError("baseline is not marked synthetic_local; refusing to run")
    head = git(folder / "repo", "rev-parse", "HEAD")
    if baseline.get("head_commit") != head:
        raise ValueError("baseline head does not match repo HEAD; re-freeze only in a new workspace")
    lab_path = folder / "lab.json"
    if not lab_path.is_file():
        raise ValueError("lab.json is missing")
    lab = read_json(lab_path)
    if lab.get("schema") != "bayyan.synthetic-lab.v1" or lab.get("kind") != "synthetic_local":
        raise ValueError("lab.json must be schema bayyan.synthetic-lab.v1 and kind synthetic_local")
    unexpected_lab_fields = sorted(set(lab) - SANDBOX_LAB_JSON_FIELDS)
    if unexpected_lab_fields:
        raise ValueError("lab.json has unexpected field(s): " + ", ".join(unexpected_lab_fields))
    spec = _lab_spec(str(lab.get("lab_id", "")))
    for key in ("image", "source_dir", "harness_dir", "patched_file", "patch_diff"):
        if lab.get(key) != spec[key]:
            raise ValueError(f"lab.json {key} must be {spec[key]!r}; workspace does not match the registered lab")
    ops = lab.get("operations")
    if (not isinstance(ops, list) or not ops
            or not all(isinstance(name, str) and name for name in ops)
            or len(set(ops)) != len(ops)
            or not set(ops) <= set(spec["operations"])):
        raise ValueError("lab.json operations must be a non-empty subset of the registered operations")
    if "safety" in lab:
        _validate_lab_safety(lab["safety"])
    return {"folder": folder, "target": data, "lab": lab, "spec": spec,
            "baseline": baseline, "lab_path": lab_path, "head": head}


def _check_cargo_manifest(path: pathlib.Path, expected_name: str, allow_path_dep: bool) -> None:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError) as exc:
        raise ValueError(f"{path}: invalid Cargo.toml: {exc}") from exc
    allowed_top = {"package", "lib"} if not allow_path_dep else {"package", "dependencies"}
    extra = sorted(set(data) - allowed_top)
    if extra:
        raise ValueError(f"{path}: unexpected Cargo.toml sections: {', '.join(extra)}")
    package = data.get("package")
    if not isinstance(package, dict):
        raise ValueError(f"{path}: missing [package]")
    if package.get("name") != expected_name:
        raise ValueError(f"{path}: package.name must be {expected_name!r}")
    if package.get("publish") is not False:
        raise ValueError(f"{path}: package.publish must be false")
    if package.get("edition") not in ("2021", "2024"):
        raise ValueError(f"{path}: edition must be 2021 or 2024")
    allowed_pkg = {"name", "version", "edition", "publish", "description"}
    extra_pkg = sorted(set(package) - allowed_pkg)
    if extra_pkg:
        raise ValueError(f"{path}: unexpected [package] keys: {', '.join(extra_pkg)}")
    if allow_path_dep:
        deps = data.get("dependencies")
        if not isinstance(deps, dict) or set(deps) != {"authz-core"}:
            raise ValueError(f"{path}: exactly one path dependency 'authz-core' is required")
        dep = deps["authz-core"]
        if dep != {"path": "../authz-core"}:
            raise ValueError(f"{path}: authz-core dependency must be exactly {{ path = '../authz-core' }}")
    else:
        if data.get("dependencies"):
            raise ValueError(f"{path}: the vulnerable fixture must have no dependencies")
        lib = data.get("lib")
        if not isinstance(lib, dict) or lib.get("path") != "src/lib.rs":
            raise ValueError(f"{path}: [lib] path must be src/lib.rs")


def _scan_rust_source(path: pathlib.Path, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    for token in SANDBOX_FORBIDDEN_TOKENS:
        if token in text:
            raise ValueError(f"{label}: forbidden token {token!r} in {path.name}")


def _walk_fixture_files(root: pathlib.Path, allowed: tuple[str, ...], label: str) -> dict:
    if not root.is_dir():
        raise ValueError(f"{label}: missing directory {root}")
    seen: list[str] = []
    total = 0
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if rel == ".git" or rel.startswith(".git/"):
            continue
        if path.is_symlink():
            raise ValueError(f"{label}: symlink not permitted: {rel}")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError(f"{label}: non-regular file not permitted: {rel}")
        if rel not in allowed:
            raise ValueError(f"{label}: unexpected file {rel}; allowed: {', '.join(allowed)}")
        size = path.stat().st_size
        if size > SANDBOX_MAX_FILE_BYTES:
            raise ValueError(f"{label}: {rel} exceeds {SANDBOX_MAX_FILE_BYTES} bytes")
        total += size
        seen.append(rel)
    missing = sorted(set(allowed) - set(seen))
    if missing:
        raise ValueError(f"{label}: missing required file(s): {', '.join(missing)}")
    if total > SANDBOX_MAX_TOTAL_BYTES:
        raise ValueError(f"{label}: total fixture size exceeds {SANDBOX_MAX_TOTAL_BYTES} bytes")
    return {rel: _sha256_file(root / rel) for rel in seen}


def _preflight(ctx: dict, op: dict) -> dict:
    folder = ctx["folder"]
    spec = ctx["spec"]
    if spec.get("harness_style", "rust") != "rust":
        return _preflight_generic(ctx, op)
    source = folder / spec["source_dir"]
    harness = folder / spec["harness_dir"]
    patched = folder / spec["patched_file"]
    patch_diff = folder / spec["patch_diff"]

    if not (source / ".git").exists():
        raise ValueError("repo/.git is missing")
    if git(source, "status", "--porcelain") != "":
        raise ValueError("repo working tree is dirty; the sandbox only runs pinned clean source")
    if (source / "build.rs").exists() or (source / ".cargo").exists():
        raise ValueError("repo contains build.rs or .cargo; refusing untrusted build hooks")
    if (harness / "build.rs").exists() or (harness / ".cargo").exists():
        raise ValueError("harness contains build.rs or .cargo; refusing untrusted build hooks")

    repo_hashes = _walk_fixture_files(source, spec["repo_files"], "repo")
    harness_hashes = _walk_fixture_files(harness, spec["harness_files"], "harness")
    _check_cargo_manifest(source / "Cargo.toml", "authz-core", allow_path_dep=False)
    _check_cargo_manifest(harness / "Cargo.toml", "rust-authz-harness", allow_path_dep=True)
    _scan_rust_source(source / "src" / "lib.rs", "repo")
    _scan_rust_source(harness / "tests" / "authz.rs", "harness")
    _scan_rust_source(harness / "tests" / "controls.rs", "harness")
    if not patched.is_file() or patched.is_symlink():
        raise ValueError(f"patched source missing or not a regular file: {spec['patched_file']}")
    if patched.stat().st_size > SANDBOX_MAX_FILE_BYTES:
        raise ValueError("patched source exceeds size limit")
    _scan_rust_source(patched, "patched")
    if not patch_diff.is_file() or patch_diff.is_symlink():
        raise ValueError(f"patch diff missing or not a regular file: {spec['patch_diff']}")
    if patch_diff.stat().st_size > SANDBOX_MAX_FILE_BYTES:
        raise ValueError("patch diff exceeds size limit")
    patched_hash = _sha256_file(patched)
    if patched_hash == repo_hashes["src/lib.rs"]:
        raise ValueError("patched source is identical to the vulnerable baseline")
    if op.get("patched") and _sha256_file(patched) != patched_hash:
        raise ValueError("patched source changed during preflight")

    artifacts = {
        "workspace/target.json": _sha256_file(folder / "target.json"),
        "workspace/lab.json": _sha256_file(folder / "lab.json"),
        "workspace/snapshots/baseline.json": _sha256_file(folder / "snapshots" / "baseline.json"),
        spec["patched_file"]: patched_hash,
        spec["patch_diff"]: _sha256_file(patch_diff),
    }
    artifacts.update({f"{spec['source_dir']}/{rel}": digest for rel, digest in repo_hashes.items()})
    artifacts.update({f"{spec['harness_dir']}/{rel}": digest for rel, digest in harness_hashes.items()})
    return {"source": source, "harness": harness, "patched": patched,
            "artifact_hashes": artifacts}


def _rust_sandbox_body(op: dict) -> str:
    if op.get("body"):
        return op["body"]
    lines = [
        "set -eu",
        "umask 077",
        "mkdir -p /tmp/cargo",
        "cp -a /input/harness /work/harness",
        "cp -a /input/source /work/authz-core",
    ]
    if op.get("patched"):
        lines.append("cp /input/patched-lib.rs /work/authz-core/src/lib.rs")
    workdir = "/work/authz-core" if op.get("workdir") == "authz-core" else "/work/harness"
    cargo = _validate_operation_argv(op.get("cargo"))
    lines += [
        f"cd {workdir}",
        "export CARGO_NET_OFFLINE=true",
        "export CARGO_HOME=/tmp/cargo",
        "export RUSTUP_HOME=/usr/local/rustup",
        "export RUST_BACKTRACE=1",
        shlex.join(["cargo", *cargo]),
    ]
    return "\n".join(lines) + "\n"


def _sandbox_docker_command(ctx: dict, op: dict, body: str, run_id: str) -> tuple[list[str], str]:
    safe = re.sub(r"[^a-z0-9_.-]", "-", f"bayyan-lab-{ctx['folder'].name}-{run_id}".lower())[:60]
    name = safe.strip("-._") or "bayyan-lab"
    cmd = [
        "docker", "run", "--rm", "--pull=never",
        "--name", name,
        "--network", "none",
        "--read-only",
        "--ipc", "none",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--user", "65534:65534",
        "--memory", "512m", "--memory-swap", "512m",
        "--cpus", "1",
        "--pids-limit", "128",
        "--ulimit", "nofile=256:256",
        "--ulimit", "nproc=128:128",
        "--ulimit", "core=0:0",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
        "--tmpfs", "/work:rw,nosuid,nodev,exec,size=512m,mode=1777",
        "--env", "CARGO_NET_OFFLINE=true",
        "--env", "CARGO_HOME=/tmp/cargo",
        "--env", "RUSTUP_HOME=/usr/local/rustup",
        "--env", "HOME=/tmp",
        "--env", "RUST_BACKTRACE=1",
        "--env", "NO_COLOR=1",
        "--env", "TERM=dumb",
        "--label", f"bayyan.lab={ctx['spec']['lab_id']}",
        "--label", f"bayyan.operation={op.get('name', 'unknown')}",
        "--mount", f"type=bind,source={ctx['source'].resolve()},target=/input/source,readonly",
        "--mount", f"type=bind,source={ctx['harness'].resolve()},target=/input/harness,readonly",
    ]
    if op.get("patched"):
        target = ("/input/patched-lib.rs" if ctx["spec"].get("harness_style", "rust") == "rust"
                  else "/input/patched-target")
        cmd += ["--mount", f"type=bind,source={ctx['patched'].resolve()},target={target},readonly"]
    cmd += ["--entrypoint", "sh", ctx["spec"].get("image") or SANDBOX_IMAGE, "-c", body]
    return cmd, name


def _evaluate_operation(op: dict, exit_code: int | None, stdout: str, stderr: str) -> tuple[bool, list[dict]]:
    combined = (stdout or "") + "\n" + (stderr or "")
    checks: list[dict] = []
    ok = True
    expected_codes = op["expect"].get("exit_codes", [])
    code_ok = exit_code in expected_codes
    checks.append({"check": "exit_code", "expected": expected_codes, "observed": exit_code, "ok": code_ok})
    ok = ok and code_ok
    for needle in op["expect"].get("must_contain", []):
        present = needle in combined
        checks.append({"check": "must_contain", "needle": needle, "ok": present})
        ok = ok and present
    for needle in op["expect"].get("must_not_contain", []):
        absent = needle not in combined
        checks.append({"check": "must_not_contain", "needle": needle, "ok": absent})
        ok = ok and absent
    return ok, checks


def _run_container(cmd: list[str], name: str, timeout: int) -> dict:
    started = dt.datetime.now(dt.timezone.utc)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=_host_env(), check=False)
        stdout, out_clipped = _clip_log(proc.stdout)
        stderr, err_clipped = _clip_log(proc.stderr)
        result = {"exit_code": proc.returncode, "stdout": stdout, "stderr": stderr,
                  "stdout_clipped": out_clipped, "stderr_clipped": err_clipped,
                  "timed_out": False, "duration_s": round(time.monotonic() - t0, 3)}
    except subprocess.TimeoutExpired as exc:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=30, check=False)
        stdout, out_clipped = _clip_log((exc.stdout or "") if isinstance(exc.stdout, str) else "")
        stderr, err_clipped = _clip_log((exc.stderr or "") if isinstance(exc.stderr, str) else "")
        result = {"exit_code": None, "stdout": stdout, "stderr": stderr,
                  "stdout_clipped": out_clipped, "stderr_clipped": err_clipped,
                  "timed_out": True, "duration_s": round(time.monotonic() - t0, 3)}
    result["started_utc"] = started.isoformat(timespec="seconds")
    result["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    return result


def _docker_image_info(image: str) -> dict:
    if not shutil.which("docker"):
        raise ValueError("docker CLI not found; the sandbox runner never installs it")
    proc = subprocess.run(["docker", "image", "inspect", "--format",
                           "{{.Id}}|{{json .RepoDigests}}", image],
                          capture_output=True, text=True, timeout=30, env=_host_env(), check=False)
    if proc.returncode != 0:
        raise ValueError(f"required image {image!r} is not present locally; no pull was attempted")
    raw = proc.stdout.strip()
    image_id, _, digests = raw.partition("|")
    try:
        repo_digests = json.loads(digests) if digests else []
    except json.JSONDecodeError:
        repo_digests = []
    return {"ref": image, "id": image_id, "repo_digests": repo_digests}


def _sandbox_index_path(folder: pathlib.Path) -> pathlib.Path:
    return folder / "evidence" / "sandbox" / "index.jsonl"


def _sandbox_run_once(ctx: dict, op_name: str, op: dict, iteration: int, total: int) -> dict:
    enforce_role_action("sandbox run", RUNNER_AGENT_ROLES)
    op_name = _validate_sandbox_operation_name(op_name)
    spec = ctx["spec"]
    operations = spec.get("operations")
    if not isinstance(operations, dict) or op_name not in operations:
        raise ValueError(f"sandbox operation {op_name!r} is not registered for this lab")
    _validate_registered_operation(op_name, op)
    executor = _spec_executor(spec)
    folder = ctx["folder"]
    run_id = f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{op_name}-{iteration}-{uuid.uuid4().hex[:8]}"
    op = dict(op)
    op["name"] = op_name
    body = _sandbox_body(ctx, op)
    if executor == "container":
        cmd, name = _sandbox_docker_command(ctx, op, body, run_id)
        image = _docker_image_info(ctx["spec"].get("image") or SANDBOX_IMAGE)
        observed = _run_container(cmd, name, int(op.get("timeout", SANDBOX_DEFAULT_TIMEOUT)))
    else:
        cmd = _sandbox_host_command(ctx, op, body, run_id)
        name = None
        image = None
        observed = _run_host(cmd, _host_env_map(ctx), int(op.get("timeout", SANDBOX_DEFAULT_TIMEOUT)))
    ok, checks = _evaluate_operation(op, observed["exit_code"], observed["stdout"], observed["stderr"])
    record = {
        "schema": SANDBOX_SCHEMA,
        "run_id": run_id,
        "workspace": folder.name,
        "lab_id": ctx["spec"]["lab_id"],
        "operation": op_name,
        "iteration": iteration,
        "iterations": total,
        "status": "PASS" if ok else "FAIL",
        "verdict": op["verdict"] if ok else "UNEXPECTED_RESULT",
        "expected": op["expect"],
        "checks": checks,
        "observed": {
            "exit_code": observed["exit_code"],
            "timed_out": observed["timed_out"],
            "duration_s": observed["duration_s"],
            "stdout_sha256": _sha256_bytes(observed["stdout"].encode("utf-8")),
            "stderr_sha256": _sha256_bytes(observed["stderr"].encode("utf-8")),
            "stdout_bytes": len(observed["stdout"].encode("utf-8")),
            "stderr_bytes": len(observed["stderr"].encode("utf-8")),
            "stdout_clipped": observed["stdout_clipped"],
            "stderr_clipped": observed["stderr_clipped"],
        },
        "command": cmd,
        "executor": executor,
        "container_name": name,
        "image": image,
        "isolation": ({"rootfs": "read-only", "network": "none", "user": "65534:65534",
                       "capabilities": "dropped", "no_new_privileges": True,
                       "docker_socket": "absent", "host_home": "absent"}
                      if executor == "container" else
                      {"process": "host", "network": "offline_flags_only",
                       "rlimits": "address_space+nproc+nofile+core",
                       "wall_clock_timeout": True, "rpc": "absent", "broadcast": "forbidden"}),
        "host": {"platform": sys.platform, "python": sys.version.split()[0]},
        "baseline_commit": ctx["head"],
        "artifact_hashes": ctx["preflight"]["artifact_hashes"],
        "timestamps": {"started_utc": observed["started_utc"], "finished_utc": observed["finished_utc"]},
    }
    out_dir = folder / "evidence" / "sandbox" / run_id
    for artifact_path in (out_dir / "stdout.txt", out_dir / "stderr.txt",
                          out_dir / "record.json", _sandbox_index_path(folder)):
        enforce_role_write_boundary(artifact_path)
    out_dir.mkdir(parents=True, exist_ok=False)
    (out_dir / "stdout.txt").write_text(observed["stdout"], encoding="utf-8")
    (out_dir / "stderr.txt").write_text(observed["stderr"], encoding="utf-8")
    (out_dir / "record.json").write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    record["evidence"] = {
        "record": str((out_dir / "record.json").relative_to(ROOT)),
        "stdout": str((out_dir / "stdout.txt").relative_to(ROOT)),
        "stderr": str((out_dir / "stderr.txt").relative_to(ROOT)),
        "stdout_sha256": _sha256_file(out_dir / "stdout.txt"),
        "stderr_sha256": _sha256_file(out_dir / "stderr.txt"),
    }
    (out_dir / "record.json").write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    # The index line carries the immutable record hash; the record itself is never rewritten.
    index_record = dict(record)
    index_record["evidence"] = dict(record["evidence"])
    index_record["evidence"]["record_sha256"] = _sha256_file(out_dir / "record.json")
    with _sandbox_index_path(folder).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(index_record, ensure_ascii=False) + "\n")
    record["evidence"]["record_sha256"] = index_record["evidence"]["record_sha256"]
    return record


def sandbox_doctor() -> int:
    print("=== SANDBOX DOCTOR (local only; no pulls, no target traffic) ===")
    if not shutil.which("docker"):
        print("  FAIL | docker CLI not found")
        return 2
    version = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                             capture_output=True, text=True, timeout=30, env=_host_env(), check=False)
    print("  Docker server:", version.stdout.strip() or version.stderr.strip() or "unknown")
    try:
        image = _docker_image_info(SANDBOX_IMAGE)
        print(f"  PASS | image {SANDBOX_IMAGE} present id={image['id'][:19]}...")
    except (ValueError, subprocess.TimeoutExpired) as exc:
        print("  FAIL |", exc)
        return 2
    print("  Labs:", ", ".join(sorted(SANDBOX_LABS)))
    print("  Pull policy: never. Network in test containers: none. Docker socket mounts: none.")
    return 0


def sandbox_list() -> int:
    print("=== REGISTERED SYNTHETIC LABS ===")
    for lab_id, spec in sorted(SANDBOX_LABS.items()):
        image = spec.get("image") or "host-process"
        print(f"{lab_id:<14} {spec['language']:<8} {image:<26} ops={len(spec['operations'])}")
        print(f"  {spec['title']}")
    return 0


def sandbox_status(args: argparse.Namespace) -> int:
    slug = _validate_sandbox_namespace(args, "status")
    folder, data = load_target(slug)
    payload = {
        "workspace": slug,
        "workspace_kind": data.get("workspace_kind"),
        "authorization_status": data.get("authorization_status"),
        "gate": "PASS" if all(ok for ok, _ in gate_conditions(folder, data)) else "BLOCKED",
        "baseline": (folder / "snapshots" / "baseline.json").is_file(),
        "lab": None,
        "image": None,
        "last_run": None,
        "operations": [],
    }
    if (folder / "lab.json").is_file():
        try:
            lab = read_json(folder / "lab.json")
            payload["lab"] = lab.get("lab_id")
            spec = _lab_spec(str(lab.get("lab_id", "")))
            payload["operations"] = sorted(spec["operations"])
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            payload["lab_error"] = str(exc)
    try:
        lab_spec = _lab_spec(str(payload["lab"])) if payload["lab"] else None
        if lab_spec and _spec_executor(lab_spec) != "container":
            payload["image"] = {"ref": "host-process (no container)"}
        else:
            payload["image"] = _docker_image_info((lab_spec or {}).get("image") or SANDBOX_IMAGE)
    except (ValueError, subprocess.TimeoutExpired) as exc:
        payload["image_error"] = str(exc)
    index = _sandbox_index_path(folder)
    if index.is_file():
        lines = [line for line in index.read_text(encoding="utf-8").splitlines() if line.strip()]
        if lines:
            try:
                payload["last_run"] = json.loads(lines[-1])
            except json.JSONDecodeError:
                payload["last_run"] = {"error": "index contains invalid JSON"}
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    print(f"=== SANDBOX STATUS: {slug} ===")
    print("Kind      :", payload["workspace_kind"])
    print("Auth      :", payload["authorization_status"])
    print("Gate      :", payload["gate"])
    print("Baseline  :", "present" if payload["baseline"] else "missing")
    print("Lab       :", payload["lab"] or payload.get("lab_error", "missing lab.json"))
    print("Image     :", (payload["image"] or {}).get("ref", payload.get("image_error", "unknown")))
    print("Operations:", ", ".join(payload["operations"]) or "none")
    last = payload["last_run"]
    if last:
        print(f"Last run  : {last.get('operation')} status={last.get('status')} verdict={last.get('verdict')}")
        print("Evidence  :", last.get("evidence", {}).get("record", "unknown"))
    else:
        print("Last run  : none recorded")
    return 0


def _sandbox_execute(slug: str, operation: str, requested_profile: str | None = None,
                     progress=None) -> dict:
    """Run one registered operation and return its records (no printing).

    This is the single execution path shared by ``sandbox run`` and the Phase 5.3
    auto-lab executor, so the hardened preflight, evidence hashing and
    role-boundary checks cannot diverge between the two entry points.
    """
    if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
        raise ValueError("sandbox slug must be a valid workspace slug (no paths or shell composition)")
    operation = _validate_sandbox_operation_name(operation)
    requested_profile = _validate_sandbox_profile(requested_profile)
    ctx = _sandbox_lab_context(slug)
    if requested_profile:
        profile = phase5.profile_by_id(phase5.load_sandbox_profiles(), requested_profile)
        if profile["state"] != "implemented":
            raise ValueError(f"profile {requested_profile} is a declared adapter only; execution is disabled")
        if ctx["spec"]["lab_id"] != profile.get("lab_id"):
            raise ValueError(f"profile {requested_profile} does not implement lab {ctx['spec']['lab_id']!r}")
    spec = ctx["spec"]
    if operation not in spec["operations"]:
        raise ValueError(f"operation '{operation}' is not in the registered allowlist: "
                         f"{', '.join(sorted(spec['operations']))}")
    if operation not in (ctx["lab"].get("operations") or []):
        raise ValueError(f"operation '{operation}' is not declared in this workspace lab.json; "
                         "the workspace may narrow but never broaden the registered allowlist")
    op = dict(spec["operations"][operation])
    _validate_registered_operation(operation, op)
    preflight = _preflight(ctx, op)
    ctx["source"] = preflight["source"]
    ctx["harness"] = preflight["harness"]
    ctx["patched"] = preflight["patched"]
    ctx["preflight"] = preflight
    executor = _spec_executor(spec)
    image = _docker_image_info(spec.get("image") or SANDBOX_IMAGE) if executor == "container" else None
    repeats = int(op.get("repeat", 1))
    if progress:
        progress("header", {"ctx": ctx, "spec": spec, "operation": operation,
                            "executor": executor, "image": image, "repeats": repeats})
    records = []
    for iteration in range(1, repeats + 1):
        record = _sandbox_run_once(ctx, operation, op, iteration, repeats)
        records.append(record)
        if progress:
            progress("run", record)
    all_ok = all(record["status"] == "PASS" for record in records)
    verdicts = {record["verdict"] for record in records}
    aggregate_verdict = (op.get("aggregate_verdict") if repeats > 1 and len(verdicts) == 1
                         else (records[0]["verdict"] if all_ok else "UNEXPECTED_RESULT"))
    if repeats > 1 and len(verdicts) != 1:
        aggregate_verdict = "REPEATABILITY_FAILED"
        all_ok = False
    aggregate = {
        "schema": "bayyan.sandbox.aggregate.v1",
        "workspace": ctx["folder"].name,
        "lab_id": spec["lab_id"],
        "operation": operation,
        "iterations": repeats,
        "run_ids": [record["run_id"] for record in records],
        "status": "PASS" if all_ok else "FAIL",
        "verdict": aggregate_verdict,
        "per_run_verdicts": [record["verdict"] for record in records],
    }
    agg_dir = ctx["folder"] / "evidence" / "sandbox"
    agg_path = agg_dir / (f"aggregate-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-"
                          f"{operation}-{uuid.uuid4().hex[:8]}.json")
    enforce_role_write_boundary(agg_path)
    agg_path.write_text(json.dumps(aggregate, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"ctx": ctx, "spec": spec, "operation": operation, "op": op,
            "executor": executor, "image": image, "records": records,
            "aggregate": aggregate, "all_ok": all_ok, "aggregate_path": agg_path}


def sandbox_run(args: argparse.Namespace) -> int:
    enforce_role_action("sandbox run", RUNNER_AGENT_ROLES)
    slug = _validate_sandbox_namespace(args, "run")

    def progress(stage: str, payload: dict) -> None:
        if stage == "header":
            ctx, spec = payload["ctx"], payload["spec"]
            image = payload["image"]
            print(f"=== SANDBOX RUN: {spec['lab_id']} / {payload['operation']} ===")
            print("Workspace :", ctx["folder"].name, "(synthetic_local)")
            print("Gate      : PASS (synthetic lab gate; not third-party authorization)")
            print("Baseline  :", ctx["head"])
            print("Executor  :", payload["executor"])
            if image:
                print("Image     :", image["ref"], image["id"][:19] + "...")
                print("Isolation : network=none, read-only rootfs, user=65534:65534, cap-drop ALL, no-new-privileges")
                print("Binds     : source/harness read-only; no Docker socket; no home; no writable host mount")
            else:
                print("Runtime   : local unprivileged process; offline flags; prlimit + wall-clock timeout")
                print("Isolation : process-level only (no network namespace); no RPC, no broadcast, no host writes")
            return
        record = payload
        print(f"  Run {record['iteration']}/{record['iterations']}: "
              f"exit={record['observed']['exit_code']} "
              f"status={record['status']} verdict={record['verdict']} "
              f"({record['observed']['duration_s']}s)")
        print("    Evidence:", record["evidence"]["record"])

    result = _sandbox_execute(slug, getattr(args, "operation", None),
                              getattr(args, "profile", None), progress)
    print("Aggregate :", result["aggregate"]["status"], result["aggregate"]["verdict"])
    print("Evidence  :", result["aggregate_path"].relative_to(ROOT))
    return 0 if result["all_ok"] else 2


def sandbox_verify(args: argparse.Namespace) -> int:
    slug = _validate_sandbox_namespace(args, "verify")
    folder, data = load_target(slug)
    index = _sandbox_index_path(folder)
    if not index.is_file():
        print("No sandbox evidence index; nothing to verify.")
        return 2
    lines = [line for line in index.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        print("Sandbox evidence index is empty.")
        return 2
    failures: list[str] = []
    verified = 0
    for lineno, line in enumerate(lines, 1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            failures.append(f"line {lineno}: invalid JSON: {exc}")
            continue
        if record.get("schema") != SANDBOX_SCHEMA:
            failures.append(f"line {lineno}: wrong schema")
            continue
        evidence = record.get("evidence") or {}
        record_path = ROOT / str(evidence.get("record", ""))
        if not record_path.is_file():
            failures.append(f"line {lineno}: record file missing")
            continue
        if _sha256_file(record_path) != evidence.get("record_sha256"):
            failures.append(f"line {lineno}: record hash mismatch")
            continue
        for kind, key in (("stdout", "stdout"), ("stderr", "stderr")):
            path = ROOT / str(evidence.get(key, ""))
            if not path.is_file():
                failures.append(f"line {lineno}: {kind} file missing")
                continue
            if _sha256_file(path) != evidence.get(f"{kind}_sha256"):
                failures.append(f"line {lineno}: {kind} hash mismatch")
        for rel, expected in (record.get("artifact_hashes") or {}).items():
            path = folder / rel.removeprefix("workspace/")
            if not path.is_file():
                failures.append(f"line {lineno}: input artifact missing: {rel}")
            elif _sha256_file(path) != expected:
                failures.append(f"line {lineno}: input artifact changed since run: {rel}")
        verified += 1
    if failures:
        print("=== SANDBOX EVIDENCE VERIFY: FAIL ===")
        for failure in failures[:20]:
            print("  FAIL |", failure)
        print(f"Verified {verified}/{len(lines)} record(s); {len(failures)} integrity failure(s).")
        return 2
    print("=== SANDBOX EVIDENCE VERIFY: PASS ===")
    print(f"Verified {verified}/{len(lines)} record(s): record/stdout/stderr hashes and input artifact hashes match.")
    return 0


def sandbox_cmd(args: argparse.Namespace) -> int:
    action = getattr(args, "sandbox_action", None)
    if not isinstance(action, str) or action not in SANDBOX_ACTION_FIELDS:
        raise ValueError(f"Unknown sandbox action: {action}")
    role = _active_role()
    if role is not None:
        if role not in REGISTERED_AGENT_ROLES:
            raise RoleBoundaryDenied(f"role boundary: unknown {AGENT_ROLE_ENV}={role!r}")
        if action in SANDBOX_WRITE_ACTIONS and role not in RUNNER_AGENT_ROLES:
            raise RoleBoundaryDenied(
                f"role boundary: {role} may not invoke sandbox action {action!r}")
    _validate_sandbox_namespace(args, action)
    if action == "doctor":
        return sandbox_doctor()
    if action == "list":
        return sandbox_list()
    if action == "status":
        return sandbox_status(args)
    if action == "run":
        return sandbox_run(args)
    if action == "verify":
        return sandbox_verify(args)
    if action in phase53.AUTO_ACTIONS:
        return phase53.AUTO_ACTIONS[action](args)
    raise ValueError(f"Unknown sandbox action: {action}")



def build_parser() -> argparse.ArgumentParser:
    try:
        stage_choices = load_workflow()["_order"]
    except (OSError, ValueError, json.JSONDecodeError):
        stage_choices = ["environment", "scope", "baseline", "source", "threat-model",
                         "hypothesis", "poc", "regression", "dedup", "report", "closed"]
    p = argparse.ArgumentParser(description="Bayyan Audit Foundation (offline, no target traffic)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor", help="Inspect local tool availability; no changes")
    i = sub.add_parser("init", help="Create a new target folder, without cloning")
    i.add_argument("slug")
    i.add_argument("--ecosystem", choices=["web", "evm", "solana", "rust", "other"], default="other")
    for cmd in ["gate", "freeze"]:
        sub.add_parser(cmd).add_argument("slug")
    st = sub.add_parser("status", help="Target scope, gate, baseline and stage progress")
    st.add_argument("slug")
    st.add_argument("--json", action="store_true")
    cp = sub.add_parser("checkpoint", help="Append an audit checkpoint to a JSONL file")
    cp.add_argument("slug")
    cp.add_argument("stage", choices=stage_choices)
    cp.add_argument("--note", required=True)
    cp.add_argument("--role")
    cp.add_argument("--status", choices=STATUS_VOCABULARY)
    fd = sub.add_parser("finding", help="Create a numbered finding template")
    fd.add_argument("slug")
    fd.add_argument("id")
    ro = sub.add_parser("roles", help="List or inspect declarative audit role specs")
    ro.add_argument("role_id", nargs="?")
    ro.add_argument("--json", action="store_true")
    wf = sub.add_parser("workflow", help="Show stage table, blocking checks and next action")
    wf.add_argument("slug")
    wf.add_argument("--json", action="store_true")
    rs = sub.add_parser("resume", help="Show resumable state: last checkpoint, next stage, blockers")
    rs.add_argument("slug")
    rs.add_argument("--json", action="store_true")
    rd = sub.add_parser("readiness", help="Presence-only tool matrix per ecosystem; installs nothing")
    rd.add_argument("--json", action="store_true")
    stage_parser = sub.add_parser("stage", help="Start, complete or skip an orchestration stage")
    stage_sub = stage_parser.add_subparsers(dest="action", required=True)
    for action in ("start", "complete"):
        q = stage_sub.add_parser(action)
        q.add_argument("slug")
        q.add_argument("stage", choices=stage_choices)
    q = stage_sub.add_parser("skip")
    q.add_argument("slug")
    q.add_argument("stage", choices=stage_choices)
    q.add_argument("--reason", required=True)
    pb = sub.add_parser("probe", help="Local version/readiness probe per configured tool; no installs or network")
    pb.add_argument("--json", action="store_true")
    ag = sub.add_parser("agents", help="Compare declarative roles with executable OpenCode agent bindings")
    ag.add_argument("--json", action="store_true")
    sc = sub.add_parser("selfcheck", help="Validate role, workflow, probe and template configuration")
    sc.add_argument("--json", action="store_true")
    sb = sub.add_parser("sandbox", allow_abbrev=False,
                        help="Restricted local synthetic-lab runner (no pulls, no network, no target)")
    sbs = sb.add_subparsers(dest="sandbox_action", required=True)
    sbs.add_parser("doctor", allow_abbrev=False,
                   help="Check Docker and the locally present lab image; never pulls")
    sbs.add_parser("list", allow_abbrev=False, help="List registered synthetic labs")
    ss = sbs.add_parser("status", allow_abbrev=False,
                        help="Show synthetic-lab gate, baseline, image and last run")
    ss.add_argument("slug")
    ss.add_argument("--json", action="store_true")
    sr = sbs.add_parser("run", allow_abbrev=False,
                        help="Run one hard-coded allowlisted lab operation")
    sr.add_argument("slug")
    sr.add_argument("operation", choices=sorted({name for spec in SANDBOX_LABS.values()
                                                for name in spec["operations"]}))
    sr.add_argument("--profile", choices=["WEB_LOCAL", "EVM_LOCAL_FORK", "SOLANA_LOCAL_VALIDATOR",
                                          "RUST_OFFLINE"], default=None,
                    help="Optional adapter profile; only an implemented profile may execute")
    sv = sbs.add_parser("verify", allow_abbrev=False,
                        help="Re-verify sandbox evidence hashes and unchanged inputs")
    sv.add_argument("slug")
    sbs.add_parser("profiles", allow_abbrev=False,
                   help="List declared sandbox adapter profiles (no execution)").add_argument(
        "--json", action="store_true")
    spf = sbs.add_parser("profile", allow_abbrev=False,
                         help="Inspect one declared sandbox adapter profile")
    spf.add_argument("profile_id", choices=["WEB_LOCAL", "EVM_LOCAL_FORK", "SOLANA_LOCAL_VALIDATOR", "RUST_OFFLINE"])
    spf.add_argument("--json", action="store_true")
    spl = sbs.add_parser("plan", allow_abbrev=False,
                         help="Write a dry-run sandbox plan for a synthetic lab (no execution)")
    spl.add_argument("slug")
    spl.add_argument("--profile", required=True,
                     choices=["WEB_LOCAL", "EVM_LOCAL_FORK", "SOLANA_LOCAL_VALIDATOR", "RUST_OFFLINE"])
    spl.add_argument("--json", action="store_true")

    sa = sbs.add_parser("auto", allow_abbrev=False,
                        help="Run the Phase 5.3 auto-lab pipeline (registered operations only)")
    sa.add_argument("slug")
    sa.add_argument("--operations", default=None,
                    help="Comma-separated registered operation ids; default is the full pipeline")
    sa.add_argument("--sandbox-only", action="store_true", dest="sandbox_only",
                    help="Required acknowledgement that every step stays in the local sandbox")
    sa.add_argument("--json", action="store_true")
    sast = sbs.add_parser("auto-status", allow_abbrev=False,
                          help="Show auto-lab runs, refusals and the registered operation count")
    sast.add_argument("slug")
    sast.add_argument("--json", action="store_true")
    sap = sbs.add_parser("auto-plan", allow_abbrev=False,
                         help="Dry-run the auto-lab pipeline without executing anything")
    sap.add_argument("slug")
    sap.add_argument("--operations", default=None,
                     help="Comma-separated registered operation ids; default is the full pipeline")
    sap.add_argument("--json", action="store_true")
    sav = sbs.add_parser("auto-verify", allow_abbrev=False,
                         help="Re-verify auto-lab receipt, evidence and sandbox record hashes")
    sav.add_argument("slug")
    sao = sbs.add_parser("auto-operations", allow_abbrev=False,
                         help="List the registered auto-lab operations (no execution)")
    sao.add_argument("--json", action="store_true")

    ob = sub.add_parser("onboard", help="Validate a target metadata draft, or create a workspace from it")
    obs = ob.add_subparsers(dest="onboard_action", required=True)
    obc = obs.add_parser("check", help="Validate a metadata draft without creating anything")
    obc.add_argument("draft")
    obc.add_argument("--json", action="store_true")
    obn = obs.add_parser("create", help="Create a workspace from a fully validated, user-confirmed draft")
    obn.add_argument("slug")
    obn.add_argument("--draft", required=True)
    obn.add_argument("--confirm-scope-reviewed", action="store_true")
    obn.add_argument("--json", action="store_true")

    pr = sub.add_parser("prioritize", help="Rank hypotheses by risk-first research priority (never severity)")
    pr.add_argument("slug")
    pr.add_argument("--template", action="store_true", help="Scaffold notes/hypotheses.json, never overwriting")
    pr.add_argument("--write", action="store_true", help="Write the derived notes/prioritization.json")
    pr.add_argument("--json", action="store_true")

    eq = sub.add_parser("equivalence", help="Deployment-equivalence evidence ladder")
    eqs = eq.add_subparsers(dest="equivalence_action", required=True)
    eqi = eqs.add_parser("init", help="Create an all-UNVERIFIED deployment-equivalence ledger")
    eqi.add_argument("slug")
    eqr = eqs.add_parser("record", help="Record one verified equivalence state with hash-backed evidence")
    eqr.add_argument("slug")
    eqr.add_argument("state", choices=phase5.EQUIVALENCE_ORDER)
    eqr.add_argument("--evidence", required=True)
    eqr.add_argument("--note", required=True)
    eqr.add_argument("--kind", action="append", default=[])
    eqr.add_argument("--method")
    eqr.add_argument("--artifact-sha256")
    eqr.add_argument("--controls")
    eqr.add_argument("--confirm-not-github-head", action="store_true")
    eqr.add_argument("--user-approved", action="store_true")
    eqc = eqs.add_parser("check", help="Re-verify recorded equivalence evidence and prerequisites")
    eqc.add_argument("slug")
    eqc.add_argument("--json", action="store_true")
    eqs.add_parser("status", help="Alias of check").add_argument("slug")
    eqs.choices["status"].add_argument("--json", action="store_true")

    au = sub.add_parser("autonomy", help="Validate the auto-approval matrix and permission boundaries")
    au.add_argument("--json", action="store_true")

    scn = sub.add_parser("scanners", allow_abbrev=False,
                         help="List registered offline scanners and local binary presence")
    scn.add_argument("--json", action="store_true")
    sst = sub.add_parser("scan-status", allow_abbrev=False,
                         help="Show recorded scanner runs and re-verify their evidence hashes")
    sst.add_argument("slug")
    sst.add_argument("--json", action="store_true")
    for sid, helptext in (
            ("semgrep", "Run the offline Semgrep rule pack on one gated workspace"),
            ("codeql", "Build a local CodeQL database and run the security-extended suite"),
            ("slither", "Run Slither on reviewed Solidity files with the local solc"),
    ):
        sq = sub.add_parser(f"scan-{sid}", allow_abbrev=False, help=helptext)
        sq.add_argument("slug")
    return p


def main() -> int:
    args = build_parser().parse_args()
    try:
        enforce_role_cli_boundary(args)
        if args.cmd == "doctor": detect_tools()
        elif args.cmd == "init": init_target(args)
        elif args.cmd == "gate": return 0 if gate(args) else 2
        elif args.cmd == "freeze": freeze(args)
        elif args.cmd == "status": status(args)
        elif args.cmd == "checkpoint": checkpoint(args)
        elif args.cmd == "finding": finding(args)
        elif args.cmd == "roles": roles_cmd(args)
        elif args.cmd == "workflow": workflow_cmd(args)
        elif args.cmd == "resume": resume_cmd(args)
        elif args.cmd == "readiness": readiness_cmd(args)
        elif args.cmd == "probe": probe_cmd(args)
        elif args.cmd == "agents": agents_cmd(args)
        elif args.cmd == "selfcheck": return 0 if selfcheck_cmd(args) else 2
        elif args.cmd == "sandbox":
            if args.sandbox_action == "profiles": return phase5.sandbox_profiles_view(args)
            if args.sandbox_action == "profile": return phase5.sandbox_profile_cmd(args)
            if args.sandbox_action == "plan": return phase5.sandbox_plan(args)
            return sandbox_cmd(args)
        elif args.cmd == "onboard": return phase5.onboard_cmd(args)
        elif args.cmd == "prioritize": return phase5.prioritize_cmd(args)
        elif args.cmd == "equivalence": return phase5.equivalence_cmd(args)
        elif args.cmd == "autonomy": return phase5.autonomy_cmd(args)
        elif args.cmd == "scanners": return scanners.registry_cmd(args)
        elif args.cmd == "scan-status": return scanners.status_cmd(args)
        elif args.cmd == "scan-semgrep": return scanners.run_cmd(args, "semgrep")
        elif args.cmd == "scan-codeql": return scanners.run_cmd(args, "codeql")
        elif args.cmd == "scan-slither": return scanners.run_cmd(args, "slither")
        elif args.cmd == "stage":
            if args.action == "start": start_stage(args.slug, args.stage)
            elif args.action == "complete": complete_stage(args.slug, args.stage)
            elif args.action == "skip": skip_stage(args.slug, args.stage, args.reason)
            else: raise ValueError(f"Unknown stage action: {args.action}")
        return 0
    except RoleBoundaryDenied as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (ValueError, FileNotFoundError, FileExistsError, RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Bayyan Audit Foundation: offline-first audit workspace controller (stdlib only)."""
from __future__ import annotations
import argparse
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from urllib.parse import urlsplit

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
    result = subprocess.run(["git", "-C", str(repo), *args], text=True, capture_output=True, timeout=15)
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
    folder = workspace(args.slug)
    if folder.exists():
        raise FileExistsError(f"Workspace already exists: {folder}; refusing to overwrite")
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
    (folder / "notes" / "START_HERE.md").write_text(
        "# Audit start\n\n1. Verify official program scope and exact repository.\n"
        "2. Fill `../target.json` with evidence and a full commit hash.\n"
        "3. Clone only the approved source into `../repo/`.\n"
        "4. Run `python3 auditctl.py gate <slug>` and `freeze <slug>` at project root.\n",
        encoding="utf-8"
    )
    print("Workspace created:", folder)
    print("NEXT: fill target.json, validate authorization and source commit. No target was cloned or scanned.")


def gate_conditions(folder: pathlib.Path, data: dict) -> list[tuple[bool, str]]:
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
    print(f"=== SCOPE GATE: {args.slug} ===")
    checks = gate_conditions(folder, data)
    for passed, msg in checks:
        print(f"  {'PASS' if passed else 'FAIL'} | {msg}")
    success = all(passed for passed, _ in checks)
    print("RESULT:", "LOCAL GATE PASSED" if success else "BLOCKED; fix the failed checks")
    print("NOTE: This gate checks self-declared scope metadata and local Git state. It cannot certify authorization, deployed code, or production impact.")
    return success


def freeze(args: argparse.Namespace) -> None:
    folder, data = load_target(args.slug)
    if not all(x for x, _ in gate_conditions(folder, data)):
        raise ValueError("Scope gate failed; refusing to freeze")
    repo = folder / "repo"
    head = git(repo, "rev-parse", "HEAD")
    manifest = {
        "created_utc": stamp(),
        "target": args.slug,
        "head_commit": head,
        "declared_repo_url": data["repository_url"],
        "remote_origin": git(repo, "remote", "get-url", "origin") if "origin" in git(repo, "remote").splitlines() else None,
        "program_rules_url": data["program_rules_url"],
        "production_deployment_match": "UNVERIFIED",
        "scope_authorization": "USER_DECLARED_NOT_INDEPENDENTLY_VERIFIED",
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
    folder, _ = load_target(args.slug)
    workflow = load_workflow()
    if args.stage not in workflow["_order"]:
        raise ValueError(f"Unknown stage '{args.stage}'. Valid: {', '.join(workflow['_order'])}")
    path = folder / "notes" / "checkpoints.jsonl"
    record = {"date_utc": stamp(), "stage": args.stage, "note": args.note}
    role = getattr(args, "role", None)
    status_value = getattr(args, "status", None)
    if role:
        record["role"] = role
    if status_value:
        record["status"] = status_value
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    print("Checkpoint recorded:", args.stage)


def finding(args: argparse.Namespace) -> None:
    folder, _ = load_target(args.slug)
    if not re.fullmatch(r"F-\d{3,4}", args.id):
        raise ValueError("Finding ID must look like F-001")
    dest = folder / "findings" / (args.id + ".md")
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
    path.parent.mkdir(parents=True, exist_ok=True)
    state["updated_utc"] = stamp()
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def log_event(folder: pathlib.Path, record: dict) -> None:
    """Append-only transition ledger; never rewrites earlier lines."""
    path = folder / EVENT_LOG
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def hard_check_status(name: str, folder: pathlib.Path, data: dict) -> tuple[bool, str]:
    if name == "scope_gate":
        checks = gate_conditions(folder, data)
        failed = [msg for ok, msg in checks if not ok]
        if not failed:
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
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("x", encoding="utf-8") as f:
                f.write(text)
            created.append(artifact["path"])
        elif artifact["kind"] in ("dir_has_files", "glob"):
            target.mkdir(parents=True, exist_ok=True)
    return created


def start_stage(slug: str, stage_id: str) -> None:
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
OPENCODE_AGENT_DIRS = (".opencode/agent", ".opencode/agents")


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


def detect_agent_bindings(roles: dict[str, dict], root: pathlib.Path | None = None) -> dict:
    """Compare declarative role specs with project-local executable OpenCode agent bindings."""
    root = root or ROOT
    config_path = root / "opencode.json"
    agent_entries: dict = {}
    config_error = None
    if config_path.is_file():
        try:
            data = read_json(config_path)
            agent = data.get("agent")
            if isinstance(agent, dict):
                agent_entries = agent
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            config_error = str(exc)
    rows = []
    for role_id in sorted(roles):
        source = None
        if role_id in agent_entries:
            source = f"opencode.json#agent.{role_id}"
        else:
            for rel in OPENCODE_AGENT_DIRS:
                candidate = root / rel / f"{role_id}.md"
                if candidate.is_file():
                    source = candidate.relative_to(root).as_posix()
                    break
        rows.append({
            "role": role_id,
            "title": roles[role_id].get("title", ""),
            "declarative": True,
            "executable_binding": source is not None,
            "source": source,
            "integration_status": "BOUND" if source else "MISSING_INTEGRATION",
        })
    return {
        "root": str(root),
        "bound": sum(1 for r in rows if r["executable_binding"]),
        "total": len(rows),
        "config_error": config_error,
        "roles": rows,
        "note": "Declarative role specs are coordination documents, not executable OpenCode subagents. This command only detects project-local agent bindings and never creates or edits them.",
    }


def agents_cmd(args: argparse.Namespace) -> None:
    roles = load_roles()
    report = detect_agent_bindings(roles)
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return
    print("=== ROLE INTEGRATION: declarative specs vs executable OpenCode subagents ===")
    print(f"{'ROLE':<30}{'DECLARATIVE':<13}{'EXECUTABLE BINDING':<22}SOURCE")
    for row in report["roles"]:
        print(f"{row['role']:<30}{('yes' if row['declarative'] else 'no'):<13}"
              f"{row['integration_status']:<22}{row['source'] or '-'}")
    print(f"Bound: {report['bound']}/{report['total']} roles have a project-local executable agent binding.")
    if report["config_error"]:
        print("Config error:", report["config_error"])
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
    return p


def main() -> int:
    args = build_parser().parse_args()
    try:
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
        elif args.cmd == "stage":
            if args.action == "start": start_stage(args.slug, args.stage)
            elif args.action == "complete": complete_stage(args.slug, args.stage)
            elif args.action == "skip": skip_stage(args.slug, args.stage, args.reason)
            else: raise ValueError(f"Unknown stage action: {args.action}")
        return 0
    except (ValueError, FileNotFoundError, FileExistsError, RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

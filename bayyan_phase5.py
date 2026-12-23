"""Phase 5: real-target readiness, implemented offline.

This module adds reusable preparation for authorized real-world audits:

* ``onboard``   - validate a metadata draft and create a workspace *only* from a
                  fully populated, user-confirmed scope/permission record.
* ``prioritize``- risk-first hypothesis ranking from declared scores + evidence.
* ``equivalence``- deployment-equivalence state ladder with hash-backed evidence.
* sandbox profiles - declared adapters for WEB_LOCAL, EVM_LOCAL_FORK,
                  SOLANA_LOCAL_VALIDATOR and RUST_OFFLINE. Only RUST_OFFLINE is an
                  implemented adapter and it delegates to the existing restricted
                  synthetic-lab runner.
* ``autonomy``  - validate the auto-approval matrix: automatic approval exists only
                  for allowlisted local synthetic-lab operations.

Nothing here contacts a network, clones a repository, pulls an image, installs a
tool, executes target code or writes outside the local repository. Target source
and tool output remain untrusted data.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import re
import shutil
import uuid

ROOT = pathlib.Path(__file__).resolve().parent
CONFIG = ROOT / "config"

ONBOARDING_PATH = CONFIG / "onboarding.json"
PRIORITIZATION_PATH = CONFIG / "prioritization.json"
SANDBOX_PROFILES_PATH = CONFIG / "sandbox_profiles.json"
EQUIVALENCE_PATH = CONFIG / "deployment_equivalence.json"
AUTONOMY_PATH = CONFIG / "autonomy.json"

ONBOARDING_SCHEMA = "bayyan.onboarding.v1"
HYPOTHESES_SCHEMA = "bayyan.hypotheses.v1"
EQUIVALENCE_SCHEMA = "bayyan.deployment-equivalence.v1"
SANDBOX_PROFILE_SCHEMA = "bayyan.sandbox-profiles.v1"
AUTONOMY_SCHEMA = "bayyan.autonomy.v1"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
LOCAL_HOME_RE = re.compile(r"(^|[\s\"'])/(?:home|Users)/[A-Za-z0-9._-]+")
HYPOTHESIS_ID_RE = re.compile(r"^H-[0-9]{3}$")
OPERATION_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,48}$")
PROFILE_IDS = ("WEB_LOCAL", "EVM_LOCAL_FORK", "SOLANA_LOCAL_VALIDATOR", "RUST_OFFLINE")
SANDBOX_PROFILES_TOP_FIELDS = frozenset({"schema", "description", "profiles", "boundaries"})
SANDBOX_PROFILE_FIELDS = frozenset({
    "id", "title", "state", "ecosystems", "runtime", "required_binaries", "determinism",
    "evidence_fields", "controls", "forbidden", "refusal_rules", "lab_id", "operations",
    "measured_limitations",
})
SANDBOX_RUNTIME_FIELDS = frozenset({
    "kind", "image", "network", "mainnet_broadcast", "privileges", "isolation",
})
AUTONOMY_TOP_FIELDS = frozenset({
    "schema", "description", "agents", "auto_approve", "ask", "deny",
    "required_denies", "required_asks", "invariants", "escalate_to_user",
})
AUTONOMY_ENTRY_FIELDS = frozenset({
    "id", "command_template", "action", "scope", "preconditions",
    "required_evidence", "max_iterations",
})
AUTONOMY_ACTIONS = frozenset({"run", "verify", "status", "plan", "profiles", "profile",
                               "auto-run", "auto-status", "auto-plan", "auto-verify",
                               "auto-operations"})
AUTONOMY_PRECONDITIONS = frozenset({"synthetic_lab_gate", "baseline_frozen",
                                    "allowlisted_operation"})
AUTONOMY_RULE_FIELDS = frozenset({"action", "resource", "reason"})
AUTONOMY_REQUIRED_RULE_FIELDS = frozenset({"action", "resource"})
SANDBOX_PROFILE_REQUIRED_FIELDS = frozenset({
    "id", "title", "state", "ecosystems", "runtime", "required_binaries", "determinism",
    "evidence_fields", "controls", "forbidden", "refusal_rules", "operations",
})
SANDBOX_RUNTIME_REQUIRED_FIELDS = frozenset({
    "kind", "image", "network", "mainnet_broadcast", "privileges", "isolation",
})
SANDBOX_ECOSYSTEMS = frozenset({"web", "api", "evm", "solana", "rust"})
AUTONOMY_TEMPLATE_PATTERNS = {
    "run": re.compile(r"^python3 auditctl\.py sandbox run <slug> <operation>"
                      r"(?: --profile <profile>)?$"),
    "verify": re.compile(r"^python3 auditctl\.py sandbox verify <slug>$"),
    "status": re.compile(r"^python3 auditctl\.py sandbox status <slug>$"),
    "plan": re.compile(r"^python3 auditctl\.py sandbox plan <slug> --profile <profile>$"),
    "profiles": re.compile(r"^python3 auditctl\.py sandbox profiles$"),
    "profile": re.compile(r"^python3 auditctl\.py sandbox profile <profile>$"),
    "auto-run": re.compile(r"^python3 auditctl\.py sandbox auto <slug> --sandbox-only$"),
    "auto-status": re.compile(r"^python3 auditctl\.py sandbox auto-status <slug>$"),
    "auto-plan": re.compile(r"^python3 auditctl\.py sandbox auto-plan <slug>$"),
    "auto-verify": re.compile(r"^python3 auditctl\.py sandbox auto-verify <slug>$"),
    "auto-operations": re.compile(r"^python3 auditctl\.py sandbox auto-operations$"),
}

SEVERITY_ORDER = ["UNVERIFIED", "CANDIDATE", "LOCALLY_REPRODUCED",
                  "REGRESSION_CONFIRMED", "PRODUCTION_RELEVANCE_VERIFIED"]
EQUIVALENCE_ORDER = ["SOURCE_COMMIT_VERIFIED", "DEPLOYED_BINARY_VERIFIED",
                     "CONFIGURATION_VERIFIED", "STATE_SNAPSHOT_VERIFIED",
                     "LOCAL_POC_REPRODUCED", "REGRESSION_CONFIRMED",
                     "PRODUCTION_RELEVANCE_VERIFIED"]


# ---------------------------------------------------------------------------
# small local helpers (no auditctl import at module import time: avoids a cycle)
# ---------------------------------------------------------------------------

def _a():
    """Return the auditctl module lazily so test monkeypatching still applies."""
    import auditctl  # noqa: PLC0415 - intentional lazy import
    return auditctl


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _read_json(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _guard_write(path: pathlib.Path) -> None:
    """Apply the active agent role's filesystem boundary (no-op without a role)."""
    guard = getattr(_a(), "enforce_role_write_boundary", None)
    if callable(guard):
        guard(path)


def _guard_action(action: str, allowed_roles: tuple[str, ...]) -> None:
    """Apply the active agent role's executor boundary (no-op without a role)."""
    guard = getattr(_a(), "enforce_role_action", None)
    if callable(guard):
        guard(action, allowed_roles)


def _write_json(path: pathlib.Path, value) -> None:
    _guard_write(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    _guard_write(tmp)
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def _sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _dotted(data, path: str):
    current = data
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _text(value) -> str:
    return value.strip() if isinstance(value, str) else ""


def _placeholder(value: str, placeholders) -> bool:
    upper = value.strip().upper()
    return any(upper == token.upper() or upper.startswith(token.upper() + "_")
               or upper.startswith(token.upper() + " ") for token in placeholders)


def _safe_reference(value: str) -> bool:
    if len(value.strip()) < 8:
        return False
    if LOCAL_HOME_RE.search(value) or value.strip().startswith("~/"):
        return False
    return "PRIVATE KEY" not in value.upper()


def _load_config(path: pathlib.Path, schema: str) -> dict:
    if not path.is_file():
        raise ValueError(f"missing Phase 5 configuration: {path.relative_to(ROOT)}")
    try:
        cfg = _read_json(path)
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"invalid Phase 5 configuration {path.name}: {exc}") from exc
    if not isinstance(cfg, dict) or cfg.get("schema") != schema:
        raise ValueError(f"{path.name} must declare schema {schema}")
    return cfg


# ---------------------------------------------------------------------------
# B. Target onboarding
# ---------------------------------------------------------------------------

def load_onboarding_config(path: pathlib.Path | None = None) -> dict:
    cfg = _load_config(path or ONBOARDING_PATH, ONBOARDING_SCHEMA)
    fields = cfg.get("fields")
    if not isinstance(fields, list) or not fields:
        raise ValueError("onboarding config must declare a non-empty 'fields' list")
    for field in fields:
        if not isinstance(field, dict) or not field.get("path") or not field.get("kind"):
            raise ValueError("onboarding field entries need 'path' and 'kind'")
    for key in ("authorization_bases", "deployment_states", "placeholders"):
        if not isinstance(cfg.get(key), list) or not cfg[key]:
            raise ValueError(f"onboarding config needs a non-empty '{key}' list")
    return cfg


def _validate_field(field: dict, value, cfg: dict) -> tuple[bool, str]:
    path = field["path"]
    kind = field["kind"]
    if value is None:
        return False, f"missing required field '{path}'"
    if kind == "text":
        ok = isinstance(value, str) and len(value.strip()) >= int(field.get("min_len", 3))
        return ok, "" if ok else f"'{path}' must be text of at least {field.get('min_len', 3)} characters"
    if kind == "https_url":
        from urllib.parse import urlsplit
        if not isinstance(value, str) or not value.startswith("https://"):
            return False, f"'{path}' must be an https:// URL"
        parts = urlsplit(value)
        if not parts.netloc or "." not in parts.netloc or " " in value:
            return False, f"'{path}' must be a public https URL"
        if _placeholder(value, cfg["placeholders"]):
            return False, f"'{path}' still looks like a placeholder"
        return True, ""
    if kind == "sha":
        ok = isinstance(value, str) and bool(re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", value))
        return ok, "" if ok else f"'{path}' must be a full 40- or 64-character hexadecimal commit/SHA"
    if kind == "sha256":
        ok = isinstance(value, str) and bool(SHA256_RE.fullmatch(value.lower()))
        return ok, "" if ok else f"'{path}' must be a full 64-character lowercase sha256"
    if kind == "enum":
        values = field.get("values") or []
        ok = value in values
        return ok, "" if ok else f"'{path}' must be one of: {', '.join(values)}"
    if kind == "iso_date":
        if not isinstance(value, str) or not ISO_DATE_RE.fullmatch(value):
            return False, f"'{path}' must be an ISO date (YYYY-MM-DD)"
        try:
            dt.date.fromisoformat(value)
        except ValueError:
            return False, f"'{path}' is not a valid calendar date"
        return True, ""
    if kind == "list":
        ok = isinstance(value, list)
        return ok, "" if ok else f"'{path}' must be a list"
    if kind == "nonempty_list":
        ok = (isinstance(value, list) and bool(value)
              and all(isinstance(item, str) and item.strip() for item in value))
        return ok, "" if ok else f"'{path}' must be a non-empty list of non-empty strings"
    if kind == "reference":
        ok = isinstance(value, str) and _safe_reference(value) and not _placeholder(value, cfg["placeholders"])
        return ok, "" if ok else (f"'{path}' must be a local evidence reference (not a home path, "
                                  f"secret or placeholder)")
    if kind == "must_be_false":
        ok = value is False
        return ok, "" if ok else f"'{path}' must be false in this local harness"
    return False, f"'{path}' uses unknown validation kind '{kind}'"


def validate_onboarding(draft, cfg: dict | None = None) -> dict:
    """Validate a target metadata draft. Returns rows + blockers + warnings.

    A passing draft is a *declared-metadata consistency* check. It is not proof
    that a third party authorized the work; the user must still review the
    official program rules manually.
    """
    cfg = cfg or load_onboarding_config()
    if not isinstance(draft, dict):
        raise ValueError("onboarding draft must be a JSON object")
    rows: list[dict] = []

    def add(path: str, ok: bool, message: str, level: str = "blocker") -> None:
        rows.append({"path": path, "ok": bool(ok), "level": level,
                     "message": message if message else "ok"})

    for field in cfg["fields"]:
        path = field["path"]
        value = _dotted(draft, path)
        if field.get("required", True) is False and (value is None or value == "" or value == [] or value == {}):
            continue
        ok, message = _validate_field(field, value, cfg)
        add(path, ok, message)
        if ok and isinstance(value, str) and _placeholder(value, cfg["placeholders"]):
            add(path, False, f"'{path}' still looks like a placeholder")

    ecosystem = _dotted(draft, "ecosystem")
    network = _dotted(draft, "deployment.network")
    if ecosystem in ("evm", "solana"):
        add("deployment.network", bool(_text(network)),
            "EVM/Solana targets must declare the supported network or chain")
    state = _dotted(draft, "deployment.state")
    identifiers = _dotted(draft, "deployment.identifiers")
    if state and state != "SOURCE_ONLY":
        add("deployment.identifiers",
            isinstance(identifiers, list) and bool(identifiers)
            and all(isinstance(item, str) and item.strip() for item in identifiers),
            "A deployment claim needs at least one explicit deployment identifier "
            "(address, program ID, image digest or release)")
    if state == "DEPLOYED_BINARY_VERIFIED":
        add("deployment.binary_artifact_sha256",
            isinstance(_dotted(draft, "deployment.binary_artifact_sha256"), str)
            and bool(SHA256_RE.fullmatch(str(_dotted(draft, "deployment.binary_artifact_sha256")).lower())),
            "A verified deployed binary needs its own sha256 artifact hash")
        add("deployment.state", False,
            "Deployed-binary verification is a deployment-equivalence state; record it with "
            "'equivalence record', not in the onboarding draft", level="warning")

    basis = _dotted(draft, "authorization.basis")
    if basis == "public_bug_bounty_program":
        add("authorization.basis", True,
            "Public program: the user must still manually review scope, exclusions and "
            "safe-harbour terms before testing", level="warning")
    if _dotted(draft, "authorization.reviewed_date"):
        add("authorization.reviewed_date", True,
            "Recorded review date is declared by the user, not independently verified",
            level="warning")
    url = _text(_dotted(draft, "repository.url"))
    origin = _text(_dotted(draft, "repository.origin"))
    if url and origin:
        a = _a()
        try:
            same = a.normalized_remote(url) == a.normalized_remote(origin)
        except (ValueError, AttributeError):
            same = False
        add("repository.origin", same,
            "Declared repository origin differs from repository.url; document mirror/proxy use"
            if not same else "ok", level="warning" if not same else "info")

    confirmed = draft.get("confirmed_scope_review") is True
    add("confirmed_scope_review", confirmed,
        "The user must confirm the scope/permission record was reviewed manually")
    note = _text(draft.get("scope_review_note"))
    add("scope_review_note", len(note) >= 20,
        "Record a short note describing the manual scope review (>= 20 characters)")

    blockers = [row for row in rows if not row["ok"] and row["level"] == "blocker"]
    warnings = [row for row in rows if not row["ok"] and row["level"] == "warning"]
    return {"rows": rows, "blockers": blockers, "warnings": warnings,
            "ok": not blockers,
            "note": ("Declared-metadata consistency only; not third-party authorization. "
                     "Deployed-code equivalence must be recorded separately.")}


def _render_scope_notes(slug: str, draft: dict) -> str:
    program = draft.get("program", {})
    auth = draft.get("authorization", {})
    repo = draft.get("repository", {})
    scope = draft.get("scope", {})
    deploy = draft.get("deployment", {})
    disclosures = draft.get("disclosures", {})

    def bullets(values) -> str:
        return "\n".join(f"- {value}" for value in values) if values else "- (none recorded)"

    return f"""# Scope and authorization record

Target: {slug}
Recorded: {_now()}
Source: validated onboarding draft `notes/onboarding.json`

> Declared metadata only. This record is not proof of third-party authorization.
> The user must review the official program rules manually.

## Program identity
- Program name: {program.get('name', '')}
- Rules URL: {program.get('rules_url', '')}
- Disclosure channel: {program.get('disclosure_channel', '')}
- Severity policy reference: {program.get('severity_policy_ref', '')}

## Authorization basis
- Basis: {auth.get('basis', '')}
- Evidence reference: {auth.get('evidence_reference', '')}
- Reviewed by: {auth.get('reviewed_by', '')} on {auth.get('reviewed_date', '')}

## In-scope assets
{bullets(scope.get('in_scope'))}

## Excluded assets and prohibited techniques
{bullets(scope.get('exclusions'))}

Prohibited techniques:
{bullets(draft.get('testing', {}).get('prohibited'))}

## Local harness constraints
- Production probing allowed: false (must remain false)
- Repository clone: manual user action only
- Credential use: none

## Provenance
- Repository URL: {repo.get('url', '')}
- Origin: {repo.get('origin', '')}
- Branch: {repo.get('branch', '')}
- Full commit SHA: {repo.get('commit', '')}
- Deployment state: {deploy.get('state', '')}
- Network: {deploy.get('network', 'not applicable') or 'not applicable'}
- Deployment identifiers: {', '.join(deploy.get('identifiers') or []) or 'none'}

## Known fixes and disclosures
- Known fixes: {', '.join(disclosures.get('known_fixes') or []) or 'none recorded'}
- Advisories: {', '.join(disclosures.get('advisories') or []) or 'none recorded'}
- Previous submissions: {', '.join(disclosures.get('previous_submissions') or []) or 'none recorded'}

## Outstanding questions before code review
- Deployment equivalence: UNVERIFIED until recorded with `equivalence record`.
- Program rules re-reviewed on: {auth.get('reviewed_date', '')}
"""


def create_target_workspace(slug: str, draft, cfg: dict | None = None, confirm: bool = False) -> pathlib.Path:
    """Create a target workspace from a validated draft. Never clones anything."""
    _guard_action("onboard create", ())
    cfg = cfg or load_onboarding_config()
    result = validate_onboarding(draft, cfg)
    if not result["ok"]:
        first = "; ".join(row["message"] for row in result["blockers"][:3])
        raise ValueError(f"onboarding draft is blocked: {first}")
    if not confirm:
        raise ValueError("refusing to create a target workspace without "
                         "--confirm-scope-reviewed (manual rules review is required)")
    a = _a()
    if not a.SLUG_RE.fullmatch(slug):
        raise ValueError("slug must be lowercase letters, digits and dashes (2-50 chars, leading letter)")
    folder = a.WORKSPACES / slug
    if folder.exists():
        raise FileExistsError(f"workspace already exists: {folder}; existing evidence is never overwritten")
    _guard_write(folder / "target.json")
    for sub in ("repo", "notes", "poc", "evidence", "findings", "snapshots", "reports"):
        (folder / sub).mkdir(parents=True)
    for keep in (folder / "poc" / ".gitkeep", folder / "findings" / ".gitkeep",
                 folder / "reports" / ".gitkeep"):
        _guard_write(keep)
        keep.write_text("", encoding="utf-8")

    program = draft.get("program", {})
    auth = draft.get("authorization", {})
    repo = draft.get("repository", {})
    scope = draft.get("scope", {})
    deployment = draft.get("deployment", {})
    disclosures = draft.get("disclosures", {})
    target = {
        "name": slug,
        "program_name": program.get("name", ""),
        "program_rules_url": program.get("rules_url", ""),
        "authorization_status": "authorized",
        "authorization_evidence": auth.get("evidence_reference", ""),
        "allowed_assets": scope.get("in_scope", []),
        "excluded_assets": scope.get("exclusions", []),
        "repository_url": repo.get("url", ""),
        "pinned_commit": repo.get("commit", ""),
        "ecosystem": draft.get("ecosystem", "other"),
        "production_probing_allowed": False,
        "disclosure_channel": program.get("disclosure_channel", ""),
        "severity_policy_ref": program.get("severity_policy_ref", ""),
        "deployment": deployment,
        "known_fixes": disclosures.get("known_fixes", []),
        "advisories": disclosures.get("advisories", []),
        "previous_submissions": disclosures.get("previous_submissions", []),
        "onboarding": {
            "schema": "bayyan.onboarding.record.v1",
            "created_utc": _now(),
            "reviewed_by": auth.get("reviewed_by", ""),
            "reviewed_date": auth.get("reviewed_date", ""),
            "scope_review_note": draft.get("scope_review_note", ""),
            "declared_metadata_only": True,
        },
    }
    draft_bytes = json.dumps(draft, sort_keys=True).encode("utf-8")
    record = {
        "schema": "bayyan.onboarding.record.v1",
        "target": slug,
        "created_utc": _now(),
        "draft_sha256": hashlib.sha256(draft_bytes).hexdigest(),
        "draft": draft,
        "validation": {"blockers": 0, "warnings": len(result["warnings"]),
                       "note": result["note"]},
    }
    a.write_json(folder / "target.json", target)
    _write_json(folder / "notes" / "onboarding.json", record)
    _guard_write(folder / "notes" / "scope-notes.md")
    (folder / "notes" / "scope-notes.md").write_text(_render_scope_notes(slug, draft), encoding="utf-8")
    return folder


def onboard_cmd(args) -> int:
    cfg = load_onboarding_config()
    if args.onboard_action == "check":
        draft_path = pathlib.Path(args.draft)
        if not draft_path.is_file():
            raise FileNotFoundError(f"draft not found: {draft_path}")
        result = validate_onboarding(_read_json(draft_path), cfg)
        if getattr(args, "json", False):
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(f"=== ONBOARDING DRAFT CHECK: {draft_path} ===")
            for row in result["rows"]:
                if row["ok"]:
                    continue
                print(f"  {row['level'].upper():<7} | {row['path']}: {row['message']}")
            print(f"BLOCKERS: {len(result['blockers'])} | WARNINGS: {len(result['warnings'])}")
            print("RESULT:", "DRAFT CONSISTENT (not authorization)" if result["ok"] else "BLOCKED")
            print("NOTE:", result["note"])
        return 0 if result["ok"] else 2
    if args.onboard_action == "create":
        draft_path = pathlib.Path(args.draft)
        if not draft_path.is_file():
            raise FileNotFoundError(f"draft not found: {draft_path}")
        folder = create_target_workspace(args.slug, _read_json(draft_path), cfg,
                                         confirm=bool(args.confirm_scope_reviewed))
        payload = {"workspace": str(folder.relative_to(ROOT)) if folder.is_relative_to(ROOT) else str(folder),
                   "created_utc": _now(), "next_steps": [
                       "manually clone the authorized repository into repo/ and check out the pinned commit",
                       "python3 auditctl.py gate <slug>",
                       "python3 auditctl.py freeze <slug>",
                   ]}
        if getattr(args, "json", False):
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print("Workspace created (no clone, no network):", payload["workspace"])
            print("Next steps:")
            for step in payload["next_steps"]:
                print("  -", step)
            print("NOTE: the scope gate checks declared metadata; it does not certify authorization.")
        return 0
    raise ValueError(f"unknown onboard action: {args.onboard_action}")


# ---------------------------------------------------------------------------
# C. Risk-first audit prioritization
# ---------------------------------------------------------------------------

def load_prioritization_config(path: pathlib.Path | None = None) -> dict:
    cfg = _load_config(path or PRIORITIZATION_PATH, "bayyan.prioritization.v1")
    factors = cfg.get("factors")
    if not isinstance(factors, list) or not factors:
        raise ValueError("prioritization config needs a non-empty 'factors' list")
    ids = set()
    total = 0
    for factor in factors:
        if not isinstance(factor, dict) or not factor.get("id"):
            raise ValueError("prioritization factors need an 'id'")
        if not isinstance(factor.get("weight"), int) or factor["weight"] <= 0:
            raise ValueError(f"factor {factor['id']} needs a positive integer weight")
        ids.add(factor["id"])
        total += factor["weight"]
    if total != 100:
        raise ValueError(f"prioritization weights must sum to 100 (currently {total})")
    if not isinstance(cfg.get("tiers"), list) or not cfg["tiers"]:
        raise ValueError("prioritization config needs 'tiers'")
    catalog = cfg.get("invariants")
    if not isinstance(catalog, dict) or not catalog:
        raise ValueError("prioritization config needs an 'invariants' catalog")
    for ecosystem, entries in catalog.items():
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"invariant catalog for {ecosystem} must be a non-empty list")
        seen = set()
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("id") or not entry.get("title"):
                raise ValueError(f"invariant entries for {ecosystem} need 'id' and 'title'")
            key = entry["id"].split(":", 1)[-1]
            if key in seen:
                raise ValueError(f"duplicate invariant id {entry['id']}")
            seen.add(key)
    return cfg


def _priority_score(scores: dict, cfg: dict) -> float:
    maximum = int(cfg.get("scale", {}).get("max", 3))
    total = 0.0
    for factor in cfg["factors"]:
        value = int(scores[factor["id"]])
        if factor.get("inverted"):
            total += factor["weight"] * (maximum - value) / maximum
        else:
            total += factor["weight"] * value / maximum
    return round(total, 1)


def _defer_tier(cfg: dict) -> str:
    return min(cfg["tiers"], key=lambda item: item["min"])["tier"]


def _tier_for(score: float, cfg: dict) -> str:
    for tier in sorted(cfg["tiers"], key=lambda item: item["min"], reverse=True):
        if score >= tier["min"]:
            return tier["tier"]
    return _defer_tier(cfg)


def _hypothesis_evidence_ok(folder: pathlib.Path, evidence, scores: dict,
                            factors: list[dict]) -> tuple[bool, str]:
    if not isinstance(evidence, dict):
        return False, "scores >= 2 need an evidence reference per factor"
    high = [f["id"] for f in factors if not f.get("inverted") and int(scores[f["id"]]) >= 2]
    missing = [fid for fid in high if not isinstance(evidence.get(fid), str) or len(evidence[fid].strip()) < 8]
    if missing:
        return False, "high scores without a workspace evidence reference: " + ", ".join(missing)
    for factor_id, reference in evidence.items():
        if not isinstance(reference, str) or len(reference.strip()) < 8:
            return False, f"evidence for '{factor_id}' is empty or too short"
        if LOCAL_HOME_RE.search(reference):
            return False, f"evidence for '{factor_id}' contains a local home path"
        rel = reference.strip().split("#", 1)[0]
        candidate = (folder / rel)
        if rel and not candidate.exists():
            return False, f"evidence for '{factor_id}' points to a missing workspace path: {rel}"
    return True, ""


def _severity_claim_problems(folder: pathlib.Path, target: dict, hypo: dict) -> list[str]:
    problems: list[str] = []
    status = hypo.get("status")
    if status not in SEVERITY_ORDER:
        problems.append(f"unknown status '{status}'")
    if status not in SEVERITY_ORDER or (
            SEVERITY_ORDER.index(status) < SEVERITY_ORDER.index("LOCALLY_REPRODUCED")):
        problems.append("severity requires at least LOCALLY_REPRODUCED status with recorded evidence")
    basis = _text(hypo.get("severity_basis"))
    if len(basis) < 20:
        problems.append("severity_basis must describe the program-policy mapping (>= 20 characters)")
    policy = (_dotted(target, "onboarding.program.severity_policy_ref")
              or _text(target.get("severity_policy_ref")))
    if not policy:
        problems.append("target.json has no program severity policy reference; severity claim refused")
    poc_log = folder / "notes" / "poc-log.md"
    if not poc_log.is_file():
        problems.append("notes/poc-log.md is missing; severity claim refused")
    else:
        text = poc_log.read_text(encoding="utf-8", errors="replace").lower()
        if "positive" not in text or "negative" not in text:
            problems.append("poc log does not record both positive and negative controls")
    poc_dir = folder / "poc"
    artifacts = [path for path in poc_dir.rglob("*")
                 if path.is_file() and path.name not in ("README.md", ".gitkeep")] if poc_dir.is_dir() else []
    if not artifacts:
        problems.append("no PoC artifacts recorded under poc/")
    if status in ("REGRESSION_CONFIRMED", "PRODUCTION_RELEVANCE_VERIFIED"):
        if not (folder / "notes" / "regression.md").is_file():
            problems.append("REGRESSION_CONFIRMED requires notes/regression.md")
    return problems


def validate_hypotheses(ledger, target: dict, folder: pathlib.Path,
                        cfg: dict | None = None) -> dict:
    cfg = cfg or load_prioritization_config()
    if not isinstance(ledger, dict) or ledger.get("schema") != HYPOTHESES_SCHEMA:
        raise ValueError(f"hypotheses ledger must declare schema {HYPOTHESES_SCHEMA}")
    ecosystem = ledger.get("ecosystem") or target.get("ecosystem")
    catalog = cfg["invariants"].get(ecosystem)
    if not catalog:
        raise ValueError(f"no invariant catalog for ecosystem '{ecosystem}'")
    catalog_ids = {entry["id"] for entry in catalog}
    factor_ids = [factor["id"] for factor in cfg["factors"]]
    maximum = int(cfg.get("scale", {}).get("max", 3))
    hypotheses = ledger.get("hypotheses")
    if not isinstance(hypotheses, list):
        raise ValueError("hypotheses ledger needs a 'hypotheses' list")
    seen: set[str] = set()
    rows: list[dict] = []
    rejected: list[dict] = []
    for hypo in hypotheses:
        if not isinstance(hypo, dict):
            raise ValueError("each hypothesis must be an object")
        hypo_id = str(hypo.get("id", ""))
        if not HYPOTHESIS_ID_RE.fullmatch(hypo_id):
            raise ValueError(f"hypothesis id '{hypo_id}' must look like H-001")
        if hypo_id in seen:
            raise ValueError(f"duplicate hypothesis id {hypo_id}")
        seen.add(hypo_id)
        title = _text(hypo.get("title"))
        if len(title) < 8:
            raise ValueError(f"{hypo_id}: title must be at least 8 characters")
        invariant = str(hypo.get("invariant", ""))
        blockers: list[str] = []
        warnings: list[str] = []
        if invariant not in catalog_ids:
            title_lookup = next((entry["title"] for entry in catalog if entry["id"] == invariant), None)
            if not title_lookup:
                if not _text(hypo.get("invariant_description")):
                    blockers.append("invariant is not in the catalog; add 'invariant_description'")
                warnings.append("custom invariant outside the declared catalog")
        scores = hypo.get("scores")
        if not isinstance(scores, dict):
            raise ValueError(f"{hypo_id}: missing 'scores' object")
        missing = [fid for fid in factor_ids if fid not in scores]
        if missing:
            raise ValueError(f"{hypo_id}: missing factor scores: {', '.join(missing)}")
        for fid in factor_ids:
            value = scores[fid]
            if not isinstance(value, int) or isinstance(value, bool) or value < 0 or value > maximum:
                raise ValueError(f"{hypo_id}: score '{fid}' must be an integer 0..{maximum}")
        evidence = hypo.get("evidence")
        evidence_ok, evidence_problem = _hypothesis_evidence_ok(folder, evidence, scores, cfg["factors"])
        if not evidence_ok:
            blockers.append(evidence_problem)
        status = hypo.get("status", "UNVERIFIED")
        if status not in SEVERITY_ORDER:
            blockers.append(f"status '{status}' is not in the status vocabulary")
        duplicate_status = hypo.get("duplicate_status")
        known_fix = _text(hypo.get("known_fix_ref"))
        if known_fix:
            warnings.append(f"known fix referenced ({known_fix}); verify it before investing further")
        score = _priority_score(scores, cfg)
        tier = _tier_for(score, cfg)
        if known_fix or duplicate_status in ("duplicate", "fixed_in_head"):
            if tier != _defer_tier(cfg):
                warnings.append(f"tier capped from {tier} to {_defer_tier(cfg)} due to known fix/duplicate risk")
            tier = _defer_tier(cfg)
        severity = None
        if hypo.get("claimed_severity"):
            problems = _severity_claim_problems(folder, target, hypo)
            if problems:
                blockers.extend(f"severity claim rejected: {problem}" for problem in problems)
            else:
                severity = {"value": hypo.get("claimed_severity"),
                            "basis": hypo.get("severity_basis"),
                            "policy_ref": (_dotted(target, "onboarding.program.severity_policy_ref")
                                           or target.get("severity_policy_ref"))}
        row = {
            "id": hypo_id,
            "title": title,
            "invariant": invariant,
            "status": status,
            "scores": {fid: scores[fid] for fid in factor_ids},
            "score": score,
            "tier": tier,
            "evidence_ok": evidence_ok,
            "known_fix_ref": known_fix or None,
            "duplicate_status": duplicate_status,
            "warnings": warnings,
            "blockers": blockers,
            "severity": severity,
            "recommendation": ("known-fix/duplicate review first" if known_fix or duplicate_status in ("duplicate", "fixed_in_head")
                               else "ranked research order"),
        }
        if duplicate_status in ("duplicate", "fixed_in_head"):
            rejected.append({**row, "reason": f"declared {duplicate_status}"})
        else:
            rows.append(row)
    rows.sort(key=lambda item: (-item["score"], item["id"]))
    for index, row in enumerate(rows, 1):
        row["rank"] = index
    return {
        "schema": "bayyan.prioritization.v1",
        "generated_utc": _now(),
        "ecosystem": ecosystem,
        "weights": {factor["id"]: factor["weight"] for factor in cfg["factors"]},
        "ranking": rows,
        "excluded": rejected,
        "blocked": [row["id"] for row in rows + rejected if row["blockers"]],
        "severity_policy": {
            "assigned": False,
            "note": ("Prioritization is research order, not severity. Severity requires a program "
                     "policy mapping, recorded controls and measured impact. No severity is inferred "
                     "from a public repository."),
        },
    }


def prioritize_cmd(args) -> int:
    a = _a()
    if getattr(args, "template", False):
        _guard_action("prioritize --template", ("poc-validator", "regression-engineer"))
    if getattr(args, "write", False):
        _guard_action("prioritize --write", ("poc-validator", "regression-engineer"))
    folder, target = a.load_target(args.slug)
    ledger_path = folder / "notes" / "hypotheses.json"
    if args.template:
        if ledger_path.exists():
            raise FileExistsError(f"{ledger_path} already exists; templates never overwrite evidence")
        template = ROOT / "templates" / "hypotheses.json"
        ledger = _read_json(template)
        ledger["ecosystem"] = target.get("ecosystem", ledger.get("ecosystem", "rust"))
        _write_json(ledger_path, ledger)
        print("Hypothesis ledger scaffolded:", ledger_path.relative_to(ROOT))
        return 0
    if not ledger_path.is_file():
        raise FileNotFoundError(f"{ledger_path} is missing; run 'prioritize {args.slug} --template' first")
    payload = validate_hypotheses(_read_json(ledger_path), target, folder)
    if args.write:
        out = folder / "notes" / "prioritization.json"
        _write_json(out, payload)
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"=== RISK-FIRST PRIORITIZATION: {args.slug} ({payload['ecosystem']}) ===")
        print("Research order only; this is not a severity assignment.")
        if not payload["ranking"]:
            print("  no rankable hypotheses")
        for row in payload["ranking"]:
            print(f"  {row['rank']:>2}. {row['id']} {row['tier']:<10} score={row['score']:<5} "
                  f"status={row['status']:<24} {row['title']}")
            for warning in row["warnings"]:
                print(f"      warning: {warning}")
            for blocker in row["blockers"]:
                print(f"      BLOCKED: {blocker}")
            if row["severity"]:
                print(f"      severity: {row['severity']['value']} (policy: {row['severity']['policy_ref']})")
        for row in payload["excluded"]:
            print(f"  excluded: {row['id']} ({row['reason']})")
        print("NOTE:", payload["severity_policy"]["note"])
    return 0 if not payload["blocked"] else 2


# ---------------------------------------------------------------------------
# E. Deployment equivalence
# ---------------------------------------------------------------------------

def load_equivalence_config(path: pathlib.Path | None = None) -> dict:
    cfg = _load_config(path or EQUIVALENCE_PATH, EQUIVALENCE_SCHEMA)
    states = cfg.get("states")
    if not isinstance(states, list) or [state.get("id") for state in states] != EQUIVALENCE_ORDER:
        raise ValueError("deployment-equivalence states must be the documented seven-state ladder in order")
    known = set(EQUIVALENCE_ORDER)
    for state in states:
        for requirement in state.get("requires", []):
            if requirement not in known:
                raise ValueError(f"{state['id']} requires unknown state {requirement}")
        if not isinstance(state.get("evidence_kinds"), list) or not state["evidence_kinds"]:
            raise ValueError(f"{state['id']} must declare evidence_kinds")
    return cfg


def _equivalence_path(folder: pathlib.Path) -> pathlib.Path:
    return folder / "notes" / "deployment-equivalence.json"


def init_equivalence(folder: pathlib.Path) -> pathlib.Path:
    _guard_action("equivalence init", ())
    path = _equivalence_path(folder)
    if path.exists():
        raise FileExistsError(f"{path} already exists; existing equivalence evidence is never overwritten")
    payload = {
        "schema": EQUIVALENCE_SCHEMA,
        "target": folder.name,
        "created_utc": _now(),
        "states": {state: {"state": "UNVERIFIED", "evidence": None} for state in EQUIVALENCE_ORDER},
    }
    _write_json(path, payload)
    return path


def _evidence_path(folder: pathlib.Path, reference: str) -> pathlib.Path:
    if not reference or pathlib.PurePath(reference).is_absolute() or reference.startswith("~"):
        raise ValueError("evidence reference must be a workspace-relative path")
    candidate = (folder / reference).resolve()
    try:
        candidate.relative_to(folder.resolve())
    except ValueError as exc:
        raise ValueError("evidence reference escapes the workspace") from exc
    if candidate.is_symlink():
        raise ValueError("symlinked evidence is not accepted")
    if not candidate.is_file():
        raise FileNotFoundError(f"evidence file not found: {reference}")
    return candidate


def _equivalence_entry_view(folder: pathlib.Path, state: dict, entry: dict) -> dict:
    problems: list[str] = []
    if not isinstance(entry, dict) or entry.get("state") != "VERIFIED":
        return {"state": "UNVERIFIED", "problems": []}
    reference = entry.get("evidence")
    try:
        path = _evidence_path(folder, reference)
        if _sha256(path) != entry.get("evidence_sha256"):
            problems.append("evidence hash changed since it was recorded")
    except (ValueError, FileNotFoundError) as exc:
        problems.append(str(exc))
    for kind in state.get("evidence_kinds", []):
        if kind not in (entry.get("kinds") or []):
            problems.append(f"missing recorded evidence kind '{kind}'")
    if problems:
        return {"state": "INVALIDATED", "problems": problems}
    return {"state": "VERIFIED", "problems": [], "entry": entry}


def _source_commit_check(folder: pathlib.Path, target: dict) -> list[str]:
    a = _a()
    problems: list[str] = []
    baseline = folder / "snapshots" / "baseline.json"
    if not baseline.is_file():
        return ["snapshots/baseline.json is missing; run 'freeze'"]
    manifest = _read_json(baseline)
    pinned = _text(target.get("pinned_commit"))
    if manifest.get("head_commit") != pinned:
        problems.append("baseline head does not match target.json pinned_commit")
    repo = folder / "repo"
    if not (repo / ".git").exists():
        problems.append("repo/.git is missing")
        return problems
    try:
        head = a.git(repo, "rev-parse", "HEAD")
    except (RuntimeError, OSError) as exc:
        return [f"git unavailable: {exc}"]
    if head != pinned:
        problems.append("repo HEAD does not match pinned_commit")
    if a.git(repo, "status", "--porcelain") != "":
        problems.append("repo working tree is dirty")
    if not all(ok for ok, _ in a.gate_conditions(folder, target)):
        problems.append("scope gate is not passing")
    return problems


def record_equivalence(args) -> dict:
    _guard_action("equivalence record", ())
    a = _a()
    folder, target = a.load_target(args.slug)
    cfg = load_equivalence_config()
    states = {state["id"]: state for state in cfg["states"]}
    if args.state not in states:
        raise ValueError(f"unknown equivalence state: {args.state}")
    synthetic = a.is_synthetic_lab(target)
    if synthetic and args.state in ("DEPLOYED_BINARY_VERIFIED", "CONFIGURATION_VERIFIED",
                                    "STATE_SNAPSHOT_VERIFIED", "PRODUCTION_RELEVANCE_VERIFIED"):
        raise ValueError("synthetic labs cannot claim deployment or production relevance "
                         "(they are local fixtures, not deployed targets)")
    path = _equivalence_path(folder)
    if not path.is_file():
        raise FileNotFoundError("run 'equivalence init <slug>' first")
    payload = _read_json(path)
    entries = payload.setdefault("states", {})
    note = _text(args.note)
    if len(note) < 20:
        raise ValueError("--note must describe what was verified and how (>= 20 characters)")
    evidence = _evidence_path(folder, args.evidence)
    state_cfg = states[args.state]
    kinds = list(args.kind or [])
    for required in state_cfg["evidence_kinds"]:
        if required not in kinds:
            raise ValueError(f"{args.state} requires evidence kinds: {', '.join(state_cfg['evidence_kinds'])}; "
                             f"missing '{required}' (pass --kind for each)")

    view = {name: _equivalence_entry_view(folder, states[name], entries.get(name, {}))
            for name in EQUIVALENCE_ORDER}
    for requirement in state_cfg.get("requires", []):
        if view[requirement]["state"] != "VERIFIED":
            raise ValueError(f"{args.state} requires {requirement} to be VERIFIED "
                             f"(currently {view[requirement]['state']})")

    extra: dict = {}
    if args.state in ("DEPLOYED_BINARY_VERIFIED", "CONFIGURATION_VERIFIED", "STATE_SNAPSHOT_VERIFIED"):
        declared = _dotted(target, "deployment.state")
        if declared == "SOURCE_ONLY" or not declared:
            raise ValueError("target.json declares SOURCE_ONLY; record the deployment identifiers in the "
                             "onboarding draft before claiming deployed-code evidence")
    if args.state == "SOURCE_COMMIT_VERIFIED":
        problems = _source_commit_check(folder, target)
        if problems:
            raise ValueError("source commit cannot be verified: " + "; ".join(problems))
        extra["verified_commit"] = target["pinned_commit"]
    if args.state == "DEPLOYED_BINARY_VERIFIED":
        if not args.confirm_not_github_head:
            raise ValueError("refusing deployment claim: pass --confirm-not-github-head only after "
                             "verifying the artifact independently of GitHub HEAD")
        digest = _text(args.artifact_sha256).lower()
        if not SHA256_RE.fullmatch(digest):
            raise ValueError("--artifact-sha256 must be the independently measured 64-character sha256")
        if not _text(args.method):
            raise ValueError("--method is required (artifact attestation, on-chain code hash, "
                             "release checksum or signed build manifest)")
        extra.update({"artifact_sha256": digest, "method": args.method,
                      "not_inferred_from_github_head": True})
    if args.state == "LOCAL_POC_REPRODUCED":
        poc_log = folder / "notes" / "poc-log.md"
        if not poc_log.is_file():
            raise ValueError("notes/poc-log.md is missing; a PoC cannot be recorded without its log")
        text = poc_log.read_text(encoding="utf-8", errors="replace").lower()
        if "positive" not in text or "negative" not in text:
            raise ValueError("failed controls block PoC confirmation: record both positive and negative controls")
        if args.controls != "positive+negative":
            raise ValueError("--controls positive+negative is required to confirm a PoC")
        extra["controls"] = "positive+negative"
    if args.state == "REGRESSION_CONFIRMED":
        if not (folder / "notes" / "regression.md").is_file():
            raise ValueError("notes/regression.md is missing; regression cannot be confirmed")
    if args.state == "PRODUCTION_RELEVANCE_VERIFIED":
        if not args.user_approved:
            raise ValueError("production relevance requires explicit --user-approved after human review")
        approval = folder / "notes" / "production-relevance-approval.md"
        if not approval.is_file():
            raise ValueError("missing notes/production-relevance-approval.md with reviewer approval")
        approval_text = approval.read_text(encoding="utf-8", errors="replace")
        if "APPROVED" not in approval_text.upper() or "approved_by:" not in approval_text.lower():
            raise ValueError("approval record must contain APPROVED and an 'approved_by:' line")
        unresolved = [name for name in EQUIVALENCE_ORDER[:-1] if view[name]["state"] != "VERIFIED"]
        if unresolved:
            raise ValueError("production relevance requires all earlier states: "
                             + ", ".join(unresolved))
        extra["user_approved"] = True

    entry = {
        "state": "VERIFIED",
        "evidence": str(evidence.relative_to(folder)),
        "evidence_sha256": _sha256(evidence),
        "kinds": kinds,
        "note": note,
        "recorded_utc": _now(),
        "verified_commit": target.get("pinned_commit"),
        **extra,
    }
    # A re-record is only allowed when the previous entry is the same state/evidence and unchanged,
    # so stale claims cannot silently accumulate.
    previous = entries.get(args.state) or {}
    if previous.get("state") == "VERIFIED" and previous.get("evidence") != entry["evidence"]:
        raise ValueError("state already recorded with different evidence; preserve the old record "
                         "and use a new workspace instead of rewriting history")
    entries[args.state] = entry
    payload["updated_utc"] = _now()
    _write_json(path, payload)
    return entry


def equivalence_view(folder: pathlib.Path, target: dict) -> dict:
    cfg = load_equivalence_config()
    path = _equivalence_path(folder)
    payload = _read_json(path) if path.is_file() else {"states": {}}
    entries = payload.get("states") or {}
    states = {state["id"]: state for state in cfg["states"]}
    rows: list[dict] = []
    resolved: dict[str, str] = {}
    for state_id in EQUIVALENCE_ORDER:
        entry = entries.get(state_id, {})
        view = _equivalence_entry_view(folder, states[state_id], entry)
        status = view["state"]
        problems = list(view["problems"])
        if status == "VERIFIED":
            unmet = [req for req in states[state_id].get("requires", [])
                     if resolved.get(req) != "VERIFIED"]
            if unmet:
                status = "BLOCKED"
                problems.append("prerequisites not verified: " + ", ".join(unmet))
        if state_id == "SOURCE_COMMIT_VERIFIED" and status == "VERIFIED":
            source_problems = _source_commit_check(folder, target)
            if source_problems:
                status = "INVALIDATED"
                problems.extend(source_problems)
        if state_id == "PRODUCTION_RELEVANCE_VERIFIED" and status == "VERIFIED":
            if _a().is_synthetic_lab(target):
                status = "INVALIDATED"
                problems.append("synthetic workspaces cannot claim production relevance")
            elif not (folder / "notes" / "production-relevance-approval.md").is_file():
                status = "INVALIDATED"
                problems.append("approval record disappeared")
        resolved[state_id] = status
        rows.append({"state": state_id, "status": status,
                     "evidence": entry.get("evidence") if entry else None,
                     "note": entry.get("note") if entry else None,
                     "kinds": entry.get("kinds") if entry else [],
                     "artifact_sha256": entry.get("artifact_sha256") if entry else None,
                     "problems": problems})
    return {"schema": EQUIVALENCE_SCHEMA, "target": folder.name,
            "generated_utc": _now(), "states": rows,
            "promoted": [row["state"] for row in rows if row["status"] == "VERIFIED"],
            "boundary_note": ("Source visibility never proves deployed-code equivalence. "
                              "PRODUCTION_RELEVANCE_VERIFIED additionally requires human approval "
                              "and all earlier states.")}


def equivalence_cmd(args) -> int:
    a = _a()
    folder, target = a.load_target(args.slug)
    if args.equivalence_action == "init":
        path = init_equivalence(folder)
        print("Deployment-equivalence ledger created:", path.relative_to(ROOT))
        print("Every state starts UNVERIFIED; record evidence with 'equivalence record'.")
        return 0
    if args.equivalence_action == "record":
        entry = record_equivalence(args)
        print(f"Recorded {args.state}: VERIFIED")
        print("Evidence:", entry["evidence"], "sha256=" + entry["evidence_sha256"][:16] + "...")
        if entry.get("artifact_sha256"):
            print("Artifact sha256:", entry["artifact_sha256"])
        return 0
    view = equivalence_view(folder, target)
    if getattr(args, "json", False):
        print(json.dumps(view, indent=2, ensure_ascii=False))
    else:
        print(f"=== DEPLOYMENT EQUIVALENCE: {args.slug} ===")
        for row in view["states"]:
            print(f"  {row['status']:<12} | {row['state']}")
            if row["evidence"]:
                print(f"               evidence: {row['evidence']}")
            for problem in row["problems"]:
                print(f"               problem: {problem}")
        print("NOTE:", view["boundary_note"])
    invalidated = [row for row in view["states"] if row["status"] == "INVALIDATED"]
    return 2 if invalidated else 0


# ---------------------------------------------------------------------------
# D. Sandbox execution profiles
# ---------------------------------------------------------------------------

def _string_list(value, label: str, allow_empty: bool = False) -> list[str]:
    if not isinstance(value, list) or (not value and not allow_empty):
        raise ValueError(f"{label} must be a non-empty list")
    if not all(isinstance(item, str) and item.strip() for item in value):
        raise ValueError(f"{label} must contain non-empty strings")
    return value


def load_sandbox_profiles(path: pathlib.Path | None = None) -> dict:
    cfg = _load_config(path or SANDBOX_PROFILES_PATH, SANDBOX_PROFILE_SCHEMA)
    unexpected_top = sorted(set(cfg) - SANDBOX_PROFILES_TOP_FIELDS)
    if unexpected_top:
        raise ValueError("sandbox profile config has unexpected field(s): "
                         + ", ".join(unexpected_top))
    if "description" in cfg and (not isinstance(cfg["description"], str)
                                 or not cfg["description"].strip()):
        raise ValueError("sandbox profile config description must be a non-empty string")
    if "boundaries" in cfg:
        _string_list(cfg["boundaries"], "sandbox profile config boundaries")
    profiles = cfg.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        raise ValueError("sandbox profile config needs a non-empty 'profiles' list")
    required = set(PROFILE_IDS)
    ids = [profile.get("id") for profile in profiles if isinstance(profile, dict)]
    if len(profiles) != len(required) or len(ids) != len(profiles) or set(ids) != required:
        raise ValueError(f"sandbox profiles must be exactly {sorted(required)} (found {sorted(set(ids))})")
    a = _a()
    implemented_labs: list[str] = []
    for profile in profiles:
        if not isinstance(profile, dict):
            raise ValueError("sandbox profile entries must be objects")
        profile_id = profile.get("id")
        unexpected = sorted(set(profile) - SANDBOX_PROFILE_FIELDS)
        if unexpected:
            raise ValueError(f"profile {profile_id} has unexpected field(s): "
                             + ", ".join(unexpected))
        missing = sorted(SANDBOX_PROFILE_REQUIRED_FIELDS - set(profile))
        if missing:
            raise ValueError(f"profile {profile_id} missing '{missing[0]}'")
        if not isinstance(profile["title"], str) or not profile["title"].strip():
            raise ValueError(f"profile {profile_id} title must be a non-empty string")
        if profile["state"] not in ("implemented", "declared_unverified_adapter"):
            raise ValueError(f"profile {profile_id} has unknown state")
        ecosystems = _string_list(profile["ecosystems"], f"profile {profile_id} ecosystems")
        if len(set(ecosystems)) != len(ecosystems):
            raise ValueError(f"profile {profile_id} has duplicate ecosystems")
        if not set(ecosystems) <= SANDBOX_ECOSYSTEMS:
            raise ValueError(f"profile {profile_id} has unknown ecosystem(s)")
        _string_list(profile["required_binaries"], f"profile {profile_id} required_binaries",
                     allow_empty=True)
        for key in ("determinism", "evidence_fields", "controls", "forbidden", "refusal_rules"):
            _string_list(profile[key], f"profile {profile_id} {key}")
        if "measured_limitations" in profile:
            _string_list(profile["measured_limitations"],
                         f"profile {profile_id} measured_limitations", allow_empty=True)
        runtime = profile["runtime"]
        if not isinstance(runtime, dict):
            raise ValueError(f"profile {profile_id} runtime must be an object")
        unexpected_runtime = sorted(set(runtime) - SANDBOX_RUNTIME_FIELDS)
        if unexpected_runtime:
            raise ValueError(f"profile {profile_id} runtime has unexpected field(s): "
                             + ", ".join(unexpected_runtime))
        missing_runtime = sorted(SANDBOX_RUNTIME_REQUIRED_FIELDS - set(runtime))
        if missing_runtime:
            raise ValueError(f"profile {profile_id} runtime missing '{missing_runtime[0]}'")
        if runtime.get("mainnet_broadcast") is not False:
            raise ValueError(f"profile {profile_id} must forbid mainnet broadcasting")
        if runtime.get("network") not in ("none", "loopback_only"):
            raise ValueError(f"profile {profile_id} must disable egress (none/loopback_only)")
        if runtime.get("kind") not in ("container", "host_process"):
            raise ValueError(f"profile {profile_id} has an unsafe runtime kind")
        if not isinstance(runtime.get("privileges"), str) or not runtime["privileges"].strip():
            raise ValueError(f"profile {profile_id} runtime privileges must be a non-empty string")
        _string_list(runtime["isolation"], f"profile {profile_id} runtime isolation")
        if runtime["kind"] == "container":
            if not isinstance(runtime.get("image"), str) or not runtime["image"].strip():
                raise ValueError(f"profile {profile_id} container runtime needs a pinned image")
        elif runtime.get("image") is not None:
            raise ValueError(f"profile {profile_id} host runtime must not declare an image")
        if profile["state"] == "implemented" and "lab_id" not in profile:
            raise ValueError(f"implemented profile {profile_id} missing 'lab_id'")
        operations = profile["operations"]
        _string_list(operations, f"profile {profile_id} operations",
                     allow_empty=profile["state"] != "implemented")
        for op_name in operations:
            if not OPERATION_NAME_RE.fullmatch(op_name):
                raise ValueError(f"profile {profile_id} has an invalid operation name {op_name!r}")
        if len(set(operations)) != len(operations):
            raise ValueError(f"profile {profile_id} has duplicate operations")
        if profile["state"] == "implemented":
            lab_id = profile.get("lab_id")
            if not isinstance(lab_id, str) or lab_id not in a.SANDBOX_LABS:
                raise ValueError(f"implemented profile {profile_id} references unknown lab {lab_id!r}")
            implemented_labs.append(lab_id)
            lab = a.SANDBOX_LABS[lab_id]
            executor = a._spec_executor(lab)
            expected_kind = "container" if executor == "container" else "host_process"
            if runtime.get("kind") != expected_kind:
                raise ValueError(f"profile {profile_id} runtime kind does not match lab executor")
            if runtime.get("image") != lab.get("image"):
                raise ValueError(f"profile {profile_id} runtime image does not match the registered lab")
            if not set(operations) <= set(lab["operations"]):
                raise ValueError(f"profile {profile_id} declares operations the runner does not implement")
    if len(set(implemented_labs)) != len(implemented_labs):
        raise ValueError("implemented sandbox profiles must reference distinct registered labs")
    return cfg


def profile_by_id(profiles: dict, profile_id: str) -> dict:
    for profile in profiles["profiles"]:
        if profile["id"] == profile_id:
            return profile
    raise ValueError(f"unknown sandbox profile '{profile_id}'; known: "
                     + ", ".join(profile["id"] for profile in profiles["profiles"]))


def profile_readiness(profile: dict) -> dict:
    """Presence-only readiness. Never pulls an image, never executes a binary."""
    binaries = {}
    for binary in profile.get("required_binaries", []):
        binaries[binary] = shutil.which(binary) is not None
    docker = shutil.which("docker") is not None
    return {
        "binaries": binaries,
        "docker_cli": docker,
        "image_check": ("not_checked_here; 'auditctl sandbox doctor' inspects the local image "
                        "without pulling"),
        "ready_for_execution": bool(profile["state"] == "implemented"
                                    and all(binaries.values()) and docker),
    }


def sandbox_profiles_view(args) -> int:
    profiles = load_sandbox_profiles()
    rows = []
    for profile in profiles["profiles"]:
        readiness = profile_readiness(profile)
        rows.append({"id": profile["id"], "title": profile["title"], "state": profile["state"],
                     "ecosystems": profile["ecosystems"], "network": profile["runtime"]["network"],
                     "implemented": profile["state"] == "implemented",
                     "allowlisted_operations": profile.get("operations", []),
                     "readiness": readiness})
    if getattr(args, "json", False):
        print(json.dumps({"schema": profiles["schema"], "profiles": rows}, indent=2, ensure_ascii=False))
        return 0
    print("=== SANDBOX ADAPTER PROFILES (each delegates to the restricted runner) ===")
    for row in rows:
        print(f"  {row['id']:<24} {row['state']:<26} network={row['network']:<14} {row['title']}")
        print(f"      ecosystems: {', '.join(row['ecosystems'])}")
        if row["allowlisted_operations"]:
            print(f"      allowlisted operations: {', '.join(row['allowlisted_operations'])}")
        else:
            print("      execution: DISABLED until this adapter is implemented and verified")
        missing = [binary for binary, present in row["readiness"]["binaries"].items() if not present]
        if missing:
            print(f"      missing local prerequisites: {', '.join(missing)}")
    print("NOTE: every profile runs through the restricted runner with a hard-coded operation "
          "allowlist and refuses non-synthetic workspaces.")
    return 0


def sandbox_profile_cmd(args) -> int:
    profiles = load_sandbox_profiles()
    profile = profile_by_id(profiles, args.profile_id)
    payload = {**profile, "readiness": profile_readiness(profile)}
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    print(f"=== SANDBOX PROFILE: {profile['id']} ===")
    print("Title     :", profile["title"])
    print("State     :", profile["state"])
    print("Ecosystems:", ", ".join(profile["ecosystems"]))
    print("Network   :", profile["runtime"]["network"], "| mainnet broadcast:",
          profile["runtime"]["mainnet_broadcast"])
    print("Determinism:", "; ".join(profile["determinism"]))
    print("Evidence  :", ", ".join(profile["evidence_fields"]))
    print("Controls  :", "; ".join(profile["controls"]))
    print("Forbidden :", "; ".join(profile["forbidden"]))
    print("Readiness :", "implemented" if profile["state"] == "implemented"
          else "declared only - execution refused")
    for binary, present in payload["readiness"]["binaries"].items():
        print(f"  {binary:<24} {'present' if present else 'missing'}")
    return 0


def sandbox_plan(args) -> int:
    _guard_action("sandbox plan", ("poc-validator", "regression-engineer"))
    a = _a()
    folder, target = a.load_target(args.slug)
    profiles = load_sandbox_profiles()
    profile = profile_by_id(profiles, args.profile)
    if not a.is_synthetic_lab(target):
        raise ValueError("sandbox adapters are restricted to synthetic_local workspaces in Phase 5; "
                         "a real-target run requires an approved scope record and a new workflow")
    failed = [message for ok, message in a.gate_conditions(folder, target) if not ok]
    if failed:
        raise ValueError("synthetic lab gate is blocked: " + "; ".join(failed[:3]))
    baseline = folder / "snapshots" / "baseline.json"
    if not baseline.is_file():
        raise ValueError("sandbox plan requires a frozen baseline; run 'freeze' first")
    ecosystem = target.get("ecosystem")
    if ecosystem not in profile["ecosystems"]:
        raise ValueError(f"target ecosystem '{ecosystem}' does not match profile "
                         f"{profile['id']} ({', '.join(profile['ecosystems'])})")
    spec = None
    if profile["state"] == "implemented":
        lab_id = profile.get("lab_id")
        spec = a.SANDBOX_LABS.get(lab_id)
        if not spec:
            raise ValueError(f"implemented profile {profile['id']} references unknown lab {lab_id!r}")
        lab = a.read_json(folder / "lab.json") if (folder / "lab.json").is_file() else {}
        if lab.get("lab_id") != lab_id:
            raise ValueError(f"workspace lab_id does not match profile lab_id {lab_id!r}")
        allowlisted = sorted(set(profile.get("operations") or []) & set(spec["operations"])
                             & set(lab.get("operations") or []))
        if not allowlisted:
            raise ValueError("profile has no operations that the registered runner implements")
    else:
        allowlisted = []
    plan = {
        "schema": "bayyan.sandbox.plan.v1",
        "created_utc": _now(),
        "workspace": folder.name,
        "workspace_kind": target.get("workspace_kind"),
        "profile": profile["id"],
        "profile_state": profile["state"],
        "execution": ("ENABLED_VIA_RESTRICTED_RUNNER" if profile["state"] == "implemented"
                      else "DISABLED_ADAPTER_UNVERIFIED"),
        "execution_command": (f"python3 auditctl.py sandbox run {folder.name} <operation> --profile {profile['id']}"
                              if profile["state"] == "implemented" else None),
        "allowlisted_operations": allowlisted,
        "network": profile["runtime"]["network"],
        "mainnet_broadcast": False,
        "isolation": profile["runtime"].get("isolation", []),
        "determinism": profile["determinism"],
        "evidence_fields": profile["evidence_fields"],
        "controls": profile["controls"],
        "refusal_rules": profile["refusal_rules"],
        "baseline_commit": target.get("pinned_commit"),
        "note": ("Plan only. No container was started, no network was used, no transaction was "
                 "signed or broadcast."),
    }
    plans_dir = folder / "evidence" / "sandbox" / "plans"
    plans_dir.mkdir(parents=True, exist_ok=True)
    name = (f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-"
            f"{profile['id'].lower()}-{uuid.uuid4().hex[:8]}.json")
    out = plans_dir / name
    _write_json(out, plan)
    try:
        plan["plan_path"] = str(out.relative_to(ROOT))
    except ValueError:
        plan["plan_path"] = str(out)
    if getattr(args, "json", False):
        print(json.dumps(plan, indent=2, ensure_ascii=False))
    else:
        print(f"=== SANDBOX PLAN: {profile['id']} / {folder.name} ===")
        print("Profile state:", profile["state"])
        print("Execution    :", plan["execution"])
        if plan["execution_command"]:
            print("Command      :", plan["execution_command"])
        print("Network      :", plan["network"], "| mainnet broadcast: false")
        print("Operations   :", ", ".join(allowlisted) or "none (adapter not implemented)")
        print("Evidence     :", ", ".join(plan["evidence_fields"]))
        print("Plan written :", plan["plan_path"])
        print("NOTE         :", plan["note"])
    return 0


# ---------------------------------------------------------------------------
# F. Autonomous orchestration policy
# ---------------------------------------------------------------------------

def _autonomy_policy_issues(cfg) -> list[str]:
    """Structural/safety validation of config/autonomy.json (no filesystem access)."""
    issues: list[str] = []
    if not isinstance(cfg, dict):
        return ["autonomy config must be an object"]
    unexpected_top = sorted(set(cfg) - AUTONOMY_TOP_FIELDS)
    if unexpected_top:
        issues.append("autonomy config has unexpected field(s): " + ", ".join(unexpected_top))
    if cfg.get("schema") != AUTONOMY_SCHEMA:
        issues.append(f"autonomy config must declare schema {AUTONOMY_SCHEMA}")
    if "description" in cfg and (not isinstance(cfg["description"], str)
                                 or not cfg["description"].strip()):
        issues.append("autonomy config description must be a non-empty string")
    agents = cfg.get("agents")
    if not isinstance(agents, list) or not agents:
        issues.append("autonomy 'agents' must be a non-empty list")
    elif not all(isinstance(agent, str) and agent.strip() for agent in agents):
        issues.append("autonomy 'agents' must contain non-empty strings")
    elif len(set(agents)) != len(agents):
        issues.append("autonomy 'agents' contains duplicate roles")
    for key in ("auto_approve", "ask", "deny", "required_denies", "required_asks",
                "invariants", "escalate_to_user"):
        value = cfg.get(key)
        if not isinstance(value, list) or not value:
            issues.append(f"autonomy config needs a non-empty '{key}' list")

    entries = cfg.get("auto_approve")
    if isinstance(entries, list):
        for index, entry in enumerate(entries):
            label = f"auto_approve[{index}]"
            if not isinstance(entry, dict):
                issues.append(f"{label} must be an object")
                continue
            entry_id = entry.get("id")
            if not isinstance(entry_id, str) or not entry_id.strip():
                issues.append(f"{label} needs a non-empty 'id'")
            else:
                label = f"auto-approval '{entry_id}'"
            unexpected = sorted(set(entry) - AUTONOMY_ENTRY_FIELDS)
            if unexpected:
                issues.append(f"{label} has unexpected field(s): " + ", ".join(unexpected))
            template = entry.get("command_template")
            if not isinstance(template, str) or not template.strip():
                issues.append(f"{label} needs a non-empty 'command_template'")
                template = ""
            action = entry.get("action")
            if action not in AUTONOMY_ACTIONS:
                issues.append(f"{label} has unknown action {action!r}")
            elif template and not AUTONOMY_TEMPLATE_PATTERNS[action].fullmatch(template):
                issues.append(f"{label} is not a sandbox-only command: {template!r}")
            lowered = template.lower()
            for token in ("curl", "wget", "http://", "https://", "git ", "pip ", "npm ",
                          "docker pull", "submit", "email", "push"):
                if token in lowered:
                    issues.append(f"{label} mentions a forbidden capability ({token})")
            if entry.get("scope") != "synthetic_local_only":
                issues.append(f"{label} must be scoped to synthetic_local_only")
            preconditions = entry.get("preconditions")
            if (not isinstance(preconditions, list) or not preconditions
                    or not all(isinstance(item, str) and item.strip()
                               for item in preconditions)):
                issues.append(f"{label} must declare a non-empty 'preconditions' list")
            else:
                if len(set(preconditions)) != len(preconditions):
                    issues.append(f"{label} has duplicate preconditions")
                unknown = sorted(set(preconditions) - AUTONOMY_PRECONDITIONS)
                if unknown:
                    issues.append(f"{label} has unknown precondition(s): " + ", ".join(unknown))
                for required in ("synthetic_lab_gate", "baseline_frozen"):
                    if required not in preconditions:
                        issues.append(f"{label} misses precondition '{required}'")
            if "required_evidence" in entry:
                evidence = entry["required_evidence"]
                if (not isinstance(evidence, list)
                        or not all(isinstance(item, str) and item.strip() for item in evidence)):
                    issues.append(f"{label} required_evidence must be a list of non-empty strings")
                elif len(set(evidence)) != len(evidence):
                    issues.append(f"{label} has duplicate required_evidence fields")
            if "max_iterations" in entry:
                max_iterations = entry["max_iterations"]
                if (not isinstance(max_iterations, int) or isinstance(max_iterations, bool)
                        or not 1 <= max_iterations <= 3):
                    issues.append(f"{label} max_iterations must be an integer 1-3")

    for key in ("ask", "deny", "required_denies", "required_asks"):
        rows = cfg.get(key)
        if not isinstance(rows, list):
            continue
        allowed_fields = (AUTONOMY_RULE_FIELDS if key in ("ask", "deny")
                          else AUTONOMY_REQUIRED_RULE_FIELDS)
        for index, row in enumerate(rows):
            label = f"{key}[{index}]"
            if not isinstance(row, dict):
                issues.append(f"{label} must be an object")
                continue
            unexpected = sorted(set(row) - allowed_fields)
            if unexpected:
                issues.append(f"{label} has unexpected field(s): " + ", ".join(unexpected))
            action = row.get("action")
            if not isinstance(action, str) or not action.strip():
                issues.append(f"{label} needs a non-empty 'action'")
            resource = row.get("resource")
            if key != "ask" or "resource" in row:
                if not isinstance(resource, str) or not resource.strip():
                    issues.append(f"{label} needs a non-empty 'resource'")
            if "reason" in row and (not isinstance(row["reason"], str)
                                    or not row["reason"].strip()):
                issues.append(f"{label} reason must be a non-empty string")

    for key in ("invariants", "escalate_to_user"):
        rows = cfg.get(key)
        if not isinstance(rows, list):
            continue
        if not all(isinstance(item, str) and item.strip() for item in rows):
            issues.append(f"autonomy '{key}' must contain non-empty strings")
        elif len(set(rows)) != len(rows):
            issues.append(f"autonomy '{key}' contains duplicate entries")
    return issues


def load_autonomy_config(path: pathlib.Path | None = None) -> dict:
    cfg = _load_config(path or AUTONOMY_PATH, AUTONOMY_SCHEMA)
    issues = _autonomy_policy_issues(cfg)
    if issues:
        raise ValueError("autonomy config invalid: " + "; ".join(issues[:5]))
    return cfg


def _permission_rows(path: pathlib.Path) -> list[dict]:
    data = _read_json(path)
    permissions = data.get("permissions")
    if not isinstance(permissions, list):
        raise ValueError(f"{path.name}: no permissions list")
    return [row for row in permissions if isinstance(row, dict)]


def validate_autonomy(cfg: dict | None = None, root: pathlib.Path | None = None) -> dict:
    root = root or ROOT
    a = _a()
    empty_stats = {"auto_approvals": 0, "interactive": 0, "denied": 0, "agents": 0}
    if cfg is None:
        try:
            cfg = load_autonomy_config()
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            return {"ok": False, "issues": [str(exc)], "warnings": [], "stats": empty_stats}
    if not isinstance(cfg, dict):
        return {"ok": False, "issues": ["autonomy config must be an object"],
                "warnings": [], "stats": empty_stats}
    issues: list[str] = list(_autonomy_policy_issues(cfg))
    warnings: list[str] = []
    roles = a.load_roles()
    agents = cfg.get("agents")
    if not isinstance(agents, list) or not all(isinstance(agent, str) for agent in agents):
        if not any("'agents'" in issue for issue in issues):
            issues.append("autonomy 'agents' must list exactly the eight registered roles")
    elif sorted(agents) != sorted(roles):
        issues.append("autonomy 'agents' must list exactly the eight registered roles")

    permissions = _permission_rows(root / "opencode.json")
    def has(action: str, resource: str, effect: str) -> bool:
        return any(row.get("action") == action and row.get("resource") == resource
                   and row.get("effect") == effect for row in permissions)
    required_denies = cfg.get("required_denies")
    if isinstance(required_denies, list):
        for required in required_denies:
            if not isinstance(required, dict):
                continue
            action, resource = required.get("action"), required.get("resource")
            if not isinstance(action, str) or not isinstance(resource, str):
                continue
            if not has(action, resource, "deny"):
                issues.append(f"opencode.json is missing required deny: {action} {resource}")
    required_asks = cfg.get("required_asks")
    if isinstance(required_asks, list):
        for required in required_asks:
            if not isinstance(required, dict):
                continue
            action, resource = required.get("action"), required.get("resource")
            if not isinstance(action, str) or not isinstance(resource, str):
                continue
            if not has(action, resource, "ask"):
                issues.append(f"opencode.json is missing required ask: {action} {resource}")
    for row in permissions:
        if row.get("effect") != "allow":
            continue
        if row.get("action") == "shell" and row.get("resource") in ("*", "**"):
            issues.append("opencode.json allows unrestricted shell (shell *)")
        if row.get("action") in ("webfetch", "websearch", "external_directory") and row.get("resource") == "*":
            issues.append(f"opencode.json allows unrestricted {row['action']}")
    role_folder = root / ".opencode" / "agents"
    if not role_folder.is_dir():
        issues.append(".opencode/agents is missing; no executable roles are bound")
    else:
        for role_id in roles:
            if not (role_folder / f"{role_id}.md").is_file():
                issues.append(f"missing executable agent definition for {role_id}")
    invariants_rows = cfg.get("invariants")
    invariants = set(invariants_rows) if isinstance(invariants_rows, list) else set()
    for required in ("no_network_egress", "no_package_install", "no_git_push",
                     "no_report_submission", "no_production_contact", "no_gate_weakening",
                     "no_mainnet_broadcast"):
        if required not in invariants:
            issues.append(f"autonomy invariants must include '{required}'")
    ask_rows = cfg.get("ask")
    if isinstance(ask_rows, list):
        for entry in ask_rows:
            if not isinstance(entry, dict):
                continue
            if entry.get("action") in ("edit", "shell", "external_directory", "webfetch", "websearch"):
                continue
            warnings.append(f"ask entry '{entry.get('action')}' is not a known interactive action")
    def list_len(key: str) -> int:
        value = cfg.get(key)
        return len(value) if isinstance(value, list) else 0
    return {"ok": not issues, "issues": issues, "warnings": warnings,
            "stats": {"auto_approvals": list_len("auto_approve"),
                      "interactive": list_len("ask"),
                      "denied": list_len("deny"),
                      "agents": len(roles)}}


def autonomy_cmd(args) -> int:
    result = validate_autonomy()
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print("=== AUTONOMY POLICY (local synthetic-lab approvals only) ===")
        cfg = load_autonomy_config()
        for entry in cfg["auto_approve"]:
            print(f"  AUTO   | {entry['command_template']}")
            print(f"         | scope={entry.get('scope')} preconditions={', '.join(entry.get('preconditions') or [])}")
        print(f"  ASK    | {len(cfg.get('ask') or [])} interactive action(s)")
        print(f"  DENY   | {len(cfg.get('deny') or [])} rule(s) + "
              f"{len(cfg.get('required_denies') or [])} required opencode.json denies")
        for issue in result["issues"]:
            print("  FAIL   |", issue)
        for warning in result["warnings"]:
            print("  WARN   |", warning)
        print("RESULT:", "PASS" if result["ok"] else "FAIL")
        print("NOTE: automatic approval never covers real targets, network access, installs, "
              "pushes or report submission.")
    return 0 if result["ok"] else 2


# ---------------------------------------------------------------------------
# Phase 5 selfcheck (used by 'auditctl selfcheck')
# ---------------------------------------------------------------------------

def selfcheck_results() -> list[tuple[bool, str]]:
    results: list[tuple[bool, str]] = []
    try:
        cfg = load_onboarding_config()
        results.append((True, f"onboarding config valid ({len(cfg['fields'])} field rules, "
                              f"{len(cfg['authorization_bases'])} authorization bases)"))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        results.append((False, f"onboarding config: {exc}"))
    try:
        cfg = load_prioritization_config()
        results.append((True, f"prioritization config valid ({sum(len(v) for v in cfg['invariants'].values())} "
                              f"invariants across {len(cfg['invariants'])} ecosystems, weights sum to 100)"))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        results.append((False, f"prioritization config: {exc}"))
    try:
        cfg = load_sandbox_profiles()
        a = _a()
        implemented = [p["id"] for p in cfg["profiles"] if p["state"] == "implemented"]
        problems: list[str] = []
        for profile in cfg["profiles"]:
            if profile["state"] != "implemented":
                problems.append(f"{profile['id']} is not implemented")
                continue
            spec = a.SANDBOX_LABS.get(profile.get("lab_id"))
            if not spec:
                problems.append(f"{profile['id']} -> unregistered lab {profile.get('lab_id')!r}")
                continue
            if not set(profile.get("operations") or []) <= set(spec["operations"]):
                problems.append(f"{profile['id']} declares operations the runner does not implement")
            if profile["runtime"].get("mainnet_broadcast") is not False:
                problems.append(f"{profile['id']} does not forbid mainnet broadcast")
            if profile["runtime"].get("network") not in ("none", "loopback_only"):
                problems.append(f"{profile['id']} does not disable egress")
        results.append((not problems,
                        f"sandbox profiles valid ({len(cfg['profiles'])} profiles, "
                        f"{len(implemented)} implemented and each linked to a registered lab"
                        + ("; " + "; ".join(problems[:3]) if problems else "") + ")"))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        results.append((False, f"sandbox profiles: {exc}"))
    try:
        cfg = load_equivalence_config()
        results.append((True, f"deployment-equivalence ladder valid ({len(cfg['states'])} states)"))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        results.append((False, f"deployment-equivalence config: {exc}"))
    try:
        result = validate_autonomy()
        detail = (f"autonomy policy valid ({result['stats']['auto_approvals']} auto approval(s), "
                  f"{result['stats']['denied']} deny rule(s); no real-target or network approval)")
        if not result["ok"]:
            detail = "autonomy policy: " + "; ".join(result["issues"][:4])
        results.append((result["ok"], detail))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        results.append((False, f"autonomy policy: {exc}"))
    return results

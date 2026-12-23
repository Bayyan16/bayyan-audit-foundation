"""Phase 5.3: Full Auto Local Lab Mode.

A *dedicated isolated executor* for uninterrupted, already-authorised local
security research. It never invents capability: every step is a named entry in
``OPERATIONS`` below, every execution step delegates to an operation that is
already registered in the restricted synthetic-lab runner, and every artefact is
written inside ``workspaces/<slug>/``.

Guarantees enforced in code (not only in prose):

* Only ``workspace_kind == synthetic_local`` workspaces with
  ``authorization_status == synthetic_local_fixture`` and
  ``production_probing_allowed == false`` may run.
* The synthetic gate must PASS and the frozen baseline must match repo HEAD.
* Operation ids, sandbox operation ids and pipeline selection are exact
  allowlist matches; a workspace can narrow a run but never add an operation.
* Analysis reads only the declared fixture files; nothing is contacted over a
  network and no package is installed.
* No live-RPC/credential environment variable may be present; if one is, the
  pipeline refuses before doing anything.
* All writes are confined to ``evidence/auto/`` and the two append-only notes
  ledgers; the repository source is never modified (the patch is applied only
  inside the sandbox's own temporary copy).
* Results are classified ``SYNTHETIC_LOCAL_ONLY`` with
  ``production_claim = NONE``. A passing sandbox reproduction is not production
  severity, exploitability or deployed-code evidence.

Nothing in this module is a general-purpose shell: there is no shell execution
mode, no user-supplied command, and no path taken from untrusted input.
"""
from __future__ import annotations

import datetime as dt
import difflib
import hashlib
import json
import pathlib
import re
import sys
import uuid

ROOT = pathlib.Path(__file__).resolve().parent

PLAN_SCHEMA = "bayyan.auto-lab.plan.v1"
RECEIPT_SCHEMA = "bayyan.auto-lab.receipt.v1"
INDEX_SCHEMA = "bayyan.auto-lab.index.v1"
REGISTRY_SCHEMA = "bayyan.auto-lab.registry.v1"

EVIDENCE_REL = "evidence/auto"
CHECKPOINT_REL = "notes/checkpoints.jsonl"
ORCHESTRATION_REL = "notes/orchestration.jsonl"
INDEX_REL = f"{EVIDENCE_REL}/index.jsonl"

CLASSIFICATION = "SYNTHETIC_LOCAL_ONLY"
PRODUCTION_CLAIM = "NONE"
MAX_OPERATIONS = 32
MAX_DIFF_BYTES = 16_384
MAX_TEXT_BYTES = 256 * 1024

OPERATION_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,48}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Environment variables that would indicate a live chain/RPC or host credential
# is present. Their presence makes automatic execution unsafe, so the executor
# refuses instead of guessing.
FORBIDDEN_ENV_MARKERS = (
    "RPC_URL", "ETH_RPC_URL", "SOLANA_RPC_URL", "SOLANA_URL", "ANCHOR_PROVIDER_URL",
    "INFURA", "ALCHEMY", "QUICKNODE", "PRIVATE_KEY", "MNEMONIC", "KEYPAIR",
    "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "GH_TOKEN", "OPENAI_API_KEY",
)

# Workspace writes the executor is allowed to perform (relative to the target
# workspace). Everything else is refused before opening a file.
WRITE_PREFIXES = (EVIDENCE_REL + "/",)
WRITE_FILES = (CHECKPOINT_REL, ORCHESTRATION_REL)

# Stage ownership: every stage is delegated to one of the eight registered
# agents. Validated against auditctl.REGISTERED_AGENT_ROLES at run time.
STAGE_OWNER = {
    "source-map": "source-code-analyst",
    "static-scan": "source-code-analyst",
    "invariants": "source-code-analyst",
    "fuzz-corpus": "poc-validator",
    "poc": "poc-validator",
    "controls": "poc-validator",
    "fuzz-lite": "poc-validator",
    "offline-fork": "poc-validator",
    "patch-apply": "regression-engineer",
    "regression": "regression-engineer",
    "regression-controls": "regression-engineer",
    "fuzz-regression": "regression-engineer",
    "exploit-sim": "vulnerability-researcher",
    "delegate": "master-coordinator",
    "checkpoint": "master-coordinator",
    "evidence-bundle": "security-reporter",
}

WORKFLOW_STAGE = {
    "source-map": "source",
    "static-scan": "source",
    "invariants": "threat-model",
    "fuzz-corpus": "hypothesis",
    "poc": "poc",
    "controls": "poc",
    "fuzz-lite": "poc",
    "offline-fork": "poc",
    "patch-apply": "regression",
    "regression": "regression",
    "regression-controls": "regression",
    "fuzz-regression": "regression",
    "exploit-sim": "poc",
    "delegate": "report",
    "checkpoint": "report",
    "evidence-bundle": "report",
}

# lab_id -> analysis profile. Falls back to the lab spec ``kind`` for any future
# synthetic lab, which then simply yields an empty rule set (no invented hits).
LAB_PROFILE = {
    "rust-authz": "rust",
    "web-authz": "web",
    "evm-vault": "evm",
    "solana-signer": "solana",
}

# Hard-coded heuristic rules. A hit is a *lead*, never a finding: it is recorded
# with confidence HEURISTIC and cannot be promoted to a severity by this module.
SCAN_RULES = {
    "rust": (
        {"id": "BAY-RUST-AUTHZ-001", "invariant": "INV-AUTHZ-CALLER",
         "pattern": r"pub fn withdraw\([^)]*caller: &str",
         "message": "authorization entry point accepts a caller identity"},
        {"id": "BAY-RUST-AUTHZ-002", "invariant": "INV-AUTHZ-CALLER",
         "pattern": r"let _ = caller;",
         "message": "caller identity is explicitly discarded before use"},
        {"id": "BAY-RUST-AUTHZ-003", "invariant": "INV-AUTHZ-REFERENCE",
         "pattern": r"pub fn withdraw_guarded\(",
         "message": "guarded reference implementation present (negative-control anchor)"},
    ),
    "web": (
        {"id": "BAY-WEB-AUTHZ-001", "invariant": "INV-WEB-IDENTITY",
         "pattern": r'TOKENS\.get\(token,\s*"[a-z]+"\)',
         "message": "unknown or missing token silently maps to a default principal"},
        {"id": "BAY-WEB-SQLI-001", "invariant": "INV-WEB-PARAM",
         "pattern": r'f"SELECT[^\n]*\{user\}',
         "message": "SQL statement built by string interpolation of the caller identity"},
        {"id": "BAY-WEB-EXEC-001", "invariant": "INV-WEB-EXEC",
         "pattern": r"subprocess\.run\(f\"",
         "message": "subprocess invoked with an interpolated command string"},
    ),
    "evm": (
        {"id": "BAY-EVM-AUTHZ-001", "invariant": "INV-EVM-CALLER",
         "pattern": r"function withdrawAll\(address payable to\)",
         "message": "withdrawal entry point accepts an arbitrary destination"},
        {"id": "BAY-EVM-AUTHZ-002", "invariant": "INV-EVM-ACCOUNTING",
         "pattern": r"balances\[to\] = 0;",
         "message": "balance accounting is reset for a caller-supplied address"},
        {"id": "BAY-EVM-AUTHZ-003", "invariant": "INV-EVM-CALLER",
         "pattern": r"msg\.sender", "absent_in": r"function withdrawAll[^}]*\}",
         "message": "no msg.sender authorization check inside withdrawAll"},
    ),
    "solana": (
        {"id": "BAY-SOL-SIGNER-001", "invariant": "INV-SOL-AUTHORITY",
         "pattern": r"let authority = next_account_info\(iter\)\?;",
         "message": "authority account is read from the instruction accounts"},
        {"id": "BAY-SOL-SIGNER-002", "invariant": "INV-SOL-SIGNER",
         "pattern": r"authority\.is_signer", "absent_in": r"pub fn process_instruction[^}]*\}",
         "message": "authority.is_signer is never checked in the instruction path"},
        {"id": "BAY-SOL-SIGNER-003", "invariant": "INV-SOL-STATE",
         "pattern": r"try_borrow_mut_data",
         "message": "config account data is mutated after the unchecked authority"},
    ),
}

INVARIANT_STATEMENTS = {
    "INV-AUTHZ-CALLER": "Only the recorded account owner may move that account's funds.",
    "INV-AUTHZ-REFERENCE": "A guarded reference path exists and must keep denying foreign callers.",
    "INV-WEB-IDENTITY": "An absent or unknown bearer token must never resolve to a real principal.",
    "INV-WEB-PARAM": "Caller-controlled values never become query structure.",
    "INV-WEB-EXEC": "Caller-controlled values never become part of a shell command.",
    "INV-EVM-CALLER": "Only the balance owner may withdraw that balance.",
    "INV-EVM-ACCOUNTING": "Total deposits equal the sum of tracked balances after every call.",
    "INV-SOL-AUTHORITY": "The authority account is resolved from the instruction accounts.",
    "INV-SOL-SIGNER": "Only a signer authority may rewrite configuration state.",
    "INV-SOL-STATE": "Configuration state changes only after all authority checks pass.",
}

# Deterministic property corpus. This is *not* coverage-guided fuzzing: it is a
# fixed, reproducible set of boundary inputs whose execution is delegated to the
# registered, sandboxed repeat operation.
FUZZ_CORPUS = {
    "rust": (
        {"owner": "alice", "caller": "alice", "amount": 1,
         "property": "authorized owner withdrawal succeeds"},
        {"owner": "alice", "caller": "mallory", "amount": 1,
         "property": "unauthorized caller withdrawal is rejected"},
        {"owner": "alice", "caller": "alice", "amount": 101,
         "property": "insufficient funds is still rejected"},
        {"owner": "alice", "caller": "", "amount": 0,
         "property": "empty caller with zero amount changes nothing"},
    ),
    "web": (
        {"method": "GET", "path": "/invoices", "token": None,
         "property": "missing token is not upgraded to a principal"},
        {"method": "GET", "path": "/invoices", "token": "bogus-token",
         "property": "unknown token is not upgraded to a principal"},
        {"method": "GET", "path": "/invoices?id=1 OR 1=1", "token": "bob-token",
         "property": "predicate injection cannot widen the row set"},
        {"method": "GET", "path": "/export?fmt=json;id", "token": "alice-token",
         "property": "format parameter cannot inject a command"},
    ),
    "evm": (
        {"caller": "attacker", "target": "alice", "value": "1 ether",
         "property": "unauthorized withdrawAll reverts"},
        {"caller": "alice", "target": "alice", "value": "1 ether",
         "property": "owner withdrawAll succeeds"},
        {"caller": "attacker", "deposit": "1 wei",
         "property": "deposit credits only the sender"},
    ),
    "solana": (
        {"authority_is_signer": False, "writes_config": True,
         "property": "non-signer cannot rewrite configuration"},
        {"authority_is_signer": True, "writes_config": True,
         "property": "signer authority may rewrite configuration"},
        {"data_len": 2, "authority_is_signer": True,
         "property": "malformed instruction data is rejected"},
    ),
}


# ---------------------------------------------------------------------------
# Lazy auditctl access (avoids an import cycle and keeps monkeypatching working)
# ---------------------------------------------------------------------------

def _a():
    import auditctl  # noqa: PLC0415 - intentional lazy import
    return auditctl


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_json(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _workspace_rel(path: pathlib.Path) -> str:
    """Repository-relative evidence path (workspace-relative when outside ROOT)."""
    a = _a()
    path = pathlib.Path(path)
    try:
        return str(path.relative_to(a.ROOT))
    except ValueError:
        return "workspaces/" + str(path.relative_to(a.WORKSPACES))


def _resolve_rel(rel) -> pathlib.Path:
    """Resolve a recorded relative path (absolute paths pass through)."""
    a = _a()
    path = pathlib.Path(str(rel))
    if path.is_absolute():
        return path
    text = str(rel)
    if text.startswith("workspaces/"):
        return a.WORKSPACES / text[len("workspaces/"):]
    return a.ROOT / text


# ---------------------------------------------------------------------------
# Operation registry
# ---------------------------------------------------------------------------

def _op(op_id: str, title: str, kind: str, description: str,
        *, sandbox_operation: str | None = None, requires: tuple[str, ...] = (),
        timeout_s: int = 120) -> dict:
    if kind not in ("analysis", "sandbox", "derive", "record", "bundle"):
        raise ValueError(f"unknown operation kind {kind!r}")
    return {
        "id": op_id,
        "title": title,
        "kind": kind,
        "description": description,
        "sandbox_operation": sandbox_operation,
        "requires": tuple(requires),
        "timeout_s": timeout_s,
        "owner": STAGE_OWNER[op_id],
        "workflow_stage": WORKFLOW_STAGE[op_id],
    }


OPERATIONS = {
    "source-map": _op(
        "source-map", "Map pinned fixture source", "analysis",
        "Hash every declared fixture file and extract entry-point signatures."),
    "static-scan": _op(
        "static-scan", "Offline heuristic scan", "analysis",
        "Apply hard-coded, language-specific heuristic rules to the fixture files.",
        requires=("source-map",)),
    "invariants": _op(
        "invariants", "Derive candidate invariants", "analysis",
        "Turn scan leads into candidate invariants with explicit UNVERIFIED status.",
        requires=("static-scan",)),
    "fuzz-corpus": _op(
        "fuzz-corpus", "Build deterministic property corpus", "analysis",
        "Emit a fixed, reproducible boundary corpus. Not coverage-guided fuzzing.",
        requires=("invariants",)),
    "poc": _op(
        "poc", "Reproduce the boundary in the sandbox", "sandbox",
        "Run the lab's registered test-vulnerable operation.",
        sandbox_operation="test-vulnerable",
        requires=("source-map", "static-scan"), timeout_s=360),
    "controls": _op(
        "controls", "Run negative controls", "sandbox",
        "Run the lab's registered test-controls-vulnerable operation.",
        sandbox_operation="test-controls-vulnerable",
        requires=("poc",), timeout_s=360),
    "fuzz-lite": _op(
        "fuzz-lite", "Repeat the boundary across fresh sandboxes", "sandbox",
        "Run the lab's registered repeat-vulnerable operation.",
        sandbox_operation="repeat-vulnerable",
        requires=("fuzz-corpus", "poc"), timeout_s=360),
    "offline-fork": _op(
        "offline-fork", "Prove the local runtime posture", "sandbox",
        "Run the lab's registered isolation operation (offline flags, no RPC/mainnet).",
        sandbox_operation="isolation", timeout_s=120),
    "patch-apply": _op(
        "patch-apply", "Prepare the minimal patch without touching the repo", "analysis",
        "Diff the frozen vulnerable file against the pinned patched file in memory.",
        requires=("source-map",)),
    "regression": _op(
        "regression", "Verify the patch in the sandbox", "sandbox",
        "Run the lab's registered test-patched operation.",
        sandbox_operation="test-patched",
        requires=("patch-apply", "poc"), timeout_s=360),
    "regression-controls": _op(
        "regression-controls", "Verify controls after the patch", "sandbox",
        "Run the lab's registered test-controls-patched operation.",
        sandbox_operation="test-controls-patched",
        requires=("regression",), timeout_s=360),
    "fuzz-regression": _op(
        "fuzz-regression", "Repeat the patched verification", "sandbox",
        "Run the lab's registered repeat-patched operation.",
        sandbox_operation="repeat-patched",
        requires=("regression",), timeout_s=360),
    "exploit-sim": _op(
        "exploit-sim", "Classify the sandboxed exploitation simulation", "derive",
        "Derive a SANDBOX_ONLY simulation classification from sandbox receipts.",
        requires=("poc", "fuzz-lite")),
    "delegate": _op(
        "delegate", "Record stage delegation", "record",
        "Append one orchestration event per executed stage, owned by a registered agent.",
        requires=("poc",)),
    "checkpoint": _op(
        "checkpoint", "Append audit checkpoints", "record",
        "Append append-only checkpoint lines for the executed workflow stages.",
        requires=("delegate",)),
    "evidence-bundle": _op(
        "evidence-bundle", "Bundle and hash all evidence", "bundle",
        "Hash every evidence file written by this run into a verifiable bundle.",
        requires=("checkpoint",)),
}

OPERATION_ORDER = (
    "source-map", "static-scan", "invariants", "fuzz-corpus",
    "poc", "controls", "fuzz-lite", "offline-fork",
    "patch-apply", "regression", "regression-controls", "fuzz-regression",
    "exploit-sim", "delegate", "checkpoint", "evidence-bundle",
)


def registry_view() -> dict:
    rows = []
    for op_id in OPERATION_ORDER:
        op = OPERATIONS[op_id]
        rows.append({
            "id": op["id"],
            "title": op["title"],
            "kind": op["kind"],
            "sandbox_operation": op["sandbox_operation"],
            "requires": list(op["requires"]),
            "owner": op["owner"],
            "workflow_stage": op["workflow_stage"],
            "timeout_s": op["timeout_s"],
            "description": op["description"],
        })
    return {
        "schema": REGISTRY_SCHEMA,
        "operation_count": len(rows),
        "operations": rows,
        "classification": CLASSIFICATION,
        "production_claim": PRODUCTION_CLAIM,
        "limits": _limits(),
    }


def _limits() -> list[str]:
    return [
        "synthetic_local fixtures only; no third-party target and no production contact",
        "evidence proves sandbox behaviour, not deployed-code equivalence",
        "static-scan hits are heuristics and are never severity claims",
        "no coverage-guided fuzzing; the corpus is deterministic and bounded",
        "host executor labs are process-isolated only (no network namespace)",
        "results are SYNTHETIC_LOCAL_ONLY; production_claim is NONE",
    ]


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------

def _forbidden_env_present(environ=None) -> list[str]:
    environ = environ if environ is not None else __import__("os").environ
    present = []
    for name in FORBIDDEN_ENV_MARKERS:
        for key in environ:
            if key == name or key.startswith(name + "_"):
                if environ.get(key):
                    present.append(key)
                    break
    return sorted(set(present))


def _refusal_reasons(folder: pathlib.Path, target: dict, *, environ=None) -> list[str]:
    reasons = []
    if target.get("workspace_kind") != "synthetic_local":
        reasons.append("workspace_kind must be synthetic_local")
    if target.get("authorization_status") != "synthetic_local_fixture":
        reasons.append("authorization_status must be synthetic_local_fixture")
    if target.get("production_probing_allowed") is not False:
        reasons.append("production_probing_allowed must be false")
    present = _forbidden_env_present(environ)
    if present:
        reasons.append("live-RPC/credential environment variable present: " + ", ".join(present))
    return reasons


# ---------------------------------------------------------------------------
# Local text analysis
# ---------------------------------------------------------------------------

def _bounded_text(path: pathlib.Path) -> str:
    raw = path.read_bytes()
    if len(raw) > MAX_TEXT_BYTES:
        raise ValueError(f"fixture file exceeds the analysis limit: {path.name}")
    return raw.decode("utf-8", "replace")


def _profile_for(lab_id: str, spec: dict) -> str:
    if lab_id in LAB_PROFILE:
        return LAB_PROFILE[lab_id]
    kind = spec.get("kind")
    if isinstance(kind, str) and kind in SCAN_RULES:
        return kind
    return "unknown"


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _iter_rule_hits(text: str, rule: dict) -> list[tuple[int, str]]:
    """Return (line, excerpt) for a rule, supporting global-absence rules."""
    absent_in = rule.get("absent_in")
    if absent_in:
        scopes = list(re.finditer(absent_in, text, re.S))
        if not scopes:
            return []
        hits = []
        for scope in scopes:
            body = scope.group(0)
            if not re.search(rule["pattern"], body):
                hits.append((_line_of(text, scope.start()), scope.group(0).splitlines()[0][:120]))
        return hits
    hits = []
    for match in re.finditer(rule["pattern"], text):
        hits.append((_line_of(text, match.start()), match.group(0)[:120]))
    return hits


def _source_map(ctx: dict) -> dict:
    a = _a()
    spec = ctx["spec"]
    folder = ctx["folder"]
    files = []
    for rel in spec["repo_files"]:
        path = folder / spec["source_dir"] / rel
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"declared fixture file missing or not regular: {rel}")
        text = _bounded_text(path)
        entry_points = sorted(set(re.findall(
            r"(?:pub\s+fn|def|function|contract)\s+([A-Za-z_][A-Za-z0-9_]*)", text)))
        files.append({
            "path": rel,
            "sha256": _sha256_file(path),
            "bytes": path.stat().st_size,
            "lines": text.count("\n") + (0 if text.endswith("\n") else 1),
            "entry_points": entry_points,
        })
    return {
        "schema": "bayyan.auto-lab.source-map.v1",
        "lab_id": spec["lab_id"],
        "profile": ctx["profile"],
        "source_dir": spec["source_dir"],
        "files": files,
        "file_count": len(files),
        "classification": CLASSIFICATION,
        "production_claim": PRODUCTION_CLAIM,
    }


def _static_scan(ctx: dict) -> dict:
    spec = ctx["spec"]
    folder = ctx["folder"]
    rules = SCAN_RULES.get(ctx["profile"], ())
    hits = []
    for rel in spec["repo_files"]:
        path = folder / spec["source_dir"] / rel
        text = _bounded_text(path)
        for rule in rules:
            for line, excerpt in _iter_rule_hits(text, rule):
                hits.append({
                    "rule_id": rule["id"],
                    "invariant": rule["invariant"],
                    "path": rel,
                    "line": line,
                    "excerpt": excerpt,
                    "message": rule["message"],
                    "confidence": "HEURISTIC",
                    "status": "CANDIDATE",
                })
    responsible = sorted({hit["invariant"] for hit in hits})
    return {
        "schema": "bayyan.auto-lab.static-scan.v1",
        "lab_id": spec["lab_id"],
        "profile": ctx["profile"],
        "rule_count": len(rules),
        "rule_ids": sorted({rule["id"] for rule in rules}),
        "hits": hits,
        "hit_count": len(hits),
        "invariants_touched": responsible,
        "classification": "HEURISTIC_STATIC_PATTERN_NOT_A_FINDING",
        "production_claim": PRODUCTION_CLAIM,
        "limits": ["pattern hits are leads; PoC evidence is required before any claim"],
    }


def _invariants(ctx: dict) -> dict:
    scan = _read_json(ctx["evidence_paths"]["static-scan"])
    rows = []
    for name in scan["invariants_touched"]:
        rows.append({
            "id": name,
            "statement": INVARIANT_STATEMENTS.get(name, "statement not registered"),
            "status": "CANDIDATE",
            "evidence": "evidence/auto static-scan lead; not yet reproduced",
            "source_rules": sorted({hit["rule_id"] for hit in scan["hits"]
                                    if hit["invariant"] == name}),
        })
    return {
        "schema": "bayyan.auto-lab.invariants.v1",
        "lab_id": ctx["spec"]["lab_id"],
        "invariants": rows,
        "invariant_count": len(rows),
        "classification": CLASSIFICATION,
        "production_claim": PRODUCTION_CLAIM,
    }


def _fuzz_corpus(ctx: dict) -> dict:
    corpus = list(FUZZ_CORPUS.get(ctx["profile"], ()))
    rows = []
    for index, entry in enumerate(corpus, 1):
        seed = _sha256_bytes(json.dumps(entry, sort_keys=True).encode("utf-8"))[:16]
        rows.append({"case_id": f"case-{index:03d}", "seed": seed, "input": entry})
    return {
        "schema": "bayyan.auto-lab.fuzz-corpus.v1",
        "lab_id": ctx["spec"]["lab_id"],
        "mode": "deterministic_property_corpus",
        "coverage_guided": False,
        "execution": "delegated to the registered repeat-vulnerable/patched sandbox operation",
        "cases": rows,
        "case_count": len(rows),
        "classification": CLASSIFICATION,
        "production_claim": PRODUCTION_CLAIM,
    }


def _patch_apply(ctx: dict) -> dict:
    a = _a()
    spec = ctx["spec"]
    folder = ctx["folder"]
    source = folder / spec["source_dir"] / spec["patch_target"]
    patched = folder / spec["patched_file"]
    original_text = _bounded_text(source)
    patched_text = _bounded_text(patched)
    if original_text == patched_text:
        raise ValueError("pinned patch is identical to the vulnerable baseline")
    diff = list(difflib.unified_diff(
        original_text.splitlines(), patched_text.splitlines(),
        fromfile=spec["patch_target"], tofile=spec["patched_file"], lineterm="", n=3))
    diff_text = "\n".join(diff) + "\n"
    truncated = len(diff_text.encode("utf-8")) > MAX_DIFF_BYTES
    if truncated:
        diff_text = diff_text.encode("utf-8")[:MAX_DIFF_BYTES].decode("utf-8", "replace")
    return {
        "schema": "bayyan.auto-lab.patch.v1",
        "lab_id": spec["lab_id"],
        "target": spec["patch_target"],
        "patched_file": spec["patched_file"],
        "baseline_sha256": a._sha256_file(source),
        "patched_sha256": a._sha256_file(patched),
        "diff_sha256": _sha256_bytes(diff_text.encode("utf-8")),
        "diff": diff_text,
        "diff_truncated": truncated,
        "applied_in": "sandbox temporary copy only; repository source untouched",
        "classification": CLASSIFICATION,
        "production_claim": PRODUCTION_CLAIM,
    }


def _exploit_sim(ctx: dict) -> dict:
    poc = _receipt_of(ctx, "poc")
    repeat = _receipt_of(ctx, "fuzz-lite")
    reproduced = bool(poc and repeat
                      and poc["status"] == "PASS" and repeat["status"] == "PASS"
                      and poc["verdict"] == "SYNTHETIC_LOCAL_POC_REPRODUCED")
    return {
        "schema": "bayyan.auto-lab.exploit-simulation.v1",
        "lab_id": ctx["spec"]["lab_id"],
        "status": "PASS" if reproduced else "FAIL",
        "classification": "SANDBOXED_EXPLOITATION_SIMULATION",
        "sandbox_reproduced": reproduced,
        "source_operations": {"poc": (poc or {}).get("evidence"),
                              "repeat": (repeat or {}).get("evidence")},
        "real_target_contacted": False,
        "network_used": False,
        "mainnet_broadcast": False,
        "production_impact": "NOT_EVALUATED",
        "production_claim": PRODUCTION_CLAIM,
        "limits": ["synthetic fixture behaviour only; no deployed code, no real funds"],
    }


def _receipt_of(ctx: dict, op_id: str) -> dict | None:
    rows = ctx["sandbox_receipts"].get(op_id)
    if not rows:
        return None
    row = rows[0]
    return {"status": "PASS" if row.get("status") == "PASS" else "FAIL",
            "verdict": row.get("verdict"),
            "evidence": row.get("record"),
            "record_sha256": row.get("record_sha256")}


# ---------------------------------------------------------------------------
# Sandbox delegation helper (reuses the hardened registered runner)
# ---------------------------------------------------------------------------

def _default_sandbox_runner(slug: str, sandbox_operation: str) -> list[dict]:
    a = _a()
    result = a._sandbox_execute(slug, sandbox_operation)
    rows = []
    for record in result["records"]:
        rows.append({
            "run_id": record["run_id"],
            "operation": record["operation"],
            "status": record["status"],
            "verdict": record["verdict"],
            "exit_code": record["observed"]["exit_code"],
            "record": record["evidence"]["record"],
            "record_sha256": record["evidence"]["record_sha256"],
            "stdout_sha256": record["evidence"]["stdout_sha256"],
            "stderr_sha256": record["evidence"]["stderr_sha256"],
        })
    return rows


def _normalize_sandbox_rows(rows) -> list[dict]:
    """Validate injected runner output (tests use a deterministic fake runner)."""
    if not isinstance(rows, list) or not rows:
        raise ValueError("sandbox runner must return a non-empty list of records")
    normalized = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("sandbox runner returned a non-object record")
        status = row.get("status")
        if status not in ("PASS", "FAIL"):
            raise ValueError("sandbox runner record must carry status PASS or FAIL")
        record = row.get("record")
        if not isinstance(record, str) or not record:
            raise ValueError("sandbox runner record must carry an evidence path")
        digest = row.get("record_sha256")
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise ValueError("sandbox runner record must carry a sha256 record hash")
        normalized.append({
            "run_id": str(row.get("run_id", "")),
            "operation": str(row.get("operation", "")),
            "status": status,
            "verdict": str(row.get("verdict", "")),
            "exit_code": row.get("exit_code"),
            "record": record,
            "record_sha256": digest,
            "stdout_sha256": row.get("stdout_sha256"),
            "stderr_sha256": row.get("stderr_sha256"),
        })
    return normalized


# ---------------------------------------------------------------------------
# Executor
# ---------------------------------------------------------------------------

class AutoLabRefused(RuntimeError):
    """Raised when the executor refuses before any write."""


class LabExecutor:
    """Dedicated isolated executor for registered local-lab operations."""

    def __init__(self, slug: str, *, sandbox_runner=None, environ=None):
        a = _a()
        if not isinstance(slug, str) or not a.SLUG_RE.fullmatch(slug):
            raise AutoLabRefused("auto-lab slug must be a valid workspace slug")
        self.slug = slug
        self._sandbox_runner = sandbox_runner or _default_sandbox_runner
        self._environ = environ
        self.folder, self.target = a.load_target(slug)
        reasons = _refusal_reasons(self.folder, self.target, environ=environ)
        if reasons:
            raise AutoLabRefused("; ".join(reasons))
        # Reuse the hardened context: synthetic gate, frozen baseline == HEAD,
        # lab.json subset, no build hooks, no symlinked fixtures.
        self.ctx = a._sandbox_lab_context(slug)
        self.spec = self.ctx["spec"]
        self.profile = _profile_for(self.spec["lab_id"], self.spec)
        self.ctx["profile"] = self.profile
        self.run_id = ("auto-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                       + "-" + uuid.uuid4().hex[:8])
        self.out_dir = self.folder / EVIDENCE_REL / self.run_id
        self.receipt_path = self.out_dir / "receipt.json"
        self.evidence_paths: dict[str, pathlib.Path] = {}
        self.ctx["evidence_paths"] = self.evidence_paths
        self.results: list[dict] = []
        self.sandbox_receipts: dict[str, list[dict]] = {}
        self.ctx["sandbox_receipts"] = self.sandbox_receipts
        self.executed: list[str] = []

    # -- path and role guards ------------------------------------------------

    def _confined(self, path: pathlib.Path) -> pathlib.Path:
        resolved = pathlib.Path(path).resolve()
        base = self.folder.resolve()
        try:
            rel = resolved.relative_to(base).as_posix()
        except ValueError:
            raise AutoLabRefused(f"write outside the workspace refused: {path}") from None
        if not (rel.startswith(WRITE_PREFIXES) or rel in WRITE_FILES):
            raise AutoLabRefused(f"write outside the auto-lab evidence scope refused: {rel}")
        return resolved

    def _guard_write(self, path: pathlib.Path) -> pathlib.Path:
        confined = self._confined(path)
        self._a_module.enforce_role_write_boundary(confined)
        return confined

    @property
    def _a_module(self):
        return _a()

    def _write_json(self, name: str, value) -> pathlib.Path:
        path = self.out_dir / name
        guarded = self._guard_write(path)
        guarded.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
        guarded.write_text(text, encoding="utf-8")
        return guarded

    def _append_line(self, rel: str, record: dict) -> pathlib.Path:
        path = self.folder / rel
        guarded = self._guard_write(path)
        guarded.parent.mkdir(parents=True, exist_ok=True)
        with guarded.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return guarded

    # -- selection -----------------------------------------------------------

    def resolve_selection(self, requested=None) -> list[str]:
        if requested is None:
            selection = list(OPERATION_ORDER)
        else:
            if isinstance(requested, str):
                requested = [part.strip() for part in requested.split(",") if part.strip()]
            if not isinstance(requested, (list, tuple)) or not requested:
                raise ValueError("operation selection must be a non-empty list")
            if len(requested) > MAX_OPERATIONS:
                raise ValueError(f"operation selection exceeds {MAX_OPERATIONS} entries")
            selection = []
            for op_id in requested:
                if not isinstance(op_id, str) or not OPERATION_ID_RE.fullmatch(op_id):
                    raise ValueError("operation ids must be registered lowercase ids")
                if op_id not in OPERATIONS:
                    raise ValueError(f"unknown auto-lab operation {op_id!r}")
                if op_id not in selection:
                    selection.append(op_id)
        # dependency closure, then canonical order
        changed = True
        while changed:
            changed = False
            for op_id in list(selection):
                for dep in OPERATIONS[op_id]["requires"]:
                    if dep not in selection:
                        selection.append(dep)
                        changed = True
        return [op_id for op_id in OPERATION_ORDER if op_id in selection]

    def applicable(self, op_id: str) -> tuple[bool, str]:
        op = OPERATIONS[op_id]
        sandbox_operation = op["sandbox_operation"]
        if sandbox_operation and sandbox_operation not in self.spec["operations"]:
            return False, f"sandbox operation {sandbox_operation!r} is not registered for this lab"
        if sandbox_operation and sandbox_operation not in (self.ctx["lab"].get("operations") or []):
            return False, f"sandbox operation {sandbox_operation!r} is not declared in lab.json"
        return True, ""

    # -- execution -----------------------------------------------------------

    def execute(self, requested=None) -> dict:
        a = self._a_module
        a.enforce_role_action("auto-lab run", tuple(a.RUNNER_AGENT_ROLES))
        selection = self.resolve_selection(requested)
        self.out_dir = self._guard_write(self.out_dir / "placeholder").parent
        self.out_dir.mkdir(parents=True, exist_ok=False)
        started = _now()
        for op_id in selection:
            self._execute_one(op_id)
        receipt = self._write_receipt(started)
        index = self._append_index(receipt)
        return {"receipt": receipt, "receipt_path": self.receipt_path,
                "index": index, "status": receipt["status"]}

    def _execute_one(self, op_id: str) -> None:
        op = OPERATIONS[op_id]
        ok, reason = self.applicable(op_id)
        if not ok:
            self.results.append({
                "id": op_id, "kind": op["kind"], "status": "SKIP", "verdict": "NOT_APPLICABLE",
                "owner": op["owner"], "detail": reason, "evidence": None,
                "evidence_sha256": None, "duration_s": 0.0,
                "classification": CLASSIFICATION, "production_claim": PRODUCTION_CLAIM,
            })
            return
        if op["kind"] == "sandbox":
            self._run_sandbox_op(op_id)
        elif op["kind"] == "record":
            self._run_record_op(op_id)
        elif op["kind"] == "bundle":
            self._run_bundle_op(op_id)
        else:
            self._run_analysis_op(op_id)
        self.executed.append(op_id)

    def _finish(self, op_id: str, value: dict, verdict: str,
                duration_s: float = 0.0) -> None:
        path = self._write_json(f"{op_id}.json", value)
        self.evidence_paths[op_id] = path
        status = "PASS"
        if isinstance(value.get("status"), str) and value["status"] in ("PASS", "FAIL"):
            status = value["status"]
        self.results.append({
            "id": op_id,
            "kind": OPERATIONS[op_id]["kind"],
            "status": status,
            "verdict": verdict,
            "owner": OPERATIONS[op_id]["owner"],
            "detail": OPERATIONS[op_id]["description"],
            "evidence": _workspace_rel(path),
            "evidence_sha256": _sha256_file(path),
            "duration_s": round(duration_s, 4),
            "classification": CLASSIFICATION,
            "production_claim": PRODUCTION_CLAIM,
            "sandbox": self.sandbox_receipts.get(op_id, []),
        })

    def _run_analysis_op(self, op_id: str) -> None:
        handlers = {
            "source-map": (_source_map, "SOURCE_MAP_RECORDED"),
            "static-scan": (_static_scan, "STATIC_SCAN_RECORDED"),
            "invariants": (_invariants, "INVARIANTS_RECORDED"),
            "fuzz-corpus": (_fuzz_corpus, "FUZZ_CORPUS_RECORDED"),
            "patch-apply": (_patch_apply, "PATCH_PREPARED"),
            "exploit-sim": (_exploit_sim, "SANDBOX_EXPLOITATION_SIMULATED"),
        }
        handler, verdict = handlers[op_id]
        started = dt.datetime.now(dt.timezone.utc)
        value = handler(self.ctx)
        value["run_id"] = self.run_id
        duration = (dt.datetime.now(dt.timezone.utc) - started).total_seconds()
        if op_id == "exploit-sim":
            verdict = ("SANDBOX_EXPLOITATION_SIMULATED" if value["status"] == "PASS"
                       else "SIMULATION_NOT_REPRODUCED")
        self._finish(op_id, value, verdict, duration)

    def _run_sandbox_op(self, op_id: str) -> None:
        sandbox_operation = OPERATIONS[op_id]["sandbox_operation"]
        started = dt.datetime.now(dt.timezone.utc)
        rows = _normalize_sandbox_rows(self._sandbox_runner(self.slug, sandbox_operation))
        self.sandbox_receipts[op_id] = rows
        duration = (dt.datetime.now(dt.timezone.utc) - started).total_seconds()
        status = "PASS" if all(row["status"] == "PASS" for row in rows) else "FAIL"
        verdicts = {row["verdict"] for row in rows}
        verdict = verdicts.pop() if len(verdicts) == 1 else "MIXED_VERDICTS"
        value = {
            "schema": "bayyan.auto-lab.sandbox-step.v1",
            "lab_id": self.spec["lab_id"],
            "sandbox_operation": sandbox_operation,
            "status": status,
            "verdict": verdict,
            "records": rows,
            "record_count": len(rows),
            "executor": self.spec.get("executor", "container"),
            "classification": CLASSIFICATION,
            "production_claim": PRODUCTION_CLAIM,
        }
        self._finish(op_id, value, verdict, duration)

    def _run_record_op(self, op_id: str) -> None:
        if op_id == "delegate":
            value = self._delegate()
            self._finish(op_id, value, "DELEGATION_RECORDED")
        elif op_id == "checkpoint":
            value = self._checkpoint()
            self._finish(op_id, value, "CHECKPOINTS_APPENDED")
        else:
            raise ValueError(f"unknown record operation {op_id!r}")

    def _delegate(self) -> dict:
        a = self._a_module
        registered = set(a.REGISTERED_AGENT_ROLES)
        rows = []
        for op_id in self.executed:
            owner = OPERATIONS[op_id]["owner"]
            if owner not in registered:
                raise ValueError(f"stage owner {owner!r} is not a registered agent")
            rows.append({
                "operation": op_id,
                "workflow_stage": OPERATIONS[op_id]["workflow_stage"],
                "role": owner,
                "sandbox_operation": OPERATIONS[op_id]["sandbox_operation"],
            })
        stamp = _now()
        for row in rows:
            a.log_event(self.folder, {
                "ts_utc": stamp,
                "action": "auto-lab-delegate",
                "stage": row["workflow_stage"],
                "role": row["role"],
                "detail": (f"run={self.run_id} operation={row['operation']} "
                           f"sandbox_operation={row['sandbox_operation'] or 'none'}"),
            })
        return {
            "schema": "bayyan.auto-lab.delegation.v1",
            "run_id": self.run_id,
            "delegations": rows,
            "delegation_count": len(rows),
            "registered_roles_only": True,
            "classification": CLASSIFICATION,
            "production_claim": PRODUCTION_CLAIM,
        }

    def _checkpoint(self) -> dict:
        a = self._a_module
        try:
            a.enforce_role_action("checkpoint", a.CHECKPOINT_ALLOWED_ROLES)
        except a.RoleBoundaryDenied as exc:
            raise AutoLabRefused(str(exc)) from exc
        groups: dict[str, list[str]] = {}
        for op_id in self.executed:
            groups.setdefault(OPERATIONS[op_id]["workflow_stage"], []).append(op_id)
        stamp = a.stamp()
        appended = []
        for stage in ("source", "threat-model", "hypothesis", "poc", "regression", "report"):
            if stage not in groups:
                continue
            record = {
                "date_utc": stamp,
                "stage": stage,
                "note": (f"Phase 5.3 auto-lab run={self.run_id} "
                         f"operations={','.join(groups[stage])} classification={CLASSIFICATION}"),
                "role": "master-coordinator",
            }
            self._append_line(CHECKPOINT_REL, record)
            appended.append(stage)
        return {
            "schema": "bayyan.auto-lab.checkpoint.v1",
            "run_id": self.run_id,
            "appended_stages": appended,
            "ledger": CHECKPOINT_REL,
            "append_only": True,
            "classification": CLASSIFICATION,
            "production_claim": PRODUCTION_CLAIM,
        }

    def _run_bundle_op(self, op_id: str) -> None:
        rows = []
        for done in self.results:
            if not done.get("evidence"):
                continue
            path = _resolve_rel(done["evidence"])
            rows.append({
                "operation": done["id"],
                "path": done["evidence"],
                "sha256": _sha256_file(path),
            })
        value = {
            "schema": "bayyan.auto-lab.bundle.v1",
            "run_id": self.run_id,
            "files": rows,
            "file_count": len(rows),
            "classification": CLASSIFICATION,
            "production_claim": PRODUCTION_CLAIM,
        }
        self._finish(op_id, value, "EVIDENCE_BUNDLED")

    # -- receipt / index -----------------------------------------------------

    def _write_receipt(self, started: str) -> dict:
        status = "PASS" if all(row["status"] in ("PASS", "SKIP") for row in self.results) else "FAIL"
        receipt = {
            "schema": RECEIPT_SCHEMA,
            "run_id": self.run_id,
            "workspace": self.folder.name,
            "workspace_kind": self.target.get("workspace_kind"),
            "authorization_status": self.target.get("authorization_status"),
            "lab_id": self.spec["lab_id"],
            "profile": self.profile,
            "executor": self.spec.get("executor", "container"),
            "role": self._a_module._active_role() or "standalone",
            "baseline_commit": self.ctx["head"],
            "scope": {
                "synthetic_local_only": True,
                "production_probing_allowed": False,
                "network_used": False,
                "mainnet_broadcast": False,
                "package_install": False,
            },
            "guard": {
                "forbidden_env_present": _forbidden_env_present(self._environ),
                "write_scope": [EVIDENCE_REL + "/", CHECKPOINT_REL, ORCHESTRATION_REL],
                "repo_modified": False,
            },
            "operations": self.results,
            "operation_count": len(self.results),
            "status": status,
            "timestamps": {"started_utc": started, "finished_utc": _now()},
            "classification": CLASSIFICATION,
            "production_claim": PRODUCTION_CLAIM,
            "limits": _limits(),
        }
        path = self._write_json("receipt.json", receipt)
        self.receipt_path = path
        return receipt

    def _append_index(self, receipt: dict) -> dict:
        index_path = self.folder / INDEX_REL
        guarded = self._guard_write(index_path)
        record = {
            "schema": INDEX_SCHEMA,
            "run_id": receipt["run_id"],
            "lab_id": receipt["lab_id"],
            "status": receipt["status"],
            "operation_count": receipt["operation_count"],
            "receipt": _workspace_rel(self.receipt_path),
            "receipt_sha256": _sha256_file(self.receipt_path),
            "classification": CLASSIFICATION,
            "production_claim": PRODUCTION_CLAIM,
            "timestamps": receipt["timestamps"],
        }
        guarded.parent.mkdir(parents=True, exist_ok=True)
        with guarded.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record


# ---------------------------------------------------------------------------
# Views: plan / status / verify
# ---------------------------------------------------------------------------

def plan_view(slug: str, requested=None) -> dict:
    a = _a()
    executor = LabExecutor(slug)
    selection = executor.resolve_selection(requested)
    rows = []
    for op_id in selection:
        ok, reason = executor.applicable(op_id)
        op = OPERATIONS[op_id]
        rows.append({
            "id": op_id,
            "kind": op["kind"],
            "owner": op["owner"],
            "workflow_stage": op["workflow_stage"],
            "sandbox_operation": op["sandbox_operation"],
            "requires": list(op["requires"]),
            "applicable": ok,
            "detail": reason or "ready",
        })
    return {
        "schema": PLAN_SCHEMA,
        "workspace": slug,
        "lab_id": executor.spec["lab_id"],
        "profile": executor.profile,
        "baseline_commit": executor.ctx["head"],
        "role": a._active_role() or "standalone",
        "operations": rows,
        "operation_count": len(rows),
        "dry_run": True,
        "executes_sandbox": True,
        "classification": CLASSIFICATION,
        "production_claim": PRODUCTION_CLAIM,
        "limits": _limits(),
    }


def _index_lines(folder: pathlib.Path) -> list[dict]:
    path = folder / INDEX_REL
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rows.append(json.loads(line))
    return rows


def status_view(slug: str) -> dict:
    a = _a()
    folder, target = a.load_target(slug)
    rows = _index_lines(folder)
    last = rows[-1] if rows else None
    return {
        "schema": "bayyan.auto-lab.status.v1",
        "workspace": slug,
        "workspace_kind": target.get("workspace_kind"),
        "authorization_status": target.get("authorization_status"),
        "registered_operations": len(OPERATIONS),
        "run_count": len(rows),
        "last_run": last,
        "refusals": _refusal_reasons(folder, target),
        "classification": CLASSIFICATION,
        "production_claim": PRODUCTION_CLAIM,
        "limits": _limits(),
    }


def verify(slug: str) -> dict:
    a = _a()
    folder, _target = a.load_target(slug)
    failures: list[str] = []
    verified = 0
    rows = _index_lines(folder)
    if not rows:
        return {"ok": False, "verified": 0, "checked": 0,
                "failures": ["no auto-lab index entries"], "receipts": []}
    receipts = []
    for lineno, entry in enumerate(rows, 1):
        label = f"line {lineno}"
        if entry.get("schema") != INDEX_SCHEMA:
            failures.append(f"{label}: wrong index schema")
            continue
        receipt_path = _resolve_rel(entry.get("receipt", ""))
        if not receipt_path.is_file():
            failures.append(f"{label}: receipt missing")
            continue
        if _sha256_file(receipt_path) != entry.get("receipt_sha256"):
            failures.append(f"{label}: receipt hash mismatch")
            continue
        try:
            receipt = _read_json(receipt_path)
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            failures.append(f"{label}: receipt unreadable: {exc}")
            continue
        if receipt.get("schema") != RECEIPT_SCHEMA:
            failures.append(f"{label}: receipt schema mismatch")
            continue
        if receipt.get("production_claim") != PRODUCTION_CLAIM:
            failures.append(f"{label}: receipt carries a production claim")
        if receipt.get("classification") != CLASSIFICATION:
            failures.append(f"{label}: receipt classification changed")
        for row in receipt.get("operations") or []:
            evidence = row.get("evidence")
            expected = row.get("evidence_sha256")
            if not evidence:
                continue
            path = _resolve_rel(evidence)
            if not path.is_file():
                failures.append(f"{label}: evidence missing: {evidence}")
                continue
            if _sha256_file(path) != expected:
                failures.append(f"{label}: evidence hash mismatch: {evidence}")
            for sandbox in row.get("sandbox") or []:
                record = _resolve_rel(sandbox.get("record", ""))
                if not record.is_file():
                    failures.append(f"{label}: sandbox record missing: {sandbox.get('record')}")
                elif _sha256_file(record) != sandbox.get("record_sha256"):
                    failures.append(f"{label}: sandbox record hash mismatch: {sandbox.get('record')}")
        verified += 1
        receipts.append({
            "run_id": receipt.get("run_id"),
            "status": receipt.get("status"),
            "operation_count": receipt.get("operation_count"),
            "receipt": _workspace_rel(receipt_path),
        })
    return {"ok": not failures, "verified": verified, "checked": len(rows),
            "failures": failures[:20], "receipts": receipts,
            "classification": CLASSIFICATION, "production_claim": PRODUCTION_CLAIM}


# ---------------------------------------------------------------------------
# CLI entry points (called from auditctl.py sandbox sub-commands)
# ---------------------------------------------------------------------------

def operations_cmd(args) -> int:
    view = registry_view()
    if getattr(args, "json", False):
        print(json.dumps(view, indent=2, ensure_ascii=False))
        return 0
    print("=== AUTO-LAB OPERATION REGISTRY (registered operations only) ===")
    for row in view["operations"]:
        sandbox = row["sandbox_operation"] or "-"
        print(f"  {row['id']:<20} {row['kind']:<9} sandbox={sandbox:<28} owner={row['owner']}")
    print(f"Operations: {view['operation_count']} | classification={view['classification']} "
          f"| production_claim={view['production_claim']}")
    return 0


def plan_cmd(args) -> int:
    view = plan_view(args.slug, getattr(args, "operations", None))
    if getattr(args, "json", False):
        print(json.dumps(view, indent=2, ensure_ascii=False))
        return 0
    print(f"=== AUTO-LAB PLAN: {view['workspace']} (dry run) ===")
    print("Lab       :", view["lab_id"], f"({view['profile']})")
    print("Baseline  :", view["baseline_commit"])
    print("Role      :", view["role"])
    for row in view["operations"]:
        state = "ready" if row["applicable"] else "SKIP"
        detail = "" if row["applicable"] else " " + row["detail"]
        print(f"  {row['id']:<20} {state:<6} owner={row['owner']:<24}{detail}")
    print("Classification:", view["classification"], "| production_claim:", view["production_claim"])
    return 0


def status_cmd(args) -> int:
    view = status_view(args.slug)
    if getattr(args, "json", False):
        print(json.dumps(view, indent=2, ensure_ascii=False))
        return 0
    print(f"=== AUTO-LAB STATUS: {view['workspace']} ===")
    print("Kind      :", view["workspace_kind"])
    print("Auth      :", view["authorization_status"])
    print("Registry  :", view["registered_operations"], "registered operations")
    print("Runs      :", view["run_count"])
    last = view["last_run"]
    if last:
        print(f"Last run  : {last.get('run_id')} status={last.get('status')} "
              f"ops={last.get('operation_count')}")
        print("Receipt   :", last.get("receipt"))
    else:
        print("Last run  : none recorded")
    if view["refusals"]:
        for reason in view["refusals"]:
            print("  REFUSE  |", reason)
    print("Classification:", view["classification"], "| production_claim:", view["production_claim"])
    return 0


def run_cmd(args) -> int:
    if not getattr(args, "sandbox_only", False):
        print("ERROR: auto-lab execution requires the explicit --sandbox-only flag", file=sys.stderr)
        return 2
    executor = LabExecutor(args.slug)
    result = executor.execute(getattr(args, "operations", None))
    receipt = result["receipt"]
    print(f"=== AUTO-LAB RUN: {executor.spec['lab_id']} / {executor.run_id} ===")
    print("Workspace :", executor.folder.name, "(synthetic_local)")
    print("Baseline  :", executor.ctx["head"])
    print("Classification:", receipt["classification"], "| production_claim:", receipt["production_claim"])
    for row in receipt["operations"]:
        print(f"  {row['id']:<20} {row['status']:<5} {row['verdict']}")
    print("Receipt   :", _workspace_rel(result["receipt_path"]))
    print("Index     :", INDEX_REL)
    print("RESULT    :", receipt["status"])
    return 0 if receipt["status"] == "PASS" else 2


def verify_cmd(args) -> int:
    view = verify(args.slug)
    if view["ok"]:
        print("=== AUTO-LAB EVIDENCE VERIFY: PASS ===")
        print(f"Verified {view['verified']}/{view['checked']} receipt(s): receipt, evidence and sandbox record hashes match.")
        return 0
    print("=== AUTO-LAB EVIDENCE VERIFY: FAIL ===")
    for failure in view["failures"]:
        print("  FAIL |", failure)
    print(f"Verified {view['verified']}/{view['checked']} receipt(s); {len(view['failures'])} failure(s).")
    return 2


AUTO_ACTIONS = {
    "auto": run_cmd,
    "auto-plan": plan_cmd,
    "auto-status": status_cmd,
    "auto-verify": verify_cmd,
    "auto-operations": operations_cmd,
}

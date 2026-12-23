#!/usr/bin/env python3
"""Bayyan Phase 6: registered offline scanner operations (Semgrep, CodeQL, Slither).

Design constraints (deliberately narrow):

* Only three registered scanners exist. Their command lines are built from
  fixed argv arrays in this module; no scanner flag, target path or query pack
  is accepted from an agent, workspace file or CLI string.
* A scan only runs for a workspace whose scope gate passes (authorized target
  or explicit synthetic local fixture), whose baseline is frozen and whose
  pinned commit still matches HEAD with a clean working tree.
* Every run writes structured, hash-stamped evidence inside the workspace
  ``evidence/scanners/`` tree and never modifies the reviewed source.
* Scanner hits are recorded as CANDIDATE leads with an explicit
  ``NOT_A_SEVERITY_CLAIM`` marker. A scanner alert is never a severity or an
  exploitability claim on its own.

The module has no third-party dependencies and performs no network calls. It is
imported lazily by ``auditctl.py`` so it can reuse the project's gate, hashing
and role-boundary helpers instead of duplicating them.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import uuid

SCANNERS_SCHEMA = "bayyan.scanners.v1"
RUN_SCHEMA = "bayyan.scanner.run.v1"
INDEX_SCHEMA = "bayyan.scanners.index.v1"
STATUS_VALUES = ("PASS", "FAIL", "NOT_APPLICABLE", "INCOMPLETE")
CLASSIFICATION = "TOOL_REPORTED_LEAD"
SEVERITY_CLAIM = "NOT_A_SEVERITY_CLAIM"
MAX_STORED_STREAM_BYTES = 4 * 1024 * 1024
MAX_FINDINGS = 500
SCANNER_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,20}$")
LANGUAGE_RE = re.compile(r"^[a-z][a-z0-9+#-]{1,20}$")
BINARY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._+-]{0,40}$")
REL_PATH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")

EXTENSION_LANGUAGE = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".sol": "solidity",
    ".java": "java",
    ".rb": "ruby",
    ".cs": "csharp",
}

# Directories that are vendored, generated or tool caches. They are never part
# of the reviewed pinned source and are skipped deterministically.
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "target", "dist", "build", "out",
    "vendor", "third_party", "third-party", ".venv", "venv", "__pycache__",
    ".next", ".nuxt", ".cache", "coverage", ".idea", ".gradle", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "artifacts", "cache",
})

# A defence-in-depth filter: files that may carry host secrets are never handed
# to a scanner, even if they somehow sit inside the reviewed tree.
SKIP_NAME_PATTERNS = (
    ".env", "*.env", "*.env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks",
    "*.keystore", "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*",
    "*secret*", "*credential*", "*token*", ".netrc", ".npmrc", ".pypirc",
    ".git-credentials", "*.kdbx",
)

CODELQL_LANGUAGE = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "javascript",
    "go": "go",
    "ruby": "ruby",
}

SCANNER_FIELDS = frozenset({
    "id", "title", "binary", "languages", "kind", "build_mode", "timeout_seconds",
    "query_packs", "rule_pack", "write_database", "notes",
})
TOP_FIELDS = frozenset({
    "schema", "description", "offline_only", "network_allowed", "install_allowed",
    "evidence_dir", "max_files", "max_file_bytes", "scanners",
})
REQUIRED_SCANNER_IDS = ("semgrep", "codeql", "slither")


def _a():
    import auditctl  # noqa: PLC0415 - intentional lazy import (avoid a cycle)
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


def _repo_rel(repo: pathlib.Path, path: pathlib.Path) -> str:
    return path.resolve().relative_to(repo.resolve()).as_posix()


def _workspace_rel(path: pathlib.Path) -> str:
    a = _a()
    path = pathlib.Path(path)
    try:
        return str(path.relative_to(a.ROOT))
    except ValueError:
        return "workspaces/" + str(path.relative_to(a.WORKSPACES))


# ---------------------------------------------------------------------------
# Declarative contract: config/scanners.json
# ---------------------------------------------------------------------------

def config_path(root: pathlib.Path | None = None) -> pathlib.Path:
    a = _a()
    return (root or a.ROOT) / "config" / "scanners.json"


def load_config(root: pathlib.Path | None = None) -> dict:
    path = config_path(root)
    if not path.is_file():
        raise ValueError(f"scanner config missing: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    issues = _config_issues(data)
    if issues:
        raise ValueError("scanner config invalid: " + "; ".join(issues))
    return data


def _config_issues(cfg) -> list[str]:
    issues: list[str] = []
    if not isinstance(cfg, dict):
        return ["scanners config must be an object"]
    unexpected = sorted(set(cfg) - TOP_FIELDS)
    if unexpected:
        issues.append("unexpected top-level field(s): " + ", ".join(unexpected))
    if cfg.get("schema") != SCANNERS_SCHEMA:
        issues.append(f"schema must be {SCANNERS_SCHEMA}")
    if cfg.get("offline_only") is not True:
        issues.append("offline_only must be true")
    if cfg.get("network_allowed") is not False:
        issues.append("network_allowed must be false")
    if cfg.get("install_allowed") is not False:
        issues.append("install_allowed must be false")
    evidence_dir = cfg.get("evidence_dir")
    if (not isinstance(evidence_dir, str) or not REL_PATH_RE.fullmatch(evidence_dir)
            or not evidence_dir.startswith("evidence/") or ".." in evidence_dir.split("/")):
        issues.append("evidence_dir must be a relative path under evidence/")
    for field, low, high in (("max_files", 1, 5000), ("max_file_bytes", 1024, 20 * 1024 * 1024)):
        value = cfg.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            issues.append(f"{field} must be an integer {low}-{high}")
    scanners = cfg.get("scanners")
    if not isinstance(scanners, list) or not scanners:
        return issues + ["scanners must be a non-empty list"]
    seen: set[str] = set()
    for index, spec in enumerate(scanners):
        if not isinstance(spec, dict):
            issues.append(f"scanners[{index}] must be an object")
            continue
        sid = spec.get("id")
        if not isinstance(sid, str) or not SCANNER_ID_RE.fullmatch(sid):
            issues.append(f"scanners[{index}] has an invalid id")
            continue
        if sid in seen:
            issues.append(f"duplicate scanner id {sid}")
        seen.add(sid)
        if sid not in REQUIRED_SCANNER_IDS:
            issues.append(f"scanner {sid!r} is not a registered BAYYAN scanner")
            continue
        extra = sorted(set(spec) - SCANNER_FIELDS)
        if extra:
            issues.append(f"scanner {sid}: unexpected field(s) {', '.join(extra)}")
        for field in ("title", "binary", "kind"):
            if not isinstance(spec.get(field), str) or not spec[field].strip():
                issues.append(f"scanner {sid}: '{field}' must be a non-empty string")
        if isinstance(spec.get("binary"), str) and not BINARY_RE.fullmatch(spec["binary"]):
            issues.append(f"scanner {sid}: binary must be a bare executable name")
        languages = spec.get("languages")
        if (not isinstance(languages, list) or not languages
                or not all(isinstance(x, str) and LANGUAGE_RE.fullmatch(x) for x in languages)):
            issues.append(f"scanner {sid}: languages must be a non-empty list of language ids")
        elif len(set(languages)) != len(languages):
            issues.append(f"scanner {sid}: duplicate language ids")
        if spec.get("kind") not in ("sast", "dataflow", "symbolic"):
            issues.append(f"scanner {sid}: kind must be sast, dataflow or symbolic")
        timeout = spec.get("timeout_seconds")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 30 <= timeout <= 3600:
            issues.append(f"scanner {sid}: timeout_seconds must be 30-3600")
        if not isinstance(spec.get("write_database"), bool):
            issues.append(f"scanner {sid}: write_database must be a boolean")
        if not isinstance(spec.get("notes"), str) or not spec["notes"].strip():
            issues.append(f"scanner {sid}: notes must be a non-empty string")
        if sid == "codeql":
            packs = spec.get("query_packs")
            if not isinstance(packs, dict) or not packs:
                issues.append("scanner codeql: query_packs must be a non-empty object")
            else:
                for language, pack in packs.items():
                    if language not in CODELQL_LANGUAGE.values():
                        issues.append(f"scanner codeql: unsupported query-pack language {language!r}")
                    expected = f"codeql/{language}-queries"
                    if pack != expected:
                        issues.append(f"scanner codeql: query pack for {language} must be {expected}")
            declared = {_codeql_language(lang) for lang in (spec.get("languages") or [])
                        if lang in CODELQL_LANGUAGE}
            if isinstance(packs, dict) and declared - set(packs):
                issues.append("scanner codeql: query_packs missing language(s): "
                              + ", ".join(sorted(declared - set(packs))))
        if sid == "codeql" and spec.get("write_database") is not True:
            issues.append("scanner codeql: write_database must be true (database is evidence-scoped)")
        if sid == "semgrep" and not isinstance(spec.get("rule_pack"), str):
            issues.append("scanner semgrep: rule_pack must be a relative path")
        if sid == "semgrep":
            pack = spec.get("rule_pack") or ""
            if (not isinstance(pack, str) or not REL_PATH_RE.fullmatch(pack)
                    or ".." in pack.split("/") or not pack.startswith("config/scanner_rules/")):
                issues.append("scanner semgrep: rule_pack must live under config/scanner_rules/")
    missing = [sid for sid in REQUIRED_SCANNER_IDS if sid not in seen]
    if missing:
        issues.append("required scanner(s) missing: " + ", ".join(missing))
    return issues


def scanner_spec(cfg: dict, scanner_id: str) -> dict:
    for spec in cfg["scanners"]:
        if spec["id"] == scanner_id:
            return spec
    raise ValueError(f"scanner {scanner_id!r} is not registered")


# ---------------------------------------------------------------------------
# Preflight: gate, baseline and pinned-commit checks
# ---------------------------------------------------------------------------

def _gate_rows(slug: str) -> tuple[pathlib.Path, dict, list[tuple[bool, str]]]:
    a = _a()
    folder, target = a.load_target(slug)
    rows = a.gate_conditions(folder, target)
    return folder, target, rows


def _baseline_head(folder: pathlib.Path) -> str | None:
    path = folder / "snapshots" / "baseline.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, json.JSONDecodeError, OSError):
        return None
    head = data.get("head_commit")
    return head if isinstance(head, str) else None


def preflight(slug: str) -> dict:
    """Fail-closed checks required before any scanner executes."""
    a = _a()
    if not isinstance(slug, str) or not a.SLUG_RE.fullmatch(slug):
        raise ValueError("scanner slug must be a valid workspace slug")
    folder, target, rows = _gate_rows(slug)
    head = a.git(folder / "repo", "rev-parse", "HEAD")
    baseline = _baseline_head(folder)
    extra = [
        (all(passed for passed, _ in rows),
         "Scope gate passes (synthetic local fixture or declared authorized target)"),
        (baseline is not None and baseline.lower() == head.lower(),
         "Frozen baseline exists and matches the pinned HEAD commit"),
        (a.git(folder / "repo", "status", "--porcelain") == "", "Reviewed repository tree is clean"),
    ]
    checks = rows + extra
    if not all(passed for passed, _ in checks):
        failed = [message for passed, message in checks if not passed]
        raise ValueError("scanner preflight blocked: " + "; ".join(failed))
    return {
        "slug": slug,
        "folder": folder,
        "target": target,
        "repo": folder / "repo",
        "head": head,
        "baseline_head": baseline,
        "gate_checks": rows,
        "checks": checks,
        "synthetic": a.is_synthetic_lab(target),
    }


# ---------------------------------------------------------------------------
# Deterministic source discovery
# ---------------------------------------------------------------------------

def _is_secret_name(name: str) -> bool:
    import fnmatch
    lowered = name.lower()
    return any(fnmatch.fnmatchcase(lowered, pattern) for pattern in SKIP_NAME_PATTERNS)


def discover(ctx: dict, languages: list[str], cfg: dict) -> dict:
    """Return the reviewed files a language-scoped scanner may analyze."""
    repo: pathlib.Path = ctx["repo"]
    max_files = int(cfg["max_files"])
    max_bytes = int(cfg["max_file_bytes"])
    candidates: list[dict] = []
    skipped = {"directory": 0, "symlink": 0, "too_large": 0, "secret_name": 0, "other": 0}
    for root, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for name in sorted(filenames):
            path = pathlib.Path(root) / name
            if path.is_symlink():
                skipped["symlink"] += 1
                continue
            if not path.is_file():
                skipped["other"] += 1
                continue
            language = EXTENSION_LANGUAGE.get(path.suffix.lower())
            if language is None or language not in languages:
                continue
            if _is_secret_name(name):
                skipped["secret_name"] += 1
                continue
            try:
                size = path.stat().st_size
            except OSError:
                skipped["other"] += 1
                continue
            if size > max_bytes:
                skipped["too_large"] += 1
                continue
            candidates.append({"path": path, "language": language, "bytes": size})
    collected = candidates[:max_files]
    files = [{
        "path": _repo_rel(repo, item["path"]),
        "language": item["language"],
        "bytes": item["bytes"],
        "sha256": _sha256_file(item["path"]),
    } for item in collected]
    languages_present = sorted({item["language"] for item in collected})
    return {
        "files": files,
        "file_count": len(files),
        "languages_present": languages_present,
        "candidate_count": len(candidates),
        "truncated": len(candidates) > max_files,
        "skipped": {key: value for key, value in skipped.items() if value},
        "absolute_paths": [str(item["path"]) for item in collected],
    }


# ---------------------------------------------------------------------------
# Registered argv builders (no agent input reaches the command line)
# ---------------------------------------------------------------------------

def _evidence_env(evidence_dir: pathlib.Path) -> dict:
    home = evidence_dir / "home"
    tmp = evidence_dir / "tmp"
    home.mkdir(parents=True, exist_ok=True)
    tmp.mkdir(parents=True, exist_ok=True)
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "TMP": str(tmp),
        "TEMP": str(tmp),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "NO_COLOR": "1",
        "TERM": "dumb",
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }


def _semgrep_argv(binary: str, spec: dict, repo_root: pathlib.Path, target_files: list[str]) -> list[str]:
    rules = repo_root / spec["rule_pack"]
    return [
        binary, "scan",
        "--disable-version-check",
        "--metrics=off",
        "--quiet",
        "--json",
        "--timeout", "30",
        "--timeout-threshold", "1",
        "--config", str(rules),
        *target_files,
    ]


def _codeql_language(language: str) -> str:
    return CODELQL_LANGUAGE[language]


def _codeql_argv(binary: str, spec: dict, database: pathlib.Path,
                 repo: pathlib.Path, language: str) -> tuple[list[str], list[str]]:
    pack = spec["query_packs"][language]
    create = [
        binary, "database", "create", str(database),
        f"--language={language}",
        f"--source-root={repo}",
        "--build-mode=none",
        "--threads=1",
        "--ram=2048",
        "--overwrite",
    ]
    suite = f"{pack}:codeql-suites/{language}-security-extended.qls"
    analyze = [
        binary, "database", "analyze", str(database),
        suite,
        "--format=sarif-latest",
        "--output", str(database / "results.sarif"),
        "--threads=1",
        "--ram=2048",
    ]
    return create, analyze


def _slither_argv(binary: str, solc: str, repo: pathlib.Path,
                  target_files: list[str], json_paths: list[pathlib.Path]) -> list[tuple[str, list[str], pathlib.Path]]:
    commands = []
    for rel, out in zip(target_files, json_paths):
        commands.append((rel, [
            binary, str(repo / rel),
            "--solc", solc,
            "--compile-force-framework", "solc",
            "--json", str(out),
            "--disable-color",
            "--exclude-dependencies",
            "--no-fail-pedantic",
        ], out))
    return commands


SOLC_GLOBS = ("~/.solc-select/artifacts/solc-*/solc-*",)


def _solc_candidates() -> list[str]:
    """Locally installed solc binaries, native artifacts first, PATH last."""
    import glob
    candidates: list[str] = []
    for pattern in SOLC_GLOBS:
        candidates.extend(sorted(glob.glob(os.path.expanduser(pattern)), reverse=True))
    found = shutil.which("solc")
    if found:
        candidates.append(found)
    return [path for path in candidates if os.path.isfile(path) and os.access(path, os.X_OK)]


def _resolve_solc(env: dict) -> tuple[str | None, str | None]:
    """Pick the first locally present solc that actually runs; never downloads one."""
    for candidate in _solc_candidates():
        run = _run_process([candidate, "--version"], env, 60, pathlib.Path(candidate).parent)
        text = (run["stdout"] + run["stderr"]).decode("utf-8", "replace")
        if not run["exec_error"] and not run["timed_out"] and run["exit_code"] == 0 \
                and "Version:" in text:
            return candidate, text.strip().splitlines()[0][:120]
    return None, None


# ---------------------------------------------------------------------------
# Result normalization
# ---------------------------------------------------------------------------

def _cap(findings: list[dict]) -> tuple[list[dict], bool]:
    if len(findings) <= MAX_FINDINGS:
        return findings, False
    return findings[:MAX_FINDINGS], True


def _semgrep_rule_id(raw: str) -> str:
    """Semgrep prefixes rule ids with a namespace derived from the config path.

    Trim that prefix so evidence does not embed a local filesystem hint.
    """
    marker = "bayyan."
    index = raw.rfind(marker)
    return raw[index:] if index >= 0 else raw


def _normalize_semgrep(payload: dict, repo: pathlib.Path) -> dict:
    findings = []
    results = payload.get("results") or []
    if not isinstance(results, list):
        raise ValueError("semgrep JSON 'results' is not a list")
    for item in results:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        meta = extra.get("metadata") or {}
        path = item.get("path") or ""
        try:
            rel = pathlib.Path(path).resolve().relative_to(repo.resolve()).as_posix()
        except (ValueError, OSError):
            rel = str(path)
        findings.append({
            "rule_id": _semgrep_rule_id(str(item.get("check_id") or "unknown")),
            "path": rel,
            "line": (item.get("start") or {}).get("line"),
            "message": str(extra.get("message") or "").strip()[:500],
            "tool_severity": str(extra.get("severity") or "UNKNOWN"),
            "category": str(meta.get("bayyan_category") or "unclassified"),
            "confidence": str(meta.get("confidence") or "HEURISTIC"),
            "status": "CANDIDATE",
            "claim": SEVERITY_CLAIM,
        })
    capped, truncated = _cap(findings)
    errors = payload.get("errors") or []
    return {
        "findings": capped,
        "finding_count": len(findings),
        "findings_truncated": truncated,
        "tool_errors": len(errors) if isinstance(errors, list) else 0,
        "scanned_paths": len(payload.get("paths", {}).get("scanned") or []) if isinstance(
            payload.get("paths"), dict) else None,
    }


def _normalize_codeql(payload: dict) -> dict:
    findings = []
    runs = payload.get("runs") or []
    if not isinstance(runs, list):
        raise ValueError("SARIF 'runs' is not a list")
    for run in runs:
        if not isinstance(run, dict):
            continue
        rules = {}
        driver = ((run.get("tool") or {}).get("driver") or {})
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                rules[rule["id"]] = rule
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId") or "unknown")
            message = ((result.get("message") or {}).get("text") or "").strip()[:500]
            locations = result.get("locations") or [{}]
            physical = (locations[0] or {}).get("physicalLocation") or {}
            artifact = (physical.get("artifactLocation") or {}).get("uri") or ""
            region = physical.get("region") or {}
            findings.append({
                "rule_id": rule_id,
                "path": str(artifact),
                "line": region.get("startLine"),
                "message": message,
                "tool_severity": str(result.get("level") or "warning"),
                "category": "codeql-query",
                "confidence": "TOOL_REPORTED",
                "status": "CANDIDATE",
                "claim": SEVERITY_CLAIM,
            })
    capped, truncated = _cap(findings)
    return {"findings": capped, "finding_count": len(findings),
            "findings_truncated": truncated, "tool_errors": 0, "scanned_paths": None}


def _normalize_slither(payload: dict, repo: pathlib.Path,
                       base: pathlib.Path | None = None) -> dict:
    findings = []
    block = payload.get("results")
    detectors = (block or {}).get("detectors") if isinstance(block, dict) else None
    if detectors is None:
        detectors = []
    if not isinstance(detectors, list):
        raise ValueError("slither JSON 'detectors' is not a list")
    for item in detectors:
        if not isinstance(item, dict):
            continue
        elements = item.get("elements") or []
        first = elements[0] if elements and isinstance(elements[0], dict) else {}
        mapping = first.get("source_mapping") or {}
        filename = str(mapping.get("filename_absolute") or mapping.get("filename_relative") or "")
        try:
            candidate = pathlib.Path(filename)
            if not candidate.is_absolute() and base is not None:
                candidate = pathlib.Path(base) / candidate
            rel = candidate.resolve().relative_to(repo.resolve()).as_posix()
        except (ValueError, OSError):
            rel = filename
        lines = mapping.get("lines") or []
        findings.append({
            "rule_id": str(item.get("check") or "unknown"),
            "path": rel,
            "line": lines[0] if lines else None,
            "message": str(item.get("description") or "").strip()[:500],
            "tool_severity": f"{item.get('impact', 'UNKNOWN')}/{item.get('confidence', 'UNKNOWN')}",
            "category": "slither-detector",
            "confidence": "TOOL_REPORTED",
            "status": "CANDIDATE",
            "claim": SEVERITY_CLAIM,
        })
    capped, truncated = _cap(findings)
    return {"findings": capped, "finding_count": len(findings),
            "findings_truncated": truncated, "tool_errors": 0, "scanned_paths": None}


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

class ScannerRefused(RuntimeError):
    """A registered scanner operation was refused by a safety check."""


def _run_process(argv: list[str], env: dict, timeout: int, cwd: pathlib.Path) -> dict:
    started = dt.datetime.now(dt.timezone.utc)
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, cwd=str(cwd),
                              env=env, stdin=subprocess.DEVNULL, check=False)
        stdout, stderr = proc.stdout, proc.stderr
        code = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or b""
        stderr = exc.stderr or b""
        code = None
        timed_out = True
    except OSError as exc:
        return {"argv": argv, "exit_code": None, "stdout": b"", "stderr": str(exc).encode(),
                "timed_out": False, "duration_s": 0.0, "exec_error": str(exc)}
    duration = (dt.datetime.now(dt.timezone.utc) - started).total_seconds()
    return {"argv": argv, "exit_code": code, "stdout": stdout, "stderr": stderr,
            "timed_out": timed_out, "duration_s": round(duration, 4), "exec_error": None}


def _version_of(binary_path: str, env: dict) -> str | None:
    try:
        proc = subprocess.run([binary_path, "--version"], capture_output=True, timeout=60,
                              env=env, stdin=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (proc.stdout or proc.stderr).decode("utf-8", "replace")
    for line in text.splitlines():
        line = line.strip()
        if line and not line.lower().startswith("a new version"):
            return line[:120]
    return None


def _stream_artifact(name: str, data: bytes, out_dir: pathlib.Path) -> dict:
    a = _a()
    truncated = len(data) > MAX_STORED_STREAM_BYTES
    stored = data[:MAX_STORED_STREAM_BYTES]
    path = out_dir / name
    a.enforce_role_write_boundary(path)
    out_dir.mkdir(parents=True, exist_ok=True)
    path.write_bytes(stored)
    return {
        "path": _workspace_rel(path),
        "sha256": _sha256_bytes(stored),
        "bytes_total": len(data),
        "bytes_stored": len(stored),
        "truncated": truncated,
    }


def _write_json(path: pathlib.Path, value) -> None:
    a = _a()
    a.enforce_role_write_boundary(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _append_index(folder: pathlib.Path, record: dict) -> pathlib.Path:
    a = _a()
    path = folder / "evidence" / "scanners" / "index.jsonl"
    a.enforce_role_write_boundary(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    return path


def _new_run_dir(folder: pathlib.Path, scanner_id: str) -> pathlib.Path:
    a = _a()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = folder / "evidence" / "scanners" / f"{stamp}-{scanner_id}-{uuid.uuid4().hex[:8]}"
    a.enforce_role_write_boundary(run_dir / "run.json")
    run_dir.mkdir(parents=True, exist_ok=False)
    return run_dir


def _finish(folder: pathlib.Path, scanner_id: str, run_dir: pathlib.Path, record: dict,
            stdout: bytes, stderr: bytes) -> dict:
    record["artifacts"] = [
        _stream_artifact("stdout.raw", stdout, run_dir),
        _stream_artifact("stderr.raw", stderr, run_dir),
    ]
    run_path = run_dir / "run.json"
    _write_json(run_path, record)
    _append_index(folder, {
        "schema": INDEX_SCHEMA,
        "scanner": scanner_id,
        "slug": folder.name,
        "status": record["status"],
        "created_utc": record["created_utc"],
        "run": _workspace_rel(run_path),
        "run_sha256": _sha256_file(run_path),
        "head_commit": record["head_commit"],
        "finding_count": record["summary"]["finding_count"],
    })
    record["run_path"] = _workspace_rel(run_path)
    return record


def _base_record(ctx: dict, spec: dict, run_id: str, version: str | None) -> dict:
    return {
        "schema": RUN_SCHEMA,
        "run_id": run_id,
        "created_utc": _now(),
        "scanner": spec["id"],
        "scanner_title": spec["title"],
        "scanner_version": version,
        "classification": CLASSIFICATION,
        "severity_claim": SEVERITY_CLAIM,
        "network_allowed": False,
        "install_allowed": False,
        "slug": ctx["slug"],
        "workspace_kind": ctx["target"].get("workspace_kind", "target"),
        "gate": [{"passed": passed, "check": message} for passed, message in ctx["gate_checks"]],
        "head_commit": ctx["head"],
        "baseline_head": ctx["baseline_head"],
        "repo_clean_before": True,
        "scan": {},
        "summary": {},
    }


def _scan_semgrep(ctx: dict, spec: dict, cfg: dict, run_dir: pathlib.Path,
                  env: dict, binary: str) -> dict:
    selection = discover(ctx, spec["languages"], cfg)
    record = {
        "selection": {k: selection[k] for k in
                      ("file_count", "candidate_count", "truncated", "languages_present", "skipped")},
        "files": selection["files"],
    }
    if not selection["file_count"]:
        return {"status": "NOT_APPLICABLE", "reason": "no reviewed source file matches the registered languages",
                "record": record, "stdout": b"", "stderr": b"", "duration_s": 0.0, "normalized": None}
    argv = _semgrep_argv(binary, spec, _a().ROOT, selection["absolute_paths"])
    run = _run_process(argv, env, int(spec["timeout_seconds"]), run_dir)
    normalized = None
    status = "FAIL"
    if run["exec_error"]:
        record["exec_error"] = run["exec_error"]
    elif run["timed_out"]:
        record["reason"] = f"scanner exceeded {spec['timeout_seconds']}s"
    else:
        try:
            payload = json.loads(run["stdout"].decode("utf-8", "replace") or "{}")
            normalized = _normalize_semgrep(payload, ctx["repo"])
            status = "PASS" if run["exit_code"] == 0 else "FAIL"
        except (ValueError, json.JSONDecodeError) as exc:
            record["reason"] = f"unparseable semgrep JSON: {exc}"
            status = "INCOMPLETE"
    record["argv"] = run["argv"]
    record["exit_code"] = run["exit_code"]
    record["duration_s"] = run["duration_s"]
    return {"status": status, "record": record, "stdout": run["stdout"],
            "stderr": run["stderr"], "duration_s": run["duration_s"], "normalized": normalized}


def _scan_codeql(ctx: dict, spec: dict, cfg: dict, run_dir: pathlib.Path,
                 env: dict, binary: str) -> dict:
    selection = discover(ctx, spec["languages"], cfg)
    record = {
        "selection": {k: selection[k] for k in
                      ("file_count", "candidate_count", "truncated", "languages_present", "skipped")},
        "files": selection["files"],
    }
    if not selection["file_count"]:
        return {"status": "NOT_APPLICABLE", "reason": "no reviewed source file matches the registered languages",
                "record": record, "stdout": b"", "stderr": b"", "duration_s": 0.0, "normalized": None}
    # One database per detected CodeQL language (TypeScript is extracted as JavaScript).
    languages = sorted({_codeql_language(lang) for lang in selection["languages_present"]})
    stdout = b""
    stderr = b""
    duration = 0.0
    findings: list[dict] = []
    results: list[dict] = []
    all_ok = True
    for language in languages:
        database = run_dir / f"database-{language}"
        create_argv, analyze_argv = _codeql_argv(binary, spec, database, ctx["repo"], language)
        create = _run_process(create_argv, env, int(spec["timeout_seconds"]), run_dir)
        stdout += create["stdout"]
        stderr += create["stderr"]
        duration += create["duration_s"]
        row = {"language": language, "create": create["argv"],
               "create_exit_code": create["exit_code"],
               "create_duration_s": create["duration_s"],
               "create_exec_error": create["exec_error"],
               "create_timed_out": create["timed_out"]}
        if create["exec_error"] or create["timed_out"] or create["exit_code"] != 0:
            row["reason"] = "CodeQL database creation failed"
            results.append(row)
            all_ok = False
            continue
        analyze = _run_process(analyze_argv, env, int(spec["timeout_seconds"]), run_dir)
        stdout += analyze["stdout"]
        stderr += analyze["stderr"]
        duration += analyze["duration_s"]
        row.update({"analyze": analyze["argv"], "analyze_exit_code": analyze["exit_code"],
                    "analyze_duration_s": analyze["duration_s"],
                    "analyze_exec_error": analyze["exec_error"],
                    "analyze_timed_out": analyze["timed_out"]})
        sarif_path = database / "results.sarif"
        if analyze["exec_error"] or analyze["timed_out"]:
            row["reason"] = "CodeQL analysis did not complete"
            all_ok = False
        elif not sarif_path.is_file():
            row["reason"] = "CodeQL analysis produced no SARIF file"
            all_ok = False
        else:
            try:
                payload = json.loads(sarif_path.read_text(encoding="utf-8"))
                normalized = _normalize_codeql(payload)
                findings.extend(normalized["findings"])
                row["finding_count"] = normalized["finding_count"]
                row["sarif_sha256"] = _sha256_file(sarif_path)
                row["sarif_bytes"] = sarif_path.stat().st_size
            except (ValueError, json.JSONDecodeError, OSError) as exc:
                row["reason"] = f"unparseable SARIF: {exc}"
                all_ok = False
        if analyze["exit_code"] != 0:
            all_ok = False
        results.append(row)
    record["databases"] = results
    record["languages"] = languages
    capped, truncated = _cap(findings)
    normalized = {"findings": capped, "finding_count": len(findings),
                  "findings_truncated": truncated, "tool_errors": 0, "scanned_paths": None}
    record["exit_code"] = next((row.get("analyze_exit_code") for row in results
                                if row.get("analyze_exit_code") not in (None, 0)), 0)
    record["duration_s"] = round(duration, 4)
    if not all_ok:
        record["reason"] = "one or more CodeQL databases could not be created or analyzed"
    return {"status": "PASS" if all_ok else "FAIL", "record": record, "stdout": stdout,
            "stderr": stderr, "duration_s": round(duration, 4), "normalized": normalized}


def _scan_slither(ctx: dict, spec: dict, cfg: dict, run_dir: pathlib.Path,
                  env: dict, binary: str) -> dict:
    selection = discover(ctx, spec["languages"], cfg)
    record = {
        "selection": {k: selection[k] for k in
                      ("file_count", "candidate_count", "truncated", "languages_present", "skipped")},
        "files": selection["files"],
    }
    if not selection["file_count"]:
        return {"status": "NOT_APPLICABLE", "reason": "no reviewed Solidity source found",
                "record": record, "stdout": b"", "stderr": b"", "duration_s": 0.0, "normalized": None}
    solc, solc_version = _resolve_solc(env)
    if not solc:
        raise ScannerRefused(
            "no working solc binary is available locally (a solc-select wrapper without its "
            "module is not accepted); Slither cannot compile offline")
    findings: list[dict] = []
    stdout = b""
    stderr = b""
    duration = 0.0
    results: list[dict] = []
    all_ok = True
    targets = [f["path"] for f in selection["files"]]
    json_paths = [run_dir / f"slither-{index}.json" for index in range(len(targets))]
    for rel, argv, out_path in _slither_argv(binary, solc, ctx["repo"], targets, json_paths):
        run = _run_process(argv, env, int(spec["timeout_seconds"]), run_dir)
        stdout += run["stdout"]
        stderr += run["stderr"]
        duration += run["duration_s"]
        row = {"file": rel, "argv": argv, "exit_code": run["exit_code"],
               "duration_s": run["duration_s"], "exec_error": run["exec_error"],
               "timed_out": run["timed_out"]}
        if run["exec_error"] or run["timed_out"] or run["exit_code"] != 0:
            row["reason"] = "slither did not complete for this file"
            all_ok = False
        if not out_path.is_file():
            row["reason"] = row.get("reason") or "slither produced no JSON report"
            all_ok = False
            results.append(row)
            continue
        try:
            payload = json.loads(out_path.read_text(encoding="utf-8", errors="replace"))
            normalized = _normalize_slither(payload, ctx["repo"], base=run_dir)
            findings.extend(normalized["findings"])
            row["finding_count"] = normalized["finding_count"]
            row["json_sha256"] = _sha256_file(out_path)
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            row["reason"] = f"unparseable slither JSON: {exc}"
            all_ok = False
        results.append(row)
    capped, truncated = _cap(findings)
    normalized = {"findings": capped, "finding_count": len(findings),
                  "findings_truncated": truncated, "tool_errors": 0, "scanned_paths": None}
    record["targets"] = results
    record["solc"] = solc
    record["solc_version"] = solc_version
    record["exit_code"] = 0 if all_ok else next(
        (row["exit_code"] for row in results if row.get("exit_code") not in (None, 0)), None)
    record["duration_s"] = round(duration, 4)
    if not all_ok:
        record["reason"] = "one or more Solidity files could not be analyzed"
    return {"status": "PASS" if all_ok else "FAIL", "record": record, "stdout": stdout,
            "stderr": stderr, "duration_s": round(duration, 4), "normalized": normalized}


HANDLERS = {"semgrep": _scan_semgrep, "codeql": _scan_codeql, "slither": _scan_slither}


def scan(slug: str, scanner_id: str) -> dict:
    """Execute one registered scanner and persist hash-stamped evidence."""
    a = _a()
    a.enforce_role_action(f"scanner {scanner_id}", tuple(a.RUNNER_AGENT_ROLES))
    cfg = load_config()
    spec = scanner_spec(cfg, scanner_id)
    if scanner_id not in HANDLERS:
        raise ValueError(f"scanner {scanner_id!r} has no registered executor")
    ctx = preflight(slug)
    binary_path = shutil.which(spec["binary"])
    if not binary_path:
        raise ScannerRefused(f"required scanner binary is not installed: {spec['binary']}")
    run_dir = _new_run_dir(ctx["folder"], scanner_id)
    env = _evidence_env(run_dir)
    version = _version_of(binary_path, env)
    record = _base_record(ctx, spec, f"{scanner_id}-{uuid.uuid4().hex[:12]}", version)
    outcome = HANDLERS[scanner_id](ctx, spec, cfg, run_dir, env, binary_path)
    normalized = outcome.get("normalized")
    record["status"] = outcome["status"]
    record["scan"] = outcome["record"]
    if outcome.get("reason"):
        record["reason"] = outcome["reason"]
    record["summary"] = {
        "finding_count": (normalized or {}).get("finding_count", 0),
        "findings_truncated": (normalized or {}).get("findings_truncated", False),
        "findings": (normalized or {}).get("findings", []),
        "status": outcome["status"],
        "duration_s": outcome.get("duration_s", 0.0),
    }
    repo_after = a.git(ctx["repo"], "status", "--porcelain")
    record["repo_clean_after"] = repo_after == ""
    if repo_after:
        record["status"] = "FAIL"
        record["reason"] = ("the reviewed repository changed during the scanner run: "
                            + repo_after.splitlines()[0][:200])
    return _finish(ctx["folder"], scanner_id, run_dir, record,
                   outcome.get("stdout", b""), outcome.get("stderr", b""))


# ---------------------------------------------------------------------------
# Registry and verification views
# ---------------------------------------------------------------------------

def registry_view() -> dict:
    cfg = load_config()
    rows = []
    for spec in cfg["scanners"]:
        resolved = shutil.which(spec["binary"])
        rows.append({
            "id": spec["id"],
            "title": spec["title"],
            "binary": spec["binary"],
            "installed": bool(resolved),
            "path": resolved,
            "languages": spec["languages"],
            "kind": spec["kind"],
            "write_database": spec["write_database"],
            "timeout_seconds": spec["timeout_seconds"],
            "notes": spec["notes"],
        })
    return {
        "schema": SCANNERS_SCHEMA,
        "offline_only": cfg["offline_only"],
        "network_allowed": cfg["network_allowed"],
        "install_allowed": cfg["install_allowed"],
        "evidence_dir": cfg["evidence_dir"],
        "max_files": cfg["max_files"],
        "max_file_bytes": cfg["max_file_bytes"],
        "scanners": rows,
    }


def _iter_runs(folder: pathlib.Path) -> list[pathlib.Path]:
    base = folder / "evidence" / "scanners"
    if not base.is_dir():
        return []
    return sorted(path for path in base.glob("*/run.json") if path.is_file())


def status_view(slug: str) -> dict:
    a = _a()
    folder = a.workspace(slug)
    runs = []
    failures: list[str] = []
    for path in _iter_runs(folder):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            failures.append(f"{_workspace_rel(path)}: unreadable ({exc})")
            continue
        if data.get("schema") != RUN_SCHEMA:
            failures.append(f"{_workspace_rel(path)}: unexpected schema")
            continue
        for artifact in data.get("artifacts") or []:
            rel = artifact.get("path")
            expected = artifact.get("sha256")
            if not isinstance(rel, str) or not isinstance(expected, str):
                failures.append(f"{_workspace_rel(path)}: malformed artifact entry")
                continue
            candidate = a.ROOT / rel if not rel.startswith("workspaces/") else a.WORKSPACES / rel[len("workspaces/"):]
            actual = _sha256_file(candidate) if candidate.is_file() else None
            if actual != expected:
                failures.append(f"{rel}: evidence hash mismatch")
        runs.append({
            "scanner": data.get("scanner"),
            "status": data.get("status"),
            "created_utc": data.get("created_utc"),
            "head_commit": data.get("head_commit"),
            "finding_count": (data.get("summary") or {}).get("finding_count", 0),
            "run": _workspace_rel(path),
            "run_sha256": _sha256_file(path),
        })
    return {"slug": slug, "runs": runs, "run_count": len(runs),
            "ok": not failures, "failures": failures}


def status_cmd(args) -> int:
    view = status_view(getattr(args, "slug"))
    if getattr(args, "json", False):
        print(json.dumps(view, indent=2, ensure_ascii=False))
        return 0 if view["ok"] else 2
    print(f"=== SCANNER EVIDENCE: {view['slug']} ===")
    if not view["runs"]:
        print("No scanner runs recorded.")
        return 2
    for row in view["runs"]:
        print(f"  {row['created_utc']:<22}{row['scanner']:<9}{row['status']:<15}"
              f"leads={row['finding_count']:<4}{row['run']}")
    print("Hash verification:", "OK" if view["ok"] else "FAILED")
    for failure in view["failures"]:
        print("  FAIL |", failure)
    return 0 if view["ok"] else 2


def registry_cmd(args) -> int:
    view = registry_view()
    if getattr(args, "json", False):
        print(json.dumps(view, indent=2, ensure_ascii=False))
        return 0
    print("=== REGISTERED OFFLINE SCANNERS ===")
    print(f"Offline only: {view['offline_only']} | network: {view['network_allowed']} | "
          f"install: {view['install_allowed']} | evidence: {view['evidence_dir']}/")
    for row in view["scanners"]:
        state = "FOUND" if row["installed"] else "MISSING"
        print(f"  {row['id']:<9}{state:<9}{row['kind']:<10}{', '.join(row['languages'])}")
        print(f"           {row['notes']}")
    print("NOTE: scanner hits are CANDIDATE leads with NOT_A_SEVERITY_CLAIM; "
          "reproduction is required before any status advance.")
    return 0


def run_cmd(args, scanner_id: str) -> int:
    try:
        record = scan(args.slug, scanner_id)
    except ScannerRefused as exc:
        print(f"REFUSED: {exc}")
        return 2
    summary = record["summary"]
    print(f"=== SCANNER RUN: {scanner_id} / {record['slug']} ===")
    print("Status   :", record["status"])
    if record.get("reason"):
        print("Reason   :", record["reason"])
    print("Version  :", record.get("scanner_version") or "unknown")
    print("Baseline :", record["head_commit"])
    print("Files    :", record["scan"].get("selection", {}).get("file_count", 0),
          "reviewed file(s)")
    print("Leads    :", summary["finding_count"], "(CANDIDATE; not a severity claim)")
    for finding in summary["findings"][:10]:
        print(f"  - {finding['rule_id']} {finding['path']}:{finding['line']} [{finding['confidence']}]")
    if summary["finding_count"] > 10:
        print(f"  ... {summary['finding_count'] - 10} more in the evidence file")
    print("Evidence :", record["run_path"])
    return 0 if record["status"] == "PASS" else 2


# ---------------------------------------------------------------------------
# Selfcheck hook (used by `auditctl selfcheck`)
# ---------------------------------------------------------------------------

def selfcheck_results() -> list[tuple[bool, str]]:
    results: list[tuple[bool, str]] = []
    a = _a()
    try:
        cfg = load_config()
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        return [(False, f"scanner config: {exc}")]
    results.append((True, f"scanner configuration valid ({len(cfg['scanners'])} registered scanners)"))
    try:
        semgrep = scanner_spec(cfg, "semgrep")
        rules = a.ROOT / semgrep["rule_pack"]
        results.append((rules.is_file(), f"offline Semgrep rule pack present: {semgrep['rule_pack']}"
                        if rules.is_file() else f"offline Semgrep rule pack missing: {semgrep['rule_pack']}"))
    except (ValueError, KeyError) as exc:
        results.append((False, f"scanner rule pack: {exc}"))
    resolvable = []
    for spec in cfg["scanners"]:
        if not shutil.which(spec["binary"]):
            resolvable.append(spec["id"])
    results.append((not resolvable,
                    "all registered scanner binaries present (presence only, not execution readiness)"
                    if not resolvable else
                    "scanner binary not resolved on PATH: " + ", ".join(resolvable)))
    return results

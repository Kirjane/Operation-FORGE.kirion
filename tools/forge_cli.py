#!/usr/bin/env python3
"""Zero-dependency pure-stdlib KIRION Forge CLI (authority, diff fencing, evidence, plugin, schema, redaction)."""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SECRET_PATTERNS_PATH = ROOT / "security" / "secret-patterns.json"
PLUGIN_DIR = ROOT / "integrations" / "antigravity" / "plugins" / "kirion-forge"
SKILLS_DIR = ROOT / ".agents" / "skills"
FRONTEND_ACTIVATION_PATH = ROOT / "standards" / "frontend" / "activation.json"

SHA40_RE = re.compile(r"^[0-9a-f]{40}\Z")
PROTECTED_BRANCHES = frozenset({"main", "master", "production", "release"})
EXPECTED_PERSONAS = frozenset({
    "antigravity-maintainer",
    "antigravity-lucien",
    "antigravity-jane",
    "antigravity-iris",
    "antigravity-nox",
})
ALLOWED_PLUGIN_KEYS = frozenset({
    "name", "description", "logo", "suggestedPrompts",
    "displayName", "version", "author", "homepage", "repository", "disabled",
})
UI_EXTENSIONS = frozenset({".tsx", ".jsx", ".vue", ".svelte", ".blade.php", ".cshtml", ".razor", ".html", ".css"})
TEST_SKIP_RE = re.compile(
    r"(?:\bSkip\s*=|\[Fact\s*\([^)]*Skip|\[Theory\s*\([^)]*Skip|markTestSkipped\s*\(|\.(?:skip|only)\s*\(|\bx(?:it|describe|test)\s*\(|@unittest\.skip)",
    re.IGNORECASE,
)


def is_valid_git_sha(sha: str) -> bool:
    return isinstance(sha, str) and bool(SHA40_RE.match(sha)) and sha != "0" * 40


def normalize_rel_path(path: str) -> str:
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    norm = posixpath.normpath(cleaned) if cleaned else ""
    if norm in ("", ".") or norm.startswith("../") or norm == ".." or norm.startswith("/"):
        raise ValueError(f"Unsafe relative path: {path!r}")
    return norm


def load_secret_patterns(patterns_file: Path = SECRET_PATTERNS_PATH) -> list[tuple[str, re.Pattern[str]]]:
    data = json.loads(patterns_file.read_text(encoding="utf-8"))
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for entry in data.get("patterns", []):
        flags = re.IGNORECASE if "i" in str(entry.get("flags", "")).lower() else 0
        compiled.append((str(entry["id"]), re.compile(entry["regex"], flags)))
    return compiled


def redact_secrets(text: str, patterns_file: Path = SECRET_PATTERNS_PATH) -> tuple[str, list[str]]:
    found: list[str] = []
    out = text
    for pid, rx in load_secret_patterns(patterns_file):
        if rx.search(out):
            found.append(pid)
            out = rx.sub(f"[REDACTED:{pid}]", out)
    return out, sorted(set(found))


def _git(repo_root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout


def verify_git_authority(repo_root: Path = ROOT, probe_github: bool = False) -> dict[str, Any]:
    head = _git(repo_root, "rev-parse", "HEAD").strip()
    tree = _git(repo_root, "rev-parse", "HEAD^{tree}").strip()
    branch = _git(repo_root, "rev-parse", "--abbrev-ref", "HEAD").strip()
    status_lines = [ln for ln in _git(repo_root, "status", "--porcelain").splitlines() if ln.strip()]
    remotes = [ln.strip() for ln in _git(repo_root, "remote", "-v").splitlines() if "(fetch)" in ln]
    result: dict[str, Any] = {
        "status": "OBSERVED",
        "repo_root": str(repo_root.resolve()),
        "branch": branch,
        "protected_branch": branch.lower() in PROTECTED_BRANCHES,
        "head_sha": head,
        "tree_sha": tree,
        "clean": len(status_lines) == 0,
        "dirty_count": len(status_lines),
        "remotes": remotes,
    }
    if probe_github:
        try:
            proc = subprocess.run(["gh", "api", "user", "--jq", ".login"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
            result["github_actor"] = proc.stdout.strip() if proc.returncode == 0 else f"UNVERIFIED ({proc.stderr.strip()})"
        except OSError as exc:
            result["github_actor"] = f"UNAVAILABLE ({exc})"
    return result


def parse_git_raw_z_diff(raw_z: str) -> tuple[list[dict[str, str]], list[str]]:
    """Parse `git diff --raw -z --no-renames` and flag symlinks (120000) or gitlinks (160000)."""
    entries: list[dict[str, str]] = []
    forbidden: list[str] = []
    tokens = raw_z.split("\x00")
    i = 0
    while i < len(tokens):
        meta = tokens[i]
        if not meta:
            i += 1
            continue
        if not meta.startswith(":"):
            i += 1
            continue
        parts = meta[1:].split()
        if len(parts) < 5 or i + 1 >= len(tokens):
            break
        old_mode, new_mode, old_sha, new_sha, status = parts[:5]
        path = tokens[i + 1]
        i += 2
        norm = normalize_rel_path(path)
        entries.append({"path": norm, "old_mode": old_mode, "new_mode": new_mode, "status": status})
        if new_mode == "120000" or old_mode == "120000":
            forbidden.append(f"SYMLINK_FORBIDDEN:{norm}")
        if new_mode == "160000" or old_mode == "160000":
            forbidden.append(f"GITLINK_FORBIDDEN:{norm}")
    return entries, forbidden


def _matches_allowlist(path: str, patterns: list[str]) -> bool:
    for pat in patterns:
        p = pat.replace("\\", "/").strip()
        if p.endswith("/**"):
            prefix = p[:-3].rstrip("/")
            if path == prefix or path.startswith(prefix + "/"):
                return True
        elif p.endswith("/"):
            if path.startswith(p):
                return True
        elif fnmatch.fnmatch(path, p) or path == p:
            return True
    return False


def _is_test_path(path: str) -> bool:
    low = path.lower()
    base = posixpath.basename(low)
    return (
        "/tests/" in f"/{low}"
        or "/test/" in f"/{low}"
        or "/e2e/" in f"/{low}"
        or ".tests/" in low
        or base.startswith("test_")
        or ".test." in base
        or ".spec." in base
        or base.endswith("tests.cs")
        or base.endswith("test.php")
    )


def _is_ui_path(path: str) -> bool:
    low = path.lower()
    return any(low.endswith(ext) for ext in UI_EXTENSIONS)


def check_diff(
    repo_root: Path,
    base_sha: str,
    head_ref: str = "HEAD",
    allow: list[str] | None = None,
    risk: str = "MEDIUM",
    patterns_file: Path = SECRET_PATTERNS_PATH,
) -> dict[str, Any]:
    resolved_base = _git(repo_root, "rev-parse", "--verify", f"{base_sha}^{{commit}}").strip()
    resolved_head = _git(repo_root, "rev-parse", "--verify", f"{head_ref}^{{commit}}").strip()
    if not is_valid_git_sha(resolved_base) or not is_valid_git_sha(resolved_head):
        raise ValueError("Invalid base or head SHA.")

    # Ancestry check
    anc = subprocess.run(["git", "-C", str(repo_root), "merge-base", "--is-ancestor", resolved_base, resolved_head])
    if anc.returncode != 0:
        return {"status": "FAIL", "violations": ["NON_ANCESTOR_BASE"], "base_sha": resolved_base, "head_sha": resolved_head}

    raw_z = _git(repo_root, "diff", "--raw", "-z", "--no-renames", resolved_base, resolved_head)
    entries, forbidden = parse_git_raw_z_diff(raw_z)
    violations: list[str] = list(forbidden)
    warnings: list[str] = []

    changed_paths = [e["path"] for e in entries]
    if allow:
        for p in changed_paths:
            if not _matches_allowlist(p, allow):
                violations.append(f"OUT_OF_LEASE_PATH:{p}")

    # Inspect added and removed lines per file (core.quotePath=false handles spaces/Unicode; per-file blocks catch multi-line PEM keys)
    patch = _git(repo_root, "-c", "core.quotePath=false", "diff", "-U0", "--no-renames", resolved_base, resolved_head)
    current_file = ""
    in_hunk = False
    added_by_file: dict[str, list[str]] = {}
    removed_by_file: dict[str, list[str]] = {}
    assertion_re = re.compile(
        r"(?:\bassert(?:Equal|NotEqual|True|False|In|NotIn|Raises|StrictEqual|DeepStrictEqual|Throws)?\b|\bexpect\s*\(|\bAssert\.[A-Za-z]+|->assert[A-Za-z]+|\bself\.assert[A-Za-z]+)",
        re.IGNORECASE,
    )
    for line in patch.splitlines():
        if line.startswith("diff --git "):
            current_file = ""
            in_hunk = False
            continue
        if not in_hunk and line.startswith("+++ b/"):
            current_file = line[6:].strip()
            added_by_file.setdefault(current_file, [])
            removed_by_file.setdefault(current_file, [])
            continue
        if not in_hunk and line.startswith("--- a/"):
            current_file = line[6:].strip()
            removed_by_file.setdefault(current_file, [])
            continue
        if line.startswith("@@ "):
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if line.startswith("-"):
            if current_file:
                removed_by_file.setdefault(current_file, []).append(line[1:])
            continue
        if not line.startswith("+"):
            continue
        added = line[1:]
        added_by_file.setdefault(current_file, []).append(added)
        if _is_test_path(current_file) and TEST_SKIP_RE.search(added):
            violations.append(f"TEST_SKIP_INTRODUCED:{current_file}")

    # Anti-assertion-weakening check: flag net assertion removal in modified test files
    for fpath in sorted(set(added_by_file) | set(removed_by_file)):
        if not fpath or not _is_test_path(fpath):
            continue
        rem_asserts = sum(1 for ln in removed_by_file.get(fpath, []) if assertion_re.search(ln))
        add_asserts = sum(1 for ln in added_by_file.get(fpath, []) if assertion_re.search(ln))
        if rem_asserts > add_asserts:
            msg = f"TEST_ASSERTION_DELETED:{fpath} (removed={rem_asserts}, added={add_asserts})"
            if risk.upper() in ("HIGH", "CRITICAL"):
                violations.append(msg)
            else:
                warnings.append(msg)

    secret_patterns = load_secret_patterns(patterns_file)
    for fpath, added_lines in added_by_file.items():
        if fpath == "security/secret-patterns.json" or not added_lines:
            continue
        block = "\n".join(added_lines)
        for pid, rx in secret_patterns:
            if rx.search(block):
                violations.append(f"SECRET_DETECTED:{pid}:{fpath}")

    # Proportional test diff check for MEDIUM/HIGH/CRITICAL
    code_exts = (".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".cs", ".php", ".vue", ".svelte")
    prod_code = [p for p in changed_paths if p.lower().endswith(code_exts) and not _is_test_path(p)]
    test_changes = [p for p in changed_paths if _is_test_path(p)]
    if risk.upper() in ("MEDIUM", "HIGH", "CRITICAL") and prod_code and not test_changes:
        msg = f"PROD_DIFF_WITHOUT_TEST_DIFF: {len(prod_code)} prod code file(s) changed with 0 test files"
        if risk.upper() in ("HIGH", "CRITICAL"):
            violations.append(msg)
        else:
            warnings.append(msg)

    # Unmounted newly added UI component check
    new_ui_components = [
        e["path"] for e in entries
        if e["status"] == "A" and _is_ui_path(e["path"]) and not _is_test_path(e["path"])
        and e["path"].lower().endswith((".tsx", ".jsx", ".vue", ".svelte"))
    ]
    for ui_path in new_ui_components:
        stem = Path(ui_path).stem
        if stem.lower() in ("index", "main", "app"):
            continue
        grep = subprocess.run(
            ["git", "-C", str(repo_root), "grep", "-l", stem, resolved_head],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        refs = [ln.split(":", 1)[1] for ln in grep.stdout.splitlines() if ":" in ln and ln.split(":", 1)[1] != ui_path]
        if not refs:
            warnings.append(f"UNMOUNTED_UI_COMPONENT:{ui_path}")

    return {
        "status": "PASS" if not violations else "FAIL",
        "base_sha": resolved_base,
        "head_sha": resolved_head,
        "risk": risk.upper(),
        "changed_count": len(changed_paths),
        "changed_paths": changed_paths,
        "violations": sorted(set(violations)),
        "warnings": sorted(set(warnings)),
    }


def compute_pack_digest(skills: list[str], domains: list[str] | None = None, repo_root: Path = ROOT) -> dict[str, Any]:
    files: list[str] = []
    for slug in sorted(set(s.strip() for s in skills if s.strip())):
        rel = f".agents/skills/{slug}/SKILL.md"
        if not (repo_root / rel).is_file():
            raise FileNotFoundError(f"Unknown skill slug: {slug!r} ({rel})")
        files.append(rel)

    act_path = repo_root / "standards" / "frontend" / "activation.json"
    if domains:
        act = json.loads(act_path.read_text(encoding="utf-8"))
        dom_map = act.get("domains", {})
        files.append("standards/frontend/activation.json")
        # Include mandatory entrypoint if declared
        entry = act.get("mandatory_entrypoint") or act.get("entrypoint")
        if isinstance(entry, str) and (repo_root / entry).is_file():
            files.append(entry)
        for d in sorted(set(x.strip() for x in domains if x.strip())):
            if d not in dom_map:
                raise ValueError(f"Unknown frontend standard domain: {d!r}")
            spec = dom_map[d]
            paths = spec if isinstance(spec, list) else (spec.get("files") or spec.get("documents") or [])
            for rel in paths:
                if not (repo_root / rel).is_file():
                    raise FileNotFoundError(f"Missing frontend standard file: {rel}")
                files.append(rel)

    ordered = sorted(set(files))
    h = hashlib.sha256()
    for rel in ordered:
        h.update(rel.encode("utf-8") + b"\x00")
        h.update((repo_root / rel).read_bytes() + b"\x00")
    return {"status": "COMPUTED", "files": ordered, "pack_sha256": h.hexdigest()}


def verify_evidence_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(receipt, dict):
        return {"status": "FAIL", "errors": ["receipt must be a JSON object"], "warnings": []}

    for key in ("candidate_sha", "base_sha"):
        if not is_valid_git_sha(receipt.get(key, "")):
            errors.append(f"Invalid or missing 40-char {key}")
    if receipt.get("candidate_sha") == receipt.get("base_sha") and is_valid_git_sha(receipt.get("candidate_sha", "")):
        errors.append("candidate_sha equals base_sha")

    skills_read = receipt.get("skills_read")
    if not isinstance(skills_read, list) or not skills_read or not all(isinstance(s, str) and s.strip() for s in skills_read):
        errors.append("skills_read must be a non-empty list of skill slugs")

    if not isinstance(receipt.get("standard_domains_read"), list):
        errors.append("standard_domains_read must be a list")

    pack = receipt.get("pack_sha256")
    if not isinstance(pack, str) or (pack != "NOT_RUN" and not re.fullmatch(r"[0-9a-f]{64}", pack)):
        errors.append("pack_sha256 must be a 64-hex SHA-256 or 'NOT_RUN'")

    tier = str(receipt.get("evidence_tier") or "")
    valid_tiers = {"SOURCE", "MOCKED_UI", "TESTED", "DIST_PREVIEW_E2E", "INTEGRATED_HOST", "RELEASE_ENTITLED", "PHYSICAL"}
    if tier not in valid_tiers:
        errors.append(f"Invalid evidence_tier: {tier!r}")

    checks = receipt.get("checks")
    if not isinstance(checks, list) or not checks:
        errors.append("checks must be a non-empty list")
    else:
        has_valid_pass_check = False
        for i, chk in enumerate(checks):
            if not isinstance(chk, dict):
                errors.append(f"checks[{i}] must be a JSON object with name and status PASS|FAIL|NOT_RUN")
                continue
            name = chk.get("name")
            if not isinstance(name, str) or not name.strip():
                errors.append(f"checks[{i}] must specify a non-empty string name")
                label = "?"
            else:
                label = name.strip()

            status = chk.get("status")
            if status not in ("PASS", "FAIL", "NOT_RUN"):
                errors.append(f"checks[{i}] ({label}) must specify status PASS|FAIL|NOT_RUN")
                continue

            check_valid = True
            if status == "FAIL":
                errors.append(f"checks[{i}] ({label}) reported FAIL")
                check_valid = False

            if "exit_code" in chk:
                exit_code = chk["exit_code"]
                if status == "NOT_RUN":
                    if exit_code is not None:
                        errors.append(
                            f"checks[{i}] ({label}) with status NOT_RUN must omit exit_code or set it to null, got {exit_code!r}"
                        )
                        check_valid = False
                elif exit_code is None:
                    expected = "omit or set 0" if status == "PASS" else "omit or set a non-zero integer"
                    errors.append(
                        f"checks[{i}] ({label}) with status {status} cannot set exit_code to null ({expected})"
                    )
                    check_valid = False
                elif isinstance(exit_code, bool) or not isinstance(exit_code, int):
                    errors.append(
                        f"checks[{i}] ({label}) has invalid exit_code type {type(exit_code).__name__} (expected integer)"
                    )
                    check_valid = False
                elif status == "PASS" and exit_code != 0:
                    errors.append(
                        f"checks[{i}] ({label}) reported PASS with contradictory non-zero exit_code={exit_code}"
                    )
                    check_valid = False
                elif status == "FAIL" and exit_code == 0:
                    errors.append(
                        f"checks[{i}] ({label}) reported FAIL with contradictory exit_code=0"
                    )
                    check_valid = False

            if status == "PASS" and check_valid:
                has_valid_pass_check = True

        if tier in ("TESTED", "DIST_PREVIEW_E2E", "INTEGRATED_HOST", "RELEASE_ENTITLED", "PHYSICAL") and not has_valid_pass_check:
            errors.append(f"evidence_tier {tier} requires at least one valid PASS check")

    profile = str(receipt.get("profile") or "")
    if profile == "frontend_web" or receipt.get("ui_touched") is True:
        if "evidence" not in (receipt.get("standard_domains_read") or []):
            errors.append("frontend_web requires 'evidence' in standard_domains_read")
        ui_art = receipt.get("ui_artifacts") or {}
        desktop = ui_art.get("desktop") if isinstance(ui_art, dict) else []
        mobile = ui_art.get("mobile") if isinstance(ui_art, dict) else []
        if tier in ("SOURCE", "MOCKED_UI"):
            errors.append(f"UI acceptance cannot be claimed at tier {tier}")
        if not desktop or not mobile:
            warnings.append("MISSING_UI_SCREENSHOTS_DOWNGRADED_TO_NOT_RUN")
            if tier in ("DIST_PREVIEW_E2E", "INTEGRATED_HOST", "RELEASE_ENTITLED", "PHYSICAL"):
                errors.append("UI evidence tier >= DIST_PREVIEW_E2E requires non-empty ui_artifacts.desktop and ui_artifacts.mobile")

    if receipt.get("migrations_or_installer_touched") is True:
        proof = receipt.get("persistent_upgrade_proof")
        if not isinstance(proof, dict) or proof.get("status") not in ("PASS", "NOT_RUN"):
            errors.append("migrations_or_installer_touched requires persistent_upgrade_proof with status PASS or NOT_RUN")
        elif proof.get("status") == "NOT_RUN" and tier in ("INTEGRATED_HOST", "RELEASE_ENTITLED", "PHYSICAL"):
            errors.append("Cannot claim INTEGRATED_HOST+ acceptance while persistent_upgrade_proof is NOT_RUN")

    if receipt.get("lesson_closeout") not in ("PENDING_PR", "NO_LESSON_EXTRACTED", "MERGED"):
        errors.append("lesson_closeout must be PENDING_PR, NO_LESSON_EXTRACTED, or MERGED")

    return {"status": "PASS" if not errors else "FAIL", "errors": errors, "warnings": warnings}


_OPEN_FENCE_RE = re.compile(r"^[ ]{0,3}(?P<fence>`{3,}|~{3,})(?P<info>.*)$")


def _strict_json_loads(raw: str) -> Any:
    """Parse JSON while rejecting duplicate object keys fail-closed."""
    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key {k!r}")
            obj[k] = v
        return obj

    return json.loads(raw, object_pairs_hook=_no_duplicate_keys)


def _iter_visible_fenced_blocks(markdown_text: str) -> list[tuple[str, str]]:
    """Line-by-line CommonMark fenced-code extractor ignoring HTML comment blocks outside fences.

    - Skips `<!-- ... -->` comment spans outside fences so invisible HTML-comment receipts are ignored.
    - Matches opener fences with 0-3 leading spaces (` ``` ` or ` ~~~ `, length >= 3).
    - Handles empty fences cleanly, closes on matching fence char with length >= opener length,
      and treats unclosed outer fences as extending to EOF (never extracting nested blocks).
    """
    lines = markdown_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    blocks: list[tuple[str, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_info = ""
    fence_lines: list[str] = []
    in_html_comment = False

    for line in lines:
        if in_fence:
            close_m = re.match(rf"^[ ]{{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", line)
            if close_m:
                blocks.append((fence_info, "\n".join(fence_lines)))
                in_fence = False
                fence_char = ""
                fence_len = 0
                fence_info = ""
                fence_lines = []
            else:
                fence_lines.append(line)
            continue

        # Outside code fences: strip/skip HTML comment regions fail-closed
        work = line
        if in_html_comment:
            end_idx = work.find("-->")
            if end_idx < 0:
                continue
            in_html_comment = False
            work = work[end_idx + 3:]
        while "<!--" in work:
            start_idx = work.find("<!--")
            end_idx = work.find("-->", start_idx + 4)
            if end_idx >= 0:
                work = work[:start_idx] + work[end_idx + 3:]
            else:
                work = work[:start_idx]
                in_html_comment = True
                break

        open_m = _OPEN_FENCE_RE.match(work)
        if open_m:
            fence = open_m.group("fence")
            info = open_m.group("info")
            # CommonMark: backtick fence info strings cannot contain backticks
            if fence[0] == "`" and "`" in info:
                continue
            in_fence = True
            fence_char = fence[0]
            fence_len = len(fence)
            fence_info = info.strip()
            fence_lines = []

    return blocks


def extract_pr_evidence_receipt(pr_body: str) -> tuple[dict[str, Any] | None, list[str]]:
    """Extract a single visible fenced JSON PR Evidence Receipt from a GitHub PR description.

    Ignores blocks inside HTML comments or unclosed outer fences.
    Rejects missing, malformed, duplicate-key, non-object, or multiple receipt blocks
    (including mixed tagged + generic JSON receipt smuggling).
    """
    text = str(pr_body or "")
    tagged_blocks: list[str] = []
    generic_json_blocks: list[str] = []

    for info_raw, body_raw in _iter_visible_fenced_blocks(text):
        info = info_raw.strip().lower()
        body = body_raw.strip()
        tokens = info.split()
        if "forge-evidence-receipt" in tokens:
            tagged_blocks.append(body)
        elif tokens and tokens[0] == "json":
            generic_json_blocks.append(body)

    receipts: list[dict[str, Any]] = []
    parse_errors: list[str] = []

    for raw in tagged_blocks:
        try:
            parsed = _strict_json_loads(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            parse_errors.append(f"MALFORMED_RECEIPT_JSON: {exc}")
            continue
        if not isinstance(parsed, dict):
            parse_errors.append("MALFORMED_RECEIPT_JSON: receipt must be a JSON object")
            continue
        receipts.append(parsed)

    for raw in generic_json_blocks:
        looks_like_receipt = '"candidate_sha"' in raw or '"evidence_tier"' in raw
        try:
            parsed = _strict_json_loads(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            if looks_like_receipt:
                parse_errors.append(f"MALFORMED_RECEIPT_JSON: {exc}")
            continue
        if isinstance(parsed, dict) and ("candidate_sha" in parsed or "evidence_tier" in parsed):
            receipts.append(parsed)

    if parse_errors:
        return None, parse_errors
    if not receipts:
        return None, ["MISSING_PR_EVIDENCE_RECEIPT: PR description must include a ```json forge-evidence-receipt block"]
    if len(receipts) > 1:
        return None, [f"MULTIPLE_RECEIPT_BLOCKS: found {len(receipts)} PR evidence receipt blocks"]
    return receipts[0], []


def verify_pr_receipt(
    pr_body: str,
    expected_head_sha: str,
    expected_base_sha: str,
) -> dict[str, Any]:
    """Verify PR-body evidence receipt structure and exact PR head/base SHA binding."""
    errors: list[str] = []
    warnings: list[str] = []

    head = (expected_head_sha or "").strip().lower()
    base = (expected_base_sha or "").strip().lower()
    if not is_valid_git_sha(head):
        errors.append(f"INVALID_EXPECTED_HEAD_SHA: {expected_head_sha!r}")
    if not is_valid_git_sha(base):
        errors.append(f"INVALID_EXPECTED_BASE_SHA: {expected_base_sha!r}")

    receipt, extract_errors = extract_pr_evidence_receipt(pr_body)
    errors.extend(extract_errors)

    if receipt is not None:
        ev = verify_evidence_receipt(receipt)
        errors.extend(ev["errors"])
        warnings.extend(ev["warnings"])
        cand = str(receipt.get("candidate_sha") or "").strip().lower()
        rbase = str(receipt.get("base_sha") or "").strip().lower()
        if is_valid_git_sha(head) and cand != head:
            errors.append(f"CANDIDATE_SHA_MISMATCH: receipt={cand or 'MISSING'} expected_pr_head={head}")
        if is_valid_git_sha(base) and rbase != base:
            errors.append(f"BASE_SHA_MISMATCH: receipt={rbase or 'MISSING'} expected_pr_base={base}")

    return {
        "status": "PASS" if not errors else "FAIL",
        "expected_head_sha": head,
        "expected_base_sha": base,
        "attestation_scope": "STRUCTURAL_AND_SHA_BOUND_SELF_REPORTED",
        "errors": errors,
        "warnings": warnings,
    }


def verify_plugin_package(plugin_dir: Path = PLUGIN_DIR, repo_root: Path = ROOT) -> dict[str, Any]:
    errors: list[str] = []
    manifest_path = plugin_dir / "plugin.json"
    if not manifest_path.is_file():
        return {"status": "FAIL", "errors": [f"Missing {manifest_path}"]}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    unknown = set(manifest.keys()) - ALLOWED_PLUGIN_KEYS
    if unknown:
        errors.append(f"Unknown plugin.json keys: {sorted(unknown)}")
    if manifest.get("name") != "kirion-forge":
        errors.append(f"Unexpected plugin name: {manifest.get('name')!r}")
    if "Kirch-Nairu" in json.dumps(manifest):
        errors.append("Stale Kirch-Nairu reference in plugin.json")

    logo_rel = manifest.get("logo")
    if not logo_rel or not (plugin_dir / logo_rel).is_file():
        errors.append(f"Missing plugin logo: {logo_rel!r}")

    rules_path = plugin_dir / "rules" / "AGENTS.md"
    if not rules_path.is_file():
        errors.append("Missing rules/AGENTS.md")
    else:
        rb = rules_path.read_bytes()
        if len(rb) > 24000:
            errors.append(f"rules/AGENTS.md exceeds 24000 bytes ({len(rb)})")
        if rb.decode("utf-8").lstrip().startswith("---"):
            errors.append("rules/AGENTS.md must not have YAML frontmatter")

    hooks_path = plugin_dir / "hooks.json"
    if not hooks_path.is_file():
        errors.append("Missing hooks.json")
    else:
        hd = json.loads(hooks_path.read_text(encoding="utf-8"))
        gate = hd.get("kirion-forge-safety-gate")
        if not isinstance(gate, dict) or gate.get("enabled") is not True:
            errors.append("hooks.json missing enabled kirion-forge-safety-gate")
        else:
            if "PostToolUse" in gate:
                errors.append("Dead PostToolUse no-op hook must remain removed from hooks.json")
            pre = gate.get("PreToolUse") or []
            if not pre:
                errors.append("hooks.json PreToolUse must be non-empty")
            else:
                matcher = str(pre[0].get("matcher", ""))
                for req_tool in ("run_command", "write_file", "edit_file", "write_to_file", "replace_file_content", "multi_replace_file_content"):
                    if req_tool not in matcher:
                        errors.append(f"hooks.json PreToolUse matcher missing {req_tool}")

    if not (plugin_dir / "hooks" / "forge_guard.py").is_file():
        errors.append("Missing hooks/forge_guard.py")

    if (plugin_dir / "skills").exists():
        errors.append("Duplicate nested plugins/kirion-forge/skills/ must not exist; all 32 skills live flat in .agents/skills/")

    agents = {p.stem for p in (plugin_dir / "agents").glob("*.md")} if (plugin_dir / "agents").is_dir() else set()
    if agents != EXPECTED_PERSONAS:
        errors.append(f"Expected 5 personas {sorted(EXPECTED_PERSONAS)}, found {sorted(agents)}")

    h = hashlib.sha256()
    for f in sorted(p for p in plugin_dir.rglob("*") if p.is_file() and "__pycache__" not in p.parts):
        rel = f.relative_to(plugin_dir).as_posix()
        h.update(rel.encode("utf-8") + b"\x00" + f.read_bytes() + b"\x00")

    return {
        "status": "PASS" if not errors else "FAIL",
        "plugin_name": manifest.get("name"),
        "personas": sorted(agents),
        "package_sha256": h.hexdigest(),
        "errors": errors,
    }


def validate_operational_lifecycle(
    spec: Any,
    schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate an Operational Lifecycle specification for schema, graph soundness,
    locked-surface operational guards, closed-loop re-lock, and blind-phase redaction.
    """
    errors: list[str] = []
    if not isinstance(spec, dict):
        return {"status": "FAIL", "lifecycle_id": None, "errors": ["LIFECYCLE_SPEC_MUST_BE_OBJECT"]}

    if schema is None:
        schema_path = ROOT / "schemas" / "operational-lifecycle.schema.json"
        if not schema_path.is_file():
            return {"status": "FAIL", "lifecycle_id": spec.get("lifecycle_id"), "errors": [f"LIFECYCLE_SCHEMA_MISSING: {schema_path}"]}
        schema = _strict_json_loads(schema_path.read_text(encoding="utf-8"))
    errors.extend(validate_against_schema(spec, schema, "lifecycle"))

    states_raw = spec.get("states") if isinstance(spec.get("states"), list) else []
    transitions_raw = spec.get("transitions") if isinstance(spec.get("transitions"), list) else []
    guards_raw = spec.get("operational_guards") if isinstance(spec.get("operational_guards"), list) else []
    hooks_raw = spec.get("policy_hooks") if isinstance(spec.get("policy_hooks"), list) else []
    initial_state = spec.get("initial_state")

    states_by_id: dict[str, dict[str, Any]] = {}
    for st in states_raw:
        if not isinstance(st, dict):
            continue
        sid = st.get("id")
        if isinstance(sid, str):
            if sid in states_by_id:
                errors.append(f"DUPLICATE_STATE_ID: {sid}")
            else:
                states_by_id[sid] = st

    if not isinstance(initial_state, str) or initial_state not in states_by_id:
        errors.append(f"INITIAL_STATE_NOT_DECLARED: {initial_state!r}")
    else:
        if states_by_id[initial_state].get("operational_surface") != "LOCKED":
            errors.append(f"INITIAL_STATE_MUST_BE_LOCKED: {initial_state} has operational_surface={states_by_id[initial_state].get('operational_surface')!r}")

    # Per-state field visibility, durability/resumption, and blind-phase information barrier checks
    for sid, st in states_by_id.items():
        vis_raw = st.get("visible_fields") if isinstance(st.get("visible_fields"), list) else []
        red_raw = st.get("redacted_fields") if isinstance(st.get("redacted_fields"), list) else []
        visible = {f for f in vis_raw if isinstance(f, str)}
        redacted = {f for f in red_raw if isinstance(f, str)}
        overlap = sorted(visible & redacted)
        if overlap:
            errors.append(f"FIELD_VISIBILITY_CONFLICT in {sid}: fields both visible and redacted: {overlap}")
        if st.get("operational_surface") == "PROGRESSIVE_STEP":
            if st.get("persisted") is not True or st.get("resumable") is not True:
                errors.append(f"PROGRESSIVE_STEP_MUST_BE_PERSISTED_AND_RESUMABLE: {sid}")
        if st.get("blind_phase") is True:
            if not redacted:
                errors.append(f"BLIND_PHASE_WITHOUT_REDACTED_FIELDS: {sid} must redact comparison fields")
            if st.get("operational_surface") == "UNLOCKED":
                errors.append(f"BLIND_PHASE_MUST_LOCK_SURFACE: {sid} cannot keep operational_surface UNLOCKED")

    # Deterministic transitions & adjacency maps
    seen_pairs: set[tuple[str, str]] = set()
    fwd: dict[str, set[str]] = {sid: set() for sid in states_by_id}
    rev: dict[str, set[str]] = {sid: set() for sid in states_by_id}
    for tr in transitions_raw:
        if not isinstance(tr, dict):
            continue
        src = tr.get("from")
        dst = tr.get("to")
        act = tr.get("action")
        if not isinstance(src, str) or src not in states_by_id:
            errors.append(f"TRANSITION_UNKNOWN_SOURCE: {act!r} from {src!r}")
        if not isinstance(dst, str) or dst not in states_by_id:
            errors.append(f"TRANSITION_UNKNOWN_TARGET: {act!r} to {dst!r}")
        if isinstance(src, str) and isinstance(act, str):
            pair = (src, act)
            if pair in seen_pairs:
                errors.append(f"NON_DETERMINISTIC_TRANSITION: duplicate ({src}, {act})")
            seen_pairs.add(pair)
        if isinstance(src, str) and isinstance(dst, str) and src in states_by_id and dst in states_by_id:
            fwd[src].add(dst)
            rev[dst].add(src)

    # Graph reachability from initial_state and closed-loop return path back to initial_state
    if isinstance(initial_state, str) and initial_state in states_by_id:
        reachable: set[str] = {initial_state}
        queue = [initial_state]
        while queue:
            cur = queue.pop(0)
            for nxt in fwd.get(cur, ()):
                if nxt not in reachable:
                    reachable.add(nxt)
                    queue.append(nxt)
        unreachable = sorted(set(states_by_id) - reachable)
        if unreachable:
            errors.append(f"UNREACHABLE_STATES from {initial_state}: {unreachable}")

        can_return: set[str] = {initial_state}
        rqueue = [initial_state]
        while rqueue:
            cur = rqueue.pop(0)
            for prev in rev.get(cur, ()):
                if prev not in can_return:
                    can_return.add(prev)
                    rqueue.append(prev)
        dead_ends = sorted(set(states_by_id) - can_return)
        if dead_ends:
            errors.append(f"DEAD_END_STATES_NO_RELOCK_PATH to {initial_state}: {dead_ends}")

    # Operational guards must only allow UNLOCKED states
    seen_ops: set[str] = set()
    for g in guards_raw:
        if not isinstance(g, dict):
            continue
        op = g.get("operation")
        if isinstance(op, str):
            if op in seen_ops:
                errors.append(f"DUPLICATE_OPERATIONAL_GUARD: {op}")
            seen_ops.add(op)
        allowed_list = g.get("allowed_states") if isinstance(g.get("allowed_states"), list) else []
        for sid in allowed_list:
            if not isinstance(sid, str) or sid not in states_by_id:
                errors.append(f"GUARD_UNKNOWN_STATE: {op!r} references {sid!r}")
            elif states_by_id[sid].get("operational_surface") != "UNLOCKED":
                errors.append(
                    f"GUARD_ALLOWS_LOCKED_STATE: {op} allows {sid} "
                    f"(operational_surface={states_by_id[sid].get('operational_surface')!r})"
                )

    seen_hooks: set[str] = set()
    for hk in hooks_raw:
        if not isinstance(hk, dict):
            continue
        hid = hk.get("id")
        if isinstance(hid, str):
            if hid in seen_hooks:
                errors.append(f"DUPLICATE_POLICY_HOOK: {hid}")
            seen_hooks.add(hid)
        modes = hk.get("allowed_modes")
        default_beh = hk.get("default_behavior")
        if isinstance(modes, list) and modes and isinstance(default_beh, str) and default_beh not in modes:
            errors.append(f"POLICY_HOOK_DEFAULT_NOT_IN_ALLOWED_MODES: {hid} default={default_beh!r} allowed={modes!r}")

    return {
        "status": "PASS" if not errors else "FAIL",
        "lifecycle_id": spec.get("lifecycle_id"),
        "state_count": len(states_by_id),
        "transition_count": len(transitions_raw),
        "guard_count": len(guards_raw),
        "policy_hook_count": len(hooks_raw),
        "errors": errors,
    }


def validate_against_schema(instance: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Minimal pure-stdlib JSON Schema validator supporting common Draft 2020-12 keywords."""
    errors: list[str] = []
    if not isinstance(schema, dict):
        return errors

    expected_type = schema.get("type")
    if expected_type is not None:
        types = expected_type if isinstance(expected_type, list) else [expected_type]
        type_ok = False
        for t in types:
            if t == "null" and instance is None:
                type_ok = True
            elif t == "boolean" and isinstance(instance, bool):
                type_ok = True
            elif t == "integer" and isinstance(instance, int) and not isinstance(instance, bool):
                type_ok = True
            elif t == "number" and isinstance(instance, (int, float)) and not isinstance(instance, bool):
                type_ok = True
            elif t == "string" and isinstance(instance, str):
                type_ok = True
            elif t == "array" and isinstance(instance, list):
                type_ok = True
            elif t == "object" and isinstance(instance, dict):
                type_ok = True
        if not type_ok:
            errors.append(f"{path}: expected type {expected_type}, got {type(instance).__name__}")
            return errors

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in enum {schema['enum']!r}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: length {len(instance)} < minLength {schema['minLength']}")
        if "pattern" in schema:
            pat = schema["pattern"]
            # Avoid Python regex `$` matching before a trailing newline (ECMA-262 / JSON Schema parity)
            strict_pat = re.sub(r"(?<!\\)\$$", r"\\Z", pat)
            if not re.search(strict_pat, instance):
                errors.append(f"{path}: string does not match pattern {pat!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: items {len(instance)} < minItems {schema['minItems']}")
        if isinstance(schema.get("items"), dict):
            for idx, item in enumerate(instance):
                errors.extend(validate_against_schema(item, schema["items"], f"{path}[{idx}]"))

    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required property {req!r}")
        props = schema.get("properties", {})
        addl = schema.get("additionalProperties", True)
        for k, v in instance.items():
            if k in props:
                errors.extend(validate_against_schema(v, props[k], f"{path}.{k}"))
            elif addl is False:
                errors.append(f"{path}: unexpected additional property {k!r}")
            elif isinstance(addl, dict):
                errors.extend(validate_against_schema(v, addl, f"{path}.{k}"))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="KIRION Forge pure-stdlib engineering CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_auth = sub.add_parser("authority", help="Inspect observed Git authority state")
    p_auth.add_argument("--repo", type=Path, default=ROOT)
    p_auth.add_argument("--probe-github", action="store_true")

    p_diff = sub.add_parser("check-diff", help="Enforce ancestry, path leases, symlink/secret/stale-test gates")
    p_diff.add_argument("--repo", type=Path, default=ROOT)
    p_diff.add_argument("--base", required=True)
    p_diff.add_argument("--head", default="HEAD")
    p_diff.add_argument("--allow", nargs="*", default=None)
    p_diff.add_argument("--risk", default="MEDIUM")

    p_ev = sub.add_parser("verify-evidence", help="Validate shared PR Evidence Receipt JSON")
    p_ev.add_argument("receipt", type=Path)

    p_pr = sub.add_parser("verify-pr-receipt", help="Extract & verify PR-body Evidence Receipt bound to exact PR head/base SHAs")
    p_pr.add_argument("--expected-head", required=True, help="Exact 40-char PR head SHA (never synthetic merge SHA)")
    p_pr.add_argument("--expected-base", required=True, help="Exact 40-char PR base SHA")
    p_pr.add_argument("--pr-body-file", type=Path, default=None, help="Path to file containing PR description Markdown")
    p_pr.add_argument("--pr-body-env", default=None, help="Environment variable name holding PR description Markdown")

    p_pack = sub.add_parser("pack-digest", help="Compute deterministic SHA-256 over loaded skills & frontend domains")
    p_pack.add_argument("--skills", required=True, help="Comma-separated skill slugs")
    p_pack.add_argument("--domains", default="", help="Optional comma-separated standards/frontend domains")
    p_pack.add_argument("--repo", type=Path, default=ROOT)

    p_plug = sub.add_parser("verify-plugin", help="Verify lean Antigravity plugin packaging")
    p_plug.add_argument("--plugin-dir", type=Path, default=PLUGIN_DIR)

    p_sch = sub.add_parser("validate-schema", help="Validate JSON instance against JSON Schema (pure stdlib)")
    p_sch.add_argument("schema", type=Path)
    p_sch.add_argument("instance", type=Path)

    p_lc = sub.add_parser("validate-lifecycle", help="Validate an Operational Lifecycle JSON spec (schema, reachability, re-lock, blind barriers)")
    p_lc.add_argument("spec", type=Path)
    p_lc.add_argument("--schema", type=Path, default=ROOT / "schemas" / "operational-lifecycle.schema.json")

    p_red = sub.add_parser("redact", help="Redact secrets using security/secret-patterns.json")
    p_red.add_argument("file", type=Path, nargs="?")

    args = parser.parse_args(argv)
    if args.cmd == "authority":
        print(json.dumps(verify_git_authority(args.repo, probe_github=args.probe_github), indent=2))
        return 0
    if args.cmd == "check-diff":
        res = check_diff(args.repo, args.base, args.head, allow=args.allow, risk=args.risk)
        print(json.dumps(res, indent=2))
        return 0 if res["status"] == "PASS" else 1
    if args.cmd == "verify-evidence":
        try:
            parsed = _strict_json_loads(args.receipt.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, ValueError) as exc:
            print(json.dumps({"status": "FAIL", "errors": [f"MALFORMED_RECEIPT_JSON: {exc}"], "warnings": []}, indent=2))
            return 1
        res = verify_evidence_receipt(parsed)
        print(json.dumps(res, indent=2))
        return 0 if res["status"] == "PASS" else 1
    if args.cmd == "verify-pr-receipt":
        if args.pr_body_file is not None:
            pr_body = args.pr_body_file.read_text(encoding="utf-8", errors="replace")
        elif args.pr_body_env:
            pr_body = os.environ.get(args.pr_body_env, "")
        else:
            pr_body = sys.stdin.read()
        res = verify_pr_receipt(pr_body, args.expected_head, args.expected_base)
        print(json.dumps(res, indent=2))
        return 0 if res["status"] == "PASS" else 1
    if args.cmd == "pack-digest":
        skills = [s.strip() for s in args.skills.split(",") if s.strip()]
        domains = [d.strip() for d in args.domains.split(",") if d.strip()]
        print(json.dumps(compute_pack_digest(skills, domains or None, args.repo), indent=2))
        return 0
    if args.cmd == "verify-plugin":
        res = verify_plugin_package(args.plugin_dir)
        print(json.dumps(res, indent=2))
        return 0 if res["status"] == "PASS" else 1
    if args.cmd == "validate-schema":
        errs = validate_against_schema(
            json.loads(args.instance.read_text(encoding="utf-8")),
            json.loads(args.schema.read_text(encoding="utf-8")),
        )
        print(json.dumps({"status": "PASS" if not errs else "FAIL", "errors": errs}, indent=2))
        return 0 if not errs else 1
    if args.cmd == "validate-lifecycle":
        try:
            spec_obj = _strict_json_loads(args.spec.read_text(encoding="utf-8"))
            schema_obj = _strict_json_loads(args.schema.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(json.dumps({"status": "FAIL", "errors": [f"MALFORMED_LIFECYCLE_JSON: {exc}"]}, indent=2))
            return 1
        res = validate_operational_lifecycle(spec_obj, schema=schema_obj)
        print(json.dumps(res, indent=2))
        return 0 if res["status"] == "PASS" else 1
    if args.cmd == "redact":
        raw = args.file.read_text(encoding="utf-8", errors="replace") if args.file else sys.stdin.read()
        redacted, found = redact_secrets(raw)
        sys.stdout.write(redacted)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

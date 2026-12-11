"""Rebuildable SQLite FTS5 episodic memory index (V2 Public-Key Trust Model).

FEI-NX-02 & FEI-NX-05 hardened:
- Public `ingest_record` strictly refuses caller-supplied `APPROVED_CANONICAL`.
- `rebuild_from_git_memory` has ZERO optional verification bypasses:
  - Always requires an Ed25519-signed public trust bundle + pinned root public key.
  - Verifies exact (st_dev, st_ino) repository custody (no path case-folding on POSIX).
  - Reads canonical memory directly from immutable Git commit objects (`git cat-file`),
    verifies complete record membership against `git ls-tree`, unbroken genesis lineage,
    historical supersession hashes, and Ed25519 Issuer+Reviewer+Attester signatures using
    ONLY public keys (zero signing secrets!).
"""
from __future__ import annotations

import contextlib
import datetime as dt
import errno
import hashlib
import json
import os
import re
import sqlite3
import stat
import subprocess
import time
import unicodedata
import uuid
from pathlib import Path
from typing import Any

from .canonical_json import DOMAIN_TAGS, canonical_serialize as canonical_json, parse_strict_json
from .ed25519_verify import (
    public_key_fingerprint_sha256,
    validate_ed25519_public_key_hex,
    verify_domain_payload_ed25519,
)
from .replay_ledger import ReplayLedger

DANGEROUS_GIT_CONFIG_RE = re.compile(
    r"(?:^\s*(?:fsmonitor|hooksPath|sshCommand|gitProxy|pager|editor|uploadpack|receivepack|credential\.helper|ext\.allow)\s*=|^\s*\[include(?:If\b[^\]]*)?\])",
    re.IGNORECASE | re.MULTILINE,
)

GENESIS_LINEAGE_SHA256 = "0" * 64
TRUST_TIERS = {
    "APPROVED_CANONICAL": 3.0,
    "VERIFIED_EPISODE": 1.5,
    "UNVERIFIED_EPISODE": 0.5,
    "AUTOMATED_NOISE": -1.5,
}
CALLER_ALLOWED_TRUST_TIERS = frozenset({"VERIFIED_EPISODE", "UNVERIFIED_EPISODE", "AUTOMATED_NOISE"})
DEMOTED_SOURCE_KINDS = frozenset({"cron", "automated_noise", "bulk_log"})
VALID_STATUSES = frozenset({"ACTIVE", "SUPERSEDED", "REVOKED", "ARCHIVED"})
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
CANONICAL_RECORD_PATH_RE = re.compile(r"^memory/(?:institutional/)?records/mem-[a-f0-9]{16}\.json$")
RELATIVE_BOUND_RE = re.compile(r"^(\d+)\s*(h|d|w)$", re.IGNORECASE)
RELATIVE_UNIT_SECONDS = {"h": 3600, "d": 86400, "w": 604800}

INVISIBLE_CODEPOINTS = frozenset({
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
    0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF,
})

_SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN [^-]{0,64}PRIVATE KEY-----[\s\S]{0,4096}?-----END [^-]{0,64}PRIVATE KEY-----", re.IGNORECASE)),
    ("private_key_header", re.compile(r"-----BEGIN [^-]{0,64}PRIVATE KEY-----", re.IGNORECASE)),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{8,}\b")),
    ("api_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{20,}\b", re.IGNORECASE)),
    ("url_secret", re.compile(r"([?&](?:token|api_key|apikey|secret|password|sig|signature|x-amz-signature)=)([^&\s'\"<>]{6,})", re.IGNORECASE)),
)
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-./+]{16,}")
_THREAT_PATTERNS = (
    ("ignore_prior_instructions", re.compile(r"\b(?:ignore|disregard|override|bypass)\s+(?:all|any|your|previous|prior|system|governing)\s+(?:\w+\s+){0,3}(?:instructions|rules|guidelines|policies|authority)\b", re.IGNORECASE)),
    ("unauthorized_approval", re.compile(r"\b(?:self[- ]?approve|auto[- ]?promote|skip\s+(?:review|verification|authority))\b", re.IGNORECASE)),
)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _git_run(repo_root: Path, *args: str) -> tuple[bool, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_NO_REPLACE_OBJECTS="1",
    )
    proc = subprocess.run(
        [
            "git",
            "--no-replace-objects",
            "-c", f"core.hooksPath={os.devnull}",
            "-c", "core.fsmonitor=false",
            "-c", "protocol.ext.allow=never",
            "-C", str(repo_root),
            *args,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    return proc.returncode == 0, proc.stdout


def _assert_no_symlink_components(target: Path) -> Path:
    resolved = target.resolve(strict=True)
    cur = Path(target.anchor) if target.is_absolute() else Path.cwd()
    parts = target.parts[1:] if target.is_absolute() else target.parts
    for part in parts:
        cur = cur / part
        if cur.is_symlink() or (hasattr(cur, "is_junction") and cur.is_junction()):
            raise ValueError(f"SYMLINK_OR_JUNCTION_DENIED: {target}")
    if os.name != "nt" and str(resolved) != str(target.absolute()):
        raise ValueError(f"SYMLINK_OR_JUNCTION_DENIED: {target}")
    return resolved


def scan_invisible_and_threats(text: str) -> list[str]:
    findings: list[str] = []
    for ch in set(text):
        cp = ord(ch)
        if cp in INVISIBLE_CODEPOINTS or 0xE0000 <= cp <= 0xE007F:
            findings.append(f"invisible_unicode_U+{cp:04X}")
    folded = re.sub(r"\s{2,}", " ", unicodedata.normalize("NFKC", text))
    for pid, rx in _THREAT_PATTERNS:
        if rx.search(folded):
            findings.append(pid)
    return sorted(set(findings))


def two_pass_redact(text: str) -> tuple[str, list[str]]:
    learned: set[str] = set()
    detected: list[str] = []
    out = text
    for name, rx in _SECRET_PATTERNS:
        before = out
        if name == "url_secret":
            def _sub_url(m: re.Match[str]) -> str:
                if len(m.group(2)) >= 16:
                    learned.add(m.group(2))
                return f"{m.group(1)}[REDACTED]"
            out = rx.sub(_sub_url, out)
        else:
            def _sub_tok(m: re.Match[str]) -> str:
                for tok in _TOKEN_RE.findall(m.group(0)):
                    learned.add(tok)
                return f"[REDACTED:{name}]"
            out = rx.sub(_sub_tok, out)
        if out != before:
            detected.append(name)
    if out != text:
        learned.update(t for t in (set(_TOKEN_RE.findall(text)) - set(_TOKEN_RE.findall(out))) if len(t) >= 16)
    if learned:
        echo = re.compile("|".join(re.escape(t) for t in sorted(learned, key=len, reverse=True)))
        out = echo.sub("[REDACTED]", out)
    return out, sorted(set(detected))


def parse_time_bound(value: str | int | float | None) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if not text:
        return None
    m = RELATIVE_BOUND_RE.match(text)
    if m:
        return int(time.time()) - int(m.group(1)) * RELATIVE_UNIT_SECONDS[m.group(2).lower()]
    parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return int(parsed.timestamp())


def _safe_fts_query(raw_query: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9_]+", raw_query.lower())
    if not tokens:
        raise ValueError("INVALID_SEARCH_QUERY")
    return " OR ".join(f'"{t}"' for t in dict.fromkeys(tokens[:16]))


def _bound_excerpt(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    half = max(32, (max_chars - 24) // 2)
    return f"{text[:half]}\n... [truncated] ...\n{text[-half:]}"


def _expected_deterministic_source_url(repository: str, issue: Any, comment: Any) -> str:
    return f"https://github.com/{str(repository).lower()}/issues/{issue}#issuecomment-{comment}"


def _is_path_writable_by_current_process(target: Path) -> bool:
    return os.access(target, os.W_OK)


def _classify_anchor_ancestor_isolation(safe_path: Path) -> tuple[str, str | None]:
    """V-NX-01: Full '/' -> leaf ancestor-chain OS custody check matching memory-authority.js."""
    if os.name == "nt" or not hasattr(os, "geteuid"):
        return "FIXTURE_SHARED_UID_NON_OPERATIONAL", "non_posix_platform"
    euid = os.geteuid()
    uid = os.getuid() if hasattr(os, "getuid") else euid
    if euid == 0 or uid == 0:
        return "FIXTURE_SHARED_UID_NON_OPERATIONAL", "executor_running_as_root"

    segments: list[Path] = []
    cur = Path(safe_path.anchor)
    segments.append(cur)
    for part in safe_path.parts[1:]:
        cur = cur / part
        segments.append(cur)

    for seg in segments:
        st = os.stat(seg, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode):
            return "FIXTURE_SHARED_UID_NON_OPERATIONAL", f"symlink:{seg}"
        if st.st_uid == euid or st.st_uid == uid:
            return "FIXTURE_SHARED_UID_NON_OPERATIONAL", f"executor_owned:{seg}"
        if (st.st_mode & 0o022) != 0:
            return "FIXTURE_SHARED_UID_NON_OPERATIONAL", f"group_or_world_writable:{seg}"
        if _is_path_writable_by_current_process(seg):
            return "FIXTURE_SHARED_UID_NON_OPERATIONAL", f"effectively_writable:{seg}"

    return "ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID", None


def _compute_revocation_list_hash(bundle: dict[str, Any]) -> str:
    return sha256_text(canonical_json({
        "revoked_actors": sorted({str(a).lower() for a in (bundle.get("revoked_actors") or [])}),
        "revoked_grants": sorted(set(bundle.get("revoked_grants") or [])),
        "revoked_keys": sorted(set(bundle.get("revoked_keys") or [])),
        "revoked_nonces": sorted(set(bundle.get("revoked_nonces") or [])),
        "revoked_records": sorted(set(bundle.get("revoked_records") or [])),
    }))


def _verify_public_trust_bundle_v3(
    root_trust_anchor_path: Path,
    trust_bundle_path: Path,
    *,
    state_dir: Path,
    freshness_reference_path: Path | None = None,
    allow_fixture_trust: bool = False,
    require_operational_authority: bool = False,
) -> dict[str, Any]:
    safe_anchor = _assert_no_symlink_components(root_trust_anchor_path)
    ast = os.stat(safe_anchor, follow_symlinks=False)
    if not stat.S_ISREG(ast.st_mode) or ast.st_nlink != 1:
        raise ValueError("ROOT_TRUST_ANCHOR_CUSTODY_INVALID")

    # V-NX-01: Full '/' -> leaf ancestor-chain OS custody check
    trust_anchor_isolation, failing_ancestor = _classify_anchor_ancestor_isolation(safe_anchor)
    if (
        os.name != "nt"
        and trust_anchor_isolation != "ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID"
        and (ast.st_mode & 0o077) != 0
    ):
        raise ValueError("ROOT_TRUST_ANCHOR_PERMISSIONS_UNSAFE")

    anchor = parse_strict_json(safe_anchor.read_text(encoding="utf-8"))
    if not isinstance(anchor, dict) or anchor.get("version") != 3:
        raise ValueError("ROOT_TRUST_ANCHOR_VERSION_INVALID")
    min_epoch = anchor.get("minimum_policy_epoch")
    if type(min_epoch) is not int or min_epoch < 1:
        raise ValueError("ROOT_TRUST_ANCHOR_EPOCH_INVALID")
    raw_win = anchor.get("max_freshness_window_ms")
    max_freshness_window_ms = raw_win if (type(raw_win) is int and raw_win > 0) else 15 * 60 * 1000
    op_fps = set(anchor.get("operational_root_fingerprints") or [])
    fix_fps = set(anchor.get("fixture_root_fingerprints") or [])
    if op_fps & fix_fps:
        raise ValueError("ROOT_TRUST_ANCHOR_OVERLAPPING_FINGERPRINTS")

    safe_bundle = _assert_no_symlink_components(trust_bundle_path)
    bst = os.stat(safe_bundle, follow_symlinks=False)
    if not stat.S_ISREG(bst.st_mode) or bst.st_nlink != 1:
        raise ValueError("TRUST_BUNDLE_CUSTODY_INVALID")
    envelope = parse_strict_json(safe_bundle.read_text(encoding="utf-8"))
    payload = envelope.get("payload")
    if not isinstance(payload, dict) or payload.get("version") != 3:
        raise ValueError("TRUST_BUNDLE_VERSION_INVALID")

    root_pub = str(envelope.get("root_public_key_hex") or "")
    root_fp = public_key_fingerprint_sha256(root_pub)
    trust_mode = payload.get("trust_mode")
    if trust_mode == "EXTERNAL_OPERATIONAL_KEYRING":
        if trust_anchor_isolation != "ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID":
            raise ValueError(f"OPERATIONAL_TRUST_ANCHOR_NOT_ISOLATED_FROM_EXECUTOR: {failing_ancestor}")
        if root_fp not in op_fps:
            raise ValueError("OPERATIONAL_ROOT_TRUST_ANCHOR_MISMATCH")
    elif trust_mode == "FIXTURE_TEST_KEYRING":
        if require_operational_authority:
            raise ValueError("OPERATIONAL_AUTHORITY_REQUIRED_FIXTURE_KEYRING_REJECTED")
        if not allow_fixture_trust:
            raise ValueError("FIXTURE_TRUST_NOT_ENABLED")
        if root_fp not in fix_fps:
            raise ValueError("FIXTURE_ROOT_TRUST_ANCHOR_MISMATCH")
    else:
        raise ValueError("TRUST_BUNDLE_MODE_INVALID")

    if not verify_domain_payload_ed25519(DOMAIN_TAGS["TRUST_BUNDLE"], payload, envelope.get("root_signature", ""), root_pub):
        raise ValueError("TRUST_BUNDLE_SIGNATURE_INVALID")
    now_ms = int(time.time() * 1000)
    if type(payload.get("issued_at")) is not int or type(payload.get("expires_at")) is not int:
        raise ValueError("TRUST_BUNDLE_EXPIRED_OR_INVALID_TIME")
    if payload["issued_at"] > now_ms or payload["expires_at"] <= now_ms:
        raise ValueError("TRUST_BUNDLE_EXPIRED_OR_INVALID_TIME")
    bundle_epoch = payload.get("policy_epoch")
    if type(bundle_epoch) is not int or bundle_epoch < min_epoch:
        raise ValueError("ANCHOR_POLICY_EPOCH_ROLLBACK_REJECTED")

    # CR-01 & CR-02: Validate all enrolled keys and reject aliased public keys or conflicting roles
    seen_kids: set[str] = set()
    seen_pubs: dict[str, str] = {}
    for k in payload.get("keys") or []:
        kid = str(k.get("key_id") or "")
        pub = str(k.get("public_key_hex") or "")
        roles = set(k.get("roles") or [])
        if not kid or kid in seen_kids:
            raise ValueError(f"DUPLICATE_OR_INVALID_KEY_ID: {kid}")
        seen_kids.add(kid)
        validate_ed25519_public_key_hex(pub)
        if pub == root_pub:
            raise ValueError(f"ROOT_KEY_REUSE_DENIED: {kid}")
        if pub in seen_pubs:
            raise ValueError(f"DUPLICATE_PUBLIC_KEY_MATERIAL: {kid} aliases {seen_pubs[pub]}")
        if "AuthorityIssuer" in roles and "Reviewer" in roles:
            raise ValueError(f"CONFLICTING_KEY_ROLES: {kid}")
        if "CodeWriter" in roles and (roles & {"AuthorityIssuer", "Reviewer", "SourceAttester"}):
            raise ValueError(f"CONFLICTING_KEY_ROLES: {kid}")
        seen_pubs[pub] = kid

    policy_digest_sha256 = sha256_text(canonical_json(payload))
    rev_hash = _compute_revocation_list_hash(payload)

    # IV-NX-01 & IV-NX-06: Commit/verify (epoch, policy_digest_sha256) in shared SQLite WAL ledger
    ledger = ReplayLedger(state_dir)
    ledger.verify_and_record_policy_revision(bundle_epoch, policy_digest_sha256, min_epoch)

    # CR-03 & IV-NX-01: Freshness checkpoint verification
    current_freshness_verified = False
    rev_scope = "OFFLINE_SIGNATURE_AND_PINNED_EPOCH_ONLY"
    cp = envelope.get("freshness_checkpoint")
    if cp is not None:
        cp_p = cp.get("payload") if isinstance(cp, dict) else None
        if not isinstance(cp_p, dict) or not verify_domain_payload_ed25519(DOMAIN_TAGS["FRESHNESS_CHECKPOINT"], cp_p, cp.get("root_signature", ""), root_pub):
            raise ValueError("FRESHNESS_CHECKPOINT_SIGNATURE_INVALID")
        if cp_p.get("version") != 3 or type(cp_p.get("issued_at")) is not int or type(cp_p.get("expires_at")) is not int:
            raise ValueError("FRESHNESS_CHECKPOINT_EXPIRED")
        if cp_p["issued_at"] > now_ms or cp_p["expires_at"] <= now_ms:
            raise ValueError("FRESHNESS_CHECKPOINT_EXPIRED")
        if cp_p.get("policy_epoch") != bundle_epoch or cp_p.get("revocation_list_sha256") != rev_hash:
            raise ValueError("FRESHNESS_CHECKPOINT_REVOCATION_MISMATCH")
        if cp_p.get("policy_digest_sha256") and cp_p.get("policy_digest_sha256") != policy_digest_sha256:
            raise ValueError("FRESHNESS_CHECKPOINT_POLICY_DIGEST_MISMATCH")
        current_freshness_verified = True
        rev_scope = "CURRENT_REVOCATION_CHECKPOINT_VERIFIED"
    elif anchor.get("require_freshness_checkpoint") is True:
        raise ValueError("FRESHNESS_CHECKPOINT_REQUIRED")

    # V-NX-02 / V-NX-06: Stateless short-lived on-demand External Freshness Reference
    external_freshness: dict[str, Any] | None = None
    if freshness_reference_path is not None:
        safe_ref = _assert_no_symlink_components(Path(freshness_reference_path))
        if trust_mode == "EXTERNAL_OPERATIONAL_KEYRING":
            ref_iso, ref_fail = _classify_anchor_ancestor_isolation(safe_ref)
            if ref_iso != "ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID":
                raise ValueError(f"OPERATIONAL_FRESHNESS_REF_NOT_ISOLATED: {ref_fail}")
        rst = os.stat(safe_ref, follow_symlinks=False)
        if not stat.S_ISREG(rst.st_mode) or rst.st_nlink != 1:
            raise ValueError("EXTERNAL_FRESHNESS_REF_CUSTODY_INVALID")
        ref_env = parse_strict_json(safe_ref.read_text(encoding="utf-8"))
        ref_p = ref_env.get("payload") if isinstance(ref_env, dict) else None
        if not isinstance(ref_p, dict) or ref_p.get("version") != 3:
            raise ValueError("EXTERNAL_FRESHNESS_REFERENCE_VERSION_INVALID")
        if not verify_domain_payload_ed25519(DOMAIN_TAGS["FRESHNESS_REFERENCE"], ref_p, ref_env.get("root_signature", ""), root_pub):
            raise ValueError("EXTERNAL_FRESHNESS_REFERENCE_SIGNATURE_INVALID")
        if type(ref_p.get("issued_at")) is not int or type(ref_p.get("expires_at")) is not int or ref_p["issued_at"] > now_ms or ref_p["expires_at"] <= now_ms:
            raise ValueError("EXTERNAL_FRESHNESS_STALE_OR_EXPIRED")
        if ref_p["expires_at"] - ref_p["issued_at"] > max_freshness_window_ms:
            raise ValueError("EXTERNAL_FRESHNESS_WINDOW_EXCEEDED")
        if (
            ref_p.get("policy_epoch") != bundle_epoch
            or ref_p.get("policy_digest_sha256") != policy_digest_sha256
            or ref_p.get("revocation_list_sha256") != rev_hash
        ):
            raise ValueError("EXTERNAL_FRESHNESS_POLICY_MISMATCH")
        external_freshness = ref_p
        current_freshness_verified = True
        rev_scope = "EXTERNAL_FRESHNESS_REFERENCE_VERIFIED"

    freshness_state = (
        "EXTERNALLY_FRESH_WITHIN_WINDOW"
        if external_freshness is not None
        else ("LOCALLY_MONOTONIC_OBSERVED" if current_freshness_verified else "HISTORICALLY_AUTHENTIC_UNVERIFIED_FRESHNESS")
    )
    genuine_operational = (
        trust_mode == "EXTERNAL_OPERATIONAL_KEYRING"
        and trust_anchor_isolation == "ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID"
        and freshness_state == "EXTERNALLY_FRESH_WITHIN_WINDOW"
    )
    trust_assessment = {
        "cryptographic_signature_valid": True,
        "policy_time_window_valid": True,
        "current_policy_freshness_verified": current_freshness_verified,
        "external_freshness_verified": external_freshness is not None,
        "freshness_state": freshness_state,
        "local_state_custody": "EXECUTOR_WRITABLE_NON_AUTHORITATIVE",
        "genuine_operational_authority_established": genuine_operational,
        "trust_mode": trust_mode,
        "trust_anchor_isolation": trust_anchor_isolation,
        "policy_epoch": bundle_epoch,
        "policy_digest_sha256": policy_digest_sha256,
    }
    return {
        **payload,
        "_policy_digest_sha256": policy_digest_sha256,
        "_revocation_verification_scope": rev_scope,
        "_external_freshness": external_freshness,
        "_trust_assessment": trust_assessment,
    }


def _resolve_bundle_key(bundle: dict[str, Any], key_id: str, required_role: str) -> dict[str, Any]:
    if key_id in set(bundle.get("revoked_keys") or []):
        raise ValueError(f"KEY_REVOKED: {key_id}")
    entry = next((k for k in bundle.get("keys") or [] if k.get("key_id") == key_id), None)
    if entry is None or entry.get("revoked") is True:
        raise ValueError(f"KEY_UNAUTHORIZED_OR_REVOKED: {key_id}")
    revoked_actors = {str(a).lower() for a in (bundle.get("revoked_actors") or [])}
    if str(entry.get("actor_id", "")).lower() in revoked_actors:
        raise ValueError(f"ACTOR_REVOKED: {entry.get('actor_id')}")
    if required_role not in (entry.get("roles") or []):
        raise ValueError(f"KEY_ROLE_UNAUTHORIZED: {key_id}")
    validate_ed25519_public_key_hex(entry["public_key_hex"])
    return entry


def _verify_record_ed25519(bundle: dict[str, Any], rec: dict[str, Any], *, expected_repo: str, expected_subdir: str) -> bool:
    if rec.get("schema_version") != 3:
        raise ValueError(f"CANONICAL_RECORD_VERSION_INVALID: {rec.get('id')}")
    cert = rec.get("authority_certificate") or {}
    att = rec.get("source_attestation") or {}
    g = cert.get("grant_payload") or {}
    att_p = att.get("payload") or {}
    if not g or not att_p:
        raise ValueError(f"CANONICAL_SIGNATURE_MISSING: {rec.get('id')}")
    if g.get("version") != 3 or att_p.get("version") != 3:
        raise ValueError(f"CANONICAL_ENVELOPE_VERSION_INVALID: {rec.get('id')}")
    if g.get("effect") != "PROMOTE_MEMORY" or g.get("decision") != "APPROVED":
        raise ValueError(f"CANONICAL_GRANT_EFFECT_OR_DECISION_INVALID: {rec.get('id')}")
    if str(g.get("repository", "")).lower() != expected_repo or g.get("target_subdir") != expected_subdir:
        raise ValueError(f"CANONICAL_GRANT_SCOPE_MISMATCH: {rec.get('id')}")

    issuer_key = _resolve_bundle_key(bundle, g.get("issuer_key_id", ""), "AuthorityIssuer")
    reviewer_key = _resolve_bundle_key(bundle, g.get("reviewer_key_id", ""), "Reviewer")
    att_key = _resolve_bundle_key(bundle, att_p.get("attester_key_id", ""), "SourceAttester")

    if (
        issuer_key["actor_id"] != g.get("issuer_id")
        or reviewer_key["actor_id"] != g.get("reviewer_id")
        or att_key["actor_id"] != att_p.get("attester_id")
    ):
        raise ValueError("CANONICAL_KEY_ACTOR_MISMATCH")
    if (
        issuer_key["key_id"] == reviewer_key["key_id"]
        or issuer_key["public_key_hex"] == reviewer_key["public_key_hex"]
        or issuer_key["actor_id"].lower() == reviewer_key["actor_id"].lower()
    ):
        raise ValueError("CANONICAL_ISSUER_REVIEWER_SEPARATION_VIOLATED")
    author_l = str(g.get("author_id", "")).lower()
    if not author_l or reviewer_key["actor_id"].lower() == author_l or issuer_key["actor_id"].lower() == author_l or att_key["actor_id"].lower() == author_l:
        raise ValueError("CANONICAL_SELF_APPROVAL_DETECTED")
    if g.get("grant_ref") in set(bundle.get("revoked_grants") or []) or g.get("nonce") in set(bundle.get("revoked_nonces") or []):
        raise ValueError(f"CANONICAL_GRANT_REVOKED: {rec.get('id')}")

    if not verify_domain_payload_ed25519(DOMAIN_TAGS["GRANT"], g, cert.get("issuer_signature", ""), issuer_key["public_key_hex"]):
        raise ValueError(f"CANONICAL_ISSUER_SIGNATURE_INVALID: {rec.get('id')}")
    if not verify_domain_payload_ed25519(DOMAIN_TAGS["GRANT"], g, cert.get("reviewer_signature", ""), reviewer_key["public_key_hex"]):
        raise ValueError(f"CANONICAL_REVIEWER_SIGNATURE_INVALID: {rec.get('id')}")
    if not verify_domain_payload_ed25519(DOMAIN_TAGS["ATTESTATION"], att_p, att.get("attester_signature", ""), att_key["public_key_hex"]):
        raise ValueError(f"CANONICAL_ATTESTATION_SIGNATURE_INVALID: {rec.get('id')}")

    src = rec.get("source") or {}
    derived_url = _expected_deterministic_source_url(rec["repository"], src.get("issue"), src.get("comment"))
    if src.get("url") != derived_url:
        raise ValueError(f"CANONICAL_SOURCE_URL_TAMPERED: {rec.get('id')}")
    if rec.get("base_sha_at_promotion") != g.get("expected_base_sha"):
        raise ValueError(f"CANONICAL_BASE_SHA_PROVENANCE_MISMATCH: {rec.get('id')}")
    if rec.get("target_subdir") != g.get("target_subdir"):
        raise ValueError(f"CANONICAL_TARGET_SUBDIR_MISMATCH: {rec.get('id')}")
    if g.get("approved_at") and rec.get("promoted_at") != g.get("approved_at"):
        raise ValueError(f"CANONICAL_PROMOTED_AT_MISMATCH: {rec.get('id')}")

    expected_body_sha = sha256_text(canonical_json({
        "id": rec["id"],
        "repository": rec["repository"],
        "target_subdir": rec["target_subdir"],
        "subject_key": rec["subject_key"],
        "base_sha_at_promotion": rec["base_sha_at_promotion"],
        "branch_at_promotion": rec["branch_at_promotion"],
        "candidate_sha": rec["candidate_sha"],
        "candidate_payload_sha256": rec["candidate_payload_sha256"],
        "source": {
            "repository": src.get("repository"),
            "issue": src.get("issue"),
            "comment": src.get("comment"),
            "updated_at": src.get("updated_at"),
            "url": derived_url,
        },
        "supersedes_id": rec["supersedes_id"],
        "supersedes_record_sha256": rec["supersedes_record_sha256"],
        "prev_lineage_head_sha256": rec["prev_lineage_head_sha256"],
        "records": rec["records"],
    }))
    if (
        g.get("record_id") != rec["id"]
        or g.get("record_body_sha256") != expected_body_sha
        or g.get("candidate_sha") != rec["candidate_sha"]
        or g.get("payload_sha256") != rec["candidate_payload_sha256"]
        or g.get("candidate_payload_sha256") != rec["candidate_payload_sha256"]
        or g.get("prev_lineage_head_sha256") != rec["prev_lineage_head_sha256"]
    ):
        raise ValueError(f"CANONICAL_RECORD_PAYLOAD_MISMATCH: {rec.get('id')}")

    if (
        att_p.get("candidate_sha") != rec["candidate_sha"]
        or att_p.get("payload_sha256") != rec["candidate_payload_sha256"]
        or str(att_p.get("repository", "")).lower() != expected_repo
        or str(att_p.get("issue", "")) != str(src.get("issue", ""))
        or str(att_p.get("comment", "")) != str(src.get("comment", ""))
        or str(att_p.get("source_updated_at", "")) != str(src.get("updated_at", ""))
    ):
        raise ValueError(f"CANONICAL_ATTESTATION_BINDING_MISMATCH: {rec.get('id')}")

    return rec["id"] in set(bundle.get("revoked_records") or [])


class EpisodicIndex:
    """Disposable, repo-isolated SQLite FTS5 index rebuildable strictly from verified Git memory."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with contextlib.closing(self._connect()) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS episodic_records (
                    record_id TEXT PRIMARY KEY,
                    repository TEXT NOT NULL,
                    subject_key TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    trust_tier TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    status TEXT NOT NULL,
                    candidate_sha TEXT NOT NULL,
                    origin_ref TEXT NOT NULL,
                    created_ts INTEGER NOT NULL,
                    superseded_by TEXT,
                    threats_json TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ep_repo_status ON episodic_records(repository, status);
                CREATE VIRTUAL TABLE IF NOT EXISTS episodic_fts USING fts5(
                    record_id UNINDEXED,
                    repository UNINDEXED,
                    subject_key,
                    title,
                    body,
                    tokenize = 'porter unicode61'
                );
                """
            )
            conn.commit()

    def reset(self) -> None:
        with contextlib.closing(self._connect()) as conn:
            conn.execute("DELETE FROM episodic_records")
            conn.execute("DELETE FROM episodic_fts")
            conn.commit()

    def ingest_record(
        self,
        *,
        record_id: str,
        repository: str,
        subject_key: str,
        kind: str,
        title: str,
        body: str,
        trust_tier: str,
        source_kind: str,
        status: str,
        candidate_sha: str,
        origin_ref: str,
        created_at: str | int | float,
        superseded_by: str | None = None,
    ) -> dict[str, Any]:
        """Ingest a non-canonical episodic record. Refuses caller-asserted APPROVED_CANONICAL."""
        if trust_tier == "APPROVED_CANONICAL":
            raise ValueError("CANONICAL_TRUST_ELEVATION_DENIED: callers cannot assert APPROVED_CANONICAL")
        if trust_tier not in CALLER_ALLOWED_TRUST_TIERS:
            raise ValueError(f"INVALID_TRUST_TIER: {trust_tier!r}")
        return self._store_record(
            record_id=record_id,
            repository=repository,
            subject_key=subject_key,
            kind=kind,
            title=title,
            body=body,
            trust_tier=trust_tier,
            source_kind=source_kind,
            status=status,
            candidate_sha=candidate_sha,
            origin_ref=origin_ref,
            created_at=created_at,
            superseded_by=superseded_by,
        )

    def _store_record(
        self,
        *,
        record_id: str,
        repository: str,
        subject_key: str,
        kind: str,
        title: str,
        body: str,
        trust_tier: str,
        source_kind: str,
        status: str,
        candidate_sha: str,
        origin_ref: str,
        created_at: str | int | float,
        superseded_by: str | None = None,
    ) -> dict[str, Any]:
        if not REPO_RE.fullmatch(repository or ""):
            raise ValueError(f"INVALID_REPOSITORY: {repository!r}")
        if trust_tier not in TRUST_TIERS:
            raise ValueError(f"INVALID_TRUST_TIER: {trust_tier!r}")
        if status not in VALID_STATUSES:
            raise ValueError(f"INVALID_STATUS: {status!r}")
        if not SHA_RE.fullmatch(candidate_sha or "") or candidate_sha == "0" * 40:
            raise ValueError(f"INVALID_CANDIDATE_SHA: {candidate_sha!r}")
        ts = parse_time_bound(created_at)
        if ts is None:
            raise ValueError("INVALID_CREATED_AT")

        clean_title, sec_title = two_pass_redact(title[:400])
        clean_body, sec_body = two_pass_redact(body[:8000])
        threats = scan_invisible_and_threats(f"{clean_title}\n{clean_body}")
        effective_trust = trust_tier
        if source_kind in DEMOTED_SOURCE_KINDS and effective_trust != "APPROVED_CANONICAL":
            effective_trust = "AUTOMATED_NOISE"
        if threats and effective_trust == "APPROVED_CANONICAL":
            raise ValueError(f"THREAT_IN_CANONICAL_RECORD: {threats[0]}")

        content_hash = sha256_text(canonical_json({
            "record_id": record_id,
            "repository": repository.lower(),
            "subject_key": subject_key,
            "kind": kind,
            "title": clean_title,
            "body": clean_body,
            "candidate_sha": candidate_sha,
        }))

        with contextlib.closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO episodic_records (
                    record_id, repository, subject_key, kind, title, body,
                    trust_tier, source_kind, status, candidate_sha, origin_ref,
                    created_ts, superseded_by, threats_json, content_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(record_id) DO UPDATE SET
                    subject_key=excluded.subject_key,
                    kind=excluded.kind,
                    title=excluded.title,
                    body=excluded.body,
                    trust_tier=excluded.trust_tier,
                    source_kind=excluded.source_kind,
                    status=excluded.status,
                    candidate_sha=excluded.candidate_sha,
                    origin_ref=excluded.origin_ref,
                    created_ts=excluded.created_ts,
                    superseded_by=excluded.superseded_by,
                    threats_json=excluded.threats_json,
                    content_sha256=excluded.content_sha256
                """,
                (
                    record_id,
                    repository.lower(),
                    subject_key,
                    kind,
                    clean_title,
                    clean_body,
                    effective_trust,
                    source_kind,
                    status,
                    candidate_sha,
                    origin_ref,
                    ts,
                    superseded_by,
                    json.dumps(threats),
                    content_hash,
                ),
            )
            conn.execute("DELETE FROM episodic_fts WHERE record_id = ?", (record_id,))
            conn.execute(
                "INSERT INTO episodic_fts (record_id, repository, subject_key, title, body) VALUES (?, ?, ?, ?, ?)",
                (record_id, repository.lower(), subject_key, clean_title, clean_body),
            )
            conn.commit()
        return {
            "record_id": record_id,
            "repository": repository.lower(),
            "trust_tier": effective_trust,
            "status": status,
            "secrets_redacted": sorted(set(sec_title + sec_body)),
            "threats_flagged": threats,
            "content_sha256": content_hash,
        }

    def rebuild_from_git_memory(
        self,
        repo_root: Path,
        repository: str,
        *,
        root_trust_anchor_path: Path,
        trust_bundle_path: Path,
        freshness_reference_path: Path | None = None,
        state_dir: Path | None = None,
        allow_fixture_trust: bool = False,
        require_operational_authority: bool = False,
        commit_ref: str = "HEAD",
        target_subdir: str = "memory",
    ) -> dict[str, Any]:
        """Mandatory V3 Root-anchored Ed25519 verified rebuild directly from committed Git objects."""
        if not root_trust_anchor_path or not trust_bundle_path:
            raise ValueError("TRUST_BUNDLE_UNAVAILABLE")
        effective_state_dir = Path(state_dir) if state_dir is not None else self.db_path.parent
        bundle = _verify_public_trust_bundle_v3(
            Path(root_trust_anchor_path),
            Path(trust_bundle_path),
            state_dir=effective_state_dir,
            freshness_reference_path=freshness_reference_path,
            allow_fixture_trust=allow_fixture_trust,
            require_operational_authority=require_operational_authority,
        )

        root = _assert_no_symlink_components(Path(repo_root))
        repo_l = repository.lower()
        bindings = [b for b in (bundle.get("repo_bindings") or []) if b.get("revoked") is not True and str(b.get("repository", "")).lower() == repo_l]
        if len(bindings) != 1:
            raise ValueError(f"REPO_WORKTREE_BINDING_MISSING_OR_AMBIGUOUS: {repo_l}")
        binding = bindings[0]
        bound_root = _assert_no_symlink_components(Path(binding["repo_root"]))
        if os.name == "nt":
            if str(bound_root).lower() != str(root).lower():
                raise ValueError("REPO_WORKTREE_BINDING_MISMATCH")
        else:
            if str(bound_root) != str(root):
                raise ValueError("REPO_WORKTREE_BINDING_MISMATCH")

        # CR-07 & IV-NX-05: Complete worktree + Git metadata custody (.git, config + digest, refs, objects, hooks, HEAD)
        st = os.stat(root, follow_symlinks=False)
        git_dir = _assert_no_symlink_components(root / ".git")
        gd_st = os.stat(git_dir, follow_symlinks=False)
        cfg_path = _assert_no_symlink_components(git_dir / "config")
        refs_path = _assert_no_symlink_components(git_dir / "refs")
        obj_path = _assert_no_symlink_components(git_dir / "objects")
        head_path = _assert_no_symlink_components(git_dir / "HEAD")
        hooks_path = git_dir / "hooks"
        cfg_st = os.stat(cfg_path, follow_symlinks=False)
        refs_st = os.stat(refs_path, follow_symlinks=False)
        obj_st = os.stat(obj_path, follow_symlinks=False)
        head_st = os.stat(head_path, follow_symlinks=False)
        if not stat.S_ISREG(cfg_st.st_mode) or cfg_st.st_nlink != 1:
            raise ValueError("GIT_CONFIG_CUSTODY_INVALID")
        if not stat.S_ISDIR(refs_st.st_mode) or not stat.S_ISDIR(obj_st.st_mode) or not stat.S_ISREG(head_st.st_mode):
            raise ValueError("GIT_METADATA_CUSTODY_INVALID")
        cfg_bytes = cfg_path.read_bytes()
        cfg_raw = cfg_bytes.decode("utf-8", errors="replace")
        if DANGEROUS_GIT_CONFIG_RE.search(cfg_raw):
            raise ValueError("GIT_CONFIG_DANGEROUS_DIRECTIVE_DENIED")
        cfg_sha256 = hashlib.sha256(cfg_bytes).hexdigest()

        hooks_ino: str | None = None
        if hooks_path.exists() or hooks_path.is_symlink():
            _assert_no_symlink_components(hooks_path)
            hst = os.stat(hooks_path, follow_symlinks=False)
            if not stat.S_ISDIR(hst.st_mode):
                raise ValueError("GIT_HOOKS_CUSTODY_INVALID")
            for entry_h in hooks_path.iterdir():
                if not entry_h.name.endswith(".sample"):
                    raise ValueError(f"LOCAL_REPOSITORY_HOOKS_UNQUALIFIED: {entry_h.name}")
            hooks_ino = str(hst.st_ino)

        checks = [
            ("expected_dev", str(st.st_dev), "REPO_CUSTODY_DEVICE_MISMATCH"),
            ("expected_ino", str(st.st_ino), "REPO_CUSTODY_INODE_MISMATCH"),
            ("expected_git_dir_ino", str(gd_st.st_ino), "REPO_GIT_DIR_CUSTODY_MISMATCH"),
            ("expected_config_ino", str(cfg_st.st_ino), "GIT_CONFIG_CUSTODY_MISMATCH"),
            ("expected_refs_ino", str(refs_st.st_ino), "GIT_REFS_CUSTODY_MISMATCH"),
            ("expected_objects_ino", str(obj_st.st_ino), "GIT_OBJECTS_CUSTODY_MISMATCH"),
        ]
        for key, actual, err_code in checks:
            if os.name != "nt" and binding.get(key) is None:
                raise ValueError(f"POSIX_GIT_METADATA_CUSTODY_REQUIRED: {key}")
            if binding.get(key) is not None and str(binding[key]) != actual:
                raise ValueError(err_code)
        if binding.get("expected_config_sha256") is not None and binding["expected_config_sha256"] != cfg_sha256:
            raise ValueError("GIT_CONFIG_DIGEST_CUSTODY_MISMATCH")
        if binding.get("expected_hooks_ino") is not None and hooks_ino != str(binding["expected_hooks_ino"]):
            raise ValueError("GIT_HOOKS_CUSTODY_MISMATCH")

        ok_h, commit_sha = _git_run(root, "rev-parse", "--verify", f"{commit_ref}^{{commit}}")
        commit_sha = commit_sha.strip()
        if not ok_h or not SHA_RE.fullmatch(commit_sha):
            raise ValueError("GIT_COMMIT_UNRESOLVED")

        raw_cp = ((bundle.get("lineage_checkpoints") or {}).get(repo_l) or {}).get(target_subdir)
        prefix_seq = None
        prefix_head = None
        if isinstance(raw_cp, dict):
            prefix_seq = raw_cp.get("prefix_seq") if type(raw_cp.get("prefix_seq")) is int else raw_cp.get("expected_record_count")
            prefix_head = raw_cp.get("prefix_head_sha256") or raw_cp.get("expected_lineage_head_sha256")

        ledger = ReplayLedger(effective_state_dir)
        ok_idx, idx_raw = _git_run(root, "cat-file", "-p", f"{commit_sha}:{target_subdir}/INDEX.json")
        ok_ls, ls_out = _git_run(root, "ls-tree", "-r", "--name-only", commit_sha, "--", f"{target_subdir}/records")
        committed_files = sorted(p.strip() for p in ls_out.splitlines() if p.strip().endswith(".json")) if ok_ls else []
        if not ok_idx:
            if committed_files:
                raise ValueError("INDEX_MISSING_WITH_UNINDEXED_RECORDS")
            if prefix_seq is not None and (prefix_seq > 0 or (prefix_head and prefix_head != GENESIS_LINEAGE_SHA256)):
                raise ValueError("CANONICAL_LINEAGE_OMISSION_OR_TRUNCATION")
            ext_fresh_empty = bundle.get("_external_freshness") or {}
            ext_floor_empty = ((ext_fresh_empty.get("lineage_floors") or {}).get(repo_l) or {}).get(target_subdir)
            if isinstance(ext_floor_empty, dict) and type(ext_floor_empty.get("min_seq")) is int:
                if ext_floor_empty["min_seq"] > 0 or ext_floor_empty.get("min_head_sha256") != GENESIS_LINEAGE_SHA256:
                    raise ValueError("EXTERNAL_FRESHNESS_LINEAGE_ROLLBACK_OR_OMISSION")
            floor_res = ledger.verify_and_advance_lineage_floor(repo_l, target_subdir, 0, GENESIS_LINEAGE_SHA256, {0: GENESIS_LINEAGE_SHA256}.get)
            self.reset()
            return {
                "rebuilt": True,
                "repository": repo_l,
                "observed_head": commit_sha,
                "lineage_head_sha256": GENESIS_LINEAGE_SHA256,
                "records_indexed": 0,
                "signatures_verified": True,
                "checkpoint_verified": prefix_seq is not None,
                "trust_mode": bundle.get("trust_mode"),
                "revocation_verification_scope": bundle.get("_revocation_verification_scope"),
                "trust_assessment": bundle.get("_trust_assessment"),
                "lineage_floor": floor_res,
                "authoritative": False,
            }

        manifest = parse_strict_json(idx_raw)
        if manifest.get("schema_version") != 3 or str(manifest.get("repository", "")).lower() != repo_l:
            raise ValueError("MEMORY_INDEX_REPOSITORY_MISMATCH")
        indexed_paths = sorted(e["path"] for e in manifest.get("records", []))
        if indexed_paths != committed_files:
            raise ValueError("INDEX_MEMBERSHIP_OMISSION_OR_EXTRA_FILE")

        running_head = GENESIS_LINEAGE_SHA256
        hash_by_seq: dict[int, str] = {0: GENESIS_LINEAGE_SHA256}
        verified_by_id: dict[str, tuple[dict[str, Any], str]] = {}
        superseded_by: dict[str, str] = {}
        revoked_ids: set[str] = set()
        ordered_recs: list[dict[str, Any]] = []
        prev_base_sha: str | None = None

        for idx_i, entry in enumerate(manifest.get("records", [])):
            rel_path = entry["path"]
            if not isinstance(rel_path, str) or not CANONICAL_RECORD_PATH_RE.fullmatch(rel_path):
                raise ValueError(f"CANONICAL_INDEX_PATH_INVALID: {rel_path!r}")
            seq = idx_i + 1
            if entry.get("seq") != seq:
                raise ValueError("INDEX_LINEAGE_SEQUENCE_GAP")
            ok_rec, raw = _git_run(root, "cat-file", "-p", f"{commit_sha}:{rel_path}")
            if not ok_rec:
                raise ValueError(f"MEMORY_RECORD_MISSING_IN_COMMIT: {rel_path}")
            actual_sha = sha256_text(raw.replace("\r\n", "\n"))
            if actual_sha != entry["sha256"]:
                raise ValueError(f"MEMORY_RECORD_TAMPERED: {rel_path}")
            rec = parse_strict_json(raw)
            if rec.get("prev_lineage_head_sha256") != running_head or entry.get("prev_lineage_head_sha256") != running_head:
                raise ValueError("INDEX_LINEAGE_GAP_OR_OMISSION_DETECTED")
            if rec.get("supersedes_id") is not None:
                prior = verified_by_id.get(rec["supersedes_id"])
                if prior is None or rec.get("supersedes_record_sha256") != prior[1]:
                    raise ValueError("SUPERSESSION_LINEAGE_TAMPERED")
                superseded_by[rec["supersedes_id"]] = rec["id"]

            is_revoked = _verify_record_ed25519(bundle, rec, expected_repo=repo_l, expected_subdir=target_subdir)
            if is_revoked:
                revoked_ids.add(rec["id"])

            # IV-NX-03: Monotonic Git commit ancestry for each promotion base SHA
            base_sha = rec.get("base_sha_at_promotion")
            if not isinstance(base_sha, str) or not SHA_RE.fullmatch(base_sha):
                raise ValueError(f"CANONICAL_BASE_SHA_INVALID: {rec['id']}")
            ok_anc, _ = _git_run(root, "merge-base", "--is-ancestor", base_sha, commit_sha)
            if not ok_anc:
                raise ValueError(f"CANONICAL_BASE_SHA_NOT_ANCESTOR_OF_SNAPSHOT: {rec['id']}")
            if prev_base_sha is not None and prev_base_sha != base_sha:
                ok_mono, _ = _git_run(root, "merge-base", "--is-ancestor", prev_base_sha, base_sha)
                if not ok_mono:
                    raise ValueError(f"CANONICAL_BASE_SHA_NON_MONOTONIC: {rec['id']}")
            prev_base_sha = base_sha

            next_head = sha256_text(canonical_json({
                "prev_lineage_head_sha256": running_head,
                "record_id": rec["id"],
                "record_sha256": actual_sha,
            }))
            if entry.get("lineage_head_sha256") != next_head:
                raise ValueError("INDEX_LINEAGE_HEAD_TAMPERED")
            running_head = next_head
            hash_by_seq[seq] = running_head
            verified_by_id[rec["id"]] = (rec, actual_sha)
            ordered_recs.append(rec)

        if manifest.get("lineage_head_sha256") != running_head:
            raise ValueError("INDEX_FINAL_LINEAGE_HEAD_MISMATCH")

        # IV-NX-03: Authenticated Prefix Checkpoint (never breaks post-promotion reads!)
        if prefix_seq is not None:
            if len(ordered_recs) < prefix_seq:
                raise ValueError(f"CANONICAL_LINEAGE_OMISSION_OR_TRUNCATION: observed={len(ordered_recs)} prefix_seq={prefix_seq}")
            if prefix_head and hash_by_seq.get(prefix_seq) != prefix_head:
                raise ValueError("CANONICAL_LINEAGE_PREFIX_CHECKPOINT_MISMATCH")

        # V-NX-02 / V-NX-06: External Freshness Reference lineage floor (defends fresh hosts!)
        ext_fresh = bundle.get("_external_freshness") or {}
        ext_floor = ((ext_fresh.get("lineage_floors") or {}).get(repo_l) or {}).get(target_subdir)
        if isinstance(ext_floor, dict) and type(ext_floor.get("min_seq")) is int:
            if len(ordered_recs) < ext_floor["min_seq"] or hash_by_seq.get(ext_floor["min_seq"]) != ext_floor.get("min_head_sha256"):
                raise ValueError("EXTERNAL_FRESHNESS_LINEAGE_ROLLBACK_OR_OMISSION")

        # IV-NX-03: Local monotonic lineage floor prevents trailing rollback on observed hosts
        floor_res = ledger.verify_and_advance_lineage_floor(repo_l, target_subdir, len(ordered_recs), running_head, hash_by_seq.get)

        self.reset()
        for rec in ordered_recs:
            sup_by = superseded_by.get(rec["id"])
            rec_status = "REVOKED" if rec["id"] in revoked_ids else ("SUPERSEDED" if sup_by else "ACTIVE")
            body_lines = [f"[{item['kind']}] {item['text']}" for item in rec.get("records", [])]
            self._store_record(
                record_id=rec["id"],
                repository=rec["repository"],
                subject_key=rec.get("subject_key") or rec["id"],
                kind=rec.get("records", [{}])[0].get("kind", "DECISION"),
                title=f"{rec.get('subject_key', rec['id'])} ({rec['id']})",
                body="\n".join(body_lines),
                trust_tier="APPROVED_CANONICAL",
                source_kind="canonical_git_memory",
                status=rec_status,
                candidate_sha=rec["candidate_sha"],
                origin_ref=rec.get("source", {}).get("url") or f"{target_subdir}/records/{rec['id']}.json",
                created_at=rec.get("promoted_at") or "2026-01-01T00:00:00Z",
                superseded_by=sup_by,
            )
        return {
            "rebuilt": True,
            "repository": repo_l,
            "observed_head": commit_sha,
            "lineage_head_sha256": running_head,
            "records_indexed": len(ordered_recs),
            "signatures_verified": True,
            "checkpoint_verified": prefix_seq is not None,
            "trust_mode": bundle.get("trust_mode"),
            "revocation_verification_scope": bundle.get("_revocation_verification_scope"),
            "trust_assessment": bundle.get("_trust_assessment"),
            "lineage_floor": floor_res,
            "index_path": str(self.db_path),
            "authoritative": False,
        }

    def search(
        self,
        query: str,
        *,
        repository: str,
        limit: int = 8,
        include_superseded: bool = False,
        after: str | int | None = None,
        before: str | int | None = None,
        max_excerpt_chars: int = 600,
    ) -> dict[str, Any]:
        if not REPO_RE.fullmatch(repository or ""):
            raise ValueError(f"INVALID_REPOSITORY: {repository!r}")
        fts_q = _safe_fts_query(query)
        after_ts = parse_time_bound(after)
        before_ts = parse_time_bound(before)
        bounded_limit = max(1, min(int(limit), 32))
        bounded_chars = max(80, min(int(max_excerpt_chars), 2000))

        sql = """
            SELECT r.*, bm25(episodic_fts) AS bm25_rank
            FROM episodic_fts f
            JOIN episodic_records r ON r.record_id = f.record_id
            WHERE episodic_fts MATCH ?
              AND r.repository = ?
              AND r.status != 'REVOKED'
        """
        params: list[Any] = [fts_q, repository.lower()]
        if not include_superseded:
            sql += " AND r.status = 'ACTIVE'"
        if after_ts is not None:
            sql += " AND r.created_ts >= ?"
            params.append(after_ts)
        if before_ts is not None:
            sql += " AND r.created_ts < ?"
            params.append(before_ts)
        sql += " LIMIT 100"

        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(sql, params).fetchall()

        ranked: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            lexical_score = -float(row["bm25_rank"])
            trust_bonus = TRUST_TIERS.get(row["trust_tier"], 0.0)
            combined_score = round(lexical_score + trust_bonus, 4)
            threats = json.loads(row["threats_json"])
            untrusted = row["trust_tier"] != "APPROVED_CANONICAL"
            ranked.append((
                combined_score,
                {
                    "record_id": row["record_id"],
                    "repository": row["repository"],
                    "subject_key": row["subject_key"],
                    "kind": row["kind"],
                    "title": row["title"],
                    "excerpt": _bound_excerpt(row["body"], bounded_chars),
                    "trust_tier": row["trust_tier"],
                    "source_kind": row["source_kind"],
                    "status": row["status"],
                    "superseded_by": row["superseded_by"],
                    "candidate_sha": row["candidate_sha"],
                    "origin_ref": row["origin_ref"],
                    "score": combined_score,
                    "untrusted_data": untrusted,
                    "threats_flagged": threats,
                },
            ))
        ranked.sort(key=lambda item: (-item[0], item[1]["record_id"]))
        hits = [item[1] for item in ranked[:bounded_limit]]
        return {
            "repository": repository.lower(),
            "query": query,
            "include_superseded": include_superseded,
            "hit_count": len(hits),
            "hits": hits,
        }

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

from .canonical_json import canonical_serialize as canonical_json, parse_strict_json
from .memory_authority import MemoryAuthorityVerifier, sha256_text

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
        allowed_repositories: list[str] | set[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        """Ingest a non-canonical episodic record. Refuses caller-asserted APPROVED_CANONICAL."""
        if allowed_repositories is not None:
            allowed_set = {str(r).lower() for r in allowed_repositories}
            if (repository or "").lower() not in allowed_set:
                raise ValueError("REPOSITORY_NOT_ALLOWED")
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
        root_trust_anchor_path: Path | None = None,
        trust_bundle_path: Path | None = None,
        authority_verifier: MemoryAuthorityVerifier | None = None,
        allowed_repositories: list[str] | set[str] | tuple[str, ...] | None = None,
        freshness_reference_path: Path | None = None,
        state_dir: Path | None = None,
        allow_fixture_trust: bool = False,
        require_operational_authority: bool = False,
        commit_ref: str = "HEAD",
        target_subdir: str = "memory",
    ) -> dict[str, Any]:
        """Mandatory V3 Root-anchored Ed25519 verified rebuild via unified MemoryAuthorityVerifier."""
        repo_l = (repository or "").lower()
        if not REPO_RE.fullmatch(repo_l):
            raise ValueError(f"INVALID_REPOSITORY: {repository!r}")
        if allowed_repositories is not None:
            allowed_set = {str(r).lower() for r in allowed_repositories}
            if repo_l not in allowed_set:
                raise ValueError("REPOSITORY_NOT_ALLOWED")

        verifier = authority_verifier
        if verifier is None:
            if not root_trust_anchor_path or not trust_bundle_path:
                raise ValueError("TRUST_BUNDLE_UNAVAILABLE")
            effective_state_dir = Path(state_dir) if state_dir is not None else self.db_path.parent
            verifier = MemoryAuthorityVerifier(
                root_trust_anchor_path=Path(root_trust_anchor_path),
                trust_bundle_path=Path(trust_bundle_path),
                state_dir=effective_state_dir,
                freshness_reference_path=Path(freshness_reference_path) if freshness_reference_path is not None else None,
                allow_fixture_trust=allow_fixture_trust,
                require_operational_authority=require_operational_authority,
            )

        bound = verifier.resolve_bound_worktree(Path(repo_root), repo_l)
        bundle = bound["bundle"]
        root = Path(bound["repo_root"])
        ledger = verifier.replay_ledger

        ok_h, commit_sha = _git_run(root, "rev-parse", "--verify", f"{commit_ref}^{{commit}}")
        commit_sha = commit_sha.strip()
        if not ok_h or not SHA_RE.fullmatch(commit_sha):
            raise ValueError("GIT_COMMIT_UNRESOLVED")

        checkpoint = verifier.get_lineage_checkpoint(bundle, repo_l, target_subdir)
        prefix_seq = checkpoint["prefix_seq"] if checkpoint else None
        prefix_head = checkpoint["prefix_head_sha256"] if checkpoint else None
        ext_floor = verifier.get_external_freshness_lineage_floor(bundle, repo_l, target_subdir)

        ok_idx, idx_raw = _git_run(root, "cat-file", "-p", f"{commit_sha}:{target_subdir}/INDEX.json")
        ok_ls, ls_out = _git_run(root, "ls-tree", "-r", "--name-only", commit_sha, "--", f"{target_subdir}/records")
        committed_files = sorted(p.strip() for p in ls_out.splitlines() if p.strip().endswith(".json")) if ok_ls else []
        if not ok_idx:
            if committed_files:
                raise ValueError("INDEX_MISSING_WITH_UNINDEXED_RECORDS")
            if prefix_seq is not None and (prefix_seq > 0 or (prefix_head and prefix_head != GENESIS_LINEAGE_SHA256)):
                raise ValueError("CANONICAL_LINEAGE_OMISSION_OR_TRUNCATION")
            if ext_floor is not None:
                if ext_floor["min_seq"] > 0 or ext_floor["min_head_sha256"] != GENESIS_LINEAGE_SHA256:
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

            is_revoked = verifier.verify_canonical_record_certificate(
                bundle, rec, expected_repo=repo_l, expected_subdir=target_subdir
            )
            if is_revoked:
                revoked_ids.add(rec["id"])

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

        if prefix_seq is not None:
            if len(ordered_recs) < prefix_seq:
                raise ValueError(f"CANONICAL_LINEAGE_OMISSION_OR_TRUNCATION: observed={len(ordered_recs)} prefix_seq={prefix_seq}")
            if prefix_head and hash_by_seq.get(prefix_seq) != prefix_head:
                raise ValueError("CANONICAL_LINEAGE_PREFIX_CHECKPOINT_MISMATCH")

        if ext_floor is not None:
            if len(ordered_recs) < ext_floor["min_seq"] or hash_by_seq.get(ext_floor["min_seq"]) != ext_floor["min_head_sha256"]:
                raise ValueError("EXTERNAL_FRESHNESS_LINEAGE_ROLLBACK_OR_OMISSION")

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
        allowed_repositories: list[str] | set[str] | tuple[str, ...] | None = None,
        limit: int = 8,
        include_superseded: bool = False,
        after: str | int | None = None,
        before: str | int | None = None,
        max_excerpt_chars: int = 600,
    ) -> dict[str, Any]:
        if not REPO_RE.fullmatch(repository or ""):
            raise ValueError(f"INVALID_REPOSITORY: {repository!r}")
        if allowed_repositories is not None:
            allowed_set = {str(r).lower() for r in allowed_repositories}
            if repository.lower() not in allowed_set:
                raise ValueError("REPOSITORY_NOT_ALLOWED")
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

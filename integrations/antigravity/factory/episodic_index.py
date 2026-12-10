"""Rebuildable SQLite FTS5 episodic memory index for OperationForge.

FEI-NX-02 & FEI-NX-05 hardened:
- Public `ingest_record` NEVER allows caller-supplied `APPROVED_CANONICAL` elevation.
- `APPROVED_CANONICAL` is assigned exclusively by `rebuild_from_git_memory`, which verifies
  segment-by-segment symlink/junction refusal, canonical path pattern, unrecovered WAL refusal,
  authenticated promotion metadata, LF-normalized SHA-256 hashes, and optional HMAC promotion seal.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import hmac
import json
import re
import sqlite3
import time
import unicodedata
from pathlib import Path
from typing import Any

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
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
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


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_hmac_seal(record: dict[str, Any], key: bytes) -> bool:
    if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
        return False
    seal = record.get("promotion_seal_mac")
    if not isinstance(seal, str) or not HEX64_RE.fullmatch(seal):
        return False
    body = {k: v for k, v in record.items() if k != "promotion_seal_mac"}
    expected = hmac.new(bytes(key), canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(seal, expected)


def assert_confined_no_symlink(base_root: Path, rel_posix: str) -> Path:
    if not isinstance(rel_posix, str) or not rel_posix or "\\" in rel_posix or "\0" in rel_posix:
        raise ValueError(f"CONFINED_PATH_INVALID: {rel_posix!r}")
    parts = [p for p in rel_posix.split("/") if p]
    if any(p in {".", ".."} or p.lower() == ".git" for p in parts):
        raise ValueError(f"CONFINED_PATH_TRAVERSAL_DENIED: {rel_posix!r}")
    root_real = base_root.resolve(strict=True)
    cur = root_real
    for part in parts:
        cur = cur / part
        if cur.is_symlink() or (hasattr(cur, "is_junction") and cur.is_junction()):
            raise ValueError(f"SYMLINK_OR_JUNCTION_DENIED: {rel_posix}")
        resolved = cur.resolve(strict=True)
        resolved.relative_to(root_real)
    return cur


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
    """Two-pass learned-token secret redaction before episodic indexing or output."""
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
    """Disposable, repo-isolated SQLite FTS5 index rebuildable from approved Git memory."""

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
        expected_bound_root: Path | None = None,
        promotion_seal_key: bytes | None = None,
    ) -> dict[str, Any]:
        """Deterministically rebuild FTS5 index strictly from verified Git memory records."""
        root = Path(repo_root).resolve(strict=True)
        if expected_bound_root is not None and Path(expected_bound_root).resolve(strict=True) != root:
            raise ValueError("REPO_WORKTREE_BINDING_MISMATCH")

        memory_dir = assert_confined_no_symlink(root, "memory")
        tx_dir = memory_dir / ".promotion-tx"
        if tx_dir.exists() and any(tx_dir.glob("*.tx.json")):
            raise ValueError("UNRECOVERED_PROMOTION_TRANSACTION")

        index_file = assert_confined_no_symlink(root, "memory/INDEX.json")
        manifest = json.loads(index_file.read_text(encoding="utf-8"))
        if manifest.get("repository", "").lower() != repository.lower():
            raise ValueError("MEMORY_INDEX_REPOSITORY_MISMATCH")

        self.reset()
        loaded = 0
        for entry in manifest.get("records", []):
            rel_path = entry["path"]
            if not isinstance(rel_path, str) or not CANONICAL_RECORD_PATH_RE.fullmatch(rel_path):
                raise ValueError(f"CANONICAL_INDEX_PATH_INVALID: {rel_path!r}")
            record_file = assert_confined_no_symlink(root, rel_path)
            raw = record_file.read_text(encoding="utf-8")
            actual_sha = sha256_text(raw.replace("\r\n", "\n"))
            if actual_sha != entry["sha256"]:
                raise ValueError(f"MEMORY_RECORD_TAMPERED: {rel_path}")
            rec = json.loads(raw)
            if rec.get("repository", "").lower() != repository.lower():
                raise ValueError(f"CROSS_REPO_RECORD_LEAK: {rel_path}")
            grant = rec.get("authority_grant") or {}
            att = rec.get("source_attestation") or {}
            if (
                grant.get("decision") != "APPROVED"
                or not grant.get("grant_ref")
                or not grant.get("reviewer_id")
                or not grant.get("author_id")
                or str(grant["reviewer_id"]).lower() == str(grant["author_id"]).lower()
                or not att.get("attestation_ref")
            ):
                raise ValueError(f"UNAUTHENTICATED_CANONICAL_RECORD: {rel_path}")
            if promotion_seal_key is not None and not verify_hmac_seal(rec, promotion_seal_key):
                raise ValueError(f"CANONICAL_PROMOTION_SEAL_INVALID: {rel_path}")

            body_lines = [
                f"[{item['kind']}] {item['text']}"
                for item in rec.get("records", [])
            ]
            self._store_record(
                record_id=rec["id"],
                repository=rec["repository"],
                subject_key=rec.get("subject_key") or rec["id"],
                kind=rec.get("records", [{}])[0].get("kind", "DECISION"),
                title=rec.get("title") or f"{rec.get('subject_key', rec['id'])} ({rec['id']})",
                body="\n".join(body_lines),
                trust_tier="APPROVED_CANONICAL",
                source_kind="canonical_git_memory",
                status=rec.get("status", "ACTIVE"),
                candidate_sha=rec["candidate_sha"],
                origin_ref=rec.get("source", {}).get("url") or rel_path,
                created_at=rec.get("promoted_at") or rec.get("source", {}).get("updated_at") or "2026-01-01T00:00:00Z",
                superseded_by=rec.get("superseded_by"),
            )
            loaded += 1
        return {
            "rebuilt": True,
            "repository": repository.lower(),
            "records_indexed": loaded,
            "promotion_seals_verified": promotion_seal_key is not None,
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

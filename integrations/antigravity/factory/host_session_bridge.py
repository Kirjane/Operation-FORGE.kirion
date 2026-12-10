"""Antigravity / multi-host session bridge for OperationForge Factory.

Completes the Factory host adapter boundary with authenticated actor/grant/host
binding, per-effect worktree write fences, hash-chained checkpoints, interruption
recovery, exact Git ref/SHA binding, and artifact/browser evidence ingestion.

Strictly preserves fail-closed `native_boundary.native_workflow_entry(...)` rules:
- Never claims proprietary Antigravity internals are extractable.
- Never bypasses authority with caller booleans or fixture receipts.
- Never spawns live workers or uses credentials outside authorized effects.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

from .authority import AuthorityError, is_valid_git_sha
from .episodic_index import canonical_json, two_pass_redact
from .knowledge import _is_constitutional_target

SUPPORTED_HOSTS = frozenset({"antigravity", "codex", "chatgpt", "stdio_mcp"})
PROTECTED_BRANCHES = frozenset({"main", "master", "production", "prod", "HEAD"})
SUPPORTED_EVIDENCE_KINDS = frozenset({
    "TEST_LOG",
    "BROWSER_SCREENSHOT",
    "DOM_SNAPSHOT",
    "BUILD_RECEIPT",
    "MCP_TRANSPORT_TRANSCRIPT",
})
MAX_ARTIFACT_BYTES = 10 * 1024 * 1024
GENESIS_CHECKPOINT_HASH = "0" * 64


def _git(repo_root: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_OPTIONAL_LOCKS="0",
    )
    proc = subprocess.run(
        ["git", "-C", str(repo_root), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode != 0:
        raise AuthorityError(f"GIT_PROBE_FAILED: {' '.join(args)}")
    return proc.stdout.strip()


def _is_protected_branch(branch: str) -> bool:
    b = (branch or "").strip()
    return not b or b in PROTECTED_BRANCHES or b.startswith("release/")


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    try:
        os.replace(tmp, target)
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise


class HostSessionBridge:
    """Governed host session binding, write fencing, checkpointing, and evidence capture."""

    def __init__(self, state_dir: Path, *, allowed_worktree_roots: tuple[Path, ...]) -> None:
        if not allowed_worktree_roots:
            raise AuthorityError("ALLOWED_WORKTREE_ROOTS_REQUIRED")
        self.state_dir = Path(state_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._allowed_roots = tuple(Path(p).resolve() for p in allowed_worktree_roots)

    def _session_file(self, session_id: str) -> Path:
        if not isinstance(session_id, str) or not session_id.strip() or "/" in session_id or "\\" in session_id or ".." in session_id:
            raise AuthorityError(f"INVALID_SESSION_ID: {session_id!r}")
        return (self.state_dir / "host-sessions" / f"{session_id}.json").resolve()

    def bind_session(
        self,
        *,
        session_id: str,
        mission_id: str,
        host_id: str,
        actor_id: str,
        grant_ref: str,
        worktree_root: Path,
        expected_base_sha: str,
        allowed_write_paths: list[str],
    ) -> dict[str, Any]:
        """Bind an authenticated host session to an exact Git ref/SHA and write fence."""
        if host_id not in SUPPORTED_HOSTS:
            raise AuthorityError(f"UNSUPPORTED_HOST_ID: {host_id!r}")
        if not isinstance(actor_id, str) or not actor_id.strip():
            raise AuthorityError("ACTOR_ID_REQUIRED")
        if not isinstance(grant_ref, str) or not grant_ref.strip():
            raise AuthorityError("GRANT_REF_REQUIRED")
        if not is_valid_git_sha(expected_base_sha):
            raise AuthorityError("INVALID_EXPECTED_BASE_SHA")

        resolved_wt = Path(worktree_root).resolve()
        if not any(_is_within(resolved_wt, root) for root in self._allowed_roots):
            raise AuthorityError("WORKTREE_OUTSIDE_ALLOWED_ROOTS")

        git_top = Path(_git(resolved_wt, "rev-parse", "--show-toplevel")).resolve()
        if not any(_is_within(git_top, root) for root in self._allowed_roots):
            raise AuthorityError("GIT_TOPLEVEL_OUTSIDE_ALLOWED_ROOTS")

        branch = _git(git_top, "rev-parse", "--abbrev-ref", "HEAD")
        if _is_protected_branch(branch):
            raise AuthorityError(f"PROTECTED_BRANCH_BINDING_DENIED: {branch}")

        observed_head = _git(git_top, "rev-parse", "HEAD")
        if observed_head != expected_base_sha:
            raise AuthorityError(f"BASE_SHA_MISMATCH: expected={expected_base_sha} observed={observed_head}")

        clean_paths: list[str] = []
        for raw_p in allowed_write_paths:
            norm = raw_p.replace("\\", "/").lstrip("./")
            if not norm or ".." in norm.split("/") or norm.startswith("/") or ".git" in norm.split("/"):
                raise AuthorityError(f"INVALID_ALLOWED_WRITE_PATH: {raw_p!r}")
            if _is_constitutional_target(norm):
                raise AuthorityError(f"CONSTITUTIONAL_WRITE_SCOPE_DENIED: {norm}")
            clean_paths.append(norm)

        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        envelope = {
            "schema_version": 1,
            "session_id": session_id,
            "mission_id": mission_id,
            "host_id": host_id,
            "actor_id": actor_id.strip(),
            "grant_ref": grant_ref.strip(),
            "worktree_root": str(git_top),
            "branch": branch,
            "base_sha": observed_head,
            "allowed_write_paths": sorted(set(clean_paths)),
            "status": "BOUND_ACTIVE",
            "promotion_authorized": False,
            "created_at_utc": now,
            "checkpoints": [],
            "evidence_receipts": [],
        }
        _atomic_write_json(self._session_file(session_id), envelope)
        return envelope

    def _load_session(self, session_id: str) -> dict[str, Any]:
        sf = self._session_file(session_id)
        if not sf.is_file():
            raise AuthorityError(f"UNKNOWN_HOST_SESSION: {session_id}")
        return json.loads(sf.read_text(encoding="utf-8"))

    def validate_effect_scope(self, session_id: str, target_rel_path: str, *, actor_id: str) -> dict[str, Any]:
        """Enforce per-effect write fence inside bound worktree and refuse symlinks/junctions on every segment."""
        session = self._load_session(session_id)
        if actor_id.strip() != session["actor_id"]:
            raise AuthorityError("EFFECT_ACTOR_MISMATCH")
        norm = target_rel_path.replace("\\", "/").lstrip("./")
        if not norm or ".." in norm.split("/") or norm.startswith("/") or ".git" in norm.split("/"):
            raise AuthorityError("EFFECT_PATH_INVALID")
        if _is_constitutional_target(norm):
            raise AuthorityError(f"CONSTITUTIONAL_WRITE_DENIED: {norm}")
        wt = Path(session["worktree_root"]).resolve()
        # Walk every path component from worktree root to target to reject symlinks & Windows junctions
        cur = wt
        for part in norm.split("/"):
            cur = cur / part
            if cur.exists() or cur.is_symlink():
                if cur.is_symlink() or (hasattr(cur, "is_junction") and cur.is_junction()):
                    raise AuthorityError("EFFECT_SYMLINK_TARGET_DENIED")
                if not _is_within(cur.resolve(), wt):
                    raise AuthorityError("EFFECT_PATH_ESCAPES_WORKTREE")
        abs_target = (wt / norm).resolve()
        if not _is_within(abs_target, wt):
            raise AuthorityError("EFFECT_PATH_ESCAPES_WORKTREE")

        allowed = session["allowed_write_paths"]
        permitted = any(
            norm == prefix.rstrip("/") or norm.startswith(prefix.rstrip("/") + "/")
            for prefix in allowed
        )
        if not permitted:
            raise AuthorityError(f"EFFECT_SCOPE_DENIED: {norm}")
        return {"permitted": True, "session_id": session_id, "normalized_path": norm, "worktree_root": str(wt)}

    def record_checkpoint(
        self,
        session_id: str,
        *,
        stage: str,
        summary: str,
        actor_id: str,
    ) -> dict[str, Any]:
        """Append a hash-chained checkpoint bound to observed Git HEAD and dirty state."""
        session = self._load_session(session_id)
        if actor_id.strip() != session["actor_id"]:
            raise AuthorityError("CHECKPOINT_ACTOR_MISMATCH")
        wt = Path(session["worktree_root"])
        observed_branch = _git(wt, "rev-parse", "--abbrev-ref", "HEAD")
        observed_head = _git(wt, "rev-parse", "HEAD")
        dirty = bool(_git(wt, "status", "--porcelain"))
        clean_summary, secrets = two_pass_redact(summary[:2000])
        if secrets:
            raise AuthorityError("CREDENTIAL_IN_CHECKPOINT_DENIED")

        prior_hash = session["checkpoints"][-1]["chain_sha256"] if session["checkpoints"] else GENESIS_CHECKPOINT_HASH
        body = {
            "seq": len(session["checkpoints"]) + 1,
            "stage": stage,
            "summary": clean_summary,
            "actor_id": actor_id.strip(),
            "branch": observed_branch,
            "observed_head": observed_head,
            "dirty": dirty,
            "prev_chain_sha256": prior_hash,
            "recorded_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        }
        chain_hash = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
        checkpoint = {**body, "chain_sha256": chain_hash}
        session["checkpoints"].append(checkpoint)
        _atomic_write_json(self._session_file(session_id), session)
        return checkpoint

    def ingest_evidence_artifact(
        self,
        session_id: str,
        *,
        artifact_path: Path,
        evidence_kind: str,
        actor_id: str,
        description: str,
    ) -> dict[str, Any]:
        """Ingest local test/browser/build artifact with SHA-256 hash and exact Git ref binding."""
        session = self._load_session(session_id)
        if actor_id.strip() != session["actor_id"]:
            raise AuthorityError("EVIDENCE_ACTOR_MISMATCH")
        if evidence_kind not in SUPPORTED_EVIDENCE_KINDS:
            raise AuthorityError(f"UNSUPPORTED_EVIDENCE_KIND: {evidence_kind!r}")
        art = Path(artifact_path).resolve()
        if not art.is_file() or art.is_symlink():
            raise AuthorityError(f"INVALID_ARTIFACT_FILE: {art}")
        raw = art.read_bytes()
        if len(raw) == 0 or len(raw) > MAX_ARTIFACT_BYTES:
            raise AuthorityError("ARTIFACT_SIZE_OUT_OF_BOUNDS")

        # Scan text-like artifacts for leaked credentials before accepting receipt
        if art.suffix.lower() in {".txt", ".log", ".json", ".md", ".html", ".xml", ".csv"}:
            _, secrets = two_pass_redact(raw.decode("utf-8", errors="replace"))
            if secrets:
                raise AuthorityError(f"CREDENTIAL_DETECTED_IN_ARTIFACT: {','.join(secrets)}")

        wt = Path(session["worktree_root"])
        observed_branch = _git(wt, "rev-parse", "--abbrev-ref", "HEAD")
        observed_head = _git(wt, "rev-parse", "HEAD")
        receipt = {
            "receipt_id": f"ev-{hashlib.sha256(raw).hexdigest()[:16]}",
            "evidence_kind": evidence_kind,
            "artifact_name": art.name,
            "artifact_sha256": hashlib.sha256(raw).hexdigest(),
            "artifact_bytes": len(raw),
            "branch": observed_branch,
            "observed_head": observed_head,
            "actor_id": actor_id.strip(),
            "description": description[:500].strip(),
            "recorded_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        }
        session["evidence_receipts"].append(receipt)
        _atomic_write_json(self._session_file(session_id), session)
        return receipt

    def recover_session(self, session_id: str, *, expected_host_id: str | None = None) -> dict[str, Any]:
        """Verify checkpoint hash chain and reconcile bound session against observed Git reality."""
        session = self._load_session(session_id)
        prior_hash = GENESIS_CHECKPOINT_HASH
        for cp in session.get("checkpoints", []):
            if cp.get("prev_chain_sha256") != prior_hash:
                raise AuthorityError("CHECKPOINT_CHAIN_TAMPERED")
            body = {k: v for k, v in cp.items() if k != "chain_sha256"}
            expected_hash = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
            if cp.get("chain_sha256") != expected_hash:
                raise AuthorityError("CHECKPOINT_CHAIN_TAMPERED")
            prior_hash = expected_hash

        wt = Path(session["worktree_root"])
        observed_branch = _git(wt, "rev-parse", "--abbrev-ref", "HEAD")
        observed_head = _git(wt, "rev-parse", "HEAD")
        dirty = bool(_git(wt, "status", "--porcelain"))
        last_cp = session["checkpoints"][-1] if session["checkpoints"] else None
        expected_head = last_cp["observed_head"] if last_cp else session["base_sha"]
        git_drift = (observed_branch != session["branch"]) or (observed_head != expected_head)

        return {
            "recovered": True,
            "session_id": session_id,
            "mission_id": session["mission_id"],
            "original_host_id": session["host_id"],
            "resuming_host_id": expected_host_id or session["host_id"],
            "cross_host_continuation": bool(expected_host_id and expected_host_id != session["host_id"]),
            "actor_id": session["actor_id"],
            "grant_ref": session["grant_ref"],
            "chain_verified": True,
            "checkpoint_count": len(session["checkpoints"]),
            "evidence_count": len(session["evidence_receipts"]),
            "last_checkpoint": last_cp,
            "observed_branch": observed_branch,
            "observed_head": observed_head,
            "dirty": dirty,
            "git_drift_detected": git_drift,
            "promotion_authorized": False,
        }

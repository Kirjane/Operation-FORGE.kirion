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
import re
import stat
import subprocess
from pathlib import Path
from typing import Any

from . import fenced_file
from .authority import AuthorityError, is_valid_git_sha
from .canonical_json import canonical_serialize as canonical_json
from .episodic_index import two_pass_redact
from .knowledge import _is_constitutional_target

DANGEROUS_GIT_CONFIG_RE = re.compile(
    r"(?:^\s*(?:fsmonitor|hooksPath|sshCommand|gitProxy|pager|editor|uploadpack|receivepack|credential\.helper|ext\.allow)\s*=|^\s*\[include(?:If\b[^\]]*)?\])",
    re.IGNORECASE | re.MULTILINE,
)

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
    if proc.returncode != 0:
        raise AuthorityError(f"GIT_PROBE_FAILED: {' '.join(args)}")
    return proc.stdout.strip()


def _inspect_git_metadata_custody(git_top: Path) -> dict[str, Any]:
    """CR-07: Bind & verify worktree + Git metadata custody (.git, config, refs, objects, HEAD)."""
    if git_top.is_symlink() or (hasattr(git_top, "is_junction") and git_top.is_junction()):
        raise AuthorityError("WORKTREE_SYMLINK_OR_JUNCTION_DENIED")
    wt_st = os.stat(git_top, follow_symlinks=False)
    if not stat.S_ISDIR(wt_st.st_mode):
        raise AuthorityError("WORKTREE_NOT_DIRECTORY")
    git_entry = git_top / ".git"
    if git_entry.is_symlink() or (hasattr(git_entry, "is_junction") and git_entry.is_junction()):
        raise AuthorityError("GIT_DIR_SYMLINK_DENIED")
    ge_st = os.stat(git_entry, follow_symlinks=False)
    git_dir = git_entry
    if stat.S_ISREG(ge_st.st_mode):
        if ge_st.st_nlink != 1:
            raise AuthorityError("GIT_WORKTREE_POINTER_HARDLINK_DENIED")
        raw = git_entry.read_text(encoding="utf-8").strip()
        if not raw.startswith("gitdir:"):
            raise AuthorityError("GIT_WORKTREE_POINTER_INVALID")
        git_dir = (git_top / raw.split(":", 1)[1].strip()).resolve()
        if git_dir.is_symlink() or (hasattr(git_dir, "is_junction") and git_dir.is_junction()):
            raise AuthorityError("GIT_DIR_SYMLINK_DENIED")
    gd_st = os.stat(git_dir, follow_symlinks=False)
    if not stat.S_ISDIR(gd_st.st_mode):
        raise AuthorityError("GIT_DIR_NOT_DIRECTORY")

    cfg_path = git_dir / "config"
    refs_path = git_dir / "refs"
    obj_path = git_dir / "objects"
    head_path = git_dir / "HEAD"
    for p in (cfg_path, refs_path, obj_path, head_path):
        if p.is_symlink() or (hasattr(p, "is_junction") and p.is_junction()):
            raise AuthorityError(f"GIT_METADATA_SYMLINK_DENIED: {p.name}")
    cfg_st = os.stat(cfg_path, follow_symlinks=False)
    refs_st = os.stat(refs_path, follow_symlinks=False)
    obj_st = os.stat(obj_path, follow_symlinks=False)
    head_st = os.stat(head_path, follow_symlinks=False)
    if not stat.S_ISREG(cfg_st.st_mode) or cfg_st.st_nlink != 1:
        raise AuthorityError("GIT_CONFIG_CUSTODY_INVALID")
    if not stat.S_ISDIR(refs_st.st_mode):
        raise AuthorityError("GIT_REFS_CUSTODY_INVALID")
    if not stat.S_ISDIR(obj_st.st_mode):
        raise AuthorityError("GIT_OBJECTS_CUSTODY_INVALID")
    if not stat.S_ISREG(head_st.st_mode):
        raise AuthorityError("GIT_HEAD_CUSTODY_INVALID")
    cfg_bytes = cfg_path.read_bytes()
    cfg_raw = cfg_bytes.decode("utf-8", errors="replace")
    if DANGEROUS_GIT_CONFIG_RE.search(cfg_raw):
        raise AuthorityError("GIT_CONFIG_DANGEROUS_DIRECTIVE_DENIED")
    cfg_sha256 = hashlib.sha256(cfg_bytes).hexdigest()

    hooks_path = git_dir / "hooks"
    hooks_identity: list[int] | None = None
    if hooks_path.exists() or hooks_path.is_symlink():
        if hooks_path.is_symlink() or (hasattr(hooks_path, "is_junction") and hooks_path.is_junction()):
            raise AuthorityError("GIT_METADATA_SYMLINK_DENIED: hooks")
        hst = os.stat(hooks_path, follow_symlinks=False)
        if not stat.S_ISDIR(hst.st_mode):
            raise AuthorityError("GIT_HOOKS_CUSTODY_INVALID")
        for entry_h in hooks_path.iterdir():
            if not entry_h.name.endswith(".sample"):
                raise AuthorityError(f"LOCAL_REPOSITORY_HOOKS_UNQUALIFIED: {entry_h.name}")
        hooks_identity = list(fenced_file.identity(hst))

    return {
        "worktree_identity": list(fenced_file.identity(wt_st)),
        "git_dir": str(git_dir),
        "git_dir_identity": list(fenced_file.identity(gd_st)),
        "config_identity": list(fenced_file.identity(cfg_st)),
        "config_sha256": cfg_sha256,
        "refs_identity": list(fenced_file.identity(refs_st)),
        "objects_identity": list(fenced_file.identity(obj_st)),
        "hooks_identity": hooks_identity,
        "head_identity": list(fenced_file.identity(head_st)),
    }


def verify_executor_confinement(repo_root: Path, *, require_isolated_executor: bool = False) -> dict[str, Any]:
    """V-NX-05: Source-level executor confinement check matching memory-authority.js."""
    if os.name == "nt" or not hasattr(os, "geteuid"):
        res = {"status": "FIXTURE_UNISOLATED_NON_OPERATIONAL", "isolated": False, "detail": "non_posix_platform"}
        if require_isolated_executor:
            raise AuthorityError(f"OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED: {res['detail']}")
        return res
    euid = os.geteuid()
    uid = os.getuid() if hasattr(os, "getuid") else euid
    if euid == 0 or uid == 0:
        res = {"status": "FIXTURE_UNISOLATED_NON_OPERATIONAL", "isolated": False, "detail": "executor_running_as_root_uid_0"}
        if require_isolated_executor:
            raise AuthorityError(f"OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED: {res['detail']}")
        return res

    meta = _inspect_git_metadata_custody(repo_root)
    git_dir = Path(meta["git_dir"])
    protected = [repo_root, git_dir, git_dir / "config", git_dir / "refs", git_dir / "objects"]
    if (git_dir / "hooks").exists():
        protected.append(git_dir / "hooks")
    for p in protected:
        st = os.stat(p, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode) or st.st_uid != euid or (st.st_mode & 0o077) != 0:
            detail = f"exclusive_0700_0600_owner_violation:{p}"
            if require_isolated_executor:
                raise AuthorityError(f"OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED: {detail}")
            return {"status": "FIXTURE_UNISOLATED_NON_OPERATIONAL", "isolated": False, "detail": detail}

    cur = Path(repo_root.resolve().anchor)
    ancestors = [cur]
    for part in repo_root.resolve().parent.parts[1:]:
        cur = cur / part
        ancestors.append(cur)
    for anc in ancestors:
        st = os.stat(anc, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode) or (st.st_mode & 0o022) != 0 or st.st_uid not in (0, euid):
            detail = f"unsafe_repo_ancestor:{anc}"
            if require_isolated_executor:
                raise AuthorityError(f"OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED: {detail}")
            return {"status": "FIXTURE_UNISOLATED_NON_OPERATIONAL", "isolated": False, "detail": detail}

    return {"status": "EXCLUSIVE_UID_ISOLATED_WORKSPACE", "isolated": True, "detail": None}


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

        raw_wt = Path(worktree_root)
        if raw_wt.is_symlink() or (hasattr(raw_wt, "is_junction") and raw_wt.is_junction()):
            raise AuthorityError("WORKTREE_SYMLINK_OR_JUNCTION_DENIED")
        resolved_wt = raw_wt.resolve()
        if not any(_is_within(resolved_wt, root) for root in self._allowed_roots):
            raise AuthorityError("WORKTREE_OUTSIDE_ALLOWED_ROOTS")

        git_top = Path(_git(resolved_wt, "rev-parse", "--show-toplevel")).resolve()
        if git_top.is_symlink() or (hasattr(git_top, "is_junction") and git_top.is_junction()):
            raise AuthorityError("WORKTREE_SYMLINK_OR_JUNCTION_DENIED")
        if not any(_is_within(git_top, root) for root in self._allowed_roots):
            raise AuthorityError("GIT_TOPLEVEL_OUTSIDE_ALLOWED_ROOTS")

        metadata_custody = _inspect_git_metadata_custody(git_top)
        worktree_identity = metadata_custody["worktree_identity"]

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
            "schema_version": 3,
            "session_id": session_id,
            "mission_id": mission_id,
            "host_id": host_id,
            "actor_id": actor_id.strip(),
            "grant_ref": grant_ref.strip(),
            "worktree_root": str(git_top),
            "worktree_identity": worktree_identity,
            "git_metadata_custody": metadata_custody,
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

    def _verify_worktree_custody(self, session: dict[str, Any]) -> tuple[Path, tuple[int, int]]:
        wt = Path(session["worktree_root"])
        try:
            live = _inspect_git_metadata_custody(wt)
        except OSError as exc:
            raise AuthorityError("WORKTREE_UNREACHABLE") from exc
        expected_wt = list(session.get("worktree_identity") or [])
        if len(expected_wt) != 2 or live["worktree_identity"] != expected_wt:
            raise AuthorityError("WORKTREE_CUSTODY_IDENTITY_CHANGED")
        expected_meta = session.get("git_metadata_custody")
        if isinstance(expected_meta, dict):
            for field in ("git_dir_identity", "config_identity", "config_sha256", "refs_identity", "objects_identity", "hooks_identity"):
                if expected_meta.get(field) != live.get(field):
                    raise AuthorityError(f"GIT_METADATA_CUSTODY_CHANGED: {field}")
        return wt, (live["worktree_identity"][0], live["worktree_identity"][1])

    def _load_session(self, session_id: str) -> dict[str, Any]:
        sf = self._session_file(session_id)
        if not sf.is_file():
            raise AuthorityError(f"UNKNOWN_HOST_SESSION: {session_id}")
        return json.loads(sf.read_text(encoding="utf-8"))

    def validate_effect_scope(self, session_id: str, target_rel_path: str, *, actor_id: str) -> dict[str, Any]:
        """Enforce per-effect write fence inside bound worktree and verify (st_dev, st_ino) custody."""
        session = self._load_session(session_id)
        if actor_id.strip() != session["actor_id"]:
            raise AuthorityError("EFFECT_ACTOR_MISMATCH")
        norm = target_rel_path.replace("\\", "/").lstrip("./")
        if not norm or ".." in norm.split("/") or norm.startswith("/") or ".git" in norm.split("/"):
            raise AuthorityError("EFFECT_PATH_INVALID")
        if _is_constitutional_target(norm):
            raise AuthorityError(f"CONSTITUTIONAL_WRITE_DENIED: {norm}")
        wt, wt_id = self._verify_worktree_custody(session)
        # Walk every path component from worktree root to target to reject symlinks & Windows junctions
        cur = wt
        for part in norm.split("/"):
            cur = cur / part
            if cur.exists() or cur.is_symlink():
                if cur.is_symlink() or (hasattr(cur, "is_junction") and cur.is_junction()):
                    raise AuthorityError("EFFECT_SYMLINK_TARGET_DENIED")
                if not _is_within(cur.resolve(), wt.resolve()):
                    raise AuthorityError("EFFECT_PATH_ESCAPES_WORKTREE")
        abs_target = (wt / norm).resolve()
        if not _is_within(abs_target, wt.resolve()):
            raise AuthorityError("EFFECT_PATH_ESCAPES_WORKTREE")

        allowed = session["allowed_write_paths"]
        permitted = any(
            norm == prefix.rstrip("/") or norm.startswith(prefix.rstrip("/") + "/")
            for prefix in allowed
        )
        if not permitted:
            raise AuthorityError(f"EFFECT_SCOPE_DENIED: {norm}")
        return {
            "permitted": True,
            "session_id": session_id,
            "normalized_path": norm,
            "worktree_root": str(wt),
            "worktree_identity": list(wt_id),
        }

    def confined_write_text(
        self,
        session_id: str,
        target_rel_path: str,
        content: str,
        *,
        actor_id: str,
        create_if_missing: bool = False,
    ) -> dict[str, Any]:
        """Descriptor-confined POSIX write inside the bound worktree (O_NOFOLLOW + dir_fd + fstat custody).

        Fails closed with DESCRIPTOR_CONFINEMENT_UNAVAILABLE on platforms lacking POSIX dir_fd/O_NOFOLLOW
        (e.g. Windows). Reuses Forge's `fenced_file.supported()` and `(st_dev, st_ino)` custody checks
        throughout the entire open-write-fsync sequence to resist TOCTOU symlink and directory swaps.
        """
        if not fenced_file.supported():
            raise AuthorityError("DESCRIPTOR_CONFINEMENT_UNAVAILABLE")

        scope = self.validate_effect_scope(session_id, target_rel_path, actor_id=actor_id)
        session = self._load_session(session_id)
        expected_wt_id = tuple(session["worktree_identity"])
        wt = Path(scope["worktree_root"])
        norm = scope["normalized_path"]
        segments = norm.split("/")
        if not segments or any(seg in ("", ".", "..", ".git") for seg in segments):
            raise AuthorityError("EFFECT_PATH_INVALID")

        _, secrets = two_pass_redact(content)
        if secrets:
            raise AuthorityError(f"CREDENTIAL_DETECTED_IN_CONFINED_WRITE: {','.join(secrets)}")
        payload_bytes = content.encode("utf-8")

        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        open_fds: list[int] = []
        try:
            try:
                root_fd = os.open(wt, dir_flags)
            except OSError as exc:
                raise AuthorityError("WORKTREE_DESCRIPTOR_OPEN_FAILED") from exc
            open_fds.append(root_fd)
            if fenced_file.identity(os.fstat(root_fd)) != expected_wt_id:
                raise AuthorityError("WORKTREE_CUSTODY_IDENTITY_CHANGED")

            parent_fd = root_fd
            for seg in segments[:-1]:
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=parent_fd)
                except OSError as exc:
                    raise AuthorityError(f"CONFINED_DIR_SEGMENT_DENIED: {seg}") from exc
                open_fds.append(next_fd)
                parent_fd = next_fd

            leaf = segments[-1]
            leaf_flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if create_if_missing:
                leaf_flags |= os.O_CREAT
            try:
                file_fd = os.open(leaf, leaf_flags, 0o644, dir_fd=parent_fd)
            except OSError as exc:
                raise AuthorityError(f"CONFINED_FILE_OPEN_DENIED: {leaf}") from exc
            open_fds.append(file_fd)

            opened_st = os.fstat(file_fd)
            named_st = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
            if (
                not stat.S_ISREG(opened_st.st_mode)
                or not stat.S_ISREG(named_st.st_mode)
                or fenced_file.identity(opened_st) != fenced_file.identity(named_st)
                or opened_st.st_nlink != 1
                or named_st.st_nlink != 1
            ):
                raise AuthorityError("CONFINED_TARGET_IDENTITY_OR_LINK_VIOLATION")

            # Re-verify worktree root identity right before mutation
            live_root_st = os.stat(wt, follow_symlinks=False)
            if fenced_file.identity(live_root_st) != expected_wt_id or fenced_file.identity(os.fstat(root_fd)) != expected_wt_id:
                raise AuthorityError("WORKTREE_CUSTODY_IDENTITY_CHANGED")

            os.ftruncate(file_fd, 0)
            os.lseek(file_fd, 0, os.SEEK_SET)
            view = memoryview(payload_bytes)
            while view:
                written = os.write(file_fd, view)
                if written <= 0:
                    raise OSError("short confined write")
                view = view[written:]
            os.fsync(file_fd)
            os.fsync(parent_fd)

            # Post-mutation custody & target-identity check (detects concurrent rename/swap)
            post_root_st = os.stat(wt, follow_symlinks=False)
            post_named_st = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
            post_opened_st = os.fstat(file_fd)
            if (
                fenced_file.identity(post_root_st) != expected_wt_id
                or fenced_file.identity(post_named_st) != fenced_file.identity(post_opened_st)
                or post_opened_st.st_nlink != 1
            ):
                raise AuthorityError("CONFINED_TARGET_SWAPPED_DURING_WRITE")

            return {
                "written": True,
                "confinement": "POSIX_DIR_FD_O_NOFOLLOW",
                "session_id": session_id,
                "normalized_path": norm,
                "bytes": len(payload_bytes),
                "sha256": hashlib.sha256(payload_bytes).hexdigest(),
                "file_identity": list(fenced_file.identity(post_opened_st)),
                "worktree_identity": list(expected_wt_id),
            }
        finally:
            for fd in reversed(open_fds):
                try:
                    os.close(fd)
                except OSError:
                    pass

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
        wt, _ = self._verify_worktree_custody(session)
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

        wt, _ = self._verify_worktree_custody(session)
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

        wt, _ = self._verify_worktree_custody(session)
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

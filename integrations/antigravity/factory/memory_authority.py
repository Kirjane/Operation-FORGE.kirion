"""Unified Python Ed25519 Memory & Proposal Authority Verifier.

Single normative authority verification contract for Python, matching
`second-brain/tools/harness/lib/memory-authority.js` across:
- Root Trust Anchor loading and full '/' -> leaf ancestor-chain OS custody verification
- Single stateless short-lived External Freshness Reference (`FORGE-V3-FRESHNESS-REFERENCE`)
- Operational SQLite state-directory & sidecar custody verification
- Git metadata custody (raw-byte `.git/config` SHA-256, hooks, refs, objects, inodes)
- Executor confinement verification
- Canonical record certificate verification & governed proposal disposition grant verification

VERIFICATION-ONLY MODULE: holds ZERO private-key signing or key-generation routines.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import time
from pathlib import Path
from typing import Any

from . import fenced_file
from .authority import AuthorityError
from .canonical_json import DOMAIN_TAGS, canonical_serialize, parse_strict_json
from .ed25519_verify import (
    public_key_fingerprint_sha256,
    validate_ed25519_public_key_hex,
    verify_domain_payload_ed25519,
)
from .replay_ledger import ReplayLedger

HEX64_RE = re.compile(r"^[a-f0-9]{64}\Z")
HEX128_RE = re.compile(r"^[a-f0-9]{128}\Z")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
NONCE_RE = re.compile(r"^[A-Za-z0-9._-]{16,128}\Z")
ACTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{1,127}\Z")
DANGEROUS_GIT_CONFIG_RE = re.compile(
    r"(?:^\s*(?:fsmonitor|hooksPath|sshCommand|gitProxy|pager|editor|uploadpack|receivepack|credential\.helper|ext\.allow)\s*=|^\s*\[include(?:If\b[^\]]*)?\])",
    re.IGNORECASE | re.MULTILINE,
)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def expected_deterministic_source_url(repository: str, issue: Any, comment: Any) -> str:
    return f"https://github.com/{str(repository).lower()}/issues/{issue}#issuecomment-{comment}"


def assert_no_symlink_components(target: Path) -> Path:
    raw = Path(target)
    resolved = raw.resolve(strict=True)
    cur = Path(raw.anchor) if raw.is_absolute() else Path.cwd()
    parts = raw.parts[1:] if raw.is_absolute() else raw.parts
    for part in parts:
        cur = cur / part
        if cur.is_symlink() or (hasattr(cur, "is_junction") and cur.is_junction()):
            raise ValueError(f"SYMLINK_OR_JUNCTION_DENIED: {target}")
    if os.name != "nt" and str(resolved) != str(raw.absolute()):
        raise ValueError(f"SYMLINK_OR_JUNCTION_DENIED: {target}")
    return resolved


def classify_anchor_ancestor_isolation(safe_path: Path) -> tuple[str, str | None]:
    """Full '/' -> leaf ancestor-chain OS custody check matching memory-authority.js."""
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
        if os.access(seg, os.W_OK):
            return "FIXTURE_SHARED_UID_NON_OPERATIONAL", f"effectively_writable:{seg}"

    return "ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID", None


def inspect_git_metadata_custody(repo_root: Path) -> dict[str, Any]:
    """Inspect worktree + Git metadata custody using raw-byte `.git/config` SHA-256 (matching Node)."""
    safe_root = assert_no_symlink_components(Path(repo_root))
    wt_st = os.stat(safe_root, follow_symlinks=False)
    if not stat.S_ISDIR(wt_st.st_mode):
        raise ValueError("WORKTREE_NOT_DIRECTORY")

    git_entry = safe_root / ".git"
    if git_entry.is_symlink() or (hasattr(git_entry, "is_junction") and git_entry.is_junction()):
        raise ValueError("GIT_DIR_SYMLINK_DENIED")
    ge_st = os.stat(git_entry, follow_symlinks=False)
    git_dir = git_entry
    if stat.S_ISREG(ge_st.st_mode):
        if ge_st.st_nlink != 1:
            raise ValueError("GIT_WORKTREE_POINTER_HARDLINK_DENIED")
        raw = git_entry.read_text(encoding="utf-8").strip()
        if not raw.startswith("gitdir:"):
            raise ValueError("GIT_WORKTREE_POINTER_INVALID")
        git_dir = assert_no_symlink_components((safe_root / raw.split(":", 1)[1].strip()).resolve())
    gd_st = os.stat(git_dir, follow_symlinks=False)
    if not stat.S_ISDIR(gd_st.st_mode):
        raise ValueError("GIT_DIR_NOT_DIRECTORY")

    cfg_path = assert_no_symlink_components(git_dir / "config")
    refs_path = assert_no_symlink_components(git_dir / "refs")
    obj_path = assert_no_symlink_components(git_dir / "objects")
    head_path = assert_no_symlink_components(git_dir / "HEAD")
    cfg_st = os.stat(cfg_path, follow_symlinks=False)
    refs_st = os.stat(refs_path, follow_symlinks=False)
    obj_st = os.stat(obj_path, follow_symlinks=False)
    head_st = os.stat(head_path, follow_symlinks=False)
    if not stat.S_ISREG(cfg_st.st_mode) or cfg_st.st_nlink != 1:
        raise ValueError("GIT_CONFIG_CUSTODY_INVALID")
    if not stat.S_ISDIR(refs_st.st_mode):
        raise ValueError("GIT_REFS_CUSTODY_INVALID")
    if not stat.S_ISDIR(obj_st.st_mode):
        raise ValueError("GIT_OBJECTS_CUSTODY_INVALID")
    if not stat.S_ISREG(head_st.st_mode):
        raise ValueError("GIT_HEAD_CUSTODY_INVALID")

    cfg_bytes = cfg_path.read_bytes()
    cfg_raw = cfg_bytes.decode("utf-8", errors="replace")
    if DANGEROUS_GIT_CONFIG_RE.search(cfg_raw):
        raise ValueError("GIT_CONFIG_DANGEROUS_DIRECTIVE_DENIED")
    cfg_sha256 = hashlib.sha256(cfg_bytes).hexdigest()

    hooks_path = git_dir / "hooks"
    hooks_ino: str | None = None
    hooks_identity: list[int] | None = None
    if hooks_path.exists() or hooks_path.is_symlink():
        assert_no_symlink_components(hooks_path)
        hst = os.stat(hooks_path, follow_symlinks=False)
        if not stat.S_ISDIR(hst.st_mode):
            raise ValueError("GIT_HOOKS_CUSTODY_INVALID")
        for entry_h in hooks_path.iterdir():
            if not entry_h.name.endswith(".sample"):
                raise ValueError(f"LOCAL_REPOSITORY_HOOKS_UNQUALIFIED: {entry_h.name}")
        hooks_ino = str(hst.st_ino)
        hooks_identity = list(fenced_file.identity(hst))

    return {
        "repo_root": str(safe_root),
        "git_dir": str(git_dir),
        "dev": str(wt_st.st_dev),
        "ino": str(wt_st.st_ino),
        "git_dir_dev": str(gd_st.st_dev),
        "git_dir_ino": str(gd_st.st_ino),
        "config_ino": str(cfg_st.st_ino),
        "config_sha256": cfg_sha256,
        "refs_ino": str(refs_st.st_ino),
        "objects_ino": str(obj_st.st_ino),
        "head_ino": str(head_st.st_ino),
        "hooks_ino": hooks_ino,
        "worktree_identity": list(fenced_file.identity(wt_st)),
        "git_dir_identity": list(fenced_file.identity(gd_st)),
        "config_identity": list(fenced_file.identity(cfg_st)),
        "refs_identity": list(fenced_file.identity(refs_st)),
        "objects_identity": list(fenced_file.identity(obj_st)),
        "head_identity": list(fenced_file.identity(head_st)),
        "hooks_identity": hooks_identity,
    }


def verify_executor_confinement(repo_root: Path, *, require_isolated_executor: bool = False) -> dict[str, Any]:
    """Source-level executor confinement check matching memory-authority.js."""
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

    meta = inspect_git_metadata_custody(repo_root)
    safe_root = Path(meta["repo_root"])
    git_dir = Path(meta["git_dir"])
    protected = [safe_root, git_dir, git_dir / "config", git_dir / "refs", git_dir / "objects"]
    if (git_dir / "hooks").exists():
        protected.append(git_dir / "hooks")
    for p in protected:
        st = os.stat(p, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode) or st.st_uid != euid or (st.st_mode & 0o077) != 0:
            detail = f"exclusive_0700_0600_owner_violation:{p}"
            if require_isolated_executor:
                raise AuthorityError(f"OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED: {detail}")
            return {"status": "FIXTURE_UNISOLATED_NON_OPERATIONAL", "isolated": False, "detail": detail}

    cur = Path(safe_root.anchor)
    ancestors = [cur]
    for part in safe_root.parent.parts[1:]:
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


def compute_revocation_list_hash(bundle: dict[str, Any]) -> str:
    return sha256_text(canonical_serialize({
        "revoked_actors": sorted({str(a).lower() for a in (bundle.get("revoked_actors") or [])}),
        "revoked_grants": sorted(set(bundle.get("revoked_grants") or [])),
        "revoked_keys": sorted(set(bundle.get("revoked_keys") or [])),
        "revoked_nonces": sorted(set(bundle.get("revoked_nonces") or [])),
        "revoked_records": sorted(set(bundle.get("revoked_records") or [])),
    }))


def validate_enrolled_keys_and_separation(bundle: dict[str, Any], root_pub: str) -> None:
    keys = bundle.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError("TRUST_BUNDLE_NO_KEYS")
    seen_kids: set[str] = set()
    seen_pubs: dict[str, str] = {}
    for k in keys:
        if not isinstance(k, dict):
            raise ValueError("KEY_ENTRY_INVALID")
        kid = str(k.get("key_id") or "").strip()
        actor = str(k.get("actor_id") or "").strip()
        pub = str(k.get("public_key_hex") or "")
        roles_raw = k.get("roles")
        if not kid or kid in seen_kids:
            raise ValueError(f"DUPLICATE_OR_INVALID_KEY_ID: {kid}")
        if not ACTOR_RE.fullmatch(actor):
            raise ValueError(f"KEY_ACTOR_INVALID: {kid}")
        if not isinstance(roles_raw, list) or not roles_raw:
            raise ValueError(f"KEY_ROLES_INVALID: {kid}")
        roles = set(roles_raw)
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


class MemoryAuthorityVerifier:
    """Single authoritative Python verifier matching `memory-authority.js` under one normative V3 contract."""

    def __init__(
        self,
        *,
        root_trust_anchor_path: Path,
        trust_bundle_path: Path,
        state_dir: Path,
        freshness_reference_path: Path | None = None,
        require_operational_authority: bool = False,
        allow_fixture_trust: bool = False,
    ) -> None:
        if not root_trust_anchor_path:
            raise ValueError("ROOT_TRUST_ANCHOR_FILE_REQUIRED")
        if not trust_bundle_path:
            raise ValueError("TRUST_BUNDLE_FILE_REQUIRED")
        if not state_dir:
            raise ValueError("AUTHORITY_LEDGER_STATE_DIR_REQUIRED")
        self.root_trust_anchor_path = assert_no_symlink_components(Path(root_trust_anchor_path))
        self.trust_bundle_path = assert_no_symlink_components(Path(trust_bundle_path))
        self.freshness_reference_path = (
            assert_no_symlink_components(Path(freshness_reference_path))
            if freshness_reference_path is not None
            else None
        )
        self.require_operational_authority = bool(require_operational_authority)
        self.allow_fixture_trust = bool(allow_fixture_trust)
        self.replay_ledger = ReplayLedger(Path(state_dir))

    def load_verified_root_anchor(self) -> dict[str, Any]:
        safe_anchor = assert_no_symlink_components(self.root_trust_anchor_path)
        ast = os.stat(safe_anchor, follow_symlinks=False)
        if not stat.S_ISREG(ast.st_mode) or ast.st_nlink != 1:
            raise ValueError("ROOT_TRUST_ANCHOR_CUSTODY_INVALID")
        trust_anchor_isolation, failing_ancestor = classify_anchor_ancestor_isolation(safe_anchor)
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
        op_fps_list = anchor.get("operational_root_fingerprints") or []
        fix_fps_list = anchor.get("fixture_root_fingerprints") or []
        for fp in [*op_fps_list, *fix_fps_list]:
            if not isinstance(fp, str) or not HEX64_RE.fullmatch(fp):
                raise ValueError("ROOT_TRUST_ANCHOR_FINGERPRINT_INVALID")
        op_fps = set(op_fps_list)
        fix_fps = set(fix_fps_list)
        if op_fps & fix_fps:
            raise ValueError("ROOT_TRUST_ANCHOR_OVERLAPPING_FINGERPRINTS")
        return {
            **anchor,
            "max_freshness_window_ms": max_freshness_window_ms,
            "operational_set": op_fps,
            "fixture_set": fix_fps,
            "trust_anchor_isolation": trust_anchor_isolation,
            "trust_anchor_isolation_failing_ancestor": failing_ancestor,
        }

    def load_verified_trust_bundle(self) -> dict[str, Any]:
        anchor = self.load_verified_root_anchor()
        safe_bundle = assert_no_symlink_components(self.trust_bundle_path)
        bst = os.stat(safe_bundle, follow_symlinks=False)
        if not stat.S_ISREG(bst.st_mode) or bst.st_nlink != 1:
            raise ValueError("TRUST_BUNDLE_CUSTODY_INVALID")
        envelope = parse_strict_json(safe_bundle.read_text(encoding="utf-8"))
        if not isinstance(envelope, dict):
            raise ValueError("TRUST_BUNDLE_VERSION_INVALID")
        payload = envelope.get("payload")
        if not isinstance(payload, dict) or payload.get("version") != 3:
            raise ValueError("TRUST_BUNDLE_VERSION_INVALID")

        root_pub = str(envelope.get("root_public_key_hex") or "")
        root_fp = public_key_fingerprint_sha256(root_pub)
        trust_mode = payload.get("trust_mode")
        if trust_mode == "EXTERNAL_OPERATIONAL_KEYRING":
            if anchor["trust_anchor_isolation"] != "ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID":
                raise ValueError(
                    f"OPERATIONAL_TRUST_ANCHOR_NOT_ISOLATED_FROM_EXECUTOR: {anchor['trust_anchor_isolation_failing_ancestor']}"
                )
            if root_fp not in anchor["operational_set"]:
                raise ValueError("OPERATIONAL_ROOT_TRUST_ANCHOR_MISMATCH")
        elif trust_mode == "FIXTURE_TEST_KEYRING":
            if self.require_operational_authority:
                raise ValueError("OPERATIONAL_AUTHORITY_REQUIRED_FIXTURE_KEYRING_REJECTED")
            if not self.allow_fixture_trust:
                raise ValueError("FIXTURE_TRUST_NOT_ENABLED")
            if root_fp not in anchor["fixture_set"]:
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
        min_epoch = anchor["minimum_policy_epoch"]
        if type(bundle_epoch) is not int or bundle_epoch < min_epoch:
            raise ValueError(f"ANCHOR_POLICY_EPOCH_ROLLBACK_REJECTED: bundle={bundle_epoch} anchor_min={min_epoch}")

        validate_enrolled_keys_and_separation(payload, root_pub)
        policy_digest_sha256 = sha256_text(canonical_serialize(payload))
        rev_hash = compute_revocation_list_hash(payload)

        state_custody = self.replay_ledger.verify_state_custody(
            require_isolated_state=(trust_mode == "EXTERNAL_OPERATIONAL_KEYRING"),
        )
        self.replay_ledger.verify_and_record_policy_revision(bundle_epoch, policy_digest_sha256, min_epoch)

        if "freshness_checkpoint" in envelope:
            raise ValueError("LEGACY_FRESHNESS_CHECKPOINT_RETIRED: use stateless short-lived freshness_reference")

        require_ext_for_read = (
            trust_mode == "EXTERNAL_OPERATIONAL_KEYRING"
            or anchor.get("require_external_freshness") is True
        )
        require_ext_for_mutation = (
            require_ext_for_read
            or anchor.get("require_external_freshness_for_mutation") is True
        )

        current_freshness_verified = False
        rev_scope = "OFFLINE_SIGNATURE_AND_PINNED_EPOCH_ONLY"
        external_freshness: dict[str, Any] | None = None
        if self.freshness_reference_path is not None:
            safe_ref = assert_no_symlink_components(self.freshness_reference_path)
            if trust_mode == "EXTERNAL_OPERATIONAL_KEYRING":
                ref_iso, ref_fail = classify_anchor_ancestor_isolation(safe_ref)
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
            if (
                type(ref_p.get("issued_at")) is not int
                or type(ref_p.get("expires_at")) is not int
                or ref_p["issued_at"] > now_ms
                or ref_p["expires_at"] <= now_ms
            ):
                raise ValueError("EXTERNAL_FRESHNESS_STALE_OR_EXPIRED")
            if ref_p["expires_at"] - ref_p["issued_at"] > anchor["max_freshness_window_ms"]:
                raise ValueError("EXTERNAL_FRESHNESS_WINDOW_EXCEEDED")
            if (
                ref_p.get("policy_epoch") != bundle_epoch
                or ref_p.get("policy_digest_sha256") != policy_digest_sha256
                or ref_p.get("revocation_list_sha256") != rev_hash
            ):
                raise ValueError("EXTERNAL_FRESHNESS_POLICY_MISMATCH")
            wm = ref_p.get("grant_issued_not_before_ms")
            if type(wm) is not int or wm < 1 or wm > ref_p["issued_at"]:
                raise ValueError("EXTERNAL_FRESHNESS_WATERMARK_REQUIRED")
            external_freshness = ref_p
            current_freshness_verified = True
            rev_scope = "EXTERNAL_FRESHNESS_REFERENCE_VERIFIED"
        elif require_ext_for_read:
            raise ValueError("EXTERNAL_FRESHNESS_REFERENCE_REQUIRED")

        freshness_state = (
            "EXTERNALLY_FRESH_WITHIN_WINDOW"
            if external_freshness is not None
            else "HISTORICALLY_AUTHENTIC_UNVERIFIED_FRESHNESS"
        )
        genuine_operational = (
            trust_mode == "EXTERNAL_OPERATIONAL_KEYRING"
            and anchor["trust_anchor_isolation"] == "ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID"
            and state_custody["isolated"] is True
            and freshness_state == "EXTERNALLY_FRESH_WITHIN_WINDOW"
        )
        trust_assessment = {
            "cryptographic_signature_valid": True,
            "policy_time_window_valid": True,
            "current_policy_freshness_verified": current_freshness_verified,
            "external_freshness_verified": external_freshness is not None,
            "freshness_state": freshness_state,
            "local_state_custody": state_custody["status"],
            "local_state_authoritative": False,
            "genuine_operational_authority_established": genuine_operational,
            "trust_mode": trust_mode,
            "trust_anchor_isolation": anchor["trust_anchor_isolation"],
            "policy_epoch": bundle_epoch,
            "policy_digest_sha256": policy_digest_sha256,
        }
        return {
            **payload,
            "_anchor": anchor,
            "_root_public_key_hex": root_pub,
            "_root_fingerprint": root_fp,
            "_policy_digest_sha256": policy_digest_sha256,
            "_revocation_verification_scope": rev_scope,
            "_external_freshness": external_freshness,
            "_require_external_freshness_for_read": require_ext_for_read,
            "_require_external_freshness_for_mutation": require_ext_for_mutation,
            "_state_custody": state_custody,
            "_trust_assessment": trust_assessment,
        }

    @staticmethod
    def resolve_key(bundle: dict[str, Any], key_id: str, required_role: str) -> dict[str, Any]:
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("KEY_ID_REQUIRED")
        if key_id in set(bundle.get("revoked_keys") or []):
            raise ValueError(f"KEY_REVOKED: {key_id}")
        entry = next((k for k in bundle.get("keys") or [] if k.get("key_id") == key_id), None)
        if entry is None or entry.get("revoked") is True:
            raise ValueError(f"KEY_UNAUTHORIZED_OR_REVOKED: {key_id}")
        revoked_actors = {str(a).lower() for a in (bundle.get("revoked_actors") or [])}
        if str(entry.get("actor_id", "")).lower() in revoked_actors:
            raise ValueError(f"ACTOR_REVOKED: {entry.get('actor_id')}")
        if required_role and required_role not in (entry.get("roles") or []):
            raise ValueError(f"KEY_ROLE_UNAUTHORIZED: {key_id}")
        validate_ed25519_public_key_hex(entry["public_key_hex"])
        return entry

    def resolve_bound_worktree(self, repo_root: Path, repository: str) -> dict[str, Any]:
        if not isinstance(repository, str) or not REPO_RE.fullmatch(repository):
            raise ValueError("INVALID_REPOSITORY")
        bundle = self.load_verified_trust_bundle()
        root = assert_no_symlink_components(Path(repo_root))
        repo_l = repository.lower()
        bindings = [
            b
            for b in (bundle.get("repo_bindings") or [])
            if b.get("revoked") is not True and str(b.get("repository", "")).lower() == repo_l
        ]
        if len(bindings) != 1:
            raise ValueError(f"REPO_WORKTREE_BINDING_MISSING_OR_AMBIGUOUS: {repo_l}")
        binding = bindings[0]
        bound_root = assert_no_symlink_components(Path(binding["repo_root"]))
        if os.name == "nt":
            if str(bound_root).lower() != str(root).lower():
                raise ValueError("REPO_WORKTREE_BINDING_MISMATCH")
        else:
            if str(bound_root) != str(root):
                raise ValueError("REPO_WORKTREE_BINDING_MISMATCH")

        custody = inspect_git_metadata_custody(root)
        checks = [
            ("expected_dev", custody["dev"], "REPO_CUSTODY_DEVICE_MISMATCH"),
            ("expected_ino", custody["ino"], "REPO_CUSTODY_INODE_MISMATCH"),
            ("expected_git_dir_ino", custody["git_dir_ino"], "REPO_GIT_DIR_CUSTODY_MISMATCH"),
            ("expected_config_ino", custody["config_ino"], "GIT_CONFIG_CUSTODY_MISMATCH"),
            ("expected_refs_ino", custody["refs_ino"], "GIT_REFS_CUSTODY_MISMATCH"),
            ("expected_objects_ino", custody["objects_ino"], "GIT_OBJECTS_CUSTODY_MISMATCH"),
        ]
        for key, actual, err_code in checks:
            if os.name != "nt" and binding.get(key) is None:
                raise ValueError(f"POSIX_GIT_METADATA_CUSTODY_REQUIRED: {key}")
            if binding.get(key) is not None and str(binding[key]) != actual:
                raise ValueError(err_code)
        if binding.get("expected_config_sha256") is not None and binding["expected_config_sha256"] != custody["config_sha256"]:
            raise ValueError("GIT_CONFIG_DIGEST_CUSTODY_MISMATCH")
        if binding.get("expected_hooks_ino") is not None and custody["hooks_ino"] != str(binding["expected_hooks_ino"]):
            raise ValueError("GIT_HOOKS_CUSTODY_MISMATCH")

        return {
            "repository": repo_l,
            "repo_root": custody["repo_root"],
            "git_dir": custody["git_dir"],
            "custody": custody,
            "binding": binding,
            "bundle": bundle,
            "trust_mode": bundle["trust_mode"],
            "operational_authority_established": bundle["_trust_assessment"]["genuine_operational_authority_established"],
            "revocation_verification_scope": bundle["_revocation_verification_scope"],
            "trust_assessment": bundle["_trust_assessment"],
        }

    def get_lineage_checkpoint(self, bundle: dict[str, Any], repository: str, target_subdir: str) -> dict[str, Any] | None:
        raw_cp = ((bundle.get("lineage_checkpoints") or {}).get(repository.lower()) or {}).get(target_subdir)
        if raw_cp is None:
            return None
        if not isinstance(raw_cp, dict):
            raise ValueError("LINEAGE_CHECKPOINT_SCHEMA_INVALID")
        prefix_seq = raw_cp.get("prefix_seq")
        prefix_head = raw_cp.get("prefix_head_sha256")
        if type(prefix_seq) is not int or prefix_seq < 0 or not isinstance(prefix_head, str) or not HEX64_RE.fullmatch(prefix_head):
            raise ValueError("LINEAGE_CHECKPOINT_SCHEMA_INVALID")
        return {"prefix_seq": prefix_seq, "prefix_head_sha256": prefix_head}

    def get_external_freshness_lineage_floor(
        self,
        bundle: dict[str, Any],
        repository: str,
        target_subdir: str = "memory",
        *,
        require_when_external_fresh: bool = False,
    ) -> dict[str, Any] | None:
        ext = bundle.get("_external_freshness")
        must_require = require_when_external_fresh or bundle.get("_require_external_freshness_for_read") is True
        if ext is None:
            if must_require:
                raise ValueError(f"EXTERNAL_FRESHNESS_LINEAGE_FLOOR_REQUIRED: repo={repository.lower()} subdir={target_subdir}")
            return None
        repo_floors = (ext.get("lineage_floors") or {}).get(repository.lower()) if isinstance(ext.get("lineage_floors"), dict) else None
        f = repo_floors.get(target_subdir) if isinstance(repo_floors, dict) else None
        if (
            not isinstance(f, dict)
            or type(f.get("min_seq")) is not int
            or f["min_seq"] < 0
            or not isinstance(f.get("min_head_sha256"), str)
            or not HEX64_RE.fullmatch(f["min_head_sha256"])
        ):
            raise ValueError(f"EXTERNAL_FRESHNESS_LINEAGE_FLOOR_REQUIRED: repo={repository.lower()} subdir={target_subdir}")
        return {"min_seq": f["min_seq"], "min_head_sha256": f["min_head_sha256"]}

    def get_constitutional_manifest(self, bundle: dict[str, Any], repository: str) -> dict[str, Any] | None:
        manifests = bundle.get("constitutional_manifests")
        if not isinstance(manifests, dict):
            return None
        m = manifests.get(repository.lower())
        return m if isinstance(m, dict) else None

    def get_external_constitutional_pin(
        self,
        bundle: dict[str, Any],
        repository: str,
        *,
        require_when_external_fresh: bool = False,
        has_protected_manifest: bool = True,
    ) -> dict[str, Any] | None:
        ext = bundle.get("_external_freshness")
        repo_l = repository.lower()
        must_require = require_when_external_fresh or bundle.get("_require_external_freshness_for_read") is True
        if ext is None:
            if must_require:
                raise ValueError(f"EXTERNAL_FRESHNESS_CONSTITUTIONAL_PIN_REQUIRED: repo={repo_l}")
            return None
        raw_pins = ext.get("constitutional_pins")
        has_entry = isinstance(raw_pins, dict) and repo_l in raw_pins
        if not has_protected_manifest:
            if has_entry:
                raise ValueError(f"CONSTITUTIONAL_MANIFEST_REQUIRED_BY_FRESHNESS_PIN: repo={repo_l}")
            if must_require:
                raise ValueError(f"CONSTITUTIONAL_MANIFEST_REQUIRED_FOR_OPERATIONAL_TRUST: repo={repo_l}")
            return None
        p = raw_pins[repo_l] if has_entry else None
        if (
            not isinstance(p, dict)
            or type(p.get("manifest_version")) is not int
            or p["manifest_version"] < 1
            or not isinstance(p.get("manifest_sha256"), str)
            or not HEX64_RE.fullmatch(p["manifest_sha256"])
        ):
            raise ValueError(f"EXTERNAL_FRESHNESS_CONSTITUTIONAL_PIN_REQUIRED: repo={repo_l}")
        return dict(p)

    def verify_canonical_record_certificate(
        self,
        bundle: dict[str, Any],
        rec: dict[str, Any],
        *,
        expected_repo: str,
        expected_subdir: str,
    ) -> bool:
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

        issuer_key = self.resolve_key(bundle, g.get("issuer_key_id", ""), "AuthorityIssuer")
        reviewer_key = self.resolve_key(bundle, g.get("reviewer_key_id", ""), "Reviewer")
        att_key = self.resolve_key(bundle, att_p.get("attester_key_id", ""), "SourceAttester")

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
        if (
            not author_l
            or reviewer_key["actor_id"].lower() == author_l
            or issuer_key["actor_id"].lower() == author_l
            or att_key["actor_id"].lower() == author_l
        ):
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
        derived_url = expected_deterministic_source_url(rec["repository"], src.get("issue"), src.get("comment"))
        if src.get("url") != derived_url:
            raise ValueError(f"CANONICAL_SOURCE_URL_TAMPERED: {rec.get('id')}")
        if rec.get("base_sha_at_promotion") != g.get("expected_base_sha"):
            raise ValueError(f"CANONICAL_BASE_SHA_PROVENANCE_MISMATCH: {rec.get('id')}")
        if rec.get("target_subdir") != g.get("target_subdir"):
            raise ValueError(f"CANONICAL_TARGET_SUBDIR_MISMATCH: {rec.get('id')}")
        if g.get("approved_at") and rec.get("promoted_at") != g.get("approved_at"):
            raise ValueError(f"CANONICAL_PROMOTED_AT_MISMATCH: {rec.get('id')}")

        expected_body_sha = sha256_text(canonical_serialize({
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

    def verify_proposal_grant(
        self,
        envelope: dict[str, Any],
        *,
        expected_proposal_id: str,
        expected_proposal_sha256: str,
        immutable_author_id: str,
        consume_nonce: bool = True,
    ) -> dict[str, Any]:
        """Verify an Ed25519 proposal disposition grant under the single root-anchored V3 contract."""
        try:
            bundle = self.load_verified_trust_bundle()
        except ValueError as exc:
            raise AuthorityError(str(exc)) from exc

        if bundle.get("_require_external_freshness_for_mutation") is True:
            if bundle["_trust_assessment"]["freshness_state"] != "EXTERNALLY_FRESH_WITHIN_WINDOW":
                raise AuthorityError(
                    f"EXTERNAL_FRESHNESS_REQUIRED_FOR_MUTATION: state={bundle['_trust_assessment']['freshness_state']}"
                )

        if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict):
            raise AuthorityError("SIGNED_GRANT_ENVELOPE_REQUIRED")

        payload = envelope["payload"]
        if payload.get("version") != 3:
            raise AuthorityError("GRANT_VERSION_INVALID")

        issuer_key_id = str(payload.get("issuer_key_id") or envelope.get("issuer_key_id") or "").strip()
        reviewer_key_id = str(payload.get("reviewer_key_id") or envelope.get("reviewer_key_id") or "").strip()
        issuer_sig = str(envelope.get("issuer_signature") or envelope.get("issuer_signature_hex") or "").strip()
        reviewer_sig = str(envelope.get("reviewer_signature") or envelope.get("reviewer_signature_hex") or "").strip()

        try:
            issuer_entry = self.resolve_key(bundle, issuer_key_id, "AuthorityIssuer")
            reviewer_entry = self.resolve_key(bundle, reviewer_key_id, "Reviewer")
        except ValueError as exc:
            raise AuthorityError(str(exc)) from exc

        if (
            issuer_entry["key_id"] == reviewer_entry["key_id"]
            or issuer_entry["public_key_hex"] == reviewer_entry["public_key_hex"]
            or issuer_entry["actor_id"].lower() == reviewer_entry["actor_id"].lower()
        ):
            raise AuthorityError("ISSUER_REVIEWER_SEPARATION_VIOLATED")

        if not HEX128_RE.fullmatch(issuer_sig) or not verify_domain_payload_ed25519(
            DOMAIN_TAGS["PROPOSAL_GRANT"], payload, issuer_sig, issuer_entry["public_key_hex"]
        ):
            raise AuthorityError("SIGNED_GRANT_ISSUER_SIGNATURE_INVALID")
        if not HEX128_RE.fullmatch(reviewer_sig) or not verify_domain_payload_ed25519(
            DOMAIN_TAGS["PROPOSAL_GRANT"], payload, reviewer_sig, reviewer_entry["public_key_hex"]
        ):
            raise AuthorityError("SIGNED_GRANT_REVIEWER_SIGNATURE_INVALID")

        grant_epoch = payload.get("policy_epoch")
        if type(grant_epoch) is not int or grant_epoch < bundle["policy_epoch"]:
            raise AuthorityError("GRANT_STALE_POLICY_EPOCH")

        # D-08: Standardize signed timestamps on epoch milliseconds across Node and Python!
        now_ms = int(time.time() * 1000)
        issued_at = payload.get("issued_at")
        expires_at = payload.get("expires_at")
        if type(issued_at) is not int or type(expires_at) is not int or issued_at > now_ms or expires_at <= now_ms:
            raise AuthorityError("GRANT_EXPIRED_OR_INVALID_TIME")

        ext = bundle.get("_external_freshness")
        if ext is not None and issued_at < ext["grant_issued_not_before_ms"]:
            raise AuthorityError(
                f"GRANT_ISSUED_BEFORE_FRESHNESS_WATERMARK: issued_at={issued_at} not_before={ext['grant_issued_not_before_ms']}"
            )

        grant_ref = str(payload.get("grant_ref") or "").strip()
        nonce = str(payload.get("nonce") or "").strip()
        if not grant_ref or payload.get("revoked") is True or grant_ref in set(bundle.get("revoked_grants") or []):
            raise AuthorityError(f"GRANT_REVOKED: {grant_ref}")
        if not NONCE_RE.fullmatch(nonce) or nonce in set(bundle.get("revoked_nonces") or []):
            raise AuthorityError("GRANT_NONCE_INVALID_OR_REVOKED")

        if payload.get("proposal_id") != expected_proposal_id:
            raise AuthorityError("GRANT_PROPOSAL_ID_MISMATCH")
        if payload.get("proposal_sha256") != expected_proposal_sha256:
            raise AuthorityError("GRANT_PAYLOAD_MISMATCH")

        grant_author = str(payload.get("author_id") or "").strip()
        if not immutable_author_id or grant_author.lower() != immutable_author_id.strip().lower():
            raise AuthorityError("GRANT_AUTHOR_MISMATCH")
        if str(payload.get("issuer_id") or "").strip() != issuer_entry["actor_id"]:
            raise AuthorityError("ISSUER_ACTOR_KEY_MISMATCH")
        if str(payload.get("reviewer_id") or "").strip() != reviewer_entry["actor_id"]:
            raise AuthorityError("REVIEWER_ACTOR_KEY_MISMATCH")
        if (
            reviewer_entry["actor_id"].lower() == immutable_author_id.strip().lower()
            or issuer_entry["actor_id"].lower() == immutable_author_id.strip().lower()
        ):
            raise AuthorityError("SELF_APPROVAL_DENIED")

        if self.replay_ledger.has_consumed_nonce(nonce):
            raise AuthorityError(f"GRANT_REPLAY_DETECTED: nonce={nonce}")
        if consume_nonce:
            try:
                self.replay_ledger.consume_nonce(
                    nonce,
                    grant_ref,
                    "PROPOSAL_DISPOSITION",
                    min_epoch=bundle["policy_epoch"],
                    grant_epoch=grant_epoch,
                )
            except ValueError as exc:
                raise AuthorityError(str(exc)) from exc

        return {
            **payload,
            "issuer_id": issuer_entry["actor_id"],
            "reviewer_id": reviewer_entry["actor_id"],
            "issuer_key_id": issuer_entry["key_id"],
            "reviewer_key_id": reviewer_entry["key_id"],
            "trust_mode": bundle["trust_mode"],
            "operational_authority_established": bundle["_trust_assessment"]["genuine_operational_authority_established"],
            "trust_assessment": bundle["_trust_assessment"],
        }

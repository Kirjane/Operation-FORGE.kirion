"""F14 — Knowledge management, Forge/Second Brain Crosswalk translation, instrumented metrics, and lesson proposals."""
from __future__ import annotations

import datetime as dt
import errno
import hashlib
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

from .authority import MISSION_ID_RE, AuthorityError, is_valid_git_sha
from .canonical_json import DOMAIN_TAGS, parse_strict_json
from .canonical_json import canonical_serialize as _canonical_json
from .ed25519_verify import (
    validate_ed25519_public_key_hex,
    verify_domain_payload_ed25519,
)
from .evidence import FORGE_LEVEL_TO_CERTAINTY_CEILING, translate_harness_capabilities_to_forge

HEX128_RE_CHARS = frozenset("0123456789abcdef")


def _pid_is_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _fsync_dir_best_effort(dir_path: Path) -> None:
    if os.name == "nt":
        return
    dfd = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        dfd = os.open(dir_path, flags)
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass


class Ed25519AuthorityGrantVerifier:
    """Verification-only Ed25519 verifier for independent review dispositions & skill approvals.

    CR-01 / CR-02 / CR-04 / CR-08:
    - Holds ONLY validated Ed25519 public keys (zero private seeds or signing routines).
    - Uses maintained `cryptography` OpenSSL backend + strict small-order/non-canonical rejection.
    - Enforces distinct key material and distinct principals between AuthorityIssuer, Reviewer, and Author.
    - Uses RFC 8785 JCS canonicalization + domain tag `FORGE-V3-PROPOSAL-GRANT`.
    - Cross-process fenced, dead-PID recoverable replay & monotonic epoch ledger.
    """

    def __init__(
        self,
        *,
        issuer_public_keys: dict[str, dict[str, str]],
        reviewer_public_keys: dict[str, dict[str, str]],
        minimum_policy_epoch: int = 1,
        revoked_grants: set[str] | None = None,
        revoked_actors: set[str] | None = None,
        revoked_key_ids: set[str] | None = None,
        nonce_ledger_path: Path | None = None,
        keyring_origin: str = "EXTERNAL_OPERATIONAL_KEYRING",
    ) -> None:
        if not issuer_public_keys:
            raise AuthorityError("ISSUER_PUBLIC_KEYS_REQUIRED")
        if not reviewer_public_keys:
            raise AuthorityError("REVIEWER_PUBLIC_KEYS_REQUIRED")
        if not isinstance(minimum_policy_epoch, int) or minimum_policy_epoch < 1:
            raise AuthorityError("INVALID_POLICY_EPOCH")

        seen_pubs: dict[str, str] = {}
        self._issuer_keys: dict[str, dict[str, str]] = {}
        for kid, rec in issuer_public_keys.items():
            actor = str((rec or {}).get("actor_id") or "").strip()
            pub = str((rec or {}).get("public_key_hex") or "")
            if not actor:
                raise AuthorityError(f"INVALID_ISSUER_ACTOR: {kid}")
            try:
                validate_ed25519_public_key_hex(pub)
            except ValueError as exc:
                raise AuthorityError(f"INVALID_ISSUER_PUBLIC_KEY: {kid} ({exc})") from exc
            if pub in seen_pubs:
                raise AuthorityError(f"DUPLICATE_PUBLIC_KEY_MATERIAL: {kid} aliases {seen_pubs[pub]}")
            seen_pubs[pub] = kid
            self._issuer_keys[kid] = {"actor_id": actor, "public_key_hex": pub}

        self._reviewer_keys: dict[str, dict[str, str]] = {}
        for kid, rec in reviewer_public_keys.items():
            actor = str((rec or {}).get("actor_id") or "").strip()
            pub = str((rec or {}).get("public_key_hex") or "")
            if not actor:
                raise AuthorityError(f"INVALID_REVIEWER_ACTOR: {kid}")
            try:
                validate_ed25519_public_key_hex(pub)
            except ValueError as exc:
                raise AuthorityError(f"INVALID_REVIEWER_PUBLIC_KEY: {kid} ({exc})") from exc
            if kid in self._issuer_keys:
                raise AuthorityError(f"DUPLICATE_KEY_ID: {kid}")
            if pub in seen_pubs:
                raise AuthorityError(f"DUPLICATE_PUBLIC_KEY_MATERIAL: {kid} aliases {seen_pubs[pub]}")
            seen_pubs[pub] = kid
            self._reviewer_keys[kid] = {"actor_id": actor, "public_key_hex": pub}

        self._minimum_policy_epoch = minimum_policy_epoch
        self._revoked_grants = set(revoked_grants or set())
        self._revoked_actors = {a.lower() for a in (revoked_actors or set())}
        self._revoked_key_ids = set(revoked_key_ids or set())
        self._nonce_ledger_path = Path(nonce_ledger_path).resolve() if nonce_ledger_path else None
        self._memory_nonces: set[str] = set()
        self._memory_high_water_epoch = minimum_policy_epoch
        self._keyring_origin = keyring_origin

    def _with_ledger_lock(self, fn):
        if self._nonce_ledger_path is None:
            ledger = {
                "version": 3,
                "high_water_epoch": self._memory_high_water_epoch,
                "consumed_nonces": {n: True for n in self._memory_nonces},
            }
            res = fn(ledger)
            self._memory_high_water_epoch = ledger["high_water_epoch"]
            self._memory_nonces = set(ledger["consumed_nonces"].keys())
            return res

        ledger_dir = self._nonce_ledger_path.parent
        ledger_dir.mkdir(parents=True, exist_ok=True)
        lock_path = ledger_dir / f".{self._nonce_ledger_path.name}.lock"
        my_token = str(uuid.uuid4())
        deadline = time.monotonic() + 5.0
        acquired = False
        while not acquired:
            try:
                fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    payload = json.dumps({"pid": os.getpid(), "token": my_token, "created_at": int(time.time() * 1000)}) + "\n"
                    os.write(fd, payload.encode("utf-8"))
                    os.fsync(fd)
                finally:
                    os.close(fd)
                acquired = True
            except OSError as exc:
                if exc.errno != errno.EEXIST:
                    raise AuthorityError(f"AUTHORITY_LEDGER_LOCK_ERROR: {exc}") from exc
                reclaimed = False
                try:
                    raw = lock_path.read_text(encoding="utf-8")
                    info = json.loads(raw) if raw.strip() else None
                    if isinstance(info, dict) and isinstance(info.get("pid"), int) and info["pid"] != os.getpid() and not _pid_is_alive(info["pid"]):
                        if lock_path.read_text(encoding="utf-8") == raw:
                            lock_path.unlink()
                            reclaimed = True
                except OSError:
                    pass
                except ValueError:
                    pass
                if reclaimed:
                    continue
                if time.monotonic() > deadline:
                    raise AuthorityError("AUTHORITY_LEDGER_LOCK_CONTENTION") from exc
                time.sleep(0.015)

        try:
            if self._nonce_ledger_path.exists():
                try:
                    ledger = parse_strict_json(self._nonce_ledger_path.read_text(encoding="utf-8"))
                except Exception as exc:
                    raise AuthorityError(f"REPLAY_LEDGER_CORRUPT: {exc}") from exc
                if not isinstance(ledger, dict) or ledger.get("version") != 3 or not isinstance(ledger.get("consumed_nonces"), dict):
                    raise AuthorityError("REPLAY_LEDGER_CORRUPT: invalid schema")
            else:
                ledger = {
                    "version": 3,
                    "high_water_epoch": self._minimum_policy_epoch,
                    "consumed_nonces": {},
                    "durability_boundary": "PROCESS_CRASH_ATOMIC_NOT_POWER_LOSS_GUARANTEED",
                }
            res = fn(ledger)
            tmp = self._nonce_ledger_path.with_name(f".{self._nonce_ledger_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
            tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(tfd, (json.dumps(ledger, indent=2) + "\n").encode("utf-8"))
                os.fsync(tfd)
            finally:
                os.close(tfd)
            os.replace(tmp, self._nonce_ledger_path)
            _fsync_dir_best_effort(ledger_dir)
            return res
        finally:
            try:
                info = json.loads(lock_path.read_text(encoding="utf-8"))
                if info.get("token") == my_token:
                    lock_path.unlink()
            except Exception:
                pass

    def verify_grant(
        self,
        envelope: dict[str, Any],
        *,
        expected_proposal_id: str,
        expected_proposal_sha256: str,
        immutable_author_id: str,
        consume_nonce: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict):
            raise AuthorityError("SIGNED_GRANT_ENVELOPE_REQUIRED")

        issuer_key_id = str(envelope.get("issuer_key_id") or "").strip()
        reviewer_key_id = str(envelope.get("reviewer_key_id") or "").strip()
        issuer_sig = str(envelope.get("issuer_signature_hex") or "").strip()
        reviewer_sig = str(envelope.get("reviewer_signature_hex") or "").strip()

        if issuer_key_id in self._revoked_key_ids:
            raise AuthorityError("ISSUER_KEY_REVOKED")
        if reviewer_key_id in self._revoked_key_ids:
            raise AuthorityError("REVIEWER_KEY_REVOKED")
        if issuer_key_id not in self._issuer_keys:
            raise AuthorityError("UNAUTHORIZED_ISSUER_KEY")
        if reviewer_key_id not in self._reviewer_keys:
            raise AuthorityError("UNAUTHORIZED_REVIEWER_KEY")

        issuer_entry = self._issuer_keys[issuer_key_id]
        reviewer_entry = self._reviewer_keys[reviewer_key_id]
        issuer_pub = issuer_entry["public_key_hex"]
        reviewer_pub = reviewer_entry["public_key_hex"]
        if (
            issuer_key_id == reviewer_key_id
            or issuer_pub == reviewer_pub
            or issuer_entry["actor_id"].lower() == reviewer_entry["actor_id"].lower()
        ):
            raise AuthorityError("ISSUER_REVIEWER_SEPARATION_VIOLATED")

        if len(issuer_sig) != 128 or not set(issuer_sig) <= HEX128_RE_CHARS:
            raise AuthorityError("SIGNED_GRANT_ISSUER_SIGNATURE_INVALID")
        if len(reviewer_sig) != 128 or not set(reviewer_sig) <= HEX128_RE_CHARS:
            raise AuthorityError("SIGNED_GRANT_REVIEWER_SIGNATURE_INVALID")

        payload = envelope["payload"]
        if payload.get("version") != 3:
            raise AuthorityError("GRANT_VERSION_INVALID")
        if not verify_domain_payload_ed25519(DOMAIN_TAGS["PROPOSAL_GRANT"], payload, issuer_sig, issuer_pub):
            raise AuthorityError("SIGNED_GRANT_ISSUER_SIGNATURE_INVALID")
        if not verify_domain_payload_ed25519(DOMAIN_TAGS["PROPOSAL_GRANT"], payload, reviewer_sig, reviewer_pub):
            raise AuthorityError("SIGNED_GRANT_REVIEWER_SIGNATURE_INVALID")

        grant_epoch = payload.get("policy_epoch")
        if type(grant_epoch) is not int or grant_epoch < self._minimum_policy_epoch:
            raise AuthorityError("STALE_POLICY_EPOCH")

        now_s = int(time.time())
        issued_at = payload.get("issued_at")
        expires_at = payload.get("expires_at")
        if type(issued_at) is not int or type(expires_at) is not int or issued_at > now_s or expires_at <= now_s:
            raise AuthorityError("SIGNED_GRANT_EXPIRED_OR_UNVALIDATED_TIME")

        grant_ref = str(payload.get("grant_ref") or "").strip()
        if not grant_ref or payload.get("revoked") is True or grant_ref in self._revoked_grants:
            raise AuthorityError("SIGNED_GRANT_REVOKED_OR_MISSING_REF")

        nonce = str(payload.get("nonce") or "").strip()
        if len(nonce) < 16:
            raise AuthorityError("GRANT_NONCE_REQUIRED")

        if payload.get("proposal_id") != expected_proposal_id:
            raise AuthorityError("GRANT_PROPOSAL_ID_MISMATCH")
        if payload.get("proposal_sha256") != expected_proposal_sha256:
            raise AuthorityError("GRANT_PAYLOAD_MISMATCH")

        grant_author = str(payload.get("author_id") or "").strip()
        if not immutable_author_id or grant_author.lower() != immutable_author_id.strip().lower():
            raise AuthorityError("GRANT_AUTHOR_MISMATCH")

        if str(payload.get("issuer_id") or "").strip().lower() != issuer_entry["actor_id"].lower():
            raise AuthorityError("ISSUER_KEY_IDENTITY_MISMATCH")
        reviewer_id = str(payload.get("reviewer_id") or "").strip()
        authenticated_reviewer = reviewer_entry["actor_id"]
        if not reviewer_id or reviewer_id.lower() != authenticated_reviewer.lower():
            raise AuthorityError("REVIEWER_KEY_IDENTITY_MISMATCH")
        if authenticated_reviewer.lower() in self._revoked_actors or issuer_entry["actor_id"].lower() in self._revoked_actors:
            raise AuthorityError("ACTOR_REVOKED")
        if (
            authenticated_reviewer.lower() == immutable_author_id.strip().lower()
            or issuer_entry["actor_id"].lower() == immutable_author_id.strip().lower()
        ):
            raise AuthorityError("SELF_APPROVAL_DENIED")

        def _check_and_consume(ledger: dict[str, Any]) -> None:
            floor = max(int(ledger.get("high_water_epoch", 0)), self._minimum_policy_epoch)
            if grant_epoch < floor:
                raise AuthorityError("STALE_POLICY_EPOCH")
            if nonce in ledger["consumed_nonces"]:
                raise AuthorityError("GRANT_NONCE_REPLAYED")
            if grant_epoch > ledger["high_water_epoch"]:
                ledger["high_water_epoch"] = grant_epoch
            if consume_nonce:
                ledger["consumed_nonces"][nonce] = {
                    "grant_ref": grant_ref,
                    "consumed_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                }

        self._with_ledger_lock(_check_and_consume)

        return {
            **payload,
            "issuer_id": issuer_entry["actor_id"],
            "reviewer_id": authenticated_reviewer,
            "issuer_key_id": issuer_key_id,
            "reviewer_key_id": reviewer_key_id,
            "keyring_origin": self._keyring_origin,
        }

CONSTITUTIONAL_TARGETS = (
    "AGENTS.md",
    "SYSTEM_BOUNDARY.md",
    "EVIDENCE_CROSSWALK.md",
    "SHARED_DOCS.sha256",
    "ENTITY.md",
    "ENTITY_MANIFEST.json",
    "doctrine/",
    "security/",
    "integrations/antigravity/factory/authority.py",
    "integrations/antigravity/factory/assurance.py",
    "integrations/antigravity/factory/native_boundary.py",
)
MAX_PROPOSALS_PER_SESSION = 8
MAX_DISTILLATION_DEPTH = 1


def _is_constitutional_target(target: str) -> bool:
    norm = (target or "").replace("\\", "/").lstrip("./")
    return any(
        norm.startswith(prefix) if prefix.endswith("/") else norm == prefix
        for prefix in CONSTITUTIONAL_TARGETS
    )


def _lesson_fingerprint(failure_signature: str, root_cause: str, target_skill_name: str) -> str:
    basis = "|".join([
        " ".join((failure_signature or "").lower().split()),
        " ".join((root_cause or "").lower().split()),
        (target_skill_name or "").strip().lower(),
    ])
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


class KnowledgeManager:
    """Manages canonical evidence/lesson mapping and emits review-only skill/test proposals without self-modifying policy."""

    def __init__(self, knowledge_dir: Path) -> None:
        self.knowledge_dir = knowledge_dir.resolve()
        self.knowledge_dir.mkdir(parents=True, exist_ok=True)
        self._instrumented_runs: list[dict[str, Any]] = []

    def build_crosswalk_record(
        self,
        *,
        mission_id: str,
        run_id: str,
        context_sha256: str,
        candidate_sha: str,
        harness_capabilities: set[str],
        has_automated_provenance: bool,
        is_stale: bool = False,
    ) -> dict[str, Any]:
        """Translate evidence between Second Brain harness capabilities, Forge E-levels, and Brain certainty states."""
        has_durable = is_valid_git_sha(candidate_sha)
        translated = translate_harness_capabilities_to_forge(
            harness_capabilities,
            has_automated_provenance=has_automated_provenance,
            has_durable_sha=has_durable,
        )
        certainty = "STALE" if is_stale else translated["certainty_ceiling"]

        # Normative rule: E5 runtime acceptance never reaches OBSERVED_IN_OPERATION (E6)
        if translated["evidence_level"] == "E5" and certainty == "OBSERVED_IN_OPERATION":
            raise AuthorityError("Crosswalk violation: E5 cannot be elevated to OBSERVED_IN_OPERATION.")

        return {
            "mission_id": mission_id,
            "run_id": run_id,
            "context_sha256": context_sha256,
            "candidate_sha": candidate_sha,
            "harness_capabilities": sorted(harness_capabilities),
            "forge_evidence_level": translated["evidence_level"],
            "forge_evidence_type": translated["evidence_type"],
            "forge_provenance": translated["provenance"],
            "brain_certainty_state": certainty,
            "certainty_ceiling": FORGE_LEVEL_TO_CERTAINTY_CEILING[translated["evidence_level"]],
        }

    def propose_skill_or_test_lesson(
        self,
        *,
        mission_id: str,
        observed_sha: str,
        failure_signature: str,
        root_cause: str,
        target_skill_name: str,
        proposed_guidance: str,
        discriminating_test_name: str,
    ) -> dict[str, Any]:
        """
        Emit a review-only lesson proposal file in `proposals/` without mutating `.agents/skills/`
        or `plugins/kirion-forge/skills/` in place.
        """
        if not isinstance(mission_id, str) or not MISSION_ID_RE.fullmatch(mission_id):
            raise AuthorityError(f"Invalid mission_id for lesson proposal: {mission_id!r}")
        if not is_valid_git_sha(observed_sha):
            raise AuthorityError(f"Lesson proposal requires valid non-zero 40-char observed_sha, got {observed_sha!r}")

        proposal_id = f"LESSON-{mission_id}-{hashlib.sha256(failure_signature.encode('utf-8')).hexdigest()[:8]}"
        proposals_dir = (self.knowledge_dir / "proposals").resolve()
        proposals_dir.mkdir(parents=True, exist_ok=True)
        proposal_path = (proposals_dir / f"{proposal_id}.json").resolve()
        try:
            proposal_path.relative_to(proposals_dir)
        except ValueError as exc:
            raise AuthorityError(f"Proposal path escapes proposals directory: {proposal_path}") from exc

        payload = {
            "proposal_id": proposal_id,
            "status": "PROPOSED_REVIEW_ONLY_NOT_ADOPTED",
            "auto_policy_elevation": False,
            "mission_id": mission_id,
            "observed_sha": observed_sha,
            "failure_signature": failure_signature,
            "root_cause": root_cause,
            "target_skill_name": target_skill_name,
            "proposed_guidance": proposed_guidance,
            "discriminating_test_name": discriminating_test_name,
            "created_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        }
        proposal_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return {**payload, "proposal_path": str(proposal_path)}

    def review_session_experience(
        self,
        *,
        mission_id: str,
        session_id: str,
        observed_sha: str,
        author_id: str,
        observations: list[dict[str, Any]],
        known_fingerprints: set[str] | None = None,
        source_kind: str = "engineering_session",
        distillation_depth: int = 0,
        max_proposals: int = MAX_PROPOSALS_PER_SESSION,
    ) -> dict[str, Any]:
        """Run bounded session experience distillation (RECALL->EXECUTE->OBSERVE->DISTILL->PROPOSE).

        Prevents recursive self-improvement loops, refuses constitutional edits, deduplicates
        against known lessons, and emits either review-only proposals or an explicit
        NO_LESSON_EXTRACTED receipt.
        """
        if source_kind == "distillation" or distillation_depth >= MAX_DISTILLATION_DEPTH:
            raise AuthorityError("RECURSIVE_DISTILLATION_DENIED")
        if not isinstance(mission_id, str) or not MISSION_ID_RE.fullmatch(mission_id):
            raise AuthorityError(f"Invalid mission_id for experience review: {mission_id!r}")
        if not is_valid_git_sha(observed_sha):
            raise AuthorityError(f"Experience review requires valid observed_sha, got {observed_sha!r}")
        if not isinstance(author_id, str) or not author_id.strip():
            raise AuthorityError("AUTHOR_ID_REQUIRED")

        budget = max(1, min(int(max_proposals), MAX_PROPOSALS_PER_SESSION))
        seen = set(known_fingerprints or set())
        proposals: list[dict[str, Any]] = []
        skipped_duplicates: list[dict[str, str]] = []
        refused_targets: list[dict[str, str]] = []
        now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        from .episodic_index import scan_invisible_and_threats, two_pass_redact

        for obs in observations:
            if len(proposals) >= budget:
                break
            target = str(obs.get("target_path") or obs.get("target_skill_name") or "")
            if _is_constitutional_target(target):
                refused_targets.append({"target": target, "reason": "CONSTITUTIONAL_SELF_MODIFICATION_DENIED"})
                continue
            combined = "\n".join(
                str(obs.get(k) or "")
                for k in ("failure_signature", "root_cause", "proposed_guidance", "counterexample")
            )
            _, secrets = two_pass_redact(combined)
            if secrets:
                raise AuthorityError(f"CREDENTIAL_DETECTED_IN_EXPERIENCE_OBSERVATION: {','.join(secrets)}")
            threats = scan_invisible_and_threats(combined)
            if threats:
                refused_targets.append({"target": target or str(obs.get("failure_signature", "")), "reason": f"THREAT_BLOCKED:{threats[0]}"})
                continue

            sig = str(obs.get("failure_signature") or "").strip()
            rc = str(obs.get("root_cause") or "").strip()
            skill = str(obs.get("target_skill_name") or "").strip()
            fp = _lesson_fingerprint(sig, rc, target or skill)
            if fp in seen:
                skipped_duplicates.append({"fingerprint": fp, "failure_signature": sig})
                continue
            seen.add(fp)

            proposal_id = f"LESSON-{mission_id}-{fp[:8]}"
            proposals_dir = (self.knowledge_dir / "proposals").resolve()
            proposals_dir.mkdir(parents=True, exist_ok=True)
            proposal_path = (proposals_dir / f"{proposal_id}.json").resolve()
            proposal_path.relative_to(proposals_dir)
            payload = {
                "schema_version": 1,
                "proposal_id": proposal_id,
                "fingerprint": fp,
                "status": "PROPOSED_REVIEW_ONLY_NOT_ADOPTED",
                "auto_policy_elevation": False,
                "canonical_memory_mutated": False,
                "source_kind": "distillation",
                "distillation_depth": distillation_depth + 1,
                "mission_id": mission_id,
                "session_id": session_id,
                "author_id": author_id.strip(),
                "observed_sha": observed_sha,
                "failure_signature": sig,
                "root_cause": rc,
                "applicability": str(obs.get("applicability") or "Scoped to matching contract and failure signature.").strip(),
                "counterexample": str(obs.get("counterexample") or "Do not generalize outside verified scope.").strip(),
                "target_skill_name": skill,
                "proposed_guidance": str(obs.get("proposed_guidance") or "").strip(),
                "discriminating_test_name": str(obs.get("discriminating_test_name") or "").strip(),
                "evidence_refs": list(obs.get("evidence_refs") or []),
                "version_history": [{"version": 1, "observed_sha": observed_sha, "author_id": author_id.strip(), "created_at_utc": now_utc}],
                "created_at_utc": now_utc,
            }
            proposal_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            proposals.append({**payload, "proposal_path": str(proposal_path)})

        outcome = "PROPOSALS_EMITTED" if proposals else "NO_LESSON_EXTRACTED"
        receipt_id = f"DISTILL-{mission_id}-{hashlib.sha256(f'{session_id}|{observed_sha}|{outcome}|{len(proposals)}'.encode('utf-8')).hexdigest()[:8]}"
        receipts_dir = (self.knowledge_dir / "receipts").resolve()
        receipts_dir.mkdir(parents=True, exist_ok=True)
        receipt_path = (receipts_dir / f"{receipt_id}.json").resolve()
        receipt_path.relative_to(receipts_dir)
        receipt = {
            "schema_version": 1,
            "receipt_id": receipt_id,
            "outcome": outcome,
            "mission_id": mission_id,
            "session_id": session_id,
            "observed_sha": observed_sha,
            "author_id": author_id.strip(),
            "observations_reviewed": len(observations),
            "proposals_emitted": len(proposals),
            "proposal_ids": [p["proposal_id"] for p in proposals],
            "skipped_duplicates": skipped_duplicates,
            "refused_targets": refused_targets,
            "budget_cap": budget,
            "canonical_memory_mutated": False,
            "doctrine_mutated": False,
            "recorded_at_utc": now_utc,
        }
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        return {"receipt": receipt, "receipt_path": str(receipt_path), "proposals": proposals}

    def record_proposal_disposition(
        self,
        proposal_id: str,
        *,
        decision: str,
        rationale: str,
        signed_grant_envelope: dict[str, Any],
        authority_verifier: Ed25519AuthorityGrantVerifier,
    ) -> dict[str, Any]:
        """Record an Ed25519-authenticated non-author disposition (never trusts caller identities)."""
        if not isinstance(authority_verifier, Ed25519AuthorityGrantVerifier):
            raise AuthorityError("AUTHORITY_VERIFIER_REQUIRED")
        if decision not in ("VERIFIED_FOR_PROMOTION", "REJECTED", "DEFERRED"):
            raise AuthorityError(f"Invalid proposal disposition: {decision!r}")
        proposals_dir = (self.knowledge_dir / "proposals").resolve()
        proposal_path = (proposals_dir / f"{proposal_id}.json").resolve()
        proposal_path.relative_to(proposals_dir)
        if not proposal_path.is_file() or proposal_path.is_symlink():
            raise AuthorityError(f"Unknown lesson proposal: {proposal_id!r}")
        raw = proposal_path.read_text(encoding="utf-8")
        proposal = json.loads(raw)
        proposal_sha256 = hashlib.sha256(_canonical_json(proposal).encode("utf-8")).hexdigest()
        immutable_author = str(proposal.get("author_id") or "").strip()
        verified = authority_verifier.verify_grant(
            signed_grant_envelope,
            expected_proposal_id=proposal_id,
            expected_proposal_sha256=proposal_sha256,
            immutable_author_id=immutable_author,
        )
        if verified.get("decision") != decision:
            raise AuthorityError("GRANT_DECISION_MISMATCH")

        disposition = {
            "proposal_id": proposal_id,
            "proposal_sha256": proposal_sha256,
            "decision": decision,
            "reviewer_id": verified["reviewer_id"],
            "reviewer_key_id": verified["reviewer_key_id"],
            "issuer_key_id": verified["issuer_key_id"],
            "keyring_origin": verified["keyring_origin"],
            "author_id": immutable_author,
            "grant_ref": verified["grant_ref"],
            "nonce": verified["nonce"],
            "policy_epoch": verified["policy_epoch"],
            "rationale": rationale.strip(),
            "canonical_memory_mutated": False,
            "doctrine_mutated": False,
            "recorded_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        }
        disp_path = (proposals_dir / f"{proposal_id}.disposition.json").resolve()
        disp_path.relative_to(proposals_dir)
        disp_path.write_text(json.dumps(disposition, indent=2) + "\n", encoding="utf-8")
        return {**disposition, "disposition_path": str(disp_path)}

    def record_instrumented_run(
        self,
        *,
        run_id: str,
        mission_id: str,
        first_pass_valid: bool,
        repair_cycles: int,
        escaped_defects: int,
        human_interventions: int,
        lead_time_seconds: float,
        recovered_from_interruption: bool,
        evidence_hashes_valid: bool,
    ) -> None:
        self._instrumented_runs.append(
            {
                "run_id": run_id,
                "mission_id": mission_id,
                "first_pass_valid": first_pass_valid,
                "repair_cycles": repair_cycles,
                "escaped_defects": escaped_defects,
                "human_interventions": human_interventions,
                "lead_time_seconds": lead_time_seconds,
                "recovered_from_interruption": recovered_from_interruption,
                "evidence_hashes_valid": evidence_hashes_valid,
            }
        )

    def summarize_metrics(self) -> dict[str, Any]:
        """Compute factory operational metrics strictly from instrumented runs (never LOC/commit count)."""
        total = len(self._instrumented_runs)
        if total == 0:
            return {"instrumented_runs": 0}
        first_pass = sum(1 for r in self._instrumented_runs if r["first_pass_valid"])
        total_repairs = sum(r["repair_cycles"] for r in self._instrumented_runs)
        total_escaped = sum(r["escaped_defects"] for r in self._instrumented_runs)
        total_interventions = sum(r["human_interventions"] for r in self._instrumented_runs)
        valid_evidence = sum(1 for r in self._instrumented_runs if r["evidence_hashes_valid"])
        latencies = sorted(r["lead_time_seconds"] for r in self._instrumented_runs)
        median_lead = latencies[total // 2]
        return {
            "instrumented_runs": total,
            "first_pass_validation_rate": round(first_pass / total, 4),
            "total_repair_cycles": total_repairs,
            "escaped_defects": total_escaped,
            "human_interventions": total_interventions,
            "median_lead_time_seconds": round(median_lead, 4),
            "evidence_integrity_rate": round(valid_evidence / total, 4),
        }

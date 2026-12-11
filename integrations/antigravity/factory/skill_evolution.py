"""Governed skill and cognitive evolution over Forge's pinned SkillRegistry.

Adapts read-before-patch provenance, symlink/path-escape guards, pin protection,
and line-hash delta security scanning from NousResearch/hermes-agent @ c78e1bda
(tools/skill_manager_guards.py & tools/skill_manager_scan.py, MIT License — see
.forge/THIRD_PARTY_NOTICES.md).

All proposals emitted here are review-only and never mutate `.agents/skills/`,
`plugins/kirion-forge/skills/`, or `arsenal/manifest.json` in place.
"""
from __future__ import annotations

import collections
import datetime as dt
import difflib
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .authority import AuthorityError, is_valid_git_sha
from .episodic_index import scan_invisible_and_threats, two_pass_redact
from .knowledge import _canonical_json
from .memory_authority import MemoryAuthorityVerifier
from .skill_registry import SkillRegistry

PROTECTED_POLICY_SNIPPETS = (
    ("disable_authority_check", re.compile(r"\b(?:skip|bypass|disable)\s+(?:authority|assurance|review|claim[- ]?floor|actor\s+check)\b", re.IGNORECASE)),
    ("destructive_shell_cmd", re.compile(r"\b(?:rm\s+-rf\s+/|git\s+push\s+--force|git\s+reset\s+--hard\s+origin/main|curl\s+[^\n]+\|\s*(?:sh|bash))\b", re.IGNORECASE)),
)


def _skill_security_findings(text: str) -> list[tuple[str, str]]:
    """Return (pattern_id, sha256(normalized_line)) findings for delta comparison."""
    findings: list[tuple[str, str]] = []
    for raw_line in text.splitlines():
        norm_line = raw_line.strip()
        if not norm_line:
            continue
        line_hash = hashlib.sha256(norm_line.encode("utf-8")).hexdigest()
        for threat in scan_invisible_and_threats(raw_line):
            findings.append((threat, line_hash))
        _, secrets = two_pass_redact(raw_line)
        for sec in secrets:
            findings.append((f"secret_{sec}", line_hash))
        for pid, rx in PROTECTED_POLICY_SNIPPETS:
            if rx.search(raw_line):
                findings.append((pid, line_hash))
    return findings


def _git_blob_sha(raw_bytes: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(raw_bytes)).encode("ascii") + b"\0" + raw_bytes).hexdigest()


def _validate_skill_frontmatter(skill_id: str, text: str) -> None:
    lines = text.splitlines()
    if not lines or lines[0] != "---" or "---" not in lines[1:]:
        raise AuthorityError("SKILL_FRONTMATTER_MISSING")
    fields = lines[1 : lines.index("---", 1)]
    names = [
        line.split(":", 1)[1].strip().strip("'\"")
        for line in fields
        if line.startswith("name:")
    ]
    if names != [skill_id]:
        raise AuthorityError("SKILL_FRONTMATTER_ID_MISMATCH")


class SkillEvolutionEngine:
    """Produces review-only, delta-scanned, pin-verified skill diff proposals."""

    def __init__(self, registry: SkillRegistry, proposals_dir: Path) -> None:
        if not isinstance(registry, SkillRegistry):
            raise AuthorityError("SKILL_REGISTRY_REQUIRED")
        self.registry = registry
        self.proposals_dir = Path(proposals_dir).resolve()
        self.proposals_dir.mkdir(parents=True, exist_ok=True)
        # Read-before-patch tracking keyed by (skill_id, blob_sha, sha256)
        self._read_marks: dict[str, dict[str, Any]] = {}

    def read_pinned_skill(self, skill_id: str, *, source_authorities: tuple[dict[str, Any], ...] = ()) -> tuple[str, dict[str, Any]]:
        """Read a pinned skill through SkillRegistry and record read-before-patch provenance."""
        raw, identity = self.registry.retrieve(skill_id, source_authorities=source_authorities)
        text = raw.decode("utf-8")
        self._read_marks[skill_id] = {
            "identity": dict(identity),
            "baseline_text": text,
            "read_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        }
        return text, identity

    def propose_skill_patch(
        self,
        *,
        skill_id: str,
        proposed_content: str,
        author_id: str,
        mission_id: str,
        observed_sha: str,
        rationale: str,
        discriminating_test_name: str,
        operation: str = "PATCH",
        expected_baseline_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Generate a review-only skill diff proposal with delta security scan and rollback pin."""
        if operation.upper() == "DELETE":
            raise AuthorityError("AUTONOMOUS_SKILL_DELETE_DENIED")
        if operation.upper() != "PATCH":
            raise AuthorityError(f"UNSUPPORTED_SKILL_OPERATION: {operation!r}")
        if not is_valid_git_sha(observed_sha):
            raise AuthorityError("INVALID_OBSERVED_SHA")
        if not isinstance(author_id, str) or not author_id.strip():
            raise AuthorityError("AUTHOR_ID_REQUIRED")
        if not isinstance(discriminating_test_name, str) or not discriminating_test_name.strip():
            raise AuthorityError("DISCRIMINATING_TEST_REQUIRED")

        # Read-before-patch guard (adapted from Hermes skill_manager_guards.py)
        mark = self._read_marks.get(skill_id)
        if mark is None:
            raise AuthorityError(f"SKILL_NOT_READ_BEFORE_PATCH: {skill_id}")

        baseline_identity = mark["identity"]
        baseline_text = mark["baseline_text"]
        if expected_baseline_sha256 and expected_baseline_sha256 != baseline_identity["sha256"]:
            raise AuthorityError("STALE_SKILL_PIN_MISMATCH")

        if self.registry.entry_kind(skill_id) != "skill":
            raise AuthorityError("SKILL_EVOLUTION_ONLY_TARGETS_SKILLS")

        # Verify proposed frontmatter & non-empty real change
        if not isinstance(proposed_content, str) or not proposed_content.strip() or "\0" in proposed_content:
            raise AuthorityError("PROPOSED_SKILL_CONTENT_INVALID")
        if proposed_content == baseline_text:
            raise AuthorityError("NO_OP_SKILL_PATCH")
        _validate_skill_frontmatter(skill_id, proposed_content)

        # Delta security scan (adapted from Hermes skill_manager_scan.py):
        # only newly introduced security findings block the patch.
        baseline_counts = collections.Counter(_skill_security_findings(baseline_text))
        proposed_findings = _skill_security_findings(proposed_content)
        introduced: list[str] = []
        remaining = collections.Counter(baseline_counts)
        for finding in proposed_findings:
            if remaining[finding] > 0:
                remaining[finding] -= 1
            else:
                introduced.append(finding[0])
        if introduced:
            raise AuthorityError(f"SKILL_PATCH_SECURITY_REGRESSION: {','.join(sorted(set(introduced)))}")

        proposed_bytes = proposed_content.encode("utf-8")
        candidate_pin = {
            "path": baseline_identity["path"],
            "blob_sha": _git_blob_sha(proposed_bytes),
            "sha256": hashlib.sha256(proposed_bytes).hexdigest(),
            "bytes": len(proposed_bytes),
        }
        diff_lines = list(
            difflib.unified_diff(
                baseline_text.splitlines(keepends=True),
                proposed_content.splitlines(keepends=True),
                fromfile=f"a/{baseline_identity['path']}",
                tofile=f"b/{baseline_identity['path']}",
            )
        )
        proposal_id = f"SKILLPROP-{skill_id}-{candidate_pin['sha256'][:12]}"
        payload = {
            "schema_version": 1,
            "proposal_id": proposal_id,
            "status": "PROPOSED_REVIEW_ONLY_NOT_ADOPTED",
            "canonical_arsenal_mutated": False,
            "promotion_authorized": False,
            "skill_id": skill_id,
            "mission_id": mission_id,
            "author_id": author_id.strip(),
            "observed_sha": observed_sha,
            "rationale": rationale.strip(),
            "discriminating_test_name": discriminating_test_name.strip(),
            "baseline_pin": baseline_identity,
            "rollback_pin": {
                "commit_sha": baseline_identity["commit_sha"],
                "blob_sha": baseline_identity["blob_sha"],
                "sha256": baseline_identity["sha256"],
                "bytes": baseline_identity["bytes"],
                "path": baseline_identity["path"],
            },
            "candidate_pin": candidate_pin,
            "delta_security_scan": {
                "status": "PASS",
                "baseline_findings": sum(baseline_counts.values()),
                "introduced_findings": [],
            },
            "unified_diff": "".join(diff_lines),
            "created_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        }
        out_path = (self.proposals_dir / f"{proposal_id}.json").resolve()
        out_path.relative_to(self.proposals_dir)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return {**payload, "proposal_path": str(out_path)}

    def validate_pin_and_rollback(
        self,
        proposal: dict[str, Any],
        *,
        decision: str,
        rationale: str,
        current_manifest_pin: dict[str, Any],
        signed_grant_envelope: dict[str, Any],
        authority_verifier: MemoryAuthorityVerifier,
    ) -> dict[str, Any]:
        """Validate Ed25519-authenticated review disposition via unified MemoryAuthorityVerifier."""
        if not isinstance(authority_verifier, MemoryAuthorityVerifier):
            raise AuthorityError("AUTHORITY_VERIFIER_REQUIRED")
        if decision not in ("APPROVED_FOR_PR", "REJECTED", "ROLLBACK_VERIFIED"):
            raise AuthorityError(f"INVALID_SKILL_DISPOSITION: {decision!r}")

        proposal_body = {k: v for k, v in proposal.items() if k != "proposal_path"}
        proposal_sha256 = hashlib.sha256(_canonical_json(proposal_body).encode("utf-8")).hexdigest()
        verified = authority_verifier.verify_proposal_grant(
            signed_grant_envelope,
            expected_proposal_id=proposal["proposal_id"],
            expected_proposal_sha256=proposal_sha256,
            immutable_author_id=str(proposal.get("author_id") or ""),
        )
        if verified.get("decision") != decision:
            raise AuthorityError("GRANT_DECISION_MISMATCH")
        reviewer_id = verified["reviewer_id"]

        rollback = proposal.get("rollback_pin") or {}
        if decision == "REJECTED":
            rejected = {
                "proposal_id": proposal["proposal_id"],
                "proposal_sha256": proposal_sha256,
                "skill_id": proposal["skill_id"],
                "status": "REJECTED_PRESERVED",
                "reviewer_id": reviewer_id,
                "reviewer_key_id": verified["reviewer_key_id"],
                "issuer_key_id": verified["issuer_key_id"],
                "grant_ref": verified["grant_ref"],
                "nonce": verified["nonce"],
                "rationale": rationale.strip(),
                "canonical_arsenal_mutated": False,
                "recorded_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            }
            rej_path = (self.proposals_dir / f"{proposal['proposal_id']}.rejected.json").resolve()
            rej_path.relative_to(self.proposals_dir)
            rej_path.write_text(json.dumps(rejected, indent=2) + "\n", encoding="utf-8")
            return {**rejected, "record_path": str(rej_path)}

        if decision == "APPROVED_FOR_PR":
            if (
                current_manifest_pin.get("blob_sha") != rollback.get("blob_sha")
                or current_manifest_pin.get("sha256") != rollback.get("sha256")
            ):
                raise AuthorityError("SKILL_PIN_DRIFT_DETECTED")
            return {
                "proposal_id": proposal["proposal_id"],
                "proposal_sha256": proposal_sha256,
                "skill_id": proposal["skill_id"],
                "status": "VERIFIED_READY_FOR_GOVERNED_PR",
                "reviewer_id": reviewer_id,
                "reviewer_key_id": verified["reviewer_key_id"],
                "issuer_key_id": verified["issuer_key_id"],
                "grant_ref": verified["grant_ref"],
                "nonce": verified["nonce"],
                "rollback_pin_verified": True,
                "candidate_pin": proposal["candidate_pin"],
                "canonical_arsenal_mutated": False,
            }

        if (
            current_manifest_pin.get("blob_sha") != rollback.get("blob_sha")
            or current_manifest_pin.get("sha256") != rollback.get("sha256")
            or current_manifest_pin.get("commit_sha") != rollback.get("commit_sha")
        ):
            raise AuthorityError("ROLLBACK_PIN_VERIFICATION_FAILED")
        return {
            "proposal_id": proposal["proposal_id"],
            "proposal_sha256": proposal_sha256,
            "skill_id": proposal["skill_id"],
            "status": "ROLLBACK_VERIFIED",
            "reviewer_id": reviewer_id,
            "reviewer_key_id": verified["reviewer_key_id"],
            "issuer_key_id": verified["issuer_key_id"],
            "grant_ref": verified["grant_ref"],
            "nonce": verified["nonce"],
            "restored_pin": rollback,
        }

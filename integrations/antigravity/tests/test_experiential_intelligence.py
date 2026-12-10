"""Qualification tests for Forge Factory experiential intelligence, authenticated authority, canonical trust, and isolation."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from integrations.antigravity.factory.authority import AuthorityError
from integrations.antigravity.factory.episodic_index import (
    EpisodicIndex,
    canonical_json,
    two_pass_redact,
)
from integrations.antigravity.factory.host_session_bridge import HostSessionBridge
from integrations.antigravity.factory.knowledge import (
    KnowledgeManager,
    SignedAuthorityGrantVerifier,
    _canonical_json,
)
from integrations.antigravity.factory.native_boundary import native_workflow_entry
from integrations.antigravity.factory.skill_evolution import SkillEvolutionEngine
from integrations.antigravity.factory.skill_registry import PinnedGitSources, SkillRegistry


def _git(repo: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(
        GIT_AUTHOR_NAME="Forge Test",
        GIT_AUTHOR_EMAIL="forge-test@example.invalid",
        GIT_COMMITTER_NAME="Forge Test",
        GIT_COMMITTER_EMAIL="forge-test@example.invalid",
    )
    proc = subprocess.run(["git", "-C", str(repo), *args], env=env, capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def _blob_sha(raw: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


class ExperientialIntelligenceFactoryTests(unittest.TestCase):
    def test_episodic_fts5_canonical_trust_integrity_seals_and_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            records_dir = repo / "memory" / "records"
            records_dir.mkdir(parents=True)
            sha = "a" * 40
            seal_key = b"k" * 32

            unsigned_rec = {
                "schema_version": 1,
                "id": "mem-1111222233334444",
                "repository": "kirjane/demo",
                "subject_key": "cache:invalidation",
                "status": "ACTIVE",
                "candidate_sha": sha,
                "source": {"url": "https://github.com/kirjane/demo/issues/44#issuecomment-1"},
                "source_attestation": {"attestation_ref": "att-44-1"},
                "authority_grant": {
                    "grant_ref": "GRANT-1",
                    "reviewer_id": "kirion-nox",
                    "author_id": "antigravity-writer",
                    "decision": "APPROVED",
                },
                "promoted_at": "2026-12-10T10:00:00Z",
                "records": [{"kind": "DECISION", "text": "Invalidate edge cache tags atomically on schema migration."}],
            }
            seal = hmac.new(seal_key, canonical_json(unsigned_rec).encode("utf-8"), hashlib.sha256).hexdigest()
            rec_obj = {**unsigned_rec, "promotion_seal_mac": seal}
            rec_raw = json.dumps(rec_obj, indent=2) + "\n"
            rec_path = records_dir / "mem-1111222233334444.json"
            rec_path.write_text(rec_raw, encoding="utf-8")
            index_obj = {
                "schema_version": 1,
                "repository": "kirjane/demo",
                "records": [{
                    "id": rec_obj["id"],
                    "subject_key": rec_obj["subject_key"],
                    "status": "ACTIVE",
                    "path": "memory/records/mem-1111222233334444.json",
                    "sha256": hashlib.sha256(rec_raw.encode("utf-8")).hexdigest(),
                }],
            }
            (repo / "memory" / "INDEX.json").write_text(json.dumps(index_obj, indent=2), encoding="utf-8")

            idx = EpisodicIndex(tmp_path / "episodic.sqlite")

            # FEI-NX-02: Caller-supplied APPROVED_CANONICAL on ingest_record MUST fail closed!
            with self.assertRaisesRegex(ValueError, "CANONICAL_TRUST_ELEVATION_DENIED"):
                idx.ingest_record(
                    record_id="ep-spoof",
                    repository="kirjane/demo",
                    subject_key="spoof:canonical",
                    kind="DECISION",
                    title="Spoofed canonical",
                    body="Attempted elevation",
                    trust_tier="APPROVED_CANONICAL",
                    source_kind="session_summary",
                    status="ACTIVE",
                    candidate_sha=sha,
                    origin_ref="caller",
                    created_at="2026-12-10T11:00:00Z",
                )

            # FEI-NX-05: Wrong bound worktree root rejected
            with self.assertRaisesRegex(ValueError, "REPO_WORKTREE_BINDING_MISMATCH"):
                idx.rebuild_from_git_memory(repo, "Kirjane/Demo", expected_bound_root=tmp_path)

            # FEI-NX-02: Wrong seal key rejected
            with self.assertRaisesRegex(ValueError, "CANONICAL_PROMOTION_SEAL_INVALID"):
                idx.rebuild_from_git_memory(repo, "Kirjane/Demo", expected_bound_root=repo, promotion_seal_key=b"x" * 32)

            # Valid bound rebuild with HMAC promotion seal verification succeeds
            rebuilt = idx.rebuild_from_git_memory(repo, "Kirjane/Demo", expected_bound_root=repo, promotion_seal_key=seal_key)
            self.assertEqual(rebuilt["records_indexed"], 1)
            self.assertEqual(rebuilt["promotion_seals_verified"], True)

            # Automated cron noise demoted below approved canonical record & cross-repo isolated
            idx.ingest_record(
                record_id="ep-cron-1",
                repository="kirjane/demo",
                subject_key="cron:digest",
                kind="LOG",
                title="Cron cache migration digest",
                body="Cache migration cache migration cron summary.",
                trust_tier="UNVERIFIED_EPISODE",
                source_kind="cron",
                status="ACTIVE",
                candidate_sha=sha,
                origin_ref="cron-job-1",
                created_at="2026-12-10T11:00:00Z",
            )
            idx.ingest_record(
                record_id="ep-other-repo",
                repository="kirjane/other-secret-repo",
                subject_key="cache:other",
                kind="DECISION",
                title="Other repo cache migration",
                body="Cache migration details for other repository.",
                trust_tier="VERIFIED_EPISODE",
                source_kind="session_summary",
                status="ACTIVE",
                candidate_sha=sha,
                origin_ref="session-other",
                created_at="2026-12-10T11:00:00Z",
            )
            res = idx.search("cache migration", repository="Kirjane/Demo")
            self.assertEqual(res["hit_count"], 2)
            self.assertEqual(res["hits"][0]["record_id"], "mem-1111222233334444")
            self.assertEqual(res["hits"][0]["trust_tier"], "APPROVED_CANONICAL")
            self.assertEqual(res["hits"][1]["trust_tier"], "AUTOMATED_NOISE")
            self.assertTrue(all(h["repository"] == "kirjane/demo" for h in res["hits"]))

            # Two-pass learned-token redaction
            secret = "ghp_FactorySecretValue1234567890ABCD"
            clean, found = two_pass_redact(f"Header: Bearer {secret}\nRepeated bare: {secret}")
            self.assertNotIn(secret, clean)
            self.assertTrue(len(found) >= 1)

            # FEI-NX-04: Unrecovered .promotion-tx blocks rebuild fail-closed
            tx_dir = repo / "memory" / ".promotion-tx"
            tx_dir.mkdir(parents=True)
            (tx_dir / "tx-pending.tx.json").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "UNRECOVERED_PROMOTION_TRANSACTION"):
                idx.rebuild_from_git_memory(repo, "Kirjane/Demo", expected_bound_root=repo, promotion_seal_key=seal_key)
            (tx_dir / "tx-pending.tx.json").unlink()

            # FEI-NX-05: Symlinked record file rejected on POSIX (and Windows when permitted)
            outside = tmp_path / "outside.json"
            outside.write_text(rec_raw, encoding="utf-8")
            rec_path.unlink()
            try:
                rec_path.symlink_to(outside)
            except OSError:
                pass
            else:
                with self.assertRaisesRegex(ValueError, "SYMLINK_OR_JUNCTION_DENIED"):
                    idx.rebuild_from_git_memory(repo, "Kirjane/Demo", expected_bound_root=repo, promotion_seal_key=seal_key)

    def test_knowledge_manager_signed_authority_dispositions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            km = KnowledgeManager(Path(tmp) / "knowledge")
            sha = "b" * 40
            verifier = SignedAuthorityGrantVerifier(b"s" * 32, revoked_grants={"G-REVOKED"})
            obs = [{
                "failure_signature": "STALE_BASE_SHA_DRIFT",
                "root_cause": "Promotion attempted after remote branch advanced.",
                "target_skill_name": "kirion-git",
                "proposed_guidance": "Always re-read HEAD SHA immediately before promotion.",
                "discriminating_test_name": "test_stale_base_sha_refused",
                "evidence_refs": ["issue-44-comment-1"],
            }]
            out = km.review_session_experience(
                mission_id="M-FEI-01",
                session_id="sess-py-1",
                observed_sha=sha,
                author_id="antigravity-writer",
                observations=obs,
            )
            pid = out["proposals"][0]["proposal_id"]
            proposal_on_disk = json.loads(Path(out["proposals"][0]["proposal_path"]).read_text(encoding="utf-8"))
            p_hash = hashlib.sha256(_canonical_json(proposal_on_disk).encode("utf-8")).hexdigest()
            now_s = int(time.time())

            def mk(grant_ref: str, reviewer: str, author: str = "antigravity-writer", decision: str = "REJECTED", ph: str = p_hash) -> dict:
                return verifier.sign_grant({
                    "grant_ref": grant_ref,
                    "proposal_id": pid,
                    "proposal_sha256": ph,
                    "reviewer_id": reviewer,
                    "author_id": author,
                    "decision": decision,
                    "issued_at": now_s - 5,
                    "expires_at": now_s + 3600,
                    "revoked": False,
                })

            # Self-approval refused
            with self.assertRaisesRegex(AuthorityError, "SELF_APPROVAL_DENIED"):
                km.record_proposal_disposition(
                    pid, authenticated_actor_id="antigravity-writer", decision="VERIFIED_FOR_PROMOTION",
                    rationale="Self", signed_grant_envelope=mk("G-SELF", "antigravity-writer", decision="VERIFIED_FOR_PROMOTION"),
                    authority_verifier=verifier,
                )
            # Reviewer impersonation refused
            with self.assertRaisesRegex(AuthorityError, "REVIEWER_IMPERSONATION_DENIED"):
                km.record_proposal_disposition(
                    pid, authenticated_actor_id="kirion-nox", decision="REJECTED",
                    rationale="Imp", signed_grant_envelope=mk("G-IMP", "engineer-kirch"),
                    authority_verifier=verifier,
                )
            # Revoked grant refused
            with self.assertRaisesRegex(AuthorityError, "SIGNED_GRANT_REVOKED"):
                km.record_proposal_disposition(
                    pid, authenticated_actor_id="kirion-nox", decision="REJECTED",
                    rationale="Rev", signed_grant_envelope=mk("G-REVOKED", "kirion-nox"),
                    authority_verifier=verifier,
                )
            # Forged MAC refused
            forged = mk("G-OK", "kirion-nox")
            forged["mac"] = "0" * 64
            with self.assertRaisesRegex(AuthorityError, "SIGNED_GRANT_FORGED_OR_TAMPERED"):
                km.record_proposal_disposition(
                    pid, authenticated_actor_id="kirion-nox", decision="REJECTED",
                    rationale="Forged", signed_grant_envelope=forged,
                    authority_verifier=verifier,
                )
            # Valid signed non-author disposition succeeds
            rej = km.record_proposal_disposition(
                pid, authenticated_actor_id="kirion-nox", decision="REJECTED",
                rationale="Needs stronger counterexample.", signed_grant_envelope=mk("G-OK", "kirion-nox"),
                authority_verifier=verifier,
            )
            self.assertEqual(rej["decision"], "REJECTED")
            self.assertEqual(rej["doctrine_mutated"], False)

    def test_skill_evolution_signed_authority_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "forge-repo"
            repo.mkdir()
            _git(repo, "init", "-b", "feat/skill-evo")

            skill_rel = ".agents/skills/kirion-testing/SKILL.md"
            skill_file = repo / skill_rel
            skill_file.parent.mkdir(parents=True)
            skill_text = "---\nname: kirion-testing\ndescription: Testing discipline\n---\nVerify all tests.\n"
            skill_bytes = skill_text.encode("utf-8")
            skill_file.write_bytes(skill_bytes)
            _git(repo, "add", skill_rel)
            _git(repo, "commit", "-m", "chore: add pinned skill")
            skill_commit = _git(repo, "rev-parse", "HEAD")

            manifest = {
                "name": "kirion-skill-arsenal",
                "version": "0.3.0",
                "status": "draft-not-adopted",
                "noAutomaticMerge": True,
                "noAutomaticProjectPolicyAdoption": True,
                "registry_version": 1,
                "candidate_count": 1,
                "registry": [{
                    "id": "kirion-testing",
                    "kind": "skill",
                    "source": {
                        "repository_id": 1377058358,
                        "repository_name": "Kirjane/Operation-FORGE.kirion",
                        "commit_sha": skill_commit,
                        "path": skill_rel,
                        "blob_sha": _blob_sha(skill_bytes),
                        "bytes": len(skill_bytes),
                        "sha256": hashlib.sha256(skill_bytes).hexdigest(),
                    },
                    "dependencies": [],
                    "hosts": {"chatgpt": "MANUAL", "codex": "MANUAL", "antigravity": "MANUAL", "fixture": "FIXTURE"},
                    "status": "CANDIDATE",
                    "description": "Testing discipline skill",
                }],
                "stage_optional": {"PRE_DESIGN": [], "PRE_IMPLEMENTATION": [], "PRE_DELIVERY": [], "POST_DEPLOY": []},
                "task_optional": {"general": []},
            }
            manifest_file = repo / "arsenal" / "manifest.json"
            manifest_file.parent.mkdir(parents=True)
            manifest_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            _git(repo, "add", "arsenal/manifest.json")
            _git(repo, "commit", "-m", "chore: pin arsenal manifest")
            reg_commit = _git(repo, "rev-parse", "HEAD")

            sources = PinnedGitSources({1377058358: ("Kirjane/Operation-FORGE.kirion", repo)})
            registry = SkillRegistry(sources, repository_id=1377058358, repository_name="Kirjane/Operation-FORGE.kirion", registry_commit=reg_commit)
            evo = SkillEvolutionEngine(registry, tmp_path / "proposals")
            verifier = SignedAuthorityGrantVerifier(b"v" * 32)

            text, identity = evo.read_pinned_skill("kirion-testing")
            self.assertEqual(text, skill_text)
            prop = evo.propose_skill_patch(
                skill_id="kirion-testing",
                proposed_content=skill_text + "Close SQLite connections deterministically.\n",
                author_id="antigravity-writer",
                mission_id="M-SKILL-1",
                observed_sha=reg_commit,
                rationale="Prevent file locks.",
                discriminating_test_name="test_sqlite_close",
                expected_baseline_sha256=identity["sha256"],
            )
            prop_body = {k: v for k, v in prop.items() if k != "proposal_path"}
            prop_hash = hashlib.sha256(_canonical_json(prop_body).encode("utf-8")).hexdigest()
            now_s = int(time.time())
            grant_approve = verifier.sign_grant({
                "grant_ref": "G-SKILL-1",
                "proposal_id": prop["proposal_id"],
                "proposal_sha256": prop_hash,
                "reviewer_id": "kirion-nox",
                "author_id": "antigravity-writer",
                "decision": "APPROVED_FOR_PR",
                "issued_at": now_s - 5,
                "expires_at": now_s + 3600,
                "revoked": False,
            })
            approved = evo.validate_pin_and_rollback(
                prop,
                authenticated_actor_id="kirion-nox",
                decision="APPROVED_FOR_PR",
                rationale="Delta scan and test verified.",
                current_manifest_pin=identity,
                signed_grant_envelope=grant_approve,
                authority_verifier=verifier,
            )
            self.assertEqual(approved["status"], "VERIFIED_READY_FOR_GOVERNED_PR")

            # Tampered proposal payload rejected against signed grant
            tampered_prop = {**prop, "rationale": "Tampered after signing"}
            with self.assertRaisesRegex(AuthorityError, "GRANT_PAYLOAD_MISMATCH"):
                evo.validate_pin_and_rollback(
                    tampered_prop,
                    authenticated_actor_id="kirion-nox",
                    decision="APPROVED_FOR_PR",
                    rationale="Tampered",
                    current_manifest_pin=identity,
                    signed_grant_envelope=grant_approve,
                    authority_verifier=verifier,
                )

    def test_host_session_bridge_and_fail_closed_native_boundary(self) -> None:
        blocked = native_workflow_entry("feature_delivery", "antigravity", {"allow": True})
        self.assertEqual(blocked["status"], "BLOCKED")
        self.assertEqual(blocked["invoked"], False)
        self.assertEqual(blocked["promotion_authorized"], False)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            wt = tmp_path / "worktree"
            wt.mkdir()
            _git(wt, "init", "-b", "main")
            (wt / "src").mkdir()
            (wt / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
            _git(wt, "add", ".")
            _git(wt, "commit", "-m", "init")
            _git(wt, "checkout", "-b", "feat/host-bridge")
            feat_head = _git(wt, "rev-parse", "HEAD")

            bridge = HostSessionBridge(tmp_path / "state", allowed_worktree_roots=(tmp_path,))
            bridge.bind_session(
                session_id="host-2", mission_id="M-1", host_id="antigravity",
                actor_id="antigravity-writer", grant_ref="G-2", worktree_root=wt,
                expected_base_sha=feat_head, allowed_write_paths=["src/"],
            )
            self.assertTrue(bridge.validate_effect_scope("host-2", "src/app.py", actor_id="antigravity-writer")["permitted"])
            with self.assertRaisesRegex(AuthorityError, "CONSTITUTIONAL_WRITE_DENIED"):
                bridge.validate_effect_scope("host-2", "AGENTS.md", actor_id="antigravity-writer")

            # Intermediate symlink directory rejected (executes unconditionally on Linux)
            outside = tmp_path / "outside"
            outside.mkdir()
            (outside / "pwn.py").write_text("x=1\n", encoding="utf-8")
            sym_dir = wt / "src" / "linked"
            try:
                sym_dir.symlink_to(outside, target_is_directory=True)
            except OSError:
                pass
            else:
                with self.assertRaisesRegex(AuthorityError, "EFFECT_SYMLINK_TARGET_DENIED"):
                    bridge.validate_effect_scope("host-2", "src/linked/pwn.py", actor_id="antigravity-writer")

            cp = bridge.record_checkpoint("host-2", stage="PRE_DELIVERY", summary="Unit tests passed.", actor_id="antigravity-writer")
            self.assertEqual(cp["seq"], 1)
            rec = bridge.recover_session("host-2", expected_host_id="codex")
            self.assertTrue(rec["recovered"] and rec["chain_verified"] and rec["cross_host_continuation"])


if __name__ == "__main__":
    unittest.main()

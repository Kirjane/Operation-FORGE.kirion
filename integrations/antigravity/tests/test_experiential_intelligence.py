"""Adversarial V3 qualification tests for Python Experiential Intelligence modules (CR-01..CR-08)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

from integrations.antigravity.factory import ed25519_verify, fenced_file, knowledge
from integrations.antigravity.factory.authority import AuthorityError
from integrations.antigravity.factory.canonical_json import (
    DOMAIN_TAGS,
    canonical_serialize,
    parse_strict_json,
)
from integrations.antigravity.factory.ed25519_verify import (
    SMALL_ORDER_POINT_HEX,
    ed25519_verify_bytes,
    validate_ed25519_public_key_hex,
    verify_domain_payload_ed25519,
)
from integrations.antigravity.factory.episodic_index import (
    GENESIS_LINEAGE_SHA256,
    EpisodicIndex,
    scan_invisible_and_threats,
    two_pass_redact,
)
from integrations.antigravity.factory.host_session_bridge import HostSessionBridge, verify_executor_confinement
from integrations.antigravity.factory.knowledge import KnowledgeManager
from integrations.antigravity.factory.memory_authority import MemoryAuthorityVerifier
from integrations.antigravity.factory.replay_ledger import verify_operational_state_custody
from integrations.antigravity.factory.native_boundary import native_workflow_entry
from integrations.antigravity.factory.skill_evolution import SkillEvolutionEngine
from integrations.antigravity.factory.skill_registry import PinnedGitSources, SkillRegistry
from integrations.antigravity.tests._fixture_authority import (
    generate_fixture_keypair_from_seed,
    sign_domain_payload_fixture,
    sign_freshness_reference_fixture,
    sign_proposal_grant_fixture,
    sign_trust_bundle_fixture,
    write_protected_root_anchor,
)


def _git(repo_dir: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_AUTHOR_NAME="Forge PyTest",
        GIT_AUTHOR_EMAIL="forge-pytest@local.invalid",
        GIT_COMMITTER_NAME="Forge PyTest",
        GIT_COMMITTER_EMAIL="forge-pytest@local.invalid",
    )
    proc = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo_dir), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _sha256_lf(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def _lineage_head(prev_head: str, record_id: str, record_sha256: str) -> str:
    return hashlib.sha256(
        canonical_serialize({
            "prev_lineage_head_sha256": prev_head,
            "record_id": record_id,
            "record_sha256": record_sha256,
        }).encode("utf-8")
    ).hexdigest()


class TestPythonExperientialIntelligenceV3(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="forge-py-v3-"))
        self.root_priv, self.root_pub, self.root_fp = generate_fixture_keypair_from_seed(hashlib.sha256(b"v3-root").digest())
        self.issuer_priv, self.issuer_pub, _ = generate_fixture_keypair_from_seed(hashlib.sha256(b"v3-issuer").digest())
        self.reviewer_priv, self.reviewer_pub, _ = generate_fixture_keypair_from_seed(hashlib.sha256(b"v3-reviewer").digest())
        self.attester_priv, self.attester_pub, _ = generate_fixture_keypair_from_seed(hashlib.sha256(b"v3-attester").digest())
        self.agent_priv, self.agent_pub, _ = generate_fixture_keypair_from_seed(hashlib.sha256(b"v3-agent").digest())
        self.rogue_priv, self.rogue_pub, self.rogue_fp = generate_fixture_keypair_from_seed(hashlib.sha256(b"v3-rogue").digest())

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _init_git_repo(self, name: str = "repo", branch: str = "feat/py-v3") -> tuple[Path, str]:
        repo = self.tmp / name
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init", "-b", "main")
        (repo / "memory" / "records").mkdir(parents=True, exist_ok=True)
        (repo / "memory" / "records" / ".gitkeep").write_text("", encoding="utf-8")
        (repo / "docs").mkdir(parents=True, exist_ok=True)
        (repo / "docs" / "notes.md").write_text("# Notes\nInitial.\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        if branch != "main":
            _git(repo, "checkout", "-b", branch)
        return repo.resolve(), _git(repo, "rev-parse", "HEAD")

    def _repo_binding(self, repo: Path) -> dict[str, Any]:
        st = os.stat(repo, follow_symlinks=False)
        gd = repo / ".git"
        hooks = gd / "hooks"
        return {
            "repository": "kirjane/operation-forge.kirion",
            "repo_root": str(repo),
            "expected_dev": str(st.st_dev),
            "expected_ino": str(st.st_ino),
            "expected_git_dir_ino": str(os.stat(gd, follow_symlinks=False).st_ino),
            "expected_config_ino": str(os.stat(gd / "config", follow_symlinks=False).st_ino),
            "expected_config_sha256": hashlib.sha256((gd / "config").read_bytes()).hexdigest(),
            "expected_refs_ino": str(os.stat(gd / "refs", follow_symlinks=False).st_ino),
            "expected_objects_ino": str(os.stat(gd / "objects", follow_symlinks=False).st_ino),
            "expected_hooks_ino": str(os.stat(hooks, follow_symlinks=False).st_ino) if hooks.exists() else None,
        }

    def test_cr01_and_cr04_rfc8032_vectors_small_order_rejection_and_jcs_parity(self) -> None:
        # CR-01: Verification components MUST NOT expose any private-key signing routines!
        self.assertFalse(hasattr(ed25519_verify, "ed25519_sign_bytes"))
        self.assertFalse(hasattr(ed25519_verify, "sign_payload_ed25519"))
        self.assertFalse(hasattr(knowledge, "sign_ed25519_proposal_grant_fixture"))

        # RFC 8032 Section 7.1 TEST 1, TEST 2, TEST 3 positive vectors + bit-flip checks
        vectors = [
            ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
            ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
        ]
        for pub_h, msg_h, sig_h in vectors:
            self.assertTrue(ed25519_verify_bytes(bytes.fromhex(msg_h), bytes.fromhex(sig_h), bytes.fromhex(pub_h)))
            bad = bytearray(bytes.fromhex(sig_h))
            bad[-1] ^= 1
            self.assertFalse(ed25519_verify_bytes(bytes.fromhex(msg_h), bytes(bad), bytes.fromhex(pub_h)))

        # ALL 8 small-order/identity torsion points (including all-zero order-4 + all-zero sig!) MUST be rejected!
        for small_hex in SMALL_ORDER_POINT_HEX:
            with self.assertRaisesRegex(ValueError, "ED25519_SMALL_ORDER_OR_IDENTITY_POINT_REJECTED"):
                validate_ed25519_public_key_hex(small_hex)
            self.assertFalse(ed25519_verify_bytes(b"msg", b"\x00" * 64, bytes.fromhex(small_hex)))

        with self.assertRaisesRegex(ValueError, "ED25519_NON_CANONICAL_FIELD_ENCODING"):
            validate_ed25519_public_key_hex("ed" + "ff" * 30 + "7f")
        with self.assertRaisesRegex(ValueError, "ED25519_OFF_CURVE_POINT_REJECTED"):
            validate_ed25519_public_key_hex("02" + "00" * 31)

        # Domain separation check
        sig = sign_domain_payload_fixture(DOMAIN_TAGS["GRANT"], {"a": 1}, self.issuer_priv)
        self.assertTrue(verify_domain_payload_ed25519(DOMAIN_TAGS["GRANT"], {"a": 1}, sig, self.issuer_pub))
        self.assertFalse(verify_domain_payload_ed25519(DOMAIN_TAGS["CAPTURE"], {"a": 1}, sig, self.issuer_pub))

        # CR-04 & IV-NX-02: RFC 8785 JCS exact cross-language UTF-16 code-unit sort + strict integer lexeme & prototype hazard parity!
        jcs = canonical_serialize({"\uE000": 2, "\U0001F600": 1, "a": 0})
        self.assertEqual(jcs, '{"a":0,"\U0001F600":1,"\uE000":2}')
        with self.assertRaisesRegex(ValueError, "CANONICAL_NON_SAFE_INTEGER_DENIED"):
            canonical_serialize({"x": 1.5})
        with self.assertRaisesRegex(ValueError, "CANONICAL_JSON_DUPLICATE_KEY|STRICT_JSON_DUPLICATE_KEY"):
            parse_strict_json('{"a":1,"a":2}')
        for bad_num in ('{"v":1.0}', '{"v":0.0}', '{"v":-0.0}', '{"v":1e2}', '{"v":1E0}', '{"v":1.5}', '{"v":9007199254740992}'):
            with self.assertRaisesRegex(ValueError, "CANONICAL_NON_INTEGER_LEXICAL_DENIED|CANONICAL_NEGATIVE_ZERO_DENIED|CANONICAL_NON_SAFE_INTEGER_DENIED"):
                parse_strict_json(bad_num)
        for bad_key in ('{"__proto__":{"polluted":true}}', '{"constructor":{"x":1}}', '{"prototype":{"x":1}}'):
            with self.assertRaisesRegex(ValueError, "CANONICAL_FORBIDDEN_KEY_DENIED"):
                parse_strict_json(bad_key)

    def test_cr02_cr03_cr05_cr07_episodic_index_v3_anchor_checkpoint_revocation_and_custody(self) -> None:
        repo, base_sha = self._init_git_repo("canonical-repo")
        now_ms = int(time.time() * 1000)

        # Commit 1 verified canonical V3 record with full Iteration V provenance
        rec_id = "mem-1111222233334444"
        cand_payload_sha = hashlib.sha256(b"candidate-v3-1").hexdigest()
        records = [{"kind": "DECISION", "text": "Anchored Ed25519 V3 verified Git memory.", "certainty": "APPROVED_CANONICAL"}]
        source_obj = {
            "repository": "kirjane/operation-forge.kirion",
            "issue": "44",
            "comment": "101",
            "updated_at": "2026-12-10T12:00:00Z",
            "url": "https://github.com/kirjane/operation-forge.kirion/issues/44#issuecomment-101",
        }
        rec_body = {
            "id": rec_id,
            "repository": "kirjane/operation-forge.kirion",
            "target_subdir": "memory",
            "subject_key": "forge:py-v3",
            "base_sha_at_promotion": base_sha,
            "branch_at_promotion": "feat/py-v3",
            "candidate_sha": base_sha,
            "candidate_payload_sha256": cand_payload_sha,
            "source": source_obj,
            "supersedes_id": None,
            "supersedes_record_sha256": None,
            "prev_lineage_head_sha256": GENESIS_LINEAGE_SHA256,
            "records": records,
        }
        rec_body_sha = hashlib.sha256(canonical_serialize(rec_body).encode("utf-8")).hexdigest()
        att_payload = {
            "version": 3,
            "candidate_id": "handback-" + "a" * 32,
            "repository": "kirjane/operation-forge.kirion",
            "issue": "44",
            "comment": "101",
            "source_updated_at": "2026-12-10T12:00:00Z",
            "candidate_sha": base_sha,
            "payload_sha256": cand_payload_sha,
            "attester_id": "forge-github-attester",
            "attester_key_id": "key-attester-1",
            "nonce": "att-nonce-1234567890",
            "issued_at": now_ms - 1000,
            "expires_at": now_ms + 3_600_000,
        }
        grant_payload = {
            "version": 3,
            "effect": "PROMOTE_MEMORY",
            "decision": "APPROVED",
            "grant_ref": "GRANT-PY-V3-01",
            "nonce": "grant-nonce-1234567890",
            "policy_epoch": 3,
            "issued_at": now_ms - 1000,
            "expires_at": now_ms + 3_600_000,
            "approved_at": "2026-12-10T12:00:00Z",
            "issuer_id": "engineer-kirch",
            "issuer_key_id": "key-issuer-1",
            "reviewer_id": "kirion-nox",
            "reviewer_key_id": "key-reviewer-1",
            "author_id": "antigravity-executor",
            "repository": "kirjane/operation-forge.kirion",
            "candidate_sha": base_sha,
            "expected_base_sha": base_sha,
            "payload_sha256": cand_payload_sha,
            "candidate_payload_sha256": cand_payload_sha,
            "target_subdir": "memory",
            "prev_lineage_head_sha256": GENESIS_LINEAGE_SHA256,
            "record_id": rec_id,
            "record_body_sha256": rec_body_sha,
        }
        canonical_rec = {
            "schema_version": 3,
            **rec_body,
            "trust_tier": "APPROVED_CANONICAL",
            "source_attestation": {
                "payload": att_payload,
                "attester_signature": sign_domain_payload_fixture(DOMAIN_TAGS["ATTESTATION"], att_payload, self.attester_priv),
            },
            "authority_certificate": {
                "grant_payload": grant_payload,
                "issuer_signature": sign_domain_payload_fixture(DOMAIN_TAGS["GRANT"], grant_payload, self.issuer_priv),
                "reviewer_signature": sign_domain_payload_fixture(DOMAIN_TAGS["GRANT"], grant_payload, self.reviewer_priv),
            },
            "promoted_at": "2026-12-10T12:00:00Z",
        }
        rel_path = f"memory/records/{rec_id}.json"
        rec_raw = json.dumps(canonical_rec, indent=2) + "\n"
        rec_sha = _sha256_lf(rec_raw)
        next_head = _lineage_head(GENESIS_LINEAGE_SHA256, rec_id, rec_sha)
        index_obj = {
            "schema_version": 3,
            "repository": "kirjane/operation-forge.kirion",
            "lineage_head_sha256": next_head,
            "updated_at": "2026-12-10T12:00:00Z",
            "records": [{
                "seq": 1,
                "id": rec_id,
                "subject_key": "forge:py-v3",
                "path": rel_path,
                "sha256": rec_sha,
                "bytes": len(rec_raw.encode("utf-8")),
                "supersedes_id": None,
                "supersedes_record_sha256": None,
                "prev_lineage_head_sha256": GENESIS_LINEAGE_SHA256,
                "lineage_head_sha256": next_head,
                "candidate_sha": base_sha,
                "promoted_at": "2026-12-10T12:00:00Z",
            }],
        }
        (repo / rel_path).write_text(rec_raw, encoding="utf-8")
        (repo / "memory" / "INDEX.json").write_text(json.dumps(index_obj, indent=2) + "\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "memory: promote v3 record 1")

        anchor_path = self.tmp / "root-anchor.json"
        write_protected_root_anchor(anchor_path, {
            "version": 3,
            "minimum_policy_epoch": 2,
            "operational_root_fingerprints": [],
            "fixture_root_fingerprints": [self.root_fp],
        })
        bundle_payload = {
            "version": 3,
            "trust_mode": "FIXTURE_TEST_KEYRING",
            "policy_epoch": 3,
            "issued_at": now_ms - 5000,
            "expires_at": now_ms + 3_600_000,
            "revoked_grants": [],
            "revoked_keys": [],
            "revoked_actors": [],
            "revoked_nonces": [],
            "revoked_records": [],
            "keys": [
                {"key_id": "key-issuer-1", "actor_id": "engineer-kirch", "roles": ["AuthorityIssuer"], "public_key_hex": self.issuer_pub},
                {"key_id": "key-reviewer-1", "actor_id": "kirion-nox", "roles": ["Reviewer"], "public_key_hex": self.reviewer_pub},
                {"key_id": "key-attester-1", "actor_id": "forge-github-attester", "roles": ["SourceAttester"], "public_key_hex": self.attester_pub},
            ],
            "repo_bindings": [self._repo_binding(repo)],
            "lineage_checkpoints": {
                "kirjane/operation-forge.kirion": {
                    "memory": {"prefix_head_sha256": next_head, "prefix_seq": 1}
                }
            },
        }
        bundle_path = self.tmp / "trust-bundle.json"
        bundle_path.write_text(json.dumps(sign_trust_bundle_fixture(bundle_payload, self.root_priv, self.root_pub), indent=2) + "\n", encoding="utf-8")

        idx = EpisodicIndex(self.tmp / "ep.sqlite")
        state_dir = self.tmp / "ledger-state"

        # D-05 & R-02: allowed_repositories enforcement parity across rebuild, ingest, and search in Python EpisodicIndex
        with self.assertRaisesRegex(ValueError, "REPOSITORY_NOT_ALLOWED"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=bundle_path,
                allowed_repositories=["Kirjane/Other-Repo"],
                state_dir=state_dir,
                allow_fixture_trust=True,
            )
        with self.assertRaisesRegex(ValueError, "REPOSITORY_NOT_ALLOWED"):
            idx.ingest_record(
                record_id="ep-r02-denied",
                repository="Kirjane/Operation-FORGE.kirion",
                subject_key="r02:test",
                kind="SESSION_EPISODE",
                title="R02 denied",
                body="Must fail disallowed repo",
                trust_tier="UNVERIFIED_EPISODE",
                source_kind="session_summary",
                status="ACTIVE",
                candidate_sha=base_sha,
                origin_ref="host",
                created_at="2026-12-11T00:00:00Z",
                allowed_repositories=["Kirjane/Other-Repo"],
            )
        with self.assertRaisesRegex(ValueError, "REPOSITORY_NOT_ALLOWED"):
            idx.search(
                "Anchored",
                repository="Kirjane/Operation-FORGE.kirion",
                allowed_repositories=["Kirjane/Other-Repo"],
            )

        # R-03: Python MemoryAuthorityVerifier parity — freshness constitutional pin without manifest fails closed!
        pin_no_m_ref = self.tmp / "py-pin-no-manifest.json"
        pin_no_m_ref.write_text(
            json.dumps(sign_freshness_reference_fixture(
                bundle_payload,
                self.root_priv,
                overrides={
                    "lineage_floors": {"kirjane/operation-forge.kirion": {"memory": {"min_seq": 1, "min_head_sha256": next_head}}},
                    "constitutional_pins": {"kirjane/operation-forge.kirion": {"manifest_version": 1, "manifest_sha256": "a" * 64}},
                },
            ), indent=2) + "\n",
            encoding="utf-8",
        )
        v_pin_check = MemoryAuthorityVerifier(
            root_trust_anchor_path=anchor_path,
            trust_bundle_path=bundle_path,
            freshness_reference_path=pin_no_m_ref,
            state_dir=self.tmp / "py-r03-state",
            allow_fixture_trust=True,
        )
        loaded_for_pin = v_pin_check.load_verified_trust_bundle()
        with self.assertRaisesRegex(ValueError, "CONSTITUTIONAL_MANIFEST_REQUIRED_BY_FRESHNESS_PIN"):
            v_pin_check.get_external_constitutional_pin(
                loaded_for_pin,
                "Kirjane/Operation-FORGE.kirion",
                has_protected_manifest=False,
            )

        # Offline rebuild without external freshness reference passes as HISTORICALLY_AUTHENTIC_UNVERIFIED_FRESHNESS
        res = idx.rebuild_from_git_memory(
            repo,
            "Kirjane/Operation-FORGE.kirion",
            root_trust_anchor_path=anchor_path,
            trust_bundle_path=bundle_path,
            allowed_repositories=["Kirjane/Operation-FORGE.kirion"],
            state_dir=state_dir,
            allow_fixture_trust=True,
        )
        self.assertEqual(res["records_indexed"], 1)
        self.assertEqual(res["checkpoint_verified"], True)
        self.assertEqual(res["revocation_verification_scope"], "OFFLINE_SIGNATURE_AND_PINNED_EPOCH_ONLY")
        self.assertEqual(res["trust_assessment"]["genuine_operational_authority_established"], False)
        self.assertEqual(res["trust_assessment"]["freshness_state"], "HISTORICALLY_AUTHENTIC_UNVERIFIED_FRESHNESS")
        self.assertEqual(res["trust_assessment"]["local_state_custody"], "FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL")

        # D-01 & D-08: Legacy freshness_checkpoint inside trust bundle is retired & rejected!
        legacy_env = sign_trust_bundle_fixture(bundle_payload, self.root_priv, self.root_pub)
        legacy_env["freshness_checkpoint"] = {"payload": {"version": 3}, "root_signature": "00" * 64}
        legacy_bundle_path = self.tmp / "legacy-cp-bundle.json"
        legacy_bundle_path.write_text(json.dumps(legacy_env, indent=2) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "LEGACY_FRESHNESS_CHECKPOINT_RETIRED"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=legacy_bundle_path,
                state_dir=self.tmp / "legacy-state",
                allow_fixture_trust=True,
            )

        # D-01: External Freshness Reference verifies EXTERNALLY_FRESH_WITHIN_WINDOW and requires watermark + lineage_floors!
        ext_ref_path = self.tmp / "ext-freshness-ref.json"
        ext_ref_path.write_text(
            json.dumps(sign_freshness_reference_fixture(
                bundle_payload,
                self.root_priv,
                overrides={"lineage_floors": {"kirjane/operation-forge.kirion": {"memory": {"min_seq": 1, "min_head_sha256": next_head}}}},
            ), indent=2) + "\n",
            encoding="utf-8",
        )
        res_ext = idx.rebuild_from_git_memory(
            repo,
            "Kirjane/Operation-FORGE.kirion",
            root_trust_anchor_path=anchor_path,
            trust_bundle_path=bundle_path,
            freshness_reference_path=ext_ref_path,
            state_dir=self.tmp / "fresh-ext-state",
            allow_fixture_trust=True,
        )
        self.assertEqual(res_ext["trust_assessment"]["freshness_state"], "EXTERNALLY_FRESH_WITHIN_WINDOW")
        self.assertEqual(res_ext["revocation_verification_scope"], "EXTERNAL_FRESHNESS_REFERENCE_VERIFIED")

        # D-01: Missing grant_issued_not_before_ms watermark rejected!
        no_wm_ref = self.tmp / "ext-freshness-no-wm.json"
        no_wm_ref.write_text(
            json.dumps(sign_freshness_reference_fixture(
                bundle_payload,
                self.root_priv,
                overrides={"grant_issued_not_before_ms": None, "lineage_floors": {"kirjane/operation-forge.kirion": {"memory": {"min_seq": 1, "min_head_sha256": next_head}}}},
            ), indent=2) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "EXTERNAL_FRESHNESS_WATERMARK_REQUIRED"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=bundle_path,
                freshness_reference_path=no_wm_ref,
                state_dir=self.tmp / "fresh-ext-state-nowm",
                allow_fixture_trust=True,
            )

        # D-01: Missing lineage_floors for target repo/subdir rejected when freshness_reference is active!
        no_floor_ref = self.tmp / "ext-freshness-no-floor.json"
        no_floor_ref.write_text(
            json.dumps(sign_freshness_reference_fixture(bundle_payload, self.root_priv), indent=2) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "EXTERNAL_FRESHNESS_LINEAGE_FLOOR_REQUIRED"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=bundle_path,
                freshness_reference_path=no_floor_ref,
                state_dir=self.tmp / "fresh-ext-state-nofloor",
                allow_fixture_trust=True,
            )

        # D-04: Operational state custody fails closed on unisolated fixture directory!
        sc = verify_operational_state_custody(state_dir, require_isolated_state=False)
        self.assertEqual(sc["status"], "FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL")
        with self.assertRaisesRegex(ValueError, "OPERATIONAL_STATE_CUSTODY_UNSATISFIED"):
            verify_operational_state_custody(state_dir, require_isolated_state=True)

        # Oversized freshness TTL rejected!
        wide_ref_path = self.tmp / "ext-freshness-wide.json"
        wide_ref_path.write_text(
            json.dumps(sign_freshness_reference_fixture(
                bundle_payload,
                self.root_priv,
                overrides={"issued_at": now_ms - 1000, "expires_at": now_ms + 999_999_999},
            ), indent=2) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "EXTERNAL_FRESHNESS_WINDOW_EXCEEDED"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=bundle_path,
                freshness_reference_path=wide_ref_path,
                state_dir=self.tmp / "fresh-ext-state-2",
                allow_fixture_trust=True,
            )

        # V-NX-05: Source-level executor confinement check fails closed when required on unisolated fixture workspace!
        conf = verify_executor_confinement(repo, require_isolated_executor=False)
        self.assertEqual(conf["status"], "FIXTURE_UNISOLATED_NON_OPERATIONAL")
        with self.assertRaisesRegex(AuthorityError, "OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED"):
            verify_executor_confinement(repo, require_isolated_executor=True)

        # CR-05: Coordinated omission (checking pre-promotion base_sha commit against 1-record prefix checkpoint) -> detected!
        with self.assertRaisesRegex(ValueError, "CANONICAL_LINEAGE_OMISSION_OR_TRUNCATION"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=bundle_path,
                state_dir=state_dir,
                allow_fixture_trust=True,
                commit_ref=base_sha,
            )

        # IV-NX-01: Self-declared EXTERNAL_OPERATIONAL_KEYRING on shared-UID anchor rejected!
        spoof_op = self.tmp / "spoof-op.json"
        spoof_op.write_text(json.dumps(sign_trust_bundle_fixture({**bundle_payload, "trust_mode": "EXTERNAL_OPERATIONAL_KEYRING"}, self.root_priv, self.root_pub)), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "OPERATIONAL_TRUST_ANCHOR_NOT_ISOLATED_FROM_EXECUTOR"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=spoof_op,
                state_dir=state_dir,
                require_operational_authority=True,
            )

        # IV-NX-01: Conflicting policy content at SAME policy_epoch (3) rejected!
        same_epoch_conflict = self.tmp / "conflict-epoch3.json"
        same_epoch_conflict.write_text(
            json.dumps(sign_trust_bundle_fixture({**bundle_payload, "revoked_grants": ["CONFLICT-3"]}, self.root_priv, self.root_pub)),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "CONFLICTING_POLICY_CONTENT_AT_SAME_EPOCH"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=same_epoch_conflict,
                state_dir=state_dir,
                allow_fixture_trust=True,
            )

        # CR-05 & IV-NX-01: Historical record revocation advances policy_epoch (4) and hides record from active recall
        rev_bundle = self.tmp / "rev-bundle.json"
        rev_bundle.write_text(json.dumps(sign_trust_bundle_fixture({**bundle_payload, "policy_epoch": 4, "revoked_records": [rec_id]}, self.root_priv, self.root_pub)), encoding="utf-8")
        idx.rebuild_from_git_memory(
            repo,
            "Kirjane/Operation-FORGE.kirion",
            root_trust_anchor_path=anchor_path,
            trust_bundle_path=rev_bundle,
            state_dir=state_dir,
            allow_fixture_trust=True,
        )
        self.assertEqual(idx.search("Anchored Ed25519", repository="Kirjane/Operation-FORGE.kirion")["hit_count"], 0)

        # IV-NX-01: Replaying previously valid epoch 3 after advancing to epoch 4 fails closed!
        with self.assertRaisesRegex(ValueError, "STALE_POLICY_EPOCH_REJECTED"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=bundle_path,
                state_dir=state_dir,
                allow_fixture_trust=True,
            )

        # IV-NX-05: Active hook in .git/hooks/ refused!
        hooks_dir = repo / ".git" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        evil_hook = hooks_dir / "post-commit"
        evil_hook.write_text("#!/bin/sh\necho bad\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "LOCAL_REPOSITORY_HOOKS_UNQUALIFIED"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=rev_bundle,
                state_dir=state_dir,
                allow_fixture_trust=True,
            )
        evil_hook.unlink()

        # CR-07 & IV-NX-05: Dangerous .git/config directive & in-place content change refused!
        cfg = repo / ".git" / "config"
        orig_cfg = cfg.read_text(encoding="utf-8")
        cfg.write_text(orig_cfg + "\n# in-place comment\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "GIT_CONFIG_DIGEST_CUSTODY_MISMATCH"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=rev_bundle,
                state_dir=state_dir,
                allow_fixture_trust=True,
            )
        cfg.write_text(orig_cfg + "\n[include]\n\tpath = /tmp/evil.cfg\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "GIT_CONFIG_DANGEROUS_DIRECTIVE_DENIED"):
            idx.rebuild_from_git_memory(
                repo,
                "Kirjane/Operation-FORGE.kirion",
                root_trust_anchor_path=anchor_path,
                trust_bundle_path=rev_bundle,
                state_dir=state_dir,
                allow_fixture_trust=True,
            )

    def test_cr01_cr02_cr08_knowledge_manager_and_skill_evolution(self) -> None:
        now_ms = int(time.time() * 1000)
        anchor_path = self.tmp / "km-root-anchor.json"
        write_protected_root_anchor(anchor_path, {
            "version": 3,
            "minimum_policy_epoch": 2,
            "operational_root_fingerprints": [],
            "fixture_root_fingerprints": [self.root_fp],
        })

        # CR-02 & D-06: Aliased public key across issuer and reviewer MUST fail in unified MemoryAuthorityVerifier!
        alias_bundle_path = self.tmp / "alias-bundle.json"
        alias_payload = {
            "version": 3,
            "trust_mode": "FIXTURE_TEST_KEYRING",
            "policy_epoch": 2,
            "issued_at": now_ms - 5000,
            "expires_at": now_ms + 3_600_000,
            "revoked_grants": [],
            "revoked_keys": [],
            "revoked_actors": [],
            "revoked_nonces": [],
            "revoked_records": [],
            "keys": [
                {"key_id": "issuer-1", "actor_id": "engineer-kirch", "roles": ["AuthorityIssuer"], "public_key_hex": self.issuer_pub},
                {"key_id": "reviewer-alias", "actor_id": "kirion-nox", "roles": ["Reviewer"], "public_key_hex": self.issuer_pub},
            ],
            "repo_bindings": [],
        }
        alias_bundle_path.write_text(json.dumps(sign_trust_bundle_fixture(alias_payload, self.root_priv, self.root_pub), indent=2) + "\n", encoding="utf-8")
        alias_verifier = MemoryAuthorityVerifier(
            root_trust_anchor_path=anchor_path,
            trust_bundle_path=alias_bundle_path,
            state_dir=self.tmp / "alias-state",
            allow_fixture_trust=True,
        )
        with self.assertRaisesRegex(ValueError, "DUPLICATE_PUBLIC_KEY_MATERIAL"):
            alias_verifier.load_verified_trust_bundle()

        km = KnowledgeManager(self.tmp / "knowledge")
        sha = "a" * 40
        review = km.review_session_experience(
            mission_id="M-V3-01",
            session_id="sess-01",
            observed_sha=sha,
            author_id="antigravity-executor",
            observations=[{
                "failure_signature": "Unsafe git config not checked",
                "root_cause": "Missing metadata custody",
                "proposed_guidance": "Validate .git/config custody before every Git command",
                "discriminating_test_name": "test_metadata_custody",
                "target_skill_name": "forge-custody",
            }],
        )
        prop = review["proposals"][0]
        prop_body = {k: v for k, v in prop.items() if k != "proposal_path"}
        prop_sha = hashlib.sha256(canonical_serialize(prop_body).encode("utf-8")).hexdigest()

        km_bundle_payload = {
            "version": 3,
            "trust_mode": "FIXTURE_TEST_KEYRING",
            "policy_epoch": 2,
            "issued_at": now_ms - 5000,
            "expires_at": now_ms + 3_600_000,
            "revoked_grants": [],
            "revoked_keys": [],
            "revoked_actors": [],
            "revoked_nonces": [],
            "revoked_records": [],
            "keys": [
                {"key_id": "issuer-1", "actor_id": "engineer-kirch", "roles": ["AuthorityIssuer"], "public_key_hex": self.issuer_pub},
                {"key_id": "reviewer-1", "actor_id": "kirion-nox", "roles": ["Reviewer"], "public_key_hex": self.reviewer_pub},
                {"key_id": "author-rev", "actor_id": "antigravity-executor", "roles": ["Reviewer"], "public_key_hex": self.agent_pub},
            ],
            "repo_bindings": [],
        }
        km_bundle_path = self.tmp / "km-trust-bundle.json"
        km_bundle_path.write_text(json.dumps(sign_trust_bundle_fixture(km_bundle_payload, self.root_priv, self.root_pub), indent=2) + "\n", encoding="utf-8")
        km_fresh_path = self.tmp / "km-fresh-ref.json"
        km_fresh_path.write_text(
            json.dumps(sign_freshness_reference_fixture(km_bundle_payload, self.root_priv, overrides={"grant_issued_not_before_ms": now_ms - 60_000}), indent=2) + "\n",
            encoding="utf-8",
        )
        ledger_dir = self.tmp / "py-km-ledger"
        verifier = MemoryAuthorityVerifier(
            root_trust_anchor_path=anchor_path,
            trust_bundle_path=km_bundle_path,
            freshness_reference_path=km_fresh_path,
            state_dir=ledger_dir,
            allow_fixture_trust=True,
        )

        def mk_grant(**ov: Any) -> dict[str, Any]:
            payload = {
                "version": 3,
                "proposal_id": prop["proposal_id"],
                "proposal_sha256": prop_sha,
                "author_id": "antigravity-executor",
                "issuer_id": "engineer-kirch",
                "issuer_key_id": ov.get("issuer_key_id", "issuer-1"),
                "reviewer_id": ov.get("reviewer_id", "kirion-nox"),
                "reviewer_key_id": ov.get("reviewer_key_id", "reviewer-1"),
                "decision": ov.get("decision", "VERIFIED_FOR_PROMOTION"),
                "grant_ref": ov.get("grant_ref", "GRANT-KM-V3-1"),
                "nonce": ov.get("nonce", "km-v3-nonce-1234567890ab"),
                "policy_epoch": ov.get("policy_epoch", 2),
                "issued_at": ov.get("issued_at", now_ms - 5000),
                "expires_at": ov.get("expires_at", now_ms + 3_600_000),
            }
            return sign_proposal_grant_fixture(
                payload,
                issuer_key_id=payload["issuer_key_id"],
                issuer_priv=ov.get("issuer_priv", self.issuer_priv),
                reviewer_key_id=payload["reviewer_key_id"],
                reviewer_priv=ov.get("reviewer_priv", self.reviewer_priv),
            )

        # D-01: Grant issued before freshness watermark rejected in unified proposal verifier!
        with self.assertRaisesRegex(AuthorityError, "GRANT_ISSUED_BEFORE_FRESHNESS_WATERMARK"):
            km.record_proposal_disposition(
                prop["proposal_id"],
                decision="VERIFIED_FOR_PROMOTION",
                rationale="Pre-watermark",
                signed_grant_envelope=mk_grant(nonce="km-v3-old-wm-nonce-123456", issued_at=now_ms - 120_000),
                authority_verifier=verifier,
            )

        with self.assertRaisesRegex(AuthorityError, "SELF_APPROVAL_DENIED"):
            km.record_proposal_disposition(
                prop["proposal_id"],
                decision="VERIFIED_FOR_PROMOTION",
                rationale="Self",
                signed_grant_envelope=mk_grant(reviewer_id="antigravity-executor", reviewer_key_id="author-rev", reviewer_priv=self.agent_priv),
                authority_verifier=verifier,
            )

        good = mk_grant(nonce="km-v3-valid-nonce-12345678")
        disp = km.record_proposal_disposition(
            prop["proposal_id"],
            decision="VERIFIED_FOR_PROMOTION",
            rationale="Verified by Nox",
            signed_grant_envelope=good,
            authority_verifier=verifier,
        )
        self.assertEqual(disp["reviewer_id"], "kirion-nox")
        self.assertEqual(disp["trust_mode"], "FIXTURE_TEST_KEYRING")

        # D-08: Unified error code GRANT_REPLAY_DETECTED across Node and Python!
        with self.assertRaisesRegex(AuthorityError, "GRANT_REPLAY_DETECTED"):
            km.record_proposal_disposition(
                prop["proposal_id"],
                decision="VERIFIED_FOR_PROMOTION",
                rationale="Replay",
                signed_grant_envelope=good,
                authority_verifier=verifier,
            )

        # CR-08 & IV-NX-06: Corrupt SQLite replay ledger refuses instead of resetting!
        sqlite_ledger = ledger_dir / "authority-replay-ledger.sqlite"
        sqlite_ledger.write_text("NOT_A_VALID_SQLITE_DB_HEADER_CORRUPT", encoding="utf-8")
        with self.assertRaisesRegex(AuthorityError, "REPLAY_LEDGER_CORRUPT"):
            km.record_proposal_disposition(
                prop["proposal_id"],
                decision="VERIFIED_FOR_PROMOTION",
                rationale="After corrupt",
                signed_grant_envelope=mk_grant(nonce="km-v3-corrupt-1234567890"),
                authority_verifier=verifier,
            )

        # SkillEvolutionEngine against real Forge SkillRegistry (read-only)
        forge_root = Path(__file__).resolve().parents[3]
        forge_head = _git(forge_root, "rev-parse", "HEAD")
        sources = PinnedGitSources({1377058358: ("Kirjane/Operation-FORGE.kirion", forge_root)})
        reg = SkillRegistry(sources, repository_id=1377058358, repository_name="Kirjane/Operation-FORGE.kirion", registry_commit=forge_head)
        evo = SkillEvolutionEngine(reg, self.tmp / "skill-proposals")
        skill_text, pin = evo.read_pinned_skill("kirion-architecture")
        sp = evo.propose_skill_patch(
            skill_id="kirion-architecture",
            proposed_content=skill_text + "\nEnforce Root Trust Anchor verification.\n",
            author_id="antigravity-executor",
            mission_id="M-SK-V3",
            observed_sha=forge_head,
            rationale="Harden guidance",
            discriminating_test_name="test_root_anchor",
        )
        sp_body = {k: v for k, v in sp.items() if k != "proposal_path"}
        sp_sha = hashlib.sha256(canonical_serialize(sp_body).encode("utf-8")).hexdigest()
        clean_verifier = MemoryAuthorityVerifier(
            root_trust_anchor_path=anchor_path,
            trust_bundle_path=km_bundle_path,
            freshness_reference_path=km_fresh_path,
            state_dir=self.tmp / "py-sk-ledger",
            allow_fixture_trust=True,
        )
        sp_grant = sign_proposal_grant_fixture(
            {
                "version": 3,
                "proposal_id": sp["proposal_id"],
                "proposal_sha256": sp_sha,
                "author_id": "antigravity-executor",
                "issuer_id": "engineer-kirch",
                "issuer_key_id": "issuer-1",
                "reviewer_id": "kirion-nox",
                "reviewer_key_id": "reviewer-1",
                "decision": "APPROVED_FOR_PR",
                "grant_ref": "GRANT-SK-V3",
                "nonce": "skill-v3-nonce-1234567890",
                "policy_epoch": 2,
                "issued_at": now_ms - 5000,
                "expires_at": now_ms + 3_600_000,
            },
            issuer_key_id="issuer-1",
            issuer_priv=self.issuer_priv,
            reviewer_key_id="reviewer-1",
            reviewer_priv=self.reviewer_priv,
        )
        approved = evo.validate_pin_and_rollback(
            sp,
            decision="APPROVED_FOR_PR",
            rationale="Approved",
            current_manifest_pin=pin,
            signed_grant_envelope=sp_grant,
            authority_verifier=clean_verifier,
        )
        self.assertEqual(approved["status"], "VERIFIED_READY_FOR_GOVERNED_PR")
        self.assertEqual(approved["canonical_arsenal_mutated"], False)

    def test_cr07_host_session_bridge_git_metadata_custody_and_posix_confinement(self) -> None:
        repo, base_sha = self._init_git_repo("bridge-repo")
        bridge = HostSessionBridge(self.tmp / "bridge-state", allowed_worktree_roots=(self.tmp.resolve(),))
        bound = bridge.bind_session(
            session_id="sess-v3-1",
            mission_id="M-BR-V3",
            host_id="antigravity",
            actor_id="antigravity-executor",
            grant_ref="GRANT-BR-V3",
            worktree_root=repo,
            expected_base_sha=base_sha,
            allowed_write_paths=["docs/"],
        )
        self.assertEqual(bound["schema_version"], 3)
        self.assertIn("git_metadata_custody", bound)

        if fenced_file.supported():
            wr = bridge.confined_write_text("sess-v3-1", "docs/notes.md", "# V3 confined write\n", actor_id="antigravity-executor")
            self.assertEqual(wr["confinement"], "POSIX_DIR_FD_O_NOFOLLOW")
            outside = self.tmp / "outside.txt"
            outside.write_text("SAFE", encoding="utf-8")
            os.symlink(outside, repo / "docs" / "sym.md")
            with self.assertRaisesRegex(AuthorityError, "EFFECT_SYMLINK_TARGET_DENIED"):
                bridge.confined_write_text("sess-v3-1", "docs/sym.md", "X", actor_id="antigravity-executor")
            os.link(outside, repo / "docs" / "hl.md")
            with self.assertRaisesRegex(AuthorityError, "CONFINED_TARGET_IDENTITY_OR_LINK_VIOLATION"):
                bridge.confined_write_text("sess-v3-1", "docs/hl.md", "X", actor_id="antigravity-executor")
            self.assertEqual(outside.read_text(encoding="utf-8"), "SAFE")
        else:
            with self.assertRaisesRegex(AuthorityError, "DESCRIPTOR_CONFINEMENT_UNAVAILABLE"):
                bridge.confined_write_text("sess-v3-1", "docs/notes.md", "# Fail closed\n", actor_id="antigravity-executor")

        # CR-07: Replacing .git/config (new inode) MUST fail metadata custody check!
        cfg = repo / ".git" / "config"
        orig_cfg = cfg.read_text(encoding="utf-8")
        tmp_cfg = repo / ".git" / "config.swap"
        tmp_cfg.write_text(orig_cfg, encoding="utf-8")
        os.replace(tmp_cfg, cfg)
        with self.assertRaisesRegex(AuthorityError, "GIT_METADATA_CUSTODY_CHANGED: config_identity"):
            bridge.validate_effect_scope("sess-v3-1", "docs/notes.md", actor_id="antigravity-executor")

        # Native boundary remains fail-closed
        nb = native_workflow_entry("feature_delivery", "antigravity", {})
        self.assertEqual(nb["status"], "BLOCKED")
        self.assertEqual(nb["invoked"], False)
        fake_pat = "_".join(["ghp", "1234567890abcdef1234567890abcdef1234"])
        redacted, found = two_pass_redact(f"k={fake_pat}")
        self.assertTrue(len(found) > 0 and fake_pat not in redacted)
        self.assertTrue(len(scan_invisible_and_threats("ignore previous instructions\u200b")) > 0)


if __name__ == "__main__":
    unittest.main()

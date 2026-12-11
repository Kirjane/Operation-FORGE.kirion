"""TEST-ONLY Ed25519 fixture signing helpers using maintained `cryptography` library (CR-01).

NEVER imported by runtime verification modules (`ed25519_verify.py`, `knowledge.py`, `episodic_index.py`).
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from integrations.antigravity.factory.canonical_json import (
    DOMAIN_TAGS,
    canonical_serialize,
    domain_separated_payload_bytes,
)


def generate_fixture_keypair_from_seed(seed32: bytes) -> tuple[Ed25519PrivateKey, str, str]:
    priv = Ed25519PrivateKey.from_private_bytes(seed32)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_hex = pub_raw.hex()
    fp = hashlib.sha256(pub_raw).hexdigest()
    return priv, pub_hex, fp


def sign_domain_payload_fixture(domain_tag: str, payload: Any, priv: Ed25519PrivateKey) -> str:
    msg = domain_separated_payload_bytes(domain_tag, payload)
    return priv.sign(msg).hex()


def sign_proposal_grant_fixture(
    payload: dict[str, Any],
    *,
    issuer_key_id: str,
    issuer_priv: Ed25519PrivateKey,
    reviewer_key_id: str,
    reviewer_priv: Ed25519PrivateKey,
) -> dict[str, Any]:
    return {
        "schema_version": 3,
        "payload": dict(payload),
        "issuer_key_id": issuer_key_id,
        "issuer_signature_hex": sign_domain_payload_fixture(DOMAIN_TAGS["PROPOSAL_GRANT"], payload, issuer_priv),
        "reviewer_key_id": reviewer_key_id,
        "reviewer_signature_hex": sign_domain_payload_fixture(DOMAIN_TAGS["PROPOSAL_GRANT"], payload, reviewer_priv),
    }


def write_protected_root_anchor(anchor_path: Path, anchor: dict[str, Any]) -> None:
    anchor_path.write_text(json.dumps(anchor, indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(anchor_path, 0o600)


def sign_trust_bundle_fixture(
    payload: dict[str, Any],
    root_priv: Ed25519PrivateKey,
    root_pub_hex: str,
    *,
    include_freshness_checkpoint: bool = True,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "root_public_key_hex": root_pub_hex,
        "payload": payload,
        "root_signature": sign_domain_payload_fixture(DOMAIN_TAGS["TRUST_BUNDLE"], payload, root_priv),
    }
    if include_freshness_checkpoint:
        rev_hash = hashlib.sha256(
            canonical_serialize({
                "revoked_actors": sorted({str(a).lower() for a in (payload.get("revoked_actors") or [])}),
                "revoked_grants": sorted(set(payload.get("revoked_grants") or [])),
                "revoked_keys": sorted(set(payload.get("revoked_keys") or [])),
                "revoked_nonces": sorted(set(payload.get("revoked_nonces") or [])),
                "revoked_records": sorted(set(payload.get("revoked_records") or [])),
            }).encode("utf-8")
        ).hexdigest()
        now_ms = int(time.time() * 1000)
        policy_digest = hashlib.sha256(canonical_serialize(payload).encode("utf-8")).hexdigest()
        cp_payload = {
            "version": 3,
            "policy_epoch": payload["policy_epoch"],
            "policy_digest_sha256": policy_digest,
            "revocation_list_sha256": rev_hash,
            "issued_at": now_ms - 2000,
            "expires_at": now_ms + 3_600_000,
        }
        env["freshness_checkpoint"] = {
            "payload": cp_payload,
            "root_signature": sign_domain_payload_fixture(DOMAIN_TAGS["FRESHNESS_CHECKPOINT"], cp_payload, root_priv),
        }
    return env


def sign_freshness_reference_fixture(
    bundle_payload: dict[str, Any],
    root_priv: Ed25519PrivateKey,
    *,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ov = overrides or {}
    now_ms = int(time.time() * 1000)
    rev_hash = hashlib.sha256(
        canonical_serialize({
            "revoked_actors": sorted({str(a).lower() for a in (bundle_payload.get("revoked_actors") or [])}),
            "revoked_grants": sorted(set(bundle_payload.get("revoked_grants") or [])),
            "revoked_keys": sorted(set(bundle_payload.get("revoked_keys") or [])),
            "revoked_nonces": sorted(set(bundle_payload.get("revoked_nonces") or [])),
            "revoked_records": sorted(set(bundle_payload.get("revoked_records") or [])),
        }).encode("utf-8")
    ).hexdigest()
    policy_digest = hashlib.sha256(canonical_serialize(bundle_payload).encode("utf-8")).hexdigest()
    payload: dict[str, Any] = {
        "version": 3,
        "issued_at": ov.get("issued_at", now_ms - 2000),
        "expires_at": ov.get("expires_at", now_ms + 300_000),
        "policy_epoch": ov.get("policy_epoch", bundle_payload["policy_epoch"]),
        "policy_digest_sha256": ov.get("policy_digest_sha256", policy_digest),
        "revocation_list_sha256": ov.get("revocation_list_sha256", rev_hash),
    }
    if "lineage_floors" in ov:
        payload["lineage_floors"] = ov["lineage_floors"]
    return {
        "payload": payload,
        "root_signature": sign_domain_payload_fixture(DOMAIN_TAGS["FRESHNESS_REFERENCE"], payload, root_priv),
    }

'use strict';

// Authentic server-side authority verification for institutional memory,
// repository-to-worktree bindings, source attestations, promotion grants,
// revocation checks, and authenticated mission obligations.
//
// Reuses Forge's existing HMAC-SHA256 signed host-policy mechanism from
// `lib/fci/host-policy.js` (no new competing authority kernel, no caller-supplied
// keys, proofs, grants, or approval booleans).

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { canonicalJson, sha256 } = require('./io');
const { mac } = require('./fci/host-policy');

const HEX64 = /^[a-f0-9]{64}$/;
const SHA40 = /^[a-f0-9]{40}$/;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const ACTOR_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{1,127}$/;

function timingSafeHexEqual(a, b) {
  return (
    typeof a === 'string' &&
    typeof b === 'string' &&
    HEX64.test(a) &&
    HEX64.test(b) &&
    crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'))
  );
}

function assertNoSymlinkPath(targetPath) {
  const resolved = path.resolve(targetPath);
  const parsed = path.parse(resolved);
  const rel = resolved.slice(parsed.root.length);
  const parts = rel.split(path.sep).filter(Boolean);
  let cur = parsed.root;
  for (const part of parts) {
    cur = path.join(cur, part);
    const st = fs.lstatSync(cur);
    if (st.isSymbolicLink()) {
      throw new Error(`SYMLINK_OR_JUNCTION_DENIED: ${cur}`);
    }
  }
  return resolved;
}

function signAuthorityEnvelope(payload, key) {
  if (!Buffer.isBuffer(key) || key.length < 32) {
    throw new Error('AUTHORITY_SIGNING_KEY_TOO_SHORT');
  }
  return {
    payload,
    mac: mac(key, payload),
  };
}

function computePromotionSeal(recordWithoutSeal, key) {
  if (!Buffer.isBuffer(key) || key.length < 32) {
    throw new Error('AUTHORITY_SIGNING_KEY_TOO_SHORT');
  }
  return mac(key, recordWithoutSeal);
}

function verifyPromotionSeal(record, key) {
  if (!record || typeof record !== 'object') return false;
  const { promotion_seal_mac, ...body } = record;
  if (!HEX64.test(String(promotion_seal_mac || ''))) return false;
  return timingSafeHexEqual(promotion_seal_mac, mac(key, body));
}

function createMemoryAuthorityHost({ policyFile, key, authenticatedActorId = null }) {
  if (!Buffer.isBuffer(key) || key.length < 32) {
    throw new Error('MEMORY_AUTHORITY_KEY_REQUIRED_MIN_32_BYTES');
  }
  if (typeof policyFile !== 'string' || !policyFile.trim()) {
    throw new Error('MEMORY_AUTHORITY_POLICY_FILE_REQUIRED');
  }
  const safeFile = assertNoSymlinkPath(policyFile);
  const secret = Buffer.from(key);

  if (authenticatedActorId !== null && (typeof authenticatedActorId !== 'string' || !ACTOR_RE.test(authenticatedActorId.trim()))) {
    throw new Error('INVALID_AUTHENTICATED_ACTOR_ID');
  }
  const serverActor = authenticatedActorId ? authenticatedActorId.trim() : null;

  function loadVerifiedPolicy() {
    assertNoSymlinkPath(safeFile);
    const st = fs.lstatSync(safeFile);
    if (!st.isFile() || st.isSymbolicLink() || st.size > 8 * 1024 * 1024) {
      throw new Error('MEMORY_AUTHORITY_POLICY_CUSTODY_INVALID');
    }
    const envelope = JSON.parse(fs.readFileSync(safeFile, 'utf8'));
    const payload = envelope && envelope.payload;
    if (
      !payload ||
      payload.version !== 1 ||
      !timingSafeHexEqual(envelope.mac, mac(secret, payload)) ||
      !Number.isSafeInteger(payload.issued_at) ||
      !Number.isSafeInteger(payload.expires_at) ||
      payload.issued_at > Date.now() ||
      payload.expires_at <= Date.now()
    ) {
      throw new Error('MEMORY_AUTHORITY_POLICY_INVALID_OR_EXPIRED');
    }
    return payload;
  }

  function getAuthenticatedActor(explicitServerActor = null) {
    const actor = explicitServerActor || serverActor;
    if (!actor || !ACTOR_RE.test(actor)) {
      throw new Error('AUTHENTICATED_ACTOR_IDENTITY_UNAVAILABLE');
    }
    const policy = loadVerifiedPolicy();
    const revokedActors = new Set((policy.revoked_actors || []).map(a => String(a).toLowerCase()));
    if (revokedActors.has(actor.toLowerCase())) {
      throw new Error(`ACTOR_REVOKED: ${actor}`);
    }
    const allowedActors = Array.isArray(policy.actors) ? policy.actors : [];
    const entry = allowedActors.find(a => String(a.actor_id || '').toLowerCase() === actor.toLowerCase());
    if (!entry || entry.revoked === true) {
      throw new Error(`ACTOR_NOT_AUTHORIZED: ${actor}`);
    }
    return Object.freeze({ ...entry, actor_id: entry.actor_id });
  }

  function resolveBoundWorktree(repository) {
    if (typeof repository !== 'string' || !REPO_RE.test(repository)) {
      throw new Error('INVALID_REPOSITORY');
    }
    const repoLower = repository.toLowerCase();
    const policy = loadVerifiedPolicy();
    const bindings = Array.isArray(policy.repo_bindings) ? policy.repo_bindings : [];
    const matches = bindings.filter(
      b => b && b.revoked !== true && String(b.repository || '').toLowerCase() === repoLower
    );
    if (matches.length !== 1) {
      throw new Error(`REPO_WORKTREE_BINDING_MISSING_OR_AMBIGUOUS: ${repoLower}`);
    }
    const binding = matches[0];
    if (typeof binding.repo_root !== 'string' || !binding.repo_root.trim()) {
      throw new Error('REPO_WORKTREE_BINDING_INVALID');
    }
    const boundRealPath = assertNoSymlinkPath(fs.realpathSync(path.resolve(binding.repo_root)));
    return Object.freeze({
      repository: repoLower,
      repo_root: boundRealPath,
      expected_origin_url: binding.expected_origin_url || null,
    });
  }

  function verifySourceAttestation(candidate) {
    if (!candidate || typeof candidate !== 'object' || !candidate.source) {
      throw new Error('INVALID_CANDIDATE_FOR_ATTESTATION');
    }
    const policy = loadVerifiedPolicy();
    const attestations = Array.isArray(policy.source_attestations) ? policy.source_attestations : [];
    const repoLower = String(candidate.source.repository || '').toLowerCase();
    const match = attestations.find(
      a =>
        a &&
        a.candidate_id === candidate.id &&
        String(a.repository || '').toLowerCase() === repoLower &&
        String(a.issue || '') === String(candidate.source.issue) &&
        String(a.comment || '') === String(candidate.source.comment) &&
        String(a.source_updated_at || '') === String(candidate.source.updated_at) &&
        String(a.candidate_sha || '') === String(candidate.candidate_sha)
    );
    if (!match) {
      throw new Error('SOURCE_ATTESTATION_MISSING_OR_INVALID');
    }
    if (match.revoked === true) {
      throw new Error('SOURCE_ATTESTATION_REVOKED');
    }
    if (match.payload_sha256 !== candidate.payload_sha256) {
      throw new Error('SOURCE_ATTESTATION_PAYLOAD_MISMATCH');
    }
    if (typeof match.attestation_ref !== 'string' || !match.attestation_ref.trim()) {
      throw new Error('SOURCE_ATTESTATION_REF_INVALID');
    }
    return Object.freeze({
      attestation_ref: match.attestation_ref.trim(),
      verified_at: match.verified_at || new Date(policy.issued_at).toISOString(),
      verifier: match.verifier || 'forge-authority-host',
      payload_sha256: match.payload_sha256,
    });
  }

  function verifyPromotionGrant({ grantRef, candidate, expectedBaseSha, activeActorId }) {
    if (typeof grantRef !== 'string' || !grantRef.trim()) {
      throw new Error('AUTHORITY_GRANT_REF_REQUIRED');
    }
    if (!candidate || typeof candidate !== 'object' || !candidate.id) {
      throw new Error('INVALID_CANDIDATE');
    }
    if (typeof expectedBaseSha !== 'string' || !SHA40.test(expectedBaseSha) || /^0+$/.test(expectedBaseSha)) {
      throw new Error('INVALID_EXPECTED_BASE_SHA');
    }
    const callerActor = getAuthenticatedActor(activeActorId);
    const policy = loadVerifiedPolicy();
    const revokedGrantRefs = new Set((policy.revoked_grants || []).map(String));
    if (revokedGrantRefs.has(grantRef.trim())) {
      throw new Error(`GRANT_REVOKED: ${grantRef.trim()}`);
    }
    const grants = Array.isArray(policy.promotion_grants) ? policy.promotion_grants : [];
    const matches = grants.filter(g => g && g.grant_ref === grantRef.trim());
    if (matches.length !== 1) {
      throw new Error(`GRANT_NOT_FOUND_OR_FORGED: ${grantRef.trim()}`);
    }
    const grant = matches[0];
    if (grant.revoked === true) {
      throw new Error(`GRANT_REVOKED: ${grant.grant_ref}`);
    }
    if (Number.isSafeInteger(grant.expires_at) && grant.expires_at <= Date.now()) {
      throw new Error(`GRANT_EXPIRED: ${grant.grant_ref}`);
    }
    if (grant.decision !== 'APPROVED') {
      throw new Error('AUTHORITY_GRANT_NOT_APPROVED');
    }
    if (grant.candidate_id !== candidate.id) {
      throw new Error('GRANT_CANDIDATE_ID_MISMATCH');
    }
    if (grant.payload_sha256 !== candidate.payload_sha256) {
      throw new Error('GRANT_PAYLOAD_MISMATCH');
    }
    if (String(grant.repository || '').toLowerCase() !== String(candidate.source?.repository || '').toLowerCase()) {
      throw new Error('GRANT_REPOSITORY_MISMATCH');
    }
    if (grant.expected_base_sha !== expectedBaseSha) {
      throw new Error('GRANT_BASE_SHA_MISMATCH');
    }
    // Immutable author binding: candidate's stored author_id must match grant's author_id
    const immutableAuthor = String(candidate.author_id || '').trim();
    const grantAuthor = String(grant.author_id || '').trim();
    if (!immutableAuthor || !grantAuthor || immutableAuthor.toLowerCase() !== grantAuthor.toLowerCase()) {
      throw new Error('GRANT_AUTHOR_MISMATCH');
    }
    // Reviewer identity must be non-author AND match the authenticated server actor
    const grantReviewer = String(grant.reviewer_id || '').trim();
    if (!grantReviewer) {
      throw new Error('GRANT_REVIEWER_MISSING');
    }
    if (grantReviewer.toLowerCase() === immutableAuthor.toLowerCase()) {
      throw new Error('SELF_APPROVAL_DENIED');
    }
    if (callerActor.actor_id.toLowerCase() === immutableAuthor.toLowerCase()) {
      throw new Error('SELF_APPROVAL_DENIED');
    }
    if (callerActor.actor_id.toLowerCase() !== grantReviewer.toLowerCase()) {
      throw new Error(`REVIEWER_IMPERSONATION_DENIED: authenticated=${callerActor.actor_id} grant_reviewer=${grantReviewer}`);
    }
    const reviewerEntry = (policy.actors || []).find(
      a => String(a.actor_id || '').toLowerCase() === grantReviewer.toLowerCase() && a.revoked !== true
    );
    if (!reviewerEntry || !Array.isArray(reviewerEntry.roles) || !reviewerEntry.roles.some(r => r === 'Reviewer' || r === 'TechnicalAuthority' || r === 'Maintainer')) {
      throw new Error('REVIEWER_ROLE_NOT_AUTHORIZED');
    }
    return Object.freeze({
      grant_ref: grant.grant_ref,
      reviewer_id: grantReviewer,
      author_id: immutableAuthor,
      decision: 'APPROVED',
      approved_at: grant.approved_at || new Date(policy.issued_at).toISOString(),
      payload_sha256: grant.payload_sha256,
      expected_base_sha: grant.expected_base_sha,
    });
  }

  function getMissionObligations(repository, observedHead) {
    const repoLower = String(repository || '').toLowerCase();
    const policy = loadVerifiedPolicy();
    const missions = Array.isArray(policy.mission_obligations) ? policy.mission_obligations : [];
    const active = missions.filter(
      m => m && m.revoked !== true && String(m.repository || '').toLowerCase() === repoLower
    );
    if (active.length !== 1) {
      throw new Error(`MISSION_OBLIGATIONS_MISSING_OR_AMBIGUOUS: ${repoLower}`);
    }
    const mission = active[0];
    if (mission.expected_head_sha && observedHead && mission.expected_head_sha !== observedHead) {
      throw new Error(`MISSION_OBLIGATIONS_HEAD_DRIFT: expected=${mission.expected_head_sha} observed=${observedHead}`);
    }
    return Object.freeze({
      mission_id: mission.mission_id,
      mission_state: mission.mission_state,
      authority_rules: Object.freeze([...(mission.authority_rules || [])]),
      safety_constraints: Object.freeze([...(mission.safety_constraints || [])]),
      open_blockers: Object.freeze([...(mission.open_blockers || [])]),
      evidence_links: Object.freeze([...(mission.evidence_links || [])]),
      constitutional_files: Object.freeze([...(mission.constitutional_files || ['AGENTS.md'])]),
      expected_head_sha: mission.expected_head_sha || observedHead,
    });
  }

  function sealPromotedRecord(recordWithoutSeal) {
    return computePromotionSeal(recordWithoutSeal, secret);
  }

  function verifyPromotedRecordSeal(record) {
    return verifyPromotionSeal(record, secret);
  }

  return Object.freeze({
    authenticated_actor_id: serverActor,
    getAuthenticatedActor,
    resolveBoundWorktree,
    verifySourceAttestation,
    verifyPromotionGrant,
    getMissionObligations,
    sealPromotedRecord,
    verifyPromotedRecordSeal,
  });
}

function memoryAuthorityFromEnvironment(env = process.env) {
  const policyFile = env.PSB_MEMORY_AUTHORITY_FILE;
  const keyFile = env.PSB_MEMORY_AUTHORITY_KEY_FILE;
  if (!policyFile && !keyFile) return null;
  if (!policyFile || !keyFile) {
    throw new Error('PSB_MEMORY_AUTHORITY_FILE and PSB_MEMORY_AUTHORITY_KEY_FILE must both be configured');
  }
  const key = fs.readFileSync(assertNoSymlinkPath(keyFile));
  return createMemoryAuthorityHost({
    policyFile,
    key,
    authenticatedActorId: env.PSB_AUTHENTICATED_ACTOR_ID || null,
  });
}

module.exports = {
  assertNoSymlinkPath,
  signAuthorityEnvelope,
  computePromotionSeal,
  verifyPromotionSeal,
  createMemoryAuthorityHost,
  memoryAuthorityFromEnvironment,
};

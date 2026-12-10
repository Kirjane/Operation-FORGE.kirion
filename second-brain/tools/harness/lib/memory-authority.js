'use strict';

// Asymmetric Ed25519 Authority Separation & Public-Key Verification (FEI-NX-01, FEI-NX-02, FEI-NX-05, FEI-NX-06).
//
// Separation invariants:
// - Verifiers and engineering agents hold ONLY Ed25519 public keys (NEVER issuer or reviewer private keys).
// - Every grant requires BOTH an AuthorityIssuer Ed25519 signature AND an Independent Reviewer Ed25519
//   countersignature over the exact bound payload (no launcher env-var actor authentication).
// - Replay resistance uses an atomic consumed-nonce ledger + monotonically non-decreasing policy_epoch.
// - Repository worktree custody uses platform-accurate path comparison + (st_dev, st_ino) identity
//   (no unconditional case-folding, no mutable remote.origin.url trust).
// - Fixture keyrings are explicitly marked FIXTURE_TEST_KEYRING and never claim operational authority.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { canonicalJson, sha256 } = require('./io');

const HEX64 = /^[a-f0-9]{64}$/;
const HEX128 = /^[a-f0-9]{128}$/;
const SHA40 = /^[a-f0-9]{40}$/;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const NONCE_RE = /^[A-Za-z0-9._-]{16,128}$/;
const ACTOR_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{1,127}$/;

// RFC 8410 DER SPKI prefix for a raw 32-byte Ed25519 public key
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function generateEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const publicKeyHex = spkiDer.subarray(spkiDer.length - 32).toString('hex');
  return { publicKey, privateKey, publicKeyHex };
}

function publicKeyFromHex(publicKeyHex) {
  if (typeof publicKeyHex !== 'string' || !HEX64.test(publicKeyHex)) {
    throw new Error('INVALID_ED25519_PUBLIC_KEY_HEX');
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyHex, 'hex')]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

function signPayloadEd25519(payload, privateKey) {
  const data = Buffer.from(canonicalJson(payload), 'utf8');
  return crypto.sign(null, data, privateKey).toString('hex');
}

function verifyPayloadEd25519(payload, signatureHex, publicKeyHex) {
  if (typeof signatureHex !== 'string' || !HEX128.test(signatureHex)) return false;
  if (typeof publicKeyHex !== 'string' || !HEX64.test(publicKeyHex)) return false;
  try {
    const pub = publicKeyFromHex(publicKeyHex);
    const data = Buffer.from(canonicalJson(payload), 'utf8');
    return crypto.verify(null, data, pub, Buffer.from(signatureHex, 'hex'));
  } catch {
    return false;
  }
}

function pathsEqualPlatform(a, b) {
  const normA = path.resolve(a);
  const normB = path.resolve(b);
  // FEI-NX-05: Never unconditionally case-fold paths on POSIX!
  if (process.platform === 'win32') {
    return normA.toLowerCase() === normB.toLowerCase();
  }
  return normA === normB;
}

function statPathCustody(targetPath) {
  const st = fs.lstatSync(targetPath, { bigint: true });
  if (st.isSymbolicLink()) {
    throw new Error(`SYMLINK_OR_JUNCTION_DENIED: ${targetPath}`);
  }
  return { dev: st.dev.toString(), ino: st.ino.toString(), isDirectory: st.isDirectory(), isFile: st.isFile() };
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
    const real = fs.realpathSync(cur);
    if (!pathsEqualPlatform(real, cur)) {
      throw new Error(`SYMLINK_OR_JUNCTION_DENIED: ${cur}`);
    }
  }
  return resolved;
}

function openNoFollowReadUtf8(filePath, maxBytes = 8 * 1024 * 1024) {
  const safe = assertNoSymlinkPath(filePath);
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(safe, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > maxBytes) {
      throw new Error(`CUSTODY_FILE_INVALID: ${safe}`);
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = fs.readSync(fd, buf, offset, st.size - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    return buf.subarray(0, offset).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function atomicWriteJsonFile(filePath, value) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmp = path.join(path.dirname(filePath), `.${path.basename(filePath)}.${process.pid}.${crypto.randomUUID()}.tmp`);
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2) + '\n', { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  try {
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch {}
    throw err;
  }
}

function signTrustBundle(payload, rootPrivateKey) {
  return {
    payload,
    root_signature: signPayloadEd25519(payload, rootPrivateKey),
  };
}

function createMemoryAuthorityVerifier({
  trustBundleFile,
  rootPublicKeyHex,
  stateDirectory,
  requireOperationalAuthority = false,
}) {
  if (typeof trustBundleFile !== 'string' || !trustBundleFile.trim()) {
    throw new Error('TRUST_BUNDLE_FILE_REQUIRED');
  }
  if (typeof rootPublicKeyHex !== 'string' || !HEX64.test(rootPublicKeyHex)) {
    throw new Error('ROOT_PUBLIC_KEY_HEX_REQUIRED');
  }
  if (typeof stateDirectory !== 'string' || !stateDirectory.trim()) {
    throw new Error('AUTHORITY_LEDGER_STATE_DIR_REQUIRED');
  }
  const safeBundlePath = assertNoSymlinkPath(trustBundleFile);
  const ledgerDir = path.resolve(stateDirectory);
  fs.mkdirSync(ledgerDir, { recursive: true, mode: 0o700 });
  const ledgerPath = path.join(ledgerDir, 'authority-replay-ledger.json');
  const ledgerLockPath = path.join(ledgerDir, '.authority-replay-ledger.lock');

  function withLedgerLock(fn) {
    let fd = null;
    const deadline = Date.now() + 3000;
    while (fd === null) {
      try {
        fd = fs.openSync(ledgerLockPath, 'wx', 0o600);
      } catch (err) {
        if (err.code !== 'EEXIST' || Date.now() > deadline) {
          throw new Error('AUTHORITY_LEDGER_LOCK_CONTENTION');
        }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15);
      }
    }
    try {
      fs.writeSync(fd, `${process.pid}\n`);
      fs.closeSync(fd);
      fd = null;
      const current = fs.existsSync(ledgerPath)
        ? JSON.parse(openNoFollowReadUtf8(ledgerPath))
        : { version: 2, high_water_epoch: 0, consumed_nonces: {} };
      const result = fn(current);
      atomicWriteJsonFile(ledgerPath, current);
      return result;
    } finally {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch {}
      }
      try { fs.unlinkSync(ledgerLockPath); } catch {}
    }
  }

  function loadVerifiedTrustBundle() {
    const raw = openNoFollowReadUtf8(safeBundlePath);
    const envelope = JSON.parse(raw);
    const payload = envelope && envelope.payload;
    if (!payload || payload.version !== 2) {
      throw new Error('TRUST_BUNDLE_VERSION_INVALID');
    }
    if (!verifyPayloadEd25519(payload, envelope.root_signature, rootPublicKeyHex)) {
      throw new Error('TRUST_BUNDLE_SIGNATURE_INVALID');
    }
    const now = Date.now();
    if (!Number.isSafeInteger(payload.issued_at) || !Number.isSafeInteger(payload.expires_at) || payload.issued_at > now || payload.expires_at <= now) {
      throw new Error('TRUST_BUNDLE_EXPIRED_OR_INVALID_TIME');
    }
    if (!Number.isSafeInteger(payload.policy_epoch) || payload.policy_epoch < 1) {
      throw new Error('TRUST_BUNDLE_EPOCH_INVALID');
    }
    if (!['FIXTURE_TEST_KEYRING', 'EXTERNAL_OPERATIONAL_KEYRING'].includes(payload.trust_mode)) {
      throw new Error('TRUST_BUNDLE_MODE_INVALID');
    }
    if (requireOperationalAuthority && payload.trust_mode !== 'EXTERNAL_OPERATIONAL_KEYRING') {
      throw new Error('OPERATIONAL_AUTHORITY_REQUIRED_FIXTURE_KEYRING_REJECTED');
    }

    // Enforce monotonically non-decreasing policy_epoch (stale-policy refusal)
    withLedgerLock(ledger => {
      if (payload.policy_epoch < (ledger.high_water_epoch || 0)) {
        throw new Error(`STALE_POLICY_EPOCH_REJECTED: presented=${payload.policy_epoch} high_water=${ledger.high_water_epoch}`);
      }
      if (payload.policy_epoch > (ledger.high_water_epoch || 0)) {
        ledger.high_water_epoch = payload.policy_epoch;
      }
    });
    return payload;
  }

  function resolveKey(bundle, keyId, requiredRole) {
    if (typeof keyId !== 'string' || !keyId.trim()) throw new Error('KEY_ID_REQUIRED');
    const revokedKeys = new Set(bundle.revoked_keys || []);
    if (revokedKeys.has(keyId)) throw new Error(`KEY_REVOKED: ${keyId}`);
    const entry = (bundle.keys || []).find(k => k && k.key_id === keyId);
    if (!entry || entry.revoked === true) throw new Error(`KEY_UNAUTHORIZED_OR_REVOKED: ${keyId}`);
    const revokedActors = new Set((bundle.revoked_actors || []).map(a => String(a).toLowerCase()));
    if (revokedActors.has(String(entry.actor_id || '').toLowerCase())) {
      throw new Error(`ACTOR_REVOKED: ${entry.actor_id}`);
    }
    if (requiredRole && (!Array.isArray(entry.roles) || !entry.roles.includes(requiredRole))) {
      throw new Error(`KEY_ROLE_UNAUTHORIZED: key=${keyId} required=${requiredRole}`);
    }
    if (!HEX64.test(String(entry.public_key_hex || ''))) {
      throw new Error(`KEY_MATERIAL_INVALID: ${keyId}`);
    }
    return entry;
  }

  function resolveBoundWorktree(repository) {
    if (typeof repository !== 'string' || !REPO_RE.test(repository)) {
      throw new Error('INVALID_REPOSITORY');
    }
    const repoLower = repository.toLowerCase();
    const bundle = loadVerifiedTrustBundle();
    const matches = (bundle.repo_bindings || []).filter(
      b => b && b.revoked !== true && String(b.repository || '').toLowerCase() === repoLower
    );
    if (matches.length !== 1) {
      throw new Error(`REPO_WORKTREE_BINDING_MISSING_OR_AMBIGUOUS: ${repoLower}`);
    }
    const binding = matches[0];
    if (typeof binding.repo_root !== 'string' || !binding.repo_root.trim()) {
      throw new Error('REPO_WORKTREE_BINDING_INVALID');
    }
    const boundRoot = assertNoSymlinkPath(binding.repo_root);
    const actualCustody = statPathCustody(boundRoot);
    if (!actualCustody.isDirectory) throw new Error('REPO_WORKTREE_NOT_DIRECTORY');

    // FEI-NX-05: Enforce (st_dev, st_ino) custody verification (mandatory on POSIX; verified when present on Windows)
    if (process.platform !== 'win32') {
      if (binding.expected_dev === undefined || binding.expected_ino === undefined) {
        throw new Error('POSIX_WORKTREE_CUSTODY_IDENTITY_REQUIRED');
      }
    }
    if (binding.expected_dev !== undefined && String(binding.expected_dev) !== actualCustody.dev) {
      throw new Error('REPO_CUSTODY_DEVICE_MISMATCH');
    }
    if (binding.expected_ino !== undefined && String(binding.expected_ino) !== actualCustody.ino) {
      throw new Error('REPO_CUSTODY_INODE_MISMATCH');
    }
    if (binding.expected_git_dir_ino !== undefined) {
      const gitDirPath = path.join(boundRoot, '.git');
      const gitCustody = statPathCustody(gitDirPath);
      if (String(binding.expected_git_dir_ino) !== gitCustody.ino) {
        throw new Error('REPO_GIT_DIR_CUSTODY_MISMATCH');
      }
    }
    return Object.freeze({
      repository: repoLower,
      repo_root: boundRoot,
      custody: actualCustody,
      trust_mode: bundle.trust_mode,
      operational_authority_established: bundle.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING',
    });
  }

  function verifySignedSourceAttestation(attestationEnvelope, candidate) {
    if (!attestationEnvelope || typeof attestationEnvelope !== 'object' || !attestationEnvelope.payload) {
      throw new Error('SOURCE_ATTESTATION_REQUIRED');
    }
    const bundle = loadVerifiedTrustBundle();
    const p = attestationEnvelope.payload;
    const attKey = resolveKey(bundle, p.attester_key_id, 'SourceAttester');
    if (!verifyPayloadEd25519(p, attestationEnvelope.attester_signature, attKey.public_key_hex)) {
      throw new Error('SOURCE_ATTESTATION_SIGNATURE_INVALID');
    }
    const now = Date.now();
    if (!Number.isSafeInteger(p.issued_at) || !Number.isSafeInteger(p.expires_at) || p.issued_at > now || p.expires_at <= now) {
      throw new Error('SOURCE_ATTESTATION_EXPIRED');
    }
    if (new Set(bundle.revoked_nonces || []).has(p.nonce)) {
      throw new Error('SOURCE_ATTESTATION_REVOKED');
    }
    if (
      p.candidate_id !== candidate.id ||
      String(p.repository || '').toLowerCase() !== String(candidate.source?.repository || '').toLowerCase() ||
      String(p.issue || '') !== String(candidate.source?.issue || '') ||
      String(p.comment || '') !== String(candidate.source?.comment || '') ||
      String(p.source_updated_at || '') !== String(candidate.source?.updated_at || '') ||
      p.candidate_sha !== candidate.candidate_sha ||
      p.payload_sha256 !== candidate.payload_sha256
    ) {
      throw new Error('SOURCE_ATTESTATION_PAYLOAD_MISMATCH');
    }
    return Object.freeze({
      payload: p,
      attester_signature: attestationEnvelope.attester_signature,
      attester_actor_id: attKey.actor_id,
    });
  }

  function verifySignedGrant(grantEnvelope, expectations) {
    if (!grantEnvelope || typeof grantEnvelope !== 'object' || !grantEnvelope.payload) {
      throw new Error('SIGNED_GRANT_ENVELOPE_REQUIRED');
    }
    const bundle = loadVerifiedTrustBundle();
    const g = grantEnvelope.payload;
    if (g.version !== 2) throw new Error('GRANT_VERSION_INVALID');
    if (!NONCE_RE.test(String(g.nonce || ''))) throw new Error('GRANT_NONCE_INVALID');

    const now = Date.now();
    if (!Number.isSafeInteger(g.issued_at) || !Number.isSafeInteger(g.expires_at) || g.issued_at > now || g.expires_at <= now) {
      throw new Error('GRANT_EXPIRED_OR_INVALID_TIME');
    }
    if (!Number.isSafeInteger(g.policy_epoch) || g.policy_epoch < bundle.policy_epoch) {
      throw new Error('GRANT_STALE_POLICY_EPOCH');
    }
    if (new Set(bundle.revoked_grants || []).has(g.grant_ref) || new Set(bundle.revoked_nonces || []).has(g.nonce)) {
      throw new Error(`GRANT_REVOKED: ${g.grant_ref}`);
    }

    // 1. Verify AuthorityIssuer Ed25519 signature (proves issuer authorization without shared secret)
    const issuerKey = resolveKey(bundle, g.issuer_key_id, 'AuthorityIssuer');
    if (issuerKey.actor_id !== g.issuer_id) {
      throw new Error('ISSUER_ACTOR_KEY_MISMATCH');
    }
    if (!verifyPayloadEd25519(g, grantEnvelope.issuer_signature, issuerKey.public_key_hex)) {
      throw new Error('GRANT_ISSUER_SIGNATURE_INVALID');
    }

    // 2. Verify Independent Reviewer Ed25519 countersignature (proves reviewer identity cryptographically!)
    const reviewerRole = g.effect === 'RECOVER_PROMOTION' ? 'AuthorityIssuer' : 'Reviewer';
    const reviewerKey = resolveKey(bundle, g.reviewer_key_id, reviewerRole);
    if (reviewerKey.actor_id !== g.reviewer_id) {
      throw new Error('REVIEWER_ACTOR_KEY_MISMATCH');
    }
    if (!verifyPayloadEd25519(g, grantEnvelope.reviewer_signature, reviewerKey.public_key_hex)) {
      throw new Error('GRANT_REVIEWER_SIGNATURE_INVALID');
    }

    // 3. Check effect & bindings
    if (g.effect !== expectations.effect) {
      throw new Error(`GRANT_EFFECT_MISMATCH: expected=${expectations.effect} got=${g.effect}`);
    }
    if (String(g.repository || '').toLowerCase() !== String(expectations.repository || '').toLowerCase()) {
      throw new Error('GRANT_REPOSITORY_MISMATCH');
    }

    if (g.effect === 'PROMOTE_MEMORY') {
      const candidate = expectations.candidate;
      if (g.decision !== 'APPROVED') throw new Error('AUTHORITY_GRANT_NOT_APPROVED');
      if (g.candidate_id !== candidate.id) throw new Error('GRANT_CANDIDATE_ID_MISMATCH');
      if (g.payload_sha256 !== candidate.payload_sha256) throw new Error('GRANT_PAYLOAD_MISMATCH');
      if (g.expected_base_sha !== expectations.expectedBaseSha) throw new Error('GRANT_BASE_SHA_MISMATCH');
      if (g.target_subdir !== expectations.targetSubdir) throw new Error('GRANT_DESTINATION_MISMATCH');
      if (g.prev_lineage_head_sha256 !== expectations.prevLineageHeadSha256) {
        throw new Error('GRANT_LINEAGE_HEAD_MISMATCH');
      }
      const immutableAuthor = String(candidate.author_id || '').trim();
      if (!immutableAuthor || String(g.author_id || '').trim().toLowerCase() !== immutableAuthor.toLowerCase()) {
        throw new Error('GRANT_AUTHOR_MISMATCH');
      }
      // Strict role/principal separation
      if (
        g.reviewer_id.toLowerCase() === immutableAuthor.toLowerCase() ||
        g.issuer_id.toLowerCase() === immutableAuthor.toLowerCase() ||
        (candidate.author_key_id && (g.reviewer_key_id === candidate.author_key_id || g.issuer_key_id === candidate.author_key_id))
      ) {
        throw new Error('SELF_APPROVAL_DENIED');
      }
    } else if (g.effect === 'RECOVER_PROMOTION') {
      if (g.expected_pre_sha !== expectations.expectedPreSha) throw new Error('RECOVERY_PRE_SHA_MISMATCH');
      if (g.expected_post_sha !== expectations.expectedPostSha) throw new Error('RECOVERY_POST_SHA_MISMATCH');
      if (g.target_subdir !== expectations.targetSubdir) throw new Error('RECOVERY_DESTINATION_MISMATCH');
      if (!['CLEANUP_LOCK_AND_SYNC_HEAD', 'CLEANUP_ABANDONED_LOCK'].includes(g.allowed_action)) {
        throw new Error('RECOVERY_ACTION_UNAUTHORIZED');
      }
    }

    // 4. Replay check (non-consuming check first; consumeGrantNonce commits atomically)
    const alreadyUsed = withLedgerLock(ledger => Boolean(ledger.consumed_nonces[g.nonce]));
    if (alreadyUsed) {
      throw new Error(`GRANT_REPLAY_DETECTED: nonce=${g.nonce}`);
    }

    return Object.freeze({
      payload: g,
      issuer_signature: grantEnvelope.issuer_signature,
      reviewer_signature: grantEnvelope.reviewer_signature,
      trust_mode: bundle.trust_mode,
      operational_authority_established: bundle.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING',
    });
  }

  function consumeGrantNonce(nonce, grantRef) {
    if (!NONCE_RE.test(String(nonce || ''))) throw new Error('GRANT_NONCE_INVALID');
    withLedgerLock(ledger => {
      if (ledger.consumed_nonces[nonce]) {
        throw new Error(`GRANT_REPLAY_DETECTED: nonce=${nonce}`);
      }
      ledger.consumed_nonces[nonce] = {
        grant_ref: grantRef,
        consumed_at: new Date().toISOString(),
      };
    });
  }

  function verifyCanonicalRecordCertificate(record) {
    if (!record || typeof record !== 'object') throw new Error('CANONICAL_RECORD_INVALID');
    const bundle = loadVerifiedTrustBundle();
    const cert = record.authority_certificate;
    const att = record.source_attestation;
    if (!cert || typeof cert !== 'object' || !cert.grant_payload || !att || typeof att !== 'object' || !att.payload) {
      throw new Error(`CANONICAL_SIGNATURE_MISSING: ${record.id || 'unknown'}`);
    }
    const g = cert.grant_payload;
    // Verify AuthorityIssuer Ed25519 signature & Reviewer Ed25519 countersignature using PUBLIC KEYS ONLY!
    const issuerKey = resolveKey(bundle, g.issuer_key_id, 'AuthorityIssuer');
    const reviewerKey = resolveKey(bundle, g.reviewer_key_id, 'Reviewer');
    const attKey = resolveKey(bundle, att.payload.attester_key_id, 'SourceAttester');

    if (issuerKey.actor_id !== g.issuer_id || reviewerKey.actor_id !== g.reviewer_id) {
      throw new Error(`CANONICAL_KEY_ACTOR_MISMATCH: ${record.id}`);
    }
    if (g.reviewer_id.toLowerCase() === String(g.author_id || '').toLowerCase() || g.issuer_id.toLowerCase() === String(g.author_id || '').toLowerCase()) {
      throw new Error(`CANONICAL_SELF_APPROVAL_DETECTED: ${record.id}`);
    }
    if (!verifyPayloadEd25519(g, cert.issuer_signature, issuerKey.public_key_hex)) {
      throw new Error(`CANONICAL_ISSUER_SIGNATURE_INVALID: ${record.id}`);
    }
    if (!verifyPayloadEd25519(g, cert.reviewer_signature, reviewerKey.public_key_hex)) {
      throw new Error(`CANONICAL_REVIEWER_SIGNATURE_INVALID: ${record.id}`);
    }
    if (!verifyPayloadEd25519(att.payload, att.attester_signature, attKey.public_key_hex)) {
      throw new Error(`CANONICAL_ATTESTATION_SIGNATURE_INVALID: ${record.id}`);
    }
    if (new Set(bundle.revoked_grants || []).has(g.grant_ref) || new Set(bundle.revoked_nonces || []).has(g.nonce)) {
      throw new Error(`CANONICAL_GRANT_REVOKED: ${record.id}`);
    }

    // Verify exact binding between signed grant payload and record body
    if (
      String(g.repository || '').toLowerCase() !== String(record.repository || '').toLowerCase() ||
      g.candidate_sha !== record.candidate_sha ||
      g.candidate_payload_sha256 !== record.candidate_payload_sha256 ||
      g.prev_lineage_head_sha256 !== record.prev_lineage_head_sha256 ||
      g.record_id !== record.id ||
      g.record_body_sha256 !== sha256(canonicalJson({
        id: record.id,
        repository: record.repository,
        subject_key: record.subject_key,
        candidate_sha: record.candidate_sha,
        candidate_payload_sha256: record.candidate_payload_sha256,
        supersedes_id: record.supersedes_id,
        supersedes_record_sha256: record.supersedes_record_sha256,
        prev_lineage_head_sha256: record.prev_lineage_head_sha256,
        records: record.records,
      }))
    ) {
      throw new Error(`CANONICAL_RECORD_PAYLOAD_MISMATCH: ${record.id}`);
    }
    if (
      att.payload.candidate_sha !== record.candidate_sha ||
      att.payload.payload_sha256 !== record.candidate_payload_sha256 ||
      String(att.payload.repository || '').toLowerCase() !== String(record.repository || '').toLowerCase()
    ) {
      throw new Error(`CANONICAL_ATTESTATION_BINDING_MISMATCH: ${record.id}`);
    }
    return Object.freeze({
      verified: true,
      trust_mode: bundle.trust_mode,
      operational_authority_established: bundle.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING',
      issuer_id: g.issuer_id,
      reviewer_id: g.reviewer_id,
      grant_ref: g.grant_ref,
      nonce: g.nonce,
    });
  }

  function verifySignedMissionRecord(missionEnvelope, repository, observedHead) {
    if (!missionEnvelope || typeof missionEnvelope !== 'object' || !missionEnvelope.payload) {
      throw new Error('SIGNED_MISSION_RECORD_REQUIRED');
    }
    const bundle = loadVerifiedTrustBundle();
    const m = missionEnvelope.payload;
    const issuerKey = resolveKey(bundle, m.issuer_key_id, 'AuthorityIssuer');
    if (issuerKey.actor_id !== m.issuer_id) throw new Error('MISSION_ISSUER_KEY_MISMATCH');
    if (!verifyPayloadEd25519(m, missionEnvelope.issuer_signature, issuerKey.public_key_hex)) {
      throw new Error('MISSION_RECORD_SIGNATURE_INVALID');
    }
    const now = Date.now();
    if (!Number.isSafeInteger(m.issued_at) || !Number.isSafeInteger(m.expires_at) || m.issued_at > now || m.expires_at <= now) {
      throw new Error('MISSION_RECORD_EXPIRED');
    }
    if (String(m.repository || '').toLowerCase() !== String(repository || '').toLowerCase()) {
      throw new Error('MISSION_RECORD_REPOSITORY_MISMATCH');
    }
    if (m.expected_head_sha !== observedHead) {
      throw new Error(`MISSION_OBLIGATIONS_HEAD_DRIFT: expected=${m.expected_head_sha} observed=${observedHead}`);
    }
    return Object.freeze({
      ...m,
      trust_mode: bundle.trust_mode,
      operational_authority_established: bundle.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING',
    });
  }

  function getSignedMissionEnvelopeForRepo(repository) {
    const bundle = loadVerifiedTrustBundle();
    const repoLower = String(repository || '').toLowerCase();
    const matches = (bundle.mission_records || []).filter(
      env => env && env.payload && String(env.payload.repository || '').toLowerCase() === repoLower
    );
    if (matches.length !== 1) {
      throw new Error(`MISSION_RECORD_MISSING_OR_AMBIGUOUS: ${repoLower}`);
    }
    return matches[0];
  }

  function verifyAgentCaptureSignature(captureEnvelope) {
    if (!captureEnvelope || typeof captureEnvelope !== 'object' || !captureEnvelope.payload) {
      throw new Error('CAPTURE_SIGNATURE_REQUIRED');
    }
    const bundle = loadVerifiedTrustBundle();
    const p = captureEnvelope.payload;
    const agentKey = resolveKey(bundle, p.author_key_id, 'CodeWriter');
    if (agentKey.actor_id !== p.author_id) {
      throw new Error('CAPTURE_AUTHOR_KEY_MISMATCH');
    }
    if (!verifyPayloadEd25519(p, captureEnvelope.author_signature, agentKey.public_key_hex)) {
      throw new Error('CAPTURE_AUTHOR_SIGNATURE_INVALID');
    }
    return Object.freeze({ author_id: agentKey.actor_id, author_key_id: agentKey.key_id });
  }

  return Object.freeze({
    loadVerifiedTrustBundle,
    resolveBoundWorktree,
    verifySignedSourceAttestation,
    verifySignedGrant,
    consumeGrantNonce,
    verifyCanonicalRecordCertificate,
    verifySignedMissionRecord,
    getSignedMissionEnvelopeForRepo,
    verifyAgentCaptureSignature,
  });
}

function memoryAuthorityFromEnvironment(env = process.env, { stateDirectory }) {
  const trustBundleFile = env.PSB_TRUST_BUNDLE_FILE;
  const rootPublicKeyHex = env.PSB_TRUST_ROOT_PUBKEY_HEX;
  if (!trustBundleFile && !rootPublicKeyHex) return null;
  if (!trustBundleFile || !rootPublicKeyHex) {
    throw new Error('PSB_TRUST_BUNDLE_FILE and PSB_TRUST_ROOT_PUBKEY_HEX must both be configured');
  }
  return createMemoryAuthorityVerifier({
    trustBundleFile,
    rootPublicKeyHex: rootPublicKeyHex.trim().toLowerCase(),
    stateDirectory,
    requireOperationalAuthority: env.PSB_REQUIRE_OPERATIONAL_AUTHORITY === '1',
  });
}

module.exports = {
  generateEd25519KeyPair,
  publicKeyFromHex,
  signPayloadEd25519,
  verifyPayloadEd25519,
  signTrustBundle,
  pathsEqualPlatform,
  statPathCustody,
  assertNoSymlinkPath,
  openNoFollowReadUtf8,
  createMemoryAuthorityVerifier,
  memoryAuthorityFromEnvironment,
};

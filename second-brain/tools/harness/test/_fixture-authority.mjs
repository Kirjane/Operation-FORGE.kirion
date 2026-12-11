// TEST-ONLY FIXTURE SIGNING HELPERS (CR-01).
// NEVER imported by runtime verification modules (`memory-authority.js`, `memory-lifecycle.js`, `server.mjs`).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { DOMAIN_TAGS, canonicalSerialize, domainSeparatedPayloadBytes } = require('../lib/canonical-json.js');
const { sha256 } = require('../lib/io.js');
const {
  publicKeyFingerprintSha256,
  inspectGitMetadataCustody,
  computeRevocationListHash,
} = require('../lib/memory-authority.js');

export function generateFixtureEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const publicKeyHex = spkiDer.subarray(spkiDer.length - 32).toString('hex');
  return {
    publicKey,
    privateKey,
    publicKeyHex,
    fingerprint: publicKeyFingerprintSha256(publicKeyHex),
  };
}

export function signDomainPayloadFixture(domainTag, payload, privateKey) {
  const msg = domainSeparatedPayloadBytes(domainTag, payload);
  return crypto.sign(null, msg, privateKey).toString('hex');
}

export function writeProtectedRootAnchor(anchorPath, anchorObj) {
  fs.writeFileSync(anchorPath, JSON.stringify(anchorObj, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(anchorPath, 0o600);
  }
}

export function buildRepoBindingCustody(repository, repoDir) {
  const c = inspectGitMetadataCustody(repoDir);
  return {
    repository: repository.toLowerCase(),
    repo_root: c.repo_root,
    expected_dev: c.dev,
    expected_ino: c.ino,
    expected_git_dir_ino: c.git_dir_ino,
    expected_config_ino: c.config_ino,
    expected_config_sha256: c.config_sha256,
    expected_refs_ino: c.refs_ino,
    expected_objects_ino: c.objects_ino,
    expected_hooks_ino: c.hooks_ino,
  };
}

export function signTrustBundleFixture(bundlePayload, rootKp, { includeFreshnessCheckpoint = true } = {}) {
  const env = {
    root_public_key_hex: rootKp.publicKeyHex,
    payload: bundlePayload,
    root_signature: signDomainPayloadFixture(DOMAIN_TAGS.TRUST_BUNDLE, bundlePayload, rootKp.privateKey),
  };
  if (includeFreshnessCheckpoint) {
    const now = Date.now();
    const cpPayload = {
      version: 3,
      policy_epoch: bundlePayload.policy_epoch,
      policy_digest_sha256: sha256(canonicalSerialize(bundlePayload)),
      revocation_list_sha256: computeRevocationListHash(bundlePayload),
      issued_at: now - 2_000,
      expires_at: now + 3_600_000,
    };
    env.freshness_checkpoint = {
      payload: cpPayload,
      root_signature: signDomainPayloadFixture(DOMAIN_TAGS.FRESHNESS_CHECKPOINT, cpPayload, rootKp.privateKey),
    };
  }
  return env;
}

export function signFreshnessReferenceFixture(bundlePayload, rootKp, overrides = {}) {
  const now = Date.now();
  const payload = {
    version: 3,
    issued_at: overrides.issued_at ?? (now - 2_000),
    expires_at: overrides.expires_at ?? (now + 300_000),
    policy_epoch: overrides.policy_epoch ?? bundlePayload.policy_epoch,
    policy_digest_sha256: overrides.policy_digest_sha256 ?? sha256(canonicalSerialize(bundlePayload)),
    revocation_list_sha256: overrides.revocation_list_sha256 ?? computeRevocationListHash(bundlePayload),
    ...(overrides.grant_issued_not_before_ms !== undefined ? { grant_issued_not_before_ms: overrides.grant_issued_not_before_ms } : {}),
    ...(overrides.lineage_floors ? { lineage_floors: overrides.lineage_floors } : {}),
    ...(overrides.constitutional_pins ? { constitutional_pins: overrides.constitutional_pins } : {}),
  };
  return {
    payload,
    root_signature: signDomainPayloadFixture(DOMAIN_TAGS.FRESHNESS_REFERENCE, payload, rootKp.privateKey),
  };
}

export { DOMAIN_TAGS };

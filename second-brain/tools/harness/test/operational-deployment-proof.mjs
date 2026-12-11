// Representative Multi-UID Linux Operational Deployment Condition Proof (Node + Python).
// Exercises `EXTERNAL_OPERATIONAL_KEYRING` under genuine non-root multi-UID OS separation:
// - `forge-trust` owns the trust anchor, trust bundle, and freshness reference (non-writable by executor).
// - `forge-exec` exclusively owns the Git worktree (`0700`/`0600`) and SQLite state directory (`0700`/`0600`).
// Invoked by `tools/verify-operational-deployment.sh`; separates source correctness from external HSM key provisioning.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

import { captureHandback } from '../mcp/handback-memory.mjs';
import {
  DOMAIN_TAGS,
  generateFixtureEd25519KeyPair,
  signDomainPayloadFixture,
  buildRepoBindingCustody,
  signTrustBundleFixture,
  signFreshnessReferenceFixture,
} from './_fixture-authority.mjs';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const FORGE_ROOT = path.resolve(here, '..', '..', '..', '..');
const { canonicalSerialize } = require('../lib/canonical-json.js');
const { sha256 } = require('../lib/io.js');
const memoryAuthority = require('../lib/memory-authority.js');
const { verifyOperationalStateCustody } = require('../lib/replay-ledger.js');
const {
  GENESIS_LINEAGE_SHA256,
  computeCanonicalRecordId,
  computeCanonicalRecordBodySha256,
  loadApprovedRepositoryMemory,
  promoteMemoryCandidate,
} = require('../lib/memory-lifecycle.js');

function git(cwd, args) {
  return execFileSync('git', ['-c', `safe.directory=${cwd}`, ...args], { cwd, encoding: 'utf8' }).trim();
}

function runPython(code, args = []) {
  const pyBin = process.env.FORGE_PYTHON_BIN || 'python3';
  const res = spawnSync(pyBin, ['-c', code, ...args], {
    env: { ...process.env, PYTHONPATH: `${process.env.PYTHONPATH || ''}:${FORGE_ROOT}` },
    encoding: 'utf8',
  });
  return res;
}

const mode = process.argv[2];
const baseDir = process.argv[3];
if (!mode || !baseDir) {
  throw new Error('Usage: operational-deployment-proof.mjs <prepare|verify-positive|verify-negative-anchor|verify-negative-repo|verify-negative-state|verify-negative-no-freshness> <baseDir>');
}

const trustDir = path.join(baseDir, 'trust');
const execDir = path.join(baseDir, 'exec');
const repoDir = path.join(execDir, 'repo');
const stateDir = path.join(execDir, 'state');
const jobFile = path.join(execDir, 'op-job.json');
const anchorFile = path.join(trustDir, 'root-trust-anchor.json');
const bundleFile = path.join(trustDir, 'trust-bundle.json');
const freshnessFile = path.join(trustDir, 'freshness-ref.json');
const REPO = 'Kirjane/Operation-FORGE.kirion';

if (mode === 'prepare') {
  // Called by setup shell to generate public trust material in trustDir and signed envelopes in jobFile
  // (private keys exist ONLY transiently in memory during setup and are NEVER written to disk).
  const head0 = git(repoDir, ['rev-parse', 'HEAD']);
  const rootKp = generateFixtureEd25519KeyPair();
  const issuerKp = generateFixtureEd25519KeyPair();
  const reviewerKp = generateFixtureEd25519KeyPair();
  const attesterKp = generateFixtureEd25519KeyPair();
  const agentKp = generateFixtureEd25519KeyPair();
  const now = Date.now();

  const anchorObj = {
    version: 3,
    minimum_policy_epoch: 1,
    require_external_freshness: true,
    max_freshness_window_ms: 600_000,
    operational_root_fingerprints: [rootKp.fingerprint],
    fixture_root_fingerprints: [],
  };
  fs.writeFileSync(anchorFile, JSON.stringify(anchorObj, null, 2) + '\n', { encoding: 'utf8', mode: 0o644 });

  const bundlePayload = {
    version: 3,
    trust_mode: 'EXTERNAL_OPERATIONAL_KEYRING',
    policy_epoch: 2,
    issued_at: now - 5_000,
    expires_at: now + 3_600_000,
    revoked_grants: [],
    revoked_keys: [],
    revoked_actors: [],
    revoked_nonces: [],
    revoked_records: [],
    keys: [
      { key_id: 'op-issuer-1', actor_id: 'engineer-kirch', roles: ['AuthorityIssuer'], public_key_hex: issuerKp.publicKeyHex },
      { key_id: 'op-reviewer-1', actor_id: 'kirion-nox', roles: ['Reviewer'], public_key_hex: reviewerKp.publicKeyHex },
      { key_id: 'op-attester-1', actor_id: 'forge-github-attester', roles: ['SourceAttester'], public_key_hex: attesterKp.publicKeyHex },
      { key_id: 'op-agent-1', actor_id: 'antigravity-executor', roles: ['CodeWriter'], public_key_hex: agentKp.publicKeyHex },
    ],
    repo_bindings: [buildRepoBindingCustody(REPO, repoDir)],
  };
  fs.writeFileSync(bundleFile, JSON.stringify(signTrustBundleFixture(bundlePayload, rootKp), null, 2) + '\n', { encoding: 'utf8', mode: 0o644 });

  const freshRef = signFreshnessReferenceFixture(bundlePayload, rootKp, {
    grant_issued_not_before_ms: now - 60_000,
    lineage_floors: {
      [REPO.toLowerCase()]: {
        memory: { min_seq: 0, min_head_sha256: GENESIS_LINEAGE_SHA256 },
      },
    },
  });
  fs.writeFileSync(freshnessFile, JSON.stringify(freshRef, null, 2) + '\n', { encoding: 'utf8', mode: 0o644 });

  const records = [{ kind: 'DECISION', text: 'Verified under genuine multi-UID Linux operational isolation.' }];
  const captureInput = {
    repository: REPO,
    issue: '44',
    comment: '99001',
    source_updated_at: '2026-12-11T04:00:00Z',
    candidate_sha: head0,
    subject_key: 'forge:operational-multi-uid',
    records,
  };
  const capturePayload = {
    version: 3,
    author_id: 'antigravity-executor',
    author_key_id: 'op-agent-1',
    repository: REPO.toLowerCase(),
    issue: captureInput.issue,
    comment: captureInput.comment,
    source_updated_at: captureInput.source_updated_at,
    candidate_sha: head0,
    subject_key: captureInput.subject_key,
    supersedes_id: null,
    records_sha256: sha256(canonicalSerialize(records)),
  };
  const captureEnvelope = {
    payload: capturePayload,
    author_signature: signDomainPayloadFixture(DOMAIN_TAGS.CAPTURE, capturePayload, agentKp.privateKey),
  };

  // Compute deterministic candidate structure using temp staging dir then discard staging dir
  const tmpStage = path.join(execDir, 'tmp-stage');
  fs.mkdirSync(tmpStage, { recursive: true, mode: 0o700 });
  const cap = captureHandback(captureInput, {
    stateDirectory: tmpStage,
    allowedRepositories: [REPO],
    verifiedAuthor: { author_id: 'antigravity-executor', author_key_id: 'op-agent-1', author_authenticated: true },
  });
  fs.rmSync(tmpStage, { recursive: true, force: true });

  const canonicalSource = {
    repository: REPO.toLowerCase(),
    issue: captureInput.issue,
    comment: captureInput.comment,
    updated_at: captureInput.source_updated_at,
    url: `https://github.com/${REPO.toLowerCase()}/issues/${captureInput.issue}#issuecomment-${captureInput.comment}`,
  };
  const promotedRecords = records.map(r => ({ kind: r.kind, text: r.text, certainty: 'APPROVED_CANONICAL' }));
  const recordId = computeCanonicalRecordId({
    repository: REPO.toLowerCase(),
    subjectKey: captureInput.subject_key,
    source: canonicalSource,
    candidateSha: head0,
    records: promotedRecords,
  });
  const recordBodySha256 = computeCanonicalRecordBodySha256({
    id: recordId,
    repository: REPO.toLowerCase(),
    target_subdir: 'memory',
    subject_key: captureInput.subject_key,
    base_sha_at_promotion: head0,
    branch_at_promotion: 'feat/operational-check',
    candidate_sha: head0,
    candidate_payload_sha256: cap.candidate.payload_sha256,
    source: canonicalSource,
    supersedes_id: null,
    supersedes_record_sha256: null,
    prev_lineage_head_sha256: GENESIS_LINEAGE_SHA256,
    records: promotedRecords,
  });
  const attPayload = {
    version: 3,
    attester_id: 'forge-github-attester',
    attester_key_id: 'op-attester-1',
    candidate_id: cap.candidate.id,
    repository: REPO.toLowerCase(),
    issue: captureInput.issue,
    comment: captureInput.comment,
    source_updated_at: captureInput.source_updated_at,
    candidate_sha: head0,
    payload_sha256: cap.candidate.payload_sha256,
    nonce: `op-att-${crypto.randomBytes(12).toString('hex')}`,
    issued_at: now - 3_000,
    expires_at: now + 3_600_000,
  };
  const attestationEnvelope = {
    payload: attPayload,
    attester_signature: signDomainPayloadFixture(DOMAIN_TAGS.ATTESTATION, attPayload, attesterKp.privateKey),
  };
  const grantPayload = {
    version: 3,
    effect: 'PROMOTE_MEMORY',
    decision: 'APPROVED',
    grant_ref: 'GRANT-OP-MULTI-UID-1',
    nonce: `op-grant-${crypto.randomBytes(12).toString('hex')}`,
    policy_epoch: 2,
    issued_at: now - 3_000,
    expires_at: now + 3_600_000,
    approved_at: '2026-12-11T04:01:00Z',
    issuer_id: 'engineer-kirch',
    issuer_key_id: 'op-issuer-1',
    reviewer_id: 'kirion-nox',
    reviewer_key_id: 'op-reviewer-1',
    author_id: 'antigravity-executor',
    repository: REPO.toLowerCase(),
    target_subdir: 'memory',
    expected_base_sha: head0,
    prev_lineage_head_sha256: GENESIS_LINEAGE_SHA256,
    candidate_id: cap.candidate.id,
    candidate_sha: head0,
    payload_sha256: cap.candidate.payload_sha256,
    candidate_payload_sha256: cap.candidate.payload_sha256,
    record_id: recordId,
    record_body_sha256: recordBodySha256,
  };
  const grantEnvelope = {
    payload: grantPayload,
    issuer_signature: signDomainPayloadFixture(DOMAIN_TAGS.GRANT, grantPayload, issuerKp.privateKey),
    reviewer_signature: signDomainPayloadFixture(DOMAIN_TAGS.GRANT, grantPayload, reviewerKp.privateKey),
  };

  fs.writeFileSync(
    jobFile,
    JSON.stringify({ head0, captureInput, captureEnvelope, grantEnvelope, attestationEnvelope }, null, 2) + '\n',
    { encoding: 'utf8', mode: 0o600 }
  );
  console.log('OP_PROOF_PREPARED=true');
} else if (mode === 'verify-positive') {
  assert.notEqual(process.geteuid(), 0, 'Operational executor MUST NOT run as root');
  const job = JSON.parse(fs.readFileSync(jobFile, 'utf8'));

  // 1. Node EXTERNAL_OPERATIONAL_KEYRING verification + promotion
  const iso = memoryAuthority.classifyAnchorAncestorIsolation(anchorFile);
  assert.equal(iso.status, 'ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID', JSON.stringify(iso));
  const conf = memoryAuthority.verifyExecutorConfinement(repoDir, { requireIsolatedExecutor: true });
  assert.equal(conf.status, 'EXCLUSIVE_UID_ISOLATED_WORKSPACE');
  const stCustody = verifyOperationalStateCustody(stateDir, { requireIsolatedState: true });
  assert.equal(stCustody.status, 'EXCLUSIVE_UID_PROTECTED_STATE_DIR');

  const verifier = memoryAuthority.createMemoryAuthorityVerifier({
    rootTrustAnchorFile: anchorFile,
    trustBundleFile: bundleFile,
    freshnessReferenceFile: freshnessFile,
    stateDirectory: stateDir,
    requireOperationalAuthority: true,
    allowFixtureTrust: false,
  });
  const loaded = verifier.loadVerifiedTrustBundle();
  assert.equal(loaded._trust_assessment.genuine_operational_authority_established, true);
  assert.equal(loaded._trust_assessment.trust_mode, 'EXTERNAL_OPERATIONAL_KEYRING');
  assert.equal(loaded._trust_assessment.trust_anchor_isolation, 'ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID');
  assert.equal(loaded._trust_assessment.freshness_state, 'EXTERNALLY_FRESH_WITHIN_WINDOW');
  assert.equal(loaded._trust_assessment.local_state_custody, 'EXCLUSIVE_UID_PROTECTED_STATE_DIR');
  assert.equal(loaded._trust_assessment.local_state_authoritative, false);

  const verifiedAuthor = verifier.verifyAgentCaptureSignature(job.captureEnvelope, job.captureInput);
  const cap = captureHandback(job.captureInput, {
    stateDirectory: stateDir,
    allowedRepositories: [REPO],
    verifiedAuthor,
  });
  const promo = promoteMemoryCandidate(cap.candidate, {
    repoRoot: repoDir,
    allowedRepositories: [REPO],
    expectedBaseSha: job.head0,
    grantEnvelope: job.grantEnvelope,
    attestationEnvelope: job.attestationEnvelope,
    authorityVerifier: verifier,
  });
  assert.equal(promo.promoted, true);
  assert.equal(promo.operational_authority_established, true);
  assert.equal(promo.working_tree_synced, true);

  const reloaded = loadApprovedRepositoryMemory(repoDir, { repository: REPO, authorityVerifier: verifier });
  assert.equal(reloaded.total_committed_records, 1);
  assert.equal(reloaded.operational_authority_established, true);

  // 2. Python unified MemoryAuthorityVerifier + EpisodicIndex parity under the EXACT same multi-UID OS boundary!
  const pyCode = `
import json, sys
from pathlib import Path
from integrations.antigravity.factory.episodic_index import EpisodicIndex
from integrations.antigravity.factory.memory_authority import verify_executor_confinement
from integrations.antigravity.factory.replay_ledger import verify_operational_state_custody

anchor, bundle, fresh, repo, state, ep_db = [Path(p) for p in sys.argv[1:7]]
conf = verify_executor_confinement(repo, require_isolated_executor=True)
assert conf["status"] == "EXCLUSIVE_UID_ISOLATED_WORKSPACE", conf
sc = verify_operational_state_custody(state, require_isolated_state=True)
assert sc["status"] == "EXCLUSIVE_UID_PROTECTED_STATE_DIR", sc
idx = EpisodicIndex(ep_db)
res = idx.rebuild_from_git_memory(
    repo,
    ${JSON.stringify(REPO)},
    root_trust_anchor_path=anchor,
    trust_bundle_path=bundle,
    freshness_reference_path=fresh,
    allowed_repositories=[${JSON.stringify(REPO)}],
    state_dir=state,
    require_operational_authority=True,
    allow_fixture_trust=False,
)
assert res["records_indexed"] == 1, res
ta = res["trust_assessment"]
assert ta["genuine_operational_authority_established"] is True, ta
assert ta["trust_anchor_isolation"] == "ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID", ta
assert ta["freshness_state"] == "EXTERNALLY_FRESH_WITHIN_WINDOW", ta
assert ta["local_state_custody"] == "EXCLUSIVE_UID_PROTECTED_STATE_DIR", ta
assert ta["local_state_authoritative"] is False, ta
print("PY_OP_POSITIVE=OK")
`;
  const pyRes = runPython(pyCode, [anchorFile, bundleFile, freshnessFile, repoDir, stateDir, path.join(execDir, 'op-ep.sqlite')]);
  assert.equal(pyRes.status, 0, `Python operational positive check failed: ${pyRes.stdout}\n${pyRes.stderr}`);
  assert.match(pyRes.stdout, /PY_OP_POSITIVE=OK/);
  console.log('OP_PROOF_POSITIVE_NODE_AND_PYTHON=PASS');
} else if (mode === 'verify-negative-anchor') {
  const isoBad = memoryAuthority.classifyAnchorAncestorIsolation(anchorFile);
  assert.equal(isoBad.status, 'FIXTURE_SHARED_UID_NON_OPERATIONAL');
  assert.match(String(isoBad.failing_ancestor), /group_or_world_writable/);
  const verifier = memoryAuthority.createMemoryAuthorityVerifier({
    rootTrustAnchorFile: anchorFile,
    trustBundleFile: bundleFile,
    freshnessReferenceFile: freshnessFile,
    stateDirectory: stateDir,
    requireOperationalAuthority: true,
    allowFixtureTrust: false,
  });
  assert.throws(
    () => verifier.loadVerifiedTrustBundle(),
    /OPERATIONAL_TRUST_ANCHOR_NOT_ISOLATED_FROM_EXECUTOR|ROOT_TRUST_ANCHOR_PERMISSIONS_UNSAFE/
  );
  const pyRes = runPython(
    `import sys; from pathlib import Path; from integrations.antigravity.factory.memory_authority import MemoryAuthorityVerifier, classify_anchor_ancestor_isolation
st, fail = classify_anchor_ancestor_isolation(Path(sys.argv[1]))
assert st == "FIXTURE_SHARED_UID_NON_OPERATIONAL" and "group_or_world_writable" in str(fail), (st, fail)
v = MemoryAuthorityVerifier(root_trust_anchor_path=Path(sys.argv[1]), trust_bundle_path=Path(sys.argv[2]), freshness_reference_path=Path(sys.argv[3]), state_dir=Path(sys.argv[4]), require_operational_authority=True, allow_fixture_trust=False)
try:
    v.load_verified_trust_bundle()
    sys.exit(2)
except ValueError as e:
    assert ("OPERATIONAL_TRUST_ANCHOR_NOT_ISOLATED_FROM_EXECUTOR" in str(e)) or ("ROOT_TRUST_ANCHOR_PERMISSIONS_UNSAFE" in str(e)), str(e)
    print("PY_NEG_ANCHOR=OK")`,
    [anchorFile, bundleFile, freshnessFile, stateDir]
  );
  assert.equal(pyRes.status, 0, pyRes.stderr);
  console.log('OP_PROOF_NEGATIVE_ANCHOR=PASS');
} else if (mode === 'verify-negative-repo') {
  assert.throws(() => memoryAuthority.verifyExecutorConfinement(repoDir, { requireIsolatedExecutor: true }), /OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED/);
  const pyRes = runPython(
    `import sys; from pathlib import Path; from integrations.antigravity.factory.memory_authority import verify_executor_confinement; from integrations.antigravity.factory.authority import AuthorityError
try:
    verify_executor_confinement(Path(sys.argv[1]), require_isolated_executor=True)
    sys.exit(2)
except AuthorityError as e:
    assert "OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED" in str(e), str(e)
    print("PY_NEG_REPO=OK")`,
    [repoDir]
  );
  assert.equal(pyRes.status, 0, pyRes.stderr);
  console.log('OP_PROOF_NEGATIVE_REPO=PASS');
} else if (mode === 'verify-negative-state') {
  assert.throws(() => verifyOperationalStateCustody(stateDir, { requireIsolatedState: true }), /OPERATIONAL_STATE_CUSTODY_UNSATISFIED/);
  const pyRes = runPython(
    `import sys; from pathlib import Path; from integrations.antigravity.factory.replay_ledger import verify_operational_state_custody
try:
    verify_operational_state_custody(Path(sys.argv[1]), require_isolated_state=True)
    sys.exit(2)
except ValueError as e:
    assert "OPERATIONAL_STATE_CUSTODY_UNSATISFIED" in str(e), str(e)
    print("PY_NEG_STATE=OK")`,
    [stateDir]
  );
  assert.equal(pyRes.status, 0, pyRes.stderr);
  console.log('OP_PROOF_NEGATIVE_STATE=PASS');
} else if (mode === 'verify-negative-no-freshness') {
  const verifier = memoryAuthority.createMemoryAuthorityVerifier({
    rootTrustAnchorFile: anchorFile,
    trustBundleFile: bundleFile,
    freshnessReferenceFile: null,
    stateDirectory: stateDir,
    requireOperationalAuthority: true,
    allowFixtureTrust: false,
  });
  assert.throws(() => verifier.loadVerifiedTrustBundle(), /EXTERNAL_FRESHNESS_REFERENCE_REQUIRED/);
  const pyRes = runPython(
    `import sys; from pathlib import Path; from integrations.antigravity.factory.memory_authority import MemoryAuthorityVerifier
v = MemoryAuthorityVerifier(root_trust_anchor_path=Path(sys.argv[1]), trust_bundle_path=Path(sys.argv[2]), freshness_reference_path=None, state_dir=Path(sys.argv[3]), require_operational_authority=True, allow_fixture_trust=False)
try:
    v.load_verified_trust_bundle()
    sys.exit(2)
except ValueError as e:
    assert "EXTERNAL_FRESHNESS_REFERENCE_REQUIRED" in str(e), str(e)
    print("PY_NEG_NO_FRESH=OK")`,
    [anchorFile, bundleFile, stateDir]
  );
  assert.equal(pyRes.status, 0, pyRes.stderr);
  console.log('OP_PROOF_NEGATIVE_NO_FRESHNESS=PASS');
} else {
  throw new Error(`Unknown mode: ${mode}`);
}

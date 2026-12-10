'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { canonicalJson, sha256 } = require('./io');
const { runGit } = require('./git');
const { scanThreats, detectSecrets, detectInvisibleUnicode } = require('./threat-scanner');

const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA_PATTERN = /^[a-f0-9]{40}$/;
const SUBJECT_PATTERN = /^[a-z0-9][a-z0-9._:/-]{1,127}$/;
const PROTECTED_BRANCH_PATTERNS = [
  /^main$/i,
  /^master$/i,
  /^production$/i,
  /^prod$/i,
  /^release\/.+$/i,
  /^refs\/heads\/(?:main|master|production|prod|release\/.+)$/i,
];
const CONSTITUTIONAL_PATHS = [
  'AGENTS.md',
  'SYSTEM_BOUNDARY.md',
  'EVIDENCE_CROSSWALK.md',
  'SHARED_DOCS.sha256',
  'ENTITY.md',
  'ENTITY_MANIFEST.json',
  'doctrine/',
  'security/',
  'integrations/antigravity/factory/authority.py',
  'integrations/antigravity/factory/assurance.py',
  'integrations/antigravity/factory/native_boundary.py',
];

function isWithinRoot(candidatePath, rootPath) {
  const rel = path.relative(rootPath, candidatePath);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function isProtectedBranch(branchName) {
  if (typeof branchName !== 'string' || !branchName.trim() || branchName === 'HEAD') return true;
  return PROTECTED_BRANCH_PATTERNS.some(rx => rx.test(branchName.trim()));
}

function isConstitutionalTarget(targetPath) {
  if (typeof targetPath !== 'string') return false;
  const norm = targetPath.replace(/\\/g, '/').replace(/^\.\//, '');
  return CONSTITUTIONAL_PATHS.some(prefix =>
    prefix.endsWith('/') ? norm.startsWith(prefix) : norm === prefix
  );
}

function assertAllowedRepository(repository, allowedRepositories) {
  if (typeof repository !== 'string' || !REPO_PATTERN.test(repository) || repository.split('/').some(p => p === '.' || p === '..')) {
    throw new Error('INVALID_REPOSITORY');
  }
  const lower = repository.toLowerCase();
  if (!Array.isArray(allowedRepositories) || !allowedRepositories.some(r => typeof r === 'string' && r.toLowerCase() === lower)) {
    throw new Error('REPOSITORY_NOT_ALLOWED');
  }
  return lower;
}

function assertAllowedRepoRoot(repoRoot, allowedRepoRoots) {
  if (typeof repoRoot !== 'string' || !repoRoot.trim()) throw new Error('REPO_ROOT_REQUIRED');
  const resolved = fs.realpathSync(path.resolve(repoRoot));
  if (!Array.isArray(allowedRepoRoots) || !allowedRepoRoots.length) {
    throw new Error('ALLOWED_REPO_ROOTS_NOT_CONFIGURED');
  }
  const allowed = allowedRepoRoots.map(r => fs.realpathSync(path.resolve(r)));
  if (!allowed.some(root => isWithinRoot(resolved, root))) {
    throw new Error('REPO_ROOT_OUTSIDE_ALLOWLIST');
  }
  const top = runGit(resolved, ['rev-parse', '--show-toplevel']);
  if (!top.ok) throw new Error('TARGET_NOT_A_GIT_REPOSITORY');
  const gitTop = fs.realpathSync(path.resolve(top.stdout));
  if (!allowed.some(root => isWithinRoot(gitTop, root))) {
    throw new Error('GIT_TOPLEVEL_OUTSIDE_ALLOWLIST');
  }
  return gitTop;
}

function normalizedLfHash(rawText) {
  return sha256(String(rawText).replace(/\r\n/g, '\n'));
}

function atomicWriteJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = path.join(path.dirname(filePath), `.${path.basename(filePath)}.${process.pid}.${crypto.randomUUID()}.tmp`);
  const serialized = JSON.stringify(data, null, 2) + '\n';
  fs.writeFileSync(tmp, serialized, { encoding: 'utf8', flag: 'wx' });
  try {
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch {}
    throw err;
  }
  return { bytes: Buffer.byteLength(serialized, 'utf8'), sha256: normalizedLfHash(serialized) };
}

function verifyHandbackSource(candidate, { repoRoot, allowedRepositories, allowedRepoRoots, sourceAttester }) {
  if (!candidate || typeof candidate !== 'object') throw new Error('INVALID_CANDIDATE');
  const repo = assertAllowedRepository(candidate.source?.repository, allowedRepositories);
  const gitTop = assertAllowedRepoRoot(repoRoot, allowedRepoRoots);
  const sha = candidate.candidate_sha;
  if (typeof sha !== 'string' || !SHA_PATTERN.test(sha) || /^0+$/.test(sha)) {
    throw new Error('INVALID_CANDIDATE_SHA');
  }
  const objCheck = runGit(gitTop, ['cat-file', '-t', sha]);
  if (!objCheck.ok || objCheck.stdout.trim() !== 'commit') {
    throw new Error(`SOURCE_SHA_NOT_FOUND_IN_REPO: ${sha}`);
  }
  if (typeof sourceAttester !== 'function') {
    throw new Error('TRUSTED_SOURCE_ATTESTER_REQUIRED');
  }
  const attestation = sourceAttester({
    repository: repo,
    issue: candidate.source.issue,
    comment: candidate.source.comment,
    source_updated_at: candidate.source.updated_at,
    candidate_sha: sha,
    payload_sha256: candidate.payload_sha256,
  });
  if (
    !attestation ||
    attestation.verified !== true ||
    String(attestation.repository || '').toLowerCase() !== repo ||
    String(attestation.issue || '') !== String(candidate.source.issue) ||
    String(attestation.comment || '') !== String(candidate.source.comment) ||
    String(attestation.source_updated_at || '') !== String(candidate.source.updated_at) ||
    String(attestation.candidate_sha || '') !== sha ||
    typeof attestation.attestation_ref !== 'string' ||
    !attestation.attestation_ref.trim()
  ) {
    throw new Error('SOURCE_VERIFICATION_FAILED');
  }
  return {
    ...candidate,
    review_status: 'VERIFIED_SOURCE',
    source_verified: true,
    source_attestation: {
      attestation_ref: attestation.attestation_ref.trim(),
      verified_at: attestation.verified_at || new Date().toISOString(),
      verifier: attestation.verifier || 'trusted-host-attester',
      git_object_type: 'commit',
    },
    canonical_memory_mutated: false,
  };
}

function proposedMemoryBootstrapContract(repository) {
  return {
    status: 'MEMORY_ROOT_UNINITIALIZED',
    auto_created: false,
    repository,
    required_authority: 'MAINTAINER_OR_TECHNICAL_AUTHORITY',
    proposed_files: [
      'memory/README.md',
      'memory/INDEX.json',
      'memory/records/',
    ],
    message: 'Target repository has no memory/ directory; explicit initialization authorization is required before canonical promotion.',
  };
}

function loadRawIndex(memoryDir, repository) {
  const indexPath = path.join(memoryDir, 'INDEX.json');
  if (!fs.existsSync(indexPath)) {
    return {
      schema_version: 1,
      repository,
      records: [],
    };
  }
  const parsed = JSON.parse(fs.readFileSync(indexPath, 'utf8'));
  if (parsed.schema_version !== 1 || String(parsed.repository || '').toLowerCase() !== repository) {
    throw new Error('MEMORY_INDEX_REPOSITORY_OR_SCHEMA_MISMATCH');
  }
  if (!Array.isArray(parsed.records)) throw new Error('MEMORY_INDEX_MALFORMED');
  return parsed;
}

function promoteMemoryCandidate(candidate, options) {
  const {
    repoRoot,
    allowedRepositories,
    allowedRepoRoots,
    expectedBaseSha,
    authorityGrant,
    targetSubdir = 'memory',
  } = options || {};

  if (!candidate || typeof candidate !== 'object') throw new Error('INVALID_CANDIDATE');
  if (isConstitutionalTarget(targetSubdir)) throw new Error('CONSTITUTIONAL_MUTATION_DENIED');
  const repo = assertAllowedRepository(candidate.source?.repository, allowedRepositories);
  const gitTop = assertAllowedRepoRoot(repoRoot, allowedRepoRoots);

  if (candidate.source_verified !== true) {
    throw new Error('UNVERIFIED_SOURCE_CANNOT_PROMOTE');
  }
  if (candidate.quarantined === true || (Array.isArray(candidate.threat_findings) && candidate.threat_findings.length > 0)) {
    throw new Error('PROMOTION_THREAT_BLOCKED');
  }

  // Authority & non-author separation checks
  if (!authorityGrant || typeof authorityGrant !== 'object') {
    throw new Error('AUTHORITY_GRANT_REQUIRED');
  }
  if (authorityGrant.decision !== 'APPROVED') {
    throw new Error('AUTHORITY_GRANT_NOT_APPROVED');
  }
  if (typeof authorityGrant.grant_ref !== 'string' || !authorityGrant.grant_ref.trim()) {
    throw new Error('AUTHORITY_GRANT_REF_REQUIRED');
  }
  const reviewerId = typeof authorityGrant.reviewer_id === 'string' ? authorityGrant.reviewer_id.trim() : '';
  const authorId = typeof (authorityGrant.author_id || candidate.author_id) === 'string'
    ? String(authorityGrant.author_id || candidate.author_id).trim()
    : '';
  if (!reviewerId || !authorId) {
    throw new Error('REVIEWER_AND_AUTHOR_IDENTITY_REQUIRED');
  }
  if (reviewerId.toLowerCase() === authorId.toLowerCase()) {
    throw new Error('SELF_APPROVAL_DENIED');
  }

  // Git branch protection & exact base SHA check
  const branchRes = runGit(gitTop, ['rev-parse', '--abbrev-ref', 'HEAD']);
  if (!branchRes.ok) throw new Error('GIT_BRANCH_UNRESOLVED');
  const branch = branchRes.stdout.trim();
  if (isProtectedBranch(branch)) {
    throw new Error(`PROTECTED_BRANCH_WRITE_DENIED: ${branch}`);
  }
  const headRes = runGit(gitTop, ['rev-parse', 'HEAD']);
  if (!headRes.ok || !SHA_PATTERN.test(headRes.stdout.trim())) {
    throw new Error('GIT_HEAD_UNRESOLVED');
  }
  const observedHead = headRes.stdout.trim();
  if (typeof expectedBaseSha !== 'string' || expectedBaseSha !== observedHead) {
    throw new Error(`STALE_BASE_SHA: expected=${expectedBaseSha} observed=${observedHead}`);
  }

  // Re-verify all records for threats, invisible Unicode, and secrets
  for (const item of candidate.records || []) {
    if (detectInvisibleUnicode(item.text).length > 0) throw new Error('PROMOTION_THREAT_BLOCKED');
    if (scanThreats(item.text, 'strict').length > 0) throw new Error('PROMOTION_THREAT_BLOCKED');
    if (detectSecrets(item.text).length > 0) throw new Error('PROMOTION_CREDENTIAL_BLOCKED');
  }

  // Check memory/ root exists (do not silently create parallel policy)
  const memoryDir = path.resolve(gitTop, targetSubdir);
  if (!isWithinRoot(memoryDir, gitTop)) throw new Error('MEMORY_PATH_ESCAPES_REPO');
  if (!fs.existsSync(memoryDir) || !fs.statSync(memoryDir).isDirectory()) {
    return {
      promoted: false,
      canonical_memory_mutated: false,
      ...proposedMemoryBootstrapContract(repo),
    };
  }
  const recordsDir = path.join(memoryDir, 'records');
  fs.mkdirSync(recordsDir, { recursive: true });

  const index = loadRawIndex(memoryDir, repo);
  const subjectKey = candidate.subject_key || `${repo.split('/')[1]}:${candidate.source.issue}`;
  if (!SUBJECT_PATTERN.test(subjectKey)) throw new Error('INVALID_SUBJECT_KEY');

  const promotedRecords = (candidate.records || []).map(r => ({
    kind: r.kind,
    text: r.text,
    certainty: 'APPROVED_CANONICAL',
  }));
  const recordBasis = {
    repository: repo,
    subject_key: subjectKey,
    source: candidate.source,
    candidate_sha: candidate.candidate_sha,
    records: promotedRecords,
  };
  const recordId = `mem-${sha256(canonicalJson(recordBasis)).slice(0, 16)}`;
  const relPath = path.posix.join(targetSubdir.replace(/\\/g, '/'), 'records', `${recordId}.json`);
  const absPath = path.join(recordsDir, `${recordId}.json`);

  // Check idempotency if already promoted
  const existingEntry = index.records.find(r => r.id === recordId);
  if (existingEntry && fs.existsSync(absPath)) {
    const existingRaw = fs.readFileSync(absPath, 'utf8');
    if (normalizedLfHash(existingRaw) === existingEntry.sha256) {
      return {
        promoted: true,
        created: false,
        idempotent_replay: true,
        canonical_memory_mutated: false,
        record: JSON.parse(existingRaw),
        path: relPath,
        branch,
        base_sha: observedHead,
      };
    }
  }

  // Contradiction & supersession check against active canonical records on same subject_key
  const activeSameSubject = [];
  for (const entry of index.records) {
    if (entry.status !== 'ACTIVE' || entry.subject_key !== subjectKey) continue;
    const f = path.resolve(gitTop, entry.path);
    if (!fs.existsSync(f)) throw new Error(`MEMORY_INDEX_MISSING_FILE: ${entry.path}`);
    activeSameSubject.push({ entry, file: f, data: JSON.parse(fs.readFileSync(f, 'utf8')) });
  }

  let supersededRecordId = null;
  if (activeSameSubject.length > 0) {
    const requestedSupersedes = candidate.supersedes_id || null;
    if (!requestedSupersedes) {
      throw new Error(`CONTRADICTORY_ACTIVE_RECORD: active record ${activeSameSubject[0].entry.id} already exists for subject ${subjectKey}; provide supersedes_id`);
    }
    const target = activeSameSubject.find(x => x.entry.id === requestedSupersedes);
    if (!target) {
      throw new Error(`SUPERSESSION_TARGET_NOT_ACTIVE: ${requestedSupersedes}`);
    }
    supersededRecordId = target.entry.id;
  }

  const promotedAt = authorityGrant.approved_at || new Date().toISOString();
  const canonicalRecord = {
    schema_version: 1,
    id: recordId,
    repository: repo,
    subject_key: subjectKey,
    status: 'ACTIVE',
    trust_tier: 'APPROVED_CANONICAL',
    candidate_sha: candidate.candidate_sha,
    base_sha_at_promotion: observedHead,
    branch_at_promotion: branch,
    source: candidate.source,
    source_attestation: candidate.source_attestation,
    supersedes_id: supersededRecordId,
    superseded_by: null,
    authority_grant: {
      grant_ref: authorityGrant.grant_ref.trim(),
      reviewer_id: reviewerId,
      author_id: authorId,
      decision: 'APPROVED',
      approved_at: promotedAt,
    },
    records: promotedRecords,
    promoted_at: promotedAt,
  };

  // Atomically supersede prior active record if requested
  if (supersededRecordId) {
    const prior = activeSameSubject.find(x => x.entry.id === supersededRecordId);
    const updatedPrior = {
      ...prior.data,
      status: 'SUPERSEDED',
      superseded_by: recordId,
      superseded_at: promotedAt,
    };
    const priorWrite = atomicWriteJson(prior.file, updatedPrior);
    prior.entry.status = 'SUPERSEDED';
    prior.entry.superseded_by = recordId;
    prior.entry.sha256 = priorWrite.sha256;
    prior.entry.bytes = priorWrite.bytes;
  }

  const writeInfo = atomicWriteJson(absPath, canonicalRecord);
  index.records.push({
    id: recordId,
    subject_key: subjectKey,
    status: 'ACTIVE',
    superseded_by: null,
    supersedes_id: supersededRecordId,
    candidate_sha: candidate.candidate_sha,
    path: relPath,
    sha256: writeInfo.sha256,
    bytes: writeInfo.bytes,
    promoted_at: promotedAt,
  });
  index.records.sort((a, b) => a.id.localeCompare(b.id));
  index.updated_at = promotedAt;
  const indexWrite = atomicWriteJson(path.join(memoryDir, 'INDEX.json'), index);

  return {
    promoted: true,
    created: true,
    idempotent_replay: false,
    canonical_memory_mutated: true,
    superseded_record_id: supersededRecordId,
    record: canonicalRecord,
    path: relPath,
    record_sha256: writeInfo.sha256,
    index_sha256: indexWrite.sha256,
    branch,
    base_sha: observedHead,
  };
}

function rejectMemoryCandidate(candidate, { stateDirectory, reviewerId, rationale }) {
  if (!candidate || !candidate.id) throw new Error('INVALID_CANDIDATE');
  if (typeof reviewerId !== 'string' || !reviewerId.trim()) throw new Error('REVIEWER_ID_REQUIRED');
  if (typeof rationale !== 'string' || !rationale.trim() || rationale.length > 2000) throw new Error('REJECTION_RATIONALE_REQUIRED');
  const dir = path.resolve(stateDirectory, 'rejected-candidates');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const record = {
    version: 1,
    candidate_id: candidate.id,
    repository: candidate.source?.repository || null,
    candidate_sha: candidate.candidate_sha || null,
    review_status: 'REJECTED',
    reviewer_id: reviewerId.trim(),
    rationale: rationale.trim(),
    rejected_at: new Date().toISOString(),
    canonical_memory_mutated: false,
    original_payload_sha256: candidate.payload_sha256 || null,
  };
  const filePath = path.join(dir, `${candidate.id}.rejected.json`);
  atomicWriteJson(filePath, record);
  return { rejected: true, path: filePath, record };
}

function loadApprovedRepositoryMemory(repoRoot, { repository, allowedRepoRoots, includeSuperseded = false, targetSubdir = 'memory' }) {
  const gitTop = assertAllowedRepoRoot(repoRoot, allowedRepoRoots);
  if (typeof repository !== 'string' || !REPO_PATTERN.test(repository)) throw new Error('INVALID_REPOSITORY');
  const repo = repository.toLowerCase();
  const memoryDir = path.resolve(gitTop, targetSubdir);
  const indexPath = path.join(memoryDir, 'INDEX.json');
  if (!fs.existsSync(indexPath)) {
    return {
      status: 'EMPTY',
      repository: repo,
      observed_head: null,
      records: [],
      superseded_count: 0,
      stale_count: 0,
      integrity_verified: true,
    };
  }
  const headRes = runGit(gitTop, ['rev-parse', 'HEAD']);
  const observedHead = headRes.ok ? headRes.stdout.trim() : null;
  const index = loadRawIndex(memoryDir, repo);
  const records = [];
  let supersededCount = 0;
  let staleCount = 0;

  for (const entry of index.records) {
    const absPath = path.resolve(gitTop, entry.path);
    if (!isWithinRoot(absPath, memoryDir) || !fs.existsSync(absPath)) {
      throw new Error(`MEMORY_RECORD_MISSING_OR_ESCAPED: ${entry.path}`);
    }
    const raw = fs.readFileSync(absPath, 'utf8');
    if (normalizedLfHash(raw) !== entry.sha256) {
      throw new Error(`MEMORY_RECORD_TAMPERED: ${entry.path}`);
    }
    const parsed = JSON.parse(raw);
    if (String(parsed.repository || '').toLowerCase() !== repo) {
      throw new Error(`CROSS_REPO_MEMORY_LEAK: ${entry.path}`);
    }
    if (parsed.status === 'SUPERSEDED') {
      supersededCount += 1;
      if (!includeSuperseded) continue;
    }
    if (parsed.status === 'REVOKED') continue;
    const isStale = Boolean(observedHead && parsed.candidate_sha !== observedHead);
    if (isStale) staleCount += 1;
    records.push({
      ...parsed,
      reconciliation: {
        observed_head: observedHead,
        stale_relative_to_head: isStale,
        git_outranks_memory: true,
      },
    });
  }

  return {
    status: 'VERIFIED',
    repository: repo,
    observed_head: observedHead,
    record_count: records.length,
    superseded_count: supersededCount,
    stale_count: staleCount,
    integrity_verified: true,
    records,
  };
}

function backfillSelectedIssues(items, { captureFn, stateDirectory, allowedRepositories, maxItems = 25 }) {
  if (!Array.isArray(items) || items.length === 0) throw new Error('BACKFILL_ITEMS_REQUIRED');
  if (items.length > maxItems) throw new Error(`BACKFILL_BOUND_EXCEEDED: max ${maxItems} items per controlled run`);
  const results = [];
  let created = 0;
  let reused = 0;
  let failed = 0;
  for (const item of items) {
    try {
      const res = captureFn(item, { stateDirectory, allowedRepositories });
      if (res.created) created += 1;
      else reused += 1;
      results.push({ ok: true, created: res.created, id: res.candidate.id, quarantined: res.candidate.quarantined });
    } catch (err) {
      failed += 1;
      results.push({ ok: false, error: err instanceof Error ? err.message : String(err), issue: item?.issue || null, comment: item?.comment || null });
    }
  }
  return {
    bounded: true,
    max_items: maxItems,
    processed: items.length,
    created,
    reused,
    failed,
    canonical_memory_mutated: false,
    results,
  };
}

module.exports = {
  isProtectedBranch,
  isConstitutionalTarget,
  verifyHandbackSource,
  promoteMemoryCandidate,
  rejectMemoryCandidate,
  loadApprovedRepositoryMemory,
  backfillSelectedIssues,
  proposedMemoryBootstrapContract,
};

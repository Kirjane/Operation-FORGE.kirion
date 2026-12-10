'use strict';

// Governed Institutional Memory Lifecycle (V2 Trust & Persistence Model):
// - FEI-NX-01: Asymmetric Ed25519 AuthorityIssuer + Independent Reviewer verification (public keys only)
// - FEI-NX-02: Mandatory public-key verification of complete index membership, append-only lineage & certificates
// - FEI-NX-04: Single atomic Git tree + commit + `git update-ref --stdin` CAS boundary + authorized recovery
// - FEI-NX-05: Platform-accurate path & (st_dev, st_ino) custody verification; canonical reads directly from Git objects

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { canonicalJson, sha256 } = require('./io');
const { scanThreats, detectSecrets, detectInvisibleUnicode } = require('./threat-scanner');
const {
  assertNoSymlinkPath,
  pathsEqualPlatform,
  statPathCustody,
} = require('./memory-authority');

const GENESIS_LINEAGE_SHA256 = '0'.repeat(64);
const ZERO_OID = '0'.repeat(40);
const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA_PATTERN = /^[a-f0-9]{40}$/;
const SUBJECT_PATTERN = /^[a-z0-9][a-z0-9._:/-]{1,127}$/;
const CANONICAL_TARGET_SUBDIRS = new Set(['memory', 'memory/institutional']);
const CANONICAL_RECORD_PATH_RE = /^memory\/(?:institutional\/)?records\/mem-[a-f0-9]{16}\.json$/;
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

function normalizedLfHash(rawText) {
  return sha256(String(rawText).replace(/\r\n/g, '\n'));
}

function computeLineageHead(prevLineageHead, recordId, recordSha256) {
  return sha256(canonicalJson({
    prev_lineage_head_sha256: prevLineageHead,
    record_id: recordId,
    record_sha256: recordSha256,
  }));
}

function computeCanonicalRecordId({ repository, subjectKey, source, candidateSha, records }) {
  return `mem-${sha256(canonicalJson({
    repository: repository.toLowerCase(),
    subject_key: subjectKey,
    source,
    candidate_sha: candidateSha,
    records,
  })).slice(0, 16)}`;
}

function computeCanonicalRecordBodySha256(recordBody) {
  return sha256(canonicalJson({
    id: recordBody.id,
    repository: recordBody.repository,
    subject_key: recordBody.subject_key,
    candidate_sha: recordBody.candidate_sha,
    candidate_payload_sha256: recordBody.candidate_payload_sha256,
    supersedes_id: recordBody.supersedes_id,
    supersedes_record_sha256: recordBody.supersedes_record_sha256,
    prev_lineage_head_sha256: recordBody.prev_lineage_head_sha256,
    records: recordBody.records,
  }));
}

function assertCanonicalTargetSubdir(targetSubdir) {
  if (typeof targetSubdir !== 'string') throw new Error('CANONICAL_DESTINATION_INVALID');
  const norm = targetSubdir.replace(/\\/g, '/').replace(/\/+$/, '');
  if (isConstitutionalTarget(norm)) throw new Error('CONSTITUTIONAL_MUTATION_DENIED');
  if (!CANONICAL_TARGET_SUBDIRS.has(norm)) {
    throw new Error(`CANONICAL_DESTINATION_INVALID: ${targetSubdir}`);
  }
  return norm;
}

function gitExec(cwd, args, { input = null, extraEnv = {} } = {}) {
  const cleanEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!k.toUpperCase().startsWith('GIT_')) cleanEnv[k] = v;
  }
  const env = {
    ...cleanEnv,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null',
    GIT_TERMINAL_PROMPT: '0',
    GIT_NO_REPLACE_OBJECTS: '1',
    GIT_AUTHOR_NAME: 'Forge Governed Executor',
    GIT_AUTHOR_EMAIL: 'forge-executor@local.invalid',
    GIT_COMMITTER_NAME: 'Forge Governed Executor',
    GIT_COMMITTER_EMAIL: 'forge-executor@local.invalid',
    ...extraEnv,
  };
  const res = spawnSync('git', ['--no-replace-objects', ...args], {
    cwd,
    env,
    input: input !== null ? input : undefined,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  return {
    ok: res.status === 0 && !res.error,
    status: res.status,
    stdout: (res.stdout || '').trim(),
    rawStdout: res.stdout || '',
    stderr: (res.stderr || '').trim(),
  };
}

function assertBoundWorktree(repoRoot, { repository, authorityVerifier }) {
  if (!authorityVerifier || typeof authorityVerifier.resolveBoundWorktree !== 'function') {
    throw new Error('TRUST_BUNDLE_UNAVAILABLE');
  }
  if (typeof repoRoot !== 'string' || !repoRoot.trim()) throw new Error('REPO_ROOT_REQUIRED');
  const requestedReal = assertNoSymlinkPath(repoRoot);
  const topRes = gitExec(requestedReal, ['rev-parse', '--show-toplevel']);
  if (!topRes.ok) throw new Error('TARGET_NOT_A_GIT_REPOSITORY');
  const gitTop = assertNoSymlinkPath(topRes.stdout);

  // Platform-accurate equality + (st_dev, st_ino) custody verification (FEI-NX-05)
  const bound = authorityVerifier.resolveBoundWorktree(repository);
  if (!pathsEqualPlatform(bound.repo_root, gitTop)) {
    throw new Error(`REPO_WORKTREE_BINDING_MISMATCH: repository=${bound.repository} bound=${bound.repo_root} requested=${gitTop}`);
  }
  const liveCustody = statPathCustody(gitTop);
  if (liveCustody.dev !== bound.custody.dev || liveCustody.ino !== bound.custody.ino) {
    throw new Error('REPO_CUSTODY_IDENTITY_CHANGED');
  }
  const gitDirRes = gitExec(gitTop, ['rev-parse', '--absolute-git-dir']);
  if (!gitDirRes.ok) throw new Error('GIT_DIR_UNRESOLVED');
  const gitDir = assertNoSymlinkPath(gitDirRes.stdout);
  return { gitTop, gitDir, bound };
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === 'EPERM';
  }
}

function acquireGitDirPromotionLock(gitDir) {
  const lockPath = path.join(gitDir, 'forge-memory-promote.lock');
  let fd;
  try {
    fd = fs.openSync(lockPath, 'wx', 0o600);
  } catch (err) {
    if (err.code === 'EEXIST') {
      throw new Error('PROMOTION_LOCK_CONTENTION: active or abandoned promotion lock present');
    }
    throw err;
  }
  fs.writeSync(fd, JSON.stringify({ pid: process.pid, acquired_at: new Date().toISOString() }) + '\n');
  fs.closeSync(fd);
  return {
    lockPath,
    release() {
      try { fs.unlinkSync(lockPath); } catch {}
    },
  };
}

function readCommittedGitFile(gitTop, commitSha, posixPath) {
  const res = gitExec(gitTop, ['cat-file', '-p', `${commitSha}:${posixPath}`]);
  if (!res.ok) return null;
  return res.rawStdout;
}

function listCommittedRecordFiles(gitTop, commitSha, normSubdir) {
  const res = gitExec(gitTop, ['ls-tree', '-r', '--name-only', commitSha, '--', `${normSubdir}/records`]);
  if (!res.ok || !res.stdout) return [];
  return res.stdout.split(/\r?\n/).map(s => s.trim()).filter(Boolean).sort();
}

function hasCommittedDirectory(gitTop, commitSha, normSubdir) {
  const res = gitExec(gitTop, ['ls-tree', '-d', '--name-only', commitSha, '--', normSubdir]);
  return res.ok && res.stdout.trim() === normSubdir;
}

// FEI-NX-02: Mandatory public-key verification of the COMPLETE canonical memory index,
// record membership, append-only lineage chain, and Ed25519 Issuer+Reviewer+Attester certificates.
// Reads strictly from immutable Git objects (`commitSha:memory/...`) so working-tree tampering
// or symlink swaps can NEVER poison canonical reads!
function loadApprovedRepositoryMemory(repoRoot, {
  repository,
  authorityVerifier,
  commitRef = 'HEAD',
  includeSuperseded = false,
  targetSubdir = 'memory',
}) {
  if (!authorityVerifier || typeof authorityVerifier.verifyCanonicalRecordCertificate !== 'function') {
    throw new Error('TRUST_BUNDLE_UNAVAILABLE: canonical memory verification requires public trust bundle');
  }
  const normSubdir = assertCanonicalTargetSubdir(targetSubdir);
  const repo = String(repository || '').toLowerCase();
  if (!REPO_PATTERN.test(repo)) throw new Error('INVALID_REPOSITORY');

  const { gitTop, bound } = assertBoundWorktree(repoRoot, { repository: repo, authorityVerifier });
  const headRes = gitExec(gitTop, ['rev-parse', '--verify', `${commitRef}^{commit}`]);
  if (!headRes.ok || !SHA_PATTERN.test(headRes.stdout)) {
    throw new Error(`GIT_COMMIT_UNRESOLVED: ${commitRef}`);
  }
  const observedCommit = headRes.stdout;

  const indexRelPath = `${normSubdir}/INDEX.json`;
  const indexRaw = readCommittedGitFile(gitTop, observedCommit, indexRelPath);
  const committedFiles = listCommittedRecordFiles(gitTop, observedCommit, normSubdir).filter(p => p.endsWith('.json'));

  if (indexRaw === null) {
    if (committedFiles.length > 0) {
      throw new Error('INDEX_MISSING_WITH_UNINDEXED_RECORDS');
    }
    return {
      status: 'EMPTY',
      repository: repo,
      observed_head: observedCommit,
      lineage_head_sha256: GENESIS_LINEAGE_SHA256,
      record_count: 0,
      total_lineage_count: 0,
      superseded_count: 0,
      stale_count: 0,
      integrity_verified: true,
      signatures_verified: true,
      trust_mode: bound.trust_mode,
      operational_authority_established: bound.operational_authority_established,
      records: [],
    };
  }

  const index = JSON.parse(indexRaw);
  if (index.schema_version !== 2 || String(index.repository || '').toLowerCase() !== repo || !Array.isArray(index.records)) {
    throw new Error('MEMORY_INDEX_SCHEMA_OR_REPO_MISMATCH');
  }

  // Complete membership check: committed files in memory/records/*.json MUST match INDEX.json 1-to-1!
  const indexedPaths = index.records.map(e => e.path).sort();
  if (indexedPaths.length !== committedFiles.length || indexedPaths.some((p, i) => p !== committedFiles[i])) {
    throw new Error('INDEX_MEMBERSHIP_OMISSION_OR_EXTRA_FILE');
  }

  // Walk unbroken append-only cryptographic lineage from GENESIS ("0"*64)
  let runningLineageHead = GENESIS_LINEAGE_SHA256;
  const verifiedById = new Map();
  const supersededByMap = new Map();
  const orderedVerified = [];

  for (let i = 0; i < index.records.length; i++) {
    const entry = index.records[i];
    if (typeof entry.path !== 'string' || !CANONICAL_RECORD_PATH_RE.test(entry.path)) {
      throw new Error(`CANONICAL_INDEX_PATH_INVALID: ${entry.path}`);
    }
    if (entry.seq !== i + 1) {
      throw new Error(`INDEX_LINEAGE_SEQUENCE_GAP: expected=${i + 1} got=${entry.seq}`);
    }
    const raw = readCommittedGitFile(gitTop, observedCommit, entry.path);
    if (raw === null) {
      throw new Error(`MEMORY_RECORD_MISSING_IN_COMMIT: ${entry.path}`);
    }
    const actualSha = normalizedLfHash(raw);
    if (actualSha !== entry.sha256) {
      throw new Error(`MEMORY_RECORD_TAMPERED: ${entry.path}`);
    }
    const parsed = JSON.parse(raw);
    if (parsed.schema_version !== 2 || parsed.id !== entry.id) {
      throw new Error(`MEMORY_RECORD_ID_OR_SCHEMA_MISMATCH: ${entry.path}`);
    }
    if (String(parsed.repository || '').toLowerCase() !== repo) {
      throw new Error(`CROSS_REPO_MEMORY_LEAK: ${entry.path}`);
    }
    if (parsed.prev_lineage_head_sha256 !== runningLineageHead || entry.prev_lineage_head_sha256 !== runningLineageHead) {
      throw new Error(`INDEX_LINEAGE_GAP_OR_OMISSION_DETECTED: at ${entry.id}`);
    }

    // Verify historical record & supersession hash BEFORE accepting supersession!
    if (parsed.supersedes_id !== null) {
      const prior = verifiedById.get(parsed.supersedes_id);
      if (!prior) {
        throw new Error(`SUPERSESSION_TARGET_MISSING_IN_PRIOR_LINEAGE: ${parsed.supersedes_id}`);
      }
      if (parsed.supersedes_record_sha256 !== prior.record_sha256) {
        throw new Error(`SUPERSESSION_LINEAGE_TAMPERED: hash mismatch for ${parsed.supersedes_id}`);
      }
      if (supersededByMap.has(parsed.supersedes_id)) {
        throw new Error(`DOUBLE_SUPERSESSION_CONFLICT: ${parsed.supersedes_id}`);
      }
      supersededByMap.set(parsed.supersedes_id, parsed.id);
    }

    // Mandatory Ed25519 public-key verification of AuthorityIssuer + Reviewer + Attester signatures!
    const certInfo = authorityVerifier.verifyCanonicalRecordCertificate(parsed);

    const nextLineageHead = computeLineageHead(runningLineageHead, parsed.id, actualSha);
    if (entry.lineage_head_sha256 !== nextLineageHead) {
      throw new Error(`INDEX_LINEAGE_HEAD_TAMPERED: at ${entry.id}`);
    }
    runningLineageHead = nextLineageHead;

    const wrapped = {
      ...parsed,
      record_sha256: actualSha,
      lineage_head_sha256: nextLineageHead,
      verified_certificate: certInfo,
      _canonical_provenance: 'VERIFIED_GIT_MEMORY',
    };
    verifiedById.set(parsed.id, wrapped);
    orderedVerified.push(wrapped);
  }

  if (index.lineage_head_sha256 !== runningLineageHead) {
    throw new Error('INDEX_FINAL_LINEAGE_HEAD_MISMATCH');
  }

  // Derive ACTIVE / SUPERSEDED status purely from the verified append-only lineage
  const activeOrAll = [];
  let supersededCount = 0;
  let staleCount = 0;
  for (const rec of orderedVerified) {
    const supBy = supersededByMap.get(rec.id) || null;
    const derivedStatus = supBy ? 'SUPERSEDED' : 'ACTIVE';
    if (derivedStatus === 'SUPERSEDED') {
      supersededCount += 1;
      if (!includeSuperseded) continue;
    }
    const isStale = rec.candidate_sha !== observedCommit;
    if (isStale) staleCount += 1;
    activeOrAll.push({
      ...rec,
      status: derivedStatus,
      superseded_by: supBy,
      reconciliation: {
        observed_head: observedCommit,
        stale_relative_to_head: isStale,
        git_outranks_memory: true,
      },
    });
  }

  return {
    status: 'VERIFIED',
    repository: repo,
    observed_head: observedCommit,
    lineage_head_sha256: runningLineageHead,
    record_count: activeOrAll.length,
    total_lineage_count: orderedVerified.length,
    superseded_count: supersededCount,
    stale_count: staleCount,
    integrity_verified: true,
    signatures_verified: true,
    trust_mode: bound.trust_mode,
    operational_authority_established: bound.operational_authority_established,
    records: activeOrAll,
  };
}

function proposedMemoryBootstrapContract(repository) {
  return {
    status: 'MEMORY_ROOT_UNINITIALIZED',
    auto_created: false,
    repository,
    required_authority: 'MAINTAINER_OR_TECHNICAL_AUTHORITY',
    proposed_files: ['memory/README.md', 'memory/INDEX.json', 'memory/records/'],
    message: 'Target repository has no committed memory/ directory; explicit initialization authorization is required before canonical promotion.',
  };
}

// FEI-NX-04: Single Governed Git Tree + Atomic `update-ref --stdin` CAS Promotion
function promoteMemoryCandidate(candidate, options) {
  const {
    repoRoot,
    allowedRepositories,
    expectedBaseSha,
    grantEnvelope,
    attestationEnvelope,
    authorityVerifier,
    targetSubdir = 'memory',
  } = options || {};

  if (!authorityVerifier || typeof authorityVerifier.verifySignedGrant !== 'function') {
    throw new Error('TRUST_BUNDLE_UNAVAILABLE');
  }
  if (!candidate || typeof candidate !== 'object' || !candidate.id || !candidate.source) {
    throw new Error('INVALID_CANDIDATE');
  }
  const normSubdir = assertCanonicalTargetSubdir(targetSubdir);
  const repo = String(candidate.source.repository || '').toLowerCase();
  if (!REPO_PATTERN.test(repo)) throw new Error('INVALID_REPOSITORY');
  if (Array.isArray(allowedRepositories) && !allowedRepositories.some(r => String(r).toLowerCase() === repo)) {
    throw new Error('REPOSITORY_NOT_ALLOWED');
  }

  // Recompute stored candidate payload hash
  const { payload_sha256, ...candidateBody } = candidate;
  const recomputedHash = crypto.createHash('sha256').update(JSON.stringify(candidateBody)).digest('hex');
  if (recomputedHash !== payload_sha256) {
    throw new Error('CANDIDATE_PAYLOAD_TAMPERED');
  }
  if (candidate.quarantined === true || (Array.isArray(candidate.threat_findings) && candidate.threat_findings.length > 0)) {
    throw new Error('PROMOTION_THREAT_BLOCKED');
  }
  for (const item of candidate.records || []) {
    if (detectInvisibleUnicode(item.text).length > 0) throw new Error('PROMOTION_THREAT_BLOCKED');
    if (scanThreats(item.text, 'strict').length > 0) throw new Error('PROMOTION_THREAT_BLOCKED');
    if (detectSecrets(item.text).length > 0) throw new Error('PROMOTION_CREDENTIAL_BLOCKED');
  }

  const { gitTop, gitDir, bound } = assertBoundWorktree(repoRoot, { repository: repo, authorityVerifier });

  // Verify branch protection, clean worktree, exact base SHA, and candidate commit presence
  const branchRes = gitExec(gitTop, ['rev-parse', '--abbrev-ref', 'HEAD']);
  if (!branchRes.ok) throw new Error('GIT_BRANCH_UNRESOLVED');
  const branch = branchRes.stdout;
  if (isProtectedBranch(branch)) {
    throw new Error(`PROTECTED_BRANCH_WRITE_DENIED: ${branch}`);
  }
  const headRes = gitExec(gitTop, ['rev-parse', 'HEAD']);
  if (!headRes.ok || !SHA_PATTERN.test(headRes.stdout)) throw new Error('GIT_HEAD_UNRESOLVED');
  const observedHead = headRes.stdout;
  if (expectedBaseSha !== observedHead) {
    throw new Error(`STALE_BASE_SHA: expected=${expectedBaseSha} observed=${observedHead}`);
  }
  const dirtyRes = gitExec(gitTop, ['status', '--porcelain']);
  if (!dirtyRes.ok || dirtyRes.stdout !== '') {
    throw new Error('DIRTY_WORKTREE_PROMOTION_DENIED');
  }
  const candObjRes = gitExec(gitTop, ['cat-file', '-t', candidate.candidate_sha]);
  if (!candObjRes.ok || candObjRes.stdout !== 'commit') {
    throw new Error(`SOURCE_SHA_NOT_FOUND_IN_REPO: ${candidate.candidate_sha}`);
  }

  // Require committed memory/ directory (never silently invent parallel policy)
  if (!hasCommittedDirectory(gitTop, observedHead, normSubdir)) {
    return {
      promoted: false,
      canonical_memory_mutated: false,
      ...proposedMemoryBootstrapContract(repo),
    };
  }

  const lock = acquireGitDirPromotionLock(gitDir);
  const tmpIndexFile = path.join(gitDir, `forge-memory-tmp-index-${process.pid}-${crypto.randomUUID().slice(0, 8)}`);
  try {
    // Verify entire existing canonical memory lineage BEFORE promotion or supersession!
    const preState = loadApprovedRepositoryMemory(gitTop, {
      repository: repo,
      authorityVerifier,
      commitRef: observedHead,
      includeSuperseded: true,
      targetSubdir: normSubdir,
    });
    const prevLineageHead = preState.lineage_head_sha256;

    // Verify Ed25519 Source Attestation & Ed25519 Issuer+Reviewer Grant
    const verifiedAtt = authorityVerifier.verifySignedSourceAttestation(attestationEnvelope, candidate);
    const verifiedGrant = authorityVerifier.verifySignedGrant(grantEnvelope, {
      effect: 'PROMOTE_MEMORY',
      repository: repo,
      candidate,
      expectedBaseSha: observedHead,
      targetSubdir: normSubdir,
      prevLineageHeadSha256: prevLineageHead,
    });
    const g = verifiedGrant.payload;

    // Git-level replay guard check BEFORE building tree
    const receiptRef = `refs/forge/memory-receipts/${g.nonce}`;
    const existingReceipt = gitExec(gitTop, ['show-ref', '--verify', '--quiet', receiptRef]);
    if (existingReceipt.ok) {
      throw new Error(`GRANT_REPLAY_DETECTED: git receipt ref already exists for nonce ${g.nonce}`);
    }

    const subjectKey = candidate.subject_key || `${repo.split('/')[1]}:${candidate.source.issue}`;
    if (!SUBJECT_PATTERN.test(subjectKey)) throw new Error('INVALID_SUBJECT_KEY');
    const promotedRecords = (candidate.records || []).map(r => ({
      kind: r.kind,
      text: r.text,
      certainty: 'APPROVED_CANONICAL',
    }));
    const recordId = computeCanonicalRecordId({
      repository: repo,
      subjectKey,
      source: candidate.source,
      candidateSha: candidate.candidate_sha,
      records: promotedRecords,
    });
    const relPath = path.posix.join(normSubdir, 'records', `${recordId}.json`);
    if (!CANONICAL_RECORD_PATH_RE.test(relPath)) throw new Error('CANONICAL_RECORD_PATH_INVALID');

    // Check active records on same subject (contradiction & append-only supersession!)
    const activeSameSubject = preState.records.filter(r => r.status === 'ACTIVE' && r.subject_key === subjectKey);
    let supersedesId = null;
    let supersedesRecordSha256 = null;
    if (activeSameSubject.length > 0) {
      if (!candidate.supersedes_id) {
        throw new Error(`CONTRADICTORY_ACTIVE_RECORD: active record ${activeSameSubject[0].id} exists for ${subjectKey}`);
      }
      const prior = activeSameSubject.find(r => r.id === candidate.supersedes_id);
      if (!prior) {
        throw new Error(`SUPERSESSION_TARGET_NOT_ACTIVE: ${candidate.supersedes_id}`);
      }
      supersedesId = prior.id;
      supersedesRecordSha256 = prior.record_sha256;
    }

    const recordBody = {
      id: recordId,
      repository: repo,
      subject_key: subjectKey,
      candidate_sha: candidate.candidate_sha,
      candidate_payload_sha256: payload_sha256,
      supersedes_id: supersedesId,
      supersedes_record_sha256: supersedesRecordSha256,
      prev_lineage_head_sha256: prevLineageHead,
      records: promotedRecords,
    };
    const recordBodySha256 = computeCanonicalRecordBodySha256(recordBody);

    // Ensure the AuthorityIssuer-signed grant commits to this EXACT record_id and record_body_sha256!
    if (g.record_id !== recordId || g.record_body_sha256 !== recordBodySha256) {
      throw new Error('GRANT_RECORD_BINDING_MISMATCH');
    }

    const promotedAt = g.approved_at || new Date(g.issued_at).toISOString();
    const canonicalRecord = {
      schema_version: 2,
      ...recordBody,
      trust_tier: 'APPROVED_CANONICAL',
      base_sha_at_promotion: observedHead,
      branch_at_promotion: branch,
      source: candidate.source,
      source_attestation: {
        payload: verifiedAtt.payload,
        attester_signature: verifiedAtt.attester_signature,
      },
      authority_certificate: {
        grant_payload: g,
        issuer_signature: verifiedGrant.issuer_signature,
        reviewer_signature: verifiedGrant.reviewer_signature,
      },
      promoted_at: promotedAt,
    };
    // Self-verify canonical record using public keys BEFORE committing!
    authorityVerifier.verifyCanonicalRecordCertificate(canonicalRecord);

    const newRecordRaw = JSON.stringify(canonicalRecord, null, 2) + '\n';
    const newRecordSha = normalizedLfHash(newRecordRaw);
    const newRecordBytes = Buffer.byteLength(newRecordRaw, 'utf8');
    const newLineageHead = computeLineageHead(prevLineageHead, recordId, newRecordSha);

    const priorIndexRaw = readCommittedGitFile(gitTop, observedHead, `${normSubdir}/INDEX.json`);
    const priorEntries = priorIndexRaw ? JSON.parse(priorIndexRaw).records : [];
    const nextIndex = {
      schema_version: 2,
      repository: repo,
      lineage_head_sha256: newLineageHead,
      updated_at: promotedAt,
      records: [
        ...priorEntries,
        {
          seq: priorEntries.length + 1,
          id: recordId,
          subject_key: subjectKey,
          path: relPath,
          sha256: newRecordSha,
          bytes: newRecordBytes,
          supersedes_id: supersedesId,
          supersedes_record_sha256: supersedesRecordSha256,
          prev_lineage_head_sha256: prevLineageHead,
          lineage_head_sha256: newLineageHead,
          candidate_sha: candidate.candidate_sha,
          promoted_at: promotedAt,
        },
      ],
    };
    const nextIndexRaw = JSON.stringify(nextIndex, null, 2) + '\n';
    const nextIndexSha = normalizedLfHash(nextIndexRaw);

    // Build immutable Git blobs, tree, and commit in private temp index (ZERO working-tree mutation!)
    const hashRec = gitExec(gitTop, ['-c', 'core.fsync=all', 'hash-object', '-w', '--stdin'], { input: newRecordRaw });
    if (!hashRec.ok || !SHA_PATTERN.test(hashRec.stdout)) throw new Error('GIT_HASH_OBJECT_RECORD_FAILED');
    const hashIdx = gitExec(gitTop, ['-c', 'core.fsync=all', 'hash-object', '-w', '--stdin'], { input: nextIndexRaw });
    if (!hashIdx.ok || !SHA_PATTERN.test(hashIdx.stdout)) throw new Error('GIT_HASH_OBJECT_INDEX_FAILED');

    const idxEnv = { GIT_INDEX_FILE: tmpIndexFile };
    if (!gitExec(gitTop, ['read-tree', observedHead], { extraEnv: idxEnv }).ok) {
      throw new Error('GIT_READ_TREE_FAILED');
    }
    if (!gitExec(gitTop, ['update-index', '--add', '--cacheinfo', `100644,${hashRec.stdout},${relPath}`], { extraEnv: idxEnv }).ok) {
      throw new Error('GIT_UPDATE_INDEX_RECORD_FAILED');
    }
    if (!gitExec(gitTop, ['update-index', '--add', '--cacheinfo', `100644,${hashIdx.stdout},${normSubdir}/INDEX.json`], { extraEnv: idxEnv }).ok) {
      throw new Error('GIT_UPDATE_INDEX_MANIFEST_FAILED');
    }
    const writeTreeRes = gitExec(gitTop, ['write-tree'], { extraEnv: idxEnv });
    if (!writeTreeRes.ok || !SHA_PATTERN.test(writeTreeRes.stdout)) throw new Error('GIT_WRITE_TREE_FAILED');
    const newTreeSha = writeTreeRes.stdout;

    const commitRes = gitExec(gitTop, [
      '-c', 'core.fsync=all',
      'commit-tree', newTreeSha, '-p', observedHead,
      '-m', `memory: promote ${recordId} (grant ${g.grant_ref}, nonce ${g.nonce})`,
    ], {
      extraEnv: {
        GIT_AUTHOR_NAME: g.reviewer_id,
        GIT_AUTHOR_EMAIL: `${g.reviewer_id.replace(/[^a-zA-Z0-9._-]/g, '_')}@forge.local`,
        GIT_COMMITTER_NAME: g.issuer_id,
        GIT_COMMITTER_EMAIL: `${g.issuer_id.replace(/[^a-zA-Z0-9._-]/g, '_')}@forge.local`,
      },
    });
    if (!commitRes.ok || !SHA_PATTERN.test(commitRes.stdout)) throw new Error('GIT_COMMIT_TREE_FAILED');
    const newCommitSha = commitRes.stdout;

    // External SIGKILL test readiness signal (only active if test harness explicitly sets PSB_SIGKILL_TEST_MARKER_FILE)
    if (process.env.PSB_SIGKILL_TEST_STAGE === 'BEFORE_REF_CAS' && process.env.PSB_SIGKILL_TEST_MARKER_FILE) {
      fs.writeFileSync(process.env.PSB_SIGKILL_TEST_MARKER_FILE, JSON.stringify({ pid: process.pid, stage: 'BEFORE_REF_CAS', new_commit: newCommitSha }) + '\n');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30000);
    }

    // SINGLE ATOMIC COMMIT LINEARIZATION POINT: Git `update-ref --stdin` CAS transaction!
    const refTxScript = [
      'start',
      `update refs/heads/${branch} ${newCommitSha} ${observedHead}`,
      `update ${receiptRef} ${newCommitSha} ${ZERO_OID}`,
      'prepare',
      'commit',
      '',
    ].join('\n');
    const casRes = gitExec(gitTop, ['-c', 'core.fsync=all', 'update-ref', '--stdin'], { input: refTxScript });
    if (!casRes.ok) {
      throw new Error(`CONCURRENT_REF_CAS_CONFLICT: ${casRes.stderr || 'atomic ref update rejected'}`);
    }

    // Record consumed nonce in local replay ledger as defense-in-depth alongside Git receipt ref
    authorityVerifier.consumeGrantNonce(g.nonce, g.grant_ref);

    if (process.env.PSB_SIGKILL_TEST_STAGE === 'AFTER_REF_CAS_BEFORE_SYNC' && process.env.PSB_SIGKILL_TEST_MARKER_FILE) {
      fs.writeFileSync(process.env.PSB_SIGKILL_TEST_MARKER_FILE, JSON.stringify({ pid: process.pid, stage: 'AFTER_REF_CAS_BEFORE_SYNC', new_commit: newCommitSha }) + '\n');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30000);
    }

    // Re-verify custody and synchronize clean working tree to exact committed HEAD
    assertBoundWorktree(gitTop, { repository: repo, authorityVerifier });
    const syncRes = gitExec(gitTop, ['read-tree', '-u', '--reset', newCommitSha]);
    if (!syncRes.ok) {
      throw new Error(`WORKTREE_SYNC_FAILED_AFTER_COMMIT: ${newCommitSha}`);
    }

    return {
      promoted: true,
      created: true,
      canonical_memory_mutated: true,
      commit_sha: newCommitSha,
      tree_sha: newTreeSha,
      branch,
      base_sha: observedHead,
      superseded_record_id: supersedesId,
      lineage_head_sha256: newLineageHead,
      record: canonicalRecord,
      path: relPath,
      record_sha256: newRecordSha,
      index_sha256: nextIndexSha,
      trust_mode: bound.trust_mode,
      operational_authority_established: bound.operational_authority_established,
      durability_boundary: 'PROCESS_CRASH_ATOMIC_NOT_POWER_LOSS_GUARANTEED',
    };
  } finally {
    try { fs.unlinkSync(tmpIndexFile); } catch {}
    lock.release();
  }
}

// FEI-NX-04: Authorized Recovery (NEVER broader than promotion; NEVER unauthorized rollback!)
function recoverMemoryPromotion(repoRoot, {
  repository,
  authorityVerifier,
  recoveryGrantEnvelope,
  expectedPreSha,
  expectedPostSha,
  targetSubdir = 'memory',
}) {
  if (!authorityVerifier || typeof authorityVerifier.verifySignedGrant !== 'function') {
    throw new Error('TRUST_BUNDLE_UNAVAILABLE');
  }
  const normSubdir = assertCanonicalTargetSubdir(targetSubdir);
  const repo = String(repository || '').toLowerCase();
  const { gitTop, gitDir, bound } = assertBoundWorktree(repoRoot, { repository: repo, authorityVerifier });

  // Independently verify Ed25519-signed recovery grant bound to exact pre/post SHAs & scope!
  const verifiedGrant = authorityVerifier.verifySignedGrant(recoveryGrantEnvelope, {
    effect: 'RECOVER_PROMOTION',
    repository: repo,
    expectedPreSha,
    expectedPostSha,
    targetSubdir: normSubdir,
  });
  const g = verifiedGrant.payload;

  const headRes = gitExec(gitTop, ['rev-parse', 'HEAD']);
  if (!headRes.ok || !SHA_PATTERN.test(headRes.stdout)) throw new Error('GIT_HEAD_UNRESOLVED');
  const observedHead = headRes.stdout;
  if (observedHead !== expectedPreSha && observedHead !== expectedPostSha) {
    throw new Error(`RECOVERY_UNEXPECTED_HEAD: observed=${observedHead}`);
  }

  // Handle abandoned lock safely: refuse to steal a lock held by a live process!
  const lockPath = path.join(gitDir, 'forge-memory-promote.lock');
  let abandonedLockCleared = false;
  if (fs.existsSync(lockPath)) {
    const info = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    if (isPidAlive(info.pid) && info.pid !== process.pid) {
      throw new Error(`ACTIVE_PROMOTION_LOCK_LIVE_PID: ${info.pid}`);
    }
    fs.unlinkSync(lockPath);
    abandonedLockCleared = true;
  }

  // Clean orphaned temp index files inside .git/
  let orphanedTempIndexesCleared = 0;
  for (const name of fs.readdirSync(gitDir)) {
    if (name.startsWith('forge-memory-tmp-index-')) {
      try {
        fs.unlinkSync(path.join(gitDir, name));
        orphanedTempIndexesCleared += 1;
      } catch {}
    }
  }

  // Verify committed canonical memory at observed HEAD (never mutating/rolling back an authorized commit!)
  const verifiedState = loadApprovedRepositoryMemory(gitTop, {
    repository: repo,
    authorityVerifier,
    commitRef: observedHead,
    includeSuperseded: true,
    targetSubdir: normSubdir,
  });

  let worktreeSynced = false;
  if (g.allowed_action === 'CLEANUP_LOCK_AND_SYNC_HEAD') {
    const syncRes = gitExec(gitTop, ['read-tree', '-u', '--reset', observedHead]);
    if (!syncRes.ok) throw new Error('RECOVERY_WORKTREE_SYNC_FAILED');
    worktreeSynced = true;
  }

  authorityVerifier.consumeGrantNonce(g.nonce, g.grant_ref);

  return {
    recovered: true,
    resolution: observedHead === expectedPostSha ? 'COMMITTED_HEAD_SYNCED' : 'UNCOMMITTED_PRE_STATE_PRESERVED',
    observed_head: observedHead,
    abandoned_lock_cleared: abandonedLockCleared,
    orphaned_temp_indexes_cleared: orphanedTempIndexesCleared,
    worktree_synced: worktreeSynced,
    lineage_head_sha256: verifiedState.lineage_head_sha256,
    trust_mode: bound.trust_mode,
    operational_authority_established: bound.operational_authority_established,
    durability_boundary: 'PROCESS_CRASH_ATOMIC_NOT_POWER_LOSS_GUARANTEED',
  };
}

function rejectMemoryCandidate(candidate, { stateDirectory, reviewerId, rationale }) {
  if (!candidate || !candidate.id) throw new Error('INVALID_CANDIDATE');
  if (typeof reviewerId !== 'string' || !reviewerId.trim()) throw new Error('REVIEWER_ID_REQUIRED');
  if (typeof rationale !== 'string' || !rationale.trim() || rationale.length > 2000) throw new Error('REJECTION_RATIONALE_REQUIRED');
  const dir = path.resolve(stateDirectory, 'rejected-candidates');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const record = {
    version: 2,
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
  const tmp = `${filePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(record, null, 2) + '\n', { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  fs.renameSync(tmp, filePath);
  return { rejected: true, path: filePath, record };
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
  GENESIS_LINEAGE_SHA256,
  isProtectedBranch,
  isConstitutionalTarget,
  assertCanonicalTargetSubdir,
  assertBoundWorktree,
  computeLineageHead,
  computeCanonicalRecordId,
  computeCanonicalRecordBodySha256,
  gitExec,
  promoteMemoryCandidate,
  recoverMemoryPromotion,
  rejectMemoryCandidate,
  loadApprovedRepositoryMemory,
  backfillSelectedIssues,
  proposedMemoryBootstrapContract,
};

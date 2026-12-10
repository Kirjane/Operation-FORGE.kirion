'use strict';

// Governed Institutional Memory Lifecycle (V3 — CR-05, CR-06, CR-07):
// - CR-05: Terminal lineage checkpoint enforcement, complete certificate semantics, explicit historical revocations
// - CR-06: Transaction-scoped recovery & path-scoped canonical sync (ZERO whole-worktree `read-tree -u --reset`;
//          unrelated tracked, staged, and untracked engineering work is NEVER touched or discarded),
//          exclusive promotion/recovery serialization, tx_id-scoped temp cleanup
// - CR-07: Complete Git metadata custody & hardened git invocation (-c core.hooksPath=/dev/null -c core.fsmonitor=false)

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { sha256 } = require('./io');
const { canonicalSerialize, parseStrictJson } = require('./canonical-json');
const { scanThreats, detectSecrets, detectInvisibleUnicode } = require('./threat-scanner');
const {
  assertNoSymlinkPath,
  pathsEqualPlatform,
  isPidAlive,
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
  return sha256(canonicalSerialize({
    prev_lineage_head_sha256: prevLineageHead,
    record_id: recordId,
    record_sha256: recordSha256,
  }));
}

function computeCanonicalRecordId({ repository, subjectKey, source, candidateSha, records }) {
  return `mem-${sha256(canonicalSerialize({
    repository: repository.toLowerCase(),
    subject_key: subjectKey,
    source,
    candidate_sha: candidateSha,
    records,
  })).slice(0, 16)}`;
}

function computeCanonicalRecordBodySha256(recordBody) {
  return sha256(canonicalSerialize({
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

// CR-07: Hardened git execution neutralizing repo hooks, fsmonitor, replace objects, and ext protocol
function gitExec(cwd, args, { input = null, extraEnv = {} } = {}) {
  const cleanEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!k.toUpperCase().startsWith('GIT_')) cleanEnv[k] = v;
  }
  const nullDev = process.platform === 'win32' ? 'NUL' : '/dev/null';
  const env = {
    ...cleanEnv,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: nullDev,
    GIT_TERMINAL_PROMPT: '0',
    GIT_NO_REPLACE_OBJECTS: '1',
    GIT_AUTHOR_NAME: 'Forge Governed Executor',
    GIT_AUTHOR_EMAIL: 'forge-executor@local.invalid',
    GIT_COMMITTER_NAME: 'Forge Governed Executor',
    GIT_COMMITTER_EMAIL: 'forge-executor@local.invalid',
    ...extraEnv,
  };
  const hardenedArgs = [
    '--no-replace-objects',
    '-c', `core.hooksPath=${nullDev}`,
    '-c', 'core.fsmonitor=false',
    '-c', 'protocol.ext.allow=never',
    ...args,
  ];
  const res = spawnSync('git', hardenedArgs, {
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
    throw new Error('TRUST_BUNDLE_UNAVAILABLE: repository worktree custody requires verified trust bundle');
  }
  const requested = assertNoSymlinkPath(repoRoot);
  const bound = authorityVerifier.resolveBoundWorktree(repository);
  if (!pathsEqualPlatform(requested, bound.repo_root)) {
    throw new Error(`REPO_WORKTREE_BINDING_MISMATCH: repository=${bound.repository} bound=${bound.repo_root} requested=${requested}`);
  }
  const topRes = gitExec(requested, ['rev-parse', '--show-toplevel']);
  if (!topRes.ok) throw new Error('GIT_TOPLEVEL_UNRESOLVED');
  const gitTop = assertNoSymlinkPath(topRes.stdout);
  if (!pathsEqualPlatform(gitTop, bound.repo_root)) {
    throw new Error('GIT_TOPLEVEL_CUSTODY_MISMATCH');
  }
  return { gitTop, gitDir: bound.git_dir, bound };
}

// CR-06: Shared exclusive operation lock serializing BOTH promotions AND recovery!
function acquireMemoryOpLock(gitDir, { op, txId, reclaimDeadPid = false }) {
  const lockPath = path.join(gitDir, 'forge-memory-op.lock');
  const myToken = crypto.randomUUID();
  let abandonedLockCleared = false;

  const tryCreate = () => {
    const fd = fs.openSync(lockPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    try {
      const payload = JSON.stringify({
        pid: process.pid,
        op,
        tx_id: txId,
        token: myToken,
        started_at: new Date().toISOString(),
      }) + '\n';
      fs.writeSync(fd, payload);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  };

  try {
    tryCreate();
  } catch (err) {
    if (!err || err.code !== 'EEXIST') throw err;
    let info = null;
    let raw = '';
    try {
      raw = fs.readFileSync(lockPath, 'utf8');
      info = raw.trim() ? JSON.parse(raw) : null;
    } catch {
      info = null;
    }
    if (info && Number.isInteger(info.pid) && isPidAlive(info.pid) && info.pid !== process.pid) {
      throw new Error(op === 'RECOVER'
        ? `ACTIVE_PROMOTION_LOCK_LIVE_PID: pid=${info.pid} op=${info.op}`
        : `PROMOTION_LOCK_CONTENTION: active lock held by pid=${info.pid} op=${info.op}`);
    }
    if (!reclaimDeadPid) {
      throw new Error('PROMOTION_LOCK_CONTENTION: abandoned lock requires authorized recovery');
    }
    // Authorized recovery reclaims ONLY verified dead-PID abandoned lock!
    if (info && raw && fs.readFileSync(lockPath, 'utf8') === raw) {
      fs.unlinkSync(lockPath);
      abandonedLockCleared = true;
    }
    try {
      tryCreate();
    } catch (err2) {
      throw new Error(`RECOVERY_LOCK_CONTENTION: ${err2 instanceof Error ? err2.message : String(err2)}`);
    }
  }

  return {
    lockPath,
    abandonedLockCleared,
    release() {
      try {
        const cur = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
        if (cur && cur.token === myToken) fs.unlinkSync(lockPath);
      } catch {}
    },
  };
}

function listCommittedRecordFiles(gitTop, commitRef, normSubdir) {
  const dirPath = `${normSubdir}/records`;
  const res = gitExec(gitTop, ['ls-tree', '--name-only', commitRef, `${dirPath}/`]);
  if (!res.ok || !res.stdout) return [];
  return res.stdout
    .split(/\r?\n/)
    .map(x => x.trim())
    .filter(x => x && !x.endsWith('/.gitkeep'))
    .sort();
}

function readCommittedGitFile(gitTop, commitRef, relPath) {
  const res = gitExec(gitTop, ['cat-file', '-p', `${commitRef}:${relPath}`]);
  if (!res.ok) return null;
  return res.rawStdout;
}

function hasCommittedDirectory(gitTop, commitRef, normSubdir) {
  const res = gitExec(gitTop, ['ls-tree', '-d', commitRef, normSubdir]);
  return res.ok && res.stdout.trim().length > 0;
}

// CR-06: Strictly path-scoped canonical working-tree + index sync (NEVER touches unrelated work!)
function syncScopedCanonicalPaths(gitTop, commitSha, relRecordPath, normSubdir) {
  const relIndexPath = `${normSubdir}/INDEX.json`;
  const targetPaths = [relRecordPath, relIndexPath];
  for (const p of targetPaths) {
    if (p.includes('..') || p.includes('\\') || p.startsWith('/')) {
      throw new Error(`SCOPED_SYNC_PATH_INVALID: ${p}`);
    }
  }
  // Check ONLY these 2 canonical paths for conflicting local modifications!
  const scopedStatus = gitExec(gitTop, ['status', '--porcelain', '--', ...targetPaths]);
  if (!scopedStatus.ok) throw new Error('SCOPED_SYNC_STATUS_CHECK_FAILED');
  // Note: after ref CAS moves HEAD without touching index, `git status` shows the old working-tree/index
  // state relative to new HEAD — check ONLY that worktree matches index (no unstaged user edits to these 2 files).
  const diffWt = gitExec(gitTop, ['diff', '--name-only', '--', ...targetPaths]);
  if (!diffWt.ok || diffWt.stdout.trim() !== '') {
    throw new Error(`SCOPED_SYNC_UNSTAGED_CONFLICT_IN_MEMORY_PATH: ${diffWt.stdout.trim()}`);
  }

  for (const relPath of targetPaths) {
    const oidRes = gitExec(gitTop, ['rev-parse', '--verify', `${commitSha}:${relPath}`]);
    if (!oidRes.ok || !SHA_PATTERN.test(oidRes.stdout)) {
      throw new Error(`SCOPED_SYNC_BLOB_MISSING: ${relPath}`);
    }
    const blobOid = oidRes.stdout;
    const blobRes = gitExec(gitTop, ['cat-file', 'blob', blobOid]);
    if (!blobRes.ok) throw new Error(`SCOPED_SYNC_BLOB_READ_FAILED: ${relPath}`);

    // Update ONLY this exact path in the repository's default index (leaving unrelated staged files intact!)
    const idxRes = gitExec(gitTop, ['update-index', '--add', '--cacheinfo', `100644,${blobOid},${relPath}`]);
    if (!idxRes.ok) throw new Error(`SCOPED_SYNC_INDEX_UPDATE_FAILED: ${relPath}`);

    // Atomic no-symlink write ONLY to this exact canonical file in the working tree
    const fullPath = path.resolve(gitTop, relPath);
    const parentDir = path.dirname(fullPath);
    fs.mkdirSync(parentDir, { recursive: true });
    assertNoSymlinkPath(parentDir);
    if (fs.existsSync(fullPath)) {
      const st = fs.lstatSync(fullPath);
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new Error(`SCOPED_SYNC_SYMLINK_TARGET_DENIED: ${relPath}`);
      }
    }
    const tmp = path.join(parentDir, `.${path.basename(fullPath)}.${process.pid}.${crypto.randomUUID().slice(0, 8)}.tmp`);
    const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o644);
    try {
      fs.writeSync(fd, blobRes.rawStdout, 0, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.renameSync(tmp, fullPath);
    } catch (err) {
      try { fs.unlinkSync(tmp); } catch {}
      throw err;
    }
  }
  return targetPaths;
}

function proposedMemoryBootstrapContract(repository) {
  return {
    status: 'MEMORY_ROOT_UNINITIALIZED',
    repository: String(repository || '').toLowerCase(),
    requires_maintainer_authorization: true,
    proposed_bootstrap_files: [
      { path: 'memory/README.md', purpose: 'Repository memory charter and reconciliation contract' },
      { path: 'memory/INDEX.json', purpose: 'Deterministic SHA-256 lineage index (schema_version 3)' },
      { path: 'memory/records/.gitkeep', purpose: 'Append-only immutable canonical memory records directory' },
    ],
  };
}

// CR-05: Strict public-key-only canonical memory reader with terminal lineage checkpoint & revocation semantics
function loadApprovedRepositoryMemory(repoRoot, {
  repository,
  authorityVerifier,
  commitRef = null,
  includeSuperseded = false,
  includeRevoked = false,
  targetSubdir = 'memory',
} = {}) {
  if (!authorityVerifier || typeof authorityVerifier.verifyCanonicalRecordCertificate !== 'function') {
    throw new Error('TRUST_BUNDLE_UNAVAILABLE: canonical memory verification requires public trust bundle');
  }
  const normSubdir = assertCanonicalTargetSubdir(targetSubdir);
  const repo = String(repository || '').toLowerCase();
  if (!REPO_PATTERN.test(repo)) throw new Error('INVALID_REPOSITORY');

  const { gitTop, bound } = assertBoundWorktree(repoRoot, { repository: repo, authorityVerifier });
  const resolvedRefRes = gitExec(gitTop, ['rev-parse', '--verify', commitRef || 'HEAD']);
  if (!resolvedRefRes.ok || !SHA_PATTERN.test(resolvedRefRes.stdout)) {
    throw new Error('GIT_HEAD_UNRESOLVED');
  }
  const commitSha = resolvedRefRes.stdout;

  const checkpoint = typeof authorityVerifier.getLineageCheckpoint === 'function'
    ? authorityVerifier.getLineageCheckpoint(repo, normSubdir)
    : null;

  const committedFiles = listCommittedRecordFiles(gitTop, commitSha, normSubdir);
  const indexRaw = readCommittedGitFile(gitTop, commitSha, `${normSubdir}/INDEX.json`);

  if (indexRaw === null) {
    if (committedFiles.length > 0) {
      throw new Error('CANONICAL_INDEX_MISSING_WITH_RECORDS');
    }
    if (checkpoint && (checkpoint.expected_record_count > 0 || checkpoint.expected_lineage_head_sha256 !== GENESIS_LINEAGE_SHA256)) {
      throw new Error('CANONICAL_LINEAGE_OMISSION_OR_TRUNCATION: expected non-empty authenticated checkpoint');
    }
    return {
      repository: repo,
      observed_head: commitSha,
      lineage_head_sha256: GENESIS_LINEAGE_SHA256,
      index_verified: true,
      signatures_verified: true,
      checkpoint_verified: Boolean(checkpoint),
      trust_mode: bound.trust_mode,
      operational_authority_established: bound.operational_authority_established,
      revocation_verification_scope: bound.revocation_verification_scope,
      records: [],
    };
  }

  let manifest;
  try {
    manifest = parseStrictJson(indexRaw);
  } catch (err) {
    throw new Error(`MEMORY_INDEX_CORRUPT: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!manifest || manifest.schema_version !== 3 || String(manifest.repository || '').toLowerCase() !== repo || !Array.isArray(manifest.records)) {
    throw new Error('MEMORY_INDEX_REPOSITORY_OR_SCHEMA_MISMATCH');
  }

  const indexedPaths = manifest.records.map(e => e.path).sort();
  if (indexedPaths.length !== committedFiles.length || indexedPaths.some((p, i) => p !== committedFiles[i])) {
    throw new Error('INDEX_MEMBERSHIP_OMISSION_OR_EXTRA_FILE');
  }

  let runningHead = GENESIS_LINEAGE_SHA256;
  const verifiedById = new Map();
  const supersededBy = new Map();
  const orderedRecords = [];

  for (let i = 0; i < manifest.records.length; i += 1) {
    const entry = manifest.records[i];
    if (!entry || typeof entry.path !== 'string' || !CANONICAL_RECORD_PATH_RE.test(entry.path)) {
      throw new Error(`CANONICAL_INDEX_PATH_INVALID: ${entry?.path}`);
    }
    if (entry.seq !== i + 1) {
      throw new Error(`INDEX_LINEAGE_SEQUENCE_GAP: expected=${i + 1} got=${entry.seq}`);
    }
    const raw = readCommittedGitFile(gitTop, commitSha, entry.path);
    if (raw === null) throw new Error(`MEMORY_RECORD_MISSING_IN_COMMIT: ${entry.path}`);
    const actualSha = normalizedLfHash(raw);
    if (actualSha !== entry.sha256) {
      throw new Error(`MEMORY_RECORD_TAMPERED: ${entry.path}`);
    }
    const rec = parseStrictJson(raw);
    if (rec.id !== entry.id || String(rec.repository || '').toLowerCase() !== repo) {
      throw new Error(`MEMORY_RECORD_METADATA_MISMATCH: ${entry.path}`);
    }
    if (rec.prev_lineage_head_sha256 !== runningHead || entry.prev_lineage_head_sha256 !== runningHead) {
      throw new Error(`INDEX_LINEAGE_GAP_OR_OMISSION_DETECTED: ${entry.id}`);
    }
    if (rec.supersedes_id !== null && rec.supersedes_id !== undefined) {
      const prior = verifiedById.get(rec.supersedes_id);
      if (!prior) throw new Error(`SUPERSESSION_TARGET_MISSING: ${rec.supersedes_id}`);
      if (rec.supersedes_record_sha256 !== prior.record_sha256) {
        throw new Error(`SUPERSESSION_TARGET_HASH_MISMATCH: ${rec.supersedes_id}`);
      }
      supersededBy.set(rec.supersedes_id, rec.id);
    }

    const certStatus = authorityVerifier.verifyCanonicalRecordCertificate(rec, {
      expectedRepository: repo,
      expectedTargetSubdir: normSubdir,
    });

    const nextHead = computeLineageHead(runningHead, rec.id, actualSha);
    if (entry.lineage_head_sha256 !== nextHead) {
      throw new Error(`INDEX_LINEAGE_HEAD_TAMPERED: ${entry.id}`);
    }
    runningHead = nextHead;
    const enriched = {
      ...rec,
      record_sha256: actualSha,
      _revoked: certStatus.revoked === true,
      _verified_at_commit: commitSha,
    };
    verifiedById.set(rec.id, enriched);
    orderedRecords.push(enriched);
  }

  if (manifest.lineage_head_sha256 !== runningHead) {
    throw new Error('INDEX_FINAL_LINEAGE_HEAD_MISMATCH');
  }

  // CR-05: Enforce authenticated terminal lineage checkpoint (detects coordinated record+index omission!)
  if (checkpoint) {
    if (
      runningHead !== checkpoint.expected_lineage_head_sha256 ||
      orderedRecords.length !== checkpoint.expected_record_count
    ) {
      throw new Error(
        `CANONICAL_LINEAGE_OMISSION_OR_TRUNCATION: observed_head=${runningHead} count=${orderedRecords.length} expected_head=${checkpoint.expected_lineage_head_sha256} expected_count=${checkpoint.expected_record_count}`
      );
    }
  }

  const finalRecords = [];
  for (const rec of orderedRecords) {
    const sup = supersededBy.get(rec.id) || null;
    const status = rec._revoked ? 'REVOKED' : (sup ? 'SUPERSEDED' : 'ACTIVE');
    if (status === 'REVOKED' && !includeRevoked) continue;
    if (status === 'SUPERSEDED' && !includeSuperseded) continue;
    const { _revoked, ...cleanRec } = rec;
    finalRecords.push({
      ...cleanRec,
      status,
      superseded_by: sup,
    });
  }

  return {
    repository: repo,
    observed_head: commitSha,
    lineage_head_sha256: runningHead,
    total_committed_records: orderedRecords.length,
    index_verified: true,
    signatures_verified: true,
    checkpoint_verified: Boolean(checkpoint),
    trust_mode: bound.trust_mode,
    operational_authority_established: bound.operational_authority_established,
    revocation_verification_scope: bound.revocation_verification_scope,
    records: finalRecords,
  };
}

function promoteMemoryCandidate(candidate, {
  repoRoot,
  allowedRepositories,
  expectedBaseSha,
  grantEnvelope,
  attestationEnvelope,
  authorityVerifier,
  targetSubdir = 'memory',
} = {}) {
  if (!candidate || typeof candidate !== 'object' || !candidate.source) {
    throw new Error('INVALID_MEMORY_CANDIDATE');
  }
  if (!authorityVerifier || typeof authorityVerifier.verifySignedGrant !== 'function') {
    throw new Error('TRUST_BUNDLE_UNAVAILABLE: promotion requires verified Ed25519 trust bundle');
  }
  if (candidate.author_authenticated !== true) {
    throw new Error('UNAUTHENTICATED_CAPTURE_CANNOT_BE_PROMOTED');
  }
  const normSubdir = assertCanonicalTargetSubdir(targetSubdir);
  if (typeof expectedBaseSha !== 'string' || !SHA_PATTERN.test(expectedBaseSha) || /^0+$/.test(expectedBaseSha)) {
    throw new Error('EXPECTED_BASE_SHA_REQUIRED');
  }
  const repo = String(candidate.source.repository || '').toLowerCase();
  if (!REPO_PATTERN.test(repo)) throw new Error('INVALID_REPOSITORY');
  if (Array.isArray(allowedRepositories) && !allowedRepositories.some(r => String(r).toLowerCase() === repo)) {
    throw new Error('REPOSITORY_NOT_ALLOWED');
  }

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

  // CR-06: Only require canonical memory directory itself to be clean — unrelated work elsewhere is preserved!
  const memoryDirtyRes = gitExec(gitTop, ['status', '--porcelain', '--', `${normSubdir}/`]);
  if (!memoryDirtyRes.ok || memoryDirtyRes.stdout !== '') {
    throw new Error('CANONICAL_MEMORY_SUBDIR_DIRTY_DENIED');
  }

  const candObjRes = gitExec(gitTop, ['cat-file', '-t', candidate.candidate_sha]);
  if (!candObjRes.ok || candObjRes.stdout !== 'commit') {
    throw new Error(`SOURCE_SHA_NOT_FOUND_IN_REPO: ${candidate.candidate_sha}`);
  }
  if (!hasCommittedDirectory(gitTop, observedHead, normSubdir)) {
    return {
      promoted: false,
      canonical_memory_mutated: false,
      ...proposedMemoryBootstrapContract(repo),
    };
  }

  const preNonce = String(grantEnvelope?.payload?.nonce || 'unknown').replace(/[^A-Za-z0-9._-]/g, '');
  const txId = `tx-${preNonce}`;
  const lock = acquireMemoryOpLock(gitDir, { op: 'PROMOTE', txId, reclaimDeadPid: false });
  const tmpIndexFile = path.join(gitDir, `forge-memory-tmp-index-${txId}`);
  try {
    const preState = loadApprovedRepositoryMemory(gitTop, {
      repository: repo,
      authorityVerifier,
      commitRef: observedHead,
      includeSuperseded: true,
      includeRevoked: true,
      targetSubdir: normSubdir,
    });
    const prevLineageHead = preState.lineage_head_sha256;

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

    if (g.record_id !== recordId || g.record_body_sha256 !== recordBodySha256) {
      throw new Error('GRANT_RECORD_BINDING_MISMATCH');
    }

    const promotedAt = g.approved_at || new Date(g.issued_at).toISOString();
    const canonicalRecord = {
      schema_version: 3,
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
    authorityVerifier.verifyCanonicalRecordCertificate(canonicalRecord, {
      expectedRepository: repo,
      expectedTargetSubdir: normSubdir,
    });

    const newRecordRaw = JSON.stringify(canonicalRecord, null, 2) + '\n';
    const newRecordSha = normalizedLfHash(newRecordRaw);
    const newRecordBytes = Buffer.byteLength(newRecordRaw, 'utf8');
    const newLineageHead = computeLineageHead(prevLineageHead, recordId, newRecordSha);

    const priorIndexRaw = readCommittedGitFile(gitTop, observedHead, `${normSubdir}/INDEX.json`);
    const priorEntries = priorIndexRaw ? parseStrictJson(priorIndexRaw).records : [];
    const nextIndex = {
      schema_version: 3,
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

    if (process.env.PSB_SIGKILL_TEST_STAGE === 'BEFORE_REF_CAS' && process.env.PSB_SIGKILL_TEST_MARKER_FILE) {
      fs.writeFileSync(
        process.env.PSB_SIGKILL_TEST_MARKER_FILE,
        JSON.stringify({ pid: process.pid, stage: 'BEFORE_REF_CAS', tx_id: txId, new_commit: newCommitSha, record_path: relPath }) + '\n'
      );
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30000);
    }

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

    authorityVerifier.consumeGrantNonce(g.nonce, g.grant_ref);

    if (process.env.PSB_SIGKILL_TEST_STAGE === 'AFTER_REF_CAS_BEFORE_SYNC' && process.env.PSB_SIGKILL_TEST_MARKER_FILE) {
      fs.writeFileSync(
        process.env.PSB_SIGKILL_TEST_MARKER_FILE,
        JSON.stringify({ pid: process.pid, stage: 'AFTER_REF_CAS_BEFORE_SYNC', tx_id: txId, new_commit: newCommitSha, record_path: relPath }) + '\n'
      );
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30000);
    }

    // CR-06: Path-scoped sync of ONLY the 2 canonical files (unrelated engineering work stays 100% untouched!)
    assertBoundWorktree(gitTop, { repository: repo, authorityVerifier });
    const syncedPaths = syncScopedCanonicalPaths(gitTop, newCommitSha, relPath, normSubdir);

    return {
      promoted: true,
      created: true,
      canonical_memory_mutated: true,
      tx_id: txId,
      commit_sha: newCommitSha,
      tree_sha: newTreeSha,
      branch,
      base_sha: observedHead,
      superseded_record_id: supersedesId,
      lineage_head_sha256: newLineageHead,
      record: canonicalRecord,
      path: relPath,
      synced_paths: syncedPaths,
      record_sha256: newRecordSha,
      index_sha256: nextIndexSha,
      trust_mode: bound.trust_mode,
      operational_authority_established: bound.operational_authority_established,
      revocation_verification_scope: bound.revocation_verification_scope,
      durability_boundary: 'PROCESS_CRASH_ATOMIC_NOT_POWER_LOSS_GUARANTEED',
    };
  } finally {
    try { fs.unlinkSync(tmpIndexFile); } catch {}
    lock.release();
  }
}

// CR-06: Transaction-scoped authorized recovery serialized against promotion (NEVER touches unrelated work!)
function recoverMemoryPromotion(repoRoot, {
  repository,
  authorityVerifier,
  recoveryGrantEnvelope,
  expectedPreSha,
  expectedPostSha,
  expectedTxId = null,
  targetSubdir = 'memory',
}) {
  if (!authorityVerifier || typeof authorityVerifier.verifySignedGrant !== 'function') {
    throw new Error('TRUST_BUNDLE_UNAVAILABLE');
  }
  const normSubdir = assertCanonicalTargetSubdir(targetSubdir);
  const repo = String(repository || '').toLowerCase();
  const { gitTop, gitDir, bound } = assertBoundWorktree(repoRoot, { repository: repo, authorityVerifier });

  const verifiedGrant = authorityVerifier.verifySignedGrant(recoveryGrantEnvelope, {
    effect: 'RECOVER_PROMOTION',
    repository: repo,
    expectedPreSha,
    expectedPostSha,
    expectedTxId,
    targetSubdir: normSubdir,
  });
  const g = verifiedGrant.payload;

  // Serialize recovery against active promotions using the SAME exclusive lock!
  const lock = acquireMemoryOpLock(gitDir, { op: 'RECOVER', txId: g.tx_id, reclaimDeadPid: true });
  try {
    const headRes = gitExec(gitTop, ['rev-parse', 'HEAD']);
    if (!headRes.ok || !SHA_PATTERN.test(headRes.stdout)) throw new Error('GIT_HEAD_UNRESOLVED');
    const observedHead = headRes.stdout;
    if (observedHead !== expectedPreSha && observedHead !== expectedPostSha) {
      throw new Error(`RECOVERY_UNEXPECTED_HEAD: observed=${observedHead}`);
    }

    // Scoped cleanup: remove ONLY the exact transaction's temp index file!
    const scopedTmpIndex = path.join(gitDir, `forge-memory-tmp-index-${g.tx_id}`);
    let scopedTempIndexCleared = false;
    if (fs.existsSync(scopedTmpIndex)) {
      const st = fs.lstatSync(scopedTmpIndex);
      if (st.isFile() && !st.isSymbolicLink()) {
        fs.unlinkSync(scopedTmpIndex);
        scopedTempIndexCleared = true;
      }
    }

    const verifiedState = loadApprovedRepositoryMemory(gitTop, {
      repository: repo,
      authorityVerifier,
      commitRef: observedHead,
      includeSuperseded: true,
      includeRevoked: true,
      targetSubdir: normSubdir,
    });

    let syncedPaths = [];
    if (g.allowed_action === 'SYNC_SCOPED_RECORD_AND_INDEX') {
      if (observedHead !== expectedPostSha) {
        throw new Error('RECOVERY_SYNC_REQUIRES_COMMITTED_POST_SHA');
      }
      // Strictly sync ONLY the exact record file + INDEX.json (unrelated tracked, staged, untracked work untouched!)
      syncedPaths = syncScopedCanonicalPaths(gitTop, observedHead, g.target_record_path, normSubdir);
    }

    authorityVerifier.consumeGrantNonce(g.nonce, g.grant_ref);

    return {
      recovered: true,
      tx_id: g.tx_id,
      resolution: observedHead === expectedPostSha ? 'COMMITTED_HEAD_SCOPED_SYNC' : 'UNCOMMITTED_PRE_STATE_PRESERVED',
      observed_head: observedHead,
      abandoned_lock_cleared: lock.abandonedLockCleared,
      scoped_temp_index_cleared: scopedTempIndexCleared,
      synced_paths: syncedPaths,
      unrelated_worktree_untouched: true,
      lineage_head_sha256: verifiedState.lineage_head_sha256,
      trust_mode: bound.trust_mode,
      operational_authority_established: bound.operational_authority_established,
      revocation_verification_scope: bound.revocation_verification_scope,
      durability_boundary: 'PROCESS_CRASH_ATOMIC_NOT_POWER_LOSS_GUARANTEED',
    };
  } finally {
    lock.release();
  }
}

function rejectMemoryCandidate(candidate, { stateDirectory, reviewerId, rationale }) {
  if (!candidate || !candidate.id) throw new Error('INVALID_CANDIDATE');
  if (typeof reviewerId !== 'string' || !reviewerId.trim()) throw new Error('REVIEWER_ID_REQUIRED');
  if (typeof rationale !== 'string' || !rationale.trim() || rationale.length > 2000) throw new Error('REJECTION_RATIONALE_REQUIRED');
  const dir = path.resolve(stateDirectory, 'rejected-candidates');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const record = {
    version: 3,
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

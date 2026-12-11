'use strict';

// Governed Institutional Memory Lifecycle (Iteration V — IV-NX-03, IV-NX-04, IV-NX-05, IV-NX-06):
// - IV-NX-03: Authenticated prefix checkpoint + verified authorized append transitions with monotonic
//             Git commit ancestry + local monotonic lineage floor (promotion NEVER bricks reads!) +
//             complete provenance authentication (source.url, base_sha_at_promotion, branch, target_subdir).
// - IV-NX-04: Scoped sync rejects staged, unstaged, AND untracked conflicts at canonical paths;
//             transactional SQLite `op_leases` binds recovery lock reclamation to exact `tx_id`.
// - IV-NX-05: Continuous held-FD Git metadata custody across entire governed effect + allowed-transition checks.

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
  acquireContinuousGitCustody,
  expectedDeterministicSourceUrl,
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
  'integrations/antigravity/factory/memory_authority.py',
  'second-brain/tools/harness/lib/memory-authority.js',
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

// IV-NX-03: Complete provenance-authenticated record body digest (zero unauthenticated metadata!)
function computeCanonicalRecordBodySha256(recordBody) {
  const src = recordBody.source || {};
  const derivedUrl = expectedDeterministicSourceUrl(recordBody.repository, src.issue, src.comment);
  return sha256(canonicalSerialize({
    id: recordBody.id,
    repository: recordBody.repository,
    target_subdir: recordBody.target_subdir,
    subject_key: recordBody.subject_key,
    base_sha_at_promotion: recordBody.base_sha_at_promotion,
    branch_at_promotion: recordBody.branch_at_promotion,
    candidate_sha: recordBody.candidate_sha,
    candidate_payload_sha256: recordBody.candidate_payload_sha256,
    source: {
      repository: src.repository,
      issue: src.issue,
      comment: src.comment,
      updated_at: src.updated_at,
      url: derivedUrl,
    },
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

function gitExec(cwd, args, { input = null, extraEnv = {}, gitDir = null, workTree = null } = {}) {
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
    ...(gitDir ? { GIT_DIR: gitDir } : {}),
    ...(workTree ? { GIT_WORK_TREE: workTree } : {}),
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

// V-NX-04: OS kernel-managed exclusive lock (SQLite BEGIN EXCLUSIVE) + resumable SQLite `op_leases`.
// Eliminates `isPidAlive()` and PID-reuse heuristics completely:
// - Live concurrent PROMOTE/RECOVER fails immediately with OPERATION_LOCK_HELD_BY_LIVE_PROCESS.
// - SIGKILL releases the kernel lock instantaneously while preserving `op_leases` tx ownership.
// - RECOVER safely resumes BOTH interrupted PROMOTE and interrupted RECOVER strictly for exact `tx_id`.
function acquireMemoryOpLease(authorityVerifier, repoKey, { op, txId }) {
  const ledger = authorityVerifier.replayLedger;
  const myToken = crypto.randomUUID();
  const kernelLock = ledger.acquireKernelExclusiveRepoLock(repoKey);
  let abandonedLockCleared = false;
  let resumedFromOp = null;

  try {
    ledger.withImmediateTransaction(db => {
      const existing = db.prepare('SELECT tx_id, op, owner_token, holder_pid FROM op_leases WHERE repo_key = ?').get(repoKey);
      if (!existing) {
        db.prepare(
          'INSERT INTO op_leases (repo_key, tx_id, op, owner_token, holder_pid, started_at) VALUES (?, ?, ?, ?, ?, ?)'
        ).run(repoKey, txId, op, myToken, process.pid, new Date().toISOString());
        return;
      }

      if (op === 'PROMOTE') {
        throw new Error(`UNRECOVERED_INTERRUPTED_TRANSACTION_REQUIRES_RECOVERY: tx=${existing.tx_id} op=${existing.op}`);
      }

      // op === 'RECOVER': kernel lock already guarantees zero live concurrent holder!
      // Verify exact tx_id ownership and accept BOTH interrupted PROMOTE and interrupted RECOVER!
      if (existing.tx_id !== txId) {
        throw new Error(`RECOVERY_LOCK_TX_ID_MISMATCH: lease_tx=${existing.tx_id} recovery_tx=${txId}`);
      }
      if (existing.op !== 'PROMOTE' && existing.op !== 'RECOVER') {
        throw new Error(`RECOVERY_LOCK_OP_CONFLICT: existing_op=${existing.op}`);
      }
      db.prepare(
        'UPDATE op_leases SET op = ?, owner_token = ?, holder_pid = ?, started_at = ? WHERE repo_key = ? AND tx_id = ?'
      ).run('RECOVER', myToken, process.pid, new Date().toISOString(), repoKey, txId);
      abandonedLockCleared = true;
      resumedFromOp = existing.op;
    });
  } catch (err) {
    kernelLock.release();
    throw err;
  }

  return {
    abandonedLockCleared,
    resumedFromOp,
    release() {
      try {
        ledger.withImmediateTransaction(db => {
          db.prepare('DELETE FROM op_leases WHERE repo_key = ? AND owner_token = ?').run(repoKey, myToken);
        });
      } finally {
        kernelLock.release();
      }
    },
    releaseKernelOnly() {
      kernelLock.release();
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

function committedBlobOid(gitTop, commitSha, relPath) {
  const r = gitExec(gitTop, ['rev-parse', '--verify', `${commitSha}:${relPath}`]);
  return r.ok && SHA_PATTERN.test(r.stdout) ? r.stdout : null;
}

function stagedIndexBlobOid(gitTop, relPath) {
  const r = gitExec(gitTop, ['ls-files', '-s', '--', relPath]);
  if (!r.ok || !r.stdout) return null;
  const parts = r.stdout.split(/\s+/);
  return parts.length >= 2 && SHA_PATTERN.test(parts[1]) ? parts[1] : null;
}

function verifyPathsMatchCommit(gitTop, targetPostSha, targetPaths) {
  for (const relPath of targetPaths) {
    const postOid = committedBlobOid(gitTop, targetPostSha, relPath);
    if (!postOid) return false;
    const idxOid = stagedIndexBlobOid(gitTop, relPath);
    if (idxOid !== postOid) return false;
    const fullPath = path.resolve(gitTop, relPath);
    if (!fs.existsSync(fullPath)) return false;
    const st = fs.lstatSync(fullPath);
    if (st.isSymbolicLink() || !st.isFile()) return false;
    const wtHashRes = gitExec(gitTop, ['hash-object', fullPath]);
    if (!wtHashRes.ok || wtHashRes.stdout !== postOid) return false;
  }
  return true;
}

function verifyCommittedSubdirSynced(gitTop, targetPostSha, normSubdir) {
  const committedFiles = listCommittedRecordFiles(gitTop, targetPostSha, normSubdir);
  const pathsToCheck = [...committedFiles];
  if (committedBlobOid(gitTop, targetPostSha, `${normSubdir}/INDEX.json`)) {
    pathsToCheck.push(`${normSubdir}/INDEX.json`);
  }
  if (pathsToCheck.length === 0) return true;
  return verifyPathsMatchCommit(gitTop, targetPostSha, pathsToCheck);
}

// IV-NX-04 & D-02: Scoped canonical sync rejecting staged, unstaged, AND untracked conflicts + post-sync hash verification!
function syncScopedCanonicalPaths(gitTop, expectedPreSha, targetPostSha, relRecordPath, normSubdir) {
  const relIndexPath = `${normSubdir}/INDEX.json`;
  const targetPaths = [relRecordPath, relIndexPath];
  for (const p of targetPaths) {
    if (p.includes('..') || p.includes('\\') || p.startsWith('/')) {
      throw new Error(`SCOPED_SYNC_PATH_INVALID: ${p}`);
    }
  }

  for (const relPath of targetPaths) {
    const postOid = committedBlobOid(gitTop, targetPostSha, relPath);
    if (!postOid) throw new Error(`SCOPED_SYNC_BLOB_MISSING: ${relPath}`);
    const preOid = expectedPreSha ? committedBlobOid(gitTop, expectedPreSha, relPath) : null;
    const idxOid = stagedIndexBlobOid(gitTop, relPath);

    // 1. Refuse conflicting UNSTAGED working-tree edits on this canonical path
    const diffWt = gitExec(gitTop, ['diff', '--name-only', '--', relPath]);
    if (!diffWt.ok || diffWt.stdout.trim() !== '') {
      throw new Error(`SCOPED_SYNC_UNSTAGED_CONFLICT_IN_MEMORY_PATH: ${relPath}`);
    }

    // 2. Refuse conflicting STAGED edits on this canonical path!
    // Allowed index states: matches preOid (not yet synced), matches postOid (already synced), or null if newly created in post!
    const validPreMatch = idxOid === preOid;
    const validPostMatch = idxOid === postOid;
    if (!validPreMatch && !validPostMatch) {
      throw new Error(`SCOPED_SYNC_STAGED_CONFLICT_IN_MEMORY_PATH: ${relPath} (staged=${idxOid} pre=${preOid} post=${postOid})`);
    }

    // 3. Refuse conflicting UNTRACKED file already sitting at a newly created canonical path!
    const fullPath = path.resolve(gitTop, relPath);
    if (idxOid === null && fs.existsSync(fullPath)) {
      const st = fs.lstatSync(fullPath);
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new Error(`SCOPED_SYNC_SYMLINK_TARGET_DENIED: ${relPath}`);
      }
      const wtHashRes = gitExec(gitTop, ['hash-object', fullPath]);
      if (!wtHashRes.ok || wtHashRes.stdout !== postOid) {
        throw new Error(`SCOPED_SYNC_UNTRACKED_CONFLICT_IN_MEMORY_PATH: ${relPath}`);
      }
    }
  }

  // All conflict checks passed — atomically update ONLY these 2 canonical paths in index and working tree!
  for (const relPath of targetPaths) {
    const postOid = committedBlobOid(gitTop, targetPostSha, relPath);
    const blobRes = gitExec(gitTop, ['cat-file', 'blob', postOid]);
    if (!blobRes.ok) throw new Error(`SCOPED_SYNC_BLOB_READ_FAILED: ${relPath}`);

    const idxRes = gitExec(gitTop, ['update-index', '--add', '--cacheinfo', `100644,${postOid},${relPath}`]);
    if (!idxRes.ok) throw new Error(`SCOPED_SYNC_INDEX_UPDATE_FAILED: ${relPath}`);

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
  if (!verifyPathsMatchCommit(gitTop, targetPostSha, targetPaths)) {
    throw new Error('SCOPED_SYNC_POST_VERIFICATION_FAILED');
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

// IV-NX-03 & R-02: Authenticated Prefix Checkpoint + Verified Authorized Append Transitions + Repository Allowlist!
function loadApprovedRepositoryMemory(repoRoot, {
  repository,
  allowedRepositories,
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
  if (Array.isArray(allowedRepositories) && !allowedRepositories.some(r => String(r).toLowerCase() === repo)) {
    throw new Error('REPOSITORY_NOT_ALLOWED');
  }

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
  const hashBySeq = new Map([[0, GENESIS_LINEAGE_SHA256]]);

  if (indexRaw === null) {
    if (committedFiles.length > 0) {
      throw new Error('CANONICAL_INDEX_MISSING_WITH_RECORDS');
    }
    if (checkpoint && (checkpoint.prefix_seq > 0 || checkpoint.prefix_head_sha256 !== GENESIS_LINEAGE_SHA256)) {
      throw new Error('CANONICAL_LINEAGE_PREFIX_CHECKPOINT_VIOLATION: expected non-empty authenticated prefix');
    }
    const extFloorEmpty = typeof authorityVerifier.getExternalFreshnessLineageFloor === 'function'
      ? authorityVerifier.getExternalFreshnessLineageFloor(repo, normSubdir)
      : null;
    if (extFloorEmpty && (extFloorEmpty.min_seq > 0 || extFloorEmpty.min_head_sha256 !== GENESIS_LINEAGE_SHA256)) {
      throw new Error(`EXTERNAL_FRESHNESS_LINEAGE_ROLLBACK_OR_OMISSION: observed_seq=0 min_seq=${extFloorEmpty.min_seq}`);
    }
    authorityVerifier.replayLedger.verifyAndAdvanceLineageFloor(repo, normSubdir, 0, GENESIS_LINEAGE_SHA256, seq => hashBySeq.get(seq));
    return {
      repository: repo,
      observed_head: commitSha,
      lineage_head_sha256: GENESIS_LINEAGE_SHA256,
      total_committed_records: 0,
      index_verified: true,
      signatures_verified: true,
      prefix_checkpoint_verified: Boolean(checkpoint),
      trust_mode: bound.trust_mode,
      operational_authority_established: bound.operational_authority_established,
      revocation_verification_scope: bound.revocation_verification_scope,
      trust_assessment: bound.trust_assessment,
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
  let prevBaseSha = null;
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

    // IV-NX-03: Enforce monotonic Git commit ancestry for base_sha_at_promotion!
    if (typeof rec.base_sha_at_promotion !== 'string' || !SHA_PATTERN.test(rec.base_sha_at_promotion)) {
      throw new Error(`CANONICAL_BASE_SHA_INVALID: ${rec.id}`);
    }
    if (!gitExec(gitTop, ['merge-base', '--is-ancestor', rec.base_sha_at_promotion, commitSha]).ok) {
      throw new Error(`CANONICAL_BASE_SHA_ANCESTRY_VIOLATION: ${rec.id}`);
    }
    if (prevBaseSha && !gitExec(gitTop, ['merge-base', '--is-ancestor', prevBaseSha, rec.base_sha_at_promotion]).ok) {
      throw new Error(`CANONICAL_BASE_SHA_NON_MONOTONIC: ${rec.id}`);
    }
    prevBaseSha = rec.base_sha_at_promotion;

    const certStatus = authorityVerifier.verifyCanonicalRecordCertificate(rec, {
      expectedRepository: repo,
      expectedTargetSubdir: normSubdir,
    });

    const nextHead = computeLineageHead(runningHead, rec.id, actualSha);
    if (entry.lineage_head_sha256 !== nextHead) {
      throw new Error(`INDEX_LINEAGE_HEAD_TAMPERED: ${entry.id}`);
    }
    runningHead = nextHead;
    hashBySeq.set(i + 1, runningHead);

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

  // IV-NX-03 Invariant 1: Authenticated Prefix Checkpoint (allows authorized appends m >= C_seq while rejecting rollback/omission!)
  if (checkpoint) {
    if (
      orderedRecords.length < checkpoint.prefix_seq ||
      hashBySeq.get(checkpoint.prefix_seq) !== checkpoint.prefix_head_sha256
    ) {
      throw new Error(
        `CANONICAL_LINEAGE_OMISSION_OR_TRUNCATION: observed_count=${orderedRecords.length} prefix_seq=${checkpoint.prefix_seq}`
      );
    }
  }

  // V-NX-02 / V-NX-06: External Freshness Reference lineage floor (protects fresh hosts against stale snapshots!)
  const extLineageFloor = typeof authorityVerifier.getExternalFreshnessLineageFloor === 'function'
    ? authorityVerifier.getExternalFreshnessLineageFloor(repo, normSubdir)
    : null;
  if (extLineageFloor) {
    if (
      orderedRecords.length < extLineageFloor.min_seq ||
      hashBySeq.get(extLineageFloor.min_seq) !== extLineageFloor.min_head_sha256
    ) {
      throw new Error(
        `EXTERNAL_FRESHNESS_LINEAGE_ROLLBACK_OR_OMISSION: observed_seq=${orderedRecords.length} min_seq=${extLineageFloor.min_seq}`
      );
    }
  }

  // IV-NX-03 Invariant 2: Local Monotonic Lineage Floor (detects trailing rollback/omission & forks!)
  const localFloor = authorityVerifier.replayLedger.verifyAndAdvanceLineageFloor(
    repo,
    normSubdir,
    orderedRecords.length,
    runningHead,
    seq => hashBySeq.get(seq)
  );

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
    local_lineage_floor: localFloor,
    index_verified: true,
    signatures_verified: true,
    checkpoint_verified: Boolean(checkpoint),
    prefix_checkpoint_verified: Boolean(checkpoint),
    trust_mode: bound.trust_mode,
    operational_authority_established: bound.operational_authority_established,
    revocation_verification_scope: bound.revocation_verification_scope,
    trust_assessment: bound.trust_assessment,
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

  // D-07 Phase 1 (Pre-Lock, Zero Lock/Lease Side Effects):
  // Validate worktree custody, mutation prerequisites, AND Ed25519 attestation/grant signatures BEFORE acquiring any lock or lease!
  const { gitTop, gitDir, bound } = assertBoundWorktree(repoRoot, { repository: repo, authorityVerifier });
  if (typeof authorityVerifier.assertMutationPrerequisites === 'function') {
    authorityVerifier.assertMutationPrerequisites(gitTop, bound, { targetSubdir: normSubdir });
  }
  const preGrantPrevLineage = grantEnvelope && grantEnvelope.payload ? grantEnvelope.payload.prev_lineage_head_sha256 : null;
  if (typeof preGrantPrevLineage !== 'string' || !/^[a-f0-9]{64}$/.test(preGrantPrevLineage)) {
    throw new Error('GRANT_LINEAGE_HEAD_MISMATCH');
  }
  const verifiedAtt = authorityVerifier.verifySignedSourceAttestation(attestationEnvelope, candidate);
  const verifiedGrant = authorityVerifier.verifySignedGrant(grantEnvelope, {
    effect: 'PROMOTE_MEMORY',
    repository: repo,
    candidate,
    expectedBaseSha,
    targetSubdir: normSubdir,
    prevLineageHeadSha256: preGrantPrevLineage,
  });
  const g = verifiedGrant.payload;

  // D-07 Phase 2 (Under Kernel Lock + Continuous Held-FD Custody):
  // Derive txId strictly from cryptographically verified grant nonce, acquire kernel lock + lease,
  // then probe ALL live Git state & lineage inside the lock boundary (zero pre-lock TOCTOU!).
  const txId = `tx-${g.nonce}`;
  const repoKey = `${repo}:${normSubdir}`;
  const lease = acquireMemoryOpLease(authorityVerifier, repoKey, { op: 'PROMOTE', txId });
  let continuousCustody = null;
  const tmpIndexFile = path.join(gitDir, `forge-memory-tmp-index-${txId}`);
  let gitCasCommitted = false;
  let promotionSucceeded = false;

  try {
    continuousCustody = acquireContinuousGitCustody(gitTop, bound.binding, {
      requireIsolatedExecutor: bound.require_isolated_executor,
    });

    if (authorityVerifier.replayLedger.hasConsumedNonce(g.nonce)) {
      throw new Error(`GRANT_REPLAY_DETECTED: nonce=${g.nonce}`);
    }

    const branchRes = gitExec(gitTop, ['rev-parse', '--abbrev-ref', 'HEAD']);
    if (!branchRes.ok) throw new Error('GIT_BRANCH_UNRESOLVED');
    const branch = branchRes.stdout;
    if (isProtectedBranch(branch)) {
      throw new Error(`PROTECTED_BRANCH_WRITE_DENIED: ${branch}`);
    }
    const symHeadBefore = gitExec(gitTop, ['symbolic-ref', 'HEAD']).stdout;
    const headRes = gitExec(gitTop, ['rev-parse', 'HEAD']);
    if (!headRes.ok || !SHA_PATTERN.test(headRes.stdout)) throw new Error('GIT_HEAD_UNRESOLVED');
    const observedHead = headRes.stdout;
    if (expectedBaseSha !== observedHead) {
      throw new Error(`STALE_BASE_SHA: expected=${expectedBaseSha} observed=${observedHead}`);
    }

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

    const preState = loadApprovedRepositoryMemory(gitTop, {
      repository: repo,
      authorityVerifier,
      commitRef: observedHead,
      includeSuperseded: true,
      includeRevoked: true,
      targetSubdir: normSubdir,
    });
    const prevLineageHead = preState.lineage_head_sha256;
    if (g.prev_lineage_head_sha256 !== prevLineageHead) {
      throw new Error('GRANT_LINEAGE_HEAD_MISMATCH');
    }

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
    const derivedUrl = expectedDeterministicSourceUrl(repo, candidate.source.issue, candidate.source.comment);
    const canonicalSource = {
      repository: repo,
      issue: candidate.source.issue,
      comment: candidate.source.comment,
      updated_at: candidate.source.updated_at,
      url: derivedUrl,
    };
    const recordId = computeCanonicalRecordId({
      repository: repo,
      subjectKey,
      source: canonicalSource,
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
      target_subdir: normSubdir,
      subject_key: subjectKey,
      base_sha_at_promotion: observedHead,
      branch_at_promotion: branch,
      candidate_sha: candidate.candidate_sha,
      candidate_payload_sha256: payload_sha256,
      source: canonicalSource,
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
    const nextSeq = priorEntries.length + 1;
    const nextIndex = {
      schema_version: 3,
      repository: repo,
      lineage_head_sha256: newLineageHead,
      updated_at: promotedAt,
      records: [
        ...priorEntries,
        {
          seq: nextSeq,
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

    // Re-verify continuous FD custody right before creating Git objects & CAS ref update
    continuousCustody.verifyUnchanged();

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
    const casRes = gitExec(gitTop, ['-c', 'core.fsync=all', 'update-ref', '--stdin'], {
      input: refTxScript,
      gitDir,
      workTree: gitTop,
    });
    if (!casRes.ok) {
      throw new Error(`CONCURRENT_REF_CAS_CONFLICT: ${casRes.stderr || 'atomic ref update rejected'}`);
    }
    // AUTHORITATIVE TRANSACTION COMMIT POINT REACHED (V-NX-07)
    gitCasCommitted = true;

    if (process.env.PSB_SIGKILL_TEST_STAGE === 'AFTER_REF_CAS_BEFORE_SQLITE_RECONCILE' && process.env.PSB_SIGKILL_TEST_MARKER_FILE) {
      fs.writeFileSync(
        process.env.PSB_SIGKILL_TEST_MARKER_FILE,
        JSON.stringify({ pid: process.pid, stage: 'AFTER_REF_CAS_BEFORE_SQLITE_RECONCILE', tx_id: txId, promotion_nonce: g.nonce, new_commit: newCommitSha, record_path: relPath }) + '\n'
      );
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30000);
    }

    // V-NX-07: Single atomic idempotent reconciliation of committed Git promotion nonce + lineage floor into SQLite
    const hashMap = new Map([[nextSeq - 1, prevLineageHead], [nextSeq, newLineageHead]]);
    const reconcileRes = authorityVerifier.replayLedger.reconcileCommittedPromotionState({
      repository: repo,
      targetSubdir: normSubdir,
      committedNonces: [{ nonce: g.nonce, grant_ref: g.grant_ref, effect: 'PROMOTE_MEMORY' }],
      observedSeq: nextSeq,
      observedHead: newLineageHead,
      hashBySeqFn: seq => hashMap.get(seq) ?? prevLineageHead,
    });

    if (process.env.PSB_SIGKILL_TEST_STAGE === 'AFTER_REF_CAS_BEFORE_SYNC' && process.env.PSB_SIGKILL_TEST_MARKER_FILE) {
      fs.writeFileSync(
        process.env.PSB_SIGKILL_TEST_MARKER_FILE,
        JSON.stringify({ pid: process.pid, stage: 'AFTER_REF_CAS_BEFORE_SYNC', tx_id: txId, promotion_nonce: g.nonce, new_commit: newCommitSha, record_path: relPath }) + '\n'
      );
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30000);
    }

    // Re-verify continuous FD custody and unchanged HEAD symbolic ref target
    continuousCustody.verifyUnchanged();
    const symHeadAfter = gitExec(gitTop, ['symbolic-ref', 'HEAD'], { gitDir, workTree: gitTop }).stdout;
    if (symHeadAfter !== symHeadBefore) {
      throw new Error('CONTINUOUS_GIT_HEAD_SYMBOLIC_REF_CHANGED');
    }

    const syncedPaths = syncScopedCanonicalPaths(gitTop, observedHead, newCommitSha, relPath, normSubdir);
    promotionSucceeded = true;

    return {
      promoted: true,
      created: true,
      canonical_memory_mutated: true,
      security_state_reconciled: true,
      working_tree_synced: true,
      reconciled_promotion_nonces: reconcileRes.reconciled_nonces,
      tx_id: txId,
      seq: nextSeq,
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
      trust_assessment: bound.trust_assessment,
      durability_boundary: 'PROCESS_CRASH_ATOMIC_NOT_POWER_LOSS_GUARANTEED',
    };
  } finally {
    try { fs.unlinkSync(tmpIndexFile); } catch {}
    if (continuousCustody) continuousCustody.release();
    if (!gitCasCommitted || promotionSucceeded) {
      lease.release();
    } else {
      lease.releaseKernelOnly();
    }
  }
}

function recoverMemoryPromotion(repoRoot, {
  repository,
  allowedRepositories,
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
  if (!REPO_PATTERN.test(repo)) throw new Error('INVALID_REPOSITORY');
  if (Array.isArray(allowedRepositories) && !allowedRepositories.some(r => String(r).toLowerCase() === repo)) {
    throw new Error('REPOSITORY_NOT_ALLOWED');
  }

  // D-07 Phase 1 (Pre-Lock, Zero Side Effects): validate worktree, prerequisites & signed recovery grant BEFORE lock!
  const { gitTop, gitDir, bound } = assertBoundWorktree(repoRoot, { repository: repo, authorityVerifier });
  if (typeof authorityVerifier.assertMutationPrerequisites === 'function') {
    authorityVerifier.assertMutationPrerequisites(gitTop, bound, { targetSubdir: normSubdir });
  }
  const verifiedGrant = authorityVerifier.verifySignedGrant(recoveryGrantEnvelope, {
    effect: 'RECOVER_PROMOTION',
    repository: repo,
    expectedPreSha,
    expectedPostSha,
    expectedTxId,
    targetSubdir: normSubdir,
  });
  const g = verifiedGrant.payload;

  // D-07 Phase 2 (Under Kernel Lock + Continuous Custody)
  const repoKey = `${repo}:${normSubdir}`;
  const lease = acquireMemoryOpLease(authorityVerifier, repoKey, { op: 'RECOVER', txId: g.tx_id });
  let continuousCustody = null;
  let recoveryCompleted = false;
  let recoveryStateTouched = false;
  try {
    continuousCustody = acquireContinuousGitCustody(gitTop, bound.binding, {
      requireIsolatedExecutor: bound.require_isolated_executor,
    });
    if (authorityVerifier.replayLedger.hasConsumedNonce(g.nonce)) {
      throw new Error(`GRANT_REPLAY_DETECTED: nonce=${g.nonce}`);
    }

    if (process.env.PSB_SIGKILL_TEST_STAGE === 'MID_RECOVERY_BEFORE_COMPLETE' && process.env.PSB_SIGKILL_TEST_MARKER_FILE) {
      fs.writeFileSync(
        process.env.PSB_SIGKILL_TEST_MARKER_FILE,
        JSON.stringify({ pid: process.pid, stage: 'MID_RECOVERY_BEFORE_COMPLETE', tx_id: g.tx_id }) + '\n'
      );
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30000);
    }

    const headRes = gitExec(gitTop, ['rev-parse', 'HEAD'], { gitDir, workTree: gitTop });
    if (!headRes.ok || !SHA_PATTERN.test(headRes.stdout)) throw new Error('GIT_HEAD_UNRESOLVED');
    const observedHead = headRes.stdout;
    if (observedHead !== expectedPreSha && observedHead !== expectedPostSha) {
      throw new Error(`RECOVERY_UNEXPECTED_HEAD: observed=${observedHead}`);
    }

    const scopedTmpIndex = path.join(gitDir, `forge-memory-tmp-index-${g.tx_id}`);
    let scopedTempIndexCleared = false;
    if (fs.existsSync(scopedTmpIndex)) {
      const st = fs.lstatSync(scopedTmpIndex);
      if (st.isFile() && !st.isSymbolicLink()) {
        recoveryStateTouched = true;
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

    // V-NX-07: Verify Git authoritative receipt consistency & deterministically reconcile committed promotion nonces into SQLite!
    const txPromotionNonce = g.tx_id.startsWith('tx-') ? g.tx_id.slice(3) : null;
    const committedNonces = [];
    const hashBySeq = new Map([[0, GENESIS_LINEAGE_SHA256]]);
    let seqWalk = 0;
    let headWalk = GENESIS_LINEAGE_SHA256;
    for (const rec of verifiedState.records || []) {
      seqWalk += 1;
      headWalk = computeLineageHead(headWalk, rec.id, rec.record_sha256);
      hashBySeq.set(seqWalk, headWalk);
      const gp = rec.authority_certificate && rec.authority_certificate.grant_payload;
      if (gp && gp.nonce && gp.grant_ref) {
        committedNonces.push({ nonce: gp.nonce, grant_ref: gp.grant_ref, effect: 'PROMOTE_MEMORY' });
      }
    }

    if (txPromotionNonce && expectedPreSha !== expectedPostSha) {
      const receiptRef = `refs/forge/memory-receipts/${txPromotionNonce}`;
      const receiptProbe = gitExec(gitTop, ['rev-parse', '--verify', '--quiet', receiptRef], { gitDir, workTree: gitTop });
      if (observedHead === expectedPostSha) {
        if (!receiptProbe.ok || receiptProbe.stdout !== expectedPostSha) {
          throw new Error(`COMMITTED_RECEIPT_REF_INCONSISTENT: ref=${receiptRef} observed_head=${observedHead}`);
        }
        if (!committedNonces.some(c => c.nonce === txPromotionNonce)) {
          throw new Error(`COMMITTED_RECORD_NONCE_MISMATCH: expected=${txPromotionNonce}`);
        }
      } else if (observedHead === expectedPreSha && receiptProbe.ok) {
        throw new Error(`ORPHANED_RECEIPT_REF_INCONSISTENT: ref=${receiptRef} points=${receiptProbe.stdout}`);
      }
    }

    const reconcileRes = authorityVerifier.replayLedger.reconcileCommittedPromotionState({
      repository: repo,
      targetSubdir: normSubdir,
      committedNonces,
      observedSeq: verifiedState.total_committed_records,
      observedHead: verifiedState.lineage_head_sha256,
      hashBySeqFn: s => hashBySeq.get(s),
    });
    if ((reconcileRes.reconciled_nonces || []).length > 0) {
      recoveryStateTouched = true;
    }

    if (
      txPromotionNonce &&
      expectedPreSha !== expectedPostSha &&
      observedHead === expectedPostSha &&
      !authorityVerifier.replayLedger.hasConsumedNonce(txPromotionNonce)
    ) {
      throw new Error(`RECOVERY_SECURITY_STATE_UNRECONCILED: missing promotion nonce ${txPromotionNonce}`);
    }

    // D-02 & R-01: Accurate, verified recovery completion semantics:
    // - Never report `recovered: true` or release `op_leases` while canonical working-tree sync remains pending!
    // - Verify actual on-disk + index blob equality on BOTH committed post-SHA and uncommitted pre-SHA paths.
    let syncedPaths = [];
    let workingTreeSynced = false;
    let resolution;
    if (g.allowed_action === 'SYNC_SCOPED_RECORD_AND_INDEX') {
      if (observedHead !== expectedPostSha) {
        throw new Error('RECOVERY_SYNC_REQUIRES_COMMITTED_POST_SHA');
      }
      continuousCustody.verifyUnchanged();
      syncedPaths = syncScopedCanonicalPaths(gitTop, expectedPreSha, observedHead, g.target_record_path, normSubdir);
      workingTreeSynced = verifyCommittedSubdirSynced(gitTop, observedHead, normSubdir);
      resolution = workingTreeSynced
        ? 'COMMITTED_HEAD_SCOPED_SYNC'
        : 'COMMITTED_HEAD_PARTIAL_SYNC_PENDING';
    } else if (observedHead === expectedPreSha) {
      workingTreeSynced = verifyCommittedSubdirSynced(gitTop, observedHead, normSubdir);
      resolution = workingTreeSynced
        ? 'UNCOMMITTED_PRE_STATE_PRESERVED'
        : 'UNCOMMITTED_PRE_STATE_SYNC_PENDING';
    } else {
      workingTreeSynced = verifyCommittedSubdirSynced(gitTop, observedHead, normSubdir);
      resolution = workingTreeSynced
        ? 'COMMITTED_HEAD_ALREADY_SYNCED'
        : 'COMMITTED_HEAD_LOCK_CLEARED_SYNC_PENDING';
    }

    continuousCustody.verifyUnchanged();
    authorityVerifier.consumeGrantNonce(g.nonce, g.grant_ref, 'RECOVER_PROMOTION');
    const recoveryComplete = workingTreeSynced === true;
    if (!recoveryComplete) {
      // Retain op_leases row (op='RECOVER', tx_id=g.tx_id) until follow-up SYNC completes working-tree alignment!
      recoveryStateTouched = true;
    }
    recoveryCompleted = recoveryComplete;

    return {
      recovered: recoveryComplete,
      recovery_complete: recoveryComplete,
      sync_pending: !workingTreeSynced,
      security_state_reconciled: true,
      working_tree_synced: workingTreeSynced,
      lease_released: recoveryComplete,
      reconciled_promotion_nonces: reconcileRes.reconciled_nonces,
      resumed_from_op: lease.resumedFromOp,
      tx_id: g.tx_id,
      resolution,
      observed_head: observedHead,
      abandoned_lock_cleared: lease.abandonedLockCleared && recoveryComplete,
      scoped_temp_index_cleared: scopedTempIndexCleared,
      synced_paths: syncedPaths,
      unrelated_worktree_untouched: true,
      lineage_head_sha256: verifiedState.lineage_head_sha256,
      trust_mode: bound.trust_mode,
      operational_authority_established: bound.operational_authority_established,
      revocation_verification_scope: bound.revocation_verification_scope,
      trust_assessment: bound.trust_assessment,
      durability_boundary: 'PROCESS_CRASH_ATOMIC_NOT_POWER_LOSS_GUARANTEED',
    };
  } finally {
    if (continuousCustody) continuousCustody.release();
    if (recoveryCompleted || (!lease.abandonedLockCleared && !recoveryStateTouched)) {
      lease.release();
    } else {
      lease.releaseKernelOnly();
    }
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

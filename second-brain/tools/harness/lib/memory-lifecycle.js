'use strict';

// Governed institutional memory lifecycle:
// - Authentic authority enforcement via server-held HMAC-signed authority host (FEI-NX-01)
// - Canonical trust derived exclusively from authenticated Git memory & seals (FEI-NX-02)
// - Recoverable transactional promotion with exclusive locking & WAL recovery (FEI-NX-04)
// - Bound repository-to-worktree & segment-by-segment symlink/junction isolation (FEI-NX-05)

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { canonicalJson, sha256 } = require('./io');
const { runGit } = require('./git');
const { scanThreats, detectSecrets, detectInvisibleUnicode } = require('./threat-scanner');
const { assertNoSymlinkPath } = require('./memory-authority');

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

function normalizedLfHash(rawText) {
  return sha256(String(rawText).replace(/\r\n/g, '\n'));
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

function assertConfinedNoSymlink(baseRoot, relPosixPath, { mustExist = true } = {}) {
  if (typeof relPosixPath !== 'string' || !relPosixPath || relPosixPath.includes('\\') || relPosixPath.includes('\0')) {
    throw new Error(`CONFINED_PATH_INVALID: ${relPosixPath}`);
  }
  const parts = relPosixPath.split('/').filter(Boolean);
  if (parts.some(p => p === '.' || p === '..' || p.toLowerCase() === '.git')) {
    throw new Error(`CONFINED_PATH_TRAVERSAL_DENIED: ${relPosixPath}`);
  }
  const rootReal = assertNoSymlinkPath(fs.realpathSync(baseRoot));
  let cur = rootReal;
  for (const part of parts) {
    cur = path.join(cur, part);
    if (!fs.existsSync(cur)) {
      if (mustExist) throw new Error(`CONFINED_PATH_MISSING: ${relPosixPath}`);
      break;
    }
    const st = fs.lstatSync(cur);
    if (st.isSymbolicLink()) {
      throw new Error(`SYMLINK_OR_JUNCTION_DENIED: ${relPosixPath}`);
    }
    // Detect Windows NTFS directory junctions or reparse redirects where realpath diverges
    const curReal = fs.realpathSync(cur);
    if (!isWithinRoot(curReal, rootReal) || curReal.toLowerCase() !== path.resolve(cur).toLowerCase()) {
      throw new Error(`SYMLINK_OR_JUNCTION_DENIED: ${relPosixPath}`);
    }
  }
  const finalPath = path.resolve(rootReal, ...parts);
  if (!isWithinRoot(finalPath, rootReal)) {
    throw new Error(`CONFINED_PATH_ESCAPE_DENIED: ${relPosixPath}`);
  }
  return finalPath;
}

function assertAllowedRepository(repository, allowedRepositories) {
  if (typeof repository !== 'string' || !REPO_PATTERN.test(repository) || repository.split('/').some(p => p === '.' || p === '..')) {
    throw new Error('INVALID_REPOSITORY');
  }
  const lower = repository.toLowerCase();
  if (Array.isArray(allowedRepositories)) {
    if (!allowedRepositories.some(r => typeof r === 'string' && r.toLowerCase() === lower)) {
      throw new Error('REPOSITORY_NOT_ALLOWED');
    }
  }
  return lower;
}

function assertBoundWorktree(repoRoot, { repository, authorityHost, allowedRepoRoots }) {
  if (typeof repoRoot !== 'string' || !repoRoot.trim()) throw new Error('REPO_ROOT_REQUIRED');
  const resolved = assertNoSymlinkPath(fs.realpathSync(path.resolve(repoRoot)));
  const top = runGit(resolved, ['rev-parse', '--show-toplevel']);
  if (!top.ok) throw new Error('TARGET_NOT_A_GIT_REPOSITORY');
  const gitTop = assertNoSymlinkPath(fs.realpathSync(path.resolve(top.stdout)));

  if (Array.isArray(allowedRepoRoots) && allowedRepoRoots.length > 0) {
    const allowed = allowedRepoRoots.map(r => fs.realpathSync(path.resolve(r)));
    if (!allowed.some(root => isWithinRoot(gitTop, root))) {
      throw new Error('GIT_TOPLEVEL_OUTSIDE_ALLOWLIST');
    }
  } else if (!authorityHost) {
    throw new Error('ALLOWED_REPO_ROOTS_NOT_CONFIGURED');
  }

  // FEI-NX-05: Authenticate exact repository identity -> authorized Git worktree binding!
  if (authorityHost) {
    const bound = authorityHost.resolveBoundWorktree(repository);
    if (bound.repo_root.toLowerCase() !== gitTop.toLowerCase()) {
      throw new Error(`REPO_WORKTREE_BINDING_MISMATCH: repository=${bound.repository} bound=${bound.repo_root} requested=${gitTop}`);
    }
    if (bound.expected_origin_url) {
      const remoteRes = runGit(gitTop, ['config', '--get', 'remote.origin.url']);
      if (!remoteRes.ok || remoteRes.stdout.trim() !== bound.expected_origin_url) {
        throw new Error('REPO_ORIGIN_URL_BINDING_MISMATCH');
      }
    }
  }
  return gitTop;
}

function atomicWriteRaw(filePath, serialized) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = path.join(path.dirname(filePath), `.${path.basename(filePath)}.${process.pid}.${crypto.randomUUID()}.tmp`);
  fs.writeFileSync(tmp, serialized, { encoding: 'utf8', flag: 'wx' });
  try {
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch {}
    throw err;
  }
  return { bytes: Buffer.byteLength(serialized, 'utf8'), sha256: normalizedLfHash(serialized) };
}

function atomicWriteJson(filePath, data) {
  return atomicWriteRaw(filePath, JSON.stringify(data, null, 2) + '\n');
}

function proposedMemoryBootstrapContract(repository) {
  return {
    status: 'MEMORY_ROOT_UNINITIALIZED',
    auto_created: false,
    repository,
    required_authority: 'MAINTAINER_OR_TECHNICAL_AUTHORITY',
    proposed_files: ['memory/README.md', 'memory/INDEX.json', 'memory/records/'],
    message: 'Target repository has no memory/ directory; explicit initialization authorization is required before canonical promotion.',
  };
}

// FEI-NX-04: Exclusive cross-process promotion lock + WAL transaction directory
function acquirePromotionLock(memoryDir) {
  const lockPath = path.join(memoryDir, '.promotion.lock');
  let fd;
  try {
    fd = fs.openSync(lockPath, 'wx', 0o600);
  } catch (err) {
    if (err.code === 'EEXIST') {
      throw new Error('PROMOTION_LOCK_CONTENTION: another memory promotion is in progress');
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

function txDirFor(memoryDir) {
  return path.join(memoryDir, '.promotion-tx');
}

function listPendingTransactions(memoryDir) {
  const dir = txDirFor(memoryDir);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter(f => f.endsWith('.tx.json')).sort().map(f => path.join(dir, f));
}

function recoverInterruptedPromotion(repoRoot, { repository, authorityHost = null, allowedRepoRoots = null, targetSubdir = 'memory' }) {
  const normSubdir = assertCanonicalTargetSubdir(targetSubdir);
  const repo = assertAllowedRepository(repository, null);
  const gitTop = assertBoundWorktree(repoRoot, { repository: repo, authorityHost, allowedRepoRoots });
  const memoryDir = assertConfinedNoSymlink(gitTop, normSubdir, { mustExist: true });

  const lock = acquirePromotionLock(memoryDir);
  try {
    const pendingFiles = listPendingTransactions(memoryDir);
    if (pendingFiles.length === 0) {
      return { recovered: false, pending_found: 0, actions: [] };
    }
    const indexPath = path.join(memoryDir, 'INDEX.json');
    const actions = [];

    for (const txFile of pendingFiles) {
      const tx = JSON.parse(fs.readFileSync(txFile, 'utf8'));
      const currentIndexHash = fs.existsSync(indexPath)
        ? normalizedLfHash(fs.readFileSync(indexPath, 'utf8'))
        : null;

      if (currentIndexHash === tx.target_index_sha256) {
        // Linearization point (INDEX.json) already committed -> ROLL FORWARD cleanup
        for (const staged of tx.staged_files || []) {
          try { fs.unlinkSync(staged); } catch {}
        }
        try { fs.unlinkSync(txFile); } catch {}
        actions.push({ tx_id: tx.tx_id, resolution: 'ROLLED_FORWARD', record_id: tx.record_id });
      } else {
        // Crashed BEFORE INDEX.json atomic swap -> ROLL BACK cleanly!
        if (tx.prior_record_path && tx.prior_record_backup_raw !== null && tx.prior_record_backup_raw !== undefined) {
          const priorAbs = assertConfinedNoSymlink(gitTop, tx.prior_record_path, { mustExist: false });
          atomicWriteRaw(priorAbs, tx.prior_record_backup_raw);
        }
        if (tx.new_record_path) {
          const newAbs = assertConfinedNoSymlink(gitTop, tx.new_record_path, { mustExist: false });
          if (fs.existsSync(newAbs)) {
            try { fs.unlinkSync(newAbs); } catch {}
          }
        }
        if (tx.prior_index_backup_raw !== null && tx.prior_index_backup_raw !== undefined) {
          atomicWriteRaw(indexPath, tx.prior_index_backup_raw);
        }
        for (const staged of tx.staged_files || []) {
          try { fs.unlinkSync(staged); } catch {}
        }
        try { fs.unlinkSync(txFile); } catch {}
        actions.push({ tx_id: tx.tx_id, resolution: 'ROLLED_BACK', record_id: tx.record_id });
      }
    }
    // Remove empty .promotion-tx dir so working tree stays clean
    const dir = txDirFor(memoryDir);
    if (fs.existsSync(dir) && fs.readdirSync(dir).length === 0) {
      try { fs.rmdirSync(dir); } catch {}
    }
    return { recovered: true, pending_found: pendingFiles.length, actions };
  } finally {
    lock.release();
  }
}

function loadRawIndex(memoryDir, repository) {
  const indexPath = path.join(memoryDir, 'INDEX.json');
  if (!fs.existsSync(indexPath)) {
    return { schema_version: 1, repository, records: [] };
  }
  const st = fs.lstatSync(indexPath);
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new Error('SYMLINK_OR_JUNCTION_DENIED: INDEX.json');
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
    grantRef,
    authorityHost,
    activeActorId = null,
    targetSubdir = 'memory',
    _faultInjectionPoint = null, // strictly for local fault-injection testing; never exposed via MCP
  } = options || {};

  // FEI-NX-01: Authentic server-held authority host is MANDATORY — no caller-supplied grant objects or booleans!
  if (!authorityHost || typeof authorityHost.verifyPromotionGrant !== 'function' || typeof authorityHost.verifySourceAttestation !== 'function') {
    throw new Error('TRUSTED_AUTHORITY_HOST_UNAVAILABLE');
  }
  if (!candidate || typeof candidate !== 'object' || !candidate.id || !candidate.source) {
    throw new Error('INVALID_CANDIDATE');
  }
  const normSubdir = assertCanonicalTargetSubdir(targetSubdir);
  const repo = assertAllowedRepository(candidate.source.repository, allowedRepositories);

  // Recompute candidate payload hash to guarantee unmodified reviewed payload
  const { payload_sha256, ...candidateBody } = candidate;
  const recomputedHash = crypto.createHash('sha256').update(JSON.stringify(candidateBody)).digest('hex');
  if (recomputedHash !== payload_sha256) {
    throw new Error('CANDIDATE_PAYLOAD_TAMPERED');
  }
  if (candidate.quarantined === true || (Array.isArray(candidate.threat_findings) && candidate.threat_findings.length > 0)) {
    throw new Error('PROMOTION_THREAT_BLOCKED');
  }

  // FEI-NX-05: Bind authenticated repository identity to exact authorized Git worktree
  const gitTop = assertBoundWorktree(repoRoot, { repository: repo, authorityHost, allowedRepoRoots });

  // Verify candidate_sha exists in the bound Git repository
  if (typeof candidate.candidate_sha !== 'string' || !SHA_PATTERN.test(candidate.candidate_sha) || /^0+$/.test(candidate.candidate_sha)) {
    throw new Error('INVALID_CANDIDATE_SHA');
  }
  const shaCheck = runGit(gitTop, ['cat-file', '-t', candidate.candidate_sha]);
  if (!shaCheck.ok || shaCheck.stdout.trim() !== 'commit') {
    throw new Error(`SOURCE_SHA_NOT_FOUND_IN_REPO: ${candidate.candidate_sha}`);
  }

  // FEI-NX-01: Independently verify source attestation & signed promotion grant bound to exact payload_sha256
  const verifiedAttestation = authorityHost.verifySourceAttestation(candidate);
  const verifiedGrant = authorityHost.verifyPromotionGrant({
    grantRef,
    candidate,
    expectedBaseSha,
    activeActorId,
  });

  // Git branch protection & exact observed base SHA check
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
  if (expectedBaseSha !== observedHead) {
    throw new Error(`STALE_BASE_SHA: expected=${expectedBaseSha} observed=${observedHead}`);
  }

  // Re-verify content safety before writing canonical Git memory
  for (const item of candidate.records || []) {
    if (detectInvisibleUnicode(item.text).length > 0) throw new Error('PROMOTION_THREAT_BLOCKED');
    if (scanThreats(item.text, 'strict').length > 0) throw new Error('PROMOTION_THREAT_BLOCKED');
    if (detectSecrets(item.text).length > 0) throw new Error('PROMOTION_CREDENTIAL_BLOCKED');
  }

  // Check canonical memory/ root exists without symlinks/junctions
  const memoryDir = assertConfinedNoSymlink(gitTop, normSubdir, { mustExist: false });
  if (!fs.existsSync(memoryDir) || !fs.statSync(memoryDir).isDirectory()) {
    return {
      promoted: false,
      canonical_memory_mutated: false,
      ...proposedMemoryBootstrapContract(repo),
    };
  }
  assertConfinedNoSymlink(gitTop, normSubdir, { mustExist: true });

  // FEI-NX-04: Exclusive lock + transactional promotion with WAL journal
  const lock = acquirePromotionLock(memoryDir);
  try {
    if (listPendingTransactions(memoryDir).length > 0) {
      throw new Error('UNRECOVERED_PROMOTION_TRANSACTION: run recoverInterruptedPromotion first');
    }

    const recordsRelDir = `${normSubdir}/records`;
    const recordsDir = assertConfinedNoSymlink(gitTop, recordsRelDir, { mustExist: false });
    if (!fs.existsSync(recordsDir)) fs.mkdirSync(recordsDir, { recursive: true });
    assertConfinedNoSymlink(gitTop, recordsRelDir, { mustExist: true });

    const indexPath = path.join(memoryDir, 'INDEX.json');
    const priorIndexRaw = fs.existsSync(indexPath) ? fs.readFileSync(indexPath, 'utf8') : null;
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
    const relPath = path.posix.join(normSubdir, 'records', `${recordId}.json`);
    if (!CANONICAL_RECORD_PATH_RE.test(relPath)) throw new Error('CANONICAL_RECORD_PATH_INVALID');
    const absPath = assertConfinedNoSymlink(gitTop, relPath, { mustExist: false });

    // Idempotent replay check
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
      const f = assertConfinedNoSymlink(gitTop, entry.path, { mustExist: true });
      activeSameSubject.push({ entry, file: f, raw: fs.readFileSync(f, 'utf8'), data: JSON.parse(fs.readFileSync(f, 'utf8')) });
    }

    let supersededRecordId = null;
    let priorTarget = null;
    if (activeSameSubject.length > 0) {
      const requestedSupersedes = candidate.supersedes_id || null;
      if (!requestedSupersedes) {
        throw new Error(`CONTRADICTORY_ACTIVE_RECORD: active record ${activeSameSubject[0].entry.id} already exists for subject ${subjectKey}; provide supersedes_id`);
      }
      priorTarget = activeSameSubject.find(x => x.entry.id === requestedSupersedes);
      if (!priorTarget) {
        throw new Error(`SUPERSESSION_TARGET_NOT_ACTIVE: ${requestedSupersedes}`);
      }
      supersededRecordId = priorTarget.entry.id;
    }

    const promotedAt = verifiedGrant.approved_at;
    const unsignedRecord = {
      schema_version: 1,
      id: recordId,
      repository: repo,
      subject_key: subjectKey,
      status: 'ACTIVE',
      trust_tier: 'APPROVED_CANONICAL',
      candidate_sha: candidate.candidate_sha,
      candidate_payload_sha256: payload_sha256,
      base_sha_at_promotion: observedHead,
      branch_at_promotion: branch,
      source: candidate.source,
      source_attestation: {
        attestation_ref: verifiedAttestation.attestation_ref,
        verified_at: verifiedAttestation.verified_at,
        verifier: verifiedAttestation.verifier,
        payload_sha256: verifiedAttestation.payload_sha256,
        git_object_type: 'commit',
      },
      supersedes_id: supersededRecordId,
      superseded_by: null,
      authority_grant: {
        grant_ref: verifiedGrant.grant_ref,
        reviewer_id: verifiedGrant.reviewer_id,
        author_id: verifiedGrant.author_id,
        decision: 'APPROVED',
        approved_at: promotedAt,
      },
      records: promotedRecords,
      promoted_at: promotedAt,
    };
    const canonicalRecord = {
      ...unsignedRecord,
      promotion_seal_mac: authorityHost.sealPromotedRecord(unsignedRecord),
    };
    const newRecordRaw = JSON.stringify(canonicalRecord, null, 2) + '\n';
    const newRecordSha = normalizedLfHash(newRecordRaw);
    const newRecordBytes = Buffer.byteLength(newRecordRaw, 'utf8');

    // Prepare updated prior record if superseding (with refreshed promotion seal!)
    let updatedPriorRaw = null;
    let updatedPriorSha = null;
    let updatedPriorBytes = null;
    if (priorTarget) {
      const { promotion_seal_mac: _oldSeal, ...priorWithoutSeal } = priorTarget.data;
      const updatedUnsignedPrior = {
        ...priorWithoutSeal,
        status: 'SUPERSEDED',
        superseded_by: recordId,
        superseded_at: promotedAt,
      };
      const updatedPrior = {
        ...updatedUnsignedPrior,
        promotion_seal_mac: authorityHost.sealPromotedRecord(updatedUnsignedPrior),
      };
      updatedPriorRaw = JSON.stringify(updatedPrior, null, 2) + '\n';
      updatedPriorSha = normalizedLfHash(updatedPriorRaw);
      updatedPriorBytes = Buffer.byteLength(updatedPriorRaw, 'utf8');
    }

    // Prepare updated INDEX.json in memory
    const nextIndex = JSON.parse(JSON.stringify(index));
    if (priorTarget) {
      const idxEntry = nextIndex.records.find(r => r.id === supersededRecordId);
      idxEntry.status = 'SUPERSEDED';
      idxEntry.superseded_by = recordId;
      idxEntry.sha256 = updatedPriorSha;
      idxEntry.bytes = updatedPriorBytes;
    }
    nextIndex.records.push({
      id: recordId,
      subject_key: subjectKey,
      status: 'ACTIVE',
      superseded_by: null,
      supersedes_id: supersededRecordId,
      candidate_sha: candidate.candidate_sha,
      path: relPath,
      sha256: newRecordSha,
      bytes: newRecordBytes,
      promoted_at: promotedAt,
    });
    nextIndex.records.sort((a, b) => a.id.localeCompare(b.id));
    nextIndex.updated_at = promotedAt;
    const nextIndexRaw = JSON.stringify(nextIndex, null, 2) + '\n';
    const nextIndexSha = normalizedLfHash(nextIndexRaw);

    // PHASE 1: PREPARE transactional WAL journal
    const txDir = txDirFor(memoryDir);
    fs.mkdirSync(txDir, { recursive: true, mode: 0o700 });
    const txId = `tx-${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const txFile = path.join(txDir, `${txId}.tx.json`);
    const stagedNew = path.join(txDir, `${txId}.new.json`);
    const stagedIndex = path.join(txDir, `${txId}.index.json`);
    const stagedFiles = [stagedNew, stagedIndex];
    fs.writeFileSync(stagedNew, newRecordRaw, { encoding: 'utf8', flag: 'wx' });
    fs.writeFileSync(stagedIndex, nextIndexRaw, { encoding: 'utf8', flag: 'wx' });
    let stagedPrior = null;
    if (updatedPriorRaw !== null) {
      stagedPrior = path.join(txDir, `${txId}.prior.json`);
      fs.writeFileSync(stagedPrior, updatedPriorRaw, { encoding: 'utf8', flag: 'wx' });
      stagedFiles.push(stagedPrior);
    }

    const txRecord = {
      tx_id: txId,
      state: 'PREPARED',
      record_id: recordId,
      new_record_path: relPath,
      prior_record_path: priorTarget ? priorTarget.entry.path : null,
      prior_record_backup_raw: priorTarget ? priorTarget.raw : null,
      prior_index_backup_raw: priorIndexRaw,
      target_index_sha256: nextIndexSha,
      staged_files: stagedFiles,
      created_at: new Date().toISOString(),
    };
    atomicWriteJson(txFile, txRecord);

    if (_faultInjectionPoint === 'AFTER_PREPARE') {
      throw new Error('INJECTED_CRASH_AFTER_PREPARE');
    }

    // PHASE 2: APPLY record files before atomic INDEX.json linearization point
    if (priorTarget && updatedPriorRaw !== null) {
      atomicWriteRaw(priorTarget.file, updatedPriorRaw);
      if (_faultInjectionPoint === 'AFTER_PRIOR_UPDATE') {
        throw new Error('INJECTED_CRASH_AFTER_PRIOR_UPDATE');
      }
    }
    atomicWriteRaw(absPath, newRecordRaw);
    if (_faultInjectionPoint === 'AFTER_NEW_RECORD_WRITE') {
      throw new Error('INJECTED_CRASH_AFTER_NEW_RECORD_WRITE');
    }

    // COMMIT LINEARIZATION POINT: atomic rename of INDEX.json
    atomicWriteRaw(indexPath, nextIndexRaw);
    if (_faultInjectionPoint === 'AFTER_INDEX_COMMIT') {
      throw new Error('INJECTED_CRASH_AFTER_INDEX_COMMIT');
    }

    // PHASE 3: CLEANUP committed WAL journal
    for (const sf of stagedFiles) {
      try { fs.unlinkSync(sf); } catch {}
    }
    try { fs.unlinkSync(txFile); } catch {}
    if (fs.existsSync(txDir) && fs.readdirSync(txDir).length === 0) {
      try { fs.rmdirSync(txDir); } catch {}
    }

    return {
      promoted: true,
      created: true,
      idempotent_replay: false,
      canonical_memory_mutated: true,
      superseded_record_id: supersededRecordId,
      record: canonicalRecord,
      path: relPath,
      record_sha256: newRecordSha,
      index_sha256: nextIndexSha,
      branch,
      base_sha: observedHead,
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

function loadApprovedRepositoryMemory(repoRoot, {
  repository,
  authorityHost = null,
  allowedRepoRoots = null,
  includeSuperseded = false,
  targetSubdir = 'memory',
  requirePromotionSeal = Boolean(authorityHost),
}) {
  const normSubdir = assertCanonicalTargetSubdir(targetSubdir);
  const repo = assertAllowedRepository(repository, null);
  const gitTop = assertBoundWorktree(repoRoot, { repository: repo, authorityHost, allowedRepoRoots });
  const memoryDir = assertConfinedNoSymlink(gitTop, normSubdir, { mustExist: false });
  if (!fs.existsSync(memoryDir)) {
    return {
      status: 'EMPTY',
      repository: repo,
      observed_head: null,
      records: [],
      record_count: 0,
      superseded_count: 0,
      stale_count: 0,
      integrity_verified: true,
    };
  }
  assertConfinedNoSymlink(gitTop, normSubdir, { mustExist: true });

  // FEI-NX-04: Never treat a partially committed transaction as authoritative memory
  if (listPendingTransactions(memoryDir).length > 0) {
    throw new Error('UNRECOVERED_PROMOTION_TRANSACTION: partial promotion detected; recovery required');
  }

  const indexPath = path.join(memoryDir, 'INDEX.json');
  if (!fs.existsSync(indexPath)) {
    return {
      status: 'EMPTY',
      repository: repo,
      observed_head: null,
      records: [],
      record_count: 0,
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
    if (typeof entry.path !== 'string' || !CANONICAL_RECORD_PATH_RE.test(entry.path)) {
      throw new Error(`CANONICAL_INDEX_PATH_INVALID: ${entry.path}`);
    }
    const absPath = assertConfinedNoSymlink(gitTop, entry.path, { mustExist: true });
    const raw = fs.readFileSync(absPath, 'utf8');
    if (normalizedLfHash(raw) !== entry.sha256) {
      throw new Error(`MEMORY_RECORD_TAMPERED: ${entry.path}`);
    }
    const parsed = JSON.parse(raw);
    if (String(parsed.repository || '').toLowerCase() !== repo) {
      throw new Error(`CROSS_REPO_MEMORY_LEAK: ${entry.path}`);
    }
    // FEI-NX-02: Verify authenticated promotion evidence on every canonical record
    const grant = parsed.authority_grant;
    const att = parsed.source_attestation;
    if (
      !grant ||
      grant.decision !== 'APPROVED' ||
      !grant.grant_ref ||
      !grant.reviewer_id ||
      !grant.author_id ||
      grant.reviewer_id.toLowerCase() === grant.author_id.toLowerCase() ||
      !att ||
      !att.attestation_ref
    ) {
      throw new Error(`UNAUTHENTICATED_CANONICAL_RECORD: ${entry.path}`);
    }
    if (requirePromotionSeal) {
      if (!authorityHost || !authorityHost.verifyPromotedRecordSeal(parsed)) {
        throw new Error(`CANONICAL_PROMOTION_SEAL_INVALID: ${entry.path}`);
      }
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
      _canonical_provenance: 'VERIFIED_GIT_MEMORY',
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
    promotion_seals_verified: Boolean(requirePromotionSeal),
    records,
  };
}

function backfillSelectedIssues(items, { captureFn, stateDirectory, allowedRepositories, authenticatedActorId = null, maxItems = 25 }) {
  if (!Array.isArray(items) || items.length === 0) throw new Error('BACKFILL_ITEMS_REQUIRED');
  if (items.length > maxItems) throw new Error(`BACKFILL_BOUND_EXCEEDED: max ${maxItems} items per controlled run`);
  const results = [];
  let created = 0;
  let reused = 0;
  let failed = 0;
  for (const item of items) {
    try {
      const res = captureFn(item, { stateDirectory, allowedRepositories, authenticatedActorId });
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
  assertCanonicalTargetSubdir,
  assertConfinedNoSymlink,
  assertBoundWorktree,
  promoteMemoryCandidate,
  recoverInterruptedPromotion,
  rejectMemoryCandidate,
  loadApprovedRepositoryMemory,
  backfillSelectedIssues,
  proposedMemoryBootstrapContract,
};

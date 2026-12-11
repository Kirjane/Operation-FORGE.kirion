'use strict';

// Asymmetric Ed25519 Authority Verification, Isolated Root Trust Anchor, Held-FD Metadata Custody,
// and Shared Transactional SQLite WAL Replay Store (CR-01/02 preserved; IV-NX-01/02/03/05/06/07).
//
// VERIFICATION-ONLY MODULE (CR-01): holds ZERO private-key signing or keygen routines.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { sha256 } = require('./io');
const {
  DOMAIN_TAGS,
  canonicalSerialize,
  parseStrictJson,
  domainSeparatedPayloadBytes,
} = require('./canonical-json');
const { createReplayLedger } = require('./replay-ledger');

const HEX64 = /^[a-f0-9]{64}$/;
const HEX128 = /^[a-f0-9]{128}$/;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const NONCE_RE = /^[A-Za-z0-9._-]{16,128}$/;
const ACTOR_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{1,127}$/;

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_P = (1n << 255n) - 19n;
const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;

function modPow(base, exp, mod) {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

const ED25519_D = ((-121665n * modPow(121666n, ED25519_P - 2n, ED25519_P)) % ED25519_P + ED25519_P) % ED25519_P;

const SMALL_ORDER_POINT_HEX = new Set([
  '0100000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000080',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
]);

const DANGEROUS_GIT_CONFIG_RE = /^\s*(?:fsmonitor|hooksPath|sshCommand|gitProxy|pager|editor|uploadpack|receivepack|credential\.helper|ext\.allow|\[include(?:If)?\b)/im;

function bytesToLittleEndianBigInt(buf) {
  let val = 0n;
  for (let i = buf.length - 1; i >= 0; i -= 1) {
    val = (val << 8n) | BigInt(buf[i]);
  }
  return val;
}

function validateCanonicalCurvePoint(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw new Error('ED25519_POINT_LENGTH_INVALID');
  }
  const hex = raw32.toString('hex');
  if (SMALL_ORDER_POINT_HEX.has(hex)) {
    throw new Error('ED25519_SMALL_ORDER_OR_IDENTITY_POINT_REJECTED');
  }
  const val = bytesToLittleEndianBigInt(raw32);
  const y = val & ((1n << 255n) - 1n);
  const sign = val >> 255n;
  if (y >= ED25519_P) {
    throw new Error('ED25519_NON_CANONICAL_FIELD_ENCODING');
  }
  const denom = (ED25519_D * y * y + 1n) % ED25519_P;
  if (denom === 0n) throw new Error('ED25519_INVALID_CURVE_POINT');
  const y2m1 = ((y * y - 1n) % ED25519_P + ED25519_P) % ED25519_P;
  const x2 = (y2m1 * modPow(denom, ED25519_P - 2n, ED25519_P)) % ED25519_P;
  if (x2 === 0n) {
    if (sign !== 0n) throw new Error('ED25519_NON_CANONICAL_ZERO_SIGN_BIT');
    return;
  }
  if (modPow(x2, (ED25519_P - 1n) >> 1n, ED25519_P) !== 1n) {
    throw new Error('ED25519_OFF_CURVE_POINT_REJECTED');
  }
}

function validateEd25519PublicKeyHex(publicKeyHex) {
  if (typeof publicKeyHex !== 'string' || !HEX64.test(publicKeyHex)) {
    throw new Error('ED25519_PUBLIC_KEY_FORMAT_INVALID');
  }
  const raw = Buffer.from(publicKeyHex, 'hex');
  validateCanonicalCurvePoint(raw);
  const der = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  const keyObj = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  return { raw, keyObj };
}

function publicKeyFingerprintSha256(publicKeyHex) {
  const { raw } = validateEd25519PublicKeyHex(publicKeyHex);
  return crypto.createHash('sha256').update(raw).digest('hex');
}

function validateEd25519SignatureBytes(sig64) {
  if (!Buffer.isBuffer(sig64) || sig64.length !== 64) {
    throw new Error('ED25519_SIGNATURE_LENGTH_INVALID');
  }
  validateCanonicalCurvePoint(sig64.subarray(0, 32));
  const s = bytesToLittleEndianBigInt(sig64.subarray(32, 64));
  if (s >= ED25519_L) {
    throw new Error('ED25519_NON_CANONICAL_SCALAR_REJECTED');
  }
}

function verifyEd25519Bytes(messageBuf, signature64, public32) {
  try {
    validateCanonicalCurvePoint(public32);
    validateEd25519SignatureBytes(signature64);
    const der = Buffer.concat([ED25519_SPKI_PREFIX, public32]);
    const pub = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    return crypto.verify(null, messageBuf, pub, signature64);
  } catch {
    return false;
  }
}

function verifyDomainPayloadEd25519(domainTag, payload, signatureHex, publicKeyHex) {
  if (typeof signatureHex !== 'string' || !HEX128.test(signatureHex)) return false;
  if (typeof publicKeyHex !== 'string' || !HEX64.test(publicKeyHex)) return false;
  try {
    const { raw } = validateEd25519PublicKeyHex(publicKeyHex);
    const sig = Buffer.from(signatureHex, 'hex');
    const msg = domainSeparatedPayloadBytes(domainTag, payload);
    return verifyEd25519Bytes(msg, sig, raw);
  } catch {
    return false;
  }
}

function pathsEqualPlatform(a, b) {
  const normA = path.resolve(a);
  const normB = path.resolve(b);
  if (process.platform === 'win32') {
    return normA.toLowerCase() === normB.toLowerCase();
  }
  return normA === normB;
}

// V-NX-01: Full ancestor-chain OS custody check from filesystem root '/' down to target file.
// Never classifies operational authority as established if ANY ancestor is owned by or writable by
// the executor, group/world-writable, a symlink, or if the executor runs as root (uid/euid === 0).
function classifyAnchorAncestorIsolation(safePath) {
  if (process.platform === 'win32' || typeof process.geteuid !== 'function') {
    return { status: 'FIXTURE_SHARED_UID_NON_OPERATIONAL', failing_ancestor: 'non_posix_platform' };
  }
  const euid = process.geteuid();
  const uid = typeof process.getuid === 'function' ? process.getuid() : euid;
  if (euid === 0 || uid === 0) {
    return { status: 'FIXTURE_SHARED_UID_NON_OPERATIONAL', failing_ancestor: 'executor_running_as_root' };
  }

  const parsed = path.parse(safePath);
  const rel = safePath.slice(parsed.root.length);
  const parts = rel.split(path.sep).filter(Boolean);
  const segments = [parsed.root];
  let cur = parsed.root;
  for (const part of parts) {
    cur = path.join(cur, part);
    segments.push(cur);
  }

  for (const seg of segments) {
    const st = fs.lstatSync(seg);
    if (st.isSymbolicLink()) {
      return { status: 'FIXTURE_SHARED_UID_NON_OPERATIONAL', failing_ancestor: `symlink:${seg}` };
    }
    if (st.uid === euid || st.uid === uid) {
      return { status: 'FIXTURE_SHARED_UID_NON_OPERATIONAL', failing_ancestor: `executor_owned:${seg}` };
    }
    if ((st.mode & 0o022) !== 0) {
      return { status: 'FIXTURE_SHARED_UID_NON_OPERATIONAL', failing_ancestor: `group_or_world_writable:${seg}` };
    }
    if (isPathWritableByCurrentProcess(seg)) {
      return { status: 'FIXTURE_SHARED_UID_NON_OPERATIONAL', failing_ancestor: `effectively_writable:${seg}` };
    }
  }

  return { status: 'ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID', failing_ancestor: null };
}

// V-NX-05: Explicit source-level executor confinement validation (separates code checks from OS UID prerequisites).
function verifyExecutorConfinement(repoRoot, { requireIsolatedExecutor = false } = {}) {
  if (process.platform === 'win32' || typeof process.geteuid !== 'function') {
    const res = {
      status: 'FIXTURE_UNISOLATED_NON_OPERATIONAL',
      isolated: false,
      detail: 'non_posix_platform',
    };
    if (requireIsolatedExecutor) {
      throw new Error(`OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED: ${res.detail}`);
    }
    return res;
  }

  const euid = process.geteuid();
  const uid = typeof process.getuid === 'function' ? process.getuid() : euid;
  if (euid === 0 || uid === 0) {
    const res = {
      status: 'FIXTURE_UNISOLATED_NON_OPERATIONAL',
      isolated: false,
      detail: 'executor_running_as_root_uid_0',
    };
    if (requireIsolatedExecutor) {
      throw new Error(`OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED: ${res.detail}`);
    }
    return res;
  }

  const custody = inspectGitMetadataCustody(repoRoot);
  const protectedPaths = [
    custody.repo_root,
    custody.git_dir,
    path.join(custody.git_dir, 'config'),
    path.join(custody.git_dir, 'refs'),
    path.join(custody.git_dir, 'objects'),
  ];
  const hooksDir = path.join(custody.git_dir, 'hooks');
  if (fs.existsSync(hooksDir)) protectedPaths.push(hooksDir);

  for (const p of protectedPaths) {
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink() || st.uid !== euid || (st.mode & 0o077) !== 0) {
      const detail = `exclusive_0700_0600_owner_violation:${p}:uid=${st.uid}:euid=${euid}:mode=${(st.mode & 0o777).toString(8)}`;
      if (requireIsolatedExecutor) {
        throw new Error(`OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED: ${detail}`);
      }
      return { status: 'FIXTURE_UNISOLATED_NON_OPERATIONAL', isolated: false, detail };
    }
  }

  // Verify every ancestor of repo_root up to '/' is non-symlink, owned by root or executor, and non-group/world-writable!
  const parsed = path.parse(custody.repo_root);
  const parentRel = path.dirname(custody.repo_root).slice(parsed.root.length);
  const parts = parentRel.split(path.sep).filter(Boolean);
  let cur = parsed.root;
  const ancestors = [parsed.root];
  for (const part of parts) {
    cur = path.join(cur, part);
    ancestors.push(cur);
  }
  for (const anc of ancestors) {
    const st = fs.lstatSync(anc);
    if (st.isSymbolicLink() || (st.mode & 0o022) !== 0 || (st.uid !== 0 && st.uid !== euid)) {
      const detail = `unsafe_repo_ancestor:${anc}:uid=${st.uid}:mode=${(st.mode & 0o777).toString(8)}`;
      if (requireIsolatedExecutor) {
        throw new Error(`OPERATIONAL_EXECUTOR_CONFINEMENT_UNSATISFIED: ${detail}`);
      }
      return { status: 'FIXTURE_UNISOLATED_NON_OPERATIONAL', isolated: false, detail };
    }
  }

  return { status: 'EXCLUSIVE_UID_ISOLATED_WORKSPACE', isolated: true, detail: null };
}

function statPathCustody(targetPath) {
  const st = fs.lstatSync(targetPath, { bigint: true });
  if (st.isSymbolicLink()) {
    throw new Error(`SYMLINK_OR_JUNCTION_DENIED: ${targetPath}`);
  }
  return {
    dev: st.dev.toString(),
    ino: st.ino.toString(),
    uid: Number(st.uid),
    nlink: Number(st.nlink),
    mode: Number(st.mode),
    isDirectory: st.isDirectory(),
    isFile: st.isFile(),
  };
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

function readAllFdBuffer(fd, maxBytes = 8 * 1024 * 1024) {
  const st = fs.fstatSync(fd);
  if (!st.isFile() || st.size > maxBytes) {
    throw new Error('CUSTODY_FILE_INVALID');
  }
  const buf = Buffer.alloc(st.size);
  let offset = 0;
  while (offset < st.size) {
    const n = fs.readSync(fd, buf, offset, st.size - offset, offset);
    if (n <= 0) break;
    offset += n;
  }
  return buf.subarray(0, offset);
}

function readAllFdUtf8(fd, maxBytes = 8 * 1024 * 1024) {
  return readAllFdBuffer(fd, maxBytes).toString('utf8');
}

function openNoFollowReadBuffer(filePath, { maxBytes = 8 * 1024 * 1024, requireSingleLink = false } = {}) {
  const safe = assertNoSymlinkPath(filePath);
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(safe, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > maxBytes) {
      throw new Error(`CUSTODY_FILE_INVALID: ${safe}`);
    }
    if (requireSingleLink && st.nlink !== 1) {
      throw new Error(`HARDLINK_FILE_DENIED: ${safe}`);
    }
    return readAllFdBuffer(fd, maxBytes);
  } finally {
    fs.closeSync(fd);
  }
}

function openNoFollowReadUtf8(filePath, { maxBytes = 8 * 1024 * 1024, requireSingleLink = false } = {}) {
  return openNoFollowReadBuffer(filePath, { maxBytes, requireSingleLink }).toString('utf8');
}

function isPathWritableByCurrentProcess(targetPath) {
  try {
    fs.accessSync(targetPath, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function checkHooksClean(hooksPath) {
  if (!fs.existsSync(hooksPath)) return null;
  const hSt = statPathCustody(hooksPath);
  if (!hSt.isDirectory) throw new Error('GIT_HOOKS_CUSTODY_INVALID');
  for (const name of fs.readdirSync(hooksPath)) {
    if (!name.endsWith('.sample')) {
      throw new Error(`LOCAL_REPOSITORY_HOOKS_UNQUALIFIED: active hook ${name}`);
    }
  }
  return hSt;
}

// IV-NX-05: Complete Git metadata custody inspection (including config SHA-256 & hooks cleanliness)
function inspectGitMetadataCustody(repoRoot) {
  const safeRoot = assertNoSymlinkPath(repoRoot);
  const rootSt = statPathCustody(safeRoot);
  if (!rootSt.isDirectory) throw new Error('REPO_WORKTREE_NOT_DIRECTORY');

  const gitEntryPath = path.join(safeRoot, '.git');
  const gitSt = statPathCustody(gitEntryPath);
  let gitDirPath = gitEntryPath;
  if (gitSt.isFile) {
    const raw = openNoFollowReadUtf8(gitEntryPath, { maxBytes: 4096, requireSingleLink: true }).trim();
    const m = /^gitdir:\s*(.+)$/.exec(raw);
    if (!m) throw new Error('GIT_WORKTREE_POINTER_INVALID');
    gitDirPath = assertNoSymlinkPath(path.resolve(safeRoot, m[1].trim()));
  }
  const gitDirSt = statPathCustody(gitDirPath);
  if (!gitDirSt.isDirectory) throw new Error('GIT_DIR_NOT_DIRECTORY');

  const configPath = path.join(gitDirPath, 'config');
  const refsPath = path.join(gitDirPath, 'refs');
  const objectsPath = path.join(gitDirPath, 'objects');
  const headPath = path.join(gitDirPath, 'HEAD');
  const hooksPath = path.join(gitDirPath, 'hooks');

  const configSt = statPathCustody(configPath);
  const refsSt = statPathCustody(refsPath);
  const objectsSt = statPathCustody(objectsPath);
  const headSt = statPathCustody(headPath);
  const hooksSt = checkHooksClean(hooksPath);

  if (!configSt.isFile || configSt.nlink !== 1) throw new Error('GIT_CONFIG_CUSTODY_INVALID');
  if (!refsSt.isDirectory) throw new Error('GIT_REFS_CUSTODY_INVALID');
  if (!objectsSt.isDirectory) throw new Error('GIT_OBJECTS_CUSTODY_INVALID');
  if (!headSt.isFile) throw new Error('GIT_HEAD_CUSTODY_INVALID');

  const configBuf = openNoFollowReadBuffer(configPath, { maxBytes: 256 * 1024, requireSingleLink: true });
  const configRaw = configBuf.toString('utf8');
  if (DANGEROUS_GIT_CONFIG_RE.test(configRaw)) {
    throw new Error('GIT_CONFIG_DANGEROUS_DIRECTIVE_DENIED');
  }
  const configSha256 = crypto.createHash('sha256').update(configBuf).digest('hex');

  return Object.freeze({
    repo_root: safeRoot,
    git_dir: gitDirPath,
    dev: rootSt.dev,
    ino: rootSt.ino,
    root_uid: rootSt.uid,
    root_mode: rootSt.mode,
    git_dir_dev: gitDirSt.dev,
    git_dir_ino: gitDirSt.ino,
    git_dir_uid: gitDirSt.uid,
    git_dir_mode: gitDirSt.mode,
    config_ino: configSt.ino,
    config_sha256: configSha256,
    refs_ino: refsSt.ino,
    objects_ino: objectsSt.ino,
    head_ino: headSt.ino,
    hooks_ino: hooksSt ? hooksSt.ino : null,
  });
}

// IV-NX-05: Continuous held-FD Git metadata custody handle held across the ENTIRE governed effect!
function acquireContinuousGitCustody(repoRoot, expectedCustody, { requireIsolatedExecutor = false } = {}) {
  const initial = inspectGitMetadataCustody(repoRoot);
  if (requireIsolatedExecutor) {
    verifyExecutorConfinement(repoRoot, { requireIsolatedExecutor: true });
  }

  const fds = [];
  const openPinned = (targetPath, isDir) => {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (isDir && fs.constants.O_DIRECTORY ? fs.constants.O_DIRECTORY : 0);
    const fd = fs.openSync(targetPath, flags);
    fds.push(fd);
    return fd;
  };

  let rootFd = null;
  let gitDirFd = null;
  let configFd = null;
  let refsFd = null;
  let objectsFd = null;
  let hooksFd = null;
  const hooksPath = path.join(initial.git_dir, 'hooks');

  try {
    configFd = openPinned(path.join(initial.git_dir, 'config'), false);
    if (process.platform !== 'win32') {
      rootFd = openPinned(initial.repo_root, true);
      gitDirFd = openPinned(initial.git_dir, true);
      refsFd = openPinned(path.join(initial.git_dir, 'refs'), true);
      objectsFd = openPinned(path.join(initial.git_dir, 'objects'), true);
      if (fs.existsSync(hooksPath)) {
        hooksFd = openPinned(hooksPath, true);
      }
    }
  } catch (err) {
    for (const fd of fds) { try { fs.closeSync(fd); } catch {} }
    throw err;
  }

  function verifyUnchanged() {
    const live = inspectGitMetadataCustody(repoRoot);
    if (
      live.dev !== initial.dev ||
      live.ino !== initial.ino ||
      live.git_dir_ino !== initial.git_dir_ino ||
      live.config_ino !== initial.config_ino ||
      live.config_sha256 !== initial.config_sha256 ||
      live.refs_ino !== initial.refs_ino ||
      live.objects_ino !== initial.objects_ino ||
      live.hooks_ino !== initial.hooks_ino
    ) {
      throw new Error('CONTINUOUS_GIT_METADATA_CUSTODY_VIOLATED');
    }
    const cfgFdSt = fs.fstatSync(configFd, { bigint: true });
    if (cfgFdSt.ino.toString() !== initial.config_ino) {
      throw new Error('CONTINUOUS_GIT_METADATA_CUSTODY_VIOLATED');
    }
    if (rootFd !== null) {
      const rSt = fs.fstatSync(rootFd, { bigint: true });
      const gSt = fs.fstatSync(gitDirFd, { bigint: true });
      const refSt = fs.fstatSync(refsFd, { bigint: true });
      const objSt = fs.fstatSync(objectsFd, { bigint: true });
      if (
        rSt.ino.toString() !== initial.ino ||
        gSt.ino.toString() !== initial.git_dir_ino ||
        refSt.ino.toString() !== initial.refs_ino ||
        objSt.ino.toString() !== initial.objects_ino
      ) {
        throw new Error('CONTINUOUS_GIT_METADATA_CUSTODY_VIOLATED');
      }
      if (hooksFd !== null) {
        const hSt = fs.fstatSync(hooksFd, { bigint: true });
        if (hSt.ino.toString() !== initial.hooks_ino) {
          throw new Error('CONTINUOUS_GIT_METADATA_CUSTODY_VIOLATED');
        }
      }
    }
    if (expectedCustody && expectedCustody.expected_config_sha256 && live.config_sha256 !== expectedCustody.expected_config_sha256) {
      throw new Error('GIT_CONFIG_DIGEST_CUSTODY_MISMATCH');
    }
  }

  function release() {
    for (const fd of fds) {
      try { fs.closeSync(fd); } catch {}
    }
    fds.length = 0;
  }

  return Object.freeze({ initial, verifyUnchanged, release });
}

function validateEnrolledKeysAndSeparation(bundle, rootPublicKeyHex) {
  const keys = Array.isArray(bundle.keys) ? bundle.keys : [];
  if (keys.length === 0) throw new Error('TRUST_BUNDLE_NO_KEYS');
  const seenKeyIds = new Set();
  const seenPubKeys = new Map();
  for (const k of keys) {
    if (!k || typeof k !== 'object') throw new Error('KEY_ENTRY_INVALID');
    if (typeof k.key_id !== 'string' || !k.key_id.trim()) throw new Error('KEY_ID_INVALID');
    if (typeof k.actor_id !== 'string' || !ACTOR_RE.test(k.actor_id)) throw new Error('KEY_ACTOR_INVALID');
    if (!Array.isArray(k.roles) || k.roles.length === 0) throw new Error('KEY_ROLES_INVALID');
    if (seenKeyIds.has(k.key_id)) throw new Error(`DUPLICATE_KEY_ID: ${k.key_id}`);
    seenKeyIds.add(k.key_id);

    validateEd25519PublicKeyHex(k.public_key_hex);
    if (k.public_key_hex === rootPublicKeyHex) {
      throw new Error(`ROOT_KEY_REUSE_DENIED: ${k.key_id}`);
    }
    if (seenPubKeys.has(k.public_key_hex)) {
      throw new Error(`DUPLICATE_PUBLIC_KEY_MATERIAL: ${k.key_id} aliases ${seenPubKeys.get(k.public_key_hex).key_id}`);
    }
    const roleSet = new Set(k.roles);
    if (roleSet.has('AuthorityIssuer') && roleSet.has('Reviewer')) {
      throw new Error(`CONFLICTING_KEY_ROLES: ${k.key_id}`);
    }
    if (roleSet.has('CodeWriter') && (roleSet.has('AuthorityIssuer') || roleSet.has('Reviewer') || roleSet.has('SourceAttester'))) {
      throw new Error(`CONFLICTING_KEY_ROLES: ${k.key_id}`);
    }
    seenPubKeys.set(k.public_key_hex, { key_id: k.key_id, actor_id: k.actor_id, roles: roleSet });
  }
}

function computeRevocationListHash(bundle) {
  return sha256(canonicalSerialize({
    revoked_actors: [...new Set((bundle.revoked_actors || []).map(a => String(a).toLowerCase()))].sort(),
    revoked_grants: [...new Set(bundle.revoked_grants || [])].sort(),
    revoked_keys: [...new Set(bundle.revoked_keys || [])].sort(),
    revoked_nonces: [...new Set(bundle.revoked_nonces || [])].sort(),
    revoked_records: [...new Set(bundle.revoked_records || [])].sort(),
  }));
}

function expectedDeterministicSourceUrl(repository, issue, comment) {
  return `https://github.com/${String(repository).toLowerCase()}/issues/${issue}#issuecomment-${comment}`;
}

function createMemoryAuthorityVerifier({
  rootTrustAnchorFile,
  trustBundleFile,
  stateDirectory,
  freshnessReferenceFile = null,
  requireOperationalAuthority = false,
  allowFixtureTrust = false,
}) {
  if (typeof rootTrustAnchorFile !== 'string' || !rootTrustAnchorFile.trim()) {
    throw new Error('ROOT_TRUST_ANCHOR_FILE_REQUIRED');
  }
  if (typeof trustBundleFile !== 'string' || !trustBundleFile.trim()) {
    throw new Error('TRUST_BUNDLE_FILE_REQUIRED');
  }
  if (typeof stateDirectory !== 'string' || !stateDirectory.trim()) {
    throw new Error('AUTHORITY_LEDGER_STATE_DIR_REQUIRED');
  }
  const safeAnchorPath = assertNoSymlinkPath(rootTrustAnchorFile);
  const safeBundlePath = assertNoSymlinkPath(trustBundleFile);
  const safeFreshnessRefPath = freshnessReferenceFile ? assertNoSymlinkPath(freshnessReferenceFile) : null;
  const replayLedger = createReplayLedger(stateDirectory);

  // V-NX-01: Root Trust Anchor with full '/' -> leaf ancestor-chain OS isolation check
  function loadVerifiedRootAnchor() {
    const safe = assertNoSymlinkPath(safeAnchorPath);
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(safe, flags);
    let raw;
    let st;
    try {
      st = fs.fstatSync(fd);
      if (!st.isFile() || st.nlink !== 1) throw new Error('ROOT_TRUST_ANCHOR_CUSTODY_INVALID');
      raw = readAllFdUtf8(fd, 256 * 1024);
    } finally {
      fs.closeSync(fd);
    }

    const isolation = classifyAnchorAncestorIsolation(safe);
    const trustAnchorIsolation = isolation.status;
    if (
      process.platform !== 'win32' &&
      trustAnchorIsolation !== 'ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID' &&
      (st.mode & 0o077) !== 0
    ) {
      throw new Error(`ROOT_TRUST_ANCHOR_PERMISSIONS_UNSAFE: mode=${(st.mode & 0o777).toString(8)}`);
    }

    const anchor = parseStrictJson(raw);
    if (!anchor || anchor.version !== 3) {
      throw new Error('ROOT_TRUST_ANCHOR_VERSION_INVALID');
    }
    if (!Number.isSafeInteger(anchor.minimum_policy_epoch) || anchor.minimum_policy_epoch < 1) {
      throw new Error('ROOT_TRUST_ANCHOR_EPOCH_INVALID');
    }
    const maxFreshnessWindowMs = Number.isSafeInteger(anchor.max_freshness_window_ms) && anchor.max_freshness_window_ms > 0
      ? anchor.max_freshness_window_ms
      : 15 * 60 * 1000;
    const opFps = Array.isArray(anchor.operational_root_fingerprints) ? anchor.operational_root_fingerprints : [];
    const fixFps = Array.isArray(anchor.fixture_root_fingerprints) ? anchor.fixture_root_fingerprints : [];
    for (const fp of [...opFps, ...fixFps]) {
      if (typeof fp !== 'string' || !HEX64.test(fp)) {
        throw new Error('ROOT_TRUST_ANCHOR_FINGERPRINT_INVALID');
      }
    }
    const opSet = new Set(opFps);
    for (const f of fixFps) {
      if (opSet.has(f)) throw new Error('ROOT_TRUST_ANCHOR_OVERLAPPING_FINGERPRINTS');
    }
    return {
      ...anchor,
      max_freshness_window_ms: maxFreshnessWindowMs,
      operationalSet: opSet,
      fixtureSet: new Set(fixFps),
      trust_anchor_isolation: trustAnchorIsolation,
      trust_anchor_isolation_failing_ancestor: isolation.failing_ancestor,
    };
  }

  function loadVerifiedTrustBundle() {
    const anchor = loadVerifiedRootAnchor();
    const raw = openNoFollowReadUtf8(safeBundlePath, { requireSingleLink: true });
    const envelope = parseStrictJson(raw);
    const payload = envelope && envelope.payload;
    if (!payload || payload.version !== 3) {
      throw new Error('TRUST_BUNDLE_VERSION_INVALID');
    }
    const rootPubHex = envelope.root_public_key_hex;
    const rootFp = publicKeyFingerprintSha256(rootPubHex);

    if (payload.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING') {
      // V-NX-01: Operational mode requires FULL '/' -> leaf ancestor chain isolated outside executor UID!
      if (anchor.trust_anchor_isolation !== 'ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID') {
        throw new Error(`OPERATIONAL_TRUST_ANCHOR_NOT_ISOLATED_FROM_EXECUTOR: ${anchor.trust_anchor_isolation_failing_ancestor}`);
      }
      if (!anchor.operationalSet.has(rootFp)) {
        throw new Error('OPERATIONAL_ROOT_TRUST_ANCHOR_MISMATCH');
      }
    } else if (payload.trust_mode === 'FIXTURE_TEST_KEYRING') {
      if (requireOperationalAuthority) {
        throw new Error('OPERATIONAL_AUTHORITY_REQUIRED_FIXTURE_KEYRING_REJECTED');
      }
      if (!allowFixtureTrust) {
        throw new Error('FIXTURE_TRUST_NOT_ENABLED');
      }
      if (!anchor.fixtureSet.has(rootFp)) {
        throw new Error('FIXTURE_ROOT_TRUST_ANCHOR_MISMATCH');
      }
    } else {
      throw new Error('TRUST_BUNDLE_MODE_INVALID');
    }

    if (!verifyDomainPayloadEd25519(DOMAIN_TAGS.TRUST_BUNDLE, payload, envelope.root_signature, rootPubHex)) {
      throw new Error('TRUST_BUNDLE_SIGNATURE_INVALID');
    }

    const now = Date.now();
    if (!Number.isSafeInteger(payload.issued_at) || !Number.isSafeInteger(payload.expires_at) || payload.issued_at > now || payload.expires_at <= now) {
      throw new Error('TRUST_BUNDLE_EXPIRED_OR_INVALID_TIME');
    }
    if (!Number.isSafeInteger(payload.policy_epoch) || payload.policy_epoch < anchor.minimum_policy_epoch) {
      throw new Error(`ANCHOR_POLICY_EPOCH_ROLLBACK_REJECTED: bundle=${payload.policy_epoch} anchor_min=${anchor.minimum_policy_epoch}`);
    }

    validateEnrolledKeysAndSeparation(payload, rootPubHex);
    const policyDigestSha256 = sha256(canonicalSerialize(payload));
    const revHash = computeRevocationListHash(payload);

    // D-04: Validate operational state directory & SQLite sidecar custody before touching ledger state
    const stateCustody = replayLedger.verifyStateCustody({
      requireIsolatedState: payload.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING',
    });

    // IV-NX-01 & IV-NX-06: Commit/verify (epoch, policy_digest_sha256) in shared SQLite WAL ledger
    replayLedger.verifyAndRecordPolicyRevision(payload.policy_epoch, policyDigestSha256, anchor.minimum_policy_epoch);

    // D-01 & D-08: Consolidated single freshness contract (`freshness_reference` only; legacy `freshness_checkpoint` retired)
    if (envelope.freshness_checkpoint !== undefined) {
      throw new Error('LEGACY_FRESHNESS_CHECKPOINT_RETIRED: use stateless short-lived freshness_reference');
    }

    const requireExternalFreshnessForRead =
      payload.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING' ||
      anchor.require_external_freshness === true;
    const requireExternalFreshnessForMutation =
      requireExternalFreshnessForRead ||
      anchor.require_external_freshness_for_mutation === true;

    let currentFreshnessVerified = false;
    let revocationScope = 'OFFLINE_SIGNATURE_AND_PINNED_EPOCH_ONLY';
    let externalFreshness = null;
    if (safeFreshnessRefPath) {
      if (payload.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING') {
        const refIso = classifyAnchorAncestorIsolation(safeFreshnessRefPath);
        if (refIso.status !== 'ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID') {
          throw new Error(`OPERATIONAL_FRESHNESS_REF_NOT_ISOLATED: ${refIso.failing_ancestor}`);
        }
      }
      const refRaw = openNoFollowReadUtf8(safeFreshnessRefPath, { requireSingleLink: true, maxBytes: 512 * 1024 });
      const refEnv = parseStrictJson(refRaw);
      const refP = refEnv && refEnv.payload;
      if (!refP || refP.version !== 3) {
        throw new Error('EXTERNAL_FRESHNESS_REFERENCE_VERSION_INVALID');
      }
      if (!verifyDomainPayloadEd25519(DOMAIN_TAGS.FRESHNESS_REFERENCE, refP, refEnv.root_signature, rootPubHex)) {
        throw new Error('EXTERNAL_FRESHNESS_REFERENCE_SIGNATURE_INVALID');
      }
      if (!Number.isSafeInteger(refP.issued_at) || !Number.isSafeInteger(refP.expires_at) || refP.issued_at > now || refP.expires_at <= now) {
        throw new Error('EXTERNAL_FRESHNESS_STALE_OR_EXPIRED');
      }
      if (refP.expires_at - refP.issued_at > anchor.max_freshness_window_ms) {
        throw new Error(`EXTERNAL_FRESHNESS_WINDOW_EXCEEDED: window_ms=${refP.expires_at - refP.issued_at} max_ms=${anchor.max_freshness_window_ms}`);
      }
      if (
        refP.policy_epoch !== payload.policy_epoch ||
        refP.policy_digest_sha256 !== policyDigestSha256 ||
        refP.revocation_list_sha256 !== revHash
      ) {
        throw new Error('EXTERNAL_FRESHNESS_POLICY_MISMATCH');
      }
      if (
        !Number.isSafeInteger(refP.grant_issued_not_before_ms) ||
        refP.grant_issued_not_before_ms < 1 ||
        refP.grant_issued_not_before_ms > refP.issued_at
      ) {
        throw new Error('EXTERNAL_FRESHNESS_WATERMARK_REQUIRED');
      }
      externalFreshness = refP;
      currentFreshnessVerified = true;
      revocationScope = 'EXTERNAL_FRESHNESS_REFERENCE_VERIFIED';
    } else if (requireExternalFreshnessForRead) {
      throw new Error('EXTERNAL_FRESHNESS_REFERENCE_REQUIRED');
    }

    const freshnessState = externalFreshness
      ? 'EXTERNALLY_FRESH_WITHIN_WINDOW'
      : 'HISTORICALLY_AUTHENTIC_UNVERIFIED_FRESHNESS';

    const genuineOperational =
      payload.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING' &&
      anchor.trust_anchor_isolation === 'ISOLATED_FULL_ANCESTOR_CHAIN_DISTINCT_UID' &&
      stateCustody.isolated === true &&
      freshnessState === 'EXTERNALLY_FRESH_WITHIN_WINDOW';

    const trustAssessment = Object.freeze({
      cryptographic_signature_valid: true,
      policy_time_window_valid: true,
      current_policy_freshness_verified: currentFreshnessVerified,
      external_freshness_verified: Boolean(externalFreshness),
      freshness_state: freshnessState,
      local_state_custody: stateCustody.status,
      local_state_authoritative: false,
      genuine_operational_authority_established: genuineOperational,
      trust_mode: payload.trust_mode,
      trust_anchor_isolation: anchor.trust_anchor_isolation,
      policy_epoch: payload.policy_epoch,
      policy_digest_sha256: policyDigestSha256,
    });

    return Object.freeze({
      ...payload,
      _anchor: anchor,
      _root_public_key_hex: rootPubHex,
      _root_fingerprint: rootFp,
      _policy_digest_sha256: policyDigestSha256,
      _revocation_verification_scope: revocationScope,
      _external_freshness: externalFreshness,
      _require_external_freshness_for_read: requireExternalFreshnessForRead,
      _require_external_freshness_for_mutation: requireExternalFreshnessForMutation,
      _state_custody: stateCustody,
      _trust_assessment: trustAssessment,
    });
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
    validateEd25519PublicKeyHex(entry.public_key_hex);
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
    const custody = inspectGitMetadataCustody(binding.repo_root);

    if (process.platform !== 'win32') {
      const requiredFields = ['expected_dev', 'expected_ino', 'expected_git_dir_ino', 'expected_config_ino', 'expected_refs_ino', 'expected_objects_ino'];
      for (const f of requiredFields) {
        if (binding[f] === undefined) throw new Error(`POSIX_GIT_METADATA_CUSTODY_REQUIRED: ${f}`);
      }
    }
    if (binding.expected_dev !== undefined && String(binding.expected_dev) !== custody.dev) {
      throw new Error('REPO_CUSTODY_DEVICE_MISMATCH');
    }
    if (binding.expected_ino !== undefined && String(binding.expected_ino) !== custody.ino) {
      throw new Error('REPO_CUSTODY_INODE_MISMATCH');
    }
    if (binding.expected_git_dir_ino !== undefined && String(binding.expected_git_dir_ino) !== custody.git_dir_ino) {
      throw new Error('REPO_GIT_DIR_CUSTODY_MISMATCH');
    }
    if (binding.expected_config_ino !== undefined && String(binding.expected_config_ino) !== custody.config_ino) {
      throw new Error('GIT_CONFIG_CUSTODY_MISMATCH');
    }
    if (binding.expected_config_sha256 !== undefined && binding.expected_config_sha256 !== custody.config_sha256) {
      throw new Error('GIT_CONFIG_DIGEST_CUSTODY_MISMATCH');
    }
    if (binding.expected_refs_ino !== undefined && String(binding.expected_refs_ino) !== custody.refs_ino) {
      throw new Error('GIT_REFS_CUSTODY_MISMATCH');
    }
    if (binding.expected_objects_ino !== undefined && String(binding.expected_objects_ino) !== custody.objects_ino) {
      throw new Error('GIT_OBJECTS_CUSTODY_MISMATCH');
    }
    if (binding.expected_hooks_ino !== undefined && custody.hooks_ino !== null && String(binding.expected_hooks_ino) !== custody.hooks_ino) {
      throw new Error('GIT_HOOKS_CUSTODY_MISMATCH');
    }

    return Object.freeze({
      repository: repoLower,
      repo_root: custody.repo_root,
      git_dir: custody.git_dir,
      custody,
      binding,
      trust_mode: bundle.trust_mode,
      operational_authority_established: bundle._trust_assessment.genuine_operational_authority_established,
      revocation_verification_scope: bundle._revocation_verification_scope,
      trust_assessment: bundle._trust_assessment,
      require_isolated_executor: bundle.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING',
      mandatory_constitutional_paths: Array.isArray(bundle.mandatory_constitutional_paths) ? [...bundle.mandatory_constitutional_paths] : null,
    });
  }

  function verifySignedSourceAttestation(attestationEnvelope, candidate) {
    if (!attestationEnvelope || typeof attestationEnvelope !== 'object' || !attestationEnvelope.payload) {
      throw new Error('SOURCE_ATTESTATION_REQUIRED');
    }
    const bundle = loadVerifiedTrustBundle();
    const p = attestationEnvelope.payload;
    if (p.version !== 3) throw new Error('SOURCE_ATTESTATION_VERSION_INVALID');
    const attKey = resolveKey(bundle, p.attester_key_id, 'SourceAttester');
    if (attKey.actor_id !== p.attester_id) throw new Error('ATTESTER_ACTOR_KEY_MISMATCH');
    if (!verifyDomainPayloadEd25519(DOMAIN_TAGS.ATTESTATION, p, attestationEnvelope.attester_signature, attKey.public_key_hex)) {
      throw new Error('SOURCE_ATTESTATION_SIGNATURE_INVALID');
    }
    const now = Date.now();
    if (!Number.isSafeInteger(p.issued_at) || !Number.isSafeInteger(p.expires_at) || p.issued_at > now || p.expires_at <= now) {
      throw new Error('SOURCE_ATTESTATION_EXPIRED');
    }
    if (
      bundle._external_freshness &&
      Number.isSafeInteger(bundle._external_freshness.grant_issued_not_before_ms) &&
      p.issued_at < bundle._external_freshness.grant_issued_not_before_ms
    ) {
      throw new Error(
        `ATTESTATION_ISSUED_BEFORE_FRESHNESS_WATERMARK: issued_at=${p.issued_at} not_before=${bundle._external_freshness.grant_issued_not_before_ms}`
      );
    }
    if (new Set(bundle.revoked_nonces || []).has(p.nonce)) {
      throw new Error('SOURCE_ATTESTATION_REVOKED');
    }
    if (candidate.author_id && attKey.actor_id.toLowerCase() === String(candidate.author_id).toLowerCase()) {
      throw new Error('ATTESTER_AUTHOR_SEPARATION_VIOLATED');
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
      attester_public_key_hex: attKey.public_key_hex,
    });
  }

  function verifySignedGrant(grantEnvelope, expectations) {
    if (!grantEnvelope || typeof grantEnvelope !== 'object' || !grantEnvelope.payload) {
      throw new Error('SIGNED_GRANT_ENVELOPE_REQUIRED');
    }
    const bundle = loadVerifiedTrustBundle();
    const g = grantEnvelope.payload;
    if (g.version !== 3) throw new Error('GRANT_VERSION_INVALID');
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

    const issuerKey = resolveKey(bundle, g.issuer_key_id, 'AuthorityIssuer');
    const reviewerKey = resolveKey(bundle, g.reviewer_key_id, 'Reviewer');
    if (issuerKey.actor_id !== g.issuer_id) throw new Error('ISSUER_ACTOR_KEY_MISMATCH');
    if (reviewerKey.actor_id !== g.reviewer_id) throw new Error('REVIEWER_ACTOR_KEY_MISMATCH');
    if (
      issuerKey.key_id === reviewerKey.key_id ||
      issuerKey.public_key_hex === reviewerKey.public_key_hex ||
      issuerKey.actor_id.toLowerCase() === reviewerKey.actor_id.toLowerCase()
    ) {
      throw new Error('ISSUER_REVIEWER_SEPARATION_VIOLATED');
    }

    if (!verifyDomainPayloadEd25519(DOMAIN_TAGS.GRANT, g, grantEnvelope.issuer_signature, issuerKey.public_key_hex)) {
      throw new Error('GRANT_ISSUER_SIGNATURE_INVALID');
    }
    if (!verifyDomainPayloadEd25519(DOMAIN_TAGS.GRANT, g, grantEnvelope.reviewer_signature, reviewerKey.public_key_hex)) {
      throw new Error('GRANT_REVIEWER_SIGNATURE_INVALID');
    }

    if (g.effect !== expectations.effect) {
      throw new Error(`GRANT_EFFECT_MISMATCH: expected=${expectations.effect} got=${g.effect}`);
    }
    if (String(g.repository || '').toLowerCase() !== String(expectations.repository || '').toLowerCase()) {
      throw new Error('GRANT_REPOSITORY_MISMATCH');
    }

    if (g.effect === 'PROMOTE_MEMORY') {
      const candidate = expectations.candidate;
      if (g.decision !== 'APPROVED') throw new Error('AUTHORITY_GRANT_NOT_APPROVED');
      if (candidate.author_authenticated !== true) {
        throw new Error('UNAUTHENTICATED_CAPTURE_CANNOT_BE_PROMOTED');
      }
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
      const authorKey = candidate.author_key_id ? (bundle.keys || []).find(k => k.key_id === candidate.author_key_id) : null;
      if (
        reviewerKey.actor_id.toLowerCase() === immutableAuthor.toLowerCase() ||
        issuerKey.actor_id.toLowerCase() === immutableAuthor.toLowerCase() ||
        (authorKey && (authorKey.public_key_hex === reviewerKey.public_key_hex || authorKey.public_key_hex === issuerKey.public_key_hex))
      ) {
        throw new Error('SELF_APPROVAL_DENIED');
      }
    } else if (g.effect === 'RECOVER_PROMOTION') {
      if (g.decision !== 'APPROVED') throw new Error('RECOVERY_GRANT_NOT_APPROVED');
      if (g.expected_pre_sha !== expectations.expectedPreSha) throw new Error('RECOVERY_PRE_SHA_MISMATCH');
      if (g.expected_post_sha !== expectations.expectedPostSha) throw new Error('RECOVERY_POST_SHA_MISMATCH');
      if (g.target_subdir !== expectations.targetSubdir) throw new Error('RECOVERY_DESTINATION_MISMATCH');
      if (typeof g.tx_id !== 'string' || !/^[A-Za-z0-9._-]{8,128}$/.test(g.tx_id)) {
        throw new Error('RECOVERY_TX_ID_REQUIRED');
      }
      if (expectations.expectedTxId && g.tx_id !== expectations.expectedTxId) {
        throw new Error('RECOVERY_TX_ID_MISMATCH');
      }
      if (!['CLEANUP_ABANDONED_LOCK', 'SYNC_SCOPED_RECORD_AND_INDEX'].includes(g.allowed_action)) {
        throw new Error('RECOVERY_ACTION_UNAUTHORIZED');
      }
      if (g.allowed_action === 'SYNC_SCOPED_RECORD_AND_INDEX') {
        if (typeof g.target_record_path !== 'string' || !/^memory\/(?:institutional\/)?records\/mem-[a-f0-9]{16}\.json$/.test(g.target_record_path)) {
          throw new Error('RECOVERY_SCOPED_RECORD_PATH_INVALID');
        }
      }
    } else {
      throw new Error(`UNSUPPORTED_GRANT_EFFECT: ${g.effect}`);
    }

    if (replayLedger.hasConsumedNonce(g.nonce)) {
      throw new Error(`GRANT_REPLAY_DETECTED: nonce=${g.nonce}`);
    }
    if (
      bundle._external_freshness &&
      Number.isSafeInteger(bundle._external_freshness.grant_issued_not_before_ms) &&
      g.issued_at < bundle._external_freshness.grant_issued_not_before_ms
    ) {
      throw new Error(
        `GRANT_ISSUED_BEFORE_FRESHNESS_WATERMARK: issued_at=${g.issued_at} not_before=${bundle._external_freshness.grant_issued_not_before_ms}`
      );
    }

    return Object.freeze({
      payload: g,
      issuer_signature: grantEnvelope.issuer_signature,
      reviewer_signature: grantEnvelope.reviewer_signature,
      trust_mode: bundle.trust_mode,
      operational_authority_established: bundle._trust_assessment.genuine_operational_authority_established,
      revocation_verification_scope: bundle._revocation_verification_scope,
      trust_assessment: bundle._trust_assessment,
    });
  }

  function consumeGrantNonce(nonce, grantRef, effect = 'PROMOTE_MEMORY') {
    if (!NONCE_RE.test(String(nonce || ''))) throw new Error('GRANT_NONCE_INVALID');
    replayLedger.consumeNonce(nonce, grantRef, effect);
  }

  // IV-NX-03 & D-08: Single canonical Authenticated Prefix Checkpoint schema
  function getLineageCheckpoint(repository, targetSubdir) {
    const bundle = loadVerifiedTrustBundle();
    const cps = bundle.lineage_checkpoints || null;
    if (!cps || typeof cps !== 'object') return null;
    const repoMap = cps[String(repository || '').toLowerCase()];
    if (!repoMap || typeof repoMap !== 'object') return null;
    const cp = repoMap[targetSubdir];
    if (!cp || typeof cp !== 'object') return null;
    const prefixSeq = cp.prefix_seq;
    const prefixHead = cp.prefix_head_sha256;
    if (!Number.isSafeInteger(prefixSeq) || prefixSeq < 0 || typeof prefixHead !== 'string' || !HEX64.test(prefixHead)) {
      throw new Error('LINEAGE_CHECKPOINT_SCHEMA_INVALID');
    }
    return Object.freeze({
      prefix_seq: prefixSeq,
      prefix_head_sha256: prefixHead,
    });
  }

  // IV-NX-07: Protected Constitutional Manifest independent of current repo file presence
  function getConstitutionalManifest(repository) {
    const bundle = loadVerifiedTrustBundle();
    const manifests = bundle.constitutional_manifests || null;
    if (!manifests || typeof manifests !== 'object') return null;
    const m = manifests[String(repository || '').toLowerCase()];
    return m && typeof m === 'object' ? m : null;
  }

  function isRecordRevoked(recordId) {
    const bundle = loadVerifiedTrustBundle();
    return new Set(bundle.revoked_records || []).has(recordId);
  }

  // IV-NX-03: Complete provenance-authenticated canonical record verification (zero unauthenticated fields!)
  function verifyCanonicalRecordCertificate(record, { expectedRepository = null, expectedTargetSubdir = null } = {}) {
    if (!record || typeof record !== 'object' || record.schema_version !== 3) {
      throw new Error('CANONICAL_RECORD_VERSION_INVALID');
    }
    const bundle = loadVerifiedTrustBundle();
    const cert = record.authority_certificate;
    const att = record.source_attestation;
    if (!cert || typeof cert !== 'object' || !cert.grant_payload || !att || typeof att !== 'object' || !att.payload) {
      throw new Error(`CANONICAL_SIGNATURE_MISSING: ${record.id || 'unknown'}`);
    }
    const g = cert.grant_payload;
    const a = att.payload;
    if (g.version !== 3 || a.version !== 3) throw new Error(`CANONICAL_ENVELOPE_VERSION_INVALID: ${record.id}`);
    if (g.effect !== 'PROMOTE_MEMORY' || g.decision !== 'APPROVED') {
      throw new Error(`CANONICAL_GRANT_EFFECT_OR_DECISION_INVALID: ${record.id}`);
    }
    if (expectedRepository && String(g.repository || '').toLowerCase() !== String(expectedRepository).toLowerCase()) {
      throw new Error(`CANONICAL_GRANT_REPOSITORY_MISMATCH: ${record.id}`);
    }
    if (expectedTargetSubdir && g.target_subdir !== expectedTargetSubdir) {
      throw new Error(`CANONICAL_GRANT_DESTINATION_MISMATCH: ${record.id}`);
    }

    const issuerKey = resolveKey(bundle, g.issuer_key_id, 'AuthorityIssuer');
    const reviewerKey = resolveKey(bundle, g.reviewer_key_id, 'Reviewer');
    const attKey = resolveKey(bundle, a.attester_key_id, 'SourceAttester');

    if (issuerKey.actor_id !== g.issuer_id || reviewerKey.actor_id !== g.reviewer_id || attKey.actor_id !== a.attester_id) {
      throw new Error(`CANONICAL_KEY_ACTOR_MISMATCH: ${record.id}`);
    }
    if (
      issuerKey.key_id === reviewerKey.key_id ||
      issuerKey.public_key_hex === reviewerKey.public_key_hex ||
      issuerKey.actor_id.toLowerCase() === reviewerKey.actor_id.toLowerCase()
    ) {
      throw new Error(`CANONICAL_ISSUER_REVIEWER_SEPARATION_VIOLATED: ${record.id}`);
    }
    const authorLower = String(g.author_id || '').toLowerCase();
    if (!authorLower || reviewerKey.actor_id.toLowerCase() === authorLower || issuerKey.actor_id.toLowerCase() === authorLower || attKey.actor_id.toLowerCase() === authorLower) {
      throw new Error(`CANONICAL_SELF_APPROVAL_DETECTED: ${record.id}`);
    }

    if (!verifyDomainPayloadEd25519(DOMAIN_TAGS.GRANT, g, cert.issuer_signature, issuerKey.public_key_hex)) {
      throw new Error(`CANONICAL_ISSUER_SIGNATURE_INVALID: ${record.id}`);
    }
    if (!verifyDomainPayloadEd25519(DOMAIN_TAGS.GRANT, g, cert.reviewer_signature, reviewerKey.public_key_hex)) {
      throw new Error(`CANONICAL_REVIEWER_SIGNATURE_INVALID: ${record.id}`);
    }
    if (!verifyDomainPayloadEd25519(DOMAIN_TAGS.ATTESTATION, a, att.attester_signature, attKey.public_key_hex)) {
      throw new Error(`CANONICAL_ATTESTATION_SIGNATURE_INVALID: ${record.id}`);
    }
    if (new Set(bundle.revoked_grants || []).has(g.grant_ref) || new Set(bundle.revoked_nonces || []).has(g.nonce)) {
      throw new Error(`CANONICAL_GRANT_REVOKED: ${record.id}`);
    }

    const src = record.source || {};
    const derivedUrl = expectedDeterministicSourceUrl(record.repository, src.issue, src.comment);
    if (src.url !== derivedUrl) {
      throw new Error(`CANONICAL_SOURCE_URL_TAMPERED: ${record.id}`);
    }
    if (record.base_sha_at_promotion !== g.expected_base_sha) {
      throw new Error(`CANONICAL_BASE_SHA_PROVENANCE_MISMATCH: ${record.id}`);
    }
    if (record.target_subdir !== g.target_subdir) {
      throw new Error(`CANONICAL_TARGET_SUBDIR_MISMATCH: ${record.id}`);
    }
    if (g.approved_at && record.promoted_at !== g.approved_at) {
      throw new Error(`CANONICAL_PROMOTED_AT_MISMATCH: ${record.id}`);
    }

    const expectedBodySha = sha256(canonicalSerialize({
      id: record.id,
      repository: record.repository,
      target_subdir: record.target_subdir,
      subject_key: record.subject_key,
      base_sha_at_promotion: record.base_sha_at_promotion,
      branch_at_promotion: record.branch_at_promotion,
      candidate_sha: record.candidate_sha,
      candidate_payload_sha256: record.candidate_payload_sha256,
      source: {
        repository: src.repository,
        issue: src.issue,
        comment: src.comment,
        updated_at: src.updated_at,
        url: derivedUrl,
      },
      supersedes_id: record.supersedes_id,
      supersedes_record_sha256: record.supersedes_record_sha256,
      prev_lineage_head_sha256: record.prev_lineage_head_sha256,
      records: record.records,
    }));

    if (
      String(g.repository || '').toLowerCase() !== String(record.repository || '').toLowerCase() ||
      g.candidate_sha !== record.candidate_sha ||
      g.payload_sha256 !== record.candidate_payload_sha256 ||
      g.candidate_payload_sha256 !== record.candidate_payload_sha256 ||
      g.prev_lineage_head_sha256 !== record.prev_lineage_head_sha256 ||
      g.record_id !== record.id ||
      g.record_body_sha256 !== expectedBodySha
    ) {
      throw new Error(`CANONICAL_RECORD_PAYLOAD_MISMATCH: ${record.id}`);
    }
    if (
      a.candidate_sha !== record.candidate_sha ||
      a.payload_sha256 !== record.candidate_payload_sha256 ||
      String(a.repository || '').toLowerCase() !== String(record.repository || '').toLowerCase() ||
      String(a.issue || '') !== String(src.issue || '') ||
      String(a.comment || '') !== String(src.comment || '') ||
      String(a.source_updated_at || '') !== String(src.updated_at || '')
    ) {
      throw new Error(`CANONICAL_ATTESTATION_BINDING_MISMATCH: ${record.id}`);
    }

    return Object.freeze({
      verified: true,
      revoked: new Set(bundle.revoked_records || []).has(record.id),
      trust_mode: bundle.trust_mode,
      operational_authority_established: bundle._trust_assessment.genuine_operational_authority_established,
      revocation_verification_scope: bundle._revocation_verification_scope,
      trust_assessment: bundle._trust_assessment,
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
    if (m.version !== 3) throw new Error('MISSION_RECORD_VERSION_INVALID');
    const issuerKey = resolveKey(bundle, m.issuer_key_id, 'AuthorityIssuer');
    if (issuerKey.actor_id !== m.issuer_id) throw new Error('MISSION_ISSUER_KEY_MISMATCH');
    if (!verifyDomainPayloadEd25519(DOMAIN_TAGS.MISSION, m, missionEnvelope.issuer_signature, issuerKey.public_key_hex)) {
      throw new Error('MISSION_RECORD_SIGNATURE_INVALID');
    }
    const now = Date.now();
    if (!Number.isSafeInteger(m.issued_at) || !Number.isSafeInteger(m.expires_at) || m.issued_at > now || m.expires_at <= now) {
      throw new Error('MISSION_RECORD_EXPIRED');
    }
    if (
      bundle._external_freshness &&
      Number.isSafeInteger(bundle._external_freshness.grant_issued_not_before_ms) &&
      m.issued_at < bundle._external_freshness.grant_issued_not_before_ms
    ) {
      throw new Error(
        `MISSION_ISSUED_BEFORE_FRESHNESS_WATERMARK: issued_at=${m.issued_at} not_before=${bundle._external_freshness.grant_issued_not_before_ms}`
      );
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
      operational_authority_established: bundle._trust_assessment.genuine_operational_authority_established,
      revocation_verification_scope: bundle._revocation_verification_scope,
      trust_assessment: bundle._trust_assessment,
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

  function verifyAgentCaptureSignature(captureEnvelope, expectedCaptureFields) {
    if (!captureEnvelope || typeof captureEnvelope !== 'object' || !captureEnvelope.payload) {
      throw new Error('CAPTURE_SIGNATURE_REQUIRED');
    }
    const bundle = loadVerifiedTrustBundle();
    const p = captureEnvelope.payload;
    if (p.version !== 3) throw new Error('CAPTURE_SIGNATURE_VERSION_INVALID');
    const agentKey = resolveKey(bundle, p.author_key_id, 'CodeWriter');
    if (agentKey.actor_id !== p.author_id) {
      throw new Error('CAPTURE_AUTHOR_KEY_MISMATCH');
    }
    if (!verifyDomainPayloadEd25519(DOMAIN_TAGS.CAPTURE, p, captureEnvelope.author_signature, agentKey.public_key_hex)) {
      throw new Error('CAPTURE_AUTHOR_SIGNATURE_INVALID');
    }
    if (expectedCaptureFields) {
      const expectedRecordsSha = sha256(canonicalSerialize(expectedCaptureFields.records || []));
      if (
        String(p.repository || '').toLowerCase() !== String(expectedCaptureFields.repository || '').toLowerCase() ||
        String(p.issue || '') !== String(expectedCaptureFields.issue || '') ||
        String(p.comment || '') !== String(expectedCaptureFields.comment || '') ||
        String(p.source_updated_at || '') !== String(expectedCaptureFields.source_updated_at || '') ||
        p.candidate_sha !== expectedCaptureFields.candidate_sha ||
        (p.subject_key ?? null) !== (expectedCaptureFields.subject_key ?? null) ||
        (p.supersedes_id ?? null) !== (expectedCaptureFields.supersedes_id ?? null) ||
        p.records_sha256 !== expectedRecordsSha
      ) {
        throw new Error('CAPTURE_PAYLOAD_SIGNATURE_BINDING_MISMATCH');
      }
    }
    return Object.freeze({
      author_id: agentKey.actor_id,
      author_key_id: agentKey.key_id,
      author_authenticated: true,
    });
  }

  // D-01: External Freshness Reference accessors with mandatory scope completeness
  function getExternalFreshnessLineageFloor(repository, targetSubdir = 'memory', { requireWhenExternalFresh = false } = {}) {
    const bundle = loadVerifiedTrustBundle();
    const ext = bundle._external_freshness;
    const mustRequire = requireWhenExternalFresh || bundle._require_external_freshness_for_read === true;
    if (!ext) {
      if (mustRequire) {
        throw new Error(`EXTERNAL_FRESHNESS_LINEAGE_FLOOR_REQUIRED: repo=${String(repository || '').toLowerCase()} subdir=${targetSubdir}`);
      }
      return null;
    }
    const repoFloors = ext.lineage_floors && typeof ext.lineage_floors === 'object'
      ? ext.lineage_floors[String(repository || '').toLowerCase()]
      : null;
    const f = repoFloors && typeof repoFloors === 'object' ? repoFloors[targetSubdir] : null;
    if (!f || !Number.isSafeInteger(f.min_seq) || f.min_seq < 0 || typeof f.min_head_sha256 !== 'string' || !HEX64.test(f.min_head_sha256)) {
      throw new Error(`EXTERNAL_FRESHNESS_LINEAGE_FLOOR_REQUIRED: repo=${String(repository || '').toLowerCase()} subdir=${targetSubdir}`);
    }
    return Object.freeze({ min_seq: f.min_seq, min_head_sha256: f.min_head_sha256 });
  }

  function getExternalConstitutionalPin(repository, { requireWhenExternalFresh = false, hasProtectedManifest = true } = {}) {
    const bundle = loadVerifiedTrustBundle();
    const ext = bundle._external_freshness;
    const repoLower = String(repository || '').toLowerCase();
    const mustRequire = requireWhenExternalFresh || bundle._require_external_freshness_for_read === true;
    if (!ext) {
      if (mustRequire) {
        throw new Error(`EXTERNAL_FRESHNESS_CONSTITUTIONAL_PIN_REQUIRED: repo=${repoLower}`);
      }
      return null;
    }
    const rawPins = ext.constitutional_pins;
    const hasEntry = Boolean(rawPins && typeof rawPins === 'object' && Object.prototype.hasOwnProperty.call(rawPins, repoLower));
    if (!hasProtectedManifest) {
      if (hasEntry) {
        throw new Error(`CONSTITUTIONAL_MANIFEST_REQUIRED_BY_FRESHNESS_PIN: repo=${repoLower}`);
      }
      if (mustRequire) {
        throw new Error(`CONSTITUTIONAL_MANIFEST_REQUIRED_FOR_OPERATIONAL_TRUST: repo=${repoLower}`);
      }
      return null;
    }
    const p = hasEntry ? rawPins[repoLower] : null;
    if (
      !p ||
      typeof p !== 'object' ||
      !Number.isSafeInteger(p.manifest_version) ||
      p.manifest_version < 1 ||
      typeof p.manifest_sha256 !== 'string' ||
      !HEX64.test(p.manifest_sha256)
    ) {
      throw new Error(`EXTERNAL_FRESHNESS_CONSTITUTIONAL_PIN_REQUIRED: repo=${repoLower}`);
    }
    return Object.freeze({ ...p });
  }

  function assertMutationPrerequisites(repoRoot, bound, { targetSubdir = 'memory' } = {}) {
    const bundle = loadVerifiedTrustBundle();
    const requireExternalFreshness = bundle._require_external_freshness_for_mutation === true;
    if (requireExternalFreshness && bundle._trust_assessment.freshness_state !== 'EXTERNALLY_FRESH_WITHIN_WINDOW') {
      throw new Error(`EXTERNAL_FRESHNESS_REQUIRED_FOR_MUTATION: state=${bundle._trust_assessment.freshness_state}`);
    }
    if (requireExternalFreshness && bound && bound.repository) {
      getExternalFreshnessLineageFloor(bound.repository, targetSubdir, { requireWhenExternalFresh: true });
    }
    const stateCustody = replayLedger.verifyStateCustody({
      requireIsolatedState: bundle.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING',
    });
    const confinement = verifyExecutorConfinement(repoRoot, {
      requireIsolatedExecutor: bundle.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING' || Boolean(bound && bound.require_isolated_executor),
    });
    return Object.freeze({
      freshness_state: bundle._trust_assessment.freshness_state,
      executor_confinement_status: confinement.status,
      local_state_custody: stateCustody.status,
    });
  }

  return Object.freeze({
    replayLedger,
    loadVerifiedRootAnchor,
    loadVerifiedTrustBundle,
    resolveBoundWorktree,
    verifySignedSourceAttestation,
    verifySignedGrant,
    consumeGrantNonce,
    getLineageCheckpoint,
    getConstitutionalManifest,
    getExternalFreshnessLineageFloor,
    getExternalConstitutionalPin,
    assertMutationPrerequisites,
    isRecordRevoked,
    verifyCanonicalRecordCertificate,
    verifySignedMissionRecord,
    getSignedMissionEnvelopeForRepo,
    verifyAgentCaptureSignature,
  });
}

function memoryAuthorityFromEnvironment(env = process.env, { stateDirectory }) {
  const rootTrustAnchorFile = env.PSB_ROOT_TRUST_ANCHOR_FILE;
  const trustBundleFile = env.PSB_TRUST_BUNDLE_FILE;
  if (!rootTrustAnchorFile && !trustBundleFile) return null;
  if (!rootTrustAnchorFile || !trustBundleFile) {
    throw new Error('PSB_ROOT_TRUST_ANCHOR_FILE and PSB_TRUST_BUNDLE_FILE must both be configured');
  }
  return createMemoryAuthorityVerifier({
    rootTrustAnchorFile,
    trustBundleFile,
    freshnessReferenceFile: env.PSB_FRESHNESS_REFERENCE_FILE || null,
    stateDirectory,
    requireOperationalAuthority: env.PSB_REQUIRE_OPERATIONAL_AUTHORITY === '1',
    allowFixtureTrust: env.PSB_ALLOW_FIXTURE_TRUST === '1',
  });
}

module.exports = {
  DOMAIN_TAGS,
  SMALL_ORDER_POINT_HEX,
  validateEd25519PublicKeyHex,
  publicKeyFingerprintSha256,
  validateEd25519SignatureBytes,
  verifyEd25519Bytes,
  verifyDomainPayloadEd25519,
  pathsEqualPlatform,
  classifyAnchorAncestorIsolation,
  verifyExecutorConfinement,
  statPathCustody,
  assertNoSymlinkPath,
  openNoFollowReadUtf8,
  inspectGitMetadataCustody,
  acquireContinuousGitCustody,
  computeRevocationListHash,
  expectedDeterministicSourceUrl,
  createMemoryAuthorityVerifier,
  memoryAuthorityFromEnvironment,
};

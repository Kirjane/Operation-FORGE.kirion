'use strict';

// Asymmetric Ed25519 Authority Verification, Root Trust Anchor, Metadata Custody & Crash-Safe Replay Ledger
// (CR-01, CR-02, CR-03, CR-04, CR-05, CR-07, CR-08).
//
// VERIFICATION-ONLY MODULE:
// - Holds ZERO private-key signing or key-generation routines.
// - Uses maintained OpenSSL Ed25519 via `node:crypto` PLUS strict small-order/identity/non-canonical
//   point and scalar validation.
// - Uses normative RFC 8785 JCS canonicalization with domain-separation prefixes (`canonical-json.js`).
// - Root trust is pinned via an independently provisioned, protected `root-trust-anchor.json`
//   (never a raw caller-supplied env public key or self-declared `trust_mode`).
// - Replay & monotonic epoch ledger supports dead-PID abandoned-lock recovery and cross-process fencing.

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

const HEX64 = /^[a-f0-9]{64}$/;
const HEX128 = /^[a-f0-9]{128}$/;
const SHA40 = /^[a-f0-9]{40}$/;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const NONCE_RE = /^[A-Za-z0-9._-]{16,128}$/;
const ACTOR_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{1,127}$/;

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

// Exact Ed25519 field prime p = 2^255 - 19, subgroup order L, and curve parameter d mod p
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

// All 8 Ed25519 torsion / small-order points (orders 1, 2, 4, 8) + non-canonical x=0 sign variants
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

// Dangerous git config directives that can execute arbitrary code during git operations
const DANGEROUS_GIT_CONFIG_RE = /^\s*(?:fsmonitor|hooksPath|sshCommand|gitProxy|pager|editor|uploadpack|receivepack|credential\.helper|ext\.allow)\s*=/im;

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

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err && err.code === 'EPERM';
  }
}

function statPathCustody(targetPath) {
  const st = fs.lstatSync(targetPath, { bigint: true });
  if (st.isSymbolicLink()) {
    throw new Error(`SYMLINK_OR_JUNCTION_DENIED: ${targetPath}`);
  }
  return {
    dev: st.dev.toString(),
    ino: st.ino.toString(),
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

function openNoFollowReadUtf8(filePath, { maxBytes = 8 * 1024 * 1024, requireOwnerOnlyOnPosix = false, requireSingleLink = false } = {}) {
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
    if (requireOwnerOnlyOnPosix && process.platform !== 'win32') {
      if ((st.mode & 0o077) !== 0) {
        throw new Error(`ROOT_TRUST_ANCHOR_PERMISSIONS_UNSAFE: mode=${(st.mode & 0o777).toString(8)}`);
      }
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

function fsyncDirectoryBestEffort(dirPath) {
  if (process.platform === 'win32') return;
  let dfd = null;
  try {
    dfd = fs.openSync(dirPath, fs.constants.O_RDONLY | (fs.constants.O_DIRECTORY || 0));
    fs.fsyncSync(dfd);
  } catch {
    // Best-effort on filesystems without directory fsync
  } finally {
    if (dfd !== null) {
      try { fs.closeSync(dfd); } catch {}
    }
  }
}

function atomicDurableWriteJsonFile(filePath, value) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${crypto.randomUUID()}.tmp`);
  const payload = JSON.stringify(value, null, 2) + '\n';
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
  try {
    fs.writeSync(fd, payload, 0, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.renameSync(tmp, filePath);
    fsyncDirectoryBestEffort(dir);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch {}
    throw err;
  }
}

// Inspect complete Git metadata custody (CR-07): repo_root, .git, config, refs, objects, HEAD
function inspectGitMetadataCustody(repoRoot) {
  const safeRoot = assertNoSymlinkPath(repoRoot);
  const rootSt = statPathCustody(safeRoot);
  if (!rootSt.isDirectory) throw new Error('REPO_WORKTREE_NOT_DIRECTORY');

  const gitEntryPath = path.join(safeRoot, '.git');
  const gitSt = statPathCustody(gitEntryPath);
  let gitDirPath = gitEntryPath;
  if (gitSt.isFile) {
    // Git worktree pointer file: refuse symlinks and resolve real gitdir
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

  const configSt = statPathCustody(configPath);
  const refsSt = statPathCustody(refsPath);
  const objectsSt = statPathCustody(objectsPath);
  const headSt = statPathCustody(headPath);

  if (!configSt.isFile || configSt.nlink !== 1) throw new Error('GIT_CONFIG_CUSTODY_INVALID');
  if (!refsSt.isDirectory) throw new Error('GIT_REFS_CUSTODY_INVALID');
  if (!objectsSt.isDirectory) throw new Error('GIT_OBJECTS_CUSTODY_INVALID');
  if (!headSt.isFile) throw new Error('GIT_HEAD_CUSTODY_INVALID');

  const configRaw = openNoFollowReadUtf8(configPath, { maxBytes: 256 * 1024, requireSingleLink: true });
  if (DANGEROUS_GIT_CONFIG_RE.test(configRaw)) {
    throw new Error('GIT_CONFIG_DANGEROUS_DIRECTIVE_DENIED');
  }

  return Object.freeze({
    repo_root: safeRoot,
    git_dir: gitDirPath,
    dev: rootSt.dev,
    ino: rootSt.ino,
    git_dir_dev: gitDirSt.dev,
    git_dir_ino: gitDirSt.ino,
    config_ino: configSt.ino,
    refs_ino: refsSt.ino,
    objects_ino: objectsSt.ino,
    head_ino: headSt.ino,
  });
}

function validateEnrolledKeysAndSeparation(bundle, rootPublicKeyHex) {
  const keys = Array.isArray(bundle.keys) ? bundle.keys : [];
  if (keys.length === 0) throw new Error('TRUST_BUNDLE_NO_KEYS');
  const seenKeyIds = new Set();
  const seenPubKeys = new Map(); // pubHex -> { key_id, actor_id, roles }
  for (const k of keys) {
    if (!k || typeof k !== 'object') throw new Error('KEY_ENTRY_INVALID');
    if (typeof k.key_id !== 'string' || !k.key_id.trim()) throw new Error('KEY_ID_INVALID');
    if (typeof k.actor_id !== 'string' || !ACTOR_RE.test(k.actor_id)) throw new Error('KEY_ACTOR_INVALID');
    if (!Array.isArray(k.roles) || k.roles.length === 0) throw new Error('KEY_ROLES_INVALID');
    if (seenKeyIds.has(k.key_id)) throw new Error(`DUPLICATE_KEY_ID: ${k.key_id}`);
    seenKeyIds.add(k.key_id);

    // Strict Ed25519 curve, non-canonical, and small-order rejection at enrollment boundary (CR-01)
    validateEd25519PublicKeyHex(k.public_key_hex);
    if (k.public_key_hex === rootPublicKeyHex) {
      throw new Error(`ROOT_KEY_REUSE_DENIED: ${k.key_id}`);
    }
    // CR-02: Distinct key_ids MUST NOT conceal identical public-key material!
    if (seenPubKeys.has(k.public_key_hex)) {
      throw new Error(`DUPLICATE_PUBLIC_KEY_MATERIAL: ${k.key_id} aliases ${seenPubKeys.get(k.public_key_hex).key_id}`);
    }
    const roleSet = new Set(k.roles);
    // Conflicting role combinations on a single key are forbidden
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

function createMemoryAuthorityVerifier({
  rootTrustAnchorFile,
  trustBundleFile,
  stateDirectory,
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
  const ledgerDir = path.resolve(stateDirectory);
  fs.mkdirSync(ledgerDir, { recursive: true, mode: 0o700 });
  const ledgerPath = path.join(ledgerDir, 'authority-replay-ledger.json');
  const ledgerLockPath = path.join(ledgerDir, '.authority-replay-ledger.lock');

  // CR-08: Cross-process fenced, dead-PID recoverable replay & monotonic epoch ledger
  function withLedgerLock(fn) {
    let acquired = false;
    const myToken = crypto.randomUUID();
    const deadline = Date.now() + 5000;

    while (!acquired) {
      try {
        const fd = fs.openSync(ledgerLockPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
        try {
          fs.writeSync(fd, JSON.stringify({ pid: process.pid, token: myToken, created_at: Date.now() }) + '\n');
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        acquired = true;
      } catch (err) {
        if (!err || err.code !== 'EEXIST') {
          throw new Error(`AUTHORITY_LEDGER_LOCK_ERROR: ${err ? err.message : 'unknown'}`);
        }
        // Inspect lock holder; reclaim atomically if owner PID died (e.g. SIGKILL)
        let reclaimed = false;
        try {
          const lockRaw = fs.readFileSync(ledgerLockPath, 'utf8');
          const lockInfo = lockRaw.trim() ? JSON.parse(lockRaw) : null;
          if (lockInfo && Number.isInteger(lockInfo.pid) && lockInfo.pid !== process.pid && !isPidAlive(lockInfo.pid)) {
            // Re-verify still same token before unlinking abandoned lock
            const recheck = fs.readFileSync(ledgerLockPath, 'utf8');
            if (recheck === lockRaw) {
              fs.unlinkSync(ledgerLockPath);
              reclaimed = true;
            }
          }
        } catch {
          // Lock vanished or mid-write; retry loop
        }
        if (reclaimed) continue;
        if (Date.now() > deadline) {
          throw new Error('AUTHORITY_LEDGER_LOCK_CONTENTION');
        }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15);
      }
    }

    try {
      // Test-only external SIGKILL hook while holding replay ledger lock (CR-08)
      if (process.env.PSB_LEDGER_SIGKILL_TEST_MARKER_FILE) {
        fs.writeFileSync(
          process.env.PSB_LEDGER_SIGKILL_TEST_MARKER_FILE,
          JSON.stringify({ pid: process.pid, token: myToken, lock: ledgerLockPath }) + '\n'
        );
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30000);
      }

      let current;
      if (fs.existsSync(ledgerPath)) {
        try {
          current = parseStrictJson(openNoFollowReadUtf8(ledgerPath, { requireSingleLink: true }));
        } catch (err) {
          // Fail closed on corrupt/truncated ledger instead of silently resetting high_water_epoch to 0!
          throw new Error(`REPLAY_LEDGER_CORRUPT: ${err instanceof Error ? err.message : String(err)}`);
        }
        if (!current || current.version !== 3 || !Number.isSafeInteger(current.high_water_epoch) || typeof current.consumed_nonces !== 'object') {
          throw new Error('REPLAY_LEDGER_CORRUPT: invalid schema');
        }
      } else {
        current = {
          version: 3,
          high_water_epoch: 0,
          consumed_nonces: {},
          durability_boundary: 'PROCESS_CRASH_ATOMIC_NOT_POWER_LOSS_GUARANTEED',
        };
      }
      const result = fn(current);
      atomicDurableWriteJsonFile(ledgerPath, current);
      return result;
    } finally {
      try {
        const curRaw = fs.readFileSync(ledgerLockPath, 'utf8');
        const curInfo = JSON.parse(curRaw);
        if (curInfo && curInfo.token === myToken) {
          fs.unlinkSync(ledgerLockPath);
        }
      } catch {}
    }
  }

  function loadVerifiedRootAnchor() {
    const raw = openNoFollowReadUtf8(safeAnchorPath, {
      maxBytes: 256 * 1024,
      requireOwnerOnlyOnPosix: true,
      requireSingleLink: true,
    });
    const anchor = parseStrictJson(raw);
    if (!anchor || anchor.version !== 3) {
      throw new Error('ROOT_TRUST_ANCHOR_VERSION_INVALID');
    }
    if (!Number.isSafeInteger(anchor.minimum_policy_epoch) || anchor.minimum_policy_epoch < 1) {
      throw new Error('ROOT_TRUST_ANCHOR_EPOCH_INVALID');
    }
    const opFps = Array.isArray(anchor.operational_root_fingerprints) ? anchor.operational_root_fingerprints : [];
    const fixFps = Array.isArray(anchor.fixture_root_fingerprints) ? anchor.fixture_root_fingerprints : [];
    for (const fp of [...opFps, ...fixFps]) {
      if (typeof fp !== 'string' || !HEX64.test(fp)) {
        throw new Error('ROOT_TRUST_ANCHOR_FINGERPRINT_INVALID');
      }
    }
    // Operational and fixture root fingerprints MUST be strictly disjoint
    const opSet = new Set(opFps);
    for (const f of fixFps) {
      if (opSet.has(f)) throw new Error('ROOT_TRUST_ANCHOR_OVERLAPPING_FINGERPRINTS');
    }
    return {
      ...anchor,
      operationalSet: opSet,
      fixtureSet: new Set(fixFps),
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

    // CR-03: Trust mode is verified against the independently provisioned Root Trust Anchor, NEVER self-declared!
    if (payload.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING') {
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

    // CR-03: Freshness checkpoint verification (explicitly distinguish offline vs current revocation checkpoint)
    let revocationScope = 'OFFLINE_SIGNATURE_AND_PINNED_EPOCH_ONLY';
    const cp = envelope.freshness_checkpoint || null;
    if (cp) {
      if (!cp.payload || !verifyDomainPayloadEd25519(DOMAIN_TAGS.FRESHNESS_CHECKPOINT, cp.payload, cp.root_signature, rootPubHex)) {
        throw new Error('FRESHNESS_CHECKPOINT_SIGNATURE_INVALID');
      }
      const c = cp.payload;
      if (c.version !== 3 || !Number.isSafeInteger(c.issued_at) || !Number.isSafeInteger(c.expires_at) || c.issued_at > now || c.expires_at <= now) {
        throw new Error('FRESHNESS_CHECKPOINT_EXPIRED');
      }
      if (c.policy_epoch !== payload.policy_epoch || c.policy_epoch < anchor.minimum_policy_epoch) {
        throw new Error('FRESHNESS_CHECKPOINT_EPOCH_MISMATCH');
      }
      if (c.revocation_list_sha256 !== computeRevocationListHash(payload)) {
        throw new Error('FRESHNESS_CHECKPOINT_REVOCATION_MISMATCH');
      }
      revocationScope = 'CURRENT_REVOCATION_CHECKPOINT_VERIFIED';
    } else if (anchor.require_freshness_checkpoint === true) {
      throw new Error('FRESHNESS_CHECKPOINT_REQUIRED');
    }

    // Enforce monotonically non-decreasing policy_epoch across fresh & persisted runs (CR-03 & CR-08)
    withLedgerLock(ledger => {
      const effectiveFloor = Math.max(ledger.high_water_epoch || 0, anchor.minimum_policy_epoch);
      if (payload.policy_epoch < effectiveFloor) {
        throw new Error(`STALE_POLICY_EPOCH_REJECTED: presented=${payload.policy_epoch} floor=${effectiveFloor}`);
      }
      if (payload.policy_epoch > (ledger.high_water_epoch || 0)) {
        ledger.high_water_epoch = payload.policy_epoch;
      }
    });

    return Object.freeze({
      ...payload,
      _root_public_key_hex: rootPubHex,
      _root_fingerprint: rootFp,
      _revocation_verification_scope: revocationScope,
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

    // CR-07: Complete worktree + Git metadata directory custody enforcement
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
    if (binding.expected_refs_ino !== undefined && String(binding.expected_refs_ino) !== custody.refs_ino) {
      throw new Error('GIT_REFS_CUSTODY_MISMATCH');
    }
    if (binding.expected_objects_ino !== undefined && String(binding.expected_objects_ino) !== custody.objects_ino) {
      throw new Error('GIT_OBJECTS_CUSTODY_MISMATCH');
    }

    return Object.freeze({
      repository: repoLower,
      repo_root: custody.repo_root,
      git_dir: custody.git_dir,
      custody,
      trust_mode: bundle.trust_mode,
      operational_authority_established: bundle.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING',
      revocation_verification_scope: bundle._revocation_verification_scope,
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
    if (new Set(bundle.revoked_nonces || []).has(p.nonce)) {
      throw new Error('SOURCE_ATTESTATION_REVOKED');
    }
    // CR-02: Attester must be independent of candidate author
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

    // CR-02: Strict principal & key separation between AuthorityIssuer and Independent Reviewer!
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
      revocation_verification_scope: bundle._revocation_verification_scope,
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

  function getLineageCheckpoint(repository, targetSubdir) {
    const bundle = loadVerifiedTrustBundle();
    const cps = bundle.lineage_checkpoints || null;
    if (!cps || typeof cps !== 'object') return null;
    const repoMap = cps[String(repository || '').toLowerCase()];
    if (!repoMap || typeof repoMap !== 'object') return null;
    const cp = repoMap[targetSubdir];
    if (!cp || typeof cp !== 'object') return null;
    return Object.freeze({
      expected_lineage_head_sha256: cp.expected_lineage_head_sha256,
      expected_record_count: cp.expected_record_count,
    });
  }

  function isRecordRevoked(recordId) {
    const bundle = loadVerifiedTrustBundle();
    return new Set(bundle.revoked_records || []).has(recordId);
  }

  // CR-05: Full normative canonical record certificate verification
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

    const expectedBodySha = sha256(canonicalSerialize({
      id: record.id,
      repository: record.repository,
      subject_key: record.subject_key,
      candidate_sha: record.candidate_sha,
      candidate_payload_sha256: record.candidate_payload_sha256,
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
    // Validate complete source metadata binding between record.source and SourceAttestation
    const src = record.source || {};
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
      operational_authority_established: bundle.trust_mode === 'EXTERNAL_OPERATIONAL_KEYRING',
      revocation_verification_scope: bundle._revocation_verification_scope,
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
      revocation_verification_scope: bundle._revocation_verification_scope,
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

  // CR-04: Bind agent capture signature to COMPLETE captured handback payload!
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

  return Object.freeze({
    loadVerifiedRootAnchor,
    loadVerifiedTrustBundle,
    resolveBoundWorktree,
    verifySignedSourceAttestation,
    verifySignedGrant,
    consumeGrantNonce,
    getLineageCheckpoint,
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
  isPidAlive,
  statPathCustody,
  assertNoSymlinkPath,
  openNoFollowReadUtf8,
  inspectGitMetadataCustody,
  computeRevocationListHash,
  createMemoryAuthorityVerifier,
  memoryAuthorityFromEnvironment,
};

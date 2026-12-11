'use strict';

// Shared Local Transactional SQLite WAL Replay, Policy-Revision & Lineage-Floor Store (IV-NX-01, IV-NX-03, IV-NX-06).
//
// Explicit boundary:
// - Strictly a local anti-replay / anti-rollback / monotonic-floor state store.
// - NEVER stores canonical memory content and NEVER becomes a competing canonical memory authority.
// - Uses built-in Node `node:sqlite` (`DatabaseSync`) with kernel-managed SQLite WAL + BEGIN IMMEDIATE
//   locking (interoperating directly with Python `sqlite3` on the exact same DB file!).
// - Zero custom user-space `.lock` files, zero PID-reuse deadlocks, zero empty-lock deadlocks,
//   zero ABA simultaneous-reclaimer unlink races.
// - Explicitly distinguishes process-crash atomicity from hardware power-loss durability.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const LEDGER_FILENAME = 'authority-replay-ledger.sqlite';
const INIT_LOCK_FILENAME = 'op-lock-ledger-init.sqlite';
const REQUIRED_TABLES = ['ledger_meta', 'policy_revisions', 'consumed_nonces', 'lineage_floors', 'op_leases'];
const SCHEMA_VERSION = '4';
const GENESIS_HEAD = '0'.repeat(64);

function assertNoSymlinkStateDir(dirPath) {
  const resolved = path.resolve(dirPath);
  const parsed = path.parse(resolved);
  const rel = resolved.slice(parsed.root.length);
  const parts = rel.split(path.sep).filter(Boolean);
  let cur = parsed.root;
  for (const part of parts) {
    cur = path.join(cur, part);
    if (!fs.existsSync(cur)) {
      try {
        const lst = fs.lstatSync(cur);
        if (lst.isSymbolicLink()) {
          throw new Error(`REPLAY_LEDGER_CUSTODY_INVALID: symlink ${cur}`);
        }
      } catch (err) {
        if (err && err.code !== 'ENOENT') throw err;
      }
      break;
    }
    const st = fs.lstatSync(cur);
    if (st.isSymbolicLink()) {
      throw new Error(`REPLAY_LEDGER_CUSTODY_INVALID: symlink ${cur}`);
    }
    const real = fs.realpathSync(cur);
    const eq = process.platform === 'win32'
      ? real.toLowerCase() === cur.toLowerCase()
      : real === cur;
    if (!eq) {
      throw new Error(`REPLAY_LEDGER_CUSTODY_INVALID: path alias ${cur}`);
    }
  }
  return resolved;
}

function assertNotSymlinkOrHardlink(filePath) {
  let st;
  try {
    st = fs.lstatSync(filePath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
  if (st.isSymbolicLink() || !st.isFile() || st.nlink !== 1) {
    throw new Error(`REPLAY_LEDGER_CUSTODY_INVALID: ${filePath}`);
  }
}

function assertSqliteSidecarsSafe(baseDbPath) {
  assertNotSymlinkOrHardlink(baseDbPath);
  assertNotSymlinkOrHardlink(`${baseDbPath}-wal`);
  assertNotSymlinkOrHardlink(`${baseDbPath}-shm`);
  assertNotSymlinkOrHardlink(`${baseDbPath}-journal`);
}

function verifyOperationalStateCustody(stateDirectory, { requireIsolatedState = false } = {}) {
  const dir = assertNoSymlinkStateDir(stateDirectory);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dirSt = fs.lstatSync(dir);
  if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) {
    throw new Error(`REPLAY_LEDGER_CUSTODY_INVALID: ${dir}`);
  }
  const dbPath = path.join(dir, LEDGER_FILENAME);
  assertSqliteSidecarsSafe(dbPath);
  for (const name of fs.readdirSync(dir)) {
    if (name.startsWith('op-lock-') && name.endsWith('.sqlite')) {
      assertSqliteSidecarsSafe(path.join(dir, name));
    }
  }

  if (process.platform === 'win32' || typeof process.geteuid !== 'function') {
    const res = {
      status: 'FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL',
      isolated: false,
      detail: 'non_posix_platform',
    };
    if (requireIsolatedState) {
      throw new Error(`OPERATIONAL_STATE_CUSTODY_UNSATISFIED: ${res.detail}`);
    }
    return res;
  }

  const euid = process.geteuid();
  const uid = typeof process.getuid === 'function' ? process.getuid() : euid;
  if (euid === 0 || uid === 0) {
    const res = {
      status: 'FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL',
      isolated: false,
      detail: 'executor_running_as_root_uid_0',
    };
    if (requireIsolatedState) {
      throw new Error(`OPERATIONAL_STATE_CUSTODY_UNSATISFIED: ${res.detail}`);
    }
    return res;
  }

  if (dirSt.uid !== euid || (dirSt.mode & 0o077) !== 0) {
    const detail = `state_dir_mode_or_owner_violation:${dir}:uid=${dirSt.uid}:euid=${euid}:mode=${(dirSt.mode & 0o777).toString(8)}`;
    if (requireIsolatedState) {
      throw new Error(`OPERATIONAL_STATE_CUSTODY_UNSATISFIED: ${detail}`);
    }
    return { status: 'FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL', isolated: false, detail };
  }

  const stateFiles = [
    dbPath,
    `${dbPath}-wal`,
    `${dbPath}-shm`,
    `${dbPath}-journal`,
  ];
  for (const name of fs.readdirSync(dir)) {
    if (name.startsWith('op-lock-') && (name.endsWith('.sqlite') || name.endsWith('.sqlite-journal') || name.endsWith('.sqlite-wal') || name.endsWith('.sqlite-shm'))) {
      stateFiles.push(path.join(dir, name));
    }
  }
  for (const fp of stateFiles) {
    let st;
    try {
      st = fs.lstatSync(fp);
    } catch (err) {
      if (err && err.code === 'ENOENT') continue;
      throw err;
    }
    if (st.isSymbolicLink() || !st.isFile() || st.nlink !== 1 || st.uid !== euid || (st.mode & 0o077) !== 0) {
      const detail = `state_file_mode_or_owner_violation:${fp}:uid=${st.uid}:euid=${euid}:mode=${(st.mode & 0o777).toString(8)}`;
      if (requireIsolatedState) {
        throw new Error(`OPERATIONAL_STATE_CUSTODY_UNSATISFIED: ${detail}`);
      }
      return { status: 'FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL', isolated: false, detail };
    }
  }

  const parsed = path.parse(dir);
  const parentRel = path.dirname(dir).slice(parsed.root.length);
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
      const detail = `unsafe_state_ancestor:${anc}:uid=${st.uid}:mode=${(st.mode & 0o777).toString(8)}`;
      if (requireIsolatedState) {
        throw new Error(`OPERATIONAL_STATE_CUSTODY_UNSATISFIED: ${detail}`);
      }
      return { status: 'FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL', isolated: false, detail };
    }
  }

  return { status: 'EXCLUSIVE_UID_PROTECTED_STATE_DIR', isolated: true, detail: null };
}

function acquireInitLock(dir) {
  const initLockPath = path.join(dir, INIT_LOCK_FILENAME);
  assertSqliteSidecarsSafe(initLockPath);
  // Pre-create with 0600 so exclusive-UID state custody holds even before SQLite opens the lock DB.
  const preFd = fs.openSync(initLockPath, 'a', 0o600);
  fs.closeSync(preFd);
  if (process.platform !== 'win32') {
    try { fs.chmodSync(initLockPath, 0o600); } catch {}
  }

  let lockDb;
  let locked = false;
  try {
    lockDb = new DatabaseSync(initLockPath, { timeout: 5000 });
    lockDb.exec('PRAGMA busy_timeout = 5000;');
    const deadline = Date.now() + 10000;
    while (!locked) {
      try {
        lockDb.exec('BEGIN EXCLUSIVE;');
        locked = true;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (!/locked|busy/i.test(msg) || Date.now() > deadline) throw err;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15);
      }
    }
    if (process.platform !== 'win32') {
      try { fs.chmodSync(initLockPath, 0o600); } catch {}
    }
  } catch (err) {
    if (locked) { try { lockDb.exec('ROLLBACK;'); } catch {} }
    try { if (lockDb) lockDb.close(); } catch {}
    throw new Error(`REPLAY_LEDGER_INIT_LOCK_ERROR: ${err instanceof Error ? err.message : String(err)}`);
  }

  let released = false;
  return {
    release() {
      if (released) return;
      released = true;
      try { lockDb.exec('ROLLBACK;'); } catch {}
      try { lockDb.close(); } catch {}
    },
  };
}

function openReplayLedgerDb(stateDirectory) {
  const dir = assertNoSymlinkStateDir(stateDirectory);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dbPath = path.join(dir, LEDGER_FILENAME);

  // F-01: Serialize cold-start 0-byte check, WAL switch, and DDL across Node & Python via kernel lock.
  const initLock = acquireInitLock(dir);
  let db;
  let initTx = false;
  try {
    assertSqliteSidecarsSafe(dbPath);
    const existed = fs.existsSync(dbPath);
    const existingSize = existed ? fs.statSync(dbPath).size : 0;

    // Fail closed on truncated/corrupt pre-existing file (never silently wipe & reset high-water epoch!)
    if (existed && existingSize === 0) {
      throw new Error('REPLAY_LEDGER_CORRUPT: empty pre-existing sqlite file');
    }

    try {
      db = new DatabaseSync(dbPath, { timeout: 5000 });
      db.exec('PRAGMA busy_timeout = 5000;');
      const qc = db.prepare('PRAGMA quick_check;').get();
      if (!qc || qc.quick_check !== 'ok') {
        throw new Error(`quick_check=${qc ? qc.quick_check : 'null'}`);
      }
      const jm = db.prepare('PRAGMA journal_mode;').get();
      if (!jm || String(jm.journal_mode || '').toLowerCase() !== 'wal') {
        db.exec('PRAGMA journal_mode = WAL;');
      }
      db.exec('PRAGMA synchronous = FULL;');
      db.exec('PRAGMA foreign_keys = ON;');
    } catch (err) {
      try { if (db) db.close(); } catch {}
      db = null;
      throw new Error(`REPLAY_LEDGER_CORRUPT: ${err instanceof Error ? err.message : String(err)}`);
    }

    let needsSchemaInit = !existed;
    if (existed) {
      const existingTables = new Set(
        db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(r => r.name)
      );
      if (existingTables.size > 0) {
        for (const t of REQUIRED_TABLES) {
          if (!existingTables.has(t)) {
            throw new Error(`missing required table ${t}`);
          }
        }
        const ver = db.prepare("SELECT value FROM ledger_meta WHERE key='schema_version'").get();
        if (!ver || ver.value !== SCHEMA_VERSION) {
          throw new Error(`unexpected schema_version=${ver ? ver.value : 'missing'}`);
        }
      } else {
        needsSchemaInit = true;
      }
    }

    if (needsSchemaInit) {
      const initDeadline = Date.now() + 5000;
      while (!initTx) {
        try {
          db.exec('BEGIN IMMEDIATE;');
          initTx = true;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (!/locked|busy/i.test(msg) || Date.now() > initDeadline) throw err;
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15);
        }
      }
      db.exec(`
        CREATE TABLE IF NOT EXISTS ledger_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS policy_revisions (
          epoch INTEGER PRIMARY KEY,
          policy_digest_sha256 TEXT NOT NULL UNIQUE,
          recorded_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS consumed_nonces (
          nonce TEXT PRIMARY KEY,
          grant_ref TEXT NOT NULL,
          effect TEXT NOT NULL,
          consumed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS lineage_floors (
          repository TEXT NOT NULL,
          target_subdir TEXT NOT NULL,
          seq INTEGER NOT NULL,
          head_sha256 TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (repository, target_subdir)
        );
        CREATE TABLE IF NOT EXISTS op_leases (
          repo_key TEXT PRIMARY KEY,
          tx_id TEXT NOT NULL,
          op TEXT NOT NULL,
          owner_token TEXT NOT NULL,
          holder_pid INTEGER NOT NULL,
          started_at TEXT NOT NULL
        );
      `);
      db.prepare("INSERT OR IGNORE INTO ledger_meta (key, value) VALUES ('schema_version', ?)").run(SCHEMA_VERSION);
      db.prepare("INSERT OR IGNORE INTO ledger_meta (key, value) VALUES ('durability_boundary', ?)").run('PROCESS_CRASH_ATOMIC_NOT_POWER_LOSS_GUARANTEED');
      db.exec('COMMIT;');
      initTx = false;
    }

    if (process.platform !== 'win32') {
      for (const fp of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
        try { if (fs.existsSync(fp)) fs.chmodSync(fp, 0o600); } catch {}
      }
    }
    return { db, dbPath };
  } catch (err) {
    if (initTx && db) { try { db.exec('ROLLBACK;'); } catch {} }
    try { if (db) db.close(); } catch {}
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.startsWith('REPLAY_LEDGER_CORRUPT:') || msg.startsWith('REPLAY_LEDGER_CUSTODY_INVALID:')) {
      throw err;
    }
    throw new Error(`REPLAY_LEDGER_CORRUPT: ${msg}`);
  } finally {
    initLock.release();
  }
}

function withImmediateTransaction(stateDirectory, fn) {
  const { db } = openReplayLedgerDb(stateDirectory);
  let inTx = false;
  try {
    // Retry BEGIN IMMEDIATE briefly on transient SQLITE_BUSY under high contention
    const deadline = Date.now() + 5000;
    while (!inTx) {
      try {
        db.exec('BEGIN IMMEDIATE;');
        inTx = true;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (!/locked|busy/i.test(msg) || Date.now() > deadline) {
          throw err;
        }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15);
      }
    }
    const result = fn(db);

    // Test-only external SIGKILL hook INSIDE BEGIN IMMEDIATE before COMMIT (IV-NX-06)
    if (process.env.PSB_LEDGER_SIGKILL_TEST_MARKER_FILE) {
      fs.writeFileSync(
        process.env.PSB_LEDGER_SIGKILL_TEST_MARKER_FILE,
        JSON.stringify({ pid: process.pid, stage: 'MID_SQLITE_TX' }) + '\n'
      );
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30000);
    }

    db.exec('COMMIT;');
    inTx = false;
    return result;
  } catch (err) {
    if (inTx) {
      try { db.exec('ROLLBACK;'); } catch {}
    }
    throw err;
  } finally {
    try { db.close(); } catch {}
  }
}

function createReplayLedger(stateDirectory) {
  const resolvedDir = path.resolve(stateDirectory);

  // IV-NX-01: Monotonic epoch + content-digest binding (rejects same-epoch conflicts & superseded replays)
  function verifyAndRecordPolicyRevision(policyEpoch, policyDigestSha256, anchorMinEpoch) {
    return withImmediateTransaction(resolvedDir, db => {
      const hwRow = db.prepare('SELECT MAX(epoch) AS hw FROM policy_revisions').get();
      const highWater = hwRow && Number.isSafeInteger(hwRow.hw) ? hwRow.hw : 0;
      const effectiveFloor = Math.max(highWater, anchorMinEpoch);

      if (policyEpoch < effectiveFloor) {
        throw new Error(`STALE_POLICY_EPOCH_REJECTED: presented=${policyEpoch} floor=${effectiveFloor}`);
      }

      const byDigest = db.prepare('SELECT epoch FROM policy_revisions WHERE policy_digest_sha256 = ?').get(policyDigestSha256);
      if (byDigest && byDigest.epoch < highWater) {
        throw new Error(`SUPERSEDED_POLICY_REPLAY_REJECTED: digest_epoch=${byDigest.epoch} high_water=${highWater}`);
      }

      const byEpoch = db.prepare('SELECT policy_digest_sha256 FROM policy_revisions WHERE epoch = ?').get(policyEpoch);
      if (byEpoch) {
        if (byEpoch.policy_digest_sha256 !== policyDigestSha256) {
          throw new Error(`CONFLICTING_POLICY_CONTENT_AT_SAME_EPOCH: epoch=${policyEpoch}`);
        }
        return { high_water_epoch: Math.max(highWater, policyEpoch), recorded: false };
      }

      if (byDigest && byDigest.epoch !== policyEpoch) {
        throw new Error(`CONFLICTING_POLICY_CONTENT_AT_SAME_EPOCH: digest already bound to epoch=${byDigest.epoch}`);
      }

      db.prepare('INSERT INTO policy_revisions (epoch, policy_digest_sha256, recorded_at) VALUES (?, ?, ?)').run(
        policyEpoch,
        policyDigestSha256,
        new Date().toISOString()
      );
      return { high_water_epoch: Math.max(highWater, policyEpoch), recorded: true };
    });
  }

  function hasConsumedNonce(nonce) {
    return withImmediateTransaction(resolvedDir, db => {
      const row = db.prepare('SELECT nonce FROM consumed_nonces WHERE nonce = ?').get(nonce);
      return Boolean(row);
    });
  }

  function consumeNonce(nonce, grantRef, effect = 'PROMOTE_MEMORY') {
    return withImmediateTransaction(resolvedDir, db => {
      const existing = db.prepare('SELECT nonce FROM consumed_nonces WHERE nonce = ?').get(nonce);
      if (existing) {
        throw new Error(`GRANT_REPLAY_DETECTED: nonce=${nonce}`);
      }
      try {
        db.prepare('INSERT INTO consumed_nonces (nonce, grant_ref, effect, consumed_at) VALUES (?, ?, ?, ?)').run(
          nonce,
          grantRef,
          effect,
          new Date().toISOString()
        );
      } catch (err) {
        if (/UNIQUE|PRIMARY/i.test(err instanceof Error ? err.message : String(err))) {
          throw new Error(`GRANT_REPLAY_DETECTED: nonce=${nonce}`);
        }
        throw err;
      }
      return { consumed: true, nonce };
    });
  }

  // IV-NX-03: Local monotonic lineage floor (detects trailing rollback/omission & forks without breaking appends!)
  function getLineageFloor(repository, targetSubdir) {
    return withImmediateTransaction(resolvedDir, db => {
      const row = db.prepare('SELECT seq, head_sha256 FROM lineage_floors WHERE repository = ? AND target_subdir = ?').get(
        repository.toLowerCase(),
        targetSubdir
      );
      if (!row) return { seq: 0, head_sha256: GENESIS_HEAD };
      return { seq: row.seq, head_sha256: row.head_sha256 };
    });
  }

  function verifyAndAdvanceLineageFloor(repository, targetSubdir, observedSeq, observedHead, hashBySeqFn) {
    const repoL = repository.toLowerCase();
    return withImmediateTransaction(resolvedDir, db => {
      const row = db.prepare('SELECT seq, head_sha256 FROM lineage_floors WHERE repository = ? AND target_subdir = ?').get(
        repoL,
        targetSubdir
      );
      const floorSeq = row ? row.seq : 0;
      const floorHead = row ? row.head_sha256 : GENESIS_HEAD;

      if (observedSeq < floorSeq) {
        throw new Error(`CANONICAL_LINEAGE_LOCAL_ROLLBACK_OR_OMISSION: observed_seq=${observedSeq} local_floor_seq=${floorSeq}`);
      }
      const observedAtFloor = hashBySeqFn(floorSeq);
      if (observedAtFloor !== floorHead) {
        throw new Error(`CANONICAL_LINEAGE_LOCAL_FORK_OR_OMISSION: seq=${floorSeq} observed=${observedAtFloor} local_floor=${floorHead}`);
      }

      if (observedSeq > floorSeq) {
        db.prepare(`
          INSERT INTO lineage_floors (repository, target_subdir, seq, head_sha256, updated_at)
          VALUES (?, ?, ?, ?, ?)
          ON CONFLICT(repository, target_subdir) DO UPDATE SET
            seq = excluded.seq,
            head_sha256 = excluded.head_sha256,
            updated_at = excluded.updated_at
        `).run(repoL, targetSubdir, observedSeq, observedHead, new Date().toISOString());
      }
      return { seq: Math.max(floorSeq, observedSeq), head_sha256: observedSeq > floorSeq ? observedHead : floorHead };
    });
  }

  // V-NX-04: OS kernel-managed exclusive lock (SQLite BEGIN EXCLUSIVE on dedicated per-repo lock DB).
  // Eliminates PID-reuse and user-space stale-lock reclamation completely: the OS kernel (fcntl/LockFileEx)
  // releases the lock instantaneously upon SIGKILL/process exit.
  function acquireKernelExclusiveRepoLock(repoKey) {
    const dir = assertNoSymlinkStateDir(resolvedDir);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const slug = crypto.createHash('sha256').update(String(repoKey)).digest('hex').slice(0, 16);
    const lockDbPath = path.join(dir, `op-lock-${slug}.sqlite`);
    assertSqliteSidecarsSafe(lockDbPath);

    let lockDb;
    try {
      lockDb = new DatabaseSync(lockDbPath, { timeout: 0 });
      lockDb.exec('PRAGMA busy_timeout = 0;');
      lockDb.exec('PRAGMA journal_mode = DELETE;');
      lockDb.exec('BEGIN EXCLUSIVE;');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      try { if (lockDb) lockDb.close(); } catch {}
      if (/locked|busy/i.test(msg)) {
        throw new Error(`OPERATION_LOCK_HELD_BY_LIVE_PROCESS: repo_key=${repoKey}`);
      }
      throw new Error(`OPERATION_LOCK_ERROR: ${msg}`);
    }
    if (process.platform !== 'win32') {
      try { fs.chmodSync(lockDbPath, 0o600); } catch {}
    }
    let released = false;
    return {
      lockDbPath,
      release() {
        if (released) return;
        released = true;
        try { lockDb.exec('ROLLBACK;'); } catch {}
        try { lockDb.close(); } catch {}
      },
    };
  }

  // V-NX-07: Single atomic idempotent reconciliation from authoritative committed Git state -> local SQLite projection.
  function reconcileCommittedPromotionState({
    repository,
    targetSubdir,
    committedNonces,
    observedSeq,
    observedHead,
    hashBySeqFn,
  }) {
    const repoL = repository.toLowerCase();
    return withImmediateTransaction(resolvedDir, db => {
      const reconciledNonces = [];
      const nowIso = new Date().toISOString();
      for (const item of committedNonces || []) {
        const { nonce, grant_ref: grantRef, effect = 'PROMOTE_MEMORY' } = item;
        const existing = db.prepare('SELECT grant_ref, effect FROM consumed_nonces WHERE nonce = ?').get(nonce);
        if (existing) {
          if (existing.grant_ref !== grantRef) {
            throw new Error(`RECONCILIATION_NONCE_CONFLICT: nonce=${nonce}`);
          }
          continue;
        }
        db.prepare('INSERT INTO consumed_nonces (nonce, grant_ref, effect, consumed_at) VALUES (?, ?, ?, ?)').run(
          nonce,
          grantRef,
          effect,
          nowIso
        );
        reconciledNonces.push(nonce);
      }

      const row = db.prepare('SELECT seq, head_sha256 FROM lineage_floors WHERE repository = ? AND target_subdir = ?').get(
        repoL,
        targetSubdir
      );
      const floorSeq = row ? row.seq : 0;
      const floorHead = row ? row.head_sha256 : GENESIS_HEAD;
      if (observedSeq < floorSeq) {
        throw new Error(`CANONICAL_LINEAGE_LOCAL_ROLLBACK_OR_OMISSION: observed_seq=${observedSeq} local_floor_seq=${floorSeq}`);
      }
      const observedAtFloor = hashBySeqFn(floorSeq);
      if (observedAtFloor !== floorHead) {
        throw new Error(`CANONICAL_LINEAGE_LOCAL_FORK_OR_OMISSION: seq=${floorSeq} observed=${observedAtFloor} local_floor=${floorHead}`);
      }
      if (observedSeq > floorSeq) {
        db.prepare(`
          INSERT INTO lineage_floors (repository, target_subdir, seq, head_sha256, updated_at)
          VALUES (?, ?, ?, ?, ?)
          ON CONFLICT(repository, target_subdir) DO UPDATE SET
            seq = excluded.seq,
            head_sha256 = excluded.head_sha256,
            updated_at = excluded.updated_at
        `).run(repoL, targetSubdir, observedSeq, observedHead, nowIso);
      }
      return {
        reconciled_nonces: reconciledNonces,
        total_verified_nonces: (committedNonces || []).length,
        lineage_floor: {
          seq: Math.max(floorSeq, observedSeq),
          head_sha256: observedSeq > floorSeq ? observedHead : floorHead,
        },
      };
    });
  }

  return Object.freeze({
    dbPath: path.join(resolvedDir, LEDGER_FILENAME),
    stateDirectory: resolvedDir,
    verifyStateCustody: opts => verifyOperationalStateCustody(resolvedDir, opts),
    verifyAndRecordPolicyRevision,
    hasConsumedNonce,
    consumeNonce,
    getLineageFloor,
    verifyAndAdvanceLineageFloor,
    acquireKernelExclusiveRepoLock,
    reconcileCommittedPromotionState,
    withImmediateTransaction: fn => withImmediateTransaction(resolvedDir, fn),
  });
}

module.exports = {
  LEDGER_FILENAME,
  verifyOperationalStateCustody,
  createReplayLedger,
};

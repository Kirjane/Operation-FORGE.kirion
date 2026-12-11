"""Shared Local Transactional SQLite WAL Replay, Policy-Revision & Lineage-Floor Store (IV-NX-01, IV-NX-03, IV-NX-06).

Interoperates directly with `second-brain/tools/harness/lib/replay-ledger.js` (Node `node:sqlite`)
on the exact same `authority-replay-ledger.sqlite` file using kernel-managed SQLite WAL +
`BEGIN IMMEDIATE` locks. Strictly anti-replay / anti-rollback state — NEVER stores canonical memory.
"""
from __future__ import annotations

import datetime as dt
import os
import sqlite3
import stat
import time
from pathlib import Path
from typing import Any, Callable

LEDGER_FILENAME = "authority-replay-ledger.sqlite"
INIT_LOCK_FILENAME = "op-lock-ledger-init.sqlite"
REQUIRED_TABLES = ("ledger_meta", "policy_revisions", "consumed_nonces", "lineage_floors", "op_leases")
SCHEMA_VERSION = "4"
GENESIS_HEAD = "0" * 64


def _assert_no_symlink_state_dir(dir_path: Path) -> Path:
    raw = Path(dir_path).absolute()
    cur = Path(raw.anchor)
    for part in raw.parts[1:]:
        cur = cur / part
        if not cur.exists() and not cur.is_symlink():
            break
        if cur.is_symlink() or (hasattr(cur, "is_junction") and cur.is_junction()):
            raise ValueError(f"REPLAY_LEDGER_CUSTODY_INVALID: symlink {cur}")
        real = cur.resolve()
        eq = str(real).lower() == str(cur).lower() if os.name == "nt" else str(real) == str(cur)
        if not eq:
            raise ValueError(f"REPLAY_LEDGER_CUSTODY_INVALID: path alias {cur}")
    return raw


def _assert_not_symlink_or_hardlink(file_path: Path) -> None:
    try:
        st = os.stat(file_path, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or (hasattr(file_path, "is_junction") and file_path.is_junction()):
        raise ValueError(f"REPLAY_LEDGER_CUSTODY_INVALID: {file_path}")
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError(f"REPLAY_LEDGER_CUSTODY_INVALID: {file_path}")


def _assert_sqlite_sidecars_safe(base_db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        _assert_not_symlink_or_hardlink(Path(f"{base_db_path}{suffix}"))


def verify_operational_state_custody(state_dir: Path, *, require_isolated_state: bool = False) -> dict[str, Any]:
    """D-04: Validate operational state directory, SQLite sidecars, and ancestor chain custody."""
    safe_dir = _assert_no_symlink_state_dir(Path(state_dir))
    safe_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    dir_st = os.stat(safe_dir, follow_symlinks=False)
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        raise ValueError(f"REPLAY_LEDGER_CUSTODY_INVALID: {safe_dir}")
    db_path = safe_dir / LEDGER_FILENAME
    _assert_sqlite_sidecars_safe(db_path)
    for entry in safe_dir.iterdir():
        if entry.name.startswith("op-lock-") and entry.name.endswith(".sqlite"):
            _assert_sqlite_sidecars_safe(entry)

    if os.name == "nt" or not hasattr(os, "geteuid"):
        res = {
            "status": "FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL",
            "isolated": False,
            "detail": "non_posix_platform",
        }
        if require_isolated_state:
            raise ValueError(f"OPERATIONAL_STATE_CUSTODY_UNSATISFIED: {res['detail']}")
        return res

    euid = os.geteuid()
    uid = os.getuid() if hasattr(os, "getuid") else euid
    if euid == 0 or uid == 0:
        res = {
            "status": "FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL",
            "isolated": False,
            "detail": "executor_running_as_root_uid_0",
        }
        if require_isolated_state:
            raise ValueError(f"OPERATIONAL_STATE_CUSTODY_UNSATISFIED: {res['detail']}")
        return res

    if dir_st.st_uid != euid or (dir_st.st_mode & 0o077) != 0:
        detail = f"state_dir_mode_or_owner_violation:{safe_dir}:uid={dir_st.st_uid}:euid={euid}:mode={oct(dir_st.st_mode & 0o777)}"
        if require_isolated_state:
            raise ValueError(f"OPERATIONAL_STATE_CUSTODY_UNSATISFIED: {detail}")
        return {"status": "FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL", "isolated": False, "detail": detail}

    state_files: list[Path] = [Path(f"{db_path}{s}") for s in ("", "-wal", "-shm", "-journal")]
    for entry in safe_dir.iterdir():
        if entry.name.startswith("op-lock-") and (
            entry.name.endswith(".sqlite")
            or entry.name.endswith(".sqlite-wal")
            or entry.name.endswith(".sqlite-shm")
            or entry.name.endswith(".sqlite-journal")
        ):
            state_files.append(entry)
    for fp in state_files:
        if not fp.exists() and not fp.is_symlink():
            continue
        st = os.stat(fp, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != euid or (st.st_mode & 0o077) != 0:
            detail = f"state_file_mode_or_owner_violation:{fp}:uid={st.st_uid}:euid={euid}:mode={oct(st.st_mode & 0o777)}"
            if require_isolated_state:
                raise ValueError(f"OPERATIONAL_STATE_CUSTODY_UNSATISFIED: {detail}")
            return {"status": "FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL", "isolated": False, "detail": detail}

    resolved_dir = safe_dir.resolve()
    cur = Path(resolved_dir.anchor)
    ancestors = [cur]
    for part in resolved_dir.parent.parts[1:]:
        cur = cur / part
        ancestors.append(cur)
    for anc in ancestors:
        st = os.stat(anc, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode) or (st.st_mode & 0o022) != 0 or st.st_uid not in (0, euid):
            detail = f"unsafe_state_ancestor:{anc}:uid={st.st_uid}:mode={oct(st.st_mode & 0o777)}"
            if require_isolated_state:
                raise ValueError(f"OPERATIONAL_STATE_CUSTODY_UNSATISFIED: {detail}")
            return {"status": "FIXTURE_SHARED_STATE_DIR_NON_OPERATIONAL", "isolated": False, "detail": detail}

    return {"status": "EXCLUSIVE_UID_PROTECTED_STATE_DIR", "isolated": True, "detail": None}


def _acquire_init_lock(state_dir: Path) -> sqlite3.Connection:
    init_lock_path = state_dir / INIT_LOCK_FILENAME
    _assert_sqlite_sidecars_safe(init_lock_path)
    # Pre-create with 0600 so exclusive-UID state custody holds even before SQLite opens the lock DB.
    pre_fd = os.open(str(init_lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    os.close(pre_fd)
    if os.name != "nt":
        try:
            os.chmod(init_lock_path, 0o600)
        except OSError:
            pass

    lock_conn: sqlite3.Connection | None = None
    locked = False
    try:
        lock_conn = sqlite3.connect(str(init_lock_path), timeout=5.0, isolation_level=None)
        lock_conn.execute("PRAGMA busy_timeout = 5000;")
        deadline = time.monotonic() + 10.0
        while not locked:
            try:
                lock_conn.execute("BEGIN EXCLUSIVE;")
                locked = True
            except sqlite3.OperationalError as exc:
                if ("locked" not in str(exc).lower() and "busy" not in str(exc).lower()) or time.monotonic() > deadline:
                    raise
                time.sleep(0.015)
        if os.name != "nt":
            try:
                os.chmod(init_lock_path, 0o600)
            except OSError:
                pass
        return lock_conn
    except Exception as exc:
        if locked and lock_conn is not None:
            try:
                lock_conn.execute("ROLLBACK;")
            except Exception:
                pass
        if lock_conn is not None:
            try:
                lock_conn.close()
            except Exception:
                pass
        raise ValueError(f"REPLAY_LEDGER_INIT_LOCK_ERROR: {exc}") from exc


def _release_init_lock(lock_conn: sqlite3.Connection | None) -> None:
    if lock_conn is None:
        return
    try:
        lock_conn.execute("ROLLBACK;")
    except Exception:
        pass
    try:
        lock_conn.close()
    except Exception:
        pass


class ReplayLedger:
    def __init__(self, state_dir: Path) -> None:
        self.state_dir = _assert_no_symlink_state_dir(Path(state_dir))
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db_path = self.state_dir / LEDGER_FILENAME

    def verify_state_custody(self, *, require_isolated_state: bool = False) -> dict[str, Any]:
        return verify_operational_state_custody(self.state_dir, require_isolated_state=require_isolated_state)

    def _open_db(self) -> sqlite3.Connection:
        _assert_no_symlink_state_dir(self.state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        # F-01: Serialize cold-start 0-byte check, WAL switch, and DDL across Python & Node via kernel lock.
        init_lock = _acquire_init_lock(self.state_dir)
        conn: sqlite3.Connection | None = None
        init_tx = False
        try:
            _assert_sqlite_sidecars_safe(self.db_path)
            existed = self.db_path.exists()
            if existed and self.db_path.stat().st_size == 0:
                raise ValueError("REPLAY_LEDGER_CORRUPT: empty pre-existing sqlite file")

            try:
                conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA busy_timeout = 5000;")
                qc = conn.execute("PRAGMA quick_check;").fetchone()
                if qc is None or qc[0] != "ok":
                    raise ValueError(f"quick_check={qc[0] if qc else 'null'}")
                jm = conn.execute("PRAGMA journal_mode;").fetchone()
                if jm is None or str(jm[0]).lower() != "wal":
                    conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute("PRAGMA synchronous = FULL;")
                conn.execute("PRAGMA foreign_keys = ON;")
            except Exception as exc:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = None
                raise ValueError(f"REPLAY_LEDGER_CORRUPT: {exc}") from exc

            needs_schema_init = not existed
            if existed:
                existing_tables = {
                    r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                if existing_tables:
                    for t in REQUIRED_TABLES:
                        if t not in existing_tables:
                            raise ValueError(f"missing required table {t}")
                    ver = conn.execute("SELECT value FROM ledger_meta WHERE key='schema_version'").fetchone()
                    if ver is None or ver[0] != SCHEMA_VERSION:
                        raise ValueError(f"unexpected schema_version={ver[0] if ver else 'missing'}")
                else:
                    needs_schema_init = True

            if needs_schema_init:
                init_deadline = time.monotonic() + 5.0
                while not init_tx:
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        init_tx = True
                    except sqlite3.OperationalError as exc:
                        if ("locked" not in str(exc).lower() and "busy" not in str(exc).lower()) or time.monotonic() > init_deadline:
                            raise
                        time.sleep(0.015)

                for ddl in (
                    "CREATE TABLE IF NOT EXISTS ledger_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
                    "CREATE TABLE IF NOT EXISTS policy_revisions (epoch INTEGER PRIMARY KEY, policy_digest_sha256 TEXT NOT NULL UNIQUE, recorded_at TEXT NOT NULL)",
                    "CREATE TABLE IF NOT EXISTS consumed_nonces (nonce TEXT PRIMARY KEY, grant_ref TEXT NOT NULL, effect TEXT NOT NULL, consumed_at TEXT NOT NULL)",
                    "CREATE TABLE IF NOT EXISTS lineage_floors (repository TEXT NOT NULL, target_subdir TEXT NOT NULL, seq INTEGER NOT NULL, head_sha256 TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (repository, target_subdir))",
                    "CREATE TABLE IF NOT EXISTS op_leases (repo_key TEXT PRIMARY KEY, tx_id TEXT NOT NULL, op TEXT NOT NULL, owner_token TEXT NOT NULL, holder_pid INTEGER NOT NULL, started_at TEXT NOT NULL)",
                ):
                    conn.execute(ddl)
                conn.execute("INSERT OR IGNORE INTO ledger_meta (key, value) VALUES ('schema_version', ?)", (SCHEMA_VERSION,))
                conn.execute(
                    "INSERT OR IGNORE INTO ledger_meta (key, value) VALUES ('durability_boundary', ?)",
                    ("PROCESS_CRASH_ATOMIC_NOT_POWER_LOSS_GUARANTEED",),
                )
                conn.execute("COMMIT;")
                init_tx = False

            if os.name != "nt":
                for suffix in ("", "-wal", "-shm"):
                    fp = Path(f"{self.db_path}{suffix}")
                    try:
                        if fp.exists():
                            os.chmod(fp, 0o600)
                    except OSError:
                        pass
            return conn
        except Exception as exc:
            if init_tx and conn is not None:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            msg = str(exc)
            if msg.startswith("REPLAY_LEDGER_CORRUPT:") or msg.startswith("REPLAY_LEDGER_CUSTODY_INVALID:"):
                raise
            raise ValueError(f"REPLAY_LEDGER_CORRUPT: {msg}") from exc
        finally:
            _release_init_lock(init_lock)

    def _with_immediate(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        conn = self._open_db()
        in_tx = False
        try:
            deadline = time.monotonic() + 5.0
            while not in_tx:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                    in_tx = True
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                        raise
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.015)
            result = fn(conn)
            conn.execute("COMMIT;")
            in_tx = False
            return result
        except Exception:
            if in_tx:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
            raise
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def verify_and_record_policy_revision(self, policy_epoch: int, policy_digest_sha256: str, anchor_min_epoch: int) -> dict[str, Any]:
        def _op(conn: sqlite3.Connection) -> dict[str, Any]:
            row = conn.execute("SELECT MAX(epoch) AS hw FROM policy_revisions").fetchone()
            hw = int(row["hw"]) if row is not None and row["hw"] is not None else 0
            floor = max(hw, anchor_min_epoch)
            if policy_epoch < floor:
                raise ValueError(f"STALE_POLICY_EPOCH_REJECTED: presented={policy_epoch} floor={floor}")

            by_digest = conn.execute(
                "SELECT epoch FROM policy_revisions WHERE policy_digest_sha256 = ?", (policy_digest_sha256,)
            ).fetchone()
            if by_digest is not None and int(by_digest["epoch"]) < hw:
                raise ValueError(f"SUPERSEDED_POLICY_REPLAY_REJECTED: digest_epoch={by_digest['epoch']} high_water={hw}")

            by_epoch = conn.execute(
                "SELECT policy_digest_sha256 FROM policy_revisions WHERE epoch = ?", (policy_epoch,)
            ).fetchone()
            if by_epoch is not None:
                if by_epoch["policy_digest_sha256"] != policy_digest_sha256:
                    raise ValueError(f"CONFLICTING_POLICY_CONTENT_AT_SAME_EPOCH: epoch={policy_epoch}")
                return {"high_water_epoch": max(hw, policy_epoch), "recorded": False}

            if by_digest is not None and int(by_digest["epoch"]) != policy_epoch:
                raise ValueError(f"CONFLICTING_POLICY_CONTENT_AT_SAME_EPOCH: digest bound to epoch={by_digest['epoch']}")

            now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            conn.execute(
                "INSERT INTO policy_revisions (epoch, policy_digest_sha256, recorded_at) VALUES (?, ?, ?)",
                (policy_epoch, policy_digest_sha256, now_utc),
            )
            return {"high_water_epoch": max(hw, policy_epoch), "recorded": True}

        return self._with_immediate(_op)

    def has_consumed_nonce(self, nonce: str) -> bool:
        def _op(conn: sqlite3.Connection) -> bool:
            row = conn.execute("SELECT nonce FROM consumed_nonces WHERE nonce = ?", (nonce,)).fetchone()
            return row is not None

        return bool(self._with_immediate(_op))

    def consume_nonce(self, nonce: str, grant_ref: str, effect: str = "PROPOSAL_DISPOSITION", *, min_epoch: int | None = None, grant_epoch: int | None = None) -> dict[str, Any]:
        def _op(conn: sqlite3.Connection) -> dict[str, Any]:
            if grant_epoch is not None and min_epoch is not None:
                row = conn.execute("SELECT MAX(epoch) AS hw FROM policy_revisions").fetchone()
                hw = int(row["hw"]) if row is not None and row["hw"] is not None else 0
                if grant_epoch < max(hw, min_epoch):
                    raise ValueError("STALE_POLICY_EPOCH")
            existing = conn.execute("SELECT nonce FROM consumed_nonces WHERE nonce = ?", (nonce,)).fetchone()
            if existing is not None:
                raise ValueError(f"GRANT_REPLAY_DETECTED: nonce={nonce}")
            now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            try:
                conn.execute(
                    "INSERT INTO consumed_nonces (nonce, grant_ref, effect, consumed_at) VALUES (?, ?, ?, ?)",
                    (nonce, grant_ref, effect, now_utc),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"GRANT_REPLAY_DETECTED: nonce={nonce}") from exc
            return {"consumed": True, "nonce": nonce}

        return self._with_immediate(_op)

    def verify_and_advance_lineage_floor(
        self,
        repository: str,
        target_subdir: str,
        observed_seq: int,
        observed_head: str,
        hash_by_seq_fn: Callable[[int], str],
    ) -> dict[str, Any]:
        repo_l = repository.lower()

        def _op(conn: sqlite3.Connection) -> dict[str, Any]:
            row = conn.execute(
                "SELECT seq, head_sha256 FROM lineage_floors WHERE repository = ? AND target_subdir = ?",
                (repo_l, target_subdir),
            ).fetchone()
            floor_seq = int(row["seq"]) if row is not None else 0
            floor_head = str(row["head_sha256"]) if row is not None else GENESIS_HEAD

            if observed_seq < floor_seq:
                raise ValueError(f"CANONICAL_LINEAGE_LOCAL_ROLLBACK_OR_OMISSION: observed_seq={observed_seq} local_floor_seq={floor_seq}")
            observed_at_floor = hash_by_seq_fn(floor_seq)
            if observed_at_floor != floor_head:
                raise ValueError(f"CANONICAL_LINEAGE_LOCAL_FORK_OR_OMISSION: seq={floor_seq}")

            if observed_seq > floor_seq:
                now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                conn.execute(
                    """
                    INSERT INTO lineage_floors (repository, target_subdir, seq, head_sha256, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(repository, target_subdir) DO UPDATE SET
                      seq = excluded.seq,
                      head_sha256 = excluded.head_sha256,
                      updated_at = excluded.updated_at
                    """,
                    (repo_l, target_subdir, observed_seq, observed_head, now_utc),
                )
            return {"seq": max(floor_seq, observed_seq), "head_sha256": observed_head if observed_seq > floor_seq else floor_head}

        return self._with_immediate(_op)

    def reconcile_committed_promotion_state(
        self,
        repository: str,
        target_subdir: str,
        committed_nonces: list[dict[str, str]],
        observed_seq: int,
        observed_head: str,
        hash_by_seq_fn: Callable[[int], str],
    ) -> dict[str, Any]:
        """V-NX-07: Atomically reconcile committed Git promotion nonces and lineage floor into local SQLite."""
        repo_l = repository.lower()

        def _op(conn: sqlite3.Connection) -> dict[str, Any]:
            reconciled: list[str] = []
            now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            for item in committed_nonces:
                nonce = item["nonce"]
                grant_ref = item["grant_ref"]
                effect = item.get("effect", "PROMOTE_MEMORY")
                existing = conn.execute(
                    "SELECT grant_ref FROM consumed_nonces WHERE nonce = ?", (nonce,)
                ).fetchone()
                if existing is not None:
                    if existing["grant_ref"] != grant_ref:
                        raise ValueError(f"RECONCILIATION_NONCE_CONFLICT: nonce={nonce}")
                    continue
                conn.execute(
                    "INSERT INTO consumed_nonces (nonce, grant_ref, effect, consumed_at) VALUES (?, ?, ?, ?)",
                    (nonce, grant_ref, effect, now_utc),
                )
                reconciled.append(nonce)

            row = conn.execute(
                "SELECT seq, head_sha256 FROM lineage_floors WHERE repository = ? AND target_subdir = ?",
                (repo_l, target_subdir),
            ).fetchone()
            floor_seq = int(row["seq"]) if row is not None else 0
            floor_head = str(row["head_sha256"]) if row is not None else GENESIS_HEAD
            if observed_seq < floor_seq:
                raise ValueError(f"CANONICAL_LINEAGE_LOCAL_ROLLBACK_OR_OMISSION: observed_seq={observed_seq} local_floor_seq={floor_seq}")
            if hash_by_seq_fn(floor_seq) != floor_head:
                raise ValueError(f"CANONICAL_LINEAGE_LOCAL_FORK_OR_OMISSION: seq={floor_seq}")
            if observed_seq > floor_seq:
                conn.execute(
                    """
                    INSERT INTO lineage_floors (repository, target_subdir, seq, head_sha256, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(repository, target_subdir) DO UPDATE SET
                      seq = excluded.seq,
                      head_sha256 = excluded.head_sha256,
                      updated_at = excluded.updated_at
                    """,
                    (repo_l, target_subdir, observed_seq, observed_head, now_utc),
                )
            return {
                "reconciled_nonces": reconciled,
                "total_verified_nonces": len(committed_nonces),
                "lineage_floor": {
                    "seq": max(floor_seq, observed_seq),
                    "head_sha256": observed_head if observed_seq > floor_seq else floor_head,
                },
            }

        return self._with_immediate(_op)

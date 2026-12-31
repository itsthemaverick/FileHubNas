"""SQLite persistence: sessions, login throttling, the upload journal, transfer and audit logs.

Why SQLite and not JSON (RISKS.md R7): the resumable-upload journal and the failed-login counters
are the two pieces of state where a crash mid-write is actually harmful — a half-written JSON file
either loses an in-progress multi-GB upload's part list or forces a full re-upload, and a lost
login counter silently resets an attacker's backoff. SQLite gives us both with no server process.

Connection rules that matter on Windows:
* **one connection per thread.** sqlite3 objects are not shareable across threads and waitress is
  many-threaded; a thread-local dict is the whole complexity budget here.
* ``check_same_thread=False`` is *not* used to dodge that rule — the connection is still only ever
  touched by the thread that created it; the flag only lets us hand it to that thread's helper
  functions that run under ``ThreadPoolExecutor``'s naming.
* WAL so the GUI's log viewer can read while the worker writes. On a network share WAL is unsafe,
  but app data is always local (%LOCALAPPDATA%), so this is fine — and ``busy_timeout`` covers the
  GUI-thread-vs-server-thread case regardless.
* ``PRAGMA user_version`` carries the schema version; migrations are additive and forward-only, and
  a *newer* file is refused rather than silently truncated.
"""

from __future__ import annotations

import contextlib
import logging
import sqlite3
import threading
from collections.abc import Iterator
from pathlib import Path

from . import paths

log = logging.getLogger("filehubnas.db")

SCHEMA_VERSION = 1

#: Statement run on every new connection. Anything that must hold for correctness lives here, not
#: only in the migration, so a connection opened against a pre-existing file is configured too.
_PRAGMAS: tuple[str, ...] = (
    "PRAGMA journal_mode=WAL",
    "PRAGMA busy_timeout=5000",
    "PRAGMA synchronous=NORMAL",
    "PRAGMA foreign_keys=ON",
    "PRAGMA temp_store=MEMORY",
    "PRAGMA cache_size=-8000",
)

_LOCK = threading.RLock()
_LOCAL = threading.local()
_PATH: Path | None = None
_READY = False

#: Explicit transaction helper: SQLite autocommits DDL, and a bare ``with conn:`` commits on success
#: but does *not* roll back a partially-issued statement the caller retried, so writes go through
#: this to get real BEGIN IMMEDIATE semantics (a single writer at a time).
_DDL = """
CREATE TABLE IF NOT EXISTS settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  REAL NOT NULL
);

-- Signed-in devices. The token, not the PIN, is what the cookie carries; a role is bound here so a
-- PIN rotation does not silently keep an old session privileged.
CREATE TABLE IF NOT EXISTS sessions (
    token        TEXT PRIMARY KEY,
    role         TEXT NOT NULL CHECK (role IN ('readonly','readwrite')),
    -- Stored alongside the session it belongs to, not in a key-value table: revoking a device must
    -- be one DELETE, and "which token pairs with which cookie" cannot drift out of sync.
    csrf_token   TEXT NOT NULL DEFAULT '',
    created_at   REAL NOT NULL,
    last_seen    REAL NOT NULL,
    client_ip    TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT '',
    device_name  TEXT NOT NULL DEFAULT '',
    revoked_at   REAL
);
CREATE INDEX IF NOT EXISTS sessions_last_seen_idx ON sessions(last_seen);

-- Per-IP *and* per-identifier counters, persisted so an app restart cannot reset a brute-force
-- backoff. ``attempts`` is cumulative for the window; ``locked_until`` is the enforceable field.
CREATE TABLE IF NOT EXISTS login_attempts (
    bucket        TEXT PRIMARY KEY,
    attempts      INTEGER NOT NULL DEFAULT 0,
    first_at      REAL NOT NULL,
    last_at       REAL NOT NULL,
    locked_until  REAL NOT NULL DEFAULT 0
);

-- The resumable-upload journal. ``sha256`` is the whole-file hash the client promises; parts are
-- tracked in upload_parts so a reconnect can ask "what is missing" instead of re-sending a 2 GB
-- video because the browser tab died on part 400.
CREATE TABLE IF NOT EXISTS uploads (
    upload_id     TEXT PRIMARY KEY,
    session_token TEXT,
    dest_virtual  TEXT NOT NULL,
    filename      TEXT NOT NULL,
    size          INTEGER NOT NULL,
    mtime         REAL,
    sha256        TEXT,
    chunk_size    INTEGER NOT NULL DEFAULT 4194304,
    received      INTEGER NOT NULL DEFAULT 0,
    state         TEXT NOT NULL CHECK (state IN ('open','assembling','done','failed','abandoned')),
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL
    -- Deliberately NO foreign key on session_token. A part already on disk is paid-for bytes: if the
    -- session row is purged (stale-device sweep, or a re-login) an FK would make the *resume* fail
    -- with an integrity error, and the user would lose a multi-GB upload to a bookkeeping row.
    -- Sessions are soft references here, indexed for the "my uploads" view.
);
CREATE INDEX IF NOT EXISTS uploads_state_idx ON uploads(state);
CREATE INDEX IF NOT EXISTS uploads_session_idx ON uploads(session_token);
CREATE INDEX IF NOT EXISTS uploads_resume_idx ON uploads(session_token, filename, size, mtime);

CREATE TABLE IF NOT EXISTS upload_parts (
    upload_id  TEXT NOT NULL,
    part_no    INTEGER NOT NULL,
    size       INTEGER NOT NULL,
    sha256     TEXT NOT NULL DEFAULT '',
    received_at REAL NOT NULL,
    PRIMARY KEY (upload_id, part_no),
    FOREIGN KEY (upload_id) REFERENCES uploads(upload_id) ON DELETE CASCADE
);

-- Byte-level history for the speed graph and for "did the hash match?" after the fact.
CREATE TABLE IF NOT EXISTS transfer_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL CHECK (kind IN ('upload','download')),
    upload_id   TEXT,
    path        TEXT NOT NULL,
    client_ip   TEXT NOT NULL DEFAULT '',
    bytes       INTEGER NOT NULL,
    sha256      TEXT NOT NULL DEFAULT '',
    verified    INTEGER NOT NULL DEFAULT 0,
    elapsed     REAL NOT NULL DEFAULT 0,
    started_at  REAL NOT NULL,
    finished_at REAL
);
CREATE INDEX IF NOT EXISTS transfer_log_started_idx ON transfer_log(started_at);

-- Security-relevant events only: logins, denials, revocations, firewall changes. Written by the
-- request thread, read by the GUI's Diagnostics page. Kept separate from transfer_log because the
-- audit trail must survive a user clearing their transfer history.
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         REAL NOT NULL,
    event      TEXT NOT NULL,
    subject    TEXT NOT NULL DEFAULT '',
    client_ip  TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS audit_log_at_idx ON audit_log(at);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def database_path() -> Path:
    return _PATH if _PATH is not None else paths.db_path()


def connect(path: Path | str | None = None) -> sqlite3.Connection:
    """Open (and configure) this thread's connection, creating the schema on first use."""
    global _PATH, _READY
    target = Path(path) if path else database_path()
    with _LOCK:
        if _PATH is not None and target != _PATH:
            # A test (or a second share root) pointed us somewhere else: drop pooled connections.
            _LOCAL.__dict__.pop("conn", None)
            _READY = False
        _PATH = target
        conn = getattr(_LOCAL, "conn", None)
        if conn is not None:
            return conn
        target.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(target), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        for pragma in _PRAGMAS:
            try:
                conn.execute(pragma)
            except sqlite3.DatabaseError as exc:  # pragma: no cover - WAL needs a writable dir
                log.warning("pragma %r failed: %s (continuing without it)", pragma, exc)
        _LOCAL.conn = conn
        if not _READY:
            _migrate(conn)
            _READY = True
        return conn


def _migrate(conn: sqlite3.Connection) -> None:
    version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if version > SCHEMA_VERSION:
        raise RuntimeError(
            f"database was written by a newer FileHubNAS (schema {version} > {SCHEMA_VERSION}); "
            "refusing to open it so the newer install's data is not corrupted"
        )
    if version == SCHEMA_VERSION:
        return
    log.info("migrating database schema %s -> %s at %s", version, SCHEMA_VERSION, database_path())
    # ``executescript`` commits any pending transaction before it runs (a documented sqlite3 quirk),
    # so DDL must NOT be wrapped in transaction() — the wrapper's COMMIT would then fail with
    # "cannot commit - no transaction is active". The statements below are all idempotent
    # IF NOT EXISTS, and user_version is written last, which is what makes a crash mid-create
    # recoverable: the next open simply runs the same idempotent DDL again.
    conn.executescript(_DDL)
    # Additive migrations land here as `if version < 2: conn.executescript(_V2)` etc.
    conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    conn.execute(
        "INSERT INTO meta(key,value) VALUES('created_by',?) ON CONFLICT(key) DO NOTHING",
        (_app_version(),),
    )


def _app_version() -> str:
    from .appinfo import APP_VERSION

    return APP_VERSION


@contextlib.contextmanager
def transaction(conn: sqlite3.Connection | None = None) -> Iterator[sqlite3.Connection]:
    """BEGIN IMMEDIATE … COMMIT / ROLLBACK. Nested use reuses the outer transaction."""
    connection = conn or connect()
    depth = getattr(_LOCAL, "depth", 0)
    if depth:
        _LOCAL.depth = depth + 1
        try:
            yield connection
        finally:
            _LOCAL.depth = depth
        return
    connection.execute("BEGIN IMMEDIATE")
    _LOCAL.depth = 1
    try:
        yield connection
    except BaseException:
        if connection.in_transaction:
            with contextlib.suppress(sqlite3.Error):
                connection.execute("ROLLBACK")
        _LOCAL.depth = 0
        raise
    else:
        # in_transaction is False if the body committed or executed DDL itself; issuing COMMIT then
        # is the "cannot commit" error seen during schema creation.
        if connection.in_transaction:
            connection.execute("COMMIT")
        _LOCAL.depth = 0


def close() -> None:
    """Close this thread's connection (used at shutdown and between tests)."""
    conn = getattr(_LOCAL, "conn", None)
    global _READY
    if conn is not None:
        with contextlib.suppress(sqlite3.Error):
            conn.commit()
            conn.close()
    _LOCAL.__dict__.pop("conn", None)
    _LOCAL.depth = 0
    _READY = False


def reset_for_tests(path: Path | str | None = None) -> None:
    global _PATH, _READY
    close()
    with _LOCK:
        _PATH = Path(path) if path else None
        _READY = False


def checkpoint() -> None:
    """Fold the WAL back into the main file (clean shutdown, and before a backup copy)."""
    conn = connect()
    with contextlib.suppress(sqlite3.Error):
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def query(sql: str, params: tuple | dict = ()) -> list[sqlite3.Row]:
    return list(connect().execute(sql, params).fetchall())


def query_one(sql: str, params: tuple | dict = ()) -> sqlite3.Row | None:
    return connect().execute(sql, params).fetchone()


def execute(sql: str, params: tuple | dict = ()) -> int:
    with transaction() as conn:
        return conn.execute(sql, params).rowcount or 0


# --------------------------------------------------------------------------- settings kv
def get_setting(key: str, default: str | None = None) -> str | None:
    row = query_one("SELECT value FROM settings WHERE key=?", (key,))
    return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    import time

    with transaction() as conn:
        conn.execute(
            "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (key, value, time.time()),
        )


def audit(event: str, *, subject: str = "", client_ip: str = "", detail: str = "") -> None:
    """Security-relevant events. Never store secrets here — this table is shown in the GUI."""
    import time

    with transaction() as conn:
        conn.execute(
            "INSERT INTO audit_log(at,event,subject,client_ip,detail) VALUES(?,?,?,?,?)",
            (time.time(), event, subject, client_ip, detail[:500]),
        )


def integrity_check() -> str:
    """Used by ``--doctor`` and by the Diagnostics page."""
    conn = connect()
    row = conn.execute("PRAGMA integrity_check").fetchone()
    journal = conn.execute("PRAGMA journal_mode").fetchone()
    version = conn.execute("PRAGMA user_version").fetchone()
    return (
        f"integrity={row[0] if row else '?'} journal={journal[0] if journal else '?'} "
        f"schema={version[0] if version else '?'} path={database_path()}"
    )


__all__ = [
    "SCHEMA_VERSION",
    "audit",
    "checkpoint",
    "close",
    "connect",
    "database_path",
    "execute",
    "get_setting",
    "integrity_check",
    "query",
    "query_one",
    "reset_for_tests",
    "set_setting",
    "transaction",
]

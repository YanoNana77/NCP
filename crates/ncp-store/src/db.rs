//! SQLite connection + schema bootstrap.

use std::path::Path;
use std::sync::Arc;

use parking_lot::Mutex;
use rusqlite::Connection;

use ncp_types::error::{NcpError, NcpResult};

/// Convert a rusqlite error into an [`NcpError`]. Used at the store's boundary
/// where we do not go through [`Store::with_conn`].
pub(crate) fn re(e: rusqlite::Error) -> NcpError {
    NcpError::Store(e.to_string())
}

/// A node's persistent store. Wraps a SQLite connection behind a mutex so it is
/// `Send + Sync` and safe to share across tasks.
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    /// Directory for content-addressed blobs (None = in-memory / temp store).
    pub blob_dir: Option<std::path::PathBuf>,
}

/// The current schema version. Bump when adding tables/columns; migrations are
/// applied in [`Store::open`].
const SCHEMA_VERSION: i64 = 2;

impl Store {
    /// Open (creating if needed) a store at `path`. Use `":memory:"` for an
    /// ephemeral in-memory store (useful for tests).
    pub fn open(path: impl AsRef<Path>) -> NcpResult<Self> {
        let path = path.as_ref();
        let blob_dir = if path == Path::new(":memory:") {
            None
        } else {
            let mut bp = path.to_path_buf();
            bp.set_extension("blobs");
            std::fs::create_dir_all(&bp)?;
            Some(bp)
        };

        let conn = Connection::open(path).map_err(re)?;
        // Hardened SQLite pragmas (design §9).
        conn.pragma_update(None, "journal_mode", "WAL").ok();
        conn.pragma_update(None, "synchronous", "NORMAL").ok();
        conn.pragma_update(None, "foreign_keys", "ON").ok();
        conn.pragma_update(None, "busy_timeout", 5000).ok();

        let store = Store {
            conn: Arc::new(Mutex::new(conn)),
            blob_dir,
        };
        store.apply_schema()?;
        Ok(store)
    }

    /// Open an in-memory store (transient, for tests/relays).
    pub fn open_in_memory() -> NcpResult<Self> {
        Self::open(":memory:")
    }

    fn apply_schema(&self) -> NcpResult<()> {
        let conn = self.conn.lock();
        let version: i64 = conn
            .query_row(
                "SELECT user_version FROM pragma_user_version",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        // Create base tables only on a fresh database (version 0). Existing
        // databases are brought forward by the idempotent per-version migrations
        // below, so an upgrade never re-runs the full DDL.
        if version == 0 {
            // All DDL in one transaction for atomicity.
            conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS events (
                id            BLOB NOT NULL PRIMARY KEY,
                channel       BLOB,
                kind          INTEGER NOT NULL,
                created_at    INTEGER NOT NULL,
                pubkey        BLOB NOT NULL,
                content       BLOB NOT NULL,
                content_hash  BLOB NOT NULL,
                content_len   INTEGER NOT NULL,
                sig           BLOB NOT NULL,
                tags          BLOB,
                seen_at       INTEGER NOT NULL,
                expired_at    INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_events_channel_at ON events(channel, created_at);
            CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
            CREATE INDEX IF NOT EXISTS idx_events_expired ON events(expired_at) WHERE expired_at IS NOT NULL;

            CREATE TABLE IF NOT EXISTS channels (
                id             BLOB NOT NULL PRIMARY KEY,
                meta_blob      BLOB NOT NULL,
                policy_json    BLOB NOT NULL,
                created_at     INTEGER NOT NULL,
                quota_bytes    INTEGER NOT NULL,
                used_bytes     INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS dht_store (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                key        BLOB NOT NULL,
                value      BLOB NOT NULL,
                publisher_pk BLOB,
                expires_at INTEGER NOT NULL,
                pow        INTEGER NOT NULL DEFAULT 0,
                stored_at  INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_dht_key ON dht_store(key);
            CREATE INDEX IF NOT EXISTS idx_dht_expires ON dht_store(expires_at);

            CREATE TABLE IF NOT EXISTS peers (
                node_id     BLOB NOT NULL PRIMARY KEY,
                endpoints   BLOB NOT NULL,
                last_seen   INTEGER NOT NULL,
                score       INTEGER NOT NULL DEFAULT 0,
                pubkey      BLOB
            );

            CREATE TABLE IF NOT EXISTS watermarks (
                channel    BLOB NOT NULL,
                peer_node  BLOB NOT NULL,
                since_id   BLOB,
                since_at   INTEGER NOT NULL,
                PRIMARY KEY (channel, peer_node)
            );

            CREATE TABLE IF NOT EXISTS blobs (
                sha256   BLOB NOT NULL PRIMARY KEY,
                size     INTEGER NOT NULL,
                stored_at INTEGER NOT NULL,
                refs     INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS schema_meta (
                key   TEXT PRIMARY KEY,
                value INTEGER NOT NULL
            );
            ",
            )
            .map_err(re)?;
        }
        // --- idempotent migrations for existing databases -------------------
        // v2: add the `tags` column to events. Event tags were previously not
        // persisted, which broke content-addressing (id/signature) for any
        // tagged event (every chat message carries an `exp` tag).
        if !Store::has_column(&conn, "events", "tags") {
            conn.execute("ALTER TABLE events ADD COLUMN tags BLOB", [])
                .map_err(re)?;
        }
        // Record the schema version (also on a freshly-created DB).
        conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES('schema_version', ?1)",
            [SCHEMA_VERSION],
        ).map_err(re)?;
        // user_version is a special pragma table: set via PRAGMA, not UPDATE.
        let sql = format!("PRAGMA user_version = {SCHEMA_VERSION}");
        conn.execute(&sql, []).map_err(re)?;
        Ok(())
    }

    /// Whether a table has a column of the given name (used by migrations).
    fn has_column(conn: &Connection, table: &str, column: &str) -> bool {
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(re)
            .unwrap_or_else(|_| panic!("PRAGMA table_info({table})"));
        let mut rows = stmt.query([]).map_err(re).unwrap_or_else(|_| {
            panic!("query table_info({table})")
        });
        while let Ok(Some(c)) = rows.next().map_err(re) {
            let name: String = c.get(1).unwrap_or_default();
            if name == column {
                return true;
            }
        }
        false
    }

    /// Current unix time in seconds.
    pub(crate) fn now_secs() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    /// Run a closure with a locked connection. The closure returns a
    /// `rusqlite::Result`; the error is mapped to [`NcpError`] here so callers
    /// can freely use `?` on rusqlite calls inside.
    pub(crate) fn with_conn<R>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<R>) -> NcpResult<R> {
        let conn = self.conn.lock();
        f(&conn).map_err(|e| NcpError::Store(e.to_string()))
    }
}

/// A committed-or-rolled-back transaction guard that keeps the connection lock
/// alive for the transaction's lifetime.
pub struct Txn<'a> {
    conn: parking_lot::MutexGuard<'a, Connection>,
    done: bool,
}

impl<'a> Txn<'a> {
    pub fn begin(store: &'a Store) -> NcpResult<Self> {
        let conn = store.conn.lock();
        conn.execute("BEGIN IMMEDIATE", []).map_err(re)?;
        Ok(Txn { conn, done: false })
    }

    /// Access the underlying connection.
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn commit(mut self) -> NcpResult<()> {
        if !self.done {
            self.done = true;
            self.conn.execute("COMMIT", []).map_err(re)?;
        }
        Ok(())
    }

    pub fn rollback(mut self) -> NcpResult<()> {
        if !self.done {
            self.done = true;
            self.conn.execute("ROLLBACK", []).map_err(re)?;
        }
        Ok(())
    }
}

impl Drop for Txn<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.conn.execute("ROLLBACK", []);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_in_memory_creates_schema() {
        let store = Store::open_in_memory().unwrap();
        let version = store.with_conn(|conn| {
            conn.query_row(
                "SELECT value FROM schema_meta WHERE key='schema_version'",
                [],
                |row| row.get::<_, i64>(0),
            )
        })
        .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[test]
    fn file_store_persists() {
        let dir = std::env::temp_dir().join(format!("ncp-store-test-{}", uuid_like()));
        std::fs::create_dir_all(&dir).unwrap();
        let dbpath = dir.join("db.sqlite");
        {
            let store = Store::open(&dbpath).unwrap();
            store
                .with_conn(|conn| {
                    conn.execute(
                        "INSERT INTO channels(id, meta_blob, policy_json, created_at, quota_bytes, used_bytes) VALUES(?1,?2,?3,?4,?5,?6)",
                        rusqlite::params![vec![1u8; 32], vec![2u8; 10], vec![3u8; 10], 1i64, 1000i64, 0i64],
                    )
                })
                .unwrap();
        }
        // Reopen and confirm the row survived.
        let store2 = Store::open(&dbpath).unwrap();
        let count = store2
            .with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM channels", [], |r| r.get::<_, i64>(0)))
            .unwrap();
        assert_eq!(count, 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    fn uuid_like() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
    }
}

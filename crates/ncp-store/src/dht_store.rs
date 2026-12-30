//! DHT value store: short-lived signed pointers with TTL and per-key capacity.
//!
//! Design §4.4: each key keeps at most M (default 8) values; single value ≤
//! 1 KiB; eviction prefers valid-sig + newer ts + higher PoW.

use rusqlite::params;

use ncp_types::error::NcpResult;
use ncp_types::id::Id32;

use super::db::Store;

/// Default per-key value capacity.
pub const MAX_VALUES_PER_KEY: usize = 8;
/// Default max value size (1 KiB).
pub const MAX_VALUE_BYTES: usize = 1024;

/// Store a value for a key. Enforces capacity and size. Returns `Ok(true)` if
/// stored, `Ok(false)` if rejected (too large / key space full).
pub fn dht_store(
    store: &Store,
    key: &Id32,
    value: &[u8],
    publisher_pk: Option<&[u8]>,
    pow: u32,
) -> NcpResult<bool> {
    if value.len() > MAX_VALUE_BYTES {
        return Ok(false);
    }
    let now = Store::now_secs();
    // Default TTL 1h if not otherwise managed by the caller.
    let expires_at = now + 3600;
    let value_blob = value.to_vec();
    let pk = publisher_pk.map(|p| p.to_vec());

    let stored = store.with_conn(|conn| {
        let r = conn.execute(
            "INSERT INTO dht_store(key, value, publisher_pk, expires_at, pow, stored_at)
             VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                key.to_vec(),
                value_blob,
                pk,
                expires_at,
                pow as i64,
                now,
            ],
        )?;
        Ok(r > 0)
    })?;

    if stored {
        enforce_capacity(store, key)?;
    }
    Ok(stored)
}

/// Enforce the per-key value capacity by evicting oldest / lowest-PoW values.
fn enforce_capacity(store: &Store, key: &Id32) -> NcpResult<()> {
    store.with_conn(|conn| {
        // Count current values.
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM dht_store WHERE key = ?1",
            params![key.to_vec()],
            |r| r.get(0),
        )?;
        if (count as usize) <= MAX_VALUES_PER_KEY {
            return Ok(());
        }
        // Delete the oldest, lowest-PoW excess rows.
        let excess = (count as usize) - MAX_VALUES_PER_KEY;
        let mut del = conn.prepare(
            "SELECT rowid FROM dht_store WHERE key = ?1 ORDER BY pow ASC, stored_at ASC LIMIT 1",
        )?;
        for _ in 0..excess {
            let rid: i64 = {
                let mut rows = del.query(params![key.to_vec()])?;
                match rows.next()? {
                    Some(r) => r.get(0)?,
                    None => break,
                }
            };
            conn.execute("DELETE FROM dht_store WHERE rowid = ?1", params![rid])?;
        }
        Ok(())
    })
}

/// Fetch all current values for a key.
pub fn dht_get(store: &Store, key: &Id32) -> NcpResult<Vec<Vec<u8>>> {
    let now = Store::now_secs();
    store.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT value FROM dht_store WHERE key = ?1 AND expires_at > ?2
             ORDER BY pow DESC, stored_at DESC",
        )?;
        let rows = stmt.query_map(params![key.to_vec(), now], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

/// Fetch a single value for a key (first match), or None.
pub fn dht_get_one(store: &Store, key: &Id32) -> NcpResult<Option<Vec<u8>>> {
    let vals = dht_get(store, key)?;
    Ok(vals.into_iter().next())
}

/// Expire and delete values past their TTL. Returns count removed.
pub fn dht_gc(store: &Store, now: i64) -> NcpResult<usize> {
    store.with_conn(|conn| {
        let n = conn.execute(
            "DELETE FROM dht_store WHERE expires_at <= ?1",
            params![now],
        )?;
        Ok(n)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_and_get() {
        let store = Store::open_in_memory().unwrap();
        let key = Id32::sha256(b"k");
        assert!(dht_store(&store, &key, b"value1", Some(b"pk"), 0).unwrap());
        let vals = dht_get(&store, &key).unwrap();
        assert_eq!(vals.len(), 1);
        assert_eq!(vals[0], b"value1");
    }

    #[test]
    fn rejects_oversized_value() {
        let store = Store::open_in_memory().unwrap();
        let key = Id32::sha256(b"k");
        let big = vec![0u8; MAX_VALUE_BYTES + 1];
        assert!(!dht_store(&store, &key, &big, None, 0).unwrap());
    }

    #[test]
    fn capacity_evicts_oldest() {
        let store = Store::open_in_memory().unwrap();
        let key = Id32::sha256(b"k");
        for i in 0..(MAX_VALUES_PER_KEY as u8 + 3) {
            dht_store(&store, &key, &[i], None, 0).unwrap();
        }
        let vals = dht_get(&store, &key).unwrap();
        assert_eq!(vals.len(), MAX_VALUES_PER_KEY);
    }
}

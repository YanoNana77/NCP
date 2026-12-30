//! Known-peer bookkeeping: endpoints, liveness and reputation score.

use rusqlite::params;

use ncp_types::error::NcpResult;
use ncp_types::id::NodeId;
use ncp_types::wire::Contact;

use super::db::Store;

/// Upsert a peer contact (endpoints + last_seen + score).
pub fn upsert_peer(store: &Store, contact: &Contact, score: i64) -> NcpResult<()> {
    let now = Store::now_secs();
    // Serialize endpoints as JSON.
    let endpoints_json = serde_json::to_vec(&contact.endpoints)
        .map_err(|e| ncp_types::error::NcpError::Store(e.to_string()))?;
    store.with_conn(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO peers(node_id, endpoints, last_seen, score, pubkey)
             VALUES(?1,?2,?3,?4,?5)",
            params![
                contact.node_id.to_vec(),
                endpoints_json,
                now,
                score,
                contact.pubkey.clone(),
            ],
        )?;
        Ok(())
    })
}

/// Update a peer's score by a delta (e.g. -10 for bad sig, +1 for good).
pub fn adjust_score(store: &Store, node_id: &NodeId, delta: i64) -> NcpResult<()> {
    store.with_conn(|conn| {
        conn.execute(
            "UPDATE peers SET score = score + ?1, last_seen = ?2 WHERE node_id = ?3",
            params![delta, Store::now_secs(), node_id.to_vec()],
        )?;
        Ok(())
    })
}

/// Fetch a peer's score.
pub fn get_score(store: &Store, node_id: &NodeId) -> NcpResult<i64> {
    store.with_conn(|conn| {
        let s: i64 = conn
            .query_row(
                "SELECT score FROM peers WHERE node_id = ?1",
                params![node_id.to_vec()],
                |r| r.get(0),
            )
            .unwrap_or(0);
        Ok(s)
    })
}

/// Fetch a peer's endpoints as [`Contact`], if known.
pub fn get_contact(store: &Store, node_id: &NodeId) -> NcpResult<Option<Contact>> {
    let raw = store.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT node_id, endpoints, last_seen, pubkey FROM peers WHERE node_id = ?1",
        )?;
        let mut rows = stmt.query(params![node_id.to_vec()])?;
        match rows.next()? {
            Some(row) => Ok(Some((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
            ))),
            None => Ok(None),
        }
    })?;
    match raw {
        Some((id_bytes, endpoints_json, last_seen, pubkey)) => {
            let endpoints: Vec<ncp_types::wire::Endpoint> = serde_json::from_slice(&endpoints_json)
                .map_err(|e| ncp_types::error::NcpError::Store(e.to_string()))?;
            Ok(Some(Contact {
                node_id: NodeId::new(crate::events::to_array32_pub(&id_bytes)),
                endpoints,
                pubkey: pubkey.unwrap_or_default(),
                last_seen,
            }))
        }
        None => Ok(None),
    }
}

/// List the top N peers by score (for choosing relay/staging candidates).
pub fn top_peers(store: &Store, n: usize) -> NcpResult<Vec<Contact>> {
    // Read raw rows first, then parse JSON outside the closure.
    let raw: Vec<(Vec<u8>, Vec<u8>, i64, Option<Vec<u8>>)> = store.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT node_id, endpoints, last_seen, pubkey FROM peers
             ORDER BY score DESC, last_seen DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![n as i64], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })?;
    let mut out = Vec::new();
    for (id_bytes, endpoints_json, last_seen, pubkey) in raw {
        let endpoints: Vec<ncp_types::wire::Endpoint> = serde_json::from_slice(&endpoints_json)
            .map_err(|e| ncp_types::error::NcpError::Store(e.to_string()))?;
        out.push(Contact {
            node_id: NodeId::new(crate::events::to_array32_pub(&id_bytes)),
            endpoints,
            pubkey: pubkey.unwrap_or_default(),
            last_seen,
        });
    }
    Ok(out)
}

/// Remove peers not seen for `stale_secs`.
pub fn gc_stale_peers(store: &Store, now: i64, stale_secs: i64) -> NcpResult<usize> {
    store.with_conn(|conn| {
        let n = conn.execute(
            "DELETE FROM peers WHERE last_seen < ?1",
            params![now - stale_secs],
        )?;
        Ok(n)
    })
}

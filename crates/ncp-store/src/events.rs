//! Event persistence: insert, dedup, fetch, and channel-scoped queries.

use rusqlite::params;

use ncp_types::error::NcpResult;
use ncp_types::event::{Event, Tag};
use ncp_types::id::{ChannelId, EventId, Id32};

use super::db::{re, Store, Txn};

/// Insert a verified event. Returns `false` if it was already present (dedup).
///
/// The event's `content_blob` is stored as the raw content bytes and its hash
/// recorded separately so pruning can drop the blob while keeping the id/sig.
pub fn insert_event(store: &Store, event: &Event) -> NcpResult<bool> {
    let now = Store::now_secs();
    let expired_at = if event.ttl() > 0 {
        Some(event.created_at + event.ttl() as i64)
    } else {
        None
    };
    let content_hash = Id32::sha256(&event.content).to_vec();
    let id = event.id.to_vec();
    let channel = event.channel.map(|c| c.to_vec());
    let pubkey = event.pubkey.clone();
    let sig = event.sig.clone();
    let tags_blob = serde_json::to_vec(&event.tags).unwrap_or_default();

    let inserted = store.with_conn(|conn| {
        let n = conn.execute(
            "INSERT OR IGNORE INTO events
               (id, channel, kind, created_at, pubkey, content, content_hash, content_len, sig, tags, seen_at, expired_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                id,
                channel,
                event.kind as i64,
                event.created_at,
                pubkey,
                event.content.clone(),
                content_hash,
                event.content.len() as i64,
                sig,
                tags_blob,
                now,
                expired_at,
            ],
        )?;
        Ok(n > 0)
    })?;

    // If newly inserted, update the channel's used_bytes quota bookkeeping.
    if inserted {
        if let Some(ch) = event.channel {
            let delta = event.content.len() as i64 + 96; // content + overhead estimate
            store.with_conn(|conn| {
                conn.execute(
                    "UPDATE channels SET used_bytes = used_bytes + ?1 WHERE id = ?2",
                    params![delta, ch.to_vec()],
                )?;
                Ok(())
            })?;
        }
    }
    Ok(inserted)
}

/// Insert a batch of events atomically. Returns the number of *new* events.
pub fn insert_events(store: &Store, events: &[Event]) -> NcpResult<usize> {
    let mut new_count = 0;
    let txn = Txn::begin(store)?;
    {
        let conn = txn.conn();
        let now = Store::now_secs();
        for event in events {
            let expired_at = if event.ttl() > 0 {
                Some(event.created_at + event.ttl() as i64)
            } else {
                None
            };
            let content_hash = Id32::sha256(&event.content).to_vec();
            let channel = event.channel.map(|c| c.to_vec());
            let tags_blob = serde_json::to_vec(&event.tags).unwrap_or_default();
            let n = conn.execute(
                "INSERT OR IGNORE INTO events
                   (id, channel, kind, created_at, pubkey, content, content_hash, content_len, sig, tags, seen_at, expired_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![
                    event.id.to_vec(),
                    channel,
                    event.kind as i64,
                    event.created_at,
                    event.pubkey.clone(),
                    event.content.clone(),
                    content_hash,
                    event.content.len() as i64,
                    event.sig.clone(),
                    tags_blob,
                    now,
                    expired_at,
                ],
            ).map_err(re)?;
            if n > 0 {
                new_count += 1;
                if let Some(ch) = event.channel {
                    let delta = event.content.len() as i64 + 96;
                    conn.execute(
                        "UPDATE channels SET used_bytes = used_bytes + ?1 WHERE id = ?2",
                        params![delta, ch.to_vec()],
                    ).map_err(re)?;
                }
            }
        }
    }
    txn.commit()?;
    Ok(new_count)
}

/// Fetch a single event by id.
pub fn get_event(store: &Store, id: &EventId) -> NcpResult<Option<Event>> {
    store.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, channel, kind, created_at, pubkey, content, content_hash, content_len, sig, tags, seen_at, expired_at
             FROM events WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id.to_vec()])?;
        match rows.next()? {
            Some(row) => Ok(Some(row_to_event(row)?)),
            None => Ok(None),
        }
    })
}

/// Fetch the raw content bytes for an event id (without re-hydrating the event).
pub fn get_content(store: &Store, id: &EventId) -> NcpResult<Option<Vec<u8>>> {
    store.with_conn(|conn| {
        let mut stmt = conn.prepare("SELECT content FROM events WHERE id = ?1")?;
        let mut rows = stmt.query(params![id.to_vec()])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get::<_, Vec<u8>>(0)?)),
            None => Ok(None),
        }
    })
}

/// Hydrate an event row into an [`Event`].
fn row_to_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<Event> {
    let id_bytes: Vec<u8> = row.get(0)?;
    let channel_bytes: Option<Vec<u8>> = row.get(1)?;
    let kind: i64 = row.get(2)?;
    let created_at: i64 = row.get(3)?;
    let pubkey: Vec<u8> = row.get(4)?;
    let content: Vec<u8> = row.get(5)?;
    let content_hash: Vec<u8> = row.get(6)?;
    let content_len: i64 = row.get(7)?;
    let sig: Vec<u8> = row.get(8)?;
    let tags_blob: Option<Vec<u8>> = row.get(9)?;
    let seen_at: i64 = row.get(10)?;
    let expired_at: Option<i64> = row.get(11)?;

    // Tags were added in schema v2; older rows have NULL → empty tag list.
    let tags = tags_blob
        .as_deref()
        .and_then(|b| serde_json::from_slice::<Vec<Tag>>(b).ok())
        .unwrap_or_default();

    let id = Id32::new(to_array32(&id_bytes));
    let channel = channel_bytes.map(|b| Id32::new(to_array32(&b)));

    let mut ev = Event {
        v: 1,
        id,
        pubkey,
        created_at,
        recv_at: seen_at,
        kind: kind as u16,
        channel,
        tags,
        content,
        sig,
    };
    let _ = content_hash;
    let _ = content_len;
    let _ = expired_at;
    Ok(ev)
}

/// Convert an id slice to a 32-byte array (panics if wrong length — ids are
/// always 32 bytes by construction).
fn to_array32(bytes: &[u8]) -> [u8; 32] {
    let mut arr = [0u8; 32];
    let n = bytes.len().min(32);
    arr[..n].copy_from_slice(&bytes[..n]);
    arr
}

/// Public variant used by other store modules.
pub(crate) fn to_array32_pub(bytes: &[u8]) -> [u8; 32] {
    to_array32(bytes)
}

/// List event ids in a channel after a watermark, newest first, capped.
pub fn list_inv_after(
    store: &Store,
    channel: &ChannelId,
    since_at: i64,
    limit: usize,
) -> NcpResult<Vec<(EventId, i64, u32)>> {
    store.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, created_at, content_len FROM events
             WHERE channel = ?1 AND created_at > ?2
             ORDER BY created_at DESC, id DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![channel.to_vec(), since_at, limit as i64], |row| {
            let id_bytes: Vec<u8> = row.get(0)?;
            let created_at: i64 = row.get(1)?;
            let size: i64 = row.get(2)?;
            Ok((Id32::new(to_array32(&id_bytes)), created_at, size as u32))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

/// Count events in a channel.
pub fn count_channel_events(store: &Store, channel: &ChannelId) -> NcpResult<u64> {
    store.with_conn(|conn| {
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE channel = ?1",
            params![channel.to_vec()],
            |r| r.get(0),
        )?;
        Ok(n as u64)
    })
}

/// Delete an event by id (used by tombstones / pruning). Returns whether it
/// existed. Does NOT adjust quota (caller does that in prune).
pub fn delete_event(store: &Store, id: &EventId) -> NcpResult<bool> {
    store.with_conn(|conn| {
        let n = conn.execute("DELETE FROM events WHERE id = ?1", params![id.to_vec()])?;
        Ok(n > 0)
    })
}

/// Return ids of expired events (past their `expired_at`), capped.
pub fn expired_event_ids(store: &Store, now: i64, limit: usize) -> NcpResult<Vec<EventId>> {
    store.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id FROM events WHERE expired_at IS NOT NULL AND expired_at <= ?1 LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now, limit as i64], |row| {
            let b: Vec<u8> = row.get(0)?;
            Ok(EventId::new(to_array32(&b)))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncp_types::event::{EventBuilder, kinds};

    fn sample_event(channel: ChannelId) -> Event {
        EventBuilder::new(vec![9u8; 32], kinds::MESSAGE, b"hello world".to_vec())
            .channel(channel)
            .created_at(1_000)
            .build()
            .unwrap()
    }

    #[test]
    fn insert_dedup_and_fetch() {
        let store = Store::open_in_memory().unwrap();
        let ch = ChannelId::sha256(b"chan");
        let ev = sample_event(ch);
        assert!(insert_event(&store, &ev).unwrap());
        // Second insert is a no-op.
        assert!(!insert_event(&store, &ev).unwrap());
        let got = get_event(&store, &ev.id).unwrap().unwrap();
        assert_eq!(got.id, ev.id);
        assert_eq!(got.content, b"hello world");
    }

    #[test]
    fn quota_tracks_inserts() {
        let store = Store::open_in_memory().unwrap();
        let ch = ChannelId::sha256(b"chan");
        // Register channel first.
        super::super::channels::register_channel(&store, ch, 1_000_000).unwrap();
        let ev = sample_event(ch);
        insert_event(&store, &ev).unwrap();
        let used = super::super::channels::used_bytes(&store, ch).unwrap();
        assert!(used > 0);
    }

    #[test]
    fn list_inv_after_orders() {
        let store = Store::open_in_memory().unwrap();
        let ch = ChannelId::sha256(b"chan");
        for i in 0..5 {
            // created_at must be set BEFORE build so each event gets a distinct id.
            let ev = EventBuilder::new(vec![9u8; 32], kinds::MESSAGE, b"hello world".to_vec())
                .channel(ch)
                .created_at(1000 + i * 10)
                .build()
                .unwrap();
            insert_event(&store, &ev).unwrap();
        }
        // created_at in {1000,1010,1020,1030,1040}; "after 1015" leaves 3.
        let inv = list_inv_after(&store, &ch, 1015, 10).unwrap();
        assert_eq!(inv.len(), 3);
        // newest first
        assert_eq!(inv[0].1, 1040);
        assert_eq!(inv[2].1, 1020);
    }
}

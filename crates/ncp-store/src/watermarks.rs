//! Per-peer sync watermarks: "peer P has events up to (since_at, since_id)".

use rusqlite::params;

use ncp_types::error::NcpResult;
use ncp_types::id::{ChannelId, EventId};

use super::db::Store;

/// A watermark: the last event a peer is known to have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatermarkRow {
    pub channel: ChannelId,
    pub peer_node: Option<ChannelId>, // node id (reusing 32B type)
    pub since_id: Option<EventId>,
    pub since_at: i64,
}

/// Record that `peer` has events up to `since`.
pub fn set_watermark(
    store: &Store,
    channel: &ChannelId,
    peer: &[u8; 32],
    since_id: Option<&EventId>,
    since_at: i64,
) -> NcpResult<()> {
    store.with_conn(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO watermarks(channel, peer_node, since_id, since_at)
             VALUES(?1,?2,?3,?4)",
            params![
                channel.to_vec(),
                peer.to_vec(),
                since_id.map(|e| e.to_vec()),
                since_at,
            ],
        )?;
        Ok(())
    })
}

/// Get a peer's watermark for a channel.
pub fn get_watermark(
    store: &Store,
    channel: &ChannelId,
    peer: &[u8; 32],
) -> NcpResult<Option<WatermarkRow>> {
    store.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT channel, peer_node, since_id, since_at FROM watermarks
             WHERE channel = ?1 AND peer_node = ?2",
        )?;
        let mut rows = stmt.query(params![channel.to_vec(), peer.to_vec()])?;
        match rows.next()? {
            Some(row) => {
                let ch: Vec<u8> = row.get(0)?;
                let pn: Vec<u8> = row.get(1)?;
                let sid: Option<Vec<u8>> = row.get(2)?;
                let sat: i64 = row.get(3)?;
                Ok(Some(WatermarkRow {
                    channel: ChannelId::new(crate::events::to_array32_pub(&ch)),
                    peer_node: Some(ChannelId::new(crate::events::to_array32_pub(&pn))),
                    since_id: sid.map(|b| EventId::new(crate::events::to_array32_pub(&b))),
                    since_at: sat,
                }))
            }
            None => Ok(None),
        }
    })
}

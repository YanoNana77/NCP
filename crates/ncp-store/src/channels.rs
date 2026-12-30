//! Channel metadata, policy and quota bookkeeping.

use rusqlite::params;

use ncp_types::error::NcpResult;
use ncp_types::id::ChannelId;

use super::db::Store;

/// Registered channel policy (mirrors design §3.2 `rules`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelPolicy {
    pub visibility: Visibility,
    pub pow_required: u8,
    pub ttl_seconds: u32,
    pub max_msg_bytes: u32,
    pub max_channel_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    Public,
    Invite,
    Private,
}

impl Default for ChannelPolicy {
    fn default() -> Self {
        ChannelPolicy {
            visibility: Visibility::Public,
            pow_required: 0,
            ttl_seconds: 30 * 24 * 3600, // 30 days
            max_msg_bytes: 65536,
            max_channel_bytes: 536870912, // 512 MB
        }
    }
}

impl ChannelPolicy {
    pub fn to_bytes(&self) -> Vec<u8> {
        let tag = match self.visibility {
            Visibility::Public => 0u8,
            Visibility::Invite => 1,
            Visibility::Private => 2,
        };
        // Compact fixed-width encoding.
        let mut v = Vec::with_capacity(1 + 1 + 4 + 4 + 8);
        v.push(tag);
        v.push(self.pow_required);
        v.extend_from_slice(&self.ttl_seconds.to_le_bytes());
        v.extend_from_slice(&self.max_msg_bytes.to_le_bytes());
        v.extend_from_slice(&self.max_channel_bytes.to_le_bytes());
        v
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        if bytes.len() < 18 {
            return ChannelPolicy::default();
        }
        let visibility = match bytes[0] {
            1 => Visibility::Invite,
            2 => Visibility::Private,
            _ => Visibility::Public,
        };
        ChannelPolicy {
            visibility,
            pow_required: bytes[1],
            ttl_seconds: u32::from_le_bytes(bytes[2..6].try_into().unwrap()),
            max_msg_bytes: u32::from_le_bytes(bytes[6..10].try_into().unwrap()),
            max_channel_bytes: u64::from_le_bytes(bytes[10..18].try_into().unwrap()),
        }
    }
}

/// Register (or update) a channel's metadata + policy.
pub fn register_channel(store: &Store, channel: ChannelId, quota_bytes: u64) -> NcpResult<()> {
    let policy = ChannelPolicy::default();
    store.with_conn(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO channels(id, meta_blob, policy_json, created_at, quota_bytes, used_bytes)
             VALUES(?1, ?2, ?3, ?4, ?5, 0)",
            params![
                channel.to_vec(),
                channel.to_vec(), // meta_blob placeholder (full meta in events)
                policy.to_bytes(),
                Store::now_secs(),
                quota_bytes as i64,
            ],
        )?;
        Ok(())
    })
}

/// Update a channel's quota.
pub fn set_quota(store: &Store, channel: ChannelId, quota_bytes: u64) -> NcpResult<()> {
    store.with_conn(|conn| {
        conn.execute(
            "UPDATE channels SET quota_bytes = ?1 WHERE id = ?2",
            params![quota_bytes as i64, channel.to_vec()],
        )?;
        Ok(())
    })
}

/// Current bytes used by a channel.
pub fn used_bytes(store: &Store, channel: ChannelId) -> NcpResult<i64> {
    store.with_conn(|conn| {
        let n: i64 = conn
            .query_row(
                "SELECT used_bytes FROM channels WHERE id = ?1",
                params![channel.to_vec()],
                |r| r.get(0),
            )
            .unwrap_or(0);
        Ok(n)
    })
}

/// Whether a channel is over quota.
pub fn is_over_quota(store: &Store, channel: ChannelId) -> NcpResult<bool> {
    store.with_conn(|conn| {
        let (used, quota): (i64, i64) = conn.query_row(
            "SELECT used_bytes, quota_bytes FROM channels WHERE id = ?1",
            params![channel.to_vec()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(used > quota)
    })
}

/// List all registered channels.
pub fn list_channels(store: &Store) -> NcpResult<Vec<ChannelId>> {
    store.with_conn(|conn| {
        let mut stmt = conn.prepare("SELECT id FROM channels")?;
        let rows = stmt.query_map([], |row| {
            let b: Vec<u8> = row.get(0)?;
            Ok(ChannelId::new(crate::events::to_array32_pub(&b)))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

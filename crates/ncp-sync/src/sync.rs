//! Channel synchronization: inventory/getdata and Merkle anti-entropy (design §5).
//!
//! Two complementary mechanisms move events between peers:
//!   * **Inventory sync** — a peer asks "what do you have after watermark W?";
//!     the responder lists event ids (id, created_at, size); the asker diffs
//!     that against its own store and `GETDATA`s the ones it lacks.
//!   * **Merkle anti-entropy** — for churny channels, peers compare per-bucket
//!     Merkle roots; on a mismatch they exchange the tree so only the genuinely
//!     missing leaves are fetched. Cheaper than re-listing everything.
//!
//! All events are signature-verified before insertion (defense in depth: the
//! DHT/relay also verify, but sync must not trust a peer).

use std::collections::HashMap;

use ncp_crypto::verify_event;
use ncp_store::events;
use ncp_store::watermarks::{self, WatermarkRow};
use ncp_types::error::NcpResult;
use ncp_types::id::{ChannelId, EventId};
use ncp_types::wire::{
    GetDataReq, GetDataResp, InvItem, MerkleSyncResp, SyncReq, SyncResp, Watermark,
};

use super::merkle::{self, MerkleTree};

/// A generous cap on how many inventory rows one sync round returns.
const INV_LIMIT: usize = 10_000;

/// Build an inventory sync *request*: "send me events in `channel` after
/// `since`, and (optionally) the current channel root."
pub fn build_sync_request(channel: ChannelId, since: Option<Watermark>, want_root: bool) -> SyncReq {
    SyncReq {
        channel,
        since,
        want_root,
    }
}

/// The effective lower bound (exclusive) on created_at for a request.
fn since_at(since: &Option<Watermark>) -> i64 {
    since
        .as_ref()
        .map(|w| w.created_at)
        .unwrap_or(i64::MIN / 2)
}

/// Build an inventory sync *response* from local state.
pub fn build_sync_response(
    store: &ncp_store::Store,
    channel: ChannelId,
    since: Option<Watermark>,
    want_root: bool,
) -> NcpResult<SyncResp> {
    let start = since_at(&since);
    let inv = events::list_inv_after(store, &channel, start, INV_LIMIT)?
        .into_iter()
        .map(|(id, created_at, size)| InvItem {
            id,
            created_at,
            size,
        })
        .collect();
    let root = if want_root {
        Some(channel_root(store, channel)?)
    } else {
        None
    };
    Ok(SyncResp {
        channel,
        inv,
        root,
    })
}

/// The channel-level Merkle root over *all* its events (canonical order).
pub fn channel_root(store: &ncp_store::Store, channel: ChannelId) -> NcpResult<ncp_types::id::Id32> {
    // Fetch every id with a very negative watermark so nothing is skipped.
    let inv = events::list_inv_after(store, &channel, i64::MIN / 2, INV_LIMIT)?;
    let ids: Vec<EventId> = inv.into_iter().map(|(id, _, _)| id).collect();
    Ok(merkle::MerkleTree::from_ids(0, ids).root())
}

/// Determine which inventory items are missing from the local store.
pub fn missing_ids(store: &ncp_store::Store, inv: &[InvItem]) -> NcpResult<Vec<EventId>> {
    let mut out = Vec::new();
    for item in inv {
        let present = events::get_event(store, &item.id)?;
        if present.is_none() {
            out.push(item.id);
        }
    }
    Ok(out)
}

/// Build a `GETDATA` request for a set of ids.
pub fn build_get_data_request(channel: ChannelId, ids: Vec<EventId>) -> GetDataReq {
    GetDataReq { channel, ids }
}

/// Verify then insert a batch of fetched events. Returns the number inserted.
///
/// Every event is signature-verified first; a single bad signature rejects the
/// whole batch (an adversarial peer should be obvious).
pub fn apply_get_data_response(store: &ncp_store::Store, resp: &GetDataResp) -> NcpResult<usize> {
    for e in &resp.events {
        verify_event(&e.pubkey, e)?;
    }
    events::insert_events(store, &resp.events)
}

// ---- Merkle anti-entropy ---------------------------------------------------

/// Build a Merkle anti-entropy *response*. If our bucket root already matches
/// the peer's (`remote_root`), we reply empty (in sync); otherwise we send the
/// full bucket tree plus the leaf inventory the peer can diff.
pub fn build_merkle_response(
    store: &ncp_store::Store,
    channel: ChannelId,
    bucket: u64,
    remote_root: ncp_types::id::Id32,
    span: i64,
) -> NcpResult<MerkleSyncResp> {
    let (start, end) = merkle::bucket_range(bucket, span);
    let inv = events::list_inv_after(store, &channel, start - 1, INV_LIMIT)?;
    // Keep only events whose created_at is in [start, end).
    let wanted: Vec<EventId> = inv
        .into_iter()
        .filter(|(_, at, _)| *at >= start && *at < end)
        .map(|(id, _, _)| id)
        .collect();
    // Hydrate them for the tree + inventory.
    let mut events_vec = Vec::with_capacity(wanted.len());
    let mut by_id = HashMap::new();
    for id in &wanted {
        if let Some(e) = events::get_event(store, id)? {
            by_id.insert(e.id, e.clone());
            events_vec.push(e);
        }
    }
    let tree = MerkleTree::from_events(bucket, events_vec);
    if tree.root() == remote_root {
        return Ok(MerkleSyncResp {
            channel,
            bucket,
            nodes: Vec::new(),
            missing: Vec::new(),
        });
    }
    Ok(MerkleSyncResp {
        channel,
        bucket,
        nodes: tree.to_nodes(),
        missing: tree.leaf_inventory(&by_id),
    })
}

/// Given a peer's Merkle response, compute which leaf ids we should fetch.
pub fn missing_from_merkle(
    store: &ncp_store::Store,
    resp: &MerkleSyncResp,
) -> NcpResult<Vec<EventId>> {
    let mut out = Vec::new();
    for item in &resp.missing {
        if events::get_event(store, &item.id)?.is_none() {
            out.push(item.id);
        }
    }
    Ok(out)
}

// ---- watermark advancement -------------------------------------------------

/// Record that `peer` (raw 32-byte node id) now holds events up to `since`.
/// Called after a successful sync so future rounds start where we left off.
pub fn advance_watermark(
    store: &ncp_store::Store,
    channel: ChannelId,
    peer: &[u8; 32],
    since: &Watermark,
) -> NcpResult<()> {
    watermarks::set_watermark(store, &channel, peer, Some(&since.id), since.created_at)
}

/// The stored watermark for a peer/channel, if any.
pub fn watermark(store: &ncp_store::Store, channel: ChannelId, peer: &[u8; 32]) -> NcpResult<Option<WatermarkRow>> {
    watermarks::get_watermark(store, &channel, peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncp_crypto::identity::generate_identity;
    use ncp_store::channels;
    use ncp_types::event::{Event, EventBuilder, kinds};

    fn signed_event(gen: &ncp_crypto::identity::Identity, channel: ChannelId, created_at: i64, body: &[u8]) -> Event {
        let mut e = EventBuilder::new(
            gen.public_key().to_vec(),
            kinds::MESSAGE,
            body.to_vec(),
        )
        .channel(channel)
        .created_at(created_at)
        .build()
        .unwrap();
        ncp_crypto::sign_event(gen, &mut e).unwrap();
        e
    }

    fn setup() -> (ncp_store::Store, ChannelId, ncp_crypto::identity::Identity) {
        let store = ncp_store::Store::open_in_memory().unwrap();
        let ch = ChannelId::sha256(b"chan");
        channels::register_channel(&store, ch, 10_000_000).unwrap();
        let gen = generate_identity().unwrap();
        (store, ch, gen.identity)
    }

    #[test]
    fn inventory_then_fetch_roundtrip() {
        let (store, ch, id) = setup();
        // Insert 3 events locally.
        for i in 0..3 {
            let e = signed_event(&id, ch, 1000 + i, b"msg");
            events::insert_event(&store, &e).unwrap();
        }
        // A second peer's store (empty) wants a full sync.
        let peer_store = ncp_store::Store::open_in_memory().unwrap();
        channels::register_channel(&peer_store, ch, 10_000_000).unwrap();
        let resp = build_sync_response(&store, ch, None, false).unwrap();
        assert_eq!(resp.inv.len(), 3);
        let missing = missing_ids(&peer_store, &resp.inv).unwrap();
        assert_eq!(missing.len(), 3);
        // Fetch them.
        let events: Vec<Event> = missing
            .iter()
            .map(|id| events::get_event(&store, id).unwrap().unwrap())
            .collect();
        let resp2 = GetDataResp { events };
        let inserted = apply_get_data_response(&peer_store, &resp2).unwrap();
        assert_eq!(inserted, 3);
    }

    #[test]
    fn tampered_event_rejected_on_fetch() {
        let (store, ch, id) = setup();
        let mut e = signed_event(&id, ch, 1000, b"good");
        events::insert_event(&store, &e).unwrap();
        // Tamper content after signing.
        e.content = b"evil".to_vec();
        let resp = GetDataResp { events: vec![e] };
        assert!(apply_get_data_response(&store, &resp).is_err());
    }

    #[test]
    fn merkle_in_sync_yields_empty_response() {
        let (store, ch, id) = setup();
        for i in 0..4 {
            let e = signed_event(&id, ch, 1000 + i, b"x");
            events::insert_event(&store, &e).unwrap();
        }
        // All events in bucket 0 (created_at < 3600).
        let root = channel_root(&store, ch).unwrap();
        let resp = build_merkle_response(&store, ch, 0, root, merkle::DEFAULT_BUCKET_SPAN).unwrap();
        assert!(resp.nodes.is_empty());
        assert!(resp.missing.is_empty());
    }

    #[test]
    fn merkle_divergence_lists_missing_leaves() {
        let (store, ch, id) = setup();
        // Peer has 4 events; we build a response for a remote that has a
        // different (empty) root.
        for i in 0..4 {
            let e = signed_event(&id, ch, 1000 + i, b"x");
            events::insert_event(&store, &e).unwrap();
        }
        let empty_root = merkle::empty_root();
        let resp = build_merkle_response(&store, ch, 0, empty_root, merkle::DEFAULT_BUCKET_SPAN).unwrap();
        assert!(!resp.nodes.is_empty());
        assert_eq!(resp.missing.len(), 4);
        // A peer missing 2 of them would request those 2.
        let peer_store = ncp_store::Store::open_in_memory().unwrap();
        channels::register_channel(&peer_store, ch, 10_000_000).unwrap();
        let got = missing_from_merkle(&peer_store, &resp).unwrap();
        assert_eq!(got.len(), 4); // peer has none yet
    }

    #[test]
    fn watermark_advances() {
        let (store, ch, _id) = setup();
        let peer = [9u8; 32];
        let w = Watermark {
            created_at: 1234,
            id: EventId::sha256(b"last"),
        };
        advance_watermark(&store, ch, &peer, &w).unwrap();
        let got = watermark(&store, ch, &peer).unwrap().unwrap();
        assert_eq!(got.since_at, 1234);
    }
}

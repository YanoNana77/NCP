//! Wire protocol: the messages exchanged between nodes.
//!
//! Two transports share one framing scheme (see `ncp-transport`):
//!   * a length-prefixed, self-describing frame carrying a tagged payload, and
//!   * the payload types below, which cover DHT RPCs, sync, relay anti-abuse
//!     handshakes and channel gossip.
//!
//! Everything that crosses the wire is serialized as CBOR for determinism.

use serde::{Deserialize, Serialize};

use crate::event::Event;
use crate::id::{ChannelId, EventId, Id32, NodeId};

/// A contact advertised to peers: a node id plus its reachable endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    pub node_id: NodeId,
    pub endpoints: Vec<Endpoint>,
    /// Author's long-term identity pubkey (32 bytes), signed in HELLO.
    pub pubkey: Vec<u8>,
    /// Last observed liveness (unix seconds).
    pub last_seen: i64,
}

/// A network endpoint. `0` = UDP, `1` = TCP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub kind: u8,
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn udp(host: impl Into<String>, port: u16) -> Self {
        Endpoint { kind: 0, host: host.into(), port }
    }
    pub fn tcp(host: impl Into<String>, port: u16) -> Self {
        Endpoint { kind: 1, host: host.into(), port }
    }
    pub fn is_udp(&self) -> bool {
        self.kind == 0
    }
    pub fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

// ---------------------------------------------------------------------------
// DHT RPCs (design §4.3)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingReq {
    pub nonce: u64,
    pub ts: i64,
    pub endpoints: Vec<Endpoint>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingResp {
    pub nonce: u64,
    pub ts: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindNodeReq {
    pub target: NodeId,
    pub nonce: u64,
    pub ts: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindNodeResp {
    /// Up to k closest contacts.
    pub contacts: Vec<Contact>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindValueReq {
    pub key: Id32,
    pub nonce: u64,
    pub ts: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindValueResp {
    /// Values we store for the key (each ≤ 1 KiB pointer).
    pub values: Vec<Vec<u8>>,
    /// Closest contacts if we don't have the value.
    pub contacts: Vec<Contact>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreReq {
    pub key: Id32,
    pub value: Vec<u8>,
    pub publisher_pk: Vec<u8>,
    pub ts: i64,
    /// PoW nonce appended to satisfy key-prefix difficulty (may be 0).
    pub pow_nonce: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreResp {
    pub ok: bool,
    pub reason: String,
}

/// Advertise that the listed contacts serve/hold `key` (design §4.4 PROVIDE).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvideReq {
    pub key: Id32,
    pub contacts: Vec<Contact>,
    pub publisher_pk: Vec<u8>,
    pub ts: i64,
    pub pow_nonce: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvideResp {
    pub ok: bool,
    pub reason: String,
}

/// Ask a peer to return the full contacts (with endpoints) for known node ids,
/// used to fill endpoint gaps after a FIND_NODE (design §4.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactBodiesReq {
    pub ids: Vec<NodeId>,
    pub nonce: u64,
    pub ts: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactBodiesResp {
    pub bodies: Vec<Contact>,
}

// ---------------------------------------------------------------------------
// Sync layer (design §5)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReq {
    pub channel: ChannelId,
    /// Only want events after this watermark.
    pub since: Option<Watermark>,
    /// Also send the current Merkle root.
    pub want_root: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watermark {
    pub created_at: i64,
    pub id: EventId,
}

/// Inventory item: id + created_at + size, no body (design §5.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvItem {
    pub id: EventId,
    pub created_at: i64,
    pub size: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncResp {
    pub channel: ChannelId,
    /// Inventory list (id + created_at + size).
    pub inv: Vec<InvItem>,
    /// Current Merkle root (if requested / known).
    pub root: Option<Id32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetDataReq {
    pub channel: ChannelId,
    pub ids: Vec<EventId>,
}

/// A batch of full events in response to a `GetDataReq`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetDataResp {
    pub events: Vec<Event>,
}

// ---------------------------------------------------------------------------
// Anti-entropy (Merkle) (design §5.2)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleSyncReq {
    pub channel: ChannelId,
    pub remote_root: Id32,
    /// Time bucket whose root we are comparing.
    pub bucket: u64,
}

/// A Merkle node: either a leaf (event id) or an internal hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleNode {
    pub left: Option<Id32>,
    pub right: Option<Id32>,
    pub leaf: Option<EventId>,
    pub bucket: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleSyncResp {
    pub channel: ChannelId,
    pub bucket: u64,
    pub nodes: Vec<MerkleNode>,
    pub missing: Vec<InvItem>,
}

// ---------------------------------------------------------------------------
// Transport handshake & relay anti-abuse (design §6.2, §7)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub node_id: NodeId,
    pub pubkey: Vec<u8>,
    /// Channels this node currently serves/hosts anchors for.
    pub channels: Vec<ChannelId>,
    pub features: Vec<String>,
    /// Signature over the above (excluding sig).
    pub sig: Vec<u8>,
}

/// A relay-forwarded message. The relay only forwards when the recipient has
/// subscribed to the channel (design §7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayMsg {
    pub channel: ChannelId,
    pub event: Event,
    /// Recipient identity fingerprint (so the relay can enforce subscriptions).
    pub recipient: Id32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAck {
    pub ok: bool,
    pub reason: String,
}

/// Subscription registration: recipient tells a relay which channels to accept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscribe {
    pub recipient: Id32,
    pub channels: Vec<ChannelId>,
    pub sig: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Frame envelope
// ---------------------------------------------------------------------------

/// The message type tag in a frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Wire {
    // DHT
    PingReq(PingReq),
    PingResp(PingResp),
    FindNodeReq(FindNodeReq),
    FindNodeResp(FindNodeResp),
    FindValueReq(FindValueReq),
    FindValueResp(FindValueResp),
    StoreReq(StoreReq),
    StoreResp(StoreResp),
    ProvideReq(ProvideReq),
    ProvideResp(ProvideResp),
    ContactBodiesReq(ContactBodiesReq),
    ContactBodiesResp(ContactBodiesResp),
    // Sync
    SyncReq(SyncReq),
    SyncResp(SyncResp),
    GetDataReq(GetDataReq),
    GetDataResp(GetDataResp),
    MerkleSyncReq(MerkleSyncReq),
    MerkleSyncResp(MerkleSyncResp),
    // Transport / relay
    Hello(Hello),
    RelayMsg(RelayMsg),
    RelayAck(RelayAck),
    Subscribe(Subscribe),
    /// Application-level keepalive.
    AppPing(u64),
    AppPong(u64),
}

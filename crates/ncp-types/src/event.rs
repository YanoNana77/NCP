//! The event model: the atomic unit of the system.
//!
//! A channel is an append-only, signed, DAG-structured log of events. Every
//! kind of change (message, profile, permission, delete, channel creation) is
//! an event. Events are content-addressed: `id = SHA256(canonical_content)`,
//! and are signed by the author's long-term Ed25519 key.

use serde::{Deserialize, Serialize};

use crate::canonical::{self, to_cbor};
use crate::error::{NcpError, NcpResult};
use crate::id::{EventId, Id32};

// ---------------------------------------------------------------------------
// Event kinds (subset of the design's registry; extensible by numeric value)
// ---------------------------------------------------------------------------

pub mod kinds {
    /// Identity self-description (name, avatar ref, about).
    pub const PROFILE: u16 = 0;
    /// Key revocation / rotation.
    pub const REVOCATION: u16 = 1;
    /// Add a device sub-key.
    pub const DEVICE_ADD: u16 = 2;
    /// Revoke a device sub-key.
    pub const DEVICE_REVOKE: u16 = 3;
    /// Delete (tombstone) referencing a target via an `e` tag.
    pub const DELETE: u16 = 5;
    /// A chat message (content is ciphertext for private channels).
    pub const MESSAGE: u16 = 10;
    /// Read / read-receipt state.
    pub const READ_STATE: u16 = 20;
    /// Permission / allow-list change signed by an admin.
    pub const PERMISSION: u16 = 30;
    /// Create a channel (immutable policy + initial group key material).
    pub const CHANNEL_CREATE: u16 = 40;
    /// Mutable channel metadata / policy update (admin-signed).
    pub const CHANNEL_META: u16 = 41;
    /// Distribute the channel key to a new member (private channels).
    pub const INVITE: u16 = 42;
    /// Add a member and re-key (epoch bump).
    pub const MEMBER_ADD: u16 = 43;
    /// Remove a member and re-key (epoch bump).
    pub const MEMBER_REMOVE: u16 = 44;

    pub fn name(kind: u16) -> &'static str {
        match kind {
            0 => "profile",
            1 => "revocation",
            2 => "device_add",
            3 => "device_revoke",
            5 => "delete",
            10 => "message",
            20 => "read_state",
            30 => "permission",
            40 => "channel_create",
            41 => "channel_meta",
            42 => "invite",
            43 => "member_add",
            44 => "member_remove",
            _ => "unknown",
        }
    }
}

/// A generic tag: `["name", optional_value]`.
///
/// Stored as a JSON/CBOR array of 1 or 2 strings so it round-trips exactly as
/// the design's `tags` arrays do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag(pub Vec<String>);

impl Tag {
    pub fn new(name: impl Into<String>) -> Self {
        Tag(vec![name.into()])
    }
    pub fn kv(name: impl Into<String>, value: impl Into<String>) -> Self {
        Tag(vec![name.into(), value.into()])
    }
    pub fn name(&self) -> &str {
        self.0.first().map(String::as_str).unwrap_or("")
    }
    pub fn value(&self) -> Option<&str> {
        self.0.get(1).map(String::as_str)
    }
    /// Integer value of the second element, if present and parseable.
    pub fn value_i64(&self) -> Option<i64> {
        self.0.get(1).and_then(|s| s.parse().ok())
    }
}

/// The full event as it appears on the wire and in storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Schema version (currently 1).
    pub v: u32,
    /// Content hash (set after construction; verified on ingest).
    pub id: Id32,
    /// Author's Ed25519 public key (32 raw bytes).
    pub pubkey: Vec<u8>,
    /// Author-declared creation time (seconds). Not signed indirectly but is
    /// part of the canonical content, so it is tamper-evident.
    pub created_at: i64,
    /// Local receive time (seconds). NOT part of canonical content.
    pub recv_at: i64,
    /// Event kind (see [`kinds`]).
    pub kind: u16,
    /// Channel the event belongs to (None for globally-scoped events).
    pub channel: Option<Id32>,
    /// Tags (`e` replies, `p` mentions, `exp` ttl, `pow` nonce/difficulty, ...).
    pub tags: Vec<Tag>,
    /// Payload: plaintext for public channels, AEAD ciphertext for private.
    pub content: Vec<u8>,
    /// Ed25519 signature (64 bytes) over the id.
    pub sig: Vec<u8>,
}

/// The exact field set that is hashed and signed. Field order is fixed and
/// must never change (it defines the canonical encoding).
#[derive(Serialize, Deserialize)]
struct ContentTuple {
    v: u32,
    pubkey: Vec<u8>,
    created_at: i64,
    kind: u16,
    channel: Option<Id32>,
    tags: Vec<Tag>,
    content: Vec<u8>,
}

impl Event {
    /// The canonical bytes that are hashed to produce `id` and signed.
    pub fn signing_material(&self) -> NcpResult<Vec<u8>> {
        let ct = ContentTuple {
            v: self.v,
            pubkey: self.pubkey.clone(),
            created_at: self.created_at,
            kind: self.kind,
            channel: self.channel,
            tags: self.tags.clone(),
            content: self.content.clone(),
        };
        to_cbor(&ct)
    }

    /// Recompute the content hash from the signed fields.
    pub fn recompute_id(&self) -> NcpResult<EventId> {
        let material = self.signing_material()?;
        Ok(Id32::sha256(&material))
    }

    /// The author's identity public-key fingerprint.
    pub fn author(&self) -> Id32 {
        Id32::sha256(&self.pubkey)
    }


    /// Look up a tag by name.
    pub fn tag(&self, name: &str) -> Option<&Tag> {
        self.tags.iter().find(|t| t.name() == name)
    }

    /// The `e` tag value(s) — ids this event references (reply / delete target).
    pub fn refs(&self) -> Vec<Id32> {
        self.tags
            .iter()
            .filter(|t| t.name() == "e")
            .filter_map(|t| t.value().and_then(|v| Id32::from_hex(v).ok()))
            .collect()
    }

    /// Relative TTL in seconds from the `exp` tag (0 = no expiry).
    pub fn ttl(&self) -> u32 {
        self.tag("exp")
            .and_then(|t| t.value_i64())
            .unwrap_or(0)
            .max(0) as u32
    }

    /// Whether the event has expired relative to `now` (seconds).
    pub fn is_expired(&self, now: i64) -> bool {
        let ttl = self.ttl();
        if ttl == 0 {
            return false;
        }
        now > self.created_at.saturating_add(ttl as i64)
    }

    /// PoW difficulty required (leading zero bits) from the `pow` tag, if any.
    pub fn pow_difficulty(&self) -> u32 {
        self.tag("pow")
            .and_then(|t| t.value_i64())
            .unwrap_or(0)
            .max(0) as u32
    }

    /// Validate structural invariants (not signatures): lengths, json-ability.
    pub fn validate_structure(&self) -> NcpResult<()> {
        if self.pubkey.len() != 32 {
            return Err(NcpError::InvalidEvent(format!(
                "pubkey must be 32 bytes, got {}",
                self.pubkey.len()
            )));
        }
        if self.sig.len() != 64 {
            return Err(NcpError::InvalidEvent(format!(
                "sig must be 64 bytes, got {}",
                self.sig.len()
            )));
        }
        // id must match content
        let recomputed = self.recompute_id()?;
        if recomputed != self.id {
            return Err(NcpError::IdMismatch {
                stored: self.id.to_hex(),
                recomputed: recomputed.to_hex(),
            });
        }
        Ok(())
    }

    /// Serialize to canonical CBOR (wire form).
    pub fn to_bytes(&self) -> NcpResult<Vec<u8>> {
        canonical::to_cbor(self)
    }

    /// Parse from CBOR.
    pub fn from_bytes(bytes: &[u8]) -> NcpResult<Event> {
        canonical::from_cbor(bytes)
    }

    /// Serialize to pretty JSON (for logs / export / UI).
    pub fn to_json(&self) -> NcpResult<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Builder that produces a properly hashed + (optionally) signed event.
///
/// The signing and verification methods that require key material live in the
/// `ncp-crypto` crate (`sign_event` / `verify_event`), keeping this crate free
/// of key dependencies. This builder only computes the id.
pub struct EventBuilder {
    v: u32,
    pubkey: Vec<u8>,
    created_at: i64,
    kind: u16,
    channel: Option<Id32>,
    tags: Vec<Tag>,
    content: Vec<u8>,
}

impl EventBuilder {
    pub fn new(pubkey: Vec<u8>, kind: u16, content: Vec<u8>) -> Self {
        EventBuilder {
            v: 1,
            pubkey,
            created_at: crate::time::now_secs(),
            kind,
            channel: None,
            tags: Vec::new(),
            content,
        }
    }

    pub fn created_at(mut self, t: i64) -> Self {
        self.created_at = t;
        self
    }
    pub fn channel(mut self, c: Id32) -> Self {
        self.channel = Some(c);
        self
    }
    pub fn tag(mut self, t: Tag) -> Self {
        self.tags.push(t);
        self
    }
    pub fn tags(mut self, mut ts: Vec<Tag>) -> Self {
        self.tags.append(&mut ts);
        self
    }
    pub fn v(mut self, v: u32) -> Self {
        self.v = v;
        self
    }

    /// Finalize into an `Event` with a correctly computed id (unsigned).
    pub fn build(self) -> NcpResult<Event> {
        let ct = ContentTuple {
            v: self.v,
            pubkey: self.pubkey,
            created_at: self.created_at,
            kind: self.kind,
            channel: self.channel,
            tags: self.tags,
            content: self.content,
        };
        let material = to_cbor(&ct)?;
        let id = Id32::sha256(&material);
        Ok(Event {
            v: ct.v,
            id,
            pubkey: ct.pubkey,
            created_at: ct.created_at,
            recv_at: crate::time::now_secs(),
            kind: ct.kind,
            channel: ct.channel,
            tags: ct.tags,
            content: ct.content,
            sig: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Event {
        EventBuilder::new(vec![7u8; 32], kinds::MESSAGE, b"hello".to_vec())
            .channel(Id32::sha256(b"chan"))
            .tag(Tag::kv(
                "e",
                "00000000000000000000000000000000000000000000000000000000deadbeef",
            ))
            .tag(Tag::kv("exp", "3600"))
            .created_at(1_730_000_000)
            .build()
            .unwrap()
    }

    #[test]
    fn id_is_stable_and_matches_recompute() {
        let e = sample();
        let again = sample();
        assert_eq!(e.id, again.id);
        assert_eq!(e.recompute_id().unwrap(), e.id);
    }

    #[test]
    fn recv_at_does_not_affect_id() {
        let mut e = sample();
        let before = e.id;
        e.recv_at = 999_999;
        assert_eq!(e.recompute_id().unwrap(), before);
    }

    #[test]
    fn ttl_and_expiry() {
        let e = sample();
        assert_eq!(e.ttl(), 3600);
        assert!(!e.is_expired(1_730_000_000 + 1000));
        assert!(e.is_expired(1_730_000_000 + 4000));
    }

    #[test]
    fn refs_extract_e_tags() {
        let e = sample();
        let refs = e.refs();
        assert_eq!(refs.len(), 1);
        assert_eq!(
            refs[0],
            Id32::from_hex("00000000000000000000000000000000000000000000000000000000deadbeef")
                .unwrap()
        );
    }
}

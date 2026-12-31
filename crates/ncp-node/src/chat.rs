//! The chat layer: the actual send/receive of in-channel + direct messages.
//!
//! This is what makes the system behave like ordinary chat software. Two modes
//! share one pipeline (compose → encrypt → sign a content-addressed `MESSAGE`
//! event → route → verify → dedup → decrypt → order → store → surface):
//!
//!   * **Channel chat (broadcast, 1→many).** A message on a channel is sealed
//!     with the channel's symmetric key (private channels) or sent cleartext
//!     (public channels), signed, and relayed to every peer that serves or is
//!     subscribed to the channel. Receivers that serve the channel accept it and
//!     (bounded) re-flood it so it reaches the whole serving set.
//!   * **Direct chat (1:1).** A direct message is HPKE-sealed to the recipient's
//!     X25519 key (so only they can read it), signed, and sent to the recipient's
//!     node address. Both parties share a synthetic "conversation" channel id so
//!     history renders symmetrically.
//!
//! Encryption is tagged on the event so a receiver knows which scheme to apply:
//!   * no `enc` tag  → cleartext (public channel),
//!   * `enc = group` → channel symmetric AEAD (private channel),
//!   * `enc = hpke`  → HPKE envelope addressed to the recipient (direct message).

use std::collections::{HashMap, HashSet};

use ncp_crypto::group::{blob_from_bytes, blob_to_bytes, SymKeyState, SymmetricBlob};
use ncp_crypto::sealed;
use ncp_crypto::Identity;
use ncp_relay::DeliveryStatus;
use ncp_store::events;
use ncp_store::Store;
use ncp_types::event::{kinds, Event, EventBuilder, Tag};
use ncp_types::error::{NcpError, NcpResult};
use ncp_types::id::{ChannelId, EventId, Id32};
use ncp_types::wire::RelayMsg;

use crate::node::Outgoing;

/// Default message time-to-live: 30 days (matches the default channel policy).
pub const DEFAULT_MSG_TTL_SECS: u32 = 30 * 24 * 3600;
/// Cap on how many messages one `channel_history` call returns.
pub const HISTORY_LIMIT: usize = 256;
/// Size of the per-channel received-counter replay window.
const REPLAY_WINDOW: usize = 4096;
/// Cap on the set of event ids kept for dedup / flood control.
pub const MAX_SEEN: usize = 20_000;

/// Tag names written onto message events to declare their encryption scheme.
pub mod enc {
    /// Channel symmetric AEAD (private channel).
    pub const GROUP: &str = "group";
    /// HPKE envelope addressed to the recipient (direct message).
    pub const HPKE: &str = "hpke";
}

/// Per-channel symmetric-key state for a private channel I am a member of.
#[derive(Clone)]
pub struct ChannelKeyState {
    /// The raw 32-byte channel key.
    pub key: [u8; 32],
    /// My sender state (advances its own counter as I send).
    pub send: SymKeyState,
    /// Received counters seen in the replay window.
    seen: HashSet<u64>,
}

impl ChannelKeyState {
    /// Build state for a freshly imported channel key.
    pub fn new(key: [u8; 32]) -> Self {
        ChannelKeyState {
            key,
            send: SymKeyState::new(key),
            seen: HashSet::new(),
        }
    }

    /// Seal `plaintext` to the channel, advancing my sender counter.
    pub fn seal(&mut self, plaintext: &[u8]) -> NcpResult<SymmetricBlob> {
        self.send.seal(plaintext)
    }

    /// The raw channel key (for diagnostics / exporting to another device).
    pub fn key(&self) -> [u8; 32] {
        self.key
    }

    /// Record `counter` as seen (returns `false` if it was a replay).
    fn note_counter(&mut self, counter: u64) -> bool {
        if self.seen.contains(&counter) {
            return false;
        }
        if self.seen.len() >= REPLAY_WINDOW {
            // Drop the lowest counter to keep the window sliding forward.
            if let Some(old) = self.seen.iter().copied().min() {
                self.seen.remove(&old);
            }
        }
        self.seen.insert(counter);
        true
    }

    /// Open a received ciphertext, rejecting replays.
    pub fn open(&mut self, blob: &SymmetricBlob) -> NcpResult<Vec<u8>> {
        if !self.note_counter(blob.counter) {
            return Err(NcpError::DuplicateMessage);
        }
        SymKeyState::open(&self.send, blob)
    }

    /// Open a ciphertext *without* touching the replay window (read-only), used
    /// to render already-stored history.
    pub fn open_ro(&self, blob: &SymmetricBlob) -> NcpResult<Vec<u8>> {
        SymKeyState::open(&self.send, blob)
    }
}

/// A plaintext message surfaced to the UI — either one we sent or one we
/// received. `delivery` tracks the sender-side status indicator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatReceipt {
    pub channel: ChannelId,
    pub author_pk: [u8; 32],
    /// True when the author is this node's own identity.
    pub author_is_self: bool,
    /// The decoded message text (best-effort UTF-8; lossy for binary).
    pub plaintext: String,
    /// Author-declared creation time (unix seconds).
    pub created_at: i64,
    /// The message's content-addressed id.
    pub event_id: EventId,
    /// Whether this channel is encrypted (private) or cleartext (public).
    pub private: bool,
    /// Delivery status (only meaningful for own messages).
    pub delivery: DeliveryStatus,
}

/// The result of sending a chat message.
#[derive(Clone, Debug)]
pub struct SendResult {
    pub event_id: EventId,
    pub channel: ChannelId,
    pub text: String,
    /// How many peers the message was handed to.
    pub delivered_to: usize,
    /// Wire messages to flush to their target addresses.
    pub outgoings: Vec<Outgoing>,
}

// ---------------------------------------------------------------------------
// Encryption helpers
// ---------------------------------------------------------------------------

/// Encrypt a channel message body. Private channels (a key is present) produce a
/// serialized AEAD blob; public channels pass the text through.
pub fn encrypt_channel(key: Option<&mut ChannelKeyState>, plaintext: &[u8]) -> NcpResult<Vec<u8>> {
    match key {
        Some(state) => {
            let blob = state.seal(plaintext)?;
            Ok(blob_to_bytes(&blob))
        }
        None => Ok(plaintext.to_vec()),
    }
}

/// Encrypt a direct message: HPKE-seal `plaintext` to the recipient's X25519
/// public key (32 bytes). Only the recipient can open it.
pub fn encrypt_direct(recipient_xpub: &[u8; 32], plaintext: &[u8]) -> NcpResult<Vec<u8>> {
    sealed::seal(recipient_xpub, plaintext)
}

/// Backwards-compatible alias kept for the simple group round-trip tests.
pub fn decode_content(key: Option<&ChannelKeyState>, content: &[u8]) -> NcpResult<(String, bool)> {
    match key {
        Some(state) => {
            let blob = blob_from_bytes(content)?;
            let pt = state.open_ro(&blob)?;
            Ok((lossy_utf8(&pt), true))
        }
        None => Ok((lossy_utf8(content), false)),
    }
}

/// Decode a signed message event into plaintext using the local identity (for
/// HPKE direct messages) and any held channel keys (for group messages).
///
/// Returns `Ok(None)` if the event declares a scheme we cannot satisfy (e.g. a
/// group message for a channel whose key we do not hold).
pub fn decode_message(
    identity: &Identity,
    keys: &HashMap<ChannelId, ChannelKeyState>,
    ev: &Event,
) -> NcpResult<Option<String>> {
    let scheme = ev.tag("enc").and_then(|t| t.value()).unwrap_or("");
    let content = &ev.content;
    let plaintext = match scheme {
        enc::HPKE => sealed::open(&identity.sealing, content)?,
        enc::GROUP => {
            let ch = ev
                .channel
                .ok_or_else(|| NcpError::Crypto("group message without channel".into()))?;
            let key = keys
                .get(&ch)
                .ok_or_else(|| NcpError::Crypto("no channel key for group message".into()))?;
            let blob = blob_from_bytes(content)?;
            key.open_ro(&blob)?
        }
        _ => content.to_vec(),
    };
    Ok(Some(lossy_utf8(&plaintext)))
}

// ---------------------------------------------------------------------------
// Event construction
// ---------------------------------------------------------------------------

/// Build + sign a channel `MESSAGE` event carrying an already-encrypted body.
/// `enc_scheme` is written as the `enc` tag so receivers pick the right cipher.
pub fn build_channel_message(
    identity: &Identity,
    channel: ChannelId,
    content: Vec<u8>,
    ttl_secs: u32,
    enc_scheme: &str,
) -> NcpResult<Event> {
    let pubkey = identity.public_key();
    let mut ev = EventBuilder::new(pubkey.to_vec(), kinds::MESSAGE, content)
        .channel(channel)
        .tag(Tag::kv("exp", ttl_secs.to_string()))
        .tag(Tag::kv("enc", enc_scheme))
        .build()?;
    ncp_crypto::sign_event(identity, &mut ev)?;
    Ok(ev)
}

/// Build + sign a direct `MESSAGE` event. `recipient_xpub` is the target's
/// X25519 sealing public key (the value they share for receiving DMs); it is
/// recorded as a `p` tag and the event is bound to a synthetic conversation
/// channel so both parties render shared history.
pub fn build_direct_message(
    identity: &Identity,
    recipient_xpub: [u8; 32],
    content: Vec<u8>,
    ttl_secs: u32,
) -> NcpResult<Event> {
    let recipient_fp = Id32::sha256(&recipient_xpub);
    let conv = dm_channel(identity.public_key(), recipient_xpub);
    let pubkey = identity.public_key();
    let mut ev = EventBuilder::new(pubkey.to_vec(), kinds::MESSAGE, content)
        .channel(conv)
        .tag(Tag::kv("exp", ttl_secs.to_string()))
        .tag(Tag::kv("enc", enc::HPKE))
        .tag(Tag::kv("p", recipient_fp.to_hex()))
        .build()?;
    ncp_crypto::sign_event(identity, &mut ev)?;
    Ok(ev)
}

/// The synthetic conversation channel id shared by two parties for their DMs.
/// Order-independent so both sides compute the same id.
pub fn dm_channel(a_pk: [u8; 32], b_pk: [u8; 32]) -> ChannelId {
    let (lo, hi) = if a_pk <= b_pk { (a_pk, b_pk) } else { (b_pk, a_pk) };
    let mut material = Vec::with_capacity(3 + 64);
    material.extend_from_slice(b"ncp-dm-v1");
    material.extend_from_slice(&lo);
    material.extend_from_slice(&hi);
    Id32::sha256(&material)
}

/// The recipient fingerprint carried in a `RelayMsg` for a channel broadcast is
/// the *sender's* fingerprint (so a relay can enforce that the sender is a
/// subscriber); for a direct message it is the *target's* fingerprint.
pub fn relay_msg_event(r: RelayMsg) -> Event {
    r.event
}

/// Build the `RelayMsg` wire envelopes to deliver `event` on `channel` to the
/// given peer addresses, tagging each with `recipient` (the routing target).
pub fn relay_envelopes(
    channel: ChannelId,
    event: Event,
    recipient: [u8; 32],
    addrs: Vec<std::net::SocketAddr>,
) -> Vec<Outgoing> {
    addrs
        .into_iter()
        .map(|addr| Outgoing {
            addr,
            wire: ncp_types::wire::Wire::RelayMsg(RelayMsg {
                channel,
                event: event.clone(),
                recipient: Id32::new(recipient),
            }),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// History / rendering
// ---------------------------------------------------------------------------

/// Recent messages in a channel, oldest first, decrypted where possible.
///
/// Reads the store's channel inventory and decrypts each event with the local
/// identity (HPKE) or a held channel key (group). Events that fail signature
/// verification are skipped.
pub fn channel_history(
    store: &Store,
    identity: &Identity,
    keys: &HashMap<ChannelId, ChannelKeyState>,
    channel: ChannelId,
    limit: usize,
) -> NcpResult<Vec<ChatReceipt>> {
    let inv = events::list_inv_after(store, &channel, i64::MIN / 2, HISTORY_LIMIT)?;
    let mut inv: Vec<_> = inv.into_iter().collect();
    inv.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    let limit = limit.min(HISTORY_LIMIT);
    let mut out = Vec::new();
    for (id, _created_at, _size) in inv.into_iter().take(limit) {
        if let Some(ev) = events::get_event(store, &id)? {
            if let Some(receipt) = receipt_from_event(identity, keys, &ev, false)? {
                out.push(receipt);
            }
        }
    }
    Ok(out)
}

/// Build a [`ChatReceipt`] from an event, decrypting content when the scheme and
/// keys allow. Returns `None` for events that fail signature verification or
/// whose scheme we cannot satisfy.
pub fn receipt_from_event(
    identity: &Identity,
    keys: &HashMap<ChannelId, ChannelKeyState>,
    ev: &Event,
    author_is_self: bool,
) -> NcpResult<Option<ChatReceipt>> {
    // Verify signature before trusting the event's contents.
    if ncp_crypto::verify_event(&ev.pubkey, ev).is_err() {
        return Ok(None);
    }
    let plaintext = match decode_message(identity, keys, ev)? {
        Some(p) => p,
        None => return Ok(None), // scheme we cannot satisfy
    };
    let author: [u8; 32] = ev.pubkey.clone().try_into().unwrap_or_default();
    let scheme = ev.tag("enc").and_then(|t| t.value()).unwrap_or("");
    let private = scheme == enc::GROUP || scheme == enc::HPKE;
    Ok(Some(ChatReceipt {
        channel: ev.channel.unwrap_or_default(),
        author_pk: author,
        author_is_self,
        plaintext,
        created_at: ev.created_at,
        event_id: ev.id,
        private,
        delivery: DeliveryStatus::Relayed,
    }))
}

/// A human-friendly single-line rendering of a receipt for the CLI.
pub fn format_receipt(r: &ChatReceipt) -> String {
    let who = if r.author_is_self {
        "you".to_string()
    } else {
        short_pubkey(&r.author_pk)
    };
    let ts = format_ts(r.created_at);
    let tag = if r.private { "🔒" } else { "🌐" };
    format!("{ts} {tag} {who}: {}", r.plaintext)
}

/// A short, stable label for a channel id (first 8 hex chars).
pub fn channel_label(channel: ChannelId) -> String {
    channel.short()
}

fn short_pubkey(pk: &[u8; 32]) -> String {
    let h = Id32::new(*pk).to_hex();
    format!("{}…", &h[..10])
}

fn format_ts(secs: i64) -> String {
    // Portable, dependency-free HH:MM:SS within the day.
    let t = secs.rem_euclid(86_400).max(0);
    let h = t / 3600;
    let m = (t % 3600) / 60;
    let s = t % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn lossy_utf8(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Insert an event into the store if not already present (dedup).
pub fn store_event(store: &Store, ev: &Event) -> NcpResult<bool> {
    events::insert_event(store, ev)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = 9;
        k
    }

    #[test]
    fn public_content_is_plaintext() {
        let enc = encrypt_channel(None, b"hello world").unwrap();
        assert_eq!(enc, b"hello world");
        let (pt, private) = decode_content(None, &enc).unwrap();
        assert_eq!(pt, "hello world");
        assert!(!private);
    }

    #[test]
    fn private_content_roundtrips_and_is_private() {
        let mut s = ChannelKeyState::new(key());
        let enc = encrypt_channel(Some(&mut s), b"secret msg").unwrap();
        assert_ne!(enc, b"secret msg");
        let (pt, private) = decode_content(Some(&s), &enc).unwrap();
        assert_eq!(pt, "secret msg");
        assert!(private);
    }

    #[test]
    fn replay_counter_rejected() {
        let mut s = ChannelKeyState::new(key());
        let blob = s.seal(b"a").unwrap();
        assert!(s.open(&blob).is_ok());
        assert!(s.open(&blob).is_err());
        // Read-only open does not disturb the window.
        assert!(s.open_ro(&blob).is_ok());
    }

    #[test]
    fn channel_message_event_verifies() {
        let id = ncp_crypto::generate_identity().unwrap();
        let enc = encrypt_channel(None, b"hi there").unwrap();
        let ev = build_channel_message(
            &id.identity,
            ChannelId::sha256(b"chan"),
            enc,
            DEFAULT_MSG_TTL_SECS,
            "",
        )
        .unwrap();
        assert_eq!(ev.kind, kinds::MESSAGE);
        assert_eq!(ev.channel, Some(ChannelId::sha256(b"chan")));
        ncp_crypto::verify_event(&id.identity.public_key(), &ev).unwrap();
    }

    #[test]
    fn group_message_event_roundtrips_through_decode() {
        let id = ncp_crypto::generate_identity().unwrap();
        let mut s = ChannelKeyState::new(key());
        let enc = encrypt_channel(Some(&mut s), b"group secret").unwrap();
        let ev = build_channel_message(
            &id.identity,
            ChannelId::sha256(b"chan"),
            enc,
            DEFAULT_MSG_TTL_SECS,
            enc::GROUP,
        )
        .unwrap();
        let mut keys = HashMap::new();
        keys.insert(ChannelId::sha256(b"chan"), ChannelKeyState::new(key()));
        let pt = decode_message(&id.identity, &keys, &ev).unwrap().unwrap();
        assert_eq!(pt, "group secret");
    }

    #[test]
    fn direct_message_only_recipient_can_open() {
        let alice = ncp_crypto::generate_identity().unwrap();
        let bob = ncp_crypto::generate_identity().unwrap();
        let alice_pk = alice.identity.public_key();
        let bob_pk = bob.identity.public_key();
        let enc = encrypt_direct(&bob.identity.sealing_public(), b"for bob only").unwrap();
        let ev =
            build_direct_message(&alice.identity, bob_pk, enc, DEFAULT_MSG_TTL_SECS).unwrap();
        // Bob decodes with his own identity (HPKE open).
        let pt = decode_message(&bob.identity, &HashMap::new(), &ev).unwrap().unwrap();
        assert_eq!(pt, "for bob only");
        // Alice (not the recipient) cannot open the HPKE envelope.
        assert!(decode_message(&alice.identity, &HashMap::new(), &ev).is_err());
        // Conversation channel is symmetric.
        assert_eq!(
            dm_channel(alice_pk, bob_pk),
            dm_channel(bob_pk, alice_pk)
        );
    }

    #[test]
    fn history_decrypts_group_message() {
        let store = Store::open_in_memory().unwrap();
        let ch = ChannelId::sha256(b"chan");
        ncp_store::channels::register_channel(&store, ch, 10_000_000).unwrap();
        let id = ncp_crypto::generate_identity().unwrap();
        let mut s = ChannelKeyState::new(key());
        let enc = encrypt_channel(Some(&mut s), b"encrypted one").unwrap();
        let ev = build_channel_message(&id.identity, ch, enc, DEFAULT_MSG_TTL_SECS, enc::GROUP)
            .unwrap();
        events::insert_event(&store, &ev).unwrap();
        let mut keys = HashMap::new();
        keys.insert(ch, ChannelKeyState::new(key()));
        let hist = channel_history(&store, &id.identity, &keys, ch, 10).unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].plaintext, "encrypted one");
        assert!(hist[0].private);
    }
}

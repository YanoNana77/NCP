//! Node core: the protocol state machine, kept free of sockets so it is fully
//! unit-testable (design §3, §6).
//!
//! A [`NodeCore`] owns the identity, the SQLite store, the DHT routing table and
//! the set of live peer [`PeerSession`]s. It consumes decoded [`Wire`] messages
//! from a peer and produces the [`Outgoing`] messages to send back — no I/O in
//! between. The real UDP/TCP transport (see [`super::transport`]) is just a pipe
//! that feeds frames in and flushes `Outgoing` messages out. This split is what
//! lets us prove the whole handshake + keepalive + DHT-dispatch logic with two
//! cores talking through an in-memory router, then reuse the identical code path
//! under a real tokio socket.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

use ncp_dht::node::DhtNode;
use ncp_dht::KademliaConfig;
use ncp_relay::{DeliveryStatus, DeliveryTracker};
use ncp_store::Store;
use ncp_types::id::{ChannelId, EventId, NodeId};
use ncp_types::wire::{Endpoint, Wire};
use ncp_transport::hello::{build_hello, verify_hello};

use crate::chat::{self, ChatReceipt, ChannelKeyState};
use crate::config::NodeConfig;

/// A message the core wants to send to a specific peer.
#[derive(Clone, Debug)]
pub struct Outgoing {
    pub addr: SocketAddr,
    pub wire: Wire,
}

/// The handshake/keepalive state for one peer connection.
#[derive(Clone, Debug)]
pub struct PeerSession {
    /// The peer's transport address (where we send to them).
    pub addr: SocketAddr,
    /// Their mined NodeId (unknown until HELLO completes).
    pub node_id: Option<NodeId>,
    /// Their long-term pubkey (32B), bound to node_id by the HELLO signature.
    pub pubkey: Option<[u8; 32]>,
    /// The channels they advertise serving.
    pub channels: Vec<ChannelId>,
    /// Whether the mutual HELLO handshake has completed.
    pub handshake_done: bool,
    /// Last time we heard from them (unix seconds).
    pub last_seen: i64,
    /// Last time we sent to them (unix seconds).
    pub last_sent: i64,
    /// Smoothed round-trip estimate, milliseconds.
    pub rtt_ms: u64,
    /// Outstanding un-acked reliable messages (keepalive backstop).
    pub pending_pings: u32,
}

impl PeerSession {
    fn new(addr: SocketAddr, now: i64) -> Self {
        PeerSession {
            addr,
            node_id: None,
            pubkey: None,
            channels: Vec::new(),
            handshake_done: false,
            last_seen: now,
            last_sent: now,
            rtt_ms: 0,
            pending_pings: 0,
        }
    }

    /// The peer is usable for sync/relay once the handshake is done.
    pub fn is_synced(&self) -> bool {
        self.handshake_done
    }

    /// Record that we just heard from them.
    fn mark_seen(&mut self, now: i64) {
        self.last_seen = now;
    }

    /// Whether a keepalive ping is due (no contact within `interval` secs).
    pub fn needs_keepalive(&self, now: i64, interval: i64) -> bool {
        self.handshake_done && now - self.last_seen >= interval
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The node core: identity + store + DHT + peer sessions.
pub struct NodeCore {
    identity: ncp_crypto::Identity,
    self_id: NodeId,
    self_pubkey: [u8; 32],
    dht: DhtNode,
    store: std::sync::Arc<Store>,
    cfg: NodeConfig,
    sessions: HashMap<SocketAddr, PeerSession>,
    by_id: HashMap<NodeId, SocketAddr>,
    served_channels: Vec<ChannelId>,
    /// Channels this node has joined (subscribed) for receiving messages.
    subscribed: HashSet<ChannelId>,
    /// Private-channel symmetric keys this node holds (channel id → key state).
    channel_keys: HashMap<ChannelId, ChannelKeyState>,
    /// Event ids already processed (dedup + flood control). Bounded.
    seen: HashSet<EventId>,
    /// Last time we (re)sent a handshake HELLO to a bootstrap peer (for retry
    /// throttling). Bounded by the bootstrap list.
    hello_sent_at: HashMap<SocketAddr, i64>,
    /// Delivery-status tracker for messages this node has sent.
    delivery: DeliveryTracker,
    /// Outbox of surfaced messages (own sends + inbound) for the UI/daemon.
    outbox_tx: mpsc::Sender<ChatReceipt>,
    outbox_rx: mpsc::Receiver<ChatReceipt>,
    bootstrap: Vec<SocketAddr>,
    now: i64,
}

impl NodeCore {
    /// Build a node core bound to `listen` (the address we advertise to peers as
    /// our reachable UDP endpoint) serving `served_channels`.
    pub fn new(
        identity: ncp_crypto::Identity,
        listen: SocketAddr,
        served_channels: Vec<ChannelId>,
        store: std::sync::Arc<Store>,
        cfg: NodeConfig,
    ) -> Self {
        let self_id = identity.fingerprint();
        let self_pubkey = identity.public_key();
        let self_endpoint = Endpoint {
            kind: ncp_transport::endpoint::KIND_UDP,
            host: if matches!(listen.ip(), std::net::IpAddr::V6(_)) {
                format!("[{}]", listen.ip())
            } else {
                listen.ip().to_string()
            },
            port: listen.port(),
        };
        let kcfg = KademliaConfig::default();
        let dht = DhtNode::new(self_id, vec![self_endpoint], kcfg);
        let (outbox_tx, outbox_rx) = mpsc::channel();
        NodeCore {
            identity,
            self_id,
            self_pubkey,
            dht,
            store,
            cfg,
            sessions: HashMap::new(),
            by_id: HashMap::new(),
            served_channels,
            subscribed: HashSet::new(),
            channel_keys: HashMap::new(),
            seen: HashSet::new(),
            hello_sent_at: HashMap::new(),
            delivery: DeliveryTracker::new(),
            outbox_tx,
            outbox_rx,
            bootstrap: Vec::new(),
            now: now_secs(),
        }
    }

    /// The bootstrap endpoints to initiate a HELLO handshake with on startup.
    pub fn bootstrap_targets(&self) -> Vec<SocketAddr> {
        self.bootstrap.clone()
    }

    /// Set the bootstrap targets (called before the run loop starts).
    pub fn set_bootstrap(&mut self, targets: Vec<SocketAddr>) {
        self.bootstrap = targets;
    }

    /// Our mined/fingerprint NodeId.
    pub fn self_id(&self) -> NodeId {
        self.self_id
    }

    /// Our long-term pubkey.
    pub fn self_pubkey(&self) -> [u8; 32] {
        self.self_pubkey
    }

    /// The address we advertise as reachable.
    pub fn listen(&self) -> SocketAddr {
        self.cfg.listen_addr
    }

    /// The DHT routing table (for lookups driven by higher layers).
    pub fn dht(&self) -> &DhtNode {
        &self.dht
    }

    /// The persistent store.
    pub fn store(&self) -> std::sync::Arc<Store> {
        self.store.clone()
    }

    /// The channels this node serves/anchors.
    pub fn served_channels(&self) -> &[ChannelId] {
        &self.served_channels
    }

    /// Number of live peer sessions.
    pub fn peer_count(&self) -> usize {
        self.sessions.len()
    }

    /// A session by peer address, if known.
    pub fn session(&self, addr: &SocketAddr) -> Option<&PeerSession> {
        self.sessions.get(addr)
    }

    /// A session by NodeId, if known.
    pub fn session_for(&self, id: &NodeId) -> Option<&PeerSession> {
        self.by_id.get(id).and_then(|a| self.sessions.get(a))
    }

    /// All fully-handshaked (synced) peers.
    pub fn synced_peers(&self) -> Vec<PeerSession> {
        self.sessions.values().filter(|s| s.is_synced()).cloned().collect()
    }

    // ---- chat: membership --------------------------------------------------

    /// Join a channel: subscribe for reception and, for a private channel,
    /// import the symmetric key so inbound messages can be decrypted.
    pub fn join_channel(&mut self, channel: ChannelId, key: Option<[u8; 32]>) {
        self.subscribed.insert(channel);
        if let Some(k) = key {
            self.channel_keys.insert(channel, ChannelKeyState::new(k));
        }
    }

    /// Leave a channel (stop subscribing; drop any held key).
    pub fn leave_channel(&mut self, channel: ChannelId) {
        self.subscribed.remove(&channel);
        self.channel_keys.remove(&channel);
    }

    /// Import a private channel's symmetric key without changing membership.
    pub fn import_channel_key(&mut self, channel: ChannelId, key: [u8; 32]) {
        self.channel_keys.insert(channel, ChannelKeyState::new(key));
    }

    /// The channels this node has joined.
    pub fn subscribed_channels(&self) -> Vec<ChannelId> {
        let mut v: Vec<ChannelId> = self.subscribed.iter().copied().collect();
        v.extend(self.served_channels.iter().copied());
        v.sort();
        v.dedup();
        v
    }

    /// Whether this node holds a symmetric key for `channel` (private channel).
    pub fn imported(&self, channel: ChannelId) -> bool {
        self.channel_keys.contains_key(&channel)
    }

    /// The node's identity (for history decryption in higher layers).
    pub fn identity_for_history(&self) -> &ncp_crypto::Identity {
        &self.identity
    }

    /// The held private-channel key states (channel id → state).
    pub fn channel_key_states(&self) -> &HashMap<ChannelId, ChannelKeyState> {
        &self.channel_keys
    }

    /// Whether this node can receive on `channel` (serves or has joined it).
    fn serves_or_subscribed(&self, channel: ChannelId) -> bool {
        self.served_channels.contains(&channel) || self.subscribed.contains(&channel)
    }

    /// Non-blocking drain of the message outbox (own sends + inbound).
    pub fn drain_outbox(&self) -> Vec<ChatReceipt> {
        let mut out = Vec::new();
        while let Ok(r) = self.outbox_rx.try_recv() {
            out.push(r);
        }
        out
    }

    /// Record that a sent message reached at least one peer (delivery → Relayed).
    pub fn mark_relayed(&mut self, event_id: EventId) {
        self.delivery.update(event_id, DeliveryStatus::Relayed);
    }

    // ---- chat: send --------------------------------------------------------

    /// Send a plaintext message on a channel (broadcast). Encrypts with the
    /// channel key if we hold one (private) or sends cleartext (public), signs a
    /// content-addressed event, stores a local copy, and returns the wire
    /// envelopes to hand to synced peers that serve the channel.
    pub fn send_channel_message(
        &mut self,
        channel: ChannelId,
        plaintext: &str,
    ) -> ncp_types::error::NcpResult<crate::chat::SendResult> {
        // 1. Encrypt.
        let (content, enc_scheme) = {
            let key = self.channel_keys.get_mut(&channel);
            let scheme = if key.is_some() { chat::enc::GROUP } else { "" };
            let c = chat::encrypt_channel(key, plaintext.as_bytes())?;
            (c, scheme)
        };
        // 2. Build + sign the event.
        let event = chat::build_channel_message(
            &self.identity,
            channel,
            content,
            chat::DEFAULT_MSG_TTL_SECS,
            enc_scheme,
        )?;
        let event_id = event.id;
        // 3. Store locally (dedup + history).
        let _ = chat::store_event(&self.store, &event);
        // 4. Delivery status: Sent.
        self.delivery.update(event_id, DeliveryStatus::Sent);
        // 5. Targets: synced peers that serve the channel.
        let targets: Vec<SocketAddr> = self
            .sessions
            .values()
            .filter(|s| s.is_synced() && s.channels.contains(&channel))
            .map(|s| s.addr)
            .collect();
        let sender_fp = *self.self_id.as_bytes();
        let outgoings = chat::relay_envelopes(channel, event.clone(), sender_fp, targets.clone());
        // 6. Surface our own send.
        let receipt = ChatReceipt {
            channel,
            author_pk: self.self_pubkey,
            author_is_self: true,
            plaintext: plaintext.to_string(),
            created_at: event.created_at,
            event_id,
            private: !enc_scheme.is_empty(),
            delivery: DeliveryStatus::Sent,
        };
        let _ = self.outbox_tx.send(receipt);
        Ok(crate::chat::SendResult {
            event_id,
            channel,
            text: plaintext.to_string(),
            delivered_to: targets.len(),
            outgoings,
        })
    }

    /// Send a direct (1:1) message to `recipient_xpub` (the recipient's X25519
    /// sealing public key). HPKE-seals the text so only the recipient can read,
    /// signs it, stores a local copy, and hands `RelayMsg` envelopes to the
    /// given target addresses (the recipient's node, or relays toward it).
    pub fn send_direct_message(
        &mut self,
        recipient_xpub: [u8; 32],
        plaintext: &str,
        targets: Vec<SocketAddr>,
    ) -> ncp_types::error::NcpResult<crate::chat::SendResult> {
        // 1. HPKE-seal to the recipient.
        let content = chat::encrypt_direct(&recipient_xpub, plaintext.as_bytes())?;
        // 2. Build + sign the DM event.
        let event = chat::build_direct_message(
            &self.identity,
            recipient_xpub,
            content,
            chat::DEFAULT_MSG_TTL_SECS,
        )?;
        let event_id = event.id;
        // 3. Store locally under the shared conversation channel.
        let _ = chat::store_event(&self.store, &event);
        // 4. Delivery status: Sent.
        self.delivery.update(event_id, DeliveryStatus::Sent);
        // 5. Relay toward the recipient.
        let recipient_fp = *ncp_types::id::Id32::sha256(&recipient_xpub).as_bytes();
        let conv = chat::dm_channel(self.self_pubkey, recipient_xpub);
        let outgoings = chat::relay_envelopes(conv, event.clone(), recipient_fp, targets.clone());
        // 6. Surface our own send.
        let receipt = ChatReceipt {
            channel: conv,
            author_pk: self.self_pubkey,
            author_is_self: true,
            plaintext: plaintext.to_string(),
            created_at: event.created_at,
            event_id,
            private: true,
            delivery: DeliveryStatus::Sent,
        };
        let _ = self.outbox_tx.send(receipt);
        Ok(crate::chat::SendResult {
            event_id,
            channel: conv,
            text: plaintext.to_string(),
            delivered_to: targets.len(),
            outgoings,
        })
    }

    // ---- chat: receive -----------------------------------------------------

    /// Handle an inbound `RelayMsg`: accept if it is addressed to us (direct) or
    /// we serve/subscribe its channel (broadcast); verify, dedup, store, decrypt
    /// and surface it; then (for broadcasts) bounded re-flood to other peers.
    fn on_relay_msg(&mut self, src: SocketAddr, r: ncp_types::wire::RelayMsg) -> Vec<Outgoing> {
        let event = r.event;
        let channel = r.channel;
        let recipient = r.recipient;
        // Decide whether this message is for us.
        let is_dm = matches!(event.tag("enc").and_then(|t| t.value()), Some(s) if s == chat::enc::HPKE);
        let for_us = if is_dm {
            recipient == self.self_seal_fp()
        } else {
            self.serves_or_subscribed(channel)
        };
        if !for_us {
            return vec![];
        }
        // Dedup by event id (bounds `seen`).
        if !self.note_seen(event.id) {
            return vec![]; // already processed → also stops floods looping
        }
        // Signature must verify.
        if ncp_crypto::verify_event(&event.pubkey, &event).is_err() {
            return vec![];
        }
        // Persist.
        let _ = chat::store_event(&self.store, &event);
        // Decrypt + surface.
        if let Ok(Some(receipt)) =
            chat::receipt_from_event(&self.identity, &self.channel_keys, &event, false)
        {
            let _ = self.outbox_tx.send(receipt);
        }
        // Broadcasts re-flood to other serving peers (bounded by dedup above).
        if !is_dm {
            let sender_fp = *recipient.as_bytes();
            let fwd: Vec<SocketAddr> = self
                .sessions
                .values()
                .filter(|s| {
                    s.is_synced() && s.addr != src && s.channels.contains(&channel)
                })
                .map(|s| s.addr)
                .collect();
            if !fwd.is_empty() {
                let env = chat::relay_envelopes(channel, event.clone(), sender_fp, fwd);
                return env;
            }
        }
        vec![]
    }

    /// Handle a `Subscribe`: verify the recipient↔pubkey binding, then record the
    /// subscription so we will forward/accept messages for those channels.
    fn on_subscribe(&mut self, s: ncp_types::wire::Subscribe) -> Vec<Outgoing> {
        // recipient must be SHA256(pubkey).
        let expected = ncp_types::id::Id32::sha256(&s.pubkey);
        if expected != s.recipient || s.pubkey.len() != 32 {
            return vec![]; // forged subscription
        }
        // Verify the signature over the subscription material.
        if verify_subscribe(&s).is_err() {
            return vec![];
        }
        for ch in &s.channels {
            self.subscribed.insert(*ch);
        }
        vec![]
    }

    /// Handle a `RelayAck`: advance delivery status of the acked message.
    fn on_relay_ack(&mut self, a: ncp_types::wire::RelayAck) -> Vec<Outgoing> {
        if a.ok {
            if let Some(id) = a.event {
                self.delivery.update(id, DeliveryStatus::Relayed);
            }
        }
        vec![]
    }

    /// Our DM fingerprint = SHA256(our X25519 sealing pubkey).
    fn self_seal_fp(&self) -> ncp_types::id::Id32 {
        ncp_types::id::Id32::sha256(&self.identity.sealing_public())
    }

    /// Record an event id in the dedup set (bounded). Returns `false` if seen.
    fn note_seen(&mut self, id: EventId) -> bool {
        if self.seen.contains(&id) {
            return false;
        }
        if self.seen.len() >= chat::MAX_SEEN {
            // Drop an arbitrary entry to bound memory (HashMap iteration order is
            // not meaningful, so this is a rough LRU-ish eviction).
            if let Some(old) = self.seen.iter().next().copied() {
                self.seen.remove(&old);
            }
        }
        self.seen.insert(id);
        true
    }

    /// Advance the node's clock (for deterministic tests) and run periodic work.
    pub fn set_time(&mut self, now: i64) {
        self.now = now;
        self.dht.set_time(now);
    }

    /// Process one message received from `src`, returning everything we must send
    /// in response (and any spontaneous sends like contact recording).
    pub fn on_frame(&mut self, src: SocketAddr, wire: Wire) -> Vec<Outgoing> {
        let now = self.now;
        let out = match wire {
            Wire::Hello(h) => self.on_hello(src, h),
            Wire::AppPing(n) => {
                self.touch(src, now);
                vec![Outgoing {
                    addr: src,
                    wire: Wire::AppPong(n),
                }]
            }
            Wire::AppPong(n) => {
                self.touch(src, now);
                let _ = n;
                vec![]
            }
            // Chat: inbound message / subscription / delivery ack.
            Wire::RelayMsg(r) => {
                self.touch(src, now);
                self.on_relay_msg(src, r)
            }
            Wire::Subscribe(s) => {
                self.touch(src, now);
                self.on_subscribe(s)
            }
            Wire::RelayAck(a) => {
                self.touch(src, now);
                self.on_relay_ack(a)
            }
            // All DHT RPCs are handled by the routing table.
            w @ (Wire::PingReq(_)
            | Wire::FindNodeReq(_)
            | Wire::FindValueReq(_)
            | Wire::StoreReq(_)
            | Wire::ProvideReq(_)
            | Wire::ContactBodiesReq(_)) => {
                self.touch(src, now);
                let resp = self.dht.handle(&w);
                vec![Outgoing { addr: src, wire: resp }]
            }
            // Responses to DHT RPCs: record any new contacts, drop the rest.
            w @ (Wire::PingResp(_)
            | Wire::FindNodeResp(_)
            | Wire::FindValueResp(_)
            | Wire::StoreResp(_)
            | Wire::ProvideResp(_)
            | Wire::ContactBodiesResp(_)) => {
                self.touch(src, now);
                self.absorb_contacts(&w);
                vec![]
            }
            // Sync / relay / subscribe are handled by higher-layer tasks that
            // reuse these sessions + the store; the core just notes liveness.
            _ => {
                self.touch(src, now);
                vec![]
            }
        };
        out
    }

    /// Initiate a handshake to `addr` (send our HELLO).
    pub fn hello_to(&mut self, addr: SocketAddr) -> Outgoing {
        let now = self.now;
        let hello = build_hello(
            &self.identity,
            self.self_id,
            self.served_channels.clone(),
            vec!["ipv6".to_string(), "relay".to_string()],
        );
        let s = self
            .sessions
            .entry(addr)
            .or_insert_with(|| PeerSession::new(addr, now));
        s.last_sent = now;
        Outgoing {
            addr,
            wire: Wire::Hello(hello),
        }
    }

    /// Send a keepalive ping to peers idle for ≥ `interval` secs.
    pub fn keepalives(&mut self) -> Vec<Outgoing> {
        let now = self.now;
        let interval = self.cfg.keepalive_secs as i64;
        let mut out = Vec::new();
        for s in self.sessions.values_mut() {
            if s.needs_keepalive(now, interval) {
                s.pending_pings += 1;
                s.last_sent = now;
                out.push(Outgoing {
                    addr: s.addr,
                    wire: Wire::AppPing(now as u64),
                });
            }
        }
        out
    }

    /// Advance the node clock to real time and run all periodic background work:
    /// keepalive pings to idle synced peers, **handshake retries** to bootstrap
    /// peers that have not answered yet, and reaping of dead sessions.
    ///
    /// This is the production heartbeat (driven by the transport runner's
    /// ticker). Unlike [`keepalives`] it moves the clock forward, which is what
    /// makes keepalive/timeout/retry accounting actually progress in a real run
    /// (tests instead pin the clock with `set_time`).
    pub fn heartbeat(&mut self) -> Vec<Outgoing> {
        let now = now_secs();
        self.set_time(now);
        let mut out = self.keepalives();
        // Retry the handshake to any bootstrap peer not yet synced, throttled so
        // we do not flood a down host. Once they answer our HELLO they flip to
        // synced and we stop retrying.
        const HANDSHAKE_RETRY_GAP_SECS: i64 = 2;
        let boot: Vec<SocketAddr> = self.bootstrap.clone();
        for t in boot {
            let synced = self
                .sessions
                .get(&t)
                .map(|s| s.handshake_done)
                .unwrap_or(false);
            if synced {
                self.hello_sent_at.insert(t, now);
                continue;
            }
            if let Some(last) = self.hello_sent_at.get(&t) {
                if now - last < HANDSHAKE_RETRY_GAP_SECS {
                    continue;
                }
            }
            let hello = self.hello_to(t);
            self.hello_sent_at.insert(t, now);
            out.push(hello);
        }
        self.reap();
        out
    }

    /// Drop sessions silent for longer than `timeout` secs (dead peers).
    pub fn reap(&mut self) {
        let now = self.now;
        let timeout = self.cfg.session_timeout_secs as i64;
        let dead: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, s)| now - s.last_seen > timeout)
            .map(|(a, _)| *a)
            .collect();
        for a in dead {
            if let Some(s) = self.sessions.remove(&a) {
                if let Some(id) = s.node_id {
                    self.by_id.remove(&id);
                }
            }
        }
    }

    // ---- internals ---------------------------------------------------------

    fn on_hello(&mut self, src: SocketAddr, hello: ncp_types::wire::Hello) -> Vec<Outgoing> {
        // Verify the node_id→pubkey binding before trusting anything.
        if verify_hello(&hello).is_err() {
            return vec![]; // silently drop forged HELLOs
        }
        let now = self.now;
        let node_id = hello.node_id;
        let pubkey: [u8; 32] = hello
            .pubkey
            .clone()
            .try_into()
            .unwrap_or_default();
        let channels = hello.channels.clone();
        let s = self.sessions.entry(src).or_insert_with(|| PeerSession::new(src, now));
        s.node_id = Some(node_id);
        s.pubkey = Some(pubkey);
        s.channels = channels;
        s.handshake_done = true;
        s.mark_seen(now);
        // Map id → addr (first-writer-wins; a peer has one transport address).
        self.by_id.entry(node_id).or_insert(src);
        // Record them in the DHT routing table too.
        let contact = ncp_types::wire::Contact {
            node_id,
            endpoints: vec![Endpoint {
                kind: ncp_transport::endpoint::KIND_UDP,
                host: format_ip(&s.addr.ip()),
                port: s.addr.port(),
            }],
            pubkey: s.pubkey.clone().unwrap_or_default().to_vec(),
            last_seen: now,
        };
        let _ = self.dht.record_contact(contact);
        // Reply with our own HELLO so the other side completes too.
        let mine = build_hello(
            &self.identity,
            self.self_id,
            self.served_channels.clone(),
            vec!["ipv6".to_string(), "relay".to_string()],
        );
        s.last_sent = now;
        vec![Outgoing {
            addr: src,
            wire: Wire::Hello(mine),
        }]
    }

    fn touch(&mut self, src: SocketAddr, now: i64) {
        let s = self.sessions.entry(src).or_insert_with(|| PeerSession::new(src, now));
        s.mark_seen(now);
    }

    fn absorb_contacts(&mut self, resp: &Wire) {
        use ncp_types::wire::{ContactBodiesResp, FindNodeResp, FindValueResp};
        let contacts: Vec<ncp_types::wire::Contact> = match resp {
            Wire::FindNodeResp(FindNodeResp { contacts }) => contacts.clone(),
            Wire::FindValueResp(FindValueResp { contacts, .. }) => contacts.clone(),
            Wire::ContactBodiesResp(ContactBodiesResp { bodies }) => bodies.clone(),
            _ => Vec::new(),
        };
        for c in contacts {
            let _ = self.dht.record_contact(c);
        }
    }
}

fn format_ip(ip: &std::net::IpAddr) -> String {
    if matches!(ip, std::net::IpAddr::V6(_)) {
        format!("[{ip}]")
    } else {
        ip.to_string()
    }
}

/// Verify a `Subscribe`'s signature: it must be an Ed25519 signature by `pubkey`
/// over the canonical encoding of (recipient, pubkey, channels).
fn verify_subscribe(s: &ncp_types::wire::Subscribe) -> ncp_types::error::NcpResult<()> {
    use ncp_types::canonical::to_cbor;
    use serde::Serialize;
    #[derive(Serialize)]
    struct SubMat<'a> {
        recipient: &'a ncp_types::id::Id32,
        pubkey: &'a [u8],
        channels: &'a [ncp_types::id::ChannelId],
    }
    let material = to_cbor(&SubMat {
        recipient: &s.recipient,
        pubkey: &s.pubkey,
        channels: &s.channels,
    })?;
    let sig: [u8; 64] = s
        .sig
        .as_slice()
        .try_into()
        .map_err(|_| ncp_types::error::NcpError::SignatureInvalid)?;
    ncp_crypto::verify_raw(&s.pubkey, &material, &sig)
}

#[cfg(test)]
mod send_checks {
    fn _assert_send<T: Send>() {}
    #[test]
    fn node_core_is_send() {
        _assert_send::<crate::node::NodeCore>();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncp_crypto::generate_identity;
    use ncp_types::id::Id32;

    fn addr(p: u16) -> SocketAddr {
        format!("127.0.0.1:{p}").parse().unwrap()
    }

    fn core(p: u16) -> NodeCore {
        let id = generate_identity().unwrap().identity;
        let store = std::sync::Arc::new(Store::open_in_memory().unwrap());
        NodeCore::new(
            id,
            addr(p),
            vec![Id32::sha256(b"chan-a")],
            store,
            NodeConfig::default(),
        )
    }

    /// A tiny simulated datagram network: deliver each `Outgoing` from one core
    /// to another's `on_frame`, collecting any cascade of responses.
    fn deliver(a: &mut NodeCore, b: &mut NodeCore, out: Outgoing) -> Vec<Outgoing> {
        // src is our own listen addr (a Copy); capture it before reborrowing.
        let src = a.listen();
        let target = if b.listen() == out.addr { b } else { a };
        target.on_frame(src, out.wire)
    }

    /// Build a core with a known identity serving an explicit channel set.
    fn core_id(p: u16, served: Vec<ChannelId>) -> (NodeCore, ncp_crypto::Identity) {
        let gi = generate_identity().unwrap();
        let id = gi.identity.clone();
        let store = std::sync::Arc::new(Store::open_in_memory().unwrap());
        (
            NodeCore::new(id.clone(), addr(p), served, store, NodeConfig::default()),
            id,
        )
    }

    /// Complete a mutual HELLO handshake between two cores.
    fn handshake(a: &mut NodeCore, b: &mut NodeCore) {
        let h = a.hello_to(b.listen());
        let r = deliver(a, b, h);
        let _ = deliver(b, a, r[0].clone());
    }

    #[test]
    fn heartbeat_drives_and_completes_bootstrap_handshake() {
        let mut alice = core(6601);
        let bob_addr = addr(6602);
        alice.set_bootstrap(vec![bob_addr]);
        // No reply received yet: heartbeat must (re)send our HELLO to Bob so a
        // single lost startup packet does not strand the peer forever.
        let outs = alice.heartbeat();
        assert!(
            outs.iter()
                .any(|o| o.addr == bob_addr && matches!(o.wire, Wire::Hello(_))),
            "heartbeat should drive the bootstrap handshake"
        );
        // Simulate Bob answering: deliver his HELLO to Alice.
        let bob_hello = { core(6602).hello_to(alice.listen()) };
        let _ = alice.on_frame(bob_addr, bob_hello.wire);
        assert!(alice.session(&bob_addr).unwrap().is_synced());
        // Once synced, heartbeat stops sending handshake HELLOs to Bob.
        let outs2 = alice.heartbeat();
        assert!(
            !outs2
                .iter()
                .any(|o| o.addr == bob_addr && matches!(o.wire, Wire::Hello(_))),
            "no handshake retry once the peer is synced"
        );
    }

    #[test]
    fn public_channel_message_end_to_end() {
        let ch = Id32::sha256(b"pub-chan");
        let (mut alice, _ai) = core_id(6001, vec![ch]);
        let (mut bob, _bi) = core_id(6002, vec![ch]);
        handshake(&mut alice, &mut bob);
        // Alice posts a public (cleartext) channel message.
        let res = alice.send_channel_message(ch, "hello bob").unwrap();
        assert_eq!(res.delivered_to, 1);
        // Deliver the RelayMsg to Bob.
        for o in res.outgoings {
            let _ = bob.on_frame(alice.listen(), o.wire);
        }
        // Bob received + decoded it (cleartext, not private).
        let inbox = bob.drain_outbox();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].plaintext, "hello bob");
        assert!(!inbox[0].private);
        assert!(!inbox[0].author_is_self);
        // Alice's own send is surfaced to her (author_is_self).
        let a_out = alice.drain_outbox();
        assert_eq!(a_out.len(), 1);
        assert!(a_out[0].author_is_self);
    }

    #[test]
    fn private_channel_message_decrypts_end_to_end() {
        let ch = Id32::sha256(b"priv-chan");
        let key = [7u8; 32];
        let (mut alice, _ai) = core_id(6101, vec![ch]);
        let (mut bob, _bi) = core_id(6102, vec![ch]);
        alice.join_channel(ch, Some(key));
        bob.join_channel(ch, Some(key));
        handshake(&mut alice, &mut bob);
        let res = alice.send_channel_message(ch, "secret channel msg").unwrap();
        for o in res.outgoings {
            let _ = bob.on_frame(alice.listen(), o.wire);
        }
        let inbox = bob.drain_outbox();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].plaintext, "secret channel msg");
        assert!(inbox[0].private);
    }

    #[test]
    fn inbound_message_is_deduplicated() {
        let ch = Id32::sha256(b"dedup-chan");
        let (mut alice, _ai) = core_id(6201, vec![ch]);
        let (mut bob, _bi) = core_id(6202, vec![ch]);
        handshake(&mut alice, &mut bob);
        let res = alice.send_channel_message(ch, "once").unwrap();
        // Deliver the same RelayMsg twice.
        for o in res.outgoings.clone() {
            let _ = bob.on_frame(alice.listen(), o.wire);
        }
        for o in res.outgoings {
            let _ = bob.on_frame(alice.listen(), o.wire);
        }
        assert_eq!(bob.drain_outbox().len(), 1, "duplicate must be dropped");
    }

    #[test]
    fn direct_message_only_recipient_can_read() {
        let (mut alice, _ai) = core_id(6301, vec![]);
        let (mut bob, bi) = core_id(6302, vec![]);
        handshake(&mut alice, &mut bob);
        // Alice seals a DM to Bob's X25519 sealing key and routes it to Bob.
        let b_xpub = bi.sealing_public();
        let res = alice
            .send_direct_message(b_xpub, "only you can read", vec![bob.listen()])
            .unwrap();
        assert_eq!(res.delivered_to, 1);
        for o in res.outgoings {
            let _ = bob.on_frame(alice.listen(), o.wire);
        }
        let inbox = bob.drain_outbox();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].plaintext, "only you can read");
        assert!(inbox[0].private);
        // Alice's own DM is surfaced to her under the shared conversation id.
        let a_out = alice.drain_outbox();
        assert_eq!(a_out.len(), 1);
        assert!(a_out[0].author_is_self);
        assert!(a_out[0].private);
    }

    #[test]
    fn direct_message_wrong_recipient_cannot_open() {
        let (mut alice, _ai) = core_id(6401, vec![]);
        let (mut bob, bi) = core_id(6402, vec![]);
        let (mut carol, _ci) = core_id(6403, vec![]);
        handshake(&mut alice, &mut bob);
        // Alice sends a DM addressed to Bob's key, but routes it to Carol.
        let b_xpub = bi.sealing_public();
        let res = alice
            .send_direct_message(b_xpub, "for bob", vec![carol.listen()])
            .unwrap();
        for o in res.outgoings {
            let _ = carol.on_frame(alice.listen(), o.wire);
        }
        // Carol is not the recipient → she must not surface it.
        assert_eq!(carol.drain_outbox().len(), 0);
    }

    #[test]
    fn mutual_hello_handshake() {
        let mut alice = core(5001);
        let mut bob = core(5002);
        // Alice initiates.
        let hello = alice.hello_to(bob.listen());
        assert!(matches!(hello.wire, Wire::Hello(_)));
        let resp = deliver(&mut alice, &mut bob, hello);
        // Bob replies with his HELLO.
        assert_eq!(resp.len(), 1);
        assert!(matches!(resp[0].wire, Wire::Hello(_)));
        // Alice processes Bob's HELLO → handshake complete on both.
        let _ = deliver(&mut bob, &mut alice, resp[0].clone());
        assert!(alice.session(&bob.listen()).unwrap().is_synced());
        assert!(bob.session(&alice.listen()).unwrap().is_synced());
        // Node ids are recorded and mapped.
        let bob_sess = alice.session(&bob.listen()).unwrap();
        assert_eq!(bob_sess.node_id, Some(bob.self_id()));
        assert_eq!(alice.self_id(), bob.session(&alice.listen()).unwrap().node_id.unwrap());
    }

    #[test]
    fn forged_hello_is_dropped() {
        let mut alice = core(5001);
        let mut bob = core(5002);
        // Craft a HELLO with a bogus (unsigned) pubkey of wrong length.
        let bad = ncp_types::wire::Hello {
            node_id: NodeId::sha256(b"evil"),
            pubkey: vec![0u8; 16],
            channels: vec![],
            features: vec![],
            sig: vec![0u8; 64],
        };
        let out = bob.on_frame(alice.listen(), Wire::Hello(bad));
        assert!(out.is_empty(), "forged hello must produce no response");
        assert_eq!(alice.peer_count(), 0);
    }

    #[test]
    fn ping_pong_roundtrip() {
        let mut alice = core(5001);
        let mut bob = core(5002);
        // Handshake first.
        let h = alice.hello_to(bob.listen());
        let r = deliver(&mut alice, &mut bob, h);
        let _ = deliver(&mut bob, &mut alice, r[0].clone());
        // Now ping.
        let ping = Outgoing {
            addr: bob.listen(),
            wire: Wire::AppPing(1234),
        };
        let resp = deliver(&mut alice, &mut bob, ping);
        assert_eq!(resp.len(), 1);
        assert!(matches!(resp[0].wire, Wire::AppPong(1234)));
    }

    #[test]
    fn find_node_routed_through_peer() {
        let mut alice = core(5001);
        let mut bob = core(5002);
        let h = alice.hello_to(bob.listen());
        let r = deliver(&mut alice, &mut bob, h);
        let _ = deliver(&mut bob, &mut alice, r[0].clone());
        // Alice asks Bob for the closest contacts to some target.
        let req = Wire::FindNodeReq(ncp_types::wire::FindNodeReq {
            target: NodeId::sha256(b"target"),
            nonce: 7,
            ts: alice.now,
        });
        let resp = alice.on_frame(bob.listen(), req);
        assert_eq!(resp.len(), 1);
        assert!(matches!(resp[0].wire, Wire::FindNodeResp(_)));
    }

    #[test]
    fn keepalive_and_reap() {
        let mut alice = core(5001);
        let mut bob = core(5002);
        let h = alice.hello_to(bob.listen());
        let r = deliver(&mut alice, &mut bob, h);
        let _ = deliver(&mut bob, &mut alice, r[0].clone());
        // No progress; advance time beyond keepalive interval.
        let t0 = alice.now;
        alice.set_time(t0 + 1000); // keepalive_secs default is 15
        let kls = alice.keepalives();
        assert_eq!(kls.len(), 1);
        assert!(matches!(kls[0].wire, Wire::AppPing(_)));
        // Advance beyond session timeout with no contact → reaped.
        alice.set_time(t0 + 100_000); // default timeout 300s
        alice.reap();
        assert_eq!(alice.peer_count(), 0);
    }

    #[test]
    fn served_channels_advertised() {
        let mut alice = core(5001);
        let mut bob = core(5002);
        let h = alice.hello_to(bob.listen());
        let r = deliver(&mut alice, &mut bob, h);
        let _ = deliver(&mut bob, &mut alice, r[0].clone());
        let s = bob.session(&alice.listen()).unwrap();
        assert!(s.channels.contains(&Id32::sha256(b"chan-a")));
    }
}

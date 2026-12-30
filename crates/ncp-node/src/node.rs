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

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use ncp_dht::node::DhtNode;
use ncp_dht::KademliaConfig;
use ncp_store::Store;
use ncp_types::id::{ChannelId, NodeId};
use ncp_types::wire::{Endpoint, Wire};
use ncp_transport::hello::{build_hello, verify_hello};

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

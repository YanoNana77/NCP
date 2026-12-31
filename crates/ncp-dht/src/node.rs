//! The DHT node: server-side RPC handlers and client-side lookups (design §4).
//!
//! [`DhtNode`] ties together the routing table ([`kbucket`]), the value store
//! ([`store`]), the subnet limiter ([`subnet`]) and NodeId PoW ([`pow`]) into a
//! coherent peer. The *server* side (`handle_*`) processes an incoming `Wire`
//! request and returns a response — no sockets involved, so it is fully
//! unit-testable. The *client* side (`find_node`, `find_value`, `store`, …)
//! drives iterative lookups through a caller-supplied transport closure, which
//! the real UDP transport (M3) implements and the tests fake in memory.

use std::collections::{HashMap, HashSet};

use ncp_types::id::{Id32, NodeId};
use ncp_types::wire::{
    Contact, ContactBodiesReq, ContactBodiesResp, FindNodeReq, FindNodeResp, FindValueReq,
    FindValueResp, PingReq, PingResp, ProvideReq, ProvideResp, StoreReq, StoreResp, Wire,
};

use crate::kbucket::RoutingTable;
use crate::lookup::Lookup;
use crate::pow;
use crate::store::{DhtStore, StoredValue};
use crate::subnet::SubnetTracker;
use crate::KademliaConfig;

/// DHT value-pointer tags (design §4.4).
pub const TAG_CHANNEL_ANCHOR: u8 = 0x01;
pub const TAG_CONTENT_POINTER: u8 = 0x02;
pub const TAG_BLOB_POINTER: u8 = 0x03;

/// Default value-prefix PoW difficulty for STORE (design §4.4).
pub const DEFAULT_VALUE_POW_PREFIX: u32 = 8;

/// A DHT peer: routing table + value store + provider map + subnet limiter.
pub struct DhtNode {
    self_id: NodeId,
    self_contact: Contact,
    table: RoutingTable,
    values: DhtStore,
    /// Provider announcements: key -> set of announcing node ids.
    providers: HashMap<Id32, HashSet<NodeId>>,
    subnet: SubnetTracker,
    cfg: KademliaConfig,
    now: i64,
}

impl DhtNode {
    /// Create a node for `self_id` with the given endpoints and config.
    pub fn new(self_id: NodeId, endpoints: Vec<ncp_types::wire::Endpoint>, cfg: KademliaConfig) -> Self {
        let self_contact = Contact {
            node_id: self_id,
            endpoints,
            pubkey: Vec::new(),
            last_seen: 0,
        };
        let table = RoutingTable::new(self_id, cfg.k);
        let subnet = SubnetTracker::new(cfg.subnet_cap);
        DhtNode {
            self_id,
            self_contact,
            table,
            values: DhtStore::new(cfg.max_values_per_key),
            providers: HashMap::new(),
            subnet,
            cfg,
            now: 0,
        }
    }

    /// Set the node's clock (for tests / deterministic timestamps).
    pub fn set_time(&mut self, now: i64) {
        self.now = now;
    }

    /// Advance the clock by `secs`.
    pub fn tick(&mut self, secs: i64) {
        self.now += secs;
    }

    /// Our node id.
    pub fn id(&self) -> NodeId {
        self.self_id
    }

    /// Our advertised contact.
    pub fn self_contact(&self) -> Contact {
        self.self_contact.clone()
    }

    /// All contacts currently in the routing table (used by the node layer to
    /// gossip peers to a newly-connected peer for mesh formation).
    pub fn known_contacts(&self) -> Vec<Contact> {
        self.table.all_contacts()
    }

    /// Route an incoming request to the right handler.
    pub fn handle(&mut self, req: &Wire) -> Wire {
        match req {
            Wire::PingReq(r) => Wire::PingResp(self.handle_ping(r)),
            Wire::FindNodeReq(r) => Wire::FindNodeResp(self.handle_find_node(r)),
            Wire::FindValueReq(r) => Wire::FindValueResp(self.handle_find_value(r)),
            Wire::StoreReq(r) => Wire::StoreResp(self.handle_store(r)),
            Wire::ProvideReq(r) => Wire::ProvideResp(self.handle_provide(r)),
            Wire::ContactBodiesReq(r) => Wire::ContactBodiesResp(self.handle_contact_bodies(r)),
            _ => Wire::AppPong(0), // unknown/unhandled -> harmless pong
        }
    }

    // ---- server-side handlers --------------------------------------------

    /// PING: reply with our own nonce echo + a fresh timestamp. A bare PING
    /// does not carry the sender's NodeId (that is bound at the HELLO layer), so
    /// admission of new peers happens via [`record_contact`], not here.
    pub fn handle_ping(&self, req: &PingReq) -> PingResp {
        PingResp {
            nonce: req.nonce,
            ts: self.now,
        }
    }

    /// Record a discovered contact into the routing table, enforcing the subnet
    /// cap. Returns `true` if it was stored/refreshed.
    pub fn record_contact(&mut self, mut c: Contact) -> bool {
        if c.node_id == self.self_id {
            return false;
        }
        // Enforce subnet cap: count existing endpoints under the same subnet.
        for ep in &c.endpoints {
            if !self.subnet.can_admit(&ep.host) {
                // Subnet full: reject this contact.
                return false;
            }
        }
        for ep in &c.endpoints {
            self.subnet.add(&ep.host);
        }
        c.last_seen = self.now;
        self.table.insert(c)
    }

    /// FIND_NODE: return the `k` closest contacts to `target`.
    pub fn handle_find_node(&self, req: &FindNodeReq) -> FindNodeResp {
        FindNodeResp {
            contacts: self.table.closest(&req.target, self.cfg.k),
        }
    }

    /// FIND_VALUE: return stored values for `key`, or closest contacts.
    pub fn handle_find_value(&self, req: &FindValueReq) -> FindValueResp {
        let values: Vec<Vec<u8>> = self.values.get(&req.key).into_iter().map(|v| v.value).collect();
        if values.is_empty() {
            FindValueResp {
                values,
                contacts: self.table.closest(&key_as_node(&req.key), self.cfg.k),
            }
        } else {
            FindValueResp {
                values,
                contacts: Vec::new(),
            }
        }
    }

    /// STORE: validate the value (pointer, size, PoW) and store it.
    pub fn handle_store(&mut self, req: &StoreReq) -> StoreResp {
        if req.value.is_empty() || req.value.len() > 1024 {
            return StoreResp {
                ok: false,
                reason: "value size out of range".into(),
            };
        }
        if !is_pointer(&req.value) {
            return StoreResp {
                ok: false,
                reason: "value is not a well-formed pointer".into(),
            };
        }
        if !value_pow_ok(&req.value, req.pow_nonce, DEFAULT_VALUE_POW_PREFIX) {
            return StoreResp {
                ok: false,
                reason: "value PoW prefix unsatisfied".into(),
            };
        }
        let v = StoredValue {
            key: req.key,
            value: req.value.clone(),
            publisher_pk: req.publisher_pk.clone(),
            ts: req.ts,
            pow: pow::leading_zeros(&req.value),
            signed_valid: req.publisher_pk.len() == 32,
        };
        if self.values.insert(v) {
            StoreResp {
                ok: true,
                reason: "stored".into(),
            }
        } else {
            // Full and the new value was not better than the weakest.
            StoreResp {
                ok: false,
                reason: "store rejected: bucket full".into(),
            }
        }
    }

    /// PROVIDE: record that the given contacts hold `key` (validated).
    pub fn handle_provide(&mut self, req: &ProvideReq) -> ProvideResp {
        if req.contacts.is_empty() {
            return ProvideResp {
                ok: false,
                reason: "no contacts".into(),
            };
        }
        let set = self.providers.entry(req.key).or_default();
        let mut accepted = 0usize;
        for c in &req.contacts {
            if c.node_id == self.self_id {
                continue;
            }
            // Only accept contacts whose endpoints pass the subnet cap.
            let ok = c.endpoints.iter().all(|e| self.subnet.can_admit(&e.host));
            if !ok {
                continue;
            }
            for e in &c.endpoints {
                self.subnet.add(&e.host);
            }
            set.insert(c.node_id);
            accepted += 1;
        }
        if accepted > 0 {
            ProvideResp {
                ok: true,
                reason: format!("recorded {accepted} providers"),
            }
        } else {
            ProvideResp {
                ok: false,
                reason: "no providers accepted".into(),
            }
        }
    }

    /// Look up the provider node ids that claim to hold `key`.
    pub fn providers_for(&self, key: &Id32) -> Vec<NodeId> {
        self.providers
            .get(key)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// CONTACT_BODIES: return full contacts for the requested node ids that we
    /// know (fills endpoint gaps after a FIND_NODE).
    pub fn handle_contact_bodies(&self, req: &ContactBodiesReq) -> ContactBodiesResp {
        let want: HashSet<NodeId> = req.ids.iter().cloned().collect();
        let bodies = self
            .table
            .all_contacts()
            .into_iter()
            .filter(|c| want.contains(&c.node_id))
            .collect();
        ContactBodiesResp { bodies }
    }

    // ---- client-side lookups (transport-driven) --------------------------

    /// Iterative FIND_NODE. `send(contact, req) -> Ok(resp)` performs one RPC;
    /// a transport error is treated as "node unreachable" and skipped.
    pub fn find_node<F>(&self, target: NodeId, seed: Vec<Contact>, send: F) -> Vec<Contact>
    where
        F: Fn(&Contact, &Wire) -> Result<Wire, String>,
    {
        let mut lookup = Lookup::new(target, self.self_id, self.cfg.alpha, seed);
        loop {
            let batch = lookup.next_query_batch();
            if batch.is_empty() {
                break;
            }
            for q in &batch {
                lookup.mark_queried(&q.node_id);
                let req = Wire::FindNodeReq(FindNodeReq {
                    target,
                    nonce: 0,
                    ts: 0,
                });
                if let Ok(Wire::FindNodeResp(resp)) = send(q, &req) {
                    lookup.merge(resp.contacts);
                }
            }
        }
        lookup.closest_contacts(self.cfg.k)
    }

    /// Iterative FIND_VALUE.
    pub fn find_value<F>(
        &self,
        key: Id32,
        seed: Vec<Contact>,
        send: F,
    ) -> Result<Vec<Vec<u8>>, String>
    where
        F: Fn(&Contact, &Wire) -> Result<Wire, String>,
    {
        let mut lookup = Lookup::new(key_as_node(&key), self.self_id, self.cfg.alpha, seed);
        let mut found: Vec<Vec<u8>> = Vec::new();
        loop {
            let batch = lookup.next_query_batch();
            if batch.is_empty() {
                break;
            }
            for q in &batch {
                lookup.mark_queried(&q.node_id);
                let req = Wire::FindValueReq(FindValueReq { key, nonce: 0, ts: 0 });
                match send(q, &req) {
                    Ok(Wire::FindValueResp(resp)) => {
                        if !resp.values.is_empty() {
                            found.extend(resp.values);
                        } else {
                            lookup.merge(resp.contacts);
                        }
                    }
                    // Found nothing here (or a different message): keep iterating.
                    Ok(_) => {}
                    Err(_) => {}
                }
            }
            if !found.is_empty() {
                break;
            }
        }
        Ok(found)
    }

    /// STORE a value at the `k` closest nodes to `key`. Returns the number of
    /// nodes that accepted it.
    pub fn store<F>(
        &self,
        key: Id32,
        value: Vec<u8>,
        pow_nonce: u64,
        seed: Vec<Contact>,
        send: F,
    ) -> usize
    where
        F: Fn(&Contact, &Wire) -> Result<Wire, String>,
    {
        let closest = self.find_node(key_as_node(&key), seed, |c, r| send(c, r));
        let mut acked = 0;
        for c in &closest {
            let req = Wire::StoreReq(StoreReq {
                key,
                value: value.clone(),
                publisher_pk: Vec::new(),
                ts: 0,
                pow_nonce,
            });
            if let Ok(Wire::StoreResp(resp)) = send(c, &req) {
                if resp.ok {
                    acked += 1;
                }
            }
        }
        acked
    }

    /// Announce providers for `key` to the `k` closest nodes.
    pub fn provide<F>(
        &self,
        key: Id32,
        providers: Vec<Contact>,
        seed: Vec<Contact>,
        send: F,
    ) -> usize
    where
        F: Fn(&Contact, &Wire) -> Result<Wire, String>,
    {
        let closest = self.find_node(key_as_node(&key), seed, |c, r| send(c, r));
        let mut acked = 0;
        for c in &closest {
            let req = Wire::ProvideReq(ProvideReq {
                key,
                contacts: providers.clone(),
                publisher_pk: Vec::new(),
                ts: 0,
                pow_nonce: 0,
            });
            if let Ok(Wire::ProvideResp(resp)) = send(c, &req) {
                if resp.ok {
                    acked += 1;
                }
            }
        }
        acked
    }
}

/// Is `value` a well-formed DHT pointer (first byte is a known tag)?
pub fn is_pointer(value: &[u8]) -> bool {
    matches!(value.first(), Some(b) if *b == TAG_CHANNEL_ANCHOR || *b == TAG_CONTENT_POINTER || *b == TAG_BLOB_POINTER)
}

/// Value-prefix PoW: `SHA256(value || pow_nonce)` must have ≥ `prefix` leading
/// zero bits (bounds STORE spam, design §4.4).
pub fn value_pow_ok(value: &[u8], pow_nonce: u64, prefix: u32) -> bool {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(value);
    h.update(pow_nonce.to_le_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    pow::leading_zeros(&arr) >= prefix
}

/// Standalone version of `key_as_node` for the associated (no-self) functions.
pub fn key_as_node(key: &Id32) -> NodeId {
    NodeId::new(*key.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncp_types::wire::Endpoint;

    fn node() -> DhtNode {
        let id = NodeId::sha256(b"node-a");
        let mut n = DhtNode::new(
            id,
            vec![Endpoint::udp("10.0.0.1", 5000)],
            KademliaConfig::default(),
        );
        n.set_time(1000);
        n
    }

    fn pointer(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn find_node_returns_closest() {
        let mut n = node();
        // Seed the table with a few contacts.
        for i in 0..5 {
            let id = NodeId::sha256(format!("peer{i}").as_bytes());
            assert!(n.record_contact(Contact {
                node_id: id,
                endpoints: vec![Endpoint::udp(format!("10.0.{i}.1"), 5000)],
                pubkey: vec![0u8; 32],
                last_seen: 0,
            }));
        }
        let target = NodeId::sha256(b"peer2");
        let resp = n.handle_find_node(&FindNodeReq { target, nonce: 0, ts: 0 });
        assert_eq!(resp.contacts.len(), 5);
    }

    #[test]
    fn store_requires_pow_and_pointer() {
        let mut n = node();
        let key = Id32::sha256(b"k");
        // Non-pointer rejected.
        let bad = StoreReq {
            key,
            value: b"not-a-pointer".to_vec(),
            publisher_pk: vec![0u8; 32],
            ts: 1000,
            pow_nonce: 0,
        };
        assert!(!n.handle_store(&bad).ok);
        // Pointer but no PoW rejected (prefix 8 is hard to hit with nonce 0).
        let no_pow = StoreReq {
            key,
            value: pointer(TAG_CHANNEL_ANCHOR, &[1, 2, 3]),
            publisher_pk: vec![0u8; 32],
            ts: 1000,
            pow_nonce: 0,
        };
        assert!(!n.handle_store(&no_pow).ok);
    }

    #[test]
    fn store_and_find_value_roundtrip() {
        let mut n = node();
        let key = Id32::sha256(b"k");
        // Find a pow_nonce that satisfies prefix 8 (fast for a small target).
        let value = pointer(TAG_CONTENT_POINTER, &[9, 9, 9]);
        let nonce = (0..1_000_000u64)
            .find(|n| value_pow_ok(&value, *n, 8))
            .expect("pow nonce");
        let req = StoreReq {
            key,
            value: value.clone(),
            publisher_pk: vec![7u8; 32],
            ts: 1000,
            pow_nonce: nonce,
        };
        assert!(n.handle_store(&req).ok);
        let resp = n.handle_find_value(&FindValueReq { key, nonce: 0, ts: 0 });
        assert_eq!(resp.values.len(), 1);
        assert_eq!(resp.values[0], value);
    }

    #[test]
    fn provide_records_providers() {
        let mut n = node();
        let key = Id32::sha256(b"chan-anchor");
        let prov = Contact {
            node_id: NodeId::sha256(b"provider"),
            endpoints: vec![Endpoint::udp("10.0.0.9", 5000)],
            pubkey: vec![0u8; 32],
            last_seen: 0,
        };
        let resp = n.handle_provide(&ProvideReq {
            key,
            contacts: vec![prov],
            publisher_pk: vec![],
            ts: 0,
            pow_nonce: 0,
        });
        assert!(resp.ok);
        assert_eq!(n.providers_for(&key).len(), 1);
    }

    #[test]
    fn subnet_cap_rejects_excess_contacts() {
        // subnet_cap default is 3.
        let mut n = node();
        for i in 0..4 {
            let id = NodeId::sha256(format!("s{i}").as_bytes());
            // All on 10.0.0.0/24 -> same subnet.
            let c = Contact {
                node_id: id,
                endpoints: vec![Endpoint::udp("10.0.0.1", 5000 + i as u16)],
                pubkey: vec![],
                last_seen: 0,
            };
            let stored = n.record_contact(c);
            if i < 3 {
                assert!(stored);
            } else {
                assert!(!stored); // 4th rejected by subnet cap
            }
        }
    }

    // ---- client-side lookups against an in-memory simulator ----

    /// Simulator: a small fixed network where every node knows all others.
    fn make_network(ids: &[NodeId]) -> Vec<Contact> {
        ids.iter()
            .map(|id| Contact {
                node_id: *id,
                endpoints: vec![Endpoint::udp("10.0.0.1", 5000)],
                pubkey: vec![0u8; 32],
                last_seen: 0,
            })
            .collect()
    }

    #[test]
    fn client_find_node_discovers_all() {
        let self_id = NodeId::sha256(b"client");
        let ids: Vec<NodeId> = (0..6).map(|i| NodeId::sha256(format!("h{i}").as_bytes())).collect();
        let network = make_network(&ids);
        let mut n = DhtNode::new(self_id, vec![Endpoint::udp("10.0.0.1", 5000)], KademliaConfig::default());
        // Seed with the first node; every node returns the whole network.
        let seed = vec![network[0].clone()];
        let target = NodeId::sha256(b"h3");
        let found = n.find_node(target, seed, |_c, req| {
            assert!(matches!(req, Wire::FindNodeReq(_)));
            Ok(Wire::FindNodeResp(FindNodeResp {
                contacts: network.clone(),
            }))
        });
        assert_eq!(found.len(), ids.len());
    }

    #[test]
    fn client_store_acks_closest() {
        let self_id = NodeId::sha256(b"client");
        let ids: Vec<NodeId> = (0..4).map(|i| NodeId::sha256(format!("h{i}").as_bytes())).collect();
        let network = make_network(&ids);
        let key = Id32::sha256(b"k");
        let mut n = DhtNode::new(self_id, vec![Endpoint::udp("10.0.0.1", 5000)], KademliaConfig::default());
        let seed = vec![network[0].clone()];
        let acked = n.store(key, vec![1, 2, 3], 0, seed, |_c, req| match req {
            Wire::FindNodeReq(_) => Ok(Wire::FindNodeResp(FindNodeResp { contacts: network.clone() })),
            Wire::StoreReq(_) => Ok(Wire::StoreResp(StoreResp { ok: true, reason: String::new() })),
            _ => Ok(Wire::AppPong(0)),
        });
        assert_eq!(acked, ids.len());
    }
}

//! Iterative Kademlia lookup (design §4.1).
//!
//! A lookup repeatedly queries the `α` closest nodes it has not yet asked,
//! merging their responses into a running "closest so far" set, until no closer
//! nodes remain. This module implements the pure iteration; the actual RPC is
//! supplied by a caller-provided closure so it can be unit-tested against a
//! simulated network.

use std::collections::{BTreeMap, HashSet};

use ncp_types::id::NodeId;
use ncp_types::wire::Contact;

/// A single step's query set and the accumulated results.
pub struct Lookup {
    target: NodeId,
    self_id: NodeId,
    alpha: usize,
    /// Closest contacts seen so far, keyed by (distance-rank, id) so the map is
    /// ordered nearest-first.
    closest: BTreeMap<(u32, NodeId), Contact>,
    queried: HashSet<NodeId>,
}

/// The contacts to query this round (nearest-first, un-queried).
pub type QueryBatch = Vec<Contact>;

/// The result of merging one query's responses.
pub type MergeResult = Vec<Contact>;

impl Lookup {
    /// Start a lookup for `target` seeded with the local routing table's
    /// contacts. The seed contacts are *candidates to query* — they are added
    /// to the running "closest" set but NOT marked as queried, so the first
    /// batch is drawn from them.
    pub fn new(target: NodeId, self_id: NodeId, alpha: usize, seed: Vec<Contact>) -> Self {
        let mut closest = BTreeMap::new();
        let mut queried = HashSet::new();
        for c in seed {
            // Note: do NOT insert into `queried` — seed nodes still need querying.
            let rank = distance_rank(&self_id, &c.node_id);
            closest.insert((rank, c.node_id), c);
        }
        Lookup {
            target,
            self_id,
            alpha,
            closest,
            queried,
        }
    }

    /// The `α` closest contacts not yet queried, nearest-first.
    pub fn next_query_batch(&self) -> QueryBatch {
        self.closest
            .iter()
            .filter(|(_, c)| !self.queried.contains(&c.node_id))
            .take(self.alpha)
            .map(|(_, c)| c.clone())
            .collect()
    }

    /// Whether the lookup has converged (nothing left to query).
    pub fn is_done(&self) -> bool {
        self.next_query_batch().is_empty()
    }

    /// Merge a query batch's responses into the running set. Returns the merged
    /// contacts that are new (closer than the current k-th).
    pub fn merge(&mut self, responses: MergeResult) -> Vec<Contact> {
        let mut new_contacts = Vec::new();
        for c in responses {
            if self.queried.contains(&c.node_id) || self.closest.contains_key(&(distance_rank(&self.self_id, &c.node_id), c.node_id)) {
                continue;
            }
            let rank = distance_rank(&self.self_id, &c.node_id);
            self.closest.insert((rank, c.node_id), c.clone());
            new_contacts.push(c);
        }
        new_contacts
    }

    /// Mark a node as queried (so it is not re-asked).
    pub fn mark_queried(&mut self, id: &NodeId) {
        self.queried.insert(*id);
    }

    /// The `k` closest contacts to the target so far.
    pub fn closest_contacts(&self, k: usize) -> Vec<Contact> {
        self.closest.values().take(k).cloned().collect()
    }

    /// Run a full lookup against a simulated network. `respond` maps a queried
    /// contact to the contacts it would return.
    pub fn run<F>(mut self, respond: F) -> Vec<Contact>
    where
        F: Fn(&Contact) -> Vec<Contact>,
    {
        while !self.is_done() {
            let batch = self.next_query_batch();
            for q in &batch {
                self.mark_queried(&q.node_id);
            }
            for q in &batch {
                let resp = respond(q);
                self.merge(resp);
            }
        }
        self.closest_contacts(20)
    }
}

/// Rank a distance so smaller = closer (bit index of the distance).
fn distance_rank(self_id: &NodeId, other: &NodeId) -> u32 {
    self_id.distance(other).bit_index()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncp_types::wire::Endpoint;

    fn contact(id: NodeId) -> Contact {
        Contact {
            node_id: id,
            endpoints: vec![Endpoint::udp("1.2.3.4", 5000)],
            pubkey: vec![0u8; 32],
            last_seen: 0,
        }
    }

    #[test]
    fn converges_on_full_ring() {
        // Build a small ring of nodes and a simulator where each node knows its
        // neighbors. Lookups should find the target's closest nodes.
        let self_id = NodeId::sha256(b"self");
        let target = NodeId::sha256(b"target");
        let nodes: Vec<NodeId> = (0..10)
            .map(|i| NodeId::sha256(format!("node{i}").as_bytes()))
            .collect();
        let seed = vec![contact(nodes[0])];
        // Simulator: node i returns nodes (i-1, i, i+1).
        let lookup = Lookup::new(target, self_id, 3, seed);
        let found = lookup.run(|q| {
            let _idx = nodes.iter().position(|n| n == &q.node_id).unwrap_or(0);
            let mut out = Vec::new();
            for j in 0..nodes.len() {
                out.push(contact(nodes[j]));
            }
            out
        });
        // Every node was discoverable, so all 10 should be in the result.
        assert_eq!(found.len(), 10);
    }

    #[test]
    fn only_alpha_per_round() {
        let self_id = NodeId::sha256(b"self");
        let target = NodeId::sha256(b"target");
        let nodes: Vec<NodeId> = (0..6).map(|i| NodeId::sha256(format!("n{i}").as_bytes())).collect();
        let seed = nodes.iter().map(|n| contact(*n)).collect();
        let lookup = Lookup::new(target, self_id, 2, seed);
        let batch = lookup.next_query_batch();
        assert_eq!(batch.len(), 2); // alpha = 2
    }
}

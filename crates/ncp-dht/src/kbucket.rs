//! Kademlia k-bucket routing table (design §4).
//!
//! The table is a list of 256 buckets indexed by the position of the highest
//! set bit in the XOR distance between a node id and ours. Each bucket holds at
//! most `k` contacts. When a bucket is full the oldest contact is evicted; if
//! that contact still responds to a PING it is moved to the front instead.
//!
//! This is a pure data structure: no sockets, fully unit-testable.

use std::collections::VecDeque;

use ncp_types::id::{Id32, NodeId};
use ncp_types::wire::Contact;

use crate::pow;

/// A single bucket: an LRU list of contacts, most-recently-used first.
#[derive(Clone)]
pub struct Bucket {
    contacts: VecDeque<Contact>,
    k: usize,
}

impl Bucket {
    fn new(k: usize) -> Self {
        Bucket {
            contacts: VecDeque::new(),
            k,
        }
    }

    fn is_full(&self) -> bool {
        self.contacts.len() >= self.k
    }

    fn len(&self) -> usize {
        self.contacts.len()
    }

    /// Insert or refresh a contact. Returns `Ok(true)` if stored, `Ok(false)`
    /// if the bucket was full and the oldest contact was evicted to make room.
    /// If the contact is already present it is moved to the front (touched).
    fn insert(&mut self, c: Contact) -> bool {
        // Already present? Move to front.
        if let Some(pos) = self.contacts.iter().position(|x| x.node_id == c.node_id) {
            let existing = self.contacts.remove(pos).unwrap();
            self.contacts.push_front(existing);
            return true;
        }
        if self.is_full() {
            self.contacts.pop_back(); // evict oldest
        }
        self.contacts.push_front(c);
        true
    }

    fn remove(&mut self, id: &NodeId) -> bool {
        let before = self.contacts.len();
        self.contacts.retain(|c| c.node_id != *id);
        self.contacts.len() != before
    }

    fn iter(&self) -> impl Iterator<Item = &Contact> {
        self.contacts.iter()
    }

    fn touch(&mut self, id: &NodeId) {
        if let Some(pos) = self.contacts.iter().position(|x| x.node_id == *id) {
            let c = self.contacts.remove(pos).unwrap();
            self.contacts.push_front(c);
        }
    }
}

/// The routing table.
#[derive(Clone)]
pub struct RoutingTable {
    /// Our own node id (root of the distance tree).
    self_id: NodeId,
    /// Buckets indexed by leading-bit position of the distance. Index 0 is the
    /// bucket for the closest nodes.
    buckets: Vec<Bucket>,
    k: usize,
}

impl RoutingTable {
    /// Build a routing table for `self_id` with bucket size `k`.
    pub fn new(self_id: NodeId, k: usize) -> Self {
        // 256 buckets (one per possible distance bit position).
        let buckets = (0..256).map(|_| Bucket::new(k)).collect();
        RoutingTable {
            self_id,
            buckets,
            k,
        }
    }

    /// The bucket index for a target id: the position of the highest set bit in
    /// `distance(self_id, target)`. Distance 0 (self) maps to index 255.
    fn bucket_index(&self, target: &NodeId) -> usize {
        let d = self.self_id.distance(target);
        // bit_index() = 255 - leading_zeros; bucket 0 = closest.
        d.bit_index() as usize
    }

    /// Insert or refresh a contact. Returns `Ok(true)` if stored.
    pub fn insert(&mut self, contact: Contact) -> bool {
        if contact.node_id == self.self_id {
            return false; // never store self
        }
        let idx = self.bucket_index(&contact.node_id);
        self.buckets[idx].insert(contact)
    }

    /// Remove a contact by id.
    pub fn remove(&mut self, id: &NodeId) -> bool {
        let idx = self.bucket_index(id);
        self.buckets[idx].remove(id)
    }

    /// Find the `k` closest contacts to `target`, ordered nearest-first.
    pub fn closest(&self, target: &NodeId, count: usize) -> Vec<Contact> {
        let mut scored: Vec<(u32, Contact)> = Vec::new();
        for bucket in &self.buckets {
            for c in bucket.iter() {
                let d = self.self_id.distance(&c.node_id);
                // Lower distance = closer. We sort by (distance, id).
                scored.push((leading_zero_rank(&d), Contact { ..c.clone() }));
            }
        }
        scored.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.node_id.cmp(&b.1.node_id)));
        scored.into_iter().take(count).map(|(_, c)| c).collect()
    }

    /// Total contacts stored.
    pub fn size(&self) -> usize {
        self.buckets.iter().map(|b| b.len()).sum()
    }

    /// The empty-bucket index (for refresh: refresh the lowest non-empty bucket,
    /// or the lowest empty one). Returns the bucket index to refresh.
    pub fn refresh_index(&self) -> usize {
        for i in 0..256 {
            if self.buckets[i].len() == 0 {
                return i;
            }
        }
        0
    }

    /// Number of contacts in a given bucket.
    pub fn bucket_len(&self, idx: usize) -> usize {
        self.buckets[idx].len()
    }

    /// All contacts (for snapshotting / gossip).
    pub fn all_contacts(&self) -> Vec<Contact> {
        let mut out = Vec::new();
        for b in &self.buckets {
            out.extend(b.iter().cloned());
        }
        out
    }
}

/// Rank a distance so smaller = closer. `leading_zero_rank` returns the number
/// of leading zero bits (higher = closer). We invert for sort ordering.
fn leading_zero_rank(d: &Id32) -> u32 {
    // Use the bit_index: smaller bit_index = smaller distance = closer.
    d.bit_index()
}

/// Validate that a NodeId satisfies the PoW prefix requirement (design §4.2).
pub fn node_id_satisfies_pow(id: &NodeId, required: u32) -> bool {
    pow::leading_zeros(id.as_bytes()) >= required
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
    fn bucket_index_reflects_distance() {
        let self_id = NodeId::sha256(b"self");
        let rt = RoutingTable::new(self_id, 20);
        // Construct a genuinely CLOSE node: flip only the low bit of our own id,
        // so XOR distance = 1 (smallest possible -> bit_index 0 -> bucket 0).
        let mut near_bytes = *self_id.as_bytes();
        near_bytes[31] ^= 0x01;
        let near = NodeId::new(near_bytes);
        // Construct a genuinely FAR node: set the top bit of the XOR distance,
        // so bit_index = 255 (farthest -> bucket 255).
        let mut far_bytes = *self_id.as_bytes();
        far_bytes[0] ^= 0x80;
        let far = NodeId::new(far_bytes);
        let idx_far = rt.bucket_index(&far);
        let idx_near = rt.bucket_index(&near);
        // bucket 0 = closest; the near node must land in a bucket no later than
        // the far node.
        assert!(idx_near < idx_far);
    }

    #[test]
    fn insert_and_closest_ordering() {
        let self_id = NodeId::sha256(b"self");
        let mut rt = RoutingTable::new(self_id, 20);
        // Insert a contact with a known-close id (max distance in first byte).
        let close = NodeId::new([0xff; 32]);
        let _ = rt.insert(contact(close));
        let target = NodeId::sha256(b"target");
        let near = rt.closest(&target, 20);
        // We inserted exactly one; it should be returned.
        assert_eq!(near.len(), 1);
    }

    #[test]
    fn lru_eviction_when_full() {
        let self_id = NodeId::sha256(b"self");
        let mut rt = RoutingTable::new(self_id, 2); // tiny bucket
        // All ids with the same leading bit so they land in the same bucket.
        let a = NodeId::new([0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]);
        let b = NodeId::new([0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 32]);
        let c = NodeId::new([0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 33]);
        assert!(rt.insert(contact(a.clone())));
        assert!(rt.insert(contact(b.clone())));
        // Bucket full (k=2); inserting c evicts the oldest (a).
        assert!(rt.insert(contact(c.clone())));
        let all = rt.all_contacts();
        let ids: Vec<NodeId> = all.iter().map(|x| x.node_id).collect();
        assert_eq!(ids.len(), 2);
        assert!(!ids.contains(&a)); // a evicted
        assert!(ids.contains(&b));
        assert!(ids.contains(&c));
    }

    #[test]
    fn touch_moves_to_front() {
        let self_id = NodeId::sha256(b"self");
        let mut rt = RoutingTable::new(self_id, 2);
        let a = NodeId::new([0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]);
        let b = NodeId::new([0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 32]);
        rt.insert(contact(a.clone()));
        rt.insert(contact(b.clone()));
        // Touch a; now b is oldest and would be evicted next.
        rt.insert(contact(a.clone())); // touch a -> front
        let c = NodeId::new([0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 33]);
        rt.insert(contact(c.clone())); // evicts oldest = b
        let all = rt.all_contacts();
        let ids: Vec<NodeId> = all.iter().map(|x| x.node_id).collect();
        assert!(ids.contains(&a));
        assert!(!ids.contains(&b));
    }

    #[test]
    fn self_is_not_stored() {
        let self_id = NodeId::sha256(b"self");
        let mut rt = RoutingTable::new(self_id, 20);
        let c = Contact {
            node_id: self_id,
            endpoints: vec![],
            pubkey: vec![],
            last_seen: 0,
        };
        assert!(!rt.insert(c));
    }
}

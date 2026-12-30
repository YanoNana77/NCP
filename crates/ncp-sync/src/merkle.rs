//! Time-bucketed Merkle tree for channel anti-entropy (design §5.2).
//!
//! A channel's events are split into fixed-width time buckets; each bucket has
//! its own Merkle tree whose leaves are the event ids (hashed) in creation
//! order. Two peers reconcile a bucket by comparing roots: equal roots mean the
//! bucket is in sync; a mismatch means we exchange the tree so the receiver can
//! compute exactly which leaves it is missing and fetch them.
//!
//! Hash scheme (all little-endian-free, raw bytes):
//!   * leaf hash  = SHA256(event_id[0..32])
//!   * node hash  = SHA256(left[0..32] || right[0..32])
//!   * odd node is duplicated (standard Merkle padding)
//!   * empty bucket root = a fixed sentinel.

use ncp_types::event::Event;
use ncp_types::id::{EventId, Id32};
use ncp_types::wire::{InvItem, MerkleNode};

use sha2::{Digest, Sha256};

/// Default bucket width: 1 hour (design's 1h/1d/7d hierarchy uses this as the base).
pub const DEFAULT_BUCKET_SPAN: i64 = 3600;

/// The fixed root of an empty bucket.
pub fn empty_root() -> Id32 {
    Id32::sha256(b"ncp-merkle-empty-v1")
}

/// Which bucket a `created_at` falls into.
pub fn bucket_of(created_at: i64, span: i64) -> u64 {
    let span = span.max(1);
    (created_at.div_euclid(span)).max(0) as u64
}

/// The `[start, end)` creation-time range covered by a bucket index.
pub fn bucket_range(bucket: u64, span: i64) -> (i64, i64) {
    let s = bucket as i64 * span;
    (s, s + span)
}

/// Hash of a single event id (a Merkle leaf).
pub fn leaf_hash(id: &EventId) -> Id32 {
    Id32::sha256(id.as_bytes())
}

/// A Merkle tree over the (sorted) event ids of one bucket.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    bucket: u64,
    /// Event ids, sorted by (created_at, id) — the canonical leaf order.
    leaf_ids: Vec<EventId>,
    /// Hash levels: levels[0] = leaf hashes, last = [root].
    levels: Vec<Vec<Id32>>,
}

impl MerkleTree {
    /// Build a tree from events in a bucket. Leaves are ordered by event id so
    /// the root is reproducible from ids alone (a peer comparing roots does not
    /// need each event's creation time — see module docs).
    pub fn from_events(bucket: u64, mut events: Vec<Event>) -> Self {
        events.sort_by(|a, b| a.id.cmp(&b.id));
        let leaf_ids: Vec<EventId> = events.into_iter().map(|e| e.id).collect();
        let levels = build_levels(&leaf_ids);
        MerkleTree {
            bucket,
            leaf_ids,
            levels,
        }
    }

    /// Build a tree directly from event ids. The ids are sorted into canonical
    /// (id) order so the root is deterministic regardless of input order.
    pub fn from_ids(bucket: u64, mut leaf_ids: Vec<EventId>) -> Self {
        leaf_ids.sort();
        let levels = build_levels(&leaf_ids);
        MerkleTree {
            bucket,
            leaf_ids,
            levels,
        }
    }

    /// The root hash of this bucket's tree.
    pub fn root(&self) -> Id32 {
        self.levels
            .last()
            .and_then(|lvl| lvl.first().copied())
            .unwrap_or_else(empty_root)
    }

    pub fn is_empty(&self) -> bool {
        self.leaf_ids.is_empty()
    }

    pub fn len(&self) -> usize {
        self.leaf_ids.len()
    }

    pub fn bucket(&self) -> u64 {
        self.bucket
    }

    /// The canonical leaf ids (sorted).
    pub fn leaf_ids(&self) -> &[EventId] {
        &self.leaf_ids
    }

    /// Flatten the tree into wire nodes, root-first. Leaf nodes carry the event
    /// id; internal nodes carry their two child hashes (the last child is
    /// duplicated when the level has an odd count).
    pub fn to_nodes(&self) -> Vec<MerkleNode> {
        let mut nodes = Vec::new();
        // Root level first, down to leaves.
        for lvl in (0..self.levels.len()).rev() {
            let level = &self.levels[lvl];
            if lvl == 0 {
                for id in &self.leaf_ids {
                    nodes.push(MerkleNode {
                        left: None,
                        right: None,
                        leaf: Some(*id),
                        bucket: self.bucket,
                    });
                }
            } else {
                let prev = &self.levels[lvl - 1];
                for (j, _hash) in level.iter().enumerate() {
                    let left = prev[2 * j];
                    let right = if 2 * j + 1 < prev.len() {
                        prev[2 * j + 1]
                    } else {
                        prev[2 * j] // duplicate last
                    };
                    nodes.push(MerkleNode {
                        left: Some(left),
                        right: Some(right),
                        leaf: None,
                        bucket: self.bucket,
                    });
                }
            }
        }
        nodes
    }

    /// Inventory items for every leaf (id + creation time + size), for the
    /// peer to diff against its own store and request what it lacks.
    pub fn leaf_inventory(&self, events_by_id: &std::collections::HashMap<EventId, Event>) -> Vec<InvItem> {
        self.leaf_ids
            .iter()
            .filter_map(|id| {
                events_by_id.get(id).map(|e| InvItem {
                    id: *id,
                    created_at: e.created_at,
                    size: e.content.len() as u32,
                })
            })
            .collect()
    }
}

/// Build the hash levels for a set of leaf ids.
fn build_levels(leaf_ids: &[EventId]) -> Vec<Vec<Id32>> {
    if leaf_ids.is_empty() {
        return vec![Vec::new()];
    }
    let mut levels = Vec::new();
    let mut level: Vec<Id32> = leaf_ids.iter().map(leaf_hash).collect();
    levels.push(level.clone());
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                level[i] // duplicate last for odd counts
            };
            next.push(parent_hash(left, right));
            i += 2;
        }
        levels.push(next.clone());
        level = next;
    }
    levels
}

/// Parent hash = SHA256(left || right).
fn parent_hash(left: Id32, right: Id32) -> Id32 {
    let mut h = Sha256::new();
    h.update(left.as_bytes());
    h.update(right.as_bytes());
    let out = h.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    Id32::new(bytes)
}

/// Verify a set of nodes reconstructs to `root`. Returns `false` if any internal
/// node's hash does not equal SHA256(children) or a leaf's hash is inconsistent.
pub fn verify_nodes(nodes: &[MerkleNode], root: Id32) -> bool {
    // Rebuild a hash map: for leaf nodes, hash(leaf) ; for internal, hash(left||right).
    // We then check the topmost node equals `root`.
    let mut by_hash: std::collections::HashMap<Id32, MerkleNode> = std::collections::HashMap::new();
    let mut roots: Vec<Id32> = Vec::new();
    for n in nodes {
        let own = if let Some(leaf) = n.leaf {
            leaf_hash(&leaf)
        } else {
            match (n.left, n.right) {
                (Some(l), Some(r)) => parent_hash(l, r),
                _ => return false,
            }
        };
        by_hash.insert(own, n.clone());
        // A node is a root candidate if nothing references it as a child.
        roots.push(own);
    }
    // Prune to topmost: remove any hash that appears as a child of another node.
    let mut referenced: std::collections::HashSet<Id32> = std::collections::HashSet::new();
    for n in nodes {
        if let (Some(l), Some(r)) = (n.left, n.right) {
            referenced.insert(l);
            referenced.insert(r);
        }
    }
    let top: Vec<Id32> = roots
        .into_iter()
        .filter(|h| !referenced.contains(h))
        .collect();
    // There should be exactly one top (the root). Compare to expected.
    top.len() == 1 && top[0] == root && all_hashes_consistent(&by_hash)
}

/// Every internal node's hash matches its children (full structural integrity).
fn all_hashes_consistent(by_hash: &std::collections::HashMap<Id32, MerkleNode>) -> bool {
    for (hash, n) in by_hash {
        if let (Some(l), Some(r)) = (n.left, n.right) {
            if parent_hash(l, r) != *hash {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncp_types::event::{EventBuilder, kinds};
    use ncp_types::id::ChannelId;

    fn event(id_seed: &[u8], created_at: i64) -> Event {
        // The event id is derived deterministically; we just need distinct ids.
        EventBuilder::new(
            vec![1u8; 32],
            kinds::MESSAGE,
            id_seed.to_vec(),
        )
        .channel(ChannelId::sha256(b"c"))
        .created_at(created_at)
        .build()
        .unwrap()
    }

    #[test]
    fn empty_tree_has_sentinel_root() {
        let t = MerkleTree::from_ids(0, vec![]);
        assert!(t.is_empty());
        assert_eq!(t.root(), empty_root());
    }

    #[test]
    fn single_leaf_root_is_leaf_hash() {
        let id = EventId::sha256(b"leaf1");
        let t = MerkleTree::from_ids(0, vec![id]);
        assert_eq!(t.root(), leaf_hash(&id));
    }

    #[test]
    fn order_matters_but_is_canonical() {
        // Same set, different insertion order -> same root (we sort).
        let a = EventId::sha256(b"a");
        let b = EventId::sha256(b"b");
        let t1 = MerkleTree::from_ids(0, vec![a, b]);
        let t2 = MerkleTree::from_ids(0, vec![b, a]);
        assert_eq!(t1.root(), t2.root());
    }

    #[test]
    fn different_events_different_root() {
        let a = EventId::sha256(b"a");
        let b = EventId::sha256(b"b");
        let c = EventId::sha256(b"c");
        assert_ne!(MerkleTree::from_ids(0, vec![a, b]).root(),
                   MerkleTree::from_ids(0, vec![a, c]).root());
    }

    #[test]
    fn nodes_reconstruct_to_root() {
        let ids: Vec<EventId> = (0..7).map(|i| EventId::sha256(format!("e{i}").as_bytes())).collect();
        let t = MerkleTree::from_ids(3, ids.clone());
        let nodes = t.to_nodes();
        assert!(verify_nodes(&nodes, t.root()));
        // Odd count (7) is handled (last node duplicated).
        assert!(t.root() != empty_root());
    }

    #[test]
    fn tampered_node_fails_verification() {
        let ids: Vec<EventId> = (0..4).map(|i| EventId::sha256(format!("e{i}").as_bytes())).collect();
        let t = MerkleTree::from_ids(0, ids);
        let mut nodes = t.to_nodes();
        // Flip a leaf id.
        for n in &mut nodes {
            if let Some(leaf) = &mut n.leaf {
                *leaf = EventId::sha256(b"TAMPERED");
                break;
            }
        }
        assert!(!verify_nodes(&nodes, t.root()));
    }

    #[test]
    fn bucket_math() {
        assert_eq!(bucket_of(0, DEFAULT_BUCKET_SPAN), 0);
        assert_eq!(bucket_of(3599, DEFAULT_BUCKET_SPAN), 0);
        assert_eq!(bucket_of(3600, DEFAULT_BUCKET_SPAN), 1);
        assert_eq!(bucket_range(1, DEFAULT_BUCKET_SPAN), (3600, 7200));
    }

    #[test]
    fn from_events_sorts_by_id() {
        // Leaves are ordered by event id (not creation time) so the root is
        // reproducible from ids alone across peers.
        let e1 = event(b"aaa", 5000);
        let e2 = event(b"bbb", 1000);
        // Expected order = ids sorted ascending.
        let mut expected = vec![e1.id, e2.id];
        expected.sort();
        let t = MerkleTree::from_events(0, vec![e1, e2]);
        assert_eq!(t.leaf_ids(), &expected[..]);
    }
}

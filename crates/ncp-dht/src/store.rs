//! DHT value store (design §4.4).
//!
//! Each key keeps at most `M` (default 8) short values (≤ 1 KiB, pointers only).
//! When full, eviction prefers keeping values that are signed-valid, newer, and
//! higher PoW. This is a pure in-memory structure used during lookups and as a
//! cache; durable persistence lives in `ncp-store`'s `dht_store` table.

use std::collections::HashMap;

use ncp_types::id::Id32;

/// A stored DHT value with its metadata for eviction decisions.
#[derive(Clone, Debug)]
pub struct StoredValue {
    pub key: Id32,
    pub value: Vec<u8>,
    pub publisher_pk: Vec<u8>,
    pub ts: i64,
    pub pow: u32,
    pub signed_valid: bool,
}

/// Per-key value set with capacity-bounded eviction.
#[derive(Clone, Debug, Default)]
pub struct DhtStore {
    values: HashMap<Id32, Vec<StoredValue>>,
    max_per_key: usize,
}

impl DhtStore {
    pub fn new(max_per_key: usize) -> Self {
        DhtStore {
            values: HashMap::new(),
            max_per_key,
        }
    }

    /// Insert or update a value for `key`. Returns `Ok(true)` if stored.
    /// Rejected if the value is oversized or the key is full with a "better"
    /// existing value.
    pub fn insert(&mut self, v: StoredValue) -> bool {
        if v.value.len() > 1024 {
            return false;
        }
        let entry = self.values.entry(v.key).or_default();
        // Already present (same value)? Update metadata in place.
        if let Some(existing) = entry.iter_mut().find(|x| x.value == v.value) {
            existing.ts = v.ts;
            existing.pow = v.pow;
            existing.signed_valid = v.signed_valid;
            existing.publisher_pk = v.publisher_pk;
            return true;
        }
        if entry.len() < self.max_per_key {
            entry.push(v);
            return true;
        }
        // Full: evict the weakest (invalid-signed, oldest, lowest pow).
        let weakest = entry
            .iter()
            .enumerate()
            .min_by(|(_, a), (_, b)| Self::rank(a).cmp(&Self::rank(b)))
            .map(|(i, _)| i);
        if let Some(idx) = weakest {
            // Only replace if the new value is strictly better than the weakest.
            if Self::rank(&v) > Self::rank(&entry[idx]) {
                entry.remove(idx);
                entry.push(v);
                return true;
            }
        }
        false
    }

    /// Rank for eviction ordering: signed-valid and newer and higher-pow wins.
    fn rank(v: &StoredValue) -> (bool, i64, u32) {
        (v.signed_valid, v.ts, v.pow)
    }

    /// Fetch all values for a key.
    pub fn get(&self, key: &Id32) -> Vec<StoredValue> {
        self.values.get(key).cloned().unwrap_or_default()
    }

    /// Fetch the single best value for a key (or None).
    pub fn get_one(&self, key: &Id32) -> Option<StoredValue> {
        self.values.get(key).and_then(|v| v.iter().max_by(|a, b| Self::rank(a).cmp(&Self::rank(b)).then(a.key.cmp(&b.key)))).cloned()
    }

    /// Remove all values for a key.
    pub fn remove(&mut self, key: &Id32) {
        self.values.remove(key);
    }

    /// Total number of stored values across all keys.
    pub fn len(&self) -> usize {
        self.values.values().map(|v| v.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of distinct keys.
    pub fn key_count(&self) -> usize {
        self.values.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val(key: Id32, v: &[u8], ts: i64, pow: u32, signed: bool) -> StoredValue {
        StoredValue {
            key,
            value: v.to_vec(),
            publisher_pk: vec![1u8; 32],
            ts,
            pow,
            signed_valid: signed,
        }
    }

    #[test]
    fn insert_and_get() {
        let mut s = DhtStore::new(8);
        let k = Id32::sha256(b"k");
        assert!(s.insert(val(k, b"a", 100, 0, true)));
        assert_eq!(s.get(&k).len(), 1);
        assert_eq!(s.get_one(&k).unwrap().value, b"a");
    }

    #[test]
    fn rejects_oversized() {
        let mut s = DhtStore::new(8);
        let k = Id32::sha256(b"k");
        let big = vec![0u8; 1025];
        assert!(!s.insert(val(k, &big, 100, 0, true)));
    }

    #[test]
    fn capacity_evicts_weakest() {
        let mut s = DhtStore::new(2);
        let k = Id32::sha256(b"k");
        // Two valid, recent values.
        assert!(s.insert(val(k, b"v1", 1000, 0, true)));
        assert!(s.insert(val(k, b"v2", 1001, 0, true)));
        // A weaker (older) third value should NOT evict the strong ones.
        assert!(!s.insert(val(k, b"v3", 10, 0, true)));
        let got: Vec<Vec<u8>> = s.get(&k).iter().map(|x| x.value.clone()).collect();
        assert!(got.contains(&b"v1".to_vec()));
        assert!(got.contains(&b"v2".to_vec()));
        // A stronger (newer) value evicts the oldest weak one.
        assert!(s.insert(val(k, b"v3b", 2000, 0, true)));
        let got: Vec<Vec<u8>> = s.get(&k).iter().map(|x| x.value.clone()).collect();
        assert!(got.contains(&b"v3b".to_vec()));
        assert!(!got.contains(&b"v1".to_vec())); // v1 (oldest) evicted
    }

    #[test]
    fn invalid_signed_evicted_first() {
        let mut s = DhtStore::new(2);
        let k = Id32::sha256(b"k");
        assert!(s.insert(val(k, b"good", 1000, 0, true)));
        assert!(s.insert(val(k, b"bad", 1000, 0, false)));
        // A new valid value evicts the invalid-signed one.
        assert!(s.insert(val(k, b"good2", 1000, 0, true)));
        let got: Vec<Vec<u8>> = s.get(&k).iter().map(|x| x.value.clone()).collect();
        assert!(!got.contains(&b"bad".to_vec()));
    }
}

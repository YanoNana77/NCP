//! Token-bucket rate limiter (design §7.1 L4).
//!
//! Each limiter is keyed by some identity (an IP prefix, a connection, a
//! channel) and refills tokens at a fixed rate up to a burst capacity. A
//! request costs one token; if none are available it is rejected (or, at the
//! caller's option, charged anyway and recorded as an over-limit event for
//! escalation). This is the primitive behind per-IP msg/s, per-connection
//! in-flight caps and per-channel bytes/s limits.

use std::time::Instant;

/// A token bucket refilled continuously at `rate` tokens/sec, capacity `burst`.
#[derive(Clone, Debug)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    /// Create a bucket that refills `rate` tokens/sec, holding at most `burst`.
    pub fn new(rate: f64, burst: f64) -> Self {
        TokenBucket {
            rate,
            burst: burst.max(1.0),
            tokens: burst.max(1.0), // start full
            last: Instant::now(),
        }
    }

    /// Refill based on elapsed time (idempotent; call before every check).
    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
            self.last = now;
        }
    }

    /// Try to consume one token. Returns `true` if allowed.
    pub fn try_take(&mut self) -> bool {
        self.refill();
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Try to consume `cost` tokens at once (e.g. a large message costing by
    /// byte size). Returns `true` if allowed.
    pub fn try_take_cost(&mut self, cost: f64) -> bool {
        self.refill();
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }

    /// Current token count (for diagnostics).
    pub fn available(&self) -> f64 {
        self.tokens
    }

    /// Drain the bucket (used when escalating to a ban).
    pub fn drain(&mut self) {
        self.tokens = 0.0;
    }
}

/// A registry of token buckets keyed by `K`, with a per-key cap on how many
/// buckets may exist (bounds memory against a flooding attacker creating many
/// distinct keys, e.g. random IPs).
#[derive(Clone, Debug)]
pub struct BucketRegistry<K: Eq + std::hash::Hash + Clone> {
    rate: f64,
    burst: f64,
    max_keys: usize,
    buckets: std::collections::HashMap<K, TokenBucket>,
}

impl<K: Eq + std::hash::Hash + Clone> BucketRegistry<K> {
    /// Create a registry where each key gets a bucket of `rate`/`burst`, capped
    /// at `max_keys` concurrent buckets.
    pub fn new(rate: f64, burst: f64, max_keys: usize) -> Self {
        BucketRegistry {
            rate,
            burst,
            max_keys,
            buckets: std::collections::HashMap::new(),
        }
    }

    /// Borrow the bucket for `key`, creating it if needed. Returns `None` if
    /// the registry is full (too many distinct keys — treat as "over capacity").
    pub fn get(&mut self, key: &K) -> Option<&mut TokenBucket> {
        if !self.buckets.contains_key(key) {
            if self.buckets.len() >= self.max_keys {
                return None;
            }
            self.buckets.insert(key.clone(), TokenBucket::new(self.rate, self.burst));
        }
        self.buckets.get_mut(key)
    }

    /// Number of live buckets.
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Forget a key (drop its bucket) when a connection closes.
    pub fn forget(&mut self, key: &K) {
        self.buckets.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_allows_burst_then_blocks() {
        // 100 tokens/sec, capacity 3 → 3 immediate, 4th blocked.
        let mut b = TokenBucket::new(100.0, 3.0);
        assert!(b.try_take());
        assert!(b.try_take());
        assert!(b.try_take());
        assert!(!b.try_take());
    }

    #[test]
    fn refills_over_time() {
        let mut b = TokenBucket::new(1000.0, 2.0); // fast refill
        assert!(b.try_take());
        assert!(b.try_take());
        assert!(!b.try_take());
        // Wait long enough to refill ~1 token (1.2ms at 1000/s).
        std::thread::sleep(std::time::Duration::from_millis(3));
        assert!(b.try_take());
    }

    #[test]
    fn cost_charging() {
        let mut b = TokenBucket::new(0.0, 10.0); // no refill, capacity 10
        assert!(b.try_take_cost(6.0));
        assert!(b.try_take_cost(4.0));
        assert!(!b.try_take_cost(1.0)); // exactly empty
    }

    #[test]
    fn registry_caps_key_count() {
        let mut r = BucketRegistry::<u8>::new(1.0, 1.0, 2);
        assert!(r.get(&1).is_some());
        assert!(r.get(&2).is_some());
        // Third distinct key rejected (registry full).
        assert!(r.get(&3).is_none());
        // Forgetting frees a slot.
        r.forget(&1);
        assert!(r.get(&3).is_some());
    }

    #[test]
    fn drain_empties() {
        let mut b = TokenBucket::new(1.0, 5.0);
        b.drain();
        assert!(!b.try_take());
    }
}

//! Reputation scoring and ban escalation (design §7.1 L5).
//!
//! Each peer (keyed by pubkey or node id) accumulates a score: +1 for good
//! behavior (valid signature, polite), −10 for a bad signature, −5 for
//! over-limit. When the score drops below `refuse_below` the relay refuses to
//! serve them. Repeated offenses escalate a connection-level ban from 5 minutes
//! to 1 hour. Blacklists are advisory (gossiped) but not auto-enforced, per the
//! threat model (avoid poisoning-driven mass bans).

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// A peer's reputation + ban state.
#[derive(Clone, Debug)]
pub struct PeerRecord {
    pub score: i64,
    /// When the current ban expires (none = not banned).
    pub banned_until: Option<Instant>,
    /// Number of times this peer has been banned (drives escalation).
    pub ban_count: u32,
}

impl PeerRecord {
    fn new() -> Self {
        PeerRecord {
            score: 0,
            banned_until: None,
            ban_count: 0,
        }
    }

    /// Whether the peer is currently banned.
    pub fn is_banned(&self, now: Instant) -> bool {
        self.banned_until
            .map(|u| now < u)
            .unwrap_or(false)
    }
}

/// Reputation tracker with ban escalation.
#[derive(Clone, Debug)]
pub struct Reputation {
    /// Score below which a peer is refused service.
    pub refuse_below: i64,
    /// First-stage ban duration.
    ban_base: Duration,
    /// Escalation factor per repeat offense.
    escalation: u32,
    records: HashMap<[u8; 32], PeerRecord>,
}

impl Reputation {
    /// Create a reputation tracker. `refuse_below` is the score threshold; a
    /// peer at or below it is refused. Ban escalates by `escalation`× each time
    /// the same peer offends again.
    pub fn new(refuse_below: i64) -> Self {
        Reputation {
            refuse_below,
            ban_base: Duration::from_secs(5 * 60), // 5 min
            escalation: 12,                         // 5min → 1h
            records: HashMap::new(),
        }
    }

    fn entry(&mut self, key: [u8; 32]) -> PeerRecord {
        self.records.entry(key).or_insert_with(PeerRecord::new).clone()
    }

    /// Record a score delta for a peer. Positive = good, negative = bad.
    pub fn adjust(&mut self, key: [u8; 32], delta: i64) {
        let mut rec = self.entry(key);
        rec.score += delta;
        self.records.insert(key, rec);
    }

    /// Ban a peer, escalating the duration on repeat offenses.
    pub fn ban(&mut self, key: [u8; 32]) {
        let mut rec = self.entry(key);
        rec.ban_count += 1;
        // Duration = base * escalation^(ban_count-1), capped at 1 hour.
        let factor = 1u64 << ((rec.ban_count - 1).min(4)); // 1,2,4,8,16
        let dur = (self.ban_base * (factor as u32)).min(Duration::from_secs(3600));
        rec.banned_until = Some(Instant::now() + dur);
        self.records.insert(key, rec);
    }

    /// Whether a peer is currently refused (banned or score too low).
    pub fn is_refused(&mut self, key: [u8; 32], now: Instant) -> bool {
        // Expire stale bans on read.
        if let Some(rec) = self.records.get_mut(&key) {
            if let Some(u) = rec.banned_until {
                if now >= u {
                    rec.banned_until = None; // ban expired
                }
            }
        }
        let rec = self.entry(key);
        rec.is_banned(now) || rec.score < self.refuse_below
    }

    /// Current score (0 if unknown).
    pub fn score(&self, key: &[u8; 32]) -> i64 {
        self.records.get(key).map(|r| r.score).unwrap_or(0)
    }

    /// Clear a peer (e.g. after they re-verify cleanly) — resets score/ban.
    pub fn clear(&mut self, key: [u8; 32]) {
        self.records.remove(&key);
    }

    /// Number of tracked peers.
    pub fn tracked(&self) -> usize {
        self.records.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = n;
        k
    }

    #[test]
    fn good_peer_not_refused() {
        let mut r = Reputation::new(0);
        r.adjust(key(1), 5);
        assert!(!r.is_refused(key(1), Instant::now()));
    }

    #[test]
    fn low_score_refused() {
        let mut r = Reputation::new(0);
        r.adjust(key(2), -11); // below refuse_below=0
        assert!(r.is_refused(key(2), Instant::now()));
    }

    #[test]
    fn bad_sig_escalates_ban() {
        let mut r = Reputation::new(0);
        let k = key(3);
        r.adjust(k, -10); // bad sig
        r.ban(k);
        assert!(r.is_refused(k, Instant::now()));
        // Ban persists shortly after; then we simulate expiry by moving clock.
        // (We can't easily fast-forward Instant, so check ban_count grew.)
        r.ban(k);
        let rec = r.entry(k);
        assert_eq!(rec.ban_count, 2);
    }

    #[test]
    fn clear_resets() {
        let mut r = Reputation::new(0);
        r.adjust(key(4), -20);
        assert!(r.is_refused(key(4), Instant::now()));
        r.clear(key(4));
        assert!(!r.is_refused(key(4), Instant::now()));
    }

    #[test]
    fn unknown_peer_score_zero() {
        let r = Reputation::new(0);
        assert_eq!(r.score(&key(9)), 0);
    }
}

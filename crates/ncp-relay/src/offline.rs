//! Offline staging + delivery status (design §5.4, §7.1).
//!
//! "离线不假装": we do not promise delivery. When a target is offline, a peer
//! that is online (and has a good reputation) may *stage* the message for them:
//! hold it for at most `hold_secs` (default 24h), at most `per_recipient_cap`
//! bytes, and bounded by an overall `total_quota`. When the target comes online
//! it pulls what was staged (via sync), and the staging is cleared.
//!
//! Delivery status is the three-state UI indicator from the design:
//!   * **Sent**   — we produced and handed the message to our transport.
//!   * **Relayed** — at least one relay/peer acknowledged receipt.
//!   * **Read**    — the recipient's read receipt.
//!
//! This module is the pure/testable core; the transport wiring lives in
//! `ncp-node`. Staging is kept in-memory here (a real deployment would back it
//! with the SQLite store + content-addressed blobs, reusing the same caps).

use std::collections::HashMap;

use ncp_types::id::{ChannelId, EventId};

/// Default offline hold: 24 hours (design §5.4).
pub const DEFAULT_HOLD_SECS: i64 = 24 * 3600;
/// Default per-recipient staging cap: 1 MiB (design §5.4).
pub const DEFAULT_PER_RECIPIENT_CAP: u64 = 1024 * 1024;
/// Default overall staging quota: 64 MiB.
pub const DEFAULT_TOTAL_QUOTA: u64 = 64 * 1024 * 1024;

/// A message staged for an offline recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedMessage {
    pub channel: ChannelId,
    pub event_id: EventId,
    /// The (encrypted) payload bytes to be delivered.
    pub payload: Vec<u8>,
    /// When it was staged (unix seconds).
    pub staged_at: i64,
    /// When it expires (unix seconds); `staged_at + hold`.
    pub expires_at: i64,
}

/// The staging state for a single recipient.
#[derive(Clone, Debug, Default)]
pub struct RecipientStaging {
    pub messages: Vec<StagedMessage>,
    /// Total bytes currently held for this recipient.
    pub bytes: u64,
}

/// Offline staging manager: bounds per-recipient size, total quota, and TTL.
///
/// Not `Clone`/`Debug` because it holds a boxed clock closure.
pub struct OfflineStaging {
    hold_secs: i64,
    per_recipient_cap: u64,
    total_quota: u64,
    /// recipient (32B) → staging.
    by_recipient: HashMap<[u8; 32], RecipientStaging>,
    /// Total bytes staged across all recipients.
    total_bytes: u64,
    now: Box<dyn Fn() -> i64 + Send + Sync>,
}

impl OfflineStaging {
    /// Create a staging manager with the default caps.
    pub fn new() -> Self {
        OfflineStaging {
            hold_secs: DEFAULT_HOLD_SECS,
            per_recipient_cap: DEFAULT_PER_RECIPIENT_CAP,
            total_quota: DEFAULT_TOTAL_QUOTA,
            by_recipient: HashMap::new(),
            total_bytes: 0,
            now: Box::new(StoreClock::now),
        }
    }

    /// Override the clock source (for testing time-dependent behavior).
    pub fn with_clock<F>(mut self, now: F) -> Self
    where
        F: Fn() -> i64 + Send + Sync + 'static,
    {
        self.now = Box::new(now);
        self
    }

    fn now_secs(&self) -> i64 {
        (self.now)()
    }

    /// Try to stage `payload` for `recipient` in `channel`. Returns `Ok(true)`
    /// if stored, `Ok(false)` if it was rejected for capacity reasons.
    ///
    /// Rejected when: the recipient is at their per-recipient cap, or the total
    /// quota would be exceeded. Expired entries are evicted opportunistically
    /// before deciding.
    pub fn stage(
        &mut self,
        recipient: [u8; 32],
        channel: ChannelId,
        event_id: EventId,
        payload: Vec<u8>,
    ) -> Result<bool, ncp_types::error::NcpError> {
        let now = self.now_secs();
        self.evict_expired(now);
        let size = payload.len() as u64;
        let st = self.by_recipient.entry(recipient).or_default();
        // Per-recipient cap.
        if st.bytes + size > self.per_recipient_cap {
            return Ok(false);
        }
        // Overall quota.
        if self.total_bytes + size > self.total_quota {
            return Ok(false);
        }
        let msg = StagedMessage {
            channel,
            event_id,
            payload,
            staged_at: now,
            expires_at: now + self.hold_secs,
        };
        st.messages.push(msg);
        st.bytes += size;
        self.total_bytes += size;
        Ok(true)
    }

    /// Pull all messages currently staged for `recipient` (and clear them).
    /// Expired entries are dropped, not returned.
    pub fn pull(&mut self, recipient: [u8; 32]) -> Vec<StagedMessage> {
        let now = self.now_secs();
        let st = match self.by_recipient.get_mut(&recipient) {
            Some(s) => s,
            None => return Vec::new(),
        };
        let kept: Vec<StagedMessage> = st
            .messages
            .iter()
            .filter(|m| m.expires_at > now)
            .cloned()
            .collect();
        // Clear everything (pulled + expired) — the recipient now has them.
        self.total_bytes = self.total_bytes.saturating_sub(st.bytes);
        st.messages.clear();
        st.bytes = 0;
        kept
    }

    /// Current bytes staged for a recipient.
    pub fn staged_bytes(&self, recipient: &[u8; 32]) -> u64 {
        self.by_recipient
            .get(recipient)
            .map(|s| s.bytes)
            .unwrap_or(0)
    }

    /// Total bytes staged across all recipients.
    pub fn total_staged(&self) -> u64 {
        self.total_bytes
    }

    /// Drop a recipient's staging entirely (e.g. they came online and pulled
    /// via a different path, or we want to free space).
    pub fn forget(&mut self, recipient: &[u8; 32]) {
        if let Some(st) = self.by_recipient.remove(recipient) {
            self.total_bytes = self.total_bytes.saturating_sub(st.bytes);
        }
    }

    /// Opportunistically drop expired entries for all recipients.
    fn evict_expired(&mut self, now: i64) {
        let mut emptied = Vec::new();
        for (rec, st) in self.by_recipient.iter_mut() {
            let before = st.bytes;
            st.messages.retain(|m| m.expires_at > now);
            st.bytes = st.messages.iter().map(|m| m.payload.len() as u64).sum();
            // `before - st.bytes` is the bytes dropped for this recipient.
            self.total_bytes = self.total_bytes.saturating_sub(before - st.bytes);
            if st.messages.is_empty() {
                emptied.push(*rec);
            }
        }
        for rec in emptied {
            self.by_recipient.remove(&rec);
        }
    }

    /// Number of recipients currently staged for.
    pub fn recipients(&self) -> usize {
        self.by_recipient
            .iter()
            .filter(|(_, st)| !st.messages.is_empty())
            .count()
    }

    /// Configuration snapshot: (hold_secs, per_recipient_cap, total_quota).
    pub fn caps(&self) -> (i64, u64, u64) {
        (self.hold_secs, self.per_recipient_cap, self.total_quota)
    }
}

/// A tiny clock abstraction so tests can pin the time.
struct StoreClock;
impl StoreClock {
    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

// ---- Delivery status -------------------------------------------------------

/// The three-state delivery indicator (design §5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryStatus {
    /// We produced the message and handed it to the transport.
    Sent,
    /// At least one relay/peer acknowledged receipt.
    Relayed,
    /// The recipient's read receipt arrived.
    Read,
}

impl DeliveryStatus {
    /// The next status in the progression, if any.
    pub fn next(self) -> Option<DeliveryStatus> {
        match self {
            DeliveryStatus::Sent => Some(DeliveryStatus::Relayed),
            DeliveryStatus::Relayed => Some(DeliveryStatus::Read),
            DeliveryStatus::Read => None,
        }
    }

    /// Whether `other` is a strict advance over `self`.
    pub fn is_more_advanced(self, other: DeliveryStatus) -> bool {
        self.ordinal() > other.ordinal()
    }

    fn ordinal(self) -> u8 {
        match self {
            DeliveryStatus::Sent => 0,
            DeliveryStatus::Relayed => 1,
            DeliveryStatus::Read => 2,
        }
    }
}

/// Track delivery status for a set of messages keyed by event id.
#[derive(Clone, Debug, Default)]
pub struct DeliveryTracker {
    statuses: HashMap<EventId, DeliveryStatus>,
}

impl DeliveryTracker {
    pub fn new() -> Self {
        DeliveryTracker::default()
    }

    /// Record a status advance for an event. Only advances (never regressions)
    /// are applied.
    pub fn update(&mut self, event_id: EventId, status: DeliveryStatus) {
        let cur = self
            .statuses
            .entry(event_id)
            .or_insert(DeliveryStatus::Sent);
        if status.is_more_advanced(*cur) {
            *cur = status;
        }
    }

    /// Current status for an event (defaults to `Sent` if unknown).
    pub fn status(&self, event_id: &EventId) -> DeliveryStatus {
        self.statuses
            .get(event_id)
            .copied()
            .unwrap_or(DeliveryStatus::Sent)
    }

    /// Whether an event has reached at least `status`.
    pub fn at_least(&self, event_id: &EventId, status: DeliveryStatus) -> bool {
        let s = self.status(event_id);
        s == status || s.is_more_advanced(status)
    }

    /// Number of tracked events.
    pub fn len(&self) -> usize {
        self.statuses.len()
    }

    pub fn is_empty(&self) -> bool {
        self.statuses.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recip(n: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = n;
        k
    }

    fn ch() -> ChannelId {
        ChannelId::sha256(b"chan")
    }

    fn ev(n: u8) -> EventId {
        EventId::sha256(&[n])
    }

    #[test]
    fn stage_and_pull() {
        let mut s = OfflineStaging::new();
        let r = recip(1);
        assert!(s.stage(r, ch(), ev(1), b"hello".to_vec()).unwrap());
        let got = s.pull(r);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].payload, b"hello");
        assert_eq!(s.total_staged(), 0);
    }

    #[test]
    fn per_recipient_cap_enforced() {
        let mut s = OfflineStaging::new();
        let r = recip(1);
        // Cap is 1 MiB; stage just under, then a payload that pushes over.
        let big = vec![0u8; (DEFAULT_PER_RECIPIENT_CAP as usize) - 10];
        assert!(s.stage(r, ch(), ev(1), big).unwrap());
        // 11 more bytes exceed the cap (cap-10 + 11 > cap).
        assert!(!s.stage(r, ch(), ev(2), vec![0u8; 11]).unwrap());
    }

    #[test]
    fn total_quota_enforced() {
        let mut s = OfflineStaging {
            hold_secs: DEFAULT_HOLD_SECS,
            per_recipient_cap: u64::MAX,
            total_quota: 10,
            by_recipient: HashMap::new(),
            total_bytes: 0,
            now: Box::new(StoreClock::now),
        };
        assert!(s.stage(recip(1), ch(), ev(1), vec![0u8; 8]).unwrap());
        // 8 + 5 > 10 → rejected.
        assert!(!s.stage(recip(2), ch(), ev(2), vec![0u8; 5]).unwrap());
        // 8 + 2 = 10 → ok.
        assert!(s.stage(recip(2), ch(), ev(3), vec![0u8; 2]).unwrap());
    }

    #[test]
    fn expired_entries_evicted_and_not_pulled() {
        use std::sync::atomic::{AtomicI64, Ordering};
        use std::sync::Arc;
        let clock = Arc::new(AtomicI64::new(1_000_000));
        let read = Arc::clone(&clock);
        let mut s = OfflineStaging::new().with_clock(move || read.load(Ordering::SeqCst));
        let r = recip(1);
        assert!(s.stage(r, ch(), ev(1), b"stale".to_vec()).unwrap());
        // Advance past the 24h hold (shared cell, so the closure sees it).
        clock.store(1_000_000 + DEFAULT_HOLD_SECS + 1, Ordering::SeqCst);
        let got = s.pull(r);
        assert!(got.is_empty());
        assert_eq!(s.total_staged(), 0);
    }

    #[test]
    fn pull_only_returns_fresh() {
        let mut clock = 5_000_000i64;
        let mut s = OfflineStaging::new().with_clock(move || clock);
        let r = recip(1);
        assert!(s.stage(r, ch(), ev(1), b"fresh".to_vec()).unwrap());
        clock += 100; // still well within hold
        let got = s.pull(r);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].payload, b"fresh");
    }

    #[test]
    fn delivery_status_progresses() {
        let mut t = DeliveryTracker::new();
        let id = ev(7);
        t.update(id, DeliveryStatus::Sent);
        assert_eq!(t.status(&id), DeliveryStatus::Sent);
        t.update(id, DeliveryStatus::Relayed);
        assert_eq!(t.status(&id), DeliveryStatus::Relayed);
        // Regression is ignored.
        t.update(id, DeliveryStatus::Sent);
        assert_eq!(t.status(&id), DeliveryStatus::Relayed);
        t.update(id, DeliveryStatus::Read);
        assert!(t.at_least(&id, DeliveryStatus::Read));
    }

    #[test]
    fn status_next_is_linear() {
        assert_eq!(DeliveryStatus::Sent.next(), Some(DeliveryStatus::Relayed));
        assert_eq!(DeliveryStatus::Relayed.next(), Some(DeliveryStatus::Read));
        assert_eq!(DeliveryStatus::Read.next(), None);
    }

    #[test]
    fn forget_frees_space() {
        let mut s = OfflineStaging::new();
        let r = recip(1);
        s.stage(r, ch(), ev(1), b"x".to_vec()).unwrap();
        assert_eq!(s.total_staged(), 1);
        s.forget(&r);
        assert_eq!(s.total_staged(), 0);
        assert_eq!(s.recipients(), 0);
    }
}

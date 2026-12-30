//! The composite anti-abuse guard (design §7.1): the single decision point a
//! relay/forward node runs before accepting or forwarding an event.
//!
//! It composes the five layers in order, short-circuiting at the first that
//! rejects:
//!   L1 subscription → L3 PoW → L4 token bucket → L5 reputation.
//! (L2 "inv/getdata" is a protocol-shape constraint, enforced elsewhere.)
//!
//! Each check is independent and testable; the guard just sequences them and
//! reports *which* layer decided, so operators can tune/observe. A message that
//! passes all layers is accepted; the guard also records the good behavior (+1)
//! so reputation trends upward for well-behaved senders.

use ncp_types::id::ChannelId;

use crate::pow;
use crate::reputation::Reputation;
use crate::subscription::Subscriptions;
use crate::tokenbucket::BucketRegistry;

/// The outcome of a guard check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardDecision {
    /// Accepted: all layers passed.
    Accept,
    /// Rejected by a specific layer, with a human-readable reason.
    Reject(GuardRejection),
}

/// Why a message was rejected and at which layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardRejection {
    /// L1: recipient is not subscribed to this channel (or relay doesn't host
    /// a subscription relationship for it).
    NotSubscribed { recipient: [u8; 32], channel: ChannelId },
    /// L3: proof-of-work does not meet the required difficulty.
    PowUnsatisfied { required: u32, got: u32 },
    /// L4: rate limit (which bucket kind) was exceeded.
    RateLimited { kind: RateKind },
    /// L5: sender reputation is too low or they are banned.
    RefusedByReputation { score: i64, banned: bool },
    /// L4: the relay's inbound capacity is globally full.
    CapacityFull,
}

/// Which L4 limiter tripped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateKind {
    /// Per-sender messages/sec.
    SenderMsgRate,
    /// Per-channel bytes/sec.
    ChannelBytesRate,
    /// Per-connection in-flight cap.
    ConnInFlight,
}

/// A single attempt to deliver an event through the relay.
#[derive(Clone, Debug)]
pub struct Attempt {
    /// Sender's identity pubkey (32 bytes) — used for reputation + rate keys.
    pub sender_pk: [u8; 32],
    /// The channel the event belongs to.
    pub channel: ChannelId,
    /// The recipient(s) the relay would forward to (each 32B).
    pub recipients: Vec<[u8; 32]>,
    /// The event bytes to check PoW over (typically the canonical encoding).
    pub event_bytes: Vec<u8>,
    /// The sender-supplied PoW nonce.
    pub pow_nonce: u64,
    /// Size of the payload in bytes (for byte-rate limiting).
    pub size: u32,
}

/// The composite guard. Constructed once per relay (or per inbound connection).
pub struct Guard {
    subs: Subscriptions,
    reputation: Reputation,
    /// Per-sender message-rate bucket: `rate` msg/s, burst `burst`, one bucket
    /// per sender, capped at `max_senders` distinct senders.
    sender_rate: BucketRegistry<[u8; 32]>,
    /// Per-channel byte-rate bucket.
    channel_rate: BucketRegistry<ChannelId>,
    /// Required PoW difficulty for incoming events (0 = off).
    pow_difficulty: u32,
    /// Per-connection in-flight cap.
    in_flight_max: usize,
    in_flight: usize,
}

impl Guard {
    /// Create a guard with the given PoW difficulty and rate parameters.
    pub fn new(
        pow_difficulty: u32,
        msg_rate: f64,
        msg_burst: f64,
        max_senders: usize,
        channel_bytes_rate: f64,
        channel_bytes_burst: f64,
        in_flight_max: usize,
        refuse_below: i64,
    ) -> Self {
        Guard {
            subs: Subscriptions::new(),
            reputation: Reputation::new(refuse_below),
            sender_rate: BucketRegistry::new(msg_rate, msg_burst, max_senders),
            channel_rate: BucketRegistry::new(
                channel_bytes_rate,
                channel_bytes_burst,
                4096,
            ),
            pow_difficulty,
            in_flight_max,
            in_flight: 0,
        }
    }

    /// Register a subscription so L1 will forward to `recipient` on `channel`.
    pub fn subscribe(&mut self, recipient: [u8; 32], channel: ChannelId) {
        self.subs.subscribe(recipient, channel);
    }

    /// Adjust the required PoW difficulty (a relay raises this when overloaded).
    pub fn set_pow_difficulty(&mut self, d: u32) {
        self.pow_difficulty = d;
    }

    /// Run the full layered check for `a`. On accept, reputation is nudged +1.
    /// On reject, the offending layer's behavior is left as-is (the operator
    /// may separately call `reputation_penalty` — see `on_reject`).
    pub fn check(&mut self, a: &Attempt) -> GuardDecision {
        // L1: subscription.
        let subscribed = a
            .recipients
            .iter()
            .any(|r| self.subs.is_subscribed(*r, a.channel));
        if !subscribed {
            // Pick the first recipient for the diagnostic.
            let recipient = a.recipients.first().copied().unwrap_or([0u8; 32]);
            return GuardDecision::Reject(GuardRejection::NotSubscribed {
                recipient,
                channel: a.channel,
            });
        }
        // L3: PoW.
        if self.pow_difficulty > 0 {
            let got = pow::difficulty_of(&a.event_bytes, a.pow_nonce);
            if got < self.pow_difficulty {
                return GuardDecision::Reject(GuardRejection::PowUnsatisfied {
                    required: self.pow_difficulty,
                    got,
                });
            }
        }
        // L4: per-sender message rate.
        if self.sender_rate.get(&a.sender_pk).map(|b| !b.try_take()).unwrap_or(true) {
            return GuardDecision::Reject(GuardRejection::RateLimited {
                kind: RateKind::SenderMsgRate,
            });
        }
        // L4: per-channel byte rate.
        let cost = a.size as f64;
        if self
            .channel_rate
            .get(&a.channel)
            .map(|b| !b.try_take_cost(cost))
            .unwrap_or(true)
        {
            return GuardDecision::Reject(GuardRejection::RateLimited {
                kind: RateKind::ChannelBytesRate,
            });
        }
        // L4: per-connection in-flight cap.
        if self.in_flight >= self.in_flight_max {
            return GuardDecision::Reject(GuardRejection::CapacityFull);
        }
        // L5: reputation.
        let now = std::time::Instant::now();
        if self.reputation.is_refused(a.sender_pk, now) {
            let score = self.reputation.score(&a.sender_pk);
            // If refused despite an acceptable score, the ban is the cause.
            let banned = score > self.reputation.refuse_below;
            return GuardDecision::Reject(GuardRejection::RefusedByReputation {
                score,
                banned,
            });
        }
        // Accepted — reward good behavior.
        self.reputation.adjust(a.sender_pk, 1);
        self.in_flight += 1;
        GuardDecision::Accept
    }

    /// Call after a rejection to penalize the sender (bad sig / abuse), which
    /// drives reputation down and, on repeat, an escalating ban.
    pub fn on_reject(&mut self, sender_pk: [u8; 32], severity: RejectSeverity) {
        match severity {
            RejectSeverity::Rate => self.reputation.adjust(sender_pk, -5),
            RejectSeverity::Malicious => {
                self.reputation.adjust(sender_pk, -10);
                self.reputation.ban(sender_pk);
            }
        }
    }

    /// Release an in-flight slot when a forwarded message completes (or on
    /// disconnect). Idempotent against over-release.
    pub fn release_in_flight(&mut self) {
        if self.in_flight > 0 {
            self.in_flight -= 1;
        }
    }

    /// Current in-flight count (for diagnostics).
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Access the reputation tracker (for tuning/observation).
    pub fn reputation(&self) -> &Reputation {
        &self.reputation
    }

    /// Access the subscription table (for observation).
    pub fn subscriptions(&self) -> &Subscriptions {
        &self.subs
    }
}

/// How badly a rejection should be penalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectSeverity {
    /// Merely over rate limit — small penalty.
    Rate,
    /// Bad signature / malformed — large penalty + ban.
    Malicious,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(seed: &[u8]) -> ChannelId {
        ChannelId::sha256(seed)
    }

    fn pk(n: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = n;
        k
    }

    fn recip(n: u8) -> [u8; 32] {
        pk(100 + n)
    }

    /// A guard with PoW off, generous rates, no reputation threshold issues.
    fn easy_guard() -> Guard {
        Guard::new(0, 1000.0, 100.0, 10_000, 1_000_000.0, 100_000.0, 8, 0)
    }

    fn attempt(sender: [u8; 32], ch: ChannelId, recipient: [u8; 32]) -> Attempt {
        Attempt {
            sender_pk: sender,
            channel: ch,
            recipients: vec![recipient],
            event_bytes: b"some-event-bytes".to_vec(),
            pow_nonce: 0,
            size: 100,
        }
    }

    #[test]
    fn accepted_when_subscribed_and_no_abuse() {
        let mut g = easy_guard();
        let ch = channel(b"c");
        g.subscribe(recip(1), ch);
        let a = attempt(pk(1), ch, recip(1));
        assert_eq!(g.check(&a), GuardDecision::Accept);
        assert_eq!(g.in_flight(), 1);
    }

    #[test]
    fn rejected_when_not_subscribed() {
        let mut g = easy_guard();
        let ch = channel(b"c");
        // No subscription established.
        let a = attempt(pk(1), ch, recip(1));
        assert!(matches!(
            g.check(&a),
            GuardDecision::Reject(GuardRejection::NotSubscribed { .. })
        ));
    }

    #[test]
    fn pow_rejected_when_difficulty_unmet() {
        let mut g = Guard::new(16, 1000.0, 100.0, 10_000, 1_000_000.0, 100_000.0, 8, 0);
        let ch = channel(b"c");
        g.subscribe(recip(1), ch);
        let mut a = attempt(pk(1), ch, recip(1));
        a.pow_nonce = 0; // almost surely < 16 leading zeros
        match g.check(&a) {
            GuardDecision::Reject(GuardRejection::PowUnsatisfied { required, got }) => {
                assert_eq!(required, 16);
                assert!(got < required);
            }
            other => panic!("expected pow rejection, got {other:?}"),
        }
    }

    #[test]
    fn pow_accepted_when_mined() {
        let mut g = Guard::new(12, 1000.0, 100.0, 10_000, 1_000_000.0, 100_000.0, 8, 0);
        let ch = channel(b"c");
        g.subscribe(recip(1), ch);
        let event = b"spam-heavy-payload-to-mine".to_vec();
        let nonce = pow::mine_pow(&event, 12, 1_000_000).unwrap();
        let a = Attempt {
            sender_pk: pk(1),
            channel: ch,
            recipients: vec![recip(1)],
            event_bytes: event,
            pow_nonce: nonce,
            size: 100,
        };
        assert_eq!(g.check(&a), GuardDecision::Accept);
    }

    #[test]
    fn sender_rate_blocks_burst_over_capacity() {
        // 1 msg/s, burst 3.
        let mut g = Guard::new(0, 1.0, 3.0, 10_000, 1_000_000.0, 100_000.0, 8, 0);
        let ch = channel(b"c");
        g.subscribe(recip(1), ch);
        // 3 immediate succeed (burst).
        for _ in 0..3 {
            assert_eq!(g.check(&attempt(pk(1), ch, recip(1))), GuardDecision::Accept);
        }
        // 4th from same sender blocked by rate.
        assert!(matches!(
            g.check(&attempt(pk(1), ch, recip(1))),
            GuardDecision::Reject(GuardRejection::RateLimited { kind: RateKind::SenderMsgRate })
        ));
    }

    #[test]
    fn in_flight_cap_enforced_and_released() {
        // in_flight_max = 2.
        let mut g = Guard::new(0, 1000.0, 100.0, 10_000, 1_000_000.0, 100_000.0, 2, 0);
        let ch = channel(b"c");
        g.subscribe(recip(1), ch);
        assert_eq!(g.check(&attempt(pk(1), ch, recip(1))), GuardDecision::Accept);
        assert_eq!(g.check(&attempt(pk(2), ch, recip(1))), GuardDecision::Accept);
        // Third exceeds in-flight cap.
        assert!(matches!(
            g.check(&attempt(pk(3), ch, recip(1))),
            GuardDecision::Reject(GuardRejection::CapacityFull)
        ));
        g.release_in_flight();
        g.release_in_flight();
        assert_eq!(g.in_flight(), 0);
        // Now accepted again.
        assert_eq!(g.check(&attempt(pk(3), ch, recip(1))), GuardDecision::Accept);
    }

    #[test]
    fn reputation_refuses_after_enough_bad_hits() {
        let mut g = Guard::new(0, 1000.0, 100.0, 10_000, 1_000_000.0, 100_000.0, 8, 0);
        let ch = channel(b"c");
        g.subscribe(recip(1), ch);
        let sender = pk(1);
        // Drive score down via malicious rejections.
        for _ in 0..3 {
            g.on_reject(sender, RejectSeverity::Malicious); // -10 each + ban
        }
        // Now even a valid attempt is refused by reputation.
        assert!(matches!(
            g.check(&attempt(sender, ch, recip(1))),
            GuardDecision::Reject(GuardRejection::RefusedByReputation { .. })
        ));
    }

    #[test]
    fn good_sender_accumulates_positive_score() {
        let mut g = easy_guard();
        let ch = channel(b"c");
        g.subscribe(recip(1), ch);
        g.check(&attempt(pk(1), ch, recip(1)));
        g.check(&attempt(pk(1), ch, recip(1)));
        assert_eq!(g.reputation().score(&pk(1)), 2);
    }

    #[test]
    fn channel_byte_rate_blocks_oversize() {
        // channel byte rate tiny: capacity 150 bytes.
        let mut g = Guard::new(0, 1000.0, 100.0, 10_000, 1.0, 150.0, 8, 0);
        let ch = channel(b"c");
        g.subscribe(recip(1), ch);
        let mut a = attempt(pk(1), ch, recip(1));
        a.size = 100;
        assert_eq!(g.check(&a), GuardDecision::Accept);
        let mut a2 = attempt(pk(2), ch, recip(1));
        a2.size = 100; // 100 + 100 > 150 capacity
        assert!(matches!(
            g.check(&a2),
            GuardDecision::Reject(GuardRejection::RateLimited { kind: RateKind::ChannelBytesRate })
        ));
    }
}

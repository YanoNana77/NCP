//! NekoChannelProject — relay anti-abuse (design §7).
//!
//! A relay that forwards channel messages must not be a free-for-all amplifier.
//! This crate implements the layered defenses from the design:
//!   * [`subscription`] — L1: only forward to explicit subscribers.
//!   * [`pow`]          — L3: dynamic proof-of-work to make spam cost compute.
//!   * [`tokenbucket`]   — L4: per-key rate limits (msg/s, bytes/s, in-flight).
//!   * [`reputation`]    — L5: score-based refusal + escalating connection bans.
//!   * [`guard`]         — the composite decision that sequences L1–L5.
//!   * [`offline`]       — M7: offline staging + delivery-status staging.

pub mod guard;
pub mod offline;
pub mod pow;
pub mod reputation;
pub mod subscription;
pub mod tokenbucket;

pub use guard::{Attempt, Guard, GuardDecision, GuardRejection, RateKind, RejectSeverity};
pub use offline::{DeliveryStatus, DeliveryTracker, OfflineStaging, StagedMessage};
pub use pow::{difficulty_of, mine_pow, verify_pow};
pub use reputation::Reputation;
pub use subscription::Subscriptions;
pub use tokenbucket::{BucketRegistry, TokenBucket};

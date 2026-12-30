//! Storage layer: SQLite (WAL) + content-addressed blobs (design §5.3, §9).
//!
//! Tables:
//!   events        — signed events, indexed by (channel, created_at, id)
//!   channels      — channel metadata, policy, quota bookkeeping
//!   dht_store     — short-lived DHT pointers with TTL
//!   peers         — known contacts + liveness + score
//!   watermarks    — per-peer sync watermarks per channel
//!   blobs         — content-addressed large objects (sha256 path)
//!
//! Design goals: write-ahead log + atomic commits so `kill -9` never corrupts
//! the DB; quota + TTL + LRU pruning so a node never grows unbounded.

pub mod blobs;
pub mod channels;
pub mod db;
pub mod dht_store;
pub mod events;
pub mod peers;
pub mod prune;
pub mod watermarks;

pub use db::Store;

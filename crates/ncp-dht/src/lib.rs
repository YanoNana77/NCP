//! Kademlia DHT layer (design §4).
//!
//! This crate provides the pure routing-table machinery ([`kbucket`]) plus the
//! NodeId proof-of-work scheme ([`pow`]) that make lookups robust and Sybil-
//! resistant. The network glue (sending PING/FIND_NODE over the transport) is
//! wired up in [`ncp-node`]; here we keep everything unit-testable without a
//! socket.

pub mod kbucket;
pub mod lookup;
pub mod node;
pub mod pow;
pub mod store;
pub mod subnet;

/// Default Kademlia parameters (design §4.1 / §11).
#[derive(Clone, Debug)]
pub struct KademliaConfig {
    /// Bucket size `k`.
    pub k: usize,
    /// Lookup parallelism `α`.
    pub alpha: usize,
    /// Required leading zero bits for a NodeId (Sybil cost).
    pub node_pow: u32,
    /// Max nodes per /64 (IPv6) or /24 (IPv4).
    pub subnet_cap: usize,
    /// Bucket refresh interval (seconds).
    pub refresh_secs: u64,
    /// Node-advertisement TTL (seconds).
    pub node_ttl_secs: u64,
    /// Content-provider TTL (seconds).
    pub content_ttl_secs: u64,
    /// Channel-anchor TTL (seconds).
    pub channel_ttl_secs: u64,
    /// Max DHT values per key.
    pub max_values_per_key: usize,
    /// RPC timeout (seconds).
    pub rpc_timeout_secs: u64,
}

impl Default for KademliaConfig {
    fn default() -> Self {
        KademliaConfig {
            k: 20,
            alpha: 3,
            node_pow: 16,
            subnet_cap: 3,
            refresh_secs: 600, // 10 min
            node_ttl_secs: 1800, // 30 min
            content_ttl_secs: 3600, // 1 h
            channel_ttl_secs: 86400, // 24 h
            max_values_per_key: 8,
            rpc_timeout_secs: 2,
        }
    }
}

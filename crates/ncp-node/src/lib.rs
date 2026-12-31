//! NekoChannelProject — node orchestration (the integration layer).
//!
//! This crate wires together every lower layer into a runnable node:
//!   * [`identity`] (ncp-crypto)  — keyless Ed25519 identity + key derivation
//!   * [`store`]    (ncp-store)   — SQLite persistence + content-addressed blobs
//!   * [`dht`]      (ncp-dht)     — Kademlia routing table + RPC handlers
//!   * [`transport`](ncp-transport)— frame codec, HELLO handshake, STUN
//!   * [`sync`]     (ncp-sync)    — channel anti-entropy + inventory sync
//!   * [`relay`]    (ncp-relay)   — the 5-layer anti-abuse guard
//!
//! [`NodeCore`] is the socket-free protocol state machine; [`transport`] is the
//! one real-socket runner that feeds it frames and flushes its replies. Higher
//! layers ([`sync`], [`relay`]) attach as tasks that reuse the core's sessions
//! and store.

pub mod chat;
pub mod config;
pub mod node;
pub mod transport;

pub use chat::{ChatReceipt, ChannelKeyState, SendResult};
pub use config::NodeConfig;
pub use node::{NodeCore, Outgoing, PeerSession};
pub use transport::{run_node, UdpTransport};

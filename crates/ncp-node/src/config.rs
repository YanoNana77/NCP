//! Node configuration (design §11 params, with sane defaults).

use std::net::SocketAddr;

/// Runtime configuration for a node.
#[derive(Clone, Debug)]
pub struct NodeConfig {
    /// The local address we bind our UDP socket to (and advertise to peers).
    pub listen_addr: SocketAddr,
    /// Bootstrap endpoints to contact on startup (UDP by default).
    pub bootstrap: Vec<SocketAddr>,
    /// Keepalive ping interval (seconds).
    pub keepalive_secs: u64,
    /// Drop a peer session after this much silence (seconds).
    pub session_timeout_secs: u64,
    /// Max concurrent peer sessions (bounds memory against a Sybil peer).
    pub max_peers: usize,
    /// Application-level ping timeout before considering a reliable msg lost.
    pub ping_timeout_secs: u64,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            listen_addr: "0.0.0.0:0".parse().unwrap(),
            bootstrap: Vec::new(),
            keepalive_secs: 15,
            session_timeout_secs: 300,
            max_peers: 1024,
            ping_timeout_secs: 5,
        }
    }
}

impl NodeConfig {
    /// Convenience constructor binding to an ephemeral UDP port on localhost
    /// (used by tests and `--loopback` dev mode).
    pub fn loopback(port: u16) -> Self {
        NodeConfig {
            listen_addr: format!("127.0.0.1:{port}").parse().unwrap(),
            ..Default::default()
        }
    }
}

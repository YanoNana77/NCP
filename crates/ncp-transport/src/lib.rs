//! NekoChannelProject — transport layer (design §6).
//!
//! The wire framing, endpoint handling, authenticated HELLO handshake and STUN
//! NAT-detection logic. The design forbids depending on `quinn`, so the real
//! UDP/TCP socket I/O is a thin, custom reliability layer built on top of these
//! pure building blocks (wired in `ncp-node`); this crate focuses on the parts
//! that are deterministic and fully unit-testable without a socket.

pub mod endpoint;
pub mod framing;
pub mod hello;
pub mod stun;

pub use endpoint::{format_endpoint, parse_endpoint, to_socket_addr, udp_v6_endpoint, validate_host};
pub use framing::Frame;
pub use hello::{build_hello, verify_hello};
pub use stun::{
    build_binding_request, build_binding_response, cookie_ok, new_cookie, new_transaction_id,
    parse_binding_response, TransactionId,
};

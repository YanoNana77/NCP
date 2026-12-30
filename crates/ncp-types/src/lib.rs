//! NekoChannelProject — core types.
//!
//! This crate defines the protocol-neutral vocabulary shared by every layer:
//! identifiers, canonical encoding, the event model, and the wire protocol.
//! It has no async or networking dependencies so it can be reused by tools,
//! tests and cross-language verifiers.

pub mod canonical;
pub mod error;
pub mod event;
pub mod id;
pub mod time;
pub mod wire;

pub use error::{NcpError, NcpResult};
pub use event::{Event, EventBuilder, Tag, kinds};
pub use id::{ChannelId, DeviceId, EventId, Id32, NodeId, PubKey};
pub use wire::{Contact, Endpoint, Wire};

//! NekoChannelProject — cryptography layer.
//!
//! Provides identity/key derivation, event signing, HPKE-style sealing,
//! symmetric channel encryption, the Double Ratchet (private 1:1 PFS) and
//! human-facing address encoding.

pub mod addr;
pub mod error;
pub mod group;
pub mod identity;
pub mod mls;
pub mod ratchet;
pub mod sealed;
pub mod sign;

pub use identity::{
    build_identity_from_entropy, ed25519_to_x25519, ephemeral_seal_public, ephemeral_seal_secret,
    generate_identity, identity_from_mnemonic, shared_secret, Identity,
};
pub use mls::{EpochUpdate, GroupCiphertext, MemberKey, MlsGroup};
pub use sign::{sign_event, verify_event, verify_event_with_identity, verify_raw};

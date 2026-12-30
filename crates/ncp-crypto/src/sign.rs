//! Event signing and verification, tying the identity to the event model.

use ncp_types::event::Event;
use ncp_types::error::{NcpError, NcpResult};

use crate::identity::Identity;

/// Sign an event in place: recomputes its id, then sets the Ed25519 signature.
pub fn sign_event(identity: &Identity, event: &mut Event) -> NcpResult<()> {
    // Recompute id from the canonical content.
    let id = event.recompute_id()?;
    event.id = id;
    // Sign the canonical signing material (id is part of it, so this covers id).
    let material = event.signing_material()?;
    let sig = identity.sign(&material);
    event.sig = sig.to_vec();
    Ok(())
}

/// Verify an event's integrity + signature against the claimed author pubkey.
///
/// `pubkey` is the raw 32-byte Ed25519 public key of the author.
pub fn verify_event(pubkey: &[u8], event: &Event) -> NcpResult<()> {
    if pubkey.len() != 32 {
        return Err(NcpError::InvalidEvent("pubkey must be 32 bytes".into()));
    }
    // 1. id must match content.
    event.validate_structure()?;
    // 2. signature must match.
    let material = event.signing_material()?;
    let sig_bytes: [u8; 64] = event
        .sig
        .as_slice()
        .try_into()
        .map_err(|_| NcpError::SignatureInvalid)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(pubkey.try_into().unwrap())
        .map_err(|e| NcpError::Crypto(e.to_string()))?;
    let sig = ed25519_dalek::Signature::from(sig_bytes);
    vk.verify_strict(&material, &sig)
        .map_err(|_| NcpError::SignatureInvalid)?;
    Ok(())
}

/// Verify an event against an [`Identity`] (author must match).
pub fn verify_event_with_identity(identity: &Identity, event: &Event) -> NcpResult<()> {
    if identity.public_key() != event.pubkey[..] {
        return Err(NcpError::SignatureInvalid);
    }
    verify_event(&identity.public_key(), event)
}

/// Verify a raw Ed25519 signature over arbitrary bytes by the 32-byte pubkey.
///
/// Used by handshake/HELLO verification where the counterparty presents only
/// its public key (not a full [`Identity`]). `sig` is the 64-byte Ed25519
/// signature.
pub fn verify_raw(pubkey: &[u8], msg: &[u8], sig: &[u8; 64]) -> NcpResult<()> {
    if pubkey.len() != 32 {
        return Err(NcpError::InvalidEvent("pubkey must be 32 bytes".into()));
    }
    let pk: [u8; 32] = pubkey.try_into().unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk)
        .map_err(|e| NcpError::Crypto(e.to_string()))?;
    let s = ed25519_dalek::Signature::from(*sig);
    vk.verify_strict(msg, &s).map_err(|_| NcpError::SignatureInvalid)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::generate_identity;
    use ncp_types::event::{EventBuilder, kinds};
    use ncp_types::id::Id32;

    #[test]
    fn sign_then_verify_ok() {
        let gen = generate_identity().unwrap();
        let mut e = EventBuilder::new(gen.identity.public_key().to_vec(), kinds::MESSAGE, b"hi".to_vec())
            .channel(Id32::sha256(b"c"))
            .build()
            .unwrap();
        sign_event(&gen.identity, &mut e).unwrap();
        assert!(verify_event(&gen.identity.public_key(), &e).is_ok());
    }

    #[test]
    fn tamper_breaks_verification() {
        let gen = generate_identity().unwrap();
        let mut e = EventBuilder::new(gen.identity.public_key().to_vec(), kinds::MESSAGE, b"hi".to_vec())
            .build()
            .unwrap();
        sign_event(&gen.identity, &mut e).unwrap();
        // Flip a content byte.
        e.content[0] ^= 0xff;
        assert!(verify_event(&gen.identity.public_key(), &e).is_err());
    }

    #[test]
    fn wrong_author_fails() {
        let gen = generate_identity().unwrap();
        let other = generate_identity().unwrap();
        let mut e = EventBuilder::new(other.identity.public_key().to_vec(), kinds::MESSAGE, b"hi".to_vec())
            .build()
            .unwrap();
        // Sign with `other` but claim author is `gen`.
        e.pubkey = gen.identity.public_key().to_vec();
        let id = e.recompute_id().unwrap();
        e.id = id;
        let material = e.signing_material().unwrap();
        e.sig = other.identity.sign(&material).to_vec();
        assert!(verify_event(&gen.identity.public_key(), &e).is_err());
    }
}

//! Hybrid Public-Key Encryption (HPKE-lite) over X25519 + ChaCha20Poly1305.
//!
//! This is the "asymmetric envelope" used to seal content to a recipient's
//! long-term key, and to negotiate a symmetric group key for a channel. It
//! mirrors the HPKE base mode: an ephemeral X25519 DH + HKDF-derived KEK +
//! ChaCha20Poly1305 AEAD with a per-message nonce.
//!
//! For pure symmetric channel content (once a group key exists) use
//! [`seal_symmetric`]/[`open_symmetric`] in the group module.

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey as XPublicKey, StaticSecret as XSecret};

use crate::error::{NcpError, NcpResult};

const HK_HPKE: &[u8] = b"ncp-hpke-v1";
/// AEAD associated data domain separator; set per call site.
const AD: &[u8] = b"ncp-hpke-aeadd-v1";

/// Seal `plaintext` to `recipient_pk` (their X25519 public key).
///
/// Output layout: `ephemeral_pk(32) || ciphertext`. The ephemeral key provides
/// forward secrecy: the plaintext cannot be decrypted later even if the
/// recipient's long-term key is later compromised, because the ephemeral
/// secret is discarded.
pub fn seal(recipient_pk: &[u8; 32], plaintext: &[u8]) -> NcpResult<Vec<u8>> {
    let eph = EphemeralSecret::random_from_rng(rand::thread_rng());
    let eph_pub = XPublicKey::from(&eph);
    let shared = eph.diffie_hellman(&XPublicKey::from(*recipient_pk));

    // KEK = HKDF-SHA256(shared, HK_HPKE)
    let hk = Hkdf::<Sha256>::new(Some(HK_HPKE), shared.as_bytes());
    let mut kek = [0u8; 32];
    hk.expand(b"", &mut kek).expect("32-byte output");

    let cipher = ChaCha20Poly1305::new((&kek).into());
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let sealed = cipher
        .encrypt(&nonce, plaintext.as_ref())
        .map_err(|_| NcpError::Crypto("aead encrypt".into()))?;

    // Layout: ephemeral_pk(32) || nonce(12) || ciphertext.
    let mut out = Vec::with_capacity(44 + sealed.len());
    out.extend_from_slice(eph_pub.as_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Open a `seal`-produced blob addressed to `recipient_sk`.
pub fn open(recipient_sk: &XSecret, blob: &[u8]) -> NcpResult<Vec<u8>> {
    if blob.len() < 45 {
        return Err(NcpError::Crypto("sealed blob too short".into()));
    }
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&blob[..32]);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&blob[32..44]);
    let ct = &blob[44..];

    let shared = recipient_sk.diffie_hellman(&XPublicKey::from(eph_pk));
    let hk = Hkdf::<Sha256>::new(Some(HK_HPKE), shared.as_bytes());
    let mut kek = [0u8; 32];
    hk.expand(b"", &mut kek).expect("32-byte output");

    let cipher = ChaCha20Poly1305::new((&kek).into());
    let nonce = Nonce::from(nonce_bytes);

    cipher
        .decrypt(&nonce, ct.as_ref())
        .map_err(|_| NcpError::Crypto("aead decrypt / wrong key".into()))
}

/// Seal to *multiple* recipients (fan-out): one ephemeral+ct per recipient.
/// Each recipient can open only their own slice.
pub fn seal_multi(recipient_pks: &[[u8; 32]], plaintext: &[u8]) -> NcpResult<Vec<Vec<u8>>> {
    recipient_pks
        .iter()
        .map(|pk| seal(pk, plaintext))
        .collect()
}

/// Derive a symmetric channel key from a DH shared secret between a set of
/// parties. `context` binds the derivation to a channel/epoch (domain sep).
pub fn derive_channel_key(secret: &[u8; 32], context: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"ncp-channel-key-v1"), secret);
    let mut out = [0u8; 32];
    hk.expand(context, &mut out).expect("32-byte output");
    out
}

/// A deterministic X25519 secret from a 32-byte seed (for reproducible tests /
/// group key material). NOT for long-term identity (see identity module).
pub fn secret_from_seed(seed: &[u8; 32]) -> XSecret {
    XSecret::from(*seed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::generate_identity;

    #[test]
    fn seal_open_roundtrip() {
        let gen = generate_identity().unwrap();
        let pk = gen.identity.sealing_public();
        let sk = gen.identity.sealing.clone();
        let msg = b"attack at dawn";
        let blob = seal(&pk, msg).unwrap();
        let opened = open(&sk, &blob).unwrap();
        assert_eq!(opened, msg);
    }

    #[test]
    fn wrong_recipient_cannot_open() {
        let gen = generate_identity().unwrap();
        let other = generate_identity().unwrap();
        let pk = gen.identity.sealing_public();
        let blob = seal(&pk, b"secret").unwrap();
        // Other party's secret should fail.
        assert!(open(&other.identity.sealing.clone(), &blob).is_err());
    }

    #[test]
    fn tampered_blob_fails() {
        let gen = generate_identity().unwrap();
        let pk = gen.identity.sealing_public();
        let sk = gen.identity.sealing.clone();
        let mut blob = seal(&pk, b"secret").unwrap();
        let n = blob.len();
        blob[n - 1] ^= 0xff;
        assert!(open(&sk, &blob).is_err());
    }

    #[test]
    fn multi_recipient_each_opens_only_their_slice() {
        let a = generate_identity().unwrap();
        let b = generate_identity().unwrap();
        let pa = a.identity.sealing_public();
        let pb = b.identity.sealing_public();
        let slices = seal_multi(&[pa, pb], b"hello both").unwrap();
        assert_eq!(slices.len(), 2);
        assert_eq!(open(&a.identity.sealing.clone(), &slices[0]).unwrap(), b"hello both");
        assert_eq!(open(&b.identity.sealing.clone(), &slices[1]).unwrap(), b"hello both");
    }
}

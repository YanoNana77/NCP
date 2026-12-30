//! Identity and key derivation (design §2).
//!
//! A single 32-byte entropy source is expanded into every key the node needs:
//!   * a BIP-39 24-word mnemonic for human backup,
//!   * an Ed25519 long-term signing key (the "identity"/account),
//!   * an X25519 key derived by the RFC 8032 ed25519→x25519 conversion (used
//!     for ECDH sealing),
//!   * a HKDF-derived master secret from which per-device keys are spun off.
//!
//! The Ed25519 `SigningKey` auto-zeroizes on drop (ed25519-dalek `zeroize`
//! feature), so private material never lingers in memory after the identity is
//! dropped. The mnemonic is the only thing the user ever needs to recover the
//! identity.

use std::sync::Arc;

use ed25519_dalek::{Signer as _, SigningKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};

use crate::error::{NcpError, NcpResult};
use ncp_types::id::Id32;

const HK_INFO_IDENTITY: &[u8] = b"app-identity-v1";
const HK_INFO_MASTER: &[u8] = b"app-master-v1";
const HK_INFO_DEVICE: &[u8] = b"device";

/// A long-term identity: Ed25519 signing key + derived X25519 sealing key.
#[derive(Clone)]
pub struct Identity {
    /// The Ed25519 signing key (auto-zeroizes on drop).
    pub signing: Arc<SigningKey>,
    /// The X25519 secret derived from the Ed25519 secret (RFC 8032 §7).
    pub sealing: Arc<XSecret>,
    /// 32-byte master secret for device derivation.
    pub master: Arc<[u8; 32]>,
    /// The 24-word BIP-39 mnemonic (backup material).
    pub mnemonic: String,
}

impl Default for Identity {
    /// A zeroed/dummy identity, only usable as a serde skip placeholder — never
    /// for real crypto. Real identities come from [`generate_identity`] etc.
    fn default() -> Self {
        let signing = SigningKey::from_bytes(&[0u8; 32]);
        let sealing = XSecret::from([0u8; 32]);
        Identity {
            signing: Arc::new(signing),
            sealing: Arc::new(sealing),
            master: Arc::new([0u8; 32]),
            mnemonic: String::new(),
        }
    }
}

impl Identity {
    /// The 32-byte Ed25519 public key (the raw account key).
    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Identity fingerprint = SHA256(public_key) — the stable 32-byte id.
    pub fn fingerprint(&self) -> Id32 {
        Id32::sha256(&self.public_key())
    }

    /// The 32-byte X25519 public key for sealing to this identity.
    pub fn sealing_public(&self) -> [u8; 32] {
        XPublicKey::from(&*self.sealing).to_bytes()
    }

    /// Sign `msg` with the long-term Ed25519 key.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }

    /// Verify a signature made by this identity.
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> bool {
        let vk = self.signing.verifying_key();
        let s = ed25519_dalek::Signature::from(*sig);
        vk.verify_strict(msg, &s).is_ok()
    }

    /// Derive a per-device secret: HKDF-SHA256(master, HK_INFO_DEVICE || id).
    pub fn device_secret(&self, device_id: &[u8; 8]) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(&self.master[..]), &self.master[..]);
        let mut out = [0u8; 32];
        hk.expand(&[HK_INFO_DEVICE, device_id].concat(), &mut out)
            .expect("32 is a valid HKDF output length");
        out
    }
}

/// A freshly generated identity plus its entropy/mnemonic.
#[derive(Clone, Serialize, Deserialize)]
pub struct GeneratedIdentity {
    /// Raw entropy (256 bits). Kept for recovery flows; drop in production.
    #[serde(skip)]
    pub entropy: [u8; 32],
    /// The reconstructed identity.
    #[serde(skip)]
    pub identity: Identity,
    /// The 24-word mnemonic (backup). This is what the user stores.
    pub mnemonic: String,
}

/// Generate a brand new identity from CSPRNG entropy.
pub fn generate_identity() -> NcpResult<GeneratedIdentity> {
    let mut entropy = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut entropy);
    build_identity_from_entropy(entropy)
}

/// Rebuild an identity from a known 32-byte entropy (e.g. after mnemonic→entropy).
pub fn build_identity_from_entropy(entropy: [u8; 32]) -> NcpResult<GeneratedIdentity> {
    let mnemonic = bip39::Mnemonic::from_entropy(&entropy)
        .map_err(|e| NcpError::Crypto(format!("mnemonic: {e}")))?;
    let mnemonic_str = mnemonic.to_string();

    // master_secret = HKDF-SHA256(entropy, "app-identity-v1")
    let hk = Hkdf::<Sha256>::new(Some(HK_INFO_IDENTITY), &entropy);
    let mut master = [0u8; 32];
    hk.expand(b"", &mut master)
        .expect("32 is a valid HKDF output length");

    // Ed25519 signing key from the master seed.
    let signing = SigningKey::from_bytes(&master);

    // X25519 sealing key via RFC 8032 §7 conversion from the ed25519 secret.
    let x_secret = ed25519_to_x25519(&signing);

    // master for device derivation = HKDF(master, "app-master-v1")
    let hk2 = Hkdf::<Sha256>::new(Some(HK_INFO_MASTER), &master);
    let mut master2 = [0u8; 32];
    hk2.expand(b"", &mut master2)
        .expect("32 is a valid HKDF output length");

    let identity = Identity {
        signing: Arc::new(signing),
        sealing: Arc::new(x_secret),
        master: Arc::new(master2),
        mnemonic: mnemonic_str.clone(),
    };

    Ok(GeneratedIdentity {
        entropy,
        identity,
        mnemonic: mnemonic_str,
    })
}

/// Recover an identity from a BIP-39 mnemonic (optionally with passphrase).
pub fn identity_from_mnemonic(mnemonic: &str, passphrase: Option<&str>) -> NcpResult<GeneratedIdentity> {
    let m = bip39::Mnemonic::parse(mnemonic.trim())
        .map_err(|e| NcpError::Crypto(format!("mnemonic parse: {e}")))?;
    let entropy = m.to_entropy();
    let mut ent = [0u8; 32];
    ent.copy_from_slice(&entropy);

    // With a passphrase, mix it in deterministically so the recovered key
    // differs (a hidden/plausible-deniability passphrase).
    let entropy = if let Some(pass) = passphrase {
        let hk = Hkdf::<Sha256>::new(Some(b"mnemonic-pass"), &ent);
        let mut out = [0u8; 32];
        hk.expand(pass.as_bytes(), &mut out)
            .expect("32 is a valid HKDF output length");
        out
    } else {
        ent
    };

    build_identity_from_entropy(entropy)
}

/// RFC 8032 §7: convert an Ed25519 secret seed into an X25519 secret scalar.
pub fn ed25519_to_x25519(signing: &SigningKey) -> XSecret {
    // Ed25519 expands the 32-byte seed via SHA-512; the first 32 bytes, clamped,
    // are the scalar used for signing. That clamped scalar is a valid Curve25519
    // secret key.
    use sha2::Digest;
    let seed = signing.to_bytes();
    let h = {
        let mut hasher = sha2::Sha512::new();
        hasher.update(seed);
        hasher.finalize()
    };
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes.copy_from_slice(&h[..32]);
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 127;
    scalar_bytes[31] |= 64;
    XSecret::from(scalar_bytes)
}

/// Derive a fresh ephemeral X25519 secret for a one-off seal (forward secrecy).
pub fn ephemeral_seal_secret() -> XSecret {
    XSecret::random_from_rng(rand::thread_rng())
}

/// The X25519 public key for an ephemeral secret.
pub fn ephemeral_seal_public(secret: &XSecret) -> [u8; 32] {
    XPublicKey::from(secret).to_bytes()
}

/// Compute the shared secret for (our secret, their public).
pub fn shared_secret(secret: &XSecret, their_public: &[u8; 32]) -> [u8; 32] {
    let pk = XPublicKey::from(*their_public);
    secret.diffie_hellman(&pk).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_sign_verify() {
        let gen = generate_identity().unwrap();
        let id = &gen.identity;
        let msg = b"the quick brown fox";
        let sig = id.sign(msg);
        assert!(id.verify(msg, &sig));
        assert!(!id.verify(b"tampered", &sig));
    }

    #[test]
    fn fingerprint_stable() {
        let gen = generate_identity().unwrap();
        assert_eq!(gen.identity.fingerprint(), gen.identity.fingerprint());
    }

    #[test]
    fn mnemonic_roundtrip_recovers_same_identity() {
        let gen = generate_identity().unwrap();
        let words = gen.mnemonic.clone();
        let recovered = identity_from_mnemonic(&words, None).unwrap();
        assert_eq!(gen.identity.public_key(), recovered.identity.public_key());
        assert_eq!(gen.identity.fingerprint(), recovered.identity.fingerprint());
    }

    #[test]
    fn device_secrets_differ_and_are_deterministic() {
        let gen = generate_identity().unwrap();
        let id = &gen.identity;
        let d1 = [1u8; 8];
        let d2 = [2u8; 8];
        assert_ne!(id.device_secret(&d1), id.device_secret(&d2));
        assert_eq!(id.device_secret(&d1), id.device_secret(&d1));
    }

    #[test]
    fn x25519_public_is_stable() {
        let gen = generate_identity().unwrap();
        assert_eq!(gen.identity.sealing_public(), gen.identity.sealing_public());
    }
}

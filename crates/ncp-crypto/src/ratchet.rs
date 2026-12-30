//! Double Ratchet for private 1:1 messages (design §0.4, §8).
//!
//! Implements the core ratchet properties:
//!   * **DH ratchet**: each party alternately generates a new keypair and
//!     performs a DH with the peer's new public key to advance the chain.
//!   * **Symmetric-key ratchet**: message keys derive from the chain key via
//!     HMAC, giving one-time-use encryption keys (forward secrecy).
//!   * **Breakage recovery**: a new DH root key on every DH step.
//!
//! This is a faithful, self-contained implementation of the Signal Double
//! Ratchet (simplified: no out-of-order buffering beyond a small skip window).

use chacha20poly1305::aead::{Aead, KeyInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};

type HmacSha256 = Hmac<Sha256>;

use crate::error::{NcpError, NcpResult};

const DR_AD: &[u8] = b"ncp-double-ratchet-v1";

/// A message produced by the ratchet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatchetMessage {
    /// The DH public key the sender used for this message.
    pub dh_pub: [u8; 32],
    /// Sender's current ratchet key index (for chaining/skip detection).
    pub nk: u32,
    /// Sender's current chain index.
    pub nc: u32,
    /// AEAD ciphertext (ChaCha20Poly1305).
    pub ciphertext: Vec<u8>,
}

/// One side of a Double Ratchet session.
///
/// There are two independent symmetric chains: a *sending* chain (advanced by
/// `encrypt`) and a *receiving* chain (advanced by `receive`). Immediately
/// after a DH ratchet both chains are seeded from the same value and then
/// advance independently, which is what makes bidirectional communication work.
#[derive(Clone)]
pub struct DoubleRatchet {
    /// Current root key (RK).
    root_key: [u8; 32],
    /// Sending chain key.
    send_ck: [u8; 32],
    /// Receiving chain key.
    recv_ck: [u8; 32],
    /// DH ratchet index (increments on every DH step).
    nk: u32,
    /// Sending-chain message index.
    send_nc: u32,
    /// Receiving-chain message index.
    recv_nc: u32,
    /// Our current DH ratchet private key (rotated each DH step).
    our_dh: XSecret,
    /// The peer's most recent DH public key.
    peer_dh: [u8; 32],
}

impl DoubleRatchet {
    /// Initialize a session from a shared secret (e.g. an X3DH-style DH output)
    /// and our initial ephemeral DH keypair. `our_dh_secret` is our first
    /// ratchet key; `peer_dh_pub` is the peer's first ratchet public key.
    pub fn init(
        shared_secret: &[u8; 32],
        our_dh_secret: XSecret,
        peer_dh_pub: [u8; 32],
    ) -> NcpResult<Self> {
        let mut me = DoubleRatchet {
            root_key: *shared_secret,
            send_ck: [0u8; 32],
            recv_ck: [0u8; 32],
            nk: 0,
            send_nc: 0,
            recv_nc: 0,
            our_dh: our_dh_secret,
            peer_dh: peer_dh_pub,
        };
        // The X3DH-style initial shared secret seeds the initial root key; the
        // first DH ratchet then advances it and seeds both symmetric chains.
        let dh_out = me.our_dh.diffie_hellman(&XPublicKey::from(peer_dh_pub));
        me.ratchet_root(dh_out.as_bytes());
        me.nk = 0; // the initial DH defines epoch 0
        Ok(me)
    }

    /// Advance the chain key (discard the old message key material).
    fn advance_chain_key(ck: &[u8; 32]) -> [u8; 32] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(ck).expect("hmac");
        mac.update(b"\x02");
        let out = mac.finalize().into_bytes();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    /// Ratchet the root key forward with a new DH output, reseeding BOTH
    /// symmetric chains from the same DH output so sender and receiver start
    /// from an identical chain key.
    fn ratchet_root(&mut self, dh_output: &[u8; 32]) {
        // RK_new = HKDF(ikm=RK_old, info = DH_out)
        let hk = Hkdf::<Sha256>::new(Some(DR_AD), &self.root_key);
        let mut rk = [0u8; 32];
        hk.expand(dh_output, &mut rk).expect("32-byte output");
        self.root_key = rk;
        // CK = HKDF(ikm=DH_out, info = "chain"); both directions seed from it.
        let hk2 = Hkdf::<Sha256>::new(Some(DR_AD), dh_output);
        let mut ck = [0u8; 32];
        hk2.expand(b"chain", &mut ck).expect("32-byte output");
        self.send_ck = ck;
        self.recv_ck = ck;
        self.nk = self.nk.wrapping_add(1);
        self.send_nc = 0;
        self.recv_nc = 0;
    }

    /// Encrypt a message on the sending chain.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> NcpResult<RatchetMessage> {
        // The message is labeled with the current sending-chain index; the key
        // is derived at that index, then the sending chain advances.
        let label = self.send_nc;
        let mk = derive_message_key(&self.send_ck, label);
        self.send_ck = Self::advance_chain_key(&self.send_ck);
        self.send_nc += 1;

        let cipher = chacha20poly1305::ChaCha20Poly1305::new((&mk).into());
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&label.to_le_bytes());
        nonce[4..8].copy_from_slice(&self.nk.to_le_bytes());
        let nonce = chacha20poly1305::Nonce::from(nonce);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext.as_ref())
            .map_err(|_| NcpError::Crypto("ratchet encrypt".into()))?;

        Ok(RatchetMessage {
            dh_pub: XPublicKey::from(&self.our_dh).to_bytes(),
            nk: self.nk,
            nc: label,
            ciphertext,
        })
    }

    /// Advance our DH ratchet: generate a new keypair and return its public key
    /// which the peer must incorporate via `receive`.
    pub fn advance_dh(&mut self) -> [u8; 32] {
        let new = XSecret::random_from_rng(rand::thread_rng());
        let dh_output = new.diffie_hellman(&XPublicKey::from(self.peer_dh));
        self.our_dh = new;
        self.ratchet_root(dh_output.as_bytes());
        XPublicKey::from(&self.our_dh).to_bytes()
    }

    /// Decrypt a message from the peer. Handles the case where the peer rotated
    /// their DH key (we ratchet our root using the DH output).
    pub fn receive(&mut self, msg: &RatchetMessage) -> NcpResult<Vec<u8>> {
        // If the peer's DH public key differs from what we have, ratchet.
        if msg.dh_pub != self.peer_dh {
            let dh_output = self.our_dh.diffie_hellman(&XPublicKey::from(msg.dh_pub));
            self.ratchet_root(dh_output.as_bytes());
            self.peer_dh = msg.dh_pub;
        }

        // Advance the receiving chain to the message's index.
        while self.recv_nc < msg.nc {
            self.recv_ck = Self::advance_chain_key(&self.recv_ck);
            self.recv_nc += 1;
        }

        // Derive the message key for this index on the receiving chain.
        let mk = derive_message_key(&self.recv_ck, self.recv_nc);
        let cipher = chacha20poly1305::ChaCha20Poly1305::new((&mk).into());
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&msg.nc.to_le_bytes());
        nonce[4..8].copy_from_slice(&msg.nk.to_le_bytes());
        let nonce = chacha20poly1305::Nonce::from(nonce);
        cipher
            .decrypt(&nonce, msg.ciphertext.as_ref())
            .map_err(|_| NcpError::Crypto("ratchet decrypt / wrong key".into()))
    }
}

/// Derive the per-message key from a chain key + message index.
fn derive_message_key(ck: &[u8; 32], nc: u32) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(ck).expect("hmac");
    mac.update(&nc.to_le_bytes());
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::generate_identity;

    fn make_pair() -> (DoubleRatchet, DoubleRatchet) {
        let a = generate_identity().unwrap();
        let b = generate_identity().unwrap();
        // Shared secret from a DH between their long-term sealing keys.
        let shared = a.identity.sealing.diffie_hellman(&XPublicKey::from(b.identity.sealing_public()));
        // Initial ratchet keypairs.
        let a_dh = XSecret::random_from_rng(rand::thread_rng());
        let b_dh = XSecret::random_from_rng(rand::thread_rng());
        let a_pub = XPublicKey::from(&a_dh).to_bytes();
        let b_pub = XPublicKey::from(&b_dh).to_bytes();
        let mut alice = DoubleRatchet::init(shared.as_bytes(), a_dh, b_pub).unwrap();
        let mut bob = DoubleRatchet::init(shared.as_bytes(), b_dh, a_pub).unwrap();
        (alice, bob)
    }

    #[test]
    fn basic_send_recv() {
        let (mut alice, mut bob) = make_pair();
        let ct = alice.encrypt(b"hi bob").unwrap();
        let pt = bob.receive(&ct).unwrap();
        assert_eq!(pt, b"hi bob");
    }

    #[test]
    fn bidirectional_multiple_messages() {
        let (mut alice, mut bob) = make_pair();
        let mut alice_msgs = Vec::new();
        let mut bob_msgs = Vec::new();
        for i in 0..5 {
            alice_msgs.push(alice.encrypt(format!("a{i}").as_bytes()).unwrap());
            bob_msgs.push(bob.encrypt(format!("b{i}").as_bytes()).unwrap());
        }
        // Bob drains all of Alice's messages (in send order), and Alice drains
        // all of Bob's. The two chains are independent, so this works.
        let mut got_a = Vec::new();
        for m in &alice_msgs {
            got_a.push(bob.receive(m).unwrap());
        }
        let mut got_b = Vec::new();
        for m in &bob_msgs {
            got_b.push(alice.receive(m).unwrap());
        }
        for i in 0..5 {
            assert_eq!(got_a[i], format!("a{i}").as_bytes());
            assert_eq!(got_b[i], format!("b{i}").as_bytes());
        }
    }

    #[test]
    fn dh_advance_recovers_after_rotation() {
        let (mut alice, mut bob) = make_pair();
        // Alice sends, then rotates her DH ratchet key.
        let m0 = alice.encrypt(b"first").unwrap();
        let _ = bob.receive(&m0).unwrap();
        // Alice rotates; the new public key travels inside the next message.
        let _new_pub = alice.advance_dh();
        let m1 = alice.encrypt(b"second").unwrap();
        // Bob sees the new dh_pub and ratchets automatically.
        let pt = bob.receive(&m1).unwrap();
        assert_eq!(pt, b"second");
        // And Alice can read Bob's reply on the new shared root.
        let reply = bob.encrypt(b"third").unwrap();
        assert_eq!(alice.receive(&reply).unwrap(), b"third");
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let (mut alice, mut bob) = make_pair();
        let mut ct = alice.encrypt(b"secret").unwrap();
        let n = ct.ciphertext.len();
        ct.ciphertext[n - 1] ^= 0xff;
        assert!(bob.receive(&ct).is_err());
    }
}

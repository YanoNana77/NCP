//! Symmetric AEAD for channel content (design §0.4: "对称做内容").
//!
//! Once a channel group key exists, messages are sealed with a 32-byte channel
//! key using ChaCha20Poly1305 and a per-epoch, per-direction message counter as
//! the nonce. This is the bulk-encryption path; HPKE (sealed module) is only
//! used to distribute/renew the group key.

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};

use crate::error::{NcpError, NcpResult};

/// Direction of a symmetric message within an epoch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Direction {
    Sender,
    Receiver,
}

impl Direction {
    fn byte(self) -> u8 {
        match self {
            Direction::Sender => 0,
            Direction::Receiver => 1,
        }
    }
}

/// An AEAD ciphertext produced by the symmetric channel cipher.
///
/// Layout: `version(1) || direction(1) || counter(8 LE) || ciphertext`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymmetricBlob {
    pub version: u8,
    pub direction: Direction,
    pub counter: u64,
    pub ciphertext: Vec<u8>,
}

/// State for one epoch's symmetric key in one direction.
#[derive(Clone)]
pub struct SymKeyState {
    key: [u8; 32],
    counter: u64,
}

impl SymKeyState {
    pub fn new(key: [u8; 32]) -> Self {
        SymKeyState { key, counter: 0 }
    }

    /// Seal a message in this direction, advancing the counter.
    pub fn seal(&mut self, plaintext: &[u8]) -> NcpResult<SymmetricBlob> {
        let counter = self.counter;
        self.counter = self.counter.wrapping_add(1);
        let blob = seal_symmetric(&self.key, Direction::Sender, counter, plaintext)?;
        Ok(blob)
    }

    /// Open a message in this direction. Accepts either direction's counter
    /// space (we try the given blob's own direction).
    pub fn open(&self, blob: &SymmetricBlob) -> NcpResult<Vec<u8>> {
        open_symmetric(&self.key, blob)
    }

    /// The raw 32-byte epoch key (for out-of-band use such as history decryption
    /// or sharing the channel key to a new device).
    pub fn key(&self) -> [u8; 32] {
        self.key
    }
}

/// Low-level AEAD seal with an explicit direction + counter (avoids nonce
/// reuse across directions).
pub fn seal_symmetric(key: &[u8; 32], direction: Direction, counter: u64, plaintext: &[u8]) -> NcpResult<SymmetricBlob> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[0] = direction.byte();
    nonce_bytes[1..9].copy_from_slice(&counter.to_le_bytes());
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_ref())
        .map_err(|_| NcpError::Crypto("symmetric aead encrypt".into()))?;
    Ok(SymmetricBlob {
        version: 1,
        direction,
        counter,
        ciphertext,
    })
}

/// Low-level AEAD open.
pub fn open_symmetric(key: &[u8; 32], blob: &SymmetricBlob) -> NcpResult<Vec<u8>> {
    if blob.version != 1 {
        return Err(NcpError::Crypto("unknown symmetric version".into()));
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[0] = blob.direction.byte();
    nonce_bytes[1..9].copy_from_slice(&blob.counter.to_le_bytes());
    let nonce = Nonce::from(nonce_bytes);
    cipher
        .decrypt(&nonce, blob.ciphertext.as_ref())
        .map_err(|_| NcpError::Crypto("symmetric aead decrypt / wrong key".into()))
}

/// Serialize a `SymmetricBlob` to bytes (for embedding in event content).
pub fn blob_to_bytes(b: &SymmetricBlob) -> Vec<u8> {
    let mut out = Vec::with_capacity(11 + b.ciphertext.len());
    out.push(b.version);
    out.push(b.direction.byte());
    out.extend_from_slice(&b.counter.to_le_bytes());
    out.extend_from_slice(&b.ciphertext);
    out
}

/// Parse a `SymmetricBlob` from bytes.
pub fn blob_from_bytes(bytes: &[u8]) -> NcpResult<SymmetricBlob> {
    if bytes.len() < 11 {
        return Err(NcpError::Crypto("symmetric blob too short".into()));
    }
    let version = bytes[0];
    let dir = match bytes[1] {
        0 => Direction::Sender,
        1 => Direction::Receiver,
        _ => return Err(NcpError::Crypto("bad direction byte".into())),
    };
    let mut counter = [0u8; 8];
    counter.copy_from_slice(&bytes[2..10]);
    let ciphertext = bytes[10..].to_vec();
    Ok(SymmetricBlob {
        version,
        direction: dir,
        counter: u64::from_le_bytes(counter),
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_roundtrip() {
        let key = [42u8; 32];
        let mut sender = SymKeyState::new(key);
        let blob = sender.seal(b"hello group").unwrap();
        let receiver = SymKeyState::new(key);
        let opened = receiver.open(&blob).unwrap();
        assert_eq!(opened, b"hello group");
    }

    #[test]
    fn serialization_roundtrip() {
        let key = [7u8; 32];
        let mut s = SymKeyState::new(key);
        let blob = s.seal(b"data").unwrap();
        let bytes = blob_to_bytes(&blob);
        let parsed = blob_from_bytes(&bytes).unwrap();
        assert_eq!(parsed.direction, Direction::Sender);
        assert_eq!(parsed.counter, 0);
        let k = [7u8; 32];
        assert_eq!(open_symmetric(&k, &parsed).unwrap(), b"data");
    }

    #[test]
    fn wrong_key_fails() {
        let mut s = SymKeyState::new([1u8; 32]);
        let blob = s.seal(b"secret").unwrap();
        assert!(open_symmetric(&[2u8; 32], &blob).is_err());
    }

    #[test]
    fn counter_advances() {
        let mut s = SymKeyState::new([9u8; 32]);
        let b0 = s.seal(b"a").unwrap();
        let b1 = s.seal(b"b").unwrap();
        assert_eq!(b0.counter, 0);
        assert_eq!(b1.counter, 1);
    }
}

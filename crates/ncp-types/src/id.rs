//! 32-byte identifier types used throughout the protocol.
//!
//! We use a single fixed-width (`Id32`) foundation and expose strongly typed
//! aliases for the different roles an identifier plays (node id, channel id,
//! event id, identity public key). All identifiers are 256-bit and rendered as
//! lowercase hex in serialized forms for cross-language determinism.

use std::fmt;
use std::str::FromStr;

use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::error::{NcpError, NcpResult};

/// A 32-byte (256-bit) identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id32([u8; 32]);

impl Id32 {
    pub const SIZE: usize = 32;
    /// The all-zero id (used mainly as a sentinel / minimum in buckets).
    pub const ZERO: Id32 = Id32([0u8; 32]);

    /// Build an id from a raw array.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Id32(bytes)
    }

    /// SHA-256 of an arbitrary input becomes a new id.
    pub fn sha256(data: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(data);
        let out = h.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&out);
        Id32(bytes)
    }

    /// SHA-256 of several concatenated inputs.
    pub fn sha256_multi(parts: &[&[u8]]) -> Self {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        let out = h.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&out);
        Id32(bytes)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    /// Cryptographically meaningful XOR distance used by Kademlia.
    #[inline]
    pub fn distance(&self, other: &Id32) -> Id32 {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = self.0[i] ^ other.0[i];
        }
        Id32(out)
    }

    /// Number of leading zero bits (used for PoW difficulty checks).
    pub fn leading_zeros(&self) -> u32 {
        let mut n = 0u32;
        for i in 0..32 {
            let b = self.0[i];
            if b == 0 {
                n += 8;
                continue;
            }
            n += b.leading_zeros();
            break;
        }
        n
    }

    /// Highest-set-bit index from the MSB (0 = top bit set). Used to compare
    /// bucket ranges. Equivalent floor(log2(distance)).
    pub fn bit_index(&self) -> u32 {
        let z = self.leading_zeros();
        if z >= 256 {
            0
        } else {
            255 - z
        }
    }

    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Id32(bytes)
    }

    pub fn from_hex(s: &str) -> NcpResult<Self> {
        let bytes = hex::decode(s.trim())
            .map_err(|e| NcpError::Hex(e.to_string()))?;
        if bytes.len() != Self::SIZE {
            return Err(NcpError::Hex(format!(
                "expected {} bytes, got {}",
                Self::SIZE,
                bytes.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Id32(arr))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Short human form: first 8 + last 4 hex chars.
    pub fn short(&self) -> String {
        let h = self.to_hex();
        format!("{}…{}", &h[..8], &h[h.len() - 4..])
    }
}

impl Default for Id32 {
    fn default() -> Self {
        Id32::ZERO
    }
}

impl fmt::Display for Id32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Id32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id32({})", self.short())
    }
}

impl FromStr for Id32 {
    type Err = NcpError;
    fn from_str(s: &str) -> NcpResult<Self> {
        Id32::from_hex(s)
    }
}

impl AsRef<[u8]> for Id32 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for Id32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Id32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Id32::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

// --- Strongly typed aliases -------------------------------------------------

/// DHT node identifier (256-bit, PoW-constrained prefix).
pub type NodeId = Id32;
/// Content-addressed channel identifier (hash of the create event).
pub type ChannelId = Id32;
/// Content-addressed event identifier (hash of canonical content).
pub type EventId = Id32;
/// Long-term identity public key fingerprint (the "account").
pub type PubKey = Id32;
/// Device sub-key fingerprint.
pub type DeviceId = Id32;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let id = Id32::sha256(b"hello world");
        let hex = id.to_hex();
        let back = Id32::from_hex(&hex).unwrap();
        assert_eq!(id, back);
    }

    #[test]
    fn distance_symmetric_and_zero() {
        let a = Id32::sha256(b"a");
        let b = Id32::sha256(b"b");
        assert_eq!(a.distance(&b), b.distance(&a));
        assert_eq!(a.distance(&a), Id32::ZERO);
    }

    #[test]
    fn ordering_is_byte_lexicographic() {
        let mut lo = [0u8; 32];
        let mut hi = [0u8; 32];
        hi[0] = 1;
        assert!(Id32(lo) < Id32(hi));
    }

    #[test]
    fn leading_zeros_reported() {
        let mut bytes = [0xffu8; 32];
        bytes[0] = 0x00;
        assert_eq!(Id32(bytes).leading_zeros(), 8);
        let mut bytes2 = [0u8; 32];
        assert_eq!(Id32(bytes2).leading_zeros(), 256);
    }
}

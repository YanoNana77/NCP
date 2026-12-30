//! NodeId proof-of-work (design §4.2).
//!
//! To raise the cost of a Sybil attack, a node's 256-bit NodeId is not chosen
//! freely: it is `SHA256(ed25519_pk || subnet_hash || pow_nonce)` constrained
//! to have at least `pow_bits` leading zero bits. Finding such a nonce requires
//! work, so a malicious actor cannot spawn unlimited identities cheaply.
//!
//! The nonce is public and the NodeId is self-verifying: anyone can recompute
//! the hash and check the prefix, plus the signature binding pk → NodeId.

use ncp_types::error::NcpResult;
use ncp_types::id::NodeId;
use sha2::{Digest, Sha256};

/// Count leading zero bits of a 32-byte value.
pub fn leading_zeros(bytes: &[u8]) -> u32 {
    let mut n = 0u32;
    for &b in bytes.iter() {
        if b == 0 {
            n += 8;
            continue;
        }
        n += b.leading_zeros();
        break;
    }
    n
}

/// The subnet hash: a deterministic digest of the node's network prefix
/// (e.g. /64 IPv6 or /24 IPv4) so nodes on the same subnet share a domain.
pub fn subnet_hash(subnet: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ncp-subnet-v1");
    h.update(subnet.as_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Mine a NodeId with at least `pow_bits` leading zero bits.
///
/// Returns the NodeId and the nonce that produced it. `max_tries` bounds the
/// search (returns `Err` if the target is not reached within the budget).
pub fn mine_node_id(
    pk: &[u8; 32],
    subnet: &str,
    pow_bits: u32,
    max_tries: u64,
) -> NcpResult<(NodeId, u64)> {
    let sh = subnet_hash(subnet);
    let mut h = Sha256::new();
    for nonce in 0..max_tries {
        h.update(b"ncp-nodeid-v1");
        h.update(pk);
        h.update(sh);
        h.update(nonce.to_le_bytes());
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        if leading_zeros(&arr) >= pow_bits {
            return Ok((NodeId::new(arr), nonce));
        }
        h = Sha256::new(); // reset for next iteration
    }
    Err(ncp_types::error::NcpError::PowUnsatisfied)
}

/// Verify that `id` is the correct PoW-derived NodeId for `pk` on `subnet`,
/// given the `nonce` the node published. Recomputes the hash and checks both
/// the equality and the leading-zero prefix.
pub fn verify_node_id(id: &NodeId, pk: &[u8; 32], subnet: &str, pow_bits: u32, nonce: u64) -> bool {
    let sh = subnet_hash(subnet);
    let mut h = Sha256::new();
    h.update(b"ncp-nodeid-v1");
    h.update(pk);
    h.update(sh);
    h.update(nonce.to_le_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    &arr == id.as_bytes() && leading_zeros(&arr) >= pow_bits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_zeros_counts_correctly() {
        // 0x80 = 1000_0000 (MSB set → 0 leading zeros); 0x01 = 0000_0001 (7).
        assert_eq!(leading_zeros(&[0x00, 0x80]), 8);
        assert_eq!(leading_zeros(&[0xff]), 0);
        assert_eq!(leading_zeros(&[0x00, 0x00, 0x01]), 23);
        assert_eq!(leading_zeros(&[0u8; 32]), 256);
    }

    #[test]
    fn mine_meets_target() {
        let pk = [7u8; 32];
        // Use a modest target so the test is fast.
        let (id, nonce) = mine_node_id(&pk, "/64::abcd", 12, 1_000_000).unwrap();
        assert!(leading_zeros(id.as_bytes()) >= 12);
        assert!(nonce < 1_000_000);
    }

    #[test]
    fn verify_prefix() {
        let pk = [7u8; 32];
        let (id, nonce) = mine_node_id(&pk, "/64::1", 10, 1_000_000).unwrap();
        assert!(verify_node_id(&id, &pk, "/64::1", 10, nonce));
        // Wrong nonce must fail.
        assert!(!verify_node_id(&id, &pk, "/64::1", 10, nonce + 1));
    }

    #[test]
    fn subnet_hash_deterministic() {
        assert_eq!(subnet_hash("/64::1"), subnet_hash("/64::1"));
        assert_ne!(subnet_hash("/64::1"), subnet_hash("/64::2"));
    }
}

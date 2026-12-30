//! Dynamic proof-of-work (design §7.1 L3).
//!
//! To make spam cost the sender compute, each event carries a `nonce` and the
//! relay requires `leading_zero_bits(sha256(event_bytes || nonce)) >=
//! difficulty`, where `difficulty` comes from the channel policy (default 0 =
//! off) and may be raised by an overloaded relay. The sender mines a nonce; the
//! relay verifies in one hash. Difficulty is "dynamic" because a relay can
//! advertise a higher value in HELLO and clients re-mine.

use sha2::{Digest, Sha256};

use ncp_types::error::{NcpError, NcpResult};

/// Count the number of leading zero *bits* in a 32-byte hash.
pub fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut n = 0u32;
    for &b in hash {
        if b == 0 {
            n += 8;
            continue;
        }
        n += b.leading_zeros();
        break;
    }
    n
}

/// Compute the PoW difficulty (leading zero bits) of a `(payload, nonce)` pair.
pub fn difficulty_of(payload: &[u8], nonce: u64) -> u32 {
    let mut h = Sha256::new();
    h.update(payload);
    h.update(nonce.to_le_bytes());
    let out = h.finalize();
    leading_zero_bits(&out)
}

/// Verify that `payload || nonce` satisfies at least `difficulty` leading zero
/// bits.
pub fn verify_pow(payload: &[u8], nonce: u64, difficulty: u32) -> bool {
    difficulty_of(payload, nonce) >= difficulty
}

/// Mine a nonce so that `sha256(payload || nonce)` has ≥ `difficulty` leading
/// zero bits. Returns the nonce, or `Err` if not found within `max_tries`.
pub fn mine_pow(payload: &[u8], difficulty: u32, max_tries: u64) -> NcpResult<u64> {
    if difficulty == 0 {
        return Ok(0); // no work required
    }
    for nonce in 0..max_tries {
        if difficulty_of(payload, nonce) >= difficulty {
            return Ok(nonce);
        }
    }
    Err(NcpError::RateLimited(format!(
        "pow not found within {max_tries} tries at difficulty {difficulty}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_zero_bits_counts() {
        // 0x00 0x00 0x80 → 16 + 0 = 16 (0x80 = 1000_0000, MSB set).
        assert_eq!(leading_zero_bits(&[0x00, 0x00, 0x80, 1]), 16);
        assert_eq!(leading_zero_bits(&[0xff]), 0);
        assert_eq!(leading_zero_bits(&[0x01]), 7);
    }

    #[test]
    fn difficulty_zero_always_passes() {
        assert!(verify_pow(b"anything", 0, 0));
    }

    #[test]
    fn mine_and_verify() {
        let payload = b"spam-heavy-payload-to-mine";
        let nonce = mine_pow(payload, 12, 1_000_000).unwrap();
        assert!(verify_pow(payload, nonce, 12));
        // A random wrong nonce almost surely fails.
        assert!(!verify_pow(payload, nonce.wrapping_add(12345), 12));
    }

    #[test]
    fn mine_respects_max_tries() {
        // Difficulty 30 is infeasible in 1000 tries.
        let err = mine_pow(b"x", 30, 1000).unwrap_err();
        assert!(matches!(err, NcpError::RateLimited(_)));
    }
}

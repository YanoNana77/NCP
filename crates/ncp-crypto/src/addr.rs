//! Human-facing address encoding (design §2.2).
//!
//! Identity public keys are shown as `npub1...` and private material as
//! `nsec1...`, using Bech32m with a checksum so typos are caught. We prefix the
//! 32-byte key with a 1-byte version tag before encoding.

use bech32::{Bech32m, Hrp};

use crate::error::{NcpError, NcpResult};

const VERSION_PK: u8 = 0x00;
const VERSION_SK: u8 = 0x01;

/// Encode a 32-byte public key as an `npub1...` string.
pub fn encode_npub(pk: &[u8; 32]) -> NcpResult<String> {
    let hrp = Hrp::parse("npub").map_err(|e| NcpError::Crypto(e.to_string()))?;
    let mut data = [0u8; 33];
    data[0] = VERSION_PK;
    data[1..].copy_from_slice(pk);
    bech32::encode::<Bech32m>(hrp, &data)
        .map_err(|e| NcpError::Crypto(e.to_string()))
}

/// Decode an `npub1...` string to a 32-byte public key.
pub fn decode_npub(s: &str) -> NcpResult<[u8; 32]> {
    let (hrp, data) = bech32::decode(s.trim())
        .map_err(|e| NcpError::Crypto(e.to_string()))?;
    if hrp.as_str() != "npub" {
        return Err(NcpError::Crypto("not an npub".into()));
    }
    to_key_bytes(&data)
}

/// Encode a secret as an `nsec1...` string.
pub fn encode_nsec(sk: &[u8; 32]) -> NcpResult<String> {
    let hrp = Hrp::parse("nsec").map_err(|e| NcpError::Crypto(e.to_string()))?;
    let mut data = [0u8; 33];
    data[0] = VERSION_SK;
    data[1..].copy_from_slice(sk);
    bech32::encode::<Bech32m>(hrp, &data)
        .map_err(|e| NcpError::Crypto(e.to_string()))
}

/// Decode an `nsec1...` string to 32 bytes.
pub fn decode_nsec(s: &str) -> NcpResult<[u8; 32]> {
    let (hrp, data) = bech32::decode(s.trim())
        .map_err(|e| NcpError::Crypto(e.to_string()))?;
    if hrp.as_str() != "nsec" {
        return Err(NcpError::Crypto("not an nsec".into()));
    }
    to_key_bytes(&data)
}

fn to_key_bytes(bytes: &[u8]) -> NcpResult<[u8; 32]> {
    if bytes.len() != 33 {
        return Err(NcpError::Crypto(format!(
            "expected 33 bytes (version+key), got {}",
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes[1..]);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npub_roundtrip() {
        let pk = [17u8; 32];
        let s = encode_npub(&pk).unwrap();
        assert!(s.starts_with("npub1"));
        assert_eq!(decode_npub(&s).unwrap(), pk);
    }

    #[test]
    fn nsec_roundtrip() {
        let sk = [23u8; 32];
        let s = encode_nsec(&sk).unwrap();
        assert!(s.starts_with("nsec1"));
        assert_eq!(decode_nsec(&s).unwrap(), sk);
    }

    #[test]
    fn tampered_string_fails_checksum() {
        let pk = [17u8; 32];
        let mut s = encode_npub(&pk).unwrap().into_bytes();
        let idx = s.len() - 5;
        s[idx] = if s[idx] == b'q' { b'p' } else { b'q' };
        let s2 = String::from_utf8(s).unwrap();
        assert!(decode_npub(&s2).is_err());
    }
}

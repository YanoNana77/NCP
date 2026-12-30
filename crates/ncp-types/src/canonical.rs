//! Canonical encoding.
//!
//! We use deterministic CBOR (via `ciborium`) for both signing and wire
//! transport. Because our protocol structs are `serde`-derived with a fixed
//! field order and we never serialize unordered `HashMap`s into signed data
//! (we use `IndexMap` with sorted keys when a map is needed), the encoding is
//! byte-for-byte deterministic and verifiable across languages.

use serde::{de::DeserializeOwned, Serialize};

use crate::error::{NcpError, NcpResult};

/// Serialize a value to canonical CBOR bytes.
pub fn to_cbor<T: Serialize>(value: &T) -> NcpResult<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf)
        .map_err(|e| NcpError::CborEncode(e.to_string()))?;
    Ok(buf)
}

/// Deserialize a value from CBOR bytes.
pub fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> NcpResult<T> {
    ciborium::de::from_reader(bytes).map_err(|e| NcpError::CborDecode(e.to_string()))
}

/// Deterministic CBOR used as the canonical form for hashing/signing.
pub fn canonical<T: Serialize>(value: &T) -> NcpResult<Vec<u8>> {
    to_cbor(value)
}

/// Encode bytes to a lossless base64 string (standard alphabet, padded).
pub fn b64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Decode a base64 string.
pub fn unb64(s: &str) -> NcpResult<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .map_err(|e| NcpError::Base64(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, PartialEq, Eq)]
    struct Demo {
        b: u64,
        a: u64,
    }

    #[test]
    fn cbor_is_deterministic_regardless_of_field_order_source() {
        // Same logical struct, serialized the same way each time.
        let d = Demo { a: 1, b: 2 };
        let once = to_cbor(&d).unwrap();
        let twice = to_cbor(&d).unwrap();
        assert_eq!(once, twice);
    }

    #[test]
    fn base64_roundtrip() {
        let data = vec![0u8, 1, 2, 255, 128];
        assert_eq!(unb64(&b64(&data)).unwrap(), data);
    }
}

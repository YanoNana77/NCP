//! Length-prefixed frame codec (design §6.2).
//!
//! Every datagram carries a 7-byte header:
//!   * 1 byte  flags
//!   * 2 bytes message type (little-endian)
//!   * 4 bytes payload length (little-endian)
//! followed by the CBOR payload. The `FLAG_ENCRYPTED` bit marks payloads that
//! have been AEAD-sealed (the length then covers the ciphertext + tag).
//!
//! This module is pure byte work — no sockets — so it is fully unit-tested.

use ncp_types::error::{NcpError, NcpResult};
use ncp_types::wire::Wire;

/// Header size in bytes: 1 flags + 2 msg_type + 4 length.
pub const HEADER_LEN: usize = 7;
/// Largest payload we accept in a single frame (guards against huge datagrams).
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024; // 16 MiB

/// Flag bit: payload is AEAD-encrypted.
pub const FLAG_ENCRYPTED: u8 = 0x01;
/// Flag bit: payload is part of the reliable stream (needs ack/retransmit).
pub const FLAG_RELIABLE: u8 = 0x02;
/// Flag bit: this datagram is a STUN-cookie probe (anti-spoofing warm-up).
pub const FLAG_PROBE: u8 = 0x04;

/// A decoded wire frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub flags: u8,
    pub msg_type: u16,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(flags: u8, msg_type: u16, payload: Vec<u8>) -> Self {
        Frame {
            flags,
            msg_type,
            payload,
        }
    }

    /// Build a plain (unencrypted, unreliable) data frame from a `Wire` message.
    pub fn from_wire(msg: &Wire) -> NcpResult<Self> {
        let payload = msg.encode_payload()?;
        Ok(Frame {
            flags: FLAG_RELIABLE,
            msg_type: msg.type_tag(),
            payload,
        })
    }

    /// Build a plain data frame from a `Wire` message, marking it encrypted.
    pub fn from_wire_encrypted(msg: &Wire) -> NcpResult<Self> {
        let mut f = Self::from_wire(msg)?;
        f.flags |= FLAG_ENCRYPTED;
        Ok(f)
    }

    /// Whether the encrypted flag is set.
    pub fn is_encrypted(&self) -> bool {
        self.flags & FLAG_ENCRYPTED != 0
    }

    /// Whether the reliable flag is set.
    pub fn is_reliable(&self) -> bool {
        self.flags & FLAG_RELIABLE != 0
    }

    /// Reconstruct the inner `Wire` message from the frame.
    pub fn to_wire(&self) -> NcpResult<Wire> {
        Wire::from_tag(self.msg_type, self.payload.clone())
    }

    /// Serialize the frame to bytes: header || payload.
    pub fn encode(&self) -> Vec<u8> {
        let len = self.payload.len();
        assert!(len <= MAX_PAYLOAD, "frame payload too large");
        let mut out = Vec::with_capacity(HEADER_LEN + len);
        out.push(self.flags);
        out.extend_from_slice(&(self.msg_type as u16).to_le_bytes());
        out.extend_from_slice(&(len as u32).to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode a frame from bytes. Returns the frame and the number of bytes
    /// consumed (0 on an incomplete header so the caller can buffer more).
    pub fn decode(buf: &[u8]) -> NcpResult<Option<(Frame, usize)>> {
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let flags = buf[0];
        let msg_type = u16::from_le_bytes([buf[1], buf[2]]);
        let len = u32::from_le_bytes([buf[3], buf[4], buf[5], buf[6]]) as usize;
        if len > MAX_PAYLOAD {
            return Err(NcpError::Transport(format!(
                "frame payload {len} exceeds max {}",
                MAX_PAYLOAD
            )));
        }
        if buf.len() < HEADER_LEN + len {
            // Not enough bytes yet for the full payload.
            return Ok(None);
        }
        let payload = buf[HEADER_LEN..HEADER_LEN + len].to_vec();
        Ok(Some((Frame { flags, msg_type, payload }, HEADER_LEN + len)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncp_types::id::NodeId;
    use ncp_types::wire::FindNodeReq;

    #[test]
    fn roundtrip_plain() {
        let msg = Wire::FindNodeReq(FindNodeReq {
            target: NodeId::sha256(b"t"),
            nonce: 42,
            ts: 1000,
        });
        let frame = Frame::from_wire(&msg).unwrap();
        let bytes = frame.encode();
        assert_eq!(bytes.len(), HEADER_LEN + frame.payload.len());
        let (decoded, consumed) = Frame::decode(&bytes).unwrap().unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(decoded.msg_type, 3);
        assert_eq!(decoded.to_wire().unwrap(), msg);
    }

    #[test]
    fn incremental_decode_needs_more() {
        let bytes = Frame::from_wire(&Wire::AppPong(7)).unwrap().encode();
        // Feed one byte at a time; only the full buffer decodes.
        for i in 0..bytes.len() - 1 {
            assert!(Frame::decode(&bytes[..i]).unwrap().is_none());
        }
        let (f, c) = Frame::decode(&bytes).unwrap().unwrap();
        assert_eq!(c, bytes.len());
        assert_eq!(f.to_wire().unwrap(), Wire::AppPong(7));
    }

    #[test]
    fn encrypted_flag_survives() {
        let frame = Frame::from_wire_encrypted(&Wire::AppPong(1)).unwrap();
        assert!(frame.is_encrypted());
        let (d, _) = Frame::decode(&frame.encode()).unwrap().unwrap();
        assert!(d.is_encrypted());
    }

    #[test]
    fn rejects_oversized_length() {
        // Header claiming a huge length must error, not allocate.
        let mut buf = vec![0u8; HEADER_LEN];
        buf[3] = 0xff;
        buf[4] = 0xff;
        buf[5] = 0xff;
        buf[6] = 0xff;
        assert!(Frame::decode(&buf).is_err());
    }
}

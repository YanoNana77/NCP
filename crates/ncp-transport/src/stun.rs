//! Minimal STUN binding logic for NAT detection (design §6.1).
//!
//! We implement just enough of RFC 5389 to run a STUN binding transaction:
//! building a request, and parsing the `XOR-MAPPED-ADDRESS` attribute from a
//! response so a node can learn its *public* IP:port as seen by a reflector.
//! This is pure byte work (no sockets) so it is fully unit-tested; the actual
//! UDP send/receive is wired in the transport I/O layer.
//!
//! We also expose the 122-byte anti-spoofing cookie used to warm up a NAT
//! before real traffic (design §6.2): an unsolicited datagram to us must echo a
//! valid cookie we issued, proving the sender is not blindly spoofing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ncp_types::error::{NcpError, NcpResult};

/// The STUN magic cookie (RFC 5389): 0x2112A442.
pub const MAGIC_COOKIE: u32 = 0x2112_A442;

/// Binding request message type.
pub const MSG_BINDING_REQUEST: u16 = 0x0001;
/// Binding response message type.
pub const MSG_BINDING_RESPONSE: u16 = 0x0101;
/// `XOR-MAPPED-ADDRESS` attribute type.
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// The length of the anti-spoofing cookie (design §6.2: 122 bytes).
pub const COOKIE_LEN: usize = 122;

/// A STUN transaction id (96 bits).
pub type TransactionId = [u8; 12];

/// Generate a random transaction id.
pub fn new_transaction_id() -> TransactionId {
    let mut id = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut id);
    id
}

/// Build a STUN binding request with the given transaction id.
pub fn build_binding_request(txn: TransactionId) -> Vec<u8> {
    // Header: type(2) + length(2)=0 + magic(4) + txn(12). No attributes.
    let mut buf = Vec::with_capacity(20);
    buf.extend_from_slice(&MSG_BINDING_REQUEST.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // message length = 0
    buf.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    buf.extend_from_slice(&txn);
    buf
}

/// XOR-mapping: the port is XORed with the big-endian bytes of the cookie's
/// high 16 bits; the address is XORed with the 4-byte cookie (IPv4) or the
/// cookie followed by zeros (IPv6).
fn xor_port(port: u16) -> u16 {
    let key = ((MAGIC_COOKIE >> 16) & 0xffff) as u16;
    port ^ key
}

fn xor_ipv4(addr: Ipv4Addr) -> [u8; 4] {
    let o = addr.octets();
    let ck = MAGIC_COOKIE.to_be_bytes();
    [
        o[0] ^ ck[0],
        o[1] ^ ck[1],
        o[2] ^ ck[2],
        o[3] ^ ck[3],
    ]
}

fn xor_ipv6(addr: Ipv6Addr) -> [u8; 16] {
    let o = addr.octets();
    let ck = MAGIC_COOKIE.to_be_bytes();
    let mut out = [0u8; 16];
    for i in 0..16 {
        // Key repeats: bytes 0..4 are the cookie, 4..16 are zero per RFC 5389.
        out[i] = o[i] ^ match i {
            0..=3 => ck[i],
            _ => 0,
        };
    }
    out
}

/// Encode an `XOR-MAPPED-ADDRESS` attribute value for `addr`.
fn encode_xor_mapped(addr: SocketAddr) -> Vec<u8> {
    let mut v = Vec::new();
    match addr.ip() {
        IpAddr::V4(v4) => {
            v.push(0x00); // reserved
            v.push(0x01); // IPv4 family
            v.extend_from_slice(&xor_port(addr.port()).to_be_bytes());
            v.extend_from_slice(&xor_ipv4(v4));
        }
        IpAddr::V6(v6) => {
            v.push(0x00);
            v.push(0x02); // IPv6 family
            v.extend_from_slice(&xor_port(addr.port()).to_be_bytes());
            v.extend_from_slice(&xor_ipv6(v6));
        }
    }
    v
}

/// Build a STUN binding *response* carrying the caller's XOR-mapped address.
/// (A reflector echoes the request's transaction id and reports where it saw us.)
pub fn build_binding_response(txn: TransactionId, mapped: SocketAddr) -> Vec<u8> {
    let attr_val = encode_xor_mapped(mapped);
    // Attributes are padded to a 4-byte boundary; the message-length field
    // counts the TLV header (4) + value + padding.
    let padding = (4 - (attr_val.len() % 4)) % 4;
    let msg_len = 4 + attr_val.len() + padding;
    let mut buf = Vec::new();
    buf.extend_from_slice(&MSG_BINDING_RESPONSE.to_be_bytes());
    buf.extend_from_slice(&(msg_len as u16).to_be_bytes());
    buf.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    buf.extend_from_slice(&txn);
    // Attribute TLV.
    buf.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    buf.extend_from_slice(&(attr_val.len() as u16).to_be_bytes());
    buf.extend_from_slice(&attr_val);
    buf.extend(std::iter::repeat(0u8).take(padding));
    buf
}

/// Parse a STUN binding response, returning its transaction id and the
/// `XOR-MAPPED-ADDRESS`. Errors on a malformed or non-STUN packet.
pub fn parse_binding_response(buf: &[u8]) -> NcpResult<(TransactionId, SocketAddr)> {
    if buf.len() < 20 {
        return Err(NcpError::Stun("response too short".into()));
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != MSG_BINDING_RESPONSE {
        return Err(NcpError::Stun(format!("unexpected STUN type {msg_type:#x}")));
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if 20 + msg_len != buf.len() {
        return Err(NcpError::Stun("length mismatch".into()));
    }
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != MAGIC_COOKIE {
        return Err(NcpError::Stun("bad magic cookie".into()));
    }
    let mut txn = [0u8; 12];
    txn.copy_from_slice(&buf[8..20]);
    // Walk attributes.
    let mut i = 20;
    while i + 4 <= buf.len() {
        let attr_type = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let attr_len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
        let val = &buf[i + 4..i + 4 + attr_len];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS {
            return Ok((txn, decode_xor_mapped(val)?));
        }
        // Advance, padding to a 4-byte boundary.
        i += 4 + attr_len + ((4 - (attr_len % 4)) % 4);
    }
    Err(NcpError::Stun("no XOR-MAPPED-ADDRESS attribute".into()))
}

fn decode_xor_mapped(val: &[u8]) -> NcpResult<SocketAddr> {
    if val.len() < 8 {
        return Err(NcpError::Stun("mapped-address value too short".into()));
    }
    let family = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]) ^ ((MAGIC_COOKIE >> 16) & 0xffff) as u16;
    match family {
        0x01 => {
            if val.len() < 8 {
                return Err(NcpError::Stun("ipv4 mapped addr short".into()));
            }
            let key = MAGIC_COOKIE.to_be_bytes();
            let o = [
                val[4] ^ key[0],
                val[5] ^ key[1],
                val[6] ^ key[2],
                val[7] ^ key[3],
            ];
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(o)), port))
        }
        0x02 => {
            if val.len() < 20 {
                return Err(NcpError::Stun("ipv6 mapped addr short".into()));
            }
            let ck = MAGIC_COOKIE.to_be_bytes();
            let mut o = [0u8; 16];
            for idx in 0..16 {
                o[idx] = val[4 + idx] ^ match idx {
                    0..=3 => ck[idx],
                    _ => 0,
                };
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port))
        }
        other => Err(NcpError::Stun(format!("unknown family {other}"))),
    }
}

/// Generate an opaque anti-spoofing cookie (122 random bytes). A peer must
/// echo it back unmodified to prove the connection is not blind-spoofed.
pub fn new_cookie() -> [u8; COOKIE_LEN] {
    let mut c = [0u8; COOKIE_LEN];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut c);
    c
}

/// Constant-time compare of a presented cookie against the issued one.
pub fn cookie_ok(presented: &[u8], issued: &[u8; COOKIE_LEN]) -> bool {
    if presented.len() != COOKIE_LEN {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in presented.iter().zip(issued.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_mapped_roundtrip_v4() {
        let addr: SocketAddr = "198.51.100.7:5000".parse().unwrap();
        let val = encode_xor_mapped(addr);
        // Must differ from the plaintext (that's the point of XOR).
        if let IpAddr::V4(v4) = addr.ip() {
            assert_ne!(&val[4..8], &v4.octets());
        }
        let decoded = decode_xor_mapped(&val).unwrap();
        assert_eq!(decoded, addr);
    }

    #[test]
    fn xor_mapped_roundtrip_v6() {
        let addr: SocketAddr = "[2001:db8::dead:beef]:6001".parse().unwrap();
        let decoded = decode_xor_mapped(&encode_xor_mapped(addr)).unwrap();
        assert_eq!(decoded, addr);
    }

    #[test]
    fn binding_response_parses() {
        let txn = new_transaction_id();
        let mapped: SocketAddr = "203.0.113.9:5000".parse().unwrap();
        let resp = build_binding_response(txn, mapped);
        let (got_txn, got_addr) = parse_binding_response(&resp).unwrap();
        assert_eq!(got_txn, txn);
        assert_eq!(got_addr, mapped);
    }

    #[test]
    fn request_has_no_attributes() {
        let txn = new_transaction_id();
        let req = build_binding_request(txn);
        assert_eq!(req.len(), 20);
        assert_eq!(&req[0..2], &MSG_BINDING_REQUEST.to_be_bytes());
    }

    #[test]
    fn cookie_compare_constant_time() {
        let c = new_cookie();
        assert!(cookie_ok(&c, &c));
        let mut bad = c;
        bad[0] ^= 0x01;
        assert!(!cookie_ok(&bad, &c));
        assert!(!cookie_ok(&c[..COOKIE_LEN - 1], &c)); // wrong length
    }

    #[test]
    fn rejects_non_stun() {
        assert!(parse_binding_response(&[0u8; 40]).is_err());
    }
}

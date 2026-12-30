//! Authenticated HELLO handshake (design §6.2).
//!
//! The first message a node sends on a connection is a signed HELLO binding its
//! mined [`NodeId`] to its long-term Ed25519 `pubkey`, plus the channels it
//! serves and its feature set. The signature is what makes the `node_id → pubkey`
//! binding trustworthy even when `node_id != SHA256(pubkey)` (because the NodeId
//! was PoW-mined). A receiver verifies the signature with the *raw* pubkey, so
//! no prior knowledge of the peer is required.

use ncp_crypto::verify_raw;
use ncp_types::canonical::to_cbor;
use ncp_types::error::{NcpError, NcpResult};
use ncp_types::id::{ChannelId, NodeId};
use ncp_types::wire::Hello;

use serde::{Deserialize, Serialize};

/// The signed content of a HELLO (everything except the signature itself).
#[derive(Serialize, Deserialize)]
struct HelloContent {
    node_id: NodeId,
    pubkey: Vec<u8>,
    channels: Vec<ChannelId>,
    features: Vec<String>,
}

/// Build and sign a HELLO for `identity`.
///
/// `node_id` is the node's advertised (possibly PoW-mined) id; `channels` are
/// the channel ids this node currently hosts/anchors; `features` is an arbitrary
/// capability list (e.g. `["ipv6"]`, `["relay"]`).
pub fn build_hello(
    identity: &ncp_crypto::Identity,
    node_id: NodeId,
    channels: Vec<ChannelId>,
    features: Vec<String>,
) -> Hello {
    let pubkey = identity.public_key().to_vec();
    let content = HelloContent {
        node_id,
        pubkey: pubkey.clone(),
        channels,
        features,
    };
    let material = signing_material(&content);
    let sig = identity.sign(&material).to_vec();
    Hello {
        node_id: content.node_id,
        pubkey,
        channels: content.channels,
        features: content.features,
        sig,
    }
}

/// Verify a HELLO's signature against its embedded pubkey.
///
/// Returns `Ok(())` if the signature is valid. Also sanity-checks that the
/// pubkey is 32 bytes and the node_id is well-formed (32 bytes).
pub fn verify_hello(hello: &Hello) -> NcpResult<()> {
    if hello.pubkey.len() != 32 {
        return Err(NcpError::InvalidHello("pubkey must be 32 bytes".into()));
    }
    let content = HelloContent {
        node_id: hello.node_id.clone(),
        pubkey: hello.pubkey.clone(),
        channels: hello.channels.clone(),
        features: hello.features.clone(),
    };
    let material = signing_material(&content);
    let sig: [u8; 64] = hello
        .sig
        .as_slice()
        .try_into()
        .map_err(|_| NcpError::InvalidHello("signature must be 64 bytes".into()))?;
    verify_raw(&hello.pubkey, &material, &sig)
        .map_err(|e| NcpError::InvalidHello(format!("signature invalid: {e}")))
}

/// The exact bytes that are signed: a domain-separated, CBOR-canonical encoding
/// of the HELLO content. Deterministic because the struct field order is fixed.
fn signing_material(content: &HelloContent) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"ncp-hello-v1");
    to_cbor(content)
        .map(|c| buf.extend_from_slice(&c))
        .unwrap_or_else(|_| {
            // Fallback: if CBOR ever fails (it won't for these types), fall back
            // to a manual concatenation so we never panic on the wire.
            buf.extend_from_slice(content.node_id.as_bytes());
            buf.push(content.pubkey.len() as u8);
            buf.extend_from_slice(&content.pubkey);
        });
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncp_crypto::generate_identity;
    use ncp_types::id::Id32;

    #[test]
    fn hello_sign_then_verify() {
        let gen = generate_identity().unwrap();
        let node_id = NodeId::sha256(b"mine-me");
        let channels = vec![Id32::sha256(b"chan-a"), Id32::sha256(b"chan-b")];
        let features = vec!["ipv6".to_string(), "relay".to_string()];
        let hello = build_hello(&gen.identity, node_id, channels, features);
        assert!(verify_hello(&hello).is_ok());
    }

    #[test]
    fn tampered_channels_break_verify() {
        let gen = generate_identity().unwrap();
        let node_id = NodeId::sha256(b"mine-me");
        let hello = build_hello(&gen.identity, node_id, vec![], vec![]);
        // Flip: add a channel the signer did not vouch for.
        let mut bad = hello.clone();
        bad.channels.push(Id32::sha256(b"evil"));
        assert!(verify_hello(&bad).is_err());
    }

    #[test]
    fn wrong_pubkey_fails() {
        let gen = generate_identity().unwrap();
        let other = generate_identity().unwrap();
        let hello = build_hello(&gen.identity, NodeId::sha256(b"x"), vec![], vec![]);
        // Swap in another node's pubkey: signature no longer matches.
        let mut bad = hello.clone();
        bad.pubkey = other.identity.public_key().to_vec();
        assert!(verify_hello(&bad).is_err());
    }

    #[test]
    fn bad_pubkey_length_rejected() {
        let hello = Hello {
            node_id: NodeId::sha256(b"x"),
            pubkey: vec![0u8; 16],
            channels: vec![],
            features: vec![],
            sig: vec![0u8; 64],
        };
        assert!(verify_hello(&hello).is_err());
    }
}

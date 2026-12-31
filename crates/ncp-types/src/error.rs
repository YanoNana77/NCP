//! Error types shared across NekoChannelProject.

use thiserror::Error;

/// The crate-wide error type.
#[derive(Debug, Error)]
pub enum NcpError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(String),

    #[error("cbor encode error: {0}")]
    CborEncode(String),

    #[error("cbor decode error: {0}")]
    CborDecode(String),

    #[error("invalid hex: {0}")]
    Hex(String),

    #[error("invalid base64: {0}")]
    Base64(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("signature verification failed")]
    SignatureInvalid,

    #[error("proof-of-work not satisfied")]
    PowUnsatisfied,

    #[error("event id mismatch: stored={stored} recomputed={recomputed}")]
    IdMismatch { stored: String, recomputed: String },

    #[error("invalid event: {0}")]
    InvalidEvent(String),

    #[error("duplicate message (replay or already seen)")]
    DuplicateMessage,

    #[error("expired event (created_at={created_at}, now={now}, ttl={ttl})")]
    Expired { created_at: i64, now: i64, ttl: u32 },

    #[error("store error: {0}")]
    Store(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("stun error: {0}")]
    Stun(String),

    #[error("invalid hello: {0}")]
    InvalidHello(String),

    #[error("dht error: {0}")]
    Dht(String),

    #[error("rate limited: {0}")]
    RateLimited(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("{0}")]
    Other(String),
}

impl From<serde_json::Error> for NcpError {
    fn from(e: serde_json::Error) -> Self {
        NcpError::Serde(e.to_string())
    }
}

impl From<ciborium::ser::Error<std::io::Error>> for NcpError {
    fn from(e: ciborium::ser::Error<std::io::Error>) -> Self {
        NcpError::CborEncode(e.to_string())
    }
}

impl From<ciborium::de::Error<std::io::Error>> for NcpError {
    fn from(e: ciborium::de::Error<std::io::Error>) -> Self {
        NcpError::CborDecode(e.to_string())
    }
}

/// Convenient result alias.
pub type NcpResult<T> = Result<T, NcpError>;

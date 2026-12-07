use thiserror::Error;

/// Errors returned by `localpass-core` and `localpass-transport` primitives.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("noise error: {0}")]
    Noise(#[from] snow::Error),

    #[error("noise handshake is not finished")]
    HandshakeNotFinished,

    #[error("noise handshake is already finished")]
    HandshakeAlreadyFinished,

    #[error("invalid handshake hash length: expected 32, got {0}")]
    InvalidHandshakeHashLength(usize),

    #[error("unrecognized remote static public key")]
    UnrecognizedRemoteKey,

    #[error("invalid frame length {0} (must be 1..=65536)")]
    InvalidFrameLength(u32),

    #[error("invalid session demux byte: 0x{0:02x}")]
    InvalidDemuxByte(u8),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("BLE MTU {0} is below minimum 20")]
    InvalidBleMtu(usize),

    #[error("BLE chunk error: {0}")]
    BleChunk(String),

    #[error("CBOR serialization error: {0}")]
    CborEncode(String),

    #[error("CBOR deserialization error: {0}")]
    CborDecode(String),

    #[error("invalid message type: expected {expected}, got {actual}")]
    InvalidMessageType {
        expected: &'static str,
        actual: String,
    },

    #[error("invalid credential TTL {0} ms (must be <= 5000)")]
    InvalidCredentialTtl(u32),

    #[error("invalid FillResponse invariant: {0}")]
    InvalidFillResponse(String),

    #[error("QR payload error: {0}")]
    InvalidQrPayload(String),

    #[error("invalid origin: {0}")]
    InvalidOrigin(String),

    #[error("cross-origin iframe rejected: origin={origin} top_level_origin={top_level_origin}")]
    CrossOriginIframe {
        origin: String,
        top_level_origin: String,
    },

    #[error("clock skew out of range or request expired")]
    ClockSkewOrExpired,

    #[error("replay detected for request_id")]
    ReplayDetected,

    #[error("replay cache capacity exceeded")]
    ReplayCacheFull,

    #[error("mDNS error: {0}")]
    Mdns(String),

    #[error("password policy error: {0}")]
    PasswordPolicy(String),

    #[error("password generation error: {0}")]
    PasswordGeneration(String),
}

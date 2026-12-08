#![allow(unsafe_code)]

use localpass_core::ProtocolError;
use localpass_vault::VaultError;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileFfiError {
    #[error("Invalid argument: {reason}")]
    InvalidArgument { reason: String },
    #[error("Cryptographic operation failed: {reason}")]
    Crypto { reason: String },
    #[error("CBOR codec error: {reason}")]
    Cbor { reason: String },
    #[error("Origin rejected: {reason}")]
    OriginMismatch { reason: String },
    #[error("Replay check rejected: {reason}")]
    ReplayRejected { reason: String },
    #[error("Invalid state: {reason}")]
    InvalidState { reason: String },
    #[error("Device key wrapper failed: {reason}")]
    KeyWrapper { reason: String },
    #[error("Invalid backup format: {reason}")]
    BackupFormat { reason: String },
    #[error("Backup requires a passphrase")]
    PassphraseRequired,
    #[error("Backup does not use a passphrase")]
    UnexpectedPassphrase,
    #[error("Password policy error: {reason}")]
    PasswordPolicy { reason: String },
    #[error("Password generation failed: {reason}")]
    PasswordGeneration { reason: String },
    #[error("Invalid frame length: {reason}")]
    FrameLength { reason: String },
    #[error("BLE chunk error: {reason}")]
    BleChunk { reason: String },
}

impl MobileFfiError {
    pub(crate) fn invalid_arg(msg: impl Into<String>) -> Self {
        Self::InvalidArgument { reason: msg.into() }
    }

    pub(crate) fn invalid_state(msg: impl Into<String>) -> Self {
        Self::InvalidState { reason: msg.into() }
    }
}

impl From<ProtocolError> for MobileFfiError {
    fn from(err: ProtocolError) -> Self {
        match err {
            ProtocolError::InvalidOrigin(m) => Self::OriginMismatch { reason: m },
            ProtocolError::CrossOriginIframe {
                origin,
                top_level_origin,
            } => Self::OriginMismatch {
                reason: format!(
                    "Cross-origin iframe rejected: frame={origin} top={top_level_origin}"
                ),
            },
            ProtocolError::ReplayDetected => Self::ReplayRejected {
                reason: "Duplicate request_id replay detected".to_string(),
            },
            ProtocolError::ClockSkewOrExpired => Self::ReplayRejected {
                reason: "Timestamp outside allowed skew window".to_string(),
            },
            ProtocolError::ReplayCacheFull => Self::ReplayRejected {
                reason: "Replay cache capacity exceeded".to_string(),
            },
            ProtocolError::CborEncode(m) | ProtocolError::CborDecode(m) => Self::Cbor { reason: m },
            ProtocolError::InvalidFrameLength(n) => Self::FrameLength {
                reason: format!("Invalid frame length: {n}"),
            },
            ProtocolError::BleChunk(m) => Self::BleChunk { reason: m },
            ProtocolError::InvalidBleMtu(mtu) => Self::InvalidArgument {
                reason: format!("Invalid BLE MTU: {mtu}"),
            },
            ProtocolError::PasswordPolicy(m) => Self::PasswordPolicy { reason: m },
            ProtocolError::PasswordGeneration(m) => Self::PasswordGeneration { reason: m },
            ProtocolError::Noise(e) => Self::Crypto {
                reason: e.to_string(),
            },
            ProtocolError::UnrecognizedRemoteKey => Self::Crypto {
                reason: "Unrecognized remote static key".to_string(),
            },
            ProtocolError::HandshakeAlreadyFinished | ProtocolError::HandshakeNotFinished => {
                Self::InvalidState {
                    reason: err.to_string(),
                }
            }
            other => Self::InvalidArgument {
                reason: other.to_string(),
            },
        }
    }
}

impl From<VaultError> for MobileFfiError {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::Crypto | VaultError::InvalidWrappedDek => Self::Crypto {
                reason: err.to_string(),
            },
            VaultError::PassphraseRequired => Self::PassphraseRequired,
            VaultError::UnexpectedPassphrase => Self::UnexpectedPassphrase,
            VaultError::InvalidBackupFormat(m) => Self::BackupFormat { reason: m },
            VaultError::Cbor(m) => Self::Cbor { reason: m },
            VaultError::Protocol(p) => p.into(),
            other => Self::InvalidArgument {
                reason: other.to_string(),
            },
        }
    }
}

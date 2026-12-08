#![allow(unsafe_code)]

use localpass_core::ProtocolError;
use localpass_vault::VaultError;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileFfiError {
    #[error("Invalid argument: {message}")]
    InvalidArgument { message: String },
    #[error("Cryptographic operation failed: {message}")]
    Crypto { message: String },
    #[error("CBOR codec error: {message}")]
    Cbor { message: String },
    #[error("Origin rejected: {message}")]
    OriginMismatch { message: String },
    #[error("Replay check rejected: {message}")]
    ReplayRejected { message: String },
    #[error("Invalid state: {message}")]
    InvalidState { message: String },
    #[error("Device key wrapper failed: {message}")]
    KeyWrapper { message: String },
    #[error("Invalid backup format: {message}")]
    BackupFormat { message: String },
    #[error("Backup requires a passphrase")]
    PassphraseRequired,
    #[error("Backup does not use a passphrase")]
    UnexpectedPassphrase,
    #[error("Password policy error: {message}")]
    PasswordPolicy { message: String },
    #[error("Password generation failed: {message}")]
    PasswordGeneration { message: String },
    #[error("Invalid frame length: {message}")]
    FrameLength { message: String },
    #[error("BLE chunk error: {message}")]
    BleChunk { message: String },
}

impl MobileFfiError {
    pub(crate) fn invalid_arg(msg: impl Into<String>) -> Self {
        Self::InvalidArgument {
            message: msg.into(),
        }
    }

    pub(crate) fn invalid_state(msg: impl Into<String>) -> Self {
        Self::InvalidState {
            message: msg.into(),
        }
    }
}

impl From<ProtocolError> for MobileFfiError {
    fn from(err: ProtocolError) -> Self {
        match err {
            ProtocolError::InvalidOrigin(m) => Self::OriginMismatch { message: m },
            ProtocolError::CrossOriginIframe {
                origin,
                top_level_origin,
            } => Self::OriginMismatch {
                message: format!(
                    "Cross-origin iframe rejected: frame={origin} top={top_level_origin}"
                ),
            },
            ProtocolError::ReplayDetected => Self::ReplayRejected {
                message: "Duplicate request_id replay detected".to_string(),
            },
            ProtocolError::ClockSkewOrExpired => Self::ReplayRejected {
                message: "Timestamp outside allowed skew window".to_string(),
            },
            ProtocolError::ReplayCacheFull => Self::ReplayRejected {
                message: "Replay cache capacity exceeded".to_string(),
            },
            ProtocolError::CborEncode(m) | ProtocolError::CborDecode(m) => {
                Self::Cbor { message: m }
            }
            ProtocolError::InvalidFrameLength(n) => Self::FrameLength {
                message: format!("Invalid frame length: {n}"),
            },
            ProtocolError::BleChunk(m) => Self::BleChunk { message: m },
            ProtocolError::InvalidBleMtu(mtu) => Self::InvalidArgument {
                message: format!("Invalid BLE MTU: {mtu}"),
            },
            ProtocolError::PasswordPolicy(m) => Self::PasswordPolicy { message: m },
            ProtocolError::PasswordGeneration(m) => Self::PasswordGeneration { message: m },
            ProtocolError::Noise(e) => Self::Crypto {
                message: e.to_string(),
            },
            ProtocolError::UnrecognizedRemoteKey => Self::Crypto {
                message: "Unrecognized remote static key".to_string(),
            },
            ProtocolError::HandshakeAlreadyFinished | ProtocolError::HandshakeNotFinished => {
                Self::InvalidState {
                    message: err.to_string(),
                }
            }
            other => Self::InvalidArgument {
                message: other.to_string(),
            },
        }
    }
}

impl From<VaultError> for MobileFfiError {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::Crypto | VaultError::InvalidWrappedDek => Self::Crypto {
                message: err.to_string(),
            },
            VaultError::PassphraseRequired => Self::PassphraseRequired,
            VaultError::UnexpectedPassphrase => Self::UnexpectedPassphrase,
            VaultError::InvalidBackupFormat(m) => Self::BackupFormat { message: m },
            VaultError::Cbor(m) => Self::Cbor { message: m },
            VaultError::Protocol(p) => p.into(),
            other => Self::InvalidArgument {
                message: other.to_string(),
            },
        }
    }
}

use localpass_protocol::ProtocolError;
use thiserror::Error;

/// Errors returned by `localpass-vault` operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("TOTP secret must be valid Base32 and decode to at least 10 bytes")]
    InvalidTotpSecret,

    #[error("vault is locked")]
    Locked,

    #[error("vault has no associated file path")]
    NoPath,

    #[error("cryptographic AEAD failure")]
    Crypto,

    #[error("invalid wrapped DEK length")]
    InvalidWrappedDek,

    #[error("invalid vault file format: {0}")]
    InvalidVaultFormat(String),

    #[error("CBOR serialization error: {0}")]
    Cbor(String),

    #[error("protocol origin error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid recovery key: {0}")]
    InvalidRecoveryKey(String),

    #[error("invalid backup file format: {0}")]
    InvalidBackupFormat(String),

    #[error("backup requires a passphrase")]
    PassphraseRequired,

    #[error("backup does not use a passphrase")]
    UnexpectedPassphrase,

    #[error("Argon2id KDF error: {0}")]
    Kdf(String),
}

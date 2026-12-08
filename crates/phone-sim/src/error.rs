use localpass_core::{FillStatus, ProtocolError};
use localpass_transport::TransportError;
use localpass_vault::VaultError;
use thiserror::Error;

/// Typed domain errors for `localpass-phone-sim`.
#[derive(Debug, Error)]
pub enum PhoneError {
    #[error("fill approval timed out")]
    ApprovalExpired,

    #[error("fill request denied on phone")]
    ApprovalDenied,

    #[error("account selection denied")]
    AccountSelectionDenied,

    #[error("matching credential not found")]
    CredentialNotFound,

    #[error("replay or clock-skew check failed: {0}")]
    ReplayRejected(ProtocolError),

    #[error("PC rejected pairing: {0}")]
    PairingRejected(String),

    #[error("phone rejected the pairing SAS")]
    PairingSasRejected,

    #[error("PC ID already belongs to another key; remove it before pairing again")]
    PairingKeyConflict,

    #[error("failed to connect to any pairing endpoint")]
    PairingUnreachable,

    #[error("invalid QR input: {0}")]
    InvalidQrInput(String),

    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error("approval UI error: {0}")]
    ApprovalUi(String),

    #[error("phone state error: {0}")]
    State(String),

    #[error("CLI input error: {0}")]
    CliInput(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl PhoneError {
    /// Maps a phone-side domain error to a `FillStatus` wire status when applicable.
    pub fn to_fill_status(&self) -> Option<FillStatus> {
        match self {
            Self::ApprovalExpired
            | Self::ReplayRejected(_)
            | Self::Protocol(
                ProtocolError::ClockSkewOrExpired
                | ProtocolError::ReplayDetected
                | ProtocolError::ReplayCacheFull,
            ) => Some(FillStatus::Expired),
            Self::ApprovalDenied | Self::AccountSelectionDenied => Some(FillStatus::Denied),
            Self::Protocol(
                ProtocolError::CrossOriginIframe { .. } | ProtocolError::InvalidOrigin(_),
            ) => Some(FillStatus::OriginMismatch),
            Self::CredentialNotFound => Some(FillStatus::NotFound),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_domain_errors_to_expected_fill_status() {
        assert_eq!(
            PhoneError::ApprovalExpired.to_fill_status(),
            Some(FillStatus::Expired)
        );
        assert_eq!(
            PhoneError::ReplayRejected(ProtocolError::ReplayDetected).to_fill_status(),
            Some(FillStatus::Expired)
        );
        assert_eq!(
            PhoneError::ApprovalDenied.to_fill_status(),
            Some(FillStatus::Denied)
        );
        assert_eq!(
            PhoneError::AccountSelectionDenied.to_fill_status(),
            Some(FillStatus::Denied)
        );
        assert_eq!(
            PhoneError::Protocol(ProtocolError::InvalidOrigin("http://bad".into()))
                .to_fill_status(),
            Some(FillStatus::OriginMismatch)
        );
        assert_eq!(
            PhoneError::CredentialNotFound.to_fill_status(),
            Some(FillStatus::NotFound)
        );
    }
}

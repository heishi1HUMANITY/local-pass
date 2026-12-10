use localpass_core::{FillStatus, ProtocolError};
use localpass_transport::TransportError;
use thiserror::Error;

/// Spec-mandated generic error string for Native Messaging save port failures (`spec/protocol.md` §4).
pub const SAVE_UNAVAILABLE_ERROR: &str = "save unavailable";

/// Typed domain errors for `localpass-pc-helper`.
#[derive(Debug, Error)]
pub enum HelperError {
    #[error("unsupported fill action: {0}")]
    UnsupportedFillAction(String),

    #[error("paired phone '{0}' not found")]
    DeviceNotFound(String),

    #[error("no paired phones; pair a phone first")]
    NoPairedDevices,

    #[error("invalid phone public key: {0}")]
    InvalidPhonePublicKey(String),

    #[error("pc_name must be 1..64 characters")]
    InvalidPcName,

    #[error("phone ID already registered to a different key; remove it before pairing again")]
    DeviceKeyConflict,

    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("phone approval timed out")]
    FillTimeout,

    #[error("fill response request_id mismatch")]
    FillRequestIdMismatch,

    #[error("APPROVED response missing credential")]
    MissingApprovedCredential,

    #[error("credential max_use_ttl_ms {actual} must be in 1..={limit}")]
    CredentialTtlExceeded { actual: u32, limit: u32 },

    #[error("invalid native messaging request: {0}")]
    InvalidNativeRequest(String),

    #[error("native messaging framing error: {0}")]
    NativeFraming(String),

    #[error("invalid save operation id")]
    InvalidSaveOperationId,

    #[error("save quote was not granted")]
    SaveQuoteUnavailable,

    #[error("save candidate deadline invalid or elapsed")]
    SaveDeadlineInvalid,

    #[error("candidate already handed off")]
    SaveCandidateAlreadyClaimed,

    #[error("candidate does not match quote")]
    SaveCandidateMismatch,

    #[error("save session is no longer usable")]
    SaveSessionUnusable,

    #[error("invalid save receipt")]
    InvalidSaveReceipt,

    #[error("save operation timed out")]
    SaveTimeout,

    #[error("{0}")]
    Pairing(String),

    #[error("keystore error: {0}")]
    Keystore(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl HelperError {
    /// Maps a helper error to the Native Messaging `FillStatus` reported to the extension.
    pub fn to_fill_status(&self) -> FillStatus {
        match self {
            Self::FillTimeout => FillStatus::Expired,
            Self::Protocol(
                ProtocolError::CrossOriginIframe { .. } | ProtocolError::InvalidOrigin(_),
            ) => FillStatus::OriginMismatch,
            _ => FillStatus::Denied,
        }
    }

    /// Always returns the spec-mandated generic Native Messaging save error (`"save unavailable"`).
    pub fn save_native_error_message(&self) -> &'static str {
        SAVE_UNAVAILABLE_ERROR
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_fill_status_and_generic_save_error() {
        assert_eq!(
            HelperError::FillTimeout.to_fill_status(),
            FillStatus::Expired
        );
        assert_eq!(
            HelperError::Protocol(ProtocolError::InvalidOrigin("http://bad".into()))
                .to_fill_status(),
            FillStatus::OriginMismatch
        );
        assert_eq!(
            HelperError::Protocol(ProtocolError::CrossOriginIframe {
                origin: "https://a.example".into(),
                top_level_origin: "https://b.example".into(),
            })
            .to_fill_status(),
            FillStatus::OriginMismatch
        );
        assert_eq!(
            HelperError::NoPairedDevices.to_fill_status(),
            FillStatus::Denied
        );
        assert_eq!(
            HelperError::SaveTimeout.save_native_error_message(),
            "save unavailable"
        );
        assert_eq!(
            HelperError::InvalidSaveOperationId.save_native_error_message(),
            "save unavailable"
        );
    }
}

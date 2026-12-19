use crate::cbor::{decode_cbor, encode_cbor};
use crate::error::ProtocolError;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const MAX_SAVE_QUOTE_TTL_MS: u32 = 120_000;
pub const MAX_SAVE_USERNAME_BYTES: usize = 512;
pub const MAX_SAVE_PASSWORD_BYTES: usize = 1024;

/// Validates a save account/username string (`1..=512` UTF-8 bytes, no C0/C1/Bidi_Control).
pub fn is_valid_save_account(account: &str) -> bool {
    if account.is_empty() || account.len() > MAX_SAVE_USERNAME_BYTES {
        return false;
    }
    !account.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            )
    })
}

/// Validates a save password string (`1..=1024` UTF-8 bytes).
pub fn is_valid_save_password(password: &str) -> bool {
    !password.is_empty() && password.len() <= MAX_SAVE_PASSWORD_BYTES
}

/// Validates a canonical 22-character unpadded base64url 16-byte `operation_id`.
pub fn is_valid_save_operation_id_b64(op_id: &str) -> bool {
    if op_id.len() != 22 {
        return false;
    }
    URL_SAFE_NO_PAD
        .decode(op_id)
        .map(|bytes| bytes.len() == 16)
        .unwrap_or(false)
}

/// Validates a save quote TTL in milliseconds (`1..=120_000`).
pub fn is_valid_save_quote_ttl_ms(ttl_ms: u32) -> bool {
    (1..=MAX_SAVE_QUOTE_TTL_MS).contains(&ttl_ms)
}

mod id {
    use serde::de::{Error, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;
    pub fn serialize<S: Serializer>(v: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = [u8; 16];
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 16-byte byte string")
            }
            fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }
            fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                self.visit_bytes(&v)
            }
        }
        d.deserialize_bytes(V)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum SaveMode {
    Create,
    Replace,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SaveStatus {
    Pending,
    Done,
    NotSaved,
    Unknown,
}

/// Save commands use a dedicated authenticated LAN session. Candidate bytes are cleared on drop.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum SaveCommand {
    #[serde(rename = "save_quote_req")]
    Quote {
        #[serde(with = "id")]
        request_id: [u8; 16],
        timestamp_ms: u64,
    },
    #[serde(rename = "save_req")]
    Password {
        #[serde(with = "id")]
        request_id: [u8; 16],
        timestamp_ms: u64,
        #[serde(with = "id")]
        operation_id: [u8; 16],
        origin: String,
        top_level_origin: String,
        mode: SaveMode,
        username: String,
        new_password: String,
    },
    #[serde(rename = "save_status_req")]
    Status {
        #[serde(with = "id")]
        request_id: [u8; 16],
        timestamp_ms: u64,
        #[serde(with = "id")]
        operation_id: [u8; 16],
    },
    #[serde(rename = "save_cancel_req")]
    Cancel {
        #[serde(with = "id")]
        request_id: [u8; 16],
        timestamp_ms: u64,
        #[serde(with = "id")]
        operation_id: [u8; 16],
    },
}
impl Drop for SaveCommand {
    fn drop(&mut self) {
        if let Self::Password {
            username,
            new_password,
            ..
        } = self
        {
            username.zeroize();
            new_password.zeroize();
        }
    }
}
impl SaveCommand {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if let Self::Password {
            origin,
            top_level_origin,
            mode,
            username,
            new_password,
            ..
        } = self
        {
            #[cfg(feature = "conformance-trace")]
            let mode_tag = match mode {
                SaveMode::Create => crate::conformance_trace::SaveModeTag::Create,
                SaveMode::Replace => crate::conformance_trace::SaveModeTag::Replace,
            };
            #[cfg(not(feature = "conformance-trace"))]
            let _ = mode;
            let canonical = match crate::origin::OriginValidator::new(false)
                .validate_frame_origins(origin, top_level_origin)
            {
                Ok(c) => c,
                Err(err) => {
                    #[cfg(feature = "conformance-trace")]
                    crate::conformance_trace::emit(
                        crate::conformance_trace::RuntimeTransition::SaveCommandValidated {
                            mode: mode_tag,
                            valid: false,
                        },
                    );
                    return Err(err);
                }
            };
            if canonical.canonical != *origin || canonical.canonical != *top_level_origin {
                #[cfg(feature = "conformance-trace")]
                crate::conformance_trace::emit(
                    crate::conformance_trace::RuntimeTransition::SaveCommandValidated {
                        mode: mode_tag,
                        valid: false,
                    },
                );
                return Err(ProtocolError::CborDecode(
                    "save origins must be canonical".into(),
                ));
            }
            if !is_valid_save_account(username) || !is_valid_save_password(new_password) {
                #[cfg(feature = "conformance-trace")]
                crate::conformance_trace::emit(
                    crate::conformance_trace::RuntimeTransition::SaveCommandValidated {
                        mode: mode_tag,
                        valid: false,
                    },
                );
                return Err(ProtocolError::CborDecode("invalid save candidate".into()));
            }
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::SaveCommandValidated {
                    mode: mode_tag,
                    valid: true,
                },
            );
        }
        Ok(())
    }
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        encode_cbor(self)
    }
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let value: Self = decode_cbor(bytes)?;
        value.validate()?;
        Ok(value)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum SaveReply {
    #[serde(rename = "save_quote_res")]
    Quote {
        #[serde(with = "id")]
        request_id: [u8; 16],
        status: QuoteStatus,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "optional_id")]
        operation_id: Option<[u8; 16]>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "non_null_ttl"
        )]
        ttl_ms: Option<u32>,
    },
    #[serde(rename = "save_res")]
    Password {
        #[serde(with = "id")]
        request_id: [u8; 16],
        #[serde(with = "id")]
        operation_id: [u8; 16],
        status: SaveStatus,
    },
    #[serde(rename = "save_status_res")]
    Status {
        #[serde(with = "id")]
        request_id: [u8; 16],
        #[serde(with = "id")]
        operation_id: [u8; 16],
        status: SaveStatus,
    },
    #[serde(rename = "save_cancel_res")]
    Cancel {
        #[serde(with = "id")]
        request_id: [u8; 16],
        #[serde(with = "id")]
        operation_id: [u8; 16],
        status: SaveStatus,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuoteStatus {
    Ready,
    NotSaved,
}
mod optional_id {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<[u8; 16]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => super::id::serialize(b, s),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 16]>, D::Error> {
        #[derive(Deserialize)]
        struct Wrapped(#[serde(with = "super::id")] [u8; 16]);
        Wrapped::deserialize(d).map(|w| Some(w.0))
    }
}
fn non_null_ttl<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    u32::deserialize(d).map(Some)
}

impl SaveReply {
    fn validate(&self) -> Result<(), ProtocolError> {
        if let Self::Quote {
            status,
            operation_id,
            ttl_ms,
            ..
        } = self
        {
            let valid = match status {
                QuoteStatus::Ready => {
                    operation_id.is_some() && matches!(ttl_ms, Some(1..=MAX_SAVE_QUOTE_TTL_MS))
                }
                QuoteStatus::NotSaved => operation_id.is_none() && ttl_ms.is_none(),
            };
            if !valid {
                return Err(ProtocolError::CborDecode("invalid save quote reply".into()));
            }
        }
        Ok(())
    }
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        encode_cbor(self)
    }
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let value: Self = decode_cbor(bytes)?;
        value.validate()?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quote_contract_and_rejects_trailing_data() {
        let reply = SaveReply::Quote {
            request_id: [1; 16],
            status: QuoteStatus::Ready,
            operation_id: Some([2; 16]),
            ttl_ms: Some(120_000),
        };
        let mut bytes = reply.to_cbor().unwrap();
        assert_eq!(SaveReply::from_cbor(&bytes).unwrap(), reply);
        bytes.push(0);
        assert!(SaveReply::from_cbor(&bytes).is_err());
        let invalid = SaveReply::Quote {
            request_id: [1; 16],
            status: QuoteStatus::Ready,
            operation_id: Some([2; 16]),
            ttl_ms: Some(0),
        };
        assert!(invalid.to_cbor().is_err());
        let malformed = ciborium::value::Value::Map(vec![
            ("type".into(), "save_quote_res".into()),
            (
                "request_id".into(),
                ciborium::value::Value::Bytes(vec![1; 16]),
            ),
            ("status".into(), "NOT_SAVED".into()),
            ("ttl_ms".into(), ciborium::value::Value::Null),
        ]);
        let mut encoded = Vec::new();
        ciborium::into_writer(&malformed, &mut encoded).unwrap();
        assert!(SaveReply::from_cbor(&encoded).is_err());
    }
    #[test]
    fn candidate_bounds_and_bidi_are_rejected() {
        let candidate = |username: &str, password: &str| SaveCommand::Password {
            request_id: [1; 16],
            timestamp_ms: 1,
            operation_id: [2; 16],
            origin: "https://example.com".into(),
            top_level_origin: "https://example.com".into(),
            mode: SaveMode::Create,
            username: username.into(),
            new_password: password.into(),
        };
        let valid = candidate("alice", "synthetic-password");
        assert!(SaveCommand::from_cbor(&valid.to_cbor().unwrap()).is_ok());
        assert!(candidate("alice\u{202e}", "synthetic-password")
            .to_cbor()
            .is_err());
        assert!(candidate("alice", &"x".repeat(1025)).to_cbor().is_err());
    }
}

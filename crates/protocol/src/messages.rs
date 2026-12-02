use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::ProtocolError;

/// Maximum credential lifetime enforced by `spec/protocol.md` §3.4.
pub const MAX_CREDENTIAL_TTL_MS: u32 = 5000;

mod bstr16 {
    use serde::de::{Error as DeError, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(bytes: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 16], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Bytes16Visitor;

        impl<'de> Visitor<'de> for Bytes16Visitor {
            type Value = [u8; 16];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 16-byte CBOR byte string")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"16 bytes"))
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                self.visit_bytes(&v)
            }
        }

        deserializer.deserialize_bytes(Bytes16Visitor)
    }
}

/// Pairing QR code JSON payload (`spec/protocol.md` §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingQrPayload {
    pub v: u8,
    pub pc_id: String,
    pub pc_name: String,
    pub pc_pub: String,
    pub token: String,
    pub endpoints: Vec<String>,
    pub exp: u64,
}

/// Validated, decoded fields extracted from `PairingQrPayload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedQrPayload {
    pub pc_id: String,
    pub pc_name: String,
    pub pc_pub: [u8; 32],
    pub token: [u8; 16],
    pub endpoints: Vec<String>,
    pub exp: u64,
}

impl PairingQrPayload {
    /// Builds a v1 `PairingQrPayload` with `base64url-no-pad` encoded public key and token.
    pub fn new(
        pc_id: impl Into<String>,
        pc_name: impl Into<String>,
        pc_pub: &[u8; 32],
        token: &[u8; 16],
        endpoints: Vec<String>,
        exp: u64,
    ) -> Self {
        Self {
            v: 1,
            pc_id: pc_id.into(),
            pc_name: pc_name.into(),
            pc_pub: URL_SAFE_NO_PAD.encode(pc_pub),
            token: URL_SAFE_NO_PAD.encode(token),
            endpoints,
            exp,
        }
    }

    /// Serializes to compact JSON.
    pub fn to_json(&self) -> Result<String, ProtocolError> {
        serde_json::to_string(self).map_err(|e| ProtocolError::InvalidQrPayload(e.to_string()))
    }

    /// Parses from JSON and validates structure (without checking wall-clock expiration).
    pub fn from_json(json: &str) -> Result<Self, ProtocolError> {
        let payload: Self = serde_json::from_str(json)
            .map_err(|e| ProtocolError::InvalidQrPayload(e.to_string()))?;
        payload.validate(None)?;
        Ok(payload)
    }

    /// Decodes the 32-byte X25519 PC public key (`base64url-no-pad`).
    pub fn pc_pub_bytes(&self) -> Result<[u8; 32], ProtocolError> {
        let raw = URL_SAFE_NO_PAD.decode(&self.pc_pub).map_err(|e| {
            ProtocolError::InvalidQrPayload(format!("invalid pc_pub base64url: {e}"))
        })?;
        raw.try_into().map_err(|v: Vec<u8>| {
            ProtocolError::InvalidQrPayload(format!("pc_pub must be 32 bytes, got {}", v.len()))
        })
    }

    /// Decodes the 16-byte pairing token (`base64url-no-pad`).
    pub fn token_bytes(&self) -> Result<[u8; 16], ProtocolError> {
        let raw = URL_SAFE_NO_PAD.decode(&self.token).map_err(|e| {
            ProtocolError::InvalidQrPayload(format!("invalid token base64url: {e}"))
        })?;
        raw.try_into().map_err(|v: Vec<u8>| {
            ProtocolError::InvalidQrPayload(format!("token must be 16 bytes, got {}", v.len()))
        })
    }

    /// Validates all QR payload constraints and optionally checks `now_epoch_secs <= exp`.
    pub fn validate(
        &self,
        now_epoch_secs: Option<u64>,
    ) -> Result<ValidatedQrPayload, ProtocolError> {
        if self.v != 1 {
            return Err(ProtocolError::InvalidQrPayload(format!(
                "unsupported QR version {}",
                self.v
            )));
        }
        let name_len = self.pc_name.chars().count();
        if name_len == 0 || name_len > 64 {
            return Err(ProtocolError::InvalidQrPayload(
                "pc_name must be 1..=64 characters".to_string(),
            ));
        }
        if uuid::Uuid::parse_str(&self.pc_id).is_err() {
            return Err(ProtocolError::InvalidQrPayload(
                "pc_id must be a valid UUID".to_string(),
            ));
        }
        if self.endpoints.is_empty() {
            return Err(ProtocolError::InvalidQrPayload(
                "endpoints must not be empty".to_string(),
            ));
        }
        for ep in &self.endpoints {
            if crate::transport::parse_local_endpoint(ep).is_none() {
                return Err(ProtocolError::InvalidQrPayload(format!(
                    "invalid endpoint socket address: {ep}"
                )));
            }
        }
        if let Some(now) = now_epoch_secs {
            if now > self.exp {
                return Err(ProtocolError::InvalidQrPayload(
                    "pairing QR code has expired".to_string(),
                ));
            }
        }
        Ok(ValidatedQrPayload {
            pc_id: self.pc_id.clone(),
            pc_name: self.pc_name.clone(),
            pc_pub: self.pc_pub_bytes()?,
            token: self.token_bytes()?,
            endpoints: self.endpoints.clone(),
            exp: self.exp,
        })
    }
}

/// Requested credential action inside `FillRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FillAction {
    Login,
    Totp,
}

/// Outcome status inside `FillResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FillStatus {
    Approved,
    Denied,
    NotFound,
    OriginMismatch,
    Expired,
}

/// Credential returned inside an approved `FillResponse`.
///
/// Secrets are zeroized on drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Credential {
    pub username: String,
    pub secret: String,
    pub max_use_ttl_ms: u32,
}

/// CBOR `pair_req` message (`Phone -> PC`, over `Noise_IK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingRequest {
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(with = "bstr16")]
    pub token: [u8; 16],
    pub phone_id: String,
    pub phone_name: String,
}

impl PairingRequest {
    pub fn new(
        token: [u8; 16],
        phone_id: impl Into<String>,
        phone_name: impl Into<String>,
    ) -> Self {
        Self {
            msg_type: "pair_req".to_string(),
            token,
            phone_id: phone_id.into(),
            phone_name: phone_name.into(),
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.msg_type != "pair_req" {
            return Err(ProtocolError::InvalidMessageType {
                expected: "pair_req",
                actual: self.msg_type.clone(),
            });
        }
        Ok(())
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        encode_cbor(self)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let msg: Self = decode_cbor(bytes)?;
        msg.validate()?;
        Ok(msg)
    }
}

/// Intermediate PC message after accepting the authenticated request and token.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PairingReady {
    PairReady,
}

impl PairingReady {
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_cbor(self)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        decode_cbor(bytes)
    }
}

/// Phone's explicit decision on the SAS shown for this Noise session.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PairingConfirmation {
    PairConfirm { confirmed: bool },
}

impl PairingConfirmation {
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_cbor(self)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        decode_cbor(bytes)
    }
}

/// CBOR `pair_res` message (`PC -> Phone`, over `Noise_IK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingResponse {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl PairingResponse {
    pub fn accept() -> Self {
        Self {
            msg_type: "pair_res".to_string(),
            accepted: true,
            error: None,
        }
    }

    pub fn reject(reason: impl Into<String>) -> Self {
        Self {
            msg_type: "pair_res".to_string(),
            accepted: false,
            error: Some(reason.into()),
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.msg_type != "pair_res" {
            return Err(ProtocolError::InvalidMessageType {
                expected: "pair_res",
                actual: self.msg_type.clone(),
            });
        }
        Ok(())
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        encode_cbor(self)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let msg: Self = decode_cbor(bytes)?;
        msg.validate()?;
        Ok(msg)
    }
}

/// CBOR `fill_req` message (`PC -> Phone`, over `Noise_KK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillRequest {
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(with = "bstr16")]
    pub request_id: [u8; 16],
    pub timestamp_ms: u64,
    pub timeout_ms: u32,
    pub origin: String,
    pub top_level_origin: String,
    pub action: FillAction,
}

impl FillRequest {
    pub fn new(
        request_id: [u8; 16],
        timestamp_ms: u64,
        timeout_ms: u32,
        origin: impl Into<String>,
        top_level_origin: impl Into<String>,
        action: FillAction,
    ) -> Self {
        Self {
            msg_type: "fill_req".to_string(),
            request_id,
            timestamp_ms,
            timeout_ms,
            origin: origin.into(),
            top_level_origin: top_level_origin.into(),
            action,
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.msg_type != "fill_req" {
            return Err(ProtocolError::InvalidMessageType {
                expected: "fill_req",
                actual: self.msg_type.clone(),
            });
        }
        Ok(())
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        encode_cbor(self)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let msg: Self = decode_cbor(bytes)?;
        msg.validate()?;
        Ok(msg)
    }
}

/// CBOR `fill_res` message (`Phone -> PC`, over `Noise_KK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct FillResponse {
    #[serde(rename = "type")]
    #[zeroize(skip)]
    pub msg_type: String,
    #[serde(with = "bstr16")]
    #[zeroize(skip)]
    pub request_id: [u8; 16],
    #[zeroize(skip)]
    pub status: FillStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<Credential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub error: Option<String>,
}

impl FillResponse {
    pub fn approved(request_id: [u8; 16], credential: Credential) -> Result<Self, ProtocolError> {
        let msg = Self {
            msg_type: "fill_res".to_string(),
            request_id,
            status: FillStatus::Approved,
            credential: Some(credential),
            error: None,
        };
        msg.validate()?;
        Ok(msg)
    }

    pub fn rejected(
        request_id: [u8; 16],
        status: FillStatus,
        error: Option<String>,
    ) -> Result<Self, ProtocolError> {
        let msg = Self {
            msg_type: "fill_res".to_string(),
            request_id,
            status,
            credential: None,
            error,
        };
        msg.validate()?;
        Ok(msg)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.msg_type != "fill_res" {
            return Err(ProtocolError::InvalidMessageType {
                expected: "fill_res",
                actual: self.msg_type.clone(),
            });
        }
        match self.status {
            FillStatus::Approved => {
                let cred = self.credential.as_ref().ok_or_else(|| {
                    ProtocolError::InvalidFillResponse(
                        "APPROVED status requires credential".to_string(),
                    )
                })?;
                if cred.max_use_ttl_ms > MAX_CREDENTIAL_TTL_MS {
                    return Err(ProtocolError::InvalidCredentialTtl(cred.max_use_ttl_ms));
                }
            }
            _ => {
                if self.credential.is_some() {
                    return Err(ProtocolError::InvalidFillResponse(
                        "non-APPROVED status must not carry credential".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        encode_cbor(self)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let msg: Self = decode_cbor(bytes)?;
        msg.validate()?;
        Ok(msg)
    }
}

fn encode_cbor<T: Serialize>(val: &T) -> Result<Vec<u8>, ProtocolError> {
    let mut buf = Vec::new();
    ciborium::into_writer(val, &mut buf).map_err(|e| ProtocolError::CborEncode(e.to_string()))?;
    Ok(buf)
}

fn decode_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ProtocolError> {
    ciborium::from_reader(bytes).map_err(|e| ProtocolError::CborDecode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::Value;

    #[test]
    fn qr_payload_roundtrip_and_validation() {
        let pc_pub = [0x11u8; 32];
        let token = [0x22u8; 16];
        let qr = PairingQrPayload::new(
            "550e8400-e29b-41d4-a716-446655440000",
            "Work-Laptop",
            &pc_pub,
            &token,
            vec!["192.168.1.24:54321".to_string()],
            1_796_194_800,
        );
        assert!(!qr.pc_pub.contains('='));
        assert!(!qr.token.contains('='));
        let json = qr.to_json().unwrap();
        let parsed = PairingQrPayload::from_json(&json).unwrap();
        let validated = parsed.validate(Some(1_796_194_700)).unwrap();
        assert_eq!(validated.pc_pub, pc_pub);
        assert_eq!(validated.token, token);

        assert!(parsed.validate(Some(1_796_194_801)).is_err());
    }

    #[test]
    fn cbor_uses_text_keys_and_bstr16() {
        let req = FillRequest::new(
            [0xABu8; 16],
            1_700_000_000_000,
            30_000,
            "https://example.com",
            "https://example.com",
            FillAction::Login,
        );
        let bytes = req.to_cbor().unwrap();
        let val: Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let map = val.into_map().unwrap();
        assert!(map.iter().all(|(k, _)| k.is_text()));
        let (_, req_id_val) = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("request_id"))
            .unwrap();
        assert_eq!(req_id_val.as_bytes().unwrap(), &[0xABu8; 16]);

        let decoded = FillRequest::from_cbor(&bytes).unwrap();
        assert_eq!(decoded, req);
    }

    #[test]
    fn fill_response_enforces_ttl_and_credential_invariants() {
        let bad_ttl = FillResponse {
            msg_type: "fill_res".to_string(),
            request_id: [1u8; 16],
            status: FillStatus::Approved,
            credential: Some(Credential {
                username: "alice".to_string(),
                secret: "s3cr3t".to_string(),
                max_use_ttl_ms: 5001,
            }),
            error: None,
        };
        assert!(matches!(
            bad_ttl.to_cbor(),
            Err(ProtocolError::InvalidCredentialTtl(5001))
        ));

        let leaked_cred = FillResponse {
            msg_type: "fill_res".to_string(),
            request_id: [1u8; 16],
            status: FillStatus::Denied,
            credential: Some(Credential {
                username: "alice".to_string(),
                secret: "s3cr3t".to_string(),
                max_use_ttl_ms: 5000,
            }),
            error: None,
        };
        assert!(matches!(
            leaked_cred.to_cbor(),
            Err(ProtocolError::InvalidFillResponse(_))
        ));
    }
}

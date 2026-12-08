use std::collections::HashSet;

use localpass_core::cbor::{decode_cbor_with_limits, encode_cbor, VAULT_CBOR_LIMITS};
use localpass_vault::{PasswordHistory, VaultError};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub fn validate_entry_id(id: &str) -> Result<(), VaultError> {
    let count = id.chars().count();
    if !(1..=128).contains(&count) || id.chars().any(char::is_control) {
        return Err(VaultError::InvalidVaultFormat(
            "Invalid vault entry ID".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_native_binding(
    package_name: &Option<String>,
    signers: &Option<Vec<String>>,
) -> Result<Option<(String, Vec<String>)>, VaultError> {
    match (package_name, signers) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => Err(VaultError::InvalidVaultFormat(
            "Incomplete native app binding in vault index".to_string(),
        )),
        (Some(pkg), Some(sigs)) => {
            if pkg.trim().is_empty() || sigs.is_empty() {
                return Err(VaultError::InvalidVaultFormat(
                    "Invalid native app binding in vault index".to_string(),
                ));
            }
            for sig in sigs {
                if sig.len() != 64 || !sig.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Err(VaultError::InvalidVaultFormat(
                        "Invalid signer SHA-256 digest in native app binding".to_string(),
                    ));
                }
            }
            let mut deduped: Vec<String> = sigs.clone();
            deduped.sort();
            deduped.dedup();
            Ok(Some((pkg.clone(), deduped)))
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AndroidStoredEntry {
    pub entry_id: String,
    pub origin: String,
    pub allow_subdomains: bool,
    pub username: String,
    pub has_totp: bool,
    pub created_at: u64,
    pub updated_at: u64,
    pub native_package: Option<String>,
    pub native_signers: Option<Vec<String>>,
    pub encrypted_secret: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAndroidIndexEntry {
    entry_id: String,
    origin: String,
    allow_subdomains: bool,
    username: String,
    #[serde(default)]
    has_totp: bool,
    created_at: u64,
    updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native_package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native_signers: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_bytes_serde"
    )]
    encrypted_secret: Option<Vec<u8>>,
}

mod optional_bytes_serde {
    use serde::de::{Error as DeError, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(b) => serializer.serialize_bytes(b),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptBytesVisitor;
        impl<'de> Visitor<'de> for OptBytesVisitor {
            type Value = Option<Vec<u8>>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an optional CBOR byte string")
            }
            fn visit_none<E: DeError>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_unit<E: DeError>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                struct BytesVisitor;
                impl<'de> Visitor<'de> for BytesVisitor {
                    type Value = Vec<u8>;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a CBOR byte string")
                    }
                    fn visit_bytes<E: DeError>(self, v: &[u8]) -> Result<Self::Value, E> {
                        Ok(v.to_vec())
                    }
                    fn visit_byte_buf<E: DeError>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                        Ok(v)
                    }
                }
                d.deserialize_byte_buf(BytesVisitor).map(Some)
            }
        }
        deserializer.deserialize_option(OptBytesVisitor)
    }
}

pub fn encode_android_index(
    entries: &[AndroidStoredEntry],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut seen_ids = HashSet::with_capacity(entries.len());
    let mut raw_entries = Vec::with_capacity(entries.len());
    for entry in entries {
        validate_entry_id(&entry.entry_id)?;
        if !seen_ids.insert(entry.entry_id.as_str()) {
            return Err(VaultError::InvalidVaultFormat(
                "Duplicate vault entry ID".to_string(),
            ));
        }
        let binding = validate_native_binding(&entry.native_package, &entry.native_signers)?;
        let Some(encrypted_secret) = entry.encrypted_secret.clone() else {
            return Err(VaultError::InvalidVaultFormat(
                "Missing encrypted_secret in vault index entry".to_string(),
            ));
        };
        let (native_package, native_signers) = match binding {
            Some((pkg, sigs)) => (Some(pkg), Some(sigs)),
            None => (None, None),
        };
        raw_entries.push(RawAndroidIndexEntry {
            entry_id: entry.entry_id.clone(),
            origin: entry.origin.clone(),
            allow_subdomains: entry.allow_subdomains,
            username: entry.username.clone(),
            has_totp: entry.has_totp,
            created_at: entry.created_at,
            updated_at: entry.updated_at,
            native_package,
            native_signers,
            encrypted_secret: Some(encrypted_secret),
        });
    }
    let encoded = encode_cbor(&raw_entries).map_err(|e| VaultError::Cbor(e.to_string()))?;
    Ok(Zeroizing::new(encoded))
}

pub fn decode_android_index(
    bytes: &[u8],
    legacy: bool,
) -> Result<Vec<AndroidStoredEntry>, VaultError> {
    let raw_entries: Vec<RawAndroidIndexEntry> = decode_cbor_with_limits(bytes, VAULT_CBOR_LIMITS)?;
    let mut seen_ids = HashSet::with_capacity(raw_entries.len());
    let mut out = Vec::with_capacity(raw_entries.len());
    for raw in raw_entries {
        validate_entry_id(&raw.entry_id)?;
        if !seen_ids.insert(raw.entry_id.clone()) {
            return Err(VaultError::InvalidVaultFormat(
                "Duplicate vault entry ID".to_string(),
            ));
        }
        let binding = validate_native_binding(&raw.native_package, &raw.native_signers)?;
        if !legacy && raw.encrypted_secret.is_none() {
            return Err(VaultError::InvalidVaultFormat(
                "Missing encrypted_secret in vault index".to_string(),
            ));
        }
        let (native_package, native_signers) = match binding {
            Some((pkg, sigs)) => (Some(pkg), Some(sigs)),
            None => (None, None),
        };
        out.push(AndroidStoredEntry {
            entry_id: raw.entry_id,
            origin: raw.origin,
            allow_subdomains: raw.allow_subdomains,
            username: raw.username,
            has_totp: raw.has_totp,
            created_at: raw.created_at,
            updated_at: raw.updated_at,
            native_package,
            native_signers,
            encrypted_secret: raw.encrypted_secret,
        });
    }
    Ok(out)
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawAndroidEntrySecret {
    username: String,
    secret: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_bytes_serde"
    )]
    password_history: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totp_secret: Option<String>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecodedAndroidEntrySecret {
    pub username: String,
    pub secret: String,
    pub totp_secret: Option<String>,
    pub history: PasswordHistory,
}

pub fn encode_android_entry_secret(
    username: &str,
    secret: &str,
    totp_secret: Option<&str>,
    history: &PasswordHistory,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let history_bytes = if history.is_empty() {
        None
    } else {
        Some(history.encode()?.to_vec())
    };
    let payload = RawAndroidEntrySecret {
        username: username.to_string(),
        secret: secret.to_string(),
        password_history: history_bytes,
        totp_secret: totp_secret.map(str::to_string),
    };
    let mut out = Zeroizing::new(Vec::new());
    ciborium::into_writer(&payload, &mut *out).map_err(|e| VaultError::Cbor(e.to_string()))?;
    Ok(out)
}

pub fn decode_android_entry_secret(
    bytes: &[u8],
    include_history: bool,
) -> Result<DecodedAndroidEntrySecret, VaultError> {
    let mut payload: RawAndroidEntrySecret = decode_cbor_with_limits(bytes, VAULT_CBOR_LIMITS)?;
    let history = if include_history {
        match payload.password_history.take() {
            Some(raw) => {
                let raw = Zeroizing::new(raw);
                PasswordHistory::decode(&raw)?
            }
            None => PasswordHistory::default(),
        }
    } else {
        PasswordHistory::default()
    };
    Ok(DecodedAndroidEntrySecret {
        username: std::mem::take(&mut payload.username),
        secret: std::mem::take(&mut payload.secret),
        totp_secret: payload.totp_secret.take(),
        history,
    })
}

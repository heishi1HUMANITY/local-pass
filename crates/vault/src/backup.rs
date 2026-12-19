use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use blake2::{Blake2s256, Digest};
use data_encoding::BASE32_NOPAD;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;
use crate::vault::VaultSnapshot;
use localpass_core::cbor::{decode_cbor_with_limits, BACKUP_HEADER_CBOR_LIMITS, VAULT_CBOR_LIMITS};
use localpass_core::ct_eq;

/// Backup file magic bytes (`spec/protocol.md` §7.2).
pub const BACKUP_MAGIC: &[u8; 6] = b"LPBK\x01\x00";
/// Backup format version.
pub const BACKUP_VERSION: u32 = 1;
/// Argon2id memory cost in KiB (64 MiB).
pub const BACKUP_ARGON2_M_KIB: u32 = 65536;
/// Argon2id time cost (iterations).
pub const BACKUP_ARGON2_T: u32 = 3;
/// Argon2id parallelism.
pub const BACKUP_ARGON2_P: u32 = 1;
/// HKDF-SHA256 info string for backup KEK derivation.
pub const BACKUP_HKDF_INFO: &[u8] = b"localpass-backup-v1";

const RFC4648_BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

mod bstr_fixed {
    use serde::de::{Error as DeError, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize_16<S>(bytes: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize_16<'de, D>(deserializer: D) -> Result<[u8; 16], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V16;
        impl<'de> Visitor<'de> for V16 {
            type Value = [u8; 16];
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 16-byte CBOR byte string")
            }
            fn visit_bytes<E: DeError>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"16 bytes"))
            }
            fn visit_byte_buf<E: DeError>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                self.visit_bytes(&v)
            }
        }
        deserializer.deserialize_bytes(V16)
    }

    pub fn serialize_12<S>(bytes: &[u8; 12], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize_12<'de, D>(deserializer: D) -> Result<[u8; 12], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V12;
        impl<'de> Visitor<'de> for V12 {
            type Value = [u8; 12];
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 12-byte CBOR byte string")
            }
            fn visit_bytes<E: DeError>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"12 bytes"))
            }
            fn visit_byte_buf<E: DeError>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                self.visit_bytes(&v)
            }
        }
        deserializer.deserialize_bytes(V12)
    }
}

/// 256-bit offline backup Recovery Key with 56-character Base32 + 20-bit BLAKE2s checksum encoding.
///
/// Key material is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey {
    bytes: [u8; 32],
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryKey")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl RecoveryKey {
    /// Generates a fresh 256-bit CSPRNG Recovery Key.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Constructs a `RecoveryKey` from raw 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Returns the raw 32-byte key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Computes the 4-character (20-bit) BLAKE2s256 checksum suffix per `spec/protocol.md` §7.1.
    pub fn checksum_chars(&self) -> String {
        compute_checksum_chars(&self.bytes)
    }

    /// Encodes the Recovery Key as 56 uppercase Base32 chars grouped as `XXXX-XXXX-...` (14 groups of 4).
    pub fn to_formatted_string(&self) -> String {
        let key_b32 = BASE32_NOPAD.encode(&self.bytes);
        debug_assert_eq!(key_b32.len(), 52);
        let csum = compute_checksum_chars(&self.bytes);
        debug_assert_eq!(csum.len(), 4);
        let full = format!("{key_b32}{csum}");
        full.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).expect("valid ASCII"))
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Parses and checksum-verifies a formatted Recovery Key (`-` and whitespace ignored, case-insensitive).
    pub fn from_formatted_str(input: &str) -> Result<Self, VaultError> {
        let cleaned = Zeroizing::new(
            input
                .chars()
                .filter(|c| !c.is_ascii_whitespace() && *c != '-')
                .map(|c| c.to_ascii_uppercase())
                .collect::<String>(),
        );

        if !cleaned.is_ascii() || cleaned.len() != 56 {
            return Err(VaultError::InvalidRecoveryKey(format!(
                "expected 56 ASCII Base32 characters, got {} bytes",
                cleaned.len()
            )));
        }

        let (key_part, csum_part) = cleaned.split_at(52);
        let decoded =
            Zeroizing::new(BASE32_NOPAD.decode(key_part.as_bytes()).map_err(|e| {
                VaultError::InvalidRecoveryKey(format!("Base32 decode failed: {e}"))
            })?);
        let bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
            VaultError::InvalidRecoveryKey("decoded key must be 32 bytes".to_string())
        })?;

        let expected_csum = Zeroizing::new(compute_checksum_chars(&bytes));
        if !ct_eq(csum_part.as_bytes(), expected_csum.as_bytes()) {
            return Err(VaultError::InvalidRecoveryKey(
                "recovery key checksum mismatch".to_string(),
            ));
        }

        Ok(Self { bytes })
    }
}

fn compute_checksum_chars(key: &[u8; 32]) -> String {
    let mut hasher = Blake2s256::new();
    hasher.update(key);
    let d = hasher.finalize();
    let val20: u32 = ((d[0] as u32) << 12) | ((d[1] as u32) << 4) | ((d[2] as u32) >> 4);
    let idx0 = ((val20 >> 15) & 31) as usize;
    let idx1 = ((val20 >> 10) & 31) as usize;
    let idx2 = ((val20 >> 5) & 31) as usize;
    let idx3 = (val20 & 31) as usize;
    String::from_utf8(vec![
        RFC4648_BASE32_ALPHABET[idx0],
        RFC4648_BASE32_ALPHABET[idx1],
        RFC4648_BASE32_ALPHABET[idx2],
        RFC4648_BASE32_ALPHABET[idx3],
    ])
    .expect("ASCII Base32 alphabet")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupHeader {
    v: u32,
    kdf: String,
    m_kib: u32,
    t: u32,
    p: u32,
    #[serde(
        serialize_with = "bstr_fixed::serialize_16",
        deserialize_with = "bstr_fixed::deserialize_16"
    )]
    salt: [u8; 16],
    #[serde(
        serialize_with = "bstr_fixed::serialize_12",
        deserialize_with = "bstr_fixed::deserialize_12"
    )]
    nonce: [u8; 12],
    has_passphrase: bool,
}

/// Offline `LPBK\x01\x00` encrypted backup exporter and restorer (`spec/protocol.md` §7.2).
pub const MAX_BACKUP_HEADER_BYTES: usize = 4096;

pub struct OfflineBackup;

impl OfflineBackup {
    /// Exports `snapshot` encrypted under `recovery_key` and optional `passphrase` using CSPRNG salt and nonce.
    pub fn export(
        snapshot: &VaultSnapshot,
        recovery_key: &RecoveryKey,
        passphrase: Option<&str>,
    ) -> Result<Vec<u8>, VaultError> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        Self::export_deterministic(snapshot, recovery_key, passphrase, salt, nonce)
    }

    /// Deterministic export using explicit `salt` and `nonce` (for reproducible test vectors).
    pub fn export_deterministic(
        snapshot: &VaultSnapshot,
        recovery_key: &RecoveryKey,
        passphrase: Option<&str>,
        salt: [u8; 16],
        nonce: [u8; 12],
    ) -> Result<Vec<u8>, VaultError> {
        let passphrase = passphrase.filter(|value| !value.is_empty());
        let has_passphrase = passphrase.is_some();
        let header = BackupHeader {
            v: BACKUP_VERSION,
            kdf: "argon2id".to_string(),
            m_kib: BACKUP_ARGON2_M_KIB,
            t: BACKUP_ARGON2_T,
            p: BACKUP_ARGON2_P,
            salt,
            nonce,
            has_passphrase,
        };

        let mut header_cbor = Vec::new();
        ciborium::into_writer(&header, &mut header_cbor)
            .map_err(|e| VaultError::Cbor(e.to_string()))?;
        if header_cbor.len() > MAX_BACKUP_HEADER_BYTES {
            return Err(VaultError::InvalidBackupFormat("header too large".into()));
        }
        let header_len_be = u32::try_from(header_cbor.len())
            .map_err(|_| VaultError::InvalidBackupFormat("header too large".into()))?
            .to_be_bytes();

        let mut aad = Vec::with_capacity(6 + 4 + header_cbor.len());
        aad.extend_from_slice(BACKUP_MAGIC);
        aad.extend_from_slice(&header_len_be);
        aad.extend_from_slice(&header_cbor);

        let backup_kek = derive_backup_kek(recovery_key, passphrase, &header)?;

        let mut snapshot_cbor = Zeroizing::new(Vec::new());
        ciborium::into_writer(snapshot, &mut *snapshot_cbor)
            .map_err(|e| VaultError::Cbor(e.to_string()))?;

        let cipher = Aes256Gcm::new_from_slice(&*backup_kek).map_err(|_| VaultError::Crypto)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &snapshot_cbor,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::Crypto)?;

        let mut out = Vec::with_capacity(aad.len() + ciphertext.len());
        out.extend_from_slice(&aad);
        out.extend_from_slice(&ciphertext);
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::BackupExported {
                entry_count: snapshot.entries.len(),
            },
        );
        Ok(out)
    }

    /// Verifies and decrypts an `LPBK\x01\x00` backup blob into a `VaultSnapshot`.
    pub fn restore(
        data: &[u8],
        recovery_key: &RecoveryKey,
        passphrase: Option<&str>,
    ) -> Result<VaultSnapshot, VaultError> {
        let res = (|| -> Result<VaultSnapshot, VaultError> {
            let passphrase = passphrase.filter(|value| !value.is_empty());
            if data.len() < 10 {
                return Err(VaultError::InvalidBackupFormat(
                    "backup shorter than 10-byte prefix".to_string(),
                ));
            }
            if &data[..6] != BACKUP_MAGIC {
                return Err(VaultError::InvalidBackupFormat(
                    "invalid LPBK magic header".to_string(),
                ));
            }
            let header_len = u32::from_be_bytes([data[6], data[7], data[8], data[9]]) as usize;
            if !(1..=MAX_BACKUP_HEADER_BYTES).contains(&header_len)
                || data.len() < 10 + header_len + 16
            {
                return Err(VaultError::InvalidBackupFormat(
                    "invalid or truncated header length".to_string(),
                ));
            }

            let (aad, ciphertext) = data.split_at(10 + header_len);
            let header_cbor = &aad[10..];
            let header: BackupHeader =
                decode_cbor_with_limits(header_cbor, BACKUP_HEADER_CBOR_LIMITS)?;

            if header.v != BACKUP_VERSION {
                return Err(VaultError::InvalidBackupFormat(format!(
                    "unsupported backup version {}",
                    header.v
                )));
            }
            if header.kdf != "argon2id"
                || header.m_kib != BACKUP_ARGON2_M_KIB
                || header.t != BACKUP_ARGON2_T
                || header.p != BACKUP_ARGON2_P
            {
                return Err(VaultError::InvalidBackupFormat(
                    "unexpected KDF parameters in backup header".to_string(),
                ));
            }
            if header.has_passphrase && passphrase.is_none() {
                return Err(VaultError::PassphraseRequired);
            }
            if !header.has_passphrase && passphrase.is_some() {
                return Err(VaultError::UnexpectedPassphrase);
            }

            let backup_kek = derive_backup_kek(recovery_key, passphrase, &header)?;
            let cipher = Aes256Gcm::new_from_slice(&*backup_kek).map_err(|_| VaultError::Crypto)?;
            let plaintext = Zeroizing::new(
                cipher
                    .decrypt(
                        Nonce::from_slice(&header.nonce),
                        Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|_| VaultError::Crypto)?,
            );

            let snapshot: VaultSnapshot =
                decode_cbor_with_limits(plaintext.as_slice(), VAULT_CBOR_LIMITS)?;
            if snapshot.v != BACKUP_VERSION {
                return Err(VaultError::InvalidBackupFormat(format!(
                    "unsupported snapshot version {}",
                    snapshot.v
                )));
            }
            Ok(snapshot)
        })();
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::BackupRestored {
                ok: res.is_ok(),
                entry_count: res.as_ref().map_or(0, |s| s.entries.len()),
            },
        );
        res
    }
}

fn derive_backup_kek(
    recovery_key: &RecoveryKey,
    passphrase: Option<&str>,
    header: &BackupHeader,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut pass_key = Zeroizing::new([0u8; 32]);
    if header.has_passphrase {
        let pass = passphrase.ok_or(VaultError::PassphraseRequired)?;
        let params = Params::new(header.m_kib, header.t, header.p, Some(32))
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        argon2
            .hash_password_into(pass.as_bytes(), &header.salt, &mut *pass_key)
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
    }

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(recovery_key.as_bytes());
    ikm[32..].copy_from_slice(&*pass_key);

    let hk = Hkdf::<Sha256>::new(Some(&header.salt), &*ikm);
    let mut backup_kek = Zeroizing::new([0u8; 32]);
    hk.expand(BACKUP_HKDF_INFO, &mut *backup_kek)
        .expect("32 bytes is valid HKDF-SHA256 output length");
    Ok(backup_kek)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::BackupVaultEntry;

    #[test]
    fn recovery_key_encoding_and_checksum_validation() {
        let rk = RecoveryKey::from_bytes([0x5Au8; 32]);
        let formatted = rk.to_formatted_string();
        let groups: Vec<&str> = formatted.split('-').collect();
        assert_eq!(groups.len(), 14);
        assert!(groups.iter().all(|g| g.len() == 4));

        // Case-insensitive and whitespace/hyphen tolerant parsing
        let parsed = RecoveryKey::from_formatted_str(&formatted.to_lowercase()).unwrap();
        assert_eq!(parsed.as_bytes(), rk.as_bytes());

        // Corrupting any character must fail checksum
        let mut chars: Vec<char> = formatted.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let corrupted: String = chars.into_iter().collect();
        assert!(matches!(
            RecoveryKey::from_formatted_str(&corrupted),
            Err(VaultError::InvalidRecoveryKey(_))
        ));

        // Multibyte UTF-8 of exact byte-length 56 (14 x 4-byte emoji) must not panic
        let multibyte_56 = "\u{1F511}".repeat(14);
        assert_eq!(multibyte_56.len(), 56);
        assert!(matches!(
            RecoveryKey::from_formatted_str(&multibyte_56),
            Err(VaultError::InvalidRecoveryKey(_))
        ));
    }

    #[test]
    fn lpbk_backup_export_restore_with_and_without_passphrase() {
        let rk = RecoveryKey::generate();
        let snapshot = VaultSnapshot {
            v: 1,
            created_at: 1_700_000_000,
            entries: vec![BackupVaultEntry {
                entry_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
                origin: "https://example.com".to_string(),
                allow_subdomains: false,
                username: "alice".to_string(),
                secret: "p@ssw0rd!".to_string(),
                totp_secret: None,
                created_at: 1_700_000_000,
                updated_at: 1_700_000_000,
            }],
        };

        // Without passphrase
        let blob = OfflineBackup::export(&snapshot, &rk, None).unwrap();
        assert_eq!(&blob[..6], BACKUP_MAGIC);
        let restored = OfflineBackup::restore(&blob, &rk, None).unwrap();
        assert_eq!(restored, snapshot);

        // With passphrase
        let blob_pw = OfflineBackup::export(&snapshot, &rk, Some("correct-horse")).unwrap();
        assert!(matches!(
            OfflineBackup::restore(&blob_pw, &rk, None),
            Err(VaultError::PassphraseRequired)
        ));
        assert!(OfflineBackup::restore(&blob_pw, &rk, Some("wrong-horse")).is_err());
        let restored_pw = OfflineBackup::restore(&blob_pw, &rk, Some("correct-horse")).unwrap();
        assert_eq!(restored_pw, snapshot);

        // Tamper header/AAD or ciphertext must fail AEAD
        let mut tampered = blob_pw.clone();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x01;
        assert!(OfflineBackup::restore(&tampered, &rk, Some("correct-horse")).is_err());
    }

    #[test]
    fn mutation_regression_backup_header_validation_debug_and_visitors() {
        use serde::de::value::{Error as ValueDeError, U32Deserializer};
        use serde::de::{Deserializer, Visitor};

        struct OwnedBytesDe(Vec<u8>);
        impl<'de> Deserializer<'de> for OwnedBytesDe {
            type Error = ValueDeError;
            fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                visitor.visit_byte_buf(self.0)
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }
        }

        // Exercise bstr_fixed visit_byte_buf and expecting() error messages
        let b16 = [0xABu8; 16];
        assert_eq!(
            bstr_fixed::deserialize_16(OwnedBytesDe(b16.to_vec())).unwrap(),
            b16
        );
        let b12 = [0xCDu8; 12];
        assert_eq!(
            bstr_fixed::deserialize_12(OwnedBytesDe(b12.to_vec())).unwrap(),
            b12
        );
        let err16 = bstr_fixed::deserialize_16(U32Deserializer::<ValueDeError>::new(42))
            .unwrap_err()
            .to_string();
        assert!(err16.contains("16-byte"), "unexpected err16: {err16}");
        let err12 = bstr_fixed::deserialize_12(U32Deserializer::<ValueDeError>::new(42))
            .unwrap_err()
            .to_string();
        assert!(err12.contains("12-byte"), "unexpected err12: {err12}");

        // RecoveryKey Debug redaction and ASCII wrong-length rejection
        let rk = RecoveryKey::from_bytes([0x5Au8; 32]);
        let rk_dbg = format!("{rk:?}");
        assert!(rk_dbg.contains("RecoveryKey"));
        assert!(rk_dbg.contains("[REDACTED]"));
        assert!(!rk_dbg.contains(&rk.to_formatted_string()));
        assert!(matches!(
            RecoveryKey::from_formatted_str("AAAA-BBBB"),
            Err(VaultError::InvalidRecoveryKey(_))
        ));

        // OfflineBackup::restore 10-byte prefix boundary (9 vs exact 10)
        let err_short = OfflineBackup::restore(&[0u8; 9], &rk, None).unwrap_err();
        assert!(matches!(
            err_short,
            VaultError::InvalidBackupFormat(ref msg) if msg.contains("shorter than 10-byte prefix")
        ));
        let mut exact_10 = Vec::from(*BACKUP_MAGIC);
        exact_10.extend_from_slice(&1u32.to_be_bytes());
        assert_eq!(exact_10.len(), 10);
        let err_10 = OfflineBackup::restore(&exact_10, &rk, None).unwrap_err();
        assert!(matches!(
            err_10,
            VaultError::InvalidBackupFormat(ref msg) if msg.contains("invalid or truncated header length")
        ));

        // Header length bounds: 0, MAX+1 with sufficient total length, and ciphertext truncation (15 vs 16 bytes)
        let mut zero_hdr = Vec::from(*BACKUP_MAGIC);
        zero_hdr.extend_from_slice(&0u32.to_be_bytes());
        zero_hdr.extend_from_slice(&[0u8; 32]);
        assert!(matches!(
            OfflineBackup::restore(&zero_hdr, &rk, None),
            Err(VaultError::InvalidBackupFormat(_))
        ));

        let mut oversize_hdr = Vec::from(*BACKUP_MAGIC);
        oversize_hdr.extend_from_slice(&((MAX_BACKUP_HEADER_BYTES as u32) + 1).to_be_bytes());
        oversize_hdr.extend_from_slice(&vec![0u8; MAX_BACKUP_HEADER_BYTES + 1 + 16]);
        assert!(matches!(
            OfflineBackup::restore(&oversize_hdr, &rk, None),
            Err(VaultError::InvalidBackupFormat(_))
        ));

        let valid_header = BackupHeader {
            v: BACKUP_VERSION,
            kdf: "argon2id".to_string(),
            m_kib: BACKUP_ARGON2_M_KIB,
            t: BACKUP_ARGON2_T,
            p: BACKUP_ARGON2_P,
            salt: [0x11u8; 16],
            nonce: [0x22u8; 12],
            has_passphrase: false,
        };
        let pack_header = |hdr: &BackupHeader, ct_len: usize| -> Vec<u8> {
            let mut hdr_cbor = Vec::new();
            ciborium::into_writer(hdr, &mut hdr_cbor).unwrap();
            let mut out = Vec::from(*BACKUP_MAGIC);
            out.extend_from_slice(&(hdr_cbor.len() as u32).to_be_bytes());
            out.extend_from_slice(&hdr_cbor);
            out.extend_from_slice(&vec![0u8; ct_len]);
            out
        };

        // 15 bytes ciphertext (< 16-byte GCM tag) fails header/length check; exact 16 bytes reaches AEAD Crypto error
        assert!(matches!(
            OfflineBackup::restore(&pack_header(&valid_header, 15), &rk, None),
            Err(VaultError::InvalidBackupFormat(ref msg)) if msg.contains("invalid or truncated header length")
        ));
        assert!(matches!(
            OfflineBackup::restore(&pack_header(&valid_header, 16), &rk, None),
            Err(VaultError::Crypto)
        ));

        // Individual KDF parameter tampering must each be rejected before decryption
        let mut bad_kdf = valid_header.clone();
        bad_kdf.kdf = "pbkdf2".to_string();
        assert!(matches!(
            OfflineBackup::restore(&pack_header(&bad_kdf, 16), &rk, None),
            Err(VaultError::InvalidBackupFormat(ref msg)) if msg.contains("unexpected KDF")
        ));

        let mut bad_m = valid_header.clone();
        bad_m.m_kib = BACKUP_ARGON2_M_KIB / 2;
        assert!(matches!(
            OfflineBackup::restore(&pack_header(&bad_m, 16), &rk, None),
            Err(VaultError::InvalidBackupFormat(ref msg)) if msg.contains("unexpected KDF")
        ));

        let mut bad_t = valid_header.clone();
        bad_t.t = BACKUP_ARGON2_T - 1;
        assert!(matches!(
            OfflineBackup::restore(&pack_header(&bad_t, 16), &rk, None),
            Err(VaultError::InvalidBackupFormat(ref msg)) if msg.contains("unexpected KDF")
        ));

        let mut bad_p = valid_header;
        bad_p.p = BACKUP_ARGON2_P + 1;
        assert!(matches!(
            OfflineBackup::restore(&pack_header(&bad_p, 16), &rk, None),
            Err(VaultError::InvalidBackupFormat(ref msg)) if msg.contains("unexpected KDF")
        ));
    }
}

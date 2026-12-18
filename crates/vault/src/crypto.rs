use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::VaultError;

/// HKDF-SHA256 salt for LocalPass vault key derivation (`spec/protocol.md` §6).
pub const VAULT_HKDF_SALT: &[u8] = b"localpass-vault-v1";
/// HKDF info label for deriving the encrypted vault index key.
pub const VAULT_INDEX_INFO: &[u8] = b"__index__";
/// AAD string for authenticating the encrypted vault index.
pub const VAULT_INDEX_AAD: &[u8] = b"localpass-vault-index-v1";

/// Trait abstracting hardware/OS-backed or software-backed wrapping of the 256-bit DEK.
///
/// Wrapped format: `iv(12) || ciphertext_with_tag` (`spec/protocol.md` §6).
pub trait DeviceKeyWrapper: Send + Sync {
    fn wrap_dek(&self, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError>;
    fn unwrap_dek(&self, wrapped: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError>;
}

/// Software-backed `DeviceKeyWrapper` using AES-256-GCM for `phone-sim` and automated tests.
#[derive(Clone)]
pub struct LocalSoftwareKeyWrapper {
    kek: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for LocalSoftwareKeyWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSoftwareKeyWrapper")
            .field("kek", &"[REDACTED]")
            .finish()
    }
}

impl LocalSoftwareKeyWrapper {
    /// Generates a random 256-bit software KEK.
    pub fn generate() -> Self {
        let mut kek = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *kek);
        Self { kek }
    }

    /// Creates a wrapper from an existing 256-bit KEK.
    pub fn from_key(kek: [u8; 32]) -> Self {
        Self {
            kek: Zeroizing::new(kek),
        }
    }

    /// Loads a 32-byte KEK from `path`, or generates and persists a new one if absent.
    pub fn from_or_create_key_file(path: impl AsRef<Path>) -> Result<Self, VaultError> {
        let path = path.as_ref();
        if path.exists() {
            let bytes = Zeroizing::new(std::fs::read(path)?);
            let key: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::InvalidVaultFormat("KEK file must be 32 bytes".into()))?;
            Ok(Self::from_key(key))
        } else {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            let wrapper = Self::generate();
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                file.write_all(wrapper.kek.as_slice())?;
                file.sync_all()?;
            }
            #[cfg(not(unix))]
            std::fs::write(path, wrapper.kek.as_slice())?;
            Ok(wrapper)
        }
    }

    /// Returns the raw 32-byte KEK.
    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.kek
    }
}

impl DeviceKeyWrapper for LocalSoftwareKeyWrapper {
    fn wrap_dek(&self, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
        let mut iv = [0u8; 12];
        OsRng.fill_bytes(&mut iv);
        let cipher = Aes256Gcm::new_from_slice(&*self.kek).map_err(|_| VaultError::Crypto)?;
        let ct = cipher
            .encrypt(Nonce::from_slice(&iv), dek.as_slice())
            .map_err(|_| VaultError::Crypto)?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn unwrap_dek(&self, wrapped: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        // iv(12) + 32-byte DEK + 16-byte GCM tag = 60 bytes minimum
        if wrapped.len() != 12 + 32 + 16 {
            return Err(VaultError::InvalidWrappedDek);
        }
        let (iv, ct) = wrapped.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&*self.kek).map_err(|_| VaultError::Crypto)?;
        let pt = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(iv), ct)
                .map_err(|_| VaultError::Crypto)?,
        );
        let arr: [u8; 32] = pt
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::InvalidWrappedDek)?;
        Ok(Zeroizing::new(arr))
    }
}

/// Derives the 256-bit per-entry key using `HKDF-SHA256(dek, b"localpass-vault-v1", entry_id)`.
pub fn derive_entry_key(dek: &[u8; 32], entry_id: &str) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(VAULT_HKDF_SALT), dek);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(entry_id.as_bytes(), &mut *out)
        .expect("32 bytes is valid HKDF-SHA256 output length");
    out
}

/// Derives the 256-bit index encryption key using `HKDF-SHA256(dek, b"localpass-vault-v1", b"__index__")`.
pub fn derive_index_key(dek: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(VAULT_HKDF_SALT), dek);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(VAULT_INDEX_INFO, &mut *out)
        .expect("32 bytes is valid HKDF-SHA256 output length");
    out
}

/// Builds the canonical entry AAD bytes: `"{entry_id}|{canonical_origin}|v1"`.
pub fn entry_aad(entry_id: &str, canonical_origin: &str) -> Vec<u8> {
    format!("{entry_id}|{canonical_origin}|v1").into_bytes()
}

/// Encrypts a per-entry secret payload with AES-256-GCM using `derive_entry_key` and `entry_aad`.
pub fn encrypt_entry_payload(
    dek: &[u8; 32],
    entry_id: &str,
    canonical_origin: &str,
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let key = derive_entry_key(dek, entry_id);
    let aad = entry_aad(entry_id, canonical_origin);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| VaultError::Crypto)?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Crypto)
}

/// Decrypts a per-entry secret payload with AES-256-GCM verifying `entry_aad`.
pub fn decrypt_entry_payload(
    dek: &[u8; 32],
    entry_id: &str,
    canonical_origin: &str,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let key = derive_entry_key(dek, entry_id);
    let aad = entry_aad(entry_id, canonical_origin);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| VaultError::Crypto)?;
    let pt = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Crypto)?;
    Ok(Zeroizing::new(pt))
}

/// Encrypts the serialized vault index using `derive_index_key` and `VAULT_INDEX_AAD`.
pub fn encrypt_vault_index(
    dek: &[u8; 32],
    nonce: &[u8; 12],
    index_bytes: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let key = derive_index_key(dek);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| VaultError::Crypto)?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: index_bytes,
                aad: VAULT_INDEX_AAD,
            },
        )
        .map_err(|_| VaultError::Crypto)
}

/// Decrypts the serialized vault index verifying `VAULT_INDEX_AAD`.
pub fn decrypt_vault_index(
    dek: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let key = derive_index_key(dek);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| VaultError::Crypto)?;
    let pt = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: VAULT_INDEX_AAD,
            },
        )
        .map_err(|_| VaultError::Crypto)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_wrapper_wrap_unwrap_and_wrong_key_fails() {
        let w1 = LocalSoftwareKeyWrapper::generate();
        let w2 = LocalSoftwareKeyWrapper::generate();
        let dek = [0x42u8; 32];

        let wrapped = w1.wrap_dek(&dek).unwrap();
        assert_eq!(wrapped.len(), 60);
        assert_eq!(*w1.unwrap_dek(&wrapped).unwrap(), dek);
        assert!(w2.unwrap_dek(&wrapped).is_err());
    }

    #[test]
    fn entry_aead_binds_entry_id_and_origin() {
        let dek = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let ct = encrypt_entry_payload(
            &dek,
            "entry-1",
            "https://example.com",
            &nonce,
            b"super-secret",
        )
        .unwrap();

        let pt =
            decrypt_entry_payload(&dek, "entry-1", "https://example.com", &nonce, &ct).unwrap();
        assert_eq!(pt.as_slice(), b"super-secret");

        // Swapped origin or entry_id must fail AEAD verification
        assert!(decrypt_entry_payload(&dek, "entry-1", "https://evil.com", &nonce, &ct).is_err());
        assert!(
            decrypt_entry_payload(&dek, "entry-2", "https://example.com", &nonce, &ct).is_err()
        );
    }

    #[test]
    fn mutation_regression_key_wrapper_file_debug_and_index_kdf() {
        // Debug formatting must include struct name + [REDACTED] and never leak raw key material
        let key_raw = [0xA5u8; 32];
        let wrapper = LocalSoftwareKeyWrapper::from_key(key_raw);
        assert_eq!(wrapper.key_bytes(), &key_raw);
        let dbg = format!("{wrapper:?}");
        assert!(dbg.contains("LocalSoftwareKeyWrapper"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("165"));

        // Invalid wrapped DEK lengths rejected
        assert!(matches!(
            wrapper.unwrap_dek(&[0u8; 59]),
            Err(VaultError::InvalidWrappedDek)
        ));
        assert!(matches!(
            wrapper.unwrap_dek(&[0u8; 61]),
            Err(VaultError::InvalidWrappedDek)
        ));

        // from_or_create_key_file creates missing nested parent directories and reloads identical KEK
        let tmp = tempfile::tempdir().unwrap();
        let nested_key_path = tmp.path().join("nested").join("dir").join("kek.bin");
        let created = LocalSoftwareKeyWrapper::from_or_create_key_file(&nested_key_path).unwrap();
        let reloaded = LocalSoftwareKeyWrapper::from_or_create_key_file(&nested_key_path).unwrap();
        assert_eq!(created.key_bytes(), reloaded.key_bytes());

        // Corrupted KEK file length must fail
        let bad_key_path = tmp.path().join("bad-kek.bin");
        std::fs::write(&bad_key_path, [0x11u8; 31]).unwrap();
        assert!(matches!(
            LocalSoftwareKeyWrapper::from_or_create_key_file(&bad_key_path),
            Err(VaultError::InvalidVaultFormat(_))
        ));

        // derive_index_key must match HKDF-SHA256(salt="localpass-vault-v1", ikm=dek, info="__index__")
        // and isolate ciphertexts across distinct DEKs
        let dek1 = [0x11u8; 32];
        let dek2 = [0x22u8; 32];
        let idx_key1 = derive_index_key(&dek1);
        let idx_key2 = derive_index_key(&dek2);
        assert_ne!(&*idx_key1, &[0u8; 32]);
        assert_ne!(&*idx_key1, &[1u8; 32]);
        assert_ne!(&*idx_key1, &*idx_key2);

        let hk = Hkdf::<Sha256>::new(Some(VAULT_HKDF_SALT), &dek1);
        let mut expected = [0u8; 32];
        hk.expand(VAULT_INDEX_INFO, &mut expected).unwrap();
        assert_eq!(&*idx_key1, &expected);

        let nonce = [0x33u8; 12];
        let ct = encrypt_vault_index(&dek1, &nonce, b"index-payload").unwrap();
        assert_eq!(
            decrypt_vault_index(&dek1, &nonce, &ct).unwrap().as_slice(),
            b"index-payload"
        );
        assert!(decrypt_vault_index(&dek2, &nonce, &ct).is_err());
    }
}

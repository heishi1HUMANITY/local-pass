use crate::error::HelperError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEYSTORE_FILENAME: &str = "pc_keystore.dat";
const KEYSTORE_AAD: &[u8] = b"localpass-pc-keystore-v1";
#[cfg(unix)]
const LEGACY_MAGIC: &[u8] = b"LPKS1\x00";
#[cfg(unix)]
const NON_WINDOWS_MAGIC: &[u8] = b"LPKS2\x00";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairedPhone {
    pub phone_id: String,
    pub phone_name: String,
    /// Base64url-no-pad encoded 32-byte X25519 public key.
    pub phone_pub_b64: String,
    pub last_endpoint: Option<String>,
    pub paired_at: u64,
    #[serde(default)]
    pub last_used_at: u64,
}

impl PairedPhone {
    pub fn phone_pub_bytes(&self) -> Result<[u8; 32], HelperError> {
        let raw = URL_SAFE_NO_PAD
            .decode(&self.phone_pub_b64)
            .map_err(|e| HelperError::InvalidPhonePublicKey(format!("invalid base64url: {e}")))?;
        if raw.len() != 32 {
            return Err(HelperError::InvalidPhonePublicKey(format!(
                "expected 32 bytes, got {}",
                raw.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    }

    pub fn new(
        phone_id: String,
        phone_name: String,
        phone_pub: &[u8; 32],
        last_endpoint: Option<String>,
    ) -> Self {
        Self {
            phone_id,
            phone_name,
            phone_pub_b64: URL_SAFE_NO_PAD.encode(phone_pub),
            last_endpoint,
            paired_at: now_unix_secs(),
            last_used_at: 0,
        }
    }
}

/// Persisted PC keystore payload. Contains ONLY PC static identity keypair and
/// paired phone metadata — NEVER stores user passwords or vault secrets.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct KeyStoreDisk {
    version: u32,
    pc_id: String,
    pc_name: String,
    pc_priv_b64: String,
    pc_pub_b64: String,
    #[zeroize(skip)]
    devices: Vec<PairedPhone>,
}

pub struct PcKeyStore {
    path: PathBuf,
    pc_id: String,
    pc_name: String,
    pc_priv: Zeroizing<[u8; 32]>,
    pc_pub: [u8; 32],
    devices: Vec<PairedPhone>,
}

impl PcKeyStore {
    /// Loads existing keystore from `data_dir` or creates a new one using `keygen`.
    pub fn load_or_create<F>(
        data_dir: &Path,
        default_pc_name: Option<String>,
        keygen: F,
    ) -> Result<Self, HelperError>
    where
        F: FnOnce() -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), HelperError>,
    {
        fs::create_dir_all(data_dir)?;
        let path = data_dir.join(KEYSTORE_FILENAME);
        let _lock = lock_keystore(data_dir)?;

        if path.exists() {
            let (mut store, mut save) = Self::read_store(&path)?;
            if let Some(name) = default_pc_name {
                if !name.trim().is_empty() && name != store.pc_name {
                    store.pc_name = name;
                    save = true;
                }
            }
            if save {
                store.save()?;
            }
            return Ok(store);
        }

        let (pc_priv, pc_pub) = keygen()?;
        let pc_name = default_pc_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(default_hostname);
        let store = Self {
            path,
            pc_id: Uuid::new_v4().to_string(),
            pc_name,
            pc_priv,
            pc_pub,
            devices: Vec::new(),
        };
        store.save()?;
        Ok(store)
    }

    fn read_store(path: &Path) -> Result<(Self, bool), HelperError> {
        let data_dir = path
            .parent()
            .ok_or_else(|| HelperError::Keystore("missing keystore directory".into()))?;
        let protected = fs::read(path)?;
        #[cfg(unix)]
        let (payload, migrate) = if let Some(plaintext) = protected.strip_prefix(LEGACY_MAGIC) {
            (Zeroizing::new(plaintext.to_vec()), true)
        } else {
            (
                Zeroizing::new(unprotect_local(data_dir, KEYSTORE_AAD, &protected)?),
                false,
            )
        };
        #[cfg(windows)]
        let (payload, migrate) = (
            Zeroizing::new(unprotect_local(data_dir, KEYSTORE_AAD, &protected)?),
            false,
        );
        let plaintext = payload;
        let disk: KeyStoreDisk = serde_json::from_slice(&plaintext).map_err(|e| {
            HelperError::Keystore(format!("failed to deserialize protected PC keystore: {e}"))
        })?;
        let priv_vec = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(&disk.pc_priv_b64)
                .map_err(|e| HelperError::Keystore(format!("invalid pc_priv_b64: {e}")))?,
        );
        let pub_vec = URL_SAFE_NO_PAD
            .decode(&disk.pc_pub_b64)
            .map_err(|e| HelperError::Keystore(format!("invalid pc_pub_b64: {e}")))?;
        if priv_vec.len() != 32 || pub_vec.len() != 32 {
            return Err(HelperError::Keystore(
                "corrupted PC key lengths in keystore".into(),
            ));
        }
        let mut pc_priv = Zeroizing::new([0u8; 32]);
        pc_priv.copy_from_slice(&priv_vec);
        let mut pc_pub = [0u8; 32];
        pc_pub.copy_from_slice(&pub_vec);

        let store = Self {
            path: path.to_path_buf(),
            pc_id: disk.pc_id.clone(),
            pc_name: disk.pc_name.clone(),
            pc_priv,
            pc_pub,
            devices: disk.devices.clone(),
        };
        Ok((store, migrate))
    }

    fn mutate<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<(T, bool), HelperError>,
    ) -> Result<T, HelperError> {
        let data_dir = self
            .path
            .parent()
            .ok_or_else(|| HelperError::Keystore("missing keystore directory".into()))?;
        let _lock = lock_keystore(data_dir)?;
        let (mut current, migrate) = Self::read_store(&self.path)?;
        let (result, changed) = op(&mut current)?;
        if changed || migrate {
            current.save()?;
        }
        *self = current;
        Ok(result)
    }

    fn save(&self) -> Result<(), HelperError> {
        let disk = KeyStoreDisk {
            version: 1,
            pc_id: self.pc_id.clone(),
            pc_name: self.pc_name.clone(),
            pc_priv_b64: URL_SAFE_NO_PAD.encode(*self.pc_priv),
            pc_pub_b64: URL_SAFE_NO_PAD.encode(self.pc_pub),
            devices: self.devices.clone(),
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&disk).map_err(|e| HelperError::Keystore(e.to_string()))?,
        );
        let protected = protect_local(
            self.path
                .parent()
                .ok_or_else(|| HelperError::Keystore("missing keystore directory".into()))?,
            KEYSTORE_AAD,
            &plaintext,
        )?;
        write_atomic(&self.path, &protected)
    }

    pub fn pc_id(&self) -> &str {
        &self.pc_id
    }

    pub fn pc_name(&self) -> &str {
        &self.pc_name
    }

    pub fn set_pc_name(&mut self, name: String) -> Result<(), HelperError> {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(HelperError::InvalidPcName);
        }
        self.mutate(|current| {
            let changed = current.pc_name != trimmed;
            current.pc_name = trimmed.to_owned();
            Ok(((), changed))
        })
    }

    pub fn pc_priv(&self) -> &[u8; 32] {
        &self.pc_priv
    }

    pub fn pc_pub(&self) -> &[u8; 32] {
        &self.pc_pub
    }

    pub fn pc_pub_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.pc_pub)
    }

    pub fn devices(&self) -> &[PairedPhone] {
        &self.devices
    }

    pub fn upsert_device(&mut self, phone: PairedPhone) -> Result<(), HelperError> {
        self.commit_pairing(phone).map(drop)
    }

    pub(crate) fn commit_pairing(
        &mut self,
        phone: PairedPhone,
    ) -> Result<Option<PairedPhone>, HelperError> {
        self.mutate(|current| {
            let previous = if let Some(existing) = current
                .devices
                .iter_mut()
                .find(|device| device.phone_id == phone.phone_id)
            {
                if existing.phone_pub_b64 != phone.phone_pub_b64 {
                    return Err(HelperError::DeviceKeyConflict);
                }
                Some(std::mem::replace(existing, phone))
            } else {
                current.devices.push(phone);
                None
            };
            Ok((previous, true))
        })
    }

    pub(crate) fn roll_back_pairing(
        &mut self,
        phone: &PairedPhone,
        previous: Option<PairedPhone>,
    ) -> Result<(), HelperError> {
        self.mutate(|current| {
            let Some(index) = current.devices.iter().position(|device| device == phone) else {
                return Ok(((), false));
            };
            if let Some(previous) = previous {
                current.devices[index] = previous;
            } else {
                current.devices.remove(index);
            }
            Ok(((), true))
        })
    }

    pub fn update_endpoint(&mut self, phone_id: &str, endpoint: String) -> Result<(), HelperError> {
        self.record_contact(phone_id, endpoint, false)
    }

    pub fn record_contact(
        &mut self,
        phone_id: &str,
        endpoint: String,
        approved: bool,
    ) -> Result<(), HelperError> {
        let Some(expected_pub) = self
            .devices
            .iter()
            .find(|d| d.phone_id == phone_id)
            .map(|d| d.phone_pub_b64.clone())
        else {
            return Ok(());
        };
        self.mutate(|current| {
            let Some(index) = current
                .devices
                .iter()
                .position(|d| d.phone_id == phone_id && d.phone_pub_b64 == expected_pub)
            else {
                return Ok(((), false));
            };
            let should_move = approved && index + 1 != current.devices.len();
            let device = &mut current.devices[index];
            let now = now_unix_secs();
            let changed = device.last_endpoint.as_deref() != Some(&endpoint)
                || (approved && device.last_used_at != now);
            device.last_endpoint = Some(endpoint);
            if approved {
                device.last_used_at = now;
            }
            if should_move {
                let device = current.devices.remove(index);
                current.devices.push(device);
            }
            Ok(((), changed || should_move))
        })
    }

    pub fn remove_device(&mut self, phone_id: &str) -> Result<bool, HelperError> {
        self.mutate(|current| {
            let before = current.devices.len();
            current.devices.retain(|d| d.phone_id != phone_id);
            let removed = current.devices.len() != before;
            Ok((removed, removed))
        })
    }

    pub fn resolve_device(&self, phone_id: Option<&str>) -> Result<&PairedPhone, HelperError> {
        if let Some(id) = phone_id {
            return self
                .devices
                .iter()
                .find(|d| d.phone_id == id)
                .ok_or_else(|| HelperError::DeviceNotFound(id.to_string()));
        }
        self.devices
            .iter()
            .max_by_key(|device| device.paired_at.max(device.last_used_at))
            .ok_or(HelperError::NoPairedDevices)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn lock_keystore(data_dir: &Path) -> Result<fs::File, HelperError> {
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(data_dir.join(".pc-keystore.lock"))?;
    lock.lock()?;
    Ok(lock)
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local_app_data)
                .join("LocalPass")
                .join("pc-helper");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("localpass")
            .join("pc-helper");
    }
    PathBuf::from(".localpass-pc-helper")
}

fn default_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().chars().take(64).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "LocalPass-PC".to_string())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), HelperError> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| HelperError::Keystore("invalid keystore path".into()))?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| HelperError::Io(e.error))?;
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn protect_local(
    _data_dir: &Path,
    entropy_bytes: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, HelperError> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())
            .map_err(|_| HelperError::Keystore("keystore too large for DPAPI".into()))?,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: entropy_bytes.len() as u32,
        pbData: entropy_bytes.as_ptr() as *mut u8,
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    // SAFETY: Pointers to stack blobs and immutable slice buffers remain valid for the call;
    // Windows allocates `data_out.pbData` which we copy and free via `LocalFree`.
    let ok = unsafe {
        CryptProtectData(
            &data_in,
            null(),
            &entropy,
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 {
        return Err(HelperError::Keystore(format!(
            "DPAPI CryptProtectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let out = unsafe {
        let slice = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(data_out.pbData as _);
        vec
    };
    Ok(out)
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn unprotect_local(
    _data_dir: &Path,
    entropy_bytes: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, HelperError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len())
            .map_err(|_| HelperError::Keystore("DPAPI payload too large".into()))?,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: entropy_bytes.len() as u32,
        pbData: entropy_bytes.as_ptr() as *mut u8,
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    // SAFETY: `data_in` and `entropy` point to valid read-only buffers for the duration of the call;
    // `data_out.pbData` is freed immediately after copying into `Vec<u8>`.
    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            null_mut(),
            &entropy,
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 {
        return Err(HelperError::Keystore(format!(
            "DPAPI CryptUnprotectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let out = unsafe {
        let slice = std::slice::from_raw_parts_mut(data_out.pbData, data_out.cbData as usize);
        let vec = slice.to_vec();
        slice.zeroize();
        LocalFree(data_out.pbData as _);
        vec
    };
    Ok(out)
}

#[cfg(unix)]
fn local_wrap_key(data_dir: &Path, create: bool) -> Result<Zeroizing<[u8; 32]>, HelperError> {
    use rand::{rngs::OsRng, RngCore};
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;

    let path = data_dir.join(".pc_keystore.kek");
    if create && !path.exists() {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(key.as_mut());
        let mut file = tempfile::NamedTempFile::new_in(data_dir)?;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(key.as_ref())?;
        file.as_file().sync_all()?;
        match file.persist_noclobber(&path) {
            Ok(_) => return Ok(key),
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(HelperError::Io(error.error)),
        }
    }
    if fs::symlink_metadata(&path)?.file_type().is_symlink() {
        return Err(HelperError::Keystore("invalid keystore wrap key".into()));
    }
    let mut file = fs::File::open(&path)?;
    let metadata = file.metadata()?;
    if !(metadata.is_file()
        && metadata.permissions().mode() & 0o777 == 0o600
        && metadata.len() == 32)
    {
        return Err(HelperError::Keystore(
            "keystore wrap key must be a 32-byte file with permissions 0600".into(),
        ));
    }
    let mut key = Zeroizing::new([0; 32]);
    file.read_exact(key.as_mut())?;
    Ok(key)
}

#[cfg(unix)]
pub(crate) fn protect_local(
    data_dir: &Path,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, HelperError> {
    use aes_gcm::{
        aead::{Aead, Payload},
        Aes256Gcm, KeyInit, Nonce,
    };
    use rand::{rngs::OsRng, RngCore};
    let key = local_wrap_key(data_dir, true)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("256-bit wrap key");
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let encrypted = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| HelperError::Keystore("keystore encryption failed".into()))?;
    Ok([NON_WINDOWS_MAGIC, &nonce, &encrypted].concat())
}

#[cfg(unix)]
pub(crate) fn unprotect_local(
    data_dir: &Path,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, HelperError> {
    use aes_gcm::{
        aead::{Aead, Payload},
        Aes256Gcm, KeyInit, Nonce,
    };
    let payload = ciphertext
        .strip_prefix(NON_WINDOWS_MAGIC)
        .ok_or_else(|| HelperError::Keystore("invalid protected keystore envelope".into()))?;
    if payload.len() < 28 {
        return Err(HelperError::Keystore(
            "truncated protected keystore envelope".into(),
        ));
    }
    let (nonce, encrypted) = payload.split_at(12);
    let key = local_wrap_key(data_dir, false)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("256-bit wrap key");
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: encrypted,
                aad,
            },
        )
        .map_err(|_| HelperError::Keystore("keystore authentication failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;
    use tempfile::TempDir;

    fn dummy_keygen() -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), HelperError> {
        let mut priv_k = Zeroizing::new([0u8; 32]);
        let mut pub_k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut *priv_k);
        rand::thread_rng().fill_bytes(&mut pub_k);
        Ok((priv_k, pub_k))
    }

    #[test]
    fn dpapi_keystore_roundtrip_and_no_passwords() {
        let dir = TempDir::new().unwrap();
        let mut ks =
            PcKeyStore::load_or_create(dir.path(), Some("Test-PC".into()), dummy_keygen).unwrap();
        let orig_pub = *ks.pc_pub();
        let orig_id = ks.pc_id().to_string();

        let phone_pub = [7u8; 32];
        ks.upsert_device(PairedPhone::new(
            "phone-1".into(),
            "Pixel".into(),
            &phone_pub,
            Some("127.0.0.1:50000".into()),
        ))
        .unwrap();

        #[cfg(windows)]
        {
            // On Windows, raw disk bytes must be DPAPI-encrypted (not plaintext JSON).
            let raw = fs::read(ks.path()).unwrap();
            assert!(!raw.windows(7).any(|w| w == b"Test-PC"));
            assert!(!raw.windows(5).any(|w| w == b"Pixel"));
        }

        let reloaded = PcKeyStore::load_or_create(dir.path(), None, || unreachable!()).unwrap();
        assert_eq!(reloaded.pc_id(), orig_id);
        assert_eq!(reloaded.pc_name(), "Test-PC");
        assert_eq!(*reloaded.pc_pub(), orig_pub);
        assert_eq!(reloaded.devices().len(), 1);
        assert_eq!(reloaded.devices()[0].phone_id, "phone-1");
        assert_eq!(reloaded.devices()[0].phone_pub_bytes().unwrap(), phone_pub);
    }

    #[test]
    fn failed_new_pairing_rolls_back_only_its_record() {
        let dir = TempDir::new().unwrap();
        let mut store = PcKeyStore::load_or_create(dir.path(), None, dummy_keygen).unwrap();
        let mut other = PcKeyStore::load_or_create(dir.path(), None, dummy_keygen).unwrap();
        let phone = PairedPhone::new("first".into(), "Phone A".into(), &[1; 32], None);
        let previous = store.commit_pairing(phone.clone()).unwrap();
        other
            .upsert_device(PairedPhone::new(
                "second".into(),
                "Phone B".into(),
                &[2; 32],
                None,
            ))
            .unwrap();
        store.roll_back_pairing(&phone, previous).unwrap();
        assert_eq!(store.devices().len(), 1);
        assert_eq!(store.resolve_device(None).unwrap().phone_id, "second");
    }

    #[test]
    fn remove_device_updates_disk() {
        let dir = TempDir::new().unwrap();
        let mut ks = PcKeyStore::load_or_create(dir.path(), None, dummy_keygen).unwrap();
        ks.upsert_device(PairedPhone::new(
            "p1".into(),
            "Phone1".into(),
            &[1u8; 32],
            None,
        ))
        .unwrap();
        assert!(ks.remove_device("p1").unwrap());
        assert!(!ks.remove_device("p1").unwrap());

        let reloaded = PcKeyStore::load_or_create(dir.path(), None, || unreachable!()).unwrap();
        assert!(reloaded.devices().is_empty());
    }
}

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEYSTORE_FILENAME: &str = "pc_keystore.dat";
#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"localpass-pc-keystore-v1";
#[cfg(not(windows))]
const NON_WINDOWS_MAGIC: &[u8] = b"LPKS1\x00";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairedPhone {
    pub phone_id: String,
    pub phone_name: String,
    /// Base64url-no-pad encoded 32-byte X25519 public key.
    pub phone_pub_b64: String,
    pub last_endpoint: Option<String>,
    pub paired_at: u64,
}

impl PairedPhone {
    pub fn phone_pub_bytes(&self) -> Result<[u8; 32]> {
        let raw = URL_SAFE_NO_PAD
            .decode(&self.phone_pub_b64)
            .context("invalid phone_pub base64url")?;
        if raw.len() != 32 {
            return Err(anyhow!(
                "invalid phone_pub length: expected 32, got {}",
                raw.len()
            ));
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
    ) -> Result<Self>
    where
        F: FnOnce() -> Result<(Zeroizing<[u8; 32]>, [u8; 32])>,
    {
        fs::create_dir_all(data_dir)
            .with_context(|| format!("failed to create data dir {}", data_dir.display()))?;
        let path = data_dir.join(KEYSTORE_FILENAME);

        if path.exists() {
            let protected = fs::read(&path)
                .with_context(|| format!("failed to read keystore {}", path.display()))?;
            let plaintext = Zeroizing::new(unprotect_bytes(&protected)?);
            let disk: KeyStoreDisk = serde_json::from_slice(&plaintext)
                .context("failed to deserialize protected PC keystore")?;
            let priv_vec = Zeroizing::new(
                URL_SAFE_NO_PAD
                    .decode(&disk.pc_priv_b64)
                    .context("invalid pc_priv_b64")?,
            );
            let pub_vec = URL_SAFE_NO_PAD
                .decode(&disk.pc_pub_b64)
                .context("invalid pc_pub_b64")?;
            if priv_vec.len() != 32 || pub_vec.len() != 32 {
                return Err(anyhow!("corrupted PC key lengths in keystore"));
            }
            let mut pc_priv = Zeroizing::new([0u8; 32]);
            pc_priv.copy_from_slice(&priv_vec);
            let mut pc_pub = [0u8; 32];
            pc_pub.copy_from_slice(&pub_vec);

            let mut store = Self {
                path,
                pc_id: disk.pc_id.clone(),
                pc_name: disk.pc_name.clone(),
                pc_priv,
                pc_pub,
                devices: disk.devices.clone(),
            };
            if let Some(name) = default_pc_name {
                if !name.trim().is_empty() && name != store.pc_name {
                    store.pc_name = name;
                    store.save()?;
                }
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

    pub fn save(&self) -> Result<()> {
        let disk = KeyStoreDisk {
            version: 1,
            pc_id: self.pc_id.clone(),
            pc_name: self.pc_name.clone(),
            pc_priv_b64: URL_SAFE_NO_PAD.encode(*self.pc_priv),
            pc_pub_b64: URL_SAFE_NO_PAD.encode(self.pc_pub),
            devices: self.devices.clone(),
        };
        let plaintext = Zeroizing::new(serde_json::to_vec(&disk)?);
        let protected = protect_bytes(&plaintext)?;
        write_atomic(&self.path, &protected)
    }

    pub fn pc_id(&self) -> &str {
        &self.pc_id
    }

    pub fn pc_name(&self) -> &str {
        &self.pc_name
    }

    pub fn set_pc_name(&mut self, name: String) -> Result<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(anyhow!("pc_name must be 1..64 characters"));
        }
        self.pc_name = trimmed.to_string();
        self.save()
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

    pub fn upsert_device(&mut self, phone: PairedPhone) -> Result<()> {
        if let Some(existing) = self
            .devices
            .iter_mut()
            .find(|d| d.phone_id == phone.phone_id)
        {
            *existing = phone;
        } else {
            self.devices.push(phone);
        }
        self.save()
    }

    pub fn update_endpoint(&mut self, phone_id: &str, endpoint: String) -> Result<()> {
        if let Some(existing) = self.devices.iter_mut().find(|d| d.phone_id == phone_id) {
            if existing.last_endpoint.as_deref() != Some(endpoint.as_str()) {
                existing.last_endpoint = Some(endpoint);
                self.save()?;
            }
        }
        Ok(())
    }

    pub fn remove_device(&mut self, phone_id: &str) -> Result<bool> {
        let before = self.devices.len();
        self.devices.retain(|d| d.phone_id != phone_id);
        let removed = self.devices.len() < before;
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    pub fn resolve_device(&self, phone_id: Option<&str>) -> Result<&PairedPhone> {
        if let Some(id) = phone_id {
            return self
                .devices
                .iter()
                .find(|d| d.phone_id == id)
                .ok_or_else(|| anyhow!("paired phone '{}' not found", id));
        }
        match self.devices.len() {
            0 => Err(anyhow!("no paired phones; pair a phone first")),
            1 => Ok(&self.devices[0]),
            n => Err(anyhow!(
                "{} phones are paired; specify phone_id explicitly",
                n
            )),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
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

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("invalid keystore path"))?;
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("keystore"),
        Uuid::new_v4()
    ));
    fs::write(&tmp_path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len()).context("keystore too large for DPAPI")?,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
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
        return Err(anyhow!(
            "DPAPI CryptProtectData failed: {}",
            std::io::Error::last_os_error()
        ));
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
fn unprotect_bytes(ciphertext: &[u8]) -> Result<Vec<u8>> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len()).context("DPAPI payload too large")?,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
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
        return Err(anyhow!(
            "DPAPI CryptUnprotectData failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let out = unsafe {
        let slice = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
        let mut vec = slice.to_vec();
        // Zero Windows heap buffer before freeing.
        std::ptr::write_bytes(data_out.pbData, 0, data_out.cbData as usize);
        LocalFree(data_out.pbData as _);
        let ret = vec.clone();
        vec.zeroize();
        ret
    };
    Ok(out)
}

#[cfg(not(windows))]
fn protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(NON_WINDOWS_MAGIC.len() + plaintext.len());
    out.extend_from_slice(NON_WINDOWS_MAGIC);
    out.extend_from_slice(plaintext);
    Ok(out)
}

#[cfg(not(windows))]
fn unprotect_bytes(ciphertext: &[u8]) -> Result<Vec<u8>> {
    if !ciphertext.starts_with(NON_WINDOWS_MAGIC) {
        return Err(anyhow!("invalid non-Windows keystore envelope"));
    }
    Ok(ciphertext[NON_WINDOWS_MAGIC.len()..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;
    use tempfile::TempDir;

    fn dummy_keygen() -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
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

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use localpass_protocol::StaticKeypair;
use localpass_vault::{LocalSoftwareKeyWrapper, Vault};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const STATE_FILENAME: &str = "phone_state.json";
const VAULT_FILENAME: &str = "phone.vault";
const KEK_FILENAME: &str = "phone_kek.local.key";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairedPc {
    pub pc_id: String,
    pub pc_name: String,
    pub pc_pub_b64: String,
    pub paired_at: u64,
}

impl PairedPc {
    pub fn pc_pub_bytes(&self) -> Result<[u8; 32]> {
        let raw = URL_SAFE_NO_PAD
            .decode(&self.pc_pub_b64)
            .context("invalid pc_pub_b64")?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow!("pc_pub must be 32 bytes"))?;
        Ok(arr)
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PhoneStateDisk {
    version: u32,
    phone_id: String,
    phone_name: String,
    phone_priv_b64: String,
    phone_pub_b64: String,
    #[zeroize(skip)]
    paired_pcs: Vec<PairedPc>,
}

pub struct PhoneState {
    data_dir: PathBuf,
    pub phone_id: String,
    pub phone_name: String,
    phone_priv: Zeroizing<[u8; 32]>,
    phone_pub: [u8; 32],
    pub paired_pcs: Vec<PairedPc>,
}

impl PhoneState {
    pub fn init(data_dir: &Path, phone_name: Option<String>) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let state_path = data_dir.join(STATE_FILENAME);
        if state_path.exists() {
            return Self::load(data_dir);
        }

        let kp = StaticKeypair::generate()?;
        let state = Self {
            data_dir: data_dir.to_path_buf(),
            phone_id: Uuid::new_v4().to_string(),
            phone_name: phone_name.unwrap_or_else(|| "Phone-Sim".to_string()),
            phone_priv: Zeroizing::new(*kp.private_bytes()),
            phone_pub: *kp.public_bytes(),
            paired_pcs: Vec::new(),
        };
        state.save()?;

        // Initialize empty encrypted vault + software device KEK.
        let wrapper =
            LocalSoftwareKeyWrapper::from_or_create_key_file(data_dir.join(KEK_FILENAME))?;
        let vault_path = data_dir.join(VAULT_FILENAME);
        if !vault_path.exists() {
            let _ = Vault::init(&vault_path, &wrapper)?;
        }

        Ok(state)
    }

    pub fn load_or_init(data_dir: &Path, phone_name: Option<String>) -> Result<Self> {
        if data_dir.join(STATE_FILENAME).exists() {
            Self::load(data_dir)
        } else {
            Self::init(data_dir, phone_name)
        }
    }

    pub fn load(data_dir: &Path) -> Result<Self> {
        let state_path = data_dir.join(STATE_FILENAME);
        let bytes = fs::read(&state_path).with_context(|| {
            format!(
                "phone state not found at {}; run `init` first",
                state_path.display()
            )
        })?;
        let disk: PhoneStateDisk = serde_json::from_slice(&bytes)?;
        let priv_raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(&disk.phone_priv_b64)?);
        let pub_raw = URL_SAFE_NO_PAD.decode(&disk.phone_pub_b64)?;
        let mut phone_priv = Zeroizing::new([0u8; 32]);
        let priv_slice: [u8; 32] = priv_raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("invalid phone_priv length"))?;
        phone_priv.copy_from_slice(&priv_slice);
        let phone_pub: [u8; 32] = pub_raw
            .try_into()
            .map_err(|_| anyhow!("invalid phone_pub length"))?;

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            phone_id: disk.phone_id.clone(),
            phone_name: disk.phone_name.clone(),
            phone_priv,
            phone_pub,
            paired_pcs: disk.paired_pcs.clone(),
        })
    }

    pub fn save(&self) -> Result<()> {
        fs::create_dir_all(&self.data_dir)?;
        let disk = PhoneStateDisk {
            version: 1,
            phone_id: self.phone_id.clone(),
            phone_name: self.phone_name.clone(),
            phone_priv_b64: URL_SAFE_NO_PAD.encode(*self.phone_priv),
            phone_pub_b64: URL_SAFE_NO_PAD.encode(self.phone_pub),
            paired_pcs: self.paired_pcs.clone(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(&disk)?);
        let path = self.data_dir.join(STATE_FILENAME);
        let tmp = self
            .data_dir
            .join(format!(".phone_state.tmp.{}", Uuid::new_v4()));
        fs::write(&tmp, &*bytes)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn keypair(&self) -> StaticKeypair {
        StaticKeypair::from_bytes(*self.phone_priv, self.phone_pub)
    }

    pub fn upsert_pc(&mut self, pc_id: String, pc_name: String, pc_pub: &[u8; 32]) -> Result<()> {
        let b64 = URL_SAFE_NO_PAD.encode(pc_pub);
        let entry = PairedPc {
            pc_id: pc_id.clone(),
            pc_name,
            pc_pub_b64: b64,
            paired_at: now_unix_secs(),
        };
        if let Some(existing) = self.paired_pcs.iter_mut().find(|p| p.pc_id == pc_id) {
            *existing = entry;
        } else {
            self.paired_pcs.push(entry);
        }
        self.save()
    }

    pub fn open_unlocked_vault(&self) -> Result<Vault> {
        let wrapper =
            LocalSoftwareKeyWrapper::from_or_create_key_file(self.data_dir.join(KEK_FILENAME))?;
        let vault_path = self.data_dir.join(VAULT_FILENAME);
        if !vault_path.exists() {
            return Ok(Vault::init(vault_path, &wrapper)?);
        }
        let mut vault = Vault::open_locked(vault_path)?;
        vault.unlock(&wrapper)?;
        Ok(vault)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local_app_data)
                .join("LocalPass")
                .join("phone-sim");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("localpass")
            .join("phone-sim");
    }
    PathBuf::from(".localpass-sim")
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

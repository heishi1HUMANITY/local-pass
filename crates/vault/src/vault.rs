use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use localpass_core::cbor::{decode_cbor_with_limits, VAULT_CBOR_LIMITS};
use localpass_core::OriginValidator;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    decrypt_entry_payload, decrypt_vault_index, encrypt_entry_payload, encrypt_vault_index,
    DeviceKeyWrapper,
};
use crate::error::VaultError;
use crate::password_history::PasswordHistory;

const VAULT_FILE_MAGIC: &[u8; 6] = b"LPVT\x01\x00";
const VAULT_FORMAT_VERSION: u32 = 1;

mod bytes_serde {
    use serde::de::{Error as DeError, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize_vec<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize_vec<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct VecVisitor;
        impl<'de> Visitor<'de> for VecVisitor {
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
        deserializer.deserialize_byte_buf(VecVisitor)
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
        struct B12Visitor;
        impl<'de> Visitor<'de> for B12Visitor {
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
        deserializer.deserialize_bytes(B12Visitor)
    }
}

mod optional_bytes_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(b) => super::bytes_serde::serialize_vec(b, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wrapped(#[serde(deserialize_with = "super::bytes_serde::deserialize_vec")] Vec<u8>);
        Option::<Wrapped>::deserialize(deserializer).map(|opt| opt.map(|w| w.0))
    }
}

/// Decrypted vault credential entry. Secret material is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultEntry {
    pub entry_id: String,
    pub origin: String,
    pub allow_subdomains: bool,
    pub username: String,
    pub secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    #[serde(default, skip_serializing_if = "PasswordHistory::is_empty")]
    pub password_history: PasswordHistory,
    pub created_at: u64,
    pub updated_at: u64,
}

impl std::fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultEntry")
            .field("entry_id", &self.entry_id)
            .field("origin", &self.origin)
            .field("allow_subdomains", &self.allow_subdomains)
            .field("username", &self.username)
            .field("secret", &"[REDACTED]")
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("password_history", &self.password_history)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Parameters for adding a new vault entry.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NewVaultEntry {
    pub origin: String,
    pub allow_subdomains: bool,
    pub username: String,
    pub secret: String,
    pub totp_secret: Option<String>,
}

/// Explicit LPBK v1 projection, separate from runtime vault entries.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BackupVaultEntry {
    pub entry_id: String,
    pub origin: String,
    pub allow_subdomains: bool,
    pub username: String,
    pub secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl std::fmt::Debug for BackupVaultEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupVaultEntry")
            .field("entry_id", &self.entry_id)
            .field("origin", &self.origin)
            .field("allow_subdomains", &self.allow_subdomains)
            .field("username", &self.username)
            .field("secret", &"[REDACTED]")
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl From<&VaultEntry> for BackupVaultEntry {
    fn from(entry: &VaultEntry) -> Self {
        Self {
            entry_id: entry.entry_id.clone(),
            origin: entry.origin.clone(),
            allow_subdomains: entry.allow_subdomains,
            username: entry.username.clone(),
            secret: entry.secret.clone(),
            totp_secret: entry.totp_secret.clone(),
            created_at: entry.created_at,
            updated_at: entry.updated_at,
        }
    }
}

impl From<&BackupVaultEntry> for VaultEntry {
    fn from(entry: &BackupVaultEntry) -> Self {
        Self {
            entry_id: entry.entry_id.clone(),
            origin: entry.origin.clone(),
            allow_subdomains: entry.allow_subdomains,
            username: entry.username.clone(),
            secret: entry.secret.clone(),
            totp_secret: entry.totp_secret.clone(),
            password_history: PasswordHistory::default(),
            created_at: entry.created_at,
            updated_at: entry.updated_at,
        }
    }
}

/// Portable CBOR snapshot used in `LPBK` offline backups (`spec/protocol.md` §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultSnapshot {
    pub v: u32,
    pub created_at: u64,
    pub entries: Vec<BackupVaultEntry>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct EntrySecretPayload {
    secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totp_secret: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_bytes_serde"
    )]
    password_history: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEntry {
    entry_id: String,
    origin: String,
    allow_subdomains: bool,
    username: String,
    #[serde(
        serialize_with = "bytes_serde::serialize_12",
        deserialize_with = "bytes_serde::deserialize_12"
    )]
    nonce: [u8; 12],
    #[serde(
        serialize_with = "bytes_serde::serialize_vec",
        deserialize_with = "bytes_serde::deserialize_vec"
    )]
    encrypted_secret_payload: Vec<u8>,
    created_at: u64,
    updated_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedVaultIndex {
    v: u32,
    entries: Vec<StoredEntry>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultFileEnvelope {
    v: u32,
    #[serde(
        serialize_with = "bytes_serde::serialize_vec",
        deserialize_with = "bytes_serde::deserialize_vec"
    )]
    wrapped_dek: Vec<u8>,
    #[serde(
        serialize_with = "bytes_serde::serialize_12",
        deserialize_with = "bytes_serde::deserialize_12"
    )]
    index_nonce: [u8; 12],
    #[serde(
        serialize_with = "bytes_serde::serialize_vec",
        deserialize_with = "bytes_serde::deserialize_vec"
    )]
    encrypted_index: Vec<u8>,
}

/// Zero-knowledge encrypted credential vault.
///
/// While locked, no DEK or plaintext entry metadata/secrets reside in memory or on disk.
pub struct Vault {
    path: Option<PathBuf>,
    envelope: VaultFileEnvelope,
    dek: Option<Zeroizing<[u8; 32]>>,
    entries: Vec<VaultEntry>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.lock();
    }
}

/// Classification of a conflicting incoming LPBK backup entry (`spec/protocol.md` §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeConflictKind {
    OriginDivergence,
    SameId,
    SameOriginUsername,
}

/// User-selected resolution for a single LPBK merge conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeResolution {
    KeepLocal,
    ReplaceLocal,
    KeepBoth,
}

/// Explicit resolution decision including confirmation flags required for replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeDecision {
    pub resolution: MergeResolution,
    pub confirmed: bool,
    pub origin_rebind_confirmed: bool,
}

impl MergeDecision {
    pub fn keep_local() -> Self {
        Self {
            resolution: MergeResolution::KeepLocal,
            confirmed: false,
            origin_rebind_confirmed: false,
        }
    }

    pub fn replace_local(confirmed: bool, origin_rebind_confirmed: bool) -> Self {
        Self {
            resolution: MergeResolution::ReplaceLocal,
            confirmed,
            origin_rebind_confirmed,
        }
    }

    pub fn keep_both() -> Self {
        Self {
            resolution: MergeResolution::KeepBoth,
            confirmed: false,
            origin_rebind_confirmed: false,
        }
    }
}

/// Non-secret metadata describing a single LPBK merge conflict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeConflict {
    pub conflict_id: String,
    pub kind: MergeConflictKind,
    pub local_entry_id: String,
    pub backup_entry_id: String,
    pub local_origin: String,
    pub backup_origin: String,
    pub local_username: String,
    pub backup_username: String,
    pub local_updated_at: u64,
    pub backup_updated_at: u64,
    pub local_has_history: bool,
    pub username_changed: bool,
}

/// Pre-commit summary of a deterministic LPBK merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergePlan {
    pub add_count: usize,
    pub unchanged_count: usize,
    pub conflicts: Vec<MergeConflict>,
}

/// Summary returned after committing a deterministic LPBK merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeCommitSummary {
    pub added: usize,
    pub replaced: usize,
    pub kept_local: usize,
    pub kept_both: usize,
    pub unchanged: usize,
}

/// Rejects ISO control characters and Unicode Bidi override code points in usernames.
pub fn has_forbidden_username_codepoint(username: &str) -> bool {
    username.chars().any(|ch| {
        let code = ch as u32;
        ch.is_control()
            || code == 0x061C
            || code == 0x200E
            || code == 0x200F
            || (0x202A..=0x202E).contains(&code)
            || (0x2066..=0x2069).contains(&code)
    })
}

fn validate_and_canonicalize_snapshot(
    snapshot: &VaultSnapshot,
) -> Result<Vec<VaultEntry>, VaultError> {
    if snapshot.v != VAULT_FORMAT_VERSION {
        return Err(VaultError::InvalidBackupFormat(format!(
            "unsupported backup snapshot version {}",
            snapshot.v
        )));
    }
    let max_ts = i64::MAX as u64;
    if snapshot.created_at > max_ts {
        return Err(VaultError::InvalidBackupFormat(
            "backup snapshot timestamp exceeds i64::MAX".into(),
        ));
    }
    let validator = OriginValidator::new(true);
    let mut validated = Vec::with_capacity(snapshot.entries.len());
    let mut ids = std::collections::HashSet::new();
    for entry in &snapshot.entries {
        if entry.entry_id.is_empty()
            || entry.entry_id.chars().count() > 128
            || entry.entry_id.chars().any(char::is_control)
            || !ids.insert(&entry.entry_id)
        {
            return Err(VaultError::InvalidBackupFormat(
                "invalid or duplicate vault entry ID".into(),
            ));
        }
        if entry.created_at > max_ts || entry.updated_at > max_ts {
            return Err(VaultError::InvalidBackupFormat(
                "backup entry timestamp exceeds i64::MAX".into(),
            ));
        }
        if entry.username.trim().is_empty() || has_forbidden_username_codepoint(&entry.username) {
            return Err(VaultError::InvalidBackupFormat(
                "invalid or unsafe backup username".into(),
            ));
        }
        if entry.secret.is_empty() {
            return Err(VaultError::InvalidBackupFormat(
                "backup entry secret must not be empty".into(),
            ));
        }
        if let Some(secret) = &entry.totp_secret {
            crate::totp::decode_totp_secret(secret)?;
        }
        let canon = validator.canonicalize(&entry.origin)?;
        let mut cloned = VaultEntry::from(entry);
        cloned.origin = canon.canonical;
        validated.push(cloned);
    }
    Ok(validated)
}

struct ClassifiedEntry {
    backup: VaultEntry,
    outcome: ClassifiedOutcome,
}

enum ClassifiedOutcome {
    AddNew,
    Unchanged,
    Conflict(MergeConflict),
}

fn classify_merge(
    local_entries: &[VaultEntry],
    backup_entries: Vec<VaultEntry>,
) -> (MergePlan, Vec<ClassifiedEntry>) {
    let mut add_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut conflicts = Vec::new();
    let mut classified = Vec::with_capacity(backup_entries.len());

    let local_by_id: std::collections::HashMap<&str, &VaultEntry> = local_entries
        .iter()
        .map(|e| (e.entry_id.as_str(), e))
        .collect();

    for backup in backup_entries {
        if let Some(local) = local_by_id.get(backup.entry_id.as_str()) {
            if local.origin != backup.origin {
                let conflict = MergeConflict {
                    conflict_id: backup.entry_id.clone(),
                    kind: MergeConflictKind::OriginDivergence,
                    local_entry_id: local.entry_id.clone(),
                    backup_entry_id: backup.entry_id.clone(),
                    local_origin: local.origin.clone(),
                    backup_origin: backup.origin.clone(),
                    local_username: local.username.clone(),
                    backup_username: backup.username.clone(),
                    local_updated_at: local.updated_at,
                    backup_updated_at: backup.updated_at,
                    local_has_history: !local.password_history.is_empty(),
                    username_changed: local.username != backup.username,
                };
                conflicts.push(conflict.clone());
                classified.push(ClassifiedEntry {
                    backup,
                    outcome: ClassifiedOutcome::Conflict(conflict),
                });
            } else if local.allow_subdomains == backup.allow_subdomains
                && local.username == backup.username
                && local.secret == backup.secret
                && local.totp_secret == backup.totp_secret
            {
                unchanged_count += 1;
                classified.push(ClassifiedEntry {
                    backup,
                    outcome: ClassifiedOutcome::Unchanged,
                });
            } else {
                let conflict = MergeConflict {
                    conflict_id: backup.entry_id.clone(),
                    kind: MergeConflictKind::SameId,
                    local_entry_id: local.entry_id.clone(),
                    backup_entry_id: backup.entry_id.clone(),
                    local_origin: local.origin.clone(),
                    backup_origin: backup.origin.clone(),
                    local_username: local.username.clone(),
                    backup_username: backup.username.clone(),
                    local_updated_at: local.updated_at,
                    backup_updated_at: backup.updated_at,
                    local_has_history: !local.password_history.is_empty(),
                    username_changed: local.username != backup.username,
                };
                conflicts.push(conflict.clone());
                classified.push(ClassifiedEntry {
                    backup,
                    outcome: ClassifiedOutcome::Conflict(conflict),
                });
            }
            continue;
        }

        let matching_origin_user: Vec<&VaultEntry> = local_entries
            .iter()
            .filter(|e| e.origin == backup.origin && e.username == backup.username)
            .collect();

        if matching_origin_user.is_empty() {
            add_count += 1;
            classified.push(ClassifiedEntry {
                backup,
                outcome: ClassifiedOutcome::AddNew,
            });
            continue;
        }

        let exact_match = matching_origin_user.iter().any(|local| {
            local.allow_subdomains == backup.allow_subdomains
                && local.secret == backup.secret
                && local.totp_secret == backup.totp_secret
        });
        if exact_match {
            unchanged_count += 1;
            classified.push(ClassifiedEntry {
                backup,
                outcome: ClassifiedOutcome::Unchanged,
            });
            continue;
        }

        let best = matching_origin_user
            .into_iter()
            .min_by(|a, b| {
                b.updated_at
                    .cmp(&a.updated_at)
                    .then_with(|| a.entry_id.as_bytes().cmp(b.entry_id.as_bytes()))
            })
            .expect("non-empty matching_origin_user");

        let conflict = MergeConflict {
            conflict_id: backup.entry_id.clone(),
            kind: MergeConflictKind::SameOriginUsername,
            local_entry_id: best.entry_id.clone(),
            backup_entry_id: backup.entry_id.clone(),
            local_origin: best.origin.clone(),
            backup_origin: backup.origin.clone(),
            local_username: best.username.clone(),
            backup_username: backup.username.clone(),
            local_updated_at: best.updated_at,
            backup_updated_at: backup.updated_at,
            local_has_history: !best.password_history.is_empty(),
            username_changed: false,
        };
        conflicts.push(conflict.clone());
        classified.push(ClassifiedEntry {
            backup,
            outcome: ClassifiedOutcome::Conflict(conflict),
        });
    }

    conflicts.sort_by(|a, b| {
        a.backup_entry_id
            .as_bytes()
            .cmp(b.backup_entry_id.as_bytes())
            .then_with(|| a.backup_origin.as_bytes().cmp(b.backup_origin.as_bytes()))
            .then_with(|| {
                a.backup_username
                    .as_bytes()
                    .cmp(b.backup_username.as_bytes())
            })
    });

    (
        MergePlan {
            add_count,
            unchanged_count,
            conflicts,
        },
        classified,
    )
}

fn resolve_replacement_history(
    local: &VaultEntry,
    backup: &VaultEntry,
    kind: MergeConflictKind,
    now_epoch_sec: u64,
) -> PasswordHistory {
    if kind == MergeConflictKind::OriginDivergence || local.username != backup.username {
        return PasswordHistory::default();
    }
    if local.secret == backup.secret {
        return local.password_history.clone();
    }
    local
        .password_history
        .displace_strict(&local.secret, &backup.secret, now_epoch_sec)
        .ok()
        .flatten()
        .unwrap_or_else(|| local.password_history.clone())
}

impl Vault {
    /// Initializes a brand-new vault at `path`, generates a 256-bit DEK, wraps it via `wrapper`,
    /// writes the zero-knowledge encrypted file to disk, and returns the unlocked `Vault`.
    pub fn init(
        path: impl AsRef<Path>,
        wrapper: &dyn DeviceKeyWrapper,
    ) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }

        let mut dek = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *dek);
        let wrapped_dek = wrapper.wrap_dek(&dek)?;
        let (index_nonce, encrypted_index) = Self::encrypt_entries(&dek, &[])?;

        let envelope = VaultFileEnvelope {
            v: VAULT_FORMAT_VERSION,
            wrapped_dek,
            index_nonce,
            encrypted_index,
        };
        let mut vault = Self {
            path: Some(path),
            envelope,
            dek: Some(dek),
            entries: Vec::new(),
        };
        vault.save()?;
        Ok(vault)
    }

    /// Creates an in-memory unlocked vault (useful for automated tests).
    pub fn in_memory(wrapper: &dyn DeviceKeyWrapper) -> Result<Self, VaultError> {
        let mut dek = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *dek);
        let wrapped_dek = wrapper.wrap_dek(&dek)?;
        let (index_nonce, encrypted_index) = Self::encrypt_entries(&dek, &[])?;
        Ok(Self {
            path: None,
            envelope: VaultFileEnvelope {
                v: VAULT_FORMAT_VERSION,
                wrapped_dek,
                index_nonce,
                encrypted_index,
            },
            dek: Some(dek),
            entries: Vec::new(),
        })
    }

    /// Loads an existing vault file from `path` in a locked state (no DEK unwrapped yet).
    pub fn open_locked(path: impl AsRef<Path>) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        let bytes = std::fs::read(&path)?;
        if bytes.len() < VAULT_FILE_MAGIC.len() || &bytes[..6] != VAULT_FILE_MAGIC {
            return Err(VaultError::InvalidVaultFormat(
                "missing LPVT magic header".to_string(),
            ));
        }
        let envelope: VaultFileEnvelope = decode_cbor_with_limits(&bytes[6..], VAULT_CBOR_LIMITS)?;
        if envelope.v != VAULT_FORMAT_VERSION {
            return Err(VaultError::InvalidVaultFormat(format!(
                "unsupported vault version {}",
                envelope.v
            )));
        }
        Ok(Self {
            path: Some(path),
            envelope,
            dek: None,
            entries: Vec::new(),
        })
    }

    /// Returns `true` if the vault is currently unlocked in memory.
    pub fn is_unlocked(&self) -> bool {
        self.dek.is_some()
    }

    /// Unlocks the vault by unwrapping the DEK with `wrapper` and decrypting the index & entries.
    pub fn unlock(&mut self, wrapper: &dyn DeviceKeyWrapper) -> Result<(), VaultError> {
        let res = (|| -> Result<(), VaultError> {
            let dek = wrapper.unwrap_dek(&self.envelope.wrapped_dek)?;
            let index_bytes = decrypt_vault_index(
                &dek,
                &self.envelope.index_nonce,
                &self.envelope.encrypted_index,
            )?;
            let index: EncryptedVaultIndex =
                decode_cbor_with_limits(index_bytes.as_slice(), VAULT_CBOR_LIMITS)?;
            if index.v != VAULT_FORMAT_VERSION {
                return Err(VaultError::InvalidVaultFormat(format!(
                    "unsupported index version {}",
                    index.v
                )));
            }

            let mut decrypted = Vec::with_capacity(index.entries.len());
            for stored in index.entries {
                let payload_bytes = decrypt_entry_payload(
                    &dek,
                    &stored.entry_id,
                    &stored.origin,
                    &stored.nonce,
                    &stored.encrypted_secret_payload,
                )?;
                let mut secret_payload: EntrySecretPayload =
                    decode_cbor_with_limits(payload_bytes.as_slice(), VAULT_CBOR_LIMITS)?;
                let password_history = match secret_payload.password_history.take() {
                    Some(raw) => {
                        let raw = Zeroizing::new(raw);
                        PasswordHistory::decode(&raw)?
                    }
                    None => PasswordHistory::default(),
                };
                let entry = VaultEntry {
                    entry_id: stored.entry_id,
                    origin: stored.origin,
                    allow_subdomains: stored.allow_subdomains,
                    username: stored.username,
                    secret: std::mem::take(&mut secret_payload.secret),
                    totp_secret: secret_payload.totp_secret.take(),
                    password_history,
                    created_at: stored.created_at,
                    updated_at: stored.updated_at,
                };
                decrypted.push(entry);
            }

            self.dek = Some(dek);
            self.entries = decrypted;
            Ok(())
        })();
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::VaultUnlocked { ok: res.is_ok() },
        );
        res
    }

    /// Locks the vault, zeroizing the in-memory DEK and all decrypted entries.
    pub fn lock(&mut self) {
        #[cfg(feature = "conformance-trace")]
        let was_unlocked = self.dek.is_some();
        for entry in &mut self.entries {
            entry.zeroize();
        }
        self.entries.clear();
        self.dek = None;
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::VaultLocked { was_unlocked },
        );
    }

    /// Re-encrypts the vault index and persists it atomically to disk (if file-backed).
    ///
    /// In-memory `envelope` is updated only after the disk commit succeeds.
    pub fn save(&mut self) -> Result<(), VaultError> {
        let dek = self.dek.as_ref().ok_or(VaultError::Locked)?;
        let Some(path) = &self.path else {
            return Err(VaultError::NoPath);
        };
        let (index_nonce, encrypted_index) = Self::encrypt_entries(dek, &self.entries)?;
        let candidate = VaultFileEnvelope {
            v: self.envelope.v,
            wrapped_dek: self.envelope.wrapped_dek.clone(),
            index_nonce,
            encrypted_index,
        };
        write_envelope_atomic(path, &candidate)?;
        self.envelope = candidate;
        Ok(())
    }

    fn commit_entries(&mut self, next_entries: Vec<VaultEntry>) -> Result<(), VaultError> {
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::VaultWriteStarted,
        );
        let dek = match self.dek.as_ref() {
            Some(dek) => dek,
            None => {
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::VaultWriteCommitted {
                        ok: false,
                        entry_count: self.entries.len(),
                    },
                );
                return Err(VaultError::Locked);
            }
        };
        if let Some(path) = &self.path {
            let (index_nonce, encrypted_index) = match Self::encrypt_entries(dek, &next_entries) {
                Ok(pair) => pair,
                Err(err) => {
                    #[cfg(feature = "conformance-trace")]
                    localpass_core::conformance_trace::emit(
                        localpass_core::conformance_trace::RuntimeTransition::VaultWriteCommitted {
                            ok: false,
                            entry_count: self.entries.len(),
                        },
                    );
                    return Err(err);
                }
            };
            let candidate = VaultFileEnvelope {
                v: self.envelope.v,
                wrapped_dek: self.envelope.wrapped_dek.clone(),
                index_nonce,
                encrypted_index,
            };
            #[cfg(feature = "conformance-trace")]
            {
                if let Err(err) = write_envelope_atomic(path, &candidate) {
                    localpass_core::conformance_trace::emit(
                        localpass_core::conformance_trace::RuntimeTransition::VaultWriteCommitted {
                            ok: false,
                            entry_count: self.entries.len(),
                        },
                    );
                    return Err(err);
                }
            }
            #[cfg(not(feature = "conformance-trace"))]
            write_envelope_atomic(path, &candidate)?;
            self.envelope = candidate;
        }
        for entry in &mut self.entries {
            entry.zeroize();
        }
        self.entries = next_entries;
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::VaultWriteCommitted {
                ok: true,
                entry_count: self.entries.len(),
            },
        );
        Ok(())
    }

    /// Adds a new entry (canonicalizing its origin) and persists if file-backed.
    pub fn add_entry(&mut self, new_entry: NewVaultEntry) -> Result<VaultEntry, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        if let Some(secret) = &new_entry.totp_secret {
            crate::totp::decode_totp_secret(secret)?;
        }
        let canon = OriginValidator::new(true).canonicalize(&new_entry.origin)?;
        let now = now_unix_secs();
        let entry = VaultEntry {
            entry_id: Uuid::new_v4().to_string(),
            origin: canon.canonical,
            allow_subdomains: new_entry.allow_subdomains,
            username: new_entry.username.clone(),
            secret: new_entry.secret.clone(),
            totp_secret: new_entry.totp_secret.clone(),
            password_history: PasswordHistory::default(),
            created_at: now,
            updated_at: now,
        };
        let mut next_entries = self.entries.clone();
        next_entries.push(entry.clone());
        self.commit_entries(next_entries)?;
        Ok(entry)
    }

    /// Inserts or replaces an entry with an explicit `entry_id` and timestamps.
    pub fn upsert_entry(&mut self, mut entry: VaultEntry) -> Result<(), VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        if let Some(secret) = &entry.totp_secret {
            crate::totp::decode_totp_secret(secret)?;
        }
        if !entry.password_history.is_empty() {
            let _ = entry.password_history.encode()?;
        }
        let canon = OriginValidator::new(true).canonicalize(&entry.origin)?;
        entry.origin = canon.canonical;
        let mut next_entries = self.entries.clone();
        if let Some(existing) = next_entries
            .iter_mut()
            .find(|e| e.entry_id == entry.entry_id)
        {
            *existing = entry;
        } else {
            next_entries.push(entry);
        }
        self.commit_entries(next_entries)?;
        Ok(())
    }

    /// Removes an entry by `entry_id`. Returns `true` if removed.
    pub fn remove_entry(&mut self, entry_id: &str) -> Result<bool, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let before = self.entries.len();
        let mut next_entries = self.entries.clone();
        next_entries.retain(|e| e.entry_id != entry_id);
        let removed = next_entries.len() != before;
        if removed {
            self.commit_entries(next_entries)?;
        }
        Ok(removed)
    }

    /// Fetches a cloned entry by `entry_id`.
    pub fn get_entry(&self, entry_id: &str) -> Result<Option<VaultEntry>, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        Ok(self
            .entries
            .iter()
            .find(|e| e.entry_id == entry_id)
            .cloned())
    }

    /// Lists all entries currently stored in the unlocked vault.
    pub fn list_entries(&self) -> Result<Vec<VaultEntry>, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        Ok(self.entries.clone())
    }

    /// Validates `origin` vs `top_level_origin` and returns matching entries,
    /// with exact origin matches ordered before `allow_subdomains` matches.
    pub fn lookup_origin(
        &self,
        origin: &str,
        top_level_origin: &str,
        allow_dev_localhost: bool,
    ) -> Result<Vec<VaultEntry>, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let validator = OriginValidator::new(allow_dev_localhost);
        let req = validator.validate_frame_origins(origin, top_level_origin)?;

        let mut exact = Vec::new();
        let mut subdomain = Vec::new();
        for entry in &self.entries {
            if let Ok(true) = validator.matches_entry(&req, &entry.origin, entry.allow_subdomains) {
                if entry.origin == req.canonical {
                    exact.push(entry.clone());
                } else {
                    subdomain.push(entry.clone());
                }
            }
        }
        exact.extend(subdomain);
        Ok(exact)
    }

    /// Exports an unencrypted in-memory `VaultSnapshot` (for `OfflineBackup::export`).
    pub fn export_snapshot(&self) -> Result<VaultSnapshot, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        Ok(VaultSnapshot {
            v: VAULT_FORMAT_VERSION,
            created_at: now_unix_secs(),
            entries: self.entries.iter().map(BackupVaultEntry::from).collect(),
        })
    }

    /// Plans a deterministic LPBK merge without modifying the vault (`spec/protocol.md` §7.3).
    pub fn plan_merge_snapshot(&self, snapshot: &VaultSnapshot) -> Result<MergePlan, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let validated = validate_and_canonicalize_snapshot(snapshot)?;
        let (plan, _) = classify_merge(&self.entries, validated);
        Ok(plan)
    }

    /// Commits a deterministic LPBK merge using explicit conflict decisions (`spec/protocol.md` §7.3).
    ///
    /// Conflicts omitted from `decisions` always default to `MergeResolution::KeepLocal`.
    pub fn merge_snapshot(
        &mut self,
        snapshot: VaultSnapshot,
        decisions: &std::collections::BTreeMap<String, MergeDecision>,
        now_epoch_sec: u64,
    ) -> Result<MergeCommitSummary, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        if now_epoch_sec > i64::MAX as u64 {
            return Err(VaultError::InvalidBackupFormat(
                "now_epoch_sec exceeds i64::MAX".into(),
            ));
        }
        let validated = validate_and_canonicalize_snapshot(&snapshot)?;
        let (plan, classified) = classify_merge(&self.entries, validated);

        let conflict_map: std::collections::HashMap<&str, &MergeConflict> = plan
            .conflicts
            .iter()
            .map(|c| (c.conflict_id.as_str(), c))
            .collect();

        let mut replace_targets = std::collections::HashSet::new();
        for (conflict_id, decision) in decisions {
            let conflict = conflict_map.get(conflict_id.as_str()).ok_or_else(|| {
                VaultError::InvalidBackupFormat(format!(
                    "unknown merge conflict ID '{conflict_id}'"
                ))
            })?;
            match decision.resolution {
                MergeResolution::KeepLocal => {}
                MergeResolution::KeepBoth => {
                    if conflict.kind != MergeConflictKind::SameOriginUsername {
                        return Err(VaultError::InvalidBackupFormat(format!(
                            "KEEP_BOTH is not allowed for conflict kind {:?} ('{conflict_id}')",
                            conflict.kind
                        )));
                    }
                }
                MergeResolution::ReplaceLocal => {
                    if !decision.confirmed {
                        return Err(VaultError::InvalidBackupFormat(format!(
                            "REPLACE_LOCAL requires explicit confirmation for '{conflict_id}'"
                        )));
                    }
                    if conflict.kind == MergeConflictKind::OriginDivergence
                        && !decision.origin_rebind_confirmed
                    {
                        return Err(VaultError::InvalidBackupFormat(format!(
                            "ORIGIN_DIVERGENCE REPLACE_LOCAL requires origin_rebind_confirmed for '{conflict_id}'"
                        )));
                    }
                    if !replace_targets.insert(conflict.local_entry_id.as_str()) {
                        return Err(VaultError::InvalidBackupFormat(format!(
                            "multiple REPLACE_LOCAL decisions target local entry '{}'",
                            conflict.local_entry_id
                        )));
                    }
                }
            }
        }

        let mut next_entries = self.entries.clone();
        let mut added = 0usize;
        let mut replaced = 0usize;
        let mut kept_local = 0usize;
        let mut kept_both = 0usize;
        let mut unchanged = 0usize;

        for item in classified {
            match item.outcome {
                ClassifiedOutcome::AddNew => {
                    next_entries.push(item.backup);
                    added += 1;
                }
                ClassifiedOutcome::Unchanged => {
                    unchanged += 1;
                }
                ClassifiedOutcome::Conflict(conflict) => {
                    let decision = decisions
                        .get(&conflict.conflict_id)
                        .copied()
                        .unwrap_or_else(MergeDecision::keep_local);
                    match decision.resolution {
                        MergeResolution::KeepLocal => {
                            kept_local += 1;
                        }
                        MergeResolution::KeepBoth => {
                            next_entries.push(item.backup);
                            kept_both += 1;
                        }
                        MergeResolution::ReplaceLocal => {
                            let target = next_entries
                                .iter_mut()
                                .find(|e| e.entry_id == conflict.local_entry_id)
                                .ok_or_else(|| {
                                    VaultError::InvalidBackupFormat(
                                        "target local entry disappeared during merge".into(),
                                    )
                                })?;
                            let history = resolve_replacement_history(
                                target,
                                &item.backup,
                                conflict.kind,
                                now_epoch_sec,
                            );
                            let (origin, created_at) = match conflict.kind {
                                MergeConflictKind::OriginDivergence => {
                                    (item.backup.origin.clone(), item.backup.created_at)
                                }
                                MergeConflictKind::SameId
                                | MergeConflictKind::SameOriginUsername => {
                                    (target.origin.clone(), target.created_at)
                                }
                            };
                            let updated = VaultEntry {
                                entry_id: target.entry_id.clone(),
                                origin,
                                allow_subdomains: item.backup.allow_subdomains,
                                username: item.backup.username.clone(),
                                secret: item.backup.secret.clone(),
                                totp_secret: item.backup.totp_secret.clone(),
                                password_history: history,
                                created_at,
                                updated_at: item.backup.updated_at,
                            };
                            *target = updated;
                            replaced += 1;
                        }
                    }
                }
            }
        }

        self.commit_entries(next_entries)?;
        Ok(MergeCommitSummary {
            added,
            replaced,
            kept_local,
            kept_both,
            unchanged,
        })
    }

    /// Imports entries from a restored `VaultSnapshot`, canonicalizing origins and persisting.
    pub fn restore_snapshot(&mut self, snapshot: VaultSnapshot) -> Result<(), VaultError> {
        #[cfg(feature = "conformance-trace")]
        let count = snapshot.entries.len();
        let res = (|| -> Result<(), VaultError> {
            if !self.is_unlocked() {
                return Err(VaultError::Locked);
            }
            let validator = OriginValidator::new(true);
            let mut imported = Vec::with_capacity(snapshot.entries.len());
            let mut ids = std::collections::HashSet::new();
            for entry in &snapshot.entries {
                if entry.entry_id.is_empty()
                    || entry.entry_id.chars().count() > 128
                    || entry.entry_id.chars().any(char::is_control)
                    || !ids.insert(&entry.entry_id)
                {
                    return Err(VaultError::InvalidBackupFormat(
                        "invalid or duplicate vault entry ID".into(),
                    ));
                }
                if let Some(secret) = &entry.totp_secret {
                    crate::totp::decode_totp_secret(secret)?;
                }
                let canon = validator.canonicalize(&entry.origin)?;
                let mut cloned = VaultEntry::from(entry);
                cloned.origin = canon.canonical;
                imported.push(cloned);
            }
            self.commit_entries(imported)?;
            Ok(())
        })();
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::VaultSnapshotRestored {
                ok: res.is_ok(),
                entry_count: if res.is_ok() {
                    count
                } else {
                    self.entries.len()
                },
            },
        );
        res
    }

    fn encrypt_entries(
        dek: &[u8; 32],
        entries: &[VaultEntry],
    ) -> Result<([u8; 12], Vec<u8>), VaultError> {
        let mut stored_entries = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut nonce = [0u8; 12];
            OsRng.fill_bytes(&mut nonce);

            let history_bytes = if entry.password_history.is_empty() {
                None
            } else {
                Some(entry.password_history.encode()?.to_vec())
            };
            let secret_payload = EntrySecretPayload {
                secret: entry.secret.clone(),
                totp_secret: entry.totp_secret.clone(),
                password_history: history_bytes,
            };
            let mut secret_bytes = Zeroizing::new(Vec::new());
            ciborium::into_writer(&secret_payload, &mut *secret_bytes)
                .map_err(|e| VaultError::Cbor(e.to_string()))?;

            let encrypted_secret_payload =
                encrypt_entry_payload(dek, &entry.entry_id, &entry.origin, &nonce, &secret_bytes)?;

            stored_entries.push(StoredEntry {
                entry_id: entry.entry_id.clone(),
                origin: entry.origin.clone(),
                allow_subdomains: entry.allow_subdomains,
                username: entry.username.clone(),
                nonce,
                encrypted_secret_payload,
                created_at: entry.created_at,
                updated_at: entry.updated_at,
            });
        }

        let index = EncryptedVaultIndex {
            v: VAULT_FORMAT_VERSION,
            entries: stored_entries,
        };
        let mut index_bytes = Zeroizing::new(Vec::new());
        ciborium::into_writer(&index, &mut *index_bytes)
            .map_err(|e| VaultError::Cbor(e.to_string()))?;

        let mut index_nonce = [0u8; 12];
        OsRng.fill_bytes(&mut index_nonce);
        let encrypted_index = encrypt_vault_index(dek, &index_nonce, &index_bytes)?;
        Ok((index_nonce, encrypted_index))
    }
}

fn write_envelope_atomic(path: &Path, envelope: &VaultFileEnvelope) -> Result<(), VaultError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let mut out = Vec::from(VAULT_FILE_MAGIC.as_slice());
    ciborium::into_writer(envelope, &mut out).map_err(|e| VaultError::Cbor(e.to_string()))?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(&out)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| VaultError::Io(e.error))?;

    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::LocalSoftwareKeyWrapper;

    #[test]
    fn zero_knowledge_disk_persistence_and_lock_unlock() {
        let dir = std::env::temp_dir().join(format!("lp-vault-test-{}", Uuid::new_v4()));
        let vault_path = dir.join("vault.dat");
        let wrapper = LocalSoftwareKeyWrapper::generate();

        {
            let mut vault = Vault::init(&vault_path, &wrapper).unwrap();
            vault
                .add_entry(NewVaultEntry {
                    origin: "HTTPS://Accounts.Example.COM:443/".to_string(),
                    allow_subdomains: false,
                    username: "alice@example.com".to_string(),
                    secret: "Correct-Horse-Battery-Staple-99".to_string(),
                    totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                })
                .unwrap();
            vault.lock();
            assert!(!vault.is_unlocked());
            assert!(matches!(vault.list_entries(), Err(VaultError::Locked)));
        }

        // Verify zero plaintext on disk
        let raw_bytes = std::fs::read(&vault_path).unwrap();
        let raw_lossy = String::from_utf8_lossy(&raw_bytes);
        assert!(!raw_lossy.contains("example.com"));
        assert!(!raw_lossy.contains("alice"));
        assert!(!raw_lossy.contains("Correct-Horse"));
        assert!(!raw_lossy.contains("JBSWY3DPEHPK3PXP"));

        // Reopen locked, unlock, and lookup
        let mut reopened = Vault::open_locked(&vault_path).unwrap();
        assert!(!reopened.is_unlocked());
        reopened.unlock(&wrapper).unwrap();
        assert!(reopened.is_unlocked());

        let found = reopened
            .lookup_origin(
                "https://accounts.example.com",
                "https://accounts.example.com",
                false,
            )
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].origin, "https://accounts.example.com");
        assert_eq!(found[0].secret, "Correct-Horse-Battery-Staple-99");

        // Wrong wrapper fails unlock
        let wrong = LocalSoftwareKeyWrapper::generate();
        let mut reopened2 = Vault::open_locked(&vault_path).unwrap();
        assert!(reopened2.unlock(&wrong).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_history_persists_in_vault_but_omitted_from_lpbk_snapshot() {
        let dir = std::env::temp_dir().join(format!("lp-vault-hist-{}", Uuid::new_v4()));
        let vault_path = dir.join("vault.dat");
        let wrapper = LocalSoftwareKeyWrapper::generate();

        let mut vault = Vault::init(&vault_path, &wrapper).unwrap();
        let mut entry = vault
            .add_entry(NewVaultEntry {
                origin: "https://example.com".to_string(),
                allow_subdomains: false,
                username: "alice".to_string(),
                secret: "initial-pw".to_string(),
                totp_secret: None,
            })
            .unwrap();

        let next_hist = entry
            .password_history
            .displace_strict(&entry.secret, "rotated-pw", 1_700_000_001)
            .unwrap()
            .unwrap();
        entry.secret = "rotated-pw".to_string();
        entry.password_history = next_hist;
        vault.upsert_entry(entry.clone()).unwrap();

        // Snapshot for LPBK must not carry password_history
        let snap = vault.export_snapshot().unwrap();
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].secret, "rotated-pw");

        vault.lock();
        let mut reopened = Vault::open_locked(&vault_path).unwrap();
        reopened.unlock(&wrapper).unwrap();
        let loaded = reopened.get_entry(&entry.entry_id).unwrap().unwrap();
        assert_eq!(loaded.secret, "rotated-pw");
        assert_eq!(
            loaded.password_history.pinned.as_ref().unwrap().password,
            "initial-pw"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_disk_commit_leaves_in_memory_vault_unchanged() {
        let dir = std::env::temp_dir().join(format!("lp-vault-fail-{}", Uuid::new_v4()));
        let vault_path = dir.join("vault.dat");
        let wrapper = LocalSoftwareKeyWrapper::generate();

        let mut vault = Vault::init(&vault_path, &wrapper).unwrap();
        let initial = vault
            .add_entry(NewVaultEntry {
                origin: "https://example.com".to_string(),
                allow_subdomains: false,
                username: "alice".to_string(),
                secret: "pw-1".to_string(),
                totp_secret: None,
            })
            .unwrap();

        // Replace target file with a directory so persist(path) fails
        std::fs::remove_file(&vault_path).unwrap();
        std::fs::create_dir_all(&vault_path).unwrap();

        let res = vault.add_entry(NewVaultEntry {
            origin: "https://other.example".to_string(),
            allow_subdomains: false,
            username: "bob".to_string(),
            secret: "pw-2".to_string(),
            totp_secret: None,
        });
        assert!(res.is_err());
        let entries = vault.list_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].entry_id, initial.entry_id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upsert_rejects_oversized_password_history() {
        let wrapper = LocalSoftwareKeyWrapper::generate();
        let mut vault = Vault::in_memory(&wrapper).unwrap();
        let mut entry = vault
            .add_entry(NewVaultEntry {
                origin: "https://example.com".to_string(),
                allow_subdomains: false,
                username: "alice".to_string(),
                secret: "pw-1".to_string(),
                totp_secret: None,
            })
            .unwrap();
        entry.password_history = PasswordHistory {
            pinned: Some(crate::password_history::HistoryValue {
                password: "x".repeat(4100),
                replaced_at: 1,
            }),
            recent: Vec::new(),
        };
        assert!(vault.upsert_entry(entry).is_err());
    }

    fn make_backup_entry(
        entry_id: &str,
        origin: &str,
        username: &str,
        secret: &str,
        created_at: u64,
        updated_at: u64,
    ) -> BackupVaultEntry {
        BackupVaultEntry {
            entry_id: entry_id.to_string(),
            origin: origin.to_string(),
            allow_subdomains: false,
            username: username.to_string(),
            secret: secret.to_string(),
            totp_secret: None,
            created_at,
            updated_at,
        }
    }

    #[test]
    fn merge_snapshot_preserves_local_newer_entry_and_history_by_default() {
        let wrapper = LocalSoftwareKeyWrapper::generate();
        let mut vault = Vault::in_memory(&wrapper).unwrap();
        let mut local = VaultEntry {
            entry_id: "id-1".to_string(),
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "alice".to_string(),
            secret: "new-pw".to_string(),
            totp_secret: None,
            password_history: PasswordHistory::default()
                .displace_strict("old-pw", "new-pw", 100)
                .unwrap()
                .unwrap(),
            created_at: 10,
            updated_at: 200,
        };
        vault.upsert_entry(local.clone()).unwrap();

        let snap = VaultSnapshot {
            v: 1,
            created_at: 150,
            entries: vec![
                make_backup_entry("id-1", "https://bank.example", "alice", "older-pw", 10, 50),
                make_backup_entry("id-2", "https://shop.example", "bob", "shop-pw", 20, 30),
            ],
        };
        let plan = vault.plan_merge_snapshot(&snap).unwrap();
        assert_eq!(plan.add_count, 1);
        assert_eq!(plan.unchanged_count, 0);
        assert_eq!(plan.conflicts.len(), 1);
        assert_eq!(plan.conflicts[0].kind, MergeConflictKind::SameId);
        assert!(plan.conflicts[0].local_has_history);

        let summary = vault
            .merge_snapshot(snap, &std::collections::BTreeMap::new(), 300)
            .unwrap();
        assert_eq!(summary.added, 1);
        assert_eq!(summary.kept_local, 1);
        assert_eq!(summary.replaced, 0);

        local = vault.get_entry("id-1").unwrap().unwrap();
        assert_eq!(local.secret, "new-pw");
        assert_eq!(local.updated_at, 200);
        assert_eq!(
            local.password_history.pinned.as_ref().unwrap().password,
            "old-pw"
        );
        assert!(vault.get_entry("id-2").unwrap().is_some());
    }

    #[test]
    fn merge_same_id_username_change_clears_history_while_same_username_preserves() {
        let wrapper = LocalSoftwareKeyWrapper::generate();
        let mut vault = Vault::in_memory(&wrapper).unwrap();
        let hist = PasswordHistory::default()
            .displace_strict("acct-a-old", "acct-a-now", 100)
            .unwrap()
            .unwrap();
        vault
            .upsert_entry(VaultEntry {
                entry_id: "id-same".to_string(),
                origin: "https://svc.example".to_string(),
                allow_subdomains: false,
                username: "alice".to_string(),
                secret: "acct-a-now".to_string(),
                totp_secret: None,
                password_history: hist.clone(),
                created_at: 10,
                updated_at: 100,
            })
            .unwrap();

        // Same username: preserve & displace history
        let same_user_snap = VaultSnapshot {
            v: 1,
            created_at: 200,
            entries: vec![make_backup_entry(
                "id-same",
                "https://svc.example",
                "alice",
                "acct-a-backup",
                10,
                200,
            )],
        };
        let mut decisions = std::collections::BTreeMap::new();
        decisions.insert(
            "id-same".to_string(),
            MergeDecision::replace_local(true, false),
        );
        vault
            .merge_snapshot(same_user_snap, &decisions, 250)
            .unwrap();
        let after_same = vault.get_entry("id-same").unwrap().unwrap();
        assert_eq!(after_same.secret, "acct-a-backup");
        assert_eq!(
            after_same
                .password_history
                .pinned
                .as_ref()
                .unwrap()
                .password,
            "acct-a-old"
        );
        assert_eq!(after_same.password_history.recent[0].password, "acct-a-now");

        // Username changed: clear history so Account A passwords never leak onto Account B
        let diff_user_snap = VaultSnapshot {
            v: 1,
            created_at: 300,
            entries: vec![make_backup_entry(
                "id-same",
                "https://svc.example",
                "bob",
                "acct-b-pw",
                10,
                300,
            )],
        };
        let plan = vault.plan_merge_snapshot(&diff_user_snap).unwrap();
        assert!(plan.conflicts[0].username_changed);
        vault
            .merge_snapshot(diff_user_snap, &decisions, 350)
            .unwrap();
        let after_diff = vault.get_entry("id-same").unwrap().unwrap();
        assert_eq!(after_diff.username, "bob");
        assert_eq!(after_diff.secret, "acct-b-pw");
        assert!(after_diff.password_history.is_empty());
    }

    #[test]
    fn merge_origin_divergence_enforces_rebind_confirmation_and_clears_history() {
        let wrapper = LocalSoftwareKeyWrapper::generate();
        let mut vault = Vault::in_memory(&wrapper).unwrap();
        vault
            .upsert_entry(VaultEntry {
                entry_id: "id-div".to_string(),
                origin: "https://old.example".to_string(),
                allow_subdomains: false,
                username: "alice".to_string(),
                secret: "old-secret".to_string(),
                totp_secret: None,
                password_history: PasswordHistory::default()
                    .displace_strict("older", "old-secret", 50)
                    .unwrap()
                    .unwrap(),
                created_at: 10,
                updated_at: 100,
            })
            .unwrap();

        let snap = VaultSnapshot {
            v: 1,
            created_at: 200,
            entries: vec![make_backup_entry(
                "id-div",
                "https://new.example",
                "alice",
                "new-secret",
                20,
                200,
            )],
        };

        // Missing origin_rebind_confirmed -> rejected
        let mut bad = std::collections::BTreeMap::new();
        bad.insert(
            "id-div".to_string(),
            MergeDecision::replace_local(true, false),
        );
        assert!(vault.merge_snapshot(snap.clone(), &bad, 210).is_err());

        // KEEP_BOTH disallowed for ORIGIN_DIVERGENCE
        let mut bad_both = std::collections::BTreeMap::new();
        bad_both.insert("id-div".to_string(), MergeDecision::keep_both());
        assert!(vault.merge_snapshot(snap.clone(), &bad_both, 210).is_err());

        // Explicit confirmation succeeds, updates origin/created_at, clears history
        let mut ok = std::collections::BTreeMap::new();
        ok.insert(
            "id-div".to_string(),
            MergeDecision::replace_local(true, true),
        );
        vault.merge_snapshot(snap, &ok, 210).unwrap();
        let updated = vault.get_entry("id-div").unwrap().unwrap();
        assert_eq!(updated.origin, "https://new.example");
        assert_eq!(updated.created_at, 20);
        assert_eq!(updated.updated_at, 200);
        assert!(updated.password_history.is_empty());
    }

    #[test]
    fn merge_same_origin_username_rejects_double_replace_and_supports_keep_both() {
        let wrapper = LocalSoftwareKeyWrapper::generate();
        let mut vault = Vault::in_memory(&wrapper).unwrap();
        vault
            .upsert_entry(VaultEntry {
                entry_id: "local-1".to_string(),
                origin: "https://app.example".to_string(),
                allow_subdomains: false,
                username: "alice".to_string(),
                secret: "local-pw".to_string(),
                totp_secret: None,
                password_history: PasswordHistory::default(),
                created_at: 10,
                updated_at: 100,
            })
            .unwrap();

        let snap = VaultSnapshot {
            v: 1,
            created_at: 200,
            entries: vec![
                make_backup_entry("bak-1", "https://app.example", "alice", "pw-a", 15, 150),
                make_backup_entry("bak-2", "https://app.example", "alice", "pw-b", 16, 160),
            ],
        };

        // Two REPLACE_LOCAL targeting the same local_entry_id -> fail closed
        let mut double_replace = std::collections::BTreeMap::new();
        double_replace.insert(
            "bak-1".to_string(),
            MergeDecision::replace_local(true, false),
        );
        double_replace.insert(
            "bak-2".to_string(),
            MergeDecision::replace_local(true, false),
        );
        assert!(vault
            .merge_snapshot(snap.clone(), &double_replace, 210)
            .is_err());

        // KEEP_BOTH adds backup entry while preserving local entry
        let mut decisions = std::collections::BTreeMap::new();
        decisions.insert("bak-1".to_string(), MergeDecision::keep_both());
        decisions.insert("bak-2".to_string(), MergeDecision::keep_local());
        let summary = vault.merge_snapshot(snap, &decisions, 210).unwrap();
        assert_eq!(summary.kept_both, 1);
        assert_eq!(summary.kept_local, 1);
        assert_eq!(vault.list_entries().unwrap().len(), 2);
    }

    #[test]
    fn merge_validation_rejects_overflow_timestamps_bidi_username_and_empty_secret() {
        let wrapper = LocalSoftwareKeyWrapper::generate();
        let vault = Vault::in_memory(&wrapper).unwrap();

        let bad_ts = VaultSnapshot {
            v: 1,
            created_at: 1,
            entries: vec![make_backup_entry(
                "id-1",
                "https://a.example",
                "alice",
                "pw",
                1,
                (i64::MAX as u64) + 1,
            )],
        };
        assert!(vault.plan_merge_snapshot(&bad_ts).is_err());

        let bad_bidi = VaultSnapshot {
            v: 1,
            created_at: 1,
            entries: vec![make_backup_entry(
                "id-1",
                "https://a.example",
                "alice\u{202E}evil",
                "pw",
                1,
                2,
            )],
        };
        assert!(vault.plan_merge_snapshot(&bad_bidi).is_err());

        let bad_blank = VaultSnapshot {
            v: 1,
            created_at: 1,
            entries: vec![make_backup_entry(
                "id-1",
                "https://a.example",
                "   ",
                "pw",
                1,
                2,
            )],
        };
        assert!(vault.plan_merge_snapshot(&bad_blank).is_err());

        let bad_secret = VaultSnapshot {
            v: 1,
            created_at: 1,
            entries: vec![make_backup_entry(
                "id-1",
                "https://a.example",
                "alice",
                "",
                1,
                2,
            )],
        };
        assert!(vault.plan_merge_snapshot(&bad_secret).is_err());
    }
}

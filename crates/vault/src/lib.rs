//! LocalPass zero-knowledge credential vault, per-entry HKDF/AES-GCM crypto,
//! DeviceKeyWrapper abstraction, and `LPBK` offline encrypted backups.

pub mod backup;
pub mod crypto;
pub mod error;
pub mod password_history;
mod totp;
pub mod vault;

pub use backup::{
    OfflineBackup, RecoveryKey, BACKUP_ARGON2_M_KIB, BACKUP_ARGON2_P, BACKUP_ARGON2_T,
    BACKUP_HKDF_INFO, BACKUP_MAGIC, BACKUP_VERSION,
};
pub use crypto::{
    decrypt_entry_payload, decrypt_vault_index, derive_entry_key, derive_index_key,
    encrypt_entry_payload, encrypt_vault_index, entry_aad, DeviceKeyWrapper,
    LocalSoftwareKeyWrapper, VAULT_HKDF_SALT, VAULT_INDEX_AAD, VAULT_INDEX_INFO,
};
pub use error::VaultError;
pub use password_history::{HistoryValue, PasswordHistory, MAX_HISTORY_BYTES, MAX_RECENT_HISTORY};
pub use totp::{generate_totp_code, generate_totp_code_with_period, is_valid_totp_secret};
pub use vault::{
    BackupVaultEntry, MergeCommitSummary, MergeConflict, MergeConflictKind, MergeDecision,
    MergePlan, MergeResolution, NewVaultEntry, Vault, VaultEntry, VaultSnapshot,
};

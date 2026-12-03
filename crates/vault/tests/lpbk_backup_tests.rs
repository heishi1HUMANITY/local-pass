use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use ciborium::value::Value;
use hkdf::Hkdf;
use localpass_vault::{
    generate_totp_code, BackupVaultEntry, LocalSoftwareKeyWrapper, NewVaultEntry, OfflineBackup,
    RecoveryKey, Vault, VaultSnapshot, BACKUP_ARGON2_M_KIB, BACKUP_ARGON2_P, BACKUP_ARGON2_T,
    BACKUP_HKDF_INFO, BACKUP_MAGIC, BACKUP_VERSION,
};
use sha2::Sha256;
use std::collections::BTreeSet;
use uuid::Uuid;

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn cbor_map_keys(value: &Value) -> BTreeSet<String> {
    let entries = value.as_map().expect("expected CBOR map");
    entries
        .iter()
        .map(|(k, _)| k.as_text().expect("CBOR map key must be text").to_string())
        .collect()
}

fn build_raw_lpbk_blob(
    snapshot_value: &Value,
    recovery_key: &RecoveryKey,
    passphrase: Option<&str>,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Vec<u8> {
    let has_passphrase = passphrase.is_some();
    let header = Value::Map(vec![
        (
            Value::Text("v".into()),
            Value::Integer(BACKUP_VERSION.into()),
        ),
        (Value::Text("kdf".into()), Value::Text("argon2id".into())),
        (
            Value::Text("m_kib".into()),
            Value::Integer(BACKUP_ARGON2_M_KIB.into()),
        ),
        (
            Value::Text("t".into()),
            Value::Integer(BACKUP_ARGON2_T.into()),
        ),
        (
            Value::Text("p".into()),
            Value::Integer(BACKUP_ARGON2_P.into()),
        ),
        (Value::Text("salt".into()), Value::Bytes(salt.to_vec())),
        (Value::Text("nonce".into()), Value::Bytes(nonce.to_vec())),
        (
            Value::Text("has_passphrase".into()),
            Value::Bool(has_passphrase),
        ),
    ]);
    let mut header_cbor = Vec::new();
    ciborium::into_writer(&header, &mut header_cbor).unwrap();

    let mut aad = Vec::with_capacity(10 + header_cbor.len());
    aad.extend_from_slice(BACKUP_MAGIC);
    aad.extend_from_slice(&(header_cbor.len() as u32).to_be_bytes());
    aad.extend_from_slice(&header_cbor);

    let mut pass_key = [0u8; 32];
    if let Some(pass) = passphrase {
        let params = Params::new(
            BACKUP_ARGON2_M_KIB,
            BACKUP_ARGON2_T,
            BACKUP_ARGON2_P,
            Some(32),
        )
        .unwrap();
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        argon2
            .hash_password_into(pass.as_bytes(), &salt, &mut pass_key)
            .unwrap();
    }

    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(recovery_key.as_bytes());
    ikm[32..].copy_from_slice(&pass_key);
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut backup_kek = [0u8; 32];
    hk.expand(BACKUP_HKDF_INFO, &mut backup_kek).unwrap();

    let mut snapshot_cbor = Vec::new();
    ciborium::into_writer(snapshot_value, &mut snapshot_cbor).unwrap();

    let cipher = Aes256Gcm::new_from_slice(&backup_kek).unwrap();
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &snapshot_cbor,
                aad: &aad,
            },
        )
        .unwrap();

    let mut blob = Vec::with_capacity(aad.len() + ciphertext.len());
    blob.extend_from_slice(&aad);
    blob.extend_from_slice(&ciphertext);
    blob
}

#[test]
fn backup_projection_encodes_only_active_secret_and_v1_fields() {
    let wrapper = LocalSoftwareKeyWrapper::generate();
    let mut vault = Vault::in_memory(&wrapper).unwrap();

    let mut entry = vault
        .add_entry(NewVaultEntry {
            origin: "https://accounts.example.com".into(),
            allow_subdomains: false,
            username: "alice@example.com".into(),
            secret: "superseded-secret-v1".into(),
            totp_secret: None,
        })
        .unwrap();

    // Rotate the password via upsert_entry so only the active secret remains.
    entry.secret = "active-secret-v2".into();
    entry.updated_at = entry.created_at.saturating_add(10);
    vault.upsert_entry(entry.clone()).unwrap();

    let snapshot = vault.export_snapshot().unwrap();
    assert_eq!(snapshot.v, BACKUP_VERSION);
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].secret, "active-secret-v2");
    assert_eq!(snapshot.entries[0].totp_secret, None);

    // Inspect raw CBOR projection to verify only v1 active-secret fields are encoded.
    let mut snapshot_cbor = Vec::new();
    ciborium::into_writer(&snapshot, &mut snapshot_cbor).unwrap();
    assert!(contains_subsequence(&snapshot_cbor, b"active-secret-v2"));
    assert!(!contains_subsequence(
        &snapshot_cbor,
        b"superseded-secret-v1"
    ));

    let raw_snapshot: Value = ciborium::from_reader(snapshot_cbor.as_slice()).unwrap();
    let expected_snapshot_keys: BTreeSet<String> = ["v", "created_at", "entries"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(cbor_map_keys(&raw_snapshot), expected_snapshot_keys);

    let entries_val = raw_snapshot
        .as_map()
        .unwrap()
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some("entries")).then_some(v))
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(entries_val.len(), 1);

    let expected_entry_keys: BTreeSet<String> = [
        "entry_id",
        "origin",
        "allow_subdomains",
        "username",
        "secret",
        "created_at",
        "updated_at",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(cbor_map_keys(&entries_val[0]), expected_entry_keys);

    // Encrypted LPBK export must conceal secrets and restore only the active secret.
    let rk = RecoveryKey::from_bytes([0x33; 32]);
    let blob = OfflineBackup::export(&snapshot, &rk, None).unwrap();
    assert!(!contains_subsequence(&blob, b"active-secret-v2"));
    assert!(!contains_subsequence(&blob, b"superseded-secret-v1"));

    let restored = OfflineBackup::restore(&blob, &rk, None).unwrap();
    assert_eq!(restored, snapshot);
    assert_eq!(restored.entries[0].secret, "active-secret-v2");
}

#[test]
fn legacy_v1_fixture_without_totp_key_restores_into_vault() {
    let rk = RecoveryKey::from_bytes([0x44; 32]);
    let legacy_entry = Value::Map(vec![
        (
            Value::Text("entry_id".into()),
            Value::Text("11111111-2222-4333-8444-555555555555".into()),
        ),
        (
            Value::Text("origin".into()),
            Value::Text("https://legacy.example.com".into()),
        ),
        (Value::Text("allow_subdomains".into()), Value::Bool(true)),
        (
            Value::Text("username".into()),
            Value::Text("legacy-user".into()),
        ),
        (
            Value::Text("secret".into()),
            Value::Text("legacy-v1-secret".into()),
        ),
        (
            Value::Text("created_at".into()),
            Value::Integer(1_700_000_001u64.into()),
        ),
        (
            Value::Text("updated_at".into()),
            Value::Integer(1_700_000_002u64.into()),
        ),
    ]);
    let legacy_snapshot = Value::Map(vec![
        (Value::Text("v".into()), Value::Integer(1u64.into())),
        (
            Value::Text("created_at".into()),
            Value::Integer(1_700_000_010u64.into()),
        ),
        (
            Value::Text("entries".into()),
            Value::Array(vec![legacy_entry]),
        ),
    ]);

    for (passphrase, salt, nonce) in [
        (None, [0x11; 16], [0x21; 12]),
        (Some("legacy-passphrase"), [0x12; 16], [0x22; 12]),
    ] {
        let blob = build_raw_lpbk_blob(&legacy_snapshot, &rk, passphrase, salt, nonce);
        let restored = OfflineBackup::restore(&blob, &rk, passphrase).unwrap();
        assert_eq!(restored.v, 1);
        assert_eq!(restored.created_at, 1_700_000_010);
        assert_eq!(restored.entries.len(), 1);
        assert_eq!(
            restored.entries[0].entry_id,
            "11111111-2222-4333-8444-555555555555"
        );
        assert_eq!(restored.entries[0].origin, "https://legacy.example.com");
        assert!(restored.entries[0].allow_subdomains);
        assert_eq!(restored.entries[0].username, "legacy-user");
        assert_eq!(restored.entries[0].secret, "legacy-v1-secret");
        assert_eq!(restored.entries[0].totp_secret, None);

        let wrapper = LocalSoftwareKeyWrapper::generate();
        let mut vault = Vault::in_memory(&wrapper).unwrap();
        vault.restore_snapshot(restored).unwrap();
        let loaded = vault
            .get_entry("11111111-2222-4333-8444-555555555555")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.secret, "legacy-v1-secret");
        assert_eq!(loaded.totp_secret, None);
    }
}

#[test]
fn lpbk_round_trip_preserves_optional_totp_and_rejects_invalid_totp_on_restore() {
    let dir = std::env::temp_dir().join(format!("lp-lpbk-totp-{}", Uuid::new_v4()));
    let vault_path = dir.join("vault.dat");
    let wrapper = LocalSoftwareKeyWrapper::generate();

    let mut source = Vault::init(&vault_path, &wrapper).unwrap();
    let plain_entry = source
        .add_entry(NewVaultEntry {
            origin: "https://plain.example.com".into(),
            allow_subdomains: false,
            username: "plain@example.com".into(),
            secret: "plain-password-1".into(),
            totp_secret: None,
        })
        .unwrap();
    let totp_entry = source
        .add_entry(NewVaultEntry {
            origin: "https://totp.example.com".into(),
            allow_subdomains: false,
            username: "totp@example.com".into(),
            secret: "totp-password-2".into(),
            totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
        })
        .unwrap();

    let snapshot = source.export_snapshot().unwrap();
    let mut snapshot_cbor = Vec::new();
    ciborium::into_writer(&snapshot, &mut snapshot_cbor).unwrap();
    let raw_snapshot: Value = ciborium::from_reader(snapshot_cbor.as_slice()).unwrap();
    let raw_entries = raw_snapshot
        .as_map()
        .unwrap()
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some("entries")).then_some(v))
        .unwrap()
        .as_array()
        .unwrap();
    assert!(!cbor_map_keys(&raw_entries[0]).contains("totp_secret"));
    assert!(cbor_map_keys(&raw_entries[1]).contains("totp_secret"));

    let rk = RecoveryKey::generate();
    for passphrase in [None, Some("backup-passphrase-totp")] {
        let blob = OfflineBackup::export(&snapshot, &rk, passphrase).unwrap();
        let restored_snapshot = OfflineBackup::restore(&blob, &rk, passphrase).unwrap();
        assert_eq!(restored_snapshot, snapshot);

        let restored_path = dir.join(format!("restored-{}.dat", Uuid::new_v4()));
        {
            let mut target = Vault::init(&restored_path, &wrapper).unwrap();
            target.restore_snapshot(restored_snapshot).unwrap();
            target.lock();
        }
        let mut reopened = Vault::open_locked(&restored_path).unwrap();
        reopened.unlock(&wrapper).unwrap();

        let restored_plain = reopened.get_entry(&plain_entry.entry_id).unwrap().unwrap();
        assert_eq!(restored_plain.secret, "plain-password-1");
        assert_eq!(restored_plain.totp_secret, None);

        let restored_totp = reopened.get_entry(&totp_entry.entry_id).unwrap().unwrap();
        assert_eq!(restored_totp.secret, "totp-password-2");
        let totp_secret = restored_totp.totp_secret.as_deref().unwrap();
        assert_eq!(totp_secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(generate_totp_code(totp_secret, 59).unwrap(), "287082");
    }

    // Invalid Base32 TOTP secret in a restored snapshot must be rejected by Vault::restore_snapshot.
    let bad_snapshot = VaultSnapshot {
        v: BACKUP_VERSION,
        created_at: 1_700_000_000,
        entries: vec![BackupVaultEntry {
            entry_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            origin: "https://invalid-totp.example.com".into(),
            allow_subdomains: false,
            username: "alice".into(),
            secret: "active-secret".into(),
            totp_secret: Some("NOT-VALID-BASE32!!!".into()),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        }],
    };
    let mut target = Vault::in_memory(&wrapper).unwrap();
    assert!(target.restore_snapshot(bad_snapshot).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

use std::sync::Arc;

use localpass_core::{
    BleChunkCodec, Credential, FillAction, FillRequest, FillResponse, FillStatus, OriginValidator,
    ReplayGuard, MAX_CREDENTIAL_TTL_MS, MAX_FRAME_BYTES,
};
use localpass_vault::{
    decrypt_entry_payload, encrypt_entry_payload, LocalSoftwareKeyWrapper, NewVaultEntry,
    OfflineBackup, RecoveryKey, Vault, VaultSnapshot,
};
use proptest::prelude::*;
use tempfile::TempDir;

fn fast_cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(128)
}

fn slow_kdf_cases() -> u32 {
    std::env::var("PROPTEST_KDF_CASES")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(4)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(fast_cases()))]

    #[test]
    fn prop_ble_chunk_roundtrip_any_mtu(
        payload in prop::collection::vec(any::<u8>(), 1..=8192),
        mtu in 20usize..=1024usize,
    ) {
        let mut codec = BleChunkCodec::new(mtu).expect("valid MTU >= 20");
        let chunks = codec.encode_frame(&payload).expect("encode_frame succeeds");
        prop_assert!(!chunks.is_empty());

        let mut decoded = Vec::new();
        for chunk in &chunks {
            prop_assert!(chunk.len() <= mtu);
            if let Some(frame) = codec.push_chunk(chunk).expect("valid chunk") {
                decoded = frame;
            }
        }
        prop_assert_eq!(decoded, payload);
    }

    #[test]
    fn prop_ble_chunk_rejects_corrupted_seq_without_panic(
        payload in prop::collection::vec(any::<u8>(), 64..=1024),
        mtu in 20usize..=48usize,
    ) {
        let mut codec = BleChunkCodec::new(mtu).unwrap();
        let mut chunks = codec.encode_frame(&payload).unwrap();
        prop_assert!(chunks.len() >= 2);
        // Corrupt sequence number of the second chunk.
        chunks[1][1] ^= 0xFF;
        let _ = codec.push_chunk(&chunks[0]).unwrap();
        let res = codec.push_chunk(&chunks[1]);
        prop_assert!(res.is_err());
    }

    #[test]
    fn prop_origin_validator_never_panics_and_enforces_security(
        scheme in prop_oneof![Just("https"), Just("http"), Just("ftp"), Just("javascript"), Just("data")],
        label in "[a-z0-9-]{1,12}",
        tld in prop_oneof![Just("com"), Just("org"), Just("jp"), Just("net")],
        use_punycode in any::<bool>(),
        port in prop::option::of(1024u16..=65000u16),
        other_label in "[a-z0-9]{2,10}",
    ) {
        let host = if use_punycode {
            format!("xn--{label}.{tld}")
        } else {
            format!("{label}.{tld}")
        };
        let url = match port {
            Some(p) => format!("{scheme}://{host}:{p}/login?next=1#frag"),
            None => format!("{scheme}://{host}/login"),
        };

        let validator = OriginValidator::new(false);
        let res = validator.canonicalize(&url);

        if scheme == "https" && !label.starts_with('-') && !label.ends_with('-') && !label.contains("--") {
            if let Ok(canon) = res {
                prop_assert_eq!(canon.idn_warning, use_punycode);
                prop_assert!(canon.canonical.starts_with("https://"));

                let other_origin = format!("https://{other_label}.{tld}");
                if other_origin != canon.canonical {
                    let cross = validator.validate_frame_origins(&canon.canonical, &other_origin);
                    prop_assert!(cross.is_err(), "cross-origin iframe must always fail");
                }
            }
        } else if scheme != "https" {
            prop_assert!(res.is_err(), "non-https origin must be rejected by default");
        }
    }

    #[test]
    fn prop_vault_zero_knowledge_and_aad_integrity(
        label in "[a-z]{4,10}",
        username in "[a-z0-9_]{6,16}",
        secret in "[A-Za-z0-9!@#]{10,24}",
        dek in any::<[u8; 32]>(),
        nonce in any::<[u8; 12]>(),
    ) {
        let origin = format!("https://{label}.example.com");
        let wrong_origin = format!("https://evil-{label}.example.com");
        let entry_id = format!("entry-{label}");

        let ct = encrypt_entry_payload(&dek, &entry_id, &origin, &nonce, secret.as_bytes()).unwrap();
        // Mutating AAD (origin or entry_id) must fail AEAD verification.
        prop_assert!(decrypt_entry_payload(&dek, &entry_id, &wrong_origin, &nonce, &ct).is_err());
        prop_assert!(decrypt_entry_payload(&dek, "wrong-id", &origin, &nonce, &ct).is_err());

        // Locked vault on disk must contain zero plaintext domain, username, or secret.
        let tmp = TempDir::new().unwrap();
        let vault_path = tmp.path().join("prop.vault");
        let wrapper = Arc::new(LocalSoftwareKeyWrapper::generate());
        let mut vault = Vault::init(&vault_path, wrapper.as_ref()).unwrap();
        vault
            .add_entry(NewVaultEntry {
                origin: origin.clone(),
                allow_subdomains: false,
                username: username.clone(),
                secret: secret.clone(),
                totp_secret: None,
            })
            .unwrap();
        vault.lock();
        drop(vault);

        let disk_bytes = std::fs::read(&vault_path).unwrap();
        prop_assert!(!disk_bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
        prop_assert!(!disk_bytes.windows(username.len()).any(|w| w == username.as_bytes()));
        prop_assert!(!disk_bytes.windows(origin.len()).any(|w| w == origin.as_bytes()));
    }

    #[test]
    fn prop_recovery_key_roundtrip_and_single_char_typo_detection(
        raw in any::<[u8; 32]>(),
        flip_idx in 0usize..56usize,
    ) {
        let rk = RecoveryKey::from_bytes(raw);
        let formatted = rk.to_formatted_string();
        let parsed = RecoveryKey::from_formatted_str(&formatted).expect("valid recovery key");
        prop_assert_eq!(parsed.as_bytes(), &raw);

        // Flip one Base32 character in the unhyphenated 56-char key and assert rejection.
        let mut chars: Vec<char> = formatted.chars().filter(|c| *c != '-').collect();
        prop_assert_eq!(chars.len(), 56);
        chars[flip_idx] = if chars[flip_idx] == 'A' { 'B' } else { 'A' };
        let mutated: String = chars.into_iter().collect();
        prop_assert!(RecoveryKey::from_formatted_str(&mutated).is_err());
    }

    #[test]
    fn prop_cbor_fill_messages_and_replay_guard(
        req_id in any::<[u8; 16]>(),
        ts_offset in -29_000i64..=29_000i64,
        ttl_ms in 1u32..=10_000u32,
        username in "[a-z0-9]{3,16}",
        secret in "[A-Za-z0-9]{6,20}",
        is_totp in any::<bool>(),
    ) {
        let now_ms = 1_750_000_000_000u64;
        let req_ts = (now_ms as i64 + ts_offset) as u64;
        let action = if is_totp { FillAction::Totp } else { FillAction::Login };
        let req = FillRequest::new(
            req_id,
            req_ts,
            30_000,
            "https://example.com",
            "https://example.com",
            action,
        );
        let cbor = req.to_cbor().unwrap();
        let decoded = FillRequest::from_cbor(&cbor).unwrap();
        prop_assert_eq!(decoded, req);

        // ReplayGuard accepts first occurrence within +-30s and always rejects duplicate.
        let mut guard = ReplayGuard::default();
        prop_assert!(guard.check_and_record(&req_id, req_ts, now_ms, now_ms).is_ok());
        prop_assert!(guard.check_and_record(&req_id, req_ts, now_ms, now_ms).is_err());

        let cred = Credential {
            username,
            secret,
            max_use_ttl_ms: ttl_ms,
        };
        let resp_res = FillResponse::approved(req_id, cred);
        if ttl_ms <= MAX_CREDENTIAL_TTL_MS {
            let resp = resp_res.expect("ttl <= 5000 must succeed");
            let resp_cbor = resp.to_cbor().unwrap();
            let decoded_resp = FillResponse::from_cbor(&resp_cbor).unwrap();
            prop_assert_eq!(decoded_resp.status, FillStatus::Approved);
        } else {
            prop_assert!(resp_res.is_err(), "ttl > 5000 must be rejected");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(slow_kdf_cases()))]

    #[test]
    fn prop_lpbk_backup_tamper_resistance(
        raw_key in any::<[u8; 32]>(),
        salt in any::<[u8; 16]>(),
        nonce in any::<[u8; 12]>(),
        use_pass in any::<bool>(),
        flip_pos_seed in 0usize..1024usize,
    ) {
        let rk = RecoveryKey::from_bytes(raw_key);
        let passphrase = if use_pass { Some("prop-passphrase-123") } else { None };

        let wrapper = LocalSoftwareKeyWrapper::generate();
        let mut vault = Vault::in_memory(&wrapper).unwrap();
        vault
            .add_entry(NewVaultEntry {
                origin: "https://prop-bank.example.com".to_string(),
                allow_subdomains: false,
                username: "prop_user".to_string(),
                secret: "PropSecret!99".to_string(),
                totp_secret: None,
            })
            .unwrap();
        let snapshot: VaultSnapshot = vault.export_snapshot().unwrap();

        let blob = OfflineBackup::export_deterministic(&snapshot, &rk, passphrase, salt, nonce).unwrap();
        prop_assert!(blob.len() <= MAX_FRAME_BYTES);

        let restored = OfflineBackup::restore(&blob, &rk, passphrase).unwrap();
        prop_assert_eq!(restored.entries.len(), 1);
        prop_assert_eq!(&restored.entries[0].secret, "PropSecret!99");

        // Any bit-flip in header or ciphertext must fail AEAD verification.
        let mut tampered = blob.clone();
        let idx = flip_pos_seed % tampered.len();
        tampered[idx] ^= 0x01;
        prop_assert!(OfflineBackup::restore(&tampered, &rk, passphrase).is_err());
    }
}

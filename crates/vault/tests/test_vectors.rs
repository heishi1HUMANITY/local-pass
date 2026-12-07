use std::path::PathBuf;

use data_encoding::HEXLOWER;
use localpass_core::{
    derive_sas, Credential, FillAction, FillRequest, FillResponse, FillStatus, OriginValidator,
    PairingConfirmation, PairingReady, PairingRequest, PairingResponse, ProtocolError,
};
use localpass_vault::{
    decrypt_entry_payload, derive_entry_key, encrypt_entry_payload, entry_aad, generate_totp_code,
    BackupVaultEntry, OfflineBackup, RecoveryKey, VaultSnapshot,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TestVectors {
    version: u32,
    sas: SasVector,
    hkdf_entry_key: HkdfVector,
    aes_gcm_entry: AesGcmEntryVector,
    cbor_messages: CborVectors,
    totp: TotpVectors,
    recovery_key: RecoveryKeyVector,
    lpbk_backup: LpbkVectors,
    origin_validation: Vec<OriginValidationCase>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct SasVector {
    handshake_hash_hex: String,
    context_utf8: String,
    expected_sas: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct HkdfVector {
    dek_hex: String,
    salt_utf8: String,
    entry_id: String,
    expected_entry_key_hex: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct AesGcmEntryVector {
    dek_hex: String,
    entry_id: String,
    canonical_origin: String,
    nonce_hex: String,
    plaintext_utf8: String,
    plaintext_hex: String,
    expected_aad_utf8: String,
    expected_aad_hex: String,
    expected_ciphertext_hex: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct CborVectors {
    pairing_request: PairingRequestVector,
    pairing_ready_hex: String,
    pairing_confirm_true_hex: String,
    pairing_confirm_false_hex: String,
    pairing_response_accepted: PairingResponseVector,
    fill_request: FillRequestVector,
    fill_response_approved: FillResponseApprovedVector,
    fill_response_denied: FillResponseDeniedVector,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TotpVectors {
    base32_secret: String,
    cases: Vec<TotpCase>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TotpCase {
    unix_secs: u64,
    code: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PairingRequestVector {
    token_hex: String,
    phone_id: String,
    phone_name: String,
    cbor_hex: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PairingResponseVector {
    accepted: bool,
    error: Option<String>,
    cbor_hex: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct FillRequestVector {
    request_id_hex: String,
    timestamp_ms: u64,
    timeout_ms: u32,
    origin: String,
    top_level_origin: String,
    action: String,
    cbor_hex: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct FillResponseApprovedVector {
    request_id_hex: String,
    status: String,
    username: String,
    secret: String,
    max_use_ttl_ms: u32,
    cbor_hex: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct FillResponseDeniedVector {
    request_id_hex: String,
    status: String,
    error: Option<String>,
    cbor_hex: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct RecoveryKeyVector {
    raw_key_hex: String,
    encoded: String,
    checksum_chars: String,
    invalid_checksum_example: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct LpbkVectors {
    without_passphrase: LpbkCaseVector,
    with_passphrase: LpbkCaseVector,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct LpbkCaseVector {
    recovery_key_hex: String,
    recovery_key_encoded: String,
    passphrase: Option<String>,
    salt_hex: String,
    nonce_hex: String,
    snapshot: VaultSnapshot,
    lpbk_hex: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct OriginValidationCase {
    name: String,
    origin: String,
    top_level_origin: String,
    allow_dev_localhost: bool,
    entry_origin: Option<String>,
    allow_subdomains: bool,
    expected_valid: bool,
    expected_canonical: Option<String>,
    expected_idn_warning: bool,
    expected_matches_entry: Option<bool>,
    expected_error_kind: Option<String>,
}

fn spec_test_vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("spec")
        .join("test-vectors.json")
}

fn build_vectors() -> TestVectors {
    // 1. SAS derivation
    let handshake_hash = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed,
        0xfe, 0x0f,
    ];
    let expected_sas = derive_sas(&handshake_hash);

    // 2. HKDF entry key
    let dek = [
        0x4a, 0x7e, 0x91, 0x02, 0x5c, 0x88, 0x3f, 0xd4, 0x19, 0x6b, 0xa0, 0xe7, 0x23, 0x51, 0x8d,
        0xc6, 0x70, 0x94, 0x2a, 0xf3, 0x11, 0x64, 0x82, 0xb5, 0x39, 0x0e, 0xc8, 0x57, 0xa1, 0xd9,
        0x44, 0x6f,
    ];
    let entry_id = "550e8400-e29b-41d4-a716-446655440000";
    let entry_key = derive_entry_key(&dek, entry_id);

    // 3. AES-GCM entry payload + AAD
    let canonical_origin = "https://accounts.example.com";
    let entry_nonce = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44,
    ];
    let entry_plaintext = b"correct-horse-battery-staple";
    let aad = entry_aad(entry_id, canonical_origin);
    let entry_ct = encrypt_entry_payload(
        &dek,
        entry_id,
        canonical_origin,
        &entry_nonce,
        entry_plaintext,
    )
    .unwrap();

    // 4. CBOR messages
    let token = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10,
    ];
    let pair_req =
        PairingRequest::new(token, "11111111-2222-4333-8444-555555555555", "Pixel-9-Pro");
    let pair_req_cbor = pair_req.to_cbor().unwrap();

    let pair_res = PairingResponse::accept();
    let pair_res_cbor = pair_res.to_cbor().unwrap();

    let req_id = [
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99,
    ];
    let fill_req = FillRequest::new(
        req_id,
        1_796_194_800_123,
        30_000,
        "https://accounts.example.com",
        "https://accounts.example.com",
        FillAction::Login,
    );
    let fill_req_cbor = fill_req.to_cbor().unwrap();

    let fill_res_ok = FillResponse::approved(
        req_id,
        Credential {
            username: "alice@example.com".to_string(),
            secret: "Tr0ub4dor&3".to_string(),
            max_use_ttl_ms: 5000,
        },
    )
    .unwrap();
    let fill_res_ok_cbor = fill_res_ok.to_cbor().unwrap();

    let fill_res_denied = FillResponse::rejected(
        req_id,
        FillStatus::Denied,
        Some("User denied autofill".to_string()),
    )
    .unwrap();
    let fill_res_denied_cbor = fill_res_denied.to_cbor().unwrap();

    // 5. Recovery Key
    let raw_rk = [
        0x7f, 0x2a, 0x91, 0x4c, 0xe3, 0x08, 0x55, 0xd1, 0x6b, 0x19, 0xa4, 0x3e, 0x82, 0xf7, 0x0c,
        0x53, 0x9e, 0x21, 0x47, 0xb8, 0xd0, 0x66, 0x3a, 0x8f, 0x14, 0xc2, 0x79, 0x05, 0xe8, 0x4b,
        0x6d, 0x33,
    ];
    let rk = RecoveryKey::from_bytes(raw_rk);
    let rk_encoded = rk.to_formatted_string();
    let rk_csum = rk.checksum_chars();
    let mut rk_bad = rk_encoded.clone();
    let replacement = if rk_bad.ends_with('A') { 'B' } else { 'A' };
    rk_bad.pop();
    rk_bad.push(replacement);

    // 6. LPBK backup roundtrips
    let snapshot = VaultSnapshot {
        v: 1,
        created_at: 1_796_194_800,
        entries: vec![BackupVaultEntry {
            entry_id: entry_id.to_string(),
            origin: canonical_origin.to_string(),
            allow_subdomains: false,
            username: "alice@example.com".to_string(),
            secret: "Tr0ub4dor&3".to_string(),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            created_at: 1_796_194_700,
            updated_at: 1_796_194_700,
        }],
    };
    let salt1 = [0x21u8; 16];
    let nonce1 = [0x31u8; 12];
    let lpbk_no_pw =
        OfflineBackup::export_deterministic(&snapshot, &rk, None, salt1, nonce1).unwrap();

    let salt2 = [0x41u8; 16];
    let nonce2 = [0x51u8; 12];
    let pw = "test-passphrase-123";
    let lpbk_with_pw =
        OfflineBackup::export_deterministic(&snapshot, &rk, Some(pw), salt2, nonce2).unwrap();

    // 7. Origin validation cases
    let mut origin_cases = vec![
        OriginValidationCase {
            name: "canonical_https_default_port_trailing_slash".into(),
            origin: "HTTPS://Accounts.Example.COM:443/".into(),
            top_level_origin: "https://accounts.example.com".into(),
            allow_dev_localhost: false,
            entry_origin: Some("https://accounts.example.com".into()),
            allow_subdomains: false,
            expected_valid: true,
            expected_canonical: Some("https://accounts.example.com".into()),
            expected_idn_warning: false,
            expected_matches_entry: Some(true),
            expected_error_kind: None,
        },
        OriginValidationCase {
            name: "reject_http_in_production".into(),
            origin: "http://localhost:3000".into(),
            top_level_origin: "http://localhost:3000".into(),
            allow_dev_localhost: false,
            entry_origin: None,
            allow_subdomains: false,
            expected_valid: false,
            expected_canonical: None,
            expected_idn_warning: false,
            expected_matches_entry: None,
            expected_error_kind: Some("InvalidOrigin".into()),
        },
        OriginValidationCase {
            name: "allow_dev_localhost_127".into(),
            origin: "http://127.0.0.1:8080/".into(),
            top_level_origin: "http://127.0.0.1:8080".into(),
            allow_dev_localhost: true,
            entry_origin: Some("http://127.0.0.1:8080".into()),
            allow_subdomains: false,
            expected_valid: true,
            expected_canonical: Some("http://127.0.0.1:8080".into()),
            expected_idn_warning: false,
            expected_matches_entry: Some(true),
            expected_error_kind: None,
        },
        OriginValidationCase {
            name: "reject_dev_zero_addr_and_lan_ip".into(),
            origin: "http://0.0.0.0:8080".into(),
            top_level_origin: "http://0.0.0.0:8080".into(),
            allow_dev_localhost: true,
            entry_origin: None,
            allow_subdomains: false,
            expected_valid: false,
            expected_canonical: None,
            expected_idn_warning: false,
            expected_matches_entry: None,
            expected_error_kind: Some("InvalidOrigin".into()),
        },
        OriginValidationCase {
            name: "reject_userinfo".into(),
            origin: "https://user:pass@example.com".into(),
            top_level_origin: "https://user:pass@example.com".into(),
            allow_dev_localhost: false,
            entry_origin: None,
            allow_subdomains: false,
            expected_valid: false,
            expected_canonical: None,
            expected_idn_warning: false,
            expected_matches_entry: None,
            expected_error_kind: Some("InvalidOrigin".into()),
        },
        OriginValidationCase {
            name: "reject_path_in_origin".into(),
            origin: "https://example.com/login".into(),
            top_level_origin: "https://example.com/login".into(),
            allow_dev_localhost: false,
            entry_origin: None,
            allow_subdomains: false,
            expected_valid: false,
            expected_canonical: None,
            expected_idn_warning: false,
            expected_matches_entry: None,
            expected_error_kind: Some("InvalidOrigin".into()),
        },
        OriginValidationCase {
            name: "reject_cross_origin_iframe".into(),
            origin: "https://login.example.com".into(),
            top_level_origin: "https://evil.example.org".into(),
            allow_dev_localhost: false,
            entry_origin: None,
            allow_subdomains: false,
            expected_valid: false,
            expected_canonical: None,
            expected_idn_warning: false,
            expected_matches_entry: None,
            expected_error_kind: Some("CrossOriginIframe".into()),
        },
        OriginValidationCase {
            name: "detect_punycode_idn_warning".into(),
            origin: "https://xn--pple-43d.com".into(),
            top_level_origin: "https://xn--pple-43d.com".into(),
            allow_dev_localhost: false,
            entry_origin: Some("https://apple.com".into()),
            allow_subdomains: true,
            expected_valid: true,
            expected_canonical: Some("https://xn--pple-43d.com".into()),
            expected_idn_warning: true,
            expected_matches_entry: Some(false),
            expected_error_kind: None,
        },
        OriginValidationCase {
            name: "subdomain_match_allowed_for_registrable_domain".into(),
            origin: "https://auth.example.com".into(),
            top_level_origin: "https://auth.example.com".into(),
            allow_dev_localhost: false,
            entry_origin: Some("https://example.com".into()),
            allow_subdomains: true,
            expected_valid: true,
            expected_canonical: Some("https://auth.example.com".into()),
            expected_idn_warning: false,
            expected_matches_entry: Some(true),
            expected_error_kind: None,
        },
        OriginValidationCase {
            name: "subdomain_match_rejected_for_public_suffix".into(),
            origin: "https://evil.co.uk".into(),
            top_level_origin: "https://evil.co.uk".into(),
            allow_dev_localhost: false,
            entry_origin: Some("https://co.uk".into()),
            allow_subdomains: true,
            expected_valid: true,
            expected_canonical: Some("https://evil.co.uk".into()),
            expected_idn_warning: false,
            expected_matches_entry: Some(false),
            expected_error_kind: None,
        },
    ];

    for (name, origin, entry, expected_match) in [
        (
            "workers_public_suffix",
            "https://Alice.workers.dev",
            "https://workers.dev",
            false,
        ),
        (
            "workers_tenant_subdomain",
            "https://blog.alice.workers.dev",
            "https://alice.workers.dev",
            true,
        ),
        (
            "vercel_public_suffix",
            "https://app.vercel.app",
            "https://vercel.app",
            false,
        ),
        (
            "run_app_public_suffix",
            "https://app.run.app",
            "https://run.app",
            false,
        ),
        (
            "onrender_public_suffix",
            "https://app.onrender.com",
            "https://onrender.com",
            false,
        ),
        (
            "s3_regional_public_suffix",
            "https://bucket.s3.us-east-2.amazonaws.com",
            "https://s3.us-east-2.amazonaws.com",
            false,
        ),
        (
            "registrable_parent_crosses_private_boundary",
            "https://bucket.s3.us-east-2.amazonaws.com",
            "https://amazonaws.com",
            false,
        ),
        (
            "tokyo_public_suffix",
            "https://city.tokyo.jp",
            "https://tokyo.jp",
            false,
        ),
        (
            "ck_wildcard_public_suffix",
            "https://login.example.ck",
            "https://example.ck",
            false,
        ),
        (
            "ck_wildcard_exception",
            "https://login.www.ck",
            "https://www.ck",
            true,
        ),
        (
            "kawasaki_wildcard_exception",
            "https://login.city.kawasaki.jp",
            "https://city.kawasaki.jp",
            true,
        ),
        (
            "subdomain_localhost_not_registrable",
            "https://login.project.localhost",
            "https://project.localhost",
            false,
        ),
        (
            "mdns_local_not_registrable",
            "https://login.project.local",
            "https://project.local",
            false,
        ),
    ] {
        origin_cases.push(OriginValidationCase {
            name: name.into(),
            origin: origin.into(),
            top_level_origin: origin.into(),
            allow_dev_localhost: false,
            entry_origin: Some(entry.into()),
            allow_subdomains: true,
            expected_valid: true,
            expected_canonical: Some(origin.to_ascii_lowercase()),
            expected_idn_warning: false,
            expected_matches_entry: Some(expected_match),
            expected_error_kind: None,
        });
    }
    for (name, origin, canonical, idn) in [
        ("trailing_dot_invalid", "https://example.com.", None, false),
        (
            "unicode_trailing_dot_invalid",
            "https://example.com\u{3002}",
            None,
            false,
        ),
        (
            "uts46_nontransitional_sharp_s",
            "https://fa\u{00df}.de:8443",
            Some("https://xn--fa-hia.de:8443"),
            true,
        ),
        (
            "uts46_width_mapping",
            "https://\u{ff25}xample.com",
            Some("https://example.com"),
            false,
        ),
        (
            "uts46_context_joiner_invalid",
            "https://a\u{200d}b.com",
            None,
            false,
        ),
    ] {
        origin_cases.push(OriginValidationCase {
            name: name.into(),
            origin: origin.into(),
            top_level_origin: origin.into(),
            allow_dev_localhost: false,
            entry_origin: None,
            allow_subdomains: false,
            expected_valid: canonical.is_some(),
            expected_canonical: canonical.map(str::to_owned),
            expected_idn_warning: idn,
            expected_matches_entry: None,
            expected_error_kind: canonical.is_none().then(|| "InvalidOrigin".into()),
        });
    }

    TestVectors {
        version: 1,
        sas: SasVector {
            handshake_hash_hex: HEXLOWER.encode(&handshake_hash),
            context_utf8: "localpass-sas-v1".to_string(),
            expected_sas,
        },
        hkdf_entry_key: HkdfVector {
            dek_hex: HEXLOWER.encode(&dek),
            salt_utf8: "localpass-vault-v1".to_string(),
            entry_id: entry_id.to_string(),
            expected_entry_key_hex: HEXLOWER.encode(&*entry_key),
        },
        aes_gcm_entry: AesGcmEntryVector {
            dek_hex: HEXLOWER.encode(&dek),
            entry_id: entry_id.to_string(),
            canonical_origin: canonical_origin.to_string(),
            nonce_hex: HEXLOWER.encode(&entry_nonce),
            plaintext_utf8: String::from_utf8(entry_plaintext.to_vec()).unwrap(),
            plaintext_hex: HEXLOWER.encode(entry_plaintext),
            expected_aad_utf8: String::from_utf8(aad.clone()).unwrap(),
            expected_aad_hex: HEXLOWER.encode(&aad),
            expected_ciphertext_hex: HEXLOWER.encode(&entry_ct),
        },
        cbor_messages: CborVectors {
            pairing_request: PairingRequestVector {
                token_hex: HEXLOWER.encode(&token),
                phone_id: pair_req.phone_id.clone(),
                phone_name: pair_req.phone_name.clone(),
                cbor_hex: HEXLOWER.encode(&pair_req_cbor),
            },
            pairing_ready_hex: HEXLOWER.encode(&PairingReady::PairReady.to_cbor().unwrap()),
            pairing_confirm_true_hex: HEXLOWER.encode(
                &PairingConfirmation::PairConfirm { confirmed: true }
                    .to_cbor()
                    .unwrap(),
            ),
            pairing_confirm_false_hex: HEXLOWER.encode(
                &PairingConfirmation::PairConfirm { confirmed: false }
                    .to_cbor()
                    .unwrap(),
            ),
            pairing_response_accepted: PairingResponseVector {
                accepted: true,
                error: None,
                cbor_hex: HEXLOWER.encode(&pair_res_cbor),
            },
            fill_request: FillRequestVector {
                request_id_hex: HEXLOWER.encode(&req_id),
                timestamp_ms: fill_req.timestamp_ms,
                timeout_ms: fill_req.timeout_ms,
                origin: fill_req.origin,
                top_level_origin: fill_req.top_level_origin,
                action: "login".to_string(),
                cbor_hex: HEXLOWER.encode(&fill_req_cbor),
            },
            fill_response_approved: FillResponseApprovedVector {
                request_id_hex: HEXLOWER.encode(&req_id),
                status: "APPROVED".to_string(),
                username: "alice@example.com".to_string(),
                secret: "Tr0ub4dor&3".to_string(),
                max_use_ttl_ms: 5000,
                cbor_hex: HEXLOWER.encode(&fill_res_ok_cbor),
            },
            fill_response_denied: FillResponseDeniedVector {
                request_id_hex: HEXLOWER.encode(&req_id),
                status: "DENIED".to_string(),
                error: Some("User denied autofill".to_string()),
                cbor_hex: HEXLOWER.encode(&fill_res_denied_cbor),
            },
        },
        totp: TotpVectors {
            base32_secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
            cases: [
                (59, "287082"),
                (1111111109, "081804"),
                (1111111111, "050471"),
                (1234567890, "005924"),
                (2000000000, "279037"),
                (20000000000, "353130"),
            ]
            .into_iter()
            .map(|(unix_secs, code)| TotpCase {
                unix_secs,
                code: code.into(),
            })
            .collect(),
        },
        recovery_key: RecoveryKeyVector {
            raw_key_hex: HEXLOWER.encode(&raw_rk),
            encoded: rk_encoded,
            checksum_chars: rk_csum,
            invalid_checksum_example: rk_bad,
        },
        lpbk_backup: LpbkVectors {
            without_passphrase: LpbkCaseVector {
                recovery_key_hex: HEXLOWER.encode(&raw_rk),
                recovery_key_encoded: rk.to_formatted_string(),
                passphrase: None,
                salt_hex: HEXLOWER.encode(&salt1),
                nonce_hex: HEXLOWER.encode(&nonce1),
                snapshot: snapshot.clone(),
                lpbk_hex: HEXLOWER.encode(&lpbk_no_pw),
            },
            with_passphrase: LpbkCaseVector {
                recovery_key_hex: HEXLOWER.encode(&raw_rk),
                recovery_key_encoded: rk.to_formatted_string(),
                passphrase: Some(pw.to_string()),
                salt_hex: HEXLOWER.encode(&salt2),
                nonce_hex: HEXLOWER.encode(&nonce2),
                snapshot,
                lpbk_hex: HEXLOWER.encode(&lpbk_with_pw),
            },
        },
        origin_validation: origin_cases,
    }
}

fn verify_vectors(v: &TestVectors) {
    // Verify SAS
    let h = HEXLOWER
        .decode(v.sas.handshake_hash_hex.as_bytes())
        .unwrap();
    assert_eq!(derive_sas(&h), v.sas.expected_sas);
    assert_eq!(v.sas.expected_sas.len(), 6);

    // Verify HKDF
    let dek: [u8; 32] = HEXLOWER
        .decode(v.hkdf_entry_key.dek_hex.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let ek = derive_entry_key(&dek, &v.hkdf_entry_key.entry_id);
    assert_eq!(
        HEXLOWER.encode(&*ek),
        v.hkdf_entry_key.expected_entry_key_hex
    );

    // Verify AES-GCM decrypt
    let nonce: [u8; 12] = HEXLOWER
        .decode(v.aes_gcm_entry.nonce_hex.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let ct = HEXLOWER
        .decode(v.aes_gcm_entry.expected_ciphertext_hex.as_bytes())
        .unwrap();
    let pt = decrypt_entry_payload(
        &dek,
        &v.aes_gcm_entry.entry_id,
        &v.aes_gcm_entry.canonical_origin,
        &nonce,
        &ct,
    )
    .unwrap();
    assert_eq!(pt.as_slice(), v.aes_gcm_entry.plaintext_utf8.as_bytes());

    // Verify CBOR decode roundtrips
    let pair_req = PairingRequest::from_cbor(
        &HEXLOWER
            .decode(v.cbor_messages.pairing_request.cbor_hex.as_bytes())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pair_req.phone_id, v.cbor_messages.pairing_request.phone_id);

    let pair_res = PairingResponse::from_cbor(
        &HEXLOWER
            .decode(
                v.cbor_messages
                    .pairing_response_accepted
                    .cbor_hex
                    .as_bytes(),
            )
            .unwrap(),
    )
    .unwrap();
    assert!(pair_res.accepted);

    let fill_req = FillRequest::from_cbor(
        &HEXLOWER
            .decode(v.cbor_messages.fill_request.cbor_hex.as_bytes())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fill_req.origin, v.cbor_messages.fill_request.origin);

    let fill_res_ok = FillResponse::from_cbor(
        &HEXLOWER
            .decode(v.cbor_messages.fill_response_approved.cbor_hex.as_bytes())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fill_res_ok.status, FillStatus::Approved);
    assert_eq!(
        fill_res_ok.credential.as_ref().unwrap().secret,
        v.cbor_messages.fill_response_approved.secret
    );

    let fill_res_denied = FillResponse::from_cbor(
        &HEXLOWER
            .decode(v.cbor_messages.fill_response_denied.cbor_hex.as_bytes())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fill_res_denied.status, FillStatus::Denied);
    assert!(fill_res_denied.credential.is_none());

    // Verify Recovery Key
    let rk = RecoveryKey::from_formatted_str(&v.recovery_key.encoded).unwrap();
    assert_eq!(HEXLOWER.encode(rk.as_bytes()), v.recovery_key.raw_key_hex);
    assert_eq!(rk.checksum_chars(), v.recovery_key.checksum_chars);
    assert!(RecoveryKey::from_formatted_str(&v.recovery_key.invalid_checksum_example).is_err());

    // Verify LPBK backups
    for case in [
        &v.lpbk_backup.without_passphrase,
        &v.lpbk_backup.with_passphrase,
    ] {
        let rk_case = RecoveryKey::from_formatted_str(&case.recovery_key_encoded).unwrap();
        let blob = HEXLOWER.decode(case.lpbk_hex.as_bytes()).unwrap();
        let restored = OfflineBackup::restore(&blob, &rk_case, case.passphrase.as_deref()).unwrap();
        assert_eq!(restored, case.snapshot);
    }

    assert_eq!(
        PairingReady::from_cbor(
            &HEXLOWER
                .decode(v.cbor_messages.pairing_ready_hex.as_bytes())
                .unwrap()
        )
        .unwrap(),
        PairingReady::PairReady
    );
    for (hex, confirmed) in [
        (&v.cbor_messages.pairing_confirm_true_hex, true),
        (&v.cbor_messages.pairing_confirm_false_hex, false),
    ] {
        assert_eq!(
            PairingConfirmation::from_cbor(&HEXLOWER.decode(hex.as_bytes()).unwrap()).unwrap(),
            PairingConfirmation::PairConfirm { confirmed }
        );
    }
    for case in &v.totp.cases {
        assert_eq!(
            generate_totp_code(&v.totp.base32_secret, case.unix_secs).unwrap(),
            case.code
        );
    }

    // Verify Origin validation cases
    for c in &v.origin_validation {
        let validator = OriginValidator::new(c.allow_dev_localhost);
        let res = validator.validate_frame_origins(&c.origin, &c.top_level_origin);
        if c.expected_valid {
            let canon = res.expect(&c.name);
            assert_eq!(
                Some(canon.canonical.clone()),
                c.expected_canonical,
                "{}",
                c.name
            );
            assert_eq!(canon.idn_warning, c.expected_idn_warning, "{}", c.name);
            if let Some(entry_orig) = &c.entry_origin {
                let matched = validator
                    .matches_entry(&canon, entry_orig, c.allow_subdomains)
                    .unwrap();
                assert_eq!(Some(matched), c.expected_matches_entry, "{}", c.name);
            }
        } else {
            let err = res.expect_err(&c.name);
            let kind = match err {
                ProtocolError::InvalidOrigin(_) => "InvalidOrigin",
                ProtocolError::CrossOriginIframe { .. } => "CrossOriginIframe",
                other => panic!("unexpected error variant for {}: {other}", c.name),
            };
            assert_eq!(Some(kind.to_string()), c.expected_error_kind, "{}", c.name);
        }
    }
}

#[test]
fn verify_spec_test_vectors() {
    let path = spec_test_vectors_path();
    let json = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("Could not read {}: {err}", path.display()));
    let expected: TestVectors = serde_json::from_str(&json).unwrap();
    let generated = build_vectors();
    assert_eq!(
        expected, generated,
        "Golden vectors changed. For an intentional update, run \
         cargo test -p localpass-vault --test test_vectors regenerate_spec_test_vectors -- --ignored --exact"
    );
    verify_vectors(&expected);
}

#[test]
#[ignore = "writes spec/test-vectors.json when explicitly requested"]
fn regenerate_spec_test_vectors() {
    let generated = build_vectors();
    verify_vectors(&generated);
    let json = serde_json::to_string_pretty(&generated).unwrap() + "\n";
    std::fs::write(spec_test_vectors_path(), json).unwrap();
}

use localpass_pc_helper::native_messaging::NativeRequest;
use localpass_pc_helper::service::{PairingMode, PcHelperService};
use localpass_phone_sim::pair::pair_with_pc;
use localpass_phone_sim::server::{start_phone_server, ServeConfig};
use localpass_phone_sim::state::PhoneState;
use localpass_vault::{NewVaultEntry, OfflineBackup, RecoveryKey};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[test]
fn vault_and_lpbk_backup_roundtrip() {
    let dir = TempDir::new().unwrap();
    let state = PhoneState::init(dir.path(), Some("MyPhone".into())).unwrap();
    let mut vault = state.open_unlocked_vault().unwrap();
    vault
        .add_entry(NewVaultEntry {
            origin: "https://github.com".into(),
            allow_subdomains: false,
            username: "octocat".into(),
            secret: "gh_s3cr3t!".into(),
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
        })
        .unwrap();

    let snapshot = vault.export_snapshot().unwrap();
    let rk = RecoveryKey::generate();
    let lpbk = OfflineBackup::export(&snapshot, &rk, Some("correct-horse")).unwrap();

    let dir2 = TempDir::new().unwrap();
    let state2 = PhoneState::init(dir2.path(), Some("RestoredPhone".into())).unwrap();
    let mut vault2 = state2.open_unlocked_vault().unwrap();
    let restored_snap = OfflineBackup::restore(&lpbk, &rk, Some("correct-horse")).unwrap();
    vault2.restore_snapshot(restored_snap).unwrap();

    let list = vault2.list_entries().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].origin, "https://github.com");
    assert_eq!(list[0].username, "octocat");
    assert_eq!(list[0].secret, "gh_s3cr3t!");
}

#[tokio::test]
async fn pc_helper_and_phone_sim_pair_and_fill_auto_and_interactive_ui() {
    let pc_dir = TempDir::new().unwrap();
    let phone_dir = TempDir::new().unwrap();

    let pc_svc =
        PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let mut phone_state = PhoneState::init(phone_dir.path(), Some("SimPhone".into())).unwrap();

    // Seed credentials including an IDN/Punycode domain
    {
        let mut vault = phone_state.open_unlocked_vault().unwrap();
        vault
            .add_entry(NewVaultEntry {
                origin: "https://example.com".into(),
                allow_subdomains: false,
                username: "alice@example.com".into(),
                secret: "p@ssw0rd!".into(),
                totp_secret: None,
            })
            .unwrap();
        vault
            .add_entry(NewVaultEntry {
                origin: "https://xn--pple-43d.com".into(),
                allow_subdomains: false,
                username: "bob@idn".into(),
                secret: "idn-secret".into(),
                totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            })
            .unwrap();
        vault
            .add_entry(NewVaultEntry {
                origin: "https://xn--pple-43d.com".into(),
                username: "other-account".into(),
                secret: "other-secret".into(),
                totp_secret: None,
                allow_subdomains: false,
            })
            .unwrap();
    }

    // 1. Pair PC and Phone-Sim
    let start = pc_svc
        .start_pair_cli(Some("127.0.0.1:0".into()))
        .await
        .unwrap();
    let confirm = async {
        let ready = pc_svc
            .handle_request(NativeRequest::WaitPair {
                timeout_ms: Some(5000),
            })
            .await;
        assert_eq!(ready.data["stage"], "awaiting_sas");
        assert!(pc_svc.store().lock().await.devices().is_empty());
        let decision = pc_svc
            .handle_request(NativeRequest::ConfirmPair {
                session_id: start.session_id.clone(),
                confirmed: true,
            })
            .await;
        assert!(decision.ok);
    };
    let (pair_res, ()) = tokio::join!(
        pair_with_pc(&mut phone_state, &start.qr_payload, None, |_| Ok(true)),
        confirm
    );
    let pair_res = pair_res.unwrap();
    let wait_res = pc_svc
        .handle_request(NativeRequest::WaitPair {
            timeout_ms: Some(3000),
        })
        .await;
    assert_eq!(wait_res.data["paired"], true);
    assert_eq!(wait_res.data["sas"].as_str().unwrap(), pair_res.sas);

    // 2. Start phone-sim server in interactive UI mode (with mDNS disabled for deterministic local test)
    let server = start_phone_server(
        phone_state,
        ServeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ui_bind_addr: "127.0.0.1:0".parse().unwrap(),
            enable_mdns: false,
            allow_dev_localhost: false,
            auto_approve: false,
            auto_deny: false,
        },
    )
    .await
    .unwrap();

    let phone_ep = server.listen_addr.to_string();
    let ui_addr = server.ui_addr.unwrap();

    // 3. Request Punycode fill while UI is waiting, check UI renders IDN warning, then approve via API
    let pc_svc_clone = pc_svc.clone();
    let ep_clone = phone_ep.clone();
    let fill_task = tokio::spawn(async move {
        pc_svc_clone
            .handle_request(NativeRequest::Fill {
                origin: "https://xn--pple-43d.com".into(),
                top_level_origin: "https://xn--pple-43d.com".into(),
                action: localpass_core::FillAction::Login,
                phone_id: None,
                endpoint: Some(ep_clone),
                timeout_ms: Some(5000),
            })
            .await
    });

    // Poll /api/pending until request appears
    let pending_id = loop {
        let resp = http_request(ui_addr, "GET", "/api/pending", "", "").await;
        let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
        let arr = v.as_array().unwrap();
        if let Some(item) = arr.first() {
            assert_eq!(item["idn_warning"], true);
            assert_eq!(item["raw_host"], "xn--pple-43d.com");
            break item["id"].as_str().unwrap().to_string();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };

    // Verify HTML page shows Punycode warning
    let html = http_request(ui_addr, "GET", "/", "", "").await;
    assert!(html.contains("IDN / PUNYCODE WARNING"));
    assert!(html.contains("xn--pple-43d.com"));

    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();

    // Approve via /api/decide
    let decide_body = serde_json::json!({ "id": pending_id, "decision": "approve" }).to_string();
    let decide_resp = http_request(ui_addr, "POST", "/api/decide", &decide_body, csrf).await;
    assert!(decide_resp.contains("true"));

    let (selection_id, account_id) =
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                let body = http_request(ui_addr, "GET", "/api/pending", "", "").await;
                let items: serde_json::Value = serde_json::from_str(&body).unwrap();
                if let Some(accounts) = items[0]["accounts"]
                    .as_array()
                    .filter(|accounts| accounts.len() == 2)
                {
                    let chosen = accounts
                        .iter()
                        .find(|account| account["username"] == "bob@idn")
                        .unwrap();
                    break (
                        items[0]["id"].as_str().unwrap().to_owned(),
                        chosen["id"].as_str().unwrap().to_owned(),
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    let html = http_request(ui_addr, "GET", "/", "", "").await;
    assert!(html.contains("name=\"account_id\"") && html.contains("other-account"));
    let selection =
        serde_json::json!({ "id": selection_id, "decision": "approve", "account_id": account_id })
            .to_string();
    assert!(
        http_request(ui_addr, "POST", "/api/decide", &selection, csrf)
            .await
            .contains("true")
    );

    let fill_resp = fill_task.await.unwrap();
    assert!(fill_resp.ok);
    assert_eq!(fill_resp.data["status"], "APPROVED");
    assert_eq!(fill_resp.data["username"], "bob@idn");
    assert_eq!(fill_resp.data["secret"], "idn-secret");
    assert!(fill_resp.data["max_use_ttl_ms"].as_u64().unwrap() <= 5000);

    let sim = pc_svc.clone();
    let endpoint = phone_ep.clone();
    let totp = tokio::spawn(async move {
        sim.handle_request(NativeRequest::Fill {
            origin: "https://xn--pple-43d.com".into(),
            top_level_origin: "https://xn--pple-43d.com".into(),
            action: localpass_core::FillAction::Totp,
            phone_id: None,
            endpoint: Some(endpoint),
            timeout_ms: Some(5000),
        })
        .await
    });
    let new_id = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        loop {
            let body = http_request(ui_addr, "GET", "/api/pending", "", "").await;
            let items: serde_json::Value = serde_json::from_str(&body).unwrap();
            if let Some(id) = items[0]["id"].as_str() {
                break id.to_owned();
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let decision = serde_json::json!({ "id": new_id, "decision": "approve" }).to_string();
    assert!(!http_request(ui_addr, "POST", "/api/decide", &decision, "")
        .await
        .contains("resolved"));
    assert!(
        http_request(ui_addr, "POST", "/api/decide", &decision, csrf)
            .await
            .contains("true")
    );
    let response = totp.await.unwrap();
    let code = response.data["secret"].as_str().unwrap();
    assert!(code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()));
    assert_eq!(response.data["username"], "");

    // 4. Cross-origin iframe rejected locally and by phone
    let mismatch = pc_svc
        .handle_request(NativeRequest::Fill {
            origin: "https://evil.com".into(),
            top_level_origin: "https://example.com".into(),
            action: localpass_core::FillAction::Login,
            phone_id: None,
            endpoint: Some(phone_ep.clone()),
            timeout_ms: Some(3000),
        })
        .await;
    assert!(!mismatch.ok);

    // 5. An unapproved request never discloses whether an account exists
    let not_found = pc_svc
        .handle_request(NativeRequest::Fill {
            origin: "https://missing.example.org".into(),
            top_level_origin: "https://missing.example.org".into(),
            action: localpass_core::FillAction::Login,
            phone_id: None,
            endpoint: Some(phone_ep),
            timeout_ms: Some(3000),
        })
        .await;
    assert_eq!(not_found.data["status"], "DENIED");
    assert!(not_found.data.get("secret").is_none());

    server.abort();
}

async fn http_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    csrf: &str,
) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nX-LocalPass-Csrf: {csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let full = String::from_utf8_lossy(&buf).to_string();
    full.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

#[tokio::test]
async fn pairing_rejection_never_persists_either_trust_record() {
    for (pc_approval, phone_approval) in [(false, true), (true, false)] {
        let pc_dir = tempfile::tempdir().unwrap();
        let phone_dir = tempfile::tempdir().unwrap();
        let pc = PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess)
            .unwrap();
        let mut phone = PhoneState::init(phone_dir.path(), Some("Test Phone".into())).unwrap();
        let session = pc.start_pair_cli(Some("127.0.0.1:0".into())).await.unwrap();
        let settle_pc = async {
            let awaiting = pc
                .handle_request(NativeRequest::WaitPair {
                    timeout_ms: Some(5_000),
                })
                .await;
            if awaiting.data["stage"] == "awaiting_sas" {
                pc.handle_request(NativeRequest::ConfirmPair {
                    session_id: session.session_id.clone(),
                    confirmed: pc_approval,
                })
                .await;
            }
        };
        let (result, ()) = tokio::join!(
            pair_with_pc(&mut phone, &session.qr_payload, None, |_| Ok(
                phone_approval
            )),
            settle_pc
        );
        assert!(result.is_err());
        assert!(phone.paired_pcs.is_empty());
        let status = pc
            .handle_request(NativeRequest::WaitPair {
                timeout_ms: Some(5_000),
            })
            .await;
        assert_eq!(status.data["stage"], "rejected");
        assert!(pc.store().lock().await.devices().is_empty());
        assert!(!pc_dir.path().join("pending_pair.dat").exists());
    }
}

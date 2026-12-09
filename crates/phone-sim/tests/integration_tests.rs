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

    // 5. An unapproved request never discloses whether an account exists:
    //    timeout -> EXPIRED, explicit UI deny -> DENIED (neither returns NOT_FOUND).
    let timed_out = pc_svc
        .handle_request(NativeRequest::Fill {
            origin: "https://missing.example.org".into(),
            top_level_origin: "https://missing.example.org".into(),
            action: localpass_core::FillAction::Login,
            phone_id: None,
            endpoint: Some(phone_ep.clone()),
            timeout_ms: Some(1_000),
        })
        .await;
    assert_eq!(timed_out.data["status"], "EXPIRED");
    assert!(timed_out.data.get("secret").is_none());

    let pc_svc_deny = pc_svc.clone();
    let ep_deny = phone_ep.clone();
    let deny_task = tokio::spawn(async move {
        pc_svc_deny
            .handle_request(NativeRequest::Fill {
                origin: "https://missing.example.org".into(),
                top_level_origin: "https://missing.example.org".into(),
                action: localpass_core::FillAction::Login,
                phone_id: None,
                endpoint: Some(ep_deny),
                timeout_ms: Some(5_000),
            })
            .await
    });
    let deny_id = tokio::time::timeout(std::time::Duration::from_secs(3), async {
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
    let deny_body = serde_json::json!({ "id": deny_id, "decision": "deny" }).to_string();
    assert!(
        http_request(ui_addr, "POST", "/api/decide", &deny_body, csrf)
            .await
            .contains("true")
    );
    let denied = deny_task.await.unwrap();
    assert_eq!(denied.data["status"], "DENIED");
    assert!(denied.data.get("secret").is_none());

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

#[tokio::test]
async fn pair_with_pc_iterates_all_qr_endpoints_when_first_is_unreachable() {
    let pc_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    let pc =
        PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let mut phone = PhoneState::init(phone_dir.path(), Some("MultiEndpointPhone".into())).unwrap();
    let session = pc.start_pair_cli(Some("127.0.0.1:0".into())).await.unwrap();

    // Inject an unreachable dead endpoint ahead of the real listening endpoint in QR payload.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_ep = dead_listener.local_addr().unwrap().to_string();
    drop(dead_listener);
    let mut qr_val: serde_json::Value = serde_json::from_str(&session.qr_payload).unwrap();
    let real_ep = qr_val["endpoints"][0].as_str().unwrap().to_string();
    qr_val["endpoints"] = serde_json::json!([dead_ep, real_ep]);
    let multi_qr = qr_val.to_string();

    let settle_pc = async {
        let awaiting = pc
            .handle_request(NativeRequest::WaitPair {
                timeout_ms: Some(5_000),
            })
            .await;
        assert_eq!(awaiting.data["stage"], "awaiting_sas");
        let confirm = pc
            .handle_request(NativeRequest::ConfirmPair {
                session_id: session.session_id.clone(),
                confirmed: true,
            })
            .await;
        assert!(confirm.ok);
    };

    let (pair_res, ()) = tokio::join!(
        pair_with_pc(&mut phone, &multi_qr, None, |_| Ok(true)),
        settle_pc
    );
    let pair_res = pair_res.unwrap();
    assert_eq!(pair_res.endpoint, real_ep);
}

#[tokio::test]
async fn approval_ui_enforces_connection_semaphore_and_recovers() {
    use localpass_phone_sim::approval_ui::{
        start_approval_ui_server, ApprovalQueue, MAX_APPROVAL_UI_CONNECTIONS,
    };

    let queue = ApprovalQueue::new();
    let addr = start_approval_ui_server("127.0.0.1:0".parse().unwrap(), queue)
        .await
        .unwrap();

    // Hold all MAX_APPROVAL_UI_CONNECTIONS slots open simultaneously.
    let mut held = Vec::new();
    for _ in 0..MAX_APPROVAL_UI_CONNECTIONS {
        held.push(TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // An extra connection beyond the cap is closed immediately by the server rather than spawning unbounded tasks.
    let mut overflow = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET /api/pending HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    let _ = overflow.write_all(req.as_bytes()).await;
    let mut buf = Vec::new();
    let read_res = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        overflow.read_to_end(&mut buf),
    )
    .await
    .unwrap();
    match read_res {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("expected immediate close/reset on overflow connection, got {other:?}"),
    }
    assert!(
        buf.is_empty(),
        "overflow connection must be dropped without serving HTTP"
    );

    // Releasing held connections allows new HTTP requests to succeed again.
    drop(held);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let body = http_request(addr, "GET", "/api/pending", "", "").await;
    assert_eq!(body.trim(), "[]");
}

#[tokio::test]
async fn phone_sim_0x03_save_interactive_cancel_and_authorization_gates() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveMode, SaveReply, SaveStatus};
    use localpass_core::{ReplayGuard, SessionKind, StaticKeypair};
    use localpass_transport::{
        open_kk_session, DEFAULT_CONNECT_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT,
    };

    let pc_dir = TempDir::new().unwrap();
    let phone_dir = TempDir::new().unwrap();
    let pc_svc =
        PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let mut phone_state = PhoneState::init(phone_dir.path(), Some("SaveSim".into())).unwrap();

    let start = pc_svc
        .start_pair_cli(Some("127.0.0.1:0".into()))
        .await
        .unwrap();
    let settle_pc = async {
        let ready = pc_svc
            .handle_request(NativeRequest::WaitPair {
                timeout_ms: Some(5000),
            })
            .await;
        assert_eq!(ready.data["stage"], "awaiting_sas");
        pc_svc
            .handle_request(NativeRequest::ConfirmPair {
                session_id: start.session_id.clone(),
                confirmed: true,
            })
            .await;
    };
    let (pair_res, ()) = tokio::join!(
        pair_with_pc(&mut phone_state, &start.qr_payload, None, |_| Ok(true)),
        settle_pc
    );
    let pair = pair_res.unwrap();
    phone_state.set_remote_save_enabled(true).unwrap();
    phone_state
        .set_peer_save_enabled(&pair.pc_id, true)
        .unwrap();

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
    let ui_addr = server.ui_addr.unwrap();
    let (pc_kp, phone_pub) = {
        let guard = pc_svc.store().lock().await;
        let phone = guard.resolve_device(None).unwrap();
        (
            StaticKeypair::from_bytes(*guard.pc_priv(), *guard.pc_pub()),
            phone.phone_pub_bytes().unwrap(),
        )
    };

    // 1. Quote + Candidate -> PENDING -> Interactive UI approval -> DONE
    let mut sess = open_kk_session(
        server.listen_addr,
        SessionKind::Save,
        &pc_kp,
        &phone_pub,
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await
    .unwrap();

    let q_req = SaveCommand::Quote {
        request_id: [1; 16],
        timestamp_ms: ReplayGuard::now_ms(),
    };
    sess.send_encrypted(&q_req.to_cbor().unwrap())
        .await
        .unwrap();
    let q_reply = SaveReply::from_cbor(&sess.recv_encrypted().await.unwrap()).unwrap();
    let op_id = match q_reply {
        SaveReply::Quote {
            status: QuoteStatus::Ready,
            operation_id: Some(id),
            ..
        } => id,
        other => panic!("unexpected quote reply: {other:?}"),
    };

    let p_req = SaveCommand::Password {
        request_id: [2; 16],
        timestamp_ms: ReplayGuard::now_ms(),
        operation_id: op_id,
        origin: "https://save-ui.example".into(),
        top_level_origin: "https://save-ui.example".into(),
        mode: SaveMode::Create,
        username: "alice".into(),
        new_password: "SaveUiPassword!1".into(),
    };
    sess.send_encrypted(&p_req.to_cbor().unwrap())
        .await
        .unwrap();
    let p_reply = SaveReply::from_cbor(&sess.recv_encrypted().await.unwrap()).unwrap();
    assert_eq!(
        p_reply,
        SaveReply::Password {
            request_id: [2; 16],
            operation_id: op_id,
            status: SaveStatus::Pending,
        }
    );

    // Duplicate save_req on same session must return NOT_SAVED non-destructively
    let dup_req = SaveCommand::Password {
        request_id: [3; 16],
        timestamp_ms: ReplayGuard::now_ms(),
        operation_id: op_id,
        origin: "https://save-ui.example".into(),
        top_level_origin: "https://save-ui.example".into(),
        mode: SaveMode::Replace,
        username: "mallory".into(),
        new_password: "Overwrite!2".into(),
    };
    sess.send_encrypted(&dup_req.to_cbor().unwrap())
        .await
        .unwrap();
    let dup_reply = SaveReply::from_cbor(&sess.recv_encrypted().await.unwrap()).unwrap();
    assert_eq!(
        dup_reply,
        SaveReply::Password {
            request_id: [3; 16],
            operation_id: op_id,
            status: SaveStatus::NotSaved,
        }
    );

    // UI shows save review without leaking password, and approves via CSRF-protected API
    let pending_json = http_request(ui_addr, "GET", "/api/pending", "", "").await;
    assert!(!pending_json.contains("SaveUiPassword!1"));
    assert!(pending_json.contains("save_create"));
    let items: serde_json::Value = serde_json::from_str(&pending_json).unwrap();
    let approval_id = items[0]["id"].as_str().unwrap().to_string();
    let html = http_request(ui_addr, "GET", "/", "", "").await;
    assert!(!html.contains("SaveUiPassword!1"));
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let decide_body = serde_json::json!({ "id": approval_id, "decision": "approve" }).to_string();
    assert!(
        http_request(ui_addr, "POST", "/api/decide", &decide_body, csrf)
            .await
            .contains("true")
    );

    // Poll status -> DONE
    let st_req = SaveCommand::Status {
        request_id: [4; 16],
        timestamp_ms: ReplayGuard::now_ms(),
        operation_id: op_id,
    };
    sess.send_encrypted(&st_req.to_cbor().unwrap())
        .await
        .unwrap();
    let st_reply = SaveReply::from_cbor(&sess.recv_encrypted().await.unwrap()).unwrap();
    assert_eq!(
        st_reply,
        SaveReply::Status {
            request_id: [4; 16],
            operation_id: op_id,
            status: SaveStatus::Done,
        }
    );
    drop(sess);

    // 2. Disabling device-level remote_save_enabled closes 0x03 session before reading any save frame
    server.set_remote_save_enabled(false).await.unwrap();
    let mut blocked_sess = open_kk_session(
        server.listen_addr,
        SessionKind::Save,
        &pc_kp,
        &phone_pub,
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await
    .unwrap();
    let _ = blocked_sess
        .send_encrypted(
            &SaveCommand::Quote {
                request_id: [5; 16],
                timestamp_ms: ReplayGuard::now_ms(),
            }
            .to_cbor()
            .unwrap(),
        )
        .await;
    assert!(blocked_sess.recv_encrypted().await.is_err());

    server.abort();
}

#[tokio::test]
async fn phone_sim_save_permits_do_not_starve_fill_sessions() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply};
    use localpass_core::{FillAction, ReplayGuard, SessionKind, StaticKeypair};
    use localpass_transport::{
        open_kk_session, DEFAULT_CONNECT_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT,
    };

    let pc_dir = TempDir::new().unwrap();
    let phone_dir = TempDir::new().unwrap();
    let pc_svc =
        PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let mut phone_state =
        PhoneState::init(phone_dir.path(), Some("SavePermitPhone".into())).unwrap();
    {
        let mut vault = phone_state.open_unlocked_vault().unwrap();
        vault
            .add_entry(NewVaultEntry {
                origin: "https://fill-ok.example".into(),
                allow_subdomains: false,
                username: "alice".into(),
                secret: "FillWorks!1".into(),
                totp_secret: None,
            })
            .unwrap();
    }

    let start = pc_svc
        .start_pair_cli(Some("127.0.0.1:0".into()))
        .await
        .unwrap();
    let settle_pc = async {
        let ready = pc_svc
            .handle_request(NativeRequest::WaitPair {
                timeout_ms: Some(5000),
            })
            .await;
        assert_eq!(ready.data["stage"], "awaiting_sas");
        pc_svc
            .handle_request(NativeRequest::ConfirmPair {
                session_id: start.session_id.clone(),
                confirmed: true,
            })
            .await;
    };
    let (pair_res, ()) = tokio::join!(
        pair_with_pc(&mut phone_state, &start.qr_payload, None, |_| Ok(true)),
        settle_pc
    );
    let pair = pair_res.unwrap();
    phone_state.set_remote_save_enabled(true).unwrap();
    phone_state
        .set_peer_save_enabled(&pair.pc_id, true)
        .unwrap();

    let server = start_phone_server(
        phone_state,
        ServeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ui_bind_addr: "127.0.0.1:0".parse().unwrap(),
            enable_mdns: false,
            allow_dev_localhost: false,
            auto_approve: true,
            auto_deny: false,
        },
    )
    .await
    .unwrap();
    let (pc_kp, phone_pub) = {
        let guard = pc_svc.store().lock().await;
        let phone = guard.resolve_device(None).unwrap();
        (
            StaticKeypair::from_bytes(*guard.pc_priv(), *guard.pc_pub()),
            phone.phone_pub_bytes().unwrap(),
        )
    };

    // Hold all 4 save_permits simultaneously.
    let mut held_save = Vec::new();
    for _ in 0..4 {
        let sess = open_kk_session(
            server.listen_addr,
            SessionKind::Save,
            &pc_kp,
            &phone_pub,
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
        held_save.push(sess);
    }

    // 5th 0x03 Save session is rejected pre-handshake.
    let fifth = open_kk_session(
        server.listen_addr,
        SessionKind::Save,
        &pc_kp,
        &phone_pub,
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await;
    assert!(
        fifth.is_err(),
        "5th 0x03 session must be rejected when save_permits is saturated"
    );

    // 0x02 Fill sessions still succeed while all 4 save_permits are held.
    let fill = pc_svc
        .handle_request(NativeRequest::Fill {
            origin: "https://fill-ok.example".into(),
            top_level_origin: "https://fill-ok.example".into(),
            action: FillAction::Login,
            phone_id: None,
            endpoint: Some(server.listen_addr.to_string()),
            timeout_ms: Some(3_000),
        })
        .await;
    assert!(
        fill.ok,
        "0x02 Fill failed while save_permits held: {:?}",
        fill.error
    );
    assert_eq!(fill.data["status"], "APPROVED");
    assert_eq!(fill.data["secret"], "FillWorks!1");

    // Releasing held 0x03 sessions frees permits cleanly.
    drop(held_save);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut fresh_save = open_kk_session(
        server.listen_addr,
        SessionKind::Save,
        &pc_kp,
        &phone_pub,
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await
    .unwrap();
    let q_req = SaveCommand::Quote {
        request_id: [9; 16],
        timestamp_ms: ReplayGuard::now_ms(),
    };
    fresh_save
        .send_encrypted(&q_req.to_cbor().unwrap())
        .await
        .unwrap();
    let q_reply = SaveReply::from_cbor(&fresh_save.recv_encrypted().await.unwrap()).unwrap();
    assert!(matches!(
        q_reply,
        SaveReply::Quote {
            status: QuoteStatus::Ready,
            ..
        }
    ));

    server.abort();
}

#[tokio::test]
async fn pair_with_pc_clamps_u64_max_exp_without_panicking() {
    use localpass_core::PairingQrPayload;

    let pc_dir = TempDir::new().unwrap();
    let phone_dir = TempDir::new().unwrap();
    let pc_svc =
        PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let mut phone_state = PhoneState::init(phone_dir.path(), Some("ClampExpPhone".into())).unwrap();

    let start = pc_svc
        .start_pair_cli(Some("127.0.0.1:0".into()))
        .await
        .unwrap();
    let mut qr = PairingQrPayload::from_json(&start.qr_payload).unwrap();
    qr.exp = u64::MAX;
    let clamped_qr_json = qr.to_json().unwrap();

    let settle_pc = async {
        let ready = pc_svc
            .handle_request(NativeRequest::WaitPair {
                timeout_ms: Some(5000),
            })
            .await;
        assert_eq!(ready.data["stage"], "awaiting_sas");
        pc_svc
            .handle_request(NativeRequest::ConfirmPair {
                session_id: start.session_id.clone(),
                confirmed: true,
            })
            .await;
    };
    let (pair_res, ()) = tokio::join!(
        pair_with_pc(&mut phone_state, &clamped_qr_json, None, |_| Ok(true)),
        settle_pc
    );
    let pair = pair_res.unwrap();
    assert!(!pair.sas.is_empty());
    assert!(!phone_state.remote_save_enabled());
    assert!(!phone_state.paired_pcs[0].save_enabled());
}

#[tokio::test]
async fn running_phone_server_save_policy_revocation_purges_pending_ui_and_open_sessions() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveMode, SaveReply, SaveStatus};
    use localpass_core::{ReplayGuard, SessionKind, StaticKeypair};
    use localpass_transport::{
        open_kk_session, DEFAULT_CONNECT_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT,
    };

    let phone_dir = TempDir::new().unwrap();
    let mut phone_state =
        PhoneState::init(phone_dir.path(), Some("RevokeSimPhone".into())).unwrap();
    let pc1_kp = StaticKeypair::generate().unwrap();
    let pc2_kp = StaticKeypair::generate().unwrap();
    let pc1_pub = *pc1_kp.public_bytes();
    let pc2_pub = *pc2_kp.public_bytes();
    phone_state
        .upsert_pc("pc-1".into(), "PC-1".into(), &pc1_pub)
        .unwrap();
    phone_state
        .upsert_pc("pc-2".into(), "PC-2".into(), &pc2_pub)
        .unwrap();
    phone_state.set_remote_save_enabled(true).unwrap();
    phone_state.set_peer_save_enabled("pc-1", true).unwrap();
    phone_state.set_peer_save_enabled("pc-2", true).unwrap();
    let phone_pub = *phone_state.keypair().public_bytes();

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
    let ui_addr = server.ui_addr.unwrap();

    // 1. PC-1 submits a candidate -> PENDING in SaveCoordinator and ApprovalQueue UI
    let mut pending_sess = open_kk_session(
        server.listen_addr,
        SessionKind::Save,
        &pc1_kp,
        &phone_pub,
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await
    .unwrap();
    pending_sess
        .send_encrypted(
            &SaveCommand::Quote {
                request_id: [1; 16],
                timestamp_ms: ReplayGuard::now_ms(),
            }
            .to_cbor()
            .unwrap(),
        )
        .await
        .unwrap();
    let op_id = match SaveReply::from_cbor(&pending_sess.recv_encrypted().await.unwrap()).unwrap() {
        SaveReply::Quote {
            status: QuoteStatus::Ready,
            operation_id: Some(id),
            ..
        } => id,
        other => panic!("unexpected quote reply: {other:?}"),
    };
    pending_sess
        .send_encrypted(
            &SaveCommand::Password {
                request_id: [2; 16],
                timestamp_ms: ReplayGuard::now_ms(),
                operation_id: op_id,
                origin: "https://revoke.example".into(),
                top_level_origin: "https://revoke.example".into(),
                mode: SaveMode::Create,
                username: "alice".into(),
                new_password: "RevokeTestPassword!1".into(),
            }
            .to_cbor()
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        SaveReply::from_cbor(&pending_sess.recv_encrypted().await.unwrap()).unwrap(),
        SaveReply::Password {
            request_id: [2; 16],
            operation_id: op_id,
            status: SaveStatus::Pending,
        }
    );
    drop(pending_sess);

    let pending_before: serde_json::Value =
        serde_json::from_str(&http_request(ui_addr, "GET", "/api/pending", "", "").await).unwrap();
    assert_eq!(pending_before.as_array().unwrap().len(), 1);

    // 2. Open 4 idle 0x03 sessions for PC-1 saturating all 4 save_permits
    let mut idle_pc1_sessions = Vec::new();
    for _ in 0..4u8 {
        let s = open_kk_session(
            server.listen_addr,
            SessionKind::Save,
            &pc1_kp,
            &phone_pub,
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
        idle_pc1_sessions.push(s);
    }
    assert!(
        open_kk_session(
            server.listen_addr,
            SessionKind::Save,
            &pc2_kp,
            &phone_pub,
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
        .is_err(),
        "5th 0x03 session must be rejected while 4 permits are saturated"
    );

    // 3. Revoke PC-1 -> immediately purges SaveCoordinator, ApprovalQueue UI, and tears down all 4 open sessions
    assert!(server.set_peer_save_enabled("pc-1", false).await.unwrap());
    {
        let coord = server.save_coordinator().lock().await;
        assert_eq!(coord.quote_count(), 0);
        assert_eq!(coord.pending_count(), 0);
        assert_eq!(coord.receipt_count(), 0);
    }
    let pending_after: serde_json::Value =
        serde_json::from_str(&http_request(ui_addr, "GET", "/api/pending", "", "").await).unwrap();
    assert!(pending_after.as_array().unwrap().is_empty());

    // All 4 revoked PC-1 sessions must close promptly (well under 2s, not 120s)
    for mut s in idle_pc1_sessions {
        let closed = tokio::time::timeout(std::time::Duration::from_secs(2), s.recv_encrypted())
            .await
            .expect("revoked 0x03 session did not close promptly");
        assert!(closed.is_err());
    }

    // 4. Freed save_permit lets PC-2 connect and quote immediately, then global disable tears it down too
    let mut pc2_sess = open_kk_session(
        server.listen_addr,
        SessionKind::Save,
        &pc2_kp,
        &phone_pub,
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await
    .unwrap();
    pc2_sess
        .send_encrypted(
            &SaveCommand::Quote {
                request_id: [20; 16],
                timestamp_ms: ReplayGuard::now_ms(),
            }
            .to_cbor()
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(
        SaveReply::from_cbor(&pc2_sess.recv_encrypted().await.unwrap()).unwrap(),
        SaveReply::Quote {
            status: QuoteStatus::Ready,
            ..
        }
    ));
    assert_eq!(server.save_coordinator().lock().await.quote_count(), 1);

    server.set_remote_save_enabled(false).await.unwrap();
    {
        let coord = server.save_coordinator().lock().await;
        assert_eq!(coord.quote_count(), 0);
        assert_eq!(coord.pending_count(), 0);
        assert_eq!(coord.receipt_count(), 0);
    }
    let closed_pc2 =
        tokio::time::timeout(std::time::Duration::from_secs(2), pc2_sess.recv_encrypted())
            .await
            .expect("globally revoked 0x03 session did not close promptly");
    assert!(closed_pc2.is_err());

    // Vault remains untouched
    assert!(server
        .state()
        .lock()
        .await
        .open_unlocked_vault()
        .unwrap()
        .list_entries()
        .unwrap()
        .is_empty());

    server.abort();
}

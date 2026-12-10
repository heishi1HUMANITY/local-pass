use localpass_core::{
    Credential, FillRequest, FillResponse, FillStatus, NoiseHandshake, PairingConfirmation,
    PairingQrPayload, PairingReady, PairingRequest, PairingResponse, SessionKind, StaticKeypair,
};
use localpass_pc_helper::native_messaging::{
    build_native_manifest, read_native_frame, write_native_frame, NativeRequest, NativeResponse,
};
use localpass_pc_helper::service::{run_stdio_loop_with_io, PairingMode, PcHelperService};
use localpass_transport::{ReliableFrameTransport, TcpFrameTransport};
use std::io::Cursor;
use tempfile::TempDir;
use tokio::net::TcpListener;

#[tokio::test]
async fn native_messaging_stdio_status_pair_wait_list_remove() {
    let dir = TempDir::new().unwrap();
    let svc =
        PcHelperService::open(dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();

    // Build a stdio input stream: status -> start_pair -> list_devices
    let mut stdin_bytes = Vec::new();
    write_native_frame(&mut stdin_bytes, br#"{"cmd":"status"}"#).unwrap();
    let mut stdout_bytes = Vec::new();
    run_stdio_loop_with_io(svc.clone(), Cursor::new(stdin_bytes), &mut stdout_bytes)
        .await
        .unwrap();

    let mut out_cursor = Cursor::new(stdout_bytes);
    let f1 = read_native_frame(&mut out_cursor).unwrap().unwrap();
    let r1: NativeResponse = serde_json::from_slice(&f1).unwrap();
    assert!(r1.ok);
    assert_eq!(r1.cmd, "status");
    assert_eq!(r1.data["paired_count"], 0);

    let start = svc
        .start_pair_cli(Some("127.0.0.1:0".into()))
        .await
        .unwrap();
    let qr = PairingQrPayload::from_json(&start.qr_payload).unwrap();
    let validated = qr.validate(None).unwrap();

    // Connect as phone (Noise_IK initiator)
    let phone_kp = StaticKeypair::generate().unwrap();
    let mut transport = TcpFrameTransport::connect(&validated.endpoints[0])
        .await
        .unwrap();
    transport.send_demux(SessionKind::Pairing).await.unwrap();
    let mut hs = NoiseHandshake::new_pairing_initiator(&phone_kp, &validated.pc_pub).unwrap();
    let m1 = hs.write_message(b"").unwrap();
    transport.send_frame(&m1).await.unwrap();
    let m2 = transport.recv_frame().await.unwrap();
    hs.read_message(&m2).unwrap();
    let mut noise = hs.into_transport().unwrap();
    let phone_sas = noise.sas();

    let req = PairingRequest::new(
        validated.token,
        "11111111-2222-4333-8444-555555555555",
        "Pixel-9",
    );
    let req_ct = noise.encrypt(&req.to_cbor().unwrap()).unwrap();
    transport.send_frame(&req_ct).await.unwrap();
    let ready = transport.recv_frame().await.unwrap();
    PairingReady::from_cbor(&noise.decrypt(&ready).unwrap()).unwrap();
    let pending = svc.handle_request(NativeRequest::GetPairStatus).await;
    assert_eq!(pending.data["stage"], "awaiting_sas");
    assert_eq!(pending.data["sas"], phone_sas);
    assert!(svc.store().lock().await.devices().is_empty());
    let confirm = svc
        .handle_request(NativeRequest::ConfirmPair {
            session_id: start.session_id,
            confirmed: true,
        })
        .await;
    assert!(confirm.ok);
    let payload = PairingConfirmation::PairConfirm { confirmed: true }
        .to_cbor()
        .unwrap();
    transport
        .send_frame(&noise.encrypt(&payload).unwrap())
        .await
        .unwrap();
    let res_ct = transport.recv_frame().await.unwrap();
    let res = PairingResponse::from_cbor(&noise.decrypt(&res_ct).unwrap()).unwrap();
    assert!(res.accepted);

    // WaitPair observes pairing completion & matching SAS
    let wait_resp = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let status = svc.handle_request(NativeRequest::GetPairStatus).await;
            if status.data["stage"] == "paired" {
                break status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(wait_resp.ok);
    assert_eq!(wait_resp.data["paired"], true);
    assert_eq!(wait_resp.data["sas"], phone_sas);
    assert_eq!(
        wait_resp.data["phone_id"],
        "11111111-2222-4333-8444-555555555555"
    );

    // List devices
    let list_resp = svc.handle_request(NativeRequest::ListDevices).await;
    assert_eq!(list_resp.data["devices"].as_array().unwrap().len(), 1);

    // Remove device
    let rem_resp = svc
        .handle_request(NativeRequest::RemoveDevice {
            phone_id: "11111111-2222-4333-8444-555555555555".into(),
        })
        .await;
    assert_eq!(rem_resp.data["removed"], true);
}

#[tokio::test]
async fn fill_client_checks_ttl_and_request_id_echo() {
    let dir = TempDir::new().unwrap();
    let svc =
        PcHelperService::open(dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();

    // Register a mock phone key directly in PcKeyStore
    let phone_kp = StaticKeypair::generate().unwrap();
    {
        let mut store = svc.store().lock().await;
        store
            .upsert_device(localpass_pc_helper::keystore::PairedPhone::new(
                "phone-fill-1".into(),
                "MockPhone".into(),
                phone_kp.public_bytes(),
                None,
            ))
            .unwrap();
    }
    let pc_pub = { *svc.store().lock().await.pc_pub() };

    // Spawn mock Noise_KK responder that returns an over-limit TTL (6000 > 5000)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let phone_kp_clone = phone_kp.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut transport = TcpFrameTransport::from_stream(stream);
        assert_eq!(transport.recv_demux().await.unwrap(), SessionKind::Session);
        let mut hs = NoiseHandshake::new_session_responder(&phone_kp_clone, &pc_pub).unwrap();
        let m1 = transport.recv_frame().await.unwrap();
        hs.read_message(&m1).unwrap();
        let m2 = hs.write_message(b"").unwrap();
        transport.send_frame(&m2).await.unwrap();
        let mut noise = hs.into_transport().unwrap();

        let req_ct = transport.recv_frame().await.unwrap();
        let req = FillRequest::from_cbor(&noise.decrypt(&req_ct).unwrap()).unwrap();
        // Send invalid TTL = 6000 directly via CBOR bytes (bypassing FillResponse::approved check)
        let bad_resp = FillResponse {
            msg_type: "fill_res".into(),
            request_id: req.request_id,
            status: FillStatus::Approved,
            credential: Some(Credential {
                username: "alice".into(),
                secret: "hunter2".into(),
                max_use_ttl_ms: 6000,
            }),
            error: None,
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&bad_resp, &mut cbor).unwrap();
        let ct = noise.encrypt(&cbor).unwrap();
        transport.send_frame(&ct).await.unwrap();
    });

    let resp = svc
        .handle_request(NativeRequest::Fill {
            origin: "https://example.com".into(),
            top_level_origin: "https://example.com".into(),
            action: localpass_core::FillAction::Login,
            phone_id: Some("phone-fill-1".into()),
            endpoint: Some(addr),
            timeout_ms: Some(5000),
        })
        .await;
    assert!(!resp.ok);
}

#[tokio::test]
async fn fill_client_propagates_received_at_ms_on_approved_outcome() {
    let dir = TempDir::new().unwrap();
    let svc =
        PcHelperService::open(dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();

    let phone_kp = StaticKeypair::generate().unwrap();
    {
        let mut store = svc.store().lock().await;
        store
            .upsert_device(localpass_pc_helper::keystore::PairedPhone::new(
                "phone-fill-2".into(),
                "MockPhone".into(),
                phone_kp.public_bytes(),
                None,
            ))
            .unwrap();
    }
    let pc_pub = { *svc.store().lock().await.pc_pub() };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let phone_kp_clone = phone_kp.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut transport = TcpFrameTransport::from_stream(stream);
        assert_eq!(transport.recv_demux().await.unwrap(), SessionKind::Session);
        let mut hs = NoiseHandshake::new_session_responder(&phone_kp_clone, &pc_pub).unwrap();
        let m1 = transport.recv_frame().await.unwrap();
        hs.read_message(&m1).unwrap();
        let m2 = hs.write_message(b"").unwrap();
        transport.send_frame(&m2).await.unwrap();
        let mut noise = hs.into_transport().unwrap();

        let req_ct = transport.recv_frame().await.unwrap();
        let req = FillRequest::from_cbor(&noise.decrypt(&req_ct).unwrap()).unwrap();
        let ok_resp = FillResponse {
            msg_type: "fill_res".into(),
            request_id: req.request_id,
            status: FillStatus::Approved,
            credential: Some(Credential {
                username: "alice".into(),
                secret: "hunter2".into(),
                max_use_ttl_ms: 4_500,
            }),
            error: None,
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&ok_resp, &mut cbor).unwrap();
        let ct = noise.encrypt(&cbor).unwrap();
        transport.send_frame(&ct).await.unwrap();
    });

    let before_ms = localpass_core::ReplayGuard::now_ms();
    let resp = svc
        .handle_request(NativeRequest::Fill {
            origin: "https://example.com".into(),
            top_level_origin: "https://example.com".into(),
            action: localpass_core::FillAction::Login,
            phone_id: Some("phone-fill-2".into()),
            endpoint: Some(addr),
            timeout_ms: Some(5000),
        })
        .await;
    let after_ms = localpass_core::ReplayGuard::now_ms();
    assert!(resp.ok);
    assert_eq!(resp.data["status"], "APPROVED");
    assert_eq!(resp.data["max_use_ttl_ms"], 4_500);
    let received_at_ms = resp.data["received_at_ms"]
        .as_u64()
        .expect("received_at_ms");
    assert!(received_at_ms > 0);
    assert!(received_at_ms >= before_ms.saturating_sub(50));
    assert!(received_at_ms <= after_ms);
}

#[test]
fn print_manifest_contains_expected_fields() {
    let manifest = build_native_manifest(
        r"C:\path\localpass-pc-helper.exe",
        &["abcdefghijklmnopabcdefghijklmnop".into()],
    );
    assert_eq!(manifest["name"], "com.localpass.helper");
    assert_eq!(manifest["type"], "stdio");
    assert_eq!(
        manifest["allowed_origins"][0],
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
    );
}

#[tokio::test]
async fn preferences_are_protected_and_visible_to_a_new_native_process() {
    let data = TempDir::new().unwrap();
    let open =
        || PcHelperService::open(data.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let status = open().handle_request(NativeRequest::Status).await;
    assert_eq!(status.data["allow_dev_localhost"], false);
    let response = open()
        .handle_request(NativeRequest::SetPreferences {
            allow_dev_localhost: true,
        })
        .await;
    assert!(response.ok);
    let contents = std::fs::read(data.path().join("preferences.dat")).unwrap();
    assert!(!contents
        .windows(b"dev_localhost_expires_at".len())
        .any(|bytes| bytes == b"dev_localhost_expires_at"));
    assert_eq!(
        open().handle_request(NativeRequest::Status).await.data["allow_dev_localhost"],
        true
    );
    open()
        .handle_request(NativeRequest::SetPreferences {
            allow_dev_localhost: false,
        })
        .await;
    assert_eq!(
        open().handle_request(NativeRequest::Status).await.data["allow_dev_localhost"],
        false
    );
}

#[tokio::test]
async fn save_native_exits_on_eof_during_handshake() {
    use std::process::{Command, Stdio};
    use std::time::Duration;
    let dir = TempDir::new().unwrap();
    let svc =
        PcHelperService::open(dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let phone = StaticKeypair::generate().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    svc.store()
        .lock()
        .await
        .upsert_device(localpass_pc_helper::keystore::PairedPhone::new(
            "phone-save".into(),
            "Phone".into(),
            phone.public_bytes(),
            Some(listener.local_addr().unwrap().to_string()),
        ))
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    write_native_frame(
        &mut input,
        br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
    )
    .unwrap();
    let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    drop(input);
    let exited = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert!(exited.success());
    drop(socket);
}

#[tokio::test]
async fn save_native_exits_when_quote_expires_with_stdin_open() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply};
    use std::process::{Command, Stdio};
    use std::time::Duration;
    let dir = TempDir::new().unwrap();
    let svc =
        PcHelperService::open(dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let phone = StaticKeypair::generate().unwrap();
    let pc_pub = *svc.store().lock().await.pc_pub();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    svc.store()
        .lock()
        .await
        .upsert_device(localpass_pc_helper::keystore::PairedPhone::new(
            "phone-save".into(),
            "Phone".into(),
            phone.public_bytes(),
            Some(listener.local_addr().unwrap().to_string()),
        ))
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    write_native_frame(
        &mut input,
        br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
    )
    .unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let mut transport = TcpFrameTransport::from_stream(socket);
    assert_eq!(transport.recv_demux().await.unwrap(), SessionKind::Save);
    let mut hs = NoiseHandshake::new_save_responder(&phone, &pc_pub).unwrap();
    hs.read_message(&transport.recv_frame().await.unwrap())
        .unwrap();
    transport
        .send_frame(&hs.write_message(b"").unwrap())
        .await
        .unwrap();
    let mut noise = hs.into_transport().unwrap();
    let frame = transport.recv_frame().await.unwrap();
    let request = SaveCommand::from_cbor(&noise.decrypt(&frame).unwrap()).unwrap();
    let request_id = match &request {
        SaveCommand::Quote { request_id, .. } => *request_id,
        _ => panic!("expected quote"),
    };
    let reply = SaveReply::Quote {
        request_id,
        status: QuoteStatus::Ready,
        operation_id: Some([1; 16]),
        ttl_ms: Some(500),
    };
    transport
        .send_frame(&noise.encrypt(&reply.to_cbor().unwrap()).unwrap())
        .await
        .unwrap();
    let response =
        tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap())
            .await
            .unwrap();
    let parsed: NativeResponse = serde_json::from_slice(&response).unwrap();
    assert_eq!(parsed.data["status"], "READY");
    let exited = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert!(exited.success());
    drop(input);
}

#[tokio::test]
async fn save_native_hands_off_one_synthetic_candidate() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
    use std::process::{Command, Stdio};
    let dir = TempDir::new().unwrap();
    let svc =
        PcHelperService::open(dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let phone = StaticKeypair::generate().unwrap();
    let pc_pub = *svc.store().lock().await.pc_pub();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    svc.store()
        .lock()
        .await
        .upsert_device(localpass_pc_helper::keystore::PairedPhone::new(
            "phone-save".into(),
            "Phone".into(),
            phone.public_bytes(),
            Some(listener.local_addr().unwrap().to_string()),
        ))
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    write_native_frame(
        &mut input,
        br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
    )
    .unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let mut transport = TcpFrameTransport::from_stream(socket);
    assert_eq!(transport.recv_demux().await.unwrap(), SessionKind::Save);
    let mut hs = NoiseHandshake::new_save_responder(&phone, &pc_pub).unwrap();
    hs.read_message(&transport.recv_frame().await.unwrap())
        .unwrap();
    transport
        .send_frame(&hs.write_message(b"").unwrap())
        .await
        .unwrap();
    let mut noise = hs.into_transport().unwrap();
    let frame = transport.recv_frame().await.unwrap();
    let request = SaveCommand::from_cbor(&noise.decrypt(&frame).unwrap()).unwrap();
    let request_id = match &request {
        SaveCommand::Quote { request_id, .. } => *request_id,
        _ => panic!("expected quote"),
    };
    let reply = SaveReply::Quote {
        request_id,
        status: QuoteStatus::Ready,
        operation_id: Some([1; 16]),
        ttl_ms: Some(10_000),
    };
    transport
        .send_frame(&noise.encrypt(&reply.to_cbor().unwrap()).unwrap())
        .await
        .unwrap();
    let (mut output, response) = tokio::task::spawn_blocking(move || {
        let frame = read_native_frame(&mut output).unwrap().unwrap();
        (output, frame)
    })
    .await
    .unwrap();
    let parsed: NativeResponse = serde_json::from_slice(&response).unwrap();
    assert_eq!(parsed.data["status"], "READY");
    let candidate = serde_json::json!({"cmd":"save_password", "origin":"https://example.com", "top_level_origin":"https://example.com", "mode":"create", "username":"synthetic", "new_password":"synthetic-password", "deadline_ms":localpass_core::ReplayGuard::now_ms()+5000});
    write_native_frame(&mut input, &serde_json::to_vec(&candidate).unwrap()).unwrap();
    let frame = transport.recv_frame().await.unwrap();
    let command = SaveCommand::from_cbor(&noise.decrypt(&frame).unwrap()).unwrap();
    let request_id = match &command {
        SaveCommand::Password {
            request_id,
            username,
            new_password,
            ..
        } => {
            assert_eq!(username, "synthetic");
            assert_eq!(new_password, "synthetic-password");
            *request_id
        }
        _ => panic!("expected candidate"),
    };
    let reply = SaveReply::Password {
        request_id,
        operation_id: [1; 16],
        status: SaveStatus::Pending,
    };
    transport
        .send_frame(&noise.encrypt(&reply.to_cbor().unwrap()).unwrap())
        .await
        .unwrap();
    let response =
        tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap())
            .await
            .unwrap();
    let parsed: NativeResponse = serde_json::from_slice(&response).unwrap();
    assert_eq!(parsed.data["status"], "PENDING");
    assert!(tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap()
        .success());
    drop(input);
}

#[tokio::test]
async fn save_native_eof_during_handoff_sends_authenticated_cancel() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
    use std::{
        process::{Command, Stdio},
        time::Duration,
    };
    let dir = TempDir::new().unwrap();
    let svc =
        PcHelperService::open(dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let phone = StaticKeypair::generate().unwrap();
    let pc_pub = *svc.store().lock().await.pc_pub();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    svc.store()
        .lock()
        .await
        .upsert_device(localpass_pc_helper::keystore::PairedPhone::new(
            "phone-save".into(),
            "Phone".into(),
            phone.public_bytes(),
            Some(listener.local_addr().unwrap().to_string()),
        ))
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    write_native_frame(
        &mut input,
        br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
    )
    .unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let mut transport = TcpFrameTransport::from_stream(socket);
    assert_eq!(transport.recv_demux().await.unwrap(), SessionKind::Save);
    let mut hs = NoiseHandshake::new_save_responder(&phone, &pc_pub).unwrap();
    hs.read_message(&transport.recv_frame().await.unwrap())
        .unwrap();
    transport
        .send_frame(&hs.write_message(b"").unwrap())
        .await
        .unwrap();
    let mut noise = hs.into_transport().unwrap();
    let frame = transport.recv_frame().await.unwrap();
    let quote = SaveCommand::from_cbor(&noise.decrypt(&frame).unwrap()).unwrap();
    let request_id = match &quote {
        SaveCommand::Quote { request_id, .. } => *request_id,
        _ => panic!("expected quote"),
    };
    let ready = SaveReply::Quote {
        request_id,
        status: QuoteStatus::Ready,
        operation_id: Some([1; 16]),
        ttl_ms: Some(10_000),
    };
    transport
        .send_frame(&noise.encrypt(&ready.to_cbor().unwrap()).unwrap())
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap())
        .await
        .unwrap();
    let candidate = serde_json::json!({"cmd":"save_password", "origin":"https://example.com", "top_level_origin":"https://example.com", "mode":"create", "username":"synthetic", "new_password":"synthetic-password", "deadline_ms":localpass_core::ReplayGuard::now_ms()+5000});
    write_native_frame(&mut input, &serde_json::to_vec(&candidate).unwrap()).unwrap();
    let frame = transport.recv_frame().await.unwrap();
    assert!(matches!(
        SaveCommand::from_cbor(&noise.decrypt(&frame).unwrap()).unwrap(),
        SaveCommand::Password { .. }
    ));
    drop(input);
    let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut cancel_transport = TcpFrameTransport::from_stream(socket);
    assert_eq!(
        cancel_transport.recv_demux().await.unwrap(),
        SessionKind::Save
    );
    let mut hs = NoiseHandshake::new_save_responder(&phone, &pc_pub).unwrap();
    hs.read_message(&cancel_transport.recv_frame().await.unwrap())
        .unwrap();
    cancel_transport
        .send_frame(&hs.write_message(b"").unwrap())
        .await
        .unwrap();
    let mut cancel_noise = hs.into_transport().unwrap();
    let frame = cancel_transport.recv_frame().await.unwrap();
    let cancel = SaveCommand::from_cbor(&cancel_noise.decrypt(&frame).unwrap()).unwrap();
    let request_id = match &cancel {
        SaveCommand::Cancel {
            request_id,
            operation_id,
            ..
        } if *operation_id == [1; 16] => *request_id,
        _ => panic!("expected cancel"),
    };
    let response = SaveReply::Cancel {
        request_id,
        operation_id: [1; 16],
        status: SaveStatus::NotSaved,
    };
    cancel_transport
        .send_frame(&cancel_noise.encrypt(&response.to_cbor().unwrap()).unwrap())
        .await
        .unwrap();
    assert!(tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || child.wait())
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap()
    .success());
}

async fn setup_save_fixture(
    allow_dev_localhost: bool,
) -> (
    TempDir,
    PcHelperService,
    StaticKeypair,
    [u8; 32],
    TcpListener,
) {
    let dir = TempDir::new().unwrap();
    let svc = PcHelperService::open(
        dir.path().to_path_buf(),
        allow_dev_localhost,
        PairingMode::InProcess,
    )
    .unwrap();
    let phone = StaticKeypair::generate().unwrap();
    let pc_pub = *svc.store().lock().await.pc_pub();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    svc.store()
        .lock()
        .await
        .upsert_device(localpass_pc_helper::keystore::PairedPhone::new(
            "phone-save".into(),
            "Phone".into(),
            phone.public_bytes(),
            Some(listener.local_addr().unwrap().to_string()),
        ))
        .unwrap();
    (dir, svc, phone, pc_pub, listener)
}

async fn accept_save_session(
    listener: &TcpListener,
    phone: &StaticKeypair,
    pc_pub: &[u8; 32],
) -> (TcpFrameTransport, localpass_core::NoiseTransport) {
    let (socket, _) = tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut transport = TcpFrameTransport::from_stream(socket);
    assert_eq!(transport.recv_demux().await.unwrap(), SessionKind::Save);
    let mut hs = NoiseHandshake::new_save_responder(phone, pc_pub).unwrap();
    hs.read_message(&transport.recv_frame().await.unwrap())
        .unwrap();
    transport
        .send_frame(&hs.write_message(b"").unwrap())
        .await
        .unwrap();
    let noise = hs.into_transport().unwrap();
    (transport, noise)
}

async fn recv_save_command(
    transport: &mut TcpFrameTransport,
    noise: &mut localpass_core::NoiseTransport,
) -> localpass_core::save::SaveCommand {
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), transport.recv_frame())
        .await
        .unwrap()
        .unwrap();
    localpass_core::save::SaveCommand::from_cbor(&noise.decrypt(&frame).unwrap()).unwrap()
}

async fn send_save_reply(
    transport: &mut TcpFrameTransport,
    noise: &mut localpass_core::NoiseTransport,
    reply: &localpass_core::save::SaveReply,
) {
    let ct = noise.encrypt(&reply.to_cbor().unwrap()).unwrap();
    transport.send_frame(&ct).await.unwrap();
}

#[tokio::test]
async fn save_native_rejects_expired_and_overlong_application_deadlines() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply};
    use localpass_core::ReplayGuard;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let (dir, _svc, phone, pc_pub, listener) = setup_save_fixture(false).await;
    let cases = [
        ReplayGuard::now_ms().saturating_sub(1),
        ReplayGuard::now_ms(),
        ReplayGuard::now_ms() + 6_000,
    ];

    for (idx, bad_deadline_ms) in cases.into_iter().enumerate() {
        let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
            .arg("--data-dir")
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        write_native_frame(
            &mut input,
            br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
        )
        .unwrap();

        let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
        let request_id = match recv_save_command(&mut transport, &mut noise).await {
            SaveCommand::Quote { request_id, .. } => request_id,
            _ => panic!("expected quote"),
        };
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Quote {
                request_id,
                status: QuoteStatus::Ready,
                operation_id: Some([(idx + 1) as u8; 16]),
                ttl_ms: Some(10_000),
            },
        )
        .await;

        let (mut output, ready_frame) = tokio::task::spawn_blocking(move || {
            let frame = read_native_frame(&mut output).unwrap().unwrap();
            (output, frame)
        })
        .await
        .unwrap();
        let ready: NativeResponse = serde_json::from_slice(&ready_frame).unwrap();
        assert!(ready.ok);
        assert_eq!(ready.data["status"], "READY");

        let candidate = serde_json::json!({
            "cmd": "save_password",
            "origin": "https://example.com",
            "top_level_origin": "https://example.com",
            "mode": "create",
            "username": "synthetic",
            "new_password": "synthetic-password",
            "deadline_ms": bad_deadline_ms,
        });
        write_native_frame(&mut input, &serde_json::to_vec(&candidate).unwrap()).unwrap();

        let reply_frame =
            tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap())
                .await
                .unwrap();
        let reply: NativeResponse = serde_json::from_slice(&reply_frame).unwrap();
        assert!(!reply.ok);
        assert_eq!(reply.cmd, "save_password");
        assert_eq!(reply.error.as_deref(), Some("save unavailable"));

        // No save_req frame must ever be sent over the wire for an invalid deadline.
        let wire_after = tokio::time::timeout(Duration::from_secs(3), transport.recv_frame())
            .await
            .unwrap();
        assert!(wire_after.is_err());

        let exited = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || child.wait()),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert!(exited.success());
        drop(input);
    }
}

#[tokio::test]
async fn save_native_aborts_when_application_deadline_expires_during_handoff() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply};
    use localpass_core::ReplayGuard;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let (dir, _svc, phone, pc_pub, listener) = setup_save_fixture(false).await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    write_native_frame(
        &mut input,
        br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
    )
    .unwrap();

    let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
    let request_id = match recv_save_command(&mut transport, &mut noise).await {
        SaveCommand::Quote { request_id, .. } => request_id,
        _ => panic!("expected quote"),
    };
    send_save_reply(
        &mut transport,
        &mut noise,
        &SaveReply::Quote {
            request_id,
            status: QuoteStatus::Ready,
            operation_id: Some([0x22; 16]),
            ttl_ms: Some(10_000),
        },
    )
    .await;

    let (mut output, ready_frame) = tokio::task::spawn_blocking(move || {
        let frame = read_native_frame(&mut output).unwrap().unwrap();
        (output, frame)
    })
    .await
    .unwrap();
    let ready: NativeResponse = serde_json::from_slice(&ready_frame).unwrap();
    assert_eq!(ready.data["status"], "READY");

    // Application deadline expires in 200ms while the quote TTL is 10s; server stalls without reply.
    let candidate = serde_json::json!({
        "cmd": "save_password",
        "origin": "https://example.com",
        "top_level_origin": "https://example.com",
        "mode": "create",
        "username": "synthetic",
        "new_password": "synthetic-password",
        "deadline_ms": ReplayGuard::now_ms() + 200,
    });
    write_native_frame(&mut input, &serde_json::to_vec(&candidate).unwrap()).unwrap();

    assert!(matches!(
        recv_save_command(&mut transport, &mut noise).await,
        SaveCommand::Password { .. }
    ));

    let reply_frame = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let reply: NativeResponse = serde_json::from_slice(&reply_frame).unwrap();
    assert!(!reply.ok);
    assert_eq!(reply.cmd, "save_password");
    assert_eq!(reply.error.as_deref(), Some("save unavailable"));

    let exited = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert!(exited.success());
    drop(transport);
    drop(input);
}

#[tokio::test]
async fn save_native_exits_promptly_on_stdin_eof_after_ready_quote() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let (dir, _svc, phone, pc_pub, listener) = setup_save_fixture(false).await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    write_native_frame(
        &mut input,
        br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
    )
    .unwrap();

    let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
    let request_id = match recv_save_command(&mut transport, &mut noise).await {
        SaveCommand::Quote { request_id, .. } => request_id,
        _ => panic!("expected quote"),
    };
    send_save_reply(
        &mut transport,
        &mut noise,
        &SaveReply::Quote {
            request_id,
            status: QuoteStatus::Ready,
            operation_id: Some([0x33; 16]),
            ttl_ms: Some(30_000),
        },
    )
    .await;

    let ready_frame =
        tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap())
            .await
            .unwrap();
    let ready: NativeResponse = serde_json::from_slice(&ready_frame).unwrap();
    assert_eq!(ready.data["status"], "READY");

    // Closing stdin while waiting for a candidate must exit immediately rather than wait 30s.
    drop(input);
    let exited = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert!(exited.success());
    assert!(
        tokio::time::timeout(Duration::from_secs(2), transport.recv_frame())
            .await
            .unwrap()
            .is_err()
    );
}

#[tokio::test]
async fn save_native_ack_loss_queries_save_status_on_new_session_without_resending_password() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
    use localpass_core::ReplayGuard;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let (dir, _svc, phone, pc_pub, listener) = setup_save_fixture(false).await;
    let op_id = [0x44; 16];
    let mut replay = ReplayGuard::default();

    // Process 1: quote -> handoff -> ACK lost when phone closes connection before replying.
    let mut child1 = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input1 = child1.stdin.take().unwrap();
    let mut output1 = child1.stdout.take().unwrap();
    write_native_frame(
        &mut input1,
        br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
    )
    .unwrap();

    let (mut transport1, mut noise1) = accept_save_session(&listener, &phone, &pc_pub).await;
    let quote_req_id = match recv_save_command(&mut transport1, &mut noise1).await {
        SaveCommand::Quote {
            request_id,
            timestamp_ms,
        } => {
            replay
                .check_and_record_now(&request_id, timestamp_ms)
                .unwrap();
            request_id
        }
        _ => panic!("expected quote"),
    };
    send_save_reply(
        &mut transport1,
        &mut noise1,
        &SaveReply::Quote {
            request_id: quote_req_id,
            status: QuoteStatus::Ready,
            operation_id: Some(op_id),
            ttl_ms: Some(10_000),
        },
    )
    .await;

    let (mut output1, ready_frame) = tokio::task::spawn_blocking(move || {
        let frame = read_native_frame(&mut output1).unwrap().unwrap();
        (output1, frame)
    })
    .await
    .unwrap();
    let ready: NativeResponse = serde_json::from_slice(&ready_frame).unwrap();
    let op_id_b64 = ready.data["operation_id"].as_str().unwrap().to_string();

    let candidate = serde_json::json!({
        "cmd": "save_password",
        "origin": "https://example.com",
        "top_level_origin": "https://example.com",
        "mode": "replace",
        "username": "alice@example.com",
        "new_password": "new-synthetic-password",
        "deadline_ms": ReplayGuard::now_ms() + 4_500,
    });
    write_native_frame(&mut input1, &serde_json::to_vec(&candidate).unwrap()).unwrap();

    match recv_save_command(&mut transport1, &mut noise1).await {
        SaveCommand::Password {
            request_id,
            timestamp_ms,
            operation_id,
            ..
        } => {
            replay
                .check_and_record_now(&request_id, timestamp_ms)
                .unwrap();
            assert_eq!(operation_id, op_id);
        }
        _ => panic!("expected password candidate"),
    }
    // Simulate ACK loss by dropping the TCP transport without sending SaveReply::Password.
    drop(transport1);

    let handoff_reply_frame =
        tokio::task::spawn_blocking(move || read_native_frame(&mut output1).unwrap().unwrap())
            .await
            .unwrap();
    let handoff_reply: NativeResponse = serde_json::from_slice(&handoff_reply_frame).unwrap();
    assert!(!handoff_reply.ok);
    assert_eq!(handoff_reply.cmd, "save_password");
    assert_eq!(handoff_reply.error.as_deref(), Some("save unavailable"));
    assert!(tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || child1.wait())
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap()
    .success());
    drop(input1);

    // Process 2: query save_status on a new session; password is NEVER resent.
    let mut child2 = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input2 = child2.stdin.take().unwrap();
    let mut output2 = child2.stdout.take().unwrap();
    let status_req = serde_json::json!({
        "cmd": "save_status",
        "phone_id": "phone-save",
        "operation_id": op_id_b64,
    });
    write_native_frame(&mut input2, &serde_json::to_vec(&status_req).unwrap()).unwrap();

    let (mut transport2, mut noise2) = accept_save_session(&listener, &phone, &pc_pub).await;
    let status_req_id = match recv_save_command(&mut transport2, &mut noise2).await {
        SaveCommand::Status {
            request_id,
            timestamp_ms,
            operation_id,
        } => {
            replay
                .check_and_record_now(&request_id, timestamp_ms)
                .unwrap();
            assert_eq!(operation_id, op_id);
            request_id
        }
        _ => panic!("expected save_status_req only (never resend save_req)"),
    };
    send_save_reply(
        &mut transport2,
        &mut noise2,
        &SaveReply::Status {
            request_id: status_req_id,
            operation_id: op_id,
            status: SaveStatus::Done,
        },
    )
    .await;

    let status_reply_frame =
        tokio::task::spawn_blocking(move || read_native_frame(&mut output2).unwrap().unwrap())
            .await
            .unwrap();
    let status_reply: NativeResponse = serde_json::from_slice(&status_reply_frame).unwrap();
    assert!(status_reply.ok);
    assert_eq!(status_reply.cmd, "save_status");
    assert_eq!(status_reply.data["status"], "DONE");
    assert!(tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || child2.wait())
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap()
    .success());
    drop(input2);
}

#[tokio::test]
async fn save_duplicate_save_req_on_active_operation_id_is_non_destructive() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveMode, SaveReply, SaveStatus};
    use localpass_core::ReplayGuard;
    use localpass_pc_helper::save::{control_existing, SaveSession};
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use tokio::time::Instant;

    let (dir, svc, phone, pc_pub, listener) = setup_save_fixture(false).await;
    let addr = listener.local_addr().unwrap();
    let pc = {
        let store = svc.store().lock().await;
        StaticKeypair::from_bytes(*store.pc_priv(), *store.pc_pub())
    };
    let phone_pub = *phone.public_bytes();
    let op_id = [0x55; 16];

    let server = tokio::spawn(async move {
        // Session 1: Quote -> Password -> Status (client must not send duplicate Password)
        let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
        let quote_id = match recv_save_command(&mut transport, &mut noise).await {
            SaveCommand::Quote { request_id, .. } => request_id,
            _ => panic!("expected quote"),
        };
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Quote {
                request_id: quote_id,
                status: QuoteStatus::Ready,
                operation_id: Some(op_id),
                ttl_ms: Some(15_000),
            },
        )
        .await;

        let (pass_id, active_candidate) = match recv_save_command(&mut transport, &mut noise).await
        {
            SaveCommand::Password {
                request_id,
                operation_id,
                ref username,
                ref new_password,
                ..
            } => {
                assert_eq!(operation_id, op_id);
                (request_id, Some((username.clone(), new_password.clone())))
            }
            _ => panic!("expected password"),
        };
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Password {
                request_id: pass_id,
                operation_id: op_id,
                status: SaveStatus::Pending,
            },
        )
        .await;

        // The very next frame on session 1 must be Status (proving 2nd send_candidate did not send).
        let status_id = match recv_save_command(&mut transport, &mut noise).await {
            SaveCommand::Status {
                request_id,
                operation_id,
                ..
            } => {
                assert_eq!(operation_id, op_id);
                request_id
            }
            _ => panic!("expected status, not duplicate save_req"),
        };
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Status {
                request_id: status_id,
                operation_id: op_id,
                status: SaveStatus::Pending,
            },
        )
        .await;

        // Session 2: verify active candidate is still intact on a fresh status query.
        let (mut transport2, mut noise2) = accept_save_session(&listener, &phone, &pc_pub).await;
        let status_id2 = match recv_save_command(&mut transport2, &mut noise2).await {
            SaveCommand::Status {
                request_id,
                operation_id,
                ..
            } => {
                assert_eq!(operation_id, op_id);
                request_id
            }
            _ => panic!("expected status on session 2"),
        };
        assert_eq!(
            active_candidate,
            Some(("alice".to_string(), "original-secret".to_string()))
        );
        send_save_reply(
            &mut transport2,
            &mut noise2,
            &SaveReply::Status {
                request_id: status_id2,
                operation_id: op_id,
                status: SaveStatus::Pending,
            },
        )
        .await;
    });

    let mut session = SaveSession::quote(addr, &pc, &phone_pub).await.unwrap();
    let first = SaveCommand::Password {
        request_id: [1; 16],
        timestamp_ms: ReplayGuard::now_ms(),
        operation_id: op_id,
        origin: "https://example.com".into(),
        top_level_origin: "https://example.com".into(),
        mode: SaveMode::Create,
        username: "alice".into(),
        new_password: "original-secret".into(),
    };
    assert_eq!(
        session
            .send_candidate(first, Instant::now() + Duration::from_secs(5))
            .await
            .unwrap(),
        SaveStatus::Pending
    );

    // Duplicate send_candidate on the same active operation_id is refused locally and non-destructive.
    let duplicate = SaveCommand::Password {
        request_id: [2; 16],
        timestamp_ms: ReplayGuard::now_ms(),
        operation_id: op_id,
        origin: "https://example.com".into(),
        top_level_origin: "https://example.com".into(),
        mode: SaveMode::Replace,
        username: "mallory".into(),
        new_password: "overwritten-secret".into(),
    };
    assert!(session
        .send_candidate(duplicate, Instant::now() + Duration::from_secs(5))
        .await
        .is_err());

    // Standalone save_password sent on a new native port without a quote must return "save unavailable" and exit cleanly without touching the phone.
    let mut rogue = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut rogue_in = rogue.stdin.take().unwrap();
    let mut rogue_out = rogue.stdout.take().unwrap();
    let rogue_msg = serde_json::json!({
        "cmd": "save_password",
        "origin": "https://example.com",
        "top_level_origin": "https://example.com",
        "mode": "replace",
        "username": "mallory",
        "new_password": "overwritten-secret",
        "deadline_ms": ReplayGuard::now_ms() + 4_000,
    });
    write_native_frame(&mut rogue_in, &serde_json::to_vec(&rogue_msg).unwrap()).unwrap();
    drop(rogue_in);
    let rogue_reply_frame = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || read_native_frame(&mut rogue_out).unwrap().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let rogue_reply: NativeResponse = serde_json::from_slice(&rogue_reply_frame).unwrap();
    assert!(!rogue_reply.ok);
    assert_eq!(rogue_reply.cmd, "save_password");
    assert_eq!(rogue_reply.error.as_deref(), Some("save unavailable"));
    let rogue_exit = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || rogue.wait()),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert!(rogue_exit.success());

    // Active operation_id remains intact on both the original session and a fresh status session.
    assert_eq!(session.status().await.unwrap(), SaveStatus::Pending);
    assert_eq!(
        control_existing(addr, &pc, &phone_pub, op_id, false)
            .await
            .unwrap(),
        SaveStatus::Pending
    );
    server.await.unwrap();
}

#[tokio::test]
async fn save_rate_replay_and_capacity_reject_without_evicting_active_operation() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
    use localpass_core::{ProtocolError, ReplayGuard};
    use std::collections::HashMap;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let (dir, svc, phone, pc_pub, listener) = setup_save_fixture(false).await;
    let addr = listener.local_addr().unwrap();
    let pc = {
        let store = svc.store().lock().await;
        StaticKeypair::from_bytes(*store.pc_priv(), *store.pc_pub())
    };
    let phone_pub = *phone.public_bytes();
    let active_op = [0x66; 16];
    let (quote_id_tx, quote_id_rx) = tokio::sync::oneshot::channel::<[u8; 16]>();

    let server = tokio::spawn(async move {
        let mut replay = ReplayGuard::default();
        let mut pending: HashMap<[u8; 16], SaveStatus> = HashMap::new();
        let mut quote_attempts = 0usize;

        // 1) Initial quote + candidate admission (fills capacity = 1)
        let recorded_quote_req_id = {
            let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
            let req_id = match recv_save_command(&mut transport, &mut noise).await {
                SaveCommand::Quote {
                    request_id,
                    timestamp_ms,
                } => {
                    replay
                        .check_and_record_now(&request_id, timestamp_ms)
                        .unwrap();
                    quote_attempts += 1;
                    let _ = quote_id_tx.send(request_id);
                    request_id
                }
                _ => panic!("expected quote"),
            };
            send_save_reply(
                &mut transport,
                &mut noise,
                &SaveReply::Quote {
                    request_id: req_id,
                    status: QuoteStatus::Ready,
                    operation_id: Some(active_op),
                    ttl_ms: Some(15_000),
                },
            )
            .await;

            let pass_id = match recv_save_command(&mut transport, &mut noise).await {
                SaveCommand::Password {
                    request_id,
                    timestamp_ms,
                    operation_id,
                    ..
                } => {
                    replay
                        .check_and_record_now(&request_id, timestamp_ms)
                        .unwrap();
                    assert_eq!(operation_id, active_op);
                    pending.insert(operation_id, SaveStatus::Pending);
                    request_id
                }
                _ => panic!("expected password"),
            };
            send_save_reply(
                &mut transport,
                &mut noise,
                &SaveReply::Password {
                    request_id: pass_id,
                    operation_id: active_op,
                    status: SaveStatus::Pending,
                },
            )
            .await;
            req_id
        };

        // 2) Capacity-full quote rejection (must NOT evict active_op)
        {
            let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
            let req_id = match recv_save_command(&mut transport, &mut noise).await {
                SaveCommand::Quote {
                    request_id,
                    timestamp_ms,
                } => {
                    replay
                        .check_and_record_now(&request_id, timestamp_ms)
                        .unwrap();
                    quote_attempts += 1;
                    assert_eq!(pending.len(), 1);
                    request_id
                }
                _ => panic!("expected quote"),
            };
            send_save_reply(
                &mut transport,
                &mut noise,
                &SaveReply::Quote {
                    request_id: req_id,
                    status: QuoteStatus::NotSaved,
                    operation_id: None,
                    ttl_ms: None,
                },
            )
            .await;
        }

        // 3) Rate-limited quote rejection (must NOT evict active_op)
        {
            let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
            let req_id = match recv_save_command(&mut transport, &mut noise).await {
                SaveCommand::Quote {
                    request_id,
                    timestamp_ms,
                } => {
                    replay
                        .check_and_record_now(&request_id, timestamp_ms)
                        .unwrap();
                    quote_attempts += 1;
                    assert!(quote_attempts > 2);
                    request_id
                }
                _ => panic!("expected quote"),
            };
            send_save_reply(
                &mut transport,
                &mut noise,
                &SaveReply::Quote {
                    request_id: req_id,
                    status: QuoteStatus::NotSaved,
                    operation_id: None,
                    ttl_ms: None,
                },
            )
            .await;
        }

        // 4) Replayed request_id over Noise_KK save session rejected by ReplayGuard without eviction
        {
            let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
            let req_id = match recv_save_command(&mut transport, &mut noise).await {
                SaveCommand::Quote {
                    request_id,
                    timestamp_ms,
                } => {
                    assert_eq!(request_id, recorded_quote_req_id);
                    assert!(matches!(
                        replay.check_and_record_now(&request_id, timestamp_ms),
                        Err(ProtocolError::ReplayDetected)
                    ));
                    request_id
                }
                _ => panic!("expected replayed quote"),
            };
            send_save_reply(
                &mut transport,
                &mut noise,
                &SaveReply::Quote {
                    request_id: req_id,
                    status: QuoteStatus::NotSaved,
                    operation_id: None,
                    ttl_ms: None,
                },
            )
            .await;
        }

        // 5) Status query confirms active_op was never evicted
        {
            let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
            let req_id = match recv_save_command(&mut transport, &mut noise).await {
                SaveCommand::Status {
                    request_id,
                    timestamp_ms,
                    operation_id,
                } => {
                    replay
                        .check_and_record_now(&request_id, timestamp_ms)
                        .unwrap();
                    assert_eq!(operation_id, active_op);
                    request_id
                }
                _ => panic!("expected status"),
            };
            let current = pending
                .get(&active_op)
                .copied()
                .unwrap_or(SaveStatus::Unknown);
            send_save_reply(
                &mut transport,
                &mut noise,
                &SaveReply::Status {
                    request_id: req_id,
                    operation_id: active_op,
                    status: current,
                },
            )
            .await;
        }

        // 6) Cancel clears active_op
        {
            let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
            let req_id = match recv_save_command(&mut transport, &mut noise).await {
                SaveCommand::Cancel {
                    request_id,
                    timestamp_ms,
                    operation_id,
                } => {
                    replay
                        .check_and_record_now(&request_id, timestamp_ms)
                        .unwrap();
                    assert_eq!(operation_id, active_op);
                    pending.remove(&active_op);
                    request_id
                }
                _ => panic!("expected cancel"),
            };
            send_save_reply(
                &mut transport,
                &mut noise,
                &SaveReply::Cancel {
                    request_id: req_id,
                    operation_id: active_op,
                    status: SaveStatus::NotSaved,
                },
            )
            .await;
        }
        recorded_quote_req_id
    });

    // Helper: run a single-frame save_native request and return its NativeResponse.
    let run_one_shot = |payload: serde_json::Value| {
        let data_dir = dir.path().to_path_buf();
        async move {
            let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
                .arg("--data-dir")
                .arg(&data_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = child.stdin.take().unwrap();
            let mut output = child.stdout.take().unwrap();
            write_native_frame(&mut input, &serde_json::to_vec(&payload).unwrap()).unwrap();
            let frame = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::task::spawn_blocking(move || {
                    read_native_frame(&mut output).unwrap().unwrap()
                }),
            )
            .await
            .unwrap()
            .unwrap();
            let resp: NativeResponse = serde_json::from_slice(&frame).unwrap();
            drop(input);
            assert!(tokio::time::timeout(
                Duration::from_secs(3),
                tokio::task::spawn_blocking(move || child.wait()),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .success());
            resp
        }
    };

    // Step 1: admit active_op via native helper
    let mut child1 = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input1 = child1.stdin.take().unwrap();
    let mut output1 = child1.stdout.take().unwrap();
    write_native_frame(
        &mut input1,
        br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
    )
    .unwrap();
    let (mut output1, ready_frame) = tokio::task::spawn_blocking(move || {
        let frame = read_native_frame(&mut output1).unwrap().unwrap();
        (output1, frame)
    })
    .await
    .unwrap();
    let ready: NativeResponse = serde_json::from_slice(&ready_frame).unwrap();
    assert!(ready.ok);
    let op_id_b64 = ready.data["operation_id"].as_str().unwrap().to_string();
    let candidate = serde_json::json!({
        "cmd": "save_password",
        "origin": "https://example.com",
        "top_level_origin": "https://example.com",
        "mode": "create",
        "username": "synthetic",
        "new_password": "synthetic-password",
        "deadline_ms": ReplayGuard::now_ms() + 4_500,
    });
    write_native_frame(&mut input1, &serde_json::to_vec(&candidate).unwrap()).unwrap();
    let admit_frame =
        tokio::task::spawn_blocking(move || read_native_frame(&mut output1).unwrap().unwrap())
            .await
            .unwrap();
    let admit: NativeResponse = serde_json::from_slice(&admit_frame).unwrap();
    assert!(admit.ok);
    assert_eq!(admit.data["status"], "PENDING");
    assert!(tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || child1.wait()),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap()
    .success());
    drop(input1);

    // Step 2 & 3: capacity-full and rate-limited quotes fail generically without evicting active_op
    for _ in 0..2 {
        let rejected =
            run_one_shot(serde_json::json!({"cmd": "save_quote", "phone_id": "phone-save"})).await;
        assert!(!rejected.ok);
        assert_eq!(rejected.error.as_deref(), Some("save unavailable"));
    }

    // Step 4: replay the exact request_id from step 1 on a fresh Noise_KK save session
    let replayed_id = quote_id_rx.await.unwrap();
    let mut raw_transport = TcpFrameTransport::connect(addr).await.unwrap();
    raw_transport.send_demux(SessionKind::Save).await.unwrap();
    let mut hs = NoiseHandshake::new_save_initiator(&pc, &phone_pub).unwrap();
    raw_transport
        .send_frame(&hs.write_message(b"").unwrap())
        .await
        .unwrap();
    hs.read_message(&raw_transport.recv_frame().await.unwrap())
        .unwrap();
    let mut raw_noise = hs.into_transport().unwrap();
    let replayed_cmd = SaveCommand::Quote {
        request_id: replayed_id,
        timestamp_ms: ReplayGuard::now_ms(),
    };
    raw_transport
        .send_frame(&raw_noise.encrypt(&replayed_cmd.to_cbor().unwrap()).unwrap())
        .await
        .unwrap();
    let replay_reply_frame = raw_transport.recv_frame().await.unwrap();
    let replay_reply =
        SaveReply::from_cbor(&raw_noise.decrypt(&replay_reply_frame).unwrap()).unwrap();
    assert_eq!(
        replay_reply,
        SaveReply::Quote {
            request_id: replayed_id,
            status: QuoteStatus::NotSaved,
            operation_id: None,
            ttl_ms: None,
        }
    );
    drop(raw_transport);

    // Step 5: status confirms active_op is still PENDING (never evicted)
    let status = run_one_shot(serde_json::json!({
        "cmd": "save_status",
        "phone_id": "phone-save",
        "operation_id": op_id_b64,
    }))
    .await;
    assert!(status.ok);
    assert_eq!(status.data["status"], "PENDING");

    // Step 6: cancel succeeds
    let cancel = run_one_shot(serde_json::json!({
        "cmd": "save_cancel",
        "phone_id": "phone-save",
        "operation_id": op_id_b64,
    }))
    .await;
    assert!(cancel.ok);
    assert_eq!(cancel.data["status"], "NOT_SAVED");

    let _ = server.await.unwrap();
}

#[tokio::test]
async fn save_native_rejects_all_http_origins_even_when_dev_localhost_enabled() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply};
    use localpass_core::ReplayGuard;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let (dir, svc, phone, pc_pub, listener) = setup_save_fixture(true).await;
    let pref = svc
        .handle_request(NativeRequest::SetPreferences {
            allow_dev_localhost: true,
        })
        .await;
    assert!(pref.ok);
    assert_eq!(
        svc.handle_request(NativeRequest::Status).await.data["allow_dev_localhost"],
        true
    );

    let http_origins = [
        "http://localhost",
        "http://localhost:3000",
        "http://127.0.0.1",
        "http://127.0.0.1:8080",
        "http://example.com",
    ];

    for (idx, origin) in http_origins.into_iter().enumerate() {
        let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--allow-dev-localhost")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        write_native_frame(
            &mut input,
            br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
        )
        .unwrap();

        let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
        let request_id = match recv_save_command(&mut transport, &mut noise).await {
            SaveCommand::Quote { request_id, .. } => request_id,
            _ => panic!("expected quote"),
        };
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Quote {
                request_id,
                status: QuoteStatus::Ready,
                operation_id: Some([(0x70 + idx) as u8; 16]),
                ttl_ms: Some(10_000),
            },
        )
        .await;

        let (mut output, ready_frame) = tokio::task::spawn_blocking(move || {
            let frame = read_native_frame(&mut output).unwrap().unwrap();
            (output, frame)
        })
        .await
        .unwrap();
        let ready: NativeResponse = serde_json::from_slice(&ready_frame).unwrap();
        assert_eq!(ready.data["status"], "READY");

        let candidate = serde_json::json!({
            "cmd": "save_password",
            "origin": origin,
            "top_level_origin": origin,
            "mode": "create",
            "username": "synthetic",
            "new_password": "synthetic-password",
            "deadline_ms": ReplayGuard::now_ms() + 4_500,
        });
        write_native_frame(&mut input, &serde_json::to_vec(&candidate).unwrap()).unwrap();

        let reply_frame =
            tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap())
                .await
                .unwrap();
        let reply: NativeResponse = serde_json::from_slice(&reply_frame).unwrap();
        assert!(!reply.ok, "HTTP origin {origin} must be rejected for save");
        assert_eq!(reply.cmd, "save_password");
        assert_eq!(reply.error.as_deref(), Some("save unavailable"));

        // Ensure no save_req was sent to the phone for HTTP origins.
        let wire_after = tokio::time::timeout(Duration::from_secs(3), transport.recv_frame())
            .await
            .unwrap();
        assert!(
            wire_after.is_err(),
            "HTTP origin {origin} must never transmit save_req over the wire"
        );

        let exited = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || child.wait()),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert!(exited.success());
        drop(input);
    }
}

#[tokio::test]
async fn save_quote_and_save_lifecycle_rejects_trailing_dot_and_writes_zero_canaries() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveMode, SaveReply, SaveStatus};
    use localpass_core::ReplayGuard;
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    // 1) SaveCommand::Quote carries only request_id and timestamp_ms (no origin/password/username).
    let quote_cmd = SaveCommand::Quote {
        request_id: [0x42; 16],
        timestamp_ms: 1_700_000_000_000,
    };
    let quote_cbor = quote_cmd.to_cbor().unwrap();
    for forbidden in [
        b"origin".as_slice(),
        b"password",
        b"username",
        b"example.com",
    ] {
        assert!(
            !quote_cbor.windows(forbidden.len()).any(|w| w == forbidden),
            "SaveCommand::Quote CBOR must not contain {:?}",
            String::from_utf8_lossy(forbidden)
        );
    }

    // 2) Trailing-dot URLs are rejected by SaveCommand::validate.
    for trailing_dot in ["https://example.com.", "https://sub.example.com.:8443"] {
        let cmd = SaveCommand::Password {
            request_id: [0x43; 16],
            timestamp_ms: ReplayGuard::now_ms(),
            operation_id: [0x44; 16],
            origin: trailing_dot.into(),
            top_level_origin: trailing_dot.into(),
            mode: SaveMode::Create,
            username: "alice".into(),
            new_password: "CANARY_PW_validate_check".into(),
        };
        assert!(
            cmd.validate().is_err(),
            "SaveCommand::validate must reject trailing-dot URL {trailing_dot}"
        );
    }

    // 3) Live pc-helper quote + trailing-dot rejection + valid save canary check (disk/logs/stdout/stderr).
    let (dir, _svc, phone, pc_pub, listener) = setup_save_fixture(false).await;
    let canary_user = "CANARY_USER_9f8e7d6c5b4a";
    let canary_pw = "CANARY_PW_3a2b1c0d9e8f7a6b5c4d";
    let canary_origin = "https://canary-origin-42.example.com";

    // 3a) Trailing-dot URL rejected identically by pc-helper native binary without wire transmission.
    {
        let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
            .arg("--data-dir")
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        write_native_frame(
            &mut input,
            br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
        )
        .unwrap();

        let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
        let request_id = match recv_save_command(&mut transport, &mut noise).await {
            SaveCommand::Quote { request_id, .. } => request_id,
            _ => panic!("expected quote"),
        };
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Quote {
                request_id,
                status: QuoteStatus::Ready,
                operation_id: Some([0x81; 16]),
                ttl_ms: Some(10_000),
            },
        )
        .await;

        let (mut output, ready_frame) = tokio::task::spawn_blocking(move || {
            let frame = read_native_frame(&mut output).unwrap().unwrap();
            (output, frame)
        })
        .await
        .unwrap();
        let ready: NativeResponse = serde_json::from_slice(&ready_frame).unwrap();
        assert_eq!(ready.data["status"], "READY");

        let bad_save = serde_json::json!({
            "cmd": "save_password",
            "origin": "https://example.com.",
            "top_level_origin": "https://example.com.",
            "mode": "create",
            "username": canary_user,
            "new_password": canary_pw,
            "deadline_ms": ReplayGuard::now_ms() + 4_500,
        });
        write_native_frame(&mut input, &serde_json::to_vec(&bad_save).unwrap()).unwrap();

        let (mut output, reply_frame) = tokio::task::spawn_blocking(move || {
            let frame = read_native_frame(&mut output).unwrap().unwrap();
            (output, frame)
        })
        .await
        .unwrap();
        let reply: NativeResponse = serde_json::from_slice(&reply_frame).unwrap();
        assert!(!reply.ok);
        assert_eq!(reply.error.as_deref(), Some("save unavailable"));

        let wire_after = tokio::time::timeout(Duration::from_secs(2), transport.recv_frame())
            .await
            .unwrap();
        assert!(wire_after.is_err());

        drop(input);
        let mut extra_stdout = Vec::new();
        output.read_to_end(&mut extra_stdout).unwrap();
        let mut stderr_bytes = Vec::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_end(&mut stderr_bytes)
            .unwrap();
        let exited = child.wait().unwrap();
        assert!(exited.success());
        for buf in [&ready_frame, &reply_frame, &extra_stdout, &stderr_bytes] {
            let text = String::from_utf8_lossy(buf);
            assert!(!text.contains(canary_pw));
            assert!(!text.contains(canary_user));
        }
    }

    // 3b) Full quote + save lifecycle writes zero secret canaries to disk, stdout, or stderr.
    {
        let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
            .arg("--data-dir")
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        write_native_frame(
            &mut input,
            br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
        )
        .unwrap();

        let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
        let quote_raw = noise
            .decrypt(&transport.recv_frame().await.unwrap())
            .unwrap();
        let quote_parsed = SaveCommand::from_cbor(&quote_raw).unwrap();
        let quote_req_id = match quote_parsed {
            SaveCommand::Quote { request_id, .. } => request_id,
            _ => panic!("expected quote"),
        };
        assert!(!String::from_utf8_lossy(&quote_raw).contains(canary_origin));
        assert!(!String::from_utf8_lossy(&quote_raw).contains(canary_pw));

        let op_id = [0x82; 16];
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Quote {
                request_id: quote_req_id,
                status: QuoteStatus::Ready,
                operation_id: Some(op_id),
                ttl_ms: Some(10_000),
            },
        )
        .await;

        let (mut output, ready_frame) = tokio::task::spawn_blocking(move || {
            let frame = read_native_frame(&mut output).unwrap().unwrap();
            (output, frame)
        })
        .await
        .unwrap();
        let ready: NativeResponse = serde_json::from_slice(&ready_frame).unwrap();
        assert_eq!(ready.data["status"], "READY");

        let save_req = serde_json::json!({
            "cmd": "save_password",
            "origin": canary_origin,
            "top_level_origin": canary_origin,
            "mode": "create",
            "username": canary_user,
            "new_password": canary_pw,
            "deadline_ms": ReplayGuard::now_ms() + 4_500,
        });
        write_native_frame(&mut input, &serde_json::to_vec(&save_req).unwrap()).unwrap();

        let save_req_id = match recv_save_command(&mut transport, &mut noise).await {
            SaveCommand::Password {
                request_id,
                operation_id,
                ref origin,
                ref username,
                ref new_password,
                ..
            } => {
                assert_eq!(operation_id, op_id);
                assert_eq!(origin, canary_origin);
                assert_eq!(username, canary_user);
                assert_eq!(new_password, canary_pw);
                request_id
            }
            _ => panic!("expected save"),
        };
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Password {
                request_id: save_req_id,
                operation_id: op_id,
                status: SaveStatus::Pending,
            },
        )
        .await;

        let (mut output, save_frame) = tokio::task::spawn_blocking(move || {
            let frame = read_native_frame(&mut output).unwrap().unwrap();
            (output, frame)
        })
        .await
        .unwrap();
        let save_resp: NativeResponse = serde_json::from_slice(&save_frame).unwrap();
        assert!(save_resp.ok);
        assert_eq!(save_resp.data["status"], "PENDING");

        drop(input);
        let mut extra_stdout = Vec::new();
        output.read_to_end(&mut extra_stdout).unwrap();
        let mut stderr_bytes = Vec::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_end(&mut stderr_bytes)
            .unwrap();
        let exited = child.wait().unwrap();
        assert!(exited.success());

        for buf in [&ready_frame, &save_frame, &extra_stdout, &stderr_bytes] {
            let text = String::from_utf8_lossy(buf);
            assert!(!text.contains(canary_pw), "stdout/stderr leaked canary_pw");
            assert!(
                !text.contains(canary_user),
                "stdout/stderr leaked canary_user"
            );
            assert!(
                !text.contains(canary_origin),
                "stdout/stderr leaked canary_origin"
            );
        }
    }

    // Scan every file in pc-helper data_dir to confirm zero canary persistence.
    let mut stack = vec![dir.path().to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(&path).unwrap() {
            let entry = entry.unwrap();
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let bytes = std::fs::read(&p).unwrap();
                for canary in [
                    canary_pw.as_bytes(),
                    canary_user.as_bytes(),
                    canary_origin.as_bytes(),
                ] {
                    assert!(
                        !bytes.windows(canary.len()).any(|w| w == canary),
                        "disk file {} leaked canary",
                        p.display()
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn save_native_invalid_operation_id_returns_save_unavailable_and_exits_zero() {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let (dir, _svc, _phone, _pc_pub, _listener) = setup_save_fixture(false).await;
    for cmd in ["save_status", "save_cancel"] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
            .arg("--data-dir")
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let req = serde_json::json!({
            "cmd": cmd,
            "phone_id": "phone-save",
            "operation_id": "not-valid-b64",
        });
        write_native_frame(&mut input, &serde_json::to_vec(&req).unwrap()).unwrap();
        drop(input);

        let reply_frame = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        let reply: NativeResponse = serde_json::from_slice(&reply_frame).unwrap();
        assert!(!reply.ok);
        assert_eq!(reply.cmd, cmd);
        assert_eq!(reply.error.as_deref(), Some("save unavailable"));
        let exited = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || child.wait()),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert!(exited.success());
    }
}

#[tokio::test]
async fn save_native_uses_mdns_when_last_endpoint_is_none_and_caches_endpoint() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
    use localpass_core::{ProtocolError, ReplayGuard};
    use localpass_pc_helper::save_native::run_with_channel_and_resolver;
    use localpass_transport::{DiscoveredDevice, EndpointResolver, PhoneEndpointBrowser};
    use std::time::Duration;

    struct StaticBrowser(DiscoveredDevice);
    impl PhoneEndpointBrowser for StaticBrowser {
        async fn browse_phone(
            &self,
            phone_id: String,
            _timeout: Duration,
        ) -> Result<Option<DiscoveredDevice>, ProtocolError> {
            Ok((self.0.phone_id == phone_id).then(|| self.0.clone()))
        }
    }

    let dir = TempDir::new().unwrap();
    let svc =
        PcHelperService::open(dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let phone = StaticKeypair::generate().unwrap();
    let pc_pub = *svc.store().lock().await.pc_pub();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Paired phone starts with last_endpoint: None (just like post-pairing!)
    svc.store()
        .lock()
        .await
        .upsert_device(localpass_pc_helper::keystore::PairedPhone::new(
            "phone-mdns".into(),
            "Phone".into(),
            phone.public_bytes(),
            None,
        ))
        .unwrap();
    assert!(svc
        .store()
        .lock()
        .await
        .resolve_device(Some("phone-mdns"))
        .unwrap()
        .last_endpoint
        .is_none());

    let resolver = EndpointResolver::with_browser(StaticBrowser(DiscoveredDevice {
        phone_id: "phone-mdns".into(),
        instance_name: "Phone".into(),
        hostname: "phone.local.".into(),
        addresses: vec![addr],
        version: Some("1".into()),
    }));

    let server = tokio::spawn(async move {
        let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
        let qid = match recv_save_command(&mut transport, &mut noise).await {
            SaveCommand::Quote { request_id, .. } => request_id,
            _ => panic!("expected quote"),
        };
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Quote {
                request_id: qid,
                status: QuoteStatus::Ready,
                operation_id: Some([0xAB; 16]),
                ttl_ms: Some(10_000),
            },
        )
        .await;
        let pid = match recv_save_command(&mut transport, &mut noise).await {
            SaveCommand::Password {
                request_id,
                operation_id,
                ..
            } => {
                assert_eq!(operation_id, [0xAB; 16]);
                request_id
            }
            _ => panic!("expected password"),
        };
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Password {
                request_id: pid,
                operation_id: [0xAB; 16],
                status: SaveStatus::Done,
            },
        )
        .await;
    });

    struct FrameChannelWriter {
        buf: Vec<u8>,
        tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    }
    impl std::io::Write for FrameChannelWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.buf.extend_from_slice(data);
            while self.buf.len() >= 4 {
                let len = u32::from_le_bytes(self.buf[..4].try_into().unwrap()) as usize;
                if self.buf.len() < 4 + len {
                    break;
                }
                let frame = self.buf[4..4 + len].to_vec();
                self.buf.drain(..4 + len);
                let _ = self.tx.send(frame);
            }
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();
    let svc_clone = svc.clone();
    let task = tokio::spawn(async move {
        let mut writer = FrameChannelWriter {
            buf: Vec::new(),
            tx: out_tx,
        };
        run_with_channel_and_resolver(
            br#"{"cmd":"save_quote","phone_id":"phone-mdns"}"#,
            &svc_clone,
            &mut rx,
            &mut writer,
            &resolver,
        )
        .await
        .unwrap();
    });

    let f1: NativeResponse = serde_json::from_slice(&out_rx.recv().await.unwrap()).unwrap();
    assert!(f1.ok);
    assert_eq!(f1.data["status"], "READY");

    let candidate = serde_json::json!({
        "cmd": "save_password",
        "origin": "https://example.com",
        "top_level_origin": "https://example.com",
        "mode": "create",
        "username": "alice",
        "new_password": "synthetic-password",
        "deadline_ms": ReplayGuard::now_ms() + 4_500,
    });
    tx.send(Some(zeroize::Zeroizing::new(
        serde_json::to_vec(&candidate).unwrap(),
    )))
    .await
    .unwrap();
    let f2: NativeResponse = serde_json::from_slice(&out_rx.recv().await.unwrap()).unwrap();
    assert!(f2.ok);
    assert_eq!(f2.data["status"], "DONE");
    drop(tx);
    task.await.unwrap();
    assert_eq!(
        svc.store()
            .lock()
            .await
            .resolve_device(Some("phone-mdns"))
            .unwrap()
            .last_endpoint
            .as_deref(),
        Some(addr.to_string().as_str())
    );
    server.await.unwrap();
}

#[tokio::test]
async fn save_native_one_shot_status_and_cancel_succeed_on_immediate_stdin_eof() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use localpass_core::save::{SaveCommand, SaveReply, SaveStatus};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let (dir, _svc, phone, pc_pub, listener) = setup_save_fixture(false).await;
    let op_id = [0x5a; 16];
    let op_id_b64 = URL_SAFE_NO_PAD.encode(op_id);

    // 1. Both save_status and save_cancel must complete and write stdout response even when stdin closes immediately.
    for (cmd, expected_status, expected_str) in [
        ("save_status", SaveStatus::Pending, "PENDING"),
        ("save_cancel", SaveStatus::NotSaved, "NOT_SAVED"),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
            .arg("--data-dir")
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let req = serde_json::json!({
            "cmd": cmd,
            "phone_id": "phone-save",
            "operation_id": op_id_b64,
        });
        write_native_frame(&mut input, &serde_json::to_vec(&req).unwrap()).unwrap();
        drop(input);

        let (mut transport, mut noise) = tokio::time::timeout(
            Duration::from_secs(3),
            accept_save_session(&listener, &phone, &pc_pub),
        )
        .await
        .unwrap();
        let reply = match recv_save_command(&mut transport, &mut noise).await {
            SaveCommand::Status {
                request_id,
                operation_id,
                ..
            } if cmd == "save_status" => {
                assert_eq!(operation_id, op_id);
                SaveReply::Status {
                    request_id,
                    operation_id,
                    status: expected_status,
                }
            }
            SaveCommand::Cancel {
                request_id,
                operation_id,
                ..
            } if cmd == "save_cancel" => {
                assert_eq!(operation_id, op_id);
                SaveReply::Cancel {
                    request_id,
                    operation_id,
                    status: expected_status,
                }
            }
            _ => panic!("unexpected command for {cmd}"),
        };
        send_save_reply(&mut transport, &mut noise, &reply).await;

        let reply_frame = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        let resp: NativeResponse = serde_json::from_slice(&reply_frame).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.cmd, cmd);
        assert_eq!(resp.data["status"], expected_str);

        let exited = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || child.wait()),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert!(exited.success());
    }

    // 2. Fire-and-forget save_cancel where both stdin and stdout are dropped immediately still delivers cancel and exits 0.
    let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let req = serde_json::json!({
        "cmd": "save_cancel",
        "phone_id": "phone-save",
        "operation_id": op_id_b64,
    });
    write_native_frame(&mut input, &serde_json::to_vec(&req).unwrap()).unwrap();
    drop(input);
    drop(output);

    let (mut transport, mut noise) = tokio::time::timeout(
        Duration::from_secs(3),
        accept_save_session(&listener, &phone, &pc_pub),
    )
    .await
    .unwrap();
    let req_id = match recv_save_command(&mut transport, &mut noise).await {
        SaveCommand::Cancel {
            request_id,
            operation_id,
            ..
        } => {
            assert_eq!(operation_id, op_id);
            request_id
        }
        _ => panic!("expected save_cancel_req"),
    };
    send_save_reply(
        &mut transport,
        &mut noise,
        &SaveReply::Cancel {
            request_id: req_id,
            operation_id: op_id,
            status: SaveStatus::NotSaved,
        },
    )
    .await;

    let exited = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert!(exited.success());
}

#[tokio::test]
async fn save_native_eof_during_handoff_cancels_when_all_four_save_permits_saturated() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
    use localpass_transport::{accept_kk_session, DEFAULT_HANDSHAKE_TIMEOUT};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Semaphore;

    let (dir, _svc, phone, pc_pub, listener) = setup_save_fixture(false).await;
    let op_id = [0x7c; 16];
    let save_permits = Arc::new(Semaphore::new(4));
    // Pre-hold 3 of 4 save_permits so the helper's quote connection occupies slot 4/4.
    let _held = [
        Arc::clone(&save_permits).try_acquire_owned().unwrap(),
        Arc::clone(&save_permits).try_acquire_owned().unwrap(),
        Arc::clone(&save_permits).try_acquire_owned().unwrap(),
    ];
    let (candidate_seen_tx, candidate_seen_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        // Conn #1: acquires permit 4/4, serves READY, reads SaveCommand::Password, and holds permit until EOF.
        {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let permit = Arc::clone(&save_permits).try_acquire_owned().unwrap();
            assert_eq!(save_permits.available_permits(), 0);

            let mut sess = accept_kk_session(
                socket,
                &[SessionKind::Save],
                &phone,
                &[pc_pub],
                DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await
            .unwrap();
            let q_bytes = sess.recv_encrypted().await.unwrap();
            let q_id = match SaveCommand::from_cbor(&q_bytes).unwrap() {
                SaveCommand::Quote { request_id, .. } => request_id,
                _ => panic!("expected quote"),
            };
            sess.send_encrypted(
                &SaveReply::Quote {
                    request_id: q_id,
                    status: QuoteStatus::Ready,
                    operation_id: Some(op_id),
                    ttl_ms: Some(10_000),
                }
                .to_cbor()
                .unwrap(),
            )
            .await
            .unwrap();

            let p_bytes = sess.recv_encrypted().await.unwrap();
            assert!(matches!(
                SaveCommand::from_cbor(&p_bytes).unwrap(),
                SaveCommand::Password { operation_id, .. } if operation_id == op_id
            ));
            let _ = candidate_seen_tx.send(());
            // Do not reply; wait for conn #1 to observe TCP EOF from session.close() before releasing permit1.
            let eof_res = tokio::time::timeout(Duration::from_secs(3), sess.recv_encrypted())
                .await
                .unwrap();
            assert!(eof_res.is_err(), "expected conn #1 EOF before conn #2");
            drop(sess);
            drop(permit);
        }

        // Conn #2: must succeed in acquiring permit 4/4 because conn #1 closed first.
        let (socket2, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let _permit2 = Arc::clone(&save_permits)
            .try_acquire_owned()
            .expect("slot 4/4 must be free before conn #2");
        let mut sess2 = accept_kk_session(
            socket2,
            &[SessionKind::Save],
            &phone,
            &[pc_pub],
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
        let c_bytes = sess2.recv_encrypted().await.unwrap();
        let c_id = match SaveCommand::from_cbor(&c_bytes).unwrap() {
            SaveCommand::Cancel {
                request_id,
                operation_id,
                ..
            } => {
                assert_eq!(operation_id, op_id);
                request_id
            }
            _ => panic!("expected cancel on conn #2"),
        };
        sess2
            .send_encrypted(
                &SaveReply::Cancel {
                    request_id: c_id,
                    operation_id: op_id,
                    status: SaveStatus::NotSaved,
                }
                .to_cbor()
                .unwrap(),
            )
            .await
            .unwrap();
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
        .arg("--data-dir")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();

    write_native_frame(
        &mut input,
        br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
    )
    .unwrap();
    let ready_frame = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let ready: NativeResponse = serde_json::from_slice(&ready_frame).unwrap();
    assert!(ready.ok);

    let candidate = serde_json::json!({
        "cmd": "save_password",
        "origin": "https://example.com",
        "top_level_origin": "https://example.com",
        "mode": "create",
        "username": "synthetic",
        "new_password": "synthetic-password",
        "deadline_ms": localpass_core::ReplayGuard::now_ms() + 4_500,
    });
    write_native_frame(&mut input, &serde_json::to_vec(&candidate).unwrap()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), candidate_seen_rx)
        .await
        .unwrap()
        .unwrap();
    drop(input);

    server.await.unwrap();
    let exited = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert!(exited.success());
}

#[tokio::test]
async fn save_native_malformed_second_frame_uses_extracted_cmd_hint() {
    use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let (dir, _svc, phone, pc_pub, listener) = setup_save_fixture(false).await;
    for (bad_second_frame, expected_cmd) in [
        (
            br#"{"cmd":"save_status","phone_id":"p","operation_id":"x"}"#.as_slice(),
            "save_status",
        ),
        (br#"{"cmd":"unknown_cmd"}"#.as_slice(), "save"),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_localpass-pc-helper"))
            .arg("--data-dir")
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        write_native_frame(
            &mut input,
            br#"{"cmd":"save_quote","phone_id":"phone-save"}"#,
        )
        .unwrap();

        let (mut transport, mut noise) = accept_save_session(&listener, &phone, &pc_pub).await;
        let q_id = match recv_save_command(&mut transport, &mut noise).await {
            SaveCommand::Quote { request_id, .. } => request_id,
            _ => panic!("expected quote"),
        };
        send_save_reply(
            &mut transport,
            &mut noise,
            &SaveReply::Quote {
                request_id: q_id,
                status: QuoteStatus::Ready,
                operation_id: Some([0x33; 16]),
                ttl_ms: Some(10_000),
            },
        )
        .await;

        let (mut output, _ready) = tokio::task::spawn_blocking(move || {
            let frame = read_native_frame(&mut output).unwrap().unwrap();
            (output, frame)
        })
        .await
        .unwrap();

        write_native_frame(&mut input, bad_second_frame).unwrap();
        let err_frame = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || read_native_frame(&mut output).unwrap().unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        let resp: NativeResponse = serde_json::from_slice(&err_frame).unwrap();
        assert!(!resp.ok);
        assert_eq!(resp.cmd, expected_cmd);
        assert_eq!(resp.error.as_deref(), Some("save unavailable"));
        drop(input);

        let exited = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || child.wait()),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert!(exited.success());
    }
}

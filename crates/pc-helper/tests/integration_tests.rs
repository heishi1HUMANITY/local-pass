use localpass_pc_helper::native_messaging::{
    build_native_manifest, read_native_frame, write_native_frame, NativeRequest, NativeResponse,
};
use localpass_pc_helper::service::{run_stdio_loop_with_io, PairingMode, PcHelperService};
use localpass_protocol::{
    Credential, FillRequest, FillResponse, FillStatus, NoiseHandshake, PairingConfirmation,
    PairingQrPayload, PairingReady, PairingRequest, PairingResponse, ReliableFrameTransport,
    SessionKind, StaticKeypair, TcpFrameTransport,
};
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

    let req = PairingRequest::new(validated.token, "phone-uuid-1", "Pixel-9");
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
    assert_eq!(wait_resp.data["phone_id"], "phone-uuid-1");

    // List devices
    let list_resp = svc.handle_request(NativeRequest::ListDevices).await;
    assert_eq!(list_resp.data["devices"].as_array().unwrap().len(), 1);

    // Remove device
    let rem_resp = svc
        .handle_request(NativeRequest::RemoveDevice {
            phone_id: "phone-uuid-1".into(),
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
            action: "login".into(),
            phone_id: Some("phone-fill-1".into()),
            endpoint: Some(addr),
            timeout_ms: Some(5000),
        })
        .await;
    assert!(!resp.ok);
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
    use localpass_protocol::save::{QuoteStatus, SaveCommand, SaveReply};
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
    use localpass_protocol::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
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
    let candidate = serde_json::json!({"cmd":"save_password", "origin":"https://example.com", "top_level_origin":"https://example.com", "mode":"create", "username":"synthetic", "new_password":"synthetic-password", "deadline_ms":localpass_protocol::ReplayGuard::now_ms()+5000});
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
    use localpass_protocol::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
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
    let candidate = serde_json::json!({"cmd":"save_password", "origin":"https://example.com", "top_level_origin":"https://example.com", "mode":"create", "username":"synthetic", "new_password":"synthetic-password", "deadline_ms":localpass_protocol::ReplayGuard::now_ms()+5000});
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

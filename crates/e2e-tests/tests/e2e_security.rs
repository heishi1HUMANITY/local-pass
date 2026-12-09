use localpass_core::{
    FillAction, FillRequest, FillResponse, FillStatus, NoiseHandshake, NoiseTransport,
    OriginValidator, PairingQrPayload, PairingRequest, PairingResponse, ProtocolError, ReplayGuard,
    SessionKind, StaticKeypair, MAX_CREDENTIAL_TTL_MS,
};
use localpass_pc_helper::native_messaging::{
    read_native_frame, write_native_frame, NativeRequest, NativeResponse,
};
use localpass_pc_helper::service::{PairingMode, PcHelperService};
use localpass_phone_sim::pair::pair_with_pc;
use localpass_phone_sim::server::{start_phone_server, RunningPhoneServer, ServeConfig};
use localpass_phone_sim::state::PhoneState;
use localpass_transport::{ReliableFrameTransport, TcpFrameTransport};
use localpass_vault::{
    LocalSoftwareKeyWrapper, NewVaultEntry, OfflineBackup, RecoveryKey, Vault, BACKUP_MAGIC,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_files_recursive(&path, out);
            } else if path.is_file() {
                out.push(path);
            }
        }
    }
}

fn assert_dir_contains_no_needles(dir: &Path, needles: &[&str]) {
    let mut files = Vec::new();
    collect_files_recursive(dir, &mut files);
    assert!(
        !files.is_empty(),
        "expected at least one persisted file in {}",
        dir.display()
    );
    for file in files {
        let bytes = std::fs::read(&file).expect("read persisted file");
        for needle in needles {
            assert!(
                !contains_subsequence(&bytes, needle.as_bytes()),
                "forbidden plaintext '{}' leaked in {}",
                needle,
                file.display()
            );
        }
    }
}

fn random_request_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    id
}

async fn establish_noise_kk_client(
    endpoint: &str,
    pc_kp: &StaticKeypair,
    phone_pub: &[u8; 32],
) -> anyhow::Result<(TcpFrameTransport, NoiseTransport)> {
    let mut transport = TcpFrameTransport::connect(endpoint).await?;
    transport.send_demux(SessionKind::Session).await?;

    let mut hs = NoiseHandshake::new_session_initiator(pc_kp, phone_pub)?;
    let msg1 = hs.write_message(b"")?;
    transport.send_frame(&msg1).await?;

    let msg2 = transport.recv_frame().await?;
    hs.read_message(&msg2)?;
    let noise = hs.into_transport()?;
    Ok((transport, noise))
}

async fn send_raw_fill_request(
    endpoint: &str,
    pc_kp: &StaticKeypair,
    phone_pub: &[u8; 32],
    req: &FillRequest,
) -> anyhow::Result<FillResponse> {
    let (mut transport, mut noise) = establish_noise_kk_client(endpoint, pc_kp, phone_pub).await?;
    let ct = noise.encrypt(&req.to_cbor()?)?;
    transport.send_frame(&ct).await?;

    let res_ct = transport.recv_frame().await?;
    let res_cbor = noise.decrypt(&res_ct)?;
    let _ = transport.close().await;
    Ok(FillResponse::from_cbor(&res_cbor)?)
}

async fn http_request(addr: SocketAddr, method: &str, path: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf)
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .to_string()
}

struct PairedHarness {
    _pc_dir: TempDir,
    phone_dir: TempDir,
    pc_svc: PcHelperService,
    pc_kp: StaticKeypair,
    phone_pub: [u8; 32],
    server: RunningPhoneServer,
    endpoint: String,
}

async fn setup_paired_harness(
    entries: Vec<NewVaultEntry>,
    auto_approve: bool,
    allow_dev_localhost: bool,
) -> PairedHarness {
    let pc_dir = TempDir::new().unwrap();
    let phone_dir = TempDir::new().unwrap();

    let pc_svc = PcHelperService::open(
        pc_dir.path().to_path_buf(),
        allow_dev_localhost,
        PairingMode::InProcess,
    )
    .unwrap();
    let mut phone_state = PhoneState::init(phone_dir.path(), Some("E2E-Phone".into())).unwrap();

    {
        let mut vault = phone_state.open_unlocked_vault().unwrap();
        for entry in entries {
            vault.add_entry(entry).unwrap();
        }
    }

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
    let wait = pc_svc
        .handle_request(NativeRequest::WaitPair {
            timeout_ms: Some(3000),
        })
        .await;
    assert!(wait.ok);
    assert_eq!(wait.data["paired"], true);
    assert_eq!(wait.data["sas"].as_str().unwrap(), pair_res.sas);

    let pc_kp = {
        let guard = pc_svc.store().lock().await;
        StaticKeypair::from_bytes(*guard.pc_priv(), *guard.pc_pub())
    };
    let phone_pub = *phone_state.keypair().public_bytes();

    let server = start_phone_server(
        phone_state,
        ServeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ui_bind_addr: "127.0.0.1:0".parse().unwrap(),
            enable_mdns: false,
            allow_dev_localhost,
            auto_approve,
            auto_deny: false,
        },
    )
    .await
    .unwrap();

    let endpoint = server.listen_addr.to_string();
    PairedHarness {
        _pc_dir: pc_dir,
        phone_dir,
        pc_svc,
        pc_kp,
        phone_pub,
        server,
        endpoint,
    }
}

fn decode_pairing_svg(svg: &str) -> String {
    let attribute = |name: &str| -> usize {
        let marker = format!(r#" {name}=""#);
        svg.split_once(&marker)
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    let width = attribute("width");
    let height = attribute("height");
    let mut pixels = vec![255; width * height];
    let path = svg
        .split_once(r#" d=""#)
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    for rect in path.split('M').skip(1) {
        let parts: Vec<usize> = rect
            .split([' ', 'h', 'v', 'H', 'V'])
            .map(|n| n.parse().unwrap())
            .collect();
        for y in parts[1]..parts[1] + parts[3] {
            pixels[y * width + parts[0]..y * width + parts[0] + parts[2]].fill(0);
        }
    }
    let mut decoder = quircs::Quirc::default();
    let code = decoder
        .identify(width, height, &pixels)
        .next()
        .unwrap()
        .unwrap();
    String::from_utf8(code.decode().unwrap().payload).unwrap()
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn exe_filename(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn locate_or_build_binary(bin_name: &str) -> PathBuf {
    let file_name = exe_filename(bin_name);
    if let Ok(current) = std::env::current_exe() {
        if let Some(target_profile_dir) = current.parent().and_then(|p| p.parent()) {
            let candidate = target_profile_dir.join(&file_name);
            if candidate.exists() {
                return candidate;
            }
        }
    }

    let root = workspace_root();
    let status = Command::new("cargo")
        .current_dir(&root)
        .args(["build", "--bin", bin_name])
        .status()
        .expect("invoke cargo build for binary");
    assert!(status.success(), "cargo build --bin {bin_name} failed");

    let candidate = root.join("target").join("debug").join(file_name);
    assert!(
        candidate.exists(),
        "compiled binary missing at {}",
        candidate.display()
    );
    candidate
}

fn send_native_cmd(
    stdin: &mut impl Write,
    stdout: &mut impl Read,
    cmd: &serde_json::Value,
) -> NativeResponse {
    let payload = serde_json::to_vec(cmd).unwrap();
    write_native_frame(stdin, &payload).unwrap();
    let resp_bytes = read_native_frame(stdout)
        .unwrap()
        .expect("expected NativeResponse frame from pc-helper");
    serde_json::from_slice(&resp_bytes).unwrap()
}

// ============================================================================
// Test 1: Pairing & Noise_KK E2E
// ============================================================================
#[tokio::test]
async fn test_1_pairing_and_noise_kk_e2e() {
    // 1a. Verify raw Noise_IK pairing over TCP loopback + SAS match + Noise_KK FillRequest/FillResponse
    let pc_kp = StaticKeypair::generate().unwrap();
    let phone_kp = StaticKeypair::generate().unwrap();
    let mut token = [0u8; 16];
    OsRng.fill_bytes(&mut token);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr = listener.local_addr().unwrap().to_string();
    let qr = PairingQrPayload::new(
        "550e8400-e29b-41d4-a716-446655440000",
        "QA-Laptop",
        pc_kp.public_bytes(),
        &token,
        vec![pair_addr.clone()],
        4_102_444_800,
    );
    let qr_json = qr.to_json().unwrap();

    let pc_kp_srv = pc_kp.clone();
    let pc_pair_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut transport = TcpFrameTransport::from_stream(stream);
        assert_eq!(transport.recv_demux().await.unwrap(), SessionKind::Pairing);

        let mut hs = NoiseHandshake::new_pairing_responder(&pc_kp_srv).unwrap();
        let m1 = transport.recv_frame().await.unwrap();
        hs.read_message(&m1).unwrap();
        let m2 = hs.write_message(b"").unwrap();
        transport.send_frame(&m2).await.unwrap();

        let mut noise = hs.into_transport().unwrap();
        let req_ct = transport.recv_frame().await.unwrap();
        let req = PairingRequest::from_cbor(&noise.decrypt(&req_ct).unwrap()).unwrap();
        assert_eq!(req.token, token);

        let res_ct = noise
            .encrypt(&PairingResponse::accept().to_cbor().unwrap())
            .unwrap();
        transport.send_frame(&res_ct).await.unwrap();
        let _ = transport.close().await;
        (noise.sas(), noise.remote_static().unwrap())
    });

    let parsed_qr = PairingQrPayload::from_json(&qr_json)
        .unwrap()
        .validate(None)
        .unwrap();
    let mut phone_tx = TcpFrameTransport::connect(&parsed_qr.endpoints[0])
        .await
        .unwrap();
    phone_tx.send_demux(SessionKind::Pairing).await.unwrap();
    let mut phone_hs = NoiseHandshake::new_pairing_initiator(&phone_kp, &parsed_qr.pc_pub).unwrap();
    phone_tx
        .send_frame(&phone_hs.write_message(b"").unwrap())
        .await
        .unwrap();
    let m2 = phone_tx.recv_frame().await.unwrap();
    phone_hs.read_message(&m2).unwrap();
    let mut phone_noise = phone_hs.into_transport().unwrap();
    let phone_sas = phone_noise.sas();
    assert_eq!(phone_sas.len(), 6);
    assert!(phone_sas.chars().all(|c| c.is_ascii_digit()));

    let pair_req = PairingRequest::new(
        parsed_qr.token,
        "22222222-3333-4444-8555-666666666666",
        "Pixel-Test",
    );
    phone_tx
        .send_frame(&phone_noise.encrypt(&pair_req.to_cbor().unwrap()).unwrap())
        .await
        .unwrap();
    let pair_res_ct = phone_tx.recv_frame().await.unwrap();
    let pair_res = PairingResponse::from_cbor(&phone_noise.decrypt(&pair_res_ct).unwrap()).unwrap();
    assert!(pair_res.accepted);

    let (pc_sas, paired_phone_pub) = pc_pair_task.await.unwrap();
    assert_eq!(pc_sas, phone_sas, "6-digit SAS must match on PC and Phone");
    assert_eq!(paired_phone_pub, *phone_kp.public_bytes());

    // 1b. Full paired service flow with multiple vault entries -> releases ONLY the matching single credential
    let harness = setup_paired_harness(
        vec![
            NewVaultEntry {
                origin: "https://example.com".into(),
                allow_subdomains: false,
                username: "alice@example.com".into(),
                secret: "ExampleSecret!42".into(),
                totp_secret: None,
            },
            NewVaultEntry {
                origin: "https://github.com".into(),
                allow_subdomains: false,
                username: "octocat".into(),
                secret: "GitHubOtherSecret!99".into(),
                totp_secret: None,
            },
        ],
        true,
        false,
    )
    .await;

    let fill_resp = harness
        .pc_svc
        .handle_request(NativeRequest::Fill {
            origin: "HTTPS://Example.COM:443/".into(),
            top_level_origin: "https://example.com".into(),
            action: FillAction::Login,
            phone_id: None,
            endpoint: Some(harness.endpoint.clone()),
            timeout_ms: Some(10_000),
        })
        .await;

    assert!(fill_resp.ok, "fill failed: {:?}", fill_resp.error);
    assert_eq!(fill_resp.data["status"], "APPROVED");
    assert_eq!(fill_resp.data["origin"], "https://example.com");
    assert_eq!(fill_resp.data["username"], "alice@example.com");
    assert_eq!(fill_resp.data["secret"], "ExampleSecret!42");
    let ttl = fill_resp.data["max_use_ttl_ms"].as_u64().unwrap() as u32;
    assert!(ttl > 0 && ttl <= MAX_CREDENTIAL_TTL_MS && ttl <= 5000);

    harness.server.abort();
}

// ============================================================================
// Test 2: Negative Security Cases
// ============================================================================
#[tokio::test]
async fn test_2_negative_security_cases() {
    let sentinel_origin = "https://vault.example.com";
    let sentinel_user = "alice-sentinel-user";
    let sentinel_pass = "SuperSecretVaultPassword!2026";
    let punycode_origin = "https://xn--exmple-cua.com";

    let harness = setup_paired_harness(
        vec![
            NewVaultEntry {
                origin: "https://example.com".into(),
                allow_subdomains: false,
                username: "alice@example.com".into(),
                secret: "PrimaryPass#1".into(),
                totp_secret: None,
            },
            NewVaultEntry {
                origin: sentinel_origin.into(),
                allow_subdomains: false,
                username: sentinel_user.into(),
                secret: sentinel_pass.into(),
                totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            },
            NewVaultEntry {
                origin: punycode_origin.into(),
                allow_subdomains: false,
                username: "idn-user".into(),
                secret: "IdnSecret#7".into(),
                totp_secret: None,
            },
        ],
        false, // interactive Approval Gate UI for IDN inspection
        false,
    )
    .await;

    // 2a. Unpaired client rejected at Noise_KK handshake
    {
        let rogue_kp = StaticKeypair::generate().unwrap();
        let mut transport = TcpFrameTransport::connect(&harness.endpoint).await.unwrap();
        transport.send_demux(SessionKind::Session).await.unwrap();
        let mut hs = NoiseHandshake::new_session_initiator(&rogue_kp, &harness.phone_pub).unwrap();
        let msg1 = hs.write_message(b"").unwrap();
        transport.send_frame(&msg1).await.unwrap();
        let reply = transport.recv_frame().await;
        assert!(
            reply.is_err(),
            "unpaired client must be rejected and disconnected at Noise_KK handshake"
        );
    }

    // 2b. Replayed request_id rejected with EXPIRED
    {
        let req_id = random_request_id();
        let req = FillRequest::new(
            req_id,
            ReplayGuard::now_ms(),
            1_000,
            "https://missing-first.example.org",
            "https://missing-first.example.org",
            FillAction::Login,
        );
        let first =
            send_raw_fill_request(&harness.endpoint, &harness.pc_kp, &harness.phone_pub, &req)
                .await
                .unwrap();
        assert_eq!(first.status, FillStatus::Expired);

        let replay = FillRequest::new(
            req_id,
            ReplayGuard::now_ms(),
            5_000,
            "https://example.com",
            "https://example.com",
            FillAction::Login,
        );
        let second = send_raw_fill_request(
            &harness.endpoint,
            &harness.pc_kp,
            &harness.phone_pub,
            &replay,
        )
        .await
        .unwrap();
        assert_eq!(second.status, FillStatus::Expired);
        assert!(second.credential.is_none());
    }

    // 2c. Stale timestamp (>30s skew) rejected with EXPIRED
    {
        let now = ReplayGuard::now_ms();
        let stale_past = FillRequest::new(
            random_request_id(),
            now - 31_000,
            5_000,
            "https://example.com",
            "https://example.com",
            FillAction::Login,
        );
        let res_past = send_raw_fill_request(
            &harness.endpoint,
            &harness.pc_kp,
            &harness.phone_pub,
            &stale_past,
        )
        .await
        .unwrap();
        assert_eq!(res_past.status, FillStatus::Expired);
        assert!(res_past.credential.is_none());

        let stale_future = FillRequest::new(
            random_request_id(),
            now + 31_000,
            5_000,
            "https://example.com",
            "https://example.com",
            FillAction::Login,
        );
        let res_future = send_raw_fill_request(
            &harness.endpoint,
            &harness.pc_kp,
            &harness.phone_pub,
            &stale_future,
        )
        .await
        .unwrap();
        assert_eq!(res_future.status, FillStatus::Expired);
        assert!(res_future.credential.is_none());
    }

    // 2d. Phishing origin mismatch (`https://examp1e.com` vs `https://example.com`) -> DENIED before vault lookup
    {
        let validator = OriginValidator::new(false);
        let phish = validator.canonicalize("https://examp1e.com").unwrap();
        assert!(!validator
            .matches_entry(&phish, "https://example.com", true)
            .unwrap());

        let phish_req = FillRequest::new(
            random_request_id(),
            ReplayGuard::now_ms(),
            1_000,
            "https://examp1e.com",
            "https://examp1e.com",
            FillAction::Login,
        );
        let res = send_raw_fill_request(
            &harness.endpoint,
            &harness.pc_kp,
            &harness.phone_pub,
            &phish_req,
        )
        .await
        .unwrap();
        assert_eq!(res.status, FillStatus::Expired);
        assert!(res.credential.is_none());
    }

    // 2e. Cross-origin iframe (`origin != top_level_origin`) rejected locally AND by phone
    {
        let validator = OriginValidator::new(false);
        assert!(matches!(
            validator.validate_frame_origins("https://example.com", "https://evil.example.org"),
            Err(ProtocolError::CrossOriginIframe { .. })
        ));

        let local_reject = harness
            .pc_svc
            .handle_request(NativeRequest::Fill {
                origin: "https://example.com".into(),
                top_level_origin: "https://evil.example.org".into(),
                action: FillAction::Login,
                phone_id: None,
                endpoint: Some(harness.endpoint.clone()),
                timeout_ms: Some(3000),
            })
            .await;
        assert!(!local_reject.ok);

        let phone_iframe_req = FillRequest::new(
            random_request_id(),
            ReplayGuard::now_ms(),
            5_000,
            "https://example.com",
            "https://evil.example.org",
            FillAction::Login,
        );
        let phone_res = send_raw_fill_request(
            &harness.endpoint,
            &harness.pc_kp,
            &harness.phone_pub,
            &phone_iframe_req,
        )
        .await
        .unwrap();
        assert_eq!(phone_res.status, FillStatus::OriginMismatch);
        assert!(phone_res.credential.is_none());
    }

    // 2f. Non-HTTPS (`http://example.com`) rejected (both strict and dev-localhost mode)
    {
        assert!(OriginValidator::new(false)
            .canonicalize("http://example.com")
            .is_err());
        assert!(OriginValidator::new(true)
            .canonicalize("http://example.com")
            .is_err());

        let http_req = FillRequest::new(
            random_request_id(),
            ReplayGuard::now_ms(),
            5_000,
            "http://example.com",
            "http://example.com",
            FillAction::Login,
        );
        let phone_res = send_raw_fill_request(
            &harness.endpoint,
            &harness.pc_kp,
            &harness.phone_pub,
            &http_req,
        )
        .await
        .unwrap();
        assert_eq!(phone_res.status, FillStatus::OriginMismatch);
        assert!(phone_res.credential.is_none());
    }

    // 2g. IDN/Punycode (`https://xn--exmple-cua.com`) flagged with `idn_warning = true`
    {
        let validator = OriginValidator::new(false);
        let canon = validator.canonicalize(punycode_origin).unwrap();
        assert!(
            canon.idn_warning,
            "expected idn_warning = true for punycode host"
        );
        assert_eq!(canon.ascii_host, "xn--exmple-cua.com");

        let ui_addr = harness.server.ui_addr.unwrap();
        let pc_svc = harness.pc_svc.clone();
        let ep = harness.endpoint.clone();
        let fill_task = tokio::spawn(async move {
            pc_svc
                .handle_request(NativeRequest::Fill {
                    origin: "https://xn--exmple-cua.com".into(),
                    top_level_origin: "https://xn--exmple-cua.com".into(),
                    action: FillAction::Login,
                    phone_id: None,
                    endpoint: Some(ep),
                    timeout_ms: Some(5000),
                })
                .await
        });

        let pending_id = loop {
            let pending_json = http_request(ui_addr, "GET", "/api/pending", "").await;
            let arr: serde_json::Value = serde_json::from_str(&pending_json).unwrap();
            if let Some(item) = arr.as_array().and_then(|a| a.first()) {
                assert_eq!(item["idn_warning"], true);
                assert_eq!(item["raw_host"], "xn--exmple-cua.com");
                break item["id"].as_str().unwrap().to_string();
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        };

        let html = http_request(ui_addr, "GET", "/", "").await;
        let csrf = html
            .split("name=\"csrf\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let decide_body = json!({ "id": pending_id, "decision": "deny" }).to_string();
        let mut stream = TcpStream::connect(ui_addr).await.unwrap();
        let req = format!(
            "POST /api/decide HTTP/1.1\r\nHost: {ui_addr}\r\nContent-Type: application/json\r\nX-LocalPass-Csrf: {csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{decide_body}",
            decide_body.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let decide_resp = String::from_utf8_lossy(&buf);
        assert!(decide_resp.contains("\"resolved\":true"));
        let denied = fill_task.await.unwrap();
        assert_eq!(denied.data["status"], "DENIED");
        assert!(denied.data.get("secret").is_none());
    }

    // 2h. Locked vault file on disk contains ZERO plaintext passwords and ZERO plaintext origins/domains
    {
        let vault_path = harness.phone_dir.path().join("phone.vault");
        let locked = Vault::open_locked(&vault_path).unwrap();
        assert!(!locked.is_unlocked());
        let raw_vault_bytes = std::fs::read(&vault_path).unwrap();

        for forbidden in [
            sentinel_pass,
            sentinel_user,
            sentinel_origin,
            "vault.example.com",
            "example.com",
            "PrimaryPass#1",
            "alice@example.com",
            "xn--exmple-cua.com",
            "IdnSecret#7",
            "JBSWY3DPEHPK3PXP",
        ] {
            assert!(
                !contains_subsequence(&raw_vault_bytes, forbidden.as_bytes()),
                "locked vault file leaked plaintext substring '{forbidden}'"
            );
        }
    }

    harness.server.abort();
}

// ============================================================================
// Test 3: Offline Backup & Restore E2E
// ============================================================================
#[test]
fn test_3_offline_backup_and_restore_e2e() {
    let dir1 = TempDir::new().unwrap();
    let dir2 = TempDir::new().unwrap();

    let wrapper1 = LocalSoftwareKeyWrapper::generate();
    let wrapper2 = LocalSoftwareKeyWrapper::generate();

    let mut vault1 = Vault::init(dir1.path().join("src.vault"), &wrapper1).unwrap();
    let e1 = vault1
        .add_entry(NewVaultEntry {
            origin: "https://accounts.example.com".into(),
            allow_subdomains: false,
            username: "alice@example.com".into(),
            secret: "Tr0ub4dor&3-Alpha".into(),
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
        })
        .unwrap();
    let e2 = vault1
        .add_entry(NewVaultEntry {
            origin: "https://corp.example.org".into(),
            allow_subdomains: true,
            username: "bob@corp.example.org".into(),
            secret: "Correct-Horse-Battery-99!".into(),
            totp_secret: None,
        })
        .unwrap();

    let snapshot = vault1.export_snapshot().unwrap();
    let recovery_key = RecoveryKey::generate();
    let formatted_rk = recovery_key.to_formatted_string();
    let passphrase = "vault-backup-passphrase!";

    let lpbk = OfflineBackup::export(&snapshot, &recovery_key, Some(passphrase)).unwrap();
    assert_eq!(&lpbk[..6], BACKUP_MAGIC);

    // Raw backup blob must also contain zero plaintext secrets/origins
    for forbidden in [
        "Tr0ub4dor&3-Alpha",
        "Correct-Horse-Battery-99!",
        "accounts.example.com",
        "corp.example.org",
    ] {
        assert!(!contains_subsequence(&lpbk, forbidden.as_bytes()));
    }

    // Tamper check 1: bit-flip inside CBOR header (AAD-authenticated) MUST fail AEAD
    let header_len = u32::from_be_bytes(lpbk[6..10].try_into().unwrap()) as usize;
    let mut header_tampered = lpbk.clone();
    let header_mid = 10 + (header_len / 2);
    header_tampered[header_mid] ^= 0x01;
    assert!(
        OfflineBackup::restore(&header_tampered, &recovery_key, Some(passphrase)).is_err(),
        "bit-flip in LPBK header must fail AEAD verification"
    );

    // Tamper check 2: bit-flip inside ciphertext MUST fail AEAD
    let mut ct_tampered = lpbk.clone();
    let ct_idx = 10 + header_len + 4;
    assert!(ct_idx < ct_tampered.len());
    ct_tampered[ct_idx] ^= 0x80;
    assert!(
        OfflineBackup::restore(&ct_tampered, &recovery_key, Some(passphrase)).is_err(),
        "bit-flip in LPBK ciphertext must fail AEAD verification"
    );

    // Wrong passphrase fails AEAD
    assert!(OfflineBackup::restore(&lpbk, &recovery_key, Some("wrong-passphrase")).is_err());

    // Recovery Key typo (both in data part and checksum suffix) rejected by BLAKE2s checksum
    assert_eq!(formatted_rk.replace('-', "").len(), 56);
    let mut typo_data: Vec<char> = formatted_rk.chars().collect();
    typo_data[0] = if typo_data[0] == 'A' { 'B' } else { 'A' };
    let typo_data_str: String = typo_data.into_iter().collect();
    assert!(
        RecoveryKey::from_formatted_str(&typo_data_str).is_err(),
        "typo in Recovery Key data must fail checksum"
    );

    let mut typo_csum: Vec<char> = formatted_rk.chars().collect();
    let last_idx = typo_csum.len() - 1;
    typo_csum[last_idx] = if typo_csum[last_idx] == 'Z' { 'Y' } else { 'Z' };
    let typo_csum_str: String = typo_csum.into_iter().collect();
    assert!(
        RecoveryKey::from_formatted_str(&typo_csum_str).is_err(),
        "typo in Recovery Key checksum suffix must fail checksum"
    );

    // Valid restore into fresh Vault on disk
    let parsed_rk = RecoveryKey::from_formatted_str(&formatted_rk).unwrap();
    let restored_snap = OfflineBackup::restore(&lpbk, &parsed_rk, Some(passphrase)).unwrap();

    let fresh_vault_path = dir2.path().join("fresh.vault");
    let mut fresh_vault = Vault::init(&fresh_vault_path, &wrapper2).unwrap();
    fresh_vault.restore_snapshot(restored_snap).unwrap();
    drop(fresh_vault);

    // Re-open locked, unlock, and verify every decrypted entry matches
    let mut reopened = Vault::open_locked(&fresh_vault_path).unwrap();
    reopened.unlock(&wrapper2).unwrap();
    let entries = reopened.list_entries().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], e1);
    assert_eq!(entries[1], e2);
}

// ============================================================================
// Test 4: Native Messaging Binary E2E
// ============================================================================
#[test]
fn test_4_native_messaging_binary_e2e() {
    let pc_helper_bin = locate_or_build_binary("localpass-pc-helper");
    let phone_sim_bin = locate_or_build_binary("localpass-phone-sim");

    let pc_dir = TempDir::new().unwrap();
    let phone_dir = TempDir::new().unwrap();

    let test_origin = "https://e2e-bank.example.com";
    let test_user = "alice-native-msg@example.com";
    let test_secret = "NativeMsg_Secret_Pass_#98765";

    // 4a. Initialize phone-sim and add credential using real CLI binary
    let init_status = Command::new(&phone_sim_bin)
        .arg("--data-dir")
        .arg(phone_dir.path())
        .args(["init", "--name", "BinarySimPhone"])
        .status()
        .unwrap();
    assert!(init_status.success(), "phone-sim init failed");

    let mut add_child = Command::new(&phone_sim_bin)
        .arg("--data-dir")
        .arg(phone_dir.path())
        .args([
            "vault",
            "add",
            "--origin",
            test_origin,
            "--username",
            test_user,
        ])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut add_in = add_child.stdin.take().unwrap();
        writeln!(add_in, "{test_secret}").unwrap();
    }
    let add_status = add_child.wait().unwrap();
    assert!(add_status.success(), "phone-sim vault add failed");

    // 4b. Spawn compiled localpass-pc-helper in Native Messaging stdio mode
    let mut pc_child = ChildGuard(
        Command::new(&pc_helper_bin)
            .args([
                "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
                "--parent-window=0",
            ])
            .arg("--data-dir")
            .arg(pc_dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn localpass-pc-helper"),
    );

    let mut pc_stdin = pc_child.0.stdin.take().unwrap();
    let mut pc_stdout = pc_child.0.stdout.take().unwrap();

    // Send `start_pair` (spawns detached `--pair-worker`)
    let start_resp = send_native_cmd(
        &mut pc_stdin,
        &mut pc_stdout,
        &json!({
            "cmd": "start_pair",
            "pc_name": "Native-E2E-PC",
            "bind_addr": "127.0.0.1:0"
        }),
    );
    assert!(start_resp.ok, "start_pair failed: {:?}", start_resp.error);
    assert!(start_resp.data.get("qr_payload").is_none());
    let session_id = start_resp.data["session_id"].as_str().unwrap();
    let qr_payload = decode_pairing_svg(start_resp.data["qr_svg"].as_str().unwrap());

    let mut phone_pair = Command::new(&phone_sim_bin)
        .arg("--data-dir")
        .arg(phone_dir.path())
        .args(["pair", "-", "--yes-trust-sas"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn phone-sim pair");
    {
        let mut pair_in = phone_pair.stdin.take().unwrap();
        pair_in.write_all(qr_payload.as_bytes()).unwrap();
    }

    let ready = send_native_cmd(
        &mut pc_stdin,
        &mut pc_stdout,
        &json!({ "cmd": "wait_pair", "timeout_ms": 5000 }),
    );
    assert_eq!(ready.data["stage"], "awaiting_sas", "{:?}", ready.error);
    let decision = send_native_cmd(
        &mut pc_stdin,
        &mut pc_stdout,
        &json!({ "cmd": "confirm_pair", "session_id": session_id, "confirmed": true }),
    );
    assert!(decision.ok, "{:?}", decision.error);

    let output = phone_pair.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "phone-sim pair failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let phone_sas = stdout
        .lines()
        .find_map(|line| line.strip_prefix("6-digit SAS: "))
        .unwrap();
    assert_eq!(ready.data["sas"], phone_sas);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let status = send_native_cmd(
            &mut pc_stdin,
            &mut pc_stdout,
            &json!({ "cmd": "wait_pair" }),
        );
        if status.data["stage"] == "paired" {
            break;
        }
        assert!(
            std::time::Instant::now() < end,
            "PC pairing completion was not published"
        );
    }

    let list_resp = send_native_cmd(
        &mut pc_stdin,
        &mut pc_stdout,
        &json!({ "cmd": "list_devices" }),
    );
    assert!(list_resp.ok);
    let devices = list_resp.data["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["phone_name"], "BinarySimPhone");

    // 4e. Spawn live `localpass-phone-sim serve --bind 127.0.0.1:0 --no-mdns --auto-approve`
    let mut phone_srv = ChildGuard(
        Command::new(&phone_sim_bin)
            .arg("--data-dir")
            .arg(phone_dir.path())
            .args([
                "serve",
                "--bind",
                "127.0.0.1:0",
                "--no-mdns",
                "--auto-approve",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn localpass-phone-sim serve"),
    );
    let srv_stdout = phone_srv.0.stdout.take().unwrap();
    let mut srv_reader = BufReader::new(srv_stdout);
    let mut first_line = String::new();
    srv_reader.read_line(&mut first_line).unwrap();
    // Format: "phone-sim serving Noise_KK on 127.0.0.1:<port> (phone_id=<uuid>)"
    let serve_addr = first_line
        .split(" on ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("parse phone-sim serve listen address")
        .to_string();

    // 4f. Send `fill` over Native Messaging stdin/stdout -> verify credential JSON
    let fill_resp = send_native_cmd(
        &mut pc_stdin,
        &mut pc_stdout,
        &json!({
            "cmd": "fill",
            "origin": test_origin,
            "top_level_origin": test_origin,
            "action": "login",
            "endpoint": serve_addr
        }),
    );
    assert!(fill_resp.ok, "fill failed: {:?}", fill_resp.error);
    assert_eq!(fill_resp.cmd, "fill");
    assert_eq!(fill_resp.data["status"], "APPROVED");
    assert_eq!(fill_resp.data["origin"], test_origin);
    assert_eq!(fill_resp.data["username"], test_user);
    assert_eq!(fill_resp.data["secret"], test_secret);
    let ttl = fill_resp.data["max_use_ttl_ms"].as_u64().unwrap();
    assert!(ttl > 0 && ttl <= 5000);

    // Close stdin cleanly and verify pc-helper exits 0
    drop(pc_stdin);
    drop(pc_stdout);
    let pc_exit = pc_child.0.wait().unwrap();
    assert!(pc_exit.success(), "pc-helper exited with {}", pc_exit);
    drop(phone_srv);

    // 4g. Verify NO password string (or username/origin) appears anywhere in pc-helper's data directory
    assert_dir_contains_no_needles(
        pc_dir.path(),
        &[test_secret, test_user, "e2e-bank.example.com"],
    );
}

// ============================================================================
// Test 5: FEAT-08 Password Save E2E (mDNS immediately after pairing, Create, Replace, History, Cancel)
// ============================================================================
#[tokio::test]
async fn test_5_feat08_save_mdns_after_pairing_and_e2e() {
    use localpass_pc_helper::native_messaging::read_native_frame;
    use localpass_pc_helper::save_native::run_with_channel_and_resolver;
    use localpass_transport::{
        DiscoveredDevice, EndpointResolver, PhoneEndpointBrowser, Zeroizing,
    };
    use localpass_vault::Vault;
    use std::io::Cursor;
    use std::time::Duration;

    #[derive(Clone)]
    struct MockPhoneBrowser(DiscoveredDevice);
    impl PhoneEndpointBrowser for MockPhoneBrowser {
        async fn browse_phone(
            &self,
            phone_id: String,
            _timeout: Duration,
        ) -> Result<Option<DiscoveredDevice>, ProtocolError> {
            Ok((self.0.phone_id == phone_id).then(|| self.0.clone()))
        }
    }

    let pc_dir = TempDir::new().unwrap();
    let phone_dir = TempDir::new().unwrap();
    let pc_svc =
        PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess).unwrap();
    let mut phone_state = PhoneState::init(phone_dir.path(), Some("SaveE2EPhone".into())).unwrap();
    let phone_id = phone_state.phone_id.clone();

    // 1. Pair PC and Phone-Sim (last_endpoint starts as None, no prior Fill)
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
    let pair = pair_res.unwrap();
    phone_state.set_remote_save_enabled(true).unwrap();
    phone_state
        .set_peer_save_enabled(&pair.pc_id, true)
        .unwrap();
    assert!(pc_svc
        .store()
        .lock()
        .await
        .resolve_device(Some(&phone_id))
        .unwrap()
        .last_endpoint
        .is_none());

    // 2. Start phone-sim server (auto-approve, mDNS disabled for deterministic CI test)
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
    let server_addr = server.listen_addr;
    let resolver = EndpointResolver::with_browser(MockPhoneBrowser(DiscoveredDevice {
        phone_id: phone_id.clone(),
        instance_name: "SaveE2EPhone".into(),
        hostname: "save-e2e.local.".into(),
        addresses: vec![server_addr],
        version: Some("1".into()),
    }));

    let origin = "https://save-e2e.example.com";
    let username = "save-alice@example.com";
    let first_pw = "FirstSavedSecret!2026";
    let second_pw = "ReplacedSavedSecret!2026";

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

    // 3. FEAT-08 Create immediately after pairing (via mDNS fallback, without prior Fill)
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel(4);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();
    let quote_req =
        serde_json::to_vec(&json!({ "cmd": "save_quote", "phone_id": phone_id })).unwrap();
    let svc_clone = pc_svc.clone();
    let res_clone = resolver.clone();
    let quote_req_clone = quote_req.clone();
    let create_task = tokio::spawn(async move {
        let mut writer = FrameChannelWriter {
            buf: Vec::new(),
            tx: out_tx,
        };
        run_with_channel_and_resolver(
            &quote_req_clone,
            &svc_clone,
            &mut in_rx,
            &mut writer,
            &res_clone,
        )
        .await
        .unwrap();
    });

    let ready_bytes = out_rx.recv().await.unwrap();
    let ready_resp: NativeResponse = serde_json::from_slice(&ready_bytes).unwrap();
    assert!(ready_resp.ok);
    assert_eq!(ready_resp.data["status"], "READY");
    let op_id = ready_resp.data["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    let create_candidate = json!({
        "cmd": "save_password",
        "origin": origin,
        "top_level_origin": origin,
        "mode": "create",
        "username": username,
        "new_password": first_pw,
        "deadline_ms": ReplayGuard::now_ms() + 4_500,
    });
    in_tx
        .send(Some(Zeroizing::new(
            serde_json::to_vec(&create_candidate).unwrap(),
        )))
        .await
        .unwrap();

    let save_bytes = out_rx.recv().await.unwrap();
    let save_resp: NativeResponse = serde_json::from_slice(&save_bytes).unwrap();
    assert!(save_resp.ok);
    assert_eq!(save_resp.data["status"], "DONE");
    drop(in_tx);
    create_task.await.unwrap();
    assert_eq!(
        pc_svc
            .store()
            .lock()
            .await
            .resolve_device(Some(&phone_id))
            .unwrap()
            .last_endpoint
            .as_deref(),
        Some(server_addr.to_string().as_str())
    );

    // 4. Query save_status on a new session -> DONE
    let (_tx_st, mut rx_st) = tokio::sync::mpsc::channel(1);
    let mut status_out = Vec::new();
    let status_req = serde_json::to_vec(&json!({
        "cmd": "save_status",
        "phone_id": phone_id,
        "operation_id": op_id,
    }))
    .unwrap();
    run_with_channel_and_resolver(&status_req, &pc_svc, &mut rx_st, &mut status_out, &resolver)
        .await
        .unwrap();
    let status_resp: NativeResponse = serde_json::from_slice(
        &read_native_frame(&mut Cursor::new(status_out))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(status_resp.ok);
    assert_eq!(status_resp.data["status"], "DONE");

    // 5. Fill (0x02) returns the newly saved credential
    let fill1 = pc_svc
        .handle_request(NativeRequest::Fill {
            origin: origin.into(),
            top_level_origin: origin.into(),
            action: FillAction::Login,
            phone_id: Some(phone_id.clone()),
            endpoint: None,
            timeout_ms: Some(3_000),
        })
        .await;
    assert!(fill1.ok, "fill1 failed: {:?}", fill1.error);
    assert_eq!(fill1.data["status"], "APPROVED");
    assert_eq!(fill1.data["username"], username);
    assert_eq!(fill1.data["secret"], first_pw);

    // 6. FEAT-08 Replace updates password and preserves original pinned password in history
    let (in_tx2, mut in_rx2) = tokio::sync::mpsc::channel(4);
    let (out_tx2, mut out_rx2) = tokio::sync::mpsc::unbounded_channel();
    let svc_clone2 = pc_svc.clone();
    let res_clone2 = resolver.clone();
    let quote_req_clone2 = quote_req.clone();
    let replace_task = tokio::spawn(async move {
        let mut writer = FrameChannelWriter {
            buf: Vec::new(),
            tx: out_tx2,
        };
        run_with_channel_and_resolver(
            &quote_req_clone2,
            &svc_clone2,
            &mut in_rx2,
            &mut writer,
            &res_clone2,
        )
        .await
        .unwrap();
    });
    let _ready2 = out_rx2.recv().await.unwrap();
    let replace_candidate = json!({
        "cmd": "save_password",
        "origin": origin,
        "top_level_origin": origin,
        "mode": "replace",
        "username": username,
        "new_password": second_pw,
        "deadline_ms": ReplayGuard::now_ms() + 4_500,
    });
    in_tx2
        .send(Some(Zeroizing::new(
            serde_json::to_vec(&replace_candidate).unwrap(),
        )))
        .await
        .unwrap();
    let replace_bytes = out_rx2.recv().await.unwrap();
    let replace_resp: NativeResponse = serde_json::from_slice(&replace_bytes).unwrap();
    assert!(replace_resp.ok);
    assert_eq!(replace_resp.data["status"], "DONE");
    drop(in_tx2);
    replace_task.await.unwrap();

    // 7. Fill returns replaced password; phone vault preserves pinned original in PasswordHistory
    let fill2 = pc_svc
        .handle_request(NativeRequest::Fill {
            origin: origin.into(),
            top_level_origin: origin.into(),
            action: FillAction::Login,
            phone_id: Some(phone_id.clone()),
            endpoint: None,
            timeout_ms: Some(3_000),
        })
        .await;
    assert_eq!(fill2.data["secret"], second_pw);

    let entries = {
        let guard = server.state().lock().await;
        guard.open_unlocked_vault().unwrap().list_entries().unwrap()
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].secret, second_pw);
    assert_eq!(
        entries[0]
            .password_history
            .pinned
            .as_ref()
            .map(|p| p.password.as_str()),
        Some(first_pw)
    );
    server.abort();

    // 8. Verify zero plaintext secret/username/origin persistence in PC data dir and locked phone.vault
    assert_dir_contains_no_needles(
        pc_dir.path(),
        &[first_pw, second_pw, username, "save-e2e.example.com"],
    );
    let phone_vault_path = phone_dir.path().join("phone.vault");
    let locked = Vault::open_locked(&phone_vault_path).unwrap();
    assert!(!locked.is_unlocked());
    let raw_vault = std::fs::read(&phone_vault_path).unwrap();
    for needle in [first_pw, second_pw, username, "save-e2e.example.com"] {
        assert!(
            !contains_subsequence(&raw_vault, needle.as_bytes()),
            "locked phone.vault leaked plaintext '{needle}'"
        );
    }
}

#[tokio::test]
async fn test_6_feat08_save_cancel_foreign_owner_and_auto_deny() {
    use localpass_pc_helper::native_messaging::read_native_frame;
    use localpass_pc_helper::save_native::run_with_channel_and_resolver;
    use localpass_transport::{
        DiscoveredDevice, EndpointResolver, PhoneEndpointBrowser, Zeroizing,
    };
    use std::io::Cursor;
    use std::time::Duration;

    #[derive(Clone)]
    struct MockPhoneBrowser(DiscoveredDevice);
    impl PhoneEndpointBrowser for MockPhoneBrowser {
        async fn browse_phone(
            &self,
            phone_id: String,
            _timeout: Duration,
        ) -> Result<Option<DiscoveredDevice>, ProtocolError> {
            Ok((self.0.phone_id == phone_id).then(|| self.0.clone()))
        }
    }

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

    let owner_dir = TempDir::new().unwrap();
    let foreign_dir = TempDir::new().unwrap();
    let phone_dir = TempDir::new().unwrap();
    let pc_owner = PcHelperService::open(
        owner_dir.path().to_path_buf(),
        false,
        PairingMode::InProcess,
    )
    .unwrap();
    let pc_foreign = PcHelperService::open(
        foreign_dir.path().to_path_buf(),
        false,
        PairingMode::InProcess,
    )
    .unwrap();
    let mut phone_state = PhoneState::init(phone_dir.path(), Some("CancelPhone".into())).unwrap();
    let phone_id = phone_state.phone_id.clone();

    // Pair both owner and foreign PCs with the same phone.
    for svc in [&pc_owner, &pc_foreign] {
        let start = svc
            .start_pair_cli(Some("127.0.0.1:0".into()))
            .await
            .unwrap();
        let confirm = async {
            let ready = svc
                .handle_request(NativeRequest::WaitPair {
                    timeout_ms: Some(5000),
                })
                .await;
            assert_eq!(ready.data["stage"], "awaiting_sas");
            let decision = svc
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
        let pair = pair_res.unwrap();
        phone_state
            .set_peer_save_enabled(&pair.pc_id, true)
            .unwrap();
    }
    phone_state.set_remote_save_enabled(true).unwrap();

    // Interactive server: requests stay PENDING until cancelled or decided.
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
    let resolver = EndpointResolver::with_browser(MockPhoneBrowser(DiscoveredDevice {
        phone_id: phone_id.clone(),
        instance_name: "CancelPhone".into(),
        hostname: "cancel-phone.local.".into(),
        addresses: vec![server.listen_addr],
        version: Some("1".into()),
    }));

    // 1. Owner quotes and submits candidate -> PENDING
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel(4);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();
    let quote_req =
        serde_json::to_vec(&json!({ "cmd": "save_quote", "phone_id": phone_id })).unwrap();
    let svc_clone = pc_owner.clone();
    let res_clone = resolver.clone();
    let quote_req_clone = quote_req.clone();
    let task = tokio::spawn(async move {
        let mut writer = FrameChannelWriter {
            buf: Vec::new(),
            tx: out_tx,
        };
        run_with_channel_and_resolver(
            &quote_req_clone,
            &svc_clone,
            &mut in_rx,
            &mut writer,
            &res_clone,
        )
        .await
        .unwrap();
    });

    let ready_bytes = out_rx.recv().await.unwrap();
    let ready_resp: NativeResponse = serde_json::from_slice(&ready_bytes).unwrap();
    assert!(ready_resp.ok);
    assert_eq!(ready_resp.data["status"], "READY");
    let op_id = ready_resp.data["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    let cand_req = json!({
        "cmd": "save_password",
        "origin": "https://cancel-e2e.example.com",
        "top_level_origin": "https://cancel-e2e.example.com",
        "mode": "create",
        "username": "cancel-alice",
        "new_password": "CancelSecret!2026",
        "deadline_ms": ReplayGuard::now_ms() + 4_500,
    });
    in_tx
        .send(Some(Zeroizing::new(serde_json::to_vec(&cand_req).unwrap())))
        .await
        .unwrap();
    let cand_bytes = out_rx.recv().await.unwrap();
    let cand_resp: NativeResponse = serde_json::from_slice(&cand_bytes).unwrap();
    assert!(cand_resp.ok);
    assert_eq!(cand_resp.data["status"], "PENDING");
    drop(in_tx);
    task.await.unwrap();

    // 2. Foreign PC save_status & save_cancel return UNKNOWN without disturbing owner's PENDING op.
    for cmd in ["save_status", "save_cancel"] {
        let (_tx, mut rx) = tokio::sync::mpsc::channel(1);
        let mut out = Vec::new();
        let req = serde_json::to_vec(&json!({
            "cmd": cmd,
            "phone_id": phone_id,
            "operation_id": op_id,
        }))
        .unwrap();
        run_with_channel_and_resolver(&req, &pc_foreign, &mut rx, &mut out, &resolver)
            .await
            .unwrap();
        let resp: NativeResponse =
            serde_json::from_slice(&read_native_frame(&mut Cursor::new(out)).unwrap().unwrap())
                .unwrap();
        assert!(resp.ok);
        assert_eq!(resp.data["status"], "UNKNOWN");
    }

    // Owner still sees PENDING.
    {
        let (_tx, mut rx) = tokio::sync::mpsc::channel(1);
        let mut out = Vec::new();
        let req = serde_json::to_vec(&json!({
            "cmd": "save_status",
            "phone_id": phone_id,
            "operation_id": op_id,
        }))
        .unwrap();
        run_with_channel_and_resolver(&req, &pc_owner, &mut rx, &mut out, &resolver)
            .await
            .unwrap();
        let resp: NativeResponse =
            serde_json::from_slice(&read_native_frame(&mut Cursor::new(out)).unwrap().unwrap())
                .unwrap();
        assert!(resp.ok);
        assert_eq!(resp.data["status"], "PENDING");
    }

    // 3. Owner save_cancel cancels the pending op -> NOT_SAVED, vault remains empty.
    {
        let (_tx, mut rx) = tokio::sync::mpsc::channel(1);
        let mut out = Vec::new();
        let req = serde_json::to_vec(&json!({
            "cmd": "save_cancel",
            "phone_id": phone_id,
            "operation_id": op_id,
        }))
        .unwrap();
        run_with_channel_and_resolver(&req, &pc_owner, &mut rx, &mut out, &resolver)
            .await
            .unwrap();
        let resp: NativeResponse =
            serde_json::from_slice(&read_native_frame(&mut Cursor::new(out)).unwrap().unwrap())
                .unwrap();
        assert!(resp.ok);
        assert_eq!(resp.data["status"], "NOT_SAVED");
    }
    {
        let (_tx, mut rx) = tokio::sync::mpsc::channel(1);
        let mut out = Vec::new();
        let req = serde_json::to_vec(&json!({
            "cmd": "save_status",
            "phone_id": phone_id,
            "operation_id": op_id,
        }))
        .unwrap();
        run_with_channel_and_resolver(&req, &pc_owner, &mut rx, &mut out, &resolver)
            .await
            .unwrap();
        let resp: NativeResponse =
            serde_json::from_slice(&read_native_frame(&mut Cursor::new(out)).unwrap().unwrap())
                .unwrap();
        assert!(resp.ok);
        assert_eq!(resp.data["status"], "NOT_SAVED");
    }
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

    // 4. AutoDeny returns NOT_SAVED without modifying the vault.
    let phone_state_deny = PhoneState::load(phone_dir.path()).unwrap();
    let deny_server = start_phone_server(
        phone_state_deny,
        ServeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ui_bind_addr: "127.0.0.1:0".parse().unwrap(),
            enable_mdns: false,
            allow_dev_localhost: false,
            auto_approve: false,
            auto_deny: true,
        },
    )
    .await
    .unwrap();
    let deny_resolver = EndpointResolver::with_browser(MockPhoneBrowser(DiscoveredDevice {
        phone_id: phone_id.clone(),
        instance_name: "CancelPhone".into(),
        hostname: "cancel-phone.local.".into(),
        addresses: vec![deny_server.listen_addr],
        version: Some("1".into()),
    }));

    let (in_tx2, mut in_rx2) = tokio::sync::mpsc::channel(4);
    let (out_tx2, mut out_rx2) = tokio::sync::mpsc::unbounded_channel();
    let svc_clone2 = pc_owner.clone();
    let res_clone2 = deny_resolver.clone();
    let quote_req_clone2 = quote_req;
    let deny_task = tokio::spawn(async move {
        let mut writer = FrameChannelWriter {
            buf: Vec::new(),
            tx: out_tx2,
        };
        run_with_channel_and_resolver(
            &quote_req_clone2,
            &svc_clone2,
            &mut in_rx2,
            &mut writer,
            &res_clone2,
        )
        .await
        .unwrap();
    });
    let ready2: NativeResponse = serde_json::from_slice(&out_rx2.recv().await.unwrap()).unwrap();
    assert_eq!(ready2.data["status"], "READY");
    let deny_cand = json!({
        "cmd": "save_password",
        "origin": "https://deny-e2e.example.com",
        "top_level_origin": "https://deny-e2e.example.com",
        "mode": "create",
        "username": "deny-alice",
        "new_password": "DenySecret!2026",
        "deadline_ms": ReplayGuard::now_ms() + 4_500,
    });
    in_tx2
        .send(Some(Zeroizing::new(
            serde_json::to_vec(&deny_cand).unwrap(),
        )))
        .await
        .unwrap();
    let deny_resp: NativeResponse = serde_json::from_slice(&out_rx2.recv().await.unwrap()).unwrap();
    assert!(deny_resp.ok);
    assert_eq!(deny_resp.data["status"], "NOT_SAVED");
    drop(in_tx2);
    deny_task.await.unwrap();
    assert!(deny_server
        .state()
        .lock()
        .await
        .open_unlocked_vault()
        .unwrap()
        .list_entries()
        .unwrap()
        .is_empty());
    deny_server.abort();
}

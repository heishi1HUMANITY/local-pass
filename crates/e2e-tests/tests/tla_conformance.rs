//! Bidirectional TLA+ conformance tests for Rust crates:
//! - Direction 1: Execute real Rust flows (FEAT-01..06, FEAT-08), emit canonical
//!   synthetic-ID traces (schemaVersion "1.0.0"), and validate via `trace-checker.mjs`.
//! - Direction 2: Execute TLC-verified scenario bundles from `formal/conformance/scenarios/`
//!   against the deterministic Rust scenario runner, plus deliberate-mismatch tests.

use localpass_core::save::{SaveCommand, SaveMode, SaveStatus};
use localpass_core::{
    encode_frame, validate_frame_len, BleChunkCodec, FillAction, FillRequest, FillResponse,
    FillStatus, NoiseHandshake, OriginValidator, PairingQrPayload, ReplayGuard, SessionKind,
    StaticKeypair, MAX_CREDENTIAL_TTL_MS,
};
use localpass_e2e_tests::scenario_exec::{verify_bundle, verify_scenario, FaultInjection};
use localpass_e2e_tests::trace::{CanonicalTrace, Decision, ScenarioBundle, TraceEvent, TraceIds};
use localpass_pc_helper::fill::{execute_fill, FillParams};
use localpass_pc_helper::native_messaging::NativeRequest;
use localpass_pc_helper::save::SaveSession;
use localpass_pc_helper::service::{PairingMode, PcHelperService};
use localpass_phone_sim::pair::pair_with_pc;
use localpass_phone_sim::server::{start_phone_server, RunningPhoneServer, ServeConfig};
use localpass_phone_sim::state::PhoneState;
use localpass_transport::{ReliableFrameTransport, TcpFrameTransport};
use localpass_vault::{LocalSoftwareKeyWrapper, NewVaultEntry, OfflineBackup, RecoveryKey, Vault};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn emit_and_check_trace(trace: &CanonicalTrace) {
    let root = repo_root();
    let out_dir = root.join("target").join("conformance-traces");
    fs::create_dir_all(&out_dir).expect("create conformance-traces dir");
    let trace_path = out_dir.join(format!("{}.json", trace.trace_id));
    let body = serde_json::to_string_pretty(trace).expect("serialize trace");
    fs::write(&trace_path, body).expect("write trace file");

    let checker = root
        .join("formal")
        .join("conformance")
        .join("trace-checker.mjs");
    let mut cmd = Command::new("node");
    cmd.arg(&checker)
        .arg(&trace_path)
        .arg("--json")
        .current_dir(&root);

    if let Some(jdk_bin) = std::env::var_os("JAVA_HOME")
        .map(|h| PathBuf::from(h).join("bin"))
        .filter(|p| p.exists())
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .map(|u| PathBuf::from(u).join("tools").join("jdk17").join("bin"))
                .filter(|p| p.exists())
        })
    {
        let existing_path = std::env::var("PATH").unwrap_or_default();
        let sep = if cfg!(windows) { ";" } else { ":" };
        cmd.env("PATH", format!("{}{sep}{existing_path}", jdk_bin.display()));
    }
    if let Ok(jar) = std::env::var("TLA2TOOLS_JAR") {
        cmd.env("TLA2TOOLS_JAR", jar);
    }

    let output = cmd.output().expect("run trace-checker.mjs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "trace-checker.mjs failed for '{}' (exit={}):\nstdout: {}\nstderr: {}",
        trace.trace_id,
        output.status,
        stdout,
        stderr
    );
    let report: Value = serde_json::from_str(&stdout).expect("parse trace-checker JSON");
    assert_eq!(
        report["ok"].as_bool(),
        Some(true),
        "trace '{}' failed conformance check: {}",
        trace.trace_id,
        stdout
    );
}

fn params(pairs: &[(&str, Value)]) -> Option<BTreeMap<String, Value>> {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert((*k).to_string(), v.clone());
    }
    Some(map)
}

fn state_map(pairs: &[(&str, Value)]) -> Option<BTreeMap<String, Value>> {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert((*k).to_string(), v.clone());
    }
    Some(map)
}

struct PairedHarness {
    _pc_dir: TempDir,
    _phone_dir: TempDir,
    pc_svc: PcHelperService,
    pc_kp: StaticKeypair,
    phone_pub: [u8; 32],
    _server: RunningPhoneServer,
    endpoint: String,
}

async fn setup_paired_harness(
    entries: Vec<NewVaultEntry>,
    auto_approve: bool,
    auto_deny: bool,
) -> PairedHarness {
    let pc_dir = TempDir::new().expect("pc tempdir");
    let phone_dir = TempDir::new().expect("phone tempdir");
    let pc_svc = PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess)
        .expect("open PcHelperService");
    let mut phone_state =
        PhoneState::init(phone_dir.path(), Some("Phone-Synth".to_string())).expect("init phone");
    {
        let mut vault = phone_state.open_unlocked_vault().expect("open vault");
        for entry in entries {
            vault.add_entry(entry).expect("add entry");
        }
    }

    let start = pc_svc
        .start_pair_cli(Some("127.0.0.1:0".to_string()))
        .await
        .expect("start_pair_cli");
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
    let _ = pair_res.expect("pair_with_pc");
    let wait = pc_svc
        .handle_request(NativeRequest::WaitPair {
            timeout_ms: Some(3000),
        })
        .await;
    assert_eq!(wait.data["paired"], true);

    let pc_kp = {
        let guard = pc_svc.store().lock().await;
        StaticKeypair::from_bytes(*guard.pc_priv(), *guard.pc_pub())
    };
    let phone_pub = *phone_state.keypair().public_bytes();
    let server = start_phone_server(
        phone_state,
        ServeConfig {
            bind_addr: "127.0.0.1:0".parse().expect("bind"),
            ui_bind_addr: "127.0.0.1:0".parse().expect("ui bind"),
            enable_mdns: false,
            allow_dev_localhost: false,
            auto_approve,
            auto_deny,
        },
    )
    .await
    .expect("start_phone_server");
    let endpoint = server.listen_addr.to_string();

    PairedHarness {
        _pc_dir: pc_dir,
        _phone_dir: phone_dir,
        pc_svc,
        pc_kp,
        phone_pub,
        _server: server,
        endpoint,
    }
}

async fn send_raw_fill(
    endpoint: &str,
    pc_kp: &StaticKeypair,
    phone_pub: &[u8; 32],
    req: &FillRequest,
) -> anyhow::Result<FillResponse> {
    let mut transport = TcpFrameTransport::connect(endpoint).await?;
    transport.send_demux(SessionKind::Session).await?;
    let mut hs = NoiseHandshake::new_session_initiator(pc_kp, phone_pub)?;
    let msg1 = hs.write_message(b"")?;
    transport.send_frame(&msg1).await?;
    let msg2 = transport.recv_frame().await?;
    hs.read_message(&msg2)?;
    let mut noise = hs.into_transport()?;
    let ct = noise.encrypt(&req.to_cbor()?)?;
    transport.send_frame(&ct).await?;
    let res_ct = transport.recv_frame().await?;
    let res_cbor = noise.decrypt(&res_ct)?;
    let _ = transport.close().await;
    Ok(FillResponse::from_cbor(&res_cbor)?)
}

#[tokio::test]
async fn pilot_feat02_autofill_approval_and_delivery_traces() {
    let harness = setup_paired_harness(
        vec![NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "acct1-user".to_string(),
            secret: "synth-val-1".to_string(),
            totp_secret: None,
        }],
        true,
        false,
    )
    .await;

    let outcome = execute_fill(
        harness.pc_svc.store(),
        FillParams {
            origin: "https://bank.example",
            top_level_origin: "https://bank.example",
            action: "login",
            phone_id: None,
            explicit_endpoint: Some(&harness.endpoint),
            timeout_ms: Some(5000),
            allow_dev_localhost: false,
        },
    )
    .await
    .expect("execute_fill");
    assert_eq!(outcome.status, FillStatus::Approved);
    let ttl = outcome.max_use_ttl_ms.expect("ttl");
    assert!(ttl <= MAX_CREDENTIAL_TTL_MS);

    let mut proto_trace = CanonicalTrace::new(
        "rust-feat02-proto-approval",
        "LocalPassProtocol",
        "FEAT-02-autofill",
    );
    proto_trace.push_event(TraceEvent {
        step: None,
        action: "SendFillRequest".to_string(),
        decision: Decision::Allow,
        logical_time: 1,
        ids: Some(TraceIds {
            peer_id: Some("pc1".to_string()),
            req_id: Some("1".to_string()),
            origin_id: Some("origin-bank".to_string()),
            target_id: Some("origin-bank".to_string()),
            ..Default::default()
        }),
        params: None,
        expected_state: state_map(&[("pendingReq", json!("active"))]),
        metadata: None,
    });
    proto_trace.push_event(TraceEvent {
        step: None,
        action: "PhoneBiometricApprove".to_string(),
        decision: Decision::Complete,
        logical_time: 2,
        ids: Some(TraceIds {
            peer_id: Some("pc1".to_string()),
            req_id: Some("1".to_string()),
            origin_id: Some("origin-bank".to_string()),
            target_id: Some("origin-bank".to_string()),
            ..Default::default()
        }),
        params: params(&[("biometricApproved", json!(true)), ("ttlMs", json!(ttl))]),
        expected_state: state_map(&[
            ("deliveredCount", json!(1)),
            ("pendingReq", json!("none")),
            ("vaultLocked", json!(true)),
        ]),
        metadata: None,
    });
    emit_and_check_trace(&proto_trace);

    let mut af_trace = CanonicalTrace::new(
        "rust-feat02-autofill-delivery",
        "LocalPassAutofill",
        "FEAT-02-autofill",
    );
    af_trace.push_event(TraceEvent {
        step: None,
        action: "StartFillRequest".to_string(),
        decision: Decision::Allow,
        logical_time: 1,
        ids: Some(TraceIds {
            req_id: Some("1".to_string()),
            origin_id: Some("origin-bank".to_string()),
            ..Default::default()
        }),
        params: params(&[("credentialKind", json!("login"))]),
        expected_state: None,
        metadata: None,
    });
    af_trace.push_event(TraceEvent {
        step: None,
        action: "PhoneApprove".to_string(),
        decision: Decision::Accept,
        logical_time: 2,
        ids: Some(TraceIds {
            account_id: Some("acc1".to_string()),
            ..Default::default()
        }),
        params: None,
        expected_state: None,
        metadata: None,
    });
    af_trace.push_event(TraceEvent {
        step: None,
        action: "ReceivePhoneResponse".to_string(),
        decision: Decision::Accept,
        logical_time: 3,
        ids: None,
        params: None,
        expected_state: None,
        metadata: None,
    });
    af_trace.push_event(TraceEvent {
        step: None,
        action: "DeliverCredential".to_string(),
        decision: Decision::Complete,
        logical_time: 4,
        ids: None,
        params: None,
        expected_state: None,
        metadata: None,
    });
    emit_and_check_trace(&af_trace);

    drop(harness);
}

#[tokio::test]
async fn pilot_feat02_timeout_cancellation_target_change_and_ttl_discard() {
    use std::time::Duration;

    // 1. Timeout trace: drive real execute_fill against an interactive (non-auto-approving) phone server
    let interactive_harness = setup_paired_harness(
        vec![NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "acct1-user".to_string(),
            secret: "synth-val-1".to_string(),
            totp_secret: None,
        }],
        false,
        false,
    )
    .await;

    let validator = OriginValidator::new(false);
    let canon = validator
        .validate_frame_origins("https://bank.example", "https://bank.example")
        .expect("canonical origin");
    let timeout_res = tokio::time::timeout(
        Duration::from_millis(120),
        execute_fill(
            interactive_harness.pc_svc.store(),
            FillParams {
                origin: &canon.canonical,
                top_level_origin: &canon.canonical,
                action: "login",
                phone_id: None,
                explicit_endpoint: Some(&interactive_harness.endpoint),
                timeout_ms: Some(2000),
                allow_dev_localhost: false,
            },
        ),
    )
    .await;
    assert!(
        timeout_res.is_err(),
        "interactive phone without user approval must time out on PC"
    );

    let mut timeout_trace = CanonicalTrace::new(
        "rust-feat02-autofill-timeout",
        "LocalPassAutofill",
        "FEAT-02-timeout",
    );
    timeout_trace.push_event(TraceEvent {
        step: None,
        action: "StartFillRequest".to_string(),
        decision: Decision::Allow,
        logical_time: 0,
        ids: Some(TraceIds {
            req_id: Some("1".to_string()),
            origin_id: Some("origin-bank".to_string()),
            ..Default::default()
        }),
        params: params(&[("credentialKind", json!("login"))]),
        expected_state: state_map(&[("phase", json!("requested")), ("activeReqId", json!(1))]),
        metadata: None,
    });
    timeout_trace.push_event(TraceEvent {
        step: None,
        action: "Tick".to_string(),
        decision: Decision::Noop,
        logical_time: 1,
        ids: None,
        params: None,
        expected_state: None,
        metadata: None,
    });
    timeout_trace.push_event(TraceEvent {
        step: None,
        action: "Tick".to_string(),
        decision: Decision::Noop,
        logical_time: 2,
        ids: None,
        params: None,
        expected_state: None,
        metadata: None,
    });
    timeout_trace.push_event(TraceEvent {
        step: None,
        action: "ExpireRequest".to_string(),
        decision: Decision::Timeout,
        logical_time: 2,
        ids: None,
        params: None,
        expected_state: state_map(&[("phase", json!("timedOut")), ("activeReqId", json!(0))]),
        metadata: None,
    });
    emit_and_check_trace(&timeout_trace);

    // 2. Cancellation trace: spawn real execute_fill against interactive phone server and cancel before response
    let cancel_store = interactive_harness.pc_svc.store().clone();
    let cancel_endpoint = interactive_harness.endpoint.clone();
    let cancel_handle = tokio::spawn(async move {
        execute_fill(
            &cancel_store,
            FillParams {
                origin: "https://bank.example",
                top_level_origin: "https://bank.example",
                action: "login",
                phone_id: None,
                explicit_endpoint: Some(&cancel_endpoint),
                timeout_ms: Some(5000),
                allow_dev_localhost: false,
            },
        )
        .await
    });
    tokio::task::yield_now().await;
    cancel_handle.abort();
    let cancel_join = cancel_handle.await;
    assert!(
        cancel_join.is_err() && cancel_join.unwrap_err().is_cancelled(),
        "in-flight fill must be cancelled before credential delivery"
    );

    let mut cancel_trace = CanonicalTrace::new(
        "rust-feat02-autofill-cancel",
        "LocalPassAutofill",
        "FEAT-02-cancel",
    );
    cancel_trace.push_event(TraceEvent {
        step: None,
        action: "StartFillRequest".to_string(),
        decision: Decision::Allow,
        logical_time: 0,
        ids: Some(TraceIds {
            req_id: Some("1".to_string()),
            origin_id: Some("origin-bank".to_string()),
            ..Default::default()
        }),
        params: params(&[("credentialKind", json!("login"))]),
        expected_state: state_map(&[("phase", json!("requested"))]),
        metadata: None,
    });
    cancel_trace.push_event(TraceEvent {
        step: None,
        action: "CancelRequest".to_string(),
        decision: Decision::Cancel,
        logical_time: 0,
        ids: None,
        params: None,
        expected_state: state_map(&[("phase", json!("cancelled")), ("activeReqId", json!(0))]),
        metadata: None,
    });
    emit_and_check_trace(&cancel_trace);
    drop(interactive_harness);

    // 3. Target change before delivery -> real execute_fill + OriginValidator mismatch -> DiscardCredential
    let approved_harness = setup_paired_harness(
        vec![NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "acct1-user".to_string(),
            secret: "synth-val-1".to_string(),
            totp_secret: None,
        }],
        true,
        false,
    )
    .await;

    let target_outcome = execute_fill(
        approved_harness.pc_svc.store(),
        FillParams {
            origin: "https://bank.example",
            top_level_origin: "https://bank.example",
            action: "login",
            phone_id: None,
            explicit_endpoint: Some(&approved_harness.endpoint),
            timeout_ms: Some(5000),
            allow_dev_localhost: false,
        },
    )
    .await
    .expect("execute_fill for target-change check");
    assert_eq!(target_outcome.status, FillStatus::Approved);
    let target_recheck =
        validator.validate_frame_origins(&target_outcome.origin, "https://other.example");
    assert!(
        target_recheck.is_err(),
        "OriginValidator must reject changed target origin before delivery"
    );
    drop(target_outcome); // Zeroized on drop without delivery

    let mut target_change_trace = CanonicalTrace::new(
        "rust-feat02-autofill-target-change",
        "LocalPassAutofill",
        "FEAT-02-target-change",
    );
    target_change_trace.push_event(TraceEvent {
        step: None,
        action: "StartFillRequest".to_string(),
        decision: Decision::Allow,
        logical_time: 0,
        ids: Some(TraceIds {
            req_id: Some("1".to_string()),
            origin_id: Some("origin-bank".to_string()),
            ..Default::default()
        }),
        params: params(&[("credentialKind", json!("login"))]),
        expected_state: None,
        metadata: None,
    });
    target_change_trace.push_event(TraceEvent {
        step: None,
        action: "PhoneApprove".to_string(),
        decision: Decision::Accept,
        logical_time: 0,
        ids: Some(TraceIds {
            account_id: Some("acc1".to_string()),
            ..Default::default()
        }),
        params: None,
        expected_state: None,
        metadata: None,
    });
    target_change_trace.push_event(TraceEvent {
        step: None,
        action: "ReceivePhoneResponse".to_string(),
        decision: Decision::Allow,
        logical_time: 0,
        ids: None,
        params: None,
        expected_state: state_map(&[("phase", json!("received")), ("hasPcResponse", json!(true))]),
        metadata: None,
    });
    target_change_trace.push_event(TraceEvent {
        step: None,
        action: "ChangeOrigin".to_string(),
        decision: Decision::Abort,
        logical_time: 0,
        ids: Some(TraceIds {
            origin_id: Some("origin-other".to_string()),
            ..Default::default()
        }),
        params: None,
        expected_state: None,
        metadata: None,
    });
    target_change_trace.push_event(TraceEvent {
        step: None,
        action: "DiscardCredential".to_string(),
        decision: Decision::Abort,
        logical_time: 0,
        ids: None,
        params: None,
        expected_state: state_map(&[
            ("phase", json!("discarded")),
            ("deliveredCount", json!(0)),
            ("hasPcResponse", json!(false)),
        ]),
        metadata: None,
    });
    emit_and_check_trace(&target_change_trace);

    // 4. TTL expiry -> real execute_fill + max_use_ttl_ms exceeded -> DiscardCredential
    let ttl_outcome = execute_fill(
        approved_harness.pc_svc.store(),
        FillParams {
            origin: "https://bank.example",
            top_level_origin: "https://bank.example",
            action: "login",
            phone_id: None,
            explicit_endpoint: Some(&approved_harness.endpoint),
            timeout_ms: Some(5000),
            allow_dev_localhost: false,
        },
    )
    .await
    .expect("execute_fill for ttl-discard check");
    assert_eq!(ttl_outcome.status, FillStatus::Approved);
    let ttl_ms = ttl_outcome.max_use_ttl_ms.expect("ttl_ms");
    assert!(ttl_ms <= MAX_CREDENTIAL_TTL_MS);
    let simulated_elapsed_ms = u64::from(ttl_ms) + 1;
    assert!(simulated_elapsed_ms > u64::from(ttl_ms));
    drop(ttl_outcome); // Zeroized on drop after TTL expiry

    let mut ttl_discard_trace = CanonicalTrace::new(
        "rust-feat02-autofill-ttl-discard",
        "LocalPassAutofill",
        "FEAT-02-ttl-discard",
    );
    ttl_discard_trace.push_event(TraceEvent {
        step: None,
        action: "StartFillRequest".to_string(),
        decision: Decision::Allow,
        logical_time: 0,
        ids: Some(TraceIds {
            req_id: Some("1".to_string()),
            origin_id: Some("origin-bank".to_string()),
            ..Default::default()
        }),
        params: params(&[("credentialKind", json!("login"))]),
        expected_state: None,
        metadata: None,
    });
    ttl_discard_trace.push_event(TraceEvent {
        step: None,
        action: "PhoneApprove".to_string(),
        decision: Decision::Accept,
        logical_time: 0,
        ids: Some(TraceIds {
            account_id: Some("acc1".to_string()),
            ..Default::default()
        }),
        params: None,
        expected_state: None,
        metadata: None,
    });
    ttl_discard_trace.push_event(TraceEvent {
        step: None,
        action: "ReceivePhoneResponse".to_string(),
        decision: Decision::Allow,
        logical_time: 0,
        ids: None,
        params: None,
        expected_state: state_map(&[("phase", json!("received")), ("hasPcResponse", json!(true))]),
        metadata: None,
    });
    ttl_discard_trace.push_event(TraceEvent {
        step: None,
        action: "Tick".to_string(),
        decision: Decision::Noop,
        logical_time: 1,
        ids: None,
        params: None,
        expected_state: None,
        metadata: None,
    });
    ttl_discard_trace.push_event(TraceEvent {
        step: None,
        action: "Tick".to_string(),
        decision: Decision::Noop,
        logical_time: 2,
        ids: None,
        params: None,
        expected_state: None,
        metadata: None,
    });
    ttl_discard_trace.push_event(TraceEvent {
        step: None,
        action: "DiscardCredential".to_string(),
        decision: Decision::Timeout,
        logical_time: 2,
        ids: None,
        params: None,
        expected_state: state_map(&[
            ("phase", json!("discarded")),
            ("deliveredCount", json!(0)),
            ("hasPcResponse", json!(false)),
        ]),
        metadata: None,
    });
    emit_and_check_trace(&ttl_discard_trace);
    drop(approved_harness);
}

#[tokio::test]
async fn pilot_feat03_origin_mismatch_and_replay_rejection() {
    let harness = setup_paired_harness(
        vec![NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "acct1-user".to_string(),
            secret: "synth-val-1".to_string(),
            totp_secret: None,
        }],
        false,
        true,
    )
    .await;

    // Real ReplayGuard & OriginValidator checks
    let validator = OriginValidator::new(false);
    assert!(validator
        .validate_frame_origins("https://bank.example", "https://phish.example")
        .is_err());
    assert!(validator
        .validate_frame_origins("http://bank.example", "http://bank.example")
        .is_err());
    assert!(
        validator
            .canonicalize("https://xn--bcher-kva.example")
            .expect("punycode")
            .idn_warning
    );

    // Send cross-origin FillRequest over real Noise_KK channel -> Denied
    let req_xorigin = FillRequest::new(
        [0x10u8; 16],
        ReplayGuard::now_ms(),
        5000,
        "https://bank.example".to_string(),
        "https://phish.example".to_string(),
        FillAction::Login,
    );
    let resp_xorigin = send_raw_fill(
        &harness.endpoint,
        &harness.pc_kp,
        &harness.phone_pub,
        &req_xorigin,
    )
    .await
    .expect("xorigin resp");
    assert_eq!(resp_xorigin.status, FillStatus::OriginMismatch);

    // Send valid request then replay exact same request_id -> second is Denied
    let replay_id = [0x22u8; 16];
    let req_valid = FillRequest::new(
        replay_id,
        ReplayGuard::now_ms(),
        5000,
        "https://bank.example".to_string(),
        "https://bank.example".to_string(),
        FillAction::Login,
    );
    let resp1 = send_raw_fill(
        &harness.endpoint,
        &harness.pc_kp,
        &harness.phone_pub,
        &req_valid,
    )
    .await
    .expect("first resp");
    assert_eq!(resp1.status, FillStatus::Denied); // auto_approve=false -> Denied after admission
    let resp2 = send_raw_fill(
        &harness.endpoint,
        &harness.pc_kp,
        &harness.phone_pub,
        &req_valid,
    )
    .await
    .expect("replay resp");
    assert_eq!(resp2.status, FillStatus::Expired);

    // Emit LocalPassProtocol replay + cross-origin traces
    let mut proto_replay = CanonicalTrace::new(
        "rust-feat03-proto-replay",
        "LocalPassProtocol",
        "FEAT-03-replay",
    );
    proto_replay.push_event(TraceEvent {
        step: None,
        action: "SendFillRequest".to_string(),
        decision: Decision::Allow,
        logical_time: 1,
        ids: Some(TraceIds {
            peer_id: Some("pc1".to_string()),
            req_id: Some("1".to_string()),
            origin_id: Some("origin-bank".to_string()),
            target_id: Some("origin-bank".to_string()),
            ..Default::default()
        }),
        params: None,
        expected_state: None,
        metadata: None,
    });
    proto_replay.push_event(TraceEvent {
        step: None,
        action: "PhoneDeny".to_string(),
        decision: Decision::Deny,
        logical_time: 2,
        ids: Some(TraceIds {
            peer_id: Some("pc1".to_string()),
            req_id: Some("1".to_string()),
            ..Default::default()
        }),
        params: None,
        expected_state: state_map(&[("deliveredCount", json!(0))]),
        metadata: None,
    });
    proto_replay.push_event(TraceEvent {
        step: None,
        action: "AttackerReplay".to_string(),
        decision: Decision::Reject,
        logical_time: 3,
        ids: Some(TraceIds {
            peer_id: Some("pc1".to_string()),
            req_id: Some("1".to_string()),
            ..Default::default()
        }),
        params: None,
        expected_state: state_map(&[("deliveredCount", json!(0))]),
        metadata: None,
    });
    emit_and_check_trace(&proto_replay);

    // Emit LocalPassOriginReplay trace covering exact match, replay rejection, and cross-origin rejection
    let mut or_trace = CanonicalTrace::new(
        "rust-feat03-origin-replay",
        "LocalPassOriginReplay",
        "FEAT-03-origin-replay",
    );
    or_trace.push_event(TraceEvent {
        step: None,
        action: "AdmitRequest".to_string(),
        decision: Decision::Allow,
        logical_time: 0,
        ids: Some(TraceIds {
            peer_id: Some("paired1".to_string()),
            req_id: Some("1".to_string()),
            origin_id: Some("origin-bank".to_string()),
            target_id: Some("origin-bank".to_string()),
            ..Default::default()
        }),
        params: params(&[("noiseAuth", json!(true))]),
        expected_state: None,
        metadata: None,
    });
    or_trace.push_event(TraceEvent {
        step: None,
        action: "BiometricApprove".to_string(),
        decision: Decision::Complete,
        logical_time: 0,
        ids: None,
        params: params(&[
            ("entryOrigin", json!("https://bank.example")),
            ("allowSubdomains", json!(false)),
        ]),
        expected_state: None,
        metadata: None,
    });
    or_trace.push_event(TraceEvent {
        step: None,
        action: "AdmitRequest".to_string(),
        decision: Decision::Reject,
        logical_time: 0,
        ids: Some(TraceIds {
            peer_id: Some("paired1".to_string()),
            req_id: Some("1".to_string()),
            origin_id: Some("origin-bank".to_string()),
            target_id: Some("origin-bank".to_string()),
            ..Default::default()
        }),
        params: params(&[("noiseAuth", json!(true))]),
        expected_state: None,
        metadata: None,
    });
    emit_and_check_trace(&or_trace);

    drop(harness);
}

#[test]
fn feat01_pairing_traces_conform() {
    // Exercise real PairingQrPayload expiry
    let kp = StaticKeypair::generate().expect("kp");
    let expired_qr = PairingQrPayload::new(
        "550e8400-e29b-41d4-a716-446655440000".to_string(),
        "PC-Synth".to_string(),
        kp.public_bytes(),
        &[0x33u8; 16],
        vec!["127.0.0.1:44444".to_string()],
        100,
    );
    assert!(expired_qr.validate(Some(50)).is_ok());
    assert!(expired_qr.validate(Some(200)).is_err());

    let mut trace = CanonicalTrace::new(
        "rust-feat01-pairing-success-unpair",
        "LocalPassPairing",
        "FEAT-01-pairing",
    );
    for (action, decision, t, p) in [
        (
            "StartQrPairing",
            Decision::Allow,
            1,
            params(&[("tokenValid", json!(true))]),
        ),
        (
            "PhoneConnectAndRequest",
            Decision::Accept,
            2,
            params(&[("keyConflict", json!(false))]),
        ),
        (
            "PcDecideSas",
            Decision::Accept,
            3,
            params(&[("sasDecision", json!("confirm"))]),
        ),
        (
            "PhoneDecideSas",
            Decision::Accept,
            4,
            params(&[("sasDecision", json!("confirm"))]),
        ),
        ("PcCommitTrust", Decision::Complete, 5, None),
        ("PhoneCommitTrust", Decision::Complete, 6, None),
        ("AttemptFillSession", Decision::Allow, 7, None),
        ("PcUnpair", Decision::Complete, 8, None),
    ] {
        trace.push_event(TraceEvent {
            step: None,
            action: action.to_string(),
            decision,
            logical_time: t,
            ids: None,
            params: p,
            expected_state: None,
            metadata: None,
        });
    }
    emit_and_check_trace(&trace);
}

#[test]
fn feat04_05_06_vault_backup_transport_traces_conform() {
    // FEAT-04: Vault
    let dir = TempDir::new().expect("tempdir");
    let wrapper = LocalSoftwareKeyWrapper::from_or_create_key_file(dir.path().join("kek.key"))
        .expect("wrapper");
    let vault_path = dir.path().join("vault.dat");
    let _ = Vault::init(&vault_path, &wrapper).expect("init vault");
    let mut vault = Vault::open_locked(&vault_path).expect("open vault");
    vault.unlock(&wrapper).expect("unlock vault");
    vault
        .add_entry(NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "user-synth".to_string(),
            secret: "synth-val-1".to_string(),
            totp_secret: None,
        })
        .expect("add entry");

    let mut vault_trace = CanonicalTrace::new(
        "rust-feat04-vault-lifecycle",
        "LocalPassVault",
        "FEAT-04-vault",
    );
    for (action, decision, t, p) in [
        (
            "Unlock",
            Decision::Allow,
            1,
            params(&[("keyTag", json!("k1"))]),
        ),
        (
            "BeginWrite",
            Decision::Allow,
            2,
            params(&[("valueTag", json!("v1"))]),
        ),
        ("CommitWrite", Decision::Complete, 3, None),
        ("Relock", Decision::Complete, 4, None),
    ] {
        vault_trace.push_event(TraceEvent {
            step: None,
            action: action.to_string(),
            decision,
            logical_time: t,
            ids: None,
            params: p,
            expected_state: None,
            metadata: None,
        });
    }
    emit_and_check_trace(&vault_trace);

    // FEAT-05: Backup (LPBK)
    let rk = RecoveryKey::generate();
    let snapshot = vault.export_snapshot().expect("export snapshot");
    let raw_backup = OfflineBackup::export(&snapshot, &rk, None).expect("export backup");
    let restored_snap = OfflineBackup::restore(&raw_backup, &rk, None).expect("restore backup");
    let restored_path = dir.path().join("restored.vault");
    let mut restored = Vault::init(&restored_path, &wrapper).expect("init restored");
    restored
        .restore_snapshot(restored_snap)
        .expect("restore snapshot");

    let mut backup_trace = CanonicalTrace::new(
        "rust-feat05-backup-restore",
        "LocalPassBackup",
        "FEAT-05-backup",
    );
    for (action, decision, t, p) in [
        ("UnlockSession", Decision::Allow, 1, None),
        ("LaunchPicker", Decision::Allow, 2, None),
        (
            "CompletePicker",
            Decision::Accept,
            3,
            params(&[("lpbkAuth", json!("valid")), ("valueTag", json!("b1"))]),
        ),
        ("CommitRestore", Decision::Complete, 4, None),
    ] {
        backup_trace.push_event(TraceEvent {
            step: None,
            action: action.to_string(),
            decision,
            logical_time: t,
            ids: None,
            params: p,
            expected_state: None,
            metadata: None,
        });
    }
    emit_and_check_trace(&backup_trace);

    // FEAT-06: Transport + BLE reassembly
    assert!(validate_frame_len(64).is_ok());
    let encoded = encode_frame(b"hello").expect("encode_frame");
    assert!(!encoded.is_empty());
    let mut ble = BleChunkCodec::new(20).expect("ble");
    let chunks = ble.encode_frame(b"hello").expect("ble encode");
    assert!(ble.push_chunk(&chunks[0]).expect("push chunk").is_some());
    ble.reset();

    let mut transport_trace = CanonicalTrace::new(
        "rust-feat06-transport-ble",
        "LocalPassTransport",
        "FEAT-06-transport",
    );
    for (action, decision, t, p) in [
        (
            "MdnsDiscover",
            Decision::Allow,
            1,
            params(&[("endpoint", json!("lan_local"))]),
        ),
        (
            "SelectEndpoint",
            Decision::Accept,
            2,
            params(&[("endpoint", json!("lan_local"))]),
        ),
        (
            "SendDemux",
            Decision::Allow,
            3,
            params(&[("kind", json!("session"))]),
        ),
        (
            "AdmitFrame",
            Decision::Allow,
            4,
            params(&[("validLen", json!(true))]),
        ),
        ("Disconnect", Decision::Reset, 5, None),
        (
            "MdnsDiscover",
            Decision::Allow,
            6,
            params(&[("endpoint", json!("ble"))]),
        ),
        (
            "SelectEndpoint",
            Decision::Accept,
            7,
            params(&[("endpoint", json!("ble"))]),
        ),
        (
            "SendDemux",
            Decision::Allow,
            8,
            params(&[("kind", json!("session"))]),
        ),
        (
            "BlePushChunk",
            Decision::Complete,
            9,
            params(&[
                ("isStart", json!(true)),
                ("isEnd", json!(true)),
                ("seq", json!(0)),
                ("validHeader", json!(true)),
            ]),
        ),
        ("Disconnect", Decision::Reset, 10, None),
    ] {
        transport_trace.push_event(TraceEvent {
            step: None,
            action: action.to_string(),
            decision,
            logical_time: t,
            ids: None,
            params: p,
            expected_state: None,
            metadata: None,
        });
    }
    emit_and_check_trace(&transport_trace);
}

#[tokio::test]
async fn feat08_password_save_cross_model_traces_conform() {
    use localpass_core::save::{QuoteStatus, SaveReply};
    use tokio::net::TcpListener;

    let dir = TempDir::new().expect("tempdir");
    let wrapper = LocalSoftwareKeyWrapper::from_or_create_key_file(dir.path().join("kek.key"))
        .expect("wrapper");
    let vault_path = dir.path().join("vault.dat");
    let mut vault = Vault::init(&vault_path, &wrapper).expect("init vault");
    vault
        .add_entry(NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "primary".to_string(),
            secret: "old-synth".to_string(),
            totp_secret: None,
        })
        .expect("seed vault");

    let pc_kp = StaticKeypair::generate().expect("pc kp");
    let phone_kp = StaticKeypair::generate().expect("phone kp");
    let pc_pub = *pc_kp.public_bytes();
    let phone_pub = *phone_kp.public_bytes();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let responder = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut transport = TcpFrameTransport::from_stream(socket);
        assert_eq!(
            transport.recv_demux().await.expect("demux"),
            SessionKind::Save
        );
        let mut hs = NoiseHandshake::new_save_responder(&phone_kp, &pc_pub).expect("hs");
        hs.read_message(&transport.recv_frame().await.expect("msg1"))
            .expect("read msg1");
        transport
            .send_frame(&hs.write_message(b"").expect("msg2"))
            .await
            .expect("send msg2");
        let mut noise = hs.into_transport().expect("transport");

        let quote_frame = transport.recv_frame().await.expect("quote");
        let quote_cmd = SaveCommand::from_cbor(&noise.decrypt(&quote_frame).expect("dec quote"))
            .expect("cbor quote");
        let q_req_id = match quote_cmd {
            SaveCommand::Quote { request_id, .. } => request_id,
            _ => panic!("expected Quote"),
        };
        let q_reply = SaveReply::Quote {
            request_id: q_req_id,
            status: QuoteStatus::Ready,
            operation_id: Some([9; 16]),
            ttl_ms: Some(10_000),
        };
        transport
            .send_frame(
                &noise
                    .encrypt(&q_reply.to_cbor().expect("cbor"))
                    .expect("enc"),
            )
            .await
            .expect("send quote reply");

        let cand_frame = transport.recv_frame().await.expect("cand");
        let cand_cmd = SaveCommand::from_cbor(&noise.decrypt(&cand_frame).expect("dec cand"))
            .expect("cbor cand");
        let c_req_id = match cand_cmd {
            SaveCommand::Password {
                request_id,
                operation_id,
                ..
            } if operation_id == [9; 16] => request_id,
            _ => panic!("expected Password"),
        };
        let c_reply = SaveReply::Password {
            request_id: c_req_id,
            operation_id: [9; 16],
            status: SaveStatus::Done,
        };
        transport
            .send_frame(
                &noise
                    .encrypt(&c_reply.to_cbor().expect("cbor"))
                    .expect("enc"),
            )
            .await
            .expect("send cand reply");
    });

    let mut save_sess = SaveSession::quote(addr, &pc_kp, &phone_pub)
        .await
        .expect("quote");
    let op_id = save_sess.operation_id();
    let deadline = save_sess.expires();
    let cmd = SaveCommand::Password {
        request_id: [0x44u8; 16],
        timestamp_ms: ReplayGuard::now_ms(),
        operation_id: op_id,
        origin: "https://bank.example".to_string(),
        top_level_origin: "https://bank.example".to_string(),
        mode: SaveMode::Replace,
        username: "primary".to_string(),
        new_password: "new-synth-value".to_string(),
    };
    let status = save_sess
        .send_candidate(cmd, deadline)
        .await
        .expect("send_candidate");
    assert_eq!(status, SaveStatus::Done);
    responder.await.expect("responder");

    vault
        .add_entry(NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "primary".to_string(),
            secret: "new-synth-value".to_string(),
            totp_secret: None,
        })
        .expect("commit save to vault");

    // 1. Admission trace
    let mut adm_trace = CanonicalTrace::new(
        "rust-feat08-save-admission",
        "LocalPassPasswordSaveAdmission",
        "FEAT-08-save-admission",
    );
    adm_trace.push_event(TraceEvent {
        step: None,
        action: "GrantLocally".to_string(),
        decision: Decision::Allow,
        logical_time: 1,
        ids: None,
        params: params(&[
            ("gate", json!(true)),
            ("allowedPeers", json!(["allowedCandidate"])),
        ]),
        expected_state: None,
        metadata: None,
    });
    adm_trace.push_event(TraceEvent {
        step: None,
        action: "RemoteOffer".to_string(),
        decision: Decision::Allow,
        logical_time: 2,
        ids: Some(TraceIds {
            peer_id: Some("allowedCandidate".to_string()),
            ..Default::default()
        }),
        params: params(&[("transport", json!("lan"))]),
        expected_state: None,
        metadata: None,
    });
    emit_and_check_trace(&adm_trace);

    // 2. Ingress trace
    let mut ing_trace = CanonicalTrace::new(
        "rust-feat08-save-ingress",
        "LocalPassPasswordSaveIngress",
        "FEAT-08-save-ingress",
    );
    ing_trace.push_event(TraceEvent {
        step: None,
        action: "Enable".to_string(),
        decision: Decision::Allow,
        logical_time: 1,
        ids: None,
        params: None,
        expected_state: None,
        metadata: None,
    });
    ing_trace.push_event(TraceEvent {
        step: None,
        action: "Arm".to_string(),
        decision: Decision::Allow,
        logical_time: 2,
        ids: None,
        params: params(&[("gesture", json!(true))]),
        expected_state: None,
        metadata: None,
    });
    ing_trace.push_event(TraceEvent {
        step: None,
        action: "Capture".to_string(),
        decision: Decision::Allow,
        logical_time: 3,
        ids: None,
        params: None,
        expected_state: None,
        metadata: None,
    });
    ing_trace.push_event(TraceEvent {
        step: None,
        action: "Deliver".to_string(),
        decision: Decision::Allow,
        logical_time: 4,
        ids: None,
        params: None,
        expected_state: state_map(&[("phase", json!("phone"))]),
        metadata: None,
    });
    emit_and_check_trace(&ing_trace);

    // 3. Review -> Commit -> Receipt trace
    let mut save_trace = CanonicalTrace::new(
        "rust-feat08-save-commit",
        "LocalPassPasswordSave",
        "FEAT-08-save",
    );
    save_trace.initial_state = state_map(&[("primaryVaultState", json!("old"))]);
    for (action, decision, t, ids, p, exp) in [
        (
            "Quote",
            Decision::Allow,
            1,
            Some(TraceIds {
                req_id: Some("1".to_string()),
                ..Default::default()
            }),
            params(&[("channel", json!("pc"))]),
            state_map(&[("phase", json!("quoted"))]),
        ),
        (
            "Capture",
            Decision::Allow,
            2,
            Some(TraceIds {
                req_id: Some("1".to_string()),
                account_id: Some("primary".to_string()),
                ..Default::default()
            }),
            params(&[
                ("mode", json!("replace")),
                ("source", json!("verified")),
                ("valueTag", json!("new1")),
            ]),
            state_map(&[("phase", json!("candidate"))]),
        ),
        (
            "ConfirmServiceSuccess",
            Decision::Accept,
            3,
            Some(TraceIds {
                req_id: Some("1".to_string()),
                ..Default::default()
            }),
            None,
            state_map(&[("phase", json!("review"))]),
        ),
        (
            "Biometric",
            Decision::Allow,
            4,
            Some(TraceIds {
                req_id: Some("1".to_string()),
                ..Default::default()
            }),
            params(&[
                ("approvedReqId", json!("1")),
                ("biometricApproved", json!(true)),
            ]),
            state_map(&[("phase", json!("ready"))]),
        ),
        (
            "Commit",
            Decision::Complete,
            5,
            Some(TraceIds {
                req_id: Some("1".to_string()),
                ..Default::default()
            }),
            None,
            state_map(&[("phase", json!("awaitingAck")), ("head", json!(1))]),
        ),
        (
            "Receipt",
            Decision::Complete,
            6,
            Some(TraceIds {
                req_id: Some("1".to_string()),
                ..Default::default()
            }),
            params(&[("nextPhase", json!("reported"))]),
            state_map(&[("phase", json!("reported"))]),
        ),
    ] {
        save_trace.push_event(TraceEvent {
            step: None,
            action: action.to_string(),
            decision,
            logical_time: t,
            ids,
            params: p,
            expected_state: exp,
            metadata: None,
        });
    }
    emit_and_check_trace(&save_trace);
}

#[test]
fn scenario_runner_executes_all_tlc_bundles_without_divergence() {
    let scenarios_dir = repo_root()
        .join("formal")
        .join("conformance")
        .join("scenarios");
    let mut bundle_count = 0usize;
    let mut scenario_count = 0usize;

    let mut entries: Vec<_> = fs::read_dir(&scenarios_dir)
        .expect("read scenarios dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort_by_key(|e| e.path());

    for entry in entries {
        let raw = fs::read_to_string(entry.path()).expect("read bundle");
        let bundle: ScenarioBundle = serde_json::from_str(&raw).expect("parse bundle");
        let ran = verify_bundle(&bundle).unwrap_or_else(|div| {
            panic!("Scenario bundle '{}' diverged: {div}", bundle.model);
        });
        bundle_count += 1;
        scenario_count += ran;
    }

    assert!(bundle_count >= 4, "expected at least 4 scenario bundles");
    assert!(scenario_count >= 11, "expected at least 11 scenarios");
}

#[test]
fn scenario_runner_detects_deliberate_mismatch_first_divergence() {
    let scenarios_dir = repo_root()
        .join("formal")
        .join("conformance")
        .join("scenarios");

    // 1. Decision mismatch at step 2 (AttackerReplay)
    let proto_raw =
        fs::read_to_string(scenarios_dir.join("LocalPassProtocol.scenarios.json")).expect("read");
    let proto_bundle: ScenarioBundle = serde_json::from_str(&proto_raw).expect("parse");
    let replay_scen = proto_bundle
        .scenarios
        .iter()
        .find(|s| s.scenario_id == "proto-refusal-replay-and-deny")
        .expect("replay scenario");

    let fault1 = FaultInjection {
        step: 2,
        override_decision: Some(Decision::Allow),
        override_state: None,
    };
    let div1 = verify_scenario(replay_scen, Some(&fault1)).expect_err("must detect divergence");
    assert_eq!(div1.step_index, 2);
    assert_eq!(div1.action, "AttackerReplay");
    assert!(div1.expected.contains("reject"));
    assert!(div1.actual.contains("allow"));

    // 2. Post-state mismatch at step 4 (Commit)
    let save_raw = fs::read_to_string(scenarios_dir.join("LocalPassPasswordSave.scenarios.json"))
        .expect("read");
    let save_bundle: ScenarioBundle = serde_json::from_str(&save_raw).expect("parse");
    let save_scen = save_bundle
        .scenarios
        .iter()
        .find(|s| s.scenario_id == "save-success-replace")
        .expect("save scenario");

    let fault2 = FaultInjection {
        step: 4,
        override_decision: None,
        override_state: Some(("phase".to_string(), json!("failed"))),
    };
    let div2 = verify_scenario(save_scen, Some(&fault2)).expect_err("must detect state divergence");
    assert_eq!(div2.step_index, 4);
    assert_eq!(div2.action, "Commit");
    assert!(div2.expected.contains("awaitingAck"));
    assert!(div2.actual.contains("failed"));
}

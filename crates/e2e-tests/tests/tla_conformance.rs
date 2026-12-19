//! Bidirectional TLA+ conformance tests for Rust crates:
//! - Direction 1: Execute real Rust flows (FEAT-01..06, FEAT-08, FEAT-09), capture live
//!   transitions via feature-gated observers (`TraceRecorder`), project them into canonical
//!   synthetic-ID traces (schemaVersion "1.0.0"), and validate via `trace-checker.mjs`.
//! - Direction 2: Execute TLC-verified scenario bundles from `formal/conformance/scenarios/`
//!   against the real-runtime Rust scenario runner, plus deliberate fault/mutation tests
//!   for both Direction 1 (`TraceRecorder` mutators) and Direction 2 (`RunnerMutation`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use localpass_core::conformance_trace::{FillRejectReason, RuntimeTransition};
use localpass_core::password_gen::{generate_password, validate_password_policy, PasswordPolicy};
use localpass_core::save::{SaveCommand, SaveMode, SaveStatus};
use localpass_core::{
    encode_frame, validate_frame_len, BleChunkCodec, Credential, FillAction, FillRequest,
    FillResponse, FillStatus, NoiseHandshake, OriginValidator, PairingQrPayload, ReplayGuard,
    SessionKind, StaticKeypair, MAX_CREDENTIAL_TTL_MS,
};
use localpass_e2e_tests::observer::{
    project_autofill_trace, project_backup_trace, project_origin_replay_trace,
    project_pairing_trace, project_password_gen_flow_trace, project_protocol_trace,
    project_save_admission_trace, project_save_commit_trace, project_save_ingress_trace,
    project_transport_trace, project_vault_trace, ObserverMutator, TraceRecorder,
};
use localpass_e2e_tests::scenario_exec::{
    verify_bundle, verify_bundle_with_mutation, verify_scenario, FaultInjection, RunnerMutation,
};
use localpass_e2e_tests::trace::{CanonicalTrace, Decision, ScenarioBundle};
use localpass_pc_helper::error::HelperError;
use localpass_pc_helper::fill::{
    execute_fill, execute_fill_with_timeout, finalize_approved_outcome, FillParams,
};
use localpass_pc_helper::native_messaging::NativeRequest;
use localpass_pc_helper::save::SaveSession;
use localpass_pc_helper::service::{PairingMode, PcHelperService};
use localpass_phone_sim::approval_ui::{ApprovalDecision, ApprovalSelection};
use localpass_phone_sim::pair::pair_with_pc;
use localpass_phone_sim::server::{start_phone_server, RunningPhoneServer, ServeConfig};
use localpass_phone_sim::state::PhoneState;
use localpass_transport::{EndpointResolver, ReliableFrameTransport, TcpFrameTransport};
use localpass_vault::{
    HistoryValue, LocalSoftwareKeyWrapper, NewVaultEntry, OfflineBackup, PasswordHistory,
    RecoveryKey, Vault,
};
use serde_json::{json, Value};
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn run_trace_checker(trace: &CanonicalTrace) -> (bool, Value) {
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
    let report: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse trace-checker JSON for '{}' (exit={}): {e}\nstdout: {stdout}\nstderr: {stderr}",
            trace.trace_id, output.status
        )
    });
    let ok = output.status.success() && report["ok"].as_bool() == Some(true);
    (ok, report)
}

fn emit_and_check_trace(trace: &CanonicalTrace) {
    let (ok, report) = run_trace_checker(trace);
    assert!(
        ok,
        "trace '{}' ({}) failed conformance check: {}",
        trace.trace_id, trace.model, report
    );
}

fn assert_trace_rejected(trace: &CanonicalTrace, label: &str) {
    let (ok, report) = run_trace_checker(trace);
    assert!(
        !ok,
        "expected mutated trace '{label}' ({}) to be rejected by trace-checker.mjs, but it passed: {report}",
        trace.model
    );
    assert_eq!(
        report["ok"].as_bool(),
        Some(false),
        "mutated trace '{label}' must report ok=false: {report}"
    );
    assert_eq!(
        report["phase"].as_str(),
        Some("tlc"),
        "mutated trace '{label}' must fail at TLC phase (not schema/hygiene): {report}"
    );
    assert!(
        report["divergingStep"].is_number(),
        "mutated trace '{label}' must report numeric divergingStep: {report}"
    );
}

struct PairedHarness {
    _pc_dir: TempDir,
    _phone_dir: TempDir,
    pc_svc: PcHelperService,
    pc_kp: StaticKeypair,
    phone_pub: [u8; 32],
    server: RunningPhoneServer,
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
        server,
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

async fn wait_for_queue_item(server: &RunningPhoneServer) -> String {
    let queue = server.approval_queue().expect("interactive ApprovalQueue");
    for _ in 0..200 {
        if let Some(item) = queue.list().await.first() {
            return item.id.clone();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for ApprovalQueue item");
}

#[tokio::test]
async fn pilot_feat02_autofill_approval_and_delivery_traces() {
    let recorder = TraceRecorder::start_async().await;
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
    let _ = recorder.take();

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

    let transitions = recorder.take();
    drop(recorder);

    let proto_trace = project_protocol_trace(
        "rust-feat02-proto-approval",
        "FEAT-02-autofill",
        &transitions,
    );
    emit_and_check_trace(&proto_trace);

    let af_trace = project_autofill_trace(
        "rust-feat02-autofill-delivery",
        "FEAT-02-autofill",
        &transitions,
    );
    emit_and_check_trace(&af_trace);

    harness.server.abort();
}

#[tokio::test]
async fn pilot_feat02_timeout_cancellation_target_change_and_ttl_discard() {
    // 1. Timeout trace: drive real execute_fill_with_timeout against an interactive phone server.
    let recorder = TraceRecorder::start_async().await;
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
    let _ = recorder.take();

    let validator = OriginValidator::new(false);
    let canon = validator
        .validate_frame_origins("https://bank.example", "https://bank.example")
        .expect("canonical origin");
    let resolver = EndpointResolver::new();
    let timeout_res = execute_fill_with_timeout(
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
        &resolver,
        Duration::from_millis(120),
    )
    .await;
    assert!(
        matches!(timeout_res, Err(HelperError::FillTimeout)),
        "interactive phone without user approval must time out on PC, got {timeout_res:?}"
    );
    let timeout_transitions = recorder.take();
    if let Some(queue) = interactive_harness.server.approval_queue() {
        for item in queue.list().await {
            queue.cancel(&item.id).await;
        }
    }
    let timeout_trace = project_autofill_trace(
        "rust-feat02-autofill-timeout",
        "FEAT-02-timeout",
        &timeout_transitions,
    );
    emit_and_check_trace(&timeout_trace);

    // 2. Cancellation trace: spawn real execute_fill_with_timeout, wait until admitted, then abort.
    let cancel_store = interactive_harness.pc_svc.store().clone();
    let cancel_endpoint = interactive_harness.endpoint.clone();
    let cancel_handle = tokio::spawn(async move {
        let r = EndpointResolver::new();
        execute_fill_with_timeout(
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
            &r,
            Duration::from_millis(5000),
        )
        .await
    });
    let pending_id = wait_for_queue_item(&interactive_harness.server).await;
    cancel_handle.abort();
    let cancel_join = cancel_handle.await;
    assert!(
        cancel_join.is_err() && cancel_join.unwrap_err().is_cancelled(),
        "in-flight fill must be cancelled before credential delivery"
    );
    if let Some(queue) = interactive_harness.server.approval_queue() {
        queue.cancel(&pending_id).await;
    }
    let cancel_transitions = recorder.take();
    let cancel_trace = project_autofill_trace(
        "rust-feat02-autofill-cancel",
        "FEAT-02-cancel",
        &cancel_transitions,
    );
    emit_and_check_trace(&cancel_trace);
    interactive_harness.server.abort();

    // 3. Target change before delivery -> real execute_fill + OriginValidator mismatch -> DiscardCredential.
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
    let _ = recorder.take();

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
    drop(target_outcome);
    let target_transitions = recorder.take();
    let target_change_trace = project_autofill_trace(
        "rust-feat02-autofill-target-change",
        "FEAT-02-target-change",
        &target_transitions,
    );
    emit_and_check_trace(&target_change_trace);

    // 4. TTL expiry -> real execute_fill + finalize_approved_outcome exceeding max_use_ttl_ms.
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
    let mut cred = Credential {
        username: ttl_outcome.username.clone().unwrap_or_default(),
        secret: ttl_outcome.secret.clone().unwrap_or_default(),
        max_use_ttl_ms: ttl_ms,
    };
    let expired = finalize_approved_outcome(
        &mut cred,
        ttl_outcome.origin.clone(),
        u128::from(ttl_ms) + 1,
        ttl_outcome.received_at_ms.unwrap_or(0),
        ttl_outcome.received_at_ms.unwrap_or(0),
    )
    .expect("finalize expired credential");
    assert_eq!(expired.status, FillStatus::Expired);
    let ttl_transitions = recorder.take();
    drop(recorder);
    let ttl_discard_trace = project_autofill_trace(
        "rust-feat02-autofill-ttl-discard",
        "FEAT-02-ttl-discard",
        &ttl_transitions,
    );
    emit_and_check_trace(&ttl_discard_trace);
    approved_harness.server.abort();
}

#[tokio::test]
async fn pilot_feat03_origin_mismatch_and_replay_rejection() {
    let entries = vec![NewVaultEntry {
        origin: "https://bank.example".to_string(),
        allow_subdomains: false,
        username: "acct1-user".to_string(),
        secret: "synth-val-1".to_string(),
        totp_secret: None,
    }];
    let recorder = TraceRecorder::start_async().await;
    let harness = setup_paired_harness(entries.clone(), false, false).await;
    let _ = recorder.take();

    // Cross-origin validation checks on OriginValidator.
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

    // 1. Cross-origin FillRequest over real Noise_KK channel -> OriginMismatch.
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

    // 2. Valid request admitted -> denied -> exact replay rejected (matches LocalPassProtocol.tla lastObservedMsg).
    let replay_id = [0x22u8; 16];
    let req_valid = FillRequest::new(
        replay_id,
        ReplayGuard::now_ms(),
        5000,
        "https://bank.example".to_string(),
        "https://bank.example".to_string(),
        FillAction::Login,
    );
    let ep_first = harness.endpoint.clone();
    let kp_first = StaticKeypair::from_bytes(
        *harness.pc_kp.private_bytes(),
        *harness.pc_kp.public_bytes(),
    );
    let phone_pub = harness.phone_pub;
    let req_first = req_valid.clone();
    let first_handle =
        tokio::spawn(
            async move { send_raw_fill(&ep_first, &kp_first, &phone_pub, &req_first).await },
        );

    let approval_id = wait_for_queue_item(&harness.server).await;
    harness
        .server
        .approval_queue()
        .expect("queue")
        .decide(
            &approval_id,
            ApprovalSelection {
                decision: ApprovalDecision::Deny,
                account_id: None,
            },
        )
        .await;
    let resp1 = first_handle.await.expect("first join").expect("first resp");
    assert_eq!(resp1.status, FillStatus::Denied);

    let resp2 = send_raw_fill(
        &harness.endpoint,
        &harness.pc_kp,
        &harness.phone_pub,
        &req_valid,
    )
    .await
    .expect("replay resp");
    assert_eq!(resp2.status, FillStatus::Expired);

    // 3. Second valid fill admitted -> concurrent fill denied -> second denied.
    let req_second = FillRequest::new(
        [0x24u8; 16],
        ReplayGuard::now_ms(),
        5000,
        "https://bank.example".to_string(),
        "https://bank.example".to_string(),
        FillAction::Login,
    );
    let ep_second = harness.endpoint.clone();
    let kp_second = StaticKeypair::from_bytes(
        *harness.pc_kp.private_bytes(),
        *harness.pc_kp.public_bytes(),
    );
    let second_handle = tokio::spawn(async move {
        send_raw_fill(&ep_second, &kp_second, &phone_pub, &req_second).await
    });
    let approval_id_2 = wait_for_queue_item(&harness.server).await;

    let req_concurrent = FillRequest::new(
        [0x23u8; 16],
        ReplayGuard::now_ms(),
        5000,
        "https://bank.example".to_string(),
        "https://bank.example".to_string(),
        FillAction::Login,
    );
    let resp_concurrent = send_raw_fill(
        &harness.endpoint,
        &harness.pc_kp,
        &harness.phone_pub,
        &req_concurrent,
    )
    .await
    .expect("concurrent resp");
    assert_eq!(resp_concurrent.status, FillStatus::Denied);

    harness
        .server
        .approval_queue()
        .expect("queue")
        .decide(
            &approval_id_2,
            ApprovalSelection {
                decision: ApprovalDecision::Deny,
                account_id: None,
            },
        )
        .await;
    let resp_second = second_handle
        .await
        .expect("second join")
        .expect("second resp");
    assert_eq!(resp_second.status, FillStatus::Denied);

    let proto_transitions = recorder.take();
    assert!(
        proto_transitions
            .iter()
            .any(|t| matches!(t, RuntimeTransition::PhoneConcurrentFillDenied { .. })),
        "expected live PhoneConcurrentFillDenied transition"
    );
    let proto_trace = project_protocol_trace(
        "rust-feat03-proto-replay",
        "FEAT-03-replay",
        &proto_transitions,
    );
    emit_and_check_trace(&proto_trace);
    harness.server.abort();

    // 4. Auto-approve server for LocalPassOriginReplay (admit -> approve -> replay reject).
    let auto_harness = setup_paired_harness(entries, true, false).await;
    let _ = recorder.take();
    let or_req = FillRequest::new(
        [0x33u8; 16],
        ReplayGuard::now_ms(),
        5000,
        "https://bank.example".to_string(),
        "https://bank.example".to_string(),
        FillAction::Login,
    );
    let r_ok = send_raw_fill(
        &auto_harness.endpoint,
        &auto_harness.pc_kp,
        &auto_harness.phone_pub,
        &or_req,
    )
    .await
    .expect("or ok");
    assert_eq!(r_ok.status, FillStatus::Approved);
    let r_replay = send_raw_fill(
        &auto_harness.endpoint,
        &auto_harness.pc_kp,
        &auto_harness.phone_pub,
        &or_req,
    )
    .await
    .expect("or replay");
    assert_eq!(r_replay.status, FillStatus::Expired);

    let or_transitions = recorder.take();
    drop(recorder);
    let or_trace = project_origin_replay_trace(
        "rust-feat03-origin-replay",
        "FEAT-03-origin-replay",
        &or_transitions,
    );
    emit_and_check_trace(&or_trace);
    auto_harness.server.abort();
}

#[tokio::test]
async fn feat01_pairing_traces_conform() {
    // Exercise real PairingQrPayload expiry checks.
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

    let recorder = TraceRecorder::start_async().await;
    let pc_dir = TempDir::new().expect("pc tempdir");
    let phone_dir = TempDir::new().expect("phone tempdir");
    let pc_svc = PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess)
        .expect("open PcHelperService");
    let mut phone_state =
        PhoneState::init(phone_dir.path(), Some("Phone-Pair-Synth".to_string())).expect("init");
    {
        let mut vault = phone_state.open_unlocked_vault().expect("open vault");
        vault
            .add_entry(NewVaultEntry {
                origin: "https://bank.example".to_string(),
                allow_subdomains: false,
                username: "acct1-user".to_string(),
                secret: "synth-val-1".to_string(),
                totp_secret: None,
            })
            .expect("seed");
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
    pair_res.expect("pair_with_pc");
    let wait = pc_svc
        .handle_request(NativeRequest::WaitPair {
            timeout_ms: Some(3000),
        })
        .await;
    assert_eq!(wait.data["paired"], true);

    let phone_id = {
        let guard = pc_svc.store().lock().await;
        guard.resolve_device(None).expect("device").phone_id.clone()
    };
    let server = start_phone_server(
        phone_state,
        ServeConfig {
            bind_addr: "127.0.0.1:0".parse().expect("bind"),
            ui_bind_addr: "127.0.0.1:0".parse().expect("ui bind"),
            enable_mdns: false,
            allow_dev_localhost: false,
            auto_approve: true,
            auto_deny: false,
        },
    )
    .await
    .expect("start phone server");
    let endpoint = server.listen_addr.to_string();
    let outcome = execute_fill(
        pc_svc.store(),
        FillParams {
            origin: "https://bank.example",
            top_level_origin: "https://bank.example",
            action: "login",
            phone_id: None,
            explicit_endpoint: Some(&endpoint),
            timeout_ms: Some(5000),
            allow_dev_localhost: false,
        },
    )
    .await
    .expect("execute_fill after pair");
    assert_eq!(outcome.status, FillStatus::Approved);

    let removed = pc_svc
        .handle_request(NativeRequest::RemoveDevice { phone_id })
        .await;
    assert!(removed.ok);

    let transitions = recorder.take();
    drop(recorder);
    server.abort();

    let trace = project_pairing_trace(
        "rust-feat01-pairing-success-unpair",
        "FEAT-01-pairing",
        &transitions,
    );
    emit_and_check_trace(&trace);
}

#[tokio::test]
async fn feat04_05_06_vault_backup_transport_traces_conform() {
    let recorder = TraceRecorder::start_async().await;
    let dir = TempDir::new().expect("tempdir");
    let wrapper = LocalSoftwareKeyWrapper::from_or_create_key_file(dir.path().join("kek.key"))
        .expect("wrapper");
    let vault_path = dir.path().join("vault.dat");
    let _ = Vault::init(&vault_path, &wrapper).expect("init vault");
    let _ = recorder.take();

    // FEAT-04: Vault lifecycle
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
    vault.lock();
    let vault_transitions = recorder.take();
    let vault_trace = project_vault_trace(
        "rust-feat04-vault-lifecycle",
        "FEAT-04-vault",
        &vault_transitions,
    );
    emit_and_check_trace(&vault_trace);

    // FEAT-05: Backup (LPBK)
    let mut vault = Vault::open_locked(&vault_path).expect("open vault");
    vault.unlock(&wrapper).expect("unlock vault");
    let rk = RecoveryKey::generate();
    let snapshot = vault.export_snapshot().expect("export snapshot");
    let raw_backup = OfflineBackup::export(&snapshot, &rk, None).expect("export backup");
    let restored_snap = OfflineBackup::restore(&raw_backup, &rk, None).expect("restore backup");
    let restored_path = dir.path().join("restored.vault");
    let mut restored = Vault::init(&restored_path, &wrapper).expect("init restored");
    restored
        .restore_snapshot(restored_snap)
        .expect("restore snapshot");
    let backup_transitions = recorder.take();
    let backup_trace = project_backup_trace(
        "rust-feat05-backup-restore",
        "FEAT-05-backup",
        &backup_transitions,
    );
    emit_and_check_trace(&backup_trace);

    // FEAT-06: Transport + BLE reassembly
    let harness = setup_paired_harness(
        vec![NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "user-synth".to_string(),
            secret: "synth-val-1".to_string(),
            totp_secret: None,
        }],
        true,
        false,
    )
    .await;
    let _ = recorder.take();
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
    .expect("execute_fill for transport trace");
    assert_eq!(outcome.status, FillStatus::Approved);
    assert!(validate_frame_len(64).is_ok());
    let encoded = encode_frame(b"hello").expect("encode_frame");
    assert!(!encoded.is_empty());
    let mut ble = BleChunkCodec::new(20).expect("ble");
    let ble_payload = b"multi-chunk-ble-frame-test";
    let chunks = ble.encode_frame(ble_payload).expect("ble encode");
    assert!(
        chunks.len() >= 2,
        "expected multi-chunk BLE frame at MTU 20, got {} chunk(s)",
        chunks.len()
    );
    let mut completed = None;
    for (idx, chunk) in chunks.iter().enumerate() {
        let out = ble.push_chunk(chunk).expect("push chunk");
        if idx + 1 < chunks.len() {
            assert!(out.is_none(), "intermediate chunk must not complete frame");
        } else {
            completed = out;
        }
    }
    assert_eq!(completed.as_deref(), Some(ble_payload.as_slice()));
    ble.reset();
    let transport_transitions = recorder.take();
    drop(recorder);
    harness.server.abort();

    let transport_trace = project_transport_trace(
        "rust-feat06-transport-ble",
        "FEAT-06-transport",
        &transport_transitions,
    );
    emit_and_check_trace(&transport_trace);
}

async fn http_ui_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    csrf: &str,
) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect ui");
    let req = if method == "POST" {
        format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nX-LocalPass-Csrf: {csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    } else {
        format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    };
    stream.write_all(req.as_bytes()).await.expect("write ui");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read ui");
    let text = String::from_utf8_lossy(&buf);
    text.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

#[tokio::test]
async fn feat08_password_save_cross_model_traces_conform() {
    let recorder = TraceRecorder::start_async().await;
    let phone_dir = TempDir::new().expect("tempdir");
    let mut phone_state = PhoneState::init(phone_dir.path(), Some("Phone-Save-Synth".to_string()))
        .expect("init phone");
    let allowed_kp = StaticKeypair::generate().expect("allowed pc kp");
    let other_kp = StaticKeypair::generate().expect("other pc kp");
    let allowed_pub = *allowed_kp.public_bytes();
    let other_pub = *other_kp.public_bytes();
    let phone_pub = *phone_state.keypair().public_bytes();

    phone_state
        .upsert_pc("pc-allowed".into(), "Allowed-PC".into(), &allowed_pub)
        .expect("upsert allowed pc");
    phone_state
        .upsert_pc("pc-other".into(), "Other-PC".into(), &other_pub)
        .expect("upsert other pc");
    {
        let mut vault = phone_state.open_unlocked_vault().expect("open vault");
        vault
            .add_entry(NewVaultEntry {
                origin: "https://bank.example".to_string(),
                allow_subdomains: false,
                username: "primary".to_string(),
                secret: "old-synth".to_string(),
                totp_secret: None,
            })
            .expect("seed vault");
    }

    assert!(!phone_state.remote_save_enabled());
    assert!(!phone_state.is_save_authorized(&allowed_pub));
    assert!(!phone_state.is_save_authorized(&other_pub));

    let server = start_phone_server(
        phone_state,
        ServeConfig {
            bind_addr: "127.0.0.1:0".parse().expect("bind"),
            ui_bind_addr: "127.0.0.1:0".parse().expect("ui bind"),
            enable_mdns: false,
            allow_dev_localhost: false,
            auto_approve: false,
            auto_deny: false,
        },
    )
    .await
    .expect("start phone server");
    let addr = server.listen_addr;
    let ui_addr = server.ui_addr.expect("ui addr");
    let _ = recorder.take();

    let mut offer_peers: Vec<&str> = Vec::new();

    // Default disabled: quote from allowedCandidate is rejected before reading save frames.
    assert!(SaveSession::quote(addr, &allowed_kp, &phone_pub)
        .await
        .is_err());
    offer_peers.push("allowedCandidate");

    // Explicit opt-in for pc-allowed only.
    server
        .set_remote_save_enabled(true)
        .await
        .expect("enable global save");
    assert!(server
        .set_peer_save_enabled("pc-allowed", true)
        .await
        .expect("enable pc-allowed"));

    // Unselected paired peer pc-other is still rejected.
    assert!(SaveSession::quote(addr, &other_kp, &phone_pub)
        .await
        .is_err());
    offer_peers.push("otherPaired");

    // Authorized peer pc-allowed quotes and submits Op 1.
    let mut save_sess1 = SaveSession::quote(addr, &allowed_kp, &phone_pub)
        .await
        .expect("quote op 1");
    offer_peers.push("allowedCandidate");

    let op1_id = save_sess1.operation_id();
    let deadline1 = save_sess1.expires();
    let cmd1 = SaveCommand::Password {
        request_id: [0x44u8; 16],
        timestamp_ms: ReplayGuard::now_ms(),
        operation_id: op1_id,
        origin: "https://bank.example".to_string(),
        top_level_origin: "https://bank.example".to_string(),
        mode: SaveMode::Replace,
        username: "primary".to_string(),
        new_password: "new-synth-value".to_string(),
    };
    let status1 = save_sess1
        .send_candidate(cmd1, deadline1)
        .await
        .expect("send_candidate op 1");
    assert_eq!(status1, SaveStatus::Pending);

    // Approve Op 1 via real HTTP Approval Gate UI -> DONE in real Vault.
    let html = http_ui_request(ui_addr, "GET", "/", "", "").await;
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .expect("csrf")
        .split('"')
        .next()
        .expect("csrf value");
    let pending_json = http_ui_request(ui_addr, "GET", "/api/pending", "", "").await;
    let pending_items: Value = serde_json::from_str(&pending_json).expect("pending json");
    let approval_id = pending_items[0]["id"]
        .as_str()
        .expect("approval id")
        .to_string();
    let decide_body = json!({ "id": approval_id, "decision": "approve" }).to_string();
    let decide_resp = http_ui_request(ui_addr, "POST", "/api/decide", &decide_body, csrf).await;
    assert!(decide_resp.contains("true"));

    let mut polled_status = SaveStatus::Pending;
    for _ in 0..20 {
        polled_status = save_sess1.status().await.expect("status op 1");
        if polled_status != SaveStatus::Pending {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(polled_status, SaveStatus::Done);
    drop(save_sess1);

    {
        let guard = server.state().lock().await;
        assert_eq!(guard.vault_generation(), 1);
        let vault = guard.open_unlocked_vault().expect("open vault");
        let entries = vault.list_entries().expect("list entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].secret, "new-synth-value");
        assert_eq!(
            entries[0]
                .password_history
                .pinned
                .as_ref()
                .map(|h| h.password.as_str()),
            Some("old-synth")
        );
    }

    // Op 2: start a second interactive save ("second" / Create), then revoke peer mid-flight.
    let mut save_sess2 = SaveSession::quote(addr, &allowed_kp, &phone_pub)
        .await
        .expect("quote op 2");
    offer_peers.push("allowedCandidate");
    let op2_id = save_sess2.operation_id();
    let deadline2 = save_sess2.expires();
    let cmd2 = SaveCommand::Password {
        request_id: [0x45u8; 16],
        timestamp_ms: ReplayGuard::now_ms(),
        operation_id: op2_id,
        origin: "https://bank.example".to_string(),
        top_level_origin: "https://bank.example".to_string(),
        mode: SaveMode::Create,
        username: "second".to_string(),
        new_password: "revoked-synth-value".to_string(),
    };
    let status2 = save_sess2
        .send_candidate(cmd2, deadline2)
        .await
        .expect("send_candidate op 2");
    assert_eq!(status2, SaveStatus::Pending);
    drop(save_sess2);

    // Revoke peer -> immediately purges SaveCoordinator & ApprovalQueue UI.
    assert!(server
        .set_peer_save_enabled("pc-allowed", false)
        .await
        .expect("revoke pc-allowed"));
    {
        let coord = server.save_coordinator().lock().await;
        assert_eq!(coord.quote_count(), 0);
        assert_eq!(coord.pending_count(), 0);
        assert_eq!(coord.receipt_count(), 0);
    }
    let ui_after_revoke: Value =
        serde_json::from_str(&http_ui_request(ui_addr, "GET", "/api/pending", "", "").await)
            .expect("pending after revoke");
    assert!(ui_after_revoke.as_array().expect("arr").is_empty());
    assert!(SaveSession::quote(addr, &allowed_kp, &phone_pub)
        .await
        .is_err());
    offer_peers.push("allowedCandidate");

    // Revoke global gate -> remains rejected.
    server
        .set_remote_save_enabled(false)
        .await
        .expect("disable global save");
    assert!(SaveSession::quote(addr, &allowed_kp, &phone_pub)
        .await
        .is_err());
    offer_peers.push("allowedCandidate");

    let transitions = recorder.take();
    drop(recorder);

    let adm_trace = project_save_admission_trace(
        "rust-feat08-save-admission",
        "FEAT-08-save-admission",
        &offer_peers,
        &transitions,
    );
    emit_and_check_trace(&adm_trace);

    let ing_trace = project_save_ingress_trace(
        "rust-feat08-save-ingress",
        "FEAT-08-save-ingress",
        &transitions,
    );
    emit_and_check_trace(&ing_trace);

    let save_trace =
        project_save_commit_trace("rust-feat08-save-commit", "FEAT-08-save", &transitions);
    emit_and_check_trace(&save_trace);

    // Vault was never modified by revoked Op 2.
    {
        let guard = server.state().lock().await;
        assert_eq!(guard.vault_generation(), 1);
        let vault = guard.open_unlocked_vault().expect("open vault");
        assert_eq!(vault.list_entries().expect("list").len(), 1);
    }
    server.abort();
}

#[test]
fn feat09_password_generation_traces_conform() {
    let recorder = TraceRecorder::start_blocking();

    let weak_policy = PasswordPolicy {
        length: 8,
        ..Default::default()
    };
    assert!(validate_password_policy(&weak_policy).is_err());

    let generated = generate_password(&PasswordPolicy::default()).expect("generate_password");

    let history = PasswordHistory {
        pinned: Some(HistoryValue {
            password: "pinned-synth-value".to_string(),
            replaced_at: 1,
        }),
        recent: vec![HistoryValue {
            password: "older-synth-value".to_string(),
            replaced_at: 2,
        }],
    };
    let displaced = history
        .displace_strict("prior-synth-value", &generated, 10)
        .expect("displace_strict");
    assert!(displaced.is_some());

    let dir = TempDir::new().expect("tempdir");
    let wrapper = LocalSoftwareKeyWrapper::from_or_create_key_file(dir.path().join("kek.key"))
        .expect("wrapper");
    let mut vault = Vault::init(dir.path().join("vault.dat"), &wrapper).expect("init vault");
    vault
        .add_entry(NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "acct1-user".to_string(),
            secret: generated.to_string(),
            totp_secret: None,
        })
        .expect("add generated entry");

    let transitions = recorder.take();
    drop(recorder);

    assert!(transitions.iter().any(|t| matches!(
        t,
        RuntimeTransition::PasswordPolicyEvaluated { valid: false, .. }
    )));
    assert!(transitions
        .iter()
        .any(|t| matches!(t, RuntimeTransition::PasswordGenerated { .. })));
    assert!(transitions.iter().any(|t| matches!(
        t,
        RuntimeTransition::PasswordHistoryDisplaced {
            strict: true,
            ok: true,
            ..
        }
    )));

    let trace = project_password_gen_flow_trace(
        "rust-feat09-password-gen-flow",
        "FEAT-09-password-gen",
        &transitions,
    );
    emit_and_check_trace(&trace);
}

#[tokio::test]
async fn direction1_mutated_live_transitions_rejected_by_trace_checker() {
    // 1. LocalPassProtocol: mutate PhoneFillRejected(ReplayOrSkew) -> PhoneFillAdmitted (re-admitting replayed reqId).
    {
        let mutator: ObserverMutator = Arc::new(|ev| match ev {
            RuntimeTransition::PhoneFillRejected {
                req_tag,
                reason: FillRejectReason::ReplayOrSkew,
                origin_tag,
                top_origin_tag,
            } => RuntimeTransition::PhoneFillAdmitted {
                req_tag: *req_tag,
                action: localpass_core::conformance_trace::FillActionTag::Login,
                origin_tag: origin_tag.clone(),
                top_origin_tag: top_origin_tag.clone(),
                idn_warning: false,
            },
            other => other.clone(),
        });
        let recorder = TraceRecorder::start_async_with_mutator(Some(mutator)).await;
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
        let _ = recorder.take();
        let req = FillRequest::new(
            [0x61u8; 16],
            ReplayGuard::now_ms(),
            5000,
            "https://bank.example".to_string(),
            "https://bank.example".to_string(),
            FillAction::Login,
        );
        let _ = send_raw_fill(&harness.endpoint, &harness.pc_kp, &harness.phone_pub, &req)
            .await
            .expect("first fill");
        let _ = send_raw_fill(&harness.endpoint, &harness.pc_kp, &harness.phone_pub, &req)
            .await
            .expect("replay fill");
        let transitions = recorder.take();
        drop(recorder);
        harness.server.abort();

        let trace =
            project_protocol_trace("rust-mut-proto-replay", "FEAT-03-mutation", &transitions);
        assert_trace_rejected(&trace, "protocol replay admitted");
    }

    // 2. LocalPassPairing: mutate PcPairSasDecided { confirmed: true } -> false during real pairing commit.
    {
        let mutator: ObserverMutator = Arc::new(|ev| match ev {
            RuntimeTransition::PcPairSasDecided { confirmed: true } => {
                RuntimeTransition::PcPairSasDecided { confirmed: false }
            }
            other => other.clone(),
        });
        let recorder = TraceRecorder::start_async_with_mutator(Some(mutator)).await;
        let pc_dir = TempDir::new().expect("pc tempdir");
        let phone_dir = TempDir::new().expect("phone tempdir");
        let pc_svc =
            PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess)
                .expect("open PcHelperService");
        let mut phone_state =
            PhoneState::init(phone_dir.path(), Some("Phone-Mut".to_string())).expect("init");
        let start = pc_svc
            .start_pair_cli(Some("127.0.0.1:0".to_string()))
            .await
            .expect("start_pair_cli");
        let confirm = async {
            let _ = pc_svc
                .handle_request(NativeRequest::WaitPair {
                    timeout_ms: Some(5000),
                })
                .await;
            let _ = pc_svc
                .handle_request(NativeRequest::ConfirmPair {
                    session_id: start.session_id.clone(),
                    confirmed: true,
                })
                .await;
        };
        let (pair_res, ()) = tokio::join!(
            pair_with_pc(&mut phone_state, &start.qr_payload, None, |_| Ok(true)),
            confirm
        );
        pair_res.expect("pair_with_pc");
        let _ = pc_svc
            .handle_request(NativeRequest::WaitPair {
                timeout_ms: Some(3000),
            })
            .await;
        let transitions = recorder.take();
        drop(recorder);

        let trace = project_pairing_trace("rust-mut-pair-sas", "FEAT-01-mutation", &transitions);
        assert_trace_rejected(&trace, "pairing commit after rejected SAS");
    }

    // 3. LocalPassVault: mutate VaultUnlocked { ok: true } -> ok: false while writing entry.
    {
        let mutator: ObserverMutator = Arc::new(|ev| match ev {
            RuntimeTransition::VaultUnlocked { ok: true } => {
                RuntimeTransition::VaultUnlocked { ok: false }
            }
            other => other.clone(),
        });
        let recorder = TraceRecorder::start_async_with_mutator(Some(mutator)).await;
        let dir = TempDir::new().expect("tempdir");
        let wrapper = LocalSoftwareKeyWrapper::from_or_create_key_file(dir.path().join("kek.key"))
            .expect("wrapper");
        let vault_path = dir.path().join("vault.dat");
        let _ = Vault::init(&vault_path, &wrapper).expect("init vault");
        let _ = recorder.take();

        let mut vault = Vault::open_locked(&vault_path).expect("open vault");
        vault.unlock(&wrapper).expect("unlock");
        vault
            .add_entry(NewVaultEntry {
                origin: "https://bank.example".to_string(),
                allow_subdomains: false,
                username: "user-synth".to_string(),
                secret: "synth-val-1".to_string(),
                totp_secret: None,
            })
            .expect("add entry");
        let transitions = recorder.take();
        drop(recorder);

        let trace = project_vault_trace("rust-mut-vault-locked", "FEAT-04-mutation", &transitions);
        assert_trace_rejected(&trace, "vault write while unlock failed");
    }

    // 4. LocalPassPasswordSaveAdmission: mutate PhoneSaveSessionAdmitted { allowed: false } -> true while gate disabled.
    {
        let mutator: ObserverMutator = Arc::new(|ev| match ev {
            RuntimeTransition::PhoneSaveSessionAdmitted { allowed: false } => {
                RuntimeTransition::PhoneSaveSessionAdmitted { allowed: true }
            }
            other => other.clone(),
        });
        let recorder = TraceRecorder::start_async_with_mutator(Some(mutator)).await;
        let phone_dir = TempDir::new().expect("tempdir");
        let mut phone_state =
            PhoneState::init(phone_dir.path(), Some("Phone-Adm-Mut".to_string())).expect("init");
        let allowed_kp = StaticKeypair::generate().expect("kp");
        let phone_pub = *phone_state.keypair().public_bytes();
        phone_state
            .upsert_pc(
                "pc-allowed".into(),
                "Allowed-PC".into(),
                allowed_kp.public_bytes(),
            )
            .expect("upsert");
        let server = start_phone_server(
            phone_state,
            ServeConfig {
                bind_addr: "127.0.0.1:0".parse().expect("bind"),
                ui_bind_addr: "127.0.0.1:0".parse().expect("ui bind"),
                enable_mdns: false,
                allow_dev_localhost: false,
                auto_approve: false,
                auto_deny: false,
            },
        )
        .await
        .expect("server");
        let _ = recorder.take();
        assert!(
            SaveSession::quote(server.listen_addr, &allowed_kp, &phone_pub)
                .await
                .is_err()
        );
        let transitions = recorder.take();
        drop(recorder);
        server.abort();

        let trace = project_save_admission_trace(
            "rust-mut-save-admission",
            "FEAT-08-mutation",
            &["allowedCandidate"],
            &transitions,
        );
        assert_trace_rejected(&trace, "remote save admitted while disabled");
    }
}

#[test]
fn direction2_mutated_production_behavior_rejected_by_verify_bundle() {
    let _iso = TraceRecorder::start_blocking();
    let scenarios_dir = repo_root()
        .join("formal")
        .join("conformance")
        .join("scenarios");

    let load_bundle = |file: &str| -> ScenarioBundle {
        let raw = fs::read_to_string(scenarios_dir.join(file)).expect("read bundle");
        serde_json::from_str(&raw).expect("parse bundle")
    };

    // 1. BypassReplayId on LocalPassProtocol -> diverges at AttackerReplay.
    let proto_bundle = load_bundle("LocalPassProtocol.scenarios.json");
    let div_replay = verify_bundle_with_mutation(&proto_bundle, RunnerMutation::BypassReplayId)
        .expect_err("BypassReplayId must diverge");
    assert_eq!(div_replay.action, "AttackerReplay");

    // 2. AutoApproveInsteadOfInteractive on LocalPassProtocol -> diverges immediately at SendFillRequest.
    let div_auto = verify_bundle_with_mutation(
        &proto_bundle,
        RunnerMutation::AutoApproveInsteadOfInteractive,
    )
    .expect_err("AutoApproveInsteadOfInteractive must diverge");
    assert_eq!(div_auto.scenario_id, "proto-success-biometric-fill");
    assert_eq!(div_auto.action, "SendFillRequest");

    // 3. DisableCredentialTtlCheck on LocalPassAutofill -> diverges at DiscardCredential.
    let af_bundle = load_bundle("LocalPassAutofill.scenarios.json");
    let div_ttl =
        verify_bundle_with_mutation(&af_bundle, RunnerMutation::DisableCredentialTtlCheck)
            .expect_err("DisableCredentialTtlCheck must diverge");
    assert_eq!(div_ttl.action, "DiscardCredential");

    // 4. BypassSaveBiometricGate on LocalPassPasswordSave -> diverges at UseCachedKey.
    let save_bundle = load_bundle("LocalPassPasswordSave.scenarios.json");
    let div_bio =
        verify_bundle_with_mutation(&save_bundle, RunnerMutation::BypassSaveBiometricGate)
            .expect_err("BypassSaveBiometricGate must diverge");
    assert_eq!(div_bio.action, "UseCachedKey");
}

#[test]
fn scenario_runner_executes_all_tlc_bundles_without_divergence() {
    let _iso = TraceRecorder::start_blocking();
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
    let _iso = TraceRecorder::start_blocking();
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

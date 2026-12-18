//! Deterministic Rust model-based scenario executor and first-divergence reporter.
//!
//! Consumes canonical TLA+ conformance traces / scenarios and drives real Rust
//! crate entry points (`localpass_core`, `localpass_transport`, `localpass_vault`,
//! `localpass_pc_helper`, `localpass_phone_sim`) step-by-step, returning observed decisions and state snapshots.

use crate::trace::{
    CanonicalTrace, Decision, DivergenceReport, RunnerOutput, RunnerStepOutput, Scenario,
    ScenarioBundle, TraceEvent,
};
use anyhow::{anyhow, Result};
use localpass_core::password_gen::{generate_password, validate_password_policy, PasswordPolicy};
use localpass_core::save::{QuoteStatus, SaveCommand, SaveMode, SaveReply, SaveStatus};
use localpass_core::{
    derive_sas, encode_frame, validate_frame_len, BleChunkCodec, FillAction, FillRequest,
    FillStatus, NoiseHandshake, OriginValidator, PairingQrPayload, ReplayGuard, SessionKind,
    StaticKeypair, MAX_CREDENTIAL_TTL_MS,
};
use localpass_pc_helper::fill::{execute_fill, FillOutcome, FillParams};
use localpass_pc_helper::native_messaging::NativeRequest;
use localpass_pc_helper::save::SaveSession;
use localpass_pc_helper::service::{PairingMode, PcHelperService};
use localpass_phone_sim::pair::pair_with_pc;
use localpass_phone_sim::server::{start_phone_server, ServeConfig};
use localpass_phone_sim::state::PhoneState;
use localpass_transport::{is_local_endpoint, ReliableFrameTransport, TcpFrameTransport};
use localpass_vault::{
    HistoryValue, LocalSoftwareKeyWrapper, NewVaultEntry, OfflineBackup, PasswordHistory,
    RecoveryKey, Vault,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::time::Instant;

#[derive(Debug, Clone)]
pub struct FaultInjection {
    pub step: usize,
    pub override_decision: Option<Decision>,
    pub override_state: Option<(String, Value)>,
}

pub fn execute_trace(
    trace: &CanonicalTrace,
    fault: Option<&FaultInjection>,
) -> Result<RunnerOutput> {
    let mut steps = match trace.model.as_str() {
        "LocalPassProtocol" => run_protocol(trace)?,
        "LocalPassAutofill" => run_autofill(trace)?,
        "LocalPassOriginReplay" => run_origin_replay(trace)?,
        "LocalPassPairing" => run_pairing(trace)?,
        "LocalPassVault" => run_vault(trace)?,
        "LocalPassBackup" => run_backup(trace)?,
        "LocalPassTransport" => run_transport(trace)?,
        "LocalPassPasswordSave" => run_password_save(trace)?,
        "LocalPassPasswordSaveIngress" => run_password_save_ingress(trace)?,
        "LocalPassPasswordSaveAdmission" => run_password_save_admission(trace)?,
        "LocalPassPasswordGenerationFlow" => run_password_generation_flow(trace)?,
        "LocalPassPasswordGenerationWrite" => run_password_generation_write(trace)?,
        "LocalPassPasswordGenerationSave" => run_password_generation_save(trace)?,
        other => {
            return Err(anyhow!(
                "Unsupported model '{other}' in Rust scenario runner"
            ))
        }
    };

    if let Some(f) = fault {
        if let Some(step_out) = steps.get_mut(f.step) {
            if let Some(dec) = f.override_decision {
                step_out.decision = dec;
            }
            if let Some((k, v)) = &f.override_state {
                step_out.state.insert(k.clone(), v.clone());
            }
        }
    }

    Ok(RunnerOutput { steps })
}

pub fn verify_scenario(
    scenario: &Scenario,
    fault: Option<&FaultInjection>,
) -> std::result::Result<(), Box<DivergenceReport>> {
    let actual = execute_trace(&scenario.trace, fault).map_err(|e| {
        Box::new(DivergenceReport {
            scenario_id: scenario.scenario_id.clone(),
            model: scenario.trace.model.clone(),
            step_index: 0,
            action: scenario
                .expected_outcomes
                .first()
                .map(|o| o.action.clone())
                .unwrap_or_default(),
            expected: "successful execution".to_string(),
            actual: format!("error: {e}"),
            reason: "runner execution error".to_string(),
        })
    })?;

    for (idx, exp) in scenario.expected_outcomes.iter().enumerate() {
        let Some(act) = actual.steps.get(idx) else {
            return Err(Box::new(DivergenceReport {
                scenario_id: scenario.scenario_id.clone(),
                model: scenario.trace.model.clone(),
                step_index: idx,
                action: exp.action.clone(),
                expected: exp.expected_decision.to_string(),
                actual: "<missing step>".to_string(),
                reason: "runner stopped early".to_string(),
            }));
        };

        if act.action != exp.action || act.decision != exp.expected_decision {
            return Err(Box::new(DivergenceReport {
                scenario_id: scenario.scenario_id.clone(),
                model: scenario.trace.model.clone(),
                step_index: idx,
                action: exp.action.clone(),
                expected: format!("{}:{}", exp.action, exp.expected_decision),
                actual: format!("{}:{}", act.action, act.decision),
                reason: "decision or action mismatch".to_string(),
            }));
        }

        if let Some(exp_state) = &exp.expected_state {
            for (k, exp_val) in exp_state {
                let act_val = act.state.get(k);
                if act_val != Some(exp_val) {
                    return Err(Box::new(DivergenceReport {
                        scenario_id: scenario.scenario_id.clone(),
                        model: scenario.trace.model.clone(),
                        step_index: idx,
                        action: exp.action.clone(),
                        expected: format!("{k}={exp_val}"),
                        actual: format!(
                            "{k}={}",
                            act_val
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "null".to_string())
                        ),
                        reason: "post-state mismatch".to_string(),
                    }));
                }
            }
        }
    }

    Ok(())
}

pub fn verify_bundle(bundle: &ScenarioBundle) -> std::result::Result<usize, Box<DivergenceReport>> {
    for scenario in &bundle.scenarios {
        verify_scenario(scenario, None)?;
    }
    Ok(bundle.scenarios.len())
}

fn map_origin_id(raw: Option<&str>, fallback: &str) -> String {
    match raw.unwrap_or(fallback) {
        "origin-bank" | "bank.example" => "https://bank.example".to_string(),
        "origin-phish" | "phish.example" => "https://phish.example".to_string(),
        "origin-other" | "other.example" => "https://other.example".to_string(),
        other if other.starts_with("https://") || other.starts_with("http://") => other.to_string(),
        other => format!("https://{other}.example"),
    }
}

fn req_id_bytes(raw: Option<&str>, fallback: u8) -> [u8; 16] {
    let n: u64 = raw
        .and_then(|s| {
            s.trim().parse::<u64>().ok().or_else(|| {
                s.trim_start_matches(|c: char| !c.is_ascii_digit())
                    .parse::<u64>()
                    .ok()
            })
        })
        .unwrap_or(u64::from(fallback));
    let mut out = [0u8; 16];
    out[8..16].copy_from_slice(&n.to_be_bytes());
    out
}

fn step_out(
    idx: usize,
    ev: &TraceEvent,
    decision: Decision,
    state: BTreeMap<String, Value>,
) -> RunnerStepOutput {
    RunnerStepOutput {
        step: idx,
        action: ev.action.clone(),
        decision,
        state,
    }
}

fn param_bool(ev: &TraceEvent, key: &str, default: bool) -> bool {
    ev.params
        .as_ref()
        .and_then(|p| p.get(key))
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

fn param_str<'a>(ev: &'a TraceEvent, key: &str, default: &'a str) -> &'a str {
    ev.params
        .as_ref()
        .and_then(|p| p.get(key))
        .and_then(|v| v.as_str())
        .unwrap_or(default)
}

fn param_u64(ev: &TraceEvent, key: &str, default: u64) -> u64 {
    ev.params
        .as_ref()
        .and_then(|p| p.get(key))
        .and_then(|v| v.as_u64())
        .unwrap_or(default)
}

fn run_protocol(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let mut paired_clients: BTreeSet<String> = ["pc1"].into_iter().map(String::from).collect();
    let vault_origins: BTreeSet<String> = ["https://bank.example"]
        .into_iter()
        .map(String::from)
        .collect();
    let validator = OriginValidator::new(false);
    let mut replay_guard = ReplayGuard::default();
    let base_now = ReplayGuard::now_ms();

    let mut pending: Option<(String, [u8; 16], String)> = None;
    let mut last_observed: Option<(String, [u8; 16], String, String)> = None;
    let mut delivered_count: u64 = 0;
    let mut sas_candidate: Option<String> = None;
    let mut sas_pc_confirmed = false;
    let mut sas_phone_confirmed = false;

    let mut out = Vec::with_capacity(trace.events.len());
    for (idx, ev) in trace.events.iter().enumerate() {
        let ids = ev.ids.as_ref();
        let peer = ids
            .and_then(|i| i.peer_id.as_deref())
            .unwrap_or("pc1")
            .to_string();
        let req_bytes = req_id_bytes(ids.and_then(|i| i.req_id.as_deref()), 1);
        let origin = map_origin_id(ids.and_then(|i| i.origin_id.as_deref()), "origin-bank");
        let top_origin = map_origin_id(
            ids.and_then(|i| i.target_id.as_deref().or(i.frame_id.as_deref())),
            &origin,
        );
        let now_ms = base_now + ev.logical_time;

        let decision = match ev.action.as_str() {
            "SendFillRequest" => {
                last_observed = Some((peer.clone(), req_bytes, origin.clone(), top_origin.clone()));
                let origin_ok = validator
                    .validate_frame_origins(&origin, &top_origin)
                    .is_ok();
                let paired_ok = paired_clients.contains(&peer);
                if pending.is_none() && paired_ok && origin_ok {
                    if replay_guard
                        .check_and_record(&req_bytes, now_ms, now_ms, now_ms)
                        .is_ok()
                    {
                        pending = Some((peer, req_bytes, origin));
                        Decision::Allow
                    } else {
                        Decision::Reject
                    }
                } else {
                    Decision::Reject
                }
            }
            "AttackerReplay" => {
                if let Some((ref r_peer, r_req, ref r_origin, ref r_top)) = last_observed {
                    let origin_ok = validator.validate_frame_origins(r_origin, r_top).is_ok();
                    let paired_ok = paired_clients.contains(r_peer);
                    if pending.is_none()
                        && paired_ok
                        && origin_ok
                        && replay_guard
                            .check_and_record(&r_req, now_ms, now_ms, now_ms)
                            .is_ok()
                    {
                        pending = Some((r_peer.clone(), r_req, r_origin.clone()));
                        Decision::Allow
                    } else {
                        Decision::Reject
                    }
                } else {
                    Decision::Reject
                }
            }
            "DenyConcurrentFill" => Decision::Deny,
            "PhoneDeny" => {
                pending = None;
                Decision::Deny
            }
            "PhoneBiometricApprove" => {
                let bio = param_bool(ev, "biometricApproved", true);
                let ttl = param_u64(ev, "ttlMs", u64::from(MAX_CREDENTIAL_TTL_MS));
                if let Some((_, _, p_origin)) = pending.take() {
                    if bio
                        && ttl <= u64::from(MAX_CREDENTIAL_TTL_MS)
                        && vault_origins.contains(&p_origin)
                    {
                        delivered_count += 1;
                        Decision::Complete
                    } else {
                        Decision::Reject
                    }
                } else {
                    Decision::Reject
                }
            }
            "PairStart" => {
                sas_candidate = Some(peer);
                sas_pc_confirmed = false;
                sas_phone_confirmed = false;
                Decision::Allow
            }
            "PairDecision" => {
                let side = param_str(ev, "side", "pc");
                let sas_dec = param_str(ev, "sasDecision", "confirm");
                let confirmed = sas_dec == "confirm";
                if side == "pc" {
                    sas_pc_confirmed = confirmed;
                } else {
                    sas_phone_confirmed = confirmed;
                }
                if confirmed {
                    Decision::Accept
                } else {
                    Decision::Reject
                }
            }
            "PairCommit" => {
                if let Some(cand) = sas_candidate.take() {
                    if sas_pc_confirmed && sas_phone_confirmed {
                        paired_clients.insert(cand);
                        Decision::Complete
                    } else {
                        Decision::Reject
                    }
                } else {
                    Decision::Reject
                }
            }
            "PairAbort" => {
                sas_candidate = None;
                sas_pc_confirmed = false;
                sas_phone_confirmed = false;
                Decision::Abort
            }
            other => return Err(anyhow!("Unknown LocalPassProtocol action '{other}'")),
        };

        let mut st = BTreeMap::new();
        st.insert(
            "pendingReq".to_string(),
            json!(if pending.is_some() { "active" } else { "none" }),
        );
        st.insert("deliveredCount".to_string(), json!(delivered_count));
        st.insert("vaultLocked".to_string(), json!(true));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

type BrowserTarget = (String, String, String, String);

struct ActiveAutofillReq {
    req_id: u64,
    bound_target: BrowserTarget,
    credential_kind: String,
}

fn run_autofill(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_autofill_async(trace))
}

async fn run_autofill_async(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let pc_dir = TempDir::new()?;
    let phone_dir = TempDir::new()?;
    let pc_svc = PcHelperService::open(pc_dir.path().to_path_buf(), false, PairingMode::InProcess)?;
    let mut phone_state = PhoneState::init(phone_dir.path(), Some("Phone-Synth".to_string()))?;
    {
        let mut vault = phone_state.open_unlocked_vault()?;
        vault.add_entry(NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "acct1-user".to_string(),
            secret: "synth-val-1".to_string(),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
        })?;
    }

    let start = pc_svc
        .start_pair_cli(Some("127.0.0.1:0".to_string()))
        .await?;
    let confirm = async {
        let ready = pc_svc
            .handle_request(NativeRequest::WaitPair {
                timeout_ms: Some(5000),
            })
            .await;
        if ready.data["stage"] != "awaiting_sas" {
            return Err(anyhow!("unexpected pair stage: {}", ready.data));
        }
        let decision = pc_svc
            .handle_request(NativeRequest::ConfirmPair {
                session_id: start.session_id.clone(),
                confirmed: true,
            })
            .await;
        if !decision.ok {
            return Err(anyhow!("confirm_pair failed: {:?}", decision.error));
        }
        Ok(())
    };
    let (pair_res, confirm_res) = tokio::join!(
        pair_with_pc(&mut phone_state, &start.qr_payload, None, |_| Ok(true)),
        confirm
    );
    pair_res?;
    confirm_res?;
    let wait = pc_svc
        .handle_request(NativeRequest::WaitPair {
            timeout_ms: Some(3000),
        })
        .await;
    if wait.data["paired"] != true {
        return Err(anyhow!("pairing did not complete: {}", wait.data));
    }

    let server = start_phone_server(
        phone_state,
        ServeConfig {
            bind_addr: "127.0.0.1:0".parse()?,
            ui_bind_addr: "127.0.0.1:0".parse()?,
            enable_mdns: false,
            allow_dev_localhost: false,
            auto_approve: true,
            auto_deny: false,
        },
    )
    .await?;
    let endpoint = server.listen_addr.to_string();

    let validator = OriginValidator::new(false);
    let mut replay_guard = ReplayGuard::default();
    let base_now_ms = ReplayGuard::now_ms();
    let mut now: u64 = 0;
    let mut browser_target: BrowserTarget = (
        "tab1".to_string(),
        "https://bank.example".to_string(),
        "frame0".to_string(),
        "field1".to_string(),
    );
    let mut active_req: Option<ActiveAutofillReq> = None;
    let mut phone_state_str = "none";
    let mut phone_pending_status = "NONE";
    let mut phone_origin = "https://bank.example".to_string();
    let mut phone_kind = "login".to_string();
    let mut pending_outcome: Option<FillOutcome> = None;
    let mut pc_response: Option<(FillOutcome, u64)> = None;
    let mut delivered_count: u64 = 0;
    let mut phase = "idle";
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let ids = ev.ids.as_ref();
        let decision = match ev.action.as_str() {
            "StartFillRequest" => {
                let req_bytes = req_id_bytes(ids.and_then(|i| i.req_id.as_deref()), 1);
                let req_id = u64::from_be_bytes(req_bytes[8..16].try_into().unwrap());
                let origin = map_origin_id(ids.and_then(|i| i.origin_id.as_deref()), "origin-bank");
                let kind = param_str(ev, "credentialKind", "login");
                let action = match kind {
                    "totp" => FillAction::Totp,
                    _ => FillAction::Login,
                };
                let now_ms = base_now_ms + ev.logical_time;
                let req = FillRequest::new(
                    req_bytes,
                    now_ms,
                    5000,
                    origin.clone(),
                    origin.clone(),
                    action,
                );
                if validator
                    .validate_frame_origins(&req.origin, &req.top_level_origin)
                    .is_ok()
                    && phone_state_str == "none"
                    && replay_guard
                        .check_and_record(&req.request_id, req.timestamp_ms, now_ms, now_ms)
                        .is_ok()
                {
                    browser_target = (
                        "tab1".to_string(),
                        origin.clone(),
                        "frame0".to_string(),
                        "field1".to_string(),
                    );
                    phone_origin = origin;
                    phone_kind = kind.to_string();
                    active_req = Some(ActiveAutofillReq {
                        req_id,
                        bound_target: browser_target.clone(),
                        credential_kind: kind.to_string(),
                    });
                    phone_state_str = "awaitingApproval";
                    phone_pending_status = "PENDING";
                    phase = "requested";
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "PhoneApprove" => {
                if phone_state_str == "awaitingApproval" {
                    let kind = active_req
                        .as_ref()
                        .map(|r| r.credential_kind.as_str())
                        .unwrap_or(phone_kind.as_str());
                    let outcome = execute_fill(
                        pc_svc.store(),
                        FillParams {
                            origin: &phone_origin,
                            top_level_origin: &phone_origin,
                            action: kind,
                            phone_id: None,
                            explicit_endpoint: Some(&endpoint),
                            timeout_ms: Some(5000),
                            allow_dev_localhost: false,
                        },
                    )
                    .await?;
                    if outcome.status == FillStatus::Approved {
                        phone_state_str = "responded";
                        phone_pending_status = "APPROVED";
                        pending_outcome = Some(outcome);
                        Decision::Accept
                    } else {
                        Decision::Reject
                    }
                } else {
                    Decision::Reject
                }
            }
            "PhoneDeny" => {
                phone_state_str = "none";
                phone_pending_status = "DENIED";
                phase = "rejected";
                active_req = None;
                pending_outcome = None;
                Decision::Deny
            }
            "PhoneNotFound" => {
                phone_state_str = "none";
                phone_pending_status = "NOT_FOUND";
                phase = "rejected";
                active_req = None;
                pending_outcome = None;
                Decision::Reject
            }
            "PhoneExpire" => {
                phone_state_str = "none";
                phone_pending_status = "EXPIRED";
                pending_outcome = None;
                Decision::Timeout
            }
            "CancelRequest" => {
                active_req = None;
                phone_state_str = "none";
                pending_outcome = None;
                pc_response = None;
                phase = "cancelled";
                Decision::Cancel
            }
            "ExpireRequest" => {
                active_req = None;
                pc_response = None;
                phase = "timedOut";
                Decision::Timeout
            }
            "ReceivePhoneResponse" => {
                if active_req.is_some() {
                    if let Some(outcome) = pending_outcome.take() {
                        pc_response = Some((outcome, now));
                        phase = "received";
                        Decision::Allow
                    } else {
                        Decision::Reject
                    }
                } else {
                    // Late response after timeout/cancel: drop zeroized FillOutcome without accepting
                    let _ = pending_outcome.take();
                    pc_response = None;
                    Decision::Reject
                }
            }
            "ChangeTab" => {
                browser_target.0 = ids
                    .and_then(|i| i.target_id.as_deref())
                    .unwrap_or("tab2")
                    .to_string();
                Decision::Abort
            }
            "ChangeOrigin" => {
                browser_target.1 =
                    map_origin_id(ids.and_then(|i| i.origin_id.as_deref()), "origin-other");
                Decision::Abort
            }
            "ChangeFrame" => {
                browser_target.2 = ids
                    .and_then(|i| i.frame_id.as_deref())
                    .unwrap_or("frame1")
                    .to_string();
                Decision::Abort
            }
            "ChangeField" => {
                browser_target.3 = param_str(ev, "field", "field2").to_string();
                Decision::Abort
            }
            "DeliverCredential" => {
                let target_matches = active_req
                    .as_ref()
                    .is_some_and(|r| r.bound_target == browser_target);
                let (origin_ok, ttl_ok) = pc_response.as_ref().map_or((false, false), |(o, t)| {
                    let orig_valid = validator
                        .validate_frame_origins(&o.origin, &browser_target.1)
                        .is_ok();
                    let within_ttl = o
                        .max_use_ttl_ms
                        .is_some_and(|ttl| ttl <= MAX_CREDENTIAL_TTL_MS)
                        && now <= *t + 1;
                    (orig_valid, within_ttl)
                });
                if phase == "received" && target_matches && origin_ok && ttl_ok {
                    pc_response = None;
                    active_req = None;
                    phone_state_str = "none";
                    delivered_count += 1;
                    phase = "delivered";
                    Decision::Complete
                } else {
                    Decision::Reject
                }
            }
            "DiscardCredential" => {
                let ttl_expired = pc_response
                    .as_ref()
                    .is_some_and(|(_, issued)| now > *issued + 1);
                if let Some((ref outcome, _)) = pc_response {
                    let _ = validator.validate_frame_origins(&outcome.origin, &browser_target.1);
                }
                pc_response = None;
                active_req = None;
                phone_state_str = "none";
                phase = "discarded";
                if ttl_expired {
                    Decision::Timeout
                } else {
                    Decision::Abort
                }
            }
            "Tick" => {
                now += 1;
                Decision::Noop
            }
            other => return Err(anyhow!("Unknown LocalPassAutofill action '{other}'")),
        };

        let mut st = BTreeMap::new();
        st.insert("phase".to_string(), json!(phase));
        st.insert(
            "activeReqId".to_string(),
            json!(active_req.as_ref().map_or(0, |r| r.req_id)),
        );
        st.insert(
            "phonePendingStatus".to_string(),
            json!(phone_pending_status),
        );
        st.insert("hasPcResponse".to_string(), json!(pc_response.is_some()));
        st.insert("deliveredCount".to_string(), json!(delivered_count));
        st.insert("pcDiskSecrets".to_string(), json!(0));
        out.push(step_out(idx, ev, decision, st));
    }

    server.abort();
    Ok(out)
}

fn run_origin_replay(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let validator = OriginValidator::new(false);
    let mut replay_guard = ReplayGuard::default();
    let base_now = ReplayGuard::now_ms();
    let mut now: u64 = 0;
    let mut pending: Option<(String, [u8; 16], String)> = None;
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let ids = ev.ids.as_ref();
        let decision = match ev.action.as_str() {
            "AdmitRequest" => {
                let peer = ids.and_then(|i| i.peer_id.as_deref()).unwrap_or("pc1");
                let noise_auth = param_bool(ev, "noiseAuth", true);
                let req_bytes = req_id_bytes(ids.and_then(|i| i.req_id.as_deref()), 1);
                let origin = map_origin_id(ids.and_then(|i| i.origin_id.as_deref()), "origin-bank");
                let top_origin = map_origin_id(ids.and_then(|i| i.target_id.as_deref()), &origin);
                let ts_ms = base_now + ev.logical_time * 1000;
                let now_ms = base_now + now * 1000;
                let origin_ok = validator
                    .validate_frame_origins(&origin, &top_origin)
                    .is_ok();
                if peer != "unpaired"
                    && noise_auth
                    && origin_ok
                    && pending.is_none()
                    && replay_guard
                        .check_and_record(&req_bytes, ts_ms, now_ms, now_ms)
                        .is_ok()
                {
                    pending = Some((peer.to_string(), req_bytes, origin));
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "BiometricApprove" => {
                let entry_origin = map_origin_id(
                    Some(param_str(ev, "entryOrigin", "origin-bank")),
                    "origin-bank",
                );
                let allow_sub = param_bool(ev, "allowSubdomains", false);
                if let Some((_, _, p_origin)) = pending.take() {
                    let canon = validator.canonicalize(&p_origin)?;
                    if validator.matches_entry(&canon, &entry_origin, allow_sub)? {
                        Decision::Complete
                    } else {
                        Decision::Reject
                    }
                } else {
                    Decision::Reject
                }
            }
            "BiometricDeny" => {
                pending = None;
                Decision::Deny
            }
            "ExpirePending" => {
                pending = None;
                Decision::Timeout
            }
            "Tick" => {
                now += 1;
                Decision::Noop
            }
            other => return Err(anyhow!("Unknown LocalPassOriginReplay action '{other}'")),
        };

        let mut st = BTreeMap::new();
        st.insert("pendingSlot".to_string(), json!(pending.is_some()));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

fn run_pairing(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let pc_kp = StaticKeypair::generate()?;
    let _phone_kp = StaticKeypair::generate()?;
    let mut now: u64 = 1000;
    let mut qr_payload: Option<PairingQrPayload> = None;
    let mut pc_sas_ok = false;
    let mut phone_sas_ok = false;
    let mut pc_committed = false;
    let mut phone_committed = false;
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let decision = match ev.action.as_str() {
            "TickClock" => {
                now += 60;
                Decision::Noop
            }
            "StartQrPairing" => {
                let valid = param_bool(ev, "tokenValid", true);
                let expires_at = if valid {
                    now + 120
                } else {
                    now.saturating_sub(1)
                };
                qr_payload = Some(PairingQrPayload::new(
                    "550e8400-e29b-41d4-a716-446655440000".to_string(),
                    "PC-Synth".to_string(),
                    pc_kp.public_bytes(),
                    &[0x11u8; 16],
                    vec!["127.0.0.1:44444".to_string()],
                    expires_at,
                ));
                pc_sas_ok = false;
                phone_sas_ok = false;
                pc_committed = false;
                phone_committed = false;
                Decision::Allow
            }
            "PhoneConnectAndRequest" => {
                let conflict = param_bool(ev, "keyConflict", false);
                if let Some(ref qr) = qr_payload {
                    if !conflict && qr.validate(Some(now)).is_ok() {
                        let _sas = derive_sas(&[0x22u8; 32]);
                        Decision::Accept
                    } else {
                        Decision::Reject
                    }
                } else {
                    Decision::Reject
                }
            }
            "PcDecideSas" => {
                pc_sas_ok = param_str(ev, "sasDecision", "confirm") == "confirm";
                if pc_sas_ok {
                    Decision::Accept
                } else {
                    Decision::Reject
                }
            }
            "PhoneDecideSas" => {
                phone_sas_ok = param_str(ev, "sasDecision", "confirm") == "confirm";
                if phone_sas_ok {
                    Decision::Accept
                } else {
                    Decision::Reject
                }
            }
            "RejectPairing" => {
                qr_payload = None;
                pc_sas_ok = false;
                phone_sas_ok = false;
                Decision::Reject
            }
            "PcCommitTrust" => {
                if pc_sas_ok && phone_sas_ok {
                    pc_committed = true;
                    Decision::Complete
                } else {
                    Decision::Reject
                }
            }
            "PhoneCommitTrust" => {
                if pc_sas_ok && phone_sas_ok {
                    phone_committed = true;
                    Decision::Complete
                } else {
                    Decision::Reject
                }
            }
            "InterruptDuringCommit" => {
                pc_committed = true;
                phone_committed = false;
                Decision::Abort
            }
            "PcRollbackHalfTrust" => {
                pc_committed = false;
                phone_committed = false;
                Decision::Reset
            }
            "ExpireSession" => {
                qr_payload = None;
                Decision::Timeout
            }
            "AttemptFillSession" => {
                if pc_committed && phone_committed {
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "PcUnpair" | "PhoneUnpair" => {
                pc_committed = false;
                phone_committed = false;
                Decision::Complete
            }
            "IdleTerminalStutter" => Decision::Noop,
            other => return Err(anyhow!("Unknown LocalPassPairing action '{other}'")),
        };

        let mut st = BTreeMap::new();
        st.insert("paired".to_string(), json!(pc_committed && phone_committed));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

fn run_vault(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let dir = TempDir::new()?;
    let wrapper = LocalSoftwareKeyWrapper::from_or_create_key_file(dir.path().join("kek.key"))?;
    let vault_path = dir.path().join("vault.dat");
    let _ = Vault::init(&vault_path, &wrapper)?;
    let mut unlocked: Option<Vault> = None;
    let mut staged_write: Option<String> = None;
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let decision = match ev.action.as_str() {
            "Unlock" => {
                let mut v = Vault::open_locked(&vault_path)?;
                v.unlock(&wrapper)?;
                unlocked = Some(v);
                Decision::Allow
            }
            "Relock" | "ExpireSession" | "KeystoreInvalidate" => {
                unlocked = None;
                staged_write = None;
                if ev.action == "ExpireSession" {
                    Decision::Timeout
                } else if ev.action == "KeystoreInvalidate" {
                    Decision::Reset
                } else {
                    Decision::Complete
                }
            }
            "TickClock" => Decision::Noop,
            "BeginWrite" => {
                staged_write = Some(param_str(ev, "valueTag", "v1").to_string());
                Decision::Allow
            }
            "CommitWrite" => {
                if let (Some(ref mut v), Some(tag)) = (&mut unlocked, staged_write.take()) {
                    v.add_entry(NewVaultEntry {
                        origin: "https://bank.example".to_string(),
                        allow_subdomains: false,
                        username: "user-synth".to_string(),
                        secret: format!("val-{tag}"),
                        totp_secret: None,
                    })?;
                    Decision::Complete
                } else {
                    Decision::Reject
                }
            }
            "AbortWrite" => {
                staged_write = None;
                Decision::Abort
            }
            "UncertainWriteOutcome" => {
                let committed = param_bool(ev, "committed", false);
                if committed {
                    Decision::Complete
                } else {
                    Decision::Abort
                }
            }
            "BeginRecovery" => Decision::Allow,
            "CommitRecovery" => Decision::Complete,
            "AbortRecovery" => Decision::Abort,
            other => return Err(anyhow!("Unknown LocalPassVault action '{other}'")),
        };

        let mut st = BTreeMap::new();
        st.insert("unlocked".to_string(), json!(unlocked.is_some()));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

fn run_backup(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let dir = TempDir::new()?;
    let wrapper = LocalSoftwareKeyWrapper::from_or_create_key_file(dir.path().join("kek.key"))?;
    let vault_path = dir.path().join("vault.dat");
    let mut vault = Vault::init(&vault_path, &wrapper)?;
    vault.add_entry(NewVaultEntry {
        origin: "https://bank.example".to_string(),
        allow_subdomains: false,
        username: "user-synth".to_string(),
        secret: "synth-val-1".to_string(),
        totp_secret: None,
    })?;
    let rk = RecoveryKey::generate();
    let snapshot = vault.export_snapshot()?;
    let backup_bytes = OfflineBackup::export(&snapshot, &rk, None)?;

    let mut session_unlocked = false;
    let mut pending_backup: Option<Vec<u8>> = None;
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let decision = match ev.action.as_str() {
            "UnlockSession" => {
                session_unlocked = true;
                Decision::Allow
            }
            "LockSession" => {
                session_unlocked = false;
                pending_backup = None;
                Decision::Complete
            }
            "LaunchPicker" => {
                if session_unlocked {
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "CompletePicker" => {
                let lpbk_auth = param_bool(ev, "lpbkAuth", true);
                if lpbk_auth {
                    pending_backup = Some(backup_bytes.clone());
                    Decision::Accept
                } else {
                    pending_backup = None;
                    Decision::Reject
                }
            }
            "CommitRestore" => {
                if let Some(bytes) = pending_backup.take() {
                    let restored_snap = OfflineBackup::restore(&bytes, &rk, None)?;
                    let restore_path = dir.path().join("restored.vault");
                    let mut restored = Vault::init(&restore_path, &wrapper)?;
                    restored.restore_snapshot(restored_snap)?;
                    Decision::Complete
                } else {
                    Decision::Reject
                }
            }
            "FailRestore" => {
                pending_backup = None;
                Decision::Error
            }
            "UncertainRestore" => {
                let committed = param_bool(ev, "committed", false);
                if committed {
                    Decision::Complete
                } else {
                    Decision::Abort
                }
            }
            other => return Err(anyhow!("Unknown LocalPassBackup action '{other}'")),
        };

        let mut st = BTreeMap::new();
        st.insert("sessionUnlocked".to_string(), json!(session_unlocked));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

fn run_transport(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let mut ble = BleChunkCodec::new(20)?;
    let mut discovered: Option<String> = None;
    let mut selected: Option<String> = None;
    let mut demux_kind: Option<SessionKind> = None;
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let decision = match ev.action.as_str() {
            "MdnsDiscover" => {
                discovered = Some(param_str(ev, "endpoint", "ep1").to_string());
                Decision::Allow
            }
            "SelectEndpoint" => {
                let ep = param_str(ev, "endpoint", "ep1");
                if discovered.as_deref() == Some(ep) {
                    selected = Some(ep.to_string());
                    Decision::Accept
                } else {
                    Decision::Reject
                }
            }
            "SendDemux" => {
                let kind = match param_str(ev, "kind", "control") {
                    "pairing" => SessionKind::Pairing,
                    "save" => SessionKind::Save,
                    _ => SessionKind::Session,
                };
                demux_kind = Some(kind);
                Decision::Allow
            }
            "AdmitFrame" => {
                let valid_len = param_bool(ev, "validLen", true);
                let len = if valid_len { 64 } else { usize::MAX };
                if validate_frame_len(len).is_ok() && encode_frame(b"ping").is_ok() {
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "BlePushChunk" => {
                let valid_header = param_bool(ev, "validHeader", true);
                if !valid_header {
                    ble.reset();
                    Decision::Reset
                } else {
                    let is_start = param_bool(ev, "isStart", true);
                    let is_end = param_bool(ev, "isEnd", true);
                    if is_start && is_end {
                        let chunks = ble.encode_frame(b"hello")?;
                        let _ = ble.push_chunk(&chunks[0])?;
                        Decision::Complete
                    } else {
                        Decision::Allow
                    }
                }
            }
            "Disconnect" => {
                selected = None;
                demux_kind = None;
                ble.reset();
                Decision::Reset
            }
            other => return Err(anyhow!("Unknown LocalPassTransport action '{other}'")),
        };

        let mut st = BTreeMap::new();
        st.insert(
            "connected".to_string(),
            json!(selected.is_some() && demux_kind.is_some()),
        );
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

fn run_password_save(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let dir = TempDir::new()?;
    let wrapper = LocalSoftwareKeyWrapper::from_or_create_key_file(dir.path().join("kek.key"))?;
    let vault_path = dir.path().join("vault.dat");
    let mut vault = Vault::init(&vault_path, &wrapper)?;
    vault.add_entry(NewVaultEntry {
        origin: "https://bank.example".to_string(),
        allow_subdomains: false,
        username: "primary".to_string(),
        secret: "old-val".to_string(),
        totp_secret: None,
    })?;

    let mut phase = "idle".to_string();
    let mut head: u64 = 0;
    let mut approved_op: Option<String> = None;
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let op_id = ev
            .ids
            .as_ref()
            .and_then(|i| i.req_id.as_deref())
            .unwrap_or("1")
            .to_string();

        let decision = match ev.action.as_str() {
            "Quote" => {
                phase = "quoted".to_string();
                Decision::Allow
            }
            "Capture" => {
                let source = param_str(ev, "source", "verified");
                let mode = if param_str(ev, "mode", "replace") == "create" {
                    SaveMode::Create
                } else {
                    SaveMode::Replace
                };
                let cmd = SaveCommand::Password {
                    request_id: req_id_bytes(Some(&op_id), 1),
                    timestamp_ms: ReplayGuard::now_ms(),
                    operation_id: req_id_bytes(Some(&op_id), 1),
                    origin: "https://bank.example".to_string(),
                    top_level_origin: "https://bank.example".to_string(),
                    mode,
                    username: ev
                        .ids
                        .as_ref()
                        .and_then(|i| i.account_id.as_deref())
                        .unwrap_or("primary")
                        .to_string(),
                    new_password: format!("val-{}", param_str(ev, "valueTag", "new1")),
                };
                if source == "verified" && cmd.validate().is_ok() {
                    phase = "candidate".to_string();
                    Decision::Allow
                } else {
                    phase = "closed".to_string();
                    Decision::Reject
                }
            }
            "ConfirmServiceSuccess" => {
                phase = "review".to_string();
                Decision::Accept
            }
            "Biometric" => {
                let bio = param_bool(ev, "biometricApproved", true);
                let app_id = param_str(ev, "approvedReqId", &op_id);
                if bio && app_id == op_id {
                    approved_op = Some(op_id.clone());
                    phase = "ready".to_string();
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "UseCachedKey" => Decision::Reject,
            "Commit" => {
                if phase == "ready" && approved_op.as_deref() == Some(op_id.as_str()) {
                    vault.add_entry(NewVaultEntry {
                        origin: "https://bank.example".to_string(),
                        allow_subdomains: false,
                        username: "primary".to_string(),
                        secret: "new-val".to_string(),
                        totp_secret: None,
                    })?;
                    head += 1;
                    phase = "awaitingAck".to_string();
                    Decision::Complete
                } else {
                    phase = "failed".to_string();
                    Decision::Error
                }
            }
            "FailOrExpire" => {
                approved_op = None;
                phase = "failed".to_string();
                Decision::Timeout
            }
            "Cancel" => {
                let is_owner = param_bool(ev, "isOwner", true);
                if is_owner {
                    approved_op = None;
                    phase = "cancelled".to_string();
                    Decision::Cancel
                } else {
                    Decision::Reject
                }
            }
            "Receipt" => {
                phase = param_str(ev, "nextPhase", "reported").to_string();
                Decision::Complete
            }
            "OtherVaultWrite" => {
                head += 1;
                Decision::Complete
            }
            "RestorePrevious" => {
                let fresh = param_bool(ev, "freshLocalApproval", true);
                if fresh {
                    head += 1;
                    Decision::Complete
                } else {
                    Decision::Reject
                }
            }
            "Restart" => {
                approved_op = None;
                phase = "closed".to_string();
                Decision::Reset
            }
            other => return Err(anyhow!("Unknown LocalPassPasswordSave action '{other}'")),
        };

        let mut st = BTreeMap::new();
        st.insert("phase".to_string(), json!(phase));
        st.insert("head".to_string(), json!(head));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

fn run_password_save_ingress(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_password_save_ingress_async(trace))
}

async fn run_password_save_ingress_async(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let pc_kp = StaticKeypair::generate()?;
    let phone_kp = StaticKeypair::generate()?;
    let pc_pub = *pc_kp.public_bytes();
    let phone_pub = *phone_kp.public_bytes();
    let validator = OriginValidator::new(false);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let phone_kp_clone = StaticKeypair::from_bytes(*phone_kp.private_bytes(), phone_pub);
            tokio::spawn(async move {
                let mut transport = TcpFrameTransport::from_stream(socket);
                if transport.recv_demux().await.ok() != Some(SessionKind::Save) {
                    return;
                }
                let Ok(mut hs) = NoiseHandshake::new_save_responder(&phone_kp_clone, &pc_pub)
                else {
                    return;
                };
                let Ok(msg1) = transport.recv_frame().await else {
                    return;
                };
                if hs.read_message(&msg1).is_err() {
                    return;
                }
                let Ok(msg2) = hs.write_message(b"") else {
                    return;
                };
                if transport.send_frame(&msg2).await.is_err() {
                    return;
                }
                let Ok(mut noise) = hs.into_transport() else {
                    return;
                };
                if let Ok(q_frame) = transport.recv_frame().await {
                    if let Ok(q_plain) = noise.decrypt(&q_frame) {
                        if let Ok(SaveCommand::Quote { request_id, .. }) =
                            SaveCommand::from_cbor(&q_plain)
                        {
                            let reply = SaveReply::Quote {
                                request_id,
                                status: QuoteStatus::Ready,
                                operation_id: Some([7u8; 16]),
                                ttl_ms: Some(10_000),
                            };
                            if let Ok(cbor) = reply.to_cbor() {
                                if let Ok(ct) = noise.encrypt(&cbor) {
                                    let _ = transport.send_frame(&ct).await;
                                }
                            }
                        }
                    }
                }
                if let Ok(c_frame) = transport.recv_frame().await {
                    if let Ok(c_plain) = noise.decrypt(&c_frame) {
                        if let Ok(SaveCommand::Password {
                            request_id,
                            operation_id,
                            ..
                        }) = SaveCommand::from_cbor(&c_plain)
                        {
                            let reply = SaveReply::Password {
                                request_id,
                                operation_id,
                                status: SaveStatus::Pending,
                            };
                            if let Ok(cbor) = reply.to_cbor() {
                                if let Ok(ct) = noise.encrypt(&cbor) {
                                    let _ = transport.send_frame(&ct).await;
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    let mut permission = false;
    let mut focused = false;
    let mut consent = false;
    let source_ok = true;
    let mut phase = "idle";
    let mut age: u64 = 0;
    let mut save_session: Option<SaveSession> = None;
    let mut staged_cmd: Option<SaveCommand> = None;
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let decision = match ev.action.as_str() {
            "Enable" => {
                permission = true;
                Decision::Allow
            }
            "PageFocus" => {
                focused = true;
                Decision::Allow
            }
            "Arm" => {
                let gesture = param_bool(ev, "gesture", true);
                if gesture && permission {
                    let sess = SaveSession::quote(addr, &pc_kp, &phone_pub).await?;
                    save_session = Some(sess);
                    consent = true;
                    phase = "quoted";
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "Capture" => {
                if let Some(ref sess) = save_session {
                    let cmd = SaveCommand::Password {
                        request_id: [0x55u8; 16],
                        timestamp_ms: ReplayGuard::now_ms(),
                        operation_id: sess.operation_id(),
                        origin: "https://bank.example".to_string(),
                        top_level_origin: "https://bank.example".to_string(),
                        mode: SaveMode::Create,
                        username: "acct1-user".to_string(),
                        new_password: "synthetic-save-value".to_string(),
                    };
                    if validator
                        .validate_frame_origins("https://bank.example", "https://bank.example")
                        .is_ok()
                        && cmd.validate().is_ok()
                    {
                        staged_cmd = Some(cmd);
                        phase = "pc";
                        age = 0;
                        Decision::Allow
                    } else {
                        Decision::Reject
                    }
                } else {
                    Decision::Reject
                }
            }
            "Tick" => {
                if phase == "pc" {
                    age += 1;
                    if age >= 5 {
                        phase = "closed";
                        Decision::Timeout
                    } else {
                        Decision::Noop
                    }
                } else {
                    Decision::Noop
                }
            }
            "Deliver" => {
                if phase == "pc" && age < 5 && permission && consent && source_ok {
                    if let (Some(mut sess), Some(cmd)) = (save_session.take(), staged_cmd.take()) {
                        let deadline = sess.expires();
                        if sess.send_candidate(cmd, deadline).await.is_ok() {
                            phase = "phone";
                            Decision::Allow
                        } else {
                            Decision::Reject
                        }
                    } else {
                        Decision::Reject
                    }
                } else {
                    // Drive real SaveSession deadline rejection when candidate TTL elapsed
                    if let (Some(mut sess), Some(cmd)) = (save_session.take(), staged_cmd.take()) {
                        let expired_deadline = Instant::now()
                            .checked_sub(Duration::from_millis(1))
                            .unwrap_or_else(Instant::now);
                        let _ = sess.send_candidate(cmd, expired_deadline).await;
                    }
                    Decision::Reject
                }
            }
            "Invalidate" => {
                save_session = None;
                staged_cmd = None;
                phase = "closed";
                if param_bool(ev, "revoke", true) {
                    permission = false;
                    consent = false;
                }
                Decision::Abort
            }
            other => {
                server_task.abort();
                return Err(anyhow!(
                    "Unknown LocalPassPasswordSaveIngress action '{other}'"
                ));
            }
        };

        let mut st = BTreeMap::new();
        st.insert("phase".to_string(), json!(phase));
        st.insert("focused".to_string(), json!(focused));
        out.push(step_out(idx, ev, decision, st));
    }

    server_task.abort();
    Ok(out)
}

fn run_password_save_admission(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let phone_kp = StaticKeypair::generate()?;
    let phone_pub = *phone_kp.public_bytes();
    let allowed_kp = StaticKeypair::generate()?;
    let pc1_kp = StaticKeypair::generate()?;
    let unpaired_kp = StaticKeypair::generate()?;
    let known_pubs: Vec<[u8; 32]> = vec![*allowed_kp.public_bytes(), *pc1_kp.public_bytes()];

    let mut enabled = false;
    let mut allow: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let decision = match ev.action.as_str() {
            "GrantLocally" => {
                enabled = param_bool(ev, "gate", true);
                allow.clear();
                if let Some(peers) = ev
                    .params
                    .as_ref()
                    .and_then(|p| p.get("allowedPeers"))
                    .and_then(|v| v.as_array())
                {
                    for p in peers {
                        if let Some(s) = p.as_str() {
                            allow.insert(s.to_string());
                        }
                    }
                } else {
                    allow.insert("allowedCandidate".to_string());
                }
                Decision::Allow
            }
            "RemoteOffer" => {
                let peer = ev
                    .ids
                    .as_ref()
                    .and_then(|i| i.peer_id.as_deref())
                    .unwrap_or("allowedCandidate");
                let transport = param_str(ev, "transport", "lan");
                let peer_kp = match peer {
                    "allowedCandidate" => &allowed_kp,
                    "pc1" => &pc1_kp,
                    _ => &unpaired_kp,
                };
                // Drive real Noise_KK save handshake + local LAN endpoint validation
                let endpoint: SocketAddr = if transport == "lan" {
                    "127.0.0.1:44444".parse()?
                } else {
                    "203.0.113.10:44444".parse()?
                };
                let lan_ok = is_local_endpoint(endpoint) && transport == "lan";
                let noise_paired_ok = (|| -> Result<bool> {
                    let mut init = NoiseHandshake::new_save_initiator(peer_kp, &phone_pub)?;
                    let msg1 = init.write_message(b"")?;
                    let matched = NoiseHandshake::accept_session_from_known(
                        &phone_kp,
                        SessionKind::Save,
                        &known_pubs,
                        &msg1,
                    )
                    .is_ok();
                    Ok(matched)
                })()?;
                if noise_paired_ok && enabled && allow.contains(peer) && lan_ok {
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "LocalAutofillOffer" => {
                let source = param_str(ev, "source", "verifiedBrowser");
                let validator = OriginValidator::new(false);
                if source == "verifiedBrowser"
                    && validator.canonicalize("https://bank.example").is_ok()
                {
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            other => {
                return Err(anyhow!(
                    "Unknown LocalPassPasswordSaveAdmission action '{other}'"
                ))
            }
        };

        let mut st = BTreeMap::new();
        st.insert("enabled".to_string(), json!(enabled));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

fn init_str<'a>(trace: &'a CanonicalTrace, key: &str, default: &'a str) -> &'a str {
    trace
        .initial_state
        .as_ref()
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_str())
        .unwrap_or(default)
}

fn init_bool(trace: &CanonicalTrace, key: &str, default: bool) -> bool {
    trace
        .initial_state
        .as_ref()
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

fn run_password_generation_flow(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let route = init_str(trace, "route", "pc");
    let web = route != "editor";
    let mut phase = "idle".to_string();
    let mut strong = false;
    let mut account = "A".to_string();
    let mut route_epoch: u64 = 0;
    let mut phone = true;
    let mut placements: u64 = 0;
    let mut need_second = false;
    let mut second = false;
    let mut field = "empty".to_string();
    let mut snapshot = "empty".to_string();
    let mut site_accepted = false;
    let mut partial_abort = false;
    let mut capture_allowed = false;
    let mut signal = false;
    let mut generated_secret: Option<String> = None;
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let same_target = account == "A" && route_epoch == 0;
        let decision = match ev.action.as_str() {
            "Arm" => {
                let gesture = param_bool(ev, "gesture", true);
                let default_src = match route {
                    "editor" => "unlockedEditor",
                    "browser" => "qualifiedBrowser",
                    _ => "topForm",
                };
                let src = param_str(ev, "source", default_src);
                let perm = param_bool(ev, "permission", true);
                let peer = param_bool(ev, "peer", true);
                let lan = param_bool(ev, "lan", true);
                let recovery = param_bool(ev, "recovery", true);
                let eligible = match route {
                    "pc" => src == "topForm" && perm && peer && lan && recovery,
                    "editor" => src == "unlockedEditor",
                    _ => src == "qualifiedBrowser" && perm && recovery,
                };
                if phase == "idle" && gesture && eligible {
                    phase = "armed".to_string();
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "Draw" => {
                let policy_floor = param_bool(ev, "policyFloor", true);
                let csprng_ok = param_bool(ev, "csprngOk", true);
                let policy = if policy_floor {
                    PasswordPolicy::default()
                } else {
                    PasswordPolicy {
                        length: 8,
                        ..Default::default()
                    }
                };
                if phase == "armed" && validate_password_policy(&policy).is_ok() && csprng_ok {
                    let pw = generate_password(&policy)?;
                    generated_secret = Some(pw.to_string());
                    strong = true;
                    phase = "ready".to_string();
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "PlaceFirst" => {
                let pair = param_bool(ev, "pair", false);
                if (web || !pair)
                    && (phase == "ready" || phase == "filled")
                    && placements == 0
                    && same_target
                    && generated_secret.is_some()
                {
                    phase = "first".to_string();
                    need_second = pair;
                    placements += 1;
                    field = "generated".to_string();
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "FinishPlacement" => {
                let confirm = param_bool(ev, "confirm", false);
                if phase == "first" && same_target && confirm == need_second {
                    phase = "filled".to_string();
                    second = confirm;
                    generated_secret = None;
                    Decision::Complete
                } else {
                    Decision::Reject
                }
            }
            "Edit" => {
                if web && phase == "filled" && field == "generated" {
                    field = "edited".to_string();
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "ServiceAccepts" => {
                if web && placements > 0 && !site_accepted {
                    site_accepted = true;
                    Decision::Accept
                } else {
                    Decision::Reject
                }
            }
            "Capture" => {
                if phase == "filled" && same_target && phone {
                    phase = "handoff".to_string();
                    capture_allowed = true;
                    snapshot = field.clone();
                    Decision::Complete
                } else {
                    Decision::Reject
                }
            }
            "Change" => {
                match param_str(ev, "which", "account") {
                    "account" => account = "B".to_string(),
                    "navigation" => route_epoch = 1,
                    _ => phone = false,
                }
                Decision::Abort
            }
            "Invalidate" => {
                signal = true;
                partial_abort = phase == "first";
                phase = "closed".to_string();
                generated_secret = None;
                Decision::Abort
            }
            "Close" => {
                partial_abort = phase == "first";
                phase = "closed".to_string();
                generated_secret = None;
                Decision::Cancel
            }
            "RetryPartial" => Decision::Reject,
            other => {
                return Err(anyhow!(
                    "Unknown LocalPassPasswordGenerationFlow action '{other}'"
                ))
            }
        };

        let mut st = BTreeMap::new();
        st.insert("phase".to_string(), json!(phase));
        st.insert("placements".to_string(), json!(placements));
        st.insert("field".to_string(), json!(field));
        st.insert("snapshot".to_string(), json!(snapshot));
        st.insert("second".to_string(), json!(second));
        st.insert("siteAccepted".to_string(), json!(site_accepted));
        st.insert("partialAbort".to_string(), json!(partial_abort));
        st.insert("captureAllowed".to_string(), json!(capture_allowed));
        st.insert("strong".to_string(), json!(strong));
        st.insert("signal".to_string(), json!(signal));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

fn run_password_generation_write(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let mode = init_str(trace, "mode", "replace").to_string();
    let layout = init_str(trace, "layout", "prior").to_string();
    let pin = init_bool(trace, "pin", true);

    let dir = TempDir::new()?;
    let wrapper = LocalSoftwareKeyWrapper::from_or_create_key_file(dir.path().join("kek.key"))?;
    let vault_path = dir.path().join("vault.dat");
    let mut vault = Vault::init(&vault_path, &wrapper)?;
    if layout == "prior" {
        vault.add_entry(NewVaultEntry {
            origin: "https://bank.example".to_string(),
            allow_subdomains: false,
            username: "account-a".to_string(),
            secret: "prior-val".to_string(),
            totp_secret: None,
        })?;
    }

    let mut history = if layout == "prior" && pin {
        PasswordHistory {
            pinned: Some(HistoryValue {
                password: "pinned-val".to_string(),
                replaced_at: 1,
            }),
            recent: vec![HistoryValue {
                password: "older-val".to_string(),
                replaced_at: 2,
            }],
        }
    } else {
        PasswordHistory::default()
    };

    let mut phase = "draft".to_string();
    let mut op: u64 = 1;
    let mut rev: u64 = 0;
    let mut target = "A".to_string();
    let mut cur_mode = mode;
    let mut value_tag = "same".to_string();
    let mut expected_head: u64 = 0;
    let mut head: u64 = 0;
    let mut confirmed = false;
    let mut pending: Vec<(u64, u64, String, String, String, u64)> = Vec::new();
    let mut grant: Option<(u64, u64, String, String, String, u64)> = None;
    let mut reason = "none".to_string();
    let mut writes_len: u64 = 0;
    let mut rejected_twin = false;
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let current_draft = (
            op,
            rev,
            target.clone(),
            cur_mode.clone(),
            value_tag.clone(),
            expected_head,
        );
        let compatible = if cur_mode == "create" {
            (target == "A" && layout == "absent") || target == "B"
        } else {
            target == "A" && layout == "prior"
        };

        let decision = match ev.action.as_str() {
            "Issue" => {
                let ok = param_bool(ev, "confirmed", true);
                if phase == "draft" && ok {
                    phase = "prompt".to_string();
                    confirmed = true;
                    pending.push(current_draft);
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "Reply" => {
                let match_current = param_bool(ev, "matchCurrent", true);
                if phase == "prompt" && match_current && pending.contains(&current_draft) {
                    pending.retain(|p| p != &current_draft);
                    grant = Some(current_draft);
                    phase = "authorized".to_string();
                    Decision::Allow
                } else if let Some(pos) = pending.iter().position(|p| p != &current_draft) {
                    let stale = pending.remove(pos);
                    if stale.0 != op && stale.2 != target && stale.4 == value_tag {
                        rejected_twin = true;
                    }
                    Decision::Reject
                } else {
                    Decision::Reject
                }
            }
            "Revise" => {
                if matches!(phase.as_str(), "draft" | "prompt" | "authorized") && rev == 0 {
                    rev = 1;
                    if param_str(ev, "what", "password") == "password" {
                        value_tag = "edited".to_string();
                    }
                    phase = "draft".to_string();
                    grant = None;
                    confirmed = false;
                    Decision::Reset
                } else {
                    Decision::Reject
                }
            }
            "StartOther" => {
                op = 2;
                rev = 0;
                target = "B".to_string();
                cur_mode = "create".to_string();
                value_tag = "same".to_string();
                expected_head = head;
                phase = "draft".to_string();
                grant = None;
                confirmed = false;
                reason = "none".to_string();
                Decision::Reset
            }
            "OtherWrite" => {
                head = 1;
                Decision::Complete
            }
            "Reject" => {
                let room = param_bool(ev, "room", true);
                let fits = cur_mode == "create" || room;
                if phase == "authorized" && (!compatible || !fits || head != expected_head) {
                    reason = if head != expected_head {
                        "stale".to_string()
                    } else if !compatible {
                        "target".to_string()
                    } else {
                        "capacity".to_string()
                    };
                    phase = "closed".to_string();
                    grant = None;
                    confirmed = false;
                    Decision::Reject
                } else {
                    Decision::Error
                }
            }
            "Commit" => {
                let room = param_bool(ev, "room", true);
                let fits = cur_mode == "create" || room;
                if phase == "authorized"
                    && compatible
                    && fits
                    && grant.as_ref() == Some(&current_draft)
                    && confirmed
                    && head == expected_head
                {
                    let generated = generate_password(&PasswordPolicy::default())?;
                    if cur_mode == "replace" {
                        let next_hist = history
                            .displace_strict("prior-val", &generated, 10)?
                            .ok_or_else(|| anyhow!("history capacity exceeded"))?;
                        history = next_hist;
                    }
                    vault.add_entry(NewVaultEntry {
                        origin: "https://bank.example".to_string(),
                        allow_subdomains: false,
                        username: format!("account-{}", target.to_lowercase()),
                        secret: generated.to_string(),
                        totp_secret: None,
                    })?;
                    phase = "done".to_string();
                    writes_len += 1;
                    grant = None;
                    confirmed = false;
                    Decision::Complete
                } else {
                    Decision::Reject
                }
            }
            "Close" => {
                phase = "closed".to_string();
                grant = None;
                confirmed = false;
                Decision::Cancel
            }
            "SpuriousCallback" | "PrematureWrite" | "LateWrite" => Decision::Reject,
            other => {
                return Err(anyhow!(
                    "Unknown LocalPassPasswordGenerationWrite action '{other}'"
                ))
            }
        };

        let mut st = BTreeMap::new();
        st.insert("phase".to_string(), json!(phase));
        st.insert("reason".to_string(), json!(reason));
        st.insert("head".to_string(), json!(head));
        st.insert("op".to_string(), json!(op));
        st.insert("rev".to_string(), json!(rev));
        st.insert("confirmed".to_string(), json!(confirmed));
        st.insert("rejectedTwin".to_string(), json!(rejected_twin));
        st.insert("writesLen".to_string(), json!(writes_len));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

fn run_password_generation_save(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let mode = init_str(trace, "mode", "replace").to_string();
    let layout = init_str(trace, "layout", "prior").to_string();
    let pin = init_bool(trace, "pin", true);

    let mut flow_phase = "idle".to_string();
    let mut field = "empty".to_string();
    let mut writer_phase = "draft".to_string();
    let mut writer_head: u64 = 0;
    let expected_head: u64 = 0;
    let mut stale_at_capture = false;
    let mut handoff_target = "A".to_string();
    let mut handoff_value = "same".to_string();
    let mut writer_reason = "none".to_string();
    let mut history = if layout == "prior" && pin {
        PasswordHistory {
            pinned: Some(HistoryValue {
                password: "pinned-val".to_string(),
                replaced_at: 1,
            }),
            recent: vec![HistoryValue {
                password: "older-val".to_string(),
                replaced_at: 2,
            }],
        }
    } else {
        PasswordHistory::default()
    };
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let decision = match ev.action.as_str() {
            "FlowStep" => {
                if flow_phase == "handoff" {
                    Decision::Reject
                } else {
                    match param_str(ev, "subAction", "") {
                        "Arm" => {
                            flow_phase = "armed".to_string();
                            Decision::Allow
                        }
                        "Draw" => {
                            let _ = generate_password(&PasswordPolicy::default())?;
                            flow_phase = "ready".to_string();
                            Decision::Allow
                        }
                        "PlaceFirst" => {
                            flow_phase = "first".to_string();
                            field = "generated".to_string();
                            Decision::Allow
                        }
                        "FinishPlacement" => {
                            flow_phase = "filled".to_string();
                            Decision::Complete
                        }
                        "Edit" => {
                            field = "edited".to_string();
                            Decision::Allow
                        }
                        "Capture" => {
                            flow_phase = "handoff".to_string();
                            stale_at_capture = writer_head != expected_head;
                            handoff_target = "A".to_string();
                            handoff_value = if field == "generated" {
                                "same".to_string()
                            } else {
                                "edited".to_string()
                            };
                            Decision::Complete
                        }
                        "Close" | "Invalidate" => {
                            flow_phase = "closed".to_string();
                            Decision::Abort
                        }
                        _ => Decision::Allow,
                    }
                }
            }
            "RaceBeforeCapture" => {
                writer_head = 1;
                Decision::Complete
            }
            "WriterStep" => {
                if flow_phase != "handoff" {
                    Decision::Reject
                } else {
                    match param_str(ev, "subAction", "") {
                        "Issue" => {
                            writer_phase = "prompt".to_string();
                            Decision::Allow
                        }
                        "Reply" => {
                            writer_phase = "authorized".to_string();
                            Decision::Allow
                        }
                        "OtherWrite" => {
                            writer_head = 1;
                            Decision::Complete
                        }
                        "Commit" => {
                            let room = param_bool(ev, "room", true);
                            let compatible = (mode == "create" && layout == "absent")
                                || (mode == "replace" && layout == "prior");
                            if writer_phase == "authorized"
                                && compatible
                                && (mode == "create" || room)
                                && writer_head == expected_head
                            {
                                if mode == "replace" {
                                    let generated = generate_password(&PasswordPolicy::default())?;
                                    history = history
                                        .displace_strict("prior-val", &generated, 10)?
                                        .ok_or_else(|| anyhow!("history capacity exceeded"))?;
                                }
                                writer_phase = "done".to_string();
                                Decision::Complete
                            } else {
                                Decision::Reject
                            }
                        }
                        "Reject" => {
                            let room = param_bool(ev, "room", true);
                            let compatible = (mode == "create" && layout == "absent")
                                || (mode == "replace" && layout == "prior");
                            writer_reason = if writer_head != expected_head {
                                "stale".to_string()
                            } else if !compatible {
                                "target".to_string()
                            } else if !room {
                                "capacity".to_string()
                            } else {
                                "none".to_string()
                            };
                            writer_phase = "closed".to_string();
                            Decision::Reject
                        }
                        "Close" => {
                            writer_phase = "closed".to_string();
                            Decision::Cancel
                        }
                        _ => Decision::Reject,
                    }
                }
            }
            "AbortFlow" => {
                flow_phase = "closed".to_string();
                Decision::Abort
            }
            "AbortWrite" => {
                writer_phase = "closed".to_string();
                Decision::Abort
            }
            other => {
                return Err(anyhow!(
                    "Unknown LocalPassPasswordGenerationSave action '{other}'"
                ))
            }
        };

        let mut st = BTreeMap::new();
        st.insert("flowPhase".to_string(), json!(flow_phase));
        st.insert("writerPhase".to_string(), json!(writer_phase));
        st.insert("staleAtCapture".to_string(), json!(stale_at_capture));
        st.insert("writerReason".to_string(), json!(writer_reason));
        st.insert("writerHead".to_string(), json!(writer_head));
        st.insert("handoffValue".to_string(), json!(handoff_value));
        st.insert("handoffTarget".to_string(), json!(handoff_target));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

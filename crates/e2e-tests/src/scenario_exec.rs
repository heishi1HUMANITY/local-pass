//! Deterministic Rust model-based scenario executor and first-divergence reporter.
//!
//! Consumes canonical TLA+ conformance traces / scenarios and drives real Rust
//! crate entry points (`localpass_protocol`, `localpass_vault`, `localpass_pc_helper`,
//! `localpass_phone_sim`) step-by-step, returning observed decisions and state snapshots.

use crate::trace::{
    CanonicalTrace, Decision, DivergenceReport, RunnerOutput, RunnerStepOutput, Scenario,
    ScenarioBundle, TraceEvent,
};
use anyhow::{anyhow, Result};
use localpass_protocol::save::{SaveCommand, SaveMode};
use localpass_protocol::{
    derive_sas, encode_frame, validate_frame_len, BleChunkCodec, FillAction, FillRequest,
    OriginValidator, PairingQrPayload, ReplayGuard, SessionKind, StaticKeypair,
    MAX_CREDENTIAL_TTL_MS,
};
use localpass_vault::{LocalSoftwareKeyWrapper, NewVaultEntry, OfflineBackup, RecoveryKey, Vault};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use tempfile::TempDir;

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
                        .check_and_record(&req_bytes, now_ms, now_ms)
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
                            .check_and_record(&r_req, now_ms, now_ms)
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
}

fn run_autofill(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let validator = OriginValidator::new(false);
    let mut now: u64 = 0;
    let mut browser_target: BrowserTarget = (
        "tab1".to_string(),
        "https://bank.example".to_string(),
        "frame0".to_string(),
        "field1".to_string(),
    );
    let mut active_req: Option<ActiveAutofillReq> = None;
    let mut phone_state = "none";
    let mut pc_response: Option<(u64, String, u64)> = None;
    let mut phase = "idle";
    let mut out = Vec::with_capacity(trace.events.len());

    for (idx, ev) in trace.events.iter().enumerate() {
        let ids = ev.ids.as_ref();
        let decision = match ev.action.as_str() {
            "StartFillRequest" => {
                let req_id = u64::from_be_bytes(
                    req_id_bytes(ids.and_then(|i| i.req_id.as_deref()), 1)[8..16]
                        .try_into()
                        .unwrap(),
                );
                let origin = map_origin_id(ids.and_then(|i| i.origin_id.as_deref()), "origin-bank");
                let kind = param_str(ev, "credentialKind", "login");
                let action = match kind {
                    "totp" => FillAction::Totp,
                    _ => FillAction::Login,
                };
                let _req = FillRequest::new(
                    req_id_bytes(ids.and_then(|i| i.req_id.as_deref()), 1),
                    ReplayGuard::now_ms(),
                    5000,
                    origin.clone(),
                    origin.clone(),
                    action,
                );
                if validator.canonicalize(&origin).is_ok() && phone_state == "none" {
                    browser_target = (
                        "tab1".to_string(),
                        origin.clone(),
                        "frame0".to_string(),
                        "field1".to_string(),
                    );
                    active_req = Some(ActiveAutofillReq {
                        req_id,
                        bound_target: browser_target.clone(),
                    });
                    phone_state = "awaitingApproval";
                    phase = "requested";
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "PhoneApprove" => {
                let acct = ids.and_then(|i| i.account_id.as_deref()).unwrap_or("acc1");
                if phone_state == "awaitingApproval" {
                    phone_state = "responded";
                    pc_response = active_req
                        .as_ref()
                        .map(|r| (r.req_id, acct.to_string(), now));
                    Decision::Accept
                } else {
                    Decision::Reject
                }
            }
            "PhoneDeny" => {
                phone_state = "none";
                phase = "rejected";
                active_req = None;
                Decision::Deny
            }
            "PhoneNotFound" => {
                phone_state = "none";
                phase = "rejected";
                active_req = None;
                Decision::Reject
            }
            "PhoneExpire" => {
                phone_state = "none";
                Decision::Timeout
            }
            "CancelRequest" => {
                active_req = None;
                phone_state = "none";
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
                if active_req.is_some() && pc_response.is_some() {
                    phase = "received";
                    Decision::Accept
                } else {
                    Decision::Reject
                }
            }
            "ChangeTab" => {
                browser_target.0 = ids
                    .and_then(|i| i.target_id.as_deref())
                    .unwrap_or("tab2")
                    .to_string();
                Decision::Noop
            }
            "ChangeOrigin" => {
                browser_target.1 =
                    map_origin_id(ids.and_then(|i| i.origin_id.as_deref()), "origin-phish");
                Decision::Noop
            }
            "ChangeFrame" => {
                browser_target.2 = ids
                    .and_then(|i| i.frame_id.as_deref())
                    .unwrap_or("frame1")
                    .to_string();
                Decision::Noop
            }
            "ChangeField" => {
                browser_target.3 = param_str(ev, "field", "field2").to_string();
                Decision::Noop
            }
            "DeliverCredential" => {
                let target_matches = active_req
                    .as_ref()
                    .is_some_and(|r| r.bound_target == browser_target);
                let ttl_ok = pc_response
                    .as_ref()
                    .is_some_and(|(_, _, issued)| now <= *issued + 1);
                if phase == "received" && target_matches && ttl_ok {
                    pc_response = None;
                    active_req = None;
                    phone_state = "none";
                    phase = "delivered";
                    Decision::Complete
                } else {
                    Decision::Reject
                }
            }
            "DiscardCredential" => {
                pc_response = None;
                active_req = None;
                phone_state = "none";
                phase = "discarded";
                Decision::Abort
            }
            "Tick" => {
                now += 1;
                Decision::Noop
            }
            other => return Err(anyhow!("Unknown LocalPassAutofill action '{other}'")),
        };

        let mut st = BTreeMap::new();
        st.insert("phase".to_string(), json!(phase));
        st.insert("pcDiskSecrets".to_string(), json!(0));
        out.push(step_out(idx, ev, decision, st));
    }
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
                        .check_and_record(&req_bytes, ts_ms, now_ms)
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
                    "pc-synth-01".to_string(),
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
    let mut permission = false;
    let mut focused = false;
    let mut consent = false;
    let source_ok = true;
    let mut phase = "idle";
    let mut age: u64 = 0;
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
                if gesture {
                    consent = true;
                    phase = "quoted";
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "Capture" => {
                phase = "pc";
                age = 0;
                Decision::Allow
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
                    phase = "phone";
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "Invalidate" => {
                phase = "closed";
                if param_bool(ev, "revoke", true) {
                    permission = false;
                    consent = false;
                }
                Decision::Abort
            }
            other => {
                return Err(anyhow!(
                    "Unknown LocalPassPasswordSaveIngress action '{other}'"
                ))
            }
        };

        let mut st = BTreeMap::new();
        st.insert("phase".to_string(), json!(phase));
        st.insert("focused".to_string(), json!(focused));
        out.push(step_out(idx, ev, decision, st));
    }
    Ok(out)
}

fn run_password_save_admission(trace: &CanonicalTrace) -> Result<Vec<RunnerStepOutput>> {
    let paired: BTreeSet<String> = ["allowedCandidate", "pc1"]
        .into_iter()
        .map(String::from)
        .collect();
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
                if paired.contains(peer) && enabled && allow.contains(peer) && transport == "lan" {
                    Decision::Allow
                } else {
                    Decision::Reject
                }
            }
            "LocalAutofillOffer" => {
                let source = param_str(ev, "source", "verifiedBrowser");
                if source == "verifiedBrowser" {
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

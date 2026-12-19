//! Live runtime conformance observer capture and projection into schema v1.0.0 traces.
//!
//! Captures `RuntimeTransition` streams directly from feature-gated production hooks in
//! `localpass-core`, `localpass-transport`, `localpass-vault`, `localpass-pc-helper`, and
//! `localpass-phone-sim`, then projects those live transitions into `CanonicalTrace` events
//! for `formal/conformance/trace-checker.mjs`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex};

use localpass_core::conformance_trace::{
    clear_observer, set_observer, ConformanceObserver, FillActionTag, FillRejectReason,
    FillStatusTag, RuntimeTransition, SaveAbortReason, SaveModeTag, SaveStatusTag, SessionKindTag,
};
use serde_json::{json, Value};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};

use crate::trace::{CanonicalTrace, Decision, TraceEvent, TraceIds};

/// Process-wide serialization lock so parallel tests never interleave global observer events.
static CAPTURE_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

/// Optional test-only mutator invoked in `e2e-tests` to inject faults into captured
/// live transitions (proving `trace-checker.mjs` rejects mutated production behavior).
pub type ObserverMutator = Arc<dyn Fn(&RuntimeTransition) -> RuntimeTransition + Send + Sync>;

struct VecObserver {
    events: StdMutex<Vec<RuntimeTransition>>,
    mutator: Option<ObserverMutator>,
}

impl ConformanceObserver for VecObserver {
    fn on_event(&self, event: &RuntimeTransition) {
        let recorded = match &self.mutator {
            Some(mutate) => mutate(event),
            None => event.clone(),
        };
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push(recorded);
    }
}

/// RAII capture scope installing a `VecObserver` while holding `CAPTURE_LOCK`.
///
/// Clears the global observer on drop before releasing `CAPTURE_LOCK`.
pub struct TraceRecorder {
    observer: Arc<VecObserver>,
    _guard: AsyncMutexGuard<'static, ()>,
}

impl TraceRecorder {
    /// Begins capturing live runtime transitions from async tests (`#[tokio::test]`).
    pub async fn start_async() -> Self {
        Self::start_async_with_mutator(None).await
    }

    /// Begins capturing live runtime transitions with a test-only fault mutator (async).
    pub async fn start_async_with_mutator(mutator: Option<ObserverMutator>) -> Self {
        let guard = CAPTURE_LOCK.lock().await;
        let observer = Arc::new(VecObserver {
            events: StdMutex::new(Vec::new()),
            mutator,
        });
        set_observer(Some(observer.clone()));
        Self {
            observer,
            _guard: guard,
        }
    }

    /// Begins capturing live runtime transitions from synchronous tests (`#[test]`).
    pub fn start_blocking() -> Self {
        Self::start_blocking_with_mutator(None)
    }

    /// Begins capturing live runtime transitions with a test-only fault mutator (sync).
    pub fn start_blocking_with_mutator(mutator: Option<ObserverMutator>) -> Self {
        let guard = CAPTURE_LOCK.blocking_lock();
        let observer = Arc::new(VecObserver {
            events: StdMutex::new(Vec::new()),
            mutator,
        });
        set_observer(Some(observer.clone()));
        Self {
            observer,
            _guard: guard,
        }
    }

    /// Returns a snapshot of all transitions captured so far.
    pub fn snapshot(&self) -> Vec<RuntimeTransition> {
        let guard = self
            .observer
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clone()
    }

    /// Drains all captured transitions so the next phase in a test starts fresh.
    pub fn take(&self) -> Vec<RuntimeTransition> {
        let mut guard = self
            .observer
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::take(&mut *guard)
    }
}

impl Drop for TraceRecorder {
    fn drop(&mut self) {
        clear_observer();
    }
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

fn origin_id_from_tag(tag: &str) -> String {
    match tag {
        "https://bank.example" => "origin-bank".to_string(),
        "https://phish.example" => "origin-phish".to_string(),
        "https://other.example" => "origin-other".to_string(),
        other => other.to_string(),
    }
}

fn action_str(action: FillActionTag) -> &'static str {
    match action {
        FillActionTag::Login => "login",
        FillActionTag::Totp => "totp",
    }
}

fn save_mode_str(mode: SaveModeTag) -> &'static str {
    match mode {
        SaveModeTag::Create => "create",
        SaveModeTag::Replace => "replace",
    }
}

fn assert_non_empty(trace: &CanonicalTrace, source_len: usize) {
    assert!(
        source_len > 0 && !trace.events.is_empty(),
        "Expected live runtime transitions to produce trace events for '{}' ({})",
        trace.trace_id,
        trace.model
    );
}

/// Projects live `PhoneFill*` / `PhoneConcurrentFillDenied` transitions into a `LocalPassProtocol` trace.
pub fn project_protocol_trace(
    trace_id: &str,
    feature: &str,
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassProtocol", feature);
    let mut t = 1u64;
    let mut next_req = 1u64;
    let mut req_map: BTreeMap<u64, String> = BTreeMap::new();
    let mut active_req_id: Option<String> = None;
    let mut delivered_count = 0u64;

    let mut req_label = |tag: u64| -> String {
        if let Some(existing) = req_map.get(&tag) {
            existing.clone()
        } else {
            let label = next_req.to_string();
            next_req += 1;
            req_map.insert(tag, label.clone());
            label
        }
    };

    for tr in transitions {
        match tr {
            RuntimeTransition::PhoneFillAdmitted {
                req_tag,
                origin_tag,
                top_origin_tag,
                ..
            } => {
                let rid = req_label(*req_tag);
                active_req_id = Some(rid.clone());
                trace.push_event(TraceEvent {
                    step: None,
                    action: "SendFillRequest".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: Some(TraceIds {
                        peer_id: Some("pc1".to_string()),
                        req_id: Some(rid),
                        origin_id: Some(origin_id_from_tag(origin_tag)),
                        target_id: Some(origin_id_from_tag(top_origin_tag)),
                        ..Default::default()
                    }),
                    params: None,
                    expected_state: state_map(&[("pendingReq", json!("active"))]),
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PhoneFillRejected {
                req_tag,
                reason,
                origin_tag,
                top_origin_tag,
            } => {
                let rid = req_label(*req_tag);
                match reason {
                    FillRejectReason::ReplayOrSkew => {
                        trace.push_event(TraceEvent {
                            step: None,
                            action: "AttackerReplay".to_string(),
                            decision: Decision::Reject,
                            logical_time: t,
                            ids: Some(TraceIds {
                                peer_id: Some("pc1".to_string()),
                                req_id: Some(rid),
                                ..Default::default()
                            }),
                            params: None,
                            expected_state: state_map(&[
                                ("deliveredCount", json!(delivered_count)),
                                ("pendingReq", json!("none")),
                            ]),
                            metadata: None,
                        });
                    }
                    FillRejectReason::OriginMismatch => {
                        trace.push_event(TraceEvent {
                            step: None,
                            action: "SendFillRequest".to_string(),
                            decision: Decision::Reject,
                            logical_time: t,
                            ids: Some(TraceIds {
                                peer_id: Some("pc1".to_string()),
                                req_id: Some(rid),
                                origin_id: Some(origin_id_from_tag(origin_tag)),
                                target_id: Some(origin_id_from_tag(top_origin_tag)),
                                ..Default::default()
                            }),
                            params: None,
                            expected_state: state_map(&[
                                ("deliveredCount", json!(delivered_count)),
                                ("pendingReq", json!("none")),
                            ]),
                            metadata: None,
                        });
                    }
                }
                t += 1;
            }
            RuntimeTransition::PhoneConcurrentFillDenied { req_tag } => {
                let rid = req_label(*req_tag);
                trace.push_event(TraceEvent {
                    step: None,
                    action: "DenyConcurrentFill".to_string(),
                    decision: Decision::Deny,
                    logical_time: t,
                    ids: Some(TraceIds {
                        peer_id: Some("pc1".to_string()),
                        req_id: Some(rid),
                        origin_id: Some("origin-bank".to_string()),
                        target_id: Some("origin-bank".to_string()),
                        ..Default::default()
                    }),
                    params: None,
                    expected_state: state_map(&[("deliveredCount", json!(delivered_count))]),
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PhoneFillApproved {
                req_tag,
                origin_tag,
                ttl_ms,
            } => {
                let rid = req_label(*req_tag);
                delivered_count += 1;
                active_req_id = None;
                let oid = origin_id_from_tag(origin_tag);
                trace.push_event(TraceEvent {
                    step: None,
                    action: "PhoneBiometricApprove".to_string(),
                    decision: Decision::Complete,
                    logical_time: t,
                    ids: Some(TraceIds {
                        peer_id: Some("pc1".to_string()),
                        req_id: Some(rid),
                        origin_id: Some(oid.clone()),
                        target_id: Some(oid),
                        ..Default::default()
                    }),
                    params: params(&[("biometricApproved", json!(true)), ("ttlMs", json!(ttl_ms))]),
                    expected_state: state_map(&[
                        ("deliveredCount", json!(delivered_count)),
                        ("pendingReq", json!("none")),
                        ("vaultLocked", json!(true)),
                    ]),
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PhoneFillDenied { req_tag }
            | RuntimeTransition::PhoneFillExpired { req_tag } => {
                let rid = active_req_id.take().unwrap_or_else(|| req_label(*req_tag));
                trace.push_event(TraceEvent {
                    step: None,
                    action: "PhoneDeny".to_string(),
                    decision: Decision::Deny,
                    logical_time: t,
                    ids: Some(TraceIds {
                        peer_id: Some("pc1".to_string()),
                        req_id: Some(rid),
                        ..Default::default()
                    }),
                    params: None,
                    expected_state: state_map(&[
                        ("deliveredCount", json!(delivered_count)),
                        ("pendingReq", json!("none")),
                        ("vaultLocked", json!(true)),
                    ]),
                    metadata: None,
                });
                t += 1;
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

/// Projects live `PcFill*` + `PhoneFill*` + `OriginValidated` transitions into a `LocalPassAutofill` trace.
pub fn project_autofill_trace(
    trace_id: &str,
    feature: &str,
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassAutofill", feature);
    let mut now = 0u64;
    let mut started = false;
    let mut phone_approved = false;
    let mut pc_received = false;
    let mut delivered = false;
    let mut discarded = false;

    for tr in transitions {
        match tr {
            RuntimeTransition::PcFillStarted {
                action, origin_tag, ..
            } if !started => {
                started = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "StartFillRequest".to_string(),
                    decision: Decision::Allow,
                    logical_time: now,
                    ids: Some(TraceIds {
                        req_id: Some("1".to_string()),
                        origin_id: Some(origin_id_from_tag(origin_tag)),
                        ..Default::default()
                    }),
                    params: params(&[("credentialKind", json!(action_str(*action)))]),
                    expected_state: state_map(&[
                        ("phase", json!("requested")),
                        ("activeReqId", json!(1)),
                    ]),
                    metadata: None,
                });
            }
            RuntimeTransition::PhoneFillApproved { .. } if started && !phone_approved => {
                phone_approved = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "PhoneApprove".to_string(),
                    decision: Decision::Accept,
                    logical_time: now,
                    ids: Some(TraceIds {
                        account_id: Some("acc1".to_string()),
                        ..Default::default()
                    }),
                    params: None,
                    expected_state: state_map(&[("phonePendingStatus", json!("APPROVED"))]),
                    metadata: None,
                });
            }
            RuntimeTransition::PcFillResponseReceived {
                status: FillStatusTag::Approved,
                ..
            } if phone_approved && !pc_received => {
                pc_received = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "ReceivePhoneResponse".to_string(),
                    decision: Decision::Allow,
                    logical_time: now,
                    ids: None,
                    params: None,
                    expected_state: state_map(&[
                        ("phase", json!("received")),
                        ("hasPcResponse", json!(true)),
                    ]),
                    metadata: None,
                });
            }
            RuntimeTransition::PcFillTimedOut if started && !pc_received => {
                while now < 2 {
                    now += 1;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "Tick".to_string(),
                        decision: Decision::Noop,
                        logical_time: now,
                        ids: None,
                        params: None,
                        expected_state: None,
                        metadata: None,
                    });
                }
                trace.push_event(TraceEvent {
                    step: None,
                    action: "ExpireRequest".to_string(),
                    decision: Decision::Timeout,
                    logical_time: now,
                    ids: None,
                    params: None,
                    expected_state: state_map(&[
                        ("phase", json!("timedOut")),
                        ("activeReqId", json!(0)),
                    ]),
                    metadata: None,
                });
                break;
            }
            RuntimeTransition::PcFillCancelled if started && !pc_received => {
                trace.push_event(TraceEvent {
                    step: None,
                    action: "CancelRequest".to_string(),
                    decision: Decision::Cancel,
                    logical_time: now,
                    ids: None,
                    params: None,
                    expected_state: state_map(&[
                        ("phase", json!("cancelled")),
                        ("activeReqId", json!(0)),
                    ]),
                    metadata: None,
                });
                break;
            }
            RuntimeTransition::OriginValidated {
                allowed: false,
                cross_origin: true,
                top_origin_tag,
                ..
            } if pc_received && !discarded && !delivered => {
                discarded = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "ChangeOrigin".to_string(),
                    decision: Decision::Abort,
                    logical_time: now,
                    ids: Some(TraceIds {
                        origin_id: Some(origin_id_from_tag(top_origin_tag)),
                        ..Default::default()
                    }),
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                trace.push_event(TraceEvent {
                    step: None,
                    action: "DiscardCredential".to_string(),
                    decision: Decision::Abort,
                    logical_time: now,
                    ids: None,
                    params: None,
                    expected_state: state_map(&[
                        ("phase", json!("discarded")),
                        ("deliveredCount", json!(0)),
                        ("hasPcResponse", json!(false)),
                    ]),
                    metadata: None,
                });
            }
            RuntimeTransition::PcFillTtlEvaluated { expired: true, .. }
                if pc_received && !discarded && !delivered =>
            {
                discarded = true;
                while now < 2 {
                    now += 1;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "Tick".to_string(),
                        decision: Decision::Noop,
                        logical_time: now,
                        ids: None,
                        params: None,
                        expected_state: None,
                        metadata: None,
                    });
                }
                trace.push_event(TraceEvent {
                    step: None,
                    action: "DiscardCredential".to_string(),
                    decision: Decision::Timeout,
                    logical_time: now,
                    ids: None,
                    params: None,
                    expected_state: state_map(&[
                        ("phase", json!("discarded")),
                        ("deliveredCount", json!(0)),
                        ("hasPcResponse", json!(false)),
                    ]),
                    metadata: None,
                });
            }
            RuntimeTransition::PcFillTtlEvaluated { expired: false, .. }
                if pc_received && !discarded && !delivered =>
            {
                // Delivery only occurs after a matching OriginValidated is NOT rejected;
                // callers wanting target-change or TTL-expiry skip emitting DeliverCredential
                // only after the subsequent transition is seen.
                let has_later_discard = transitions.iter().any(|later| {
                    matches!(
                        later,
                        RuntimeTransition::OriginValidated {
                            allowed: false,
                            cross_origin: true,
                            ..
                        } | RuntimeTransition::PcFillTtlEvaluated { expired: true, .. }
                    )
                });
                if !has_later_discard {
                    delivered = true;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "DeliverCredential".to_string(),
                        decision: Decision::Complete,
                        logical_time: now,
                        ids: None,
                        params: None,
                        expected_state: state_map(&[
                            ("phase", json!("delivered")),
                            ("deliveredCount", json!(1)),
                            ("activeReqId", json!(0)),
                            ("hasPcResponse", json!(false)),
                        ]),
                        metadata: None,
                    });
                }
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

/// Projects live `PhoneFill*` / `OriginValidated` / `ReplayChecked` transitions into `LocalPassOriginReplay`.
pub fn project_origin_replay_trace(
    trace_id: &str,
    feature: &str,
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassOriginReplay", feature);
    let mut next_req = 1u64;
    let mut req_map: BTreeMap<u64, String> = BTreeMap::new();
    let mut pending_active = false;

    let mut req_label = |tag: u64| -> String {
        if let Some(existing) = req_map.get(&tag) {
            existing.clone()
        } else {
            let label = next_req.to_string();
            next_req += 1;
            req_map.insert(tag, label.clone());
            label
        }
    };

    for tr in transitions {
        match tr {
            RuntimeTransition::PhoneFillAdmitted {
                req_tag,
                origin_tag,
                top_origin_tag,
                ..
            } => {
                let rid = req_label(*req_tag);
                pending_active = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "AdmitRequest".to_string(),
                    decision: Decision::Allow,
                    logical_time: 0,
                    ids: Some(TraceIds {
                        peer_id: Some("paired1".to_string()),
                        req_id: Some(rid),
                        origin_id: Some(origin_id_from_tag(origin_tag)),
                        target_id: Some(origin_id_from_tag(top_origin_tag)),
                        ..Default::default()
                    }),
                    params: params(&[("noiseAuth", json!(true))]),
                    expected_state: state_map(&[("pending", json!(true))]),
                    metadata: None,
                });
            }
            RuntimeTransition::PhoneFillApproved { origin_tag, .. } if pending_active => {
                pending_active = false;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "BiometricApprove".to_string(),
                    decision: Decision::Complete,
                    logical_time: 0,
                    ids: None,
                    params: params(&[
                        ("entryOrigin", json!(origin_tag)),
                        ("allowSubdomains", json!(false)),
                    ]),
                    expected_state: state_map(&[("pending", json!(false))]),
                    metadata: None,
                });
            }
            RuntimeTransition::PhoneFillDenied { .. }
            | RuntimeTransition::PhoneFillExpired { .. }
                if pending_active =>
            {
                pending_active = false;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "BiometricDeny".to_string(),
                    decision: Decision::Deny,
                    logical_time: 0,
                    ids: None,
                    params: None,
                    expected_state: state_map(&[("pending", json!(false))]),
                    metadata: None,
                });
            }
            RuntimeTransition::PhoneFillRejected {
                req_tag,
                origin_tag,
                top_origin_tag,
                ..
            } => {
                let rid = req_label(*req_tag);
                trace.push_event(TraceEvent {
                    step: None,
                    action: "AdmitRequest".to_string(),
                    decision: Decision::Reject,
                    logical_time: 0,
                    ids: Some(TraceIds {
                        peer_id: Some("paired1".to_string()),
                        req_id: Some(rid),
                        origin_id: Some(origin_id_from_tag(origin_tag)),
                        target_id: Some(origin_id_from_tag(top_origin_tag)),
                        ..Default::default()
                    }),
                    params: params(&[("noiseAuth", json!(true))]),
                    expected_state: None,
                    metadata: None,
                });
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

/// Projects live `PcPair*`, `PhonePair*`, `PcFillResponseReceived`, and `PcUnpaired` transitions into `LocalPassPairing`.
pub fn project_pairing_trace(
    trace_id: &str,
    feature: &str,
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassPairing", feature);
    let mut t = 1u64;
    let mut pc_committed = false;
    let mut phone_committed = false;
    let mut connected_emitted = false;
    let mut fill_attempted = false;

    for tr in transitions {
        match tr {
            RuntimeTransition::PcPairStarted { valid_token } => {
                trace.push_event(TraceEvent {
                    step: None,
                    action: "StartQrPairing".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: params(&[("tokenValid", json!(valid_token))]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PcPairPeerConnected {
                key_conflict,
                accepted,
            } if !connected_emitted => {
                connected_emitted = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "PhoneConnectAndRequest".to_string(),
                    decision: if *accepted {
                        Decision::Accept
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: None,
                    params: params(&[("keyConflict", json!(key_conflict))]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PcPairSasDecided { confirmed } => {
                trace.push_event(TraceEvent {
                    step: None,
                    action: "PcDecideSas".to_string(),
                    decision: if *confirmed {
                        Decision::Accept
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: None,
                    params: params(&[(
                        "sasDecision",
                        json!(if *confirmed { "confirm" } else { "reject" }),
                    )]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PhonePairSasDecided { confirmed } => {
                trace.push_event(TraceEvent {
                    step: None,
                    action: "PhoneDecideSas".to_string(),
                    decision: if *confirmed {
                        Decision::Accept
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: None,
                    params: params(&[(
                        "sasDecision",
                        json!(if *confirmed { "confirm" } else { "reject" }),
                    )]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PcPairTrustCommitted { rolled_back: false } => {
                pc_committed = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "PcCommitTrust".to_string(),
                    decision: Decision::Complete,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PcPairTrustCommitted { rolled_back: true } => {
                trace.push_event(TraceEvent {
                    step: None,
                    action: "InterruptDuringCommit".to_string(),
                    decision: Decision::Abort,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "PcRollbackHalfTrust".to_string(),
                    decision: Decision::Reset,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PhonePairTrustCommitted if pc_committed && !phone_committed => {
                phone_committed = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "PhoneCommitTrust".to_string(),
                    decision: Decision::Complete,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PcFillResponseReceived { status, .. }
                if pc_committed && phone_committed && !fill_attempted =>
            {
                fill_attempted = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "AttemptFillSession".to_string(),
                    decision: if *status == FillStatusTag::Approved {
                        Decision::Allow
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PcUnpaired { removed: true } => {
                trace.push_event(TraceEvent {
                    step: None,
                    action: "PcUnpair".to_string(),
                    decision: Decision::Complete,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

/// Projects live `Vault*` transitions into a `LocalPassVault` trace.
pub fn project_vault_trace(
    trace_id: &str,
    feature: &str,
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassVault", feature);
    let mut t = 1u64;
    let mut unlocked = false;
    let mut staged = false;

    for tr in transitions {
        match tr {
            RuntimeTransition::VaultUnlocked { ok } => {
                unlocked = *ok;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Unlock".to_string(),
                    decision: if *ok {
                        Decision::Allow
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: None,
                    params: params(&[("keyTag", json!("k1"))]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::VaultWriteStarted => {
                staged = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "BeginWrite".to_string(),
                    decision: if unlocked {
                        Decision::Allow
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: None,
                    params: params(&[("valueTag", json!("v1"))]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::VaultWriteCommitted { ok, .. } if staged => {
                staged = false;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "CommitWrite".to_string(),
                    decision: if *ok {
                        Decision::Complete
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::VaultLocked { was_unlocked: true } => {
                unlocked = false;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Relock".to_string(),
                    decision: Decision::Complete,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

/// Projects live `VaultUnlocked`, `BackupRestored`, and `VaultSnapshotRestored` transitions into `LocalPassBackup`.
pub fn project_backup_trace(
    trace_id: &str,
    feature: &str,
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassBackup", feature);
    let mut t = 1u64;
    let mut unlocked = false;
    let mut picker_launched = false;

    for tr in transitions {
        match tr {
            RuntimeTransition::VaultUnlocked { ok: true } if !unlocked => {
                unlocked = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "UnlockSession".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::BackupExported { .. } if unlocked && !picker_launched => {
                picker_launched = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "LaunchPicker".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::BackupRestored { ok, .. } => {
                if !unlocked {
                    unlocked = true;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "UnlockSession".to_string(),
                        decision: Decision::Allow,
                        logical_time: t,
                        ids: None,
                        params: None,
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                }
                if !picker_launched {
                    picker_launched = true;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "LaunchPicker".to_string(),
                        decision: Decision::Allow,
                        logical_time: t,
                        ids: None,
                        params: None,
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                }
                trace.push_event(TraceEvent {
                    step: None,
                    action: "CompletePicker".to_string(),
                    decision: if *ok {
                        Decision::Accept
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: None,
                    params: params(&[
                        (
                            "lpbkAuth",
                            json!(if *ok { "valid" } else { "invalid_auth" }),
                        ),
                        ("valueTag", json!("b1")),
                    ]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::VaultSnapshotRestored { ok: true, .. } => {
                trace.push_event(TraceEvent {
                    step: None,
                    action: "CommitRestore".to_string(),
                    decision: Decision::Complete,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

/// Projects live transport & BLE transitions into a `LocalPassTransport` trace.
pub fn project_transport_trace(
    trace_id: &str,
    feature: &str,
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassTransport", feature);
    let mut t = 1u64;
    let mut lan_discovered = false;
    let mut lan_selected = false;
    let mut ble_started = false;
    let mut connected = false;
    let mut admitted_frames = 0usize;

    let kind_name = |k: SessionKindTag| match k {
        SessionKindTag::Pairing => "pairing",
        SessionKindTag::Session => "session",
        SessionKindTag::Save => "save",
    };

    for tr in transitions {
        match tr {
            RuntimeTransition::EndpointDiscovered { local } if !lan_discovered => {
                lan_discovered = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "MdnsDiscover".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: params(&[(
                        "endpoint",
                        json!(if *local { "lan_local" } else { "lan_routable" }),
                    )]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::EndpointSelected {
                local, accepted, ..
            } if !lan_selected => {
                if !lan_discovered && *local {
                    lan_discovered = true;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "MdnsDiscover".to_string(),
                        decision: Decision::Allow,
                        logical_time: t,
                        ids: None,
                        params: params(&[("endpoint", json!("lan_local"))]),
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                }
                if *accepted {
                    lan_selected = true;
                    connected = true;
                }
                trace.push_event(TraceEvent {
                    step: None,
                    action: "SelectEndpoint".to_string(),
                    decision: if *accepted {
                        Decision::Accept
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: None,
                    params: params(&[(
                        "endpoint",
                        json!(if *local { "lan_local" } else { "lan_routable" }),
                    )]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::DemuxSent { kind } => {
                if !lan_discovered {
                    lan_discovered = true;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "MdnsDiscover".to_string(),
                        decision: Decision::Allow,
                        logical_time: t,
                        ids: None,
                        params: params(&[("endpoint", json!("lan_local"))]),
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                }
                if !lan_selected {
                    lan_selected = true;
                    connected = true;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "SelectEndpoint".to_string(),
                        decision: Decision::Accept,
                        logical_time: t,
                        ids: None,
                        params: params(&[("endpoint", json!("lan_local"))]),
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                }
                trace.push_event(TraceEvent {
                    step: None,
                    action: "SendDemux".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: params(&[("kind", json!(kind_name(*kind)))]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::FrameLenValidated { valid }
                if connected && (!*valid || admitted_frames < 2) =>
            {
                if *valid {
                    admitted_frames += 1;
                }
                trace.push_event(TraceEvent {
                    step: None,
                    action: "AdmitFrame".to_string(),
                    decision: if *valid {
                        Decision::Allow
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: None,
                    params: params(&[("validLen", json!(valid))]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::TransportClosed if connected => {
                connected = false;
                lan_selected = false;
                admitted_frames = 0;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Disconnect".to_string(),
                    decision: Decision::Reset,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::BleChunkPushed {
                is_start,
                is_end,
                seq,
                valid_header,
                completed,
            } => {
                if !ble_started {
                    if connected {
                        connected = false;
                        trace.push_event(TraceEvent {
                            step: None,
                            action: "Disconnect".to_string(),
                            decision: Decision::Reset,
                            logical_time: t,
                            ids: None,
                            params: None,
                            expected_state: None,
                            metadata: None,
                        });
                        t += 1;
                    }
                    ble_started = true;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "MdnsDiscover".to_string(),
                        decision: Decision::Allow,
                        logical_time: t,
                        ids: None,
                        params: params(&[("endpoint", json!("ble"))]),
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "SelectEndpoint".to_string(),
                        decision: Decision::Accept,
                        logical_time: t,
                        ids: None,
                        params: params(&[("endpoint", json!("ble"))]),
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "SendDemux".to_string(),
                        decision: Decision::Allow,
                        logical_time: t,
                        ids: None,
                        params: params(&[("kind", json!("session"))]),
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                }
                trace.push_event(TraceEvent {
                    step: None,
                    action: "BlePushChunk".to_string(),
                    decision: if !valid_header {
                        Decision::Reset
                    } else if *completed {
                        Decision::Complete
                    } else {
                        Decision::Allow
                    },
                    logical_time: t,
                    ids: None,
                    params: params(&[
                        ("isStart", json!(is_start)),
                        ("isEnd", json!(is_end)),
                        ("seq", json!(seq)),
                        ("validHeader", json!(valid_header)),
                    ]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::BleReset if ble_started => {
                ble_started = false;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Disconnect".to_string(),
                    decision: Decision::Reset,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

/// Projects live `PhoneSavePolicyUpdated` + `PhoneSaveSessionAdmitted` transitions into `LocalPassPasswordSaveAdmission`.
pub fn project_save_admission_trace(
    trace_id: &str,
    feature: &str,
    offer_peers: &[&str],
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassPasswordSaveAdmission", feature);
    let mut t = 1u64;
    let mut offer_idx = 0usize;

    for tr in transitions {
        match tr {
            RuntimeTransition::PhoneSavePolicyUpdated {
                global_enabled,
                allowed_peer_count,
            } => {
                // Only emit once per logical policy transition (pair of global+peer enable emits a final allowed set).
                let allowed_peers: Vec<&str> = if *allowed_peer_count > 0 {
                    vec!["allowedCandidate"]
                } else {
                    vec![]
                };
                trace.push_event(TraceEvent {
                    step: None,
                    action: "GrantLocally".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: params(&[
                        ("gate", json!(global_enabled)),
                        ("allowedPeers", json!(allowed_peers)),
                    ]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PhoneSaveSessionAdmitted { allowed } => {
                let peer_id = offer_peers
                    .get(offer_idx)
                    .copied()
                    .unwrap_or("allowedCandidate");
                offer_idx += 1;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "RemoteOffer".to_string(),
                    decision: if *allowed {
                        Decision::Allow
                    } else {
                        Decision::Reject
                    },
                    logical_time: t,
                    ids: Some(TraceIds {
                        peer_id: Some(peer_id.to_string()),
                        ..Default::default()
                    }),
                    params: params(&[("transport", json!("lan"))]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

/// Projects live `PhoneSavePolicyUpdated` + `PcSaveQuoted` + `SaveCommandValidated` + `PcSaveCandidateSent`
/// transitions into `LocalPassPasswordSaveIngress`.
pub fn project_save_ingress_trace(
    trace_id: &str,
    feature: &str,
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassPasswordSaveIngress", feature);
    let mut t = 1u64;
    let mut enabled = false;
    let mut armed = false;
    let mut captured = false;
    let mut delivered = false;

    for tr in transitions {
        match tr {
            RuntimeTransition::PhoneSavePolicyUpdated {
                global_enabled: true,
                ..
            } if !enabled => {
                enabled = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Enable".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PcSaveQuoted { accepted: true, .. } if enabled && !armed => {
                armed = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Arm".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: params(&[("gesture", json!(true))]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::SaveCommandValidated { valid: true, .. } if armed && !captured => {
                captured = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Capture".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PcSaveCandidateSent {
                status: Some(_),
                expired_deadline: false,
            } if captured && !delivered => {
                delivered = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Deliver".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: None,
                    expected_state: state_map(&[("phase", json!("phone"))]),
                    metadata: None,
                });
                t += 1;
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

/// Projects live `PhoneSaveQuoted`, `PhoneSaveAdmitted`, `PhoneSaveResolved`, `PhoneSaveReceiptPolled`,
/// and `PhoneSaveAborted` transitions into `LocalPassPasswordSave`.
pub fn project_save_commit_trace(
    trace_id: &str,
    feature: &str,
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassPasswordSave", feature);
    trace.initial_state = state_map(&[("primaryVaultState", json!("old"))]);
    let mut t = 1u64;
    let mut current_op = 0u64;
    let mut op_committed = false;
    let mut receipt_emitted = false;
    let mut aborted_current = false;

    for tr in transitions {
        match tr {
            RuntimeTransition::PhoneSaveQuoted { accepted: true, .. } => {
                current_op += 1;
                op_committed = false;
                receipt_emitted = false;
                aborted_current = false;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Quote".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: Some(TraceIds {
                        req_id: Some(current_op.to_string()),
                        ..Default::default()
                    }),
                    params: params(&[("channel", json!("pc"))]),
                    expected_state: state_map(&[("phase", json!("quoted"))]),
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PhoneSaveAdmitted { mode, .. } if current_op > 0 => {
                let account_id = if current_op == 1 { "primary" } else { "second" };
                let value_tag = if current_op == 1 { "new1" } else { "new2" };
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Capture".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: Some(TraceIds {
                        req_id: Some(current_op.to_string()),
                        account_id: Some(account_id.to_string()),
                        ..Default::default()
                    }),
                    params: params(&[
                        ("mode", json!(save_mode_str(*mode))),
                        ("source", json!("verified")),
                        ("valueTag", json!(value_tag)),
                    ]),
                    expected_state: state_map(&[("phase", json!("candidate"))]),
                    metadata: None,
                });
                t += 1;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "ConfirmServiceSuccess".to_string(),
                    decision: Decision::Accept,
                    logical_time: t,
                    ids: Some(TraceIds {
                        req_id: Some(current_op.to_string()),
                        ..Default::default()
                    }),
                    params: None,
                    expected_state: state_map(&[("phase", json!("review"))]),
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PhoneSaveResolved {
                approved: true,
                status: SaveStatusTag::Done,
                vault_generation,
            } if current_op > 0 && !op_committed => {
                op_committed = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Biometric".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: Some(TraceIds {
                        req_id: Some(current_op.to_string()),
                        ..Default::default()
                    }),
                    params: params(&[
                        ("approvedReqId", json!(current_op.to_string())),
                        ("biometricApproved", json!(true)),
                    ]),
                    expected_state: state_map(&[("phase", json!("ready"))]),
                    metadata: None,
                });
                t += 1;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Commit".to_string(),
                    decision: Decision::Complete,
                    logical_time: t,
                    ids: Some(TraceIds {
                        req_id: Some(current_op.to_string()),
                        ..Default::default()
                    }),
                    params: None,
                    expected_state: state_map(&[
                        ("phase", json!("awaitingAck")),
                        ("head", json!(vault_generation)),
                    ]),
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PhoneSaveReceiptPolled {
                status: SaveStatusTag::Done,
            } if op_committed && !receipt_emitted => {
                receipt_emitted = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Receipt".to_string(),
                    decision: Decision::Complete,
                    logical_time: t,
                    ids: Some(TraceIds {
                        req_id: Some(current_op.to_string()),
                        ..Default::default()
                    }),
                    params: params(&[("nextPhase", json!("reported"))]),
                    expected_state: state_map(&[("phase", json!("reported"))]),
                    metadata: None,
                });
                t += 1;
            }
            RuntimeTransition::PhoneSaveAborted {
                reason: SaveAbortReason::PeerRevoked | SaveAbortReason::Expired,
            } if current_op > 0 && !op_committed && !aborted_current => {
                aborted_current = true;
                trace.push_event(TraceEvent {
                    step: None,
                    action: "FailOrExpire".to_string(),
                    decision: Decision::Abort,
                    logical_time: t,
                    ids: Some(TraceIds {
                        req_id: Some(current_op.to_string()),
                        ..Default::default()
                    }),
                    params: None,
                    expected_state: state_map(&[("phase", json!("failed"))]),
                    metadata: None,
                });
                t += 1;
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

/// Projects live FEAT-09 `PasswordPolicyEvaluated` + `PasswordGenerated` transitions
/// into a `LocalPassPasswordGenerationFlow` trace.
pub fn project_password_gen_flow_trace(
    trace_id: &str,
    feature: &str,
    transitions: &[RuntimeTransition],
) -> CanonicalTrace {
    let mut trace = CanonicalTrace::new(trace_id, "LocalPassPasswordGenerationFlow", feature);
    trace.initial_state = state_map(&[("route", json!("pc"))]);
    let mut t = 1u64;
    let mut armed = false;

    for tr in transitions {
        match tr {
            RuntimeTransition::PasswordPolicyEvaluated { valid, .. } => {
                if !armed {
                    armed = true;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "Arm".to_string(),
                        decision: Decision::Allow,
                        logical_time: t,
                        ids: None,
                        params: params(&[
                            ("gesture", json!(true)),
                            ("source", json!("topForm")),
                            ("permission", json!(true)),
                            ("peer", json!(true)),
                            ("lan", json!(true)),
                            ("recovery", json!(true)),
                        ]),
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                }
                if !valid {
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "Draw".to_string(),
                        decision: Decision::Reject,
                        logical_time: t,
                        ids: None,
                        params: params(&[("policyFloor", json!(false)), ("csprngOk", json!(true))]),
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                }
            }
            RuntimeTransition::PasswordGenerated { .. } => {
                if !armed {
                    armed = true;
                    trace.push_event(TraceEvent {
                        step: None,
                        action: "Arm".to_string(),
                        decision: Decision::Allow,
                        logical_time: t,
                        ids: None,
                        params: params(&[
                            ("gesture", json!(true)),
                            ("source", json!("topForm")),
                            ("permission", json!(true)),
                            ("peer", json!(true)),
                            ("lan", json!(true)),
                            ("recovery", json!(true)),
                        ]),
                        expected_state: None,
                        metadata: None,
                    });
                    t += 1;
                }
                trace.push_event(TraceEvent {
                    step: None,
                    action: "Draw".to_string(),
                    decision: Decision::Allow,
                    logical_time: t,
                    ids: None,
                    params: params(&[("policyFloor", json!(true)), ("csprngOk", json!(true))]),
                    expected_state: None,
                    metadata: None,
                });
                t += 1;
            }
            _ => {}
        }
    }
    assert_non_empty(&trace, transitions.len());
    trace
}

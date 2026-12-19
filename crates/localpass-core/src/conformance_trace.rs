//! Feature-gated, zero-secret runtime transition observer for bidirectional TLA+ conformance.
//!
//! Only enabled when `--features conformance-trace` is active. Production default builds
//! compile this module out completely. Emitted events carry only synthetic tags, booleans,
//! and abstract state labels — never passwords, vault plaintext, TOTP seeds, recovery keys,
//! raw cryptographic material, or non-synthetic hostnames (`LP-SEC-004`).

use std::sync::{Arc, RwLock};

use url::{Host, Url};

const SYNTHETIC_EXACT_HOSTS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "::1",
    "example",
    "test",
    "invalid",
];
const SYNTHETIC_SUFFIXES: &[&str] = &[
    ".example",
    ".example.com",
    ".example.org",
    ".example.net",
    ".test",
    ".invalid",
    ".local",
];

/// Abstract session demux kind tag for conformance events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKindTag {
    Pairing,
    Session,
    Save,
}

/// Abstract fill action tag for conformance events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillActionTag {
    Login,
    Totp,
}

/// Abstract fill response status tag for conformance events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillStatusTag {
    Approved,
    Denied,
    NotFound,
    Expired,
    OriginMismatch,
}

/// Outcome of a `ReplayGuard` or `ScopedReplayGuard` check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayOutcome {
    Accepted,
    ReplayDetected,
    ClockSkewOrExpired,
    CacheFull,
}

/// Reason a fill request was rejected before approval UI admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillRejectReason {
    ReplayOrSkew,
    OriginMismatch,
}

/// Abstract password-save mode tag for conformance events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveModeTag {
    Create,
    Replace,
}

/// Abstract password-save status tag for conformance events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveStatusTag {
    Pending,
    Done,
    NotSaved,
    Unknown,
}

/// Reason a pending or quoted save operation was aborted by `SaveCoordinator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveAbortReason {
    Expired,
    PeerRevoked,
    GlobalRevoked,
}

/// Abstract, secret-free runtime transition emitted by live production state machines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeTransition {
    // --- localpass-core ---
    OriginValidated {
        allowed: bool,
        cross_origin: bool,
        idn_warning: bool,
        origin_tag: String,
        top_origin_tag: String,
    },
    ReplayChecked {
        scoped: bool,
        req_tag: u64,
        outcome: ReplayOutcome,
    },
    FrameLenValidated {
        valid: bool,
    },
    BleChunkPushed {
        is_start: bool,
        is_end: bool,
        seq: u16,
        valid_header: bool,
        completed: bool,
    },
    BleReset,
    QrPayloadValidated {
        valid: bool,
        expired: bool,
    },
    SaveCommandValidated {
        mode: SaveModeTag,
        valid: bool,
    },
    PasswordPolicyEvaluated {
        valid: bool,
        bit_strength: u32,
    },
    PasswordGenerated {
        length: usize,
        bit_strength: u32,
    },

    // --- localpass-transport ---
    EndpointDiscovered {
        local: bool,
    },
    EndpointSelected {
        kind: SessionKindTag,
        local: bool,
        accepted: bool,
    },
    DemuxSent {
        kind: SessionKindTag,
    },
    DemuxReceived {
        kind: Option<SessionKindTag>,
    },
    TransportClosed,

    // --- localpass-vault ---
    VaultUnlocked {
        ok: bool,
    },
    VaultWriteStarted,
    VaultWriteCommitted {
        ok: bool,
        entry_count: usize,
    },
    VaultLocked {
        was_unlocked: bool,
    },
    BackupExported {
        entry_count: usize,
    },
    BackupRestored {
        ok: bool,
        entry_count: usize,
    },
    VaultSnapshotRestored {
        ok: bool,
        entry_count: usize,
    },
    PasswordHistoryDisplaced {
        strict: bool,
        ok: bool,
        has_pinned: bool,
        recent_len: usize,
    },

    // --- localpass-pc-helper ---
    PcPairStarted {
        valid_token: bool,
    },
    PcPairPeerConnected {
        key_conflict: bool,
        accepted: bool,
    },
    PcPairSasDecided {
        confirmed: bool,
    },
    PcPairTrustCommitted {
        rolled_back: bool,
    },
    PcPairExpired,
    PcPairRejected,
    PcUnpaired {
        removed: bool,
    },
    PcFillStarted {
        action: FillActionTag,
        origin_tag: String,
        top_origin_tag: String,
    },
    PcFillResponseReceived {
        status: FillStatusTag,
        ttl_ms: Option<u32>,
    },
    PcFillTimedOut,
    PcFillCancelled,
    PcFillTtlEvaluated {
        expired: bool,
        ttl_ms: u32,
    },
    PcSaveQuoted {
        accepted: bool,
        ttl_ms: Option<u32>,
    },
    PcSaveCandidateSent {
        status: Option<SaveStatusTag>,
        expired_deadline: bool,
    },
    PcSaveControlSent {
        cancel: bool,
        status: Option<SaveStatusTag>,
    },

    // --- localpass-phone-sim ---
    PhonePairConnected {
        key_conflict: bool,
        accepted: bool,
    },
    PhonePairSasDecided {
        confirmed: bool,
    },
    PhonePairTrustCommitted,
    PhoneFillAdmitted {
        req_tag: u64,
        action: FillActionTag,
        origin_tag: String,
        top_origin_tag: String,
        idn_warning: bool,
    },
    PhoneFillApproved {
        req_tag: u64,
        origin_tag: String,
        ttl_ms: u32,
    },
    PhoneFillDenied {
        req_tag: u64,
    },
    PhoneFillNotFound {
        req_tag: u64,
    },
    PhoneFillExpired {
        req_tag: u64,
    },
    PhoneFillRejected {
        req_tag: u64,
        reason: FillRejectReason,
        origin_tag: String,
        top_origin_tag: String,
    },
    PhoneConcurrentFillDenied {
        req_tag: u64,
    },
    PhoneSavePolicyUpdated {
        global_enabled: bool,
        allowed_peer_count: usize,
    },
    PhoneSaveSessionAdmitted {
        allowed: bool,
    },
    PhoneSaveQuoted {
        accepted: bool,
        ttl_ms: Option<u32>,
    },
    PhoneSaveAdmitted {
        mode: SaveModeTag,
        status: SaveStatusTag,
    },
    PhoneSaveResolved {
        approved: bool,
        status: SaveStatusTag,
        vault_generation: u64,
    },
    PhoneSaveReceiptPolled {
        status: SaveStatusTag,
    },
    PhoneSaveCancelled {
        status: SaveStatusTag,
        owner_matched: bool,
    },
    PhoneSaveAborted {
        reason: SaveAbortReason,
    },
}

/// Sink for live runtime transitions during conformance testing.
pub trait ConformanceObserver: Send + Sync {
    fn on_event(&self, event: &RuntimeTransition);
}

static OBSERVER: RwLock<Option<Arc<dyn ConformanceObserver>>> = RwLock::new(None);

/// Installs or replaces the global conformance observer, returning the previous one if any.
pub fn set_observer(
    observer: Option<Arc<dyn ConformanceObserver>>,
) -> Option<Arc<dyn ConformanceObserver>> {
    let mut guard = OBSERVER
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    std::mem::replace(&mut *guard, observer)
}

/// Removes any currently installed global conformance observer.
pub fn clear_observer() {
    let _ = set_observer(None);
}

/// Emits a transition event to the active observer, if one is installed.
///
/// The read lock is dropped before invoking `on_event` so observers can safely re-enter.
pub fn emit(event: RuntimeTransition) {
    let observer = {
        let guard = OBSERVER
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.as_ref().cloned()
    };
    if let Some(obs) = observer {
        obs.on_event(&event);
    }
}

/// Maps a 16-byte request ID to a compact numeric synthetic tag without leaking hex blobs.
pub fn synthetic_req_tag(request_id: &[u8; 16]) -> u64 {
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&request_id[8..16]);
    u64::from_be_bytes(tail)
}

fn is_synthetic_host(host: &str) -> bool {
    let lower = host
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    SYNTHETIC_EXACT_HOSTS.contains(&lower.as_str())
        || SYNTHETIC_SUFFIXES
            .iter()
            .any(|suffix| lower.ends_with(suffix))
}

/// Preserves canonical synthetic origins (`.example`, `.test`, `.invalid`, `.local`, loopback)
/// and redacts any non-synthetic hostname to `"https://redacted.invalid"` (`LP-SEC-004`).
pub fn sanitize_origin_tag(raw: &str) -> String {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return "https://redacted.invalid".to_string();
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return "https://redacted.invalid".to_string();
    }
    let host = match parsed.host() {
        Some(Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => format!("[{v6}]"),
        None => return "https://redacted.invalid".to_string(),
    };
    if !is_synthetic_host(&host) {
        return "https://redacted.invalid".to_string();
    }
    match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

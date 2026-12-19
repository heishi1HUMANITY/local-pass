use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use localpass_core::save::{SaveMode, SaveStatus, MAX_SAVE_QUOTE_TTL_MS};
use localpass_core::{OriginValidator, ReplayGuard, ScopedReplayGuard};
use localpass_vault::NewVaultEntry;
use rand::{rngs::OsRng, RngCore};
use tokio::sync::{oneshot, Mutex};
use tokio::time::Instant;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::approval_ui::{ApprovalDecision, ApprovalSelection, PendingApprovalInput};
use crate::server::ApprovalMode;
use crate::state::PhoneState;

pub const SAVE_QUOTE_TTL_MS: u32 = MAX_SAVE_QUOTE_TTL_MS;
pub const SAVE_CANDIDATE_TTL_MS: u64 = 60_000;
pub const SAVE_RECEIPT_TTL_MS: u64 = 120_000;
pub const SAVE_RATE_WINDOW_MS: u64 = 60_000;
pub const MAX_QUOTE_ATTEMPTS_PER_WINDOW: usize = 3;
pub const MAX_CONTROL_ATTEMPTS_PER_WINDOW: usize = 20;
pub const MAX_RATE_TRACKED_OWNERS: usize = 64;
pub const MAX_CONCURRENT_QUOTES: usize = 4;
pub const MAX_ACTIVE_SLOTS: usize = 4;

#[derive(Clone)]
struct QuoteRecord {
    owner: [u8; 32],
    session_id: u64,
    base_generation: u64,
    vault_fingerprint: [u8; 32],
    deadline_ms: u64,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct PendingSave {
    #[zeroize(skip)]
    owner: [u8; 32],
    #[zeroize(skip)]
    base_generation: u64,
    #[zeroize(skip)]
    vault_fingerprint: [u8; 32],
    #[zeroize(skip)]
    origin: String,
    #[zeroize(skip)]
    username: String,
    #[zeroize(skip)]
    mode: SaveMode,
    password: Zeroizing<String>,
    #[zeroize(skip)]
    deadline_ms: u64,
    #[zeroize(skip)]
    approval_id: Option<String>,
}

#[derive(Clone)]
struct ReceiptRecord {
    owner: [u8; 32],
    status: SaveStatus,
    expires_ms: u64,
}

pub(crate) enum AdmitResolution {
    Immediate(SaveStatus),
    Pending {
        approval_id: String,
        rx: oneshot::Receiver<ApprovalSelection>,
        deadline: Instant,
    },
}

/// Runtime-owned authority for FEAT-08 `0x03` (`localpass-v1-save`) sessions.
///
/// Lock hierarchy: callers MUST always acquire `PhoneState` before `SaveCoordinator`,
/// and `SaveCoordinator` before `ApprovalQueue`, never in reverse.
pub struct SaveCoordinator {
    mono_origin: Instant,
    replay: ScopedReplayGuard,
    quotes: HashMap<[u8; 16], QuoteRecord>,
    pending: HashMap<[u8; 16], PendingSave>,
    receipts: HashMap<[u8; 16], ReceiptRecord>,
    quote_attempts: HashMap<[u8; 32], Vec<u64>>,
    control_attempts: HashMap<[u8; 32], Vec<u64>>,
}

impl Default for SaveCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl SaveCoordinator {
    pub fn new() -> Self {
        Self {
            mono_origin: Instant::now(),
            replay: ScopedReplayGuard::new(),
            quotes: HashMap::new(),
            pending: HashMap::new(),
            receipts: HashMap::new(),
            quote_attempts: HashMap::new(),
            control_attempts: HashMap::new(),
        }
    }

    pub fn quote_count(&self) -> usize {
        self.quotes.len()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn receipt_count(&self) -> usize {
        self.receipts.len()
    }

    pub fn mono_now_ms(&self) -> u64 {
        u64::try_from(self.mono_origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn owner_label(owner: &[u8; 32]) -> String {
        URL_SAFE_NO_PAD.encode(owner)
    }

    fn check_rate(
        table: &mut HashMap<[u8; 32], Vec<u64>>,
        owner: [u8; 32],
        limit: usize,
        mono_now_ms: u64,
    ) -> bool {
        for attempts in table.values_mut() {
            attempts.retain(|&at| mono_now_ms.saturating_sub(at) < SAVE_RATE_WINDOW_MS);
        }
        table.retain(|_, attempts| !attempts.is_empty());
        if !table.contains_key(&owner) && table.len() >= MAX_RATE_TRACKED_OWNERS {
            return false;
        }
        let attempts = table.entry(owner).or_default();
        if attempts.len() >= limit {
            return false;
        }
        attempts.push(mono_now_ms);
        true
    }

    /// Expires stale quotes, pending operations, and receipts, returning any
    /// `approval_id`s that callers must cancel from `ApprovalQueue`.
    pub fn expire_at(&mut self, mono_now_ms: u64) -> Vec<String> {
        #[cfg(feature = "conformance-trace")]
        let quotes_before = self.quotes.len();
        self.quotes.retain(|_, q| q.deadline_ms > mono_now_ms);

        let expired_ops: Vec<[u8; 16]> = self
            .pending
            .iter()
            .filter(|(_, p)| p.deadline_ms <= mono_now_ms)
            .map(|(op_id, _)| *op_id)
            .collect();
        let mut expired_approval_ids = Vec::new();
        for op_id in expired_ops {
            if let Some(mut entry) = self.pending.remove(&op_id) {
                if let Some(approval_id) = entry.approval_id.take() {
                    expired_approval_ids.push(approval_id);
                }
                let owner = entry.owner;
                drop(entry);
                self.receipts.insert(
                    op_id,
                    ReceiptRecord {
                        owner,
                        status: SaveStatus::NotSaved,
                        expires_ms: mono_now_ms.saturating_add(SAVE_RECEIPT_TTL_MS),
                    },
                );
            }
        }

        self.receipts.retain(|_, r| r.expires_ms > mono_now_ms);
        #[cfg(feature = "conformance-trace")]
        if self.quotes.len() < quotes_before || !expired_approval_ids.is_empty() {
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PhoneSaveAborted {
                    reason: localpass_core::conformance_trace::SaveAbortReason::Expired,
                },
            );
        }
        expired_approval_ids
    }

    pub fn end_session(&mut self, session_id: u64) {
        self.quotes.retain(|_, q| q.session_id != session_id);
    }

    pub fn revoke_peer(&mut self, owner: &[u8; 32]) -> Vec<String> {
        #[cfg(feature = "conformance-trace")]
        let quotes_before = self.quotes.len();
        self.quotes.retain(|_, q| &q.owner != owner);
        let op_ids: Vec<[u8; 16]> = self
            .pending
            .iter()
            .filter(|(_, p)| &p.owner == owner)
            .map(|(op_id, _)| *op_id)
            .collect();
        let mut cancel_ids = Vec::new();
        for op_id in op_ids {
            if let Some(mut entry) = self.pending.remove(&op_id) {
                if let Some(id) = entry.approval_id.take() {
                    cancel_ids.push(id);
                }
            }
        }
        self.receipts.retain(|_, r| &r.owner != owner);
        #[cfg(feature = "conformance-trace")]
        if self.quotes.len() < quotes_before || !cancel_ids.is_empty() {
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PhoneSaveAborted {
                    reason: localpass_core::conformance_trace::SaveAbortReason::PeerRevoked,
                },
            );
        }
        cancel_ids
    }

    pub fn revoke_all(&mut self) -> Vec<String> {
        #[cfg(feature = "conformance-trace")]
        let had_items = !self.quotes.is_empty() || !self.pending.is_empty();
        self.quotes.clear();
        let mut cancel_ids = Vec::new();
        for (_, mut entry) in self.pending.drain() {
            if let Some(id) = entry.approval_id.take() {
                cancel_ids.push(id);
            }
        }
        self.receipts.clear();
        #[cfg(feature = "conformance-trace")]
        if had_items {
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PhoneSaveAborted {
                    reason: localpass_core::conformance_trace::SaveAbortReason::GlobalRevoked,
                },
            );
        }
        cancel_ids
    }

    #[allow(clippy::too_many_arguments)]
    pub fn quote_at(
        &mut self,
        state: &PhoneState,
        owner: [u8; 32],
        session_id: u64,
        request_id: [u8; 16],
        timestamp_ms: u64,
        wall_now_ms: u64,
        mono_now_ms: u64,
    ) -> (Option<([u8; 16], u32)>, Vec<String>) {
        let expired_ids = self.expire_at(mono_now_ms);
        if !state.is_save_authorized(&owner) {
            return (None, expired_ids);
        }
        if !Self::check_rate(
            &mut self.quote_attempts,
            owner,
            MAX_QUOTE_ATTEMPTS_PER_WINDOW,
            mono_now_ms,
        ) {
            return (None, expired_ids);
        }
        if self.quotes.values().any(|q| q.owner == owner)
            || self.pending.values().any(|p| p.owner == owner)
            || self.quotes.len() >= MAX_CONCURRENT_QUOTES
            || self.pending.len() + self.receipts.len() >= MAX_ACTIVE_SLOTS
        {
            return (None, expired_ids);
        }
        let owner_label = Self::owner_label(&owner);
        if self
            .replay
            .check_and_record(
                &owner_label,
                &request_id,
                timestamp_ms,
                wall_now_ms,
                mono_now_ms,
            )
            .is_err()
        {
            return (None, expired_ids);
        }

        let Ok(vault_fingerprint) = state.vault_file_fingerprint() else {
            return (None, expired_ids);
        };
        let mut operation_id = [0u8; 16];
        OsRng.fill_bytes(&mut operation_id);
        if self.quotes.contains_key(&operation_id)
            || self.pending.contains_key(&operation_id)
            || self.receipts.contains_key(&operation_id)
        {
            return (None, expired_ids);
        }
        self.quotes.insert(
            operation_id,
            QuoteRecord {
                owner,
                session_id,
                base_generation: state.vault_generation(),
                vault_fingerprint,
                deadline_ms: mono_now_ms.saturating_add(u64::from(SAVE_QUOTE_TTL_MS)),
            },
        );
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PhoneSaveQuoted {
                accepted: true,
                ttl_ms: Some(SAVE_QUOTE_TTL_MS),
            },
        );
        (Some((operation_id, SAVE_QUOTE_TTL_MS)), expired_ids)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn admit_at(
        &mut self,
        state: &mut PhoneState,
        owner: [u8; 32],
        pc_name: &str,
        session_id: u64,
        request_id: [u8; 16],
        timestamp_ms: u64,
        operation_id: [u8; 16],
        origin: String,
        top_level_origin: String,
        mode: SaveMode,
        username: String,
        new_password: Zeroizing<String>,
        approval_mode: &ApprovalMode,
        wall_now_ms: u64,
        mono_now_ms: u64,
    ) -> (AdmitResolution, Vec<String>) {
        let expired_ids = self.expire_at(mono_now_ms);
        if !state.is_save_authorized(&owner) {
            return (
                AdmitResolution::Immediate(SaveStatus::NotSaved),
                expired_ids,
            );
        }
        let Some(quote_ref) = self.quotes.get(&operation_id) else {
            return (
                AdmitResolution::Immediate(SaveStatus::NotSaved),
                expired_ids,
            );
        };
        if quote_ref.owner != owner || quote_ref.session_id != session_id {
            return (
                AdmitResolution::Immediate(SaveStatus::NotSaved),
                expired_ids,
            );
        }
        let Ok(current_fp) = state.vault_file_fingerprint() else {
            return (
                AdmitResolution::Immediate(SaveStatus::NotSaved),
                expired_ids,
            );
        };
        if quote_ref.base_generation != state.vault_generation()
            || quote_ref.vault_fingerprint != current_fp
        {
            self.quotes.remove(&operation_id);
            return (
                AdmitResolution::Immediate(SaveStatus::NotSaved),
                expired_ids,
            );
        }
        if self.pending.len() + self.receipts.len() >= MAX_ACTIVE_SLOTS {
            return (
                AdmitResolution::Immediate(SaveStatus::NotSaved),
                expired_ids,
            );
        }
        let owner_label = Self::owner_label(&owner);
        if self
            .replay
            .check_and_record(
                &owner_label,
                &request_id,
                timestamp_ms,
                wall_now_ms,
                mono_now_ms,
            )
            .is_err()
        {
            return (
                AdmitResolution::Immediate(SaveStatus::NotSaved),
                expired_ids,
            );
        }

        // Strict HTTPS-only canonical origin validation (mirrors SaveCommand::validate + spec §3.5)
        let Ok(canon) =
            OriginValidator::new(false).validate_frame_origins(&origin, &top_level_origin)
        else {
            return (
                AdmitResolution::Immediate(SaveStatus::NotSaved),
                expired_ids,
            );
        };
        if canon.canonical != origin || canon.canonical != top_level_origin {
            return (
                AdmitResolution::Immediate(SaveStatus::NotSaved),
                expired_ids,
            );
        }

        let Some(quote) = self.quotes.remove(&operation_id) else {
            return (
                AdmitResolution::Immediate(SaveStatus::NotSaved),
                expired_ids,
            );
        };
        let candidate_deadline_ms = quote
            .deadline_ms
            .min(mono_now_ms.saturating_add(SAVE_CANDIDATE_TTL_MS));

        match approval_mode {
            ApprovalMode::AutoApprove => {
                let status =
                    apply_vault_save(state, &canon.canonical, &username, mode, new_password);
                self.receipts.insert(
                    operation_id,
                    ReceiptRecord {
                        owner,
                        status,
                        expires_ms: mono_now_ms.saturating_add(SAVE_RECEIPT_TTL_MS),
                    },
                );
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PhoneSaveAdmitted {
                        mode: save_mode_tag(mode),
                        status: save_status_tag(status),
                    },
                );
                (AdmitResolution::Immediate(status), expired_ids)
            }
            ApprovalMode::AutoDeny => {
                drop(new_password);
                self.receipts.insert(
                    operation_id,
                    ReceiptRecord {
                        owner,
                        status: SaveStatus::NotSaved,
                        expires_ms: mono_now_ms.saturating_add(SAVE_RECEIPT_TTL_MS),
                    },
                );
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PhoneSaveAdmitted {
                        mode: save_mode_tag(mode),
                        status: localpass_core::conformance_trace::SaveStatusTag::NotSaved,
                    },
                );
                (
                    AdmitResolution::Immediate(SaveStatus::NotSaved),
                    expired_ids,
                )
            }
            ApprovalMode::Interactive(queue) => {
                let action = match mode {
                    SaveMode::Create => "save_create",
                    SaveMode::Replace => "save_replace",
                };
                let (approval_id, rx) = queue
                    .enqueue(PendingApprovalInput {
                        pc_name: pc_name.to_string(),
                        origin: canon.canonical.clone(),
                        top_level_origin: canon.canonical.clone(),
                        action: action.to_string(),
                        idn_warning: canon.idn_warning,
                        raw_host: canon.ascii_host,
                        username: Some(username.clone()),
                        accounts: Vec::new(),
                    })
                    .await;
                self.pending.insert(
                    operation_id,
                    PendingSave {
                        owner,
                        base_generation: quote.base_generation,
                        vault_fingerprint: quote.vault_fingerprint,
                        origin: canon.canonical,
                        username,
                        mode,
                        password: new_password,
                        deadline_ms: candidate_deadline_ms,
                        approval_id: Some(approval_id.clone()),
                    },
                );
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PhoneSaveAdmitted {
                        mode: save_mode_tag(mode),
                        status: localpass_core::conformance_trace::SaveStatusTag::Pending,
                    },
                );
                let deadline = self.mono_origin + Duration::from_millis(candidate_deadline_ms);
                (
                    AdmitResolution::Pending {
                        approval_id,
                        rx,
                        deadline,
                    },
                    expired_ids,
                )
            }
        }
    }

    pub fn resolve_interactive_at(
        &mut self,
        state: &mut PhoneState,
        operation_id: [u8; 16],
        approved: bool,
        approval_id: &str,
        mono_now_ms: u64,
    ) -> (Option<SaveStatus>, Vec<String>) {
        let mut cancel_ids = self.expire_at(mono_now_ms);
        let Some(mut entry) = self.pending.remove(&operation_id) else {
            cancel_ids.push(approval_id.to_string());
            return (None, cancel_ids);
        };
        if let Some(id) = entry.approval_id.take() {
            cancel_ids.push(id);
        }
        let status = if approved
            && state.is_save_authorized(&entry.owner)
            && entry.deadline_ms > mono_now_ms
            && entry.base_generation == state.vault_generation()
            && state.vault_file_fingerprint().ok() == Some(entry.vault_fingerprint)
        {
            let password = Zeroizing::new(std::mem::take(&mut *entry.password));
            apply_vault_save(state, &entry.origin, &entry.username, entry.mode, password)
        } else {
            SaveStatus::NotSaved
        };
        let owner = entry.owner;
        drop(entry);
        self.receipts.insert(
            operation_id,
            ReceiptRecord {
                owner,
                status,
                expires_ms: mono_now_ms.saturating_add(SAVE_RECEIPT_TTL_MS),
            },
        );
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PhoneSaveResolved {
                approved,
                status: save_status_tag(status),
                vault_generation: state.vault_generation(),
            },
        );
        (Some(status), cancel_ids)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn status_at(
        &mut self,
        state: &PhoneState,
        owner: [u8; 32],
        request_id: [u8; 16],
        timestamp_ms: u64,
        operation_id: [u8; 16],
        wall_now_ms: u64,
        mono_now_ms: u64,
    ) -> (SaveStatus, Vec<String>) {
        let expired_ids = self.expire_at(mono_now_ms);
        if !state.is_save_authorized(&owner) {
            return (SaveStatus::Unknown, expired_ids);
        }
        if !Self::check_rate(
            &mut self.control_attempts,
            owner,
            MAX_CONTROL_ATTEMPTS_PER_WINDOW,
            mono_now_ms,
        ) {
            return (SaveStatus::Unknown, expired_ids);
        }
        let owner_label = Self::owner_label(&owner);
        if self
            .replay
            .check_and_record(
                &owner_label,
                &request_id,
                timestamp_ms,
                wall_now_ms,
                mono_now_ms,
            )
            .is_err()
        {
            return (SaveStatus::Unknown, expired_ids);
        }

        if let Some(entry) = self.pending.get(&operation_id) {
            let status = if entry.owner == owner {
                SaveStatus::Pending
            } else {
                SaveStatus::Unknown
            };
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PhoneSaveReceiptPolled {
                    status: save_status_tag(status),
                },
            );
            return (status, expired_ids);
        }
        let status = self
            .receipts
            .get(&operation_id)
            .filter(|r| r.owner == owner)
            .map(|r| r.status)
            .unwrap_or(SaveStatus::Unknown);
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PhoneSaveReceiptPolled {
                status: save_status_tag(status),
            },
        );
        (status, expired_ids)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cancel_at(
        &mut self,
        state: &PhoneState,
        owner: [u8; 32],
        request_id: [u8; 16],
        timestamp_ms: u64,
        operation_id: [u8; 16],
        wall_now_ms: u64,
        mono_now_ms: u64,
    ) -> (SaveStatus, Vec<String>) {
        let mut cancel_ids = self.expire_at(mono_now_ms);
        if !state.is_save_authorized(&owner) {
            return (SaveStatus::Unknown, cancel_ids);
        }
        if !Self::check_rate(
            &mut self.control_attempts,
            owner,
            MAX_CONTROL_ATTEMPTS_PER_WINDOW,
            mono_now_ms,
        ) {
            return (SaveStatus::Unknown, cancel_ids);
        }
        let owner_label = Self::owner_label(&owner);
        if self
            .replay
            .check_and_record(
                &owner_label,
                &request_id,
                timestamp_ms,
                wall_now_ms,
                mono_now_ms,
            )
            .is_err()
        {
            return (SaveStatus::Unknown, cancel_ids);
        }

        if self
            .pending
            .get(&operation_id)
            .is_some_and(|entry| entry.owner == owner)
        {
            if let Some(mut entry) = self.pending.remove(&operation_id) {
                if let Some(id) = entry.approval_id.take() {
                    cancel_ids.push(id);
                }
                drop(entry);
                self.receipts.insert(
                    operation_id,
                    ReceiptRecord {
                        owner,
                        status: SaveStatus::NotSaved,
                        expires_ms: mono_now_ms.saturating_add(SAVE_RECEIPT_TTL_MS),
                    },
                );
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PhoneSaveCancelled {
                        status: localpass_core::conformance_trace::SaveStatusTag::NotSaved,
                        owner_matched: true,
                    },
                );
                return (SaveStatus::NotSaved, cancel_ids);
            }
        }

        if self
            .quotes
            .get(&operation_id)
            .is_some_and(|q| q.owner == owner)
        {
            self.quotes.remove(&operation_id);
        }
        let owner_matched = self
            .receipts
            .get(&operation_id)
            .is_some_and(|r| r.owner == owner);
        let status = self
            .receipts
            .get(&operation_id)
            .filter(|r| r.owner == owner)
            .map(|r| r.status)
            .unwrap_or(SaveStatus::Unknown);
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PhoneSaveCancelled {
                status: save_status_tag(status),
                owner_matched,
            },
        );
        let _ = owner_matched;
        (status, cancel_ids)
    }
}

#[cfg(feature = "conformance-trace")]
fn save_mode_tag(mode: SaveMode) -> localpass_core::conformance_trace::SaveModeTag {
    match mode {
        SaveMode::Create => localpass_core::conformance_trace::SaveModeTag::Create,
        SaveMode::Replace => localpass_core::conformance_trace::SaveModeTag::Replace,
    }
}

#[cfg(feature = "conformance-trace")]
fn save_status_tag(status: SaveStatus) -> localpass_core::conformance_trace::SaveStatusTag {
    match status {
        SaveStatus::Pending => localpass_core::conformance_trace::SaveStatusTag::Pending,
        SaveStatus::Done => localpass_core::conformance_trace::SaveStatusTag::Done,
        SaveStatus::NotSaved => localpass_core::conformance_trace::SaveStatusTag::NotSaved,
        SaveStatus::Unknown => localpass_core::conformance_trace::SaveStatusTag::Unknown,
    }
}

pub(crate) async fn cancel_ui_ids(approval_mode: &ApprovalMode, ids: Vec<String>) {
    if let ApprovalMode::Interactive(queue) = approval_mode {
        for id in ids {
            queue.cancel(&id).await;
        }
    }
}

pub(crate) async fn handle_quote_command(
    state: &Arc<Mutex<PhoneState>>,
    coordinator: &Arc<Mutex<SaveCoordinator>>,
    approval_mode: &ApprovalMode,
    owner: [u8; 32],
    session_id: u64,
    request_id: [u8; 16],
    timestamp_ms: u64,
) -> Option<([u8; 16], u32)> {
    let wall_now = ReplayGuard::now_ms();
    let (res, cancel_ids) = {
        let state_guard = state.lock().await;
        let mut coord = coordinator.lock().await;
        let mono_now = coord.mono_now_ms();
        coord.quote_at(
            &state_guard,
            owner,
            session_id,
            request_id,
            timestamp_ms,
            wall_now,
            mono_now,
        )
    };
    cancel_ui_ids(approval_mode, cancel_ids).await;
    res
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_admit_command(
    state: &Arc<Mutex<PhoneState>>,
    coordinator: &Arc<Mutex<SaveCoordinator>>,
    approval_mode: &ApprovalMode,
    owner: [u8; 32],
    pc_name: &str,
    session_id: u64,
    request_id: [u8; 16],
    timestamp_ms: u64,
    operation_id: [u8; 16],
    origin: String,
    top_level_origin: String,
    mode: SaveMode,
    username: String,
    new_password: Zeroizing<String>,
) -> SaveStatus {
    let wall_now = ReplayGuard::now_ms();
    let (resolution, cancel_ids) = {
        let mut state_guard = state.lock().await;
        let mut coord = coordinator.lock().await;
        let mono_now = coord.mono_now_ms();
        coord
            .admit_at(
                &mut state_guard,
                owner,
                pc_name,
                session_id,
                request_id,
                timestamp_ms,
                operation_id,
                origin,
                top_level_origin,
                mode,
                username,
                new_password,
                approval_mode,
                wall_now,
                mono_now,
            )
            .await
    };
    cancel_ui_ids(approval_mode, cancel_ids).await;

    match resolution {
        AdmitResolution::Immediate(status) => status,
        AdmitResolution::Pending {
            approval_id,
            rx,
            deadline,
        } => {
            let state_clone = Arc::clone(state);
            let coord_clone = Arc::clone(coordinator);
            let mode_clone = approval_mode.clone();
            tokio::spawn(async move {
                let approved = match tokio::time::timeout_at(deadline, rx).await {
                    Ok(Ok(selection)) => selection.decision == ApprovalDecision::Approve,
                    _ => false,
                };
                let cancel_ids = {
                    let mut state_guard = state_clone.lock().await;
                    let mut coord = coord_clone.lock().await;
                    let mono_now = coord.mono_now_ms();
                    let (_, cancel_ids) = coord.resolve_interactive_at(
                        &mut state_guard,
                        operation_id,
                        approved,
                        &approval_id,
                        mono_now,
                    );
                    cancel_ids
                };
                cancel_ui_ids(&mode_clone, cancel_ids).await;
            });
            SaveStatus::Pending
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_control_command(
    state: &Arc<Mutex<PhoneState>>,
    coordinator: &Arc<Mutex<SaveCoordinator>>,
    approval_mode: &ApprovalMode,
    owner: [u8; 32],
    request_id: [u8; 16],
    timestamp_ms: u64,
    operation_id: [u8; 16],
    cancel: bool,
) -> SaveStatus {
    let wall_now = ReplayGuard::now_ms();
    let (status, cancel_ids) = {
        let state_guard = state.lock().await;
        let mut coord = coordinator.lock().await;
        let mono_now = coord.mono_now_ms();
        if cancel {
            coord.cancel_at(
                &state_guard,
                owner,
                request_id,
                timestamp_ms,
                operation_id,
                wall_now,
                mono_now,
            )
        } else {
            coord.status_at(
                &state_guard,
                owner,
                request_id,
                timestamp_ms,
                operation_id,
                wall_now,
                mono_now,
            )
        }
    };
    cancel_ui_ids(approval_mode, cancel_ids).await;
    status
}

fn apply_vault_save(
    state: &mut PhoneState,
    canonical_origin: &str,
    username: &str,
    mode: SaveMode,
    new_password: Zeroizing<String>,
) -> SaveStatus {
    let Ok(mut vault) = state.open_unlocked_vault() else {
        return SaveStatus::NotSaved;
    };
    let Ok(entries) = vault.list_entries() else {
        return SaveStatus::NotSaved;
    };
    let mut matches: Vec<_> = entries
        .into_iter()
        .filter(|e| e.origin == canonical_origin && e.username == username)
        .collect();

    match mode {
        SaveMode::Create => {
            if !matches.is_empty() {
                return SaveStatus::NotSaved;
            }
            if vault
                .add_entry(NewVaultEntry {
                    origin: canonical_origin.to_string(),
                    allow_subdomains: false,
                    username: username.to_string(),
                    secret: (*new_password).clone(),
                    totp_secret: None,
                })
                .is_err()
            {
                return SaveStatus::NotSaved;
            }
            state.bump_vault_generation();
            SaveStatus::Done
        }
        SaveMode::Replace => {
            if matches.len() != 1 {
                return SaveStatus::NotSaved;
            }
            let mut entry = matches.remove(0);
            let now = now_unix_secs();
            let Ok(Some(next_history)) =
                entry
                    .password_history
                    .displace_strict(&entry.secret, &new_password, now)
            else {
                return SaveStatus::NotSaved;
            };
            entry.secret = (*new_password).clone();
            entry.password_history = next_history;
            entry.updated_at = now;
            if vault.upsert_entry(entry).is_err() {
                return SaveStatus::NotSaved;
            }
            state.bump_vault_generation();
            SaveStatus::Done
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval_ui::ApprovalQueue;
    use localpass_core::StaticKeypair;
    use tempfile::TempDir;

    #[tokio::test]
    async fn save_coordinator_enforces_expiry_rate_limits_and_cas() {
        let dir = TempDir::new().unwrap();
        let mut state = PhoneState::init(dir.path(), Some("TestPhone".into())).unwrap();
        let pc_kp = StaticKeypair::generate().unwrap();
        let owner = *pc_kp.public_bytes();
        state
            .upsert_pc("pc-1".into(), "PC-1".into(), &owner)
            .unwrap();

        let mut coord = SaveCoordinator::new();
        let wall = ReplayGuard::now_ms();
        let mut mono = 1_000u64;

        // Default disabled: quote_at must reject until explicitly opted in.
        let (q0, _) = coord.quote_at(&state, owner, 0, [0; 16], wall, wall, mono);
        assert!(q0.is_none());
        state.set_remote_save_enabled(true).unwrap();
        state.set_peer_save_enabled("pc-1", true).unwrap();

        // 1. Quote rate limit: 3 allowed in 60s window, 4th rejected
        let (q1, _) = coord.quote_at(&state, owner, 1, [1; 16], wall, wall, mono);
        let op1 = q1.unwrap().0;
        coord.end_session(1);
        let (q2, _) = coord.quote_at(&state, owner, 2, [2; 16], wall, wall, mono + 1);
        assert!(q2.is_some());
        coord.end_session(2);
        let (q3, _) = coord.quote_at(&state, owner, 3, [3; 16], wall, wall, mono + 2);
        assert!(q3.is_some());
        coord.end_session(3);
        let (q4, _) = coord.quote_at(&state, owner, 4, [4; 16], wall, wall, mono + 3);
        assert!(q4.is_none());

        // Advance past 60s window -> quote allowed again
        mono += SAVE_RATE_WINDOW_MS + 1;
        let (q5, _) = coord.quote_at(&state, owner, 5, [5; 16], wall, wall, mono);
        let (op5, ttl) = q5.unwrap();
        assert_eq!(ttl, SAVE_QUOTE_TTL_MS);

        // First quote op1 expired at +120s? Not yet (only +60s elapsed), but end_session(1) dropped it.
        assert_ne!(op1, op5);

        // Out-of-band vault write invalidates quote CAS via vault_file_fingerprint
        {
            let mut vault = state.open_unlocked_vault().unwrap();
            vault
                .add_entry(NewVaultEntry {
                    origin: "https://other.example".into(),
                    allow_subdomains: false,
                    username: "u".into(),
                    secret: "p".into(),
                    totp_secret: None,
                })
                .unwrap();
        }
        let (res, _) = coord
            .admit_at(
                &mut state,
                owner,
                "PC-1",
                5,
                [6; 16],
                wall,
                op5,
                "https://example.com".into(),
                "https://example.com".into(),
                SaveMode::Create,
                "alice".into(),
                Zeroizing::new("secret-1".into()),
                &ApprovalMode::AutoApprove,
                wall,
                mono + 10,
            )
            .await;
        assert!(matches!(
            res,
            AdmitResolution::Immediate(SaveStatus::NotSaved)
        ));
    }

    #[tokio::test]
    async fn save_coordinator_interactive_expiry_and_noop_replace_generation() {
        let dir = TempDir::new().unwrap();
        let mut state = PhoneState::init(dir.path(), Some("TestPhone".into())).unwrap();
        let pc_kp = StaticKeypair::generate().unwrap();
        let owner = *pc_kp.public_bytes();
        state
            .upsert_pc("pc-1".into(), "PC-1".into(), &owner)
            .unwrap();
        state.set_remote_save_enabled(true).unwrap();
        state.set_peer_save_enabled("pc-1", true).unwrap();

        let mut coord = SaveCoordinator::new();
        let queue = ApprovalQueue::new();
        let mode = ApprovalMode::Interactive(queue.clone());
        let wall = ReplayGuard::now_ms();
        let mono = 10_000u64;

        let (q, _) = coord.quote_at(&state, owner, 1, [10; 16], wall, wall, mono);
        let op = q.unwrap().0;

        let (res, _) = coord
            .admit_at(
                &mut state,
                owner,
                "PC-1",
                1,
                [11; 16],
                wall,
                op,
                "https://example.com".into(),
                "https://example.com".into(),
                SaveMode::Create,
                "alice".into(),
                Zeroizing::new("pw1".into()),
                &mode,
                wall,
                mono + 1,
            )
            .await;
        assert!(matches!(res, AdmitResolution::Pending { .. }));
        assert_eq!(queue.list().await.len(), 1);

        // Advance past 60s candidate TTL -> expire_at returns approval_id and records NOT_SAVED
        let (st, expired_ids) =
            coord.status_at(&state, owner, [12; 16], wall, op, wall, mono + 60_002);
        assert_eq!(st, SaveStatus::NotSaved);
        assert_eq!(expired_ids.len(), 1);
        for id in expired_ids {
            queue.cancel(&id).await;
        }
        assert!(queue.list().await.is_empty());

        // Receipt expires after 120s -> UNKNOWN
        let (st2, _) = coord.status_at(
            &state,
            owner,
            [13; 16],
            wall,
            op,
            wall,
            mono + 60_002 + SAVE_RECEIPT_TTL_MS,
        );
        assert_eq!(st2, SaveStatus::Unknown);

        // No-op Replace increments vault_generation and returns DONE
        let mut vault = state.open_unlocked_vault().unwrap();
        vault
            .add_entry(NewVaultEntry {
                origin: "https://example.com".into(),
                allow_subdomains: false,
                username: "alice".into(),
                secret: "same-pw".into(),
                totp_secret: None,
            })
            .unwrap();
        drop(vault);
        let gen_before = state.vault_generation();
        let (q_noop, _) = coord.quote_at(&state, owner, 2, [14; 16], wall, wall, mono + 200_000);
        let op_noop = q_noop.unwrap().0;
        let (res_noop, _) = coord
            .admit_at(
                &mut state,
                owner,
                "PC-1",
                2,
                [15; 16],
                wall,
                op_noop,
                "https://example.com".into(),
                "https://example.com".into(),
                SaveMode::Replace,
                "alice".into(),
                Zeroizing::new("same-pw".into()),
                &ApprovalMode::AutoApprove,
                wall,
                mono + 200_001,
            )
            .await;
        assert!(matches!(
            res_noop,
            AdmitResolution::Immediate(SaveStatus::Done)
        ));
        assert_eq!(state.vault_generation(), gen_before + 1);
    }
}

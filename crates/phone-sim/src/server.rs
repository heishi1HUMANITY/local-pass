use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
use localpass_core::{
    Credential, FillAction, FillRequest, FillResponse, FillStatus, OriginValidator, ReplayGuard,
    SessionKind, MAX_CREDENTIAL_TTL_MS,
};
use localpass_transport::{
    complete_kk_session, is_local_peer, MdnsAdvertiser, MdnsDiscovery, NoiseSession,
    TcpFrameTransport, DEFAULT_HANDSHAKE_TIMEOUT,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex, Semaphore};
use tokio::time::{timeout, Instant};
use zeroize::{Zeroize, Zeroizing};

use crate::approval_ui::{
    start_approval_ui_server, AccountChoice, ApprovalDecision, ApprovalQueue, ApprovalSelection,
    PendingApprovalInput,
};
use crate::error::PhoneError;
use crate::save::{
    cancel_ui_ids, handle_admit_command, handle_control_command, handle_quote_command,
    SaveCoordinator,
};
use crate::state::PhoneState;

#[derive(Debug, Clone)]
pub enum ApprovalMode {
    AutoApprove,
    AutoDeny,
    Interactive(ApprovalQueue),
}

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub bind_addr: SocketAddr,
    pub ui_bind_addr: SocketAddr,
    pub enable_mdns: bool,
    pub allow_dev_localhost: bool,
    pub auto_approve: bool,
    pub auto_deny: bool,
}

pub struct RunningPhoneServer {
    pub listen_addr: SocketAddr,
    pub ui_addr: Option<SocketAddr>,
    state: Arc<Mutex<PhoneState>>,
    save_coordinator: Arc<Mutex<SaveCoordinator>>,
    approval_mode: ApprovalMode,
    policy_watch: watch::Sender<u64>,
    _mdns: Option<MdnsAdvertiser>,
    task: tokio::task::JoinHandle<()>,
}

impl RunningPhoneServer {
    pub fn state(&self) -> &Arc<Mutex<PhoneState>> {
        &self.state
    }

    pub fn save_coordinator(&self) -> &Arc<Mutex<SaveCoordinator>> {
        &self.save_coordinator
    }

    /// Returns the interactive `ApprovalQueue` when the server runs in interactive mode.
    pub fn approval_queue(&self) -> Option<&ApprovalQueue> {
        match &self.approval_mode {
            ApprovalMode::Interactive(queue) => Some(queue),
            _ => None,
        }
    }

    pub async fn set_remote_save_enabled(&self, enabled: bool) -> Result<(), PhoneError> {
        let (res, cancel_ids) = {
            let mut state = self.state.lock().await;
            let mut coord = self.save_coordinator.lock().await;
            let res = state.set_remote_save_enabled(enabled);
            let cancel_ids = if !enabled {
                coord.revoke_all()
            } else {
                Vec::new()
            };
            #[cfg(feature = "conformance-trace")]
            if res.is_ok() {
                let allowed_peer_count =
                    state.paired_pcs.iter().filter(|p| p.save_enabled()).count();
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PhoneSavePolicyUpdated {
                        global_enabled: state.remote_save_enabled(),
                        allowed_peer_count,
                    },
                );
            }
            (res, cancel_ids)
        };
        if !enabled {
            self.policy_watch.send_modify(|v| *v = v.wrapping_add(1));
        }
        cancel_ui_ids(&self.approval_mode, cancel_ids).await;
        res
    }

    pub async fn set_peer_save_enabled(
        &self,
        pc_id: &str,
        enabled: bool,
    ) -> Result<bool, PhoneError> {
        let (res, cancel_ids, should_notify) = {
            let mut state = self.state.lock().await;
            let mut coord = self.save_coordinator.lock().await;
            let pc_pub = state
                .paired_pcs
                .iter()
                .find(|pc| pc.pc_id == pc_id)
                .and_then(|pc| pc.pc_pub_bytes().ok());
            let res = state.set_peer_save_enabled(pc_id, enabled);
            let mut cancel_ids = Vec::new();
            let mut should_notify = false;
            if !enabled {
                if let Some(owner) = pc_pub {
                    cancel_ids = coord.revoke_peer(&owner);
                    should_notify = true;
                }
            }
            #[cfg(feature = "conformance-trace")]
            if matches!(res, Ok(true)) {
                let allowed_peer_count =
                    state.paired_pcs.iter().filter(|p| p.save_enabled()).count();
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PhoneSavePolicyUpdated {
                        global_enabled: state.remote_save_enabled(),
                        allowed_peer_count,
                    },
                );
            }
            (res, cancel_ids, should_notify)
        };
        if should_notify {
            self.policy_watch.send_modify(|v| *v = v.wrapping_add(1));
        }
        cancel_ui_ids(&self.approval_mode, cancel_ids).await;
        res
    }

    pub fn abort(self) {
        self.task.abort();
    }
}

pub async fn start_phone_server(
    state: PhoneState,
    config: ServeConfig,
) -> Result<RunningPhoneServer, PhoneError> {
    let listener = TcpListener::bind(config.bind_addr).await?;
    let listen_addr = listener.local_addr()?;

    let mdns = if config.enable_mdns {
        Some(MdnsDiscovery::advertise_phone(
            &state.phone_id,
            &state.phone_name,
            listen_addr.port(),
        )?)
    } else {
        None
    };

    let (approval_mode, ui_addr) = if config.auto_approve {
        (ApprovalMode::AutoApprove, None)
    } else if config.auto_deny {
        (ApprovalMode::AutoDeny, None)
    } else {
        let queue = ApprovalQueue::new();
        let addr = start_approval_ui_server(config.ui_bind_addr, queue.clone()).await?;
        (ApprovalMode::Interactive(queue), Some(addr))
    };

    let shared_state = Arc::new(Mutex::new(state));
    let replay_guard = Arc::new(Mutex::new(ReplayGuard::default()));
    let save_coordinator = Arc::new(Mutex::new(SaveCoordinator::new()));
    let (policy_tx, _policy_rx) = watch::channel(0u64);
    let session_counter = Arc::new(AtomicU64::new(1));
    let allow_dev_localhost = config.allow_dev_localhost;

    // Separate save semaphore so 4 armed save sessions leave 8 slots for fill.
    let total_permits = Arc::new(Semaphore::new(12));
    let save_permits = Arc::new(Semaphore::new(4));
    // Single-active-fill slot enforces LocalPassProtocol.tla::DenyConcurrentFill.
    let fill_slot = Arc::new(Semaphore::new(1));

    let state_for_loop = Arc::clone(&shared_state);
    let coord_for_loop = Arc::clone(&save_coordinator);
    let mode_for_loop = approval_mode.clone();
    let policy_for_loop = policy_tx.clone();
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    if !is_local_peer(peer) {
                        tracing::warn!("phone-sim rejected non-local peer: {}", peer);
                        drop(stream);
                        continue;
                    }
                    let Ok(permit) = total_permits.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = Arc::clone(&state_for_loop);
                    let rg = Arc::clone(&replay_guard);
                    let sc = Arc::clone(&coord_for_loop);
                    let sp = Arc::clone(&save_permits);
                    let fs = Arc::clone(&fill_slot);
                    let sc_ctr = Arc::clone(&session_counter);
                    let mode = mode_for_loop.clone();
                    let policy_rx = policy_for_loop.subscribe();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) = handle_client_connection(
                            stream,
                            peer,
                            st,
                            rg,
                            sc,
                            sp,
                            fs,
                            sc_ctr,
                            mode,
                            policy_rx,
                            allow_dev_localhost,
                        )
                        .await
                        {
                            tracing::warn!("phone-sim session error: {}", err);
                        }
                    });
                }
                Err(err) => {
                    tracing::error!("phone-sim accept error: {}", err);
                    break;
                }
            }
        }
    });

    Ok(RunningPhoneServer {
        listen_addr,
        ui_addr,
        state: shared_state,
        save_coordinator,
        approval_mode,
        policy_watch: policy_tx,
        _mdns: mdns,
        task,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_client_connection(
    stream: TcpStream,
    peer: SocketAddr,
    state: Arc<Mutex<PhoneState>>,
    replay_guard: Arc<Mutex<ReplayGuard>>,
    save_coordinator: Arc<Mutex<SaveCoordinator>>,
    save_permits: Arc<Semaphore>,
    fill_slot: Arc<Semaphore>,
    session_counter: Arc<AtomicU64>,
    approval_mode: ApprovalMode,
    policy_rx: watch::Receiver<u64>,
    allow_dev_localhost: bool,
) -> Result<(), PhoneError> {
    let _ = stream.set_nodelay(true);
    let mut transport = TcpFrameTransport::from_stream(stream);
    let kind = match timeout(Duration::from_secs(5), transport.recv_demux()).await {
        Ok(Ok(kind)) => kind,
        Ok(Err(err)) => {
            let _ = transport.close().await;
            return Err(err.into());
        }
        Err(_) => {
            let _ = transport.close().await;
            return Err(PhoneError::Transport(
                localpass_transport::TransportError::HandshakeTimeout { timeout_ms: 5_000 },
            ));
        }
    };

    if kind != SessionKind::Session && kind != SessionKind::Save {
        let _ = transport.close().await;
        return Err(PhoneError::Transport(
            localpass_transport::TransportError::UnexpectedSessionKind { actual: kind },
        ));
    }

    let _save_permit = if kind == SessionKind::Save {
        let Ok(permit) = save_permits.try_acquire_owned() else {
            let _ = transport.close().await;
            return Ok(());
        };
        Some(permit)
    } else {
        None
    };

    let (phone_kp, known_pcs) = {
        let guard = state.lock().await;
        let mut pubs = Vec::with_capacity(guard.paired_pcs.len());
        for pc in &guard.paired_pcs {
            if let Ok(pk) = pc.pc_pub_bytes() {
                pubs.push((pk, pc.pc_name.clone()));
            }
        }
        (guard.keypair(), pubs)
    };
    if known_pcs.is_empty() {
        let _ = transport.close().await;
        return Err(PhoneError::Transport(
            localpass_transport::TransportError::NoKnownPeers,
        ));
    }

    let known_pub_list: Vec<[u8; 32]> = known_pcs.iter().map(|(pk, _)| *pk).collect();
    let session = complete_kk_session(
        transport,
        peer,
        kind,
        &phone_kp,
        &known_pub_list,
        DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await?;

    let matched_pc_pub = session.remote_static();
    let pc_name = known_pcs
        .iter()
        .find(|(pk, _)| *pk == matched_pc_pub)
        .map(|(_, name)| name.clone())
        .unwrap_or_else(|| "Paired-PC".to_string());

    match kind {
        SessionKind::Session => {
            handle_fill_session(
                session,
                &pc_name,
                &state,
                &replay_guard,
                &fill_slot,
                &approval_mode,
                allow_dev_localhost,
            )
            .await
        }
        SessionKind::Save => {
            let session_id = session_counter.fetch_add(1, Ordering::Relaxed);
            handle_save_session(
                session,
                session_id,
                &pc_name,
                &state,
                &save_coordinator,
                &approval_mode,
                policy_rx,
            )
            .await
        }
        SessionKind::Pairing => unreachable!(),
    }
}

async fn handle_fill_session(
    mut session: NoiseSession,
    pc_name: &str,
    state: &Arc<Mutex<PhoneState>>,
    replay_guard: &Arc<Mutex<ReplayGuard>>,
    fill_slot: &Arc<Semaphore>,
    approval_mode: &ApprovalMode,
    allow_dev_localhost: bool,
) -> Result<(), PhoneError> {
    let req = timeout(Duration::from_secs(10), async {
        let req_cbor = session.recv_encrypted().await?;
        Ok::<_, PhoneError>(FillRequest::from_cbor(&req_cbor)?)
    })
    .await
    .map_err(|_| PhoneError::ApprovalExpired)??;

    let mut resp = process_fill_request(
        &req,
        pc_name,
        state,
        replay_guard,
        fill_slot,
        approval_mode,
        allow_dev_localhost,
    )
    .await?;

    let res_cbor = Zeroizing::new(resp.to_cbor()?);
    resp.zeroize();

    let send_res = timeout(Duration::from_secs(5), session.send_encrypted(&res_cbor)).await;
    drop(res_cbor);
    let _ = session.close().await;
    match send_res {
        Ok(res) => Ok(res?),
        Err(_) => Err(PhoneError::ApprovalExpired),
    }
}

async fn handle_save_session(
    mut session: NoiseSession,
    session_id: u64,
    pc_name: &str,
    state: &Arc<Mutex<PhoneState>>,
    save_coordinator: &Arc<Mutex<SaveCoordinator>>,
    approval_mode: &ApprovalMode,
    policy_rx: watch::Receiver<u64>,
) -> Result<(), PhoneError> {
    let owner = session.remote_static();

    // Spec §1.2: check device switch & authenticated PC grant BEFORE reading any save frame.
    if !state.lock().await.is_save_authorized(&owner) {
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PhoneSaveSessionAdmitted {
                allowed: false,
            },
        );
        let _ = session.close().await;
        return Ok(());
    }
    #[cfg(feature = "conformance-trace")]
    localpass_core::conformance_trace::emit(
        localpass_core::conformance_trace::RuntimeTransition::PhoneSaveSessionAdmitted {
            allowed: true,
        },
    );

    let res = handle_save_session_inner(
        &mut session,
        session_id,
        owner,
        pc_name,
        state,
        save_coordinator,
        approval_mode,
        policy_rx,
    )
    .await;
    save_coordinator.lock().await.end_session(session_id);
    let _ = session.close().await;
    res
}

async fn recv_encrypted_until_revoked(
    session: &mut NoiseSession,
    deadline: Instant,
    state: &Arc<Mutex<PhoneState>>,
    owner: &[u8; 32],
    policy_rx: &mut watch::Receiver<u64>,
) -> Option<Result<Zeroizing<Vec<u8>>, PhoneError>> {
    let recv_fut = session.recv_encrypted();
    let sleep_fut = tokio::time::sleep_until(deadline);
    tokio::pin!(recv_fut);
    tokio::pin!(sleep_fut);

    loop {
        if !state.lock().await.is_save_authorized(owner) {
            return None;
        }
        tokio::select! {
            biased;
            changed = policy_rx.changed() => {
                if changed.is_err() || !state.lock().await.is_save_authorized(owner) {
                    return None;
                }
            }
            res = &mut recv_fut => {
                if res.is_ok() && !state.lock().await.is_save_authorized(owner) {
                    return None;
                }
                return Some(res.map_err(PhoneError::from));
            }
            _ = &mut sleep_fut => return None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_save_session_inner(
    session: &mut NoiseSession,
    session_id: u64,
    owner: [u8; 32],
    pc_name: &str,
    state: &Arc<Mutex<PhoneState>>,
    save_coordinator: &Arc<Mutex<SaveCoordinator>>,
    approval_mode: &ApprovalMode,
    mut policy_rx: watch::Receiver<u64>,
) -> Result<(), PhoneError> {
    let first_plain = match recv_encrypted_until_revoked(
        session,
        Instant::now() + Duration::from_secs(10),
        state,
        &owner,
        &mut policy_rx,
    )
    .await
    {
        Some(Ok(plain)) => plain,
        Some(Err(err)) => return Err(err),
        None => return Ok(()),
    };
    let first_cmd = SaveCommand::from_cbor(&first_plain)?;
    drop(first_plain);

    match first_cmd {
        SaveCommand::Quote {
            request_id,
            timestamp_ms,
        } => {
            let quote = handle_quote_command(
                state,
                save_coordinator,
                approval_mode,
                owner,
                session_id,
                request_id,
                timestamp_ms,
            )
            .await;
            let reply = match quote {
                Some((operation_id, ttl_ms)) => SaveReply::Quote {
                    request_id,
                    status: QuoteStatus::Ready,
                    operation_id: Some(operation_id),
                    ttl_ms: Some(ttl_ms),
                },
                None => SaveReply::Quote {
                    request_id,
                    status: QuoteStatus::NotSaved,
                    operation_id: None,
                    ttl_ms: None,
                },
            };
            let reply_cbor = Zeroizing::new(reply.to_cbor()?);
            session.send_encrypted(&reply_cbor).await?;
            let Some((quoted_op_id, ttl_ms)) = quote else {
                return Ok(());
            };

            let deadline = Instant::now() + Duration::from_millis(u64::from(ttl_ms));
            let mut candidate_sent = false;
            while Instant::now() < deadline {
                let next_plain = match recv_encrypted_until_revoked(
                    session,
                    deadline,
                    state,
                    &owner,
                    &mut policy_rx,
                )
                .await
                {
                    Some(Ok(plain)) => plain,
                    Some(Err(_)) | None => break,
                };
                let Ok(mut next_cmd) = SaveCommand::from_cbor(&next_plain) else {
                    break;
                };
                drop(next_plain);

                match next_cmd {
                    SaveCommand::Password {
                        request_id,
                        timestamp_ms,
                        operation_id,
                        ref origin,
                        ref top_level_origin,
                        mode,
                        ref username,
                        ref mut new_password,
                    } => {
                        let password = Zeroizing::new(std::mem::take(new_password));
                        let status = if !candidate_sent && operation_id == quoted_op_id {
                            candidate_sent = true;
                            handle_admit_command(
                                state,
                                save_coordinator,
                                approval_mode,
                                owner,
                                pc_name,
                                session_id,
                                request_id,
                                timestamp_ms,
                                operation_id,
                                origin.clone(),
                                top_level_origin.clone(),
                                mode,
                                username.clone(),
                                password,
                            )
                            .await
                        } else {
                            drop(password);
                            SaveStatus::NotSaved
                        };
                        let reply = SaveReply::Password {
                            request_id,
                            operation_id,
                            status,
                        };
                        let reply_cbor = Zeroizing::new(reply.to_cbor()?);
                        session.send_encrypted(&reply_cbor).await?;
                    }
                    SaveCommand::Cancel {
                        request_id,
                        timestamp_ms,
                        operation_id,
                    } => {
                        let status = handle_control_command(
                            state,
                            save_coordinator,
                            approval_mode,
                            owner,
                            request_id,
                            timestamp_ms,
                            operation_id,
                            true,
                        )
                        .await;
                        let reply = SaveReply::Cancel {
                            request_id,
                            operation_id,
                            status,
                        };
                        let reply_cbor = Zeroizing::new(reply.to_cbor()?);
                        session.send_encrypted(&reply_cbor).await?;
                    }
                    SaveCommand::Status {
                        request_id,
                        timestamp_ms,
                        operation_id,
                    } => {
                        let status = handle_control_command(
                            state,
                            save_coordinator,
                            approval_mode,
                            owner,
                            request_id,
                            timestamp_ms,
                            operation_id,
                            false,
                        )
                        .await;
                        let reply = SaveReply::Status {
                            request_id,
                            operation_id,
                            status,
                        };
                        let reply_cbor = Zeroizing::new(reply.to_cbor()?);
                        session.send_encrypted(&reply_cbor).await?;
                    }
                    SaveCommand::Quote { .. } => break,
                }
            }
        }
        SaveCommand::Status {
            request_id,
            timestamp_ms,
            operation_id,
        } => {
            let status = handle_control_command(
                state,
                save_coordinator,
                approval_mode,
                owner,
                request_id,
                timestamp_ms,
                operation_id,
                false,
            )
            .await;
            let reply = SaveReply::Status {
                request_id,
                operation_id,
                status,
            };
            let reply_cbor = Zeroizing::new(reply.to_cbor()?);
            session.send_encrypted(&reply_cbor).await?;
        }
        SaveCommand::Cancel {
            request_id,
            timestamp_ms,
            operation_id,
        } => {
            let status = handle_control_command(
                state,
                save_coordinator,
                approval_mode,
                owner,
                request_id,
                timestamp_ms,
                operation_id,
                true,
            )
            .await;
            let reply = SaveReply::Cancel {
                request_id,
                operation_id,
                status,
            };
            let reply_cbor = Zeroizing::new(reply.to_cbor()?);
            session.send_encrypted(&reply_cbor).await?;
        }
        SaveCommand::Password {
            request_id,
            operation_id,
            ..
        } => {
            let reply = SaveReply::Password {
                request_id,
                operation_id,
                status: SaveStatus::NotSaved,
            };
            let reply_cbor = Zeroizing::new(reply.to_cbor()?);
            session.send_encrypted(&reply_cbor).await?;
        }
    }
    Ok(())
}

async fn process_fill_request(
    req: &FillRequest,
    pc_name: &str,
    state: &Arc<Mutex<PhoneState>>,
    replay_guard: &Arc<Mutex<ReplayGuard>>,
    fill_slot: &Arc<Semaphore>,
    approval_mode: &ApprovalMode,
    allow_dev_localhost: bool,
) -> Result<FillResponse, PhoneError> {
    #[cfg(feature = "conformance-trace")]
    let req_tag = localpass_core::conformance_trace::synthetic_req_tag(&req.request_id);
    #[cfg(feature = "conformance-trace")]
    let raw_origin_tag = localpass_core::conformance_trace::sanitize_origin_tag(&req.origin);
    #[cfg(feature = "conformance-trace")]
    let raw_top_tag = localpass_core::conformance_trace::sanitize_origin_tag(&req.top_level_origin);

    // 0. Single-active-fill concurrency guard (matches LocalPassProtocol.tla::DenyConcurrentFill;
    //    checked before ReplayGuard so concurrent denials do not mutate seenReqIds).
    let Ok(_fill_permit) = fill_slot.clone().try_acquire_owned() else {
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PhoneConcurrentFillDenied {
                req_tag,
            },
        );
        return Ok(FillResponse::rejected(
            req.request_id,
            FillStatus::Denied,
            Some("another fill request is already pending".to_string()),
        )?);
    };

    // 1. Replay & clock skew protection (+-30s, 16-byte request_id cache)
    {
        let mut rg = replay_guard.lock().await;
        if let Err(e) = rg.check_and_record_now(&req.request_id, req.timestamp_ms) {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PhoneFillRejected {
                    req_tag,
                    reason: localpass_core::conformance_trace::FillRejectReason::ReplayOrSkew,
                    origin_tag: raw_origin_tag,
                    top_origin_tag: raw_top_tag,
                },
            );
            let err = PhoneError::ReplayRejected(e);
            return Ok(FillResponse::rejected(
                req.request_id,
                err.to_fill_status().unwrap_or(FillStatus::Expired),
                Some(err.to_string()),
            )?);
        }
    }

    // 2. Origin & cross-origin iframe validation
    let validator = OriginValidator::new(allow_dev_localhost);
    let canon = match validator.validate_frame_origins(&req.origin, &req.top_level_origin) {
        Ok(c) => c,
        Err(e) => {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PhoneFillRejected {
                    req_tag,
                    reason: localpass_core::conformance_trace::FillRejectReason::OriginMismatch,
                    origin_tag: raw_origin_tag,
                    top_origin_tag: raw_top_tag,
                },
            );
            let err = PhoneError::Protocol(e);
            return Ok(FillResponse::rejected(
                req.request_id,
                err.to_fill_status().unwrap_or(FillStatus::OriginMismatch),
                Some(err.to_string()),
            )?);
        }
    };

    #[cfg(feature = "conformance-trace")]
    let canon_origin_tag = localpass_core::conformance_trace::sanitize_origin_tag(&canon.canonical);
    #[cfg(feature = "conformance-trace")]
    localpass_core::conformance_trace::emit(
        localpass_core::conformance_trace::RuntimeTransition::PhoneFillAdmitted {
            req_tag,
            action: match req.action {
                FillAction::Login => localpass_core::conformance_trace::FillActionTag::Login,
                FillAction::Totp => localpass_core::conformance_trace::FillActionTag::Totp,
            },
            origin_tag: canon_origin_tag.clone(),
            top_origin_tag: canon_origin_tag.clone(),
            idn_warning: canon.idn_warning,
        },
    );

    let deadline = tokio::time::Instant::now()
        + Duration::from_millis(u64::from(req.timeout_ms).clamp(1_000, 60_000));
    let approval = PendingApprovalInput {
        pc_name: pc_name.to_string(),
        origin: canon.canonical,
        top_level_origin: req.top_level_origin.clone(),
        action: match req.action {
            FillAction::Login => "login",
            FillAction::Totp => "totp",
        }
        .into(),
        idn_warning: canon.idn_warning,
        raw_host: canon.ascii_host,
        username: None,
        accounts: Vec::new(),
    };

    // Gate the lookup before account metadata is exposed.
    let approval_result = match approval_mode {
        ApprovalMode::AutoApprove => Ok(()),
        ApprovalMode::AutoDeny => Err(PhoneError::ApprovalDenied),
        ApprovalMode::Interactive(queue) => {
            match ask_for_approval(queue, approval.clone(), deadline).await {
                Ok(choice) if choice.decision == ApprovalDecision::Approve => Ok(()),
                Ok(_) => Err(PhoneError::ApprovalDenied),
                Err(err) => Err(err),
            }
        }
    };
    if let Err(err) = approval_result {
        let status = err.to_fill_status().unwrap_or(FillStatus::Denied);
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(if status == FillStatus::Expired {
            localpass_core::conformance_trace::RuntimeTransition::PhoneFillExpired { req_tag }
        } else {
            localpass_core::conformance_trace::RuntimeTransition::PhoneFillDenied { req_tag }
        });
        return Ok(FillResponse::rejected(
            req.request_id,
            status,
            Some(err.to_string()),
        )?);
    }

    let lookup = || async {
        let guard = state.lock().await;
        let vault = guard.open_unlocked_vault()?;
        let entries: Vec<_> = vault
            .lookup_origin(&req.origin, &req.top_level_origin, allow_dev_localhost)?
            .into_iter()
            .filter(|entry| req.action == FillAction::Login || entry.totp_secret.is_some())
            .collect();
        Ok::<_, PhoneError>(entries)
    };
    let entries = lookup().await?;
    let entry = match approval_mode {
        ApprovalMode::Interactive(queue) if entries.len() > 1 => {
            let mut approval = approval;
            approval.accounts = entries
                .iter()
                .map(|entry| AccountChoice {
                    id: entry.entry_id.clone(),
                    username: entry.username.clone(),
                })
                .collect();
            drop(entries);
            let selection = match ask_for_approval(queue, approval, deadline).await {
                Ok(choice) if choice.decision == ApprovalDecision::Approve => {
                    choice.account_id.ok_or(PhoneError::AccountSelectionDenied)
                }
                Ok(_) => Err(PhoneError::AccountSelectionDenied),
                Err(err) => Err(err),
            };
            let choice = match selection {
                Ok(id) => id,
                Err(err) => {
                    let status = err.to_fill_status().unwrap_or(FillStatus::Denied);
                    #[cfg(feature = "conformance-trace")]
                    localpass_core::conformance_trace::emit(if status == FillStatus::Expired {
                        localpass_core::conformance_trace::RuntimeTransition::PhoneFillExpired {
                            req_tag,
                        }
                    } else {
                        localpass_core::conformance_trace::RuntimeTransition::PhoneFillDenied {
                            req_tag,
                        }
                    });
                    return Ok(FillResponse::rejected(
                        req.request_id,
                        status,
                        Some(err.to_string()),
                    )?);
                }
            };
            lookup()
                .await?
                .into_iter()
                .find(|entry| entry.entry_id == choice)
        }
        _ => entries.into_iter().next(),
    };
    let Some(mut entry) = entry else {
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PhoneFillNotFound { req_tag },
        );
        return Ok(FillResponse::rejected(
            req.request_id,
            FillStatus::NotFound,
            None,
        )?);
    };

    let (username, secret) = match req.action {
        FillAction::Login => (
            std::mem::take(&mut entry.username),
            std::mem::take(&mut entry.secret),
        ),
        FillAction::Totp => {
            let seed = Zeroizing::new(entry.totp_secret.take().expect("matched TOTP entry"));
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let code = match localpass_vault::generate_totp_code(&seed, now) {
                Ok(code) => code,
                Err(_) => {
                    #[cfg(feature = "conformance-trace")]
                    localpass_core::conformance_trace::emit(
                        localpass_core::conformance_trace::RuntimeTransition::PhoneFillNotFound {
                            req_tag,
                        },
                    );
                    return Ok(FillResponse::rejected(
                        req.request_id,
                        FillStatus::NotFound,
                        None,
                    )?);
                }
            };
            (String::new(), code)
        }
    };
    let cred = Credential {
        username,
        secret,
        max_use_ttl_ms: MAX_CREDENTIAL_TTL_MS,
    };
    #[cfg(feature = "conformance-trace")]
    localpass_core::conformance_trace::emit(
        localpass_core::conformance_trace::RuntimeTransition::PhoneFillApproved {
            req_tag,
            origin_tag: canon_origin_tag,
            ttl_ms: cred.max_use_ttl_ms,
        },
    );
    Ok(FillResponse::approved(req.request_id, cred)?)
}

async fn ask_for_approval(
    queue: &ApprovalQueue,
    input: PendingApprovalInput,
    deadline: tokio::time::Instant,
) -> Result<ApprovalSelection, PhoneError> {
    let (id, receiver) = queue.enqueue(input).await;
    match tokio::time::timeout_at(deadline, receiver).await {
        Ok(Ok(selection)) => Ok(selection),
        Ok(Err(_)) => {
            queue.cancel(&id).await;
            Err(PhoneError::ApprovalDenied)
        }
        Err(_) => {
            queue.cancel(&id).await;
            Err(PhoneError::ApprovalExpired)
        }
    }
}

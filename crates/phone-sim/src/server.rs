use anyhow::{anyhow, Result};
use localpass_core::{
    Credential, FillAction, FillRequest, FillResponse, FillStatus, NoiseHandshake, OriginValidator,
    ProtocolError, ReplayGuard, SessionKind, MAX_CREDENTIAL_TTL_MS,
};
use localpass_transport::{
    MdnsAdvertiser, MdnsDiscovery, ReliableFrameTransport, TcpFrameTransport,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;
use zeroize::{Zeroize, Zeroizing};

use crate::approval_ui::{
    start_approval_ui_server, AccountChoice, ApprovalDecision, ApprovalQueue, ApprovalSelection,
    PendingApprovalInput,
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
    _mdns: Option<MdnsAdvertiser>,
    task: tokio::task::JoinHandle<()>,
}

impl RunningPhoneServer {
    pub fn abort(self) {
        self.task.abort();
    }
}

pub async fn start_phone_server(
    state: PhoneState,
    config: ServeConfig,
) -> Result<RunningPhoneServer> {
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
    let allow_dev_localhost = config.allow_dev_localhost;

    let permits = Arc::new(Semaphore::new(8));
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _peer)) => {
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        continue;
                    };
                    let st = Arc::clone(&shared_state);
                    let rg = Arc::clone(&replay_guard);
                    let mode = approval_mode.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) =
                            handle_fill_connection(stream, st, rg, mode, allow_dev_localhost).await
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
        _mdns: mdns,
        task,
    })
}

async fn handle_fill_connection(
    stream: TcpStream,
    state: Arc<Mutex<PhoneState>>,
    replay_guard: Arc<Mutex<ReplayGuard>>,
    approval_mode: ApprovalMode,
    allow_dev_localhost: bool,
) -> Result<()> {
    let mut transport = TcpFrameTransport::from_stream(stream);
    let (mut noise, req, pc_name) = timeout(Duration::from_secs(10), async {
        let kind = transport.recv_demux().await?;
        if kind != SessionKind::Session {
            let _ = transport.close().await;
            return Err(anyhow!("unexpected session kind: {:?}", kind));
        }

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
            return Err(anyhow!("no paired PCs registered"));
        }

        let known_pub_list: Vec<[u8; 32]> = known_pcs.iter().map(|(pk, _)| *pk).collect();
        let msg1 = transport.recv_frame().await?;
        let (matched_pc_pub, mut hs, _) = NoiseHandshake::accept_session_from_known(
            &phone_kp,
            SessionKind::Session,
            &known_pub_list,
            &msg1,
        )?;
        let pc_name = known_pcs
            .iter()
            .find(|(pk, _)| *pk == matched_pc_pub)
            .map(|(_, name)| name.clone())
            .unwrap_or_else(|| "Paired-PC".to_string());

        let msg2 = hs.write_message(b"")?;
        transport.send_frame(&msg2).await?;

        let mut noise = hs.into_transport()?;
        let req_ct = transport.recv_frame().await?;
        let req_cbor = noise.decrypt(&req_ct)?;
        let req = FillRequest::from_cbor(&req_cbor)?;

        Ok::<_, anyhow::Error>((noise, req, pc_name))
    })
    .await??;

    let mut resp = process_fill_request(
        &req,
        &pc_name,
        &state,
        &replay_guard,
        &approval_mode,
        allow_dev_localhost,
    )
    .await?;

    let mut res_cbor = resp.to_cbor()?;
    let res_ct = noise.encrypt(&res_cbor)?;
    resp.zeroize();
    res_cbor.zeroize();

    timeout(Duration::from_secs(5), transport.send_frame(&res_ct)).await??;
    let _ = transport.close().await;
    Ok(())
}

async fn process_fill_request(
    req: &FillRequest,
    pc_name: &str,
    state: &Arc<Mutex<PhoneState>>,
    replay_guard: &Arc<Mutex<ReplayGuard>>,
    approval_mode: &ApprovalMode,
    allow_dev_localhost: bool,
) -> Result<FillResponse> {
    // 1. Replay & clock skew protection (+-30s, 16-byte request_id cache)
    {
        let mut rg = replay_guard.lock().await;
        if let Err(e) = rg.check_and_record_now(&req.request_id, req.timestamp_ms) {
            return Ok(FillResponse::rejected(
                req.request_id,
                FillStatus::Expired,
                Some(e.to_string()),
            )?);
        }
    }

    // 2. Origin & cross-origin iframe validation
    let validator = OriginValidator::new(allow_dev_localhost);
    let canon = match validator.validate_frame_origins(&req.origin, &req.top_level_origin) {
        Ok(c) => c,
        Err(e) => {
            let status = match e {
                ProtocolError::CrossOriginIframe { .. } | ProtocolError::InvalidOrigin(_) => {
                    FillStatus::OriginMismatch
                }
                _ => FillStatus::OriginMismatch,
            };
            return Ok(FillResponse::rejected(
                req.request_id,
                status,
                Some(e.to_string()),
            )?);
        }
    };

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
        accounts: Vec::new(),
    };

    // Gate the lookup before account metadata is exposed.
    let approved = match approval_mode {
        ApprovalMode::AutoApprove => true,
        ApprovalMode::AutoDeny => false,
        ApprovalMode::Interactive(queue) => ask_for_approval(queue, approval.clone(), deadline)
            .await
            .is_some_and(|choice| choice.decision == ApprovalDecision::Approve),
    };
    if !approved {
        return Ok(FillResponse::rejected(
            req.request_id,
            FillStatus::Denied,
            Some("fill request denied on phone".into()),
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
        Ok::<_, anyhow::Error>(entries)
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
            let Some(choice) = ask_for_approval(queue, approval, deadline)
                .await
                .filter(|choice| choice.decision == ApprovalDecision::Approve)
                .and_then(|choice| choice.account_id)
            else {
                return Ok(FillResponse::rejected(
                    req.request_id,
                    FillStatus::Denied,
                    Some("account selection denied".into()),
                )?);
            };
            lookup()
                .await?
                .into_iter()
                .find(|entry| entry.entry_id == choice)
        }
        _ => entries.into_iter().next(),
    };
    let Some(mut entry) = entry else {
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
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let code = match localpass_vault::generate_totp_code(&seed, now) {
                Ok(code) => code,
                Err(_) => {
                    return Ok(FillResponse::rejected(
                        req.request_id,
                        FillStatus::NotFound,
                        None,
                    )?)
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
    Ok(FillResponse::approved(req.request_id, cred)?)
}

async fn ask_for_approval(
    queue: &ApprovalQueue,
    input: PendingApprovalInput,
    deadline: tokio::time::Instant,
) -> Option<ApprovalSelection> {
    let (id, receiver) = queue.enqueue(input).await;
    match tokio::time::timeout_at(deadline, receiver).await {
        Ok(Ok(selection)) => Some(selection),
        _ => {
            queue.cancel(&id).await;
            None
        }
    }
}

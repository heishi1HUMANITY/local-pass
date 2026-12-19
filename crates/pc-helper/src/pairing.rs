use crate::error::HelperError;
use crate::keystore::{protect_local, unprotect_local, write_atomic, PairedPhone, PcKeyStore};
use localpass_core::{
    ct_eq, PairingConfirmation, PairingQrPayload, PairingReady, PairingRequest, PairingResponse,
    StaticKeypair,
};
use localpass_transport::{
    accept_pairing_session, is_local_peer, NoiseSession, DEFAULT_HANDSHAKE_TIMEOUT,
};
use qrcode::render::svg;
use qrcode::QrCode;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::{timeout_at, Instant};
use uuid::Uuid;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub const PAIR_TTL_SECS: u64 = 120;
const PENDING_PAIR_FILENAME: &str = "pending_pair.dat";
const PAIR_RESULT_FILENAME: &str = "pair_result.dat";
const PENDING_AAD: &[u8] = b"localpass-pending-pair-v1";
const RESULT_AAD: &[u8] = b"localpass-pair-result-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-export", ts(rename = "DeviceInfo"))]
pub struct DeviceInfoView {
    pub phone_id: String,
    pub phone_name: String,
    pub last_endpoint: Option<String>,
    #[cfg_attr(feature = "ts-export", ts(type = "number"))]
    pub paired_at: u64,
}

impl From<&PairedPhone> for DeviceInfoView {
    fn from(p: &PairedPhone) -> Self {
        Self {
            phone_id: p.phone_id.clone(),
            phone_name: p.phone_name.clone(),
            last_endpoint: p.last_endpoint.clone(),
            paired_at: p.paired_at,
        }
    }
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
pub(crate) struct PairWorkerInput {
    pub(crate) session_id: String,
    pub(crate) token: [u8; 16],
    pub(crate) expires_at: u64,
    pub(crate) bind: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PairStatus {
    pub(crate) session_id: String,
    pub(crate) expires_at: u64,
    pub(crate) listen_addr: String,
    pub(crate) stage: PairStage,
    pub(crate) sas: Option<String>,
    pub(crate) phone_id: Option<String>,
    pub(crate) phone_name: Option<String>,
    pub(crate) paired: bool,
    pub(crate) pc_confirmed: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PairStage {
    None,
    Listening,
    AwaitingSas,
    Paired,
    Rejected,
}

#[derive(Serialize, Deserialize)]
struct PendingPair {
    status: PairStatus,
    phone_pub: Option<[u8; 32]>,
}

pub struct StartPairOutcome {
    pub qr_payload: Zeroizing<String>,
    pub qr_svg: String,
    pub session_id: String,
    pub expires_at: u64,
    pub listen_addr: String,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Detects the preferred outbound local IPv4 address without sending packets,
/// falling back to `127.0.0.1` when offline.
pub fn detect_local_ipv4() -> IpAddr {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip();
                if !ip.is_unspecified() && !ip.is_loopback() {
                    return ip;
                }
            }
        }
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

/// Renders an SVG QR code string for the given JSON payload.
pub fn render_qr_svg(qr_json: &str) -> Result<String, HelperError> {
    let code = QrCode::new(qr_json.as_bytes())
        .map_err(|e| HelperError::Pairing(format!("failed to encode QR code: {e}")))?;
    let image = code
        .render::<svg::Color<'_>>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(image)
}

fn lock_file(data_dir: &Path, filename: &str) -> Result<File, HelperError> {
    Ok(File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(data_dir.join(filename))?)
}

pub(crate) fn acquire_listener(data_dir: &Path) -> Result<File, HelperError> {
    let lock = lock_file(data_dir, ".pair-worker.lock")?;
    lock.try_lock()
        .map_err(|_| HelperError::Pairing("a pairing session is already active".into()))?;
    remove_legacy_pending(data_dir)?;
    remove_file_if_exists(&data_dir.join(PAIR_RESULT_FILENAME))?;
    Ok(lock)
}

fn read_protected<T: serde::de::DeserializeOwned>(
    data_dir: &Path,
    name: &str,
    aad: &[u8],
) -> Result<Option<T>, HelperError> {
    let ciphertext = match fs::read(data_dir.join(name)) {
        Ok(ciphertext) => ciphertext,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let plaintext = Zeroizing::new(unprotect_local(data_dir, aad, &ciphertext)?);
    Ok(Some(
        serde_json::from_slice(&plaintext).map_err(|e| HelperError::Pairing(e.to_string()))?,
    ))
}

fn write_protected<T: Serialize>(
    data_dir: &Path,
    name: &str,
    aad: &[u8],
    value: &T,
) -> Result<(), HelperError> {
    let plaintext =
        Zeroizing::new(serde_json::to_vec(value).map_err(|e| HelperError::Pairing(e.to_string()))?);
    write_atomic(
        &data_dir.join(name),
        &protect_local(data_dir, aad, &plaintext)?,
    )
}

pub(crate) fn remove_legacy_pending(data_dir: &Path) -> Result<(), HelperError> {
    remove_file_if_exists(&data_dir.join("pending_pair.json"))
}

fn remove_file_if_exists(path: &Path) -> Result<(), HelperError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn save_pending(data_dir: &Path, state: &PendingPair) -> Result<(), HelperError> {
    write_protected(data_dir, PENDING_PAIR_FILENAME, PENDING_AAD, state)
}

fn read_pending(data_dir: &Path) -> Result<Option<PendingPair>, HelperError> {
    read_protected(data_dir, PENDING_PAIR_FILENAME, PENDING_AAD)
}

pub(crate) fn read_pair_status(data_dir: &Path) -> Result<Option<PairStatus>, HelperError> {
    if let Some(pending) = read_pending(data_dir)? {
        if now_unix_secs() < pending.status.expires_at {
            return Ok(Some(pending.status));
        }
    }
    Ok(
        read_protected::<PairStatus>(data_dir, PAIR_RESULT_FILENAME, RESULT_AAD)?
            .filter(|status| now_unix_secs() < status.expires_at),
    )
}

pub(crate) fn confirm_pair(
    data_dir: &Path,
    session_id: &str,
    confirmed: bool,
) -> Result<PairStatus, HelperError> {
    let lock = lock_file(data_dir, ".pair-state.lock")?;
    lock.lock()?;
    let mut pending = read_pending(data_dir)?
        .ok_or_else(|| HelperError::Pairing("no pairing session awaits confirmation".into()))?;
    if !(pending.status.session_id == session_id
        && pending.status.stage == PairStage::AwaitingSas
        && now_unix_secs() < pending.status.expires_at)
    {
        return Err(HelperError::Pairing("pairing session is inactive".into()));
    }
    if !pending
        .status
        .pc_confirmed
        .is_none_or(|prior| prior == confirmed)
    {
        return Err(HelperError::Pairing(
            "pairing decision already recorded".into(),
        ));
    }
    pending.status.pc_confirmed = Some(confirmed);
    save_pending(data_dir, &pending)?;
    #[cfg(feature = "conformance-trace")]
    localpass_core::conformance_trace::emit(
        localpass_core::conformance_trace::RuntimeTransition::PcPairSasDecided { confirmed },
    );
    Ok(pending.status)
}

/// Computes the advertised `ip:port` endpoint from the actual bound socket address.
pub fn advertised_endpoint(bound_addr: SocketAddr) -> String {
    if bound_addr.ip().is_unspecified() {
        SocketAddr::new(detect_local_ipv4(), bound_addr.port()).to_string()
    } else {
        bound_addr.to_string()
    }
}

pub(crate) fn generate_pairing_params(bind: String) -> PairWorkerInput {
    let mut token = [0u8; 16];
    OsRng.fill_bytes(&mut token);
    PairWorkerInput {
        session_id: Uuid::new_v4().to_string(),
        token,
        expires_at: now_unix_secs() + PAIR_TTL_SECS,
        bind,
    }
}

pub(crate) fn make_pair_qr(
    store: &PcKeyStore,
    input: &PairWorkerInput,
    listen_addr: String,
) -> Result<StartPairOutcome, HelperError> {
    let qr = PairingQrPayload::new(
        store.pc_id(),
        store.pc_name(),
        store.pc_pub(),
        &input.token,
        vec![listen_addr.clone()],
        input.expires_at,
    );
    qr.validate(None)?;
    let qr_payload = Zeroizing::new(qr.to_json()?);
    let qr_svg = render_qr_svg(&qr_payload)?;
    Ok(StartPairOutcome {
        qr_payload,
        qr_svg,
        session_id: input.session_id.clone(),
        expires_at: input.expires_at,
        listen_addr,
    })
}

pub(crate) fn init_pair_status(
    data_dir: &Path,
    input: &PairWorkerInput,
    listen_addr: String,
) -> Result<PairStatus, HelperError> {
    let status = PairStatus {
        session_id: input.session_id.clone(),
        expires_at: input.expires_at,
        listen_addr,
        stage: PairStage::Listening,
        sas: None,
        phone_id: None,
        phone_name: None,
        paired: false,
        pc_confirmed: None,
    };
    save_pending(
        data_dir,
        &PendingPair {
            status: status.clone(),
            phone_pub: None,
        },
    )?;
    #[cfg(feature = "conformance-trace")]
    localpass_core::conformance_trace::emit(
        localpass_core::conformance_trace::RuntimeTransition::PcPairStarted { valid_token: true },
    );
    Ok(status)
}

pub(crate) async fn run_pairing_listener(
    listener: TcpListener,
    data_dir: PathBuf,
    input: PairWorkerInput,
    mut status: PairStatus,
    store: Arc<Mutex<PcKeyStore>>,
    _listener_lock: File,
) -> Result<(), HelperError> {
    let remaining = input.expires_at.saturating_sub(now_unix_secs());
    let deadline = Instant::now() + Duration::from_secs(remaining);
    let negotiated = timeout_at(
        deadline,
        agree_session(listener, &data_dir, &input.token, &mut status, &store),
    )
    .await;
    let result = match negotiated {
        Ok(Ok((mut session, phone))) => {
            complete_pairing(&store, &mut session, phone, deadline).await
        }
        Ok(Err(error)) => {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PcPairRejected,
            );
            Err(error)
        }
        Err(_) => {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PcPairExpired,
            );
            Err(HelperError::Pairing("pairing confirmation expired".into()))
        }
    };
    status.stage = if result.is_ok() {
        PairStage::Paired
    } else {
        PairStage::Rejected
    };
    status.paired = status.stage == PairStage::Paired;
    status.expires_at = now_unix_secs() + PAIR_TTL_SECS;
    {
        let lock = lock_file(&data_dir, ".pair-state.lock")?;
        lock.lock()?;
        write_protected(&data_dir, PAIR_RESULT_FILENAME, RESULT_AAD, &status)?;
        remove_file_if_exists(&data_dir.join(PENDING_PAIR_FILENAME))?;
    }
    result
}

async fn agree_session(
    listener: TcpListener,
    data_dir: &Path,
    token: &[u8; 16],
    status: &mut PairStatus,
    store: &Mutex<PcKeyStore>,
) -> Result<(NoiseSession, PairedPhone), HelperError> {
    let mut connections = JoinSet::new();
    let pc_kp = {
        let guard = store.lock().await;
        StaticKeypair::from_bytes(*guard.pc_priv(), *guard.pc_pub())
    };
    let (mut session, request, phone_pub) = loop {
        tokio::select! {
            conn = listener.accept(), if connections.len() < 4 => {
                let (stream, peer) = conn?;
                if !is_local_peer(peer) {
                    tracing::warn!("pairing rejected non-local peer: {}", peer);
                    drop(stream);
                    continue;
                }
                let pc_kp = StaticKeypair::from_bytes(*pc_kp.private_bytes(), *pc_kp.public_bytes());
                let token = Zeroizing::new(*token);
                connections.spawn(async move {
                    open_pair_connection(stream, &pc_kp, &token).await
                });
            }
            outcome = connections.join_next(), if !connections.is_empty() => {
                if let Some(Ok(Ok(candidate))) = outcome {
                    let (_, request, phone_pub) = &candidate;
                    let conflict = store.lock().await.devices().iter().any(|device| device.phone_id == request.phone_id
                        && device.phone_pub_bytes().ok().as_ref() != Some(phone_pub));
                    if conflict {
                        #[cfg(feature = "conformance-trace")]
                        localpass_core::conformance_trace::emit(
                            localpass_core::conformance_trace::RuntimeTransition::PcPairPeerConnected {
                                key_conflict: true,
                                accepted: false,
                            },
                        );
                        let (mut session, _, _) = candidate;
                        send_pair_response(&mut session, PairingResponse::reject("phone ID already belongs to another key")).await?;
                        continue;
                    }
                    #[cfg(feature = "conformance-trace")]
                    localpass_core::conformance_trace::emit(
                        localpass_core::conformance_trace::RuntimeTransition::PcPairPeerConnected {
                            key_conflict: false,
                            accepted: true,
                        },
                    );
                    break candidate;
                }
            }
        }
    };
    connections.abort_all();
    status.stage = PairStage::AwaitingSas;
    status.sas = Some(session.sas());
    status.phone_id = Some(request.phone_id.clone());
    status.phone_name = Some(request.phone_name.clone());
    save_pending(
        data_dir,
        &PendingPair {
            status: status.clone(),
            phone_pub: Some(phone_pub),
        },
    )?;
    session
        .send_encrypted(&PairingReady::PairReady.to_cbor()?)
        .await?;

    let phone = async {
        let confirmation = session.recv_encrypted().await?;
        let PairingConfirmation::PairConfirm { confirmed } =
            PairingConfirmation::from_cbor(&confirmation)?;
        if !confirmed {
            return Err(HelperError::Pairing(
                "phone rejected the pairing SAS".into(),
            ));
        }
        Ok::<_, HelperError>(())
    };
    let pc = async {
        loop {
            let pending = read_pending(data_dir)?
                .ok_or_else(|| HelperError::Pairing("pairing session ended".into()))?;
            if pending.status.session_id != status.session_id {
                return Err(HelperError::Pairing("pairing session replaced".into()));
            }
            match pending.status.pc_confirmed {
                Some(true) => return Ok(()),
                Some(false) => {
                    return Err(HelperError::Pairing("PC rejected the pairing SAS".into()))
                }
                None => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    };
    if let Err(error) = tokio::try_join!(phone, pc) {
        let _ = send_pair_response(&mut session, PairingResponse::reject(error.to_string())).await;
        return Err(error);
    }
    let phone = PairedPhone::new(
        request.phone_id.clone(),
        request.phone_name.clone(),
        &phone_pub,
        None,
    );
    Ok((session, phone))
}

async fn complete_pairing(
    store: &Mutex<PcKeyStore>,
    session: &mut NoiseSession,
    phone: PairedPhone,
    deadline: Instant,
) -> Result<(), HelperError> {
    let mut store = store.lock().await;
    if Instant::now() >= deadline {
        return Err(HelperError::Pairing("pairing confirmation expired".into()));
    }
    let previous = store.commit_pairing(phone.clone())?;
    let write_result = async {
        if Instant::now() >= deadline {
            return Err(HelperError::Pairing("pairing confirmation expired".into()));
        }
        timeout_at(
            deadline,
            send_pair_response(session, PairingResponse::accept()),
        )
        .await
        .map_err(|_| HelperError::Pairing("final pairing response timed out".into()))?
    }
    .await;
    if let Err(error) = write_result {
        store.roll_back_pairing(&phone, previous)?;
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PcPairTrustCommitted {
                rolled_back: true,
            },
        );
        return Err(error);
    }
    #[cfg(feature = "conformance-trace")]
    localpass_core::conformance_trace::emit(
        localpass_core::conformance_trace::RuntimeTransition::PcPairTrustCommitted {
            rolled_back: false,
        },
    );
    Ok(())
}

async fn open_pair_connection(
    stream: tokio::net::TcpStream,
    pc_kp: &StaticKeypair,
    expected_token: &[u8; 16],
) -> Result<(NoiseSession, PairingRequest, [u8; 32]), HelperError> {
    let mut session = accept_pairing_session(stream, pc_kp, DEFAULT_HANDSHAKE_TIMEOUT).await?;
    let phone_pub = session.remote_static();
    let req_bytes = tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, session.recv_encrypted())
        .await
        .map_err(|_| HelperError::Pairing("pairing request timed out".into()))??;
    let req = PairingRequest::from_cbor(&req_bytes)?;
    if !ct_eq(&req.token, expected_token) {
        send_pair_response(
            &mut session,
            PairingResponse::reject("invalid pairing token"),
        )
        .await?;
        return Err(HelperError::Pairing("invalid pairing token".into()));
    }
    if req.phone_id.is_empty()
        || req.phone_id.len() > 128
        || req.phone_name.is_empty()
        || req.phone_name.chars().count() > 64
    {
        return Err(HelperError::Pairing("invalid phone identity".into()));
    }
    Ok((session, req, phone_pub))
}

async fn send_pair_response(
    session: &mut NoiseSession,
    response: PairingResponse,
) -> Result<(), HelperError> {
    session.send_encrypted(&response.to_cbor()?).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_svg_qr() {
        let svg_str = render_qr_svg(r#"{"v":1,"test":true}"#).unwrap();
        assert!(svg_str.contains("<svg"));
        assert!(svg_str.contains("</svg>"));
    }
}

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use localpass_protocol::{
    NoiseHandshake, PairingQrPayload, PairingRequest, PairingResponse, ReliableFrameTransport,
    SessionKind, StaticKeypair, TcpFrameTransport,
};
use qrcode::render::svg;
use qrcode::QrCode;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::keystore::{PairedPhone, PcKeyStore};

pub const PAIR_TTL_SECS: u64 = 120;
const PENDING_PAIR_FILENAME: &str = "pending_pair.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfoView {
    pub phone_id: String,
    pub phone_name: String,
    pub last_endpoint: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPairState {
    pub session_id: String,
    pub token_b64: String,
    pub expires_at: u64,
    pub listen_addr: String,
    pub paired: bool,
    pub sas: Option<String>,
    pub phone_id: Option<String>,
    pub phone_name: Option<String>,
    pub device: Option<DeviceInfoView>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartPairOutcome {
    pub qr_payload: String,
    pub qr_svg: String,
    pub sas: Option<String>,
    pub expires_at: u64,
    pub listen_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitPairOutcome {
    pub paired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sas: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceInfoView>,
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
pub fn render_qr_svg(qr_json: &str) -> Result<String> {
    let code = QrCode::new(qr_json.as_bytes()).context("failed to encode QR code")?;
    let image = code
        .render::<svg::Color<'_>>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(image)
}

pub fn pending_pair_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PENDING_PAIR_FILENAME)
}

pub fn write_pending_pair(data_dir: &Path, state: &PendingPairState) -> Result<()> {
    let path = pending_pair_path(data_dir);
    let json = serde_json::to_vec_pretty(state)?;
    let tmp = data_dir.join(format!(".pending_pair.tmp.{}", Uuid::new_v4()));
    fs::write(&tmp, &json)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn read_pending_pair(data_dir: &Path) -> Result<Option<PendingPairState>> {
    let path = pending_pair_path(data_dir);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path)?;
    let parsed: PendingPairState = serde_json::from_slice(&bytes)?;
    Ok(Some(parsed))
}

/// Computes the advertised `ip:port` endpoint from the actual bound socket address.
pub fn advertised_endpoint(bound_addr: SocketAddr) -> String {
    if bound_addr.ip().is_unspecified() {
        SocketAddr::new(detect_local_ipv4(), bound_addr.port()).to_string()
    } else {
        bound_addr.to_string()
    }
}

/// Generates a fresh 120s pairing token, builds `PairingQrPayload` + SVG QR,
/// and persists initial `pending_pair.json`.
pub fn build_qr_and_init_pending(
    store: &PcKeyStore,
    data_dir: &Path,
    session_id: String,
    token: [u8; 16],
    expires_at: u64,
    listen_addr: String,
) -> Result<StartPairOutcome> {
    let qr = PairingQrPayload::new(
        store.pc_id(),
        store.pc_name(),
        store.pc_pub(),
        &token,
        vec![listen_addr.clone()],
        expires_at,
    );
    let qr_payload = qr.to_json()?;
    let qr_svg = render_qr_svg(&qr_payload)?;

    let pending = PendingPairState {
        session_id,
        token_b64: URL_SAFE_NO_PAD.encode(token),
        expires_at,
        listen_addr: listen_addr.clone(),
        paired: false,
        sas: None,
        phone_id: None,
        phone_name: None,
        device: None,
        error: None,
    };
    write_pending_pair(data_dir, &pending)?;

    Ok(StartPairOutcome {
        qr_payload,
        qr_svg,
        sas: None,
        expires_at,
        listen_addr,
    })
}

pub fn generate_pairing_params(expires_override: Option<u64>) -> (String, [u8; 16], u64) {
    let session_id = Uuid::new_v4().to_string();
    let mut token = [0u8; 16];
    OsRng.fill_bytes(&mut token);
    let expires_at = expires_override.unwrap_or_else(|| now_unix_secs() + PAIR_TTL_SECS);
    (session_id, token, expires_at)
}

/// Runs the `Noise_IK` responder loop on an already-bound `TcpListener` until one phone
/// completes pairing or the pairing token expires.
pub async fn run_pairing_listener(
    listener: TcpListener,
    data_dir: PathBuf,
    session_id: String,
    token: [u8; 16],
    expires_at: u64,
    listen_addr: String,
    store: Arc<Mutex<PcKeyStore>>,
) -> Result<WaitPairOutcome> {
    let wait_secs = expires_at.saturating_sub(now_unix_secs()).max(1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);

    loop {
        let now = now_unix_secs();
        if now > expires_at {
            update_pending_error(&data_dir, &session_id, "pairing token expired");
            return Err(anyhow!("pairing token expired"));
        }

        let accept_res = tokio::time::timeout_at(deadline, listener.accept()).await;
        let (stream, _peer_addr) = match accept_res {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                update_pending_error(&data_dir, &session_id, "pairing timed out");
                return Err(anyhow!("pairing timed out"));
            }
        };

        let pc_kp = {
            let guard = store.lock().await;
            StaticKeypair::from_bytes(*guard.pc_priv(), *guard.pc_pub())
        };

        match handle_pairing_connection(stream, &pc_kp, &token, expires_at).await {
            Ok((req, phone_pub, sas)) => {
                let phone = PairedPhone::new(
                    req.phone_id.clone(),
                    req.phone_name.clone(),
                    &phone_pub,
                    None,
                );
                let device_view = DeviceInfoView::from(&phone);
                {
                    let mut guard = store.lock().await;
                    guard.upsert_device(phone)?;
                }

                let state = PendingPairState {
                    session_id: session_id.clone(),
                    token_b64: URL_SAFE_NO_PAD.encode(token),
                    expires_at,
                    listen_addr: listen_addr.clone(),
                    paired: true,
                    sas: Some(sas.clone()),
                    phone_id: Some(req.phone_id.clone()),
                    phone_name: Some(req.phone_name.clone()),
                    device: Some(device_view.clone()),
                    error: None,
                };
                write_pending_pair(&data_dir, &state)?;

                return Ok(WaitPairOutcome {
                    paired: true,
                    phone_id: Some(req.phone_id),
                    phone_name: Some(req.phone_name),
                    sas: Some(sas),
                    device: Some(device_view),
                });
            }
            Err(err) => {
                tracing::warn!("pairing attempt rejected: {}", err);
                // Continue listening until expiration in case of stray/probing connection,
                // unless token is already expired.
                continue;
            }
        }
    }
}

async fn handle_pairing_connection(
    stream: tokio::net::TcpStream,
    pc_kp: &StaticKeypair,
    expected_token: &[u8; 16],
    expires_at: u64,
) -> Result<(PairingRequest, [u8; 32], String)> {
    let mut transport = TcpFrameTransport::from_stream(stream);
    let kind = transport.recv_demux().await?;
    if kind != SessionKind::Pairing {
        let _ = transport.close().await;
        return Err(anyhow!("unexpected session kind for pairing: {:?}", kind));
    }

    let mut hs = NoiseHandshake::new_pairing_responder(pc_kp)?;
    let msg1 = transport.recv_frame().await?;
    hs.read_message(&msg1)?;

    let msg2 = hs.write_message(b"")?;
    transport.send_frame(&msg2).await?;

    let mut noise = hs.into_transport()?;
    let sas = noise.sas();
    let phone_pub = noise
        .remote_static()
        .ok_or_else(|| anyhow!("missing remote static public key after Noise_IK"))?;

    let req_ct = transport.recv_frame().await?;
    let req_cbor = noise.decrypt(&req_ct)?;
    let req = PairingRequest::from_cbor(&req_cbor)?;

    if now_unix_secs() > expires_at {
        let res_cbor = PairingResponse::reject("pairing token expired").to_cbor()?;
        let res_ct = noise.encrypt(&res_cbor)?;
        let _ = transport.send_frame(&res_ct).await;
        let _ = transport.close().await;
        return Err(anyhow!("pairing token expired"));
    }

    if !ct_eq(&req.token, expected_token) {
        let res_cbor = PairingResponse::reject("invalid pairing token").to_cbor()?;
        let res_ct = noise.encrypt(&res_cbor)?;
        let _ = transport.send_frame(&res_ct).await;
        let _ = transport.close().await;
        return Err(anyhow!("invalid pairing token"));
    }

    let res_cbor = PairingResponse::accept().to_cbor()?;
    let res_ct = noise.encrypt(&res_cbor)?;
    transport.send_frame(&res_ct).await?;
    let _ = transport.close().await;

    Ok((req, phone_pub, sas))
}

fn update_pending_error(data_dir: &Path, session_id: &str, msg: &str) {
    if let Ok(Some(mut state)) = read_pending_pair(data_dir) {
        if state.session_id == session_id && !state.paired {
            state.error = Some(msg.to_string());
            let _ = write_pending_pair(data_dir, &state);
        }
    }
}

/// Constant-time equality comparison for fixed-size tokens / nonces.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

    #[test]
    fn ct_eq_checks_accurately() {
        assert!(ct_eq(b"1234567890abcdef", b"1234567890abcdef"));
        assert!(!ct_eq(b"1234567890abcdef", b"1234567890abcdeg"));
        assert!(!ct_eq(b"short", b"longer"));
    }
}

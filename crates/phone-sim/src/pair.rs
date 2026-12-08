use localpass_core::{
    PairingConfirmation, PairingQrPayload, PairingReady, PairingRequest, PairingResponse,
};
use localpass_transport::{
    open_pairing_session, parse_local_endpoint, DEFAULT_CONNECT_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT,
};
use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use crate::error::PhoneError;
use crate::state::PhoneState;

#[derive(Debug, Clone)]
pub struct PairResult {
    pub pc_id: String,
    pub pc_name: String,
    pub sas: String,
    pub endpoint: String,
}

pub fn load_qr_json(qr_json_or_file: &str) -> Result<Zeroizing<String>, PhoneError> {
    let trimmed = qr_json_or_file.trim();
    if trimmed.starts_with('{') {
        return Ok(Zeroizing::new(trimmed.to_string()));
    }
    let path = Path::new(trimmed);
    if path.exists() {
        return Ok(Zeroizing::new(fs::read_to_string(path)?));
    }
    Err(PhoneError::InvalidQrInput(format!(
        "QR argument is neither JSON nor an existing file: {}",
        qr_json_or_file
    )))
}

pub async fn pair_with_pc(
    state: &mut PhoneState,
    qr_json_or_file: &str,
    endpoint_override: Option<&str>,
    confirm_sas: impl FnOnce(&str) -> Result<bool, PhoneError>,
) -> Result<PairResult, PhoneError> {
    let json = load_qr_json(qr_json_or_file)?;
    let qr = PairingQrPayload::from_json(&json)?;
    drop(json);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let validated = qr.validate(Some(now_secs))?;
    if let Some(existing) = state
        .paired_pcs
        .iter()
        .find(|pc| pc.pc_id == validated.pc_id)
    {
        if existing.pc_pub_bytes()? != validated.pc_pub {
            return Err(PhoneError::PairingKeyConflict);
        }
    }

    let mut candidates: Vec<SocketAddr> = Vec::new();
    let mut seen = HashSet::new();
    if let Some(override_ep) = endpoint_override {
        let addr = parse_local_endpoint(override_ep).ok_or_else(|| {
            PhoneError::InvalidQrInput(
                "pairing endpoint must be a local IP address and port".into(),
            )
        })?;
        candidates.push(addr);
    } else {
        for raw in &validated.endpoints {
            if let Some(addr) = parse_local_endpoint(raw) {
                if seen.insert(addr) {
                    candidates.push(addr);
                }
            }
        }
    }
    if candidates.is_empty() {
        return Err(PhoneError::PairingUnreachable);
    }

    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(validated.exp.saturating_sub(now_secs));
    let phone_kp = state.keypair();
    let mut session = None;
    for addr in candidates {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let connect_timeout = DEFAULT_CONNECT_TIMEOUT.min(remaining);
        let handshake_timeout = DEFAULT_HANDSHAKE_TIMEOUT.min(remaining);
        if let Ok(opened) = open_pairing_session(
            addr,
            &phone_kp,
            &validated.pc_pub,
            connect_timeout,
            handshake_timeout,
        )
        .await
        {
            session = Some(opened);
            break;
        }
    }
    let mut session = session.ok_or(PhoneError::PairingUnreachable)?;
    let connected_endpoint = session.endpoint().to_string();
    let sas = session.sas();

    let req = PairingRequest::new(validated.token, &state.phone_id, &state.phone_name);
    let req_cbor = Zeroizing::new(req.to_cbor()?);
    session.send_encrypted(&req_cbor).await?;
    drop(req_cbor);

    let ready = tokio::time::timeout_at(deadline, session.recv_encrypted())
        .await
        .map_err(|_| PhoneError::PairingRejected("pairing ready timed out".into()))??;
    if PairingReady::from_cbor(&ready).is_err() {
        let rejected = PairingResponse::from_cbor(&ready)?;
        return Err(PhoneError::PairingRejected(
            rejected.error.unwrap_or_default(),
        ));
    }
    let confirmed = confirm_sas(&sas)?;
    let confirmation = PairingConfirmation::PairConfirm { confirmed }.to_cbor()?;
    session.send_encrypted(&confirmation).await?;
    if !confirmed {
        let _ = session.close().await;
        return Err(PhoneError::PairingSasRejected);
    }
    let res_cbor = tokio::time::timeout_at(deadline, session.recv_encrypted())
        .await
        .map_err(|_| PhoneError::PairingRejected("pairing response timed out".into()))??;
    let _ = session.close().await;

    let res = PairingResponse::from_cbor(&res_cbor)?;
    if !res.accepted {
        return Err(PhoneError::PairingRejected(
            res.error.unwrap_or_else(|| "unknown reason".into()),
        ));
    }

    state.upsert_pc(
        validated.pc_id.clone(),
        validated.pc_name.clone(),
        &validated.pc_pub,
    )?;

    Ok(PairResult {
        pc_id: validated.pc_id.clone(),
        pc_name: validated.pc_name.clone(),
        sas,
        endpoint: connected_endpoint,
    })
}

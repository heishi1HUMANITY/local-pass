use anyhow::{anyhow, Context, Result};
use localpass_protocol::{
    NoiseHandshake, PairingQrPayload, PairingRequest, PairingResponse, ReliableFrameTransport,
    SessionKind, TcpFrameTransport,
};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::state::PhoneState;

#[derive(Debug, Clone)]
pub struct PairResult {
    pub pc_id: String,
    pub pc_name: String,
    pub sas: String,
    pub endpoint: String,
}

pub fn load_qr_json(qr_json_or_file: &str) -> Result<String> {
    let trimmed = qr_json_or_file.trim();
    if trimmed.starts_with('{') {
        return Ok(trimmed.to_string());
    }
    let path = Path::new(trimmed);
    if path.exists() {
        return fs::read_to_string(path)
            .with_context(|| format!("failed reading QR file {}", path.display()));
    }
    Err(anyhow!(
        "QR argument is neither JSON nor an existing file: {}",
        qr_json_or_file
    ))
}

pub async fn pair_with_pc(
    state: &mut PhoneState,
    qr_json_or_file: &str,
    endpoint_override: Option<&str>,
) -> Result<PairResult> {
    let json = load_qr_json(qr_json_or_file)?;
    let qr = PairingQrPayload::from_json(&json)?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let validated = qr.validate(Some(now_secs))?;

    let endpoint = endpoint_override
        .map(|s| s.to_string())
        .unwrap_or_else(|| validated.endpoints[0].clone());

    let addr = localpass_protocol::transport::parse_local_endpoint(&endpoint)
        .context("pairing endpoint must be a local IP address and port")?;
    let mut transport = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        TcpFrameTransport::connect(addr),
    )
    .await?
    .with_context(|| format!("failed to connect to PC pairing endpoint {}", endpoint))?;
    transport.send_demux(SessionKind::Pairing).await?;

    let phone_kp = state.keypair();
    let mut hs = NoiseHandshake::new_pairing_initiator(&phone_kp, &validated.pc_pub)?;
    let msg1 = hs.write_message(b"")?;
    transport.send_frame(&msg1).await?;

    let msg2 = transport.recv_frame().await?;
    hs.read_message(&msg2)?;

    let mut noise = hs.into_transport()?;
    let sas = noise.sas();

    let req = PairingRequest::new(validated.token, &state.phone_id, &state.phone_name);
    let req_cbor = req.to_cbor()?;
    let req_ct = noise.encrypt(&req_cbor)?;
    transport.send_frame(&req_ct).await?;

    let res_ct = transport.recv_frame().await?;
    let res_cbor = noise.decrypt(&res_ct)?;
    let _ = transport.close().await;

    let res = PairingResponse::from_cbor(&res_cbor)?;
    if !res.accepted {
        return Err(anyhow!(
            "PC rejected pairing: {}",
            res.error.unwrap_or_else(|| "unknown reason".into())
        ));
    }

    state.upsert_pc(
        validated.pc_id.clone(),
        validated.pc_name.clone(),
        &validated.pc_pub,
    )?;

    Ok(PairResult {
        pc_id: validated.pc_id,
        pc_name: validated.pc_name,
        sas,
        endpoint,
    })
}

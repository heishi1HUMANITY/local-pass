use anyhow::{anyhow, Context, Result};
use localpass_protocol::{
    FillAction, FillRequest, FillResponse, FillStatus, MdnsDiscovery, NoiseHandshake,
    OriginValidator, ReliableFrameTransport, ReplayGuard, SessionKind, StaticKeypair,
    TcpFrameTransport, MAX_CREDENTIAL_TTL_MS,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::keystore::PcKeyStore;
use crate::pairing::ct_eq;

const MDNS_DISCOVERY_TIMEOUT: Duration = Duration::from_millis(2000);
const DEFAULT_FILL_TIMEOUT_MS: u32 = 30_000;

#[derive(Debug, Clone, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct FillOutcome {
    #[zeroize(skip)]
    pub status: FillStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub max_use_ttl_ms: Option<u32>,
    #[zeroize(skip)]
    pub origin: String,
    #[serde(skip)]
    #[zeroize(skip)]
    pub diagnostic: Option<String>,
}

pub fn parse_fill_action(action: &str) -> Result<FillAction> {
    match action.trim().to_ascii_lowercase().as_str() {
        "login" => Ok(FillAction::Login),
        "totp" => Ok(FillAction::Totp),
        other => Err(anyhow!("unsupported fill action: {}", other)),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FillParams<'a> {
    pub origin: &'a str,
    pub top_level_origin: &'a str,
    pub action: &'a str,
    pub phone_id: Option<&'a str>,
    pub explicit_endpoint: Option<&'a str>,
    pub timeout_ms: Option<u32>,
    pub allow_dev_localhost: bool,
}

/// Resolves endpoint and executes a `Noise_KK` authenticated fill request.
pub async fn execute_fill(store: &mut PcKeyStore, params: FillParams<'_>) -> Result<FillOutcome> {
    let action = parse_fill_action(params.action)?;
    let validator = OriginValidator::new(params.allow_dev_localhost);
    let canon = validator
        .validate_frame_origins(params.origin, params.top_level_origin)
        .map_err(|e| anyhow!("origin validation failed: {}", e))?;

    let device = store.resolve_device(params.phone_id)?.clone();
    let phone_pub = device.phone_pub_bytes()?;
    let pc_kp = StaticKeypair::from_bytes(*store.pc_priv(), *store.pc_pub());

    let endpoint = resolve_phone_endpoint(
        &device.phone_id,
        params.explicit_endpoint,
        device.last_endpoint.as_deref(),
    )
    .await?;

    let mut request_id = [0u8; 16];
    OsRng.fill_bytes(&mut request_id);

    let req = FillRequest::new(
        request_id,
        ReplayGuard::now_ms(),
        params.timeout_ms.unwrap_or(DEFAULT_FILL_TIMEOUT_MS),
        canon.canonical.clone(),
        canon.canonical.clone(),
        action,
    );

    let mut transport = TcpFrameTransport::connect(&endpoint)
        .await
        .with_context(|| format!("failed to connect to phone at {}", endpoint))?;
    transport.send_demux(SessionKind::Session).await?;

    let mut hs = NoiseHandshake::new_session_initiator(&pc_kp, &phone_pub)?;
    let msg1 = hs.write_message(b"")?;
    transport.send_frame(&msg1).await?;

    let msg2 = transport.recv_frame().await?;
    hs.read_message(&msg2)?;

    let mut noise = hs.into_transport()?;
    let req_cbor = req.to_cbor()?;
    let req_ct = noise.encrypt(&req_cbor)?;
    transport.send_frame(&req_ct).await?;

    let res_ct = transport.recv_frame().await?;
    let res_cbor = noise.decrypt(&res_ct)?;
    let _ = transport.close().await;

    let mut resp = FillResponse::from_cbor(&res_cbor)?;
    if !ct_eq(&resp.request_id, &request_id) {
        return Err(anyhow!("fill response request_id mismatch"));
    }

    let _ = store.update_endpoint(&device.phone_id, endpoint);

    match resp.status {
        FillStatus::Approved => {
            let cred = resp
                .credential
                .as_mut()
                .ok_or_else(|| anyhow!("APPROVED response missing credential"))?;
            if cred.max_use_ttl_ms > MAX_CREDENTIAL_TTL_MS {
                return Err(anyhow!(
                    "credential max_use_ttl_ms {} exceeds limit {}",
                    cred.max_use_ttl_ms,
                    MAX_CREDENTIAL_TTL_MS
                ));
            }
            let username = std::mem::take(&mut cred.username);
            let secret = std::mem::take(&mut cred.secret);
            let ttl = cred.max_use_ttl_ms;
            Ok(FillOutcome {
                status: FillStatus::Approved,
                username: Some(username),
                secret: Some(secret),
                max_use_ttl_ms: Some(ttl),
                origin: canon.canonical,
                diagnostic: None,
            })
        }
        other_status => Ok(FillOutcome {
            status: other_status,
            username: None,
            secret: None,
            max_use_ttl_ms: None,
            origin: canon.canonical,
            diagnostic: resp.error.clone(),
        }),
    }
}

async fn resolve_phone_endpoint(
    phone_id: &str,
    explicit_endpoint: Option<&str>,
    last_endpoint: Option<&str>,
) -> Result<String> {
    if let Some(ep) = explicit_endpoint.filter(|s| !s.trim().is_empty()) {
        return Ok(ep.trim().to_string());
    }

    if let Ok(Some(discovered)) =
        MdnsDiscovery::browse_for_phone_async(phone_id.to_string(), MDNS_DISCOVERY_TIMEOUT).await
    {
        if let Some(v4) = discovered.addresses.iter().find(|a| a.is_ipv4()) {
            return Ok(v4.to_string());
        }
        if let Some(any_addr) = discovered.addresses.first() {
            return Ok(any_addr.to_string());
        }
    }

    if let Some(last) = last_endpoint.filter(|s| !s.trim().is_empty()) {
        return Ok(last.trim().to_string());
    }

    Err(anyhow!(
        "could not resolve endpoint for phone '{}' via mDNS or last_endpoint",
        phone_id
    ))
}

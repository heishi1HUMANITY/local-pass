use anyhow::{anyhow, Context, Result};
use localpass_core::NoiseHandshake;
use localpass_core::{
    ct_eq, FillAction, FillRequest, FillResponse, FillStatus, OriginValidator, ReplayGuard,
    SessionKind, StaticKeypair, MAX_CREDENTIAL_TTL_MS,
};
use localpass_transport::{
    is_local_endpoint, parse_local_endpoint, MdnsDiscovery, ReliableFrameTransport,
    TcpFrameTransport,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::timeout;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keystore::PcKeyStore;

const MDNS_DISCOVERY_TIMEOUT: Duration = Duration::from_millis(2000);
const DEFAULT_FILL_TIMEOUT_MS: u32 = 30_000;

#[derive(Clone, Serialize, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-export", ts(rename = "FillData"))]
pub struct FillOutcome {
    #[zeroize(skip)]
    pub status: FillStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-export", ts(optional))]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-export", ts(optional))]
    pub secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    #[cfg_attr(feature = "ts-export", ts(optional))]
    pub max_use_ttl_ms: Option<u32>,
    #[zeroize(skip)]
    pub origin: String,
    #[serde(skip)]
    #[zeroize(skip)]
    #[cfg_attr(feature = "ts-export", ts(skip))]
    pub diagnostic: Option<String>,
}

impl std::fmt::Debug for FillOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FillOutcome")
            .field("status", &self.status)
            .field("username", &self.username)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("max_use_ttl_ms", &self.max_use_ttl_ms)
            .field("origin", &self.origin)
            .field("diagnostic", &self.diagnostic)
            .finish()
    }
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
pub async fn execute_fill(
    store: &Mutex<PcKeyStore>,
    params: FillParams<'_>,
) -> Result<FillOutcome> {
    let action = parse_fill_action(params.action)?;
    let validator = OriginValidator::new(params.allow_dev_localhost);
    let canon = validator
        .validate_frame_origins(params.origin, params.top_level_origin)
        .map_err(|e| anyhow!("origin validation failed: {}", e))?;

    let (device, pc_kp) = {
        let store = store.lock().await;
        (
            store.resolve_device(params.phone_id)?.clone(),
            StaticKeypair::from_bytes(*store.pc_priv(), *store.pc_pub()),
        )
    };
    let phone_pub = device.phone_pub_bytes()?;
    let ((mut transport, mut noise), endpoint) = connect_phone(
        &device.phone_id,
        params.explicit_endpoint,
        device.last_endpoint.as_deref(),
        &pc_kp,
        &phone_pub,
    )
    .await?;

    let mut request_id = [0u8; 16];
    OsRng.fill_bytes(&mut request_id);

    let req = FillRequest::new(
        request_id,
        ReplayGuard::now_ms(),
        params
            .timeout_ms
            .unwrap_or(DEFAULT_FILL_TIMEOUT_MS)
            .clamp(1_000, 60_000),
        canon.canonical.clone(),
        canon.canonical.clone(),
        action,
    );

    let req_cbor = req.to_cbor()?;
    let req_ct = noise.encrypt(&req_cbor)?;
    let res_ct = timeout(
        Duration::from_millis(u64::from(req.timeout_ms) + 5_000),
        async {
            transport.send_frame(&req_ct).await?;
            transport.recv_frame().await
        },
    )
    .await
    .context("phone approval timed out")??;
    let res_cbor = Zeroizing::new(noise.decrypt(&res_ct)?);

    let mut resp = FillResponse::from_cbor(&res_cbor)?;
    if !ct_eq(&resp.request_id, &request_id) {
        return Err(anyhow!("fill response request_id mismatch"));
    }

    let _ = store.lock().await.record_contact(
        &device.phone_id,
        endpoint.to_string(),
        resp.status == FillStatus::Approved,
    );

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

async fn connect_phone(
    phone_id: &str,
    explicit: Option<&str>,
    cached: Option<&str>,
    pc: &StaticKeypair,
    phone_pub: &[u8; 32],
) -> Result<(
    (TcpFrameTransport, localpass_core::NoiseTransport),
    SocketAddr,
)> {
    let explicit = explicit
        .map(|raw| {
            parse_local_endpoint(raw)
                .context("explicit endpoint must be a local IP address and port")
        })
        .transpose()?;
    let cached = cached.and_then(parse_local_endpoint);
    let mut tried = HashSet::new();
    for (addr, wait) in [(explicit, 3_000), (cached, 800)] {
        if let Some(addr) = addr.filter(|a| tried.insert(*a)) {
            if let Ok(session) = connect_authenticated(addr, wait, pc, phone_pub).await {
                return Ok((session, addr));
            }
        }
    }
    if let Ok(Some(discovered)) =
        MdnsDiscovery::browse_for_phone_async(phone_id.to_string(), MDNS_DISCOVERY_TIMEOUT).await
    {
        for addr in discovered
            .addresses
            .into_iter()
            .filter(|addr| is_local_endpoint(*addr))
        {
            if tried.insert(addr) {
                if let Ok(session) = connect_authenticated(addr, 3_000, pc, phone_pub).await {
                    return Ok((session, addr));
                }
            }
        }
    }
    Err(anyhow!(
        "could not establish an authenticated connection to paired phone"
    ))
}

async fn connect_authenticated(
    addr: SocketAddr,
    wait_ms: u64,
    pc: &StaticKeypair,
    phone_pub: &[u8; 32],
) -> Result<(TcpFrameTransport, localpass_core::NoiseTransport)> {
    let mut transport = timeout(
        Duration::from_millis(wait_ms),
        TcpFrameTransport::connect(addr),
    )
    .await??;
    let noise = timeout(Duration::from_secs(5), async {
        transport.send_demux(SessionKind::Session).await?;
        let mut hs = NoiseHandshake::new_session_initiator(pc, phone_pub)?;
        transport.send_frame(&hs.write_message(b"")?).await?;
        hs.read_message(&transport.recv_frame().await?)?;
        hs.into_transport()
    })
    .await??;
    Ok((transport, noise))
}

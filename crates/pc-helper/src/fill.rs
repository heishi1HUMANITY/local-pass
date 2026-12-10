use localpass_core::{
    ct_eq, FillAction, FillRequest, FillResponse, FillStatus, OriginValidator, ReplayGuard,
    SessionKind, StaticKeypair, MAX_CREDENTIAL_TTL_MS,
};
use localpass_transport::{EndpointResolver, PhoneEndpointBrowser};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::timeout;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::HelperError;
use crate::keystore::PcKeyStore;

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
    #[serde(skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    #[cfg_attr(feature = "ts-export", ts(optional, type = "number"))]
    pub received_at_ms: Option<u64>,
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
            .field("received_at_ms", &self.received_at_ms)
            .field("origin", &self.origin)
            .field("diagnostic", &self.diagnostic)
            .finish()
    }
}

pub fn parse_fill_action(action: &str) -> Result<FillAction, HelperError> {
    match action.trim().to_ascii_lowercase().as_str() {
        "login" => Ok(FillAction::Login),
        "totp" => Ok(FillAction::Totp),
        other => Err(HelperError::UnsupportedFillAction(other.to_string())),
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

/// Resolves endpoint (`explicit -> cached -> mDNS`) and executes a `Noise_KK` authenticated fill request.
pub async fn execute_fill(
    store: &Mutex<PcKeyStore>,
    params: FillParams<'_>,
) -> Result<FillOutcome, HelperError> {
    execute_fill_with_resolver(store, params, &EndpointResolver::new()).await
}

/// Executes a `Noise_KK` authenticated fill request using an injected `EndpointResolver`.
pub async fn execute_fill_with_resolver<B: PhoneEndpointBrowser>(
    store: &Mutex<PcKeyStore>,
    params: FillParams<'_>,
    resolver: &EndpointResolver<B>,
) -> Result<FillOutcome, HelperError> {
    let action = parse_fill_action(params.action)?;
    let validator = OriginValidator::new(params.allow_dev_localhost);
    let canon = validator.validate_frame_origins(params.origin, params.top_level_origin)?;

    let (device, pc_kp) = {
        let store = store.lock().await;
        (
            store.resolve_device(params.phone_id)?.clone(),
            StaticKeypair::from_bytes(*store.pc_priv(), *store.pc_pub()),
        )
    };
    let phone_pub = device.phone_pub_bytes()?;
    let mut session = resolver
        .connect_kk_session(
            &device.phone_id,
            SessionKind::Session,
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
    let res_cbor = timeout(
        Duration::from_millis(u64::from(req.timeout_ms) + 5_000),
        async {
            session.send_encrypted(&req_cbor).await?;
            session.recv_encrypted().await
        },
    )
    .await
    .map_err(|_| HelperError::FillTimeout)??;
    let received_instant = std::time::Instant::now();
    let received_at_ms = ReplayGuard::now_ms();
    let endpoint = session.endpoint();
    let _ = session.close().await;

    let mut resp = FillResponse::from_cbor(&res_cbor)?;
    if !ct_eq(&resp.request_id, &request_id) {
        return Err(HelperError::FillRequestIdMismatch);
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
                .ok_or(HelperError::MissingApprovedCredential)?;
            finalize_approved_outcome(
                cred,
                canon.canonical,
                received_instant.elapsed().as_millis(),
                received_at_ms,
                ReplayGuard::now_ms(),
            )
        }
        other_status => Ok(FillOutcome {
            status: other_status,
            username: None,
            secret: None,
            max_use_ttl_ms: None,
            received_at_ms: None,
            origin: canon.canonical,
            diagnostic: resp.error.clone(),
        }),
    }
}

fn finalize_approved_outcome(
    cred: &mut localpass_core::Credential,
    origin: String,
    elapsed_ms: u128,
    received_at_ms: u64,
    emitted_at_ms: u64,
) -> Result<FillOutcome, HelperError> {
    if !(1..=MAX_CREDENTIAL_TTL_MS).contains(&cred.max_use_ttl_ms) {
        return Err(HelperError::CredentialTtlExceeded {
            actual: cred.max_use_ttl_ms,
            limit: MAX_CREDENTIAL_TTL_MS,
        });
    }
    if elapsed_ms >= u128::from(cred.max_use_ttl_ms) {
        return Ok(FillOutcome {
            status: FillStatus::Expired,
            username: None,
            secret: None,
            max_use_ttl_ms: None,
            received_at_ms: None,
            origin,
            diagnostic: Some("credential TTL elapsed before helper handoff".into()),
        });
    }
    let elapsed_u64 = u64::try_from(elapsed_ms).unwrap_or(u64::MAX);
    let effective_received_at_ms = received_at_ms.min(emitted_at_ms.saturating_sub(elapsed_u64));
    let username = std::mem::take(&mut cred.username);
    let secret = std::mem::take(&mut cred.secret);
    let ttl = cred.max_use_ttl_ms;
    Ok(FillOutcome {
        status: FillStatus::Approved,
        username: Some(username),
        secret: Some(secret),
        max_use_ttl_ms: Some(ttl),
        received_at_ms: Some(effective_received_at_ms),
        origin,
        diagnostic: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use localpass_core::Credential;

    #[test]
    fn finalize_approved_outcome_enforces_ttl_bounds_and_monotonic_expiry() {
        for bad_ttl in [0, MAX_CREDENTIAL_TTL_MS + 1] {
            let mut cred = Credential {
                username: "alice".into(),
                secret: "s3cr3t".into(),
                max_use_ttl_ms: bad_ttl,
            };
            let err = finalize_approved_outcome(
                &mut cred,
                "https://example.com".into(),
                10,
                1_700_000_000_000,
                1_700_000_000_010,
            )
            .unwrap_err();
            assert!(
                matches!(err, HelperError::CredentialTtlExceeded { actual, .. } if actual == bad_ttl)
            );
        }

        let mut expired_cred = Credential {
            username: "alice".into(),
            secret: "s3cr3t".into(),
            max_use_ttl_ms: 4_000,
        };
        let expired = finalize_approved_outcome(
            &mut expired_cred,
            "https://example.com".into(),
            4_000,
            1_700_000_000_000,
            1_700_000_004_000,
        )
        .unwrap();
        assert_eq!(expired.status, FillStatus::Expired);
        assert!(expired.secret.is_none());
        assert!(expired.username.is_none());
        assert!(expired.max_use_ttl_ms.is_none());
        assert!(expired.received_at_ms.is_none());

        // Wall-clock rollback between receipt and emit clamps effective_received_at_ms.
        let mut rolled_back_cred = Credential {
            username: "alice".into(),
            secret: "s3cr3t".into(),
            max_use_ttl_ms: 5_000,
        };
        let clamped = finalize_approved_outcome(
            &mut rolled_back_cred,
            "https://example.com".into(),
            100,
            1_700_000_001_000,
            1_700_000_000_500,
        )
        .unwrap();
        assert_eq!(clamped.status, FillStatus::Approved);
        assert_eq!(clamped.received_at_ms, Some(1_700_000_000_400));
        assert_eq!(clamped.max_use_ttl_ms, Some(5_000));
    }
}

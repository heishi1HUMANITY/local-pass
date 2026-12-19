use std::collections::HashSet;
use std::future::Future;
use std::time::Duration;

use localpass_core::{
    is_local_endpoint, parse_local_endpoint, ProtocolError, SessionKind, StaticKeypair,
    DEMUX_PAIRING,
};
use tokio::time::Instant;

use crate::error::TransportError;
use crate::mdns::{DiscoveredDevice, MdnsDiscovery};
use crate::session::{
    open_kk_session, NoiseSession, DEFAULT_CACHED_CONNECT_TIMEOUT, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MDNS_PHASE_TIMEOUT, DEFAULT_MDNS_TIMEOUT,
    MAX_MDNS_CANDIDATES,
};

/// Pluggable mDNS phone-lookup abstraction for `EndpointResolver`.
pub trait PhoneEndpointBrowser: Send + Sync {
    fn browse_phone(
        &self,
        phone_id: String,
        timeout: Duration,
    ) -> impl Future<Output = Result<Option<DiscoveredDevice>, ProtocolError>> + Send;
}

impl<B: PhoneEndpointBrowser + ?Sized> PhoneEndpointBrowser for &B {
    fn browse_phone(
        &self,
        phone_id: String,
        timeout: Duration,
    ) -> impl Future<Output = Result<Option<DiscoveredDevice>, ProtocolError>> + Send {
        (*self).browse_phone(phone_id, timeout)
    }
}

/// Default mDNS phone browser backed by `MdnsDiscovery::browse_for_phone_async`.
#[derive(Debug, Default, Clone, Copy)]
pub struct MdnsPhoneBrowser;

impl PhoneEndpointBrowser for MdnsPhoneBrowser {
    fn browse_phone(
        &self,
        phone_id: String,
        timeout: Duration,
    ) -> impl Future<Output = Result<Option<DiscoveredDevice>, ProtocolError>> + Send {
        MdnsDiscovery::browse_for_phone_async(phone_id, timeout)
    }
}

/// Resolves a paired phone's local endpoint (`explicit -> cached -> mDNS`)
/// and establishes an authenticated `Noise_KK` session (`Fill` or `Save`).
#[derive(Debug, Clone)]
pub struct EndpointResolver<B = MdnsPhoneBrowser> {
    browser: B,
    explicit_connect_timeout: Duration,
    cached_connect_timeout: Duration,
    mdns_connect_timeout: Duration,
    mdns_discovery_timeout: Duration,
    mdns_phase_timeout: Duration,
    handshake_timeout: Duration,
    max_mdns_candidates: usize,
}

impl Default for EndpointResolver<MdnsPhoneBrowser> {
    fn default() -> Self {
        Self::new()
    }
}

impl EndpointResolver<MdnsPhoneBrowser> {
    pub fn new() -> Self {
        Self::with_browser(MdnsPhoneBrowser)
    }
}

impl<B> EndpointResolver<B> {
    pub fn with_browser(browser: B) -> Self {
        Self {
            browser,
            explicit_connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            cached_connect_timeout: DEFAULT_CACHED_CONNECT_TIMEOUT,
            mdns_connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            mdns_discovery_timeout: DEFAULT_MDNS_TIMEOUT,
            mdns_phase_timeout: DEFAULT_MDNS_PHASE_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_mdns_candidates: MAX_MDNS_CANDIDATES,
        }
    }

    pub fn with_timeouts(
        mut self,
        explicit_connect_timeout: Duration,
        cached_connect_timeout: Duration,
        mdns_connect_timeout: Duration,
        mdns_discovery_timeout: Duration,
        mdns_phase_timeout: Duration,
        handshake_timeout: Duration,
    ) -> Self {
        self.explicit_connect_timeout = explicit_connect_timeout;
        self.cached_connect_timeout = cached_connect_timeout;
        self.mdns_connect_timeout = mdns_connect_timeout;
        self.mdns_discovery_timeout = mdns_discovery_timeout;
        self.mdns_phase_timeout = mdns_phase_timeout;
        self.handshake_timeout = handshake_timeout;
        self
    }

    pub fn with_max_mdns_candidates(mut self, max_candidates: usize) -> Self {
        self.max_mdns_candidates = max_candidates.max(1);
        self
    }

    /// Returns a borrowed resolver view with step timeouts clamped to the given bounds.
    pub fn clamped(
        &self,
        max_connect: Duration,
        max_handshake: Duration,
        max_mdns_discovery: Duration,
        max_mdns_phase: Duration,
    ) -> EndpointResolver<&B> {
        EndpointResolver {
            browser: &self.browser,
            explicit_connect_timeout: self.explicit_connect_timeout.min(max_connect),
            cached_connect_timeout: self.cached_connect_timeout.min(max_connect),
            mdns_connect_timeout: self.mdns_connect_timeout.min(max_connect),
            mdns_discovery_timeout: self.mdns_discovery_timeout.min(max_mdns_discovery),
            mdns_phase_timeout: self.mdns_phase_timeout.min(max_mdns_phase),
            handshake_timeout: self.handshake_timeout.min(max_handshake),
            max_mdns_candidates: self.max_mdns_candidates,
        }
    }
}

impl<B: PhoneEndpointBrowser> EndpointResolver<B> {
    /// Connects to `phone_id` over `explicit -> cached -> mDNS` and authenticates
    /// a `Noise_KK` session (`SessionKind::Session` or `SessionKind::Save`).
    pub async fn connect_kk_session(
        &self,
        phone_id: &str,
        kind: SessionKind,
        explicit: Option<&str>,
        cached: Option<&str>,
        local_kp: &StaticKeypair,
        remote_pub: &[u8; 32],
    ) -> Result<NoiseSession, TransportError> {
        if kind == SessionKind::Pairing {
            return Err(TransportError::Protocol(ProtocolError::InvalidDemuxByte(
                DEMUX_PAIRING,
            )));
        }

        #[cfg(feature = "conformance-trace")]
        let kind_tag = match kind {
            SessionKind::Pairing => localpass_core::conformance_trace::SessionKindTag::Pairing,
            SessionKind::Session => localpass_core::conformance_trace::SessionKindTag::Session,
            SessionKind::Save => localpass_core::conformance_trace::SessionKindTag::Save,
        };

        let explicit = explicit
            .map(|raw| {
                parse_local_endpoint(raw).ok_or_else(|| {
                    #[cfg(feature = "conformance-trace")]
                    localpass_core::conformance_trace::emit(
                        localpass_core::conformance_trace::RuntimeTransition::EndpointSelected {
                            kind: kind_tag,
                            local: false,
                            accepted: false,
                        },
                    );
                    TransportError::InvalidLocalEndpoint {
                        endpoint: raw.to_string(),
                    }
                })
            })
            .transpose()?;
        let cached = cached.and_then(parse_local_endpoint);

        let mut tried = HashSet::new();
        for (addr, connect_timeout) in [
            (explicit, self.explicit_connect_timeout),
            (cached, self.cached_connect_timeout),
        ] {
            if let Some(addr) = addr.filter(|a| tried.insert(*a)) {
                if let Ok(session) = open_kk_session(
                    addr,
                    kind,
                    local_kp,
                    remote_pub,
                    connect_timeout,
                    self.handshake_timeout,
                )
                .await
                {
                    #[cfg(feature = "conformance-trace")]
                    localpass_core::conformance_trace::emit(
                        localpass_core::conformance_trace::RuntimeTransition::EndpointSelected {
                            kind: kind_tag,
                            local: true,
                            accepted: true,
                        },
                    );
                    return Ok(session);
                }
            }
        }

        if let Ok(Some(discovered)) = self
            .browser
            .browse_phone(phone_id.to_string(), self.mdns_discovery_timeout)
            .await
        {
            if discovered.phone_id == phone_id && discovered.version.as_deref() == Some("1") {
                #[cfg(feature = "conformance-trace")]
                {
                    let has_local = discovered.addresses.iter().any(|a| is_local_endpoint(*a));
                    localpass_core::conformance_trace::emit(
                        localpass_core::conformance_trace::RuntimeTransition::EndpointDiscovered {
                            local: has_local,
                        },
                    );
                }
                let phase_deadline = Instant::now() + self.mdns_phase_timeout;
                let mut attempts = 0usize;
                for addr in discovered
                    .addresses
                    .into_iter()
                    .filter(|addr| is_local_endpoint(*addr))
                {
                    if attempts >= self.max_mdns_candidates {
                        break;
                    }
                    if !tried.insert(addr) {
                        continue;
                    }
                    let Some(remaining) = phase_deadline.checked_duration_since(Instant::now())
                    else {
                        break;
                    };
                    if remaining.is_zero() {
                        break;
                    }
                    attempts += 1;
                    let connect_timeout = self.mdns_connect_timeout.min(remaining);
                    let handshake_timeout = self.handshake_timeout.min(remaining);
                    if let Ok(session) = open_kk_session(
                        addr,
                        kind,
                        local_kp,
                        remote_pub,
                        connect_timeout,
                        handshake_timeout,
                    )
                    .await
                    {
                        #[cfg(feature = "conformance-trace")]
                        localpass_core::conformance_trace::emit(
                            localpass_core::conformance_trace::RuntimeTransition::EndpointSelected {
                                kind: kind_tag,
                                local: true,
                                accepted: true,
                            },
                        );
                        return Ok(session);
                    }
                }
            }
        }

        Err(TransportError::UnreachablePhone {
            phone_id: phone_id.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    use super::*;
    use crate::session::accept_kk_session;

    struct MockBrowser {
        device: Option<DiscoveredDevice>,
        calls: Arc<AtomicUsize>,
    }

    impl PhoneEndpointBrowser for MockBrowser {
        async fn browse_phone(
            &self,
            _phone_id: String,
            _timeout: Duration,
        ) -> Result<Option<DiscoveredDevice>, ProtocolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.device.clone())
        }
    }

    async fn spawn_one_shot_kk_server(
        phone: StaticKeypair,
        pc_pub: [u8; 32],
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = accept_kk_session(
                stream,
                &[SessionKind::Session, SessionKind::Save],
                &phone,
                &[pc_pub],
                Duration::from_secs(2),
            )
            .await;
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn resolver_invalid_explicit_fails_without_mdns_fallback() {
        let pc = StaticKeypair::generate().unwrap();
        let phone = StaticKeypair::generate().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = EndpointResolver::with_browser(MockBrowser {
            device: None,
            calls: Arc::clone(&calls),
        });

        let err = resolver
            .connect_kk_session(
                "phone-1",
                SessionKind::Save,
                Some("8.8.8.8:54321"),
                None,
                &pc,
                phone.public_bytes(),
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(err, TransportError::InvalidLocalEndpoint { .. }));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn resolver_prefers_explicit_then_cached_then_mdns_and_filters_candidates() {
        let pc = StaticKeypair::generate().unwrap();
        let phone = StaticKeypair::generate().unwrap();
        let rogue = StaticKeypair::generate().unwrap();

        // 1. Stale cached endpoint falls back to mDNS; non-local and wrong-key first candidate are skipped
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let (wrong_key_addr, wrong_handle) =
            spawn_one_shot_kk_server(rogue, *pc.public_bytes()).await;
        let (good_addr, good_handle) =
            spawn_one_shot_kk_server(phone.clone(), *pc.public_bytes()).await;

        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = EndpointResolver::with_browser(MockBrowser {
            device: Some(DiscoveredDevice {
                phone_id: "phone-1".into(),
                instance_name: "SimPhone".into(),
                hostname: "sim.local.".into(),
                addresses: vec!["8.8.8.8:54321".parse().unwrap(), wrong_key_addr, good_addr],
                version: Some("1".into()),
            }),
            calls: Arc::clone(&calls),
        })
        .with_timeouts(
            Duration::from_millis(500),
            Duration::from_millis(200),
            Duration::from_millis(500),
            Duration::from_millis(200),
            Duration::from_secs(3),
            Duration::from_millis(500),
        );

        let sess = resolver
            .connect_kk_session(
                "phone-1",
                SessionKind::Save,
                None,
                Some(&dead_addr.to_string()),
                &pc,
                phone.public_bytes(),
            )
            .await
            .unwrap();
        assert_eq!(sess.endpoint(), good_addr);
        assert_eq!(sess.kind(), SessionKind::Save);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        wrong_handle.await.unwrap();
        good_handle.await.unwrap();
    }

    #[tokio::test]
    async fn resolver_rejects_mismatched_phone_id_and_respects_candidate_cap() {
        let pc = StaticKeypair::generate().unwrap();
        let phone = StaticKeypair::generate().unwrap();
        let (good_addr, _good_handle) =
            spawn_one_shot_kk_server(phone.clone(), *pc.public_bytes()).await;

        // Wrong phone_id in DiscoveredDevice must be ignored
        let resolver_wrong_id = EndpointResolver::with_browser(MockBrowser {
            device: Some(DiscoveredDevice {
                phone_id: "other-phone".into(),
                instance_name: "Other".into(),
                hostname: "other.local.".into(),
                addresses: vec![good_addr],
                version: Some("1".into()),
            }),
            calls: Arc::new(AtomicUsize::new(0)),
        });
        let err = resolver_wrong_id
            .connect_kk_session(
                "phone-1",
                SessionKind::Session,
                None,
                None,
                &pc,
                phone.public_bytes(),
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(err, TransportError::UnreachablePhone { .. }));

        // Candidate cap stops before reaching good_addr when preceded by >= max_mdns_candidates dead addrs
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let d1 = l1.local_addr().unwrap();
        drop(l1);
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let d2 = l2.local_addr().unwrap();
        drop(l2);
        let resolver_capped = EndpointResolver::with_browser(MockBrowser {
            device: Some(DiscoveredDevice {
                phone_id: "phone-1".into(),
                instance_name: "Sim".into(),
                hostname: "sim.local.".into(),
                addresses: vec![d1, d2, good_addr],
                version: Some("1".into()),
            }),
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .with_max_mdns_candidates(2);
        let err = resolver_capped
            .connect_kk_session(
                "phone-1",
                SessionKind::Session,
                None,
                None,
                &pc,
                phone.public_bytes(),
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(err, TransportError::UnreachablePhone { .. }));
    }
}

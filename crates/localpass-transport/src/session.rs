use std::net::SocketAddr;
use std::time::Duration;

use localpass_core::{
    is_local_endpoint, NoiseHandshake, NoiseTransport, ProtocolError, SessionKind, StaticKeypair,
    DEMUX_PAIRING,
};
use tokio::net::TcpStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::error::TransportError;
use crate::transport::{ReliableFrameTransport, TcpFrameTransport};

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_CACHED_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_MDNS_TIMEOUT: Duration = Duration::from_millis(2_000);
pub const DEFAULT_MDNS_PHASE_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_MDNS_CANDIDATES: usize = 8;

/// Authenticated Noise transport session bound to a local TCP stream.
pub struct NoiseSession {
    transport: TcpFrameTransport,
    noise: NoiseTransport,
    endpoint: SocketAddr,
    kind: SessionKind,
    remote_static: [u8; 32],
}

impl NoiseSession {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub fn kind(&self) -> SessionKind {
        self.kind
    }

    pub fn remote_static(&self) -> [u8; 32] {
        self.remote_static
    }

    pub fn sas(&self) -> String {
        self.noise.sas()
    }

    pub async fn send_encrypted(&mut self, plaintext: &[u8]) -> Result<(), TransportError> {
        let ciphertext = self.noise.encrypt(plaintext)?;
        self.transport.send_frame(&ciphertext).await?;
        Ok(())
    }

    pub async fn recv_encrypted(&mut self) -> Result<Zeroizing<Vec<u8>>, TransportError> {
        let ciphertext = self.transport.recv_frame().await?;
        let plaintext = self.noise.decrypt(&ciphertext)?;
        Ok(Zeroizing::new(plaintext))
    }

    pub async fn close(&mut self) -> Result<(), TransportError> {
        self.transport.close().await?;
        Ok(())
    }
}

fn timeout_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn canonicalize_peer_addr(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(std::net::IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
    }
}

/// Returns `true` if `peer` is a non-routable local endpoint after unmapping
/// IPv4-mapped IPv6 addresses produced by dual-stack listeners.
pub fn is_local_peer(peer: SocketAddr) -> bool {
    is_local_endpoint(canonicalize_peer_addr(peer))
}

fn validate_local_peer(peer: SocketAddr) -> Result<SocketAddr, TransportError> {
    let canonical = canonicalize_peer_addr(peer);
    if !is_local_endpoint(canonical) {
        return Err(TransportError::InvalidLocalEndpoint {
            endpoint: peer.to_string(),
        });
    }
    Ok(canonical)
}

async fn connect_local_tcp(
    addr: SocketAddr,
    connect_timeout: Duration,
) -> Result<TcpFrameTransport, TransportError> {
    if !is_local_endpoint(addr) {
        return Err(TransportError::InvalidLocalEndpoint {
            endpoint: addr.to_string(),
        });
    }
    match timeout(connect_timeout, TcpFrameTransport::connect(addr)).await {
        Ok(Ok(transport)) => Ok(transport),
        Ok(Err(err)) => Err(TransportError::Protocol(err)),
        Err(_) => Err(TransportError::ConnectTimeout {
            addr,
            timeout_ms: timeout_ms(connect_timeout),
        }),
    }
}

/// Opens a `Noise_KK` initiator session (`SessionKind::Session` or `SessionKind::Save`)
/// to a non-routable local endpoint.
pub async fn open_kk_session(
    addr: SocketAddr,
    kind: SessionKind,
    local_kp: &StaticKeypair,
    remote_pub: &[u8; 32],
    connect_timeout: Duration,
    handshake_timeout: Duration,
) -> Result<NoiseSession, TransportError> {
    if kind == SessionKind::Pairing {
        return Err(TransportError::Protocol(ProtocolError::InvalidDemuxByte(
            DEMUX_PAIRING,
        )));
    }
    let mut transport = connect_local_tcp(addr, connect_timeout).await?;
    let res = timeout(handshake_timeout, async {
        transport.send_demux(kind).await?;
        let mut hs = match kind {
            SessionKind::Session => NoiseHandshake::new_session_initiator(local_kp, remote_pub)?,
            SessionKind::Save => NoiseHandshake::new_save_initiator(local_kp, remote_pub)?,
            SessionKind::Pairing => unreachable!(),
        };
        let msg1 = hs.write_message(b"")?;
        transport.send_frame(&msg1).await?;
        let msg2 = transport.recv_frame().await?;
        hs.read_message(&msg2)?;
        let noise = hs.into_transport()?;
        Ok::<_, TransportError>(noise)
    })
    .await;

    match res {
        Ok(Ok(noise)) => Ok(NoiseSession {
            transport,
            noise,
            endpoint: addr,
            kind,
            remote_static: *remote_pub,
        }),
        Ok(Err(err)) => {
            let _ = transport.close().await;
            Err(err)
        }
        Err(_) => {
            let _ = transport.close().await;
            Err(TransportError::HandshakeTimeout {
                timeout_ms: timeout_ms(handshake_timeout),
            })
        }
    }
}

/// Opens a `Noise_IK` pairing initiator session (`Phone -> PC`) to a local endpoint.
pub async fn open_pairing_session(
    addr: SocketAddr,
    phone_kp: &StaticKeypair,
    pc_pub: &[u8; 32],
    connect_timeout: Duration,
    handshake_timeout: Duration,
) -> Result<NoiseSession, TransportError> {
    let mut transport = connect_local_tcp(addr, connect_timeout).await?;
    let res = timeout(handshake_timeout, async {
        transport.send_demux(SessionKind::Pairing).await?;
        let mut hs = NoiseHandshake::new_pairing_initiator(phone_kp, pc_pub)?;
        let msg1 = hs.write_message(b"")?;
        transport.send_frame(&msg1).await?;
        let msg2 = transport.recv_frame().await?;
        hs.read_message(&msg2)?;
        let noise = hs.into_transport()?;
        Ok::<_, TransportError>(noise)
    })
    .await;

    match res {
        Ok(Ok(noise)) => Ok(NoiseSession {
            transport,
            noise,
            endpoint: addr,
            kind: SessionKind::Pairing,
            remote_static: *pc_pub,
        }),
        Ok(Err(err)) => {
            let _ = transport.close().await;
            Err(err)
        }
        Err(_) => {
            let _ = transport.close().await;
            Err(TransportError::HandshakeTimeout {
                timeout_ms: timeout_ms(handshake_timeout),
            })
        }
    }
}

/// Completes a `Noise_KK` responder handshake on an already-demuxed transport.
///
/// Allows callers (such as `phone-sim`) to read the demux byte and enforce
/// per-kind admission/semaphores before performing X25519 key-matching work.
pub async fn complete_kk_session(
    mut transport: TcpFrameTransport,
    endpoint: SocketAddr,
    kind: SessionKind,
    local_kp: &StaticKeypair,
    known_peer_pubs: &[[u8; 32]],
    handshake_timeout: Duration,
) -> Result<NoiseSession, TransportError> {
    let endpoint = match validate_local_peer(endpoint) {
        Ok(addr) => addr,
        Err(err) => {
            let _ = transport.close().await;
            return Err(err);
        }
    };
    if kind == SessionKind::Pairing {
        let _ = transport.close().await;
        return Err(TransportError::UnexpectedSessionKind { actual: kind });
    }
    if known_peer_pubs.is_empty() {
        let _ = transport.close().await;
        return Err(TransportError::NoKnownPeers);
    }

    let res = timeout(handshake_timeout, async {
        let msg1 = transport.recv_frame().await?;
        let (matched_pub, mut hs, _) =
            NoiseHandshake::accept_session_from_known(local_kp, kind, known_peer_pubs, &msg1)?;
        let msg2 = hs.write_message(b"")?;
        transport.send_frame(&msg2).await?;
        let noise = hs.into_transport()?;
        Ok::<_, TransportError>((noise, matched_pub))
    })
    .await;

    match res {
        Ok(Ok((noise, remote_static))) => Ok(NoiseSession {
            transport,
            noise,
            endpoint,
            kind,
            remote_static,
        }),
        Ok(Err(err)) => {
            let _ = transport.close().await;
            Err(err)
        }
        Err(_) => {
            let _ = transport.close().await;
            Err(TransportError::HandshakeTimeout {
                timeout_ms: timeout_ms(handshake_timeout),
            })
        }
    }
}

/// Accepts an incoming `Noise_KK` connection, validating the demux byte against `allowed_kinds`.
pub async fn accept_kk_session(
    stream: TcpStream,
    allowed_kinds: &[SessionKind],
    local_kp: &StaticKeypair,
    known_peer_pubs: &[[u8; 32]],
    handshake_timeout: Duration,
) -> Result<NoiseSession, TransportError> {
    let endpoint = stream.peer_addr().map_err(ProtocolError::from)?;
    let endpoint = match validate_local_peer(endpoint) {
        Ok(addr) => addr,
        Err(err) => {
            let mut transport = TcpFrameTransport::from_stream(stream);
            let _ = transport.close().await;
            return Err(err);
        }
    };
    let _ = stream.set_nodelay(true);
    let mut transport = TcpFrameTransport::from_stream(stream);
    let started = tokio::time::Instant::now();

    let kind = match timeout(handshake_timeout, transport.recv_demux()).await {
        Ok(Ok(kind)) => kind,
        Ok(Err(err)) => {
            let _ = transport.close().await;
            return Err(TransportError::Protocol(err));
        }
        Err(_) => {
            let _ = transport.close().await;
            return Err(TransportError::HandshakeTimeout {
                timeout_ms: timeout_ms(handshake_timeout),
            });
        }
    };

    if kind == SessionKind::Pairing || !allowed_kinds.contains(&kind) {
        let _ = transport.close().await;
        return Err(TransportError::UnexpectedSessionKind { actual: kind });
    }

    let remaining = handshake_timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        let _ = transport.close().await;
        return Err(TransportError::HandshakeTimeout {
            timeout_ms: timeout_ms(handshake_timeout),
        });
    }

    complete_kk_session(
        transport,
        endpoint,
        kind,
        local_kp,
        known_peer_pubs,
        remaining,
    )
    .await
}

/// Accepts an incoming `Noise_IK` pairing connection (`PC <- Phone`).
pub async fn accept_pairing_session(
    stream: TcpStream,
    pc_kp: &StaticKeypair,
    handshake_timeout: Duration,
) -> Result<NoiseSession, TransportError> {
    let endpoint = stream.peer_addr().map_err(ProtocolError::from)?;
    let endpoint = match validate_local_peer(endpoint) {
        Ok(addr) => addr,
        Err(err) => {
            let mut transport = TcpFrameTransport::from_stream(stream);
            let _ = transport.close().await;
            return Err(err);
        }
    };
    let _ = stream.set_nodelay(true);
    let mut transport = TcpFrameTransport::from_stream(stream);

    let res = timeout(handshake_timeout, async {
        let kind = transport.recv_demux().await?;
        if kind != SessionKind::Pairing {
            return Err(TransportError::UnexpectedSessionKind { actual: kind });
        }
        let mut hs = NoiseHandshake::new_pairing_responder(pc_kp)?;
        let msg1 = transport.recv_frame().await?;
        hs.read_message(&msg1)?;
        let msg2 = hs.write_message(b"")?;
        transport.send_frame(&msg2).await?;
        let noise = hs.into_transport()?;
        let remote_static = noise
            .remote_static()
            .ok_or(TransportError::MissingRemoteStaticKey)?;
        Ok::<_, TransportError>((noise, remote_static))
    })
    .await;

    match res {
        Ok(Ok((noise, remote_static))) => Ok(NoiseSession {
            transport,
            noise,
            endpoint,
            kind: SessionKind::Pairing,
            remote_static,
        }),
        Ok(Err(err)) => {
            let _ = transport.close().await;
            Err(err)
        }
        Err(_) => {
            let _ = transport.close().await;
            Err(TransportError::HandshakeTimeout {
                timeout_ms: timeout_ms(handshake_timeout),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn kk_session_open_and_accept_roundtrip_for_fill_and_save() {
        let pc = StaticKeypair::generate().unwrap();
        let phone = StaticKeypair::generate().unwrap();

        for kind in [SessionKind::Session, SessionKind::Save] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let phone_srv = phone.clone();
            let pc_pub = *pc.public_bytes();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut sess = accept_kk_session(
                    stream,
                    &[SessionKind::Session, SessionKind::Save],
                    &phone_srv,
                    &[pc_pub],
                    DEFAULT_HANDSHAKE_TIMEOUT,
                )
                .await
                .unwrap();
                assert_eq!(sess.kind(), kind);
                assert_eq!(sess.remote_static(), pc_pub);
                let msg = sess.recv_encrypted().await.unwrap();
                assert_eq!(msg.as_slice(), b"ping");
                sess.send_encrypted(b"pong").await.unwrap();
            });

            let mut client = open_kk_session(
                addr,
                kind,
                &pc,
                phone.public_bytes(),
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await
            .unwrap();
            assert_eq!(client.kind(), kind);
            client.send_encrypted(b"ping").await.unwrap();
            let reply = client.recv_encrypted().await.unwrap();
            assert_eq!(reply.as_slice(), b"pong");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn kk_rejects_pairing_and_non_local_endpoints() {
        let pc = StaticKeypair::generate().unwrap();
        let phone = StaticKeypair::generate().unwrap();

        let err = open_kk_session(
            "127.0.0.1:54321".parse().unwrap(),
            SessionKind::Pairing,
            &pc,
            phone.public_bytes(),
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(
            err,
            TransportError::Protocol(ProtocolError::InvalidDemuxByte(DEMUX_PAIRING))
        ));

        let err = open_kk_session(
            "8.8.8.8:54321".parse().unwrap(),
            SessionKind::Save,
            &pc,
            phone.public_bytes(),
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(err, TransportError::InvalidLocalEndpoint { .. }));
    }

    #[tokio::test]
    async fn pairing_session_open_and_accept_roundtrip_and_sas_matches() {
        let pc = StaticKeypair::generate().unwrap();
        let phone = StaticKeypair::generate().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let pc_srv = pc.clone();
        let phone_pub = *phone.public_bytes();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut sess = accept_pairing_session(stream, &pc_srv, DEFAULT_HANDSHAKE_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(sess.kind(), SessionKind::Pairing);
            assert_eq!(sess.remote_static(), phone_pub);
            let msg = sess.recv_encrypted().await.unwrap();
            assert_eq!(msg.as_slice(), b"hello-pair");
            sess.sas()
        });

        let mut client = open_pairing_session(
            addr,
            &phone,
            pc.public_bytes(),
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
        client.send_encrypted(b"hello-pair").await.unwrap();
        let pc_sas = server.await.unwrap();
        assert_eq!(client.sas(), pc_sas);
    }

    #[test]
    fn local_peer_validation_handles_routable_and_ipv4_mapped_addresses() {
        for addr in [
            "127.0.0.1:54321",
            "192.168.1.10:54321",
            "10.0.0.5:54321",
            "169.254.1.2:54321",
            "[::1]:54321",
            "[fd00::1]:54321",
            "[fe80::1]:54321",
            "[::ffff:127.0.0.1]:54321",
            "[::ffff:192.168.1.10]:54321",
            "[::ffff:10.0.0.5]:54321",
            "[::ffff:169.254.1.2]:54321",
        ] {
            let parsed: SocketAddr = addr.parse().unwrap();
            assert!(is_local_peer(parsed), "expected local peer: {addr}");
            assert!(
                validate_local_peer(parsed).is_ok(),
                "expected validate_local_peer Ok: {addr}"
            );
        }

        for addr in [
            "8.8.8.8:54321",
            "1.1.1.1:54321",
            "[2001:db8::1]:54321",
            "[::ffff:8.8.8.8]:54321",
            "[::ffff:0.0.0.0]:54321",
            "[::ffff:100.64.0.1]:54321",
            "0.0.0.0:54321",
            "127.0.0.1:0",
            "[::ffff:127.0.0.1]:0",
        ] {
            let parsed: SocketAddr = addr.parse().unwrap();
            assert!(!is_local_peer(parsed), "expected non-local peer: {addr}");
            assert!(matches!(
                validate_local_peer(parsed),
                Err(TransportError::InvalidLocalEndpoint { .. })
            ));
        }

        let mapped_lan: SocketAddr = "[::ffff:192.168.1.10]:54321".parse().unwrap();
        assert_eq!(
            validate_local_peer(mapped_lan).unwrap(),
            "192.168.1.10:54321".parse::<SocketAddr>().unwrap()
        );

        let link_local_v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            54321,
            0,
            7,
        ));
        assert_eq!(validate_local_peer(link_local_v6).unwrap(), link_local_v6);
    }

    #[tokio::test]
    async fn complete_kk_session_rejects_non_local_peers_and_accepts_ipv4_mapped_local() {
        let pc = StaticKeypair::generate().unwrap();
        let phone = StaticKeypair::generate().unwrap();
        let pc_pub = *pc.public_bytes();

        for bad_peer in [
            "8.8.8.8:54321",
            "[2001:db8::1]:54321",
            "[::ffff:8.8.8.8]:54321",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
            let (server_stream, _) = listener.accept().await.unwrap();
            let _client_stream = client_task.await.unwrap();

            let err = complete_kk_session(
                TcpFrameTransport::from_stream(server_stream),
                bad_peer.parse().unwrap(),
                SessionKind::Save,
                &phone,
                &[pc_pub],
                DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await
            .err()
            .unwrap();
            assert!(
                matches!(err, TransportError::InvalidLocalEndpoint { .. }),
                "expected InvalidLocalEndpoint for {bad_peer}, got {err:?}"
            );
        }

        for (mapped_peer, expected_canonical) in [
            ("[::ffff:127.0.0.1]:54321", "127.0.0.1:54321"),
            ("[::ffff:192.168.1.10]:54321", "192.168.1.10:54321"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let phone_srv = phone.clone();
            let mapped: SocketAddr = mapped_peer.parse().unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut transport = TcpFrameTransport::from_stream(stream);
                let kind = transport.recv_demux().await.unwrap();
                assert_eq!(kind, SessionKind::Save);
                complete_kk_session(
                    transport,
                    mapped,
                    kind,
                    &phone_srv,
                    &[pc_pub],
                    DEFAULT_HANDSHAKE_TIMEOUT,
                )
                .await
                .unwrap()
            });

            let client = open_kk_session(
                addr,
                SessionKind::Save,
                &pc,
                phone.public_bytes(),
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await
            .unwrap();
            let accepted = server.await.unwrap();
            assert_eq!(
                accepted.endpoint(),
                expected_canonical.parse::<SocketAddr>().unwrap()
            );
            drop(client);
        }
    }
}

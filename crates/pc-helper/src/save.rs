use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
use localpass_core::{ct_eq, ReplayGuard, SessionKind, StaticKeypair};
use localpass_transport::{
    open_kk_session, EndpointResolver, NoiseSession, PhoneEndpointBrowser, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_HANDSHAKE_TIMEOUT,
};
use rand::{rngs::OsRng, RngCore};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::{timeout, timeout_at, Instant};
use zeroize::Zeroizing;

use crate::error::HelperError;

/// A quote and the authenticated LAN session that issued it. It cannot be cloned or reconnected.
pub struct SaveSession {
    session: NoiseSession,
    operation_id: [u8; 16],
    expires: Instant,
    claimed: bool,
    healthy: bool,
}

impl SaveSession {
    pub async fn quote(
        addr: SocketAddr,
        pc: &StaticKeypair,
        phone_pub: &[u8; 32],
    ) -> Result<Self, HelperError> {
        let session = open_kk_session(
            addr,
            SessionKind::Save,
            pc,
            phone_pub,
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await?;
        Self::quote_over_session(session).await
    }

    pub async fn quote_with_resolver<B: PhoneEndpointBrowser>(
        resolver: &EndpointResolver<B>,
        phone_id: &str,
        explicit: Option<&str>,
        cached: Option<&str>,
        pc: &StaticKeypair,
        phone_pub: &[u8; 32],
    ) -> Result<Self, HelperError> {
        let session = resolver
            .connect_kk_session(phone_id, SessionKind::Save, explicit, cached, pc, phone_pub)
            .await?;
        Self::quote_over_session(session).await
    }

    async fn quote_over_session(mut session: NoiseSession) -> Result<Self, HelperError> {
        let request_id = random_id();
        let request = SaveCommand::Quote {
            request_id,
            timestamp_ms: ReplayGuard::now_ms(),
        };
        let quote_started = Instant::now();
        let reply = match timeout(Duration::from_secs(5), exchange(&mut session, &request)).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(err)) => {
                let _ = session.close().await;
                return Err(err);
            }
            Err(_) => {
                let _ = session.close().await;
                return Err(HelperError::SaveTimeout);
            }
        };
        match reply {
            SaveReply::Quote {
                request_id: echoed,
                status: QuoteStatus::Ready,
                operation_id: Some(operation_id),
                ttl_ms: Some(ttl_ms),
            } if ct_eq(&echoed, &request_id) => {
                let expires = quote_started + Duration::from_millis(u64::from(ttl_ms));
                if Instant::now() >= expires {
                    #[cfg(feature = "conformance-trace")]
                    localpass_core::conformance_trace::emit(
                        localpass_core::conformance_trace::RuntimeTransition::PcSaveQuoted {
                            accepted: false,
                            ttl_ms: Some(ttl_ms),
                        },
                    );
                    let _ = session.close().await;
                    return Err(HelperError::SaveDeadlineInvalid);
                }
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PcSaveQuoted {
                        accepted: true,
                        ttl_ms: Some(ttl_ms),
                    },
                );
                Ok(Self {
                    session,
                    operation_id,
                    expires,
                    claimed: false,
                    healthy: true,
                })
            }
            _ => {
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PcSaveQuoted {
                        accepted: false,
                        ttl_ms: None,
                    },
                );
                let _ = session.close().await;
                Err(HelperError::SaveQuoteUnavailable)
            }
        }
    }

    pub fn operation_id(&self) -> [u8; 16] {
        self.operation_id
    }

    pub fn expires(&self) -> Instant {
        self.expires
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.session.endpoint()
    }

    /// Gracefully closes the underlying Noise session and drops the TCP socket so the
    /// phone immediately releases its save-session permit.
    pub async fn close(mut self) {
        self.healthy = false;
        let _ = self.session.close().await;
    }

    /// Consumes the only candidate handoff even if the transport or acknowledgement fails.
    pub async fn send_candidate(
        &mut self,
        mut command: SaveCommand,
        original_deadline: Instant,
    ) -> Result<SaveStatus, HelperError> {
        if self.claimed {
            return Err(HelperError::SaveCandidateAlreadyClaimed);
        }
        self.claimed = true;
        let request_id = random_id();
        match &mut command {
            SaveCommand::Password {
                request_id: id,
                timestamp_ms,
                operation_id,
                ..
            } if ct_eq(operation_id, &self.operation_id) => {
                *id = request_id;
                *timestamp_ms = ReplayGuard::now_ms();
            }
            _ => return Err(HelperError::SaveCandidateMismatch),
        }
        self.healthy = false;
        let deadline = self
            .expires
            .min(original_deadline)
            .min(Instant::now() + Duration::from_secs(5));
        if Instant::now() >= deadline {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PcSaveCandidateSent {
                    status: None,
                    expired_deadline: true,
                },
            );
            return Err(HelperError::SaveDeadlineInvalid);
        }
        let reply = timeout_at(deadline, async {
            {
                let encoded = Zeroizing::new(command.to_cbor()?);
                self.session.send_encrypted(&encoded).await?;
            }
            drop(command);
            let plaintext = self.session.recv_encrypted().await?;
            Ok::<_, HelperError>(SaveReply::from_cbor(&plaintext)?)
        })
        .await
        .map_err(|_| {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PcSaveCandidateSent {
                    status: None,
                    expired_deadline: true,
                },
            );
            HelperError::SaveDeadlineInvalid
        })??;
        match reply {
            SaveReply::Password {
                request_id: echoed,
                operation_id,
                status,
            } if ct_eq(&echoed, &request_id) && ct_eq(&operation_id, &self.operation_id) => {
                self.healthy = true;
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PcSaveCandidateSent {
                        status: Some(save_status_tag(status)),
                        expired_deadline: false,
                    },
                );
                Ok(status)
            }
            _ => Err(HelperError::InvalidSaveReceipt),
        }
    }

    pub async fn cancel(&mut self) -> Result<SaveStatus, HelperError> {
        self.control(true).await
    }

    pub async fn status(&mut self) -> Result<SaveStatus, HelperError> {
        self.control(false).await
    }

    async fn control(&mut self, cancel: bool) -> Result<SaveStatus, HelperError> {
        if !self.healthy {
            return Err(HelperError::SaveSessionUnusable);
        }
        self.healthy = false;
        let request_id = random_id();
        let timestamp_ms = ReplayGuard::now_ms();
        let command = if cancel {
            SaveCommand::Cancel {
                request_id,
                timestamp_ms,
                operation_id: self.operation_id,
            }
        } else {
            SaveCommand::Status {
                request_id,
                timestamp_ms,
                operation_id: self.operation_id,
            }
        };
        let reply = timeout(
            Duration::from_secs(5),
            exchange(&mut self.session, &command),
        )
        .await
        .map_err(|_| HelperError::SaveTimeout)??;
        match reply {
            SaveReply::Cancel {
                request_id: echoed,
                operation_id,
                status,
            } if cancel
                && ct_eq(&echoed, &request_id)
                && ct_eq(&operation_id, &self.operation_id) =>
            {
                self.healthy = true;
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PcSaveControlSent {
                        cancel: true,
                        status: Some(save_status_tag(status)),
                    },
                );
                Ok(status)
            }
            SaveReply::Status {
                request_id: echoed,
                operation_id,
                status,
            } if !cancel
                && ct_eq(&echoed, &request_id)
                && ct_eq(&operation_id, &self.operation_id) =>
            {
                self.healthy = true;
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PcSaveControlSent {
                        cancel: false,
                        status: Some(save_status_tag(status)),
                    },
                );
                Ok(status)
            }
            _ => Err(HelperError::InvalidSaveReceipt),
        }
    }
}

/// Query or cancel a known operation after loss of the original connection. No candidate is accepted.
pub async fn control_existing(
    addr: SocketAddr,
    pc: &StaticKeypair,
    phone_pub: &[u8; 32],
    operation_id: [u8; 16],
    cancel: bool,
) -> Result<SaveStatus, HelperError> {
    control_existing_with_timeouts(
        addr,
        pc,
        phone_pub,
        operation_id,
        cancel,
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_HANDSHAKE_TIMEOUT,
        Duration::from_secs(5),
    )
    .await
}

/// Query or cancel a known operation on a specific local endpoint with explicit timeouts.
#[allow(clippy::too_many_arguments)]
pub async fn control_existing_with_timeouts(
    addr: SocketAddr,
    pc: &StaticKeypair,
    phone_pub: &[u8; 32],
    operation_id: [u8; 16],
    cancel: bool,
    connect_timeout: Duration,
    handshake_timeout: Duration,
    exchange_timeout: Duration,
) -> Result<SaveStatus, HelperError> {
    let session = open_kk_session(
        addr,
        SessionKind::Save,
        pc,
        phone_pub,
        connect_timeout,
        handshake_timeout,
    )
    .await?;
    control_over_session(session, operation_id, cancel, exchange_timeout).await
}

/// Resolves the phone endpoint (`explicit -> cached -> mDNS`) and queries or cancels a known operation.
#[allow(clippy::too_many_arguments)]
pub async fn control_existing_with_resolver<B: PhoneEndpointBrowser>(
    resolver: &EndpointResolver<B>,
    phone_id: &str,
    explicit: Option<&str>,
    cached: Option<&str>,
    pc: &StaticKeypair,
    phone_pub: &[u8; 32],
    operation_id: [u8; 16],
    cancel: bool,
) -> Result<(SaveStatus, SocketAddr), HelperError> {
    let session = resolver
        .connect_kk_session(phone_id, SessionKind::Save, explicit, cached, pc, phone_pub)
        .await?;
    let endpoint = session.endpoint();
    let status =
        control_over_session(session, operation_id, cancel, Duration::from_secs(5)).await?;
    Ok((status, endpoint))
}

async fn control_over_session(
    mut session: NoiseSession,
    operation_id: [u8; 16],
    cancel: bool,
    exchange_timeout: Duration,
) -> Result<SaveStatus, HelperError> {
    let res = match timeout(exchange_timeout, async {
        let request_id = random_id();
        let timestamp_ms = ReplayGuard::now_ms();
        let command = if cancel {
            SaveCommand::Cancel {
                request_id,
                timestamp_ms,
                operation_id,
            }
        } else {
            SaveCommand::Status {
                request_id,
                timestamp_ms,
                operation_id,
            }
        };
        match exchange(&mut session, &command).await? {
            SaveReply::Cancel {
                request_id: echoed,
                operation_id: op,
                status,
            } if cancel && ct_eq(&echoed, &request_id) && ct_eq(&op, &operation_id) => Ok(status),
            SaveReply::Status {
                request_id: echoed,
                operation_id: op,
                status,
            } if !cancel && ct_eq(&echoed, &request_id) && ct_eq(&op, &operation_id) => Ok(status),
            _ => Err(HelperError::InvalidSaveReceipt),
        }
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(HelperError::SaveTimeout),
    };
    #[cfg(feature = "conformance-trace")]
    localpass_core::conformance_trace::emit(
        localpass_core::conformance_trace::RuntimeTransition::PcSaveControlSent {
            cancel,
            status: res.as_ref().ok().copied().map(save_status_tag),
        },
    );
    let _ = session.close().await;
    res
}

#[cfg(feature = "conformance-trace")]
fn save_status_tag(status: SaveStatus) -> localpass_core::conformance_trace::SaveStatusTag {
    match status {
        SaveStatus::Pending => localpass_core::conformance_trace::SaveStatusTag::Pending,
        SaveStatus::Done => localpass_core::conformance_trace::SaveStatusTag::Done,
        SaveStatus::NotSaved => localpass_core::conformance_trace::SaveStatusTag::NotSaved,
        SaveStatus::Unknown => localpass_core::conformance_trace::SaveStatusTag::Unknown,
    }
}

fn random_id() -> [u8; 16] {
    let mut id = [0; 16];
    OsRng.fill_bytes(&mut id);
    id
}

async fn exchange(
    session: &mut NoiseSession,
    command: &SaveCommand,
) -> Result<SaveReply, HelperError> {
    let encoded = Zeroizing::new(command.to_cbor()?);
    session.send_encrypted(&encoded).await?;
    let plaintext = session.recv_encrypted().await?;
    Ok(SaveReply::from_cbor(&plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use localpass_core::save::SaveMode;
    use localpass_transport::{accept_kk_session, DEFAULT_HANDSHAKE_TIMEOUT};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn quote_then_single_candidate_on_same_session() {
        let pc = StaticKeypair::generate().unwrap();
        let phone = StaticKeypair::generate().unwrap();
        let pc_pub = *pc.public_bytes();
        let phone_pub = *phone.public_bytes();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut session = accept_kk_session(
                socket,
                &[SessionKind::Save],
                &phone,
                &[pc_pub],
                DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await
            .unwrap();
            let plaintext = session.recv_encrypted().await.unwrap();
            let quote = SaveCommand::from_cbor(&plaintext).unwrap();
            let request_id = match &quote {
                SaveCommand::Quote { request_id, .. } => *request_id,
                _ => panic!("expected quote"),
            };
            let reply = SaveReply::Quote {
                request_id,
                status: QuoteStatus::Ready,
                operation_id: Some([9; 16]),
                ttl_ms: Some(10_000),
            };
            session
                .send_encrypted(&reply.to_cbor().unwrap())
                .await
                .unwrap();
            let plaintext = session.recv_encrypted().await.unwrap();
            let candidate = SaveCommand::from_cbor(&plaintext).unwrap();
            let request_id = match &candidate {
                SaveCommand::Password {
                    request_id,
                    operation_id,
                    ..
                } if *operation_id == [9; 16] => *request_id,
                _ => panic!("expected candidate"),
            };
            let reply = SaveReply::Password {
                request_id,
                operation_id: [9; 16],
                status: SaveStatus::Pending,
            };
            session
                .send_encrypted(&reply.to_cbor().unwrap())
                .await
                .unwrap();
        });
        let mut session = SaveSession::quote(addr, &pc, &phone_pub).await.unwrap();
        let command = || SaveCommand::Password {
            request_id: [3; 16],
            timestamp_ms: ReplayGuard::now_ms(),
            operation_id: [9; 16],
            origin: "https://example.com".into(),
            top_level_origin: "https://example.com".into(),
            mode: SaveMode::Create,
            username: "synthetic".into(),
            new_password: "synthetic-password".into(),
        };
        assert_eq!(
            session
                .send_candidate(command(), Instant::now() + Duration::from_secs(5))
                .await
                .unwrap(),
            SaveStatus::Pending
        );
        assert!(session
            .send_candidate(command(), Instant::now() + Duration::from_secs(5))
            .await
            .is_err());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn lost_ack_is_queried_without_resending_candidate() {
        let pc = StaticKeypair::generate().unwrap();
        let phone = StaticKeypair::generate().unwrap();
        let pc_pub = *pc.public_bytes();
        let phone_pub = *phone.public_bytes();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for connection in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                let mut session = accept_kk_session(
                    socket,
                    &[SessionKind::Save],
                    &phone,
                    &[pc_pub],
                    DEFAULT_HANDSHAKE_TIMEOUT,
                )
                .await
                .unwrap();
                let plaintext = session.recv_encrypted().await.unwrap();
                let command = SaveCommand::from_cbor(&plaintext).unwrap();
                if connection == 0 {
                    let request_id = match &command {
                        SaveCommand::Quote { request_id, .. } => *request_id,
                        _ => panic!("expected quote"),
                    };
                    let reply = SaveReply::Quote {
                        request_id,
                        status: QuoteStatus::Ready,
                        operation_id: Some([9; 16]),
                        ttl_ms: Some(10_000),
                    };
                    session
                        .send_encrypted(&reply.to_cbor().unwrap())
                        .await
                        .unwrap();
                    let plaintext = session.recv_encrypted().await.unwrap();
                    assert!(matches!(
                        SaveCommand::from_cbor(&plaintext).unwrap(),
                        SaveCommand::Password { .. }
                    ));
                    // Disconnect without returning the first receipt.
                } else {
                    let request_id = match &command {
                        SaveCommand::Status {
                            request_id,
                            operation_id,
                            ..
                        } if *operation_id == [9; 16] => *request_id,
                        _ => panic!("expected status only"),
                    };
                    let reply = SaveReply::Status {
                        request_id,
                        operation_id: [9; 16],
                        status: SaveStatus::Done,
                    };
                    session
                        .send_encrypted(&reply.to_cbor().unwrap())
                        .await
                        .unwrap();
                }
            }
        });
        let mut session = SaveSession::quote(addr, &pc, &phone_pub).await.unwrap();
        let candidate = SaveCommand::Password {
            request_id: [3; 16],
            timestamp_ms: ReplayGuard::now_ms(),
            operation_id: [9; 16],
            origin: "https://example.com".into(),
            top_level_origin: "https://example.com".into(),
            mode: SaveMode::Create,
            username: "synthetic".into(),
            new_password: "synthetic-password".into(),
        };
        assert!(session
            .send_candidate(candidate, Instant::now() + Duration::from_secs(5))
            .await
            .is_err());
        assert_eq!(
            control_existing(addr, &pc, &phone_pub, [9; 16], false)
                .await
                .unwrap(),
            SaveStatus::Done
        );
        server.await.unwrap();
    }
}

use anyhow::{anyhow, Context, Result};
use localpass_core::save::{QuoteStatus, SaveCommand, SaveReply, SaveStatus};
use localpass_core::{
    ct_eq, is_local_endpoint, NoiseHandshake, NoiseTransport, ReplayGuard, SessionKind,
    StaticKeypair,
};
use localpass_transport::{ReliableFrameTransport, TcpFrameTransport};
use rand::{rngs::OsRng, RngCore};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::{timeout, timeout_at, Instant};
use zeroize::Zeroizing;

/// A quote and the authenticated LAN session that issued it. It cannot be cloned or reconnected.
pub struct SaveSession {
    transport: TcpFrameTransport,
    noise: NoiseTransport,
    operation_id: [u8; 16],
    expires: Instant,
    claimed: bool,
    healthy: bool,
}
impl SaveSession {
    pub async fn quote(addr: SocketAddr, pc: &StaticKeypair, phone_pub: &[u8; 32]) -> Result<Self> {
        if !is_local_endpoint(addr) {
            return Err(anyhow!("save endpoint is not local"));
        }
        let (mut transport, mut noise) = timeout(Duration::from_secs(5), async {
            let mut transport = TcpFrameTransport::connect(addr).await?;
            transport.send_demux(SessionKind::Save).await?;
            let mut hs = NoiseHandshake::new_save_initiator(pc, phone_pub)?;
            transport.send_frame(&hs.write_message(b"")?).await?;
            hs.read_message(&transport.recv_frame().await?)?;
            Ok::<_, localpass_core::ProtocolError>((transport, hs.into_transport()?))
        })
        .await
        .context("save handshake timed out")??;
        let request_id = random_id();
        let request = SaveCommand::Quote {
            request_id,
            timestamp_ms: ReplayGuard::now_ms(),
        };
        let quote_started = Instant::now();
        let reply = timeout(
            Duration::from_secs(5),
            exchange(&mut transport, &mut noise, &request),
        )
        .await
        .context("save quote timed out")??;
        match reply {
            SaveReply::Quote {
                request_id: echoed,
                status: QuoteStatus::Ready,
                operation_id: Some(operation_id),
                ttl_ms: Some(ttl_ms),
            } if ct_eq(&echoed, &request_id) => {
                let expires = quote_started + Duration::from_millis(u64::from(ttl_ms));
                if Instant::now() >= expires {
                    return Err(anyhow!("save quote expired"));
                }
                Ok(Self {
                    transport,
                    noise,
                    operation_id,
                    expires,
                    claimed: false,
                    healthy: true,
                })
            }
            _ => Err(anyhow!("save quote was not granted")),
        }
    }
    pub fn operation_id(&self) -> [u8; 16] {
        self.operation_id
    }
    pub fn expires(&self) -> Instant {
        self.expires
    }
    /// Consumes the only candidate handoff even if the transport or acknowledgement fails.
    pub async fn send_candidate(
        &mut self,
        mut command: SaveCommand,
        original_deadline: Instant,
    ) -> Result<SaveStatus> {
        if self.claimed {
            return Err(anyhow!("candidate already handed off"));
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
            _ => return Err(anyhow!("candidate does not match quote")),
        }
        self.healthy = false;
        let deadline = self
            .expires
            .min(original_deadline)
            .min(Instant::now() + Duration::from_secs(5));
        if Instant::now() >= deadline {
            return Err(anyhow!("candidate deadline elapsed"));
        }
        let reply = timeout_at(deadline, async {
            {
                let encoded = Zeroizing::new(command.to_cbor()?);
                let ciphertext = self.noise.encrypt(&encoded)?;
                self.transport.send_frame(&ciphertext).await?;
            }
            drop(command);
            let response = self.transport.recv_frame().await?;
            let plaintext = Zeroizing::new(self.noise.decrypt(&response)?);
            Ok::<_, anyhow::Error>(SaveReply::from_cbor(&plaintext)?)
        })
        .await
        .context("candidate deadline elapsed")??;
        match reply {
            SaveReply::Password {
                request_id: echoed,
                operation_id,
                status,
            } if ct_eq(&echoed, &request_id) && ct_eq(&operation_id, &self.operation_id) => {
                self.healthy = true;
                Ok(status)
            }
            _ => Err(anyhow!("invalid save receipt")),
        }
    }
    pub async fn cancel(&mut self) -> Result<SaveStatus> {
        self.control(true).await
    }
    pub async fn status(&mut self) -> Result<SaveStatus> {
        self.control(false).await
    }
    async fn control(&mut self, cancel: bool) -> Result<SaveStatus> {
        if !self.healthy {
            return Err(anyhow!("save session is no longer usable"));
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
            exchange(&mut self.transport, &mut self.noise, &command),
        )
        .await
        .context("save control timed out")??;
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
                Ok(status)
            }
            _ => Err(anyhow!("invalid save control receipt")),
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
) -> Result<SaveStatus> {
    if !is_local_endpoint(addr) {
        return Err(anyhow!("save endpoint is not local"));
    }
    timeout(Duration::from_secs(5), async {
        let mut transport = TcpFrameTransport::connect(addr).await?;
        transport.send_demux(SessionKind::Save).await?;
        let mut handshake = NoiseHandshake::new_save_initiator(pc, phone_pub)?;
        transport.send_frame(&handshake.write_message(b"")?).await?;
        handshake.read_message(&transport.recv_frame().await?)?;
        let mut noise = handshake.into_transport()?;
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
        match exchange(&mut transport, &mut noise, &command).await? {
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
            _ => Err(anyhow!("invalid save control receipt")),
        }
    })
    .await
    .context("save control timed out")?
}

fn random_id() -> [u8; 16] {
    let mut id = [0; 16];
    OsRng.fill_bytes(&mut id);
    id
}
async fn exchange(
    transport: &mut TcpFrameTransport,
    noise: &mut NoiseTransport,
    command: &SaveCommand,
) -> Result<SaveReply> {
    let encoded = Zeroizing::new(command.to_cbor()?);
    let ciphertext = noise.encrypt(&encoded)?;
    transport.send_frame(&ciphertext).await?;
    let response = transport.recv_frame().await?;
    let plaintext = Zeroizing::new(noise.decrypt(&response)?);
    Ok(SaveReply::from_cbor(&plaintext)?)
}
#[cfg(test)]
mod tests {
    use super::*;
    use localpass_core::save::SaveMode;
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
            let mut transport = TcpFrameTransport::from_stream(socket);
            assert_eq!(transport.recv_demux().await.unwrap(), SessionKind::Save);
            let mut hs = NoiseHandshake::new_save_responder(&phone, &pc_pub).unwrap();
            hs.read_message(&transport.recv_frame().await.unwrap())
                .unwrap();
            transport
                .send_frame(&hs.write_message(b"").unwrap())
                .await
                .unwrap();
            let mut noise = hs.into_transport().unwrap();
            let frame = transport.recv_frame().await.unwrap();
            let plaintext = Zeroizing::new(noise.decrypt(&frame).unwrap());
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
            transport
                .send_frame(&noise.encrypt(&reply.to_cbor().unwrap()).unwrap())
                .await
                .unwrap();
            let frame = transport.recv_frame().await.unwrap();
            let plaintext = Zeroizing::new(noise.decrypt(&frame).unwrap());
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
            transport
                .send_frame(&noise.encrypt(&reply.to_cbor().unwrap()).unwrap())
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
                let mut transport = TcpFrameTransport::from_stream(socket);
                assert_eq!(transport.recv_demux().await.unwrap(), SessionKind::Save);
                let mut hs = NoiseHandshake::new_save_responder(&phone, &pc_pub).unwrap();
                hs.read_message(&transport.recv_frame().await.unwrap())
                    .unwrap();
                transport
                    .send_frame(&hs.write_message(b"").unwrap())
                    .await
                    .unwrap();
                let mut noise = hs.into_transport().unwrap();
                let frame = transport.recv_frame().await.unwrap();
                let plaintext = Zeroizing::new(noise.decrypt(&frame).unwrap());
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
                    transport
                        .send_frame(&noise.encrypt(&reply.to_cbor().unwrap()).unwrap())
                        .await
                        .unwrap();
                    let frame = transport.recv_frame().await.unwrap();
                    let plaintext = Zeroizing::new(noise.decrypt(&frame).unwrap());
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
                    transport
                        .send_frame(&noise.encrypt(&reply.to_cbor().unwrap()).unwrap())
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

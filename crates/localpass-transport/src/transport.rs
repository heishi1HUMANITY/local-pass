use std::future::Future;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, ToSocketAddrs};

use localpass_core::{decode_frame_header, validate_frame_len, ProtocolError, SessionKind};

/// Asynchronous length-prefixed frame transport (`[u32 BE len][payload]`).
pub trait ReliableFrameTransport: Send {
    fn send_frame(
        &mut self,
        payload: &[u8],
    ) -> impl Future<Output = Result<(), ProtocolError>> + Send;
    fn recv_frame(&mut self) -> impl Future<Output = Result<Vec<u8>, ProtocolError>> + Send;
}

/// Generic async frame transport over any `AsyncRead + AsyncWrite + Unpin + Send` stream.
pub struct StreamFrameTransport<S> {
    stream: S,
}

/// TCP frame transport backed by `tokio::net::TcpStream`.
pub type TcpFrameTransport = StreamFrameTransport<TcpStream>;

impl TcpFrameTransport {
    /// Connects to a remote TCP endpoint.
    pub async fn connect<A: ToSocketAddrs>(addr: A) -> Result<Self, ProtocolError> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(Self { stream })
    }
}

impl<S> StreamFrameTransport<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Wraps an already-connected async stream.
    pub fn from_stream(stream: S) -> Self {
        Self { stream }
    }

    /// Consumes the transport and returns the underlying stream.
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Sends the initial 1-byte session demux frame (`[0,0,0,1, demux_byte]`).
    pub async fn send_demux(&mut self, kind: SessionKind) -> Result<(), ProtocolError> {
        let res = self.send_frame(&[kind.to_byte()]).await;
        #[cfg(feature = "conformance-trace")]
        if res.is_ok() {
            let tag = match kind {
                SessionKind::Pairing => localpass_core::conformance_trace::SessionKindTag::Pairing,
                SessionKind::Session => localpass_core::conformance_trace::SessionKindTag::Session,
                SessionKind::Save => localpass_core::conformance_trace::SessionKindTag::Save,
            };
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::DemuxSent { kind: tag },
            );
        }
        res
    }

    /// Reads and validates the initial 1-byte session demux frame.
    pub async fn recv_demux(&mut self) -> Result<SessionKind, ProtocolError> {
        let frame = self.recv_frame().await?;
        if frame.len() != 1 {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::DemuxReceived { kind: None },
            );
            let _ = self.stream.shutdown().await;
            return Err(ProtocolError::InvalidFrameLength(frame.len() as u32));
        }
        match SessionKind::from_byte(frame[0]) {
            Ok(kind) => {
                #[cfg(feature = "conformance-trace")]
                {
                    let tag = match kind {
                        SessionKind::Pairing => {
                            localpass_core::conformance_trace::SessionKindTag::Pairing
                        }
                        SessionKind::Session => {
                            localpass_core::conformance_trace::SessionKindTag::Session
                        }
                        SessionKind::Save => {
                            localpass_core::conformance_trace::SessionKindTag::Save
                        }
                    };
                    localpass_core::conformance_trace::emit(
                        localpass_core::conformance_trace::RuntimeTransition::DemuxReceived {
                            kind: Some(tag),
                        },
                    );
                }
                Ok(kind)
            }
            Err(err) => {
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::DemuxReceived {
                        kind: None,
                    },
                );
                let _ = self.stream.shutdown().await;
                Err(err)
            }
        }
    }

    /// Gracefully shuts down the underlying stream.
    pub async fn close(&mut self) -> Result<(), ProtocolError> {
        let res = self.stream.shutdown().await;
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::TransportClosed,
        );
        res?;
        Ok(())
    }
}

impl<S> ReliableFrameTransport for StreamFrameTransport<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    async fn send_frame(&mut self, payload: &[u8]) -> Result<(), ProtocolError> {
        let len = validate_frame_len(payload.len())?;
        self.stream.write_all(&len.to_be_bytes()).await?;
        self.stream.write_all(payload).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn recv_frame(&mut self) -> Result<Vec<u8>, ProtocolError> {
        let mut header = [0u8; 4];
        self.stream.read_exact(&mut header).await?;
        let len = match decode_frame_header(header) {
            Ok(len) => len,
            Err(err) => {
                let _ = self.stream.shutdown().await;
                return Err(err);
            }
        };
        let mut payload = vec![0u8; len];
        self.stream.read_exact(&mut payload).await?;
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use localpass_core::MAX_FRAME_BYTES;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tcp_frame_transport_roundtrip_and_demux() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut rx = TcpFrameTransport::from_stream(sock);
            let kind = rx.recv_demux().await.unwrap();
            assert_eq!(kind, SessionKind::Pairing);
            let msg = rx.recv_frame().await.unwrap();
            assert_eq!(msg, b"hello-frame");
            rx.send_frame(b"ack-frame").await.unwrap();
        });

        let mut tx = TcpFrameTransport::connect(addr).await.unwrap();
        tx.send_demux(SessionKind::Pairing).await.unwrap();
        tx.send_frame(b"hello-frame").await.unwrap();
        let reply = tx.recv_frame().await.unwrap();
        assert_eq!(reply, b"ack-frame");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_zero_and_oversized_frames() {
        let (client, server) = tokio::io::duplex(128);
        let mut rx = StreamFrameTransport::from_stream(server);
        let mut tx = client;

        tx.write_all(&0u32.to_be_bytes()).await.unwrap();
        let err = rx.recv_frame().await.unwrap_err();
        assert!(matches!(err, ProtocolError::InvalidFrameLength(0)));

        let (client2, server2) = tokio::io::duplex(128);
        let mut rx2 = StreamFrameTransport::from_stream(server2);
        let mut tx2 = client2;
        tx2.write_all(&((MAX_FRAME_BYTES as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        let err2 = rx2.recv_frame().await.unwrap_err();
        assert!(matches!(err2, ProtocolError::InvalidFrameLength(65537)));
    }
}

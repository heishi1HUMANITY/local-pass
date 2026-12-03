use std::future::Future;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, ToSocketAddrs};

use crate::error::ProtocolError;

/// Permits only non-routable endpoints used by LocalPass peers.
pub fn is_local_endpoint(addr: std::net::SocketAddr) -> bool {
    use std::net::IpAddr;
    addr.port() != 0
        && match addr.ip() {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => {
                ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
            }
        }
}

pub fn parse_local_endpoint(raw: &str) -> Option<std::net::SocketAddr> {
    raw.parse().ok().filter(|addr| is_local_endpoint(*addr))
}

/// Maximum permitted frame payload length in bytes (64 KiB).
pub const MAX_FRAME_BYTES: usize = 65536;

/// Session demux byte for `Noise_IK` pairing sessions.
pub const DEMUX_PAIRING: u8 = 0x01;

/// Session demux byte for `Noise_KK` authenticated fill sessions.
pub const DEMUX_SESSION: u8 = 0x02;

/// Session demux for LAN-only password save sessions.
pub const DEMUX_SAVE: u8 = 0x03;

/// Session type negotiated by the initial 1-byte demux frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionKind {
    Pairing = DEMUX_PAIRING,
    Session = DEMUX_SESSION,
    Save = DEMUX_SAVE,
}

impl SessionKind {
    /// Parses a demux byte (`0x01` or `0x02`).
    pub fn from_byte(byte: u8) -> Result<Self, ProtocolError> {
        match byte {
            DEMUX_PAIRING => Ok(Self::Pairing),
            DEMUX_SESSION => Ok(Self::Session),
            DEMUX_SAVE => Ok(Self::Save),
            other => Err(ProtocolError::InvalidDemuxByte(other)),
        }
    }

    /// Returns the wire demux byte.
    pub fn to_byte(self) -> u8 {
        self as u8
    }
}

/// Validates a frame payload length against `1..=MAX_FRAME_BYTES`.
pub fn validate_frame_len(len: usize) -> Result<u32, ProtocolError> {
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(ProtocolError::InvalidFrameLength(
            u32::try_from(len).unwrap_or(u32::MAX),
        ));
    }
    Ok(len as u32)
}

/// Encodes a payload into a `[u32 BE len][payload]` wire frame.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let len = validate_frame_len(payload.len())?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes and validates a 4-byte big-endian frame length header.
pub fn decode_frame_header(header: [u8; 4]) -> Result<usize, ProtocolError> {
    let len = u32::from_be_bytes(header);
    if len == 0 || (len as usize) > MAX_FRAME_BYTES {
        return Err(ProtocolError::InvalidFrameLength(len));
    }
    Ok(len as usize)
}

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
        self.send_frame(&[kind.to_byte()]).await
    }

    /// Reads and validates the initial 1-byte session demux frame.
    pub async fn recv_demux(&mut self) -> Result<SessionKind, ProtocolError> {
        let frame = self.recv_frame().await?;
        if frame.len() != 1 {
            let _ = self.stream.shutdown().await;
            return Err(ProtocolError::InvalidFrameLength(frame.len() as u32));
        }
        match SessionKind::from_byte(frame[0]) {
            Ok(kind) => Ok(kind),
            Err(err) => {
                let _ = self.stream.shutdown().await;
                Err(err)
            }
        }
    }

    /// Gracefully shuts down the underlying stream.
    pub async fn close(&mut self) -> Result<(), ProtocolError> {
        self.stream.shutdown().await?;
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

    #[test]
    fn local_endpoints_require_approved_literal_addresses_and_ports() {
        for endpoint in [
            "127.0.0.1:123",
            "192.168.1.1:123",
            "169.254.20.1:123",
            "[::1]:123",
            "[fd00::1]:123",
            "[fe80::1%2]:123",
        ] {
            assert!(parse_local_endpoint(endpoint).is_some(), "{endpoint}");
        }
        for endpoint in [
            "localhost:123",
            "0.0.0.0:123",
            "192.168.1.1:0",
            "8.8.8.8:123",
            "[2001:db8::1]:123",
        ] {
            assert!(parse_local_endpoint(endpoint).is_none(), "{endpoint}");
        }
    }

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

use crate::error::ProtocolError;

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
    /// Parses a demux byte (`0x01`, `0x02`, or `0x03`).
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

/// Parses a socket address and ensures it is a non-routable local endpoint.
pub fn parse_local_endpoint(raw: &str) -> Option<std::net::SocketAddr> {
    raw.parse().ok().filter(|addr| is_local_endpoint(*addr))
}

/// Validates a frame payload length against `1..=MAX_FRAME_BYTES`.
pub fn validate_frame_len(len: usize) -> Result<u32, ProtocolError> {
    if len == 0 || len > MAX_FRAME_BYTES {
        #[cfg(feature = "conformance-trace")]
        crate::conformance_trace::emit(
            crate::conformance_trace::RuntimeTransition::FrameLenValidated { valid: false },
        );
        return Err(ProtocolError::InvalidFrameLength(
            u32::try_from(len).unwrap_or(u32::MAX),
        ));
    }
    #[cfg(feature = "conformance-trace")]
    crate::conformance_trace::emit(
        crate::conformance_trace::RuntimeTransition::FrameLenValidated { valid: true },
    );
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
}

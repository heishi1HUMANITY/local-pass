use std::net::SocketAddr;
use thiserror::Error;

use localpass_core::{ProtocolError, SessionKind};

/// Typed errors returned by `localpass-transport` session and endpoint-resolution helpers.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("endpoint '{endpoint}' must be a non-routable local IP address and port")]
    InvalidLocalEndpoint { endpoint: String },

    #[error("TCP connect to {addr} timed out after {timeout_ms} ms")]
    ConnectTimeout { addr: SocketAddr, timeout_ms: u64 },

    #[error("Noise handshake timed out after {timeout_ms} ms")]
    HandshakeTimeout { timeout_ms: u64 },

    #[error("unexpected session demux kind: {actual:?}")]
    UnexpectedSessionKind { actual: SessionKind },

    #[error("no known paired peer keys registered")]
    NoKnownPeers,

    #[error("missing Noise remote static public key")]
    MissingRemoteStaticKey,

    #[error("could not establish an authenticated connection to paired phone '{phone_id}'")]
    UnreachablePhone { phone_id: String },

    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

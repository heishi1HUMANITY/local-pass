//! LocalPass asynchronous TCP/stream framing, Noise session helpers,
//! endpoint resolution, and mDNS local-network discovery.

pub mod error;
pub mod mdns;
pub mod resolver;
pub mod session;
pub mod transport;

pub use error::TransportError;
pub use localpass_core::{
    decode_frame_header, encode_frame, is_local_endpoint, parse_local_endpoint, validate_frame_len,
    ProtocolError, SessionKind, DEMUX_PAIRING, DEMUX_SAVE, DEMUX_SESSION, MAX_FRAME_BYTES,
};
pub use mdns::{
    filter_resolved_service, DiscoveredDevice, MdnsAdvertiser, MdnsDiscovery, MDNS_SERVICE_TYPE,
};
pub use resolver::{EndpointResolver, MdnsPhoneBrowser, PhoneEndpointBrowser};
pub use session::{
    accept_kk_session, accept_pairing_session, complete_kk_session, is_local_peer, open_kk_session,
    open_pairing_session, NoiseSession, DEFAULT_CACHED_CONNECT_TIMEOUT, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MDNS_PHASE_TIMEOUT, DEFAULT_MDNS_TIMEOUT,
    MAX_MDNS_CANDIDATES,
};
pub use transport::{ReliableFrameTransport, StreamFrameTransport, TcpFrameTransport};
pub use zeroize::Zeroizing;

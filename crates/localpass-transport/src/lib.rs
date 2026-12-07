//! LocalPass asynchronous TCP/stream framing and mDNS local-network discovery.

pub mod mdns;
pub mod transport;

pub use localpass_core::{
    decode_frame_header, encode_frame, is_local_endpoint, parse_local_endpoint, validate_frame_len,
    ProtocolError, SessionKind, DEMUX_PAIRING, DEMUX_SAVE, DEMUX_SESSION, MAX_FRAME_BYTES,
};
pub use mdns::{
    filter_resolved_service, DiscoveredDevice, MdnsAdvertiser, MdnsDiscovery, MDNS_SERVICE_TYPE,
};
pub use transport::{ReliableFrameTransport, StreamFrameTransport, TcpFrameTransport};

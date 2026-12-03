//! LocalPass canonical wire protocol, Noise sessions, framing, origin validation,
//! replay protection, BLE chunking, and mDNS discovery.

pub mod ble;
pub mod error;
pub mod mdns;
pub mod messages;
pub mod noise;
pub mod origin;
pub mod replay;
pub mod save;
pub mod transport;

pub use ble::{
    BleChunkCodec, BLE_CHUNK_HEADER_LEN, BLE_FLAG_END, BLE_FLAG_START, BLE_MIN_MTU,
    BLE_NOTIFY_CHAR_UUID, BLE_SERVICE_UUID, BLE_WRITE_CHAR_UUID,
};
pub use error::ProtocolError;
pub use mdns::{DiscoveredDevice, MdnsAdvertiser, MdnsDiscovery, MDNS_SERVICE_TYPE};
pub use messages::{
    Credential, FillAction, FillRequest, FillResponse, FillStatus, PairingConfirmation,
    PairingQrPayload, PairingReady, PairingRequest, PairingResponse, ValidatedQrPayload,
    MAX_CREDENTIAL_TTL_MS,
};
pub use noise::{
    derive_sas, NoiseHandshake, NoiseTransport, StaticKeypair, NOISE_PAIR_PATTERN,
    NOISE_SESS_PATTERN, PAIR_PROLOGUE, SAS_CONTEXT, SAVE_PROLOGUE, SESS_PROLOGUE,
};
pub use origin::{has_punycode_label, is_registrable_domain, CanonicalOrigin, OriginValidator};
pub use replay::{ReplayGuard, DEFAULT_REPLAY_TTL_MS, MAX_CLOCK_SKEW_MS};
pub use transport::{
    decode_frame_header, encode_frame, validate_frame_len, ReliableFrameTransport, SessionKind,
    StreamFrameTransport, TcpFrameTransport, DEMUX_PAIRING, DEMUX_SAVE, DEMUX_SESSION,
    MAX_FRAME_BYTES,
};

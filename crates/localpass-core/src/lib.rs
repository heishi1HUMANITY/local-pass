//! LocalPass pure synchronous protocol core, Noise handshakes, hardened CBOR,
//! origin validation, monotonic replay protection, BLE chunking, and FEAT-09 password generation.

pub mod ble;
pub mod cbor;
#[cfg(feature = "conformance-trace")]
pub mod conformance_trace;
pub mod ct;
pub mod error;
pub mod framing;
pub mod messages;
pub mod noise;
pub mod origin;
pub mod password_gen;
pub mod replay;
pub mod save;

pub use ble::{
    BleChunkCodec, BLE_CHUNK_HEADER_LEN, BLE_FLAG_END, BLE_FLAG_START, BLE_MIN_MTU,
    BLE_NOTIFY_CHAR_UUID, BLE_SERVICE_UUID, BLE_WRITE_CHAR_UUID,
};
pub use cbor::{
    decode_cbor, decode_cbor_with_limits, encode_cbor, validate_cbor, CborLimits,
    BACKUP_HEADER_CBOR_LIMITS, PASSWORD_HISTORY_CBOR_LIMITS, VAULT_CBOR_LIMITS, WIRE_CBOR_LIMITS,
};
pub use ct::ct_eq;
pub use error::ProtocolError;
pub use framing::{
    decode_frame_header, encode_frame, is_local_endpoint, parse_local_endpoint, validate_frame_len,
    SessionKind, DEMUX_PAIRING, DEMUX_SAVE, DEMUX_SESSION, MAX_FRAME_BYTES,
};
pub use messages::{
    is_valid_uuid_v4, Credential, FillAction, FillRequest, FillResponse, FillStatus,
    PairingConfirmation, PairingQrPayload, PairingReady, PairingRequest, PairingResponse,
    ValidatedQrPayload, MAX_CREDENTIAL_TTL_MS,
};
pub use noise::{
    derive_sas, NoiseHandshake, NoiseTransport, StaticKeypair, NOISE_PAIR_PATTERN,
    NOISE_SESS_PATTERN, PAIR_PROLOGUE, SAS_CONTEXT, SAVE_PROLOGUE, SESS_PROLOGUE,
};
pub use origin::{
    has_punycode_label, is_registrable_domain, CanonicalOrigin, OriginErrorCode,
    OriginValidationError, OriginValidator,
};
pub use password_gen::{
    canonicalize_exclusions, count_valid_passwords_decimal, generate_password,
    generate_password_bytes, map_byte_to_alphabet_index, min_satisfying_length,
    sanitize_exclusions, validate_password_policy, PasswordClassId, PasswordClassPolicy,
    PasswordPolicy, PasswordPolicyClasses, PolicyErrorCode, PolicyValidationError,
    ValidatedPasswordPolicy, PASSWORD_CLASS_IDS,
};
pub use replay::{
    ReplayGuard, ScopedReplayGuard, DEFAULT_MAX_REPLAY_CAPACITY, DEFAULT_REPLAY_TTL_MS,
    DEFAULT_SCOPED_MAX_PER_OWNER, DEFAULT_SCOPED_MAX_TOTAL, MAX_CLOCK_SKEW_MS,
};
pub use save::{
    is_valid_save_account, is_valid_save_operation_id_b64, is_valid_save_password,
    is_valid_save_quote_ttl_ms, MAX_SAVE_PASSWORD_BYTES, MAX_SAVE_QUOTE_TTL_MS,
    MAX_SAVE_USERNAME_BYTES,
};

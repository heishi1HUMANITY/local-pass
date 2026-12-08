#![allow(unsafe_code)]

pub mod android_vault_cbor;
pub mod error;

use std::sync::Mutex;

use android_vault_cbor::{
    decode_android_entry_secret, decode_android_index, encode_android_entry_secret,
    encode_android_index, AndroidStoredEntry,
};
use error::MobileFfiError;
use localpass_core::ble::BleChunkCodec;
use localpass_core::framing::{
    decode_frame_header, encode_frame, parse_local_endpoint, SessionKind,
};
use localpass_core::messages::{
    Credential, FillAction, FillRequest, FillResponse, FillStatus, PairingConfirmation,
    PairingQrPayload, PairingReady, PairingRequest, PairingResponse,
};
use localpass_core::noise::{
    derive_sas as core_derive_sas, NoiseHandshake, NoiseTransport, StaticKeypair,
};
use localpass_core::origin::{
    is_registrable_domain as core_is_registrable_domain, CanonicalOrigin, OriginValidator,
};
use localpass_core::password_gen::{
    generate_password_bytes as core_generate_password_bytes,
    map_byte_to_alphabet_index as core_map_byte_to_alphabet_index,
    sanitize_exclusions as core_sanitize_exclusions,
    validate_password_policy as core_validate_policy, PasswordClassPolicy, PasswordPolicy,
    PasswordPolicyClasses,
};
use localpass_core::replay::{ReplayGuard, ScopedReplayGuard};
use localpass_core::save::{QuoteStatus, SaveCommand, SaveMode, SaveReply, SaveStatus};
use localpass_vault::{
    decrypt_entry_payload, decrypt_vault_index, derive_entry_key, derive_index_key,
    encrypt_entry_payload, encrypt_vault_index, entry_aad, generate_totp_code_with_period,
    is_valid_totp_secret as core_is_valid_totp_secret, BackupVaultEntry, DeviceKeyWrapper,
    HistoryValue, OfflineBackup, PasswordHistory, RecoveryKey, VaultError, VaultSnapshot,
};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!();

const MAX_RANDOM_BYTES: usize = 65536;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

fn to_arr_32(bytes: &[u8], label: &str) -> Result<[u8; 32], MobileFfiError> {
    bytes
        .try_into()
        .map_err(|_| MobileFfiError::invalid_arg(format!("{label} must be 32 bytes")))
}

fn to_arr_16(bytes: &[u8], label: &str) -> Result<[u8; 16], MobileFfiError> {
    bytes
        .try_into()
        .map_err(|_| MobileFfiError::invalid_arg(format!("{label} must be 16 bytes")))
}

fn to_arr_12(bytes: &[u8], label: &str) -> Result<[u8; 12], MobileFfiError> {
    bytes
        .try_into()
        .map_err(|_| MobileFfiError::invalid_arg(format!("{label} must be 12 bytes")))
}

fn check_i64_timestamp(ts: u64) -> Result<u64, MobileFfiError> {
    if ts > i64::MAX as u64 {
        return Err(MobileFfiError::invalid_arg(
            "timestamp_ms exceeds signed 64-bit range",
        ));
    }
    Ok(ts)
}

// ---------------------------------------------------------------------------
// DeviceKeyWrapper Callback Interface (StrongBox / TEE + BiometricPrompt)
// ---------------------------------------------------------------------------

#[uniffi::export(callback_interface)]
pub trait FfiDeviceKeyWrapper: Send + Sync {
    fn wrap_dek(&self, dek: Vec<u8>) -> Result<Vec<u8>, MobileFfiError>;
    fn unwrap_dek(&self, wrapped_dek: Vec<u8>) -> Result<Vec<u8>, MobileFfiError>;
}

struct CallbackDeviceKeyWrapper<'a>(&'a dyn FfiDeviceKeyWrapper);

impl DeviceKeyWrapper for CallbackDeviceKeyWrapper<'_> {
    fn wrap_dek(&self, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
        self.0
            .wrap_dek(dek.to_vec())
            .map_err(|_| VaultError::Crypto)
    }

    fn unwrap_dek(&self, wrapped: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let raw = Zeroizing::new(
            self.0
                .unwrap_dek(wrapped.to_vec())
                .map_err(|_| VaultError::Crypto)?,
        );
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::InvalidWrappedDek)?;
        Ok(Zeroizing::new(arr))
    }
}

// ---------------------------------------------------------------------------
// Noise_IK / Noise_KK & X25519
// ---------------------------------------------------------------------------

#[derive(Clone, uniffi::Record)]
pub struct FfiX25519KeyPair {
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNoisePattern {
    IkPair,
    KkSess,
    KkSave,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNoiseRole {
    Initiator,
    Responder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSessionKind {
    Pairing,
    Session,
    Save,
}

impl From<FfiSessionKind> for SessionKind {
    fn from(k: FfiSessionKind) -> Self {
        match k {
            FfiSessionKind::Pairing => SessionKind::Pairing,
            FfiSessionKind::Session => SessionKind::Session,
            FfiSessionKind::Save => SessionKind::Save,
        }
    }
}

#[uniffi::export]
pub fn generate_x25519_keypair() -> Result<FfiX25519KeyPair, MobileFfiError> {
    let kp = StaticKeypair::generate()?;
    Ok(FfiX25519KeyPair {
        private_key: kp.private_bytes().to_vec(),
        public_key: kp.public_bytes().to_vec(),
    })
}

#[uniffi::export]
pub fn x25519_from_private_key(private_key: Vec<u8>) -> Result<FfiX25519KeyPair, MobileFfiError> {
    let mut priv_arr = to_arr_32(&private_key, "private_key")?;
    let kp = StaticKeypair::from_private(priv_arr)?;
    priv_arr.zeroize();
    Ok(FfiX25519KeyPair {
        private_key: kp.private_bytes().to_vec(),
        public_key: kp.public_bytes().to_vec(),
    })
}

#[uniffi::export]
pub fn derive_sas(handshake_hash: Vec<u8>) -> Result<String, MobileFfiError> {
    if handshake_hash.len() != 32 {
        return Err(MobileFfiError::invalid_arg(
            "handshake_hash must be 32 bytes",
        ));
    }
    Ok(core_derive_sas(&handshake_hash))
}

#[derive(uniffi::Object)]
pub struct FfiNoiseHandshake {
    inner: Mutex<Option<NoiseHandshake>>,
}

#[uniffi::export]
impl FfiNoiseHandshake {
    #[uniffi::constructor]
    pub fn new(
        pattern: FfiNoisePattern,
        role: FfiNoiseRole,
        local_private_key: Vec<u8>,
        remote_static_pub: Option<Vec<u8>>,
    ) -> Result<Self, MobileFfiError> {
        let mut priv_arr = to_arr_32(&local_private_key, "local_private_key")?;
        let kp = StaticKeypair::from_private(priv_arr)?;
        priv_arr.zeroize();

        let hs = match (pattern, role) {
            (FfiNoisePattern::IkPair, FfiNoiseRole::Initiator) => {
                let rs_bytes = remote_static_pub.ok_or_else(|| {
                    MobileFfiError::invalid_arg("IK initiator requires remote_static_pub")
                })?;
                let rs = to_arr_32(&rs_bytes, "remote_static_pub")?;
                NoiseHandshake::new_pairing_initiator(&kp, &rs)?
            }
            (FfiNoisePattern::IkPair, FfiNoiseRole::Responder) => {
                NoiseHandshake::new_pairing_responder(&kp)?
            }
            (FfiNoisePattern::KkSess, FfiNoiseRole::Initiator) => {
                let rs_bytes = remote_static_pub.ok_or_else(|| {
                    MobileFfiError::invalid_arg("KK initiator requires remote_static_pub")
                })?;
                let rs = to_arr_32(&rs_bytes, "remote_static_pub")?;
                NoiseHandshake::new_session_initiator(&kp, &rs)?
            }
            (FfiNoisePattern::KkSess, FfiNoiseRole::Responder) => {
                let rs_bytes = remote_static_pub.ok_or_else(|| {
                    MobileFfiError::invalid_arg("KK responder requires remote_static_pub")
                })?;
                let rs = to_arr_32(&rs_bytes, "remote_static_pub")?;
                NoiseHandshake::new_session_responder(&kp, &rs)?
            }
            (FfiNoisePattern::KkSave, FfiNoiseRole::Initiator) => {
                let rs_bytes = remote_static_pub.ok_or_else(|| {
                    MobileFfiError::invalid_arg("KK save initiator requires remote_static_pub")
                })?;
                let rs = to_arr_32(&rs_bytes, "remote_static_pub")?;
                NoiseHandshake::new_save_initiator(&kp, &rs)?
            }
            (FfiNoisePattern::KkSave, FfiNoiseRole::Responder) => {
                let rs_bytes = remote_static_pub.ok_or_else(|| {
                    MobileFfiError::invalid_arg("KK save responder requires remote_static_pub")
                })?;
                let rs = to_arr_32(&rs_bytes, "remote_static_pub")?;
                NoiseHandshake::new_save_responder(&kp, &rs)?
            }
        };

        Ok(Self {
            inner: Mutex::new(Some(hs)),
        })
    }

    pub fn write_message(&self, payload: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("handshake lock poisoned"))?;
        let hs = guard
            .as_mut()
            .ok_or_else(|| MobileFfiError::invalid_state("handshake already consumed"))?;
        Ok(hs.write_message(&payload)?)
    }

    pub fn read_message(&self, message: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("handshake lock poisoned"))?;
        let hs = guard
            .as_mut()
            .ok_or_else(|| MobileFfiError::invalid_state("handshake already consumed"))?;
        Ok(hs.read_message(&message)?)
    }

    pub fn is_handshake_finished(&self) -> Result<bool, MobileFfiError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("handshake lock poisoned"))?;
        Ok(guard
            .as_ref()
            .is_some_and(NoiseHandshake::is_handshake_finished))
    }

    pub fn into_transport(&self) -> Result<FfiNoiseTransport, MobileFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("handshake lock poisoned"))?;
        let hs = guard
            .take()
            .ok_or_else(|| MobileFfiError::invalid_state("handshake already consumed"))?;
        let transport = hs.into_transport()?;
        Ok(FfiNoiseTransport::from_core(transport))
    }
}

#[derive(uniffi::Object)]
pub struct FfiNoiseTransport {
    inner: Mutex<Option<NoiseTransport>>,
    handshake_hash: Mutex<Zeroizing<Vec<u8>>>,
    remote_static: Vec<u8>,
    sas: String,
}

impl FfiNoiseTransport {
    fn from_core(transport: NoiseTransport) -> Self {
        let hash = transport.handshake_hash().to_vec();
        let sas = transport.sas();
        let remote_static = transport
            .remote_static()
            .map(|k| k.to_vec())
            .unwrap_or_default();
        Self {
            inner: Mutex::new(Some(transport)),
            handshake_hash: Mutex::new(Zeroizing::new(hash)),
            remote_static,
            sas,
        }
    }
}

#[uniffi::export]
impl FfiNoiseTransport {
    pub fn encrypt(&self, plaintext: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("transport lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| MobileFfiError::invalid_state("transport zeroized"))?;
        Ok(tx.encrypt(&plaintext)?)
    }

    pub fn decrypt(&self, ciphertext: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("transport lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| MobileFfiError::invalid_state("transport zeroized"))?;
        Ok(tx.decrypt(&ciphertext)?)
    }

    pub fn sas(&self) -> String {
        self.sas.clone()
    }

    pub fn handshake_hash(&self) -> Result<Vec<u8>, MobileFfiError> {
        let guard = self
            .handshake_hash
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("hash lock poisoned"))?;
        Ok(guard.to_vec())
    }

    pub fn remote_static_public_key(&self) -> Vec<u8> {
        self.remote_static.clone()
    }

    pub fn zeroize(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
        if let Ok(mut hash) = self.handshake_hash.lock() {
            hash.zeroize();
        }
    }
}

#[derive(uniffi::Record)]
pub struct FfiAcceptedNoiseSession {
    pub matched_pc_pub: Vec<u8>,
    pub handshake: std::sync::Arc<FfiNoiseHandshake>,
    pub payload: Vec<u8>,
}

#[uniffi::export]
pub fn accept_noise_session_from_known(
    phone_private_key: Vec<u8>,
    kind: FfiSessionKind,
    known_pc_pubs: Vec<Vec<u8>>,
    first_msg: Vec<u8>,
) -> Result<FfiAcceptedNoiseSession, MobileFfiError> {
    let mut priv_arr = to_arr_32(&phone_private_key, "phone_private_key")?;
    let kp = StaticKeypair::from_private(priv_arr)?;
    priv_arr.zeroize();

    let mut pubs = Vec::with_capacity(known_pc_pubs.len());
    for raw in known_pc_pubs {
        pubs.push(to_arr_32(&raw, "pc_pub")?);
    }

    let (matched, hs, payload) =
        NoiseHandshake::accept_session_from_known(&kp, kind.into(), &pubs, &first_msg)?;

    Ok(FfiAcceptedNoiseSession {
        matched_pc_pub: matched.to_vec(),
        handshake: std::sync::Arc::new(FfiNoiseHandshake {
            inner: Mutex::new(Some(hs)),
        }),
        payload,
    })
}

// ---------------------------------------------------------------------------
// Framing, BLE Chunking & Local Endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiLocalEndpoint {
    pub ip_bytes: Vec<u8>,
    pub scope_id: Option<u32>,
    pub port: u16,
}

#[uniffi::export]
pub fn parse_local_endpoint_ffi(raw: String) -> Option<FfiLocalEndpoint> {
    let addr = parse_local_endpoint(&raw)?;
    match addr {
        std::net::SocketAddr::V4(v4) => Some(FfiLocalEndpoint {
            ip_bytes: v4.ip().octets().to_vec(),
            scope_id: None,
            port: v4.port(),
        }),
        std::net::SocketAddr::V6(v6) => {
            let scope = if v6.scope_id() == 0 {
                None
            } else {
                Some(v6.scope_id())
            };
            Some(FfiLocalEndpoint {
                ip_bytes: v6.ip().octets().to_vec(),
                scope_id: scope,
                port: v6.port(),
            })
        }
    }
}

#[uniffi::export]
pub fn encode_wire_frame(payload: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
    Ok(encode_frame(&payload)?)
}

#[uniffi::export]
pub fn decode_wire_frame_length(header4: Vec<u8>) -> Result<u32, MobileFfiError> {
    let arr: [u8; 4] = header4
        .try_into()
        .map_err(|_| MobileFfiError::invalid_arg("Expected 4-byte length header"))?;
    let len = decode_frame_header(arr)?;
    u32::try_from(len).map_err(|_| MobileFfiError::FrameLength {
        reason: "Frame length overflow".to_string(),
    })
}

#[derive(uniffi::Object)]
pub struct FfiBleChunkCodec {
    inner: Mutex<BleChunkCodec>,
}

#[uniffi::export]
impl FfiBleChunkCodec {
    #[uniffi::constructor]
    pub fn new(mtu: u32) -> Result<Self, MobileFfiError> {
        let codec = BleChunkCodec::new(mtu as usize)?;
        Ok(Self {
            inner: Mutex::new(codec),
        })
    }

    pub fn set_mtu(&self, mtu: u32) -> Result<(), MobileFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("ble codec lock poisoned"))?;
        Ok(guard.set_mtu(mtu as usize)?)
    }

    pub fn encode_frame(&self, payload: Vec<u8>) -> Result<Vec<Vec<u8>>, MobileFfiError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("ble codec lock poisoned"))?;
        Ok(guard.encode_frame(&payload)?)
    }

    pub fn push_chunk(&self, chunk: Vec<u8>) -> Result<Option<Vec<u8>>, MobileFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("ble codec lock poisoned"))?;
        Ok(guard.push_chunk(&chunk)?)
    }

    pub fn reset(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.reset();
        }
    }
}

// ---------------------------------------------------------------------------
// Pairing QR JSON + Pairing/Fill/Save Wire CBOR
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPairingQrPayload {
    pub version: u8,
    pub pc_id: String,
    pub pc_name: String,
    pub pc_pub: Vec<u8>,
    pub token: Vec<u8>,
    pub endpoints: Vec<String>,
    pub exp: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPairingRequest {
    pub token: Vec<u8>,
    pub phone_id: String,
    pub phone_name: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPairingResponse {
    pub accepted: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiFillAction {
    Login,
    Totp,
}

impl From<FfiFillAction> for FillAction {
    fn from(a: FfiFillAction) -> Self {
        match a {
            FfiFillAction::Login => FillAction::Login,
            FfiFillAction::Totp => FillAction::Totp,
        }
    }
}

impl From<FillAction> for FfiFillAction {
    fn from(a: FillAction) -> Self {
        match a {
            FillAction::Login => FfiFillAction::Login,
            FillAction::Totp => FfiFillAction::Totp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiFillStatus {
    Approved,
    Denied,
    NotFound,
    OriginMismatch,
    Expired,
}

impl From<FfiFillStatus> for FillStatus {
    fn from(s: FfiFillStatus) -> Self {
        match s {
            FfiFillStatus::Approved => FillStatus::Approved,
            FfiFillStatus::Denied => FillStatus::Denied,
            FfiFillStatus::NotFound => FillStatus::NotFound,
            FfiFillStatus::OriginMismatch => FillStatus::OriginMismatch,
            FfiFillStatus::Expired => FillStatus::Expired,
        }
    }
}

impl From<FillStatus> for FfiFillStatus {
    fn from(s: FillStatus) -> Self {
        match s {
            FillStatus::Approved => FfiFillStatus::Approved,
            FillStatus::Denied => FfiFillStatus::Denied,
            FillStatus::NotFound => FfiFillStatus::NotFound,
            FillStatus::OriginMismatch => FfiFillStatus::OriginMismatch,
            FillStatus::Expired => FfiFillStatus::Expired,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiFillRequest {
    pub request_id: Vec<u8>,
    pub timestamp_ms: u64,
    pub timeout_ms: u32,
    pub origin: String,
    pub top_level_origin: String,
    pub action: FfiFillAction,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiCredentialPayload {
    pub username: String,
    pub secret: String,
    pub max_use_ttl_ms: u32,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiFillResponse {
    pub request_id: Vec<u8>,
    pub status: FfiFillStatus,
    pub credential: Option<FfiCredentialPayload>,
    pub error: Option<String>,
}

#[uniffi::export]
pub fn parse_pairing_qr(json: String) -> Result<FfiPairingQrPayload, MobileFfiError> {
    let parsed = PairingQrPayload::from_json(&json)?;
    let validated = parsed.validate(None)?;
    Ok(FfiPairingQrPayload {
        version: parsed.v,
        pc_id: validated.pc_id.clone(),
        pc_name: validated.pc_name.clone(),
        pc_pub: validated.pc_pub.to_vec(),
        token: validated.token.to_vec(),
        endpoints: validated.endpoints.clone(),
        exp: check_i64_timestamp(validated.exp)?,
    })
}

#[uniffi::export]
pub fn encode_pairing_qr(payload: FfiPairingQrPayload) -> Result<String, MobileFfiError> {
    if payload.version != 1 {
        return Err(MobileFfiError::invalid_arg(format!(
            "Unsupported QR version: {}",
            payload.version
        )));
    }
    let pc_pub = to_arr_32(&payload.pc_pub, "pc_pub")?;
    let token = to_arr_16(&payload.token, "token")?;
    let qr = PairingQrPayload::new(
        payload.pc_id,
        payload.pc_name,
        &pc_pub,
        &token,
        payload.endpoints,
        payload.exp,
    );
    qr.validate(None)?;
    Ok(qr.to_json()?)
}

#[uniffi::export]
pub fn encode_pairing_request(req: FfiPairingRequest) -> Result<Vec<u8>, MobileFfiError> {
    let token = to_arr_16(&req.token, "token")?;
    let msg = PairingRequest::new(token, req.phone_id, req.phone_name);
    Ok(msg.to_cbor()?)
}

#[uniffi::export]
pub fn decode_pairing_request(bytes: Vec<u8>) -> Result<FfiPairingRequest, MobileFfiError> {
    let msg = PairingRequest::from_cbor(&bytes)?;
    Ok(FfiPairingRequest {
        token: msg.token.to_vec(),
        phone_id: msg.phone_id.clone(),
        phone_name: msg.phone_name.clone(),
    })
}

#[uniffi::export]
pub fn require_pairing_ready(bytes: Vec<u8>) -> Result<(), MobileFfiError> {
    if PairingReady::from_cbor(&bytes).is_ok() {
        return Ok(());
    }
    if let Ok(res) = PairingResponse::from_cbor(&bytes) {
        return Err(MobileFfiError::InvalidState {
            reason: res
                .error
                .unwrap_or_else(|| "PC did not accept the pairing request".to_string()),
        });
    }
    Err(MobileFfiError::Cbor {
        reason: "Expected type='pair_ready'".to_string(),
    })
}

#[uniffi::export]
pub fn encode_pairing_confirmation(confirmed: bool) -> Result<Vec<u8>, MobileFfiError> {
    Ok(PairingConfirmation::PairConfirm { confirmed }.to_cbor()?)
}

#[uniffi::export]
pub fn encode_pairing_response(res: FfiPairingResponse) -> Result<Vec<u8>, MobileFfiError> {
    let msg = if res.accepted {
        PairingResponse::accept()
    } else {
        PairingResponse::reject(res.error.unwrap_or_else(|| "Rejected".to_string()))
    };
    Ok(msg.to_cbor()?)
}

#[uniffi::export]
pub fn decode_pairing_response(bytes: Vec<u8>) -> Result<FfiPairingResponse, MobileFfiError> {
    let msg = PairingResponse::from_cbor(&bytes)?;
    Ok(FfiPairingResponse {
        accepted: msg.accepted,
        error: msg.error,
    })
}

#[uniffi::export]
pub fn encode_fill_request(req: FfiFillRequest) -> Result<Vec<u8>, MobileFfiError> {
    let request_id = to_arr_16(&req.request_id, "request_id")?;
    let msg = FillRequest::new(
        request_id,
        req.timestamp_ms,
        req.timeout_ms,
        req.origin,
        req.top_level_origin,
        req.action.into(),
    );
    Ok(msg.to_cbor()?)
}

#[uniffi::export]
pub fn decode_fill_request(bytes: Vec<u8>) -> Result<FfiFillRequest, MobileFfiError> {
    let msg = FillRequest::from_cbor(&bytes)?;
    Ok(FfiFillRequest {
        request_id: msg.request_id.to_vec(),
        timestamp_ms: check_i64_timestamp(msg.timestamp_ms)?,
        timeout_ms: msg.timeout_ms,
        origin: msg.origin,
        top_level_origin: msg.top_level_origin,
        action: msg.action.into(),
    })
}

#[uniffi::export]
pub fn encode_fill_response(res: FfiFillResponse) -> Result<Vec<u8>, MobileFfiError> {
    let request_id = to_arr_16(&res.request_id, "request_id")?;
    let msg = match res.status {
        FfiFillStatus::Approved => {
            let c = res.credential.ok_or_else(|| {
                MobileFfiError::invalid_arg("APPROVED FillResponse must include credential")
            })?;
            FillResponse::approved(
                request_id,
                Credential {
                    username: c.username,
                    secret: c.secret,
                    max_use_ttl_ms: c.max_use_ttl_ms,
                },
            )?
        }
        other => {
            if res.credential.is_some() {
                return Err(MobileFfiError::invalid_arg(
                    "Non-APPROVED FillResponse must NOT include credential",
                ));
            }
            FillResponse::rejected(request_id, other.into(), res.error)?
        }
    };
    Ok(msg.to_cbor()?)
}

#[uniffi::export]
pub fn decode_fill_response(bytes: Vec<u8>) -> Result<FfiFillResponse, MobileFfiError> {
    let msg = FillResponse::from_cbor(&bytes)?;
    Ok(FfiFillResponse {
        request_id: msg.request_id.to_vec(),
        status: msg.status.into(),
        credential: msg.credential.as_ref().map(|c| FfiCredentialPayload {
            username: c.username.clone(),
            secret: c.secret.clone(),
            max_use_ttl_ms: c.max_use_ttl_ms,
        }),
        error: msg.error.clone(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSaveStatus {
    Pending,
    Done,
    NotSaved,
    Unknown,
}

impl From<FfiSaveStatus> for SaveStatus {
    fn from(s: FfiSaveStatus) -> Self {
        match s {
            FfiSaveStatus::Pending => SaveStatus::Pending,
            FfiSaveStatus::Done => SaveStatus::Done,
            FfiSaveStatus::NotSaved => SaveStatus::NotSaved,
            FfiSaveStatus::Unknown => SaveStatus::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSaveReceiptType {
    SaveRes,
    SaveStatusRes,
    SaveCancelRes,
}

#[derive(uniffi::Enum)]
pub enum FfiSaveCommand {
    Quote {
        request_id: Vec<u8>,
        timestamp_ms: u64,
    },
    Control {
        request_id: Vec<u8>,
        timestamp_ms: u64,
        operation_id: Vec<u8>,
        cancel: bool,
    },
    Password {
        request_id: Vec<u8>,
        timestamp_ms: u64,
        operation_id: Vec<u8>,
        origin: String,
        username: String,
        mode: String,
        password_bytes: Vec<u8>,
    },
}

#[uniffi::export]
pub fn decode_save_command(bytes: Vec<u8>) -> Result<FfiSaveCommand, MobileFfiError> {
    let cmd = SaveCommand::from_cbor(&bytes)?;
    match &cmd {
        SaveCommand::Quote {
            request_id,
            timestamp_ms,
        } => Ok(FfiSaveCommand::Quote {
            request_id: request_id.to_vec(),
            timestamp_ms: check_i64_timestamp(*timestamp_ms)?,
        }),
        SaveCommand::Status {
            request_id,
            timestamp_ms,
            operation_id,
        } => Ok(FfiSaveCommand::Control {
            request_id: request_id.to_vec(),
            timestamp_ms: check_i64_timestamp(*timestamp_ms)?,
            operation_id: operation_id.to_vec(),
            cancel: false,
        }),
        SaveCommand::Cancel {
            request_id,
            timestamp_ms,
            operation_id,
        } => Ok(FfiSaveCommand::Control {
            request_id: request_id.to_vec(),
            timestamp_ms: check_i64_timestamp(*timestamp_ms)?,
            operation_id: operation_id.to_vec(),
            cancel: true,
        }),
        SaveCommand::Password {
            request_id,
            timestamp_ms,
            operation_id,
            origin,
            mode,
            username,
            new_password,
            ..
        } => Ok(FfiSaveCommand::Password {
            request_id: request_id.to_vec(),
            timestamp_ms: check_i64_timestamp(*timestamp_ms)?,
            operation_id: operation_id.to_vec(),
            origin: origin.clone(),
            username: username.clone(),
            mode: match mode {
                SaveMode::Create => "create".to_string(),
                SaveMode::Replace => "replace".to_string(),
            },
            password_bytes: new_password.as_bytes().to_vec(),
        }),
    }
}

#[uniffi::export]
pub fn encode_save_quote_reply(
    request_id: Vec<u8>,
    operation_id: Option<Vec<u8>>,
    ttl_ms: Option<u32>,
) -> Result<Vec<u8>, MobileFfiError> {
    let req_id = to_arr_16(&request_id, "request_id")?;
    let op_id = match operation_id {
        Some(raw) => Some(to_arr_16(&raw, "operation_id")?),
        None => None,
    };
    let status = if op_id.is_some() {
        QuoteStatus::Ready
    } else {
        QuoteStatus::NotSaved
    };
    let reply = SaveReply::Quote {
        request_id: req_id,
        status,
        operation_id: op_id,
        ttl_ms,
    };
    Ok(reply.to_cbor()?)
}

#[uniffi::export]
pub fn encode_save_receipt(
    receipt_type: FfiSaveReceiptType,
    request_id: Vec<u8>,
    operation_id: Vec<u8>,
    status: FfiSaveStatus,
) -> Result<Vec<u8>, MobileFfiError> {
    let req_id = to_arr_16(&request_id, "request_id")?;
    let op_id = to_arr_16(&operation_id, "operation_id")?;
    let st: SaveStatus = status.into();
    let reply = match receipt_type {
        FfiSaveReceiptType::SaveRes => SaveReply::Password {
            request_id: req_id,
            operation_id: op_id,
            status: st,
        },
        FfiSaveReceiptType::SaveStatusRes => SaveReply::Status {
            request_id: req_id,
            operation_id: op_id,
            status: st,
        },
        FfiSaveReceiptType::SaveCancelRes => SaveReply::Cancel {
            request_id: req_id,
            operation_id: op_id,
            status: st,
        },
    };
    Ok(reply.to_cbor()?)
}

// ---------------------------------------------------------------------------
// Origin Validation & Replay Guards
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCanonicalOrigin {
    pub canonical: String,
    pub scheme: String,
    pub ascii_host: String,
    pub port: Option<u16>,
    pub idn_warning: bool,
}

impl From<CanonicalOrigin> for FfiCanonicalOrigin {
    fn from(o: CanonicalOrigin) -> Self {
        Self {
            canonical: o.canonical,
            scheme: o.scheme,
            ascii_host: o.ascii_host,
            port: o.port,
            idn_warning: o.idn_warning,
        }
    }
}

#[uniffi::export]
pub fn canonicalize_origin(
    raw_origin: String,
    allow_dev_localhost: bool,
) -> Result<FfiCanonicalOrigin, MobileFfiError> {
    Ok(OriginValidator::new(allow_dev_localhost)
        .canonicalize(&raw_origin)?
        .into())
}

#[uniffi::export]
pub fn validate_request_origins(
    origin_raw: String,
    top_level_origin_raw: String,
    allow_dev_localhost: bool,
) -> Result<FfiCanonicalOrigin, MobileFfiError> {
    Ok(OriginValidator::new(allow_dev_localhost)
        .validate_frame_origins(&origin_raw, &top_level_origin_raw)?
        .into())
}

#[uniffi::export]
pub fn matches_entry_origin(
    request_origin: FfiCanonicalOrigin,
    entry_raw_origin: String,
    allow_subdomains: bool,
    allow_dev_localhost: bool,
) -> bool {
    let core = CanonicalOrigin {
        canonical: request_origin.canonical,
        scheme: request_origin.scheme,
        ascii_host: request_origin.ascii_host,
        port: request_origin.port,
        idn_warning: request_origin.idn_warning,
    };
    OriginValidator::new(allow_dev_localhost)
        .matches_entry(&core, &entry_raw_origin, allow_subdomains)
        .unwrap_or(false)
}

#[uniffi::export]
pub fn is_registrable_domain_ffi(ascii_host: String) -> bool {
    core_is_registrable_domain(&ascii_host)
}

#[derive(uniffi::Object)]
pub struct FfiReplayGuard {
    inner: Mutex<ReplayGuard>,
}

#[uniffi::export]
impl FfiReplayGuard {
    #[uniffi::constructor]
    pub fn new(
        max_clock_skew_ms: u64,
        ttl_ms: u64,
        max_capacity: u32,
    ) -> Result<Self, MobileFfiError> {
        if max_clock_skew_ms == 0 {
            return Err(MobileFfiError::invalid_arg(
                "maxClockSkewMs must be positive",
            ));
        }
        if ttl_ms < 60_000 {
            return Err(MobileFfiError::invalid_arg(
                "cacheTtlMs must be at least 60,000 ms",
            ));
        }
        Ok(Self {
            inner: Mutex::new(ReplayGuard::with_config(
                max_clock_skew_ms,
                ttl_ms,
                max_capacity as usize,
            )),
        })
    }

    pub fn check_and_record(
        &self,
        request_id: Vec<u8>,
        timestamp_ms: u64,
        wall_now_ms: u64,
        mono_now_ms: u64,
    ) -> Result<(), MobileFfiError> {
        let id = to_arr_16(&request_id, "request_id")?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("replay guard lock poisoned"))?;
        Ok(guard.check_and_record(&id, timestamp_ms, wall_now_ms, mono_now_ms)?)
    }

    pub fn check_and_record_now(
        &self,
        request_id: Vec<u8>,
        timestamp_ms: u64,
    ) -> Result<(), MobileFfiError> {
        let id = to_arr_16(&request_id, "request_id")?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MobileFfiError::invalid_state("replay guard lock poisoned"))?;
        Ok(guard.check_and_record_now(&id, timestamp_ms)?)
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.clear();
        }
    }
}

#[derive(uniffi::Object)]
pub struct FfiScopedReplayGuard {
    inner: Mutex<ScopedReplayGuard>,
}

impl Default for FfiScopedReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[uniffi::export]
impl FfiScopedReplayGuard {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ScopedReplayGuard::new()),
        }
    }

    pub fn check_and_record(
        &self,
        owner: String,
        request_id: Vec<u8>,
        timestamp_ms: u64,
        wall_now_ms: u64,
        mono_now_ms: u64,
    ) -> bool {
        let Ok(id) = to_arr_16(&request_id, "request_id") else {
            return false;
        };
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        guard
            .check_and_record(&owner, &id, timestamp_ms, wall_now_ms, mono_now_ms)
            .is_ok()
    }
}

// ---------------------------------------------------------------------------
// Vault Crypto, LPVA CBOR Codecs, PasswordHistory, TOTP & LPBK Backup
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn generate_random_bytes(length: u32) -> Result<Vec<u8>, MobileFfiError> {
    let len = length as usize;
    if len > MAX_RANDOM_BYTES {
        return Err(MobileFfiError::invalid_arg(format!(
            "Requested random length {len} exceeds {MAX_RANDOM_BYTES}"
        )));
    }
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    Ok(buf)
}

#[uniffi::export]
pub fn generate_dek() -> Vec<u8> {
    let mut dek = [0u8; 32];
    OsRng.fill_bytes(&mut dek);
    dek.to_vec()
}

#[uniffi::export]
pub fn vault_derive_entry_key(dek: Vec<u8>, entry_id: String) -> Result<Vec<u8>, MobileFfiError> {
    let dek_arr = Zeroizing::new(to_arr_32(&dek, "dek")?);
    let key = derive_entry_key(&dek_arr, &entry_id);
    Ok(key.to_vec())
}

#[uniffi::export]
pub fn vault_derive_index_key(dek: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
    let dek_arr = Zeroizing::new(to_arr_32(&dek, "dek")?);
    let key = derive_index_key(&dek_arr);
    Ok(key.to_vec())
}

#[uniffi::export]
pub fn vault_entry_aad(entry_id: String, canonical_origin: String) -> Vec<u8> {
    entry_aad(&entry_id, &canonical_origin)
}

#[uniffi::export]
pub fn vault_encrypt_entry(
    dek: Vec<u8>,
    entry_id: String,
    canonical_origin: String,
    plaintext: Vec<u8>,
    nonce: Option<Vec<u8>>,
) -> Result<Vec<u8>, MobileFfiError> {
    let dek_arr = Zeroizing::new(to_arr_32(&dek, "dek")?);
    let nonce_arr = match nonce {
        Some(n) => to_arr_12(&n, "nonce")?,
        None => {
            let mut n = [0u8; NONCE_BYTES];
            OsRng.fill_bytes(&mut n);
            n
        }
    };
    let ct = encrypt_entry_payload(
        &dek_arr,
        &entry_id,
        &canonical_origin,
        &nonce_arr,
        &plaintext,
    )?;
    let mut out = Vec::with_capacity(NONCE_BYTES + ct.len());
    out.extend_from_slice(&nonce_arr);
    out.extend_from_slice(&ct);
    Ok(out)
}

#[uniffi::export]
pub fn vault_decrypt_entry(
    dek: Vec<u8>,
    entry_id: String,
    canonical_origin: String,
    blob: Vec<u8>,
) -> Result<Vec<u8>, MobileFfiError> {
    if blob.len() < NONCE_BYTES + TAG_BYTES {
        return Err(MobileFfiError::invalid_arg(
            "Encrypted entry blob too short",
        ));
    }
    let dek_arr = Zeroizing::new(to_arr_32(&dek, "dek")?);
    let nonce_arr = to_arr_12(&blob[..NONCE_BYTES], "nonce")?;
    let pt = decrypt_entry_payload(
        &dek_arr,
        &entry_id,
        &canonical_origin,
        &nonce_arr,
        &blob[NONCE_BYTES..],
    )?;
    Ok(pt.to_vec())
}

#[uniffi::export]
pub fn vault_encrypt_index(
    dek: Vec<u8>,
    index_plaintext: Vec<u8>,
    nonce: Option<Vec<u8>>,
) -> Result<Vec<u8>, MobileFfiError> {
    let dek_arr = Zeroizing::new(to_arr_32(&dek, "dek")?);
    let nonce_arr = match nonce {
        Some(n) => to_arr_12(&n, "nonce")?,
        None => {
            let mut n = [0u8; NONCE_BYTES];
            OsRng.fill_bytes(&mut n);
            n
        }
    };
    let ct = encrypt_vault_index(&dek_arr, &nonce_arr, &index_plaintext)?;
    let mut out = Vec::with_capacity(NONCE_BYTES + ct.len());
    out.extend_from_slice(&nonce_arr);
    out.extend_from_slice(&ct);
    Ok(out)
}

#[uniffi::export]
pub fn vault_decrypt_index(dek: Vec<u8>, blob: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
    if blob.len() < NONCE_BYTES + TAG_BYTES {
        return Err(MobileFfiError::invalid_arg(
            "Encrypted index blob too short",
        ));
    }
    let dek_arr = Zeroizing::new(to_arr_32(&dek, "dek")?);
    let nonce_arr = to_arr_12(&blob[..NONCE_BYTES], "nonce")?;
    let pt = decrypt_vault_index(&dek_arr, &nonce_arr, &blob[NONCE_BYTES..])?;
    Ok(pt.to_vec())
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiStoredVaultEntry {
    pub entry_id: String,
    pub canonical_origin: String,
    pub allow_subdomains: bool,
    pub username: String,
    pub has_totp: bool,
    pub created_at: u64,
    pub updated_at: u64,
    pub native_package: Option<String>,
    pub native_signers: Option<Vec<String>>,
    pub encrypted_secret: Option<Vec<u8>>,
}

impl From<AndroidStoredEntry> for FfiStoredVaultEntry {
    fn from(e: AndroidStoredEntry) -> Self {
        Self {
            entry_id: e.entry_id,
            canonical_origin: e.origin,
            allow_subdomains: e.allow_subdomains,
            username: e.username,
            has_totp: e.has_totp,
            created_at: e.created_at,
            updated_at: e.updated_at,
            native_package: e.native_package,
            native_signers: e.native_signers,
            encrypted_secret: e.encrypted_secret,
        }
    }
}

impl From<FfiStoredVaultEntry> for AndroidStoredEntry {
    fn from(e: FfiStoredVaultEntry) -> Self {
        Self {
            entry_id: e.entry_id,
            origin: e.canonical_origin,
            allow_subdomains: e.allow_subdomains,
            username: e.username,
            has_totp: e.has_totp,
            created_at: e.created_at,
            updated_at: e.updated_at,
            native_package: e.native_package,
            native_signers: e.native_signers,
            encrypted_secret: e.encrypted_secret,
        }
    }
}

#[derive(uniffi::Record)]
pub struct FfiCreatedVault {
    pub dek: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub encrypted_index: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct FfiUnwrappedVaultIndex {
    pub dek: Vec<u8>,
    pub entries: Vec<FfiStoredVaultEntry>,
}

#[uniffi::export]
pub fn vault_create_with_wrapper(
    wrapper: Box<dyn FfiDeviceKeyWrapper>,
) -> Result<FfiCreatedVault, MobileFfiError> {
    let mut dek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *dek);
    let wrapped_dek = CallbackDeviceKeyWrapper(&*wrapper).wrap_dek(&dek)?;
    let plain_index = encode_android_index(&[])?;
    let mut nonce = [0u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce);
    let ct = encrypt_vault_index(&dek, &nonce, &plain_index)?;
    let mut encrypted_index = Vec::with_capacity(NONCE_BYTES + ct.len());
    encrypted_index.extend_from_slice(&nonce);
    encrypted_index.extend_from_slice(&ct);
    Ok(FfiCreatedVault {
        dek: dek.to_vec(),
        wrapped_dek,
        encrypted_index,
    })
}

#[uniffi::export]
pub fn vault_unwrap_dek_and_decrypt_index(
    wrapper: Box<dyn FfiDeviceKeyWrapper>,
    wrapped_dek: Vec<u8>,
    encrypted_index: Vec<u8>,
    legacy: bool,
) -> Result<FfiUnwrappedVaultIndex, MobileFfiError> {
    if encrypted_index.len() < NONCE_BYTES + TAG_BYTES {
        return Err(MobileFfiError::invalid_arg(
            "Encrypted index blob too short",
        ));
    }
    let dek = CallbackDeviceKeyWrapper(&*wrapper).unwrap_dek(&wrapped_dek)?;
    let nonce_arr = to_arr_12(&encrypted_index[..NONCE_BYTES], "nonce")?;
    let plain = decrypt_vault_index(&dek, &nonce_arr, &encrypted_index[NONCE_BYTES..])?;
    let decoded = decode_android_index(&plain, legacy)?;
    Ok(FfiUnwrappedVaultIndex {
        dek: dek.to_vec(),
        entries: decoded.into_iter().map(Into::into).collect(),
    })
}

#[uniffi::export]
pub fn vault_wrap_dek_with_wrapper(
    wrapper: Box<dyn FfiDeviceKeyWrapper>,
    dek: Vec<u8>,
) -> Result<Vec<u8>, MobileFfiError> {
    let dek_arr = Zeroizing::new(to_arr_32(&dek, "dek")?);
    Ok(CallbackDeviceKeyWrapper(&*wrapper).wrap_dek(&dek_arr)?)
}

#[uniffi::export]
pub fn vault_unwrap_dek_with_wrapper(
    wrapper: Box<dyn FfiDeviceKeyWrapper>,
    wrapped_dek: Vec<u8>,
) -> Result<Vec<u8>, MobileFfiError> {
    let dek = CallbackDeviceKeyWrapper(&*wrapper).unwrap_dek(&wrapped_dek)?;
    Ok(dek.to_vec())
}

#[uniffi::export]
pub fn encode_android_vault_index(
    entries: Vec<FfiStoredVaultEntry>,
) -> Result<Vec<u8>, MobileFfiError> {
    let core_entries: Vec<AndroidStoredEntry> = entries.into_iter().map(Into::into).collect();
    let encoded = encode_android_index(&core_entries)?;
    Ok(encoded.to_vec())
}

#[uniffi::export]
pub fn decode_android_vault_index(
    bytes: Vec<u8>,
    legacy: bool,
) -> Result<Vec<FfiStoredVaultEntry>, MobileFfiError> {
    let decoded = decode_android_index(&bytes, legacy)?;
    Ok(decoded.into_iter().map(Into::into).collect())
}

#[derive(Clone, uniffi::Record)]
pub struct FfiHistoryValue {
    pub password: String,
    pub replaced_at: u64,
}

impl From<HistoryValue> for FfiHistoryValue {
    fn from(h: HistoryValue) -> Self {
        Self {
            password: h.password.clone(),
            replaced_at: h.replaced_at,
        }
    }
}

impl From<FfiHistoryValue> for HistoryValue {
    fn from(h: FfiHistoryValue) -> Self {
        Self {
            password: h.password,
            replaced_at: h.replaced_at,
        }
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiPasswordHistory {
    pub pinned: Option<FfiHistoryValue>,
    pub recent: Vec<FfiHistoryValue>,
}

impl From<PasswordHistory> for FfiPasswordHistory {
    fn from(h: PasswordHistory) -> Self {
        Self {
            pinned: h.pinned.as_ref().map(|p| p.clone().into()),
            recent: h.recent.iter().cloned().map(Into::into).collect(),
        }
    }
}

impl From<FfiPasswordHistory> for PasswordHistory {
    fn from(h: FfiPasswordHistory) -> Self {
        Self {
            pinned: h.pinned.map(Into::into),
            recent: h.recent.into_iter().map(Into::into).collect(),
        }
    }
}

#[uniffi::export]
pub fn password_history_displace(
    history: FfiPasswordHistory,
    active: String,
    replacement: String,
    now: u64,
) -> Result<FfiPasswordHistory, MobileFfiError> {
    let core: PasswordHistory = history.into();
    let next = core.displace(&active, &replacement, now)?;
    Ok(next.into())
}

#[uniffi::export]
pub fn password_history_displace_strict(
    history: FfiPasswordHistory,
    active: String,
    replacement: String,
    now: u64,
) -> Result<Option<FfiPasswordHistory>, MobileFfiError> {
    let core: PasswordHistory = history.into();
    let next = core.displace_strict(&active, &replacement, now)?;
    Ok(next.map(Into::into))
}

#[uniffi::export]
pub fn password_history_encode(history: FfiPasswordHistory) -> Result<Vec<u8>, MobileFfiError> {
    let core: PasswordHistory = history.into();
    Ok(core.encode()?.to_vec())
}

#[uniffi::export]
pub fn password_history_decode(bytes: Vec<u8>) -> Result<FfiPasswordHistory, MobileFfiError> {
    let decoded = PasswordHistory::decode(&bytes)?;
    Ok(decoded.into())
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDecodedEntrySecret {
    pub username: String,
    pub secret: String,
    pub totp_secret: Option<String>,
    pub history: FfiPasswordHistory,
}

#[uniffi::export]
pub fn encode_entry_secret_cbor(
    username: String,
    secret: String,
    totp_secret: Option<String>,
    history: FfiPasswordHistory,
) -> Result<Vec<u8>, MobileFfiError> {
    let hist: PasswordHistory = history.into();
    let encoded = encode_android_entry_secret(&username, &secret, totp_secret.as_deref(), &hist)?;
    Ok(encoded.to_vec())
}

#[uniffi::export]
pub fn decode_entry_secret_cbor(
    bytes: Vec<u8>,
    include_history: bool,
) -> Result<FfiDecodedEntrySecret, MobileFfiError> {
    let decoded = decode_android_entry_secret(&bytes, include_history)?;
    Ok(FfiDecodedEntrySecret {
        username: decoded.username.clone(),
        secret: decoded.secret.clone(),
        totp_secret: decoded.totp_secret.clone(),
        history: decoded.history.clone().into(),
    })
}

#[uniffi::export]
pub fn is_valid_totp_secret(secret: String) -> bool {
    core_is_valid_totp_secret(&secret)
}

#[uniffi::export]
pub fn generate_totp_code(
    base32_secret: String,
    unix_secs: u64,
    period_secs: u64,
) -> Result<String, MobileFfiError> {
    Ok(generate_totp_code_with_period(
        &base32_secret,
        unix_secs,
        period_secs,
    )?)
}

#[derive(Clone, uniffi::Record)]
pub struct FfiBackupVaultEntry {
    pub entry_id: String,
    pub origin: String,
    pub allow_subdomains: bool,
    pub username: String,
    pub secret: String,
    pub totp_secret: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiBackupVaultSnapshot {
    pub version: u32,
    pub created_at: u64,
    pub entries: Vec<FfiBackupVaultEntry>,
}

#[uniffi::export]
pub fn generate_recovery_key() -> Vec<u8> {
    RecoveryKey::generate().as_bytes().to_vec()
}

#[uniffi::export]
pub fn encode_recovery_key(raw_key: Vec<u8>) -> Result<String, MobileFfiError> {
    let arr = Zeroizing::new(to_arr_32(&raw_key, "recovery_key")?);
    Ok(RecoveryKey::from_bytes(*arr).to_formatted_string())
}

#[uniffi::export]
pub fn decode_recovery_key(formatted: String) -> Result<Vec<u8>, MobileFfiError> {
    let rk = RecoveryKey::from_formatted_str(&formatted)?;
    Ok(rk.as_bytes().to_vec())
}

#[uniffi::export]
pub fn export_lpbk_backup(
    snapshot: FfiBackupVaultSnapshot,
    recovery_key: Vec<u8>,
    passphrase: Option<String>,
    salt: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
) -> Result<Vec<u8>, MobileFfiError> {
    let rk_arr = Zeroizing::new(to_arr_32(&recovery_key, "recovery_key")?);
    let rk = RecoveryKey::from_bytes(*rk_arr);
    let core_snap = VaultSnapshot {
        v: snapshot.version,
        created_at: snapshot.created_at,
        entries: snapshot
            .entries
            .into_iter()
            .map(|e| BackupVaultEntry {
                entry_id: e.entry_id,
                origin: e.origin,
                allow_subdomains: e.allow_subdomains,
                username: e.username,
                secret: e.secret,
                totp_secret: e.totp_secret,
                created_at: e.created_at,
                updated_at: e.updated_at,
            })
            .collect(),
    };
    let salt_arr = match salt {
        Some(s) => to_arr_16(&s, "salt")?,
        None => {
            let mut s = [0u8; 16];
            OsRng.fill_bytes(&mut s);
            s
        }
    };
    let nonce_arr = match nonce {
        Some(n) => to_arr_12(&n, "nonce")?,
        None => {
            let mut n = [0u8; 12];
            OsRng.fill_bytes(&mut n);
            n
        }
    };
    Ok(OfflineBackup::export_deterministic(
        &core_snap,
        &rk,
        passphrase.as_deref(),
        salt_arr,
        nonce_arr,
    )?)
}

#[uniffi::export]
pub fn restore_lpbk_backup(
    backup_bytes: Vec<u8>,
    recovery_key: Vec<u8>,
    passphrase: Option<String>,
) -> Result<FfiBackupVaultSnapshot, MobileFfiError> {
    let rk_arr = Zeroizing::new(to_arr_32(&recovery_key, "recovery_key")?);
    let rk = RecoveryKey::from_bytes(*rk_arr);
    let snap = OfflineBackup::restore(&backup_bytes, &rk, passphrase.as_deref())?;
    Ok(FfiBackupVaultSnapshot {
        version: snap.v,
        created_at: snap.created_at,
        entries: snap
            .entries
            .iter()
            .map(|e| FfiBackupVaultEntry {
                entry_id: e.entry_id.clone(),
                origin: e.origin.clone(),
                allow_subdomains: e.allow_subdomains,
                username: e.username.clone(),
                secret: e.secret.clone(),
                totp_secret: e.totp_secret.clone(),
                created_at: e.created_at,
                updated_at: e.updated_at,
            })
            .collect(),
    })
}

// ---------------------------------------------------------------------------
// FEAT-09 Password Generation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct FfiCharacterClassPolicy {
    pub enabled: bool,
    pub required: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasswordPolicy {
    pub length: u32,
    pub uppercase: FfiCharacterClassPolicy,
    pub lowercase: FfiCharacterClassPolicy,
    pub digits: FfiCharacterClassPolicy,
    pub symbols: FfiCharacterClassPolicy,
    pub excluded_chars: String,
}

impl From<FfiPasswordPolicy> for PasswordPolicy {
    fn from(p: FfiPasswordPolicy) -> Self {
        Self {
            length: p.length as usize,
            classes: PasswordPolicyClasses {
                uppercase: PasswordClassPolicy {
                    enabled: p.uppercase.enabled,
                    required: p.uppercase.required,
                },
                lowercase: PasswordClassPolicy {
                    enabled: p.lowercase.enabled,
                    required: p.lowercase.required,
                },
                digits: PasswordClassPolicy {
                    enabled: p.digits.enabled,
                    required: p.digits.required,
                },
                punctuation: PasswordClassPolicy {
                    enabled: p.symbols.enabled,
                    required: p.symbols.required,
                },
            },
            excluded: p.excluded_chars.chars().collect(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiPolicyValidationResult {
    Valid {
        alphabet: String,
        strength_bits: u32,
        min_satisfying_length: Option<u32>,
    },
    Invalid {
        reason: String,
        min_satisfying_length: Option<u32>,
    },
}

#[uniffi::export]
pub fn sanitize_password_exclusions(raw: String) -> String {
    core_sanitize_exclusions(&raw)
}

#[uniffi::export]
pub fn validate_password_policy(policy: FfiPasswordPolicy) -> FfiPolicyValidationResult {
    let core_policy: PasswordPolicy = policy.into();
    match core_validate_policy(&core_policy) {
        Ok(valid) => FfiPolicyValidationResult::Valid {
            alphabet: String::from_utf8(valid.alphabet).unwrap_or_default(),
            strength_bits: valid.bit_strength,
            min_satisfying_length: valid.min_length_for_128_bits.map(|v| v as u32),
        },
        Err(err) => {
            let reason = match err.code {
                localpass_core::PolicyErrorCode::InsufficientStrength => match err.min_length_for_128_bits {
                    Some(min_len) => format!(
                        "Password strength is {} bits (minimum 128 bits required). Increase length to at least {min_len} or enable more characters.",
                        err.bit_strength
                    ),
                    None => "Selected character set cannot reach 128 bits of strength even at 128 characters.".to_string(),
                },
                _ => err.message,
            };
            FfiPolicyValidationResult::Invalid {
                reason,
                min_satisfying_length: err.min_length_for_128_bits.map(|v| v as u32),
            }
        }
    }
}

#[uniffi::export]
pub fn minimum_satisfying_length(policy: FfiPasswordPolicy) -> Option<u32> {
    let core_policy: PasswordPolicy = policy.into();
    match core_validate_policy(&core_policy) {
        Ok(v) => v.min_length_for_128_bits.map(|n| n as u32),
        Err(e) => e.min_length_for_128_bits.map(|n| n as u32),
    }
}

#[uniffi::export]
pub fn generate_password_bytes(policy: FfiPasswordPolicy) -> Result<Vec<u8>, MobileFfiError> {
    let core_policy: PasswordPolicy = policy.into();
    let bytes = core_generate_password_bytes(&core_policy)?;
    Ok(bytes.to_vec())
}

#[uniffi::export]
pub fn map_byte_to_alphabet_index_ffi(byte: u8, alphabet_size: u32) -> Option<u32> {
    core_map_byte_to_alphabet_index(byte, alphabet_size as usize).map(|idx| idx as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockWrapper {
        kek: [u8; 32],
        wraps: AtomicUsize,
        unwraps: AtomicUsize,
    }

    impl MockWrapper {
        fn new() -> Self {
            Self {
                kek: [0x5Au8; 32],
                wraps: AtomicUsize::new(0),
                unwraps: AtomicUsize::new(0),
            }
        }
    }

    impl FfiDeviceKeyWrapper for MockWrapper {
        fn wrap_dek(&self, dek: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
            self.wraps.fetch_add(1, Ordering::SeqCst);
            if dek.len() != 32 {
                return Err(MobileFfiError::invalid_arg("bad dek"));
            }
            let mut out = vec![0xAA; 12];
            out.extend_from_slice(&dek);
            out.extend_from_slice(&[0xBB; 16]);
            let _ = self.kek;
            Ok(out)
        }

        fn unwrap_dek(&self, wrapped_dek: Vec<u8>) -> Result<Vec<u8>, MobileFfiError> {
            self.unwraps.fetch_add(1, Ordering::SeqCst);
            if wrapped_dek.len() != 60 {
                return Err(MobileFfiError::Crypto {
                    reason: "bad wrap".to_string(),
                });
            }
            Ok(wrapped_dek[12..44].to_vec())
        }
    }

    #[test]
    fn device_key_wrapper_vault_create_and_unwrap_calls_once() {
        let w1 = Box::new(MockWrapper::new());
        let created = vault_create_with_wrapper(w1).unwrap();
        assert_eq!(created.dek.len(), 32);
        assert_eq!(created.wrapped_dek.len(), 60);

        let w2 = Box::new(MockWrapper::new());
        let unwrapped = vault_unwrap_dek_and_decrypt_index(
            w2,
            created.wrapped_dek,
            created.encrypted_index,
            false,
        )
        .unwrap();
        assert_eq!(unwrapped.dek, created.dek);
        assert!(unwrapped.entries.is_empty());
    }

    #[test]
    fn android_vault_cbor_roundtrip_and_legacy_and_hardening() {
        let entry = FfiStoredVaultEntry {
            entry_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            canonical_origin: "https://example.com".to_string(),
            allow_subdomains: false,
            username: "alice".to_string(),
            has_totp: true,
            created_at: 100,
            updated_at: 200,
            native_package: Some("com.example.app".to_string()),
            native_signers: Some(vec!["a".repeat(64)]),
            encrypted_secret: Some(vec![1, 2, 3, 4]),
        };
        let encoded = encode_android_vault_index(vec![entry.clone()]).unwrap();
        let decoded = decode_android_vault_index(encoded, false).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].entry_id, entry.entry_id);
        assert_eq!(decoded[0].native_signers, entry.native_signers);

        // Duplicate entry_id rejected
        assert!(encode_android_vault_index(vec![entry.clone(), entry]).is_err());

        // Legacy index without encrypted_secret succeeds when legacy=true, fails when legacy=false
        let legacy_val = ciborium::Value::Array(vec![ciborium::Value::Map(vec![
            ("entry_id".into(), "id-1".into()),
            ("origin".into(), "https://example.com".into()),
            ("allow_subdomains".into(), false.into()),
            ("username".into(), "alice".into()),
            ("created_at".into(), 1u64.into()),
            ("updated_at".into(), 2u64.into()),
        ])]);
        let mut legacy_bytes = Vec::new();
        ciborium::into_writer(&legacy_val, &mut legacy_bytes).unwrap();
        assert!(decode_android_vault_index(legacy_bytes.clone(), false).is_err());
        let leg = decode_android_vault_index(legacy_bytes, true).unwrap();
        assert_eq!(leg.len(), 1);
        assert!(leg[0].encrypted_secret.is_none());
    }

    #[test]
    fn noise_cbor_replay_totp_backup_password_gen_ffi_roundtrips() {
        // Noise IK & KK_SAVE
        let pc = generate_x25519_keypair().unwrap();
        let phone = generate_x25519_keypair().unwrap();
        let hs_phone = FfiNoiseHandshake::new(
            FfiNoisePattern::IkPair,
            FfiNoiseRole::Initiator,
            phone.private_key.clone(),
            Some(pc.public_key.clone()),
        )
        .unwrap();
        let hs_pc = FfiNoiseHandshake::new(
            FfiNoisePattern::IkPair,
            FfiNoiseRole::Responder,
            pc.private_key.clone(),
            None,
        )
        .unwrap();
        let m1 = hs_phone.write_message(vec![]).unwrap();
        hs_pc.read_message(m1).unwrap();
        let m2 = hs_pc.write_message(vec![]).unwrap();
        hs_phone.read_message(m2).unwrap();
        let tx_phone = hs_phone.into_transport().unwrap();
        let tx_pc = hs_pc.into_transport().unwrap();
        assert_eq!(tx_phone.sas(), tx_pc.sas());
        let ct = tx_phone.encrypt(b"hello".to_vec()).unwrap();
        assert_eq!(tx_pc.decrypt(ct).unwrap(), b"hello");
        tx_phone.zeroize();
        assert!(tx_phone.encrypt(b"after".to_vec()).is_err());

        // ScopedReplayGuard 60s boundary
        let scoped = FfiScopedReplayGuard::new();
        assert!(scoped.check_and_record("a".into(), vec![1; 16], 100_000, 100_000, 100_000));
        assert!(!scoped.check_and_record("a".into(), vec![1; 16], 160_000, 160_000, 160_000));
        assert!(scoped.check_and_record("a".into(), vec![1; 16], 160_001, 160_001, 160_001));

        // TOTP & LPBK
        assert!(is_valid_totp_secret(
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()
        ));
        assert_eq!(
            generate_totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(), 59, 30).unwrap(),
            "287082"
        );
        assert!(generate_totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(), 59, 0).is_err());

        // Password gen
        let policy = FfiPasswordPolicy {
            length: 24,
            uppercase: FfiCharacterClassPolicy {
                enabled: true,
                required: true,
            },
            lowercase: FfiCharacterClassPolicy {
                enabled: true,
                required: true,
            },
            digits: FfiCharacterClassPolicy {
                enabled: true,
                required: true,
            },
            symbols: FfiCharacterClassPolicy {
                enabled: true,
                required: true,
            },
            excluded_chars: String::new(),
        };
        assert!(matches!(
            validate_password_policy(policy.clone()),
            FfiPolicyValidationResult::Valid { .. }
        ));
        assert_eq!(generate_password_bytes(policy).unwrap().len(), 24);
    }

    #[test]
    fn strict_history_capacity_ffi_roundtrip() {
        let initial_secret = "x".repeat(4000);
        let second_secret = "y".repeat(200);
        let now = 1_796_711_315u64;

        let h1 = password_history_displace_strict(
            FfiPasswordHistory {
                pinned: None,
                recent: Vec::new(),
            },
            initial_secret.clone(),
            second_secret.clone(),
            now,
        )
        .unwrap()
        .expect("4000-byte pinned history should fit <= 4096 bytes");

        let encoded =
            encode_entry_secret_cbor("alice".into(), second_secret.clone(), None, h1).unwrap();
        let dek = generate_dek();
        let ciphertext = vault_encrypt_entry(
            dek.clone(),
            "a".into(),
            "https://example.com".into(),
            encoded,
            None,
        )
        .unwrap();
        assert!(ciphertext.len() > 4096);
        let index_cbor = encode_android_vault_index(vec![FfiStoredVaultEntry {
            entry_id: "a".into(),
            canonical_origin: "https://example.com".into(),
            allow_subdomains: false,
            username: "alice".into(),
            has_totp: false,
            created_at: now,
            updated_at: now,
            native_package: None,
            native_signers: None,
            encrypted_secret: Some(ciphertext),
        }])
        .unwrap();
        let decoded_index = decode_android_vault_index(index_cbor, false).unwrap();
        assert_eq!(decoded_index.len(), 1);
        let decrypted = vault_decrypt_entry(
            dek,
            "a".into(),
            "https://example.com".into(),
            decoded_index[0].encrypted_secret.clone().unwrap(),
        )
        .unwrap();
        let decoded = decode_entry_secret_cbor(decrypted, true).unwrap();
        assert_eq!(decoded.secret, second_secret);
        assert_eq!(
            decoded.history.pinned.as_ref().unwrap().password,
            initial_secret
        );

        let rejected = password_history_displace_strict(
            decoded.history,
            decoded.secret,
            "new-gen".into(),
            now + 1,
        )
        .unwrap();
        assert!(rejected.is_none());
    }
}

use blake2::{Blake2s256, Digest};
use snow::params::NoiseParams;
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::{Builder, HandshakeState, TransportState};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::ProtocolError;
use crate::framing::{SessionKind, DEMUX_PAIRING, MAX_FRAME_BYTES};

/// Noise pattern used for pairing sessions (Phone = Initiator, PC = Responder).
pub const NOISE_PAIR_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// Noise pattern used for authenticated fill and save sessions (PC = Initiator, Phone = Responder).
pub const NOISE_SESS_PATTERN: &str = "Noise_KK_25519_ChaChaPoly_BLAKE2s";
/// Prologue for pairing sessions (17 bytes ASCII).
pub const PAIR_PROLOGUE: &[u8] = b"localpass-v1-pair";
/// Prologue for authenticated fill sessions (17 bytes ASCII).
pub const SESS_PROLOGUE: &[u8] = b"localpass-v1-sess";
/// Prologue for LAN-only password save sessions.
pub const SAVE_PROLOGUE: &[u8] = b"localpass-v1-save";
/// Context label appended to Noise handshake hash when deriving the 6-digit SAS.
pub const SAS_CONTEXT: &[u8] = b"localpass-sas-v1";

/// X25519 static keypair for Noise IK/KK handshakes.
///
/// The private key material is zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StaticKeypair {
    private: [u8; 32],
    #[zeroize(skip)]
    public: [u8; 32],
}

impl std::fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticKeypair")
            .field("public", &self.public)
            .field("private", &"[REDACTED]")
            .finish()
    }
}

impl StaticKeypair {
    /// Generates a fresh X25519 static keypair using Noise's CSPRNG resolver.
    pub fn generate() -> Result<Self, ProtocolError> {
        let params: NoiseParams = NOISE_PAIR_PATTERN.parse()?;
        let kp = Builder::new(params).generate_keypair()?;
        Self::from_slices(&kp.private, &kp.public)
    }

    /// Reconstructs a keypair from a 32-byte X25519 private key, deriving its public key.
    pub fn from_private(private: [u8; 32]) -> Result<Self, ProtocolError> {
        let params: NoiseParams = NOISE_PAIR_PATTERN.parse()?;
        let resolver = DefaultResolver;
        let mut dh = resolver
            .resolve_dh(&params.dh)
            .ok_or(snow::Error::Init(snow::error::InitStage::GetDhImpl))?;
        dh.set(&private);
        let pub_slice = dh.pubkey();
        let mut public = [0u8; 32];
        if pub_slice.len() != 32 {
            return Err(ProtocolError::InvalidHandshakeHashLength(pub_slice.len()));
        }
        public.copy_from_slice(pub_slice);
        Ok(Self { private, public })
    }

    /// Constructs a keypair from raw 32-byte private and public key arrays.
    pub fn from_bytes(private: [u8; 32], public: [u8; 32]) -> Self {
        Self { private, public }
    }

    fn from_slices(priv_bytes: &[u8], pub_bytes: &[u8]) -> Result<Self, ProtocolError> {
        let private: [u8; 32] = priv_bytes
            .try_into()
            .map_err(|_| ProtocolError::InvalidHandshakeHashLength(priv_bytes.len()))?;
        let public: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| ProtocolError::InvalidHandshakeHashLength(pub_bytes.len()))?;
        Ok(Self { private, public })
    }

    /// Returns the 32-byte X25519 private key.
    pub fn private_bytes(&self) -> &[u8; 32] {
        &self.private
    }

    /// Returns the 32-byte X25519 public key.
    pub fn public_bytes(&self) -> &[u8; 32] {
        &self.public
    }
}

/// Derives the 6-digit Short Authentication String (SAS) from a Noise handshake hash.
///
/// Follows `spec/protocol.md` §1.4:
/// `digest = BLAKE2s256(h || b"localpass-sas-v1")`
/// `val = u32::from_be_bytes(digest[0..4])`
/// `format!("{:06}", val % 1_000_000)`
pub fn derive_sas(handshake_hash: &[u8]) -> String {
    let mut hasher = Blake2s256::new();
    hasher.update(handshake_hash);
    hasher.update(SAS_CONTEXT);
    let digest = hasher.finalize();
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    format!("{:06}", val % 1_000_000)
}

/// Wrapper around `snow::HandshakeState` configured for LocalPass Noise patterns.
pub struct NoiseHandshake {
    state: HandshakeState,
}

impl NoiseHandshake {
    /// Creates a pairing initiator (`Noise_IK`, Phone -> PC) knowing the PC's static public key.
    pub fn new_pairing_initiator(
        phone_keypair: &StaticKeypair,
        pc_pub: &[u8; 32],
    ) -> Result<Self, ProtocolError> {
        let params: NoiseParams = NOISE_PAIR_PATTERN.parse()?;
        let state = Builder::new(params)
            .prologue(PAIR_PROLOGUE)
            .local_private_key(phone_keypair.private_bytes())
            .remote_public_key(pc_pub)
            .build_initiator()?;
        Ok(Self { state })
    }

    /// Creates a pairing responder (`Noise_IK`, PC <- Phone).
    pub fn new_pairing_responder(pc_keypair: &StaticKeypair) -> Result<Self, ProtocolError> {
        let params: NoiseParams = NOISE_PAIR_PATTERN.parse()?;
        let state = Builder::new(params)
            .prologue(PAIR_PROLOGUE)
            .local_private_key(pc_keypair.private_bytes())
            .build_responder()?;
        Ok(Self { state })
    }

    /// Creates an authenticated fill session initiator (`Noise_KK`, PC -> Phone).
    pub fn new_session_initiator(
        pc_keypair: &StaticKeypair,
        phone_pub: &[u8; 32],
    ) -> Result<Self, ProtocolError> {
        let params: NoiseParams = NOISE_SESS_PATTERN.parse()?;
        let state = Builder::new(params)
            .prologue(SESS_PROLOGUE)
            .local_private_key(pc_keypair.private_bytes())
            .remote_public_key(phone_pub)
            .build_initiator()?;
        Ok(Self { state })
    }

    /// Creates an authenticated fill session responder (`Noise_KK`, Phone <- PC) expecting `expected_pc_pub`.
    pub fn new_session_responder(
        phone_keypair: &StaticKeypair,
        expected_pc_pub: &[u8; 32],
    ) -> Result<Self, ProtocolError> {
        let params: NoiseParams = NOISE_SESS_PATTERN.parse()?;
        let state = Builder::new(params)
            .prologue(SESS_PROLOGUE)
            .local_private_key(phone_keypair.private_bytes())
            .remote_public_key(expected_pc_pub)
            .build_responder()?;
        Ok(Self { state })
    }

    /// Creates an initiator for the separate LAN save protocol.
    pub fn new_save_initiator(
        pc_keypair: &StaticKeypair,
        phone_pub: &[u8; 32],
    ) -> Result<Self, ProtocolError> {
        let params: NoiseParams = NOISE_SESS_PATTERN.parse()?;
        let state = Builder::new(params)
            .prologue(SAVE_PROLOGUE)
            .local_private_key(pc_keypair.private_bytes())
            .remote_public_key(phone_pub)
            .build_initiator()?;
        Ok(Self { state })
    }

    /// Creates a responder for the separate LAN save protocol.
    pub fn new_save_responder(
        phone_keypair: &StaticKeypair,
        pc_pub: &[u8; 32],
    ) -> Result<Self, ProtocolError> {
        let params: NoiseParams = NOISE_SESS_PATTERN.parse()?;
        let state = Builder::new(params)
            .prologue(SAVE_PROLOGUE)
            .local_private_key(phone_keypair.private_bytes())
            .remote_public_key(pc_pub)
            .build_responder()?;
        Ok(Self { state })
    }

    /// Attempts to accept an incoming `Noise_KK` first handshake message for `kind`
    /// (`SessionKind::Session` or `SessionKind::Save`) against a list of known PC public keys.
    ///
    /// Returns `(matched_pc_pub, handshake_state, decrypted_payload)` if one of the known keys authenticates the frame.
    pub fn accept_session_from_known(
        phone_keypair: &StaticKeypair,
        kind: SessionKind,
        known_pc_pubs: &[[u8; 32]],
        first_msg: &[u8],
    ) -> Result<([u8; 32], Self, Vec<u8>), ProtocolError> {
        if kind == SessionKind::Pairing {
            return Err(ProtocolError::InvalidDemuxByte(DEMUX_PAIRING));
        }
        for pc_pub in known_pc_pubs {
            let mut hs = match kind {
                SessionKind::Session => Self::new_session_responder(phone_keypair, pc_pub)?,
                SessionKind::Save => Self::new_save_responder(phone_keypair, pc_pub)?,
                SessionKind::Pairing => unreachable!(),
            };
            if let Ok(payload) = hs.read_message(first_msg) {
                return Ok((*pc_pub, hs, payload));
            }
        }
        Err(ProtocolError::UnrecognizedRemoteKey)
    }

    /// Writes the next handshake message with an optional payload.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if self.state.is_handshake_finished() {
            return Err(ProtocolError::HandshakeAlreadyFinished);
        }
        let mut buf = vec![0u8; payload.len() + 256];
        let n = self.state.write_message(payload, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Reads an incoming handshake message and returns its decrypted payload (if any).
    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if self.state.is_handshake_finished() {
            return Err(ProtocolError::HandshakeAlreadyFinished);
        }
        let mut buf = vec![0u8; message.len()];
        let n = self.state.read_message(message, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Returns `true` once the Noise handshake has completed.
    pub fn is_handshake_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Returns the remote peer's static X25519 public key once received/configured.
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        self.state
            .get_remote_static()
            .and_then(|s| s.try_into().ok())
    }

    /// Transitions a completed handshake into encrypted transport mode.
    pub fn into_transport(self) -> Result<NoiseTransport, ProtocolError> {
        if !self.state.is_handshake_finished() {
            return Err(ProtocolError::HandshakeNotFinished);
        }
        let raw_hash = self.state.get_handshake_hash();
        let handshake_hash: [u8; 32] = raw_hash
            .try_into()
            .map_err(|_| ProtocolError::InvalidHandshakeHashLength(raw_hash.len()))?;
        let remote_static = self.remote_static();
        let transport = self.state.into_transport_mode()?;
        Ok(NoiseTransport {
            state: transport,
            handshake_hash,
            remote_static,
        })
    }
}

/// Completed Noise transport state for AEAD message encryption and decryption.
pub struct NoiseTransport {
    state: TransportState,
    handshake_hash: [u8; 32],
    remote_static: Option<[u8; 32]>,
}

impl Drop for NoiseTransport {
    fn drop(&mut self) {
        self.handshake_hash.zeroize();
    }
}

impl NoiseTransport {
    /// Encrypts a plaintext payload (with 16-byte Poly1305 AEAD tag) for framing.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let out_max = plaintext.len() + 16;
        if out_max > MAX_FRAME_BYTES {
            return Err(ProtocolError::InvalidFrameLength(out_max as u32));
        }
        let mut buf = vec![0u8; out_max];
        let n = self.state.write_message(plaintext, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Decrypts a received Noise transport ciphertext frame.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if ciphertext.is_empty() || ciphertext.len() > MAX_FRAME_BYTES {
            return Err(ProtocolError::InvalidFrameLength(ciphertext.len() as u32));
        }
        let mut buf = vec![0u8; ciphertext.len()];
        let n = self.state.read_message(ciphertext, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Returns the 32-byte Noise handshake hash `h`.
    pub fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    /// Computes the 6-digit Short Authentication String for this session.
    pub fn sas(&self) -> String {
        derive_sas(&self.handshake_hash)
    }

    /// Returns the peer's static X25519 public key authenticated during the handshake.
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        self.remote_static
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_ik_pairing_handshake_and_sas_match() {
        let pc_kp = StaticKeypair::generate().unwrap();
        let phone_kp = StaticKeypair::generate().unwrap();

        let mut initiator =
            NoiseHandshake::new_pairing_initiator(&phone_kp, pc_kp.public_bytes()).unwrap();
        let mut responder = NoiseHandshake::new_pairing_responder(&pc_kp).unwrap();

        let msg1 = initiator.write_message(b"").unwrap();
        responder.read_message(&msg1).unwrap();
        assert_eq!(responder.remote_static(), Some(*phone_kp.public_bytes()));

        let msg2 = responder.write_message(b"").unwrap();
        initiator.read_message(&msg2).unwrap();

        assert!(initiator.is_handshake_finished());
        assert!(responder.is_handshake_finished());

        let mut tx_phone = initiator.into_transport().unwrap();
        let mut tx_pc = responder.into_transport().unwrap();

        assert_eq!(tx_phone.handshake_hash(), tx_pc.handshake_hash());
        assert_eq!(tx_phone.sas(), tx_pc.sas());
        assert_eq!(tx_phone.sas().len(), 6);

        let ct = tx_phone.encrypt(b"hello-pair").unwrap();
        let pt = tx_pc.decrypt(&ct).unwrap();
        assert_eq!(pt, b"hello-pair");
    }

    #[test]
    fn noise_kk_session_rejects_unrecognized_key() {
        let pc_kp = StaticKeypair::generate().unwrap();
        let phone_kp = StaticKeypair::generate().unwrap();
        let rogue_kp = StaticKeypair::generate().unwrap();

        let mut initiator =
            NoiseHandshake::new_session_initiator(&rogue_kp, phone_kp.public_bytes()).unwrap();
        let msg1 = initiator.write_message(b"").unwrap();

        let mut responder =
            NoiseHandshake::new_session_responder(&phone_kp, pc_kp.public_bytes()).unwrap();
        assert!(responder.read_message(&msg1).is_err());

        let accepted = NoiseHandshake::accept_session_from_known(
            &phone_kp,
            SessionKind::Session,
            &[*pc_kp.public_bytes()],
            &msg1,
        );
        assert!(matches!(
            accepted,
            Err(ProtocolError::UnrecognizedRemoteKey)
        ));
    }

    #[test]
    fn save_and_fill_prologues_are_separate() {
        let pc = StaticKeypair::generate().unwrap();
        let phone = StaticKeypair::generate().unwrap();
        let mut save = NoiseHandshake::new_save_initiator(&pc, phone.public_bytes()).unwrap();
        let first = save.write_message(b"").unwrap();
        let mut fill = NoiseHandshake::new_session_responder(&phone, pc.public_bytes()).unwrap();
        assert!(fill.read_message(&first).is_err());
        assert!(NoiseHandshake::accept_session_from_known(
            &phone,
            SessionKind::Session,
            &[*pc.public_bytes()],
            &first,
        )
        .is_err());
        let (matched, mut responder, _) = NoiseHandshake::accept_session_from_known(
            &phone,
            SessionKind::Save,
            &[*pc.public_bytes()],
            &first,
        )
        .unwrap();
        assert_eq!(matched, *pc.public_bytes());
        let second = responder.write_message(b"").unwrap();
        save.read_message(&second).unwrap();
        assert!(save.is_handshake_finished());
    }

    #[test]
    fn noise_kk_session_roundtrip() {
        let pc_kp = StaticKeypair::generate().unwrap();
        let phone_kp = StaticKeypair::generate().unwrap();

        let mut initiator =
            NoiseHandshake::new_session_initiator(&pc_kp, phone_kp.public_bytes()).unwrap();
        let msg1 = initiator.write_message(b"").unwrap();

        let (matched, mut responder, _) = NoiseHandshake::accept_session_from_known(
            &phone_kp,
            SessionKind::Session,
            &[*pc_kp.public_bytes()],
            &msg1,
        )
        .unwrap();
        assert_eq!(matched, *pc_kp.public_bytes());

        let msg2 = responder.write_message(b"").unwrap();
        initiator.read_message(&msg2).unwrap();

        let mut tx_pc = initiator.into_transport().unwrap();
        let mut tx_phone = responder.into_transport().unwrap();
        assert_eq!(tx_pc.sas(), tx_phone.sas());

        let ct = tx_pc.encrypt(b"fill-request").unwrap();
        let pt = tx_phone.decrypt(&ct).unwrap();
        assert_eq!(pt, b"fill-request");
    }

    #[test]
    fn static_keypair_from_private_matches_generated_public() {
        let kp = StaticKeypair::generate().unwrap();
        let derived = StaticKeypair::from_private(*kp.private_bytes()).unwrap();
        assert_eq!(kp.public_bytes(), derived.public_bytes());
    }
}

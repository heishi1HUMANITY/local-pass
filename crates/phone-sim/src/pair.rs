use localpass_core::{
    PairingConfirmation, PairingQrPayload, PairingReady, PairingRequest, PairingResponse,
    ProtocolError,
};
use localpass_transport::{
    open_pairing_session, parse_local_endpoint, DEFAULT_CONNECT_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT,
    MAX_MDNS_CANDIDATES,
};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

use crate::error::PhoneError;
use crate::state::PhoneState;

pub const MAX_QR_INPUT_BYTES: usize = 16 * 1024;
pub const MAX_PAIRING_QR_TTL_SECS: u64 = 120;

#[derive(Debug, Clone)]
pub struct PairResult {
    pub pc_id: String,
    pub pc_name: String,
    pub sas: String,
    pub endpoint: String,
}

pub fn read_bounded_qr_from_reader<R: Read>(
    reader: &mut R,
) -> Result<Zeroizing<String>, PhoneError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_QR_INPUT_BYTES));
    let mut chunk = Zeroizing::new([0u8; 1024]);
    loop {
        match reader.read(&mut *chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > MAX_QR_INPUT_BYTES {
                    return Err(PhoneError::InvalidQrInput(format!(
                        "QR JSON exceeds {MAX_QR_INPUT_BYTES} bytes"
                    )));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(PhoneError::Io(e)),
        }
    }
    let text = Zeroizing::new(String::from_utf8(std::mem::take(&mut *buf)).map_err(|e| {
        let mut bad = e.into_bytes();
        bad.zeroize();
        PhoneError::InvalidQrInput("QR JSON must be valid UTF-8".into())
    })?);
    let stripped = text.trim_start_matches('\u{FEFF}');
    if stripped.trim().is_empty() {
        return Err(PhoneError::InvalidQrInput("empty QR JSON input".into()));
    }
    if stripped.len() != text.len() {
        Ok(Zeroizing::new(stripped.to_string()))
    } else {
        Ok(text)
    }
}

pub fn load_qr_json(qr_json_or_file: &str) -> Result<Zeroizing<String>, PhoneError> {
    let trimmed = qr_json_or_file.trim_start_matches('\u{FEFF}').trim();
    if trimmed.starts_with('{') {
        if trimmed.len() > MAX_QR_INPUT_BYTES {
            return Err(PhoneError::InvalidQrInput(format!(
                "QR JSON exceeds {MAX_QR_INPUT_BYTES} bytes"
            )));
        }
        return Ok(Zeroizing::new(trimmed.to_string()));
    }
    if trimmed.is_empty() || trimmed.len() > MAX_QR_INPUT_BYTES {
        return Err(PhoneError::InvalidQrInput(
            "QR input is neither valid JSON nor an accessible file".into(),
        ));
    }
    let path = Path::new(trimmed);
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(PhoneError::InvalidQrInput(
                "QR input is neither valid JSON nor an accessible file".into(),
            ));
        }
        Err(err)
            if err.kind() == std::io::ErrorKind::PermissionDenied
                && fs::metadata(path).is_ok_and(|meta| meta.is_dir()) =>
        {
            return Err(PhoneError::InvalidQrInput(
                "QR input path is a directory".into(),
            ));
        }
        Err(err) => return Err(PhoneError::Io(err)),
    };
    if file.metadata().is_ok_and(|meta| meta.is_dir()) {
        return Err(PhoneError::InvalidQrInput(
            "QR input path is a directory".into(),
        ));
    }
    read_bounded_qr_from_reader(&mut file)
}

fn collect_pairing_candidates(
    endpoints: &[String],
    endpoint_override: Option<&str>,
) -> Result<Vec<SocketAddr>, PhoneError> {
    let mut candidates: Vec<SocketAddr> = Vec::new();
    let mut seen = HashSet::new();
    if let Some(override_ep) = endpoint_override {
        let addr = parse_local_endpoint(override_ep).ok_or_else(|| {
            PhoneError::InvalidQrInput(
                "pairing endpoint must be a local IP address and port".into(),
            )
        })?;
        candidates.push(addr);
    } else {
        for raw in endpoints {
            if let Some(addr) = parse_local_endpoint(raw) {
                if seen.insert(addr) {
                    candidates.push(addr);
                    if candidates.len() >= MAX_MDNS_CANDIDATES {
                        break;
                    }
                }
            }
        }
    }
    if candidates.is_empty() {
        return Err(PhoneError::PairingUnreachable);
    }
    Ok(candidates)
}

fn compute_pairing_deadline(
    now_instant: tokio::time::Instant,
    exp_secs: u64,
    now_secs: u64,
) -> Result<tokio::time::Instant, PhoneError> {
    let remaining_secs = exp_secs.saturating_sub(now_secs);
    if remaining_secs == 0 {
        return Err(PhoneError::Protocol(ProtocolError::InvalidQrPayload(
            "pairing QR code has expired".into(),
        )));
    }
    let clamped_secs = remaining_secs.min(MAX_PAIRING_QR_TTL_SECS);
    now_instant
        .checked_add(Duration::from_secs(clamped_secs))
        .ok_or_else(|| {
            PhoneError::Protocol(ProtocolError::InvalidQrPayload(
                "pairing QR deadline overflow".into(),
            ))
        })
}

pub async fn pair_with_pc(
    state: &mut PhoneState,
    qr_json_or_file: &str,
    endpoint_override: Option<&str>,
    confirm_sas: impl FnOnce(&str) -> Result<bool, PhoneError>,
) -> Result<PairResult, PhoneError> {
    let json = load_qr_json(qr_json_or_file)?;
    pair_with_pc_json(state, &json, endpoint_override, confirm_sas).await
}

pub async fn pair_with_pc_json(
    state: &mut PhoneState,
    qr_json: &str,
    endpoint_override: Option<&str>,
    confirm_sas: impl FnOnce(&str) -> Result<bool, PhoneError>,
) -> Result<PairResult, PhoneError> {
    let trimmed = qr_json.trim_start_matches('\u{FEFF}').trim();
    if trimmed.len() > MAX_QR_INPUT_BYTES {
        return Err(PhoneError::InvalidQrInput(format!(
            "QR JSON exceeds {MAX_QR_INPUT_BYTES} bytes"
        )));
    }
    if !trimmed.starts_with('{') {
        return Err(PhoneError::InvalidQrInput(
            "QR payload must be a JSON object".into(),
        ));
    }
    let qr = PairingQrPayload::from_json(trimmed)?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let validated = qr.validate(Some(now_secs))?;
    for pc in &state.paired_pcs {
        let existing_pub = pc.pc_pub_bytes()?;
        if (pc.pc_id == validated.pc_id && existing_pub != validated.pc_pub)
            || (pc.pc_id != validated.pc_id && existing_pub == validated.pc_pub)
        {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PhonePairConnected {
                    key_conflict: true,
                    accepted: false,
                },
            );
            return Err(PhoneError::PairingKeyConflict);
        }
    }

    let candidates = collect_pairing_candidates(&validated.endpoints, endpoint_override)?;

    let deadline = compute_pairing_deadline(tokio::time::Instant::now(), validated.exp, now_secs)?;
    let phone_kp = state.keypair();
    let mut session = None;
    for addr in candidates {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let connect_timeout = DEFAULT_CONNECT_TIMEOUT.min(remaining);
        let handshake_timeout = DEFAULT_HANDSHAKE_TIMEOUT.min(remaining);
        if let Ok(Ok(opened)) = tokio::time::timeout_at(
            deadline,
            open_pairing_session(
                addr,
                &phone_kp,
                &validated.pc_pub,
                connect_timeout,
                handshake_timeout,
            ),
        )
        .await
        {
            session = Some(opened);
            break;
        }
    }
    let mut session = session.ok_or(PhoneError::PairingUnreachable)?;
    let connected_endpoint = session.endpoint().to_string();
    let sas = session.sas();

    let req = PairingRequest::new(validated.token, &state.phone_id, &state.phone_name);
    let req_cbor = Zeroizing::new(req.to_cbor()?);
    tokio::time::timeout_at(deadline, session.send_encrypted(&req_cbor))
        .await
        .map_err(|_| PhoneError::PairingRejected("pairing request timed out".into()))??;
    drop(req_cbor);

    let ready = tokio::time::timeout_at(deadline, session.recv_encrypted())
        .await
        .map_err(|_| PhoneError::PairingRejected("pairing ready timed out".into()))??;
    if PairingReady::from_cbor(&ready).is_err() {
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PhonePairConnected {
                key_conflict: false,
                accepted: false,
            },
        );
        let rejected = PairingResponse::from_cbor(&ready)?;
        return Err(PhoneError::PairingRejected(
            rejected.error.unwrap_or_default(),
        ));
    }
    #[cfg(feature = "conformance-trace")]
    localpass_core::conformance_trace::emit(
        localpass_core::conformance_trace::RuntimeTransition::PhonePairConnected {
            key_conflict: false,
            accepted: true,
        },
    );
    let confirmed = confirm_sas(&sas)?;
    #[cfg(feature = "conformance-trace")]
    localpass_core::conformance_trace::emit(
        localpass_core::conformance_trace::RuntimeTransition::PhonePairSasDecided { confirmed },
    );
    let confirmation = PairingConfirmation::PairConfirm { confirmed }.to_cbor()?;
    tokio::time::timeout_at(deadline, session.send_encrypted(&confirmation))
        .await
        .map_err(|_| PhoneError::PairingRejected("pairing confirmation timed out".into()))??;
    if !confirmed {
        let _ = session.close().await;
        return Err(PhoneError::PairingSasRejected);
    }
    let res_cbor = tokio::time::timeout_at(deadline, session.recv_encrypted())
        .await
        .map_err(|_| PhoneError::PairingRejected("pairing response timed out".into()))??;
    let _ = session.close().await;

    let res = PairingResponse::from_cbor(&res_cbor)?;
    if !res.accepted {
        return Err(PhoneError::PairingRejected(
            res.error.unwrap_or_else(|| "unknown reason".into()),
        ));
    }

    state.upsert_pc(
        validated.pc_id.clone(),
        validated.pc_name.clone(),
        &validated.pc_pub,
    )?;
    #[cfg(feature = "conformance-trace")]
    localpass_core::conformance_trace::emit(
        localpass_core::conformance_trace::RuntimeTransition::PhonePairTrustCommitted,
    );

    Ok(PairResult {
        pc_id: validated.pc_id.clone(),
        pc_name: validated.pc_name.clone(),
        sas,
        endpoint: connected_endpoint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn compute_pairing_deadline_clamps_u64_max_and_rejects_expired() {
        let now = tokio::time::Instant::now();
        let clamped = compute_pairing_deadline(now, u64::MAX, 1_700_000_000).unwrap();
        let delta = clamped.duration_since(now);
        assert_eq!(delta, Duration::from_secs(MAX_PAIRING_QR_TTL_SECS));

        assert!(matches!(
            compute_pairing_deadline(now, 1_000, 1_000),
            Err(PhoneError::Protocol(ProtocolError::InvalidQrPayload(_)))
        ));
        assert!(matches!(
            compute_pairing_deadline(now, 999, 1_000),
            Err(PhoneError::Protocol(ProtocolError::InvalidQrPayload(_)))
        ));
    }

    #[test]
    fn load_qr_json_enforces_size_bom_directory_and_redacted_errors() {
        let oversized_inline = format!("{{{}}}", "a".repeat(MAX_QR_INPUT_BYTES));
        assert!(matches!(
            load_qr_json(&oversized_inline),
            Err(PhoneError::InvalidQrInput(_))
        ));

        let secret_token = "SECRET-TOKEN-DO-NOT-ECHO";
        let malformed = format!("not-json-{secret_token}");
        let err = load_qr_json(&malformed).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains(secret_token));

        let bom_inline = "\u{FEFF}{\"v\":1}";
        assert_eq!(load_qr_json(bom_inline).unwrap().as_str(), "{\"v\":1}");

        let dir = TempDir::new().unwrap();
        assert!(matches!(
            load_qr_json(dir.path().to_str().unwrap()),
            Err(PhoneError::InvalidQrInput(_))
        ));

        let big_file = dir.path().join("big.json");
        fs::write(&big_file, vec![b'a'; MAX_QR_INPUT_BYTES + 1]).unwrap();
        assert!(matches!(
            load_qr_json(big_file.to_str().unwrap()),
            Err(PhoneError::InvalidQrInput(_))
        ));

        let bom_file = dir.path().join("bom.json");
        fs::write(&bom_file, "\u{FEFF}{\"v\":1}\n").unwrap();
        assert_eq!(
            load_qr_json(bom_file.to_str().unwrap()).unwrap().as_str(),
            "{\"v\":1}\n"
        );
    }

    #[test]
    fn collect_pairing_candidates_deduplicates_and_caps_at_max_mdns_candidates() {
        let mut endpoints = Vec::new();
        for port in 5000..5020 {
            endpoints.push(format!("127.0.0.1:{port}"));
            endpoints.push(format!("127.0.0.1:{port}"));
        }
        let candidates = collect_pairing_candidates(&endpoints, None).unwrap();
        assert_eq!(candidates.len(), MAX_MDNS_CANDIDATES);
    }

    #[tokio::test]
    async fn pair_with_pc_json_rejects_unc_path_without_filesystem_access() {
        let dir = TempDir::new().unwrap();
        let mut state = PhoneState::init(dir.path(), Some("UncGuardPhone".into())).unwrap();
        let err = pair_with_pc_json(&mut state, r"\\203.0.113.10\share\qr", None, |_| Ok(true))
            .await
            .unwrap_err();
        assert!(matches!(err, PhoneError::InvalidQrInput(_)));
    }
}

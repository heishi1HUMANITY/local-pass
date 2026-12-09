use crate::{
    error::HelperError,
    native_messaging::{
        read_secure_native_frame, write_native_frame, NativeResponse, SaveControlData,
        SaveQuoteData, SaveReceiptData, SaveSessionRequest, SaveStartRequest,
    },
    save::{control_existing_with_resolver, control_existing_with_timeouts, SaveSession},
    service::PcHelperService,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use localpass_core::{
    save::{is_valid_save_operation_id_b64, is_valid_save_quote_ttl_ms, SaveCommand, SaveStatus},
    ProtocolError, ReplayGuard, StaticKeypair,
};
use localpass_transport::{EndpointResolver, PhoneEndpointBrowser, TransportError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::{stdin, stdout, ErrorKind, Write},
    net::SocketAddr,
    time::Duration,
};
use tokio::{
    sync::mpsc,
    time::{timeout_at, Instant},
};
use zeroize::Zeroizing;

const SAVE_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const SAVE_CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_millis(600);
const SAVE_CONTROL_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(900);
const SAVE_CONTROL_MDNS_DISCOVERY_TIMEOUT: Duration = Duration::from_millis(1_200);
const SAVE_CONTROL_MDNS_PHASE_TIMEOUT: Duration = Duration::from_millis(2_500);
const HANDOFF_EOF_CANCEL_BUDGET: Duration = Duration::from_secs(3);
const HANDOFF_DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
const HANDOFF_DIRECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(800);
const HANDOFF_DIRECT_EXCHANGE_TIMEOUT: Duration = Duration::from_millis(1_200);

enum HandoffOutcome {
    StdinClosed,
    Completed(Result<SaveStatus, HelperError>),
}

fn is_broken_pipe(err: &HelperError) -> bool {
    match err {
        HelperError::Io(io_err) => {
            if io_err.kind() == ErrorKind::BrokenPipe {
                return true;
            }
            #[cfg(windows)]
            {
                // ERROR_BROKEN_PIPE (109), ERROR_NO_DATA (232), ERROR_PIPE_NOT_CONNECTED (233)
                matches!(io_err.raw_os_error(), Some(109 | 232 | 233))
            }
            #[cfg(not(windows))]
            {
                false
            }
        }
        _ => false,
    }
}

fn ignore_broken_pipe(res: Result<(), HelperError>) -> Result<(), HelperError> {
    match res {
        Err(ref err) if is_broken_pipe(err) => Ok(()),
        other => other,
    }
}

fn remaining_quote_ttl_ms(expires: Instant, now: Instant) -> Result<u32, HelperError> {
    let remaining = expires
        .saturating_duration_since(now)
        .as_millis()
        .min(u128::from(u32::MAX)) as u32;
    if !is_valid_save_quote_ttl_ms(remaining) {
        return Err(HelperError::SaveDeadlineInvalid);
    }
    Ok(remaining)
}

fn is_permit_saturation_close(err: &HelperError) -> bool {
    matches!(
        err,
        HelperError::Transport(TransportError::Protocol(ProtocolError::Io(io_err)))
            if matches!(
                io_err.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
            )
    )
}

#[allow(clippy::too_many_arguments)]
async fn cancel_after_handoff_eof<B: PhoneEndpointBrowser>(
    resolver: &EndpointResolver<B>,
    phone_id: &str,
    connected_addr: SocketAddr,
    pc: &StaticKeypair,
    phone_pub: &[u8; 32],
    operation_id: [u8; 16],
) {
    let cancel_deadline = Instant::now() + HANDOFF_EOF_CANCEL_BUDGET;
    for delay_ms in [0u64, 25, 50, 100] {
        if delay_ms > 0 {
            let Some(until_deadline) = cancel_deadline.checked_duration_since(Instant::now())
            else {
                return;
            };
            let delay = Duration::from_millis(delay_ms);
            if until_deadline <= delay {
                return;
            }
            tokio::time::sleep(delay).await;
        }
        let Some(remaining) = cancel_deadline.checked_duration_since(Instant::now()) else {
            return;
        };
        if remaining.is_zero() {
            return;
        }
        match control_existing_with_timeouts(
            connected_addr,
            pc,
            phone_pub,
            operation_id,
            true,
            HANDOFF_DIRECT_CONNECT_TIMEOUT.min(remaining),
            HANDOFF_DIRECT_HANDSHAKE_TIMEOUT.min(remaining),
            HANDOFF_DIRECT_EXCHANGE_TIMEOUT.min(remaining),
        )
        .await
        {
            Ok(_) => return,
            Err(err) if is_permit_saturation_close(&err) => continue,
            Err(_) => break,
        }
    }

    let Some(remaining) = cancel_deadline.checked_duration_since(Instant::now()) else {
        return;
    };
    if remaining.is_zero() {
        return;
    }
    let connected_endpoint_str = connected_addr.to_string();
    let fallback_resolver = resolver.clamped(
        Duration::from_millis(500).min(remaining),
        Duration::from_millis(800).min(remaining),
        Duration::from_millis(1_000).min(remaining),
        remaining,
    );
    let _ = tokio::time::timeout(
        remaining,
        control_existing_with_resolver(
            &fallback_resolver,
            phone_id,
            Some(&connected_endpoint_str),
            None,
            pc,
            phone_pub,
            operation_id,
            true,
        ),
    )
    .await;
}

fn reply<W: Write>(writer: &mut W, cmd: &str, data: Value) -> Result<(), HelperError> {
    let response = NativeResponse::success(cmd, data);
    let bytes = Zeroizing::new(
        serde_json::to_vec(&response).map_err(|e| HelperError::NativeFraming(e.to_string()))?,
    );
    write_native_frame(writer, &bytes)
}

fn failure<W: Write>(writer: &mut W, cmd: &str, err: &HelperError) -> Result<(), HelperError> {
    let response = NativeResponse::failure(cmd, err.save_native_error_message(), Value::Null);
    let bytes = Zeroizing::new(
        serde_json::to_vec(&response).map_err(|e| HelperError::NativeFraming(e.to_string()))?,
    );
    write_native_frame(writer, &bytes)
}

fn extract_save_cmd_hint(raw: &[u8]) -> &'static str {
    #[derive(Deserialize)]
    struct CmdHeader {
        cmd: String,
    }
    match serde_json::from_slice::<CmdHeader>(raw)
        .ok()
        .map(|h| h.cmd)
        .as_deref()
    {
        Some("save_quote") => "save_quote",
        Some("save_status") => "save_status",
        Some("save_cancel") => "save_cancel",
        Some("save_password") => "save_password",
        _ => "save",
    }
}

fn id_from_text(raw: &str) -> Result<[u8; 16], HelperError> {
    if !is_valid_save_operation_id_b64(raw) {
        return Err(HelperError::InvalidSaveOperationId);
    }
    URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| HelperError::InvalidSaveOperationId)?
        .try_into()
        .map_err(|_| HelperError::InvalidSaveOperationId)
}

async fn device_identity(
    service: &PcHelperService,
    phone_id: &str,
) -> Result<(Option<String>, StaticKeypair, [u8; 32]), HelperError> {
    let store = service.store().lock().await;
    let phone = store.resolve_device(Some(phone_id))?;
    Ok((
        phone.last_endpoint.clone(),
        StaticKeypair::from_bytes(*store.pc_priv(), *store.pc_pub()),
        phone.phone_pub_bytes()?,
    ))
}

/// Handles one dedicated native port using the default mDNS `EndpointResolver`.
/// A detached `std::thread::spawn` reader makes stdin EOF observable while network I/O is pending
/// without blocking `tokio::runtime::Runtime::drop` if stdin remains open after quote expiry.
pub async fn run(first: &[u8], service: &PcHelperService) -> Result<(), HelperError> {
    run_with_resolver(first, service, &EndpointResolver::new()).await
}

/// Handles one dedicated native port using an injected `EndpointResolver`.
pub async fn run_with_resolver<B: PhoneEndpointBrowser>(
    first: &[u8],
    service: &PcHelperService,
    resolver: &EndpointResolver<B>,
) -> Result<(), HelperError> {
    let (sender, mut receiver) = mpsc::channel::<Option<Zeroizing<Vec<u8>>>>(1);
    std::thread::spawn(move || {
        let mut input = stdin().lock();
        loop {
            let frame = match read_secure_native_frame(&mut input) {
                Ok(Some(frame)) => Some(frame),
                _ => None,
            };
            let eof = frame.is_none();
            if sender.blocking_send(frame).is_err() || eof {
                break;
            }
        }
    });
    let mut out = stdout().lock();
    run_with_channel_and_resolver(first, service, &mut receiver, &mut out, resolver).await
}

/// Core save-port state machine parameterized over input frame channel, output writer, and `EndpointResolver`.
pub async fn run_with_channel_and_resolver<W: Write, B: PhoneEndpointBrowser>(
    first: &[u8],
    service: &PcHelperService,
    receiver: &mut mpsc::Receiver<Option<Zeroizing<Vec<u8>>>>,
    writer: &mut W,
    resolver: &EndpointResolver<B>,
) -> Result<(), HelperError> {
    let start: SaveStartRequest = match serde_json::from_slice(first) {
        Ok(req) => req,
        Err(err) => {
            let err = HelperError::InvalidNativeRequest(err.to_string());
            return ignore_broken_pipe(failure(writer, extract_save_cmd_hint(first), &err));
        }
    };
    let (cmd_name, phone_id, control_op_id) = match &start {
        SaveStartRequest::SaveQuote { phone_id } => ("save_quote", phone_id.as_str(), None),
        SaveStartRequest::SaveStatus {
            phone_id,
            operation_id,
        } => (
            "save_status",
            phone_id.as_str(),
            Some(operation_id.as_str()),
        ),
        SaveStartRequest::SaveCancel {
            phone_id,
            operation_id,
        } => (
            "save_cancel",
            phone_id.as_str(),
            Some(operation_id.as_str()),
        ),
    };

    let parsed_control_op = match control_op_id {
        Some(op_raw) => match id_from_text(op_raw) {
            Ok(id) => Some(id),
            Err(err) => return ignore_broken_pipe(failure(writer, cmd_name, &err)),
        },
        None => None,
    };

    let (cached_endpoint, pc, phone_pub) = match device_identity(service, phone_id).await {
        Ok(v) => v,
        Err(err) => return ignore_broken_pipe(failure(writer, cmd_name, &err)),
    };

    if let Some(operation_id) = parsed_control_op {
        let control_resolver = resolver.clamped(
            SAVE_CONTROL_CONNECT_TIMEOUT,
            SAVE_CONTROL_HANDSHAKE_TIMEOUT,
            SAVE_CONTROL_MDNS_DISCOVERY_TIMEOUT,
            SAVE_CONTROL_MDNS_PHASE_TIMEOUT,
        );
        let result = match tokio::time::timeout(
            SAVE_CONTROL_TIMEOUT,
            control_existing_with_resolver(
                &control_resolver,
                phone_id,
                None,
                cached_endpoint.as_deref(),
                &pc,
                &phone_pub,
                operation_id,
                cmd_name == "save_cancel",
            ),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(HelperError::SaveTimeout),
        };
        return match result {
            Ok((status, connected_addr)) => {
                if let Err(err) = service
                    .store()
                    .lock()
                    .await
                    .update_endpoint(phone_id, connected_addr.to_string())
                {
                    tracing::debug!("best-effort save endpoint cache update skipped: {err}");
                }
                ignore_broken_pipe(reply(writer, cmd_name, json!(SaveControlData { status })))
            }
            Err(err) => ignore_broken_pipe(failure(writer, cmd_name, &err)),
        };
    }

    let mut session = tokio::select! {
        biased;
        _ = receiver.recv() => return Ok(()),
        result = SaveSession::quote_with_resolver(
            resolver,
            phone_id,
            None,
            cached_endpoint.as_deref(),
            &pc,
            &phone_pub,
        ) => match result {
            Ok(s) => s,
            Err(err) => return ignore_broken_pipe(failure(writer, "save_quote", &err)),
        },
    };
    let connected_addr = session.endpoint();
    if let Err(err) = service
        .store()
        .lock()
        .await
        .update_endpoint(phone_id, connected_addr.to_string())
    {
        tracing::debug!("best-effort save endpoint cache update skipped: {err}");
    }

    let operation_id = session.operation_id();
    let remaining = match remaining_quote_ttl_ms(session.expires(), Instant::now()) {
        Ok(ms) => ms,
        Err(err) => {
            session.close().await;
            return ignore_broken_pipe(failure(writer, "save_quote", &err));
        }
    };
    if let Err(err) = reply(
        writer,
        "save_quote",
        json!(SaveQuoteData {
            status: "READY".to_string(),
            operation_id: URL_SAFE_NO_PAD.encode(operation_id),
            ttl_ms: remaining,
        }),
    ) {
        session.close().await;
        return ignore_broken_pipe(Err(err));
    }

    let frame = match timeout_at(session.expires(), receiver.recv()).await {
        Ok(Some(Some(frame))) => frame,
        _ => {
            session.close().await;
            return Ok(());
        }
    };
    let session_req: SaveSessionRequest = match serde_json::from_slice(&frame) {
        Ok(v) => v,
        Err(err) => {
            let cmd_hint = extract_save_cmd_hint(&frame);
            drop(frame);
            session.close().await;
            let err = HelperError::InvalidNativeRequest(err.to_string());
            return ignore_broken_pipe(failure(writer, cmd_hint, &err));
        }
    };
    drop(frame);

    let mut candidate = match session_req {
        SaveSessionRequest::SaveCancel => {
            let result = session.cancel().await;
            session.close().await;
            return match result {
                Ok(status) => ignore_broken_pipe(reply(
                    writer,
                    "save_cancel",
                    json!(SaveControlData { status }),
                )),
                Err(err) => ignore_broken_pipe(failure(writer, "save_cancel", &err)),
            };
        }
        req @ SaveSessionRequest::SavePassword { .. } => req,
    };

    let remaining_ms = match &candidate {
        SaveSessionRequest::SavePassword { deadline_ms, .. } => {
            deadline_ms.saturating_sub(ReplayGuard::now_ms())
        }
        SaveSessionRequest::SaveCancel => unreachable!(),
    };
    if remaining_ms == 0 || remaining_ms > 5000 {
        drop(candidate);
        session.close().await;
        return ignore_broken_pipe(failure(
            writer,
            "save_password",
            &HelperError::SaveDeadlineInvalid,
        ));
    }

    let (origin, top_level_origin, mode, username, new_password) = match &mut candidate {
        SaveSessionRequest::SavePassword {
            origin,
            top_level_origin,
            mode,
            username,
            new_password,
            ..
        } => (
            std::mem::take(origin),
            std::mem::take(top_level_origin),
            *mode,
            std::mem::take(username),
            std::mem::take(new_password),
        ),
        SaveSessionRequest::SaveCancel => unreachable!(),
    };
    drop(candidate);

    let deadline = Instant::now() + Duration::from_millis(remaining_ms);
    let command = SaveCommand::Password {
        request_id: [0; 16],
        timestamp_ms: 0,
        operation_id,
        origin,
        top_level_origin,
        mode,
        username,
        new_password,
    };
    let outcome = tokio::select! {
        biased;
        _ = receiver.recv() => HandoffOutcome::StdinClosed,
        result = session.send_candidate(command, deadline) => HandoffOutcome::Completed(result),
    };
    match outcome {
        HandoffOutcome::StdinClosed => {
            session.close().await;
            cancel_after_handoff_eof(
                resolver,
                phone_id,
                connected_addr,
                &pc,
                &phone_pub,
                operation_id,
            )
            .await;
            Ok(())
        }
        HandoffOutcome::Completed(result) => {
            session.close().await;
            match result {
                Ok(status) => ignore_broken_pipe(reply(
                    writer,
                    "save_password",
                    json!(SaveReceiptData {
                        status,
                        operation_id: URL_SAFE_NO_PAD.encode(operation_id),
                    }),
                )),
                Err(err) => ignore_broken_pipe(failure(writer, "save_password", &err)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_quote_ttl_ms_enforces_spec_bounds() {
        let now = Instant::now();
        assert!(matches!(
            remaining_quote_ttl_ms(now, now),
            Err(HelperError::SaveDeadlineInvalid)
        ));
        assert!(matches!(
            remaining_quote_ttl_ms(now + Duration::from_micros(999), now),
            Err(HelperError::SaveDeadlineInvalid)
        ));
        assert_eq!(
            remaining_quote_ttl_ms(now + Duration::from_millis(1), now).unwrap(),
            1
        );
        assert_eq!(
            remaining_quote_ttl_ms(now + Duration::from_millis(120_000), now).unwrap(),
            120_000
        );
        assert!(matches!(
            remaining_quote_ttl_ms(now + Duration::from_millis(120_001), now),
            Err(HelperError::SaveDeadlineInvalid)
        ));
    }

    #[test]
    fn ignore_broken_pipe_allows_pipe_disconnects_only() {
        let broken = HelperError::Io(std::io::Error::from(ErrorKind::BrokenPipe));
        assert!(ignore_broken_pipe(Err(broken)).is_ok());

        #[cfg(windows)]
        {
            let not_connected = HelperError::Io(std::io::Error::from_raw_os_error(233));
            assert!(ignore_broken_pipe(Err(not_connected)).is_ok());
        }

        let denied = HelperError::Io(std::io::Error::from(ErrorKind::PermissionDenied));
        assert!(matches!(
            ignore_broken_pipe(Err(denied)),
            Err(HelperError::Io(_))
        ));
    }
}

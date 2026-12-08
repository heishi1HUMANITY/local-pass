use crate::{
    error::HelperError,
    native_messaging::{
        read_secure_native_frame, write_native_frame, NativeResponse, SaveControlData,
        SaveQuoteData, SaveReceiptData, SaveSessionRequest, SaveStartRequest,
    },
    save::{control_existing_with_resolver, SaveSession},
    service::PcHelperService,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use localpass_core::{
    save::{is_valid_save_operation_id_b64, SaveCommand},
    ReplayGuard, StaticKeypair,
};
use localpass_transport::{EndpointResolver, PhoneEndpointBrowser};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::{stdin, stdout, Write},
    time::Duration,
};
use tokio::{
    sync::mpsc,
    time::{timeout_at, Instant},
};
use zeroize::Zeroizing;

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
            return failure(writer, extract_save_cmd_hint(first), &err);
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
            Err(err) => return failure(writer, cmd_name, &err),
        },
        None => None,
    };

    let (cached_endpoint, pc, phone_pub) = match device_identity(service, phone_id).await {
        Ok(v) => v,
        Err(err) => return failure(writer, cmd_name, &err),
    };

    if let Some(operation_id) = parsed_control_op {
        let result = tokio::select! {
            biased;
            _ = receiver.recv() => return Ok(()),
            result = control_existing_with_resolver(
                resolver,
                phone_id,
                None,
                cached_endpoint.as_deref(),
                &pc,
                &phone_pub,
                operation_id,
                cmd_name == "save_cancel",
            ) => result,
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
                reply(writer, cmd_name, json!(SaveControlData { status }))
            }
            Err(err) => failure(writer, cmd_name, &err),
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
            Err(err) => return failure(writer, "save_quote", &err),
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
    let remaining = session
        .expires()
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(u128::from(u32::MAX)) as u32;
    reply(
        writer,
        "save_quote",
        json!(SaveQuoteData {
            status: "READY".to_string(),
            operation_id: URL_SAFE_NO_PAD.encode(operation_id),
            ttl_ms: remaining,
        }),
    )?;

    let frame = match timeout_at(session.expires(), receiver.recv()).await {
        Ok(Some(Some(frame))) => frame,
        _ => return Ok(()),
    };
    let session_req: SaveSessionRequest = match serde_json::from_slice(&frame) {
        Ok(v) => v,
        Err(err) => {
            drop(frame);
            let err = HelperError::InvalidNativeRequest(err.to_string());
            return failure(writer, "save_password", &err);
        }
    };
    drop(frame);

    let mut candidate = match session_req {
        SaveSessionRequest::SaveCancel => {
            let result = session.cancel().await;
            return match result {
                Ok(status) => reply(writer, "save_cancel", json!(SaveControlData { status })),
                Err(err) => failure(writer, "save_cancel", &err),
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
        return failure(writer, "save_password", &HelperError::SaveDeadlineInvalid);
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
    let connected_endpoint_str = connected_addr.to_string();
    let result = tokio::select! {
        biased;
        _ = receiver.recv() => {
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                control_existing_with_resolver(
                    resolver,
                    phone_id,
                    Some(&connected_endpoint_str),
                    None,
                    &pc,
                    &phone_pub,
                    operation_id,
                    true,
                ),
            ).await;
            return Ok(());
        },
        result = session.send_candidate(command, deadline) => result,
    };
    match result {
        Ok(status) => reply(
            writer,
            "save_password",
            json!(SaveReceiptData {
                status,
                operation_id: URL_SAFE_NO_PAD.encode(operation_id),
            }),
        ),
        Err(err) => failure(writer, "save_password", &err),
    }
}

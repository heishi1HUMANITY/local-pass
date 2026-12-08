use crate::{
    native_messaging::{
        read_secure_native_frame, write_native_frame, NativeResponse, SaveControlData,
        SaveQuoteData, SaveReceiptData, SaveSessionRequest, SaveStartRequest,
    },
    save::{control_existing, SaveSession},
    service::PcHelperService,
};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use localpass_core::{save::SaveCommand, ReplayGuard, StaticKeypair};
use serde_json::{json, Value};
use std::{
    io::{stdin, stdout},
    net::SocketAddr,
    time::Duration,
};
use tokio::{
    sync::mpsc,
    time::{timeout_at, Instant},
};
use zeroize::Zeroizing;
fn reply(cmd: &str, data: Value) -> Result<()> {
    let response = NativeResponse::success(cmd, data);
    let bytes = Zeroizing::new(serde_json::to_vec(&response)?);
    write_native_frame(&mut stdout().lock(), &bytes)
}
fn failure(cmd: &str) -> Result<()> {
    let response = NativeResponse::failure(cmd, "save unavailable", Value::Null);
    let bytes = Zeroizing::new(serde_json::to_vec(&response)?);
    write_native_frame(&mut stdout().lock(), &bytes)
}
fn id_from_text(raw: &str) -> Result<[u8; 16]> {
    URL_SAFE_NO_PAD
        .decode(raw)?
        .try_into()
        .map_err(|_| anyhow!("invalid operation id"))
}
async fn device(
    service: &PcHelperService,
    phone_id: &str,
) -> Result<(SocketAddr, StaticKeypair, [u8; 32])> {
    let store = service.store().lock().await;
    let phone = store.resolve_device(Some(phone_id))?;
    let addr = phone
        .last_endpoint
        .as_deref()
        .and_then(localpass_core::parse_local_endpoint)
        .ok_or_else(|| anyhow!("no paired endpoint"))?;
    Ok((
        addr,
        StaticKeypair::from_bytes(*store.pc_priv(), *store.pc_pub()),
        phone.phone_pub_bytes()?,
    ))
}
/// Handles one dedicated native port. A detached reader makes stdin EOF observable while network I/O is pending.
pub async fn run(first: &[u8], service: &PcHelperService) -> Result<()> {
    let start: SaveStartRequest = serde_json::from_slice(first)?;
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
    let (addr, pc, phone) = match device(service, phone_id).await {
        Ok(v) => v,
        Err(_) => return failure(cmd_name),
    };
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
    if let Some(op_raw) = control_op_id {
        let operation_id = id_from_text(op_raw).map_err(|_| anyhow!("invalid operation id"))?;
        let result = tokio::select! {
            biased;
            _ = receiver.recv() => return Ok(()),
            result = control_existing(addr, &pc, &phone, operation_id, cmd_name == "save_cancel") => result,
        };
        return match result {
            Ok(status) => reply(cmd_name, json!(SaveControlData { status })),
            Err(_) => failure(cmd_name),
        };
    }
    let mut session = tokio::select! {
        biased;
        _ = receiver.recv() => return Ok(()),
        result = SaveSession::quote(addr, &pc, &phone) => match result { Ok(s) => s, Err(_) => return failure("save_quote") },
    };
    let operation_id = session.operation_id();
    let remaining = session
        .expires()
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(u128::from(u32::MAX)) as u32;
    reply(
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
        Err(_) => {
            drop(frame);
            return failure("save_password");
        }
    };
    drop(frame);
    let mut candidate = match session_req {
        SaveSessionRequest::SaveCancel => {
            let result = session.cancel().await;
            return match result {
                Ok(status) => reply("save_cancel", json!(SaveControlData { status })),
                Err(_) => failure("save_cancel"),
            };
        }
        req @ SaveSessionRequest::SavePassword { .. } => req,
    };
    let (origin, top_level_origin, mode, username, new_password, deadline_ms) = match &mut candidate
    {
        SaveSessionRequest::SavePassword {
            origin,
            top_level_origin,
            mode,
            username,
            new_password,
            deadline_ms,
        } => (
            std::mem::take(origin),
            std::mem::take(top_level_origin),
            *mode,
            std::mem::take(username),
            std::mem::take(new_password),
            *deadline_ms,
        ),
        SaveSessionRequest::SaveCancel => unreachable!(),
    };
    drop(candidate);
    let remaining = deadline_ms.saturating_sub(ReplayGuard::now_ms());
    if remaining == 0 || remaining > 5000 {
        return failure("save_password");
    }
    let deadline = Instant::now() + Duration::from_millis(remaining);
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
    let result = tokio::select! {
        biased;
        _ = receiver.recv() => { let _ = control_existing(addr, &pc, &phone, operation_id, true).await; return Ok(()); },
        result = session.send_candidate(command, deadline) => result,
    };
    match result {
        Ok(status) => reply(
            "save_password",
            json!(SaveReceiptData {
                status,
                operation_id: URL_SAFE_NO_PAD.encode(operation_id),
            }),
        ),
        Err(_) => failure("save_password"),
    }
}

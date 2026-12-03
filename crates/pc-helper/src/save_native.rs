use crate::{
    native_messaging::{read_secure_native_frame, write_native_frame, NativeResponse},
    save::{control_existing, SaveSession},
    service::PcHelperService,
};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use localpass_protocol::{
    save::{SaveCommand, SaveMode, SaveStatus},
    ReplayGuard, StaticKeypair,
};
use serde::Deserialize;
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
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    cmd: String,
    phone_id: String,
    operation_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    cmd: String,
}
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
struct Secret(String);
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Candidate {
    #[zeroize(skip)]
    cmd: String,
    #[zeroize(skip)]
    origin: String,
    #[zeroize(skip)]
    top_level_origin: String,
    #[zeroize(skip)]
    mode: SaveMode,
    username: Secret,
    new_password: Secret,
    #[zeroize(skip)]
    deadline_ms: u64,
}
fn status_text(status: SaveStatus) -> &'static str {
    match status {
        SaveStatus::Pending => "PENDING",
        SaveStatus::Done => "DONE",
        SaveStatus::NotSaved => "NOT_SAVED",
        SaveStatus::Unknown => "UNKNOWN",
    }
}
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
        .and_then(localpass_protocol::transport::parse_local_endpoint)
        .ok_or_else(|| anyhow!("no paired endpoint"))?;
    Ok((
        addr,
        StaticKeypair::from_bytes(*store.pc_priv(), *store.pc_pub()),
        phone.phone_pub_bytes()?,
    ))
}
/// Handles one dedicated native port. A detached reader makes stdin EOF observable while network I/O is pending.
pub async fn run(first: &[u8], service: &PcHelperService) -> Result<()> {
    let start: Start = serde_json::from_slice(first)?;
    if !matches!(
        start.cmd.as_str(),
        "save_quote" | "save_status" | "save_cancel"
    ) {
        return Err(anyhow!("invalid save command"));
    }
    let (addr, pc, phone) = match device(service, &start.phone_id).await {
        Ok(v) => v,
        Err(_) => return failure(&start.cmd),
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
    if start.cmd != "save_quote" {
        let operation_id = start
            .operation_id
            .as_deref()
            .and_then(|s| id_from_text(s).ok())
            .ok_or_else(|| anyhow!("invalid operation id"))?;
        let result = tokio::select! {
            biased;
            _ = receiver.recv() => return Ok(()),
            result = control_existing(addr, &pc, &phone, operation_id, start.cmd == "save_cancel") => result,
        };
        return match result {
            Ok(status) => reply(&start.cmd, json!({"status":status_text(status)})),
            Err(_) => failure(&start.cmd),
        };
    }
    if start.operation_id.is_some() {
        return failure("save_quote");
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
        json!({"status":"READY", "operation_id":URL_SAFE_NO_PAD.encode(operation_id), "ttl_ms":remaining}),
    )?;
    let frame = match timeout_at(session.expires(), receiver.recv()).await {
        Ok(Some(Some(frame))) => frame,
        _ => return Ok(()),
    };
    if let Ok(control) = serde_json::from_slice::<Control>(&frame) {
        if control.cmd == "save_cancel" {
            drop(frame);
            let result = session.cancel().await;
            return match result {
                Ok(s) => reply("save_cancel", json!({"status":status_text(s)})),
                Err(_) => failure("save_cancel"),
            };
        }
    }
    let mut candidate: Candidate = match serde_json::from_slice(&frame) {
        Ok(v) => v,
        Err(_) => return failure("save_password"),
    };
    drop(frame);
    if candidate.cmd != "save_password" {
        return failure("save_password");
    }
    let remaining = candidate.deadline_ms.saturating_sub(ReplayGuard::now_ms());
    if remaining == 0 || remaining > 5000 {
        return failure("save_password");
    }
    let deadline = Instant::now() + Duration::from_millis(remaining);
    let command = SaveCommand::Password {
        request_id: [0; 16],
        timestamp_ms: 0,
        operation_id,
        origin: std::mem::take(&mut candidate.origin),
        top_level_origin: std::mem::take(&mut candidate.top_level_origin),
        mode: candidate.mode,
        username: std::mem::take(&mut candidate.username.0),
        new_password: std::mem::take(&mut candidate.new_password.0),
    };
    drop(candidate);
    let result = tokio::select! {
        biased;
        _ = receiver.recv() => { let _ = control_existing(addr, &pc, &phone, operation_id, true).await; return Ok(()); },
        result = session.send_candidate(command, deadline) => result,
    };
    match result {
        Ok(status) => reply(
            "save_password",
            json!({"status":status_text(status), "operation_id":URL_SAFE_NO_PAD.encode(operation_id)}),
        ),
        Err(_) => failure("save_password"),
    }
}

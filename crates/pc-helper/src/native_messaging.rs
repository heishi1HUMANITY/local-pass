use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Read, Write};

/// Chrome/Edge Native Messaging maximum message size (1 MiB).
pub const MAX_NATIVE_MSG_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum NativeRequest {
    Status,
    SetPreferences {
        allow_dev_localhost: bool,
    },
    StartPair {
        pc_name: Option<String>,
        bind_addr: Option<String>,
    },
    WaitPair {
        timeout_ms: Option<u64>,
    },
    GetPairStatus,
    ConfirmPair {
        session_id: String,
        confirmed: bool,
    },
    ListDevices,
    RemoveDevice {
        phone_id: String,
    },
    Fill {
        origin: String,
        top_level_origin: String,
        action: String,
        phone_id: Option<String>,
        endpoint: Option<String>,
        timeout_ms: Option<u32>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeResponse<T = Value> {
    pub ok: bool,
    pub cmd: String,
    pub data: T,
    pub error: Option<String>,
}

impl<T> NativeResponse<T> {
    pub fn success(cmd: impl Into<String>, data: T) -> Self {
        Self {
            ok: true,
            cmd: cmd.into(),
            data,
            error: None,
        }
    }

    pub fn failure(cmd: impl Into<String>, error: impl Into<String>, data: T) -> Self {
        Self {
            ok: false,
            cmd: cmd.into(),
            data,
            error: Some(error.into()),
        }
    }
}

/// Reads one Native Messaging frame `[u32 LE length][UTF-8 JSON]`.
/// Returns `Ok(None)` on clean EOF before the 4-byte length header.
pub fn read_native_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut len_buf[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(anyhow!("unexpected EOF while reading native frame header"));
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("failed reading native frame header"),
        }
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MSG_BYTES {
        return Err(anyhow!(
            "invalid native messaging frame length: {} (max {})",
            len,
            MAX_NATIVE_MSG_BYTES
        ));
    }

    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .context("failed reading native frame payload")?;
    Ok(Some(payload))
}

/// Reads a native frame into an owner that clears even partially read payloads.
pub fn read_secure_native_frame<R: Read>(
    reader: &mut R,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    let mut header = [0u8; 4];
    let mut used = 0;
    while used < header.len() {
        match reader.read(&mut header[used..]) {
            Ok(0) if used == 0 => return Ok(None),
            Ok(0) => return Err(anyhow!("unexpected EOF while reading native frame header")),
            Ok(n) => used += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > MAX_NATIVE_MSG_BYTES {
        return Err(anyhow!("invalid native frame length"));
    }
    let mut payload = zeroize::Zeroizing::new(vec![0; len]);
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Writes one Native Messaging frame `[u32 LE length][UTF-8 JSON]` and flushes.
pub fn write_native_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.is_empty() || payload.len() > MAX_NATIVE_MSG_BYTES {
        return Err(anyhow!(
            "native messaging output payload length out of bounds: {}",
            payload.len()
        ));
    }
    let len = u32::try_from(payload.len())?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

pub fn build_native_manifest(exe_path: &str, extension_ids: &[String]) -> Value {
    let allowed_origins: Vec<String> = extension_ids
        .iter()
        .map(|id| format!("chrome-extension://{}/", id.trim().trim_end_matches('/')))
        .collect();

    serde_json::json!({
        "name": "com.localpass.helper",
        "description": "LocalPass Native Messaging Helper",
        "path": exe_path,
        "type": "stdio",
        "allowed_origins": allowed_origins
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_roundtrip() {
        let msg = br#"{"cmd":"status"}"#;
        let mut buf = Vec::new();
        write_native_frame(&mut buf, msg).unwrap();

        assert_eq!(&buf[..4], &(msg.len() as u32).to_le_bytes());

        let mut cursor = Cursor::new(buf);
        let decoded = read_native_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert!(read_native_frame(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn rejects_oversize_or_zero_frame() {
        let zero = 0u32.to_le_bytes();
        assert!(read_native_frame(&mut Cursor::new(zero)).is_err());

        let huge = ((MAX_NATIVE_MSG_BYTES + 1) as u32).to_le_bytes();
        assert!(read_native_frame(&mut Cursor::new(huge)).is_err());
    }

    #[test]
    fn parses_all_commands() {
        let cases = [
            r#"{"cmd":"status"}"#,
            r#"{"cmd":"start_pair","pc_name":"Work-PC"}"#,
            r#"{"cmd":"wait_pair","timeout_ms":5000}"#,
            r#"{"cmd":"list_devices"}"#,
            r#"{"cmd":"remove_device","phone_id":"abc"}"#,
            r#"{"cmd":"fill","origin":"https://example.com","top_level_origin":"https://example.com","action":"login"}"#,
        ];
        for raw in cases {
            let parsed: NativeRequest = serde_json::from_str(raw).unwrap();
            let _ = format!("{:?}", parsed);
        }
    }
}

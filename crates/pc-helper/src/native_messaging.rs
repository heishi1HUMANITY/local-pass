use crate::error::HelperError;
use crate::pairing::{DeviceInfoView, PairStage, PairStatus};
use localpass_core::{
    save::{SaveMode, SaveStatus},
    FillAction,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Read, Write};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Canonical Chrome/Edge Native Messaging host name.
pub const NATIVE_HOST_NAME: &str = "com.localpass.helper";

/// Chrome/Edge Native Messaging maximum message size (1 MiB).
pub const MAX_NATIVE_MSG_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-export", ts(rename = "NativeCommand"))]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum NativeRequest {
    Status,
    SetPreferences {
        allow_dev_localhost: bool,
    },
    StartPair {
        #[cfg_attr(feature = "ts-export", ts(optional))]
        pc_name: Option<String>,
        #[cfg_attr(feature = "ts-export", ts(optional))]
        bind_addr: Option<String>,
    },
    WaitPair {
        #[cfg_attr(feature = "ts-export", ts(optional, type = "number"))]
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
        action: FillAction,
        #[cfg_attr(feature = "ts-export", ts(optional))]
        phone_id: Option<String>,
        #[cfg_attr(feature = "ts-export", ts(optional))]
        endpoint: Option<String>,
        #[cfg_attr(feature = "ts-export", ts(optional))]
        timeout_ms: Option<u32>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-export", ts(rename = "SaveStartCommand"))]
#[serde(tag = "cmd", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum SaveStartRequest {
    SaveQuote {
        phone_id: String,
    },
    SaveStatus {
        phone_id: String,
        operation_id: String,
    },
    SaveCancel {
        phone_id: String,
        operation_id: String,
    },
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-export", ts(rename = "SaveSessionCommand"))]
#[serde(tag = "cmd", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum SaveSessionRequest {
    SaveCancel,
    SavePassword {
        #[zeroize(skip)]
        origin: String,
        #[zeroize(skip)]
        top_level_origin: String,
        #[zeroize(skip)]
        mode: SaveMode,
        username: String,
        new_password: String,
        #[zeroize(skip)]
        #[cfg_attr(feature = "ts-export", ts(type = "number"))]
        deadline_ms: u64,
    },
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
pub struct StatusData {
    pub pc_id: String,
    pub pc_name: String,
    pub paired_count: usize,
    pub allow_dev_localhost: bool,
    pub devices: Vec<DeviceInfoView>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
pub struct SetPreferencesData {
    pub allow_dev_localhost: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
pub struct StartPairData {
    pub qr_svg: String,
    pub session_id: String,
    #[cfg_attr(feature = "ts-export", ts(type = "number"))]
    pub expires_at: u64,
    pub listen_addr: String,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
pub struct WaitPairData {
    pub paired: bool,
    pub stage: PairStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-export", ts(optional))]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-export", ts(optional, type = "number"))]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-export", ts(optional = nullable))]
    pub pc_confirmed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-export", ts(optional))]
    pub listen_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-export", ts(optional))]
    pub phone_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-export", ts(optional))]
    pub phone_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-export", ts(optional = nullable))]
    pub sas: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-export", ts(optional))]
    pub device: Option<DeviceInfoView>,
}

impl WaitPairData {
    pub fn none() -> Self {
        Self {
            paired: false,
            stage: PairStage::None,
            session_id: None,
            expires_at: None,
            pc_confirmed: None,
            listen_addr: None,
            phone_id: None,
            phone_name: None,
            sas: None,
            device: None,
        }
    }

    pub(crate) fn from_status(s: &PairStatus) -> Self {
        Self {
            paired: s.paired,
            stage: s.stage,
            session_id: Some(s.session_id.clone()),
            expires_at: Some(s.expires_at),
            pc_confirmed: s.pc_confirmed,
            listen_addr: Some(s.listen_addr.clone()),
            phone_id: s.phone_id.clone(),
            phone_name: s.phone_name.clone(),
            sas: s.sas.clone(),
            device: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
pub struct ListDevicesData {
    pub devices: Vec<DeviceInfoView>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
pub struct RemoveDeviceData {
    pub removed: bool,
    pub phone_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
pub struct SaveQuoteData {
    pub status: String,
    pub operation_id: String,
    pub ttl_ms: u32,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
pub struct SaveReceiptData {
    pub status: SaveStatus,
    pub operation_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
pub struct SaveControlData {
    pub status: SaveStatus,
}

#[cfg(feature = "ts-export")]
#[derive(ts_rs::TS)]
#[ts(rename = "NativeResponse")]
pub struct NativeResponseTs<T = ts_rs::Dummy> {
    pub ok: bool,
    pub cmd: String,
    pub data: Option<T>,
    pub error: Option<String>,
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
pub fn read_native_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, HelperError> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut len_buf[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(HelperError::NativeFraming(
                    "unexpected EOF while reading native frame header".into(),
                ));
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(HelperError::Io(e)),
        }
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MSG_BYTES {
        return Err(HelperError::NativeFraming(format!(
            "invalid native messaging frame length: {} (max {})",
            len, MAX_NATIVE_MSG_BYTES
        )));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Reads a native frame into an owner that clears even partially read payloads.
pub fn read_secure_native_frame<R: Read>(
    reader: &mut R,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, HelperError> {
    let mut header = [0u8; 4];
    let mut used = 0;
    while used < header.len() {
        match reader.read(&mut header[used..]) {
            Ok(0) if used == 0 => return Ok(None),
            Ok(0) => {
                return Err(HelperError::NativeFraming(
                    "unexpected EOF while reading native frame header".into(),
                ))
            }
            Ok(n) => used += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(HelperError::Io(e)),
        }
    }
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > MAX_NATIVE_MSG_BYTES {
        return Err(HelperError::NativeFraming(
            "invalid native frame length".into(),
        ));
    }
    let mut payload = zeroize::Zeroizing::new(vec![0; len]);
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Writes one Native Messaging frame `[u32 LE length][UTF-8 JSON]` and flushes.
pub fn write_native_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), HelperError> {
    if payload.is_empty() || payload.len() > MAX_NATIVE_MSG_BYTES {
        return Err(HelperError::NativeFraming(format!(
            "native messaging output payload length out of bounds: {}",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| HelperError::NativeFraming("payload length overflow".into()))?;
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

    #[cfg(feature = "ts-export")]
    #[test]
    fn generated_native_protocol_ts_is_up_to_date() {
        use std::path::PathBuf;
        let ts_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("extension")
            .join("src")
            .join("shared")
            .join("generated")
            .join("native-protocol.ts");
        let existing = std::fs::read_to_string(&ts_path)
            .expect("missing extension/src/shared/generated/native-protocol.ts")
            .replace("\r\n", "\n");
        assert!(
            !existing.contains("bigint"),
            "generated TS must not use bigint"
        );
        assert!(
            existing.starts_with("// @generated by localpass-pc-helper --bin export-ts-types."),
            "missing @generated banner"
        );
        let status = std::process::Command::new(env!("CARGO"))
            .args([
                "run",
                "--locked",
                "-p",
                "localpass-pc-helper",
                "--features",
                "ts-export",
                "--bin",
                "export-ts-types",
                "--",
                "--check",
            ])
            .status()
            .expect("failed to invoke export-ts-types --check");
        assert!(status.success(), "native-protocol.ts is out of date");
    }
}

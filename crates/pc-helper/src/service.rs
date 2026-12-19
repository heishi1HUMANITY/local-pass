use localpass_core::StaticKeypair;
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::error::HelperError;
use crate::fill::{execute_fill, FillOutcome, FillParams};
use crate::keystore::{protect_local, unprotect_local, write_atomic, PcKeyStore};
use crate::native_messaging::{
    read_native_frame, write_native_frame, ListDevicesData, NativeRequest, NativeResponse,
    RemoveDeviceData, SetPreferencesData, StartPairData, StatusData, WaitPairData,
};
use crate::pairing::{
    acquire_listener, advertised_endpoint, confirm_pair, generate_pairing_params, init_pair_status,
    make_pair_qr, read_pair_status, remove_legacy_pending, run_pairing_listener, DeviceInfoView,
    PairWorkerInput, StartPairOutcome,
};

const PREFERENCES_FILE: &str = "preferences.dat";
const PREFERENCES_AAD: &[u8] = b"localpass-pc-preferences-v1";
const DEV_LOCALHOST_TIMEOUT_SECS: u64 = 60 * 60;

#[derive(serde::Serialize, serde::Deserialize)]
struct RuntimePreferences {
    dev_localhost_expires_at: u64,
}

impl RuntimePreferences {
    fn permits_localhost(&self, now: u64) -> bool {
        self.dev_localhost_expires_at > now
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingMode {
    /// Runs `Noise_IK` listener as an in-process tokio task (best for tests & persistent streams).
    InProcess,
    /// Spawns a detached `--pair-worker` child process so pairing survives Chrome `sendNativeMessage` exit.
    DetachedWorker,
}

#[derive(Clone)]
pub struct PcHelperService {
    data_dir: PathBuf,
    allow_dev_localhost: bool,
    pairing_mode: PairingMode,
    store: Arc<Mutex<PcKeyStore>>,
}

#[derive(serde::Serialize)]
#[serde(untagged)]
enum Reply {
    Ordinary(NativeResponse),
    Fill(NativeResponse<FillOutcome>),
}

impl PcHelperService {
    pub fn open(
        data_dir: PathBuf,
        allow_dev_localhost: bool,
        pairing_mode: PairingMode,
    ) -> Result<Self, HelperError> {
        let store = PcKeyStore::load_or_create(&data_dir, None, || {
            let kp = StaticKeypair::generate()?;
            Ok((
                zeroize::Zeroizing::new(*kp.private_bytes()),
                *kp.public_bytes(),
            ))
        })?;
        remove_legacy_pending(&data_dir)?;
        Ok(Self {
            data_dir,
            allow_dev_localhost,
            pairing_mode,
            store: Arc::new(Mutex::new(store)),
        })
    }

    pub fn store(&self) -> &Arc<Mutex<PcKeyStore>> {
        &self.store
    }

    pub async fn handle_request(&self, req: NativeRequest) -> NativeResponse {
        match self.dispatch(req).await {
            Reply::Ordinary(response) => response,
            Reply::Fill(response) => NativeResponse {
                ok: response.ok,
                cmd: response.cmd,
                data: serde_json::to_value(&response.data).expect("serializable fill outcome"),
                error: response.error,
            },
        }
    }

    async fn dispatch(&self, req: NativeRequest) -> Reply {
        let ordinary = match req {
            NativeRequest::Status => self.handle_status().await,
            NativeRequest::SetPreferences {
                allow_dev_localhost,
            } => self.handle_set_preferences(allow_dev_localhost),
            NativeRequest::StartPair { pc_name, bind_addr } => {
                self.handle_start_pair(pc_name, bind_addr).await
            }
            NativeRequest::WaitPair { timeout_ms } => self.handle_wait_pair(timeout_ms).await,
            NativeRequest::GetPairStatus => self.handle_pair_status("get_pair_status"),
            NativeRequest::ConfirmPair {
                session_id,
                confirmed,
            } => match confirm_pair(&self.data_dir, &session_id, confirmed) {
                Ok(status) => NativeResponse::success(
                    "confirm_pair",
                    json!(WaitPairData::from_status(&status)),
                ),
                Err(error) => {
                    NativeResponse::failure("confirm_pair", error.to_string(), json!(null))
                }
            },
            NativeRequest::ListDevices => self.handle_list_devices().await,
            NativeRequest::RemoveDevice { phone_id } => self.handle_remove_device(phone_id).await,
            NativeRequest::Fill {
                origin,
                top_level_origin,
                action,
                phone_id,
                endpoint,
                timeout_ms,
            } => {
                let response = self
                    .handle_fill(
                        origin,
                        top_level_origin,
                        action,
                        phone_id,
                        endpoint,
                        timeout_ms,
                    )
                    .await;
                return Reply::Fill(response);
            }
        };
        Reply::Ordinary(ordinary)
    }

    fn dev_localhost_enabled(&self) -> bool {
        if self.allow_dev_localhost {
            return true;
        }
        let result = (|| -> Result<bool, HelperError> {
            let ciphertext = std::fs::read(self.data_dir.join(PREFERENCES_FILE))?;
            let plaintext = Zeroizing::new(unprotect_local(
                &self.data_dir,
                PREFERENCES_AAD,
                &ciphertext,
            )?);
            let preferences: RuntimePreferences = serde_json::from_slice(&plaintext)
                .map_err(|e| HelperError::Keystore(e.to_string()))?;
            Ok(preferences.permits_localhost(crate::pairing::now_unix_secs()))
        })();
        result.unwrap_or(false)
    }

    fn handle_set_preferences(&self, enabled: bool) -> NativeResponse {
        let expires = if enabled {
            crate::pairing::now_unix_secs().saturating_add(DEV_LOCALHOST_TIMEOUT_SECS)
        } else {
            0
        };
        let preferences = RuntimePreferences {
            dev_localhost_expires_at: expires,
        };
        let result = (|| -> Result<(), HelperError> {
            let plaintext = Zeroizing::new(
                serde_json::to_vec(&preferences)
                    .map_err(|e| HelperError::Keystore(e.to_string()))?,
            );
            let bytes = protect_local(&self.data_dir, PREFERENCES_AAD, &plaintext)?;
            write_atomic(&self.data_dir.join(PREFERENCES_FILE), &bytes)
        })();
        match result {
            Ok(()) => NativeResponse::success(
                "set_preferences",
                json!(SetPreferencesData {
                    allow_dev_localhost: self.dev_localhost_enabled(),
                }),
            ),
            Err(error) => {
                NativeResponse::failure("set_preferences", error.to_string(), json!(null))
            }
        }
    }

    async fn handle_status(&self) -> NativeResponse {
        let guard = self.store.lock().await;
        let devices: Vec<DeviceInfoView> =
            guard.devices().iter().map(DeviceInfoView::from).collect();
        let data = StatusData {
            pc_id: guard.pc_id().to_string(),
            pc_name: guard.pc_name().to_string(),
            paired_count: devices.len(),
            allow_dev_localhost: self.dev_localhost_enabled(),
            devices,
        };
        NativeResponse::success("status", json!(data))
    }

    async fn handle_list_devices(&self) -> NativeResponse {
        let guard = self.store.lock().await;
        let devices: Vec<DeviceInfoView> =
            guard.devices().iter().map(DeviceInfoView::from).collect();
        NativeResponse::success("list_devices", json!(ListDevicesData { devices }))
    }

    async fn handle_remove_device(&self, phone_id: String) -> NativeResponse {
        let mut guard = self.store.lock().await;
        match guard.remove_device(&phone_id) {
            Ok(removed) => {
                #[cfg(feature = "conformance-trace")]
                localpass_core::conformance_trace::emit(
                    localpass_core::conformance_trace::RuntimeTransition::PcUnpaired { removed },
                );
                NativeResponse::success(
                    "remove_device",
                    json!(RemoveDeviceData { removed, phone_id }),
                )
            }
            Err(e) => NativeResponse::failure(
                "remove_device",
                e.to_string(),
                json!(RemoveDeviceData {
                    removed: false,
                    phone_id,
                }),
            ),
        }
    }

    async fn handle_start_pair(
        &self,
        pc_name: Option<String>,
        bind_addr: Option<String>,
    ) -> NativeResponse {
        match self.start_pair(pc_name, bind_addr).await {
            Ok(data) => NativeResponse::success(
                "start_pair",
                json!(StartPairData {
                    qr_svg: data.qr_svg,
                    session_id: data.session_id,
                    expires_at: data.expires_at,
                    listen_addr: data.listen_addr,
                }),
            ),
            Err(error) => NativeResponse::failure("start_pair", error.to_string(), json!(null)),
        }
    }

    pub async fn start_pair_cli(
        &self,
        bind_addr: Option<String>,
    ) -> Result<StartPairOutcome, HelperError> {
        if self.pairing_mode != PairingMode::InProcess {
            return Err(HelperError::Pairing(
                "CLI pairing requires a local listener".into(),
            ));
        }
        self.start_pair(None, bind_addr).await
    }

    async fn start_pair(
        &self,
        pc_name: Option<String>,
        bind: Option<String>,
    ) -> Result<StartPairOutcome, HelperError> {
        if let Some(name) = pc_name {
            self.store.lock().await.set_pc_name(name)?;
        }
        let input = generate_pairing_params(bind.unwrap_or_else(|| "0.0.0.0:0".into()));
        match self.pairing_mode {
            PairingMode::InProcess => {
                let listener_lock = acquire_listener(&self.data_dir)?;
                let listener = TcpListener::bind(&input.bind).await?;
                let endpoint = advertised_endpoint(listener.local_addr()?);
                let status = init_pair_status(&self.data_dir, &input, endpoint.clone())?;
                let outcome = make_pair_qr(&*self.store.lock().await, &input, endpoint)?;
                let dir = self.data_dir.clone();
                let store = self.store.clone();
                tokio::spawn(async move {
                    if let Err(error) =
                        run_pairing_listener(listener, dir, input, status, store, listener_lock)
                            .await
                    {
                        tracing::debug!("pairing ended: {error}");
                    }
                });
                Ok(outcome)
            }
            PairingMode::DetachedWorker => self.start_detached_pair(input).await,
        }
    }

    async fn start_detached_pair(
        &self,
        input: PairWorkerInput,
    ) -> Result<StartPairOutcome, HelperError> {
        let command = std::env::current_exe()?;
        let mut cmd = Command::new(command);
        cmd.arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--pair-worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
        }
        let mut worker = cmd.spawn()?;
        {
            let mut stdin = worker
                .stdin
                .take()
                .ok_or_else(|| HelperError::Pairing("missing pairing worker stdin".into()))?;
            let input_json = Zeroizing::new(
                serde_json::to_vec(&input).map_err(|e| HelperError::Pairing(e.to_string()))?,
            );
            stdin.write_all(&input_json)?;
            stdin.write_all(b"\n")?;
        }
        let stdout = worker
            .stdout
            .take()
            .ok_or_else(|| HelperError::Pairing("missing pairing worker stdout".into()))?;
        let listen_addr = tokio::task::spawn_blocking(move || -> Result<String, HelperError> {
            let mut line = String::new();
            BufReader::new(stdout).read_line(&mut line)?;
            serde_json::from_str::<String>(line.trim()).map_err(|_| {
                HelperError::Pairing("pairing worker did not report a listening address".into())
            })
        })
        .await
        .map_err(|e| HelperError::Pairing(e.to_string()))??;
        make_pair_qr(&*self.store.lock().await, &input, listen_addr)
    }

    fn handle_pair_status(&self, command: &str) -> NativeResponse {
        match read_pair_status(&self.data_dir) {
            Ok(Some(status)) => {
                NativeResponse::success(command, json!(WaitPairData::from_status(&status)))
            }
            Ok(None) => NativeResponse::success(command, json!(WaitPairData::none())),
            Err(error) => NativeResponse::failure(command, error.to_string(), json!(null)),
        }
    }

    async fn handle_wait_pair(&self, timeout_ms: Option<u64>) -> NativeResponse {
        let deadline = tokio::time::Instant::now()
            + Duration::from_millis(timeout_ms.unwrap_or(1_000).min(125_000));
        loop {
            let response = self.handle_pair_status("wait_pair");
            let stage = response.data["stage"].as_str();
            if stage == Some("paired") && self.pairing_mode == PairingMode::DetachedWorker {
                if let Ok(store) = PcKeyStore::load_or_create(&self.data_dir, None, || {
                    Err(HelperError::Keystore("keystore missing".into()))
                }) {
                    *self.store.lock().await = store;
                }
            }
            let waiting = stage == Some("listening")
                || (stage == Some("awaiting_sas") && response.data["pc_confirmed"].is_boolean());
            if !response.ok || !waiting || tokio::time::Instant::now() >= deadline {
                return response;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn handle_fill(
        &self,
        origin: String,
        top_level_origin: String,
        action: localpass_core::FillAction,
        phone_id: Option<String>,
        endpoint: Option<String>,
        timeout_ms: Option<u32>,
    ) -> NativeResponse<FillOutcome> {
        let action_str = match action {
            localpass_core::FillAction::Login => "login",
            localpass_core::FillAction::Totp => "totp",
        };
        match execute_fill(
            &self.store,
            FillParams {
                origin: &origin,
                top_level_origin: &top_level_origin,
                action: action_str,
                phone_id: phone_id.as_deref(),
                explicit_endpoint: endpoint.as_deref(),
                timeout_ms,
                allow_dev_localhost: self.dev_localhost_enabled(),
            },
        )
        .await
        {
            Ok(mut outcome) => NativeResponse {
                ok: true,
                cmd: "fill".into(),
                error: outcome.diagnostic.take(),
                data: outcome,
            },
            Err(error) => {
                let status = error.to_fill_status();
                NativeResponse::failure(
                    "fill",
                    error.to_string(),
                    FillOutcome {
                        status,
                        username: None,
                        secret: None,
                        max_use_ttl_ms: None,
                        received_at_ms: None,
                        origin,
                        diagnostic: None,
                    },
                )
            }
        }
    }
}

/// Runs the blocking Chrome/Edge Native Messaging stdio loop over `reader` and `writer`.
pub async fn run_stdio_loop_with_io<R: Read, W: Write>(
    service: PcHelperService,
    mut reader: R,
    mut writer: W,
) -> Result<(), HelperError> {
    while let Some(frame) = read_native_frame(&mut reader)? {
        let response = match serde_json::from_slice::<NativeRequest>(&frame) {
            Ok(request) => service.dispatch(request).await,
            Err(error) => Reply::Ordinary(NativeResponse::failure(
                "unknown",
                format!("invalid native messaging JSON: {error}"),
                serde_json::Value::Null,
            )),
        };
        let encoded = Zeroizing::new(
            serde_json::to_vec(&response).map_err(|e| HelperError::NativeFraming(e.to_string()))?,
        );
        write_native_frame(&mut writer, &encoded)?;
    }
    Ok(())
}

pub fn run_pair_worker(data_dir: &Path) -> Result<(), HelperError> {
    let mut input_json = Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .take(4096)
        .read_line(&mut input_json)?;
    let input: PairWorkerInput =
        serde_json::from_str(&input_json).map_err(|e| HelperError::Pairing(e.to_string()))?;
    drop(input_json);
    let listener_lock = acquire_listener(data_dir)?;
    let store = PcKeyStore::load_or_create(data_dir, None, || {
        let key = StaticKeypair::generate()?;
        Ok((Zeroizing::new(*key.private_bytes()), *key.public_bytes()))
    })?;
    tokio::runtime::Runtime::new()?.block_on(async move {
        let listener = TcpListener::bind(&input.bind).await?;
        let listen_addr = advertised_endpoint(listener.local_addr()?);
        let status = init_pair_status(data_dir, &input, listen_addr.clone())?;
        {
            let mut out = std::io::stdout().lock();
            serde_json::to_writer(&mut out, &listen_addr)
                .map_err(|e| HelperError::Pairing(e.to_string()))?;
            writeln!(out)?;
            out.flush()?;
        }
        run_pairing_listener(
            listener,
            data_dir.to_path_buf(),
            input,
            status,
            Arc::new(Mutex::new(store)),
            listener_lock,
        )
        .await
    })
}

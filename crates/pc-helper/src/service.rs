use anyhow::{anyhow, Context, Result};
use localpass_protocol::{FillStatus, StaticKeypair};
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use zeroize::Zeroize;

use crate::fill::{execute_fill, FillParams};
use crate::keystore::PcKeyStore;
use crate::native_messaging::{
    read_native_frame, write_native_frame, NativeRequest, NativeResponse,
};
use crate::pairing::{
    advertised_endpoint, build_qr_and_init_pending, generate_pairing_params, now_unix_secs,
    read_pending_pair, run_pairing_listener, DeviceInfoView, StartPairOutcome, WaitPairOutcome,
};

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

impl PcHelperService {
    pub fn open(
        data_dir: PathBuf,
        allow_dev_localhost: bool,
        pairing_mode: PairingMode,
    ) -> Result<Self> {
        let store = PcKeyStore::load_or_create(&data_dir, None, || {
            let kp = StaticKeypair::generate()?;
            Ok((
                zeroize::Zeroizing::new(*kp.private_bytes()),
                *kp.public_bytes(),
            ))
        })?;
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
        match req {
            NativeRequest::Status => self.handle_status().await,
            NativeRequest::StartPair { pc_name, bind_addr } => {
                self.handle_start_pair(pc_name, bind_addr).await
            }
            NativeRequest::WaitPair { timeout_ms } => self.handle_wait_pair(timeout_ms).await,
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
                self.handle_fill(
                    origin,
                    top_level_origin,
                    action,
                    phone_id,
                    endpoint,
                    timeout_ms,
                )
                .await
            }
        }
    }

    async fn handle_status(&self) -> NativeResponse {
        let guard = self.store.lock().await;
        let devices: Vec<DeviceInfoView> =
            guard.devices().iter().map(DeviceInfoView::from).collect();
        NativeResponse::success(
            "status",
            json!({
                "pc_id": guard.pc_id(),
                "pc_name": guard.pc_name(),
                "paired_count": devices.len(),
                "devices": devices,
            }),
        )
    }

    async fn handle_list_devices(&self) -> NativeResponse {
        let guard = self.store.lock().await;
        let devices: Vec<DeviceInfoView> =
            guard.devices().iter().map(DeviceInfoView::from).collect();
        NativeResponse::success("list_devices", json!({ "devices": devices }))
    }

    async fn handle_remove_device(&self, phone_id: String) -> NativeResponse {
        let mut guard = self.store.lock().await;
        match guard.remove_device(&phone_id) {
            Ok(removed) => NativeResponse::success(
                "remove_device",
                json!({ "removed": removed, "phone_id": phone_id }),
            ),
            Err(e) => NativeResponse::failure(
                "remove_device",
                e.to_string(),
                json!({ "removed": false, "phone_id": phone_id }),
            ),
        }
    }

    async fn handle_start_pair(
        &self,
        pc_name: Option<String>,
        bind_addr: Option<String>,
    ) -> NativeResponse {
        if let Some(name) = pc_name {
            let mut guard = self.store.lock().await;
            if let Err(e) = guard.set_pc_name(name) {
                return NativeResponse::failure("start_pair", e.to_string(), json!(null));
            }
        }

        let bind_target = bind_addr.unwrap_or_else(|| "0.0.0.0:0".to_string());
        let outcome = match self.pairing_mode {
            PairingMode::InProcess => self.start_in_process_pair(&bind_target).await,
            PairingMode::DetachedWorker => self.start_detached_pair(&bind_target).await,
        };

        match outcome {
            Ok(data) => NativeResponse::success("start_pair", serde_json::to_value(data).unwrap()),
            Err(e) => NativeResponse::failure("start_pair", e.to_string(), json!(null)),
        }
    }

    async fn start_in_process_pair(&self, bind_target: &str) -> Result<StartPairOutcome> {
        let (session_id, token, expires_at) = generate_pairing_params(None);
        let listener = TcpListener::bind(bind_target)
            .await
            .with_context(|| format!("failed to bind pairing listener on {}", bind_target))?;
        let listen_addr = advertised_endpoint(listener.local_addr()?);

        let outcome = {
            let guard = self.store.lock().await;
            build_qr_and_init_pending(
                &guard,
                &self.data_dir,
                session_id.clone(),
                token,
                expires_at,
                listen_addr.clone(),
            )?
        };

        let data_dir = self.data_dir.clone();
        let store = Arc::clone(&self.store);
        tokio::spawn(async move {
            if let Err(err) = run_pairing_listener(
                listener,
                data_dir,
                session_id,
                token,
                expires_at,
                listen_addr,
                store,
            )
            .await
            {
                tracing::debug!("pairing listener ended: {}", err);
            }
        });

        Ok(outcome)
    }

    async fn start_detached_pair(&self, bind_target: &str) -> Result<StartPairOutcome> {
        let (session_id, token, expires_at) = generate_pairing_params(None);
        let token_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, token);
        let exe = std::env::current_exe().context("failed to locate current executable")?;

        let mut cmd = Command::new(exe);
        cmd.arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--pair-worker")
            .arg("--worker-session-id")
            .arg(&session_id)
            .arg("--worker-token-b64")
            .arg(&token_b64)
            .arg("--worker-expires-at")
            .arg(expires_at.to_string())
            .arg("--worker-bind")
            .arg(bind_target)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
        }

        let mut child = cmd
            .spawn()
            .context("failed to spawn detached pair worker")?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("pair worker stdout missing"))?;

        let listen_addr = tokio::task::spawn_blocking(move || -> Result<String> {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let v: serde_json::Value = serde_json::from_str(line.trim())
                .with_context(|| format!("invalid pair worker handshake line: {:?}", line))?;
            v.get("listen_addr")
                .and_then(|s| s.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| anyhow!("pair worker did not report listen_addr"))
        })
        .await??;

        // Drop child handle without waiting; worker exits after pairing or 120s timeout.
        drop(child);

        let guard = self.store.lock().await;
        build_qr_and_init_pending(
            &guard,
            &self.data_dir,
            session_id,
            token,
            expires_at,
            listen_addr,
        )
    }

    async fn handle_wait_pair(&self, timeout_ms: Option<u64>) -> NativeResponse {
        let max_wait = Duration::from_millis(timeout_ms.unwrap_or(120_000).min(125_000));
        let deadline = tokio::time::Instant::now() + max_wait;

        loop {
            match read_pending_pair(&self.data_dir) {
                Ok(Some(state)) => {
                    if state.paired {
                        // Reload keystore in case detached pair worker wrote a new device to disk.
                        if let Ok(reloaded) =
                            PcKeyStore::load_or_create(&self.data_dir, None, || {
                                Err(anyhow!("keystore missing during wait_pair reload"))
                            })
                        {
                            let mut guard = self.store.lock().await;
                            *guard = reloaded;
                        }
                        let out = WaitPairOutcome {
                            paired: true,
                            phone_id: state.phone_id,
                            phone_name: state.phone_name,
                            sas: state.sas,
                            device: state.device,
                        };
                        return NativeResponse::success(
                            "wait_pair",
                            serde_json::to_value(out).unwrap(),
                        );
                    }
                    if let Some(err) = state.error {
                        return NativeResponse::failure(
                            "wait_pair",
                            err,
                            serde_json::to_value(WaitPairOutcome {
                                paired: false,
                                phone_id: None,
                                phone_name: None,
                                sas: None,
                                device: None,
                            })
                            .unwrap(),
                        );
                    }
                    if now_unix_secs() > state.expires_at {
                        return NativeResponse::failure(
                            "wait_pair",
                            "pairing token expired",
                            serde_json::to_value(WaitPairOutcome {
                                paired: false,
                                phone_id: None,
                                phone_name: None,
                                sas: None,
                                device: None,
                            })
                            .unwrap(),
                        );
                    }
                }
                Ok(None) => {
                    return NativeResponse::failure(
                        "wait_pair",
                        "no active pairing session",
                        serde_json::to_value(WaitPairOutcome {
                            paired: false,
                            phone_id: None,
                            phone_name: None,
                            sas: None,
                            device: None,
                        })
                        .unwrap(),
                    );
                }
                Err(e) => {
                    return NativeResponse::failure("wait_pair", e.to_string(), json!(null));
                }
            }

            if tokio::time::Instant::now() >= deadline {
                return NativeResponse::success(
                    "wait_pair",
                    serde_json::to_value(WaitPairOutcome {
                        paired: false,
                        phone_id: None,
                        phone_name: None,
                        sas: None,
                        device: None,
                    })
                    .unwrap(),
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn handle_fill(
        &self,
        origin: String,
        top_level_origin: String,
        action: String,
        phone_id: Option<String>,
        endpoint: Option<String>,
        timeout_ms: Option<u32>,
    ) -> NativeResponse {
        let mut guard = self.store.lock().await;
        match execute_fill(
            &mut guard,
            FillParams {
                origin: &origin,
                top_level_origin: &top_level_origin,
                action: &action,
                phone_id: phone_id.as_deref(),
                explicit_endpoint: endpoint.as_deref(),
                timeout_ms,
                allow_dev_localhost: self.allow_dev_localhost,
            },
        )
        .await
        {
            Ok(mut outcome) => {
                let val = serde_json::to_value(&outcome).unwrap_or(json!(null));
                let status = outcome.status;
                let diag = outcome.diagnostic.take();
                outcome.zeroize();
                if status == FillStatus::Approved {
                    NativeResponse::success("fill", val)
                } else {
                    NativeResponse {
                        ok: true,
                        cmd: "fill".to_string(),
                        data: val,
                        error: diag,
                    }
                }
            }
            Err(e) => NativeResponse::failure(
                "fill",
                e.to_string(),
                json!({ "status": "DENIED", "origin": origin }),
            ),
        }
    }
}

/// Runs the blocking Chrome/Edge Native Messaging stdio loop over `reader` and `writer`.
pub async fn run_stdio_loop_with_io<R: Read, W: Write>(
    service: PcHelperService,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    while let Some(frame) = read_native_frame(&mut reader)? {
        let resp = match serde_json::from_slice::<NativeRequest>(&frame) {
            Ok(req) => service.handle_request(req).await,
            Err(err) => NativeResponse::failure(
                "unknown",
                format!("invalid native messaging JSON: {}", err),
                json!(null),
            ),
        };
        let mut encoded = serde_json::to_vec(&resp)?;
        let write_res = write_native_frame(&mut writer, &encoded);
        encoded.zeroize();
        write_res?;
    }
    Ok(())
}

pub fn run_pair_worker(
    data_dir: &Path,
    session_id: String,
    token_b64: String,
    expires_at: u64,
    bind_addr: String,
) -> Result<()> {
    let raw_token = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &token_b64,
    )
    .context("invalid worker token_b64")?;
    let token: [u8; 16] = raw_token
        .try_into()
        .map_err(|_| anyhow!("worker token must be 16 bytes"))?;

    let store = PcKeyStore::load_or_create(data_dir, None, || {
        let kp = StaticKeypair::generate()?;
        Ok((
            zeroize::Zeroizing::new(*kp.private_bytes()),
            *kp.public_bytes(),
        ))
    })?;

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        let listener = TcpListener::bind(&bind_addr).await?;
        let listen_addr = advertised_endpoint(listener.local_addr()?);
        // Report bound address to parent on first stdout line, then close stdout.
        writeln!(
            std::io::stdout().lock(),
            "{}",
            json!({ "listen_addr": listen_addr })
        )?;
        let _ = std::io::stdout().flush();

        let store = Arc::new(Mutex::new(store));
        let _ = run_pairing_listener(
            listener,
            data_dir.to_path_buf(),
            session_id,
            token,
            expires_at,
            listen_addr,
            store,
        )
        .await;
        Ok::<(), anyhow::Error>(())
    })
}

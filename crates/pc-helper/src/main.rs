use anyhow::{Context, Result};
use clap::Parser;
use localpass_pc_helper::keystore::default_data_dir;
use localpass_pc_helper::native_messaging::build_native_manifest;
use localpass_pc_helper::native_messaging::NativeRequest;
use localpass_pc_helper::service::{
    run_pair_worker, run_stdio_loop_with_io, PairingMode, PcHelperService,
};
use std::io::{stdin, stdout};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "localpass-pc-helper",
    about = "LocalPass Chrome/Edge Native Messaging Helper"
)]
struct Cli {
    /// Directory for DPAPI-protected PC keypair and paired device metadata.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Allow http://localhost and http://127.0.0.1 origins for local development.
    #[arg(long)]
    allow_dev_localhost: bool,

    /// Run an interactive pairing test, printing the QR payload and waiting for a phone.
    #[arg(long)]
    pair_test: bool,

    /// Print Chrome/Edge Native Messaging host manifest JSON for the given extension ID.
    #[arg(long, value_name = "EXTENSION_ID")]
    print_manifest: Option<String>,

    /// Native Messaging caller origin supplied by Chromium.
    #[arg(value_name = "CALLER_ORIGIN")]
    caller_origin: Option<String>,

    /// Chromium parent window handle on Windows.
    #[arg(long)]
    parent_window: Option<String>,

    /// Internal detached pairing worker mode for one-shot Native Messaging calls.
    #[arg(long, hide = true)]
    pair_worker: bool,
    #[arg(long, hide = true)]
    worker_session_id: Option<String>,
    #[arg(long, hide = true)]
    worker_token_b64: Option<String>,
    #[arg(long, hide = true)]
    worker_expires_at: Option<u64>,
    #[arg(long, hide = true)]
    worker_bind: Option<String>,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);

    if let Some(ext_id) = cli.print_manifest {
        let exe_path = std::env::current_exe()
            .context("failed to resolve executable path")?
            .to_string_lossy()
            .to_string();
        let manifest = build_native_manifest(&exe_path, &[ext_id]);
        println!("{}", serde_json::to_string_pretty(&manifest)?);
        return Ok(());
    }

    if cli.pair_worker {
        let session_id = cli
            .worker_session_id
            .context("--worker-session-id required")?;
        let token_b64 = cli
            .worker_token_b64
            .context("--worker-token-b64 required")?;
        let expires_at = cli
            .worker_expires_at
            .context("--worker-expires-at required")?;
        let bind_addr = cli.worker_bind.unwrap_or_else(|| "0.0.0.0:0".to_string());
        return run_pair_worker(&data_dir, session_id, token_b64, expires_at, bind_addr);
    }

    let rt = tokio::runtime::Runtime::new()?;

    if cli.pair_test {
        return rt.block_on(async move {
            let service =
                PcHelperService::open(data_dir, cli.allow_dev_localhost, PairingMode::InProcess)?;
            let start = service
                .handle_request(NativeRequest::StartPair {
                    pc_name: None,
                    bind_addr: None,
                })
                .await;
            if !start.ok {
                anyhow::bail!("start_pair failed: {:?}", start.error);
            }
            println!("=== LocalPass Pairing QR Payload ===");
            println!("{}", start.data["qr_payload"].as_str().unwrap_or_default());
            println!(
                "Listening on: {}",
                start.data["listen_addr"].as_str().unwrap_or_default()
            );
            println!("Waiting up to 120s for phone pairing...");

            let wait = service
                .handle_request(NativeRequest::WaitPair {
                    timeout_ms: Some(120_000),
                })
                .await;
            println!("Pairing result: {}", serde_json::to_string_pretty(&wait)?);
            Ok(())
        });
    }

    if let Some(origin) = cli.caller_origin.as_deref() {
        let valid = origin
            .strip_prefix("chrome-extension://")
            .and_then(|id| id.strip_suffix('/'))
            .is_some_and(|id| {
                id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte))
            });
        anyhow::ensure!(valid, "invalid Native Messaging caller origin");
    }

    rt.block_on(async move {
        let service = PcHelperService::open(
            data_dir,
            cli.allow_dev_localhost,
            PairingMode::DetachedWorker,
        )?;
        let stdin_lock = stdin().lock();
        let stdout_lock = stdout().lock();
        run_stdio_loop_with_io(service, stdin_lock, stdout_lock).await
    })
}

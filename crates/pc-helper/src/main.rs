use anyhow::{Context, Result};
use clap::Parser;
use localpass_pc_helper::keystore::default_data_dir;
use localpass_pc_helper::native_messaging::build_native_manifest;
use localpass_pc_helper::native_messaging::read_secure_native_frame;
use localpass_pc_helper::native_messaging::NativeRequest;
use localpass_pc_helper::service::{
    run_pair_worker, run_stdio_loop_with_io, PairingMode, PcHelperService,
};
use std::io::{stdin, stdout, Cursor, Read, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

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
}

fn write_cli_line(line: &str) -> Result<()> {
    let mut out = stdout().lock();
    writeln!(out, "{line}")?;
    out.flush()?;
    Ok(())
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
        write_cli_line(&serde_json::to_string_pretty(&manifest)?)?;
        return Ok(());
    }

    if cli.pair_worker {
        return Ok(run_pair_worker(&data_dir)?);
    }

    let rt = tokio::runtime::Runtime::new()?;

    if cli.pair_test {
        return rt.block_on(async move {
            let service =
                PcHelperService::open(data_dir, cli.allow_dev_localhost, PairingMode::InProcess)?;
            let start = service.start_pair_cli(None).await?;
            write_cli_line("=== LocalPass Pairing QR Payload ===")?;
            write_cli_line(start.qr_payload.as_str())?;
            write_cli_line(&format!("Listening on: {}", start.listen_addr))?;
            let timeout = std::time::Duration::from_secs(120);
            tokio::time::timeout(timeout, async {
                let awaiting = service
                    .handle_request(NativeRequest::WaitPair {
                        timeout_ms: Some(120_000),
                    })
                    .await;
                anyhow::ensure!(
                    awaiting.data["stage"] == "awaiting_sas",
                    "pairing did not reach SAS confirmation"
                );
                let sas = awaiting.data["sas"]
                    .as_str()
                    .context("missing pairing SAS")?;
                write_cli_line(&format!("6-digit SAS: {sas}"))?;
                write_cli_line("Confirm the phone shows this code by typing yes:")?;
                let confirmed = tokio::task::spawn_blocking(|| {
                    let mut line = String::new();
                    stdin().read_line(&mut line).map(|_| line.trim() == "yes")
                })
                .await??;
                let response = service
                    .handle_request(NativeRequest::ConfirmPair {
                        session_id: start.session_id,
                        confirmed,
                    })
                    .await;
                anyhow::ensure!(response.ok, "pairing confirmation failed");
                loop {
                    let status = service.handle_request(NativeRequest::GetPairStatus).await;
                    match status.data["stage"].as_str() {
                        Some("paired") => {
                            write_cli_line("Pairing complete.")?;
                            return Ok::<_, anyhow::Error>(());
                        }
                        Some("awaiting_sas") => {
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await
                        }
                        _ => anyhow::bail!("Pairing rejected or expired"),
                    }
                }
            })
            .await??;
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
        let first = match read_secure_native_frame(&mut stdin().lock())? {
            Some(frame) => frame,
            None => return Ok(()),
        };
        #[derive(serde::Deserialize)]
        struct CommandHeader {
            cmd: String,
        }
        let command = serde_json::from_slice::<CommandHeader>(&first)
            .ok()
            .map(|header| header.cmd);
        if command.as_deref().is_some_and(|cmd| {
            matches!(
                cmd,
                "save_quote" | "save_status" | "save_cancel" | "save_password"
            )
        }) {
            return Ok(localpass_pc_helper::save_native::run(&first, &service).await?);
        }
        let mut framed = Zeroizing::new(Vec::with_capacity(first.len() + 4));
        framed.extend_from_slice(&(first.len() as u32).to_le_bytes());
        framed.extend_from_slice(&first);
        drop(first);
        let stdin_lock = stdin().lock();
        let stdout_lock = stdout().lock();
        run_stdio_loop_with_io(
            service,
            Cursor::new(&*framed).chain(stdin_lock),
            stdout_lock,
        )
        .await?;
        Ok(())
    })
}

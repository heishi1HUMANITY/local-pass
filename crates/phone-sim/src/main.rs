use anyhow::Result;
use clap::{Parser, Subcommand};
use localpass_phone_sim::error::PhoneError;
use localpass_phone_sim::pair::{
    pair_with_pc_json, read_bounded_qr_from_reader, MAX_QR_INPUT_BYTES,
};
use localpass_phone_sim::server::{start_phone_server, ServeConfig};
use localpass_phone_sim::state::{default_data_dir, PhoneState};
use localpass_vault::{NewVaultEntry, OfflineBackup, RecoveryKey};
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const MAX_SECRET_LINE_BYTES: usize = 4096;

#[derive(Debug, Parser)]
#[command(
    name = "localpass-phone-sim",
    about = "LocalPass Phone Simulator CLI & Approval Gate"
)]
struct Cli {
    /// Directory for phone identity, paired PCs, and encrypted vault.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize phone simulator identity and zero-knowledge encrypted vault.
    Init {
        #[arg(long)]
        name: Option<String>,
    },
    /// Manage credentials in the local encrypted vault.
    Vault {
        #[command(subcommand)]
        action: VaultCommands,
    },
    /// Export or restore LPBK offline encrypted backups.
    Backup {
        #[command(subcommand)]
        action: BackupCommands,
    },
    /// Pair with a PC using a Pairing QR file path or `-` to read JSON from stdin.
    Pair {
        qr_file_or_stdin: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        yes_trust_sas: bool,
    },
    /// Manage 0x03 remote password save policy (changes persist to disk and take effect on `serve` startup/restart).
    Save {
        #[command(subcommand)]
        action: SaveCommands,
    },
    /// Serve Noise_KK fill/save listener, mDNS advertisement, and Approval Gate HTTP UI.
    Serve {
        #[arg(long, default_value = "0.0.0.0:0")]
        bind: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:8765")]
        ui_bind: SocketAddr,
        #[arg(long)]
        no_mdns: bool,
        #[arg(long, conflicts_with = "auto_deny")]
        auto_approve: bool,
        #[arg(long, conflicts_with = "auto_approve")]
        auto_deny: bool,
        #[arg(long)]
        allow_dev_localhost: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SaveCommands {
    /// Show device-level and per-PC 0x03 remote save authorization state.
    Status,
    /// Enable device-level 0x03 remote save gate (takes effect on `serve` startup/restart).
    Enable,
    /// Disable device-level 0x03 remote save gate (takes effect on `serve` startup/restart).
    Disable,
    /// Authorize 0x03 remote save for a specific paired PC (takes effect on `serve` startup/restart).
    AllowPeer {
        #[arg(long)]
        pc_id: String,
    },
    /// Revoke 0x03 remote save for a specific paired PC (takes effect on `serve` startup/restart).
    RevokePeer {
        #[arg(long)]
        pc_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum VaultCommands {
    /// Add a credential entry to the encrypted vault (reads password, and optional TOTP seed, from stdin).
    Add {
        #[arg(long)]
        origin: String,
        #[arg(long)]
        username: String,
        /// Read a Base32 TOTP seed from the second line of stdin.
        #[arg(long)]
        with_totp: bool,
        #[arg(long)]
        allow_subdomains: bool,
    },
    /// List stored origins and usernames (secrets remain redacted).
    List,
}

#[derive(Debug, Subcommand)]
enum BackupCommands {
    /// Export vault snapshot to an LPBK encrypted backup file.
    Export {
        #[arg(long)]
        out: PathBuf,
        /// Read optional backup passphrase from stdin.
        #[arg(long)]
        with_passphrase: bool,
    },
    /// Restore an LPBK encrypted backup into the local vault (reads Recovery Key from stdin).
    Restore {
        #[arg(long, name = "in")]
        input: PathBuf,
        /// Read optional backup passphrase from the second line of stdin.
        #[arg(long)]
        with_passphrase: bool,
    },
}

/// Reads a single bounded secret line byte-by-byte into `Zeroizing` storage without
/// over-reading past `\n` so sequential reads work across both pipes and TTYs.
fn read_secret_line_from<R: Read>(
    reader: &mut R,
    prompt: Option<&str>,
    max_bytes: usize,
    trim_ws: bool,
) -> Result<Zeroizing<String>, PhoneError> {
    if let Some(prompt) = prompt {
        let mut err = std::io::stderr().lock();
        err.write_all(prompt.as_bytes())?;
        err.flush()?;
    }

    let limit = max_bytes.saturating_add(2);
    let mut raw = Zeroizing::new(Vec::with_capacity(limit));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match reader.read(&mut *byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if raw.len() >= limit {
                    return Err(PhoneError::CliInput(format!(
                        "secret input exceeds {max_bytes} bytes"
                    )));
                }
                raw.push(byte[0]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(PhoneError::Io(e)),
        }
    }
    if raw.last() == Some(&b'\r') {
        raw.pop();
    }

    let text = Zeroizing::new(String::from_utf8(std::mem::take(&mut *raw)).map_err(|e| {
        let mut bad = e.into_bytes();
        bad.zeroize();
        PhoneError::CliInput("secret input must be valid UTF-8".into())
    })?);

    let out = if trim_ws {
        Zeroizing::new(text.trim().to_string())
    } else {
        text
    };
    if out.is_empty() || out.len() > max_bytes {
        return Err(PhoneError::CliInput(format!(
            "secret input must be 1..={max_bytes} bytes"
        )));
    }
    Ok(out)
}

fn read_secret_line_stdin(
    prompt: &str,
    max_bytes: usize,
    trim_ws: bool,
) -> Result<Zeroizing<String>, PhoneError> {
    let is_tty = std::io::stdin().is_terminal();
    let mut stdin = std::io::stdin().lock();
    read_secret_line_from(&mut stdin, is_tty.then_some(prompt), max_bytes, trim_ws)
}

fn load_cli_qr_json(arg: &str, yes_trust_sas: bool) -> Result<Zeroizing<String>, PhoneError> {
    let trimmed = arg.trim_start_matches('\u{FEFF}').trim();
    if trimmed.starts_with('{') {
        return Err(PhoneError::CliInput(
            "raw QR JSON on command line is prohibited; pass a file path or '-' for stdin".into(),
        ));
    }
    if trimmed == "-" {
        if yes_trust_sas {
            let mut stdin = std::io::stdin().lock();
            return read_bounded_qr_from_reader(&mut stdin);
        }
        // Single-line read keeps line 2 free for interactive SAS confirmation ("yes").
        return read_secret_line_stdin("Paste Pairing QR JSON: ", MAX_QR_INPUT_BYTES, true);
    }
    let path = Path::new(trimmed);
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err)
            if err.kind() == std::io::ErrorKind::PermissionDenied
                && fs::metadata(path).is_ok_and(|meta| meta.is_dir()) =>
        {
            return Err(PhoneError::InvalidQrInput(
                "QR input path is a directory".into(),
            ));
        }
        Err(err) => return Err(PhoneError::Io(err)),
    };
    if file.metadata().is_ok_and(|meta| meta.is_dir()) {
        return Err(PhoneError::InvalidQrInput(
            "QR input path is a directory".into(),
        ));
    }
    read_bounded_qr_from_reader(&mut file)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);

    match cli.command {
        Commands::Init { name } => {
            let state = PhoneState::init(&data_dir, name)?;
            println!(
                "Initialized phone-sim '{}' (phone_id={}) in {}",
                state.phone_name,
                state.phone_id,
                data_dir.display()
            );
            Ok(())
        }
        Commands::Vault { action } => {
            let state = PhoneState::load_or_init(&data_dir, None)?;
            let mut vault = state.open_unlocked_vault()?;
            match action {
                VaultCommands::Add {
                    origin,
                    username,
                    with_totp,
                    allow_subdomains,
                } => {
                    let mut secret = read_secret_line_stdin(
                        "Credential secret: ",
                        MAX_SECRET_LINE_BYTES,
                        false,
                    )?;
                    let mut totp = if with_totp {
                        Some(read_secret_line_stdin(
                            "TOTP Base32 seed: ",
                            MAX_SECRET_LINE_BYTES,
                            true,
                        )?)
                    } else {
                        None
                    };
                    let entry = vault.add_entry(NewVaultEntry {
                        origin,
                        allow_subdomains,
                        username,
                        secret: std::mem::take(&mut *secret),
                        totp_secret: totp.as_mut().map(|t| std::mem::take(&mut **t)),
                    })?;
                    println!(
                        "Added entry {} for {} (username={})",
                        entry.entry_id, entry.origin, entry.username
                    );
                }
                VaultCommands::List => {
                    let entries = vault.list_entries()?;
                    if entries.is_empty() {
                        println!("Vault is empty.");
                    } else {
                        for e in entries {
                            println!(
                                "{} | {} | user={} | subdomains={} | totp={}",
                                e.entry_id,
                                e.origin,
                                e.username,
                                e.allow_subdomains,
                                e.totp_secret.is_some()
                            );
                        }
                    }
                }
            }
            Ok(())
        }
        Commands::Backup { action } => {
            let state = PhoneState::load_or_init(&data_dir, None)?;
            let mut vault = state.open_unlocked_vault()?;
            match action {
                BackupCommands::Export {
                    out,
                    with_passphrase,
                } => {
                    let passphrase = if with_passphrase {
                        Some(read_secret_line_stdin(
                            "Backup passphrase: ",
                            MAX_SECRET_LINE_BYTES,
                            false,
                        )?)
                    } else {
                        None
                    };
                    let snapshot = vault.export_snapshot()?;
                    let rk = RecoveryKey::generate();
                    let lpbk = OfflineBackup::export(
                        &snapshot,
                        &rk,
                        passphrase.as_deref().map(|s| s.as_str()),
                    )?;
                    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&out, &lpbk)?;
                    println!("Exported LPBK backup to {}", out.display());
                    println!("Recovery Key: {}", rk.to_formatted_string());
                }
                BackupCommands::Restore {
                    input,
                    with_passphrase,
                } => {
                    let recovery_key =
                        read_secret_line_stdin("Recovery Key: ", MAX_SECRET_LINE_BYTES, true)?;
                    let passphrase = if with_passphrase {
                        Some(read_secret_line_stdin(
                            "Backup passphrase: ",
                            MAX_SECRET_LINE_BYTES,
                            false,
                        )?)
                    } else {
                        None
                    };
                    let rk = RecoveryKey::from_formatted_str(&recovery_key)?;
                    let bytes = fs::read(&input)?;
                    let snapshot = OfflineBackup::restore(
                        &bytes,
                        &rk,
                        passphrase.as_deref().map(|s| s.as_str()),
                    )?;
                    let count = snapshot.entries.len();
                    vault.restore_snapshot(snapshot)?;
                    println!(
                        "Restored {} vault entry(ies) from {}",
                        count,
                        input.display()
                    );
                }
            }
            Ok(())
        }
        Commands::Pair {
            qr_file_or_stdin,
            endpoint,
            yes_trust_sas,
        } => {
            let qr_json = load_cli_qr_json(&qr_file_or_stdin, yes_trust_sas)?;
            let mut state = PhoneState::load_or_init(&data_dir, None)?;
            let rt = tokio::runtime::Runtime::new()?;
            let res = rt.block_on(pair_with_pc_json(
                &mut state,
                &qr_json,
                endpoint.as_deref(),
                |sas| {
                    if yes_trust_sas {
                        return Ok(true);
                    }
                    println!("6-digit SAS: {sas}");
                    println!("Confirm the PC shows this code by typing yes:");
                    let mut reply = String::new();
                    std::io::stdin().read_line(&mut reply)?;
                    Ok(reply.trim() == "yes")
                },
            ))?;
            println!("Paired with PC '{}' ({})", res.pc_name, res.pc_id);
            println!("Endpoint: {}", res.endpoint);
            println!("6-digit SAS: {}", res.sas);
            Ok(())
        }
        Commands::Save { action } => {
            let mut state = PhoneState::load(&data_dir)?;
            match action {
                SaveCommands::Status => {
                    println!(
                        "Remote 0x03 Save: {}",
                        if state.remote_save_enabled() {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    );
                    if state.paired_pcs.is_empty() {
                        println!("No paired PCs.");
                    } else {
                        for pc in &state.paired_pcs {
                            println!(
                                "{} | {} | save_enabled={}",
                                pc.pc_id,
                                pc.pc_name,
                                pc.save_enabled()
                            );
                        }
                    }
                }
                SaveCommands::Enable => {
                    state.set_remote_save_enabled(true)?;
                    println!("Enabled device-level 0x03 remote save (restart `serve` if already running).");
                }
                SaveCommands::Disable => {
                    state.set_remote_save_enabled(false)?;
                    println!("Disabled device-level 0x03 remote save (restart `serve` if already running).");
                }
                SaveCommands::AllowPeer { pc_id } => {
                    if !state.set_peer_save_enabled(&pc_id, true)? {
                        return Err(
                            PhoneError::State(format!("paired PC '{pc_id}' not found")).into()
                        );
                    }
                    println!(
                        "Authorized 0x03 remote save for peer '{pc_id}' (restart `serve` if already running)."
                    );
                }
                SaveCommands::RevokePeer { pc_id } => {
                    if !state.set_peer_save_enabled(&pc_id, false)? {
                        return Err(
                            PhoneError::State(format!("paired PC '{pc_id}' not found")).into()
                        );
                    }
                    println!(
                        "Revoked 0x03 remote save for peer '{pc_id}' (restart `serve` if already running)."
                    );
                }
            }
            Ok(())
        }
        Commands::Serve {
            bind,
            ui_bind,
            no_mdns,
            auto_approve,
            auto_deny,
            allow_dev_localhost,
        } => {
            let state = PhoneState::load(&data_dir)?;
            let phone_id = state.phone_id.clone();
            let remote_save_enabled = state.remote_save_enabled();
            let allowed_peers = state
                .paired_pcs
                .iter()
                .filter(|pc| pc.save_enabled())
                .count();
            let rt = tokio::runtime::Runtime::new()?;
            Ok(rt.block_on(async move {
                let server = start_phone_server(
                    state,
                    ServeConfig {
                        bind_addr: bind,
                        ui_bind_addr: ui_bind,
                        enable_mdns: !no_mdns,
                        allow_dev_localhost,
                        auto_approve,
                        auto_deny,
                    },
                )
                .await?;
                println!(
                    "phone-sim serving Noise_KK on {} (phone_id={})",
                    server.listen_addr, phone_id
                );
                if remote_save_enabled {
                    println!("Remote 0x03 Save: enabled ({allowed_peers} peer(s) allowed)");
                } else {
                    println!("Remote 0x03 Save: disabled");
                }
                if let Some(ui) = server.ui_addr {
                    println!("Approval Gate UI listening at http://{}/", ui);
                } else if auto_approve {
                    println!("Approval Gate mode: --auto-approve");
                } else if auto_deny {
                    println!("Approval Gate mode: --auto-deny");
                }
                tokio::signal::ctrl_c().await?;
                server.abort();
                Ok::<_, anyhow::Error>(())
            })?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_secret_line_handles_exact_max_crlf_and_sequential_reads() {
        let exact = format!("{}\r\nsecond-line\n", "x".repeat(8));
        let mut cursor = Cursor::new(exact.as_bytes());
        let first = read_secret_line_from(&mut cursor, None, 8, false).unwrap();
        assert_eq!(first.as_str(), "xxxxxxxx");
        let second = read_secret_line_from(&mut cursor, None, 32, false).unwrap();
        assert_eq!(second.as_str(), "second-line");

        // Preserves leading/trailing spaces when trim_ws == false
        let mut spaced = Cursor::new(b"  pw with spaces  \n");
        let pw = read_secret_line_from(&mut spaced, None, 64, false).unwrap();
        assert_eq!(pw.as_str(), "  pw with spaces  ");

        // Trims whitespace when trim_ws == true
        let mut key = Cursor::new(b"  ABCD-1234  \r\n");
        let k = read_secret_line_from(&mut key, None, 64, true).unwrap();
        assert_eq!(k.as_str(), "ABCD-1234");
    }

    #[test]
    fn read_secret_line_rejects_empty_oversize_and_invalid_utf8() {
        let mut empty = Cursor::new(b"\r\n");
        assert!(read_secret_line_from(&mut empty, None, 32, false).is_err());

        let mut oversize = Cursor::new(b"123456789\n");
        assert!(read_secret_line_from(&mut oversize, None, 8, false).is_err());

        let mut bad_utf8 = Cursor::new(vec![0xff, 0xfe, b'\n']);
        assert!(read_secret_line_from(&mut bad_utf8, None, 32, false).is_err());
    }

    #[test]
    fn load_cli_qr_json_rejects_inline_json() {
        let err = load_cli_qr_json(r#"{"v":1}"#, true).unwrap_err();
        assert!(matches!(err, PhoneError::CliInput(_)));

        let bom_err = load_cli_qr_json("\u{FEFF}{\"v\":1}", true).unwrap_err();
        assert!(matches!(bom_err, PhoneError::CliInput(_)));
    }

    #[test]
    fn cli_parses_save_policy_subcommands() {
        assert!(Cli::try_parse_from(["localpass-phone-sim", "save", "status"]).is_ok());
        assert!(Cli::try_parse_from(["localpass-phone-sim", "save", "enable"]).is_ok());
        assert!(Cli::try_parse_from(["localpass-phone-sim", "save", "disable"]).is_ok());
        assert!(Cli::try_parse_from([
            "localpass-phone-sim",
            "save",
            "allow-peer",
            "--pc-id",
            "pc-1"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "localpass-phone-sim",
            "save",
            "revoke-peer",
            "--pc-id",
            "pc-1"
        ])
        .is_ok());
    }
}

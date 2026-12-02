use anyhow::Result;
use clap::{Parser, Subcommand};
use localpass_phone_sim::pair::pair_with_pc;
use localpass_phone_sim::server::{start_phone_server, ServeConfig};
use localpass_phone_sim::state::{default_data_dir, PhoneState};
use localpass_vault::{NewVaultEntry, OfflineBackup, RecoveryKey};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use zeroize::Zeroize;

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
    /// Pair with a PC using the Pairing QR JSON string or file path.
    Pair {
        qr_json_or_file: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        yes_trust_sas: bool,
    },
    /// Serve Noise_KK fill listener, mDNS advertisement, and Approval Gate HTTP UI.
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
enum VaultCommands {
    /// Add a credential entry to the encrypted vault.
    Add {
        #[arg(long)]
        origin: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        secret: String,
        #[arg(long)]
        totp: Option<String>,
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
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Restore an LPBK encrypted backup into the local vault.
    Restore {
        #[arg(long, name = "in")]
        input: PathBuf,
        #[arg(long)]
        recovery_key: String,
        #[arg(long)]
        passphrase: Option<String>,
    },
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
                    mut secret,
                    mut totp,
                    allow_subdomains,
                } => {
                    let entry = vault.add_entry(NewVaultEntry {
                        origin,
                        allow_subdomains,
                        username,
                        secret: std::mem::take(&mut secret),
                        totp_secret: totp.take(),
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
                    mut passphrase,
                } => {
                    let snapshot = vault.export_snapshot()?;
                    let rk = RecoveryKey::generate();
                    let lpbk = OfflineBackup::export(&snapshot, &rk, passphrase.as_deref())?;
                    if let Some(ref mut p) = passphrase {
                        p.zeroize();
                    }
                    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&out, &lpbk)?;
                    println!("Exported LPBK backup to {}", out.display());
                    println!("Recovery Key: {}", rk.to_formatted_string());
                }
                BackupCommands::Restore {
                    input,
                    recovery_key,
                    mut passphrase,
                } => {
                    let rk = RecoveryKey::from_formatted_str(&recovery_key)?;
                    let bytes = fs::read(&input)?;
                    let snapshot = OfflineBackup::restore(&bytes, &rk, passphrase.as_deref())?;
                    if let Some(ref mut p) = passphrase {
                        p.zeroize();
                    }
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
            qr_json_or_file,
            endpoint,
            yes_trust_sas,
        } => {
            let mut state = PhoneState::load_or_init(&data_dir, None)?;
            let rt = tokio::runtime::Runtime::new()?;
            let res = rt.block_on(pair_with_pc(
                &mut state,
                &qr_json_or_file,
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
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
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
                if let Some(ui) = server.ui_addr {
                    println!("Approval Gate UI listening at http://{}/", ui);
                } else if auto_approve {
                    println!("Approval Gate mode: --auto-approve");
                } else if auto_deny {
                    println!("Approval Gate mode: --auto-deny");
                }
                tokio::signal::ctrl_c().await?;
                server.abort();
                Ok(())
            })
        }
    }
}

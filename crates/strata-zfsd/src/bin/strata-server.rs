use std::path::PathBuf;

use clap::{Parser, Subcommand};
use strata_proto::crypto::Ed25519Seed;
use strata_zfsd::admin::{self, ScrubVerifyMode};
use strata_zfsd::config::ServerConfig;
use strata_zfsd::mountd::MountClient;

#[derive(Parser)]
#[command(about = "Strata server administration")]
struct Args {
    #[arg(long, default_value = "/etc/strata/server.json")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generates an Ed25519 keypair; writes the private key (0600) to --out when given.
    Keygen {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Prints the Ed25519 public key for a private key file (or --server for this server's key).
    Pubkey {
        path: Option<PathBuf>,
        #[arg(long)]
        server: bool,
    },
    /// Issues or revokes an ephemeral Role::RestoreOnly token in the running strata-zfsd.
    RestoreToken {
        /// Client name, or "revoke" followed by the client name.
        first: String,
        second: Option<String>,
        #[arg(long, default_value = "30m")]
        ttl: String,
        #[arg(long)]
        admin_socket: Option<PathBuf>,
    },
    /// Lists pool health and every source with its newest snapshot.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Logs stale sources and exits 1 if there are any.
    CheckStale {
        #[arg(long)]
        textfile: Option<PathBuf>,
    },
    /// Checks pool scrub health and optionally verifies block/disk manifests over RO clones.
    ScrubReport {
        #[arg(long, default_value = "35d")]
        max_scrub_age: String,
        #[arg(long, conflicts_with = "verify_data")]
        verify_manifests: bool,
        #[arg(long, conflicts_with = "verify_manifests")]
        verify_data: bool,
        #[arg(long)]
        textfile: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Destroys a source's dataset and every snapshot of it.
    Forget {
        target: String,
        #[arg(long)]
        yes: bool,
    },
}

fn main() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    strata_zfsd::init_logging();
    let args = Args::parse();
    match args.cmd {
        Cmd::Keygen { out } => {
            let seed = Ed25519Seed::generate();
            if let Some(path) = out {
                admin::write_private_key(&path, &seed)?;
                println!("{}", seed.public_key());
            } else {
                let priv_enc = seed.encode();
                println!("private: {}", *priv_enc);
                println!("public:  {}", seed.public_key());
            }
            Ok(())
        }
        Cmd::Pubkey { path, server } => {
            if server {
                let cfg = ServerConfig::load(&args.config)?;
                let pk = admin::pubkey_from_path(Some(&cfg.server_key_path()))?;
                println!("{pk}");
            } else {
                let pk = admin::pubkey_from_path(path.as_deref())?;
                println!("{pk}");
            }
            Ok(())
        }
        Cmd::RestoreToken { first, second, ttl, admin_socket } => {
            let sock = match admin_socket {
                Some(p) => p,
                None => ServerConfig::load(&args.config)
                    .map(|c| c.resolved_admin_socket())
                    .unwrap_or_else(|_| PathBuf::from("/run/strata/admin.sock")),
            };
            if first == "revoke" {
                let client =
                    second.ok_or_else(|| anyhow::anyhow!("usage: strata-server restore-token revoke <client>"))?;
                admin::revoke_restore_tokens(&sock, &client)?;
            } else {
                if second.is_some() {
                    anyhow::bail!("unexpected extra argument; to revoke use `restore-token revoke <client>`");
                }
                let ttl_secs = admin::parse_ttl(&ttl)?;
                let tok = admin::issue_restore_token(&sock, &first, ttl_secs)?;
                println!("{}", *tok);
            }
            Ok(())
        }
        Cmd::Status { json } => {
            let cfg = ServerConfig::load(&args.config)?;
            let zfs = strata_zfs::Real::default();
            let now = strata_proto::names::unix_now();
            let report = admin::status_report(&cfg, &zfs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report.to_json(now))?);
            } else {
                print!("{}", report.render_text(now));
            }
            Ok(())
        }
        Cmd::CheckStale { textfile } => {
            let cfg = ServerConfig::load(&args.config)?;
            let zfs = strata_zfs::Real::default();
            if admin::check_stale(&cfg, &zfs, textfile.as_deref())? {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::ScrubReport { max_scrub_age, verify_manifests, verify_data, textfile, json } => {
            let cfg = ServerConfig::load(&args.config)?;
            let max_age_secs = admin::parse_max_scrub_age(&max_scrub_age)?;
            let verify_mode = if verify_data {
                ScrubVerifyMode::Data
            } else if verify_manifests {
                ScrubVerifyMode::Manifests
            } else {
                ScrubVerifyMode::None
            };
            let zfs = strata_zfs::Real::default();
            let mount = MountClient::for_config(&cfg, &zfs);
            let now = strata_proto::names::unix_now();
            let report =
                admin::execute_scrub_report(&cfg, &zfs, &mount, max_age_secs, verify_mode, textfile.as_deref(), now)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", admin::scrub_report_text(&report, now));
            }
            if !report.ok {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Forget { target, yes } => {
            let cfg = ServerConfig::load(&args.config)?;
            let zfs = strata_zfs::Real::default();
            admin::forget(&cfg, &zfs, &target, yes)
        }
    }
}

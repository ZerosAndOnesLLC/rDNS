mod auth;
mod cache;
mod config;
mod control;
mod dnssec;
mod fasthash;
mod listener;
mod metrics;
mod protocol;
mod resolver;
mod rpz;
mod security;
mod server;
#[cfg(unix)]
mod single_instance;

use clap::Parser;
use std::path::PathBuf;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "rdns", version, about = "High-performance DNS server")]
struct Args {
    /// Path to configuration file
    #[arg(short, long, default_value = "/etc/rdns/rdns.toml")]
    config: PathBuf,

    /// Validate config and exit
    #[arg(long)]
    check_config: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // Make aws-lc-rs the process-wide rustls provider before any TLS use.
    // If another dependency ever compiles in a second provider, rustls can no
    // longer pick one automatically and `ServerConfig::builder()` panics.
    // Err means one is already installed, which is fine.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let cfg = config::Config::load(&args.config)?;

    if args.check_config {
        println!("Configuration OK");
        return Ok(());
    }

    // Refuse to start when another instance actually holds the lock; warn
    // and continue when the lockfile path isn't writable, so existing
    // appliances that haven't yet upgraded their rc.d don't get bricked.
    #[cfg(unix)]
    let _instance_lock = match single_instance::acquire("rdns") {
        Ok(lock) => Some(lock),
        Err(single_instance::InstanceLockError::AlreadyRunning(pid)) => {
            eprintln!("rdns: another instance is already running (pid {pid})");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("rdns: warning: singleton lock unavailable: {e} (continuing)");
            None
        }
    };

    // Hold guard for process lifetime — drops only on shutdown, which
    // flushes the async log drain thread. Never discard or shadow.
    let _log_guard = config::init_logging(&cfg.logging);
    listener::set_query_log_enabled(cfg.logging.query_log);
    listener::set_query_timeout_ms(cfg.resolver.query_timeout_ms);

    info!(
        version = env!("CARGO_PKG_VERSION"),
        mode = ?cfg.server.mode,
        "rDNS starting"
    );

    server::run(cfg).await
}

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use dotwall::{
    config::{Config, DEFAULT_CONFIG},
    daemon, policy,
};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "dotwall", version, about = "Credential protection daemon")]
struct Cli {
    /// Path to eBPF object file
    #[arg(long, default_value = "target/ebpf/dotwall-ebpf.bpf.o")]
    ebpf: PathBuf,

    /// YAML configuration file
    #[arg(long, default_value = DEFAULT_CONFIG)]
    config: PathBuf,

    /// Override the configured control socket
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Validate configuration and resolve protected inodes without loading BPF
    #[arg(long)]
    check: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config_path = std::env::current_dir()?.join(cli.config);
    let config = Config::load(&config_path)?;

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or(EnvFilter::try_new(&config.daemon.log_level)?),
        )
        .with_writer(std::io::stderr)
        .try_init()
        .map_err(|error| anyhow::anyhow!("cannot initialize logging: {error}"))?;

    if cli.check {
        let daemon_path = std::fs::canonicalize(std::env::current_exe()?)?;
        let snapshot =
            policy::snapshot(&config, &daemon_path).context("failed to resolve policy")?;
        println!(
            "configuration valid: {} registrations, {} protected inodes",
            config.registrations.len(),
            snapshot.paths.len()
        );

        return Ok(());
    }

    daemon::run(config_path, config, cli.ebpf, cli.socket).await
}

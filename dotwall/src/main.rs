mod tracefs;

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

#[derive(Parser)]
#[command(name = "dotwall", about = "Credential protection daemon")]
struct Cli {
    /// Path to eBPF object file
    #[arg(long, default_value = "target/ebpf/dotwall-ebpf.bpf.o")]
    ebpf: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let ebpf_bytes = std::fs::read(&cli.ebpf)
        .with_context(|| format!("failed to read eBPF object: {}", cli.ebpf.display()))?;

    tracefs::validate_kernel_layout().context("kernel tracepoint layout validation failed")?;

    let _ebpf = aya::EbpfLoader::new()
        .load(&ebpf_bytes)
        .context("failed to load eBPF programs")?;

    println!("dotwall daemon starting...");
    // TODO: attach LSM hooks, start event loop

    Ok(())
}

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "dotwall-ctl", about = "Control the dotwall daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Register a binary or script for credential access
    Register {
        /// Path to the binary or script
        #[arg(long)]
        path: PathBuf,

        /// User ID to grant access for
        #[arg(long)]
        uid: u32,

        /// Access mode: read, config, or both
        #[arg(long)]
        access: String,
    },

    /// Unregister a binary or script
    Unregister {
        /// Path to the binary or script
        #[arg(long)]
        path: PathBuf,
    },

    /// List current registrations
    List,

    /// Query a specific process
    Query {
        /// Process ID to query
        #[arg(long)]
        pid: u32,
    },

    /// Reload daemon configuration
    Reload,

    /// View recent deny events
    Log {
        /// Number of recent events to show
        #[arg(long, default_value = "20")]
        last: usize,

        /// Filter events by path
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Register { path, uid, access } => {
            println!("Registering {} for uid {} with access: {}", path.display(), uid, access);
            // TODO: connect to daemon socket and send register message
        }
        Command::Unregister { path } => {
            println!("Unregistering {}", path.display());
            // TODO: connect to daemon socket and send unregister message
        }
        Command::List => {
            println!("Listing registrations");
            // TODO: connect to daemon socket and send list message
        }
        Command::Query { pid } => {
            println!("Querying process {}", pid);
            // TODO: connect to daemon socket and send query message
        }
        Command::Reload => {
            println!("Reloading configuration");
            // TODO: connect to daemon socket and send reload message
        }
        Command::Log { last, path } => {
            println!("Showing last {} deny events", last);
            if let Some(p) = path {
                println!("  filtered by path: {}", p.display());
            }
            // TODO: connect to daemon socket and send log message
        }
    }

    Ok(())
}

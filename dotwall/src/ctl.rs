use std::{path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use dotwall::protocol::{self, Access, DEFAULT_SOCKET, EntryType, Request, Response};
use tokio::net::UnixStream;

#[derive(Parser)]
#[command(name = "dotwall-ctl", version, about = "Control the dotwall daemon")]
struct Cli {
    /// Daemon control socket
    #[arg(long, global = true, default_value = DEFAULT_SOCKET)]
    socket: PathBuf,

    /// Print the response as JSON
    #[arg(long, global = true)]
    json: bool,

    /// Connection/request timeout in seconds
    #[arg(long, global = true, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
    timeout: u64,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Register a binary or script (requires root)
    Register {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        uid: u32,
        /// Access mode: read, config, or both
        #[arg(long, value_enum)]
        access: Access,
        /// Entry type; inferred from the file header if omitted
        #[arg(long = "type", value_enum)]
        entry_type: Option<EntryType>,
        /// Verify this SHA256 at registration/reload (not at each execution)
        #[arg(long)]
        hash: Option<String>,
    },
    /// Unregister a binary or script (requires root)
    Unregister {
        #[arg(long)]
        path: PathBuf,
    },
    /// List registrations (non-root users see their own UID only)
    List,
    /// Query a process's tracked identity and registered ancestors
    Query {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        pid: u32,
    },
    /// Reload configuration (requires root)
    Reload,
    /// View recent deny events; --path matches the executable/script, not the target file
    Log {
        #[arg(long, default_value_t = 20)]
        last: usize,
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

fn absolute(path: PathBuf) -> Result<PathBuf> {
    // Resolve against the client's cwd, never the daemon's cwd. Keep symlinks for
    // daemon-side canonicalization and permit deleted paths for unregister/log.
    Ok(std::env::current_dir()?.join(path))
}

impl Command {
    fn request(self) -> Result<Request> {
        Ok(match self {
            Self::Register {
                path,
                uid,
                access,
                entry_type,
                hash,
            } => Request::Register {
                path: absolute(path)?,
                uid,
                access,
                entry_type,
                hash,
            },
            Self::Unregister { path } => Request::Unregister {
                path: absolute(path)?,
            },
            Self::List => Request::List,
            Self::Query { pid } => Request::Query { pid },
            Self::Reload => Request::Reload,
            Self::Log { last, path } => Request::Log {
                last,
                path: path.map(absolute).transpose()?,
            },
        })
    }
}

fn display(response: &Response) {
    match response {
        Response::Ok { message } => println!("{message}"),
        Response::Registrations(entries) => {
            println!("UID\tACCESS\tTYPE\tPATH");
            for entry in entries {
                println!(
                    "{}\t{}\t{:?}\t{}",
                    entry.uid,
                    entry.access,
                    entry.entry_type,
                    entry.path.display()
                );
            }
        }
        Response::Process(info) => {
            println!("pid={} ppid={} uid={}", info.pid, info.ppid, info.uid);
            println!(
                "executable: {}",
                info.executable
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "unknown".into())
            );
            println!(
                "tracked: {}",
                info.tracked_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "unknown (process must exec again)".into())
            );
            match &info.registration {
                Some(entry) => {
                    println!("registration: {} ({})", entry.path.display(), entry.access)
                }
                None => println!("registration: untrusted"),
            }
            if let Some(entry) = &info.registered_ancestor {
                println!(
                    "registered ancestor: {} (attribution only; no inherited trust)",
                    entry.path.display()
                );
            }
        }
        Response::Events(records) => {
            for record in records {
                println!(
                    "DENY timestamp_ns={} uid={} pid={} ppid={} comm={:?} op={} script={:?} ancestor={:?}",
                    record.timestamp_ns,
                    record.uid,
                    record.pid,
                    record.ppid,
                    record.comm,
                    record.operation,
                    record.path,
                    record.ancestor
                );
            }
        }
        Response::Error { .. } => (),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let request = cli.command.request()?;
    let response: Response = tokio::time::timeout(Duration::from_secs(cli.timeout), async {
        let mut stream = UnixStream::connect(&cli.socket).await.with_context(|| {
            format!(
                "cannot connect to {}; is dotwall running?",
                cli.socket.display()
            )
        })?;
        protocol::send(&mut stream, &request).await?;
        protocol::receive(&mut stream).await
    })
    .await
    .context("daemon request timed out")??;
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&response)?);
    }
    if let Response::Error { message } = &response {
        bail!("{message}");
    }
    if !cli.json {
        display(&response);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_commands_and_global_options() {
        for command in [
            vec!["list"],
            vec!["reload"],
            vec!["query", "--pid", "42"],
            vec!["log", "--last", "2", "--path", "./script"],
            vec!["unregister", "--path", "/bin/cat"],
            vec![
                "register", "--path", "/bin/cat", "--uid", "1000", "--access", "both", "--type",
                "binary",
            ],
        ] {
            let mut args = vec!["dotwall-ctl"];
            args.extend(command);
            args.extend(["--socket", "/run/test.sock", "--json"]);
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(cli.json);
            cli.command.request().unwrap();
        }
        assert!(
            Cli::try_parse_from([
                "ctl", "register", "--path", "/bin/cat", "--uid", "1", "--access", "invalid"
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["ctl", "query", "--pid", "0"]).is_err());
        assert!(Cli::try_parse_from(["ctl", "--timeout", "0", "list"]).is_err());
    }
}

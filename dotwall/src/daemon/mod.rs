//! Daemon startup, task supervision, and shutdown sequencing.

mod event_loop;
mod socket;
mod state;

use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{
    signal::unix::{Signal, SignalKind, signal},
    sync::{Semaphore, watch},
    task::JoinSet,
};

use self::{
    event_loop::{AuditSink, spawn_events},
    socket::{MAX_CONNECTIONS, SocketGuard, connection},
    state::{State, spawn_rescanner},
};
use crate::{
    config::Config,
    events::History,
    kernel::Kernel,
    policy::{self, Maps, Snapshot},
    protocol::Request,
};

struct Signals {
    interrupt: Signal,
    terminate: Signal,
    hangup: Signal,
}

impl Signals {
    fn install() -> Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }
}

async fn reload_on_hangup<M: Maps + 'static>(state: Arc<Mutex<State<M>>>) -> Result<()> {
    let result =
        tokio::task::spawn_blocking(move || state.lock().unwrap().handle(Request::Reload, 0))
            .await?;
    if let Err(error) = result {
        tracing::error!(error = %format!("{error:#}"), "SIGHUP reload failed; keeping previous policy");
    }

    Ok(())
}

pub async fn run(
    config_path: PathBuf,
    config: Config,
    ebpf_path: PathBuf,
    socket_override: Option<PathBuf>,
) -> Result<()> {
    // SAFETY: geteuid takes no arguments and is always available on Linux.
    if unsafe { libc::geteuid() } != 0 {
        bail!("the dotwall daemon must run as root");
    }

    Config::require_secure_file(&config_path)?;
    let daemon_path = fs::canonicalize(std::env::current_exe()?)?;
    policy::path_bytes(&daemon_path)?;
    let snapshot = policy::snapshot(&config, &daemon_path)?;
    let history = Arc::new(Mutex::new(History::new(config.daemon.event_history)));
    let audit = AuditSink::open(&config, &history)?;
    let attribution = Arc::new(RwLock::new(policy::registrations(&config.registrations)?));

    let socket = socket_override
        .as_ref()
        .unwrap_or(&config.daemon.socket_path);
    if !socket.is_absolute() {
        bail!("socket path must be absolute");
    }

    Config::require_secure_directory(socket.parent().context("socket has no parent directory")?)?;

    // These owners stay in run's scope. Returning only a listener from a setup
    // helper would prematurely release its lock and remove the socket.
    let (listener, _socket_guard) = SocketGuard::bind(socket)?;
    let (mut kernel, mut maps, ring) = Kernel::load(&ebpf_path)?;
    policy::apply(&mut maps, &Snapshot::default(), &snapshot)?;

    // Keep load/apply, signal registration, and attachment in this order.
    let mut signals = Signals::install()?;
    kernel.attach()?;

    crate::service::notify("READY=1\nSTATUS=Credential protection active");

    tracing::info!(
        socket = ?socket,
        registrations = config.registrations.len(),
        protected_inodes = snapshot.paths.len(),
        "dotwall daemon started");

    let rescan_interval = Duration::from_secs(config.daemon.rescan_interval_secs);

    let state = Arc::new(Mutex::new(State::new(
        config_path,
        daemon_path,
        config,
        snapshot,
        maps,
        history.clone(),
        attribution.clone(),
    )?));

    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut clients = JoinSet::new();
    let (shutdown, scanner_shutdown) = watch::channel(false);
    let event_shutdown = scanner_shutdown.clone();
    let mut scanner = spawn_rescanner(state.clone(), scanner_shutdown, rescan_interval);
    let mut event_task = spawn_events(ring, history, attribution, audit, event_shutdown);
    let mut scanner_done = false;
    let mut events_done = false;

    let result = loop {
        tokio::select! {
            _ = signals.interrupt.recv() => break Ok(()),
            _ = signals.terminate.recv() => break Ok(()),
            _ = signals.hangup.recv() => {
                if let Err(error) = reload_on_hangup(state.clone()).await { break Err(error); }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    if let Ok(permit) = permits.clone().try_acquire_owned() {
                        let state = state.clone();
                        clients.spawn(async move { let _permit = permit; connection(stream, state).await });
                    }
                }
                Err(error) => break Err(error.into()),
            },
            result = clients.join_next(), if !clients.is_empty() => {
                match result {
                    Some(Ok(Err(error))) => tracing::debug!(%error, "control connection failed"),
                    Some(Err(error)) => tracing::error!(%error, "control connection task failed"),
                    _ => (),
                }
            }
            result = &mut scanner => {
                scanner_done = true;
                break Err(anyhow::anyhow!("path rescan task stopped: {result:?}"));
            },
            result = &mut event_task => {
                events_done = true;
                break Err(anyhow::anyhow!("deny event task stopped: {result:?}"));
            },
        }
    };

    drop(listener);
    crate::service::notify("STOPPING=1\nSTATUS=Stopping credential protection");

    let _ = shutdown.send(true);

    // Let admitted requests and blocking map operations finish before detaching.
    // Incomplete socket reads/writes are bounded by socket::CONNECTION_TIMEOUT.
    while clients.join_next().await.is_some() {}

    if !scanner_done {
        scanner.await??;
    }

    if !events_done {
        event_task.await??;
    }

    drop(kernel);
    tracing::info!("dotwall daemon stopped; BPF hooks detached");

    result
}

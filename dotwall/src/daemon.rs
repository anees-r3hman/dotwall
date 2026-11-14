use std::{
    fs,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixListener as StdUnixListener,
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{
    io::unix::AsyncFd,
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, watch},
    task::JoinSet,
};

use crate::{
    config::Config,
    events::{self, History},
    kernel::Kernel,
    policy::{self, Maps, Registrations, Snapshot},
    process,
    protocol::{self, Registration, Request, Response},
};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 64;

struct State<M> {
    config_path: PathBuf,
    daemon_path: PathBuf,
    config: Config,
    snapshot: Snapshot,
    maps: M,
    history: Arc<Mutex<History>>,
    attribution: Arc<RwLock<Registrations>>,
    secure_config: bool,
    config_revision: Vec<u8>,
}

impl<M: Maps> State<M> {
    fn commit(&mut self, config: Config, persist: bool) -> Result<()> {
        let revision = persist
            .then(|| serde_yaml::to_string(&config))
            .transpose()?
            .map(String::into_bytes);
        let new = policy::snapshot(&config, &self.daemon_path)?;
        policy::apply(&mut self.maps, &self.snapshot, &new)?;
        if persist
            && let Err(error) = self
                .check_revision()
                .and_then(|_| config.save(&self.config_path))
        {
            policy::apply(&mut self.maps, &new, &self.snapshot)
                .context("configuration save failed and map rollback failed")?;
            return Err(error);
        }
        self.history
            .lock()
            .unwrap()
            .resize(config.daemon.event_history);
        *self.attribution.write().unwrap() = policy::registrations(&config.registrations)?;
        self.config = config;
        self.snapshot = new;
        if let Some(revision) = revision {
            self.config_revision = revision;
        }
        self.warn_interpreter_trust();
        Ok(())
    }

    fn warn_interpreter_trust(&self) {
        for interpreter in &self.config.interpreters {
            if let Ok(path) = fs::canonicalize(interpreter)
                && self
                    .config
                    .registrations
                    .iter()
                    .any(|entry| entry.path == path)
            {
                tracing::warn!(interpreter = ?path, "trusting an interpreter can grant its scripts access; script argument resolution is not enforced by the current eBPF ABI");
            }
        }
    }

    fn check_config(&self) -> Result<()> {
        if self.secure_config {
            Config::require_secure_file(&self.config_path)?;
        }
        Ok(())
    }

    fn check_revision(&self) -> Result<()> {
        if fs::read(&self.config_path)? != self.config_revision {
            bail!("configuration changed on disk; reload it before changing registrations");
        }
        Ok(())
    }

    fn handle(&mut self, request: Request, peer_uid: u32) -> Result<Response> {
        if request.requires_root() && peer_uid != 0 {
            bail!("permission denied: policy changes require root (use sudo)");
        }
        match request {
            Request::Register {
                path,
                uid,
                access,
                entry_type,
                hash,
            } => {
                self.check_config()?;
                self.check_revision()?;
                let mut entry = policy::validate_registration(Registration {
                    path,
                    uid,
                    access,
                    entry_type: entry_type.unwrap_or_default(),
                    hash,
                })?;
                if entry_type.is_none() {
                    entry.entry_type = policy::detect_type(&entry.path)?;
                }
                let mut config = self.config.clone();
                config.registrations.retain(|old| old.path != entry.path);
                config.registrations.push(entry.clone());
                config.registrations.sort_by(|a, b| a.path.cmp(&b.path));
                self.commit(config, true)?;
                tracing::info!(path = ?entry.path, uid, %access, "registered trusted path");
                Ok(Response::Ok {
                    message: format!(
                        "registered {} for uid {uid} ({access})",
                        entry.path.display()
                    ),
                })
            }
            Request::Unregister { path } => {
                self.check_config()?;
                self.check_revision()?;
                policy::path_bytes(&path)?;
                // Permit revoking deleted executables, whose path can no longer be canonicalized.
                let path = fs::canonicalize(&path).unwrap_or(path);
                let mut config = self.config.clone();
                let before = config.registrations.len();
                config.registrations.retain(|entry| entry.path != path);
                if config.registrations.len() == before {
                    bail!("path is not registered: {}", path.display());
                }
                self.commit(config, true)?;
                tracing::info!(?path, "unregistered trusted path");
                Ok(Response::Ok {
                    message: format!("unregistered {}", path.display()),
                })
            }
            Request::List => Ok(Response::Registrations(
                self.config
                    .registrations
                    .iter()
                    .filter(|entry| peer_uid == 0 || entry.uid == peer_uid)
                    .cloned()
                    .collect(),
            )),
            Request::Query { pid } => Ok(Response::Process(process::query(
                pid,
                peer_uid,
                &self.maps,
                &self.snapshot.trust,
            )?)),
            Request::Reload => {
                self.check_config()?;
                let text = fs::read_to_string(&self.config_path)?;
                let config = Config::parse(&text)?;
                if config.daemon.socket_path != self.config.daemon.socket_path
                    || config.daemon.log_level != self.config.daemon.log_level
                    || config.daemon.rescan_interval_secs != self.config.daemon.rescan_interval_secs
                {
                    bail!(
                        "socket_path, log_level, and rescan_interval_secs changes require a daemon restart"
                    );
                }
                self.commit(config, false)?;
                self.config_revision = text.into_bytes();
                tracing::info!("configuration reloaded");
                Ok(Response::Ok {
                    message: "configuration reloaded".into(),
                })
            }
            Request::Log { last, path } => {
                if last > self.config.daemon.event_history {
                    bail!(
                        "--last must not exceed {}",
                        self.config.daemon.event_history
                    );
                }
                Ok(Response::Events(self.history.lock().unwrap().recent(
                    last,
                    path.as_deref(),
                    peer_uid,
                )))
            }
        }
    }

    fn rescan(&mut self) -> Result<()> {
        let paths = policy::resolve_paths(&self.config)?;
        let new = Snapshot {
            trust: self.snapshot.trust.clone(),
            paths,
        };
        policy::apply(&mut self.maps, &self.snapshot, &new)?;
        self.snapshot = new;
        Ok(())
    }
}

/// Never remove an existing socket/file. On shutdown, remove only the inode we
/// created, not a replacement placed at the same pathname by another process.
struct SocketGuard {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl SocketGuard {
    fn bind(path: &Path) -> Result<(UnixListener, Self)> {
        let listener = StdUnixListener::bind(path).with_context(|| {
            format!(
                "cannot bind {}; if a stale socket exists, remove it explicitly",
                path.display()
            )
        })?;
        let metadata = fs::symlink_metadata(path)?;
        let guard = Self {
            path: path.to_path_buf(),
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        // All authorization uses SO_PEERCRED, not filesystem write permission.
        fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
        listener.set_nonblocking(true)?;
        Ok((UnixListener::from_std(listener)?, guard))
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
            && let Err(error) = fs::remove_file(&self.path)
        {
            tracing::warn!(%error, path = ?self.path, "failed to remove control socket");
        }
    }
}

async fn connection<M: Maps + 'static>(
    mut stream: UnixStream,
    state: Arc<Mutex<State<M>>>,
) -> Result<()> {
    let peer_uid = stream
        .peer_cred()
        .context("cannot obtain socket peer credentials")?
        .uid();
    let request = tokio::time::timeout(
        CONNECTION_TIMEOUT,
        protocol::receive::<_, Request>(&mut stream),
    )
    .await;
    let response = match request {
        Ok(Ok(request)) => tokio::task::spawn_blocking(move || {
            let mut state = state
                .lock()
                .map_err(|_| anyhow::anyhow!("daemon state is unavailable"))?;
            Ok::<_, anyhow::Error>(match state.handle(request, peer_uid) {
                Ok(response) => response,
                Err(error) => Response::error(format!("{error:#}")),
            })
        })
        .await
        .context("request handler failed")??,
        Ok(Err(error)) => Response::error(format!("{error:#}")),
        Err(_) => Response::error("request timed out"),
    };
    let response = if serde_json::to_vec(&response)?.len() > protocol::MAX_MESSAGE_SIZE - 64 {
        Response::error(
            "response exceeds the frame limit; request fewer log events or narrow registrations",
        )
    } else {
        response
    };
    tokio::time::timeout(CONNECTION_TIMEOUT, protocol::send(&mut stream, &response))
        .await
        .context("response timed out")??;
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
    let attribution = Arc::new(RwLock::new(policy::registrations(&config.registrations)?));
    let socket = socket_override
        .as_ref()
        .unwrap_or(&config.daemon.socket_path);
    if !socket.is_absolute() {
        bail!("socket path must be absolute");
    }
    Config::require_secure_directory(socket.parent().context("socket has no parent directory")?)?;
    let (listener, _socket_guard) = SocketGuard::bind(socket)?;
    let (mut kernel, mut maps, ring) = Kernel::load(&ebpf_path)?;
    policy::apply(&mut maps, &Snapshot::default(), &snapshot)?;
    maps.seed_daemon(&daemon_path)?;
    // Register signals before attaching protection so startup can be interrupted safely.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    kernel.attach()?;
    tracing::info!(socket = ?socket, registrations = config.registrations.len(), protected_inodes = snapshot.paths.len(), "dotwall daemon started");
    tracing::warn!(
        "inode-cache enforcement does not protect newly created/replaced files until the next rescan; pre-existing processes must exec again to be tracked"
    );
    let rescan_interval = Duration::from_secs(config.daemon.rescan_interval_secs);
    let config_revision = fs::read(&config_path)?;
    let state = Arc::new(Mutex::new(State {
        config_path,
        daemon_path,
        config,
        snapshot,
        maps,
        history: history.clone(),
        attribution: attribution.clone(),
        secure_config: true,
        config_revision,
    }));
    state.lock().unwrap().warn_interpreter_trust();
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut clients = JoinSet::new();
    let (shutdown, mut scanner_shutdown) = watch::channel(false);
    let mut event_shutdown = scanner_shutdown.clone();
    let scanner_state = state.clone();
    let mut scanner = tokio::spawn(async move {
        let mut interval = tokio::time::interval(rescan_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = scanner_shutdown.changed() => break,
                _ = interval.tick() => (),
            }
            let state = scanner_state.clone();
            let result =
                tokio::task::spawn_blocking(move || state.lock().unwrap().rescan()).await?;
            if let Err(error) = result {
                tracing::error!(error = %format!("{error:#}"), "protected path rescan failed; keeping previous policy");
            }
        }
        Ok::<(), anyhow::Error>(())
    });
    let mut event_task = tokio::spawn(async move {
        let mut ring = AsyncFd::new(ring)?;
        loop {
            let mut ready = tokio::select! {
                _ = event_shutdown.changed() => break,
                ready = ring.readable_mut() => ready?,
            };
            let mut records = Vec::new();
            let mut drained = false;
            for _ in 0..256 {
                let Some(item) = ready.get_inner_mut().next() else {
                    drained = true;
                    break;
                };
                match events::decode(&item) {
                    Ok(record) => records.push(record),
                    Err(error) => tracing::warn!(%error, "ignored malformed deny event"),
                }
            }
            if drained {
                ready.clear_ready();
            }
            drop(ready);
            let history = history.clone();
            let trust = attribution.read().unwrap().clone();
            tokio::task::spawn_blocking(move || {
                for mut record in records {
                    record.ancestor = process::registered_ancestor(record.ppid, record.uid, &trust)
                        .map(|entry| entry.path);
                    history.lock().unwrap().push(record);
                }
            })
            .await?;
        }
        Ok::<(), anyhow::Error>(())
    });
    let mut scanner_done = false;
    let mut events_done = false;
    let result = loop {
        tokio::select! {
            _ = interrupt.recv() => break Ok(()),
            _ = terminate.recv() => break Ok(()),
            _ = hangup.recv() => {
                let state = state.clone();
                let result = tokio::task::spawn_blocking(move || state.lock().unwrap().handle(Request::Reload, 0)).await;
                match result {
                    Ok(Ok(_)) => (),
                    Ok(Err(error)) => tracing::error!(error = %format!("{error:#}"), "SIGHUP reload failed; keeping previous policy"),
                    Err(error) => break Err(error.into()),
                }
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
    let _ = shutdown.send(true);
    // Let admitted requests and blocking map operations finish before detaching.
    // Incomplete socket reads/writes are bounded by CONNECTION_TIMEOUT.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        policy::tests::FakeMaps,
        protocol::{Access, EntryType},
    };

    fn state(dir: &Path) -> State<FakeMaps> {
        let path = dir.join("config");
        fs::write(&path, "credential_paths: []\nconfig_paths: []\n").unwrap();
        let config = Config::load(&path).unwrap();
        let config_revision = fs::read(&path).unwrap();
        let snapshot = policy::snapshot(&config, Path::new("/bin/daemon")).unwrap();
        State {
            config_path: path,
            daemon_path: "/bin/daemon".into(),
            config,
            maps: FakeMaps {
                snapshot: snapshot.clone(),
                fail_once: false,
            },
            snapshot,
            history: Arc::new(Mutex::new(History::new(1024))),
            attribution: Arc::new(RwLock::new(Registrations::new())),
            secure_config: false,
            config_revision,
        }
    }

    fn register(path: PathBuf, uid: u32) -> Request {
        Request::Register {
            path,
            uid,
            access: Access::Read,
            entry_type: Some(EntryType::Script),
            hash: None,
        }
    }

    #[test]
    fn mutations_require_root_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("script");
        fs::write(&path, "#!/bin/sh").unwrap();
        let mut state = state(dir.path());
        assert!(state.handle(register(path.clone(), 1000), 1000).is_err());
        state.handle(register(path.clone(), 1000), 0).unwrap();
        assert_eq!(
            Config::load(&state.config_path)
                .unwrap()
                .registrations
                .len(),
            1
        );
        assert!(
            matches!(state.handle(Request::List, 2000).unwrap(), Response::Registrations(entries) if entries.is_empty())
        );
        fs::remove_file(&path).unwrap();
        state.handle(Request::Unregister { path }, 0).unwrap();
        assert!(
            Config::load(&state.config_path)
                .unwrap()
                .registrations
                .is_empty()
        );
    }

    #[test]
    fn persistence_failure_rolls_back_maps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("script");
        fs::write(&path, "hello").unwrap();
        let mut state = state(dir.path());
        fs::write(dir.path().join(".config.dotwall-tmp"), "busy").unwrap();
        assert!(state.handle(register(path, 1000), 0).is_err());
        assert!(state.config.registrations.is_empty());
        assert_eq!(state.maps.snapshot.trust, state.snapshot.trust);
    }

    #[test]
    fn manual_edits_are_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("script");
        fs::write(&path, "hello").unwrap();
        let mut state = state(dir.path());
        let edited = "credential_paths: []\nconfig_paths: []\ndaemon:\n  event_history: 23\n";
        fs::write(&state.config_path, edited).unwrap();
        assert!(state.handle(register(path.clone(), 1000), 0).is_err());
        assert_eq!(fs::read_to_string(&state.config_path).unwrap(), edited);
        state.handle(Request::Reload, 0).unwrap();
        state.handle(register(path, 1000), 0).unwrap();
        assert_eq!(
            Config::load(&state.config_path)
                .unwrap()
                .daemon
                .event_history,
            23
        );
    }

    #[test]
    fn queries_and_logs_are_uid_scoped() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state(dir.path());
        for uid in [1000, 2000] {
            state.history.lock().unwrap().push(protocol::EventRecord {
                pid: 123,
                ppid: 0,
                uid,
                operation: "read".into(),
                comm: "cat".into(),
                path: "/bin/cat".into(),
                timestamp_ns: 0,
                ancestor: None,
            });
        }
        let logs = Request::Log {
            last: 20,
            path: Some("/bin/cat".into()),
        };
        assert!(
            matches!(state.handle(logs, 1000).unwrap(), Response::Events(records) if records.len() == 1 && records[0].uid == 1000)
        );
        assert!(
            state
                .handle(
                    Request::Log {
                        last: 1025,
                        path: None
                    },
                    0
                )
                .is_err()
        );
        assert!(matches!(
            state
                .handle(
                    Request::Query {
                        pid: std::process::id()
                    },
                    0
                )
                .unwrap(),
            Response::Process(_)
        ));
        assert!(state.handle(Request::Reload, 1000).is_err());
        assert!(
            state
                .handle(
                    Request::Unregister {
                        path: "/bin/cat".into()
                    },
                    1000
                )
                .is_err()
        );
    }

    #[test]
    fn bad_reload_keeps_policy_and_good_reload_replaces_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = state(dir.path());
        fs::write(&state.config_path, "daemon:\n  rescan_interval_secs: 0").unwrap();
        assert!(state.handle(Request::Reload, 0).is_err());
        assert_eq!(state.config.daemon.rescan_interval_secs, 5);
        fs::write(
            &state.config_path,
            "credential_paths: []\nconfig_paths: []\ndaemon:\n  event_history: 2",
        )
        .unwrap();
        state.handle(Request::Reload, 0).unwrap();
        assert_eq!(state.config.daemon.event_history, 2);
    }

    #[tokio::test]
    async fn socket_round_trip_and_safe_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        let (listener, guard) = SocketGuard::bind(&path).unwrap();
        assert!(SocketGuard::bind(&path).is_err());
        let state = Arc::new(Mutex::new(state(dir.path())));
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            connection(stream, state).await
        });
        let mut client = UnixStream::connect(&path).await.unwrap();
        protocol::send(&mut client, &Request::List).await.unwrap();
        assert!(
            matches!(protocol::receive::<_, Response>(&mut client).await.unwrap(), Response::Registrations(entries) if entries.is_empty())
        );
        server.await.unwrap().unwrap();
        drop(guard);
        assert!(!path.exists());
        fs::write(&path, "do not overwrite").unwrap();
        assert!(SocketGuard::bind(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "do not overwrite");
    }

    #[tokio::test]
    async fn cleanup_does_not_remove_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        let (_listener, guard) = SocketGuard::bind(&path).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, "replacement").unwrap();
        drop(guard);
        assert_eq!(fs::read_to_string(&path).unwrap(), "replacement");
    }
}

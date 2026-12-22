//! Serialized policy state, request authorization, and configuration transactions.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{sync::watch, task::JoinHandle};

use crate::{
    config::Config,
    events::History,
    policy::{self, Maps, Registrations, Snapshot},
    process,
    protocol::{Access, EntryType, Registration, Request, Response},
};

pub(super) struct State<M> {
    config_path: PathBuf,
    daemon_path: PathBuf,
    config: Config,
    snapshot: Snapshot,
    maps: M,
    history: Arc<Mutex<History>>,
    attribution: Arc<RwLock<Registrations>>,
    secure_config: bool,
    config_revision: Vec<u8>,
    last_dropped: u64,
}

impl<M: Maps> State<M> {
    pub(super) fn new(
        config_path: PathBuf,
        daemon_path: PathBuf,
        config: Config,
        snapshot: Snapshot,
        maps: M,
        history: Arc<Mutex<History>>,
        attribution: Arc<RwLock<Registrations>>,
    ) -> Result<Self> {
        let config_revision = fs::read(&config_path)?;

        Ok(Self {
            config_path,
            daemon_path,
            config,
            snapshot,
            maps,
            history,
            attribution,
            secure_config: true,
            config_revision,
            last_dropped: 0,
        })
    }

    /// Apply maps before persisting; a pre-rename save failure restores them.
    /// Only then publish history sizing, attribution, and the in-memory state.
    fn commit(&mut self, config: Config, persist: bool) -> Result<()> {
        let revision = persist
            .then(|| serde_yaml::to_string(&config))
            .transpose()?
            .map(String::into_bytes);

        let new = policy::snapshot(&config, &self.daemon_path)?;
        policy::apply(&mut self.maps, &new)?;
        if persist
            && let Err(error) = self
                .check_revision()
                .and_then(|_| config.save(&self.config_path))
        {
            self.maps.restore(&self.snapshot).with_context(|| {
                format!("configuration save failed: {error:#}; map rollback failed")
            })?;
            return Err(error);
        }

        self.history
            .lock()
            .unwrap()
            .resize(config.daemon.event_history);
        *self.attribution.write().unwrap() = new.trust.clone();
        self.config = config;
        self.snapshot = new;

        if let Some(revision) = revision {
            self.config_revision = revision;
        }

        Ok(())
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

    pub(super) fn handle(&mut self, request: Request, peer_uid: u32) -> Result<Response> {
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
            } => self.register(path, uid, access, entry_type, hash),
            Request::Unregister { path, uid } => self.unregister(path, uid),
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
                &self.snapshot,
            )?)),
            Request::Reload => self.reload(),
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

    fn register(
        &mut self,
        path: PathBuf,
        uid: u32,
        access: Access,
        entry_type: Option<EntryType>,
        hash: Option<String>,
    ) -> Result<Response> {
        self.check_config()?;
        self.check_revision()?;

        let entry_type = entry_type
            .map(Ok)
            .unwrap_or_else(|| policy::detect_type(&path))?;

        let entry = policy::validate_registration(Registration {
            path,
            uid,
            access,
            entry_type,
            hash,
        })?;

        let mut config = self.config.clone();
        remove_registrations(&mut config.registrations, &entry.path, Some(uid));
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

    fn unregister(&mut self, path: PathBuf, uid: Option<u32>) -> Result<Response> {
        self.check_config()?;
        self.check_revision()?;

        policy::path_bytes(&path)?;

        let mut config = self.config.clone();
        if !remove_registrations(&mut config.registrations, &path, uid) {
            bail!("path is not registered: {}", path.display());
        }

        self.commit(config, true)?;

        tracing::info!(?path, "unregistered trusted path");

        Ok(Response::Ok {
            message: format!("unregistered {}", path.display()),
        })
    }

    fn reload(&mut self) -> Result<Response> {
        self.check_config()?;

        let text = fs::read_to_string(&self.config_path)?;
        let config = Config::parse(&text)?;
        if config.daemon.requires_restart_to_apply(&self.config.daemon) {
            bail!(
                "socket, logging destination/filter, and rescan interval changes require a daemon restart"
            );
        }

        self.commit(config, false)?;

        self.config_revision = text.into_bytes();

        tracing::info!("configuration reloaded");

        Ok(Response::Ok {
            message: "configuration reloaded".into(),
        })
    }

    fn rescan(&mut self) -> Result<()> {
        let mut new = self.snapshot.clone();
        policy::refresh_paths(&mut new, &self.config)?;
        new.entries
            .retain(|key, entry| registration_still_valid(key, entry, &new.trust));
        policy::apply(&mut self.maps, &new)?;
        self.snapshot = new;

        let dropped = self.maps.dropped_events()?;
        if dropped > self.last_dropped {
            tracing::warn!(
                lost = dropped - self.last_dropped,
                total = dropped,
                "kernel audit ring overflow"
            );
        }

        self.last_dropped = dropped;

        Ok(())
    }
}

fn remove_registrations(entries: &mut Vec<Registration>, path: &Path, uid: Option<u32>) -> bool {
    let before = entries.len();
    let matches_uid = |entry: &Registration| uid.is_none_or(|uid| entry.uid == uid);

    // Match the saved path even when it no longer resolves. Also accept an
    // equivalent path for registrations saved under a different spelling.
    entries.retain(|entry| !matches_uid(entry) || entry.path != path);
    if entries.len() == before
        && let Ok(target) = fs::canonicalize(path)
    {
        entries.retain(|entry| {
            !matches_uid(entry) || !fs::canonicalize(&entry.path).is_ok_and(|path| path == target)
        });
    }

    entries.len() != before
}

fn registration_still_valid(
    key: &dotwall_common::TrustKey,
    entry: &dotwall_common::TrustEntry,
    trust: &Registrations,
) -> bool {
    let target = process::decode_path(&entry.path);
    let Some(registration) = trust.get(&(target, key.uid)) else {
        return false;
    };
    let path = &registration.path;
    let valid = fs::metadata(path).is_ok_and(|metadata| {
        policy::path_key(&metadata) == key.file && policy::version(&metadata) == entry.version
    });
    if !valid {
        tracing::warn!(uid = key.uid, path = ?path, "registration changed; revoking runtime access until explicit reload/register");
    }

    valid
}

pub(super) fn spawn_rescanner<M: Maps + 'static>(
    state: Arc<Mutex<State<M>>>,
    mut shutdown: watch::Receiver<bool>,
    interval: Duration,
) -> JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(interval);

        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;

        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = interval.tick() => (),
            }
            let state = state.clone();
            let result =
                tokio::task::spawn_blocking(move || state.lock().unwrap().rescan()).await?;
            if let Err(error) = result {
                tracing::error!(error = %format!("{error:#}"), "protected path rescan failed; keeping previous policy");
            }
        }

        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::super::socket::{SocketGuard, connection};
    use super::*;
    use crate::{
        policy::tests::FakeMaps,
        protocol::{self, Access, EntryType},
    };
    use std::os::unix::{fs::symlink, net::UnixListener as StdUnixListener};
    use tokio::net::UnixStream;

    fn state(dir: &Path) -> State<FakeMaps> {
        let path = dir.join("config");
        // These tests exercise policy transactions, not host interpreter trust.
        fs::write(
            &path,
            "credential_paths: []\nconfig_paths: []\ninterpreters: []\n",
        )
        .unwrap();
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
            last_dropped: 0,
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
        state
            .handle(Request::Unregister { path, uid: None }, 0)
            .unwrap();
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
        let revision = state.config_revision.clone();
        fs::write(dir.path().join(".config.dotwall-tmp"), "busy").unwrap();
        assert!(state.handle(register(path, 1000), 0).is_err());
        assert!(state.config.registrations.is_empty());
        assert_eq!(state.maps.snapshot.trust, state.snapshot.trust);
        assert_eq!(state.maps.snapshot.entries, state.snapshot.entries);
        assert_eq!(state.config_revision, revision);
        assert!(state.attribution.read().unwrap().is_empty());
    }

    #[test]
    fn failed_map_update_does_not_persist_or_publish_registrations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("script");
        fs::write(&path, "hello").unwrap();
        let mut state = state(dir.path());
        let revision = state.config_revision.clone();
        state.maps.fail_once = true;
        assert!(state.handle(register(path, 1000), 0).is_err());
        assert_eq!(fs::read(&state.config_path).unwrap(), revision);
        assert_eq!(state.config_revision, revision);
        assert!(state.config.registrations.is_empty());
        assert!(state.attribution.read().unwrap().is_empty());
        assert_eq!(state.maps.snapshot.entries, state.snapshot.entries);
    }

    #[test]
    fn rescan_keeps_registration_epochs_and_revokes_changed_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("script");
        fs::write(&path, "hello").unwrap();
        let mut state = state(dir.path());
        state.handle(register(path.clone(), 1000), 0).unwrap();
        let entries = state.snapshot.entries.clone();
        state.rescan().unwrap();
        assert_eq!(state.snapshot.entries, entries);
        fs::write(&path, "changed contents").unwrap();
        state.rescan().unwrap();
        assert!(state.snapshot.entries.is_empty());
        // Attribution and persisted registrations are not authorization grants.
        assert_eq!(state.config.registrations.len(), 1);
        assert_eq!(state.attribution.read().unwrap().len(), 1);
    }

    #[test]
    fn registration_survives_profile_switch_and_old_target_removal() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old-package");
        let new = dir.path().join("new-package");
        fs::write(&old, b"\x7fELFold").unwrap();
        fs::write(&new, b"\x7fELFnew").unwrap();

        let profile = dir.path().join("current-system");
        let old_profile = dir.path().join("generation-1");
        let new_profile = dir.path().join("generation-2");
        for (generation, package) in [(&old_profile, &old), (&new_profile, &new)] {
            fs::create_dir_all(generation.join("sw/bin")).unwrap();
            symlink(package, generation.join("sw/bin/tool")).unwrap();
        }
        symlink(&old_profile, &profile).unwrap();
        let path = profile.join("sw/bin/tool");

        let mut state = state(dir.path());
        let register_binary = |path| Request::Register {
            path,
            uid: 1000,
            access: Access::Read,
            entry_type: None,
            hash: None,
        };
        // Re-registering through the profile replaces a legacy direct entry.
        state.handle(register_binary(old.clone()), 0).unwrap();
        state.handle(register_binary(path.clone()), 0).unwrap();
        let config = Config::load(&state.config_path).unwrap();
        assert_eq!(config.registrations.len(), 1);
        assert_eq!(config.registrations[0].path, path);
        let old_entries = state.snapshot.entries.clone();
        state.rescan().unwrap();
        assert_eq!(state.snapshot.entries, old_entries);

        let next = dir.path().join("next-profile");
        symlink(&new_profile, &next).unwrap();
        fs::rename(next, profile).unwrap();
        state.rescan().unwrap();
        assert!(state.snapshot.entries.is_empty());

        fs::remove_file(old).unwrap();
        state.handle(Request::Reload, 0).unwrap();
        let target = fs::canonicalize(&new).unwrap();
        let new_key = state.snapshot.entries.keys().next().unwrap();
        assert_eq!(new_key.file, policy::path_key(&fs::metadata(&new).unwrap()));
        assert!(!old_entries.contains_key(new_key));
        assert_eq!(
            state.attribution.read().unwrap()[&(target, 1000)].path,
            path
        );
        assert!(matches!(
            state.handle(Request::List, 1000).unwrap(),
            Response::Registrations(entries) if entries.len() == 1 && entries[0].path == path
        ));

        fs::remove_file(new).unwrap();
        state
            .handle(
                Request::Unregister {
                    path,
                    uid: Some(1000),
                },
                0,
            )
            .unwrap();
        assert!(state.snapshot.entries.is_empty());
        assert!(
            Config::load(&state.config_path)
                .unwrap()
                .registrations
                .is_empty()
        );
    }

    #[tokio::test]
    async fn scanner_shutdown_waits_for_inflight_map_replacement() {
        struct BlockingMaps {
            entered: Option<tokio::sync::oneshot::Sender<()>>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl Maps for BlockingMaps {
            fn replace(&mut self, _: &Snapshot) -> Result<()> {
                if let Some(entered) = self.entered.take() {
                    entered.send(()).unwrap();
                    self.release.recv().unwrap();
                }
                Ok(())
            }
            fn tracked_path(&self, _: u32) -> Result<Option<PathBuf>> {
                Ok(None)
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let fixture = state(dir.path());
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let state = State::new(
            fixture.config_path,
            fixture.daemon_path,
            fixture.config,
            fixture.snapshot,
            BlockingMaps {
                entered: Some(entered_tx),
                release: release_rx,
            },
            fixture.history,
            fixture.attribution,
        )
        .unwrap();
        let (shutdown, receiver) = watch::channel(false);
        let scanner = spawn_rescanner(
            Arc::new(Mutex::new(state)),
            receiver,
            Duration::from_millis(10),
        );
        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .unwrap()
            .unwrap();
        shutdown.send(true).unwrap();
        assert!(!scanner.is_finished());
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), scanner)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[test]
    fn manual_edits_are_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("script");
        fs::write(&path, "hello").unwrap();
        let mut state = state(dir.path());
        let edited = "credential_paths: []\nconfig_paths: []\ninterpreters: []\ndaemon:\n  event_history: 23\n";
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
                script: "/bin/cat".into(),
                allowed: false,
                path_truncated: false,
                hook: "file_open".into(),
                device: 1,
                inode: 2,
                boot_id: "test".into(),
                observed_unix_ns: 0,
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
                        path: "/bin/cat".into(),
                        uid: None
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
            "credential_paths: []\nconfig_paths: []\ninterpreters: []\ndaemon:\n  event_history: 2",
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

    #[tokio::test]
    async fn stale_socket_recovered_without_overwriting_other_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        drop(StdUnixListener::bind(&path).unwrap());
        let (_listener, guard) = SocketGuard::bind(&path).unwrap();
        drop(guard);
        assert!(!path.exists());
    }
}

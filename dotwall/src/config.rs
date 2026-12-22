use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::{
    encoding::path_bytes,
    protocol::{DEFAULT_SOCKET, Registration},
    registration::{registrations, validate_registration},
};

pub const DEFAULT_CONFIG: &str = "/etc/dotwall/config";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub daemon: DaemonConfig,
    pub credential_paths: Vec<String>,
    pub config_paths: Vec<String>,
    pub interpreters: Vec<PathBuf>,
    pub default_policy: DefaultPolicy,
    pub registrations: Vec<Registration>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            daemon: DaemonConfig::default(),
            credential_paths: [
                ".ssh",
                ".gnupg",
                ".aws",
                ".azure",
                ".config/gcloud",
                ".docker/config.json",
                ".kube/config",
                ".npmrc",
                ".netrc",
            ]
            .map(|path| format!("/home/*/{path}"))
            .into(),
            // Empty by default: broad trees such as /home/*/.config and
            // /home/*/.local routinely exceed the MAX_INODES alias table
            // (container stores, package caches) and deny legitimate
            // writes from unregistered programs. Users opt in per path.
            config_paths: Vec::new(),
            interpreters: [
                "/bin/bash",
                "/bin/sh",
                "/usr/bin/python3",
                "/usr/bin/perl",
                "/usr/bin/ruby",
                "/usr/bin/node",
            ]
            .map(PathBuf::from)
            .into(),
            default_policy: DefaultPolicy::default(),
            registrations: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    pub user: String,
    pub socket_path: PathBuf,
    pub log_level: String,
    pub rescan_interval_secs: u64,
    pub event_history: usize,
    pub log_access: bool,
    pub audit_log: Option<PathBuf>,
    pub auditd: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            user: "root".into(),
            socket_path: DEFAULT_SOCKET.into(),
            log_level: "info".into(),
            rescan_interval_secs: 5,
            event_history: 1024,
            log_access: false,
            audit_log: None,
            auditd: false,
        }
    }
}

impl DaemonConfig {
    /// Settings tied to startup resources cannot be applied by a reload.
    pub(crate) fn requires_restart_to_apply(&self, other: &Self) -> bool {
        self.socket_path != other.socket_path
            || self.log_level != other.log_level
            || self.rescan_interval_secs != other.rescan_interval_secs
            || self.audit_log != other.audit_log
            || self.auditd != other.auditd
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    #[default]
    Deny,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DefaultPolicy {
    pub read_credential: Decision,
    pub write_credential: Decision,
    pub write_config: Decision,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read configuration {}", path.display()))?;

        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut config: Self =
            serde_yaml::from_str(text).context("invalid dotwall configuration")?;

        config.validate()?;

        for registration in &mut config.registrations {
            *registration = validate_registration(registration.clone())?;
        }

        registrations(&config.registrations)?;

        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.daemon.user != "root" {
            bail!("daemon.user must be root; privilege dropping is not supported");
        }

        if !self.daemon.socket_path.is_absolute() {
            bail!("daemon.socket_path must be absolute");
        }

        if !(1..=86400).contains(&self.daemon.rescan_interval_secs) {
            bail!("daemon.rescan_interval_secs must be between 1 and 86400");
        }

        // Bound retained events and client-requested log batches.
        if !(1..=1024).contains(&self.daemon.event_history) {
            bail!("daemon.event_history must be between 1 and 1024");
        }

        tracing_subscriber::EnvFilter::try_new(&self.daemon.log_level)
            .context("invalid daemon.log_level")?;

        for pattern in self.credential_paths.iter().chain(&self.config_paths) {
            if !Path::new(pattern).is_absolute() {
                bail!("protected path pattern must be absolute: {pattern}");
            }

            glob::Pattern::new(pattern).with_context(|| format!("invalid path glob {pattern}"))?;
        }

        for interpreter in &self.interpreters {
            path_bytes(interpreter)?;
        }

        if self
            .daemon
            .audit_log
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            bail!("daemon.audit_log must be absolute");
        }

        Ok(())
    }

    /// Write a complete, validated configuration without truncating the old one.
    /// A fixed sibling temporary file also prevents simultaneous daemon writers.
    pub fn save(&self, path: &Path) -> Result<()> {
        let metadata = fs::symlink_metadata(path).context("cannot inspect configuration file")?;

        if !metadata.is_file() {
            bail!("configuration must be a regular file, not a symlink");
        }

        let parent = path
            .parent()
            .context("configuration has no parent directory")?;

        let filename = path
            .file_name()
            .context("configuration has no filename")?
            .to_string_lossy();

        let temporary = parent.join(format!(".{filename}.dotwall-tmp"));

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .with_context(|| format!("cannot create {}", temporary.display()))?;

        let result = (|| -> Result<()> {
            // Keep restrictive permissions, but never make a policy file writable by other users.
            file.set_permissions(fs::Permissions::from_mode(metadata.mode() & 0o644))?;
            file.write_all(serde_yaml::to_string(self)?.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temporary, path)?;

            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        } else if let Err(error) = File::open(parent).and_then(|directory| directory.sync_all()) {
            // Rename has committed: do not roll maps back after this point.
            tracing::warn!(%error, "configuration saved but directory fsync failed");
        }

        result.context("failed to persist registrations")
    }

    pub fn require_secure_file(path: &Path) -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            bail!(
                "{} must be a root-owned regular file, not writable by group or others",
                path.display()
            );
        }

        Self::require_secure_directory(path.parent().context("configuration has no parent")?)
    }

    pub fn require_secure_directory(path: &Path) -> Result<()> {
        // Check both spelling and resolved ancestry so a symlink cannot hide an
        // attacker-writable ancestor of the actual policy/socket directory.
        let resolved = fs::canonicalize(path)?;
        for root in [path, resolved.as_path()] {
            for parent in root.ancestors() {
                let metadata = fs::metadata(parent)?;
                if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                    bail!(
                        "directory {} must be root-owned and not writable by group or others",
                        parent.display()
                    );
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_strict_validation() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        config.validate().unwrap();
        assert_eq!(config.daemon.socket_path, PathBuf::from(DEFAULT_SOCKET));
        // Defaults must stay startable on typical hosts: credential paths
        // are narrow, config paths default to none (broad ~/.config and
        // ~/.local trees can exceed the inode alias table).
        assert!(
            config
                .credential_paths
                .iter()
                .any(|path| path == "/home/*/.ssh")
        );
        assert!(config.config_paths.is_empty());
        assert!(serde_yaml::from_str::<Config>("credential_path: []").is_err());
        assert!(
            serde_yaml::from_str::<Config>("default_policy:\n  read_credential: allow").is_err()
        );
        let mut config = config;
        config.credential_paths = vec!["/home/[".into()];
        assert!(config.validate().is_err());
    }

    #[test]
    fn atomic_save_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        fs::write(&path, "{}").unwrap();
        let mut config = Config::load(&path).unwrap();
        config.daemon.event_history = 23;
        config.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap().daemon.event_history, 23);
        fs::write(dir.path().join(".config.dotwall-tmp"), "other writer").unwrap();
        config.daemon.event_history = 42;
        assert!(config.save(&path).is_err());
        assert_eq!(Config::load(&path).unwrap().daemon.event_history, 23);
    }

    #[test]
    fn reload_rejects_only_settings_bound_to_startup_resources() {
        let current = DaemonConfig::default();
        let changes: [fn(&mut DaemonConfig); 5] = [
            |config| config.socket_path = "/run/other.sock".into(),
            |config| config.log_level = "debug".into(),
            |config| config.rescan_interval_secs += 1,
            |config| config.audit_log = Some("/var/log/other.jsonl".into()),
            |config| config.auditd = true,
        ];
        for change in changes {
            let mut next = current.clone();
            change(&mut next);
            assert!(next.requires_restart_to_apply(&current));
        }
        let mut next = current.clone();
        next.event_history = 23;
        next.log_access = true;
        assert!(!next.requires_restart_to_apply(&current));
    }
}

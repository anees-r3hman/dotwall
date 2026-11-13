//! Build and transactionally install policy snapshots. Filesystem validation,
//! identity conversion, and protected-path walking live in focused modules.

use std::{
    collections::BTreeMap,
    fs,
    io::ErrorKind,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use dotwall_common::{FileVersion, PathAnchor, PathKey, PathRuleKey, TrustEntry, TrustKey};

use crate::{
    config::Config, identity::epoch, protocol::EntryType, registration::verified_metadata,
};

// Keep the existing public policy paths and signatures available to callers.
pub use crate::{
    encoding::{hash_bytes, path_bytes},
    identity::{FileId, file_id, kernel_device, path_key, version},
    paths::{MAX_PATH_ENTRIES, expand_roots, refresh_paths, resolve_paths},
    registration::{
        MAX_TRUST_ENTRIES, Registrations, detect_type, registrations, validate_registration,
    },
};

// Matches the capacity of dotwall-ebpf's interpreter identity map.
const MAX_INTERPRETER_IDENTITIES: usize = 256;

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub trust: Registrations,
    pub entries: BTreeMap<TrustKey, TrustEntry>,
    pub paths: BTreeMap<FileId, u8>,
    pub anchors: BTreeMap<PathKey, PathAnchor>,
    pub rules: BTreeMap<PathRuleKey, u8>,
    pub interpreters: BTreeMap<PathKey, FileVersion>,
    pub log_access: bool,
}

pub fn snapshot(config: &Config, daemon_path: &Path) -> Result<Snapshot> {
    path_bytes(daemon_path)?;
    let trust = registrations(&config.registrations)?;
    let mut result = Snapshot {
        trust,
        log_access: config.daemon.log_access,
        ..Snapshot::default()
    };

    // Generate once before validation, and share this epoch across all entries.
    // Rescans refresh paths without constructing a new registration epoch.
    let epoch = epoch()?;
    collect_interpreters(&mut result, config)?;
    collect_trust_entries(&mut result, config, epoch)?;
    refresh_paths(&mut result, config)?;

    Ok(result)
}

fn collect_interpreters(result: &mut Snapshot, config: &Config) -> Result<()> {
    for interpreter in &config.interpreters {
        match fs::metadata(interpreter) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                    bail!(
                        "interpreter must be a root-owned, non-writable regular file: {}",
                        interpreter.display()
                    );
                }

                let canonical = fs::canonicalize(interpreter)?;
                for parent in canonical
                    .parent()
                    .context("interpreter has no parent")?
                    .ancestors()
                {
                    let directory = fs::symlink_metadata(parent)?;
                    // A root-owned sticky store (e.g. /nix/store) is safe: its
                    // existing root-owned children cannot be replaced by builders.
                    if !directory.is_dir()
                        || directory.uid() != 0
                        || directory.mode() & 0o022 != 0 && directory.mode() & 0o1000 == 0
                    {
                        bail!(
                            "interpreter directory is replaceable by users: {}",
                            parent.display()
                        );
                    }
                }

                result
                    .interpreters
                    .insert(path_key(&metadata), version(&metadata));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("cannot inspect interpreter {}", interpreter.display())
                });
            }
        }
    }

    if result.interpreters.len() > MAX_INTERPRETER_IDENTITIES {
        bail!("too many interpreter identities (maximum {MAX_INTERPRETER_IDENTITIES})");
    }

    Ok(())
}

fn collect_trust_entries(result: &mut Snapshot, config: &Config, epoch: u64) -> Result<()> {
    for entry in &config.registrations {
        let metadata = verified_metadata(entry)?;
        let key = TrustKey {
            file: path_key(&metadata),
            uid: entry.uid,
            _pad: 0,
        };

        if result.interpreters.contains_key(&key.file) {
            bail!(
                "cannot trust interpreter {}; register a directly executable shebang script instead",
                entry.path.display()
            );
        }

        let value = TrustEntry {
            uid: entry.uid,
            access: entry.access.bits(),
            path: path_bytes(&entry.path)?,
            entry_type: match entry.entry_type {
                EntryType::Binary => dotwall_common::TYPE_BINARY,
                EntryType::Script => dotwall_common::TYPE_SCRIPT,
            },
            _pad: [0; 7],
            version: version(&metadata),
            hash: hash_bytes(entry.hash.as_deref())?,
            epoch,
        };

        if result.entries.insert(key, value).is_some() {
            bail!(
                "duplicate executable inode registration for UID {}",
                entry.uid
            );
        }
    }

    Ok(())
}

pub trait Maps: Send {
    /// Backends disable enforcement decisions before writes and reenable only
    /// after the complete snapshot is installed. A failed restoration stays deny-all.
    fn replace(&mut self, snapshot: &Snapshot) -> Result<()>;
    fn tracked_path(&self, pid: u32) -> Result<Option<PathBuf>>;
    fn dropped_events(&self) -> Result<u64> {
        Ok(0)
    }
}

pub fn apply(maps: &mut impl Maps, old: &Snapshot, new: &Snapshot) -> Result<()> {
    if let Err(error) = maps.replace(new) {
        if let Err(restore) = maps.replace(old) {
            bail!(
                "policy update failed: {error:#}; rollback failed, enforcement remains fail-closed: {restore:#}"
            );
        }

        return Err(error).context("policy update failed; previous policy restored");
    }

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use dotwall_common::PATH_CONFIG;

    #[derive(Default)]
    pub struct FakeMaps {
        pub snapshot: Snapshot,
        pub fail_once: bool,
    }

    impl Maps for FakeMaps {
        fn replace(&mut self, snapshot: &Snapshot) -> Result<()> {
            self.snapshot = Snapshot::default();
            if std::mem::take(&mut self.fail_once) {
                bail!("injected failure");
            }
            self.snapshot = snapshot.clone();
            Ok(())
        }
        fn tracked_path(&self, _: u32) -> Result<Option<PathBuf>> {
            Ok(None)
        }
    }

    #[test]
    fn failure_restores_old_snapshot() {
        let old = Snapshot {
            paths: BTreeMap::from([((1, 2), PATH_CONFIG)]),
            ..Snapshot::default()
        };
        let mut maps = FakeMaps {
            snapshot: old.clone(),
            fail_once: true,
        };
        assert!(apply(&mut maps, &old, &Snapshot::default()).is_err());
        assert_eq!(maps.snapshot.paths, old.paths);
    }

    #[test]
    fn rollback_failure_is_reported_without_further_updates() {
        struct FailingMaps(usize);
        impl Maps for FailingMaps {
            fn replace(&mut self, _: &Snapshot) -> Result<()> {
                self.0 += 1;
                bail!("injected failure {}", self.0)
            }
            fn tracked_path(&self, _: u32) -> Result<Option<PathBuf>> {
                Ok(None)
            }
        }
        let mut maps = FailingMaps(0);
        let error = apply(&mut maps, &Snapshot::default(), &Snapshot::default()).unwrap_err();
        assert_eq!(maps.0, 2);
        assert!(
            error
                .to_string()
                .contains("rollback failed, enforcement remains fail-closed")
        );
    }
}

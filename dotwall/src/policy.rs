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

use crate::{config::Config, identity::epoch, protocol::EntryType, registration::verified_target};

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
    // Indexed by resolved executable path for process and audit lookups. The
    // registration itself retains the configured path for reloads and rescans.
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
        log_access: config.daemon.log_access,
        ..Snapshot::default()
    };

    // Generate once before validation, and share this epoch across all entries.
    // Rescans refresh paths without constructing a new registration epoch.
    let epoch = epoch()?;
    collect_interpreters(&mut result, config)?;
    collect_trust_entries(&mut result, trust, epoch)?;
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

fn collect_trust_entries(
    result: &mut Snapshot,
    registrations: Registrations,
    epoch: u64,
) -> Result<()> {
    for entry in registrations.into_values() {
        let (target, metadata) = verified_target(&entry)?;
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
            path: path_bytes(&target)?,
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
        let uid = entry.uid;
        if let Some(previous) = result.trust.insert((target, uid), entry) {
            bail!(
                "duplicate resolved registration for {} uid {uid}",
                previous.path.display()
            );
        }
    }

    Ok(())
}

pub trait Maps: Send {
    /// Build and publish a new policy while readers use the current one.
    /// A failed installation leaves the current policy active.
    fn replace(&mut self, snapshot: &Snapshot) -> Result<()>;

    /// Restore the previous policy after a successful replacement when saving
    /// the configuration fails. No other replacement may intervene.
    fn restore(&mut self, snapshot: &Snapshot) -> Result<()> {
        self.replace(snapshot)
    }

    fn tracked_path(&self, pid: u32) -> Result<Option<PathBuf>>;
    fn dropped_events(&self) -> Result<u64> {
        Ok(0)
    }
}

pub fn apply(maps: &mut impl Maps, new: &Snapshot) -> Result<()> {
    maps.replace(new).context("policy update failed")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[derive(Default)]
    pub struct FakeMaps {
        pub snapshot: Snapshot,
        pub fail_once: bool,
    }

    impl Maps for FakeMaps {
        fn replace(&mut self, snapshot: &Snapshot) -> Result<()> {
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
    fn failed_update_does_not_republish_policy() {
        struct FailingMaps(usize);
        impl Maps for FailingMaps {
            fn replace(&mut self, _: &Snapshot) -> Result<()> {
                self.0 += 1;
                bail!("injected failure")
            }
            fn tracked_path(&self, _: u32) -> Result<Option<PathBuf>> {
                Ok(None)
            }
        }
        let mut maps = FailingMaps(0);
        let error = apply(&mut maps, &Snapshot::default()).unwrap_err();
        assert!(format!("{error:#}").contains("injected failure"));
        assert_eq!(maps.0, 1);
    }
}

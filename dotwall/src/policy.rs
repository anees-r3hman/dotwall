use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::{ErrorKind, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use dotwall_common::{HASH_LEN, MAX_PATH_LEN, PATH_CONFIG, PATH_CREDENTIAL, TrustEntry};
use sha2::{Digest, Sha256};

use crate::{
    config::Config,
    protocol::{Access, EntryType, Registration},
};

pub const MAX_TRUST_ENTRIES: usize = 2048;
pub const MAX_PATH_ENTRIES: usize = 8192;
pub type FileId = (u64, u64);
pub type Registrations = BTreeMap<PathBuf, Registration>;

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub trust: Registrations,
    pub paths: BTreeMap<FileId, u8>,
}

pub fn path_bytes(path: &Path) -> Result<[u8; MAX_PATH_LEN]> {
    let path = path.to_str().context("paths must be valid UTF-8")?;
    if !Path::new(path).is_absolute() || path.as_bytes().contains(&0) {
        bail!("path must be absolute and contain no NUL bytes");
    }
    if path.len() >= MAX_PATH_LEN {
        bail!("path must be shorter than {MAX_PATH_LEN} bytes: {path}");
    }
    let mut bytes = [0; MAX_PATH_LEN];
    bytes[..path.len()].copy_from_slice(path.as_bytes());
    Ok(bytes)
}

pub fn hash_bytes(hash: Option<&str>) -> Result<[u8; HASH_LEN]> {
    let Some(hash) = hash else {
        return Ok([0; HASH_LEN]);
    };
    let value = hash.strip_prefix("sha256:").unwrap_or(hash);
    if value.len() != HASH_LEN * 2 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("hash must be a 64-digit SHA256 hex digest (optionally prefixed sha256:)");
    }
    let mut bytes = [0; HASH_LEN];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)?;
    }
    Ok(bytes)
}

pub fn validate_registration(mut registration: Registration) -> Result<Registration> {
    path_bytes(&registration.path)?;
    registration.path = fs::canonicalize(&registration.path).with_context(|| {
        format!(
            "cannot resolve registration {}",
            registration.path.display()
        )
    })?;
    path_bytes(&registration.path)?;
    if !fs::metadata(&registration.path)?.is_file() {
        bail!(
            "registration is not a regular file: {}",
            registration.path.display()
        );
    }
    if registration.hash.is_some() {
        let expected = hash_bytes(registration.hash.as_deref())?;
        let mut file = File::open(&registration.path)?;
        let mut digest = Sha256::new();
        let mut buffer = [0; 64 * 1024];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
        }
        if digest.finalize().as_slice() != expected {
            bail!("SHA256 mismatch for {}", registration.path.display());
        }
        registration.hash = Some(format!(
            "sha256:{}",
            expected
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ));
    }
    Ok(registration)
}

pub fn detect_type(path: &Path) -> Result<EntryType> {
    let mut header = [0; 4];
    let count = File::open(path)?.read(&mut header)?;
    Ok(if count == 4 && header == *b"\x7fELF" {
        EntryType::Binary
    } else {
        EntryType::Script
    })
}

pub fn registrations(entries: &[Registration]) -> Result<Registrations> {
    // Reserve one entry for the daemon so it can rescan protected directories.
    if entries.len() >= MAX_TRUST_ENTRIES {
        bail!("too many registrations (maximum {})", MAX_TRUST_ENTRIES - 1);
    }
    let mut result = BTreeMap::new();
    for entry in entries {
        if result.insert(entry.path.clone(), entry.clone()).is_some() {
            bail!(
                "duplicate registration for {}; the kernel supports one UID per path",
                entry.path.display()
            );
        }
    }
    Ok(result)
}

pub fn trust_entry(registration: &Registration) -> Result<TrustEntry> {
    Ok(TrustEntry {
        uid: registration.uid,
        access: registration.access.bits(),
        path: path_bytes(&registration.path)?,
        entry_type: match registration.entry_type {
            EntryType::Binary => dotwall_common::TYPE_BINARY,
            EntryType::Script => dotwall_common::TYPE_SCRIPT,
        },
        hash: hash_bytes(registration.hash.as_deref())?,
    })
}

/// Linux's internal dev_t (super_block.s_dev) is not stat(2)'s encoded dev_t.
pub fn kernel_device(device: u64) -> u64 {
    ((libc::major(device) as u64) << 20) | libc::minor(device) as u64
}

pub fn file_id(metadata: &fs::Metadata) -> FileId {
    (kernel_device(metadata.dev()), metadata.ino())
}

pub fn snapshot(config: &Config, daemon_path: &Path) -> Result<Snapshot> {
    path_bytes(daemon_path)?;
    let mut trust = registrations(&config.registrations)?;
    if trust.contains_key(daemon_path) {
        bail!("the running daemon is implicitly trusted and must not be registered explicitly");
    }
    trust.insert(
        daemon_path.to_path_buf(),
        Registration {
            path: daemon_path.to_path_buf(),
            uid: 0,
            access: Access::Both,
            entry_type: EntryType::Binary,
            hash: None,
        },
    );
    Ok(Snapshot {
        trust,
        paths: resolve_paths(config)?,
    })
}

/// Expand globs and walk directories, including symlink targets. Device/inode
/// identity catches hardlink aliases and a per-root visited set breaks cycles.
pub fn resolve_paths(config: &Config) -> Result<BTreeMap<FileId, u8>> {
    let mut entries = BTreeMap::new();
    for (patterns, classification) in [
        (&config.config_paths, PATH_CONFIG),
        (&config.credential_paths, PATH_CREDENTIAL),
    ] {
        for pattern in patterns {
            for root in glob::glob(pattern)? {
                let root = root.with_context(|| format!("failed to expand {pattern}"))?;
                let mut pending = vec![root];
                let mut visited = HashSet::new();
                while let Some(path) = pending.pop() {
                    let metadata = match fs::metadata(&path) {
                        Ok(metadata) => metadata,
                        Err(error) if error.kind() == ErrorKind::NotFound => continue,
                        Err(error) => {
                            return Err(error)
                                .with_context(|| format!("cannot inspect {}", path.display()));
                        }
                    };
                    if !metadata.is_file() && !metadata.is_dir() {
                        continue;
                    }
                    let id = file_id(&metadata);
                    if !visited.insert(id) {
                        continue;
                    }
                    // Credential classification always takes precedence over config.
                    entries
                        .entry(id)
                        .and_modify(|kind| {
                            if classification == PATH_CREDENTIAL {
                                *kind = classification;
                            }
                        })
                        .or_insert(classification);
                    if entries.len() > MAX_PATH_ENTRIES {
                        bail!(
                            "protected paths exceed the {MAX_PATH_ENTRIES}-inode kernel cache; narrow the configured paths"
                        );
                    }
                    if metadata.is_dir() {
                        let children = match fs::read_dir(&path) {
                            Ok(children) => children,
                            Err(error) if error.kind() == ErrorKind::NotFound => continue,
                            Err(error) => {
                                return Err(error)
                                    .with_context(|| format!("cannot scan {}", path.display()));
                            }
                        };
                        for child in children {
                            pending.push(child?.path());
                        }
                    }
                }
            }
        }
    }
    Ok(entries)
}

/// Map operations are abstracted to test policy transactions without CAP_BPF.
pub trait Maps: Send {
    fn put_trust(&mut self, registration: &Registration) -> Result<()>;
    fn remove_trust(&mut self, path: &Path) -> Result<()>;
    fn put_path(&mut self, id: FileId, classification: u8) -> Result<()>;
    fn remove_path(&mut self, id: FileId) -> Result<()>;
    fn tracked_path(&self, pid: u32) -> Result<Option<PathBuf>>;
}

enum Undo {
    Trust(PathBuf, Option<Registration>),
    Path(FileId, Option<u8>),
}

/// Updates are eventually consistent with in-flight kernel checks. Journal each
/// successful write so a failed reload/persistence operation restores old policy.
pub fn apply(maps: &mut impl Maps, old: &Snapshot, new: &Snapshot) -> Result<()> {
    let mut journal = Vec::new();
    let result = (|| -> Result<()> {
        for (path, value) in &old.trust {
            if !new.trust.contains_key(path) {
                maps.remove_trust(path)?;
                journal.push(Undo::Trust(path.clone(), Some(value.clone())));
            }
        }
        for (path, value) in &new.trust {
            if old.trust.get(path) != Some(value) {
                maps.put_trust(value)?;
                journal.push(Undo::Trust(path.clone(), old.trust.get(path).cloned()));
            }
        }
        // Remove obsolete inodes before inserts to avoid LRU eviction at capacity.
        for (id, value) in &old.paths {
            if !new.paths.contains_key(id) {
                maps.remove_path(*id)?;
                journal.push(Undo::Path(*id, Some(*value)));
            }
        }
        for (id, value) in &new.paths {
            maps.put_path(*id, *value)?;
            journal.push(Undo::Path(*id, old.paths.get(id).copied()));
        }
        Ok(())
    })();
    if let Err(error) = result {
        let mut rollback_errors = Vec::new();
        for undo in journal.into_iter().rev() {
            let result = match undo {
                Undo::Trust(_, Some(value)) => maps.put_trust(&value),
                Undo::Trust(path, None) => maps.remove_trust(&path),
                Undo::Path(id, Some(value)) => maps.put_path(id, value),
                Undo::Path(id, None) => maps.remove_path(id),
            };
            if let Err(error) = result {
                rollback_errors.push(error.to_string());
            }
        }
        if !rollback_errors.is_empty() {
            bail!(
                "policy update failed: {error:#}; rollback failed: {}",
                rollback_errors.join("; ")
            );
        }
        return Err(error).context("policy update failed; previous policy restored");
    }
    Ok(())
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
        fn put_trust(&mut self, value: &Registration) -> Result<()> {
            self.snapshot
                .trust
                .insert(value.path.clone(), value.clone());
            Ok(())
        }
        fn remove_trust(&mut self, path: &Path) -> Result<()> {
            self.snapshot.trust.remove(path);
            Ok(())
        }
        fn put_path(&mut self, id: FileId, value: u8) -> Result<()> {
            if std::mem::take(&mut self.fail_once) {
                bail!("injected map failure");
            }
            self.snapshot.paths.insert(id, value);
            Ok(())
        }
        fn remove_path(&mut self, id: FileId) -> Result<()> {
            self.snapshot.paths.remove(&id);
            Ok(())
        }
        fn tracked_path(&self, _: u32) -> Result<Option<PathBuf>> {
            Ok(None)
        }
    }

    #[test]
    fn rejects_truncated_paths_and_bad_hashes() {
        assert!(path_bytes(Path::new("relative")).is_err());
        assert!(path_bytes(Path::new(&format!("/{}", "x".repeat(255)))).is_err());
        assert!(path_bytes(Path::new("/a\0b")).is_err());
        assert!(hash_bytes(Some("sha256:abc")).is_err());
        assert_eq!(hash_bytes(Some(&"ab".repeat(32))).unwrap(), [0xab; 32]);
    }

    #[test]
    fn device_encoding_matches_kernel() {
        assert_eq!(
            kernel_device(libc::makedev(259, 0x12345)),
            (259 << 20) | 0x12345
        );
    }

    #[test]
    fn resolves_hardlinks_symlinks_and_credential_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = dir.path().join("config/secrets");
        fs::create_dir_all(&secrets).unwrap();
        let file = secrets.join("key");
        fs::write(&file, "secret").unwrap();
        fs::hard_link(&file, dir.path().join("alias")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("config"), secrets.join("cycle")).unwrap();
        let config = Config {
            config_paths: vec![format!("{}/config", dir.path().display())],
            credential_paths: vec![secrets.to_str().unwrap().into()],
            ..Config::default()
        };
        let entries = resolve_paths(&config).unwrap();
        assert_eq!(
            entries[&file_id(&fs::metadata(dir.path().join("alias")).unwrap())],
            PATH_CREDENTIAL
        );
        assert_eq!(entries.len(), 3);
    }

    #[test]
    fn failed_update_restores_revoked_trust_and_paths() {
        let mut maps = FakeMaps::default();
        maps.snapshot.trust.insert(
            "/bin/test".into(),
            Registration {
                path: "/bin/test".into(),
                uid: 1,
                access: Access::Read,
                entry_type: EntryType::Binary,
                hash: None,
            },
        );
        maps.snapshot.paths.insert((1, 2), PATH_CONFIG);
        let old = maps.snapshot.clone();
        let new = Snapshot {
            paths: BTreeMap::from([((3, 4), PATH_CREDENTIAL)]),
            ..Snapshot::default()
        };
        maps.fail_once = true;
        assert!(apply(&mut maps, &old, &new).is_err());
        assert_eq!(maps.snapshot.trust, old.trust);
        assert_eq!(maps.snapshot.paths, old.paths);
    }

    #[test]
    fn hash_is_verified_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("script");
        fs::write(&path, "hello").unwrap();
        let entry = Registration {
            path,
            uid: 1,
            access: Access::Read,
            entry_type: EntryType::Script,
            hash: Some("00".repeat(32)),
        };
        assert!(validate_registration(entry.clone()).is_err());
        let valid = Registration {
            hash: Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into()),
            ..entry
        };
        validate_registration(valid).unwrap();
    }

    #[test]
    fn registration_duplicates_and_capacity_are_rejected() {
        let entry = Registration {
            path: "/bin/test".into(),
            uid: 1,
            access: Access::Read,
            entry_type: EntryType::Binary,
            hash: None,
        };
        assert!(registrations(&[entry.clone(), entry.clone()]).is_err());
        assert!(registrations(&vec![entry; MAX_TRUST_ENTRIES]).is_err());
    }
}

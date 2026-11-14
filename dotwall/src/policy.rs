use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Seek, SeekFrom},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use dotwall_common::{
    FileVersion, HASH_LEN, MAX_PATH_LEN, PATH_CONFIG, PATH_CREDENTIAL, PathAnchor, PathKey,
    PathRuleKey, RULE_ANCESTOR, TrustEntry, TrustKey,
};
use sha2::{Digest, Sha256};

use crate::{
    config::Config,
    protocol::{EntryType, Registration},
};

pub const MAX_TRUST_ENTRIES: usize = dotwall_common::MAX_REGISTRATIONS;
pub const MAX_PATH_ENTRIES: usize = dotwall_common::MAX_INODES;
pub type FileId = (u64, u64);
pub type Registrations = BTreeMap<(PathBuf, u32), Registration>;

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

pub fn path_bytes(path: &Path) -> Result<[u8; MAX_PATH_LEN]> {
    if !path.is_absolute() {
        bail!("path must be absolute");
    }
    string_bytes(path.to_str().context("paths must be valid UTF-8")?)
}

fn string_bytes(value: &str) -> Result<[u8; MAX_PATH_LEN]> {
    if value.as_bytes().contains(&0) || value.len() >= MAX_PATH_LEN {
        bail!("path must contain no NUL and be shorter than {MAX_PATH_LEN} bytes");
    }
    let mut bytes = [0; MAX_PATH_LEN];
    bytes[..value.len()].copy_from_slice(value.as_bytes());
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
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    if bytes == [0; HASH_LEN] {
        bail!("all-zero SHA256 is reserved for unhashed registrations");
    }
    Ok(bytes)
}

fn open_regular(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        bail!("registration must be a regular file: {}", path.display());
    }
    Ok(file)
}

pub fn version(metadata: &fs::Metadata) -> FileVersion {
    FileVersion {
        size: metadata.len(),
        mtime_sec: metadata.mtime(),
        ctime_sec: metadata.ctime(),
        mtime_nsec: metadata.mtime_nsec() as u32,
        ctime_nsec: metadata.ctime_nsec() as u32,
    }
}

pub fn detect_type(path: &Path) -> Result<EntryType> {
    let path = fs::canonicalize(path)?;
    let mut header = [0; 4];
    let count = open_regular(&path)?.read(&mut header)?;
    Ok(if count == 4 && header == *b"\x7fELF" {
        EntryType::Binary
    } else {
        EntryType::Script
    })
}

fn verified_metadata(entry: &Registration) -> Result<fs::Metadata> {
    let mut file = open_regular(&entry.path)?;
    let before = file.metadata()?;
    let mut header = [0; 4];
    let count = file.read(&mut header)?;
    let kind = if count == 4 && header == *b"\x7fELF" {
        EntryType::Binary
    } else {
        EntryType::Script
    };
    if kind != entry.entry_type {
        bail!("incorrect registration type for {}", entry.path.display());
    }
    if entry.hash.is_some() {
        let expected = hash_bytes(entry.hash.as_deref())?;
        file.seek(SeekFrom::Start(0))?;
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
            bail!("SHA256 mismatch for {}", entry.path.display());
        }
    }
    let after = file.metadata()?;
    if file_id(&before) != file_id(&after) || version(&before) != version(&after) {
        bail!(
            "registration changed while verifying {}",
            entry.path.display()
        );
    }
    Ok(after)
}

pub fn validate_registration(mut entry: Registration) -> Result<Registration> {
    path_bytes(&entry.path)?;
    entry.path = fs::canonicalize(&entry.path)
        .with_context(|| format!("cannot resolve registration {}", entry.path.display()))?;
    path_bytes(&entry.path)?;
    verified_metadata(&entry)?;
    if let Some(hash) = &entry.hash {
        entry.hash = Some(format!(
            "sha256:{}",
            hash_bytes(Some(hash))?
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ));
    }
    Ok(entry)
}

pub fn registrations(entries: &[Registration]) -> Result<Registrations> {
    if entries.len() > MAX_TRUST_ENTRIES {
        bail!("too many registrations (maximum {MAX_TRUST_ENTRIES})");
    }
    let mut result = BTreeMap::new();
    for entry in entries {
        if result
            .insert((entry.path.clone(), entry.uid), entry.clone())
            .is_some()
        {
            bail!(
                "duplicate registration for {} uid {}",
                entry.path.display(),
                entry.uid
            );
        }
    }
    Ok(result)
}

pub fn kernel_device(device: u64) -> u64 {
    ((libc::major(device) as u64) << 20) | libc::minor(device) as u64
}
pub fn file_id(metadata: &fs::Metadata) -> FileId {
    (kernel_device(metadata.dev()), metadata.ino())
}
pub fn path_key(metadata: &fs::Metadata) -> PathKey {
    let (device, inode) = file_id(metadata);
    PathKey { device, inode }
}

fn epoch() -> Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: writable initialized timespec, Linux CLOCK_BOOTTIME matches the kernel clock.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64).max(1))
}

pub fn snapshot(config: &Config, daemon_path: &Path) -> Result<Snapshot> {
    path_bytes(daemon_path)?;
    let trust = registrations(&config.registrations)?;
    let mut result = Snapshot {
        trust,
        log_access: config.daemon.log_access,
        ..Snapshot::default()
    };
    let epoch = epoch()?;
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
    if result.interpreters.len() > 256 {
        bail!("too many interpreter identities (maximum 256)");
    }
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
    refresh_paths(&mut result, config)?;
    Ok(result)
}

pub fn refresh_paths(result: &mut Snapshot, config: &Config) -> Result<()> {
    result.paths = resolve_paths(config)?;
    result.anchors.clear();
    result.rules.clear();
    for (patterns, class) in [
        (&config.config_paths, PATH_CONFIG),
        (&config.credential_paths, PATH_CREDENTIAL),
    ] {
        for pattern in patterns {
            for root in expand_roots(pattern)? {
                add_rule(result, &root, class)?;
                let canonical = canonicalize_missing(&root)?;
                if canonical != root {
                    add_rule(result, &canonical, class)?;
                }
            }
        }
    }
    Ok(())
}

/// Expand wildcard directory components, while retaining missing literal tails.
/// Thus /home/*/.ssh still produces rules before users create .ssh.
pub fn expand_roots(pattern: &str) -> Result<Vec<PathBuf>> {
    let mut paths = vec![PathBuf::from("/")];
    for component in Path::new(pattern).components() {
        let Component::Normal(part) = component else {
            if component == Component::RootDir {
                continue;
            }
            bail!("protected patterns must not contain . or .. components");
        };
        let part = part.to_str().context("path pattern must be UTF-8")?;
        if part.contains(['*', '?', '[']) {
            let mut expanded = Vec::new();
            for parent in paths {
                let pattern = format!(
                    "{}/{part}",
                    glob::Pattern::escape(
                        parent
                            .to_str()
                            .context("path must be UTF-8")?
                            .trim_end_matches('/')
                    )
                );
                for path in glob::glob(&pattern)? {
                    expanded.push(path?);
                }
            }
            paths = expanded;
        } else {
            paths = paths.into_iter().map(|parent| parent.join(part)).collect();
        }
    }
    Ok(paths)
}

fn canonicalize_missing(path: &Path) -> Result<PathBuf> {
    let mut ancestor = path.to_path_buf();
    let mut tail = Vec::new();
    loop {
        match fs::canonicalize(&ancestor) {
            Ok(mut root) => {
                for part in tail.into_iter().rev() {
                    root.push(part);
                }
                return Ok(root);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                tail.push(
                    ancestor
                        .file_name()
                        .context("cannot resolve path root")?
                        .to_os_string(),
                );
                ancestor.pop();
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn add_rule(snapshot: &mut Snapshot, root: &Path, class: u8) -> Result<()> {
    for anchor in root.ancestors().skip(1) {
        let Ok(metadata) = fs::metadata(anchor) else {
            continue;
        };
        if !metadata.is_dir() {
            continue;
        }
        let parent = anchor.parent().unwrap_or(anchor);
        let parent_meta = fs::metadata(parent)?;
        // An unprivileged user cannot replace this directory's own entry.
        if parent_meta.uid() != 0 || parent_meta.mode() & 0o022 != 0 {
            continue;
        }
        let key = path_key(&metadata);
        let relative = root
            .strip_prefix(anchor)?
            .to_str()
            .context("rule must be UTF-8")?;
        if relative.len() >= MAX_PATH_LEN - 1 {
            bail!(
                "protected relative prefixes must be shorter than {} bytes",
                MAX_PATH_LEN - 1
            );
        }
        snapshot.anchors.insert(
            key,
            PathAnchor {
                path: path_bytes(&fs::canonicalize(anchor)?)?,
            },
        );
        let rule = PathRuleKey {
            anchor: key,
            path: string_bytes(relative)?,
        };
        snapshot
            .rules
            .entry(rule)
            .and_modify(|old| {
                *old = (*old & RULE_ANCESTOR)
                    | if class == PATH_CREDENTIAL || *old & 3 == PATH_CREDENTIAL {
                        PATH_CREDENTIAL
                    } else {
                        class
                    };
            })
            .or_insert(class);
        if class == PATH_CREDENTIAL {
            let mut prefix = PathBuf::new();
            for component in Path::new(relative).components() {
                prefix.push(component.as_os_str());
                if prefix == Path::new(relative) {
                    break;
                }
                let key = PathRuleKey {
                    anchor: key,
                    path: string_bytes(prefix.to_str().context("rule must be UTF-8")?)?,
                };
                snapshot
                    .rules
                    .entry(key)
                    .and_modify(|class| *class |= RULE_ANCESTOR)
                    .or_insert(RULE_ANCESTOR);
            }
        }
        if snapshot.rules.len() > dotwall_common::MAX_PATH_RULES {
            bail!("too many protected prefix rules");
        }
        return Ok(());
    }
    bail!("no immutable directory anchor for {}", root.display())
}

pub fn resolve_paths(config: &Config) -> Result<BTreeMap<FileId, u8>> {
    let mut entries = BTreeMap::new();
    for (patterns, class) in [
        (&config.config_paths, PATH_CONFIG),
        (&config.credential_paths, PATH_CREDENTIAL),
    ] {
        for pattern in patterns {
            for root in expand_roots(pattern)? {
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
                    entries
                        .entry(id)
                        .and_modify(|kind| {
                            if class == PATH_CREDENTIAL {
                                *kind = class;
                            }
                        })
                        .or_insert(class);
                    if entries.len() > MAX_PATH_ENTRIES {
                        bail!("protected paths exceed the {MAX_PATH_ENTRIES}-inode alias table");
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
    use crate::protocol::Access;
    use std::os::unix::fs::PermissionsExt;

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

    fn entry(path: PathBuf, uid: u32) -> Registration {
        Registration {
            path,
            uid,
            access: Access::Read,
            entry_type: EntryType::Script,
            hash: None,
        }
    }

    #[test]
    fn validates_paths_hashes_and_access() {
        assert!(path_bytes(Path::new("relative")).is_err());
        assert!(path_bytes(Path::new(&format!("/{}", "x".repeat(255)))).is_err());
        assert!(path_bytes(Path::new("/a\0b")).is_err());
        assert!(hash_bytes(Some("sha256:abc")).is_err());
        assert!(hash_bytes(Some(&"00".repeat(32))).is_err());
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
    fn same_path_supports_multiple_uids() {
        let one = entry("/bin/test".into(), 1);
        let two = entry("/bin/test".into(), 2);
        assert_eq!(registrations(&[one.clone(), two]).unwrap().len(), 2);
        assert!(registrations(&[one.clone(), one.clone()]).is_err());
        assert!(registrations(&vec![one; MAX_TRUST_ENTRIES + 1]).is_err());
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
    fn missing_literal_tails_get_rules_and_replacements_keep_anchor() {
        let dir = tempfile::tempdir().unwrap();
        // Keep this directory replaceable even when tests run under fakeroot.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
        let root = dir.path().join("absent/credentials");
        let config = Config {
            credential_paths: vec![root.to_str().unwrap().into()],
            config_paths: Vec::new(),
            interpreters: Vec::new(),
            ..Config::default()
        };
        assert_eq!(
            expand_roots(root.to_str().unwrap()).unwrap(),
            std::slice::from_ref(&root)
        );
        let before = snapshot(&config, Path::new("/bin/daemon")).unwrap();
        fs::create_dir_all(&root).unwrap();
        let after = snapshot(&config, Path::new("/bin/daemon")).unwrap();
        assert_eq!(before.rules, after.rules);
        assert!(
            before
                .rules
                .values()
                .any(|value| value & RULE_ANCESTOR != 0)
        );
    }
    #[test]
    fn symlink_cycles_and_credential_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("config/secrets");
        fs::create_dir_all(&secret).unwrap();
        let file = secret.join("key");
        fs::write(&file, "secret").unwrap();
        fs::hard_link(&file, dir.path().join("alias")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("config"), secret.join("cycle")).unwrap();
        let config = Config {
            config_paths: vec![dir.path().join("config").to_str().unwrap().into()],
            credential_paths: vec![secret.to_str().unwrap().into()],
            ..Config::default()
        };
        let paths = resolve_paths(&config).unwrap();
        assert_eq!(paths.len(), 3);
        assert_eq!(
            paths[&file_id(&fs::metadata(file).unwrap())],
            PATH_CREDENTIAL
        );
    }
    #[test]
    fn hash_and_file_types_are_verified() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("script");
        fs::write(&path, "hello").unwrap();
        let mut entry = entry(path, 1);
        entry.hash = Some("ab".repeat(32));
        assert!(validate_registration(entry.clone()).is_err());
        entry.hash =
            Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into());
        validate_registration(entry).unwrap();
    }
}

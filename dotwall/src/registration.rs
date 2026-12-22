//! Registration validation, independent of configuration and policy snapshots.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::{
    encoding::{format_hash, hash_bytes, path_bytes},
    identity::{file_id, version},
    protocol::{EntryType, Registration},
};

pub const MAX_TRUST_ENTRIES: usize = dotwall_common::MAX_REGISTRATIONS;
pub type Registrations = BTreeMap<(PathBuf, u32), Registration>;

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

pub fn detect_type(path: &Path) -> Result<EntryType> {
    let path = fs::canonicalize(path)?;
    read_entry_type(&mut open_regular(&path)?)
}

// Read failures must propagate; an unreadable header is not a script header.
fn read_entry_type(reader: &mut impl Read) -> Result<EntryType> {
    let mut header = [0; 4];
    let count = reader.read(&mut header)?;

    Ok(if count == 4 && header == *b"\x7fELF" {
        EntryType::Binary
    } else {
        EntryType::Script
    })
}

/// Resolve the configured path for this policy load. Verify the resolved file
/// using one descriptor for the header, optional hash, and metadata.
pub(crate) fn verified_target(entry: &Registration) -> Result<(PathBuf, fs::Metadata)> {
    path_bytes(&entry.path)?;
    let target = fs::canonicalize(&entry.path)
        .with_context(|| format!("cannot resolve registration {}", entry.path.display()))?;
    path_bytes(&target)?;
    let mut file = open_regular(&target)?;
    let before = file.metadata()?;

    if read_entry_type(&mut file)? != entry.entry_type {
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

    Ok((target, after))
}

pub fn validate_registration(mut entry: Registration) -> Result<Registration> {
    verified_target(&entry)?;

    if let Some(hash) = &entry.hash {
        entry.hash = Some(format_hash(&hash_bytes(Some(hash))?));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Access;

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
    fn same_path_supports_multiple_uids() {
        let one = entry("/bin/test".into(), 1);
        let two = entry("/bin/test".into(), 2);
        assert_eq!(registrations(&[one.clone(), two]).unwrap().len(), 2);
        assert!(registrations(&[one.clone(), one.clone()]).is_err());
        assert!(registrations(&vec![one; MAX_TRUST_ENTRIES + 1]).is_err());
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
        validate_registration(entry.clone()).unwrap();
        entry.entry_type = EntryType::Binary;
        assert!(validate_registration(entry).is_err());
    }

    #[test]
    fn header_read_errors_are_not_treated_as_scripts() {
        struct FailedRead;
        impl Read for FailedRead {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("injected read failure"))
            }
        }
        assert!(read_entry_type(&mut FailedRead).is_err());
        assert_eq!(
            read_entry_type(&mut &b"\x7fELF"[..]).unwrap(),
            EntryType::Binary
        );
        assert_eq!(read_entry_type(&mut &b"#!"[..]).unwrap(), EntryType::Script);
    }
}

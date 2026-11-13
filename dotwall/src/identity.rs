//! Device/inode identities and file versions shared by userspace policy readers.

use std::{fs, os::unix::fs::MetadataExt};

use anyhow::Result;
use dotwall_common::{FileVersion, PathKey};

pub type FileId = (u64, u64);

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

pub fn version(metadata: &fs::Metadata) -> FileVersion {
    FileVersion {
        size: metadata.len(),
        mtime_sec: metadata.mtime(),
        ctime_sec: metadata.ctime(),
        mtime_nsec: metadata.mtime_nsec() as u32,
        ctime_nsec: metadata.ctime_nsec() as u32,
    }
}

pub(crate) fn epoch() -> Result<u64> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_encoding_matches_kernel() {
        assert_eq!(
            kernel_device(libc::makedev(259, 0x12345)),
            (259 << 20) | 0x12345
        );
    }
}

//! Userspace conversions for the fixed-size path and hash fields in the BPF ABI.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use dotwall_common::{HASH_LEN, MAX_PATH_LEN};

pub fn path_bytes(path: &Path) -> Result<[u8; MAX_PATH_LEN]> {
    if !path.is_absolute() {
        bail!("path must be absolute");
    }

    string_bytes(path.to_str().context("paths must be valid UTF-8")?)
}

pub(crate) fn string_bytes(value: &str) -> Result<[u8; MAX_PATH_LEN]> {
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

pub(crate) fn format_hash(hash: &[u8; HASH_LEN]) -> String {
    format!(
        "sha256:{}",
        hash.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

pub fn decode_path(bytes: &[u8]) -> PathBuf {
    Path::new(&decode_string(bytes)).to_path_buf()
}

pub fn decode_string(bytes: &[u8]) -> String {
    let length = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());

    String::from_utf8_lossy(&bytes[..length]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_paths_hashes_and_access() {
        assert!(path_bytes(Path::new("relative")).is_err());
        assert!(path_bytes(Path::new(&format!("/{}", "x".repeat(255)))).is_err());
        assert!(path_bytes(Path::new("/a\0b")).is_err());
        assert!(hash_bytes(Some("sha256:abc")).is_err());
        assert!(hash_bytes(Some(&"00".repeat(32))).is_err());
        assert_eq!(hash_bytes(Some(&"ab".repeat(32))).unwrap(), [0xab; 32]);
        assert_eq!(
            format_hash(&[0xab; HASH_LEN]),
            format!("sha256:{}", "ab".repeat(32))
        );
    }

    #[test]
    fn strings_are_nul_terminated_and_lossy() {
        assert_eq!(decode_string(b"cat\0ignored"), "cat");
        assert_eq!(decode_string(&[0xff]), "\u{fffd}");
        assert_eq!(decode_path(b"/bin/cat\0ignored"), Path::new("/bin/cat"));
    }
}

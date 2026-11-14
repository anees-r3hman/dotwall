use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};

use crate::{
    policy::{Maps, Registrations},
    protocol::ProcessInfo,
};

const MAX_ANCESTORS: usize = 64;

#[derive(Debug)]
struct Status {
    ppid: u32,
    uid: u32,
}

fn parse_status(text: &str) -> Result<Status> {
    let mut ppid = None;
    let mut uid = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("PPid:") {
            ppid = value.trim().parse().ok();
        }
        if let Some(value) = line.strip_prefix("Uid:") {
            // BPF's current UID helper checks the real UID, not the effective UID.
            uid = value
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok());
        }
    }
    Ok(Status {
        ppid: ppid.context("missing PPid in process status")?,
        uid: uid.context("missing Uid in process status")?,
    })
}

fn status(pid: u32) -> Result<Status> {
    parse_status(
        &fs::read_to_string(format!("/proc/{pid}/status"))
            .with_context(|| format!("cannot inspect process {pid}"))?,
    )
}

fn executable(pid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}

pub fn registered_ancestor(
    mut pid: u32,
    uid: u32,
    trust: &Registrations,
) -> Option<crate::protocol::Registration> {
    let mut visited = HashSet::new();
    for _ in 0..MAX_ANCESTORS {
        if pid == 0 || !visited.insert(pid) {
            break;
        }
        let status = status(pid).ok()?;
        if status.uid != uid {
            break;
        }
        if let Some(entry) = executable(pid).as_ref().and_then(|path| trust.get(path))
            && entry.uid == uid
        {
            return Some(entry.clone());
        }
        pid = status.ppid;
    }
    None
}

pub fn query(
    pid: u32,
    peer_uid: u32,
    maps: &impl Maps,
    trust: &Registrations,
) -> Result<ProcessInfo> {
    if pid == 0 {
        bail!("PID must be greater than zero");
    }
    let status = status(pid)?;
    if peer_uid != 0 && status.uid != peer_uid {
        bail!("permission denied: process belongs to a different UID");
    }
    let tracked_path = maps.tracked_path(pid)?;
    let registration = tracked_path
        .as_ref()
        .and_then(|path| trust.get(path))
        .filter(|entry| entry.uid == status.uid)
        .cloned();
    Ok(ProcessInfo {
        pid,
        ppid: status.ppid,
        uid: status.uid,
        executable: executable(pid),
        tracked_path,
        registration,
        registered_ancestor: registered_ancestor(status.ppid, status.uid, trust),
    })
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
    fn status_uses_real_uid() {
        let value = parse_status("Name:\tcat\nPPid:\t123\nUid:\t1000\t0\t0\t0\n").unwrap();
        assert_eq!(value.ppid, 123);
        assert_eq!(value.uid, 1000);
        assert!(parse_status("PPid: 123").is_err());
    }

    #[test]
    fn strings_are_nul_terminated_and_lossy() {
        assert_eq!(decode_string(b"cat\0ignored"), "cat");
        assert_eq!(decode_string(&[0xff]), "\u{fffd}");
    }

    #[test]
    fn query_enforces_uid_and_does_not_inherit_trust() {
        let pid = std::process::id();
        let uid = status(pid).unwrap().uid;
        let maps = crate::policy::tests::FakeMaps::default();
        let trust = Registrations::new();
        let info = query(pid, uid, &maps, &trust).unwrap();
        assert_eq!(info.uid, uid);
        assert!(info.registration.is_none());
        assert!(query(pid, if uid == 1 { 2 } else { 1 }, &maps, &trust).is_err());
        assert!(query(0, uid, &maps, &trust).is_err());
    }
}

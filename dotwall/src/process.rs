use std::{collections::HashSet, fs, path::PathBuf};

use anyhow::{Context, Result, bail};

use crate::{
    identity::{path_key, version},
    policy::{Maps, Registrations, Snapshot},
    protocol::{ProcessInfo, Registration},
};

// Preserve callers of the old decoding helpers; implementations are ABI utilities.
pub use crate::encoding::{decode_path, decode_string};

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

pub fn real_uid(pid: u32) -> Result<u32> {
    Ok(status(pid)?.uid)
}

pub fn start_ticks(pid: u32) -> Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let fields = stat.rsplit_once(") ").context("invalid process stat")?.1;
    fields
        .split_whitespace()
        .nth(19)
        .context("missing process start time")?
        .parse()
        .context("invalid process start time")
}

pub fn ns_to_ticks(nanoseconds: u64) -> Result<u64> {
    // SAFETY: sysconf accepts the constant clock tick selector and no pointers.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks <= 0 {
        bail!("cannot obtain system clock ticks");
    }

    Ok((nanoseconds as u128 * ticks as u128 / 1_000_000_000) as u64)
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

        if let Some(entry) = executable(pid)
            .as_ref()
            .and_then(|path| trust.get(&(path.clone(), uid)))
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
    snapshot: &Snapshot,
) -> Result<ProcessInfo> {
    if pid == 0 {
        bail!("PID must be greater than zero");
    }

    let status = status(pid)?;
    let started = start_ticks(pid)?;
    if peer_uid != 0 && status.uid != peer_uid {
        bail!("permission denied: process belongs to a different UID");
    }

    let script = maps.tracked_path(pid)?;
    let executable = executable(pid);
    let registration = match script.as_ref() {
        Some(path) => snapshot.trust.get(&(path.clone(), status.uid)).cloned(),
        None => binary_registration(pid, status.uid, snapshot),
    };

    let tracked_path = script
        .or_else(|| registration.as_ref().map(|entry| entry.path.clone()))
        .or_else(|| executable.clone());
    if start_ticks(pid)? != started || real_uid(pid)? != status.uid {
        bail!("process changed while being queried; retry");
    }

    Ok(ProcessInfo {
        pid,
        ppid: status.ppid,
        uid: status.uid,
        executable,
        tracked_path,
        registration,
        registered_ancestor: registered_ancestor(status.ppid, status.uid, &snapshot.trust),
    })
}

/// Resolve a directly executed binary by inode, UID, and live file version,
/// never by its reported path alone. Interpreters need tracked script identity.
fn binary_registration(pid: u32, uid: u32, snapshot: &Snapshot) -> Option<Registration> {
    let metadata = fs::metadata(format!("/proc/{pid}/exe")).ok()?;
    let id = path_key(&metadata);
    let key = dotwall_common::TrustKey {
        file: id,
        uid,
        _pad: 0,
    };

    if snapshot.interpreters.contains_key(&id) {
        return None;
    }

    let entry = snapshot.entries.get(&key)?;
    if entry.entry_type != dotwall_common::TYPE_BINARY || entry.version != version(&metadata) {
        return None;
    }

    snapshot
        .trust
        .get(&(decode_path(&entry.path), uid))
        .cloned()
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
    fn query_enforces_uid_and_does_not_inherit_trust() {
        let pid = std::process::id();
        let uid = status(pid).unwrap().uid;
        let maps = crate::policy::tests::FakeMaps::default();
        let trust = Snapshot::default();
        let info = query(pid, uid, &maps, &trust).unwrap();
        assert_eq!(info.uid, uid);
        assert!(info.registration.is_none());
        assert!(query(pid, if uid == 1 { 2 } else { 1 }, &maps, &trust).is_err());
        assert!(query(0, uid, &maps, &trust).is_err());
    }

    #[test]
    fn existing_binary_is_recognized_without_pid_cache() {
        let uid = real_uid(std::process::id()).unwrap();
        let path = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let entry = crate::protocol::Registration {
            path: path.clone(),
            uid,
            access: crate::protocol::Access::Read,
            entry_type: crate::protocol::EntryType::Binary,
            hash: None,
        };
        let config = crate::config::Config {
            registrations: vec![entry],
            credential_paths: Vec::new(),
            config_paths: Vec::new(),
            interpreters: Vec::new(),
            ..crate::config::Config::default()
        };
        let snapshot = crate::policy::snapshot(&config, &path).unwrap();
        let maps = crate::policy::tests::FakeMaps::default();
        let info = query(std::process::id(), uid, &maps, &snapshot).unwrap();
        assert!(info.registration.is_some());
        assert_eq!(info.tracked_path, Some(path));
    }

    #[test]
    fn binary_fallback_rejects_interpreters_and_changed_versions() {
        let pid = std::process::id();
        let uid = real_uid(pid).unwrap();
        let path = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let config = crate::config::Config {
            registrations: vec![Registration {
                path: path.clone(),
                uid,
                access: crate::protocol::Access::Read,
                entry_type: crate::protocol::EntryType::Binary,
                hash: None,
            }],
            credential_paths: Vec::new(),
            config_paths: Vec::new(),
            interpreters: Vec::new(),
            ..crate::config::Config::default()
        };
        let mut snapshot = crate::policy::snapshot(&config, &path).unwrap();
        let metadata = fs::metadata(format!("/proc/{pid}/exe")).unwrap();
        let id = path_key(&metadata);
        assert!(binary_registration(pid, uid, &snapshot).is_some());
        assert!(binary_registration(pid, uid.wrapping_add(1), &snapshot).is_none());
        snapshot.interpreters.insert(id, version(&metadata));
        assert!(binary_registration(pid, uid, &snapshot).is_none());
        snapshot.interpreters.clear();
        snapshot.entries.values_mut().next().unwrap().version.size += 1;
        assert!(binary_registration(pid, uid, &snapshot).is_none());
    }
}

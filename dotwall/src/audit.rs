//! Optional durable JSONL and Linux audit netlink output. Never shells out as root.

use crate::{config::Config, protocol::EventRecord};
use anyhow::{Context, Result, bail};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
    path::Path,
};

pub struct AuditLog {
    file: File,
}
impl AuditLog {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_inner(path, true)
    }

    fn open_inner(path: &Path, secure: bool) -> Result<Self> {
        if secure {
            Config::require_secure_directory(path.parent().context("audit log has no parent")?)?;
            if path.exists() {
                Config::require_secure_file(path)?;
            }
        }

        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            bail!("audit log must be a regular file");
        }

        // SAFETY: valid owned descriptor; nonblocking lock prevents two daemons interleaving records.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error()).context("audit log is already in use");
        }

        if file.metadata()?.len() != 0 {
            file.seek(SeekFrom::End(-1))?;

            let mut last = [0];
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                file.write_all(b"\n")?;
            }
        }

        Ok(Self { file })
    }

    pub fn tail(&mut self, limit: usize) -> Result<Vec<EventRecord>> {
        let start = self.file.metadata()?.len().saturating_sub(8 << 20);

        self.file.seek(SeekFrom::Start(start))?;

        let mut bytes = Vec::new();
        Read::by_ref(&mut self.file)
            .take(8 << 20)
            .read_to_end(&mut bytes)?;
        let mut lines = bytes.split(|byte| *byte == b'\n');
        if start != 0 {
            lines.next();
        }

        let records: Vec<_> = lines
            .filter_map(|line| serde_json::from_slice::<EventRecord>(line).ok())
            .collect();

        Ok(records
            .into_iter()
            .rev()
            .take(limit)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect())
    }

    pub fn append(&mut self, records: &[EventRecord]) -> Result<()> {
        for record in records {
            let mut line = serde_json::to_vec(record)?;
            line.push(b'\n');
            self.file.write_all(&line)?;
        }

        self.file.sync_data()?;

        Ok(())
    }
}

pub struct AuditNetlink {
    fd: OwnedFd,
    sequence: u32,
}

impl AuditNetlink {
    pub fn open() -> Result<Self> {
        // SAFETY: socket owns a new descriptor, transferred immediately to OwnedFd.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_AUDIT,
            )
        };

        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }

        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        // SAFETY: zero is a valid initialized sockaddr_nl representation.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        if unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }

        Ok(Self { fd, sequence: 0 })
    }

    pub fn send(&mut self, event: &EventRecord) -> Result<()> {
        self.sequence = self.sequence.wrapping_add(1);
        let packet = packet(event, self.sequence);
        // SAFETY: immutable packet memory is valid for its length; send does not retain it.
        if unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                libc::MSG_DONTWAIT,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}

fn packet(event: &EventRecord, sequence: u32) -> Vec<u8> {
    let hex = |path: &Path| {
        path.as_os_str()
            .as_encoded_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };

    let payload = format!(
        "dotwall op={} uid={} pid={} path={} exe={} res={}\0",
        event.operation,
        event.uid,
        event.pid,
        hex(&event.path),
        hex(&event.script),
        if event.allowed { "success" } else { "failed" }
    );

    let mut packet = Vec::with_capacity(16 + payload.len());
    packet.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    packet.extend_from_slice(&1005u16.to_ne_bytes()); // AUDIT_USER
    packet.extend_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
    packet.extend_from_slice(&sequence.to_ne_bytes());
    packet.extend_from_slice(&0u32.to_ne_bytes());
    packet.extend_from_slice(payload.as_bytes());

    packet
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(pid: u32) -> EventRecord {
        EventRecord {
            pid,
            ppid: 0,
            uid: 1000,
            operation: "read".into(),
            comm: "cat".into(),
            path: "/secret\nfile".into(),
            script: "/bin/cat".into(),
            allowed: false,
            path_truncated: false,
            hook: "file_open".into(),
            device: 1,
            inode: 2,
            boot_id: "test".into(),
            observed_unix_ns: 0,
            timestamp_ns: 0,
            ancestor: None,
        }
    }
    #[test]
    fn durable_round_trip_and_exclusive_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events");
        let mut log = AuditLog::open_inner(&path, false).unwrap();
        log.append(&[record(1), record(2)]).unwrap();
        assert!(AuditLog::open_inner(&path, false).is_err());
        drop(log);
        let mut log = AuditLog::open_inner(&path, false).unwrap();
        assert_eq!(log.tail(1).unwrap()[0].pid, 2);
    }
    #[test]
    fn netlink_has_correct_header_and_encoded_paths() {
        let packet = packet(&record(1), 42);
        assert_eq!(
            u32::from_ne_bytes(packet[..4].try_into().unwrap()) as usize,
            packet.len()
        );
        assert_eq!(u32::from_ne_bytes(packet[8..12].try_into().unwrap()), 42);
        assert!(!packet[16..].contains(&b'\n'));
        assert_eq!(packet.last(), Some(&0));
    }
}

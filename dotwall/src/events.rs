use std::{
    collections::VecDeque,
    mem::size_of,
    path::Path,
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, bail};
use dotwall_common::{
    DenyEvent, EVENT_ALLOW_READ, EVENT_ALLOW_WRITE, EVENT_DENY_READ, EVENT_DENY_WRITE,
    EVENT_PATH_TRUNCATED,
};

use crate::{
    encoding::{decode_path, decode_string},
    protocol::EventRecord,
};

pub fn decode(bytes: &[u8]) -> Result<EventRecord> {
    if bytes.len() != size_of::<DenyEvent>() {
        bail!(
            "invalid deny event size: {} (expected {})",
            bytes.len(),
            size_of::<DenyEvent>()
        );
    }

    // SAFETY: exact size checked above; DenyEvent contains only integer fields
    // and arrays, and read_unaligned does not assume ring-buffer alignment.
    let event = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<DenyEvent>()) };
    let operation = match event.event_type {
        EVENT_DENY_READ | EVENT_ALLOW_READ => "read",
        EVENT_DENY_WRITE | EVENT_ALLOW_WRITE => "write",
        other => bail!("unknown deny event type {other}"),
    }
    .to_string();

    Ok(EventRecord {
        pid: event.pid,
        ppid: event.ppid,
        uid: event.uid,
        operation,
        comm: decode_string(&event.comm),
        path: decode_path(&event.path),
        script: decode_path(&event.script),
        allowed: event.event_type == EVENT_ALLOW_READ || event.event_type == EVENT_ALLOW_WRITE,
        path_truncated: event.flags & EVENT_PATH_TRUNCATED != 0,
        hook: hook_name(event.hook).to_string(),
        device: event.file.device,
        inode: event.file.inode,
        boot_id: boot_id().to_string(),
        observed_unix_ns: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .min(u64::MAX as u128) as u64,
        timestamp_ns: event.timestamp,
        ancestor: None,
    })
}

fn boot_id() -> &'static str {
    static BOOT: OnceLock<String> = OnceLock::new();
    BOOT.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap_or_else(|_| "unknown".into())
            .trim()
            .to_string()
    })
}

fn hook_name(hook: u8) -> &'static str {
    [
        "file_open",
        "file_permission",
        "file_ioctl",
        "file_receive",
        "mmap_file",
        "file_mprotect",
        "file_truncate",
        "inode_create",
        "inode_mkdir",
        "inode_unlink",
        "inode_rmdir",
        "inode_symlink",
        "inode_mknod",
        "inode_setattr",
        "inode_setxattr",
        "inode_removexattr",
        "inode_set_acl",
        "inode_remove_acl",
        "inode_link",
        "inode_rename",
    ]
    .get(hook as usize)
    .copied()
    .unwrap_or("unknown")
}

pub struct History {
    limit: usize,
    records: VecDeque<EventRecord>,
}

impl History {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            records: VecDeque::new(),
        }
    }

    pub fn resize(&mut self, limit: usize) {
        self.limit = limit;
        while self.records.len() > limit {
            self.records.pop_front();
        }
    }

    pub fn push(&mut self, record: EventRecord) {
        if record.allowed {
            tracing::info!(uid = record.uid, pid = record.pid, operation = %record.operation, path = ?record.path, script = ?record.script, "ALLOW");
        } else {
            tracing::warn!(uid = record.uid, pid = record.pid, ppid = record.ppid,
            comm = ?record.comm, operation = %record.operation, script = ?record.path,
            path = ?record.path, executable = ?record.script, hook = %record.hook,
            ancestor = ?record.ancestor, timestamp_ns = record.timestamp_ns, "DENY");
        }

        if self.records.len() == self.limit {
            self.records.pop_front();
        }

        if self.limit != 0 {
            self.records.push_back(record);
        }
    }

    pub fn restore(&mut self, records: Vec<EventRecord>) {
        self.records = records
            .into_iter()
            .rev()
            .take(self.limit)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
    }

    pub fn recent(&self, last: usize, path: Option<&Path>, uid: u32) -> Vec<EventRecord> {
        let mut records: Vec<_> = self
            .records
            .iter()
            .rev()
            .filter(|record| {
                (uid == 0 || record.uid == uid) && path.is_none_or(|path| path == record.path)
            })
            .take(last.min(self.limit))
            .cloned()
            .collect();

        records.reverse();

        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_wrong_event_size() {
        assert!(decode(&[0; 3]).is_err());
    }

    #[test]
    fn decodes_unaligned_events_and_rejects_unknown_operations() {
        let mut bytes = vec![0; size_of::<DenyEvent>() + 1];
        let record = &mut bytes[1..];
        record[..4].copy_from_slice(&42u32.to_ne_bytes());
        record[std::mem::offset_of!(DenyEvent, event_type)] = EVENT_DENY_WRITE;
        let comm = std::mem::offset_of!(DenyEvent, comm);
        record[comm..comm + 3].copy_from_slice(b"cat");
        let path = std::mem::offset_of!(DenyEvent, path);
        record[path..path + 8].copy_from_slice(b"/bin/cat");
        let event = decode(record).unwrap();
        assert_eq!(event.pid, 42);
        assert_eq!(event.comm, "cat");
        assert_eq!(event.operation, "write");
        assert_eq!(event.path, Path::new("/bin/cat"));
        record[std::mem::offset_of!(DenyEvent, event_type)] = 99;
        assert!(decode(record).is_err());
    }

    #[test]
    fn bounds_history_and_filters_before_limit() {
        let mut history = History::new(3);
        for pid in 1..=4 {
            history.push(EventRecord {
                pid,
                ppid: 0,
                uid: pid % 2,
                operation: "read".into(),
                comm: "cat".into(),
                path: "/bin/cat".into(),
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
            });
        }
        assert_eq!(
            history
                .recent(99, None, 0)
                .iter()
                .map(|e| e.pid)
                .collect::<Vec<_>>(),
            [2, 3, 4]
        );
        assert_eq!(history.recent(1, None, 1)[0].pid, 3);
        assert!(
            history
                .recent(9, Some(Path::new("/no-match")), 0)
                .is_empty()
        );
        history.resize(1);
        assert_eq!(history.recent(9, None, 0)[0].pid, 4);
    }
}

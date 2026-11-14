use std::{collections::VecDeque, mem::size_of, path::Path};

use anyhow::{Result, bail};
use dotwall_common::{DenyEvent, EVENT_DENY_READ, EVENT_DENY_WRITE};

use crate::{process, protocol::EventRecord};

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
        EVENT_DENY_READ => "read",
        EVENT_DENY_WRITE => "write",
        other => bail!("unknown deny event type {other}"),
    }
    .to_string();
    Ok(EventRecord {
        pid: event.pid,
        ppid: event.ppid,
        uid: event.uid,
        operation,
        comm: process::decode_string(&event.comm),
        path: process::decode_path(&event.path),
        timestamp_ns: event.timestamp,
        ancestor: None,
    })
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
        tracing::warn!(uid = record.uid, pid = record.pid, ppid = record.ppid,
            comm = ?record.comm, operation = %record.operation, script = ?record.path,
            ancestor = ?record.ancestor, timestamp_ns = record.timestamp_ns, "DENY");
        if self.records.len() == self.limit {
            self.records.pop_front();
        }
        if self.limit != 0 {
            self.records.push_back(record);
        }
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

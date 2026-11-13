//! Bounded ring draining and best-effort audit/history delivery.

use std::{
    fs,
    sync::{Arc, Mutex, RwLock},
};

use anyhow::Result;
use aya::maps::{MapData, RingBuf};
use tokio::{
    io::unix::{AsyncFd, AsyncFdReadyMutGuard},
    sync::watch,
    task::JoinHandle,
};

use crate::{
    audit::{AuditLog, AuditNetlink},
    config::Config,
    events::{self, History},
    policy::Registrations,
    process,
    protocol::EventRecord,
};

const MAX_EVENTS_PER_BATCH: usize = 256;

pub(super) struct AuditSink {
    log: Option<AuditLog>,
    netlink: Option<AuditNetlink>,
}

impl AuditSink {
    pub(super) fn open(config: &Config, history: &Mutex<History>) -> Result<Self> {
        let mut log = config
            .daemon
            .audit_log
            .as_ref()
            .map(|path| AuditLog::open(path))
            .transpose()?;

        if let Some(log) = &mut log {
            history
                .lock()
                .unwrap()
                .restore(log.tail(config.daemon.event_history)?);
        }

        let netlink = config.daemon.auditd.then(AuditNetlink::open).transpose()?;

        Ok(Self { log, netlink })
    }

    fn publish(&mut self, records: Vec<EventRecord>, history: &Mutex<History>) {
        if let Some(log) = &mut self.log
            && let Err(error) = log.append(&records)
        {
            tracing::error!(%error, "audit file write failed; retaining events in memory and tracing output");
        }

        for record in records {
            if let Some(audit) = &mut self.netlink
                && let Err(error) = audit.send(&record)
            {
                tracing::warn!(%error, "auditd delivery failed");
            }
            history.lock().unwrap().push(record);
        }
    }
}

fn drain_events(ready: &mut AsyncFdReadyMutGuard<'_, RingBuf<MapData>>) -> Vec<EventRecord> {
    let mut records = Vec::new();

    for _ in 0..MAX_EVENTS_PER_BATCH {
        let Some(item) = ready.get_inner_mut().next() else {
            // Do not clear readiness when we merely hit the batch limit: the
            // remaining ring records must trigger another batch immediately.
            ready.clear_ready();
            break;
        };

        match events::decode(&item) {
            Ok(record) => records.push(record),
            Err(error) => tracing::warn!(%error, "ignored malformed deny event"),
        }
    }

    records
}

fn enrich_events(records: Vec<EventRecord>, trust: &Registrations) -> Vec<EventRecord> {
    records
        .into_iter()
        .map(|mut record| {
            record.ancestor = process::registered_ancestor(record.ppid, record.uid, trust)
                .map(|entry| entry.path);
            if record.script.as_os_str().is_empty() {
                record.script =
                    fs::read_link(format!("/proc/{}/exe", record.pid)).unwrap_or_default();
            }
            record
        })
        .collect()
}

pub(super) fn spawn_events(
    ring: RingBuf<MapData>,
    history: Arc<Mutex<History>>,
    attribution: Arc<RwLock<Registrations>>,
    mut audit: AuditSink,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let mut ring = AsyncFd::new(ring)?;

        loop {
            let mut ready = tokio::select! {
                _ = shutdown.changed() => break,
                ready = ring.readable_mut() => ready?,
            };
            let records = drain_events(&mut ready);
            drop(ready);
            let history = history.clone();
            // Capture one attribution snapshot per batch before blocking work.
            let trust = attribution.read().unwrap().clone();
            audit = tokio::task::spawn_blocking(move || {
                let records = enrich_events(records, &trust);
                audit.publish(records, &history);
                audit
            })
            .await?;
        }

        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(script: &str) -> EventRecord {
        EventRecord {
            pid: std::process::id(),
            ppid: 0,
            uid: 1000,
            operation: "read".into(),
            comm: "test".into(),
            path: "/secret".into(),
            script: script.into(),
            allowed: false,
            path_truncated: false,
            hook: "file_open".into(),
            device: 1,
            inode: 2,
            boot_id: "test".into(),
            observed_unix_ns: 0,
            timestamp_ns: 1,
            ancestor: None,
        }
    }

    #[test]
    fn enrichment_preserves_kernel_script_identity_and_falls_back_only_when_empty() {
        let records = enrich_events(
            vec![record("/kernel/script"), record("")],
            &Registrations::new(),
        );
        assert_eq!(records[0].script, std::path::Path::new("/kernel/script"));
        assert_eq!(
            records[1].script,
            fs::read_link(format!("/proc/{}/exe", std::process::id())).unwrap()
        );
        assert!(records.iter().all(|record| record.ancestor.is_none()));
    }

    #[test]
    fn optional_audit_destinations_do_not_prevent_history_delivery() {
        let history = Mutex::new(History::new(2));
        let mut audit = AuditSink {
            log: None,
            netlink: None,
        };
        audit.publish(vec![record("/kernel/script")], &history);
        let records = history.lock().unwrap().recent(2, None, 0);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].script, std::path::Path::new("/kernel/script"));
    }
}

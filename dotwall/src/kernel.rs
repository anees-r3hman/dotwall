mod btf;

use std::{
    borrow::BorrowMut,
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use aya::{
    Btf, Ebpf, EbpfLoader, Pod,
    maps::{Array, HashMap, Map, MapData, PerCpuArray, RingBuf},
    programs::{Lsm, TracePoint},
};
use dotwall_common::{
    POLICY_LOG_ACCESS, PathAnchor, PathKey, PathRuleKey, PolicyState, ProcessIdentity, TrustEntry,
    TrustKey,
};

use crate::{
    identity::{path_key, version},
    policy::{Maps, Snapshot},
    process, tracefs,
};

pub struct Kernel {
    ebpf: Ebpf,
    _logger: Option<aya_log::EbpfLogger>,
}
pub struct BpfMaps {
    trust: HashMap<MapData, TrustKey, TrustEntry>,
    paths: HashMap<MapData, PathKey, u8>,
    anchors: HashMap<MapData, PathKey, PathAnchor>,
    rules: HashMap<MapData, PathRuleKey, u8>,
    interpreters: HashMap<MapData, PathKey, dotwall_common::FileVersion>,
    epochs: HashMap<MapData, PathKey, u64>,
    processes: HashMap<MapData, u32, ProcessIdentity>,
    state: Array<MapData, PolicyState>,
    dropped: PerCpuArray<MapData, u64>,
    generation: u64,
    revocations: Revocations,
}

fn take_map(ebpf: &mut Ebpf, name: &str) -> Result<Map> {
    ebpf.take_map(name)
        .with_context(|| format!("eBPF object is missing map {name}; rebuild the object"))
}

fn clear<T: BorrowMut<MapData>, K: Pod, V: Pod>(map: &mut HashMap<T, K, V>) -> Result<()> {
    let keys: Vec<_> = map.keys().collect::<std::result::Result<_, _>>()?;

    for key in keys {
        map.remove(&key)?;
    }

    Ok(())
}

impl Kernel {
    pub fn load(path: &Path) -> Result<(Self, BpfMaps, RingBuf<MapData>)> {
        tracefs::validate_kernel_layout().context("kernel tracepoint layout validation failed")?;

        let bytes = fs::read(path)
            .with_context(|| format!("failed to read eBPF object {}", path.display()))?;

        let limit = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };

        // SAFETY: initialized rlimit and the Linux setrlimit syscall.
        if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) } != 0 {
            tracing::debug!(error = %std::io::Error::last_os_error(), "could not raise memlock limit");
        }

        let btrfs_btf = btf::with_btrfs_module()?;
        let mut loader = EbpfLoader::new();
        if let Some(btf) = &btrfs_btf {
            loader.btf(Some(btf));
        }
        let mut ebpf = loader
            .load(&bytes)
            .context("failed to load eBPF object (check BPF privileges and kernel BTF)")?;

        let logger = if ebpf.map("AYA_LOGS").is_some() {
            Some(aya_log::EbpfLogger::init(&mut ebpf)?)
        } else {
            None
        };

        let maps = BpfMaps {
            trust: HashMap::try_from(take_map(&mut ebpf, "trust_db")?)?,
            paths: HashMap::try_from(take_map(&mut ebpf, "path_cache")?)?,
            anchors: HashMap::try_from(take_map(&mut ebpf, "path_anchors")?)?,
            rules: HashMap::try_from(take_map(&mut ebpf, "path_rules")?)?,
            interpreters: HashMap::try_from(take_map(&mut ebpf, "interpreters")?)?,
            epochs: HashMap::try_from(take_map(&mut ebpf, "file_epochs")?)?,
            processes: HashMap::try_from(take_map(&mut ebpf, "pid_to_script")?)?,
            state: Array::try_from(take_map(&mut ebpf, "policy_state")?)?,
            dropped: PerCpuArray::try_from(take_map(&mut ebpf, "dropped_events")?)?,
            generation: 0,
            revocations: Revocations::default(),
        };

        let events = RingBuf::try_from(take_map(&mut ebpf, "deny_events")?)?;

        Ok((
            Self {
                ebpf,
                _logger: logger,
            },
            maps,
            events,
        ))
    }

    pub fn attach(&mut self) -> Result<()> {
        for (name, event) in [
            ("trace_fork", "sched_process_fork"),
            ("trace_exit", "sched_process_exit"),
        ] {
            let program: &mut TracePoint = self
                .ebpf
                .program_mut(name)
                .with_context(|| format!("missing eBPF program {name}"))?
                .try_into()?;
            program.load()?;
            program.attach("sched", event)?;
        }

        let btf = Btf::from_sys_fs().context("kernel BTF unavailable")?;

        // Install script identity hooks before file enforcement.
        for (name, hook) in [
            ("dotwall_bprm_check", "bprm_check_security"),
            ("dotwall_bprm_committed", "bprm_committed_creds"),
            ("dotwall_file_open", "file_open"),
            ("dotwall_file_permission", "file_permission"),
            ("dotwall_file_ioctl", "file_ioctl"),
            ("dotwall_file_receive", "file_receive"),
            ("dotwall_mmap_file", "mmap_file"),
            ("dotwall_file_mprotect", "file_mprotect"),
            ("dotwall_file_truncate", "file_truncate"),
            ("dotwall_inode_create", "inode_create"),
            ("dotwall_inode_mkdir", "inode_mkdir"),
            ("dotwall_inode_unlink", "inode_unlink"),
            ("dotwall_inode_rmdir", "inode_rmdir"),
            ("dotwall_inode_symlink", "inode_symlink"),
            ("dotwall_inode_mknod", "inode_mknod"),
            ("dotwall_inode_setattr", "inode_setattr"),
            ("dotwall_inode_setxattr", "inode_setxattr"),
            ("dotwall_inode_removexattr", "inode_removexattr"),
            ("dotwall_inode_set_acl", "inode_set_acl"),
            ("dotwall_inode_remove_acl", "inode_remove_acl"),
            ("dotwall_inode_link", "inode_link"),
            ("dotwall_inode_rename", "inode_rename"),
            ("dotwall_inode_post_setattr", "inode_post_setattr"),
            ("dotwall_inode_post_setxattr", "inode_post_setxattr"),
            ("dotwall_inode_post_removexattr", "inode_post_removexattr"),
            ("dotwall_inode_post_set_acl", "inode_post_set_acl"),
            ("dotwall_inode_post_remove_acl", "inode_post_remove_acl"),
            ("dotwall_inode_free", "inode_free_security"),
        ] {
            let program: &mut Lsm = self
                .ebpf
                .program_mut(name)
                .with_context(|| format!("missing eBPF program {name}; rebuild the object"))?
                .try_into()?;
            program
                .load(hook, &btf)
                .with_context(|| format!("failed to verify LSM {hook}"))?;
            program
                .attach()
                .with_context(|| format!("failed to attach LSM {hook}"))?;
        }
        Ok(())
    }
}

/// File-wide revocation tombstones, keyed by inode rather than registration UID.
/// Zeroed kernel epochs must survive reinstalling the same snapshot, including
/// rollback. A fresh explicit registration/reload epoch can authorize the file.
#[derive(Default)]
struct Revocations {
    epochs: BTreeMap<PathKey, u64>,
}

impl Revocations {
    fn retain_registered(&mut self, current: &[(TrustKey, TrustEntry)], next: &Snapshot) {
        self.epochs.retain(|id, _| {
            current.iter().any(|(key, _)| key.file == *id)
                || next.entries.keys().any(|key| key.file == *id)
        });
    }

    fn record(&mut self, file: PathKey, epoch: u64) {
        self.epochs.insert(file, epoch);
    }

    fn effective_epoch(&self, file: &PathKey, epoch: u64) -> u64 {
        if self.epochs.get(file) == Some(&epoch) {
            0
        } else {
            epoch
        }
    }
}

impl Maps for BpfMaps {
    /// Gate non-root decisions before touching policy maps. The generation also
    /// rejects in-flight decisions spanning an update; readiness is published
    /// only after complete population. Errors after gating leave readiness off
    /// until policy::apply restores a complete snapshot (or stays fail-closed).
    fn replace(&mut self, snapshot: &Snapshot) -> Result<()> {
        self.generation = self.generation.wrapping_add(1);
        self.state.set(
            0,
            PolicyState {
                generation: self.generation,
                ready: 0,
                flags: 0,
            },
            0,
        )?;
        let current: Vec<_> = self.trust.iter().collect::<std::result::Result<_, _>>()?;
        self.revocations.retain_registered(&current, snapshot);
        for (key, entry) in current {
            if self.epochs.get(&key.file, 0).is_ok_and(|epoch| epoch == 0) {
                self.revocations.record(key.file, entry.epoch);
            }
        }
        // Only policy maps are cleared. Process identities and loss counters
        // survive rescans/replacements; their epochs are validated on lookup.
        clear(&mut self.trust)?;
        clear(&mut self.paths)?;
        clear(&mut self.rules)?;
        clear(&mut self.anchors)?;
        clear(&mut self.interpreters)?;
        clear(&mut self.epochs)?;
        for (key, value) in &snapshot.entries {
            self.trust.insert(key, value, 0)?;
            self.epochs.insert(
                key.file,
                self.revocations.effective_epoch(&key.file, value.epoch),
                0,
            )?;
        }
        for ((device, inode), value) in &snapshot.paths {
            self.paths.insert(
                PathKey {
                    device: *device,
                    inode: *inode,
                },
                value,
                0,
            )?;
        }
        for (key, value) in &snapshot.rules {
            self.rules.insert(key, value, 0)?;
        }
        for (key, value) in &snapshot.anchors {
            self.anchors.insert(key, value, 0)?;
        }
        for (key, value) in &snapshot.interpreters {
            self.interpreters.insert(key, value, 0)?;
        }
        self.state.set(
            0,
            PolicyState {
                generation: self.generation,
                ready: 1,
                flags: if snapshot.log_access {
                    POLICY_LOG_ACCESS
                } else {
                    0
                },
            },
            0,
        )?;
        Ok(())
    }

    fn tracked_path(&self, pid: u32) -> Result<Option<PathBuf>> {
        let record = match self.processes.get(&pid, 0) {
            Ok(record) => record,
            Err(aya::maps::MapError::KeyNotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let metadata = fs::metadata(format!("/proc/{pid}/exe"))?;
        if path_key(&metadata) != record.executable
            || self.interpreters.get(&record.executable, 0).ok() != Some(version(&metadata))
            || process::start_ticks(pid)? != process::ns_to_ticks(record.start_time)?
        {
            return Ok(None);
        }
        let status_uid = process::real_uid(pid)?;
        let key = TrustKey {
            file: record.script,
            uid: status_uid,
            _pad: 0,
        };
        if let Ok(entry) = self.trust.get(&key, 0)
            && entry.epoch == record.epoch
            && entry.version == record.version
            && self.epochs.get(&key.file, 0)? == record.epoch
        {
            return Ok(Some(process::decode_path(&entry.path)));
        }
        Ok(None)
    }

    fn dropped_events(&self) -> Result<u64> {
        Ok(self.dropped.get(&0, 0)?.iter().copied().sum())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(epoch: u64) -> TrustEntry {
        TrustEntry {
            uid: 1000,
            access: dotwall_common::ACCESS_READ,
            path: [0; dotwall_common::MAX_PATH_LEN],
            entry_type: dotwall_common::TYPE_SCRIPT,
            _pad: [0; 7],
            version: dotwall_common::FileVersion::default(),
            hash: [0; dotwall_common::HASH_LEN],
            epoch,
        }
    }

    #[test]
    fn revocations_survive_rescan_and_old_snapshot_rollback() {
        let file = PathKey {
            device: 1,
            inode: 2,
        };
        let key = TrustKey {
            file,
            uid: 1000,
            _pad: 0,
        };
        let old = Snapshot {
            entries: BTreeMap::from([(key, entry(10))]),
            ..Snapshot::default()
        };
        let mut revocations = Revocations::default();
        revocations.record(file, 10);
        revocations.retain_registered(&[(key, entry(10))], &old);
        assert_eq!(revocations.effective_epoch(&file, 10), 0);
        assert_eq!(revocations.effective_epoch(&file, 11), 11);
        // Installing a new epoch does not erase the old tombstone: rollback
        // must still refuse the formerly revoked grant.
        revocations.retain_registered(&[(key, entry(11))], &old);
        assert_eq!(revocations.effective_epoch(&file, 10), 0);
    }

    #[test]
    fn revocations_are_pruned_only_when_absent_from_both_snapshots() {
        let current_file = PathKey {
            device: 1,
            inode: 1,
        };
        let next_file = PathKey {
            device: 1,
            inode: 2,
        };
        let removed_file = PathKey {
            device: 1,
            inode: 3,
        };
        let key = |file| TrustKey {
            file,
            uid: 1000,
            _pad: 0,
        };
        let mut revocations = Revocations::default();
        for file in [current_file, next_file, removed_file] {
            revocations.record(file, 10);
        }
        let next = Snapshot {
            entries: BTreeMap::from([(key(next_file), entry(10))]),
            ..Snapshot::default()
        };
        revocations.retain_registered(&[(key(current_file), entry(10))], &next);
        assert_eq!(revocations.effective_epoch(&current_file, 10), 0);
        assert_eq!(revocations.effective_epoch(&next_file, 10), 0);
        assert_eq!(revocations.effective_epoch(&removed_file, 10), 10);
        revocations.retain_registered(&[], &Snapshot::default());
        assert!(revocations.epochs.is_empty());
    }
}

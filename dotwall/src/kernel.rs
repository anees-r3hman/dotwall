mod btf;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use aya::{
    Btf, Ebpf, EbpfLoader, Pod,
    maps::{HashMap, Map, MapData, MapError, PerCpuArray, RingBuf},
    programs::{Lsm, TracePoint},
};
use dotwall_common::{
    AliasKey, FileEpochs, MAX_INODES, POLICY_LOG_ACCESS, PathAnchor, PathKey, PathRuleKey,
    PolicyState, ProcessIdentity, RevocationKey, SlotKey, TrustEntry, TrustKey,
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
    /// The published generation selects one of two slots in each policy map.
    trust: HashMap<MapData, SlotKey<TrustKey>, TrustEntry>,
    paths: HashMap<MapData, SlotKey<PathKey>, u8>,
    anchors: HashMap<MapData, SlotKey<PathKey>, PathAnchor>,
    rules: HashMap<MapData, SlotKey<PathRuleKey>, u8>,
    interpreters: HashMap<MapData, SlotKey<PathKey>, dotwall_common::FileVersion>,
    epochs: HashMap<MapData, PathKey, FileEpochs>,
    policy_epochs: [BTreeMap<PathKey, u64>; 2],
    processes: HashMap<MapData, u32, ProcessIdentity>,
    state: HashMap<MapData, u32, PolicyState>,
    dropped: PerCpuArray<MapData, u64>,
    active: PolicyState,
    previous: Option<PolicyState>,
    revocations: HashMap<MapData, RevocationKey, u8>,
    aliases: HashMap<MapData, AliasKey, u8>,
    alias_policies: [Option<AliasPolicy>; 2],
}

struct AliasPolicy {
    rules: BTreeMap<PathRuleKey, u8>,
    anchors: BTreeMap<PathKey, PathAnchor>,
}

fn take_map(ebpf: &mut Ebpf, name: &str) -> Result<Map> {
    ebpf.take_map(name)
        .with_context(|| format!("eBPF object is missing map {name}; rebuild the object"))
}

fn remove_if_present<K: Pod, V: Pod>(map: &mut HashMap<MapData, K, V>, key: &K) -> Result<()> {
    match map.remove(key) {
        Err(MapError::SyscallError(error))
            if error.io_error.raw_os_error() == Some(libc::ENOENT) =>
        {
            Ok(())
        }
        result => Ok(result?),
    }
}

fn build_slot<'a, K: Pod, V: Pod>(
    map: &mut HashMap<MapData, SlotKey<K>, V>,
    slot: usize,
    entries: impl Iterator<Item = (K, &'a V)>,
) -> Result<()>
where
    SlotKey<K>: Pod,
{
    let keys = map
        .keys()
        .filter(|key| key.as_ref().ok().is_none_or(|key| key.slot == slot as u64))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    // Only userspace inserts into these maps, but inode cleanup may remove a
    // key during iteration or before the delete syscall.
    for key in keys {
        remove_if_present(map, &key)?;
    }
    for (key, value) in entries {
        map.insert(SlotKey::new(key, slot), value, 0)?;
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
            paths: HashMap::try_from(take_map(&mut ebpf, "path_seeds")?)?,
            anchors: HashMap::try_from(take_map(&mut ebpf, "path_anchors")?)?,
            rules: HashMap::try_from(take_map(&mut ebpf, "path_rules")?)?,
            interpreters: HashMap::try_from(take_map(&mut ebpf, "interpreters")?)?,
            epochs: HashMap::try_from(take_map(&mut ebpf, "file_epochs")?)?,
            policy_epochs: Default::default(),
            processes: HashMap::try_from(take_map(&mut ebpf, "pid_to_script")?)?,
            state: HashMap::try_from(take_map(&mut ebpf, "policy_state")?)?,
            dropped: PerCpuArray::try_from(take_map(&mut ebpf, "dropped_events")?)?,
            active: PolicyState::default(),
            previous: None,
            revocations: HashMap::try_from(take_map(&mut ebpf, "revocations")?)?,
            aliases: HashMap::try_from(take_map(&mut ebpf, "path_aliases")?)?,
            alias_policies: [None, None],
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

impl BpfMaps {
    fn next_generation(&self) -> Result<u64> {
        self.active
            .generation
            .checked_add(1)
            .context("policy generation exhausted")
    }

    fn prune_aliases(&mut self) -> Result<()> {
        // Concurrent inode cleanup can make iteration revisit earlier keys.
        // Limit the work per replacement; keys from old rules are ignored.
        let generation = self.active.alias_generation;
        let keys = self
            .aliases
            .keys()
            .take(2 * MAX_INODES)
            .filter(|key| {
                key.as_ref()
                    .ok()
                    .is_none_or(|key| key.generation != generation)
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for key in keys {
            remove_if_present(&mut self.aliases, &key)?;
        }
        Ok(())
    }

    fn prepare_epochs(&mut self, next: &BTreeMap<PathKey, u64>) -> Result<()> {
        let active = &self.policy_epochs[self.active.slot()];
        let keys = self
            .epochs
            .keys()
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for file in keys {
            if !active.contains_key(&file) && !next.contains_key(&file) {
                self.epochs.remove(&file)?;
            }
        }

        let keys = self
            .revocations
            .keys()
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for key in keys {
            if active.get(&key.file) != Some(&key.epoch) && next.get(&key.file) != Some(&key.epoch)
            {
                self.revocations.remove(&key)?;
            }
        }

        // Hooks only set existing tombstones. Never reset an epoch that was
        // revoked by the kernel, even if it is also in the staged policy.
        for (&file, &epoch) in next {
            let key = RevocationKey { file, epoch };
            match self.revocations.get(&key, 0) {
                Ok(_) => (),
                Err(MapError::KeyNotFound) => self.revocations.insert(key, 0, 0)?,
                Err(error) => return Err(error.into()),
            }
        }
        // Replace each inode's pair atomically so the active epoch remains
        // discoverable throughout the build, including failed replacements.
        let mut tracked = BTreeMap::<_, FileEpochs>::new();
        for (&file, &epoch) in active {
            tracked.entry(file).or_default().active = epoch;
        }
        for (&file, &epoch) in next {
            tracked.entry(file).or_default().staged = epoch;
        }
        for (file, epochs) in tracked {
            if !self
                .epochs
                .get(&file, 0)
                .is_ok_and(|current| current == epochs)
            {
                self.epochs.insert(file, epochs, 0)?;
            }
        }
        Ok(())
    }
}

impl Maps for BpfMaps {
    /// Install a new policy generation. The new maps are built into the set
    /// the committed generation is not using, so readers keep enforcing the
    /// active, complete policy until the single state update commits the new
    /// generation; access is never denied during the build. Errors before
    /// the commit leave the active policy in place.
    fn replace(&mut self, snapshot: &Snapshot) -> Result<()> {
        let generation = self.next_generation()?;
        let slot = (generation % 2) as usize;
        let same_rules = self.alias_policies[self.active.slot()]
            .as_ref()
            .is_some_and(|policy| {
                policy.rules == snapshot.rules && policy.anchors == snapshot.anchors
            });
        let next = PolicyState {
            generation,
            alias_generation: if same_rules {
                self.active.alias_generation
            } else {
                generation
            },
            previous_alias_generation: self.active.alias_generation,
            flags: if snapshot.log_access {
                POLICY_LOG_ACCESS
            } else {
                0
            },
            _pad: 0,
        };
        self.previous = None;
        let epochs = snapshot
            .entries
            .iter()
            .map(|(key, entry)| (key.file, entry.epoch))
            .collect();
        self.prepare_epochs(&epochs)?;
        self.prune_aliases()?;
        // Build the new generation into the set the active generation is not
        // using; the active maps are untouched while readers enforce under
        // the previous generation. Only policy maps are rewritten. Process
        // identities and loss counters survive rescans/replacements; their
        // epochs are validated on lookup.
        build_slot(
            &mut self.trust,
            slot,
            snapshot.entries.iter().map(|(&key, value)| (key, value)),
        )?;
        build_slot(
            &mut self.paths,
            slot,
            snapshot
                .paths
                .iter()
                .map(|(&(device, inode), value)| (PathKey { device, inode }, value)),
        )?;
        build_slot(
            &mut self.rules,
            slot,
            snapshot.rules.iter().map(|(&key, value)| (key, value)),
        )?;
        build_slot(
            &mut self.anchors,
            slot,
            snapshot.anchors.iter().map(|(&key, value)| (key, value)),
        )?;
        build_slot(
            &mut self.interpreters,
            slot,
            snapshot
                .interpreters
                .iter()
                .map(|(&key, value)| (key, value)),
        )?;
        // Commit atomically: the state update is the single point where the
        // new generation becomes visible to readers.
        self.state.insert(0, next, 0)?;
        self.policy_epochs[slot] = epochs;
        self.alias_policies[slot] = Some(AliasPolicy {
            rules: snapshot.rules.clone(),
            anchors: snapshot.anchors.clone(),
        });
        self.previous = (self.active.generation != 0).then_some(self.active);
        self.active = next;
        Ok(())
    }

    fn restore(&mut self, _: &Snapshot) -> Result<()> {
        let mut previous = self.previous.context("no previous policy to restore")?;
        // Switching back still publishes a fresh generation for in-flight
        // readers. The old slot and its live revocations remain available.
        previous.generation = self.next_generation()?;
        previous.previous_alias_generation = self.active.alias_generation;
        self.state.insert(0, previous, 0)?;
        self.active = previous;
        self.previous = None;
        Ok(())
    }

    fn tracked_path(&self, pid: u32) -> Result<Option<PathBuf>> {
        let slot = self.active.slot();
        let record = match self.processes.get(&pid, 0) {
            Ok(record) => record,
            Err(aya::maps::MapError::KeyNotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let metadata = fs::metadata(format!("/proc/{pid}/exe"))?;
        if path_key(&metadata) != record.executable
            || self
                .interpreters
                .get(&SlotKey::new(record.executable, slot), 0)
                .ok()
                != Some(version(&metadata))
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
        if let Ok(entry) = self.trust.get(&SlotKey::new(key, slot), 0)
            && entry.epoch == record.epoch
            && entry.version == record.version
            && self.revocations.get(
                &RevocationKey {
                    file: key.file,
                    epoch: record.epoch,
                },
                0,
            )? == 0
        {
            return Ok(Some(process::decode_path(&entry.path)));
        }
        Ok(None)
    }

    fn dropped_events(&self) -> Result<u64> {
        Ok(self.dropped.get(&0, 0)?.iter().copied().sum())
    }
}

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use aya::{
    Btf, Ebpf, EbpfLoader,
    maps::{HashMap, Map, MapData, MapError, RingBuf},
    programs::{Lsm, TracePoint},
};
use dotwall_common::{MAX_PATH_LEN, PathKey, TrustEntry};

use crate::{
    policy::{self, FileId, Maps},
    process,
    protocol::Registration,
    tracefs,
};

pub struct Kernel {
    // Keep all programs and their links alive until shutdown. Nothing is pinned.
    ebpf: Ebpf,
    _logger: Option<aya_log::EbpfLogger>,
}

pub struct BpfMaps {
    trust: HashMap<MapData, [u8; MAX_PATH_LEN], TrustEntry>,
    paths: HashMap<MapData, PathKey, u8>,
    processes: HashMap<MapData, u32, [u8; MAX_PATH_LEN]>,
}

fn take_map(ebpf: &mut Ebpf, name: &str) -> Result<Map> {
    ebpf.take_map(name)
        .with_context(|| format!("eBPF object is missing map {name}"))
}

impl Kernel {
    pub fn load(path: &Path) -> Result<(Self, BpfMaps, RingBuf<MapData>)> {
        tracefs::validate_kernel_layout().context("kernel tracepoint layout validation failed")?;
        let bytes = fs::read(path)
            .with_context(|| format!("failed to read eBPF object {}", path.display()))?;
        // Old kernels account BPF memory against RLIMIT_MEMLOCK. Failure is not
        // fatal on modern kernels with cgroup-based accounting.
        let limit = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        // SAFETY: limit points to an initialized rlimit structure.
        if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) } != 0 {
            tracing::debug!(error = %std::io::Error::last_os_error(), "could not raise memlock limit");
        }
        let mut ebpf = EbpfLoader::new()
            .set_max_entries("trust_db", policy::MAX_TRUST_ENTRIES as u32)
            .set_max_entries("path_cache", policy::MAX_PATH_ENTRIES as u32)
            .load(&bytes)
            .context("failed to load eBPF object (check BPF privileges and kernel BTF)")?;
        let logger = if ebpf.map("AYA_LOGS").is_some() {
            Some(
                aya_log::EbpfLogger::init(&mut ebpf)
                    .context("failed to initialize eBPF logging")?,
            )
        } else {
            None
        };
        let maps = BpfMaps {
            trust: HashMap::try_from(take_map(&mut ebpf, "trust_db")?)?,
            paths: HashMap::try_from(take_map(&mut ebpf, "path_cache")?)?,
            processes: HashMap::try_from(take_map(&mut ebpf, "pid_to_script")?)?,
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

    /// Called only after the complete policy and daemon identity are populated.
    pub fn attach(&mut self) -> Result<()> {
        for (name, event) in [
            ("trace_exec", "sched_process_exec"),
            ("trace_fork", "sched_process_fork"),
            ("trace_exit", "sched_process_exit"),
        ] {
            let program: &mut TracePoint = self
                .ebpf
                .program_mut(name)
                .with_context(|| format!("missing eBPF program {name}"))?
                .try_into()?;
            program
                .load()
                .with_context(|| format!("failed to load {name}"))?;
            program
                .attach("sched", event)
                .with_context(|| format!("failed to attach sched:{event}"))?;
        }
        let btf = Btf::from_sys_fs().context("kernel BTF is unavailable")?;
        for (name, hook) in [
            ("dotwall_file_open", "file_open"),
            ("dotwall_file_ioctl", "file_ioctl"),
        ] {
            let program: &mut Lsm = self
                .ebpf
                .program_mut(name)
                .with_context(|| format!("missing eBPF program {name}"))?
                .try_into()?;
            program
                .load(hook, &btf)
                .with_context(|| format!("failed to load LSM {hook}"))?;
            program.attach().with_context(|| {
                format!("failed to attach LSM {hook}; ensure bpf is in /sys/kernel/security/lsm")
            })?;
        }
        Ok(())
    }
}

impl BpfMaps {
    pub fn seed_daemon(&mut self, path: &Path) -> Result<()> {
        self.processes
            .insert(std::process::id(), policy::path_bytes(path)?, 0)?;
        Ok(())
    }
}

fn remove_result(result: std::result::Result<(), MapError>) -> Result<()> {
    match result {
        Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
        Err(MapError::SyscallError(error))
            if error.io_error.raw_os_error() == Some(libc::ENOENT) =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

impl Maps for BpfMaps {
    fn put_trust(&mut self, registration: &Registration) -> Result<()> {
        self.trust.insert(
            policy::path_bytes(&registration.path)?,
            policy::trust_entry(registration)?,
            0,
        )?;
        Ok(())
    }

    fn remove_trust(&mut self, path: &Path) -> Result<()> {
        remove_result(self.trust.remove(&policy::path_bytes(path)?))
    }

    fn put_path(&mut self, (device, inode): FileId, classification: u8) -> Result<()> {
        self.paths
            .insert(PathKey { device, inode }, classification, 0)?;
        Ok(())
    }

    fn remove_path(&mut self, (device, inode): FileId) -> Result<()> {
        remove_result(self.paths.remove(&PathKey { device, inode }))
    }

    fn tracked_path(&self, pid: u32) -> Result<Option<PathBuf>> {
        match self.processes.get(&pid, 0) {
            Ok(path) => Ok(Some(process::decode_path(&path))),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

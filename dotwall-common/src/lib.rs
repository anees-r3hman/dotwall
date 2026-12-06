#![no_std]

pub const ACCESS_READ: u32 = 1;
pub const ACCESS_CONFIG: u32 = 2;
pub const ACCESS_BOTH: u32 = 3;

pub const TYPE_BINARY: u8 = 0;
pub const TYPE_SCRIPT: u8 = 1;

pub const PATH_NOT_PROTECTED: u8 = 0;
pub const PATH_CREDENTIAL: u8 = 1;
pub const PATH_CONFIG: u8 = 2;

pub const EVENT_DENY_READ: u8 = 0;
pub const EVENT_DENY_WRITE: u8 = 1;
pub const EVENT_ALLOW_READ: u8 = 2;
pub const EVENT_ALLOW_WRITE: u8 = 3;
pub const EVENT_PATH_TRUNCATED: u8 = 1;
pub const PATH_ERROR: u8 = 3;
pub const MAX_ANCESTRY: usize = 64;
pub const MAX_PATH_RULES: usize = 2048;
pub const MAX_INODES: usize = 65536;
pub const MAX_REGISTRATIONS: usize = 2048;
pub const POLICY_LOG_ACCESS: u32 = 1;
/// This prefix contains a credential root. Structural mutations of the prefix
/// itself require credential-write permission; ordinary config descendants do not.
pub const RULE_ANCESTOR: u8 = 4;
pub const MAY_EXEC: u32 = 1;
pub const MAY_WRITE: u32 = 2;
pub const MAY_READ: u32 = 4;
pub const MAY_APPEND: u32 = 8;

/// Shared permission semantics, exercised in userspace tests as well as BPF.
pub const fn required_access(kind: u8, mask: u32) -> u32 {
    let writing = mask & (MAY_WRITE | MAY_APPEND) != 0;

    match kind {
        PATH_CREDENTIAL if writing => ACCESS_BOTH,
        PATH_CREDENTIAL => ACCESS_READ,
        PATH_CONFIG if writing => ACCESS_CONFIG,
        _ => 0,
    }
}

/// File access mode flags (from linux/fcntl.h).
pub const O_ACCMODE: u32 = 0x0003;
pub const O_RDONLY: u32 = 0x0000;
pub const O_WRONLY: u32 = 0x0001;
pub const O_RDWR: u32 = 0x0002;

pub const MAX_PATH_LEN: usize = 256;
pub const MAX_COMM_LEN: usize = 16;
pub const HASH_LEN: usize = 32;

/// Byte offset and size of the `filename` `__data_loc` descriptor in the
/// `sched_process_exec` tracepoint record.  Userspace validates this against
/// tracefs at startup.
pub const EXEC_FILENAME_OFFSET: usize = 8;
pub const EXEC_FILENAME_SIZE: usize = 4;

/// Byte offset and size of `group_dead` in the v6.16+ `sched_process_exit`
/// tracepoint record.  Userspace validates these against tracefs at startup.
pub const EXIT_GROUP_DEAD_OFFSET: usize = 32;
pub const EXIT_GROUP_DEAD_SIZE: usize = 1;

/// Byte offset and size of `child_pid` in the v6.16+ `sched_process_fork`
/// tracepoint record.  Userspace validates these against tracefs at startup.
pub const FORK_CHILD_PID_OFFSET: usize = 20;
pub const FORK_CHILD_PID_SIZE: usize = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustEntry {
    pub uid: u32,
    pub access: u32,
    pub path: [u8; MAX_PATH_LEN],
    pub entry_type: u8,
    pub _pad: [u8; 7],
    pub version: FileVersion,
    pub hash: [u8; HASH_LEN],
    pub epoch: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileVersion {
    pub size: u64,
    pub mtime_sec: i64,
    pub ctime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_nsec: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrustKey {
    pub file: PathKey,
    pub uid: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PathRuleKey {
    pub anchor: PathKey,
    /// NUL-padded, relative prefix from an immutable directory anchor.
    pub path: [u8; MAX_PATH_LEN],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathAnchor {
    pub path: [u8; MAX_PATH_LEN],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessIdentity {
    pub script: PathKey,
    pub executable: PathKey,
    pub version: FileVersion,
    pub start_time: u64,
    pub epoch: u64,
    pub path: [u8; MAX_PATH_LEN],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PolicyState {
    pub generation: u64,
    pub alias_generation: u64,
    pub previous_alias_generation: u64,
    pub flags: u32,
    pub _pad: u32,
}

impl PolicyState {
    #[inline(always)]
    pub const fn slot(&self) -> usize {
        (self.generation % 2) as usize
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SlotKey<K> {
    pub key: K,
    pub slot: u64,
}

impl<K> SlotKey<K> {
    #[inline(always)]
    pub const fn new(key: K, slot: usize) -> Self {
        Self {
            key,
            slot: slot as u64,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AliasKey {
    pub file: PathKey,
    pub generation: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RevocationKey {
    pub file: PathKey,
    pub epoch: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct FileEpochs {
    pub active: u64,
    pub staged: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FdKey {
    pub tgid: u32,
    pub fd: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FdInfo {
    pub path: [u8; MAX_PATH_LEN],
    pub access_level: u32,
    /// The TGID of the original opener.  Used to detect fd inheritance:
    /// if the current process differs from the original opener, the fd
    /// was inherited (via fork or SCM_RIGHTS).
    pub opener_tgid: u32,
    /// Reserved for future use (e.g. open count, close timestamp).
    pub _reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DenyEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub event_type: u8,
    /// Explicit padding to ensure deterministic layout.
    /// Prevents uninitialized memory leaks in the ring buffer.
    pub flags: u8,
    pub hook: u8,
    pub _pad: u8,
    pub timestamp: u64,
    pub comm: [u8; MAX_COMM_LEN],
    pub path: [u8; MAX_PATH_LEN],
    pub script: [u8; MAX_PATH_LEN],
    pub file: PathKey,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathKey {
    pub device: u64,
    pub inode: u64,
}

// These types are used as BPF map keys/values by the userspace daemon.
#[cfg(feature = "aya")]
unsafe impl aya::Pod for TrustEntry {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for FdKey {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for FdInfo {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for DenyEvent {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for PathKey {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for FileVersion {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for TrustKey {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for PathRuleKey {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for PathAnchor {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for ProcessIdentity {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for PolicyState {}
// These three key types are eight-byte aligned and have no trailing padding.
#[cfg(feature = "aya")]
unsafe impl aya::Pod for SlotKey<PathKey> {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for SlotKey<PathRuleKey> {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for SlotKey<TrustKey> {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for AliasKey {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for RevocationKey {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for FileEpochs {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_matrix() {
        assert_eq!(required_access(PATH_CREDENTIAL, MAY_READ), ACCESS_READ);
        assert_eq!(required_access(PATH_CREDENTIAL, MAY_WRITE), ACCESS_BOTH);
        assert_eq!(required_access(PATH_CONFIG, MAY_READ), 0);
        assert_eq!(required_access(PATH_CONFIG, MAY_WRITE), ACCESS_CONFIG);
        assert_eq!(
            required_access(PATH_CONFIG, MAY_READ | MAY_WRITE),
            ACCESS_CONFIG
        );
        assert_eq!(ACCESS_READ & ACCESS_BOTH, ACCESS_READ);
        assert_ne!(
            ACCESS_READ & required_access(PATH_CREDENTIAL, MAY_WRITE),
            ACCESS_BOTH
        );
    }
}

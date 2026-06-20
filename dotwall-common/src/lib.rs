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

/// File access mode flags (from linux/fcntl.h).
pub const O_ACCMODE: u32 = 0x0003;
pub const O_RDONLY: u32 = 0x0000;
pub const O_WRONLY: u32 = 0x0001;
pub const O_RDWR: u32 = 0x0002;

pub const MAX_PATH_LEN: usize = 256;
pub const MAX_COMM_LEN: usize = 16;
pub const HASH_LEN: usize = 32;

#[repr(C)]
pub struct TrustEntry {
    pub uid: u32,
    pub access: u32,
    pub path: [u8; MAX_PATH_LEN],
    pub entry_type: u8,
    pub hash: [u8; HASH_LEN],
}

#[repr(C)]
pub struct FdKey {
    pub tgid: u32,
    pub fd: u32,
}

#[repr(C)]
pub struct FdInfo {
    pub path: [u8; MAX_PATH_LEN],
    pub access_level: u32,
}

#[repr(C)]
pub struct DenyEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub event_type: u8,
    /// Explicit padding to ensure deterministic layout.
    /// Prevents uninitialized memory leaks in the ring buffer.
    pub _pad: [u8; 3],
    pub timestamp: u64,
    pub comm: [u8; MAX_COMM_LEN],
    pub path: [u8; MAX_PATH_LEN],
}

#[repr(C)]
pub struct PathKey {
    pub device: u64,
    pub inode: u64,
}

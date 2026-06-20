#![no_std]
#![no_main]

mod co_re;

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_kernel_str_bytes,
    },
    macros::{lsm, map, tracepoint},
    maps::{HashMap, LruHashMap, RingBuf},
    programs::LsmContext,
};
use co_re::{file, task_struct};
use dotwall_common::{
    DenyEvent, PathKey, TrustEntry, ACCESS_CONFIG, ACCESS_READ, EVENT_DENY_READ,
    EVENT_DENY_WRITE, MAX_COMM_LEN, MAX_PATH_LEN, O_ACCMODE, O_RDONLY, O_WRONLY,
    PATH_CONFIG, PATH_CREDENTIAL, PATH_NOT_PROTECTED,
};

/// Linux EACCES error code, used to deny file access from LSM hooks.
const EACCES: i32 = 13;

extern "C" {
    /// Returns a pointer to the current `task_struct` (BPF helper #35).
    fn bpf_get_current_task() -> u64;
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // eBPF verifier allows bounded loops; if we panic, the kernel will
    // terminate execution at its BPF instruction limit.
    loop {}
}

// --- Helpers ---

/// Extract the TGID (userspace PID) from the value returned by
/// `bpf_get_current_pid_tgid()`.
///
/// Layout: `(tgid << 32) | tid`
///   - Upper 32 bits = TGID (process group leader, i.e. userspace "PID")
///   - Lower 32 bits = TID (kernel thread ID)
#[inline(always)]
fn tgid_from_pid_tgid(pid_tgid: u64) -> u32 {
    (pid_tgid >> 32) as u32
}

/// Extract the UID from the value returned by `bpf_get_current_uid_gid()`.
///
/// Layout: `(gid << 32) | uid`
#[inline(always)]
fn uid_from_uid_gid(uid_gid: u64) -> u32 {
    (uid_gid & 0xFFFF_FFFF) as u32
}

// --- BPF Maps ---

/// Trust database: maps a canonical script path to its trust entry.
/// Key: [u8; MAX_PATH_LEN] — full path of the trusted binary/script.
#[map(name = "trust_db")]
pub static TRUST_DB: HashMap<[u8; MAX_PATH_LEN], TrustEntry> =
    HashMap::<[u8; MAX_PATH_LEN], TrustEntry>::with_max_entries(2048, 0);

/// Tracks which script each PID last exec'd (LRU evicts stale PIDs).
/// Key: tgid (PID), Value: path of the executable.
#[map(name = "pid_to_script")]
pub static PID_TO_SCRIPT: LruHashMap<u32, [u8; MAX_PATH_LEN]> =
    LruHashMap::<u32, [u8; MAX_PATH_LEN]>::with_max_entries(8192, 0);

/// Ring buffer for deny events consumed by the userspace daemon.
/// Lossy by design — if full, new events are silently dropped.
#[map(name = "deny_events")]
pub static DENY_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

/// Cache mapping (device, inode) -> path classification.
/// Populated by userspace; LRU eviction means protected entries may
/// temporarily fall back to PATH_NOT_PROTECTED (fail-open) under pressure.
#[map(name = "path_cache")]
pub static PATH_CACHE: LruHashMap<PathKey, u8> =
    LruHashMap::<PathKey, u8>::with_max_entries(8192, 0);

// --- Event Emission ---

/// Emit a deny event into the ring buffer.
///
/// Accepts pre-computed `tgid` and `uid` to avoid redundant BPF helper calls
/// in the hot path.  `path` should be the script path for audit context.
/// When the script path is genuinely unknown (e.g. PID_TO_SCRIPT miss) a
/// zeroed buffer is used with the understanding that audit value is reduced.
fn emit_deny_event(tgid: u32, uid: u32, path: &[u8; MAX_PATH_LEN], event_type: u8) {
    let comm = match bpf_get_current_comm() {
        Ok(c) => c,
        Err(_) => [0u8; MAX_COMM_LEN],
    };

    // SAFETY: bpf_get_current_task returns a raw pointer to the current
    // task_struct.  CO-RE reads are guarded by null + field-existence checks.
    let ppid = unsafe {
        let task_ptr = bpf_get_current_task();
        if task_ptr != 0 {
            let task = task_struct::new(task_ptr as *const _);
            task.parent_tgid().unwrap_or(0)
        } else {
            0
        }
    };

    let event = DenyEvent {
        pid: tgid,
        ppid,
        uid,
        event_type,
        _pad: [0u8; 3],
        // SAFETY: bpf_ktime_get_ns is always available in BPF programs.
        timestamp: unsafe { bpf_ktime_get_ns() },
        comm,
        path: *path,
    };

    // Ring buffer drops events when full — intentional lossy design.
    if let Some(mut entry) = DENY_EVENTS.reserve::<DenyEvent>(0) {
        entry.write(event);
        entry.submit(0);
    }
}

// --- eBPF Programs ---

/// LSM hook intercepting `file_open`.
///
/// Returns 0 (allow) or -EACCES (deny).
#[lsm]
pub fn dotwall_file_open(ctx: LsmContext) -> i32 {
    // SAFETY: arg(0) is `struct file *`, arg(1) is the return value from any
    // prior LSM module on this hook.  If a previous LSM already denied the
    // open, we respect that decision and don't override it.
    let file_ptr: *const u8 = unsafe { ctx.arg(0) };
    let prior_ret: i32 = unsafe { ctx.arg(1) };
    if prior_ret != 0 {
        return prior_ret;
    }
    if file_ptr.is_null() {
        return 0;
    }

    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = tgid_from_pid_tgid(pid_tgid);
    let current_uid = uid_from_uid_gid(bpf_get_current_uid_gid());

    // Step 1: Read file open flags to determine read vs write
    let f = co_re::file::new(file_ptr as *const _);
    let f_flags = unsafe { f.f_flags() }.unwrap_or(0);
    let is_write = (f_flags & O_ACCMODE) != O_RDONLY;

    // Step 2: Extract inode + device from the file using CO-RE
    let (dev, ino) = unsafe { f.file_id() }.unwrap_or((0, 0));
    if dev == 0 && ino == 0 {
        return 0; // Can't identify file — fail-open
    }

    // Step 3: Check path_cache for classification
    let path_key = PathKey { device: dev, inode: ino };
    // SAFETY: PATH_CACHE.get returns a reference to map memory.  The value
    // is a plain u8 so there is no aliasing concern.
    let path_type = unsafe {
        match PATH_CACHE.get(&path_key) {
            Some(t) => *t,
            None => {
                // Cache miss — not yet classified by userspace.
                // Fail-open until userspace populates the cache.
                PATH_NOT_PROTECTED
            }
        }
    };

    if path_type == PATH_NOT_PROTECTED {
        return 0;
    }

    // Step 4: Determine required access for this open operation
    //
    // Per design doc Section 6.2:
    //   Credential paths: read AND write require explicit registration
    //   Config paths: write-only protected (reads always allowed)
    let (required_access, event_type) = match path_type {
        PATH_CREDENTIAL => {
            if is_write {
                (ACCESS_READ, EVENT_DENY_WRITE)
            } else {
                (ACCESS_READ, EVENT_DENY_READ)
            }
        }
        PATH_CONFIG => {
            if is_write {
                (ACCESS_CONFIG, EVENT_DENY_WRITE)
            } else {
                // Reads on config paths are always allowed
                return 0;
            }
        }
        _ => return 0,
    };

    // Step 5: Get the calling process's trust entry
    // SAFETY: PID_TO_SCRIPT and TRUST_DB lookups return references to
    // BPF map memory; we copy the small path/entry out immediately.
    let script_path = unsafe {
        match PID_TO_SCRIPT.get(&tgid) {
            Some(p) => p,
            None => {
                // No script known for this PID — deny with zeroed path.
                let empty = [0u8; MAX_PATH_LEN];
                emit_deny_event(tgid, current_uid, &empty, event_type);
                return -EACCES;
            }
        }
    };

    let trust_entry = unsafe {
        match TRUST_DB.get(script_path) {
            Some(e) => e,
            None => {
                // Script path is known but not in the trust DB.
                emit_deny_event(tgid, current_uid, script_path, event_type);
                return -EACCES;
            }
        }
    };

    // Step 5b: Verify the current UID matches the trust entry owner.
    if trust_entry.uid != current_uid {
        emit_deny_event(tgid, current_uid, script_path, event_type);
        return -EACCES;
    }

    // Step 6: Check access based on required permission
    if trust_entry.access & required_access == 0 {
        emit_deny_event(tgid, current_uid, script_path, event_type);
        return -EACCES;
    }

    0
}

/// LSM hook intercepting `file_ioctl`.
///
/// Prevents ioctl-based bypasses of file access controls.  Any ioctl
/// on a protected file requires the same trust level as a read operation.
/// Returns 0 (allow) or -EACCES (deny).
#[lsm]
pub fn dotwall_file_ioctl(ctx: LsmContext) -> i32 {
    // SAFETY: arg(0)=file, arg(1)=cmd, arg(2)=arg, arg(3)=retval.
    let file_ptr: *const u8 = unsafe { ctx.arg(0) };
    let prior_ret: i32 = unsafe { ctx.arg(3) };
    if prior_ret != 0 {
        return prior_ret;
    }
    if file_ptr.is_null() {
        return 0;
    }

    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = tgid_from_pid_tgid(pid_tgid);
    let current_uid = uid_from_uid_gid(bpf_get_current_uid_gid());

    // Extract inode + device from the file using CO-RE
    let f = co_re::file::new(file_ptr as *const _);
    let (dev, ino) = unsafe { f.file_id() }.unwrap_or((0, 0));
    if dev == 0 && ino == 0 {
        return 0;
    }

    // Check path_cache for classification
    let path_key = PathKey { device: dev, inode: ino };
    let path_type = unsafe {
        match PATH_CACHE.get(&path_key) {
            Some(t) => *t,
            None => PATH_NOT_PROTECTED,
        }
    };

    if path_type == PATH_NOT_PROTECTED {
        return 0;
    }

    // Protected file — require trust.  Use EVENT_DENY_READ since ioctl
    // on a protected file is an unauthorized access attempt regardless
    // of the specific ioctl command.
    let script_path = unsafe {
        match PID_TO_SCRIPT.get(&tgid) {
            Some(p) => p,
            None => {
                let empty = [0u8; MAX_PATH_LEN];
                emit_deny_event(tgid, current_uid, &empty, EVENT_DENY_READ);
                return -EACCES;
            }
        }
    };

    let trust_entry = unsafe {
        match TRUST_DB.get(script_path) {
            Some(e) => e,
            None => {
                emit_deny_event(tgid, current_uid, script_path, EVENT_DENY_READ);
                return -EACCES;
            }
        }
    };

    if trust_entry.uid != current_uid {
        emit_deny_event(tgid, current_uid, script_path, EVENT_DENY_READ);
        return -EACCES;
    }

    // Config paths: ioctl only allowed if trust includes config access
    // Credential paths: ioctl allowed if trust includes read access
    let allowed = match path_type {
        PATH_CREDENTIAL => trust_entry.access & ACCESS_READ != 0,
        PATH_CONFIG => trust_entry.access & ACCESS_CONFIG != 0,
        _ => false,
    };

    if !allowed {
        emit_deny_event(tgid, current_uid, script_path, EVENT_DENY_READ);
        return -EACCES;
    }

    0
}

/// Tracepoint on `sched_process_exec` to track which binary each PID runs.
///
/// The filename is stored in `PID_TO_SCRIPT` so the LSM hook can look up
/// the trust entry for the currently-executing binary.
#[tracepoint(name = "sched_process_exec", category = "sched")]
pub fn trace_exec(ctx: aya_ebpf::programs::TracePointContext) -> i32 {
    let tgid = tgid_from_pid_tgid(bpf_get_current_pid_tgid());

    // The sched_process_exec tracepoint uses __data_loc encoding for the
    // filename field at offset 8:
    //   bits [31:16] = offset from start of tracepoint data
    //   bits [15: 0] = length (including NUL)
    // SAFETY: read_at reads from the raw tracepoint data; offset 8 is
    // within the fixed-size header (pid + old_pid + __data_loc = 12 bytes).
    let data_loc: u32 = unsafe { ctx.read_at(8).unwrap_or(0) };
    let str_off = (data_loc >> 16) as usize;

    if str_off == 0 {
        return 0;
    }

    // SAFETY: as_ptr() returns the base of the tracepoint data region.
    // Adding str_off stays within the per-event data because __data_loc
    // encodes an offset validated by the kernel.
    let base = ctx.as_ptr() as *const u8;
    if base.is_null() {
        return 0;
    }
    let filename_ptr = unsafe { base.add(str_off) };

    let mut filename = [0u8; MAX_PATH_LEN];
    // SAFETY: bpf_probe_read_kernel_str_bytes reads from kernel memory at
    // the tracepoint-reported offset into the per-event data.
    unsafe {
        if bpf_probe_read_kernel_str_bytes(filename_ptr, &mut filename).is_err() {
            return 0;
        }
    }

    let _ = PID_TO_SCRIPT.insert(&tgid, &filename, 0);

    0
}

/// Tracepoint on `sched_process_exit` to clean up PID tracking.
///
/// When a process exits, its entry in PID_TO_SCRIPT is proactively removed
/// to prevent stale entries from lingering until LRU eviction.  This avoids
/// a window where a recycled PID could inherit a stale trust association.
#[tracepoint(name = "sched_process_exit", category = "sched")]
pub fn trace_exit(_ctx: aya_ebpf::programs::TracePointContext) -> i32 {
    let tgid = tgid_from_pid_tgid(bpf_get_current_pid_tgid());
    let _ = PID_TO_SCRIPT.remove(&tgid);
    0
}

/// Tracepoint on `sched_process_fork` to prevent child trust inheritance.
///
/// Per design doc Section 9.3, children of a registered process do not
/// automatically inherit trust.  This tracepoint ensures the child's
/// PID_TO_SCRIPT entry is cleared so that the LSM hook will deny access
/// until the userspace daemon explicitly resolves and approves the
/// parent chain.
///
/// Tracepoint format (after common header):
///   offset  8: __data_loc child_comm
///   offset 12: int child_pid
///   offset 16: int child_tgid
///   offset 20: int parent_pid
///   offset 24: int parent_tgid
#[tracepoint(name = "sched_process_fork", category = "sched")]
pub fn trace_fork(ctx: aya_ebpf::programs::TracePointContext) -> i32 {
    // SAFETY: read_at reads raw tracepoint data.  child_tgid is at fixed
    // offset 16 (8 bytes common header + 8 bytes child_comm + 4 bytes
    // child_pid = offset 16).
    let child_tgid: u32 = unsafe { ctx.read_at(16).unwrap_or(0) };

    if child_tgid == 0 {
        return 0;
    }

    // Clear any stale entry — the child has not exec'd yet, so it should
    // not inherit the parent's script association.
    let _ = PID_TO_SCRIPT.remove(&child_tgid);
    0
}

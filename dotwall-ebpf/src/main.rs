#![no_std]
#![no_main]

mod co_re;

use aya_ebpf::{
    cty::{c_long, c_void},
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
        bpf_loop, bpf_probe_read_kernel_str_bytes,
    },
    macros::{lsm, map, tracepoint},
    maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf},
    programs::{LsmContext, TracePointContext},
};
use co_re::{bindings::*, file_dentry, file_id, file_version};
use dotwall_common::*;

const EACCES: i32 = -13;

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";

#[inline(always)]
fn argument<T>(ctx: &LsmContext, index: usize) -> *mut T {
    unsafe { ctx.arg::<*const T>(index) as *mut T }
}

#[map(name = "trust_db")]
static TRUST_DB: HashMap<TrustKey, TrustEntry> =
    HashMap::with_max_entries(MAX_REGISTRATIONS as u32, 0);
#[map(name = "path_rules")]
static PATH_RULES: HashMap<PathRuleKey, u8> = HashMap::with_max_entries(MAX_PATH_RULES as u32, 0);
#[map(name = "path_anchors")]
static PATH_ANCHORS: HashMap<PathKey, PathAnchor> =
    HashMap::with_max_entries(MAX_PATH_RULES as u32, 0);
// Positive alias identities only. Never LRU: eviction must not expose hardlinks.
#[map(name = "path_cache")]
static PATH_CACHE: HashMap<PathKey, u8> = HashMap::with_max_entries(MAX_INODES as u32, 0);
#[map(name = "interpreters")]
static INTERPRETERS: HashMap<PathKey, FileVersion> = HashMap::with_max_entries(256, 0);
#[map(name = "file_epochs")]
static FILE_EPOCHS: HashMap<PathKey, u64> = HashMap::with_max_entries(MAX_REGISTRATIONS as u32, 0);
#[map(name = "pid_to_script")]
static PID_TO_SCRIPT: LruHashMap<u32, ProcessIdentity> = LruHashMap::with_max_entries(8192, 0);
#[map(name = "pending_exec")]
static PENDING_EXEC: LruHashMap<u64, ProcessIdentity> = LruHashMap::with_max_entries(8192, 0);
static EMPTY_PROCESS: ProcessIdentity = ProcessIdentity {
    script: PathKey {
        device: 0,
        inode: 0,
    },
    executable: PathKey {
        device: 0,
        inode: 0,
    },
    version: FileVersion {
        size: 0,
        mtime_sec: 0,
        ctime_sec: 0,
        mtime_nsec: 0,
        ctime_nsec: 0,
    },
    start_time: 0,
    epoch: 0,
    path: [0; MAX_PATH_LEN],
};
#[map(name = "policy_state")]
static POLICY: Array<PolicyState> = Array::with_max_entries(1, 0);
#[map(name = "deny_events")]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 22, 0);
#[map(name = "dropped_events")]
static DROPPED: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[repr(C)]
struct Node {
    id: PathKey,
    name: [u8; MAX_PATH_LEN],
}
#[repr(C)]
struct Scratch {
    nodes: [Node; MAX_ANCESTRY],
    query: PathRuleKey,
    target: [u8; MAX_PATH_LEN],
    flags: u8,
    // Lets the verifier bound variable destination offsets independently from
    // variable copy lengths. Runtime copies are still limited to target[0..256].
    _tail: [u8; MAX_PATH_LEN],
}
#[map(name = "scratch")]
static SCRATCH: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(1, 0);

// bpf_loop requires a stack-resident context. Keep only traversal state here;
// the large pathname buffers remain in the per-CPU scratch map. Raw pointers
// retain the verifier's map-value provenance across synchronous callbacks.
#[repr(C)]
struct WalkContext {
    scratch: *mut Scratch,
    dentry: *mut dentry,
    kind: u8,
    writing: bool,
    ancestor_write: bool,
    error: bool,
    finished: bool,
}

#[repr(C)]
struct PrefixContext {
    scratch: *mut Scratch,
    depth: usize,
    used: usize,
    kind: u8,
    writing: bool,
    ancestor_write: bool,
    error: bool,
}

#[repr(C)]
struct AuditContext {
    scratch: *mut Scratch,
    depth: usize,
    pos: usize,
    error: bool,
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// Zero a 256-byte buffer without lowering to the compiler's byte-wise
/// `memset`. The verifier explores every iteration of that byte loop for every
/// state and burns through its 1M-instruction budget; 32 u64 stores keep the
/// work bounded.
///
/// The caller must provide exclusive write access to an 8-byte-aligned buffer.
#[inline(always)]
unsafe fn zero_aligned(buf: *mut [u8; MAX_PATH_LEN]) {
    let words = buf.cast::<u64>();
    for index in 0..MAX_PATH_LEN / size_of::<u64>() {
        // SAFETY: index is within the caller's aligned, writable buffer.
        // Volatile keeps LLVM from converting these writes to memset.
        unsafe { words.add(index).write_volatile(0) };
    }
}

#[inline(always)]
fn uid() -> u32 {
    bpf_get_current_uid_gid() as u32
}

#[inline(always)]
fn pid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

#[inline(always)]
fn stronger(old: u8, new: u8) -> u8 {
    if old == PATH_CREDENTIAL || new == PATH_CREDENTIAL {
        PATH_CREDENTIAL
    } else if old == PATH_CONFIG || new == PATH_CONFIG {
        PATH_CONFIG
    } else {
        PATH_NOT_PROTECTED
    }
}

// Callback indices and context scalars must be checked locally: the verifier
// does not infer their bounds from bpf_loop's iteration count. Return only 0
// (continue) or 1 (stop), and propagate enforcement errors through the context.
#[inline(never)]
unsafe extern "C" fn prefix_step(step: u64, context: *mut c_void) -> c_long {
    // SAFETY: walk_step passes an initialized stack context to a synchronous
    // helper; its scratch pointer is a reborrow of the live scratch-map value.
    let context = unsafe { &mut *context.cast::<PrefixContext>() };
    let step = step as usize;
    let depth = context.depth;
    if step >= MAX_ANCESTRY || depth >= MAX_ANCESTRY {
        context.error = true;
        return 1;
    }
    if step >= depth {
        return 1;
    }

    let index = depth - step - 1;
    let mut used = context.used;
    if index >= MAX_ANCESTRY || used >= MAX_PATH_LEN {
        context.error = true;
        return 1;
    }

    let scratch = unsafe { &mut *context.scratch };
    if step > 0 {
        if used >= MAX_PATH_LEN - 1 {
            return 1;
        }

        scratch.query.path[used] = b'/';
        used += 1;
    }

    let remaining = MAX_PATH_LEN - used;
    let copied = unsafe {
        aya_ebpf::helpers::r#gen::bpf_probe_read_kernel_str(
            scratch.query.path.as_mut_ptr().add(used).cast(),
            remaining as u32,
            scratch.nodes[index].name.as_ptr().cast(),
        )
    };
    if copied <= 0 {
        context.error = true;
        return 1;
    }
    if copied as usize >= remaining {
        return 1;
    }

    context.used = (used + copied as usize - 1).min(MAX_PATH_LEN - 1);
    // Retain every component-boundary lookup, not just the full target path:
    // a protected directory must also classify newly created descendants.
    if let Some(class) = unsafe { PATH_RULES.get(&scratch.query) } {
        if context.writing && step + 1 == depth && class & RULE_ANCESTOR != 0 {
            context.ancestor_write = true;
        }

        context.kind = stronger(context.kind, class & 3);
    }

    0
}

#[inline(never)]
unsafe extern "C" fn audit_step(step: u64, context: *mut c_void) -> c_long {
    // SAFETY: walk_step lends the initialized stack context and scratch-map
    // value exclusively for the duration of this synchronous helper call.
    let context = unsafe { &mut *context.cast::<AuditContext>() };
    let step = step as usize;
    let depth = context.depth;
    if step >= MAX_ANCESTRY || depth >= MAX_ANCESTRY {
        context.error = true;
        return 1;
    }
    if step >= depth {
        return 1;
    }

    let index = depth - step - 1;
    let mut pos = context.pos;
    if index >= MAX_ANCESTRY || pos >= MAX_PATH_LEN {
        context.error = true;
        return 1;
    }

    let scratch = unsafe { &mut *context.scratch };
    if pos < MAX_PATH_LEN - 1 {
        scratch.target[pos] = b'/';
        pos += 1;
    }

    if pos >= MAX_PATH_LEN - 1 {
        scratch.flags |= EVENT_PATH_TRUNCATED;
        return 1;
    }

    let remaining = MAX_PATH_LEN - pos;
    let copied = unsafe {
        aya_ebpf::helpers::r#gen::bpf_probe_read_kernel_str(
            scratch.target.as_mut_ptr().add(pos).cast(),
            remaining as u32,
            scratch.nodes[index].name.as_ptr().cast(),
        )
    };
    // Audit component failures truncate the pathname; unlike failed rule
    // copies or canonical-anchor reads, they do not change enforcement.
    if copied <= 0 || copied as usize >= remaining {
        scratch.flags |= EVENT_PATH_TRUNCATED;
        return 1;
    }

    context.pos = (pos + copied as usize - 1).min(MAX_PATH_LEN - 1);
    0
}

#[inline(never)]
unsafe extern "C" fn walk_step(depth: u64, context: *mut c_void) -> c_long {
    // SAFETY: classify owns this initialized stack context and the scratch-map
    // value until bpf_loop completes. Kernel pointers are read only via shims.
    let context = unsafe { &mut *context.cast::<WalkContext>() };
    let depth = depth as usize;
    let dentry = context.dentry;
    if depth >= MAX_ANCESTRY || dentry.is_null() {
        context.error = true;
        return 1;
    }

    let scratch = unsafe { &mut *context.scratch };
    let node = &mut scratch.nodes[depth];
    let inode = unsafe { shim_dentry_d_inode(dentry) };
    node.id = if inode.is_null() {
        // A create/link destination can be a negative dentry. Its parents
        // still need to be checked against the path rules.
        PathKey::default()
    } else if let Some(id) = co_re::inode_id(inode) {
        id
    } else {
        context.error = true;
        return 1;
    };
    // SAFETY: Node is aligned by its PathKey, which precedes name.
    unsafe { zero_aligned(&raw mut node.name) };
    let length = unsafe { shim_dentry_name_len(dentry) } as usize;
    if length >= MAX_PATH_LEN {
        context.error = true;
        return 1;
    }

    let name = unsafe { shim_dentry_name(dentry) };
    if name.is_null() || unsafe { bpf_probe_read_kernel_str_bytes(name, &mut node.name) }.is_err() {
        context.error = true;
        return 1;
    }

    if let Some(anchor) = unsafe { PATH_ANCHORS.get(&node.id) } {
        scratch.query.anchor = node.id;
        // SAFETY: The fixed-size path follows an aligned PathKey.
        unsafe { zero_aligned(&raw mut scratch.query.path) };
        let mut prefix = PrefixContext {
            scratch,
            depth,
            used: 0,
            kind: context.kind,
            writing: context.writing,
            ancestor_write: context.ancestor_write,
            error: false,
        };
        let result = unsafe {
            bpf_loop(
                depth as u32,
                prefix_step as *const () as *mut c_void,
                core::ptr::from_mut(&mut prefix).cast(),
                0,
            )
        };
        if result < 0 || prefix.error {
            context.error = true;
            return 1;
        }

        context.kind = prefix.kind;
        context.ancestor_write = prefix.ancestor_write;

        // The anchor's canonical prefix also gives audit records a pathname
        // on mounted filesystems. Enforcement itself remains inode-relative.
        // SAFETY: The target follows the aligned, fixed-size query.
        unsafe { zero_aligned(&raw mut scratch.target) };
        let copied = unsafe {
            aya_ebpf::helpers::r#gen::bpf_probe_read_kernel_str(
                scratch.target.as_mut_ptr().cast(),
                MAX_PATH_LEN as u32,
                anchor.path.as_ptr().cast(),
            )
        };
        if copied <= 0 {
            context.error = true;
            return 1;
        }

        let mut pos = (copied as usize - 1).min(MAX_PATH_LEN - 1);
        if pos > 0 && scratch.target[pos - 1] == b'/' {
            pos -= 1;
        }

        let mut audit = AuditContext {
            scratch,
            depth,
            pos,
            error: false,
        };
        let result = unsafe {
            bpf_loop(
                depth as u32,
                audit_step as *const () as *mut c_void,
                core::ptr::from_mut(&mut audit).cast(),
                0,
            )
        };
        if result < 0 || audit.error {
            context.error = true;
            return 1;
        }
    }

    let parent = unsafe { shim_dentry_d_parent(dentry) };
    if parent == dentry {
        context.finished = true;
        return 1;
    }

    context.dentry = parent;
    0
}

/// Walk VFS dentries, not user-supplied strings. At each immutable anchor, test
/// every descendant prefix. New files/directories and replacement root inodes
/// therefore need no asynchronous classification. Mount aliases share inodes.
#[inline(never)]
fn classify(dentry: *mut dentry, scratch: &mut Scratch, writing: bool) -> u8 {
    // SAFETY: The target follows the aligned, fixed-size query.
    unsafe { zero_aligned(&raw mut scratch.target) };
    scratch.flags = 0;

    let initial = if dentry.is_null() {
        None
    } else {
        unsafe { co_re::inode_id(shim_dentry_d_inode(dentry)) }
    };

    let kind = initial
        .and_then(|id| unsafe { PATH_CACHE.get(&id).copied() })
        .unwrap_or(PATH_NOT_PROTECTED);
    let mut context = WalkContext {
        scratch,
        dentry,
        kind,
        writing,
        ancestor_write: false,
        error: false,
        finished: false,
    };
    // Synchronous helper callbacks avoid the verifier's path explosion from
    // ordinary nested loops without reducing the ancestry/protection limits.
    let result = unsafe {
        bpf_loop(
            MAX_ANCESTRY as u32,
            walk_step as *const () as *mut c_void,
            core::ptr::from_mut(&mut context).cast(),
            0,
        )
    };
    if result < 0 || context.error || !context.finished {
        return PATH_ERROR;
    }

    let kind = context.kind;
    if kind != PATH_NOT_PROTECTED {
        if let Some(id) = initial {
            if PATH_CACHE.insert(&id, &kind, 0).is_err() {
                return PATH_ERROR;
            }
        }
    }

    if scratch.target[0] == 0 && kind != PATH_NOT_PROTECTED {
        scratch.flags |= EVENT_PATH_TRUNCATED;
    }

    if context.ancestor_write {
        PATH_CREDENTIAL
    } else {
        kind
    }
}

/// Every write/metadata mutation invalidates active script grants before the
/// operation can proceed. A new explicit registration/reload is needed afterward.
#[inline(always)]
fn revoke(id: Option<PathKey>) {
    if let Some(id) = id {
        if unsafe { FILE_EPOCHS.get(&id) }.is_some() {
            let _ = FILE_EPOCHS.insert(&id, &0, 0);
        }
    }
}

#[inline(never)]
fn permitted(required: u32) -> bool {
    let task = co_re::current_task();
    let executable = co_re::executable(task);
    let Some(id) = file_id(executable) else {
        return false;
    };

    let Some(version) = file_version(executable) else {
        return false;
    };

    if let Some(expected) = unsafe { INTERPRETERS.get(&id) } {
        if version != *expected {
            return false;
        }

        let Some(process) = (unsafe { PID_TO_SCRIPT.get(&pid()) }) else {
            return false;
        };

        if process.executable != id || process.start_time != co_re::start_time(task) {
            return false;
        }

        let key = TrustKey {
            file: process.script,
            uid: uid(),
            _pad: 0,
        };

        let Some(entry) = (unsafe { TRUST_DB.get(&key) }) else {
            return false;
        };

        let epoch = unsafe { FILE_EPOCHS.get(&key.file) }.copied().unwrap_or(0);
        entry.entry_type == TYPE_SCRIPT
            && entry.version == process.version
            && entry.epoch == process.epoch
            && epoch != 0
            && epoch == process.epoch
            && entry.access & required == required
    } else {
        let key = TrustKey {
            file: id,
            uid: uid(),
            _pad: 0,
        };

        let Some(entry) = (unsafe { TRUST_DB.get(&key) }) else {
            return false;
        };

        entry.entry_type == TYPE_BINARY
            && entry.version == version
            && unsafe { FILE_EPOCHS.get(&key.file) }.copied() == Some(entry.epoch)
            && entry.access & required == required
    }
}

// Keep the PathKey by reference: passing it by value would use six argument
// words, and the verifier rejects the resulting LLVM stack argument.
#[inline(always)]
fn report(scratch: &Scratch, id: &PathKey, mask: u32, hook: u8, allowed: bool) {
    if let Some(mut record) = EVENTS.reserve::<DenyEvent>(0) {
        let task = co_re::current_task();
        let event = record.as_mut_ptr();

        // SAFETY: reserved ring memory is exclusive until submit; every byte is initialized.
        unsafe {
            (*event).pid = pid();
            (*event).ppid = co_re::ppid(task);
            (*event).uid = uid();

            let writing = mask & (MAY_WRITE | MAY_APPEND) != 0;

            (*event).event_type = match (allowed, writing) {
                (false, false) => EVENT_DENY_READ,
                (false, true) => EVENT_DENY_WRITE,
                (true, false) => EVENT_ALLOW_READ,
                (true, true) => EVENT_ALLOW_WRITE,
            };

            (*event).flags = scratch.flags;
            (*event).hook = hook;
            (*event)._pad = 0;
            (*event).timestamp = bpf_ktime_get_ns();
            (*event).comm = bpf_get_current_comm().unwrap_or([0; MAX_COMM_LEN]);
            (*event).path = scratch.target;
            // Use a raw pointer so the reserved ring buffer need not contain
            // an initialized array. The event and script offset are aligned.
            zero_aligned(&raw mut (*event).script);
            (*event).file = *id;

            let exe = co_re::executable(task);
            if let Some(exe_id) = file_id(exe) {
                if INTERPRETERS.get(&exe_id).is_some() {
                    if let Some(process) = PID_TO_SCRIPT.get(&pid()) {
                        if process.executable == exe_id
                            && process.start_time == co_re::start_time(task)
                        {
                            (*event).script = process.path;
                        }
                    }
                } else if let Some(entry) = TRUST_DB.get(&TrustKey {
                    file: exe_id,
                    uid: uid(),
                    _pad: 0,
                }) {
                    (*event).script = entry.path;
                }
            }
        }

        record.submit(0);
    } else if let Some(count) = DROPPED.get_ptr_mut(0) {
        unsafe {
            *count = (*count).wrapping_add(1);
        }
    }
}

#[inline(never)]
fn enforce(dentry: *mut dentry, file: *mut file, mask: u32, hook: u8, pathname: bool) -> i32 {
    let writing = mask & (MAY_WRITE | MAY_APPEND) != 0;

    // Metadata setters invalidate in their successful post hooks, rather than
    // letting failed chmod/xattr attempts revoke an unrelated trusted binary.
    let revocable = hook < 13 || hook == 18 || hook == 19;

    if uid() == 0 {
        if writing && revocable {
            revoke(if dentry.is_null() {
                None
            } else {
                unsafe { co_re::inode_id(shim_dentry_d_inode(dentry)) }
            });
        }

        return 0;
    }

    let Some(state) = POLICY.get(0) else {
        return EACCES;
    };

    if state.ready == 0 {
        return EACCES;
    }

    let generation = state.generation;
    let log_access = state.flags & POLICY_LOG_ACCESS != 0;
    let Some(scratch) = SCRATCH.get_ptr_mut(0) else {
        return EACCES;
    };

    let scratch = unsafe { &mut *scratch };
    let kind = classify(dentry, scratch, mask & (MAY_WRITE | MAY_APPEND) != 0);
    let required = required_access(kind, mask);
    let mut allowed = kind != PATH_ERROR && (required == 0 || permitted(required));

    if POLICY
        .get(0)
        .is_none_or(|state| state.ready == 0 || state.generation != generation)
    {
        allowed = false;
    }

    if allowed && writing && revocable {
        revoke(if dentry.is_null() {
            None
        } else {
            unsafe { co_re::inode_id(shim_dentry_d_inode(dentry)) }
        });
    }

    if kind != PATH_NOT_PROTECTED && (!allowed || log_access) {
        // bpf_d_path is allowed for file_open/ioctl/receive/mmap LSM hooks only.
        if pathname && !file.is_null() {
            let length = unsafe {
                shim_file_path(
                    file,
                    scratch.target.as_mut_ptr().cast(),
                    MAX_PATH_LEN as u32,
                )
            };

            if length < 0 {
                scratch.flags |= EVENT_PATH_TRUNCATED;
            }
        }

        let id = file_id(file)
            .or_else(|| {
                if dentry.is_null() {
                    None
                } else {
                    unsafe { co_re::inode_id(shim_dentry_d_inode(dentry)) }
                }
            })
            .unwrap_or_default();

        report(scratch, &id, mask, hook, allowed);
    }

    if allowed { 0 } else { EACCES }
}

#[inline(always)]
fn open_mask(file: *mut file) -> u32 {
    if file.is_null() {
        return MAY_READ;
    }

    let flags = unsafe { shim_file_f_flags(file) };
    match flags & O_ACCMODE {
        O_WRONLY => MAY_WRITE,
        O_RDWR => MAY_READ | MAY_WRITE,
        _ => MAY_READ,
    }
}

#[lsm]
pub fn dotwall_file_open(ctx: LsmContext) -> i32 {
    let prior: i32 = unsafe { ctx.arg(1) };
    if prior != 0 {
        return prior;
    }

    let file = argument::<file>(&ctx, 0);
    enforce(file_dentry(file), file, open_mask(file), 0, true)
}

#[lsm]
pub fn dotwall_file_permission(ctx: LsmContext) -> i32 {
    let prior: i32 = unsafe { ctx.arg(2) };
    if prior != 0 {
        return prior;
    }

    let file = argument::<file>(&ctx, 0);
    let mask: u32 = unsafe { ctx.arg(1) };
    enforce(file_dentry(file), file, mask, 1, false)
}

#[lsm]
pub fn dotwall_file_ioctl(ctx: LsmContext) -> i32 {
    let prior: i32 = unsafe { ctx.arg(3) };
    if prior != 0 {
        return prior;
    }

    let file = argument::<file>(&ctx, 0);
    enforce(file_dentry(file), file, MAY_WRITE, 2, true)
}

#[lsm]
pub fn dotwall_file_receive(ctx: LsmContext) -> i32 {
    let prior: i32 = unsafe { ctx.arg(1) };
    if prior != 0 {
        return prior;
    }

    let file = argument::<file>(&ctx, 0);
    enforce(file_dentry(file), file, open_mask(file), 3, true)
}

#[lsm]
pub fn dotwall_mmap_file(ctx: LsmContext) -> i32 {
    let prior: i32 = unsafe { ctx.arg(4) };
    if prior != 0 {
        return prior;
    }

    let file = argument::<file>(&ctx, 0);
    if file.is_null() {
        return 0;
    }

    let prot: u64 = unsafe { ctx.arg(2) };
    let flags: u64 = unsafe { ctx.arg(3) };
    let mask = MAY_READ
        | if prot & 2 != 0 && flags & 1 != 0 {
            MAY_WRITE
        } else {
            0
        };

    enforce(file_dentry(file), file, mask, 4, true)
}

#[lsm]
pub fn dotwall_file_mprotect(ctx: LsmContext) -> i32 {
    let prior: i32 = unsafe { ctx.arg(3) };
    if prior != 0 {
        return prior;
    }

    let vma = argument::<vm_area_struct>(&ctx, 0);
    if vma.is_null() {
        return 0;
    }

    let file = unsafe { shim_vm_area_struct_vm_file(vma) };
    if file.is_null() {
        return 0;
    }

    let prot: u64 = unsafe { ctx.arg(2) };
    let flags = unsafe { shim_vm_area_struct_vm_flags(vma) };
    let mask = MAY_READ
        | if prot & 2 != 0 && flags & 8 != 0 {
            MAY_WRITE
        } else {
            0
        };

    enforce(file_dentry(file), file, mask, 5, false)
}

#[lsm]
pub fn dotwall_file_truncate(ctx: LsmContext) -> i32 {
    let prior: i32 = unsafe { ctx.arg(1) };
    if prior != 0 {
        return prior;
    }

    let file = argument::<file>(&ctx, 0);
    enforce(file_dentry(file), file, MAY_WRITE, 6, false)
}

macro_rules! mutation {
    ($name:ident, $argument:expr, $retval:expr, $hook:expr) => {
        #[lsm]
        pub fn $name(ctx: LsmContext) -> i32 {
            let prior: i32 = unsafe { ctx.arg($retval) };
            if prior != 0 {
                return prior;
            }

            enforce(
                argument::<dentry>(&ctx, $argument),
                core::ptr::null_mut(),
                MAY_WRITE,
                $hook,
                false,
            )
        }
    };
}

mutation!(dotwall_inode_create, 1, 3, 7);
mutation!(dotwall_inode_mkdir, 1, 3, 8);
mutation!(dotwall_inode_unlink, 1, 2, 9);
mutation!(dotwall_inode_rmdir, 1, 2, 10);
mutation!(dotwall_inode_symlink, 1, 3, 11);
mutation!(dotwall_inode_mknod, 1, 4, 12);
mutation!(dotwall_inode_setattr, 1, 3, 13);
mutation!(dotwall_inode_setxattr, 1, 6, 14);
mutation!(dotwall_inode_removexattr, 1, 3, 15);
mutation!(dotwall_inode_set_acl, 1, 4, 16);
mutation!(dotwall_inode_remove_acl, 1, 3, 17);

macro_rules! post_mutation {
    ($name:ident, $argument:expr) => {
        #[lsm]
        pub fn $name(ctx: LsmContext) -> i32 {
            let dentry = argument::<dentry>(&ctx, $argument);
            if !dentry.is_null() {
                revoke(unsafe { co_re::inode_id(shim_dentry_d_inode(dentry)) });
            }
            0
        }
    };
}

post_mutation!(dotwall_inode_post_setattr, 1);
post_mutation!(dotwall_inode_post_setxattr, 0);
post_mutation!(dotwall_inode_post_removexattr, 0);
post_mutation!(dotwall_inode_post_set_acl, 1);
post_mutation!(dotwall_inode_post_remove_acl, 1);

#[lsm]
pub fn dotwall_inode_free(ctx: LsmContext) -> i32 {
    let inode = argument::<inode>(&ctx, 0);
    if let Some(id) = co_re::inode_id(inode) {
        revoke(Some(id));
        let _ = PATH_CACHE.remove(&id);
        let _ = INTERPRETERS.remove(&id);
    }
    0
}

#[lsm]
pub fn dotwall_inode_link(ctx: LsmContext) -> i32 {
    let prior: i32 = unsafe { ctx.arg(3) };
    if prior != 0 {
        return prior;
    }

    let ret = enforce(
        argument::<dentry>(&ctx, 0),
        core::ptr::null_mut(),
        MAY_WRITE,
        18,
        false,
    );

    if ret != 0 {
        return ret;
    }

    enforce(
        argument::<dentry>(&ctx, 2),
        core::ptr::null_mut(),
        MAY_WRITE,
        18,
        false,
    )
}

#[lsm]
pub fn dotwall_inode_rename(ctx: LsmContext) -> i32 {
    let prior: i32 = unsafe { ctx.arg(4) };
    if prior != 0 {
        return prior;
    }

    let ret = enforce(
        argument::<dentry>(&ctx, 1),
        core::ptr::null_mut(),
        MAY_WRITE,
        19,
        false,
    );
    if ret != 0 {
        return ret;
    }

    enforce(
        argument::<dentry>(&ctx, 3),
        core::ptr::null_mut(),
        MAY_WRITE,
        19,
        false,
    )
}

/// Hash the actual kernel-opened executable, not argv or a userspace path. IMA
/// must supply SHA256 (enum hash_algo = 4); missing/other hashes fail closed.
#[inline(never)]
fn save_pending(task_key: u64, id: PathKey, entry: &TrustEntry) -> i32 {
    if PENDING_EXEC.insert(&task_key, &EMPTY_PROCESS, 0).is_err() {
        return EACCES;
    }

    let Some(pending) = PENDING_EXEC.get_ptr_mut(&task_key) else {
        return EACCES;
    };

    unsafe {
        (*pending).script = id;
        (*pending).version = entry.version;
        (*pending).epoch = entry.epoch;
        (*pending).path = entry.path;
    }

    0
}

#[lsm(sleepable)]
pub fn dotwall_bprm_check(ctx: LsmContext) -> i32 {
    let prior: i32 = unsafe { ctx.arg(1) };
    if prior != 0 {
        return prior;
    }

    let bprm = argument::<linux_binprm>(&ctx, 0);
    if bprm.is_null() {
        return EACCES;
    }

    let task = co_re::current_task();
    let task_key = task as u64;
    let first = unsafe { shim_linux_binprm_filename(bprm) == shim_linux_binprm_interp(bprm) };
    if first {
        let _ = PENDING_EXEC.remove(&task_key);
    }

    let file = unsafe { shim_linux_binprm_file(bprm) };
    let Some(id) = file_id(file) else {
        return 0;
    };

    let key = TrustKey {
        file: id,
        uid: uid(),
        _pad: 0,
    };

    let Some(entry) = (unsafe { TRUST_DB.get(&key) }) else {
        return 0;
    };

    if file_version(file) != Some(entry.version) {
        return EACCES;
    }

    if unsafe { FILE_EPOCHS.get(&id) }.copied() != Some(entry.epoch) {
        return EACCES;
    }

    let mut has_hash = false;
    for byte in entry.hash {
        if byte != 0 {
            has_hash = true;
        }
    }

    if has_hash {
        let expected = entry.hash;
        let mut digest = [0; HASH_LEN];
        if unsafe { shim_bprm_hash(bprm, digest.as_mut_ptr().cast()) } != 4 || digest != expected {
            return EACCES;
        }
    }

    if first
        && entry.entry_type == TYPE_SCRIPT
        && unsafe { shim_bprm_magic(bprm) } == u16::from_ne_bytes(*b"#!")
    {
        return save_pending(task_key, id, entry);
    }

    0
}

#[lsm]
pub fn dotwall_bprm_committed(ctx: LsmContext) -> i32 {
    let bprm = argument::<linux_binprm>(&ctx, 0);
    let task = co_re::current_task();
    let key = task as u64;
    let _ = PID_TO_SCRIPT.remove(&pid());
    if !bprm.is_null() {
        if let Some(pending) = unsafe { PENDING_EXEC.get(&key) } {
            let mut process = *pending;
            process.executable =
                file_id(unsafe { shim_linux_binprm_file(bprm) }).unwrap_or_default();
            process.start_time = co_re::start_time(task);
            let _ = PID_TO_SCRIPT.insert(&pid(), &process, 0);
        }
    }

    let _ = PENDING_EXEC.remove(&key);
    0
}

#[tracepoint(name = "sched_process_exec", category = "sched")]
pub fn trace_exec(_: TracePointContext) -> i32 {
    0
}

#[tracepoint(name = "sched_process_exit", category = "sched")]
pub fn trace_exit(ctx: TracePointContext) -> i32 {
    if unsafe { ctx.read_at::<u8>(EXIT_GROUP_DEAD_OFFSET) }.unwrap_or(0) != 0 {
        let _ = PID_TO_SCRIPT.remove(&pid());
    }
    let _ = PENDING_EXEC.remove(&(co_re::current_task() as u64));
    0
}

#[tracepoint(name = "sched_process_fork", category = "sched")]
pub fn trace_fork(ctx: TracePointContext) -> i32 {
    let child = unsafe { ctx.read_at::<u32>(FORK_CHILD_PID_OFFSET) }.unwrap_or(0);
    if child != 0 {
        let _ = PID_TO_SCRIPT.remove(&child);
    }
    0
}

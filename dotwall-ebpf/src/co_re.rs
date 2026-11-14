// Bindgen-generated FFI for BPF_CORE_READ shims.
// The kernel type names (e.g. __kernel_uid32_t) trigger non-camel-case
// and the extern C function signatures lack safety docs.
#![allow(
    non_camel_case_types,
    non_snake_case,
    missing_safety_doc,
    improper_ctypes
)]
pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/gen.rs"));
}

use bindings::*;

/// Safe wrapper around a raw kernel pointer with CO-RE field access.
///
/// The wrapped pointer is never dereferenced directly — all field access
/// goes through `bpf_probe_read_kernel` via the BPF_CORE_READ macro,
/// so the pointer does not need to be mutably-aligned in the BPF sense.
#[derive(Clone, Copy)]
pub struct CoRe<P> {
    ptr: *const P,
}

impl<P> CoRe<P> {
    #[inline(always)]
    pub fn new(ptr: *const P) -> Self {
        CoRe { ptr }
    }

    #[inline(always)]
    pub fn is_null(&self) -> bool {
        self.ptr.is_null()
    }

    /// Return the raw pointer for debug / comparison (read-only).
    pub fn as_ptr(&self) -> *const P {
        self.ptr
    }

    /// Pass the pointer to BPF_CORE_READ shims.
    ///
    /// The shims only *read* through `bpf_probe_read_kernel`, so the
    /// const-to-mut cast is safe.  Named differently from `as_ptr` to
    /// avoid confusion with a mutable borrow.
    fn as_ptr_for_core_read(&self) -> *mut P {
        self.ptr as *mut _
    }
}

// --- inode ---

pub type inode = CoRe<bindings::inode>;

impl inode {
    #[inline(always)]
    pub unsafe fn i_ino(&self) -> Option<u64> {
        if !self.is_null() && shim_inode_i_ino_exists(self.as_ptr_for_core_read()) {
            Some(shim_inode_i_ino(self.as_ptr_for_core_read()))
        } else {
            None
        }
    }

    #[inline(always)]
    pub unsafe fn i_mode(&self) -> Option<u16> {
        if !self.is_null() && shim_inode_i_mode_exists(self.as_ptr_for_core_read()) {
            Some(shim_inode_i_mode(self.as_ptr_for_core_read()))
        } else {
            None
        }
    }

    #[inline(always)]
    pub unsafe fn i_uid(&self) -> Option<u32> {
        if !self.is_null() {
            Some(shim_inode_i_uid(self.as_ptr_for_core_read()))
        } else {
            None
        }
    }

    #[inline(always)]
    pub unsafe fn i_gid(&self) -> Option<u32> {
        if !self.is_null() {
            Some(shim_inode_i_gid(self.as_ptr_for_core_read()))
        } else {
            None
        }
    }

    #[inline(always)]
    pub unsafe fn i_sb(&self) -> Option<super_block> {
        if !self.is_null() && shim_inode_i_sb_exists(self.as_ptr_for_core_read()) {
            let ptr = shim_inode_i_sb(self.as_ptr_for_core_read());
            Some(CoRe::new(ptr))
        } else {
            None
        }
    }
}

// --- super_block ---

pub type super_block = CoRe<bindings::super_block>;

impl super_block {
    #[inline(always)]
    pub unsafe fn s_dev(&self) -> Option<u64> {
        if !self.is_null() && shim_super_block_s_dev_exists(self.as_ptr_for_core_read()) {
            // The kernel's internal `dev_t` is a 32-bit value.  The shim
            // reads it as `unsigned int`; widen it to u64 to match PathKey.
            Some(shim_super_block_s_dev(self.as_ptr_for_core_read()) as u64)
        } else {
            None
        }
    }
}

// --- file ---

pub type file = CoRe<bindings::file>;

impl file {
    #[inline(always)]
    pub unsafe fn f_inode(&self) -> Option<inode> {
        if !self.is_null() && shim_file_f_inode_exists(self.as_ptr_for_core_read()) {
            let ptr = shim_file_f_inode(self.as_ptr_for_core_read());
            Some(CoRe::new(ptr))
        } else {
            None
        }
    }

    /// Extract (device, inode) from a file pointer.
    /// Returns None if any field is inaccessible.
    #[inline(always)]
    pub unsafe fn file_id(&self) -> Option<(u64, u64)> {
        let inode = self.f_inode()?;
        let ino = inode.i_ino()?;
        let sb = inode.i_sb()?;
        let dev = sb.s_dev()?;
        Some((dev, ino))
    }

    /// Read the file open flags (O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, etc).
    #[inline(always)]
    pub unsafe fn f_flags(&self) -> Option<u32> {
        if !self.is_null() && shim_file_f_flags_exists(self.as_ptr_for_core_read()) {
            Some(shim_file_f_flags(self.as_ptr_for_core_read()))
        } else {
            None
        }
    }
}

// --- task_struct ---

pub type task_struct = CoRe<bindings::task_struct>;

impl task_struct {
    #[inline(always)]
    pub unsafe fn pid(&self) -> Option<i32> {
        if !self.is_null() && shim_task_struct_pid_exists(self.as_ptr_for_core_read()) {
            Some(shim_task_struct_pid(self.as_ptr_for_core_read()))
        } else {
            None
        }
    }

    #[inline(always)]
    pub unsafe fn tgid(&self) -> Option<i32> {
        if !self.is_null() && shim_task_struct_tgid_exists(self.as_ptr_for_core_read()) {
            Some(shim_task_struct_tgid(self.as_ptr_for_core_read()))
        } else {
            None
        }
    }

    #[inline(always)]
    pub unsafe fn real_parent(&self) -> Option<task_struct> {
        if !self.is_null() && shim_task_struct_real_parent_exists(self.as_ptr_for_core_read()) {
            let ptr = shim_task_struct_real_parent(self.as_ptr_for_core_read());
            Some(CoRe::new(ptr))
        } else {
            None
        }
    }

    /// Get the TGID (userspace PID) of the parent process.
    /// Returns None if task_struct fields are inaccessible.
    #[inline(always)]
    pub unsafe fn parent_tgid(&self) -> Option<u32> {
        let parent = self.real_parent()?;
        parent.tgid().map(|t| t as u32)
    }
}

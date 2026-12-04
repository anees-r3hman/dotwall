//! Nofault CO-RE reads. Kernel pointers are never dereferenced by Rust.
#![allow(non_camel_case_types)]

#[allow(non_camel_case_types, non_snake_case, improper_ctypes, dead_code)]
pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/gen.rs"));
}

use bindings::*;
use dotwall_common::{FileVersion, PathKey};

// Linux stores its multigrain timestamp query flag in i_ctime_nsec. stat()
// clears it before returning the timestamp used by the daemon.
const I_CTIME_QUERIED: u32 = 1 << 31;

pub fn inode_id(ptr: *mut bindings::inode) -> Option<PathKey> {
    if ptr.is_null() {
        return None;
    }

    // SAFETY: shims use bpf_probe_read_kernel; inaccessible memory is not dereferenced.
    unsafe {
        Some(PathKey {
            device: u64::try_from(shim_inode_device(ptr)).ok()?,
            inode: shim_inode_i_ino(ptr),
        })
    }
}

pub fn file_id(ptr: *mut bindings::file) -> Option<PathKey> {
    if ptr.is_null() {
        return None;
    }

    unsafe { inode_id(shim_file_f_inode(ptr)) }
}

pub fn file_version(ptr: *mut bindings::file) -> Option<FileVersion> {
    if ptr.is_null() {
        return None;
    }

    unsafe {
        let inode = shim_file_f_inode(ptr);
        if inode.is_null()
            || !shim_inode_i_mtime_sec_exists(inode)
            || !shim_inode_i_ctime_sec_exists(inode)
        {
            return None;
        }

        Some(FileVersion {
            size: shim_inode_i_size(inode) as u64,
            mtime_sec: shim_inode_i_mtime_sec(inode),
            ctime_sec: shim_inode_i_ctime_sec(inode),
            mtime_nsec: shim_inode_i_mtime_nsec(inode),
            ctime_nsec: shim_inode_i_ctime_nsec(inode) & !I_CTIME_QUERIED,
        })
    }
}

pub fn file_dentry(ptr: *mut bindings::file) -> *mut bindings::dentry {
    if ptr.is_null() {
        return core::ptr::null_mut();
    }

    unsafe { shim_file_dentry(ptr) }
}

pub fn current_task() -> *mut bindings::task_struct {
    unsafe { aya_ebpf::helpers::bpf_get_current_task_btf().cast() }
}

pub fn executable(task: *mut bindings::task_struct) -> *mut bindings::file {
    if task.is_null() {
        return core::ptr::null_mut();
    }

    unsafe { shim_task_executable(task) }
}

pub fn start_time(task: *mut bindings::task_struct) -> u64 {
    if task.is_null() {
        return 0;
    }

    unsafe {
        let leader = shim_task_struct_group_leader(task);

        if leader.is_null() {
            0
        } else {
            shim_task_struct_start_boottime(leader)
        }
    }
}

pub fn ppid(task: *mut bindings::task_struct) -> u32 {
    if task.is_null() {
        return 0;
    }

    unsafe {
        let parent = shim_task_struct_real_parent(task);

        if parent.is_null() {
            0
        } else {
            shim_task_struct_tgid(parent) as u32
        }
    }
}

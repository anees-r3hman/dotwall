#include "types.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#define _SHIM_GETTER_BPF_CORE_READ(ret, proto, struc, memb)                    \
  __attribute__((always_inline)) ret proto {                                   \
    return BPF_CORE_READ(struc, memb);                                         \
  }

#define _FIELD_EXISTS_DEF(_struct, memb, memb_name)                            \
  __attribute__((always_inline)) _Bool                                         \
  shim_##_struct##_##memb_name##_##exists(struct _struct *_struct) {           \
    return bpf_core_field_exists(_struct->memb);                               \
  }

// SHIM generates a BPF_CORE_READ getter + a bpf_core_field_exists guard
// for a given struct member.  For pointer fields the getter returns the
// raw pointer value from kernel memory (not the pointee).
#define SHIM(struc, memb)                                                      \
  _SHIM_GETTER_BPF_CORE_READ(typeof(((struct struc *)0)->memb),                \
                             shim_##struc##_##memb(struct struc *struc),       \
                             struc, memb)                                      \
  _FIELD_EXISTS_DEF(struc, memb, memb)

// --- VFS structures for file path resolution ---

struct super_block {
  unsigned int s_dev;
  unsigned long s_magic;
} __attribute__((preserve_access_index));

struct kuid_t {
  uid_t val;
} __attribute__((preserve_access_index));

struct kgid_t {
  gid_t val;
} __attribute__((preserve_access_index));

struct inode {
  umode_t i_mode;
  unsigned long i_ino;
  struct kuid_t i_uid;
  struct kgid_t i_gid;
  struct super_block *i_sb;
  long long i_size;
  long long i_mtime_sec;
  long long i_ctime_sec;
  unsigned int i_mtime_nsec;
  unsigned int i_ctime_nsec;
} __attribute__((preserve_access_index));

SHIM(inode, i_mode);
SHIM(inode, i_ino);
_SHIM_GETTER_BPF_CORE_READ(uid_t, shim_inode_i_uid(struct inode *inode), inode,
                           i_uid.val);
_SHIM_GETTER_BPF_CORE_READ(gid_t, shim_inode_i_gid(struct inode *inode), inode,
                           i_gid.val);
SHIM(inode, i_size);
SHIM(inode, i_mtime_sec);
SHIM(inode, i_ctime_sec);
SHIM(inode, i_mtime_nsec);
SHIM(inode, i_ctime_nsec);

struct btrfs_root {
  unsigned int anon_dev;
} __attribute__((preserve_access_index));

struct btrfs_inode {
  struct btrfs_root *root;
  struct inode vfs_inode;
} __attribute__((preserve_access_index));

#define BTRFS_SUPER_MAGIC 0x9123683e

// Match stat(): Btrfs reports the subvolume's anonymous device, since inode
// numbers are only unique within a subvolume. Other filesystems use s_dev.
__attribute__((always_inline)) long shim_inode_device(struct inode *inode) {
  struct super_block *sb = BPF_CORE_READ(inode, i_sb);
  unsigned long magic = 0;
  unsigned int device = 0;

  if (!sb || BPF_CORE_READ_INTO(&magic, sb, s_magic))
    return -1;

  if (magic != BTRFS_SUPER_MAGIC) {
    if (BPF_CORE_READ_INTO(&device, sb, s_dev))
      return -1;
    return device;
  }

  // These types are absent when Btrfs is unavailable or its module BTF was
  // absent at load time. Never substitute the filesystem-wide device ID.
  if (!bpf_core_field_exists(struct btrfs_inode, vfs_inode) ||
      !bpf_core_field_exists(struct btrfs_inode, root) ||
      !bpf_core_field_exists(struct btrfs_root, anon_dev))
    return -1;

  struct btrfs_inode *btrfs =
      (void *)((char *)inode -
               bpf_core_field_offset(struct btrfs_inode, vfs_inode));
  struct btrfs_root *root = BPF_CORE_READ(btrfs, root);
  if (!root || BPF_CORE_READ_INTO(&device, root, anon_dev) || !device)
    return -1;

  return device;
}

struct qstr {
  unsigned int hash;
  unsigned int len;
  const unsigned char *name;
} __attribute__((preserve_access_index));

SHIM(qstr, name);
SHIM(qstr, len);

struct dentry {
  struct qstr d_name;
  struct inode *d_inode;
  struct dentry *d_parent;
} __attribute__((preserve_access_index));

SHIM(dentry, d_name);
SHIM(dentry, d_inode);
SHIM(dentry, d_parent);
_SHIM_GETTER_BPF_CORE_READ(const unsigned char *,
                           shim_dentry_name(struct dentry *dentry), dentry,
                           d_name.name);
_SHIM_GETTER_BPF_CORE_READ(unsigned int,
                           shim_dentry_name_len(struct dentry *dentry), dentry,
                           d_name.len);

struct vfsmount {
  unsigned long mnt_flags;
} __attribute__((preserve_access_index));

struct path {
  struct vfsmount *mnt;
  struct dentry *dentry;
} __attribute__((preserve_access_index));

SHIM(path, mnt);
SHIM(path, dentry);

struct file {
  struct inode *f_inode;
  struct path f_path;
  unsigned int f_flags;
} __attribute__((preserve_access_index));

SHIM(file, f_inode);
_SHIM_GETTER_BPF_CORE_READ(struct dentry *, shim_file_dentry(struct file *file),
                          file, f_path.dentry);
SHIM(file, f_flags);

struct filename {
  const char *name;
} __attribute__((preserve_access_index));

SHIM(filename, name);

// --- task_struct for parent PID resolution ---

struct mm_struct {
  struct file *exe_file;
} __attribute__((preserve_access_index));

struct task_struct {
  pid_t pid;
  pid_t tgid;
  struct task_struct *real_parent;
  struct task_struct *group_leader;
  struct mm_struct *mm;
  unsigned long long start_boottime;
} __attribute__((preserve_access_index));

SHIM(task_struct, pid);
SHIM(task_struct, tgid);
SHIM(task_struct, real_parent);
SHIM(task_struct, group_leader);
SHIM(task_struct, start_boottime);

__attribute__((always_inline)) struct file *
shim_task_executable(struct task_struct *task) {
  struct mm_struct *mm = BPF_CORE_READ(task, mm);
  return mm ? BPF_CORE_READ(mm, exe_file) : 0;
}

struct vm_area_struct {
  struct file *vm_file;
  unsigned long vm_flags;
} __attribute__((preserve_access_index));
SHIM(vm_area_struct, vm_file);
SHIM(vm_area_struct, vm_flags);

struct linux_binprm {
  struct file *file;
  const char *filename;
  const char *interp;
  char buf[256];
} __attribute__((preserve_access_index));
SHIM(linux_binprm, file);
SHIM(linux_binprm, filename);
SHIM(linux_binprm, interp);

__attribute__((always_inline)) unsigned short
shim_bprm_magic(struct linux_binprm *bprm) {
  unsigned short magic = 0;
  bpf_probe_read_kernel(&magic, sizeof(magic),
                        __builtin_preserve_access_index(&bprm->buf[0]));
  return magic;
}

// Direct CO-RE loads preserve BTF pointer provenance required by these helpers.
__attribute__((always_inline)) int shim_bprm_hash(struct linux_binprm *bprm,
                                                  void *hash) {
  return bpf_ima_file_hash(bprm->file, hash, 32);
}

__attribute__((always_inline)) long
shim_file_path(struct file *file, char *path, unsigned int size) {
  return bpf_d_path(__builtin_preserve_access_index(&file->f_path), path, size);
}

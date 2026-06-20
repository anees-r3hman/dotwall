#include "types.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define _SHIM_GETTER_BPF_CORE_READ(ret, proto, struc, memb) \
	__attribute__((always_inline)) ret proto                \
	{                                                       \
		return BPF_CORE_READ(struc, memb);                  \
	}

#define _FIELD_EXISTS_DEF(_struct, memb, memb_name)                                                       \
	__attribute__((always_inline)) _Bool shim_##_struct##_##memb_name##_##exists(struct _struct *_struct) \
	{                                                                                                     \
		return bpf_core_field_exists(_struct->memb);                                                      \
	}

// SHIM generates a BPF_CORE_READ getter + a bpf_core_field_exists guard
// for a given struct member.  For pointer fields the getter returns the
// raw pointer value from kernel memory (not the pointee).
#define SHIM(struc, memb)                                                                                                              \
	_SHIM_GETTER_BPF_CORE_READ(typeof(((struct struc *)0)->memb), shim_##struc##_##memb(struct struc *struc), struc, memb)             \
	_FIELD_EXISTS_DEF(struc, memb, memb)

// --- VFS structures for file path resolution ---

struct super_block
{
	unsigned long s_dev;
} __attribute__((preserve_access_index));

SHIM(super_block, s_dev);

struct kuid_t
{
	uid_t val;
} __attribute__((preserve_access_index));

struct kgid_t
{
	gid_t val;
} __attribute__((preserve_access_index));

struct inode
{
	umode_t i_mode;
	unsigned long i_ino;
	struct kuid_t i_uid;
	struct kgid_t i_gid;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));

SHIM(inode, i_mode);
SHIM(inode, i_ino);
_SHIM_GETTER_BPF_CORE_READ(uid_t, shim_inode_i_uid(struct inode *inode), inode, i_uid.val);
_SHIM_GETTER_BPF_CORE_READ(gid_t, shim_inode_i_gid(struct inode *inode), inode, i_gid.val);
SHIM(inode, i_sb);

struct qstr
{
	const unsigned char *name;
} __attribute__((preserve_access_index));

SHIM(qstr, name);

struct dentry
{
	struct qstr d_name;
	struct inode *d_inode;
} __attribute__((preserve_access_index));

SHIM(dentry, d_name);
SHIM(dentry, d_inode);

struct vfsmount
{
	unsigned long mnt_flags;
} __attribute__((preserve_access_index));

struct path
{
	struct vfsmount *mnt;
	struct dentry *dentry;
} __attribute__((preserve_access_index));

SHIM(path, mnt);
SHIM(path, dentry);

struct file
{
	struct inode *f_inode;
	struct path f_path;
	unsigned int f_flags;
} __attribute__((preserve_access_index));

SHIM(file, f_inode);
SHIM(file, f_path);
SHIM(file, f_flags);

struct filename
{
	const char *name;
} __attribute__((preserve_access_index));

SHIM(filename, name);

// --- task_struct for parent PID resolution ---

struct task_struct
{
	pid_t pid;
	pid_t tgid;
	struct task_struct *real_parent;
} __attribute__((preserve_access_index));

SHIM(task_struct, pid);
SHIM(task_struct, tgid);
SHIM(task_struct, real_parent);

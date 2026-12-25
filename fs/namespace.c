// SPDX-License-Identifier: GPL-2.0-only
/*
 *  linux/fs/namespace.c
 *
 * (C) Copyright Al Viro 2000, 2001
 *
 * Based on code from fs/super.c, copyright Linus Torvalds and others.
 * Heavily rewritten.
 */

#include <linux/syscalls.h>
#include <linux/export.h>
#include <linux/capability.h>
#include <linux/mnt_namespace.h>
#include <linux/user_namespace.h>
#include <linux/namei.h>
#include <linux/security.h>
#include <linux/cred.h>
#include <linux/idr.h>
#include <linux/init.h>		/* init_rootfs */
#include <linux/fs_struct.h>	/* get_fs_root et.al. */
#include <linux/fsnotify.h>	/* fsnotify_vfsmount_delete */
#include <linux/file.h>
#include <linux/uaccess.h>
#include <linux/proc_ns.h>
#include <linux/magic.h>
#include <linux/memblock.h>
#include <linux/proc_fs.h>
#include <linux/task_work.h>
#include <linux/sched/task.h>
#include <uapi/linux/mount.h>
#include <linux/fs_context.h>
#include <linux/shmem_fs.h>
#include <linux/mnt_idmapping.h>
#include <linux/pidfs.h>
#include <linux/nstree.h>

#include "pnode.h"
#include "internal.h"

/* Maximum number of mounts in a mount namespace */
__unsafe static unsigned int sysctl_mount_max __read_mostly = 100000;

__unsafe static unsigned int m_hash_mask __ro_after_init;
__unsafe static unsigned int m_hash_shift __ro_after_init;
__unsafe static unsigned int mp_hash_mask __ro_after_init;
__unsafe static unsigned int mp_hash_shift __ro_after_init;

__unsafe static __initdata unsigned long mhash_entries;
__unsafe static __always_inline int ns_set_mhash_entries(char *str)
{
	return kstrtoul(__unsafe_forge_null_terminated(const char *, str),
			0, &mhash_entries) == 0;
}

static int __init set_mhash_entries(char *__safec_nullable str)
{
	if (!str)
		return 0;
	return ns_set_mhash_entries(str);
}
__setup("mhash_entries=", set_mhash_entries);

__unsafe static __initdata unsigned long mphash_entries;
__unsafe static __always_inline int ns_set_mphash_entries(char *str)
{
	return kstrtoul(__unsafe_forge_null_terminated(const char *, str),
			0, &mphash_entries) == 0;
}

static int __init set_mphash_entries(char *__safec_nullable str)
{
	if (!str)
		return 0;
	return ns_set_mphash_entries(str);
}
__setup("mphash_entries=", set_mphash_entries);

#ifdef __SAFE_C__
struct safec_initramfs_options_box {
	char *_Unchecked __safec_nullable ptr;
};
__unsafe static struct safec_initramfs_options_box __safec_initramfs_options_box __initdata;
#define initramfs_options (__safec_initramfs_options_box.ptr)
#else
static char *__safec_nullable __initdata initramfs_options;
#endif
static int __init initramfs_options_setup(char *__safec_nullable str)
{
	if (!str)
		return 0;
	initramfs_options = str;
	return 1;
}

__setup("initramfs_options=", initramfs_options_setup);

__unsafe static u64 event;
__unsafe static DEFINE_XARRAY_FLAGS(mnt_id_xa, XA_FLAGS_ALLOC);
#ifdef __SAFE_C__
__unsafe static struct ida mnt_group_ida = IDA_INIT(mnt_group_ida);
#else
static DEFINE_IDA(mnt_group_ida);
#endif

/* Don't allow confusion with old 32bit mount ID */
#define MNT_UNIQUE_ID_OFFSET (1ULL << 31)
__unsafe static u64 mnt_id_ctr = MNT_UNIQUE_ID_OFFSET;

#ifdef __SAFE_C__
struct safec_ns_ro_box {
	struct hlist_head *_Unchecked __safec_nullable __single mount_hashtable;
	struct hlist_head *_Unchecked __safec_nullable __single mountpoint_hashtable;
	struct kmem_cache *_Unchecked __safec_nullable mnt_cache;
	struct vfsmount *_Unchecked __safec_nullable knullfs_file;
};
__unsafe static struct safec_ns_ro_box __safec_ns_ro_box __ro_after_init;
#define mount_hashtable (__safec_ns_ro_box.mount_hashtable)
#define mountpoint_hashtable (__safec_ns_ro_box.mountpoint_hashtable)
#define mnt_cache (__safec_ns_ro_box.mnt_cache)
#define knullfs_file (__safec_ns_ro_box.knullfs_file)

struct safec_knullfs_box {
	struct vfsmount *_Unchecked __safec_nullable ptr;
};
__unsafe struct safec_knullfs_box __safec_knullfs_box __ro_after_init;
__unsafe __asm__(".globl knullfs\n\t.set knullfs, __safec_knullfs_box");
#define knullfs (__safec_knullfs_box.ptr)

struct safec_emptied_ns_box {
	struct mnt_namespace *_Unchecked __safec_nullable ptr;
};
__unsafe static struct safec_emptied_ns_box __safec_emptied_ns_box;
#define emptied_ns (__safec_emptied_ns_box.ptr)
#else
static struct hlist_head *__safec_nullable __single mount_hashtable __ro_after_init;
static struct hlist_head *__safec_nullable __single mountpoint_hashtable __ro_after_init;
static struct kmem_cache *__safec_nullable mnt_cache __ro_after_init;
struct vfsmount *__safec_nullable knullfs __ro_after_init;	/* private nullfs instance */
static struct vfsmount *__safec_nullable knullfs_file __ro_after_init;	/* its regular file */
static struct mnt_namespace *__safec_nullable emptied_ns; /* protected by namespace_sem */
#endif
__unsafe static DECLARE_RWSEM(namespace_sem);
__unsafe static HLIST_HEAD(unmounted);	/* protected by namespace_sem */
__unsafe static LIST_HEAD(ex_mountpoints); /* protected by namespace_sem */

static inline void namespace_lock(void);
#ifdef __SAFE_C__
__unsafe
#endif
static void namespace_unlock(void);
DEFINE_LOCK_GUARD_0(namespace_excl, namespace_lock(), namespace_unlock())
DEFINE_LOCK_GUARD_0(namespace_shared, down_read(&namespace_sem),
				      up_read(&namespace_sem))

DEFINE_FREE(mntput, struct vfsmount *, if (!IS_ERR(_T)) mntput(_T))

#ifdef CONFIG_FSNOTIFY
LIST_HEAD(notify_list); /* protected by namespace_sem */
#endif

enum mount_kattr_flags_t {
	MOUNT_KATTR_RECURSE		= (1 << 0),
	MOUNT_KATTR_IDMAP_REPLACE	= (1 << 1),
};

struct mount_kattr {
	unsigned int attr_set;
	unsigned int attr_clr;
	unsigned int propagation;
	unsigned int lookup_flags;
	enum mount_kattr_flags_t kflags;
	struct user_namespace *__safec_nullable _Unchecked mnt_userns;
	const struct mnt_idmap *__safec_nullable _Unchecked mnt_idmap;
};

/* /sys/fs */
#ifdef __SAFE_C__
struct safec_fs_kobj_box {
	struct kobject *_Unchecked __safec_nullable ptr;
};
__unsafe struct safec_fs_kobj_box __safec_fs_kobj_box __ro_after_init;
__unsafe __asm__(".globl fs_kobj\n\t.set fs_kobj, __safec_fs_kobj_box");
__ADDRESSABLE(__safec_fs_kobj_box)
__unsafe asm(__stringify(___EXPORT_SYMBOL(fs_kobj, "GPL", "")));
#define fs_kobj (__safec_fs_kobj_box.ptr)
#else
struct kobject *__safec_nullable fs_kobj __ro_after_init;
EXPORT_SYMBOL_GPL(fs_kobj);
#endif

/*
 * vfsmount lock may be taken for read to prevent changes to the
 * vfsmount hash, ie. during mountpoint lookups or walking back
 * up the tree.
 *
 * It should be taken for write in all cases where the vfsmount
 * tree or hash is modified or when a vfsmount structure is modified.
 */
__cacheline_aligned_in_smp __unsafe DEFINE_SEQLOCK(mount_lock);

#ifdef __SAFE_C__
__unsafe static __always_inline struct mount *
ns_real_mount(const struct vfsmount *m)
{
	return real_mount((struct vfsmount *)m);
}

__unsafe static __always_inline struct super_block *
ns_mnt_sb(const struct vfsmount *m)
{
	return m->mnt_sb;
}

__unsafe static __always_inline struct dentry *
ns_mnt_root(const struct vfsmount *m)
{
	return m->mnt_root;
}

__unsafe static __always_inline const struct mnt_idmap *
ns_mnt_idmap(const struct vfsmount *m)
{
	return mnt_idmap(m);
}

__unsafe static __always_inline struct vfsmount *__safec_nullable
ns_path_mnt(const struct path *p)
{
	return p->mnt;
}

__unsafe static __always_inline struct dentry *__safec_nullable
ns_path_dentry(const struct path *p)
{
	return p->dentry;
}

__unsafe static __always_inline struct vfsmount *__safec_nullable
ns_file_mnt(const struct file *f)
{
	return f->f_path.mnt;
}

__unsafe static __always_inline struct inode *
ns_file_inode(const struct file *f)
{
	return file_inode((struct file *)f);
}

__unsafe static __always_inline struct super_block *
ns_file_inode_sb(const struct file *f)
{
	return file_inode((struct file *)f)->i_sb;
}

__unsafe static __always_inline struct inode *
ns_d_inode_p(const struct dentry *d)
{
	return d_inode(d);
}

static __always_inline struct super_block *
ns_d_sb(const struct dentry *d)
{
	__unsafe { return d->d_sb; }
}

__unsafe static __always_inline bool
ns_is_current_mnt_ns(const struct mnt_namespace *__safec_nullable ns)
{
	return ns == current->nsproxy->mnt_ns;
}

__unsafe static __always_inline bool
ns_seq_matches_current_ns(u64 seq)
{
	return !seq || (seq == current->nsproxy->mnt_ns->ns.ns_id);
}

__unsafe static __always_inline bool ns_current_ns_capable(int cap)
{
	return ns_capable(current_user_ns(), cap);
}

__unsafe static __always_inline bool
ns_mnt_has_parent(const struct mount *m)
{
	return mnt_has_parent((struct mount *)m);
}

__unsafe static __always_inline bool
ns_mnt_ns_attached(const struct mount *m)
{
	return mnt_ns_attached((struct mount *)m);
}

__unsafe static __always_inline bool
ns_is_mounted(const struct vfsmount *m)
{
	return is_mounted((struct vfsmount *)m);
}

__unsafe static __always_inline void ns_set_write_hold(struct mount *m)
{
	set_write_hold(m);
}

__unsafe static __always_inline bool ns_test_write_hold(struct mount *m)
{
	return test_write_hold(m);
}

__unsafe static __always_inline void ns_clear_write_hold(struct mount *m)
{
	clear_write_hold(m);
}

__unsafe static __always_inline bool
ns_test_write_hold_rcu(const struct mount *m)
{
	return __test_write_hold(READ_ONCE(m->mnt_pprev_for_sb));
}

__unsafe static __always_inline void ns_mntput(const struct vfsmount *__safec_nullable m)
{
	mntput((struct vfsmount *)m);
}

__unsafe static __always_inline struct mnt_namespace *__safec_nullable
ns_parent_mnt_ns(const struct mount *mnt)
{
	return mnt->mnt_parent->mnt_ns;
}

__unsafe static __always_inline unsigned int
ns_parent_mnt_flags(const struct mount *mnt)
{
	return mnt->mnt_parent->mnt.mnt_flags;
}

__unsafe static __always_inline struct dentry *__safec_nullable
ns_sb_root(const struct super_block *sb)
{
	return sb->s_root;
}

__unsafe static __always_inline struct user_namespace *
ns_sb_user_ns(const struct super_block *sb)
{
	return sb->s_user_ns;
}

__unsafe static __always_inline void
ns_sb_umount_begin(struct super_block *sb)
{
	if (sb->s_op->umount_begin)
		sb->s_op->umount_begin(sb);
}

__unsafe static __always_inline bool
ns_is_current_root_mnt(const struct vfsmount *m)
{
	return m == current->fs->root.mnt;
}

static __always_inline struct dentry *__safec_nullable
ns_fc_root(const struct fs_context *fc)
{
	__unsafe { return fc->root; }
}

static __always_inline const char *__safec_nullable
ns_fc_source(const struct fs_context *fc)
{
	__unsafe { return fc->source; }
}

__unsafe static __always_inline struct vfsmount *
ns_err_vfsmount_fc(const struct fs_context *ctx, long err)
{
	(void)ctx;
	return ERR_PTR(err);
}

__unsafe static __always_inline struct vfsmount *
ns_err_vfsmount_type(const struct file_system_type *ctx, long err)
{
	(void)ctx;
	return ERR_PTR(err);
}

__unsafe static __always_inline struct vfsmount *
__ns_err_cast_fc_type(const struct file_system_type *ctx, unsigned long err)
{
	(void)ctx;
	return __unsafe_forge_single(struct vfsmount *, err);
}
#define ns_err_cast_fc_type(ctx, fc) __ns_err_cast_fc_type((ctx), (unsigned long)(fc))

__unsafe static __always_inline struct vfsmount *
ns_err_vfsmount_path(const struct path *ctx, long err)
{
	(void)ctx;
	return ERR_PTR(err);
}

__unsafe static __always_inline struct vfsmount *
__ns_err_cast_mount_path(const struct path *ctx, unsigned long err)
{
	(void)ctx;
	return __unsafe_forge_single(struct vfsmount *, err);
}
#define ns_err_cast_mount_path(ctx, m) __ns_err_cast_mount_path((ctx), (unsigned long)(m))

__unsafe static __always_inline struct mount *
ns_err_mount(const struct mount *ctx, long err)
{
	(void)ctx;
	return ERR_PTR(err);
}

__unsafe static __always_inline const char *__safec_nullable
ns_mnt_devname(const struct mount *m)
{
	return m->mnt_devname;
}

__unsafe static __always_inline void ns_mark_mnt_ns_internal(struct vfsmount *mnt)
{
	real_mount(mnt)->mnt_ns = MNT_NS_INTERNAL;
}

__unsafe static __always_inline void ns_clear_mnt_ns(struct vfsmount *mnt)
{
	WRITE_ONCE(real_mount(mnt)->mnt_ns, NULL);
}

__unsafe static __always_inline bool
ns_mnt_has_ns_rcu(const struct mount *mnt)
{
	return READ_ONCE(mnt->mnt_ns) != NULL;
}

__unsafe static __always_inline bool
ns_mnt_ns_loop_le(const struct mnt_namespace *mnt_ns)
{
	return current->nsproxy->mnt_ns->ns.ns_id >= mnt_ns->ns.ns_id;
}

__unsafe static __always_inline bool
ns_clone_priv_ns_capable(const struct mount *old_mnt)
{
	struct mnt_namespace *__safec_nullable old_ns = old_mnt->mnt_ns;

	return old_ns && ns_capable(old_ns->user_ns, CAP_SYS_ADMIN);
}

__unsafe static __always_inline void
ns_set_mount_internal(const struct mount *m)
{
	((struct mount *)m)->mnt_ns = MNT_NS_INTERNAL;
}

__unsafe static __always_inline bool
ns_d_mountpoint(const struct dentry *dentry)
{
	return d_mountpoint(dentry);
}

__unsafe static __always_inline bool
ns_anon_ns_root(const struct mount *m)
{
	return anon_ns_root((struct mount *)m);
}

__unsafe static __always_inline bool
ns_sb_ns_capable(const struct super_block *sb, int cap)
{
	return ns_capable(sb->s_user_ns, cap);
}

__unsafe static __always_inline void ns_preempt_enable(void)
{
	preempt_enable();
}

__unsafe static __always_inline int ns_check_mnt(const struct mount *mnt)
{
	return mnt->mnt_ns == current->nsproxy->mnt_ns;
}

static __always_inline const struct dentry_operations *__safec_nullable
ns_d_op(const struct dentry *d)
{
	__unsafe { return d->d_op; }
}

static __always_inline bool ns_d_flags_norcu(const struct dentry *d)
{
	return (d->d_flags & DCACHE_NORCU) != 0;
}

__unsafe static __always_inline const struct mnt_idmap *
ns_mnt_idmap_get_from_mnt(const struct mount *old)
{
	return mnt_idmap_get(mnt_idmap(&old->mnt));
}

__unsafe static __always_inline bool
ns_cant_mount(const struct dentry *dentry)
{
	return cant_mount((struct dentry *)dentry);
}

__unsafe static __always_inline void
ns_sb_down_read_umount(const struct super_block *sb)
{
	down_read(&((struct super_block *)sb)->s_umount);
}

__unsafe static __always_inline void
ns_sb_up_read_umount(const struct super_block *sb)
{
	up_read(&((struct super_block *)sb)->s_umount);
}

__unsafe static __always_inline struct dentry *
ns_mnt_mountpoint(const struct mount *mnt)
{
	return mnt->mnt_mountpoint;
}

__unsafe static __always_inline struct mount *
ns_mnt_parent(const struct mount *mnt)
{
	return mnt->mnt_parent;
}

__unsafe static __always_inline bool
ns_is_mnt_slave(const struct mount *m)
{
	return IS_MNT_SLAVE(m);
}

__unsafe static __always_inline struct hlist_head *__single
ns_alloc_mount_hash(const char *table, unsigned int nr,
		    unsigned int *shift, unsigned int *mask)
{
	return __unsafe_forge_single(struct hlist_head *,
		alloc_large_system_hash(table, sizeof(struct hlist_head),
					nr, 19, HASH_ZERO, shift, mask, 0, 0));
}

static __always_inline void ns_init_mnt_globals(void)
{
	init_mnt_ns.user_ns = &init_user_ns;
	mnt_cache = kmem_cache_create("mnt_cache", sizeof(struct mount),
			0, SLAB_HWCACHE_ALIGN|SLAB_PANIC|SLAB_ACCOUNT, NULL);
}

static __always_inline void ns_init_fs_kobj(void)
{
	fs_kobj = kobject_create_and_add("fs", NULL);
}

__unsafe static __always_inline bool
ns_d_is_dir(const struct dentry *dentry)
{
	return d_is_dir(dentry);
}

__unsafe static __always_inline bool
ns_d_unlinked(const struct dentry *dentry)
{
	return d_unlinked(dentry);
}

__unsafe static __always_inline bool
ns_d_is_symlink(const struct dentry *dentry)
{
	return d_is_symlink(dentry);
}

__unsafe static __always_inline struct dentry *
ns_dget(struct dentry *dentry)
{
	return dget(dentry);
}

__unsafe static __always_inline struct mnt_namespace *__safec_nullable
ns_mnt_ns_of(const struct mount *mnt)
{
	return mnt->mnt_ns;
}

__unsafe static __always_inline int
ns_mnt_master_group_id(const struct mount *m)
{
	return IS_MNT_SLAVE(m) ? m->mnt_master->mnt_group_id : 0;
}

__unsafe static __always_inline void
ns_kfree_mountpoint(struct mountpoint *__safec_nullable mp)
{
	kfree(mp);
}

__unsafe static __always_inline bool
ns_mnt_has_overmount(const struct mount *m)
{
	return m->overmount != NULL;
}

__unsafe static __always_inline struct mount *__safec_nullable
ns_mnt_overmount(struct mount *m)
{
	return m->overmount;
}

__unsafe static __always_inline struct mnt_namespace *
ns_err_mnt_ns_path(const struct path *ctx, long err)
{
	(void)ctx;
	return ERR_PTR(err);
}

__unsafe static __always_inline struct mount *
ns_err_mount_path(const struct path *ctx, long err)
{
	(void)ctx;
	return ERR_PTR(err);
}

__unsafe static __always_inline struct mnt_namespace *
__ns_err_cast_mnt_ns_mount(unsigned long err)
{
	return __unsafe_forge_single(struct mnt_namespace *, err);
}
#define ns_err_cast_mnt_ns_mount(m) __ns_err_cast_mnt_ns_mount((unsigned long)(m))

__unsafe static __always_inline struct file *
__ns_err_cast_file_mnt_ns(const struct path *ctx, unsigned long err)
{
	(void)ctx;
	return __unsafe_forge_single(struct file *, err);
}
#define ns_err_cast_file_mnt_ns(ctx, ns) __ns_err_cast_file_mnt_ns((ctx), (unsigned long)(ns))

__unsafe static __always_inline void
ns_mnt_set_expire(struct vfsmount *mnt, struct list_head *expiry_list)
{
	list_add_tail(&real_mount(mnt)->mnt_expire, expiry_list);
}

__unsafe static __always_inline void
ns_dissolve_path_mnt(struct path *path)
{
	dissolve_on_fput(no_free_ptr(path->mnt));
}

static __always_inline void
ns_copy_file_path_get(const struct file *f, struct path *dst)
{
	*dst = f->f_path;
	path_get(dst);
}

static __always_inline const struct path *
ns_file_path_ptr(const struct file *f)
{
	return &f->f_path;
}

__unsafe static __always_inline bool
ns_mnt_has_ns(const struct mount *m)
{
	return m->mnt_ns != NULL;
}

__unsafe static __always_inline const char __user *__bidi_indexable
ns_forge_user_page(const void __user *data)
{
	return __unsafe_forge_bidi_indexable(const char __user *, data, PAGE_SIZE);
}

__unsafe static __always_inline char *__single __safec_nullable
ns_strndup_user_path(const void __user *__safec_nullable data)
{
	if (!data)
		return NULL;
	return __unsafe_forge_single(char *,
				     strndup_user((const char __user *)data, PATH_MAX));
}

__unsafe static __always_inline void
ns_zero_last_page_byte(void *data_page)
{
	char *__bidi_indexable p =
		__unsafe_forge_bidi_indexable(char *, data_page, PAGE_SIZE);

	p[PAGE_SIZE - 1] = 0;
}

__unsafe static __always_inline struct ns_common *
ns_get_proc_ns_from_file(struct file *file)
{
	return get_proc_ns(file_inode(file));
}

static __always_inline bool
ns_is_init_user_ns(const struct user_namespace *user_ns)
{
	return user_ns == &init_user_ns;
}

__unsafe static __always_inline bool
ns_path_is_mountpoint_locked(const struct path *path)
{
	return __path_is_mountpoint(path);
}

__unsafe static __always_inline void
ns_get_current_fs_root(struct path *root)
{
	get_fs_root(current->fs, root);
}

__unsafe static __always_inline void
ns_inode_lock(const struct dentry *dentry)
{
	inode_lock(d_inode(dentry));
}

__unsafe static __always_inline void
ns_inode_unlock(const struct dentry *dentry)
{
	inode_unlock(d_inode(dentry));
}

static __always_inline struct mount *
ns_mnt_ns_root(const struct mnt_namespace *ns)
{
	__unsafe { return ns->root; }
}

static __always_inline void
ns_error_too_revealing(struct fs_context *fc)
{
	__unsafe { errorfcp(fc, "VFS", "Mount too revealing"); }
}

__unsafe static __always_inline void
ns_link_slave_from(const struct mount *to, const struct mount *from)
{
	struct mount *mut_to = (struct mount *)to;
	struct mount *mut_from = (struct mount *)from;

	hlist_add_behind(&mut_to->mnt_slave, &mut_from->mnt_slave);
	mut_to->mnt_master = mut_from->mnt_master;
}

__unsafe static __always_inline void
ns_print_ts_expiry_warn(const struct path *mountpoint, const struct vfsmount *mnt,
			const struct super_block *sb)
{
	struct super_block *mut_sb = (struct super_block *)sb;
	char *__single buf;
	const char *__null_terminated mntpath = "(unknown)";

	buf = __getname();
	if (buf) {
		char *__single raw_path = d_path(mountpoint, buf, PATH_MAX);

		if (!IS_ERR(raw_path))
			mntpath = __unsafe_forge_null_terminated(const char *, raw_path);
	}

	pr_warn("%s filesystem being %s at %s supports timestamps until %ptTd (0x%llx)\n",
		mut_sb->s_type->name,
		is_mounted(mnt) ? "remounted" : "mounted",
		mntpath, &mut_sb->s_time_max,
		(unsigned long long)mut_sb->s_time_max);

	mut_sb->s_iflags |= SB_I_TS_EXPIRY_WARNED;
	__putname(buf);
}

__unsafe static __always_inline void
ns_dput_c(const struct dentry *__safec_nullable dentry)
{
	dput((struct dentry *)dentry);
}

__unsafe static __always_inline struct vfsmount *
ns_mntget_c(const struct vfsmount *mnt)
{
	return mntget((struct vfsmount *)mnt);
}

__unsafe static __always_inline void
ns_fput_c(const struct file *file)
{
	fput((struct file *)file);
}

__unsafe static __always_inline void
ns_fd_install_c(unsigned int fd, const struct file *file)
{
	fd_install(fd, (struct file *)file);
}

__unsafe static __always_inline bool
ns_is_subdir_c(const struct dentry *new_dentry, const struct dentry *old_dentry)
{
	return is_subdir((struct dentry *)new_dentry, (struct dentry *)old_dentry);
}

__unsafe static __always_inline int
ns_filename_lookup_c(int dfd, const struct filename *__safec_nullable name,
		     unsigned flags, struct path *path,
		     struct path *__safec_nullable root)
{
	return filename_lookup(dfd, (struct filename *)name, flags, path, root);
}

__unsafe static __always_inline int
ns_security_sb_show_options_c(const struct seq_file *m,
			      const struct super_block *sb)
{
	return security_sb_show_options((struct seq_file *)m,
					(struct super_block *)sb);
}

__unsafe static __always_inline void
ns_putname_c(const struct filename *__safec_nullable name)
{
	putname((struct filename *)name);
}

__unsafe static __always_inline void
ns_seq_puts_c(const struct seq_file *m, const char *s)
{
	seq_puts((struct seq_file *)m, s);
}

__unsafe static __always_inline struct file *
ns_fd_file(struct fd *f)
{
	return fd_file(*f);
}

__unsafe static __always_inline void
ns_copy_fd_path_get(struct fd f, struct path *dst)
{
	*dst = fd_file(f)->f_path;
	path_get(dst);
}

__unsafe static __always_inline const struct path *
ns_fd_path_ptr(const struct fd *f)
{
	return &fd_file(*f)->f_path;
}

static __always_inline struct file *
ns_dentry_open_fc(const struct path *path, const struct fs_context *fc)
{
	__unsafe { return dentry_open(path, O_PATH, fc->cred); }
}

__unsafe static __always_inline struct fs_context *
ns_fd_fscontext(struct fd *f)
{
	struct file *file = fd_file(*f);

	if (file->f_op != &fscontext_fops)
		return ERR_PTR(-EINVAL);
	return file->private_data;
}

static __always_inline bool
ns_kattr_has_idmap(const struct mount_kattr *kattr)
{
	return kattr->mnt_idmap != NULL;
}

static __always_inline bool
ns_kattr_eq_userns(const struct mount_kattr *kattr, const struct user_namespace *fs_userns)
{
	return kattr->mnt_userns == fs_userns;
}

static __always_inline int
ns_alloc_kattr_idmap(struct mount_kattr *kattr)
{
	struct user_namespace *__safec_nullable mnt_userns;

	__unsafe { mnt_userns = kattr->mnt_userns; }
	if (mnt_userns) {
		const struct mnt_idmap *mnt_idmap = alloc_mnt_idmap(mnt_userns);

		if (IS_ERR(mnt_idmap))
			return PTR_ERR(mnt_idmap);
		kattr->mnt_idmap = mnt_idmap;
	}
	return 0;
}

__unsafe static __always_inline void
ns_set_kattr_nop_idmap(struct mount_kattr *kattr)
{
	kattr->mnt_idmap = &nop_mnt_idmap;
}

__unsafe static __always_inline struct user_namespace *
ns_to_user_ns(struct ns_common *ns)
{
	return container_of(ns, struct user_namespace, ns);
}

static __always_inline void
ns_kattr_take_userns(struct mount_kattr *kattr, struct user_namespace *mnt_userns)
{
	kattr->mnt_userns = get_user_ns(mnt_userns);
}

__unsafe static __always_inline bool
ns_sb_allows_idmap(const struct super_block *sb)
{
	return (sb->s_type->fs_flags & FS_ALLOW_IDMAP) != 0;
}

static __always_inline bool
ns_mnt_ns_capable(const struct mnt_namespace *ns, int cap, bool audit)
{
	__unsafe {
		return audit ? ns_capable(ns->user_ns, cap) :
			       ns_capable_noaudit(ns->user_ns, cap);
	}
}

__unsafe static __always_inline struct file *__safec_nullable _Owned
ns_fget_raw(unsigned int fd)
{
	return fget_raw(fd);
}

__unsafe static __always_inline void
ns_fput_owned(struct file *__safec_nullable _Owned f)
{
	if (f)
		fput(f);
}

__unsafe static __always_inline void
ns_mnt_notify_add(struct mount *m)
{
	mnt_notify_add(m);
}

__unsafe static __always_inline void
ns_link_shared_from(const struct mount *to, const struct mount *from)
{
	struct mount *mut_to = (struct mount *)to;
	struct mount *mut_from = (struct mount *)from;

	mut_to->mnt_group_id = mut_from->mnt_group_id;
	list_add(&mut_to->mnt_share, &mut_from->mnt_share);
	set_mnt_shared(mut_to);
}

__unsafe static __always_inline void
ns_set_path_dget_mnt(struct path *p, struct vfsmount *mnt)
{
	p->dentry = dget(mnt->mnt_root);
	p->mnt = mnt;
}

__unsafe static __always_inline void
ns_clone_mnt_idmap(const struct mount *mnt, const struct mount *old)
{
	((struct mount *)mnt)->mnt.mnt_idmap = mnt_idmap_get(mnt_idmap(&old->mnt));
}

__unsafe static __always_inline int
ns_show_path(struct seq_file *m, struct dentry *root)
{
	if (root->d_sb->s_op->show_path)
		return root->d_sb->s_op->show_path(m, root);
	seq_dentry(m, root, " \t\n\\");
	return 0;
}

__unsafe static __always_inline void
ns_setup_mnt_links(struct mount *m, const struct super_block *s,
		   const struct dentry *root)
{
	struct super_block *mut_s = (struct super_block *)s;
	struct dentry *mut_root = (struct dentry *)root;

	atomic_inc(&mut_s->s_active);
	m->mnt.mnt_sb = mut_s;
	m->mnt.mnt_root = dget(mut_root);
	m->mnt_mountpoint = m->mnt.mnt_root;
	m->mnt_parent = m;
}

__unsafe static __always_inline void
ns_link_cloned_mnt(const struct mount *mnt, const struct mount *old, int flag)
{
	struct mount *mut_mnt = (struct mount *)mnt;
	struct mount *mut_old = (struct mount *)old;

	if (peers(mut_mnt, mut_old))
		list_add(&mut_mnt->mnt_share, &mut_old->mnt_share);

	if ((flag & CL_SLAVE) && mut_old->mnt_group_id) {
		hlist_add_head(&mut_mnt->mnt_slave, &mut_old->mnt_slave_list);
		mut_mnt->mnt_master = mut_old;
	} else {
		struct mount *__safec_nullable master = mut_old->mnt_master;

		if (master) {
			hlist_add_behind(&mut_mnt->mnt_slave, &mut_old->mnt_slave);
			mut_mnt->mnt_master = master;
		}
	}
}
#else
#define ns_real_mount(m) real_mount(m)
#define ns_mnt_sb(m) ((m)->mnt_sb)
#define ns_mnt_root(m) ((m)->mnt_root)
#define ns_mnt_idmap(m) mnt_idmap(m)
#define ns_path_mnt(p) ((p)->mnt)
#define ns_path_dentry(p) ((p)->dentry)
#define ns_file_mnt(f) ((f)->f_path.mnt)
#define ns_file_inode(f) file_inode(f)
#define ns_file_inode_sb(f) (file_inode(f)->i_sb)
#define ns_d_inode_p(d) d_inode(d)
#define ns_d_sb(d) ((d)->d_sb)
#define ns_is_current_mnt_ns(ns) ((ns) == current->nsproxy->mnt_ns)
#define ns_seq_matches_current_ns(seq) \
	(!(seq) || ((seq) == current->nsproxy->mnt_ns->ns.ns_id))
#define ns_current_ns_capable(cap) ns_capable(current_user_ns(), (cap))
#define ns_mnt_has_parent(m) mnt_has_parent(m)
#define ns_mnt_ns_attached(m) mnt_ns_attached(m)
#define ns_is_mounted(m) is_mounted(m)
#define ns_set_write_hold(m) set_write_hold(m)
#define ns_test_write_hold(m) test_write_hold(m)
#define ns_clear_write_hold(m) clear_write_hold(m)
#define ns_test_write_hold_rcu(m) __test_write_hold(READ_ONCE((m)->mnt_pprev_for_sb))
#define ns_mntput(m) mntput(m)
#define ns_parent_mnt_ns(m) ((m)->mnt_parent->mnt_ns)
#define ns_parent_mnt_flags(m) ((m)->mnt_parent->mnt.mnt_flags)
#define ns_sb_root(sb) ((sb)->s_root)
#define ns_sb_user_ns(sb) ((sb)->s_user_ns)
#define ns_sb_umount_begin(sb) do { \
	if ((sb)->s_op->umount_begin) \
		(sb)->s_op->umount_begin(sb); \
} while (0)
#define ns_is_current_root_mnt(m) ((m) == current->fs->root.mnt)
#define ns_fc_root(fc) ((fc)->root)
#define ns_fc_source(fc) ((fc)->source)
#define ns_err_vfsmount_fc(ctx, err) ERR_PTR(err)
#define ns_err_vfsmount_type(ctx, err) ERR_PTR(err)
#define ns_err_cast_fc_type(ctx, fc) ERR_CAST(fc)
#define ns_err_vfsmount_path(ctx, err) ERR_PTR(err)
#define ns_err_cast_mount_path(ctx, m) ERR_CAST(m)
#define ns_err_mount(ctx, err) ERR_PTR(err)
#define ns_mnt_devname(m) ((m)->mnt_devname)
#define ns_mark_mnt_ns_internal(m) (real_mount(m)->mnt_ns = MNT_NS_INTERNAL)
#define ns_clear_mnt_ns(m) WRITE_ONCE(real_mount(m)->mnt_ns, NULL)
#define ns_mnt_has_ns_rcu(m) (READ_ONCE((m)->mnt_ns) != NULL)
#define ns_mnt_ns_loop_le(target_ns) \
	(current->nsproxy->mnt_ns->ns.ns_id >= (target_ns)->ns.ns_id)
#define ns_clone_priv_ns_capable(m) \
	((m)->mnt_ns && ns_capable((m)->mnt_ns->user_ns, CAP_SYS_ADMIN))
#define ns_set_mount_internal(m) ((m)->mnt_ns = MNT_NS_INTERNAL)
#define ns_d_op(d) ((d)->d_op)
#define ns_d_flags_norcu(d) (((d)->d_flags & DCACHE_NORCU) != 0)
#define ns_mnt_idmap_get_from_mnt(old) mnt_idmap_get(mnt_idmap(&(old)->mnt))
#define ns_err_mnt_ns_path(ctx, err) ERR_PTR(err)
#define ns_err_mount_path(ctx, err) ERR_PTR(err)
#define ns_err_cast_mnt_ns_mount(m) ERR_CAST(m)
#define ns_d_unlinked(d) d_unlinked(d)
#define ns_d_is_dir(d) d_is_dir(d)
#define ns_d_is_symlink(d) d_is_symlink(d)
#define ns_dget(d) dget(d)
#define ns_mnt_ns_of(m) ((m)->mnt_ns)
#define ns_mnt_master_group_id(m) (IS_MNT_SLAVE(m) ? (m)->mnt_master->mnt_group_id : 0)
#define ns_kfree_mountpoint(mp) kfree(mp)
#define ns_mnt_has_overmount(m) ((m)->overmount != NULL)
#define ns_mnt_overmount(m) ((m)->overmount)
#define ns_error_too_revealing(fc) errorfcp((fc), "VFS", "Mount too revealing")
#define ns_link_slave_from(_to, _from) do { \
	hlist_add_behind(&(_to)->mnt_slave, &(_from)->mnt_slave); \
	(_to)->mnt_master = (_from)->mnt_master; \
} while (0)
#define ns_fd_file(f) fd_file(*(f))
#define ns_copy_fd_path_get(_f, _dst) ns_copy_file_path_get(fd_file(_f), (_dst))
#define ns_fd_path_ptr(_f) (&fd_file(*(_f))->f_path)
#define ns_dentry_open_fc(_path, _fc) dentry_open((_path), O_PATH, (_fc)->cred)
#define ns_get_proc_ns_from_file(file) get_proc_ns(file_inode(file))
#define ns_is_init_user_ns(user_ns) ((user_ns) == &init_user_ns)
#define ns_dissolve_path_mnt(path) dissolve_on_fput(no_free_ptr((path)->mnt))
#define ns_copy_file_path_get(f, dst) do { \
	*(dst) = (f)->f_path; \
	path_get(dst); \
} while (0)
#define ns_file_path_ptr(f) (&(f)->f_path)
#define ns_err_cast_file_mnt_ns(ctx, ns) ERR_CAST(ns)
#define ns_get_current_fs_root(root) get_fs_root(current->fs, (root))
#define ns_inode_lock(d) inode_lock(d_inode(d))
#define ns_inode_unlock(d) inode_unlock(d_inode(d))
#define ns_mnt_ns_root(ns) ((ns)->root)
#define ns_cant_mount(d) cant_mount(d)
#define ns_sb_down_read_umount(sb) down_read(&(sb)->s_umount)
#define ns_sb_up_read_umount(sb) up_read(&(sb)->s_umount)
#define ns_mnt_mountpoint(m) ((m)->mnt_mountpoint)
#define ns_mnt_parent(m) ((m)->mnt_parent)
#define ns_is_mnt_slave(m) IS_MNT_SLAVE(m)
#define ns_sb_allows_idmap(sb) (((sb)->s_type->fs_flags & FS_ALLOW_IDMAP) != 0)
#define ns_mnt_ns_capable(ns, cap, audit) \
	((audit) ? ns_capable((ns)->user_ns, (cap)) : \
		   ns_capable_noaudit((ns)->user_ns, (cap)))
#define ns_fget_raw(fd) fget_raw(fd)
#define ns_fput_owned(f) do { if (f) fput(f); } while (0)
#define ns_mnt_notify_add(m) mnt_notify_add(m)
#define ns_link_shared_from(_to, _from) do { \
	(_to)->mnt_group_id = (_from)->mnt_group_id; \
	list_add(&(_to)->mnt_share, &(_from)->mnt_share); \
	set_mnt_shared(_to); \
} while (0)
#define ns_set_path_dget_mnt(_p, _mnt) do { \
	(_p)->dentry = dget((_mnt)->mnt_root); \
	(_p)->mnt = (_mnt); \
} while (0)
#define ns_free_kstatmount(ks) kfree(ks)
#define ns_propagation_would_overmount(_from, _to, _pmp) \
	propagation_would_overmount((_from), (_to), (_pmp)->mp)
#define ns_clone_mnt_idmap(mnt, old) \
	((mnt)->mnt.mnt_idmap = mnt_idmap_get(mnt_idmap(&(old)->mnt)))
#define ns_show_path(m, root) ({ \
	((root)->d_sb->s_op->show_path ? \
		(root)->d_sb->s_op->show_path((m), (root)) : \
		(seq_dentry((m), (root), " \t\n\\"), 0)); \
})
#define ns_mnt_set_expire(mnt, expiry_list) list_add_tail(&real_mount(mnt)->mnt_expire, (expiry_list))
#define ns_mnt_has_ns(m) ((m)->mnt_ns != NULL)
#define ns_d_mountpoint(d) d_mountpoint(d)
#define ns_anon_ns_root(m) anon_ns_root(m)
#define ns_sb_ns_capable(sb, cap) ns_capable((sb)->s_user_ns, (cap))
#define ns_preempt_enable() preempt_enable()
#define ns_check_mnt(mnt) ((mnt)->mnt_ns == current->nsproxy->mnt_ns)
#define ns_path_is_mountpoint_locked(path) __path_is_mountpoint(path)
#define ns_setup_mnt_links(m, s, root) do { \
	atomic_inc(&(s)->s_active); \
	(m)->mnt.mnt_sb = (s); \
	(m)->mnt.mnt_root = dget(root); \
	(m)->mnt_mountpoint = (m)->mnt.mnt_root; \
	(m)->mnt_parent = (m); \
} while (0)
#define ns_link_cloned_mnt(mnt, old, flag) do { \
	if (peers((mnt), (old))) \
		list_add(&(mnt)->mnt_share, &(old)->mnt_share); \
	if (((flag) & CL_SLAVE) && (old)->mnt_group_id) { \
		hlist_add_head(&(mnt)->mnt_slave, &(old)->mnt_slave_list); \
		(mnt)->mnt_master = (old); \
	} else { \
		struct mount *master = (old)->mnt_master; \
		if (master) { \
			hlist_add_behind(&(mnt)->mnt_slave, &(old)->mnt_slave); \
			(mnt)->mnt_master = master; \
		} \
	} \
} while (0)
#endif

#ifdef __SAFE_C__
__unsafe
#endif
static void mnt_ns_release(struct mnt_namespace *__safec_nullable ns)
{
	/* keep alive for {list,stat}mount() */
	if (ns && refcount_dec_and_test(&ns->passive)) {
		put_user_ns(ns->user_ns);
		kfree(ns);
	}
}
DEFINE_FREE(mnt_ns_release, struct mnt_namespace *,
	    if (!IS_ERR(_T)) mnt_ns_release(_T))

#ifdef __SAFE_C__
__unsafe
#endif
static void mnt_ns_release_rcu(struct rcu_head *rcu)
{
	mnt_ns_release(container_of(rcu, struct mnt_namespace, ns.ns_rcu));
}

static void mnt_ns_tree_remove(struct mnt_namespace *ns)
{
	/* remove from global mount namespace list */
	if (ns_tree_active(ns))
		ns_tree_remove(ns);

	call_rcu(&ns->ns.ns_rcu, mnt_ns_release_rcu);
}

/*
 * Lookup a mount namespace by id and take a passive reference count. Taking a
 * passive reference means the mount namespace can be emptied if e.g., the last
 * task holding an active reference exits. To access the mounts of the
 * namespace the @namespace_sem must first be acquired. If the namespace has
 * already shut down before acquiring @namespace_sem, {list,stat}mount() will
 * see that the mount rbtree of the namespace is empty.
 *
 * Note the lookup is lockless protected by a sequence counter. We only
 * need to guard against false negatives as false positives aren't
 * possible. So if we didn't find a mount namespace and the sequence
 * counter has changed we need to retry. If the sequence counter is
 * still the same we know the search actually failed.
 */
#ifdef __SAFE_C__
__unsafe
#endif
static struct mnt_namespace *__safec_nullable lookup_mnt_ns(u64 mnt_ns_id)
{
	struct mnt_namespace *mnt_ns;
	struct ns_common *ns;

	rcu_read_lock();
	ns = ns_tree_lookup_rcu(mnt_ns_id, CLONE_NEWNS);
	if (!ns) {
		rcu_read_unlock();
		return NULL;
	}

	/*
	 * The last reference count is put with RCU delay so we can
	 * unconditonally acquire a reference here.
	 */
	mnt_ns = container_of(ns, struct mnt_namespace, ns);
	refcount_inc(&mnt_ns->passive);
	rcu_read_unlock();
	return mnt_ns;
}

static inline void lock_mount_hash(void)
{
	write_seqlock(&mount_lock);
}

static inline void unlock_mount_hash(void)
{
	write_sequnlock(&mount_lock);
}

#ifdef __SAFE_C__
__unsafe
#endif
static inline struct hlist_head *m_hash(struct vfsmount *mnt, struct dentry *dentry)
{
	unsigned long tmp = ((unsigned long)mnt / L1_CACHE_BYTES);
	tmp += ((unsigned long)dentry / L1_CACHE_BYTES);
	tmp = tmp + (tmp >> m_hash_shift);
#ifdef __SAFE_C__
	{
		struct hlist_head *__unsafe_indexable ht = mount_hashtable;

		return __unsafe_forge_single(struct hlist_head *,
					     ht + (tmp & m_hash_mask));
	}
#else
	return &mount_hashtable[tmp & m_hash_mask];
#endif
}

#ifdef __SAFE_C__
__unsafe
#endif
static inline struct hlist_head *mp_hash(struct dentry *dentry)
{
	unsigned long tmp = ((unsigned long)dentry / L1_CACHE_BYTES);
	tmp = tmp + (tmp >> mp_hash_shift);
#ifdef __SAFE_C__
	{
		struct hlist_head *__unsafe_indexable ht = mountpoint_hashtable;

		return __unsafe_forge_single(struct hlist_head *,
					     ht + (tmp & mp_hash_mask));
	}
#else
	return &mountpoint_hashtable[tmp & mp_hash_mask];
#endif
}

/*
 * What an unmounted mount leaves behind at its unmounted parent instead of
 * staying attached to it. A lookup on the parent at the mountpoint finds
 * a stand-in for as long as the cover is there. The parent frees it.
 */
struct mnt_cover {
	struct hlist_node node;		/* parent->mnt_covers, RCU */
	struct hlist_node pin;		/* mp->m_covers, keeps the mountpoint */
	struct dentry *_Unchecked dentry;
	struct mountpoint *_Unchecked mp;
	struct rcu_head rcu;
};

__unsafe static __always_inline int ns_xa_alloc_mnt_id(struct mount *mnt)
{
	return __xa_alloc(&mnt_id_xa, &mnt->mnt_id, mnt, xa_limit_31b,
			  GFP_KERNEL);
}

static int mnt_alloc_id(struct mount *mnt)
{
	int res;

	xa_lock(&mnt_id_xa);
	res = ns_xa_alloc_mnt_id(mnt);
	if (!res)
		mnt->mnt_id_unique = ++mnt_id_ctr;
	xa_unlock(&mnt_id_xa);
	return res;
}

static void mnt_free_id(struct mount *mnt)
{
	xa_erase(&mnt_id_xa, mnt->mnt_id);
}

/*
 * Allocate a new peer group ID
 */
static int mnt_alloc_group_id(struct mount *mnt)
{
	int res = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);

	if (res < 0)
		return res;
	mnt->mnt_group_id = res;
	return 0;
}

/*
 * Release a peer group ID
 */
void mnt_release_group_id(struct mount *mnt)
{
	ida_free(&mnt_group_ida, mnt->mnt_group_id);
	mnt->mnt_group_id = 0;
}

#ifdef __SAFE_C__
__unsafe
#endif
static inline void mnt_inc_count(struct mount *mnt)
{
#ifdef CONFIG_SMP
	this_cpu_inc(mnt->mnt_pcp->mnt_gets);
#else
	preempt_disable();
	mnt->mnt_count++;
	preempt_enable();
#endif
}

#ifdef __SAFE_C__
__unsafe
#endif
static inline void mnt_dec_count(struct mount *mnt)
{
#ifdef CONFIG_SMP
	this_cpu_inc(mnt->mnt_pcp->mnt_puts);
#else
	preempt_disable();
	mnt->mnt_count--;
	preempt_enable();
#endif
}

/*
 * vfsmount lock must be held for write
 */
#ifdef CONFIG_SMP
__unsafe
#endif
int mnt_get_count(struct mount *mnt)
{
#ifdef CONFIG_SMP
	unsigned int gets = 0, puts = 0;
	int cpu;

	/* puts first, so a put counted here has its get counted below */
	for_each_possible_cpu(cpu)
		puts += per_cpu_ptr(mnt->mnt_pcp, cpu)->mnt_puts;
	/*
	 * Pairs with the smp_wmb() in mntput_no_expire() and with the
	 * smp_mb() in __legitimize_mnt().
	 */
	smp_mb();
	for_each_possible_cpu(cpu)
		gets += per_cpu_ptr(mnt->mnt_pcp, cpu)->mnt_gets;

	return gets - puts;
#else
	return mnt->mnt_count;
#endif
}

#ifdef __SAFE_C__
__unsafe
#endif
static struct mount *__safec_nullable alloc_vfsmnt(const char *__safec_nullable name)
{
#ifdef __SAFE_C__
	struct mount *mnt = mnt_cache ?
		__unsafe_forge_single(struct mount *,
				      kmem_cache_zalloc(mnt_cache, GFP_KERNEL)) :
		NULL;
#else
	struct mount *mnt = kmem_cache_zalloc(mnt_cache, GFP_KERNEL);
#endif
	if (mnt) {
		int err;

		mnt->mnt_cover = kzalloc_obj(struct mnt_cover, GFP_KERNEL_ACCOUNT);
		if (!mnt->mnt_cover)
			goto out_free_cache;

		err = mnt_alloc_id(mnt);
		if (err)
			goto out_free_cache;

		if (name)
			mnt->mnt_devname = kstrdup_const(name,
							 GFP_KERNEL_ACCOUNT);
		else
			mnt->mnt_devname = "none";
		if (!mnt->mnt_devname)
			goto out_free_id;

#ifdef CONFIG_SMP
		mnt->mnt_pcp = alloc_percpu(struct mnt_pcp);
		if (!mnt->mnt_pcp)
			goto out_free_devname;

		this_cpu_inc(mnt->mnt_pcp->mnt_gets);
#else
		mnt->mnt_count = 1;
		mnt->mnt_writers = 0;
#endif

		INIT_HLIST_NODE(&mnt->mnt_hash);
		INIT_LIST_HEAD(&mnt->mnt_child);
		INIT_LIST_HEAD(&mnt->mnt_mounts);
		INIT_LIST_HEAD(&mnt->mnt_list);
		INIT_LIST_HEAD(&mnt->mnt_expire);
		INIT_LIST_HEAD(&mnt->mnt_share);
		INIT_HLIST_HEAD(&mnt->mnt_slave_list);
		INIT_HLIST_NODE(&mnt->mnt_slave);
		INIT_HLIST_NODE(&mnt->mnt_mp_list);
		INIT_HLIST_HEAD(&mnt->mnt_covers);
		INIT_HLIST_NODE(&mnt->mnt_ns_visible);
#ifdef CONFIG_FSNOTIFY
		INIT_LIST_HEAD(&mnt->to_notify);
#endif
		RB_CLEAR_NODE(&mnt->mnt_node);
		mnt->mnt.mnt_idmap = &nop_mnt_idmap;
	}
	return mnt;

#ifdef CONFIG_SMP
out_free_devname:
#ifdef __SAFE_C__
	kfree_const(__unsafe_null_terminated_to_indexable(mnt->mnt_devname));
#else
	kfree_const(mnt->mnt_devname);
#endif
#endif
out_free_id:
	mnt_free_id(mnt);
out_free_cache:
	kfree(mnt->mnt_cover);
#ifdef __SAFE_C__
	__unsafe {
		if (mnt_cache)
			kmem_cache_free(mnt_cache, mnt);
	}
#else
	kmem_cache_free(mnt_cache, mnt);
#endif
	return NULL;
}

/*
 * Most r/o checks on a fs are for operations that take
 * discrete amounts of time, like a write() or unlink().
 * We must keep track of when those operations start
 * (for permission checks) and when they end, so that
 * we can determine when writes are able to occur to
 * a filesystem.
 */
/*
 * __mnt_is_readonly: check whether a mount is read-only
 * @mnt: the mount to check for its write status
 *
 * This shouldn't be used directly ouside of the VFS.
 * It does not guarantee that the filesystem will stay
 * r/w, just that it is right *now*.  This can not and
 * should not be used in place of IS_RDONLY(inode).
 * mnt_want/drop_write() will _keep_ the filesystem
 * r/w.
 */
bool __mnt_is_readonly(const struct vfsmount *mnt)
{
	return (mnt->mnt_flags & MNT_READONLY) || sb_rdonly(ns_mnt_sb(mnt));
}
EXPORT_SYMBOL_GPL(__mnt_is_readonly);

#ifdef CONFIG_SMP
__unsafe
#endif
static inline void mnt_inc_writers(struct mount *mnt)
{
#ifdef CONFIG_SMP
	this_cpu_inc(mnt->mnt_pcp->mnt_writers);
#else
	mnt->mnt_writers++;
#endif
}

#ifdef CONFIG_SMP
__unsafe
#endif
static inline void mnt_dec_writers(struct mount *mnt)
{
#ifdef CONFIG_SMP
	this_cpu_dec(mnt->mnt_pcp->mnt_writers);
#else
	mnt->mnt_writers--;
#endif
}

#ifdef CONFIG_SMP
__unsafe
#endif
static unsigned int mnt_get_writers(struct mount *mnt)
{
#ifdef CONFIG_SMP
	unsigned int count = 0;
	int cpu;

	for_each_possible_cpu(cpu) {
		count += per_cpu_ptr(mnt->mnt_pcp, cpu)->mnt_writers;
	}

	return count;
#else
	return mnt->mnt_writers;
#endif
}

static int mnt_is_readonly(const struct vfsmount *mnt)
{
	if (READ_ONCE(ns_mnt_sb(mnt)->s_readonly_remount))
		return 1;
	/*
	 * The barrier pairs with the barrier in sb_start_ro_state_change()
	 * making sure if we don't see s_readonly_remount set yet, we also will
	 * not see any superblock / mount flag changes done by remount.
	 * It also pairs with the barrier in sb_end_ro_state_change()
	 * assuring that if we see s_readonly_remount already cleared, we will
	 * see the values of superblock / mount flags updated by remount.
	 */
	smp_rmb();
	return __mnt_is_readonly(mnt);
}

/*
 * Most r/o & frozen checks on a fs are for operations that take discrete
 * amounts of time, like a write() or unlink().  We must keep track of when
 * those operations start (for permission checks) and when they end, so that we
 * can determine when writes are able to occur to a filesystem.
 */
/**
 * mnt_get_write_access - get write access to a mount without freeze protection
 * @m: the mount on which to take a write
 *
 * This tells the low-level filesystem that a write is about to be performed to
 * it, and makes sure that writes are allowed (mnt it read-write) before
 * returning success. This operation does not protect against filesystem being
 * frozen. When the write operation is finished, mnt_put_write_access() must be
 * called. This is effectively a refcount.
 */
int mnt_get_write_access(struct vfsmount *m)
{
	struct mount *mnt = ns_real_mount(m);
	int ret = 0;

	preempt_disable();
	mnt_inc_writers(mnt);
	/*
	 * The store to mnt_inc_writers must be visible before we pass
	 * WRITE_HOLD loop below, so that the slowpath can see our
	 * incremented count after it has set WRITE_HOLD.
	 */
	smp_mb();
	might_lock(&mount_lock.lock);
	while (ns_test_write_hold_rcu(mnt)) {
		if (!IS_ENABLED(CONFIG_PREEMPT_RT)) {
			cpu_relax();
		} else {
			/*
			 * This prevents priority inversion, if the task
			 * setting WRITE_HOLD got preempted on a remote
			 * CPU, and it prevents life lock if the task setting
			 * WRITE_HOLD has a lower priority and is bound to
			 * the same CPU as the task that is spinning here.
			 */
			preempt_enable();
			read_seqlock_excl(&mount_lock);
			read_sequnlock_excl(&mount_lock);
			preempt_disable();
		}
	}
	/*
	 * The barrier pairs with the barrier sb_start_ro_state_change() making
	 * sure that if we see WRITE_HOLD cleared, we will also see
	 * s_readonly_remount set (or even SB_RDONLY / MNT_READONLY flags) in
	 * mnt_is_readonly() and bail in case we are racing with remount
	 * read-only.
	 */
	smp_rmb();
	if (mnt_is_readonly(m)) {
		mnt_dec_writers(mnt);
		ret = -EROFS;
	}
	ns_preempt_enable();

	return ret;
}
EXPORT_SYMBOL_GPL(mnt_get_write_access);

/**
 * mnt_want_write - get write access to a mount
 * @m: the mount on which to take a write
 *
 * This tells the low-level filesystem that a write is about to be performed to
 * it, and makes sure that writes are allowed (mount is read-write, filesystem
 * is not frozen) before returning success.  When the write operation is
 * finished, mnt_drop_write() must be called.  This is effectively a refcount.
 */
int mnt_want_write(struct vfsmount *m)
{
	struct super_block *sb = ns_mnt_sb(m);
	int ret;

	sb_start_write(sb);
	ret = mnt_get_write_access(m);
	if (ret)
		sb_end_write(ns_mnt_sb(m));
	return ret;
}
EXPORT_SYMBOL_GPL(mnt_want_write);

/**
 * mnt_get_write_access_file - get write access to a file's mount
 * @file: the file who's mount on which to take a write
 *
 * This is like mnt_get_write_access, but if @file is already open for write it
 * skips incrementing mnt_writers (since the open file already has a reference)
 * and instead only does the check for emergency r/o remounts.  This must be
 * paired with mnt_put_write_access_file.
 */
int mnt_get_write_access_file(struct file *file)
{
	struct vfsmount *__safec_nullable mnt = ns_file_mnt(file);

	if (!mnt)
		return -EINVAL;
	if (file->f_mode & FMODE_WRITER) {
		/*
		 * Superblock may have become readonly while there are still
		 * writable fd's, e.g. due to a fs error with errors=remount-ro
		 */
		if (__mnt_is_readonly(mnt))
			return -EROFS;
		return 0;
	}
	return mnt_get_write_access(mnt);
}

/**
 * mnt_want_write_file - get write access to a file's mount
 * @file: the file who's mount on which to take a write
 *
 * This is like mnt_want_write, but if the file is already open for writing it
 * skips incrementing mnt_writers (since the open file already has a reference)
 * and instead only does the freeze protection and the check for emergency r/o
 * remounts.  This must be paired with mnt_drop_write_file.
 */
int mnt_want_write_file(struct file *file)
{
	struct super_block *sb = ns_file_inode_sb(file);
	int ret;

	sb_start_write(sb);
	ret = mnt_get_write_access_file(file);
	if (ret)
		sb_end_write(ns_file_inode_sb(file));
	return ret;
}
EXPORT_SYMBOL_GPL(mnt_want_write_file);

/**
 * mnt_put_write_access - give up write access to a mount
 * @mnt: the mount on which to give up write access
 *
 * Tells the low-level filesystem that we are done
 * performing writes to it.  Must be matched with
 * mnt_get_write_access() call above.
 */
void mnt_put_write_access(struct vfsmount *mnt)
{
	preempt_disable();
	mnt_dec_writers(ns_real_mount(mnt));
	ns_preempt_enable();
}
EXPORT_SYMBOL_GPL(mnt_put_write_access);

/**
 * mnt_drop_write - give up write access to a mount
 * @mnt: the mount on which to give up write access
 *
 * Tells the low-level filesystem that we are done performing writes to it and
 * also allows filesystem to be frozen again.  Must be matched with
 * mnt_want_write() call above.
 */
void mnt_drop_write(struct vfsmount *mnt)
{
	mnt_put_write_access(mnt);
	sb_end_write(ns_mnt_sb(mnt));
}
EXPORT_SYMBOL_GPL(mnt_drop_write);

void mnt_put_write_access_file(struct file *file)
{
	if (!(file->f_mode & FMODE_WRITER)) {
		struct vfsmount *__safec_nullable mnt = ns_file_mnt(file);

		if (mnt)
			mnt_put_write_access(mnt);
	}
}

void mnt_drop_write_file(struct file *file)
{
	mnt_put_write_access_file(file);
	sb_end_write(ns_file_inode_sb(file));
}
EXPORT_SYMBOL(mnt_drop_write_file);

/**
 * mnt_hold_writers - prevent write access to the given mount
 * @mnt: mnt to prevent write access to
 *
 * Prevents write access to @mnt if there are no active writers for @mnt.
 * This function needs to be called and return successfully before changing
 * properties of @mnt that need to remain stable for callers with write access
 * to @mnt.
 *
 * After this functions has been called successfully callers must pair it with
 * a call to mnt_unhold_writers() in order to stop preventing write access to
 * @mnt.
 *
 * Context: This function expects to be in mount_locked_reader scope serializing
 *          setting WRITE_HOLD.
 * Return: On success 0 is returned.
 *	   On error, -EBUSY is returned.
 */
static inline int mnt_hold_writers(struct mount *mnt)
{
	ns_set_write_hold(mnt);
	/*
	 * After storing WRITE_HOLD, we'll read the counters. This store
	 * should be visible before we do.
	 */
	smp_mb();

	/*
	 * With writers on hold, if this value is zero, then there are
	 * definitely no active writers (although held writers may subsequently
	 * increment the count, they'll have to wait, and decrement it after
	 * seeing MNT_READONLY).
	 *
	 * It is OK to have counter incremented on one CPU and decremented on
	 * another: the sum will add up correctly. The danger would be when we
	 * sum up each counter, if we read a counter before it is incremented,
	 * but then read another CPU's count which it has been subsequently
	 * decremented from -- we would see more decrements than we should.
	 * WRITE_HOLD protects against this scenario, because
	 * mnt_want_write first increments count, then smp_mb, then spins on
	 * WRITE_HOLD, so it can't be decremented by another CPU while
	 * we're counting up here.
	 */
	if (mnt_get_writers(mnt) > 0)
		return -EBUSY;

	return 0;
}

/**
 * mnt_unhold_writers - stop preventing write access to the given mount
 * @mnt: mnt to stop preventing write access to
 *
 * Stop preventing write access to @mnt allowing callers to gain write access
 * to @mnt again.
 *
 * This function can only be called after a call to mnt_hold_writers().
 *
 * Context: This function expects to be in the same mount_locked_reader scope
 * as the matching mnt_hold_writers().
 */
static inline void mnt_unhold_writers(struct mount *mnt)
{
	if (!ns_test_write_hold(mnt))
		return;
	/*
	 * MNT_READONLY must become visible before ~WRITE_HOLD, so writers
	 * that become unheld will see MNT_READONLY.
	 */
	smp_wmb();
	ns_clear_write_hold(mnt);
}

#ifdef __SAFE_C__
__unsafe
#endif
static inline void mnt_del_instance(struct mount *m)
{
	struct mount *__safec_nullable *__safec_nullable p = m->mnt_pprev_for_sb;
	struct mount *__safec_nullable next = m->mnt_next_for_sb;

	if (next)
		next->mnt_pprev_for_sb = p;
	if (p)
		*p = next;
}

#ifdef __SAFE_C__
__unsafe
#endif
static inline void mnt_add_instance(struct mount *m, struct super_block *s)
{
	struct mount *__safec_nullable first = s->s_mounts;

	if (first)
		first->mnt_pprev_for_sb = &m->mnt_next_for_sb;
	m->mnt_next_for_sb = first;
	m->mnt_pprev_for_sb = &s->s_mounts;
	s->s_mounts = m;
}

static int mnt_make_readonly(struct mount *mnt)
{
	int ret;

	ret = mnt_hold_writers(mnt);
	if (!ret)
		mnt->mnt.mnt_flags |= MNT_READONLY;
	mnt_unhold_writers(mnt);
	return ret;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int ns_sb_remount_ro_locked(struct super_block *sb)
{
	int err = 0;

	for (struct mount *__safec_nullable m = sb->s_mounts; m; m = m->mnt_next_for_sb) {
		if (!(m->mnt.mnt_flags & MNT_READONLY)) {
			err = mnt_hold_writers(m);
			if (err)
				break;
		}
	}
	if (!err && atomic_long_read(&sb->s_remove_count))
		err = -EBUSY;

	if (!err)
		sb_start_ro_state_change(sb);
	for (struct mount *__safec_nullable m = sb->s_mounts; m; m = m->mnt_next_for_sb) {
		if (ns_test_write_hold(m))
			ns_clear_write_hold(m);
	}
	return err;
}
#endif

int sb_prepare_remount_readonly(struct super_block *sb)
{
	int err = 0;

	/* Racy optimization.  Recheck the counter under WRITE_HOLD */
	if (atomic_long_read(&sb->s_remove_count))
		return -EBUSY;

	read_seqlock_excl(&mount_lock);
#ifdef __SAFE_C__
	err = ns_sb_remount_ro_locked(sb);
#else
	for (struct mount *__safec_nullable m = sb->s_mounts; m; m = m->mnt_next_for_sb) {
		if (!(m->mnt.mnt_flags & MNT_READONLY)) {
			err = mnt_hold_writers(m);
			if (err)
				break;
		}
	}
	if (!err && atomic_long_read(&sb->s_remove_count))
		err = -EBUSY;

	if (!err)
		sb_start_ro_state_change(sb);
	for (struct mount *__safec_nullable m = sb->s_mounts; m; m = m->mnt_next_for_sb) {
		if (test_write_hold(m))
			clear_write_hold(m);
	}
#endif
	read_sequnlock_excl(&mount_lock);

	return err;
}

#ifdef __SAFE_C__
__unsafe
#endif
static void free_vfsmnt(struct mount *mnt)
{
	mnt_idmap_put(ns_mnt_idmap(&mnt->mnt));
	/* NULL if it left it behind */
	kfree(mnt->mnt_cover);
#ifdef __SAFE_C__
	kfree_const(__unsafe_null_terminated_to_indexable(mnt->mnt_devname));
#else
	kfree_const(mnt->mnt_devname);
#endif
#ifdef CONFIG_SMP
	free_percpu(mnt->mnt_pcp);
#endif
	if (mnt_cache)
		kmem_cache_free(mnt_cache, mnt);
}

#ifdef __SAFE_C__
__unsafe
#endif
static void delayed_free_vfsmnt(struct rcu_head *head)
{
	free_vfsmnt(container_of(head, struct mount, mnt_rcu));
}

/* call under rcu_read_lock */
int __legitimize_mnt(struct vfsmount *bastard, unsigned seq)
{
	struct mount *mnt;
	if (read_seqretry(&mount_lock, seq))
		return 1;
	if (bastard == NULL)
		return 0;
	mnt = ns_real_mount(bastard);
	mnt_inc_count(mnt);
	smp_mb();	/* pairs with the smp_mb() in mnt_get_count() */
	if (likely(!read_seqretry(&mount_lock, seq)))
		return 0;
	lock_mount_hash();
	if (unlikely(bastard->mnt_flags & (MNT_SYNC_UMOUNT | MNT_DOOMED))) {
		mnt_dec_count(mnt);
		unlock_mount_hash();
		return 1;
	}
	unlock_mount_hash();
	/* caller will mntput() */
	return -1;
}

/* call under rcu_read_lock */
static bool legitimize_mnt(struct vfsmount *__safec_nullable bastard, unsigned seq)
{
	int res = __legitimize_mnt(bastard, seq);
	if (likely(!res))
		return true;
	if (unlikely(res < 0)) {
		rcu_read_unlock();
		if (bastard)
			mntput(bastard);
		rcu_read_lock();
	}
	return false;
}

/**
 * __lookup_mnt - mount hash lookup
 * @mnt:	parent mount
 * @dentry:	dentry of mountpoint
 *
 * If @mnt has a child mount @c mounted on @dentry find and return it.
 * If @mnt is unmounted and a child that was unmounted with it left its
 * cover behind at @dentry, return the stand-in for it instead: knullfs
 * for a directory, its regular file for anything else.
 * Caller must either hold the spinlock component of @mount_lock or
 * hold rcu_read_lock(), sample the seqcount component before the call
 * and recheck it afterwards.
 *
 * Return: The child of @mnt mounted on @dentry, a stand-in or %NULL.
 */
#ifdef __SAFE_C__
__unsafe
#endif
struct mount *__lookup_mnt(struct vfsmount *mnt, struct dentry *dentry)
{
	struct hlist_head *head = m_hash(mnt, dentry);
	struct mnt_cover *cover;
	struct mount *p;

	hlist_for_each_entry_rcu(p, head, mnt_hash)
		if (&p->mnt_parent->mnt == mnt && p->mnt_mountpoint == dentry)
			return p;
	/* an unmounted mount keeps the covers its unmounted children left */
	/* a lockless caller rechecks mount_lock after a miss, a stale flag is harmless */
	if (unlikely(data_race(mnt->mnt_flags) & MNT_UMOUNT)) {
		hlist_for_each_entry_rcu(cover, &real_mount(mnt)->mnt_covers, node)
			if (cover->dentry == dentry) {
				if (d_is_dir(dentry)) {
#ifdef __SAFE_C__
					if (!knullfs)
						__unsafe { return 0; }
#endif
					return real_mount(knullfs);
				}
#ifdef __SAFE_C__
				if (!knullfs_file)
					__unsafe { return 0; }
#endif
				return real_mount(knullfs_file);
			}
	}
#ifdef __SAFE_C__
	__unsafe { return 0; }
#else
	return NULL;
#endif
}

/**
 * lookup_mnt - Return the child mount mounted at given location
 * @path:	location in the namespace
 *
 * Acquires and returns a new reference to mount at given location
 * or %NULL if nothing is mounted there.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline bool
ns_legitimize_mnt_c(const struct vfsmount *__safec_nullable m, unsigned seq)
{
	return legitimize_mnt((struct vfsmount *)m, seq);
}

__unsafe static __always_inline struct mount *__safec_nullable
ns_lookup_mnt_c(const struct vfsmount *mnt, const struct dentry *dentry)
{
	return __lookup_mnt((struct vfsmount *)mnt, (struct dentry *)dentry);
}
#else
#define ns_legitimize_mnt_c(m, seq) legitimize_mnt((m), (seq))
#define ns_lookup_mnt_c(mnt, dentry) __lookup_mnt((mnt), (dentry))
#endif

struct vfsmount *lookup_mnt(const struct path *path)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable path_dentry = ns_path_dentry(path);
	struct mount *child_mnt;
	struct vfsmount *__safec_nullable m = NULL;
	unsigned seq;

	if (!path_mnt || !path_dentry)
		goto out;

	rcu_read_lock();
	do {
		seq = read_seqbegin(&mount_lock);
		child_mnt = ns_lookup_mnt_c(path_mnt, path_dentry);
		m = child_mnt ? &child_mnt->mnt : NULL;
	} while (!ns_legitimize_mnt_c(m, seq));
	rcu_read_unlock();
out:
#ifdef __SAFE_C__
	if (!m)
		__unsafe { return 0; }
#endif
	return m;
}

/*
 * __is_local_mountpoint - Test to see if dentry is a mountpoint in the
 *                         current mount namespace.
 *
 * The common case is dentries are not mountpoints at all and that
 * test is handled inline.  For the slow case when we are actually
 * dealing with a mountpoint of some kind, walk through all of the
 * mounts in the current mount namespace and test to see if the dentry
 * is a mountpoint.
 *
 * The mount_hashtable is not usable in the context because we
 * need to identify all mounts that may be in the current mount
 * namespace not just a mount that happens to have some specified
 * parent mount.
 */
#ifdef __SAFE_C__
__unsafe
#endif
bool __is_local_mountpoint(const struct dentry *dentry)
{
	struct mnt_namespace *ns = current->nsproxy->mnt_ns;
	struct mount *mnt, *n;
	bool found = false;

	down_read(&namespace_sem);
	rbtree_postorder_for_each_entry_safe(mnt, n, &ns->mounts, mnt_node) {
		if (mnt->mnt_mountpoint == dentry) {
			found = true;
			break;
		}
	}
	up_read(&namespace_sem);
	return found;
}

struct pinned_mountpoint {
	struct hlist_node node;
	struct mountpoint *_Unchecked mp;
	struct mount *_Unchecked parent;
};

static void attach_mnt(struct mount *mnt, struct mount *parent,
		       struct mountpoint *mp);

#ifdef __SAFE_C__
static __always_inline struct mount *
ns_mp_parent(const struct pinned_mountpoint *mp)
{
	__unsafe { return mp->parent; }
}

__unsafe static __always_inline void
ns_mp_set_err(struct pinned_mountpoint *mp, long err)
{
	mp->parent = ERR_PTR(err);
}

__unsafe static __always_inline void
ns_mp_set_parent(struct pinned_mountpoint *mp, const struct mount *parent)
{
	mp->parent = (struct mount *)parent;
}

static __always_inline struct dentry *
ns_mp_dentry(const struct pinned_mountpoint *mp)
{
	__unsafe { return mp->mp->m_dentry; }
}

static __always_inline void
ns_attach_mp(struct mount *mnt, struct pinned_mountpoint *mp)
{
	__unsafe { attach_mnt(mnt, mp->parent, mp->mp); }
}

static __always_inline bool
ns_propagation_would_overmount(const struct mount *from,
			       const struct mount *to,
			       const struct pinned_mountpoint *mp)
{
	__unsafe { return propagation_would_overmount(from, to, mp->mp); }
}
#else
#define ns_mp_parent(mp) ((mp)->parent)
#define ns_mp_set_err(mp, err) ((mp)->parent = ERR_PTR(err))
#define ns_mp_set_parent(mp, p) ((mp)->parent = (p))
#define ns_mp_dentry(pmp) ((pmp)->mp->m_dentry)
#define ns_attach_mp(_mnt, _pmp) attach_mnt((_mnt), (_pmp)->parent, (_pmp)->mp)
#endif

#ifdef __SAFE_C__
__unsafe
#endif
static bool lookup_mountpoint(struct dentry *dentry, struct pinned_mountpoint *m)
{
	struct hlist_head *chain = mp_hash(dentry);
	struct mountpoint *mp;

	hlist_for_each_entry(mp, chain, m_hash) {
		if (mp->m_dentry == dentry) {
			hlist_add_head(&m->node, &mp->m_list);
			m->mp = mp;
			return true;
		}
	}
	return false;
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_attach_new_mountpoint(struct dentry *dentry, struct pinned_mountpoint *m,
			 struct mountpoint *mp)
{
	read_seqlock_excl(&mount_lock);
	mp->m_dentry = dget(dentry);
	hlist_add_head(&mp->m_hash, mp_hash(dentry));
	INIT_HLIST_HEAD(&mp->m_list);
	INIT_HLIST_HEAD(&mp->m_covers);
	hlist_add_head(&m->node, &mp->m_list);
	m->mp = mp;
	read_sequnlock_excl(&mount_lock);
}
#endif

#ifdef __SAFE_C__
__unsafe
#endif
static int get_mountpoint(struct dentry *dentry, struct pinned_mountpoint *m)
{
	struct mountpoint *__safec_nullable mp = NULL;
	bool found;
	int ret;

	if (ns_d_mountpoint(dentry)) {
		/* might be worth a WARN_ON() */
		if (ns_d_unlinked(dentry))
			return -ENOENT;
mountpoint:
		read_seqlock_excl(&mount_lock);
		found = lookup_mountpoint(dentry, m);
		read_sequnlock_excl(&mount_lock);
		if (found) {
			ns_kfree_mountpoint(mp);
			return 0;
		}
	}

	if (!mp)
		mp = kmalloc_obj(struct mountpoint);
	if (!mp)
		return -ENOMEM;

	/* Exactly one processes may set d_mounted */
	ret = d_set_mounted(dentry);

	/* Someone else set d_mounted? */
	if (ret == -EBUSY)
		goto mountpoint;

	/* The dentry is not available as a mountpoint? */
	if (ret) {
		ns_kfree_mountpoint(mp);
		return ret;
	}

	/* Add the new mountpoint to the hash table */
#ifdef __SAFE_C__
	ns_attach_new_mountpoint(dentry, m, mp);
#else
	read_seqlock_excl(&mount_lock);
	mp->m_dentry = dget(dentry);
	hlist_add_head(&mp->m_hash, mp_hash(dentry));
	INIT_HLIST_HEAD(&mp->m_list);
	INIT_HLIST_HEAD(&mp->m_covers);
	hlist_add_head(&m->node, &mp->m_list);
	m->mp = mp;
	read_sequnlock_excl(&mount_lock);
#endif
	return 0;
}

/*
 * vfsmount lock must be held.  Additionally, the caller is responsible
 * for serializing calls for given disposal list.
 */
#ifdef __SAFE_C__
__unsafe
#endif
static void maybe_free_mountpoint(struct mountpoint *mp, struct list_head *list)
{
	if (hlist_empty(&mp->m_list) && hlist_empty(&mp->m_covers)) {
		struct dentry *dentry = mp->m_dentry;
		spin_lock(&dentry->d_lock);
		dentry->d_flags &= ~DCACHE_MOUNTED;
		spin_unlock(&dentry->d_lock);
		dput_to_list(dentry, list);
		hlist_del(&mp->m_hash);
		kfree(mp);
	}
}

/*
 * locks: mount_lock [read_seqlock_excl], namespace_sem [excl]
 */
static void unpin_mountpoint(struct pinned_mountpoint *m)
{
	__unsafe {
		if (m->mp) {
			hlist_del(&m->node);
			maybe_free_mountpoint(m->mp, &ex_mountpoints);
		}
	}
}

static inline int check_mnt(const struct mount *mnt)
{
	return ns_check_mnt(mnt);
}

#ifdef __SAFE_C__
__unsafe static __always_inline bool
ns_is_anon_ns_c(const struct mnt_namespace *ns)
{
	return is_anon_ns((struct mnt_namespace *)ns);
}
#endif

static inline bool check_anonymous_mnt(const struct mount *mnt)
{
	u64 seq;
#ifdef __SAFE_C__
	struct mnt_namespace *__safec_nullable ns = ns_mnt_ns_of(mnt);

	if (!ns || !ns_is_anon_ns_c(ns))
		return false;

	seq = ns->seq_origin;
#else
	if (!is_anon_ns(mnt->mnt_ns))
		return false;

	seq = mnt->mnt_ns->seq_origin;
#endif
	return ns_seq_matches_current_ns(seq);
}

/*
 * vfsmount lock must be held for write
 */
static void touch_mnt_namespace(struct mnt_namespace *__safec_nullable ns)
{
	if (ns) {
		ns->event = ++event;
		wake_up_interruptible(&ns->poll);
	}
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_touch_mnt_namespace(const struct mount *mnt)
{
	touch_mnt_namespace(mnt->mnt_ns);
}
#else
#define ns_touch_mnt_namespace(mnt) touch_mnt_namespace((mnt)->mnt_ns)
#endif

/*
 * vfsmount lock must be held for write
 */
static void __touch_mnt_namespace(struct mnt_namespace *ns)
{
	if (ns && ns->event != event) {
		ns->event = event;
		wake_up_interruptible(&ns->poll);
	}
}

/*
 * locks: mount_lock[write_seqlock]
 */
#ifdef __SAFE_C__
__unsafe
#endif
static void __umount_mnt(struct mount *mnt, struct list_head *shrink_list)
{
	struct mountpoint *mp;
	struct mount *parent = mnt->mnt_parent;
	if (unlikely(parent->overmount == mnt))
		parent->overmount = NULL;
	mnt->mnt_parent = mnt;
	mnt->mnt_mountpoint = ns_mnt_root(&mnt->mnt);
	list_del_init(&mnt->mnt_child);
	hlist_del_init_rcu(&mnt->mnt_hash);
	hlist_del_init(&mnt->mnt_mp_list);
	mp = mnt->mnt_mp;
	mnt->mnt_mp = NULL;
	maybe_free_mountpoint(mp, shrink_list);
}

/*
 * locks: mount_lock[write_seqlock], namespace_sem[excl] (for ex_mountpoints)
 */
static void umount_mnt(struct mount *mnt)
{
	__umount_mnt(mnt, &ex_mountpoints);
}

/*
 * @mnt is unmounted together with its parent and would have stayed attached
 * to it. Leave its cover behind before it is detached so that a lookup on the
 * parent at the mountpoint keeps finding a mount instead of what @mnt covered.
 *
 * locks: mount_lock[write_seqlock]
 */
#ifdef __SAFE_C__
__unsafe
#endif
static void leave_cover(struct mount *mnt)
{
	struct mnt_cover *cover = mnt->mnt_cover;

	mnt->mnt_cover = NULL;
	cover->dentry = mnt->mnt_mountpoint;
	cover->mp = mnt->mnt_mp;
	/* keeps the mountpoint once @mnt has let go of it */
	hlist_add_head(&cover->pin, &cover->mp->m_covers);
	hlist_add_head_rcu(&cover->node, &mnt->mnt_parent->mnt_covers);
}

/*
 * locks: mount_lock[write_seqlock]
 */
#ifdef __SAFE_C__
__unsafe
#endif
static void drop_cover(struct mnt_cover *cover, struct list_head *shrink_list)
{
	hlist_del_rcu(&cover->node);
	hlist_del(&cover->pin);
	maybe_free_mountpoint(cover->mp, shrink_list);
	kfree_rcu(cover, rcu);
}

/*
 * vfsmount lock must be held for write
 */
#ifdef __SAFE_C__
__unsafe
#endif
void mnt_set_mountpoint(struct mount *mnt,
			struct mountpoint *mp,
			struct mount *child_mnt)
{
	child_mnt->mnt_mountpoint = mp->m_dentry;
	child_mnt->mnt_parent = mnt;
	child_mnt->mnt_mp = mp;
	hlist_add_head(&child_mnt->mnt_mp_list, &mp->m_list);
}

#ifdef __SAFE_C__
__unsafe
#endif
static void make_visible(struct mount *mnt)
{
	struct mount *parent = mnt->mnt_parent;
	if (unlikely(mnt->mnt_mountpoint == ns_mnt_root(&parent->mnt)))
		parent->overmount = mnt;
	hlist_add_head_rcu(&mnt->mnt_hash,
			   m_hash(&parent->mnt, mnt->mnt_mountpoint));
	list_add_tail(&mnt->mnt_child, &parent->mnt_mounts);
}

/**
 * attach_mnt - mount a mount, attach to @mount_hashtable and parent's
 *              list of child mounts
 * @parent:  the parent
 * @mnt:     the new mount
 * @mp:      the new mountpoint
 *
 * Mount @mnt at @mp on @parent. Then attach @mnt
 * to @parent's child mount list and to @mount_hashtable.
 *
 * Note, when make_visible() is called @mnt->mnt_parent already points
 * to the correct parent.
 *
 * Context: This function expects namespace_lock() and lock_mount_hash()
 *          to have been acquired in that order.
 */
static void attach_mnt(struct mount *mnt, struct mount *parent,
		       struct mountpoint *mp)
{
	mnt_set_mountpoint(parent, mp, mnt);
	make_visible(mnt);
}

#ifdef __SAFE_C__
__unsafe
#endif
void mnt_change_mountpoint(struct mount *parent, struct mountpoint *mp, struct mount *mnt)
{
	struct mountpoint *old_mp = mnt->mnt_mp;
	struct mount *old_parent = mnt->mnt_parent;

	if (old_parent->overmount == mnt)
		old_parent->overmount = NULL;
	list_del_init(&mnt->mnt_child);
	hlist_del_init(&mnt->mnt_mp_list);
	hlist_del_init_rcu(&mnt->mnt_hash);

	attach_mnt(mnt, parent, mp);

	maybe_free_mountpoint(old_mp, &ex_mountpoints);
}

#ifdef __SAFE_C__
__unsafe
#endif
static inline struct mount *__safec_nullable node_to_mount(struct rb_node *__safec_nullable node)
{
	return node ? rb_entry(node, struct mount, mnt_node) : NULL;
}

#ifdef __SAFE_C__
__unsafe
#endif
static void mnt_add_to_ns(struct mnt_namespace *ns, struct mount *mnt)
{
	struct rb_node **link = &ns->mounts.rb_node;
	struct rb_node *parent = NULL;
	bool mnt_first_node = true, mnt_last_node = true;

	WARN_ON(mnt_ns_attached(mnt));
	WRITE_ONCE(mnt->mnt_ns, ns);
	while (*link) {
		parent = *link;
		if (mnt->mnt_id_unique < rb_entry(parent, struct mount, mnt_node)->mnt_id_unique) {
			link = &parent->rb_left;
			mnt_last_node = false;
		} else {
			link = &parent->rb_right;
			mnt_first_node = false;
		}
	}

	if (mnt_last_node)
		ns->mnt_last_node = &mnt->mnt_node;
	if (mnt_first_node)
		ns->mnt_first_node = &mnt->mnt_node;
	rb_link_node(&mnt->mnt_node, parent, link);
	rb_insert_color(&mnt->mnt_node, &ns->mounts);

	if ((mnt->mnt.mnt_sb->s_type->fs_flags & FS_USERNS_MOUNT_RESTRICTED) &&
	    mnt->mnt.mnt_root == mnt->mnt.mnt_sb->s_root)
		hlist_add_head(&mnt->mnt_ns_visible, &ns->mnt_visible_mounts);

	mnt_notify_add(mnt);
}

__unsafe static struct mount *__safec_nullable
next_mnt(const struct mount *p, const struct mount *root)
{
	struct list_head *next = p->mnt_mounts.next;
	if (next == &p->mnt_mounts) {
		while (1) {
			if (p == root)
				return NULL;
			next = p->mnt_child.next;
			if (next != &p->mnt_parent->mnt_mounts)
				break;
			p = p->mnt_parent;
		}
	}
	return list_entry(next, struct mount, mnt_child);
}

#ifdef __SAFE_C__
__unsafe
#endif
static struct mount *skip_mnt_tree(struct mount *p)
{
	struct list_head *prev = p->mnt_mounts.prev;
	while (prev != &p->mnt_mounts) {
		p = list_entry(prev, struct mount, mnt_child);
		prev = p->mnt_mounts.prev;
	}
	return p;
}

/*
 * vfsmount lock must be held for write
 */
#ifdef __SAFE_C__
__unsafe
#endif
static void commit_tree(struct mount *mnt)
{
#ifdef __SAFE_C__
	struct mnt_namespace *__safec_nullable n = ns_parent_mnt_ns(mnt);

	if (!n) {
		WARN_ON_ONCE(1);
		return;
	}
#else
	struct mnt_namespace *n = mnt->mnt_parent->mnt_ns;
#endif

	if (!ns_mnt_ns_attached(mnt)) {
		for (struct mount *__safec_nullable m = mnt; m; m = next_mnt(m, mnt))
			mnt_add_to_ns(n, m);
		n->nr_mounts += n->pending_mounts;
		n->pending_mounts = 0;
	}

	make_visible(mnt);
	touch_mnt_namespace(n);
}

static void setup_mnt(struct mount *m, struct dentry *root)
{
	struct super_block *s = ns_d_sb(root);

	ns_setup_mnt_links(m, s, root);

	read_seqlock_excl(&mount_lock);
	mnt_add_instance(m, s);
	read_sequnlock_excl(&mount_lock);
}

/**
 * vfs_create_mount - Create a mount for a configured superblock
 * @fc: The configuration context with the superblock attached
 *
 * Create a mount to an already configured superblock.  If necessary, the
 * caller should invoke vfs_get_tree() before calling this.
 *
 * Note that this does not attach the mount to anything.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_setup_mnt_c(const struct mount *m, const struct dentry *root)
{
	setup_mnt((struct mount *)m, (struct dentry *)root);
}
#else
#define ns_setup_mnt_c(m, root) setup_mnt((m), (root))
#endif

struct vfsmount *vfs_create_mount(struct fs_context *fc)
{
	struct dentry *__safec_nullable root = ns_fc_root(fc);
	struct mount *__safec_nullable mnt;

	if (!root)
		return ns_err_vfsmount_fc(fc, -EINVAL);

	mnt = alloc_vfsmnt(ns_fc_source(fc));
	if (!mnt)
		return ns_err_vfsmount_fc(fc, -ENOMEM);

	if (fc->sb_flags & SB_KERNMOUNT)
		mnt->mnt.mnt_flags = MNT_INTERNAL;

	ns_setup_mnt_c(mnt, root);

	return &mnt->mnt;
}
EXPORT_SYMBOL(vfs_create_mount);

struct vfsmount *fc_mount(struct fs_context *fc)
{
	int err = vfs_get_tree(fc);
	if (!err) {
		struct dentry *__safec_nullable root = ns_fc_root(fc);

		if (!root)
			return ns_err_vfsmount_fc(fc, -EINVAL);
		up_write(&ns_d_sb(root)->s_umount);
		return vfs_create_mount(fc);
	}
	return ns_err_vfsmount_fc(fc, err);
}
EXPORT_SYMBOL(fc_mount);

struct vfsmount *fc_mount_longterm(struct fs_context *fc)
{
	struct vfsmount *mnt = fc_mount(fc);
	if (!IS_ERR(mnt))
		ns_mark_mnt_ns_internal(mnt);
	return mnt;
}
EXPORT_SYMBOL(fc_mount_longterm);

#ifdef __SAFE_C__
__unsafe
#endif
struct vfsmount *vfs_kern_mount(struct file_system_type *type,
				int flags, const char *name,
				void *data)
{
	struct fs_context *fc;
	struct vfsmount *__single mnt;
	int ret = 0;

	if (!type)
		return ns_err_vfsmount_type(type, -EINVAL);

	fc = fs_context_for_mount(type, flags);
	if (IS_ERR(fc))
		return ns_err_cast_fc_type(type, fc);

	if (name)
		ret = vfs_parse_fs_string(fc, "source", name);
	if (!ret)
		ret = parse_monolithic_mount_data(fc, data);
	if (!ret)
		mnt = fc_mount(fc);
	else
		mnt = ns_err_vfsmount_type(type, ret);

	put_fs_context(fc);
	return mnt;
}
EXPORT_SYMBOL_GPL(vfs_kern_mount);

static struct mount *clone_mnt(struct mount *old, struct dentry *root,
					int flag)
{
	struct mount *__safec_nullable mnt;
	int err;

	mnt = alloc_vfsmnt(ns_mnt_devname(old));
	if (!mnt)
		return ns_err_mount(old, -ENOMEM);

	mnt->mnt.mnt_flags = READ_ONCE(old->mnt.mnt_flags) &
			     ~MNT_INTERNAL_FLAGS;
	mnt->mnt_t_flags = old->mnt_t_flags & T_UNBINDABLE;

	if (flag & (CL_SLAVE | CL_PRIVATE))
		mnt->mnt_group_id = 0; /* not a peer of original */
	else
		mnt->mnt_group_id = old->mnt_group_id;

	if ((flag & CL_MAKE_SHARED) && !mnt->mnt_group_id) {
		err = mnt_alloc_group_id(mnt);
		if (err)
			goto out_free;
	}

	if (mnt->mnt_group_id)
		set_mnt_shared(mnt);

	ns_clone_mnt_idmap(mnt, old);

	setup_mnt(mnt, root);

	if (flag & CL_PRIVATE)	// we are done with it
		return mnt;

	ns_link_cloned_mnt(mnt, old, flag);
	return mnt;

 out_free:
	mnt_free_id(mnt);
	free_vfsmnt(mnt);
	return ns_err_mount(old, err);
}

#ifdef __SAFE_C__
__unsafe static __always_inline void ns_cleanup_mnt_vfs(struct mount *mnt)
{
	fsnotify_vfsmount_delete(&mnt->mnt);
	dput(mnt->mnt.mnt_root);
	deactivate_super(mnt->mnt.mnt_sb);
	mnt_free_id(mnt);
	call_rcu(&mnt->mnt_rcu, delayed_free_vfsmnt);
}
#endif

static void cleanup_mnt(struct mount *mnt)
{
	/*
	 * The warning here probably indicates that somebody messed
	 * up a mnt_want/drop_write() pair.  If this happens, the
	 * filesystem was probably unable to make r/w->r/o transitions.
	 * The locking used to deal with mnt_count decrement provides barriers,
	 * so mnt_get_writers() below is safe.
	 */
	WARN_ON(mnt_get_writers(mnt));
	if (unlikely(mnt->mnt_pins.first))
		mnt_pin_kill(mnt);
#ifdef __SAFE_C__
	ns_cleanup_mnt_vfs(mnt);
#else
	fsnotify_vfsmount_delete(&mnt->mnt);
	dput(mnt->mnt.mnt_root);
	deactivate_super(mnt->mnt.mnt_sb);
	mnt_free_id(mnt);
	call_rcu(&mnt->mnt_rcu, delayed_free_vfsmnt);
#endif
}

#ifdef __SAFE_C__
__unsafe
#endif
static void __cleanup_mnt(struct rcu_head *head)
{
	cleanup_mnt(container_of(head, struct mount, mnt_rcu));
}

__unsafe static LLIST_HEAD(delayed_mntput_list);
#ifdef __SAFE_C__
__unsafe
#endif
static void delayed_mntput(struct work_struct *unused)
{
	struct llist_node *node = llist_del_all(&delayed_mntput_list);
	struct mount *m, *t;

	llist_for_each_entry_safe(m, t, node, mnt_llist)
		cleanup_mnt(m);
}
#ifdef __SAFE_C__
__unsafe static struct delayed_work delayed_mntput_work;
#else
static DECLARE_DELAYED_WORK(delayed_mntput_work, delayed_mntput);
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_slowpath_drop_covers(struct mount *mnt, struct list_head *list)
{
	struct mnt_cover *cover;
	struct hlist_node *n;

	hlist_for_each_entry_safe(cover, n, &mnt->mnt_covers, node)
		drop_cover(cover, list);
}

__unsafe static __always_inline void
ns_schedule_mntput_cleanup(struct mount *mnt)
{
	if (likely(!(mnt->mnt.mnt_flags & MNT_INTERNAL))) {
		struct task_struct *task = current;
		if (likely(!(task->flags & PF_KTHREAD))) {
			init_task_work(&mnt->mnt_rcu, __cleanup_mnt);
			if (!task_work_add(task, &mnt->mnt_rcu, TWA_RESUME))
				return;
		}
		if (llist_add(&mnt->mnt_llist, &delayed_mntput_list))
			schedule_delayed_work(&delayed_mntput_work, 1);
		return;
	}
	cleanup_mnt(mnt);
}
#endif

static void noinline mntput_no_expire_slowpath(struct mount *mnt)
{
	LIST_HEAD(list);
	int count;

	VFS_BUG_ON(mnt->mnt_ns);
	lock_mount_hash();
	mnt_dec_count(mnt);
	count = mnt_get_count(mnt);
	if (count != 0) {
		WARN_ON(count < 0);
		rcu_read_unlock();
		unlock_mount_hash();
		return;
	}
	if (unlikely(mnt->mnt.mnt_flags & MNT_DOOMED)) {
		rcu_read_unlock();
		unlock_mount_hash();
		return;
	}
	mnt->mnt.mnt_flags |= MNT_DOOMED;
	rcu_read_unlock();

	mnt_del_instance(mnt);
	if (unlikely(!list_empty(&mnt->mnt_expire)))
		list_del(&mnt->mnt_expire);

	/* nothing stays attached to an unmounted mount */
	VFS_WARN_ON_ONCE(!list_empty(&mnt->mnt_mounts));
#ifdef __SAFE_C__
	ns_slowpath_drop_covers(mnt, &list);
#else
	{
		struct mnt_cover *cover;
		struct hlist_node *n;

		hlist_for_each_entry_safe(cover, n, &mnt->mnt_covers, node)
			drop_cover(cover, &list);
	}
#endif
	unlock_mount_hash();
	shrink_dentry_list(&list);

#ifdef __SAFE_C__
	ns_schedule_mntput_cleanup(mnt);
#else
	if (likely(!(mnt->mnt.mnt_flags & MNT_INTERNAL))) {
		struct task_struct *task = current;
		if (likely(!(task->flags & PF_KTHREAD))) {
			init_task_work(&mnt->mnt_rcu, __cleanup_mnt);
			if (!task_work_add(task, &mnt->mnt_rcu, TWA_RESUME))
				return;
		}
		if (llist_add(&mnt->mnt_llist, &delayed_mntput_list))
			schedule_delayed_work(&delayed_mntput_work, 1);
		return;
	}
	cleanup_mnt(mnt);
#endif
}

static void mntput_no_expire(struct mount *mnt)
{
	rcu_read_lock();
	if (likely(ns_mnt_has_ns_rcu(mnt))) {
		/*
		 * Since we don't do lock_mount_hash() here,
		 * ->mnt_ns can change under us.  However, if it's
		 * non-NULL, then there's a reference that won't
		 * be dropped until after an RCU delay done after
		 * turning ->mnt_ns NULL.  So if we observe it
		 * non-NULL under rcu_read_lock(), the reference
		 * we are dropping is not the final one.
		 */
		smp_wmb();	/* pairs with the smp_mb() in mnt_get_count() */
		mnt_dec_count(mnt);
		rcu_read_unlock();
		return;
	}
	mntput_no_expire_slowpath(mnt);
}

void mntput(struct vfsmount *__safec_nullable mnt)
{
	if (mnt) {
		struct mount *m = ns_real_mount(mnt);
		/* avoid cacheline pingpong */
		if (unlikely(m->mnt_expiry_mark))
			WRITE_ONCE(m->mnt_expiry_mark, 0);
		mntput_no_expire(m);
	}
}
EXPORT_SYMBOL(mntput);

struct vfsmount *mntget(struct vfsmount *mnt)
{
	if (mnt)
		mnt_inc_count(ns_real_mount(mnt));
	return mnt;
}
EXPORT_SYMBOL(mntget);

/*
 * Make a mount point inaccessible to new lookups.
 * Because there may still be current users, the caller MUST WAIT
 * for an RCU grace period before destroying the mount point.
 */
void mnt_make_shortterm(struct vfsmount *mnt)
{
	if (mnt)
		ns_clear_mnt_ns(mnt);
}

/**
 * path_is_mountpoint() - Check if path is a mount in the current namespace.
 * @path: path to check
 *
 *  d_mountpoint() can only be used reliably to establish if a dentry is
 *  not mounted in any namespace and that common case is handled inline.
 *  d_mountpoint() isn't aware of the possibility there may be multiple
 *  mounts using a given dentry in a different namespace. This function
 *  checks if the passed in path is a mountpoint rather than the dentry
 *  alone.
 */
bool path_is_mountpoint(const struct path *path)
{
	struct dentry *__safec_nullable dentry = ns_path_dentry(path);
	unsigned seq;
	bool res;

	if (!dentry || !ns_d_mountpoint(dentry))
		return false;

	rcu_read_lock();
	do {
		seq = read_seqbegin(&mount_lock);
		res = ns_path_is_mountpoint_locked(path);
	} while (read_seqretry(&mount_lock, seq));
	rcu_read_unlock();

	return res;
}
EXPORT_SYMBOL(path_is_mountpoint);

#ifdef __SAFE_C__
__unsafe static __always_inline struct mount *
ns_clone_mnt_c(const struct mount *old, const struct dentry *root, int flag)
{
	return clone_mnt((struct mount *)old, (struct dentry *)root, flag);
}
#else
#define ns_clone_mnt_c(old, root, flag) clone_mnt((old), (root), (flag))
#endif

struct vfsmount *mnt_clone_internal(const struct path *path)
{
	struct vfsmount *__safec_nullable mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable dentry = ns_path_dentry(path);
	struct mount *p;

	if (!mnt || !dentry)
		return ns_err_vfsmount_path(path, -EINVAL);
	p = ns_clone_mnt_c(ns_real_mount(mnt), dentry, CL_PRIVATE);
	if (IS_ERR(p))
		return ns_err_cast_mount_path(path, p);
	p->mnt.mnt_flags |= MNT_INTERNAL;
	return &p->mnt;
}

/*
 * Returns the mount which either has the specified mnt_id, or has the next
 * smallest id afer the specified one.
 */
#ifdef __SAFE_C__
__unsafe
#endif
static struct mount *__safec_nullable mnt_find_id_at(struct mnt_namespace *ns, u64 mnt_id)
{
	struct rb_node *__safec_nullable node = ns->mounts.rb_node;
	struct mount *__safec_nullable ret = NULL;

	while (node) {
		struct mount *m = rb_entry(node, struct mount, mnt_node);

		if (mnt_id <= m->mnt_id_unique) {
			ret = m;
			if (mnt_id == m->mnt_id_unique)
				break;
			node = node->rb_left;
		} else {
			node = node->rb_right;
		}
	}
	return ret;
}

/*
 * Returns the mount which either has the specified mnt_id, or has the next
 * greater id before the specified one.
 */
#ifdef __SAFE_C__
__unsafe
#endif
static struct mount *__safec_nullable mnt_find_id_at_reverse(struct mnt_namespace *ns, u64 mnt_id)
{
	struct rb_node *__safec_nullable node = ns->mounts.rb_node;
	struct mount *__safec_nullable ret = NULL;

	while (node) {
		struct mount *m = rb_entry(node, struct mount, mnt_node);

		if (mnt_id >= m->mnt_id_unique) {
			ret = m;
			if (mnt_id == m->mnt_id_unique)
				break;
			node = node->rb_right;
		} else {
			node = node->rb_left;
		}
	}
	return ret;
}

#ifdef CONFIG_PROC_FS

/* iterator; we want it to have access to namespace_sem, thus here... */
#ifdef __SAFE_C__
__unsafe
#endif
static void *m_start(struct seq_file *m, loff_t *pos)
{
#ifdef __SAFE_C__
	struct proc_mounts *__single p;
	struct mount *__safec_nullable mnt;

	p = m->private;
#else
	struct proc_mounts *p = m->private;
	struct mount *mnt;
#endif

	down_read(&namespace_sem);

	mnt = mnt_find_id_at(p->ns, *pos);
	if (mnt)
		*pos = mnt->mnt_id_unique;
#ifdef __SAFE_C__
	return __unsafe_forge_single(void *, mnt);
#else
	return mnt;
#endif
}

#ifdef __SAFE_C__
__unsafe
#endif
static void *m_next(struct seq_file *m, void *v, loff_t *pos)
{
#ifdef __SAFE_C__
	struct mount *__single mnt;
	struct rb_node *__safec_nullable node;

	mnt = v;
	node = rb_next(&mnt->mnt_node);
#else
	struct mount *mnt = v;
	struct rb_node *node = rb_next(&mnt->mnt_node);
#endif

	if (node) {
		struct mount *next = rb_entry(node, struct mount, mnt_node);
		*pos = next->mnt_id_unique;
#ifdef __SAFE_C__
		return __unsafe_forge_single(void *, next);
#else
		return next;
#endif
	}

	/*
	 * No more mounts. Set pos past current mount's ID so that if
	 * iteration restarts, mnt_find_id_at() returns NULL.
	 */
	*pos = mnt->mnt_id_unique + 1;
#ifdef __SAFE_C__
	__unsafe { return __unsafe_forge_single(void *, 0); }
#else
	return NULL;
#endif
}

static void m_stop(struct seq_file *m, void *v)
{
	up_read(&namespace_sem);
}

#ifdef __SAFE_C__
__unsafe
#endif
static int m_show(struct seq_file *m, void *v)
{
#ifdef __SAFE_C__
	struct proc_mounts *__single p;
	struct mount *__single r;

	p = m->private;
	r = v;
#else
	struct proc_mounts *p = m->private;
	struct mount *r = v;
#endif
	return p->show(m, &r->mnt);
}

const struct seq_operations mounts_op = {
	.start	= m_start,
	.next	= m_next,
	.stop	= m_stop,
	.show	= m_show,
};

#endif  /* CONFIG_PROC_FS */

/**
 * may_umount_tree - check if a mount tree is busy
 * @m: root of mount tree
 *
 * This is called to check if a tree of mounts has any
 * open files, pwds, chroots or sub mounts that are
 * busy.
 */
int may_umount_tree(struct vfsmount *m)
{
	struct mount *mnt = ns_real_mount(m);
	bool busy = false;

	/* write lock needed for mnt_get_count */
	lock_mount_hash();
	for (struct mount *__safec_nullable p = mnt; p; p = next_mnt(p, mnt)) {
		if (mnt_get_count(p) > (p == mnt ? 2 : 1)) {
			busy = true;
			break;
		}
	}
	unlock_mount_hash();

	return !busy;
}

EXPORT_SYMBOL(may_umount_tree);

/**
 * may_umount - check if a mount point is busy
 * @mnt: root of mount
 *
 * This is called to check if a mount point has any
 * open files, pwds, chroots or sub mounts. If the
 * mount has sub mounts this will return busy
 * regardless of whether the sub mounts are busy.
 *
 * Doesn't take quota and stuff into account. IOW, in some cases it will
 * give false negatives. The main reason why it's here is that we need
 * a non-destructive way to look for easily umountable filesystems.
 */
int may_umount(struct vfsmount *mnt)
{
	int ret = 1;
	down_read(&namespace_sem);
	lock_mount_hash();
	if (propagate_mount_busy(ns_real_mount(mnt), 2))
		ret = 0;
	unlock_mount_hash();
	up_read(&namespace_sem);
	return ret;
}

EXPORT_SYMBOL(may_umount);

#ifdef CONFIG_FSNOTIFY
static void mnt_notify(struct mount *p)
{
#ifdef __SAFE_C__
	struct mnt_namespace *__safec_nullable pns = p->prev_ns;
	struct mnt_namespace *__safec_nullable mns = p->mnt_ns;

	if (!pns && mns) {
		fsnotify_mnt_attach(mns, &p->mnt);
	} else if (pns && !mns) {
		fsnotify_mnt_detach(pns, &p->mnt);
	} else if (pns == mns) {
		if (mns)
			fsnotify_mnt_move(mns, &p->mnt);
	} else {
		if (pns)
			fsnotify_mnt_detach(pns, &p->mnt);
		if (mns)
			fsnotify_mnt_attach(mns, &p->mnt);
	}
	p->prev_ns = mns;
#else
	if (!p->prev_ns && p->mnt_ns) {
		fsnotify_mnt_attach(p->mnt_ns, &p->mnt);
	} else if (p->prev_ns && !p->mnt_ns) {
		fsnotify_mnt_detach(p->prev_ns, &p->mnt);
	} else if (p->prev_ns == p->mnt_ns) {
		fsnotify_mnt_move(p->mnt_ns, &p->mnt);
	} else {
		fsnotify_mnt_detach(p->prev_ns, &p->mnt);
		fsnotify_mnt_attach(p->mnt_ns, &p->mnt);
	}
	p->prev_ns = p->mnt_ns;
#endif
}

static void notify_mnt_list(void)
{
	struct mount *m, *tmp;
	/*
	 * Notify about mounts that were added/reparented/detached/remain
	 * connected after unmount.
	 */
	list_for_each_entry_safe(m, tmp, &notify_list, to_notify) {
		mnt_notify(m);
		list_del_init(&m->to_notify);
	}
}

static bool need_notify_mnt_list(void)
{
	return !list_empty(&notify_list);
}
#else
static void notify_mnt_list(void)
{
}

static bool need_notify_mnt_list(void)
{
	return false;
}
#endif

static void free_mnt_ns(struct mnt_namespace *);
#ifdef __SAFE_C__
__unsafe
#endif
static void namespace_unlock(void)
{
	struct hlist_head head;
	struct hlist_node *p;
	struct mount *m;
	struct mnt_namespace *__safec_nullable ns = emptied_ns;
	LIST_HEAD(list);

	hlist_move_list(&unmounted, &head);
	list_splice_init(&ex_mountpoints, &list);
	emptied_ns = NULL;

	if (need_notify_mnt_list()) {
		/*
		 * No point blocking out concurrent readers while notifications
		 * are sent. This will also allow statmount()/listmount() to run
		 * concurrently.
		 */
		downgrade_write(&namespace_sem);
		notify_mnt_list();
		up_read(&namespace_sem);
	} else {
		up_write(&namespace_sem);
	}
	if (unlikely(ns)) {
		/* Make sure we notice when we leak mounts. */
		VFS_WARN_ON_ONCE(!mnt_ns_empty(ns));
		free_mnt_ns(ns);
	}

	shrink_dentry_list(&list);

	if (likely(hlist_empty(&head)))
		return;

	synchronize_rcu_expedited();

	hlist_for_each_entry_safe(m, p, &head, mnt_umount) {
		hlist_del(&m->mnt_umount);
		mntput(&m->mnt);
	}
}

static inline void namespace_lock(void)
{
	down_write(&namespace_sem);
}

enum umount_tree_flags {
	UMOUNT_SYNC = 1,
	UMOUNT_PROPAGATE = 2,
	UMOUNT_COVER = 4,
};

/* Do we need to leave the mountpoint on the parent covered? */
static bool needs_cover(struct mount *mnt, enum umount_tree_flags how)
{
	if (how & UMOUNT_SYNC)
		return false;
	if (!(ns_parent_mnt_flags(mnt) & MNT_UMOUNT))
		return false;
	return (how & UMOUNT_COVER) || IS_MNT_LOCKED(mnt);
}

/*
 * mount_lock must be held
 * namespace_sem must be held for write
 */
#ifdef __SAFE_C__
__unsafe
#endif
static void umount_tree(struct mount *mnt, enum umount_tree_flags how)
{
	LIST_HEAD(tmp_list);
	struct mount *p;

	if (how & UMOUNT_PROPAGATE)
		propagate_mount_unlock(mnt);

	/* Gather the mounts to umount */
	for (struct mount *__safec_nullable m = mnt; m; m = next_mnt(m, mnt)) {
		/* A mount is unmounted once. */
		VFS_WARN_ON_ONCE(m->mnt.mnt_flags & MNT_UMOUNT);
		m->mnt.mnt_flags |= MNT_UMOUNT;
		if (mnt_ns_attached(m))
			move_from_ns(m);
		list_add_tail(&m->mnt_list, &tmp_list);
	}

	/* Hide the mounts from mnt_mounts */
	list_for_each_entry(p, &tmp_list, mnt_list) {
		list_del_init(&p->mnt_child);
	}

	/* Add propagated mounts to the tmp_list */
	if (how & UMOUNT_PROPAGATE)
		propagate_umount(&tmp_list);

	bulk_make_private(&tmp_list);

	while (!list_empty(&tmp_list)) {
		struct mnt_namespace *__safec_nullable ns;
		p = list_first_entry(&tmp_list, struct mount, mnt_list);
		list_del_init(&p->mnt_expire);
		list_del_init(&p->mnt_list);
		ns = p->mnt_ns;
		if (ns) {
			ns->nr_mounts--;
			__touch_mnt_namespace(ns);
		}
		WRITE_ONCE(p->mnt_ns, NULL);
		if (how & UMOUNT_SYNC)
			p->mnt.mnt_flags |= MNT_SYNC_UMOUNT;

		if (mnt_has_parent(p)) {
			if (needs_cover(p, how))
				leave_cover(p);
			umount_mnt(p);
		}
		hlist_add_head(&p->mnt_umount, &unmounted);

		/*
		 * At this point p->mnt_ns is NULL, notification will be queued
		 * only if
		 *
		 *  - p->prev_ns is non-NULL *and*
		 *  - p->prev_ns->n_fsnotify_marks is non-NULL
		 *
		 * This will preclude queuing the mount if this is a cleanup
		 * after a failed copy_tree() or destruction of an anonymous
		 * namespace, etc.
		 */
		mnt_notify_add(p);
	}
}

static void shrink_submounts(struct mount *mnt);

static int do_umount_root(struct super_block *sb)
{
	int ret = 0;

	down_write(&sb->s_umount);
	if (!sb_rdonly(sb)) {
		struct dentry *__safec_nullable root = ns_sb_root(sb);
		struct fs_context *fc;

		if (!root) {
			up_write(&sb->s_umount);
			return -EINVAL;
		}
		fc = fs_context_for_reconfigure(root, SB_RDONLY,
						SB_RDONLY);
		if (IS_ERR(fc)) {
			ret = PTR_ERR(fc);
		} else {
			__unsafe { ret = parse_monolithic_mount_data(fc, NULL); }
			if (!ret)
				ret = reconfigure_super(fc);
			put_fs_context(fc);
		}
	}
	up_write(&sb->s_umount);
	return ret;
}

static int do_umount(struct mount *mnt, int flags)
{
	struct super_block *sb = ns_mnt_sb(&mnt->mnt);
	int retval;

	retval = security_sb_umount(&mnt->mnt, flags);
	if (retval)
		return retval;

	/*
	 * Allow userspace to request a mountpoint be expired rather than
	 * unmounting unconditionally. Unmount only happens if:
	 *  (1) the mark is already set (the mark is cleared by mntput())
	 *  (2) the usage count == 1 [parent vfsmount] + 1 [sys_umount]
	 */
	if (flags & MNT_EXPIRE) {
		if (ns_is_current_root_mnt(&mnt->mnt) ||
		    flags & (MNT_FORCE | MNT_DETACH))
			return -EINVAL;

		/*
		 * probably don't strictly need the lock here if we examined
		 * all race cases, but it's a slowpath.
		 */
		lock_mount_hash();
		if (!list_empty(&mnt->mnt_mounts) || mnt_get_count(mnt) != 2) {
			unlock_mount_hash();
			return -EBUSY;
		}
		unlock_mount_hash();

		if (!xchg(&mnt->mnt_expiry_mark, 1))
			return -EAGAIN;
	}

	/*
	 * If we may have to abort operations to get out of this
	 * mount, and they will themselves hold resources we must
	 * allow the fs to do things. In the Unix tradition of
	 * 'Gee thats tricky lets do it in userspace' the umount_begin
	 * might fail to complete on the first run through as other tasks
	 * must return, and the like. Thats for the mount program to worry
	 * about for the moment.
	 */

	if (flags & MNT_FORCE)
		ns_sb_umount_begin(ns_mnt_sb(&mnt->mnt));

	/*
	 * No sense to grab the lock for this test, but test itself looks
	 * somewhat bogus. Suggestions for better replacement?
	 * Ho-hum... In principle, we might treat that as umount + switch
	 * to rootfs. GC would eventually take care of the old vfsmount.
	 * Actually it makes sense, especially if rootfs would contain a
	 * /reboot - static binary that would close all descriptors and
	 * call reboot(9). Then init(8) could umount root and exec /reboot.
	 */
	if (ns_is_current_root_mnt(&mnt->mnt) && !(flags & MNT_DETACH)) {
		/*
		 * Special case for "unmounting" root ...
		 * we just try to remount it readonly.
		 */
		if (!ns_capable(ns_sb_user_ns(ns_mnt_sb(&mnt->mnt)), CAP_SYS_ADMIN))
			return -EPERM;
		return do_umount_root(ns_mnt_sb(&mnt->mnt));
	}

	namespace_lock();
	lock_mount_hash();

	/* Repeat the earlier racy checks, now that we are holding the locks */
	retval = -EINVAL;
	if (!check_mnt(mnt))
		goto out;

	if (mnt->mnt.mnt_flags & MNT_LOCKED)
		goto out;

	if (!ns_mnt_has_parent(mnt)) /* not the absolute root */
		goto out;

	event++;
	if (flags & MNT_DETACH) {
		umount_tree(mnt, UMOUNT_PROPAGATE);
		retval = 0;
	} else {
		shrink_submounts(mnt);
		retval = -EBUSY;
		if (!propagate_mount_busy(mnt, 2)) {
			umount_tree(mnt, UMOUNT_PROPAGATE|UMOUNT_SYNC);
			retval = 0;
		}
	}
out:
	unlock_mount_hash();
	namespace_unlock();
	return retval;
}

/*
 * __detach_mounts - lazily unmount all mounts on the specified dentry
 *
 * During unlink, rmdir, and d_drop it is possible to loose the path
 * to an existing mountpoint, and wind up leaking the mount.
 * detach_mounts allows lazily unmounting those mounts instead of
 * leaking them.
 *
 * The dentry is unhashed before the mounts go so that no lookup finds
 * what they covered. The caller removes it for good afterwards.
 *
 * The caller may hold dentry->d_inode->i_rwsem.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_detach_mounts_locked(struct dentry *dentry, struct pinned_mountpoint *mp)
{
	struct mnt_cover *cover;
	struct hlist_node *n;
	struct mount *mnt;

	/* the name goes first, what covered it goes second */
	d_drop(dentry);
	event++;
	while (mp->node.next) {
		mnt = hlist_entry(mp->node.next, struct mount, mnt_mp_list);
		umount_tree(mnt, UMOUNT_COVER);
	}
	/* the dentry goes away, so do the covers left behind on it */
	hlist_for_each_entry_safe(cover, n, &mp->mp->m_covers, pin)
		drop_cover(cover, &ex_mountpoints);
	unpin_mountpoint(mp);
}
#endif

void __detach_mounts(struct dentry *dentry)
{
	struct pinned_mountpoint mp = {};

	namespace_lock();
	lock_mount_hash();

	if (!lookup_mountpoint(dentry, &mp))
		goto out;

#ifdef __SAFE_C__
	ns_detach_mounts_locked(dentry, &mp);
#else
	{
		struct mnt_cover *cover;
		struct hlist_node *n;
		struct mount *mnt;

		/* the name goes first, what covered it goes second */
		d_drop(dentry);
		event++;
		while (mp.node.next) {
			mnt = hlist_entry(mp.node.next, struct mount, mnt_mp_list);
			umount_tree(mnt, UMOUNT_COVER);
		}
		/* the dentry goes away, so do the covers left behind on it */
		hlist_for_each_entry_safe(cover, n, &mp.mp->m_covers, pin)
			drop_cover(cover, &ex_mountpoints);
		unpin_mountpoint(&mp);
	}
#endif
out:
	unlock_mount_hash();
	namespace_unlock();
}

/*
 * Is the caller allowed to modify his namespace?
 */
#ifdef __SAFE_C__
__unsafe
#endif
bool may_mount(void)
{
	return ns_capable(current->nsproxy->mnt_ns->user_ns, CAP_SYS_ADMIN);
}

static void warn_mandlock(void)
{
	pr_warn_once("=======================================================\n"
		     "WARNING: The mand mount option has been deprecated and\n"
		     "         and is ignored by this kernel. Remove the mand\n"
		     "         option from the mount to silence this warning.\n"
		     "=======================================================\n");
}

static int can_umount(const struct path *path, int flags)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable path_dentry = ns_path_dentry(path);
	struct mount *mnt;
	struct super_block *sb;

	if (!path_mnt || !path_dentry)
		return -EINVAL;

	mnt = ns_real_mount(path_mnt);
	sb = ns_d_sb(path_dentry);

	if (!may_mount())
		return -EPERM;
	if (!path_mounted(path))
		return -EINVAL;
	if (!check_mnt(mnt))
		return -EINVAL;
	if (mnt->mnt.mnt_flags & MNT_LOCKED) /* Check optimistically */
		return -EINVAL;
	if (flags & MNT_FORCE && !ns_sb_ns_capable(sb, CAP_SYS_ADMIN))
		return -EPERM;
	return 0;
}

// caller is responsible for flags being sane
#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_mntput_no_expire_c(const struct mount *mnt)
{
	mntput_no_expire((struct mount *)mnt);
}

__unsafe static __always_inline int
ns_do_umount_c(const struct mount *mnt, int flags)
{
	return do_umount((struct mount *)mnt, flags);
}
#else
#define ns_do_umount_c(mnt, flags) do_umount((mnt), (flags))
#endif

int path_umount(const struct path *path, int flags)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable path_dentry = ns_path_dentry(path);
	struct mount *mnt;
	int ret;

	if (!path_mnt) {
#ifdef __SAFE_C__
		ns_dput_c(path_dentry);
#else
		dput(path_dentry);
#endif
		return -EINVAL;
	}
	mnt = ns_real_mount(path_mnt);

	ret = can_umount(path, flags);
	if (!ret)
		ret = ns_do_umount_c(mnt, flags);

	/* we mustn't call path_put() as that would clear mnt_expiry_mark */
#ifdef __SAFE_C__
	ns_dput_c(path_dentry);
	ns_mntput_no_expire_c(mnt);
#else
	dput(path_dentry);
	mntput_no_expire(mnt);
#endif
	return ret;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
ns_user_path_umount(char __user *name, int lookup_flags, struct path *path)
{
	return user_path_at(AT_FDCWD,
			    __unsafe_forge_null_terminated(const char __user *, name),
			    lookup_flags, path);
}
#else
#define ns_user_path_umount(name, lookup_flags, path) \
	user_path_at(AT_FDCWD, (name), (lookup_flags), (path))
#endif

static int ksys_umount(char __user *name, int flags)
{
	int lookup_flags = LOOKUP_MOUNTPOINT;
	struct path path;
	int ret;

	// basic validity checks done first
	if (flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW))
		return -EINVAL;

	if (!(flags & UMOUNT_NOFOLLOW))
		lookup_flags |= LOOKUP_FOLLOW;
	ret = ns_user_path_umount(name, lookup_flags, &path);
	if (ret)
		return ret;
	return path_umount(&path, flags);
}

SYSCALL_DEFINE2(umount, char __user *, name, int, flags)
{
	return ksys_umount(name, flags);
}

#ifdef __ARCH_WANT_SYS_OLDUMOUNT

/*
 *	The 2.0 compatible umount. No flags.
 */
SYSCALL_DEFINE1(oldumount, char __user *, name)
{
	return ksys_umount(name, 0);
}

#endif

#ifdef __SAFE_C__
__unsafe
#endif
static bool is_mnt_ns_file(const struct dentry *dentry)
{
	struct ns_common *__single ns;

	/* Is this a proxy for a mount namespace? */
	if (dentry->d_op != &ns_dentry_operations)
		return false;

	ns = d_inode(dentry)->i_private;

	return ns->ops == &mntns_operations;
}

struct ns_common *from_mnt_ns(struct mnt_namespace *mnt)
{
	return &mnt->ns;
}

#ifdef __SAFE_C__
__unsafe
#endif
struct mnt_namespace *get_sequential_mnt_ns(struct mnt_namespace *mntns, bool previous)
{
	struct ns_common *__safec_nullable ns;

	rcu_read_lock();

	for (;;) {
		ns = ns_tree_adjoined_rcu(mntns, previous);
#ifdef __SAFE_C__
		if (!ns || IS_ERR(ns)) {
			rcu_read_unlock();
			return ns ? ERR_CAST(ns) :
				__unsafe_forge_single(struct mnt_namespace *, ERR_PTR(-ENOENT));
		}
#else
		if (IS_ERR(ns)) {
			rcu_read_unlock();
			return ERR_CAST(ns);
		}
#endif

		mntns = to_mnt_ns(ns);

		/*
		 * The last passive reference count is put with RCU
		 * delay so accessing the mount namespace is not just
		 * safe but all relevant members are still valid.
		 */
		if (!ns_capable_noaudit(mntns->user_ns, CAP_SYS_ADMIN))
			continue;

		/*
		 * We need an active reference count as we're persisting
		 * the mount namespace and it might already be on its
		 * deathbed.
		 */
		if (!ns_ref_get(mntns))
			continue;

		rcu_read_unlock();
		return mntns;
	}
}

#ifdef __SAFE_C__
__unsafe
#endif
struct mnt_namespace *mnt_ns_from_dentry(struct dentry *dentry)
{
	if (!is_mnt_ns_file(dentry))
		return NULL;

	return to_mnt_ns(get_proc_ns(dentry->d_inode));
}

static bool mnt_ns_loop(struct dentry *dentry)
{
	/* Could bind mounting the mount namespace inode cause a
	 * mount namespace loop?
	 */
	struct mnt_namespace *mnt_ns = mnt_ns_from_dentry(dentry);

	if (!mnt_ns)
		return false;

	return ns_mnt_ns_loop_le(mnt_ns);
}

#ifdef __SAFE_C__
__unsafe
#endif
struct mount *copy_tree(struct mount *src_root, struct dentry *dentry,
					int flag)
{
#ifdef __SAFE_C__
	struct mount *res, *src_parent, *src_root_child,
		*__safec_nullable src_mnt, *dst_parent;
	struct mount *__single dst_mnt;

	if (!(flag & CL_COPY_UNBINDABLE) && IS_MNT_UNBINDABLE(src_root))
		__unsafe { return ERR_PTR(-EINVAL); }

	if (!(flag & CL_COPY_MNT_NS_FILE) && is_mnt_ns_file(dentry))
		__unsafe { return ERR_PTR(-EINVAL); }
#else
	struct mount *res, *src_parent, *src_root_child, *src_mnt,
		*dst_parent, *dst_mnt;

	if (!(flag & CL_COPY_UNBINDABLE) && IS_MNT_UNBINDABLE(src_root))
		return ERR_PTR(-EINVAL);

	if (!(flag & CL_COPY_MNT_NS_FILE) && is_mnt_ns_file(dentry))
		return ERR_PTR(-EINVAL);
#endif

	res = dst_mnt = clone_mnt(src_root, dentry, flag);
	if (IS_ERR(dst_mnt))
		return dst_mnt;

	src_parent = src_root;

	list_for_each_entry(src_root_child, &src_root->mnt_mounts, mnt_child) {
		if (!is_subdir(src_root_child->mnt_mountpoint, dentry))
			continue;

		for (src_mnt = src_root_child; src_mnt;
		    src_mnt = src_mnt ? next_mnt(src_mnt, src_root_child) : NULL) {
			if (!(flag & CL_COPY_UNBINDABLE) &&
			    IS_MNT_UNBINDABLE(src_mnt)) {
				if (src_mnt->mnt.mnt_flags & MNT_LOCKED) {
					/* Both unbindable and locked. */
					__unsafe { dst_mnt = ERR_PTR(-EPERM); }
					goto out;
				} else {
					src_mnt = skip_mnt_tree(src_mnt);
					continue;
				}
			}
			if (!(flag & CL_COPY_MNT_NS_FILE) &&
			    is_mnt_ns_file(src_mnt->mnt.mnt_root)) {
				if (src_mnt->mnt.mnt_flags & MNT_LOCKED) {
					/* Both a mount namespace file and locked. */
					__unsafe { dst_mnt = ERR_PTR(-EPERM); }
					goto out;
				}
				src_mnt = skip_mnt_tree(src_mnt);
				continue;
			}
			while (src_parent != src_mnt->mnt_parent) {
				src_parent = src_parent->mnt_parent;
				dst_mnt = dst_mnt->mnt_parent;
			}

			src_parent = src_mnt;
			dst_parent = dst_mnt;
			dst_mnt = clone_mnt(src_mnt, src_mnt->mnt.mnt_root, flag);
			if (IS_ERR(dst_mnt))
				goto out;
			lock_mount_hash();
			if (src_mnt->mnt.mnt_flags & MNT_LOCKED)
				dst_mnt->mnt.mnt_flags |= MNT_LOCKED;
			if (unlikely(flag & CL_EXPIRE)) {
				/* stick the duplicate mount on the same expiry
				 * list as the original if that was on one */
				if (!list_empty(&src_mnt->mnt_expire))
					list_add(&dst_mnt->mnt_expire,
						 &src_mnt->mnt_expire);
			}
			attach_mnt(dst_mnt, dst_parent, src_parent->mnt_mp);
			unlock_mount_hash();
		}
	}
	return res;

out:
	if (res) {
		lock_mount_hash();
		umount_tree(res, UMOUNT_SYNC);
		unlock_mount_hash();
	}
	return dst_mnt;
}

#ifdef __SAFE_C__
struct collect_paths_buf {
	struct path *_Unchecked __bidi_indexable res;
	struct path *_Unchecked __bidi_indexable __safec_nullable to_free;
	unsigned count;
};

__unsafe static inline bool extend_array(struct collect_paths_buf *buf,
					 unsigned n, unsigned new_count)
{
	struct path *__bidi_indexable __safec_nullable p;

	if (likely(n < buf->count))
		return true;
	p = __unsafe_forge_bidi_indexable(struct path *,
					  kmalloc_objs(struct path, new_count),
					  new_count * sizeof(struct path));
	if (p && buf->count)
		memcpy(p, buf->res, buf->count * sizeof(struct path));
	buf->count = new_count;
	if (buf->to_free)
		kfree(buf->to_free);
	buf->to_free = p;
	if (!p)
		return false;
	buf->res = p;
	return true;
}

__unsafe const struct path *collect_paths(const struct path *path,
					  struct path *prealloc, unsigned count)
{
	struct vfsmount *__safec_nullable path_mnt = path->mnt;
	struct dentry *__safec_nullable path_dentry = path->dentry;
	struct mount *root;
	struct mount *child;
	struct collect_paths_buf buf = { .count = count };
	unsigned n = 0;

	if (!path_mnt || !path_dentry)
		return ERR_PTR(-EINVAL);

	root = real_mount(path_mnt);

	buf.res = __unsafe_forge_bidi_indexable(struct path *, prealloc,
						count * sizeof(struct path));

	guard(namespace_shared)();

	if (!check_mnt(root))
		return ERR_PTR(-EINVAL);
	if (!extend_array(&buf, 0, 32))
		return ERR_PTR(-ENOMEM);
	buf.res[n++] = *path;
	list_for_each_entry(child, &root->mnt_mounts, mnt_child) {
		if (!is_subdir(child->mnt_mountpoint, path_dentry))
			continue;
		for (struct mount *__safec_nullable m = child; m; m = next_mnt(m, child)) {
			if (!extend_array(&buf, n, 2 * buf.count))
				return ERR_PTR(-ENOMEM);
			buf.res[n].mnt = &m->mnt;
			buf.res[n].dentry = m->mnt.mnt_root;
			n++;
		}
	}
	if (!extend_array(&buf, n, buf.count + 1))
		return ERR_PTR(-ENOMEM);
	memset(buf.res + n, 0, (buf.count - n) * sizeof(struct path));
	for (struct path *__bidi_indexable p = buf.res; p->mnt; p++)
		path_get(p);
	return buf.res;
}

#ifdef __SAFE_C__
__unsafe
#endif
void drop_collected_paths(const struct path *paths, const struct path *prealloc)
{
	const struct path *__unsafe_indexable p;

	for (p = paths; p->mnt; p++)
		path_put(__unsafe_forge_single(const struct path *, p));
	if (paths != prealloc)
		kfree(paths);
}
#else
static inline bool extend_array(struct path **res, struct path **to_free,
				unsigned n, unsigned *count, unsigned new_count)
{
	struct path *p;

	if (likely(n < *count))
		return true;
	p = kmalloc_objs(struct path, new_count);
	if (p && *count)
		memcpy(p, *res, *count * sizeof(struct path));
	*count = new_count;
	kfree(*to_free);
	*to_free = *res = p;
	return p;
}

const struct path *collect_paths(const struct path *path,
			      struct path *prealloc, unsigned count)
{
	struct vfsmount *__safec_nullable path_mnt = path->mnt;
	struct dentry *__safec_nullable path_dentry = path->dentry;
	struct mount *root;
	struct mount *child;
	struct path *res = prealloc, *to_free = NULL;
	unsigned n = 0;

	if (!path_mnt || !path_dentry)
		return ERR_PTR(-EINVAL);

	root = real_mount(path_mnt);

	guard(namespace_shared)();

	if (!check_mnt(root))
		return ERR_PTR(-EINVAL);
	if (!extend_array(&res, &to_free, 0, &count, 32))
		return ERR_PTR(-ENOMEM);
	res[n++] = *path;
	list_for_each_entry(child, &root->mnt_mounts, mnt_child) {
		if (!is_subdir(child->mnt_mountpoint, path_dentry))
			continue;
		for (struct mount *m = child; m; m = next_mnt(m, child)) {
			if (!extend_array(&res, &to_free, n, &count, 2 * count))
				return ERR_PTR(-ENOMEM);
			res[n].mnt = &m->mnt;
			res[n].dentry = m->mnt.mnt_root;
			n++;
		}
	}
	if (!extend_array(&res, &to_free, n, &count, count + 1))
		return ERR_PTR(-ENOMEM);
	memset(res + n, 0, (count - n) * sizeof(struct path));
	for (struct path *p = res; p->mnt; p++)
		path_get(p);
	return res;
}

void drop_collected_paths(const struct path *paths, const struct path *prealloc)
{
	for (const struct path *p = paths; p->mnt; p++)
		path_put(p);
	if (paths != prealloc)
		kfree(paths);
}
#endif

static struct mnt_namespace *alloc_mnt_ns(struct user_namespace *, bool);

#ifdef __SAFE_C__
__unsafe static __always_inline bool ns_anon_ns_root_rcu(struct mount *m)
{
	bool res;

	rcu_read_lock();
	res = anon_ns_root(m);
	rcu_read_unlock();
	return res;
}

__unsafe static __always_inline void
ns_dissolve_on_fput(struct vfsmount *p)
{
	struct mount *m = real_mount(p);

	namespace_lock();
	if (!anon_ns_root(m)) {
		namespace_unlock();
		mntput(p);
		return;
	}

	emptied_ns = m->mnt_ns;
	lock_mount_hash();
	umount_tree(m, UMOUNT_COVER);
	unlock_mount_hash();
	namespace_unlock();
}
#endif

/* Consumes the caller's reference to @mnt. */
void dissolve_on_fput(struct vfsmount *mnt)
{
#ifdef __SAFE_C__
	struct mount *m = ns_real_mount(mnt);

	if (!ns_anon_ns_root_rcu(m)) {
		ns_mntput(mnt);
		return;
	}
	ns_dissolve_on_fput(mnt);
#else
	struct vfsmount *p __free(mntput) = mnt;
	struct mount *m = real_mount(p);

	/*
	 * m used to be the root of anon namespace; if it still is one,
	 * we need to dissolve the mount tree and free that namespace.
	 * Let's try to avoid taking namespace_sem if we can determine
	 * that there's nothing to do without it - rcu_read_lock() is
	 * enough to make anon_ns_root() memory-safe and once m has
	 * left its namespace, it's no longer our concern, since it will
	 * never become a root of anon ns again.
	 */

	scoped_guard(rcu) {
		if (!anon_ns_root(m))
			return;
	}

	scoped_guard(namespace_excl) {
		if (!anon_ns_root(m))
			return;

		emptied_ns = m->mnt_ns;
		lock_mount_hash();
		umount_tree(m, UMOUNT_COVER);
		unlock_mount_hash();
		mntput(no_free_ptr(p));
	}
#endif
}

/* locks: namespace_shared && pinned(mnt) || mount_locked_reader */
#ifdef __SAFE_C__
__unsafe
#endif
bool has_locked_children(struct mount *mnt, struct dentry *dentry)
{
	struct mount *child;

	list_for_each_entry(child, &mnt->mnt_mounts, mnt_child) {
		if (!is_subdir(child->mnt_mountpoint, dentry))
			continue;

		if (child->mnt.mnt_flags & MNT_LOCKED)
			return true;
	}
	return false;
}

/* locks: namespace_shared && pinned(mnt) || mount_locked_reader */
#ifdef __SAFE_C__
__unsafe
#endif
static bool __has_children(struct mount *mnt, struct dentry *dentry)
{
	struct mount *child;

	list_for_each_entry(child, &mnt->mnt_mounts, mnt_child) {
		if (is_subdir(child->mnt_mountpoint, dentry))
			return true;
	}
	return false;
}

/*
 * Check that there aren't references to earlier/same mount namespaces in the
 * specified subtree.  Such references can act as pins for mount namespaces
 * that aren't checked by the mount-cycle checking code, thereby allowing
 * cycles to be made.
 *
 * locks: mount_locked_reader || namespace_shared && pinned(subtree)
 */
#ifdef __SAFE_C__
__unsafe static __always_inline bool
ns_mnt_ns_loop_c(const struct dentry *dentry)
{
	return mnt_ns_loop((struct dentry *)dentry);
}

__unsafe static __always_inline bool
ns_has_locked_children_c(const struct mount *mnt, const struct dentry *dentry)
{
	return has_locked_children((struct mount *)mnt, (struct dentry *)dentry);
}
#else
#define ns_mnt_ns_loop_c(dentry) mnt_ns_loop(dentry)
#define ns_has_locked_children_c(mnt, dentry) has_locked_children((mnt), (dentry))
#endif

static bool check_for_nsfs_mounts(const struct mount *subtree)
{
	for (const struct mount *__safec_nullable p = subtree; p; p = next_mnt(p, subtree))
		if (ns_mnt_ns_loop_c(ns_mnt_root(&p->mnt)))
			return false;
	return true;
}

/**
 * clone_private_mount - create a private clone of a path
 * @path: path to clone
 *
 * This creates a new vfsmount, which will be the clone of @path.  The new mount
 * will not be attached anywhere in the namespace and will be private (i.e.
 * changes to the originating mount won't be propagated into this).
 *
 * This assumes caller has called or done the equivalent of may_mount().
 *
 * Release with mntput().
 */
struct vfsmount *clone_private_mount(const struct path *path)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable path_dentry = ns_path_dentry(path);
	struct mount *old_mnt;
	struct mount *new_mnt;
	struct vfsmount *ret;

	if (!path_mnt || !path_dentry)
		return ns_err_vfsmount_path(path, -EINVAL);

	old_mnt = ns_real_mount(path_mnt);

	down_read(&namespace_sem);

	if (IS_MNT_UNBINDABLE(old_mnt)) {
		ret = ns_err_vfsmount_path(path, -EINVAL);
		goto out_unlock;
	}

	/*
	 * Make sure the source mount is acceptable.
	 * Anything mounted in our mount namespace is allowed.
	 * Otherwise, it must be the root of an anonymous mount
	 * namespace, and we need to make sure no namespace
	 * loops get created.
	 */
	if (!check_mnt(old_mnt)) {
		if (!ns_anon_ns_root(old_mnt)) {
			ret = ns_err_vfsmount_path(path, -EINVAL);
			goto out_unlock;
		}

		if (!check_for_nsfs_mounts(old_mnt)) {
			ret = ns_err_vfsmount_path(path, -EINVAL);
			goto out_unlock;
		}
	}

	if (!ns_clone_priv_ns_capable(old_mnt)) {
		ret = ns_err_vfsmount_path(path, -EPERM);
		goto out_unlock;
	}

	if (ns_has_locked_children_c(old_mnt, path_dentry)) {
		ret = ns_err_vfsmount_path(path, -EINVAL);
		goto out_unlock;
	}

	new_mnt = ns_clone_mnt_c(old_mnt, path_dentry, CL_PRIVATE);
	if (IS_ERR(new_mnt)) {
		ret = ns_err_vfsmount_path(path, -EINVAL);
		goto out_unlock;
	}

	/* Longterm mount to be removed by kern_unmount*() */
	ns_set_mount_internal(new_mnt);
	ret = &new_mnt->mnt;
out_unlock:
	up_read(&namespace_sem);
	return ret;
}
EXPORT_SYMBOL_GPL(clone_private_mount);

static void lock_mnt_tree(struct mount *mnt)
{
	struct mount *__safec_nullable p;

	for (p = mnt; p; p = next_mnt(p, mnt)) {
		int flags = p->mnt.mnt_flags;
		/* Don't allow unprivileged users to change mount flags */
		flags |= MNT_LOCK_ATIME;

		if (flags & MNT_READONLY)
			flags |= MNT_LOCK_READONLY;

		if (flags & MNT_NODEV)
			flags |= MNT_LOCK_NODEV;

		if (flags & MNT_NOSUID)
			flags |= MNT_LOCK_NOSUID;

		if (flags & MNT_NOEXEC)
			flags |= MNT_LOCK_NOEXEC;
		/* Don't allow unprivileged users to reveal what is under a mount */
		if (list_empty(&p->mnt_expire) && p != mnt)
			flags |= MNT_LOCKED;
		p->mnt.mnt_flags = flags;
	}
}

static void cleanup_group_ids(struct mount *mnt, const struct mount *__safec_nullable end)
{
	struct mount *__safec_nullable p;

	for (p = mnt; p && p != end; p = next_mnt(p, mnt)) {
		if (p->mnt_group_id && !IS_MNT_SHARED(p))
			mnt_release_group_id(p);
	}
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_cleanup_group_ids_c(const struct mount *mnt,
		       const struct mount *__safec_nullable end)
{
	cleanup_group_ids((struct mount *)mnt, end);
}
#else
#define ns_cleanup_group_ids_c(mnt, end) cleanup_group_ids((mnt), (end))
#endif

static int invent_group_ids(struct mount *mnt, bool recurse)
{
	struct mount *__safec_nullable p;

	for (p = mnt; p; p = recurse ? next_mnt(p, mnt) : NULL) {
		if (!p->mnt_group_id) {
			int err = mnt_alloc_group_id(p);
			if (err) {
				ns_cleanup_group_ids_c(mnt, p);
				return err;
			}
		}
	}

	return 0;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
ns_invent_group_ids_c(const struct mount *mnt, bool recurse)
{
	return invent_group_ids((struct mount *)mnt, recurse);
}
#else
#define ns_invent_group_ids_c(mnt, recurse) invent_group_ids((mnt), (recurse))
#endif

int count_mounts(struct mnt_namespace *ns, struct mount *mnt)
{
	unsigned int max = READ_ONCE(sysctl_mount_max);
	unsigned int mounts = 0;
	struct mount *__safec_nullable p;

	if (ns->nr_mounts >= max)
		return -ENOSPC;
	max -= ns->nr_mounts;
	if (ns->pending_mounts >= max)
		return -ENOSPC;
	max -= ns->pending_mounts;

	for (p = mnt; p; p = next_mnt(p, mnt))
		mounts++;

	if (mounts > max)
		return -ENOSPC;

	ns->pending_mounts += mounts;
	return 0;
}

enum mnt_tree_flags_t {
	MNT_TREE_BENEATH = BIT(0),
	MNT_TREE_PROPAGATION = BIT(1),
};

/**
 * attach_recursive_mnt - attach a source mount tree
 * @source_mnt: mount tree to be attached
 * @dest:	the context for mounting at the place where the tree should go
 *
 *  NOTE: in the table below explains the semantics when a source mount
 *  of a given type is attached to a destination mount of a given type.
 * ---------------------------------------------------------------------------
 * |         BIND MOUNT OPERATION                                            |
 * |**************************************************************************
 * | source-->| shared        |       private  |       slave    | unbindable |
 * | dest     |               |                |                |            |
 * |   |      |               |                |                |            |
 * |   v      |               |                |                |            |
 * |**************************************************************************
 * |  shared  | shared (++)   |     shared (+) |     shared(+++)|  invalid   |
 * |          |               |                |                |            |
 * |non-shared| shared (+)    |      private   |      slave (*) |  invalid   |
 * ***************************************************************************
 * A bind operation clones the source mount and mounts the clone on the
 * destination mount.
 *
 * (++)  the cloned mount is propagated to all the mounts in the propagation
 * 	 tree of the destination mount and the cloned mount is added to
 * 	 the peer group of the source mount.
 * (+)   the cloned mount is created under the destination mount and is marked
 *       as shared. The cloned mount is added to the peer group of the source
 *       mount.
 * (+++) the mount is propagated to all the mounts in the propagation tree
 *       of the destination mount and the cloned mount is made slave
 *       of the same master as that of the source mount. The cloned mount
 *       is marked as 'shared and slave'.
 * (*)   the cloned mount is made a slave of the same master as that of the
 * 	 source mount.
 *
 * ---------------------------------------------------------------------------
 * |         		MOVE MOUNT OPERATION                                 |
 * |**************************************************************************
 * | source-->| shared        |       private  |       slave    | unbindable |
 * | dest     |               |                |                |            |
 * |   |      |               |                |                |            |
 * |   v      |               |                |                |            |
 * |**************************************************************************
 * |  shared  | shared (+)    |     shared (+) |    shared(+++) |  invalid   |
 * |          |               |                |                |            |
 * |non-shared| shared (+*)   |      private   |    slave (*)   | unbindable |
 * ***************************************************************************
 *
 * (+)  the mount is moved to the destination. And is then propagated to
 * 	all the mounts in the propagation tree of the destination mount.
 * (+*)  the mount is moved to the destination.
 * (+++)  the mount is moved to the destination and is then propagated to
 * 	all the mounts belonging to the destination mount's propagation tree.
 * 	the mount is marked as 'shared and slave'.
 * (*)	the mount continues to be a slave at the new location.
 *
 * if the source mount is a tree, the operations explained above is
 * applied to each mount in the tree.
 * Must be called without spinlocks held, since this function can sleep
 * in allocations.
 *
 * Context: The function expects namespace_lock() to be held.
 * Return: If @source_mnt was successfully attached 0 is returned.
 *         Otherwise a negative error code is returned.
 */
#ifdef __SAFE_C__
__unsafe
#endif
static int attach_recursive_mnt(struct mount *source_mnt,
				const struct pinned_mountpoint *dest)
{
	struct mount *dest_mnt = dest->parent;
	struct mountpoint *dest_mp = dest->mp;
	HLIST_HEAD(tree_list);
#ifdef __SAFE_C__
	struct mnt_namespace *__safec_nullable ns = dest_mnt->mnt_ns;
	struct user_namespace *user_ns;
#else
	struct mnt_namespace *ns = dest_mnt->mnt_ns;
	struct user_namespace *user_ns = ns->user_ns;
#endif
	struct pinned_mountpoint root = {};
	struct mountpoint *shorter = NULL;
	struct mount *child;
	struct mount *__safec_nullable p;
	struct mount *top;
	struct hlist_node *n;
	int err = 0;
	bool moving = mnt_has_parent(source_mnt);

#ifdef __SAFE_C__
	if (!ns) {
		WARN_ON_ONCE(1);
		return -EINVAL;
	}
	user_ns = ns->user_ns;
#endif

	/*
	 * A caller in an unprivileged mount namespaces may trigger an
	 * automount and propagate locked mounts into privileged mount
	 * namespaces. Take ownership from the target mount namespace.
	 * It's equivalent for everything but the automount case.
	 *
	 * Detached trees in anonymous mount namespaces by be handed
	 * over via SCM_RIGHTS or inherited in other ways on purpose
	 * the attaching task's mount namespace is authoritative, not
	 * the creator of the detached tree.
	 */
	if (is_anon_ns(ns))
		user_ns = current->nsproxy->mnt_ns->user_ns;
	else
		user_ns = ns->user_ns;

	/*
	 * Preallocate a mountpoint in case the new mounts need to be
	 * mounted beneath mounts on the same mountpoint.
	 */
	for (top = source_mnt; ; ) {
		struct mount *__safec_nullable over;

		if (!shorter && is_mnt_ns_file(top->mnt.mnt_root))
			shorter = top->mnt_mp;
		over = top->overmount;
		if (likely(!over))
			break;
		top = over;
	}
	err = get_mountpoint(top->mnt.mnt_root, &root);
	if (err)
		return err;

	/* Is there space to add these mounts to the mount namespace? */
	if (!moving) {
		err = count_mounts(ns, source_mnt);
		if (err)
			goto out;
	}

	if (IS_MNT_SHARED(dest_mnt)) {
		err = invent_group_ids(source_mnt, true);
		if (err)
			goto out;
		err = propagate_mnt(dest_mnt, dest_mp, source_mnt, &tree_list);
	}
	lock_mount_hash();
	if (err)
		goto out_cleanup_ids;

	if (IS_MNT_SHARED(dest_mnt)) {
		for (p = source_mnt; p; p = next_mnt(p, source_mnt))
			set_mnt_shared(p);
	}

	if (moving) {
		umount_mnt(source_mnt);
		mnt_notify_add(source_mnt);
		/* if the mount is moved, it should no longer be expired
		 * automatically */
		list_del_init(&source_mnt->mnt_expire);
	} else {
#ifdef __SAFE_C__
		struct mnt_namespace *__safec_nullable src_ns = source_mnt->mnt_ns;

		if (src_ns) {
			/* move from anon - the caller will destroy */
			emptied_ns = src_ns;
			for (p = source_mnt; p; p = next_mnt(p, source_mnt))
				move_from_ns(p);
		}
#else
		if (source_mnt->mnt_ns) {
			/* move from anon - the caller will destroy */
			emptied_ns = source_mnt->mnt_ns;
			for (p = source_mnt; p; p = next_mnt(p, source_mnt))
				move_from_ns(p);
		}
#endif
	}

	mnt_set_mountpoint(dest_mnt, dest_mp, source_mnt);
	/*
	 * Now the original copy is in the same state as the secondaries -
	 * its root attached to mountpoint, but not hashed and all mounts
	 * in it are either in our namespace or in no namespace at all.
	 * Add the original to the list of copies and deal with the
	 * rest of work for all of them uniformly.
	 */
	hlist_add_head(&source_mnt->mnt_hash, &tree_list);

	hlist_for_each_entry_safe(child, n, &tree_list, mnt_hash) {
		struct mount *q;
		hlist_del_init(&child->mnt_hash);
		/* Notice when we are propagating across user namespaces */
#ifdef __SAFE_C__
		{
			struct mnt_namespace *__safec_nullable pns = child->mnt_parent->mnt_ns;

			if (pns && pns->user_ns != user_ns)
				lock_mnt_tree(child);
		}
#else
		if (child->mnt_parent->mnt_ns->user_ns != user_ns)
			lock_mnt_tree(child);
#endif
		q = __lookup_mnt(&child->mnt_parent->mnt,
				 child->mnt_mountpoint);
		commit_tree(child);
		if (q) {
			struct mount *r = topmost_overmount(child);
			struct mountpoint *mp = root.mp;

			if (unlikely(shorter) && child != source_mnt)
				mp = shorter;
			/*
			 * If @q was locked it was meant to hide
			 * whatever was under it. Let @child take over
			 * that job and lock it. If @child is the mount
			 * the caller placed we can then unlock @q:
			 * nothing another namespace does removes it
			 * again. A propagated copy goes away when the
			 * mounter of the original unmounts it, so @q
			 * keeps its lock.
			 */
			if (IS_MNT_LOCKED(q)) {
				child->mnt.mnt_flags |= MNT_LOCKED;
				if (child == source_mnt)
					q->mnt.mnt_flags &= ~MNT_LOCKED;
			}
			mnt_change_mountpoint(r, mp, q);
		}
	}
	unpin_mountpoint(&root);
	unlock_mount_hash();

	return 0;

 out_cleanup_ids:
	while (!hlist_empty(&tree_list)) {
#ifdef __SAFE_C__
		struct mnt_namespace *__safec_nullable pns;
#endif
		child = hlist_entry(tree_list.first, struct mount, mnt_hash);
#ifdef __SAFE_C__
		pns = child->mnt_parent->mnt_ns;
		if (pns)
			pns->pending_mounts = 0;
#else
		child->mnt_parent->mnt_ns->pending_mounts = 0;
#endif
		umount_tree(child, UMOUNT_SYNC);
	}
	unlock_mount_hash();
	cleanup_group_ids(source_mnt, NULL);
 out:
	ns->pending_mounts = 0;

	read_seqlock_excl(&mount_lock);
	unpin_mountpoint(&root);
	read_sequnlock_excl(&mount_lock);

	return err;
}

__unsafe static inline struct mount *where_to_mount(const struct vfsmount *mnt,
						     const struct dentry *path_dentry,
						     struct dentry *_Unchecked *dentry,
						     bool beneath)
{
	struct mount *m;

	if (unlikely(beneath)) {
		m = topmost_overmount(real_mount((struct vfsmount *)mnt));
		*dentry = m->mnt_mountpoint;
		return m->mnt_parent;
	}
	m = __lookup_mnt((struct vfsmount *)mnt, (struct dentry *)path_dentry);
	if (unlikely(m)) {
		m = topmost_overmount(m);
		*dentry = m->mnt.mnt_root;
		return m;
	}
	*dentry = (struct dentry *)path_dentry;
	return real_mount((struct vfsmount *)mnt);
}

/**
 * do_lock_mount - acquire environment for mounting
 * @path:	target path
 * @res:	context to set up
 * @beneath:	whether the intention is to mount beneath @path
 *
 * To mount something at given location, we need
 *	namespace_sem locked exclusive
 *	inode of dentry we are mounting on locked exclusive
 *	struct mountpoint for that dentry
 *	struct mount we are mounting on
 *
 * Results are stored in caller-supplied context (pinned_mountpoint);
 * on success we have res->parent and res->mp pointing to parent and
 * mountpoint respectively and res->node inserted into the ->m_list
 * of the mountpoint, making sure the mountpoint won't disappear.
 * On failure we have res->parent set to ERR_PTR(-E...), res->mp
 * left NULL, res->node - empty.
 * In case of success do_lock_mount returns with locks acquired (in
 * proper order - inode lock nests outside of namespace_sem).
 *
 * Request to mount on overmounted location is treated as "mount on
 * top of whatever's overmounting it"; request to mount beneath
 * a location - "mount immediately beneath the topmost mount at that
 * place".
 *
 * In all cases the location must not have been unmounted and the
 * chosen mountpoint must be allowed to be mounted on.  For "beneath"
 * case we also require the location to be at the root of a mount
 * that has something mounted on top of it (i.e. has an overmount).
 */
static void do_lock_mount(const struct path *path,
			  struct pinned_mountpoint *res,
			  bool beneath)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable path_dentry = ns_path_dentry(path);
	int err;

	if (!path_mnt || !path_dentry ||
	    (unlikely(beneath) && !path_mounted(path))) {
		ns_mp_set_err(res, -EINVAL);
		return;
	}

	do {
#ifdef __SAFE_C__
		struct dentry *_Unchecked __single dentry_u = path_dentry;
		struct dentry *_Unchecked __single d_u = path_dentry;
		struct dentry *__single dentry;
		struct dentry *__single d;
#else
		struct dentry *dentry, *d;
#endif
		struct mount *m, *n;

		read_seqlock_excl(&mount_lock);
#ifdef __SAFE_C__
		m = where_to_mount(path_mnt, path_dentry, &dentry_u, beneath);
		__unsafe { dentry = dentry_u; }
#else
		m = where_to_mount(path_mnt, path_dentry, &dentry, beneath);
#endif
		/* sticky, so it takes no locks to refuse it */
		if (unlikely(ns_cant_mount(dentry))) {
			read_sequnlock_excl(&mount_lock);
			ns_mp_set_err(res, -ENOENT);
			return;
		}
		if (&m->mnt != path_mnt) {
#ifdef __SAFE_C__
			ns_mntget_c(&m->mnt);
#else
			mntget(&m->mnt);
#endif
			ns_dget(dentry);
		}
		read_sequnlock_excl(&mount_lock);

		ns_inode_lock(dentry);
		namespace_lock();

		// check if the chain of mounts (if any) has changed.
		read_seqlock_excl(&mount_lock);
#ifdef __SAFE_C__
		n = where_to_mount(path_mnt, path_dentry, &d_u, beneath);
		__unsafe { d = d_u; }
#else
		n = where_to_mount(path_mnt, path_dentry, &d, beneath);
#endif
		read_sequnlock_excl(&mount_lock);

		if (unlikely(n != m || dentry != d))
			err = -EAGAIN;		// something moved, retry
		else if (unlikely(ns_cant_mount(dentry) || !ns_is_mounted(path_mnt)))
			err = -ENOENT;		// not to be mounted on
		else if (beneath && &m->mnt == path_mnt && !ns_mnt_has_overmount(m))
			err = -EINVAL;
		else
			err = get_mountpoint(dentry, res);

		if (unlikely(err)) {
			ns_mp_set_err(res, err);
			namespace_unlock();
			ns_inode_unlock(dentry);
		} else {
			ns_mp_set_parent(res, m);
		}
		/*
		 * Drop the temporary references.  This is subtle - on success
		 * we are doing that under namespace_sem, which would normally
		 * be forbidden.  However, in that case we are guaranteed that
		 * refcounts won't reach zero, since we know that path->mnt
		 * is mounted and thus all mounts reachable from it are pinned
		 * and stable, along with their mountpoints and roots.
		 */
		if (&m->mnt != path_mnt) {
#ifdef __SAFE_C__
			ns_dput_c(dentry);
			ns_mntput(&m->mnt);
#else
			dput(dentry);
			mntput(&m->mnt);
#endif
		}
	} while (err == -EAGAIN);
}

static void __unlock_mount(struct pinned_mountpoint *m)
{
	ns_inode_unlock(ns_mp_dentry(m));
	read_seqlock_excl(&mount_lock);
	unpin_mountpoint(m);
	read_sequnlock_excl(&mount_lock);
	namespace_unlock();
}

static inline void unlock_mount(struct pinned_mountpoint *m)
{
	if (!IS_ERR(m->parent))
		__unlock_mount(m);
}

static void lock_mount_exact(const struct path *path,
			     struct pinned_mountpoint *mp, bool copy_mount,
			     unsigned int copy_flags);

#define LOCK_MOUNT_MAYBE_BENEATH(mp, path, beneath) \
	struct pinned_mountpoint mp __cleanup(unlock_mount) = {}; \
	do_lock_mount((path), &mp, (beneath))
#define LOCK_MOUNT(mp, path) LOCK_MOUNT_MAYBE_BENEATH(mp, (path), false)
#define LOCK_MOUNT_EXACT(mp, path) \
	struct pinned_mountpoint mp __cleanup(unlock_mount) = {}; \
	lock_mount_exact((path), &mp, false, 0)
#define LOCK_MOUNT_EXACT_COPY(mp, path, copy_flags) \
	struct pinned_mountpoint mp __cleanup(unlock_mount) = {}; \
	lock_mount_exact((path), &mp, true, (copy_flags))

static int graft_tree(struct mount *mnt, const struct pinned_mountpoint *mp)
{
	if (ns_mnt_sb(&mnt->mnt)->s_flags & SB_NOUSER)
		return -EINVAL;

	if (ns_d_is_dir(ns_mp_dentry(mp)) !=
	      ns_d_is_dir(ns_mnt_root(&mnt->mnt)))
		return -ENOTDIR;

	return attach_recursive_mnt(mnt, mp);
}

static int may_change_propagation(const struct mount *m)
{
	struct mnt_namespace *__safec_nullable ns = ns_mnt_ns_of(m);

	// it must be mounted in some namespace
	if (!ns || IS_ERR(ns))         // is_mounted()
		return -EINVAL;
	 // and the caller must be admin in userns of that namespace
	 if (!ns_mnt_ns_capable(ns, CAP_SYS_ADMIN, true))
		 return -EPERM;
	 return 0;
}

/*
 * Sanity check the flags to change_mnt_propagation.
 */

static int flags_to_propagation_type(int ms_flags)
{
	int type = ms_flags & ~(MS_REC | MS_SILENT);

	/* Fail if any non-propagation flags are set */
	if (type & ~(MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE))
		return 0;
	/* Only one propagation flag should be set */
	if (!is_power_of_2(type))
		return 0;
	return type;
}

/*
 * recursively change the type of the mountpoint.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_change_mnt_propagation_c(const struct mount *m, int type)
{
	change_mnt_propagation((struct mount *)m, type);
}
#else
#define ns_change_mnt_propagation_c(m, type) change_mnt_propagation((m), (type))
#endif

static int do_change_type(const struct path *path, int ms_flags)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct mount *__safec_nullable m;
	struct mount *mnt;
	int recurse = ms_flags & MS_REC;
	int type;
	int err;

	if (!path_mnt || !path_mounted(path))
		return -EINVAL;

	mnt = ns_real_mount(path_mnt);

	type = flags_to_propagation_type(ms_flags);
	if (!type)
		return -EINVAL;

	namespace_lock();

	err = may_change_propagation(mnt);
	if (err) {
		namespace_unlock();
		return err;
	}

	if (type == MS_SHARED) {
		err = ns_invent_group_ids_c(mnt, recurse);
		if (err) {
			namespace_unlock();
			return err;
		}
	}

	for (m = mnt; m; m = (recurse ? next_mnt(m, mnt) : NULL))
		ns_change_mnt_propagation_c(m, type);

	read_seqlock_excl(&mount_lock);
	ns_touch_mnt_namespace(mnt);
	read_sequnlock_excl(&mount_lock);
	namespace_unlock();

	return 0;
}

/* may_copy_tree() - check if a mount tree can be copied
 * @path: path to the mount tree to be copied
 *
 * This helper checks if the caller may copy the mount tree starting
 * from @path->mnt. The caller may copy the mount tree under the
 * following circumstances:
 *
 * (1) The caller is located in the mount namespace of the mount tree.
 *     This also implies that the mount does not belong to an anonymous
 *     mount namespace.
 * (2) The caller tries to copy an nfs mount referring to a mount
 *     namespace, i.e., the caller is trying to copy a mount namespace
 *     entry from nsfs.
 * (3) The caller tries to copy a pidfs mount referring to a pidfd.
 * (4) The caller is trying to copy a mount tree that belongs to an
 *     anonymous mount namespace.
 *
 *     For that to be safe, this helper enforces that the origin mount
 *     namespace the anonymous mount namespace was created from is the
 *     same as the caller's mount namespace by comparing the sequence
 *     numbers.
 *
 *     This is not strictly necessary. The current semantics of the new
 *     mount api enforce that the caller must be located in the same
 *     mount namespace as the mount tree it interacts with. Using the
 *     origin sequence number preserves these semantics even for
 *     anonymous mount namespaces. However, one could envision extending
 *     the api to directly operate across mount namespace if needed.
 *
 *     The ownership of a non-anonymous mount namespace such as the
 *     caller's cannot change.
 *     => We know that the caller's mount namespace is stable.
 *
 *     If the origin sequence number of the anonymous mount namespace is
 *     the same as the sequence number of the caller's mount namespace.
 *     => The owning namespaces are the same.
 *
 *     ==> The earlier capability check on the owning namespace of the
 *         caller's mount namespace ensures that the caller has the
 *         ability to copy the mount tree.
 *
 * Returns true if the mount tree can be copied, false otherwise.
 */
static inline bool may_copy_tree(const struct path *path)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable path_dentry = ns_path_dentry(path);
	struct mount *mnt;
	const struct dentry_operations *__safec_nullable d_op;

	if (!path_mnt || !path_dentry)
		return false;

	mnt = ns_real_mount(path_mnt);
	if (check_mnt(mnt))
		return true;

	d_op = ns_d_op(path_dentry);
	if (d_op == &ns_dentry_operations)
		return true;

	if (d_op == &pidfs_dentry_operations)
		return true;

	if (!ns_is_mounted(path_mnt))
		return false;

	return check_anonymous_mnt(mnt);
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct mount *
ns_copy_tree_c(const struct mount *mnt, const struct dentry *dentry, int flag)
{
	return copy_tree((struct mount *)mnt, (struct dentry *)dentry, flag);
}
#else
#define ns_copy_tree_c(mnt, dentry, flag) copy_tree((mnt), (dentry), (flag))
#endif

static struct mount *__do_loopback(const struct path *old_path,
				   bool recurse, unsigned int copy_flags)
{
	struct vfsmount *__safec_nullable old_mnt = ns_path_mnt(old_path);
	struct dentry *__safec_nullable old_dentry = ns_path_dentry(old_path);
	struct mount *old;

	if (!old_mnt || !old_dentry)
		return ns_err_mount_path(old_path, -EINVAL);

	old = ns_real_mount(old_mnt);

	if (IS_MNT_UNBINDABLE(old))
		return ns_err_mount(old, -EINVAL);

	if (!may_copy_tree(old_path))
		return ns_err_mount(old, -EINVAL);

	/* a pseudo dentry is freed without an RCU delay, no walk may find it */
	if (ns_d_flags_norcu(old_dentry))
		return ns_err_mount(old, -EINVAL);

	if (recurse && !ns_mnt_has_ns(old))
		return ns_err_mount(old, -EINVAL);

	if (!recurse && ns_has_locked_children_c(old, old_dentry))
		return ns_err_mount(old, -EINVAL);

	if (recurse)
		return ns_copy_tree_c(old, old_dentry, copy_flags);

	return ns_clone_mnt_c(old, old_dentry, copy_flags);
}

/*
 * do loopback mount.
 */
static int do_loopback(const struct path *path, const char *old_name,
		       int recurse)
{
	struct path old_path = {};
	struct dentry *__safec_nullable old_dentry;
	struct pinned_mountpoint mp = {};
	struct mount *mnt;
	int err;

	if (!old_name || !*old_name)
		return -EINVAL;
	err = kern_path(old_name, LOOKUP_FOLLOW|LOOKUP_AUTOMOUNT, &old_path);
	if (err)
		return err;

	old_dentry = ns_path_dentry(&old_path);
	if (!old_dentry || mnt_ns_loop(old_dentry)) {
		err = -EINVAL;
		goto out_put_path;
	}

	do_lock_mount(path, &mp, false);
	if (IS_ERR(mp.parent)) {
		err = PTR_ERR(mp.parent);
		goto out_put_path;
	}

	if (!check_mnt(ns_mp_parent(&mp))) {
		err = -EINVAL;
		goto out_unlock;
	}

	mnt = __do_loopback(&old_path, recurse, CL_COPY_MNT_NS_FILE);
	if (IS_ERR(mnt)) {
		err = PTR_ERR(mnt);
		goto out_unlock;
	}

	/* the copy may carry mount namespace files from below the source */
	if (recurse && !check_for_nsfs_mounts(mnt))
		err = -EINVAL;
	else
		err = graft_tree(mnt, &mp);
	if (err) {
		lock_mount_hash();
		umount_tree(mnt, UMOUNT_SYNC);
		unlock_mount_hash();
	}
out_unlock:
	unlock_mount(&mp);
out_put_path:
	path_put(&old_path);
	return err;
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_mnt_copy_seq_origin(struct mnt_namespace *ns, const struct vfsmount *path_mnt)
{
	struct mnt_namespace *__safec_nullable src_mnt_ns =
		real_mount((struct vfsmount *)path_mnt)->mnt_ns;

	if (src_mnt_ns && !IS_ERR(src_mnt_ns)) {
		if (is_anon_ns(src_mnt_ns))
			ns->seq_origin = src_mnt_ns->seq_origin;
		else
			ns->seq_origin = src_mnt_ns->ns.ns_id;
	}
}

__unsafe static __always_inline struct file *
ns_open_detached_dentry(struct path *path, struct mnt_namespace *ns)
{
	struct file *file;

	mntput(path->mnt);
	path->mnt = mntget(&ns->root->mnt);
	file = dentry_open(path, O_PATH, current_cred());
	if (IS_ERR(file))
		dissolve_on_fput(no_free_ptr(path->mnt));
	else
		file->f_mode |= FMODE_NEED_UNMOUNT;
	return file;
}
#else
static inline void ns_mnt_copy_seq_origin(struct mnt_namespace *ns,
					  const struct vfsmount *path_mnt)
{
	struct mnt_namespace *src_mnt_ns =
		real_mount((struct vfsmount *)path_mnt)->mnt_ns;

	if (is_anon_ns(src_mnt_ns))
		ns->seq_origin = src_mnt_ns->seq_origin;
	else
		ns->seq_origin = src_mnt_ns->ns.ns_id;
}

static inline struct file *ns_open_detached_dentry(struct path *path,
						   struct mnt_namespace *ns)
{
	struct file *file;

	mntput(path->mnt);
	path->mnt = mntget(&ns->root->mnt);
	file = dentry_open(path, O_PATH, current_cred());
	if (IS_ERR(file))
		dissolve_on_fput(no_free_ptr(path->mnt));
	else
		file->f_mode |= FMODE_NEED_UNMOUNT;
	return file;
}
#endif

#ifdef __SAFE_C__
__unsafe
#endif
static struct mnt_namespace *get_detached_copy(const struct path *path, unsigned int flags)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable path_dentry = ns_path_dentry(path);
	struct user_namespace *user_ns = current->nsproxy->mnt_ns->user_ns;
	struct mnt_namespace *ns;
	struct mount *mnt;
	struct mount *__safec_nullable p;

	if (!path_mnt || !path_dentry)
		return ns_err_mnt_ns_path(path, -EINVAL);

	ns = alloc_mnt_ns(user_ns, true);
	if (IS_ERR(ns))
		return ns;

	namespace_lock();

	/*
	 * Record the sequence number of the source mount namespace.
	 * This needs to hold namespace_sem to ensure that the mount
	 * doesn't get attached.
	 */
	if (ns_is_mounted(path_mnt))
		ns_mnt_copy_seq_origin(ns, path_mnt);

	mnt = __do_loopback(path, (flags & AT_RECURSIVE),
			    (flags & OPEN_TREE_DROP_MNTNS_MOUNTS) ? 0 : CL_COPY_MNT_NS_FILE);
	if (IS_ERR(mnt)) {
		emptied_ns = ns;
		namespace_unlock();
		return ns_err_cast_mnt_ns_mount(mnt);
	}

	for (p = mnt; p; p = next_mnt(p, mnt)) {
		mnt_add_to_ns(ns, p);
		ns->nr_mounts++;
	}
	ns->root = mnt;
	namespace_unlock();
	return ns;
}

#ifdef __SAFE_C__
__unsafe
#endif
static struct file *open_detached_copy(struct path *path, unsigned int flags)
{
	struct mnt_namespace *ns = get_detached_copy(path, flags);

	if (IS_ERR(ns))
		return ns_err_cast_file_mnt_ns(path, ns);

	return ns_open_detached_dentry(path, ns);
}

enum mount_copy_flags_t {
	MOUNT_COPY_RECURSIVE    = (1 << 0),
	MOUNT_COPY_NEW		= (1 << 1),
};

#ifdef __SAFE_C__
__unsafe
#endif
static struct mnt_namespace *create_new_namespace(struct path *path,
						  enum mount_copy_flags_t flags)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable path_dentry = ns_path_dentry(path);
	struct mnt_namespace *ns = current->nsproxy->mnt_ns;
	struct user_namespace *user_ns = current_user_ns();
	struct mnt_namespace *__single new_ns;
	struct mount *new_ns_root, *old_ns_root;
	struct path to_path;
	struct pinned_mountpoint mp = {};
	struct mount *__single mnt;
	unsigned int copy_flags = 0;
	bool locked = false, recurse = flags & MOUNT_COPY_RECURSIVE;
	bool foreign = user_ns != ns->user_ns;

	if (!path_mnt || !path_dentry)
		return ns_err_mnt_ns_path(path, -EINVAL);

	if (unlikely(!d_can_lookup(path_dentry)))
		return ns_err_mnt_ns_path(path, -ENOTDIR);

	/*
	 * Without privileges over the mount namespace the copy is made from
	 * nothing mounted below @path may be left out. It would reveal what
	 * it covers. That's what unshare() gives such a caller as well.
	 */
	if (foreign)
		copy_flags |= CL_SLAVE | CL_COPY_UNBINDABLE;

	new_ns = alloc_mnt_ns(user_ns, false);
	if (IS_ERR(new_ns))
		return new_ns;

	old_ns_root = ns->root;
	to_path.mnt = &old_ns_root->mnt;
	to_path.dentry = old_ns_root->mnt.mnt_root;

	VFS_WARN_ON_ONCE(old_ns_root->mnt.mnt_sb->s_type != &nullfs_fs_type);

	lock_mount_exact(&to_path, &mp, true, copy_flags);
	if (IS_ERR(mp.parent)) {
		free_mnt_ns(new_ns);
		return ns_err_mnt_ns_path(path, PTR_ERR(mp.parent));
	}
	new_ns_root = ns_mp_parent(&mp);

	/*
	 * If the real rootfs had a locked mount on top of it somewhere
	 * in the stack, lock the new mount tree as well so it can't be
	 * exposed.
	 */
	{
		struct mount *__safec_nullable over;

		mnt = old_ns_root;
		while ((over = mnt->overmount)) {
			mnt = over;
			if (mnt->mnt.mnt_flags & MNT_LOCKED)
				locked = true;
		}
	}

	/*
	 * We don't emulate unshare()ing a mount namespace. We stick to
	 * the restrictions of creating detached bind-mounts. It has a
	 * lot saner and simpler semantics. A caller without privileges
	 * over the mount namespace can't leave out any child though.
	 */
	if (flags & MOUNT_COPY_NEW)
		mnt = clone_mnt(ns_real_mount(path_mnt), path_dentry, copy_flags);
	else if (foreign && !recurse &&
		 __has_children(ns_real_mount(path_mnt), path_dentry))
		mnt = ns_err_mount_path(path, -EINVAL);
	else
		mnt = __do_loopback(path, recurse, copy_flags);
	lock_mount_hash();
	if (IS_ERR(mnt)) {
		emptied_ns = new_ns;
		umount_tree(new_ns_root, 0);
		unlock_mount_hash();
		unlock_mount(&mp);
		return ns_err_cast_mnt_ns_mount(mnt);
	}

	if (locked)
		mnt->mnt.mnt_flags |= MNT_LOCKED;
	/*
	 * now mount the detached tree on top of the copy
	 * of the real rootfs we created.
	 */
	attach_mnt(mnt, new_ns_root, mp.mp);
	if (foreign)
		lock_mnt_tree(new_ns_root);
	unlock_mount_hash();
	unlock_mount(&mp);

	for (struct mount *__safec_nullable m = new_ns_root; m; m = next_mnt(m, new_ns_root)) {
		mnt_add_to_ns(new_ns, m);
		new_ns->nr_mounts++;
	}

	new_ns->root = new_ns_root;
	ns_tree_add(new_ns);
	return new_ns;
}

static struct file *open_new_namespace(struct path *path,
				       enum mount_copy_flags_t flags)
{
	struct mnt_namespace *new_ns;

	new_ns = create_new_namespace(path, flags);
	if (IS_ERR(new_ns))
		return ns_err_cast_file_mnt_ns(path, new_ns);
	return open_namespace_file(to_ns_common(new_ns));
}

#ifdef __SAFE_C__
__unsafe
#endif
static struct file *vfs_open_tree(int dfd, const char __user *filename, unsigned int flags)
{
	struct filename *name;
	struct path path = {};
	struct file *file;
	int ret;
	int lookup_flags = LOOKUP_AUTOMOUNT | LOOKUP_FOLLOW;

	BUILD_BUG_ON(OPEN_TREE_CLOEXEC != O_CLOEXEC);

	if (flags & ~(AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_RECURSIVE |
		      AT_SYMLINK_NOFOLLOW | OPEN_TREE_CLONE |
		      OPEN_TREE_CLOEXEC | OPEN_TREE_NAMESPACE |
		      OPEN_TREE_DROP_MNTNS_MOUNTS))
		return ERR_PTR(-EINVAL);

	/*
	 * Only meaningful when a tree is copied recursively: a non-recursive
	 * clone has no submounts to drop.  OPEN_TREE_NAMESPACE never copies
	 * pinned mount namespaces, so there the flag is a no-op.
	 */
	if ((flags & OPEN_TREE_DROP_MNTNS_MOUNTS) &&
	    (!(flags & AT_RECURSIVE) ||
	     !(flags & (OPEN_TREE_CLONE | OPEN_TREE_NAMESPACE))))
		return ERR_PTR(-EINVAL);

	if ((flags & (AT_RECURSIVE | OPEN_TREE_CLONE | OPEN_TREE_NAMESPACE)) ==
	    AT_RECURSIVE)
		return ERR_PTR(-EINVAL);

	if (hweight32(flags & (OPEN_TREE_CLONE | OPEN_TREE_NAMESPACE)) > 1)
		return ERR_PTR(-EINVAL);

	if (flags & AT_NO_AUTOMOUNT)
		lookup_flags &= ~LOOKUP_AUTOMOUNT;
	if (flags & AT_SYMLINK_NOFOLLOW)
		lookup_flags &= ~LOOKUP_FOLLOW;

	/*
	 * If we create a new mount namespace with the cloned mount tree we
	 * just care about being privileged over our current user namespace.
	 * The new mount namespace will be owned by it.
	 */
	if ((flags & OPEN_TREE_NAMESPACE) &&
	    !ns_current_ns_capable(CAP_SYS_ADMIN))
		return ERR_PTR(-EPERM);

	if ((flags & OPEN_TREE_CLONE) && !may_mount())
		return ERR_PTR(-EPERM);

	name = getname_uflags(filename, flags);
	ret = filename_lookup(dfd, name, lookup_flags, &path, NULL);
	putname(name);
	if (unlikely(ret))
		return ERR_PTR(ret);

	if (flags & OPEN_TREE_NAMESPACE)
		file = open_new_namespace(&path, (flags & AT_RECURSIVE) ? MOUNT_COPY_RECURSIVE : 0);
	else if (flags & OPEN_TREE_CLONE)
		file = open_detached_copy(&path, flags);
	else
		file = dentry_open(&path, O_PATH, current_cred());

	path_put(&path);
	return file;
}

SYSCALL_DEFINE3(open_tree, int, dfd, const char __user *, filename, unsigned, flags)
{
	int fd = get_unused_fd_flags(flags);
	struct file *file;

	if (fd < 0)
		return fd;
	file = vfs_open_tree(dfd, filename, flags);
	if (IS_ERR_OR_NULL(file)) {
		put_unused_fd(fd);
		return file ? PTR_ERR(file) : -ENOMEM;
	}
#ifdef __SAFE_C__
	ns_fd_install_c(fd, file);
#else
	fd_install(fd, file);
#endif
	return fd;
}

/*
 * Don't allow locked mount flags to be cleared.
 *
 * No locks need to be held here while testing the various MNT_LOCK
 * flags because those flags can never be cleared once they are set.
 */
static bool can_change_locked_flags(const struct mount *mnt, unsigned int mnt_flags)
{
	unsigned int fl = mnt->mnt.mnt_flags;

	if ((fl & MNT_LOCK_READONLY) &&
	    !(mnt_flags & MNT_READONLY))
		return false;

	if ((fl & MNT_LOCK_NODEV) &&
	    !(mnt_flags & MNT_NODEV))
		return false;

	if ((fl & MNT_LOCK_NOSUID) &&
	    !(mnt_flags & MNT_NOSUID))
		return false;

	if ((fl & MNT_LOCK_NOEXEC) &&
	    !(mnt_flags & MNT_NOEXEC))
		return false;

	if ((fl & MNT_LOCK_ATIME) &&
	    ((fl & MNT_ATIME_MASK) != (mnt_flags & MNT_ATIME_MASK)))
		return false;

	return true;
}

static int change_mount_ro_state(struct mount *mnt, unsigned int mnt_flags)
{
	bool readonly_request = (mnt_flags & MNT_READONLY);

	if (readonly_request == __mnt_is_readonly(&mnt->mnt))
		return 0;

	if (readonly_request)
		return mnt_make_readonly(mnt);

	mnt->mnt.mnt_flags &= ~MNT_READONLY;
	return 0;
}

static void set_mount_attributes(struct mount *mnt, unsigned int mnt_flags)
{
	mnt_flags |= mnt->mnt.mnt_flags & ~MNT_USER_SETTABLE_MASK;
	mnt->mnt.mnt_flags = mnt_flags;
	ns_touch_mnt_namespace(mnt);
}

static void mnt_warn_timestamp_expiry(const struct path *mountpoint,
				      struct vfsmount *mnt)
{
	struct super_block *sb = ns_mnt_sb(mnt);

	if (!__mnt_is_readonly(mnt) &&
	   (!(sb->s_iflags & SB_I_TS_EXPIRY_WARNED)) &&
	   (ktime_get_real_seconds() + TIME_UPTIME_SEC_MAX > sb->s_time_max)) {
#ifdef __SAFE_C__
		ns_print_ts_expiry_warn(mountpoint, mnt, sb);
#else
		char *buf, *mntpath;

		buf = __getname();
		if (buf)
			mntpath = d_path(mountpoint, buf, PATH_MAX);
		else
			mntpath = ERR_PTR(-ENOMEM);
		if (IS_ERR(mntpath))
			mntpath = "(unknown)";

		pr_warn("%s filesystem being %s at %s supports timestamps until %ptTd (0x%llx)\n",
			sb->s_type->name,
			is_mounted(mnt) ? "remounted" : "mounted",
			mntpath, &sb->s_time_max,
			(unsigned long long)sb->s_time_max);

		sb->s_iflags |= SB_I_TS_EXPIRY_WARNED;
		__putname(buf);
#endif
	}
}

/*
 * Handle reconfiguration of the mountpoint only without alteration of the
 * superblock it refers to.  This is triggered by specifying MS_REMOUNT|MS_BIND
 * to mount(2).
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_set_mount_attributes_c(const struct mount *mnt, int mnt_flags)
{
	set_mount_attributes((struct mount *)mnt, mnt_flags);
}

__unsafe static __always_inline int
ns_change_mount_ro_state_c(const struct mount *mnt, int mnt_flags)
{
	return change_mount_ro_state((struct mount *)mnt, mnt_flags);
}
#else
#define ns_set_mount_attributes_c(mnt, mnt_flags) set_mount_attributes((mnt), (mnt_flags))
#define ns_change_mount_ro_state_c(mnt, mnt_flags) change_mount_ro_state((mnt), (mnt_flags))
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_mnt_warn_timestamp_expiry_c(const struct path *mountpoint,
			       const struct vfsmount *mnt)
{
	mnt_warn_timestamp_expiry(mountpoint, (struct vfsmount *)mnt);
}
#else
#define ns_mnt_warn_timestamp_expiry_c(mp, mnt) mnt_warn_timestamp_expiry((mp), (mnt))
#endif

static int do_reconfigure_mnt(const struct path *path, unsigned int mnt_flags)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct super_block *sb;
	struct mount *mnt;
	int ret;

	if (!path_mnt)
		return -EINVAL;

	sb = ns_mnt_sb(path_mnt);
	mnt = ns_real_mount(path_mnt);

	if (!check_mnt(mnt))
		return -EINVAL;

	if (!path_mounted(path))
		return -EINVAL;

	if (!can_change_locked_flags(mnt, mnt_flags))
		return -EPERM;

	/*
	 * We're only checking whether the superblock is read-only not
	 * changing it, so only take down_read(&sb->s_umount).
	 */
	ns_sb_down_read_umount(sb);
	lock_mount_hash();
	ret = ns_change_mount_ro_state_c(mnt, mnt_flags);
	if (ret == 0)
		ns_set_mount_attributes_c(mnt, mnt_flags);
	unlock_mount_hash();
	ns_sb_up_read_umount(sb);

	ns_mnt_warn_timestamp_expiry_c(path, &mnt->mnt);

	return ret;
}

/*
 * change filesystem flags. dir should be a physical root of filesystem.
 * If you've mounted a non-root directory somewhere and want to do remount
 * on it - tough luck.
 */
#ifdef __SAFE_C__
__unsafe
#endif
static int do_remount(const struct path *path, int sb_flags,
		      int mnt_flags, void *__safec_nullable data)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable path_dentry = ns_path_dentry(path);
	int err;
	struct super_block *sb;
	struct mount *mnt;
	struct fs_context *fc;

	if (!path_mnt || !path_dentry)
		return -EINVAL;

	sb = ns_mnt_sb(path_mnt);
	mnt = ns_real_mount(path_mnt);

	if (!check_mnt(mnt))
		return -EINVAL;

	if (!path_mounted(path))
		return -EINVAL;

	if (!can_change_locked_flags(mnt, mnt_flags))
		return -EPERM;

	fc = fs_context_for_reconfigure(path_dentry, sb_flags, MS_RMT_MASK);
	if (IS_ERR(fc))
		return PTR_ERR(fc);

	/*
	 * Indicate to the filesystem that the remount request is coming
	 * from the legacy mount system call.
	 */
	fc->oldapi = true;

	err = parse_monolithic_mount_data(fc, data);
	if (!err) {
		down_write(&sb->s_umount);
		err = -EPERM;
		if (ns_capable(sb->s_user_ns, CAP_SYS_ADMIN)) {
			err = reconfigure_super(fc);
			if (!err) {
				lock_mount_hash();
				set_mount_attributes(mnt, mnt_flags);
				unlock_mount_hash();
			}
		}
		up_write(&sb->s_umount);
	}

	mnt_warn_timestamp_expiry(path, &mnt->mnt);

	put_fs_context(fc);
	return err;
}

static inline int tree_contains_unbindable(const struct mount *mnt)
{
	const struct mount *__safec_nullable p;
	for (p = mnt; p; p = next_mnt(p, mnt)) {
		if (IS_MNT_UNBINDABLE(p))
			return 1;
	}
	return 0;
}

static int do_set_group(const struct path *from_path, const struct path *to_path)
{
	struct vfsmount *__safec_nullable from_mnt = ns_path_mnt(from_path);
	struct vfsmount *__safec_nullable to_mnt = ns_path_mnt(to_path);
	struct mount *from;
	struct mount *to;
	int err;

	if (!from_mnt || !to_mnt)
		return -EINVAL;

	from = ns_real_mount(from_mnt);
	to = ns_real_mount(to_mnt);

	namespace_lock();

	err = may_change_propagation(from);
	if (err)
		goto out_unlock;
	err = may_change_propagation(to);
	if (err)
		goto out_unlock;

	err = -EINVAL;
	/* To and From paths should be mount roots */
	if (!path_mounted(from_path))
		goto out_unlock;
	if (!path_mounted(to_path))
		goto out_unlock;

	/* Setting sharing groups is only allowed across same superblock */
	if (ns_mnt_sb(&from->mnt) != ns_mnt_sb(&to->mnt))
		goto out_unlock;

	/* From mount root should be wider than To mount root */
#ifdef __SAFE_C__
	if (!ns_is_subdir_c(ns_mnt_root(&to->mnt), ns_mnt_root(&from->mnt)))
#else
	if (!is_subdir(ns_mnt_root(&to->mnt), ns_mnt_root(&from->mnt)))
#endif
		goto out_unlock;

	/* From mount should not have locked children in place of To's root */
	if (ns_has_locked_children_c(from, ns_mnt_root(&to->mnt)))
		goto out_unlock;

	/* Setting sharing groups is only allowed on private mounts */
	if (IS_MNT_SHARED(to) || ns_is_mnt_slave(to) || IS_MNT_UNBINDABLE(to))
		goto out_unlock;

	/* From should not be private */
	if (!IS_MNT_SHARED(from) && !ns_is_mnt_slave(from))
		goto out_unlock;

	if (ns_is_mnt_slave(from))
		ns_link_slave_from(to, from);

	if (IS_MNT_SHARED(from))
		ns_link_shared_from(to, from);

	read_seqlock_excl(&mount_lock);
	ns_touch_mnt_namespace(to);
	read_sequnlock_excl(&mount_lock);
	err = 0;

out_unlock:
	namespace_unlock();
	return err;
}

/**
 * path_overmounted - check if path is overmounted
 * @path: path to check
 *
 * Check if path is overmounted, i.e., if there's a mount on top of
 * @path->mnt with @path->dentry as mountpoint.
 *
 * Context: namespace_sem must be held at least shared.
 * MUST NOT be called under lock_mount_hash() (there one should just
 * call __lookup_mnt() and check if it returns NULL).
 * Return: If path is overmounted true is returned, false if not.
 */
static inline bool path_overmounted(const struct path *path)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable path_dentry = ns_path_dentry(path);
	unsigned seq;
	bool no_child;

	if (!path_mnt || !path_dentry)
		return false;

	seq = read_seqbegin(&mount_lock);
	rcu_read_lock();
	no_child = !ns_lookup_mnt_c(path_mnt, path_dentry);
	rcu_read_unlock();
	if (need_seqretry(&mount_lock, seq)) {
		read_seqlock_excl(&mount_lock);
		no_child = !ns_lookup_mnt_c(path_mnt, path_dentry);
		read_sequnlock_excl(&mount_lock);
	}
	return unlikely(!no_child);
}

/*
 * Check if there is a possibly empty chain of descent from p1 to p2.
 * Locks: namespace_sem (shared) or mount_lock (read_seqlock_excl).
 */
static bool mount_is_ancestor(const struct mount *p1, const struct mount *p2)
{
	while (p2 != p1 && ns_mnt_has_parent(p2))
		p2 = ns_mnt_parent(p2);
	return p2 == p1;
}

/**
 * can_move_mount_beneath - check that we can mount beneath the top mount
 * @mnt_from: mount we are trying to move
 * @mnt_to:   mount under which to mount
 * @mp:   mountpoint of @mnt_to
 *
 * - Make sure that @mnt_from can take over the lock of @mnt_to. A
 *   mount of a mount namespace file is left out of a copy of the tree
 *   and can't.
 * - Ensure that nothing has been mounted on top of @mnt_from before we
 *   grabbed @namespace_sem to avoid creating pointless shadow mounts.
 * - Prevent mounting beneath a mount if the propagation relationship
 *   between the source mount, parent mount, and top mount would lead to
 *   nonsensical mount trees.
 *
 * Context: This function expects namespace_lock() to be held.
 * Return: On success 0, and on error a negative error code is returned.
 */
static int can_move_mount_beneath(const struct mount *mnt_from,
				  const struct mount *mnt_to,
				  const struct pinned_mountpoint *mp)
{
	struct mount *parent_mnt_to = ns_mnt_parent(mnt_to);

	/*
	 * @mnt_from takes over the lock of @mnt_to. copy_tree() leaves a
	 * mount of a mount namespace file out of every copy made without
	 * CL_COPY_MNT_NS_FILE, together with what is mounted on it, so it
	 * can't keep anything hidden.
	 */
	if (IS_MNT_LOCKED(mnt_to) && is_mnt_ns_file(ns_mnt_root(&mnt_from->mnt)))
		return -EINVAL;

	/* Avoid creating shadow mounts during mount propagation. */
	if (ns_mnt_has_overmount(mnt_from))
		return -EINVAL;

	if (mount_is_ancestor(mnt_to, mnt_from))
		return -EINVAL;

	/*
	 * If the parent mount propagates to the child mount this would
	 * mean mounting @mnt_from on @mnt_to->mnt_parent and then
	 * propagating a copy @c of @mnt_from on top of @mnt_to. This
	 * defeats the whole purpose of mounting beneath another mount.
	 */
	if (ns_propagation_would_overmount(parent_mnt_to, mnt_to, mp))
		return -EINVAL;

	/*
	 * If @mnt_to->mnt_parent propagates to @mnt_from this would
	 * mean propagating a copy @c of @mnt_from on top of @mnt_from.
	 * Afterwards @mnt_from would be mounted on top of
	 * @mnt_to->mnt_parent and @mnt_to would be unmounted from
	 * @mnt->mnt_parent and remounted on @mnt_from. But since @c is
	 * already mounted on @mnt_from, @mnt_to would ultimately be
	 * remounted on top of @c. Afterwards, @mnt_from would be
	 * covered by a copy @c of @mnt_from and @c would be covered by
	 * @mnt_from itself. This defeats the whole purpose of mounting
	 * @mnt_from beneath @mnt_to.
	 */
	if (check_mnt(mnt_from) &&
	    ns_propagation_would_overmount(parent_mnt_to, mnt_from, mp))
		return -EINVAL;

	return 0;
}

/* may_use_mount() - check if a mount tree can be used
 * @mnt: vfsmount to be used
 *
 * This helper checks if the caller may use the mount tree starting
 * from @path->mnt. The caller may use the mount tree under the
 * following circumstances:
 *
 * (1) The caller is located in the mount namespace of the mount tree.
 *     This also implies that the mount does not belong to an anonymous
 *     mount namespace.
 * (2) The caller is trying to use a mount tree that belongs to an
 *     anonymous mount namespace.
 *
 *     For that to be safe, this helper enforces that the origin mount
 *     namespace the anonymous mount namespace was created from is the
 *     same as the caller's mount namespace by comparing the sequence
 *     numbers.
 *
 *     The ownership of a non-anonymous mount namespace such as the
 *     caller's cannot change.
 *     => We know that the caller's mount namespace is stable.
 *
 *     If the origin sequence number of the anonymous mount namespace is
 *     the same as the sequence number of the caller's mount namespace.
 *     => The owning namespaces are the same.
 *
 *     ==> The earlier capability check on the owning namespace of the
 *         caller's mount namespace ensures that the caller has the
 *         ability to use the mount tree.
 *
 * Returns true if the mount tree can be used, false otherwise.
 */
static inline bool may_use_mount(struct mount *mnt)
{
	if (check_mnt(mnt))
		return true;

	/*
	 * Make sure that noone unmounted the target path or somehow
	 * managed to get their hands on something purely kernel
	 * internal.
	 */
	if (!ns_is_mounted(&mnt->mnt))
		return false;

	return check_anonymous_mnt(mnt);
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
ns_attach_recursive_mnt_c(const struct mount *old, struct pinned_mountpoint *mp)
{
	return attach_recursive_mnt((struct mount *)old, mp);
}
#else
#define ns_attach_recursive_mnt_c(old, mp) attach_recursive_mnt((old), (mp))
#endif

static int do_move_mount(const struct path *old_path,
			 const struct path *new_path,
			 enum mnt_tree_flags_t flags)
{
	struct vfsmount *__safec_nullable old_mnt = ns_path_mnt(old_path);
	struct dentry *__safec_nullable old_dentry = ns_path_dentry(old_path);
	struct vfsmount *__safec_nullable new_mnt = ns_path_mnt(new_path);
	struct dentry *__safec_nullable new_dentry = ns_path_dentry(new_path);
	struct pinned_mountpoint mp = {};
	struct mount *old, *parent;
	int err;
	bool beneath = flags & MNT_TREE_BENEATH;

	if (!old_mnt || !old_dentry || !new_mnt || !new_dentry)
		return -EINVAL;

	old = ns_real_mount(old_mnt);

	if (!path_mounted(old_path))
		return -EINVAL;

	if (ns_d_is_dir(new_dentry) != ns_d_is_dir(old_dentry))
		return -EINVAL;

	do_lock_mount(new_path, &mp, beneath);
	if (IS_ERR(mp.parent))
		return PTR_ERR(mp.parent);
	parent = ns_mp_parent(&mp);

	err = -EINVAL;
	if (check_mnt(old)) {
		/* if the source is in our namespace... */
		/* ... it should be detachable from parent */
		if (!ns_mnt_has_parent(old) || IS_MNT_LOCKED(old))
			goto out_unlock;
		/* ... which should not be shared */
		if (IS_MNT_SHARED(ns_mnt_parent(old)))
			goto out_unlock;
		/* ... and the target should be in our namespace */
		if (!check_mnt(parent))
			goto out_unlock;
	} else {
		/*
		 * otherwise the source must be the root of some anon namespace.
		 */
		if (!ns_anon_ns_root(old))
			goto out_unlock;
		/*
		 * Bail out early if the target is within the same namespace -
		 * subsequent checks would've rejected that, but they lose
		 * some corner cases if we check it early.
		 */
		if (ns_mnt_ns_of(old) == ns_mnt_ns_of(parent))
			goto out_unlock;
		/*
		 * Target should be either in our namespace or in an acceptable
		 * anon namespace, sensu check_anonymous_mnt().
		 */
		if (!may_use_mount(parent))
			goto out_unlock;
	}

	if (beneath) {
		struct mount *over = ns_real_mount(new_mnt);

		if (parent != ns_mnt_parent(over)) {
			struct mount *__safec_nullable mounted = ns_mnt_overmount(parent);

			if (!mounted)
				goto out_unlock;
			err = can_move_mount_beneath(old, mounted, &mp);
		} else {
			err = can_move_mount_beneath(old, over, &mp);
		}
		if (err)
			goto out_unlock;
	}

	/*
	 * Don't move a mount tree containing unbindable mounts to a destination
	 * mount which is shared.
	 */
	if (IS_MNT_SHARED(parent) && tree_contains_unbindable(old)) {
		err = -EINVAL;
		goto out_unlock;
	}
	if (!check_for_nsfs_mounts(old) || mount_is_ancestor(old, parent)) {
		err = -ELOOP;
		goto out_unlock;
	}

	err = ns_attach_recursive_mnt_c(old, &mp);
out_unlock:
	unlock_mount(&mp);
	return err;
}

static int do_move_mount_old(const struct path *path, const char *old_name)
{
	struct path old_path = {};
	int err;

	if (!old_name || !*old_name)
		return -EINVAL;

	err = kern_path(old_name, LOOKUP_FOLLOW, &old_path);
	if (err)
		return err;

	err = do_move_mount(&old_path, path, 0);
	path_put(&old_path);
	return err;
}

/*
 * add a mount into a namespace's mount tree
 */
static int do_add_mount(struct mount *newmnt, const struct pinned_mountpoint *mp,
			int mnt_flags)
{
	struct mount *parent;

	if (IS_ERR(mp->parent))
		return PTR_ERR(mp->parent);
	parent = ns_mp_parent(mp);

	mnt_flags &= ~MNT_INTERNAL_FLAGS;

	if (unlikely(!check_mnt(parent))) {
		/* that's acceptable only for automounts done in private ns */
		if (!(mnt_flags & MNT_SHRINKABLE))
			return -EINVAL;
		/* ... and for those we'd better have mountpoint still alive */
		if (!ns_is_mounted(&parent->mnt))
			return -EINVAL;
	}

	/* Refuse the same filesystem on the same mount point */
	if (ns_mnt_sb(&parent->mnt) == ns_mnt_sb(&newmnt->mnt) &&
	    ns_mnt_root(&parent->mnt) == ns_mp_dentry(mp))
		return -EBUSY;

	if (ns_d_is_symlink(ns_mnt_root(&newmnt->mnt)))
		return -EINVAL;

	newmnt->mnt.mnt_flags = mnt_flags;
	return graft_tree(newmnt, mp);
}

#ifdef __SAFE_C__
__unsafe
#endif
static bool mount_too_revealing(const struct super_block *sb, int *new_mnt_flags);

/*
 * Create a new mount using a superblock configuration and request it
 * be added to the namespace tree.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline int
ns_do_new_mount_fc_check(const struct fs_context *fc, const struct vfsmount *mnt,
			 int mnt_flags)
{
	struct fs_context *mut_fc = (struct fs_context *)fc;
	struct vfsmount *mut_mnt = (struct vfsmount *)mnt;
	struct dentry *__safec_nullable root = ns_fc_root(mut_fc);
	struct super_block *sb;
	int error;

	if (!root) {
		mntput(mut_mnt);
		return -EINVAL;
	}
	sb = ns_d_sb(root);
	error = security_sb_kern_mount(sb);
	if (unlikely(error)) {
		mntput(mut_mnt);
		return error;
	}

	if (unlikely(mount_too_revealing(sb, &mnt_flags))) {
		mntput(mut_mnt);
		ns_error_too_revealing(mut_fc);
		return -EPERM;
	}
	return 0;
}
#endif

static int do_new_mount_fc(struct fs_context *fc, const struct path *mountpoint,
			   unsigned int mnt_flags)
{
#ifndef __SAFE_C__
	struct dentry *__safec_nullable root;
	struct super_block *sb;
#endif
	struct vfsmount *mnt = fc_mount(fc);
	struct pinned_mountpoint mp = {};
	int error;

	if (IS_ERR(mnt))
		return PTR_ERR(mnt);

#ifdef __SAFE_C__
	error = ns_do_new_mount_fc_check(fc, mnt, mnt_flags);
	if (error)
		return error;
#else
	root = ns_fc_root(fc);
	if (!root) {
		mntput(mnt);
		return -EINVAL;
	}
	sb = ns_d_sb(root);
	error = security_sb_kern_mount(sb);
	if (unlikely(error)) {
		mntput(mnt);
		return error;
	}

	if (unlikely(mount_too_revealing(sb, &mnt_flags))) {
		mntput(mnt);
		ns_error_too_revealing(fc);
		return -EPERM;
	}
#endif

	mnt_warn_timestamp_expiry(mountpoint, mnt);

	do_lock_mount(mountpoint, &mp, false);
	error = do_add_mount(ns_real_mount(mnt), &mp, mnt_flags);
	unlock_mount(&mp);
	if (error)
		mntput(mnt);
	return error;
}

/*
 * create a new mount for userspace and request it to be added into the
 * namespace's tree
 */
#ifdef __SAFE_C__
__unsafe
#endif
static int do_new_mount(const struct path *path, const char *fstype,
			int sb_flags, int mnt_flags,
			const char *name, void *__safec_nullable data)
{
	struct file_system_type *type;
	struct fs_context *fc;
	const char *__null_terminated __safec_nullable subtype = NULL;
	int err = 0;

	if (!fstype)
		return -EINVAL;

	type = get_fs_type(fstype);
	if (!type)
		return -ENODEV;

	if (type->fs_flags & FS_HAS_SUBTYPE) {
		subtype = strchr(fstype, '.');
		if (subtype) {
			if (!*subtype) {
				put_filesystem(type);
				return -EINVAL;
			}
			subtype++;
			if (!*subtype) {
				put_filesystem(type);
				return -EINVAL;
			}
		}
	}

	fc = fs_context_for_mount(type, sb_flags);
	put_filesystem(type);
	if (IS_ERR(fc))
		return PTR_ERR(fc);

	/*
	 * Indicate to the filesystem that the mount request is coming
	 * from the legacy mount system call.
	 */
	fc->oldapi = true;

	if (subtype)
		err = vfs_parse_fs_string(fc, "subtype", subtype);
	if (!err && name)
		err = vfs_parse_fs_string(fc, "source", name);
	if (!err)
		err = parse_monolithic_mount_data(fc, data);
	if (!err && !mount_capable(fc))
		err = -EPERM;
	if (!err)
		err = do_new_mount_fc(fc, path, mnt_flags);

	put_fs_context(fc);
	return err;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
ns_get_mountpoint_c(const struct dentry *dentry, struct pinned_mountpoint *mp)
{
	return get_mountpoint((struct dentry *)dentry, mp);
}
#else
#define ns_get_mountpoint_c(dentry, mp) get_mountpoint((dentry), (mp))
#endif

static void lock_mount_exact(const struct path *path,
			     struct pinned_mountpoint *mp, bool copy_mount,
			     unsigned int copy_flags)
{
	struct vfsmount *__safec_nullable mnt = ns_path_mnt(path);
	struct dentry *__safec_nullable dentry = ns_path_dentry(path);
	struct mount *parent;
	int err;

	if (!mnt || !dentry) {
		ns_mp_set_err(mp, -EINVAL);
		return;
	}

	/* Assert that inode_lock() locked the correct inode. */
	VFS_WARN_ON_ONCE(copy_mount && !path_mounted(path));

	ns_inode_lock(dentry);
	namespace_lock();
	if (unlikely(ns_cant_mount(dentry)))
		err = -ENOENT;
	else if (!copy_mount && path_overmounted(path))
		err = -EBUSY;
	else
		err = ns_get_mountpoint_c(dentry, mp);
	if (unlikely(err)) {
		namespace_unlock();
		ns_inode_unlock(dentry);
		ns_mp_set_err(mp, err);
		return;
	}

	if (copy_mount)
		parent = ns_clone_mnt_c(ns_real_mount(mnt), dentry, copy_flags);
	else
		parent = ns_real_mount(mnt);
	ns_mp_set_parent(mp, parent);
	if (unlikely(IS_ERR(parent)))
		__unlock_mount(mp);
}

int finish_automount(struct vfsmount *m, const struct path *path)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct pinned_mountpoint mp = {};
	struct mount *mnt;
	int err;

	if (!m)
		return 0;
	if (IS_ERR(m))
		return PTR_ERR(m);
	if (!path_mnt) {
		mntput(m);
		return -EINVAL;
	}

	mnt = ns_real_mount(m);

	if (ns_mnt_root(m) == ns_path_dentry(path)) {
		mntput(m);
		return -ELOOP;
	}

	/*
	 * we don't want to use LOCK_MOUNT() - in this case finding something
	 * that overmounts our mountpoint to be means "quitely drop what we've
	 * got", not "try to mount it on top".
	 */
	lock_mount_exact(path, &mp, false, 0);
	if (IS_ERR(mp.parent) && PTR_ERR(mp.parent) == -EBUSY) {
		mntput(m);
		return 0;
	}

	err = do_add_mount(mnt, &mp, path_mnt->mnt_flags | MNT_SHRINKABLE);
	unlock_mount(&mp);
	if (unlikely(err))
		mntput(m);
	return err;
}

/**
 * mnt_set_expiry - Put a mount on an expiration list
 * @mnt: The mount to list.
 * @expiry_list: The list to add the mount to.
 */
void mnt_set_expiry(struct vfsmount *mnt, struct list_head *expiry_list)
{
	read_seqlock_excl(&mount_lock);
	ns_mnt_set_expire(mnt, expiry_list);
	read_sequnlock_excl(&mount_lock);
}
EXPORT_SYMBOL(mnt_set_expiry);

/*
 * process a list of expirable mountpoints with the intent of discarding any
 * mountpoints that aren't in use and haven't been touched since last we came
 * here
 */
#ifdef __SAFE_C__
__unsafe
#endif
void mark_mounts_for_expiry(struct list_head *mounts)
{
	struct mount *mnt, *next;
	LIST_HEAD(graveyard);

	if (list_empty(mounts))
		return;

	namespace_lock();
	lock_mount_hash();

	/* extract from the expiration list every vfsmount that matches the
	 * following criteria:
	 * - already mounted
	 * - only referenced by its parent vfsmount
	 * - still marked for expiry (marked on the last call here; marks are
	 *   cleared by mntput())
	 */
	list_for_each_entry_safe(mnt, next, mounts, mnt_expire) {
		if (!is_mounted(&mnt->mnt))
			continue;
		/* lock_mnt_tree() leaves expirable mounts alone */
		VFS_WARN_ON_ONCE(IS_MNT_LOCKED(mnt));
		if (!xchg(&mnt->mnt_expiry_mark, 1) ||
			propagate_mount_busy(mnt, 1))
			continue;
		list_move(&mnt->mnt_expire, &graveyard);
	}
	while (!list_empty(&graveyard)) {
		mnt = list_first_entry(&graveyard, struct mount, mnt_expire);
		/* an earlier umount_tree() may have moved a busy mount here */
		if (propagate_mount_busy(mnt, 1)) {
			list_move(&mnt->mnt_expire, mounts);
			continue;
		}
		touch_mnt_namespace(mnt->mnt_ns);
		umount_tree(mnt, UMOUNT_PROPAGATE|UMOUNT_SYNC);
	}

	unlock_mount_hash();
	namespace_unlock();
}

EXPORT_SYMBOL_GPL(mark_mounts_for_expiry);

/*
 * Unmount @mnt if it's a shrinkable mount without children that nobody uses.
 *
 * mount_lock must be held for write
 */
static bool shrink_submount(struct mount *mnt)
{
	/* not the kernel's to remove either */
	if (IS_MNT_LOCKED(mnt) || propagate_mount_busy(mnt, 1))
		return false;
	ns_touch_mnt_namespace(mnt);
	umount_tree(mnt, UMOUNT_PROPAGATE|UMOUNT_SYNC);
	return true;
}

/*
 * Ripoff of 'select_parent()'
 *
 * unmount the shrinkable submounts of @parent that aren't busy, children
 * before their parent, and say whether anything went
 *
 * The cursor into the children of @this_parent survives the umount of a
 * child mount without child mounts. The mounts that get umounted together with
 * it are located under receiving mounts of @this_parent and never under
 * @this_parent itself. The one exception is @this_parent getting unmounted
 * then the walk starts over.
 */
#ifdef __SAFE_C__
__unsafe
#endif
static bool __shrink_submounts(struct mount *parent)
{
	struct mount *this_parent = parent;
	struct list_head *next;
	bool shrunk = false;

repeat:
	next = this_parent->mnt_mounts.next;
resume:
	while (next != &this_parent->mnt_mounts) {
		struct list_head *tmp = next;
		struct mount *mnt = list_entry(tmp, struct mount, mnt_child);

		next = tmp->next;
		if (!(mnt->mnt.mnt_flags & MNT_SHRINKABLE))
			continue;
		/*
		 * Descend a level if the d_mounts list is non-empty.
		 */
		if (!list_empty(&mnt->mnt_mounts)) {
			this_parent = mnt;
			goto repeat;
		}
		if (!shrink_submount(mnt))
			continue;
		shrunk = true;
		if (unlikely(this_parent->mnt.mnt_flags & MNT_UMOUNT))
			return true;
	}
	/*
	 * All done at this level ... ascend and resume the search
	 */
	if (this_parent != parent) {
		struct mount *mnt = this_parent;

		next = mnt->mnt_child.next;
		this_parent = mnt->mnt_parent;
		/* its children are gone, maybe it can go as well */
		if (shrink_submount(mnt)) {
			shrunk = true;
			if (unlikely(this_parent->mnt.mnt_flags & MNT_UMOUNT))
				return true;
		}
		goto resume;
	}
	return shrunk;
}

/*
 * unmount the shrinkable submounts of @mnt that aren't busy
 *
 * The busy check and the umount of a mount are adjacent. An umount can
 * still empty or move a mount in a part of the tree that was walked
 * already, so walk again until nothing goes.
 *
 * mount_lock must be held for write
 */
static void shrink_submounts(struct mount *mnt)
{
	for (;;) {
		if (!__shrink_submounts(mnt))
			break;
	}
}

#ifdef __SAFE_C__
__unsafe
#endif
static void *__safec_nullable copy_mount_options(const void __user *__safec_nullable data)
{
	char *copy;
	unsigned left, offset;
#ifdef __SAFE_C__
	const char __user *__bidi_indexable udata;
#endif

	if (!data)
		return NULL;

	copy = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!copy)
		return ERR_PTR(-ENOMEM);

	left = copy_from_user(copy, data, PAGE_SIZE);

	/*
	 * Not all architectures have an exact copy_from_user(). Resort to
	 * byte at a time.
	 */
#ifdef __SAFE_C__
	udata = ns_forge_user_page(data);
#endif
	offset = PAGE_SIZE - left;
	while (left) {
		char c;
#ifdef __SAFE_C__
		if (get_user(c, udata + offset))
			break;
#else
		if (get_user(c, (const char __user *)data + offset))
			break;
#endif
		copy[offset] = c;
		left--;
		offset++;
	}

	if (left == PAGE_SIZE) {
		kfree(copy);
		return ERR_PTR(-EFAULT);
	}

	return copy;
}

static char *__safec_nullable copy_mount_string(const void __user *__safec_nullable data)
{
#ifdef __SAFE_C__
	return ns_strndup_user_path(data);
#else
	if (!data)
		return NULL;
	return strndup_user(data, PATH_MAX);
#endif
}

/*
 * Flags is a 32-bit value that allows up to 31 non-fs dependent flags to
 * be given to the mount() call (ie: read-only, no-dev, no-suid etc).
 *
 * data is a (void *) that can point to any structure up to
 * PAGE_SIZE-1 bytes, which can contain arbitrary fs-dependent
 * information (or be NULL).
 *
 * Pre-0.97 versions of mount() didn't have a flags word.
 * When the flags word was introduced its top half was required
 * to have the magic value 0xC0ED, and this remained so until 2.4.0-test9.
 * Therefore, if this magic number is present, it carries no information
 * and must be discarded.
 */
int path_mount(const char *dev_name, const struct path *path,
		const char *type_page, unsigned long flags,
		void *__safec_nullable data_page)
{
	unsigned int mnt_flags = 0, sb_flags;
	int ret;

	/* Discard magic */
	if ((flags & MS_MGC_MSK) == MS_MGC_VAL)
		flags &= ~MS_MGC_MSK;

	/* Basic sanity checks */
	if (data_page) {
#ifdef __SAFE_C__
		ns_zero_last_page_byte(data_page);
#else
		((char *)data_page)[PAGE_SIZE - 1] = 0;
#endif
	}

	if (flags & MS_NOUSER)
		return -EINVAL;

	__unsafe {
		ret = security_sb_mount(dev_name, path, type_page, flags, data_page);
	}
	if (ret)
		return ret;
	if (!may_mount())
		return -EPERM;
	if (flags & SB_MANDLOCK)
		warn_mandlock();

	/* Default to relatime unless overridden */
	if (!(flags & MS_NOATIME))
		mnt_flags |= MNT_RELATIME;

	/* Separate the per-mountpoint flags */
	if (flags & MS_NOSUID)
		mnt_flags |= MNT_NOSUID;
	if (flags & MS_NODEV)
		mnt_flags |= MNT_NODEV;
	if (flags & MS_NOEXEC)
		mnt_flags |= MNT_NOEXEC;
	if (flags & MS_NOATIME)
		mnt_flags |= MNT_NOATIME;
	if (flags & MS_NODIRATIME)
		mnt_flags |= MNT_NODIRATIME;
	if (flags & MS_STRICTATIME)
		mnt_flags &= ~(MNT_RELATIME | MNT_NOATIME);
	if (flags & MS_RDONLY)
		mnt_flags |= MNT_READONLY;
	if (flags & MS_NOSYMFOLLOW)
		mnt_flags |= MNT_NOSYMFOLLOW;

	/* The default atime for remount is preservation */
	if ((flags & MS_REMOUNT) &&
	    ((flags & (MS_NOATIME | MS_NODIRATIME | MS_RELATIME |
		       MS_STRICTATIME)) == 0)) {
		struct vfsmount *__safec_nullable mnt = ns_path_mnt(path);

		if (!mnt)
			return -EINVAL;
		mnt_flags &= ~MNT_ATIME_MASK;
		mnt_flags |= mnt->mnt_flags & MNT_ATIME_MASK;
	}

	sb_flags = flags & (SB_RDONLY |
			    SB_SYNCHRONOUS |
			    SB_MANDLOCK |
			    SB_DIRSYNC |
			    SB_SILENT |
			    SB_POSIXACL |
			    SB_LAZYTIME |
			    SB_I_VERSION);

	if ((flags & (MS_REMOUNT | MS_BIND)) == (MS_REMOUNT | MS_BIND))
		return do_reconfigure_mnt(path, mnt_flags);
	if (flags & MS_REMOUNT)
		return do_remount(path, sb_flags, mnt_flags, data_page);
	if (flags & MS_BIND)
		return do_loopback(path, dev_name, flags & MS_REC);
	if (flags & (MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE))
		return do_change_type(path, flags);
	if (flags & MS_MOVE)
		return do_move_mount_old(path, dev_name);

	return do_new_mount(path, type_page, sb_flags, mnt_flags, dev_name,
			    data_page);
}

int do_mount(const char *dev_name, const char __user *dir_name,
		const char *type_page, unsigned long flags, void *data_page)
{
	struct path path = {};
	int ret;

	ret = user_path_at(AT_FDCWD, dir_name, LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;
	ret = path_mount(dev_name, &path, type_page, flags, data_page);
	path_put(&path);
	return ret;
}

#ifdef __SAFE_C__
__unsafe
#endif
static struct ucounts *inc_mnt_namespaces(struct user_namespace *ns)
{
	return inc_ucount(ns, current_euid(), UCOUNT_MNT_NAMESPACES);
}

static void dec_mnt_namespaces(struct ucounts *ucounts)
{
	dec_ucount(ucounts, UCOUNT_MNT_NAMESPACES);
}

static void free_mnt_ns(struct mnt_namespace *ns)
{
	ns_common_free(ns);
	__unsafe { dec_mnt_namespaces(ns->ucounts); }
	/* the last active reference is gone, no mark can show up anymore */
	fsnotify_mntns_delete(ns);
	mnt_ns_tree_remove(ns);
}

#ifdef __SAFE_C__
__unsafe
#endif
static struct mnt_namespace *alloc_mnt_ns(struct user_namespace *user_ns, bool anon)
{
	struct mnt_namespace *new_ns;
	struct ucounts *ucounts;
	int ret;

	ucounts = inc_mnt_namespaces(user_ns);
	if (!ucounts)
		return ERR_PTR(-ENOSPC);

	new_ns = kzalloc_obj(struct mnt_namespace, GFP_KERNEL_ACCOUNT);
	if (!new_ns) {
		dec_mnt_namespaces(ucounts);
		return ERR_PTR(-ENOMEM);
	}

	if (anon)
		ret = ns_common_init_inum(new_ns, MNT_NS_ANON_INO);
	else
		ret = ns_common_init(new_ns);
	if (ret) {
		kfree(new_ns);
		dec_mnt_namespaces(ucounts);
		return ERR_PTR(ret);
	}
	new_ns->is_anon = anon;
	refcount_set(&new_ns->passive, 1);
	new_ns->mounts.rb_node = NULL;
	init_waitqueue_head(&new_ns->poll);
	new_ns->user_ns = get_user_ns(user_ns);
	new_ns->ucounts = ucounts;
	return new_ns;
}

#ifdef __SAFE_C__
__unsafe
#endif
__latent_entropy
struct mnt_namespace *copy_mnt_ns(u64 flags, struct mnt_namespace *ns,
		struct user_namespace *user_ns, struct fs_struct *new_fs)
{
	struct mnt_namespace *__single new_ns;
	struct path old_root = {};
	struct path old_pwd = {};
	struct mount *__safec_nullable p, *__safec_nullable q;
	struct mount *old;
	struct mount *new;
	int copy_flags;

	if (likely(!(flags & CLONE_NEWNS))) {
		get_mnt_ns(ns);
		return ns;
	}

	old = ns_mnt_ns_root(ns);

	new_ns = alloc_mnt_ns(user_ns, false);
	if (IS_ERR(new_ns))
		return new_ns;

	namespace_lock();

	if (flags & CLONE_EMPTY_MNTNS)
		copy_flags = 0;
	else
		copy_flags = CL_COPY_UNBINDABLE | CL_EXPIRE;
	if (user_ns != ns->user_ns)
		copy_flags |= CL_SLAVE;

	if (flags & CLONE_EMPTY_MNTNS)
		new = clone_mnt(old, old->mnt.mnt_root, copy_flags);
	else
		new = copy_tree(old, old->mnt.mnt_root, copy_flags);
	if (IS_ERR(new)) {
		emptied_ns = new_ns;
		namespace_unlock();
		return ns_err_cast_mnt_ns_mount(new);
	}
	if (user_ns != ns->user_ns) {
		lock_mount_hash();
		lock_mnt_tree(new);
		unlock_mount_hash();
	}
	new_ns->root = new;

	if (flags & CLONE_EMPTY_MNTNS) {
		/*
		 * Empty mount namespace: only the root mount exists.
		 * Reset root and pwd to the cloned mount's root dentry.
		 */
		if (new_fs) {
			old_root = new_fs->root;
			old_pwd = new_fs->pwd;

			new_fs->root.mnt = mntget(&new->mnt);
			new_fs->root.dentry = dget(new->mnt.mnt_root);

			new_fs->pwd.mnt = mntget(&new->mnt);
			new_fs->pwd.dentry = dget(new->mnt.mnt_root);
		}
		mnt_add_to_ns(new_ns, new);
		new_ns->nr_mounts++;
	} else {
		/*
		 * Full copy: walk old and new trees in parallel, switching
		 * the tsk->fs->* elements and marking new vfsmounts as
		 * belonging to new namespace.  We have already acquired a
		 * private fs_struct, so tsk->fs->lock is not needed.
		 */
		p = old;
		q = new;
		while (p && q) {
			mnt_add_to_ns(new_ns, q);
			new_ns->nr_mounts++;
			if (new_fs) {
				if (&p->mnt == new_fs->root.mnt) {
					old_root.mnt = new_fs->root.mnt;
					new_fs->root.mnt = mntget(&q->mnt);
				}
				if (&p->mnt == new_fs->pwd.mnt) {
					old_pwd.mnt = new_fs->pwd.mnt;
					new_fs->pwd.mnt = mntget(&q->mnt);
				}
			}
			p = next_mnt(p, old);
			q = next_mnt(q, new);
			if (!q)
				break;
			// an mntns binding we'd skipped?
			while (p && p->mnt.mnt_root != q->mnt.mnt_root)
				p = next_mnt(skip_mnt_tree(p), old);
		}
	}
	ns_tree_add(new_ns);
	namespace_unlock();
	path_put(&old_root);
	path_put(&old_pwd);
	return new_ns;
}

#ifdef __SAFE_C__
__unsafe static __always_inline long
ns_do_sys_mount(char __user *dev_name, char __user *dir_name,
		char __user *type, unsigned long flags, void __user *data)
{
	int ret;
	char *__safec_nullable kernel_type;
	char *__safec_nullable kernel_dev;
	void *__single __safec_nullable options;

	kernel_type = copy_mount_string(type);
	ret = PTR_ERR(kernel_type);
	if (IS_ERR(kernel_type))
		goto out_type;

	kernel_dev = copy_mount_string(dev_name);
	ret = PTR_ERR(kernel_dev);
	if (IS_ERR(kernel_dev))
		goto out_dev;

	options = copy_mount_options(data);
	ret = PTR_ERR(options);
	if (IS_ERR(options))
		goto out_data;

	ret = do_mount(__unsafe_forge_null_terminated(const char *, kernel_dev),
		       __unsafe_forge_null_terminated(const char __user *, dir_name),
		       __unsafe_forge_null_terminated(const char *, kernel_type),
		       flags, options);
	if (options)
		kfree(options);
out_data:
	if (kernel_dev)
		kfree(kernel_dev);
out_dev:
	if (kernel_type)
		kfree(kernel_type);
out_type:
	return ret;
}
#endif

#ifdef __SAFE_C__
__unsafe
#endif
struct dentry *mount_subtree(struct vfsmount *m, const char *name)
{
	struct mount *mnt = real_mount(m);
	struct mnt_namespace *ns;
	struct super_block *s;
	struct vfsmount *__safec_nullable path_mnt;
	struct dentry *__safec_nullable path_dentry;
	struct path path;
	int err;

	ns = alloc_mnt_ns(&init_user_ns, true);
	if (IS_ERR(ns)) {
		mntput(m);
		return ERR_CAST(ns);
	}
	ns->root = mnt;
	ns->nr_mounts++;
	mnt_add_to_ns(ns, mnt);

	err = vfs_path_lookup(m->mnt_root, m,
			name, LOOKUP_FOLLOW|LOOKUP_AUTOMOUNT, &path);

	put_mnt_ns(ns);

	if (err)
		return ERR_PTR(err);

	path_mnt = path.mnt;
	path_dentry = path.dentry;
	if (!path_mnt || !path_dentry) {
		path_put(&path);
		return ERR_PTR(-EINVAL);
	}

	/* trade a vfsmount reference for active sb one */
	s = path_mnt->mnt_sb;
	atomic_inc(&s->s_active);
	mntput(path_mnt);
	/* lock the sucker */
	down_write(&s->s_umount);
	/* ... and return the root of (sub)tree on it */
	return path_dentry;
}
EXPORT_SYMBOL(mount_subtree);

SYSCALL_DEFINE5(mount, char __user *, dev_name, char __user *, dir_name,
		char __user *, type, unsigned long, flags, void __user *, data)
{
#ifdef __SAFE_C__
	return ns_do_sys_mount(dev_name, dir_name, type, flags, data);
#else
	int ret;
	char *kernel_type;
	char *kernel_dev;
	void *options;

	kernel_type = copy_mount_string(type);
	ret = PTR_ERR(kernel_type);
	if (IS_ERR(kernel_type))
		goto out_type;

	kernel_dev = copy_mount_string(dev_name);
	ret = PTR_ERR(kernel_dev);
	if (IS_ERR(kernel_dev))
		goto out_dev;

	options = copy_mount_options(data);
	ret = PTR_ERR(options);
	if (IS_ERR(options))
		goto out_data;

	ret = do_mount(kernel_dev, dir_name, kernel_type, flags, options);

	kfree(options);
out_data:
	kfree(kernel_dev);
out_dev:
	kfree(kernel_type);
out_type:
	return ret;
#endif
}

#define FSMOUNT_VALID_FLAGS                                                    \
	(MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV |            \
	 MOUNT_ATTR_NOEXEC | MOUNT_ATTR__ATIME | MOUNT_ATTR_NODIRATIME |       \
	 MOUNT_ATTR_NOSYMFOLLOW)

#define MOUNT_SETATTR_VALID_FLAGS (FSMOUNT_VALID_FLAGS | MOUNT_ATTR_IDMAP)

#define MOUNT_SETATTR_PROPAGATION_FLAGS \
	(MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED)

static unsigned int attr_flags_to_mnt_flags(u64 attr_flags)
{
	unsigned int mnt_flags = 0;

	if (attr_flags & MOUNT_ATTR_RDONLY)
		mnt_flags |= MNT_READONLY;
	if (attr_flags & MOUNT_ATTR_NOSUID)
		mnt_flags |= MNT_NOSUID;
	if (attr_flags & MOUNT_ATTR_NODEV)
		mnt_flags |= MNT_NODEV;
	if (attr_flags & MOUNT_ATTR_NOEXEC)
		mnt_flags |= MNT_NOEXEC;
	if (attr_flags & MOUNT_ATTR_NODIRATIME)
		mnt_flags |= MNT_NODIRATIME;
	if (attr_flags & MOUNT_ATTR_NOSYMFOLLOW)
		mnt_flags |= MNT_NOSYMFOLLOW;

	return mnt_flags;
}

#ifdef __SAFE_C__
__unsafe static __always_inline long
ns_fsmount_alloc_anon_ns(struct path *new_path)
{
	struct vfsmount *new_mnt = new_path->mnt;
	struct mnt_namespace *ns =
		alloc_mnt_ns(current->nsproxy->mnt_ns->user_ns, true);
	struct mount *mnt;

	if (IS_ERR(ns))
		return PTR_ERR(ns);
	mnt = real_mount(new_mnt);
	ns->root = mnt;
	ns->nr_mounts = 1;
	mnt_add_to_ns(ns, mnt);
	mntget(new_mnt);
	return 0;
}
#endif

/*
 * Create a kernel mount representation for a new, prepared superblock
 * (specified by fs_fd) and attach to an open_tree-like file descriptor.
 */
SYSCALL_DEFINE3(fsmount, int, fs_fd, unsigned int, flags,
		unsigned int, attr_flags)
{
	struct path new_path = {};
#ifndef __SAFE_C__
	struct mnt_namespace *ns;
	struct mount *mnt;
#endif
	struct fs_context *__single fc;
	struct vfsmount *new_mnt;
	struct fd f;
	struct file *file;
	unsigned int mnt_flags = 0;
	int fd;
	long ret;

	if ((flags & ~(FSMOUNT_CLOEXEC | FSMOUNT_NAMESPACE)) != 0)
		return -EINVAL;

	if ((flags & FSMOUNT_NAMESPACE) &&
	    !ns_current_ns_capable(CAP_SYS_ADMIN))
		return -EPERM;

	if (!(flags & FSMOUNT_NAMESPACE) && !may_mount())
		return -EPERM;

	if (attr_flags & ~FSMOUNT_VALID_FLAGS)
		return -EINVAL;

	mnt_flags = attr_flags_to_mnt_flags(attr_flags);

	switch (attr_flags & MOUNT_ATTR__ATIME) {
	case MOUNT_ATTR_STRICTATIME:
		break;
	case MOUNT_ATTR_NOATIME:
		mnt_flags |= MNT_NOATIME;
		break;
	case MOUNT_ATTR_RELATIME:
		mnt_flags |= MNT_RELATIME;
		break;
	default:
		return -EINVAL;
	}

	f = fdget(fs_fd);
	if (fd_empty(f))
		return -EBADF;

#ifdef __SAFE_C__
	fc = ns_fd_fscontext(&f);
	if (IS_ERR(fc)) {
		ret = PTR_ERR(fc);
		goto out_fdput;
	}
#else
	if (fd_file(f)->f_op != &fscontext_fops) {
		ret = -EINVAL;
		goto out_fdput;
	}

	fc = fd_file(f)->private_data;
#endif

	ret = mutex_lock_interruptible(&fc->uapi_mutex);
	if (ret)
		goto out_fdput;

	{
		struct dentry *__safec_nullable root = ns_fc_root(fc);

		/* There must be a valid superblock or we can't mount it */
		ret = -EINVAL;
		if (!root)
			goto out_unlock;

		ret = -EPERM;
		if (mount_too_revealing(ns_d_sb(root), &mnt_flags)) {
			ns_error_too_revealing(fc);
			goto out_unlock;
		}

		ret = -EBUSY;
		if (fc->phase != FS_CONTEXT_AWAITING_MOUNT)
			goto out_unlock;

		if (fc->sb_flags & SB_MANDLOCK)
			warn_mandlock();

		new_mnt = vfs_create_mount(fc);
		if (IS_ERR(new_mnt)) {
			ret = PTR_ERR(new_mnt);
			goto out_unlock;
		}
		if (ns_mnt_sb(new_mnt)->s_flags & SB_NOUSER) {
			mntput(new_mnt);
			ret = -EINVAL;
			goto out_unlock;
		}
		new_mnt->mnt_flags = mnt_flags;

		ns_set_path_dget_mnt(&new_path, new_mnt);
	}

	/* We've done the mount bit - now move the file context into more or
	 * less the same state as if we'd done an fspick().  We don't want to
	 * do any memory allocation or anything like that at this point as we
	 * don't want to have to handle any errors incurred.
	 */
	vfs_clean_context(fc);

	if (flags & FSMOUNT_NAMESPACE) {
		fd = get_unused_fd_flags((flags & FSMOUNT_CLOEXEC) ? O_CLOEXEC : 0);
		if (fd < 0) {
			ret = fd;
			goto out_unlock;
		}
		file = open_new_namespace(&new_path, MOUNT_COPY_NEW);
		if (IS_ERR_OR_NULL(file)) {
			put_unused_fd(fd);
			ret = file ? PTR_ERR(file) : -ENOMEM;
			goto out_unlock;
		}
		fd_install(fd, file);
		ret = fd;
		goto out_unlock;
	}

#ifdef __SAFE_C__
	ret = ns_fsmount_alloc_anon_ns(&new_path);
	if (ret)
		goto out_unlock;
#else
	ns = alloc_mnt_ns(current->nsproxy->mnt_ns->user_ns, true);
	if (IS_ERR(ns)) {
		ret = PTR_ERR(ns);
		goto out_unlock;
	}
	mnt = ns_real_mount(new_mnt);
	ns->root = mnt;
	ns->nr_mounts = 1;
	mnt_add_to_ns(ns, mnt);
	mntget(new_mnt);
#endif

	fd = get_unused_fd_flags((flags & FSMOUNT_CLOEXEC) ? O_CLOEXEC : 0);
	if (fd < 0) {
		ns_dissolve_path_mnt(&new_path);
		ret = fd;
		goto out_unlock;
	}
	file = ns_dentry_open_fc(&new_path, fc);
	if (IS_ERR_OR_NULL(file)) {
		int file_err = file ? PTR_ERR(file) : -ENOMEM;

		put_unused_fd(fd);
		ns_dissolve_path_mnt(&new_path);
		ret = file_err;
		goto out_unlock;
	}

	/*
	 * Attach to an apparent O_PATH fd with a note that we
	 * need to unmount it, not just simply put it.
	 */
	file->f_mode |= FMODE_NEED_UNMOUNT;
	fd_install(fd, file);
	ret = fd;
out_unlock:
	mutex_unlock(&fc->uapi_mutex);
out_fdput:
	fdput(f);
	path_put(&new_path);
	return ret;
}

static inline int vfs_move_mount(const struct path *from_path,
				 const struct path *to_path,
				 enum mnt_tree_flags_t mflags)
{
	int ret;

	ret = security_move_mount(from_path, to_path);
	if (ret)
		return ret;

	if (mflags & MNT_TREE_PROPAGATION)
		return do_set_group(from_path, to_path);

	return do_move_mount(from_path, to_path, mflags);
}

/*
 * Move a mount from one place to another.  In combination with
 * fsopen()/fsmount() this is used to install a new mount and in combination
 * with open_tree(OPEN_TREE_CLONE [| AT_RECURSIVE]) it can be used to copy
 * a mount subtree.
 *
 * Note the flags value is a combination of MOVE_MOUNT_* flags.
 */
SYSCALL_DEFINE5(move_mount,
		int, from_dfd, const char __user *, from_pathname,
		int, to_dfd, const char __user *, to_pathname,
		unsigned int, flags)
{
	struct path to_path = {};
	struct path from_path = {};
	struct filename *to_name, *from_name;
	unsigned int lflags, uflags;
	enum mnt_tree_flags_t mflags = 0;
	int ret = 0;

	if (!may_mount())
		return -EPERM;

	if (flags & ~MOVE_MOUNT__MASK)
		return -EINVAL;

	if ((flags & (MOVE_MOUNT_BENEATH | MOVE_MOUNT_SET_GROUP)) ==
	    (MOVE_MOUNT_BENEATH | MOVE_MOUNT_SET_GROUP))
		return -EINVAL;

	if (flags & MOVE_MOUNT_SET_GROUP)	mflags |= MNT_TREE_PROPAGATION;
	if (flags & MOVE_MOUNT_BENEATH)		mflags |= MNT_TREE_BENEATH;

	uflags = 0;
	if (flags & MOVE_MOUNT_T_EMPTY_PATH)
		uflags = AT_EMPTY_PATH;

	to_name = getname_maybe_null(to_pathname, uflags);
	if (!to_name && to_dfd >= 0) {
		struct fd f_to = fdget_raw(to_dfd);

		if (fd_empty(f_to))
			return -EBADF;

		ns_copy_fd_path_get(f_to, &to_path);
		fdput(f_to);
	} else {
		lflags = 0;
		if (flags & MOVE_MOUNT_T_SYMLINKS)
			lflags |= LOOKUP_FOLLOW;
		if (flags & MOVE_MOUNT_T_AUTOMOUNTS)
			lflags |= LOOKUP_AUTOMOUNT;
#ifdef __SAFE_C__
		ret = ns_filename_lookup_c(to_dfd, to_name, lflags, &to_path, NULL);
#else
		ret = filename_lookup(to_dfd, to_name, lflags, &to_path, NULL);
#endif
#ifdef __SAFE_C__
		if (to_name)
			ns_putname_c(to_name);
#else
		if (to_name)
			putname(to_name);
#endif
		if (ret)
			return ret;
	}

	uflags = 0;
	if (flags & MOVE_MOUNT_F_EMPTY_PATH)
		uflags = AT_EMPTY_PATH;

	from_name = getname_maybe_null(from_pathname, uflags);
	if (!from_name && from_dfd >= 0) {
		struct fd f_from = fdget_raw(from_dfd);

		if (fd_empty(f_from)) {
			path_put(&to_path);
			return -EBADF;
		}

		ret = vfs_move_mount(ns_fd_path_ptr(&f_from), &to_path, mflags);
		fdput(f_from);
		path_put(&to_path);
		return ret;
	}

	lflags = 0;
	if (flags & MOVE_MOUNT_F_SYMLINKS)
		lflags |= LOOKUP_FOLLOW;
	if (flags & MOVE_MOUNT_F_AUTOMOUNTS)
		lflags |= LOOKUP_AUTOMOUNT;
#ifdef __SAFE_C__
	ret = ns_filename_lookup_c(from_dfd, from_name, lflags, &from_path, NULL);
	if (from_name)
		ns_putname_c(from_name);
#else
	ret = filename_lookup(from_dfd, from_name, lflags, &from_path, NULL);
	if (from_name)
		putname(from_name);
#endif
	if (ret) {
		path_put(&to_path);
		return ret;
	}

	ret = vfs_move_mount(&from_path, &to_path, mflags);
	path_put(&from_path);
	path_put(&to_path);
	return ret;
}

/*
 * Return true if path is reachable from root
 *
 * locks: mount_locked_reader || namespace_shared && is_mounted(mnt)
 */
#ifdef __SAFE_C__
__unsafe
#endif
bool is_path_reachable(struct mount *mnt, struct dentry *dentry,
			 const struct path *root)
{
	struct vfsmount *__safec_nullable root_mnt = ns_path_mnt(root);
	struct dentry *__safec_nullable root_dentry = ns_path_dentry(root);

	if (!root_mnt || !root_dentry)
		return false;
	while (&mnt->mnt != root_mnt && ns_mnt_has_parent(mnt)) {
		dentry = ns_mnt_mountpoint(mnt);
		mnt = ns_mnt_parent(mnt);
	}
	return &mnt->mnt == root_mnt && is_subdir(dentry, root_dentry);
}

#ifdef __SAFE_C__
__unsafe static __always_inline bool
ns_is_path_reachable_c(const struct mount *mnt, const struct dentry *dentry,
		       const struct path *root)
{
	return is_path_reachable((struct mount *)mnt, (struct dentry *)dentry, root);
}
#else
#define ns_is_path_reachable_c(mnt, dentry, root) is_path_reachable((mnt), (dentry), (root))
#endif

bool path_is_under(const struct path *path1, const struct path *path2)
{
	struct vfsmount *__safec_nullable mnt = ns_path_mnt(path1);
	struct dentry *__safec_nullable dentry = ns_path_dentry(path1);
	bool res;

	if (!mnt || !dentry)
		return false;
	read_seqlock_excl(&mount_lock);
	res = ns_is_path_reachable_c(ns_real_mount(mnt), dentry, path2);
	read_sequnlock_excl(&mount_lock);
	return res;
}
EXPORT_SYMBOL(path_is_under);

#ifdef __SAFE_C__
__unsafe static __always_inline void ns_touch_current_mnt_ns(void)
{
	touch_mnt_namespace(current->nsproxy->mnt_ns);
}

__unsafe static __always_inline void
ns_pivot_attach_new_root(struct mount *new_mnt, struct mount *root_mnt)
{
	attach_mnt(new_mnt, root_mnt->mnt_parent, root_mnt->mnt_mp);
}
#else
#define ns_touch_current_mnt_ns() touch_mnt_namespace(current->nsproxy->mnt_ns)
#define ns_pivot_attach_new_root(new_mnt, root_mnt) \
	attach_mnt((new_mnt), (root_mnt)->mnt_parent, (root_mnt)->mnt_mp)
#endif

int path_pivot_root(struct path *new, struct path *old)
{
	struct path root = {};
	struct pinned_mountpoint old_mp = {};
	struct vfsmount *__safec_nullable new_vfsmnt;
	struct dentry *__safec_nullable new_dentry;
	struct vfsmount *__safec_nullable root_vfsmnt;
	struct mount *new_mnt, *root_mnt, *old_mnt, *root_parent, *ex_parent;
	int error;

	if (!may_mount())
		return -EPERM;

	error = security_sb_pivotroot(old, new);
	if (error)
		return error;

	ns_get_current_fs_root(&root);

	do_lock_mount(old, &old_mp, false);
	if (IS_ERR(old_mp.parent)) {
		error = PTR_ERR(old_mp.parent);
		goto out_put_root;
	}
	old_mnt = ns_mp_parent(&old_mp);

	error = -EINVAL;
	new_vfsmnt = ns_path_mnt(new);
	new_dentry = ns_path_dentry(new);
	root_vfsmnt = ns_path_mnt(&root);
	if (!new_vfsmnt || !new_dentry || !root_vfsmnt)
		goto out_unlock;

	new_mnt = ns_real_mount(new_vfsmnt);
	root_mnt = ns_real_mount(root_vfsmnt);
	/* only a mounted mount has a parent that namespace_sem pins */
	if (!check_mnt(root_mnt) || !check_mnt(new_mnt))
		goto out_unlock;
	ex_parent = ns_mnt_parent(new_mnt);
	root_parent = ns_mnt_parent(root_mnt);
	if (IS_MNT_SHARED(old_mnt) ||
		IS_MNT_SHARED(ex_parent) ||
		IS_MNT_SHARED(root_parent))
		goto out_unlock;
	if (new_mnt->mnt.mnt_flags & MNT_LOCKED)
		goto out_unlock;
	if (ns_d_unlinked(new_dentry)) {
		error = -ENOENT;
		goto out_unlock;
	}
	if (new_mnt == root_mnt || old_mnt == root_mnt) {
		error = -EBUSY; /* loop, on the same file system  */
		goto out_unlock;
	}
	if (!path_mounted(&root))
		goto out_unlock; /* not a mountpoint */
	if (!ns_mnt_has_parent(root_mnt))
		goto out_unlock; /* absolute root */
	if (!path_mounted(new))
		goto out_unlock; /* not a mountpoint */
	if (!ns_mnt_has_parent(new_mnt))
		goto out_unlock; /* absolute root */
	/* make sure we can reach put_old from new_root */
	if (!ns_is_path_reachable_c(old_mnt, ns_mp_dentry(&old_mp), new))
		goto out_unlock;
	/* make certain new is below the root */
	if (!ns_is_path_reachable_c(new_mnt, new_dentry, &root))
		goto out_unlock;
	lock_mount_hash();
	umount_mnt(new_mnt);
	if (root_mnt->mnt.mnt_flags & MNT_LOCKED) {
		new_mnt->mnt.mnt_flags |= MNT_LOCKED;
		root_mnt->mnt.mnt_flags &= ~MNT_LOCKED;
	}
	/* mount new_root on / */
	ns_pivot_attach_new_root(new_mnt, root_mnt);
	umount_mnt(root_mnt);
	/* mount old root on put_old */
	ns_attach_mp(root_mnt, &old_mp);
	ns_touch_current_mnt_ns();
	/* A moved mount should not expire automatically */
	list_del_init(&new_mnt->mnt_expire);
	unlock_mount_hash();
	ns_mnt_notify_add(root_mnt);
	ns_mnt_notify_add(new_mnt);
	chroot_fs_refs(&root, new);
	error = 0;

out_unlock:
	unlock_mount(&old_mp);
out_put_root:
	path_put(&root);
	return error;
}

/*
 * pivot_root Semantics:
 * Moves the root file system of the current process to the directory put_old,
 * makes new_root as the new root file system of the current process, and sets
 * root/cwd of all processes which had them on the current root to new_root.
 *
 * Restrictions:
 * The new_root and put_old must be directories, and  must not be on the
 * same file  system as the current process root. The put_old  must  be
 * underneath new_root,  i.e. adding a non-zero number of /.. to the string
 * pointed to by put_old must yield the same directory as new_root. No other
 * file system may be mounted on put_old. After all, new_root is a mountpoint.
 *
 * The immutable nullfs filesystem is mounted as the true root of the VFS
 * hierarchy. The mutable rootfs (tmpfs/ramfs) is layered on top of this,
 * allowing pivot_root() to work normally from initramfs.
 *
 * Notes:
 *  - we don't move root/cwd if they are not at the root (reason: if something
 *    cared enough to change them, it's probably wrong to force them elsewhere)
 *  - it's okay to pick a root that isn't the root of a file system, e.g.
 *    /nfs/my_root where /nfs is the mount point. It must be a mountpoint,
 *    though, so you may need to say mount --bind /nfs/my_root /nfs/my_root
 *    first.
 */
SYSCALL_DEFINE2(pivot_root, const char __user *, new_root,
		const char __user *, put_old)
{
	struct path new = {};
	struct path old = {};
	int error;

	error = user_path_at(AT_FDCWD, new_root,
			     LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &new);
	if (error)
		return error;

	error = user_path_at(AT_FDCWD, put_old,
			     LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &old);
	if (error)
		goto out_put_new;

	error = path_pivot_root(&new, &old);
	path_put(&old);
out_put_new:
	path_put(&new);
	return error;
}

static unsigned int recalc_flags(struct mount_kattr *kattr, struct mount *mnt)
{
	unsigned int flags = mnt->mnt.mnt_flags;

	/*  flags to clear */
	flags &= ~kattr->attr_clr;
	/* flags to raise */
	flags |= kattr->attr_set;

	return flags;
}

static int can_idmap_mount(const struct mount_kattr *kattr, struct mount *mnt)
{
	struct vfsmount *m = &mnt->mnt;
	struct super_block *sb = ns_mnt_sb(m);
	struct user_namespace *fs_userns = ns_sb_user_ns(sb);
	bool has_idmap, eq_userns, fs_allows_idmap;

#ifdef __SAFE_C__
	has_idmap = ns_kattr_has_idmap(kattr);
	eq_userns = ns_kattr_eq_userns(kattr, fs_userns);
	fs_allows_idmap = ns_sb_allows_idmap(sb);
#else
	has_idmap = kattr->mnt_idmap != NULL;
	eq_userns = kattr->mnt_userns == fs_userns;
	fs_allows_idmap = (sb->s_type->fs_flags & FS_ALLOW_IDMAP) != 0;
#endif

	if (!has_idmap)
		return 0;

	/*
	 * Creating an idmapped mount with the filesystem wide idmapping
	 * doesn't make sense so block that. We don't allow mushy semantics.
	 */
	if (eq_userns)
		return -EINVAL;

	/*
	 * We only allow an mount to change it's idmapping if it has
	 * never been accessible to userspace.
	 */
	if (!(kattr->kflags & MOUNT_KATTR_IDMAP_REPLACE) && is_idmapped_mnt(m))
		return -EPERM;

	/* The underlying filesystem doesn't support idmapped mounts yet. */
	if (!fs_allows_idmap)
		return -EINVAL;

	/* The filesystem has turned off idmapped mounts. */
	if (sb->s_iflags & SB_I_NOIDMAP)
		return -EINVAL;

	/* We're not controlling the superblock. */
	if (!ns_capable(fs_userns, CAP_SYS_ADMIN))
		return -EPERM;

	/* Mount has already been visible in the filesystem hierarchy. */
#ifdef __SAFE_C__
	{
		struct mnt_namespace *__safec_nullable ns = ns_mnt_ns_of(mnt);

		if (!ns || !is_anon_ns(ns))
			return -EINVAL;
	}
#else
	if (!is_anon_ns(mnt->mnt_ns))
		return -EINVAL;
#endif

	return 0;
}

/**
 * mnt_allow_writers() - check whether the attribute change allows writers
 * @kattr: the new mount attributes
 * @mnt: the mount to which @kattr will be applied
 *
 * Check whether thew new mount attributes in @kattr allow concurrent writers.
 *
 * Return: true if writers need to be held, false if not
 */
static inline bool mnt_allow_writers(const struct mount_kattr *kattr,
				     const struct mount *mnt)
{
	bool has_idmap;

#ifdef __SAFE_C__
	has_idmap = ns_kattr_has_idmap(kattr);
#else
	has_idmap = kattr->mnt_idmap != NULL;
#endif
	return (!(kattr->attr_set & MNT_READONLY) ||
		(mnt->mnt.mnt_flags & MNT_READONLY)) &&
	       !has_idmap;
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
ns_unhold_writers_until(const struct mount *mnt,
			const struct mount *__safec_nullable end)
{
	struct mount *mut_mnt = (struct mount *)mnt;

	for (struct mount *__safec_nullable p = mut_mnt; p && p != end; p = next_mnt(p, mut_mnt))
		mnt_unhold_writers(p);
}
#endif

static int mount_setattr_prepare(struct mount_kattr *kattr, struct mount *mnt)
{
	struct mount *__safec_nullable m;
	int err = 0;

	for (m = mnt; m; m = next_mnt(m, mnt)) {
		if (!can_change_locked_flags(m, recalc_flags(kattr, m))) {
			err = -EPERM;
			break;
		}

		err = can_idmap_mount(kattr, m);
		if (err)
			break;

		if (!mnt_allow_writers(kattr, m)) {
			err = mnt_hold_writers(m);
			if (err) {
				m = next_mnt(m, mnt);
				break;
			}
		}

		if (!(kattr->kflags & MOUNT_KATTR_RECURSE))
			return 0;
	}

	if (err) {
		/* undo all mnt_hold_writers() we'd done */
#ifdef __SAFE_C__
		ns_unhold_writers_until(mnt, m);
#else
		for (struct mount *__safec_nullable p = mnt; p && p != m; p = next_mnt(p, mnt))
			mnt_unhold_writers(p);
#endif
	}
	return err;
}

#ifdef __SAFE_C__
__unsafe
#endif
static void do_idmap_mount(const struct mount_kattr *kattr, struct mount *mnt)
{
	const struct mnt_idmap *old_idmap;
	const struct mnt_idmap *__safec_nullable idmap = kattr->mnt_idmap;

	if (!idmap)
		return;

	old_idmap = mnt_idmap(&mnt->mnt);

	/* Pairs with smp_load_acquire() in mnt_idmap(). */
	smp_store_release(&mnt->mnt.mnt_idmap, mnt_idmap_get(idmap));
	mnt_idmap_put(old_idmap);
}

static void mount_setattr_commit(struct mount_kattr *kattr, struct mount *mnt)
{
	struct mount *__safec_nullable m;

	for (m = mnt; m; m = next_mnt(m, mnt)) {
		unsigned int flags;

		do_idmap_mount(kattr, m);
		flags = recalc_flags(kattr, m);
		WRITE_ONCE(m->mnt.mnt_flags, flags);

		/* If we had to hold writers unblock them. */
		mnt_unhold_writers(m);

		if (kattr->propagation)
			change_mnt_propagation(m, kattr->propagation);
		if (!(kattr->kflags & MOUNT_KATTR_RECURSE))
			break;
	}
	ns_touch_mnt_namespace(mnt);
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
ns_mount_setattr_prepare_c(struct mount_kattr *kattr, const struct mount *mnt)
{
	return mount_setattr_prepare(kattr, (struct mount *)mnt);
}

__unsafe static __always_inline void
ns_mount_setattr_commit_c(struct mount_kattr *kattr, const struct mount *mnt)
{
	mount_setattr_commit(kattr, (struct mount *)mnt);
}
#else
#define ns_mount_setattr_prepare_c(kattr, mnt) mount_setattr_prepare((kattr), (mnt))
#define ns_mount_setattr_commit_c(kattr, mnt) mount_setattr_commit((kattr), (mnt))
#endif

static int do_mount_setattr(const struct path *path, struct mount_kattr *kattr)
{
	struct vfsmount *__safec_nullable path_mnt = ns_path_mnt(path);
	struct mount *mnt;
	int err = 0;

	if (!path_mnt || !path_mounted(path))
		return -EINVAL;

	mnt = ns_real_mount(path_mnt);

#ifdef __SAFE_C__
	err = ns_alloc_kattr_idmap(kattr);
	if (err)
		return err;
#else
	if (kattr->mnt_userns) {
		const struct mnt_idmap *mnt_idmap;
		struct user_namespace *mnt_userns = kattr->mnt_userns;

		if (mnt_userns) {
			mnt_idmap = alloc_mnt_idmap(mnt_userns);
			if (IS_ERR(mnt_idmap))
				return PTR_ERR(mnt_idmap);
			kattr->mnt_idmap = mnt_idmap;
		}
	}
#endif

	if (kattr->propagation) {
		/*
		 * Only take namespace_lock() if we're actually changing
		 * propagation.
		 */
		namespace_lock();
		/* invent_group_ids() walks the tree, only walk a mounted one */
		if (!ns_anon_ns_root(mnt) && !check_mnt(mnt)) {
			namespace_unlock();
			return -EINVAL;
		}
		if (kattr->propagation == MS_SHARED) {
			err = ns_invent_group_ids_c(mnt, kattr->kflags & MOUNT_KATTR_RECURSE);
			if (err) {
				namespace_unlock();
				return err;
			}
		}
	}

	err = -EINVAL;
	lock_mount_hash();

	/* Checked under namespace_sem already if the propagation changes. */
	if (!ns_anon_ns_root(mnt) && !check_mnt(mnt))
		goto out;

	/*
	 * First, we get the mount tree in a shape where we can change mount
	 * properties without failure. If we succeeded to do so we commit all
	 * changes and if we failed we clean up.
	 */
	err = ns_mount_setattr_prepare_c(kattr, mnt);
	if (!err)
		ns_mount_setattr_commit_c(kattr, mnt);

out:
	unlock_mount_hash();

	if (kattr->propagation) {
		if (err)
			ns_cleanup_group_ids_c(mnt, NULL);
		namespace_unlock();
	}

	return err;
}

static int build_mount_idmapped(const struct mount_attr *attr, size_t usize,
				struct mount_kattr *kattr)
{
	if (!((attr->attr_set | attr->attr_clr) & MOUNT_ATTR_IDMAP))
		return 0;

	if (attr->attr_clr & MOUNT_ATTR_IDMAP) {
		/*
		 * We can only remove an idmapping if it's never been
		 * exposed to userspace.
		 */
		if (!(kattr->kflags & MOUNT_KATTR_IDMAP_REPLACE))
			return -EINVAL;

		/*
		 * Removal of idmappings is equivalent to setting
		 * nop_mnt_idmap.
		 */
		if (!(attr->attr_set & MOUNT_ATTR_IDMAP)) {
#ifdef __SAFE_C__
			ns_set_kattr_nop_idmap(kattr);
#else
			kattr->mnt_idmap = &nop_mnt_idmap;
#endif
			return 0;
		}
	}

	if (attr->userns_fd > INT_MAX)
		return -EINVAL;

	{
		struct fd f = fdget(attr->userns_fd);
		struct ns_common *ns;
		struct user_namespace *mnt_userns;
		int ret = -EBADF;

		if (fd_empty(f))
			return ret;

		if (!proc_ns_file(ns_fd_file(&f))) {
			fdput(f);
			return -EINVAL;
		}

		ns = ns_get_proc_ns_from_file(ns_fd_file(&f));
		if (ns->ns_type != CLONE_NEWUSER) {
			fdput(f);
			return -EINVAL;
		}

		/*
		 * The initial idmapping cannot be used to create an idmapped
		 * mount. We use the initial idmapping as an indicator of a mount
		 * that is not idmapped. It can simply be passed into helpers that
		 * are aware of idmapped mounts as a convenient shortcut. A user
		 * can just create a dedicated identity mapping to achieve the same
		 * result.
		 */
#ifdef __SAFE_C__
		mnt_userns = ns_to_user_ns(ns);
#else
		mnt_userns = container_of(ns, struct user_namespace, ns);
#endif
		if (ns_is_init_user_ns(mnt_userns)) {
			fdput(f);
			return -EPERM;
		}

		/* We're not controlling the target namespace. */
		if (!ns_capable(mnt_userns, CAP_SYS_ADMIN)) {
			fdput(f);
			return -EPERM;
		}

#ifdef __SAFE_C__
		ns_kattr_take_userns(kattr, mnt_userns);
#else
		kattr->mnt_userns = get_user_ns(mnt_userns);
#endif
		fdput(f);
	}
	return 0;
}

static int build_mount_kattr(const struct mount_attr *attr, size_t usize,
			     struct mount_kattr *kattr)
{
	if (attr->propagation & ~MOUNT_SETATTR_PROPAGATION_FLAGS)
		return -EINVAL;
	if (hweight32(attr->propagation & MOUNT_SETATTR_PROPAGATION_FLAGS) > 1)
		return -EINVAL;
	kattr->propagation = attr->propagation;

	if ((attr->attr_set | attr->attr_clr) & ~MOUNT_SETATTR_VALID_FLAGS)
		return -EINVAL;

	kattr->attr_set = attr_flags_to_mnt_flags(attr->attr_set);
	kattr->attr_clr = attr_flags_to_mnt_flags(attr->attr_clr);

	/*
	 * Since the MOUNT_ATTR_<atime> values are an enum, not a bitmap,
	 * users wanting to transition to a different atime setting cannot
	 * simply specify the atime setting in @attr_set, but must also
	 * specify MOUNT_ATTR__ATIME in the @attr_clr field.
	 * So ensure that MOUNT_ATTR__ATIME can't be partially set in
	 * @attr_clr and that @attr_set can't have any atime bits set if
	 * MOUNT_ATTR__ATIME isn't set in @attr_clr.
	 */
	if (attr->attr_clr & MOUNT_ATTR__ATIME) {
		if ((attr->attr_clr & MOUNT_ATTR__ATIME) != MOUNT_ATTR__ATIME)
			return -EINVAL;

		/*
		 * Clear all previous time settings as they are mutually
		 * exclusive.
		 */
		kattr->attr_clr |= MNT_RELATIME | MNT_NOATIME;
		switch (attr->attr_set & MOUNT_ATTR__ATIME) {
		case MOUNT_ATTR_RELATIME:
			kattr->attr_set |= MNT_RELATIME;
			break;
		case MOUNT_ATTR_NOATIME:
			kattr->attr_set |= MNT_NOATIME;
			break;
		case MOUNT_ATTR_STRICTATIME:
			break;
		default:
			return -EINVAL;
		}
	} else {
		if (attr->attr_set & MOUNT_ATTR__ATIME)
			return -EINVAL;
	}

	return build_mount_idmapped(attr, usize, kattr);
}

static void finish_mount_kattr(struct mount_kattr *kattr)
{
#ifdef __SAFE_C__
	__unsafe {
		struct user_namespace *__safec_nullable mnt_userns = kattr->mnt_userns;
		const struct mnt_idmap *__safec_nullable mnt_idmap = kattr->mnt_idmap;

		if (mnt_userns) {
			put_user_ns(mnt_userns);
			kattr->mnt_userns = NULL;
		}

		if (mnt_idmap)
			mnt_idmap_put(mnt_idmap);
	}
#else
	struct user_namespace *__safec_nullable mnt_userns = kattr->mnt_userns;
	const struct mnt_idmap *__safec_nullable mnt_idmap = kattr->mnt_idmap;

	if (mnt_userns) {
		put_user_ns(mnt_userns);
		kattr->mnt_userns = NULL;
	}

	if (mnt_idmap)
		mnt_idmap_put(mnt_idmap);
#endif
}

static int wants_mount_setattr(struct mount_attr __user *uattr, size_t usize,
			       struct mount_kattr *kattr)
{
	int ret;
	struct mount_attr attr;

	BUILD_BUG_ON(sizeof(struct mount_attr) != MOUNT_ATTR_SIZE_VER0);

	if (unlikely(usize > PAGE_SIZE))
		return -E2BIG;
	if (unlikely(usize < MOUNT_ATTR_SIZE_VER0))
		return -EINVAL;

	if (!may_mount())
		return -EPERM;

	ret = copy_struct_from_user(&attr, sizeof(attr), uattr, usize);
	if (ret)
		return ret;

	/* Don't bother walking through the mounts if this is a nop. */
	if (attr.attr_set == 0 &&
	    attr.attr_clr == 0 &&
	    attr.propagation == 0)
		return 0; /* Tell caller to not bother. */

	ret = build_mount_kattr(&attr, usize, kattr);
	if (ret < 0)
		return ret;

	return 1;
}

SYSCALL_DEFINE5(mount_setattr, int, dfd, const char __user *, path,
		unsigned int, flags, struct mount_attr __user *, uattr,
		size_t, usize)
{
	int err;
	struct path target;
	struct mount_kattr kattr = {};
	unsigned int lookup_flags = LOOKUP_AUTOMOUNT | LOOKUP_FOLLOW;

	if (flags & ~(AT_EMPTY_PATH |
		      AT_RECURSIVE |
		      AT_SYMLINK_NOFOLLOW |
		      AT_NO_AUTOMOUNT))
		return -EINVAL;

	if (flags & AT_NO_AUTOMOUNT)
		lookup_flags &= ~LOOKUP_AUTOMOUNT;
	if (flags & AT_SYMLINK_NOFOLLOW)
		lookup_flags &= ~LOOKUP_FOLLOW;

	kattr.lookup_flags = lookup_flags;

	if (flags & AT_RECURSIVE)
		kattr.kflags |= MOUNT_KATTR_RECURSE;

	err = wants_mount_setattr(uattr, usize, &kattr);
	if (err <= 0)
		return err;

	{
		struct filename *name = getname_uflags(path, flags);

#ifdef __SAFE_C__
		err = ns_filename_lookup_c(dfd, name, kattr.lookup_flags, &target, NULL);
#else
		err = filename_lookup(dfd, name, kattr.lookup_flags, &target, NULL);
#endif
#ifdef __SAFE_C__
		ns_putname_c(name);
#else
		putname(name);
#endif
	}
	if (!err) {
		err = do_mount_setattr(&target, &kattr);
		path_put(&target);
	}
	finish_mount_kattr(&kattr);
	return err;
}

SYSCALL_DEFINE5(open_tree_attr, int, dfd, const char __user *, filename,
		unsigned, flags, struct mount_attr __user *, uattr,
		size_t, usize)
{
	int fd;
	struct file *file;

	if (!uattr && usize)
		return -EINVAL;

	fd = get_unused_fd_flags(flags);
	if (fd < 0)
		return fd;
	file = vfs_open_tree(dfd, filename, flags);
	if (IS_ERR_OR_NULL(file)) {
		put_unused_fd(fd);
		return file ? PTR_ERR(file) : -ENOMEM;
	}

	if (uattr) {
		struct mount_kattr kattr = {};
		int ret;

		if (flags & OPEN_TREE_CLONE)
			kattr.kflags = MOUNT_KATTR_IDMAP_REPLACE;
		if (flags & AT_RECURSIVE)
			kattr.kflags |= MOUNT_KATTR_RECURSE;

		ret = wants_mount_setattr(uattr, usize, &kattr);
		if (ret > 0) {
			ret = do_mount_setattr(ns_file_path_ptr(file), &kattr);
			finish_mount_kattr(&kattr);
		}
		if (ret) {
			put_unused_fd(fd);
#ifdef __SAFE_C__
			ns_fput_c(file);
#else
			fput(file);
#endif
			return ret;
		}
	}

#ifdef __SAFE_C__
	ns_fd_install_c(fd, file);
#else
	fd_install(fd, file);
#endif
	return fd;
}

int show_path(struct seq_file *m, struct dentry *root)
{
	return ns_show_path(m, root);
}

static struct vfsmount *__safec_nullable lookup_mnt_in_ns(u64 id, struct mnt_namespace *ns)
{
	struct mount *__safec_nullable mnt = mnt_find_id_at(ns, id);

	if (!mnt || mnt->mnt_id_unique != id)
		return NULL;

	return &mnt->mnt;
}

struct kstatmount {
	struct statmount __user *_Unchecked buf;
	size_t bufsize;
	struct vfsmount *_Unchecked mnt;
	const struct mnt_idmap *_Unchecked idmap;
	u64 mask;
	struct path root;
	struct seq_file seq;

	/* Must be last --ends in a flexible-array member. */
	struct statmount sm;
};

static u64 mnt_to_attr_flags(struct vfsmount *mnt)
{
	unsigned int mnt_flags = READ_ONCE(mnt->mnt_flags);
	u64 attr_flags = 0;

	if (mnt_flags & MNT_READONLY)
		attr_flags |= MOUNT_ATTR_RDONLY;
	if (mnt_flags & MNT_NOSUID)
		attr_flags |= MOUNT_ATTR_NOSUID;
	if (mnt_flags & MNT_NODEV)
		attr_flags |= MOUNT_ATTR_NODEV;
	if (mnt_flags & MNT_NOEXEC)
		attr_flags |= MOUNT_ATTR_NOEXEC;
	if (mnt_flags & MNT_NODIRATIME)
		attr_flags |= MOUNT_ATTR_NODIRATIME;
	if (mnt_flags & MNT_NOSYMFOLLOW)
		attr_flags |= MOUNT_ATTR_NOSYMFOLLOW;

	if (mnt_flags & MNT_NOATIME)
		attr_flags |= MOUNT_ATTR_NOATIME;
	else if (mnt_flags & MNT_RELATIME)
		attr_flags |= MOUNT_ATTR_RELATIME;
	else
		attr_flags |= MOUNT_ATTR_STRICTATIME;

	if (is_idmapped_mnt(mnt))
		attr_flags |= MOUNT_ATTR_IDMAP;

	return attr_flags;
}

static u64 mnt_to_propagation_flags(struct mount *m)
{
	u64 propagation = 0;

	if (IS_MNT_SHARED(m))
		propagation |= MS_SHARED;
	if (ns_is_mnt_slave(m))
		propagation |= MS_SLAVE;
	if (IS_MNT_UNBINDABLE(m))
		propagation |= MS_UNBINDABLE;
	if (!propagation)
		propagation |= MS_PRIVATE;

	return propagation;
}

u64 vfsmount_to_propagation_flags(struct vfsmount *mnt)
{
	return mnt_to_propagation_flags(ns_real_mount(mnt));
}
EXPORT_SYMBOL_GPL(vfsmount_to_propagation_flags);

#ifdef __SAFE_C__
static __always_inline struct vfsmount *
ns_ksm_mnt(struct kstatmount *s)
{
	__unsafe { return s->mnt; }
}

static __always_inline void
ns_ksm_set_mnt(struct kstatmount *s, struct vfsmount *mnt)
{
	s->mnt = mnt;
}

__unsafe static __always_inline void
ns_ksm_load_idmap(struct kstatmount *s)
{
	s->idmap = mnt_idmap(s->mnt);
}

__unsafe static __always_inline bool
ns_seq_has_overflowed(const struct seq_file *seq)
{
	return seq_has_overflowed(seq);
}

__unsafe static __always_inline int
ns_statmount_mnt_point(struct kstatmount *s)
{
	struct vfsmount *mnt = s->mnt;
	struct path mnt_path = { .dentry = mnt->mnt_root, .mnt = mnt };
	int err = seq_path_root(&s->seq, &mnt_path, &s->root, "");

	return err == SEQ_SKIP ? 0 : err;
}

__unsafe static __always_inline void
ns_statmount_fs_type(struct kstatmount *s)
{
	seq_puts(&s->seq, s->mnt->mnt_sb->s_type->name);
}

__unsafe static __always_inline void
ns_statmount_fs_subtype(struct kstatmount *s)
{
	struct super_block *sb = s->mnt->mnt_sb;

	if (sb->s_subtype)
		seq_puts(&s->seq, sb->s_subtype);
}

__unsafe static __always_inline bool
ns_sb_has_show_devname(const struct super_block *sb)
{
	return sb->s_op->show_devname != NULL;
}

__unsafe static __always_inline int
ns_sb_show_devname(const struct super_block *sb, const struct seq_file *seq,
		   const struct dentry *root)
{
	return sb->s_op->show_devname((struct seq_file *)seq,
				      (struct dentry *)root);
}

__unsafe static __always_inline bool
ns_sb_has_show_options(const struct super_block *sb)
{
	return sb->s_op->show_options != NULL;
}

__unsafe static __always_inline int
ns_sb_show_options(const struct super_block *sb, const struct seq_file *seq,
		   const struct dentry *root)
{
	return sb->s_op->show_options((struct seq_file *)seq,
				      (struct dentry *)root);
}

__unsafe static __always_inline int
ns_statmount_mnt_idmap(struct kstatmount *s, bool uidmap, bool *valid_idmap)
{
	int ret = statmount_mnt_idmap(s->idmap, &s->seq, uidmap);

	*valid_idmap = is_valid_mnt_idmap(s->idmap);
	return ret;
}

__unsafe static __always_inline void
ns_seq_commit(struct seq_file *m, int num)
{
	seq_commit(m, num);
}

__unsafe static __always_inline struct kstatmount *__safec_nullable _Owned
ns_alloc_kstatmount(void)
{
	return kmalloc_obj(struct kstatmount, GFP_KERNEL_ACCOUNT);
}

__unsafe static __always_inline void
ns_free_kstatmount(struct kstatmount *__safec_nullable _Owned ks)
{
	kfree(ks);
}

__unsafe static __always_inline void
ns_free_kstatmount_seq(struct kstatmount *ks)
{
	kvfree(ks->seq.buf);
}

__unsafe static __always_inline int
ns_get_mnt_id_req_size(const struct mnt_id_req __user *req, size_t *usize)
{
	return get_user(*usize, &req->size);
}

static __always_inline struct mount *__safec_nullable
ns_mnt_edge_mount(struct mnt_namespace *ns, bool last)
{
	__unsafe {
		return node_to_mount(last ? ns->mnt_last_node : ns->mnt_first_node);
	}
}

__unsafe static __always_inline void
ns_path_get_mnt_root(struct path *root, struct mount *child)
{
	root->mnt = mntget(&child->mnt);
	root->dentry = dget(child->mnt.mnt_root);
}
#else
#define ns_ksm_mnt(s) ((s)->mnt)
#define ns_ksm_set_mnt(s, m) ((s)->mnt = (m))
#define ns_ksm_load_idmap(s) ((s)->idmap = mnt_idmap((s)->mnt))
#define ns_seq_has_overflowed(seq) seq_has_overflowed(seq)
#define ns_seq_commit(m, num) seq_commit((m), (num))
#define ns_sb_has_show_devname(sb) ((sb)->s_op->show_devname != NULL)
#define ns_sb_show_devname(sb, seq, root) ((sb)->s_op->show_devname((seq), (root)))
#define ns_sb_has_show_options(sb) ((sb)->s_op->show_options != NULL)
#define ns_sb_show_options(sb, seq, root) ((sb)->s_op->show_options((seq), (root)))
#define ns_free_kstatmount_seq(ks) kvfree((ks)->seq.buf)
#define ns_get_mnt_id_req_size(req, usize) get_user(*(usize), &(req)->size)
#define ns_mnt_edge_mount(ns, last) \
	node_to_mount((last) ? (ns)->mnt_last_node : (ns)->mnt_first_node)
#define ns_path_get_mnt_root(root, child) do { \
	(root)->mnt = mntget(&(child)->mnt); \
	(root)->dentry = dget((child)->mnt.mnt_root); \
} while (0)
#endif

static void statmount_sb_basic(struct kstatmount *s)
{
	struct super_block *sb = ns_mnt_sb(ns_ksm_mnt(s));

	s->sm.mask |= STATMOUNT_SB_BASIC;
	s->sm.sb_dev_major = MAJOR(sb->s_dev);
	s->sm.sb_dev_minor = MINOR(sb->s_dev);
	s->sm.sb_magic = sb->s_magic;
	s->sm.sb_flags = sb->s_flags & (SB_RDONLY|SB_SYNCHRONOUS|SB_DIRSYNC|SB_LAZYTIME);
}

static void ns_get_mnt_parent_ids(const struct mount *m, u64 *id, u32 *id_old)
{
	const struct mount *parent = ns_mnt_parent(m);

	*id = parent->mnt_id_unique;
	*id_old = parent->mnt_id;
}

static void statmount_mnt_basic(struct kstatmount *s)
{
	struct vfsmount *mnt = ns_ksm_mnt(s);
	struct mount *m = ns_real_mount(mnt);
	u64 parent_id;
	u32 parent_id_old;

	s->sm.mask |= STATMOUNT_MNT_BASIC;
	s->sm.mnt_id = m->mnt_id_unique;
	s->sm.mnt_id_old = m->mnt_id;
	/* An unmounted mount is cut loose from its parent under mount_lock alone. */
	if (likely(ns_is_mounted(mnt))) {
		ns_get_mnt_parent_ids(m, &parent_id, &parent_id_old);
	} else {
		read_seqlock_excl(&mount_lock);
		ns_get_mnt_parent_ids(m, &parent_id, &parent_id_old);
		read_sequnlock_excl(&mount_lock);
	}
	s->sm.mnt_parent_id = parent_id;
	s->sm.mnt_parent_id_old = parent_id_old;
	s->sm.mnt_attr = mnt_to_attr_flags(&m->mnt);
	s->sm.mnt_propagation = mnt_to_propagation_flags(m);
	s->sm.mnt_peer_group = m->mnt_group_id;
	s->sm.mnt_master = ns_mnt_master_group_id(m);
}

static void statmount_propagate_from(struct kstatmount *s)
{
	struct mount *m = ns_real_mount(ns_ksm_mnt(s));

	s->sm.mask |= STATMOUNT_PROPAGATE_FROM;
	if (ns_is_mnt_slave(m)) {
		struct path fs_root = {};

		ns_get_current_fs_root(&fs_root);
		s->sm.propagate_from = get_dominating_id(m, &fs_root);
		path_put(&fs_root);
	}
}

#ifdef __SAFE_C__
__unsafe static inline char *__bidi_indexable seq_buf_indexable(struct seq_file *seq)
{
	return __unsafe_forge_bidi_indexable(char *, seq->buf, seq->size);
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline int
ns_show_path_c(const struct seq_file *seq, const struct dentry *root)
{
	return show_path((struct seq_file *)seq, (struct dentry *)root);
}
#else
#define ns_show_path_c(seq, root) show_path((seq), (root))
#endif

static int statmount_mnt_root(struct kstatmount *s)
{
	struct dentry *mnt_root = ns_mnt_root(ns_ksm_mnt(s));
	struct seq_file *seq = &s->seq;
	int ret;
	size_t start = seq->count;
#ifdef __SAFE_C__
	char *__bidi_indexable buf;
#endif

	ret = ns_show_path_c(seq, mnt_root);
	if (ret)
		return ret;

	if (unlikely(ns_seq_has_overflowed(seq)))
		return -EAGAIN;

	/*
         * Unescape the result. It would be better if supplied string was not
         * escaped in the first place, but that's a pretty invasive change.
         */
#ifdef __SAFE_C__
	buf = seq_buf_indexable(seq);
	buf[seq->count] = '\0';
	seq->count = start;
	ns_seq_commit(seq, string_unescape_inplace(buf + start, UNESCAPE_OCTAL));
#else
	seq->buf[seq->count] = '\0';
	seq->count = start;
	seq_commit(seq, string_unescape_inplace(seq->buf + start, UNESCAPE_OCTAL));
#endif
	return 0;
}

static int statmount_mnt_point(struct kstatmount *s)
{
#ifdef __SAFE_C__
	return ns_statmount_mnt_point(s);
#else
	struct vfsmount *mnt = s->mnt;
	struct path mnt_path = { .dentry = mnt->mnt_root, .mnt = mnt };
	int err;

	err = seq_path_root(&s->seq, &mnt_path, &s->root, "");
	return err == SEQ_SKIP ? 0 : err;
#endif
}

static int statmount_fs_type(struct kstatmount *s)
{
#ifdef __SAFE_C__
	ns_statmount_fs_type(s);
#else
	struct super_block *sb = s->mnt->mnt_sb;

	seq_puts(&s->seq, sb->s_type->name);
#endif
	return 0;
}

static void statmount_fs_subtype(struct kstatmount *s)
{
#ifdef __SAFE_C__
	ns_statmount_fs_subtype(s);
#else
	struct super_block *sb = s->mnt->mnt_sb;

	if (sb->s_subtype)
		seq_puts(&s->seq, sb->s_subtype);
#endif
}

static int statmount_sb_source(struct kstatmount *s)
{
	struct vfsmount *mnt = ns_ksm_mnt(s);
	struct super_block *sb = ns_mnt_sb(mnt);
	struct mount *r = ns_real_mount(mnt);
	struct seq_file *seq = &s->seq;

	if (ns_sb_has_show_devname(sb)) {
		size_t start = seq->count;
		int ret;

		ret = ns_sb_show_devname(sb, seq, ns_mnt_root(mnt));
		if (ret)
			return ret;

		if (unlikely(ns_seq_has_overflowed(seq)))
			return -EAGAIN;

		/* Unescape the result */
#ifdef __SAFE_C__
		{
			char *__bidi_indexable buf = seq_buf_indexable(seq);

			buf[seq->count] = '\0';
			seq->count = start;
			ns_seq_commit(seq, string_unescape_inplace(buf + start, UNESCAPE_OCTAL));
		}
#else
		seq->buf[seq->count] = '\0';
		seq->count = start;
		seq_commit(seq, string_unescape_inplace(seq->buf + start, UNESCAPE_OCTAL));
#endif
	} else {
		const char *__safec_nullable devname = ns_mnt_devname(r);

		if (devname)
#ifdef __SAFE_C__
			ns_seq_puts_c(seq, devname);
#else
			seq_puts(seq, devname);
#endif
	}
	return 0;
}

static void statmount_mnt_ns_id(struct kstatmount *s, u64 mnt_ns_id)
{
	s->sm.mask |= STATMOUNT_MNT_NS_ID;
	s->sm.mnt_ns_id = mnt_ns_id;
}

static int statmount_mnt_opts(struct kstatmount *s)
{
	struct vfsmount *mnt = ns_ksm_mnt(s);
	struct super_block *sb = ns_mnt_sb(mnt);
	struct seq_file *seq = &s->seq;
	size_t start = seq->count;
	int err;

#ifdef __SAFE_C__
	err = ns_security_sb_show_options_c(seq, sb);
#else
	err = security_sb_show_options(seq, sb);
#endif
	if (err)
		return err;

	if (ns_sb_has_show_options(sb)) {
		err = ns_sb_show_options(sb, seq, ns_mnt_root(mnt));
		if (err)
			return err;
	}

	if (unlikely(ns_seq_has_overflowed(seq)))
		return -EAGAIN;

	if (seq->count == start)
		return 0;

	/* skip leading comma */
#ifdef __SAFE_C__
	{
		char *__bidi_indexable buf = seq_buf_indexable(seq);

		memmove(buf + start, buf + start + 1, seq->count - start - 1);
	}
#else
	memmove(seq->buf + start, seq->buf + start + 1,
		seq->count - start - 1);
#endif
	seq->count--;

	return 0;
}

static inline int statmount_opt_process(struct seq_file *seq, size_t start)
{
#ifdef __SAFE_C__
	char *__bidi_indexable buf, *__bidi_indexable buf_end;
	char *__bidi_indexable opt_end, *__bidi_indexable src, *__bidi_indexable dst;
#else
	char *buf_end, *opt_end, *src, *dst;
#endif
	int count = 0;

	if (unlikely(ns_seq_has_overflowed(seq)))
		return -EAGAIN;

#ifdef __SAFE_C__
	buf = seq_buf_indexable(seq);
	buf_end = buf + seq->count;
	dst = buf + start;
#else
	buf_end = seq->buf + seq->count;
	dst = seq->buf + start;
#endif
	src = dst + 1;	/* skip initial comma */

	if (src >= buf_end) {
		seq->count = start;
		return 0;
	}

	*buf_end = '\0';
	for (; src < buf_end; src = opt_end + 1) {
#ifdef __SAFE_C__
		for (opt_end = src; opt_end < buf_end && *opt_end && *opt_end != ','; opt_end++)
			;
#else
		opt_end = strchrnul(src, ',');
#endif
		*opt_end = '\0';
		dst += string_unescape(src, dst, 0, UNESCAPE_OCTAL) + 1;
		if (WARN_ON_ONCE(++count == INT_MAX))
			return -EOVERFLOW;
	}
#ifdef __SAFE_C__
	seq->count = dst - 1 - buf;
#else
	seq->count = dst - 1 - seq->buf;
#endif
	return count;
}

static int statmount_opt_array(struct kstatmount *s)
{
	struct vfsmount *mnt = ns_ksm_mnt(s);
	struct super_block *sb = ns_mnt_sb(mnt);
	struct seq_file *seq = &s->seq;
	size_t start = seq->count;
	int err;

	if (!ns_sb_has_show_options(sb))
		return 0;

	err = ns_sb_show_options(sb, seq, ns_mnt_root(mnt));
	if (err)
		return err;

	err = statmount_opt_process(seq, start);
	if (err < 0)
		return err;

	s->sm.opt_num = err;
	return 0;
}

static int statmount_opt_sec_array(struct kstatmount *s)
{
	struct vfsmount *mnt = ns_ksm_mnt(s);
	struct super_block *sb = ns_mnt_sb(mnt);
	struct seq_file *seq = &s->seq;
	size_t start = seq->count;
	int err;

#ifdef __SAFE_C__
	err = ns_security_sb_show_options_c(seq, sb);
#else
	err = security_sb_show_options(seq, sb);
#endif
	if (err)
		return err;

	err = statmount_opt_process(seq, start);
	if (err < 0)
		return err;

	s->sm.opt_sec_num = err;
	return 0;
}

static inline int statmount_mnt_uidmap(struct kstatmount *s)
{
	bool valid_idmap;
	int ret;

#ifdef __SAFE_C__
	ret = ns_statmount_mnt_idmap(s, true, &valid_idmap);
#else
	ret = statmount_mnt_idmap(s->idmap, &s->seq, true);
	valid_idmap = is_valid_mnt_idmap(s->idmap);
#endif
	if (ret < 0)
		return ret;

	s->sm.mnt_uidmap_num = ret;
	/*
	 * Always raise STATMOUNT_MNT_UIDMAP even if there are no valid
	 * mappings. This allows userspace to distinguish between a
	 * non-idmapped mount and an idmapped mount where none of the
	 * individual mappings are valid in the caller's idmapping.
	 */
	if (valid_idmap)
		s->sm.mask |= STATMOUNT_MNT_UIDMAP;
	return 0;
}

static inline int statmount_mnt_gidmap(struct kstatmount *s)
{
	bool valid_idmap;
	int ret;

#ifdef __SAFE_C__
	ret = ns_statmount_mnt_idmap(s, false, &valid_idmap);
#else
	ret = statmount_mnt_idmap(s->idmap, &s->seq, false);
	valid_idmap = is_valid_mnt_idmap(s->idmap);
#endif
	if (ret < 0)
		return ret;

	s->sm.mnt_gidmap_num = ret;
	/*
	 * Always raise STATMOUNT_MNT_GIDMAP even if there are no valid
	 * mappings. This allows userspace to distinguish between a
	 * non-idmapped mount and an idmapped mount where none of the
	 * individual mappings are valid in the caller's idmapping.
	 */
	if (valid_idmap)
		s->sm.mask |= STATMOUNT_MNT_GIDMAP;
	return 0;
}

static void statmount_set_offset(struct statmount *sm, u64 flag, u32 start)
{
	switch (flag) {
	case STATMOUNT_FS_TYPE:
		sm->fs_type = start;
		break;
	case STATMOUNT_MNT_ROOT:
		sm->mnt_root = start;
		break;
	case STATMOUNT_MNT_POINT:
		sm->mnt_point = start;
		break;
	case STATMOUNT_MNT_OPTS:
		sm->mnt_opts = start;
		break;
	case STATMOUNT_OPT_ARRAY:
		sm->opt_array = start;
		break;
	case STATMOUNT_OPT_SEC_ARRAY:
		sm->opt_sec_array = start;
		break;
	case STATMOUNT_FS_SUBTYPE:
		sm->fs_subtype = start;
		break;
	case STATMOUNT_SB_SOURCE:
		sm->sb_source = start;
		break;
	case STATMOUNT_MNT_UIDMAP:
		sm->mnt_uidmap = start;
		break;
	case STATMOUNT_MNT_GIDMAP:
		sm->mnt_gidmap = start;
		break;
	}
}

static int statmount_string(struct kstatmount *s, u64 flag)
{
	int ret = 0;
	size_t kbufsize;
	struct seq_file *seq;
	struct statmount *sm;
	u32 start;

	/* Reserve an empty string at the beginning for any unset offsets */
	if (!s->seq.count)
		seq_putc(&s->seq, 0);

	start = s->seq.count;

	switch (flag) {
	case STATMOUNT_FS_TYPE:
		ret = statmount_fs_type(s);
		break;
	case STATMOUNT_MNT_ROOT:
		ret = statmount_mnt_root(s);
		break;
	case STATMOUNT_MNT_POINT:
		ret = statmount_mnt_point(s);
		break;
	case STATMOUNT_MNT_OPTS:
		ret = statmount_mnt_opts(s);
		break;
	case STATMOUNT_OPT_ARRAY:
		ret = statmount_opt_array(s);
		break;
	case STATMOUNT_OPT_SEC_ARRAY:
		ret = statmount_opt_sec_array(s);
		break;
	case STATMOUNT_FS_SUBTYPE:
		statmount_fs_subtype(s);
		break;
	case STATMOUNT_SB_SOURCE:
		ret = statmount_sb_source(s);
		break;
	case STATMOUNT_MNT_UIDMAP:
		ret = statmount_mnt_uidmap(s);
		break;
	case STATMOUNT_MNT_GIDMAP:
		ret = statmount_mnt_gidmap(s);
		break;
	default:
		WARN_ON_ONCE(true);
		return -EINVAL;
	}

	seq = &s->seq;
	sm = &s->sm;

	/*
	 * If nothing was emitted, return to avoid setting the flag
	 * and terminating the buffer.
	 */
	if (seq->count == start)
		return ret;
	if (unlikely(check_add_overflow(sizeof(*sm), seq->count, &kbufsize)))
		return -EOVERFLOW;
	if (kbufsize >= s->bufsize)
		return -EOVERFLOW;

	/* signal a retry */
	if (unlikely(ns_seq_has_overflowed(seq)))
		return -EAGAIN;

	if (ret)
		return ret;

#ifdef __SAFE_C__
	seq_buf_indexable(seq)[seq->count++] = '\0';
#else
	seq->buf[seq->count++] = '\0';
#endif
	sm->mask |= flag;
	statmount_set_offset(sm, flag, start);
	return 0;
}

#ifdef __SAFE_C__
__unsafe
#endif
static int copy_statmount_to_user(struct kstatmount *s)
{
	struct statmount *sm = &s->sm;
	struct seq_file *seq = &s->seq;
#ifdef __SAFE_C__
	char __user *__unsafe_indexable p =
		(char __user *__unsafe_indexable)s->buf;
	char __user *__single str =
		__unsafe_forge_single(char __user *, p + sizeof(*sm));
#else
	char __user *str = ((char __user *)s->buf) + sizeof(*sm);
#endif
	size_t copysize = min_t(size_t, s->bufsize, sizeof(*sm));

	if (seq->count && copy_to_user(str, seq->buf, seq->count))
		return -EFAULT;

	/* Return the number of bytes copied to the buffer */
	sm->size = copysize + seq->count;
	if (copy_to_user(s->buf, sm, copysize))
		return -EFAULT;

	return 0;
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct mount *__safec_nullable
ns_node_to_mount_c(const struct rb_node *__safec_nullable node)
{
	return node_to_mount((struct rb_node *)node);
}
#else
#define ns_node_to_mount_c(node) node_to_mount(node)
#endif

static struct mount *__safec_nullable listmnt_next(const struct mount *curr, bool reverse)
{
	struct rb_node *__safec_nullable node;

	if (reverse)
		node = rb_prev(&curr->mnt_node);
	else
		node = rb_next(&curr->mnt_node);

	return ns_node_to_mount_c(node);
}

static int grab_requested_root(struct mnt_namespace *ns, struct path *root)
{
	struct mount *first;
	struct mount *__safec_nullable child;

	rwsem_assert_held(&namespace_sem);

	/* We're looking at our own ns, just use get_fs_root. */
	if (ns_is_current_mnt_ns(ns)) {
		ns_get_current_fs_root(root);
		return 0;
	}

	/*
	 * We have to find the first mount in our ns and use that, however it
	 * may not exist, so handle that properly.
	 */
	if (mnt_ns_empty(ns))
		return -ENOENT;

	child = ns_mnt_edge_mount(ns, false);
	first = ns_mnt_ns_root(ns);
	for (; child; child = listmnt_next(child, false)) {
		if (child != first && ns_mnt_parent(child) == first)
			break;
	}
	if (!child)
		return -ENOENT;

	ns_path_get_mnt_root(root, child);
	return 0;
}

/* This must be updated whenever a new flag is added */
#define STATMOUNT_SUPPORTED (STATMOUNT_SB_BASIC | \
			     STATMOUNT_MNT_BASIC | \
			     STATMOUNT_PROPAGATE_FROM | \
			     STATMOUNT_MNT_ROOT | \
			     STATMOUNT_MNT_POINT | \
			     STATMOUNT_FS_TYPE | \
			     STATMOUNT_MNT_NS_ID | \
			     STATMOUNT_MNT_OPTS | \
			     STATMOUNT_FS_SUBTYPE | \
			     STATMOUNT_SB_SOURCE | \
			     STATMOUNT_OPT_ARRAY | \
			     STATMOUNT_OPT_SEC_ARRAY | \
			     STATMOUNT_SUPPORTED_MASK | \
			     STATMOUNT_MNT_UIDMAP | \
			     STATMOUNT_MNT_GIDMAP)

static int do_statmount_setup_root(struct kstatmount *s,
				   struct mnt_namespace *target_ns,
				   bool check_reachable,
				   u64 *out_mnt_ns_id, bool *has_ns)
{
	int err = grab_requested_root(target_ns, &s->root);

	if (err)
		return err;

	if (check_reachable) {
		struct mount *m = ns_real_mount(ns_ksm_mnt(s));

		if (!ns_is_path_reachable_c(m, ns_mnt_root(&m->mnt), &s->root) &&
		    !ns_mnt_ns_capable(target_ns, CAP_SYS_ADMIN, false))
			return -EPERM;
	}

	*out_mnt_ns_id = target_ns->ns.ns_id;
	*has_ns = true;
	return 0;
}

/* locks: namespace_shared */
static int do_statmount(struct kstatmount *s, u64 mnt_id, u64 mnt_ns_id,
                        struct file *__safec_nullable mnt_file,
                        struct mnt_namespace *__safec_nullable ns)
{
	u64 resolved_ns_id = 0;
	bool has_ns = false;
	int err;

	if (mnt_file) {
		struct vfsmount *__safec_nullable mnt = ns_file_mnt(mnt_file);
		struct mnt_namespace *__safec_nullable mnt_ns;

		WARN_ON_ONCE(ns != NULL);

		if (!mnt)
			return -EINVAL;
		ns_ksm_set_mnt(s, mnt);
		mnt_ns = ns_mnt_ns_of(ns_real_mount(mnt));
		if (IS_ERR(mnt_ns))
			return PTR_ERR(mnt_ns);
		if (!mnt_ns) {
			/*
			 * We can't set mount point and mnt_ns_id since we don't have a
			 * ns for the mount. This can happen if the mount is unmounted
			 * with MNT_DETACH.
			 */
			s->mask &= ~(STATMOUNT_MNT_POINT | STATMOUNT_MNT_NS_ID);
		} else {
			err = do_statmount_setup_root(s, mnt_ns, false,
						      &resolved_ns_id, &has_ns);
			if (err)
				return err;
		}
	} else {
		struct vfsmount *__safec_nullable mnt;

		if (!ns)
			return -EINVAL;
		/* Has the namespace already been emptied? */
		if (mnt_ns_id && mnt_ns_empty(ns))
			return -ENOENT;

		mnt = lookup_mnt_in_ns(mnt_id, ns);
		if (!mnt)
			return -ENOENT;
		ns_ksm_set_mnt(s, mnt);
		err = do_statmount_setup_root(s, ns, true,
					      &resolved_ns_id, &has_ns);
		if (err)
			return err;
	}

	err = security_sb_statfs(ns_mnt_root(ns_ksm_mnt(s)));
	if (err)
		return err;

	/*
	 * Note that mount properties in mnt->mnt_flags, mnt->mnt_idmap
	 * can change concurrently as we only hold the read-side of the
	 * namespace semaphore and mount properties may change with only
	 * the mount lock held.
	 *
	 * We could sample the mount lock sequence counter to detect
	 * those changes and retry. But it's not worth it. Worst that
	 * happens is that the mnt->mnt_idmap pointer is already changed
	 * while mnt->mnt_flags isn't or vica versa. So what.
	 *
	 * Both mnt->mnt_flags and mnt->mnt_idmap are set and retrieved
	 * via READ_ONCE()/WRITE_ONCE() and guard against theoretical
	 * torn read/write. That's all we care about right now.
	 */
	ns_ksm_load_idmap(s);
	if (s->mask & STATMOUNT_MNT_BASIC)
		statmount_mnt_basic(s);

	if (s->mask & STATMOUNT_SB_BASIC)
		statmount_sb_basic(s);

	if (s->mask & STATMOUNT_PROPAGATE_FROM)
		statmount_propagate_from(s);

	if (s->mask & STATMOUNT_FS_TYPE)
		err = statmount_string(s, STATMOUNT_FS_TYPE);

	if (!err && s->mask & STATMOUNT_MNT_ROOT)
		err = statmount_string(s, STATMOUNT_MNT_ROOT);

	if (!err && s->mask & STATMOUNT_MNT_POINT)
		err = statmount_string(s, STATMOUNT_MNT_POINT);

	if (!err && s->mask & STATMOUNT_MNT_OPTS)
		err = statmount_string(s, STATMOUNT_MNT_OPTS);

	if (!err && s->mask & STATMOUNT_OPT_ARRAY)
		err = statmount_string(s, STATMOUNT_OPT_ARRAY);

	if (!err && s->mask & STATMOUNT_OPT_SEC_ARRAY)
		err = statmount_string(s, STATMOUNT_OPT_SEC_ARRAY);

	if (!err && s->mask & STATMOUNT_FS_SUBTYPE)
		err = statmount_string(s, STATMOUNT_FS_SUBTYPE);

	if (!err && s->mask & STATMOUNT_SB_SOURCE)
		err = statmount_string(s, STATMOUNT_SB_SOURCE);

	if (!err && s->mask & STATMOUNT_MNT_UIDMAP)
		err = statmount_string(s, STATMOUNT_MNT_UIDMAP);

	if (!err && s->mask & STATMOUNT_MNT_GIDMAP)
		err = statmount_string(s, STATMOUNT_MNT_GIDMAP);

	if (!err && (s->mask & STATMOUNT_MNT_NS_ID) && has_ns)
		statmount_mnt_ns_id(s, resolved_ns_id);

	if (!err && s->mask & STATMOUNT_SUPPORTED_MASK) {
		s->sm.mask |= STATMOUNT_SUPPORTED_MASK;
		s->sm.supported_mask = STATMOUNT_SUPPORTED;
	}

	if (err)
		return err;

	/* Are there bits in the return mask not present in STATMOUNT_SUPPORTED? */
	WARN_ON_ONCE(~STATMOUNT_SUPPORTED & s->sm.mask);

	return 0;
}

static inline bool retry_statmount(const long ret, size_t *seq_size)
{
	size_t new_size;

	if (likely(ret != -EAGAIN))
		return false;
	if (unlikely(check_mul_overflow(*seq_size, 2, &new_size)))
		return false;
	*seq_size = new_size;
	if (unlikely(*seq_size > MAX_RW_COUNT))
		return false;
	return true;
}

#define STATMOUNT_STRING_REQ (STATMOUNT_MNT_ROOT | STATMOUNT_MNT_POINT | \
			      STATMOUNT_FS_TYPE | STATMOUNT_MNT_OPTS | \
			      STATMOUNT_FS_SUBTYPE | STATMOUNT_SB_SOURCE | \
			      STATMOUNT_OPT_ARRAY | STATMOUNT_OPT_SEC_ARRAY | \
			      STATMOUNT_MNT_UIDMAP | STATMOUNT_MNT_GIDMAP)

#ifdef __SAFE_C__
__unsafe
#endif
static int prepare_kstatmount(struct kstatmount *ks, struct mnt_id_req *kreq,
			      struct statmount __user *buf, size_t bufsize,
			      size_t seq_size)
{
	if (!access_ok(buf, bufsize))
		return -EFAULT;

	memset(ks, 0, sizeof(*ks));
	ks->mask = kreq->param;
	ks->buf = buf;
	ks->bufsize = bufsize;

	if (ks->mask & STATMOUNT_STRING_REQ) {
		/* Even the reserved empty string needs room past the fixed part. */
		if (bufsize <= sizeof(ks->sm))
			return -EOVERFLOW;

		ks->seq.buf = kvmalloc(seq_size, GFP_KERNEL_ACCOUNT);
		if (!ks->seq.buf)
			return -ENOMEM;

		ks->seq.size = seq_size;
	}

	return 0;
}

static int copy_mnt_id_req(const struct mnt_id_req __user *req,
			   struct mnt_id_req *kreq, unsigned int flags)
{
	int ret;
	size_t usize;

	BUILD_BUG_ON(sizeof(struct mnt_id_req) != MNT_ID_REQ_SIZE_VER1);

	ret = ns_get_mnt_id_req_size(req, &usize);
	if (ret)
		return -EFAULT;
	if (unlikely(usize > PAGE_SIZE))
		return -E2BIG;
	if (unlikely(usize < MNT_ID_REQ_SIZE_VER0))
		return -EINVAL;
	memset(kreq, 0, sizeof(*kreq));
	ret = copy_struct_from_user(kreq, sizeof(*kreq), req, usize);
	if (ret)
		return ret;

	if (flags & STATMOUNT_BY_FD) {
		if (kreq->mnt_id || kreq->mnt_ns_id)
			return -EINVAL;
	} else {
		if (kreq->mnt_ns_fd != 0 && kreq->mnt_ns_id)
			return -EINVAL;
		/* The first valid unique mount id is MNT_UNIQUE_ID_OFFSET + 1. */
		if (kreq->mnt_id <= MNT_UNIQUE_ID_OFFSET)
			return -EINVAL;
	}
	return 0;
}

/*
 * If the user requested a specific mount namespace id, look that up and return
 * that, or if not simply grab a passive reference on our mount namespace and
 * return that.
 */
#ifdef __SAFE_C__
__unsafe
#endif
static struct mnt_namespace *grab_requested_mnt_ns(const struct mnt_id_req *kreq)
{
	struct mnt_namespace *mnt_ns;

	if (kreq->mnt_ns_id) {
		struct mnt_namespace *__safec_nullable found = lookup_mnt_ns(kreq->mnt_ns_id);
		if (!found) {
			__unsafe { return ERR_PTR(-ENOENT); }
		}
		mnt_ns = found;
	} else if (kreq->mnt_ns_fd) {
		struct ns_common *ns;
		struct fd f = fdget(kreq->mnt_ns_fd);

		if (fd_empty(f))
			return ERR_PTR(-EBADF);

		if (!proc_ns_file(fd_file(f))) {
			fdput(f);
			return ERR_PTR(-EINVAL);
		}

		ns = ns_get_proc_ns_from_file(fd_file(f));
		if (ns->ns_type != CLONE_NEWNS) {
			fdput(f);
			return ERR_PTR(-EINVAL);
		}

		mnt_ns = to_mnt_ns(ns);
		refcount_inc(&mnt_ns->passive);
		fdput(f);
	} else {
		mnt_ns = current->nsproxy->mnt_ns;
		refcount_inc(&mnt_ns->passive);
	}

	return mnt_ns;
}

SYSCALL_DEFINE4(statmount, const struct mnt_id_req __user *, req,
		struct statmount __user *, buf, size_t, bufsize,
		unsigned int, flags)
{
	struct mnt_namespace *__safec_nullable ns = NULL;
#ifdef __SAFE_C__
	struct kstatmount *__safec_nullable _Owned ks = NULL;
	struct file *__safec_nullable _Owned mnt_file = NULL;
#else
	struct kstatmount *__safec_nullable ks = NULL;
	struct file *__safec_nullable mnt_file = NULL;
#endif
	struct mnt_id_req kreq;
	/* We currently support retrieval of 3 strings. */
	size_t seq_size = 3 * PATH_MAX;
	int ret;

	if (flags & ~STATMOUNT_BY_FD)
		return -EINVAL;

	ret = copy_mnt_id_req(req, &kreq, flags);
	if (ret)
		return ret;

	if (flags & STATMOUNT_BY_FD) {
		mnt_file = ns_fget_raw(kreq.mnt_fd);
		if (!mnt_file)
			return -EBADF;
		/* do_statmount sets ns in case of STATMOUNT_BY_FD */
	} else {
		ns = grab_requested_mnt_ns(&kreq);
		if (IS_ERR(ns))
			return PTR_ERR(ns);

		if (kreq.mnt_ns_id && ns && !ns_is_current_mnt_ns(ns) &&
		    !ns_mnt_ns_capable(ns, CAP_SYS_ADMIN, false)) {
			ret = -EPERM;
			goto out_put_ns;
		}
	}

#ifdef __SAFE_C__
	ks = ns_alloc_kstatmount();
#else
	ks = kmalloc_obj(*ks, GFP_KERNEL_ACCOUNT);
#endif
	if (!ks) {
		ret = -ENOMEM;
		goto out_put_file;
	}

retry:
	ret = prepare_kstatmount(ks, &kreq, buf, bufsize, seq_size);
	if (ret)
		goto out_free_ks;

	down_read(&namespace_sem);
	ret = do_statmount(ks, kreq.mnt_id, kreq.mnt_ns_id, mnt_file, ns);
	up_read(&namespace_sem);

	if (!ret)
		ret = copy_statmount_to_user(ks);
	ns_free_kstatmount_seq(ks);
	path_put(&ks->root);
	if (retry_statmount(ret, &seq_size))
		goto retry;

out_free_ks:
	ns_free_kstatmount(ks);
out_put_file:
	ns_fput_owned(mnt_file);
out_put_ns:
	mnt_ns_release(ns);
	return ret;
}

struct klistmount {
	u64 last_mnt_id;
	u64 mnt_parent_id;
	u64 *__safec_nullable _Unchecked kmnt_ids;
	u32 nr_mnt_ids;
	struct mnt_namespace *__safec_nullable _Unchecked ns;
	struct path root;
};

#ifdef __SAFE_C__
__unsafe static __always_inline u64 *__bidi_indexable
ns_kls_ids_indexable(struct klistmount *kls, size_t nr_mnt_ids)
{
	return __unsafe_forge_bidi_indexable(u64 *, kls->kmnt_ids,
					     nr_mnt_ids * sizeof(u64));
}

static __always_inline struct mnt_namespace *__safec_nullable
ns_kls_ns(const struct klistmount *kls)
{
	__unsafe { return kls->ns; }
}

__unsafe static __always_inline int
ns_lookup_orig_mnt(u64 mnt_parent_id, struct mnt_namespace *ns, struct path *orig)
{
	struct vfsmount *__safec_nullable mnt = lookup_mnt_in_ns(mnt_parent_id, ns);

	if (!mnt)
		return -ENOENT;
	orig->mnt = mnt;
	orig->dentry = mnt->mnt_root;
	return 0;
}

static __always_inline int
ns_kls_grab_root(struct klistmount *kls)
{
	__unsafe {
		if (!kls->ns)
			return -ENOENT;
		return grab_requested_root(kls->ns, &kls->root);
	}
}
#endif

/* locks: namespace_shared */
#ifdef __SAFE_C__
__unsafe
#endif
static ssize_t do_listmount(struct klistmount *kls, bool reverse)
{
	struct mnt_namespace *__safec_nullable kls_ns;
	struct mnt_namespace *ns;
	u64 mnt_parent_id = kls->mnt_parent_id;
	u64 last_mnt_id = kls->last_mnt_id;
#ifdef __SAFE_C__
	u64 *__bidi_indexable mnt_ids;
#else
	u64 *mnt_ids = kls->kmnt_ids;
#endif
	size_t nr_mnt_ids = kls->nr_mnt_ids;
	struct path orig;
	struct vfsmount *__safec_nullable orig_mnt;
	struct dentry *__safec_nullable orig_dentry;
	struct mount *__safec_nullable r, *__safec_nullable first;
	ssize_t ret;

	rwsem_assert_held(&namespace_sem);

#ifdef __SAFE_C__
	ret = ns_kls_grab_root(kls);
	if (ret)
		return ret;
	kls_ns = ns_kls_ns(kls);
	if (!kls_ns)
		return -ENOENT;
	ns = kls_ns;
#else
	kls_ns = kls->ns;
	if (!kls_ns)
		return -ENOENT;
	ns = kls_ns;

	ret = grab_requested_root(ns, &kls->root);
	if (ret)
		return ret;
#endif

	if (mnt_parent_id == LSMT_ROOT) {
		orig = kls->root;
	} else {
#ifdef __SAFE_C__
		ret = ns_lookup_orig_mnt(mnt_parent_id, ns, &orig);
		if (ret)
			return ret;
#else
		struct vfsmount *__safec_nullable mnt = lookup_mnt_in_ns(mnt_parent_id, ns);
		if (!mnt)
			return -ENOENT;
		orig.mnt = mnt;
		orig.dentry = mnt->mnt_root;
#endif
	}

	orig_mnt = ns_path_mnt(&orig);
	orig_dentry = ns_path_dentry(&orig);
	if (!orig_mnt || !orig_dentry)
		return -ENOENT;

	/*
	 * Don't trigger audit denials. We just want to determine what
	 * mounts to show users.
	 */
	if (!is_path_reachable(ns_real_mount(orig_mnt), orig_dentry, &kls->root) &&
	    !ns_mnt_ns_capable(ns, CAP_SYS_ADMIN, false))
		return -EPERM;

	ret = security_sb_statfs(orig_dentry);
	if (ret)
		return ret;

	if (!last_mnt_id) {
		first = ns_mnt_edge_mount(ns, reverse);
	} else {
		if (reverse)
			first = mnt_find_id_at_reverse(ns, last_mnt_id - 1);
		else if (last_mnt_id == U64_MAX)
			first = NULL; /* nothing comes after the largest id */
		else
			first = mnt_find_id_at(ns, last_mnt_id + 1);
	}

#ifdef __SAFE_C__
	mnt_ids = ns_kls_ids_indexable(kls, nr_mnt_ids);
#endif
	for (ret = 0, r = first; r && nr_mnt_ids; r = listmnt_next(r, reverse)) {
		if (r->mnt_id_unique == mnt_parent_id)
			continue;
		if (!is_path_reachable(r, ns_mnt_root(&r->mnt), &orig))
			continue;
		*mnt_ids = r->mnt_id_unique;
		mnt_ids++;
		nr_mnt_ids--;
		ret++;
	}
	return ret;
}

static void __free_klistmount_free(const struct klistmount *kls)
{
	path_put(&kls->root);
#ifdef __SAFE_C__
	__unsafe {
		if (kls->kmnt_ids)
			kvfree(kls->kmnt_ids);
		mnt_ns_release(kls->ns);
	}
#else
	if (kls->kmnt_ids)
		kvfree(kls->kmnt_ids);
	mnt_ns_release(kls->ns);
#endif
}

#ifdef __SAFE_C__
__unsafe
#endif
static inline int prepare_klistmount(struct klistmount *kls, struct mnt_id_req *kreq,
				     size_t nr_mnt_ids)
{
	u64 last_mnt_id = kreq->param;
	struct mnt_namespace *ns;

	/* The first valid unique mount id is MNT_UNIQUE_ID_OFFSET + 1. */
	if (last_mnt_id != 0 && last_mnt_id <= MNT_UNIQUE_ID_OFFSET)
		return -EINVAL;

	kls->last_mnt_id = last_mnt_id;

	kls->nr_mnt_ids = nr_mnt_ids;
	kls->kmnt_ids = kvmalloc_objs(*kls->kmnt_ids, nr_mnt_ids,
				      GFP_KERNEL_ACCOUNT);
	if (!kls->kmnt_ids)
		return -ENOMEM;

	ns = grab_requested_mnt_ns(kreq);
	if (IS_ERR(ns))
		return PTR_ERR(ns);
	kls->ns = ns;

	kls->mnt_parent_id = kreq->mnt_id;
	return 0;
}

SYSCALL_DEFINE4(listmount, const struct mnt_id_req __user *, req,
		u64 __user *, mnt_ids, size_t, nr_mnt_ids, unsigned int, flags)
{
	struct klistmount kls = {};
	const size_t maxcount = 1000000;
	struct mnt_id_req kreq;
	ssize_t ret;

	if (flags & ~LISTMOUNT_REVERSE)
		return -EINVAL;

	/*
	 * If the mount namespace really has more than 1 million mounts the
	 * caller must iterate over the mount namespace (and reconsider their
	 * system design...).
	 */
	if (unlikely(nr_mnt_ids > maxcount))
		return -EOVERFLOW;

	if (!access_ok(mnt_ids, nr_mnt_ids * sizeof(*mnt_ids)))
		return -EFAULT;

	ret = copy_mnt_id_req(req, &kreq, 0);
	if (ret)
		return ret;

	ret = prepare_klistmount(&kls, &kreq, nr_mnt_ids);
	if (ret)
		goto out_free;

#ifdef __SAFE_C__
	__unsafe {
		if (kreq.mnt_ns_id && kls.ns && !ns_is_current_mnt_ns(kls.ns)) {
			struct mnt_namespace *ns = kls.ns;

			if (ns && !ns_capable_noaudit(ns->user_ns, CAP_SYS_ADMIN)) {
				ret = -ENOENT;
				goto out_free;
			}
		}
	}
#else
	if (kreq.mnt_ns_id && kls.ns && !ns_is_current_mnt_ns(kls.ns)) {
		struct mnt_namespace *ns = kls.ns;

		if (ns && !ns_capable_noaudit(ns->user_ns, CAP_SYS_ADMIN)) {
			ret = -ENOENT;
			goto out_free;
		}
	}
#endif

	/*
	 * We only need to guard against mount topology changes as
	 * listmount() doesn't care about any mount properties.
	 */
	down_read(&namespace_sem);
	ret = do_listmount(&kls, (flags & LISTMOUNT_REVERSE));
	up_read(&namespace_sem);
	if (ret <= 0)
		goto out_free;

#ifdef __SAFE_C__
	__unsafe {
		if (!kls.kmnt_ids ||
		    copy_to_user(mnt_ids, kls.kmnt_ids, ret * sizeof(*mnt_ids)))
			ret = -EFAULT;
	}
#else
	if (!kls.kmnt_ids ||
	    copy_to_user(mnt_ids, kls.kmnt_ids, ret * sizeof(*mnt_ids)))
		ret = -EFAULT;
#endif

out_free:
	__free_klistmount_free(&kls);
	return ret;
}

__unsafe struct mnt_namespace init_mnt_ns = {
	.ns		= NS_COMMON_INIT(init_mnt_ns),
#ifndef __SAFE_C__
	.user_ns	= &init_user_ns,
#endif
	.passive	= REFCOUNT_INIT(1),
#ifdef __SAFE_C__
	.mounts		= { NULL, },
#else
	.mounts		= RB_ROOT,
#endif
	.poll		= __WAIT_QUEUE_HEAD_INITIALIZER(init_mnt_ns.poll),
};

__unsafe static __always_inline void
ns_mount_rootfs_on_nullfs(struct vfsmount *mnt, struct vfsmount *nullfs_mnt)
{
	struct pinned_mountpoint mp = {};
	struct path root = {
		.mnt	= nullfs_mnt,
		.dentry	= nullfs_mnt->mnt_root,
	};

	lock_mount_exact(&root, &mp, false, 0);
	if (unlikely(IS_ERR(mp.parent)))
		panic("VFS: Failed to mount rootfs on nullfs");
	lock_mount_hash();
	ns_attach_mp(ns_real_mount(mnt), &mp);
	unlock_mount_hash();
	unlock_mount(&mp);
}

static void __init mount_rootfs_on_nullfs(struct vfsmount *mnt,
					  struct vfsmount *nullfs_mnt)
{
	ns_mount_rootfs_on_nullfs(mnt, nullfs_mnt);
}

__unsafe static __always_inline struct vfsmount *
ns_knullfs_err_vfsmount(long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline struct vfsmount *ns_knullfs_file_mount(void)
{
	struct dentry *file;
	struct mount *mnt;
	struct vfsmount *__safec_nullable knull = knullfs;

	if (!knull)
		return ns_knullfs_err_vfsmount(-EINVAL);

	file = nullfs_new_file(knull->mnt_sb);
	if (IS_ERR(file))
		return ns_knullfs_err_vfsmount(PTR_ERR(file));
	mnt = clone_mnt(real_mount(knull), file, CL_PRIVATE);
	dput(file);
	if (IS_ERR(mnt))
		return ns_knullfs_err_vfsmount(PTR_ERR(mnt));
	mnt->mnt_ns = MNT_NS_INTERNAL;
	mnt->mnt.mnt_flags |= MNT_INTERNAL;
	mnt->mnt.mnt_flags &= ~MNT_READONLY;
	dont_mount(mnt->mnt.mnt_root);
	return &mnt->mnt;
}

__unsafe static __always_inline void ns_init_mount_tree(void)
{
	struct vfsmount *mnt, *nullfs_mnt, *knull;
	struct mount *mnt_root;
	struct path root;

	/*
	 * We create three mounts:
	 *
	 * (1) nullfs with mount id 1
	 * (2) mutable rootfs with mount id 2
	 * (3) private nullfs for kthreads (SB_KERNMOUNT), kept in knullfs
	 * (4) a second mount of (3) rooted on a regular file, kept in
	 *     knullfs_file
	 *
	 * with (2) mounted on top of (1). The init_task's root and pwd
	 * are pointed at (3) so all kthreads start isolated in nullfs.
	 * A lookup at the cover an unmounted mount left behind finds (3)
	 * or (4), see __lookup_mnt().
	 */
	nullfs_mnt = vfs_kern_mount(&nullfs_fs_type, 0, "nullfs", NULL);
	if (IS_ERR(nullfs_mnt))
		panic("VFS: Failed to create nullfs");

	mnt = vfs_kern_mount(&rootfs_fs_type, 0, "rootfs",
			     initramfs_options);
	if (IS_ERR(mnt))
		panic("Can't create rootfs");

	VFS_WARN_ON_ONCE(real_mount(nullfs_mnt)->mnt_id != 1);
	VFS_WARN_ON_ONCE(real_mount(mnt)->mnt_id != 2);

	/* The namespace root is the nullfs mnt. */
	mnt_root		= real_mount(nullfs_mnt);
	init_mnt_ns.root	= mnt_root;

	mount_rootfs_on_nullfs(mnt, nullfs_mnt);

	pr_info("VFS: Finished mounting rootfs on nullfs\n");

	/*
	 * We've dropped all locks here but that's fine. Not just are we
	 * the only task that's running, there's no other mount
	 * namespace in existence and the initial mount namespace is
	 * completely empty until we add the mounts we just created.
	 */
	for (struct mount *__safec_nullable p = mnt_root; p; p = next_mnt(p, mnt_root)) {
		mnt_add_to_ns(&init_mnt_ns, p);
		init_mnt_ns.nr_mounts++;
	}

	knull = kern_mount(&nullfs_fs_type);
	if (IS_ERR(knull))
		panic("VFS: Failed to create private nullfs instance");
	/* nothing is ever mounted on the root of a kernel thread */
	dont_mount(knull->mnt_root);
	/* and nothing is ever written through it */
	knull->mnt_flags |= MNT_READONLY;
	knullfs = knull;
	knullfs_file = ns_knullfs_file_mount();
	if (IS_ERR(knullfs_file))
		panic("VFS: Failed to create the nullfs file stand-in");
	root.mnt	= knull;
	root.dentry	= knull->mnt_root;

	init_task.nsproxy->mnt_ns = &init_mnt_ns;
	get_mnt_ns(&init_mnt_ns);
	set_fs_pwd(current->fs, &root);
	set_fs_root(current->fs, &root);

#ifdef __SAFE_C__
	{
		struct mnt_namespace *__single ns = &init_mnt_ns;

		ns_tree_add(ns);
	}
#else
	ns_tree_add(&init_mnt_ns);
#endif
}

static void __init init_mount_tree(void)
{
	ns_init_mount_tree();
}

#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
__unsafe static __always_inline void __ksc_ns_failfs_init(void)
{
	failfs_init();
}
#pragma clang diagnostic pop
#endif

void __init mnt_init(void)
{
	int err;

#ifdef __SAFE_C__
	INIT_DELAYED_WORK(&delayed_mntput_work, delayed_mntput);
	ns_init_mnt_globals();
	mount_hashtable = ns_alloc_mount_hash("Mount-cache", mhash_entries,
					      &m_hash_shift, &m_hash_mask);
	mountpoint_hashtable = ns_alloc_mount_hash("Mountpoint-cache", mphash_entries,
						   &mp_hash_shift, &mp_hash_mask);
#else
	mnt_cache = kmem_cache_create("mnt_cache", sizeof(struct mount),
			0, SLAB_HWCACHE_ALIGN|SLAB_PANIC|SLAB_ACCOUNT, NULL);

	mount_hashtable = alloc_large_system_hash("Mount-cache",
				sizeof(struct hlist_head),
				mhash_entries, 19,
				HASH_ZERO,
				&m_hash_shift, &m_hash_mask, 0, 0);
	mountpoint_hashtable = alloc_large_system_hash("Mountpoint-cache",
				sizeof(struct hlist_head),
				mphash_entries, 19,
				HASH_ZERO,
				&mp_hash_shift, &mp_hash_mask, 0, 0);
#endif

	kernfs_init();

	err = sysfs_init();
	if (err)
		printk(KERN_WARNING "%s: sysfs_init error: %d\n",
			(const char *__null_terminated)__func__, err);
#ifdef __SAFE_C__
	ns_init_fs_kobj();
#else
	fs_kobj = kobject_create_and_add("fs", NULL);
#endif
	if (!fs_kobj)
		printk(KERN_WARNING "%s: kobj create error\n",
		       (const char *__null_terminated)__func__);
	shmem_init();
	init_rootfs();
	init_mount_tree();
#ifdef __SAFE_C__
	__ksc_ns_failfs_init();
#else
	failfs_init();
#endif
}

void put_mnt_ns(struct mnt_namespace *ns)
{
	if (!ns_ref_put(ns))
		return;
	namespace_lock();
	emptied_ns = ns;
	lock_mount_hash();
	umount_tree(ns_mnt_ns_root(ns), 0);
	unlock_mount_hash();
	namespace_unlock();
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct vfsmount *
ns_kern_mount_sb(struct file_system_type *type)
{
	return vfs_kern_mount(type, SB_KERNMOUNT, type->name, NULL);
}
#endif

struct vfsmount *kern_mount(struct file_system_type *type)
{
	struct vfsmount *mnt;

#ifdef __SAFE_C__
	mnt = ns_kern_mount_sb(type);
#else
	mnt = vfs_kern_mount(type, SB_KERNMOUNT, type->name, NULL);
#endif
	if (!IS_ERR(mnt)) {
		/*
		 * it is a longterm mount, don't release mnt until
		 * we unmount before file sys is unregistered
		 */
		ns_mark_mnt_ns_internal(mnt);
	}
	return mnt;
}
EXPORT_SYMBOL_GPL(kern_mount);

void kern_unmount(struct vfsmount *mnt)
{
	/* release long term mount so mount point can be released */
	if (!IS_ERR(mnt)) {
		mnt_make_shortterm(mnt);
		synchronize_rcu();	/* yecchhh... */
		ns_mntput(mnt);
	}
}
EXPORT_SYMBOL(kern_unmount);

#ifdef __SAFE_C__
void kern_unmount_array(struct vfsmount *_Unchecked *__counted_by_or_null(num) __safec_nullable mnt, unsigned int num)
#else
void kern_unmount_array(struct vfsmount *mnt[], unsigned int num)
#endif
{
	unsigned int i;

	if (mnt) {
		for (i = 0; i < num; i++)
			mnt_make_shortterm(mnt[i]);
	}
	synchronize_rcu_expedited();
	if (mnt) {
		for (i = 0; i < num; i++)
			mntput(mnt[i]);
	}
}
#if defined(__SAFE_C__) && !defined(__DISABLE_EXPORTS) && !defined(__GENKSYMS__) && !defined(CONFIG_GENDWARFKSYMS)
__ADDRESSABLE(kern_unmount_array)
__unsafe asm(__stringify(___EXPORT_SYMBOL(kern_unmount_array, "", "")));
#else
EXPORT_SYMBOL(kern_unmount_array);
#endif

bool our_mnt(struct vfsmount *mnt)
{
	return check_mnt(ns_real_mount(mnt));
}

#ifdef __SAFE_C__
__unsafe static __always_inline bool
ns_is_current_chrooted(const struct path *fs_root)
{
	struct mount *root;
	bool ret;

	read_seqlock_excl(&mount_lock);
	root = topmost_overmount(current->nsproxy->mnt_ns->root);
	ret = fs_root->mnt != &root->mnt || !path_mounted(fs_root);
	read_sequnlock_excl(&mount_lock);
	return ret;
}
#endif

bool current_chrooted(void)
{
	/* Does the current process have a non-standard root */
	struct path fs_root = {};
	bool ret;

	ns_get_current_fs_root(&fs_root);

	/* Find the namespace root */
#ifdef __SAFE_C__
	ret = ns_is_current_chrooted(&fs_root);
#else
	{
		struct mount *root;

		read_seqlock_excl(&mount_lock);
		root = topmost_overmount(current->nsproxy->mnt_ns->root);
		ret = ns_path_mnt(&fs_root) != &root->mnt || !path_mounted(&fs_root);
		read_sequnlock_excl(&mount_lock);
	}
#endif

	path_put(&fs_root);
	return ret;
}

#ifdef __SAFE_C__
__unsafe
#endif
static bool mnt_already_visible(struct mnt_namespace *ns,
				const struct super_block *sb,
				int *new_mnt_flags)
{
	int new_flags = *new_mnt_flags;
	struct mount *mnt;

	/* Don't acquire namespace semaphore without a good reason. */
	if (hlist_empty(&ns->mnt_visible_mounts))
		return false;

	down_read(&namespace_sem);
	hlist_for_each_entry(mnt, &ns->mnt_visible_mounts, mnt_ns_visible) {
		const struct super_block *sb_visible = mnt->mnt.mnt_sb;
		struct mount *child;
		int mnt_flags;

		if (sb_visible->s_type != sb->s_type)
			continue;

		/*
		 * Restricted variants are not compatible with anything, even
		 * other restricted variants.
		 */
		if (sb_visible->s_iflags & SB_I_RESTRICTED_VARIANT)
			continue;

		/* A local view of the mount flags */
		mnt_flags = mnt->mnt.mnt_flags;

		/* Don't miss readonly hidden in the superblock flags */
		if (sb_rdonly(mnt->mnt.mnt_sb))
			mnt_flags |= MNT_LOCK_READONLY;

		/* Verify the mount flags are equal to or more permissive
		 * than the proposed new mount.
		 */
		if ((mnt_flags & MNT_LOCK_READONLY) &&
		    !(new_flags & MNT_READONLY))
			continue;
		if ((mnt_flags & MNT_LOCK_ATIME) &&
		    ((mnt_flags & MNT_ATIME_MASK) != (new_flags & MNT_ATIME_MASK)))
			continue;

		/* This mount is not fully visible if there are any
		 * locked child mounts that cover anything except for
		 * empty directories.
		 */
		list_for_each_entry(child, &mnt->mnt_mounts, mnt_child) {
			struct inode *inode = ns_d_inode_p(child->mnt_mountpoint);
			/* Only worry about locked mounts */
			if (!(child->mnt.mnt_flags & MNT_LOCKED))
				continue;
			/* Is the directory permanently empty? */
			if (!is_empty_dir_inode(inode))
				goto next;
		}
		/* Preserve the locked attributes */
		*new_mnt_flags |= mnt_flags & (MNT_LOCK_READONLY | \
					       MNT_LOCK_ATIME);
		up_read(&namespace_sem);
		return true;
	next:	;
	}
	up_read(&namespace_sem);
	return false;
}

#ifdef __SAFE_C__
__unsafe
#endif
static bool mount_too_revealing(const struct super_block *sb, int *new_mnt_flags)
{
	const unsigned long required_iflags = SB_I_NOEXEC | SB_I_NODEV;
	struct mnt_namespace *ns = current->nsproxy->mnt_ns;
	unsigned long s_iflags;
	bool is_init_ns;

	is_init_ns = (ns->user_ns == &init_user_ns);
	if (is_init_ns)
		return false;

	/* Can this filesystem be too revealing? */
	if (!(sb->s_type->fs_flags & FS_USERNS_MOUNT_RESTRICTED))
		return false;

	s_iflags = sb->s_iflags;
	if ((s_iflags & required_iflags) != required_iflags) {
		WARN_ONCE(1, "Expected s_iflags to contain 0x%lx\n",
			  required_iflags);
		return true;
	}

	/*
	 * Restricted variants don't need an already visible mount because they
	 * don't expose the full filesystem view.
	 */
	if (s_iflags & SB_I_RESTRICTED_VARIANT)
		return false;

	return !mnt_already_visible(ns, sb, new_mnt_flags);
}

bool mnt_may_suid(struct vfsmount *mnt)
{
	/*
	 * Foreign mounts (accessed via fchdir or through /proc
	 * symlinks) are always treated as if they are nosuid.  This
	 * prevents namespaces from trusting potentially unsafe
	 * suid/sgid bits, file caps, or security labels that originate
	 * in other namespaces.
	 */
	return !(mnt->mnt_flags & MNT_NOSUID) && check_mnt(ns_real_mount(mnt)) &&
	       current_in_userns(ns_sb_user_ns(ns_mnt_sb(mnt)));
}

#ifdef __SAFE_C__
__unsafe
#endif
static struct ns_common *mntns_get(struct task_struct *task)
{
	struct ns_common *__safec_nullable ns = NULL;
	struct nsproxy *nsproxy;

	task_lock(task);
	nsproxy = task->nsproxy;
	if (nsproxy) {
		ns = &nsproxy->mnt_ns->ns;
		get_mnt_ns(to_mnt_ns(ns));
	}
	task_unlock(task);

#ifdef __SAFE_C__
	if (!ns)
		return 0;
#endif
	return ns;
}

static void mntns_put(struct ns_common *ns)
{
	put_mnt_ns(to_mnt_ns(ns));
}

#ifdef __SAFE_C__
__unsafe
#endif
static int mntns_install(struct nsset *nsset, struct ns_common *ns)
{
	struct nsproxy *nsproxy = nsset->nsproxy;
	struct fs_struct *fs = nsset->fs;
	struct mnt_namespace *mnt_ns = to_mnt_ns(ns), *old_mnt_ns;
	struct user_namespace *user_ns = nsset->cred->user_ns;
	struct path root;
	int err;

	if (!ns_capable(mnt_ns->user_ns, CAP_SYS_ADMIN) ||
	    !ns_capable(user_ns, CAP_SYS_CHROOT) ||
	    !ns_capable(user_ns, CAP_SYS_ADMIN))
		return -EPERM;

	if (is_anon_ns(mnt_ns))
		return -EINVAL;

	if (current->fs->users != 1)
		return -EINVAL;

	get_mnt_ns(mnt_ns);
	old_mnt_ns = nsproxy->mnt_ns;
	nsproxy->mnt_ns = mnt_ns;

	/* Find the root */
	err = vfs_path_lookup(mnt_ns->root->mnt.mnt_root, &mnt_ns->root->mnt,
				"/", LOOKUP_DOWN, &root);
	if (err) {
		/* revert to old namespace */
		nsproxy->mnt_ns = old_mnt_ns;
		put_mnt_ns(mnt_ns);
		return err;
	}

	put_mnt_ns(old_mnt_ns);

	/* Update the pwd and root */
	set_fs_pwd(fs, &root);
	set_fs_root(fs, &root);

	path_put(&root);
	return 0;
}

static struct user_namespace *mntns_owner(struct ns_common *ns)
{
	__unsafe { return to_mnt_ns(ns)->user_ns; }
}

const struct proc_ns_operations mntns_operations = {
	.name		= "mnt",
	.get		= mntns_get,
	.put		= mntns_put,
	.install	= mntns_install,
	.owner		= mntns_owner,
};

#ifdef CONFIG_SYSCTL
#ifdef __SAFE_C__
__unsafe static int ns_sysctl_one = 1;
#define NS_SYSCTL_ONE	(&ns_sysctl_one)
#else
#define NS_SYSCTL_ONE	SYSCTL_ONE
#endif
static const struct ctl_table fs_namespace_sysctls[] = {
	{
		.procname	= "mount-max",
		.data		= &sysctl_mount_max,
		.maxlen		= sizeof(unsigned int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= NS_SYSCTL_ONE,
	},
};

static int __init init_fs_namespace_sysctls(void)
{
	register_sysctl_init("fs", fs_namespace_sysctls);
	return 0;
}
fs_initcall(init_fs_namespace_sysctls);

#endif /* CONFIG_SYSCTL */

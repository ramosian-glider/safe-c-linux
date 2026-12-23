// SPDX-License-Identifier: GPL-2.0-only
#include <linux/export.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/fs.h>
#include <linux/path.h>
#include <linux/slab.h>
#include <linux/fs_struct.h>
#include <linux/init_task.h>
#include "internal.h"
#include "mount.h"

#ifdef __SAFE_C__
__unsafe static __always_inline struct fs_struct *__safec_nullable
fs_cache_alloc_for(const struct fs_struct *ctx)
{
	(void)ctx;
	return kmem_cache_alloc(fs_cachep, GFP_KERNEL);
}

__unsafe static __always_inline struct fs_struct *__safec_nullable
fs_cache_alloc(void)
{
	return kmem_cache_alloc(fs_cachep, GFP_KERNEL);
}

__unsafe static __always_inline void fs_cache_free(struct fs_struct *fs)
{
	kmem_cache_free(fs_cachep, fs);
}

__unsafe static __always_inline void
fs_exchange_path(struct fs_struct *fs, const struct path *path, bool is_pwd)
{
	struct path old;

	write_seqlock(&fs->seq);
	if (is_pwd) {
		old = fs->pwd;
		fs->pwd = *path;
	} else {
		old = fs->root;
		fs->root = *path;
	}
	write_sequnlock(&fs->seq);
	if (old.dentry)
		path_put(&old);
}

__unsafe static __always_inline int
fs_do_replace_path(struct path *p, const struct path *old, const struct path *new)
{
	if (likely(p->dentry != old->dentry || p->mnt != old->mnt))
		return 0;
	*p = *new;
	return 1;
}

static __always_inline void
fs_copy_paths_locked(struct fs_struct *dst, struct fs_struct *src)
{
	read_seqlock_excl(&src->seq);
	dst->root = src->root;
	path_get(&dst->root);
	dst->pwd = src->pwd;
	path_get(&dst->pwd);
	read_sequnlock_excl(&src->seq);
}
#else
#define fs_cache_alloc() kmem_cache_alloc(fs_cachep, GFP_KERNEL)
#define fs_cache_free(fs) kmem_cache_free(fs_cachep, (fs))
#define fs_do_replace_path(p, old, new) replace_path((p), (old), (new))
#endif

/*
 * Replace the fs->{rootmnt,root} with {mnt,dentry}. Put the old values.
 * It can block.
 */
void set_fs_root(struct fs_struct *fs, const struct path *path)
{
	path_get(path);
#ifdef __SAFE_C__
	fs_exchange_path(fs, path, false);
#else
	{
		struct path old_root;

		write_seqlock(&fs->seq);
		old_root = fs->root;
		fs->root = *path;
		write_sequnlock(&fs->seq);
		if (old_root.dentry)
			path_put(&old_root);
	}
#endif
}

/*
 * Replace the fs->{pwdmnt,pwd} with {mnt,dentry}. Put the old values.
 * It can block.
 */
void set_fs_pwd(struct fs_struct *fs, const struct path *path)
{
	path_get(path);
#ifdef __SAFE_C__
	fs_exchange_path(fs, path, true);
#else
	{
		struct path old_pwd;

		write_seqlock(&fs->seq);
		old_pwd = fs->pwd;
		fs->pwd = *path;
		write_sequnlock(&fs->seq);

		if (old_pwd.dentry)
			path_put(&old_pwd);
	}
#endif
}

static inline int replace_path(struct path *p, const struct path *old, const struct path *new)
{
#ifdef __SAFE_C__
	return fs_do_replace_path(p, old, new);
#else
	if (likely(p->dentry != old->dentry || p->mnt != old->mnt))
		return 0;
	*p = *new;
	return 1;
#endif
}

__unsafe static int fs_chroot_walk_refs(const struct path *old_root,
					const struct path *new_root)
{
	struct task_struct *g, *p;
	struct fs_struct *fs;
	int count = 0;

	read_lock(&tasklist_lock);
	for_each_process_thread(g, p) {
		if (p->flags & (PF_KTHREAD | PF_EXITING | PF_DUMPCORE))
			continue;

		task_lock(p);
		fs = p->real_fs;
		if (fs) {
			int hits = 0;
			write_seqlock(&fs->seq);
			hits += replace_path(&fs->root, old_root, new_root);
			hits += replace_path(&fs->pwd, old_root, new_root);
			while (hits--) {
				count++;
				path_get(new_root);
			}
			write_sequnlock(&fs->seq);
		}
		task_unlock(p);
	}
	read_unlock(&tasklist_lock);
	return count;
}

void chroot_fs_refs(const struct path *old_root, const struct path *new_root)
{
	int count = fs_chroot_walk_refs(old_root, new_root);

	while (count--)
		path_put(old_root);
}

void free_fs_struct(struct fs_struct *fs)
{
	path_put(&fs->root);
	path_put(&fs->pwd);
	fs_cache_free(fs);
}

__unsafe static __always_inline struct fs_struct *__safec_nullable
fs_detach_task_fs(struct task_struct *tsk)
{
	struct fs_struct *fs = tsk->real_fs;

	if (fs) {
		int kill;

		task_lock(tsk);
		read_seqlock_excl(&fs->seq);
		tsk->real_fs = NULL;
		tsk->fs = NULL;
		kill = !--fs->users;
		read_sequnlock_excl(&fs->seq);
		task_unlock(tsk);
		if (kill)
			return fs;
	}
	return NULL;
}

void exit_fs(struct task_struct *tsk)
{
	struct fs_struct *fs = fs_detach_task_fs(tsk);

	if (fs)
		free_fs_struct(fs);
}

__unsafe static __always_inline struct fs_struct *__safec_nullable
fs_copy_struct_impl(struct fs_struct *old)
{
#ifdef __SAFE_C__
	struct fs_struct *__single __safec_nullable fs = fs_cache_alloc_for(old);
#else
	struct fs_struct *fs = fs_cache_alloc();
#endif
	/* We don't need to lock fs - think why ;-) */
	if (fs) {
		fs->users = 1;
		fs->in_exec = 0;
		seqlock_init(&fs->seq);
		fs->umask = old->umask;

#ifdef __SAFE_C__
		fs_copy_paths_locked(fs, old);
#else
		read_seqlock_excl(&old->seq);
		fs->root = old->root;
		path_get(&fs->root);
		fs->pwd = old->pwd;
		path_get(&fs->pwd);
		read_sequnlock_excl(&old->seq);
#endif
	}
	return fs;
}

struct fs_struct *copy_fs_struct(struct fs_struct *old)
{
	__unsafe { return fs_copy_struct_impl(old); }
}

__unsafe static __always_inline struct fs_struct *__safec_nullable
fs_do_unshare_current(int *errp)
{
	struct fs_struct *fs = current->real_fs;
	struct fs_struct *new_fs = copy_fs_struct(fs);
	int kill;

	if (!new_fs) {
		*errp = -ENOMEM;
		return NULL;
	}

	task_lock(current);
	read_seqlock_excl(&fs->seq);
	VFS_WARN_ON_ONCE(fs != current->fs);
	kill = !--fs->users;
	current->fs = new_fs;
	current->real_fs = new_fs;
	read_sequnlock_excl(&fs->seq);
	task_unlock(current);

	*errp = 0;
	return kill ? fs : NULL;
}

int unshare_fs_struct(void)
{
	struct fs_struct *fs;
	int err;

	fs = fs_do_unshare_current(&err);
	if (err)
		return err;
	if (fs)
		free_fs_struct(fs);

	return 0;
}
EXPORT_SYMBOL_GPL(unshare_fs_struct);

/*
 * PID 1 may choose to stop sharing fs_struct state with us.
 * Either via unshare(CLONE_FS) or unshare(CLONE_NEWNS). Of
 * course, PID 1 could have chosen to create arbitrary process
 * trees that all share fs_struct state via CLONE_FS. This is a
 * strong statement: We only care about PID 1 aka the thread-group
 * leader so subthread's fs_struct state doesn't matter.
 *
 * PID 1 unsharing fs_struct state is a bug. PID 1 relies on
 * various kthreads to be able to perform work based on its
 * fs_struct state. Breaking that contract sucks for both sides.
 * So just don't bother with extra work for this. No sane init
 * system should ever do this.
 *
 * On older kernels if PID 1 unshared its filesystem state with us the
 * kernel simply used the stale fs_struct state implicitly pinning
 * anything that PID 1 had last used. Even if PID 1 might've moved on to
 * some completely different fs_struct state and might've even unmounted
 * the old root.
 *
 * This has hilarious consequences: Think continuing to dump coredump
 * state into an implicitly pinned directory somewhere. Calling random
 * binaries in the old rootfs via usermodehelpers.
 *
 * Be aggressive about this: We simply reject operating on stale
 * fs_struct state by reverting to nullfs. Every kworker that does
 * lookups after this point will fail. Every usermodehelper call will
 * fail. Tough luck but let's be kind and emit a warning to userspace.
 */
#ifdef __SAFE_C__
struct safec_userspace_init_fs_box {
	struct fs_struct *_Unchecked __safec_nullable ptr;
};
__unsafe struct safec_userspace_init_fs_box __safec_userspace_init_fs_box __ro_after_init;
__unsafe __asm__(".globl userspace_init_fs\n\t.set userspace_init_fs, __safec_userspace_init_fs_box");
__ADDRESSABLE(__safec_userspace_init_fs_box)
__unsafe asm(__stringify(___EXPORT_SYMBOL(userspace_init_fs, "GPL", "")));

__unsafe static __always_inline struct fs_struct *__safec_nullable
fs_get_userspace_init_fs(void)
{
	return __unsafe_forge_single(struct fs_struct *__safec_nullable,
				     __safec_userspace_init_fs_box.ptr);
}

__unsafe static __always_inline void
fs_set_userspace_init_fs(struct fs_struct *__safec_nullable fs)
{
	__safec_userspace_init_fs_box.ptr =
		__unsafe_forge_single(struct fs_struct *_Unchecked __safec_nullable, fs);
}
#else
struct fs_struct *__safec_nullable userspace_init_fs __ro_after_init;
EXPORT_SYMBOL_GPL(userspace_init_fs);
#define fs_get_userspace_init_fs() userspace_init_fs
#define fs_set_userspace_init_fs(fs) (userspace_init_fs = (fs))
#endif

__unsafe static inline void validate_fs_switch(struct fs_struct *old_fs)
{
	struct fs_struct *__safec_nullable u_fs;

	might_sleep();

	if (likely(current->pid != 1))
		return;
	u_fs = fs_get_userspace_init_fs();
	/* @old_fs may be dangling but for comparison it's fine */
	if (!u_fs || old_fs != u_fs)
		return;
	pr_warn("VFS: Pid 1 stopped sharing filesystem state\n");
	set_fs_root(u_fs, &init_fs.root);
	set_fs_pwd(u_fs, &init_fs.root);
}

__unsafe static __always_inline struct fs_struct *__safec_nullable
fs_do_switch_fs_struct(struct fs_struct *new_fs)
{
	struct fs_struct *fs;

	task_lock(current);
	fs = current->fs;
	VFS_WARN_ON_ONCE(fs != current->real_fs);
	read_seqlock_excl(&fs->seq);
	current->fs = new_fs;
	current->real_fs = new_fs;
	if (--fs->users)
		new_fs = NULL;
	else
		new_fs = fs;
	read_sequnlock_excl(&fs->seq);
	task_unlock(current);

	validate_fs_switch(fs);
	return new_fs;
}

struct fs_struct *switch_fs_struct(struct fs_struct *new_fs)
{
#ifdef __SAFE_C__
	struct fs_struct *__single __safec_nullable ret;
#else
	struct fs_struct *ret;
#endif

	ret = fs_do_switch_fs_struct(new_fs);
	__unsafe { return ret; }
}

/* to be mentioned only in INIT_TASK */
struct fs_struct init_fs = {
	.users		= 1,
	.seq		= __SEQLOCK_UNLOCKED(init_fs.seq),
	.umask		= 0022,
};

__unsafe static __always_inline void fs_do_init_userspace_fs(void)
{
	struct mount *m;
	struct path root;

	/* Move PID 1 from nullfs into the initramfs. */
	m = topmost_overmount(current->nsproxy->mnt_ns->root);
	root.mnt = &m->mnt;
	root.dentry = root.mnt->mnt_root;

	VFS_WARN_ON_ONCE(current->pid != 1);

	set_fs_root(current->fs, &root);
	set_fs_pwd(current->fs, &root);

	/* Hold a reference for the global pointer. */
	read_seqlock_excl(&current->fs->seq);
	current->fs->users++;
	read_sequnlock_excl(&current->fs->seq);

	fs_set_userspace_init_fs(current->fs);
}

void __init init_userspace_fs(void)
{
	fs_do_init_userspace_fs();
}

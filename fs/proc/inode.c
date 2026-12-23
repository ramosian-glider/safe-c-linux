// SPDX-License-Identifier: GPL-2.0
/*
 *  linux/fs/proc/inode.c
 *
 *  Copyright (C) 1991, 1992  Linus Torvalds
 */

#include <linux/cache.h>
#include <linux/time.h>
#include <linux/proc_fs.h>
#include <linux/kernel.h>
#include <linux/pid_namespace.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/stat.h>
#include <linux/completion.h>
#include <linux/poll.h>
#include <linux/printk.h>
#include <linux/file.h>
#include <linux/limits.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/sysctl.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/mount.h>
#include <linux/bug.h>

#include "internal.h"

#ifdef __SAFE_C__
struct __proc_kmem_cache_box {
	struct kmem_cache *_Unchecked __safec_nullable ptr;
};
__unsafe static struct __proc_kmem_cache_box __proc_inode_cachep_box __ro_after_init;
__unsafe static struct __proc_kmem_cache_box __pde_opener_cache_box __ro_after_init;
#define proc_inode_cachep (__proc_inode_cachep_box.ptr)
#define pde_opener_cache (__pde_opener_cache_box.ptr)
#else
static struct kmem_cache *proc_inode_cachep __ro_after_init;
static struct kmem_cache *pde_opener_cache __ro_after_init;
#endif

__unsafe static inline const struct proc_ops *pde_proc_ops(const struct proc_dir_entry *pde)
{
	return pde->proc_ops;
}

__unsafe static __always_inline struct proc_inode *proc_i(const struct inode *inode)
{
	return PROC_I(inode);
}

__unsafe static __always_inline struct proc_dir_entry *proc_pde(const struct inode *inode)
{
	return PDE(inode);
}

__unsafe static __always_inline void proc_evict_pid_sysctl(struct inode *inode,
							   struct proc_inode *ei)
{
	struct ctl_table_header *head;

	if (ei->pid)
		proc_pid_evict_inode(ei);
	head = ei->sysctl;
	if (head) {
		WRITE_ONCE(ei->sysctl, NULL);
		proc_sys_evict_inode(inode, head);
	}
}

__unsafe static __always_inline struct super_block *proc_inode_sb(const struct inode *inode)
{
	return inode->i_sb;
}

__unsafe static __always_inline void proc_seq_print_gid(struct seq_file *seq, kuid_t uid, kgid_t gid)
{
	(void)uid;
	if (!gid_eq(gid, GLOBAL_ROOT_GID))
		seq_printf(seq, ",gid=%u",
			   from_kgid_munged(&init_user_ns, gid));
}

__unsafe static __always_inline bool proc_pde_is_permanent(const struct proc_dir_entry *pde)
{
	return pde_is_permanent(pde);
}

__unsafe static __always_inline bool proc_pde_has_lseek(const struct proc_dir_entry *pde)
{
	return pde_has_proc_lseek(pde);
}

__unsafe static __always_inline struct proc_dir_entry *proc_file_pde(const struct file *file)
{
	return PDE(file_inode(file));
}

__unsafe static __always_inline struct proc_dir_entry *proc_iocb_pde(const struct kiocb *iocb)
{
	return PDE(file_inode(iocb->ki_filp));
}

__unsafe static __always_inline void proc_clear_sysctl(struct proc_inode *ei)
{
	WRITE_ONCE(ei->sysctl, NULL);
}

static __always_inline struct proc_fs_info *proc_dentry_sb_info(const struct dentry *root)
{
	__unsafe { return proc_sb_info(root->d_sb); }
}

static __always_inline struct file *proc_pdeo_file(const struct pde_opener *pdeo)
{
	__unsafe { return pdeo->file; }
}

__unsafe static __always_inline struct inode *proc_file_inode(const struct file *file)
{
	return file_inode(file);
}

__unsafe static __always_inline struct pde_opener *_Owned __safec_nullable
proc_pdeo_alloc(void)
{
	return kmem_cache_alloc(pde_opener_cache, GFP_KERNEL);
}

__unsafe static __always_inline void proc_pdeo_free(struct pde_opener *_Owned pdeo)
{
	kfree(pdeo);
}

__unsafe static __always_inline void
proc_pdeo_attach(struct proc_dir_entry *pde, struct pde_opener *_Owned pdeo,
		 struct file *file)
{
	pdeo->file = file;
	pdeo->closing = false;
	pdeo->c = NULL;
	spin_lock(&pde->pde_unload_lock);
	list_add(&pdeo->lh, &pde->pde_openers);
	spin_unlock(&pde->pde_unload_lock);
}

__unsafe static __always_inline void proc_pdeo_free_borrow(struct pde_opener *pdeo)
{
	kfree(pdeo);
}

static __always_inline bool
proc_sb_changed_and_get(struct super_block *sb,
			struct super_block *_Unchecked __safec_nullable old_sb)
{
	__unsafe {
		if (sb == old_sb)
			return false;
	}
	return !atomic_inc_not_zero(&sb->s_active);
}

static __always_inline struct super_block *_Unchecked __safec_nullable
proc_sb_swap_put(struct super_block *_Unchecked __safec_nullable old_sb,
		 struct super_block *sb)
{
	__unsafe {
		if (sb != old_sb) {
			if (old_sb)
				deactivate_super(old_sb);
			return sb;
		}
	}
	return old_sb;
}

static __always_inline void
proc_deactivate_super_u(struct super_block *_Unchecked __safec_nullable sb)
{
	__unsafe {
		if (sb)
			deactivate_super(sb);
	}
}

__unsafe static __always_inline struct super_block *
proc_ei_sb(struct proc_inode *ei)
{
	return ei->vfs_inode.i_sb;
}

static __always_inline struct inode *__safec_nullable
proc_ei_igrab(struct proc_inode *ei)
{
	return igrab(&ei->vfs_inode);
}

__unsafe static __always_inline struct proc_inode *__safec_nullable
proc_pop_sibling_inode(struct hlist_head *inodes, spinlock_t *lock)
{
	struct hlist_node *node = hlist_first_rcu(inodes);
	struct proc_inode *ei;

	if (!node)
		return NULL;
	ei = hlist_entry(node, struct proc_inode, sibling_inodes);
	spin_lock(lock);
	hlist_del_init_rcu(&ei->sibling_inodes);
	spin_unlock(lock);
	return ei;
}

/* proc_setup_inode_ops defined right above proc_get_inode */

__unsafe static __always_inline void
__safec_proc_evict_inode(struct inode *inode)
{
	struct proc_inode *ei = proc_i(inode);

	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	proc_evict_pid_sysctl(inode, ei);
}

static void proc_evict_inode(struct inode *inode)
{
	__safec_proc_evict_inode(inode);
}

__unsafe static struct inode *__safec_nullable proc_alloc_inode(struct super_block *sb)
{
	struct proc_inode *__single __safec_nullable ei;

	ei = alloc_inode_sb(sb, proc_inode_cachep, GFP_KERNEL);
	if (!ei)
		return NULL;
	ei->pid = NULL;
	ei->fd = 0;
	ei->op.proc_get_link = NULL;
	ei->pde = NULL;
	ei->sysctl = NULL;
	ei->sysctl_entry = NULL;
	INIT_HLIST_NODE(&ei->sibling_inodes);
	ei->ns_ops = NULL;
	return &ei->vfs_inode;
}

__unsafe static void proc_free_inode(struct inode *inode)
{
	struct proc_inode *ei = PROC_I(inode);

	if (ei->pid)
		put_pid(ei->pid);
	/* Let go of any associated proc directory entry */
	if (ei->pde)
		pde_put(ei->pde);
	kmem_cache_free(proc_inode_cachep, ei);
}

__unsafe static void init_once(void *foo)
{
	struct proc_inode *ei = (struct proc_inode *)foo;

	inode_init_once(&ei->vfs_inode);
}

void __init proc_init_kmemcache(void)
{
	__unsafe {
		proc_inode_cachep = kmem_cache_create("proc_inode_cache",
						     sizeof(struct proc_inode),
						     0, (SLAB_RECLAIM_ACCOUNT|
							SLAB_ACCOUNT|
							SLAB_PANIC),
						     init_once);
		pde_opener_cache =
			kmem_cache_create("pde_opener", sizeof(struct pde_opener), 0,
					  SLAB_ACCOUNT|SLAB_PANIC, NULL);
		proc_dir_entry_cache = kmem_cache_create_usercopy(
			"proc_dir_entry", SIZEOF_PDE, 0, SLAB_PANIC,
			offsetof(struct proc_dir_entry, inline_name),
			SIZEOF_PDE_INLINE_NAME, NULL);
	}
	BUILD_BUG_ON(sizeof(struct proc_dir_entry) >= SIZEOF_PDE);
}

__unsafe static __always_inline struct inode *__safec_nullable
proc_ei_igrab_swap_sb(struct proc_inode *ei,
		      struct super_block *_Unchecked __safec_nullable *old_sb)
{
	struct super_block *sb = proc_ei_sb(ei);
	struct inode *__safec_nullable inode = proc_ei_igrab(ei);

	rcu_read_unlock();
	*old_sb = proc_sb_swap_put(*old_sb, sb);
	return inode;
}

void proc_invalidate_siblings_dcache(struct hlist_head *inodes, spinlock_t *lock)
{
	struct super_block *__single _Unchecked __safec_nullable old_sb = NULL;
	struct proc_inode *ei;

	rcu_read_lock();
	while ((ei = proc_pop_sibling_inode(inodes, lock))) {
		struct super_block *sb = proc_ei_sb(ei);
		struct inode *__safec_nullable inode;

		if (proc_sb_changed_and_get(sb, old_sb))
			continue;
		inode = proc_ei_igrab_swap_sb(ei, &old_sb);
		if (unlikely(!inode)) {
			rcu_read_lock();
			continue;
		}

		if (S_ISDIR(inode->i_mode)) {
			struct dentry *dir = d_find_any_alias(inode);
			if (dir) {
				d_invalidate(dir);
				dput(dir);
			}
		} else {
			struct dentry *dentry;
			while ((dentry = d_find_alias(inode))) {
				d_invalidate(dentry);
				dput(dentry);
			}
		}
		iput(inode);

		rcu_read_lock();
	}
	rcu_read_unlock();
	proc_deactivate_super_u(old_sb);
}

static inline const char *_Static hidepid2str(enum proc_hidepid v)
{
	switch (v) {
		case HIDEPID_OFF: return "off";
		case HIDEPID_NO_ACCESS: return "noaccess";
		case HIDEPID_INVISIBLE: return "invisible";
		case HIDEPID_NOT_PTRACEABLE: return "ptraceable";
	}
	WARN_ONCE(1, "bad hide_pid value: %d\n", v);
	return "unknown";
}

__unsafe static __always_inline void
proc_seq_print_hidepid(struct seq_file *seq, enum proc_hidepid hide_pid)
{
	seq_printf(seq, ",hidepid=%s", hidepid2str(hide_pid));
}

static int proc_show_options(struct seq_file *seq, struct dentry *root)
{
	struct proc_fs_info *fs_info = proc_dentry_sb_info(root);

	proc_seq_print_gid(seq, GLOBAL_ROOT_UID, fs_info->pid_gid);
	if (fs_info->hide_pid != HIDEPID_OFF)
		proc_seq_print_hidepid(seq, fs_info->hide_pid);
	if (fs_info->pidonly != PROC_PIDONLY_OFF)
		seq_printf(seq, ",subset=pid");

	return 0;
}

const struct super_operations proc_sops = {
	.alloc_inode	= proc_alloc_inode,
	.free_inode	= proc_free_inode,
	.drop_inode	= inode_just_drop,
	.evict_inode	= proc_evict_inode,
	.statfs		= simple_statfs,
	.show_options	= proc_show_options,
};

enum {BIAS = -1U<<31};

static inline int use_pde(struct proc_dir_entry *pde)
{
	return likely(atomic_inc_unless_negative(&pde->in_use));
}

static void unuse_pde(struct proc_dir_entry *pde)
{
	if (unlikely(atomic_dec_return(&pde->in_use) == BIAS)) {
		__unsafe {
			struct completion *__safec_nullable c = pde->pde_unload_completion;

			if (c)
				complete(c);
		}
	}
}

/*
 * At most 2 contexts can enter this function: the one doing the last
 * close on the descriptor and whoever is deleting PDE itself.
 *
 * First to enter calls ->proc_release hook and signals its completion
 * to the second one which waits and then does nothing.
 *
 * PDE is locked on entry, unlocked on exit.
 */
__unsafe static __always_inline void
proc_call_release(const struct proc_dir_entry *pde, struct file *file)
{
	const auto release = pde_proc_ops(pde)->proc_release;

	if (release)
		release(proc_file_inode(file), file);
}

static void close_pdeo(struct proc_dir_entry *pde, struct pde_opener *pdeo)
	__releases(&pde->pde_unload_lock)
{
	/*
	 * close() (proc_reg_release()) can't delete an entry and proceed:
	 * ->release hook needs to be available at the right moment.
	 *
	 * rmmod (remove_proc_entry() et al) can't delete an entry and proceed:
	 * "struct file" needs to be available at the right moment.
	 */
	if (pdeo->closing) {
		/* somebody else is doing that, just wait */
		DECLARE_COMPLETION_ONSTACK(c);
		__unsafe { pdeo->c = &c; }
		spin_unlock(&pde->pde_unload_lock);
		wait_for_completion(&c);
	} else {
		struct file *file;
		struct completion *__safec_nullable c;

		pdeo->closing = true;
		spin_unlock(&pde->pde_unload_lock);

		file = proc_pdeo_file(pdeo);
		proc_call_release(pde, file);

		spin_lock(&pde->pde_unload_lock);
		/* Strictly after ->proc_release, see above. */
		list_del(&pdeo->lh);
		__unsafe { c = pdeo->c; }
		spin_unlock(&pde->pde_unload_lock);
		if (unlikely(c))
			complete(c);
		proc_pdeo_free_borrow(pdeo);
	}
}

__unsafe static __always_inline void proc_rundown_openers(struct proc_dir_entry *de)
{
	while (!list_empty(&de->pde_openers)) {
		struct pde_opener *pdeo =
			list_first_entry(&de->pde_openers, struct pde_opener, lh);

		close_pdeo(de, pdeo);
		spin_lock(&de->pde_unload_lock);
	}
}

void proc_entry_rundown(struct proc_dir_entry *de)
{
	DECLARE_COMPLETION_ONSTACK(c);
	/* Wait until all existing callers into module are done. */
	__unsafe { de->pde_unload_completion = &c; }
	if (atomic_add_return(BIAS, &de->in_use) != BIAS)
		wait_for_completion(&c);

	/* ->pde_openers list can't grow from now on. */

	spin_lock(&de->pde_unload_lock);
	proc_rundown_openers(de);
	spin_unlock(&de->pde_unload_lock);
}

static loff_t proc_reg_llseek(struct file *file, loff_t offset, int whence)
{
	struct proc_dir_entry *pde = proc_file_pde(file);
	loff_t rv = -EINVAL;

	if (proc_pde_is_permanent(pde)) {
		const auto lseek = pde_proc_ops(pde)->proc_lseek;

		if (lseek)
			return lseek(file, offset, whence);
		return rv;
	} else if (use_pde(pde)) {
		const auto lseek = pde_proc_ops(pde)->proc_lseek;

		if (lseek)
			rv = lseek(file, offset, whence);
		unuse_pde(proc_file_pde(file));
	}
	return rv;
}

static ssize_t proc_reg_read_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	struct proc_dir_entry *pde = proc_iocb_pde(iocb);
	ssize_t ret = -EIO;

	if (proc_pde_is_permanent(pde)) {
		const auto read_iter = pde_proc_ops(pde)->proc_read_iter;

		if (read_iter)
			return read_iter(iocb, iter);
		return ret;
	}

	if (!use_pde(pde))
		return -EIO;
	{
		const auto read_iter = pde_proc_ops(pde)->proc_read_iter;

		if (read_iter)
			ret = read_iter(iocb, iter);
	}
	unuse_pde(proc_iocb_pde(iocb));
	return ret;
}

static ssize_t pde_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	const auto read = pde_proc_ops(proc_file_pde(file))->proc_read;
	if (read)
		return read(file, buf, count, ppos);
	return -EIO;
}

static ssize_t proc_reg_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	struct proc_dir_entry *pde = proc_file_pde(file);
	ssize_t rv = -EIO;

	if (proc_pde_is_permanent(pde)) {
		return pde_read(file, buf, count, ppos);
	} else if (use_pde(pde)) {
		rv = pde_read(file, buf, count, ppos);
		unuse_pde(proc_file_pde(file));
	}
	return rv;
}

static ssize_t pde_write(struct file *file, const char __user *buf, size_t count, loff_t *ppos)
{
	const auto write = pde_proc_ops(proc_file_pde(file))->proc_write;
	if (write)
		return write(file, buf, count, ppos);
	return -EIO;
}

static ssize_t proc_reg_write(struct file *file, const char __user *buf, size_t count, loff_t *ppos)
{
	struct proc_dir_entry *pde = proc_file_pde(file);
	ssize_t rv = -EIO;

	if (proc_pde_is_permanent(pde)) {
		return pde_write(file, buf, count, ppos);
	} else if (use_pde(pde)) {
		rv = pde_write(file, buf, count, ppos);
		unuse_pde(proc_file_pde(file));
	}
	return rv;
}

static __poll_t pde_poll(struct file *file, struct poll_table_struct *pts)
{
	const auto poll = pde_proc_ops(proc_file_pde(file))->proc_poll;
	if (poll)
		return poll(file, pts);
	return DEFAULT_POLLMASK;
}

static __poll_t proc_reg_poll(struct file *file, struct poll_table_struct *pts)
{
	struct proc_dir_entry *pde = proc_file_pde(file);
	__poll_t rv = DEFAULT_POLLMASK;

	if (proc_pde_is_permanent(pde)) {
		return pde_poll(file, pts);
	} else if (use_pde(pde)) {
		rv = pde_poll(file, pts);
		unuse_pde(proc_file_pde(file));
	}
	return rv;
}

static long pde_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	const auto ioctl = pde_proc_ops(proc_file_pde(file))->proc_ioctl;
	if (ioctl)
		return ioctl(file, cmd, arg);
	return -ENOTTY;
}

static long proc_reg_unlocked_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct proc_dir_entry *pde = proc_file_pde(file);
	long rv = -ENOTTY;

	if (proc_pde_is_permanent(pde)) {
		return pde_ioctl(file, cmd, arg);
	} else if (use_pde(pde)) {
		rv = pde_ioctl(file, cmd, arg);
		unuse_pde(proc_file_pde(file));
	}
	return rv;
}

#ifdef CONFIG_COMPAT
static long pde_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	const auto compat_ioctl = pde_proc_ops(proc_file_pde(file))->proc_compat_ioctl;
	if (compat_ioctl)
		return compat_ioctl(file, cmd, arg);
	return -ENOTTY;
}

static long proc_reg_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct proc_dir_entry *pde = proc_file_pde(file);
	long rv = -ENOTTY;
	if (proc_pde_is_permanent(pde)) {
		return pde_compat_ioctl(file, cmd, arg);
	} else if (use_pde(pde)) {
		rv = pde_compat_ioctl(file, cmd, arg);
		unuse_pde(pde);
	}
	return rv;
}
#endif

static int pde_mmap(struct file *file, struct vm_area_struct *vma)
{
	const auto mmap = pde_proc_ops(proc_file_pde(file))->proc_mmap;
	if (mmap)
		return mmap(file, vma);
	return -EIO;
}

static int proc_reg_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct proc_dir_entry *pde = proc_file_pde(file);
	int rv = -EIO;

	if (proc_pde_is_permanent(pde)) {
		return pde_mmap(file, vma);
	} else if (use_pde(pde)) {
		rv = pde_mmap(file, vma);
		unuse_pde(proc_file_pde(file));
	}
	return rv;
}

static unsigned long
pde_get_unmapped_area(struct file *file, unsigned long orig_addr,
			   unsigned long len, unsigned long pgoff,
			   unsigned long flags)
{
	const auto get_area = pde_proc_ops(proc_file_pde(file))->proc_get_unmapped_area;

	if (get_area)
		return get_area(file, orig_addr, len, pgoff, flags);

#ifdef CONFIG_MMU
	return mm_get_unmapped_area(file, orig_addr, len, pgoff, flags);
#endif

	return orig_addr;
}

static unsigned long
proc_reg_get_unmapped_area(struct file *file, unsigned long orig_addr,
			   unsigned long len, unsigned long pgoff,
			   unsigned long flags)
{
	struct proc_dir_entry *pde = proc_file_pde(file);
	unsigned long rv = -EIO;

	if (proc_pde_is_permanent(pde)) {
		return pde_get_unmapped_area(file, orig_addr, len, pgoff, flags);
	} else if (use_pde(pde)) {
		rv = pde_get_unmapped_area(file, orig_addr, len, pgoff, flags);
		unuse_pde(proc_file_pde(file));
	}
	return rv;
}

static int proc_reg_open(struct inode *inode, struct file *file)
{
	struct proc_dir_entry *pde = proc_pde(inode);
	int rv = 0;
	typeof_member(struct proc_ops, proc_open) open;
	struct pde_opener *_Owned __single __safec_nullable pdeo = NULL;

	if (!proc_pde_has_lseek(pde))
		file->f_mode &= ~FMODE_LSEEK;

	if (proc_pde_is_permanent(pde)) {
		open = pde_proc_ops(pde)->proc_open;
		if (open)
			rv = open(inode, file);
		return rv;
	}

	/*
	 * Ensure that
	 * 1) PDE's ->release hook will be called no matter what
	 *    either normally by close()/->release, or forcefully by
	 *    rmmod/remove_proc_entry.
	 *
	 * 2) rmmod isn't blocked by opening file in /proc and sitting on
	 *    the descriptor (including "rmmod foo </proc/foo" scenario).
	 *
	 * Save every "struct file" with custom ->release hook.
	 */
	if (!use_pde(pde))
		return -ENOENT;

	const auto release = pde_proc_ops(pde)->proc_release;
	if (release) {
		pdeo = proc_pdeo_alloc();
		if (!pdeo) {
			rv = -ENOMEM;
			goto out_unuse;
		}
	}

	open = pde_proc_ops(pde)->proc_open;
	if (open)
		rv = open(inode, file);

	if (pdeo) {
		if (rv == 0)
			proc_pdeo_attach(proc_pde(inode), pdeo, file);
		else
			proc_pdeo_free(pdeo);
	}

out_unuse:
	unuse_pde(proc_pde(inode));
	return rv;
}

__unsafe static __always_inline bool
proc_release_pdeo(struct proc_dir_entry *pde, const struct file *file)
{
	struct pde_opener *pdeo;

	list_for_each_entry(pdeo, &pde->pde_openers, lh) {
		if (pdeo->file == file) {
			close_pdeo(pde, pdeo);
			return true;
		}
	}
	return false;
}

static int proc_reg_release(struct inode *inode, struct file *file)
{
	struct proc_dir_entry *pde = proc_pde(inode);

	if (proc_pde_is_permanent(pde)) {
		const auto release = pde_proc_ops(pde)->proc_release;
		if (release)
			return release(inode, file);
		return 0;
	}

	spin_lock(&pde->pde_unload_lock);
	if (proc_release_pdeo(pde, file))
		return 0;
	spin_unlock(&pde->pde_unload_lock);
	return 0;
}

static const struct file_operations proc_reg_file_ops = {
	.llseek		= proc_reg_llseek,
	.read		= proc_reg_read,
	.write		= proc_reg_write,
	.poll		= proc_reg_poll,
	.unlocked_ioctl	= proc_reg_unlocked_ioctl,
	.mmap		= proc_reg_mmap,
	.get_unmapped_area = proc_reg_get_unmapped_area,
	.open		= proc_reg_open,
	.release	= proc_reg_release,
};

static const struct file_operations proc_iter_file_ops = {
	.llseek		= proc_reg_llseek,
	.read_iter	= proc_reg_read_iter,
	.write		= proc_reg_write,
	.splice_read	= copy_splice_read,
	.poll		= proc_reg_poll,
	.unlocked_ioctl	= proc_reg_unlocked_ioctl,
	.mmap		= proc_reg_mmap,
	.get_unmapped_area = proc_reg_get_unmapped_area,
	.open		= proc_reg_open,
	.release	= proc_reg_release,
};

#ifdef CONFIG_COMPAT
static const struct file_operations proc_reg_file_ops_compat = {
	.llseek		= proc_reg_llseek,
	.read		= proc_reg_read,
	.write		= proc_reg_write,
	.poll		= proc_reg_poll,
	.unlocked_ioctl	= proc_reg_unlocked_ioctl,
	.compat_ioctl	= proc_reg_compat_ioctl,
	.mmap		= proc_reg_mmap,
	.get_unmapped_area = proc_reg_get_unmapped_area,
	.open		= proc_reg_open,
	.release	= proc_reg_release,
};

static const struct file_operations proc_iter_file_ops_compat = {
	.llseek		= proc_reg_llseek,
	.read_iter	= proc_reg_read_iter,
	.splice_read	= copy_splice_read,
	.write		= proc_reg_write,
	.poll		= proc_reg_poll,
	.unlocked_ioctl	= proc_reg_unlocked_ioctl,
	.compat_ioctl	= proc_reg_compat_ioctl,
	.mmap		= proc_reg_mmap,
	.get_unmapped_area = proc_reg_get_unmapped_area,
	.open		= proc_reg_open,
	.release	= proc_reg_release,
};
#endif

__unsafe static void proc_put_link(void *p)
{
	unuse_pde((struct proc_dir_entry *)p);
}

__unsafe static const char *proc_get_link(struct dentry *dentry,
					  struct inode *inode,
					  struct delayed_call *done)
{
	struct proc_dir_entry *pde = PDE(inode);
	if (!use_pde(pde))
		return ERR_PTR(-EINVAL);
	set_delayed_call(done, proc_put_link, pde);
	return __unsafe_forge_null_terminated(const char *, pde->data);
}

const struct inode_operations proc_link_inode_operations = {
	.get_link	= proc_get_link,
};

__unsafe static __always_inline void
proc_setup_inode_ops(struct inode *inode, struct proc_dir_entry *de)
{
	inode->i_private = de->data;
	PROC_I(inode)->pde = de;
	if (S_ISREG(inode->i_mode)) {
		inode->i_op = de->proc_iops;
		if (pde_has_proc_read_iter(de))
			inode->i_fop = &proc_iter_file_ops;
		else
			inode->i_fop = &proc_reg_file_ops;
#ifdef CONFIG_COMPAT
		if (pde_has_proc_compat_ioctl(de)) {
			if (pde_has_proc_read_iter(de))
				inode->i_fop = &proc_iter_file_ops_compat;
			else
				inode->i_fop = &proc_reg_file_ops_compat;
		}
#endif
	} else if (S_ISDIR(inode->i_mode)) {
		inode->i_op = de->proc_iops;
		inode->i_fop = de->proc_dir_ops;
	} else if (S_ISLNK(inode->i_mode)) {
		inode->i_op = de->proc_iops;
		inode->i_fop = NULL;
	} else {
		BUG();
	}
}

__unsafe static __always_inline struct inode *_Static
proc_null_inode(void)
{
	return __unsafe_forge_single(struct inode *, 0);
}

__unsafe static __always_inline bool
proc_is_empty_pde(const struct proc_dir_entry *de)
{
	return is_empty_pde(de);
}

struct inode *proc_get_inode(struct super_block *sb, struct proc_dir_entry *de)
{
	struct inode *__safec_nullable inode = new_inode(sb);

	if (!inode) {
		pde_put(de);
		return proc_null_inode();
	}

	inode->i_ino = de->low_ino;
	simple_inode_init_ts(inode);
	if (proc_is_empty_pde(de)) {
		proc_setup_inode_ops(inode, de);
		make_empty_dir_inode(inode);
		return inode;
	}

	if (de->mode) {
		inode->i_mode = de->mode;
		inode->i_uid = de->uid;
		inode->i_gid = de->gid;
	}
	if (de->size)
		inode->i_size = de->size;
	if (de->nlink)
		set_nlink(inode, de->nlink);

	proc_setup_inode_ops(inode, de);
	return inode;
}

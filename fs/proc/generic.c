// SPDX-License-Identifier: GPL-2.0-only
/*
 * proc/fs/generic.c --- generic routines for the proc-fs
 *
 * This file contains generic proc-fs routines for handling
 * directories and files.
 * 
 * Copyright (C) 1991, 1992 Linus Torvalds.
 * Copyright (C) 1997 Theodore Ts'o
 */

#include <linux/cache.h>
#include <linux/errno.h>
#include <linux/time.h>
#include <linux/proc_fs.h>
#include <linux/stat.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/printk.h>
#include <linux/mount.h>
#include <linux/init.h>
#include <linux/idr.h>
#include <linux/bitops.h>
#include <linux/spinlock.h>
#include <linux/completion.h>
#include <linux/uaccess.h>
#include <linux/seq_file.h>

#include "internal.h"

__unsafe static DEFINE_RWLOCK(proc_subdir_lock);

#ifdef __SAFE_C__
__unsafe struct proc_dir_entry_cache_box __safec_proc_dir_entry_cache __ro_after_init;
#else
struct kmem_cache *proc_dir_entry_cache __ro_after_init;
#endif

__unsafe static __always_inline void proc_pde_free_raw(struct proc_dir_entry *pde)
{
	if (S_ISLNK(pde->mode))
		kfree(pde->data);
	if (pde->name != pde->inline_name)
		kfree(pde->name);
	kmem_cache_free(proc_dir_entry_cache, pde);
}

void pde_free(struct proc_dir_entry *pde)
{
	proc_pde_free_raw(pde);
}

__unsafe static int proc_match(const char *name, struct proc_dir_entry *de,
			       unsigned int len)
{
	if (len < de->namelen)
		return -1;
	if (len > de->namelen)
		return 1;

	return memcmp(__unsafe_forge_bidi_indexable(const void *, name, len),
		      __unsafe_forge_bidi_indexable(const void *, de->name, len),
		      len);
}

__unsafe static __always_inline struct proc_dir_entry *__safec_nullable
pde_subdir_first(struct proc_dir_entry *dir)
{
	return rb_entry_safe(rb_first(&dir->subdir), struct proc_dir_entry,
			     subdir_node);
}

__unsafe static __always_inline struct proc_dir_entry *__safec_nullable
pde_subdir_next(struct proc_dir_entry *dir)
{
	return rb_entry_safe(rb_next(&dir->subdir_node), struct proc_dir_entry,
			     subdir_node);
}

__unsafe static __always_inline struct proc_dir_entry *__safec_nullable
proc_subdir_head(struct proc_dir_entry *dir)
{
	return rb_entry_safe(dir->subdir.rb_node, struct proc_dir_entry,
			     subdir_node);
}

__unsafe static __always_inline struct proc_dir_entry *__safec_nullable
proc_subdir_step(struct proc_dir_entry *de, int dir)
{
	return rb_entry_safe(dir < 0 ? de->subdir_node.rb_left
				     : de->subdir_node.rb_right,
			     struct proc_dir_entry, subdir_node);
}

static struct proc_dir_entry *__safec_nullable pde_subdir_find(
					      struct proc_dir_entry *dir,
					      const char *name,
					      unsigned int len)
{
	struct proc_dir_entry *__safec_nullable de = proc_subdir_head(dir);

	while (de) {
		int result = proc_match(name, de, len);

		if (!result)
			return de;
		de = proc_subdir_step(de, result);
	}
	return NULL;
}

__unsafe static __always_inline bool
proc_subdir_rb_insert(struct proc_dir_entry *dir, struct proc_dir_entry *de)
{
	struct rb_root *root = &dir->subdir;
	struct rb_node **new = &root->rb_node, *parent = NULL;

	/* Figure out where to put new node */
	while (*new) {
		struct proc_dir_entry *this = rb_entry(*new,
						       struct proc_dir_entry,
						       subdir_node);
		int result = proc_match(de->name, this, de->namelen);

		parent = *new;
		if (result < 0)
			new = &(*new)->rb_left;
		else if (result > 0)
			new = &(*new)->rb_right;
		else
			return false;
	}

	/* Add new node and rebalance tree. */
	rb_link_node(&de->subdir_node, parent, new);
	rb_insert_color(&de->subdir_node, root);
	return true;
}

static bool pde_subdir_insert(struct proc_dir_entry *dir,
			      struct proc_dir_entry *de)
{
	if (!proc_subdir_rb_insert(dir, de))
		return false;
	if (S_ISDIR(de->mode))
		dir->nlink++;
	return true;
}

__unsafe static __always_inline struct inode *proc_dentry_inode(const struct dentry *dentry)
{
	return d_inode(dentry);
}

__unsafe static __always_inline struct proc_dir_entry *proc_inode_pde(const struct inode *inode)
{
	return PDE(inode);
}

__unsafe static __always_inline struct proc_dir_entry *proc_dentry_pde(const struct dentry *dentry)
{
	return PDE(d_inode(dentry));
}

__unsafe static __always_inline struct inode *proc_file_inode(const struct file *file)
{
	return file_inode(file);
}

__unsafe static __always_inline struct dentry *__safec_nullable
proc_path_dentry(const struct path *path)
{
	return path->dentry;
}

__unsafe static __always_inline struct super_block *proc_inode_sb(const struct inode *inode)
{
	return inode->i_sb;
}

__unsafe static __always_inline struct proc_fs_info *proc_inode_sb_info(const struct inode *inode)
{
	return proc_sb_info(inode->i_sb);
}

__unsafe static __always_inline struct proc_dir_entry *_Static
proc_err_pde(long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline void proc_pde_get(struct proc_dir_entry *de)
{
	pde_get(de);
}

__unsafe static __always_inline void
proc_pde_force_lookup(struct proc_dir_entry *pde)
{
	pde_force_lookup(pde);
}

__unsafe static __always_inline struct dentry *
proc_splice_unmountable_dentry(struct inode *inode, struct dentry *dentry,
			       const struct dentry_operations *d_ops)
{
	return proc_splice_unmountable(inode, dentry, d_ops);
}

__unsafe static __always_inline struct proc_dir_entry *
proc_ret_for_dir(const struct proc_dir_entry *anchor, struct proc_dir_entry *de)
{
	return de;
}

__unsafe static __always_inline struct proc_dir_entry *
proc_register_owned(const char *anchor, struct proc_dir_entry *_Owned dp)
{
	return proc_register(dp->parent, dp);
}

__unsafe static __always_inline struct proc_dir_entry *
proc_ret_owned_for_name(const char *anchor, struct proc_dir_entry *_Owned de)
{
	return de;
}

__unsafe static __always_inline bool
proc_pde_is_permanent(const struct proc_dir_entry *de)
{
	return pde_is_permanent(de);
}

__unsafe static __always_inline struct dentry *_Static proc_err_dentry(long err)
{
	return ERR_PTR(err);
}

static __always_inline struct proc_dir_entry *_Static proc_null_pde(void)
{
	__unsafe { return NULL; }
}

__unsafe static __always_inline int
proc_setattr_prepare(struct dentry *dentry, struct iattr *iattr)
{
	return setattr_prepare(&nop_mnt_idmap, dentry, iattr);
}

__unsafe static __always_inline void
proc_setattr_copy(struct inode *inode, struct iattr *iattr)
{
	setattr_copy(&nop_mnt_idmap, inode, iattr);
}

__unsafe static __always_inline void
proc_generic_fillattr(u32 request_mask, const struct inode *inode, struct kstat *stat)
{
	generic_fillattr(&nop_mnt_idmap, request_mask, (struct inode *)inode, stat);
}

__unsafe static __always_inline void
proc_set_nlink_const(const struct inode *inode, nlink_t nlink)
{
	set_nlink((struct inode *)inode, nlink);
}

__unsafe static __always_inline struct proc_dir_entry *__safec_nullable
proc_pde_subdir_find_str(const struct proc_dir_entry *resolved,
			 const char *__null_terminated fn, unsigned int len)
{
	return pde_subdir_find((struct proc_dir_entry *)resolved, fn, len);
}

static int proc_setattr(const struct mnt_idmap *idmap, struct dentry *dentry,
		struct iattr *iattr)
{
	struct inode *inode = proc_dentry_inode(dentry);
	struct proc_dir_entry *de = proc_inode_pde(inode);
	int error;

	error = proc_setattr_prepare(dentry, iattr);
	if (error)
		return error;

	proc_setattr_copy(proc_dentry_inode(dentry), iattr);

	de = proc_inode_pde(proc_dentry_inode(dentry));
	proc_set_user(de, proc_dentry_inode(dentry)->i_uid,
		      proc_dentry_inode(dentry)->i_gid);
	de->mode = proc_dentry_inode(dentry)->i_mode;
	return 0;
}

static int proc_getattr(const struct mnt_idmap *idmap,
			const struct path *path, struct kstat *stat,
			u32 request_mask, unsigned int query_flags)
{
	struct dentry *__safec_nullable dentry = proc_path_dentry(path);
	struct inode *inode;
	struct proc_dir_entry *de;

	if (!dentry)
		return -ENOENT;
	inode = proc_dentry_inode(dentry);
	de = proc_inode_pde(inode);
	if (de) {
		nlink_t nlink = READ_ONCE(de->nlink);
		if (nlink > 0) {
			proc_set_nlink_const(inode, nlink);
		}
	}

	proc_generic_fillattr(request_mask, inode, stat);
	return 0;
}

static const struct inode_operations proc_file_inode_operations = {
	.setattr	= proc_setattr,
};

__unsafe static __always_inline const char *__null_terminated
proc_last_component(const char *name)
{
	const char *__null_terminated slash = strrchr(name, '/');

	return slash ? __unsafe_forge_null_terminated(const char *, slash + 1)
		     : name;
}

/*
 * This function parses a name such as "tty/driver/serial", and
 * returns the struct proc_dir_entry for "/proc/tty/driver" (or ERR_PTR).
 */
__unsafe static struct proc_dir_entry *
__xlate_proc_parent(const char *name, struct proc_dir_entry *__safec_nullable parent)
{
	const char *cp = name;
	const char *__null_terminated next;
	struct proc_dir_entry *de = parent ?: &proc_root;

	while ((next = strchr(cp, '/')) != NULL) {
		de = pde_subdir_find(de, cp, next - cp);
		if (!de) {
			WARN(1, "name '%s'\n", name);
			return proc_err_pde(-ENOENT);
		}
		cp = __unsafe_forge_null_terminated(const char *, next + 1);
	}
	return de;
}

static struct proc_dir_entry *
xlate_proc_parent(const char *name, struct proc_dir_entry *__safec_nullable parent)
{
	struct proc_dir_entry *de;

	read_lock(&proc_subdir_lock);
	de = __xlate_proc_parent(name, parent);
	read_unlock(&proc_subdir_lock);
	return de;
}

#ifdef __SAFE_C__
__unsafe static struct ida proc_inum_ida = IDA_INIT(proc_inum_ida);
#else
static DEFINE_IDA(proc_inum_ida);
#endif

#define PROC_DYNAMIC_FIRST 0xF0000000U

/*
 * Return an inode number between PROC_DYNAMIC_FIRST and
 * 0xffffffff, or zero on failure.
 */
int proc_alloc_inum(unsigned int *inum)
{
	int i;

	i = ida_alloc_max(&proc_inum_ida, UINT_MAX - PROC_DYNAMIC_FIRST,
			  GFP_KERNEL);
	if (i < 0)
		return i;

	*inum = PROC_DYNAMIC_FIRST + (unsigned int)i;
	return 0;
}

void proc_free_inum(unsigned int inum)
{
	ida_free(&proc_inum_ida, inum - PROC_DYNAMIC_FIRST);
}

static int proc_misc_d_revalidate(struct inode *dir, const struct qstr *name,
				  struct dentry *dentry, unsigned int flags)
{
	if (flags & LOOKUP_RCU)
		return -ECHILD;

	if (atomic_read(&proc_dentry_pde(dentry)->in_use) < 0)
		return 0; /* revalidate */
	return 1;
}

static int proc_misc_d_delete(const struct dentry *dentry)
{
	return atomic_read(&proc_dentry_pde(dentry)->in_use) < 0;
}

static const struct dentry_operations proc_misc_dentry_ops = {
	.d_revalidate	= proc_misc_d_revalidate,
	.d_delete	= proc_misc_d_delete,
};

__unsafe static __always_inline struct proc_dir_entry *__safec_nullable
proc_lookup_dentry_pde(struct proc_dir_entry *de, struct dentry *dentry)
{
	return pde_subdir_find(de, (const char *)dentry->d_name.name,
			       dentry->d_name.len);
}

/*
 * Don't create negative dentries here, return -ENOENT by hand
 * instead.
 */
struct dentry *proc_lookup_de(struct inode *dir, struct dentry *dentry,
			      struct proc_dir_entry *de)
{
	struct inode *__safec_nullable inode;

	read_lock(&proc_subdir_lock);
	de = proc_lookup_dentry_pde(de, dentry);
	if (de) {
		proc_pde_get(de);
		read_unlock(&proc_subdir_lock);
		inode = proc_get_inode(proc_inode_sb(dir), de);
		if (!inode)
			return proc_err_dentry(-ENOMEM);
		/* never reused and so never a mountpoint for long */
		if (de->flags & PROC_ENTRY_FORCE_LOOKUP)
			return proc_splice_unmountable_dentry(inode, dentry,
							      &proc_net_dentry_ops);
		return d_splice_alias_ops(inode, dentry,
					  &proc_misc_dentry_ops);
	}
	read_unlock(&proc_subdir_lock);
	return proc_err_dentry(-ENOENT);
}

__unsafe static __always_inline struct dentry *
proc_lookup_dir_de(struct inode *dir, struct dentry *dentry)
{
	return proc_lookup_de(dir, dentry, proc_inode_pde(dir));
}

__unsafe static __always_inline int
proc_readdir_file_de(struct file *file, struct dir_context *ctx)
{
	return proc_readdir_de(file, ctx, proc_inode_pde(proc_file_inode(file)));
}

__unsafe static __always_inline struct proc_dir_entry *__safec_nullable
proc_pde_next_and_put(struct proc_dir_entry *de)
{
	struct proc_dir_entry *__safec_nullable next = pde_subdir_next(de);

	pde_put(de);
	return next;
}

struct dentry *proc_lookup(struct inode *dir, struct dentry *dentry,
		unsigned int flags)
{
	struct proc_fs_info *fs_info = proc_inode_sb_info(dir);

	if (fs_info->pidonly == PROC_PIDONLY_ON)
		return proc_err_dentry(-ENOENT);

	return proc_lookup_dir_de(dir, dentry);
}

__unsafe static __always_inline bool
proc_dir_emit_dots(struct file *file, struct dir_context *ctx)
{
	return dir_emit_dots(file, ctx);
}

__unsafe static __always_inline bool
proc_dir_emit_pde(struct dir_context *ctx, const struct proc_dir_entry *de)
{
	return dir_emit(ctx, de->name, de->namelen, de->low_ino, de->mode >> 12);
}

/*
 * This returns non-zero if at EOF, so that the /proc
 * root directory can use this and check if it should
 * continue with the <pid> entries..
 *
 * Note that the VFS-layer doesn't care about the return
 * value of the readdir() call, as long as it's non-negative
 * for success..
 */
int proc_readdir_de(struct file *file, struct dir_context *ctx,
		    struct proc_dir_entry *de)
{
	int i;

	if (!proc_dir_emit_dots(file, ctx))
		return 0;

	i = ctx->pos - 2;
	read_lock(&proc_subdir_lock);
	de = pde_subdir_first(de);
	for (;;) {
		if (!de) {
			read_unlock(&proc_subdir_lock);
			return 0;
		}
		if (!i)
			break;
		de = pde_subdir_next(de);
		i--;
	}

	do {
		struct proc_dir_entry *__safec_nullable next;

		proc_pde_get(de);
		read_unlock(&proc_subdir_lock);
		if (!proc_dir_emit_pde(ctx, de)) {
			pde_put(de);
			return 0;
		}
		ctx->pos++;
		read_lock(&proc_subdir_lock);
		de = proc_pde_next_and_put(de);
	} while (de);
	read_unlock(&proc_subdir_lock);
	return 1;
}

int proc_readdir(struct file *file, struct dir_context *ctx)
{
	struct inode *inode = proc_file_inode(file);
	struct proc_fs_info *fs_info = proc_inode_sb_info(inode);

	if (fs_info->pidonly == PROC_PIDONLY_ON)
		return 1;

	return proc_readdir_file_de(file, ctx);
}

/*
 * These are the generic /proc directory operations. They
 * use the in-memory "struct proc_dir_entry" tree to parse
 * the /proc directory.
 */
static const struct file_operations proc_dir_operations = {
	.llseek			= generic_file_llseek,
	.read			= generic_read_dir,
	.iterate_shared		= proc_readdir,
};

static int proc_net_d_revalidate(struct inode *dir, const struct qstr *name,
				 struct dentry *dentry, unsigned int flags)
{
	return 0;
}

const struct dentry_operations proc_net_dentry_ops = {
	.d_revalidate	= proc_net_d_revalidate,
	.d_delete	= always_delete_dentry,
};

/*
 * proc directories can do almost nothing..
 */
static const struct inode_operations proc_dir_inode_operations = {
	.lookup		= proc_lookup,
	.getattr	= proc_getattr,
	.setattr	= proc_setattr,
};

__unsafe static __always_inline const struct proc_ops *__safec_nullable
proc_pde_ops(const struct proc_dir_entry *pde)
{
	return pde->proc_ops;
}

static void pde_set_flags(struct proc_dir_entry *pde)
{
	const struct proc_ops *__safec_nullable proc_ops = proc_pde_ops(pde);

	if (!proc_ops)
		return;

	if (proc_ops->proc_flags & PROC_ENTRY_PERMANENT)
		pde->flags |= PROC_ENTRY_PERMANENT;
	if (proc_ops->proc_read_iter)
		pde->flags |= PROC_ENTRY_proc_read_iter;
#ifdef CONFIG_COMPAT
	if (proc_ops->proc_compat_ioctl)
		pde->flags |= PROC_ENTRY_proc_compat_ioctl;
#endif
	if (proc_ops->proc_lseek)
		pde->flags |= PROC_ENTRY_proc_lseek;
}

__unsafe static __always_inline void
proc_set_parent(struct proc_dir_entry *dp, struct proc_dir_entry *dir)
{
	dp->parent = dir;
}

static __always_inline void
proc_warn_dup(const struct proc_dir_entry *dir, const struct proc_dir_entry *dp)
{
	__unsafe {
		WARN(1, "proc_dir_entry '%s/%s' already registered\n",
		     dir->name, dp->name);
	}
}

/* returns the registered entry, or frees dp and returns NULL on failure */
struct proc_dir_entry *proc_register(struct proc_dir_entry *dir,
		struct proc_dir_entry *dp)
{
	if (proc_alloc_inum(&dp->low_ino))
		goto out_free_entry;

	if (!S_ISDIR(dp->mode))
		pde_set_flags(dp);

	write_lock(&proc_subdir_lock);
	proc_set_parent(dp, dir);
	if (pde_subdir_insert(dir, dp) == false) {
		proc_warn_dup(dir, dp);
		write_unlock(&proc_subdir_lock);
		goto out_free_inum;
	}
	write_unlock(&proc_subdir_lock);

	return proc_ret_for_dir(dir, dp);
out_free_inum:
	proc_free_inum(dp->low_ino);
out_free_entry:
	pde_free(dp);
	return proc_null_pde();
}

__unsafe static __always_inline unsigned int
proc_name_to_int(const char *fn, unsigned int len)
{
	struct qstr qstr = {
		.name = __unsafe_forge_single(const unsigned char *, fn),
		.len = len,
	};

	return name_to_int(&qstr);
}

static __always_inline bool
proc_is_root_pde(const struct proc_dir_entry *parent)
{
	return parent == &proc_root;
}

__unsafe static __always_inline bool
proc_is_empty_pde(const struct proc_dir_entry *parent)
{
	return is_empty_pde(parent);
}

__unsafe static __always_inline struct proc_dir_entry *_Owned __safec_nullable
proc_alloc_pde_entry(void)
{
	return kmem_cache_zalloc(proc_dir_entry_cache, GFP_KERNEL);
}

__unsafe static __always_inline void
proc_pde_free_owned(struct proc_dir_entry *_Owned pde)
{
	pde_free(pde);
}

__unsafe static __always_inline bool
proc_alloc_pde_name(struct proc_dir_entry *ent, const char *fn, unsigned int len)
{
	void *__bidi_indexable dst;

	if (len + 1 <= SIZEOF_PDE_INLINE_NAME) {
		char *__bidi_indexable inline_buf = pde_inline_name_buf(ent);

		ent->name = __unsafe_forge_single(char *, inline_buf);
		dst = inline_buf;
	} else {
		char *km = kmalloc(len + 1, GFP_KERNEL);

		if (!km)
			return false;
		ent->name = km;
		dst = __unsafe_forge_bidi_indexable(void *, km, len + 1);
	}
	memcpy(dst, __unsafe_forge_bidi_indexable(const void *, fn, len + 1),
	       len + 1);
	return true;
}

__unsafe static __always_inline void
proc_init_new_pde(struct proc_dir_entry *ent, const struct proc_dir_entry *parent)
{
	ent->subdir.rb_node = NULL;
	proc_set_user(ent, parent->uid, parent->gid);
	if (parent->flags & PROC_ENTRY_FORCE_LOOKUP)
		pde_force_lookup(ent);
}

__unsafe static __always_inline void
proc_init_pde_parent(struct proc_dir_entry *ent,
		     const struct proc_dir_entry *resolved)
{
	proc_set_parent(ent, (struct proc_dir_entry *)resolved);
	proc_init_new_pde(ent, (struct proc_dir_entry *)resolved);
}

__unsafe static __always_inline struct proc_dir_entry *
proc_pde_parent_req(const struct proc_dir_entry *de)
{
	return de->parent;
}

static struct proc_dir_entry *_Owned __safec_nullable
__proc_create(struct proc_dir_entry *__safec_nullable parent,
	      const char *name, umode_t mode, nlink_t nlink)
{
	struct proc_dir_entry *resolved = xlate_proc_parent(name, parent);
	struct proc_dir_entry *_Owned __safec_nullable ent;
	unsigned int len;
	const char *__null_terminated fn;

	if (IS_ERR(resolved))
		return NULL;
	fn = proc_last_component(name);
	len = strlen(fn);
	if (len == 0) {
		WARN(1, "empty name\n");
		return NULL;
	}
	if (len > NAME_MAX) {
		WARN(1, "name too long\n");
		return NULL;
	}
	if (strcmp(fn, ".") == 0) {
		WARN(1, "name '.'\n");
		return NULL;
	}
	if (strcmp(fn, "..") == 0) {
		WARN(1, "name '..'\n");
		return NULL;
	}
	if (proc_is_root_pde(resolved) && proc_name_to_int(fn, len) != ~0U) {
		WARN(1, "create '/proc/%s' by hand\n", fn);
		return NULL;
	}
	if (proc_is_empty_pde(resolved)) {
		WARN(1, "attempt to add to permanently empty directory");
		return NULL;
	}

	ent = proc_alloc_pde_entry();
	if (!ent)
		return NULL;

	if (!proc_alloc_pde_name(ent, fn, len)) {
		proc_pde_free_owned(ent);
		return NULL;
	}
	ent->namelen = len;
	ent->mode = mode;
	ent->nlink = nlink;
	refcount_set(&ent->refcnt, 1);
	spin_lock_init(&ent->pde_unload_lock);
	INIT_LIST_HEAD(&ent->pde_openers);
	proc_init_pde_parent(ent, resolved);

	return ent;
}

__unsafe static __always_inline void *__single __safec_nullable
proc_kmemdup_str(const char *dest, size_t len)
{
	return kmemdup(__unsafe_forge_bidi_indexable(const void *, dest, len),
		       len, GFP_KERNEL);
}

__unsafe static __always_inline void
proc_set_symlink_ops(struct proc_dir_entry *ent, void *__safec_nullable data)
{
	ent->data = data;
	ent->proc_iops = &proc_link_inode_operations;
}

static __always_inline void
proc_clear_mount_point_ops(struct proc_dir_entry *ent)
{
	ent->data = NULL;
	__unsafe {
		ent->proc_dir_ops = NULL;
		ent->proc_iops = NULL;
	}
}

__unsafe static __always_inline void
proc_set_dir_ops(struct proc_dir_entry *ent, void *__safec_nullable data)
{
	ent->data = data;
	ent->proc_dir_ops = &proc_dir_operations;
	ent->proc_iops = &proc_dir_inode_operations;
}

__unsafe static __always_inline void
proc_set_file_ops(struct proc_dir_entry *ent, void *__safec_nullable data,
		  const struct proc_ops *__safec_nullable proc_ops)
{
	ent->data = data;
	ent->proc_iops = &proc_file_inode_operations;
	ent->proc_ops = proc_ops;
}

struct proc_dir_entry *proc_symlink(const char *name,
		struct proc_dir_entry *__safec_nullable parent, const char *dest)
{
	struct proc_dir_entry *_Owned __safec_nullable ent;

	ent = __proc_create(parent, name,
			    (S_IFLNK | S_IRUGO | S_IWUGO | S_IXUGO), 1);

	if (ent) {
		void *__single __safec_nullable data;

		ent->size = strlen(dest);
		data = proc_kmemdup_str(dest, ent->size + 1);
		if (data) {
			proc_set_symlink_ops(ent, data);
			return proc_register_owned(name, ent);
		}
		proc_pde_free_owned(ent);
	}
	return proc_null_pde();
}
EXPORT_SYMBOL(proc_symlink);

struct proc_dir_entry *_proc_mkdir(const char *name, umode_t mode,
		struct proc_dir_entry *__safec_nullable parent,
		void *__safec_nullable data, bool force_lookup)
{
	struct proc_dir_entry *_Owned __safec_nullable ent;

	if (mode == 0)
		mode = S_IRUGO | S_IXUGO;

	ent = __proc_create(parent, name, S_IFDIR | mode, 2);
	if (ent) {
		proc_set_dir_ops(ent, data);
		if (force_lookup)
			proc_pde_force_lookup(ent);
		return proc_register_owned(name, ent);
	}
	return proc_null_pde();
}
EXPORT_SYMBOL_GPL(_proc_mkdir);

struct proc_dir_entry *proc_mkdir_data(const char *name, umode_t mode,
		struct proc_dir_entry *__safec_nullable parent,
		void *__safec_nullable data)
{
	return _proc_mkdir(name, mode, parent, data, false);
}
EXPORT_SYMBOL_GPL(proc_mkdir_data);

struct proc_dir_entry *proc_mkdir_mode(const char *name, umode_t mode,
				       struct proc_dir_entry *__safec_nullable parent)
{
	return proc_mkdir_data(name, mode, parent, NULL);
}
EXPORT_SYMBOL(proc_mkdir_mode);

struct proc_dir_entry *proc_mkdir(const char *name,
		struct proc_dir_entry *__safec_nullable parent)
{
	return proc_mkdir_data(name, 0, parent, NULL);
}
EXPORT_SYMBOL(proc_mkdir);

struct proc_dir_entry *proc_create_mount_point(const char *name)
{
	umode_t mode = S_IFDIR | S_IRUGO | S_IXUGO;
	struct proc_dir_entry *_Owned __safec_nullable ent;

	ent = __proc_create(NULL, name, mode, 2);
	if (ent) {
		proc_clear_mount_point_ops(ent);
		return proc_register_owned(name, ent);
	}
	return proc_null_pde();
}
EXPORT_SYMBOL(proc_create_mount_point);

static struct proc_dir_entry *_Owned __safec_nullable
__proc_create_reg(const char *name, umode_t mode,
		  struct proc_dir_entry *__safec_nullable parent,
		  void *__safec_nullable data)
{
	struct proc_dir_entry *_Owned __safec_nullable p;

	if ((mode & S_IFMT) == 0)
		mode |= S_IFREG;
	if ((mode & S_IALLUGO) == 0)
		mode |= S_IRUGO;
	if (WARN_ON_ONCE(!S_ISREG(mode)))
		return NULL;

	p = __proc_create(parent, name, mode, 1);
	if (p)
		proc_set_file_ops(p, data, NULL);
	return p;
}

struct proc_dir_entry *__safec_nullable proc_create_reg(const char *name, umode_t mode,
		struct proc_dir_entry *_Unchecked __safec_nullable *parent,
		void *__safec_nullable data)
{
	struct proc_dir_entry *__safec_nullable init_parent;
	struct proc_dir_entry *_Owned __safec_nullable p;

	__unsafe { init_parent = *parent; }
	p = __proc_create_reg(name, mode, init_parent, data);
	if (p) {
		__unsafe { *parent = proc_pde_parent_req(p); }
		return proc_ret_owned_for_name(name, p);
	}
	return NULL;
}

struct proc_dir_entry *proc_create_data(const char *name, umode_t mode,
		struct proc_dir_entry *__safec_nullable parent,
		const struct proc_ops *proc_ops, void *__safec_nullable data)
{
	struct proc_dir_entry *_Owned __safec_nullable p;

	p = __proc_create_reg(name, mode, parent, data);
	if (!p)
		return proc_null_pde();
	proc_set_file_ops(p, data, proc_ops);
	return proc_register_owned(name, p);
}
EXPORT_SYMBOL(proc_create_data);

struct proc_dir_entry *proc_create(const char *name, umode_t mode,
				   struct proc_dir_entry *__safec_nullable parent,
				   const struct proc_ops *proc_ops)
{
	return proc_create_data(name, mode, parent, proc_ops, NULL);
}
EXPORT_SYMBOL(proc_create);

__unsafe static int proc_seq_open(struct inode *inode, struct file *file)
{
	struct proc_dir_entry *de = PDE(inode);

	if (de->state_size)
		return seq_open_private(file, de->seq_ops, de->state_size);
	return seq_open(file, de->seq_ops);
}

static int proc_seq_release(struct inode *inode, struct file *file)
{
	struct proc_dir_entry *de = proc_inode_pde(inode);

	if (de->state_size)
		return seq_release_private(inode, file);
	return seq_release(inode, file);
}

static const struct proc_ops proc_seq_ops = {
	/* not permanent -- can call into arbitrary seq_operations */
	.proc_open	= proc_seq_open,
	.proc_read_iter	= seq_read_iter,
	.proc_lseek	= seq_lseek,
	.proc_release	= proc_seq_release,
};

__unsafe static __always_inline void
proc_set_seq_ops(struct proc_dir_entry *p, const struct seq_operations *ops,
		 unsigned int state_size)
{
	p->proc_ops = &proc_seq_ops;
	p->seq_ops = ops;
	p->state_size = state_size;
}

struct proc_dir_entry *proc_create_seq_private(const char *name, umode_t mode,
		struct proc_dir_entry *__safec_nullable parent,
		const struct seq_operations *ops,
		unsigned int state_size, void *__safec_nullable data)
{
	struct proc_dir_entry *_Owned __safec_nullable p;

	p = __proc_create_reg(name, mode, parent, data);
	if (!p)
		return proc_null_pde();
	proc_set_seq_ops(p, ops, state_size);
	return proc_register_owned(name, p);
}
EXPORT_SYMBOL(proc_create_seq_private);

__unsafe static int proc_single_open(struct inode *inode, struct file *file)
{
	struct proc_dir_entry *de = PDE(inode);

	return single_open(file, de->single_show, de->data);
}

static const struct proc_ops proc_single_ops = {
	/* not permanent -- can call into arbitrary ->single_show */
	.proc_open	= proc_single_open,
	.proc_read_iter = seq_read_iter,
	.proc_lseek	= seq_lseek,
	.proc_release	= single_release,
};

__unsafe static __always_inline void
proc_set_single_ops(struct proc_dir_entry *p, int (*show)(struct seq_file *, void *))
{
	p->proc_ops = &proc_single_ops;
	p->single_show = show;
}

struct proc_dir_entry *proc_create_single_data(const char *name, umode_t mode,
		struct proc_dir_entry *__safec_nullable parent,
		int (*show)(struct seq_file *, void *), void *__safec_nullable data)
{
	struct proc_dir_entry *_Owned __safec_nullable p;

	p = __proc_create_reg(name, mode, parent, data);
	if (!p)
		return proc_null_pde();
	proc_set_single_ops(p, show);
	return proc_register_owned(name, p);
}
EXPORT_SYMBOL(proc_create_single_data);

void proc_set_size(struct proc_dir_entry *de, loff_t size)
{
	de->size = size;
}
EXPORT_SYMBOL(proc_set_size);

void proc_set_user(struct proc_dir_entry *de, kuid_t uid, kgid_t gid)
{
	de->uid = uid;
	de->gid = gid;
}
EXPORT_SYMBOL(proc_set_user);

void pde_put(struct proc_dir_entry *pde)
{
	if (refcount_dec_and_test(&pde->refcnt)) {
		proc_free_inum(pde->low_ino);
		pde_free(pde);
	}
}

static void pde_erase(struct proc_dir_entry *pde, struct proc_dir_entry *parent)
{
	rb_erase(&pde->subdir_node, &parent->subdir);
	RB_CLEAR_NODE(&pde->subdir_node);
	if (S_ISDIR(pde->mode))
		parent->nlink--;
}

__unsafe static __always_inline void
proc_pde_erase_parent(const struct proc_dir_entry *de)
{
	pde_erase((struct proc_dir_entry *)de, de->parent);
}

static __always_inline void
proc_warn_perm_pde(const struct proc_dir_entry *de)
{
	__unsafe { WARN(1, "removing permanent /proc entry '%s'", de->name); }
}

static __always_inline void
proc_warn_nonempty_pde(struct proc_dir_entry *de)
{
	struct proc_dir_entry *__safec_nullable child = pde_subdir_first(de);

	if (child) {
		__unsafe {
			WARN(1, "%s: removing non-empty directory '%s/%s', leaking at least '%s'\n",
			     "remove_proc_entry", de->parent->name, de->name,
			     child->name);
		}
	}
}

static __always_inline void
proc_warn_perm_pair(const struct proc_dir_entry *de)
{
	__unsafe {
		WARN(1, "removing permanent /proc entry '%s/%s'",
		     de->parent ? de->parent->name : "", de->name);
	}
}

__unsafe static __always_inline struct proc_dir_entry *__safec_nullable
proc_pde_parent(const struct proc_dir_entry *de)
{
	return de->parent;
}

__unsafe static __always_inline void
proc_entry_rundown_and_put(const struct proc_dir_entry *de_const)
{
	struct proc_dir_entry *de = (struct proc_dir_entry *)de_const;

	proc_entry_rundown(de);
	proc_warn_nonempty_pde(de);
	pde_put(de);
}

__unsafe static __always_inline int
proc_remove_subtree_walk(const struct proc_dir_entry *root_const)
{
	struct proc_dir_entry *root = (struct proc_dir_entry *)root_const;
	struct proc_dir_entry *cur = root;
	struct proc_dir_entry *__safec_nullable next_de;

	while (cur) {
		next_de = pde_subdir_first(cur);
		if (next_de) {
			if (unlikely(proc_pde_is_permanent(next_de))) {
				write_unlock(&proc_subdir_lock);
				proc_warn_perm_pair(next_de);
				return -EINVAL;
			}
			pde_erase(next_de, cur);
			cur = next_de;
			continue;
		}
		next_de = proc_pde_parent(cur);
		write_unlock(&proc_subdir_lock);

		proc_entry_rundown(cur);
		if (cur == root)
			break;
		pde_put(cur);

		write_lock(&proc_subdir_lock);
		cur = next_de;
	}
	pde_put(root);
	return 0;
}

/*
 * Remove a /proc entry and free it if it's not currently in use.
 */
void remove_proc_entry(const char *name, struct proc_dir_entry *__safec_nullable parent)
{
	struct proc_dir_entry *resolved;
	struct proc_dir_entry *__safec_nullable de = NULL;
	const char *__null_terminated fn;
	unsigned int len;

	write_lock(&proc_subdir_lock);
	resolved = __xlate_proc_parent(name, parent);
	if (IS_ERR(resolved)) {
		write_unlock(&proc_subdir_lock);
		return;
	}
	fn = proc_last_component(name);
	len = strlen(fn);

	de = proc_pde_subdir_find_str(resolved, fn, len);
	if (de) {
		if (unlikely(proc_pde_is_permanent(de))) {
			proc_warn_perm_pde(de);
			de = NULL;
		} else {
			proc_pde_erase_parent(de);
		}
	}
	write_unlock(&proc_subdir_lock);
	if (!de) {
		WARN(1, "name '%s'\n", name);
		return;
	}

	proc_entry_rundown_and_put(de);
}
EXPORT_SYMBOL(remove_proc_entry);

int remove_proc_subtree(const char *name, struct proc_dir_entry *__safec_nullable parent)
{
	struct proc_dir_entry *resolved;
	struct proc_dir_entry *__safec_nullable root = NULL;
	struct proc_dir_entry *__safec_nullable cur, *__safec_nullable next_de;
	const char *__null_terminated fn;
	unsigned int len;

	write_lock(&proc_subdir_lock);
	resolved = __xlate_proc_parent(name, parent);
	if (IS_ERR(resolved)) {
		write_unlock(&proc_subdir_lock);
		return -ENOENT;
	}
	fn = proc_last_component(name);
	len = strlen(fn);

	root = proc_pde_subdir_find_str(resolved, fn, len);
	if (!root) {
		write_unlock(&proc_subdir_lock);
		return -ENOENT;
	}
	if (unlikely(proc_pde_is_permanent(root))) {
		write_unlock(&proc_subdir_lock);
		proc_warn_perm_pair(root);
		return -EINVAL;
	}
	proc_pde_erase_parent(root);

	return proc_remove_subtree_walk(root);
}
EXPORT_SYMBOL(remove_proc_subtree);

__unsafe static __always_inline void *
proc_pde_parent_data(const struct proc_dir_entry *de)
{
	return de->parent->data;
}

void *proc_get_parent_data(const struct inode *inode)
{
	return proc_pde_parent_data(proc_inode_pde(inode));
}
EXPORT_SYMBOL_GPL(proc_get_parent_data);

__unsafe static __always_inline void
proc_remove_of(struct proc_dir_entry *de)
{
	remove_proc_subtree(de->name, de->parent);
}

void proc_remove(struct proc_dir_entry *__safec_nullable de)
{
	if (de)
		proc_remove_of(de);
}
EXPORT_SYMBOL(proc_remove);

__unsafe static __always_inline char *_Owned __safec_nullable
proc_memdup_user_nul(const char __user *ubuf, size_t size, int *err)
{
	char *__single p = memdup_user_nul(
		__unsafe_forge_single(const void __user *, ubuf), size);

	if (IS_ERR(p)) {
		*err = PTR_ERR(p);
		return NULL;
	}
	*err = 0;
	return p;
}

__unsafe static __always_inline bool
proc_pde_has_write(const struct proc_dir_entry *pde)
{
	return !!pde->write;
}

__unsafe static __always_inline void proc_free_buf(char *_Owned buf)
{
	kfree(buf);
}

__unsafe static __always_inline int
proc_pde_call_write(struct file *f, char *buf, size_t size)
{
	return proc_inode_pde(proc_file_inode(f))->write(f, buf, size);
}

/*
 * Pull a user buffer into memory and pass it to the file's write handler if
 * one is supplied.  The ->write() method is permitted to modify the
 * kernel-side buffer.
 */
ssize_t proc_simple_write(struct file *f, const char __user *ubuf, size_t size,
			  loff_t *_pos)
{
	struct proc_dir_entry *pde = proc_inode_pde(proc_file_inode(f));
	char *_Owned __safec_nullable buf;
	int ret;

	if (!proc_pde_has_write(pde))
		return -EACCES;
	if (size == 0 || size > PAGE_SIZE - 1)
		return -EINVAL;
	buf = proc_memdup_user_nul(ubuf, size, &ret);
	if (!buf)
		return ret;
	ret = proc_pde_call_write(f, buf, size);
	proc_free_buf(buf);
	return ret == 0 ? size : ret;
}

__unsafe static __always_inline void
proc_pde_make_permanent(struct proc_dir_entry *pde)
{
	pde_make_permanent(pde);
}

/*
 * Not exported to modules:
 * modules' /proc files aren't permanent because modules aren't permanent.
 */
void impl_proc_make_permanent(struct proc_dir_entry *__safec_nullable pde)
{
	if (pde)
		proc_pde_make_permanent(pde);
}

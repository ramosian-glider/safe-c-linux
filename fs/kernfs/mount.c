// SPDX-License-Identifier: GPL-2.0-only
/*
 * fs/kernfs/mount.c - kernfs mount implementation
 *
 * Copyright (c) 2001-3 Patrick Mochel
 * Copyright (c) 2007 SUSE Linux Products GmbH
 * Copyright (c) 2007, 2013 Tejun Heo <tj@kernel.org>
 */

#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/init.h>
#include <linux/magic.h>
#include <linux/slab.h>
#include <linux/pagemap.h>
#include <linux/namei.h>
#include <linux/seq_file.h>
#include <linux/exportfs.h>
#include <linux/uuid.h>
#include <linux/statfs.h>

#include "kernfs-internal.h"

#ifdef __SAFE_C__
__unsafe struct kernfs_cache_box __safec_kernfs_node_cache __ro_after_init;
__unsafe struct kernfs_cache_box __safec_kernfs_iattrs_cache __ro_after_init;
__unsafe struct kernfs_locks_box __safec_kernfs_locks __ro_after_init;
#else
struct kmem_cache *kernfs_node_cache __ro_after_init;
struct kmem_cache *kernfs_iattrs_cache __ro_after_init;
struct kernfs_global_locks *kernfs_locks __ro_after_init;
#endif

static __always_inline int
__safec_kernfs_show_options(struct kernfs_root *root, struct seq_file *sf)
{
#ifdef __SAFE_C__
	__unsafe {
		struct kernfs_syscall_ops *__safec_nullable scops = root->syscall_ops;

		if (scops && scops->show_options)
			return scops->show_options(sf, root);
	}
#else
	struct kernfs_syscall_ops *scops = root->syscall_ops;

	if (scops && scops->show_options)
		return scops->show_options(sf, root);
#endif
	return 0;
}

__unsafe static __always_inline int
__safec_kernfs_show_path(struct seq_file *sf, struct kernfs_node *node,
			 bool *handled)
{
	struct kernfs_root *root = kernfs_root(node);
	struct kernfs_syscall_ops *__safec_nullable scops = root->syscall_ops;

	if (scops && scops->show_path) {
		*handled = true;
		return scops->show_path(sf, node, root);
	}
	*handled = false;
	return 0;
}

static __always_inline __kernel_fsid_t
__safec_dentry_fsid(struct dentry *dentry)
{
#ifdef __SAFE_C__
	__unsafe {
		return uuid_to_fsid(dentry->d_sb->s_uuid.b);
	}
#else
	return uuid_to_fsid(dentry->d_sb->s_uuid.b);
#endif
}

__unsafe static __always_inline struct kernfs_node *__safec_nullable
__safec_inode_kn(const struct inode *inode)
{
	return inode->i_private;
}

__unsafe static __always_inline void
__safec_encode_fh_id(__u32 *fh, const struct inode *inode)
{
	const struct kernfs_node *__single kn = inode->i_private;
	u64 id = kn->id;

#ifdef __SAFE_C__
	memcpy(__unsafe_forge_bidi_indexable(void *, fh, sizeof(id)),
	       &id, sizeof(id));
#else
	*(u64 *)fh = id;
#endif
}

static __always_inline u64
__safec_decode_fh_id(const struct fid *fid)
{
#ifdef __SAFE_C__
	u64 id;

	__unsafe { memcpy(&id, fid, sizeof(id)); }
	return id;
#else
	return *(u64 *)fid;
#endif
}

static __always_inline struct kernfs_root *
__safec_sb_info_root(struct super_block *sb)
{
#ifdef __SAFE_C__
	__unsafe {
		return kernfs_info(sb)->root;
	}
#else
	return kernfs_info(sb)->root;
#endif
}

__unsafe static __always_inline struct dentry *
__safec_sb_dentry_err(struct super_block *sb, int err)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct dentry *, ERR_PTR(err));
#else
	return ERR_PTR(err);
#endif
}

__unsafe static __always_inline struct dentry *
__safec_dentry_err(struct dentry *dentry, int err)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct dentry *, ERR_PTR(err));
#else
	return ERR_PTR(err);
#endif
}

__unsafe static __always_inline struct dentry *
__safec_sb_dentry_null(struct super_block *sb)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct dentry *, NULL);
#else
	return NULL;
#endif
}

static int kernfs_sop_show_options(struct seq_file *sf, struct dentry *dentry)
{
	struct kernfs_node *node = kernfs_dentry_node(dentry);

	if (!node)
		return 0;
	return __safec_kernfs_show_options(kernfs_root(node), sf);
}

static int kernfs_sop_show_path(struct seq_file *sf, struct dentry *dentry)
{
	struct kernfs_node *node = kernfs_dentry_node(dentry);
	bool handled;
	int ret;

	if (!node)
		return 0;
	ret = __safec_kernfs_show_path(sf, node, &handled);
	if (handled)
		return ret;

	seq_dentry(sf, dentry, " \t\n\\");
	return 0;
}

static int kernfs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	simple_statfs(dentry, buf);
	buf->f_fsid = __safec_dentry_fsid(dentry);
	return 0;
}

const struct super_operations kernfs_sops = {
	.statfs		= kernfs_statfs,
	.drop_inode	= inode_just_drop,
	.evict_inode	= kernfs_evict_inode,

	.show_options	= kernfs_sop_show_options,
	.show_path	= kernfs_sop_show_path,

	/*
	 * sysfs is built on top of kernfs and sysfs provides the power
	 * management infrastructure to support suspend/hibernate by
	 * writing to various files in /sys/power/. As filesystems may
	 * be automatically frozen during suspend/hibernate implementing
	 * freeze/thaw support for kernfs generically will cause
	 * deadlocks as the suspending/hibernation initiating task will
	 * hold a VFS lock that it will then wait upon to be released.
	 * If freeze/thaw for kernfs is needed talk to the VFS.
	 */
	.freeze_fs	= NULL,
	.unfreeze_fs	= NULL,
	.freeze_super	= NULL,
	.thaw_super	= NULL,
};

static int kernfs_encode_fh(struct inode *inode, __u32 *fh, int *max_len,
			    struct inode *parent)
{
	if (*max_len < 2) {
		*max_len = 2;
		return FILEID_INVALID;
	}

	*max_len = 2;
	__safec_encode_fh_id(fh, inode);
	return FILEID_KERNFS;
}

__unsafe static __always_inline struct dentry *
__safec_fh_lookup_dentry(struct super_block *sb, u64 id, bool get_parent)
{
	struct kernfs_root *root = __safec_sb_info_root(sb);
	struct kernfs_node *kn;
	struct inode *inode;

	/*
	 * Hold kernfs_rwsem across the lookup as well as kernfs_get_inode().
	 * __kernfs_remove() deactivates the subtree and clears i_nlink on its
	 * inodes under the write lock, so under the read lock either
	 * kernfs_find_and_get_node_by_id() refuses the node, or the inode is
	 * in the inode hash before the ilookup() pass goes looking for it.
	 */
	down_read(&root->kernfs_rwsem);
	kn = kernfs_find_and_get_node_by_id(root, id);
	if (!kn) {
		up_read(&root->kernfs_rwsem);
		return __safec_sb_dentry_err(sb, -ESTALE);
	}

	if (get_parent) {
		struct kernfs_node *parent = kernfs_get_parent(kn);

		kernfs_put(kn);
		kn = parent;
		if (!kn) {
			up_read(&root->kernfs_rwsem);
			return __safec_sb_dentry_err(sb, -ESTALE);
		}
	}

	inode = kernfs_get_inode(sb, kn);
	kernfs_put(kn);
	up_read(&root->kernfs_rwsem);

	return d_obtain_alias(inode);
}

static struct dentry *
__kernfs_fh_to_dentry(struct super_block *sb, struct fid *fid, int fh_len,
		      int fh_type, bool get_parent)
{
	u64 id;

	if (fh_len < 2)
		return __safec_sb_dentry_null(sb);

	switch (fh_type) {
	case FILEID_KERNFS:
		id = __safec_decode_fh_id(fid);
		break;
	case FILEID_INO32_GEN:
	case FILEID_INO32_GEN_PARENT:
		/*
		 * blk_log_action() exposes "LOW32,HIGH32" pair without
		 * type and userland can call us with generic fid
		 * constructed from them.  Combine it back to ID.  See
		 * blk_log_action().
		 */
		id = ((u64)fid->i32.gen << 32) | fid->i32.ino;
		break;
	default:
		return __safec_sb_dentry_null(sb);
	}

	return __safec_fh_lookup_dentry(sb, id, get_parent);
}

static struct dentry *kernfs_fh_to_dentry(struct super_block *sb,
					  struct fid *fid, int fh_len,
					  int fh_type)
{
	return __kernfs_fh_to_dentry(sb, fid, fh_len, fh_type, false);
}

static struct dentry *kernfs_fh_to_parent(struct super_block *sb,
					  struct fid *fid, int fh_len,
					  int fh_type)
{
	return __kernfs_fh_to_dentry(sb, fid, fh_len, fh_type, true);
}

__unsafe static __always_inline struct dentry *
__safec_obtain_parent_dentry(struct dentry *child)
{
	struct kernfs_node *kn = kernfs_dentry_node(child);
	struct kernfs_root *root;
	struct inode *inode;

	if (!kn)
		return __safec_dentry_err(child, -ENOENT);
	root = kernfs_root(kn);

	down_read(&root->kernfs_rwsem);
	inode = kernfs_get_inode(child->d_sb, kernfs_parent(kn));
	up_read(&root->kernfs_rwsem);
	return d_obtain_alias(inode);
}

static struct dentry *kernfs_get_parent_dentry(struct dentry *child)
{
	return __safec_obtain_parent_dentry(child);
}

static const struct export_operations kernfs_export_ops = {
	.encode_fh	= kernfs_encode_fh,
	.fh_to_dentry	= kernfs_fh_to_dentry,
	.fh_to_parent	= kernfs_fh_to_parent,
	.get_parent	= kernfs_get_parent_dentry,
};

/**
 * kernfs_root_from_sb - determine kernfs_root associated with a super_block
 * @sb: the super_block in question
 *
 * Return: the kernfs_root associated with @sb.  If @sb is not a kernfs one,
 * %NULL is returned.
 */
__unsafe static __always_inline struct kernfs_root *
__safec_sb_kernfs_root(struct super_block *sb)
{
	if (sb->s_op == &kernfs_sops)
		return kernfs_info(sb)->root;
	return NULL;
}

struct kernfs_root *kernfs_root_from_sb(struct super_block *sb)
{
	return __safec_sb_kernfs_root(sb);
}

/*
 * find the next ancestor in the path down to @child, where @parent was the
 * ancestor whose descendant we want to find.
 *
 * Say the path is /a/b/c/d.  @child is d, @parent is %NULL.  We return the root
 * node.  If @parent is b, then we return the node for c.
 * Passing in d as @parent is not ok.
 */
static struct kernfs_node *__safec_nullable find_next_ancestor(struct kernfs_node *child,
					      struct kernfs_node *__safec_nullable parent)
{
	if (child == parent) {
		pr_crit_once("BUG in find_next_ancestor: called with parent == child");
		return NULL;
	}

	while (kernfs_parent(child) != parent) {
		child = kernfs_parent(child);
		if (!child)
			return NULL;
	}

	return child;
}

__unsafe static __always_inline void
__safec_check_kernfs_sb(struct super_block *sb)
{
	BUG_ON(sb->s_op != &kernfs_sops);
}

__unsafe static __always_inline struct dentry *
__safec_sb_root_dget(struct super_block *sb)
{
	return dget(sb->s_root);
}

__unsafe static __always_inline bool
__safec_kn_has_parent(const struct kernfs_node *kn)
{
	return rcu_access_pointer(kn->__parent) != NULL;
}

__unsafe static __always_inline char *__null_terminated __safec_nullable
__safec_kstrdup_rcu_name(struct kernfs_node *kntmp)
{
#ifdef __SAFE_C__
	return __unsafe_forge_null_terminated(
		char *__safec_nullable,
		kstrdup(kernfs_rcu_name(kntmp), GFP_KERNEL));
#else
	return kstrdup(kernfs_rcu_name(kntmp), GFP_KERNEL);
#endif
}

__unsafe static __always_inline struct dentry *
__safec_lookup_and_free_name(struct dentry *dentry,
			     const char *__null_terminated name)
{
	struct dentry *dtmp;

#ifdef __SAFE_C__
	{
		struct qstr qname = QSTR_LEN(
			__unsafe_forge_single(const unsigned char *, name),
			strlen(name));

		dtmp = lookup_noperm_positive_unlocked(&qname, dentry);
	}
	kfree(__unsafe_null_terminated_to_indexable(name));
#else
	dtmp = lookup_noperm_positive_unlocked(&QSTR(name), dentry);
	kfree(name);
#endif
	return dtmp;
}

__unsafe static __always_inline bool
__safec_dentry_is_err(const struct dentry *dentry)
{
	return IS_ERR(dentry);
}

__unsafe static __always_inline struct dentry *
__safec_kn_dentry_err(struct kernfs_node *kn, int err)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct dentry *, ERR_PTR(err));
#else
	return ERR_PTR(err);
#endif
}

__unsafe static __always_inline struct dentry *
__safec_dentry_from_kn(struct kernfs_node *kn, struct dentry *dentry)
{
	return dentry;
}

__unsafe static __always_inline struct dentry *
__safec_walk_dentry_ancestors(struct kernfs_node *kn, struct super_block *sb,
			      struct dentry *dentry)
{
	struct kernfs_root *root = kernfs_root(kn);
	struct kernfs_node *__safec_nullable knparent;

	rcu_read_lock();
	knparent = find_next_ancestor(kn, NULL);
	rcu_read_unlock();
	if (!knparent) {
		WARN_ON(1);
		dput(dentry);
		return __safec_kn_dentry_err(kn, -EINVAL);
	}

	do {
		struct dentry *dtmp;
		struct kernfs_node *__safec_nullable kntmp;
		const char *__null_terminated __safec_nullable name;

		if (kn == knparent)
			return dentry;

		down_read(&root->kernfs_rwsem);
		kntmp = find_next_ancestor(kn, knparent);
		if (!kntmp) {
			up_read(&root->kernfs_rwsem);
			WARN_ON(1);
			dput(dentry);
			return __safec_kn_dentry_err(kn, -EINVAL);
		}
		name = __safec_kstrdup_rcu_name(kntmp);
		up_read(&root->kernfs_rwsem);
		if (!name) {
			dput(dentry);
			return __safec_kn_dentry_err(kn, -ENOMEM);
		}
		dtmp = __safec_lookup_and_free_name(dentry, name);
		dput(dentry);
		if (__safec_dentry_is_err(dtmp))
			return dtmp;
		knparent = kntmp;
		dentry = dtmp;
	} while (true);
}

/**
 * kernfs_node_dentry - get a dentry for the given kernfs_node
 * @kn: kernfs_node for which a dentry is needed
 * @sb: the kernfs super_block
 *
 * Return: the dentry pointer
 */
struct dentry *kernfs_node_dentry(struct kernfs_node *kn,
				  struct super_block *sb)
{
	struct dentry *dentry;
	struct kernfs_root *root;

	__safec_check_kernfs_sb(sb);

	dentry = __safec_sb_root_dget(sb);

	/* Check if this is the root kernfs_node */
	if (!__safec_kn_has_parent(kn))
		return __safec_dentry_from_kn(kn, dentry);

	root = kernfs_root(kn);
	/*
	 * As long as kn is valid, its parent can not vanish. This is cgroup's
	 * kn so it can't have its parent replaced. Therefore it is safe to use
	 * the ancestor node outside of the RCU or locked section.
	 */
	if (WARN_ON_ONCE(!(root->flags & KERNFS_ROOT_INVARIANT_PARENT)))
		return __safec_kn_dentry_err(kn, -EINVAL);

	return __safec_walk_dentry_ancestors(kn, sb, dentry);
}

__unsafe static __always_inline void
__safec_fill_super_init(struct super_block *sb, struct kernfs_fs_context *kfc)
{
	struct kernfs_super_info *info = kernfs_info(sb);

	info->sb = sb;
	/* Userspace would break if executables or devices appear on sysfs */
	sb->s_iflags |= SB_I_NOEXEC | SB_I_NODEV;
	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = kfc->magic;
	sb->s_op = &kernfs_sops;
	sb->s_xattr = kernfs_xattr_handlers;
	if (info->root->flags & KERNFS_ROOT_SUPPORT_EXPORTOP)
		sb->s_export_op = &kernfs_export_ops;
	sb->s_time_gran = 1;
	sb->s_maxbytes  = MAX_LFS_FILESIZE;

	/* sysfs dentries and inodes don't require IO to create */
	sb->s_shrink->seeks = 0;
}

static __always_inline struct kernfs_node *
__safec_info_root_kn(struct super_block *sb)
{
#ifdef __SAFE_C__
	__unsafe {
		return kernfs_info(sb)->root->kn;
	}
#else
	return kernfs_info(sb)->root->kn;
#endif
}

__unsafe static __always_inline void
__safec_sb_set_root(struct super_block *sb, struct dentry *root)
{
	sb->s_root = root;
	set_default_d_op(sb, &kernfs_dops);
}

static __always_inline struct kernfs_root *
__safec_kfc_root(struct kernfs_fs_context *kfc)
{
#ifdef __SAFE_C__
	__unsafe {
		return kfc->root;
	}
#else
	return kfc->root;
#endif
}

static __always_inline struct inode *__safec_nullable
__safec_get_root_inode(struct super_block *sb)
{
#ifdef __SAFE_C__
	__unsafe {
		return kernfs_get_inode(sb, kernfs_info(sb)->root->kn);
	}
#else
	return kernfs_get_inode(sb, kernfs_info(sb)->root->kn);
#endif
}

static int kernfs_fill_super(struct super_block *sb, struct kernfs_fs_context *kfc)
{
	struct inode *inode;
	struct dentry *root;

	__safec_fill_super_init(sb, kfc);

	/* get root inode, initialize and unlock it */
	down_read(&__safec_kfc_root(kfc)->kernfs_rwsem);
	inode = __safec_get_root_inode(sb);
	up_read(&__safec_kfc_root(kfc)->kernfs_rwsem);
	if (!inode) {
		pr_debug("kernfs: could not get root inode\n");
		return -ENOMEM;
	}

	/* instantiate and link root dentry */
	root = d_make_root(inode);
	if (!root) {
		pr_debug("%s: could not get root dentry!\n",
			 (const char *__null_terminated)__func__);
		return -ENOMEM;
	}
	__safec_sb_set_root(sb, root);
	return 0;
}

__unsafe static __always_inline int
__safec_test_kernfs_super(struct super_block *sb, struct fs_context *fc)
{
	struct kernfs_super_info *sb_info = kernfs_info(sb);
	struct kernfs_super_info *__single __safec_nullable info = fc->s_fs_info;

	if (!info)
		return 0;
	return sb_info->root == info->root && sb_info->ns == info->ns;
}

static int kernfs_test_super(struct super_block *sb, struct fs_context *fc)
{
	return __safec_test_kernfs_super(sb, fc);
}

__unsafe static __always_inline struct kernfs_fs_context *__safec_nullable
__safec_fc_kfc(struct fs_context *fc)
{
	return fc->fs_private;
}

static int kernfs_set_super(struct super_block *sb, struct fs_context *fc)
{
	struct kernfs_fs_context *__safec_nullable kfc = __safec_fc_kfc(fc);

	if (!kfc)
		return -EINVAL;
	kfc->ns_tag = NULL;
	return set_anon_super_fc(sb, fc);
}

static __always_inline const struct ns_common *__safec_nullable
__safec_sb_ns(struct super_block *sb)
{
#ifdef __SAFE_C__
	__unsafe {
		return kernfs_info(sb)->ns;
	}
#else
	return kernfs_info(sb)->ns;
#endif
}

/**
 * kernfs_super_ns - determine the namespace tag of a kernfs super_block
 * @sb: super_block of interest
 *
 * Return: the namespace tag associated with kernfs super_block @sb.
 */
const struct ns_common *__safec_nullable kernfs_super_ns(struct super_block *sb)
{
	return __safec_sb_ns(sb);
}

__unsafe static __always_inline void
__safec_fc_attach_info(struct fs_context *fc,
		       struct kernfs_super_info *_Owned info)
{
	struct kernfs_fs_context *__single kfc = fc->fs_private;

	info->root = kfc->root;
	info->ns = kfc->ns_tag;
	INIT_LIST_HEAD(&info->node);
	fc->s_fs_info = info;
}

__unsafe static __always_inline long
__safec_sb_err(const struct super_block *sb)
{
	return IS_ERR(sb) ? PTR_ERR(sb) : 0;
}

__unsafe static __always_inline bool
__safec_sb_has_root(const struct super_block *sb)
{
	return sb->s_root != NULL;
}

static __always_inline void
__safec_sb_register_super(struct super_block *sb)
{
#ifdef __SAFE_C__
	__unsafe {
		struct kernfs_super_info *info = kernfs_info(sb);

		list_add(&info->node, &info->root->supers);
	}
#else
	struct kernfs_super_info *info = kernfs_info(sb);

	list_add(&info->node, &info->root->supers);
#endif
}

__unsafe static __always_inline void
__safec_fc_set_root_from_sb(struct fs_context *fc, struct super_block *sb)
{
	fc->root = dget(sb->s_root);
}

__unsafe static __always_inline void
__safec_sb_mark_active_and_uuid(struct super_block *sb, const uuid_t *uuid)
{
	sb->s_flags |= SB_ACTIVE;
	super_set_uuid(sb, uuid->b, sizeof(*uuid));
}

__unsafe static __always_inline struct kernfs_super_info *_Owned __safec_nullable
__safec_alloc_super_info(void)
{
	return kzalloc(sizeof(struct kernfs_super_info), GFP_KERNEL);
}

__unsafe static __always_inline int
__safec_kernfs_sget_and_fill(struct fs_context *fc)
{
	struct super_block *sb;
	long err;
	int error;

	sb = sget_fc(fc, kernfs_test_super, kernfs_set_super);
	err = __safec_sb_err(sb);
	if (err)
		return err;

	if (!__safec_sb_has_root(sb)) {
		struct kernfs_fs_context *__single __safec_nullable kfc =
			fc->fs_private;
		struct kernfs_root *root;
		uuid_t uuid;

		if (!kfc) {
			deactivate_locked_super(sb);
			return -EINVAL;
		}
		kfc->new_sb_created = true;

		error = kernfs_fill_super(sb, kfc);
		if (error) {
			deactivate_locked_super(sb);
			return error;
		}
		uuid_gen(&uuid);
		__safec_sb_mark_active_and_uuid(sb, &uuid);

		root = kfc->root;
		down_write(&root->kernfs_supers_rwsem);
		__safec_sb_register_super(sb);
		up_write(&root->kernfs_supers_rwsem);
	}

	__safec_fc_set_root_from_sb(fc, sb);
	return 0;
}

/**
 * kernfs_get_tree - kernfs filesystem access/retrieval helper
 * @fc: The filesystem context.
 *
 * This is to be called from each kernfs user's fs_context->ops->get_tree()
 * implementation, which should set the specified ->@fs_type and ->@flags, and
 * specify the hierarchy and namespace tag to mount via ->@root and ->@ns,
 * respectively.
 *
 * Return: %0 on success, -errno on failure.
 */
int kernfs_get_tree(struct fs_context *fc)
{
#ifdef __SAFE_C__
	struct kernfs_super_info *_Owned __single __safec_nullable info;
#else
	struct kernfs_super_info *info;
#endif

	if (!__safec_fc_kfc(fc))
		return -EINVAL;
	info = __safec_alloc_super_info();
	if (!info)
		return -ENOMEM;

	__safec_fc_attach_info(fc, info);
	return __safec_kernfs_sget_and_fill(fc);
}

static __always_inline void
__safec_free_fc_s_fs_info(struct fs_context *fc)
{
	/* Note that we don't deal with kfc->ns_tag here. */
#ifdef __SAFE_C__
	__unsafe {
		kfree(fc->s_fs_info);
	}
#else
	kfree(fc->s_fs_info);
#endif
	fc->s_fs_info = NULL;
}

void kernfs_free_fs_context(struct fs_context *fc)
{
	__safec_free_fc_s_fs_info(fc);
}

static __always_inline void
__safec_kill_sb_unlink_info(struct super_block *sb)
{
	struct kernfs_super_info *info = kernfs_info(sb);
#ifdef __SAFE_C__
	struct kernfs_root *root;

	__unsafe {
		root = info->root;
	}
#else
	struct kernfs_root *root = info->root;
#endif

	down_write(&root->kernfs_supers_rwsem);
	list_del(&info->node);
	up_write(&root->kernfs_supers_rwsem);
}

__unsafe static __always_inline void
__safec_kill_sb_free_info(struct super_block *sb)
{
	kfree(kernfs_info(sb));
}

/**
 * kernfs_kill_sb - kill_sb for kernfs
 * @sb: super_block being killed
 *
 * This can be used directly for file_system_type->kill_sb().  If a kernfs
 * user needs extra cleanup, it can implement its own kill_sb() and call
 * this function at the end.
 */
void kernfs_kill_sb(struct super_block *sb)
{
	__safec_kill_sb_unlink_info(sb);

	/*
	 * Mark the superblock dead so sget_fc() can't find it,
	 * before freeing kernfs_super_info.
	 */
	kill_anon_super(sb);
	__safec_kill_sb_free_info(sb);
}

static void __init kernfs_mutex_init(void)
{
	int count;

	if (!kernfs_locks)
		return;
	for (count = 0; count < NR_KERNFS_LOCKS; count++) {
#ifdef __SAFE_C__
		__unsafe {
			mutex_init(&kernfs_locks->node_mutex[count]);
		}
#else
		mutex_init(&kernfs_locks->node_mutex[count]);
#endif
	}
}

__unsafe static void __init kernfs_lock_init(void)
{
	kernfs_locks = kmalloc(sizeof(*kernfs_locks), GFP_KERNEL);
	WARN_ON(!kernfs_locks);

	kernfs_mutex_init();
}

void __init kernfs_init(void)
{
	kernfs_node_cache = kmem_cache_create("kernfs_node_cache",
					      sizeof(struct kernfs_node),
					      0, SLAB_PANIC, NULL);

	/* Creates slab cache for kernfs inode attributes */
	kernfs_iattrs_cache = kmem_cache_create("kernfs_iattrs_cache",
						sizeof(struct kernfs_iattrs),
						0, SLAB_PANIC, NULL);

	kernfs_lock_init();
}

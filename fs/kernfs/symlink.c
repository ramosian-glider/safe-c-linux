// SPDX-License-Identifier: GPL-2.0-only
/*
 * fs/kernfs/symlink.c - kernfs symlink implementation
 *
 * Copyright (c) 2001-3 Patrick Mochel
 * Copyright (c) 2007 SUSE Linux Products GmbH
 * Copyright (c) 2007, 2013 Tejun Heo <tj@kernel.org>
 */

#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/namei.h>

#include "kernfs-internal.h"

__unsafe static __always_inline void
__safec_read_target_uid_gid(struct kernfs_node *target,
			    kuid_t *uid, kgid_t *gid)
{
	struct kernfs_iattrs *__safec_nullable attrs;

	down_read(&kernfs_root(target)->kernfs_iattr_rwsem);
	attrs = READ_ONCE(target->iattr);
	if (attrs) {
		*uid = attrs->ia_uid;
		*gid = attrs->ia_gid;
	}
	up_read(&kernfs_root(target)->kernfs_iattr_rwsem);
}

__unsafe static __always_inline struct kernfs_node *
__safec_kn_err(struct kernfs_node *anchor, int err)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct kernfs_node *, ERR_PTR(err));
#else
	return ERR_PTR(err);
#endif
}

static __always_inline void
__safec_init_link_kn(struct kernfs_node *kn, struct kernfs_node *target,
		     bool copy_ns)
{
	if (copy_ns)
		kn->ns = target->ns;
	kernfs_get(target);	/* ref owned by symlink */
	kn->symlink.target_kn = target;
}

__unsafe static __always_inline char *__bidi_indexable
__safec_path_buf(char *path)
{
#ifdef __SAFE_C__
	return __unsafe_forge_bidi_indexable(char *, path, PATH_MAX);
#else
	return path;
#endif
}

__unsafe static __always_inline struct kernfs_node *
__safec_inode_kn(const struct inode *inode)
{
	return inode->i_private;
}

static __always_inline struct kernfs_node *
__safec_symlink_target(const struct kernfs_node *kn)
{
#ifdef __SAFE_C__
	__unsafe {
		return kn->symlink.target_kn;
	}
#else
	return kn->symlink.target_kn;
#endif
}

__unsafe static __always_inline const char *
__safec_link_err(struct dentry *__safec_nullable anchor, int err)
{
#ifdef __SAFE_C__
	return __unsafe_forge_null_terminated(const char *, ERR_PTR(err));
#else
	return ERR_PTR(err);
#endif
}

__unsafe static __always_inline const char *
__safec_set_delayed_link(struct dentry *anchor, struct delayed_call *done,
			 char *_Owned body)
{
	set_delayed_call(done, kfree_link, body);
#ifdef __SAFE_C__
	return __unsafe_forge_null_terminated(const char *, body);
#else
	return body;
#endif
}

__unsafe static __always_inline void
__safec_free_link_body(char *_Owned __safec_nullable body)
{
	kfree(body);
}

/**
 * kernfs_create_link - create a symlink
 * @parent: directory to create the symlink in
 * @name: name of the symlink
 * @target: target node for the symlink to point to
 *
 * Return: the created node on success, ERR_PTR() value on error.
 * Ownership of the link matches ownership of the target.
 */
struct kernfs_node *kernfs_create_link(struct kernfs_node *parent,
				       const char *name,
				       struct kernfs_node *target)
{
	struct kernfs_node *kn;
	int error;
	kuid_t uid = GLOBAL_ROOT_UID;
	kgid_t gid = GLOBAL_ROOT_GID;
	bool copy_ns;

	/*
	 * A symlink takes its owner from its target, so both fields have to
	 * come from the same moment: read them under kernfs_iattr_rwsem, or
	 * a chown of the target racing this could leave the link with the
	 * old uid and the new gid.  The section ends before kernfs_add_one()
	 * takes kernfs_rwsem.
	 */
	__safec_read_target_uid_gid(target, &uid, &gid);
	copy_ns = kernfs_ns_enabled(parent);

	kn = kernfs_new_node(parent, name, S_IFLNK|0777, uid, gid, KERNFS_LINK);
	if (!kn)
		return __safec_kn_err(parent, -ENOMEM);

	__safec_init_link_kn(kn, target, copy_ns);

	error = kernfs_add_one(kn);
	if (!error)
		return kn;

	kernfs_put(kn);
	return __safec_kn_err(parent, error);
}

static int kernfs_get_target_path(const struct kernfs_node *parent,
				  const struct kernfs_node *target, char *path)
{
	const struct kernfs_node *base, *kn;
#ifdef __SAFE_C__
	char *__bidi_indexable p = __safec_path_buf(path);
	char *__bidi_indexable s = p;
#else
	char *p = path;
	char *s = p;
#endif
	int len = 0;

	/* go up to the root, stop at the base */
	base = parent;
	while (kernfs_parent(base)) {
		kn = kernfs_parent(target);
		while (kernfs_parent(kn) && base != kn)
			kn = kernfs_parent(kn);

		if (base == kn)
			break;

		if ((s - p) + 3 >= PATH_MAX)
			return -ENAMETOOLONG;

		__unsafe {
			memcpy(s, "../", 4);
		}
		s += 3;
		base = kernfs_parent(base);
	}

	/* determine end of target string for reverse fillup */
	kn = target;
	while (kernfs_parent(kn) && kn != base) {
		len += strlen(kernfs_rcu_name(kn)) + 1;
		kn = kernfs_parent(kn);
	}

	/* check limits */
	if (len < 2)
		return -EINVAL;
	len--;
	if ((s - p) + len >= PATH_MAX)
		return -ENAMETOOLONG;

	/* reverse fillup of target string from target to base */
	kn = target;
	while (kernfs_parent(kn) && kn != base) {
		const char *name = kernfs_rcu_name(kn);
		int slen = strlen(name);

		len -= slen;
		__unsafe {
			memcpy(s + len, __null_terminated_to_indexable(name),
			       slen);
		}
		if (len)
			s[--len] = '/';

		kn = kernfs_parent(kn);
	}

	return 0;
}

static int kernfs_getlink(struct inode *inode, char *path)
{
	struct kernfs_node *kn = __safec_inode_kn(inode);
	struct kernfs_node *parent;
	struct kernfs_node *target;
	struct kernfs_root *root = kernfs_root(kn);
	int error;

	down_read(&root->kernfs_rwsem);
	parent = kernfs_parent(kn);
	target = __safec_symlink_target(kn);
	error = kernfs_get_target_path(parent, target, path);
	up_read(&root->kernfs_rwsem);

	return error;
}

static const char *kernfs_iop_get_link(struct dentry *dentry,
				       struct inode *inode,
				       struct delayed_call *done)
{
#ifdef __SAFE_C__
	char *_Owned __safec_nullable body;
#else
	char *body;
#endif
	int error;

	if (!dentry)
		return __safec_link_err(dentry, -ECHILD);
	body = kzalloc(PAGE_SIZE, GFP_KERNEL);
	if (!body)
		return __safec_link_err(dentry, -ENOMEM);
	error = kernfs_getlink(inode, body);
	if (unlikely(error < 0)) {
		__safec_free_link_body(body);
		return __safec_link_err(dentry, error);
	}
	return __safec_set_delayed_link(dentry, done, body);
}

const struct inode_operations kernfs_symlink_iops = {
	.listxattr	= kernfs_iop_listxattr,
	.get_link	= kernfs_iop_get_link,
	.setattr	= kernfs_iop_setattr,
	.getattr	= kernfs_iop_getattr,
	.permission	= kernfs_iop_permission,
};

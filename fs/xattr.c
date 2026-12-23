// SPDX-License-Identifier: GPL-2.0-only
/*
  File: fs/xattr.c

  Extended attribute handling.

  Copyright (C) 2001 by Andreas Gruenbacher <a.gruenbacher@computer.org>
  Copyright (C) 2001 SGI - Silicon Graphics, Inc <linux-xfs@oss.sgi.com>
  Copyright (c) 2004 Red Hat, Inc., James Morris <jmorris@redhat.com>
 */
#include <linux/fs.h>
#include <linux/filelock.h>
#include <linux/slab.h>
#include <linux/file.h>
#include <linux/xattr.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/security.h>
#include <linux/syscalls.h>
#include <linux/export.h>
#include <linux/fsnotify.h>
#include <linux/audit.h>
#include <linux/vmalloc.h>
#include <linux/posix_acl_xattr.h>
#include <linux/rhashtable.h>

#include <linux/uaccess.h>

#include "internal.h"

struct sx_key {
	const struct list_head *_Unchecked parent;
	const char *_Unchecked name;
};

#ifdef __SAFE_C__
static inline const char *__safec_advance_str(const char *s, size_t n)
{
	while (n-- && *s)
		s++;
	return s;
}

__unsafe static __always_inline struct super_block *
xattr_inode_sb(const struct inode *inode)
{
	return inode->i_sb;
}

static __always_inline struct super_block *
xattr_dentry_sb(const struct dentry *dentry)
{
	__unsafe {
		return dentry->d_sb;
	}
}

__unsafe static __always_inline void
xattr_dentry_lock(struct dentry *dentry)
{
	inode_lock(d_inode(dentry));
}

__unsafe static __always_inline void
xattr_dentry_unlock(struct dentry *dentry)
{
	inode_unlock(d_inode(dentry));
}

__unsafe static __always_inline const void *
xattr_maybe_convert_nscap(const struct mnt_idmap *idmap, struct dentry *dentry,
			  const char *name, const void *value, size_t *sizep,
			  int *errp)
{
	int error;

	*errp = 0;
	if (strcmp(name, XATTR_NAME_CAPS) != 0)
		return value;
	error = cap_convert_nscap(idmap, dentry, &value, *sizep);
	if (error < 0) {
		*errp = error;
		return value;
	}
	*sizep = error;
	return value;
}

static __always_inline void
xattr_free_converted_nscap(const void *orig, const void *val)
{
	__unsafe {
		if (val != orig)
			kfree(val);
	}
}

__unsafe static __always_inline struct inode *
xattr_d_inode(struct dentry *dentry)
{
	return d_inode(dentry);
}

__unsafe static __always_inline bool
xattr_has_unmapped_id(const struct mnt_idmap *idmap, const struct inode *inode)
{
	return HAS_UNMAPPED_ID(idmap, inode);
}

__unsafe static __always_inline const struct xattr_handler *
xattr_handler_err(const struct inode *anchor, long err)
{
	return __unsafe_forge_single(const struct xattr_handler *, ERR_PTR(err));
}

__unsafe static __always_inline const char *__null_terminated
xattr_get_prefix(const struct xattr_handler *handler)
{
	return __unsafe_forge_null_terminated(const char *,
					      xattr_prefix(handler));
}

__unsafe static __always_inline bool
xattr_handler_has_prefix(const struct xattr_handler *handler)
{
	return handler->prefix != NULL;
}

__unsafe static __always_inline const char *__safec_nullable __null_terminated
xattr_handler_list_name(const struct xattr_handler *handler, struct dentry *dentry)
{
	if (!handler->name || (handler->list && !handler->list(dentry)))
		return NULL;
	return __unsafe_forge_null_terminated(const char *, handler->name);
}

__unsafe static __always_inline int
xattr_generic_list_one(struct dentry *dentry,
		       const struct xattr_handler *handler,
		       char *base, size_t buffer_size, ssize_t *remaining)
{
	const char *__safec_nullable __null_terminated hname =
		xattr_handler_list_name(handler, dentry);
	char *_Unchecked __single __safec_nullable cur;
	ssize_t off;

	if (!hname)
		return 0;
	off = buffer_size - *remaining;
	cur = base ? __unsafe_forge_single(char *, (unsigned long)base + off) :
		     NULL;
	return xattr_list_one(&cur, remaining, hname);
}

__unsafe static __always_inline int
xattr_handler_call_set(const struct xattr_handler *handler,
		       const struct mnt_idmap *idmap, struct dentry *dentry,
		       struct inode *inode, const char *name,
		       const void *__safec_nullable value, size_t size, int flags)
{
	if (!handler->set)
		return -EOPNOTSUPP;
	if (size == 0 && !value)
		value = "";
	return handler->set(handler, idmap, dentry, inode, name, value,
			    size, flags);
}

__unsafe static __always_inline int
xattr_handler_call_remove_dentry(const struct xattr_handler *handler,
				 const struct mnt_idmap *idmap,
				 struct dentry *dentry, const char *name)
{
	if (!handler->set)
		return -EOPNOTSUPP;
	return handler->set(handler, idmap, dentry, d_inode(dentry), name,
			    NULL, 0, XATTR_REPLACE);
}

__unsafe static __always_inline ssize_t
xattr_handler_call_get(const struct xattr_handler *handler,
		       struct dentry *dentry, struct inode *inode,
		       const char *name, void *__safec_nullable value, size_t size)
{
	if (!handler->get)
		return -EOPNOTSUPP;
	return handler->get(handler, dentry, inode, name,
			    __unsafe_forge_single(void *, value), size);
}

__unsafe static __always_inline ssize_t
xattr_do_getsecurity(const struct mnt_idmap *idmap, struct inode *inode,
		     const char *name, void *__safec_nullable value, size_t size)
{
	void *__single __safec_nullable buffer = NULL;
	ssize_t len;

	if (!value || !size)
		return security_inode_getsecurity(idmap, inode, name,
						  &buffer, false);

	len = security_inode_getsecurity(idmap, inode, name, &buffer, true);
	if (len < 0)
		return len;
	if (size < len) {
		len = -ERANGE;
		goto out;
	}
	if (buffer)
		memcpy(__unsafe_forge_bidi_indexable(void *, value, len),
		       __unsafe_forge_bidi_indexable(const void *, buffer, len),
		       len);
out:
	kfree(buffer);
	return len;
}

__unsafe static __always_inline int
xattr_getxattr_alloc_finish(const struct xattr_handler *handler,
			    struct dentry *dentry, const char *name,
			    char *_Unchecked __safec_nullable *xattr_value,
			    size_t xattr_size, gfp_t flags)
{
	struct inode *inode = d_inode(dentry);
	char *value = *xattr_value;
	int error;

	if (!handler->get)
		return -EOPNOTSUPP;
	error = handler->get(handler, dentry, inode, name, NULL, 0);
	if (error < 0)
		return error;

	if (!value || error > xattr_size) {
		value = krealloc(*xattr_value, error + 1, flags);
		if (!value)
			return -ENOMEM;
		memset(value, 0, error + 1);
	}

	error = handler->get(handler, dentry, inode, name, value, error);
	*xattr_value = value;
	return error;
}

__unsafe static __always_inline ssize_t
xattr_vfs_listxattr_inode(struct dentry *dentry, char *list, size_t size)
{
	struct inode *inode = d_inode(dentry);
	ssize_t error;

	if (inode->i_op->listxattr)
		return inode->i_op->listxattr(dentry, list, size);

	{
		ssize_t remaining = size;

		error = security_inode_listsecurity(inode, &list, &remaining);
		if (error)
			return error;
		return size - remaining;
	}
}

__unsafe static __always_inline struct dentry *__safec_nullable
xattr_file_dentry(const struct file *f)
{
	return __unsafe_forge_single(struct dentry *__safec_nullable,
				     f->f_path.dentry);
}

__unsafe static __always_inline struct dentry *__safec_nullable
xattr_path_dentry(const struct path *path)
{
	return __unsafe_forge_single(struct dentry *__safec_nullable,
				     path->dentry);
}

__unsafe static __always_inline int
xattr_copy_value_from_user(struct kernel_xattr_ctx *ctx)
{
	void *kval = vmemdup_user(ctx->cvalue, ctx->size);

	if (IS_ERR(kval)) {
		ctx->kvalue = NULL;
		return PTR_ERR(kval);
	}
	ctx->kvalue = kval;
	return 0;
}

__unsafe static __always_inline void
xattr_kvfree_ctx_value(struct kernel_xattr_ctx *ctx)
{
	kvfree(ctx->kvalue);
}

__unsafe static __always_inline void
xattr_ctx_init_set(struct kernel_xattr_ctx *ctx, const void __user *cvalue,
		   struct xattr_name *kname)
{
	ctx->cvalue = cvalue;
	ctx->kname = kname;
}

__unsafe static __always_inline void
xattr_ctx_init_get(struct kernel_xattr_ctx *ctx, void __user *value,
		   size_t size, struct xattr_name *kname)
{
	memset(ctx, 0, sizeof(*ctx));
	ctx->value = value;
	ctx->size = size;
	ctx->kname = kname;
}

__unsafe static __always_inline struct xattr_name *
xattr_ctx_kname(struct kernel_xattr_ctx *ctx)
{
	return ctx->kname;
}

__unsafe static __always_inline const char *__null_terminated
xattr_kname_nt(const struct xattr_name *kname)
{
	return __unsafe_forge_null_terminated(const char *, kname->name);
}

__unsafe static __always_inline void
xattr_kvfree_owned(void *__safec_nullable _Owned ptr)
{
	kvfree(ptr);
}



static const char *__safec_nullable
strcmp_prefix(const char *a, const char *a_prefix)
#else
static const char *
strcmp_prefix(const char *a, const char *a_prefix)
#endif
{
	while (*a_prefix && *a == *a_prefix) {
		a++;
		a_prefix++;
	}
	return *a_prefix ? NULL : a;
}

/*
 * In order to implement different sets of xattr operations for each xattr
 * prefix, a filesystem should create a null-terminated array of struct
 * xattr_handler (one for each prefix) and hang a pointer to it off of the
 * s_xattr field of the superblock.
 */
#ifdef __SAFE_C__
__unsafe static inline const struct xattr_handler *__safec_nullable
__safec_sb_xattr_handler_at(const struct super_block *sb, size_t idx)
{
	const struct xattr_handler *__safec_nullable const *__unsafe_indexable p = sb->s_xattr;

	return p ? p[idx] : NULL;
}

#define for_each_sb_xattr_handler(sb, handler)				\
	for (size_t __xh_i = 0;						\
	     ((handler) = __safec_sb_xattr_handler_at((sb), __xh_i)) != NULL; \
	     __xh_i++)
#else
#define for_each_sb_xattr_handler(sb, handler)				\
	if ((sb)->s_xattr)						\
		for (const struct xattr_handler *const *__handlers = (sb)->s_xattr; \
		     ((handler) = *__handlers++) != NULL;)
#endif

/*
 * Find the xattr_handler with the matching prefix.
 */
static const struct xattr_handler *
xattr_resolve_name(struct inode *inode, const char *name, size_t *prefix_len)
{
	const struct xattr_handler *__safec_nullable handler;

	if (!(inode->i_opflags & IOP_XATTR)) {
		if (unlikely(is_bad_inode(inode))) {
#ifdef __SAFE_C__
			return xattr_handler_err(inode, -EIO);
#else
			return ERR_PTR(-EIO);
#endif
		}
#ifdef __SAFE_C__
		return xattr_handler_err(inode, -EOPNOTSUPP);
#else
		return ERR_PTR(-EOPNOTSUPP);
#endif
	}
#ifdef __SAFE_C__
	for_each_sb_xattr_handler(xattr_inode_sb(inode), handler) {
		const char *__null_terminated pfx = xattr_get_prefix(handler);
#else
	for_each_sb_xattr_handler(inode->i_sb, handler) {
		const char *pfx = xattr_prefix(handler);
#endif
		const char *__null_terminated __safec_nullable n;

		n = strcmp_prefix(name, pfx);
		if (n) {
#ifdef __SAFE_C__
			if (!xattr_handler_has_prefix(handler) ^ !*n) {
				if (*n)
					continue;
				return xattr_handler_err(inode, -EINVAL);
			}
#else
			if (!handler->prefix ^ !*n) {
				if (*n)
					continue;
				return ERR_PTR(-EINVAL);
			}
#endif
			*prefix_len = strlen(pfx);
			return handler;
		}
	}
#ifdef __SAFE_C__
	return xattr_handler_err(inode, -EOPNOTSUPP);
#else
	return ERR_PTR(-EOPNOTSUPP);
#endif
}

/**
 * may_write_xattr - check whether inode allows writing xattr
 * @idmap: idmap of the mount the inode was found from
 * @inode: the inode on which to set an xattr
 *
 * Check whether the inode allows writing xattrs. Specifically, we can never
 * set or remove an extended attribute on a read-only filesystem  or on an
 * immutable / append-only inode.
 *
 * We also need to ensure that the inode has a mapping in the mount to
 * not risk writing back invalid i_{g,u}id values.
 *
 * Return: On success zero is returned. On error a negative errno is returned.
 */
int may_write_xattr(const struct mnt_idmap *idmap, struct inode *inode)
{
	if (IS_IMMUTABLE(inode))
		return -EPERM;
	if (IS_APPEND(inode))
		return -EPERM;
#ifdef __SAFE_C__
	if (xattr_has_unmapped_id(idmap, inode))
		return -EPERM;
#else
	if (HAS_UNMAPPED_ID(idmap, inode))
		return -EPERM;
#endif
	return 0;
}

static inline int xattr_permission_error(int mask)
{
	if (mask & MAY_WRITE)
		return -EPERM;
	return -ENODATA;
}

/*
 * Check permissions for extended attribute access.  This is a bit complicated
 * because different namespaces have very different rules.
 */
static int
xattr_permission(const struct mnt_idmap *idmap, struct inode *inode,
		 const char *name, int mask)
{
	if (mask & MAY_WRITE) {
		int ret;

		ret = may_write_xattr(idmap, inode);
		if (ret)
			return ret;
	}

	/*
	 * No restriction for security.* and system.* from the VFS.  Decision
	 * on these is left to the underlying filesystem / security module.
	 */
	if (!strncmp(name, XATTR_SECURITY_PREFIX, XATTR_SECURITY_PREFIX_LEN) ||
	    !strncmp(name, XATTR_SYSTEM_PREFIX, XATTR_SYSTEM_PREFIX_LEN))
		return 0;

	/*
	 * The trusted.* namespace can only be accessed by privileged users.
	 */
	if (!strncmp(name, XATTR_TRUSTED_PREFIX, XATTR_TRUSTED_PREFIX_LEN)) {
		if (!capable(CAP_SYS_ADMIN))
			return xattr_permission_error(mask);
		return 0;
	}

	/*
	 * In the user.* namespace, only regular files and directories can have
	 * extended attributes. For sticky directories, only the owner and
	 * privileged users can write attributes.
	 */
	if (!strncmp(name, XATTR_USER_PREFIX, XATTR_USER_PREFIX_LEN)) {
		switch (inode->i_mode & S_IFMT) {
		case S_IFREG:
			break;
		case S_IFDIR:
			if (!(inode->i_mode & S_ISVTX))
				break;
			if (!(mask & MAY_WRITE))
				break;
			if (inode_owner_or_capable(idmap, inode))
				break;
			return -EPERM;
		case S_IFSOCK:
			break;
		default:
			return xattr_permission_error(mask);
		}
	}

	return inode_permission(idmap, inode, mask);
}

/*
 * Look for any handler that deals with the specified namespace.
 */
int
xattr_supports_user_prefix(struct inode *inode)
{
	const struct xattr_handler *__safec_nullable handler;

	if (!(inode->i_opflags & IOP_XATTR)) {
		if (unlikely(is_bad_inode(inode)))
			return -EIO;
		return -EOPNOTSUPP;
	}

#ifdef __SAFE_C__
	for_each_sb_xattr_handler(xattr_inode_sb(inode), handler) {
		const char *__null_terminated pfx = xattr_get_prefix(handler);

		if (!strncmp(pfx, XATTR_USER_PREFIX, XATTR_USER_PREFIX_LEN))
			return 0;
	}
#else
	for_each_sb_xattr_handler(inode->i_sb, handler) {
		if (!strncmp(xattr_prefix(handler), XATTR_USER_PREFIX,
			     XATTR_USER_PREFIX_LEN))
			return 0;
	}
#endif

	return -EOPNOTSUPP;
}
EXPORT_SYMBOL(xattr_supports_user_prefix);

#ifdef __SAFE_C__
__unsafe static __always_inline int
xattr_resolve_and_get_alloc(struct dentry *dentry, const char *name,
			    char *_Unchecked __safec_nullable *xattr_value,
			    size_t xattr_size, gfp_t flags)
{
	size_t prefix_len = 0;
	const struct xattr_handler *handler =
		xattr_resolve_name(xattr_d_inode(dentry), name, &prefix_len);

	if (IS_ERR(handler))
		return PTR_ERR(handler);
	name = __safec_advance_str(name, prefix_len);
	return xattr_getxattr_alloc_finish(handler, dentry, name, xattr_value,
					   xattr_size, flags);
}

__unsafe static __always_inline ssize_t
xattr_resolve_and_call_get(struct dentry *dentry, struct inode *inode,
			   const char *name, void *__safec_nullable value,
			   size_t size)
{
	size_t prefix_len = 0;
	const struct xattr_handler *handler =
		xattr_resolve_name(inode, name, &prefix_len);

	if (IS_ERR(handler))
		return PTR_ERR(handler);
	name = __safec_advance_str(name, prefix_len);
	return xattr_handler_call_get(handler, dentry, inode, name,
				      value, size);
}

__unsafe static __always_inline int
xattr_resolve_and_call_remove(const struct mnt_idmap *idmap,
			      struct dentry *dentry, const char *name)
{
	size_t prefix_len = 0;
	const struct xattr_handler *handler =
		xattr_resolve_name(xattr_d_inode(dentry), name, &prefix_len);

	if (IS_ERR(handler))
		return PTR_ERR(handler);
	name = __safec_advance_str(name, prefix_len);
	return xattr_handler_call_remove_dentry(handler, idmap, dentry, name);
}

__unsafe static __always_inline ssize_t
xattr_generic_list_all(struct dentry *dentry, char *buffer, size_t buffer_size)
{
	const struct xattr_handler *__safec_nullable handler;
	ssize_t remaining_size = buffer_size;

	for_each_sb_xattr_handler(xattr_dentry_sb(dentry), handler) {
		int err = xattr_generic_list_one(dentry, handler, buffer,
						 buffer_size, &remaining_size);
		if (err)
			return err;
	}
	return buffer_size - remaining_size;
}

__unsafe static __always_inline int
xattr_resolve_and_call_set(const struct mnt_idmap *idmap, struct dentry *dentry,
			   struct inode *inode, const char *name,
			   const void *__safec_nullable value, size_t size,
			   int flags)
{
	size_t prefix_len = 0;
	const struct xattr_handler *handler =
		xattr_resolve_name(inode, name, &prefix_len);

	if (IS_ERR(handler))
		return PTR_ERR(handler);
	name = __safec_advance_str(name, prefix_len);
	return xattr_handler_call_set(handler, idmap, dentry, inode, name,
				      value, size, flags);
}

__unsafe static __always_inline int
xattr_set_dentry_call(const struct mnt_idmap *idmap, struct dentry *dentry,
		      const char *name, const void *value, size_t size,
		      int flags)
{
	return __vfs_setxattr(idmap, dentry, xattr_d_inode(dentry), name,
			      value, size, flags);
}

__unsafe static __always_inline ssize_t
xattr_get_dentry_call(struct dentry *dentry, const char *name,
		      void *value, size_t size)
{
	return __vfs_getxattr(dentry, xattr_d_inode(dentry), name, value, size);
}
#endif

int
__vfs_setxattr(const struct mnt_idmap *idmap, struct dentry *dentry,
	       struct inode *inode, const char *name, const void *value,
	       size_t size, int flags)
{
	const struct xattr_handler *handler;
	size_t prefix_len = 0;

	if (is_posix_acl_xattr(name))
		return -EOPNOTSUPP;

#ifdef __SAFE_C__
	return xattr_resolve_and_call_set(idmap, dentry, inode, name,
					  value, size, flags);
#else
	handler = xattr_resolve_name(inode, name, &prefix_len);
	if (IS_ERR(handler))
		return PTR_ERR(handler);
	name += prefix_len;
	if (!handler->set)
		return -EOPNOTSUPP;
	if (size == 0)
		value = "";  /* empty EA, do not remove */
	return handler->set(handler, idmap, dentry, inode, name, value,
			    size, flags);
#endif
}
EXPORT_SYMBOL(__vfs_setxattr);

/**
 *  __vfs_setxattr_noperm - perform setxattr operation without performing
 *  permission checks.
 *
 *  @idmap: idmap of the mount the inode was found from
 *  @dentry: object to perform setxattr on
 *  @name: xattr name to set
 *  @value: value to set @name to
 *  @size: size of @value
 *  @flags: flags to pass into filesystem operations
 *
 *  returns the result of the internal setxattr or setsecurity operations.
 *
 *  This function requires the caller to lock the inode's i_rwsem before it
 *  is executed. It also assumes that the caller will make the appropriate
 *  permission checks.
 */
int __vfs_setxattr_noperm(const struct mnt_idmap *idmap,
			  struct dentry *dentry, const char *name,
			  const void *value, size_t size, int flags)
{
#ifdef __SAFE_C__
	struct inode *inode = xattr_d_inode(dentry);
#else
	struct inode *inode = d_inode(dentry);
#endif
	int error = -EAGAIN;
	int issec = !strncmp(name, XATTR_SECURITY_PREFIX,
				   XATTR_SECURITY_PREFIX_LEN);

	if (issec)
		inode->i_flags &= ~S_NOSEC;
	if (inode->i_opflags & IOP_XATTR) {
#ifdef __SAFE_C__
		error = xattr_set_dentry_call(idmap, dentry, name,
					      value, size, flags);
#else
		error = __vfs_setxattr(idmap, dentry, inode, name, value,
				       size, flags);
#endif
		if (!error) {
			fsnotify_xattr(dentry);
			security_inode_post_setxattr(dentry, name, value,
						     size, flags);
		}
	} else {
		if (unlikely(is_bad_inode(inode)))
			return -EIO;
	}
	if (error == -EAGAIN) {
		error = -EOPNOTSUPP;

		if (issec) {
#ifdef __SAFE_C__
			const char *__null_terminated suffix =
				__safec_advance_str(name, XATTR_SECURITY_PREFIX_LEN);
#else
			const char *suffix = name + XATTR_SECURITY_PREFIX_LEN;
#endif

#ifdef __SAFE_C__
			error = security_inode_setsecurity(xattr_d_inode(dentry),
							   suffix, value,
							   size, flags);
#else
			error = security_inode_setsecurity(inode, suffix, value,
							   size, flags);
#endif
			if (!error)
				fsnotify_xattr(dentry);
		}
	}

	return error;
}

/**
 * __vfs_setxattr_locked - set an extended attribute while holding the inode
 * lock
 *
 *  @idmap: idmap of the mount of the target inode
 *  @dentry: object to perform setxattr on
 *  @name: xattr name to set
 *  @value: value to set @name to
 *  @size: size of @value
 *  @flags: flags to pass into filesystem operations
 *  @delegated_inode: on return, will contain an inode pointer that
 *  a delegation was broken on, NULL if none.
 */
int
__vfs_setxattr_locked(const struct mnt_idmap *idmap, struct dentry *dentry,
		      const char *name, const void *value, size_t size,
		      int flags, struct delegated_inode *delegated_inode)
{
#ifdef __SAFE_C__
	struct inode *inode = xattr_d_inode(dentry);
#else
	struct inode *inode = d_inode(dentry);
#endif
	int error;

	error = xattr_permission(idmap, inode, name, MAY_WRITE);
	if (error)
		return error;

	error = security_inode_setxattr(idmap, dentry, name, value, size,
					flags);
	if (error)
		goto out;

#ifdef __SAFE_C__
	error = try_break_deleg(xattr_d_inode(dentry), 0, delegated_inode);
#else
	error = try_break_deleg(d_inode(dentry), 0, delegated_inode);
#endif
	if (error)
		goto out;

	error = __vfs_setxattr_noperm(idmap, dentry, name, value,
				      size, flags);

out:
	return error;
}
EXPORT_SYMBOL_GPL(__vfs_setxattr_locked);

int
vfs_setxattr(const struct mnt_idmap *idmap, struct dentry *dentry,
	     const char *name, const void *value, size_t size, int flags)
{
#ifdef __SAFE_C__
	struct delegated_inode delegated_inode = { };
	const void *__single orig_value = value;
	int error;

	value = xattr_maybe_convert_nscap(idmap, dentry, name, value,
					  &size, &error);
	if (error < 0)
		return error;

retry_deleg:
	xattr_dentry_lock(dentry);
	error = __vfs_setxattr_locked(idmap, dentry, name, value, size,
				      flags, &delegated_inode);
	xattr_dentry_unlock(dentry);

	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}
	xattr_free_converted_nscap(orig_value, value);

	return error;
#else
	struct inode *inode = d_inode(dentry);
	struct delegated_inode delegated_inode = { };
	const void *__single orig_value = value;
	int error;

	if (strcmp(name, XATTR_NAME_CAPS) == 0) {
		error = cap_convert_nscap(idmap, dentry, &value, size);
		if (error < 0)
			return error;
		size = error;
	}

retry_deleg:
	inode_lock(inode);
	error = __vfs_setxattr_locked(idmap, dentry, name, value, size,
				      flags, &delegated_inode);
	inode_unlock(inode);

	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}
	if (value != orig_value)
		kfree(value);

	return error;
#endif
}
EXPORT_SYMBOL_GPL(vfs_setxattr);

static ssize_t
xattr_getsecurity(const struct mnt_idmap *idmap, struct inode *inode,
		  const char *name, void *value, size_t size)
{
#ifdef __SAFE_C__
	return xattr_do_getsecurity(idmap, inode, name, value, size);
#else
	void *buffer = NULL;
	ssize_t len;

	if (!value || !size) {
		len = security_inode_getsecurity(idmap, inode, name,
						 &buffer, false);
		goto out_noalloc;
	}

	len = security_inode_getsecurity(idmap, inode, name, &buffer,
					 true);
	if (len < 0)
		return len;
	if (size < len) {
		len = -ERANGE;
		goto out;
	}
	memcpy(value, buffer, len);
out:
	kfree(buffer);
out_noalloc:
	return len;
#endif
}

/*
 * vfs_getxattr_alloc - allocate memory, if necessary, before calling getxattr
 *
 * Allocate memory, if not already allocated, or re-allocate correct size,
 * before retrieving the extended attribute.  The xattr value buffer should
 * always be freed by the caller, even on error.
 *
 * Returns the result of alloc, if failed, or the getxattr operation.
 */
int
vfs_getxattr_alloc(const struct mnt_idmap *idmap, struct dentry *dentry,
		   const char *name,
		   char *_Unchecked __safec_nullable *xattr_value,
		   size_t xattr_size, gfp_t flags)
{
	const struct xattr_handler *handler;
#ifdef __SAFE_C__
	struct inode *inode = xattr_d_inode(dentry);
#else
	struct inode *inode = d_inode(dentry);
#endif
	int error;

	size_t prefix_len = 0;

	error = xattr_permission(idmap, inode, name, MAY_READ);
	if (error)
		return error;

#ifdef __SAFE_C__
	return xattr_resolve_and_get_alloc(dentry, name, xattr_value,
					   xattr_size, flags);
#else
	handler = xattr_resolve_name(inode, name, &prefix_len);
	if (IS_ERR(handler))
		return PTR_ERR(handler);
	char *__safec_nullable value = *xattr_value;
	name += prefix_len;
	if (!handler->get)
		return -EOPNOTSUPP;
	error = handler->get(handler, dentry, inode, name, NULL, 0);
	if (error < 0)
		return error;

	if (!value || (error > xattr_size)) {
		value = krealloc(*xattr_value, error + 1, flags);
		if (!value)
			return -ENOMEM;
		memset(value, 0, error + 1);
	}

	error = handler->get(handler, dentry, inode, name, value, error);
	*xattr_value = value;
	return error;
#endif
}

ssize_t
__vfs_getxattr(struct dentry *dentry, struct inode *inode, const char *name,
	       void *__safec_nullable value, size_t size)
{
	const struct xattr_handler *handler;
	size_t prefix_len = 0;

	if (is_posix_acl_xattr(name))
		return -EOPNOTSUPP;

#ifdef __SAFE_C__
	return xattr_resolve_and_call_get(dentry, inode, name, value, size);
#else
	handler = xattr_resolve_name(inode, name, &prefix_len);
	if (IS_ERR(handler))
		return PTR_ERR(handler);
	name += prefix_len;
	if (!handler->get)
		return -EOPNOTSUPP;
	return handler->get(handler, dentry, inode, name, value, size);
#endif
}
EXPORT_SYMBOL(__vfs_getxattr);

ssize_t
vfs_getxattr(const struct mnt_idmap *idmap, struct dentry *dentry,
	     const char *name, void *value, size_t size)
{
#ifdef __SAFE_C__
	struct inode *inode = xattr_d_inode(dentry);
#else
	struct inode *inode = d_inode(dentry);
#endif
	int error;

	error = xattr_permission(idmap, inode, name, MAY_READ);
	if (error)
		return error;

	error = security_inode_getxattr(dentry, name);
	if (error)
		return error;

	if (!strncmp(name, XATTR_SECURITY_PREFIX,
				XATTR_SECURITY_PREFIX_LEN)) {
#ifdef __SAFE_C__
		const char *__null_terminated suffix =
			__safec_advance_str(name, XATTR_SECURITY_PREFIX_LEN);
		int ret = xattr_getsecurity(idmap, xattr_d_inode(dentry),
					    suffix, value, size);
#else
		const char *suffix = name + XATTR_SECURITY_PREFIX_LEN;
		int ret = xattr_getsecurity(idmap, inode, suffix, value,
					    size);
#endif
		/*
		 * Only overwrite the return value if a security module
		 * is actually active.
		 */
		if (ret == -EOPNOTSUPP)
			goto nolsm;
		return ret;
	}
nolsm:
#ifdef __SAFE_C__
	return xattr_get_dentry_call(dentry, name, value, size);
#else
	return __vfs_getxattr(dentry, inode, name, value, size);
#endif
}
EXPORT_SYMBOL_GPL(vfs_getxattr);

/**
 * vfs_listxattr - retrieve \0 separated list of xattr names
 * @dentry: the dentry from whose inode the xattr names are retrieved
 * @list: buffer to store xattr names into
 * @size: size of the buffer
 *
 * This function returns the names of all xattrs associated with the
 * inode of @dentry.
 *
 * Note, for legacy reasons the vfs_listxattr() function lists POSIX
 * ACLs as well. Since POSIX ACLs are decoupled from IOP_XATTR the
 * vfs_listxattr() function doesn't check for this flag since a
 * filesystem could implement POSIX ACLs without implementing any other
 * xattrs.
 *
 * However, since all codepaths that remove IOP_XATTR also assign of
 * inode operations that either don't implement or implement a stub
 * ->listxattr() operation.
 *
 * Return: On success, the size of the buffer that was used. On error a
 *         negative error code.
 */
ssize_t
vfs_listxattr(struct dentry *dentry, char *list, size_t size)
{
#ifdef __SAFE_C__
	ssize_t error;

	error = security_inode_listxattr(dentry);
	if (error)
		return error;

	return xattr_vfs_listxattr_inode(dentry, list, size);
#else
	struct inode *inode = d_inode(dentry);
	ssize_t error;

	error = security_inode_listxattr(dentry);
	if (error)
		return error;

	if (inode->i_op->listxattr) {
		error = inode->i_op->listxattr(dentry, list, size);
	} else {
		ssize_t remaining = size;

		error = security_inode_listsecurity(inode, &list, &remaining);
		if (error)
			return error;
		error = size - remaining;
	}
	return error;
#endif
}
EXPORT_SYMBOL_GPL(vfs_listxattr);

int
__vfs_removexattr(const struct mnt_idmap *idmap, struct dentry *dentry,
		  const char *name)
{
#ifdef __SAFE_C__
	struct inode *inode = xattr_d_inode(dentry);
#else
	struct inode *inode = d_inode(dentry);
#endif
	const struct xattr_handler *handler;
	size_t prefix_len = 0;

	if (is_posix_acl_xattr(name))
		return -EOPNOTSUPP;

#ifdef __SAFE_C__
	return xattr_resolve_and_call_remove(idmap, dentry, name);
#else
	handler = xattr_resolve_name(inode, name, &prefix_len);
	if (IS_ERR(handler))
		return PTR_ERR(handler);
	name += prefix_len;
	if (!handler->set)
		return -EOPNOTSUPP;
	return handler->set(handler, idmap, dentry, inode, name, NULL, 0,
			    XATTR_REPLACE);
#endif
}
EXPORT_SYMBOL(__vfs_removexattr);

/**
 * __vfs_removexattr_locked - set an extended attribute while holding the inode
 * lock
 *
 *  @idmap: idmap of the mount of the target inode
 *  @dentry: object to perform setxattr on
 *  @name: name of xattr to remove
 *  @delegated_inode: on return, will contain an inode pointer that
 *  a delegation was broken on, NULL if none.
 */
int
__vfs_removexattr_locked(const struct mnt_idmap *idmap,
			 struct dentry *dentry, const char *name,
			 struct delegated_inode *delegated_inode)
{
#ifdef __SAFE_C__
	struct inode *inode = xattr_d_inode(dentry);
#else
	struct inode *inode = d_inode(dentry);
#endif
	int error;

	error = xattr_permission(idmap, inode, name, MAY_WRITE);
	if (error)
		return error;

	error = security_inode_removexattr(idmap, dentry, name);
	if (error)
		goto out;

#ifdef __SAFE_C__
	error = try_break_deleg(xattr_d_inode(dentry), 0, delegated_inode);
#else
	error = try_break_deleg(d_inode(dentry), 0, delegated_inode);
#endif
	if (error)
		goto out;

	error = __vfs_removexattr(idmap, dentry, name);
	if (error)
		return error;

	fsnotify_xattr(dentry);
	security_inode_post_removexattr(dentry, name);

out:
	return error;
}
EXPORT_SYMBOL_GPL(__vfs_removexattr_locked);

int
vfs_removexattr(const struct mnt_idmap *idmap, struct dentry *dentry,
		const char *name)
{
#ifdef __SAFE_C__
	struct delegated_inode delegated_inode = { };
	int error;

retry_deleg:
	xattr_dentry_lock(dentry);
	error = __vfs_removexattr_locked(idmap, dentry,
					 name, &delegated_inode);
	xattr_dentry_unlock(dentry);

	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}

	return error;
#else
	struct inode *inode = d_inode(dentry);
	struct delegated_inode delegated_inode = { };
	int error;

retry_deleg:
	inode_lock(inode);
	error = __vfs_removexattr_locked(idmap, dentry,
					 name, &delegated_inode);
	inode_unlock(inode);

	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}

	return error;
#endif
}
EXPORT_SYMBOL_GPL(vfs_removexattr);

int import_xattr_name(struct xattr_name *kname, const char __user *name)
{
	int error = strncpy_from_user(kname->name, name,
					sizeof(kname->name));
	if (error == 0 || error == sizeof(kname->name))
		return -ERANGE;
	if (error < 0)
		return error;
	return 0;
}

/*
 * Extended attribute SET operations
 */

int setxattr_copy(const char __user *name, struct kernel_xattr_ctx *ctx)
{
	int error;

	if (ctx->flags & ~(XATTR_CREATE|XATTR_REPLACE))
		return -EINVAL;

#ifdef __SAFE_C__
	error = import_xattr_name(xattr_ctx_kname(ctx), name);
#else
	error = import_xattr_name(ctx->kname, name);
#endif
	if (error)
		return error;

	if (ctx->size) {
		if (ctx->size > XATTR_SIZE_MAX)
			return -E2BIG;

#ifdef __SAFE_C__
		error = xattr_copy_value_from_user(ctx);
#else
		ctx->kvalue = vmemdup_user(ctx->cvalue, ctx->size);
		if (IS_ERR(ctx->kvalue)) {
			error = PTR_ERR(ctx->kvalue);
			ctx->kvalue = NULL;
		}
#endif
	}

	return error;
}

#ifdef __SAFE_C__
__unsafe static int do_setxattr(const struct mnt_idmap *idmap,
				struct dentry *dentry,
				struct kernel_xattr_ctx *ctx)
{
	const char *__null_terminated name =
		__unsafe_forge_null_terminated(const char *, ctx->kname->name);

	if (is_posix_acl_xattr(name))
		return do_set_acl(idmap, dentry, name, ctx->kvalue, ctx->size);

	return vfs_setxattr(idmap, dentry, name,
			ctx->kvalue, ctx->size, ctx->flags);
}

__unsafe static int
xattr_do_path_setxattr(struct path *path, struct kernel_xattr_ctx *ctx)
{
	struct vfsmount *__safec_nullable mnt = path->mnt;
	struct dentry *__safec_nullable dentry = path->dentry;
	int error;

	if (!mnt || !dentry)
		return -ENOENT;

	error = mnt_want_write(mnt);
	if (!error) {
		error = do_setxattr(mnt_idmap(mnt), dentry, ctx);
		mnt_drop_write(mnt);
	}
	return error;
}
#else
static int do_setxattr(const struct mnt_idmap *idmap, struct dentry *dentry,
		struct kernel_xattr_ctx *ctx)
{
	if (is_posix_acl_xattr(ctx->kname->name))
		return do_set_acl(idmap, dentry, ctx->kname->name,
				  ctx->kvalue, ctx->size);

	return vfs_setxattr(idmap, dentry, ctx->kname->name,
			ctx->kvalue, ctx->size, ctx->flags);
}
#endif

#ifdef __SAFE_C__
__unsafe static int
xattr_file_do_setxattr(struct file *f, struct kernel_xattr_ctx *ctx)
{
	struct dentry *__safec_nullable dentry = f->f_path.dentry;
	int error;

	if (!dentry)
		return -ENOENT;

	error = mnt_want_write_file(f);
	if (!error) {
		audit_file(f);
		error = do_setxattr(file_mnt_idmap(f), dentry, ctx);
		mnt_drop_write_file(f);
	}
	return error;
}
#endif

int file_setxattr(struct file *f, struct kernel_xattr_ctx *ctx)
{
#ifdef __SAFE_C__
	return xattr_file_do_setxattr(f, ctx);
#else
	struct dentry *__safec_nullable dentry = f->f_path.dentry;
	int error;

	if (!dentry)
		return -ENOENT;

	error = mnt_want_write_file(f);
	if (!error) {
		audit_file(f);
		error = do_setxattr(file_mnt_idmap(f), dentry, ctx);
		mnt_drop_write_file(f);
	}
	return error;
#endif
}

int filename_setxattr(int dfd, struct filename *filename,
		      unsigned int lookup_flags, struct kernel_xattr_ctx *ctx)
{
	struct path path;
#ifndef __SAFE_C__
	struct vfsmount *mnt;
	struct dentry *dentry;
#endif
	int error;

retry:
	error = filename_lookup(dfd, filename, lookup_flags, &path, NULL);
	if (error)
		return error;
#ifdef __SAFE_C__
	error = xattr_do_path_setxattr(&path, ctx);
#else
	mnt = path.mnt;
	dentry = path.dentry;
	if (!mnt || !dentry) {
		path_put(&path);
		return -ENOENT;
	}
	error = mnt_want_write(mnt);
	if (!error) {
		error = do_setxattr(mnt_idmap(mnt), dentry, ctx);
		mnt_drop_write(mnt);
	}
#endif
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

#ifdef __SAFE_C__
__unsafe static int
xattr_dispatch_setxattrat(int dfd, const char __user *pathname,
			  unsigned int at_flags, unsigned int lookup_flags,
			  struct kernel_xattr_ctx *ctx)
{
	struct filename *__safec_nullable filename =
		getname_maybe_null(pathname, at_flags);
	int error;

	if (!filename && dfd >= 0) {
		struct fd f = fdget(dfd);

		if (fd_empty(f))
			error = -EBADF;
		else
			error = file_setxattr(fd_file(f), ctx);
		fdput(f);
	} else {
		error = filename_setxattr(dfd, filename, lookup_flags, ctx);
	}
	if (filename)
		putname(filename);
	return error;
}
#endif

static int path_setxattrat(int dfd, const char __user *pathname,
			   unsigned int at_flags, const char __user *name,
			   const void __user *value, size_t size, int flags)
{
	struct xattr_name kname;
	struct kernel_xattr_ctx ctx = {
		.kvalue	= NULL,
		.size	= size,
		.flags	= flags,
	};
	unsigned int lookup_flags = 0;
	int error;

#ifdef __SAFE_C__
	xattr_ctx_init_set(&ctx, value, &kname);
#else
	ctx.cvalue = value;
	ctx.kname = &kname;
#endif
	if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
		return -EINVAL;

	if (!(at_flags & AT_SYMLINK_NOFOLLOW))
		lookup_flags = LOOKUP_FOLLOW;

	error = setxattr_copy(name, &ctx);
	if (error)
		return error;

#ifdef __SAFE_C__
	error = xattr_dispatch_setxattrat(dfd, pathname, at_flags,
					    lookup_flags, &ctx);
	xattr_kvfree_ctx_value(&ctx);
#else
	CLASS(filename_maybe_null, filename)(pathname, at_flags);
	if (!filename && dfd >= 0) {
		CLASS(fd, f)(dfd);
		if (fd_empty(f))
			error = -EBADF;
		else
			error = file_setxattr(fd_file(f), &ctx);
	} else {
		error = filename_setxattr(dfd, filename, lookup_flags, &ctx);
	}
	kvfree(ctx.kvalue);
#endif
	return error;
}

#ifdef __SAFE_C__
__unsafe static int
xattr_setxattrat_u64(int dfd, const char __user *pathname,
		     unsigned int at_flags, const char __user *name,
		     u64 value, size_t size, int flags)
{
	return path_setxattrat(dfd, pathname, at_flags, name,
			       __unsafe_forge_single(const void __user *,
						     u64_to_user_ptr(value)),
			       size, flags);
}
#endif

SYSCALL_DEFINE6(setxattrat, int, dfd, const char __user *, pathname, unsigned int, at_flags,
		const char __user *, name, const struct xattr_args __user *, uargs,
		size_t, usize)
{
	struct xattr_args args = {};
	int error;

	BUILD_BUG_ON(sizeof(struct xattr_args) < XATTR_ARGS_SIZE_VER0);
	BUILD_BUG_ON(sizeof(struct xattr_args) != XATTR_ARGS_SIZE_LATEST);

	if (unlikely(usize < XATTR_ARGS_SIZE_VER0))
		return -EINVAL;
	if (usize > PAGE_SIZE)
		return -E2BIG;

	error = copy_struct_from_user(&args, sizeof(args), uargs, usize);
	if (error)
		return error;

#ifdef __SAFE_C__
	return xattr_setxattrat_u64(dfd, pathname, at_flags, name,
				    args.value, args.size, args.flags);
#else
	return path_setxattrat(dfd, pathname, at_flags, name,
			       u64_to_user_ptr(args.value),
			       args.size, args.flags);
#endif
}

SYSCALL_DEFINE5(setxattr, const char __user *, pathname,
		const char __user *, name, const void __user *, value,
		size_t, size, int, flags)
{
	return path_setxattrat(AT_FDCWD, pathname, 0, name, value, size, flags);
}

SYSCALL_DEFINE5(lsetxattr, const char __user *, pathname,
		const char __user *, name, const void __user *, value,
		size_t, size, int, flags)
{
	return path_setxattrat(AT_FDCWD, pathname, AT_SYMLINK_NOFOLLOW, name,
			       value, size, flags);
}

SYSCALL_DEFINE5(fsetxattr, int, fd, const char __user *, name,
		const void __user *,value, size_t, size, int, flags)
{
#ifdef __SAFE_C__
	__unsafe {
		return path_setxattrat(fd, 0, AT_EMPTY_PATH, name,
				       value, size, flags);
	}
#else
	return path_setxattrat(fd, NULL, AT_EMPTY_PATH, name,
			       value, size, flags);
#endif
}

/*
 * Extended attribute GET operations
 */
#ifdef __SAFE_C__
__unsafe static ssize_t
do_getxattr(const struct mnt_idmap *idmap, struct dentry *d,
	    struct kernel_xattr_ctx *ctx)
{
	ssize_t error;
	const char *__null_terminated kname =
		__unsafe_forge_null_terminated(const char *, ctx->kname->name);
	void *kvalue = NULL;

	if (ctx->size) {
		if (ctx->size > XATTR_SIZE_MAX)
			ctx->size = XATTR_SIZE_MAX;
		kvalue = kvzalloc(ctx->size, GFP_KERNEL);
		if (!kvalue)
			return -ENOMEM;
	}

	if (is_posix_acl_xattr(kname))
		error = do_get_acl(idmap, d, kname, kvalue, ctx->size);
	else
		error = vfs_getxattr(idmap, d, kname, kvalue, ctx->size);
	if (error > 0) {
		if (ctx->size && kvalue && copy_to_user(ctx->value, kvalue, error))
			error = -EFAULT;
	} else if (error == -ERANGE && ctx->size >= XATTR_SIZE_MAX) {
		/* The file system tried to returned a value bigger
		   than XATTR_SIZE_MAX bytes. Not possible. */
		error = -E2BIG;
	}

	kvfree(kvalue);
	return error;
}

__unsafe static ssize_t
xattr_do_path_getxattr(struct path *path, struct kernel_xattr_ctx *ctx)
{
	struct vfsmount *__safec_nullable mnt = path->mnt;
	struct dentry *__safec_nullable dentry = path->dentry;

	if (!mnt || !dentry)
		return -ENOENT;
	return do_getxattr(mnt_idmap(mnt), dentry, ctx);
}
#else
static ssize_t
do_getxattr(const struct mnt_idmap *idmap, struct dentry *d,
	struct kernel_xattr_ctx *ctx)
{
	ssize_t error;
	char *kname = ctx->kname->name;
	void *kvalue = NULL;

	if (ctx->size) {
		if (ctx->size > XATTR_SIZE_MAX)
			ctx->size = XATTR_SIZE_MAX;
		kvalue = kvzalloc(ctx->size, GFP_KERNEL);
		if (!kvalue)
			return -ENOMEM;
	}

	if (is_posix_acl_xattr(kname))
		error = do_get_acl(idmap, d, kname, kvalue, ctx->size);
	else
		error = vfs_getxattr(idmap, d, kname, kvalue, ctx->size);
	if (error > 0) {
		if (ctx->size && copy_to_user(ctx->value, kvalue, error))
			error = -EFAULT;
	} else if (error == -ERANGE && ctx->size >= XATTR_SIZE_MAX) {
		/* The file system tried to returned a value bigger
		   than XATTR_SIZE_MAX bytes. Not possible. */
		error = -E2BIG;
	}

	kvfree(kvalue);
	return error;
}
#endif

#ifdef __SAFE_C__
__unsafe static ssize_t
xattr_file_do_getxattr(struct file *f, struct kernel_xattr_ctx *ctx)
{
	struct dentry *__safec_nullable dentry = f->f_path.dentry;

	if (!dentry)
		return -ENOENT;
	audit_file(f);
	return do_getxattr(file_mnt_idmap(f), dentry, ctx);
}
#endif

ssize_t file_getxattr(struct file *f, struct kernel_xattr_ctx *ctx)
{
#ifdef __SAFE_C__
	return xattr_file_do_getxattr(f, ctx);
#else
	struct dentry *__safec_nullable dentry = f->f_path.dentry;

	if (!dentry)
		return -ENOENT;
	audit_file(f);
	return do_getxattr(file_mnt_idmap(f), dentry, ctx);
#endif
}

ssize_t filename_getxattr(int dfd, struct filename *filename,
			  unsigned int lookup_flags, struct kernel_xattr_ctx *ctx)
{
	struct path path;
#ifndef __SAFE_C__
	struct vfsmount *mnt;
	struct dentry *dentry;
#endif
	ssize_t error;
retry:
	error = filename_lookup(dfd, filename, lookup_flags, &path, NULL);
	if (error)
		return error;
#ifdef __SAFE_C__
	error = xattr_do_path_getxattr(&path, ctx);
#else
	mnt = path.mnt;
	dentry = path.dentry;
	if (!mnt || !dentry) {
		path_put(&path);
		return -ENOENT;
	}
	error = do_getxattr(mnt_idmap(mnt), dentry, ctx);
#endif
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

#ifdef __SAFE_C__
__unsafe static ssize_t
xattr_dispatch_getxattrat(int dfd, const char __user *pathname,
			  unsigned int at_flags, struct kernel_xattr_ctx *ctx)
{
	struct filename *__safec_nullable filename =
		getname_maybe_null(pathname, at_flags);
	ssize_t error;

	if (!filename && dfd >= 0) {
		struct fd f = fdget(dfd);

		if (fd_empty(f))
			error = -EBADF;
		else
			error = file_getxattr(fd_file(f), ctx);
		fdput(f);
	} else {
		int lookup_flags = (at_flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;

		error = filename_getxattr(dfd, filename, lookup_flags, ctx);
	}
	if (filename)
		putname(filename);
	return error;
}
#endif

static ssize_t path_getxattrat(int dfd, const char __user *pathname,
			       unsigned int at_flags, const char __user *name,
			       void __user *value, size_t size)
{
	struct xattr_name kname;
#ifdef __SAFE_C__
	struct kernel_xattr_ctx ctx;
#else
	struct kernel_xattr_ctx ctx = {
		.size     = size,
		.flags    = 0,
	};
#endif
	ssize_t error;

#ifdef __SAFE_C__
	xattr_ctx_init_get(&ctx, value, size, &kname);
#else
	ctx.value = value;
	ctx.kname = &kname;
#endif
	if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
		return -EINVAL;

	error = import_xattr_name(&kname, name);
	if (error)
		return error;

#ifdef __SAFE_C__
	return xattr_dispatch_getxattrat(dfd, pathname, at_flags, &ctx);
#else
	CLASS(filename_maybe_null, filename)(pathname, at_flags);
	if (!filename && dfd >= 0) {
		CLASS(fd, f)(dfd);
		if (fd_empty(f))
			return -EBADF;
		return file_getxattr(fd_file(f), &ctx);
	} else {
		int lookup_flags = 0;
		if (!(at_flags & AT_SYMLINK_NOFOLLOW))
			lookup_flags = LOOKUP_FOLLOW;
		return filename_getxattr(dfd, filename, lookup_flags, &ctx);
	}
#endif
}

#ifdef __SAFE_C__
__unsafe static ssize_t
xattr_getxattrat_u64(int dfd, const char __user *pathname,
		     unsigned int at_flags, const char __user *name,
		     u64 value, size_t size)
{
	return path_getxattrat(dfd, pathname, at_flags, name,
			       __unsafe_forge_single(void __user *,
						     u64_to_user_ptr(value)),
			       size);
}
#endif

SYSCALL_DEFINE6(getxattrat, int, dfd, const char __user *, pathname, unsigned int, at_flags,
		const char __user *, name, struct xattr_args __user *, uargs, size_t, usize)
{
	struct xattr_args args = {};
	int error;

	BUILD_BUG_ON(sizeof(struct xattr_args) < XATTR_ARGS_SIZE_VER0);
	BUILD_BUG_ON(sizeof(struct xattr_args) != XATTR_ARGS_SIZE_LATEST);

	if (unlikely(usize < XATTR_ARGS_SIZE_VER0))
		return -EINVAL;
	if (usize > PAGE_SIZE)
		return -E2BIG;

	error = copy_struct_from_user(&args, sizeof(args), uargs, usize);
	if (error)
		return error;

	if (args.flags != 0)
		return -EINVAL;

#ifdef __SAFE_C__
	return xattr_getxattrat_u64(dfd, pathname, at_flags, name,
				    args.value, args.size);
#else
	return path_getxattrat(dfd, pathname, at_flags, name,
			       u64_to_user_ptr(args.value), args.size);
#endif
}

SYSCALL_DEFINE4(getxattr, const char __user *, pathname,
		const char __user *, name, void __user *, value, size_t, size)
{
	return path_getxattrat(AT_FDCWD, pathname, 0, name, value, size);
}

SYSCALL_DEFINE4(lgetxattr, const char __user *, pathname,
		const char __user *, name, void __user *, value, size_t, size)
{
	return path_getxattrat(AT_FDCWD, pathname, AT_SYMLINK_NOFOLLOW, name,
			       value, size);
}

SYSCALL_DEFINE4(fgetxattr, int, fd, const char __user *, name,
		void __user *, value, size_t, size)
{
#ifdef __SAFE_C__
	__unsafe {
		return path_getxattrat(fd, 0, AT_EMPTY_PATH, name, value, size);
	}
#else
	return path_getxattrat(fd, NULL, AT_EMPTY_PATH, name, value, size);
#endif
}

/*
 * Extended attribute LIST operations
 */
static ssize_t
listxattr(struct dentry *d, char __user *list, size_t size)
{
#ifdef __SAFE_C__
	ssize_t error;
	char *__safec_nullable _Owned klist = NULL;

	if (size) {
		if (size > XATTR_LIST_MAX)
			size = XATTR_LIST_MAX;
		klist = kvmalloc(size, GFP_KERNEL);
		if (!klist)
			return -ENOMEM;
	}

#ifdef __SAFE_C__
	__unsafe {
		error = vfs_listxattr(d, klist, size);
	}
#else
	error = vfs_listxattr(d, klist, size);
#endif
	if (error > 0) {
		if (size && klist && copy_to_user(list, klist, error))
			error = -EFAULT;
	} else if (error == -ERANGE && size >= XATTR_LIST_MAX) {
		/* The file system tried to returned a list bigger
		   than XATTR_LIST_MAX bytes. Not possible. */
		error = -E2BIG;
	}

	xattr_kvfree_owned(klist);
	return error;
#else
	ssize_t error;
	char *klist = NULL;

	if (size) {
		if (size > XATTR_LIST_MAX)
			size = XATTR_LIST_MAX;
		klist = kvmalloc(size, GFP_KERNEL);
		if (!klist)
			return -ENOMEM;
	}

#ifdef __SAFE_C__
	__unsafe {
		error = vfs_listxattr(d, klist, size);
	}
#else
	error = vfs_listxattr(d, klist, size);
#endif
	if (error > 0) {
		if (size && copy_to_user(list, klist, error))
			error = -EFAULT;
	} else if (error == -ERANGE && size >= XATTR_LIST_MAX) {
		/* The file system tried to returned a list bigger
		   than XATTR_LIST_MAX bytes. Not possible. */
		error = -E2BIG;
	}

	kvfree(klist);

	return error;
#endif
}

static
ssize_t file_listxattr(struct file *f, char __user *list, size_t size)
{
#ifdef __SAFE_C__
	struct dentry *__safec_nullable dentry = xattr_file_dentry(f);
#else
	struct dentry *__safec_nullable dentry = f->f_path.dentry;
#endif

	if (!dentry)
		return -ENOENT;
	audit_file(f);
#ifdef __SAFE_C__
	dentry = xattr_file_dentry(f);
	if (!dentry)
		return -ENOENT;
#endif
	return listxattr(dentry, list, size);
}

static
ssize_t filename_listxattr(int dfd, struct filename *filename,
			   unsigned int lookup_flags,
			   char __user *list, size_t size)
{
	struct path path;
	struct dentry *__safec_nullable dentry;
	ssize_t error;
retry:
	error = filename_lookup(dfd, filename, lookup_flags, &path, NULL);
	if (error)
		return error;
#ifdef __SAFE_C__
	dentry = xattr_path_dentry(&path);
#else
	dentry = path.dentry;
#endif
	if (!dentry) {
		path_put(&path);
		return -ENOENT;
	}
	error = listxattr(dentry, list, size);
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

#ifdef __SAFE_C__
__unsafe static ssize_t
xattr_dispatch_listxattrat(int dfd, const char __user *pathname,
			   unsigned int at_flags, char __user *list,
			   size_t size)
{
	struct filename *__safec_nullable filename =
		getname_maybe_null(pathname, at_flags);
	ssize_t error;

	if (!filename) {
		struct fd f = fdget(dfd);

		if (fd_empty(f))
			error = -EBADF;
		else
			error = file_listxattr(fd_file(f), list, size);
		fdput(f);
	} else {
		int lookup_flags = (at_flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;

		error = filename_listxattr(dfd, filename, lookup_flags,
					   list, size);
	}
	if (filename)
		putname(filename);
	return error;
}
#endif

static ssize_t path_listxattrat(int dfd, const char __user *pathname,
				unsigned int at_flags, char __user *list,
				size_t size)
{
	if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
		return -EINVAL;

#ifdef __SAFE_C__
	return xattr_dispatch_listxattrat(dfd, pathname, at_flags, list, size);
#else
	int lookup_flags;
	CLASS(filename_maybe_null, filename)(pathname, at_flags);
	if (!filename) {
		CLASS(fd, f)(dfd);
		if (fd_empty(f))
			return -EBADF;
		return file_listxattr(fd_file(f), list, size);
	}

	lookup_flags = (at_flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;
	return filename_listxattr(dfd, filename, lookup_flags, list, size);
#endif
}

SYSCALL_DEFINE5(listxattrat, int, dfd, const char __user *, pathname,
		unsigned int, at_flags,
		char __user *, list, size_t, size)
{
	return path_listxattrat(dfd, pathname, at_flags, list, size);
}

SYSCALL_DEFINE3(listxattr, const char __user *, pathname, char __user *, list,
		size_t, size)
{
	return path_listxattrat(AT_FDCWD, pathname, 0, list, size);
}

SYSCALL_DEFINE3(llistxattr, const char __user *, pathname, char __user *, list,
		size_t, size)
{
	return path_listxattrat(AT_FDCWD, pathname, AT_SYMLINK_NOFOLLOW, list, size);
}

SYSCALL_DEFINE3(flistxattr, int, fd, char __user *, list, size_t, size)
{
#ifdef __SAFE_C__
	__unsafe {
		return path_listxattrat(fd, 0, AT_EMPTY_PATH, list, size);
	}
#else
	return path_listxattrat(fd, NULL, AT_EMPTY_PATH, list, size);
#endif
}

/*
 * Extended attribute REMOVE operations
 */
static long
removexattr(const struct mnt_idmap *idmap, struct dentry *d, const char *name)
{
	if (is_posix_acl_xattr(name))
		return vfs_remove_acl(idmap, d, name);
	return vfs_removexattr(idmap, d, name);
}

#ifdef __SAFE_C__
__unsafe static int
xattr_file_do_removexattr(struct file *f, struct xattr_name *kname)
{
	struct dentry *__safec_nullable dentry = f->f_path.dentry;
	int error;

	if (!dentry)
		return -ENOENT;

	error = mnt_want_write_file(f);
	if (!error) {
		audit_file(f);
		error = removexattr(file_mnt_idmap(f), dentry,
				    xattr_kname_nt(kname));
		mnt_drop_write_file(f);
	}
	return error;
}
#endif

static int file_removexattr(struct file *f, struct xattr_name *kname)
{
#ifdef __SAFE_C__
	return xattr_file_do_removexattr(f, kname);
#else
	struct dentry *__safec_nullable dentry = f->f_path.dentry;
	int error;

	if (!dentry)
		return -ENOENT;

	error = mnt_want_write_file(f);
	if (!error) {
		audit_file(f);
		error = removexattr(file_mnt_idmap(f),
				    dentry, kname->name);
		mnt_drop_write_file(f);
	}
	return error;
#endif
}

#ifdef __SAFE_C__
__unsafe static int
xattr_do_path_removexattr(struct path *path, struct xattr_name *kname)
{
	struct vfsmount *__safec_nullable mnt = path->mnt;
	struct dentry *__safec_nullable dentry = path->dentry;
	int error;

	if (!mnt || !dentry)
		return -ENOENT;

	error = mnt_want_write(mnt);
	if (!error) {
		error = removexattr(mnt_idmap(mnt), dentry,
				    xattr_kname_nt(kname));
		mnt_drop_write(mnt);
	}
	return error;
}
#endif

static int filename_removexattr(int dfd, struct filename *filename,
				unsigned int lookup_flags, struct xattr_name *kname)
{
	struct path path;
#ifndef __SAFE_C__
	struct vfsmount *mnt;
	struct dentry *dentry;
#endif
	int error;

retry:
	error = filename_lookup(dfd, filename, lookup_flags, &path, NULL);
	if (error)
		return error;
#ifdef __SAFE_C__
	error = xattr_do_path_removexattr(&path, kname);
#else
	mnt = path.mnt;
	dentry = path.dentry;
	if (!mnt || !dentry) {
		path_put(&path);
		return -ENOENT;
	}
	error = mnt_want_write(mnt);
	if (!error) {
		error = removexattr(mnt_idmap(mnt), dentry, kname->name);
		mnt_drop_write(mnt);
	}
#endif
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

#ifdef __SAFE_C__
__unsafe static int
xattr_dispatch_removexattrat(int dfd, const char __user *pathname,
			     unsigned int at_flags, struct xattr_name *kname)
{
	struct filename *__safec_nullable filename =
		getname_maybe_null(pathname, at_flags);
	int error;

	if (!filename) {
		struct fd f = fdget(dfd);

		if (fd_empty(f))
			error = -EBADF;
		else
			error = file_removexattr(fd_file(f), kname);
		fdput(f);
	} else {
		int lookup_flags = (at_flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;

		error = filename_removexattr(dfd, filename, lookup_flags, kname);
	}
	if (filename)
		putname(filename);
	return error;
}
#endif

static int path_removexattrat(int dfd, const char __user *pathname,
			      unsigned int at_flags, const char __user *name)
{
	struct xattr_name kname;
	int error;

	if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
		return -EINVAL;

	error = import_xattr_name(&kname, name);
	if (error)
		return error;

#ifdef __SAFE_C__
	return xattr_dispatch_removexattrat(dfd, pathname, at_flags, &kname);
#else
	unsigned int lookup_flags;
	CLASS(filename_maybe_null, filename)(pathname, at_flags);
	if (!filename) {
		CLASS(fd, f)(dfd);
		if (fd_empty(f))
			return -EBADF;
		return file_removexattr(fd_file(f), &kname);
	}
	lookup_flags = (at_flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;
	return filename_removexattr(dfd, filename, lookup_flags, &kname);
#endif
}

SYSCALL_DEFINE4(removexattrat, int, dfd, const char __user *, pathname,
		unsigned int, at_flags, const char __user *, name)
{
	return path_removexattrat(dfd, pathname, at_flags, name);
}

SYSCALL_DEFINE2(removexattr, const char __user *, pathname,
		const char __user *, name)
{
	return path_removexattrat(AT_FDCWD, pathname, 0, name);
}

SYSCALL_DEFINE2(lremovexattr, const char __user *, pathname,
		const char __user *, name)
{
	return path_removexattrat(AT_FDCWD, pathname, AT_SYMLINK_NOFOLLOW, name);
}

SYSCALL_DEFINE2(fremovexattr, int, fd, const char __user *, name)
{
#ifdef __SAFE_C__
	__unsafe {
		return path_removexattrat(fd, 0, AT_EMPTY_PATH, name);
	}
#else
	return path_removexattrat(fd, NULL, AT_EMPTY_PATH, name);
#endif
}

#ifdef __SAFE_C__
__unsafe static void xattr_copy_and_advance(char *_Unchecked *buffer,
					    const char *name, size_t len)
{
	char *__unsafe_indexable buf = *buffer;

	memcpy(__unsafe_forge_bidi_indexable(void *, buf, len),
	       __unsafe_forge_bidi_indexable(const void *, name, len),
	       len);
	*buffer = __unsafe_forge_single(char *, buf + len);
}
#endif

int xattr_list_one(char *_Unchecked __safec_nullable *buffer,
		   ssize_t *remaining_size, const char *name)
{
	size_t len;

	len = strlen(name) + 1;
	if (*buffer) {
		if (*remaining_size < len)
			return -ERANGE;
#ifdef __SAFE_C__
		xattr_copy_and_advance(buffer, name, len);
#else
		memcpy(*buffer, name, len);
		*buffer += len;
#endif
	}
	*remaining_size -= len;
	return 0;
}

/**
 * generic_listxattr - run through a dentry's xattr list() operations
 * @dentry: dentry to list the xattrs
 * @buffer: result buffer
 * @buffer_size: size of @buffer
 *
 * Combine the results of the list() operation from every xattr_handler in the
 * xattr_handler stack.
 *
 * Note that this will not include the entries for POSIX ACLs.
 */
ssize_t
generic_listxattr(struct dentry *dentry, char *buffer, size_t buffer_size)
{
#ifdef __SAFE_C__
	const struct xattr_handler *__safec_nullable handler;
#else
	const struct xattr_handler *handler;
#endif
	ssize_t remaining_size = buffer_size;

#ifdef __SAFE_C__
	return xattr_generic_list_all(dentry, buffer, buffer_size);
#else
	for_each_sb_xattr_handler(dentry->d_sb, handler) {
		int err;

		if (!handler->name || (handler->list && !handler->list(dentry)))
			continue;
		err = xattr_list_one(&buffer, &remaining_size, handler->name);
		if (err)
			return err;
	}

	return buffer_size - remaining_size;
#endif
}
EXPORT_SYMBOL(generic_listxattr);

/**
 * xattr_full_name  -  Compute full attribute name from suffix
 *
 * @handler:	handler of the xattr_handler operation
 * @name:	name passed to the xattr_handler operation
 *
 * The get and set xattr handler operations are called with the remainder of
 * the attribute name after skipping the handler's prefix: for example, "foo"
 * is passed to the get operation of a handler with prefix "user." to get
 * attribute "user.foo".  The full name is still "there" in the name though.
 *
 * Note: the list xattr handler operation when called from the vfs is passed a
 * NULL name; some file systems use this operation internally, with varying
 * semantics.
 */
#ifdef __SAFE_C__
__unsafe static const char *__null_terminated
xattr_compute_full_name(const struct xattr_handler *handler, const char *name)
{
	size_t prefix_len = strlen(xattr_prefix(handler));
	const char *__unsafe_indexable p =
		__unsafe_forge_single(const char *, name);

	return __unsafe_forge_null_terminated(const char *, p - prefix_len);
}
#endif

const char *xattr_full_name(const struct xattr_handler *handler,
			    const char *name)
{
#ifdef __SAFE_C__
	return xattr_compute_full_name(handler, name);
#else
	size_t prefix_len = strlen(xattr_prefix(handler));

	return name - prefix_len;
#endif
}
EXPORT_SYMBOL(xattr_full_name);

/**
 * simple_xattr_space - estimate the memory used by a simple xattr
 * @name: the full name of the xattr
 * @size: the size of its value
 *
 * This takes no account of how much larger the two slab objects actually are:
 * that would depend on the slab implementation, when what is required is a
 * deterministic number, which grows with name length and size and quantity.
 *
 * Return: The approximate number of bytes of memory used by such an xattr.
 */
size_t simple_xattr_space(const char *name, size_t size)
{
	/*
	 * Use "40" instead of sizeof(struct simple_xattr), to return the
	 * same result on 32-bit and 64-bit, and even if simple_xattr grows.
	 */
	return 40 + size + strlen(name);
}

/**
 * simple_xattr_free - free an xattr object
 * @xattr: the xattr object
 *
 * Free the xattr object. Can handle @xattr being NULL.
 */
#ifdef __SAFE_C__
__unsafe
#endif
void simple_xattr_free(struct simple_xattr *xattr)
{
	if (xattr)
		kfree(xattr->name);
	kvfree(xattr);
}

#ifdef __SAFE_C__
__unsafe
#endif
static void simple_xattr_rcu_free(struct rcu_head *head)
{
	struct simple_xattr *xattr = container_of(head, struct simple_xattr, rcu);

	simple_xattr_free(xattr);
}

/**
 * simple_xattr_free_rcu - free an xattr object with RCU delay
 * @xattr: the xattr object
 *
 * Free the xattr object after an RCU grace period. This must be used when
 * the xattr was removed from a data structure that concurrent RCU readers
 * may still be traversing. Can handle @xattr being NULL.
 */
void simple_xattr_free_rcu(struct simple_xattr *xattr)
{
	if (xattr)
		call_rcu(&xattr->rcu, simple_xattr_rcu_free);
}

/**
 * simple_xattr_alloc - allocate new xattr object
 * @value: value of the xattr object
 * @size: size of @value
 *
 * Allocate a new xattr object and initialize respective members. The caller is
 * responsible for handling the name of the xattr.
 *
 * Return: New xattr object on success, NULL if @value is NULL, ERR_PTR on
 * failure.
 */
#ifdef __SAFE_C__
__unsafe
#endif
struct simple_xattr *simple_xattr_alloc(const void *value, size_t size)
{
	struct simple_xattr *new_xattr;
	size_t len;

	if (!value)
		return NULL;

	/* wrap around? */
	len = sizeof(*new_xattr) + size;
	if (len < sizeof(*new_xattr))
		return ERR_PTR(-ENOMEM);

	new_xattr = kvmalloc(len, GFP_KERNEL_ACCOUNT);
	if (!new_xattr)
		return ERR_PTR(-ENOMEM);

	new_xattr->size = size;
#ifdef __SAFE_C__
	memcpy(new_xattr->value,
	       __unsafe_forge_bidi_indexable(const void *, value, size),
	       size);
#else
	memcpy(new_xattr->value, value, size);
#endif
	return new_xattr;
}

#ifdef __SAFE_C__
__unsafe
#endif
static u32 sx_hashfn(const char *name, const struct list_head *parent, u32 seed)
{
#ifdef __SAFE_C__
	return jhash(__unsafe_forge_single(const void *, name),
		     strlen(name),
		     jhash(&parent, sizeof(parent), seed));
#else
	return jhash(name, strlen(name), jhash(&parent, sizeof(parent), seed));
#endif
}

__unsafe static u32 simple_xattr_hashfn(const void *data, u32 len, u32 seed)
{
	const struct sx_key *__single key = data;

	return sx_hashfn(__unsafe_forge_null_terminated(const char *,
							key->name),
			 key->parent, seed);
}

__unsafe static u32 simple_xattr_obj_hashfn(const void *obj, u32 len, u32 seed)
{
	const struct simple_xattr *__single xattr = obj;

	return sx_hashfn(__unsafe_forge_null_terminated(const char *,
							xattr->name),
			 xattr->parent, seed);
}

__unsafe static int simple_xattr_obj_cmpfn(struct rhashtable_compare_arg *arg,
					   const void *obj)
{
	const struct simple_xattr *__single xattr = obj;
	const struct sx_key *__single key = arg->key;

	return xattr->parent != key->parent ||
		strcmp(__unsafe_forge_null_terminated(const char *,
						      xattr->name),
		       __unsafe_forge_null_terminated(const char *,
						      key->name));
}

static const struct rhashtable_params simple_xattr_params = {
	.head_offset    = offsetof(struct simple_xattr, hash_node),
	.hashfn         = simple_xattr_hashfn,
	.obj_hashfn     = simple_xattr_obj_hashfn,
	.obj_cmpfn      = simple_xattr_obj_cmpfn,
	.automatic_shrinking = true,
};

/**
 * simple_xattr_get - get an xattr object
 * @cache: anchor for the hash table
 * @xattrs: the header of the xattr object
 * @name: the name of the xattr to retrieve
 * @buffer: the buffer to store the value into
 * @size: the size of @buffer
 *
 * Try to find and retrieve the xattr object associated with @name.
 * If @buffer is provided store the value of @xattr in @buffer
 * otherwise just return the length. The size of @buffer is limited
 * to XATTR_SIZE_MAX which currently is 65536.
 *
 * Return: On success the length of the xattr value is returned. On error a
 * negative error code is returned.
 */
#ifdef __SAFE_C__
__unsafe
#endif
int simple_xattr_get(struct simple_xattr_cache *cache, struct list_head *xattrs,
		     const char *name, void *buffer, size_t size)
{
	struct simple_xattr *__single __safec_nullable xattr;
	struct rhashtable *__safec_nullable ht = READ_ONCE(cache->ht);
	struct sx_key key = { .parent = xattrs, .name = name };
	int ret = -ENODATA;

	if (!ht)
		return ret;

#ifdef __SAFE_C__
	rcu_read_lock();
	xattr = rhashtable_lookup(ht, &key, simple_xattr_params);
	if (xattr) {
		ret = xattr->size;
		if (buffer) {
			if (size < xattr->size)
				ret = -ERANGE;
			else
				memcpy(__unsafe_forge_bidi_indexable(void *, buffer, xattr->size),
				       xattr->value, xattr->size);
		}
	}
	rcu_read_unlock();
#else
	guard(rcu)();
	xattr = rhashtable_lookup(ht, &key, simple_xattr_params);
	if (xattr) {
		ret = xattr->size;
		if (buffer) {
			if (size < xattr->size)
				ret = -ERANGE;
			else
				memcpy(buffer, xattr->value, xattr->size);
		}
	}
#endif
	return ret;
}

#ifdef __SAFE_C__
__unsafe static struct rhashtable *__safec_nullable simple_xattrs_lazy_alloc(struct simple_xattr_cache *cache,
						   const void *__safec_nullable value, int flags)
{
	struct rhashtable *__safec_nullable oldht;
	struct rhashtable *__safec_nullable ht = READ_ONCE(cache->ht);
	int err;

	if (unlikely(!ht)) {
		if (!value)
			return (flags & XATTR_REPLACE) ? ERR_PTR(-ENODATA) : 0;

		ht = kzalloc_obj(*ht);
		if (!ht)
			return ERR_PTR(-ENOMEM);

		err = rhashtable_init(ht, &simple_xattr_params);
		if (err) {
			kfree(ht);
			return ERR_PTR(err);
		}

		/*
		 * Provides release semantics on success, so that use of a
		 * non-NULL READ_ONCE(cache->ht) will be ordered relative to the
		 * above initialization, due to implicit address dependency.
		 */
		oldht = cmpxchg_release(&cache->ht, NULL, ht);
		if (oldht) {
			/* Race lost */
			rhashtable_destroy(ht);
			kfree(ht);
			ht = oldht;
		}
	}
	return ht;
}
#else
static struct rhashtable *simple_xattrs_lazy_alloc(struct simple_xattr_cache *cache,
						   const void *value, int flags)
{
	struct rhashtable *oldht, *ht = READ_ONCE(cache->ht);
	int err;

	if (unlikely(!ht)) {
		if (!value)
			return (flags & XATTR_REPLACE) ? ERR_PTR(-ENODATA) : NULL;

		ht = kzalloc_obj(*ht);
		if (!ht)
			return ERR_PTR(-ENOMEM);

		err = rhashtable_init(ht, &simple_xattr_params);
		if (err) {
			kfree(ht);
			return ERR_PTR(err);
		}

		/*
		 * Provides release semantics on success, so that use of a
		 * non-NULL READ_ONCE(cache->ht) will be ordered relative to the
		 * above initialization, due to implicit address dependency.
		 */
		oldht = cmpxchg_release(&cache->ht, NULL, ht);
		if (oldht) {
			/* Race lost */
			rhashtable_destroy(ht);
			kfree(ht);
			ht = oldht;
		}
	}
	return ht;
}
#endif

/**
 * simple_xattr_set - set an xattr object
 * @cache: anchor for the hash table
 * @xattrs: the header of the xattr object
 * @name: the name of the xattr to retrieve
 * @value: the value to store along the xattr
 * @size: the size of @value
 * @flags: the flags determining how to set the xattr
 *
 * Set a new xattr object.
 * If @value is passed a new xattr object will be allocated. If XATTR_REPLACE
 * is specified in @flags a matching xattr object for @name must already exist.
 * If it does it will be replaced with the new xattr object. If it doesn't we
 * fail. If XATTR_CREATE is specified and a matching xattr does already exist
 * we fail. If it doesn't we create a new xattr. If @flags is zero we simply
 * insert the new xattr replacing any existing one.
 *
 * If @value is empty and a matching xattr object is found we delete it if
 * XATTR_REPLACE is specified in @flags or @flags is zero.
 *
 * If @value is empty and no matching xattr object for @name is found we do
 * nothing if XATTR_CREATE is specified in @flags or @flags is zero. For
 * XATTR_REPLACE we fail as mentioned above.
 *
 * Note: Callers must externally serialize writes. All current callers hold
 * the inode lock for write operations. The lookup->replace/remove sequence
 * is not atomic with respect to the rhashtable's per-bucket locking, but
 * is safe because writes are serialized by the caller.
 *
 * Return: On success, the removed or replaced xattr is returned, to be freed
 * by the caller; or NULL if none. On failure a negative error code is returned.
 */
#ifdef __SAFE_C__
__unsafe
#endif
struct simple_xattr *simple_xattr_set(struct simple_xattr_cache *cache, struct list_head *xattrs,
				      const char *name, const void *value,
				      size_t size, int flags)
{
	struct sx_key key = { .parent = xattrs, .name = name };
	struct simple_xattr *__single __safec_nullable old_xattr = NULL;
	struct rhashtable *__safec_nullable ht;
	int err;

	ht = simple_xattrs_lazy_alloc(cache, value, flags);
#ifdef __SAFE_C__
	if (!ht)
		return 0;
	if (IS_ERR(ht))
		return ERR_CAST(ht);

	{
		struct simple_xattr *new_xattr = simple_xattr_alloc(value, size);
		struct simple_xattr *__single ret;

		if (IS_ERR(new_xattr))
			return new_xattr;

		if (new_xattr) {
			new_xattr->parent = xattrs;
			new_xattr->name = kstrdup(name, GFP_KERNEL_ACCOUNT);
			if (!new_xattr->name) {
				simple_xattr_free(new_xattr);
				return ERR_PTR(-ENOMEM);
			}
		}

		old_xattr = rhashtable_lookup_fast(ht, &key, simple_xattr_params);
		if (old_xattr) {
			if (flags & XATTR_CREATE) {
				ret = ERR_PTR(-EEXIST);
				goto out_free_new;
			}

			if (new_xattr) {
				err = rhashtable_replace_fast(ht,
							      &old_xattr->hash_node,
							      &new_xattr->hash_node,
							      simple_xattr_params);
				if (err) {
					ret = ERR_PTR(err);
					goto out_free_new;
				}

				list_replace_rcu(&old_xattr->node, &new_xattr->node);
			} else {
				err = rhashtable_remove_fast(ht,
							     &old_xattr->hash_node,
							     simple_xattr_params);
				if (err) {
					ret = ERR_PTR(err);
					goto out_free_new;
				}

				list_del_rcu(&old_xattr->node);
			}
		} else {
			if (flags & XATTR_REPLACE) {
				ret = ERR_PTR(-ENODATA);
				goto out_free_new;
			}

			if (new_xattr) {
				err = rhashtable_insert_fast(ht,
							     &new_xattr->hash_node,
							     simple_xattr_params);
				if (err) {
					ret = ERR_PTR(err);
					goto out_free_new;
				}

				list_add_tail_rcu(&new_xattr->node, xattrs);
			}
		}

		return old_xattr;
out_free_new:
		if (!IS_ERR_OR_NULL(new_xattr))
			simple_xattr_free(new_xattr);
		return ret;
	}
#else
	if (IS_ERR_OR_NULL(ht))
		return ERR_CAST(ht);

	CLASS(simple_xattr, new_xattr)(value, size);
	if (IS_ERR(new_xattr))
		return new_xattr;

	if (new_xattr) {
		new_xattr->parent = xattrs;
		new_xattr->name = kstrdup(name, GFP_KERNEL_ACCOUNT);
		if (!new_xattr->name)
			return ERR_PTR(-ENOMEM);
	}

	/*
	 * Hash table lookup/replace/remove will grab RCU read lock themselves.
	 * This makes sure that hash table lookup is safe against concurrent
	 * modification on another inode.
	 */
	old_xattr = rhashtable_lookup_fast(ht, &key, simple_xattr_params);
	if (old_xattr) {
		/* Fail if XATTR_CREATE is requested and the xattr exists. */
		if (flags & XATTR_CREATE)
			return ERR_PTR(-EEXIST);

		if (new_xattr) {
			err = rhashtable_replace_fast(ht,
						      &old_xattr->hash_node,
						      &new_xattr->hash_node,
						      simple_xattr_params);
			if (err)
				return ERR_PTR(err);

			list_replace_rcu(&old_xattr->node, &new_xattr->node);
		} else {
			err = rhashtable_remove_fast(ht,
						     &old_xattr->hash_node,
						     simple_xattr_params);
			if (err)
				return ERR_PTR(err);

			list_del_rcu(&old_xattr->node);
		}
	} else {
		/* Fail if XATTR_REPLACE is requested but no xattr is found. */
		if (flags & XATTR_REPLACE)
			return ERR_PTR(-ENODATA);

		/*
		 * If XATTR_CREATE or no flags are specified together with a
		 * new value simply insert it.
		 */
		if (new_xattr) {
			err = rhashtable_insert_fast(ht,
						     &new_xattr->hash_node,
						     simple_xattr_params);
			if (err)
				return ERR_PTR(err);

			list_add_tail_rcu(&new_xattr->node, xattrs);
		}

		/*
		 * If XATTR_CREATE or no flags are specified and neither an
		 * old or new xattr exist then we don't need to do anything.
		 */
	}

	retain_and_null_ptr(new_xattr);
	return old_xattr;
#endif
}

static inline void simple_xattr_limits_dec(struct simple_xattr_limits *limits,
					   size_t size)
{
	atomic_sub(size, &limits->xattr_size);
	atomic_dec(&limits->nr_xattrs);
}

static inline int simple_xattr_limits_inc(struct simple_xattr_limits *limits,
					  size_t size)
{
	if (atomic_inc_return(&limits->nr_xattrs) > SIMPLE_XATTR_MAX_NR) {
		atomic_dec(&limits->nr_xattrs);
		return -ENOSPC;
	}

	if (atomic_add_return(size, &limits->xattr_size) <= SIMPLE_XATTR_MAX_SIZE)
		return 0;

	simple_xattr_limits_dec(limits, size);
	return -ENOSPC;
}

/**
 * simple_xattr_set_limited - set an xattr with per-inode user.* limits
 * @cache: anchor for the hash table
 * @xattrs: the header of the xattr object
 * @limits: per-inode limit counters for user.* xattrs
 * @name: the name of the xattr to set or remove
 * @value: the value to store (NULL to remove)
 * @size: the size of @value
 * @flags: XATTR_CREATE, XATTR_REPLACE, or 0
 *
 * Like simple_xattr_set(), but enforces per-inode count and total value size
 * limits for user.* xattrs. Uses speculative pre-increment of the atomic
 * counters to avoid races without requiring external locks.
 *
 * Return: On success zero is returned. On failure a negative error code is
 * returned.
 */
int simple_xattr_set_limited(struct simple_xattr_cache *cache, struct list_head *xattrs,
			     struct simple_xattr_limits *limits,
			     const char *name, const void *value,
			     size_t size, int flags)
{
	struct simple_xattr *old_xattr;
	int ret;

	if (value) {
		ret = simple_xattr_limits_inc(limits, size);
		if (ret)
			return ret;
	}

	old_xattr = simple_xattr_set(cache, xattrs, name, value, size, flags);
	if (IS_ERR(old_xattr)) {
		if (value)
			simple_xattr_limits_dec(limits, size);
		return PTR_ERR(old_xattr);
	}
	if (old_xattr) {
		simple_xattr_limits_dec(limits, old_xattr->size);
		simple_xattr_free_rcu(old_xattr);
	}
	return 0;
}

static bool xattr_is_trusted(const char *name)
{
	return !strncmp(name, XATTR_TRUSTED_PREFIX, XATTR_TRUSTED_PREFIX_LEN);
}

static bool xattr_is_maclabel(const char *name)
{
#ifdef __SAFE_C__
	const char *__null_terminated suffix =
		__safec_advance_str(name, XATTR_SECURITY_PREFIX_LEN);
#else
	const char *suffix = name + XATTR_SECURITY_PREFIX_LEN;
#endif

	return !strncmp(name, XATTR_SECURITY_PREFIX,
			XATTR_SECURITY_PREFIX_LEN) &&
		security_ismaclabel(suffix);
}

/**
 * simple_xattr_list - list all xattr objects
 * @inode: inode from which to get the xattrs
 * @xattrs: the header of the xattr object
 * @buffer: the buffer to store all xattrs into
 * @size: the size of @buffer
 *
 * List all xattrs associated with @inode. If @buffer is NULL we returned
 * the required size of the buffer. If @buffer is provided we store the
 * xattrs value into it provided it is big enough.
 *
 * Note, the number of xattr names that can be listed with listxattr(2) is
 * limited to XATTR_LIST_MAX aka 65536 bytes. If a larger buffer is passed
 * then vfs_listxattr() caps it to XATTR_LIST_MAX and if more xattr names
 * are found it will return -E2BIG.
 *
 * Return: On success the required size or the size of the copied xattrs is
 * returned. On error a negative error code is returned.
 */
#ifdef __SAFE_C__
__unsafe
#endif
ssize_t simple_xattr_list(struct inode *inode, struct list_head *xattrs,
			  char *buffer, size_t size)
{
	bool trusted = ns_capable_noaudit(&init_user_ns, CAP_SYS_ADMIN);
	struct simple_xattr *xattr;
	ssize_t remaining_size = size;
	int err = 0;

	err = posix_acl_listxattr(inode, &buffer, &remaining_size);
	if (err)
		return err;

	err = security_inode_listsecurity(inode, &buffer, &remaining_size);
	if (err < 0)
		return err;

	if (buffer) {
		if (remaining_size < err)
			return -ERANGE;
#ifdef __SAFE_C__
		{
			char *__unsafe_indexable b = buffer;

			buffer = __unsafe_forge_single(char *, b + err);
		}
#else
		buffer += err;
#endif
	}
	remaining_size -= err;
	err = 0;

	if (!xattrs)
		return size - remaining_size;

	rcu_read_lock();
	list_for_each_entry_rcu(xattr, xattrs, node) {
#ifdef __SAFE_C__
		const char *__null_terminated name =
			__unsafe_forge_null_terminated(const char *,
						       xattr->name);
		/* skip "trusted." attributes for unprivileged callers */
		if (!trusted && xattr_is_trusted(name))
			continue;

		/* skip MAC labels; these are provided by LSM above */
		if (xattr_is_maclabel(name))
			continue;

		err = xattr_list_one(&buffer, &remaining_size, name);
#else
		/* skip "trusted." attributes for unprivileged callers */
		if (!trusted && xattr_is_trusted(xattr->name))
			continue;

		/* skip MAC labels; these are provided by LSM above */
		if (xattr_is_maclabel(xattr->name))
			continue;

		err = xattr_list_one(&buffer, &remaining_size, xattr->name);
#endif
		if (err)
			break;
	}
	rcu_read_unlock();

	return err ? err : size - remaining_size;
}

/**
 * simple_xattr_add - add xattr objects
 * @cache: anchor for the hash table
 * @xattrs: the header of the xattr object
 * @new_xattr: the xattr object to add
 *
 * Add an xattr object to @xattrs. This assumes no replacement or removal
 * of matching xattrs is wanted. Should only be called during inode
 * initialization when a few distinct initial xattrs are supposed to be set.
 *
 * Return: On success zero is returned. On failure a negative error code is
 * returned.
 */
#ifdef __SAFE_C__
__unsafe
#endif
int simple_xattr_add(struct simple_xattr_cache *cache, struct list_head *xattrs,
		     struct simple_xattr *new_xattr)
{
	struct rhashtable *__safec_nullable ht;
	int err;

	ht = simple_xattrs_lazy_alloc(cache, new_xattr->value, 0);
#ifdef __SAFE_C__
	if (!ht)
		return -EINVAL;
#endif
	if (IS_ERR(ht))
		return PTR_ERR(ht);

	new_xattr->parent = xattrs;
	err = rhashtable_insert_fast(ht, &new_xattr->hash_node, simple_xattr_params);
	if (err)
		return err;

	list_add_tail_rcu(&new_xattr->node, xattrs);
	return 0;
}

/**
 * simple_xattr_add_limited - add an xattr object, charging per-inode limits
 * @cache: anchor for the hash table
 * @xattrs: the header of the xattr object
 * @limits: per-inode limit counters
 * @new_xattr: the xattr object to add
 *
 * Like simple_xattr_add(), but also accounts @new_xattr against @limits so
 * that a later removal or replacement of it through simple_xattr_set_limited()
 * decrements counters that were actually incremented, rather than underflowing
 * them. Use this instead of simple_xattr_add() when seeding initial xattrs
 * that share a namespace with the limited set/remove path.
 *
 * Return: On success zero is returned. On failure a negative error code is
 * returned.
 */
int simple_xattr_add_limited(struct simple_xattr_cache *cache,
			     struct list_head *xattrs,
			     struct simple_xattr_limits *limits,
			     struct simple_xattr *new_xattr)
{
	int err;

	err = simple_xattr_limits_inc(limits, new_xattr->size);
	if (err)
		return err;

	err = simple_xattr_add(cache, xattrs, new_xattr);
	if (err)
		simple_xattr_limits_dec(limits, new_xattr->size);
	return err;
}

/**
 * simple_xattrs_free - free xattrs
 * @cache: anchor for the hash table
 * @xattrs: xattr header whose xattrs to destroy
 * @freed_space: approximate number of bytes of memory freed from @xattrs
 *
 * Destroy all xattrs in @xattrs. When this is called no one can hold a
 * reference to any of the xattrs anymore.
 */
#ifdef __SAFE_C__
__unsafe
#endif
void simple_xattrs_free(struct simple_xattr_cache *cache, struct list_head *xattrs,
			size_t *__safec_nullable freed_space)
{
	if (freed_space)
		*freed_space = 0;

	while (!list_empty(xattrs)) {
		struct simple_xattr *xattr = list_first_entry(xattrs, typeof(*xattr), node);

		rhashtable_remove_fast(cache->ht, &xattr->hash_node, simple_xattr_params);
		list_del(&xattr->node);
		if (freed_space) {
#ifdef __SAFE_C__
			*freed_space += simple_xattr_space(
				__unsafe_forge_null_terminated(const char *,
							       xattr->name),
				xattr->size);
#else
			*freed_space += simple_xattr_space(xattr->name, xattr->size);
#endif
		}
		/*
		 * Free with RCU, since the xattr might still get accessed by
		 * the hash compare function
		 */
		simple_xattr_free_rcu(xattr);
	}
}

/**
 * simple_xattr_cache_cleanup - free the cache
 * @cache: anchor for the hash table
 *
 * Destroy the cache table, which was lazily allocated on adding the first xattr.
 */
#ifdef __SAFE_C__
__unsafe
#endif
void simple_xattr_cache_cleanup(struct simple_xattr_cache *cache)
{
	if (cache->ht) {
		WARN_ON(atomic_read(&cache->ht->nelems));
		rhashtable_destroy(cache->ht);
		kfree(cache->ht);
		cache->ht = NULL;
	}
}

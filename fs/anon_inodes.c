// SPDX-License-Identifier: GPL-2.0-only
/*
 *  fs/anon_inodes.c
 *
 *  Copyright (C) 2007  Davide Libenzi <davidel@xmailserver.org>
 *
 *  Thanks to Arnd Bergmann for code review and suggestions.
 *  More changes for Thomas Gleixner suggestions.
 *
 */

#include <linux/cred.h>
#include <linux/file.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/magic.h>
#include <linux/anon_inodes.h>
#include <linux/pseudo_fs.h>

#include <linux/uaccess.h>

#include "internal.h"

#ifdef __SAFE_C__
struct anon_inode_mnt_box {
	struct vfsmount *_Unchecked __safec_nullable ptr;
};
struct anon_inode_inode_box {
	struct inode *_Unchecked __safec_nullable ptr;
};
__unsafe static struct anon_inode_mnt_box __safec_anon_inode_mnt __ro_after_init;
__unsafe static struct anon_inode_inode_box __safec_anon_inode_inode __ro_after_init;
#define anon_inode_mnt (__safec_anon_inode_mnt.ptr)
#define anon_inode_inode (__safec_anon_inode_inode.ptr)
#else
static struct vfsmount *anon_inode_mnt __ro_after_init;
static struct inode *anon_inode_inode __ro_after_init;
#endif

/*
 * User space expects anonymous inodes to have no file type in st_mode.
 *
 * In particular, 'lsof' has this legacy logic:
 *
 *	type = s->st_mode & S_IFMT;
 *	switch (type) {
 *	  ...
 *	case 0:
 *		if (!strcmp(p, "anon_inode"))
 *			Lf->ntype = Ntype = N_ANON_INODE;
 *
 * to detect our old anon_inode logic.
 *
 * Rather than mess with our internal sane inode data, just fix it
 * up here in getattr() by masking off the format bits.
 */
__unsafe static __always_inline struct dentry *__safec_nullable
__safec_anon_path_dentry(const struct path *path)
{
	return path->dentry;
}

__unsafe static __always_inline void
__safec_anon_fillattr(u32 request_mask, struct inode *inode, struct kstat *stat)
{
	generic_fillattr(&nop_mnt_idmap, request_mask, inode, stat);
}

__unsafe static __always_inline bool
__safec_anon_inode_is_err(const struct inode *inode)
{
	return IS_ERR(inode);
}

__unsafe static __always_inline long
__safec_anon_inode_err(const struct inode *inode)
{
	return IS_ERR(inode) ? PTR_ERR(inode) : 0;
}

__unsafe static __always_inline bool
__safec_anon_file_is_err(const struct file *file)
{
	return IS_ERR(file);
}

__unsafe static __always_inline long
__safec_anon_mnt_err(const struct vfsmount *mnt)
{
	return IS_ERR(mnt) ? PTR_ERR(mnt) : 0;
}

__unsafe static __always_inline int
__safec_anon_init_security(struct inode *inode, const char *name,
			   const struct inode *__safec_nullable context_inode)
{
#ifdef __SAFE_C__
	struct qstr qname = {
		.len = strlen(name),
		.name = __unsafe_forge_single(const unsigned char *, name),
	};

	return security_inode_init_security_anon(inode, &qname, context_inode);
#else
	return security_inode_init_security_anon(inode, &QSTR(name),
						 context_inode);
#endif
}

static __always_inline void
__safec_anon_file_set_fmode(struct file *file, fmode_t f_mode)
{
	file->f_mode |= f_mode;
}

__unsafe static __always_inline int
__safec_anon_fd_add(int flags, struct file *file)
{
	return FD_ADD(flags, file);
}

__unsafe static __always_inline struct inode *
__safec_anon_d_inode(const struct dentry *dentry)
{
	return d_inode(dentry);
}

int anon_inode_getattr(const struct mnt_idmap *idmap, const struct path *path,
		       struct kstat *stat, u32 request_mask,
		       unsigned int query_flags)
{
	struct dentry *__safec_nullable dentry = __safec_anon_path_dentry(path);
	struct inode *inode;

	if (!dentry)
		return -ENOENT;
	inode = __safec_anon_d_inode(dentry);

	__safec_anon_fillattr(request_mask, inode, stat);
	stat->mode &= ~S_IFMT;
	return 0;
}

int anon_inode_setattr(const struct mnt_idmap *idmap, struct dentry *dentry,
		       struct iattr *attr)
{
	return -EOPNOTSUPP;
}

static const struct inode_operations anon_inode_operations = {
	.getattr = anon_inode_getattr,
	.setattr = anon_inode_setattr,
};

/*
 * anon_inodefs_dname() is called from d_path().
 */
__unsafe static char *anon_inodefs_dname(struct dentry *dentry, char *buffer, int buflen)
{
	return dynamic_dname(buffer, buflen, "anon_inode:%s",
			     __unsafe_forge_null_terminated(const char *, dentry->d_name.name));
}

static const struct dentry_operations anon_inodefs_dentry_operations = {
	.d_dname	= anon_inodefs_dname,
};

__unsafe static __always_inline void
__safec_anon_ctx_set_dops(struct pseudo_fs_context *ctx)
{
	ctx->dops = &anon_inodefs_dentry_operations;
}

static int anon_inodefs_init_fs_context(struct fs_context *fc)
{
	struct pseudo_fs_context *ctx = init_pseudo(fc, ANON_INODE_FS_MAGIC);
	if (!ctx)
		return -ENOMEM;
	__safec_anon_ctx_set_dops(ctx);
	return 0;
}

__unsafe static struct file_system_type anon_inode_fs_type = {
	.name		= "anon_inodefs",
	.init_fs_context = anon_inodefs_init_fs_context,
	.kill_sb	= kill_anon_super,
};

__unsafe static __always_inline void
__safec_anon_setup_secure_inode(struct inode *inode)
{
	inode->i_flags &= ~S_PRIVATE;
	inode->i_op = &anon_inode_operations;
}

__unsafe static __always_inline struct inode *
__safec_anon_inode_err_ptr(struct super_block *sb, int error)
{
	return ERR_PTR(error);
}

/**
 * anon_inode_make_secure_inode - allocate an anonymous inode with security context
 * @sb:		[in]	Superblock to allocate from
 * @name:	[in]	Name of the class of the newfile (e.g., "secretmem")
 * @context_inode:
 *		[in]	Optional parent inode for security inheritance
 *
 * The function ensures proper security initialization through the LSM hook
 * security_inode_init_security_anon().
 *
 * Return:	Pointer to new inode on success, ERR_PTR on failure.
 */
struct inode *anon_inode_make_secure_inode(struct super_block *sb, const char *name,
					   const struct inode *__safec_nullable context_inode)
{
	struct inode *inode;
	int error;

	inode = alloc_anon_inode(sb);
	if (__safec_anon_inode_is_err(inode))
		return inode;
	__safec_anon_setup_secure_inode(inode);
	error = __safec_anon_init_security(inode, name, context_inode);
	if (error) {
		iput(inode);
		return __safec_anon_inode_err_ptr(sb, error);
	}
	return inode;
}
EXPORT_SYMBOL_FOR_MODULES(anon_inode_make_secure_inode, "kvm");

__unsafe static struct file *__anon_inode_getfile(const char *name,
					 const struct file_operations *fops,
					 void *__safec_nullable priv, int flags,
					 const struct inode *__safec_nullable context_inode,
					 bool make_inode)
{
	struct inode *inode;
	struct file *__single file;

	if (fops->owner && !try_module_get(fops->owner))
		return ERR_PTR(-ENOENT);

	if (make_inode) {
		if (!anon_inode_mnt) {
			file = ERR_PTR(-ENODEV);
			goto err;
		}
		inode = anon_inode_make_secure_inode(anon_inode_mnt->mnt_sb,
						     name, context_inode);
		if (IS_ERR(inode)) {
			file = ERR_CAST(inode);
			goto err;
		}
	} else {
		if (!anon_inode_mnt || !anon_inode_inode) {
			file = ERR_PTR(-ENODEV);
			goto err;
		}
		inode = anon_inode_inode;
		if (IS_ERR(inode)) {
			file = ERR_PTR(-ENODEV);
			goto err;
		}
		/*
		 * We know the anon_inode inode count is always
		 * greater than zero, so ihold() is safe.
		 */
		ihold(inode);
	}

	file = alloc_file_pseudo(inode, anon_inode_mnt, name,
				 flags & (O_ACCMODE | O_NONBLOCK), fops);
	if (IS_ERR(file))
		goto err_iput;

	file->f_mapping = inode->i_mapping;

	file->private_data = priv;

	return file;

err_iput:
	iput(inode);
err:
	module_put(fops->owner);
	return file;
}

/**
 * anon_inode_getfile - creates a new file instance by hooking it up to an
 *                      anonymous inode, and a dentry that describe the "class"
 *                      of the file
 *
 * @name:    [in]    name of the "class" of the new file
 * @fops:    [in]    file operations for the new file
 * @priv:    [in]    private data for the new file (will be file's private_data)
 * @flags:   [in]    flags
 *
 * Creates a new file by hooking it on a single inode. This is useful for files
 * that do not need to have a full-fledged inode in order to operate correctly.
 * All the files created with anon_inode_getfile() will share a single inode,
 * hence saving memory and avoiding code duplication for the file/inode/dentry
 * setup.  Returns the newly created file* or an error pointer.
 */
struct file *anon_inode_getfile(const char *name,
				const struct file_operations *fops,
				void *priv, int flags)
{
#ifdef __SAFE_C__
	__unsafe { return __anon_inode_getfile(name, fops, priv, flags, 0, false); }
#else
	return __anon_inode_getfile(name, fops, priv, flags, NULL, false);
#endif
}
EXPORT_SYMBOL_GPL(anon_inode_getfile);

/**
 * anon_inode_getfile_fmode - creates a new file instance by hooking it up to an
 *                      anonymous inode, and a dentry that describe the "class"
 *                      of the file
 *
 * @name:    [in]    name of the "class" of the new file
 * @fops:    [in]    file operations for the new file
 * @priv:    [in]    private data for the new file (will be file's private_data)
 * @flags:   [in]    flags
 * @f_mode:  [in]    fmode
 *
 * Creates a new file by hooking it on a single inode. This is useful for files
 * that do not need to have a full-fledged inode in order to operate correctly.
 * All the files created with anon_inode_getfile() will share a single inode,
 * hence saving memory and avoiding code duplication for the file/inode/dentry
 * setup. Allows setting the fmode. Returns the newly created file* or an error
 * pointer.
 */
struct file *anon_inode_getfile_fmode(const char *name,
				const struct file_operations *fops,
				void *priv, int flags, fmode_t f_mode)
{
	struct file *file;

#ifdef __SAFE_C__
	__unsafe { file = __anon_inode_getfile(name, fops, priv, flags, 0, false); }
#else
	file = __anon_inode_getfile(name, fops, priv, flags, NULL, false);
#endif
	if (!__safec_anon_file_is_err(file))
		__safec_anon_file_set_fmode(file, f_mode);

	return file;
}
EXPORT_SYMBOL_GPL(anon_inode_getfile_fmode);

/**
 * anon_inode_create_getfile - Like anon_inode_getfile(), but creates a new
 *                             !S_PRIVATE anon inode rather than reuse the
 *                             singleton anon inode and calls the
 *                             inode_init_security_anon() LSM hook.
 *
 * @name:    [in]    name of the "class" of the new file
 * @fops:    [in]    file operations for the new file
 * @priv:    [in]    private data for the new file (will be file's private_data)
 * @flags:   [in]    flags
 * @context_inode:
 *           [in]    the logical relationship with the new inode (optional)
 *
 * Create a new anonymous inode and file pair.  This can be done for two
 * reasons:
 *
 * - for the inode to have its own security context, so that LSMs can enforce
 *   policy on the inode's creation;
 *
 * - if the caller needs a unique inode, for example in order to customize
 *   the size returned by fstat()
 *
 * The LSM may use @context_inode in inode_init_security_anon(), but a
 * reference to it is not held.
 *
 * Returns the newly created file* or an error pointer.
 */
struct file *anon_inode_create_getfile(const char *name,
				       const struct file_operations *fops,
				       void *priv, int flags,
				       const struct inode *context_inode)
{
	return __anon_inode_getfile(name, fops, priv, flags,
				    context_inode, true);
}
EXPORT_SYMBOL_GPL(anon_inode_create_getfile);

static int __anon_inode_getfd(const char *name,
			      const struct file_operations *fops,
			      void *priv, int flags,
			      const struct inode *context_inode,
			      bool make_inode)
{
	return __safec_anon_fd_add(flags, __anon_inode_getfile(name, fops, priv,
							       flags,
							       context_inode,
							       make_inode));
}

/**
 * anon_inode_getfd - creates a new file instance by hooking it up to
 *                    an anonymous inode and a dentry that describe
 *                    the "class" of the file
 *
 * @name:    [in]    name of the "class" of the new file
 * @fops:    [in]    file operations for the new file
 * @priv:    [in]    private data for the new file (will be file's private_data)
 * @flags:   [in]    flags
 *
 * Creates a new file by hooking it on a single inode. This is
 * useful for files that do not need to have a full-fledged inode in
 * order to operate correctly.  All the files created with
 * anon_inode_getfd() will use the same singleton inode, reducing
 * memory use and avoiding code duplication for the file/inode/dentry
 * setup.  Returns a newly created file descriptor or an error code.
 */
int anon_inode_getfd(const char *name, const struct file_operations *fops,
		     void *priv, int flags)
{
#ifdef __SAFE_C__
	__unsafe { return __anon_inode_getfd(name, fops, priv, flags, 0, false); }
#else
	return __anon_inode_getfd(name, fops, priv, flags, NULL, false);
#endif
}
EXPORT_SYMBOL_GPL(anon_inode_getfd);

/**
 * anon_inode_create_getfd - Like anon_inode_getfd(), but creates a new
 * !S_PRIVATE anon inode rather than reuse the singleton anon inode, and calls
 * the inode_init_security_anon() LSM hook.
 *
 * @name:    [in]    name of the "class" of the new file
 * @fops:    [in]    file operations for the new file
 * @priv:    [in]    private data for the new file (will be file's private_data)
 * @flags:   [in]    flags
 * @context_inode:
 *           [in]    the logical relationship with the new inode (optional)
 *
 * Create a new anonymous inode and file pair.  This can be done for two
 * reasons:
 *
 * - for the inode to have its own security context, so that LSMs can enforce
 *   policy on the inode's creation;
 *
 * - if the caller needs a unique inode, for example in order to customize
 *   the size returned by fstat()
 *
 * The LSM may use @context_inode in inode_init_security_anon(), but a
 * reference to it is not held.
 *
 * Returns a newly created file descriptor or an error code.
 */
int anon_inode_create_getfd(const char *name, const struct file_operations *fops,
			    void *priv, int flags,
			    const struct inode *context_inode)
{
	return __anon_inode_getfd(name, fops, priv, flags, context_inode, true);
}


__unsafe static __always_inline struct super_block *_Static
__safec_anon_init_set_mnt(struct vfsmount *_Static mnt)
{
	anon_inode_mnt = mnt;
	return mnt->mnt_sb;
}

__unsafe static __always_inline void
__safec_anon_init_set_inode(struct inode *_Static inode)
{
	inode->i_op = &anon_inode_operations;
	anon_inode_inode = inode;
}

static int __init anon_inode_init(void)
{
	struct vfsmount *mnt = kern_mount(&anon_inode_fs_type);
	struct inode *inode;
	long err;

	err = __safec_anon_mnt_err(mnt);
	if (err)
		panic("anon_inode_init() kernel mount failed (%ld)\n", err);

	inode = alloc_anon_inode(__safec_anon_init_set_mnt(mnt));
	err = __safec_anon_inode_err(inode);
	if (err)
		panic("anon_inode_init() inode allocation failed (%ld)\n", err);
	__safec_anon_init_set_inode(inode);

	return 0;
}

fs_initcall(anon_inode_init);


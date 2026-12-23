// SPDX-License-Identifier: GPL-2.0-or-later
/* Filesystem access-by-fd.
 *
 * Copyright (C) 2017 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 */

#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/syscalls.h>
#include <linux/security.h>
#include <linux/anon_inodes.h>
#include <linux/namei.h>
#include <linux/file.h>
#include <uapi/linux/mount.h>
#include <linux/audit.h>
#include "internal.h"
#include "mount.h"

__unsafe static __always_inline const char *__null_terminated
fsopen_log_pop_if_fits(struct fc_log *log, size_t len, bool *need_free,
		       long *err)
{
	const char *__null_terminated p;
	int index;

	if (unlikely(log->head == log->tail)) {
		*err = -ENODATA;
		return NULL;
	}

	index = log->tail & (ARRAY_SIZE(log->buffer) - 1);
	p = __unsafe_forge_null_terminated(const char *, log->buffer[index]);
	if (unlikely(strlen(p) > len)) {
		*err = -EMSGSIZE;
		return NULL;
	}

	log->buffer[index] = NULL;
	*need_free = log->need_free & (1 << index);
	log->need_free &= ~(1 << index);
	log->tail++;
	*err = 0;
	return p;
}

static __always_inline const char *__bidi_indexable
fsopen_nt_to_idx(const char *__null_terminated msg)
{
	return __null_terminated_to_indexable(msg);
}

static __always_inline void
fsopen_kfree_buf(const char *__bidi_indexable p)
{
	kfree(p);
}

__unsafe static __always_inline struct fs_context *
fsopen_file_fc(struct file *file)
{
	return file->private_data;
}

static __always_inline struct fc_log *__safec_nullable
fsopen_fc_log(const struct fs_context *fc)
{
	__unsafe { return fc->log.log; }
}

__unsafe static __always_inline struct fs_context *__safec_nullable
fsopen_take_file_fc(struct file *file)
{
	struct fs_context *__single __safec_nullable fc = file->private_data;

	if (fc)
		file->private_data = NULL;
	return fc;
}

__unsafe static __always_inline int
fsopen_anon_getfd(struct fs_context *_Owned fc,
		  const struct file_operations *fops, unsigned int o_flags)
{
	int fd = anon_inode_getfd("[fscontext]", fops, fc, O_RDWR | o_flags);

	if (fd < 0)
		put_fs_context(fc);
	return fd;
}

__unsafe static __always_inline void
fsopen_put_fc(struct fs_context *_Owned fc)
{
	put_fs_context(fc);
}

__unsafe static __always_inline int
fsopen_alloc_log_buf(struct fs_context *fc)
{
	struct fc_log *__safec_nullable log = kzalloc_obj(*log);

	if (!log)
		return -ENOMEM;
	refcount_set(&log->usage, 1);
	log->owner = fc->fs_type->owner;
	fc->log.log = log;
	return 0;
}

__unsafe static __always_inline struct fs_context *_Owned __safec_nullable
fsopen_mount_fc(const char __user *_fs_name, long *err)
{
	char *raw_name = strndup_user(_fs_name, PAGE_SIZE);
	const char *__null_terminated fs_name;
	struct file_system_type *__safec_nullable fs_type;
	struct fs_context *fc;

	if (IS_ERR(raw_name)) {
		*err = PTR_ERR(raw_name);
		return NULL;
	}

	fs_name = __unsafe_forge_null_terminated(const char *, raw_name);
	audit_log_fsopen(fs_name);
	fs_type = get_fs_type(fs_name);
	kfree(raw_name);
	if (!fs_type) {
		*err = -ENODEV;
		return NULL;
	}

	fc = fs_context_for_mount(fs_type, 0);
	put_filesystem(fs_type);
	if (IS_ERR(fc)) {
		*err = PTR_ERR(fc);
		return NULL;
	}
	*err = 0;
	return fc;
}

__unsafe static __always_inline struct fs_context *_Owned __safec_nullable
fsopen_reconfigure_fc(struct dentry *dentry, long *err)
{
	struct fs_context *fc = fs_context_for_reconfigure(dentry, 0, 0);

	if (IS_ERR(fc)) {
		*err = PTR_ERR(fc);
		return NULL;
	}
	*err = 0;
	return fc;
}

__unsafe static __always_inline struct filename *_Owned
fsopen_getname_flags(const char __user *path, int flags)
{
	return getname_flags(path, flags);
}

__unsafe static __always_inline void
fsopen_putname(struct filename *_Owned name)
{
	putname(name);
}

__unsafe static __always_inline struct vfsmount *__safec_nullable
fsopen_path_mnt(const struct path *path)
{
	return path->mnt;
}

__unsafe static __always_inline struct dentry *__safec_nullable
fsopen_path_dentry(const struct path *path)
{
	return path->dentry;
}

__unsafe static __always_inline struct dentry *
fsopen_mnt_root(const struct vfsmount *mnt)
{
	return mnt->mnt_root;
}

static __always_inline struct dentry *__safec_nullable
fsopen_fc_root(const struct fs_context *fc)
{
	__unsafe { return fc->root; }
}

static __always_inline struct super_block *
fsopen_dentry_sb(const struct dentry *dentry)
{
	__unsafe { return dentry->d_sb; }
}

__unsafe static __always_inline struct user_namespace *
fsopen_sb_user_ns(const struct super_block *sb)
{
	return sb->s_user_ns;
}

static __always_inline int
fsopen_reconfigure_sb(struct fs_context *fc)
{
	struct super_block *sb;
	int ret;

	__unsafe { sb = fc->root->d_sb; }
	down_write(&sb->s_umount);
	ret = reconfigure_super(fc);
	up_write(&sb->s_umount);
	return ret;
}

__unsafe static __always_inline ssize_t
fsopen_read_fc_msg(struct fs_context *fc, char __user *_buf, size_t len)
{
	const char *__bidi_indexable msg_buf;
	const char *__null_terminated __safec_nullable message;
	ssize_t err;
	long msg_err;
	bool need_free = false;
	int n;

	err = mutex_lock_interruptible(&fc->uapi_mutex);
	if (err < 0)
		return err;
	{
		struct fc_log *__safec_nullable log = fsopen_fc_log(fc);

		if (!log) {
			mutex_unlock(&fc->uapi_mutex);
			return -ENODATA;
		}
		message = fsopen_log_pop_if_fits(log, len, &need_free,
						 &msg_err);
	}
	mutex_unlock(&fc->uapi_mutex);
	if (!message)
		return msg_err;

	msg_buf = fsopen_nt_to_idx(message);
	n = strlen(message);
	err = copy_to_user(_buf, msg_buf, n) ? -EFAULT : n;
	if (need_free)
		fsopen_kfree_buf(msg_buf);
	return err;
}

/*
 * Allow the user to read back any error, warning or informational messages.
 * Only one message is returned for each read(2) call.
 */
static ssize_t fscontext_read(struct file *file,
			      char __user *_buf, size_t len, loff_t *pos)
{
	struct fs_context *fc = fsopen_file_fc(file);

	return fsopen_read_fc_msg(fc, _buf, len);
}

static int fscontext_release(struct inode *inode, struct file *file)
{
	struct fs_context *__safec_nullable fc = fsopen_take_file_fc(file);

	if (fc)
		put_fs_context(fc);
	return 0;
}

const struct file_operations fscontext_fops = {
	.read		= fscontext_read,
	.release	= fscontext_release,
};

/*
 * Attach a filesystem context to a file and an fd.
 */
static int fscontext_create_fd(struct fs_context *_Owned fc, unsigned int o_flags)
{
	return fsopen_anon_getfd(fc, &fscontext_fops, o_flags);
}

static int fscontext_alloc_log(struct fs_context *fc)
{
	return fsopen_alloc_log_buf(fc);
}

/*
 * Open a filesystem by name so that it can be configured for mounting.
 *
 * We are allowed to specify a container in which the filesystem will be
 * opened, thereby indicating which namespaces will be used (notably, which
 * network namespace will be used for network filesystems).
 */
SYSCALL_DEFINE2(fsopen, const char __user *, _fs_name, unsigned int, flags)
{
	struct fs_context *_Owned __safec_nullable fc;
	long err;
	int ret;

	if (!may_mount())
		return -EPERM;

	if (flags & ~FSOPEN_CLOEXEC)
		return -EINVAL;

	fc = fsopen_mount_fc(_fs_name, &err);
	if (!fc)
		return err;

	fc->phase = FS_CONTEXT_CREATE_PARAMS;

	ret = fscontext_alloc_log(fc);
	if (ret < 0)
		goto err_fc;

	return fscontext_create_fd(fc, flags & FSOPEN_CLOEXEC ? O_CLOEXEC : 0);

err_fc:
	fsopen_put_fc(fc);
	return ret;
}

/*
 * Pick a superblock into a context for reconfiguration.
 */
SYSCALL_DEFINE3(fspick, int, dfd, const char __user *, path, unsigned int, flags)
{
	struct fs_context *_Owned __safec_nullable fc;
	struct path target;
	struct vfsmount *__safec_nullable mnt;
	struct dentry *__safec_nullable dentry;
	struct filename *_Owned filename;
	unsigned int lookup_flags;
	long err;
	int ret;

	if (!may_mount())
		return -EPERM;

	if ((flags & ~(FSPICK_CLOEXEC |
		       FSPICK_SYMLINK_NOFOLLOW |
		       FSPICK_NO_AUTOMOUNT |
		       FSPICK_EMPTY_PATH)) != 0)
		return -EINVAL;

	lookup_flags = LOOKUP_FOLLOW | LOOKUP_AUTOMOUNT;
	if (flags & FSPICK_SYMLINK_NOFOLLOW)
		lookup_flags &= ~LOOKUP_FOLLOW;
	if (flags & FSPICK_NO_AUTOMOUNT)
		lookup_flags &= ~LOOKUP_AUTOMOUNT;
	filename = fsopen_getname_flags(path,
			 (flags & FSPICK_EMPTY_PATH) ? LOOKUP_EMPTY : 0);
	ret = filename_lookup(dfd, filename, lookup_flags, &target, NULL);
	fsopen_putname(filename);
	if (ret < 0)
		goto err;

	mnt = fsopen_path_mnt(&target);
	dentry = fsopen_path_dentry(&target);
	ret = -EINVAL;
	if (!mnt || !dentry || fsopen_mnt_root(mnt) != dentry)
		goto err_path;

	fc = fsopen_reconfigure_fc(dentry, &err);
	if (!fc) {
		ret = err;
		goto err_path;
	}

	fc->phase = FS_CONTEXT_RECONF_PARAMS;

	ret = fscontext_alloc_log(fc);
	if (ret < 0)
		goto err_fc;

	path_put(&target);
	return fscontext_create_fd(fc, flags & FSPICK_CLOEXEC ? O_CLOEXEC : 0);

err_fc:
	fsopen_put_fc(fc);
err_path:
	path_put(&target);
err:
	return ret;
}

static int vfs_cmd_create(struct fs_context *fc, bool exclusive)
{
	struct super_block *sb;
	int ret;

	if (fc->phase != FS_CONTEXT_CREATE_PARAMS)
		return -EBUSY;

	if (!mount_capable(fc))
		return -EPERM;

	fc->phase = FS_CONTEXT_CREATING;
	fc->exclusive = exclusive;

	ret = vfs_get_tree(fc);
	if (ret) {
		fc->phase = FS_CONTEXT_FAILED;
		return ret;
	}

	{
		struct dentry *__safec_nullable root = fsopen_fc_root(fc);

		if (!root)
			return -EINVAL;
		sb = fsopen_dentry_sb(root);
	}
	ret = security_sb_kern_mount(sb);
	if (unlikely(ret)) {
		fc_drop_locked(fc);
		fc->phase = FS_CONTEXT_FAILED;
		return ret;
	}

	/* vfs_get_tree() callchains will have grabbed @s_umount */
	up_write(&sb->s_umount);
	fc->phase = FS_CONTEXT_AWAITING_MOUNT;
	return 0;
}

static int vfs_cmd_reconfigure(struct fs_context *fc)
{
	struct super_block *sb;
	int ret;

	if (fc->phase != FS_CONTEXT_RECONF_PARAMS)
		return -EBUSY;

	fc->phase = FS_CONTEXT_RECONFIGURING;

	{
		struct dentry *__safec_nullable root = fsopen_fc_root(fc);

		if (!root) {
			fc->phase = FS_CONTEXT_FAILED;
			return -EINVAL;
		}
		sb = fsopen_dentry_sb(root);
	}
	if (!ns_capable(fsopen_sb_user_ns(sb), CAP_SYS_ADMIN)) {
		fc->phase = FS_CONTEXT_FAILED;
		return -EPERM;
	}

	ret = fsopen_reconfigure_sb(fc);
	if (ret) {
		fc->phase = FS_CONTEXT_FAILED;
		return ret;
	}

	vfs_clean_context(fc);
	return 0;
}

/*
 * Check the state and apply the configuration.  Note that this function is
 * allowed to 'steal' the value by setting param->xxx to NULL before returning.
 */
static int vfs_fsconfig_locked(struct fs_context *fc, int cmd,
			       struct fs_parameter *param)
{
	int ret;

	ret = finish_clean_context(fc);
	if (ret)
		return ret;
	switch (cmd) {
	case FSCONFIG_CMD_CREATE:
		return vfs_cmd_create(fc, false);
	case FSCONFIG_CMD_CREATE_EXCL:
		return vfs_cmd_create(fc, true);
	case FSCONFIG_CMD_RECONFIGURE:
		return vfs_cmd_reconfigure(fc);
	default:
		if (fc->phase != FS_CONTEXT_CREATE_PARAMS &&
		    fc->phase != FS_CONTEXT_RECONF_PARAMS)
			return -EBUSY;

		return vfs_parse_fs_param(fc, param);
	}
}

/**
 * sys_fsconfig - Set parameters and trigger actions on a context
 * @fd: The filesystem context to act upon
 * @cmd: The action to take
 * @_key: Where appropriate, the parameter key to set
 * @_value: Where appropriate, the parameter value to set
 * @aux: Additional information for the value
 *
 * This system call is used to set parameters on a context, including
 * superblock settings, data source and security labelling.
 *
 * Actions include triggering the creation of a superblock and the
 * reconfiguration of the superblock attached to the specified context.
 *
 * When setting a parameter, @cmd indicates the type of value being proposed
 * and @_key indicates the parameter to be altered.
 *
 * @_value and @aux are used to specify the value, should a value be required:
 *
 * (*) fsconfig_set_flag: No value is specified.  The parameter must be boolean
 *     in nature.  The key may be prefixed with "no" to invert the
 *     setting. @_value must be NULL and @aux must be 0.
 *
 * (*) fsconfig_set_string: A string value is specified.  The parameter can be
 *     expecting boolean, integer, string or take a path.  A conversion to an
 *     appropriate type will be attempted (which may include looking up as a
 *     path).  @_value points to a NUL-terminated string and @aux must be 0.
 *
 * (*) fsconfig_set_binary: A binary blob is specified.  @_value points to the
 *     blob and @aux indicates its size.  The parameter must be expecting a
 *     blob.
 *
 * (*) fsconfig_set_path: A non-empty path is specified.  The parameter must be
 *     expecting a path object.  @_value points to a NUL-terminated string that
 *     is the path and @aux is a file descriptor at which to start a relative
 *     lookup or AT_FDCWD.
 *
 * (*) fsconfig_set_path_empty: As fsconfig_set_path, but with AT_EMPTY_PATH
 *     implied.
 *
 * (*) fsconfig_set_fd: An open file descriptor is specified.  @_value must be
 *     NULL and @aux indicates the file descriptor.
 */
__unsafe static __always_inline int
fsopen_do_fsconfig(int fd, unsigned int cmd, const char __user *_key,
		   const void __user *_value, int aux)
{
	struct fs_context *__single fc;
	int ret;
	int lookup_flags = 0;
	struct fs_parameter param = {
		.type	= fs_value_is_undefined,
	};

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	if (fd_file(f)->f_op != &fscontext_fops)
		return -EINVAL;

	fc = fd_file(f)->private_data;

	if (_key) {
		char *__single key = strndup_user(_key, 256);

		if (IS_ERR(key))
			return PTR_ERR(key);
		param.key = __unsafe_forge_null_terminated(const char *, key);
	}

	switch (cmd) {
	case FSCONFIG_SET_FLAG:
		param.type = fs_value_is_flag;
		break;
	case FSCONFIG_SET_STRING: {
		char *__single str;

		param.type = fs_value_is_string;
		str = strndup_user(__unsafe_forge_null_terminated(const char __user *, _value),
				   256);
		if (IS_ERR(str)) {
			ret = PTR_ERR(str);
			goto out_key;
		}
		param.string = str;
		param.size = strlen(__unsafe_forge_null_terminated(const char *, str));
		break;
	}
	case FSCONFIG_SET_BINARY: {
		void *__single blob;

		param.type = fs_value_is_blob;
		param.size = aux;
		blob = memdup_user_nul(_value, aux);
		if (IS_ERR(blob)) {
			ret = PTR_ERR(blob);
			goto out_key;
		}
		param.blob = blob;
		break;
	}
	case FSCONFIG_SET_PATH_EMPTY:
		lookup_flags = LOOKUP_EMPTY;
		fallthrough;
	case FSCONFIG_SET_PATH: {
		struct filename *__single name;

		param.type = fs_value_is_filename;
		name = getname_flags(__unsafe_forge_null_terminated(const char __user *, _value),
				     lookup_flags);
		if (IS_ERR(name)) {
			ret = PTR_ERR(name);
			goto out_key;
		}
		param.dirfd = aux;
		param.name = name;
		param.size = strlen(name->name);
		break;
	}
	case FSCONFIG_SET_FD: {
		struct file *__single __safec_nullable file;

		param.type = fs_value_is_file;
		ret = -EBADF;
		file = fget_raw(aux);
		if (!file)
			goto out_key;
		param.file = file;
		param.dirfd = aux;
		break;
	}
	default:
		break;
	}

	ret = mutex_lock_interruptible(&fc->uapi_mutex);
	if (ret == 0) {
		ret = vfs_fsconfig_locked(fc, cmd, &param);
		mutex_unlock(&fc->uapi_mutex);
	}

	/* Clean up the our record of any value that we obtained from
	 * userspace.  Note that the value may have been stolen by the LSM or
	 * filesystem, in which case the value pointer will have been cleared.
	 */
	switch (cmd) {
	case FSCONFIG_SET_STRING:
	case FSCONFIG_SET_BINARY:
		if (param.string)
			kfree(param.string);
		break;
	case FSCONFIG_SET_PATH:
	case FSCONFIG_SET_PATH_EMPTY:
		if (param.name)
			putname(param.name);
		break;
	case FSCONFIG_SET_FD:
		if (param.file)
			fput(param.file);
		break;
	default:
		break;
	}
out_key:
	if (param.key)
		kfree(__unsafe_forge_single(const void *, param.key));
	return ret;
}

SYSCALL_DEFINE5(fsconfig,
		int, fd,
		unsigned int, cmd,
		const char __user *, _key,
		const void __user *, _value,
		int, aux)
{
	int lookup_flags = 0;

	if (fd < 0)
		return -EINVAL;

	switch (cmd) {
	case FSCONFIG_SET_FLAG:
		if (!_key || _value || aux)
			return -EINVAL;
		break;
	case FSCONFIG_SET_STRING:
		if (!_key || !_value || aux)
			return -EINVAL;
		break;
	case FSCONFIG_SET_BINARY:
		if (!_key || !_value || aux <= 0 || aux > 1024 * 1024)
			return -EINVAL;
		break;
	case FSCONFIG_SET_PATH:
	case FSCONFIG_SET_PATH_EMPTY:
		if (!_key || !_value || (aux != AT_FDCWD && aux < 0))
			return -EINVAL;
		break;
	case FSCONFIG_SET_FD:
		if (!_key || _value || aux < 0)
			return -EINVAL;
		break;
	case FSCONFIG_CMD_CREATE:
	case FSCONFIG_CMD_CREATE_EXCL:
	case FSCONFIG_CMD_RECONFIGURE:
		if (_key || _value || aux)
			return -EINVAL;
		break;
	default:
		return -EOPNOTSUPP;
	}

	(void)lookup_flags;
	return fsopen_do_fsconfig(fd, cmd, _key, _value, aux);
}

// SPDX-License-Identifier: GPL-2.0
/*
 * Routines that mimic syscalls, but don't use the user address space or file
 * descriptors.  Only for init/ and related early init code.
 */
#include <linux/init.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/file.h>
#include <linux/init_syscalls.h>
#include <linux/security.h>
#include "internal.h"

#ifdef __SAFE_C__
__unsafe static __always_inline int
__safec_init_path_permission(const struct path *path, int mask)
{
	return path_permission(path, mask);
}

__unsafe static __always_inline struct vfsmount *__safec_nullable
__safec_init_path_mnt(const struct path *path)
{
	return path->mnt;
}

__unsafe static __always_inline struct filename *_Owned
__safec_init_getname_kernel(const char *filename)
{
	return getname_kernel(filename);
}

__unsafe static __always_inline void
__safec_init_putname(struct filename *_Owned name)
{
	putname(name);
}

__unsafe static __always_inline const char *__null_terminated
__safec_init_cstr(char *s)
{
	return __unsafe_forge_null_terminated(const char *, s);
}

__unsafe static __always_inline void
__safec_init_fd_install_get(unsigned int fd, struct file *file)
{
	fd_install(fd, get_file(file));
}

__unsafe static __always_inline void
__safec_init_set_fs_pwd(const struct path *path)
{
	set_fs_pwd(current->fs, path);
}

__unsafe static __always_inline void
__safec_init_set_fs_root(const struct path *path)
{
	set_fs_root(current->fs, path);
}

__unsafe static __always_inline bool __safec_init_capable_chroot(void)
{
	return ns_capable(current_user_ns(), CAP_SYS_CHROOT);
}
#endif

int __init init_pivot_root(const char *new_root, const char *put_old)
{
#ifdef __SAFE_C__
	struct path new_path = {};
	struct path old_path = {};
	int ret;

	ret = kern_path(new_root, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &new_path);
	if (ret)
		return ret;

	ret = kern_path(put_old, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &old_path);
	if (ret) {
		path_put(&new_path);
		return ret;
	}

	ret = path_pivot_root(&new_path, &old_path);
	path_put(&old_path);
	path_put(&new_path);
	return ret;
#else
	struct path new_path __free(path_put) = {};
	struct path old_path __free(path_put) = {};
	int ret;

	ret = kern_path(new_root, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &new_path);
	if (ret)
		return ret;

	ret = kern_path(put_old, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &old_path);
	if (ret)
		return ret;

	return path_pivot_root(&new_path, &old_path);
#endif
}

int __init init_mount(const char *dev_name, const char *dir_name,
		const char *type_page, unsigned long flags,
		void *__safec_nullable data_page)
{
	struct path path;
	int ret;

	ret = kern_path(dir_name, LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;
	ret = path_mount(dev_name, &path, type_page, flags, data_page);
	path_put(&path);
	return ret;
}

int __init init_umount(const char *name, int flags)
{
	int lookup_flags = LOOKUP_MOUNTPOINT;
	struct path path;
	int ret;

	if (!(flags & UMOUNT_NOFOLLOW))
		lookup_flags |= LOOKUP_FOLLOW;
	ret = kern_path(name, lookup_flags, &path);
	if (ret)
		return ret;
	return path_umount(&path, flags);
}

int __init init_chdir(const char *filename)
{
	struct path path;
	int error;

	error = kern_path(filename, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &path);
	if (error)
		return error;
#ifdef __SAFE_C__
	error = __safec_init_path_permission(&path, MAY_EXEC | MAY_CHDIR);
	if (!error)
		__safec_init_set_fs_pwd(&path);
#else
	error = path_permission(&path, MAY_EXEC | MAY_CHDIR);
	if (!error)
		set_fs_pwd(current->fs, &path);
#endif
	path_put(&path);
	return error;
}

int __init init_chroot(const char *filename)
{
	struct path path;
	int error;

	error = kern_path(filename, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &path);
	if (error)
		return error;
#ifdef __SAFE_C__
	error = __safec_init_path_permission(&path, MAY_EXEC | MAY_CHDIR);
#else
	error = path_permission(&path, MAY_EXEC | MAY_CHDIR);
#endif
	if (error)
		goto dput_and_out;
	error = -EPERM;
#ifdef __SAFE_C__
	if (!__safec_init_capable_chroot())
		goto dput_and_out;
#else
	if (!ns_capable(current_user_ns(), CAP_SYS_CHROOT))
		goto dput_and_out;
#endif
	error = security_path_chroot(&path);
	if (error)
		goto dput_and_out;
#ifdef __SAFE_C__
	__safec_init_set_fs_root(&path);
#else
	set_fs_root(current->fs, &path);
#endif
dput_and_out:
	path_put(&path);
	return error;
}

int __init init_chown(const char *filename, uid_t user, gid_t group, int flags)
{
	int lookup_flags = (flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;
	struct vfsmount *__safec_nullable mnt;
	struct path path;
	int error;

	error = kern_path(filename, lookup_flags, &path);
	if (error)
		return error;
#ifdef __SAFE_C__
	mnt = __safec_init_path_mnt(&path);
#else
	mnt = path.mnt;
#endif
	if (!mnt) {
		path_put(&path);
		return -EINVAL;
	}
	error = mnt_want_write(mnt);
	if (!error) {
		error = chown_common(&path, user, group);
		mnt_drop_write(mnt);
	}
	path_put(&path);
	return error;
}

int __init init_chmod(const char *filename, umode_t mode)
{
	struct path path;
	int error;

	error = kern_path(filename, LOOKUP_FOLLOW, &path);
	if (error)
		return error;
	error = chmod_common(&path, mode);
	path_put(&path);
	return error;
}

int __init init_eaccess(const char *filename)
{
	struct path path;
	int error;

	error = kern_path(filename, LOOKUP_FOLLOW, &path);
	if (error)
		return error;
#ifdef __SAFE_C__
	error = __safec_init_path_permission(&path, MAY_ACCESS);
#else
	error = path_permission(&path, MAY_ACCESS);
#endif
	path_put(&path);
	return error;
}

int __init init_stat(const char *filename, struct kstat *stat, int flags)
{
	int lookup_flags = (flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;
	struct path path;
	int error;

	error = kern_path(filename, lookup_flags, &path);
	if (error)
		return error;
	error = vfs_getattr(&path, stat, STATX_BASIC_STATS,
			    flags | AT_NO_AUTOMOUNT);
	path_put(&path);
	return error;
}

int __init init_mknod(const char *filename, umode_t mode, unsigned int dev)
{
#ifdef __SAFE_C__
	struct filename *_Owned name = __safec_init_getname_kernel(filename);
	int ret = filename_mknodat(AT_FDCWD, name, mode, dev);
	__safec_init_putname(name);
	return ret;
#else
	CLASS(filename_kernel, name)(filename);
	return filename_mknodat(AT_FDCWD, name, mode, dev);
#endif
}

int __init init_link(const char *oldname, const char *newname)
{
#ifdef __SAFE_C__
	struct filename *_Owned old = __safec_init_getname_kernel(oldname);
	struct filename *_Owned new = __safec_init_getname_kernel(newname);
	int ret = filename_linkat(AT_FDCWD, old, AT_FDCWD, new, 0);
	__safec_init_putname(new);
	__safec_init_putname(old);
	return ret;
#else
	CLASS(filename_kernel, old)(oldname);
	CLASS(filename_kernel, new)(newname);
	return filename_linkat(AT_FDCWD, old, AT_FDCWD, new, 0);
#endif
}

int __init init_symlink(const char *oldname, const char *newname)
{
#ifdef __SAFE_C__
	struct filename *_Owned old = __safec_init_getname_kernel(oldname);
	struct filename *_Owned new = __safec_init_getname_kernel(newname);
	int ret = filename_symlinkat(old, AT_FDCWD, new);
	__safec_init_putname(new);
	__safec_init_putname(old);
	return ret;
#else
	CLASS(filename_kernel, old)(oldname);
	CLASS(filename_kernel, new)(newname);
	return filename_symlinkat(old, AT_FDCWD, new);
#endif
}

int __init init_unlink(const char *pathname)
{
#ifdef __SAFE_C__
	struct filename *_Owned name = __safec_init_getname_kernel(pathname);
	int ret = filename_unlinkat(AT_FDCWD, name);
	__safec_init_putname(name);
	return ret;
#else
	CLASS(filename_kernel, name)(pathname);
	return filename_unlinkat(AT_FDCWD, name);
#endif
}

int __init init_mkdir(const char *pathname, umode_t mode)
{
#ifdef __SAFE_C__
	struct filename *_Owned name = __safec_init_getname_kernel(pathname);
	int ret = filename_mkdirat(AT_FDCWD, name, mode);
	__safec_init_putname(name);
	return ret;
#else
	CLASS(filename_kernel, name)(pathname);
	return filename_mkdirat(AT_FDCWD, name, mode);
#endif
}

int __init init_rmdir(const char *pathname)
{
#ifdef __SAFE_C__
	struct filename *_Owned name = __safec_init_getname_kernel(pathname);
	int ret = filename_rmdir(AT_FDCWD, name);
	__safec_init_putname(name);
	return ret;
#else
	CLASS(filename_kernel, name)(pathname);
	return filename_rmdir(AT_FDCWD, name);
#endif
}

int __init init_utimes(char *filename, struct timespec64 *ts)
{
	struct path path;
	int error;

#ifdef __SAFE_C__
	error = kern_path(__safec_init_cstr(filename), 0, &path);
#else
	error = kern_path(filename, 0, &path);
#endif
	if (error)
		return error;
	error = vfs_utimes(&path, ts);
	path_put(&path);
	return error;
}

int __init init_dup(struct file *file)
{
	int fd;

	fd = get_unused_fd_flags(0);
	if (fd < 0)
		return fd;
#ifdef __SAFE_C__
	__safec_init_fd_install_get(fd, file);
#else
	fd_install(fd, get_file(file));
#endif
	return 0;
}

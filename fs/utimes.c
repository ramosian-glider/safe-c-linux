// SPDX-License-Identifier: GPL-2.0
#include <linux/file.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/utime.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <linux/compat.h>
#include <asm/unistd.h>
#include <linux/filelock.h>
#include "internal.h"

__unsafe static __always_inline struct vfsmount *__safec_nullable
__utimes_path_mnt(const struct path *path)
{
	return path->mnt;
}

__unsafe static __always_inline struct dentry *__safec_nullable
__utimes_path_dentry(const struct path *path)
{
	return path->dentry;
}

__unsafe static __always_inline struct inode *
__utimes_d_inode(const struct dentry *dentry)
{
	return d_inode(dentry);
}

__unsafe static __always_inline int
__utimes_mnt_want_write(const struct vfsmount *mnt)
{
	return mnt_want_write((struct vfsmount *)mnt);
}

__unsafe static __always_inline const struct mnt_idmap *
__utimes_mnt_idmap(struct vfsmount *mnt)
{
	return mnt_idmap(mnt);
}

__unsafe static __always_inline void
__utimes_inode_lock(const struct inode *inode)
{
	inode_lock((struct inode *)inode);
}

__unsafe static __always_inline void
__utimes_inode_unlock(const struct inode *inode)
{
	inode_unlock((struct inode *)inode);
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct timespec64 *__bidi_indexable
__utimes_forge_ts(struct timespec64 *times)
{
	return __unsafe_forge_bidi_indexable(struct timespec64 *, times,
					     2 * sizeof(struct timespec64));
}

__unsafe static __always_inline struct __kernel_timespec __user *__bidi_indexable
__utimes_forge_uts(struct __kernel_timespec __user *utimes)
{
	return __unsafe_forge_bidi_indexable(struct __kernel_timespec __user *,
					     utimes,
					     2 * sizeof(struct __kernel_timespec));
}

__unsafe static __always_inline const char __user *__null_terminated
__utimes_forge_filename(char __user *filename)
{
	return __unsafe_forge_null_terminated(const char __user *, filename);
}

__unsafe static __always_inline int
__utimes_get_utimbuf(struct timespec64 *__bidi_indexable tv,
		     struct utimbuf __user *times)
{
	if (get_user(tv[0].tv_sec, &times->actime) ||
	    get_user(tv[1].tv_sec, &times->modtime))
		return -EFAULT;
	return 0;
}
#endif

__unsafe static __always_inline struct filename *_Owned
__utimes_getname_uflags(const char __user *filename, int flags)
{
	return getname_uflags(filename, flags);
}

__unsafe static __always_inline void
__utimes_putname(struct filename *_Owned name)
{
	putname(name);
}

__unsafe static __always_inline int
__utimes_fd(int fd, struct timespec64 *times)
{
	struct fd f = fdget(fd);
	int ret;

	if (fd_empty(f))
		return -EBADF;
	ret = vfs_utimes(&fd_file(f)->f_path, times);
	fdput(f);
	return ret;
}

static bool nsec_valid(long nsec)
{
	if (nsec == UTIME_OMIT || nsec == UTIME_NOW)
		return true;

	return nsec >= 0 && nsec <= 999999999;
}

__unsafe static __always_inline int
__utimes_notify_change(const struct vfsmount *mnt, const struct dentry *dentry,
		       struct iattr *attr,
		       struct delegated_inode *delegated_inode)
{
	return notify_change(mnt_idmap(mnt), (struct dentry *)dentry, attr,
			     delegated_inode);
}

__unsafe static __always_inline void
__utimes_mnt_drop_write(const struct vfsmount *mnt)
{
	mnt_drop_write((struct vfsmount *)mnt);
}

int vfs_utimes(const struct path *path, struct timespec64 *times)
{
	int error;
	struct iattr newattrs;
	struct vfsmount *__safec_nullable mnt = __utimes_path_mnt(path);
	struct dentry *__safec_nullable dentry = __utimes_path_dentry(path);
	struct inode *inode;
	struct delegated_inode delegated_inode = { };

	if (!mnt || !dentry)
		return -ENOENT;
	inode = __utimes_d_inode(dentry);

#ifdef __SAFE_C__
	if (times) {
		struct timespec64 *__bidi_indexable t = __utimes_forge_ts(times);

		if (!nsec_valid(t[0].tv_nsec) ||
		    !nsec_valid(t[1].tv_nsec))
			return -EINVAL;
		if (t[0].tv_nsec == UTIME_NOW &&
		    t[1].tv_nsec == UTIME_NOW)
			__unsafe { times = 0; }
	}

	error = __utimes_mnt_want_write(mnt);
	if (error)
		goto out;

	newattrs.ia_valid = ATTR_CTIME | ATTR_MTIME | ATTR_ATIME;
	if (times) {
		struct timespec64 *__bidi_indexable t = __utimes_forge_ts(times);
		if (t[0].tv_nsec == UTIME_OMIT)
			newattrs.ia_valid &= ~ATTR_ATIME;
		else if (t[0].tv_nsec != UTIME_NOW) {
			newattrs.ia_atime = t[0];
			newattrs.ia_valid |= ATTR_ATIME_SET;
		}

		if (t[1].tv_nsec == UTIME_OMIT)
			newattrs.ia_valid &= ~ATTR_MTIME;
		else if (t[1].tv_nsec != UTIME_NOW) {
			newattrs.ia_mtime = t[1];
			newattrs.ia_valid |= ATTR_MTIME_SET;
		}
		/*
		 * Tell setattr_prepare(), that this is an explicit time
		 * update, even if neither ATTR_ATIME_SET nor ATTR_MTIME_SET
		 * were used.
		 */
		newattrs.ia_valid |= ATTR_TIMES_SET;
	} else {
		newattrs.ia_valid |= ATTR_TOUCH;
	}
#else
	if (times) {
		if (!nsec_valid(times[0].tv_nsec) ||
		    !nsec_valid(times[1].tv_nsec))
			return -EINVAL;
		if (times[0].tv_nsec == UTIME_NOW &&
		    times[1].tv_nsec == UTIME_NOW)
			times = NULL;
	}

	error = __utimes_mnt_want_write(mnt);
	if (error)
		goto out;

	newattrs.ia_valid = ATTR_CTIME | ATTR_MTIME | ATTR_ATIME;
	if (times) {
		if (times[0].tv_nsec == UTIME_OMIT)
			newattrs.ia_valid &= ~ATTR_ATIME;
		else if (times[0].tv_nsec != UTIME_NOW) {
			newattrs.ia_atime = times[0];
			newattrs.ia_valid |= ATTR_ATIME_SET;
		}

		if (times[1].tv_nsec == UTIME_OMIT)
			newattrs.ia_valid &= ~ATTR_MTIME;
		else if (times[1].tv_nsec != UTIME_NOW) {
			newattrs.ia_mtime = times[1];
			newattrs.ia_valid |= ATTR_MTIME_SET;
		}
		/*
		 * Tell setattr_prepare(), that this is an explicit time
		 * update, even if neither ATTR_ATIME_SET nor ATTR_MTIME_SET
		 * were used.
		 */
		newattrs.ia_valid |= ATTR_TIMES_SET;
	} else {
		newattrs.ia_valid |= ATTR_TOUCH;
	}
#endif
retry_deleg:
	__utimes_inode_lock(inode);
	error = __utimes_notify_change(mnt, dentry, &newattrs,
				       &delegated_inode);
	__utimes_inode_unlock(inode);
	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}

	__utimes_mnt_drop_write(mnt);
out:
	return error;
}
EXPORT_SYMBOL_GPL(vfs_utimes);

static int do_utimes_path(int dfd, const char __user *filename,
		struct timespec64 *times, int flags)
{
	struct path path;
	int lookup_flags = 0, error;

	if (flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH))
		return -EINVAL;

	if (!(flags & AT_SYMLINK_NOFOLLOW))
		lookup_flags |= LOOKUP_FOLLOW;

#ifdef __SAFE_C__
	{
		struct filename *_Owned name = __utimes_getname_uflags(filename, flags);
retry:
		error = filename_lookup(dfd, name, lookup_flags, &path, NULL);
		if (!error) {
			error = vfs_utimes(&path, times);
			path_put(&path);
			if (retry_estale(error, lookup_flags)) {
				lookup_flags |= LOOKUP_REVAL;
				goto retry;
			}
		}
		__utimes_putname(name);
		return error;
	}
#else
	CLASS(filename_uflags, name)(filename, flags);
retry:
	error = filename_lookup(dfd, name, lookup_flags, &path, NULL);
	if (error)
		return error;
	error = vfs_utimes(&path, times);
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
#endif
}

static int do_utimes_fd(int fd, struct timespec64 *times, int flags)
{
	if (flags)
		return -EINVAL;

#ifdef __SAFE_C__
	return __utimes_fd(fd, times);
#else
	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	return vfs_utimes(&fd_file(f)->f_path, times);
#endif
}

/*
 * do_utimes - change times on filename or file descriptor
 * @dfd: open file descriptor, -1 or AT_FDCWD
 * @filename: path name or NULL
 * @times: new times or NULL
 * @flags: zero or more flags (only AT_SYMLINK_NOFOLLOW for the moment)
 *
 * If filename is NULL and dfd refers to an open file, then operate on
 * the file.  Otherwise look up filename, possibly using dfd as a
 * starting point.
 *
 * If times==NULL, set access and modification to current time,
 * must be owner or have write permission.
 * Else, update from *times, must be owner or super user.
 */
long do_utimes(int dfd, const char __user *filename, struct timespec64 *times,
	       int flags)
{
	if (filename == NULL && dfd != AT_FDCWD)
		return do_utimes_fd(dfd, times, flags);
	return do_utimes_path(dfd, filename, times, flags);
}

SYSCALL_DEFINE4(utimensat, int, dfd, const char __user *, filename,
		struct __kernel_timespec __user *, utimes, int, flags)
{
	struct timespec64 tstimes[2];

	if (utimes) {
#ifdef __SAFE_C__
		struct __kernel_timespec __user *__bidi_indexable ut =
			__utimes_forge_uts(utimes);
		if ((get_timespec64(&tstimes[0], &ut[0]) ||
			get_timespec64(&tstimes[1], &ut[1])))
			return -EFAULT;
#else
		if ((get_timespec64(&tstimes[0], &utimes[0]) ||
			get_timespec64(&tstimes[1], &utimes[1])))
			return -EFAULT;
#endif

		/* Nothing to do, we must not even check the path.  */
		if (tstimes[0].tv_nsec == UTIME_OMIT &&
		    tstimes[1].tv_nsec == UTIME_OMIT)
			return 0;
	}

#ifdef __SAFE_C__
	__unsafe { return do_utimes(dfd, filename, utimes ? tstimes : 0, flags); }
#else
	return do_utimes(dfd, filename, utimes ? tstimes : NULL, flags);
#endif
}

#ifdef __ARCH_WANT_SYS_UTIME
/*
 * futimesat(), utimes() and utime() are older versions of utimensat()
 * that are provided for compatibility with traditional C libraries.
 * On modern architectures, we always use libc wrappers around
 * utimensat() instead.
 */
static long do_futimesat(int dfd, const char __user *filename,
			 struct __kernel_old_timeval __user *utimes)
{
	struct __kernel_old_timeval times[2];
	struct timespec64 tstimes[2];

	if (utimes) {
		if (copy_from_user(&times, utimes, sizeof(times)))
			return -EFAULT;

		/* This test is needed to catch all invalid values.  If we
		   would test only in do_utimes we would miss those invalid
		   values truncated by the multiplication with 1000.  Note
		   that we also catch UTIME_{NOW,OMIT} here which are only
		   valid for utimensat.  */
		if (times[0].tv_usec >= 1000000 || times[0].tv_usec < 0 ||
		    times[1].tv_usec >= 1000000 || times[1].tv_usec < 0)
			return -EINVAL;

		tstimes[0].tv_sec = times[0].tv_sec;
		tstimes[0].tv_nsec = 1000 * times[0].tv_usec;
		tstimes[1].tv_sec = times[1].tv_sec;
		tstimes[1].tv_nsec = 1000 * times[1].tv_usec;
	}

#ifdef __SAFE_C__
	__unsafe { return do_utimes(dfd, filename, utimes ? tstimes : 0, 0); }
#else
	return do_utimes(dfd, filename, utimes ? tstimes : NULL, 0);
#endif
}


SYSCALL_DEFINE3(futimesat, int, dfd, const char __user *, filename,
		struct __kernel_old_timeval __user *, utimes)
{
	return do_futimesat(dfd, filename, utimes);
}

SYSCALL_DEFINE2(utimes, char __user *, filename,
		struct __kernel_old_timeval __user *, utimes)
{
#ifdef __SAFE_C__
	return do_futimesat(AT_FDCWD, __utimes_forge_filename(filename), utimes);
#else
	return do_futimesat(AT_FDCWD, filename, utimes);
#endif
}

SYSCALL_DEFINE2(utime, char __user *, filename, struct utimbuf __user *, times)
{
	struct timespec64 tv[2];

	if (times) {
#ifdef __SAFE_C__
		if (__utimes_get_utimbuf(tv, times))
			return -EFAULT;
#else
		if (get_user(tv[0].tv_sec, &times->actime) ||
		    get_user(tv[1].tv_sec, &times->modtime))
			return -EFAULT;
#endif
		tv[0].tv_nsec = 0;
		tv[1].tv_nsec = 0;
	}
#ifdef __SAFE_C__
	__unsafe {
		return do_utimes(AT_FDCWD,
				 __utimes_forge_filename(filename),
				 times ? tv : 0, 0);
	}
#else
	return do_utimes(AT_FDCWD, filename, times ? tv : NULL, 0);
#endif
}
#endif

#ifdef CONFIG_COMPAT_32BIT_TIME
/*
 * Not all architectures have sys_utime, so implement this in terms
 * of sys_utimes.
 */
#ifdef __ARCH_WANT_SYS_UTIME32
SYSCALL_DEFINE2(utime32, const char __user *, filename,
		struct old_utimbuf32 __user *, t)
{
	struct timespec64 tv[2];

	if (t) {
		if (get_user(tv[0].tv_sec, &t->actime) ||
		    get_user(tv[1].tv_sec, &t->modtime))
			return -EFAULT;
		tv[0].tv_nsec = 0;
		tv[1].tv_nsec = 0;
	}
#ifdef __SAFE_C__
	__unsafe { return do_utimes(AT_FDCWD, filename, t ? tv : 0, 0); }
#else
	return do_utimes(AT_FDCWD, filename, t ? tv : NULL, 0);
#endif
}
#endif

SYSCALL_DEFINE4(utimensat_time32, unsigned int, dfd, const char __user *, filename, struct old_timespec32 __user *, t, int, flags)
{
	struct timespec64 tv[2];

	if  (t) {
		if (get_old_timespec32(&tv[0], &t[0]) ||
		    get_old_timespec32(&tv[1], &t[1]))
			return -EFAULT;

		if (tv[0].tv_nsec == UTIME_OMIT && tv[1].tv_nsec == UTIME_OMIT)
			return 0;
	}
#ifdef __SAFE_C__
	__unsafe { return do_utimes(dfd, filename, t ? tv : 0, flags); }
#else
	return do_utimes(dfd, filename, t ? tv : NULL, flags);
#endif
}

#ifdef __ARCH_WANT_SYS_UTIME32
static long do_compat_futimesat(unsigned int dfd, const char __user *filename,
				struct old_timeval32 __user *t)
{
	struct timespec64 tv[2];

	if (t) {
		if (get_user(tv[0].tv_sec, &t[0].tv_sec) ||
		    get_user(tv[0].tv_nsec, &t[0].tv_usec) ||
		    get_user(tv[1].tv_sec, &t[1].tv_sec) ||
		    get_user(tv[1].tv_nsec, &t[1].tv_usec))
			return -EFAULT;
		if (tv[0].tv_nsec >= 1000000 || tv[0].tv_nsec < 0 ||
		    tv[1].tv_nsec >= 1000000 || tv[1].tv_nsec < 0)
			return -EINVAL;
		tv[0].tv_nsec *= 1000;
		tv[1].tv_nsec *= 1000;
	}
#ifdef __SAFE_C__
	__unsafe { return do_utimes(dfd, filename, t ? tv : 0, 0); }
#else
	return do_utimes(dfd, filename, t ? tv : NULL, 0);
#endif
}

SYSCALL_DEFINE3(futimesat_time32, unsigned int, dfd,
		       const char __user *, filename,
		       struct old_timeval32 __user *, t)
{
	return do_compat_futimesat(dfd, filename, t);
}

SYSCALL_DEFINE2(utimes_time32, const char __user *, filename, struct old_timeval32 __user *, t)
{
	return do_compat_futimesat(AT_FDCWD, filename, t);
}
#endif
#endif

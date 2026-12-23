/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/syscalls.h>
#include <linux/export.h>
#include <linux/uaccess.h>
#include <linux/fs_struct.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/prefetch.h>
#include "mount.h"
#include "internal.h"

#ifdef __SAFE_C__
struct _View prepend_buffer {
	char *__safec_counted_by(cap) base;
	int cap;
	int len;
};

__unsafe static __always_inline char *__bidi_indexable
__dp_forge_bidi(char *buf, int cap)
{
	return __unsafe_forge_bidi_indexable(char *, buf, cap);
}

static inline struct prepend_buffer __safec_init_prepend_buffer(char *buf, int len)
{
	int cap = len > 0 ? len : 0;
	char *__bidi_indexable p = __dp_forge_bidi(buf, cap);

	return (struct prepend_buffer){ .base = p, .cap = cap, .len = len };
}
#define DECLARE_BUFFER(__name, __buf, __len) \
	struct prepend_buffer __name = __safec_init_prepend_buffer(__buf, __len)

__unsafe static __always_inline char *
__dp_extract_path(const struct path *anchor, const struct prepend_buffer *p)
{
	if (likely(p->len >= 0))
		return __unsafe_forge_single(char *, p->base + p->len);
	return ERR_PTR(-ENAMETOOLONG);
}

__unsafe static __always_inline char *
__dp_extract_dentry(const struct dentry *anchor, const struct prepend_buffer *p)
{
	if (likely(p->len >= 0))
		return __unsafe_forge_single(char *, p->base + p->len);
	return ERR_PTR(-ENAMETOOLONG);
}

__unsafe static __always_inline char *
__dp_err_path(const struct path *anchor, long err)
{
	return ERR_PTR(err);
}

static bool prepend_char(struct prepend_buffer *p, unsigned char c)
{
	if (likely(p->len > 0)) {
		p->len--;
		p->base[p->len] = c;
		return true;
	}
	p->len = -1;
	return false;
}
#else
struct prepend_buffer {
	char *buf;
	int len;
};
#define DECLARE_BUFFER(__name, __buf, __len) \
	struct prepend_buffer __name = {.buf = __buf + __len, .len = __len}

static char *extract_string(struct prepend_buffer *p)
{
	if (likely(p->len >= 0))
		return p->buf;
	return ERR_PTR(-ENAMETOOLONG);
}

static bool prepend_char(struct prepend_buffer *p, unsigned char c)
{
	if (likely(p->len > 0)) {
		p->len--;
		*--p->buf = c;
		return true;
	}
	p->len = -1;
	return false;
}
#endif

__unsafe static __always_inline struct dentry *__safec_nullable
__dp_path_dentry(const struct path *path)
{
	return path->dentry;
}

__unsafe static __always_inline struct vfsmount *__safec_nullable
__dp_path_mnt(const struct path *path)
{
	return path->mnt;
}

__unsafe static __always_inline const struct dentry *
__dp_d_parent(const struct dentry *dentry)
{
	return READ_ONCE(dentry->d_parent);
}

__unsafe static __always_inline struct mount *
__dp_real_mount(const struct vfsmount *mnt)
{
	return real_mount((struct vfsmount *)mnt);
}

__unsafe static __always_inline bool
__dp_d_unlinked(const struct dentry *dentry)
{
	return d_unlinked(dentry);
}

__unsafe static __always_inline void
__dp_prefetch(const struct dentry *p)
{
	prefetch(p);
}

#ifdef __SAFE_C__
__unsafe static __always_inline void __dp_putname(char *_Owned page)
{
	__putname(page);
}
#endif

__unsafe static __always_inline bool
__dp_has_d_dname(const struct dentry *dentry, const struct vfsmount *mnt)
{
	return dentry->d_op && dentry->d_op->d_dname &&
	       (!IS_ROOT(dentry) || dentry != mnt->mnt_root ||
		failfs_mnt(mnt));
}

__unsafe static __always_inline char *
__dp_d_dname(const struct path *path, char *buf, int buflen)
{
	struct dentry *dentry = path->dentry;

	return __unsafe_forge_single(char *,
				     dentry->d_op->d_dname(dentry, buf, buflen));
}

/*
 * The source of the prepend data can be an optimistic load
 * of a dentry name and length. And because we don't hold any
 * locks, the length and the pointer to the name may not be
 * in sync if a concurrent rename happens, and the kernel
 * copy might fault as a result.
 *
 * The end result will correct itself when we check the
 * rename sequence count, but we need to be able to handle
 * the fault gracefully.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline long
__dp_copy_nofault(void *dst, const void *src, int len)
{
	return copy_from_kernel_nofault(__unsafe_forge_single(void *, dst),
					__unsafe_forge_single(const void *, src),
					len);
}

static bool prepend_copy(void *__safec_sized_by(len) dst,
			 const void *__safec_sized_by(len) src, int len)
{
	if (unlikely(__dp_copy_nofault(dst, src, len))) {
		memset(dst, 'x', len);
		return false;
	}
	return true;
}

static bool prepend(struct prepend_buffer *p,
		    const char *__safec_counted_by(namelen) str, int namelen)
{
	// Already overflowed?
	if (p->len < 0 || namelen < 0)
		return false;

	// Will overflow?
	if (p->len < namelen) {
		int skip = namelen - p->len;

		// Fill as much as possible from the end of the name
		prepend_copy(p->base, str + skip, p->len);
		p->len = -1;
		return false;
	}

	// Fits fully
	p->len -= namelen;
	return prepend_copy(p->base + p->len, str, namelen);
}
#else
static bool prepend_copy(void *dst, const void *src, int len)
{
	if (unlikely(copy_from_kernel_nofault(dst, src, len))) {
		memset(dst, 'x', len);
		return false;
	}
	return true;
}

static bool prepend(struct prepend_buffer *p, const char *str, int namelen)
{
	// Already overflowed?
	if (p->len < 0)
		return false;

	// Will overflow?
	if (p->len < namelen) {
		// Fill as much as possible from the end of the name
		str += namelen - p->len;
		p->buf -= p->len;
		prepend_copy(p->buf, str, p->len);
		p->len = -1;
		return false;
	}

	// Fits fully
	p->len -= namelen;
	p->buf -= namelen;
	return prepend_copy(p->buf, str, namelen);
}
#endif

/**
 * prepend_name - prepend a pathname in front of current buffer pointer
 * @p: prepend buffer which contains buffer pointer and allocated length
 * @name: name string and length qstr structure
 *
 * With RCU path tracing, it may race with d_move(). Use READ_ONCE() to
 * make sure that either the old or the new name pointer and length are
 * fetched. However, there may be mismatch between length and pointer.
 * But since the length cannot be trusted, we need to copy the name very
 * carefully when doing the prepend_copy(). It also prepends "/" at
 * the beginning of the name. The sequence number check at the caller will
 * retry it again when a d_move() does happen. So any garbage in the buffer
 * due to mismatched pointer and length will be discarded.
 *
 * Load acquire is needed to make sure that we see the new name data even
 * if we might get the length wrong.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline const char *__bidi_indexable
__dp_load_qstr_name(const struct qstr *name, u32 dlen)
{
	const unsigned char *__unsafe_indexable raw =
		smp_load_acquire(&name->name);

	return __unsafe_forge_bidi_indexable(const char *, raw, dlen);
}

__unsafe static __always_inline const char *__bidi_indexable
__dp_dentry_name(const struct dentry *dentry, u32 *dlen)
{
	*dlen = dentry->d_name.len;
	return __unsafe_forge_bidi_indexable(const char *,
					     dentry->d_name.name, *dlen);
}
#endif

static bool prepend_name(struct prepend_buffer *p, const struct qstr *name)
{
#ifdef __SAFE_C__
	u32 dlen;
	const char *__bidi_indexable dname;
	bool ok;

	__unsafe { dlen = READ_ONCE(name->len); }
	dname = __dp_load_qstr_name(name, dlen);

	ok = prepend(p, dname, dlen);
	return ok && prepend_char(p, '/');
#else
	const char *dname = smp_load_acquire(&name->name); /* ^^^ */
	u32 dlen = READ_ONCE(name->len);

	return prepend(p, dname, dlen) && prepend_char(p, '/');
#endif
}

__unsafe static int __prepend_path(const struct dentry *dentry,
				   const struct mount *mnt,
				   const struct path *root,
				   struct prepend_buffer *p)
{
	while (dentry != root->dentry || &mnt->mnt != root->mnt) {
		const struct dentry *parent = READ_ONCE(dentry->d_parent);

		if (dentry == mnt->mnt.mnt_root) {
			struct mount *m = READ_ONCE(mnt->mnt_parent);
			struct mnt_namespace *__safec_nullable mnt_ns;

			if (likely(mnt != m)) {
				dentry = READ_ONCE(mnt->mnt_mountpoint);
				mnt = m;
				continue;
			}
			/* Global root */
			mnt_ns = READ_ONCE(mnt->mnt_ns);
			/* open-coded is_mounted() to use local mnt_ns */
			if (!IS_ERR_OR_NULL(mnt_ns) && !is_anon_ns(mnt_ns))
				return 1;	// absolute root
			else
				return 2;	// detached or not attached yet
		}

		if (unlikely(dentry == parent))
			/* Escaped? */
			return 3;

		prefetch(parent);
		if (!prepend_name(p, &dentry->d_name))
			break;
		dentry = parent;
	}
	return 0;
}

/**
 * prepend_path - Prepend path string to a buffer
 * @path: the dentry/vfsmount to report
 * @root: root vfsmnt/dentry
 * @p: prepend buffer which contains buffer pointer and allocated length
 *
 * The function will first try to write out the pathname without taking any
 * lock other than the RCU read lock to make sure that dentries won't go away.
 * It only checks the sequence number of the global rename_lock as any change
 * in the dentry's d_seq will be preceded by changes in the rename_lock
 * sequence number. If the sequence number had been changed, it will restart
 * the whole pathname back-tracing sequence again by taking the rename_lock.
 * In this case, there is no need to take the RCU read lock as the recursive
 * parent pointer references will keep the dentry chain alive as long as no
 * rename operation is performed.
 */
static int prepend_path(const struct path *path,
			const struct path *root,
			struct prepend_buffer *p)
{
	struct dentry *__safec_nullable dentry = __dp_path_dentry(path);
	struct vfsmount *__safec_nullable mnt = __dp_path_mnt(path);
	unsigned seq, m_seq = 0;
	int orig_len = p->len;
	int error;

	if (!dentry || !mnt)
		return 2;

	rcu_read_lock();
restart_mnt:
	read_seqbegin_or_lock(&mount_lock, &m_seq);
	seq = 0;
	rcu_read_lock();
restart:
	p->len = orig_len;
	read_seqbegin_or_lock(&rename_lock, &seq);
	error = __prepend_path(dentry, __dp_real_mount(mnt), root, p);
	if (!(seq & 1))
		rcu_read_unlock();
	if (need_seqretry(&rename_lock, seq)) {
		seq = 1;
		goto restart;
	}
	done_seqretry(&rename_lock, seq);

	if (!(m_seq & 1))
		rcu_read_unlock();
	if (need_seqretry(&mount_lock, m_seq)) {
		m_seq = 1;
		goto restart_mnt;
	}
	done_seqretry(&mount_lock, m_seq);

	if (unlikely(error == 3))
		p->len = orig_len;

	if (p->len == orig_len)
		prepend_char(p, '/');

	return error;
}

/**
 * __d_path - return the path of a dentry
 * @path: the dentry/vfsmount to report
 * @root: root vfsmnt/dentry
 * @buf: buffer to return value in
 * @buflen: buffer length
 *
 * Convert a dentry into an ASCII path name.
 *
 * Returns a pointer into the buffer or an error code if the
 * path was too long.
 *
 * "buflen" should be positive.
 *
 * If the path is not reachable from the supplied root, return %NULL.
 */
char *__d_path(const struct path *path,
	       const struct path *root,
	       char *buf, int buflen)
{
	DECLARE_BUFFER(b, buf, buflen);

	prepend_char(&b, 0);
	if (unlikely(prepend_path(path, root, &b) > 0)) {
		__unsafe { return NULL; }
	}
#ifdef __SAFE_C__
	return __dp_extract_path(path, &b);
#else
	return extract_string(&b);
#endif
}

char *d_absolute_path(const struct path *path,
	       char *buf, int buflen)
{
	struct path root = {};
	DECLARE_BUFFER(b, buf, buflen);

	prepend_char(&b, 0);
	if (unlikely(prepend_path(path, &root, &b) > 1))
#ifdef __SAFE_C__
		return __dp_err_path(path, -EINVAL);
	return __dp_extract_path(path, &b);
#else
		return ERR_PTR(-EINVAL);
	return extract_string(&b);
#endif
}

static void get_fs_root_rcu(struct fs_struct *fs, struct path *root)
{
	unsigned seq;

	do {
		seq = read_seqbegin(&fs->seq);
		*root = fs->root;
	} while (read_seqretry(&fs->seq, seq));
}

__unsafe static __always_inline void
__dp_get_fs_root_rcu_from_current(struct path *root)
{
	get_fs_root_rcu(current->fs, root);
}

/**
 * d_path - return the path of a dentry
 * @path: path to report
 * @buf: buffer to return value in
 * @buflen: buffer length
 *
 * Convert a dentry into an ASCII path name. If the entry has been deleted
 * the string " (deleted)" is appended. Note that this is ambiguous.
 *
 * Returns a pointer into the buffer or an error code if the path was
 * too long. Note: Callers should use the returned pointer, not the passed
 * in buffer, to use the name! The implementation often starts at an offset
 * into the buffer, and may leave 0 bytes at the start.
 *
 * "buflen" should be positive.
 */
char *d_path(const struct path *path, char *buf, int buflen)
{
	DECLARE_BUFFER(b, buf, buflen);
	struct dentry *__safec_nullable dentry = __dp_path_dentry(path);
	struct vfsmount *__safec_nullable mnt = __dp_path_mnt(path);
	struct path root;

	if (!dentry || !mnt)
#ifdef __SAFE_C__
		return __dp_err_path(path, -EINVAL);
#else
		return ERR_PTR(-EINVAL);
#endif

	/*
	 * We have various synthetic filesystems that never get mounted.  On
	 * these filesystems dentries are never used for lookup purposes, and
	 * thus don't need to be hashed.  They also don't need a name until a
	 * user wants to identify the object in /proc/pid/fd/.  The little hack
	 * below allows us to generate a name for these objects on demand:
	 *
	 * Some pseudo inodes are mountable.  When they are mounted
	 * path->dentry == path->mnt->mnt_root.  In that case don't call d_dname
	 * and instead have d_path return the mounted path.
	 */
	if (__dp_has_d_dname(dentry, mnt))
		return __dp_d_dname(path, buf, buflen);

	rcu_read_lock();
	__dp_get_fs_root_rcu_from_current(&root);
	if (unlikely(__dp_d_unlinked(dentry)))
		prepend(&b, " (deleted)", 11);
	else
		prepend_char(&b, 0);
	prepend_path(path, &root, &b);
	rcu_read_unlock();

#ifdef __SAFE_C__
	return __dp_extract_path(path, &b);
#else
	return extract_string(&b);
#endif
}
EXPORT_SYMBOL(d_path);

/*
 * Helper function for dentry_operations.d_dname() members
 */
__unsafe char *dynamic_dname(char *buffer, int buflen, const char *fmt, ...)
{
	va_list args;
	char *start;
	int sz;

	va_start(args, fmt);
	sz = vsnprintf(buffer, buflen, fmt, args) + 1;
	va_end(args);

	if (sz > NAME_MAX || sz > buflen)
		return ERR_PTR(-ENAMETOOLONG);

	/* Move the formatted d_name to the end of the buffer. */
#ifdef __SAFE_C__
	{
		char *__unsafe_indexable p = buffer;

		start = __unsafe_forge_bidi_indexable(char *, p + (buflen - sz), sz);
		return memmove(start,
			       __unsafe_forge_bidi_indexable(char *, p, sz), sz);
	}
#else
	start = buffer + (buflen - sz);
	return memmove(start, buffer, sz);
#endif
}

char *simple_dname(struct dentry *dentry, char *buffer, int buflen)
{
	DECLARE_BUFFER(b, buffer, buflen);
	/* these dentries are never renamed, so d_lock is not needed */
	prepend(&b, " (deleted)", 11);
#ifdef __SAFE_C__
	{
		u32 dlen;
		const char *__bidi_indexable dname = __dp_dentry_name(dentry, &dlen);

		prepend(&b, dname, dlen);
	}
#else
	prepend(&b, dentry->d_name.name, dentry->d_name.len);
#endif
	prepend_char(&b, '/');
#ifdef __SAFE_C__
	return __dp_extract_dentry(dentry, &b);
#else
	return extract_string(&b);
#endif
}

/*
 * Write full pathname from the root of the filesystem into the buffer.
 */
#ifdef __SAFE_C__
static void __dentry_path(const struct dentry *d, struct prepend_buffer *p)
{
	const struct dentry *dentry;
	int orig_len = p->len;
	int seq = 0;

	rcu_read_lock();
restart:
	dentry = d;
	p->len = orig_len;
	read_seqbegin_or_lock(&rename_lock, &seq);
	while (!IS_ROOT(dentry)) {
		const struct dentry *parent = __dp_d_parent(dentry);

		__dp_prefetch(parent);
		{
			bool ok;

			__unsafe { ok = prepend_name(p, &dentry->d_name); }
			if (!ok)
				break;
		}
		dentry = parent;
	}
	if (!(seq & 1))
		rcu_read_unlock();
	if (need_seqretry(&rename_lock, seq)) {
		seq = 1;
		goto restart;
	}
	done_seqretry(&rename_lock, seq);
	if (p->len == orig_len)
		prepend_char(p, '/');
}

char *dentry_path_raw(const struct dentry *dentry, char *buf, int buflen)
{
	DECLARE_BUFFER(b, buf, buflen);

	prepend_char(&b, 0);
	__dentry_path(dentry, &b);
	return __dp_extract_dentry(dentry, &b);
}
EXPORT_SYMBOL(dentry_path_raw);

char *dentry_path(const struct dentry *dentry, char *buf, int buflen)
{
	DECLARE_BUFFER(b, buf, buflen);

	if (unlikely(__dp_d_unlinked(dentry)))
		prepend(&b, "//deleted", 10);
	else
		prepend_char(&b, 0);
	__dentry_path(dentry, &b);
	return __dp_extract_dentry(dentry, &b);
}
#else
static char *__dentry_path(const struct dentry *d, struct prepend_buffer *p)
{
	const struct dentry *dentry;
	struct prepend_buffer b;
	int seq = 0;

	rcu_read_lock();
restart:
	dentry = d;
	b = *p;
	read_seqbegin_or_lock(&rename_lock, &seq);
	while (!IS_ROOT(dentry)) {
		const struct dentry *parent = dentry->d_parent;

		prefetch(parent);
		if (!prepend_name(&b, &dentry->d_name))
			break;
		dentry = parent;
	}
	if (!(seq & 1))
		rcu_read_unlock();
	if (need_seqretry(&rename_lock, seq)) {
		seq = 1;
		goto restart;
	}
	done_seqretry(&rename_lock, seq);
	if (b.len == p->len)
		prepend_char(&b, '/');
	return extract_string(&b);
}

char *dentry_path_raw(const struct dentry *dentry, char *buf, int buflen)
{
	DECLARE_BUFFER(b, buf, buflen);

	prepend_char(&b, 0);
	return __dentry_path(dentry, &b);
}
EXPORT_SYMBOL(dentry_path_raw);

char *dentry_path(const struct dentry *dentry, char *buf, int buflen)
{
	DECLARE_BUFFER(b, buf, buflen);

	if (unlikely(d_unlinked(dentry)))
		prepend(&b, "//deleted", 10);
	else
		prepend_char(&b, 0);
	return __dentry_path(dentry, &b);
}
#endif

static void get_fs_root_and_pwd_rcu(struct fs_struct *fs, struct path *root,
				    struct path *pwd)
{
	unsigned seq;

	do {
		seq = read_seqbegin(&fs->seq);
		*root = fs->root;
		*pwd = fs->pwd;
	} while (read_seqretry(&fs->seq, seq));
}

__unsafe static __always_inline void
__dp_get_fs_root_and_pwd_rcu_from_current(struct path *root, struct path *pwd)
{
	get_fs_root_and_pwd_rcu(current->fs, root, pwd);
}

/*
 * NOTE! The user-level library version returns a
 * character pointer. The kernel system call just
 * returns the length of the buffer filled (which
 * includes the ending '\0' character), or a negative
 * error value. So libc would do something like
 *
 *	char *getcwd(char * buf, size_t size)
 *	{
 *		int retval;
 *
 *		retval = sys_getcwd(buf, size);
 *		if (retval >= 0)
 *			return buf;
 *		errno = -retval;
 *		return NULL;
 *	}
 */
SYSCALL_DEFINE2(getcwd, char __user *, buf, unsigned long, size)
{
	int error;
	struct path pwd, root;
	struct dentry *__safec_nullable dentry;
	char *page = __getname();

	if (!page)
		return -ENOMEM;

	rcu_read_lock();
	__dp_get_fs_root_and_pwd_rcu_from_current(&root, &pwd);
	dentry = __dp_path_dentry(&pwd);

	if (unlikely(!dentry || __dp_d_unlinked(dentry))) {
		rcu_read_unlock();
		error = -ENOENT;
	} else {
		unsigned len;
		DECLARE_BUFFER(b, page, PATH_MAX);

		prepend_char(&b, 0);
		if (unlikely(prepend_path(&pwd, &root, &b) > 0))
			prepend(&b, "(unreachable)", 13);
		rcu_read_unlock();

		len = PATH_MAX - b.len;
		if (unlikely(len > PATH_MAX))
			error = -ENAMETOOLONG;
		else if (unlikely(len > size))
			error = -ERANGE;
#ifdef __SAFE_C__
		else if (copy_to_user(buf, b.base + b.len, len))
#else
		else if (copy_to_user(buf, b.buf, len))
#endif
			error = -EFAULT;
		else
			error = len;
	}
#ifdef __SAFE_C__
	__dp_putname(page);
#else
	__putname(page);
#endif
	return error;
}

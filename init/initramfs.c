// SPDX-License-Identifier: GPL-2.0
#include <linux/async.h>
#include <linux/delay.h>
#include <linux/dirent.h>
#include <linux/export.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/hex.h>
#include <linux/init.h>
#include <linux/init_syscalls.h>
#include <linux/kstrtox.h>
#include <linux/memblock.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/overflow.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <linux/types.h>
#include <linux/umh.h>
#include <linux/utime.h>

#include <asm/byteorder.h>

#include "do_mounts.h"
#include "initramfs_internal.h"

__unsafe static __initdata bool csum_present;
__unsafe static __initdata u32 io_csum;

static ssize_t __init xwrite(struct file *file, const unsigned char *__safec_sized_by(count) p,
		size_t count, loff_t *pos)
{
	ssize_t out = 0;

	/* sys_write only can write MAX_RW_COUNT aka 2G-4K bytes at most */
	while (count) {
		ssize_t rv = kernel_write(file, p, count, pos);

		if (rv < 0) {
			if (rv == -EINTR || rv == -EAGAIN)
				continue;
			return out ? out : rv;
		} else if (rv == 0)
			break;

		if (csum_present) {
			ssize_t i;

			for (i = 0; i < rv; i++)
				io_csum += p[i];
		}

		__safec_set(p, count, p + rv, count - rv);
		out += rv;
	}

	return out;
}

#define N_ALIGN(len) ((((len) + 1) & ~3) + 2)

#ifdef __SAFE_C__
struct hash;
struct file;
struct safec_initramfs_state {
	char *_Unchecked __safec_nullable message;
	struct hash *_Unchecked __safec_nullable head[32];
	unsigned long byte_count;
	char *_Unchecked __safec_sized_by_or_null(byte_count) __safec_nullable victim;
	size_t collected_len;
	char *_Unchecked __safec_sized_by_or_null(collected_len) __safec_nullable collected;
	long remains;
	char *_Unchecked __safec_sized_by_or_null(remains) __safec_nullable collect;
	char *_Unchecked __safec_sized_by_or_null(CPIO_HDRLEN) __safec_nullable header_buf;
	char *_Unchecked __safec_sized_by_or_null(PATH_MAX + N_ALIGN(PATH_MAX) + 1) __safec_nullable symlink_buf;
	char *_Unchecked __safec_sized_by_or_null(N_ALIGN(PATH_MAX)) __safec_nullable name_buf;
	struct file *_Unchecked __safec_nullable wfile;
};
__unsafe static __initdata struct safec_initramfs_state safec_ramfs;

__unsafe static __always_inline char *__safec_nullable _Static
__ksc_ramfs_msg(void)
{
	return __unsafe_forge_single(char *__safec_nullable, safec_ramfs.message);
}

__unsafe static __always_inline char *__safec_bidi_indexable __safec_nullable _Static
__ksc_ramfs_buf(char *_Unchecked __safec_nullable p, size_t sz)
{
	return __unsafe_forge_bidi_indexable(char *__safec_nullable, p, sz);
}

__unsafe static __always_inline char *__safec_bidi_indexable _Static
__ksc_ramfs_buf_req(void *p, size_t sz)
{
	return __unsafe_forge_bidi_indexable(char *, p, sz);
}

__unsafe static __always_inline const unsigned char *__safec_bidi_indexable __safec_nullable _Static
__ksc_ramfs_uc(const void *_Unchecked __safec_nullable p, size_t sz)
{
	return __unsafe_forge_bidi_indexable(const unsigned char *__safec_nullable, p, sz);
}

__unsafe static __always_inline void
__ksc_ramfs_set_nul(char *_Unchecked __safec_nullable p, size_t off)
{
	if (p) {
		char *__bidi_indexable b = __unsafe_forge_bidi_indexable(char *, p, off + 1);

		b[off] = '\0';
	}
}

__unsafe static __always_inline void
__ksc_ramfs_copy_to_collect(const char *__safec_sized_by(n) src, size_t n)
{
	if (safec_ramfs.collect) {
		char *__bidi_indexable dst =
			__unsafe_forge_bidi_indexable(char *, safec_ramfs.collect, n);

		memcpy(dst, src, n);
	}
}

__unsafe static __always_inline struct file *__safec_nullable _Static
__ksc_ramfs_wfile(void)
{
	return __unsafe_forge_single(struct file *__safec_nullable, safec_ramfs.wfile);
}

__unsafe static __always_inline const char *__safec_null_terminated _Static
__ksc_ramfs_nt(const void *_Unchecked p)
{
	return __unsafe_forge_null_terminated(const char *, p);
}

__unsafe static __always_inline char *_Static
__ksc_ramfs_single(void *_Unchecked p)
{
	return __unsafe_forge_single(char *, p);
}

__unsafe static __always_inline char *_Static
__ksc_ramfs_single_addr(unsigned long addr)
{
	return __unsafe_forge_single(char *, addr);
}

#define message		(safec_ramfs.message)
#define head		(safec_ramfs.head)
#define byte_count	(safec_ramfs.byte_count)
#define victim		(safec_ramfs.victim)
#define collected_len	(safec_ramfs.collected_len)
#define collected	(safec_ramfs.collected)
#define remains		(safec_ramfs.remains)
#define collect		(safec_ramfs.collect)
#define header_buf	(safec_ramfs.header_buf)
#define symlink_buf	(safec_ramfs.symlink_buf)
#define name_buf	(safec_ramfs.name_buf)
#define wfile		(safec_ramfs.wfile)
#else
static __initdata char *__safec_nullable message;
#endif
static void __init error(char *x)
{
	if (!message)
		message = x;
}

__unsafe static __always_inline void initramfs_err(const char *msg)
{
	if (!message)
		message = __unsafe_forge_single(char *, msg);
}

#define panic_show_mem(fmt, ...) \
	({ show_mem(); panic(fmt, ##__VA_ARGS__); })

/* link hash */

struct hash {
	int ino, minor, major;
	umode_t mode;
	struct hash *_Unchecked __safec_nullable next;
	size_t nlen;
	char name[] __safec_counted_by(nlen);
};
#ifndef __SAFE_C__
static __initdata struct hash *__safec_nullable head[32];
#endif
__unsafe static __initdata bool hardlink_seen;

static inline int hash(int major, int minor, int ino)
{
	unsigned long tmp = ino + minor + (major << 3);
	tmp += tmp >> 5;
	return tmp & 31;
}

__unsafe static __always_inline const char *__safec_null_terminated __safec_nullable
find_link(int major, int minor, int ino, umode_t mode,
	  const char *__safec_sized_by(nlen) name, size_t nlen)
{
#ifdef __SAFE_C__
	struct hash *_Unchecked __safec_nullable *__single p;
	struct hash *__safec_nullable q;
	const char *__null_terminated name_nt;

	for (p = &head[hash(major, minor, ino)]; *p; p = &(*p)->next) {
		if ((*p)->ino != ino)
			continue;
		if ((*p)->minor != minor)
			continue;
		if ((*p)->major != major)
			continue;
		if (((*p)->mode ^ mode) & S_IFMT)
			continue;
		return __unsafe_forge_null_terminated(
			const char *__safec_nullable, (*p)->name);
	}

	q = kmalloc_flex(struct hash, name, nlen);
	if (!q)
		panic_show_mem("can't allocate link hash entry");
	q->major = major;
	q->minor = minor;
	q->ino = ino;
	q->mode = mode;
	name_nt = __unsafe_forge_null_terminated(const char *, name);
	strscpy(q->name, name_nt, nlen);
	q->next = 0;
	*p = q;
	hardlink_seen = true;
	return 0;
#else
	struct hash **p, *q;
	for (p = head + hash(major, minor, ino); *p; p = &(*p)->next) {
		if ((*p)->ino != ino)
			continue;
		if ((*p)->minor != minor)
			continue;
		if ((*p)->major != major)
			continue;
		if (((*p)->mode ^ mode) & S_IFMT)
			continue;
		return (*p)->name;
	}

	q = kmalloc_flex(struct hash, name, nlen);
	if (!q)
		panic_show_mem("can't allocate link hash entry");
	q->major = major;
	q->minor = minor;
	q->ino = ino;
	q->mode = mode;
	strscpy(q->name, name, nlen);
	q->next = NULL;
	*p = q;
	hardlink_seen = true;
	return NULL;
#endif
}

__unsafe static __always_inline void free_hash(void)
{
	int i;

	if (!hardlink_seen)
		return;
	for (i = 0; i < ARRAY_SIZE(head); i++) {
		struct hash *_Unchecked __safec_nullable q = head[i];

		while (q) {
			head[i] = q->next;
			kfree(q);
			q = head[i];
		}
	}
	hardlink_seen = false;
}

#ifdef CONFIG_INITRAMFS_PRESERVE_MTIME
#ifdef __SAFE_C__
__unsafe static __always_inline void do_utime(const char *__null_terminated filename, time64_t mtime)
{
	struct timespec64 t[2] = { { .tv_sec = mtime }, { .tv_sec = mtime } };

	init_utimes(__unsafe_forge_single(char *, filename), t);
}
#else
static void __init do_utime(char *filename, time64_t mtime)
{
	struct timespec64 t[2] = { { .tv_sec = mtime }, { .tv_sec = mtime } };
	init_utimes(filename, t);
}
#endif

static void __init do_utime_path(const struct path *path, time64_t mtime)
{
	struct timespec64 t[2] = { { .tv_sec = mtime }, { .tv_sec = mtime } };
	vfs_utimes(path, t);
}

__unsafe static __initdata LIST_HEAD(dir_list);
struct dir_entry {
	struct list_head list;
	time64_t mtime;
	size_t nlen;
	char name[] __safec_counted_by(nlen);
};

__unsafe static __always_inline void dir_add(const char *__safec_sized_by(nlen) name,
					     size_t nlen, time64_t mtime)
{
	struct dir_entry *de;

	de = kmalloc_flex(*de, name, nlen);
	if (!de)
		panic_show_mem("can't allocate dir_entry buffer");
	INIT_LIST_HEAD(&de->list);
#ifdef __SAFE_C__
	{
		const char *__null_terminated name_nt =
			__unsafe_forge_null_terminated(const char *, name);

		strscpy(de->name, name_nt, nlen);
	}
#else
	strscpy(de->name, name, nlen);
#endif
	de->mtime = mtime;
	list_add(&de->list, &dir_list);
}

__unsafe static __always_inline void dir_utime(void)
{
	struct dir_entry *de, *tmp;
	list_for_each_entry_safe(de, tmp, &dir_list, list) {
		list_del(&de->list);
#ifdef __SAFE_C__
		{
			const char *__null_terminated name_nt =
				__unsafe_forge_null_terminated(const char *, de->name);

			do_utime(name_nt, de->mtime);
		}
#else
		do_utime(de->name, de->mtime);
#endif
		kfree(de);
	}
}
#else
#ifdef __SAFE_C__
static void __init do_utime(const char *__null_terminated filename, time64_t mtime) {}
#else
static void __init do_utime(char *filename, time64_t mtime) {}
#endif
static void __init do_utime_path(const struct path *path, time64_t mtime) {}
static void __init dir_add(const char *name, size_t nlen, time64_t mtime) {}
static void __init dir_utime(void) {}
#endif

__unsafe static __initdata time64_t mtime;

/* cpio header parsing */

__unsafe static __initdata unsigned long ino, major, minor, nlink;
__unsafe static __initdata umode_t mode;
__unsafe static __initdata unsigned long body_len, name_len;
__unsafe static __initdata uid_t uid;
__unsafe static __initdata gid_t gid;
__unsafe static __initdata unsigned rdev;
__unsafe static __initdata u32 hdr_csum;

static int __init parse_header(const char *__safec_sized_by(CPIO_HDRLEN) s)
{
	__be32 header[13];
	int ret;

#ifdef __SAFE_C__
	ret = hex2bin((u8 *)header, __ksc_ramfs_nt(s + 6), sizeof(header));
#else
	ret = hex2bin((u8 *)header, s + 6, sizeof(header));
#endif
	if (ret) {
		initramfs_err("damaged header");
		return ret;
	}

	ino = be32_to_cpu(header[0]);
	mode = be32_to_cpu(header[1]);
	uid = be32_to_cpu(header[2]);
	gid = be32_to_cpu(header[3]);
	nlink = be32_to_cpu(header[4]);
	mtime = be32_to_cpu(header[5]); /* breaks in y2106 */
	body_len = be32_to_cpu(header[6]);
	major = be32_to_cpu(header[7]);
	minor = be32_to_cpu(header[8]);
	rdev = new_encode_dev(MKDEV(be32_to_cpu(header[9]), be32_to_cpu(header[10])));
	name_len = be32_to_cpu(header[11]);
	hdr_csum = be32_to_cpu(header[12]);
	return 0;
}

/* Finite-state machine */

enum state {
	Start,
	Collect,
	GotHeader,
	SkipIt,
	GotName,
	CopyFile,
	GotSymlink,
	Reset
};
__unsafe static __initdata enum state state, next_state;

#ifndef __SAFE_C__
static unsigned long byte_count __initdata;
static __initdata char *__safec_sized_by_or_null(byte_count) __safec_nullable victim;
#endif
__unsafe static __initdata loff_t this_header, next_header;

static inline void __init eat(unsigned n)
{
	__unsafe {
		if (victim)
			__safec_set(victim, byte_count, victim + n, byte_count - n);
	}
	this_header += n;
}

#ifndef __SAFE_C__
static __initdata size_t collected_len;
static __initdata char *__safec_sized_by_or_null(collected_len) __safec_nullable collected;
static long remains __initdata;
static __initdata char *__safec_sized_by_or_null(remains) __safec_nullable collect;
#endif

static void __init read_into(char *__safec_sized_by(size) buf,
			     unsigned size, enum state next)
{
	if (byte_count >= size) {
#ifdef __SAFE_C__
		char *__safec_bidi_indexable __safec_nullable vic =
			__ksc_ramfs_buf(victim, byte_count);
		if (vic)
			__safec_set(collected, collected_len, vic, size);
		else
			__safec_set(collected, collected_len, NULL, 0);
#else
		__safec_set(collected, collected_len, victim, size);
#endif
		eat(size);
		state = next;
	} else {
		__safec_set(collected, collected_len, buf, size);
		__safec_set(collect, remains, buf, size);
		next_state = next;
		state = Collect;
	}
}

#ifndef __SAFE_C__
static __initdata char *__safec_sized_by_or_null(CPIO_HDRLEN) __safec_nullable header_buf;
static __initdata char *__safec_sized_by_or_null(PATH_MAX + N_ALIGN(PATH_MAX) + 1) __safec_nullable symlink_buf;
static __initdata char *__safec_sized_by_or_null(N_ALIGN(PATH_MAX)) __safec_nullable name_buf;
#endif

static int __init do_start(void)
{
#ifdef __SAFE_C__
	char *__safec_bidi_indexable __safec_nullable hdr =
		__ksc_ramfs_buf(header_buf, CPIO_HDRLEN);

	if (!hdr)
		return 1;
	read_into(hdr, CPIO_HDRLEN, GotHeader);
#else
	if (!header_buf)
		return 1;
	read_into(header_buf, CPIO_HDRLEN, GotHeader);
#endif
	return 0;
}

static int __init do_collect(void)
{
	unsigned long n = remains;
#ifdef __SAFE_C__
	char *__safec_bidi_indexable __safec_nullable v =
		__ksc_ramfs_buf(victim, byte_count);

	if (!collect || !v)
		return 1;
	if (byte_count < n)
		n = byte_count;
	__ksc_ramfs_copy_to_collect(v, n);
	eat(n);
	__unsafe { __safec_set(collect, remains, collect + n, remains - n); }
#else
	if (!collect || !victim)
		return 1;
	if (byte_count < n)
		n = byte_count;
	memcpy(collect, victim, n);
	eat(n);
	__safec_set(collect, remains, collect + n, remains - n);
#endif
	if (remains != 0)
		return 1;
	state = next_state;
	return 0;
}

static int __init do_header(void)
{
#ifdef __SAFE_C__
	char *__safec_bidi_indexable __safec_nullable col =
		__ksc_ramfs_buf(collected, collected_len);
	char *__safec_bidi_indexable __safec_nullable sbuf;
	char *__safec_bidi_indexable __safec_nullable nbuf;

	if (!col || collected_len < 6)
		return 1;
	if (!memcmp(col, "070701", 6)) {
		csum_present = false;
	} else if (!memcmp(col, "070702", 6)) {
		csum_present = true;
	} else {
		if (memcmp(col, "070707", 6) == 0)
			initramfs_err("incorrect cpio method used: use -H newc option");
		else
			initramfs_err("no cpio magic");
		return 1;
	}
	if (collected_len < CPIO_HDRLEN || parse_header(col))
		return 1;
	next_header = this_header + N_ALIGN(name_len) + body_len;
	next_header = (next_header + 3) & ~3;
	state = SkipIt;
	if (name_len <= 0 || name_len > PATH_MAX)
		return 0;
	if (S_ISLNK(mode)) {
		sbuf = __ksc_ramfs_buf(symlink_buf, PATH_MAX + N_ALIGN(PATH_MAX) + 1);
		if (body_len > PATH_MAX || !sbuf)
			return 0;
		__safec_set(collected, collected_len, sbuf,
			    N_ALIGN(name_len) + body_len + 1);
		__safec_set(collect, remains, sbuf,
			    N_ALIGN(name_len) + body_len);
		next_state = GotSymlink;
		state = Collect;
		return 0;
	}
	nbuf = __ksc_ramfs_buf(name_buf, N_ALIGN(PATH_MAX));
	if ((S_ISREG(mode) || !body_len) && nbuf)
		read_into(nbuf, N_ALIGN(name_len), GotName);
	return 0;
#else
	if (!collected || collected_len < 6)
		return 1;
	if (!memcmp(collected, "070701", 6)) {
		csum_present = false;
	} else if (!memcmp(collected, "070702", 6)) {
		csum_present = true;
	} else {
		if (memcmp(collected, "070707", 6) == 0)
			initramfs_err("incorrect cpio method used: use -H newc option");
		else
			initramfs_err("no cpio magic");
		return 1;
	}
	if (collected_len < CPIO_HDRLEN || parse_header(collected))
		return 1;
	next_header = this_header + N_ALIGN(name_len) + body_len;
	next_header = (next_header + 3) & ~3;
	state = SkipIt;
	if (name_len <= 0 || name_len > PATH_MAX)
		return 0;
	if (S_ISLNK(mode)) {
		if (body_len > PATH_MAX || !symlink_buf)
			return 0;
		__safec_set(collected, collected_len, symlink_buf,
			    N_ALIGN(name_len) + body_len + 1);
		__safec_set(collect, remains, symlink_buf,
			    N_ALIGN(name_len) + body_len);
		next_state = GotSymlink;
		state = Collect;
		return 0;
	}
	if ((S_ISREG(mode) || !body_len) && name_buf)
		read_into(name_buf, N_ALIGN(name_len), GotName);
	return 0;
#endif
}

static int __init do_skip(void)
{
	if (this_header + byte_count < next_header) {
		eat(byte_count);
		return 1;
	} else {
		eat(next_header - this_header);
		state = next_state;
		return 0;
	}
}

static int __init do_reset(void)
{
	__unsafe {
		while (byte_count && victim && *victim == '\0')
			eat(1);
	}
	if (byte_count && (this_header & 3))
		initramfs_err("broken padding");
	return 1;
}

static void __init clean_path(const char *__null_terminated p, umode_t fmode)
{
	struct kstat st;

	if (!init_stat(p, &st, AT_SYMLINK_NOFOLLOW) &&
	    (st.mode ^ fmode) & S_IFMT) {
		if (S_ISDIR(st.mode))
			init_rmdir(p);
		else
			init_unlink(p);
	}
}

static int __init maybe_link(void)
{
#ifdef __SAFE_C__
	char *__safec_bidi_indexable __safec_nullable col =
		__ksc_ramfs_buf(collected, collected_len);

	if (nlink >= 2 && col) {
		const char *__null_terminated __safec_nullable old =
			find_link(major, minor, ino, mode, col, name_len);
		if (old) {
			const char *__null_terminated col_nt = __ksc_ramfs_nt(col);

			clean_path(col_nt, 0);
			return (init_link(old, col_nt) < 0) ? -1 : 1;
		}
	}
#else
	if (nlink >= 2 && collected) {
		const char *old = find_link(major, minor, ino, mode, collected, name_len);
		if (old) {
			clean_path(collected, 0);
			return (init_link(old, collected) < 0) ? -1 : 1;
		}
	}
#endif
	return 0;
}

#ifndef __SAFE_C__
static __initdata struct file *__safec_nullable wfile;
#endif
__unsafe static __initdata loff_t wfile_pos;

static int __init do_name(void)
{
	state = SkipIt;
	next_state = Reset;

	/* name_len > 0 && name_len <= PATH_MAX checked in do_header */
#ifdef __SAFE_C__
	{
		char *__safec_bidi_indexable __safec_nullable col =
			__ksc_ramfs_buf(collected, collected_len);
		const char *__null_terminated col_nt;

		if (!col || collected_len < name_len || col[name_len - 1] != '\0') {
			if (col && collected_len >= name_len) {
				pr_err("initramfs name without nulterm: ");
				for (size_t i = 0; i < name_len && col[i]; i++)
					pr_cont("%c", col[i]);
				pr_cont("\n");
			}
			initramfs_err("malformed archive");
			return 1;
		}

		col_nt = __ksc_ramfs_nt(col);
		if (strcmp(col_nt, "TRAILER!!!") == 0) {
			free_hash();
			return 0;
		}
		clean_path(col_nt, mode);
		if (S_ISREG(mode)) {
			int ml = maybe_link();
			if (ml >= 0) {
				int openflags = O_WRONLY|O_CREAT|O_LARGEFILE;
				struct file *f;

				if (ml != 1)
					openflags |= O_TRUNC;
				f = filp_open(col_nt, openflags, mode);
				wfile = f;
				if (IS_ERR(f))
					return 0;
				wfile_pos = 0;
				io_csum = 0;

				vfs_fchown(f, uid, gid);
				vfs_fchmod(f, mode);
				if (body_len)
					vfs_truncate(&f->f_path, body_len);
				state = CopyFile;
			}
		} else if (S_ISDIR(mode)) {
			init_mkdir(col_nt, mode);
			init_chown(col_nt, uid, gid, 0);
			init_chmod(col_nt, mode);
			dir_add(col, name_len, mtime);
		} else if (S_ISBLK(mode) || S_ISCHR(mode) ||
			   S_ISFIFO(mode) || S_ISSOCK(mode)) {
			if (maybe_link() == 0) {
				init_mknod(col_nt, mode, rdev);
				init_chown(col_nt, uid, gid, 0);
				init_chmod(col_nt, mode);
				do_utime(col_nt, mtime);
			}
		}
	}
#else
	if (!collected || collected_len < name_len || collected[name_len - 1] != '\0') {
		pr_err("initramfs name without nulterm: %.*s\n",
		       (int)name_len, collected);
		initramfs_err("malformed archive");
		return 1;
	}
	if (strcmp(collected, "TRAILER!!!") == 0) {
		free_hash();
		return 0;
	}
	clean_path(collected, mode);
	if (S_ISREG(mode)) {
		int ml = maybe_link();
		if (ml >= 0) {
			int openflags = O_WRONLY|O_CREAT|O_LARGEFILE;
			if (ml != 1)
				openflags |= O_TRUNC;
			wfile = filp_open(collected, openflags, mode);
			if (IS_ERR(wfile))
				return 0;
			wfile_pos = 0;
			io_csum = 0;

			vfs_fchown(wfile, uid, gid);
			vfs_fchmod(wfile, mode);
			if (body_len)
				vfs_truncate(&wfile->f_path, body_len);
			state = CopyFile;
		}
	} else if (S_ISDIR(mode)) {
		init_mkdir(collected, mode);
		init_chown(collected, uid, gid, 0);
		init_chmod(collected, mode);
		dir_add(collected, name_len, mtime);
	} else if (S_ISBLK(mode) || S_ISCHR(mode) ||
		   S_ISFIFO(mode) || S_ISSOCK(mode)) {
		if (maybe_link() == 0) {
			init_mknod(collected, mode, rdev);
			init_chown(collected, uid, gid, 0);
			init_chmod(collected, mode);
			do_utime(collected, mtime);
		}
	}
#endif
	return 0;
}

static int __init do_copy(void)
{
#ifdef __SAFE_C__
	struct file *wf = __ksc_ramfs_wfile();
	const unsigned char *__safec_bidi_indexable __safec_nullable vic =
		__ksc_ramfs_uc(victim, byte_count);

	if (!wf || !vic)
		return 1;
	if (byte_count >= body_len) {
		if (xwrite(wf, vic, body_len, &wfile_pos) != body_len)
			initramfs_err("write error");

		do_utime_path(&wf->f_path, mtime);
		fput(wf);
		if (csum_present && io_csum != hdr_csum)
			initramfs_err("bad data checksum");
		eat(body_len);
		state = SkipIt;
		return 0;
	} else {
		unsigned long chunk = byte_count;
		if (xwrite(wf, vic, chunk, &wfile_pos) != chunk)
			initramfs_err("write error");
		body_len -= chunk;
		eat(chunk);
		return 1;
	}
#else
	struct file *wf = wfile;

	if (!wf || !victim)
		return 1;
	if (byte_count >= body_len) {
		if (xwrite(wf, (const unsigned char *)victim, body_len, &wfile_pos) != body_len)
			initramfs_err("write error");

		do_utime_path(&wf->f_path, mtime);
		fput(wf);
		if (csum_present && io_csum != hdr_csum)
			initramfs_err("bad data checksum");
		eat(body_len);
		state = SkipIt;
		return 0;
	} else {
		unsigned long chunk = byte_count;
		if (xwrite(wf, (const unsigned char *)victim, chunk, &wfile_pos) != chunk)
			initramfs_err("write error");
		body_len -= chunk;
		eat(chunk);
		return 1;
	}
#endif
}

static int __init do_symlink(void)
{
#ifdef __SAFE_C__
	char *__safec_bidi_indexable __safec_nullable col =
		__ksc_ramfs_buf(collected, collected_len);
	const char *__null_terminated tgt_nt;
	const char *__null_terminated link_nt;

	if (!col || collected_len <= N_ALIGN(name_len) + body_len ||
	    col[name_len - 1] != '\0') {
		if (col && collected_len >= name_len) {
			pr_err("initramfs symlink without nulterm: ");
			for (size_t i = 0; i < name_len && col[i]; i++)
				pr_cont("%c", col[i]);
			pr_cont("\n");
		}
		initramfs_err("malformed archive");
		return 1;
	}
	__ksc_ramfs_set_nul(collected, N_ALIGN(name_len) + body_len);
	tgt_nt = __ksc_ramfs_nt(&col[N_ALIGN(name_len)]);
	link_nt = __ksc_ramfs_nt(col);
	clean_path(link_nt, 0);
	init_symlink(tgt_nt, link_nt);
	init_chown(link_nt, uid, gid, AT_SYMLINK_NOFOLLOW);
	do_utime(link_nt, mtime);
#else
	if (!collected || collected_len <= N_ALIGN(name_len) + body_len ||
	    collected[name_len - 1] != '\0') {
		pr_err("initramfs symlink without nulterm: %.*s\n",
		       (int)name_len, collected);
		initramfs_err("malformed archive");
		return 1;
	}
	collected[N_ALIGN(name_len) + body_len] = '\0';
	clean_path(collected, 0);
	init_symlink(collected + N_ALIGN(name_len), collected);
	init_chown(collected, uid, gid, AT_SYMLINK_NOFOLLOW);
	do_utime(collected, mtime);
#endif
	state = SkipIt;
	next_state = Reset;
	return 0;
}

static const struct {
	int (*fn)(void);
} actions[] __initconst = {
	[Start]		= { do_start },
	[Collect]	= { do_collect },
	[GotHeader]	= { do_header },
	[SkipIt]	= { do_skip },
	[GotName]	= { do_name },
	[CopyFile]	= { do_copy },
	[GotSymlink]	= { do_symlink },
	[Reset]		= { do_reset },
};

static long __init write_buffer(char *__safec_sized_by(len) buf, unsigned long len)
{
	__safec_set(victim, byte_count, buf, len);

	while (!actions[state].fn())
		;
	return len - byte_count;
}

static long __init flush_buffer(void *bufv, unsigned long len)
{
#ifdef __SAFE_C__
	char *__bidi_indexable buf = __ksc_ramfs_buf_req(bufv, len);
#else
	char *buf = bufv;
#endif
	long written;
	long origLen = len;
	if (message)
		return -1;
	while ((written = write_buffer(buf, len)) < len && !message) {
		char c = buf[written];
		if (c == '0') {
			buf += written;
			len -= written;
			state = Start;
		} else if (c == 0) {
			buf += written;
			len -= written;
			state = Reset;
		} else
			initramfs_err("junk within compressed archive");
	}
	return origLen;
}

__unsafe static unsigned long my_inptr __initdata; /* index of next byte to be processed in inbuf */

#include <linux/decompress/generic.h>

struct safec_ramfs_bufs {
	char header[CPIO_HDRLEN];
	char symlink[PATH_MAX + N_ALIGN(PATH_MAX) + 1];
	char name[N_ALIGN(PATH_MAX)];
};

#ifdef __SAFE_C__
__unsafe static __always_inline struct safec_ramfs_bufs *__safec_nullable _Owned
safec_alloc_ramfs_bufs(void)
{
	return kmalloc_obj(struct safec_ramfs_bufs);
}

__unsafe static __always_inline void
safec_free_ramfs_bufs(struct safec_ramfs_bufs *_Owned bufs)
{
	kfree(bufs);
}

__unsafe static __always_inline void
safec_decompress_step(const char *__safec_sized_by(len) buf, unsigned long len)
{
	const char *cname_tmp = "";
	const char *__null_terminated __safec_nullable compress_name;
	decompress_fn decompress;

	decompress = decompress_method((const unsigned char *)buf, len, &cname_tmp);
	compress_name = __unsafe_forge_null_terminated(
		const char *__safec_nullable, cname_tmp);
	if (compress_name)
		pr_debug("Detected %s compressed data\n", compress_name);
	if (decompress) {
		int res = decompress((unsigned char *)buf, len, NULL,
				     flush_buffer, NULL,
				     &my_inptr, error);
		if (res)
			initramfs_err("decompressor failed");
	} else if (compress_name) {
		pr_err("compression method %s not configured\n",
		       compress_name);
		initramfs_err("decompressor failed");
	} else {
		initramfs_err("invalid magic at start of compressed archive");
	}
}
#endif

/**
 * unpack_to_rootfs - decompress and extract an initramfs archive
 * @buf: input initramfs archive to extract
 * @len: length of initramfs data to process
 *
 * Returns: NULL for success or an error message string
 *
 * This symbol shouldn't be used externally. It's available for unit tests.
 */
char *__safec_nullable __init unpack_to_rootfs(char *buf_in, unsigned long len)
{
	long written;
#ifdef __SAFE_C__
	char *__bidi_indexable buf = __ksc_ramfs_buf_req(buf_in, len);
	struct safec_ramfs_bufs *bufs = safec_alloc_ramfs_bufs();
#else
	decompress_fn decompress;
	const char *compress_name;
	char *buf = buf_in;
	struct safec_ramfs_bufs *bufs = kmalloc_obj(*bufs);
#endif

	if (!bufs)
		panic_show_mem("can't allocate buffers");

	header_buf = bufs->header;
	symlink_buf = bufs->symlink;
	name_buf = bufs->name;

	state = Start;
	this_header = 0;
	message = NULL;
	while (!message && len) {
		loff_t saved_offset = this_header;
		if (*buf == '0' && !(this_header & 3)) {
			state = Start;
			written = write_buffer(buf, len);
			buf += written;
			len -= written;
			continue;
		}
		if (!*buf) {
			buf++;
			len--;
			this_header++;
			continue;
		}
		this_header = 0;
#ifdef __SAFE_C__
		safec_decompress_step(buf, len);
#else
		decompress = decompress_method(buf, len, &compress_name);
		if (compress_name)
			pr_debug("Detected %s compressed data\n", compress_name);
		if (decompress) {
			int res = decompress(buf, len, NULL, flush_buffer, NULL,
				   &my_inptr, error);
			if (res)
				initramfs_err("decompressor failed");
		} else if (compress_name) {
			pr_err("compression method %s not configured\n",
			       compress_name);
			initramfs_err("decompressor failed");
		} else
			initramfs_err("invalid magic at start of compressed archive");
#endif
		if (state != Reset)
			initramfs_err("junk at the end of compressed archive");
		this_header = saved_offset + my_inptr;
		buf += my_inptr;
		len -= my_inptr;
	}
	dir_utime();
	/* free any hardlink state collected without optional TRAILER!!! */
	free_hash();
#ifdef __SAFE_C__
	safec_free_ramfs_bufs(bufs);
	return __ksc_ramfs_msg();
#else
	kfree(bufs);
	return message;
#endif
}

__unsafe static int __initdata do_retain_initrd;
unsigned long initrd_mem_end __initdata;

static int __init retain_initrd_param(char *__safec_nullable str)
{
	if (!str || *str)
		return 0;
	do_retain_initrd = 1;
	return 1;
}
__setup("retain_initrd", retain_initrd_param);

#ifdef CONFIG_ARCH_HAS_KEEPINITRD
static int __init keepinitrd_setup(char *__unused)
{
	do_retain_initrd = 1;
	return 1;
}
__setup("keepinitrd", keepinitrd_setup);
#endif

__unsafe static bool __initdata initramfs_async = true;
static int __init initramfs_async_setup(char *__safec_nullable str)
{
	if (!str)
		return 0;
#ifdef __SAFE_C__
	return kstrtobool(__ksc_ramfs_nt(str), &initramfs_async) == 0;
#else
	return kstrtobool(str, &initramfs_async) == 0;
#endif
}
__setup("initramfs_async=", initramfs_async_setup);

extern char __initramfs_start[];
extern unsigned long __initramfs_size;
#include <linux/initrd.h>
#include <linux/kexec.h>

__unsafe static BIN_ATTR(initrd, 0440, sysfs_bin_attr_simple_read, NULL, 0);

__unsafe static inline unsigned long __ksc_va_addr(phys_addr_t paddr)
{
	return (unsigned long)__va(paddr);
}

void __init reserve_initrd_mem(void)
{
	phys_addr_t start;
	unsigned long size;

	/* Ignore the virtual address computed during device tree parsing */
	initrd_start = initrd_end = 0;

	if (!phys_initrd_size)
		return;
	/*
	 * Round the memory region to page boundaries as per free_initrd_mem()
	 * This allows us to detect whether the pages overlapping the initrd
	 * are in use, but more importantly, reserves the entire set of pages
	 * as we don't want these pages allocated for other purposes.
	 */
	start = round_down(phys_initrd_start, PAGE_SIZE);
	size = phys_initrd_size + (phys_initrd_start - start);
	size = round_up(size, PAGE_SIZE);

	if (!memblock_is_region_memory(start, size)) {
		pr_err("INITRD: 0x%08llx+0x%08lx is not a memory region",
		       (u64)start, size);
		goto disable;
	}

	if (memblock_is_region_reserved(start, size)) {
		pr_err("INITRD: 0x%08llx+0x%08lx overlaps in-use memory region\n",
		       (u64)start, size);
		goto disable;
	}

	memblock_reserve(start, size);
	/* Now convert initrd to virtual addresses */
	initrd_start = __ksc_va_addr(phys_initrd_start);
	initrd_end = initrd_start + phys_initrd_size;
	initrd_below_start_ok = 1;

	return;
disable:
	pr_cont(" - disabling initrd\n");
	initrd_start = 0;
	initrd_end = 0;
}

#if !defined(__SAFE_C__) || !defined(CONFIG_X86)
#ifndef __SAFE_C__
__weak
#endif
void __init free_initrd_mem(unsigned long start, unsigned long end)
{
	free_reserved_area((void *)start, (void *)end, POISON_FREE_INITMEM,
			"initrd");
}
#endif

#ifdef CONFIG_CRASH_RESERVE
static bool __init kexec_free_initrd(void)
{
	unsigned long crashk_start = (unsigned long)__va(crashk_res.start);
	unsigned long crashk_end   = (unsigned long)__va(crashk_res.end);

	/*
	 * If the initrd region is overlapped with crashkernel reserved region,
	 * free only memory that is not part of crashkernel region.
	 */
	if (initrd_start >= crashk_end || initrd_end <= crashk_start)
		return false;

	/*
	 * Initialize initrd memory region since the kexec boot does not do.
	 */
	memset((void *)initrd_start, 0, initrd_end - initrd_start);
	if (initrd_start < crashk_start)
		free_initrd_mem(initrd_start, crashk_start);
	if (initrd_end > crashk_end)
		free_initrd_mem(crashk_end, initrd_end);
	return true;
}
#else
static inline bool kexec_free_initrd(void)
{
	return false;
}
#endif /* CONFIG_KEXEC_CORE */

#ifdef CONFIG_BLK_DEV_RAM
static void __init populate_initrd_image(char *err)
{
	ssize_t written;
	struct file *file;
	loff_t pos = 0;

	printk(KERN_INFO "rootfs image is not initramfs (%s); looks like an initrd\n",
			err);
	file = filp_open("/initrd.image", O_WRONLY|O_CREAT|O_LARGEFILE, 0700);
	if (IS_ERR(file))
		return;

	written = xwrite(file, (char *)initrd_start, initrd_end - initrd_start,
			&pos);
	if (written != initrd_end - initrd_start)
		pr_err("/initrd.image: incomplete write (%zd != %ld)\n",
		       written, initrd_end - initrd_start);
	fput(file);
}
#endif /* CONFIG_BLK_DEV_RAM */

#ifdef __SAFE_C__
__unsafe static __always_inline char *__safec_nullable _Static safec_unpack_builtin_initramfs(void)
{
	return unpack_to_rootfs(__unsafe_forge_single(char *, __initramfs_start),
				__initramfs_size);
}
#endif

static void __init unpack_initramfs(async_cookie_t cookie)
{
	/* Load the built in initramfs */
	char *__safec_nullable err;
#ifdef __SAFE_C__
	err = safec_unpack_builtin_initramfs();
#else
	err = unpack_to_rootfs(__initramfs_start, __initramfs_size);
#endif
	if (err) {
#ifdef __SAFE_C__
		panic_show_mem("%s", __ksc_ramfs_nt(err)); /* Failed to decompress INTERNAL initramfs */
#else
		panic_show_mem("%s", err); /* Failed to decompress INTERNAL initramfs */
#endif
	}

	if (!initrd_start || IS_ENABLED(CONFIG_INITRAMFS_FORCE))
		return;

	if (IS_ENABLED(CONFIG_BLK_DEV_RAM))
		printk(KERN_INFO "Trying to unpack rootfs image as initramfs...\n");
	else
		printk(KERN_INFO "Unpacking initramfs...\n");

#ifdef __SAFE_C__
	err = unpack_to_rootfs(__ksc_ramfs_single_addr(initrd_start),
			       initrd_end - initrd_start);
#else
	err = unpack_to_rootfs((char *)initrd_start, initrd_end - initrd_start);
#endif
	if (err) {
#ifdef CONFIG_BLK_DEV_RAM
		populate_initrd_image(err);
#else
#ifdef __SAFE_C__
		printk(KERN_EMERG "Initramfs unpacking failed: %s\n", __ksc_ramfs_nt(err));
#else
		printk(KERN_EMERG "Initramfs unpacking failed: %s\n", err);
#endif
#endif
	}
}

#ifdef __SAFE_C__
__unsafe static __always_inline void safec_unpack_with_init_fs(async_cookie_t cookie)
{
	scoped_with_init_fs() {
		unpack_initramfs(cookie);
		security_initramfs_populated();
	}
}

__unsafe static __always_inline void safec_retain_initrd_sysfs(void)
{
	bin_attr_initrd.size = initrd_end - initrd_start;
	bin_attr_initrd.private = __unsafe_forge_single(void *, initrd_start);
	if (firmware_kobj && sysfs_create_bin_file(firmware_kobj, &bin_attr_initrd))
		pr_err("Failed to create initrd sysfs file");
}
#endif

static void __init do_populate_rootfs(void *__safec_nullable unused, async_cookie_t cookie)
{
#ifdef __SAFE_C__
	safec_unpack_with_init_fs(cookie);
#else
	scoped_with_init_fs() {
		unpack_initramfs(cookie);
		security_initramfs_populated();
	}
#endif

	/*
	 * The bootconfig loader trims the bootconfig off initrd_end. Restore
	 * it to free the memory used by the bootconfig too, unless the initrd
	 * is retained (which must not expose the bootconfig).
	 */
	if (!do_retain_initrd && initrd_start && initrd_end < initrd_mem_end)
		initrd_end = initrd_mem_end;
	initrd_mem_end = 0;

	/*
	 * If the initrd region is overlapped with crashkernel reserved region,
	 * free only memory that is not part of crashkernel region.
	 */
	if (!do_retain_initrd && initrd_start && !kexec_free_initrd()) {
		free_initrd_mem(initrd_start, initrd_end);
	} else if (do_retain_initrd && initrd_start) {
#ifdef __SAFE_C__
		safec_retain_initrd_sysfs();
#else
		bin_attr_initrd.size = initrd_end - initrd_start;
		bin_attr_initrd.private = (void *)initrd_start;
		if (firmware_kobj && sysfs_create_bin_file(firmware_kobj, &bin_attr_initrd))
			pr_err("Failed to create initrd sysfs file");
#endif
	}
	initrd_start = 0;
	initrd_end = 0;

	init_flush_fput();
}

__unsafe static ASYNC_DOMAIN_EXCLUSIVE(initramfs_domain);
__unsafe static async_cookie_t initramfs_cookie;

void wait_for_initramfs(void)
{
	if (!initramfs_cookie) {
		/*
		 * Something before rootfs_initcall wants to access
		 * the filesystem/initramfs. Probably a bug. Make a
		 * note, avoid deadlocking the machine, and let the
		 * caller's access fail as it used to.
		 */
		pr_warn_once("wait_for_initramfs() called before rootfs_initcalls\n");
		return;
	}
	async_synchronize_cookie_domain(initramfs_cookie + 1, &initramfs_domain);
}
EXPORT_SYMBOL_GPL(wait_for_initramfs);

static int __init populate_rootfs(void)
{
	initramfs_cookie = async_schedule_domain(do_populate_rootfs, NULL,
						 &initramfs_domain);
	usermodehelper_enable();
	if (!initramfs_async)
		wait_for_initramfs();
	return 0;
}
rootfs_initcall(populate_rootfs);

/* SPDX-License-Identifier: GPL-2.0 */
/*
 * descriptor table internals; you almost certainly want file.h instead.
 */

#ifndef __LINUX_FDTABLE_H
#define __LINUX_FDTABLE_H

#include <linux/posix_types.h>
#include <linux/compiler.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <linux/nospec.h>
#include <linux/types.h>
#include <linux/init.h>
#include <linux/fs.h>

#include <linux/atomic.h>

/*
 * The default fd array needs to be at least BITS_PER_LONG,
 * as this is the granularity returned by copy_fdset().
 */
#define NR_OPEN_DEFAULT BITS_PER_LONG

struct fdtable;
struct files_struct;
struct file_operations;
struct vfsmount;
struct dentry;

#define rcu_dereference_check_fdtable(files, fdtfd) \
	rcu_dereference_check((fdtfd), lockdep_is_held(&(files)->file_lock))

#define files_fdtable(files) \
	rcu_dereference_check_fdtable((files), (files)->fdt)

struct task_struct;

void put_files_struct(struct files_struct *fs);
void switch_files_struct(struct task_struct *tsk, struct files_struct *files);
enum fd_range_flags {
	/* Leave behind all descriptors outside of the specified range. */
	FD_RANGE_EXCEPT		= (1U << 0),

	/* Only select descriptors that have close-on-exec set. */
	FD_RANGE_CLOEXEC_ONLY	= (1U << 1),
};

struct fd_range {
	unsigned int from, to;
	enum fd_range_flags flags;
};
struct files_struct *dup_fd(struct files_struct *, struct fd_range *__safec_nullable) __latent_entropy;
void close_cloexec_files(struct files_struct *);
int iterate_fd(struct files_struct *, unsigned,
		int (*)(const void *, struct file *, unsigned),
		const void *);

extern int close_fd(unsigned int fd);
extern struct file *__safec_nullable file_close_fd(unsigned int fd);

#ifdef __SAFE_C__
struct safec_files_cachep_box {
	struct kmem_cache *_Unchecked __safec_nullable ptr;
};
__unsafe extern struct safec_files_cachep_box __safec_files_cachep_box;
#define files_cachep (__safec_files_cachep_box.ptr)
#else
extern struct kmem_cache *__safec_nullable files_cachep;
#endif

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

struct fdtable {
	unsigned int max_fds;
	struct file __rcu *_Unchecked *fd __counted_by_ptr(max_fds); /* current fd array */
	unsigned long *_Unchecked close_on_exec;
	unsigned long *_Unchecked open_fds;
	unsigned long *_Unchecked full_fds_bits;
	struct rcu_head rcu;
};

/*
 * Open file table structure
 */
struct files_struct {
  /*
   * read mostly part
   */
	atomic_t count;
	bool resize_in_progress;
	wait_queue_head_t resize_wait;

	struct fdtable __rcu *_Unchecked fdt;
	struct fdtable fdtab;
  /*
   * written part on a separate cache line in SMP
   */
	spinlock_t file_lock ____cacheline_aligned_in_smp;
	unsigned int next_fd;
	unsigned long close_on_exec_init[1];
	unsigned long open_fds_init[1];
	unsigned long full_fds_bits_init[1];
	struct file __rcu *_Unchecked fd_array[NR_OPEN_DEFAULT];
};

/*
 * The caller must ensure that fd table isn't shared or hold rcu or file lock
 */
static inline struct file *__safec_nullable files_lookup_fd_raw(struct files_struct *files, unsigned int fd)
{
#ifdef __SAFE_C__
	struct file *__safec_nullable ret;

	__unsafe {
		struct fdtable *fdt = rcu_dereference_raw(files->fdt);
		unsigned long mask = array_index_mask_nospec(fd, fdt->max_fds);
		struct file __rcu **__bidi_indexable fds =
			__unsafe_forge_bidi_indexable(struct file __rcu **,
						      fdt->fd,
						      fdt->max_fds *
						      sizeof(struct file *));
		struct file *__safec_nullable needs_masking;

		needs_masking = rcu_dereference_raw(fds[fd & mask]);
		ret = __unsafe_forge_single(struct file *__safec_nullable,
					    mask & (unsigned long)needs_masking);
	}
	return ret;
#else
	struct fdtable *fdt = rcu_dereference_raw(files->fdt);
	unsigned long mask = array_index_mask_nospec(fd, fdt->max_fds);
	struct file *needs_masking;

	/*
	 * 'mask' is zero for an out-of-bounds fd, all ones for ok.
	 * 'fd&mask' is 'fd' for ok, or 0 for out of bounds.
	 *
	 * Accessing fdt->fd[0] is ok, but needs masking of the result.
	 */
	needs_masking = rcu_dereference_raw(fdt->fd[fd&mask]);
	return (struct file *)(mask & (unsigned long)needs_masking);
#endif
}

static inline struct file *__safec_nullable files_lookup_fd_locked(struct files_struct *files, unsigned int fd)
{
	RCU_LOCKDEP_WARN(!lockdep_is_held(&files->file_lock),
			   "suspicious rcu_dereference_check() usage");
	return files_lookup_fd_raw(files, fd);
}

static inline bool close_on_exec(unsigned int fd, const struct files_struct *files)
{
#ifdef __SAFE_C__
	const struct fdtable *fdt = files_fdtable(files);
	const unsigned long *coe;
	bool ret;

	if (fd >= fdt->max_fds)
		return false;
	__unsafe {
		coe = __unsafe_forge_bidi_indexable(const unsigned long *,
			fdt->close_on_exec,
			(size_t)BITS_TO_LONGS(fdt->max_fds) * sizeof(unsigned long));
		ret = test_bit(fd, coe);
	}
	return ret;
#else
	return test_bit(fd, files_fdtable(files)->close_on_exec);
#endif
}

int unshare_fd(unsigned long unshare_flags, struct files_struct *__safec_nullable *new_fdp);

#endif /* __LINUX_FDTABLE_H */

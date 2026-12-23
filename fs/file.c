// SPDX-License-Identifier: GPL-2.0
/*
 *  linux/fs/file.c
 *
 *  Copyright (C) 1998-1999, Stephen Tweedie and Bill Hawes
 *
 *  Manage the dynamic fd arrays in the process files_struct.
 */

#include <linux/syscalls.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/bitops.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <linux/close_range.h>
#include <linux/file_ref.h>
#include <net/sock.h>
#include <linux/init_task.h>

#include "internal.h"

static noinline bool __file_ref_put_badval(file_ref_t *ref, unsigned long cnt)
{
	/*
	 * If the reference count was already in the dead zone, then this
	 * put() operation is imbalanced. Warn, put the reference count back to
	 * DEAD and tell the caller to not deconstruct the object.
	 */
	if (WARN_ONCE(cnt >= FILE_REF_RELEASED, "imbalanced put on file reference count")) {
		atomic_long_set(&ref->refcnt, FILE_REF_DEAD);
		return false;
	}

	/*
	 * This is a put() operation on a saturated refcount. Restore the
	 * mean saturation value and tell the caller to not deconstruct the
	 * object.
	 */
	if (cnt > FILE_REF_MAXREF)
		atomic_long_set(&ref->refcnt, FILE_REF_SATURATED);
	return false;
}

/**
 * __file_ref_put - Slowpath of file_ref_put()
 * @ref:	Pointer to the reference count
 * @cnt:	Current reference count
 *
 * Invoked when the reference count is outside of the valid zone.
 *
 * Return:
 *	True if this was the last reference with no future references
 *	possible. This signals the caller that it can safely schedule the
 *	object, which is protected by the reference counter, for
 *	deconstruction.
 *
 *	False if there are still active references or the put() raced
 *	with a concurrent get()/put() pair. Caller is not allowed to
 *	deconstruct the protected object.
 */
bool __file_ref_put(file_ref_t *ref, unsigned long cnt)
{
	/* Did this drop the last reference? */
	if (likely(cnt == FILE_REF_NOREF)) {
		/*
		 * Carefully try to set the reference count to FILE_REF_DEAD.
		 *
		 * This can fail if a concurrent get() operation has
		 * elevated it again or the corresponding put() even marked
		 * it dead already. Both are valid situations and do not
		 * require a retry. If this fails the caller is not
		 * allowed to deconstruct the object.
		 */
		if (!atomic_long_try_cmpxchg_release(&ref->refcnt, &cnt, FILE_REF_DEAD))
			return false;

		/*
		 * The caller can safely schedule the object for
		 * deconstruction. Provide acquire ordering.
		 */
		smp_acquire__after_ctrl_dep();
		return true;
	}

	return __file_ref_put_badval(ref, cnt);
}
EXPORT_SYMBOL_GPL(__file_ref_put);

unsigned int sysctl_nr_open __read_mostly = 1024*1024;
unsigned int sysctl_nr_open_min = BITS_PER_LONG;
/* our min() is unusable in constant expressions ;-/ */
#define __const_min(x, y) ((x) < (y) ? (x) : (y))
unsigned int sysctl_nr_open_max =
	__const_min(INT_MAX, ~(size_t)0/sizeof(void *)) & -BITS_PER_LONG;

__unsafe static void __free_fdtable(struct fdtable *fdt)
{
	kvfree(fdt->fd);
	kvfree(fdt->open_fds);
	kfree(fdt);
}

__unsafe static void free_fdtable_rcu(struct rcu_head *rcu)
{
	__free_fdtable(container_of(rcu, struct fdtable, rcu));
}

#define BITBIT_NR(nr)	BITS_TO_LONGS(BITS_TO_LONGS(nr))
#define BITBIT_SIZE(nr)	(BITBIT_NR(nr) * sizeof(long))

#define fdt_words(fdt) ((fdt)->max_fds / BITS_PER_LONG) // words in ->open_fds

#ifdef __SAFE_C__
__unsafe static inline struct file *__safec_nullable
fdt_fd_access(const struct fdtable *fdt, unsigned int fd)
{
	return rcu_access_pointer(fdt->fd[fd]);
}

__unsafe static inline struct file *__safec_nullable
fdt_fd_deref_raw(const struct fdtable *fdt, unsigned int fd)
{
	return rcu_dereference_raw(fdt->fd[fd]);
}

__unsafe static inline struct file *__safec_nullable
fdt_fd_deref_raw_masked(const struct fdtable *fdt, unsigned int fd,
			unsigned long mask)
{
	struct file *__safec_nullable f =
		rcu_dereference_raw(fdt->fd[fd & mask]);
	return __unsafe_forge_single(struct file *__safec_nullable,
				     mask & (unsigned long)f);
}

__unsafe static inline struct file *__safec_nullable
fdt_fd_deref_check(const struct files_struct *files,
		   const struct fdtable *fdt, unsigned int fd)
{
	return rcu_dereference_check_fdtable(files, fdt->fd[fd]);
}

__unsafe static inline void
fdt_fd_assign(struct fdtable *fdt, unsigned int fd,
	      struct file *__safec_nullable file)
{
	rcu_assign_pointer(fdt->fd[fd], file);
}

__unsafe static inline void
fdt_copy_fds(struct fdtable *nfdt, const struct fdtable *ofdt)
{
	size_t cpy = (size_t)ofdt->max_fds * sizeof(struct file *);
	size_t set = (size_t)(nfdt->max_fds - ofdt->max_fds) *
		     sizeof(struct file *);
	memcpy(nfdt->fd, ofdt->fd, cpy);
	memset((char *)nfdt->fd + cpy, 0, set);
}

__unsafe static inline void
fdt_zero_fds_tail(struct fdtable *fdt, unsigned int open_files)
{
	memset(fdt->fd + open_files, 0,
	       (size_t)(fdt->max_fds - open_files) * sizeof(struct file *));
}

__unsafe static inline unsigned long *__bidi_indexable
fdt_open_fds_arr(const struct fdtable *fdt)
{
	return __unsafe_forge_bidi_indexable(unsigned long *,
		fdt->open_fds, (size_t)fdt_words(fdt) * sizeof(unsigned long));
}

__unsafe static inline unsigned long *__bidi_indexable
fdt_cloexec_arr(const struct fdtable *fdt)
{
	return __unsafe_forge_bidi_indexable(unsigned long *,
		fdt->close_on_exec, (size_t)fdt_words(fdt) * sizeof(unsigned long));
}

__unsafe static inline unsigned long *__bidi_indexable
fdt_full_bits_arr(const struct fdtable *fdt)
{
	return __unsafe_forge_bidi_indexable(unsigned long *,
		fdt->full_fds_bits, BITBIT_SIZE(fdt->max_fds));
}

__unsafe static inline fl_owner_t files_owner(struct files_struct *files)
{
	return files;
}

__unsafe static inline struct files_struct *__single __safec_nullable
__files_cache_alloc(void)
{
	struct kmem_cache *__safec_nullable cache = files_cachep;
	void *__single __safec_nullable p;

	if (!cache)
		return 0;
	p = kmem_cache_alloc(cache, GFP_KERNEL);

	return __unsafe_forge_single(struct files_struct *__single __safec_nullable, p);
}

__unsafe static inline void __files_cache_free(struct files_struct *files)
{
	kmem_cache_free(files_cachep, files);
}
#else
#define fdt_fd_access(fdt, slot) rcu_access_pointer((fdt)->fd[slot])
#define fdt_fd_deref_raw(fdt, slot) rcu_dereference_raw((fdt)->fd[slot])
#define fdt_fd_deref_raw_masked(fdt, slot, mask) \
	((struct file *)((mask) & (unsigned long)rcu_dereference_raw((fdt)->fd[(slot) & (mask)])))
#define fdt_fd_deref_check(files, fdt, slot) \
	rcu_dereference_check_fdtable((files), (fdt)->fd[slot])
#define fdt_fd_assign(fdt, slot, file) rcu_assign_pointer((fdt)->fd[slot], (file))

static inline void fdt_copy_fds(struct fdtable *nfdt, const struct fdtable *ofdt)
{
	size_t cpy = ofdt->max_fds * sizeof(struct file *);
	size_t set = (nfdt->max_fds - ofdt->max_fds) * sizeof(struct file *);

	memcpy(nfdt->fd, ofdt->fd, cpy);
	memset((char *)nfdt->fd + cpy, 0, set);
}

static inline void fdt_zero_fds_tail(struct fdtable *fdt, unsigned int open_files)
{
	memset(fdt->fd + open_files, 0,
	       (fdt->max_fds - open_files) * sizeof(struct file *));
}

static inline unsigned long *fdt_open_fds_arr(const struct fdtable *fdt)
{
	return fdt->open_fds;
}

static inline unsigned long *fdt_cloexec_arr(const struct fdtable *fdt)
{
	return fdt->close_on_exec;
}

static inline unsigned long *fdt_full_bits_arr(const struct fdtable *fdt)
{
	return fdt->full_fds_bits;
}

#define files_owner(files) (files)

static inline struct files_struct *__files_cache_alloc(void)
{
	return kmem_cache_alloc(files_cachep, GFP_KERNEL);
}

static inline void __files_cache_free(struct files_struct *files)
{
	kmem_cache_free(files_cachep, files);
}
#endif

/*
 * Copy 'count' fd bits from the old table to the new table and clear the extra
 * space if any.  This does not copy the file pointers.  Called with the files
 * spinlock held for write.
 */
static inline void copy_fd_bitmaps(struct fdtable *nfdt, struct fdtable *ofdt,
			    unsigned int copy_words)
{
	unsigned int nwords = fdt_words(nfdt);

	bitmap_copy_and_extend(fdt_open_fds_arr(nfdt), fdt_open_fds_arr(ofdt),
			copy_words * BITS_PER_LONG, nwords * BITS_PER_LONG);
	bitmap_copy_and_extend(fdt_cloexec_arr(nfdt), fdt_cloexec_arr(ofdt),
			copy_words * BITS_PER_LONG, nwords * BITS_PER_LONG);
	bitmap_copy_and_extend(fdt_full_bits_arr(nfdt), fdt_full_bits_arr(ofdt),
			copy_words, nwords);
}

/*
 * Copy all file descriptors from the old table to the new, expanded table and
 * clear the extra space.  Called with the files spinlock held for write.
 */
__unsafe static void copy_fdtable(struct fdtable *nfdt, struct fdtable *ofdt)
{
	BUG_ON(nfdt->max_fds < ofdt->max_fds);

	fdt_copy_fds(nfdt, ofdt);

	copy_fd_bitmaps(nfdt, ofdt, fdt_words(ofdt));
}

/*
 * Note how the fdtable bitmap allocations very much have to be a multiple of
 * BITS_PER_LONG. This is not only because we walk those things in chunks of
 * 'unsigned long' in some places, but simply because that is how the Linux
 * kernel bitmaps are defined to work: they are not "bits in an array of bytes",
 * they are very much "bits in an array of unsigned long".
 */
__unsafe static struct fdtable *alloc_fdtable(unsigned int slots_wanted)
{
	struct fdtable *fdt;
	unsigned int nr;
#ifdef __SAFE_C__
	struct file __rcu **__bidi_indexable fds;
#else
	struct file __rcu **fds;
	void *data;
#endif

	/*
	 * Figure out how many fds we actually want to support in this fdtable.
	 * Allocation steps are keyed to the size of the fdarray, since it
	 * grows far faster than any of the other dynamic data. We try to fit
	 * the fdarray into comfortable page-tuned chunks: starting at 1024B
	 * and growing in powers of two from there on.  Since we called only
	 * with slots_wanted > BITS_PER_LONG (embedded instance in files->fdtab
	 * already gives BITS_PER_LONG slots), the above boils down to
	 * 1.  use the smallest power of two large enough to give us that many
	 * slots.
	 * 2.  on 32bit skip 64 and 128 - the minimal capacity we want there is
	 * 256 slots (i.e. 1Kb fd array).
	 * 3.  on 64bit don't skip anything, 1Kb fd array means 128 slots there
	 * and we are never going to be asked for 64 or less.
	 */
	if (IS_ENABLED(CONFIG_32BIT) && slots_wanted < 256)
		nr = 256;
	else
		nr = roundup_pow_of_two(slots_wanted);
	/*
	 * Note that this can drive nr *below* what we had passed if sysctl_nr_open
	 * had been set lower between the check in expand_files() and here.
	 *
	 * We make sure that nr remains a multiple of BITS_PER_LONG - otherwise
	 * bitmaps handling below becomes unpleasant, to put it mildly...
	 */
	if (unlikely(nr > sysctl_nr_open)) {
		nr = round_down(sysctl_nr_open, BITS_PER_LONG);
		if (nr < slots_wanted) {
			__unsafe {
				return __unsafe_forge_single(struct fdtable *,
							     ERR_PTR(-EMFILE));
			}
		}
	}

	/*
	 * Check if the allocation size would exceed INT_MAX. kvmalloc_array()
	 * and kvmalloc() will warn if the allocation size is greater than
	 * INT_MAX, as filp_cache objects are not __GFP_NOWARN.
	 *
	 * This can happen when sysctl_nr_open is set to a very high value and
	 * a process tries to use a file descriptor near that limit. For example,
	 * if sysctl_nr_open is set to 1073741816 (0x3ffffff8) - which is what
	 * systemd typically sets it to - then trying to use a file descriptor
	 * close to that value will require allocating a file descriptor table
	 * that exceeds 8GB in size.
	 */
	if (unlikely(nr > INT_MAX / sizeof(struct file *))) {
		__unsafe {
			return __unsafe_forge_single(struct fdtable *,
						     ERR_PTR(-EMFILE));
		}
	}

	fdt = kmalloc_obj(struct fdtable, GFP_KERNEL_ACCOUNT);
	if (!fdt)
		goto out;
#ifdef __SAFE_C__
	{
		size_t fds_sz = size_mul(sizeof(struct file __rcu *), nr);
		void *__safec_nullable raw_fds = kvmalloc(fds_sz, GFP_KERNEL_ACCOUNT);

		if (!raw_fds)
			goto out_fdt;
		__unsafe {
			fds = __unsafe_forge_bidi_indexable(
				struct file __rcu **, raw_fds, fds_sz);
		}
	}
#else
	fds = kvmalloc_objs(struct file __rcu *, nr, GFP_KERNEL_ACCOUNT);
	if (!fds)
		goto out_fdt;
#endif
	__safec_set(fdt->fd, fdt->max_fds, fds, nr);

#ifdef __SAFE_C__
	{
		size_t bmap_sz = max_t(size_t,
				       2 * nr / BITS_PER_BYTE + BITBIT_SIZE(nr),
				       L1_CACHE_BYTES);
		void *__safec_nullable bmap = kvmalloc(bmap_sz, GFP_KERNEL_ACCOUNT);

		if (!bmap)
			goto out_arr;
		__unsafe {
			unsigned long *__bidi_indexable p =
				__unsafe_forge_bidi_indexable(unsigned long *,
							      bmap, bmap_sz);

			fdt->open_fds = p;
			p += nr / BITS_PER_LONG;
			fdt->close_on_exec = p;
			p += nr / BITS_PER_LONG;
			fdt->full_fds_bits = p;
		}
	}
#else
	data = kvmalloc(max_t(size_t,
				 2 * nr / BITS_PER_BYTE + BITBIT_SIZE(nr), L1_CACHE_BYTES),
				 GFP_KERNEL_ACCOUNT);
	if (!data)
		goto out_arr;
	fdt->open_fds = data;
	data += nr / BITS_PER_BYTE;
	fdt->close_on_exec = data;
	data += nr / BITS_PER_BYTE;
	fdt->full_fds_bits = data;
#endif

	return fdt;

out_arr:
	kvfree(fdt->fd);
out_fdt:
	kfree(fdt);
out:
	__unsafe {
		return __unsafe_forge_single(struct fdtable *,
					     ERR_PTR(-ENOMEM));
	}
}

/*
 * Expand the file descriptor table.
 * This function will allocate a new fdtable and both fd array and fdset, of
 * the given size.
 * Return <0 error code on error; 0 on successful completion.
 * The files->file_lock should be held on entry, and will be held on exit.
 */
__unsafe static int expand_fdtable(struct files_struct *files, unsigned int nr)
	__releases(files->file_lock)
	__acquires(files->file_lock)
{
	struct fdtable *new_fdt, *cur_fdt;

	spin_unlock(&files->file_lock);
	new_fdt = alloc_fdtable(nr + 1);

	/* make sure all fd_install() have seen resize_in_progress
	 * or have finished their rcu_read_lock_sched() section.
	 */
	if (atomic_read(&files->count) > 1)
		synchronize_rcu();

	spin_lock(&files->file_lock);
	if (IS_ERR(new_fdt))
		return PTR_ERR(new_fdt);
	cur_fdt = files_fdtable(files);
	BUG_ON(nr < cur_fdt->max_fds);
	copy_fdtable(new_fdt, cur_fdt);
	rcu_assign_pointer(files->fdt, new_fdt);
	if (cur_fdt != &files->fdtab)
		call_rcu(&cur_fdt->rcu, free_fdtable_rcu);
	/* coupled with smp_rmb() in fd_install() */
	smp_wmb();
	return 0;
}

/*
 * Expand files.
 * This function will expand the file structures, if the requested size exceeds
 * the current capacity and there is room for expansion.
 * Return <0 error code on error; 0 on success.
 * The files->file_lock should be held on entry, and will be held on exit.
 */
__unsafe static int expand_files(struct files_struct *files, unsigned int nr)
	__releases(files->file_lock)
	__acquires(files->file_lock)
{
	struct fdtable *fdt;
	int error;

repeat:
	fdt = files_fdtable(files);

	/* Do we need to expand? */
	if (nr < fdt->max_fds)
		return 0;

	if (unlikely(files->resize_in_progress)) {
		spin_unlock(&files->file_lock);
		wait_event(files->resize_wait, !files->resize_in_progress);
		spin_lock(&files->file_lock);
		goto repeat;
	}

	/* Can we expand? */
	if (unlikely(nr >= sysctl_nr_open))
		return -EMFILE;

	/* All good, so we try */
	files->resize_in_progress = true;
	error = expand_fdtable(files, nr);
	files->resize_in_progress = false;

	wake_up_all(&files->resize_wait);
	return error;
}

static inline void __set_close_on_exec(unsigned int fd, struct fdtable *fdt,
				       bool set)
{
	unsigned long *__bidi_indexable cloexec = fdt_cloexec_arr(fdt);

	if (set) {
		__set_bit(fd, cloexec);
	} else {
		if (test_bit(fd, cloexec))
			__clear_bit(fd, cloexec);
	}
}

static inline void __set_open_fd(unsigned int fd, struct fdtable *fdt, bool set)
{
	unsigned long *__bidi_indexable open_fds;

	__set_bit(fd, fdt_open_fds_arr(fdt));
	__set_close_on_exec(fd, fdt, set);
	open_fds = fdt_open_fds_arr(fdt);
	fd /= BITS_PER_LONG;
	if (!~open_fds[fd])
		__set_bit(fd, fdt_full_bits_arr(fdt));
}

static inline void __clear_open_fd(unsigned int fd, struct fdtable *fdt)
{
	unsigned long *__bidi_indexable full_bits = fdt_full_bits_arr(fdt);

	__clear_bit(fd, fdt_open_fds_arr(fdt));
	fd /= BITS_PER_LONG;
	if (test_bit(fd, full_bits))
		__clear_bit(fd, full_bits);
}

static inline bool fd_is_open(unsigned int fd, const struct fdtable *fdt)
{
	return test_bit(fd, fdt_open_fds_arr(fdt));
}

/* Bits of [range->from, range->to] that fall into word @i of a bitmap. */
static unsigned long fd_range_word(struct fd_range *range, unsigned int i)
{
	unsigned int first = i * BITS_PER_LONG;
	unsigned int last = first + BITS_PER_LONG - 1;

	if (range->to < first || range->from > last)
		return 0;
	return GENMASK(min(range->to, last) - first,
		       max(range->from, first) - first);
}

/* Bits of word @i that dup_fd() leaves behind and __range_close() closes. */
static unsigned long dup_fd_dropped_word(struct fdtable *fdt, unsigned int i,
					 struct fd_range *range)
{
	unsigned long dropped;

	if (!range)
		return 0;
	dropped = fd_range_word(range, i);
	if (range->flags & FD_RANGE_EXCEPT)
		dropped = ~dropped;
	if (range->flags & FD_RANGE_CLOEXEC_ONLY)
		dropped &= fdt_cloexec_arr(fdt)[i];
	return dropped;
}

/*
 * Note that a sane fdtable size always has to be a multiple of
 * BITS_PER_LONG, since we have bitmaps that are sized by this.
 *
 * range is optional. When close_range() is asked to unshare dup_fd()
 * will leave any files behind according to the range and its flags. The
 * cloned table only has to reach the last open descriptor that is
 * carried over.
 */
static unsigned int sane_fdtable_size(struct fdtable *fdt, struct fd_range *range)
{
	unsigned long *__bidi_indexable open_fds = fdt_open_fds_arr(fdt);
	unsigned int last = find_last_bit(open_fds, fdt->max_fds);
	unsigned int i;

	if (last == fdt->max_fds)
		return NR_OPEN_DEFAULT;
	if (!range)
		return ALIGN(last + 1, BITS_PER_LONG);

	if (range->flags & FD_RANGE_CLOEXEC_ONLY) {
		/* The close-on-exec bits decide what is dropped, walk the words. */
		i = last / BITS_PER_LONG + 1;
		while (i--) {
			unsigned long dropped = dup_fd_dropped_word(fdt, i, range);

			open_fds = fdt_open_fds_arr(fdt);
			if (open_fds[i] & ~dropped)
				return (i + 1) * BITS_PER_LONG;
		}
		return NR_OPEN_DEFAULT;
	}

	if (range->flags & FD_RANGE_EXCEPT) {
		/* Only the range is carried over. */
		if (last > range->to) {
			last = find_last_bit(open_fds, range->to + 1);
			if (last > range->to)
				return NR_OPEN_DEFAULT;
		}
		if (last < range->from)
			return NR_OPEN_DEFAULT;
	} else if (last >= range->from && last <= range->to) {
		/* The last open descriptor goes, the kept ones sit below the range. */
		last = find_last_bit(open_fds, range->from);
		if (last == range->from)
			return NR_OPEN_DEFAULT;
	}
	return ALIGN(last + 1, BITS_PER_LONG);
}

/*
 * Allocate a new descriptor table and copy contents from the passed in
 * instance.  Returns a pointer to cloned table on success, ERR_PTR()
 * on failure.  For 'range' see sane_fdtable_size().
 */
__unsafe struct files_struct *dup_fd(struct files_struct *oldf, struct fd_range *range)
{
#ifdef __SAFE_C__
	struct files_struct *__single __safec_nullable newf;
#else
	struct files_struct *newf;
#endif
	unsigned int open_files, fd;
	unsigned long dropped = 0;
	struct fdtable *old_fdt, *new_fdt;

	newf = __files_cache_alloc();
	if (!newf) {
		__unsafe {
			return __unsafe_forge_single(struct files_struct *,
						     ERR_PTR(-ENOMEM));
		}
	}

	atomic_set(&newf->count, 1);

	spin_lock_init(&newf->file_lock);
	newf->resize_in_progress = false;
	init_waitqueue_head(&newf->resize_wait);
	newf->next_fd = 0;
	new_fdt = &newf->fdtab;
	new_fdt->close_on_exec = newf->close_on_exec_init;
	new_fdt->open_fds = newf->open_fds_init;
	new_fdt->full_fds_bits = newf->full_fds_bits_init;
	__safec_set(new_fdt->fd, new_fdt->max_fds,
		    newf->fd_array, NR_OPEN_DEFAULT);

	spin_lock(&oldf->file_lock);
	old_fdt = files_fdtable(oldf);
	open_files = sane_fdtable_size(old_fdt, range);

	/*
	 * Check whether we need to allocate a larger fd array and fd set.
	 */
	while (unlikely(open_files > new_fdt->max_fds)) {
		spin_unlock(&oldf->file_lock);

		if (new_fdt != &newf->fdtab)
			__free_fdtable(new_fdt);

		new_fdt = alloc_fdtable(open_files);
		if (IS_ERR(new_fdt)) {
			__files_cache_free(newf);
			__unsafe {
				return __unsafe_forge_single(struct files_struct *,
							     ERR_CAST(new_fdt));
			}
		}

		/*
		 * Reacquire the oldf lock and a pointer to its fd table
		 * who knows it may have a new bigger fd table. We need
		 * the latest pointer.
		 */
		spin_lock(&oldf->file_lock);
		old_fdt = files_fdtable(oldf);
		open_files = sane_fdtable_size(old_fdt, range);
	}

	copy_fd_bitmaps(new_fdt, old_fdt, open_files / BITS_PER_LONG);

	/*
	 * We may be racing against fd allocation from other threads using this
	 * files_struct, despite holding ->file_lock.
	 *
	 * alloc_fd() might have already claimed a slot, while fd_install()
	 * did not populate it yet. Note the latter operates locklessly, so
	 * the file can show up as we are walking the array below.
	 *
	 * At the same time we know no files will disappear as all other
	 * operations take the lock.
	 *
	 * Instead of trying to placate userspace racing with itself, we
	 * ref the file if we see it and mark the fd slot as unused otherwise.
	 * Descriptors dup_fd() is asked to leave behind get the same treatment.
	 */
	for (fd = 0; fd < open_files; fd++) {
		struct file *f = fdt_fd_deref_raw(old_fdt, fd);

		if (!(fd % BITS_PER_LONG))
			dropped = dup_fd_dropped_word(old_fdt, fd / BITS_PER_LONG, range);
		if (f && !(dropped & BIT_MASK(fd))) {
			get_file(f);
		} else {
			f = NULL;
			__clear_open_fd(fd, new_fdt);
		}
		fdt_fd_assign(new_fdt, fd, f);
	}
	spin_unlock(&oldf->file_lock);

	/* clear the remainder */
	if (new_fdt->max_fds > open_files)
		fdt_zero_fds_tail(new_fdt, open_files);

	rcu_assign_pointer(newf->fdt, new_fdt);

	return newf;
}

/*
 * Unshare file descriptor table if it is being shared
 */
__unsafe int unshare_fd(unsigned long unshare_flags, struct files_struct **new_fdp)
{
	struct files_struct *fd = current->files;

	if ((unshare_flags & CLONE_FILES) &&
	    (fd && atomic_read(&fd->count) > 1)) {
		fd = dup_fd(fd, NULL);
		if (IS_ERR(fd))
			return PTR_ERR(fd);
		*new_fdp = fd;
	}

	return 0;
}

__unsafe static struct fdtable *close_files(struct files_struct *files)
{
	/*
	 * It is safe to dereference the fd table without RCU or
	 * ->file_lock because this is the last reference to the
	 * files structure.
	 */
	struct fdtable *fdt = rcu_dereference_raw(files->fdt);
	unsigned long *__bidi_indexable open_fds = fdt_open_fds_arr(fdt);
	unsigned int j = fdt->max_fds / BITS_PER_LONG;

	/* Highest fd first, the order the deferred puts ran in. */
	while (j--) {
		unsigned long set = open_fds[j];

		while (set) {
			unsigned int bit = __fls(set);
			struct file *file = fdt_fd_deref_raw(fdt,
						j * BITS_PER_LONG + bit);

			set ^= 1UL << bit;
			if (file) {
				filp_close_sync(file, files_owner(files));
				cond_resched();
			}
		}
	}

	return fdt;
}

void put_files_struct(struct files_struct *files)
{
	if (atomic_dec_and_test(&files->count)) {
		struct fdtable *fdt = close_files(files);

		/* free the arrays if they are not embedded */
		if (fdt != &files->fdtab)
			__free_fdtable(fdt);
		__files_cache_free(files);
	}
}

/* Install @files on @tsk, consuming the reference, and put the old table. */
__unsafe void switch_files_struct(struct task_struct *tsk, struct files_struct *files)
{
	task_lock(tsk);
	swap(tsk->files, files);
	task_unlock(tsk);
	put_files_struct(files);
}

__unsafe void exit_files(struct task_struct *tsk)
{
	if (tsk->files) {
#ifdef __SAFE_C__
		__unsafe {
			switch_files_struct(tsk,
				__unsafe_forge_single(struct files_struct *, 0));
		}
#else
		switch_files_struct(tsk, NULL);
#endif
	}
}

__unsafe struct files_struct init_files = {
	.count		= ATOMIC_INIT(1),
	.fdt		= &init_files.fdtab,
	.fdtab		= {
		.max_fds	= NR_OPEN_DEFAULT,
		.fd		= init_files.fd_array,
		.close_on_exec	= init_files.close_on_exec_init,
		.open_fds	= init_files.open_fds_init,
		.full_fds_bits	= init_files.full_fds_bits_init,
	},
	.file_lock	= __SPIN_LOCK_INITIALIZER(init_files.file_lock),
	.resize_wait	= __WAIT_QUEUE_HEAD_INITIALIZER(init_files.resize_wait),
};

static unsigned int find_next_fd(struct fdtable *fdt, unsigned int start)
{
	unsigned int maxfd = fdt->max_fds; /* always multiple of BITS_PER_LONG */
	unsigned int max_fds_words = maxfd / BITS_PER_LONG;
	unsigned int fds_word_idx = start / BITS_PER_LONG;
	unsigned long *__bidi_indexable open_fds = fdt_open_fds_arr(fdt);
	unsigned int bit;

	/*
	 * Try to avoid looking at the second level bitmap
	 */
	bit = find_next_zero_bit(&open_fds[fds_word_idx], BITS_PER_LONG,
				 start & (BITS_PER_LONG - 1));
	if (bit < BITS_PER_LONG)
		return bit + (fds_word_idx * BITS_PER_LONG);

	bit = BITS_PER_LONG *
		find_next_zero_bit(fdt_full_bits_arr(fdt), max_fds_words, fds_word_idx + 1);
	if (bit >= maxfd)
		return maxfd;
	return find_next_zero_bit(open_fds, maxfd, bit);
}

/*
 * allocate a file descriptor, mark it busy.
 */
__unsafe static int alloc_fd(unsigned start, unsigned end, unsigned flags)
{
	struct files_struct *files = current->files;
	unsigned int fd;
	int error;
	struct fdtable *fdt;

	spin_lock(&files->file_lock);
repeat:
	fdt = files_fdtable(files);
	fd = start;
	if (fd < files->next_fd)
		fd = files->next_fd;

	if (likely(fd < fdt->max_fds))
		fd = find_next_fd(fdt, fd);

	/*
	 * N.B. For clone tasks sharing a files structure, this test
	 * will limit the total number of files that can be opened.
	 */
	error = -EMFILE;
	if (unlikely(fd >= end))
		goto out;

	if (unlikely(fd >= fdt->max_fds)) {
		error = expand_files(files, fd);
		if (error < 0)
			goto out;

		goto repeat;
	}

	if (start <= files->next_fd)
		files->next_fd = fd + 1;

	__set_open_fd(fd, fdt, flags & O_CLOEXEC);
	error = fd;
	VFS_BUG_ON(fdt_fd_access(fdt, fd) != NULL);

out:
	spin_unlock(&files->file_lock);
	return error;
}

int __get_unused_fd_flags(unsigned flags, unsigned long nofile)
{
	return alloc_fd(0, nofile, flags);
}

int get_unused_fd_flags(unsigned flags)
{
	return __get_unused_fd_flags(flags, rlimit(RLIMIT_NOFILE));
}
EXPORT_SYMBOL(get_unused_fd_flags);

__unsafe static void __put_unused_fd(struct files_struct *files, unsigned int fd)
{
	struct fdtable *fdt = files_fdtable(files);
	__clear_open_fd(fd, fdt);
	if (fd < files->next_fd)
		files->next_fd = fd;
}

__unsafe void put_unused_fd(unsigned int fd)
{
	struct files_struct *files = current->files;
	spin_lock(&files->file_lock);
	__put_unused_fd(files, fd);
	spin_unlock(&files->file_lock);
}

EXPORT_SYMBOL(put_unused_fd);

/*
 * Install a file pointer in the fd array while it is being resized.
 *
 * We need to make sure our update to the array does not get lost as the resizing
 * thread can be copying the content as we modify it.
 *
 * We have two ways to do it:
 * - go off CPU waiting for resize_in_progress to clear
 * - take the spin lock
 *
 * The latter is trivial to implement and saves us from having to might_sleep()
 * for debugging purposes.
 *
 * This is moved out of line from fd_install() to convince gcc to optimize that
 * routine better.
 */
__unsafe static void noinline fd_install_slowpath(unsigned int fd, struct file *file)
{
	struct files_struct *files = current->files;
	struct fdtable *fdt;

	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	VFS_BUG_ON(fdt_fd_access(fdt, fd) != NULL);
	fdt_fd_assign(fdt, fd, file);
	spin_unlock(&files->file_lock);
}

/**
 * fd_install - install a file pointer in the fd array
 * @fd: file descriptor to install the file in
 * @file: the file to install
 *
 * This consumes the "file" refcount, so callers should treat it
 * as if they had called fput(file).
 */
__unsafe void fd_install(unsigned int fd, struct file *file)
{
	struct files_struct *files = current->files;
	struct fdtable *fdt;

	if (WARN_ON_ONCE(unlikely(file->f_mode & FMODE_BACKING)))
		return;

	rcu_read_lock_sched();
	if (unlikely(files->resize_in_progress)) {
		rcu_read_unlock_sched();
		fd_install_slowpath(fd, file);
		return;
	}
	/* coupled with smp_wmb() in expand_fdtable() */
	smp_rmb();
	fdt = rcu_dereference_sched(files->fdt);
	VFS_BUG_ON(fdt_fd_access(fdt, fd) != NULL);
	fdt_fd_assign(fdt, fd, file);
	rcu_read_unlock_sched();
}

EXPORT_SYMBOL(fd_install);

/**
 * file_close_fd_locked - return file associated with fd
 * @files: file struct to retrieve file from
 * @fd: file descriptor to retrieve file for
 *
 * Doesn't take a separate reference count.
 *
 * Context: files_lock must be held.
 *
 * Returns: The file associated with @fd (NULL if @fd is not open)
 */
__unsafe struct file *file_close_fd_locked(struct files_struct *files, unsigned fd)
{
	struct fdtable *fdt = files_fdtable(files);
	struct file *file;

	lockdep_assert_held(&files->file_lock);

	if (fd >= fdt->max_fds) {
#ifdef __SAFE_C__
		__unsafe { return 0; }
#else
		return NULL;
#endif
	}

	__unsafe { fd = array_index_nospec(fd, fdt->max_fds); }
	file = fdt_fd_deref_raw(fdt, fd);
	if (file) {
		fdt_fd_assign(fdt, fd, NULL);
		__put_unused_fd(files, fd);
		return file;
	}
#ifdef __SAFE_C__
	__unsafe { return 0; }
#else
	return NULL;
#endif
}

__unsafe int close_fd(unsigned fd)
{
	struct file *file;

	file = file_close_fd(fd);
	if (!file)
		return -EBADF;

	return filp_close(file, files_owner(current->files));
}
EXPORT_SYMBOL(close_fd);

/**
 * last_fd - return last valid index into fd table
 * @fdt: File descriptor table.
 *
 * Context: Either rcu read lock or files_lock must be held.
 *
 * Returns: Last valid index into fdtable.
 */
static inline unsigned last_fd(struct fdtable *fdt)
{
	return fdt->max_fds - 1;
}

__unsafe static inline void __range_cloexec(struct files_struct *cur_fds,
				   struct fd_range *range)
{
	struct fdtable *fdt;
	unsigned long *__bidi_indexable cloexec;
	unsigned int last;

	spin_lock(&cur_fds->file_lock);
	fdt = files_fdtable(cur_fds);
	cloexec = fdt_cloexec_arr(fdt);
	/* make sure we're using the correct maximum value */
	last = last_fd(fdt);
	if (!(range->flags & FD_RANGE_EXCEPT)) {
		if (range->from <= last)
			bitmap_set(cloexec, range->from,
				   min(range->to, last) - range->from + 1);
	} else {
		if (range->from > 0)
			bitmap_set(cloexec, 0,
				   min(range->from - 1, last) + 1);
		if (range->to < last)
			bitmap_set(cloexec, range->to + 1,
				   last - range->to);
	}
	spin_unlock(&cur_fds->file_lock);
}

/* Highest open descriptor below @n that @range selects, or @n. */
static inline unsigned int last_fd_to_close(struct fdtable *fdt, unsigned int n,
					    struct fd_range *range)
{
	unsigned int i, lo = 0;

	if (!(range->flags & FD_RANGE_EXCEPT))
		lo = range->from / BITS_PER_LONG;
	for (i = n ? (n - 1) / BITS_PER_LONG + 1 : 0; i-- > lo; ) {
		unsigned long *__bidi_indexable open_fds = fdt_open_fds_arr(fdt);
		unsigned long set = open_fds[i];

		if (!set) {
			/* Skip the empty stretch at find_last_bit() speed. */
			unsigned int last = find_last_bit(open_fds, i * BITS_PER_LONG);

			if (last >= i * BITS_PER_LONG)
				break;
			i = last / BITS_PER_LONG + 1;
			continue;
		}
		/* Hop below the kept window in one step. */
		if ((range->flags & FD_RANGE_EXCEPT) &&
		    i * BITS_PER_LONG >= range->from &&
		    i * BITS_PER_LONG + BITS_PER_LONG - 1 <= range->to) {
			if (!range->from)
				break;
			i = (range->from - 1) / BITS_PER_LONG + 1;
			continue;
		}
		set &= dup_fd_dropped_word(fdt, i, range);
		if (i == (n - 1) / BITS_PER_LONG)
			set &= BITMAP_LAST_WORD_MASK(n);
		if (set)
			return i * BITS_PER_LONG + __fls(set);
	}
	return n;
}

__unsafe static inline void __range_close(struct files_struct *files,
				 struct fd_range *range)
{
	struct file *file;
	struct fdtable *fdt;
	unsigned int fd, n;

	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	if (range->flags & FD_RANGE_EXCEPT)
		/* Outside of the range means the whole table. */
		n = fdt->max_fds;
	else
		n = min(range->to, last_fd(fdt)) + 1;

	/* Highest fd first, see close_files(). */
	while ((fd = last_fd_to_close(fdt, n, range)) < n) {
		n = fd;
		file = file_close_fd_locked(files, fd);
		if (file) {
			spin_unlock(&files->file_lock);
			filp_close_sync(file, files_owner(files));
			cond_resched();
			spin_lock(&files->file_lock);
			fdt = files_fdtable(files);
		} else if (need_resched()) {
			spin_unlock(&files->file_lock);
			cond_resched();
			spin_lock(&files->file_lock);
			fdt = files_fdtable(files);
		}
	}
	spin_unlock(&files->file_lock);
}

/**
 * sys_close_range() - Close all file descriptors in a given range.
 *
 * @fd:     starting file descriptor to close
 * @max_fd: last file descriptor to close
 * @flags:  CLOSE_RANGE flags.
 *
 * This closes a range of file descriptors. All file descriptors
 * from @fd up to and including @max_fd are closed.
 * Currently, errors to close a given file descriptor are ignored.
 *
 * With CLOSE_RANGE_EXCEPT the range names what to leave alone instead:
 * every open file descriptor outside of [@fd, @max_fd] is closed, or
 * marked close-on-exec with CLOSE_RANGE_CLOEXEC.
 *
 * With CLOSE_RANGE_CLOEXEC_ONLY only file descriptors that have
 * close-on-exec set are closed. Together with CLOSE_RANGE_EXCEPT the
 * range names the close-on-exec file descriptors to keep. To keep none
 * of them, name a range that cannot hold an open file descriptor, e.g.
 * close_range(~0U, ~0U, ...).
 */
__unsafe static __always_inline long files_close_range_impl(unsigned int fd,
							    unsigned int max_fd,
							    unsigned int flags)
{
	struct task_struct *me = current;
	struct files_struct *cur_fds = me->files, *fds = NULL;
	struct fd_range range = {fd, max_fd};

	if (flags & ~(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC |
		      CLOSE_RANGE_EXCEPT | CLOSE_RANGE_CLOEXEC_ONLY))
		return -EINVAL;

	if (hweight32(flags & (CLOSE_RANGE_CLOEXEC |
			       CLOSE_RANGE_CLOEXEC_ONLY)) > 1)
		return -EINVAL;

	if (fd > max_fd)
		return -EINVAL;

	if (flags & CLOSE_RANGE_EXCEPT)
		range.flags |= FD_RANGE_EXCEPT;
	if (flags & CLOSE_RANGE_CLOEXEC_ONLY)
		range.flags |= FD_RANGE_CLOEXEC_ONLY;

	if ((flags & CLOSE_RANGE_UNSHARE) && atomic_read(&cur_fds->count) > 1) {
		struct fd_range *drop = &range;

		if (flags & CLOSE_RANGE_CLOEXEC)
			drop = NULL;

		fds = dup_fd(cur_fds, drop);
		if (IS_ERR(fds))
			return PTR_ERR(fds);
		swap(cur_fds, fds);
	}

	if (flags & CLOSE_RANGE_CLOEXEC) {
		__range_cloexec(cur_fds, &range);
	} else if (!fds) {
		__range_close(cur_fds, &range);
	}

	if (fds)
		switch_files_struct(me, cur_fds);

	return 0;
}

SYSCALL_DEFINE3(close_range, unsigned int, fd, unsigned int, max_fd,
		unsigned int, flags)
{
	return files_close_range_impl(fd, max_fd, flags);
}

/**
 * file_close_fd - return file associated with fd
 * @fd: file descriptor to retrieve file for
 *
 * Doesn't take a separate reference count.
 *
 * Returns: The file associated with @fd (NULL if @fd is not open)
 */
__unsafe struct file *file_close_fd(unsigned int fd)
{
	struct files_struct *files = current->files;
	struct file *file;

	spin_lock(&files->file_lock);
	file = file_close_fd_locked(files, fd);
	spin_unlock(&files->file_lock);

	return file;
}

__unsafe void close_cloexec_files(struct files_struct *files)
{
	unsigned i;
	struct fdtable *fdt;

	/* exec unshares first */
	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	/* Highest fd first, see close_files(). */
	for (i = fdt->max_fds / BITS_PER_LONG; i--; ) {
		unsigned long set;
		unsigned long *__bidi_indexable cloexec;

		fdt = files_fdtable(files);
		cloexec = fdt_cloexec_arr(fdt);
		set = cloexec[i];
		if (!set)
			continue;
		cloexec[i] = 0;
		while (set) {
			unsigned int bit = __fls(set);
			unsigned fd = i * BITS_PER_LONG + bit;
			struct file *file;

			set ^= 1UL << bit;
			file = fdt_fd_deref_raw(fdt, fd);
			if (!file)
				continue;
			fdt_fd_assign(fdt, fd, NULL);
			__put_unused_fd(files, fd);
			spin_unlock(&files->file_lock);
			filp_close_sync(file, files_owner(files));
			cond_resched();
			spin_lock(&files->file_lock);
		}

	}
	spin_unlock(&files->file_lock);
}

#ifdef __SAFE_C__
#define __get_file_rcu_into(f, out_file)				\
do {									\
	struct file __rcu *__safec_nullable _gf_file;			\
	struct file __rcu *_gf_reloaded;				\
	struct file __rcu *__single _gf_cmp;				\
									\
	_gf_file = rcu_dereference_raw(*(f));				\
	if (!_gf_file) {						\
		(out_file) = NULL;					\
		break;							\
	}								\
	if (unlikely(!file_ref_get(&_gf_file->f_ref))) {		\
		__unsafe {						\
			(out_file) = __unsafe_forge_single(		\
				struct file *__safec_nullable,		\
				ERR_PTR(-EAGAIN));			\
		}							\
		break;							\
	}								\
	_gf_reloaded = rcu_dereference_raw(*(f));			\
	_gf_cmp = _gf_reloaded;						\
	__unsafe { OPTIMIZER_HIDE_VAR(_gf_cmp); }			\
	if (_gf_file == _gf_cmp) {					\
		(out_file) = _gf_reloaded;				\
		break;							\
	}								\
	fput(_gf_file);							\
	__unsafe {							\
		(out_file) = __unsafe_forge_single(			\
			struct file *__safec_nullable,			\
			ERR_PTR(-EAGAIN));				\
	}								\
} while (0)
#else
static struct file *__safec_nullable __get_file_rcu(struct file __rcu **f)
{
	struct file __rcu *file;
	struct file __rcu *file_reloaded;
	struct file __rcu *__single file_reloaded_cmp;

	file = rcu_dereference_raw(*f);
	if (!file)
		return NULL;

	if (unlikely(!file_ref_get(&file->f_ref)))
		return ERR_PTR(-EAGAIN);

	file_reloaded = rcu_dereference_raw(*f);

	/*
	 * Ensure that all accesses have a dependency on the load from
	 * rcu_dereference_raw() above so we get correct ordering
	 * between reuse/allocation and the pointer check below.
	 */
	file_reloaded_cmp = file_reloaded;
	OPTIMIZER_HIDE_VAR(file_reloaded_cmp);

	/*
	 * file_ref_get() above provided a full memory barrier when we
	 * acquired a reference.
	 *
	 * This is paired with the write barrier from assigning to the
	 * __rcu protected file pointer so that if that pointer still
	 * matches the current file, we know we have successfully
	 * acquired a reference to the right file.
	 *
	 * If the pointers don't match the file has been reallocated by
	 * SLAB_TYPESAFE_BY_RCU.
	 */
	if (file == file_reloaded_cmp)
		return file_reloaded;

	fput(file);
	return ERR_PTR(-EAGAIN);
}
#endif

/**
 * get_file_rcu - try go get a reference to a file under rcu
 * @f: the file to get a reference on
 *
 * This function tries to get a reference on @f carefully verifying that
 * @f hasn't been reused.
 *
 * This function should rarely have to be used and only by users who
 * understand the implications of SLAB_TYPESAFE_BY_RCU. Try to avoid it.
 *
 * Return: Returns @f with the reference count increased or NULL.
 */
__unsafe struct file *get_file_rcu(struct file __rcu **f)
{
	for (;;) {
		struct file __rcu *__safec_nullable file;

#ifdef __SAFE_C__
		__get_file_rcu_into(f, file);
#else
		file = __get_file_rcu(f);
#endif
		if (!IS_ERR(file)) {
			__unsafe { return __unsafe_forge_single(struct file *, file); }
		}
	}
}
EXPORT_SYMBOL_GPL(get_file_rcu);

/**
 * get_file_active - try go get a reference to a file
 * @f: the file to get a reference on
 *
 * In contast to get_file_rcu() the pointer itself isn't part of the
 * reference counting.
 *
 * This function should rarely have to be used and only by users who
 * understand the implications of SLAB_TYPESAFE_BY_RCU. Try to avoid it.
 *
 * Return: Returns @f with the reference count increased or NULL.
 */
__unsafe struct file *get_file_active(struct file **f)
{
	struct file __rcu *__safec_nullable file;

	rcu_read_lock();
#ifdef __SAFE_C__
	__get_file_rcu_into(f, file);
#else
	file = __get_file_rcu(f);
#endif
	rcu_read_unlock();
	if (IS_ERR(file))
		file = NULL;
	__unsafe { return __unsafe_forge_single(struct file *, file); }
}
EXPORT_SYMBOL_GPL(get_file_active);

__unsafe static inline struct file *__safec_nullable __fget_files_rcu(struct files_struct *files,
       unsigned int fd, fmode_t mask)
{
	for (;;) {
		struct file *__safec_nullable file;
		struct fdtable *fdt = rcu_dereference_raw(files->fdt);
		unsigned long nospec_mask;

		/* Mask is a 0 for invalid fd's, ~0 for valid ones */
		__unsafe { nospec_mask = array_index_mask_nospec(fd, fdt->max_fds); }

		/*
		 * Do the load from fdt->fd[fd & nospec_mask] and mask invalid result.
		 * Loading from fdt->fd[0] is always safe, because the
		 * array always exists.
		 */
		file = fdt_fd_deref_raw_masked(fdt, fd, nospec_mask);
		if (unlikely(!file))
			return NULL;

		/*
		 * Ok, we have a file pointer that was valid at
		 * some point, but it might have become stale since.
		 *
		 * We need to confirm it by incrementing the refcount
		 * and then check the lookup again.
		 *
		 * file_ref_get() gives us a full memory barrier. We
		 * only really need an 'acquire' one to protect the
		 * loads below, but we don't have that.
		 */
		if (unlikely(!file_ref_get(&file->f_ref)))
			continue;

		/*
		 * Such a race can take two forms:
		 *
		 *  (a) the file ref already went down to zero and the
		 *      file hasn't been reused yet or the file count
		 *      isn't zero but the file has already been reused.
		 *
		 *  (b) the file table entry has changed under us.
		 *       Note that we don't need to re-check the 'fdt->fd'
		 *       pointer having changed, because it always goes
		 *       hand-in-hand with 'fdt'.
		 *
		 * If so, we need to put our ref and try again.
		 */
		if (unlikely(file != fdt_fd_deref_raw(fdt, fd & nospec_mask)) ||
		    unlikely(rcu_dereference_raw(files->fdt) != fdt)) {
			fput(file);
			continue;
		}

		/*
		 * This isn't the file we're looking for or we're not
		 * allowed to get a reference to it.
		 */
		if (unlikely(file->f_mode & mask)) {
			fput(file);
			return NULL;
		}

		/*
		 * Ok, we have a ref to the file, and checked that it
		 * still exists.
		 */
		return file;
	}
}

static struct file *__safec_nullable __fget_files(struct files_struct *files, unsigned int fd,
				 fmode_t mask)
{
	struct file *__safec_nullable file;

	rcu_read_lock();
	file = __fget_files_rcu(files, fd, mask);
	rcu_read_unlock();

	return file;
}

__unsafe static inline struct file *__safec_nullable __fget(unsigned int fd, fmode_t mask)
{
	return __fget_files(current->files, fd, mask);
}

__unsafe struct file *fget(unsigned int fd)
{
#ifdef __SAFE_C__
	struct file *__safec_nullable file = __fget(fd, FMODE_PATH);

	return __unsafe_forge_single(struct file *, file);
#else
	return __fget(fd, FMODE_PATH);
#endif
}
EXPORT_SYMBOL(fget);

__unsafe struct file *fget_raw(unsigned int fd)
{
#ifdef __SAFE_C__
	struct file *__safec_nullable file = __fget(fd, 0);

	return __unsafe_forge_single(struct file *, file);
#else
	return __fget(fd, 0);
#endif
}
EXPORT_SYMBOL(fget_raw);

__unsafe struct file *fget_task(struct task_struct *task, unsigned int fd)
{
	struct file *__safec_nullable file = NULL;

	task_lock(task);
	if (task->files)
		file = __fget_files(task->files, fd, 0);
	task_unlock(task);

	return __unsafe_forge_single(struct file *, file);
}

__unsafe struct file *fget_task_next(struct task_struct *task, unsigned int *ret_fd)
{
	struct files_struct *files;
	unsigned int fd = *ret_fd;
	struct file *__safec_nullable file = NULL;

	task_lock(task);
	files = task->files;
	if (files) {
		rcu_read_lock();
		for (; fd < files_fdtable(files)->max_fds; fd++) {
			file = __fget_files_rcu(files, fd, 0);
			if (file)
				break;
		}
		rcu_read_unlock();
	}
	task_unlock(task);
	*ret_fd = fd;
	__unsafe { return __unsafe_forge_single(struct file *, file); }
}
EXPORT_SYMBOL(fget_task_next);

/*
 * Lightweight file lookup - no refcnt increment if fd table isn't shared.
 *
 * You can use this instead of fget if you satisfy all of the following
 * conditions:
 * 1) You must call fput_light before exiting the syscall and returning control
 *    to userspace (i.e. you cannot remember the returned struct file * after
 *    returning to userspace).
 * 2) You must not call filp_close on the returned struct file * in between
 *    calls to fget_light and fput_light.
 * 3) You must not clone the current task in between the calls to fget_light
 *    and fput_light.
 *
 * The fput_needed flag returned by fget_light should be passed to the
 * corresponding fput_light.
 *
 * (As an exception to rule 2, you can call filp_close between fget_light and
 * fput_light provided that you capture a real refcount with get_file before
 * the call to filp_close, and ensure that this real refcount is fput *after*
 * the fput_light call.)
 *
 * See also the documentation in rust/kernel/file.rs.
 */
__unsafe static inline struct fd __fget_light(unsigned int fd, fmode_t mask)
{
	struct files_struct *files = current->files;
	struct file *__safec_nullable file;

	/*
	 * If another thread is concurrently calling close_fd() followed
	 * by put_files_struct(), we must not observe the old table
	 * entry combined with the new refcount - otherwise we could
	 * return a file that is concurrently being freed.
	 *
	 * atomic_read_acquire() pairs with atomic_dec_and_test() in
	 * put_files_struct().
	 */
	if (likely(atomic_read_acquire(&files->count) == 1)) {
		file = files_lookup_fd_raw(files, fd);
		if (!file || unlikely(file->f_mode & mask))
			return EMPTY_FD;
		return BORROWED_FD(file);
	} else {
		file = __fget_files(files, fd, mask);
		if (!file)
			return EMPTY_FD;
		return CLONED_FD(file);
	}
}
struct fd fdget(unsigned int fd)
{
	return __fget_light(fd, FMODE_PATH);
}
EXPORT_SYMBOL(fdget);

struct fd fdget_raw(unsigned int fd)
{
	return __fget_light(fd, 0);
}
EXPORT_SYMBOL(fdget_raw);

/*
 * Try to avoid f_pos locking. We only need it if the
 * file is marked for FMODE_ATOMIC_POS, and it can be
 * accessed multiple ways.
 *
 * Always do it for directories, because pidfd_getfd()
 * can make a file accessible even if it otherwise would
 * not be, and for directories this is a correctness
 * issue, not a "POSIX requirement".
 */
__unsafe static inline bool file_needs_f_pos_lock(struct file *file)
{
	if (!(file->f_mode & FMODE_ATOMIC_POS))
		return false;
	if (__file_ref_read_raw(&file->f_ref) != FILE_REF_ONEREF)
		return true;
	if (file->f_op->iterate_shared)
		return true;
	return false;
}

__unsafe bool file_seek_cur_needs_f_lock(struct file *file)
{
	/*
	 * Files that go through f_pos_lock when they are shared, i.e.
	 * FMODE_ATOMIC_POS files and directories, don't need f_lock for a
	 * SEEK_CUR. Everything else does, since nothing else serializes
	 * the f_pos update.
	 *
	 * Note that we are not guaranteed to be called after fdget_pos() on
	 * this file obj, in which case the caller is expected to provide the
	 * appropriate locking.
	 */
	if ((file->f_mode & FMODE_ATOMIC_POS) || file->f_op->iterate_shared)
		return false;

	return true;
}

__unsafe struct fd fdget_pos(unsigned int fd)
{
	struct fd f = fdget(fd);
	struct file *file = fd_file(f);

	if (likely(file) && file_needs_f_pos_lock(file)) {
		f.word |= FDPUT_POS_UNLOCK;
		__unsafe { mutex_lock(&file->f_pos_lock); }
	}
	return f;
}

void __f_unlock_pos(struct file *f)
{
	__unsafe { mutex_unlock(&f->f_pos_lock); }
}

/*
 * We only lock f_pos if we have threads or if the file might be
 * shared with another process. In both cases we'll have an elevated
 * file count (done either by fdget() or by fork()).
 */

__unsafe void set_close_on_exec(unsigned int fd, int flag)
{
	struct files_struct *files = current->files;
	spin_lock(&files->file_lock);
	__set_close_on_exec(fd, files_fdtable(files), flag);
	spin_unlock(&files->file_lock);
}

__unsafe bool get_close_on_exec(unsigned int fd)
{
	bool res;
	rcu_read_lock();
	res = close_on_exec(fd, current->files);
	rcu_read_unlock();
	return res;
}

__unsafe static int do_dup2(struct files_struct *files,
	struct file *file, unsigned fd, unsigned flags)
__releases(&files->file_lock)
{
	struct file *tofree;
	struct fdtable *fdt;

	/*
	 * dup2() is expected to close the file installed in the target fd slot
	 * (if any). However, userspace hand-picking a fd may be racing against
	 * its own threads which happened to allocate it in open() et al but did
	 * not populate it yet.
	 *
	 * Broadly speaking we may be racing against the following:
	 * fd = get_unused_fd_flags();     // fd slot reserved, ->fd[fd] == NULL
	 * file = hard_work_goes_here();
	 * fd_install(fd, file);           // only now ->fd[fd] == file
	 *
	 * It is an invariant that a successfully allocated fd has a NULL entry
	 * in the array until the matching fd_install().
	 *
	 * If we fit the window, we have the fd to populate, yet no target file
	 * to close. Trying to ignore it and install our new file would violate
	 * the invariant and make fd_install() overwrite our file.
	 *
	 * Things can be done(tm) to handle this. However, the issue does not
	 * concern legitimate programs and we only need to make sure the kernel
	 * does not trip over it.
	 *
	 * The simplest way out is to return an error if we find ourselves here.
	 *
	 * POSIX is silent on the issue, we return -EBUSY.
	 */
	fdt = files_fdtable(files);
	__unsafe { fd = array_index_nospec(fd, fdt->max_fds); }
	tofree = fdt_fd_deref_raw(fdt, fd);
	if (!tofree && fd_is_open(fd, fdt))
		goto Ebusy;
	get_file(file);
	fdt_fd_assign(fdt, fd, file);
	__set_open_fd(fd, fdt, flags & O_CLOEXEC);
	spin_unlock(&files->file_lock);

	if (tofree)
		filp_close(tofree, files_owner(files));

	return fd;

Ebusy:
	spin_unlock(&files->file_lock);
	return -EBUSY;
}

__unsafe int replace_fd(unsigned fd, struct file *file, unsigned flags)
{
	int err;
	struct files_struct *files = current->files;

	if (!file)
		return close_fd(fd);

	if (fd >= rlimit(RLIMIT_NOFILE))
		return -EBADF;

	spin_lock(&files->file_lock);
	err = expand_files(files, fd);
	if (unlikely(err < 0))
		goto out_unlock;
	err = do_dup2(files, file, fd, flags);
	if (err < 0)
		return err;
	return 0;

out_unlock:
	spin_unlock(&files->file_lock);
	return err;
}

/**
 * receive_fd() - Install received file into file descriptor table
 * @file: struct file that was received from another process
 * @ufd: __user pointer to write new fd number to
 * @o_flags: the O_* flags to apply to the new fd entry
 *
 * Installs a received file into the file descriptor table, with appropriate
 * checks and count updates. Optionally writes the fd number to userspace, if
 * @ufd is non-NULL.
 *
 * This helper handles its own reference counting of the incoming
 * struct file.
 *
 * Returns newly install fd or -ve on error.
 */
__unsafe int receive_fd(struct file *file, int __user *ufd, unsigned int o_flags)
{
	int error;

	error = security_file_receive(file);
	if (error)
		return error;

	FD_PREPARE(fdf, o_flags, file);
	if (fdf->fd < 0)
		return fdf->fd;
	get_file(file);

	if (ufd) {
		error = put_user(fdf->fd, ufd);
		if (error)
			return error;
	}

	__receive_sock(fdf->file);
	return fd_publish(fdf);
}
EXPORT_SYMBOL_GPL(receive_fd);

int receive_fd_replace(int new_fd, struct file *file, unsigned int o_flags)
{
	int error;

	error = security_file_receive(file);
	if (error)
		return error;
	error = replace_fd(new_fd, file, o_flags);
	if (error)
		return error;
	__receive_sock(file);
	return new_fd;
}

__unsafe static int ksys_dup3(unsigned int oldfd, unsigned int newfd, int flags)
{
	int err = -EBADF;
	struct file *file;
	struct files_struct *files = current->files;

	if ((flags & ~O_CLOEXEC) != 0)
		return -EINVAL;

	if (unlikely(oldfd == newfd))
		return -EINVAL;

	if (newfd >= rlimit(RLIMIT_NOFILE))
		return -EBADF;

	spin_lock(&files->file_lock);
	err = expand_files(files, newfd);
	file = files_lookup_fd_locked(files, oldfd);
	if (unlikely(!file))
		goto Ebadf;
	if (unlikely(err < 0)) {
		if (err == -EMFILE)
			goto Ebadf;
		goto out_unlock;
	}
	return do_dup2(files, file, newfd, flags);

Ebadf:
	err = -EBADF;
out_unlock:
	spin_unlock(&files->file_lock);
	return err;
}

SYSCALL_DEFINE3(dup3, unsigned int, oldfd, unsigned int, newfd, int, flags)
{
	return ksys_dup3(oldfd, newfd, flags);
}

__unsafe static __always_inline long files_dup2_impl(unsigned int oldfd,
						     unsigned int newfd)
{
	if (unlikely(newfd == oldfd)) {
		struct files_struct *files = current->files;
		struct file *f;
		int retval = oldfd;

		rcu_read_lock();
		f = __fget_files_rcu(files, oldfd, 0);
		if (!f)
			retval = -EBADF;
		rcu_read_unlock();
		if (f)
			fput(f);
		return retval;
	}
	return ksys_dup3(oldfd, newfd, 0);
}

SYSCALL_DEFINE2(dup2, unsigned int, oldfd, unsigned int, newfd)
{
	return files_dup2_impl(oldfd, newfd);
}

__unsafe static __always_inline long files_dup_impl(unsigned int fildes)
{
	int ret = -EBADF;
	struct file *file = fget_raw(fildes);

	if (file) {
		ret = get_unused_fd_flags(0);
		if (ret >= 0)
			fd_install(ret, file);
		else
			fput(file);
	}
	return ret;
}

SYSCALL_DEFINE1(dup, unsigned int, fildes)
{
	return files_dup_impl(fildes);
}

__unsafe int f_dupfd(unsigned int from, struct file *file, unsigned flags)
{
	unsigned long nofile = rlimit(RLIMIT_NOFILE);
	int err;
	if (from >= nofile)
		return -EINVAL;
	err = alloc_fd(from, nofile, flags);
	if (err >= 0) {
		get_file(file);
		fd_install(err, file);
	}
	return err;
}

__unsafe int iterate_fd(struct files_struct *files, unsigned n,
		int (*f)(const void *, struct file *, unsigned),
		const void *p)
{
	struct fdtable *fdt;
	int res = 0;
	if (!files)
		return 0;
	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	for (; n < fdt->max_fds; n++) {
		struct file *file;
		file = fdt_fd_deref_check(files, fdt, n);
		if (!file)
			continue;
		res = f(p, file, n);
		if (res)
			break;
	}
	spin_unlock(&files->file_lock);
	return res;
}
EXPORT_SYMBOL(iterate_fd);

#ifdef CONFIG_FDTABLE_KUNIT_TEST
#include "tests/fdtable_kunit.c"
#endif

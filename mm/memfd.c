// SPDX-License-Identifier: GPL-2.0
/*
 * memfd_create system call and file sealing support
 *
 * Code was originally included in shmem.c, and broken out to facilitate
 * use by hugetlbfs as well as tmpfs.
 */

#include <linux/fs.h>
#include <linux/vfs.h>
#include <linux/pagemap.h>
#include <linux/file.h>
#include <linux/mm.h>
#include <linux/sched/signal.h>
#include <linux/khugepaged.h>
#include <linux/syscalls.h>
#include <linux/hugetlb.h>
#include <linux/shmem_fs.h>
#include <linux/memfd.h>
#include <linux/pid_namespace.h>
#include <uapi/linux/memfd.h>
#include "internal.h"
#include "swap.h"

/*
 * We need a tag: a new tag would expand every xa_node by 8 bytes,
 * so reuse a tag which we firmly believe is never set or cleared on tmpfs
 * or hugetlbfs because they are memory only filesystems.
 */
#define MEMFD_TAG_PINNED        PAGECACHE_TAG_TOWRITE
#define LAST_SCAN               4       /* about 150ms max */

static bool memfd_folio_has_extra_refs(struct folio *folio)
{
	/*
	 * Use the precise pincount where available to avoid racy refcount
	 * comparisons.
	 */
	if (folio_has_pincount(folio) && folio_maybe_dma_pinned(folio))
		return true;

	return folio_ref_count(folio) != folio_expected_ref_count(folio);
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct folio *
__memfd_entry_folio(void *entry)
{
	return __unsafe_forge_single(struct folio *, entry);
}

__unsafe static __always_inline struct address_space *__safec_nullable
__memfd_f_mapping(const struct file *file)
{
	return file->f_mapping;
}

__unsafe static __always_inline void
__memfd_xas_init(struct xa_state *xas, struct address_space *mapping)
{
	*xas = (struct xa_state) {
		.xa = &mapping->i_pages,
		.xa_index = 0,
		.xa_node = __unsafe_forge_single(struct xa_node *, XAS_RESTART),
	};
}

__unsafe static __always_inline struct inode *
__memfd_file_inode(const struct file *file)
{
	return file_inode(file);
}

__unsafe static __always_inline void __memfd_inode_lock(struct inode *inode)
{
	inode_lock(inode);
}

__unsafe static __always_inline int
__memfd_mapping_deny_writable(struct address_space *mapping)
{
	return mapping_deny_writable(mapping);
}

__unsafe static __always_inline void
__memfd_mapping_allow_writable(struct address_space *mapping)
{
	mapping_allow_writable(mapping);
}

__unsafe static __always_inline void __memfd_inode_unlock(struct inode *inode)
{
	inode_unlock(inode);
}

__unsafe static __always_inline void
__memfd_kfree_name(char *_Owned __bidi_indexable __safec_nullable p)
{
	kfree(p);
}

__unsafe static __always_inline unsigned int *__safec_nullable
__memfd_seals_ptr(struct file *file)
{
	if (shmem_file(file))
		return &SHMEM_I(file_inode(file))->seals;

#ifdef CONFIG_HUGETLBFS
	if (is_file_hugepages(file))
		return &HUGETLBFS_I(file_inode(file))->seals;
#endif

	return NULL;
}

__unsafe static __always_inline int __memfd_pidns_noexec_scope(void)
{
	return pidns_memfd_noexec_scope(task_active_pid_ns(current));
}

__unsafe static __always_inline void __memfd_warn_noexec(int sysctl)
{
	pr_err_ratelimited(
		"%s[%d]: memfd_create() requires MFD_NOEXEC_SEAL with vm.memfd_noexec=%d\n",
		current->comm, task_pid_nr(current), sysctl);
}

__unsafe static __always_inline void
__memfd_copy_prefix(void *dst, const void *src, size_t len)
{
	memcpy(__unsafe_forge_bidi_indexable(void *, dst, len),
	       __unsafe_forge_bidi_indexable(const void *, src, len), len);
}

__unsafe static __always_inline long
__memfd_strncpy_name(char *__bidi_indexable buf, size_t offset,
		     unsigned long uname_addr, long count)
{
	return strncpy_from_user(&buf[offset],
		__unsafe_forge_single(const char __user *, uname_addr), count);
}

__unsafe static __always_inline struct file *
__memfd_err_file(const char *anchor, int err)
{
	(void)anchor;
	return __unsafe_forge_single(struct file *, ERR_PTR(err));
}

__unsafe static __always_inline int
__memfd_init_security(struct inode *inode)
{
	return security_inode_init_security_anon(inode,
			&QSTR(MEMFD_ANON_NAME), 0);
}

__unsafe static __always_inline long
__memfd_fd_add_file(unsigned int fd_flags, char *name, unsigned int flags)
{
	const char *__null_terminated nt_name =
		__unsafe_forge_null_terminated(const char *, name);

	return FD_ADD(fd_flags, memfd_alloc_file(nt_name, flags));
}
#endif

static void memfd_tag_pins(struct xa_state *xas)
{
#ifdef __SAFE_C__
	void *__single entry;
#else
	struct folio *folio;
#endif
	int latency = 0;

	lru_add_drain();

	xas_lock_irq(xas);
#ifdef __SAFE_C__
	xas_for_each(xas, entry, ULONG_MAX) {
		if (!xa_is_value(entry)) {
			struct folio *__single folio;

			__unsafe { folio = __memfd_entry_folio(entry); }
			if (memfd_folio_has_extra_refs(folio))
				xas_set_mark(xas, MEMFD_TAG_PINNED);
		}
#else
	xas_for_each(xas, folio, ULONG_MAX) {
		if (!xa_is_value(folio) && memfd_folio_has_extra_refs(folio))
			xas_set_mark(xas, MEMFD_TAG_PINNED);
#endif

		if (++latency < XA_CHECK_SCHED)
			continue;
		latency = 0;

		xas_pause(xas);
		xas_unlock_irq(xas);
		cond_resched();
		xas_lock_irq(xas);
	}
	xas_unlock_irq(xas);
}

/*
 * This is a helper function used by memfd_pin_user_pages() in GUP (gup.c).
 * It is mainly called to allocate a folio in a memfd when the caller
 * (memfd_pin_folios()) cannot find a folio in the page cache at a given
 * index in the mapping.
 */
struct folio *memfd_alloc_folio(struct file *memfd, pgoff_t idx)
{
#ifdef CONFIG_HUGETLB_PAGE
	struct folio *folio;
	gfp_t gfp_mask;

	if (is_file_hugepages(memfd)) {
		/*
		 * The folio would most likely be accessed by a DMA driver,
		 * therefore, we have zone memory constraints where we can
		 * alloc from. Also, the folio will be pinned for an indefinite
		 * amount of time, so it is not expected to be migrated away.
		 */
		struct inode *inode = file_inode(memfd);
		struct hstate *h = hstate_file(memfd);
		int err = -ENOMEM;
		long nr_resv;
		u32 hash;

		gfp_mask = htlb_alloc_mask(h);
		gfp_mask &= ~(__GFP_HIGHMEM | __GFP_MOVABLE);
		idx >>= huge_page_order(h);

		/*
		 * Serialize hugepage allocation and instantiation to prevent
		 * races with concurrent allocations, as required by all other
		 * callers of hugetlb_add_to_page_cache().
		 */
		hash = hugetlb_fault_mutex_hash(memfd->f_mapping, idx);
		mutex_lock(&hugetlb_fault_mutex_table[hash]);

		nr_resv = hugetlb_reserve_pages(inode, idx, idx + 1, NULL, EMPTY_VMA_FLAGS);
		if (nr_resv < 0) {
			err = nr_resv;
			goto out_unlock;
		}

		folio = alloc_hugetlb_folio_reserve(h,
						    numa_node_id(),
						    NULL,
						    gfp_mask);
		if (folio) {
			/*
			 * Zero the folio to prevent information leaks to userspace.
			 * Use folio_zero_user() which is optimized for huge/gigantic
			 * pages. Pass 0 as addr_hint since this is not a faulting path
			 *  and we don't have a user virtual address yet.
			 */
			folio_zero_user(folio, 0);

			/*
			 * Mark the folio uptodate before adding to page cache,
			 * as required by filemap.c and other hugetlb paths.
			 */
			__folio_mark_uptodate(folio);

			err = hugetlb_add_to_page_cache(folio,
							memfd->f_mapping,
							idx);
			if (err) {
				folio_put(folio);
				goto err_unresv;
			}

			hugetlb_set_folio_subpool(folio, subpool_inode(inode));
			folio_unlock(folio);
			mutex_unlock(&hugetlb_fault_mutex_table[hash]);
			return folio;
		}
err_unresv:
		if (nr_resv > 0)
			hugetlb_unreserve_pages(inode, idx, idx + 1, 0);
out_unlock:
		mutex_unlock(&hugetlb_fault_mutex_table[hash]);
		return ERR_PTR(err);
	}
#endif
#ifdef __SAFE_C__
	__unsafe { return shmem_read_folio(__memfd_f_mapping(memfd), idx); }
#else
	return shmem_read_folio(memfd->f_mapping, idx);
#endif
}

/*
 * Setting SEAL_WRITE requires us to verify there's no pending writer. However,
 * via get_user_pages(), drivers might have some pending I/O without any active
 * user-space mappings (eg., direct-IO, AIO). Therefore, we look at all folios
 * and see whether it has an elevated ref-count. If so, we tag them and wait for
 * them to be dropped.
 * The caller must guarantee that no new user will acquire writable references
 * to those folios to avoid races.
 */
static int memfd_wait_for_pins(struct address_space *mapping)
{
#ifdef __SAFE_C__
	struct xa_state xas;
	void *__single entry;

	__unsafe { __memfd_xas_init(&xas, mapping); }
#else
	XA_STATE(xas, &mapping->i_pages, 0);
	struct folio *folio;
#endif
	int error, scan;

	memfd_tag_pins(&xas);

	error = 0;
	for (scan = 0; scan <= LAST_SCAN; scan++) {
		int latency = 0;

		if (!xas_marked(&xas, MEMFD_TAG_PINNED))
			break;

		if (!scan)
			lru_add_drain_all();
		else if (schedule_timeout_killable((HZ << scan) / 200))
			scan = LAST_SCAN;

		xas_set(&xas, 0);
		xas_lock_irq(&xas);
#ifdef __SAFE_C__
		xas_for_each_marked(&xas, entry, ULONG_MAX, MEMFD_TAG_PINNED) {
			bool clear = true;

			if (!xa_is_value(entry)) {
				struct folio *__single folio;

				__unsafe { folio = __memfd_entry_folio(entry); }
				if (memfd_folio_has_extra_refs(folio)) {
					if (scan == LAST_SCAN)
						error = -EBUSY;
					else
						clear = false;
				}
			}
#else
		xas_for_each_marked(&xas, folio, ULONG_MAX, MEMFD_TAG_PINNED) {
			bool clear = true;

			if (!xa_is_value(folio) &&
			    memfd_folio_has_extra_refs(folio)) {
				/*
				 * On the last scan, we clean up all those tags
				 * we inserted; but make a note that we still
				 * found folios pinned.
				 */
				if (scan == LAST_SCAN)
					error = -EBUSY;
				else
					clear = false;
			}
#endif
			if (clear)
				xas_clear_mark(&xas, MEMFD_TAG_PINNED);

			if (++latency < XA_CHECK_SCHED)
				continue;
			latency = 0;

			xas_pause(&xas);
			xas_unlock_irq(&xas);
			cond_resched();
			xas_lock_irq(&xas);
		}
		xas_unlock_irq(&xas);
	}

	return error;
}

static unsigned int *__safec_nullable memfd_file_seals_ptr(struct file *file)
{
#ifdef __SAFE_C__
	__unsafe { return __memfd_seals_ptr(file); }
#else
	if (shmem_file(file))
		return &SHMEM_I(file_inode(file))->seals;

#ifdef CONFIG_HUGETLBFS
	if (is_file_hugepages(file))
		return &HUGETLBFS_I(file_inode(file))->seals;
#endif

	return NULL;
#endif
}

#define F_ALL_SEALS (F_SEAL_SEAL | \
		     F_SEAL_EXEC | \
		     F_SEAL_SHRINK | \
		     F_SEAL_GROW | \
		     F_SEAL_WRITE | \
		     F_SEAL_FUTURE_WRITE)

int memfd_add_seals(struct file *file, unsigned int seals)
{
#ifdef __SAFE_C__
	struct inode *inode;

	__unsafe { inode = __memfd_file_inode(file); }
#else
	struct inode *inode = file_inode(file);
#endif
	unsigned int *file_seals;
	int error;

	/*
	 * SEALING
	 * Sealing allows multiple parties to share a tmpfs or hugetlbfs file
	 * but restrict access to a specific subset of file operations. Seals
	 * can only be added, but never removed. This way, mutually untrusted
	 * parties can share common memory regions with a well-defined policy.
	 * A malicious peer can thus never perform unwanted operations on a
	 * shared object.
	 *
	 * Seals are only supported on special tmpfs or hugetlbfs files and
	 * always affect the whole underlying inode. Once a seal is set, it
	 * may prevent some kinds of access to the file. Currently, the
	 * following seals are defined:
	 *   SEAL_SEAL: Prevent further seals from being set on this file
	 *   SEAL_SHRINK: Prevent the file from shrinking
	 *   SEAL_GROW: Prevent the file from growing
	 *   SEAL_WRITE: Prevent write access to the file
	 *   SEAL_EXEC: Prevent modification of the exec bits in the file mode
	 *
	 * As we don't require any trust relationship between two parties, we
	 * must prevent seals from being removed. Therefore, sealing a file
	 * only adds a given set of seals to the file, it never touches
	 * existing seals. Furthermore, the "setting seals"-operation can be
	 * sealed itself, which basically prevents any further seal from being
	 * added.
	 *
	 * Semantics of sealing are only defined on volatile files. Only
	 * anonymous tmpfs and hugetlbfs files support sealing. More
	 * importantly, seals are never written to disk. Therefore, there's
	 * no plan to support it on other file types.
	 */

	if (!(file->f_mode & FMODE_WRITE))
		return -EPERM;
	if (seals & ~(unsigned int)F_ALL_SEALS)
		return -EINVAL;

#ifdef __SAFE_C__
	__unsafe { __memfd_inode_lock(inode); }
#else
	inode_lock(inode);
#endif

	umode_t mode = inode->i_mode;

	file_seals = memfd_file_seals_ptr(file);
	if (!file_seals) {
		error = -EINVAL;
		goto unlock;
	}

	if (*file_seals & F_SEAL_SEAL) {
		error = -EPERM;
		goto unlock;
	}

	/*
	 * SEAL_EXEC implies SEAL_WRITE, making W^X from the start.
	 */
	if (seals & F_SEAL_EXEC && mode & 0111)
		seals |= F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE|F_SEAL_FUTURE_WRITE;

	if ((seals & F_SEAL_WRITE) && !(*file_seals & F_SEAL_WRITE)) {
#ifdef __SAFE_C__
		struct address_space *mapping;

		__unsafe { mapping = __memfd_f_mapping(file); }
		if (!mapping) {
			error = -EINVAL;
			goto unlock;
		}
		__unsafe { error = __memfd_mapping_deny_writable(mapping); }
		if (error)
			goto unlock;

		error = memfd_wait_for_pins(mapping);
		if (error) {
			__unsafe { __memfd_mapping_allow_writable(mapping); }
			goto unlock;
		}
#else
		error = mapping_deny_writable(file->f_mapping);
		if (error)
			goto unlock;

		error = memfd_wait_for_pins(file->f_mapping);
		if (error) {
			mapping_allow_writable(file->f_mapping);
			goto unlock;
		}
#endif
	}

	file_seals = memfd_file_seals_ptr(file);
	if (!file_seals) {
		error = -EINVAL;
		goto unlock;
	}
	*file_seals |= seals;
	error = 0;

unlock:
#ifdef __SAFE_C__
	__unsafe { __memfd_inode_unlock(__memfd_file_inode(file)); }
#else
	inode_unlock(inode);
#endif
	return error;
}

int memfd_get_seals(struct file *file)
{
	unsigned int *seals = memfd_file_seals_ptr(file);

	return seals ? *seals : -EINVAL;
}

long memfd_fcntl(struct file *file, unsigned int cmd, unsigned int arg)
{
	long error;

	switch (cmd) {
	case F_ADD_SEALS:
		error = memfd_add_seals(file, arg);
		break;
	case F_GET_SEALS:
		error = memfd_get_seals(file);
		break;
	default:
		error = -EINVAL;
		break;
	}

	return error;
}

#define MFD_NAME_PREFIX "memfd:"
#define MFD_NAME_PREFIX_LEN (sizeof(MFD_NAME_PREFIX) - 1)
#define MFD_NAME_MAX_LEN (NAME_MAX - MFD_NAME_PREFIX_LEN)

#define MFD_ALL_FLAGS (MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_HUGETLB | MFD_NOEXEC_SEAL | MFD_EXEC)

static int check_sysctl_memfd_noexec(unsigned int *flags)
{
#ifdef CONFIG_SYSCTL
#ifdef __SAFE_C__
	int sysctl;

	__unsafe { sysctl = __memfd_pidns_noexec_scope(); }
#else
	struct pid_namespace *ns = task_active_pid_ns(current);
	int sysctl = pidns_memfd_noexec_scope(ns);
#endif

	if (!(*flags & (MFD_EXEC | MFD_NOEXEC_SEAL))) {
		if (sysctl >= MEMFD_NOEXEC_SCOPE_NOEXEC_SEAL)
			*flags |= MFD_NOEXEC_SEAL;
		else
			*flags |= MFD_EXEC;
	}

	if (!(*flags & MFD_NOEXEC_SEAL) && sysctl >= MEMFD_NOEXEC_SCOPE_NOEXEC_ENFORCED) {
#ifdef __SAFE_C__
		__unsafe { __memfd_warn_noexec(sysctl); }
#else
		pr_err_ratelimited(
			"%s[%d]: memfd_create() requires MFD_NOEXEC_SEAL with vm.memfd_noexec=%d\n",
			current->comm, task_pid_nr(current), sysctl);
#endif
		return -EACCES;
	}
#endif
	return 0;
}

static inline bool is_write_sealed(unsigned int seals)
{
	return seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE);
}

static int check_write_seal(vma_flags_t *vma_flags_ptr)
{
	/* If a private mapping then writability is irrelevant. */
	if (!vma_flags_test(vma_flags_ptr, VMA_SHARED_BIT))
		return 0;

	/*
	 * New PROT_WRITE and MAP_SHARED mmaps are not allowed when
	 * write seals are active.
	 */
	if (vma_flags_test(vma_flags_ptr, VMA_WRITE_BIT))
		return -EPERM;

	/*
	 * This is a read-only mapping, disallow mprotect() from making a
	 * write-sealed mapping writable in future.
	 */
	vma_flags_clear(vma_flags_ptr, VMA_MAYWRITE_BIT);

	return 0;
}

int memfd_check_seals_mmap(struct file *file, vma_flags_t *vma_flags_ptr)
{
	int err = 0;
	unsigned int *seals_ptr = memfd_file_seals_ptr(file);
	unsigned int seals = seals_ptr ? *seals_ptr : 0;

	if (is_write_sealed(seals))
		err = check_write_seal(vma_flags_ptr);

	return err;
}

static int sanitize_flags(unsigned int *flags_ptr)
{
	unsigned int flags = *flags_ptr;

	if (!(flags & MFD_HUGETLB)) {
		if (flags & ~MFD_ALL_FLAGS)
			return -EINVAL;
	} else {
		/* Allow huge page size encoding in flags. */
		if (flags & ~(MFD_ALL_FLAGS |
				(MFD_HUGE_MASK << MFD_HUGE_SHIFT)))
			return -EINVAL;
	}

	/* Invalid if both EXEC and NOEXEC_SEAL are set.*/
	if ((flags & MFD_EXEC) && (flags & MFD_NOEXEC_SEAL))
		return -EINVAL;

	return check_sysctl_memfd_noexec(flags_ptr);
}

#ifdef __SAFE_C__
static char *_Owned __bidi_indexable __safec_nullable
alloc_name_safec(unsigned long uname_addr, int *errp)
{
	int error;
	char *_Owned __bidi_indexable __safec_nullable name;
	long len;

	name = kmalloc(NAME_MAX + 1, GFP_KERNEL);
	if (!name) {
		*errp = -ENOMEM;
		return NULL;
	}

	__unsafe { __memfd_copy_prefix(name, MFD_NAME_PREFIX, MFD_NAME_PREFIX_LEN); }
	/* returned length does not include terminating zero */
	__unsafe {
		len = __memfd_strncpy_name(name, MFD_NAME_PREFIX_LEN,
					   uname_addr, MFD_NAME_MAX_LEN + 1);
	}
	if (len < 0) {
		error = -EFAULT;
		goto err_name;
	} else if (len > MFD_NAME_MAX_LEN) {
		error = -EINVAL;
		goto err_name;
	}

	*errp = 0;
	return name;

err_name:
	__unsafe { __memfd_kfree_name(name); }
	*errp = error;
	return NULL;
}
#else
static char *alloc_name(const char __user *uname)
{
	int error;
	char *__bidi_indexable name;
	long len;

	name = kmalloc(NAME_MAX + 1, GFP_KERNEL);
	if (!name) {
		__unsafe { return __unsafe_forge_single(char *, ERR_PTR(-ENOMEM)); }
	}

	memcpy(name, MFD_NAME_PREFIX, MFD_NAME_PREFIX_LEN);
	/* returned length does not include terminating zero */
	len = strncpy_from_user(&name[MFD_NAME_PREFIX_LEN], uname, MFD_NAME_MAX_LEN + 1);
	if (len < 0) {
		error = -EFAULT;
		goto err_name;
	} else if (len > MFD_NAME_MAX_LEN) {
		error = -EINVAL;
		goto err_name;
	}

	__unsafe { return __unsafe_forge_single(char *, name); }

err_name:
	kfree(name);
	__unsafe { return __unsafe_forge_single(char *, ERR_PTR(error)); }
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline int
__memfd_init_file_security(struct file *file)
{
	return __memfd_init_security(__memfd_file_inode(file));
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline struct file *
__memfd_alloc_and_init(const char *name, unsigned int flags)
{
	struct file *file;
	struct inode *inode;
	unsigned int *file_seals;
	int err;

	if (flags & MFD_HUGETLB) {
		file = hugetlb_file_setup(name, 0, mk_vma_flags(VMA_NORESERVE_BIT),
					HUGETLB_ANONHUGE_INODE,
					(flags >> MFD_HUGE_SHIFT) &
					MFD_HUGE_MASK);
	} else {
		file = shmem_file_setup(name, 0, mk_vma_flags(VMA_NORESERVE_BIT));
	}
	if (IS_ERR(file))
		return file;
	err = __memfd_init_security(__memfd_file_inode(file));
	if (err) {
		fput(file);
		return __unsafe_forge_single(struct file *, ERR_PTR(err));
	}

	file->f_mode |= FMODE_LSEEK | FMODE_PREAD | FMODE_PWRITE;
	file->f_mode |= FMODE_ATOMIC_POS;
	file->f_flags |= O_LARGEFILE;

	if (flags & MFD_NOEXEC_SEAL) {
		inode = __memfd_file_inode(file);
		inode->i_mode &= ~0111;
		file_seals = memfd_file_seals_ptr(file);
		if (file_seals) {
			*file_seals &= ~F_SEAL_SEAL;
			*file_seals |= F_SEAL_EXEC;
		}
	} else if (flags & MFD_ALLOW_SEALING) {
		file_seals = memfd_file_seals_ptr(file);
		if (file_seals)
			*file_seals &= ~F_SEAL_SEAL;
	}

	return file;
}
#endif

struct file *memfd_alloc_file(const char *name, unsigned int flags)
{
#ifdef __SAFE_C__
	return __memfd_alloc_and_init(name, flags);
#else
	unsigned int *file_seals;
	struct file *__single file;
	struct inode *inode;
	int err = 0;

	if (flags & MFD_HUGETLB) {
		file = hugetlb_file_setup(name, 0, mk_vma_flags(VMA_NORESERVE_BIT),
					HUGETLB_ANONHUGE_INODE,
					(flags >> MFD_HUGE_SHIFT) &
					MFD_HUGE_MASK);
	} else {
		file = shmem_file_setup(name, 0, mk_vma_flags(VMA_NORESERVE_BIT));
	}
	if (IS_ERR(file))
		return file;
	inode = file_inode(file);
	err = security_inode_init_security_anon(inode,
			&QSTR(MEMFD_ANON_NAME), NULL);
	if (err) {
		fput(file);
		return ERR_PTR(err);
	}

	file->f_mode |= FMODE_LSEEK | FMODE_PREAD | FMODE_PWRITE;
	/* a regular file like any other: POSIX.1-2008/SUSv4 Section XSI 2.9.7 */
	file->f_mode |= FMODE_ATOMIC_POS;
	file->f_flags |= O_LARGEFILE;

	if (flags & MFD_NOEXEC_SEAL) {
		inode->i_mode &= ~0111;
		file_seals = memfd_file_seals_ptr(file);
		if (file_seals) {
			*file_seals &= ~F_SEAL_SEAL;
			*file_seals |= F_SEAL_EXEC;
		}
	} else if (flags & MFD_ALLOW_SEALING) {
		/* MFD_EXEC and MFD_ALLOW_SEALING are set */
		file_seals = memfd_file_seals_ptr(file);
		if (file_seals)
			*file_seals &= ~F_SEAL_SEAL;
	}

	return file;
#endif
}

#ifdef __SAFE_C__
SYSCALL_DEFINE2(memfd_create,
		unsigned long, uname_addr,
		unsigned int, flags)
#else
SYSCALL_DEFINE2(memfd_create,
		const char __user *, uname,
		unsigned int, flags)
#endif
{
#ifdef __SAFE_C__
	char *_Owned __bidi_indexable __safec_nullable name;
	unsigned int fd_flags;
	int error;
	long ret;

	error = sanitize_flags(&flags);
	if (error < 0)
		return error;

	name = alloc_name_safec(uname_addr, &error);
	if (!name)
		return error;

	fd_flags = (flags & MFD_CLOEXEC) ? O_CLOEXEC : 0;
	__unsafe { ret = __memfd_fd_add_file(fd_flags, name, flags); }
	__unsafe { __memfd_kfree_name(name); }
	return ret;
#else
	char *name __free(kfree) = NULL;
	unsigned int fd_flags;
	int error;

	error = sanitize_flags(&flags);
	if (error < 0)
		return error;

	name = alloc_name(uname);
	if (IS_ERR(name))
		return PTR_ERR(name);

	fd_flags = (flags & MFD_CLOEXEC) ? O_CLOEXEC : 0;
	return FD_ADD(fd_flags, memfd_alloc_file(name, flags));
#endif
}

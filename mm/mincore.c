// SPDX-License-Identifier: GPL-2.0
/*
 *	linux/mm/mincore.c
 *
 * Copyright (C) 1994-2006  Linus Torvalds
 */

/*
 * The mincore() system call.
 */
#include <linux/pagemap.h>
#include <linux/gfp.h>
#include <linux/pagewalk.h>
#include <linux/mman.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/swap.h>
#include <linux/leafops.h>
#include <linux/shmem_fs.h>
#include <linux/hugetlb.h>
#include <linux/pgtable.h>

#include <linux/uaccess.h>
#include "swap.h"
#include "internal.h"

#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
__unsafe static __always_inline void __mincore_bug(void)
{
	BUG();
}

static __always_inline swp_entry_t
__mincore_radix_to_swp(void *entry)
{
	__unsafe { return radix_to_swp_entry(entry); }
}

__unsafe static __always_inline struct folio *
__mincore_entry_folio(void *entry)
{
	return __unsafe_forge_single(struct folio *, entry);
}

__unsafe static __always_inline struct address_space *__safec_nullable
__mincore_vma_mapping(const struct vm_area_struct *vma)
{
	return vma->vm_file->f_mapping;
}

__unsafe static __always_inline unsigned char *__bidi_indexable
__mincore_uchar_span(void *p, unsigned long nr)
{
	return __unsafe_forge_bidi_indexable(unsigned char *, p, nr);
}

__unsafe static __always_inline pte_t *__bidi_indexable
__mincore_pte_span(pte_t *p, unsigned long nr)
{
	return __unsafe_forge_bidi_indexable(pte_t *, p,
		(size_t)(nr > 0 ? nr : 1) * sizeof(pte_t));
}

struct __mincore_ptl_box {
	spinlock_t *_Unchecked __safec_nullable ptl;
};

__unsafe static __always_inline pte_t *__safec_nullable
__mincore_pte_map_lock(const struct mm_walk *walk, pmd_t *pmd,
		       unsigned long addr, struct __mincore_ptl_box *box)
{
	spinlock_t *__single ptl = NULL;
	pte_t *__single __safec_nullable ptep =
		pte_offset_map_lock(walk->mm, pmd, addr, &ptl);

	box->ptl = ptl;
	return ptep;
}

static __always_inline void
__mincore_pte_unmap_unlock(pte_t *ptep, struct __mincore_ptl_box *box)
{
	__unsafe {
		if (box->ptl)
			pte_unmap_unlock(ptep, box->ptl);
	}
}

static __always_inline struct vm_area_struct *
__mincore_walk_vma(const struct mm_walk *walk)
{
	__unsafe { return walk->vma; }
}

__unsafe static __always_inline void
__mincore_adv_private(struct mm_walk *walk, unsigned long nr)
{
	walk->private = __unsafe_forge_single(void *,
		(unsigned long)walk->private + nr);
}

__unsafe static __always_inline unsigned char *
__mincore_walk_vec(const struct mm_walk *walk)
{
	return __unsafe_forge_single(unsigned char *, walk->private);
}

__unsafe static __always_inline bool
__mincore_can_do_file(const struct vm_area_struct *vma)
{
	return file_owner_or_capable(vma->vm_file) ||
	       file_permission(vma->vm_file, MAY_WRITE) == 0;
}

static __always_inline void
__mincore_fill_present(unsigned char *__bidi_indexable vec, int step)
{
	int i;

	__unsafe {
		for (i = 0; i < step; i++)
			vec[i] = 1;
	}
}

static __always_inline void
__mincore_store_byte(unsigned char *vec, unsigned char val)
{
	__unsafe { *vec = val; }
}

__unsafe static __always_inline void
__mincore_kfree_owned(void *_Owned __bidi_indexable __safec_nullable p)
{
	kfree(p);
}

__unsafe static __always_inline bool
__mincore_access_ok(unsigned long addr, unsigned long len)
{
	return access_ok(__unsafe_forge_single(const void __user *, addr), len);
}

__unsafe static __always_inline unsigned long
__mincore_copy_to_user(unsigned long dst, const void *src, unsigned long len)
{
	return copy_to_user(__unsafe_forge_single(unsigned char __user *, dst),
			    src, len);
}
#pragma clang diagnostic pop
#endif

static int mincore_hugetlb(pte_t *pte, unsigned long hmask, unsigned long addr,
			unsigned long end, struct mm_walk *walk)
{
#ifdef CONFIG_HUGETLB_PAGE
	const unsigned long nr = (end - addr) >> PAGE_SHIFT;
	unsigned char resident;
	spinlock_t *ptl;
	pte_t ptep;

	ptl = huge_pte_lock(hstate_vma(walk->vma), walk->mm, pte);
	ptep = huge_ptep_get(walk->mm, addr, pte);
	resident = !huge_pte_none(ptep) && !pte_is_marker(ptep);
	memset(walk->private, resident, nr);
	walk->private += nr;
	spin_unlock(ptl);
#else
#ifdef __SAFE_C__
	__unsafe { __mincore_bug(); }
#else
	BUG();
#endif
#endif
	return 0;
}

__unsafe static __always_inline struct swap_info_struct *_Static __safec_nullable
__mincore_get_swap_device(softleaf_t entry)
{
#ifdef CONFIG_SWAP
	return __unsafe_forge_single(struct swap_info_struct *,
				     get_swap_device(entry));
#else
	(void)entry;
	return NULL;
#endif
}

__unsafe static __always_inline void
__mincore_put_swap_device(struct swap_info_struct *si)
{
#ifdef CONFIG_SWAP
	put_swap_device(si);
#else
	(void)si;
#endif
}

__unsafe static __always_inline struct folio *_Static __safec_nullable
__mincore_swap_cache_get_folio(softleaf_t entry)
{
#ifdef CONFIG_SWAP
	return __unsafe_forge_single(struct folio *,
				     swap_cache_get_folio(entry));
#else
	(void)entry;
	return NULL;
#endif
}

static unsigned char mincore_swap(swp_entry_t entry, bool shmem)
{
	struct swap_info_struct *si = NULL;
	struct folio *folio = NULL;
	unsigned char present = 0;

	/*
	 * Shmem mapping may contain swapin error entries, which are
	 * absent. Page table may contain migration or hwpoison
	 * entries which are always uptodate.
	 */
	if (!softleaf_is_swap(entry))
		return !shmem;

	if (!IS_ENABLED(CONFIG_SWAP)) {
		WARN_ON(1);
		return 0;
	}

	/*
	 * Shmem mapping lookup is lockless, so we need to grab the swap
	 * device. mincore page table walk locks the PTL, and the swap
	 * device is stable, avoid touching the si for better performance.
	 */
	if (shmem) {
		si = __mincore_get_swap_device(entry);
		if (IS_ERR_OR_NULL(si))
			return 0;
	}
	folio = __mincore_swap_cache_get_folio(entry);
	if (shmem && si)
		__mincore_put_swap_device(si);
	if (folio) {
		present = folio_test_uptodate(folio);
		folio_put(folio);
	}

	return present;
}

/*
 * Later we can get more picky about what "in core" means precisely.
 * For now, simply check to see if the page is in the page cache,
 * and is up to date; i.e. that no page-in operation would be required
 * at this time if an application were to map and access this page.
 */
static unsigned char mincore_page(struct address_space *mapping, pgoff_t index)
{
	unsigned char present;
	struct folio *__single folio;
	void *__single entry;

	/*
	 * When tmpfs swaps out a page from a file, any process mapping that
	 * file will not get a swp_entry_t in its pte, but rather it is like
	 * any other file mapping (ie. marked !present and faulted in with
	 * tmpfs's .fault). So swapped out tmpfs mappings are tested here.
	 */
	entry = filemap_get_entry(mapping, index);
	if (!entry)
		return 0;

#ifdef __SAFE_C__
	if (xa_is_value(entry)) {
		if (!shmem_mapping(mapping))
			return 0;
		__unsafe { return mincore_swap(__mincore_radix_to_swp(entry), true); }
	}
	__unsafe { folio = __mincore_entry_folio(entry); }
#else
	folio = entry;
	if (xa_is_value(folio)) {
		if (!shmem_mapping(mapping))
			return 0;
		return mincore_swap(radix_to_swp_entry(folio), true);
	}
#endif
	present = folio_test_uptodate(folio);
	folio_put(folio);

	return present;
}

#ifdef __SAFE_C__
__unsafe static __always_inline unsigned char
__mincore_vma_page(const struct vm_area_struct *vma, pgoff_t pgoff)
{
	struct address_space *mapping = __mincore_vma_mapping(vma);

	return mapping ? mincore_page(mapping, pgoff) : 0;
}
#endif

static int __mincore_unmapped_range(unsigned long addr, unsigned long end,
				const struct vm_area_struct *vma, unsigned char *vec)
{
	unsigned long nr = (end - addr) >> PAGE_SHIFT;
#ifdef __SAFE_C__
	unsigned char *__bidi_indexable v;
	__unsafe { v = __mincore_uchar_span(vec, nr); }
#else
	unsigned char *v = vec;
#endif
	int i;

	if (vma->vm_file) {
		pgoff_t pgoff;

		pgoff = linear_page_index(vma, addr);
		for (i = 0; i < nr; i++, pgoff++)
#ifdef __SAFE_C__
			v[i] = __mincore_vma_page(vma, pgoff);
#else
			v[i] = mincore_page(vma->vm_file->f_mapping, pgoff);
#endif
	} else {
		for (i = 0; i < nr; i++)
			v[i] = 0;
	}
	return nr;
}

static int mincore_unmapped_range(unsigned long addr, unsigned long end,
				   __always_unused int depth,
				   struct mm_walk *walk)
{
#ifdef __SAFE_C__
	struct vm_area_struct *vma;
	unsigned char *vec;
	unsigned long nr;

	__unsafe {
		vma = __mincore_walk_vma(walk);
		vec = __mincore_walk_vec(walk);
	}
	nr = __mincore_unmapped_range(addr, end, vma, vec);
	__unsafe { __mincore_adv_private(walk, nr); }
#else
	unsigned long nr = __mincore_unmapped_range(addr, end, walk->vma,
						    walk->private);
	walk->private += nr;
#endif
	return 0;
}

static int mincore_pud_entry(pud_t *pudp, unsigned long addr, unsigned long end,
		struct mm_walk *walk)
{
	if (pud_is_huge(pudp_get(pudp))) {
		const unsigned long nr = (end - addr) >> PAGE_SHIFT;
#ifdef __SAFE_C__
		unsigned char *__bidi_indexable vec;

		__unsafe { vec = __mincore_uchar_span(walk->private, nr); }
#else
		unsigned char *vec = walk->private;
#endif

		memset(vec, 1, nr);
#ifdef __SAFE_C__
		__unsafe { __mincore_adv_private(walk, nr); }
#else
		walk->private += nr;
#endif
		walk->action = ACTION_CONTINUE;
	}

	return 0;
}

static int mincore_pte_range(pmd_t *pmd, unsigned long addr, unsigned long end,
			struct mm_walk *walk)
{
#ifdef __SAFE_C__
	spinlock_t *__single __safec_nullable ptl = 0;
	struct __mincore_ptl_box ptl_box = { 0 };
	pte_t *__bidi_indexable ptep;
	unsigned char *__bidi_indexable vec;
	struct vm_area_struct *vma;
#else
	spinlock_t *ptl;
	pte_t *ptep;
	unsigned char *vec = walk->private;
	struct vm_area_struct *vma = walk->vma;
	int i;
#endif
	int nr = (end - addr) >> PAGE_SHIFT;
	int step;

#ifdef __SAFE_C__
	__unsafe {
		vma = __mincore_walk_vma(walk);
		vec = __mincore_uchar_span(walk->private, nr);
	}
#endif

	ptl = pmd_trans_huge_lock(pmd, vma);
	if (ptl) {
		memset(vec, 1, nr);
		spin_unlock(ptl);
		goto out;
	}

#ifdef __SAFE_C__
	__unsafe { ptep = __mincore_pte_map_lock(walk, pmd, addr, &ptl_box); }
#else
	ptep = pte_offset_map_lock(walk->mm, pmd, addr, &ptl);
#endif
	if (!ptep) {
		walk->action = ACTION_AGAIN;
		return 0;
	}
#ifdef __SAFE_C__
	__unsafe { ptep = __mincore_pte_span(ptep, nr); }
#endif
	for (; addr != end; ptep += step, addr += step * PAGE_SIZE) {
		pte_t pte = ptep_get(ptep);

		step = 1;
		/* We need to do cache lookup too for markers */
		if (pte_none(pte) || pte_is_marker(pte))
			__mincore_unmapped_range(addr, addr + PAGE_SIZE,
						 vma, vec);
		else if (pte_present(pte)) {
			unsigned int batch = pte_batch_hint(ptep, pte);

			if (batch > 1) {
				unsigned int max_nr = (end - addr) >> PAGE_SHIFT;

				step = min_t(unsigned int, batch, max_nr);
			}

#ifdef __SAFE_C__
			__unsafe { __mincore_fill_present(vec, step); }
		} else { /* pte is a swap entry */
			const softleaf_t entry = softleaf_from_pte(pte);

			__unsafe { __mincore_store_byte(vec, mincore_swap(entry, false)); }
		}
#else
			for (i = 0; i < step; i++)
				vec[i] = 1;
		} else { /* pte is a swap entry */
			const softleaf_t entry = softleaf_from_pte(pte);

			*vec = mincore_swap(entry, false);
		}
#endif
		vec += step;
	}
#ifdef __SAFE_C__
	__unsafe { __mincore_pte_unmap_unlock(ptep - 1, &ptl_box); }
#else
	pte_unmap_unlock(ptep - 1, ptl);
#endif
out:
#ifdef __SAFE_C__
	__unsafe { __mincore_adv_private(walk, nr); }
#else
	walk->private += nr;
#endif
	cond_resched();
	return 0;
}

static inline bool can_do_mincore(struct vm_area_struct *vma)
{
	if (vma_is_anonymous(vma))
		return true;
	if (!vma->vm_file)
		return false;
	/*
	 * Reveal pagecache information only for non-anonymous mappings that
	 * correspond to the files the calling process could (if tried) open
	 * for writing; otherwise we'd be including shared non-exclusive
	 * mappings, which opens a side channel.
	 */
#ifdef __SAFE_C__
	__unsafe { return __mincore_can_do_file(vma); }
#else
	return file_owner_or_capable(vma->vm_file) ||
	       file_permission(vma->vm_file, MAY_WRITE) == 0;
#endif
}

static const struct mm_walk_ops mincore_walk_ops = {
	.pud_entry		= mincore_pud_entry,
	.pmd_entry		= mincore_pte_range,
	.pte_hole		= mincore_unmapped_range,
	.hugetlb_entry		= mincore_hugetlb,
	.walk_lock		= PGWALK_VMA_RDLOCK_VERIFY,
};

/*
 * Do a chunk of "sys_mincore()". We've already checked
 * all the arguments, we hold the VMA read lock: we should
 * just return the amount of info we're asked for.
 */
static long do_mincore(struct vm_area_struct *vma, unsigned long addr,
		unsigned long pages, void *vec)
{
	unsigned long end = min(vma->vm_end, addr + (pages << PAGE_SHIFT));
	int err;

	vma_assert_locked(vma);

	if (!can_do_mincore(vma)) {
		unsigned long pages = DIV_ROUND_UP(end - addr, PAGE_SIZE);
#ifdef __SAFE_C__
		unsigned char *__bidi_indexable v;
		__unsafe { v = __mincore_uchar_span(vec, pages); }
		memset(v, 1, pages);
#else
		memset(vec, 1, pages);
#endif
		return pages;
	}

	err = walk_page_range_vma(vma, addr, end, &mincore_walk_ops, vec);
	if (err < 0)
		return err;
	return (end - addr) >> PAGE_SHIFT;
}

#ifdef __SAFE_C__
static long __mincore_mm(struct mm_struct *mm, unsigned long start,
			 unsigned long pages, unsigned long vec_addr,
			 void *tmp)
{
	long retval = 0;

	while (pages) {
		struct vm_area_struct *vma;

		vma = vma_start_read_unlocked(mm, start);
		if (!vma) {
			retval = -ENOMEM;
			break;
		}

		/*
		 * Do at most PAGE_SIZE entries per iteration, due to
		 * the temporary buffer size.
		 */
		retval = do_mincore(vma, start, min(pages, PAGE_SIZE), tmp);
		vma_end_read(vma);

		if (retval <= 0)
			break;
		{
			unsigned long copied;

			__unsafe { copied = __mincore_copy_to_user(vec_addr, tmp, retval); }
			if (copied) {
				retval = -EFAULT;
				break;
			}
			vec_addr += retval;
		}
		pages -= retval;
		start += retval << PAGE_SHIFT;
		retval = 0;
	}
	return retval;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
__unsafe static __always_inline long
__mincore_enter(unsigned long start, unsigned long pages,
		unsigned long vec_addr, void *tmp)
{
	return __mincore_mm(__safec_current_mm(), start, pages, vec_addr, tmp);
}
#pragma clang diagnostic pop
#endif

/*
 * The mincore(2) system call.
 *
 * mincore() returns the memory residency status of the pages in the
 * current process's address space specified by [addr, addr + len).
 * The status is returned in a vector of bytes.  The least significant
 * bit of each byte is 1 if the referenced page is in memory, otherwise
 * it is zero.
 *
 * Because the status of a page can change after mincore() checks it
 * but before it returns to the application, the returned vector may
 * contain stale information.  Only locked pages are guaranteed to
 * remain in memory.
 *
 * return values:
 *  zero    - success
 *  -EFAULT - vec points to an illegal address
 *  -EINVAL - addr is not a multiple of PAGE_SIZE
 *  -ENOMEM - Addresses in the range [addr, addr + len] are
 *		invalid for the address space of this process, or
 *		specify one or more pages which are not currently
 *		mapped
 *  -EAGAIN - A kernel resource was temporarily unavailable.
 */
#ifdef __SAFE_C__
SYSCALL_DEFINE3(mincore, unsigned long, start, size_t, len,
		unsigned long, vec_addr)
#else
SYSCALL_DEFINE3(mincore, unsigned long, start, size_t, len,
		unsigned char __user *, vec)
#endif
{
	long retval;
	unsigned long pages;
#ifdef __SAFE_C__
	void *_Owned __bidi_indexable __safec_nullable tmp;
#else
	unsigned char *tmp;
#endif

	start = untagged_addr(start);

	/* Check the start address: needs to be page-aligned.. */
	if (unlikely(start & ~PAGE_MASK))
		return -EINVAL;

	/* ..and we need to be passed a valid user-space range */
#ifdef __SAFE_C__
	{
		bool ok;

		__unsafe { ok = __mincore_access_ok(start, len); }
		if (!ok)
			return -ENOMEM;
	}
#else
	if (!access_ok((void __user *) start, len))
		return -ENOMEM;
#endif

	/* This also avoids any overflows on PAGE_ALIGN */
	pages = len >> PAGE_SHIFT;
	pages += (offset_in_page(len)) != 0;

#ifdef __SAFE_C__
	{
		bool ok;

		__unsafe { ok = __mincore_access_ok(vec_addr, pages); }
		if (!ok)
			return -EFAULT;
	}
#else
	if (!access_ok(vec, pages))
		return -EFAULT;
#endif

	tmp = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!tmp)
		return -EAGAIN;

#ifdef __SAFE_C__
	__unsafe { retval = __mincore_enter(start, pages, vec_addr, tmp); }
#else
	struct mm_struct *mm = __safec_current_mm();

	retval = 0;
	while (pages) {
		struct vm_area_struct *vma;

		vma = vma_start_read_unlocked(mm, start);
		if (!vma) {
			retval = -ENOMEM;
			break;
		}

		/*
		 * Do at most PAGE_SIZE entries per iteration, due to
		 * the temporary buffer size.
		 */
		retval = do_mincore(vma, start, min(pages, PAGE_SIZE), tmp);
		vma_end_read(vma);

		if (retval <= 0)
			break;
		if (copy_to_user(vec, tmp, retval)) {
			retval = -EFAULT;
			break;
		}
		vec += retval;
		pages -= retval;
		start += retval << PAGE_SHIFT;
		retval = 0;
	}
#endif
#ifdef __SAFE_C__
	__unsafe { __mincore_kfree_owned(tmp); }
#else
	kfree(tmp);
#endif
	return retval;
}

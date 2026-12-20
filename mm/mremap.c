// SPDX-License-Identifier: GPL-2.0
/*
 *	mm/mremap.c
 *
 *	(C) Copyright 1996 Linus Torvalds
 *
 *	Address space accounting code	<alan@lxorguk.ukuu.org.uk>
 *	(C) Copyright 2002 Red Hat Inc, All Rights Reserved
 */

#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/hugetlb.h>
#include <linux/shm.h>
#include <linux/ksm.h>
#include <linux/mman.h>
#include <linux/swap.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/leafops.h>
#include <linux/highmem.h>
#include <linux/security.h>
#include <linux/syscalls.h>
#include <linux/mmu_notifier.h>
#include <linux/uaccess.h>
#include <linux/userfaultfd_k.h>
#include <linux/mempolicy.h>
#include <linux/pgalloc.h>

#include <asm/cacheflush.h>
#include <asm/tlb.h>

#include "internal.h"

/* Classify the kind of remap operation being performed. */
enum mremap_type {
	MREMAP_INVALID,		/* Initial state. */
	MREMAP_NO_RESIZE,	/* old_len == new_len, if not moved, do nothing. */
	MREMAP_SHRINK,		/* old_len > new_len. */
	MREMAP_EXPAND,		/* old_len < new_len. */
};

/*
 * Describes a VMA mremap() operation and is threaded throughout it.
 *
 * Any of the fields may be mutated by the operation, however these values will
 * always accurately reflect the remap (for instance, we may adjust lengths and
 * delta to account for hugetlb alignment).
 */
struct vma_remap_struct {
	/* User-provided state. */
	unsigned long addr;	/* User-specified address from which we remap. */
	unsigned long old_len;	/* Length of range being remapped. */
	unsigned long new_len;	/* Desired new length of mapping. */
	const unsigned long flags; /* user-specified MREMAP_* flags. */
	unsigned long new_addr;	/* Optionally, desired new address. */

	/* uffd state. */
	struct vm_userfaultfd_ctx *_Unchecked uf;
	struct list_head *_Unchecked uf_unmap_early;
	struct list_head *_Unchecked uf_unmap;

	/* VMA state, determined in do_mremap(). */
	struct vm_area_struct *_Unchecked __safec_nullable vma;

	/* Internal state, determined in do_mremap(). */
	unsigned long delta;		/* Absolute delta of old_len,new_len. */
	bool populate_expand;		/* mlock()'d expanded, must populate. */
	enum mremap_type remap_type;	/* expand, shrink, etc. */
	bool mmap_locked;		/* Is mm currently write-locked? */
	unsigned long charged;		/* If VMA_ACCOUNT_BIT, # pgs to account */
	bool vmi_needs_invalidate;	/* Is the VMA iterator invalidated? */
};

#ifdef __SAFE_C__
static __always_inline pud_t *_Static __safec_nullable
get_old_pud(struct mm_struct *mm, unsigned long addr)
#else
static pud_t *__safec_nullable get_old_pud(struct mm_struct *mm, unsigned long addr)
#endif
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;

	pgd = pgd_offset(mm, addr);
	if (pgd_none_or_clear_bad(pgd))
		return NULL;

	p4d = p4d_offset(pgd, addr);
	if (p4d_none_or_clear_bad(p4d))
		return NULL;

	pud = pud_offset(p4d, addr);
	if (!pud_trans_huge(*pud) && pud_none_or_clear_bad(pud))
		return NULL;

	return pud;
}

#ifdef __SAFE_C__
static __always_inline pmd_t *_Static __safec_nullable
get_old_pmd(struct mm_struct *mm, unsigned long addr)
#else
static pmd_t *__safec_nullable get_old_pmd(struct mm_struct *mm, unsigned long addr)
#endif
{
	pud_t *pud;
	pmd_t *pmd;

	pud = get_old_pud(mm, addr);
	if (!pud)
		return NULL;

	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd))
		return NULL;

	return pmd;
}

#ifdef __SAFE_C__
static __always_inline pud_t *_Static __safec_nullable
alloc_new_pud(struct mm_struct *mm, unsigned long addr)
{
	pgd_t *pgd;
	p4d_t *p4d;

	pgd = pgd_offset(mm, addr);
	p4d = p4d_alloc(mm, pgd, addr);
	if (!p4d)
		return NULL;

	return pud_alloc(mm, p4d, addr);
}

static pmd_t *_Static __safec_nullable alloc_new_pmd(struct mm_struct *mm, unsigned long addr)
#else
static pud_t *__safec_nullable alloc_new_pud(struct mm_struct *mm, unsigned long addr)
{
	pgd_t *pgd;
	p4d_t *p4d;

	pgd = pgd_offset(mm, addr);
	p4d = p4d_alloc(mm, pgd, addr);
	if (!p4d)
		return NULL;

	return pud_alloc(mm, p4d, addr);
}

static pmd_t *__safec_nullable alloc_new_pmd(struct mm_struct *mm, unsigned long addr)
#endif
{
	pud_t *pud;
	pmd_t *pmd;

	pud = alloc_new_pud(mm, addr);
	if (!pud)
		return NULL;

	pmd = pmd_alloc(mm, pud, addr);
	if (!pmd)
		return NULL;

	VM_BUG_ON(pmd_trans_huge(*pmd));

	return pmd;
}

#ifdef __SAFE_C__
__unsafe
#endif
static void take_rmap_locks(struct vm_area_struct *vma)
{
	if (vma->vm_file)
		i_mmap_lock_write(vma->vm_file->f_mapping);
	if (vma_has_anon_rmap(vma) && vma->anon_vma)
		anon_vma_lock_write(vma->anon_vma);
}

#ifdef __SAFE_C__
__unsafe
#endif
static void drop_rmap_locks(struct vm_area_struct *vma)
{
	if (vma_has_anon_rmap(vma) && vma->anon_vma)
		anon_vma_unlock_write(vma->anon_vma);
	if (vma->vm_file)
		i_mmap_unlock_write(vma->vm_file->f_mapping);
}

static pte_t move_soft_dirty_pte(pte_t pte)
{
	if (pte_none(pte))
		return pte;

	/*
	 * Set soft dirty bit so we can notice
	 * in userspace the ptes were moved.
	 */
	if (pgtable_supports_soft_dirty()) {
		if (pte_present(pte))
			pte = pte_mksoft_dirty(pte);
		else
			pte = pte_swp_mksoft_dirty(pte);
	}

	return pte;
}

#ifdef __SAFE_C__
static __always_inline int
__mremap_folio_pte_batch(struct folio *folio, pte_t *ptep, pte_t pte, int max_nr)
{
	int res;

	__unsafe {
		res = folio_pte_batch_flags(folio, NULL, ptep, &pte, max_nr,
					    FPB_RESPECT_WRITE);
	}
	return res;
}
#endif

static int mremap_folio_pte_batch(struct vm_area_struct *vma, unsigned long addr,
		pte_t *ptep, pte_t pte, int max_nr)
{
	struct folio *folio;

	if (max_nr == 1)
		return 1;

	/* Avoid expensive folio lookup if we stand no chance of benefit. */
	if (pte_batch_hint(ptep, pte) == 1)
		return 1;

	folio = vm_normal_folio(vma, addr, pte);
	if (!folio || !folio_test_large(folio))
		return 1;

#ifdef __SAFE_C__
	return __mremap_folio_pte_batch(folio, ptep, pte, max_nr);
#else
	return folio_pte_batch_flags(folio, NULL, ptep, &pte, max_nr, FPB_RESPECT_WRITE);
#endif
}

#ifdef __SAFE_C__
__unsafe static inline pte_t *__single __mremap_pt_add(pte_t *__single ptep, int nr)
{
	return __unsafe_forge_single(pte_t *,
				     (unsigned long)ptep +
				     (long)nr * (long)sizeof(*ptep));
}
#endif

#ifdef __SAFE_C__
static __always_inline struct vm_area_struct *
__mremap_pmc_old(const struct pagetable_move_control *pmc)
{
	struct vm_area_struct *vma;

	__unsafe { vma = pmc->old; }
	return vma;
}

static __always_inline struct vm_area_struct *
__mremap_pmc_new(const struct pagetable_move_control *pmc)
{
	struct vm_area_struct *vma;

	__unsafe { vma = pmc->new; }
	return vma;
}

static __always_inline struct vm_area_struct *__safec_nullable
__mremap_vrm_vma(const struct vma_remap_struct *vrm)
{
	struct vm_area_struct *__safec_nullable vma;

	__unsafe { vma = vrm->vma; }
	return vma;
}

static __always_inline void
__mremap_vrm_set_vma(struct vma_remap_struct *vrm,
		     struct vm_area_struct *__safec_nullable vma)
{
	__unsafe { vrm->vma = vma; }
}

struct __mremap_vma_box {
	struct vm_area_struct *__single _Unchecked __safec_nullable vma;
};

__unsafe static __always_inline struct vm_area_struct *__safec_nullable
__mremap_copy_vma(struct mm_struct *mm, struct vm_area_struct *_Unchecked vma,
		  unsigned long addr, unsigned long len, pgoff_t pgoff,
		  pgoff_t anon_pgoff, bool *need_rmap_locks, bool dontunmap,
		  struct __mremap_vma_box *out_box)
{
	struct vm_area_struct *__safec_nullable new_vma;

	(void)mm;
	new_vma = copy_vma(&vma, addr, len, pgoff, anon_pgoff,
			   need_rmap_locks, dontunmap);
	out_box->vma = vma;
	return new_vma;
}

static __always_inline struct vm_area_struct *__safec_nullable
__mremap_box_vma(const struct __mremap_vma_box *box)
{
	struct vm_area_struct *__safec_nullable vma;

	__unsafe { vma = box->vma; }
	return vma;
}

__unsafe static __always_inline unsigned long __mremap_task_size(void)
{
	return TASK_SIZE;
}

static __always_inline void
__mremap_vma_iter_init(struct vma_iterator *vmi, struct mm_struct *mm,
		       unsigned long addr)
{
	__unsafe {
		vmi->mas.tree = &mm->mm_mt;
		vmi->mas.index = addr;
		vmi->mas.node = NULL;
		vmi->mas.status = ma_start;
	}
}

static __always_inline struct file *__safec_nullable
__mremap_vma_file(const struct vm_area_struct *vma)
{
	struct file *__safec_nullable file;

	__unsafe { file = vma->vm_file; }
	return file;
}

__unsafe static __always_inline bool
__mremap_file_unmapped_area_ok(struct vm_area_struct *vma)
{
	struct file *file = vma->vm_file;

	if (!file || !file->f_op->get_unmapped_area)
		return true;
	return file->f_op->get_unmapped_area == thp_get_unmapped_area;
}

__unsafe static __always_inline void
__mremap_warn_dup_private(void)
{
	pr_warn_once("%s (%d): attempted to duplicate a private mapping with mremap.  This is not supported.\n",
		     current->comm, current->pid);
}

__unsafe static __always_inline void
__mremap_pmd_populate(struct mm_struct *mm, pmd_t *new_pmd, pmd_t pmd)
{
	pmd_populate(mm, new_pmd, pmd_pgtable(pmd));
}

static __always_inline void
__mremap_pud_populate(struct mm_struct *mm, pud_t *new_pud, pud_t pud)
{
	__unsafe { pud_populate(mm, new_pud, pud_pgtable(pud)); }
}

__unsafe static __always_inline int
__mremap_vm_ops_mremap(const struct vm_area_struct *vma,
		       struct vm_area_struct *new_vma)
{
	if (vma->vm_ops && vma->vm_ops->mremap)
		return vma->vm_ops->mremap(new_vma);
	return 0;
}

__unsafe static __always_inline int
__mremap_vm_ops_may_split(struct vm_area_struct *vma, bool split_before,
			  bool split_after, unsigned long old_addr,
			  unsigned long old_len)
{
	int err = 0;

	if (vma->vm_ops && vma->vm_ops->may_split) {
		if (split_before)
			err = vma->vm_ops->may_split(vma, old_addr);
		if (!err && split_after)
			err = vma->vm_ops->may_split(vma, old_addr + old_len);
	}
	return err;
}

static __always_inline int
__mremap_do_vmi_munmap(struct vma_iterator *vmi, struct mm_struct *mm,
		       unsigned long addr, unsigned long len,
		       struct vma_remap_struct *vrm, bool unlock)
{
	int err;

	__unsafe { err = do_vmi_munmap(vmi, mm, addr, len, vrm->uf_unmap, unlock); }
	return err;
}

static __always_inline unsigned long
__mremap_do_munmap(struct mm_struct *mm, unsigned long addr,
		   unsigned long len, struct vma_remap_struct *vrm)
{
	unsigned long err;

	__unsafe { err = do_munmap(mm, addr, len, vrm->uf_unmap_early); }
	return err;
}

static __always_inline void
__mremap_uffd_prep(struct vm_area_struct *new_vma, struct vma_remap_struct *vrm)
{
	__unsafe { mremap_userfaultfd_prep(new_vma, vrm->uf); }
}

static __always_inline void
__mremap_notify_uffd(struct vma_remap_struct *vrm, struct mm_struct *mm,
		     bool failed)
{
	__unsafe {
		userfaultfd_unmap_complete(mm, vrm->uf_unmap_early);
		if (failed)
			mremap_userfaultfd_fail(vrm->uf);
		else
			mremap_userfaultfd_complete(vrm->uf, vrm->addr,
				vrm->new_addr, vrm->old_len);
		userfaultfd_unmap_complete(mm, vrm->uf_unmap);
	}
}

static __always_inline bool
__mremap_no_vma_intersection(const struct vm_area_struct *vma,
			     unsigned long start, unsigned long end)
{
	bool empty;

	__unsafe { empty = find_vma_intersection(vma->vm_mm, start, end) == NULL; }
	return empty;
}

static __always_inline bool
__mremap_same_vma(struct vm_area_struct *_Unchecked a,
		  const struct vm_area_struct *b)
{
	bool same;

	__unsafe { same = a == b; }
	return same;
}
#endif

#ifdef __SAFE_C__
struct __mremap_ptl_box {
	spinlock_t *__single _Unchecked __safec_nullable ptl;
};

__unsafe static __always_inline void
__mremap_pmd_lock(struct mm_struct *mm, pmd_t *old_pmd, pmd_t *new_pmd,
		  struct __mremap_ptl_box *old_box,
		  struct __mremap_ptl_box *new_box)
{
	spinlock_t *old_ptl = pmd_lockptr(mm, old_pmd);
	spinlock_t *new_ptl = pmd_lockptr(mm, new_pmd);

	old_box->ptl = old_ptl;
	new_box->ptl = new_ptl;
	double_pt_lock(old_ptl, new_ptl);
}

__unsafe static __always_inline void
__mremap_pud_lock(struct mm_struct *mm, pud_t *old_pud, pud_t *new_pud,
		  struct __mremap_ptl_box *old_box,
		  struct __mremap_ptl_box *new_box)
{
	spinlock_t *old_ptl = pud_lockptr(mm, old_pud);
	spinlock_t *new_ptl = pud_lockptr(mm, new_pud);

	old_box->ptl = old_ptl;
	new_box->ptl = new_ptl;
	double_pt_lock(old_ptl, new_ptl);
}

__unsafe static __always_inline pte_t *__safec_nullable
__mremap_pte_map_rw(pmd_t *pmd, struct mm_struct *mm, unsigned long addr,
		    pmd_t *pmdvalp, struct __mremap_ptl_box *box)
{
	spinlock_t *__single ptl = NULL;
	pte_t *__single __safec_nullable pte;

	pte = pte_offset_map_rw_nolock(mm, pmd, addr, pmdvalp, &ptl);
	box->ptl = ptl;
	return pte;
}

static __always_inline void
__mremap_double_pt_lock(struct __mremap_ptl_box *old_box,
			struct __mremap_ptl_box *new_box)
{
	__unsafe { double_pt_lock(old_box->ptl, new_box->ptl); }
}

static __always_inline void
__mremap_double_pt_unlock(struct __mremap_ptl_box *old_box,
			  struct __mremap_ptl_box *new_box)
{
	__unsafe { double_pt_unlock(old_box->ptl, new_box->ptl); }
}

__unsafe static __always_inline void
__mremap_flush_tlb_range(struct vm_area_struct *vma, unsigned long start,
			 unsigned long end)
{
	flush_tlb_range(vma, start, end);
}
#endif

static int move_ptes(struct pagetable_move_control *pmc,
		unsigned long extent, pmd_t *old_pmd, pmd_t *new_pmd)
{
#ifdef __SAFE_C__
	struct vm_area_struct *vma = __mremap_pmc_old(pmc);
#else
	struct vm_area_struct *vma = pmc->old;
#endif
	bool need_clear_uffd_wp = vma_has_uffd_without_event_remap(vma);
	struct mm_struct *mm;
#ifdef __SAFE_C__
	pte_t *__single old_ptep;
	pte_t *__single new_ptep;
#else
	pte_t *old_ptep, *new_ptep;
#endif
	pte_t old_pte, pte;
	pmd_t old_pmdval, new_pmdval;
#ifdef __SAFE_C__
	struct __mremap_ptl_box old_ptl_box = { 0 };
	struct __mremap_ptl_box new_ptl_box = { 0 };
#else
	spinlock_t *old_ptl, *new_ptl;
#endif
	bool force_flush = false;
	unsigned long old_addr = pmc->old_addr;
	unsigned long new_addr = pmc->new_addr;
	unsigned long old_end = old_addr + extent;
	unsigned long len = old_end - old_addr;
	int max_nr_ptes;
	int nr_ptes;
	int err = 0;

	/*
	 * When need_rmap_locks is true, we take the i_mmap_rwsem and anon rmap
	 * locks to ensure that rmap will always observe either the old or the
	 * new ptes. This is the easiest way to avoid races with
	 * truncate_pagecache(), page migration, etc...
	 *
	 * When need_rmap_locks is false, we use other ways to avoid
	 * such races:
	 *
	 * - During exec() shift_arg_pages(), we use a specially tagged vma
	 *   which rmap call sites look for using vma_is_temporary_stack().
	 *
	 * - During mremap(), new_vma is often known to be placed after vma
	 *   in rmap traversal order. This ensures rmap will always observe
	 *   either the old pte, or the new pte, or both (the page table locks
	 *   serialize access to individual ptes, but only rmap traversal
	 *   order guarantees that we won't miss both the old and new ptes).
	 */
	if (pmc->need_rmap_locks)
		take_rmap_locks(vma);
#ifdef __SAFE_C__
	mm = __safec_vma_mm(vma);
#else
	mm = vma->vm_mm;
#endif

#ifdef __SAFE_C__
	old_ptep = __mremap_pte_map_rw(old_pmd, mm, old_addr, &old_pmdval,
				       &old_ptl_box);
	if (!old_ptep) {
		err = -EAGAIN;
		goto out;
	}
	new_ptep = __mremap_pte_map_rw(new_pmd, mm, new_addr, &new_pmdval,
				       &new_ptl_box);
	if (!new_ptep) {
		pte_unmap(old_ptep);
		err = -EAGAIN;
		goto out;
	}

	__mremap_double_pt_lock(&old_ptl_box, &new_ptl_box);
	if (unlikely(!pmd_same(old_pmdval, pmdp_get_lockless(old_pmd)) ||
		     !pmd_same(new_pmdval, pmdp_get_lockless(new_pmd)))) {
		__mremap_double_pt_unlock(&old_ptl_box, &new_ptl_box);
		pte_unmap(new_ptep);
		pte_unmap(old_ptep);
		err = -EAGAIN;
		goto out;
	}
#else
	old_ptep = pte_offset_map_rw_nolock(mm, old_pmd, old_addr, &old_pmdval,
					    &old_ptl);
	if (!old_ptep) {
		err = -EAGAIN;
		goto out;
	}
	new_ptep = pte_offset_map_rw_nolock(mm, new_pmd, new_addr, &new_pmdval,
					    &new_ptl);
	if (!new_ptep) {
		pte_unmap(old_ptep);
		err = -EAGAIN;
		goto out;
	}

	double_pt_lock(old_ptl, new_ptl);
	if (unlikely(!pmd_same(old_pmdval, pmdp_get_lockless(old_pmd)) ||
		     !pmd_same(new_pmdval, pmdp_get_lockless(new_pmd)))) {
		double_pt_unlock(old_ptl, new_ptl);
		pte_unmap(new_ptep);
		pte_unmap(old_ptep);
		err = -EAGAIN;
		goto out;
	}
#endif

#ifdef __SAFE_C__
	flush_tlb_batched_pending(mm);
#else
	flush_tlb_batched_pending(vma->vm_mm);
#endif
	lazy_mmu_mode_enable();

#ifdef __SAFE_C__
	for (; old_addr < old_end; old_ptep = __mremap_pt_add(old_ptep, nr_ptes),
	     old_addr += nr_ptes * PAGE_SIZE,
	     new_ptep = __mremap_pt_add(new_ptep, nr_ptes),
	     new_addr += nr_ptes * PAGE_SIZE) {
#else
	for (; old_addr < old_end; old_ptep += nr_ptes, old_addr += nr_ptes * PAGE_SIZE,
		new_ptep += nr_ptes, new_addr += nr_ptes * PAGE_SIZE) {
#endif
		VM_WARN_ON_ONCE(!pte_none(ptep_get(new_ptep)));

		nr_ptes = 1;
		max_nr_ptes = (old_end - old_addr) >> PAGE_SHIFT;
		old_pte = ptep_get(old_ptep);
		if (pte_none(old_pte))
			continue;

		/*
		 * If we are remapping a valid PTE, make sure
		 * to flush TLB before we drop the PTL for the
		 * PTE.
		 *
		 * NOTE! Both old and new PTL matter: the old one
		 * for racing with folio_mkclean(), the new one to
		 * make sure the physical page stays valid until
		 * the TLB entry for the old mapping has been
		 * flushed.
		 */
		if (pte_present(old_pte)) {
			nr_ptes = mremap_folio_pte_batch(vma, old_addr, old_ptep,
							 old_pte, max_nr_ptes);
			force_flush = true;
		}
#ifdef __SAFE_C__
		mm = __safec_vma_mm(vma);
#endif
		pte = get_and_clear_ptes(mm, old_addr, old_ptep, nr_ptes);
		pte = move_pte(pte, old_addr, new_addr);
		pte = move_soft_dirty_pte(pte);

		if (need_clear_uffd_wp && pte_is_uffd_wp_marker(pte)) {
			pte_clear(mm, new_addr, new_ptep);
		} else {
			if (need_clear_uffd_wp) {
				if (pte_present(pte)) {
					/*
					 * See __copy_present_ptes(): normalise
					 * RWP PTEs so the destination starts
					 * accessible instead of taking a
					 * numa-hinting fault on first access.
					 */
					if (userfaultfd_rwp(vma) && pte_uffd(pte)) {
						pte = pte_modify(pte, vma->vm_page_prot);
#ifdef __SAFE_C__
						mm = __safec_vma_mm(vma);
#endif
					}
					pte = pte_clear_uffd(pte);
				} else {
					pte = pte_swp_clear_uffd(pte);
				}
			}
#ifdef __SAFE_C__
			mm = __safec_vma_mm(vma);
#endif
			set_ptes(mm, new_addr, new_ptep, pte, nr_ptes);
		}
	}

	lazy_mmu_mode_disable();
	if (force_flush)
#ifdef __SAFE_C__
		__mremap_flush_tlb_range(vma, old_end - len, old_end);
#else
		flush_tlb_range(vma, old_end - len, old_end);
#endif
#ifdef __SAFE_C__
	__mremap_double_pt_unlock(&old_ptl_box, &new_ptl_box);
	pte_unmap(__mremap_pt_add(new_ptep, -1));
	pte_unmap(__mremap_pt_add(old_ptep, -1));
#else
	double_pt_unlock(old_ptl, new_ptl);
	pte_unmap(new_ptep - 1);
	pte_unmap(old_ptep - 1);
#endif
out:
	if (pmc->need_rmap_locks)
		drop_rmap_locks(vma);
	return err;
}

#ifndef arch_supports_page_table_move
#define arch_supports_page_table_move arch_supports_page_table_move
static inline bool arch_supports_page_table_move(void)
{
	return IS_ENABLED(CONFIG_HAVE_MOVE_PMD) ||
		IS_ENABLED(CONFIG_HAVE_MOVE_PUD);
}
#endif

static inline bool uffd_supports_page_table_move(struct pagetable_move_control *pmc)
{
	/*
	 * If we are moving a VMA that has uffd-wp registered but with
	 * remap events disabled (new VMA will not be registered with uffd), we
	 * need to ensure that the uffd-wp state is cleared from all pgtables.
	 * This means recursing into lower page tables in move_page_tables().
	 *
	 * We might get called with VMAs reversed when recovering from a
	 * failed page table move. In that case, the
	 * "old"-but-actually-"originally new" VMA during recovery will not have
	 * a uffd context. Recursing into lower page tables during the original
	 * move but not during the recovery move will cause trouble, because we
	 * run into already-existing page tables. So check both VMAs.
	 */
#ifdef __SAFE_C__
	return !vma_has_uffd_without_event_remap(__mremap_pmc_old(pmc)) &&
	       !vma_has_uffd_without_event_remap(__mremap_pmc_new(pmc));
#else
	return !vma_has_uffd_without_event_remap(pmc->old) &&
	       !vma_has_uffd_without_event_remap(pmc->new);
#endif
}

#ifdef CONFIG_HAVE_MOVE_PMD
static bool move_normal_pmd(struct pagetable_move_control *pmc,
			pmd_t *old_pmd, pmd_t *new_pmd)
{
#ifdef __SAFE_C__
	struct __mremap_ptl_box old_ptl_box = { 0 };
	struct __mremap_ptl_box new_ptl_box = { 0 };
	struct vm_area_struct *vma;
	struct mm_struct *mm;
#else
	spinlock_t *old_ptl, *new_ptl;
	struct vm_area_struct *vma = pmc->old;
	struct mm_struct *mm = vma->vm_mm;
#endif
	bool res = false;
	pmd_t pmd;

	if (!arch_supports_page_table_move())
		return false;
	if (!uffd_supports_page_table_move(pmc))
		return false;
#ifdef __SAFE_C__
	vma = __mremap_pmc_old(pmc);
	mm = __safec_vma_mm(vma);
#endif
	/*
	 * The destination pmd shouldn't be established, free_pgtables()
	 * should have released it.
	 *
	 * However, there's a case during execve() where we use mremap
	 * to move the initial stack, and in that case the target area
	 * may overlap the source area (always moving down).
	 *
	 * If everything is PMD-aligned, that works fine, as moving
	 * each pmd down will clear the source pmd. But if we first
	 * have a few 4kB-only pages that get moved down, and then
	 * hit the "now the rest is PMD-aligned, let's do everything
	 * one pmd at a time", we will still have the old (now empty
	 * of any 4kB pages, but still there) PMD in the page table
	 * tree.
	 *
	 * Warn on it once - because we really should try to figure
	 * out how to do this better - but then say "I won't move
	 * this pmd".
	 *
	 * One alternative might be to just unmap the target pmd at
	 * this point, and verify that it really is empty. We'll see.
	 */
	if (WARN_ON_ONCE(!pmd_none(*new_pmd)))
		return false;

#ifdef __SAFE_C__
	__mremap_pmd_lock(mm, old_pmd, new_pmd, &old_ptl_box, &new_ptl_box);
#else
	old_ptl = pmd_lockptr(mm, old_pmd);
	new_ptl = pmd_lockptr(mm, new_pmd);
	double_pt_lock(old_ptl, new_ptl);
#endif

	pmd = *old_pmd;

	/* Racing with collapse? */
	if (unlikely(!pmd_present(pmd) || pmd_leaf(pmd)))
		goto out_unlock;
	/* Clear the pmd */
	pmd_clear(old_pmd);
	res = true;

	VM_BUG_ON(!pmd_none(*new_pmd));

#ifdef __SAFE_C__
	__mremap_pmd_populate(mm, new_pmd, pmd);
	__mremap_flush_tlb_range(vma, pmc->old_addr, pmc->old_addr + PMD_SIZE);
#else
	pmd_populate(mm, new_pmd, pmd_pgtable(pmd));
	flush_tlb_range(vma, pmc->old_addr, pmc->old_addr + PMD_SIZE);
#endif
out_unlock:
#ifdef __SAFE_C__
	__mremap_double_pt_unlock(&old_ptl_box, &new_ptl_box);
#else
	double_pt_unlock(old_ptl, new_ptl);
#endif

	return res;
}
#else
static inline bool move_normal_pmd(struct pagetable_move_control *pmc,
		pmd_t *old_pmd, pmd_t *new_pmd)
{
	return false;
}
#endif

#if CONFIG_PGTABLE_LEVELS > 2 && defined(CONFIG_HAVE_MOVE_PUD)
static bool move_normal_pud(struct pagetable_move_control *pmc,
		pud_t *old_pud, pud_t *new_pud)
{
#ifdef __SAFE_C__
	struct __mremap_ptl_box old_ptl_box = { 0 };
	struct __mremap_ptl_box new_ptl_box = { 0 };
	struct vm_area_struct *vma;
	struct mm_struct *mm;
#else
	spinlock_t *old_ptl, *new_ptl;
	struct vm_area_struct *vma = pmc->old;
	struct mm_struct *mm = vma->vm_mm;
#endif
	pud_t pud;

	if (!arch_supports_page_table_move())
		return false;
	if (!uffd_supports_page_table_move(pmc))
		return false;
#ifdef __SAFE_C__
	vma = __mremap_pmc_old(pmc);
	mm = __safec_vma_mm(vma);
#endif
	/*
	 * The destination pud shouldn't be established, free_pgtables()
	 * should have released it.
	 */
	if (WARN_ON_ONCE(!pud_none(*new_pud)))
		return false;

#ifdef __SAFE_C__
	__mremap_pud_lock(mm, old_pud, new_pud, &old_ptl_box, &new_ptl_box);
#else
	old_ptl = pud_lockptr(mm, old_pud);
	new_ptl = pud_lockptr(mm, new_pud);

	double_pt_lock(old_ptl, new_ptl);
#endif

	pud = *old_pud;
	if (unlikely(pud_none(pud)))
		goto out_unlock;

	/* Clear the pud */
	pud_clear(old_pud);

	VM_BUG_ON(!pud_none(*new_pud));

#ifdef __SAFE_C__
	__mremap_pud_populate(mm, new_pud, pud);
	__mremap_flush_tlb_range(vma, pmc->old_addr, pmc->old_addr + PUD_SIZE);
#else
	pud_populate(mm, new_pud, pud_pgtable(pud));
	flush_tlb_range(vma, pmc->old_addr, pmc->old_addr + PUD_SIZE);
#endif
out_unlock:
#ifdef __SAFE_C__
	__mremap_double_pt_unlock(&old_ptl_box, &new_ptl_box);
#else
	double_pt_unlock(old_ptl, new_ptl);
#endif

	return true;
}
#else
static inline bool move_normal_pud(struct pagetable_move_control *pmc,
		pud_t *old_pud, pud_t *new_pud)
{
	return false;
}
#endif

#if defined(CONFIG_TRANSPARENT_HUGEPAGE) && defined(CONFIG_HAVE_ARCH_TRANSPARENT_HUGEPAGE_PUD)
static bool move_huge_pud(struct pagetable_move_control *pmc,
		pud_t *old_pud, pud_t *new_pud)
{
#ifdef __SAFE_C__
	spinlock_t *__single old_ptl;
	spinlock_t *__single new_ptl;
	struct vm_area_struct *vma = __mremap_pmc_old(pmc);
	struct mm_struct *mm = __safec_vma_mm(vma);
#else
	spinlock_t *old_ptl, *new_ptl;
	struct vm_area_struct *vma = pmc->old;
	struct mm_struct *mm = vma->vm_mm;
#endif
	pud_t pud;

	/*
	 * The destination pud shouldn't be established, free_pgtables()
	 * should have released it.
	 */
	if (WARN_ON_ONCE(!pud_none(*new_pud)))
		return false;

	old_ptl = pud_lockptr(mm, old_pud);
	new_ptl = pud_lockptr(mm, new_pud);

	double_pt_lock(old_ptl, new_ptl);
	if (unlikely(!pud_trans_huge(*old_pud))) {
		double_pt_unlock(old_ptl, new_ptl);
		return false;
	}

	/* Clear the pud */
	pud = pudp_huge_get_and_clear(mm, pmc->old_addr, old_pud);

	VM_BUG_ON(!pud_none(*new_pud));

	/* Set the new pud */
	/* mark soft_ditry when we add pud level soft dirty support */
	set_pud_at(mm, pmc->new_addr, new_pud, pud);
	flush_pud_tlb_range(vma, pmc->old_addr, pmc->old_addr + HPAGE_PUD_SIZE);
	double_pt_unlock(old_ptl, new_ptl);

	return true;
}
#else
static bool move_huge_pud(struct pagetable_move_control *pmc,
		pud_t *old_pud, pud_t *new_pud)

{
	WARN_ON_ONCE(1);
	return false;

}
#endif

enum pgt_entry {
	NORMAL_PMD,
	HPAGE_PMD,
	NORMAL_PUD,
	HPAGE_PUD,
};

/*
 * Returns an extent of the corresponding size for the pgt_entry specified if
 * valid. Else returns a smaller extent bounded by the end of the source and
 * destination pgt_entry.
 */
static __always_inline unsigned long get_extent(enum pgt_entry entry,
						struct pagetable_move_control *pmc)
{
	unsigned long next, extent, mask, size;
	unsigned long old_addr = pmc->old_addr;
	unsigned long old_end = pmc->old_end;
	unsigned long new_addr = pmc->new_addr;

	switch (entry) {
	case HPAGE_PMD:
	case NORMAL_PMD:
		mask = PMD_MASK;
		size = PMD_SIZE;
		break;
	case HPAGE_PUD:
	case NORMAL_PUD:
		mask = PUD_MASK;
		size = PUD_SIZE;
		break;
	default:
		BUILD_BUG();
		break;
	}

	next = (old_addr + size) & mask;
	/* even if next overflowed, extent below will be ok */
	extent = next - old_addr;
	if (extent > old_end - old_addr)
		extent = old_end - old_addr;
	next = (new_addr + size) & mask;
	if (extent > next - new_addr)
		extent = next - new_addr;
	return extent;
}

/*
 * Should move_pgt_entry() acquire the rmap locks? This is either expressed in
 * the PMC, or overridden in the case of normal, larger page tables.
 */
static bool should_take_rmap_locks(struct pagetable_move_control *pmc,
				   enum pgt_entry entry)
{
	switch (entry) {
	case NORMAL_PMD:
	case NORMAL_PUD:
		return true;
	default:
		return pmc->need_rmap_locks;
	}
}

/*
 * Attempts to speedup the move by moving entry at the level corresponding to
 * pgt_entry. Returns true if the move was successful, else false.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline pmd_t *__mremap_to_pmd(void *p)
{
	return __unsafe_forge_single(pmd_t *, p);
}

__unsafe static __always_inline pud_t *__mremap_to_pud(void *p)
{
	return __unsafe_forge_single(pud_t *, p);
}
#endif

static bool move_pgt_entry(struct pagetable_move_control *pmc,
			   enum pgt_entry entry, void *old_entry, void *new_entry)
{
	bool moved = false;
	bool need_rmap_locks = should_take_rmap_locks(pmc, entry);

	/* See comment in move_ptes() */
	if (need_rmap_locks)
#ifdef __SAFE_C__
		take_rmap_locks(__mremap_pmc_old(pmc));
#else
		take_rmap_locks(pmc->old);
#endif

	switch (entry) {
	case NORMAL_PMD:
#ifdef __SAFE_C__
		moved = move_normal_pmd(pmc,
					__mremap_to_pmd(old_entry),
					__mremap_to_pmd(new_entry));
#else
		moved = move_normal_pmd(pmc, old_entry, new_entry);
#endif
		break;
	case NORMAL_PUD:
#ifdef __SAFE_C__
		moved = move_normal_pud(pmc,
					__mremap_to_pud(old_entry),
					__mremap_to_pud(new_entry));
#else
		moved = move_normal_pud(pmc, old_entry, new_entry);
#endif
		break;
	case HPAGE_PMD:
#ifdef __SAFE_C__
		moved = IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE) &&
			move_huge_pmd(__mremap_pmc_old(pmc), pmc->old_addr, pmc->new_addr,
				      __mremap_to_pmd(old_entry),
				      __mremap_to_pmd(new_entry));
#else
		moved = IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE) &&
			move_huge_pmd(pmc->old, pmc->old_addr, pmc->new_addr,
				      old_entry, new_entry);
#endif
		break;
	case HPAGE_PUD:
#ifdef __SAFE_C__
		moved = IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE) &&
			move_huge_pud(pmc,
				      __mremap_to_pud(old_entry),
				      __mremap_to_pud(new_entry));
#else
		moved = IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE) &&
			move_huge_pud(pmc, old_entry, new_entry);
#endif
		break;

	default:
		WARN_ON_ONCE(1);
		break;
	}

	if (need_rmap_locks)
#ifdef __SAFE_C__
		drop_rmap_locks(__mremap_pmc_old(pmc));
#else
		drop_rmap_locks(pmc->old);
#endif

	return moved;
}

/*
 * A helper to check if aligning down is OK. The aligned address should fall
 * on *no mapping*. For the stack moving down, that's a special move within
 * the VMA that is created to span the source and destination of the move,
 * so we make an exception for it.
 */
static bool can_align_down(const struct pagetable_move_control *pmc,
			   const struct vm_area_struct *vma,
			   unsigned long addr_to_align,
			   unsigned long mask)
{
	unsigned long addr_masked = addr_to_align & mask;

	/*
	 * If @addr_to_align of either source or destination is not the beginning
	 * of the corresponding VMA, we can't align down or we will destroy part
	 * of the current mapping.
	 */
	if (!pmc->for_stack && vma->vm_start != addr_to_align)
		return false;

	/* In the stack case we explicitly permit in-VMA alignment. */
	if (pmc->for_stack && addr_masked >= vma->vm_start)
		return true;

	/*
	 * Make sure the realignment doesn't cause the address to fall on an
	 * existing mapping.
	 */
#ifdef __SAFE_C__
	return __mremap_no_vma_intersection(vma, addr_masked, vma->vm_start);
#else
	return find_vma_intersection(vma->vm_mm, addr_masked, vma->vm_start) == NULL;
#endif
}

/*
 * Determine if are in fact able to realign for efficiency to a higher page
 * table boundary.
 */
static bool can_realign_addr(struct pagetable_move_control *pmc,
			     unsigned long pagetable_mask)
{
	unsigned long align_mask = ~pagetable_mask;
	unsigned long old_align = pmc->old_addr & align_mask;
	unsigned long new_align = pmc->new_addr & align_mask;
	unsigned long pagetable_size = align_mask + 1;
	unsigned long old_align_next = pagetable_size - old_align;

	/*
	 * We don't want to have to go hunting for VMAs from the end of the old
	 * VMA to the next page table boundary, also we want to make sure the
	 * operation is worthwhile.
	 *
	 * So ensure that we only perform this realignment if the end of the
	 * range being copied reaches or crosses the page table boundary.
	 *
	 * boundary                        boundary
	 *    .<- old_align ->                .
	 *    .              |----------------.-----------|
	 *    .              |          vma   .           |
	 *    .              |----------------.-----------|
	 *    .              <----------------.----------->
	 *    .                          len_in
	 *    <------------------------------->
	 *    .         pagetable_size        .
	 *    .              <---------------->
	 *    .                old_align_next .
	 */
	if (pmc->len_in < old_align_next)
		return false;

	/* Skip if the addresses are already aligned. */
	if (old_align == 0)
		return false;

	/* Only realign if the new and old addresses are mutually aligned. */
	if (old_align != new_align)
		return false;

	/* Ensure realignment doesn't cause overlap with existing mappings. */
#ifdef __SAFE_C__
	if (!can_align_down(pmc, __mremap_pmc_old(pmc), pmc->old_addr, pagetable_mask) ||
	    !can_align_down(pmc, __mremap_pmc_new(pmc), pmc->new_addr, pagetable_mask))
#else
	if (!can_align_down(pmc, pmc->old, pmc->old_addr, pagetable_mask) ||
	    !can_align_down(pmc, pmc->new, pmc->new_addr, pagetable_mask))
#endif
		return false;

	return true;
}

/*
 * Opportunistically realign to specified boundary for faster copy.
 *
 * Consider an mremap() of a VMA with page table boundaries as below, and no
 * preceding VMAs from the lower page table boundary to the start of the VMA,
 * with the end of the range reaching or crossing the page table boundary.
 *
 *   boundary                        boundary
 *      .              |----------------.-----------|
 *      .              |          vma   .           |
 *      .              |----------------.-----------|
 *      .         pmc->old_addr         .      pmc->old_end
 *      .              <---------------------------->
 *      .                  move these page tables
 *
 * If we proceed with moving page tables in this scenario, we will have a lot of
 * work to do traversing old page tables and establishing new ones in the
 * destination across multiple lower level page tables.
 *
 * The idea here is simply to align pmc->old_addr, pmc->new_addr down to the
 * page table boundary, so we can simply copy a single page table entry for the
 * aligned portion of the VMA instead:
 *
 *   boundary                        boundary
 *      .              |----------------.-----------|
 *      .              |          vma   .           |
 *      .              |----------------.-----------|
 * pmc->old_addr                        .      pmc->old_end
 *      <------------------------------------------->
 *      .           move these page tables
 */
static void try_realign_addr(struct pagetable_move_control *pmc,
			     unsigned long pagetable_mask)
{

	if (!can_realign_addr(pmc, pagetable_mask))
		return;

	/*
	 * Simply align to page table boundaries. Note that we do NOT update the
	 * pmc->old_end value, and since the move_page_tables() operation spans
	 * from [old_addr, old_end) (offsetting new_addr as it is performed),
	 * this simply changes the start of the copy, not the end.
	 */
	pmc->old_addr &= pagetable_mask;
	pmc->new_addr &= pagetable_mask;
}

/* Is the page table move operation done? */
static bool pmc_done(struct pagetable_move_control *pmc)
{
	return pmc->old_addr >= pmc->old_end;
}

/* Advance to the next page table, offset by extent bytes. */
static void pmc_next(struct pagetable_move_control *pmc, unsigned long extent)
{
	pmc->old_addr += extent;
	pmc->new_addr += extent;
}

/*
 * Determine how many bytes in the specified input range have had their page
 * tables moved so far.
 */
static unsigned long pmc_progress(struct pagetable_move_control *pmc)
{
	unsigned long orig_old_addr = pmc->old_end - pmc->len_in;
	unsigned long old_addr = pmc->old_addr;

	/*
	 * Prevent negative return values when {old,new}_addr was realigned but
	 * we broke out of the loop in move_page_tables() for the first PMD
	 * itself.
	 */
	return old_addr < orig_old_addr ? 0 : old_addr - orig_old_addr;
}

#ifdef __SAFE_C__
static __always_inline unsigned long
__mremap_move_hugetlb(struct pagetable_move_control *pmc)
{
	unsigned long moved;

	__unsafe {
		moved = move_hugetlb_page_tables(pmc->old, pmc->new, pmc->old_addr,
						 pmc->new_addr, pmc->len_in);
	}
	return moved;
}
#endif

unsigned long move_page_tables(struct pagetable_move_control *pmc)
{
	unsigned long extent;
	struct mmu_notifier_range range;
	pmd_t *old_pmd, *new_pmd;
	pud_t *old_pud, *new_pud;
#ifdef __SAFE_C__
	struct mm_struct *mm = __safec_vma_mm(__mremap_pmc_old(pmc));
#else
	struct mm_struct *mm = pmc->old->vm_mm;
#endif

	if (!pmc->len_in)
		return 0;

#ifdef __SAFE_C__
	if (vma_is_hugetlb(__mremap_pmc_old(pmc)))
		return __mremap_move_hugetlb(pmc);
#else
	if (vma_is_hugetlb(pmc->old))
		return move_hugetlb_page_tables(pmc->old, pmc->new, pmc->old_addr,
						pmc->new_addr, pmc->len_in);
#endif

	/*
	 * If possible, realign addresses to PMD boundary for faster copy.
	 * Only realign if the mremap copying hits a PMD boundary.
	 */
	try_realign_addr(pmc, PMD_MASK);

#ifdef __SAFE_C__
	flush_cache_range(__mremap_pmc_old(pmc), pmc->old_addr, pmc->old_end);
#else
	flush_cache_range(pmc->old, pmc->old_addr, pmc->old_end);
#endif
	mmu_notifier_range_init(&range, MMU_NOTIFY_UNMAP, 0, mm,
				pmc->old_addr, pmc->old_end);
	mmu_notifier_invalidate_range_start(&range);

	for (; !pmc_done(pmc); pmc_next(pmc, extent)) {
		cond_resched();
		/*
		 * If extent is PUD-sized try to speed up the move by moving at the
		 * PUD level if possible.
		 */
		extent = get_extent(NORMAL_PUD, pmc);

#ifdef __SAFE_C__
		mm = __safec_vma_mm(__mremap_pmc_old(pmc));
#endif
		old_pud = get_old_pud(mm, pmc->old_addr);
		if (!old_pud)
			continue;
		new_pud = alloc_new_pud(mm, pmc->new_addr);
		if (!new_pud)
			break;
#ifdef __SAFE_C__
		old_pud = get_old_pud(mm, pmc->old_addr);
		if (!old_pud)
			continue;
#endif
		if (pud_trans_huge(*old_pud)) {
			if (extent == HPAGE_PUD_SIZE &&
			    move_pgt_entry(pmc, HPAGE_PUD, old_pud, new_pud))
				continue;
#ifdef __SAFE_C__
			split_huge_pud(__mremap_pmc_old(pmc), old_pud, pmc->old_addr);
#else
			split_huge_pud(pmc->old, old_pud, pmc->old_addr);
#endif
		} else if (IS_ENABLED(CONFIG_HAVE_MOVE_PUD) && extent == PUD_SIZE) {
			if (move_pgt_entry(pmc, NORMAL_PUD, old_pud, new_pud))
				continue;
		}

		extent = get_extent(NORMAL_PMD, pmc);
#ifdef __SAFE_C__
		mm = __safec_vma_mm(__mremap_pmc_old(pmc));
#endif
		old_pmd = get_old_pmd(mm, pmc->old_addr);
		if (!old_pmd)
			continue;
		new_pmd = alloc_new_pmd(mm, pmc->new_addr);
		if (!new_pmd)
			break;
#ifdef __SAFE_C__
		old_pmd = get_old_pmd(mm, pmc->old_addr);
		if (!old_pmd)
			continue;
#endif
again:
		if (pmd_is_huge(*old_pmd)) {
			if (extent == HPAGE_PMD_SIZE &&
			    move_pgt_entry(pmc, HPAGE_PMD, old_pmd, new_pmd))
				continue;
#ifdef __SAFE_C__
			split_huge_pmd(__mremap_pmc_old(pmc), old_pmd, pmc->old_addr);
#else
			split_huge_pmd(pmc->old, old_pmd, pmc->old_addr);
#endif
		} else if (IS_ENABLED(CONFIG_HAVE_MOVE_PMD) &&
			   extent == PMD_SIZE) {
			/*
			 * If the extent is PMD-sized, try to speed the move by
			 * moving at the PMD level if possible.
			 */
			if (move_pgt_entry(pmc, NORMAL_PMD, old_pmd, new_pmd))
				continue;
		}
		if (pmd_none(*old_pmd))
			continue;
#ifdef __SAFE_C__
		if (pte_alloc(__safec_vma_mm(__mremap_pmc_new(pmc)), new_pmd))
#else
		if (pte_alloc(pmc->new->vm_mm, new_pmd))
#endif
			break;
		if (move_ptes(pmc, extent, old_pmd, new_pmd) < 0)
			goto again;
	}

	mmu_notifier_invalidate_range_end(&range);

	return pmc_progress(pmc);
}

/* Determine what kind of remap this is - shrink, expand or no resize at all. */
static enum mremap_type vrm_remap_type(struct vma_remap_struct *vrm)
{
	if (vrm->delta == 0)
		return MREMAP_NO_RESIZE;

	if (vrm->old_len > vrm->new_len)
		return MREMAP_SHRINK;

	return MREMAP_EXPAND;
}

/* Populate calculated fields. */
static void vrm_populate_calculated(struct vma_remap_struct *vrm)
{
	vrm->delta = abs_diff(vrm->old_len, vrm->new_len);
	vrm->remap_type = vrm_remap_type(vrm);
}

/*
 * When moving a VMA to vrm->new_adr, does this result in the new and old VMAs
 * overlapping?
 */
static bool vrm_overlaps(struct vma_remap_struct *vrm)
{
	unsigned long start_old = vrm->addr;
	unsigned long start_new = vrm->new_addr;
	unsigned long end_old = vrm->addr + vrm->old_len;
	unsigned long end_new = vrm->new_addr + vrm->new_len;

	/*
	 * start_old    end_old
	 *     |-----------|
	 *     |           |
	 *     |-----------|
	 *             |-------------|
	 *             |             |
	 *             |-------------|
	 *         start_new      end_new
	 */
	if (end_old > start_new && end_new > start_old)
		return true;

	return false;
}

/*
 * Will a new address definitely be assigned? This either if the user specifies
 * it via MREMAP_FIXED, or if MREMAP_DONTUNMAP is used, indicating we will
 * always determine a target address.
 */
static bool vrm_implies_new_addr(const struct vma_remap_struct *vrm)
{
	return vrm->flags & (MREMAP_FIXED | MREMAP_DONTUNMAP);
}

/*
 * Find an unmapped area for the requested vrm->new_addr.
 *
 * If MREMAP_FIXED then this is equivalent to a MAP_FIXED mmap() call. If only
 * MREMAP_DONTUNMAP is set, then this is equivalent to providing a hint to
 * mmap(), otherwise this is equivalent to mmap() specifying a NULL address.
 *
 * Returns 0 on success (with vrm->new_addr updated), or an error code upon
 * failure.
 */
static unsigned long vrm_set_new_addr(struct vma_remap_struct *vrm)
{
#ifdef __SAFE_C__
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
	struct vm_area_struct *vma = vrm->vma;
#endif
	unsigned long map_flags = 0;
	pgoff_t pgoff;
	unsigned long new_addr = vrm_implies_new_addr(vrm) ? vrm->new_addr : 0;
	unsigned long res;

	if (!vma)
		return -EFAULT;
	pgoff = linear_page_index(vma, vrm->addr);

	if (vrm->flags & MREMAP_FIXED)
		map_flags |= MAP_FIXED;
	if (vma_test(vma, VMA_MAYSHARE_BIT))
		map_flags |= MAP_SHARED;

#ifdef __SAFE_C__
	res = get_unmapped_area(__mremap_vma_file(vma), new_addr, vrm->new_len,
				pgoff, map_flags);
#else
	res = get_unmapped_area(vma->vm_file, new_addr, vrm->new_len, pgoff,
				map_flags);
#endif
	if (IS_ERR_VALUE(res))
		return res;

	vrm->new_addr = res;
	return 0;
}

/*
 * Keep track of pages which have been added to the memory mapping. If the VMA
 * is accounted, also check to see if there is sufficient memory.
 *
 * Returns true on success, false if insufficient memory to charge.
 */
#ifdef __SAFE_C__
static bool vrm_calc_charge(struct vma_remap_struct *vrm, struct mm_struct *mm)
#else
static bool vrm_calc_charge(struct vma_remap_struct *vrm)
#endif
{
#ifdef __SAFE_C__
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
	struct vm_area_struct *vma = vrm->vma;
#endif
	unsigned long charged;

	if (!vma || !vma_test(vma, VMA_ACCOUNT_BIT))
		return true;

	/*
	 * If we don't unmap the old mapping, then we account the entirety of
	 * the length of the new one. Otherwise it's just the delta in size.
	 */
	if (vrm->flags & MREMAP_DONTUNMAP)
		charged = vrm->new_len >> PAGE_SHIFT;
	else
		charged = vrm->delta >> PAGE_SHIFT;


	/* This accounts 'charged' pages of memory. */
#ifdef __SAFE_C__
	if (security_vm_enough_memory_mm(mm, charged))
#else
	if (security_vm_enough_memory_mm(__safec_current_mm(), charged))
#endif
		return false;

	vrm->charged = charged;
	return true;
}

/*
 * an error has occurred so we will not be using vrm->charged memory. Unaccount
 * this memory if the VMA is accounted.
 */
static void vrm_uncharge(struct vma_remap_struct *vrm)
{
#ifdef __SAFE_C__
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
	struct vm_area_struct *vma = vrm->vma;
#endif

	if (!vma || !vma_test(vma, VMA_ACCOUNT_BIT))
		return;

	vm_unacct_memory(vrm->charged);
	vrm->charged = 0;
}

/*
 * Update mm exec_vm, stack_vm, data_vm, and locked_vm fields as needed to
 * account for 'bytes' memory used, and if locked, indicate this in the VRM so
 * we can handle this correctly later.
 */
#ifdef __SAFE_C__
static void vrm_stat_account(struct vma_remap_struct *vrm,
			     struct mm_struct *mm, unsigned long bytes)
{
	unsigned long pages = bytes >> PAGE_SHIFT;
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
static void vrm_stat_account(struct vma_remap_struct *vrm,
			     unsigned long bytes)
{
	unsigned long pages = bytes >> PAGE_SHIFT;
	struct mm_struct *mm = __safec_current_mm();
	struct vm_area_struct *vma = vrm->vma;
#endif

	if (!vma)
		return;

	vm_stat_account(mm, vma->vm_flags, pages);
	if (vma_test(vma, VMA_LOCKED_BIT))
		mm->locked_vm += pages;
}

static bool __check_map_count_against_split(struct mm_struct *mm,
					    bool pre_split,
					    bool before_unmaps)
{
	const int sys_map_count = get_sysctl_max_map_count();
	int map_count = mm->map_count;

	mmap_assert_write_locked(mm);

	/*
	 * At the point of shrinking the VMA, if new_len < old_len, we unmap
	 * thusly in the worst case:
	 *
	 *              old_addr+old_len                    old_addr+old_len
	 * |---------------.----.---------|    |---------------|    |---------|
	 * |               .    .         | -> |      +1       | -1 |   +1    |
	 * |---------------.----.---------|    |---------------|    |---------|
	 *        old_addr+new_len                     old_addr+new_len
	 *
	 * At the point of removing the portion of an existing VMA to make space
	 * for the moved VMA if MREMAP_FIXED, we unmap thusly in the worst case:
	 *
	 *   new_addr   new_addr+new_len         new_addr   new_addr+new_len
	 * |----.---------------.---------|    |----|               |---------|
	 * |    .               .         | -> | +1 |      -1       |   +1    |
	 * |----.---------------.---------|    |----|               |---------|
	 *
	 * Therefore, before we consider the move anything, we have to account
	 * for 2 additional VMAs possibly being created upon these unmappings.
	 */
	if (before_unmaps)
		map_count += 2;

	/*
	 * At the point of MOVING the VMA:
	 *
	 * We start by copying a VMA, which creates an additional VMA if no
	 * merge occurs, then if not MREMAP_DONTUNMAP, we unmap the source VMA.
	 * In the worst case we might then observe:
	 *
	 *   new_addr   new_addr+new_len         new_addr   new_addr+new_len
	 * |----|               |---------|    |----|---------------|---------|
	 * |    |               |         | -> |    |      +1       |         |
	 * |----|               |---------|    |----|---------------|---------|
	 *
	 *   old_addr   old_addr+old_len         old_addr   old_addr+old_len
	 * |----.---------------.---------|    |----|               |---------|
	 * |    .               .         | -> | +1 |      -1       |   +1    |
	 * |----.---------------.---------|    |----|               |---------|
	 *
	 * Therefore we must check to ensure we have headroom of 2 additional
	 * VMAs.
	 */
	map_count += 2;

	/* If pre-split, the -1 observed above doesn't apply. */
	if (pre_split)
		map_count++;

	return map_count <= sys_map_count;
}

static bool needs_pre_split(const struct vma_remap_struct *vrm)
{
#ifdef __SAFE_C__
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
	struct vm_area_struct *vma = vrm->vma;
#endif

	/*
	 * An MREMAP_DONTUNMAP of a mlock()'d VMA needs to unlock the
	 * source VMA, so split in this case.
	 */
	return (vrm->flags & MREMAP_DONTUNMAP) &&
		vma && vma_test(vma, VMA_LOCKED_BIT);
}

/* Do we violate the map count limit if we split VMAs when moving the VMA? */
#ifdef __SAFE_C__
static bool check_map_count_against_split(const struct vma_remap_struct *vrm,
					  struct mm_struct *mm)
{
	return __check_map_count_against_split(mm,
		needs_pre_split(vrm), /*before_unmaps=*/false);
}

/* Do we violate the map count limit if we split VMAs prior to early unmaps? */
static bool check_map_count_against_split_early(const struct vma_remap_struct *vrm,
						struct mm_struct *mm)
{
	return __check_map_count_against_split(mm,
		vrm->flags & MREMAP_DONTUNMAP, /*before_unmaps=*/true);
}
#else
static bool check_map_count_against_split(struct vma_remap_struct *vrm)
{
	return __check_map_count_against_split(__safec_current_mm(),
		needs_pre_split(vrm), /*before_unmaps=*/false);
}

/* Do we violate the map count limit if we split VMAs prior to early unmaps? */
static bool check_map_count_against_split_early(struct vma_remap_struct *vrm)
{
	return __check_map_count_against_split(__safec_current_mm(),
		vrm->flags & MREMAP_DONTUNMAP, /*before_unmaps=*/true);
}
#endif

/*
 * Perform checks and preparation before attempting to write a VMA prior to it
 * being moved.
 */
#ifdef __SAFE_C__
static unsigned long prep_move_vma(struct vma_remap_struct *vrm,
				   struct mm_struct *mm)
#else
static unsigned long prep_move_vma(struct vma_remap_struct *vrm)
#endif
{
	unsigned long err = 0;
#ifdef __SAFE_C__
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
	struct vm_area_struct *vma = vrm->vma;
#endif
	unsigned long old_addr = vrm->addr;
	unsigned long old_len = vrm->old_len;
	vm_flags_t dummy;
	bool split_before;
	bool split_after;

	if (!vma)
		return -EFAULT;
	dummy = vma->vm_flags;
	split_before = vma->vm_start != old_addr;
	split_after = vma->vm_end != old_addr + old_len;

	/* Avoid failure later on. */
#ifdef __SAFE_C__
	if (!check_map_count_against_split(vrm, mm))
#else
	if (!check_map_count_against_split(vrm))
#endif
		return -ENOMEM;

#ifdef __SAFE_C__
	err = __mremap_vm_ops_may_split(vma, split_before, split_after,
					old_addr, old_len);
	if (err)
		return err;
#else
	if (vma->vm_ops && vma->vm_ops->may_split) {
		if (split_before)
			err = vma->vm_ops->may_split(vma, old_addr);
		if (!err && split_after)
			err = vma->vm_ops->may_split(vma, old_addr + old_len);
		if (err)
			return err;
	}
#endif

	/*
	 * Advise KSM to break any KSM pages in the area to be moved:
	 * it would be confusing if they were to turn up at the new
	 * location, where they happen to coincide with different KSM
	 * pages recently unmapped.  But leave vma->vm_flags as it was,
	 * so KSM can come around to merge on vma and new_vma afterwards.
	 */
	err = ksm_madvise(vma, old_addr, old_addr + old_len,
			  MADV_UNMERGEABLE, &dummy);
	if (err)
		return err;

	/*
	 * To account mlock()'d pages correctly in the MREMAP_DONTUNMAP
	 * case perform any split ahead of time for an mlock()'d VMA.
	 */
	if (needs_pre_split(vrm)) {
#ifdef __SAFE_C__
		struct vma_iterator vmi;

		__mremap_vma_iter_init(&vmi, __safec_vma_mm(vma), old_addr);
#else
		VMA_ITERATOR(vmi, vma->vm_mm, old_addr);
#endif

		if (split_before)
			err = split_vma(&vmi, vma, old_addr, 1);
		if (!err && split_after)
			err = split_vma(&vmi, vma, old_addr + old_len, 0);
		vrm->vmi_needs_invalidate = true;
		return err;
	}

	return 0;
}

/*
 * Unmap source VMA for VMA move, turning it from a copy to a move, being
 * careful to ensure we do not underflow memory account while doing so if an
 * accountable move.
 *
 * This is best effort, if we fail to unmap then we simply try to correct
 * accounting and exit.
 */
#ifdef __SAFE_C__
static void unmap_source_vma(struct vma_remap_struct *vrm,
			     struct mm_struct *mm)
{
	unsigned long addr = vrm->addr;
	unsigned long len = vrm->old_len;
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
	struct vma_iterator vmi;

	__mremap_vma_iter_init(&vmi, mm, addr);
#else
static void unmap_source_vma(struct vma_remap_struct *vrm)
{
	struct mm_struct *mm = __safec_current_mm();
	unsigned long addr = vrm->addr;
	unsigned long len = vrm->old_len;
	struct vm_area_struct *vma = vrm->vma;
	VMA_ITERATOR(vmi, mm, addr);
#endif
	int err;
	unsigned long vm_start = 0;
	unsigned long vm_end = 0;
	bool accountable_move;

	if (!vma)
		return;
	/*
	 * It might seem odd that we check for MREMAP_DONTUNMAP here, given this
	 * function implies that we unmap the original VMA, which seems
	 * contradictory.
	 *
	 * However, this occurs when this operation was attempted and an error
	 * arose, in which case we _do_ wish to unmap the _new_ VMA, which means
	 * we actually _do_ want it be unaccounted.
	 */
	accountable_move = vma_test(vma, VMA_ACCOUNT_BIT) &&
		!(vrm->flags & MREMAP_DONTUNMAP);

	/*
	 * So we perform a trick here to prevent incorrect accounting. Any merge
	 * or new VMA allocation performed in copy_vma() does not adjust
	 * accounting, it is expected that callers handle this.
	 *
	 * And indeed we already have, accounting appropriately in the case of
	 * both in vrm_charge().
	 *
	 * However, when we unmap the existing VMA (to effect the move), this
	 * code will, if the VMA has VM_ACCOUNT set, attempt to unaccount
	 * removed pages.
	 *
	 * To avoid this we temporarily clear this flag, reinstating on any
	 * portions of the original VMA that remain.
	 */
	if (accountable_move) {
		vma_clear_flags(vma, VMA_ACCOUNT_BIT);
		/* We are about to split vma, so store the start/end. */
		vm_start = vma->vm_start;
		vm_end = vma->vm_end;
	}

#ifdef __SAFE_C__
	err = __mremap_do_vmi_munmap(&vmi, mm, addr, len, vrm, /* unlock= */false);
	__mremap_vrm_set_vma(vrm, NULL); /* Invalidated. */
#else
	err = do_vmi_munmap(&vmi, mm, addr, len, vrm->uf_unmap, /* unlock= */false);
	vrm->vma = NULL; /* Invalidated. */
#endif
	vrm->vmi_needs_invalidate = true;
	if (err) {
		/* OOM: unable to split vma, just get accounts right */
		vm_acct_memory(len >> PAGE_SHIFT);
		return;
	}

	/*
	 * If we mremap() from a VMA like this:
	 *
	 *    addr  end
	 *     |     |
	 *     v     v
	 * |-------------|
	 * |             |
	 * |-------------|
	 *
	 * Having cleared VMA_ACCOUNT_BIT from the whole VMA, after we unmap
	 * above we'll end up with:
	 *
	 *    addr  end
	 *     |     |
	 *     v     v
	 * |---|     |---|
	 * | A |     | B |
	 * |---|     |---|
	 *
	 * The VMI is still pointing at addr, so vma_prev() will give us A, and
	 * a subsequent or lone vma_next() will give as B.
	 *
	 * do_vmi_munmap() will have restored the VMI back to addr.
	 */
	if (accountable_move) {
		unsigned long end = addr + len;

		if (vm_start < addr) {
			struct vm_area_struct *prev = vma_prev(&vmi);

			if (prev) {
				vma_start_write(prev);
				vma_set_flags(prev, VMA_ACCOUNT_BIT);
			}
		}

		if (vm_end > end) {
			struct vm_area_struct *next = vma_next(&vmi);

			if (next) {
				vma_start_write(next);
				vma_set_flags(next, VMA_ACCOUNT_BIT);
			}
		}
	}
}

/*
 * Copy vrm->vma over to vrm->new_addr possibly adjusting size as part of the
 * process. Additionally handle an error occurring on moving of page tables,
 * where we reset vrm state to cause unmapping of the new VMA.
 *
 * Outputs the newly installed VMA to new_vma_ptr. Returns 0 on success or an
 * error code.
 */
struct _View copy_vma_res {
	struct vm_area_struct *__safec_nullable new_vma;
	int err;
};

#ifdef __SAFE_C__
static struct copy_vma_res copy_vma_and_data(struct mm_struct *mm,
					     struct vma_remap_struct *vrm)
#else
static struct copy_vma_res copy_vma_and_data(struct vma_remap_struct *vrm)
#endif
{
#ifdef __SAFE_C__
	struct vm_area_struct *__single __safec_nullable vma0 = __mremap_vrm_vma(vrm);
	struct vm_area_struct *__single vma;
	struct __mremap_vma_box out_box = { 0 };
#else
	struct vm_area_struct *__single vma = vrm->vma;
#endif
	struct vm_area_struct *__single __safec_nullable new_vma;
	pgoff_t new_pgoff;
	pgoff_t new_anon_pgoff;
	unsigned long moved_len;
	int err = 0;
	PAGETABLE_MOVE(pmc, NULL, NULL, vrm->addr, vrm->new_addr, vrm->old_len);

#ifdef __SAFE_C__
	if (!vma0)
		return (struct copy_vma_res){ .new_vma = NULL, .err = -EFAULT };
	vma = vma0;
#else
	if (!vma)
		return (struct copy_vma_res){ .new_vma = NULL, .err = -EFAULT };
#endif
	new_pgoff = linear_page_index(vma, vrm->addr);
	new_anon_pgoff = __linear_anon_page_index(vma, vrm->addr);

#ifdef __SAFE_C__
	{
		struct vm_area_struct *__safec_nullable updated_vma;

		new_vma = __mremap_copy_vma(mm, vma, vrm->new_addr, vrm->new_len,
					    new_pgoff, new_anon_pgoff,
					    &pmc.need_rmap_locks,
					    vrm->flags & MREMAP_DONTUNMAP,
					    &out_box);
		if (!new_vma) {
			vrm_uncharge(vrm);
			return (struct copy_vma_res){ .new_vma = NULL, .err = -ENOMEM };
		}
		updated_vma = __mremap_box_vma(&out_box);
		if (!updated_vma)
			return (struct copy_vma_res){ .new_vma = NULL, .err = -EFAULT };
		vma = updated_vma;
	}
#else
	new_vma = copy_vma(&vma, vrm->new_addr, vrm->new_len, new_pgoff,
			   new_anon_pgoff, &pmc.need_rmap_locks,
			   vrm->flags & MREMAP_DONTUNMAP);
	if (!new_vma) {
		vrm_uncharge(vrm);
		return (struct copy_vma_res){ .new_vma = NULL, .err = -ENOMEM };
	}
#endif
	/* By merging, we may have invalidated any iterator in use. */
#ifdef __SAFE_C__
	if (vma != __mremap_vrm_vma(vrm))
		vrm->vmi_needs_invalidate = true;

	__mremap_vrm_set_vma(vrm, vma);
#else
	if (vma != vrm->vma)
		vrm->vmi_needs_invalidate = true;

	vrm->vma = vma;
#endif
	pmc.old = vma;
	pmc.new = new_vma;

	moved_len = move_page_tables(&pmc);
	if (moved_len < vrm->old_len)
		err = -ENOMEM;
#ifdef __SAFE_C__
	else
		err = __mremap_vm_ops_mremap(vma, new_vma);
#else
	else if (vma->vm_ops && vma->vm_ops->mremap)
		err = vma->vm_ops->mremap(new_vma);
#endif

	if (unlikely(err)) {
		PAGETABLE_MOVE(pmc_revert, new_vma, vma, vrm->new_addr,
			       vrm->addr, moved_len);

		/*
		 * On error, move entries back from new area to old,
		 * which will succeed since page tables still there,
		 * and then proceed to unmap new area instead of old.
		 */
		pmc_revert.need_rmap_locks = true;
		move_page_tables(&pmc_revert);

		/*
		 * When copy_vma_and_data() returns, the new VMA will be
		 * unmapped rather than the old one.
		 *
		 * When an accountable move is being performed, this unmapping
		 * will not uncharge any expansion, so do that now.
		 *
		 * A move is accountable if the VMA is accountable and
		 * MREMAP_DONTUNMAP is not specified, so only do so if the
		 * latter is true.
		 */
		if (!(vrm->flags & MREMAP_DONTUNMAP))
			vrm_uncharge(vrm);

#ifdef __SAFE_C__
		__mremap_vrm_set_vma(vrm, new_vma);
#else
		vrm->vma = new_vma;
#endif
		vrm->old_len = vrm->new_len;
		vrm->addr = vrm->new_addr;
		fixup_hugetlb_reservations(new_vma);
	} else {
#ifdef __SAFE_C__
		__mremap_uffd_prep(new_vma, vrm);
#else
		mremap_userfaultfd_prep(new_vma, vrm->uf);
#endif
		fixup_hugetlb_reservations(vma);
	}

	return (struct copy_vma_res){ .new_vma = new_vma, .err = err };
}

/*
 * Perform final tasks for MADV_DONTUNMAP operation, clearing mlock() flag on
 * remaining VMA by convention (it cannot be mlock()'d any longer, as pages in
 * range are no longer mapped), and removing anon_vma_chain links from it if the
 * entire VMA was copied over.
 */
#ifdef __SAFE_C__
static void dontunmap_complete(struct vma_remap_struct *vrm,
			       struct vm_area_struct *_Unchecked new_vma)
#else
static void dontunmap_complete(struct vma_remap_struct *vrm,
			       struct vm_area_struct *new_vma)
#endif
{
	unsigned long start = vrm->addr;
	unsigned long end = vrm->addr + vrm->old_len;
#ifdef __SAFE_C__
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
	struct vm_area_struct *vma = vrm->vma;
#endif
	unsigned long old_start;
	unsigned long old_end;

	if (!vma)
		return;
	old_start = vma->vm_start;
	old_end = vma->vm_end;

	/* Self-merge is disallowed. */
#ifdef __SAFE_C__
	VM_WARN_ON_ONCE(__mremap_same_vma(new_vma, vma));
#else
	VM_WARN_ON_ONCE(new_vma == vma);
#endif

	/* We always clear VMA_LOCKED[ONFAULT]_BIT on the old VMA. */
	vma_clear_flags_mask(vma, VMA_LOCKED_MASK);

	/*
	 * If the entire VMA has been migrated over to the new location then the
	 * old VMA is no longer mapped anywhere - no pages remain mapped there.
	 */
	if (start == old_start && end == old_end) {
		const pgoff_t pgoff_unfaulted = vma->vm_start >> PAGE_SHIFT;

		unlink_anon_vmas(vma);
		/*
		 * The VMA is now unfaulted and it is an invariant that
		 * unfaulted anonymous VMAs have page offset equal to
		 * vma->vm_start >> PAGE_SHIFT.
		 */
		vma_set_anon_pgoff(vma, pgoff_unfaulted);
#ifdef __SAFE_C__
		if (vma_is_anonymous(vma) && !__mremap_vma_file(vma))
#else
		if (vma_is_anonymous(vma) && !vma->vm_file)
#endif
			vma_set_pgoff(vma, pgoff_unfaulted);
	}
}

#ifdef __SAFE_C__
static unsigned long move_vma(struct vma_remap_struct *vrm,
			      struct mm_struct *mm)
{
	const bool is_dontunmap = vrm->flags & MREMAP_DONTUNMAP;
#else
static unsigned long move_vma(struct vma_remap_struct *vrm)
{
	const bool is_dontunmap = vrm->flags & MREMAP_DONTUNMAP;
	struct mm_struct *mm = __safec_current_mm();
#endif
	struct vm_area_struct *__single __safec_nullable new_vma;
	struct vm_area_struct *vma;
	unsigned long hiwater_vm;
	int err;

#ifdef __SAFE_C__
	err = prep_move_vma(vrm, mm);
#else
	err = prep_move_vma(vrm);
#endif
	if (err)
		return err;

	/*
	 * If accounted, determine the number of bytes the operation will
	 * charge.
	 */
#ifdef __SAFE_C__
	if (!vrm_calc_charge(vrm, mm))
		return -ENOMEM;
	vma = __mremap_vrm_vma(vrm);
	if (!vma)
		return -ENOMEM;
#else
	if (!vrm_calc_charge(vrm))
		return -ENOMEM;
#endif

#ifdef __SAFE_C__
	vma = __mremap_vrm_vma(vrm);
#else
	vma = vrm->vma;
#endif
	if (!vma)
		return -EFAULT;
	/* We don't want racing faults. */
	vma_start_write(vma);

	/* Perform copy step. */
	{
#ifdef __SAFE_C__
		struct copy_vma_res cres = copy_vma_and_data(mm, vrm);
#else
		struct copy_vma_res cres = copy_vma_and_data(vrm);
#endif

		new_vma = cres.new_vma;
		err = cres.err;
	}
	/*
	 * If we established the copied-to VMA, we attempt to recover from the
	 * error by setting the destination VMA to the source VMA and unmapping
	 * it below.
	 */
	if (err && !new_vma)
		return err;

	/*
	 * If we failed to move page tables we still do total_vm increment
	 * since do_munmap() will decrement it by old_len == new_len.
	 *
	 * Since total_vm is about to be raised artificially high for a
	 * moment, we need to restore high watermark afterwards: if stats
	 * are taken meanwhile, total_vm and hiwater_vm appear too high.
	 * If this were a serious issue, we'd add a flag to do_munmap().
	 */
	hiwater_vm = mm->hiwater_vm;

	if (unlikely(is_dontunmap && !err) && new_vma)
		dontunmap_complete(vrm, new_vma);
#ifdef __SAFE_C__
	vrm_stat_account(vrm, mm, vrm->new_len);
	if (!is_dontunmap || err)
		unmap_source_vma(vrm, mm);
#else
	vrm_stat_account(vrm, vrm->new_len);
	if (!is_dontunmap || err)
		unmap_source_vma(vrm);
#endif

	mm->hiwater_vm = hiwater_vm;

	return err ? (unsigned long)err : vrm->new_addr;
}

/*
 * The user has requested that the VMA be shrunk (i.e., old_len > new_len), so
 * execute this, optionally dropping the mmap lock when we do so.
 *
 * In both cases this invalidates the VMA, however if we don't drop the lock,
 * then load the correct VMA into vrm->vma afterwards.
 */
#ifdef __SAFE_C__
static unsigned long shrink_vma(struct vma_remap_struct *vrm,
				struct mm_struct *mm, bool drop_lock)
{
	unsigned long unmap_start = vrm->addr + vrm->new_len;
	unsigned long unmap_bytes = vrm->delta;
	unsigned long res;
	struct vma_iterator vmi;

	__mremap_vma_iter_init(&vmi, mm, unmap_start);
#else
static unsigned long shrink_vma(struct vma_remap_struct *vrm,
				bool drop_lock)
{
	struct mm_struct *mm = __safec_current_mm();
	unsigned long unmap_start = vrm->addr + vrm->new_len;
	unsigned long unmap_bytes = vrm->delta;
	unsigned long res;
	VMA_ITERATOR(vmi, mm, unmap_start);
#endif

	VM_BUG_ON(vrm->remap_type != MREMAP_SHRINK);

#ifdef __SAFE_C__
	res = __mremap_do_vmi_munmap(&vmi, mm, unmap_start, unmap_bytes,
				     vrm, drop_lock);
	__mremap_vrm_set_vma(vrm, NULL); /* Invalidated. */
#else
	res = do_vmi_munmap(&vmi, mm, unmap_start, unmap_bytes,
			    vrm->uf_unmap, drop_lock);
	vrm->vma = NULL; /* Invalidated. */
#endif
	if (res)
		return res;

	/*
	 * If we've not dropped the lock, then we should reload the VMA to
	 * replace the invalidated VMA with the one that may have now been
	 * split.
	 */
	if (drop_lock) {
		vrm->mmap_locked = false;
	} else {
#ifdef __SAFE_C__
		struct vm_area_struct *__safec_nullable vma = vma_lookup(mm, vrm->addr);

		__mremap_vrm_set_vma(vrm, vma);
		if (!vma)
#else
		vrm->vma = vma_lookup(mm, vrm->addr);
		if (!vrm->vma)
#endif
			return -EFAULT;
	}

	return 0;
}

/*
 * mremap_to() - remap a vma to a new location.
 * Returns: The new address of the vma or an error.
 */
#ifdef __SAFE_C__
static unsigned long mremap_to(struct vma_remap_struct *vrm,
			       struct mm_struct *mm)
{
#else
static unsigned long mremap_to(struct vma_remap_struct *vrm)
{
	struct mm_struct *mm = __safec_current_mm();
#endif
	unsigned long err;

	if (vrm->flags & MREMAP_FIXED) {
		/*
		 * In mremap_to().
		 * VMA is moved to dst address, and munmap dst first.
		 * do_munmap will check if dst is sealed.
		 */
#ifdef __SAFE_C__
		err = __mremap_do_munmap(mm, vrm->new_addr, vrm->new_len, vrm);
		__mremap_vrm_set_vma(vrm, NULL); /* Invalidated. */
#else
		err = do_munmap(mm, vrm->new_addr, vrm->new_len,
				vrm->uf_unmap_early);
		vrm->vma = NULL; /* Invalidated. */
#endif
		vrm->vmi_needs_invalidate = true;
		if (err)
			return err;

		/*
		 * If we remap a portion of a VMA elsewhere in the same VMA,
		 * this can invalidate the old VMA. Reset.
		 */
#ifdef __SAFE_C__
		{
			struct vm_area_struct *__safec_nullable vma = vma_lookup(mm, vrm->addr);

			__mremap_vrm_set_vma(vrm, vma);
			if (!vma)
				return -EFAULT;
		}
#else
		vrm->vma = vma_lookup(mm, vrm->addr);
		if (!vrm->vma)
			return -EFAULT;
#endif
	}

	if (vrm->remap_type == MREMAP_SHRINK) {
#ifdef __SAFE_C__
		err = shrink_vma(vrm, mm, /* drop_lock= */false);
#else
		err = shrink_vma(vrm, /* drop_lock= */false);
#endif
		if (err)
			return err;

		/* Set up for the move now shrink has been executed. */
		vrm->old_len = vrm->new_len;
		vrm_populate_calculated(vrm);
	}

	/* MREMAP_DONTUNMAP expands by old_len since old_len == new_len */
	if (vrm->flags & MREMAP_DONTUNMAP) {
#ifdef __SAFE_C__
		struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
		struct vm_area_struct *vma = vrm->vma;
#endif
		vma_flags_t vma_flags;
		unsigned long pages = vrm->old_len >> PAGE_SHIFT;

		if (!vma)
			return -EFAULT;
		vma_flags = vma->flags;
		if (!may_expand_vm(mm, &vma_flags, pages))
			return -ENOMEM;
	}

	err = vrm_set_new_addr(vrm);
	if (err)
		return err;

#ifdef __SAFE_C__
	return move_vma(vrm, mm);
#else
	return move_vma(vrm);
#endif
}

static int vma_expandable(struct vm_area_struct *vma, unsigned long delta)
{
	unsigned long end = vma->vm_end + delta;

	if (end < vma->vm_end) /* overflow */
		return 0;
#ifdef __SAFE_C__
	if (find_vma_intersection(__safec_vma_mm(vma), vma->vm_end, end))
#else
	if (find_vma_intersection(vma->vm_mm, vma->vm_end, end))
#endif
		return 0;
#ifdef __SAFE_C__
	{
		unsigned long area;

		__unsafe {
			area = get_unmapped_area(0, vma->vm_start,
						 end - vma->vm_start, 0, MAP_FIXED);
		}
		if (area & ~PAGE_MASK)
			return 0;
	}
#else
	if (get_unmapped_area(NULL, vma->vm_start, end - vma->vm_start,
			      0, MAP_FIXED) & ~PAGE_MASK)
		return 0;
#endif
	return 1;
}

/* Determine whether we are actually able to execute an in-place expansion. */
static bool vrm_can_expand_in_place(struct vma_remap_struct *vrm)
{
#ifdef __SAFE_C__
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
	struct vm_area_struct *vma = vrm->vma;
#endif
	unsigned long suffix_bytes;

	if (!vma)
		return false;
	/* Number of bytes from vrm->addr to end of VMA. */
	suffix_bytes = vma->vm_end - vrm->addr;

	/* If end of range aligns to end of VMA, we can just expand in-place. */
	if (suffix_bytes != vrm->old_len)
		return false;

	/* Check whether this is feasible. */
	if (!vma_expandable(vma, vrm->delta))
		return false;

	return true;
}

/*
 * We know we can expand the VMA in-place by delta pages, so do so.
 *
 * If we discover the VMA is locked, update mm_struct statistics accordingly and
 * indicate so to the caller.
 */
#ifdef __SAFE_C__
static unsigned long expand_vma_in_place(struct vma_remap_struct *vrm,
					 struct mm_struct *mm)
{
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
	struct vma_iterator vmi;

	__mremap_vma_iter_init(&vmi, mm, vma ? vma->vm_end : 0);
#else
static unsigned long expand_vma_in_place(struct vma_remap_struct *vrm)
{
	struct mm_struct *mm = __safec_current_mm();
	struct vm_area_struct *vma = vrm->vma;
	VMA_ITERATOR(vmi, mm, vma ? vma->vm_end : 0);
#endif

	if (!vma)
		return -ENOMEM;

#ifdef __SAFE_C__
	if (!vrm_calc_charge(vrm, mm))
		return -ENOMEM;
	vma = __mremap_vrm_vma(vrm);
	if (!vma)
		return -ENOMEM;
#else
	if (!vrm_calc_charge(vrm))
		return -ENOMEM;
#endif

	/*
	 * Function vma_merge_extend() is called on the
	 * extension we are adding to the already existing vma,
	 * vma_merge_extend() will merge this extension with the
	 * already existing vma (expand operation itself) and
	 * possibly also with the next vma if it becomes
	 * adjacent to the expanded vma and otherwise
	 * compatible.
	 */
	vma = vma_merge_extend(&vmi, vma, vrm->delta);
	if (!vma) {
		vrm_uncharge(vrm);
		return -ENOMEM;
	}
#ifdef __SAFE_C__
	__mremap_vrm_set_vma(vrm, vma);
	vrm_stat_account(vrm, mm, vrm->delta);
#else
	vrm->vma = vma;
	vrm_stat_account(vrm, vrm->delta);
#endif

	return 0;
}

static bool align_hugetlb(struct vma_remap_struct *vrm)
{
#ifdef __SAFE_C__
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
	struct vm_area_struct *vma = vrm->vma;
#endif
	struct hstate *h __maybe_unused;

	if (!vma)
		return false;
	h = hstate_vma(vma);

	vrm->old_len = ALIGN(vrm->old_len, huge_page_size(h));
	vrm->new_len = ALIGN(vrm->new_len, huge_page_size(h));

	/* addrs must be huge page aligned */
	if (vrm->addr & ~huge_page_mask(h))
		return false;
	if (vrm->new_addr & ~huge_page_mask(h))
		return false;

	/*
	 * Don't allow remap expansion, because the underlying hugetlb
	 * reservation is not yet capable to handle split reservation.
	 */
	if (vrm->new_len > vrm->old_len)
		return false;

	return true;
}

/*
 * We are mremap()'ing without specifying a fixed address to move to, but are
 * requesting that the VMA's size be increased.
 *
 * Try to do so in-place, if this fails, then move the VMA to a new location to
 * action the change.
 */
#ifdef __SAFE_C__
static unsigned long expand_vma(struct vma_remap_struct *vrm,
				struct mm_struct *mm)
#else
static unsigned long expand_vma(struct vma_remap_struct *vrm)
#endif
{
	unsigned long err;

	/*
	 * [addr, old_len) spans precisely to the end of the VMA, so try to
	 * expand it in-place.
	 */
	if (vrm_can_expand_in_place(vrm)) {
#ifdef __SAFE_C__
		err = expand_vma_in_place(vrm, mm);
#else
		err = expand_vma_in_place(vrm);
#endif
		if (err)
			return err;

		/* OK we're done! */
		return vrm->addr;
	}

	/*
	 * We weren't able to just expand or shrink the area,
	 * we need to create a new one and move it.
	 */

	/* We're not allowed to move the VMA, so error out. */
	if (!(vrm->flags & MREMAP_MAYMOVE))
		return -ENOMEM;

	/* Find a new location to move the VMA to. */
	err = vrm_set_new_addr(vrm);
	if (err)
		return err;

#ifdef __SAFE_C__
	return move_vma(vrm, mm);
#else
	return move_vma(vrm);
#endif
}

/*
 * Attempt to resize the VMA in-place, if we cannot, then move the VMA to the
 * first available address to perform the operation.
 */
#ifdef __SAFE_C__
static unsigned long mremap_at(struct vma_remap_struct *vrm,
			       struct mm_struct *mm)
#else
static unsigned long mremap_at(struct vma_remap_struct *vrm)
#endif
{
	unsigned long res;

	switch (vrm->remap_type) {
	case MREMAP_INVALID:
		break;
	case MREMAP_NO_RESIZE:
		/* NO-OP CASE - resizing to the same size. */
		return vrm->addr;
	case MREMAP_SHRINK:
		/*
		 * SHRINK CASE. Can always be done in-place.
		 *
		 * Simply unmap the shrunken portion of the VMA. This does all
		 * the needed commit accounting, and we indicate that the mmap
		 * lock should be dropped.
		 */
#ifdef __SAFE_C__
		res = shrink_vma(vrm, mm, /* drop_lock= */true);
#else
		res = shrink_vma(vrm, /* drop_lock= */true);
#endif
		if (res)
			return res;

		return vrm->addr;
	case MREMAP_EXPAND:
#ifdef __SAFE_C__
		return expand_vma(vrm, mm);
#else
		return expand_vma(vrm);
#endif
	}

	/* Should not be possible. */
	WARN_ON_ONCE(1);
	return -EINVAL;
}

/*
 * Will this operation result in the VMA being expanded or moved and thus need
 * to map a new portion of virtual address space?
 */
static bool vrm_will_map_new(const struct vma_remap_struct *vrm)
{
	if (vrm->remap_type == MREMAP_EXPAND)
		return true;

	if (vrm_implies_new_addr(vrm))
		return true;

	return false;
}

/* Does this remap ONLY move mappings? */
static bool vrm_move_only(struct vma_remap_struct *vrm)
{
	if (!(vrm->flags & MREMAP_FIXED))
		return false;

	if (vrm->old_len != vrm->new_len)
		return false;

	return true;
}

#ifdef __SAFE_C__
static void notify_uffd(struct vma_remap_struct *vrm,
			struct mm_struct *mm, bool failed)
{
#else
static void notify_uffd(struct vma_remap_struct *vrm, bool failed)
{
	struct mm_struct *mm = __safec_current_mm();
#endif

#ifdef __SAFE_C__
	__mremap_notify_uffd(vrm, mm, failed);
#else
	/* Regardless of success/failure, we always notify of any unmaps. */
	userfaultfd_unmap_complete(mm, vrm->uf_unmap_early);
	if (failed)
		mremap_userfaultfd_fail(vrm->uf);
	else
		mremap_userfaultfd_complete(vrm->uf, vrm->addr,
			vrm->new_addr, vrm->old_len);
	userfaultfd_unmap_complete(mm, vrm->uf_unmap);
#endif
}

static bool vma_multi_allowed(struct vm_area_struct *vma)
{
	/*
	 * We can't support moving multiple uffd VMAs as notify requires
	 * mmap lock to be dropped.
	 */
	if (userfaultfd_armed(vma))
		return false;

	/* Known good. */
	if (vma_is_shmem(vma))
		return true;
	if (vma_is_hugetlb(vma))
		return true;
#ifdef __SAFE_C__
	return __mremap_file_unmapped_area_ok(vma);
#else
	/*
	 * Custom get unmapped area might result in MREMAP_FIXED not
	 * being obeyed.
	 */
	if (!vma->vm_file || !vma->vm_file->f_op->get_unmapped_area)
		return true;
	if (vma->vm_file->f_op->get_unmapped_area == thp_get_unmapped_area)
		return true;

	return false;
#endif
}

#ifdef __SAFE_C__
static int check_prep_vma(struct vma_remap_struct *vrm, struct mm_struct *mm)
{
	struct vm_area_struct *__safec_nullable vma = __mremap_vrm_vma(vrm);
#else
static int check_prep_vma(struct vma_remap_struct *vrm)
{
	struct vm_area_struct *vma = vrm->vma;
	struct mm_struct *mm = __safec_current_mm();
#endif
	unsigned long addr = vrm->addr;
	unsigned long old_len, new_len, pgoff;

	if (!vma)
		return -EFAULT;

	/* If mseal()'d, mremap() is prohibited. */
	if (vma_is_sealed(vma))
		return -EPERM;

	/* Align to hugetlb page size, if required. */
	if (vma_is_hugetlb(vma) && !align_hugetlb(vrm))
		return -EINVAL;

	vrm_populate_calculated(vrm);
#ifdef __SAFE_C__
	vma = __mremap_vrm_vma(vrm);
	if (!vma)
		return -EFAULT;
#endif
	/* For convenience, we set new_addr even if VMA won't move. */
	if (!vrm_implies_new_addr(vrm))
		vrm->new_addr = addr;

	/* Below only meaningful if we expand or move a VMA. */
	if (!vrm_will_map_new(vrm))
		return 0;

	old_len = vrm->old_len;
	new_len = vrm->new_len;

	/*
	 * !old_len is a special case where an attempt is made to 'duplicate'
	 * a mapping.  This makes no sense for private mappings as it will
	 * instead create a fresh/new mapping unrelated to the original.  This
	 * is contrary to the basic idea of mremap which creates new mappings
	 * based on the original.  There are no known use cases for this
	 * behavior.  As a result, fail such attempts.
	 */
	if (!old_len && !vma_test_any(vma, VMA_SHARED_BIT, VMA_MAYSHARE_BIT)) {
#ifdef __SAFE_C__
		__mremap_warn_dup_private();
#else
		pr_warn_once("%s (%d): attempted to duplicate a private mapping with mremap.  This is not supported.\n",
			     current->comm, current->pid);
#endif
		return -EINVAL;
	}

	if ((vrm->flags & MREMAP_DONTUNMAP) && vma_is_fixed_mapping(vma))
		return -EINVAL;

	/*
	 * We permit crossing of boundaries for the range being unmapped due to
	 * a shrink.
	 */
	if (vrm->remap_type == MREMAP_SHRINK)
		old_len = new_len;

	/*
	 * We can't remap across the end of VMAs, as another VMA may be
	 * adjacent:
	 *
	 *       addr   vma->vm_end
	 *  |-----.----------|
	 *  |     .          |
	 *  |-----.----------|
	 *        .<--------->xxx>
	 *            old_len
	 *
	 * We also require that vma->vm_start <= addr < vma->vm_end.
	 */
	if (old_len > vma->vm_end - addr)
		return -EFAULT;

	if (new_len == old_len)
		return 0;

	/* We are expanding and the VMA is mlock()'d so we need to populate. */
	if (vma_test(vma, VMA_LOCKED_BIT))
		vrm->populate_expand = true;

	/* Need to be careful about a growing mapping */
	pgoff = linear_page_index(vma, addr);
	if (pgoff + (new_len >> PAGE_SHIFT) < pgoff)
		return -EINVAL;

	if (vma_is_fixed_mapping(vma))
		return -EFAULT;

	if (!mlock_future_ok(mm, vma_test(vma, VMA_LOCKED_BIT), vrm->delta))
		return -EAGAIN;

	if (!may_expand_vm(mm, &vma->flags, vrm->delta >> PAGE_SHIFT))
		return -ENOMEM;

	return 0;
}

/*
 * Are the parameters passed to mremap() valid? If so return 0, otherwise return
 * error.
 */
static unsigned long check_mremap_params(struct vma_remap_struct *vrm)

{
	unsigned long addr = vrm->addr;
	unsigned long flags = vrm->flags;

	/* Ensure no unexpected flag values. */
	if (flags & ~(MREMAP_FIXED | MREMAP_MAYMOVE | MREMAP_DONTUNMAP))
		return -EINVAL;

	/* Start address must be page-aligned. */
	if (offset_in_page(addr))
		return -EINVAL;

	/*
	 * We allow a zero old-len as a special case
	 * for DOS-emu "duplicate shm area" thing. But
	 * a zero new-len is nonsensical.
	 */
	if (!vrm->new_len)
		return -EINVAL;

	/* Is the new length silly? */
#ifdef __SAFE_C__
	if (vrm->new_len > __mremap_task_size())
#else
	if (vrm->new_len > TASK_SIZE)
#endif
		return -EINVAL;

	/* Remainder of checks are for cases with specific new_addr. */
	if (!vrm_implies_new_addr(vrm))
		return 0;

	/* Is the new address silly? */
#ifdef __SAFE_C__
	if (vrm->new_addr > __mremap_task_size() - vrm->new_len)
#else
	if (vrm->new_addr > TASK_SIZE - vrm->new_len)
#endif
		return -EINVAL;

	/* The new address must be page-aligned. */
	if (offset_in_page(vrm->new_addr))
		return -EINVAL;

	/* A fixed address implies a move. */
	if (!(flags & MREMAP_MAYMOVE))
		return -EINVAL;

	/* MREMAP_DONTUNMAP does not allow resizing in the process. */
	if (flags & MREMAP_DONTUNMAP && vrm->old_len != vrm->new_len)
		return -EINVAL;

	/* Target VMA must not overlap source VMA. */
	if (vrm_overlaps(vrm))
		return -EINVAL;

	return 0;
}

#ifdef __SAFE_C__
static unsigned long remap_move(struct vma_remap_struct *vrm,
				struct mm_struct *mm)
#else
static unsigned long remap_move(struct vma_remap_struct *vrm)
#endif
{
	struct vm_area_struct *vma;
	unsigned long start = vrm->addr;
	unsigned long end = vrm->addr + vrm->old_len;
	unsigned long new_addr = vrm->new_addr;
	unsigned long target_addr = new_addr;
	unsigned long res = -EFAULT;
	unsigned long last_end = 0;
	bool seen_vma = false;

#ifdef __SAFE_C__
	struct vma_iterator vmi;

	__mremap_vma_iter_init(&vmi, mm, start);
#else
	VMA_ITERATOR(vmi, __safec_current_mm(), start);
#endif

	/*
	 * When moving VMAs we allow for batched moves across multiple VMAs,
	 * with all VMAs in the input range [addr, addr + old_len) being moved
	 * (and split as necessary).
	 */
	for_each_vma_range(vmi, vma, end) {
		/* Account for start, end not aligned with VMA start, end. */
		unsigned long addr = max(vma->vm_start, start);
		unsigned long len = min(end, vma->vm_end) - addr;
		unsigned long offset, res_vma;
		bool multi_allowed;

		/* No gap permitted at the start of the range. */
		if (!seen_vma && start < vma->vm_start)
			return -EFAULT;

		/*
		 * To sensibly move multiple VMAs, accounting for the fact that
		 * get_unmapped_area() may align even MAP_FIXED moves, we simply
		 * attempt to move such that the gaps between source VMAs remain
		 * consistent in destination VMAs, e.g.:
		 *
		 *           X        Y                       X        Y
		 *         <--->     <->                    <--->     <->
		 * |-------|   |-----| |-----|      |-------|   |-----| |-----|
		 * |   A   |   |  B  | |  C  | ---> |   A'  |   |  B' | |  C' |
		 * |-------|   |-----| |-----|      |-------|   |-----| |-----|
		 *                               new_addr
		 *
		 * So we map B' at A'->vm_end + X, and C' at B'->vm_end + Y.
		 */
		offset = seen_vma ? vma->vm_start - last_end : 0;
		last_end = vma->vm_end;

#ifdef __SAFE_C__
		__mremap_vrm_set_vma(vrm, vma);
#else
		vrm->vma = vma;
#endif
		vrm->addr = addr;
		vrm->new_addr = target_addr + offset;
		vrm->old_len = vrm->new_len = len;

		multi_allowed = vma_multi_allowed(vma);
		if (!multi_allowed) {
			/* This is not the first VMA, abort immediately. */
			if (seen_vma)
				return -EFAULT;
			/* This is the first, but there are more, abort. */
			if (vma->vm_end < end)
				return -EFAULT;
		}

#ifdef __SAFE_C__
		res_vma = check_prep_vma(vrm, mm);
		if (!res_vma)
			res_vma = mremap_to(vrm, mm);
#else
		res_vma = check_prep_vma(vrm);
		if (!res_vma)
			res_vma = mremap_to(vrm);
#endif
		if (IS_ERR_VALUE(res_vma))
			return res_vma;

		if (!seen_vma) {
			VM_WARN_ON_ONCE(multi_allowed && res_vma != new_addr);
			res = res_vma;
		}

		/* mmap lock is only dropped on shrink. */
		VM_WARN_ON_ONCE(!vrm->mmap_locked);
		/* This is a move, no expand should occur. */
		VM_WARN_ON_ONCE(vrm->populate_expand);

		if (vrm->vmi_needs_invalidate) {
			vma_iter_invalidate(&vmi);
			vrm->vmi_needs_invalidate = false;
		}
		seen_vma = true;
		target_addr = res_vma + vrm->new_len;
	}

	return res;
}

#ifdef __SAFE_C__
static unsigned long do_mremap(struct vma_remap_struct *vrm,
			       struct mm_struct *mm)
{
#else
static unsigned long do_mremap(struct vma_remap_struct *vrm)
{
	struct mm_struct *mm = __safec_current_mm();
#endif
	unsigned long res;
	bool failed;

	vrm->old_len = PAGE_ALIGN(vrm->old_len);
	vrm->new_len = PAGE_ALIGN(vrm->new_len);

	res = check_mremap_params(vrm);
	if (res)
		return res;

	if (mmap_write_lock_killable(mm))
		return -EINTR;
	vrm->mmap_locked = true;

#ifdef __SAFE_C__
	if (!check_map_count_against_split_early(vrm, mm)) {
#else
	if (!check_map_count_against_split_early(vrm)) {
#endif
		mmap_write_unlock(mm);
		return -ENOMEM;
	}

	if (vrm_move_only(vrm)) {
#ifdef __SAFE_C__
		res = remap_move(vrm, mm);
#else
		res = remap_move(vrm);
#endif
	} else {
#ifdef __SAFE_C__
		__mremap_vrm_set_vma(vrm, vma_lookup(mm, vrm->addr));
		res = check_prep_vma(vrm, mm);
#else
		vrm->vma = vma_lookup(mm, vrm->addr);
		res = check_prep_vma(vrm);
#endif
		if (res)
			goto out;

		/* Actually execute mremap. */
#ifdef __SAFE_C__
		res = vrm_implies_new_addr(vrm) ? mremap_to(vrm, mm) : mremap_at(vrm, mm);
#else
		res = vrm_implies_new_addr(vrm) ? mremap_to(vrm) : mremap_at(vrm);
#endif
	}

out:
	failed = IS_ERR_VALUE(res);

	if (vrm->mmap_locked)
		mmap_write_unlock(mm);

	/* VMA mlock'd + was expanded, so populated expanded region. */
	if (!failed && vrm->populate_expand)
		mm_populate(vrm->new_addr + vrm->old_len, vrm->delta);

#ifdef __SAFE_C__
	notify_uffd(vrm, mm, failed);
#else
	notify_uffd(vrm, failed);
#endif
	return res;
}

#ifdef __SAFE_C__
__unsafe static __always_inline unsigned long
__mremap_enter(struct vma_remap_struct *vrm)
{
	return do_mremap(vrm, __safec_current_mm());
}
#endif

/*
 * Expand (or shrink) an existing mapping, potentially moving it at the
 * same time (controlled by the MREMAP_MAYMOVE flag and available VM space)
 *
 * MREMAP_FIXED option added 5-Dec-1999 by Benjamin LaHaise
 * This option implies MREMAP_MAYMOVE.
 */
SYSCALL_DEFINE5(mremap, unsigned long, addr, unsigned long, old_len,
		unsigned long, new_len, unsigned long, flags,
		unsigned long, new_addr)
{
	struct vm_userfaultfd_ctx uf = NULL_VM_UFFD_CTX;
	LIST_HEAD(uf_unmap_early);
	LIST_HEAD(uf_unmap);
	/*
	 * There is a deliberate asymmetry here: we strip the pointer tag
	 * from the old address but leave the new address alone. This is
	 * for consistency with mmap(), where we prevent the creation of
	 * aliasing mappings in userspace by leaving the tag bits of the
	 * mapping address intact. A non-zero tag will cause the subsequent
	 * range checks to reject the address as invalid.
	 *
	 * See Documentation/arch/arm64/tagged-address-abi.rst for more
	 * information.
	 */
	struct vma_remap_struct vrm = {
		.addr = untagged_addr(addr),
		.old_len = old_len,
		.new_len = new_len,
		.flags = flags,
		.new_addr = new_addr,

		.uf = &uf,
		.uf_unmap_early = &uf_unmap_early,
		.uf_unmap = &uf_unmap,

		.remap_type = MREMAP_INVALID, /* We set later. */
	};

#ifdef __SAFE_C__
	return __mremap_enter(&vrm);
#else
	return do_mremap(&vrm);
#endif
}

// SPDX-License-Identifier: GPL-2.0
#include <linux/mm.h>
#include <linux/rmap.h>
#include <linux/hugetlb.h>
#include <linux/swap.h>
#include <linux/leafops.h>

#include "internal.h"

static inline bool not_found(struct page_vma_mapped_walk *pvmw)
{
	page_vma_mapped_walk_done(pvmw);
	return false;
}

#ifdef __SAFE_C__
__unsafe static __always_inline pte_t *__safec_pvmw_next_pte(pte_t *pte)
{
	return __unsafe_forge_single(pte_t *, (unsigned long)pte + sizeof(*pte));
}

__unsafe static __always_inline pte_t *
__pvmw_advance_pte(struct page_vma_mapped_walk *pvmw)
{
	pte_t *next_pte = __unsafe_forge_single(pte_t *,
		(unsigned long)pvmw->pte + sizeof(*pvmw->pte));

	pvmw->pte = next_pte;
	return next_pte;
}

static __always_inline struct vm_area_struct *
__pvmw_vma(const struct page_vma_mapped_walk *pvmw)
{
	struct vm_area_struct *vma;

	__unsafe { vma = pvmw->vma; }
	return vma;
}

static __always_inline pmd_t *__safec_nullable
__pvmw_pmd(const struct page_vma_mapped_walk *pvmw)
{
	pmd_t *__safec_nullable pmd;

	__unsafe { pmd = pvmw->pmd; }
	return pmd;
}

static __always_inline pte_t *__safec_nullable
__pvmw_pte(const struct page_vma_mapped_walk *pvmw)
{
	pte_t *__safec_nullable pte;

	__unsafe { pte = pvmw->pte; }
	return pte;
}

static __always_inline spinlock_t *__safec_nullable
__pvmw_ptl(const struct page_vma_mapped_walk *pvmw)
{
	spinlock_t *__safec_nullable ptl;

	__unsafe { ptl = pvmw->ptl; }
	return ptl;
}

static __always_inline void
__pvmw_set_pmd(struct page_vma_mapped_walk *pvmw, pmd_t *__safec_nullable pmd)
{
	__unsafe { pvmw->pmd = pmd; }
}

static __always_inline void
__pvmw_set_pte(struct page_vma_mapped_walk *pvmw, pte_t *__safec_nullable pte)
{
	__unsafe { pvmw->pte = pte; }
}

static __always_inline void
__pvmw_set_ptl(struct page_vma_mapped_walk *pvmw, spinlock_t *__safec_nullable ptl)
{
	__unsafe { pvmw->ptl = ptl; }
}

static __always_inline pte_t
__pvmw_huge_ptep_get(const struct page_vma_mapped_walk *pvmw, pte_t *pte)
{
	pte_t res;

	__unsafe { res = huge_ptep_get(pvmw->vma->vm_mm, pvmw->address, pte); }
	return res;
}

__unsafe static __always_inline spinlock_t *__safec_nullable
__pvmw_map_pte_lock(struct page_vma_mapped_walk *pvmw)
{
	spinlock_t *__single ptl = NULL;
	pte_t *__single pte;

	pte = pte_offset_map_lock(pvmw->vma->vm_mm, pvmw->pmd,
				  pvmw->address, &ptl);
	pvmw->pte = pte;
	pvmw->ptl = ptl;
	if (!pte || !ptl)
		return NULL;
	return ptl;
}

struct __pvmw_ptl_box {
	spinlock_t *__single _Unchecked __safec_nullable ptl;
};

__unsafe static __always_inline spinlock_t *__safec_nullable
__pvmw_map_pte_rw(struct __pvmw_ptl_box *box,
		  struct page_vma_mapped_walk *pvmw, pmd_t *pmdvalp)
{
	spinlock_t *__single ptl = NULL;
	pte_t *__single pte;

	pte = pte_offset_map_rw_nolock(pvmw->vma->vm_mm, pvmw->pmd,
				       pvmw->address, pmdvalp, &ptl);
	pvmw->pte = pte;
	box->ptl = ptl;
	if (!pte || !ptl)
		return NULL;
	return ptl;
}

static __always_inline spinlock_t *__safec_nullable
__pvmw_box_ptl_for(struct page_vma_mapped_walk *pvmw,
		   const struct __pvmw_ptl_box *box)
{
	spinlock_t *__safec_nullable ptl;

	__unsafe { ptl = box->ptl; }
	return ptl;
}

static __always_inline void
__pvmw_box_store(struct __pvmw_ptl_box *box, spinlock_t *__safec_nullable ptl)
{
	__unsafe { box->ptl = ptl; }
}

static __always_inline int
__pvmw_finish_ptl_lock(struct page_vma_mapped_walk *pvmw,
		       struct __pvmw_ptl_box *box, pmd_t pmde)
{
	spinlock_t *__safec_nullable ptl;
	pte_t *__safec_nullable pte;
	pmd_t *__safec_nullable pmd;

	__unsafe {
		ptl = box->ptl;
		pte = pvmw->pte;
		pmd = pvmw->pmd;
	}
	if (!ptl || !pte || !pmd)
		return -1;
	spin_lock(ptl);
	if (unlikely(!pmd_same(pmde, pmdp_get_lockless(pmd)))) {
		pte_unmap_unlock(pte, ptl);
		__unsafe { pvmw->pte = NULL; }
		return 1;
	}
	__unsafe { pvmw->ptl = ptl; }
	return 0;
}

static __always_inline bool
__pvmw_pmd_changed(const struct page_vma_mapped_walk *pvmw, pmd_t *pmdvalp)
{
	bool changed;

	__unsafe {
		changed = !pmd_same(*pmdvalp, pmdp_get_lockless(pvmw->pmd));
	}
	return changed;
}

static __always_inline bool
__pvmw_hugetlb_walk_lock(struct page_vma_mapped_walk *pvmw,
			 unsigned long size)
{
	pte_t *__safec_nullable pte;

	__unsafe {
		struct mm_struct *mm = pvmw->vma->vm_mm;
		struct hstate *hstate = hstate_vma(pvmw->vma);

		pte = hugetlb_walk(pvmw->vma, pvmw->address, size);
		pvmw->pte = pte;
		if (!pte)
			return false;
		pvmw->ptl = huge_pte_lock(hstate, mm, pte);
	}
	return true;
}
#endif

struct _View map_pte_res {
	spinlock_t *__safec_nullable ptl;
	bool mapped;
};

static struct map_pte_res map_pte(struct page_vma_mapped_walk *pvmw,
				  pmd_t *pmdvalp)
{
	bool is_migration;
	pte_t ptent;
#ifdef __SAFE_C__
	pmd_t *__safec_nullable pmd = __pvmw_pmd(pvmw);
#else
	pmd_t *pmd = pvmw->pmd;
#endif
	pte_t *__single pte;
	spinlock_t *__single ptl;
#ifdef __SAFE_C__
	struct __pvmw_ptl_box ptl_box = { 0 };
#endif

	if (!pmd)
		return (struct map_pte_res){ .ptl = NULL, .mapped = false };

	if (pvmw->flags & PVMW_SYNC) {
		/* Use the stricter lookup */
#ifdef __SAFE_C__
		ptl = __pvmw_map_pte_lock(pvmw);
		if (!ptl)
			return (struct map_pte_res){ .ptl = NULL, .mapped = false };
		return (struct map_pte_res){ .ptl = ptl, .mapped = true };
#else
		pte = pte_offset_map_lock(pvmw->vma->vm_mm, pmd,
					  pvmw->address, &ptl);
		pvmw->pte = pte;
		pvmw->ptl = ptl;
		if (!pte || !ptl)
			return (struct map_pte_res){ .ptl = NULL, .mapped = false };
		return (struct map_pte_res){ .ptl = ptl, .mapped = true };
#endif
	}

	is_migration = pvmw->flags & PVMW_MIGRATION;
again:
	/*
	 * It is important to return the ptl corresponding to pte,
	 * in case *pvmw->pmd changes underneath us; so we need to
	 * return it even when choosing not to lock, in case caller
	 * proceeds to loop over next ptes, and finds a match later.
	 * Though, in most cases, page lock already protects this.
	 */
#ifdef __SAFE_C__
	ptl = __pvmw_map_pte_rw(&ptl_box, pvmw, pmdvalp);
	if (!ptl)
		return (struct map_pte_res){ .ptl = NULL, .mapped = false };
	pte = __pvmw_pte(pvmw);
	if (!pte)
		return (struct map_pte_res){ .ptl = NULL, .mapped = false };
#else
	pte = pte_offset_map_rw_nolock(pvmw->vma->vm_mm, pmd,
				       pvmw->address, pmdvalp, &ptl);
	pvmw->pte = pte;
	if (!pte || !ptl)
		return (struct map_pte_res){ .ptl = NULL, .mapped = false };
#endif

	ptent = ptep_get_lockless(pte);

	if (pte_none(ptent)) {
#ifdef __SAFE_C__
		return (struct map_pte_res){ .ptl = __pvmw_box_ptl_for(pvmw, &ptl_box), .mapped = false };
#else
		return (struct map_pte_res){ .ptl = ptl, .mapped = false };
#endif
	} else if (pte_present(ptent)) {
		if (is_migration)
#ifdef __SAFE_C__
			return (struct map_pte_res){ .ptl = __pvmw_box_ptl_for(pvmw, &ptl_box), .mapped = false };
#else
			return (struct map_pte_res){ .ptl = ptl, .mapped = false };
#endif
	} else if (!is_migration) {
		softleaf_t entry;

		/*
		 * Handle un-addressable ZONE_DEVICE memory.
		 *
		 * We get here when we are trying to unmap a private
		 * device page from the process address space. Such
		 * page is not CPU accessible and thus is mapped as
		 * a special swap entry, nonetheless it still does
		 * count as a valid regular mapping for the page
		 * (and is accounted as such in page maps count).
		 *
		 * So handle this special case as if it was a normal
		 * page mapping ie lock CPU page table and return true.
		 *
		 * For more details on device private memory see HMM
		 * (include/linux/hmm.h or mm/hmm.c).
		 */
		entry = softleaf_from_pte(ptent);
		if (!softleaf_is_device_private(entry) &&
		    !softleaf_is_device_exclusive(entry))
#ifdef __SAFE_C__
			return (struct map_pte_res){ .ptl = __pvmw_box_ptl_for(pvmw, &ptl_box), .mapped = false };
#else
			return (struct map_pte_res){ .ptl = ptl, .mapped = false };
#endif
	}
	spin_lock(ptl);
#ifdef __SAFE_C__
	if (unlikely(__pvmw_pmd_changed(pvmw, pmdvalp))) {
#else
	if (unlikely(!pmd_same(*pmdvalp, pmdp_get_lockless(pmd)))) {
#endif
		pte_unmap_unlock(pte, ptl);
		goto again;
	}
#ifdef __SAFE_C__
	__pvmw_set_ptl(pvmw, ptl);
	return (struct map_pte_res){ .ptl = __pvmw_box_ptl_for(pvmw, &ptl_box), .mapped = true };
#else
	pvmw->ptl = ptl;
	return (struct map_pte_res){ .ptl = ptl, .mapped = true };
#endif
}

/**
 * check_pte - check if [pvmw->pfn, @pvmw->pfn + @pvmw->nr_pages) is
 * mapped at the @pvmw->pte
 * @pvmw: page_vma_mapped_walk struct, includes a pair pte and pfn range
 * for checking
 * @pte_nr: the number of small pages described by @pvmw->pte.
 *
 * page_vma_mapped_walk() found a place where pfn range is *potentially*
 * mapped. check_pte() has to validate this.
 *
 * pvmw->pte may point to empty PTE, swap PTE or PTE pointing to
 * arbitrary page.
 *
 * If PVMW_MIGRATION flag is set, returns true if @pvmw->pte contains migration
 * entry that points to [pvmw->pfn, @pvmw->pfn + @pvmw->nr_pages)
 *
 * If PVMW_MIGRATION flag is not set, returns true if pvmw->pte points to
 * [pvmw->pfn, @pvmw->pfn + @pvmw->nr_pages)
 *
 * Otherwise, return false.
 *
 */
static bool check_pte(struct page_vma_mapped_walk *pvmw, unsigned long pte_nr)
{
	unsigned long pfn;
	pte_t ptent;
#ifdef __SAFE_C__
	pte_t *__safec_nullable pte = __pvmw_pte(pvmw);
#else
	pte_t *pte = pvmw->pte;
#endif

	if (!pte)
		return false;

#ifdef __SAFE_C__
	if (vma_is_hugetlb(__pvmw_vma(pvmw)))
		ptent = __pvmw_huge_ptep_get(pvmw, pte);
#else
	if (vma_is_hugetlb(pvmw->vma))
		ptent = huge_ptep_get(pvmw->vma->vm_mm, pvmw->address, pte);
#endif
	else
		ptent = ptep_get(pte);

	if (pvmw->flags & PVMW_MIGRATION) {
		const softleaf_t entry = softleaf_from_pte(ptent);

		if (!softleaf_is_migration(entry))
			return false;

		pfn = softleaf_to_pfn(entry);
	} else if (pte_present(ptent)) {
		pfn = pte_pfn(ptent);
	} else {
		const softleaf_t entry = softleaf_from_pte(ptent);

		/* Handle un-addressable ZONE_DEVICE memory */
		if (!softleaf_is_device_private(entry) &&
		    !softleaf_is_device_exclusive(entry))
			return false;

		pfn = softleaf_to_pfn(entry);
	}

	if ((pfn + pte_nr - 1) < pvmw->pfn)
		return false;
	if (pfn > (pvmw->pfn + pvmw->nr_pages - 1))
		return false;
	return true;
}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
/* Returns true if the two ranges overlap.  Careful to not overflow. */
static bool check_pmd(unsigned long pfn, struct page_vma_mapped_walk *pvmw)
{
	if ((pfn + HPAGE_PMD_NR - 1) < pvmw->pfn)
		return false;
	if (pfn > pvmw->pfn + pvmw->nr_pages - 1)
		return false;
	return true;
}
#else
static bool check_pmd(unsigned long pfn, struct page_vma_mapped_walk *pvmw)
{
	return false;
}
#endif

static void step_forward(struct page_vma_mapped_walk *pvmw, unsigned long size)
{
	pvmw->address = (pvmw->address + size) & ~(size - 1);
	if (!pvmw->address)
		pvmw->address = ULONG_MAX;
}

/**
 * page_vma_mapped_walk - check if @pvmw->pfn is mapped in @pvmw->vma at
 * @pvmw->address
 * @pvmw: pointer to struct page_vma_mapped_walk. page, vma, address and flags
 * must be set. pmd, pte and ptl must be NULL.
 *
 * Returns true if the page is mapped in the vma. @pvmw->pmd and @pvmw->pte point
 * to relevant page table entries. @pvmw->ptl is locked. @pvmw->address is
 * adjusted if needed (for PTE-mapped THPs).
 *
 * If @pvmw->pmd is set but @pvmw->pte is not, you have found PMD-mapped page
 * (usually THP). For PTE-mapped THP, you should run page_vma_mapped_walk() in
 * a loop to find all PTEs that map the THP.
 *
 * For HugeTLB pages, @pvmw->pte is set to the relevant page table entry
 * regardless of which page table level the page is mapped at. @pvmw->pmd is
 * NULL.
 *
 * Returns false if there are no more page table entries for the page in
 * the vma. @pvmw->ptl is unlocked and @pvmw->pte is unmapped.
 *
 * If you need to stop the walk before page_vma_mapped_walk() returned false,
 * use page_vma_mapped_walk_done(). It will do the housekeeping.
 */
bool page_vma_mapped_walk(struct page_vma_mapped_walk *pvmw)
{
#ifdef __SAFE_C__
	struct vm_area_struct *vma = __pvmw_vma(pvmw);
	struct mm_struct *mm = __safec_vma_mm(vma);
#else
	struct vm_area_struct *vma = pvmw->vma;
	struct mm_struct *mm = vma->vm_mm;
#endif
	unsigned long end;
#ifdef __SAFE_C__
	struct __pvmw_ptl_box unlocked_ptl_box = { 0 };
#else
	spinlock_t *ptl;
#endif
	pte_t pteval;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t pmde = {};

	/* The only possible pmd mapping has been handled on last iteration */
#ifdef __SAFE_C__
	if (__pvmw_pmd(pvmw) && !__pvmw_pte(pvmw))
		return not_found(pvmw);

	if (unlikely(vma_is_hugetlb(vma))) {
		struct hstate *hstate = hstate_vma(vma);
		unsigned long size = huge_page_size(hstate);
		unsigned long nr_pages = pages_per_huge_page(hstate);
		/* The only possible mapping was handled on last iteration */
		if (__pvmw_pte(pvmw))
			return not_found(pvmw);
		/*
		 * All callers that get here will already hold the
		 * i_mmap_rwsem.  Therefore, no additional locks need to be
		 * taken before calling hugetlb_walk().
		 */
		if (!__pvmw_hugetlb_walk_lock(pvmw, size))
			return false;

		if (!check_pte(pvmw, nr_pages))
			return not_found(pvmw);
		return true;
	}

	end = vma_address_end(pvmw);
	if (__pvmw_pte(pvmw))
		goto next_pte;
#else
	if (pvmw->pmd && !pvmw->pte)
		return not_found(pvmw);

	if (unlikely(vma_is_hugetlb(vma))) {
		struct hstate *hstate = hstate_vma(vma);
		unsigned long size = huge_page_size(hstate);
		/* The only possible mapping was handled on last iteration */
		if (pvmw->pte)
			return not_found(pvmw);
		/*
		 * All callers that get here will already hold the
		 * i_mmap_rwsem.  Therefore, no additional locks need to be
		 * taken before calling hugetlb_walk().
		 */
		pvmw->pte = hugetlb_walk(vma, pvmw->address, size);
		if (!pvmw->pte)
			return false;

		pvmw->ptl = huge_pte_lock(hstate, mm, pvmw->pte);
		if (!check_pte(pvmw, pages_per_huge_page(hstate)))
			return not_found(pvmw);
		return true;
	}

	end = vma_address_end(pvmw);
	if (pvmw->pte)
		goto next_pte;
#endif
restart:
	do {
#ifdef __SAFE_C__
		vma = __pvmw_vma(pvmw);
		mm = __safec_vma_mm(vma);
#endif
		pgd = pgd_offset(mm, pvmw->address);
		if (!pgd_present(*pgd)) {
			step_forward(pvmw, PGDIR_SIZE);
			continue;
		}
		p4d = p4d_offset(pgd, pvmw->address);
		if (!p4d_present(*p4d)) {
			step_forward(pvmw, P4D_SIZE);
			continue;
		}
		pud = pud_offset(p4d, pvmw->address);
		if (!pud_present(*pud)) {
			step_forward(pvmw, PUD_SIZE);
			continue;
		}

		pmd_t *pmd = pmd_offset(pud, pvmw->address);

#ifdef __SAFE_C__
		__pvmw_set_pmd(pvmw, pmd);
#else
		pvmw->pmd = pmd;
#endif
		/*
		 * Make sure the pmd value isn't cached in a register by the
		 * compiler and used as a stale value after we've observed a
		 * subsequent update.
		 */
		pmde = pmdp_get_lockless(pmd);

		if (IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE) &&
		    (pmd_trans_huge(pmde) || pmd_is_migration_entry(pmde) ||
		    pmd_is_device_private_entry(pmde))) {
#ifdef __SAFE_C__
			spinlock_t *pmd_ptl = pmd_lock(mm, pmd);
			__pvmw_set_ptl(pvmw, pmd_ptl);
#else
			pvmw->ptl = pmd_lock(mm, pmd);
#endif
			pmde = *pmd;
			if (pmd_is_migration_entry(pmde)) {
				softleaf_t entry;

				if (!(pvmw->flags & PVMW_MIGRATION))
					goto next_pmd;
				entry = softleaf_from_pmd(pmde);
				if (!check_pmd(softleaf_to_pfn(entry), pvmw))
					goto next_pmd;
				return true;
			} else if (pmd_is_device_private_entry(pmde)) {
				softleaf_t entry;

				if (pvmw->flags & PVMW_MIGRATION)
					goto next_pmd;
				entry = softleaf_from_pmd(pmde);
				if (!check_pmd(softleaf_to_pfn(entry), pvmw))
					goto next_pmd;
				return true;
			} else if (!pmd_present(pmde)) {
				goto next_pmd;
			}
			if (likely(pmd_trans_huge(pmde))) {
				if (pvmw->flags & PVMW_MIGRATION)
					goto next_pmd;
				if (!check_pmd(pmd_pfn(pmde), pvmw))
					goto next_pmd;
				return true;
			}
			/* THP/device-private pmd was split under us: handle on pte level */
#ifdef __SAFE_C__
			spin_unlock(pmd_ptl);
			__pvmw_set_ptl(pvmw, NULL);
#else
			spin_unlock(pvmw->ptl);
			pvmw->ptl = NULL;
#endif
		} else if (!pmd_present(pmde)) {
#ifdef __SAFE_C__
			if ((pvmw->flags & PVMW_SYNC) &&
			    thp_vma_suitable_order(__pvmw_vma(pvmw), pvmw->address,
						   PMD_ORDER) &&
			    (pvmw->nr_pages >= HPAGE_PMD_NR)) {
				mm = __safec_vma_mm(__pvmw_vma(pvmw));
				sync_with_folio_pmd_zap(mm, pmd);
			}
#else
			if ((pvmw->flags & PVMW_SYNC) &&
			    thp_vma_suitable_order(vma, pvmw->address,
						   PMD_ORDER) &&
			    (pvmw->nr_pages >= HPAGE_PMD_NR))
				sync_with_folio_pmd_zap(mm, pmd);
#endif

			goto next_pmd;
		}
		{
			struct map_pte_res mres = map_pte(pvmw, &pmde);

#ifdef __SAFE_C__
			__pvmw_box_store(&unlocked_ptl_box, mres.ptl);
#else
			ptl = mres.ptl;
#endif
			if (!mres.mapped) {
#ifdef __SAFE_C__
				if (!__pvmw_pte(pvmw))
#else
				if (!pvmw->pte)
#endif
					goto restart;
				goto next_pte;
			}
		}
this_pte:
		if (check_pte(pvmw, 1))
			return true;
next_pte:
		do {
#ifdef __SAFE_C__
			pte_t *__safec_nullable pte = __pvmw_pte(pvmw);
			spinlock_t *__safec_nullable cur_ptl;
#else
			pte_t *pte = pvmw->pte;
#endif

			pvmw->address += PAGE_SIZE;
			if (pvmw->address >= end)
				return not_found(pvmw);
			/* Did we cross page table boundary? */
			if ((pvmw->address & (PMD_SIZE - PAGE_SIZE)) == 0) {
#ifdef __SAFE_C__
				cur_ptl = __pvmw_ptl(pvmw);
				if (cur_ptl) {
					spin_unlock(cur_ptl);
					__pvmw_set_ptl(pvmw, NULL);
				}
				pte = __pvmw_pte(pvmw);
				if (pte)
					pte_unmap(pte);
				__pvmw_set_pte(pvmw, NULL);
#else
				if (pvmw->ptl) {
					spin_unlock(pvmw->ptl);
					pvmw->ptl = NULL;
				}
				if (pte)
					pte_unmap(pte);
				pvmw->pte = NULL;
#endif
				pvmw->flags |= PVMW_PGTABLE_CROSSED;
				goto restart;
			}
			if (!pte)
				return not_found(pvmw);
#ifdef __SAFE_C__
			{
				pte_t *next_pte = __pvmw_advance_pte(pvmw);

				if (!__pvmw_ptl(pvmw))
					pteval = ptep_get_lockless(next_pte);
				else
					pteval = ptep_get(next_pte);
			}
#else
			pte++;
			pvmw->pte = pte;
			if (!pvmw->ptl)
				pteval = ptep_get_lockless(pte);
			else
				pteval = ptep_get(pte);
#endif
		} while (pte_none(pteval));

#ifdef __SAFE_C__
		if (!__pvmw_ptl(pvmw)) {
			int rc = __pvmw_finish_ptl_lock(pvmw, &unlocked_ptl_box, pmde);

			if (rc < 0)
				return not_found(pvmw);
			if (rc > 0)
				goto restart;
		}
#else
		if (!pvmw->ptl) {
			pte_t *pte = pvmw->pte;
			pmd_t *pmd = pvmw->pmd;

			if (!ptl || !pte || !pmd)
				return not_found(pvmw);
			spin_lock(ptl);
			if (unlikely(!pmd_same(pmde, pmdp_get_lockless(pmd)))) {
				pte_unmap_unlock(pte, ptl);
				pvmw->pte = NULL;
				goto restart;
			}
			pvmw->ptl = ptl;
		}
#endif
		goto this_pte;
next_pmd:
		/*
		 * A large folio can be PTE-mapped across PMDs, so a
		 * nonmatching PMD does not end the walk.
		 */
#ifdef __SAFE_C__
		{
			spinlock_t *__safec_nullable cur_ptl = __pvmw_ptl(pvmw);

			if (cur_ptl) {
				spin_unlock(cur_ptl);
				__pvmw_set_ptl(pvmw, NULL);
			}
			__pvmw_set_pmd(pvmw, NULL);
		}
#else
		if (pvmw->ptl) {
			spin_unlock(pvmw->ptl);
			pvmw->ptl = NULL;
		}
		pvmw->pmd = NULL;
#endif
		step_forward(pvmw, PMD_SIZE);
	} while (pvmw->address < end);

	return false;
}

#ifdef CONFIG_MEMORY_FAILURE
/**
 * page_mapped_in_vma - check whether a page is really mapped in a VMA
 * @page: the page to test
 * @vma: the VMA to test
 *
 * Return: The address the page is mapped at if the page is in the range
 * covered by the VMA and present in the page table.  If the page is
 * outside the VMA or not present, returns -EFAULT.
 * Only valid for normal file or anonymous VMAs.
 */
unsigned long page_mapped_in_vma(const struct page *page,
		struct vm_area_struct *vma)
{
	const struct folio *folio = page_folio(page);
	const pgoff_t pgoff = page_pgoff(folio, page);
	struct page_vma_mapped_walk pvmw = {
		.pfn = page_to_pfn(page),
		.nr_pages = 1,
		.vma = vma,
		.flags = PVMW_SYNC,
	};

	if (folio_test_anon(folio))
		pvmw.address = vma_anon_address(vma, pgoff, 1);
	else
		pvmw.address = vma_filebacked_address(vma, pgoff, 1);
	if (pvmw.address == -EFAULT)
		goto out;
	if (!page_vma_mapped_walk(&pvmw))
		return -EFAULT;
	page_vma_mapped_walk_done(&pvmw);
out:
	return pvmw.address;
}
#endif

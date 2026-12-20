// SPDX-License-Identifier: GPL-2.0
/*
 *	linux/mm/mlock.c
 *
 *  (C) Copyright 1995 Linus Torvalds
 *  (C) Copyright 2002 Christoph Hellwig
 */

#include <linux/capability.h>
#include <linux/mman.h>
#include <linux/mm.h>
#include <linux/sched/user.h>
#include <linux/swap.h>
#include <linux/swapops.h>
#include <linux/pagemap.h>
#include <linux/folio_batch.h>
#include <linux/pagewalk.h>
#include <linux/mempolicy.h>
#include <linux/syscalls.h>
#include <linux/sched.h>
#include <linux/export.h>
#include <linux/rmap.h>
#include <linux/mmzone.h>
#include <linux/hugetlb.h>
#include <linux/memcontrol.h>
#include <linux/mm_inline.h>
#include <linux/secretmem.h>

#include "internal.h"

struct mlock_fbatch {
	local_lock_t lock;
	struct folio_batch fbatch;
};

static DEFINE_PER_CPU(struct mlock_fbatch, mlock_fbatch) = {
	.lock = INIT_LOCAL_LOCK(lock),
};

bool can_do_mlock(void)
{
	if (rlimit(RLIMIT_MEMLOCK) != 0)
		return true;
	if (capable(CAP_IPC_LOCK))
		return true;
	return false;
}
EXPORT_SYMBOL(can_do_mlock);

/*
 * Mlocked folios are marked with the PG_mlocked flag for efficient testing
 * in vmscan and, possibly, the fault path; and to support semi-accurate
 * statistics.
 *
 * An mlocked folio [folio_test_mlocked(folio)] is unevictable.  As such, it
 * will be ostensibly placed on the LRU "unevictable" list (actually no such
 * list exists), rather than the [in]active lists. PG_unevictable is set to
 * indicate the unevictable state.
 */

#ifdef __SAFE_C__
__unsafe static __always_inline struct lruvec *
__mlock_lruvec_relock_irq(struct lruvec *__safec_nullable lruvec,
			  struct folio *folio)
{
	return folio_lruvec_relock_irq(folio, lruvec);
}
#endif

static struct lruvec *__safec_nullable __mlock_folio(
		struct lruvec *__safec_nullable lruvec, struct folio *folio)
{
	/* There is nothing more we can do while it's off LRU */
	if (!folio_test_clear_lru(folio))
		return lruvec;

#ifdef __SAFE_C__
	lruvec = __mlock_lruvec_relock_irq(lruvec, folio);
#else
	lruvec = folio_lruvec_relock_irq(folio, lruvec);
#endif

	if (unlikely(folio_evictable(folio))) {
		/*
		 * This is a little surprising, but quite possible: PG_mlocked
		 * must have got cleared already by another CPU.  Could this
		 * folio be unevictable?  I'm not sure, but move it now if so.
		 */
		if (folio_test_unevictable(folio)) {
			lruvec_del_folio(lruvec, folio);
			folio_clear_unevictable(folio);
			lruvec_add_folio(lruvec, folio);

			__count_vm_events(UNEVICTABLE_PGRESCUED,
					  folio_nr_pages(folio));
		}
		goto out;
	}

	if (folio_test_unevictable(folio)) {
		if (folio_test_mlocked(folio)) {
			__unsafe { folio->mlock_count++; }
		}
		goto out;
	}

	lruvec_del_folio(lruvec, folio);
	folio_clear_active(folio);
	folio_set_unevictable(folio);
	__unsafe { folio->mlock_count = !!folio_test_mlocked(folio); }
	lruvec_add_folio(lruvec, folio);
	__count_vm_events(UNEVICTABLE_PGCULLED, folio_nr_pages(folio));
out:
	folio_set_lru(folio);
	return lruvec;
}

static struct lruvec *__mlock_new_folio(
		struct lruvec *__safec_nullable lruvec, struct folio *folio)
{
	VM_BUG_ON_FOLIO(folio_test_lru(folio), folio);

#ifdef __SAFE_C__
	lruvec = __mlock_lruvec_relock_irq(lruvec, folio);
#else
	lruvec = folio_lruvec_relock_irq(folio, lruvec);
#endif

	/* As above, this is a little surprising, but possible */
	if (unlikely(folio_evictable(folio)))
		goto out;

	folio_set_unevictable(folio);
	__unsafe { folio->mlock_count = !!folio_test_mlocked(folio); }
	__count_vm_events(UNEVICTABLE_PGCULLED, folio_nr_pages(folio));
out:
	lruvec_add_folio(lruvec, folio);
	folio_set_lru(folio);
	return lruvec;
}

static struct lruvec *__safec_nullable __munlock_folio(
		struct lruvec *__safec_nullable lruvec, struct folio *folio)
{
	int nr_pages = folio_nr_pages(folio);
	bool isolated = false;

	if (!folio_test_clear_lru(folio))
		goto munlock;

	isolated = true;
#ifdef __SAFE_C__
	lruvec = __mlock_lruvec_relock_irq(lruvec, folio);
#else
	lruvec = folio_lruvec_relock_irq(folio, lruvec);
#endif

	if (folio_test_unevictable(folio)) {
		/* Then mlock_count is maintained, but might undercount */
		__unsafe {
			if (folio->mlock_count)
				folio->mlock_count--;
			if (folio->mlock_count)
				goto out;
		}
	}
	/* else assume that was the last mlock: reclaim will fix it if not */

munlock:
	if (folio_test_clear_mlocked(folio)) {
		zone_stat_mod_folio(folio, NR_MLOCK, -nr_pages);
		if (isolated || !folio_test_unevictable(folio))
			__count_vm_events(UNEVICTABLE_PGMUNLOCKED, nr_pages);
		else
			__count_vm_events(UNEVICTABLE_PGSTRANDED, nr_pages);
	}

	/* folio_evictable() has to be checked *after* clearing Mlocked */
	if (isolated && lruvec && folio_test_unevictable(folio) &&
	    folio_evictable(folio)) {
		lruvec_del_folio(lruvec, folio);
		folio_clear_unevictable(folio);
		lruvec_add_folio(lruvec, folio);
		__count_vm_events(UNEVICTABLE_PGRESCUED, nr_pages);
	}
out:
	if (isolated)
		folio_set_lru(folio);
	return lruvec;
}

/*
 * Flags held in the low bits of a struct folio pointer on the mlock_fbatch.
 */
#define LRU_FOLIO 0x1
#define NEW_FOLIO 0x2
#ifdef __SAFE_C__
__unsafe static __always_inline struct folio *mlock_lru(struct folio *folio)
{
	return __unsafe_forge_single(struct folio *,
				     (unsigned long)folio + LRU_FOLIO);
}

__unsafe static __always_inline struct folio *mlock_new(struct folio *folio)
{
	return __unsafe_forge_single(struct folio *,
				     (unsigned long)folio + NEW_FOLIO);
}

__unsafe static __always_inline unsigned int
__mlock_fbatch_count(const struct folio_batch *fbatch)
{
	return folio_batch_count(fbatch);
}

__unsafe static __always_inline struct folio *
__mlock_pop_batch_folio(struct folio_batch *fbatch, int i, unsigned long *mlock_out)
{
	struct folio *folio = fbatch->folios[i];
	unsigned long mlock = (unsigned long)folio & (LRU_FOLIO | NEW_FOLIO);

	folio = __unsafe_forge_single(struct folio *, (unsigned long)folio - mlock);
	fbatch->folios[i] = folio;
	*mlock_out = mlock;
	return folio;
}
#else
static inline struct folio *mlock_lru(struct folio *folio)
{
	return (struct folio *)((unsigned long)folio + LRU_FOLIO);
}

static inline struct folio *mlock_new(struct folio *folio)
{
	return (struct folio *)((unsigned long)folio + NEW_FOLIO);
}
#endif

/*
 * mlock_folio_batch() is derived from folio_batch_move_lru(): perhaps that can
 * make use of such folio pointer flags in future, but for now just keep it for
 * mlock.  We could use three separate folio batches instead, but one feels
 * better (munlocking a full folio batch does not need to drain mlocking folio
 * batches first).
 */
static void mlock_folio_batch(struct folio_batch *fbatch)
{
#ifdef __SAFE_C__
	struct lruvec *__single __safec_nullable lruvec = 0;
	struct folio *__single folio;
#else
	struct lruvec *lruvec = NULL;
	struct folio *folio;
#endif
	unsigned long mlock;
	int i;

#ifdef __SAFE_C__
	for (i = 0; i < __mlock_fbatch_count(fbatch); i++) {
		folio = __mlock_pop_batch_folio(fbatch, i, &mlock);
#else
	for (i = 0; i < folio_batch_count(fbatch); i++) {
		folio = fbatch->folios[i];
		mlock = (unsigned long)folio & (LRU_FOLIO | NEW_FOLIO);
		folio = (struct folio *)((unsigned long)folio - mlock);
		fbatch->folios[i] = folio;
#endif

		if (mlock & LRU_FOLIO)
			lruvec = __mlock_folio(lruvec, folio);
		else if (mlock & NEW_FOLIO)
			lruvec = __mlock_new_folio(lruvec, folio);
		else
			lruvec = __munlock_folio(lruvec, folio);
	}

	if (lruvec)
		lruvec_unlock_irq(lruvec);
	folios_put(fbatch);
}

#ifdef __SAFE_C__
__unsafe static __always_inline void __mlock_drain_local_fbatch(void)
{
	struct folio_batch *fbatch = this_cpu_ptr(&mlock_fbatch.fbatch);

	if (folio_batch_count(fbatch))
		mlock_folio_batch(fbatch);
}

__unsafe static __always_inline void __mlock_drain_remote_fbatch(int cpu)
{
	struct folio_batch *fbatch = &per_cpu(mlock_fbatch.fbatch, cpu);

	if (folio_batch_count(fbatch))
		mlock_folio_batch(fbatch);
}

__unsafe static __always_inline bool __mlock_need_drain(int cpu)
{
	return folio_batch_count(&per_cpu(mlock_fbatch.fbatch, cpu));
}

__unsafe static __always_inline void
__mlock_batch_add_this_cpu(struct folio *folio, unsigned long tag)
{
	struct folio_batch *fbatch = this_cpu_ptr(&mlock_fbatch.fbatch);
	struct folio *tagged = tag ? __unsafe_forge_single(struct folio *,
					(unsigned long)folio + tag) : folio;

	if (!folio_batch_add(fbatch, tagged) ||
	    !folio_may_be_lru_cached(folio) || lru_cache_disabled())
		mlock_folio_batch(fbatch);
}
#endif

void mlock_drain_local(void)
{
	local_lock(&mlock_fbatch.lock);
#ifdef __SAFE_C__
	__mlock_drain_local_fbatch();
#else
	{
		struct folio_batch *fbatch = this_cpu_ptr(&mlock_fbatch.fbatch);
		if (folio_batch_count(fbatch))
			mlock_folio_batch(fbatch);
	}
#endif
	local_unlock(&mlock_fbatch.lock);
}

void mlock_drain_remote(int cpu)
{
	WARN_ON_ONCE(cpu_online(cpu));
#ifdef __SAFE_C__
	__mlock_drain_remote_fbatch(cpu);
#else
	{
		struct folio_batch *fbatch = &per_cpu(mlock_fbatch.fbatch, cpu);
		if (folio_batch_count(fbatch))
			mlock_folio_batch(fbatch);
	}
#endif
}

bool need_mlock_drain(int cpu)
{
#ifdef __SAFE_C__
	return __mlock_need_drain(cpu);
#else
	return folio_batch_count(&per_cpu(mlock_fbatch.fbatch, cpu));
#endif
}

/**
 * mlock_folio - mlock a folio already on (or temporarily off) LRU
 * @folio: folio to be mlocked.
 */
void mlock_folio(struct folio *folio)
{
	local_lock(&mlock_fbatch.lock);

	if (!folio_test_set_mlocked(folio)) {
		int nr_pages = folio_nr_pages(folio);

		zone_stat_mod_folio(folio, NR_MLOCK, nr_pages);
		__count_vm_events(UNEVICTABLE_PGMLOCKED, nr_pages);
	}

	folio_get(folio);
#ifdef __SAFE_C__
	__mlock_batch_add_this_cpu(folio, LRU_FOLIO);
#else
	{
		struct folio_batch *fbatch = this_cpu_ptr(&mlock_fbatch.fbatch);
		if (!folio_batch_add(fbatch, mlock_lru(folio)) ||
		    !folio_may_be_lru_cached(folio) || lru_cache_disabled())
			mlock_folio_batch(fbatch);
	}
#endif
	local_unlock(&mlock_fbatch.lock);
}

/**
 * mlock_new_folio - mlock a newly allocated folio not yet on LRU
 * @folio: folio to be mlocked, either normal or a THP head.
 */
void mlock_new_folio(struct folio *folio)
{
	int nr_pages = folio_nr_pages(folio);

	local_lock(&mlock_fbatch.lock);
	folio_set_mlocked(folio);

	zone_stat_mod_folio(folio, NR_MLOCK, nr_pages);
	__count_vm_events(UNEVICTABLE_PGMLOCKED, nr_pages);

	folio_get(folio);
#ifdef __SAFE_C__
	__mlock_batch_add_this_cpu(folio, NEW_FOLIO);
#else
	{
		struct folio_batch *fbatch = this_cpu_ptr(&mlock_fbatch.fbatch);
		if (!folio_batch_add(fbatch, mlock_new(folio)) ||
		    !folio_may_be_lru_cached(folio) || lru_cache_disabled())
			mlock_folio_batch(fbatch);
	}
#endif
	local_unlock(&mlock_fbatch.lock);
}

/**
 * munlock_folio - munlock a folio
 * @folio: folio to be munlocked, either normal or a THP head.
 */
void munlock_folio(struct folio *folio)
{
	local_lock(&mlock_fbatch.lock);
	/*
	 * folio_test_clear_mlocked(folio) must be left to __munlock_folio(),
	 * which will check whether the folio is multiply mlocked.
	 */
	folio_get(folio);
#ifdef __SAFE_C__
	__mlock_batch_add_this_cpu(folio, 0);
#else
	{
		struct folio_batch *fbatch = this_cpu_ptr(&mlock_fbatch.fbatch);
		if (!folio_batch_add(fbatch, folio) ||
		    !folio_may_be_lru_cached(folio) || lru_cache_disabled())
			mlock_folio_batch(fbatch);
	}
#endif
	local_unlock(&mlock_fbatch.lock);
}

static inline unsigned int folio_mlock_step(struct folio *folio,
		pte_t *pte, unsigned long addr, unsigned long end)
{
	unsigned int count = (end - addr) >> PAGE_SHIFT;
	pte_t ptent = ptep_get(pte);

	if (!folio_test_large(folio))
		return 1;

	return folio_pte_batch(folio, pte, ptent, count);
}

#ifdef __SAFE_C__
__unsafe static inline bool __mlock_folio_within_range(const struct folio *folio,
		const struct vm_area_struct *vma, unsigned long start,
		unsigned long end)
{
	return folio_within_range((struct folio *)folio,
				  (struct vm_area_struct *)vma, start, end);
}
#endif

static inline bool allow_mlock(const struct folio *folio,
		const struct vm_area_struct *vma, unsigned long start,
		unsigned long end, unsigned int step)
{
	/* folio_within_range() cannot take KSM, but any small folio is OK */
	if (!folio_test_large(folio))
		return true;

	/* folio not in range [start, end), skip mlock */
#ifdef __SAFE_C__
	if (!__mlock_folio_within_range(folio, vma, start, end))
#else
	if (!folio_within_range((struct folio *)folio,
				(struct vm_area_struct *)vma, start, end))
#endif
		return false;

	/* folio is not fully mapped, skip mlock */
	if (step != folio_nr_pages(folio))
		return false;

	return true;
}

#ifdef __SAFE_C__
static __always_inline bool __mlock_walk_lock(const struct mm_walk *walk)
{
	bool lock;

	__unsafe { lock = walk->private; }
	return lock;
}

struct __mlock_ptl_box {
	spinlock_t *__single _Unchecked __safec_nullable ptl;
};

__unsafe static __always_inline pte_t *__safec_nullable
__mlock_pte_map_lock(pmd_t *pmd, struct vm_area_struct *vma, unsigned long addr,
		     struct __mlock_ptl_box *box)
{
	spinlock_t *__single ptl = NULL;
	pte_t *__single __safec_nullable pte = pte_offset_map_lock(vma->vm_mm, pmd, addr, &ptl);

	box->ptl = ptl;
	return pte;
}

static __always_inline void
__mlock_box_unlock(struct __mlock_ptl_box *box)
{
	__unsafe {
		if (box->ptl)
			spin_unlock(box->ptl);
	}
}

static __always_inline struct vm_area_struct *
__mlock_walk_vma(const struct mm_walk *walk)
{
	struct vm_area_struct *vma;

	__unsafe { vma = walk->vma; }
	return vma;
}

__unsafe static __always_inline spinlock_t *_Static __safec_nullable
__mlock_pmd_trans_huge_lock(pmd_t *pmd, struct vm_area_struct *vma)
{
	return pmd_trans_huge_lock(pmd, vma);
}

__unsafe static __always_inline bool
__mlock_is_err_vma(const struct vm_area_struct *vma)
{
	return IS_ERR(vma);
}

__unsafe static __always_inline long
__mlock_ptr_err_vma(const struct vm_area_struct *vma)
{
	return PTR_ERR(vma);
}

static __always_inline struct vm_area_struct *__safec_nullable
__mlock_get_prev(struct vm_area_struct *_Unchecked __safec_nullable *pprev)
{
	struct vm_area_struct *__safec_nullable p;

	__unsafe { p = *pprev; }
	return p;
}

static __always_inline void
__mlock_set_prev(struct vm_area_struct *_Unchecked __safec_nullable *pprev,
		 struct vm_area_struct *__safec_nullable vma)
{
	__unsafe { *pprev = vma; }
}

__unsafe static __always_inline pte_t *
__mlock_pte_add(pte_t *pte, unsigned int off)
{
	return __unsafe_forge_single(pte_t *,
		(unsigned long)pte + (unsigned long)off * sizeof(*pte));
}

static __always_inline struct vm_area_struct *
__mlock_vma_modify_flags(struct vm_area_struct *vma,
			 struct vma_iterator *_Unchecked vmi,
			 struct vm_area_struct *__safec_nullable prev,
			 unsigned long start, unsigned long end,
			 vma_flags_t *new_vma_flags)
{
	struct vm_area_struct *res;

	__unsafe {
		res = vma_modify_flags(vmi, prev, vma, start, end, new_vma_flags);
	}
	return res;
}

__unsafe static __always_inline struct folio *_Static
__mlock_pmd_folio(pmd_t pmd)
{
	return pmd_folio(pmd);
}

__unsafe static __always_inline void
__mlock_walk_vma_pages(struct vm_area_struct *vma, unsigned long start,
		       unsigned long end, const struct mm_walk_ops *ops,
		       bool lock)
{
	walk_page_range_vma(vma, start, end, ops,
			    __unsafe_forge_single(void *, (unsigned long)lock));
}

static __always_inline void
__mlock_vma_iter_init(struct vma_iterator *vmi, struct mm_struct *mm,
		      unsigned long addr)
{
	__unsafe {
		vmi->mas.tree = &mm->mm_mt;
		vmi->mas.index = addr;
		vmi->mas.node = NULL;
		vmi->mas.status = ma_start;
	}
}

__unsafe static __always_inline void __mlock_mm_populate_all(void)
{
	mm_populate(0, TASK_SIZE);
}
#endif

static int mlock_pte_range(pmd_t *pmd, unsigned long addr,
			   unsigned long end, struct mm_walk *walk)

{
#ifdef __SAFE_C__
	struct vm_area_struct *vma = __mlock_walk_vma(walk);
	const bool lock = __mlock_walk_lock(walk);
	spinlock_t *__single __safec_nullable ptl;
	struct __mlock_ptl_box ptl_box = { 0 };
#else
	struct vm_area_struct *vma = walk->vma;
	const bool lock = walk->private;
	spinlock_t *ptl;
#endif
	pte_t *start_pte, *pte;
	pte_t ptent;
	struct folio *folio;
	unsigned int step = 1;
	unsigned long start = addr;

#ifdef __SAFE_C__
	ptl = __mlock_pmd_trans_huge_lock(pmd, vma);
#else
	ptl = pmd_trans_huge_lock(pmd, vma);
#endif
	if (ptl) {
		if (!pmd_present(*pmd))
			goto out;
		if (is_huge_zero_pmd(*pmd))
			goto out;
#ifdef __SAFE_C__
		folio = __mlock_pmd_folio(*pmd);
#else
		folio = pmd_folio(*pmd);
#endif
		if (folio_is_zone_device(folio))
			goto out;
		if (lock)
			mlock_folio(folio);
		else
			munlock_folio(folio);
		goto out;
	}

#ifdef __SAFE_C__
	start_pte = __mlock_pte_map_lock(pmd, vma, addr, &ptl_box);
#else
	start_pte = pte_offset_map_lock(vma->vm_mm, pmd, addr, &ptl);
#endif
	if (!start_pte) {
		walk->action = ACTION_AGAIN;
		return 0;
	}

	for (pte = start_pte; addr != end; pte++, addr += PAGE_SIZE) {
		ptent = ptep_get(pte);
		if (!pte_present(ptent))
			continue;
		folio = vm_normal_folio(vma, addr, ptent);
		if (!folio || folio_is_zone_device(folio))
			continue;

		step = folio_mlock_step(folio, pte, addr, end);
		if (lock && !allow_mlock(folio, vma, start, end, step))
			goto next_entry;

		if (lock)
			mlock_folio(folio);
		else
			munlock_folio(folio);

next_entry:
#ifdef __SAFE_C__
		pte = __mlock_pte_add(pte, step - 1);
#else
		pte += step - 1;
#endif
		addr += (step - 1) << PAGE_SHIFT;
	}
	pte_unmap(start_pte);
#ifdef __SAFE_C__
	__mlock_box_unlock(&ptl_box);
	cond_resched();
	return 0;
#endif
out:
	if (ptl)
		spin_unlock(ptl);
	cond_resched();
	return 0;
}

/*
 * mlock_vma_pages_range() - mlock any pages already in the range,
 *                           or munlock all pages in the range.
 * @vma - vma containing range to be mlock()ed or munlock()ed
 * @start - start address in @vma of the range
 * @end - end of range in @vma
 * @new_vma_flags - the new set of flags for @vma.
 *
 * Called for mlock(), mlock2() and mlockall(), to set @vma VMA_LOCKED_BIT;
 * called for munlock() and munlockall(), to clear VMA_LOCKED_BIT from @vma.
 */
static void mlock_vma_pages_range(struct vm_area_struct *vma,
	unsigned long start, unsigned long end,
	vma_flags_t *new_vma_flags)
{
	static const struct mm_walk_ops mlock_walk_ops = {
		.pmd_entry = mlock_pte_range,
		.walk_lock = PGWALK_WRLOCK_VERIFY,
	};
	const bool lock = vma_flags_test(new_vma_flags, VMA_LOCKED_BIT);
	vma_flags_t walk_flags = *new_vma_flags;

	/*
	 * LOCKONFAULT without LOCKED never otherwise occurs: it marks a walk in
	 * progress so that rmap-side callers, which test VMA_LOCKED_BIT, do not
	 * count folios, while try_to_unmap_one(), which tests VMA_LOCKED_MASK,
	 * still refuses to unmap them.
	 */
	if (lock) {
		vma_flags_clear(&walk_flags, VMA_LOCKED_BIT);
		vma_flags_set(&walk_flags, VMA_LOCKONFAULT_BIT);
	}

	vma_start_write(vma);
	vma_overwrite_flags(vma, walk_flags);

	lru_add_drain();
#ifdef __SAFE_C__
	__mlock_walk_vma_pages(vma, start, end, &mlock_walk_ops, lock);
#else
	walk_page_range_vma(vma, start, end, &mlock_walk_ops, (void *)lock);
#endif
	lru_add_drain();

	if (lock)
		vma_overwrite_flags(vma, *new_vma_flags);
}

/*
 * mlock_fixup  - handle mlock[all]/munlock[all] requests.
 *
 * Filters out "special" vmas -- VMA_LOCKED_BIT never gets set for these, and
 * munlock is a no-op.  However, for some special vmas, we go ahead and
 * populate the ptes.
 *
 * For vmas that pass the filters, merge/split as appropriate.
 */
struct _View mlock_fixup_res {
	struct vm_area_struct *__safec_nullable prev;
	int err;
};

static struct mlock_fixup_res
#ifdef __SAFE_C__
mlock_fixup(struct vma_iterator *_Unchecked vmi, struct vm_area_struct *vma,
	    struct vm_area_struct *__safec_nullable prev, unsigned long start,
	    unsigned long end, vma_flags_t *new_vma_flags)
{
	const vma_flags_t old_vma_flags = vma->flags;
	struct mm_struct *mm;
#else
mlock_fixup(struct vma_iterator *vmi, struct vm_area_struct *vma,
	    struct vm_area_struct *__safec_nullable prev, unsigned long start,
	    unsigned long end, vma_flags_t *new_vma_flags)
{
	const vma_flags_t old_vma_flags = vma->flags;
	struct mm_struct *mm = vma->vm_mm;
#endif
	long nr_pages;
	int ret = 0;

	if (vma_flags_same_pair(&old_vma_flags, new_vma_flags) ||
	    vma_is_secretmem(vma) || !vma_supports_mlock(vma)) {
		/*
		 * Don't set VMA_LOCKED_BIT or VMA_LOCKONFAULT_BIT and don't
		 * count.  For secretmem, don't allow the memory to be unlocked.
		 */
		goto out;
	}

#ifdef __SAFE_C__
	vma = __mlock_vma_modify_flags(vma, vmi, prev, start, end, new_vma_flags);
	if (__mlock_is_err_vma(vma)) {
		ret = __mlock_ptr_err_vma(vma);
		goto out;
	}
	mm = __safec_vma_mm(vma);
#else
	vma = vma_modify_flags(vmi, prev, vma, start, end, new_vma_flags);
	if (IS_ERR(vma)) {
		ret = PTR_ERR(vma);
		goto out;
	}
#endif

	/*
	 * Keep track of amount of locked VM.
	 */
	nr_pages = (end - start) >> PAGE_SHIFT;
	if (!vma_flags_test(new_vma_flags, VMA_LOCKED_BIT))
		nr_pages = -nr_pages;
	else if (vma_flags_test(&old_vma_flags, VMA_LOCKED_BIT))
		nr_pages = 0;
	mm->locked_vm += nr_pages;

	/*
	 * vm_flags is protected by the mmap_lock held in write mode.
	 * It's okay if try_to_unmap_one unmaps a page just after we
	 * set VMA_LOCKED_BIT, populate_vma_page_range will bring it back.
	 */
	if (vma_flags_test(new_vma_flags, VMA_LOCKED_BIT) &&
	    vma_flags_test(&old_vma_flags, VMA_LOCKED_BIT)) {
		/* No work to do, and mlocking twice would be wrong */
		vma_start_write(vma);
		vma_overwrite_flags(vma, *new_vma_flags);
	} else {
		mlock_vma_pages_range(vma, start, end, new_vma_flags);
	}
out:
	return (struct mlock_fixup_res){ .prev = vma, .err = ret };
}

#ifdef __SAFE_C__
static int apply_vma_lock_flags(struct mm_struct *mm, unsigned long start,
				size_t len, const vma_flags_t *flags)
{
	unsigned long nstart, end, tmp;
	struct vm_area_struct *vma;
	struct vm_area_struct *__single _Unchecked __safec_nullable prev;
	struct vma_iterator vmi;

	__mlock_vma_iter_init(&vmi, mm, start);
#else
static int apply_vma_lock_flags(unsigned long start, size_t len,
				const vma_flags_t *flags)
{
	unsigned long nstart, end, tmp;
	struct vm_area_struct *vma, *prev;
	VMA_ITERATOR(vmi, __safec_current_mm(), start);
#endif

	VM_BUG_ON(offset_in_page(start));
	VM_BUG_ON(len != PAGE_ALIGN(len));
	end = start + len;
	if (end < start)
		return -EINVAL;
	if (end == start)
		return 0;
	vma = vma_iter_load(&vmi);
	if (!vma)
		return -ENOMEM;

#ifdef __SAFE_C__
	tmp = vma->vm_start;
	if (start > tmp) {
		__mlock_set_prev(&prev, vma);
		(void)vma_prev(&vmi);
	} else {
		prev = vma_prev(&vmi);
	}
#else
	prev = vma_prev(&vmi);
	if (start > vma->vm_start)
		prev = vma;

	tmp = vma->vm_start;
#endif
	nstart = start;
	for_each_vma_range(vmi, vma, end) {
		struct mlock_fixup_res res;
		vma_flags_t newflags;

		if (vma->vm_start != tmp)
			return -ENOMEM;

		newflags = vma->flags;
		vma_flags_clear_mask(&newflags, VMA_LOCKED_MASK);
		vma_flags_set_mask(&newflags, *flags);

		/* Here we know that  vma->vm_start <= nstart < vma->vm_end. */
		tmp = vma->vm_end;
		if (tmp > end)
			tmp = end;
#ifdef __SAFE_C__
		res = mlock_fixup(&vmi, vma, __mlock_get_prev(&prev), nstart, tmp, &newflags);
		__mlock_set_prev(&prev, res.prev);
#else
		res = mlock_fixup(&vmi, vma, prev, nstart, tmp, &newflags);
		prev = res.prev;
#endif
		if (res.err)
			return res.err;
		tmp = vma_iter_end(&vmi);
		nstart = tmp;
	}

	if (tmp < end)
		return -ENOMEM;

	return 0;
}

/*
 * Go through vma areas and sum size of mlocked
 * vma pages, as return value.
 * Note deferred memory locking case(mlock2(,,MLOCK_ONFAULT)
 * is also counted.
 * Return value: previously mlocked page counts
 */
static unsigned long count_mm_mlocked_page_nr(struct mm_struct *mm,
		unsigned long start, size_t len)
{
	struct vm_area_struct *vma;
	unsigned long count = 0;
	unsigned long end;
#ifdef __SAFE_C__
	struct vma_iterator vmi;

	__mlock_vma_iter_init(&vmi, mm, start);
#else
	VMA_ITERATOR(vmi, mm, start);
#endif

	/* Don't overflow past ULONG_MAX */
	if (unlikely(ULONG_MAX - len < start))
		end = ULONG_MAX;
	else
		end = start + len;

	for_each_vma_range(vmi, vma, end) {
		if (vma_test(vma, VMA_LOCKED_BIT)) {
			if (start > vma->vm_start)
				count -= (start - vma->vm_start);
			if (end < vma->vm_end) {
				count += end - vma->vm_start;
				break;
			}
			count += vma->vm_end - vma->vm_start;
		}
	}

	return count >> PAGE_SHIFT;
}

/*
 * convert get_user_pages() return value to posix mlock() error
 */
static int __mlock_posix_error_return(long retval)
{
	if (retval == -EFAULT)
		retval = -ENOMEM;
	else if (retval == -ENOMEM)
		retval = -EAGAIN;
	return retval;
}

#ifdef __SAFE_C__
static __must_check int do_mlock_mm(struct mm_struct *mm, unsigned long start,
				    size_t len, vma_flags_t *flags)
#else
static __must_check int do_mlock(unsigned long start, size_t len,
				 vma_flags_t *flags)
#endif
{
#ifndef __SAFE_C__
	struct mm_struct *mm;
#endif
	unsigned long locked;
	unsigned long lock_limit;
	int error = -ENOMEM;

	start = untagged_addr(start);

	if (!can_do_mlock())
		return -EPERM;

	len = PAGE_ALIGN(len + (offset_in_page(start)));
	start &= PAGE_MASK;

	lock_limit = rlimit(RLIMIT_MEMLOCK);
	lock_limit >>= PAGE_SHIFT;
	locked = len >> PAGE_SHIFT;

#ifndef __SAFE_C__
	mm = __safec_current_mm();
#endif
	if (mmap_write_lock_killable(mm))
		return -EINTR;

	locked += mm->locked_vm;
	if ((locked > lock_limit) && (!capable(CAP_IPC_LOCK))) {
		/*
		 * It is possible that the regions requested intersect with
		 * previously mlocked areas, that part area in "mm->locked_vm"
		 * should not be counted to new mlock increment count. So check
		 * and adjust locked count if necessary.
		 */
		locked -= count_mm_mlocked_page_nr(mm, start, len);
	}

	/* check against resource limits */
	if ((locked <= lock_limit) || capable(CAP_IPC_LOCK))
#ifdef __SAFE_C__
		error = apply_vma_lock_flags(mm, start, len, flags);
#else
		error = apply_vma_lock_flags(start, len, flags);
#endif

	mmap_write_unlock(mm);
	if (error)
		return error;

	error = __mm_populate(start, len, 0);
	if (error)
		return __mlock_posix_error_return(error);
	return 0;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
__mlock_do_mlock(unsigned long start, size_t len, vma_flags_t *flags)
{
	return do_mlock_mm(__safec_current_mm(), start, len, flags);
}
#endif

SYSCALL_DEFINE2(mlock, unsigned long, start, size_t, len)
{
	vma_flags_t flags = mk_vma_flags(VMA_LOCKED_BIT);

#ifdef __SAFE_C__
	return __mlock_do_mlock(start, len, &flags);
#else
	return do_mlock(start, len, &flags);
#endif
}

SYSCALL_DEFINE3(mlock2, unsigned long, start, size_t, len, int, flags)
{
	vma_flags_t vma_flags = mk_vma_flags(VMA_LOCKED_BIT);

	if (flags & ~MLOCK_ONFAULT)
		return -EINVAL;

	if (flags & MLOCK_ONFAULT)
		vma_flags_set(&vma_flags, VMA_LOCKONFAULT_BIT);

#ifdef __SAFE_C__
	return __mlock_do_mlock(start, len, &vma_flags);
#else
	return do_mlock(start, len, &vma_flags);
#endif
}

#ifdef __SAFE_C__
static int do_munlock_mm(struct mm_struct *mm, unsigned long start, size_t len)
{
	vma_flags_t flags = EMPTY_VMA_FLAGS;
	int ret;

	start = untagged_addr(start);

	len = PAGE_ALIGN(len + (offset_in_page(start)));
	start &= PAGE_MASK;

	if (mmap_write_lock_killable(mm))
		return -EINTR;
	ret = apply_vma_lock_flags(mm, start, len, &flags);
	mmap_write_unlock(mm);

	return ret;
}

__unsafe static __always_inline int
__mlock_do_munlock(unsigned long start, size_t len)
{
	return do_munlock_mm(__safec_current_mm(), start, len);
}
#endif

SYSCALL_DEFINE2(munlock, unsigned long, start, size_t, len)
{
#ifdef __SAFE_C__
	return __mlock_do_munlock(start, len);
#else
	struct mm_struct *mm = __safec_current_mm();
	vma_flags_t flags = EMPTY_VMA_FLAGS;
	int ret;

	start = untagged_addr(start);

	len = PAGE_ALIGN(len + (offset_in_page(start)));
	start &= PAGE_MASK;

	if (mmap_write_lock_killable(mm))
		return -EINTR;
	ret = apply_vma_lock_flags(start, len, &flags);
	mmap_write_unlock(mm);

	return ret;
#endif
}

/*
 * Take the MCL_* flags passed into mlockall (or 0 if called from munlockall)
 * and translate into the appropriate modifications to mm->def_vma_flags and/or
 * the flags for all current VMAs.
 *
 * There are a couple of subtleties with this.  If mlockall() is called multiple
 * times with different flags, the values do not necessarily stack.  If mlockall
 * is called once including the MCL_FUTURE flag and then a second time without
 * it, VMA_LOCKED_BIT and VMA_LOCKONFAULT_BIT will be cleared from
 * mm->def_vma_flags.
 */
#ifdef __SAFE_C__
static int apply_mlockall_flags(struct mm_struct *mm, int flags)
{
	struct vma_iterator vmi;
	struct vm_area_struct *vma;
	struct vm_area_struct *__single _Unchecked __safec_nullable prev = 0;

	__mlock_vma_iter_init(&vmi, mm, 0);
#else
static int apply_mlockall_flags(int flags)
{
	struct mm_struct *mm = __safec_current_mm();
	VMA_ITERATOR(vmi, mm, 0);
	struct vm_area_struct *vma, *prev = NULL;
#endif
	vma_flags_t to_add = EMPTY_VMA_FLAGS;

	vma_flags_clear_mask(&mm->def_vma_flags, VMA_LOCKED_MASK);
	if (flags & MCL_FUTURE) {
		vma_flags_set(&mm->def_vma_flags, VMA_LOCKED_BIT);

		if (flags & MCL_ONFAULT)
			vma_flags_set(&mm->def_vma_flags, VMA_LOCKONFAULT_BIT);

		if (!(flags & MCL_CURRENT))
			goto out;
	}

	if (flags & MCL_CURRENT) {
		vma_flags_set(&to_add, VMA_LOCKED_BIT);
		if (flags & MCL_ONFAULT)
			vma_flags_set(&to_add, VMA_LOCKONFAULT_BIT);
	}

	for_each_vma(vmi, vma) {
		struct mlock_fixup_res res;
		vma_flags_t newflags = vma->flags;

		vma_flags_clear_mask(&newflags, VMA_LOCKED_MASK);
		vma_flags_set_mask(&newflags, to_add);

#ifdef __SAFE_C__
		res = mlock_fixup(&vmi, vma, __mlock_get_prev(&prev), vma->vm_start,
				  vma->vm_end, &newflags);
		/* Ignore errors, but prev needs fixing up. */
		__mlock_set_prev(&prev, res.err ? vma : res.prev);
#else
		res = mlock_fixup(&vmi, vma, prev, vma->vm_start, vma->vm_end,
				  &newflags);
		/* Ignore errors, but prev needs fixing up. */
		prev = res.err ? vma : res.prev;
#endif
		cond_resched();
	}
out:
	return 0;
}

#ifdef __SAFE_C__
static int do_mlockall_mm(struct mm_struct *mm, int flags)
{
	unsigned long lock_limit;
	int ret;

	if (!flags || (flags & ~(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)) ||
	    flags == MCL_ONFAULT)
		return -EINVAL;

	if (!can_do_mlock())
		return -EPERM;

	lock_limit = rlimit(RLIMIT_MEMLOCK);
	lock_limit >>= PAGE_SHIFT;

	if (mmap_write_lock_killable(mm))
		return -EINTR;

	ret = -ENOMEM;
	if (!(flags & MCL_CURRENT) || (mm->total_vm <= lock_limit) ||
	    capable(CAP_IPC_LOCK))
		ret = apply_mlockall_flags(mm, flags);
	mmap_write_unlock(mm);
	if (!ret && (flags & MCL_CURRENT))
		__mlock_mm_populate_all();

	return ret;
}

__unsafe static __always_inline int __mlock_do_mlockall(int flags)
{
	return do_mlockall_mm(__safec_current_mm(), flags);
}
#endif

SYSCALL_DEFINE1(mlockall, int, flags)
{
#ifdef __SAFE_C__
	return __mlock_do_mlockall(flags);
#else
	struct mm_struct *mm;
	unsigned long lock_limit;
	int ret;

	if (!flags || (flags & ~(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)) ||
	    flags == MCL_ONFAULT)
		return -EINVAL;

	if (!can_do_mlock())
		return -EPERM;

	lock_limit = rlimit(RLIMIT_MEMLOCK);
	lock_limit >>= PAGE_SHIFT;

	mm = __safec_current_mm();
	if (mmap_write_lock_killable(mm))
		return -EINTR;

	ret = -ENOMEM;
	if (!(flags & MCL_CURRENT) || (mm->total_vm <= lock_limit) ||
	    capable(CAP_IPC_LOCK))
		ret = apply_mlockall_flags(flags);
	mmap_write_unlock(mm);
	if (!ret && (flags & MCL_CURRENT))
		mm_populate(0, TASK_SIZE);

	return ret;
#endif
}

#ifdef __SAFE_C__
__unsafe static __always_inline int __do_munlockall(void)
{
	struct mm_struct *mm = __safec_current_mm();
	int ret;

	if (mmap_write_lock_killable(mm))
		return -EINTR;
	ret = apply_mlockall_flags(mm, 0);
	mmap_write_unlock(mm);
	return ret;
}
#endif

SYSCALL_DEFINE0(munlockall)
{
#ifdef __SAFE_C__
	return __do_munlockall();
#else
	struct mm_struct *mm = __safec_current_mm();
	int ret;

	if (mmap_write_lock_killable(mm))
		return -EINTR;
	ret = apply_mlockall_flags(0);
	mmap_write_unlock(mm);
	return ret;
#endif
}

/*
 * Objects with different lifetime than processes (SHM_LOCK and SHM_HUGETLB
 * shm segments) get accounted against the user_struct instead.
 */
#ifdef __SAFE_C__
__unsafe static spinlock_t shmlock_user_lock = __SPIN_LOCK_INITIALIZER(shmlock_user_lock);
#else
static DEFINE_SPINLOCK(shmlock_user_lock);
#endif

int user_shm_lock(size_t size, struct ucounts *ucounts)
{
	unsigned long lock_limit, locked;
	long memlock;
	int allowed = 0;

	locked = (size + PAGE_SIZE - 1) >> PAGE_SHIFT;
	lock_limit = rlimit(RLIMIT_MEMLOCK);
	if (lock_limit != RLIM_INFINITY)
		lock_limit >>= PAGE_SHIFT;
	spin_lock(&shmlock_user_lock);
	memlock = inc_rlimit_ucounts(ucounts, UCOUNT_RLIMIT_MEMLOCK, locked);

	if ((memlock == LONG_MAX || memlock > lock_limit) && !capable(CAP_IPC_LOCK)) {
		dec_rlimit_ucounts(ucounts, UCOUNT_RLIMIT_MEMLOCK, locked);
		goto out;
	}
	if (!get_ucounts(ucounts)) {
		dec_rlimit_ucounts(ucounts, UCOUNT_RLIMIT_MEMLOCK, locked);
		allowed = 0;
		goto out;
	}
	allowed = 1;
out:
	spin_unlock(&shmlock_user_lock);
	return allowed;
}

void user_shm_unlock(size_t size, struct ucounts *ucounts)
{
	spin_lock(&shmlock_user_lock);
	dec_rlimit_ucounts(ucounts, UCOUNT_RLIMIT_MEMLOCK, (size + PAGE_SIZE - 1) >> PAGE_SHIFT);
	spin_unlock(&shmlock_user_lock);
	put_ucounts(ucounts);
}

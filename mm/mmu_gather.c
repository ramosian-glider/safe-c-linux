// SPDX-License-Identifier: GPL-2.0
#include <linux/gfp.h>
#include <linux/highmem.h>
#include <linux/kernel.h>
#include <linux/mmdebug.h>
#include <linux/mm_types.h>
#include <linux/mm_inline.h>
#include <linux/pagemap.h>
#include <linux/rcupdate.h>
#include <linux/smp.h>
#include <linux/swap.h>
#include <linux/rmap.h>
#include <linux/pgalloc.h>
#include <linux/hugetlb.h>

#include <asm/tlb.h>

#ifndef CONFIG_MMU_GATHER_NO_GATHER

#ifdef __SAFE_C__
static __always_inline struct mmu_gather_batch *
__tlb_active(const struct mmu_gather *tlb)
{
	struct mmu_gather_batch *b;

	__unsafe { b = tlb->active; }
	return b;
}

static __always_inline struct mmu_gather_batch *__safec_nullable
__tlb_local_next(const struct mmu_gather *tlb)
{
	struct mmu_gather_batch *__safec_nullable n;

	__unsafe { n = tlb->local.next; }
	return n;
}

static __always_inline struct mmu_gather_batch *__safec_nullable
__tlb_batch_next(const struct mmu_gather_batch *batch)
{
	struct mmu_gather_batch *__safec_nullable n;

	__unsafe { n = batch->next; }
	return n;
}

static __always_inline void
__tlb_clear_local_next(struct mmu_gather *tlb)
{
	__unsafe { tlb->local.next = NULL; }
}

__unsafe static __always_inline bool
__tlb_alloc_counted_batch(struct mmu_gather *tlb)
{
	struct mmu_gather_batch *__safec_nullable next;

	next = __unsafe_forge_single(struct mmu_gather_batch *,
				     __get_free_page(GFP_NOWAIT));
	if (!next)
		return false;
	tlb->batch_count++;
	next->next = NULL;
	next->nr   = 0;
	next->max  = MAX_GATHER_BATCH;
	tlb->active->next = next;
	tlb->active = next;
	return true;
}

__unsafe static __always_inline struct mmu_gather_batch *__safec_nullable
__tlb_alloc_next_batch(struct mmu_gather *tlb)
{
	struct mmu_gather_batch *__safec_nullable next;

	next = __unsafe_forge_single(struct mmu_gather_batch *,
				     __get_free_page(GFP_NOWAIT));
	if (!next)
		return NULL;
	next->next = NULL;
	next->nr = 0;
	next->max = MAX_GATHER_BATCH;
	tlb->active->next = next;
	tlb->active = next;
	return next;
}
#endif

static bool tlb_next_batch(struct mmu_gather *tlb)
{
#ifdef __SAFE_C__
	struct mmu_gather_batch *batch = __tlb_active(tlb);
	struct mmu_gather_batch *__safec_nullable next = __tlb_batch_next(batch);
#else
	struct mmu_gather_batch *batch = tlb->active;
	struct mmu_gather_batch *__safec_nullable next = batch->next;
#endif

	/* Limit batching if we have delayed rmaps pending */
	if (tlb->delayed_rmap && tlb->active != &tlb->local)
		return false;

	if (next) {
		tlb->active = next;
		return true;
	}

	if (tlb->batch_count == MAX_GATHER_BATCH_COUNT)
		return false;

#ifdef __SAFE_C__
	return __tlb_alloc_counted_batch(tlb);
#else
	next = (void *)__get_free_page(GFP_NOWAIT);
	if (!next)
		return false;

	tlb->batch_count++;
	next->next = NULL;
	next->nr   = 0;
	next->max  = MAX_GATHER_BATCH;

	tlb->active->next = next;
	tlb->active = next;

	return true;
#endif
}

__unsafe static __always_inline struct encoded_page *
__tlb_encoded_page_at(const struct mmu_gather_batch *batch, unsigned int idx)
{
#ifdef __SAFE_C__
	struct encoded_page *const *__bidi_indexable pages =
		__unsafe_forge_bidi_indexable(struct encoded_page *const *,
			batch->encoded_pages,
			(size_t)batch->max * sizeof(*batch->encoded_pages));
	return pages[idx];
#else
	return batch->encoded_pages[idx];
#endif
}

__unsafe static __always_inline void
__tlb_push_encoded_page(struct mmu_gather_batch *batch, struct encoded_page *enc)
{
#ifdef __SAFE_C__
	struct encoded_page **__bidi_indexable pages =
		__unsafe_forge_bidi_indexable(struct encoded_page **,
			batch->encoded_pages,
			(size_t)batch->max * sizeof(*batch->encoded_pages));
	pages[batch->nr++] = enc;
#else
	batch->encoded_pages[batch->nr++] = enc;
#endif
}

__unsafe static __always_inline void
__tlb_free_encoded_slice(struct mmu_gather_batch *batch, unsigned int off,
			 unsigned int nr)
{
#ifdef __SAFE_C__
	struct encoded_page **__bidi_indexable pages =
		__unsafe_forge_bidi_indexable(struct encoded_page **,
			batch->encoded_pages,
			(size_t)batch->max * sizeof(*batch->encoded_pages));
	free_pages_and_swap_cache(pages + off, nr);
#else
	free_pages_and_swap_cache(batch->encoded_pages + off, nr);
#endif
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
__tlb_folio_remove_rmap_ptes(struct page *page, unsigned int nr_pages,
			     struct vm_area_struct *vma)
{
	folio_remove_rmap_ptes(page_folio(page), page, nr_pages, vma);
}
#endif

static void tlb_flush_rmap_batch(struct mmu_gather_batch *batch, struct vm_area_struct *vma)
{
	for (int i = 0; i < batch->nr; i++) {
#ifdef __SAFE_C__
		unsigned int flags = encoded_page_flags(__tlb_encoded_page_at(batch, i));

		if (flags & ENCODED_PAGE_BIT_DELAY_RMAP) {
			int page_idx = i;
			unsigned int nr_pages = 1;
			struct page *page;

			if (unlikely(flags & ENCODED_PAGE_BIT_NR_PAGES_NEXT))
				nr_pages = encoded_nr_pages(__tlb_encoded_page_at(batch, ++i));

			page = encoded_page_ptr(__tlb_encoded_page_at(batch, page_idx));
			__tlb_folio_remove_rmap_ptes(page, nr_pages, vma);
		}
#else
		struct encoded_page *enc = __tlb_encoded_page_at(batch, i);

		if (encoded_page_flags(enc) & ENCODED_PAGE_BIT_DELAY_RMAP) {
			struct page *page = encoded_page_ptr(enc);
			unsigned int nr_pages = 1;

			if (unlikely(encoded_page_flags(enc) &
				     ENCODED_PAGE_BIT_NR_PAGES_NEXT))
				nr_pages = encoded_nr_pages(__tlb_encoded_page_at(batch, ++i));

			folio_remove_rmap_ptes(page_folio(page), page, nr_pages,
					       vma);
		}
#endif
	}
}

/**
 * tlb_flush_rmaps - do pending rmap removals after we have flushed the TLB
 * @tlb: the current mmu_gather
 * @vma: The memory area from which the pages are being removed.
 *
 * Note that because of how tlb_next_batch() above works, we will
 * never start multiple new batches with pending delayed rmaps, so
 * we only need to walk through the current active batch and the
 * original local one.
 */
void tlb_flush_rmaps(struct mmu_gather *tlb, struct vm_area_struct *vma)
{
	if (!tlb->delayed_rmap)
		return;

	tlb_flush_rmap_batch(&tlb->local, vma);
#ifdef __SAFE_C__
	if (__tlb_active(tlb) != &tlb->local)
		tlb_flush_rmap_batch(__tlb_active(tlb), vma);
#else
	if (tlb->active != &tlb->local)
		tlb_flush_rmap_batch(tlb->active, vma);
#endif
	tlb->delayed_rmap = 0;
}

/*
 * We might end up freeing a lot of pages. Reschedule on a regular
 * basis to avoid soft lockups in configurations without full
 * preemption enabled. The magic number of 512 folios seems to work.
 */
#define MAX_NR_FOLIOS_PER_FREE		512

static void __tlb_batch_free_encoded_pages(struct mmu_gather_batch *batch)
{
	unsigned int off = 0;
	unsigned int nr, nr_pages;

	while (batch->nr) {
		if (!page_poisoning_enabled_static() && !want_init_on_free()) {
			nr = min(MAX_NR_FOLIOS_PER_FREE, batch->nr);

			/*
			 * Make sure we cover page + nr_pages, and don't leave
			 * nr_pages behind when capping the number of entries.
			 */
			if (unlikely(encoded_page_flags(__tlb_encoded_page_at(batch, off + nr - 1)) &
				     ENCODED_PAGE_BIT_NR_PAGES_NEXT))
				nr++;
		} else {
			/*
			 * With page poisoning and init_on_free, the time it
			 * takes to free memory grows proportionally with the
			 * actual memory size. Therefore, limit based on the
			 * actual memory size and not the number of involved
			 * folios.
			 */
			for (nr = 0, nr_pages = 0;
			     nr < batch->nr && nr_pages < MAX_NR_FOLIOS_PER_FREE;
			     nr++) {
				if (unlikely(encoded_page_flags(__tlb_encoded_page_at(batch, off + nr)) &
					     ENCODED_PAGE_BIT_NR_PAGES_NEXT))
					nr_pages += encoded_nr_pages(__tlb_encoded_page_at(batch, off + ++nr));
				else
					nr_pages++;
			}
		}

		__tlb_free_encoded_slice(batch, off, nr);
		off += nr;
		batch->nr -= nr;

		cond_resched();
	}
}

static void tlb_batch_pages_flush(struct mmu_gather *tlb)
{
	struct mmu_gather_batch *__safec_nullable batch;

#ifdef __SAFE_C__
	for (batch = &tlb->local; batch && batch->nr; batch = __tlb_batch_next(batch))
		__tlb_batch_free_encoded_pages(batch);
#else
	for (batch = &tlb->local; batch && batch->nr; batch = batch->next)
		__tlb_batch_free_encoded_pages(batch);
#endif
	tlb->active = &tlb->local;
}

static void tlb_batch_list_free(struct mmu_gather *tlb)
{
	struct mmu_gather_batch *__safec_nullable batch, *__safec_nullable next;

#ifdef __SAFE_C__
	for (batch = __tlb_local_next(tlb); batch; batch = next) {
		next = __tlb_batch_next(batch);
		free_pages((unsigned long)batch, 0);
	}
	__tlb_clear_local_next(tlb);
#else
	for (batch = tlb->local.next; batch; batch = next) {
		next = batch->next;
		free_pages((unsigned long)batch, 0);
	}
	tlb->local.next = NULL;
#endif
}

static bool __tlb_remove_folio_pages_size(struct mmu_gather *tlb,
		struct page *page, unsigned int nr_pages, bool delay_rmap,
		int page_size)
{
	int flags = delay_rmap ? ENCODED_PAGE_BIT_DELAY_RMAP : 0;
	struct mmu_gather_batch *batch;

	VM_BUG_ON(!tlb->end);
	if (delay_rmap)
		tlb->delayed_rmap = 1;

#ifdef CONFIG_MMU_GATHER_PAGE_SIZE
	VM_WARN_ON(tlb->page_size != page_size);
	VM_WARN_ON_ONCE(nr_pages != 1 && page_size != PAGE_SIZE);
	VM_WARN_ON_ONCE(page_folio(page) != page_folio(page + nr_pages - 1));
#endif

#ifdef __SAFE_C__
	batch = __tlb_active(tlb);
#else
	batch = tlb->active;
#endif
	/* Add the pages before deciding whether we need to flush. */
	if (likely(nr_pages == 1)) {
		__tlb_push_encoded_page(batch, encode_page(page, flags));
	} else {
		flags |= ENCODED_PAGE_BIT_NR_PAGES_NEXT;
		__tlb_push_encoded_page(batch, encode_page(page, flags));
		__tlb_push_encoded_page(batch, encode_nr_pages(nr_pages));
	}
	/* Flush pending references well before new references are refused. */
	if (unlikely((unsigned int)folio_ref_count(page_folio(page)) >=
		     FOLIO_REF_COUNT_FLUSH_LIMIT))
		return true;

	/*
	 * Make sure that we can always add another "page" + "nr_pages",
	 * requiring two entries instead of only a single one.
	 */
	if (batch->nr >= batch->max - 1) {
		if (!tlb_next_batch(tlb))
			return true;
#ifdef __SAFE_C__
		batch = __tlb_active(tlb);
#else
		batch = tlb->active;
#endif
	}
	VM_BUG_ON_PAGE(batch->nr > batch->max - 1, page);

	return false;
}

bool __tlb_remove_folio_pages(struct mmu_gather *tlb, struct page *page,
		unsigned int nr_pages, bool delay_rmap)
{
	return __tlb_remove_folio_pages_size(tlb, page, nr_pages, delay_rmap,
					     PAGE_SIZE);
}

bool __tlb_remove_page_size(struct mmu_gather *tlb, struct page *page, int page_size)
{
	return __tlb_remove_folio_pages_size(tlb, page, 1, false, page_size);
}

#endif /* MMU_GATHER_NO_GATHER */

__unsafe static __always_inline void *
__tlb_table_slot_at(const struct mmu_table_batch *batch, unsigned int idx)
{
#ifdef __SAFE_C__
	void *const *__bidi_indexable tables =
		__unsafe_forge_bidi_indexable(void *const *,
			batch->tables, MAX_TABLE_BATCH * sizeof(void *));
	return tables[idx];
#else
	return batch->tables[idx];
#endif
}

__unsafe static __always_inline void
__tlb_table_slot_set(struct mmu_table_batch *batch, unsigned int idx, void *table)
{
#ifdef __SAFE_C__
	void **__bidi_indexable tables =
		__unsafe_forge_bidi_indexable(void **,
			batch->tables, MAX_TABLE_BATCH * sizeof(void *));
	tables[idx] = table;
#else
	batch->tables[idx] = table;
#endif
}

static void __tlb_remove_table_free(struct mmu_table_batch *batch)
{
	int i;

	for (i = 0; i < batch->nr; i++)
		__tlb_remove_table(__tlb_table_slot_at(batch, i));

	free_page((unsigned long)batch);
}

/*
 * RCU freeing of the page directories.
 *
 * This is needed by some architectures to implement software pagetable walkers.
 *
 * gup_fast() and other software pagetable walkers do a lockless page-table
 * walk and therefore needs some synchronization with the freeing of the page
 * directories. The chosen means to accomplish that is by disabling IRQs over
 * the walk.
 *
 * Architectures that use IPIs to flush TLBs will then automagically DTRT,
 * since we unlink the page, flush TLBs, free the page. Since the disabling of
 * IRQs delays the completion of the TLB flush we can never observe an already
 * freed page.
 *
 * Not all systems IPI every CPU for this purpose:
 *
 * - Some architectures have HW support for cross-CPU synchronisation of TLB
 *   flushes, so there's no IPI at all.
 *
 * - Paravirt guests can do this TLB flushing in the hypervisor, or coordinate
 *   with the hypervisor to defer flushing on preempted vCPUs.
 *
 * Such systems need to delay the freeing by some other means, this is that
 * means.
 *
 * What we do is batch the freed directory pages (tables) and RCU free them.
 * Disabling IRQs or preemption holds off RCU grace periods, so this protects
 * both rcu_read_lock() and IRQ-disabling walkers.
 *
 * However, in order to batch these pages we need to allocate storage, this
 * allocation is deep inside the MM code and can thus easily fail on memory
 * pressure. To guarantee progress we fall back to single table freeing, which
 * is also RCU-deferred - see the implementation of tlb_remove_table_one().
 *
 */

static void tlb_remove_table_smp_sync(void *arg)
{
	/* Simply deliver the interrupt */
}

void tlb_remove_table_sync_one(void)
{
	/*
	 * This isn't an RCU grace period and hence the page-tables cannot be
	 * assumed to be actually RCU-freed.
	 *
	 * It is however sufficient for software page-table walkers that rely on
	 * IRQ disabling.
	 */
#ifdef __SAFE_C__
	__unsafe { smp_call_function(tlb_remove_table_smp_sync, 0, 1); }
#else
	smp_call_function(tlb_remove_table_smp_sync, NULL, 1);
#endif
}

#ifdef __SAFE_C__
__unsafe static __always_inline void __tlb_free_table_rcu_head(struct rcu_head *head)
{
	__tlb_remove_table_free(container_of(head, struct mmu_table_batch, rcu));
}
#endif

static void tlb_remove_table_rcu(struct rcu_head *head)
{
#ifdef __SAFE_C__
	__tlb_free_table_rcu_head(head);
#else
	__tlb_remove_table_free(container_of(head, struct mmu_table_batch, rcu));
#endif
}

static void tlb_remove_table_free(struct mmu_table_batch *batch)
{
	call_rcu(&batch->rcu, tlb_remove_table_rcu);
}

/**
 * tlb_remove_table_sync_rcu - synchronize with software page-table walkers
 *
 * Like tlb_remove_table_sync_one() but uses RCU grace period instead of IPI
 * broadcast. Use in slow paths where sleeping is acceptable.
 *
 * Software/Lockless page-table walkers use local_irq_disable(), which is also
 * an RCU read-side critical section. synchronize_rcu() waits for all such
 * sections, providing the same guarantee as tlb_remove_table_sync_one() but
 * without disrupting all CPUs with IPIs.
 *
 * Do not use for freeing memory. Use RCU callbacks instead to avoid latency
 * spikes.
 */
void tlb_remove_table_sync_rcu(void)
{
	synchronize_rcu();
}

/*
 * If we want tlb_remove_table() to imply TLB invalidates.
 */
static inline void tlb_table_invalidate(struct mmu_gather *tlb)
{
	if (tlb_needs_table_invalidate()) {
		/*
		 * Invalidate page-table caches used by hardware walkers. Then
		 * we still need to RCU-sched wait while freeing the pages
		 * because software walkers can still be in-flight.
		 */
		tlb_flush_mmu_tlbonly(tlb);
	}
}

#ifdef CONFIG_PT_RECLAIM
#ifdef __SAFE_C__
__unsafe static __always_inline void __tlb_free_ptdesc_rcu(struct rcu_head *head)
{
	struct ptdesc *ptdesc = container_of(head, struct ptdesc, pt_rcu_head);

	__tlb_remove_table(ptdesc);
}

static inline void __tlb_remove_table_one_rcu(struct rcu_head *head)
{
	__tlb_free_ptdesc_rcu(head);
}

__unsafe static __always_inline void __tlb_queue_ptdesc_rcu(void *table)
{
	struct ptdesc *__single ptdesc = __unsafe_forge_single(struct ptdesc *, table);

	call_rcu(&ptdesc->pt_rcu_head, __tlb_remove_table_one_rcu);
}

static inline void __tlb_remove_table_one(void *table)
{
	__tlb_queue_ptdesc_rcu(table);
}
#else
static inline void __tlb_remove_table_one_rcu(struct rcu_head *head)
{
	struct ptdesc *ptdesc = container_of(head, struct ptdesc, pt_rcu_head);

	__tlb_remove_table(ptdesc);
}

static inline void __tlb_remove_table_one(void *table)
{
	struct ptdesc *ptdesc = table;

	call_rcu(&ptdesc->pt_rcu_head, __tlb_remove_table_one_rcu);
}
#endif
#else
static inline void __tlb_remove_table_one(void *table)
{
	tlb_remove_table_sync_rcu();
	__tlb_remove_table(table);
}
#endif /* CONFIG_PT_RECLAIM */

static void tlb_remove_table_one(void *table)
{
	__tlb_remove_table_one(table);
}

#ifdef __SAFE_C__
static __always_inline struct mmu_table_batch *__safec_nullable
__tlb_get_table_batch(const struct mmu_gather *tlb)
{
	struct mmu_table_batch *__safec_nullable batch;

	__unsafe { batch = tlb->batch; }
	return batch;
}

__unsafe static __always_inline struct mmu_table_batch *__safec_nullable
__tlb_alloc_set_table_batch(struct mmu_gather *tlb)
{
	struct mmu_table_batch *__safec_nullable batch;

	batch = __unsafe_forge_single(struct mmu_table_batch *,
				      __get_free_page(GFP_NOWAIT));
	if (!batch)
		return NULL;
	batch->nr = 0;
	tlb->batch = batch;
	return batch;
}

static __always_inline void
__tlb_clear_table_batch(struct mmu_gather *tlb)
{
	__unsafe { tlb->batch = NULL; }
}

static __always_inline struct mm_struct *
__tlb_mm(const struct mmu_gather *tlb)
{
	struct mm_struct *mm;

	__unsafe { mm = tlb->mm; }
	return mm;
}
#endif

static void tlb_table_flush(struct mmu_gather *tlb)
{
#ifdef __SAFE_C__
	if (__tlb_get_table_batch(tlb)) {
		struct mmu_table_batch *__safec_nullable batch;

		tlb_table_invalidate(tlb);
		batch = __tlb_get_table_batch(tlb);
		if (batch)
			tlb_remove_table_free(batch);
		__tlb_clear_table_batch(tlb);
	}
#else
	struct mmu_table_batch *__safec_nullable batch = tlb->batch;

	if (batch) {
		tlb_table_invalidate(tlb);
		tlb_remove_table_free(batch);
		tlb->batch = NULL;
	}
#endif
}

void tlb_remove_table(struct mmu_gather *tlb, void *table)
{
#ifdef __SAFE_C__
	struct mmu_table_batch *__safec_nullable maybe_batch = __tlb_get_table_batch(tlb);
	struct mmu_table_batch *batch;

	if (!maybe_batch) {
		maybe_batch = __tlb_alloc_set_table_batch(tlb);
		if (!maybe_batch) {
			tlb_table_invalidate(tlb);
			tlb_remove_table_one(table);
			return;
		}
	}
#else
	struct mmu_table_batch *__safec_nullable maybe_batch = tlb->batch;
	struct mmu_table_batch *batch;

	if (!maybe_batch) {
		maybe_batch = (void *)__get_free_page(GFP_NOWAIT);
		if (!maybe_batch) {
			tlb_table_invalidate(tlb);
			tlb_remove_table_one(table);
			return;
		}
		maybe_batch->nr = 0;
		tlb->batch = maybe_batch;
	}
#endif
	batch = maybe_batch;

	__tlb_table_slot_set(batch, batch->nr++, table);
	if (batch->nr == MAX_TABLE_BATCH)
		tlb_table_flush(tlb);
}

static inline void tlb_table_init(struct mmu_gather *tlb)
{
	tlb->batch = NULL;
}

static void tlb_flush_mmu_free(struct mmu_gather *tlb)
{
	tlb_table_flush(tlb);
#ifndef CONFIG_MMU_GATHER_NO_GATHER
	tlb_batch_pages_flush(tlb);
#endif
}

void tlb_flush_mmu(struct mmu_gather *tlb)
{
	tlb_flush_mmu_tlbonly(tlb);
	tlb_flush_mmu_free(tlb);
}

static void __tlb_gather_mmu(struct mmu_gather *tlb, struct mm_struct *mm,
			     bool fullmm)
{
	tlb->mm = mm;
	tlb->fullmm = fullmm;

#ifndef CONFIG_MMU_GATHER_NO_GATHER
	tlb->need_flush_all = 0;
	tlb->local.next = NULL;
	tlb->local.nr   = 0;
	tlb->local.max  = ARRAY_SIZE(tlb->__pages);
	tlb->active     = &tlb->local;
	tlb->batch_count = 0;
#endif
	tlb->delayed_rmap = 0;

	tlb_table_init(tlb);
#ifdef CONFIG_MMU_GATHER_PAGE_SIZE
	tlb->page_size = 0;
#endif
	tlb->vma_pfn = 0;

	tlb->fully_unshared_tables = 0;
	__tlb_reset_range(tlb);
#ifdef __SAFE_C__
	inc_tlb_flush_pending(__tlb_mm(tlb));
#else
	inc_tlb_flush_pending(tlb->mm);
#endif
}

/**
 * tlb_gather_mmu - initialize an mmu_gather structure for page-table tear-down
 * @tlb: the mmu_gather structure to initialize
 * @mm: the mm_struct of the target address space
 *
 * Called to initialize an (on-stack) mmu_gather structure for page-table
 * tear-down from @mm.
 */
void tlb_gather_mmu(struct mmu_gather *tlb, struct mm_struct *mm)
{
	__tlb_gather_mmu(tlb, mm, false);
}

/**
 * tlb_gather_mmu_fullmm - initialize an mmu_gather structure for page-table tear-down
 * @tlb: the mmu_gather structure to initialize
 * @mm: the mm_struct of the target address space
 *
 * In this case, @mm is without users and we're going to destroy the
 * full address space (exit/execve).
 *
 * Called to initialize an (on-stack) mmu_gather structure for page-table
 * tear-down from @mm.
 */
void tlb_gather_mmu_fullmm(struct mmu_gather *tlb, struct mm_struct *mm)
{
	__tlb_gather_mmu(tlb, mm, true);
}

/**
 * tlb_gather_mmu_vma - initialize an mmu_gather structure for operating on a
 *			single VMA
 * @tlb: the mmu_gather structure to initialize
 * @vma: the vm_area_struct
 *
 * Called to initialize an (on-stack) mmu_gather structure for operating on
 * a single VMA. In contrast to tlb_gather_mmu(), calling this function will
 * not require another call to tlb_start_vma(). In contrast to tlb_start_vma(),
 * this function will *not* call flush_cache_range().
 *
 * For hugetlb VMAs, this function will also initialize the mmu_gather
 * page_size accordingly, not requiring a separate call to
 * tlb_change_page_size().
 *
 */
void tlb_gather_mmu_vma(struct mmu_gather *tlb, struct vm_area_struct *vma)
{
#ifdef __SAFE_C__
	tlb_gather_mmu(tlb, __safec_vma_mm(vma));
#else
	tlb_gather_mmu(tlb, vma->vm_mm);
#endif
	tlb_update_vma_flags(tlb, vma);
	if (vma_is_hugetlb(vma))
		/* All entries have the same size. */
		tlb_change_page_size(tlb, huge_page_size(hstate_vma(vma)));
}

/**
 * tlb_finish_mmu - finish an mmu_gather structure
 * @tlb: the mmu_gather structure to finish
 *
 * Called at the end of the shootdown operation to free up any resources that
 * were required.
 */
void tlb_finish_mmu(struct mmu_gather *tlb)
{
	/*
	 * We expect an earlier huge_pmd_unshare_flush() call to sort this out,
	 * due to complicated locking requirements with page table unsharing.
	 */
	VM_WARN_ON_ONCE(tlb->fully_unshared_tables);

	/*
	 * If there are parallel threads are doing PTE changes on same range
	 * under non-exclusive lock (e.g., mmap_lock read-side) but defer TLB
	 * flush by batching, one thread may end up seeing inconsistent PTEs
	 * and result in having stale TLB entries.  So flush TLB forcefully
	 * if we detect parallel PTE batching threads.
	 *
	 * However, some syscalls, e.g. munmap(), may free page tables, this
	 * needs force flush everything in the given range. Otherwise this
	 * may result in having stale TLB entries for some architectures,
	 * e.g. aarch64, that could specify flush what level TLB.
	 */
#ifdef __SAFE_C__
	if (mm_tlb_flush_nested(__tlb_mm(tlb))) {
#else
	if (mm_tlb_flush_nested(tlb->mm)) {
#endif
		/*
		 * The aarch64 yields better performance with fullmm by
		 * avoiding multiple CPUs spamming TLBI messages at the
		 * same time.
		 *
		 * On x86 non-fullmm doesn't yield significant difference
		 * against fullmm.
		 */
		tlb->fullmm = 1;
		__tlb_reset_range(tlb);
		tlb->freed_tables = 1;
	}

	tlb_flush_mmu(tlb);

#ifndef CONFIG_MMU_GATHER_NO_GATHER
	tlb_batch_list_free(tlb);
#endif
#ifdef __SAFE_C__
	dec_tlb_flush_pending(__tlb_mm(tlb));
#else
	dec_tlb_flush_pending(tlb->mm);
#endif
}

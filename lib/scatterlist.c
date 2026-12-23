// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2007 Jens Axboe <jens.axboe@oracle.com>
 *
 * Scatterlist handling helpers.
 */
#include <linux/export.h>
#include <linux/slab.h>
#include <linux/scatterlist.h>
#include <linux/highmem.h>
#include <linux/kmemleak.h>
#include <linux/bvec.h>
#include <linux/uio.h>
#include <linux/folio_queue.h>

#ifdef __SAFE_C__
__unsafe static __always_inline void sg_bug(void)
{
	BUG();
}

__unsafe static __always_inline void
sg_init_table_mem(struct scatterlist *sgl, unsigned int nents)
{
	size_t bytes = sizeof(*sgl) * nents;

	memset(__unsafe_forge_bidi_indexable(void *, sgl, bytes), 0, bytes);
	sg_init_marker(
		__unsafe_forge_bidi_indexable(struct scatterlist *, sgl, bytes),
		nents);
}

__unsafe static __always_inline struct scatterlist *__bidi_indexable __safec_nullable _Owned
sg_alloc_single_page(gfp_t gfp_mask)
{
	unsigned long addr = __get_free_page(gfp_mask);
	void *__single ptr;

	if (!addr)
		return NULL;
	ptr = __unsafe_forge_single(void *, (void *)addr);
	kmemleak_alloc(ptr, PAGE_SIZE, 1, gfp_mask);
	return __unsafe_forge_bidi_indexable(
		struct scatterlist *, ptr,
		SG_MAX_SINGLE_ALLOC * sizeof(struct scatterlist));
}

__unsafe static __always_inline struct scatterlist *__safec_nullable
sg_table_get_sgl(const struct sg_table *table)
{
	return __unsafe_forge_single(struct scatterlist *__safec_nullable,
				     table->sgl);
}

__unsafe static __always_inline void
sg_table_clear_sgl(struct sg_table *table)
{
	table->sgl = __unsafe_forge_single(struct scatterlist *, NULL);
}

__unsafe static __always_inline void sg_zero_table(struct sg_table *table)
{
	memset(table, 0, sizeof(*table));
}

__unsafe static __always_inline void
sg_copy_table(struct sg_table *dst, const struct sg_table *src)
{
	memcpy(dst, src, sizeof(*dst));
}

__unsafe static __always_inline struct scatterlist *_Static
sg_err_ptr(long err)
{
	return __unsafe_forge_single(struct scatterlist *_Static, (void *)err);
}

__unsafe static __always_inline struct scatterlist *__safec_nullable
sg_append_get_prv(const struct sg_append_table *sgt_append)
{
	return __unsafe_forge_single(struct scatterlist *__safec_nullable,
				     sgt_append->prv);
}

__unsafe static __always_inline struct page *_Static
sg_pfn_to_page(unsigned long pfn)
{
	return pfn_to_page(pfn);
}

__unsafe static __always_inline struct scatterlist *__safec_nullable
sg_piter_get_sg(const struct sg_page_iter *piter)
{
	return __unsafe_forge_single(struct scatterlist *__safec_nullable,
				     piter->sg);
}

__unsafe static __always_inline void
sg_zero_miter(struct sg_mapping_iter *miter)
{
	memset(miter, 0, sizeof(*miter));
}

__unsafe static __always_inline void
sg_miter_map_page(struct sg_mapping_iter *miter)
{
	struct page *page = __unsafe_forge_single(struct page *, miter->page);
	void *addr;

	if (miter->__flags & SG_MITER_ATOMIC)
		addr = kmap_atomic(page) + miter->__offset;
	else if (miter->__flags & SG_MITER_LOCAL)
		addr = kmap_local_page(page) + miter->__offset;
	else
		addr = kmap(page) + miter->__offset;
	miter->addr = addr;
}

__unsafe static __always_inline void
sg_miter_unmap_page(struct sg_mapping_iter *miter)
{
	struct page *page = __unsafe_forge_single(struct page *, miter->page);
	void *__single addr = __unsafe_forge_single(void *, miter->addr);

	if (miter->__flags & SG_MITER_TO_SG)
		flush_dcache_page(page);

	if (miter->__flags & SG_MITER_ATOMIC) {
		WARN_ON_ONCE(!pagefault_disabled());
		kunmap_atomic(addr);
	} else if (miter->__flags & SG_MITER_LOCAL)
		kunmap_local(addr);
	else
		kunmap(page);

	miter->page = __unsafe_forge_single(struct page *, NULL);
	miter->addr = __unsafe_forge_single(void *, NULL);
}

__unsafe static __always_inline u8 *__bidi_indexable __safec_nullable
sg_forge_u8_buf(void *__safec_nullable p, size_t len)
{
	return p ? __unsafe_forge_bidi_indexable(u8 *, p, len) : NULL;
}

__unsafe static __always_inline const u8 *__bidi_indexable __safec_nullable
sg_forge_cu8_buf(const void *__safec_nullable p, size_t len)
{
	return p ? __unsafe_forge_bidi_indexable(const u8 *, p, len) : NULL;
}

__unsafe static __always_inline void
sg_miter_copy_from(void *dst, const struct sg_mapping_iter *miter,
		   unsigned int len)
{
	memcpy(dst, __unsafe_forge_bidi_indexable(const void *,
						  miter->addr, len), len);
}

__unsafe static __always_inline void
sg_miter_copy_to(struct sg_mapping_iter *miter, const void *src,
		 unsigned int len)
{
	memcpy(__unsafe_forge_bidi_indexable(void *, miter->addr, len),
	       src, len);
}

__unsafe static __always_inline void
sg_miter_zero(struct sg_mapping_iter *miter, unsigned int len)
{
	memset(__unsafe_forge_bidi_indexable(void *, miter->addr, len), 0, len);
}

__unsafe static __always_inline struct scatterlist *__bidi_indexable
sg_table_sgl_slice(struct sg_table *sgt, unsigned int base, unsigned int count)
{
	return __unsafe_forge_bidi_indexable(
		struct scatterlist *, sgt->sgl,
		(size_t)(base + count) * sizeof(struct scatterlist)) + base;
}

struct sg_extract_pages_ctx {
	unsigned long pages_addr;
};

static __always_inline void
sg_init_extract_pages(struct sg_extract_pages_ctx *ctx,
		      struct scatterlist *__bidi_indexable sg,
		      unsigned int sg_max)
{
	unsigned long end = (unsigned long)sg + array_size(sg_max, sizeof(*sg));

	ctx->pages_addr = end - array_size(sg_max, sizeof(struct page *));
}

__unsafe static __always_inline ssize_t
sg_iov_iter_extract_pages(struct iov_iter *iter,
			  struct sg_extract_pages_ctx *ctx,
			  ssize_t maxsize, unsigned int sg_max,
			  iov_iter_extraction_t flags, size_t *off)
{
	struct page **__single pages = __unsafe_forge_single(
		struct page **, (void *)ctx->pages_addr);
	ssize_t res = iov_iter_extract_pages(iter, &pages, maxsize, sg_max,
					     flags, off);

	ctx->pages_addr = (unsigned long)pages;
	return res;
}

__unsafe static __always_inline struct page *__safec_nullable
sg_pop_extracted_page(struct sg_extract_pages_ctx *ctx)
{
	struct page *_Unchecked *__single cur =
		__unsafe_forge_single(struct page *_Unchecked *,
				      (void *)ctx->pages_addr);
	struct page *__safec_nullable page =
		__unsafe_forge_single(struct page *__safec_nullable, *cur);

	*cur = __unsafe_forge_single(struct page *_Unchecked, NULL);
	ctx->pages_addr += sizeof(*cur);
	return page;
}

__unsafe static __always_inline const struct bio_vec *__bidi_indexable
sg_iter_bvec(const struct iov_iter *iter, unsigned long *nr_segs)
{
	*nr_segs = iter->nr_segs;
	return __unsafe_forge_bidi_indexable(
		const struct bio_vec *, iter->bvec,
		(size_t)(*nr_segs) * sizeof(struct bio_vec));
}

__unsafe static __always_inline const struct kvec *__bidi_indexable
sg_iter_kvec(const struct iov_iter *iter, unsigned long *nr_segs)
{
	*nr_segs = iter->nr_segs;
	return __unsafe_forge_bidi_indexable(
		const struct kvec *, iter->kvec,
		(size_t)(*nr_segs) * sizeof(struct kvec));
}

__unsafe static __always_inline struct page *_Static __safec_nullable
sg_kaddr_to_page(unsigned long kaddr)
{
	const void *__single paddr =
		__unsafe_forge_single(const void *, (void *)kaddr);

	if (is_vmalloc_or_module_addr(paddr))
		return vmalloc_to_page(paddr);
	return virt_to_page(paddr);
}

__unsafe static __always_inline const struct folio_queue *__safec_nullable
sg_iter_folioq_get(const struct iov_iter *iter, unsigned int *slot,
		   size_t *count)
{
	*slot = iter->folioq_slot;
	*count = iter->count;
	return iter->folioq;
}

__unsafe static __always_inline void
sg_iter_folioq_put(struct iov_iter *iter, const struct folio_queue *folioq,
		   unsigned int slot, ssize_t consumed)
{
	iter->folioq = folioq;
	iter->folioq_slot = slot;
	iter->count -= consumed;
}

__unsafe static __always_inline struct page *_Static
sg_folio_page0(struct folio *folio)
{
	return folio_page(folio, 0);
}

__unsafe static __always_inline struct xarray *
sg_iter_xarray_get(const struct iov_iter *iter, loff_t *start)
{
	*start = iter->xarray_start + iter->iov_offset;
	return iter->xarray;
}

__unsafe static __always_inline struct folio *
sg_entry_to_folio(void *entry)
{
	return __unsafe_forge_single(struct folio *, entry);
}

__unsafe static __always_inline enum iter_type
sg_iov_iter_type(const struct iov_iter *iter)
{
	return iov_iter_type(iter);
}

__unsafe static __always_inline struct scatterlist *__safec_nullable _Owned
sg_call_alloc_fn(sg_alloc_fn *alloc_fn, unsigned int alloc_size, gfp_t gfp_mask)
{
	return alloc_fn(alloc_size, gfp_mask);
}

__unsafe static __always_inline struct scatterlist *__safec_nullable _Unchecked
sg_set_sgl_owned(struct sg_table *table, struct scatterlist *_Owned sg)
{
	table->sgl = sg;
	return __unsafe_forge_single(struct scatterlist *_Unchecked, sg);
}

__unsafe static __always_inline struct scatterlist *__safec_nullable _Unchecked
sg_chain_owned(struct scatterlist *__safec_nullable _Unchecked prv,
	       unsigned int prv_nents, struct scatterlist *_Owned sg)
{
	sg_chain(__unsafe_forge_single(struct scatterlist *, prv), prv_nents,
		 sg);
	return __unsafe_forge_single(struct scatterlist *_Unchecked, sg);
}

__unsafe static __always_inline struct scatterlist *_Unchecked
sg_to_unchecked(struct scatterlist *sgl)
{
	return __unsafe_forge_single(struct scatterlist *_Unchecked, sgl);
}

__unsafe static __always_inline void
sg_append_restore_prv_len(struct sg_append_table *sgt_append,
			  unsigned int prv_len)
{
	if (sgt_append->prv)
		sgt_append->prv->length = prv_len;
}

__unsafe static __always_inline struct scatterlist *__safec_nullable
sg_next_from_cur(struct sg_append_table *table, struct scatterlist *cur)
{
	(void)table;
	return sg_next(cur);
}

__unsafe static __always_inline struct page *
sg_bvec_page(const struct bio_vec *bv)
{
	return bv->bv_page;
}

__unsafe static __always_inline unsigned long
sg_kvec_addr(const struct kvec *kv, unsigned long start)
{
	return (unsigned long)kv->iov_base + start;
}

__unsafe static __always_inline void
sg_mark_end_at(struct scatterlist *sgl, unsigned int idx)
{
	struct scatterlist *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(struct scatterlist *, sgl,
					      (size_t)(idx + 1) * sizeof(*sgl));

	sg_mark_end(&arr[idx]);
}
#else
#define sg_bug() BUG()
#define sg_err_ptr(err) ERR_PTR(err)
#define sg_iov_iter_type(iter) iov_iter_type(iter)
#endif

/**
 * sg_nents - return total count of entries in scatterlist
 * @sg:		The scatterlist
 *
 * Description:
 * Allows to know how many entries are in sg, taking into account
 * chaining as well
 *
 **/
int sg_nents(struct scatterlist *sg)
{
	int nents;
	for (nents = 0; sg; sg = sg_next(sg))
		nents++;
	return nents;
}
EXPORT_SYMBOL(sg_nents);

/**
 * sg_nents_for_len - return total count of entries in scatterlist
 *                    needed to satisfy the supplied length
 * @sg:		The scatterlist
 * @len:	The total required length
 *
 * Description:
 * Determines the number of entries in sg that are required to meet
 * the supplied length, taking into account chaining as well
 *
 * Returns:
 *   the number of sg entries needed, negative error on failure
 *
 **/
int sg_nents_for_len(struct scatterlist *sg, u64 len)
{
	int nents;
	u64 total;

	if (!len)
		return 0;

	for (nents = 0, total = 0; sg; sg = sg_next(sg)) {
		nents++;
		total += sg->length;
		if (total >= len)
			return nents;
	}

	return -EINVAL;
}
EXPORT_SYMBOL(sg_nents_for_len);

/**
 * sg_nents_for_dma - return the count of DMA-capable entries in scatterlist
 * @sgl:	The scatterlist
 * @sglen:	The current number of entries
 * @len:	The maximum length of DMA-capable block
 *
 * Description:
 * Determines the number of entries in @sgl which would be permitted in
 * DMA-capable transfer if list had been split accordingly, taking into
 * account chaining as well.
 *
 * Returns:
 *   the number of sgl entries needed
 *
 **/
int sg_nents_for_dma(struct scatterlist *sgl, unsigned int sglen, size_t len)
{
	struct scatterlist *sg;
	int i, nents = 0;

	for_each_sg(sgl, sg, sglen, i) {
		if (!sg)
			break;
		nents += DIV_ROUND_UP(sg_dma_len(sg), len);
	}
	return nents;
}
EXPORT_SYMBOL(sg_nents_for_dma);

/**
 * sg_last - return the last scatterlist entry in a list
 * @sgl:	First entry in the scatterlist
 * @nents:	Number of entries in the scatterlist
 *
 * Description:
 *   Should only be used casually, it (currently) scans the entire list
 *   to get the last entry.
 *
 *   Note that the @sgl pointer passed in need not be the first one,
 *   the important bit is that @nents denotes the number of entries that
 *   exist from @sgl.
 *
 **/
struct scatterlist *sg_last(struct scatterlist *sgl, unsigned int nents)
{
	struct scatterlist *sg, *ret = NULL;
	unsigned int i;

	for_each_sg(sgl, sg, nents, i) {
		if (!sg)
			break;
		ret = sg;
	}

	if (!ret) {
		sg_bug();
		return sgl;
	}
	if (!sg_is_last(ret))
		sg_bug();
	return ret;
}
EXPORT_SYMBOL(sg_last);

/**
 * sg_init_table - Initialize SG table
 * @sgl:	   The SG table
 * @nents:	   Number of entries in table
 *
 * Notes:
 *   If this is part of a chained sg table, sg_mark_end() should be
 *   used only on the last table part.
 *
 **/
void sg_init_table(struct scatterlist *sgl, unsigned int nents)
{
#ifdef __SAFE_C__
	sg_init_table_mem(sgl, nents);
#else
	memset(sgl, 0, sizeof(*sgl) * nents);
	sg_init_marker(sgl, nents);
#endif
}
EXPORT_SYMBOL(sg_init_table);

/**
 * sg_init_one - Initialize a single entry sg list
 * @sg:		 SG entry
 * @buf:	 Virtual address for IO
 * @buflen:	 IO length
 *
 **/
void sg_init_one(struct scatterlist *sg, const void *buf, unsigned int buflen)
{
	sg_init_table(sg, 1);
	sg_set_buf(sg, buf, buflen);
}
EXPORT_SYMBOL(sg_init_one);

/*
 * The default behaviour of sg_alloc_table() is to use these kmalloc/kfree
 * helpers.
 */
#ifdef __SAFE_C__
__unsafe
#endif
static struct scatterlist *__safec_nullable sg_kmalloc(unsigned int nents, gfp_t gfp_mask)
{
	if (nents == SG_MAX_SINGLE_ALLOC) {
		/*
		 * Kmemleak doesn't track page allocations as they are not
		 * commonly used (in a raw form) for kernel data structures.
		 * As we chain together a list of pages and then a normal
		 * kmalloc (tracked by kmemleak), in order to for that last
		 * allocation not to become decoupled (and thus a
		 * false-positive) we need to inform kmemleak of all the
		 * intermediate allocations.
		 */
#ifdef __SAFE_C__
		return sg_alloc_single_page(gfp_mask);
#else
		unsigned long addr = __get_free_page(gfp_mask);

		if (!addr)
			return NULL;
		kmemleak_alloc((void *)addr, PAGE_SIZE, 1, gfp_mask);
		return (struct scatterlist *)addr;
#endif
	} else
		return kmalloc_objs(struct scatterlist, nents, gfp_mask);
}

static void sg_kfree(struct scatterlist *sg, unsigned int nents)
{
	if (nents == SG_MAX_SINGLE_ALLOC) {
		kmemleak_free(sg);
		free_page((unsigned long) sg);
	} else
		kfree(sg);
}

/**
 * __sg_free_table - Free a previously mapped sg table
 * @table:	The sg table header to use
 * @max_ents:	The maximum number of entries per single scatterlist
 * @nents_first_chunk: Number of entries int the (preallocated) first
 * 	scatterlist chunk, 0 means no such preallocated first chunk
 * @free_fn:	Free function
 * @num_ents:	Number of entries in the table
 *
 *  Description:
 *    Free an sg table previously allocated and setup with
 *    __sg_alloc_table().  The @max_ents value must be identical to
 *    that previously used with __sg_alloc_table().
 *
 **/
#ifdef __SAFE_C__
__unsafe static __always_inline struct scatterlist *__safec_nullable
safec_sg_chain_at(struct scatterlist *sgl, unsigned int max_ents)
{
	struct scatterlist *__bidi_indexable sgl_arr =
		__unsafe_forge_bidi_indexable(struct scatterlist *, sgl,
					      (size_t)max_ents * sizeof(*sgl));

	return sg_chain_ptr(__unsafe_forge_single(struct scatterlist *,
						  &sgl_arr[max_ents - 1]));
}
#endif

void __sg_free_table(struct sg_table *table, unsigned int max_ents,
		     unsigned int nents_first_chunk, sg_free_fn *free_fn,
		     unsigned int num_ents)
{
	struct scatterlist *__safec_nullable sgl, *__safec_nullable next;
	unsigned curr_max_ents = nents_first_chunk ?: max_ents;

	if (unlikely(!table->sgl))
		return;

#ifdef __SAFE_C__
	sgl = sg_table_get_sgl(table);
#else
	sgl = table->sgl;
#endif
	while (num_ents && sgl) {
		unsigned int alloc_size = num_ents;
		unsigned int sg_size;

		/*
		 * If we have more than max_ents segments left,
		 * then assign 'next' to the sg table after the current one.
		 * sg_size is then one less than alloc size, since the last
		 * element is the chain pointer.
		 */
		if (alloc_size > curr_max_ents) {
#ifdef __SAFE_C__
			next = safec_sg_chain_at(sgl, curr_max_ents);
#else
			next = sg_chain_ptr(&sgl[curr_max_ents - 1]);
#endif
			alloc_size = curr_max_ents;
			sg_size = alloc_size - 1;
		} else {
			sg_size = alloc_size;
			next = NULL;
		}

		num_ents -= sg_size;
		if (nents_first_chunk)
			nents_first_chunk = 0;
		else
			free_fn(sgl, alloc_size);
		sgl = next;
		curr_max_ents = max_ents;
	}

#ifdef __SAFE_C__
	sg_table_clear_sgl(table);
#else
	table->sgl = NULL;
#endif
}
EXPORT_SYMBOL(__sg_free_table);

/**
 * sg_free_append_table - Free a previously allocated append sg table.
 * @table:	 The mapped sg append table header
 *
 **/
void sg_free_append_table(struct sg_append_table *table)
{
	__sg_free_table(&table->sgt, SG_MAX_SINGLE_ALLOC, 0, sg_kfree,
			table->total_nents);
}
EXPORT_SYMBOL(sg_free_append_table);


/**
 * sg_free_table - Free a previously allocated sg table
 * @table:	The mapped sg table header
 *
 **/
void sg_free_table(struct sg_table *table)
{
	__sg_free_table(table, SG_MAX_SINGLE_ALLOC, 0, sg_kfree,
			table->orig_nents);
}
EXPORT_SYMBOL(sg_free_table);

/**
 * __sg_alloc_table - Allocate and initialize an sg table with given allocator
 * @table:	The sg table header to use
 * @nents:	Number of entries in sg list
 * @max_ents:	The maximum number of entries the allocator returns per call
 * @first_chunk: first SGL if preallocated (may be %NULL)
 * @nents_first_chunk: Number of entries in the (preallocated) first
 * 	scatterlist chunk, 0 means no such preallocated chunk provided by user
 * @gfp_mask:	GFP allocation mask
 * @alloc_fn:	Allocator to use
 *
 * Description:
 *   This function returns a @table @nents long. The allocator is
 *   defined to return scatterlist chunks of maximum size @max_ents.
 *   Thus if @nents is bigger than @max_ents, the scatterlists will be
 *   chained in units of @max_ents.
 *
 * Notes:
 *   If this function returns non-0 (eg failure), the caller must call
 *   __sg_free_table() to cleanup any leftover allocations.
 *
 **/
int __sg_alloc_table(struct sg_table *table, unsigned int nents,
		     unsigned int max_ents, struct scatterlist *first_chunk,
		     unsigned int nents_first_chunk, gfp_t gfp_mask,
		     sg_alloc_fn *alloc_fn)
{
#ifdef __SAFE_C__
	struct scatterlist *__safec_nullable _Unchecked prv = NULL;
	bool has_prv = false;
#else
	struct scatterlist *sg, *prv;
#endif
	unsigned int left;
	unsigned curr_max_ents = nents_first_chunk ?: max_ents;
	unsigned prv_max_ents = 0;

#ifdef __SAFE_C__
	sg_zero_table(table);
#else
	memset(table, 0, sizeof(*table));
#endif

	if (nents == 0)
		return -EINVAL;
#ifdef CONFIG_ARCH_NO_SG_CHAIN
	if (WARN_ON_ONCE(nents > max_ents))
		return -EINVAL;
#endif

	left = nents;
#ifdef __SAFE_C__
	if (first_chunk) {
		unsigned int sg_size, alloc_size = left;

		if (alloc_size > curr_max_ents) {
			alloc_size = curr_max_ents;
			sg_size = alloc_size - 1;
		} else
			sg_size = alloc_size;

		left -= sg_size;
		sg_init_table(first_chunk, alloc_size);
		table->nents = table->orig_nents += sg_size;
		table->sgl = first_chunk;
		if (!left)
			sg_mark_end_at(first_chunk, sg_size - 1);
		prv = sg_to_unchecked(first_chunk);
		has_prv = true;
		prv_max_ents = curr_max_ents;
		curr_max_ents = max_ents;
	}
	while (left) {
		unsigned int sg_size, alloc_size = left;
		struct scatterlist *__safec_nullable _Owned new_sg;

		if (alloc_size > curr_max_ents) {
			alloc_size = curr_max_ents;
			sg_size = alloc_size - 1;
		} else
			sg_size = alloc_size;

		left -= sg_size;
		new_sg = sg_call_alloc_fn(alloc_fn, alloc_size, gfp_mask);
		if (!new_sg) {
			if (has_prv)
				table->nents = ++table->orig_nents;
			return -ENOMEM;
		}

		sg_init_table(new_sg, alloc_size);
		table->nents = table->orig_nents += sg_size;
		if (!left)
			sg_mark_end_at(new_sg, sg_size - 1);
		if (has_prv) {
			prv = sg_chain_owned(prv, prv_max_ents, new_sg);
		} else {
			prv = sg_set_sgl_owned(table, new_sg);
			has_prv = true;
		}

		prv_max_ents = curr_max_ents;
		curr_max_ents = max_ents;
	}
#else
	prv = NULL;
	do {
		unsigned int sg_size, alloc_size = left;

		if (alloc_size > curr_max_ents) {
			alloc_size = curr_max_ents;
			sg_size = alloc_size - 1;
		} else
			sg_size = alloc_size;

		left -= sg_size;

		if (first_chunk) {
			sg = first_chunk;
			first_chunk = NULL;
		} else {
			sg = alloc_fn(alloc_size, gfp_mask);
			if (unlikely(!sg)) {
				/*
				 * Adjust entry count to reflect that the last
				 * entry of the previous table won't be used for
				 * linkage.  Without this, sg_kfree() may get
				 * confused.
				 */
				if (prv)
					table->nents = ++table->orig_nents;

				return -ENOMEM;
			}
		}

		sg_init_table(sg, alloc_size);
		table->nents = table->orig_nents += sg_size;

		/*
		 * If this is the first mapping, assign the sg table header.
		 * If this is not the first mapping, chain previous part.
		 */
		if (prv)
			sg_chain(prv, prv_max_ents, sg);
		else
			table->sgl = sg;

		/*
		 * If no more entries after this one, mark the end
		 */
		if (!left)
			sg_mark_end(&sg[sg_size - 1]);

		prv = sg;
		prv_max_ents = curr_max_ents;
		curr_max_ents = max_ents;
	} while (left);
#endif

	return 0;
}
EXPORT_SYMBOL(__sg_alloc_table);

/**
 * sg_alloc_table - Allocate and initialize an sg table
 * @table:	The sg table header to use
 * @nents:	Number of entries in sg list
 * @gfp_mask:	GFP allocation mask
 *
 *  Description:
 *    Allocate and initialize an sg table. If @nents is larger than
 *    SG_MAX_SINGLE_ALLOC a chained sg table will be setup.
 *
 **/
int sg_alloc_table(struct sg_table *table, unsigned int nents, gfp_t gfp_mask)
{
	int ret;

	ret = __sg_alloc_table(table, nents, SG_MAX_SINGLE_ALLOC,
			       NULL, 0, gfp_mask, sg_kmalloc);
	if (unlikely(ret))
		sg_free_table(table);
	return ret;
}
EXPORT_SYMBOL(sg_alloc_table);

#ifdef __SAFE_C__
__unsafe static struct scatterlist *get_next_sg(struct sg_append_table *table,
				       unsigned long cur_addr,
				       unsigned long needed_sges,
				       gfp_t gfp_mask)
{
	struct scatterlist *__safec_nullable cur =
		__unsafe_forge_single(struct scatterlist *__safec_nullable,
				      (void *)cur_addr);
	struct scatterlist *new_sg, *next_sg = NULL;
	unsigned int alloc_size;

	if (cur) {
		struct scatterlist *__safec_nullable nsg = sg_next(cur);

		if (!nsg)
			return sg_err_ptr(-EINVAL);
		next_sg = nsg;
		/* Check if last entry should be keeped for chainning */
		if (!sg_is_last(next_sg) || needed_sges == 1)
			return next_sg;
	}

	alloc_size = min_t(unsigned long, needed_sges, SG_MAX_SINGLE_ALLOC);
	new_sg = sg_kmalloc(alloc_size, gfp_mask);
	if (!new_sg)
		return sg_err_ptr(-ENOMEM);
	sg_init_table(new_sg, alloc_size);
	if (cur) {
		if (!next_sg)
			return sg_err_ptr(-EINVAL);
		table->total_nents += alloc_size - 1;
		__sg_chain(next_sg, new_sg);
	} else {
		table->sgt.sgl = new_sg;
		table->total_nents = alloc_size;
	}
	return new_sg;
}
#else
static struct scatterlist *get_next_sg(struct sg_append_table *table,
				       struct scatterlist *__safec_nullable cur,
				       unsigned long needed_sges,
				       gfp_t gfp_mask)
{
	struct scatterlist *new_sg, *next_sg = NULL;
	unsigned int alloc_size;

	if (cur) {
		struct scatterlist *__safec_nullable nsg = sg_next(cur);

		if (!nsg)
			return sg_err_ptr(-EINVAL);
		next_sg = nsg;
		/* Check if last entry should be keeped for chainning */
		if (!sg_is_last(next_sg) || needed_sges == 1)
			return next_sg;
	}

	alloc_size = min_t(unsigned long, needed_sges, SG_MAX_SINGLE_ALLOC);
	new_sg = sg_kmalloc(alloc_size, gfp_mask);
	if (!new_sg)
		return sg_err_ptr(-ENOMEM);
	sg_init_table(new_sg, alloc_size);
	if (cur) {
		if (!next_sg)
			return sg_err_ptr(-EINVAL);
		table->total_nents += alloc_size - 1;
		__sg_chain(next_sg, new_sg);
	} else {
		table->sgt.sgl = new_sg;
		table->total_nents = alloc_size;
	}
	return new_sg;
}
#endif

static bool pages_are_mergeable(const struct page *a, const struct page *b)
{
	if (page_to_pfn(a) != page_to_pfn(b) + 1)
		return false;
	if (!zone_device_pages_have_same_pgmap(a, b))
		return false;
	return true;
}

/**
 * sg_alloc_append_table_from_pages - Allocate and initialize an append sg
 *                                    table from an array of pages
 * @sgt_append:  The sg append table to use
 * @pages:       Pointer to an array of page pointers
 * @n_pages:     Number of pages in the pages array
 * @offset:      Offset from start of the first page to the start of a buffer
 * @size:        Number of valid bytes in the buffer (after offset)
 * @max_segment: Maximum size of a scatterlist element in bytes
 * @left_pages:  Left pages caller have to set after this call
 * @gfp_mask:	 GFP allocation mask
 *
 * Description:
 *    In the first call it allocate and initialize an sg table from a list of
 *    pages, else reuse the scatterlist from sgt_append. Contiguous ranges of
 *    the pages are squashed into a single scatterlist entry up to the maximum
 *    size specified in @max_segment.  A user may provide an offset at a start
 *    and a size of valid data in a buffer specified by the page array. The
 *    returned sg table is released by sg_free_append_table
 *
 * Returns:
 *   0 on success, negative error on failure
 *
 * Notes:
 *   If this function returns non-0 (eg failure), the caller must call
 *   sg_free_append_table() to cleanup any leftover allocations.
 *
 *   In the fist call, sgt_append must by initialized.
 */
__unsafe static __always_inline struct page *_Static
sg_page_at(struct page *_Unchecked *pages, unsigned int n_pages, unsigned int idx)
{
	struct page *_Unchecked *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(struct page *_Unchecked *, pages,
					      (size_t)n_pages * sizeof(*pages));

	return __unsafe_forge_single(struct page *, arr[idx]);
}

int sg_alloc_append_table_from_pages(struct sg_append_table *sgt_append,
		struct page *_Unchecked *pages, unsigned int n_pages, unsigned int offset,
		unsigned long size, unsigned int max_segment,
		unsigned int left_pages, gfp_t gfp_mask)
{
	unsigned int chunks, cur_page, seg_len, i, prv_len = 0;
	unsigned int total_pages = n_pages, base = 0;
	unsigned int added_nents = 0;
#ifdef __SAFE_C__
	struct scatterlist *__safec_nullable s = sg_append_get_prv(sgt_append);
#else
	struct scatterlist *s = sgt_append->prv;
#endif
	struct page *last_pg;

	/*
	 * The algorithm below requires max_segment to be aligned to PAGE_SIZE
	 * otherwise it can overshoot.
	 */
	max_segment = ALIGN_DOWN(max_segment, PAGE_SIZE);
	if (WARN_ON(max_segment < PAGE_SIZE))
		return -EINVAL;

	if (IS_ENABLED(CONFIG_ARCH_NO_SG_CHAIN) && s)
		return -EOPNOTSUPP;

	if (s) {
		unsigned long next_pfn;

		if (WARN_ON(offset))
			return -EINVAL;

		/* Merge contiguous pages into the last SG */
		prv_len = s->length;
		next_pfn = (sg_phys(s) + prv_len) / PAGE_SIZE;
		if (page_to_pfn(sg_page_at(pages, total_pages, base)) == next_pfn) {
#ifdef __SAFE_C__
			last_pg = sg_pfn_to_page(next_pfn - 1);
#else
			last_pg = pfn_to_page(next_pfn - 1);
#endif
			while (n_pages &&
			       pages_are_mergeable(sg_page_at(pages, total_pages, base),
						   last_pg)) {
				if (s->length + PAGE_SIZE > max_segment)
					break;
				s->length += PAGE_SIZE;
				last_pg = sg_page_at(pages, total_pages, base);
				base++;
				n_pages--;
			}
			if (!n_pages)
				goto out;
		}
	}

	/* compute number of contiguous chunks */
	chunks = 1;
	seg_len = 0;
	for (i = 1; i < n_pages; i++) {
		seg_len += PAGE_SIZE;
		if (seg_len >= max_segment ||
		    !pages_are_mergeable(sg_page_at(pages, total_pages, base + i),
					 sg_page_at(pages, total_pages, base + i - 1))) {
			chunks++;
			seg_len = 0;
		}
	}

	/* merging chunks and putting them into the scatterlist */
	cur_page = 0;
	for (i = 0; i < chunks; i++) {
		unsigned int j, chunk_size;
		struct scatterlist *ns;

		/* look for the end of the current chunk */
		seg_len = 0;
		for (j = cur_page + 1; j < n_pages; j++) {
			seg_len += PAGE_SIZE;
			if (seg_len >= max_segment ||
			    !pages_are_mergeable(sg_page_at(pages, total_pages, base + j),
						 sg_page_at(pages, total_pages, base + j - 1)))
				break;
		}

		/* Pass how many chunks might be left */
#ifdef __SAFE_C__
		ns = get_next_sg(sgt_append, (unsigned long)s,
				 chunks - i + left_pages, gfp_mask);
#else
		ns = get_next_sg(sgt_append, s, chunks - i + left_pages,
				 gfp_mask);
#endif
		if (IS_ERR(ns)) {
			int err = PTR_ERR(ns);

			/*
			 * Adjust entry length to be as before function was
			 * called.
			 */
#ifdef __SAFE_C__
			sg_append_restore_prv_len(sgt_append, prv_len);
#else
			if (sgt_append->prv)
				sgt_append->prv->length = prv_len;
#endif
			return err;
		}
		chunk_size = ((j - cur_page) << PAGE_SHIFT) - offset;
		sg_set_page(ns, sg_page_at(pages, total_pages, base + cur_page),
			    min_t(unsigned long, size, chunk_size), offset);
		s = ns;
		added_nents++;
		size -= chunk_size;
		offset = 0;
		cur_page = j;
	}
	if (!s)
		return -EINVAL;
	sgt_append->sgt.nents += added_nents;
	sgt_append->sgt.orig_nents = sgt_append->sgt.nents;
	sgt_append->prv = s;
out:
	if (!left_pages && s)
		sg_mark_end(s);
	return 0;
}
EXPORT_SYMBOL(sg_alloc_append_table_from_pages);

/**
 * sg_alloc_table_from_pages_segment - Allocate and initialize an sg table from
 *                                     an array of pages and given maximum
 *                                     segment.
 * @sgt:	 The sg table header to use
 * @pages:	 Pointer to an array of page pointers
 * @n_pages:	 Number of pages in the pages array
 * @offset:      Offset from start of the first page to the start of a buffer
 * @size:        Number of valid bytes in the buffer (after offset)
 * @max_segment: Maximum size of a scatterlist element in bytes
 * @gfp_mask:	 GFP allocation mask
 *
 *  Description:
 *    Allocate and initialize an sg table from a list of pages. Contiguous
 *    ranges of the pages are squashed into a single scatterlist node up to the
 *    maximum size specified in @max_segment. A user may provide an offset at a
 *    start and a size of valid data in a buffer specified by the page array.
 *
 *    The returned sg table is released by sg_free_table.
 *
 *  Returns:
 *   0 on success, negative error on failure
 */
int sg_alloc_table_from_pages_segment(struct sg_table *sgt, struct page *_Unchecked *pages,
				unsigned int n_pages, unsigned int offset,
				unsigned long size, unsigned int max_segment,
				gfp_t gfp_mask)
{
	struct sg_append_table append = {};
	int err;

	err = sg_alloc_append_table_from_pages(&append, pages, n_pages, offset,
					       size, max_segment, 0, gfp_mask);
	if (err) {
		sg_free_append_table(&append);
		return err;
	}
#ifdef __SAFE_C__
	sg_copy_table(sgt, &append.sgt);
#else
	memcpy(sgt, &append.sgt, sizeof(*sgt));
#endif
	WARN_ON(append.total_nents != sgt->orig_nents);
	return 0;
}
EXPORT_SYMBOL(sg_alloc_table_from_pages_segment);

#ifdef CONFIG_SGL_ALLOC

/**
 * sgl_alloc_order - allocate a scatterlist and its pages
 * @length: Length in bytes of the scatterlist. Must be at least one
 * @order: Second argument for alloc_pages()
 * @chainable: Whether or not to allocate an extra element in the scatterlist
 *	for scatterlist chaining purposes
 * @gfp: Memory allocation flags
 * @nent_p: [out] Number of entries in the scatterlist that have pages
 *
 * Returns: A pointer to an initialized scatterlist or %NULL upon failure.
 */
struct scatterlist *sgl_alloc_order(unsigned long long length,
				    unsigned int order, bool chainable,
				    gfp_t gfp, unsigned int *nent_p)
{
	struct scatterlist *sgl, *sg;
	struct page *page;
	unsigned int nent, nalloc;
	u32 elem_len;

	nent = round_up(length, PAGE_SIZE << order) >> (PAGE_SHIFT + order);
	/* Check for integer overflow */
	if (length > (nent << (PAGE_SHIFT + order)))
		return NULL;
	nalloc = nent;
	if (chainable) {
		/* Check for integer overflow */
		if (nalloc + 1 < nalloc)
			return NULL;
		nalloc++;
	}
	sgl = kmalloc_objs(struct scatterlist, nalloc, gfp & ~GFP_DMA);
	if (!sgl)
		return NULL;

	sg_init_table(sgl, nalloc);
	sg = sgl;
	while (length) {
		elem_len = min_t(u64, length, PAGE_SIZE << order);
		page = alloc_pages(gfp, order);
		if (!page) {
			sgl_free_order(sgl, order);
			return NULL;
		}

		sg_set_page(sg, page, elem_len, 0);
		length -= elem_len;
		sg = sg_next(sg);
	}
	WARN_ONCE(length, "length = %lld\n", length);
	if (nent_p)
		*nent_p = nent;
	return sgl;
}
EXPORT_SYMBOL(sgl_alloc_order);

/**
 * sgl_alloc - allocate a scatterlist and its pages
 * @length: Length in bytes of the scatterlist
 * @gfp: Memory allocation flags
 * @nent_p: [out] Number of entries in the scatterlist
 *
 * Returns: A pointer to an initialized scatterlist or %NULL upon failure.
 */
struct scatterlist *sgl_alloc(unsigned long long length, gfp_t gfp,
			      unsigned int *nent_p)
{
	return sgl_alloc_order(length, 0, false, gfp, nent_p);
}
EXPORT_SYMBOL(sgl_alloc);

/**
 * sgl_free_n_order - free a scatterlist and its pages
 * @sgl: Scatterlist with one or more elements
 * @nents: Maximum number of elements to free
 * @order: Second argument for __free_pages()
 *
 * Notes:
 * - If several scatterlists have been chained and each chain element is
 *   freed separately then it's essential to set nents correctly to avoid that a
 *   page would get freed twice.
 * - All pages in a chained scatterlist can be freed at once by setting @nents
 *   to a high number.
 */
void sgl_free_n_order(struct scatterlist *sgl, int nents, int order)
{
	struct scatterlist *sg;
	struct page *page;
	int i;

	for_each_sg(sgl, sg, nents, i) {
		if (!sg)
			break;
		page = sg_page(sg);
		if (page)
			__free_pages(page, order);
	}
	kfree(sgl);
}
EXPORT_SYMBOL(sgl_free_n_order);

/**
 * sgl_free_order - free a scatterlist and its pages
 * @sgl: Scatterlist with one or more elements
 * @order: Second argument for __free_pages()
 */
void sgl_free_order(struct scatterlist *sgl, int order)
{
	sgl_free_n_order(sgl, INT_MAX, order);
}
EXPORT_SYMBOL(sgl_free_order);

/**
 * sgl_free - free a scatterlist and its pages
 * @sgl: Scatterlist with one or more elements
 */
void sgl_free(struct scatterlist *sgl)
{
	sgl_free_order(sgl, 0);
}
EXPORT_SYMBOL(sgl_free);

#endif /* CONFIG_SGL_ALLOC */

void __sg_page_iter_start(struct sg_page_iter *piter,
			  struct scatterlist *sglist, unsigned int nents,
			  unsigned long pgoffset)
{
	piter->__pg_advance = 0;
	piter->__nents = nents;

	piter->sg = sglist;
	piter->sg_pgoffset = pgoffset;
}
EXPORT_SYMBOL(__sg_page_iter_start);

static int sg_page_count(struct scatterlist *sg)
{
	return PAGE_ALIGN(sg->offset + sg->length) >> PAGE_SHIFT;
}

bool __sg_page_iter_next(struct sg_page_iter *piter)
{
	struct scatterlist *__safec_nullable sg;

	if (!piter->__nents || !piter->sg)
		return false;

	piter->sg_pgoffset += piter->__pg_advance;
	piter->__pg_advance = 1;

#ifdef __SAFE_C__
	sg = sg_piter_get_sg(piter);
#else
	sg = piter->sg;
#endif
	while (sg && piter->sg_pgoffset >= sg_page_count(sg)) {
		piter->sg_pgoffset -= sg_page_count(sg);
		sg = sg_next(sg);
		piter->sg = sg;
		if (!--piter->__nents || !sg)
			return false;
	}

	return true;
}
EXPORT_SYMBOL(__sg_page_iter_next);

static int sg_dma_page_count(struct scatterlist *sg)
{
	return PAGE_ALIGN(sg->offset + sg_dma_len(sg)) >> PAGE_SHIFT;
}

bool __sg_page_iter_dma_next(struct sg_dma_page_iter *dma_iter)
{
	struct sg_page_iter *piter = &dma_iter->base;
	struct scatterlist *__safec_nullable sg;

	if (!piter->__nents || !piter->sg)
		return false;

	piter->sg_pgoffset += piter->__pg_advance;
	piter->__pg_advance = 1;

#ifdef __SAFE_C__
	sg = sg_piter_get_sg(piter);
#else
	sg = piter->sg;
#endif
	while (sg && piter->sg_pgoffset >= sg_dma_page_count(sg)) {
		piter->sg_pgoffset -= sg_dma_page_count(sg);
		sg = sg_next(sg);
		piter->sg = sg;
		if (!--piter->__nents || !sg)
			return false;
	}

	return true;
}
EXPORT_SYMBOL(__sg_page_iter_dma_next);

/**
 * sg_miter_start - start mapping iteration over a sg list
 * @miter: sg mapping iter to be started
 * @sgl: sg list to iterate over
 * @nents: number of sg entries
 * @flags: sg iterator flags
 *
 * Description:
 *   Starts mapping iterator @miter.
 *
 * Context:
 *   Don't care.
 */
void sg_miter_start(struct sg_mapping_iter *miter, struct scatterlist *sgl,
		    unsigned int nents, unsigned int flags)
{
#ifdef __SAFE_C__
	sg_zero_miter(miter);
#else
	memset(miter, 0, sizeof(struct sg_mapping_iter));
#endif

	__sg_page_iter_start(&miter->piter, sgl, nents, 0);
	WARN_ON(!(flags & (SG_MITER_TO_SG | SG_MITER_FROM_SG)));
	miter->__flags = flags;
}
EXPORT_SYMBOL(sg_miter_start);

static bool sg_miter_get_next_page(struct sg_mapping_iter *miter)
{
	if (!miter->__remaining) {
		struct scatterlist *__safec_nullable sg;

		if (!__sg_page_iter_next(&miter->piter))
			return false;

#ifdef __SAFE_C__
		sg = sg_piter_get_sg(&miter->piter);
#else
		sg = miter->piter.sg;
#endif
		if (!sg)
			return false;

		miter->__offset = miter->piter.sg_pgoffset ? 0 : sg->offset;
		miter->piter.sg_pgoffset += miter->__offset >> PAGE_SHIFT;
		miter->__offset &= PAGE_SIZE - 1;
		miter->__remaining = sg->offset + sg->length -
				     (miter->piter.sg_pgoffset << PAGE_SHIFT) -
				     miter->__offset;
		miter->__remaining = min_t(unsigned long, miter->__remaining,
					   PAGE_SIZE - miter->__offset);
	}

	return true;
}

/**
 * sg_miter_skip - reposition mapping iterator
 * @miter: sg mapping iter to be skipped
 * @offset: number of bytes to plus the current location
 *
 * Description:
 *   Sets the offset of @miter to its current location plus @offset bytes.
 *   If mapping iterator @miter has been proceeded by sg_miter_next(), this
 *   stops @miter.
 *
 * Context:
 *   Don't care.
 *
 * Returns:
 *   true if @miter contains the valid mapping.  false if end of sg
 *   list is reached.
 */
bool sg_miter_skip(struct sg_mapping_iter *miter, off_t offset)
{
	sg_miter_stop(miter);

	while (offset) {
		off_t consumed;

		if (!sg_miter_get_next_page(miter))
			return false;

		consumed = min_t(off_t, offset, miter->__remaining);
		miter->__offset += consumed;
		miter->__remaining -= consumed;
		offset -= consumed;
	}

	return true;
}
EXPORT_SYMBOL(sg_miter_skip);

/**
 * sg_miter_next - proceed mapping iterator to the next mapping
 * @miter: sg mapping iter to proceed
 *
 * Description:
 *   Proceeds @miter to the next mapping.  @miter should have been started
 *   using sg_miter_start().  On successful return, @miter->page,
 *   @miter->addr and @miter->length point to the current mapping.
 *
 * Context:
 *   May sleep if !SG_MITER_ATOMIC && !SG_MITER_LOCAL.
 *
 * Returns:
 *   true if @miter contains the next mapping.  false if end of sg
 *   list is reached.
 */
bool sg_miter_next(struct sg_mapping_iter *miter)
{
	sg_miter_stop(miter);

	/*
	 * Get to the next page if necessary.
	 * __remaining, __offset is adjusted by sg_miter_stop
	 */
	if (!sg_miter_get_next_page(miter))
		return false;

	miter->page = sg_page_iter_page(&miter->piter);
	miter->consumed = miter->length = miter->__remaining;

#ifdef __SAFE_C__
	sg_miter_map_page(miter);
#else
	if (miter->__flags & SG_MITER_ATOMIC)
		miter->addr = kmap_atomic(miter->page) + miter->__offset;
	else if (miter->__flags & SG_MITER_LOCAL)
		miter->addr = kmap_local_page(miter->page) + miter->__offset;
	else
		miter->addr = kmap(miter->page) + miter->__offset;
#endif

	return true;
}
EXPORT_SYMBOL(sg_miter_next);

/**
 * sg_miter_stop - stop mapping iteration
 * @miter: sg mapping iter to be stopped
 *
 * Description:
 *   Stops mapping iterator @miter.  @miter should have been started
 *   using sg_miter_start().  A stopped iteration can be resumed by
 *   calling sg_miter_next() on it.  This is useful when resources (kmap)
 *   need to be released during iteration.
 *
 * Context:
 *   Don't care otherwise.
 */
void sg_miter_stop(struct sg_mapping_iter *miter)
{
	WARN_ON(miter->consumed > miter->length);

	/* drop resources from the last iteration */
	if (miter->addr) {
		miter->__offset += miter->consumed;
		miter->__remaining -= miter->consumed;

#ifdef __SAFE_C__
		sg_miter_unmap_page(miter);
#else
		if (miter->__flags & SG_MITER_TO_SG)
			flush_dcache_page(miter->page);

		if (miter->__flags & SG_MITER_ATOMIC) {
			WARN_ON_ONCE(!pagefault_disabled());
			kunmap_atomic(miter->addr);
		} else if (miter->__flags & SG_MITER_LOCAL)
			kunmap_local(miter->addr);
		else
			kunmap(miter->page);

		miter->page = NULL;
		miter->addr = NULL;
#endif
		miter->length = 0;
		miter->consumed = 0;
	}
}
EXPORT_SYMBOL(sg_miter_stop);

/**
 * sg_copy_buffer - Copy data between a linear buffer and an SG list
 * @sgl:		 The SG list
 * @nents:		 Number of SG entries
 * @buf:		 Where to copy from
 * @buflen:		 The number of bytes to copy
 * @skip:		 Number of bytes to skip before copying
 * @to_buffer:		 transfer direction (true == from an sg list to a
 *			 buffer, false == from a buffer to an sg list)
 *
 * Returns the number of copied bytes.
 *
 **/
static size_t __sg_copy_buffer(struct scatterlist *sgl, unsigned int nents,
			       void *__safec_nullable to_buf,
			       const void *__safec_nullable from_buf,
			       size_t buflen, off_t skip)
{
	unsigned int offset = 0;
	struct sg_mapping_iter miter;
	unsigned int sg_flags = SG_MITER_LOCAL;
#ifdef __SAFE_C__
	u8 *__bidi_indexable __safec_nullable to_b = sg_forge_u8_buf(to_buf, buflen);
	const u8 *__bidi_indexable __safec_nullable from_b = sg_forge_cu8_buf(from_buf, buflen);
#else
	u8 *to_b = to_buf;
	const u8 *from_b = from_buf;
#endif

	if (to_buf)
		sg_flags |= SG_MITER_FROM_SG;
	else
		sg_flags |= SG_MITER_TO_SG;

	sg_miter_start(&miter, sgl, nents, sg_flags);

	if (!sg_miter_skip(&miter, skip))
		return 0;

	while ((offset < buflen) && sg_miter_next(&miter)) {
		unsigned int len;

		len = min(miter.length, buflen - offset);

#ifdef __SAFE_C__
		if (to_b)
			sg_miter_copy_from(to_b + offset, &miter, len);
		else if (from_b)
			sg_miter_copy_to(&miter, from_b + offset, len);
#else
		if (to_b)
			memcpy(to_b + offset, miter.addr, len);
		else if (from_b)
			memcpy(miter.addr, from_b + offset, len);
#endif

		offset += len;
	}

	sg_miter_stop(&miter);

	return offset;
}

size_t sg_copy_buffer(struct scatterlist *sgl, unsigned int nents, void *buf,
		      size_t buflen, off_t skip, bool to_buffer)
{
	if (to_buffer)
		return __sg_copy_buffer(sgl, nents, buf, 0, buflen, skip);
	return __sg_copy_buffer(sgl, nents, 0, buf, buflen, skip);
}
EXPORT_SYMBOL(sg_copy_buffer);

/**
 * sg_copy_from_buffer - Copy from a linear buffer to an SG list
 * @sgl:		 The SG list
 * @nents:		 Number of SG entries
 * @buf:		 Where to copy from
 * @buflen:		 The number of bytes to copy
 *
 * Returns the number of copied bytes.
 *
 **/
size_t sg_copy_from_buffer(struct scatterlist *sgl, unsigned int nents,
			   const void *buf, size_t buflen)
{
	return __sg_copy_buffer(sgl, nents, 0, buf, buflen, 0);
}
EXPORT_SYMBOL(sg_copy_from_buffer);

/**
 * sg_copy_to_buffer - Copy from an SG list to a linear buffer
 * @sgl:		 The SG list
 * @nents:		 Number of SG entries
 * @buf:		 Where to copy to
 * @buflen:		 The number of bytes to copy
 *
 * Returns the number of copied bytes.
 *
 **/
size_t sg_copy_to_buffer(struct scatterlist *sgl, unsigned int nents,
			 void *buf, size_t buflen)
{
	return __sg_copy_buffer(sgl, nents, buf, 0, buflen, 0);
}
EXPORT_SYMBOL(sg_copy_to_buffer);

/**
 * sg_pcopy_from_buffer - Copy from a linear buffer to an SG list
 * @sgl:		 The SG list
 * @nents:		 Number of SG entries
 * @buf:		 Where to copy from
 * @buflen:		 The number of bytes to copy
 * @skip:		 Number of bytes to skip before copying
 *
 * Returns the number of copied bytes.
 *
 **/
size_t sg_pcopy_from_buffer(struct scatterlist *sgl, unsigned int nents,
			    const void *buf, size_t buflen, off_t skip)
{
	return __sg_copy_buffer(sgl, nents, 0, buf, buflen, skip);
}
EXPORT_SYMBOL(sg_pcopy_from_buffer);

/**
 * sg_pcopy_to_buffer - Copy from an SG list to a linear buffer
 * @sgl:		 The SG list
 * @nents:		 Number of SG entries
 * @buf:		 Where to copy to
 * @buflen:		 The number of bytes to copy
 * @skip:		 Number of bytes to skip before copying
 *
 * Returns the number of copied bytes.
 *
 **/
size_t sg_pcopy_to_buffer(struct scatterlist *sgl, unsigned int nents,
			  void *buf, size_t buflen, off_t skip)
{
	return sg_copy_buffer(sgl, nents, buf, buflen, skip, true);
}
EXPORT_SYMBOL(sg_pcopy_to_buffer);

/**
 * sg_zero_buffer - Zero-out a part of a SG list
 * @sgl:		 The SG list
 * @nents:		 Number of SG entries
 * @buflen:		 The number of bytes to zero out
 * @skip:		 Number of bytes to skip before zeroing
 *
 * Returns the number of bytes zeroed.
 **/
size_t sg_zero_buffer(struct scatterlist *sgl, unsigned int nents,
		       size_t buflen, off_t skip)
{
	unsigned int offset = 0;
	struct sg_mapping_iter miter;
	unsigned int sg_flags = SG_MITER_LOCAL | SG_MITER_TO_SG;

	sg_miter_start(&miter, sgl, nents, sg_flags);

	if (!sg_miter_skip(&miter, skip))
		return false;

	while (offset < buflen && sg_miter_next(&miter)) {
		unsigned int len;

		len = min(miter.length, buflen - offset);
#ifdef __SAFE_C__
		sg_miter_zero(&miter, len);
#else
		memset(miter.addr, 0, len);
#endif

		offset += len;
	}

	sg_miter_stop(&miter);
	return offset;
}
EXPORT_SYMBOL(sg_zero_buffer);

/*
 * Extract and pin a list of up to sg_max pages from UBUF- or IOVEC-class
 * iterators, and add them to the scatterlist.
 */
static ssize_t extract_user_to_sg(struct iov_iter *iter,
				  ssize_t maxsize,
				  struct sg_table *sgtable,
				  unsigned int sg_max,
				  iov_iter_extraction_t extraction_flags)
{
#ifdef __SAFE_C__
	struct scatterlist *__bidi_indexable sg =
		sg_table_sgl_slice(sgtable, sgtable->nents, sg_max);
	struct sg_extract_pages_ctx ctx = {};
#else
	struct scatterlist *sg = sgtable->sgl + sgtable->nents;
	struct page **pages;
#endif
	unsigned int npages;
	ssize_t ret = 0, res;
	size_t len, off;

#ifdef __SAFE_C__
	sg_init_extract_pages(&ctx, sg, sg_max);
#else
	/* We decant the page list into the tail of the scatterlist */
	pages = (void *)sg + array_size(sg_max, sizeof(struct scatterlist));
	pages -= sg_max;
#endif

	do {
#ifdef __SAFE_C__
		res = sg_iov_iter_extract_pages(iter, &ctx, maxsize, sg_max,
						extraction_flags, &off);
#else
		res = iov_iter_extract_pages(iter, &pages, maxsize, sg_max,
					     extraction_flags, &off);
#endif
		if (res <= 0)
			goto failed;

		len = res;
		maxsize -= len;
		ret += len;
		npages = DIV_ROUND_UP(off + len, PAGE_SIZE);
		sg_max -= npages;

#ifdef __SAFE_C__
		for (; npages > 0; npages--) {
			struct page *__safec_nullable page =
				sg_pop_extracted_page(&ctx);
			size_t seg = min_t(size_t, PAGE_SIZE - off, len);

			if (!page) {
				WARN_ON_ONCE(1);
				res = -EFAULT;
				goto failed;
			}
			sg_set_page(sg, page, seg, off);
			sgtable->nents++;
			sg++;
			len -= seg;
			off = 0;
		}
#else
		for (; npages > 0; npages--) {
			struct page *page = *pages;
			size_t seg = min_t(size_t, PAGE_SIZE - off, len);

			*pages++ = NULL;
			sg_set_page(sg, page, seg, off);
			sgtable->nents++;
			sg++;
			len -= seg;
			off = 0;
		}
#endif
	} while (maxsize > 0 && sg_max > 0);

	return ret;

failed:
#ifdef __SAFE_C__
	if (sgtable->nents > sgtable->orig_nents) {
		struct scatterlist *__bidi_indexable fsgl =
			sg_table_sgl_slice(sgtable, 0, sgtable->nents);

		while (sgtable->nents > sgtable->orig_nents)
			unpin_user_page(sg_page(&fsgl[--sgtable->nents]));
	}
#else
	while (sgtable->nents > sgtable->orig_nents)
		unpin_user_page(sg_page(&sgtable->sgl[--sgtable->nents]));
#endif
	return res;
}

/*
 * Extract up to sg_max pages from a BVEC-type iterator and add them to the
 * scatterlist.  The pages are not pinned.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
sg_set_bvec_page(struct scatterlist *sg, const struct bio_vec *bv,
		 unsigned int len, unsigned int offset)
{
	sg_set_page(sg, sg_bvec_page(bv), len, offset);
}

__unsafe static __always_inline void
sg_set_folio_page0(struct scatterlist *sg, const struct folio *folio,
		   unsigned int len, unsigned int offset)
{
	sg_set_page(sg, sg_folio_page0((struct folio *)folio), len, offset);
}
#endif

static ssize_t extract_bvec_to_sg(struct iov_iter *iter,
				  ssize_t maxsize,
				  struct sg_table *sgtable,
				  unsigned int sg_max,
				  iov_iter_extraction_t extraction_flags)
{
#ifdef __SAFE_C__
	unsigned long nr_segs;
	const struct bio_vec *__bidi_indexable bv = sg_iter_bvec(iter, &nr_segs);
	struct scatterlist *__bidi_indexable sg =
		sg_table_sgl_slice(sgtable, sgtable->nents, sg_max);
#else
	const struct bio_vec *bv = iter->bvec;
	struct scatterlist *sg = sgtable->sgl + sgtable->nents;
	unsigned long nr_segs = iter->nr_segs;
#endif
	unsigned long start = iter->iov_offset;
	unsigned int i;
	ssize_t ret = 0;

	for (i = 0; i < nr_segs; i++) {
		size_t off, len;

		len = bv[i].bv_len;
		if (start >= len) {
			start -= len;
			continue;
		}

		len = min_t(size_t, maxsize, len - start);
		off = bv[i].bv_offset + start;

#ifdef __SAFE_C__
		sg_set_bvec_page(sg, &bv[i], len, off);
#else
		sg_set_page(sg, bv[i].bv_page, len, off);
#endif
		sgtable->nents++;
		sg++;
		sg_max--;

		ret += len;
		maxsize -= len;
		if (maxsize <= 0 || sg_max == 0)
			break;
		start = 0;
	}

	if (ret > 0)
		iov_iter_advance(iter, ret);
	return ret;
}

/*
 * Extract up to sg_max pages from a KVEC-type iterator and add them to the
 * scatterlist.  This can deal with vmalloc'd buffers as well as kmalloc'd or
 * static buffers.  The pages are not pinned.
 */
static ssize_t extract_kvec_to_sg(struct iov_iter *iter,
				  ssize_t maxsize,
				  struct sg_table *sgtable,
				  unsigned int sg_max,
				  iov_iter_extraction_t extraction_flags)
{
#ifdef __SAFE_C__
	unsigned long nr_segs;
	const struct kvec *__bidi_indexable kv = sg_iter_kvec(iter, &nr_segs);
	struct scatterlist *__bidi_indexable sg =
		sg_table_sgl_slice(sgtable, sgtable->nents, sg_max);
#else
	const struct kvec *kv = iter->kvec;
	struct scatterlist *sg = sgtable->sgl + sgtable->nents;
	unsigned long nr_segs = iter->nr_segs;
#endif
	unsigned long start = iter->iov_offset;
	unsigned int i;
	ssize_t ret = 0;

	for (i = 0; i < nr_segs; i++) {
		struct page *__safec_nullable page;
		unsigned long kaddr;
		size_t off, len, seg;

		len = kv[i].iov_len;
		if (start >= len) {
			start -= len;
			continue;
		}

#ifdef __SAFE_C__
		kaddr = sg_kvec_addr(&kv[i], start);
#else
		kaddr = (unsigned long)kv[i].iov_base + start;
#endif
		off = kaddr & ~PAGE_MASK;
		len = min_t(size_t, maxsize, len - start);
		kaddr &= PAGE_MASK;

		maxsize -= len;
		ret += len;
		do {
			seg = min_t(size_t, len, PAGE_SIZE - off);
#ifdef __SAFE_C__
			page = sg_kaddr_to_page(kaddr);
#else
			if (is_vmalloc_or_module_addr((void *)kaddr))
				page = vmalloc_to_page((void *)kaddr);
			else
				page = virt_to_page((void *)kaddr);
#endif
			if (!page) {
				WARN_ON_ONCE(1);
				ret -= len;
				break;
			}

			sg_set_page(sg, page, seg, off);
			sgtable->nents++;
			sg++;
			sg_max--;

			len -= seg;
			kaddr += PAGE_SIZE;
			off = 0;
		} while (len > 0 && sg_max > 0);
		ret -= len;

		if (maxsize <= 0 || sg_max == 0)
			break;
		start = 0;
	}

	if (ret > 0)
		iov_iter_advance(iter, ret);
	return ret;
}

/*
 * Extract up to sg_max folios from an FOLIOQ-type iterator and add them to
 * the scatterlist.  The pages are not pinned.
 */
__unsafe static ssize_t extract_folioq_to_sg(struct iov_iter *iter,
				   ssize_t maxsize,
				   struct sg_table *sgtable,
				   unsigned int sg_max,
				   iov_iter_extraction_t extraction_flags)
{
#ifdef __SAFE_C__
	unsigned int slot;
	size_t iter_count;
	const struct folio_queue *__safec_nullable folioq =
		sg_iter_folioq_get(iter, &slot, &iter_count);
	struct scatterlist *__bidi_indexable sg =
		sg_table_sgl_slice(sgtable, sgtable->nents, sg_max);
#else
	const struct folio_queue *folioq = iter->folioq;
	struct scatterlist *sg = sgtable->sgl + sgtable->nents;
	unsigned int slot = iter->folioq_slot;
	size_t iter_count = iter->count;
#endif
	ssize_t ret = 0;
	size_t offset = iter->iov_offset;

	if (!folioq) {
		sg_bug();
		return 0;
	}

	if (slot >= folioq_nr_slots(folioq)) {
		const struct folio_queue *__safec_nullable next;

#ifdef __SAFE_C__
		__unsafe { next = folioq->next; }
#else
		next = folioq->next;
#endif

		if (!next) {
			WARN_ON_ONCE(1);
			return 0;
		}
		folioq = next;
		slot = 0;
	}

	do {
		struct folio *folio = folioq_folio(folioq, slot);
		size_t fsize = folioq_folio_size(folioq, slot);

		if (offset < fsize) {
			size_t part = umin(maxsize - ret, fsize - offset);

#ifdef __SAFE_C__
			sg_set_folio_page0(sg, folio, part, offset);
#else
			sg_set_page(sg, folio_page(folio, 0), part, offset);
#endif
			sgtable->nents++;
			sg++;
			sg_max--;
			offset += part;
			ret += part;
		}

		if (offset >= fsize) {
			offset = 0;
			slot++;
			if (slot >= folioq_nr_slots(folioq)) {
				const struct folio_queue *__safec_nullable next;

#ifdef __SAFE_C__
				__unsafe { next = folioq->next; }
#else
				next = folioq->next;
#endif

				if (!next) {
					WARN_ON_ONCE(ret < iter_count);
					break;
				}
				folioq = next;
				slot = 0;
			}
		}
	} while (sg_max > 0 && ret < maxsize);

#ifdef __SAFE_C__
	sg_iter_folioq_put(iter, folioq, slot, ret);
#else
	iter->folioq = folioq;
	iter->folioq_slot = slot;
	iter->count -= ret;
#endif
	iter->iov_offset = offset;
	return ret;
}

/*
 * Extract up to sg_max folios from an XARRAY-type iterator and add them to
 * the scatterlist.  The pages are not pinned.
 */
static ssize_t extract_xarray_to_sg(struct iov_iter *iter,
				    ssize_t maxsize,
				    struct sg_table *sgtable,
				    unsigned int sg_max,
				    iov_iter_extraction_t extraction_flags)
{
#ifdef __SAFE_C__
	struct scatterlist *__bidi_indexable sg =
		sg_table_sgl_slice(sgtable, sgtable->nents, sg_max);
	loff_t start;
	struct xarray *xa = sg_iter_xarray_get(iter, &start);
	void *__single entry;
#else
	struct scatterlist *sg = sgtable->sgl + sgtable->nents;
	struct xarray *xa = iter->xarray;
	struct folio *folio;
	loff_t start = iter->xarray_start + iter->iov_offset;
#endif
	pgoff_t index = start / PAGE_SIZE;
	ssize_t ret = 0;
	size_t offset, len;
	XA_STATE(xas, xa, index);

	rcu_read_lock();

#ifdef __SAFE_C__
	xas_for_each(&xas, entry, ULONG_MAX) {
		struct folio *__single folio;

		if (xa_is_zero(entry))
			continue;
		if (xa_is_retry(entry)) {
			xas_reset(&xas);
			continue;
		}
		if (WARN_ON(xa_is_value(entry)))
			break;
		folio = sg_entry_to_folio(entry);
#else
	xas_for_each(&xas, folio, ULONG_MAX) {
		if (xas_retry(&xas, folio))
			continue;
		if (WARN_ON(xa_is_value(folio)))
			break;
#endif
		if (WARN_ON(folio_test_hugetlb(folio)))
			break;

		offset = offset_in_folio(folio, start);
		len = min_t(size_t, maxsize, folio_size(folio) - offset);

#ifdef __SAFE_C__
		sg_set_page(sg, sg_folio_page0(folio), len, offset);
#else
		sg_set_page(sg, folio_page(folio, 0), len, offset);
#endif
		sgtable->nents++;
		sg++;
		sg_max--;

		maxsize -= len;
		start += len;
		ret += len;
		if (maxsize <= 0 || sg_max == 0)
			break;
	}

	rcu_read_unlock();
	if (ret > 0)
		iov_iter_advance(iter, ret);
	return ret;
}

/**
 * extract_iter_to_sg - Extract pages from an iterator and add to an sglist
 * @iter: The iterator to extract from
 * @maxsize: The amount of iterator to copy
 * @sgtable: The scatterlist table to fill in
 * @sg_max: Maximum number of elements in @sgtable that may be filled
 * @extraction_flags: Flags to qualify the request
 *
 * Extract the page fragments from the given amount of the source iterator and
 * add them to a scatterlist that refers to all of those bits, to a maximum
 * addition of @sg_max elements.
 *
 * The pages referred to by UBUF- and IOVEC-type iterators are extracted and
 * pinned; BVEC-, KVEC-, FOLIOQ- and XARRAY-type are extracted but aren't
 * pinned; DISCARD-type is not supported.
 *
 * No end mark is placed on the scatterlist; that's left to the caller.
 *
 * @extraction_flags can have ITER_ALLOW_P2PDMA set to request peer-to-peer DMA
 * be allowed on the pages extracted.
 *
 * If successful, @sgtable->nents is updated to include the number of elements
 * added and the number of bytes added is returned.  @sgtable->orig_nents is
 * left unaltered.
 *
 * The iov_iter_extract_mode() function should be used to query how cleanup
 * should be performed.
 */
ssize_t extract_iter_to_sg(struct iov_iter *iter, size_t maxsize,
			   struct sg_table *sgtable, unsigned int sg_max,
			   iov_iter_extraction_t extraction_flags)
{
	if (maxsize == 0 || sg_max == 0)
		return 0;

	switch (sg_iov_iter_type(iter)) {
	case ITER_UBUF:
	case ITER_IOVEC:
		return extract_user_to_sg(iter, maxsize, sgtable, sg_max,
					  extraction_flags);
	case ITER_BVEC:
		return extract_bvec_to_sg(iter, maxsize, sgtable, sg_max,
					  extraction_flags);
	case ITER_KVEC:
		return extract_kvec_to_sg(iter, maxsize, sgtable, sg_max,
					  extraction_flags);
	case ITER_FOLIOQ:
		return extract_folioq_to_sg(iter, maxsize, sgtable, sg_max,
					    extraction_flags);
	case ITER_XARRAY:
		return extract_xarray_to_sg(iter, maxsize, sgtable, sg_max,
					    extraction_flags);
	default:
		pr_err("%s(%u) unsupported\n",
		       (const char *__null_terminated)__func__,
		       sg_iov_iter_type(iter));
		WARN_ON_ONCE(1);
		return -EIO;
	}
}
EXPORT_SYMBOL_GPL(extract_iter_to_sg);

// SPDX-License-Identifier: GPL-2.0
/*
 *  memory buffer pool support. Such pools are mostly used
 *  for guaranteed, deadlock-free memory allocations during
 *  extreme VM load.
 *
 *  started by Ingo Molnar, Copyright (C) 2001
 *  debugging by David Rientjes, Copyright (C) 2015
 */
#include <linux/fault-inject.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/highmem.h>
#include <linux/kasan.h>
#include <linux/kmemleak.h>
#include <linux/export.h>
#include <linux/mempool.h>
#include <linux/writeback.h>
#include <linux/static_key.h>
#include <linux/init.h>
#include "slab.h"

__unsafe static DECLARE_FAULT_ATTR(fail_mempool_alloc);
__unsafe static DECLARE_FAULT_ATTR(fail_mempool_alloc_bulk);

/*
 * Debugging support for mempool using static key.
 *
 * This allows enabling mempool debug at boot time via:
 *   mempool_debug
 */
static DEFINE_STATIC_KEY_FALSE(mempool_debug_enabled);

static int __init mempool_debug_setup(char *__safec_nullable str)
{
	static_branch_enable(&mempool_debug_enabled);
	return 1;
}
__setup("mempool_debug", mempool_debug_setup);

static int __init mempool_faul_inject_init(void)
{
	int error;

	error = PTR_ERR_OR_ZERO(fault_create_debugfs_attr("fail_mempool_alloc",
							  NULL,
							  &fail_mempool_alloc));
	if (error)
		return error;

	/* booting will fail on error return here, don't bother to cleanup */
	return PTR_ERR_OR_ZERO(fault_create_debugfs_attr("fail_mempool_alloc_bulk",
							 NULL,
							 &fail_mempool_alloc_bulk));
}
late_initcall(mempool_faul_inject_init);

#ifdef __SAFE_C__
static inline const char *_Static __null_terminated __mempool_prefix(int start)
{
	if (start > 0)
		return "... ";
	return "";
}

static inline const char *_Static __null_terminated __mempool_suffix(int end, size_t size)
{
	if (end < size)
		return "...";
	return "";
}

__unsafe static __always_inline u8 __mempool_read_u8(const void *p, size_t idx)
{
	return __unsafe_forge_bidi_indexable(const u8 *, p, idx + 1)[idx];
}

__unsafe static __always_inline size_t
__mempool_find_mismatch(const void *element, size_t size)
{
	const u8 *__bidi_indexable obj =
		__unsafe_forge_bidi_indexable(const u8 *, element, size);
	size_t i;

	for (i = 0; i < size; i++) {
		u8 exp = (i < size - 1) ? POISON_FREE : POISON_END;

		if (obj[i] != exp)
			return i;
	}
	return size;
}

__unsafe static __always_inline void
__mempool_mark_inuse(void *element, size_t size)
{
	memset(__unsafe_forge_bidi_indexable(void *, element, size),
	       POISON_INUSE, size);
}

__unsafe static __always_inline void
__mempool_fill_poison(void *element, size_t size)
{
	u8 *__bidi_indexable obj =
		__unsafe_forge_bidi_indexable(u8 *, element, size);

	memset(obj, POISON_FREE, size - 1);
	obj[size - 1] = POISON_END;
}

__unsafe static __always_inline bool
__mempool_free_is_kfree(const struct mempool *pool)
{
	return pool->free == mempool_kfree;
}

__unsafe static __always_inline bool
__mempool_free_is_slab(const struct mempool *pool)
{
	return pool->free == mempool_free_slab;
}

__unsafe static __always_inline bool
__mempool_free_is_pages(const struct mempool *pool)
{
	return pool->free == mempool_free_pages;
}

__unsafe static __always_inline bool
__mempool_alloc_is_kmalloc(const struct mempool *pool)
{
	return pool->alloc == mempool_kmalloc;
}

__unsafe static __always_inline bool
__mempool_alloc_is_slab(const struct mempool *pool)
{
	return pool->alloc == mempool_alloc_slab;
}

__unsafe static __always_inline bool
__mempool_alloc_is_pages(const struct mempool *pool)
{
	return pool->alloc == mempool_alloc_pages;
}

__unsafe static __always_inline size_t
__mempool_data_size(const struct mempool *pool)
{
	return (size_t)pool->pool_data;
}

__unsafe static __always_inline size_t
__mempool_slab_obj_size(const struct mempool *pool)
{
	return kmem_cache_size((struct kmem_cache *)pool->pool_data);
}

__unsafe static __always_inline int
__mempool_data_order(const struct mempool *pool)
{
	return (int)(long)pool->pool_data;
}

__unsafe static __always_inline void *
__mempool_page_addr(void *element, int page_idx)
{
#ifdef CONFIG_HIGHMEM
	return kmap_local_page(((struct page *)element) + page_idx);
#else
	(void)page_idx;
	return page_address((struct page *)element);
#endif
}

__unsafe static __always_inline bool
__mempool_kasan_poison_pages_cb(const struct mempool *pool, void *element)
{
	return kasan_mempool_poison_pages((struct page *)element,
					  (unsigned long)pool->pool_data);
}

__unsafe static __always_inline void
__mempool_kasan_unpoison_pages_cb(const struct mempool *pool, void *element)
{
	kasan_mempool_unpoison_pages((struct page *)element,
				     (unsigned long)pool->pool_data);
}

__unsafe static __always_inline void
__mempool_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline void *__safec_nullable
__mempool_alloc_cb(struct mempool *pool, gfp_t gfp)
{
	return pool->alloc(gfp, pool->pool_data);
}

__unsafe static __always_inline void
__mempool_free_cb(struct mempool *pool, void *element)
{
	pool->free(element, pool->pool_data);
}

__unsafe static __always_inline void
__mempool_free_elements(struct mempool *pool)
{
	kfree(pool->elements);
	pool->elements = NULL;
}

__unsafe static __always_inline void
__mempool_kfree_pool(struct mempool *pool)
{
	kfree(pool);
}

__unsafe static __always_inline void
__mempool_kfree_owned_pool(struct mempool *_Owned __safec_nullable pool)
{
	kfree(pool);
}

__unsafe static __always_inline struct mempool *
__mempool_null_pool(const void *borrow)
{
	(void)borrow;
	return __unsafe_forge_single(struct mempool *, 0);
}

__unsafe static __always_inline struct mempool *
__mempool_unown_pool(struct mempool *_Owned pool, const void *borrow)
{
	(void)borrow;
	return __unsafe_forge_single(struct mempool *, pool);
}

__unsafe static __always_inline int
__mempool_init_node_raw(void *pool_raw, int min_nr,
			mempool_alloc_t *alloc_fn, mempool_free_t *free_fn,
			void *pool_data, gfp_t gfp_mask, int node_id)
{
	struct mempool *pool = __unsafe_forge_single(struct mempool *, pool_raw);

	return mempool_init_node(pool, min_nr, alloc_fn, free_fn, pool_data,
				 gfp_mask, node_id);
}

__unsafe static __always_inline struct mempool *
__mempool_unown_pool_raw(void *_Owned pool_raw, const void *borrow)
{
	(void)borrow;
	return __unsafe_forge_single(struct mempool *, pool_raw);
}

__unsafe static __always_inline int
__mempool_init_fields(struct mempool *pool, int min_nr,
		      mempool_alloc_t *alloc_fn, mempool_free_t *free_fn,
		      void *pool_data, gfp_t gfp_mask, int node_id)
{
	spin_lock_init(&pool->lock);
	pool->min_nr	= min_nr;
	pool->pool_data = pool_data;
	pool->alloc	= alloc_fn;
	pool->free	= free_fn;
	init_waitqueue_head(&pool->wait);
	/*
	 * max() used here to ensure storage for at least 1 element to support
	 * zero minimum pool
	 */
	pool->elements = kmalloc_array_node(max(1, min_nr),
					    sizeof(void *),
					    gfp_mask, node_id);
	if (!pool->elements)
		return -ENOMEM;
	return 0;
}

static __always_inline void *_Owned __single __safec_nullable
__mempool_alloc_elements(int new_min_nr)
{
	return kmalloc_array(new_min_nr, sizeof(void *), GFP_KERNEL);
}

__unsafe static __always_inline void
__mempool_free_owned_ptr(void *_Owned __single __safec_nullable ptr)
{
	kfree(ptr);
}

__unsafe static __always_inline void
__mempool_install_elements(struct mempool *pool, void *_Owned __single new_elements,
			   int new_min_nr)
{
	if (pool->elements) {
		size_t copy_bytes = (size_t)pool->curr_nr * sizeof(void *);

		memcpy(__unsafe_forge_bidi_indexable(void *, new_elements,
						     copy_bytes),
		       __unsafe_forge_bidi_indexable(const void *, pool->elements,
						     copy_bytes),
		       copy_bytes);
	}
	kfree(pool->elements);
	pool->elements = new_elements;
	pool->min_nr = new_min_nr;
}

__unsafe static __always_inline void *
__mempool_elem_get(void *_Unchecked *elems, unsigned int idx)
{
	void *_Unchecked *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(void *_Unchecked *, elems,
					      (size_t)(idx + 1) * sizeof(void *));

	return __unsafe_forge_single(void *, arr[idx]);
}

__unsafe static __always_inline void *_Unchecked __safec_nullable
__mempool_elem_get_nullable(void *_Unchecked __safec_nullable *elems,
			    unsigned int idx)
{
	void *_Unchecked __safec_nullable *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(void *_Unchecked __safec_nullable *,
					      elems,
					      (size_t)(idx + 1) * sizeof(void *));

	return arr[idx];
}

__unsafe static __always_inline void
__mempool_elem_set(void *_Unchecked __safec_nullable *elems, unsigned int idx,
		   void *_Unchecked __safec_nullable val)
{
	void *_Unchecked __safec_nullable *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(void *_Unchecked __safec_nullable *,
					      elems,
					      (size_t)(idx + 1) * sizeof(void *));

	arr[idx] = val;
}

__unsafe static __always_inline void
__mempool_elem_update_trace(void *_Unchecked __safec_nullable *elems,
			    unsigned int idx)
{
	void *_Unchecked __safec_nullable *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(void *_Unchecked __safec_nullable *,
					      elems,
					      (size_t)(idx + 1) * sizeof(void *));

	kmemleak_update_trace(arr[idx]);
}

__unsafe static __always_inline void
__mempool_log_forced(void)
{
	pr_info("forcing mempool usage for %pS\n", (void *)_RET_IP_);
}

__unsafe static __always_inline void *
__mempool_return_element(const struct mempool *pool, void *__safec_nullable el)
{
	(void)pool;
	return __unsafe_forge_single(void *, el);
}
#else
#define __mempool_bug_on(cond)		BUG_ON(cond)
#define __mempool_alloc_cb(p, gfp)	((p)->alloc((gfp), (p)->pool_data))
#define __mempool_free_cb(p, el)	((p)->free((el), (p)->pool_data))
#define __mempool_free_elements(p) do {	\
	kfree((p)->elements);		\
	(p)->elements = NULL;		\
} while (0)
#define __mempool_kfree_pool(p)		kfree(p)
#define __mempool_kfree_owned_pool(p)	kfree(p)
#define __mempool_null_pool(b)		NULL
#define __mempool_unown_pool(p, b)	(p)
#define __mempool_free_owned_ptr(p)	kfree(p)
#define __mempool_elem_get(e, i)	((e)[i])
#define __mempool_elem_get_nullable(e, i) ((e)[i])
#define __mempool_elem_set(e, i, v)	((e)[i] = (v))
#define __mempool_elem_update_trace(e, i) kmemleak_update_trace((e)[i])
#define __mempool_log_forced()		\
	pr_info("forcing mempool usage for %pS\n", (void *)_RET_IP_)
#define __mempool_return_element(p, el)	(el)
#endif

static void poison_error(struct mempool *pool, void *element, size_t size,
			 size_t byte)
{
	const int nr = pool->curr_nr;
	const int start = max_t(int, byte - (BITS_PER_LONG / 8), 0);
	const int end = min_t(int, byte + (BITS_PER_LONG / 8), size);
	int i;

	pr_err("BUG: mempool element poison mismatch\n");
	pr_err("Mempool %p size %zu\n", pool, size);
#ifdef __SAFE_C__
	pr_err(" nr=%d @ %p: %s0x", nr, element, __mempool_prefix(start));
	for (i = start; i < end; i++)
		pr_cont("%x ", __mempool_read_u8(element, i));
	pr_cont("%s\n", __mempool_suffix(end, size));
#else
	pr_err(" nr=%d @ %p: %s0x", nr, element, start > 0 ? "... " : "");
	for (i = start; i < end; i++)
		pr_cont("%x ", *(u8 *)(element + i));
	pr_cont("%s\n", end < size ? "..." : "");
#endif
	dump_stack();
}

static void __check_element(struct mempool *pool, void *element, size_t size)
{
#ifdef __SAFE_C__
	size_t bad = __mempool_find_mismatch(element, size);

	if (bad < size) {
		poison_error(pool, element, size, bad);
		return;
	}
	__mempool_mark_inuse(element, size);
#else
	u8 *obj = element;
	size_t i;

	for (i = 0; i < size; i++) {
		u8 exp = (i < size - 1) ? POISON_FREE : POISON_END;

		if (obj[i] != exp) {
			poison_error(pool, element, size, i);
			return;
		}
	}
	memset(obj, POISON_INUSE, size);
#endif
}

static void check_element(struct mempool *pool, void *element)
{
	/* Skip checking: KASAN might save its metadata in the element. */
	if (kasan_enabled())
		return;

#ifdef __SAFE_C__
	/* Mempools backed by slab allocator */
	if (__mempool_free_is_kfree(pool)) {
		__check_element(pool, element, __mempool_data_size(pool));
	} else if (__mempool_free_is_slab(pool)) {
		__check_element(pool, element, __mempool_slab_obj_size(pool));
	} else if (__mempool_free_is_pages(pool)) {
		/* Mempools backed by page allocator */
		int order = __mempool_data_order(pool);

#ifdef CONFIG_HIGHMEM
		for (int i = 0; i < (1 << order); i++) {
			void *__single addr = __mempool_page_addr(element, i);

			__check_element(pool, addr, PAGE_SIZE);
			kunmap_local(addr);
		}
#else
		void *__single addr = __mempool_page_addr(element, 0);

		__check_element(pool, addr, PAGE_SIZE << order);
#endif
	}
#else
	/* Mempools backed by slab allocator */
	if (pool->free == mempool_kfree) {
		__check_element(pool, element, (size_t)pool->pool_data);
	} else if (pool->free == mempool_free_slab) {
		__check_element(pool, element, kmem_cache_size(pool->pool_data));
	} else if (pool->free == mempool_free_pages) {
		/* Mempools backed by page allocator */
		int order = (int)(long)pool->pool_data;

#ifdef CONFIG_HIGHMEM
		for (int i = 0; i < (1 << order); i++) {
			struct page *page = (struct page *)element;
			void *addr = kmap_local_page(page + i);

			__check_element(pool, addr, PAGE_SIZE);
			kunmap_local(addr);
		}
#else
		void *addr = page_address((struct page *)element);

		__check_element(pool, addr, PAGE_SIZE << order);
#endif
	}
#endif
}

static void __poison_element(void *element, size_t size)
{
#ifdef __SAFE_C__
	__mempool_fill_poison(element, size);
#else
	u8 *obj = element;

	memset(obj, POISON_FREE, size - 1);
	obj[size - 1] = POISON_END;
#endif
}

static void poison_element(struct mempool *pool, void *element)
{
	/* Skip poisoning: KASAN might save its metadata in the element. */
	if (kasan_enabled())
		return;

#ifdef __SAFE_C__
	/* Mempools backed by slab allocator */
	if (__mempool_alloc_is_kmalloc(pool)) {
		__poison_element(element, __mempool_data_size(pool));
	} else if (__mempool_alloc_is_slab(pool)) {
		__poison_element(element, __mempool_slab_obj_size(pool));
	} else if (__mempool_alloc_is_pages(pool)) {
		/* Mempools backed by page allocator */
		int order = __mempool_data_order(pool);

#ifdef CONFIG_HIGHMEM
		for (int i = 0; i < (1 << order); i++) {
			void *__single addr = __mempool_page_addr(element, i);

			__poison_element(addr, PAGE_SIZE);
			kunmap_local(addr);
		}
#else
		void *__single addr = __mempool_page_addr(element, 0);

		__poison_element(addr, PAGE_SIZE << order);
#endif
	}
#else
	/* Mempools backed by slab allocator */
	if (pool->alloc == mempool_kmalloc) {
		__poison_element(element, (size_t)pool->pool_data);
	} else if (pool->alloc == mempool_alloc_slab) {
		__poison_element(element, kmem_cache_size(pool->pool_data));
	} else if (pool->alloc == mempool_alloc_pages) {
		/* Mempools backed by page allocator */
		int order = (int)(long)pool->pool_data;

#ifdef CONFIG_HIGHMEM
		for (int i = 0; i < (1 << order); i++) {
			struct page *page = (struct page *)element;
			void *addr = kmap_local_page(page + i);

			__poison_element(addr, PAGE_SIZE);
			kunmap_local(addr);
		}
#else
		void *addr = page_address((struct page *)element);

		__poison_element(addr, PAGE_SIZE << order);
#endif
	}
#endif
}

static __always_inline bool kasan_poison_element(struct mempool *pool,
		void *element)
{
#ifdef __SAFE_C__
	if (__mempool_alloc_is_slab(pool) || __mempool_alloc_is_kmalloc(pool))
		return kasan_mempool_poison_object(element);
	else if (__mempool_alloc_is_pages(pool))
		return __mempool_kasan_poison_pages_cb(pool, element);
	return true;
#else
	if (pool->alloc == mempool_alloc_slab || pool->alloc == mempool_kmalloc)
		return kasan_mempool_poison_object(element);
	else if (pool->alloc == mempool_alloc_pages)
		return kasan_mempool_poison_pages((struct page *)element,
					(unsigned long)pool->pool_data);
	return true;
#endif
}

static void kasan_unpoison_element(struct mempool *pool, void *element)
{
#ifdef __SAFE_C__
	if (__mempool_alloc_is_kmalloc(pool))
		kasan_mempool_unpoison_object(element, __mempool_data_size(pool));
	else if (__mempool_alloc_is_slab(pool))
		kasan_mempool_unpoison_object(element, __mempool_slab_obj_size(pool));
	else if (__mempool_alloc_is_pages(pool))
		__mempool_kasan_unpoison_pages_cb(pool, element);
#else
	if (pool->alloc == mempool_kmalloc)
		kasan_mempool_unpoison_object(element, (size_t)pool->pool_data);
	else if (pool->alloc == mempool_alloc_slab)
		kasan_mempool_unpoison_object(element,
					      kmem_cache_size(pool->pool_data));
	else if (pool->alloc == mempool_alloc_pages)
		kasan_mempool_unpoison_pages((struct page *)element,
					(unsigned long)pool->pool_data);
#endif
}

__unsafe static __always_inline void
__ksc_mempool_set_elem(struct mempool *pool, int idx, void *elem)
{
	void *__single *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(void *__single *, pool->elements,
					      max(1, pool->min_nr) * sizeof(void *));

	arr[idx] = elem;
}

__unsafe static __always_inline void *__single
__ksc_mempool_get_elem(struct mempool *pool, int idx)
{
	void *__single *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(void *__single *, pool->elements,
					      max(1, pool->min_nr) * sizeof(void *));

	return arr[idx];
}

static __always_inline void add_element(struct mempool *pool, void *element)
{
	__mempool_bug_on(pool->min_nr != 0 && pool->curr_nr >= pool->min_nr);

	if (static_branch_unlikely(&mempool_debug_enabled))
		poison_element(pool, element);

	if (kasan_poison_element(pool, element))
		__ksc_mempool_set_elem(pool, pool->curr_nr++, element);
}

__unsafe static __always_inline void
__mempool_kasan_unpoison_element(struct mempool *pool, unsigned long el_raw)
{
	kasan_unpoison_element(pool, __unsafe_forge_single(void *, el_raw));
}

__unsafe static __always_inline void
__mempool_free_element_cb(struct mempool *pool, unsigned long el_raw)
{
	__mempool_free_cb(pool, __unsafe_forge_single(void *, el_raw));
}

__unsafe static __always_inline void
__mempool_add_element_unsafe(struct mempool *pool, unsigned long el_raw)
{
	add_element(pool, __unsafe_forge_single(void *, el_raw));
}

__unsafe static __always_inline void *
__mempool_unpoison_and_check(struct mempool *pool, int idx)
{
	void *__single element = __ksc_mempool_get_elem(pool, idx);

	kasan_unpoison_element(pool, element);
	if (static_branch_unlikely(&mempool_debug_enabled))
		check_element(pool, element);
	return element;
}

static void *remove_element(struct mempool *pool)
{
	int idx = --pool->curr_nr;

	__mempool_bug_on(idx < 0);
	return __mempool_unpoison_and_check(pool, idx);
}

/**
 * mempool_exit - exit a mempool initialized with mempool_init()
 * @pool:      pointer to the memory pool which was initialized with
 *             mempool_init().
 *
 * Free all reserved elements in @pool and @pool itself.  This function
 * only sleeps if the free_fn() function sleeps.
 *
 * May be called on a zeroed but uninitialized mempool (i.e. allocated with
 * kzalloc()).
 */
void mempool_exit(struct mempool *pool)
{
	while (pool->curr_nr) {
		void *__single element = remove_element(pool);
		__mempool_free_element_cb(pool, (unsigned long)element);
	}
	__mempool_free_elements(pool);
}
EXPORT_SYMBOL(mempool_exit);

/**
 * mempool_destroy - deallocate a memory pool
 * @pool:      pointer to the memory pool which was allocated via
 *             mempool_create().
 *
 * Free all reserved elements in @pool and @pool itself.  This function
 * only sleeps if the free_fn() function sleeps.
 */
void mempool_destroy(struct mempool *pool)
{
	if (unlikely(!pool))
		return;

	mempool_exit(pool);
	__mempool_kfree_pool(pool);
}
EXPORT_SYMBOL(mempool_destroy);

int mempool_init_node(struct mempool *pool, int min_nr,
		mempool_alloc_t *alloc_fn, mempool_free_t *free_fn,
		void *pool_data, gfp_t gfp_mask, int node_id)
{
#ifdef __SAFE_C__
	if (__mempool_init_fields(pool, min_nr, alloc_fn, free_fn, pool_data,
				  gfp_mask, node_id))
		return -ENOMEM;
#else
	spin_lock_init(&pool->lock);
	pool->min_nr	= min_nr;
	pool->pool_data = pool_data;
	pool->alloc	= alloc_fn;
	pool->free	= free_fn;
	init_waitqueue_head(&pool->wait);
	/*
	 * max() used here to ensure storage for at least 1 element to support
	 * zero minimum pool
	 */
	pool->elements = kmalloc_array_node(max(1, min_nr),
					    sizeof(void *),
					    gfp_mask, node_id);
	if (!pool->elements)
		return -ENOMEM;
#endif

	/*
	 * First pre-allocate the guaranteed number of buffers,
	 * also pre-allocate 1 element for zero minimum pool.
	 */
	while (pool->curr_nr < max(1, pool->min_nr)) {
		void *__single element;

		element = __mempool_alloc_cb(pool, gfp_mask);
		if (unlikely(!element)) {
			mempool_exit(pool);
			return -ENOMEM;
		}
		__mempool_add_element_unsafe(pool, (unsigned long)element);
	}

	return 0;
}
EXPORT_SYMBOL(mempool_init_node);

/**
 * mempool_init - initialize a memory pool
 * @pool:      pointer to the memory pool that should be initialized
 * @min_nr:    the minimum number of elements guaranteed to be
 *             allocated for this pool.
 * @alloc_fn:  user-defined element-allocation function.
 * @free_fn:   user-defined element-freeing function.
 * @pool_data: optional private data available to the user-defined functions.
 *
 * Like mempool_create(), but initializes the pool in (i.e. embedded in another
 * structure).
 *
 * Return: %0 on success, negative error code otherwise.
 */
int mempool_init_noprof(struct mempool *pool, int min_nr,
		mempool_alloc_t *alloc_fn, mempool_free_t *free_fn,
		void *pool_data)
{
	return mempool_init_node(pool, min_nr, alloc_fn, free_fn,
				 pool_data, GFP_KERNEL, NUMA_NO_NODE);

}
EXPORT_SYMBOL(mempool_init_noprof);

/**
 * mempool_create_node - create a memory pool
 * @min_nr:    the minimum number of elements guaranteed to be
 *             allocated for this pool.
 * @alloc_fn:  user-defined element-allocation function.
 * @free_fn:   user-defined element-freeing function.
 * @pool_data: optional private data available to the user-defined functions.
 * @gfp_mask:  memory allocation flags
 * @node_id:   numa node to allocate on
 *
 * this function creates and allocates a guaranteed size, preallocated
 * memory pool. The pool can be used from the mempool_alloc() and mempool_free()
 * functions. This function might sleep. Both the alloc_fn() and the free_fn()
 * functions might sleep - as long as the mempool_alloc() function is not called
 * from IRQ contexts.
 *
 * Return: pointer to the created memory pool object or %NULL on error.
 */
struct mempool *mempool_create_node_noprof(int min_nr,
		mempool_alloc_t *alloc_fn, mempool_free_t *free_fn,
		void *pool_data, gfp_t gfp_mask, int node_id)
{
#ifdef __SAFE_C__
	void *_Owned __safec_nullable pool_raw;

	pool_raw = kmalloc_node_noprof(sizeof(struct mempool),
				       gfp_mask | __GFP_ZERO, node_id);
	if (!pool_raw)
		return __mempool_null_pool(pool_data);

	if (__mempool_init_node_raw(pool_raw, min_nr, alloc_fn, free_fn,
				    pool_data, gfp_mask, node_id)) {
		__mempool_free_owned_ptr(pool_raw);
		return __mempool_null_pool(pool_data);
	}

	return __mempool_unown_pool_raw(pool_raw, pool_data);
#else
	struct mempool *pool;

	pool = kmalloc_node_noprof(sizeof(*pool), gfp_mask | __GFP_ZERO, node_id);
	if (!pool)
		return NULL;

	if (mempool_init_node(pool, min_nr, alloc_fn, free_fn, pool_data,
			      gfp_mask, node_id)) {
		kfree(pool);
		return NULL;
	}

	return pool;
#endif
}
EXPORT_SYMBOL(mempool_create_node_noprof);

/**
 * mempool_resize - resize an existing memory pool
 * @pool:       pointer to the memory pool which was allocated via
 *              mempool_create().
 * @new_min_nr: the new minimum number of elements guaranteed to be
 *              allocated for this pool.
 *
 * This function shrinks/grows the pool. In the case of growing,
 * it cannot be guaranteed that the pool will be grown to the new
 * size immediately, but new mempool_free() calls will refill it.
 * This function may sleep.
 *
 * Note, the caller must guarantee that no mempool_destroy is called
 * while this function is running. mempool_alloc() & mempool_free()
 * might be called (eg. from IRQ contexts) while this function executes.
 *
 * Return: %0 on success, negative error code otherwise.
 */
int mempool_resize(struct mempool *pool, int new_min_nr)
{
	void *__single element;
#ifdef __SAFE_C__
	void *_Owned __single __safec_nullable new_elements;
#else
	void **new_elements;
#endif
	unsigned long flags;

	__mempool_bug_on(new_min_nr <= 0);
	might_sleep();

	spin_lock_irqsave(&pool->lock, flags);
	if (new_min_nr <= pool->min_nr) {
		while (new_min_nr < pool->curr_nr) {
			element = remove_element(pool);
			spin_unlock_irqrestore(&pool->lock, flags);
			__mempool_free_element_cb(pool, (unsigned long)element);
			spin_lock_irqsave(&pool->lock, flags);
		}
		pool->min_nr = new_min_nr;
		goto out_unlock;
	}
	spin_unlock_irqrestore(&pool->lock, flags);

	/* Grow the pool */
#ifdef __SAFE_C__
	new_elements = __mempool_alloc_elements(new_min_nr);
#else
	new_elements = kmalloc_objs(*new_elements, new_min_nr);
#endif
	if (!new_elements)
		return -ENOMEM;

	spin_lock_irqsave(&pool->lock, flags);
	if (unlikely(new_min_nr <= pool->min_nr)) {
		/* Raced, other resize will do our work */
		spin_unlock_irqrestore(&pool->lock, flags);
		__mempool_free_owned_ptr(new_elements);
		goto out;
	}
#ifdef __SAFE_C__
	__mempool_install_elements(pool, new_elements, new_min_nr);
#else
	memcpy(new_elements, pool->elements,
	       pool->curr_nr * sizeof(*new_elements));
	kfree(pool->elements);
	pool->elements = new_elements;
	pool->min_nr = new_min_nr;
#endif

	while (pool->curr_nr < pool->min_nr) {
		spin_unlock_irqrestore(&pool->lock, flags);
		element = __mempool_alloc_cb(pool, GFP_KERNEL);
		if (!element)
			goto out;
		spin_lock_irqsave(&pool->lock, flags);
		if (pool->curr_nr < pool->min_nr) {
			__mempool_add_element_unsafe(pool, (unsigned long)element);
		} else {
			spin_unlock_irqrestore(&pool->lock, flags);
			__mempool_free_element_cb(pool, (unsigned long)element);	/* Raced */
			goto out;
		}
	}
out_unlock:
	spin_unlock_irqrestore(&pool->lock, flags);
out:
	return 0;
}
EXPORT_SYMBOL(mempool_resize);

#ifdef __SAFE_C__
__unsafe static __always_inline void
__mempool_wait_for_elem(struct mempool *pool, unsigned long flags)
{
	DEFINE_WAIT(wait);

	prepare_to_wait(&pool->wait, &wait, TASK_UNINTERRUPTIBLE);
	spin_unlock_irqrestore(&pool->lock, flags);

	/*
	 * Wait for someone else to return an element to @pool, but wake
	 * up occasionally as memory pressure might have reduced even
	 * and the normal allocation in alloc_fn could succeed even if
	 * no element was returned.
	 */
	io_schedule_timeout(5 * HZ);
	finish_wait(&pool->wait, &wait);
}
#endif

static unsigned int mempool_alloc_from_pool(struct mempool *pool,
		void *_Unchecked __safec_nullable *elems,
		unsigned int count, unsigned int allocated,
		gfp_t gfp_mask)
{
	unsigned long flags;
	unsigned int i;

	spin_lock_irqsave(&pool->lock, flags);
	if (unlikely(pool->curr_nr < count - allocated))
		goto fail;
	while (allocated < count)
		__mempool_elem_set(elems, allocated++, remove_element(pool));
	spin_unlock_irqrestore(&pool->lock, flags);

	/* Paired with rmb in mempool_free(), read comment there. */
	smp_wmb();

	/*
	 * Update the allocation stack trace as this is more useful for
	 * debugging.
	 */
	for (i = 0; i < count; i++) {
		if (__mempool_elem_get_nullable(elems, i))
			__mempool_elem_update_trace(elems, i);
	}
	return allocated;

fail:
	if (gfp_mask & __GFP_DIRECT_RECLAIM) {
#ifdef __SAFE_C__
		__mempool_wait_for_elem(pool, flags);
#else
		DEFINE_WAIT(wait);

		prepare_to_wait(&pool->wait, &wait, TASK_UNINTERRUPTIBLE);
		spin_unlock_irqrestore(&pool->lock, flags);

		/*
		 * Wait for someone else to return an element to @pool, but wake
		 * up occasionally as memory pressure might have reduced even
		 * and the normal allocation in alloc_fn could succeed even if
		 * no element was returned.
		 */
		io_schedule_timeout(5 * HZ);
		finish_wait(&pool->wait, &wait);
#endif
	} else {
		/* We must not sleep if __GFP_DIRECT_RECLAIM is not set. */
		spin_unlock_irqrestore(&pool->lock, flags);
	}

	return allocated;
}

/*
 * Adjust the gfp flags for mempool allocations, as we never want to dip into
 * the global emergency reserves or retry in the page allocator.
 *
 * The first pass also doesn't want to go reclaim, but the next passes do, so
 * return a separate subset for that first iteration.
 */
static inline gfp_t mempool_adjust_gfp(gfp_t *gfp_mask)
{
	*gfp_mask |= __GFP_NOMEMALLOC | __GFP_NORETRY | __GFP_NOWARN;
	return *gfp_mask & ~(__GFP_DIRECT_RECLAIM | __GFP_IO);
}

/**
 * mempool_alloc_bulk - allocate multiple elements from a memory pool
 * @pool:	pointer to the memory pool
 * @elems:	partially or fully populated elements array
 * @count:	number of entries in @elem that need to be allocated
 *
 * Allocate @count elements into @elems.  This is done by first calling into the
 * alloc_fn supplied at pool initialization time, and dipping into the reserved
 * pool when alloc_fn fails to allocate an element.
 *
 * On return all @count elements in @elems will be populated.
 *
 * Return: Always 0.  If it wasn't for %$#^$ alloc tags, it would return void.
 */
int mempool_alloc_bulk_noprof(struct mempool *pool, void *_Unchecked *elems,
		unsigned int count)
{
	gfp_t gfp_mask = GFP_KERNEL;
	gfp_t gfp_temp = mempool_adjust_gfp(&gfp_mask);
	unsigned int allocated = 0;

	VM_WARN_ON_ONCE(count > pool->min_nr);
	might_alloc(gfp_mask);

	/*
	 * If an error is injected, fail all elements in a bulk allocation so
	 * that we stress the multiple elements missing path.
	 */
	if (should_fail_ex(&fail_mempool_alloc_bulk, 1, FAULT_NOWARN)) {
		__mempool_log_forced();
		goto use_pool;
	}

repeat_alloc:
	/*
	 * Try to allocate the elements using the allocation callback first as
	 * that might succeed even when the caller's bulk allocation did not.
	 */
	while (allocated < count) {
		void *__single __safec_nullable el =
			__mempool_alloc_cb(pool, gfp_temp);

		__mempool_elem_set(elems, allocated, el);
		if (unlikely(!el))
			goto use_pool;
		allocated++;
	}

	return 0;

use_pool:
	allocated = mempool_alloc_from_pool(pool, elems, count, allocated,
			gfp_temp);
	gfp_temp = gfp_mask;
	goto repeat_alloc;
}
EXPORT_SYMBOL_GPL(mempool_alloc_bulk_noprof);

/**
 * mempool_alloc - allocate an element from a memory pool
 * @pool:	pointer to the memory pool
 * @gfp_mask:	GFP_* flags.  %__GFP_ZERO is not supported.
 *
 * Allocate an element from @pool.  This is done by first calling into the
 * alloc_fn supplied at pool initialization time, and dipping into the reserved
 * pool when alloc_fn fails to allocate an element.
 *
 * This function only sleeps if the alloc_fn callback sleeps, or when waiting
 * for elements to become available in the pool.
 *
 * Return: pointer to the allocated element or %NULL when failing to allocate
 * an element.  Allocation failure can only happen when @gfp_mask does not
 * include %__GFP_DIRECT_RECLAIM.
 */
#ifdef __SAFE_C__
struct __mempool_el_box {
	void *_Unchecked __safec_nullable ptr;
};

__unsafe static __always_inline bool
__mempool_alloc_one_from_pool(struct mempool *pool, gfp_t gfp,
			      struct __mempool_el_box *box)
{
	void *__single __safec_nullable el = NULL;

	if (!mempool_alloc_from_pool(pool, &el, 1, 0, gfp))
		return false;
	box->ptr = el;
	return true;
}

__unsafe static __always_inline void *__mempool_null_elem(struct mempool *pool)
{
	(void)pool;
	return __unsafe_forge_single(void *, (unsigned long)0);
}

static __always_inline void *__safec_nullable
__mempool_box_get(struct __mempool_el_box *box)
{
	__unsafe { return box->ptr; }
}

__unsafe static __always_inline void *
__mempool_box_get_nonnull(const struct mempool *pool, struct __mempool_el_box *box)
{
	(void)pool;
	return __unsafe_forge_single(void *, box->ptr);
}

__unsafe static __always_inline bool
__mempool_free_one_bulk(struct mempool *pool, void *element)
{
	return mempool_free_bulk(pool, &element, 1) != 0;
}
#endif

void *mempool_alloc_noprof(struct mempool *pool, gfp_t gfp_mask)
{
	gfp_t gfp_temp = mempool_adjust_gfp(&gfp_mask);
	void *__single __safec_nullable element;
#ifdef __SAFE_C__
	struct __mempool_el_box box = { };
#endif

	VM_WARN_ON_ONCE(gfp_mask & __GFP_ZERO);
	might_alloc(gfp_mask);

repeat_alloc:
	if (should_fail_ex(&fail_mempool_alloc, 1, FAULT_NOWARN)) {
		__mempool_log_forced();
		element = NULL;
	} else {
		element = __mempool_alloc_cb(pool, gfp_temp);
	}

	if (unlikely(!element)) {
		/*
		 * Try to allocate an element from the pool.
		 *
		 * The first pass won't have __GFP_DIRECT_RECLAIM and won't
		 * sleep in mempool_alloc_from_pool.  Retry the allocation
		 * with all flags set in that case.
		 */
#ifdef __SAFE_C__
		if (__mempool_alloc_one_from_pool(pool, gfp_temp, &box))
			return __mempool_box_get_nonnull(pool, &box);
		if (gfp_temp != gfp_mask) {
			gfp_temp = gfp_mask;
			goto repeat_alloc;
		}
		if (gfp_mask & __GFP_DIRECT_RECLAIM)
			goto repeat_alloc;
		return __mempool_null_elem(pool);
#else
		if (!mempool_alloc_from_pool(pool, &element, 1, 0, gfp_temp)) {
			if (gfp_temp != gfp_mask) {
				gfp_temp = gfp_mask;
				goto repeat_alloc;
			}
			if (gfp_mask & __GFP_DIRECT_RECLAIM) {
				goto repeat_alloc;
			}
		}
#endif
	}

	return __mempool_return_element(pool, element);
}
EXPORT_SYMBOL(mempool_alloc_noprof);

/**
 * mempool_alloc_preallocated - allocate an element from preallocated elements
 *                              belonging to a memory pool
 * @pool:	pointer to the memory pool
 *
 * This function is similar to mempool_alloc(), but it only attempts allocating
 * an element from the preallocated elements. It only takes a single spinlock_t
 * and immediately returns if no preallocated elements are available.
 *
 * Return: pointer to the allocated element or %NULL if no elements are
 * available.
 */
void *mempool_alloc_preallocated(struct mempool *pool)
{
#ifdef __SAFE_C__
	struct __mempool_el_box box = { };

	__mempool_alloc_one_from_pool(pool, GFP_NOWAIT, &box);
	return __mempool_box_get_nonnull(pool, &box);
#else
	void *element = NULL;

	mempool_alloc_from_pool(pool, &element, 1, 0, GFP_NOWAIT);
	return element;
#endif
}
EXPORT_SYMBOL(mempool_alloc_preallocated);

/**
 * mempool_free_bulk - return elements to a mempool
 * @pool:	pointer to the memory pool
 * @elems:	elements to return
 * @count:	number of elements to return
 *
 * Returns a number of elements from the start of @elem to @pool if @pool needs
 * replenishing and sets their slots in @elem to NULL.  Other elements are left
 * in @elem.
 *
 * Return: number of elements transferred to @pool.  Elements are always
 * transferred from the beginning of @elem, so the return value can be used as
 * an offset into @elem for the freeing the remaining elements in the caller.
 */
unsigned int mempool_free_bulk(struct mempool *pool, void *_Unchecked *elems,
		unsigned int count)
{
	unsigned long flags;
	unsigned int freed = 0;
	bool added = false;

	/*
	 * Paired with the wmb in mempool_alloc().  The preceding read is
	 * for @element and the following @pool->curr_nr.  This ensures
	 * that the visible value of @pool->curr_nr is from after the
	 * allocation of @element.  This is necessary for fringe cases
	 * where @element was passed to this task without going through
	 * barriers.
	 *
	 * For example, assume @p is %NULL at the beginning and one task
	 * performs "p = mempool_alloc(...);" while another task is doing
	 * "while (!p) cpu_relax(); mempool_free(p, ...);".  This function
	 * may end up using curr_nr value which is from before allocation
	 * of @p without the following rmb.
	 */
	smp_rmb();

	/*
	 * For correctness, we need a test which is guaranteed to trigger
	 * if curr_nr + #allocated == min_nr.  Testing curr_nr < min_nr
	 * without locking achieves that and refilling as soon as possible
	 * is desirable.
	 *
	 * Because curr_nr visible here is always a value after the
	 * allocation of @element, any task which decremented curr_nr below
	 * min_nr is guaranteed to see curr_nr < min_nr unless curr_nr gets
	 * incremented to min_nr afterwards.  If curr_nr gets incremented
	 * to min_nr after the allocation of @element, the elements
	 * allocated after that are subject to the same guarantee.
	 *
	 * Waiters happen iff curr_nr is 0 and the above guarantee also
	 * ensures that there will be frees which return elements to the
	 * pool waking up the waiters.
	 *
	 * For zero-minimum pools, curr_nr < min_nr (0 < 0) never succeeds,
	 * so waiters sleeping on pool->wait would never be woken by the
	 * wake-up path of previous test. This explicit check ensures the
	 * allocation of element when both min_nr and curr_nr are 0, and
	 * any active waiters are properly awakened.
	 */
	if (unlikely(READ_ONCE(pool->curr_nr) < pool->min_nr)) {
		spin_lock_irqsave(&pool->lock, flags);
		while (pool->curr_nr < pool->min_nr && freed < count) {
			add_element(pool, __mempool_elem_get(elems, freed++));
			added = true;
		}
		spin_unlock_irqrestore(&pool->lock, flags);
	} else if (unlikely(pool->min_nr == 0 &&
		     READ_ONCE(pool->curr_nr) == 0)) {
		/* Handle the min_nr = 0 edge case: */
		spin_lock_irqsave(&pool->lock, flags);
		if (likely(pool->curr_nr == 0)) {
			add_element(pool, __mempool_elem_get(elems, freed++));
			added = true;
		}
		spin_unlock_irqrestore(&pool->lock, flags);
	}

	if (unlikely(added) && wq_has_sleeper(&pool->wait))
		wake_up(&pool->wait);

	return freed;
}
EXPORT_SYMBOL_GPL(mempool_free_bulk);

/**
 * mempool_free - return an element to the pool.
 * @element:	element to return
 * @pool:	pointer to the memory pool
 *
 * Returns @element to @pool if it needs replenishing, else frees it using
 * the free_fn callback in @pool.
 *
 * This function only sleeps if the free_fn callback sleeps.
 */
void mempool_free(void *element, struct mempool *pool)
{
#ifdef __SAFE_C__
	if (likely(element) && !__mempool_free_one_bulk(pool, element))
		__mempool_free_cb(pool, element);
#else
	if (likely(element) && !mempool_free_bulk(pool, &element, 1))
		pool->free(element, pool->pool_data);
#endif
}
EXPORT_SYMBOL(mempool_free);

/*
 * A commonly used alloc and free fn.
 */
__unsafe void *mempool_alloc_slab(gfp_t gfp_mask, void *pool_data)
{
#ifdef __SAFE_C__
	struct kmem_cache *__single mem =
		__unsafe_forge_single(struct kmem_cache *, pool_data);
#else
	struct kmem_cache *mem = pool_data;
#endif
	VM_BUG_ON(mem->ctor);
	return kmem_cache_alloc_noprof(mem, gfp_mask);
}
EXPORT_SYMBOL(mempool_alloc_slab);

__unsafe void mempool_free_slab(void *element, void *pool_data)
{
#ifdef __SAFE_C__
	struct kmem_cache *__single mem =
		__unsafe_forge_single(struct kmem_cache *, pool_data);
#else
	struct kmem_cache *mem = pool_data;
#endif
	kmem_cache_free(mem, element);
}
EXPORT_SYMBOL(mempool_free_slab);

/*
 * A commonly used alloc and free fn that kmalloc/kfrees the amount of memory
 * specified by pool_data
 */
__unsafe void *mempool_kmalloc(gfp_t gfp_mask, void *pool_data)
{
	size_t size = (size_t)pool_data;
	return kmalloc_noprof(size, gfp_mask);
}
EXPORT_SYMBOL(mempool_kmalloc);

void mempool_kfree(void *element, void *pool_data)
{
	kfree(element);
}
EXPORT_SYMBOL(mempool_kfree);

/*
 * A simple mempool-backed page allocator that allocates pages
 * of the order specified by pool_data.
 */
__unsafe void *mempool_alloc_pages(gfp_t gfp_mask, void *pool_data)
{
	int order = (int)(long)pool_data;
	return alloc_pages_noprof(gfp_mask, order);
}
EXPORT_SYMBOL(mempool_alloc_pages);

__unsafe void mempool_free_pages(void *element, void *pool_data)
{
	int order = (int)(long)pool_data;
	__free_pages(element, order);
}
EXPORT_SYMBOL(mempool_free_pages);

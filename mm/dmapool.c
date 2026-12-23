// SPDX-License-Identifier: GPL-2.0-only
/*
 * DMA Pool allocator
 *
 * Copyright 2001 David Brownell
 * Copyright 2007 Intel Corporation
 *   Author: Matthew Wilcox <willy@linux.intel.com>
 *
 * This allocator returns small blocks of a given size which are DMA-able by
 * the given device.  It uses the dma_alloc_coherent page allocator to get
 * new pages, then splits them up into blocks of the required size.
 * Many older drivers still have their own code to do this.
 *
 * The current design of this allocator is fairly simple.  The pool is
 * represented by the 'struct dma_pool' which keeps a doubly-linked list of
 * allocated pages.  Each page in the page_list is split into blocks of at
 * least 'size' bytes.  Free blocks are tracked in an unsorted singly-linked
 * list of free blocks across all pages.  Used blocks aren't tracked, but we
 * keep a count of how many are currently allocated from each page.
 */

#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/dmapool.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/export.h>
#include <linux/mutex.h>
#include <linux/poison.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/wait.h>

#ifdef CONFIG_SLUB_DEBUG_ON
#define DMAPOOL_DEBUG 1
#endif

struct dma_block {
	struct dma_block *_Unchecked __safec_nullable next_block;
	dma_addr_t dma;
};

struct dma_pool {		/* the pool */
	struct list_head page_list;
	spinlock_t lock;
	struct dma_block *_Unchecked __safec_nullable next_block;
	size_t nr_blocks;
	size_t nr_active;
	size_t nr_pages;
	struct device *_Unchecked dev;
	unsigned int size;
	unsigned int allocation;
	unsigned int boundary;
	int node;
	char name[32];
	struct list_head pools;
};

struct dma_page {		/* cacheable header for 'allocation' bytes */
	struct list_head page_list;
	void *_Unchecked vaddr;
	dma_addr_t dma;
};

#ifndef CONFIG_PREEMPT_RT
__unsafe static struct mutex pools_lock = {
	.owner = ATOMIC_LONG_INIT(0),
	.wait_lock = __RAW_SPIN_LOCK_INITIALIZER(pools_lock.wait_lock),
	.first_waiter = NULL
	__DEBUG_MUTEX_INITIALIZER(pools_lock)
	__DEP_MAP_MUTEX_INITIALIZER(pools_lock)
};
__unsafe static struct mutex pools_reg_lock = {
	.owner = ATOMIC_LONG_INIT(0),
	.wait_lock = __RAW_SPIN_LOCK_INITIALIZER(pools_reg_lock.wait_lock),
	.first_waiter = NULL
	__DEBUG_MUTEX_INITIALIZER(pools_reg_lock)
	__DEP_MAP_MUTEX_INITIALIZER(pools_reg_lock)
};
#else
__unsafe static DEFINE_MUTEX(pools_lock);
__unsafe static DEFINE_MUTEX(pools_reg_lock);
#endif

#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
__unsafe static __always_inline void
__safec_zero_block(void *vaddr, size_t size)
{
	memset(__unsafe_forge_bidi_indexable(void *, vaddr, size), 0, size);
}

__unsafe static __always_inline void
__safec_zero_dma_block(struct dma_block *block, size_t size)
{
	memset(__unsafe_forge_bidi_indexable(void *, block, size), 0, size);
}

__unsafe static __always_inline int
__safec_dmapool_emit_entry(char *buf, unsigned int size, const struct dma_pool *pool)
{
	const char *__null_terminated pname =
		__unsafe_forge_null_terminated(const char *, pool->name);

	return sysfs_emit_at(buf, size, "%-16s %4zu %4zu %4u %2zu\n",
			     pname, pool->nr_active,
			     pool->nr_blocks, pool->size,
			     pool->nr_pages);
}

__unsafe static __always_inline void
__safec_dmapool_err_busy(const char *__null_terminated fn,
			 const struct dma_pool *pool)
{
	const char *__null_terminated pname =
		__unsafe_forge_null_terminated(const char *, pool->name);

	dev_err(pool->dev, "%s %s busy\n", fn, pname);
}

static __always_inline struct device *
__safec_pool_dev(const struct dma_pool *pool)
{
	__unsafe {
		return pool->dev;
	}
}

static __always_inline bool
__safec_dmapool_unlink(struct dma_pool *pool)
{
	list_del(&pool->pools);
	__unsafe {
		return list_empty(&pool->dev->dma_pools);
	}
}

__unsafe static void
__safec_dmapool_free_pages(struct dma_pool *pool, bool busy)
{
	struct dma_page *page, *tmp;

	list_for_each_entry_safe(page, tmp, &pool->page_list, page_list) {
		if (!busy) {
			dma_free_coherent(pool->dev, pool->allocation,
					  page->vaddr, page->dma);
		}
		list_del(&page->page_list);
		kfree(page);
	}
}

__unsafe static __always_inline struct dma_page *_Owned __safec_nullable
__safec_alloc_dma_page(gfp_t mem_flags, int node)
{
	return kzalloc_node(sizeof(struct dma_page), mem_flags, node);
}

__unsafe static __always_inline void
__safec_free_dma_page(struct dma_page *_Owned page)
{
	kfree(page);
}

__unsafe static __always_inline void
__safec_free_dma_pool(struct dma_pool *pool)
{
	kfree(pool);
}

__unsafe static __always_inline void *_Static __safec_void_null(void)
{
	return __unsafe_forge_single(void *, 0);
}

__unsafe static __always_inline void *
__safec_block_to_void(struct dma_block *block)
{
	return __unsafe_forge_single(void *, block);
}

__unsafe static __always_inline struct dma_block *
__safec_void_to_block(void *vaddr)
{
	return __unsafe_forge_single(struct dma_block *, vaddr);
}
#pragma clang diagnostic pop
#endif

#ifdef __SAFE_C__
__unsafe static unsigned
__safec_dmapool_show_pools(struct device *dev, char *buf, unsigned size)
{
	struct dma_pool *pool;

	list_for_each_entry(pool, &dev->dma_pools, pools) {
		/* per-pool info, no real statistics yet */
		size += __safec_dmapool_emit_entry(buf, size, pool);
	}
	return size;
}
#endif

static ssize_t pools_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	unsigned size;

	size = sysfs_emit(buf, "poolinfo - 0.1\n");

	mutex_lock(&pools_lock);
#ifdef __SAFE_C__
	size = __safec_dmapool_show_pools(dev, buf, size);
#else
	{
		struct dma_pool *pool;

		list_for_each_entry(pool, &dev->dma_pools, pools) {
			/* per-pool info, no real statistics yet */
			size += sysfs_emit_at(buf, size, "%-16s %4zu %4zu %4u %2zu\n",
					      pool->name, pool->nr_active,
					      pool->nr_blocks, pool->size,
					      pool->nr_pages);
		}
	}
#endif
	mutex_unlock(&pools_lock);

	return size;
}

__unsafe static DEVICE_ATTR_RO(pools);

#ifdef DMAPOOL_DEBUG
static void pool_check_block(struct dma_pool *pool, struct dma_block *block,
			     gfp_t mem_flags)
{
	u8 *data = (void *)block;
	int i;

	for (i = sizeof(struct dma_block); i < pool->size; i++) {
		if (data[i] == POOL_POISON_FREED)
			continue;
		dev_err(pool->dev, "%s %s, %p (corrupted)\n", __func__,
			pool->name, block);

		/*
		 * Dump the first 4 bytes even if they are not
		 * POOL_POISON_FREED
		 */
		print_hex_dump(KERN_ERR, "", DUMP_PREFIX_OFFSET, 16, 1,
				data, pool->size, 1);
		break;
	}

	if (!want_init_on_alloc(mem_flags))
		memset(block, POOL_POISON_ALLOCATED, pool->size);
}

static struct dma_page *pool_find_page(struct dma_pool *pool, dma_addr_t dma)
{
	struct dma_page *page;

	list_for_each_entry(page, &pool->page_list, page_list) {
		if (dma < page->dma)
			continue;
		if ((dma - page->dma) < pool->allocation)
			return page;
	}
	return NULL;
}

static bool pool_block_err(struct dma_pool *pool, void *vaddr, dma_addr_t dma)
{
	struct dma_block *block = pool->next_block;
	struct dma_page *page;

	page = pool_find_page(pool, dma);
	if (!page) {
		dev_err(pool->dev, "%s %s, %p/%pad (bad dma)\n",
			__func__, pool->name, vaddr, &dma);
		return true;
	}

	while (block) {
		if (block != vaddr) {
			block = block->next_block;
			continue;
		}
		dev_err(pool->dev, "%s %s, dma %pad already free\n",
			__func__, pool->name, &dma);
		return true;
	}

	memset(vaddr, POOL_POISON_FREED, pool->size);
	return false;
}

static void pool_init_page(struct dma_pool *pool, struct dma_page *page)
{
	memset(page->vaddr, POOL_POISON_FREED, pool->allocation);
}
#else
static void pool_check_block(const struct dma_pool *pool,
			     const struct dma_block *block, gfp_t mem_flags)
{
}

static bool pool_block_err(const struct dma_pool *pool, void *vaddr,
			   dma_addr_t dma)
{
	if (want_init_on_free()) {
#ifdef __SAFE_C__
		__safec_zero_block(vaddr, pool->size);
#else
		memset(vaddr, 0, pool->size);
#endif
	}
	return false;
}

static void pool_init_page(struct dma_pool *pool, struct dma_page *page)
{
}
#endif

static struct dma_block *__safec_nullable pool_block_pop(struct dma_pool *pool)
{
	struct dma_block *__safec_nullable block;

	__unsafe {
		block = pool->next_block;
		if (block) {
			pool->next_block = block->next_block;
			pool->nr_active++;
		}
	}
	return block;
}

static void pool_block_push(struct dma_pool *pool, struct dma_block *block,
			    dma_addr_t dma)
{
	block->dma = dma;
	__unsafe {
		block->next_block = pool->next_block;
		pool->next_block = block;
	}
}


/**
 * dma_pool_create_node - Creates a pool of coherent DMA memory blocks.
 * @name: name of pool, for diagnostics
 * @dev: device that will be doing the DMA
 * @size: size of the blocks in this pool.
 * @align: alignment requirement for blocks; must be a power of two
 * @boundary: returned blocks won't cross this power of two boundary
 * @node: optional NUMA node to allocate structs 'dma_pool' and 'dma_page' on
 * Context: not in_interrupt()
 *
 * Given one of these pools, dma_pool_alloc()
 * may be used to allocate memory.  Such memory will all have coherent
 * DMA mappings, accessible by the device and its driver without using
 * cache flushing primitives.  The actual size of blocks allocated may be
 * larger than requested because of alignment.
 *
 * If @boundary is nonzero, objects returned from dma_pool_alloc() won't
 * cross that size boundary.  This is useful for devices which have
 * addressing restrictions on individual DMA transfers, such as not crossing
 * boundaries of 4KBytes.
 *
 * Return: a dma allocation pool with the requested characteristics, or
 * %NULL if one can't be created.
 */
__unsafe static inline struct dma_pool *__dma_pool_null(struct device *dev)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct dma_pool *, 0);
#else
	return NULL;
#endif
}

#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
__unsafe
#endif
struct dma_pool *dma_pool_create_node(const char *name, struct device *dev,
		size_t size, size_t align, size_t boundary, int node)
{
	struct dma_pool *retval;
	size_t allocation;
	bool empty;

	if (!dev)
		return __dma_pool_null(dev);

	if (align == 0)
		align = 1;
	else if (align & (align - 1))
		return __dma_pool_null(dev);

	if (size == 0 || size > INT_MAX)
		return __dma_pool_null(dev);
	if (size < sizeof(struct dma_block))
		size = sizeof(struct dma_block);

	size = ALIGN(size, align);
	allocation = max_t(size_t, size, PAGE_SIZE);

	if (!boundary)
		boundary = allocation;
	else if ((boundary < size) || (boundary & (boundary - 1)))
		return __dma_pool_null(dev);

	boundary = min(boundary, allocation);

	retval = kzalloc_node(sizeof(*retval), GFP_KERNEL, node);
	if (!retval)
		return __dma_pool_null(dev);

	strscpy(retval->name, name, sizeof(retval->name));

	retval->dev = dev;

	INIT_LIST_HEAD(&retval->page_list);
	spin_lock_init(&retval->lock);
	retval->size = size;
	retval->boundary = boundary;
	retval->allocation = allocation;
	retval->node = node;
	INIT_LIST_HEAD(&retval->pools);

	/*
	 * pools_lock ensures that the ->dma_pools list does not get corrupted.
	 * pools_reg_lock ensures that there is not a race between
	 * dma_pool_create() and dma_pool_destroy() or within dma_pool_create()
	 * when the first invocation of dma_pool_create() failed on
	 * device_create_file() and the second assumes that it has been done (I
	 * know it is a short window).
	 */
	mutex_lock(&pools_reg_lock);
	mutex_lock(&pools_lock);
	empty = list_empty(&dev->dma_pools);
	list_add(&retval->pools, &dev->dma_pools);
	mutex_unlock(&pools_lock);
	if (empty) {
		int err;

		err = device_create_file(dev, &dev_attr_pools);
		if (err) {
			mutex_lock(&pools_lock);
			list_del(&retval->pools);
			mutex_unlock(&pools_lock);
			mutex_unlock(&pools_reg_lock);
			kfree(retval);
			return __dma_pool_null(dev);
		}
	}
	mutex_unlock(&pools_reg_lock);
	return retval;
}
#ifdef __SAFE_C__
#pragma clang diagnostic pop
#endif
EXPORT_SYMBOL(dma_pool_create_node);

#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
#endif
__unsafe static void pool_initialise_page(struct dma_pool *pool,
#ifdef __SAFE_C__
					  struct dma_page *_Owned page)
#else
					  struct dma_page *page)
#endif
{
	unsigned int next_boundary = pool->boundary, offset = 0;
#ifdef __SAFE_C__
	struct dma_block *__single block;
	struct dma_block *__single __safec_nullable first = 0;
	struct dma_block *__single __safec_nullable last = 0;
#else
	struct dma_block *block, *first = NULL, *last = NULL;
#endif

	pool_init_page(pool, page);
	while (offset + pool->size <= pool->allocation) {
		if (offset + pool->size > next_boundary) {
			offset = next_boundary;
			next_boundary += pool->boundary;
			continue;
		}

#ifdef __SAFE_C__
		block = __unsafe_forge_single(struct dma_block *,
			(unsigned long)page->vaddr + offset);
#else
		block = page->vaddr + offset;
#endif
		block->dma = page->dma + offset;
		block->next_block = NULL;

		if (last)
			last->next_block = block;
		else
			first = block;
		last = block;

		offset += pool->size;
		pool->nr_blocks++;
	}

	if (likely(last)) {
		last->next_block = pool->next_block;
		pool->next_block = first;
	}

	list_add(&page->page_list, &pool->page_list);
	pool->nr_pages++;
}
#ifdef __SAFE_C__
#pragma clang diagnostic pop
#endif

#ifdef __SAFE_C__
static struct dma_page *_Owned __safec_nullable
pool_alloc_page(struct dma_pool *pool, gfp_t mem_flags)
{
	struct dma_page *_Owned page;

	page = __safec_alloc_dma_page(mem_flags, pool->node);
	if (!page)
		return NULL;

	{
		void *__single __safec_nullable vaddr;
		struct device *dev = __safec_pool_dev(pool);

		vaddr = dma_alloc_coherent(dev, pool->allocation,
					   &page->dma, mem_flags);
		if (!vaddr) {
			__safec_free_dma_page(page);
			return NULL;
		}
		page->vaddr = vaddr;
	}

	return page;
}
#else
static struct dma_page *__safec_nullable
pool_alloc_page(struct dma_pool *pool, gfp_t mem_flags)
{
	struct dma_page *page;

	page = kzalloc_node(sizeof(*page), mem_flags, pool->node);
	if (!page)
		return NULL;

	{
		void *__single __safec_nullable vaddr;
		struct device *dev = pool->dev;

		vaddr = dma_alloc_coherent(dev, pool->allocation,
					   &page->dma, mem_flags);
		if (!vaddr) {
			kfree(page);
			return NULL;
		}
		page->vaddr = vaddr;
	}

	return page;
}
#endif

/**
 * dma_pool_destroy - destroys a pool of dma memory blocks.
 * @pool: dma pool that will be destroyed
 * Context: !in_interrupt()
 *
 * Caller guarantees that no more memory from the pool is in use,
 * and that nothing will try to use the pool after this call.
 */
void dma_pool_destroy(struct dma_pool *pool)
{
	bool empty, busy = false;

	if (unlikely(!pool))
		return;

	mutex_lock(&pools_reg_lock);
	mutex_lock(&pools_lock);
#ifdef __SAFE_C__
	empty = __safec_dmapool_unlink(pool);
#else
	list_del(&pool->pools);
	empty = list_empty(&pool->dev->dma_pools);
#endif
	mutex_unlock(&pools_lock);
	if (empty) {
#ifdef __SAFE_C__
		device_remove_file(__safec_pool_dev(pool), &dev_attr_pools);
#else
		device_remove_file(pool->dev, &dev_attr_pools);
#endif
	}
	mutex_unlock(&pools_reg_lock);

	if (pool->nr_active) {
#ifdef __SAFE_C__
		__safec_dmapool_err_busy(
			(const char *__null_terminated)__func__, pool);
#else
		dev_err(pool->dev, "%s %s busy\n", __func__, pool->name);
#endif
		busy = true;
	}

#ifdef __SAFE_C__
	__safec_dmapool_free_pages(pool, busy);
#else
	{
		struct dma_page *page, *tmp;

		list_for_each_entry_safe(page, tmp, &pool->page_list, page_list) {
			if (!busy) {
				dma_free_coherent(pool->dev, pool->allocation,
						  page->vaddr, page->dma);
			}
			list_del(&page->page_list);
			kfree(page);
		}
	}
#endif

#ifdef __SAFE_C__
	__safec_free_dma_pool(pool);
#else
	kfree(pool);
#endif
}
EXPORT_SYMBOL(dma_pool_destroy);

/**
 * dma_pool_alloc - get a block of coherent memory
 * @pool: dma pool that will produce the block
 * @mem_flags: GFP_* bitmask
 * @handle: pointer to dma address of block
 *
 * Return: the kernel virtual address of a currently unused block,
 * and reports its dma address through the handle.
 * If such a memory block can't be allocated, %NULL is returned.
 */
void *dma_pool_alloc(struct dma_pool *pool, gfp_t mem_flags,
		     dma_addr_t *handle)
{
	struct dma_block *block;
#ifdef __SAFE_C__
	struct dma_page *_Owned __safec_nullable page;
#else
	struct dma_page *page;
#endif
	unsigned long flags;

	might_alloc(mem_flags);

	spin_lock_irqsave(&pool->lock, flags);
	block = pool_block_pop(pool);
	if (!block) {
		/*
		 * pool_alloc_page() might sleep, so temporarily drop
		 * &pool->lock
		 */
		spin_unlock_irqrestore(&pool->lock, flags);

		page = pool_alloc_page(pool, mem_flags & (~__GFP_ZERO));
		if (!page) {
#ifdef __SAFE_C__
			return __safec_void_null();
#else
			return NULL;
#endif
		}

		spin_lock_irqsave(&pool->lock, flags);
		pool_initialise_page(pool, page);
		block = pool_block_pop(pool);
	}
	spin_unlock_irqrestore(&pool->lock, flags);
	if (unlikely(!block)) {
#ifdef __SAFE_C__
		return __safec_void_null();
#else
		return NULL;
#endif
	}

	*handle = block->dma;
	pool_check_block(pool, block, mem_flags);
	if (want_init_on_alloc(mem_flags)) {
#ifdef __SAFE_C__
		__safec_zero_dma_block(block, pool->size);
#else
		memset(block, 0, pool->size);
#endif
	}

#ifdef __SAFE_C__
	return __safec_block_to_void(block);
#else
	return block;
#endif
}
EXPORT_SYMBOL(dma_pool_alloc);

/**
 * dma_pool_free - put block back into dma pool
 * @pool: the dma pool holding the block
 * @vaddr: virtual address of block
 * @dma: dma address of block
 *
 * Caller promises neither device nor driver will again touch this block
 * unless it is first re-allocated.
 */
void dma_pool_free(struct dma_pool *pool, void *vaddr, dma_addr_t dma)
{
#ifdef __SAFE_C__
	struct dma_block *__single block = __safec_void_to_block(vaddr);
#else
	struct dma_block *block = vaddr;
#endif
	unsigned long flags;

	spin_lock_irqsave(&pool->lock, flags);
	if (!pool_block_err(pool, vaddr, dma)) {
		pool_block_push(pool, block, dma);
		pool->nr_active--;
	}
	spin_unlock_irqrestore(&pool->lock, flags);
}
EXPORT_SYMBOL(dma_pool_free);

/*
 * Managed DMA pool
 */
__unsafe static void dmam_pool_release(struct device *dev, void *res)
{
#ifdef __SAFE_C__
	struct dma_pool *__single pool =
		__unsafe_forge_single(struct dma_pool *, *__unsafe_forge_single(void **, res));
#else
	struct dma_pool *pool = *(struct dma_pool **)res;
#endif

	dma_pool_destroy(pool);
}

__unsafe static int dmam_pool_match(struct device *dev, void *res, void *match_data)
{
	return *(struct dma_pool **)res == match_data;
}

#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
__unsafe static __always_inline struct dma_pool *
__safec_dmam_pool_create(const char *name, struct device *dev,
			 size_t size, size_t align, size_t allocation)
{
	void *__single __safec_nullable res;
	struct dma_pool *__single pool;

	res = devres_alloc(dmam_pool_release, sizeof(struct dma_pool *), GFP_KERNEL);
	if (!res)
		return __dma_pool_null(dev);

	pool = dma_pool_create(name, dev, size, align, allocation);
	if (pool) {
		*(struct dma_pool *_Unchecked *)res = pool;
		devres_add(dev, res);
	} else {
		devres_free(res);
	}
	return pool;
}

__unsafe static __always_inline int
__safec_dmam_release(struct dma_pool *pool)
{
	return devres_release(pool->dev, dmam_pool_release, dmam_pool_match, pool);
}
#pragma clang diagnostic pop
#endif

/**
 * dmam_pool_create - Managed dma_pool_create()
 * @name: name of pool, for diagnostics
 * @dev: device that will be doing the DMA
 * @size: size of the blocks in this pool.
 * @align: alignment requirement for blocks; must be a power of two
 * @allocation: returned blocks won't cross this boundary (or zero)
 *
 * Managed dma_pool_create().  DMA pool created with this function is
 * automatically destroyed on driver detach.
 *
 * Return: a managed dma allocation pool with the requested
 * characteristics, or %NULL if one can't be created.
 */
struct dma_pool *dmam_pool_create(const char *name, struct device *dev,
				  size_t size, size_t align, size_t allocation)
{
#ifdef __SAFE_C__
	return __safec_dmam_pool_create(name, dev, size, align, allocation);
#else
	struct dma_pool **ptr, *pool;

	ptr = devres_alloc(dmam_pool_release, sizeof(*ptr), GFP_KERNEL);
	if (!ptr)
		return NULL;

	pool = *ptr = dma_pool_create(name, dev, size, align, allocation);
	if (pool)
		devres_add(dev, ptr);
	else
		devres_free(ptr);

	return pool;
#endif
}
EXPORT_SYMBOL(dmam_pool_create);

/**
 * dmam_pool_destroy - Managed dma_pool_destroy()
 * @pool: dma pool that will be destroyed
 *
 * Managed dma_pool_destroy().
 */
void dmam_pool_destroy(struct dma_pool *pool)
{
#ifdef __SAFE_C__
	WARN_ON(__safec_dmam_release(pool));
#else
	struct device *dev = pool->dev;

	WARN_ON(devres_release(dev, dmam_pool_release, dmam_pool_match, pool));
#endif
}
EXPORT_SYMBOL(dmam_pool_destroy);

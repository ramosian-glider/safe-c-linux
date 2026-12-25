// SPDX-License-Identifier: GPL-2.0-only
/*
 * Dynamic DMA mapping support.
 *
 * This implementation is a fallback for platforms that do not support
 * I/O TLBs (aka DMA address translation hardware).
 * Copyright (C) 2000 Asit Mallick <Asit.K.Mallick@intel.com>
 * Copyright (C) 2000 Goutham Rao <goutham.rao@intel.com>
 * Copyright (C) 2000, 2003 Hewlett-Packard Co
 *	David Mosberger-Tang <davidm@hpl.hp.com>
 *
 * 03/05/07 davidm	Switch from PCI-DMA to generic device DMA API.
 * 00/12/13 davidm	Rename to swiotlb.c and add mark_clean() to avoid
 *			unnecessary i-cache flushing.
 * 04/07/.. ak		Better overflow handling. Assorted fixes.
 * 05/09/10 linville	Add support for syncing ranges, support syncing for
 *			DMA_BIDIRECTIONAL mappings, miscellaneous cleanup.
 * 08/12/11 beckyb	Add highmem support
 */

#define pr_fmt(fmt) "software IO TLB: " fmt

#include <linux/cache.h>
#include <linux/cc_platform.h>
#include <linux/ctype.h>
#include <linux/debugfs.h>
#include <linux/dma-direct.h>
#include <linux/dma-map-ops.h>
#include <linux/export.h>
#include <linux/gfp.h>
#include <linux/highmem.h>
#include <linux/io.h>
#include <linux/kmsan-checks.h>
#include <linux/iommu-helper.h>
#include <linux/init.h>
#include <linux/memblock.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pfn.h>
#include <linux/rculist.h>
#include <linux/scatterlist.h>
#include <linux/set_memory.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/swiotlb.h>
#include <linux/types.h>
#ifdef CONFIG_DMA_RESTRICTED_POOL
#include <linux/of.h>
#include <linux/of_fdt.h>
#include <linux/of_reserved_mem.h>
#include <linux/slab.h>
#endif

#define CREATE_TRACE_POINTS
#include <trace/events/swiotlb.h>

#define SLABS_PER_PAGE (1 << (PAGE_SHIFT - IO_TLB_SHIFT))

/*
 * Minimum IO TLB size to bother booting with.  Systems with mainly
 * 64bit capable cards will only lightly use the swiotlb.  If we can't
 * allocate a contiguous 1MB, we're probably in trouble anyway.
 */
#define IO_TLB_MIN_SLABS ((1<<20) >> IO_TLB_SHIFT)

/**
 * struct io_tlb_slot - IO TLB slot descriptor
 * @orig_addr:	The original address corresponding to a mapped entry.
 * @alloc_size:	Size of the allocated buffer.
 * @list:	The free list describing the number of free entries available
 *		from each index.
 * @pad_slots:	Number of preceding padding slots. Valid only in the first
 *		allocated non-padding slot.
 */
struct io_tlb_slot {
	phys_addr_t orig_addr;
	size_t alloc_size;
	unsigned short list;
	unsigned short pad_slots;
};

static bool swiotlb_force_bounce __unsafe;
static bool swiotlb_force_disable __unsafe;

#ifdef CONFIG_SWIOTLB_DYNAMIC

static void swiotlb_dyn_alloc(struct work_struct *work);

static struct io_tlb_mem io_tlb_default_mem __unsafe = {
	.lock = __SPIN_LOCK_UNLOCKED(io_tlb_default_mem.lock),
	.pools = LIST_HEAD_INIT(io_tlb_default_mem.pools),
	.dyn_alloc = __WORK_INITIALIZER(io_tlb_default_mem.dyn_alloc,
					swiotlb_dyn_alloc),
};

#else  /* !CONFIG_SWIOTLB_DYNAMIC */

static struct io_tlb_mem io_tlb_default_mem __unsafe;

#endif	/* CONFIG_SWIOTLB_DYNAMIC */

static unsigned long default_nslabs __unsafe = IO_TLB_DEFAULT_SIZE >> IO_TLB_SHIFT;
static unsigned long default_nareas __unsafe;
static bool swiotlb_cmdline_size_set __unsafe __initdata;

/**
 * struct io_tlb_area - IO TLB memory area descriptor
 *
 * This is a single area with a single lock.
 *
 * @used:	The number of used IO TLB block.
 * @index:	The slot index to start searching in this area for next round.
 * @lock:	The lock to protect the above data structures in the map and
 *		unmap calls.
 */
struct io_tlb_area {
	unsigned long used;
	unsigned int index;
	spinlock_t lock;
};

/* Return a power-of-two number of slabs that can be split between areas. */
static unsigned long swiotlb_calc_nslabs(unsigned long size,
		unsigned long nareas)
{
	unsigned long nslabs;

	nslabs = ALIGN(DIV_ROUND_UP(size, IO_TLB_SIZE), IO_TLB_SEGSIZE);
	if (nareas && nslabs < IO_TLB_SEGSIZE * nareas)
		nslabs = IO_TLB_SEGSIZE * nareas;

	if (!is_power_of_2(nslabs))
		nslabs = roundup_pow_of_two(nslabs);

	return nslabs;
}

/**
 * swiotlb_adjust_nareas() - adjust the number of areas and slots
 * @nareas:	Desired number of areas. Zero is treated as 1.
 *
 * Adjust the default number of areas in a memory pool.
 * The default size of the memory pool may also change to meet minimum area
 * size requirements.
 */
static void swiotlb_adjust_nareas(unsigned int nareas)
{
	unsigned long nslabs;

	if (!nareas)
		nareas = 1;
	else if (!is_power_of_2(nareas))
		nareas = roundup_pow_of_two(nareas);

	default_nareas = nareas;

	pr_info("area num %d.\n", nareas);
	nslabs = swiotlb_calc_nslabs(default_nslabs << IO_TLB_SHIFT, nareas);
	if (nslabs != default_nslabs) {
		default_nslabs = nslabs;
		pr_info("SWIOTLB bounce buffer size roundup to %luMB",
			(default_nslabs << IO_TLB_SHIFT) >> 20);
	}
}

/**
 * limit_nareas() - get the maximum number of areas for a given memory pool size
 * @nareas:	Desired number of areas.
 * @nslots:	Total number of slots in the memory pool.
 *
 * Limit the number of areas to the maximum possible number of areas in
 * a memory pool of the given size.
 *
 * Return: Maximum possible number of areas.
 */
static unsigned int limit_nareas(unsigned int nareas, unsigned long nslots)
{
	if (nslots < nareas * IO_TLB_SEGSIZE)
		return nslots / IO_TLB_SEGSIZE;
	return nareas;
}

#ifdef CONFIG_DEBUG_FS
/*
 * Track the total used slots with a global atomic value in order to have
 * correct information to determine the high water mark.
 */
static void inc_used_and_hiwater_real(struct io_tlb_mem *mem,
				      unsigned int nslots)
{
	unsigned long old_hiwater, new_used;

	new_used = atomic_long_add_return(nslots, &mem->total_used);
	old_hiwater = atomic_long_read(&mem->used_hiwater);
	do {
		if (new_used <= old_hiwater)
			break;
	} while (!atomic_long_try_cmpxchg(&mem->used_hiwater,
					  &old_hiwater, new_used));
}

static void dec_used_real(struct io_tlb_mem *mem, unsigned int nslots)
{
	atomic_long_sub(nslots, &mem->total_used);
}

static void inc_used_and_hiwater_nop(struct io_tlb_mem *mem,
				     unsigned int nslots)
{
}
static void dec_used_nop(struct io_tlb_mem *mem, unsigned int nslots)
{
}

DEFINE_STATIC_CALL(swiotlb_inc_used, inc_used_and_hiwater_nop);
DEFINE_STATIC_CALL(swiotlb_dec_used, dec_used_nop);

static __always_inline void inc_used_and_hiwater(struct io_tlb_mem *mem,
						  unsigned int nslots)
{
	static_call(swiotlb_inc_used)(mem, nslots);
}

static __always_inline void dec_used(struct io_tlb_mem *mem,
				     unsigned int nslots)
{
	static_call(swiotlb_dec_used)(mem, nslots);
}

static bool track_hiwater_enabled __read_mostly;

#else

static __always_inline void inc_used_and_hiwater(struct io_tlb_mem *mem,
						  unsigned int nslots)
{
}

static __always_inline void dec_used(struct io_tlb_mem *mem,
				     unsigned int nslots)
{
}
#endif

/*
 * The tracking of used slots high watermark can be enabled
 * by appending "track_hiwater" to the swiotlb= boot parameter.
 * When disabled the tracking functions are no-ops with near-zero
 * overhead via static_call.
 */
#ifdef __SAFE_C__
static inline const char *__null_terminated
swiotlb_str_advance(const char *__null_terminated p, size_t n)
{
	while (n-- && *p)
		p++;
	return p;
}

__unsafe static __always_inline const char *__null_terminated
swiotlb_forge_cstr(const void *str)
{
	return __unsafe_forge_null_terminated(const char *, str);
}

__unsafe static __always_inline const char *__null_terminated
swiotlb_parse_ulong(const char *__null_terminated cs, unsigned long *val)
{
	char *__single endp = NULL;

	*val = simple_strtoul(cs, &endp, 0);
	return __unsafe_forge_null_terminated(const char *, endp);
}

__unsafe static __always_inline struct io_tlb_area *__bidi_indexable __safec_nullable
swiotlb_pool_areas(struct io_tlb_pool *pool)
{
	return pool->areas ?
		__unsafe_forge_bidi_indexable(
			struct io_tlb_area *, pool->areas,
			array_size(pool->nareas, sizeof(struct io_tlb_area))) :
		NULL;
}

__unsafe static __always_inline struct io_tlb_slot *__bidi_indexable __safec_nullable
swiotlb_pool_slots(struct io_tlb_pool *pool)
{
	return pool->slots ?
		__unsafe_forge_bidi_indexable(
			struct io_tlb_slot *, pool->slots,
			array_size(pool->nslabs, sizeof(struct io_tlb_slot))) :
		NULL;
}

static __always_inline unsigned long
swiotlb_pool_vaddr_ul(const struct io_tlb_pool *pool)
{
	return (unsigned long)pool->vaddr;
}

__unsafe static __always_inline void
swiotlb_zero_mem(void *vaddr, unsigned long bytes)
{
	memset(__unsafe_forge_bidi_indexable(void *, vaddr, bytes), 0, bytes);
}

__unsafe static __always_inline void swiotlb_bug_on(bool cond)
{
	BUG_ON(cond);
}
#endif

static int __init
setup_io_tlb_npages(char *__safec_nullable str)
{
#ifdef __SAFE_C__
	const char *__null_terminated cs;
	unsigned long val;

	if (!str)
		return -EINVAL;

	cs = swiotlb_forge_cstr(str);

	if (isdigit(*cs)) {
		/* avoid tail segment of size < IO_TLB_SEGSIZE */
		cs = swiotlb_parse_ulong(cs, &val);
		default_nslabs = ALIGN(val, IO_TLB_SEGSIZE);
		swiotlb_cmdline_size_set = true;
	}
	if (*cs == ',')
		++cs;
	if (isdigit(*cs)) {
		cs = swiotlb_parse_ulong(cs, &val);
		swiotlb_adjust_nareas(val);
	}
	if (*cs == ',')
		++cs;
	if (!strncmp(cs, "force", 5)) {
		swiotlb_force_bounce = true;
		cs = swiotlb_str_advance(cs, 5);
	} else if (!strncmp(cs, "noforce", 7)) {
		swiotlb_force_disable = true;
		cs = swiotlb_str_advance(cs, 7);
	}
#ifdef CONFIG_DEBUG_FS
	if (*cs == ',')
		++cs;
	if (!strncmp(cs, "track_hiwater", 13)) {
		track_hiwater_enabled = true;
		static_call_update(swiotlb_inc_used,
					inc_used_and_hiwater_real);
		static_call_update(swiotlb_dec_used, dec_used_real);
	}
#endif
#else
	if (!str)
		return -EINVAL;

	if (isdigit(*str)) {
		/* avoid tail segment of size < IO_TLB_SEGSIZE */
		default_nslabs =
			ALIGN(simple_strtoul(str, &str, 0), IO_TLB_SEGSIZE);
		swiotlb_cmdline_size_set = true;
	}
	if (*str == ',')
		++str;
	if (isdigit(*str))
		swiotlb_adjust_nareas(simple_strtoul(str, &str, 0));
	if (*str == ',')
		++str;
	if (!strncmp(str, "force", 5)) {
		swiotlb_force_bounce = true;
		str += 5;
	} else if (!strncmp(str, "noforce", 7)) {
		swiotlb_force_disable = true;
		str += 7;
	}

#ifdef CONFIG_DEBUG_FS
	if (*str == ',')
		++str;
	if (!strncmp(str, "track_hiwater", 13)) {
		track_hiwater_enabled = true;
		static_call_update(swiotlb_inc_used,
					inc_used_and_hiwater_real);
		static_call_update(swiotlb_dec_used, dec_used_real);
	}
#endif
#endif

	return 0;
}
early_param("swiotlb", setup_io_tlb_npages);

unsigned long swiotlb_default_pool_size(void)
{
	return default_nslabs << IO_TLB_SHIFT;
}

void __init swiotlb_adjust_size(unsigned long size)
{
	/*
	 * If swiotlb parameter has not been specified, give a chance to
	 * architectures such as those supporting memory encryption to
	 * adjust/expand SWIOTLB size for their use.
	 */
	if (swiotlb_cmdline_size_set)
		return;

	default_nslabs = swiotlb_calc_nslabs(size, default_nareas);
	size = default_nslabs << IO_TLB_SHIFT;
	pr_info("SWIOTLB bounce buffer size adjusted to %luMB", size >> 20);
}

void swiotlb_print_info(void)
{
	struct io_tlb_pool *mem = &io_tlb_default_mem.defpool;

	if (!mem->nslabs) {
		pr_warn("No low mem\n");
		return;
	}

	pr_info("mapped [mem %pa-%pa] (%luMB)\n", &mem->start, &mem->end,
	       (mem->nslabs << IO_TLB_SHIFT) >> 20);
}

static inline unsigned long io_tlb_offset(unsigned long val)
{
	return val & (IO_TLB_SEGSIZE - 1);
}

static inline unsigned long nr_slots(u64 val)
{
	return DIV_ROUND_UP(val, IO_TLB_SIZE);
}

static void swiotlb_mark_pool_used(struct io_tlb_pool *pool)
{
#ifdef __SAFE_C__
	struct io_tlb_area *__bidi_indexable __safec_nullable areas;
	struct io_tlb_slot *__bidi_indexable __safec_nullable slots;
	unsigned long i;

	areas = swiotlb_pool_areas(pool);
	if (areas) {
		for (i = 0; i < pool->nareas; i++) {
			areas[i].index = 0;
			areas[i].used = pool->area_nslabs;
		}
	}

	slots = swiotlb_pool_slots(pool);
	if (slots) {
		for (i = 0; i < pool->nslabs; i++) {
			slots[i].list = 0;
			slots[i].orig_addr = INVALID_PHYS_ADDR;
			slots[i].alloc_size = 0;
			slots[i].pad_slots = 0;
		}
	}
#else
	struct io_tlb_area *areas = pool->areas;
	struct io_tlb_slot *slots = pool->slots;
	unsigned long i;

	if (areas) {
		for (i = 0; i < pool->nareas; i++) {
			areas[i].index = 0;
			areas[i].used = pool->area_nslabs;
		}
	}

	if (slots) {
		for (i = 0; i < pool->nslabs; i++) {
			slots[i].list = 0;
			slots[i].orig_addr = INVALID_PHYS_ADDR;
			slots[i].alloc_size = 0;
			slots[i].pad_slots = 0;
		}
	}
#endif
}

/*
 * Early SWIOTLB allocation may be too early to allow an architecture to
 * perform the desired operations.  This function allows the architecture to
 * call SWIOTLB when the operations are possible.  It needs to be called
 * before the SWIOTLB memory is used.
 */
void __init swiotlb_update_mem_attributes(void)
{
	struct io_tlb_pool *mem = &io_tlb_default_mem.defpool;
	unsigned long bytes;

	/*
	 * if platform support memory encryption, swiotlb buffers are
	 * shared by default.
	 */
	if (cc_platform_has(CC_ATTR_MEM_ENCRYPT))
		io_tlb_default_mem.cc_shared = true;
	else
		io_tlb_default_mem.cc_shared = false;

	if (!mem->nslabs || mem->late_alloc)
		return;
	bytes = PAGE_ALIGN(mem->nslabs << IO_TLB_SHIFT);

	if (io_tlb_default_mem.cc_shared) {
		int ret;

#ifdef __SAFE_C__
		ret = set_memory_decrypted(swiotlb_pool_vaddr_ul(mem),
					   bytes >> PAGE_SHIFT);
#else
		ret = set_memory_decrypted((unsigned long)mem->vaddr,
					   bytes >> PAGE_SHIFT);
#endif
		if (ret) {
			pr_warn("Failed to decrypt default memory pool, disabling it\n");
			swiotlb_mark_pool_used(mem);
		}
	}
}

static void swiotlb_init_io_tlb_pool(struct io_tlb_pool *mem, phys_addr_t start,
		void *vaddr, unsigned long nslabs, bool late_alloc,
		unsigned int nareas)
{
#ifdef __SAFE_C__
	struct io_tlb_area *__bidi_indexable __safec_nullable areas;
	struct io_tlb_slot *__bidi_indexable __safec_nullable slots;
	unsigned long bytes = nslabs << IO_TLB_SHIFT, i;

	mem->nslabs = nslabs;
	mem->slots = mem->slots;
	mem->start = start;
	mem->end = mem->start + bytes;
	mem->late_alloc = late_alloc;
	mem->nareas = nareas;
	mem->areas = mem->areas;
	mem->area_nslabs = nslabs / mem->nareas;

	areas = swiotlb_pool_areas(mem);
	if (areas) {
		for (i = 0; i < mem->nareas; i++) {
			spin_lock_init(&areas[i].lock);
			areas[i].index = 0;
			areas[i].used = 0;
		}
	}

	slots = swiotlb_pool_slots(mem);
	if (slots) {
		for (i = 0; i < mem->nslabs; i++) {
			slots[i].list = min(IO_TLB_SEGSIZE - io_tlb_offset(i),
					    mem->nslabs - i);
			slots[i].orig_addr = INVALID_PHYS_ADDR;
			slots[i].alloc_size = 0;
			slots[i].pad_slots = 0;
		}
	}

	swiotlb_zero_mem(vaddr, bytes);
	mem->vaddr = vaddr;
#else
	struct io_tlb_area *areas = mem->areas;
	struct io_tlb_slot *slots = mem->slots;
	unsigned long bytes = nslabs << IO_TLB_SHIFT, i;

	mem->nslabs = nslabs;
	mem->slots = mem->slots;
	mem->start = start;
	mem->end = mem->start + bytes;
	mem->late_alloc = late_alloc;
	mem->nareas = nareas;
	mem->areas = mem->areas;
	mem->area_nslabs = nslabs / mem->nareas;

	if (areas) {
		for (i = 0; i < mem->nareas; i++) {
			spin_lock_init(&areas[i].lock);
			areas[i].index = 0;
			areas[i].used = 0;
		}
	}

	if (slots) {
		for (i = 0; i < mem->nslabs; i++) {
			slots[i].list = min(IO_TLB_SEGSIZE - io_tlb_offset(i),
					    mem->nslabs - i);
			slots[i].orig_addr = INVALID_PHYS_ADDR;
			slots[i].alloc_size = 0;
			slots[i].pad_slots = 0;
		}
	}

	memset(vaddr, 0, bytes);
	mem->vaddr = vaddr;
#endif
	return;
}

/**
 * add_mem_pool() - add a memory pool to the allocator
 * @mem:	Software IO TLB allocator.
 * @pool:	Memory pool to be added.
 */
static void add_mem_pool(struct io_tlb_mem *mem, struct io_tlb_pool *pool)
{
#ifdef CONFIG_SWIOTLB_DYNAMIC
	spin_lock(&mem->lock);
	list_add_rcu(&pool->node, &mem->pools);
	mem->nslabs += pool->nslabs;
	spin_unlock(&mem->lock);
#else
	mem->nslabs = pool->nslabs;
#endif
}

#ifdef __SAFE_C__
static __init unsigned long
swiotlb_memblock_alloc(unsigned long nslabs, unsigned int flags,
		       int (*__safec_nullable remap)(void *tlb, unsigned long nslabs))
{
	size_t bytes = PAGE_ALIGN(nslabs << IO_TLB_SHIFT);
	void *__single __safec_nullable tlb;

	/*
	 * By default allocate the bounce buffer memory from low memory, but
	 * allow to pick a location everywhere for hypervisors with guest
	 * memory encryption.
	 */
	if (flags & SWIOTLB_ANY)
		tlb = memblock_alloc(bytes, PAGE_SIZE);
	else
		tlb = memblock_alloc_low(bytes, PAGE_SIZE);

	if (!tlb) {
		pr_warn("%s: Failed to allocate %zu bytes tlb structure\n",
			(const char *__safec_null_terminated)__func__, bytes);
		return 0;
	}

	if (remap && remap(tlb, nslabs) < 0) {
		memblock_free(tlb, PAGE_ALIGN(bytes));
		pr_warn("%s: Failed to remap %zu bytes\n",
			(const char *__safec_null_terminated)__func__, bytes);
		return 0;
	}

	return (unsigned long)tlb;
}

__unsafe static __always_inline bool
swiotlb_memblock_alloc_slots(struct io_tlb_pool *mem, size_t alloc_size,
			     unsigned long nslabs)
{
	struct io_tlb_slot *__bidi_indexable __safec_nullable slots =
		__unsafe_forge_bidi_indexable(
			struct io_tlb_slot *__safec_nullable,
			memblock_alloc(alloc_size, PAGE_SIZE),
			array_size(sizeof(*slots), nslabs));

	mem->nslabs = nslabs;
	mem->slots = slots;
	return slots != NULL;
}

__unsafe static __always_inline bool
swiotlb_memblock_alloc_areas(struct io_tlb_pool *mem, unsigned int nareas)
{
	struct io_tlb_area *__bidi_indexable __safec_nullable areas =
		__unsafe_forge_bidi_indexable(
			struct io_tlb_area *__safec_nullable,
			memblock_alloc(array_size(sizeof(struct io_tlb_area),
						  nareas),
				       SMP_CACHE_BYTES),
			array_size(sizeof(*areas), nareas));

	mem->nareas = nareas;
	mem->areas = areas;
	return areas != NULL;
}

__unsafe static __always_inline void
swiotlb_init_pool_from_memblock(struct io_tlb_pool *mem, unsigned long tlb_addr,
				unsigned long nslabs, unsigned int nareas)
{
	void *__bidi_indexable tlb = __unsafe_forge_bidi_indexable(
		void *, (void *)tlb_addr, PAGE_ALIGN(nslabs << IO_TLB_SHIFT));

	swiotlb_init_io_tlb_pool(mem, __pa(tlb), tlb, nslabs, false, nareas);
}

__unsafe static __always_inline int
swiotlb_call_remap(int (*__safec_nullable remap)(void *tlb, unsigned long nslabs),
		   unsigned long vstart_addr, unsigned long nslabs)
{
	return remap(__unsafe_forge_single(void *, (void *)vstart_addr),
		     nslabs);
}

__unsafe static __always_inline bool
swiotlb_late_alloc_areas(struct io_tlb_pool *mem, unsigned int area_order,
			 unsigned int nareas)
{
	struct io_tlb_area *__bidi_indexable __safec_nullable areas =
		__unsafe_forge_bidi_indexable(
			struct io_tlb_area *__safec_nullable,
			(void *)__get_free_pages(GFP_KERNEL | __GFP_ZERO,
						 area_order),
			array_size(sizeof(*areas), nareas));

	mem->nareas = nareas;
	mem->areas = areas;
	return areas != NULL;
}

__unsafe static __always_inline bool
swiotlb_late_alloc_slots(struct io_tlb_pool *mem, unsigned int slot_order,
			 unsigned long nslabs)
{
	struct io_tlb_slot *__bidi_indexable __safec_nullable slots =
		__unsafe_forge_bidi_indexable(
			struct io_tlb_slot *__safec_nullable,
			(void *)__get_free_pages(GFP_KERNEL | __GFP_ZERO,
						 slot_order),
			array_size(sizeof(*slots), nslabs));

	mem->nslabs = nslabs;
	mem->slots = slots;
	return slots != NULL;
}

static __always_inline void
swiotlb_late_free_areas(struct io_tlb_pool *mem, unsigned int area_order)
{
	free_pages((unsigned long)mem->areas, area_order);
}

static __always_inline void
swiotlb_late_free_slots(struct io_tlb_pool *mem, unsigned int slot_order)
{
	free_pages((unsigned long)mem->slots, slot_order);
}

__unsafe static __always_inline void
swiotlb_init_pool_from_vaddr(struct io_tlb_pool *mem, unsigned long vstart_addr,
			     unsigned long nslabs, unsigned int nareas)
{
	void *__bidi_indexable vstart = __unsafe_forge_bidi_indexable(
		void *, (void *)vstart_addr, PAGE_ALIGN(nslabs << IO_TLB_SHIFT));

	swiotlb_init_io_tlb_pool(mem, virt_to_phys(vstart), vstart, nslabs, true,
				 nareas);
}

__unsafe static __always_inline unsigned long
swiotlb_phys_to_virt_ul(phys_addr_t paddr)
{
	return (unsigned long)phys_to_virt(paddr);
}

__unsafe static __always_inline void
swiotlb_exit_free_pool(struct io_tlb_pool *mem, unsigned long tbl_vaddr,
		       size_t tbl_size, size_t slots_size, bool leak_pages)
{
	unsigned int area_order;

	if (mem->late_alloc) {
		area_order = get_order(array_size(sizeof(*mem->areas),
						  mem->nareas));
		free_pages((unsigned long)mem->areas, area_order);
		if (!leak_pages)
			free_pages(tbl_vaddr, get_order(tbl_size));
		free_pages((unsigned long)mem->slots, get_order(slots_size));
	} else {
		if (mem->areas)
			memblock_free(mem->areas,
				      array_size(sizeof(*mem->areas),
						 mem->nareas));
		if (!leak_pages)
			memblock_phys_free(mem->start, tbl_size);
		if (mem->slots)
			memblock_free(mem->slots, slots_size);
	}

	memset(mem, 0, sizeof(*mem));
}
#else
static void __init *__safec_nullable
swiotlb_memblock_alloc(unsigned long nslabs, unsigned int flags,
		       int (*__safec_nullable remap)(void *tlb, unsigned long nslabs))
{
	size_t bytes = PAGE_ALIGN(nslabs << IO_TLB_SHIFT);
	void *__single __safec_nullable tlb;

	/*
	 * By default allocate the bounce buffer memory from low memory, but
	 * allow to pick a location everywhere for hypervisors with guest
	 * memory encryption.
	 */
	if (flags & SWIOTLB_ANY)
		tlb = memblock_alloc(bytes, PAGE_SIZE);
	else
		tlb = memblock_alloc_low(bytes, PAGE_SIZE);

	if (!tlb) {
		pr_warn("%s: Failed to allocate %zu bytes tlb structure\n",
			__func__, bytes);
		return NULL;
	}

	if (remap && remap(tlb, nslabs) < 0) {
		memblock_free(tlb, PAGE_ALIGN(bytes));
		pr_warn("%s: Failed to remap %zu bytes\n",
			__func__, bytes);
		return NULL;
	}

	return tlb;
}
#endif

/*
 * Statically reserve bounce buffer space and initialize bounce buffer data
 * structures for the software IO TLB used to implement the DMA API.
 */
void __init swiotlb_init_remap(bool addressing_limit, unsigned int flags,
		int (*__safec_nullable remap)(void *tlb, unsigned long nslabs))
{
	struct io_tlb_pool *mem = &io_tlb_default_mem.defpool;
	unsigned long nslabs;
	unsigned int nareas;
	size_t alloc_size;
#ifdef __SAFE_C__
	unsigned long tlb;
#else
	void *__single __safec_nullable tlb;
#endif

	if (!addressing_limit && !swiotlb_force_bounce)
		return;
	if (swiotlb_force_disable)
		return;

	io_tlb_default_mem.force_bounce = swiotlb_force_bounce;

#ifdef CONFIG_SWIOTLB_DYNAMIC
	if (!remap)
		io_tlb_default_mem.can_grow = true;
	if (flags & SWIOTLB_ANY)
		io_tlb_default_mem.phys_limit = virt_to_phys(high_memory - 1);
	else
		io_tlb_default_mem.phys_limit = ARCH_LOW_ADDRESS_LIMIT;
#endif

	if (!default_nareas)
		swiotlb_adjust_nareas(num_possible_cpus());

	nslabs = default_nslabs;
	nareas = limit_nareas(default_nareas, nslabs);
#ifdef __SAFE_C__
	while ((tlb = swiotlb_memblock_alloc(nslabs, flags, remap)) == 0) {
#else
	while ((tlb = swiotlb_memblock_alloc(nslabs, flags, remap)) == NULL) {
#endif
		if (nslabs <= IO_TLB_MIN_SLABS)
			return;
		nslabs = ALIGN(nslabs >> 1, IO_TLB_SEGSIZE);
		nareas = limit_nareas(nareas, nslabs);
	}

	if (default_nslabs != nslabs) {
		pr_info("SWIOTLB bounce buffer size adjusted %lu -> %lu slabs",
			default_nslabs, nslabs);
		default_nslabs = nslabs;
	}

	alloc_size = PAGE_ALIGN(array_size(sizeof(*mem->slots), nslabs));
#ifdef __SAFE_C__
	if (!swiotlb_memblock_alloc_slots(mem, alloc_size, nslabs)) {
		pr_warn("%s: Failed to allocate %zu bytes align=0x%lx\n",
			(const char *__safec_null_terminated)__func__,
			alloc_size, PAGE_SIZE);
		return;
	}

	if (!swiotlb_memblock_alloc_areas(mem, nareas)) {
		pr_warn("%s: Failed to allocate mem->areas.\n",
			(const char *__safec_null_terminated)__func__);
		return;
	}

	swiotlb_init_pool_from_memblock(mem, tlb, nslabs, nareas);
#else
	mem->slots = memblock_alloc(alloc_size, PAGE_SIZE);
	if (!mem->slots) {
		pr_warn("%s: Failed to allocate %zu bytes align=0x%lx\n",
			__func__, alloc_size, PAGE_SIZE);
		return;
	}

	mem->areas = memblock_alloc(array_size(sizeof(struct io_tlb_area),
		nareas), SMP_CACHE_BYTES);
	if (!mem->areas) {
		pr_warn("%s: Failed to allocate mem->areas.\n", __func__);
		return;
	}

	swiotlb_init_io_tlb_pool(mem, __pa(tlb), tlb, nslabs, false, nareas);
#endif
	add_mem_pool(&io_tlb_default_mem, mem);

	if (flags & SWIOTLB_VERBOSE)
		swiotlb_print_info();
}

void __init swiotlb_init(bool addressing_limit, unsigned int flags)
{
	swiotlb_init_remap(addressing_limit, flags, NULL);
}

/*
 * Systems with larger DMA zones (those that don't support ISA) can
 * initialize the swiotlb later using the slab allocator if needed.
 * This should be just like above, but with some error catching.
 */
int swiotlb_init_late(size_t size, gfp_t gfp_mask,
		int (*__safec_nullable remap)(void *tlb, unsigned long nslabs))
{
	struct io_tlb_pool *mem = &io_tlb_default_mem.defpool;
	unsigned long nslabs = ALIGN(size >> IO_TLB_SHIFT, IO_TLB_SEGSIZE);
	unsigned int order, area_order, slot_order;
	bool leak_pages = false;
	unsigned int nareas;
#ifdef __SAFE_C__
	unsigned long vstart = 0;
#else
	unsigned char *vstart = NULL;
#endif
	bool retried = false;
	int rc = 0;

	if (io_tlb_default_mem.nslabs)
		return 0;

	if (swiotlb_force_disable)
		return 0;

	io_tlb_default_mem.force_bounce = swiotlb_force_bounce;

#ifdef CONFIG_SWIOTLB_DYNAMIC
	if (!remap)
		io_tlb_default_mem.can_grow = true;
	if (IS_ENABLED(CONFIG_ZONE_DMA) && (gfp_mask & __GFP_DMA))
		io_tlb_default_mem.phys_limit = zone_dma_limit;
	else if (IS_ENABLED(CONFIG_ZONE_DMA32) && (gfp_mask & __GFP_DMA32))
		io_tlb_default_mem.phys_limit = max(DMA_BIT_MASK(32), zone_dma_limit);
	else
		io_tlb_default_mem.phys_limit = virt_to_phys(high_memory - 1);
#endif

	if (!default_nareas)
		swiotlb_adjust_nareas(num_possible_cpus());

retry:
	order = get_order(nslabs << IO_TLB_SHIFT);
	nslabs = SLABS_PER_PAGE << order;

#ifdef __SAFE_C__
	while ((SLABS_PER_PAGE << order) > IO_TLB_MIN_SLABS) {
		vstart = __get_free_pages(gfp_mask | __GFP_NOWARN, order);
		if (vstart)
			break;
		order--;
		nslabs = SLABS_PER_PAGE << order;
		retried = true;
	}

	if (!vstart)
		return -ENOMEM;

	if (remap)
		rc = swiotlb_call_remap(remap, vstart, nslabs);
	if (rc) {
		free_pages(vstart, order);

		nslabs = ALIGN(nslabs >> 1, IO_TLB_SEGSIZE);
		if (nslabs < IO_TLB_MIN_SLABS)
			return rc;
		retried = true;
		goto retry;
	}

	if (retried) {
		pr_warn("only able to allocate %ld MB\n",
			(PAGE_SIZE << order) >> 20);
	}

	rc = -ENOMEM;
	nareas = limit_nareas(default_nareas, nslabs);
	area_order = get_order(array_size(sizeof(*mem->areas), nareas));
	if (!swiotlb_late_alloc_areas(mem, area_order, nareas))
		goto error_area;

	slot_order = get_order(array_size(sizeof(*mem->slots), nslabs));
	if (!swiotlb_late_alloc_slots(mem, slot_order, nslabs))
		goto error_slots;

	if (io_tlb_default_mem.cc_shared) {
		rc = set_memory_decrypted(vstart,
					  (nslabs << IO_TLB_SHIFT) >> PAGE_SHIFT);
		if (rc) {
			leak_pages = true;
			goto error_decrypt;
		}
	}

	swiotlb_init_pool_from_vaddr(mem, vstart, nslabs, nareas);
	add_mem_pool(&io_tlb_default_mem, mem);

	swiotlb_print_info();
	return 0;

error_decrypt:
	swiotlb_late_free_slots(mem, slot_order);
error_slots:
	swiotlb_late_free_areas(mem, area_order);
error_area:
	if (!leak_pages)
		free_pages(vstart, order);
	return rc;
#else
	while ((SLABS_PER_PAGE << order) > IO_TLB_MIN_SLABS) {
		vstart = (unsigned char *)__get_free_pages(
			gfp_mask | __GFP_NOWARN, order);
		if (vstart)
			break;
		order--;
		nslabs = SLABS_PER_PAGE << order;
		retried = true;
	}

	if (!vstart)
		return -ENOMEM;

	if (remap)
		rc = remap(vstart, nslabs);
	if (rc) {
		free_pages((unsigned long)vstart, order);

		nslabs = ALIGN(nslabs >> 1, IO_TLB_SEGSIZE);
		if (nslabs < IO_TLB_MIN_SLABS)
			return rc;
		retried = true;
		goto retry;
	}

	if (retried) {
		pr_warn("only able to allocate %ld MB\n",
			(PAGE_SIZE << order) >> 20);
	}

	rc = -ENOMEM;
	nareas = limit_nareas(default_nareas, nslabs);
	area_order = get_order(array_size(sizeof(*mem->areas), nareas));
	mem->areas = (struct io_tlb_area *)
		__get_free_pages(GFP_KERNEL | __GFP_ZERO, area_order);
	if (!mem->areas)
		goto error_area;

	slot_order = get_order(array_size(sizeof(*mem->slots), nslabs));
	mem->slots = (void *)__get_free_pages(GFP_KERNEL | __GFP_ZERO,
					      slot_order);
	if (!mem->slots)
		goto error_slots;

	if (io_tlb_default_mem.cc_shared) {
		rc = set_memory_decrypted((unsigned long)vstart,
					  (nslabs << IO_TLB_SHIFT) >> PAGE_SHIFT);
		if (rc) {
			leak_pages = true;
			goto error_decrypt;
		}
	}

	swiotlb_init_io_tlb_pool(mem, virt_to_phys(vstart), vstart, nslabs, true,
				 nareas);
	add_mem_pool(&io_tlb_default_mem, mem);

	swiotlb_print_info();
	return 0;

error_decrypt:
	free_pages((unsigned long)mem->slots, slot_order);
error_slots:
	free_pages((unsigned long)mem->areas, area_order);
error_area:
	if (!leak_pages)
		free_pages((unsigned long)vstart, order);
	return rc;
#endif
}

void __init swiotlb_exit(void)
{
	struct io_tlb_pool *mem = &io_tlb_default_mem.defpool;
	bool leak_pages = false;
	unsigned long tbl_vaddr;
	size_t tbl_size, slots_size;
#ifndef __SAFE_C__
	unsigned int area_order;
#endif

	if (swiotlb_force_bounce)
		return;

	if (!mem->nslabs)
		return;

	pr_info("tearing down default memory pool\n");
#ifdef CONFIG_SWIOTLB_DYNAMIC
	io_tlb_default_mem.can_grow = false;
	cancel_work_sync(&io_tlb_default_mem.dyn_alloc);
	spin_lock(&io_tlb_default_mem.lock);
	list_del_rcu(&mem->node);
	io_tlb_default_mem.nslabs -= mem->nslabs;
	spin_unlock(&io_tlb_default_mem.lock);
	synchronize_rcu();
#else
	io_tlb_default_mem.nslabs = 0;
#endif
#ifdef __SAFE_C__
	tbl_vaddr = swiotlb_phys_to_virt_ul(mem->start);
#else
	tbl_vaddr = (unsigned long)phys_to_virt(mem->start);
#endif
	tbl_size = PAGE_ALIGN(mem->end - mem->start);
	slots_size = PAGE_ALIGN(array_size(sizeof(*mem->slots), mem->nslabs));

	if (io_tlb_default_mem.cc_shared) {
		if (set_memory_encrypted(tbl_vaddr, tbl_size >> PAGE_SHIFT))
			leak_pages = true;
	}

#ifdef __SAFE_C__
	swiotlb_exit_free_pool(mem, tbl_vaddr, tbl_size, slots_size, leak_pages);
#else
	if (mem->late_alloc) {
		area_order = get_order(array_size(sizeof(*mem->areas),
			mem->nareas));
		free_pages((unsigned long)mem->areas, area_order);
		if (!leak_pages)
			free_pages(tbl_vaddr, get_order(tbl_size));
		free_pages((unsigned long)mem->slots, get_order(slots_size));
	} else {
		if (mem->areas)
			memblock_free(mem->areas,
				array_size(sizeof(*mem->areas), mem->nareas));
		if (!leak_pages)
			memblock_phys_free(mem->start, tbl_size);
		if (mem->slots)
			memblock_free(mem->slots, slots_size);
	}

	memset(mem, 0, sizeof(*mem));
#endif
}

#ifdef CONFIG_SWIOTLB_DYNAMIC

/**
 * alloc_dma_pages() - allocate pages to be used for DMA
 * @gfp:	GFP flags for the allocation.
 * @bytes:	Size of the buffer.
 * @phys_limit:	Maximum allowed physical address of the buffer.
 * @attrs:	DMA attributes for the allocation.
 *
 * Allocate pages from the buddy allocator. If successful, make the allocated
 * pages decrypted that they can be used for DMA.
 *
 * Return: Decrypted pages, %NULL on allocation failure, or ERR_PTR(-EAGAIN)
 * if the allocated physical address was above @phys_limit.
 */
static struct page *alloc_dma_pages(gfp_t gfp, size_t bytes,
		u64 phys_limit, unsigned long attrs)
{
	unsigned int order = get_order(bytes);
	bool cc_shared = attrs & __DMA_ATTR_ALLOC_CC_SHARED;
	struct page *page;
	phys_addr_t paddr;
	void *vaddr;

	page = alloc_pages(gfp, order);
	if (!page)
		return NULL;

	paddr = page_to_phys(page);
	if (paddr + bytes - 1 > phys_limit) {
		__free_pages(page, order);
		return ERR_PTR(-EAGAIN);
	}

	vaddr = phys_to_virt(paddr);
	if (cc_shared && set_memory_decrypted((unsigned long)vaddr, PFN_UP(bytes)))
		goto error;
	return page;

error:
	/* Intentional leak if pages cannot be encrypted again. */
	if (cc_shared && !set_memory_encrypted((unsigned long)vaddr, PFN_UP(bytes)))
		__free_pages(page, order);
	return NULL;
}

/**
 * swiotlb_alloc_tlb() - allocate a dynamic IO TLB buffer
 * @dev:	Device for which a memory pool is allocated.
 * @mem:	SWIOTLB allocator for the pool.
 * @bytes:	Size of the buffer.
 * @phys_limit:	Maximum allowed physical address of the buffer.
 * @gfp:	GFP flags for the allocation.
 * @vaddr:	Receives the virtual address for the allocated buffer.
 *
 * Return: Allocated pages, or %NULL on allocation failure.
 */
static struct page *swiotlb_alloc_tlb(struct device *dev,
		struct io_tlb_mem *mem, size_t bytes,
		u64 phys_limit, gfp_t gfp, void **vaddr)
{
	struct page *page;
	unsigned long attrs = mem->cc_shared ? __DMA_ATTR_ALLOC_CC_SHARED : 0;

	*vaddr = NULL;
	/*
	 * Allocate from the atomic pools if memory is encrypted and
	 * the allocation is atomic, because decrypting may block.
	 */
	if (!gfpflags_allow_blocking(gfp) && dev && mem->cc_shared) {

		if (!IS_ENABLED(CONFIG_DMA_COHERENT_POOL))
			return NULL;

		return dma_alloc_from_pool(dev, bytes, vaddr, gfp,
					   attrs, dma_coherent_ok);
	}

	gfp &= ~GFP_ZONEMASK;
	if (phys_limit <= zone_dma_limit)
		gfp |= __GFP_DMA;
	else if (phys_limit <= DMA_BIT_MASK(32))
		gfp |= __GFP_DMA32;

	while (IS_ERR(page = alloc_dma_pages(gfp, bytes, phys_limit, attrs))) {
		if (IS_ENABLED(CONFIG_ZONE_DMA32) &&
		    phys_limit < DMA_BIT_MASK(64) &&
		    !(gfp & (__GFP_DMA32 | __GFP_DMA)))
			gfp |= __GFP_DMA32;
		else if (IS_ENABLED(CONFIG_ZONE_DMA) &&
			 !(gfp & __GFP_DMA))
			gfp = (gfp & ~__GFP_DMA32) | __GFP_DMA;
		else
			return NULL;
	}

	if (page)
		*vaddr = phys_to_virt(page_to_phys(page));
	return page;
}

/**
 * swiotlb_free_tlb() - free a dynamically allocated IO TLB buffer
 * @vaddr:	Virtual address of the buffer.
 * @bytes:	Size of the buffer.
 * @cc_shared: true if @vaddr was allocated decrypted and must be
 *	re-encrypted before being freed
 */
static void swiotlb_free_tlb(void *vaddr, size_t bytes, bool cc_shared)
{
	if (IS_ENABLED(CONFIG_DMA_COHERENT_POOL) &&
	    dma_free_from_pool(NULL, vaddr, bytes))
		return;

	/* Intentional leak if pages cannot be encrypted again. */
	if (!cc_shared ||
	    !set_memory_encrypted((unsigned long)vaddr, PFN_UP(bytes)))
		__free_pages(virt_to_page(vaddr), get_order(bytes));
}

/**
 * swiotlb_alloc_pool() - allocate a new IO TLB memory pool
 * @dev:	Device for which a memory pool is allocated.
 * @mem:	SWIOTLB allocator for the pool.
 * @minslabs:	Minimum number of slabs.
 * @nslabs:	Desired (maximum) number of slabs.
 * @nareas:	Number of areas.
 * @phys_limit:	Maximum DMA buffer physical address.
 * @gfp:	GFP flags for the allocations.
 *
 * Allocate and initialize a new IO TLB memory pool. The actual number of
 * slabs may be reduced if allocation of @nslabs fails. If even
 * @minslabs cannot be allocated, this function fails.
 *
 * Return: New memory pool, or %NULL on allocation failure.
 */
static struct io_tlb_pool *swiotlb_alloc_pool(struct device *dev,
		struct io_tlb_mem *mem, unsigned long minslabs,
		unsigned long nslabs, unsigned int nareas, u64 phys_limit,
		gfp_t gfp)
{
	struct io_tlb_pool *pool;
	unsigned int slot_order;
	void *tlb_vaddr;
	struct page *tlb;
	size_t pool_size;
	size_t tlb_size;

	if (nslabs > SLABS_PER_PAGE << MAX_PAGE_ORDER) {
		nslabs = SLABS_PER_PAGE << MAX_PAGE_ORDER;
		nareas = limit_nareas(nareas, nslabs);
	}

	pool_size = sizeof(*pool) + array_size(sizeof(*pool->areas), nareas);
	pool = kzalloc(pool_size, gfp);
	if (!pool)
		goto error;
	pool->areas = (void *)pool + sizeof(*pool);
	pool->cc_shared = mem->cc_shared;

	tlb_size = nslabs << IO_TLB_SHIFT;
	while (!(tlb = swiotlb_alloc_tlb(dev, mem, tlb_size,
					 phys_limit, gfp, &tlb_vaddr))) {
		if (nslabs <= minslabs)
			goto error_tlb;
		nslabs = ALIGN(nslabs >> 1, IO_TLB_SEGSIZE);
		nareas = limit_nareas(nareas, nslabs);
		tlb_size = nslabs << IO_TLB_SHIFT;
	}

	slot_order = get_order(array_size(sizeof(*pool->slots), nslabs));
	pool->slots = (struct io_tlb_slot *)
		__get_free_pages(gfp, slot_order);
	if (!pool->slots)
		goto error_slots;

	swiotlb_init_io_tlb_pool(pool, page_to_phys(tlb), tlb_vaddr, nslabs,
				 true, nareas);
	return pool;

error_slots:
	swiotlb_free_tlb(tlb_vaddr, tlb_size, mem->cc_shared);
error_tlb:
	kfree(pool);
error:
	return NULL;
}

/**
 * swiotlb_dyn_alloc() - dynamic memory pool allocation worker
 * @work:	Pointer to dyn_alloc in struct io_tlb_mem.
 */
static void swiotlb_dyn_alloc(struct work_struct *work)
{
	struct io_tlb_mem *mem =
		container_of(work, struct io_tlb_mem, dyn_alloc);
	struct io_tlb_pool *pool;

	pool = swiotlb_alloc_pool(NULL, mem, IO_TLB_MIN_SLABS, default_nslabs,
				  default_nareas, mem->phys_limit, GFP_KERNEL);
	if (!pool) {
		pr_warn_ratelimited("Failed to allocate new pool");
		return;
	}

	add_mem_pool(mem, pool);
}

static void swiotlb_dyn_free_work(struct work_struct *work)
{
	struct io_tlb_pool *pool =
		container_of(to_rcu_work(work), struct io_tlb_pool, dyn_free);
	size_t slots_size = array_size(sizeof(*pool->slots), pool->nslabs);
	size_t tlb_size = pool->end - pool->start;

	free_pages((unsigned long)pool->slots, get_order(slots_size));
	swiotlb_free_tlb(pool->vaddr, tlb_size, pool->cc_shared);
	kfree(pool);
}

static void swiotlb_schedule_dyn_free(struct io_tlb_pool *pool)
{
	INIT_RCU_WORK(&pool->dyn_free, swiotlb_dyn_free_work);
	queue_rcu_work(__ksc_wq_nonnull(system_wq), &pool->dyn_free);
}

/**
 * __swiotlb_find_pool() - find the IO TLB pool for a physical address
 * @dev:        Device which has mapped the DMA buffer.
 * @paddr:      Physical address within the DMA buffer.
 *
 * Find the IO TLB memory pool descriptor which contains the given physical
 * address, if any. This function is for use only when the dev is known to
 * be using swiotlb. Use swiotlb_find_pool() for the more general case
 * when this condition is not met.
 *
 * Return: Memory pool which contains @paddr, or %NULL if none.
 */
struct io_tlb_pool *__swiotlb_find_pool(struct device *dev, phys_addr_t paddr)
{
	struct io_tlb_mem *mem = dev->dma_io_tlb_mem;
	struct io_tlb_pool *pool;

	rcu_read_lock();
	list_for_each_entry_rcu(pool, &mem->pools, node) {
		if (paddr >= pool->start && paddr < pool->end)
			goto out;
	}

	list_for_each_entry_rcu(pool, &dev->dma_io_tlb_pools, node) {
		if (paddr >= pool->start && paddr < pool->end)
			goto out;
	}
	pool = NULL;
out:
	rcu_read_unlock();
	return pool;
}

/**
 * swiotlb_del_pool() - remove an IO TLB pool from a device
 * @dev:	Owning device.
 * @pool:	Memory pool to be removed.
 */
static void swiotlb_del_pool(struct device *dev, struct io_tlb_pool *pool)
{
	unsigned long flags;

	spin_lock_irqsave(&dev->dma_io_tlb_lock, flags);
	list_del_rcu(&pool->node);
	spin_unlock_irqrestore(&dev->dma_io_tlb_lock, flags);

	swiotlb_schedule_dyn_free(pool);
}

#endif	/* CONFIG_SWIOTLB_DYNAMIC */

#ifdef __SAFE_C__
__unsafe static __always_inline void
swiotlb_set_dev_mem(struct device *dev, struct io_tlb_mem *_Unchecked mem)
{
	dev->dma_io_tlb_mem = mem;
}
#endif

/**
 * swiotlb_dev_init() - initialize swiotlb fields in &struct device
 * @dev:	Device to be initialized.
 */
void swiotlb_dev_init(struct device *dev)
{
#ifdef __SAFE_C__
	swiotlb_set_dev_mem(dev, &io_tlb_default_mem);
#else
	dev->dma_io_tlb_mem = &io_tlb_default_mem;
#endif
#ifdef CONFIG_SWIOTLB_DYNAMIC
	INIT_LIST_HEAD(&dev->dma_io_tlb_pools);
	spin_lock_init(&dev->dma_io_tlb_lock);
	dev->dma_uses_io_tlb = false;
#endif
}

/**
 * swiotlb_align_offset() - Get required offset into an IO TLB allocation.
 * @dev:         Owning device.
 * @align_mask:  Allocation alignment mask.
 * @addr:        DMA address.
 *
 * Return the minimum offset from the start of an IO TLB allocation which is
 * required for a given buffer address and allocation alignment to keep the
 * device happy.
 *
 * First, the address bits covered by min_align_mask must be identical in the
 * original address and the bounce buffer address. High bits are preserved by
 * choosing a suitable IO TLB slot, but bits below IO_TLB_SHIFT require extra
 * padding bytes before the bounce buffer.
 *
 * Second, @align_mask specifies which bits of the first allocated slot must
 * be zero. This may require allocating additional padding slots, and then the
 * offset (in bytes) from the first such padding slot is returned.
 */
static unsigned int swiotlb_align_offset(struct device *dev,
					 unsigned int align_mask, u64 addr)
{
	return addr & dma_get_min_align_mask(dev) &
		(align_mask | (IO_TLB_SIZE - 1));
}

#ifdef __SAFE_C__
static __always_inline bool
swiotlb_slot_get_bounce_info(const struct io_tlb_pool *mem, int index,
			     phys_addr_t *orig_addr, size_t *alloc_size)
{
	__unsafe {
		const struct io_tlb_slot *slots = mem->slots;

		if (!slots || !mem->vaddr)
			return false;

		*orig_addr = slots[index].orig_addr;
		*alloc_size = slots[index].alloc_size;
	}
	return true;
}

__unsafe static __always_inline unsigned char *__bidi_indexable
swiotlb_bounce_vaddr(struct io_tlb_pool *mem, phys_addr_t tlb_addr)
{
	return __unsafe_forge_bidi_indexable(
		unsigned char *,
		(unsigned char *)mem->vaddr + (tlb_addr - mem->start),
		mem->end - tlb_addr);
}

__unsafe static __always_inline bool swiotlb_phys_highmem(phys_addr_t orig_addr)
{
	return PhysHighMem(orig_addr);
}

__unsafe static __always_inline struct page *_Static
swiotlb_pfn_to_page(unsigned long pfn)
{
	return pfn_to_page(pfn);
}

__unsafe static __always_inline void
swiotlb_bounce_copy_phys(bool to_device, unsigned char *__bidi_indexable vaddr,
			 phys_addr_t orig_addr, size_t size)
{
	void *__bidi_indexable kv =
		__unsafe_forge_bidi_indexable(void *, phys_to_virt(orig_addr),
					      size);

	if (to_device)
		memcpy(__unsafe_forge_bidi_indexable(void *, vaddr, size), kv,
		       size);
	else
		memcpy(kv, __unsafe_forge_bidi_indexable(const void *, vaddr,
							 size),
		       size);
}
#endif

/*
 * Bounce: copy the swiotlb buffer from or back to the original dma location
 */
static void swiotlb_bounce(struct device *dev, phys_addr_t tlb_addr, size_t size,
			   enum dma_data_direction dir, struct io_tlb_pool *mem)
{
	int index = (tlb_addr - mem->start) >> IO_TLB_SHIFT;
	phys_addr_t orig_addr;
	size_t alloc_size;
#ifdef __SAFE_C__
	unsigned char *__bidi_indexable vaddr;
#else
	struct io_tlb_slot *slots = mem->slots;
	unsigned char *vaddr;
#endif
	int tlb_offset;

#ifdef __SAFE_C__
	if (!swiotlb_slot_get_bounce_info(mem, index, &orig_addr, &alloc_size))
		return;
	vaddr = swiotlb_bounce_vaddr(mem, tlb_addr);
#else
	if (!slots || !mem->vaddr)
		return;

	orig_addr = slots[index].orig_addr;
	alloc_size = slots[index].alloc_size;
	vaddr = mem->vaddr + tlb_addr - mem->start;
#endif

	if (orig_addr == INVALID_PHYS_ADDR)
		return;

	if (dir == DMA_FROM_DEVICE && !dev_is_dma_coherent(dev))
		arch_sync_dma_flush();

	/*
	 * It's valid for tlb_offset to be negative. This can happen when the
	 * "offset" returned by swiotlb_align_offset() is non-zero, and the
	 * tlb_addr is pointing within the first "offset" bytes of the second
	 * or subsequent slots of the allocated swiotlb area. While it's not
	 * valid for tlb_addr to be pointing within the first "offset" bytes
	 * of the first slot, there's no way to check for such an error since
	 * this function can't distinguish the first slot from the second and
	 * subsequent slots.
	 */
	tlb_offset = (tlb_addr & (IO_TLB_SIZE - 1)) -
		     swiotlb_align_offset(dev, 0, orig_addr);

	orig_addr += tlb_offset;
	alloc_size -= tlb_offset;

	if (size > alloc_size) {
		dev_WARN_ONCE(dev, 1,
			"Buffer overflow detected. Allocation size: %zu. Mapping size: %zu.\n",
			alloc_size, size);
		size = alloc_size;
	}

#ifdef __SAFE_C__
	if (swiotlb_phys_highmem(orig_addr)) {
#else
	if (PhysHighMem(orig_addr)) {
#endif
		unsigned long pfn = PFN_DOWN(orig_addr);
		unsigned int offset = orig_addr & ~PAGE_MASK;
		struct page *page;
		unsigned int sz = 0;
		unsigned long flags;

		while (size) {
			sz = min_t(size_t, PAGE_SIZE - offset, size);

			local_irq_save(flags);
#ifdef __SAFE_C__
			page = swiotlb_pfn_to_page(pfn);
#else
			page = pfn_to_page(pfn);
#endif
			if (dir == DMA_TO_DEVICE) {
				/*
				 * Ideally, kmsan_check_highmem_page()
				 * could be used here to detect infoleaks,
				 * but callers may map uninitialized buffers
				 * that will be written by the device,
				 * causing false positives.
				 */
				memcpy_from_page(vaddr, page, offset, sz);
			} else {
				kmsan_unpoison_memory(vaddr, sz);
				memcpy_to_page(page, offset, vaddr, sz);
			}
			local_irq_restore(flags);

			size -= sz;
			pfn++;
			vaddr += sz;
			offset = 0;
		}
	} else if (dir == DMA_TO_DEVICE) {
		/*
		 * Ideally, kmsan_check_memory() could be used here to detect
		 * infoleaks (uninitialized data being sent to device), but
		 * callers may map uninitialized buffers that will be written
		 * by the device, causing false positives.
		 */
#ifdef __SAFE_C__
		swiotlb_bounce_copy_phys(true, vaddr, orig_addr, size);
#else
		memcpy(vaddr, phys_to_virt(orig_addr), size);
#endif
	} else {
		kmsan_unpoison_memory(vaddr, size);
#ifdef __SAFE_C__
		swiotlb_bounce_copy_phys(false, vaddr, orig_addr, size);
#else
		memcpy(phys_to_virt(orig_addr), vaddr, size);
#endif
	}
}

static inline phys_addr_t slot_addr(phys_addr_t start, phys_addr_t idx)
{
	return start + (idx << IO_TLB_SHIFT);
}

/*
 * Carefully handle integer overflow which can occur when boundary_mask == ~0UL.
 */
static inline unsigned long get_max_slots(unsigned long boundary_mask)
{
	return (boundary_mask >> IO_TLB_SHIFT) + 1;
}

static unsigned int wrap_area_index(const struct io_tlb_pool *mem,
				      unsigned int index)
{
	if (index >= mem->area_nslabs)
		return 0;
	return index;
}

#ifdef CONFIG_SWIOTLB_DYNAMIC
#ifdef CONFIG_DEBUG_FS
static void inc_transient_used(struct io_tlb_mem *mem, unsigned int nslots)
{
	atomic_long_add(nslots, &mem->transient_nslabs);
}

static void dec_transient_used(struct io_tlb_mem *mem, unsigned int nslots)
{
	atomic_long_sub(nslots, &mem->transient_nslabs);
}

#else /* !CONFIG_DEBUG_FS */
static void inc_transient_used(struct io_tlb_mem *mem, unsigned int nslots)
{
}
static void dec_transient_used(struct io_tlb_mem *mem, unsigned int nslots)
{
}
#endif /* CONFIG_DEBUG_FS */
#endif /* CONFIG_SWIOTLB_DYNAMIC */

/**
 * swiotlb_search_pool_area() - search one memory area in one pool
 * @dev:	Device which maps the buffer.
 * @pool:	Memory pool to be searched.
 * @area_index:	Index of the IO TLB memory area to be searched.
 * @orig_addr:	Original (non-bounced) IO buffer address.
 * @tbl_dma_addr: DMA address of the bounce buffer.
 * @alloc_size: Total requested size of the bounce buffer,
 *		including initial alignment padding.
 * @alloc_align_mask:	Required alignment of the allocated buffer.
 *
 * Find a suitable sequence of IO TLB entries for the request and allocate
 * a buffer from the given IO TLB memory area.
 * This function takes care of locking.
 *
 * Return: Index of the first allocated slot, or -1 on error.
 */
#ifdef __SAFE_C__
__unsafe static int swiotlb_search_claim_area_locked(struct io_tlb_pool *pool,
		int area_index, unsigned int nslots, phys_addr_t orig_addr,
		dma_addr_t tbl_dma_addr, size_t alloc_size,
		unsigned int alloc_align_mask, unsigned int iotlb_align_mask,
		unsigned int stride, unsigned long max_slots,
		unsigned int offset)
{
	struct io_tlb_area *areas = pool->areas;
	struct io_tlb_slot *slots = pool->slots;
	struct io_tlb_area *area;
	unsigned int index, slots_checked, count = 0, i;
	unsigned long flags;
	unsigned int slot_base;
	unsigned int slot_index;

	if (!areas || !slots)
		return -1;
	area = &areas[area_index];

	spin_lock_irqsave(&area->lock, flags);
	if (unlikely(nslots > pool->area_nslabs - area->used))
		goto not_found;

	slot_base = area_index * pool->area_nslabs;
	index = area->index;

	for (slots_checked = 0; slots_checked < pool->area_nslabs; ) {
		phys_addr_t tlb_addr;

		slot_index = slot_base + index;
		tlb_addr = slot_addr(tbl_dma_addr, slot_index);

		if ((tlb_addr & alloc_align_mask) ||
		    (orig_addr && (tlb_addr & iotlb_align_mask) !=
				  (orig_addr & iotlb_align_mask))) {
			index = wrap_area_index(pool, index + 1);
			slots_checked++;
			continue;
		}

		if (!iommu_is_span_boundary(slot_index, nslots,
					    nr_slots(tbl_dma_addr),
					    max_slots)) {
			if (slots[slot_index].list >= nslots)
				goto found;
		}
		index = wrap_area_index(pool, index + stride);
		slots_checked += stride;
	}

not_found:
	spin_unlock_irqrestore(&area->lock, flags);
	return -1;

found:
	for (i = slot_index; i < slot_index + nslots; i++) {
		slots[i].list = 0;
		slots[i].alloc_size = alloc_size - (offset +
				((i - slot_index) << IO_TLB_SHIFT));
	}
	for (i = slot_index - 1;
	     io_tlb_offset(i) != IO_TLB_SEGSIZE - 1 &&
	     slots[i].list; i--)
		slots[i].list = ++count;

	area->index = wrap_area_index(pool, index + nslots);
	area->used += nslots;
	spin_unlock_irqrestore(&area->lock, flags);
	return slot_index;
}
#endif

static int swiotlb_search_pool_area(struct device *dev, struct io_tlb_pool *pool,
		int area_index, phys_addr_t orig_addr, dma_addr_t tbl_dma_addr,
		size_t alloc_size, unsigned int alloc_align_mask)
{
#ifdef __SAFE_C__
	unsigned long boundary_mask = dma_get_seg_boundary(dev);
	unsigned long max_slots = get_max_slots(boundary_mask);
	unsigned int iotlb_align_mask = dma_get_min_align_mask(dev);
	unsigned int nslots = nr_slots(alloc_size), stride;
	unsigned int offset = swiotlb_align_offset(dev, 0, orig_addr);
	int slot_index;
	struct io_tlb_mem *__safec_nullable mem;

	swiotlb_bug_on(!nslots);
	swiotlb_bug_on(area_index >= pool->nareas);

	tbl_dma_addr &= boundary_mask;

	if (!alloc_align_mask && !iotlb_align_mask && alloc_size >= PAGE_SIZE)
		alloc_align_mask = PAGE_SIZE - 1;

	alloc_align_mask |= (IO_TLB_SIZE - 1);
	iotlb_align_mask &= ~alloc_align_mask;

	stride = get_max_slots(max(alloc_align_mask, iotlb_align_mask));

	slot_index = swiotlb_search_claim_area_locked(pool, area_index, nslots,
			orig_addr, tbl_dma_addr, alloc_size,
			alloc_align_mask, iotlb_align_mask, stride, max_slots,
			offset);
	if (slot_index < 0)
		return -1;

	mem = __ksc_dev_io_tlb_mem(dev);
	if (mem)
		inc_used_and_hiwater(mem, nslots);
	return slot_index;
#else
	struct io_tlb_area *areas = pool->areas;
	struct io_tlb_slot *slots = pool->slots;
	struct io_tlb_area *area;
	unsigned long boundary_mask = dma_get_seg_boundary(dev);
	unsigned long max_slots = get_max_slots(boundary_mask);
	unsigned int iotlb_align_mask = dma_get_min_align_mask(dev);
	unsigned int nslots = nr_slots(alloc_size), stride;
	unsigned int offset = swiotlb_align_offset(dev, 0, orig_addr);
	unsigned int index, slots_checked, count = 0, i;
	unsigned long flags;
	unsigned int slot_base;
	unsigned int slot_index;

	BUG_ON(!nslots);
	BUG_ON(area_index >= pool->nareas);

	if (!areas || !slots)
		return -1;
	area = &areas[area_index];

	tbl_dma_addr &= boundary_mask;

	/*
	 * Historically, swiotlb allocations >= PAGE_SIZE were guaranteed to be
	 * page-aligned in the absence of any other alignment requirements.
	 * 'alloc_align_mask' was later introduced to specify the alignment
	 * explicitly, however this is passed as zero for streaming mappings
	 * and so we preserve the old behaviour there in case any drivers are
	 * relying on it.
	 */
	if (!alloc_align_mask && !iotlb_align_mask && alloc_size >= PAGE_SIZE)
		alloc_align_mask = PAGE_SIZE - 1;

	/*
	 * Ensure that the allocation is at least slot-aligned and update
	 * 'iotlb_align_mask' to ignore bits that will be preserved when
	 * offsetting into the allocation.
	 */
	alloc_align_mask |= (IO_TLB_SIZE - 1);
	iotlb_align_mask &= ~alloc_align_mask;

	/*
	 * For mappings with an alignment requirement don't bother looping to
	 * unaligned slots once we found an aligned one.
	 */
	stride = get_max_slots(max(alloc_align_mask, iotlb_align_mask));

	spin_lock_irqsave(&area->lock, flags);
	if (unlikely(nslots > pool->area_nslabs - area->used))
		goto not_found;

	slot_base = area_index * pool->area_nslabs;
	index = area->index;

	for (slots_checked = 0; slots_checked < pool->area_nslabs; ) {
		phys_addr_t tlb_addr;

		slot_index = slot_base + index;
		tlb_addr = slot_addr(tbl_dma_addr, slot_index);

		if ((tlb_addr & alloc_align_mask) ||
		    (orig_addr && (tlb_addr & iotlb_align_mask) !=
				  (orig_addr & iotlb_align_mask))) {
			index = wrap_area_index(pool, index + 1);
			slots_checked++;
			continue;
		}

		if (!iommu_is_span_boundary(slot_index, nslots,
					    nr_slots(tbl_dma_addr),
					    max_slots)) {
			if (slots[slot_index].list >= nslots)
				goto found;
		}
		index = wrap_area_index(pool, index + stride);
		slots_checked += stride;
	}

not_found:
	spin_unlock_irqrestore(&area->lock, flags);
	return -1;

found:
	/*
	 * If we find a slot that indicates we have 'nslots' number of
	 * contiguous buffers, we allocate the buffers from that slot onwards
	 * and set the list of free entries to '0' indicating unavailable.
	 */
	for (i = slot_index; i < slot_index + nslots; i++) {
		slots[i].list = 0;
		slots[i].alloc_size = alloc_size - (offset +
				((i - slot_index) << IO_TLB_SHIFT));
	}
	for (i = slot_index - 1;
	     io_tlb_offset(i) != IO_TLB_SEGSIZE - 1 &&
	     slots[i].list; i--)
		slots[i].list = ++count;

	/*
	 * Update the indices to avoid searching in the next round.
	 */
	area->index = wrap_area_index(pool, index + nslots);
	area->used += nslots;
	spin_unlock_irqrestore(&area->lock, flags);

	inc_used_and_hiwater(dev->dma_io_tlb_mem, nslots);
	return slot_index;
#endif
}

#ifdef CONFIG_SWIOTLB_DYNAMIC

/**
 * swiotlb_search_area() - search one memory area in all pools
 * @dev:	Device which maps the buffer.
 * @start_cpu:	Start CPU number.
 * @cpu_offset:	Offset from @start_cpu.
 * @orig_addr:	Original (non-bounced) IO buffer address.
 * @alloc_size: Total requested size of the bounce buffer,
 *		including initial alignment padding.
 * @alloc_align_mask:	Required alignment of the allocated buffer.
 * @retpool:	Used memory pool, updated on return.
 *
 * Search one memory area in all pools for a sequence of slots that match the
 * allocation constraints.
 *
 * Return: Index of the first allocated slot, or -1 on error.
 */
struct swiotlb_slot_pool {
	struct io_tlb_pool *_Unchecked __safec_nullable pool;
};

static int swiotlb_search_area(struct device *dev, int start_cpu,
		int cpu_offset, phys_addr_t orig_addr, size_t alloc_size,
		unsigned int alloc_align_mask, struct swiotlb_slot_pool *retpool)
{
	struct io_tlb_mem *mem = dev->dma_io_tlb_mem;
	struct io_tlb_pool *pool;
	dma_addr_t tbl_dma_addr;
	int area_index;
	int index = -1;

	rcu_read_lock();
	list_for_each_entry_rcu(pool, &mem->pools, node) {
		if (cpu_offset >= pool->nareas)
			continue;
		area_index = (start_cpu + cpu_offset) & (pool->nareas - 1);

		if (mem->cc_shared)
			tbl_dma_addr = phys_to_dma_unencrypted(dev, pool->start);
		else
			tbl_dma_addr = phys_to_dma_encrypted(dev, pool->start);

		index = swiotlb_search_pool_area(dev, pool, area_index,
						 orig_addr, tbl_dma_addr,
						 alloc_size, alloc_align_mask);
		if (index >= 0) {
			__unsafe { retpool->pool = pool; }
			break;
		}
	}
	rcu_read_unlock();
	return index;
}

/**
 * swiotlb_find_slots() - search for slots in the whole swiotlb
 * @dev:	Device which maps the buffer.
 * @orig_addr:	Original (non-bounced) IO buffer address.
 * @alloc_size: Total requested size of the bounce buffer,
 *		including initial alignment padding.
 * @alloc_align_mask:	Required alignment of the allocated buffer.
 * @retpool:	Used memory pool, updated on return.
 *
 * Search through the whole software IO TLB to find a sequence of slots that
 * match the allocation constraints.
 *
 * Return: Index of the first allocated slot, or -1 on error.
 */
static int swiotlb_find_slots(struct device *dev, phys_addr_t orig_addr,
		size_t alloc_size, unsigned int alloc_align_mask,
		struct swiotlb_slot_pool *retpool)
{
	struct io_tlb_mem *mem = dev->dma_io_tlb_mem;
	struct io_tlb_pool *pool;
	dma_addr_t tbl_dma_addr;
	unsigned long nslabs;
	unsigned long flags;
	u64 phys_limit;
	int cpu, i;
	int index;

	if (alloc_size > IO_TLB_SEGSIZE * IO_TLB_SIZE)
		return -1;

	cpu = raw_smp_processor_id();
	for (i = 0; i < default_nareas; ++i) {
		index = swiotlb_search_area(dev, cpu, i, orig_addr, alloc_size,
					    alloc_align_mask, retpool);
		if (index >= 0)
			return index;
	}

	if (!mem->can_grow)
		return -1;

	schedule_work(&mem->dyn_alloc);

	nslabs = nr_slots(alloc_size);
	phys_limit = min_not_zero(*dev->dma_mask, dev->bus_dma_limit);
	pool = swiotlb_alloc_pool(dev, mem, nslabs, nslabs, 1, phys_limit,
				  GFP_NOWAIT);
	if (!pool)
		return -1;

	if (mem->cc_shared)
		tbl_dma_addr = phys_to_dma_unencrypted(dev, pool->start);
	else
		tbl_dma_addr = phys_to_dma_encrypted(dev, pool->start);

	index = swiotlb_search_pool_area(dev, pool, 0, orig_addr, tbl_dma_addr,
					 alloc_size, alloc_align_mask);
	if (index < 0) {
		swiotlb_schedule_dyn_free(pool);
		return -1;
	}

	pool->transient = true;
	spin_lock_irqsave(&dev->dma_io_tlb_lock, flags);
	list_add_rcu(&pool->node, &dev->dma_io_tlb_pools);
	spin_unlock_irqrestore(&dev->dma_io_tlb_lock, flags);
	inc_transient_used(mem, pool->nslabs);

	WRITE_ONCE(dev->dma_uses_io_tlb, true);

	/*
	 * The general barrier orders reads and writes against a presumed store
	 * of the SWIOTLB buffer address by a device driver (to a driver private
	 * data structure). It serves two purposes.
	 *
	 * First, the store to dev->dma_uses_io_tlb must be ordered before the
	 * presumed store. This guarantees that the returned buffer address
	 * cannot be passed to another CPU before updating dev->dma_uses_io_tlb.
	 *
	 * Second, the load from mem->pools must be ordered before the same
	 * presumed store. This guarantees that the returned buffer address
	 * cannot be observed by another CPU before an update of the RCU list
	 * that was made by swiotlb_dyn_alloc() on a third CPU (cf. multicopy
	 * atomicity).
	 *
	 * See also the comment in swiotlb_find_pool().
	 */
	smp_mb();

	__unsafe { retpool->pool = pool; }
	return index;
}

#else  /* !CONFIG_SWIOTLB_DYNAMIC */

struct swiotlb_slot_pool {
	struct io_tlb_pool *_Unchecked __safec_nullable pool;
};

#ifdef __SAFE_C__
static __always_inline void
swiotlb_slot_pool_set(struct swiotlb_slot_pool *sp, struct io_tlb_pool *pool)
{
	sp->pool = pool;
}

static __always_inline struct io_tlb_pool *__safec_nullable
swiotlb_slot_pool_get(struct swiotlb_slot_pool *sp)
{
	__unsafe { return sp->pool; }
}

__unsafe static __always_inline void
swiotlb_warn_full(struct device *dev, size_t size, unsigned long total_slots,
		  unsigned long used_slots)
{
	dev_warn_ratelimited(dev,
		"swiotlb buffer is full (sz: %zd bytes), total %lu (slots), used %lu (slots)\n",
		size, total_slots, used_slots);
}
#endif

static int swiotlb_find_slots(struct device *dev, phys_addr_t orig_addr,
		size_t alloc_size, unsigned int alloc_align_mask,
		struct swiotlb_slot_pool *retpool)
{
#ifdef __SAFE_C__
	struct io_tlb_mem *__safec_nullable mem = __ksc_dev_io_tlb_mem(dev);
	struct io_tlb_pool *__safec_nullable pool;
	dma_addr_t tbl_dma_addr;
	int start, i;
	int index;

	if (!mem)
		return -1;

	swiotlb_slot_pool_set(retpool, &mem->defpool);
	if (mem->cc_shared)
		tbl_dma_addr = phys_to_dma_unencrypted(dev, mem->defpool.start);
	else
		tbl_dma_addr = phys_to_dma_encrypted(dev, mem->defpool.start);
	pool = swiotlb_slot_pool_get(retpool);
	if (!pool)
		return -1;

	i = start = raw_smp_processor_id() & (pool->nareas - 1);
	do {
		index = swiotlb_search_pool_area(dev, pool, i, orig_addr,
						 tbl_dma_addr, alloc_size,
						 alloc_align_mask);
		if (index >= 0)
			return index;
		if (++i >= pool->nareas)
			i = 0;
	} while (i != start);
	return -1;
#else
	struct io_tlb_mem *mem = dev->dma_io_tlb_mem;
	struct io_tlb_pool *pool;
	dma_addr_t tbl_dma_addr;
	int start, i;
	int index;

	pool = &mem->defpool;
	__unsafe { retpool->pool = pool; }
	if (mem->cc_shared)
		tbl_dma_addr = phys_to_dma_unencrypted(dev, pool->start);
	else
		tbl_dma_addr = phys_to_dma_encrypted(dev, pool->start);

	i = start = raw_smp_processor_id() & (pool->nareas - 1);
	do {
		index = swiotlb_search_pool_area(dev, pool, i, orig_addr,
						 tbl_dma_addr, alloc_size,
						 alloc_align_mask);
		if (index >= 0)
			return index;
		if (++i >= pool->nareas)
			i = 0;
	} while (i != start);
	return -1;
#endif
}

#endif /* CONFIG_SWIOTLB_DYNAMIC */

/**
 * mem_pool_used() - get number of used slots in a memory pool
 * @pool:	Software IO TLB memory pool.
 *
 * The result is not accurate, see mem_used().
 *
 * Return: Approximate number of used slots.
 */
static unsigned long mem_pool_used(struct io_tlb_pool *pool)
{
#ifdef __SAFE_C__
	struct io_tlb_area *__bidi_indexable __safec_nullable areas =
		swiotlb_pool_areas(pool);
#else
	struct io_tlb_area *areas = pool->areas;
#endif
	int i;
	unsigned long used = 0;

	if (!areas)
		return 0;

	for (i = 0; i < pool->nareas; i++)
		used += areas[i].used;
	return used;
}

/**
 * mem_used() - get number of used slots in an allocator
 * @mem:	Software IO TLB allocator.
 *
 * When trace_hiwater and CONFIG_DEBUG_FS is enabled, the result is accurate
 * because the total number of used slots is tracked in mem->total_used.
 * Otherwise, the result is an approximation, because there is no locking of
 * individual areas.
 *
 * Return: Number of used slots.
 */
static unsigned long mem_used(struct io_tlb_mem *mem)
{
#ifdef CONFIG_DEBUG_FS
    if (track_hiwater_enabled)
	    return atomic_long_read(&mem->total_used);
#endif

#ifdef CONFIG_SWIOTLB_DYNAMIC
	struct io_tlb_pool *pool;
	unsigned long used = 0;

	rcu_read_lock();
	list_for_each_entry_rcu(pool, &mem->pools, node)
		used += mem_pool_used(pool);
	rcu_read_unlock();

	return used;
#else
	return mem_pool_used(&mem->defpool);
#endif
}

/**
 * swiotlb_tbl_map_single() - bounce buffer map a single contiguous physical area
 * @dev:		Device which maps the buffer.
 * @orig_addr:		Original (non-bounced) physical IO buffer address
 * @mapping_size:	Requested size of the actual bounce buffer, excluding
 *			any pre- or post-padding for alignment
 * @alloc_align_mask:	Required start and end alignment of the allocated buffer
 * @dir:		DMA direction
 * @attrs:		Optional DMA attributes for the map operation, updated
 *			to match the selected SWIOTLB pool
 *
 * Find and allocate a suitable sequence of IO TLB slots for the request.
 * The device's SWIOTLB pool must match the device's current DMA encryption
 * requirements. If the device requires decrypted DMA, bouncing is done through
 * an unencrypted pool and the mapping is marked shared. If the device can DMA
 * to encrypted memory, bouncing is done through an encrypted pool even when the
 * original DMA address was unencrypted. Enabling encrypted DMA for a device is
 * therefore expected to update its default io_tlb_mem to an encrypted pool, so
 * later bounce mappings for both encrypted and decrypted original memory use
 * that encrypted pool.
 *
 * The allocated space starts at an alignment specified by alloc_align_mask,
 * and the size of the allocated space is rounded up so that the total amount
 * of allocated space is a multiple of (alloc_align_mask + 1). If
 * alloc_align_mask is zero, the allocated space may be at any alignment and
 * the size is not rounded up.
 *
 * The returned address is within the allocated space and matches the bits
 * of orig_addr that are specified in the DMA min_align_mask for the device. As
 * such, this returned address may be offset from the beginning of the allocated
 * space. The bounce buffer space starting at the returned address for
 * mapping_size bytes is initialized to the contents of the original IO buffer
 * area. Any pre-padding (due to an offset) and any post-padding (due to
 * rounding-up the size) is not initialized.
 */
phys_addr_t swiotlb_tbl_map_single(struct device *dev, phys_addr_t orig_addr,
		size_t mapping_size, unsigned int alloc_align_mask,
		enum dma_data_direction dir, unsigned long *attrs)
{
#ifdef __SAFE_C__
	struct io_tlb_mem *__safec_nullable mem = __ksc_dev_io_tlb_mem(dev);
	bool cc_shared;
	struct io_tlb_pool *__single __safec_nullable pool;
#else
	struct io_tlb_mem *mem = dev->dma_io_tlb_mem;
	struct io_tlb_pool *__single pool;
#endif
	unsigned int offset;
	unsigned int i;
	size_t size;
	int index;
	phys_addr_t tlb_addr;
	unsigned short pad_slots;

	if (!mem || !mem->nslabs) {
		dev_warn_ratelimited(dev,
			"Can not allocate SWIOTLB buffer earlier and can't now provide you with the DMA bounce buffer");
		return (phys_addr_t)DMA_MAPPING_ERROR;
	}
#ifdef __SAFE_C__
	cc_shared = mem->cc_shared;
#endif

	if (cc_platform_has(CC_ATTR_MEM_ENCRYPT))
		pr_warn_once("Memory encryption is active and system is using DMA bounce buffers\n");

	if (cc_platform_has(CC_ATTR_GUEST_MEM_ENCRYPT)) {

		/* swiotlb pool is incorrect for this device */
#ifdef __SAFE_C__
		if (unlikely(cc_shared != force_dma_unencrypted(dev)))
#else
		if (unlikely(mem->cc_shared != force_dma_unencrypted(dev)))
#endif
			return (phys_addr_t)DMA_MAPPING_ERROR;

	} else if (cc_platform_has(CC_ATTR_HOST_MEM_ENCRYPT)) {
		/*
		 * On hosts with memory encryption, SWIOTLB-backed memory is
		 * unencrypted. DMA addresses returned for bounce buffers must
		 * therefore be marked unencrypted, even for devices that can
		 * address encrypted memory. This also preserves swiotlb=force
		 * behavior for those devices.
		 */
#ifdef __SAFE_C__
		if (unlikely(!cc_shared))
#else
		if (unlikely(!mem->cc_shared))
#endif
			return (phys_addr_t)DMA_MAPPING_ERROR;
	}

	/* Force attrs to match the kind of memory in the pool */
#ifdef __SAFE_C__
	if (cc_shared)
#else
	if (mem->cc_shared)
#endif
		*attrs |= DMA_ATTR_CC_SHARED;
	else
		*attrs &= ~DMA_ATTR_CC_SHARED;

	/*
	 * The default swiotlb memory pool is allocated with PAGE_SIZE
	 * alignment. If a mapping is requested with larger alignment,
	 * the mapping may be unable to use the initial slot(s) in all
	 * sets of IO_TLB_SEGSIZE slots. In such case, a mapping request
	 * of or near the maximum mapping size would always fail.
	 */
	dev_WARN_ONCE(dev, alloc_align_mask > ~PAGE_MASK,
		"Alloc alignment may prevent fulfilling requests with max mapping_size\n");

	struct swiotlb_slot_pool slot_pool = { .pool = NULL };

	offset = swiotlb_align_offset(dev, alloc_align_mask, orig_addr);
	size = ALIGN(mapping_size + offset, alloc_align_mask + 1);
	index = swiotlb_find_slots(dev, orig_addr, size, alloc_align_mask,
				   &slot_pool);
	if (index == -1) {
		if (!(*attrs & DMA_ATTR_NO_WARN)) {
#ifdef __SAFE_C__
			struct io_tlb_mem *__safec_nullable m =
				__ksc_dev_io_tlb_mem(dev);
			unsigned long total_slots = m ? m->nslabs : 0;
			unsigned long used_slots = m ? mem_used(m) : 0;

			swiotlb_warn_full(dev, size, total_slots, used_slots);
#else
			__unsafe {
				dev_warn_ratelimited(dev,
		"swiotlb buffer is full (sz: %zd bytes), total %lu (slots), used %lu (slots)\n",
					 size, mem->nslabs, mem_used(mem));
			}
#endif
		}
		return (phys_addr_t)DMA_MAPPING_ERROR;
	}
#ifdef __SAFE_C__
	pool = swiotlb_slot_pool_get(&slot_pool);
#else
	__unsafe { pool = slot_pool.pool; }
#endif
	if (!pool)
		return (phys_addr_t)DMA_MAPPING_ERROR;

	/*
	 * If dma_skip_sync was set, reset it on first SWIOTLB buffer
	 * mapping to always sync SWIOTLB buffers.
	 */
	dma_reset_need_sync(dev);

	/*
	 * Save away the mapping from the original address to the DMA address.
	 * This is needed when we sync the memory.  Then we sync the buffer if
	 * needed.
	 */
	pad_slots = offset >> IO_TLB_SHIFT;
	offset &= (IO_TLB_SIZE - 1);
	index += pad_slots;
	{
#ifdef __SAFE_C__
		struct io_tlb_slot *__bidi_indexable __safec_nullable slots =
			swiotlb_pool_slots(pool);
#else
		struct io_tlb_slot *slots = pool->slots;
#endif

		if (!slots) {
			WARN_ON_ONCE(1);
			return (phys_addr_t)DMA_MAPPING_ERROR;
		}
		slots[index].pad_slots = pad_slots;
		for (i = 0; i < (nr_slots(size) - pad_slots); i++)
			slots[index + i].orig_addr = slot_addr(orig_addr, i);
	}
	tlb_addr = slot_addr(pool->start, index) + offset;
	/*
	 * When the device is writing memory, i.e. dir == DMA_FROM_DEVICE, copy
	 * the original buffer to the TLB buffer before initiating DMA in order
	 * to preserve the original's data if the device does a partial write,
	 * i.e. if the device doesn't overwrite the entire buffer.  Preserving
	 * the original data, even if it's garbage, is necessary to match
	 * hardware behavior.  Use of swiotlb is supposed to be transparent,
	 * i.e. swiotlb must not corrupt memory by clobbering unwritten bytes.
	 */
	swiotlb_bounce(dev, tlb_addr, mapping_size, DMA_TO_DEVICE, pool);
	return tlb_addr;
}

#ifdef __SAFE_C__
__unsafe static bool
swiotlb_release_slots_locked(struct io_tlb_pool *mem, phys_addr_t tlb_addr,
			     unsigned int offset, unsigned int *nslots_out)
{
	unsigned long flags;
	int index, nslots, aindex;
	struct io_tlb_area *areas = mem->areas;
	struct io_tlb_slot *slots = mem->slots;
	struct io_tlb_area *area;
	int count, i;

	if (!areas || !slots)
		return false;

	index = (tlb_addr - offset - mem->start) >> IO_TLB_SHIFT;
	index -= slots[index].pad_slots;
	nslots = nr_slots(slots[index].alloc_size + offset);
	aindex = index / mem->area_nslabs;
	area = &areas[aindex];

	BUG_ON(aindex >= mem->nareas);

	spin_lock_irqsave(&area->lock, flags);
	if (index + nslots < ALIGN(index + 1, IO_TLB_SEGSIZE))
		count = slots[index + nslots].list;
	else
		count = 0;

	for (i = index + nslots - 1; i >= index; i--) {
		slots[i].list = ++count;
		slots[i].orig_addr = INVALID_PHYS_ADDR;
		slots[i].alloc_size = 0;
		slots[i].pad_slots = 0;
	}

	for (i = index - 1;
	     io_tlb_offset(i) != IO_TLB_SEGSIZE - 1 && slots[i].list;
	     i--)
		slots[i].list = ++count;
	area->used -= nslots;
	spin_unlock_irqrestore(&area->lock, flags);

	*nslots_out = nslots;
	return true;
}
#endif

static void swiotlb_release_slots(struct device *dev, phys_addr_t tlb_addr,
				  struct io_tlb_pool *mem)
{
#ifdef __SAFE_C__
	unsigned int offset = swiotlb_align_offset(dev, 0, tlb_addr);
	unsigned int nslots;
	struct io_tlb_mem *__safec_nullable io_mem;

	if (!swiotlb_release_slots_locked(mem, tlb_addr, offset, &nslots))
		return;

	io_mem = __ksc_dev_io_tlb_mem(dev);
	if (io_mem)
		dec_used(io_mem, nslots);
#else
	unsigned long flags;
	unsigned int offset = swiotlb_align_offset(dev, 0, tlb_addr);
	int index, nslots, aindex;
	struct io_tlb_area *areas = mem->areas;
	struct io_tlb_slot *slots = mem->slots;
	struct io_tlb_area *area;
	int count, i;

	if (!areas || !slots)
		return;

	index = (tlb_addr - offset - mem->start) >> IO_TLB_SHIFT;
	index -= slots[index].pad_slots;
	nslots = nr_slots(slots[index].alloc_size + offset);
	aindex = index / mem->area_nslabs;
	area = &areas[aindex];

	/*
	 * Return the buffer to the free list by setting the corresponding
	 * entries to indicate the number of contiguous entries available.
	 * While returning the entries to the free list, we merge the entries
	 * with slots below and above the pool being returned.
	 */
	BUG_ON(aindex >= mem->nareas);

	spin_lock_irqsave(&area->lock, flags);
	if (index + nslots < ALIGN(index + 1, IO_TLB_SEGSIZE))
		count = slots[index + nslots].list;
	else
		count = 0;

	/*
	 * Step 1: return the slots to the free list, merging the slots with
	 * superceeding slots
	 */
	for (i = index + nslots - 1; i >= index; i--) {
		slots[i].list = ++count;
		slots[i].orig_addr = INVALID_PHYS_ADDR;
		slots[i].alloc_size = 0;
		slots[i].pad_slots = 0;
	}

	/*
	 * Step 2: merge the returned slots with the preceding slots, if
	 * available (non zero)
	 */
	for (i = index - 1;
	     io_tlb_offset(i) != IO_TLB_SEGSIZE - 1 && slots[i].list;
	     i--)
		slots[i].list = ++count;
	area->used -= nslots;
	spin_unlock_irqrestore(&area->lock, flags);

	dec_used(dev->dma_io_tlb_mem, nslots);
#endif
}

#ifdef CONFIG_SWIOTLB_DYNAMIC

/**
 * swiotlb_del_transient() - delete a transient memory pool
 * @dev:	Device which mapped the buffer.
 * @tlb_addr:	Physical address within a bounce buffer.
 * @pool:       Pointer to the transient memory pool to be checked and deleted.
 *
 * Check whether the address belongs to a transient SWIOTLB memory pool.
 * If yes, then delete the pool.
 *
 * Return: %true if @tlb_addr belonged to a transient pool that was released.
 */
static bool swiotlb_del_transient(struct device *dev, phys_addr_t tlb_addr,
		struct io_tlb_pool *pool)
{
	if (!pool->transient)
		return false;

	dec_used(dev->dma_io_tlb_mem, pool->nslabs);
	swiotlb_del_pool(dev, pool);
	dec_transient_used(dev->dma_io_tlb_mem, pool->nslabs);
	return true;
}

#else  /* !CONFIG_SWIOTLB_DYNAMIC */

static inline bool swiotlb_del_transient(struct device *dev,
		phys_addr_t tlb_addr, struct io_tlb_pool *pool)
{
	return false;
}

#endif	/* CONFIG_SWIOTLB_DYNAMIC */

/*
 * tlb_addr is the physical address of the bounce buffer to unmap.
 */
void __swiotlb_tbl_unmap_single(struct device *dev, phys_addr_t tlb_addr,
		size_t mapping_size, enum dma_data_direction dir,
		unsigned long attrs, struct io_tlb_pool *pool)
{
	/*
	 * First, sync the memory before unmapping the entry
	 */
	if (!(attrs & DMA_ATTR_SKIP_CPU_SYNC) &&
	    (dir == DMA_FROM_DEVICE || dir == DMA_BIDIRECTIONAL))
		swiotlb_bounce(dev, tlb_addr, mapping_size,
						DMA_FROM_DEVICE, pool);

	if (swiotlb_del_transient(dev, tlb_addr, pool))
		return;
	swiotlb_release_slots(dev, tlb_addr, pool);
}

void __swiotlb_sync_single_for_device(struct device *dev, phys_addr_t tlb_addr,
		size_t size, enum dma_data_direction dir,
		struct io_tlb_pool *pool)
{
	if (dir == DMA_TO_DEVICE || dir == DMA_BIDIRECTIONAL)
		swiotlb_bounce(dev, tlb_addr, size, DMA_TO_DEVICE, pool);
	else
#ifdef __SAFE_C__
		swiotlb_bug_on(dir != DMA_FROM_DEVICE);
#else
		BUG_ON(dir != DMA_FROM_DEVICE);
#endif
}

void __swiotlb_sync_single_for_cpu(struct device *dev, phys_addr_t tlb_addr,
		size_t size, enum dma_data_direction dir,
		struct io_tlb_pool *pool)
{
	if (dir == DMA_FROM_DEVICE || dir == DMA_BIDIRECTIONAL)
		swiotlb_bounce(dev, tlb_addr, size, DMA_FROM_DEVICE, pool);
	else
#ifdef __SAFE_C__
		swiotlb_bug_on(dir != DMA_TO_DEVICE);
#else
		BUG_ON(dir != DMA_TO_DEVICE);
#endif
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
swiotlb_unmap_if_found(struct device *dev, phys_addr_t swiotlb_addr,
		       size_t size, enum dma_data_direction dir,
		       unsigned long attrs)
{
	struct io_tlb_pool *__safec_nullable pool =
		swiotlb_find_pool(dev, swiotlb_addr);

	if (pool)
		__swiotlb_tbl_unmap_single(dev, swiotlb_addr, size, dir, attrs,
					   pool);
	else
		WARN_ON_ONCE(1);
}
#endif

/*
 * Create a swiotlb mapping for the buffer at @paddr, and in case of DMAing
 * to the device copy the data into it as well.
 */
dma_addr_t swiotlb_map(struct device *dev, phys_addr_t paddr, size_t size,
		enum dma_data_direction dir, unsigned long attrs)
{
	phys_addr_t swiotlb_addr;
	dma_addr_t dma_addr;

	trace_swiotlb_bounced(dev, phys_to_dma(dev, paddr), size);

	swiotlb_addr = swiotlb_tbl_map_single(dev, paddr, size, 0, dir, &attrs);
	if (swiotlb_addr == (phys_addr_t)DMA_MAPPING_ERROR)
		return DMA_MAPPING_ERROR;

	if (attrs & DMA_ATTR_CC_SHARED)
		dma_addr = phys_to_dma_unencrypted(dev, swiotlb_addr);
	else
		dma_addr = phys_to_dma_encrypted(dev, swiotlb_addr);

	if (unlikely(!dma_capable(dev, dma_addr, size, true, attrs))) {
#ifdef __SAFE_C__
		const u64 *__safec_nullable mask = __ksc_dev_dma_mask(dev);

		swiotlb_unmap_if_found(dev, swiotlb_addr, size, dir,
				       attrs | DMA_ATTR_SKIP_CPU_SYNC);
		dev_WARN_ONCE(dev, 1,
			"swiotlb addr %pad+%zu overflow (mask %llx, bus limit %llx).\n",
			&dma_addr, size, mask ? *mask : 0ULL,
			dev->bus_dma_limit);
#else
		struct io_tlb_pool *pool = swiotlb_find_pool(dev, swiotlb_addr);

		if (pool)
			__swiotlb_tbl_unmap_single(dev, swiotlb_addr, size, dir,
				attrs | DMA_ATTR_SKIP_CPU_SYNC, pool);
		else
			WARN_ON_ONCE(1);
		dev_WARN_ONCE(dev, 1,
			"swiotlb addr %pad+%zu overflow (mask %llx, bus limit %llx).\n",
			&dma_addr, size, *dev->dma_mask, dev->bus_dma_limit);
#endif
		return DMA_MAPPING_ERROR;
	}

	if (!dev_is_dma_coherent(dev) && !(attrs & DMA_ATTR_SKIP_CPU_SYNC)) {
		arch_sync_dma_for_device(swiotlb_addr, size, dir);
		arch_sync_dma_flush();
	}
	return dma_addr;
}

size_t swiotlb_max_mapping_size(struct device *dev)
{
	int min_align_mask = dma_get_min_align_mask(dev);
	int min_align = 0;

	/*
	 * swiotlb_find_slots() skips slots according to
	 * min align mask. This affects max mapping size.
	 * Take it into acount here.
	 */
	if (min_align_mask)
		min_align = roundup(min_align_mask, IO_TLB_SIZE);

	return ((size_t)IO_TLB_SIZE) * IO_TLB_SEGSIZE - min_align;
}

/**
 * is_swiotlb_allocated() - check if the default software IO TLB is initialized
 */
bool is_swiotlb_allocated(void)
{
	return io_tlb_default_mem.nslabs;
}

bool is_swiotlb_active(struct device *dev)
{
#ifdef __SAFE_C__
	struct io_tlb_mem *__safec_nullable mem = __ksc_dev_io_tlb_mem(dev);
#else
	struct io_tlb_mem *mem = dev->dma_io_tlb_mem;
#endif

	return mem && mem->nslabs;
}

/**
 * default_swiotlb_base() - get the base address of the default SWIOTLB
 *
 * Get the lowest physical address used by the default software IO TLB pool.
 */
phys_addr_t default_swiotlb_base(void)
{
#ifdef CONFIG_SWIOTLB_DYNAMIC
	io_tlb_default_mem.can_grow = false;
#endif
	return io_tlb_default_mem.defpool.start;
}

/**
 * default_swiotlb_limit() - get the address limit of the default SWIOTLB
 *
 * Get the highest physical address used by the default software IO TLB pool.
 */
phys_addr_t default_swiotlb_limit(void)
{
#ifdef CONFIG_SWIOTLB_DYNAMIC
	if (io_tlb_default_mem.can_grow)
		return io_tlb_default_mem.phys_limit;
#endif
	return io_tlb_default_mem.defpool.end - 1;
}

#ifdef CONFIG_DEBUG_FS
#ifdef CONFIG_SWIOTLB_DYNAMIC
static unsigned long mem_transient_used(struct io_tlb_mem *mem)
{
	return atomic_long_read(&mem->transient_nslabs);
}

static int io_tlb_transient_used_get(void *data, u64 *val)
{
	struct io_tlb_mem *mem = data;

	*val = mem_transient_used(mem);
	return 0;
}

DEFINE_DEBUGFS_ATTRIBUTE(fops_io_tlb_transient_used, io_tlb_transient_used_get,
			 NULL, "%llu\n");
#endif /* CONFIG_SWIOTLB_DYNAMIC */

static int io_tlb_used_get(void *data, u64 *val)
{
	struct io_tlb_mem *mem = data;

	*val = mem_used(mem);
	return 0;
}

static int io_tlb_hiwater_get(void *data, u64 *val)
{
	struct io_tlb_mem *mem = data;

	*val = atomic_long_read(&mem->used_hiwater);
	return 0;
}

static int io_tlb_hiwater_set(void *data, u64 val)
{
	struct io_tlb_mem *mem = data;

	/* Only allow setting to zero */
	if (val != 0)
		return -EINVAL;

	atomic_long_set(&mem->used_hiwater, val);
	return 0;
}

DEFINE_DEBUGFS_ATTRIBUTE(fops_io_tlb_used, io_tlb_used_get, NULL, "%llu\n");
DEFINE_DEBUGFS_ATTRIBUTE(fops_io_tlb_hiwater, io_tlb_hiwater_get,
				io_tlb_hiwater_set, "%llu\n");

static void swiotlb_create_debugfs_files(struct io_tlb_mem *mem,
					 const char *dirname)
{
	mem->debugfs = debugfs_create_dir(dirname, io_tlb_default_mem.debugfs);
	if (!mem->nslabs)
		return;

	debugfs_create_ulong("io_tlb_nslabs", 0400, mem->debugfs, &mem->nslabs);
	debugfs_create_file("io_tlb_used", 0400, mem->debugfs, mem,
			&fops_io_tlb_used);
	debugfs_create_file("io_tlb_used_hiwater", 0600, mem->debugfs, mem,
			&fops_io_tlb_hiwater);
#ifdef CONFIG_SWIOTLB_DYNAMIC
	debugfs_create_file("io_tlb_transient_nslabs", 0400, mem->debugfs,
			    mem, &fops_io_tlb_transient_used);
#endif
}

static int __init swiotlb_create_default_debugfs(void)
{
	swiotlb_create_debugfs_files(&io_tlb_default_mem, "swiotlb");
	return 0;
}

late_initcall(swiotlb_create_default_debugfs);

#else  /* !CONFIG_DEBUG_FS */

static inline void swiotlb_create_debugfs_files(struct io_tlb_mem *mem,
						const char *dirname)
{
}

#endif	/* CONFIG_DEBUG_FS */

#ifdef CONFIG_DMA_RESTRICTED_POOL

struct page *swiotlb_alloc(struct device *dev, size_t size, unsigned long attrs)
{
	struct io_tlb_mem *mem = dev->dma_io_tlb_mem;
	struct io_tlb_pool *pool;
	phys_addr_t tlb_addr;
	unsigned int align;
	int index;

	struct swiotlb_slot_pool slot_pool = { .pool = NULL };

	if (!mem)
		return NULL;

	if (mem->cc_shared != !!(attrs & __DMA_ATTR_ALLOC_CC_SHARED))
		return NULL;

	align = (1 << (get_order(size) + PAGE_SHIFT)) - 1;
	index = swiotlb_find_slots(dev, 0, size, align, &slot_pool);
	if (index == -1)
		return NULL;
	__unsafe { pool = slot_pool.pool; }
	if (!pool)
		return NULL;

	tlb_addr = slot_addr(pool->start, index);
	if (unlikely(!PAGE_ALIGNED(tlb_addr))) {
		dev_WARN_ONCE(dev, 1, "Cannot allocate pages from non page-aligned swiotlb addr 0x%pa.\n",
			      &tlb_addr);
		swiotlb_release_slots(dev, tlb_addr, pool);
		return NULL;
	}

	return pfn_to_page(PFN_DOWN(tlb_addr));
}

bool swiotlb_free(struct device *dev, struct page *page, size_t size)
{
	phys_addr_t tlb_addr = page_to_phys(page);
	struct io_tlb_pool *pool;

	pool = swiotlb_find_pool(dev, tlb_addr);
	if (!pool)
		return false;

	swiotlb_release_slots(dev, tlb_addr, pool);

	return true;
}

void swiotlb_free_from_pool(struct device *dev,
		phys_addr_t tlb_addr, struct io_tlb_pool *pool)
{
	swiotlb_release_slots(dev, tlb_addr, pool);
}

static DEFINE_MUTEX(rmem_swiotlb_mutex);

static int rmem_swiotlb_device_init(struct reserved_mem *rmem,
				    struct device *dev)
{
	struct io_tlb_mem *mem;
	unsigned long nslabs = rmem->size >> IO_TLB_SHIFT;

	/* Set Per-device io tlb area to one */
	unsigned int nareas = 1;

	if (PageHighMem(pfn_to_page(PHYS_PFN(rmem->base)))) {
		dev_err(dev, "Restricted DMA pool must be accessible within the linear mapping.");
		return -EINVAL;
	}

	/*
	 * Since multiple devices can share the same pool, the private data,
	 * io_tlb_mem struct, will be initialized by the first device attached
	 * to it. Serialize this, as devices may be probed concurrently.
	 */
	guard(mutex)(&rmem_swiotlb_mutex);
	mem = rmem->priv;
	if (!mem) {
		struct io_tlb_pool *pool;
		unsigned long aligned_nslabs = ALIGN_DOWN(nslabs, IO_TLB_SEGSIZE);

		if (aligned_nslabs != nslabs) {
			dev_warn(dev, "Restricted DMA pool size %zu is not a multiple of %lu, rounding down to %lu bytes\n",
				 (size_t)rmem->size,
				 (unsigned long)IO_TLB_SEGSIZE << IO_TLB_SHIFT,
				 aligned_nslabs << IO_TLB_SHIFT);
			nslabs = aligned_nslabs;
		}
		if (!nslabs) {
			dev_err(dev, "Restricted DMA pool is too small\n");
			return -EINVAL;
		}

		mem = kzalloc_obj(*mem);
		if (!mem)
			return -ENOMEM;
		pool = &mem->defpool;

		pool->slots = kzalloc_objs(*pool->slots, nslabs);
		if (!pool->slots) {
			kfree(mem);
			return -ENOMEM;
		}

		pool->areas = kzalloc_objs(*pool->areas, nareas);
		if (!pool->areas) {
			kfree(pool->slots);
			kfree(mem);
			return -ENOMEM;
		}
		/*
		 * if platform supports memory encryption,
		 * restricted mem pool is shared by default
		 */
		if (cc_platform_has(CC_ATTR_MEM_ENCRYPT)) {
			int ret;

			mem->cc_shared = true;
			ret = set_memory_decrypted((unsigned long)phys_to_virt(rmem->base),
						   (nslabs << IO_TLB_SHIFT) >> PAGE_SHIFT);
			if (ret) {
				dev_err(dev, "Failed to decrypt restricted DMA pool\n");
				kfree(pool->areas);
				kfree(pool->slots);
				kfree(mem);
				return ret;
			}
		} else {
			mem->cc_shared = false;
		}

		swiotlb_init_io_tlb_pool(pool, rmem->base, phys_to_virt(rmem->base),
					 nslabs, false, nareas);
		mem->force_bounce = true;
		mem->for_alloc = true;
#ifdef CONFIG_SWIOTLB_DYNAMIC
		spin_lock_init(&mem->lock);
		INIT_LIST_HEAD_RCU(&mem->pools);
#endif
		add_mem_pool(mem, pool);

		rmem->priv = mem;

		swiotlb_create_debugfs_files(mem, rmem->name);
	}

	dev->dma_io_tlb_mem = mem;

	return 0;
}

static void rmem_swiotlb_device_release(struct reserved_mem *rmem,
					struct device *dev)
{
	dev->dma_io_tlb_mem = &io_tlb_default_mem;
}

static int __init rmem_swiotlb_setup(unsigned long node,
				     struct reserved_mem *rmem)
{
	if (of_get_flat_dt_prop(node, "reusable", NULL) ||
	    of_get_flat_dt_prop(node, "linux,cma-default", NULL) ||
	    of_get_flat_dt_prop(node, "linux,dma-default", NULL) ||
	    of_get_flat_dt_prop(node, "no-map", NULL))
		return -EINVAL;

	pr_info("Reserved memory: created restricted DMA pool at %pa, size %llu KiB\n",
		&rmem->base, (unsigned long long)(rmem->size / SZ_1K));
	return 0;
}

static const struct reserved_mem_ops rmem_swiotlb_ops = {
	.node_init = rmem_swiotlb_setup,
	.device_init = rmem_swiotlb_device_init,
	.device_release = rmem_swiotlb_device_release,
};

RESERVEDMEM_OF_DECLARE(dma, "restricted-dma-pool", &rmem_swiotlb_ops);
#endif /* CONFIG_DMA_RESTRICTED_POOL */

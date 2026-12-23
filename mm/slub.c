// SPDX-License-Identifier: GPL-2.0
/*
 * SLUB: A slab allocator with low overhead percpu array caches and mostly
 * lockless freeing of objects to slabs in the slowpath.
 *
 * The allocator synchronizes using spin_trylock for percpu arrays in the
 * fastpath, and cmpxchg_double (or bit spinlock) for slowpath freeing.
 * Uses a centralized lock to manage a pool of partial slabs.
 *
 * (C) 2007 SGI, Christoph Lameter
 * (C) 2011 Linux Foundation, Christoph Lameter
 * (C) 2025 SUSE, Vlastimil Babka
 */

#include <linux/mm.h>
#include <linux/swap.h> /* mm_account_reclaimed_pages() */
#include <linux/module.h>
#include <linux/bit_spinlock.h>
#include <linux/interrupt.h>
#include <linux/swab.h>
#include <linux/bitops.h>
#include <linux/slab.h>
#include "slab.h"
#include <linux/vmalloc.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/kasan.h>
#include <linux/node.h>
#include <linux/kmsan.h>
#include <linux/cpu.h>
#include <linux/cpuset.h>
#include <linux/mempolicy.h>
#include <linux/ctype.h>
#include <linux/stackdepot.h>
#include <linux/debugobjects.h>
#include <linux/kallsyms.h>
#include <linux/kfence.h>
#include <linux/memory.h>
#include <linux/math64.h>
#include <linux/fault-inject.h>
#include <linux/kmemleak.h>
#include <linux/stacktrace.h>
#include <linux/prefetch.h>
#include <linux/memcontrol.h>
#include <linux/random.h>
#include <linux/prandom.h>
#include <kunit/test.h>
#include <kunit/test-bug.h>
#include <linux/sort.h>
#include <linux/irq_work.h>
#include <linux/kprobes.h>
#include <linux/debugfs.h>
#include <trace/events/kmem.h>

#include "internal.h"
#include "page_alloc.h"

/*
 * Lock order:
 *   0.  cpu_hotplug_lock
 *   1.  slab_mutex (Global Mutex)
 *   2a. kmem_cache->cpu_sheaves->lock (Local trylock)
 *   2b. barn->lock (Spinlock)
 *   2c. node->list_lock (Spinlock)
 *   3.  slab_lock(slab) (Only on some arches)
 *   4.  object_map_lock (Only for debugging)
 *
 *   slab_mutex
 *
 *   The role of the slab_mutex is to protect the list of all the slabs
 *   and to synchronize major metadata changes to slab cache structures.
 *   Also synchronizes memory hotplug callbacks.
 *
 *   slab_lock
 *
 *   The slab_lock is a wrapper around the page lock, thus it is a bit
 *   spinlock.
 *
 *   The slab_lock is only used on arches that do not have the ability
 *   to do a cmpxchg_double. It only protects:
 *
 *	A. slab->freelist	-> List of free objects in a slab
 *	B. slab->inuse		-> Number of objects in use
 *	C. slab->objects	-> Number of objects in slab
 *	D. slab->frozen		-> frozen state
 *
 *   SL_partial slabs
 *
 *   Slabs on node partial list have at least one free object. A limited number
 *   of slabs on the list can be fully free (slab->inuse == 0), until we start
 *   discarding them. These slabs are marked with SL_partial, and the flag is
 *   cleared while removing them, usually to grab their freelist afterwards.
 *   This clearing also exempts them from list management. Please see
 *   __slab_free() for more details.
 *
 *   Full slabs
 *
 *   For caches without debugging enabled, full slabs (slab->inuse ==
 *   slab->objects and slab->freelist == NULL) are not placed on any list.
 *   The __slab_free() freeing the first object from such a slab will place
 *   it on the partial list. Caches with debugging enabled place such slab
 *   on the full list and use different allocation and freeing paths.
 *
 *   Frozen slabs
 *
 *   If a slab is frozen then it is exempt from list management. It is used to
 *   indicate a slab that has failed consistency checks and thus cannot be
 *   allocated from anymore - it is also marked as full. Any previously
 *   allocated objects will be simply leaked upon freeing instead of attempting
 *   to modify the potentially corrupted freelist and metadata.
 *
 *   To sum up, the current scheme is:
 *   - node partial slab:            SL_partial && !full && !frozen
 *   - taken off partial list:      !SL_partial && !full && !frozen
 *   - full slab, not on any list:  !SL_partial &&  full && !frozen
 *   - frozen due to inconsistency: !SL_partial &&  full &&  frozen
 *
 *   node->list_lock (spinlock)
 *
 *   The list_lock protects the partial and full list on each node and
 *   the partial slab counter. If taken then no new slabs may be added or
 *   removed from the lists nor make the number of partial slabs be modified.
 *   (Note that the total number of slabs is an atomic value that may be
 *   modified without taking the list lock).
 *
 *   The list_lock is a centralized lock and thus we avoid taking it as
 *   much as possible. As long as SLUB does not have to handle partial
 *   slabs, operations can continue without any centralized lock.
 *
 *   For debug caches, all allocations are forced to go through a list_lock
 *   protected region to serialize against concurrent validation.
 *
 *   cpu_sheaves->lock (local_trylock)
 *
 *   This lock protects fastpath operations on the percpu sheaves. On !RT it
 *   only disables preemption and does no atomic operations. As long as the main
 *   or spare sheaf can handle the allocation or free, there is no other
 *   overhead.
 *
 *   barn->lock (spinlock)
 *
 *   This lock protects the operations on per-NUMA-node barn. It can quickly
 *   serve an empty or full sheaf if available, and avoid more expensive refill
 *   or flush operation.
 *
 *   Lockless freeing
 *
 *   Objects may have to be freed to their slabs when they are from a remote
 *   node (where we want to avoid filling local sheaves with remote objects)
 *   or when there are too many full sheaves. On architectures supporting
 *   cmpxchg_double this is done by a lockless update of slab's freelist and
 *   counters, otherwise slab_lock is taken. This only needs to take the
 *   list_lock if it's a first free to a full slab, or when a slab becomes empty
 *   after the free.
 *
 *   irq, preemption, migration considerations
 *
 *   Interrupts are disabled as part of list_lock or barn lock operations, or
 *   around the slab_lock operation, in order to make the slab allocator safe
 *   to use in the context of an irq.
 *   Preemption is disabled as part of local_trylock operations.
 *   kmalloc_nolock() and kfree_nolock() are safe in NMI context but see
 *   their limitations.
 *
 * SLUB assigns two object arrays called sheaves for caching allocations and
 * frees on each cpu, with a NUMA node shared barn for balancing between cpus.
 * Allocations and frees are primarily served from these sheaves.
 *
 * Slabs with free elements are kept on a partial list and during regular
 * operations no list for full slabs is used. If an object in a full slab is
 * freed then the slab will show up again on the partial lists.
 * We track full slabs for debugging purposes though because otherwise we
 * cannot scan all objects.
 *
 * Slabs are freed when they become empty. Teardown and setup is minimal so we
 * rely on the page allocators per cpu caches for fast frees and allocs.
 *
 * SLAB_DEBUG_FLAGS	Slab requires special handling due to debug
 * 			options set. This moves	slab handling out of
 * 			the fast path and disables lockless freelists.
 */

/**
 * enum slab_flags - How the slab flags bits are used.
 * @SL_locked: Is locked with slab_lock()
 * @SL_partial: On the per-node partial list
 * @SL_pfmemalloc: Was allocated from PF_MEMALLOC reserves
 *
 * The slab flags share space with the page flags but some bits have
 * different interpretations.  The high bits are used for information
 * like zone/node/section.
 */
enum slab_flags {
	SL_locked = PG_locked,
	SL_partial = PG_workingset,	/* Historical reasons for this bit */
	SL_pfmemalloc = PG_active,	/* Historical reasons for this bit */
};

#ifndef CONFIG_SLUB_TINY
#define __fastpath_inline __always_inline
#else
#define __fastpath_inline
#endif

#ifdef CONFIG_SLUB_DEBUG
#ifdef CONFIG_SLUB_DEBUG_ON
DEFINE_STATIC_KEY_TRUE(slub_debug_enabled);
#else
DEFINE_STATIC_KEY_FALSE(slub_debug_enabled);
#endif
#endif		/* CONFIG_SLUB_DEBUG */

#ifdef CONFIG_NUMA
static DEFINE_STATIC_KEY_FALSE(strict_numa);
#endif

#ifdef CONFIG_MEM_ALLOC_PROFILING
DEFINE_STATIC_KEY_MAYBE(CONFIG_MEM_ALLOC_PROFILING_ENABLED_BY_DEFAULT,
			slab_obj_ext_has_codetag_key);
#endif

/* Structure holding extra parameters for slab allocations */
struct slab_alloc_context {
	unsigned long caller_addr;
	size_t orig_size;
	unsigned int alloc_flags;
	struct list_lru *_Unchecked __safec_nullable lru;
};

/* Structure holding parameters for get_partial_node_bulk() */
struct partial_bulk_context {
	gfp_t flags;
	unsigned int min_objects;
	unsigned int max_objects;
	struct list_head slabs;
};

/* Structure used to iterate over objects within a slab */
struct slab_obj_iter {
	unsigned long pos;
	void *_Unchecked start;
#ifdef CONFIG_SLAB_FREELIST_RANDOM
	unsigned long freelist_count;
	unsigned long page_limit;
	bool random;
#endif
};

static inline bool kmem_cache_debug(struct kmem_cache *s)
{
	return kmem_cache_debug_flags(s, SLAB_DEBUG_FLAGS);
}

#ifdef __SAFE_C__
__unsafe static inline void *__slub_add_red_left(const struct kmem_cache *s, void *p)
{
	return __unsafe_forge_single(void *, (unsigned long)p + s->red_left_pad);
}

__unsafe static inline void *__slub_reborrow_p(const struct kmem_cache *s, void *p)
{
	(void)s;
	return p;
}
#else
#define __slub_add_red_left(s, p)	((void *)((char *)(p) + (s)->red_left_pad))
#define __slub_reborrow_p(s, p)		((void)(s), (p))
#endif

void *fixup_red_left(struct kmem_cache *s, void *p)
{
	if (kmem_cache_debug_flags(s, SLAB_RED_ZONE))
		return __slub_add_red_left(s, p);

	return __slub_reborrow_p(s, p);
}

/*
 * Issues still to be resolved:
 *
 * - Support PAGE_ALLOC_DEBUG. Should be easy to do.
 *
 * - Variable sizing of the per node arrays
 */

/* Enable to log cmpxchg failures */
#undef SLUB_DEBUG_CMPXCHG

#ifndef CONFIG_SLUB_TINY
/*
 * Minimum number of partial slabs. These will be left on the partial
 * lists even if they are empty. kmem_cache_shrink may reclaim them.
 */
#define MIN_PARTIAL 5

/*
 * Maximum number of desirable partial slabs.
 * The existence of more partial slabs makes kmem_cache_shrink
 * sort the partial list by the number of objects in use.
 */
#define MAX_PARTIAL 10
#else
#define MIN_PARTIAL 0
#define MAX_PARTIAL 0
#endif

#define DEBUG_DEFAULT_FLAGS (SLAB_CONSISTENCY_CHECKS | SLAB_RED_ZONE | \
				SLAB_POISON | SLAB_STORE_USER)

/*
 * These debug flags cannot use CMPXCHG because there might be consistency
 * issues when checking or reading debug information
 */
#define SLAB_NO_CMPXCHG (SLAB_CONSISTENCY_CHECKS | SLAB_STORE_USER | \
				SLAB_TRACE)


/*
 * Debugging flags that require metadata to be stored in the slab.  These get
 * disabled when slab_debug=O is used and a cache's min order increases with
 * metadata.
 */
#define DEBUG_METADATA_FLAGS (SLAB_RED_ZONE | SLAB_POISON | SLAB_STORE_USER)

#define OO_SHIFT	16
#define OO_MASK		((1 << OO_SHIFT) - 1)
#define MAX_OBJS_PER_PAGE	32767 /* since slab.objects is u15 */

/* Internal SLUB flags */
/* Poison object */
#define __OBJECT_POISON		__SLAB_FLAG_BIT(_SLAB_OBJECT_POISON)
/* Use cmpxchg_double */

#ifdef system_has_freelist_aba
#define __CMPXCHG_DOUBLE	__SLAB_FLAG_BIT(_SLAB_CMPXCHG_DOUBLE)
#else
#define __CMPXCHG_DOUBLE	__SLAB_FLAG_UNUSED
#endif

/*
 * Tracking user of a slab.
 */
#define TRACK_ADDRS_COUNT 16
struct track {
	unsigned long addr;	/* Called from address */
#ifdef CONFIG_STACKDEPOT
	depot_stack_handle_t handle;
#endif
	int cpu;		/* Was running on cpu */
	int pid;		/* Pid context */
	unsigned long when;	/* When did the operation occur */
};

enum track_item { TRACK_ALLOC, TRACK_FREE };

#ifdef SLAB_SUPPORTS_SYSFS
static int sysfs_slab_add(struct kmem_cache *);
static int __init slab_kset_init(void);
static void __init slab_sysfs_process_aliases(void);
#else
static inline int sysfs_slab_add(struct kmem_cache *s) { return 0; }
static inline int slab_kset_init(void) { return 0; }
static inline void slab_sysfs_process_aliases(void) { }
#endif

#if defined(CONFIG_DEBUG_FS) && defined(CONFIG_SLUB_DEBUG)
static void debugfs_slab_add(struct kmem_cache *);
static void __init slab_debugfs_root_init(void);
#else
static inline void debugfs_slab_add(struct kmem_cache *s) { }
static inline void slab_debugfs_root_init(void) { }
#endif

enum add_mode {
	ADD_TO_HEAD,
	ADD_TO_TAIL,
};

#define STAT_ITEMS							\
	/* Allocation from percpu sheaves */				\
	ITEM_EXP(ALLOC_FASTPATH, alloc_fastpath)			\
	/* Allocation from partial or new slab */			\
	ITEM_EXP(ALLOC_SLOWPATH, alloc_slowpath)			\
	/* Free to rcu_free sheaf */					\
	ITEM_EXP(FREE_RCU_SHEAF, free_rcu_sheaf)			\
	/* Failed to free to a rcu_free sheaf */			\
	ITEM_EXP(FREE_RCU_SHEAF_FAIL, free_rcu_sheaf_fail)		\
	/* Free to percpu sheaves */					\
	ITEM_EXP(FREE_FASTPATH, free_fastpath)				\
	/* Free to a slab */						\
	ITEM_EXP(FREE_SLOWPATH, free_slowpath)				\
	/* Freeing moves slab to partial list */			\
	ITEM_EXP(FREE_ADD_PARTIAL, free_add_partial)			\
	/* Freeing removes last object */				\
	ITEM_EXP(FREE_REMOVE_PARTIAL, free_remove_partial)		\
	/* New slab acquired from page allocator */			\
	ITEM_EXP(ALLOC_SLAB, alloc_slab)				\
	/* Requested node different from cpu sheaf */			\
	ITEM_EXP(ALLOC_NODE_MISMATCH, alloc_node_mismatch)		\
	/* Slab freed to the page allocator */				\
	ITEM_EXP(FREE_SLAB, free_slab)					\
	/* Number of times fallback was necessary */			\
	ITEM_EXP(ORDER_FALLBACK, order_fallback)			\
	/* Failures of slab freelist update */				\
	ITEM_EXP(CMPXCHG_DOUBLE_FAIL, cmpxchg_double_fail)		\
	/* Objects flushed from a sheaf */				\
	ITEM_EXP(SHEAF_FLUSH, sheaf_flush)				\
	/* Objects refilled to a sheaf */				\
	ITEM_EXP(SHEAF_REFILL, sheaf_refill)				\
	/* Allocation of an empty sheaf including oversized ones */	\
	ITEM_EXP(SHEAF_ALLOC, sheaf_alloc)				\
	/* Freeing of an empty sheaf including oversized ones */	\
	ITEM_EXP(SHEAF_FREE, sheaf_free)				\
	/* Got full sheaf from barn */					\
	ITEM_EXP(BARN_GET, barn_get)					\
	/* Failed to get full sheaf from barn */			\
	ITEM_EXP(BARN_GET_FAIL, barn_get_fail)				\
	/* Put full sheaf to barn */					\
	ITEM_EXP(BARN_PUT, barn_put)					\
	/* Failed to put full sheaf to barn */				\
	ITEM_EXP(BARN_PUT_FAIL, barn_put_fail)				\
	/* Sheaf prefill grabbed the spare sheaf */			\
	ITEM_EXP(SHEAF_PREFILL_FAST, sheaf_prefill_fast)		\
	/* Sheaf prefill found no spare sheaf */			\
	ITEM_EXP(SHEAF_PREFILL_SLOW, sheaf_prefill_slow)		\
	/* Allocation of oversize sheaf for prefill */			\
	ITEM_EXP(SHEAF_PREFILL_OVERSIZE, sheaf_prefill_oversize)	\
	/* Sheaf return reattached spare sheaf */			\
	ITEM_EXP(SHEAF_RETURN_FAST, sheaf_return_fast)			\
	/* Sheaf return could not reattach spare */			\
	ITEM_EXP(SHEAF_RETURN_SLOW, sheaf_return_slow)

enum stat_item {
#define ITEM_EXP(name, unused) name,
	STAT_ITEMS
#undef ITEM_EXP
	NR_SLUB_STAT_ITEMS
};

#ifdef CONFIG_SLUB_STATS
struct kmem_cache_stats {
	unsigned int stat[NR_SLUB_STAT_ITEMS];
};
#endif

static inline void stat(const struct kmem_cache *s, enum stat_item si)
{
#ifdef CONFIG_SLUB_STATS
	/*
	 * The rmw is racy on a preemptible kernel but this is acceptable, so
	 * avoid this_cpu_add()'s irq-disable overhead.
	 */
	raw_cpu_inc(s->cpu_stats->stat[si]);
#endif
}

static inline
void stat_add(const struct kmem_cache *s, enum stat_item si, int v)
{
#ifdef CONFIG_SLUB_STATS
	raw_cpu_add(s->cpu_stats->stat[si], v);
#endif
}

#define MAX_FULL_SHEAVES	10
#define MAX_EMPTY_SHEAVES	10

#ifdef __SAFE_C__
struct __slub_obj_slot {
	void *_Unchecked __safec_nullable ptr;
};
_Static_assert(sizeof(struct __slub_obj_slot) == sizeof(void *),
	       "__slub_obj_slot size mismatch");
#endif

struct node_barn {
	spinlock_t lock;
	struct list_head sheaves_full;
	struct list_head sheaves_empty;
	struct slab_sheaf *_Unchecked __safec_nullable sheaf_partial;
	unsigned int nr_full;
	unsigned int nr_empty;
};

struct slab_sheaf {
#ifdef __SAFE_C__
	struct rcu_head rcu_head;
	struct list_head barn_list;
	/* only used to defer call_rcu() in unknown context */
	struct llist_node llnode;
	/* only used for prefilled sheafs */
	unsigned int capacity;
	bool pfmemalloc;
#else
	union {
		struct rcu_head rcu_head;
		struct list_head barn_list;
		/* only used to defer call_rcu() in unknown context */
		struct llist_node llnode;
		/* only used for prefilled sheafs */
		struct {
			unsigned int capacity;
			bool pfmemalloc;
		};
	};
#endif
	struct kmem_cache *_Unchecked cache;
	unsigned int size;
	int node; /* only used for rcu_sheaf */
#ifdef __SAFE_C__
	struct __slub_obj_slot objects[];
#else
	void *objects[];
#endif
};

struct slub_percpu_sheaves {
	local_trylock_t lock;
	struct slab_sheaf *_Unchecked main; /* never NULL when unlocked */
	struct slab_sheaf *_Unchecked __safec_nullable spare; /* empty or full, may be NULL */
	struct slab_sheaf *_Unchecked __safec_nullable rcu_free; /* for batching kfree_rcu() */
};

/*
 * The slab lists for all objects.
 */
struct kmem_cache_node {
	spinlock_t list_lock;
	unsigned long nr_partial;
	struct list_head partial;
#ifdef CONFIG_SLUB_DEBUG
	atomic_long_t nr_slabs;
	atomic_long_t total_objects;
	struct list_head full;
#endif
};

#ifdef __SAFE_C__
static const int __slub_anchor;

static inline struct kmem_cache_node *__slub_get_node_tok(int *tok, struct kmem_cache *s, int node)
{
	(void)tok;
	__unsafe { return s->per_node[node].node; }
}
#else
#define __slub_get_node_tok(tok, s, node)	((void)(tok), get_node((s), (node)))
#endif

static inline struct kmem_cache_node *get_node(struct kmem_cache *s, int node)
{
#ifdef __SAFE_C__
	__unsafe { return s->per_node[node].node; }
#else
	return s->per_node[node].node;
#endif
}

#ifdef __SAFE_C__
static inline struct node_barn *__safec_nullable
__slub_get_barn_node(const int *anchor, struct kmem_cache *s, int node)
{
	(void)anchor;
	__unsafe { return s->per_node[node].barn; }
}
#define get_barn_node(s, node)	__slub_get_barn_node(&__slub_anchor, (s), (node))

static inline struct node_barn *__safec_nullable
__slub_get_barn_tok(int *tok, struct kmem_cache *s, int node)
{
	(void)tok;
	__unsafe { return s->per_node[node].barn; }
}
#define __slub_get_barn(tok, s)	__slub_get_barn_tok((tok), (s), numa_node_id())
#else
static inline struct node_barn *__safec_nullable get_barn_node(struct kmem_cache *s, int node)
{
	return s->per_node[node].barn;
}
#define __slub_get_barn(tok, s)	((void)(tok), get_barn(s))
#endif

/*
 * Get the barn of the current cpu's NUMA node. It may be a memoryless node.
 */
static inline struct node_barn *__safec_nullable get_barn(struct kmem_cache *s)
{
	return get_barn_node(s, numa_node_id());
}

#ifdef __SAFE_C__
#define __slub_single __single
typedef struct __slub_obj_slot __slub_slot_t;
typedef struct __slub_obj_slot *__bidi_indexable __slub_slot_arr_t;

__unsafe static inline void *_Static __slub_void_add(const void *_Unchecked p, unsigned long off)
{
	return __unsafe_forge_single(void *_Static, (unsigned long)p + off);
}

__unsafe static inline void *__slub_void_sub(const void *p, unsigned long off)
{
	return __unsafe_forge_single(void *, (unsigned long)p - off);
}

__unsafe static inline void __slub_memset_off(const void *base, unsigned long off, int c, size_t len)
{
	void *__bidi_indexable dst = __unsafe_forge_bidi_indexable(
		void *, (unsigned long)base + off, len);

	memset(dst, c, len);
}

__unsafe static inline void __slub_memset_no_sanitize_off(const void *base, unsigned long off,
							  int c, size_t len)
{
	void *__bidi_indexable dst = __unsafe_forge_bidi_indexable(
		void *, (unsigned long)base + off, len);

	memset_no_sanitize_memory(dst, c, len);
}

__unsafe static inline void __slub_memcpy_raw(void *dst, const void *src, size_t len)
{
	memcpy(__unsafe_forge_bidi_indexable(void *, dst, len),
	       __unsafe_forge_bidi_indexable(const void *, src, len), len);
}

__unsafe static inline void __slub_memzero_explicit(const void *p, size_t len)
{
	memzero_explicit(__unsafe_forge_bidi_indexable(void *, (unsigned long)p, len), len);
}

__unsafe static inline unsigned long __slub_ptr_diff(const void *a, const void *b)
{
	return (unsigned long)((const char *)a - (const char *)b);
}

__unsafe static inline __noreturn void __slub_bug(void)
{
	BUG();
}

__unsafe static __always_inline void __slub_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline unsigned long __slub_ret_ip(void)
{
	return _RET_IP_;
}

__unsafe static __always_inline unsigned long __slub_this_ip(void)
{
	return _THIS_IP_;
}

__unsafe static __always_inline const void *_Static __slub_ret_addr0(void)
{
	return __unsafe_forge_single(const void *_Static,
				     (unsigned long)__builtin_return_address(0));
}

__unsafe static inline struct page *_Static __slub_virt_to_page(const void *p)
{
	return virt_to_page(p);
}

__unsafe static inline struct page *_Static __safec_nullable
__slub_alloc_frozen_pages(gfp_t flags, unsigned int order)
{
	return alloc_frozen_pages_noprof(flags, order);
}

static inline struct page *_Static __safec_nullable
__slub_alloc_frozen_pages_node(gfp_t flags, unsigned int order, int node)
{
	return __alloc_frozen_pages_noprof(flags, order, node, NULL, ALLOC_DEFAULT);
}

__unsafe static inline struct page *_Static __safec_nullable
__slub_alloc_frozen_pages_nolock(int node, unsigned int order)
{
	return alloc_frozen_pages_nolock(0, node, order);
}

__unsafe static inline struct page *__slub_slab_page(struct slab *slab)
{
	return slab_page(slab);
}

__unsafe static inline int __slub_slab_nid(const struct slab *slab)
{
	return slab_nid(slab);
}

__unsafe static inline pg_data_t *__slub_slab_pgdat(const struct slab *slab)
{
	return slab_pgdat(slab);
}

__unsafe static inline unsigned long __slub_slab_obj_exts(struct slab *slab)
{
	return slab_obj_exts(slab);
}

__unsafe static inline bool __slub_obj_exts_in_object(struct slab *slab)
{
	return obj_exts_in_object(slab);
}

__unsafe static inline unsigned int
__slub_obj_to_index(const struct kmem_cache *cache, const struct slab *slab, const void *obj)
{
	return obj_to_index(cache, slab, obj);
}

__unsafe static inline void *_Static __slub_zero_ptr(void)
{
	return __unsafe_forge_single(void *_Static, (unsigned long)ZERO_SIZE_PTR);
}

__unsafe static inline bool __slub_zero_or_null(const void *__safec_nullable p)
{
	return ZERO_OR_NULL_PTR(p);
}

__unsafe static inline bool __slub_is_zero_ptr(const void *__safec_nullable p)
{
	return p == ZERO_SIZE_PTR;
}

__unsafe static inline void __slub_copy_kmem_cache(struct kmem_cache *dst,
						   const struct kmem_cache *src,
						   size_t size)
{
	memcpy(__unsafe_forge_bidi_indexable(void *, dst, size),
	       __unsafe_forge_bidi_indexable(const void *, src, size), size);
}

__unsafe static inline void *__safec_nullable __slab_freelist(const struct slab *slab)
{
	return slab->freelist;
}

__unsafe static inline void __slab_set_freelist(struct slab *slab, void *__safec_nullable fp)
{
	slab->freelist = fp;
}

__unsafe static inline struct kmem_cache *
__slub_slab_cache(const int *anchor, const struct slab *slab)
{
	(void)anchor;
	return slab->slab_cache;
}
#define __slab_cache(slab)	__slub_slab_cache(&__slub_anchor, (slab))

__unsafe static inline void __slab_set_cache(struct slab *slab, struct kmem_cache *s)
{
	slab->slab_cache = s;
}

static inline unsigned long __slab_counters(const struct slab *slab)
{
	unsigned long ret;

	__unsafe { ret = slab->counters; }
	return ret;
}

static inline unsigned long *__slab_counters_ptr(struct slab *slab)
{
	unsigned long *ret;

	__unsafe { ret = &slab->counters; }
	return ret;
}

static inline void __slab_set_counters(struct slab *slab, unsigned long c)
{
	__unsafe { slab->counters = c; }
}

static inline unsigned int __slab_inuse(const struct slab *slab)
{
	unsigned int ret;

	__unsafe { ret = slab->inuse; }
	return ret;
}

static inline void __slab_set_inuse(struct slab *slab, unsigned int inuse)
{
	__unsafe { slab->inuse = inuse; }
}

static inline void __slab_add_inuse(struct slab *slab, int delta)
{
	__unsafe { slab->inuse += delta; }
}

static inline unsigned int __slab_objects(const struct slab *slab)
{
	unsigned int ret;

	__unsafe { ret = slab->objects; }
	return ret;
}

static inline void __slab_set_objects(struct slab *slab, unsigned int objects)
{
	__unsafe { slab->objects = objects; }
}

#ifdef CONFIG_64BIT
static inline void __slab_set_obj_exts_needs_objcg(struct slab *slab, unsigned int val)
{
	__unsafe { slab->obj_exts_needs_objcg = val; }
}
#endif

static inline struct list_head *__slab_list(struct slab *slab)
{
	struct list_head *ret;

	__unsafe { ret = &slab->slab_list; }
	return ret;
}

static inline struct rcu_head *__slab_rcu(struct slab *slab)
{
	struct rcu_head *ret;

	__unsafe { ret = &slab->rcu_head; }
	return ret;
}

__unsafe static inline struct slab *__slab_from_list(struct list_head *lh)
{
	return container_of(lh, struct slab, slab_list);
}

__unsafe static inline struct slab *__slab_from_rcu(struct rcu_head *rh)
{
	return container_of(rh, struct slab, rcu_head);
}

__unsafe static inline void *__safec_nullable __fc_freelist(const struct freelist_counters *fc)
{
	return fc->freelist;
}

__unsafe static inline void __fc_set_freelist(struct freelist_counters *fc, void *__safec_nullable fp)
{
	fc->freelist = fp;
}

static inline unsigned long __fc_counters(const struct freelist_counters *fc)
{
	unsigned long ret;

	__unsafe { ret = fc->counters; }
	return ret;
}

static inline void __fc_set_counters(struct freelist_counters *fc, unsigned long c)
{
	__unsafe { fc->counters = c; }
}

static inline unsigned int __fc_inuse(const struct freelist_counters *fc)
{
	unsigned int ret;

	__unsafe { ret = fc->inuse; }
	return ret;
}

static inline void __fc_set_inuse(struct freelist_counters *fc, unsigned int v)
{
	__unsafe { fc->inuse = v; }
}

static inline void __fc_add_inuse(struct freelist_counters *fc, int delta)
{
	__unsafe { fc->inuse += delta; }
}

static inline unsigned int __fc_objects(const struct freelist_counters *fc)
{
	unsigned int ret;

	__unsafe { ret = fc->objects; }
	return ret;
}

static inline unsigned int __fc_frozen(const struct freelist_counters *fc)
{
	unsigned int ret;

	__unsafe { ret = fc->frozen; }
	return ret;
}

static inline struct rcu_head *__sheaf_rcu(struct slab_sheaf *sheaf)
{
	__unsafe { return &sheaf->rcu_head; }
}

static inline struct list_head *__sheaf_barn(struct slab_sheaf *sheaf)
{
	__unsafe { return &sheaf->barn_list; }
}

static inline struct llist_node *__sheaf_llnode(struct slab_sheaf *sheaf)
{
	__unsafe { return &sheaf->llnode; }
}

static inline unsigned int __sheaf_capacity(const struct slab_sheaf *sheaf)
{
	unsigned int ret;

	__unsafe { ret = sheaf->capacity; }
	return ret;
}

static inline void __sheaf_set_capacity(struct slab_sheaf *sheaf, unsigned int cap)
{
	__unsafe { sheaf->capacity = cap; }
}

static inline bool __sheaf_pfmemalloc(const struct slab_sheaf *sheaf)
{
	bool ret;

	__unsafe { ret = sheaf->pfmemalloc; }
	return ret;
}

static inline void __sheaf_set_pfmemalloc(struct slab_sheaf *sheaf, bool val)
{
	__unsafe { sheaf->pfmemalloc = val; }
}

__unsafe static inline struct slab_sheaf *__sheaf_from_rcu(struct rcu_head *rh)
{
	return container_of(rh, struct slab_sheaf, rcu_head);
}

__unsafe static inline struct slab_sheaf *__sheaf_from_barn(struct list_head *lh)
{
	return container_of(lh, struct slab_sheaf, barn_list);
}

__unsafe static inline struct slab_sheaf *__sheaf_from_llnode(struct llist_node *ll)
{
	return container_of(ll, struct slab_sheaf, llnode);
}

__unsafe static inline struct slab_sheaf *__sheaf_first_barn(struct list_head *head)
{
	return list_first_entry(head, struct slab_sheaf, barn_list);
}

__unsafe static inline struct slab_sheaf *
__slub_sheaf_err_ptr(const int *anchor, long err)
{
	(void)anchor;
	return __unsafe_forge_single(struct slab_sheaf *, (unsigned long)ERR_PTR(err));
}
#define __sheaf_err_ptr(err)	__slub_sheaf_err_ptr(&__slub_anchor, (err))

static inline struct kmem_cache *
__slub_sheaf_cache(const int *anchor, const struct slab_sheaf *sheaf)
{
	(void)anchor;
	__unsafe { return sheaf->cache; }
}
#define __sheaf_cache(sheaf)	__slub_sheaf_cache(&__slub_anchor, (sheaf))

__unsafe static inline struct slab_sheaf *__safec_nullable
__slub_alloc_sheaf_mem(int *tok, size_t sheaf_size, gfp_t gfp, unsigned int alloc_flags)
{
	(void)tok;
	return kmalloc_flags(sheaf_size, gfp | __GFP_ZERO, alloc_flags, NUMA_NO_NODE);
}

__unsafe static inline void __slub_kfree_sheaf_nolock(struct slab_sheaf *sheaf)
{
	kfree_nolock((const void *)sheaf);
}

__unsafe static inline struct slab_sheaf *__safec_nullable
__slub_reborrow_sheaf_tok(int *tok, struct slab_sheaf *__safec_nullable sheaf)
{
	(void)tok;
	return sheaf;
}

__unsafe static inline struct slab_sheaf *
__slub_reborrow_sheaf(struct kmem_cache *s, struct slab_sheaf *sheaf)
{
	(void)s;
	return sheaf;
}

__unsafe static inline void *__slub_single
__slub_reborrow_obj(const struct kmem_cache *s, const void *obj)
{
	(void)s;
	return (void *)obj;
}

__unsafe static inline void *__slub_single __safec_nullable
__slub_reborrow_obj_nullable(const struct kmem_cache *s, const void *__safec_nullable obj)
{
	(void)s;
	return (void *)obj;
}

__unsafe static inline void *__slub_single
__slub_reborrow_obj_tok(int *tok, const void *obj)
{
	(void)tok;
	return (void *)obj;
}

__unsafe static inline void __slub_kfree_sheaf(struct slab_sheaf *sheaf)
{
	kfree(sheaf);
}

__unsafe static inline void __slub_kfree_barn(struct node_barn *__safec_nullable barn)
{
	kfree(barn);
}

__unsafe static inline void *__slub_iter_obj(int *tok, const struct slab_obj_iter *iter,
					    unsigned long off)
{
	(void)tok;
	return __unsafe_forge_single(void *, (unsigned long)iter->start + off);
}

__unsafe static inline bool __barn_has_partial(const struct node_barn *barn)
{
	return data_race(barn->sheaf_partial) != NULL;
}

static inline struct slab_sheaf *__safec_nullable
__slub_pcs_spare_tok(int *tok, const struct slub_percpu_sheaves *pcs)
{
	(void)tok;
	__unsafe { return pcs->spare; }
}

static inline struct slab_sheaf *__safec_nullable
__slub_pcs_rcu_free_tok(int *tok, const struct slub_percpu_sheaves *pcs)
{
	(void)tok;
	__unsafe { return pcs->rcu_free; }
}

static inline struct slab_sheaf *__safec_nullable
__slub_barn_sheaf_partial_tok(int *tok, const struct node_barn *barn)
{
	(void)tok;
	__unsafe { return barn->sheaf_partial; }
}

__unsafe static inline struct slab_sheaf *
__slub_sheaf_first_barn_tok(int *tok, struct list_head *head)
{
	(void)tok;
	return list_first_entry(head, struct slab_sheaf, barn_list);
}

static inline struct slab_sheaf *__pcs_main(const struct slub_percpu_sheaves *pcs)
{
	__unsafe { return pcs->main; }
}

static inline struct slab_sheaf *__safec_nullable
__pcs_spare(const struct slub_percpu_sheaves *pcs)
{
	__unsafe { return pcs->spare; }
}

static inline struct slab_sheaf *__safec_nullable
__pcs_rcu_free(const struct slub_percpu_sheaves *pcs)
{
	__unsafe { return pcs->rcu_free; }
}

static inline void __pcs_swap_main_spare(struct slub_percpu_sheaves *pcs)
{
	__unsafe { swap(pcs->main, pcs->spare); }
}

static inline struct slab_sheaf *__safec_nullable
__barn_sheaf_partial(const struct node_barn *barn)
{
	__unsafe { return barn->sheaf_partial; }
}

__unsafe static inline __slub_slot_arr_t
__sheaf_objs(struct slab_sheaf *sheaf, unsigned int cap)
{
	return __unsafe_forge_bidi_indexable(struct __slub_obj_slot *,
		(unsigned long)sheaf + offsetof(struct slab_sheaf, objects),
		(size_t)cap * sizeof(struct __slub_obj_slot));
}

static inline size_t __sheaf_size_bytes(unsigned int cap)
{
	return size_add(offsetof(struct slab_sheaf, objects),
			size_mul(cap, sizeof(struct __slub_obj_slot)));
}

#define __slub_slot_init(p) { .ptr = (p) }

__unsafe static inline void *__slub_single _Static
__slub_slot_get(const __slub_slot_t *slot)
{
	return __unsafe_forge_single(void *, (unsigned long)slot->ptr);
}

__unsafe static inline void *__slub_single _Static __safec_nullable
__slub_slot_get_nullable(const __slub_slot_t *slot)
{
	return slot->ptr ? __unsafe_forge_single(void *, (unsigned long)slot->ptr) : NULL;
}

static inline void
__slub_slot_set(__slub_slot_t *slot, void *__safec_nullable p)
{
	slot->ptr = p;
}

static inline void
__slub_slot_copy_at(__slub_slot_arr_t p, size_t dst, size_t src)
{
	p[dst].ptr = p[src].ptr;
}

static inline void
__slub_slot_swap_at(__slub_slot_arr_t p, size_t a, size_t b)
{
	void *__slub_single _Unchecked __safec_nullable tmp = p[a].ptr;

	p[a].ptr = p[b].ptr;
	p[b].ptr = tmp;
}

__unsafe static inline void
__slub_copy_slots(__slub_slot_arr_t dst, __slub_slot_arr_t src, size_t count)
{
	memcpy(dst, src, count * sizeof(__slub_slot_t));
}

__unsafe static inline __slub_slot_arr_t
__slub_obj_array(void *_Unchecked __safec_nullable *p, size_t count)
{
	return __unsafe_forge_bidi_indexable(struct __slub_obj_slot *,
					     p, count * sizeof(struct __slub_obj_slot));
}

static inline void __slub_clear_page_mapping(struct page *page)
{
	__unsafe { page->mapping = NULL; }
}

static inline void __slub_clear_cpu_sheaves(struct kmem_cache *s)
{
	__unsafe { s->cpu_sheaves = NULL; }
}

static inline void __slub_clear_pcs_main(struct slub_percpu_sheaves *pcs)
{
	__unsafe { pcs->main = NULL; }
}

static inline void __slub_clear_per_node_node(struct kmem_cache *s, int node)
{
	__unsafe { s->per_node[node].node = NULL; }
}

__unsafe static inline void *__slub_unconst_obj(const void *p)
{
	return __unsafe_forge_single(void *, (unsigned long)p);
}

__unsafe static inline bool __slub_pcs_trylock(struct kmem_cache *s)
{
	return local_trylock(&s->cpu_sheaves->lock);
}

static inline void __slub_pcs_lock(struct kmem_cache *s)
{
	__unsafe { local_lock(&s->cpu_sheaves->lock); }
}

static inline void __slub_pcs_unlock(struct kmem_cache *s)
{
	__unsafe { local_unlock(&s->cpu_sheaves->lock); }
}

__unsafe static inline struct slub_percpu_sheaves *
__slub_pcs_this_cpu(int *tok, struct kmem_cache *s)
{
	(void)tok;
	return this_cpu_ptr(s->cpu_sheaves);
}

__unsafe static inline struct slub_percpu_sheaves *__safec_nullable
__slub_pcs_reborrow(int *tok, struct slub_percpu_sheaves *pcs)
{
	(void)tok;
	return pcs;
}

__unsafe static inline struct slub_percpu_sheaves __percpu *__safec_nullable
__slub_alloc_cpu_sheaves(int *tok)
{
	(void)tok;
	return alloc_percpu(struct slub_percpu_sheaves);
}

__unsafe static inline struct slub_percpu_sheaves *
__slub_pcs_per_cpu_raw(const int *anchor, struct kmem_cache *s, int cpu)
{
	(void)anchor;
	return per_cpu_ptr(s->cpu_sheaves, cpu);
}
#define __slub_pcs_per_cpu(s, cpu) __slub_pcs_per_cpu_raw(&__slub_anchor, (s), (cpu))

__unsafe static inline void __slub_pcs_trylock_init(struct slub_percpu_sheaves *pcs)
{
	local_trylock_init(&pcs->lock);
}

__unsafe static inline void __slub_free_cpu_sheaves(struct kmem_cache *s)
{
	free_percpu((void __percpu *)s->cpu_sheaves);
}

static inline void
__slub_set_cpu_sheaves(struct kmem_cache *s, struct slub_percpu_sheaves __percpu *sheaves)
{
	__unsafe { s->cpu_sheaves = sheaves; }
}

static inline void
__slub_set_per_node_node(struct kmem_cache *s, int node, struct kmem_cache_node *n)
{
	__unsafe { s->per_node[node].node = n; }
}

static inline void
__slub_set_per_node_barn(struct kmem_cache *s, int node,
			 struct node_barn *__safec_nullable barn)
{
	__unsafe { s->per_node[node].barn = barn; }
}

__unsafe static inline struct kmem_cache *__safec_nullable
__slub_next_cache_raw(const int *anchor, struct kmem_cache *__safec_nullable pos)
{
	struct list_head *next = pos ? pos->list.next : slab_caches.next;

	(void)anchor;
	if (next == &slab_caches)
		return NULL;
	return list_entry(next, struct kmem_cache, list);
}
#define __slub_next_cache(pos)	__slub_next_cache_raw(&__slub_anchor, (pos))

#define __slub_for_each_cache(s)					\
	for ((s) = __slub_next_cache(NULL); (s); (s) = __slub_next_cache(s))

static inline void __slub_add_cache(struct kmem_cache *s)
{
	list_add(&s->list, &slab_caches);
}

__unsafe static inline void __slub_set_cache_name(struct kmem_cache *s, const char *name)
{
	s->name = name;
}

__unsafe static inline struct kmem_cache *__safec_nullable
__slub_kmalloc_cache_get_raw(const int *anchor, enum kmalloc_cache_type type, int idx)
{
	(void)anchor;
	return kmalloc_caches[type][idx];
}
#define __slub_kmalloc_cache_get(t, i) __slub_kmalloc_cache_get_raw(&__slub_anchor, (t), (i))

__unsafe static inline struct kmem_cache *__safec_nullable
__slub_kmem_cache_get_raw(const int *anchor)
{
	(void)anchor;
	return kmem_cache;
}
#define __slub_kmem_cache_get() __slub_kmem_cache_get_raw(&__slub_anchor)

__unsafe static inline void __slub_kmem_cache_set(struct kmem_cache *__safec_nullable kc)
{
	kmem_cache = kc;
}

static __always_inline void
__slub_init_ac(struct slab_alloc_context *ac, unsigned long caller_addr,
	       size_t orig_size, unsigned int alloc_flags,
	       struct list_lru *__safec_nullable lru)
{
	ac->caller_addr = caller_addr;
	ac->orig_size = orig_size;
	ac->alloc_flags = alloc_flags;
	ac->lru = lru;
}

__unsafe static inline void
__slub_kmsan_slab_alloc(const struct kmem_cache *s, void *obj, gfp_t flags)
{
	kmsan_slab_alloc((struct kmem_cache *)s, obj, flags);
}

__unsafe static inline void
__slub_kasan_unpoison_new_object(const struct kmem_cache *s, const void *obj)
{
	kasan_unpoison_new_object((struct kmem_cache *)s, (void *)obj);
}

__unsafe static inline void
__slub_kasan_poison_new_object(const struct kmem_cache *s, const void *obj)
{
	kasan_poison_new_object((struct kmem_cache *)s, (void *)obj);
}

__unsafe static inline void
__slub_trace_kmem_cache_alloc(unsigned long ip, const void *__safec_nullable obj,
			      const struct kmem_cache *s, gfp_t gfpflags, int node)
{
	trace_kmem_cache_alloc(ip, obj, s, gfpflags, node);
}

__unsafe static inline bool __slub_cache_needs_objcg(const struct kmem_cache *s)
{
	return cache_needs_objcg((struct kmem_cache *)s);
}

__unsafe static inline void *__slub_single __safec_nullable
__slub_kasan_kmalloc(void *obj, const struct kmem_cache *s, size_t size, gfp_t flags)
{
	return kasan_kmalloc((struct kmem_cache *)s, obj, size, flags);
}

__unsafe static inline struct node_barn *__safec_nullable
__slub_alloc_barn_node(int *tok, int node)
{
	(void)tok;
	return kmalloc_node(sizeof(struct node_barn), GFP_KERNEL, node);
}

__unsafe static inline void __slub_preempt_enable(void)
{
	preempt_enable();
}

__unsafe static inline void *__slub_kvmalloc_obj_start_rcu(struct rcu_head *head)
{
	return kvmalloc_obj_start_addr(head);
}

__unsafe static inline struct kmem_cache_node *__slub_obj_to_kcn(void *obj)
{
	return (struct kmem_cache_node *)obj;
}

__unsafe static inline void __slub_kmem_cache_free_node(struct kmem_cache *kcn,
						       struct kmem_cache_node *n)
{
	kmem_cache_free(kcn, (void *)n);
}

__unsafe static inline struct kmem_cache_node *__safec_nullable
__slub_alloc_node_cast(struct kmem_cache *kcn, gfp_t gfp, int node)
{
	return (struct kmem_cache_node *)kmem_cache_alloc_node(kcn, gfp, node);
}

__unsafe static inline struct kmem_cache_node *__safec_nullable
__slub_alloc_kcn_cast(struct kmem_cache *kcn, gfp_t gfp)
{
	return (struct kmem_cache_node *)kmem_cache_alloc(kcn, gfp);
}

__unsafe static inline struct kmem_cache *__safec_nullable
__slub_zalloc_cache_cast(struct kmem_cache *kc, gfp_t gfp)
{
	return (struct kmem_cache *)kmem_cache_zalloc(kc, gfp);
}

__unsafe static inline void *
__slub_llist_pos_to_obj(struct llist_node *pos)
{
	return (void *)pos;
}

__unsafe static inline struct node_notify *__slub_nn_from_arg(void *arg)
{
	return (struct node_notify *)arg;
}

__unsafe static inline freeptr_t __slub_read_freeptr(unsigned long addr)
{
	return *__unsafe_forge_single(freeptr_t *, addr);
}

__unsafe static inline void __slub_write_freeptr(unsigned long addr, freeptr_t fp)
{
	unsigned long reset_addr = (unsigned long)kasan_reset_tag(
		__unsafe_forge_single(void *, addr));

	*__unsafe_forge_single(freeptr_t *, reset_addr) = fp;
}

__unsafe static inline void *__safec_nullable _Static __slub_forge_void(unsigned long v)
{
	return v ? __unsafe_forge_single(void *, v) : NULL;
}

__unsafe static inline void __slub_write_orig_size(unsigned long addr, unsigned long orig_size)
{
	*__unsafe_forge_single(unsigned long *, addr) = orig_size;
}

__unsafe static inline unsigned long __slub_read_orig_size(unsigned long addr)
{
	return *__unsafe_forge_single(unsigned long *, addr);
}

__unsafe static inline bool __slub_want_init_on_free(const struct kmem_cache *s)
{
	return slab_want_init_on_free((struct kmem_cache *)s);
}

static inline struct list_head *__slub_list_next(const int *anchor,
						 const struct list_head *lh)
{
	(void)anchor;
	__unsafe { return lh->next; }
}

static inline struct llist_node *__safec_nullable
__slub_llist_next(const int *anchor, const struct llist_node *n)
{
	(void)anchor;
	__unsafe { return n->next; }
}

__unsafe static inline void
__slub_list_bulk_move_slabs(struct list_head *head, const struct slab *first,
			    const struct slab *last)
{
	list_bulk_move_tail(head, (struct list_head *)&first->slab_list,
			    (struct list_head *)&last->slab_list);
}

#define __slub_for_each_slab_safe(slab, tmp, head)			\
	for (struct list_head *__slub_pos = __slub_list_next(&__slub_anchor, (head)), \
	     *__slub_n = __slub_list_next(&__slub_anchor, __slub_pos);	\
	     ((slab) = __slab_from_list(__slub_pos)), (void)&(tmp),	\
	     __slub_pos != (head);					\
	     __slub_pos = __slub_n, __slub_n = __slub_list_next(&__slub_anchor, __slub_pos))

#define __slub_for_each_slab(slab, head)				\
	for (struct list_head *__slub_pos = __slub_list_next(&__slub_anchor, (head)); \
	     ((slab) = __slab_from_list(__slub_pos)),			\
	     __slub_pos != (head);					\
	     __slub_pos = __slub_list_next(&__slub_anchor, __slub_pos))

#define __slub_for_each_sheaf_safe(sheaf, tmp, head)			\
	for (struct list_head *__slub_pos = __slub_list_next(&__slub_anchor, (head)), \
	     *__slub_n = __slub_list_next(&__slub_anchor, __slub_pos);	\
	     ((sheaf) = __sheaf_from_barn(__slub_pos)), (void)&(tmp),	\
	     __slub_pos != (head);					\
	     __slub_pos = __slub_n, __slub_n = __slub_list_next(&__slub_anchor, __slub_pos))

#define __slub_llist_for_each_safe(pos, n, node)			\
	for ((pos) = (node), (n) = NULL;				\
	     (pos) && (((n) = __slub_llist_next(&__slub_anchor, (pos))), 1); \
	     (pos) = (n))
#else
#define __slub_single
typedef void *__slub_slot_t;
typedef void **__slub_slot_arr_t;
#define __slub_slot_init(p)			(p)
#define __slub_slot_get(slot)			(*(slot))
#define __slub_slot_get_nullable(slot)		(*(slot))
#define __slub_slot_set(slot, p)		(*(slot) = (p))
#define __slub_slot_copy_at(p, dst, src)	((p)[(dst)] = (p)[(src)])
#define __slub_slot_swap_at(p, a, b)		swap((p)[(a)], (p)[(b)])
#define __slub_copy_slots(dst, src, cnt)	memcpy((dst), (src), (cnt) * sizeof(*(dst)))
#define __slub_alloc_frozen_pages_nolock(nd, ord) alloc_frozen_pages_nolock(0, (nd), (ord))
#define __slub_slab_page(slab)			slab_page(slab)
#define __slub_slab_nid(slab)			slab_nid(slab)
#define __slub_slab_pgdat(slab)			slab_pgdat(slab)
#define __slub_slab_obj_exts(slab)		slab_obj_exts(slab)
#define __slub_obj_exts_in_object(slab)		obj_exts_in_object(slab)
#define __slub_obj_to_index(c, s, o)		obj_to_index((c), (s), (o))
#define __slub_kfree_sheaf_nolock(sh)		kfree_nolock(sh)
#define __slub_reborrow_sheaf_tok(tok, sh)	((void)(tok), (sh))
#define __slub_reborrow_sheaf(s, sh)		(sh)
#define __slub_reborrow_obj(own, obj)		((void)(own), (void *)(obj))
#define __slub_reborrow_obj_nullable(own, obj)	((void)(own), (void *)(obj))
#define __slub_reborrow_obj_tok(tok, obj)	((void)(tok), (void *)(obj))
#define __slub_kfree_sheaf(sh)			kfree(sh)
#define __slub_kfree_barn(b)			kfree(b)
#define __slub_iter_obj(tok, iter, off)		((void)(tok), __slub_void_add((iter)->start, (off)))
#define __barn_has_partial(barn)		(data_race((barn)->sheaf_partial) != NULL)
#define __slub_pcs_spare_tok(tok, pcs)		((void)(tok), __pcs_spare(pcs))
#define __slub_pcs_rcu_free_tok(tok, pcs)	((void)(tok), __pcs_rcu_free(pcs))
#define __slub_barn_sheaf_partial_tok(tok, b)	((void)(tok), __barn_sheaf_partial(b))
#define __slub_sheaf_first_barn_tok(tok, h)	((void)(tok), __sheaf_first_barn(h))
#define __slub_cache_needs_objcg(s)		cache_needs_objcg(s)
#define __slub_kasan_kmalloc(o, s, sz, fl)	kasan_kmalloc((s), (o), (sz), (fl))
#define __slub_alloc_frozen_pages(fl, ord)	alloc_frozen_pages((fl), (ord))
#define __slub_kasan_unpoison_new_object(s, o)	kasan_unpoison_new_object((s), (o))
#define __slub_kasan_poison_new_object(s, o)	kasan_poison_new_object((s), (o))
#define __slub_trace_kmem_cache_alloc(ip, o, s, g, n) trace_kmem_cache_alloc((ip), (o), (s), (g), (n))
#define __slub_preempt_enable()			preempt_enable()
#define __slub_kvmalloc_obj_start_rcu(h)	kvmalloc_obj_start_addr(h)
#define __slub_obj_to_kcn(o)			(o)
#define __slub_list_bulk_move_slabs(head, f, l)	list_bulk_move_tail((head), __slab_list(f), __slab_list(l))
#define __slub_llist_for_each_safe(pos, n, node) llist_for_each_safe((pos), (n), (node))
#define __slub_alloc_sheaf_mem(tok, sz, gfp, af) ((void)(tok), kmalloc_flags((sz), (gfp) | __GFP_ZERO, (af), NUMA_NO_NODE))
#define __slub_pcs_this_cpu(tok, s)		((void)(tok), this_cpu_ptr((s)->cpu_sheaves))
#define __slub_pcs_reborrow(tok, pcs)		((void)(tok), (pcs))
#define __slub_alloc_cpu_sheaves(tok)		((void)(tok), alloc_percpu(struct slub_percpu_sheaves))
#define __slub_alloc_barn_node(tok, node)	((void)(tok), kmalloc_node(sizeof(struct node_barn), GFP_KERNEL, (node)))
#define __sheaf_cache(sheaf)			((sheaf)->cache)
#define __pcs_main(pcs)				((pcs)->main)
#define __pcs_spare(pcs)			((pcs)->spare)
#define __pcs_rcu_free(pcs)			((pcs)->rcu_free)
#define __pcs_swap_main_spare(pcs)		swap((pcs)->main, (pcs)->spare)
#define __barn_sheaf_partial(barn)		((barn)->sheaf_partial)
#define __slub_slab_cache(slab)			((slab)->slab_cache)
#define __slub_slab_set_cache(slab, s)		((slab)->slab_cache = (s))
#define __slab_cache(slab)			((slab)->slab_cache)
#define __slab_set_cache(slab, s)		((slab)->slab_cache = (s))
#define __slub_void_add(p, off)			((void *)((char *)(p) + (off)))
#define __slub_void_sub(p, off)			((void *)((char *)(p) - (off)))
#define __slub_memset_off(base, off, c, len) \
	memset((void *)(base) + (off), (c), (len))
#define __slub_memset_no_sanitize_off(base, off, c, len) \
	memset_no_sanitize_memory((void *)(base) + (off), (c), (len))
#define __slub_memcpy_raw(dst, src, len)	memcpy((dst), (src), (len))
#define __slub_copy_kmem_cache(dst, src, sz)	memcpy((dst), (src), (sz))
#define __slub_memzero_explicit(p, len)		memzero_explicit((void *)(p), (len))
#define __slub_ptr_diff(a, b)			((unsigned long)((const char *)(a) - (const char *)(b)))
#define __slub_bug()				BUG()
#define __slub_bug_on(cond)			BUG_ON(cond)
#define __slub_ret_ip()				_RET_IP_
#define __slub_this_ip()			_THIS_IP_
#define __slub_ret_addr0()			__builtin_return_address(0)
#define __slub_virt_to_page(p)			virt_to_page(p)
#define __slub_zero_ptr()			ZERO_SIZE_PTR
#define __slub_zero_or_null(p)			ZERO_OR_NULL_PTR(p)
#define __slub_is_zero_ptr(p)			((p) == ZERO_SIZE_PTR)
#define __slub_mark_sheaf_codetag_empty(sheaf)	mark_obj_codetag_empty(sheaf)
#define __slub_pcs_trylock(s)			local_trylock(&(s)->cpu_sheaves->lock)
#define __slub_pcs_lock(s)			local_lock(&(s)->cpu_sheaves->lock)
#define __slub_pcs_unlock(s)			local_unlock(&(s)->cpu_sheaves->lock)
#define __slub_pcs_lockdep_assert_held(s)	slab_lockdep_assert_held(this_cpu_ptr(&(s)->cpu_sheaves->lock))
#define __slub_pcs_per_cpu(s, cpu)		per_cpu_ptr((s)->cpu_sheaves, (cpu))
#define __slub_pcs_trylock_init(pcs)		local_trylock_init(&(pcs)->lock)
#define __slub_free_cpu_sheaves(s)		free_percpu((s)->cpu_sheaves)
#define __slub_set_cpu_sheaves(s, sh)		((s)->cpu_sheaves = (sh))
#define __slub_set_per_node_node(s, nd, n)	((s)->per_node[(nd)].node = (n))
#define __slub_set_per_node_barn(s, nd, b)	((s)->per_node[(nd)].barn = (b))
#define __slub_for_each_cache(s)		list_for_each_entry((s), &slab_caches, list)
#define __slub_add_cache(s)			list_add(&(s)->list, &slab_caches)
#define __slub_set_cache_name(s, nm)		((s)->name = (nm))
#define __slub_kmalloc_cache_get(t, i)		(kmalloc_caches[(t)][(i)])
#define __slub_kmem_cache_get()			(kmem_cache)
#define __slub_kmem_cache_set(kc)		(kmem_cache = (kc))
#define __slub_kmsan_slab_alloc(s, obj, fl)	kmsan_slab_alloc((s), (obj), (fl))
#define __slub_kmem_cache_free_node(kcn, n)	kmem_cache_free((kcn), (n))
#define __slub_alloc_node_cast(kcn, gfp, nd)	kmem_cache_alloc_node((kcn), (gfp), (nd))
#define __slub_alloc_kcn_cast(kcn, gfp)		kmem_cache_alloc((kcn), (gfp))
#define __slub_zalloc_cache_cast(kc, gfp)	kmem_cache_zalloc((kc), (gfp))
#define __slub_llist_pos_to_obj(pos)		((void *)(pos))
#define __slub_nn_from_arg(arg)			((struct node_notify *)(arg))
#define __slub_want_init_on_free(s)		slab_want_init_on_free((struct kmem_cache *)(s))
#define __slub_init_ac(ac, ca, os, af, l)	do { \
	(ac)->caller_addr = (ca);		     \
	(ac)->orig_size = (os);			     \
	(ac)->alloc_flags = (af);		     \
	(ac)->lru = (l);			     \
} while (0)
#define __slab_freelist(slab)			((slab)->freelist)
#define __slab_set_freelist(slab, fp)		((slab)->freelist = (fp))
#define __slab_counters(slab)			((slab)->counters)
#define __slab_counters_ptr(slab)		(&(slab)->counters)
#define __slab_set_counters(slab, c)		((slab)->counters = (c))
#define __slab_inuse(slab)			((slab)->inuse)
#define __slab_set_inuse(slab, v)		((slab)->inuse = (v))
#define __slab_add_inuse(slab, d)		((slab)->inuse += (d))
#define __slab_objects(slab)			((slab)->objects)
#define __slab_set_objects(slab, v)		((slab)->objects = (v))
#define __slab_set_obj_exts_needs_objcg(slab, v) ((slab)->obj_exts_needs_objcg = (v))
#define __slab_list(slab)			(&(slab)->slab_list)
#define __slab_rcu(slab)			(&(slab)->rcu_head)
#define __slab_from_list(lh)			container_of((lh), struct slab, slab_list)
#define __slab_from_rcu(rh)			container_of((rh), struct slab, rcu_head)
#define __fc_freelist(fc)			((fc)->freelist)
#define __fc_set_freelist(fc, fp)		((fc)->freelist = (fp))
#define __fc_counters(fc)			((fc)->counters)
#define __fc_set_counters(fc, c)		((fc)->counters = (c))
#define __fc_inuse(fc)				((fc)->inuse)
#define __fc_set_inuse(fc, v)			((fc)->inuse = (v))
#define __fc_add_inuse(fc, d)			((fc)->inuse += (d))
#define __fc_objects(fc)			((fc)->objects)
#define __fc_frozen(fc)				((fc)->frozen)
#define __sheaf_rcu(sheaf)			(&(sheaf)->rcu_head)
#define __sheaf_barn(sheaf)			(&(sheaf)->barn_list)
#define __sheaf_llnode(sheaf)			(&(sheaf)->llnode)
#define __sheaf_capacity(sheaf)			((sheaf)->capacity)
#define __sheaf_set_capacity(sheaf, cap)	((sheaf)->capacity = (cap))
#define __sheaf_pfmemalloc(sheaf)		((sheaf)->pfmemalloc)
#define __sheaf_set_pfmemalloc(sheaf, v)	((sheaf)->pfmemalloc = (v))
#define __sheaf_from_rcu(rh)			container_of((rh), struct slab_sheaf, rcu_head)
#define __sheaf_from_llnode(ll)			container_of((ll), struct slab_sheaf, llnode)
#define __sheaf_first_barn(head)		list_first_entry((head), struct slab_sheaf, barn_list)
#define __sheaf_err_ptr(err)			ERR_PTR(err)
#define __sheaf_objs(sheaf, cap)		((sheaf)->objects)
#define __sheaf_size_bytes(cap)			struct_size_t(struct slab_sheaf, objects, (cap))
#define __slub_obj_array(p, count)		(p)
#define __slub_clear_page_mapping(page)		((page)->mapping = NULL)
#define __slub_clear_cpu_sheaves(s)		((s)->cpu_sheaves = NULL)
#define __slub_clear_pcs_main(pcs)		((pcs)->main = NULL)
#define __slub_clear_per_node_node(s, node)	((s)->per_node[(node)].node = NULL)
#define __slub_unconst_obj(p)			((void *)(p))
#define __slub_for_each_slab_safe(slab, tmp, head) \
	list_for_each_entry_safe((slab), (tmp), (head), slab_list)
#define __slub_for_each_slab(slab, head) \
	list_for_each_entry((slab), (head), slab_list)
#define __slub_for_each_sheaf_safe(sheaf, tmp, head) \
	list_for_each_entry_safe((sheaf), (tmp), (head), barn_list)
#endif

/*
 * Iterator over all nodes. The body will be executed for each node that has
 * a kmem_cache_node structure allocated (which is true for all online nodes)
 */
#define for_each_kmem_cache_node(__s, __node, __n) \
	for (__node = 0; __node < nr_node_ids; __node++) \
		 if ((__n = get_node(__s, __node)))

/*
 * Tracks for which NUMA nodes we have kmem_cache_nodes allocated.
 * Corresponds to node_state[N_MEMORY], but can temporarily
 * differ during memory hotplug/hotremove operations.
 * Protected by slab_mutex.
 */
__unsafe static nodemask_t slab_nodes;

/*
 * Similar to slab_nodes but for where we have node_barn allocated.
 * Corresponds to N_ONLINE nodes.
 */
__unsafe static nodemask_t slab_barn_nodes;

/*
 * Workqueue used for flushing cpu and kfree_rcu sheaves, and cache for
 * kmem_cache_node allocations.
 */
__unsafe static struct {
	struct workqueue_struct *_Unchecked __safec_nullable flushwq;
	struct kmem_cache *_Unchecked __safec_nullable kmem_cache_node;
} slub_globals;

#ifdef __SAFE_C__
static inline struct kmem_cache *__safec_nullable
__slub_kcn_get_raw(const int *anchor)
{
	(void)anchor;
	__unsafe { return slub_globals.kmem_cache_node; }
}
#define __slub_kcn_get()	__slub_kcn_get_raw(&__slub_anchor)

static inline struct workqueue_struct *_Static __safec_nullable
__slub_flushwq_get(void)
{
	__unsafe { return slub_globals.flushwq; }
}

static inline void
__slub_flushwq_set(struct workqueue_struct *__safec_nullable wq)
{
	__unsafe { slub_globals.flushwq = wq; }
}
#else
#define __slub_kcn_get()	(slub_globals.kmem_cache_node)
#define __slub_flushwq_get()	(slub_globals.flushwq)
#define __slub_flushwq_set(wq)	(slub_globals.flushwq = (wq))
#endif

struct slub_flush_work {
	struct work_struct work;
	struct kmem_cache *_Unchecked s;
	bool skip;
};

#ifdef __SAFE_C__
static inline struct kmem_cache *__sfw_cache(const struct slub_flush_work *sfw)
{
	__unsafe { return sfw->s; }
}

__unsafe static inline struct slub_flush_work *__slub_sfw_from_work(struct work_struct *w)
{
	return container_of(w, struct slub_flush_work, work);
}
#else
static inline struct kmem_cache *__sfw_cache(const struct slub_flush_work *sfw)
{
	return sfw->s;
}

static inline struct slub_flush_work *__slub_sfw_from_work(struct work_struct *w)
{
	return container_of(w, struct slub_flush_work, work);
}
#endif

__unsafe static DEFINE_MUTEX(flush_lock);
__unsafe static DEFINE_PER_CPU(struct slub_flush_work, slub_flush);

#ifdef __SAFE_C__
__unsafe static inline struct slub_flush_work *
__slub_flush_percpu(int *tok, unsigned int cpu)
{
	(void)tok;
	return &per_cpu(slub_flush, cpu);
}
#else
static inline struct slub_flush_work *__slub_flush_percpu(int *tok, unsigned int cpu)
{
	(void)tok;
	return &per_cpu(slub_flush, cpu);
}
#endif

/********************************************************************
 * 			Core slab cache functions
 *******************************************************************/

/*
 * Returns freelist pointer (ptr). With hardening, this is obfuscated
 * with an XOR of the address where the pointer is held and a per-cache
 * random number.
 */
static inline freeptr_t freelist_ptr_encode(const struct kmem_cache *s,
					    void *__safec_nullable ptr, unsigned long ptr_addr)
{
	unsigned long encoded;

#ifdef CONFIG_SLAB_FREELIST_HARDENED
	encoded = (unsigned long)ptr ^ s->random ^ swab(ptr_addr);
#else
	encoded = (unsigned long)ptr;
#endif
	return (freeptr_t){.v = encoded};
}

static inline void *__safec_nullable freelist_ptr_decode(const struct kmem_cache *s,
					freeptr_t ptr, unsigned long ptr_addr)
{
	unsigned long v;

#ifdef CONFIG_SLAB_FREELIST_HARDENED
	v = ptr.v ^ s->random ^ swab(ptr_addr);
#else
	v = ptr.v;
#endif
#ifdef __SAFE_C__
	return __slub_forge_void(v);
#else
	return (void *)v;
#endif
}

static inline void *__safec_nullable get_freepointer(struct kmem_cache *s, void *object)
{
	unsigned long ptr_addr;
	freeptr_t p;

	object = kasan_reset_tag(object);
	ptr_addr = (unsigned long)object + s->offset;
#ifdef __SAFE_C__
	p = __slub_read_freeptr(ptr_addr);
#else
	p = *(freeptr_t *)ptr_addr;
#endif
	return freelist_ptr_decode(s, p, ptr_addr);
}

static inline void set_freepointer(struct kmem_cache *s, void *object, void *__safec_nullable fp)
{
	unsigned long freeptr_addr = (unsigned long)object + s->offset;

#ifdef CONFIG_SLAB_FREELIST_HARDENED
	__slub_bug_on(object == fp); /* naive detection of double free or corruption */
#endif

#ifdef __SAFE_C__
	__slub_write_freeptr(freeptr_addr, freelist_ptr_encode(s, fp, freeptr_addr));
#else
	freeptr_addr = (unsigned long)kasan_reset_tag((void *)freeptr_addr);
	*(freeptr_t *)freeptr_addr = freelist_ptr_encode(s, fp, freeptr_addr);
#endif
}

/*
 * See comment in calculate_sizes().
 */
static inline bool freeptr_outside_object(const struct kmem_cache *s)
{
	return s->offset >= s->inuse;
}

/*
 * Return offset of the end of info block which is inuse + free pointer if
 * not overlapping with object.
 */
static inline unsigned int get_info_end(struct kmem_cache *s)
{
	if (freeptr_outside_object(s))
		return s->inuse + sizeof(void *);
	else
		return s->inuse;
}

/* Loop over all objects in a slab */
#ifdef __SAFE_C__
#define for_each_object(__p, __s, __addr, __objects) \
	for (__p = fixup_red_left(__s, __addr); \
		(unsigned long)(__p) < (unsigned long)(__addr) + (unsigned long)(__objects) * (__s)->size; \
		__p = __slub_void_add(__p, (__s)->size))
#else
#define for_each_object(__p, __s, __addr, __objects) \
	for (__p = fixup_red_left(__s, __addr); \
		__p < (__addr) + (__objects) * (__s)->size; \
		__p += (__s)->size)
#endif

static inline unsigned int order_objects(unsigned int order, unsigned int size)
{
	return ((unsigned int)PAGE_SIZE << order) / size;
}

static inline struct kmem_cache_order_objects oo_make(unsigned int order,
		unsigned int size)
{
	struct kmem_cache_order_objects x = {
		(order << OO_SHIFT) + order_objects(order, size)
	};

	return x;
}

static inline unsigned int oo_order(struct kmem_cache_order_objects x)
{
	return x.x >> OO_SHIFT;
}

static inline unsigned int oo_objects(struct kmem_cache_order_objects x)
{
	return x.x & OO_MASK;
}

/*
 * If network-based swap is enabled, slub must keep track of whether memory
 * were allocated from pfmemalloc reserves.
 */
static inline bool slab_test_pfmemalloc(const struct slab *slab)
{
	return test_bit(SL_pfmemalloc, &slab->flags.f);
}

static inline void slab_set_pfmemalloc(struct slab *slab)
{
	set_bit(SL_pfmemalloc, &slab->flags.f);
}

static inline void __slab_clear_pfmemalloc(struct slab *slab)
{
	__clear_bit(SL_pfmemalloc, &slab->flags.f);
}

/*
 * Per slab locking using the pagelock
 */
static __always_inline void slab_lock(struct slab *slab)
{
	bit_spin_lock(SL_locked, &slab->flags.f);
}

static __always_inline void slab_unlock(struct slab *slab)
{
	bit_spin_unlock(SL_locked, &slab->flags.f);
}

static inline bool
__update_freelist_fast(struct slab *slab, struct freelist_counters *old,
		       struct freelist_counters *new)
{
#ifdef system_has_freelist_aba
#ifdef __SAFE_C__
	bool ret;

	__unsafe {
		ret = try_cmpxchg_freelist(&slab->freelist_counters,
					   &old->freelist_counters,
					   new->freelist_counters);
	}
	return ret;
#else
	return try_cmpxchg_freelist(&slab->freelist_counters,
				    &old->freelist_counters,
				    new->freelist_counters);
#endif
#else
	return false;
#endif
}

static inline bool
__update_freelist_slow(struct slab *slab, struct freelist_counters *old,
		       struct freelist_counters *new)
{
	bool ret = false;

	slab_lock(slab);
	if (__slab_freelist(slab) == __fc_freelist(old) &&
	    __slab_counters(slab) == __fc_counters(old)) {
		__slab_set_freelist(slab, __fc_freelist(new));
		/* prevent tearing for the read in get_partial_node_bulk() */
		WRITE_ONCE(*__slab_counters_ptr(slab), __fc_counters(new));
		ret = true;
	}
	slab_unlock(slab);

	return ret;
}

/*
 * Interrupts must be disabled (for the fallback code to work right), typically
 * by an _irqsave() lock variant. On PREEMPT_RT the preempt_disable(), which is
 * part of bit_spin_lock(), is sufficient because the policy is not to allow any
 * allocation/ free operation in hardirq context. Therefore nothing can
 * interrupt the operation.
 */
static inline bool __slab_update_freelist(struct kmem_cache *s, struct slab *slab,
		struct freelist_counters *old, struct freelist_counters *new, const char *n)
{
	bool ret;

	if (!IS_ENABLED(CONFIG_PREEMPT_RT))
		lockdep_assert_irqs_disabled();

	if (s->flags & __CMPXCHG_DOUBLE)
		ret = __update_freelist_fast(slab, old, new);
	else
		ret = __update_freelist_slow(slab, old, new);

	if (likely(ret))
		return true;

	cpu_relax();
	stat(s, CMPXCHG_DOUBLE_FAIL);

#ifdef SLUB_DEBUG_CMPXCHG
	pr_info("%s %s: cmpxchg double redo ", n, s->name);
#endif

	return false;
}

static inline bool slab_update_freelist(struct kmem_cache *s, struct slab *slab,
		struct freelist_counters *old, struct freelist_counters *new, const char *n)
{
	bool ret;

	if (s->flags & __CMPXCHG_DOUBLE) {
		ret = __update_freelist_fast(slab, old, new);
	} else {
		unsigned long flags;

		local_irq_save(flags);
		ret = __update_freelist_slow(slab, old, new);
		local_irq_restore(flags);
	}
	if (likely(ret))
		return true;

	cpu_relax();
	stat(s, CMPXCHG_DOUBLE_FAIL);

#ifdef SLUB_DEBUG_CMPXCHG
	pr_info("%s %s: cmpxchg double redo ", n, s->name);
#endif

	return false;
}

/*
 * kmalloc caches has fixed sizes (mostly power of 2), and kmalloc() API
 * family will round up the real request size to these fixed ones, so
 * there could be an extra area than what is requested. Save the original
 * request size in the meta data area, for better debug and sanity check.
 */
static inline void set_orig_size(struct kmem_cache *s,
				void *object, unsigned long orig_size)
{
	void *__slub_single p = kasan_reset_tag(object);

	if (!slub_debug_orig_size(s))
		return;

#ifdef __SAFE_C__
	__slub_write_orig_size((unsigned long)p + get_info_end(s) + sizeof(struct track) * 2,
			       orig_size);
#else
	p += get_info_end(s);
	p += sizeof(struct track) * 2;

	*(unsigned long *)p = orig_size;
#endif
}

static inline unsigned long get_orig_size(struct kmem_cache *s, void *object)
{
	void *__slub_single p = kasan_reset_tag(object);

	if (is_kfence_address(object))
		return kfence_ksize(object);

	if (!slub_debug_orig_size(s))
		return s->object_size;

#ifdef __SAFE_C__
	return __slub_read_orig_size((unsigned long)p + get_info_end(s) + sizeof(struct track) * 2);
#else
	p += get_info_end(s);
	p += sizeof(struct track) * 2;

	return *(unsigned long *)p;
#endif
}

#ifdef CONFIG_SLAB_OBJ_EXT

/*
 * Check if memory cgroup or memory allocation profiling is enabled.
 * If enabled, SLUB tries to reduce memory overhead of accounting
 * slab objects. If neither is enabled when this function is called,
 * the optimization is simply skipped to avoid affecting caches that do not
 * need slabobj_ext metadata.
 *
 * However, this may disable optimization when memory cgroup or memory
 * allocation profiling is used, but slabs are created too early
 * even before those subsystems are initialized.
 */
static inline bool need_slab_obj_exts(struct kmem_cache *s)
{
	if (s->flags & SLAB_NO_OBJ_EXT)
		return false;

	if (memcg_kmem_online() && (s->flags & SLAB_ACCOUNT))
		return true;

	if (mem_alloc_profiling_enabled())
		return true;

	return false;
}

static inline unsigned int obj_exts_size_in_slab(struct slab *slab)
{
	return slab_obj_ext_size(slab) * slab->objects;
}

static inline unsigned long obj_exts_offset_in_slab(struct kmem_cache *s,
						    struct slab *slab)
{
	unsigned long objext_offset;

	objext_offset = s->size * slab->objects;
	objext_offset = ALIGN(objext_offset, sizeof(struct slabobj_ext));
	return objext_offset;
}

static inline bool obj_exts_fit_within_slab_leftover(struct kmem_cache *s,
						     struct slab *slab)
{
	unsigned long objext_offset = obj_exts_offset_in_slab(s, slab);
	unsigned long objext_size = obj_exts_size_in_slab(slab);

	return objext_offset + objext_size <= slab_size(slab);
}

static inline bool obj_exts_in_slab(struct kmem_cache *s, struct slab *slab)
{
	unsigned long obj_exts;
	unsigned long start;
	unsigned long end;

	obj_exts = slab_obj_exts(slab);
	if (!obj_exts)
		return false;

	start = (unsigned long)slab_address(slab);
	end = start + slab_size(slab);
	return (obj_exts >= start) && (obj_exts < end);
}
#else
static inline bool need_slab_obj_exts(struct kmem_cache *s)
{
	return false;
}

static inline unsigned int obj_exts_size_in_slab(struct slab *slab)
{
	return 0;
}

static inline unsigned long obj_exts_offset_in_slab(struct kmem_cache *s,
						    struct slab *slab)
{
	return 0;
}

static inline bool obj_exts_fit_within_slab_leftover(struct kmem_cache *s,
						     struct slab *slab)
{
	return false;
}

static inline bool obj_exts_in_slab(struct kmem_cache *s, struct slab *slab)
{
	return false;
}

#endif

#if defined(CONFIG_SLAB_OBJ_EXT) && defined(CONFIG_64BIT)
static unsigned int obj_exts_offset_in_object(struct kmem_cache *s)
{
	unsigned int offset = get_info_end(s);

	if (kmem_cache_debug_flags(s, SLAB_STORE_USER))
		offset += sizeof(struct track) * 2;

	if (slub_debug_orig_size(s))
		offset += sizeof(unsigned long);

	offset += kasan_metadata_size(s, false);

	return offset;
}

static inline void slab_set_obj_exts_in_object(struct slab *slab)
{
	slab->obj_exts_in_object = 1;
}
#else
static inline unsigned int obj_exts_offset_in_object(struct kmem_cache *s)
{
	return 0;
}

static inline void slab_set_obj_exts_in_object(struct slab *slab)
{
}
#endif

/*
 * A no-op function used to attach kprobe handlers in slub_kunit tests.
 * The barrier is needed to prevent the compiler from optimizing out callsites.
 */
#if defined(CONFIG_DEBUG_VM) || defined(CONFIG_PROVE_LOCKING)
static noinline void slab_attach_kprobe_locked(void)
{
	barrier();
}
#else
static inline void slab_attach_kprobe_locked(void) { }
#endif

#define slab_lockdep_assert_held(lock) do {	\
	lockdep_assert_held(lock);		\
	slab_attach_kprobe_locked();	\
} while (0)

#ifdef __SAFE_C__
__unsafe static inline void __slub_pcs_lockdep_assert_held(struct kmem_cache *s)
{
	slab_lockdep_assert_held(this_cpu_ptr(&s->cpu_sheaves->lock));
}
#endif

#ifdef CONFIG_SLUB_DEBUG

/*
 * For debugging context when we want to check if the struct slab pointer
 * appears to be valid.
 */
static inline bool validate_slab_ptr(struct slab *slab)
{
	return PageSlab(slab_page(slab));
}

static unsigned long object_map[BITS_TO_LONGS(MAX_OBJS_PER_PAGE)];
static DEFINE_SPINLOCK(object_map_lock);

static void __fill_map(unsigned long *obj_map, struct kmem_cache *s,
		       struct slab *slab)
{
	void *addr = slab_address(slab);
	void *p;

	bitmap_zero(obj_map, slab->objects);

	for (p = slab->freelist; p; p = get_freepointer(s, p))
		set_bit(__obj_to_index(s, addr, p), obj_map);
}

#if IS_ENABLED(CONFIG_KUNIT)
static bool slab_add_kunit_errors(void)
{
	struct kunit_resource *resource;

	if (!kunit_get_current_test())
		return false;

	resource = kunit_find_named_resource(current->kunit_test, "slab_errors");
	if (!resource)
		return false;

	(*(int *)resource->data)++;
	kunit_put_resource(resource);
	return true;
}

bool slab_in_kunit_test(void)
{
	struct kunit_resource *resource;

	if (!kunit_get_current_test())
		return false;

	resource = kunit_find_named_resource(current->kunit_test, "slab_errors");
	if (!resource)
		return false;

	kunit_put_resource(resource);
	return true;
}
#else
static inline bool slab_add_kunit_errors(void) { return false; }
#endif

static inline unsigned int size_from_object(struct kmem_cache *s)
{
	if (s->flags & SLAB_RED_ZONE)
		return s->size - s->red_left_pad;

	return s->size;
}

static inline void *restore_red_left(struct kmem_cache *s, void *p)
{
	if (s->flags & SLAB_RED_ZONE)
		p -= s->red_left_pad;

	return p;
}

/*
 * Debug settings:
 */
#if defined(CONFIG_SLUB_DEBUG_ON)
static slab_flags_t slub_debug = DEBUG_DEFAULT_FLAGS;
#else
static slab_flags_t slub_debug;
#endif

static const char *slub_debug_string __ro_after_init;
static int disable_higher_order_debug;

/*
 * Object debugging
 */

/* Verify that a pointer has an address that is valid within a slab page */
static inline int check_valid_pointer(struct kmem_cache *s,
				struct slab *slab, void *object)
{
	void *base;

	if (!object)
		return 1;

	base = slab_address(slab);
	object = kasan_reset_tag(object);
	object = restore_red_left(s, object);
	if (object < base || object >= base + slab->objects * s->size ||
		(object - base) % s->size) {
		return 0;
	}

	return 1;
}

static void print_section(char *level, char *text, u8 *addr,
			  unsigned int length)
{
	metadata_access_enable();
	print_hex_dump(level, text, DUMP_PREFIX_ADDRESS,
			16, 1, kasan_reset_tag((void *)addr), length, 1);
	metadata_access_disable();
}

static struct track *get_track(struct kmem_cache *s, void *object,
	enum track_item alloc)
{
	struct track *p;

	p = object + get_info_end(s);

	return kasan_reset_tag(p + alloc);
}

#ifdef CONFIG_STACKDEPOT
static noinline depot_stack_handle_t set_track_prepare(gfp_t gfp_flags)
{
	depot_stack_handle_t handle;
	unsigned long entries[TRACK_ADDRS_COUNT];
	unsigned int nr_entries;

	nr_entries = stack_trace_save(entries, ARRAY_SIZE(entries), 3);
	handle = stack_depot_save(entries, nr_entries, gfp_flags);

	return handle;
}
#else
static inline depot_stack_handle_t set_track_prepare(gfp_t gfp_flags)
{
	return 0;
}
#endif

static void set_track_update(struct kmem_cache *s, void *object,
			     enum track_item alloc, unsigned long addr,
			     depot_stack_handle_t handle)
{
	struct track *p = get_track(s, object, alloc);

#ifdef CONFIG_STACKDEPOT
	p->handle = handle;
#endif
	p->addr = addr;
	p->cpu = raw_smp_processor_id();
	p->pid = current->pid;
	p->when = jiffies;
}

static __always_inline void set_track(struct kmem_cache *s, void *object,
				      enum track_item alloc, unsigned long addr, gfp_t gfp_flags)
{
	depot_stack_handle_t handle = set_track_prepare(gfp_flags);

	set_track_update(s, object, alloc, addr, handle);
}

static void init_tracking(struct kmem_cache *s, void *object)
{
	struct track *p;

	if (!(s->flags & SLAB_STORE_USER))
		return;

	p = get_track(s, object, TRACK_ALLOC);
	memset(p, 0, 2*sizeof(struct track));
}

static void print_track(const char *s, struct track *t, unsigned long pr_time)
{
	depot_stack_handle_t handle __maybe_unused;

	if (!t->addr)
		return;

	pr_err("%s in %pS age=%lu cpu=%u pid=%d\n",
	       s, (void *)t->addr, pr_time - t->when, t->cpu, t->pid);
#ifdef CONFIG_STACKDEPOT
	handle = READ_ONCE(t->handle);
	if (handle)
		stack_depot_print(handle);
	else
		pr_err("object allocation/free stack trace missing\n");
#endif
}

void print_tracking(struct kmem_cache *s, void *object)
{
	unsigned long pr_time = jiffies;
	if (!(s->flags & SLAB_STORE_USER))
		return;

	print_track("Allocated", get_track(s, object, TRACK_ALLOC), pr_time);
	print_track("Freed", get_track(s, object, TRACK_FREE), pr_time);
}

static void print_slab_info(const struct slab *slab)
{
	pr_err("Slab 0x%p objects=%u used=%u fp=0x%p flags=%pGp\n",
	       slab, __slab_objects(slab), __slab_inuse(slab), __slab_freelist(slab),
	       &slab->flags.f);
}

void skip_orig_size_check(struct kmem_cache *s, const void *object)
{
	set_orig_size(s, (void *)object, s->object_size);
}

static void __slab_bug(struct kmem_cache *s, const char *fmt, va_list argsp)
{
	struct va_format vaf;
	va_list args;

	va_copy(args, argsp);
	vaf.fmt = fmt;
	vaf.va = &args;
	pr_err("=============================================================================\n");
	pr_err("BUG %s (%s): %pV\n", s ? s->name : "<unknown>", print_tainted(), &vaf);
	pr_err("-----------------------------------------------------------------------------\n\n");
	va_end(args);
}

static void slab_bug(struct kmem_cache *s, const char *fmt, ...)
{
	va_list args;

	va_start(args, fmt);
	__slab_bug(s, fmt, args);
	va_end(args);
}

__printf(2, 3)
static void slab_fix(struct kmem_cache *s, const char *fmt, ...)
{
	struct va_format vaf;
	va_list args;

	if (slab_add_kunit_errors())
		return;

	va_start(args, fmt);
	vaf.fmt = fmt;
	vaf.va = &args;
	pr_err("FIX %s: %pV\n", s->name, &vaf);
	va_end(args);
}

static void print_trailer(struct kmem_cache *s, struct slab *slab, u8 *p)
{
	unsigned int off;	/* Offset of last byte */
	u8 *addr = slab_address(slab);

	print_tracking(s, p);

	print_slab_info(slab);

	pr_err("Object 0x%p @offset=%tu fp=0x%p\n\n",
	       p, p - addr, get_freepointer(s, p));

	if (s->flags & SLAB_RED_ZONE)
		print_section(KERN_ERR, "Redzone  ", p - s->red_left_pad,
			      s->red_left_pad);
	else if (p > addr + 16)
		print_section(KERN_ERR, "Bytes b4 ", p - 16, 16);

	print_section(KERN_ERR,         "Object   ", p,
		      min_t(unsigned int, s->object_size, PAGE_SIZE));
	if (s->flags & SLAB_RED_ZONE)
		print_section(KERN_ERR, "Redzone  ", p + s->object_size,
			s->inuse - s->object_size);

	off = get_info_end(s);

	if (s->flags & SLAB_STORE_USER)
		off += 2 * sizeof(struct track);

	if (slub_debug_orig_size(s))
		off += sizeof(unsigned long);

	off += kasan_metadata_size(s, false);

	if (obj_exts_in_object(slab))
		off += slab_obj_ext_size(slab);

	if (off != size_from_object(s))
		/* Beginning of the filler is the free pointer */
		print_section(KERN_ERR, "Padding  ", p + off,
			      size_from_object(s) - off);
}

static void object_err(struct kmem_cache *s, struct slab *slab,
			u8 *object, const char *reason)
{
	if (slab_add_kunit_errors())
		return;

	slab_bug(s, reason);
	if (!object || !check_valid_pointer(s, slab, object)) {
		print_slab_info(slab);
		pr_err("Invalid pointer 0x%p\n", object);
	} else {
		print_trailer(s, slab, object);
	}
	add_taint(TAINT_BAD_PAGE, LOCKDEP_NOW_UNRELIABLE);

	WARN_ON(1);
}

static void __slab_err(struct slab *slab)
{
	if (slab_in_kunit_test())
		return;

	print_slab_info(slab);
	add_taint(TAINT_BAD_PAGE, LOCKDEP_NOW_UNRELIABLE);

	WARN_ON(1);
}

static __printf(3, 4) void slab_err(struct kmem_cache *s, struct slab *slab,
			const char *fmt, ...)
{
	va_list args;

	if (slab_add_kunit_errors())
		return;

	va_start(args, fmt);
	__slab_bug(s, fmt, args);
	va_end(args);

	__slab_err(slab);
}

static void init_object(struct kmem_cache *s, void *object, u8 val)
{
	u8 *p = kasan_reset_tag(object);
	unsigned int poison_size = s->object_size;

	if (s->flags & SLAB_RED_ZONE) {
		/*
		 * Here and below, avoid overwriting the KMSAN shadow. Keeping
		 * the shadow makes it possible to distinguish uninit-value
		 * from use-after-free.
		 */
		memset_no_sanitize_memory(p - s->red_left_pad, val,
					  s->red_left_pad);

		if (slub_debug_orig_size(s) && val == SLUB_RED_ACTIVE) {
			/*
			 * Redzone the extra allocated space by kmalloc than
			 * requested, and the poison size will be limited to
			 * the original request size accordingly.
			 */
			poison_size = get_orig_size(s, object);
		}
	}

	if (s->flags & __OBJECT_POISON) {
		memset_no_sanitize_memory(p, POISON_FREE, poison_size - 1);
		memset_no_sanitize_memory(p + poison_size - 1, POISON_END, 1);
	}

	if (s->flags & SLAB_RED_ZONE)
		memset_no_sanitize_memory(p + poison_size, val,
					  s->inuse - poison_size);
}

static void restore_bytes(struct kmem_cache *s, const char *message, u8 data,
						void *from, void *to)
{
	slab_fix(s, "Restoring %s 0x%p-0x%p=0x%x", message, from, to - 1, data);
	memset(from, data, to - from);
}

#ifdef CONFIG_KMSAN
#define pad_check_attributes noinline __no_kmsan_checks
#else
#define pad_check_attributes
#endif

static pad_check_attributes int
check_bytes_and_report(struct kmem_cache *s, struct slab *slab,
		       u8 *object, const char *what, u8 *start, unsigned int value,
		       unsigned int bytes, bool slab_obj_print)
{
	u8 *fault;
	u8 *end;
	u8 *addr = slab_address(slab);

	metadata_access_enable();
	fault = memchr_inv(kasan_reset_tag(start), value, bytes);
	metadata_access_disable();
	if (!fault)
		return 1;

	end = start + bytes;
	while (end > fault && end[-1] == value)
		end--;

	if (slab_add_kunit_errors())
		goto skip_bug_print;

	pr_err("[%s overwritten] 0x%p-0x%p @offset=%tu. First byte 0x%x instead of 0x%x\n",
	       what, fault, end - 1, fault - addr, fault[0], value);

	if (slab_obj_print)
		object_err(s, slab, object, "Object corrupt");

skip_bug_print:
	restore_bytes(s, what, value, fault, end);
	return 0;
}

/*
 * Object field layout:
 *
 * [Left redzone padding] (if SLAB_RED_ZONE)
 *   - Field size: s->red_left_pad
 *   - Immediately precedes each object when SLAB_RED_ZONE is set.
 *   - Filled with 0xbb (SLUB_RED_INACTIVE) for inactive objects and
 *     0xcc (SLUB_RED_ACTIVE) for objects in use when SLAB_RED_ZONE.
 *
 * [Object bytes] (object address starts here)
 *   - Field size: s->object_size
 *   - Object payload bytes.
 *   - If the freepointer may overlap the object, it is stored inside
 *     the object (typically near the middle).
 *   - Poisoning uses 0x6b (POISON_FREE) and the last byte is
 *     0xa5 (POISON_END) when __OBJECT_POISON is enabled.
 *
 * [Word-align padding] (right redzone when SLAB_RED_ZONE is set)
 *   - Field size: s->inuse - s->object_size
 *   - If redzoning is enabled and ALIGN(size, sizeof(void *)) adds no
 *     padding, explicitly extend by one word so the right redzone is
 *     non-empty.
 *   - Filled with 0xbb (SLUB_RED_INACTIVE) for inactive objects and
 *     0xcc (SLUB_RED_ACTIVE) for objects in use when SLAB_RED_ZONE.
 *
 * [Metadata starts at object + s->inuse]
 *   - A. freelist pointer (if freeptr_outside_object)
 *   - B. alloc tracking (SLAB_STORE_USER)
 *   - C. free tracking (SLAB_STORE_USER)
 *   - D. original request size (SLAB_KMALLOC && SLAB_STORE_USER)
 *   - E. KASAN metadata (if enabled)
 *
 * [Mandatory padding] (if CONFIG_SLUB_DEBUG && SLAB_RED_ZONE)
 *   - One mandatory debug word to guarantee a minimum poisoned gap
 *     between metadata and the next object, independent of alignment.
 *   - Filled with 0x5a (POISON_INUSE) when SLAB_POISON is set.
 * [Final alignment padding]
 *   - Bytes added by ALIGN(size, s->align) to reach s->size.
 *   - When the padding is large enough, it can be used to store
 *     struct slabobj_ext for accounting metadata (obj_exts_in_object()).
 *   - The remaining bytes (if any) are filled with 0x5a (POISON_INUSE)
 *     when SLAB_POISON is set.
 *
 * Notes:
 * - Redzones are filled by init_object() with SLUB_RED_ACTIVE/INACTIVE.
 * - Object contents are poisoned with POISON_FREE/END when __OBJECT_POISON.
 * - The trailing padding is pre-filled with POISON_INUSE by
 *   setup_slab_debug() when SLAB_POISON is set, and is validated by
 *   check_pad_bytes().
 * - The first object pointer is slab_address(slab) +
 *   (s->red_left_pad if redzoning); subsequent objects are reached by
 *   adding s->size each time.
 *
 * If a slab cache flag relies on specific metadata to exist at a fixed
 * offset, the flag must be included in SLAB_NEVER_MERGE to prevent merging.
 * Otherwise, the cache would misbehave as s->object_size and s->inuse are
 * adjusted during cache merging (see __kmem_cache_alias()).
 */
static int check_pad_bytes(struct kmem_cache *s, struct slab *slab, u8 *p)
{
	unsigned long off = get_info_end(s);	/* The end of info */

	if (s->flags & SLAB_STORE_USER) {
		/* We also have user information there */
		off += 2 * sizeof(struct track);

		if (s->flags & SLAB_KMALLOC)
			off += sizeof(unsigned long);
	}

	off += kasan_metadata_size(s, false);

	if (obj_exts_in_object(slab))
		off += slab_obj_ext_size(slab);

	if (size_from_object(s) == off)
		return 1;

	return check_bytes_and_report(s, slab, p, "Object padding",
			p + off, POISON_INUSE, size_from_object(s) - off, true);
}

/* Check the pad bytes at the end of a slab page */
static pad_check_attributes void
slab_pad_check(struct kmem_cache *s, struct slab *slab)
{
	u8 *start;
	u8 *fault;
	u8 *end;
	u8 *pad;
	int length;
	int remainder;

	if (!(s->flags & SLAB_POISON))
		return;

	start = slab_address(slab);
	length = slab_size(slab);
	end = start + length;

	if (obj_exts_in_slab(s, slab) && !obj_exts_in_object(slab)) {
		remainder = length;
		remainder -= obj_exts_offset_in_slab(s, slab);
		remainder -= obj_exts_size_in_slab(slab);
	} else {
		remainder = length % s->size;
	}

	if (!remainder)
		return;

	pad = end - remainder;
	metadata_access_enable();
	fault = memchr_inv(kasan_reset_tag(pad), POISON_INUSE, remainder);
	metadata_access_disable();
	if (!fault)
		return;
	while (end > fault && end[-1] == POISON_INUSE)
		end--;

	slab_bug(s, "Padding overwritten. 0x%p-0x%p @offset=%tu",
		 fault, end - 1, fault - start);
	print_section(KERN_ERR, "Padding ", pad, remainder);
	__slab_err(slab);

	restore_bytes(s, "slab padding", POISON_INUSE, fault, end);
}

static int check_object(struct kmem_cache *s, struct slab *slab,
					void *object, u8 val)
{
	u8 *p = object;
	u8 *endobject = object + s->object_size;
	unsigned int orig_size, kasan_meta_size;
	int ret = 1;

	if (s->flags & SLAB_RED_ZONE) {
		if (!check_bytes_and_report(s, slab, object, "Left Redzone",
			object - s->red_left_pad, val, s->red_left_pad, ret))
			ret = 0;

		if (!check_bytes_and_report(s, slab, object, "Right Redzone",
			endobject, val, s->inuse - s->object_size, ret))
			ret = 0;

		if (slub_debug_orig_size(s) && val == SLUB_RED_ACTIVE) {
			orig_size = get_orig_size(s, object);

			if (s->object_size > orig_size  &&
				!check_bytes_and_report(s, slab, object,
					"kmalloc Redzone", p + orig_size,
					val, s->object_size - orig_size, ret)) {
				ret = 0;
			}
		}
	} else {
		if ((s->flags & SLAB_POISON) && s->object_size < s->inuse) {
			if (!check_bytes_and_report(s, slab, p, "Alignment padding",
				endobject, POISON_INUSE,
				s->inuse - s->object_size, ret))
				ret = 0;
		}
	}

	if (s->flags & SLAB_POISON) {
		if (val != SLUB_RED_ACTIVE && (s->flags & __OBJECT_POISON)) {
			/*
			 * KASAN can save its free meta data inside of the
			 * object at offset 0. Thus, skip checking the part of
			 * the redzone that overlaps with the meta data.
			 */
			kasan_meta_size = kasan_metadata_size(s, true);
			if (kasan_meta_size < s->object_size - 1 &&
			    !check_bytes_and_report(s, slab, p, "Poison",
					p + kasan_meta_size, POISON_FREE,
					s->object_size - kasan_meta_size - 1, ret))
				ret = 0;
			if (kasan_meta_size < s->object_size &&
			    !check_bytes_and_report(s, slab, p, "End Poison",
					p + s->object_size - 1, POISON_END, 1, ret))
				ret = 0;
		}
		/*
		 * check_pad_bytes cleans up on its own.
		 */
		if (!check_pad_bytes(s, slab, p))
			ret = 0;
	}

	/*
	 * Cannot check freepointer while object is allocated if
	 * object and freepointer overlap.
	 */
	if ((freeptr_outside_object(s) || val != SLUB_RED_ACTIVE) &&
	    !check_valid_pointer(s, slab, get_freepointer(s, p))) {
		object_err(s, slab, p, "Freepointer corrupt");
		/*
		 * No choice but to zap it and thus lose the remainder
		 * of the free objects in this slab. May cause
		 * another error because the object count is now wrong.
		 */
		set_freepointer(s, p, NULL);
		ret = 0;
	}

	return ret;
}

/*
 * Checks if the slab state looks sane. Assumes the struct slab pointer
 * was either obtained in a way that ensures it's valid, or validated
 * by validate_slab_ptr()
 */
static int check_slab(struct kmem_cache *s, struct slab *slab)
{
	int maxobj;

	maxobj = order_objects(slab_order(slab), s->size);
	if (slab->objects > maxobj) {
		slab_err(s, slab, "objects %u > max %u",
			slab->objects, maxobj);
		return 0;
	}
	if (slab->inuse > slab->objects) {
		slab_err(s, slab, "inuse %u > max %u",
			slab->inuse, slab->objects);
		return 0;
	}
	if (slab->frozen) {
		slab_err(s, slab, "Slab disabled since SLUB metadata consistency check failed");
		return 0;
	}

	/* Slab_pad_check fixes things up after itself */
	slab_pad_check(s, slab);
	return 1;
}

/*
 * Determine if a certain object in a slab is on the freelist. Must hold the
 * slab lock to guarantee that the chains are in a consistent state.
 */
static bool on_freelist(struct kmem_cache *s, struct slab *slab, void *search)
{
	int nr = 0;
	void *__slub_single __safec_nullable fp;
	void *__slub_single __safec_nullable object = NULL;
	int max_objects;

	fp = __slab_freelist(slab);
	while (fp && nr <= __slab_objects(slab)) {
		if (fp == search)
			return true;
		if (!check_valid_pointer(s, slab, fp)) {
			if (object) {
				object_err(s, slab, object,
					"Freechain corrupt");
				set_freepointer(s, object, NULL);
				break;
			} else {
				slab_err(s, slab, "Freepointer corrupt");
				__slab_set_freelist(slab, NULL);
				__slab_set_inuse(slab, __slab_objects(slab));
				slab_fix(s, "Freelist cleared");
				return false;
			}
		}
		object = fp;
		fp = get_freepointer(s, object);
		nr++;
	}

	if (nr > __slab_objects(slab)) {
		slab_err(s, slab, "Freelist cycle detected");
		__slab_set_freelist(slab, NULL);
		__slab_set_inuse(slab, __slab_objects(slab));
		slab_fix(s, "Freelist cleared");
		return false;
	}

	max_objects = order_objects(slab_order(slab), s->size);
	if (max_objects > MAX_OBJS_PER_PAGE)
		max_objects = MAX_OBJS_PER_PAGE;

	if (__slab_objects(slab) != max_objects) {
		slab_err(s, slab, "Wrong number of objects. Found %d but should be %d",
			 __slab_objects(slab), max_objects);
		__slab_set_objects(slab, max_objects);
		slab_fix(s, "Number of objects adjusted");
	}
	if (__slab_inuse(slab) != __slab_objects(slab) - nr) {
		slab_err(s, slab, "Wrong object count. Counter is %d but counted were %d",
			 __slab_inuse(slab), __slab_objects(slab) - nr);
		__slab_set_inuse(slab, __slab_objects(slab) - nr);
		slab_fix(s, "Object count adjusted");
	}
	return search == NULL;
}

static void trace(struct kmem_cache *s, struct slab *slab, void *object,
								int alloc)
{
	if (s->flags & SLAB_TRACE) {
		pr_info("TRACE %s %s 0x%p inuse=%d fp=0x%p\n",
			s->name,
			alloc ? "alloc" : "free",
			object, __slab_inuse(slab),
			__slab_freelist(slab));

		if (!alloc)
			print_section(KERN_INFO, "Object ", (void *)object,
					s->object_size);

		dump_stack();
	}
}

/*
 * Tracking of fully allocated slabs for debugging purposes.
 */
static void add_full(struct kmem_cache *s,
	struct kmem_cache_node *n, struct slab *slab)
{
	if (!(s->flags & SLAB_STORE_USER))
		return;

	slab_lockdep_assert_held(&n->list_lock);
	list_add(&slab->slab_list, &n->full);
}

static void remove_full(struct kmem_cache *s, struct kmem_cache_node *n, struct slab *slab)
{
	if (!(s->flags & SLAB_STORE_USER))
		return;

	slab_lockdep_assert_held(&n->list_lock);
	list_del(&slab->slab_list);
}

static inline unsigned long node_nr_slabs(struct kmem_cache_node *n)
{
	return atomic_long_read(&n->nr_slabs);
}

static inline void inc_slabs_node(struct kmem_cache *s, int node, int objects)
{
	struct kmem_cache_node *n = get_node(s, node);

	atomic_long_inc(&n->nr_slabs);
	atomic_long_add(objects, &n->total_objects);
}
static inline void dec_slabs_node(struct kmem_cache *s, int node, int objects)
{
	struct kmem_cache_node *n = get_node(s, node);

	atomic_long_dec(&n->nr_slabs);
	atomic_long_sub(objects, &n->total_objects);
}

/* Object debug checks for alloc/free paths */
static void setup_object_debug(struct kmem_cache *s, void *object)
{
	if (!kmem_cache_debug_flags(s, SLAB_STORE_USER|SLAB_RED_ZONE|__OBJECT_POISON))
		return;

	init_object(s, object, SLUB_RED_INACTIVE);
	init_tracking(s, object);
}

static
void setup_slab_debug(struct kmem_cache *s, struct slab *slab, void *addr)
{
	if (!kmem_cache_debug_flags(s, SLAB_POISON))
		return;

	metadata_access_enable();
	memset(kasan_reset_tag(addr), POISON_INUSE, slab_size(slab));
	metadata_access_disable();
}

static inline int alloc_consistency_checks(struct kmem_cache *s,
					struct slab *slab, void *object)
{
	if (!check_slab(s, slab))
		return 0;

	if (!check_valid_pointer(s, slab, object)) {
		object_err(s, slab, object, "Freelist Pointer check fails");
		return 0;
	}

	if (!check_object(s, slab, object, SLUB_RED_INACTIVE))
		return 0;

	return 1;
}

static noinline bool alloc_debug_processing(struct kmem_cache *s,
			struct slab *slab, void *object, int orig_size)
{
	if (s->flags & SLAB_CONSISTENCY_CHECKS) {
		if (!alloc_consistency_checks(s, slab, object))
			goto bad;
	}

	/* Success. Perform special debug activities for allocs */
	trace(s, slab, object, 1);
	set_orig_size(s, object, orig_size);
	init_object(s, object, SLUB_RED_ACTIVE);
	return true;

bad:
	/*
	 * Let's do the best we can to avoid issues in the future. Marking all
	 * objects as used avoids touching the remaining objects.
	 */
	slab_fix(s, "Marking all objects used");
	slab->inuse = slab->objects;
	slab->freelist = NULL;
	slab->frozen = 1; /* mark consistency-failed slab as frozen */

	return false;
}

static inline int free_consistency_checks(struct kmem_cache *s,
		struct slab *slab, void *object, unsigned long addr)
{
	if (!check_valid_pointer(s, slab, object)) {
		slab_err(s, slab, "Invalid object pointer 0x%p", object);
		return 0;
	}

	if (on_freelist(s, slab, object)) {
		object_err(s, slab, object, "Object already free");
		return 0;
	}

	if (!check_object(s, slab, object, SLUB_RED_ACTIVE))
		return 0;

	if (unlikely(s != slab->slab_cache)) {
		if (!slab->slab_cache) {
			slab_err(NULL, slab, "No slab cache for object 0x%p",
				 object);
		} else {
			object_err(s, slab, object,
				   "page slab pointer corrupt.");
		}
		return 0;
	}
	return 1;
}

/*
 * Parse a block of slab_debug options. Blocks are delimited by ';'
 *
 * @str:    start of block
 * @flags:  returns parsed flags, or DEBUG_DEFAULT_FLAGS if none specified
 * @slabs:  return start of list of slabs, or NULL when there's no list
 * @init:   assume this is initial parsing and not per-kmem-create parsing
 *
 * returns the start of next block if there's any, or NULL
 */
static const char *
parse_slub_debug_flags(const char *str, slab_flags_t *flags, const char **slabs, bool init)
{
	bool higher_order_disable = false;

	/* Skip any completely empty blocks */
	while (*str && *str == ';')
		str++;

	if (*str == ',') {
		/*
		 * No options but restriction on slabs. This means full
		 * debugging for slabs matching a pattern.
		 */
		*flags = DEBUG_DEFAULT_FLAGS;
		goto check_slabs;
	}
	*flags = 0;

	/* Determine which debug features should be switched on */
	for (; *str && *str != ',' && *str != ';'; str++) {
		switch (tolower(*str)) {
		case '-':
			*flags = 0;
			break;
		case 'f':
			*flags |= SLAB_CONSISTENCY_CHECKS;
			break;
		case 'z':
			*flags |= SLAB_RED_ZONE;
			break;
		case 'p':
			*flags |= SLAB_POISON;
			break;
		case 'u':
			*flags |= SLAB_STORE_USER;
			break;
		case 't':
			*flags |= SLAB_TRACE;
			break;
		case 'a':
			*flags |= SLAB_FAILSLAB;
			break;
		case 'o':
			/*
			 * Avoid enabling debugging on caches if its minimum
			 * order would increase as a result.
			 */
			higher_order_disable = true;
			break;
		default:
			if (init)
				pr_err("slab_debug option '%c' unknown. skipped\n", *str);
		}
	}
check_slabs:
	if (*str == ',')
		*slabs = ++str;
	else
		*slabs = NULL;

	/* Skip over the slab list */
	while (*str && *str != ';')
		str++;

	/* Skip any completely empty blocks */
	while (*str && *str == ';')
		str++;

	if (init && higher_order_disable)
		disable_higher_order_debug = 1;

	if (*str)
		return str;
	else
		return NULL;
}

static int __init setup_slub_debug(const char *str, const struct kernel_param *kp)
{
	slab_flags_t flags;
	slab_flags_t global_flags;
	const char *saved_str;
	const char *slab_list;
	bool global_slub_debug_changed = false;
	bool slab_list_specified = false;

	global_flags = DEBUG_DEFAULT_FLAGS;
	if (!str || !*str)
		/*
		 * No options specified. Switch on full debugging.
		 */
		goto out;

	saved_str = str;
	while (str) {
		str = parse_slub_debug_flags(str, &flags, &slab_list, true);

		if (!slab_list) {
			global_flags = flags;
			global_slub_debug_changed = true;
		} else {
			slab_list_specified = true;
			if (flags & SLAB_STORE_USER)
				stack_depot_request_early_init();
		}
	}

	/*
	 * For backwards compatibility, a single list of flags with list of
	 * slabs means debugging is only changed for those slabs, so the global
	 * slab_debug should be unchanged (0 or DEBUG_DEFAULT_FLAGS, depending
	 * on CONFIG_SLUB_DEBUG_ON). We can extended that to multiple lists as
	 * long as there is no option specifying flags without a slab list.
	 */
	if (slab_list_specified) {
		if (!global_slub_debug_changed)
			global_flags = slub_debug;
		slub_debug_string = saved_str;
	}
out:
	slub_debug = global_flags;
	if (slub_debug & SLAB_STORE_USER)
		stack_depot_request_early_init();
	if (slub_debug != 0 || slub_debug_string)
		static_branch_enable(&slub_debug_enabled);
	else
		static_branch_disable(&slub_debug_enabled);
	if ((static_branch_unlikely(&init_on_alloc) ||
	     static_branch_unlikely(&init_on_free)) &&
	    (slub_debug & SLAB_POISON))
		pr_info("mem auto-init: SLAB_POISON will take precedence over init_on_alloc/init_on_free\n");
	return 0;
}

static const struct kernel_param_ops param_ops_slab_debug __initconst = {
	.flags = KERNEL_PARAM_OPS_FL_NOARG,
	.set = setup_slub_debug,
};
__core_param_cb(slab_debug, &param_ops_slab_debug, NULL, 0);
__core_param_cb(slub_debug, &param_ops_slab_debug, NULL, 0);

/*
 * kmem_cache_flags - apply debugging options to the cache
 * @flags:		flags to set
 * @name:		name of the cache
 *
 * Debug option(s) are applied to @flags. In addition to the debug
 * option(s), if a slab name (or multiple) is specified i.e.
 * slab_debug=<Debug-Options>,<slab name1>,<slab name2> ...
 * then only the select slabs will receive the debug option(s).
 */
slab_flags_t kmem_cache_flags(slab_flags_t flags, const char *name)
{
	const char *iter;
	size_t len;
	const char *next_block;
	slab_flags_t block_flags;
	slab_flags_t slub_debug_local = slub_debug;

	if (flags & SLAB_NO_USER_FLAGS)
		return flags;

	/*
	 * If the slab cache is for debugging (e.g. kmemleak) then
	 * don't store user (stack trace) information by default,
	 * but let the user enable it via the command line below.
	 */
	if (flags & SLAB_NOLEAKTRACE)
		slub_debug_local &= ~SLAB_STORE_USER;

	len = strlen(name);
	next_block = slub_debug_string;
	/* Go through all blocks of debug options, see if any matches our slab's name */
	while (next_block) {
		next_block = parse_slub_debug_flags(next_block, &block_flags, &iter, false);
		if (!iter)
			continue;
		/* Found a block that has a slab list, search it */
		while (*iter) {
			const char *end, *glob;
			size_t cmplen;

			end = strchrnul(iter, ',');
			if (next_block && next_block < end)
				end = next_block - 1;

			glob = strnchr(iter, end - iter, '*');
			if (glob)
				cmplen = glob - iter;
			else
				cmplen = max_t(size_t, len, (end - iter));

			if (!strncmp(name, iter, cmplen)) {
				flags |= block_flags;
				return flags;
			}

			if (!*end || *end == ';')
				break;
			iter = end + 1;
		}
	}

	return flags | slub_debug_local;
}
#else /* !CONFIG_SLUB_DEBUG */
static inline void setup_object_debug(struct kmem_cache *s, void *object) {}
static inline
void setup_slab_debug(struct kmem_cache *s, struct slab *slab, void *addr) {}

static inline bool alloc_debug_processing(struct kmem_cache *s,
	struct slab *slab, void *object, int orig_size) { return true; }

static inline bool free_debug_processing(struct kmem_cache *s,
	struct slab *slab, void *head, void *tail, int *bulk_cnt,
	unsigned long addr, depot_stack_handle_t handle) { return true; }

static inline void slab_pad_check(struct kmem_cache *s, struct slab *slab) {}
static inline int check_object(struct kmem_cache *s, struct slab *slab,
			void *object, u8 val) { return 1; }
static inline depot_stack_handle_t set_track_prepare(gfp_t gfp_flags) { return 0; }
static inline void set_track(struct kmem_cache *s, void *object,
			     enum track_item alloc, unsigned long addr, gfp_t gfp_flags) {}
static inline void add_full(struct kmem_cache *s, struct kmem_cache_node *n,
					struct slab *slab) {}
static inline void remove_full(struct kmem_cache *s, struct kmem_cache_node *n,
					struct slab *slab) {}
slab_flags_t kmem_cache_flags(slab_flags_t flags, const char *name)
{
	return flags;
}
#define slub_debug 0

#define disable_higher_order_debug 0

static inline unsigned long node_nr_slabs(struct kmem_cache_node *n)
							{ return 0; }
static inline void inc_slabs_node(struct kmem_cache *s, int node,
							int objects) {}
static inline void dec_slabs_node(struct kmem_cache *s, int node,
							int objects) {}
#endif /* CONFIG_SLUB_DEBUG */

/*
 * The allocated objcg pointers array or sheaf is not accounted directly.
 * Moreover, it should not come from DMA buffer and is not readily
 * reclaimable. Node restriction for the parent allocation also should
 * not apply to the slab's internal objects, as well as __GFP_COMP used
 * for new slab allocations.
 * So those GFP bits should be masked off.
 */
#define OBJCGS_CLEAR_MASK	(__GFP_DMA | __GFP_RECLAIMABLE | \
				__GFP_ACCOUNT | __GFP_NOFAIL | \
				__GFP_THISNODE | __GFP_COMP)

#ifdef CONFIG_SLAB_OBJ_EXT

#ifdef CONFIG_MEM_ALLOC_PROFILING_DEBUG

static inline void mark_obj_codetag_empty(const void *obj)
{
	struct slab *obj_slab;
	unsigned long slab_exts;

	if (!slab_obj_ext_has_codetag())
		return;

	obj_slab = virt_to_slab(obj);
	slab_exts = slab_obj_exts(obj_slab);
	if (slab_exts) {
		struct slabobj_ext *ext;
		union codetag_ref *ref;

		get_slab_obj_exts(slab_exts);
		ext = slab_obj_ext(obj_slab->slab_cache, obj_slab, slab_exts, obj);
		ref = slab_obj_ext_codetag_ref(obj_slab, ext);

		if (unlikely(is_codetag_empty(ref))) {
			put_slab_obj_exts(slab_exts);
			return;
		}

		/* codetag should be NULL here */
		WARN_ON(ref->ct);
		set_codetag_empty(ref);
		put_slab_obj_exts(slab_exts);
	}
}

static inline bool mark_failed_objexts_alloc(struct slab *slab)
{
	return cmpxchg(&slab->obj_exts, 0, OBJEXTS_ALLOC_FAIL) == 0;
}

static inline void handle_failed_objexts_alloc(struct slab *slab,
		unsigned long obj_exts, struct slabobj_ext *vec)
{
	unsigned int stride;

	if (!slab_obj_ext_has_codetag())
		return;

	/*
	 * If vector previously failed to allocate then we have live
	 * objects with no tag reference. Mark all references in this
	 * vector as empty to avoid warnings later on.
	 */
	if (obj_exts != OBJEXTS_ALLOC_FAIL)
		return;

	stride = slab_obj_ext_size(slab) / sizeof(*vec);

	for (unsigned int i = 0; i < slab->objects; i++) {
		union codetag_ref *ref = slab_obj_ext_codetag_ref(slab, vec);

		set_codetag_empty(ref);
		vec += stride;
	}
}

#else /* CONFIG_MEM_ALLOC_PROFILING_DEBUG */

static inline void mark_obj_codetag_empty(const void *obj) {}
static inline bool mark_failed_objexts_alloc(struct slab *slab) { return false; }
static inline void handle_failed_objexts_alloc(struct slab *slab,
		unsigned long obj_exts, struct slabobj_ext *vec) {}

#endif /* CONFIG_MEM_ALLOC_PROFILING_DEBUG */

static inline void init_slab_obj_exts(struct slab *slab)
{
	slab->obj_exts = 0;
}

int alloc_slab_obj_exts(struct slab *slab, struct kmem_cache *s,
			gfp_t gfp, unsigned int alloc_flags)
{
	const bool allow_spin = alloc_flags_allow_spinning(alloc_flags);
	bool new_slab = alloc_flags & SLAB_ALLOC_NEW_SLAB;
	unsigned long new_exts;
	unsigned long old_exts;
	struct slabobj_ext *vec;
	size_t sz = slab_obj_ext_size(slab) * __slab_objects(slab);

	gfp &= ~OBJCGS_CLEAR_MASK;
	/*
	 * In most cases, obj_exts arrays are allocated from normal kmalloc.
	 * However, normal kmalloc caches must allocate them from
	 * KMALLOC_NO_OBJ_EXT caches to prevent recursion.
	 */
	if (is_kmalloc_normal(s))
		alloc_flags |= SLAB_ALLOC_NO_OBJ_EXT;

	alloc_flags &= ~SLAB_ALLOC_NEW_SLAB;

	/* This will use kmalloc_nolock() if alloc_flags say so */
	vec = kmalloc_flags(sz, gfp | __GFP_ZERO, alloc_flags, slab_nid(slab));

	if (!vec) {
		/*
		 * Try to mark vectors which failed to allocate.
		 * If this operation fails, there may be a racing process
		 * that has already completed the allocation.
		 */
		if (!mark_failed_objexts_alloc(slab) &&
		    slab_obj_exts(slab))
			return 0;

		return -ENOMEM;
	}

	if (IS_ENABLED(CONFIG_DEBUG_VM)) {
		struct kmem_cache *exts_cache;
		struct slab *exts_slab;

		exts_slab = virt_to_slab(vec);
		if (exts_slab) {
			/*
			 * The vector must be allocated from either normal or
			 * KMALLOC_NO_OBJ_EXT kmalloc caches to avoid cycles.
			 */
			exts_cache = exts_slab->slab_cache;
			WARN_ON_ONCE(!is_kmalloc_normal(exts_cache) &&
					!(exts_cache->flags & SLAB_NO_OBJ_EXT));
		}
	}

	new_exts = (unsigned long)vec;
#ifdef CONFIG_MEMCG
	new_exts |= MEMCG_DATA_OBJEXTS;
#endif
retry:
	old_exts = READ_ONCE(slab->obj_exts);
	handle_failed_objexts_alloc(slab, old_exts, vec);

	if (new_slab) {
		/*
		 * If the slab is brand new and nobody can yet access its
		 * obj_exts, no synchronization is required and obj_exts can
		 * be simply assigned.
		 */
		slab->obj_exts = new_exts;
	} else if (old_exts & ~OBJEXTS_FLAGS_MASK) {
		/*
		 * If the slab is already in use, somebody can allocate and
		 * assign slabobj_exts in parallel. In this case the existing
		 * objcg vector should be reused.
		 */
		if (unlikely(!allow_spin))
			kfree_nolock(vec);
		else
			kfree(vec);
		return 0;
	} else if (cmpxchg(&slab->obj_exts, old_exts, new_exts) != old_exts) {
		/* Retry if a racing thread changed slab->obj_exts from under us. */
		goto retry;
	}

	if (allow_spin)
		kmemleak_not_leak(vec);
	return 0;
}

static inline void free_slab_obj_exts(struct slab *slab, bool allow_spin)
{
	struct slabobj_ext *obj_exts;

	obj_exts = (struct slabobj_ext *)slab_obj_exts(slab);
	if (!obj_exts) {
		/*
		 * If obj_exts allocation failed, slab->obj_exts is set to
		 * OBJEXTS_ALLOC_FAIL. In this case, we end up here and should
		 * clear the flag.
		 */
		slab->obj_exts = 0;
		return;
	}

	if (obj_exts_in_slab(slab->slab_cache, slab)) {
		slab->obj_exts = 0;
		return;
	}

	if (allow_spin)
		kfree(obj_exts);
	else
		kfree_nolock(obj_exts);
	slab->obj_exts = 0;
}

/*
 * Try to allocate slabobj_ext array from unused space.
 * This function must be called on a freshly allocated slab to prevent
 * concurrency problems.
 */
static void alloc_slab_obj_exts_early(struct kmem_cache *s, struct slab *slab)
{
	void *addr;
	unsigned long obj_exts;

	if (!need_slab_obj_exts(s))
		return;

	if (obj_exts_fit_within_slab_leftover(s, slab)) {
		addr = slab_address(slab) + obj_exts_offset_in_slab(s, slab);
		addr = kasan_reset_tag(addr);
		obj_exts = (unsigned long)addr;

		get_slab_obj_exts(obj_exts);
		memset(addr, 0, obj_exts_size_in_slab(slab));
		put_slab_obj_exts(obj_exts);

#ifdef CONFIG_MEMCG
		obj_exts |= MEMCG_DATA_OBJEXTS;
#endif
		slab->obj_exts = obj_exts;
	} else if (s->flags & SLAB_OBJ_EXT_IN_OBJ) {
		unsigned int offset = obj_exts_offset_in_object(s);

		obj_exts = (unsigned long)slab_address(slab);
		obj_exts += s->red_left_pad;
		obj_exts += offset;

		get_slab_obj_exts(obj_exts);
		for_each_object(addr, s, slab_address(slab), slab->objects)
			memset(kasan_reset_tag(addr) + offset, 0, slab_obj_ext_size(slab));
		put_slab_obj_exts(obj_exts);

#ifdef CONFIG_MEMCG
		obj_exts |= MEMCG_DATA_OBJEXTS;
#endif
		slab->obj_exts = obj_exts;
		slab_set_obj_exts_in_object(slab);
	}
}

#else /* CONFIG_SLAB_OBJ_EXT */

static inline void mark_obj_codetag_empty(const void *obj)
{
}

static inline void init_slab_obj_exts(struct slab *slab)
{
}

static int alloc_slab_obj_exts(struct slab *slab, struct kmem_cache *s,
			       gfp_t gfp, unsigned int alloc_flags)
{
	return 0;
}

static inline void free_slab_obj_exts(struct slab *slab, bool allow_spin)
{
}

static inline void alloc_slab_obj_exts_early(struct kmem_cache *s,
						       struct slab *slab)
{
}

#endif /* CONFIG_SLAB_OBJ_EXT */

#ifdef __SAFE_C__
__unsafe static inline void __slub_mark_sheaf_codetag_empty(struct slab_sheaf *sheaf)
{
	mark_obj_codetag_empty(sheaf);
}
#endif

#ifdef CONFIG_MEM_ALLOC_PROFILING

static inline unsigned long
prepare_slab_obj_exts_hook(struct kmem_cache *s, struct slab *slab,
			   gfp_t flags, unsigned int alloc_flags, void *p)
{
	if (!slab_obj_exts(slab)) {
		if (is_kfence_address(p))
			return 0;

		if (alloc_slab_obj_exts(slab, s, flags, alloc_flags)) {
			pr_warn_once("%s, %s: Failed to create slab extension vector!\n",
				     __func__, s->name);
			return 0;
		}
	}

	return slab_obj_exts(slab);
}


/* Should be called only if mem_alloc_profiling_enabled() */
static noinline void
__alloc_tagging_slab_alloc_hook(struct kmem_cache *s, void *object, gfp_t flags,
				unsigned int alloc_flags)
{
	unsigned long obj_exts;
	struct slabobj_ext *obj_ext;
	struct slab *slab;

	if (!object)
		return;

	if (s->flags & (SLAB_NO_OBJ_EXT | SLAB_NOLEAKTRACE))
		return;

	if (alloc_flags & SLAB_ALLOC_NO_RECURSE)
		return;

	slab = virt_to_slab(object);
	obj_exts = prepare_slab_obj_exts_hook(s, slab, flags, alloc_flags, object);
	/*
	 * Currently obj_exts is used only for allocation profiling.
	 * If other users appear then mem_alloc_profiling_enabled()
	 * check should be added before alloc_tag_add().
	 */
	if (obj_exts) {
		union codetag_ref *ref;

		get_slab_obj_exts(obj_exts);

		obj_ext = slab_obj_ext(s, slab, obj_exts, object);
		ref = slab_obj_ext_codetag_ref(slab, obj_ext);

		alloc_tag_add(ref, current->alloc_tag, s->size);

		put_slab_obj_exts(obj_exts);
	} else {
		/*
		 * KFENCE allocations are rare and the amount of outstanding
		 * ones is limited to a small number so it's not worth setting
		 * tags as inaccurate because of them.
		 */
		if (!is_kfence_address(object))
			alloc_tag_set_inaccurate(current->alloc_tag);
	}
}

static inline void
alloc_tagging_slab_alloc_hook(struct kmem_cache *s, void *object, gfp_t flags,
			      unsigned int alloc_flags)
{
	if (mem_alloc_profiling_enabled())
		__alloc_tagging_slab_alloc_hook(s, object, flags, alloc_flags);
}

/* Should be called only if mem_alloc_profiling_enabled() */
static noinline void
__alloc_tagging_slab_free_hook(struct kmem_cache *s, struct slab *slab,
			       __slub_slot_arr_t p, int objects)
{
	unsigned long obj_exts;

	/* slab->obj_exts might not be NULL if it was created for MEMCG accounting. */
	if (s->flags & (SLAB_NO_OBJ_EXT | SLAB_NOLEAKTRACE))
		return;

	obj_exts = slab_obj_exts(slab);
	if (!obj_exts)
		return;

	get_slab_obj_exts(obj_exts);
	for (int i = 0; i < objects; i++) {
		struct slabobj_ext *ext;

		ext = slab_obj_ext(s, slab, obj_exts, __slub_slot_get(&p[i]));
		alloc_tag_sub(slab_obj_ext_codetag_ref(slab, ext), s->size);
	}
	put_slab_obj_exts(obj_exts);
}

static inline void
alloc_tagging_slab_free_hook(struct kmem_cache *s, struct slab *slab,
			     __slub_slot_arr_t p, int objects)
{
	if (mem_alloc_profiling_enabled())
		__alloc_tagging_slab_free_hook(s, slab, p, objects);
}

/*
 * Make sure the static key used by slab_obj_ext_has_codetag() reflects the
 * value of !mem_alloc_profiling_permanently_disabled()
 *
 * Any later mem alloc profiling shutdown won't be reflected in the static key
 * because obj_exts with codetags might already exist.
 */
static void __init slab_obj_ext_has_codetag_init(void)
{
	bool need_codetag = !mem_alloc_profiling_permanently_disabled();

	if (need_codetag != static_key_enabled(&slab_obj_ext_has_codetag_key)) {
		if (need_codetag)
			static_branch_enable(&slab_obj_ext_has_codetag_key);
		else
			static_branch_disable(&slab_obj_ext_has_codetag_key);
	}
}

#else /* CONFIG_MEM_ALLOC_PROFILING */

static inline void
alloc_tagging_slab_alloc_hook(struct kmem_cache *s, void *object, gfp_t flags,
			      unsigned int alloc_flags)
{
}

static inline void
alloc_tagging_slab_free_hook(struct kmem_cache *s, struct slab *slab,
			     __slub_slot_arr_t p, int objects)
{
}

static inline void slab_obj_ext_has_codetag_init(void)
{
}

#endif /* CONFIG_MEM_ALLOC_PROFILING */

#ifdef __SAFE_C__
__unsafe static inline void
__slub_alloc_tagging_slab_alloc_hook(const struct kmem_cache *s, void *obj,
				     gfp_t flags, unsigned int alloc_flags)
{
	alloc_tagging_slab_alloc_hook((struct kmem_cache *)s, obj, flags, alloc_flags);
}
#else
#define __slub_alloc_tagging_slab_alloc_hook(s, o, fl, af) \
	alloc_tagging_slab_alloc_hook((s), (o), (fl), (af))
#endif


#ifdef CONFIG_MEMCG

static void memcg_alloc_abort_single(struct kmem_cache *s, void *object);

__unsafe static __always_inline bool
__slub_memcg_post_alloc_slots(struct kmem_cache *s, struct list_lru *_Unchecked __safec_nullable lru,
			      gfp_t flags, unsigned int alloc_flags,
			      size_t size, __slub_slot_arr_t p)
{
	return __memcg_slab_post_alloc_hook(s, lru, flags, alloc_flags, size,
					    (void **)p);
}

__unsafe static __always_inline void
__slub_memcg_free_slots(struct kmem_cache *s, struct slab *slab,
			__slub_slot_arr_t p, int objects, unsigned long obj_exts)
{
	__memcg_slab_free_hook(s, slab, (void **)p, objects, obj_exts);
}

__unsafe static __always_inline void
__slub_memcg_kmem_cache_free_bulk(struct kmem_cache *s, size_t size,
				  __slub_slot_arr_t p)
{
	kmem_cache_free_bulk(s, size, (void *_Unchecked __safec_nullable *)p);
}

static __fastpath_inline
bool memcg_slab_post_alloc_hook(struct kmem_cache *s, gfp_t flags,
				size_t size, __slub_slot_arr_t p,
				const struct slab_alloc_context *ac)
{
	if (likely(!memcg_kmem_online()))
		return true;

	if (likely(!(flags & __GFP_ACCOUNT) && !(s->flags & SLAB_ACCOUNT)))
		return true;

	if (likely(__slub_memcg_post_alloc_slots(s, ac->lru, flags,
						 ac->alloc_flags, size, p)))
		return true;

	if (likely(size == 1)) {
		void *__slub_single __safec_nullable obj = __slub_slot_get_nullable(&p[0]);

		if (obj)
			memcg_alloc_abort_single(s, obj);
		__slub_slot_set(&p[0], NULL);
	} else {
		__slub_memcg_kmem_cache_free_bulk(s, size, p);
	}

	return false;
}

static __fastpath_inline
void memcg_slab_free_hook(struct kmem_cache *s, struct slab *slab,
			  __slub_slot_arr_t p, int objects)
{
	unsigned long obj_exts;

	if (!memcg_kmem_online())
		return;

	obj_exts = slab_obj_exts(slab);
	if (likely(!obj_exts))
		return;

	if (!slab_needs_objcg(slab))
		return;

	get_slab_obj_exts(obj_exts);
	__slub_memcg_free_slots(s, slab, p, objects, obj_exts);
	put_slab_obj_exts(obj_exts);
}

static __fastpath_inline
bool memcg_slab_post_charge(void *p, gfp_t flags)
{
	unsigned long obj_exts;
	struct slabobj_ext *obj_ext;
	struct kmem_cache *s;
	struct page *page;
	struct slab *slab;
	__slub_slot_t slot;

	page = virt_to_page(p);
	if (PageLargeKmalloc(page)) {
		unsigned int order;
		int size;

		if (PageMemcgKmem(page))
			return true;

		order = large_kmalloc_order(page);
		if (__memcg_kmem_charge_page(page, flags, order))
			return false;

		/*
		 * This page has already been accounted in the global stats but
		 * not in the memcg stats. So, subtract from the global and use
		 * the interface which adds to both global and memcg stats.
		 */
		size = PAGE_SIZE << order;
		mod_node_page_state(page_pgdat(page), NR_SLAB_UNRECLAIMABLE_B, -size);
		mod_lruvec_page_state(page, NR_SLAB_UNRECLAIMABLE_B, size);
		return true;
	}

	slab = page_slab(page);
	s = slab->slab_cache;

	/*
	 * Ignore KMALLOC_NORMAL cache to avoid possible circular dependency
	 * of slab_obj_exts being allocated from the same slab and thus the slab
	 * becoming effectively unfreeable.
	 */
	if (!cache_needs_objcg(s))
		return true;

	/* Ignore already charged objects. */
	obj_exts = slab_obj_exts(slab);
	if (obj_exts) {
		get_slab_obj_exts(obj_exts);
		obj_ext = slab_obj_ext(s, slab, obj_exts, p);
		if (unlikely(slab_obj_ext_objcg(slab, obj_ext))) {
			put_slab_obj_exts(obj_exts);
			return true;
		}
		put_slab_obj_exts(obj_exts);
	}

	__slub_slot_set(&slot, p);
	return __slub_memcg_post_alloc_slots(s, NULL, flags, SLAB_ALLOC_DEFAULT,
					     1, &slot);
}

#else /* CONFIG_MEMCG */
static inline bool memcg_slab_post_alloc_hook(struct kmem_cache *s,
					      gfp_t flags,
					      size_t size,
					      __slub_slot_arr_t p,
					      const struct slab_alloc_context *ac)
{
	return true;
}

static inline void memcg_slab_free_hook(struct kmem_cache *s, struct slab *slab,
					__slub_slot_arr_t p, int objects)
{
}

static inline bool memcg_slab_post_charge(void *p, gfp_t flags)
{
	return true;
}
#endif /* CONFIG_MEMCG */

#ifdef CONFIG_SLUB_RCU_DEBUG
static void slab_free_after_rcu_debug(struct rcu_head *rcu_head);

struct rcu_delayed_free {
	struct rcu_head head;
	void *object;
};
#endif

/*
 * Hooks for other subsystems that check memory allocations. In a typical
 * production configuration these hooks all should produce no code at all.
 *
 * Returns true if freeing of the object can proceed, false if its reuse
 * was delayed by CONFIG_SLUB_RCU_DEBUG or KASAN quarantine, or it was returned
 * to KFENCE.
 *
 * For objects allocated via kmalloc_nolock(), only a subset of alloc hooks
 * are invoked, so some free hooks must handle asymmetric hook calls.
 *
 * Alloc hooks called for kmalloc_nolock():
 * - kmsan_slab_alloc()
 * - kasan_slab_alloc()
 * - memcg_slab_post_alloc_hook()
 * - alloc_tagging_slab_alloc_hook()
 *
 * Free hooks that must handle missing corresponding alloc hooks:
 * - kmemleak_free_recursive()
 * - kfence_free()
 *
 * Free hooks that have no alloc hook counterpart, and thus safe to call:
 * - debug_check_no_locks_freed()
 * - debug_check_no_obj_freed()
 * - __kcsan_check_access()
 */
static __always_inline
bool slab_free_hook(struct kmem_cache *s, void *x, bool init,
		    bool after_rcu_delay)
{
	/* Are the object contents still accessible? */
	bool still_accessible = (s->flags & SLAB_TYPESAFE_BY_RCU) && !after_rcu_delay;

	kmemleak_free_recursive(x, s->flags);
	kmsan_slab_free(s, x);

	debug_check_no_locks_freed(x, s->object_size);

	if (!(s->flags & SLAB_DEBUG_OBJECTS))
		debug_check_no_obj_freed(x, s->object_size);

	/* Use KCSAN to help debug racy use-after-free. */
	if (!still_accessible)
		__kcsan_check_access(x, s->object_size,
				     KCSAN_ACCESS_WRITE | KCSAN_ACCESS_ASSERT);

	if (kfence_free(x))
		return false;

	/*
	 * Give KASAN a chance to notice an invalid free operation before we
	 * modify the object.
	 */
	if (kasan_slab_pre_free(s, x, after_rcu_delay))
		return false;

#ifdef CONFIG_SLUB_RCU_DEBUG
	if (still_accessible) {
		struct rcu_delayed_free *delayed_free;

		delayed_free = kmalloc_obj(*delayed_free, GFP_NOWAIT);
		if (delayed_free) {
			/*
			 * Let KASAN track our call stack as a "related work
			 * creation", just like if the object had been freed
			 * normally via kfree_rcu().
			 * We have to do this manually because the rcu_head is
			 * not located inside the object.
			 */
			kasan_mark_rcu_free_pending(x);

			delayed_free->object = x;
			call_rcu(&delayed_free->head, slab_free_after_rcu_debug);
			return false;
		}
	}
#endif /* CONFIG_SLUB_RCU_DEBUG */

	/*
	 * As memory initialization might be integrated into KASAN,
	 * kasan_slab_free and initialization memset's must be
	 * kept together to avoid discrepancies in behavior.
	 *
	 * The initialization memset's clear the object and the metadata,
	 * but don't touch the SLAB redzone.
	 *
	 * The object's freepointer is also avoided if stored outside the
	 * object.
	 */
	if (unlikely(init)) {
		int rsize;
		unsigned int inuse, orig_size;

		inuse = get_info_end(s);
		orig_size = get_orig_size(s, x);
		if (!kasan_has_integrated_init())
			__slub_memset_off(kasan_reset_tag(x), 0, 0, orig_size);
		rsize = (s->flags & SLAB_RED_ZONE) ? s->red_left_pad : 0;
		__slub_memset_off(kasan_reset_tag(x), inuse, 0,
				  s->size - inuse - rsize);
		/*
		 * Restore orig_size, otherwise kmalloc redzone overwritten
		 * would be reported
		 */
		set_orig_size(s, x, orig_size);

	}
	/* KASAN might put x into memory quarantine, delaying its reuse. */
	return !kasan_slab_free(s, x, init, still_accessible, false);
}

static __fastpath_inline
bool slab_free_freelist_hook(struct kmem_cache *s,
			     __slub_slot_t *head,
			     __slub_slot_t *tail,
			     int *cnt)
{

	void *__slub_single object;
	void *__slub_single __safec_nullable next = __slub_slot_get_nullable(head);
	void *__slub_single __safec_nullable old_tail = __slub_slot_get_nullable(tail);
	bool init;

	if (!next)
		return false;

	if (is_kfence_address(next)) {
		slab_free_hook(s, next, false, false);
		return false;
	}

	/* Head and tail of the reconstructed freelist */
	__slub_slot_set(head, NULL);
	__slub_slot_set(tail, NULL);

	init = slab_want_init_on_free(s);

	do {
		__slub_slot_t next_slot;

		object = next;
		next = get_freepointer(s, object);
		__slub_slot_set(&next_slot, next);

		/* If object's reuse doesn't have to be delayed */
		if (likely(slab_free_hook(s, object, init, false))) {
			/* Move object to the new freelist */
			set_freepointer(s, object, __slub_slot_get_nullable(head));
			__slub_slot_set(head, object);
			if (!__slub_slot_get_nullable(tail))
				__slub_slot_set(tail, object);
		} else {
			/*
			 * Adjust the reconstructed freelist depth
			 * accordingly if object's reuse is delayed.
			 */
			--(*cnt);
		}
		next = __slub_slot_get_nullable(&next_slot);
	} while (object != old_tail && next);

	return __slub_slot_get_nullable(head) != NULL;
}

static inline void *setup_object(struct kmem_cache *s, void *object)
{
	void (*__safec_nullable ctor)(void *) = s->ctor;

	setup_object_debug(s, object);
	object = kasan_init_slab_obj(s, object);
	if (unlikely(ctor)) {
		__slub_kasan_unpoison_new_object(s, object);
		ctor(object);
		__slub_kasan_poison_new_object(s, object);
	}
	return object;
}

static struct slab_sheaf *__safec_nullable
__alloc_empty_sheaf(int *tok, struct kmem_cache *s, gfp_t gfp,
		    unsigned int alloc_flags, unsigned int capacity)
{
	struct slab_sheaf *__safec_nullable sheaf;
	size_t sheaf_size;

	/*
	 * Prevent recursion to the same cache, or a deep stack of kmallocs of
	 * varying sizes (sheaf capacity might differ for each kmalloc size
	 * bucket)
	 */
	if (s->flags & SLAB_KMALLOC)
		alloc_flags |= SLAB_ALLOC_NO_RECURSE;

	sheaf_size = __sheaf_size_bytes(capacity);
	sheaf = __slub_alloc_sheaf_mem(tok, sheaf_size, gfp, alloc_flags);

	if (unlikely(!sheaf))
		return NULL;

	sheaf->cache = s;

	stat(s, SHEAF_ALLOC);

	return sheaf;
}

static inline struct slab_sheaf *__safec_nullable
alloc_empty_sheaf(int *tok, struct kmem_cache *s, gfp_t gfp, unsigned int alloc_flags)
{
	if (alloc_flags & SLAB_ALLOC_NO_RECURSE)
		return NULL;

	gfp &= ~OBJCGS_CLEAR_MASK;

	return __alloc_empty_sheaf(tok, s, gfp, alloc_flags, s->sheaf_capacity);
}

static void __free_empty_sheaf(struct kmem_cache *s, struct slab_sheaf *sheaf,
			       unsigned int free_flags)
{
	/*
	 * If the sheaf was created with SLAB_ALLOC_NO_RECURSE flag then its
	 * corresponding extension is NULL and alloc_tag_sub() will throw a
	 * warning, therefore replace NULL with CODETAG_EMPTY to indicate
	 * that the extension for this sheaf is expected to be NULL.
	 */
	if (s->flags & SLAB_KMALLOC)
		__slub_mark_sheaf_codetag_empty(sheaf);

	VM_WARN_ON_ONCE(sheaf->size > 0);

	if (unlikely(free_flags & SLAB_FREE_NOLOCK))
		__slub_kfree_sheaf_nolock(sheaf);
	else
		__slub_kfree_sheaf(sheaf);

	stat(s, SHEAF_FREE);
}

static void free_empty_sheaf(struct kmem_cache *s, struct slab_sheaf *sheaf)
{
	__free_empty_sheaf(s, sheaf, SLAB_FREE_DEFAULT);
}

static unsigned int
refill_objects(struct kmem_cache *s, __slub_slot_arr_t p,
	       gfp_t gfp, unsigned int min, unsigned int max);

static int refill_sheaf(struct kmem_cache *s, struct slab_sheaf *sheaf,
			 gfp_t gfp)
{
	int to_fill = s->sheaf_capacity - sheaf->size;
	int filled;

	if (!to_fill)
		return 0;

	filled = refill_objects(s, __sheaf_objs(sheaf, s->sheaf_capacity) + sheaf->size,
				gfp, to_fill, to_fill);

	sheaf->size += filled;

	stat_add(s, SHEAF_REFILL, filled);

	if (filled < to_fill)
		return -ENOMEM;

	return 0;
}

/*
 * Maximum number of objects freed during a single flush of main pcs sheaf.
 * Translates directly to an on-stack array size.
 */
#define PCS_BATCH_MAX	32U

static void __kmem_cache_free_bulk(struct kmem_cache *s, size_t size,
				   __slub_slot_arr_t p);

/*
 * Free all objects from the main sheaf. In order to perform
 * __kmem_cache_free_bulk() outside of cpu_sheaves->lock, work in batches where
 * object pointers are moved to a on-stack array under the lock. To bound the
 * stack usage, limit each batch to PCS_BATCH_MAX.
 *
 * Must be called with s->cpu_sheaves->lock locked, returns with the lock
 * unlocked.
 *
 * Returns how many objects are remaining to be flushed
 */
static unsigned int __sheaf_flush_main_batch(struct kmem_cache *s)
{
	int __pcs_tok = 0;
	struct slub_percpu_sheaves *pcs;
	unsigned int batch, remaining;
	__slub_slot_t objects[PCS_BATCH_MAX];
	struct slab_sheaf *sheaf;

	__slub_pcs_lockdep_assert_held(s);

	pcs = __slub_pcs_this_cpu(&__pcs_tok, s);
	sheaf = __pcs_main(pcs);

	batch = min(PCS_BATCH_MAX, sheaf->size);

	sheaf->size -= batch;
	__slub_copy_slots(&objects[0], __sheaf_objs(sheaf, s->sheaf_capacity) + sheaf->size, batch);

	remaining = sheaf->size;

	__slub_pcs_unlock(s);

	__kmem_cache_free_bulk(s, batch, &objects[0]);

	stat_add(s, SHEAF_FLUSH, batch);

	return remaining;
}

static void sheaf_flush_main(struct kmem_cache *s)
{
	unsigned int remaining;

	do {
		__slub_pcs_lock(s);

		remaining = __sheaf_flush_main_batch(s);

	} while (remaining);
}

/*
 * Returns true if the main sheaf was at least partially flushed.
 */
static bool sheaf_try_flush_main(struct kmem_cache *s)
{
	unsigned int remaining;
	bool ret = false;

	do {
		if (!__slub_pcs_trylock(s))
			return ret;

		ret = true;
		remaining = __sheaf_flush_main_batch(s);

	} while (remaining);

	return ret;
}

/*
 * Free all objects from a sheaf that's unused, i.e. not linked to any
 * cpu_sheaves, so we need no locking and batching. The locking is also not
 * necessary when flushing cpu's sheaves (both spare and main) during cpu
 * hotremove as the cpu is not executing anymore.
 */
static void sheaf_flush_unused(struct kmem_cache *s, struct slab_sheaf *sheaf)
{
	if (!sheaf->size)
		return;

	stat_add(s, SHEAF_FLUSH, sheaf->size);

	__kmem_cache_free_bulk(s, sheaf->size, __sheaf_objs(sheaf, sheaf->size));

	sheaf->size = 0;
}

static bool __rcu_free_sheaf_prepare(struct kmem_cache *s,
				     struct slab_sheaf *sheaf)
{
	bool init = slab_want_init_on_free(s);
	__slub_slot_arr_t p = __sheaf_objs(sheaf, sheaf->size);
	unsigned int i = 0;
	bool pfmemalloc = false;

	while (i < sheaf->size) {
		void *__slub_single obj = __slub_slot_get(&p[i]);
		struct slab *__slub_single __safec_nullable slab = virt_to_slab(obj);

		if (unlikely(!slab))
			__slub_bug();

		memcg_slab_free_hook(s, slab, p + i, 1);
		alloc_tagging_slab_free_hook(s, slab, p + i, 1);

		if (unlikely(!slab_free_hook(s, obj, init, true))) {
			sheaf->size--;
			__slub_slot_copy_at(p, i, sheaf->size);
			continue;
		}

		if (slab_test_pfmemalloc(slab))
			pfmemalloc = true;

		i++;
	}

	return pfmemalloc;
}

static void rcu_free_sheaf_nobarn(struct rcu_head *head)
{
	struct slab_sheaf *sheaf;
	struct kmem_cache *s;

	sheaf = __sheaf_from_rcu(head);
	s = __sheaf_cache(sheaf);

	__rcu_free_sheaf_prepare(s, sheaf);

	sheaf_flush_unused(s, sheaf);

	free_empty_sheaf(s, sheaf);
}

/*
 * Caller needs to make sure migration is disabled in order to fully flush
 * single cpu's sheaves
 *
 * must not be called from an irq
 *
 * flushing operations are rare so let's keep it simple and flush to slabs
 * directly, skipping the barn
 */
static void pcs_flush_all(struct kmem_cache *s)
{
	int __pcs_tok = 0;
	int __rcu_tok = 0;
	struct slub_percpu_sheaves *pcs;
	struct slab_sheaf *__safec_nullable spare, *__safec_nullable rcu_free;

	__slub_pcs_lock(s);
	pcs = __slub_pcs_this_cpu(&__pcs_tok, s);

	spare = __pcs_spare(pcs);
	pcs->spare = NULL;

	rcu_free = __slub_pcs_rcu_free_tok(&__rcu_tok, pcs);
	pcs->rcu_free = NULL;

	__slub_pcs_unlock(s);

	if (spare) {
		sheaf_flush_unused(s, spare);
		free_empty_sheaf(s, spare);
	}

	if (rcu_free)
		call_rcu(__sheaf_rcu(rcu_free), rcu_free_sheaf_nobarn);

	sheaf_flush_main(s);
}

static void __pcs_flush_all_cpu(struct kmem_cache *s, unsigned int cpu)
{
	struct slub_percpu_sheaves *pcs;
	struct slab_sheaf *__safec_nullable rcu_free;

	pcs = __slub_pcs_per_cpu(s, cpu);

	/* The cpu is not executing anymore so we don't need pcs->lock */
	sheaf_flush_unused(s, __pcs_main(pcs));
	{
		struct slab_sheaf *__safec_nullable spare = __pcs_spare(pcs);

		if (spare) {
			sheaf_flush_unused(s, spare);
			free_empty_sheaf(s, spare);
			pcs->spare = NULL;
		}
	}

	rcu_free = __pcs_rcu_free(pcs);
	if (rcu_free) {
		pcs->rcu_free = NULL;
		call_rcu(__sheaf_rcu(rcu_free), rcu_free_sheaf_nobarn);
	}
}

static void pcs_destroy(struct kmem_cache *s)
{
	int cpu;

	/*
	 * We may be unwinding cache creation that failed before or during the
	 * allocation of this.
	 */
	if (!s->cpu_sheaves)
		return;

	/* pcs->main can only point to the bootstrap sheaf, nothing to free */
	if (!cache_has_sheaves(s))
		goto free_pcs;

	for_each_possible_cpu(cpu) {
		struct slub_percpu_sheaves *pcs;
		struct slab_sheaf *main;

		pcs = __slub_pcs_per_cpu(s, cpu);

		/* This can happen when unwinding failed cache creation. */
		if (!pcs->main)
			continue;

		/*
		 * We have already passed __kmem_cache_shutdown() so everything
		 * was flushed and there should be no objects allocated from
		 * slabs, otherwise kmem_cache_destroy() would have aborted.
		 * Therefore something would have to be really wrong if the
		 * warnings here trigger, and we should rather leave objects and
		 * sheaves to leak in that case.
		 */

		WARN_ON(pcs->spare);
		WARN_ON(pcs->rcu_free);

		main = __pcs_main(pcs);
		if (!WARN_ON(main->size)) {
			free_empty_sheaf(s, main);
			__slub_clear_pcs_main(pcs);
		}
	}

free_pcs:
	__slub_free_cpu_sheaves(s);
	__slub_clear_cpu_sheaves(s);
}

static struct slab_sheaf *__safec_nullable
barn_get_empty_sheaf(struct node_barn *barn, bool allow_spin)
{
	struct slab_sheaf *__safec_nullable empty = NULL;
	unsigned long flags;

	if (!data_race(barn->nr_empty))
		return NULL;

	if (likely(allow_spin))
		spin_lock_irqsave(&barn->lock, flags);
	else if (!spin_trylock_irqsave(&barn->lock, flags))
		return NULL;

	if (likely(barn->nr_empty)) {
		struct slab_sheaf *found = __sheaf_first_barn(&barn->sheaves_empty);

		list_del(__sheaf_barn(found));
		barn->nr_empty--;
		empty = found;
	}

	spin_unlock_irqrestore(&barn->lock, flags);

	return empty;
}

/*
 * The following two functions are used mainly in cases where we have to undo an
 * intended action due to a race or cpu migration. Thus they do not check the
 * empty or full sheaf limits for simplicity.
 */

static void barn_put_empty_sheaf(struct node_barn *barn, struct slab_sheaf *sheaf)
{
	unsigned long flags;

	spin_lock_irqsave(&barn->lock, flags);

	list_add(__sheaf_barn(sheaf), &barn->sheaves_empty);
	barn->nr_empty++;

	spin_unlock_irqrestore(&barn->lock, flags);
}

static void barn_put_full_sheaf(struct node_barn *barn, struct slab_sheaf *sheaf)
{
	unsigned long flags;

	spin_lock_irqsave(&barn->lock, flags);

	list_add(__sheaf_barn(sheaf), &barn->sheaves_full);
	barn->nr_full++;

	spin_unlock_irqrestore(&barn->lock, flags);
}

static struct slab_sheaf *__safec_nullable
barn_get_full_or_empty_sheaf(struct node_barn *barn)
{
	struct slab_sheaf *__safec_nullable sheaf = NULL;
	unsigned long flags;

	if (!data_race(barn->nr_full) && !data_race(barn->nr_empty))
		return NULL;

	spin_lock_irqsave(&barn->lock, flags);

	if (barn->nr_full) {
		struct slab_sheaf *found = __sheaf_first_barn(&barn->sheaves_full);

		list_del(__sheaf_barn(found));
		barn->nr_full--;
		sheaf = found;
	} else if (barn->nr_empty) {
		struct slab_sheaf *found = __sheaf_first_barn(&barn->sheaves_empty);

		list_del(__sheaf_barn(found));
		barn->nr_empty--;
		sheaf = found;
	}

	spin_unlock_irqrestore(&barn->lock, flags);

	return sheaf;
}

/*
 * If a full sheaf is available, return it and put the supplied empty one to
 * barn. We ignore the limit on empty sheaves as the number of sheaves doesn't
 * change.
 */
static struct slab_sheaf *__safec_nullable
barn_replace_empty_sheaf(struct node_barn *barn, struct slab_sheaf *empty,
			 bool allow_spin)
{
	struct slab_sheaf *__safec_nullable full = NULL;
	unsigned long flags;

	if (!data_race(barn->nr_full))
		return NULL;

	if (likely(allow_spin))
		spin_lock_irqsave(&barn->lock, flags);
	else if (!spin_trylock_irqsave(&barn->lock, flags))
		return NULL;

	if (likely(barn->nr_full)) {
		struct slab_sheaf *found = __sheaf_first_barn(&barn->sheaves_full);

		list_del(__sheaf_barn(found));
		list_add(__sheaf_barn(empty), &barn->sheaves_empty);
		barn->nr_full--;
		barn->nr_empty++;
		full = found;
	}

	spin_unlock_irqrestore(&barn->lock, flags);

	return full;
}

/*
 * If an empty sheaf is available, return it and put the supplied full one to
 * barn. But if there are too many full sheaves, reject this with -E2BIG.
 */
static struct slab_sheaf *
barn_replace_full_sheaf(struct node_barn *barn, struct slab_sheaf *full,
			bool allow_spin)
{
	struct slab_sheaf *__slub_single empty;
	unsigned long flags;

	/* we don't repeat this check under barn->lock as it's not critical */
	if (data_race(barn->nr_full) >= MAX_FULL_SHEAVES)
		return __sheaf_err_ptr(-E2BIG);
	if (!data_race(barn->nr_empty))
		return __sheaf_err_ptr(-ENOMEM);

	if (likely(allow_spin))
		spin_lock_irqsave(&barn->lock, flags);
	else if (!spin_trylock_irqsave(&barn->lock, flags))
		return __sheaf_err_ptr(-EBUSY);

	if (likely(barn->nr_empty)) {
		empty = __sheaf_first_barn(&barn->sheaves_empty);
		list_del(__sheaf_barn(empty));
		list_add(__sheaf_barn(full), &barn->sheaves_full);
		barn->nr_empty--;
		barn->nr_full++;
	} else {
		empty = __sheaf_err_ptr(-ENOMEM);
	}

	spin_unlock_irqrestore(&barn->lock, flags);

	return empty;
}

static void barn_init(struct node_barn *barn)
{
	spin_lock_init(&barn->lock);
	INIT_LIST_HEAD(&barn->sheaves_full);
	INIT_LIST_HEAD(&barn->sheaves_empty);
	barn->sheaf_partial = NULL;
	barn->nr_full = 0;
	barn->nr_empty = 0;
}

static void barn_shrink(struct kmem_cache *s, struct node_barn *barn)
{
	LIST_HEAD(empty_list);
	LIST_HEAD(full_list);
	struct slab_sheaf *sheaf, *sheaf2;
	unsigned long flags;

	spin_lock_irqsave(&barn->lock, flags);

	list_splice_init(&barn->sheaves_full, &full_list);
	barn->nr_full = 0;
	list_splice_init(&barn->sheaves_empty, &empty_list);
	barn->nr_empty = 0;
	if (barn->sheaf_partial) {
		struct slab_sheaf *partial = __barn_sheaf_partial(barn);

		if (partial)
			list_add(__sheaf_barn(partial), &full_list);
		barn->sheaf_partial = NULL;
	}

	spin_unlock_irqrestore(&barn->lock, flags);

	__slub_for_each_sheaf_safe(sheaf, sheaf2, &full_list) {
		sheaf_flush_unused(s, sheaf);
		free_empty_sheaf(s, sheaf);
	}

	__slub_for_each_sheaf_safe(sheaf, sheaf2, &empty_list)
		free_empty_sheaf(s, sheaf);
}

/*
 * Slab allocation and freeing
 */
static inline struct slab *__safec_nullable
alloc_slab_page(int *tok, gfp_t flags, int node, struct kmem_cache_order_objects oo,
		bool allow_spin)
{
	struct page *_Static __safec_nullable page;
	struct slab *__safec_nullable slab;
	unsigned int order = oo_order(oo);

	(void)tok;
	if (unlikely(!allow_spin))
		page = __slub_alloc_frozen_pages_nolock(node, order);
	else if (node == NUMA_NO_NODE)
		page = __slub_alloc_frozen_pages(flags, order);
	else
		page = __alloc_frozen_pages(flags, order, node, NULL,
					    ALLOC_DEFAULT);

	if (!page)
		return NULL;

	__SetPageSlab(page);
	slab = page_slab(page);
	if (!slab) {
		WARN_ON_ONCE(1);
		return NULL;
	}
	if (page_is_pfmemalloc(page))
		slab_set_pfmemalloc(slab);

	return slab;
}

#ifdef CONFIG_SLAB_FREELIST_RANDOM
/* Pre-initialize the random sequence cache */
static int init_cache_random_seq(struct kmem_cache *s)
{
	unsigned int count = oo_objects(s->oo);
	int err;

	/* Bailout if already initialised */
	if (s->random_seq)
		return 0;

	err = cache_random_seq_create(s, count, GFP_KERNEL);
	if (err) {
		pr_err("SLUB: Unable to initialize free list for %s\n",
			s->name);
		return err;
	}

	/* Transform to an offset on the set of pages */
	if (s->random_seq) {
		unsigned int i;

		for (i = 0; i < count; i++)
			s->random_seq[i] *= s->size;
	}
	return 0;
}

/* Initialize each random sequence freelist per cache */
static void __init init_freelist_randomization(void)
{
	struct kmem_cache *s;

	mutex_lock(&slab_mutex);

	__slub_for_each_cache(s)
		init_cache_random_seq(s);

	mutex_unlock(&slab_mutex);
}

static DEFINE_PER_CPU(struct rnd_state, slab_rnd_state);

#else
static inline int init_cache_random_seq(struct kmem_cache *s)
{
	return 0;
}
static inline void init_freelist_randomization(void) { }
#endif /* CONFIG_SLAB_FREELIST_RANDOM */

static __always_inline void account_slab(struct slab *slab, int order,
					 struct kmem_cache *s, gfp_t gfp,
					 unsigned int alloc_flags)
{
	if (memcg_kmem_online() &&
			(s->flags & SLAB_ACCOUNT) &&
			!__slub_slab_obj_exts(slab))
		alloc_slab_obj_exts(slab, s, gfp,
				    alloc_flags | SLAB_ALLOC_NEW_SLAB);

	mod_node_page_state(__slub_slab_pgdat(slab), cache_vmstat_idx(s),
			    PAGE_SIZE << order);
}

static __always_inline void unaccount_slab(struct slab *slab, int order,
					   struct kmem_cache *s, bool allow_spin)
{
	/*
	 * The slab object extensions should now be freed regardless of
	 * whether mem_alloc_profiling_enabled() or not because profiling
	 * might have been disabled after slab->obj_exts got allocated.
	 */
	free_slab_obj_exts(slab, allow_spin);

	mod_node_page_state(__slub_slab_pgdat(slab), cache_vmstat_idx(s),
			    -(PAGE_SIZE << order));
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
__slub_setup_slab_debug_wrap(struct kmem_cache *s, struct slab *slab)
{
	setup_slab_debug(s, slab, slab_address(slab));
}

static void remove_partial(struct kmem_cache_node *n, struct slab *slab);
static void add_full(struct kmem_cache *s, struct kmem_cache_node *n,
		     struct slab *slab);

__unsafe static __always_inline void *__single __safec_nullable
__slub_pop_and_debug_processing(struct kmem_cache *s,
				struct kmem_cache_node *n, struct slab *slab,
				int orig_size)
{
	void *__single object = __slab_freelist(slab);

	__slab_set_freelist(slab, get_freepointer(s, object));
	__slab_add_inuse(slab, 1);

	if (!alloc_debug_processing(s, slab, object, orig_size)) {
		remove_partial(n, slab);
		return NULL;
	}
	if (__slab_inuse(slab) == __slab_objects(slab)) {
		remove_partial(n, slab);
		add_full(s, n, slab);
	}
	return __slub_reborrow_obj(s, object);
}

__unsafe static __always_inline void
__slub_free_one(void *x, unsigned long addr);
__unsafe static __always_inline void
__slub_slab_free_wrap(struct kmem_cache *s, void *x, unsigned long addr);

__unsafe static __always_inline void
__slub_free_hooks_nolock(void *x)
{
	struct slab *slab = virt_to_slab(x);
	struct kmem_cache *s = __slab_cache(slab);
	__slub_slot_t slot = __slub_slot_init(x);

	memcg_slab_free_hook(s, slab, &slot, 1);
	alloc_tagging_slab_free_hook(s, slab, &slot, 1);
}
#else
#define __slub_setup_slab_debug_wrap(s, slab) \
	setup_slab_debug((s), (slab), slab_address(slab))
#define __slub_free_one(x, addr) \
	__slab_free(__slab_cache(virt_to_slab(x)), virt_to_slab(x), (x), (x), 1, (addr))
#define __slub_slab_free_wrap(s, x, addr) \
	slab_free((s), virt_to_slab(x), (x), (addr))
#endif

/* Allocate and initialize a slab without building its freelist. */
static struct slab *__safec_nullable
allocate_slab(int *tok, struct kmem_cache *s, gfp_t flags, unsigned int alloc_flags,
	      int node)
{
	bool allow_spin = alloc_flags_allow_spinning(alloc_flags);
	struct slab *__safec_nullable slab;
	struct kmem_cache_order_objects oo = s->oo;
	gfp_t alloc_gfp;
	void *__slub_single start;

	flags &= gfp_allowed_mask;

	flags |= s->allocflags;

	/*
	 * Let the initial higher-order allocation fail under memory pressure
	 * so we fall-back to the minimum order allocation.
	 */
	alloc_gfp = (flags | __GFP_NOWARN | __GFP_NORETRY) & ~__GFP_NOFAIL;
	if ((alloc_gfp & __GFP_DIRECT_RECLAIM) && oo_order(oo) > oo_order(s->min))
		alloc_gfp = (alloc_gfp | __GFP_NOMEMALLOC) & ~__GFP_RECLAIM;

	slab = alloc_slab_page(tok, alloc_gfp, node, oo, allow_spin);
	if (unlikely(!slab)) {
		oo = s->min;
		alloc_gfp = flags;
		/*
		 * Allocation may have failed due to fragmentation.
		 * Try a lower order alloc if possible
		 */
		slab = alloc_slab_page(tok, alloc_gfp, node, oo, allow_spin);
		if (unlikely(!slab))
			return NULL;
		stat(s, ORDER_FALLBACK);
	}

	/* Initializes frozen, inuse, and any extra 64bit-only flags */
	__slab_set_counters(slab, 0);

	__slab_set_objects(slab, oo_objects(oo));

#ifdef CONFIG_64BIT
	if (__slub_cache_needs_objcg(s))
		__slab_set_obj_exts_needs_objcg(slab, 1);
#endif
	__slab_set_cache(slab, s);

	kasan_poison_slab(slab);

	start = slab_address(slab);

	__slub_setup_slab_debug_wrap(s, slab);
	init_slab_obj_exts(slab);
	/*
	 * Poison the slab before initializing the slabobj_ext array
	 * to prevent the array from being overwritten.
	 */
	alloc_slab_obj_exts_early(s, slab);
	account_slab(slab, oo_order(oo), s, flags, alloc_flags);

	return slab;
}

static struct slab *__safec_nullable
new_slab(int *tok, struct kmem_cache *s, gfp_t flags, unsigned int alloc_flags, int node)
{
	if (unlikely(flags & GFP_SLAB_BUG_MASK))
		flags = kmalloc_fix_flags(flags);

	WARN_ON_ONCE(s->ctor && (flags & __GFP_ZERO));

	flags &= GFP_RECLAIM_MASK | GFP_CONSTRAINT_MASK;

	return allocate_slab(tok, s, flags, alloc_flags, node);
}

static void __free_slab(struct kmem_cache *s, struct slab *slab, bool allow_spin)
{
	struct page *page = __slub_slab_page(slab);
	int order = compound_order(page);
	int pages = 1 << order;

	__slab_clear_pfmemalloc(slab);
	page = __slub_slab_page(slab);
	__slub_clear_page_mapping(page);
	__ClearPageSlab(page);
	mm_account_reclaimed_pages(pages);
	unaccount_slab(slab, order, s, allow_spin);
	page = __slub_slab_page(slab);
	if (allow_spin)
		free_frozen_pages(page, order);
	else
		free_frozen_pages_nolock(page, order);
}

static void free_new_slab_nolock(struct kmem_cache *s, struct slab *slab)
{
	/*
	 * Since it was just allocated, we can skip the actions in
	 * discard_slab() and free_slab().
	 */
	__free_slab(s, slab, false);
}

static void rcu_free_slab(struct rcu_head *h)
{
	struct slab *slab = __slab_from_rcu(h);

	__free_slab(__slab_cache(slab), slab, true);
}

#ifdef __SAFE_C__
__unsafe static inline void __slub_free_slab_debug_check(struct kmem_cache *s, struct slab *slab)
{
	void *__slub_single p;

	slab_pad_check(s, slab);
	for_each_object(p, s, slab_address(slab), __slab_objects(slab))
		check_object(s, slab, p, SLUB_RED_INACTIVE);
}
#else
static inline void __slub_free_slab_debug_check(struct kmem_cache *s, struct slab *slab)
{
	void *p;

	slab_pad_check(s, slab);
	for_each_object(p, s, slab_address(slab), __slab_objects(slab))
		check_object(s, slab, p, SLUB_RED_INACTIVE);
}
#endif

static void free_slab(struct kmem_cache *s, struct slab *slab)
{
	if (kmem_cache_debug_flags(s, SLAB_CONSISTENCY_CHECKS))
		__slub_free_slab_debug_check(s, slab);

	if (unlikely(s->flags & SLAB_TYPESAFE_BY_RCU))
		call_rcu(__slab_rcu(slab), rcu_free_slab);
	else
		__free_slab(s, slab, true);
}

static void discard_slab(struct kmem_cache *s, struct slab *slab)
{
	dec_slabs_node(s, __slub_slab_nid(slab), __slab_objects(slab));
	free_slab(s, slab);
}

static inline bool slab_test_node_partial(const struct slab *slab)
{
	return test_bit(SL_partial, &slab->flags.f);
}

static inline void slab_set_node_partial(struct slab *slab)
{
	set_bit(SL_partial, &slab->flags.f);
}

static inline void slab_clear_node_partial(struct slab *slab)
{
	clear_bit(SL_partial, &slab->flags.f);
}

/*
 * Management of partially allocated slabs.
 */
static inline void set_node_partial_state(struct kmem_cache_node *n,
					struct slab *slab)
{
	slab_set_node_partial(slab);
	n->nr_partial++;
}

static inline void
__add_partial(struct kmem_cache_node *n, struct slab *slab, enum add_mode mode)
{
	if (mode == ADD_TO_TAIL)
		list_add_tail(__slab_list(slab), &n->partial);
	else
		list_add(__slab_list(slab), &n->partial);
	set_node_partial_state(n, slab);
}

static inline void add_partial(struct kmem_cache_node *n,
				struct slab *slab, enum add_mode mode)
{
	slab_lockdep_assert_held(&n->list_lock);
	__add_partial(n, slab, mode);
}

static inline void clear_node_partial_state(struct kmem_cache_node *n,
					struct slab *slab)
{
	slab_clear_node_partial(slab);
	n->nr_partial--;
}

static inline void remove_partial(struct kmem_cache_node *n,
					struct slab *slab)
{
	slab_lockdep_assert_held(&n->list_lock);
	list_del(__slab_list(slab));
	clear_node_partial_state(n, slab);
}

/*
 * Called only for kmem_cache_debug() caches instead of remove_partial(), with a
 * slab from the n->partial list. Remove only a single object from the slab, do
 * the alloc_debug_processing() checks and leave the slab on the list, or move
 * it to full list if it was the last free object.
 */
static void *__safec_nullable
alloc_single_from_partial(struct kmem_cache *s, struct kmem_cache_node *n,
			  struct slab *slab, int orig_size)
{
	void *__slub_single __safec_nullable object;

	slab_lockdep_assert_held(&n->list_lock);

#ifdef CONFIG_SLUB_DEBUG
	if (s->flags & SLAB_CONSISTENCY_CHECKS) {
		if (!validate_slab_ptr(slab)) {
			slab_err(s, slab, "Not a valid slab page");
			return NULL;
		}
	}
#endif

	object = __slab_freelist(slab);
	if (unlikely(!object))
		return NULL;
#ifdef __SAFE_C__
	return __slub_pop_and_debug_processing(s, n, slab, orig_size);
#else
	__slab_set_freelist(slab, get_freepointer(s, object));
	__slab_add_inuse(slab, 1);

	if (!alloc_debug_processing(s, slab, object, orig_size)) {
		remove_partial(n, slab);
		return NULL;
	}
#endif

	if (__slab_inuse(slab) == __slab_objects(slab)) {
		remove_partial(n, slab);
		add_full(s, n, slab);
	}

	return __slub_reborrow_obj(s, object);
}

/* Return the next free object in allocation order. */
static inline void *next_slab_obj(struct kmem_cache *s,
				  struct slab_obj_iter *iter)
{
	int __iter_tok = 0;
#ifdef CONFIG_SLAB_FREELIST_RANDOM
	if (iter->random) {
		unsigned long idx;

		/*
		 * If the target page allocation failed, the number of objects on the
		 * page might be smaller than the usual size defined by the cache.
		 */
		do {
			idx = s->random_seq[iter->pos];
			iter->pos++;
			if (iter->pos >= iter->freelist_count)
				iter->pos = 0;
		} while (unlikely(idx >= iter->page_limit));

		return setup_object(s, __slub_iter_obj(&__iter_tok, iter, idx));
	}
#endif
	return setup_object(s, __slub_iter_obj(&__iter_tok, iter, iter->pos++ * s->size));
}

/* Build a freelist from the objects not yet allocated from a fresh slab. */
static inline void build_slab_freelist(struct kmem_cache *s, struct slab *slab,
				       struct slab_obj_iter *iter)
{
	unsigned int nr = __slab_objects(slab) - __slab_inuse(slab);
	unsigned int i;
	void *__slub_single cur, *__slub_single next;
	__slub_slot_t cur_slot;

	if (!nr) {
		__slab_set_freelist(slab, NULL);
		return;
	}

	cur = next_slab_obj(s, iter);
	__slab_set_freelist(slab, cur);
	__slub_slot_set(&cur_slot, cur);

	for (i = 1; i < nr; i++) {
		__slub_slot_t next_slot;

		next = next_slab_obj(s, iter);
		__slub_slot_set(&next_slot, next);
		set_freepointer(s, __slub_slot_get(&cur_slot),
				__slub_slot_get(&next_slot));
		__slub_slot_set(&cur_slot, __slub_slot_get(&next_slot));
	}

	set_freepointer(s, __slub_slot_get(&cur_slot), NULL);
}

/* Initialize an iterator over free objects in allocation order. */
static inline void init_slab_obj_iter(struct kmem_cache *s, struct slab *slab,
				      struct slab_obj_iter *iter,
				      bool allow_spin)
{
	iter->pos = 0;
	iter->start = fixup_red_left(s, slab_address(slab));

#ifdef CONFIG_SLAB_FREELIST_RANDOM
	iter->random = (__slab_objects(slab) >= 2 && s->random_seq);
	if (!iter->random)
		return;

	iter->freelist_count = oo_objects(s->oo);
	iter->page_limit = __slab_objects(slab) * s->size;

	if (allow_spin) {
		iter->pos = get_random_u32_below(iter->freelist_count);
	} else {
		struct rnd_state *state;

		/*
		 * An interrupt or NMI handler might interrupt and change
		 * the state in the middle, but that's safe.
		 */
		state = &get_cpu_var(slab_rnd_state);
		iter->pos = prandom_u32_state(state) % iter->freelist_count;
		put_cpu_var(slab_rnd_state);
	}
#endif
}

/*
 * Called only for kmem_cache_debug() caches to allocate from a freshly
 * allocated slab. Allocate a single object instead of whole freelist
 * and put the slab to the partial (or full) list.
 */
static void *__safec_nullable
alloc_single_from_new_slab(struct kmem_cache *s, struct slab *slab,
			   const struct slab_alloc_context *ac)
{
	bool allow_spin = alloc_flags_allow_spinning(ac->alloc_flags);
	int __node_tok = 0;
	struct kmem_cache_node *n;
	struct slab_obj_iter iter;
	bool needs_add_partial;
	unsigned long flags;
	void *__slub_single object;
	__slub_slot_t obj_slot;

	init_slab_obj_iter(s, slab, &iter, allow_spin);
	object = next_slab_obj(s, &iter);
	__slub_slot_set(&obj_slot, object);
	__slab_set_inuse(slab, 1);

	needs_add_partial = (__slab_objects(slab) > 1);
	build_slab_freelist(s, slab, &iter);

	object = __slub_slot_get(&obj_slot);
	/* alloc_debug_processing() always expects a valid freepointer */
	set_freepointer(s, object, __slab_freelist(slab));

	if (!alloc_debug_processing(s, slab, object, ac->orig_size)) {
		/*
		 * It's not really expected that this would fail on a
		 * freshly allocated slab, but a concurrent memory
		 * corruption in theory could cause that.
		 * Leak memory of allocated slab.
		 */
		return NULL;
	}

	n = __slub_get_node_tok(&__node_tok, s, __slub_slab_nid(slab));
	if (allow_spin) {
		spin_lock_irqsave(&n->list_lock, flags);
	} else if (!spin_trylock_irqsave(&n->list_lock, flags)) {
		/*
		 * Unlucky, discard newly allocated slab.
		 * The slab is not fully free, but it's fine as
		 * objects are not allocated to users.
		 */
		free_new_slab_nolock(s, slab);
		return NULL;
	}

	if (needs_add_partial)
		add_partial(n, slab, ADD_TO_HEAD);
	else
		add_full(s, n, slab);

	/*
	 * Debug caches require nr_slabs updates under n->list_lock so validation
	 * cannot race with slab (de)allocations and observe inconsistent state.
	 */
	inc_slabs_node(s, __slub_slab_nid(slab), __slab_objects(slab));
	spin_unlock_irqrestore(&n->list_lock, flags);

	return object;
}

static inline bool pfmemalloc_match(struct slab *slab, gfp_t gfpflags);

static bool get_partial_node_bulk(struct kmem_cache *s,
				  struct kmem_cache_node *n,
				  struct partial_bulk_context *pc,
				  bool allow_spin)
{
	struct slab *slab, *slab2;
	struct slab *__safec_nullable first = NULL, *__safec_nullable last = NULL;
	unsigned int total_free = 0;
	unsigned long flags;

	/* Racy check to avoid taking the lock unnecessarily. */
	if (!n || data_race(!n->nr_partial))
		return false;

	INIT_LIST_HEAD(&pc->slabs);

	if (allow_spin)
		spin_lock_irqsave(&n->list_lock, flags);
	else if (!spin_trylock_irqsave(&n->list_lock, flags))
		return false;

	__slub_for_each_slab_safe(slab, slab2, &n->partial) {
		struct freelist_counters flc;
		unsigned int slab_free;

		if (!pfmemalloc_match(slab, pc->flags)) {
			if (first && last) {
				list_bulk_move_tail(&pc->slabs,
						    __slab_list(first),
						    __slab_list(last));
				first = NULL;
			}
			continue;
		}

		/*
		 * determine the number of free objects in the slab racily
		 *
		 * slab_free is a lower bound due to possible subsequent
		 * concurrent freeing, so the caller may get more objects than
		 * requested and must handle that
		 */
		__fc_set_counters(&flc, data_race(READ_ONCE(*__slab_counters_ptr(slab))));
		slab_free = __fc_objects(&flc) - __fc_inuse(&flc);

		/* we have already min and this would get us over the max */
		if (total_free >= pc->min_objects
		    && total_free + slab_free > pc->max_objects)
			break;

		if (!first)
			first = slab;
		last = slab;
		clear_node_partial_state(n, slab);

		total_free += slab_free;
		if (total_free >= pc->max_objects)
			break;
	}

	if (first && last)
		__slub_list_bulk_move_slabs(&pc->slabs, first, last);

	spin_unlock_irqrestore(&n->list_lock, flags);
	return total_free > 0;
}

/*
 * Try to allocate object from a partial slab on a specific node.
 */
static void *__safec_nullable
get_from_partial_node(struct kmem_cache *s, struct kmem_cache_node *__safec_nullable n,
		      gfp_t gfp_flags, const struct slab_alloc_context *ac)
{
	struct slab *slab, *slab2;
	unsigned long flags;
	void *__slub_single __safec_nullable object = NULL;

	/*
	 * Racy check. If we mistakenly see no partial slabs then we
	 * just allocate an empty slab. If we mistakenly try to get a
	 * partial slab and there is none available then get_from_partial()
	 * will return NULL.
	 */
	if (!n || !n->nr_partial)
		return NULL;

	if (alloc_flags_allow_spinning(ac->alloc_flags))
		spin_lock_irqsave(&n->list_lock, flags);
	else if (!spin_trylock_irqsave(&n->list_lock, flags))
		return NULL;
	__slub_for_each_slab_safe(slab, slab2, &n->partial) {

		struct freelist_counters old, new;

		if (!pfmemalloc_match(slab, gfp_flags))
			continue;

		if (IS_ENABLED(CONFIG_SLUB_TINY) || kmem_cache_debug(s)) {
			object = alloc_single_from_partial(s, n, slab,
							ac->orig_size);
			if (object)
				break;
			continue;
		}

		/*
		 * get a single object from the slab. This might race against
		 * __slab_free(), which however has to take the list_lock if
		 * it's about to make the slab fully free.
		 */
		do {
			void *__slub_single __safec_nullable old_fp = __slab_freelist(slab);

			__fc_set_freelist(&old, old_fp);
			__fc_set_counters(&old, __slab_counters(slab));

			__fc_set_freelist(&new, old_fp ? get_freepointer(s, old_fp) : NULL);
			__fc_set_counters(&new, __fc_counters(&old));
			__fc_add_inuse(&new, 1);

		} while (!__slab_update_freelist(s, slab, &old, &new, "get_from_partial_node"));

		object = __fc_freelist(&old);
		if (!__fc_freelist(&new))
			remove_partial(n, slab);

		break;
	}
	spin_unlock_irqrestore(&n->list_lock, flags);
	return object;
}

/*
 * Get an object from somewhere. Search in increasing NUMA distances.
 */
static void *__safec_nullable
get_from_any_partial(struct kmem_cache *s, gfp_t gfp_flags,
		     const struct slab_alloc_context *ac)
{
#ifdef CONFIG_NUMA
	struct zonelist *zonelist;
	struct zoneref *z;
	struct zone *zone;
	enum zone_type highest_zoneidx = gfp_zone(gfp_flags);
	unsigned int cpuset_mems_cookie;
	bool allow_spin = alloc_flags_allow_spinning(ac->alloc_flags);

	/*
	 * The defrag ratio allows a configuration of the tradeoffs between
	 * inter node defragmentation and node local allocations. A lower
	 * defrag_ratio increases the tendency to do local allocations
	 * instead of attempting to obtain partial slabs from other nodes.
	 *
	 * If the defrag_ratio is set to 0 then kmalloc() always
	 * returns node local objects. If the ratio is higher then kmalloc()
	 * may return off node objects because partial slabs are obtained
	 * from other nodes and filled up.
	 *
	 * If /sys/kernel/slab/xx/remote_node_defrag_ratio is set to 100
	 * (which makes defrag_ratio = 1000) then every (well almost)
	 * allocation will first attempt to defrag slab caches on other nodes.
	 * This means scanning over all nodes to look for partial slabs which
	 * may be expensive if we do it every time we are trying to find a slab
	 * with available objects.
	 */
	if (!s->remote_node_defrag_ratio ||
			get_cycles() % 1024 > s->remote_node_defrag_ratio)
		return NULL;

	do {
		/*
		 * read_mems_allowed_begin() accesses current->mems_allowed_seq,
		 * a seqcount_spinlock_t that is not NMI-safe. Do not access
		 * current->mems_allowed_seq and avoid retry when GFP flags
		 * indicate spinning is not allowed.
		 */
		if (allow_spin)
			cpuset_mems_cookie = read_mems_allowed_begin();

		zonelist = node_zonelist(mempolicy_slab_node(), gfp_flags);
		for_each_zone_zonelist(zone, z, zonelist, highest_zoneidx) {
			int __node_tok = 0;
			struct kmem_cache_node *n;

			n = __slub_get_node_tok(&__node_tok, s, zone_to_nid(zone));

			if (n && cpuset_zone_allowed(zone, gfp_flags) &&
					n->nr_partial > s->min_partial) {

				void *__slub_single __safec_nullable object =
					get_from_partial_node(s, n, gfp_flags, ac);

				if (object) {
					/*
					 * Don't check read_mems_allowed_retry()
					 * here - if mems_allowed was updated in
					 * parallel, that was a harmless race
					 * between allocation and the cpuset
					 * update
					 */
					return object;
				}
			}
		}
	} while (allow_spin && read_mems_allowed_retry(cpuset_mems_cookie));
#endif	/* CONFIG_NUMA */
	return NULL;
}

/*
 * Get an object from a partial slab
 */
static void *__safec_nullable
get_from_partial(struct kmem_cache *s, int node, gfp_t flags,
		 const struct slab_alloc_context *ac)
{
	int __node_tok = 0;
	int searchnode = node;
	void *__slub_single __safec_nullable object;

	if (node == NUMA_NO_NODE)
		searchnode = numa_mem_id();

	object = get_from_partial_node(s, __slub_get_node_tok(&__node_tok, s, searchnode),
				       flags, ac);
	if (object || (node != NUMA_NO_NODE && (flags & __GFP_THISNODE)))
		return object;

	return get_from_any_partial(s, flags, ac);
}

static bool has_pcs_used(int cpu, struct kmem_cache *s)
{
	struct slub_percpu_sheaves *pcs;

	if (!cache_has_sheaves(s))
		return false;

	pcs = __slub_pcs_per_cpu(s, cpu);

	return (pcs->spare || pcs->rcu_free || __pcs_main(pcs)->size);
}

/*
 * Flush percpu sheaves
 *
 * Called from CPU work handler with migration disabled.
 */
static void flush_cpu_sheaves(struct work_struct *w)
{
	struct kmem_cache *s;
	struct slub_flush_work *sfw;

	sfw = __slub_sfw_from_work(w);

	s = __sfw_cache(sfw);

	if (cache_has_sheaves(s))
		pcs_flush_all(s);
}

static void flush_all_cpus_locked(struct kmem_cache *s)
{
	int __sfw_tok = 0;
	struct slub_flush_work *sfw;
	struct workqueue_struct *__safec_nullable wq = __slub_flushwq_get();
	unsigned int cpu;

	lockdep_assert_cpus_held();
	mutex_lock(&flush_lock);

	for_each_online_cpu(cpu) {
		sfw = __slub_flush_percpu(&__sfw_tok, cpu);
		if (!has_pcs_used(cpu, s)) {
			sfw->skip = true;
			continue;
		}
		INIT_WORK(&sfw->work, flush_cpu_sheaves);
		sfw->skip = false;
		sfw->s = s;
		if (wq)
			queue_work_on(cpu, wq, &sfw->work);
	}

	for_each_online_cpu(cpu) {
		sfw = __slub_flush_percpu(&__sfw_tok, cpu);
		if (sfw->skip)
			continue;
		flush_work(&sfw->work);
	}

	mutex_unlock(&flush_lock);
}

static void flush_all(struct kmem_cache *s)
{
	cpus_read_lock();
	flush_all_cpus_locked(s);
	cpus_read_unlock();
}

struct deferred_percpu_work {
	struct llist_head objects;
	struct llist_head objects_by_rcu;
	struct llist_head rcu_sheaves;
	struct irq_work work;
};

static void deferred_percpu_work_fn(struct irq_work *work);

__unsafe static DEFINE_PER_CPU(struct deferred_percpu_work, deferred_percpu_work) = {
	.objects = LLIST_HEAD_INIT(objects),
	.objects_by_rcu = LLIST_HEAD_INIT(objects_by_rcu),
	.rcu_sheaves = LLIST_HEAD_INIT(rcu_sheaves),
#ifdef __SAFE_C__
	.work = {
		.node = { .u_flags = 0 },
		.func = deferred_percpu_work_fn,
		.irqwait = __RCUWAIT_INITIALIZER(irqwait),
	},
#else
	.work = IRQ_WORK_INIT(deferred_percpu_work_fn),
#endif
};

#ifdef __SAFE_C__
__unsafe static inline struct deferred_percpu_work *
__slub_dpw_this_cpu_raw(const int *anchor)
{
	(void)anchor;
	return this_cpu_ptr(&deferred_percpu_work);
}
#define __slub_dpw_this_cpu()	__slub_dpw_this_cpu_raw(&__slub_anchor)

__unsafe static inline struct irq_work *
__slub_dpw_work_percpu_raw(const int *anchor, int cpu)
{
	(void)anchor;
	return &per_cpu_ptr(&deferred_percpu_work, cpu)->work;
}
#define __slub_dpw_work_percpu(cpu) __slub_dpw_work_percpu_raw(&__slub_anchor, (cpu))

__unsafe static inline struct deferred_percpu_work *
__slub_dpw_from_work(struct irq_work *work)
{
	return container_of(work, struct deferred_percpu_work, work);
}

__unsafe static inline bool
__slub_llist_add_off(void *base, unsigned int off, struct llist_head *head)
{
	return llist_add(__unsafe_forge_single(struct llist_node *,
					       (unsigned long)base + off), head);
}

__unsafe static inline bool
__slub_llist_add_kvfree(struct kvfree_rcu_head *head, struct llist_head *list)
{
	return llist_add((struct llist_node *)head, list);
}

__unsafe static inline void __slub_kvfree_call_rcu_pos(struct llist_node *pos)
{
	void *__single head = (void *)pos;
	void *__single objp = kvmalloc_obj_start_addr(head);

	kvfree_call_rcu((struct kvfree_rcu_head *)head, objp);
}
#else
#define __slub_dpw_this_cpu()			this_cpu_ptr(&deferred_percpu_work)
#define __slub_dpw_work_percpu(cpu)		(&per_cpu_ptr(&deferred_percpu_work, (cpu))->work)
#define __slub_dpw_from_work(w)			container_of((w), struct deferred_percpu_work, work)
#define __slub_llist_add_off(base, off, head)	llist_add((base) + (off), (head))
#define __slub_llist_add_kvfree(head, list)	llist_add((struct llist_node *)(head), (list))
static inline void __slub_kvfree_call_rcu_pos(struct llist_node *pos)
{
	void *head = pos;
	void *objp = kvmalloc_obj_start_addr(head);

	kvfree_call_rcu(head, objp);
}
#endif

static void flush_rcu_sheaf(struct work_struct *w)
{
	int __pcs_tok = 0;
	struct slub_percpu_sheaves *pcs;
	struct slab_sheaf *__safec_nullable rcu_free;
	struct slub_flush_work *sfw;
	struct kmem_cache *s;

	sfw = __slub_sfw_from_work(w);
	s = __sfw_cache(sfw);

	__slub_pcs_lock(s);
	pcs = __slub_pcs_this_cpu(&__pcs_tok, s);

	rcu_free = __pcs_rcu_free(pcs);
	pcs->rcu_free = NULL;

	__slub_pcs_unlock(s);

	if (rcu_free)
		call_rcu(__sheaf_rcu(rcu_free), rcu_free_sheaf_nobarn);
}


/* needed for kvfree_rcu_barrier() */
void flush_rcu_sheaves_on_cache(struct kmem_cache *s)
{
	int __sfw_tok = 0;
	struct slub_flush_work *sfw;
	struct workqueue_struct *__safec_nullable wq = __slub_flushwq_get();
	unsigned int cpu;

	lockdep_assert_cpus_held();
	mutex_lock(&flush_lock);

	for_each_online_cpu(cpu) {
		sfw = __slub_flush_percpu(&__sfw_tok, cpu);

		/*
		 * we don't check if rcu_free sheaf exists - racing
		 * __kfree_rcu_sheaf() might have just removed it.
		 * by executing flush_rcu_sheaf() on the cpu we make
		 * sure the __kfree_rcu_sheaf() finished its call_rcu()
		 */

		INIT_WORK(&sfw->work, flush_rcu_sheaf);
		sfw->s = s;
		if (wq)
			queue_work_on(cpu, wq, &sfw->work);
	}

	for_each_online_cpu(cpu) {
		sfw = __slub_flush_percpu(&__sfw_tok, cpu);
		flush_work(&sfw->work);
	}

	mutex_unlock(&flush_lock);
}

void flush_all_rcu_sheaves(void)
{
	struct kmem_cache *s;

	deferred_work_barrier();

	cpus_read_lock();
	mutex_lock(&slab_mutex);

	__slub_for_each_cache(s) {
		if (!cache_has_sheaves(s))
			continue;
		flush_rcu_sheaves_on_cache(s);
	}

	mutex_unlock(&slab_mutex);
	cpus_read_unlock();

	rcu_barrier();
}

static int slub_cpu_setup(unsigned int cpu)
{
	int nid = cpu_to_node(cpu);
	struct kmem_cache *s;
	int ret = 0;

	/*
	 * we never clear a nid so it's safe to do a quick check before taking
	 * the mutex, and then recheck to handle parallel cpu hotplug safely
	 */
	if (node_isset(nid, slab_barn_nodes))
		return 0;

	mutex_lock(&slab_mutex);

	if (node_isset(nid, slab_barn_nodes))
		goto out;

	__slub_for_each_cache(s) {
		int __barn_tok = 0;
		struct node_barn *barn;

		/*
		 * barn might already exist if a previous callback failed midway
		 */
		if (!cache_has_sheaves(s) || get_barn_node(s, nid))
			continue;

		barn = __slub_alloc_barn_node(&__barn_tok, nid);

		if (!barn) {
			ret = -ENOMEM;
			goto out;
		}

		barn_init(barn);
		__slub_set_per_node_barn(s, nid, barn);
	}
	node_set(nid, slab_barn_nodes);

out:
	mutex_unlock(&slab_mutex);

	return ret;
}

/*
 * Use the cpu notifier to insure that the cpu slabs are flushed when
 * necessary.
 */
static int slub_cpu_dead(unsigned int cpu)
{
	struct kmem_cache *s;

	mutex_lock(&slab_mutex);
	__slub_for_each_cache(s) {
		if (cache_has_sheaves(s))
			__pcs_flush_all_cpu(s, cpu);
	}
	mutex_unlock(&slab_mutex);
	return 0;
}

#ifdef CONFIG_SLUB_DEBUG
static int count_free(struct slab *slab)
{
	return slab->objects - slab->inuse;
}

static inline unsigned long node_nr_objs(struct kmem_cache_node *n)
{
	return atomic_long_read(&n->total_objects);
}

/* Supports checking bulk free of a constructed freelist */
static inline bool free_debug_processing(struct kmem_cache *s,
	struct slab *slab, void *head, void *tail, int *bulk_cnt,
	unsigned long addr, depot_stack_handle_t handle)
{
	bool checks_ok = false;
	void *object = head;
	int cnt = 0;

	if (s->flags & SLAB_CONSISTENCY_CHECKS) {
		if (!check_slab(s, slab))
			goto out;
	}

	if (slab->inuse < *bulk_cnt) {
		slab_err(s, slab, "Slab has %d allocated objects but %d are to be freed\n",
			 slab->inuse, *bulk_cnt);
		goto out;
	}

next_object:

	if (++cnt > *bulk_cnt)
		goto out_cnt;

	if (s->flags & SLAB_CONSISTENCY_CHECKS) {
		if (!free_consistency_checks(s, slab, object, addr))
			goto out;
	}

	if (s->flags & SLAB_STORE_USER)
		set_track_update(s, object, TRACK_FREE, addr, handle);
	trace(s, slab, object, 0);
	/* Freepointer not overwritten by init_object(), SLAB_POISON moved it */
	init_object(s, object, SLUB_RED_INACTIVE);

	/* Reached end of constructed freelist yet? */
	if (object != tail) {
		object = get_freepointer(s, object);
		goto next_object;
	}
	checks_ok = true;

out_cnt:
	if (cnt != *bulk_cnt) {
		slab_err(s, slab, "Bulk free expected %d objects but found %d\n",
			 *bulk_cnt, cnt);
		*bulk_cnt = cnt;
	}

out:

	if (!checks_ok)
		slab_fix(s, "Object at 0x%p not freed", object);

	return checks_ok;
}
#endif /* CONFIG_SLUB_DEBUG */

#if defined(CONFIG_SLUB_DEBUG) || defined(SLAB_SUPPORTS_SYSFS)
static unsigned long count_partial(struct kmem_cache_node *n,
					int (*get_count)(struct slab *))
{
	unsigned long flags;
	unsigned long x = 0;
	struct slab *slab;

	spin_lock_irqsave(&n->list_lock, flags);
	list_for_each_entry(slab, &n->partial, slab_list)
		x += get_count(slab);
	spin_unlock_irqrestore(&n->list_lock, flags);
	return x;
}
#endif /* CONFIG_SLUB_DEBUG || SLAB_SUPPORTS_SYSFS */

#ifdef CONFIG_SLUB_DEBUG
#define MAX_PARTIAL_TO_SCAN 10000

static unsigned long count_partial_free_approx(struct kmem_cache_node *n)
{
	unsigned long flags;
	unsigned long x = 0;
	struct slab *slab;

	spin_lock_irqsave(&n->list_lock, flags);
	if (n->nr_partial <= MAX_PARTIAL_TO_SCAN) {
		list_for_each_entry(slab, &n->partial, slab_list)
			x += slab->objects - slab->inuse;
	} else {
		/*
		 * For a long list, approximate the total count of objects in
		 * it to meet the limit on the number of slabs to scan.
		 * Scan from both the list's head and tail for better accuracy.
		 */
		unsigned long scanned = 0;

		list_for_each_entry(slab, &n->partial, slab_list) {
			x += slab->objects - slab->inuse;
			if (++scanned == MAX_PARTIAL_TO_SCAN / 2)
				break;
		}
		list_for_each_entry_reverse(slab, &n->partial, slab_list) {
			x += slab->objects - slab->inuse;
			if (++scanned == MAX_PARTIAL_TO_SCAN)
				break;
		}
		x = mult_frac(x, n->nr_partial, scanned);
		x = min(x, node_nr_objs(n));
	}
	spin_unlock_irqrestore(&n->list_lock, flags);
	return x;
}

static noinline void
slab_out_of_memory(struct kmem_cache *s, gfp_t gfpflags, int nid)
{
	static DEFINE_RATELIMIT_STATE(slub_oom_rs, DEFAULT_RATELIMIT_INTERVAL,
				      DEFAULT_RATELIMIT_BURST);
	int cpu = raw_smp_processor_id();
	int node;
	struct kmem_cache_node *n;

	if ((gfpflags & __GFP_NOWARN) || !__ratelimit(&slub_oom_rs))
		return;

	pr_warn("SLUB: Unable to allocate memory on CPU %u (of node %d) on node %d, gfp=%#x(%pGg)\n",
		cpu, cpu_to_node(cpu), nid, gfpflags, &gfpflags);
	pr_warn("  cache: %s, object size: %u, buffer size: %u, default order: %u, min order: %u\n",
		s->name, s->object_size, s->size, oo_order(s->oo),
		oo_order(s->min));

	if (oo_order(s->min) > get_order(s->object_size))
		pr_warn("  %s debugging increased min order, use slab_debug=O to disable.\n",
			s->name);

	for_each_kmem_cache_node(s, node, n) {
		unsigned long nr_slabs;
		unsigned long nr_objs;
		unsigned long nr_free;

		nr_free  = count_partial_free_approx(n);
		nr_slabs = node_nr_slabs(n);
		nr_objs  = node_nr_objs(n);

		pr_warn("  node %d: slabs: %ld, objs: %ld, free: %ld\n",
			node, nr_slabs, nr_objs, nr_free);
	}
}
#else /* CONFIG_SLUB_DEBUG */
static inline void
slab_out_of_memory(struct kmem_cache *s, gfp_t gfpflags, int nid) { }
#endif

static inline bool pfmemalloc_match(struct slab *slab, gfp_t gfpflags)
{
	if (unlikely(slab_test_pfmemalloc(slab)))
		return gfp_pfmemalloc_allowed(gfpflags);

	return true;
}

/*
 * Get the slab's freelist and do not freeze it.
 *
 * Assumes the slab is isolated from node partial list and not frozen.
 *
 * Assumes this is performed only for caches without debugging so we
 * don't need to worry about adding the slab to the full list.
 */
static inline void *__safec_nullable
get_freelist_nofreeze(struct kmem_cache *s, struct slab *slab, unsigned int *count)
{
	struct freelist_counters old, new;

	do {
		__fc_set_freelist(&old, __slab_freelist(slab));
		__fc_set_counters(&old, __slab_counters(slab));

		__fc_set_freelist(&new, NULL);
		__fc_set_counters(&new, __fc_counters(&old));
		VM_WARN_ON_ONCE(__fc_frozen(&new));

		__fc_set_inuse(&new, __fc_objects(&old));

	} while (!slab_update_freelist(s, slab, &old, &new, "get_freelist_nofreeze"));

	*count = __fc_objects(&old) - __fc_inuse(&old);
	return __slub_reborrow_obj_nullable(s, __fc_freelist(&old));
}

/*
 * If the object has been wiped upon free, make sure it's fully initialized by
 * zeroing out freelist pointer.
 *
 * Note that we also wipe custom freelist pointers.
 */
static __always_inline void maybe_wipe_obj_freeptr(const struct kmem_cache *s,
						   void *__safec_nullable obj)
{
	if (unlikely(__slub_want_init_on_free(s)) && obj &&
	    !freeptr_outside_object(s))
		__slub_memset_off(kasan_reset_tag(obj), s->offset, 0, sizeof(void *));
}

static unsigned int alloc_from_new_slab(struct kmem_cache *s, struct slab *slab,
		__slub_slot_arr_t p, unsigned int count, bool allow_spin)
{
	unsigned int allocated = 0;
	struct slab_obj_iter iter;
	bool needs_add_partial = true;
	unsigned long flags;
	unsigned int objs = __slab_objects(slab);

	/*
	 * Are we going to put the slab on the partial list?
	 * Note slab->inuse is 0 on a new slab.
	 */
	if (count >= objs) {
		needs_add_partial = false;
		count = objs;
	}

	init_slab_obj_iter(s, slab, &iter, allow_spin);

	while (allocated < count) {
		__slub_slot_set(&p[allocated], next_slab_obj(s, &iter));
		allocated++;
	}
	__slab_set_inuse(slab, count);
	build_slab_freelist(s, slab, &iter);

	if (needs_add_partial) {
		struct kmem_cache_node *n = get_node(s, __slub_slab_nid(slab));

		if (allow_spin) {
			spin_lock_irqsave(&n->list_lock, flags);
		} else if (!spin_trylock_irqsave(&n->list_lock, flags)) {
			/*
			 * Unlucky, discard newly allocated slab.
			 * The slab is not fully free, but it's fine as
			 * objects are not allocated to users.
			 */
			free_new_slab_nolock(s, slab);
			return 0;
		}
		add_partial(n, slab, ADD_TO_HEAD);
		spin_unlock_irqrestore(&n->list_lock, flags);
	}

	inc_slabs_node(s, __slub_slab_nid(slab), objs);
	return allocated;
}

/*
 * Slow path. We failed to allocate via percpu sheaves or they are not available
 * due to bootstrap or debugging enabled or SLUB_TINY.
 *
 * We try to allocate from partial slab lists and fall back to allocating a new
 * slab.
 */
static void *__safec_nullable
___slab_alloc(struct kmem_cache *s, gfp_t gfpflags, int node,
	      const struct slab_alloc_context *ac)
{
	int __slab_tok = 0;
	bool allow_spin = alloc_flags_allow_spinning(ac->alloc_flags);
	gfp_t trynode_flags;
	void *__slub_single __safec_nullable object;
	struct slab *__safec_nullable slab;
	bool try_thisnode = true;

	stat(s, ALLOC_SLOWPATH);

new_objects:

	trynode_flags = gfpflags;
	/*
	 * When a preferred node is indicated but no __GFP_THISNODE
	 *
	 * 1) try to get a partial slab from target node only by having
	 *    __GFP_THISNODE in trynode_flags for get_from_partial()
	 * 2) if 1) failed, try to allocate a new slab from target node with
	 *    (at most) GFP_NOWAIT | __GFP_THISNODE opportunistically
	 * 3) if 2) failed, retry with original gfpflags which will allow
	 *    get_from_partial() try partial lists of other nodes before
	 *    potentially allocating new page from other nodes
	 */
	if (unlikely(node != NUMA_NO_NODE && !(gfpflags & __GFP_THISNODE)
		     && try_thisnode)) {
		trynode_flags &= GFP_NOWAIT | __GFP_NOMEMALLOC | __GFP_ACCOUNT;
		trynode_flags |= __GFP_NOWARN | __GFP_THISNODE;
	}

	object = get_from_partial(s, node, trynode_flags, ac);
	if (object)
		goto success;

	slab = new_slab(&__slab_tok, s, trynode_flags, ac->alloc_flags, node);

	if (unlikely(!slab)) {
		if (node != NUMA_NO_NODE && !(gfpflags & __GFP_THISNODE)
		    && try_thisnode) {
			try_thisnode = false;
			goto new_objects;
		}
		slab_out_of_memory(s, gfpflags, node);
		return NULL;
	}

	stat(s, ALLOC_SLAB);

	if (IS_ENABLED(CONFIG_SLUB_TINY) || kmem_cache_debug(s)) {
		object = alloc_single_from_new_slab(s, slab, ac);

		if (likely(object))
			goto success;
	} else {
		__slub_slot_t single_obj = __slub_slot_init(NULL);

		/* we don't need to check SLAB_STORE_USER here */
		if (alloc_from_new_slab(s, slab, &single_obj, 1, allow_spin))
			return __slub_slot_get(&single_obj);
	}

	if (allow_spin)
		goto new_objects;

	/* This could cause an endless loop. Fail instead. */
	return NULL;

success:
	{
		__slub_slot_t obj_slot = __slub_slot_init(object);

		if (kmem_cache_debug_flags(s, SLAB_STORE_USER))
			set_track(s, __slub_slot_get(&obj_slot), TRACK_ALLOC,
				  ac->caller_addr, gfpflags);

		return __slub_reborrow_obj(s, __slub_slot_get(&obj_slot));
	}
}

static __always_inline int apply_strict_numa_policy(int node)
{
#ifdef CONFIG_NUMA
	if (static_branch_unlikely(&strict_numa) &&
			node == NUMA_NO_NODE) {

		struct mempolicy *mpol = current->mempolicy;

		if (mpol) {
			/*
			 * Special BIND rule support. If the local node
			 * is in permitted set then do not redirect
			 * to a particular node.
			 * Otherwise we apply the memory policy to get
			 * the node we need to allocate on.
			 */
			if (mpol->mode != MPOL_BIND ||
					!node_isset(numa_mem_id(), mpol->nodes))
				node = mempolicy_slab_node();
		}
	}
#endif
	return node;
}

static __fastpath_inline
struct kmem_cache *__safec_nullable
slab_pre_alloc_hook(struct kmem_cache *s, gfp_t flags)
{
	flags &= gfp_allowed_mask;

	might_alloc(flags);

	if (unlikely(should_failslab(s, flags)))
		return NULL;

	return s;
}

static __fastpath_inline
bool slab_post_alloc_hook(struct kmem_cache *s, gfp_t flags, size_t size,
			  __slub_slot_arr_t p,
			  const struct slab_alloc_context *ac)
{
	bool init = slab_want_init_on_alloc(flags, s);
	unsigned int zero_size = s->object_size;
	gfp_t init_flags = flags & gfp_allowed_mask;
	bool kasan_init = false;

	/*
	 * For kmalloc object, the allocated size (object_size) can be larger
	 * than the requested size (orig_size). We however need to zero the
	 * whole object_size to handle possible later krealloc() with
	 *__GFP_ZERO properly.
	 *
	 * But if we keep track of the requested size, krealloc() uses that
	 * information. Additionally if red zoning is enabled, the extra space
	 * is also red zone, so we should not overwrite it. So limit zeroing to
	 * orig_size if we track it.
	 */
	if (slub_debug_orig_size(s))
		zero_size = ac->orig_size;

	/*
	 * ARM64 can set memory tags and zero the memory using a single
	 * instruction. Since HW_TAGS KASAN uses that while tagging the object,
	 * separate zeroing is unnecessary.
	 *
	 * However, KASAN never zeroes memory when slab_debug is enabled to
	 * avoid overwriting SLUB redzones. This does not lead to a performance
	 * penalty on production builds, as slab_debug is not intended to be
	 * enabled there.
	 */
	if (kasan_has_integrated_init() && !__slub_debug_enabled()) {
		kasan_init = init;
		init = false;
	}

	for (size_t i = 0; i < size; i++) {
		void *__slub_single __safec_nullable obj = __slub_slot_get_nullable(&p[i]);

		if (unlikely(!obj))
			continue;

		obj = kasan_slab_alloc(s, obj, init_flags, kasan_init);
		__slub_slot_set(&p[i], obj);
		if (unlikely(!obj))
			continue;

		/*
		 * memset and hooks come after KASAN as p[i] might get tagged
		 *
		 * kfence zeroes the object instead of SLUB to avoid overwriting
		 * its own redzone starting at orig_size, which could happen
		 * with SLUB zeroing full s->object_size
		 */
		if (init && !is_kfence_address(obj))
			__slub_memset_off(kasan_reset_tag(obj), 0, 0, zero_size);

		if (alloc_flags_allow_spinning(ac->alloc_flags))
			kmemleak_alloc_recursive(obj, s->object_size, 1,
						 s->flags, init_flags);
		__slub_kmsan_slab_alloc(s, obj, init_flags);
		__slub_alloc_tagging_slab_alloc_hook(s, obj, flags, ac->alloc_flags);
	}

	return memcg_slab_post_alloc_hook(s, flags, size, p, ac);
}

/*
 * Replace the empty main sheaf with a (at least partially) full sheaf.
 *
 * Must be called with the cpu_sheaves local lock locked. If successful, returns
 * the pcs pointer and the local lock locked (possibly on a different cpu than
 * initially called). If not successful, returns NULL and the local lock
 * unlocked.
 */
static struct slub_percpu_sheaves *__safec_nullable
__pcs_replace_empty_main(int *pcs_tok, struct kmem_cache *s,
			 gfp_t gfp, unsigned int alloc_flags)
{
	int __sh_tok = 0;
	int __barn_tok = 0;
	struct slub_percpu_sheaves *pcs = __slub_pcs_this_cpu(pcs_tok, s);
	struct slab_sheaf *__safec_nullable empty = NULL;
	struct slab_sheaf *__safec_nullable full;
	struct slab_sheaf *__safec_nullable spare;
	struct node_barn *__safec_nullable barn;
	bool allow_spin;

	__slub_pcs_lockdep_assert_held(s);

	/* Bootstrap or debug cache, back off */
	if (unlikely(!cache_has_sheaves(s))) {
		__slub_pcs_unlock(s);
		return NULL;
	}

	spare = __pcs_spare(pcs);
	if (spare && spare->size > 0) {
		__pcs_swap_main_spare(pcs);
		return pcs;
	}

	barn = __slub_get_barn(&__barn_tok, s);
	if (!barn) {
		__slub_pcs_unlock(s);
		return NULL;
	}

	allow_spin = alloc_flags_allow_spinning(alloc_flags);

	full = barn_replace_empty_sheaf(barn, __pcs_main(pcs), allow_spin);

	if (full) {
		stat(s, BARN_GET);
		pcs->main = full;
		return pcs;
	}

	stat(s, BARN_GET_FAIL);

	if (allow_spin) {
		spare = __slub_pcs_spare_tok(&__sh_tok, pcs);
		if (spare) {
			empty = spare;
			pcs->spare = NULL;
		} else {
			empty = __slub_reborrow_sheaf_tok(&__sh_tok,
				barn_get_empty_sheaf(barn, true));
		}
	}

	__slub_pcs_unlock(s);
	pcs = NULL;

	if (!allow_spin)
		return NULL;

	if (!empty) {
		empty = alloc_empty_sheaf(&__sh_tok, s, gfp, alloc_flags);
		if (!empty)
			return NULL;
	}

	if (refill_sheaf(s, empty, gfp | __GFP_NOMEMALLOC | __GFP_NOWARN)) {
		/*
		 * we must be very low on memory so don't bother
		 * with the barn
		 */
		sheaf_flush_unused(s, empty);
		free_empty_sheaf(s, empty);

		return NULL;
	}

	full = empty;
	empty = NULL;

	if (!__slub_pcs_trylock(s))
		goto barn_put;
	pcs = __slub_pcs_this_cpu(pcs_tok, s);

	/*
	 * If we put any empty or full sheaf to the barn below, it's due to
	 * racing or being migrated to a different cpu. Breaching the barn's
	 * sheaf limits should be thus rare enough so just ignore them to
	 * simplify the recovery.
	 */

	if (__pcs_main(pcs)->size == 0) {
		if (!pcs->spare)
			pcs->spare = pcs->main;
		else
			barn_put_empty_sheaf(barn, __pcs_main(pcs));
		pcs->main = full;
		return pcs;
	}

	spare = __pcs_spare(pcs);
	if (!spare) {
		pcs->spare = full;
		return pcs;
	}

	if (spare->size == 0) {
		barn_put_empty_sheaf(barn, spare);
		pcs->spare = full;
		return pcs;
	}

barn_put:
	barn_put_full_sheaf(barn, full);
	stat(s, BARN_PUT);

	return pcs;
}

static __fastpath_inline
void *__safec_nullable
alloc_from_pcs(struct kmem_cache *s, gfp_t gfp, unsigned int alloc_flags, int node)
{
	int __pcs_tok = 0;
	struct slub_percpu_sheaves *pcs;
	struct slab_sheaf *main;
	bool node_requested;
	void *__slub_single object;

	node_requested = IS_ENABLED(CONFIG_NUMA) && node != NUMA_NO_NODE;

	/*
	 * We assume the percpu sheaves contain only local objects although it's
	 * not completely guaranteed, so we verify later.
	 */
	if (unlikely(node_requested && node != numa_mem_id())) {
		stat(s, ALLOC_NODE_MISMATCH);
		return NULL;
	}

	if (!__slub_pcs_trylock(s))
		return NULL;

	pcs = __slub_pcs_this_cpu(&__pcs_tok, s);

	if (unlikely(__pcs_main(pcs)->size == 0)) {
		pcs = __pcs_replace_empty_main(&__pcs_tok, s, gfp, alloc_flags);
		if (unlikely(!pcs))
			return NULL;
	}

	main = __pcs_main(pcs);
	object = __slub_slot_get(&__sheaf_objs(main, s->sheaf_capacity)[main->size - 1]);

	if (unlikely(node_requested)) {
		/*
		 * Verify that the object was from the node we want. This could
		 * be false because of cpu migration during an unlocked part of
		 * the current allocation or previous freeing process.
		 */
		if (page_to_nid(__slub_virt_to_page(object)) != node) {
			__slub_pcs_unlock(s);
			stat(s, ALLOC_NODE_MISMATCH);
			return NULL;
		}
	}

	main->size--;

	__slub_pcs_unlock(s);

	stat(s, ALLOC_FASTPATH);

	return object;
}

static __fastpath_inline
unsigned int alloc_from_pcs_bulk(struct kmem_cache *s, size_t size,
				 __slub_slot_arr_t p)
{
	int __pcs_tok = 0;
	struct slub_percpu_sheaves *pcs;
	struct slab_sheaf *main;
	unsigned int allocated = 0;
	unsigned int batch;

next_batch:
	if (!__slub_pcs_trylock(s))
		return allocated;

	pcs = __slub_pcs_this_cpu(&__pcs_tok, s);

	if (unlikely(__pcs_main(pcs)->size == 0)) {

		struct slab_sheaf *__safec_nullable full;
		struct slab_sheaf *__safec_nullable spare;
		struct node_barn *__safec_nullable barn;

		if (unlikely(!cache_has_sheaves(s))) {
			__slub_pcs_unlock(s);
			return allocated;
		}

		spare = __pcs_spare(pcs);
		if (spare && spare->size > 0) {
			__pcs_swap_main_spare(pcs);
			goto do_alloc;
		}

		barn = get_barn(s);
		if (!barn) {
			__slub_pcs_unlock(s);
			return allocated;
		}

		full = barn_replace_empty_sheaf(barn, __pcs_main(pcs),
						/* allow_spin = */ true);

		if (full) {
			stat(s, BARN_GET);
			pcs->main = full;
			goto do_alloc;
		}

		stat(s, BARN_GET_FAIL);

		__slub_pcs_unlock(s);

		/*
		 * Once full sheaves in barn are depleted, let the bulk
		 * allocation continue from slab pages, otherwise we would just
		 * be copying arrays of pointers twice.
		 */
		return allocated;
	}

do_alloc:

	main = __pcs_main(pcs);
	batch = min(size, main->size);

	main->size -= batch;
	__slub_copy_slots(p, __sheaf_objs(main, s->sheaf_capacity) + main->size, batch);

	__slub_pcs_unlock(s);

	stat_add(s, ALLOC_FASTPATH, batch);

	allocated += batch;

	if (batch < size) {
		p += batch;
		size -= batch;
		goto next_batch;
	}

	return allocated;
}


/*
 * Inlined fastpath so that allocation functions (kmalloc, kmem_cache_alloc)
 * have the fastpath folded into their functions. So no function call
 * overhead for requests that can be satisfied on the fastpath.
 *
 * The fastpath works by first checking if the lockless freelist can be used.
 * If not then __slab_alloc is called for slow processing.
 *
 * Otherwise we can simply pick the next object from the lockless free list.
 */
static __fastpath_inline void *__safec_nullable
slab_alloc_node(struct kmem_cache *s, gfp_t gfpflags, int node,
		const struct slab_alloc_context *ac)
{
	void *__slub_single __safec_nullable object;
	struct kmem_cache *__safec_nullable pre;

	pre = slab_pre_alloc_hook(s, gfpflags);
	if (unlikely(!pre))
		return NULL;
	s = pre;

	object = kfence_alloc(s, ac->orig_size, gfpflags);
	if (unlikely(object))
		goto out;

	node = apply_strict_numa_policy(node);

	object = alloc_from_pcs(s, gfpflags, ac->alloc_flags, node);

	if (unlikely(!object))
		object = ___slab_alloc(s, gfpflags, node, ac);

	maybe_wipe_obj_freeptr(s, object);

out:
	/*
	 * In case this fails due to memcg_slab_post_alloc_hook(),
	 * object is set to NULL
	 */
	{
		__slub_slot_t slot = __slub_slot_init(object);

		slab_post_alloc_hook(s, gfpflags, 1, &slot, ac);
		object = __slub_slot_get_nullable(&slot);
	}

	return object;
}

void *kmem_cache_alloc_noprof(struct kmem_cache *s, gfp_t gfpflags)
{
	void *__slub_single __safec_nullable ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, __slub_ret_ip(), s->object_size,
		       SLAB_ALLOC_DEFAULT, NULL);

	ret = slab_alloc_node(s, gfpflags, NUMA_NO_NODE, &ac);

	__slub_trace_kmem_cache_alloc(__slub_ret_ip(), ret, s, gfpflags, NUMA_NO_NODE);

	__unsafe { return ret; }
}
EXPORT_SYMBOL(kmem_cache_alloc_noprof);

void *kmem_cache_alloc_lru_noprof(struct kmem_cache *s, struct list_lru *__safec_nullable lru,
			   gfp_t gfpflags)
{
	void *__slub_single __safec_nullable ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, __slub_ret_ip(), s->object_size,
		       SLAB_ALLOC_DEFAULT, lru);

	ret = slab_alloc_node(s, gfpflags, NUMA_NO_NODE, &ac);

	__slub_trace_kmem_cache_alloc(__slub_ret_ip(), ret, s, gfpflags, NUMA_NO_NODE);

	__unsafe { return ret; }
}
EXPORT_SYMBOL(kmem_cache_alloc_lru_noprof);

bool kmem_cache_charge(void *objp, gfp_t gfpflags)
{
	if (!memcg_kmem_online())
		return true;

	return memcg_slab_post_charge(objp, gfpflags);
}
EXPORT_SYMBOL(kmem_cache_charge);

/**
 * kmem_cache_alloc_node - Allocate an object on the specified node
 * @s: The cache to allocate from.
 * @gfpflags: See kmalloc().
 * @node: node number of the target node.
 *
 * Identical to kmem_cache_alloc but it will allocate memory on the given
 * node, which can improve the performance for cpu bound structures.
 *
 * Fallback to other node is possible if __GFP_THISNODE is not set.
 *
 * Return: pointer to the new object or %NULL in case of error
 */
void *kmem_cache_alloc_node_noprof(struct kmem_cache *s, gfp_t gfpflags, int node)
{
	void *__slub_single __safec_nullable ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, __slub_ret_ip(), s->object_size,
		       SLAB_ALLOC_DEFAULT, NULL);

	ret = slab_alloc_node(s, gfpflags, node, &ac);

	__slub_trace_kmem_cache_alloc(__slub_ret_ip(), ret, s, gfpflags, node);

	__unsafe { return ret; }
}
EXPORT_SYMBOL(kmem_cache_alloc_node_noprof);

/*
 * Refill @sheaf from the barn: from its partial sheaf first, then from its full
 * sheaves. A sheaf that objects were copied from stays in the barn as the
 * partial sheaf if it still holds objects, or goes on the empty list if it is
 * empty.
 *
 * Returns true if the sheaf is now full, at s->sheaf_capacity.
 * Returns false if the sheaf is still not full.
 */
static bool refill_sheaf_from_barn(struct kmem_cache *s,
				   struct slab_sheaf *sheaf)
{
	struct node_barn *__safec_nullable barn = get_barn(s);
	int __src_tok = 0;
	struct slab_sheaf *__safec_nullable src;
	unsigned int to_move;
	unsigned long flags;

	if (!barn)
		return false;

	if (!data_race(barn->nr_full) && !__barn_has_partial(barn))
		return false;

	spin_lock_irqsave(&barn->lock, flags);

	/*
	 * The partial sheaf can hold fewer objects than @sheaf needs to
	 * reach capacity, and a sheaf on the full list is not necessarily
	 * full (see the comment in rcu_free_sheaf()), so keep taking from
	 * the barn until @sheaf is full or nothing is left.
	 */
	while (sheaf->size < s->sheaf_capacity) {
		struct slab_sheaf *src_nn;

		src = __slub_barn_sheaf_partial_tok(&__src_tok, barn);
		barn->sheaf_partial = NULL;
		if (!src) {
			if (!barn->nr_full)
				break;
			src_nn = __slub_sheaf_first_barn_tok(&__src_tok, &barn->sheaves_full);
			list_del(__sheaf_barn(src_nn));
			barn->nr_full--;
		} else {
			src_nn = src;
		}

		to_move = min(s->sheaf_capacity - sheaf->size, src_nn->size);
		src_nn->size -= to_move;
		__slub_copy_slots(__sheaf_objs(sheaf, s->sheaf_capacity) + sheaf->size,
				  __sheaf_objs(src_nn, s->sheaf_capacity) + src_nn->size,
				  to_move);
		sheaf->size += to_move;

		if (src_nn->size) {
			barn->sheaf_partial = src_nn;
		} else {
			/*
			 * No empty-limit check: the sheaf put on the empty list
			 * was already in the barn, so the barn holds no more
			 * sheaves than before. barn_replace_empty_sheaf() skips
			 * the check for the same reason.
			 */
			list_add(__sheaf_barn(src_nn), &barn->sheaves_empty);
			barn->nr_empty++;
		}
	}

	spin_unlock_irqrestore(&barn->lock, flags);

	if (sheaf->size < s->sheaf_capacity)
		return false;

	stat(s, BARN_GET);
	return true;
}

static int __prefill_sheaf_pfmemalloc(struct kmem_cache *s,
				      struct slab_sheaf *sheaf, gfp_t gfp)
{
	gfp_t gfp_nomemalloc;
	int ret;

	if (refill_sheaf_from_barn(s, sheaf))
		return 0;

	gfp_nomemalloc = gfp | __GFP_NOMEMALLOC;
	if (gfp_pfmemalloc_allowed(gfp))
		gfp_nomemalloc |= __GFP_NOWARN;

	ret = refill_sheaf(s, sheaf, gfp_nomemalloc);

	if (likely(!ret || !gfp_pfmemalloc_allowed(gfp)))
		return ret;

	/*
	 * if we are allowed to, refill sheaf with pfmemalloc but then remember
	 * it for when it's returned
	 */
	ret = refill_sheaf(s, sheaf, gfp);
	__sheaf_set_pfmemalloc(sheaf, true);

	return ret;
}

static bool __kmem_cache_alloc_bulk(struct kmem_cache *s, gfp_t flags,
		size_t size, __slub_slot_arr_t p);

/*
 * returns a sheaf that has at least the requested size
 * when prefilling is needed, do so with given gfp flags
 *
 * return NULL if sheaf allocation or prefilling failed
 */
struct slab_sheaf *
kmem_cache_prefill_sheaf(struct kmem_cache *s, gfp_t gfp, unsigned int size)
{
	int __sh_tok = 0;
	int __pcs_tok = 0;
	int __barn_tok = 0;
	struct slub_percpu_sheaves *pcs;
	struct slab_sheaf *__safec_nullable sheaf = NULL;
	struct node_barn *__safec_nullable barn;

	if (unlikely(!size))
		__unsafe { return NULL; }

	if (unlikely(size > s->sheaf_capacity)) {

		sheaf = __alloc_empty_sheaf(&__sh_tok, s, gfp, SLAB_ALLOC_DEFAULT, size);
		if (!sheaf)
			__unsafe { return NULL; }

		stat(s, SHEAF_PREFILL_OVERSIZE);
		__sheaf_set_capacity(sheaf, size);

		/*
		 * we do not need to care about pfmemalloc here because oversize
		 * sheaves are always flushed and freed when returned
		 */
		if (!__kmem_cache_alloc_bulk(s, gfp, size,
					     __sheaf_objs(sheaf, size))) {
			free_empty_sheaf(s, sheaf);
			__unsafe { return NULL; }
		}

		sheaf->size = size;

		return __slub_reborrow_sheaf(s, sheaf);
	}

	__slub_pcs_lock(s);
	pcs = __slub_pcs_this_cpu(&__pcs_tok, s);

	if (pcs->spare) {
		sheaf = __slub_pcs_spare_tok(&__sh_tok, pcs);
		pcs->spare = NULL;
		stat(s, SHEAF_PREFILL_FAST);
	} else {
		barn = __slub_get_barn(&__barn_tok, s);

		stat(s, SHEAF_PREFILL_SLOW);
		if (barn)
			sheaf = __slub_reborrow_sheaf_tok(&__sh_tok,
				barn_get_full_or_empty_sheaf(barn));
		if (sheaf && sheaf->size)
			stat(s, BARN_GET);
		else
			stat(s, BARN_GET_FAIL);
	}

	__slub_pcs_unlock(s);


	if (!sheaf)
		sheaf = alloc_empty_sheaf(&__sh_tok, s, gfp, SLAB_ALLOC_DEFAULT);

	if (sheaf) {
		__sheaf_set_capacity(sheaf, s->sheaf_capacity);
		__sheaf_set_pfmemalloc(sheaf, false);

		if (sheaf->size < size &&
		    __prefill_sheaf_pfmemalloc(s, sheaf, gfp)) {
			sheaf_flush_unused(s, sheaf);
			free_empty_sheaf(s, sheaf);
			sheaf = NULL;
		}
	}

	if (!sheaf)
		__unsafe { return NULL; }
	return __slub_reborrow_sheaf(s, sheaf);
}

/*
 * Use this to return a sheaf obtained by kmem_cache_prefill_sheaf()
 *
 * If the sheaf cannot simply become the percpu spare sheaf, but there's space
 * for a full sheaf in the barn, we try to refill the sheaf back to the cache's
 * sheaf_capacity to avoid handling partially full sheaves.
 *
 * If the refill fails because gfp is e.g. GFP_NOWAIT, or the barn is full, the
 * sheaf is instead flushed and freed.
 */
void kmem_cache_return_sheaf(struct kmem_cache *s, gfp_t gfp,
			     struct slab_sheaf *sheaf)
{
	int __pcs_tok = 0;
	int __barn_tok = 0;
	struct slub_percpu_sheaves *pcs;
	struct node_barn *__safec_nullable barn;
	struct slab_sheaf *__safec_nullable rem = sheaf;

	if (unlikely((__sheaf_capacity(sheaf) != s->sheaf_capacity)
		     || __sheaf_pfmemalloc(sheaf))) {
		sheaf_flush_unused(s, sheaf);
		free_empty_sheaf(s, sheaf);
		return;
	}

	__slub_pcs_lock(s);
	pcs = __slub_pcs_this_cpu(&__pcs_tok, s);
	barn = __slub_get_barn(&__barn_tok, s);

	if (!pcs->spare) {
		pcs->spare = sheaf;
		rem = NULL;
		stat(s, SHEAF_RETURN_FAST);
	}

	__slub_pcs_unlock(s);

	if (!rem)
		return;

	stat(s, SHEAF_RETURN_SLOW);

	/*
	 * If the barn has too many full sheaves or we fail to refill the sheaf,
	 * simply flush and free it.
	 */
	if (!barn || data_race(barn->nr_full) >= MAX_FULL_SHEAVES ||
	    refill_sheaf(s, rem, gfp | __GFP_NOMEMALLOC | __GFP_NOWARN)) {
		sheaf_flush_unused(s, rem);
		free_empty_sheaf(s, rem);
		return;
	}

	barn_put_full_sheaf(barn, rem);
	stat(s, BARN_PUT);
}

/*
 * Refill a sheaf previously returned by kmem_cache_prefill_sheaf to at least
 * the given size.
 *
 * Return: 0 on success. The sheaf will contain at least @size objects.
 * The sheaf might have been replaced with a new one if more than
 * sheaf->capacity objects are requested.
 *
 * Return: -ENOMEM on failure. Some objects might have been added to the sheaf
 * but the sheaf will not be replaced.
 *
 * In practice we always refill to full sheaf's capacity.
 */
static inline struct slab_sheaf *__safec_nullable
__slub_sheafp_get(int *tok, struct slab_sheaf *_Unchecked __safec_nullable *sheafp)
{
	(void)tok;
	__unsafe { return *sheafp; }
}

static inline void
__slub_sheafp_set(struct slab_sheaf *_Unchecked __safec_nullable *sheafp,
		  struct slab_sheaf *sheaf)
{
	__unsafe { *sheafp = sheaf; }
}

int kmem_cache_refill_sheaf(struct kmem_cache *s, gfp_t gfp,
			    struct slab_sheaf *_Unchecked __safec_nullable *sheafp,
			    unsigned int size)
{
	int __sp_tok = 0;
	struct slab_sheaf *__safec_nullable sheaf;
	struct slab_sheaf *__safec_nullable old_sheaf;
	unsigned int cap;

	/*
	 * TODO: do we want to support *sheaf == NULL to be equivalent of
	 * kmem_cache_prefill_sheaf() ?
	 */
	if (!sheafp)
		return -EINVAL;
	old_sheaf = __slub_sheafp_get(&__sp_tok, sheafp);
	if (!old_sheaf)
		return -EINVAL;

	sheaf = old_sheaf;
	if (sheaf->size >= size)
		return 0;

	cap = __sheaf_capacity(sheaf);
	if (likely(cap >= size)) {
		if (likely(cap == s->sheaf_capacity))
			return __prefill_sheaf_pfmemalloc(s, sheaf, gfp);

		if (!__kmem_cache_alloc_bulk(s, gfp, cap - sheaf->size,
					     __sheaf_objs(sheaf, cap) + sheaf->size))
			return -ENOMEM;
		sheaf->size = cap;

		return 0;
	}

	/*
	 * We had a regular sized sheaf and need an oversize one, or we had an
	 * oversize one already but need a larger one now.
	 * This should be a very rare path so let's not complicate it.
	 */
	sheaf = kmem_cache_prefill_sheaf(s, gfp, size);
	if (!sheaf)
		return -ENOMEM;

	__slub_sheafp_set(sheafp, sheaf);
	kmem_cache_return_sheaf(s, gfp, old_sheaf);
	return 0;
}

/*
 * Allocate from a sheaf obtained by kmem_cache_prefill_sheaf()
 *
 * Guaranteed not to fail as many allocations as was the requested size.
 * After the sheaf is emptied, it fails - no fallback to the slab cache itself.
 *
 * The gfp parameter is meant only to specify __GFP_ZERO or __GFP_ACCOUNT
 * memcg charging is forced over limit if necessary, to avoid failure.
 *
 * It is possible that the allocation comes from kfence and then the sheaf
 * size is not decreased.
 */
void *
kmem_cache_alloc_from_sheaf_noprof(struct kmem_cache *s, gfp_t gfp,
				   struct slab_sheaf *sheaf)
{
	void *__slub_single __safec_nullable ret = NULL;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, 0, s->object_size, SLAB_ALLOC_DEFAULT, NULL);

	if (sheaf->size == 0)
		goto out;

	ret = kfence_alloc(s, s->object_size, gfp);

	if (likely(!ret)) {
		sheaf->size--;
		ret = __slub_slot_get_nullable(&__sheaf_objs(sheaf, sheaf->size + 1)[sheaf->size]);
	}

	/* add __GFP_NOFAIL to force successful memcg charging */
	{
		__slub_slot_t slot = __slub_slot_init(ret);

		slab_post_alloc_hook(s, gfp | __GFP_NOFAIL, 1, &slot, &ac);
		ret = __slub_slot_get_nullable(&slot);
	}
out:
	__slub_trace_kmem_cache_alloc(__slub_ret_ip(), ret, s, gfp, NUMA_NO_NODE);

	__unsafe { return ret; }
}

unsigned int kmem_cache_sheaf_size(struct slab_sheaf *sheaf)
{
	return sheaf->size;
}
/*
 * To avoid unnecessary overhead, we pass through large allocation requests
 * directly to the page allocator. We use __GFP_COMP, because we will need to
 * know the allocation order to free the pages properly in kfree.
 */
static void *_Static __safec_nullable
___kmalloc_large_node(size_t size, gfp_t flags, int node)
{
	struct page *_Static __safec_nullable page;
	void *__slub_single __safec_nullable ret;
	void *__slub_single ptr;
	unsigned int order;

	if (WARN_ON_ONCE_GFP(size > KMALLOC_MAX_SIZE, flags))
		return NULL;

	order = get_order(size);

	if (unlikely(flags & GFP_SLAB_BUG_MASK))
		flags = kmalloc_fix_flags(flags);

	flags |= __GFP_COMP;

#ifdef __SAFE_C__
	if (node == NUMA_NO_NODE)
		page = __slub_alloc_frozen_pages(flags, order);
	else
		page = __slub_alloc_frozen_pages_node(flags, order, node);
#else
	if (node == NUMA_NO_NODE)
		page = alloc_frozen_pages_noprof(flags, order);
	else
		page = __alloc_frozen_pages_noprof(flags, order, node, NULL,
						   ALLOC_DEFAULT);
#endif

	if (unlikely(!page))
		return NULL;

	ptr = page_address(page);
	mod_lruvec_page_state(page, NR_SLAB_UNRECLAIMABLE_B,
			      PAGE_SIZE << order);
	__SetPageLargeKmalloc(page);

	ret = kasan_kmalloc_large(ptr, size, flags);
	if (unlikely(!ret))
		return NULL;
	/* As ret might get tagged, call kmemleak hook after KASAN. */
	kmemleak_alloc(ret, size, 1, flags);
	kmsan_kmalloc_large(ret, size, flags);

	return ret;
}

#ifdef __SAFE_C__
__unsafe void *_Owned __kmalloc_large_noprof(size_t size, gfp_t flags)
{
	void *__slub_single __safec_nullable ret =
		___kmalloc_large_node(size, flags, NUMA_NO_NODE);

	trace_kmalloc(_RET_IP_, ret, size, PAGE_SIZE << get_order(size),
		      flags, NUMA_NO_NODE);
	if (unlikely(!ret))
		return NULL;
	return __unsafe_forge_bidi_indexable(void *, ret, size);
}
#else
void *__kmalloc_large_noprof(size_t size, gfp_t flags)
{
	void *ret = ___kmalloc_large_node(size, flags, NUMA_NO_NODE);

	trace_kmalloc(_RET_IP_, ret, size, PAGE_SIZE << get_order(size),
		      flags, NUMA_NO_NODE);
	return ret;
}
#endif
EXPORT_SYMBOL(__kmalloc_large_noprof);

#ifdef __SAFE_C__
__unsafe void *_Owned __kmalloc_large_node_noprof(size_t size, gfp_t flags, int node)
{
	void *__slub_single __safec_nullable ret =
		___kmalloc_large_node(size, flags, node);

	trace_kmalloc(_RET_IP_, ret, size, PAGE_SIZE << get_order(size),
		      flags, node);
	if (unlikely(!ret))
		return NULL;
	return __unsafe_forge_bidi_indexable(void *, ret, size);
}
#else
void *__kmalloc_large_node_noprof(size_t size, gfp_t flags, int node)
{
	void *ret = ___kmalloc_large_node(size, flags, node);

	trace_kmalloc(_RET_IP_, ret, size, PAGE_SIZE << get_order(size),
		      flags, node);
	return ret;
}
#endif
EXPORT_SYMBOL(__kmalloc_large_node_noprof);

#ifdef __SAFE_C__
__unsafe static inline void *_Static __slub_single __safec_nullable
__slub_kmalloc_large_borrow(size_t size, gfp_t flags, int node)
{
	return __kmalloc_large_node_noprof(size, flags, node);
}
#else
#define __slub_kmalloc_large_borrow(sz, fl, nd) \
	__kmalloc_large_node_noprof((sz), (fl), (nd))
#endif

static __always_inline
void *__safec_nullable
__do_kmalloc_node(kmem_buckets *__safec_nullable b, gfp_t flags, int node,
		  kmalloc_token_t token, const struct slab_alloc_context *ac)
{
	const size_t size = ac->orig_size;
	struct kmem_cache *__safec_nullable s_maybe;
	struct kmem_cache *s;
	void *__slub_single __safec_nullable ret;

	if (unlikely(size > KMALLOC_MAX_CACHE_SIZE)) {
		ret = __slub_kmalloc_large_borrow(size, flags, node);
		trace_kmalloc(ac->caller_addr, ret, size,
			      PAGE_SIZE << get_order(size), flags, node);
		return ret;
	}

	if (unlikely(!size))
		return __slub_zero_ptr();

	s_maybe = kmalloc_slab(size, b, flags, token, ac->alloc_flags);
	if (unlikely(!s_maybe))
		return NULL;
	s = s_maybe;

	ret = slab_alloc_node(s, flags, node, ac);
	if (likely(ret))
		ret = __slub_kasan_kmalloc(ret, s, size, flags);
	trace_kmalloc(ac->caller_addr, ret, size, s->size, flags, node);
	return ret;
}
#ifdef __SAFE_C__
__unsafe void *_Owned __kmalloc_node_noprof(DECL_KMALLOC_PARAMS(size, b, token), gfp_t flags, int node)
{
	void *__slub_single __safec_nullable ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_DEFAULT, NULL);

	ret = __do_kmalloc_node(PASS_BUCKET_PARAM(b), flags, node,
				PASS_TOKEN_PARAM(token), &ac);
	if (unlikely(!ret))
		return NULL;
	if (unlikely(!size))
		return __unsafe_forge_single(void *, ret);
	return __unsafe_forge_bidi_indexable(void *, ret, size);
}
#else
void *__kmalloc_node_noprof(DECL_KMALLOC_PARAMS(size, b, token), gfp_t flags, int node)
{
	void *ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_DEFAULT, NULL);
	ret = __do_kmalloc_node(PASS_BUCKET_PARAM(b), flags, node,
				PASS_TOKEN_PARAM(token), &ac);
	return ret;
}
#endif
EXPORT_SYMBOL(__kmalloc_node_noprof);

#ifdef __SAFE_C__
__unsafe void *_Owned __kmalloc_noprof(DECL_TOKEN_PARAMS(size, token), gfp_t flags)
{
	void *__slub_single __safec_nullable ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_DEFAULT, NULL);

	ret = __do_kmalloc_node(NULL, flags, NUMA_NO_NODE,
				PASS_TOKEN_PARAM(token), &ac);
	if (unlikely(!ret))
		return NULL;
	if (unlikely(!size))
		return __unsafe_forge_single(void *, ret);
	return __unsafe_forge_bidi_indexable(void *, ret, size);
}
#else
void *__kmalloc_noprof(DECL_TOKEN_PARAMS(size, token), gfp_t flags)
{
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_DEFAULT, NULL);
	return __do_kmalloc_node(NULL, flags, NUMA_NO_NODE,
				 PASS_TOKEN_PARAM(token), &ac);
}
#endif
EXPORT_SYMBOL(__kmalloc_noprof);

static void *__safec_nullable
__kmalloc_nolock_noprof(DECL_TOKEN_PARAMS(size, token), gfp_t gfp_flags,
			int node, const struct slab_alloc_context *ac)
{
	struct kmem_cache *__safec_nullable s_maybe;
	struct kmem_cache *s;
	bool can_retry = true;
	void *__slub_single __safec_nullable ret;

	VM_WARN_ON_ONCE(alloc_flags_allow_spinning(ac->alloc_flags));
	VM_WARN_ON_ONCE(gfp_flags & ~(__GFP_ACCOUNT | __GFP_ZERO |
				      __GFP_NOWARN | __GFP_NOMEMALLOC));

	gfp_flags |= __GFP_NOWARN | __GFP_NOMEMALLOC;

	if (unlikely(!size))
		return __slub_zero_ptr();

	if (!can_spin_trylock())
		return NULL;

	node = apply_strict_numa_policy(node);

retry:
	if (unlikely(size > KMALLOC_MAX_CACHE_SIZE))
		return NULL;

	s_maybe = kmalloc_slab(size, NULL, gfp_flags, PASS_TOKEN_PARAM(token),
			       ac->alloc_flags);
	if (unlikely(!s_maybe))
		return NULL;
	s = s_maybe;

	if (!(s->flags & __CMPXCHG_DOUBLE) && !kmem_cache_debug(s))
		/*
		 * kmalloc_nolock() is not supported on architectures that
		 * don't implement cmpxchg16b and thus need slab_lock()
		 * which could be preempted by a nmi.
		 * But debug caches don't use that and only rely on
		 * kmem_cache_node->list_lock, so kmalloc_nolock() can attempt
		 * to allocate from debug caches by
		 * spin_trylock_irqsave(&n->list_lock, ...)
		 */
		return NULL;

	ret = alloc_from_pcs(s, gfp_flags, ac->alloc_flags, node);
	if (ret)
		goto success;

	/*
	 * Do not call slab_alloc_node(), since trylock mode isn't
	 * compatible with slab_pre_alloc_hook/should_failslab and
	 * kfence_alloc. Hence call ___slab_alloc() (at most twice)
	 * and slab_post_alloc_hook() directly.
	 */
	ret = ___slab_alloc(s, gfp_flags, node, ac);

	/*
	 * It's possible we failed due to trylock as we preempted someone with
	 * the sheaves locked, and the list_lock is also held by another cpu.
	 * But it should be rare that multiple kmalloc buckets would have
	 * sheaves locked, so try a larger one.
	 */
	if (!ret && can_retry) {
		/* pick the next kmalloc bucket */
		size = s->object_size + 1;
		/*
		 * Another alternative is to
		 * if (memcg) gfp_flags &= ~__GFP_ACCOUNT;
		 * else if (!memcg) gfp_flags |= __GFP_ACCOUNT;
		 * to retry from bucket of the same size.
		 */
		can_retry = false;
		goto retry;
	}

success:
	if (unlikely(!ret))
		return NULL;

	maybe_wipe_obj_freeptr(s, ret);
	{
		__slub_slot_t slot = __slub_slot_init(ret);

		slab_post_alloc_hook(s, gfp_flags, 1, &slot, ac);
		ret = __slub_slot_get_nullable(&slot);
	}
	if (unlikely(!ret))
		return NULL;

	ret = kasan_kmalloc(s, ret, ac->orig_size, gfp_flags);
	return ret;
}

#ifdef __SAFE_C__
__unsafe
#endif
void *_kmalloc_nolock_noprof(DECL_TOKEN_PARAMS(size, token), gfp_t gfp_flags, int node)
{
	struct slab_alloc_context ac;

#ifdef __SAFE_C__
	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_NOLOCK, NULL);
	{
		void *__slub_single __safec_nullable ret;

		ret = __kmalloc_nolock_noprof(PASS_TOKEN_PARAMS(size, token),
					      gfp_flags, node, &ac);
		if (unlikely(!ret))
			return NULL;
		return __unsafe_forge_bidi_indexable(void *, ret, size);
	}
#else
	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_NOLOCK, NULL);
	return __kmalloc_nolock_noprof(PASS_TOKEN_PARAMS(size, token),
				       gfp_flags, node, &ac);
#endif
}
EXPORT_SYMBOL_GPL(_kmalloc_nolock_noprof);

#ifdef __SAFE_C__
__unsafe
#endif
void *__kmalloc_node_track_caller_noprof(DECL_KMALLOC_PARAMS(size, b, token), gfp_t flags,
					 int node, unsigned long caller)
{
	void *__slub_single __safec_nullable ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, caller, size, SLAB_ALLOC_DEFAULT, NULL);

	ret = __do_kmalloc_node(PASS_BUCKET_PARAM(b), flags, node,
				PASS_TOKEN_PARAM(token), &ac);
	if (unlikely(!ret))
		return NULL;
#ifdef __SAFE_C__
	return __unsafe_forge_bidi_indexable(void *, ret, size);
#else
	return ret;
#endif
}
EXPORT_SYMBOL(__kmalloc_node_track_caller_noprof);

#ifdef __SAFE_C__
__unsafe void *_Owned __kmalloc_cache_noprof(struct kmem_cache *s, gfp_t gfpflags, size_t size)
{
	void *__slub_single __safec_nullable ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_DEFAULT, NULL);

	ret = slab_alloc_node(s, gfpflags, NUMA_NO_NODE, &ac);

	trace_kmalloc(_RET_IP_, ret, size, s->size, gfpflags, NUMA_NO_NODE);

	if (unlikely(!ret))
		return NULL;

	ret = kasan_kmalloc(s, ret, size, gfpflags);
	if (unlikely(!ret))
		return NULL;
	return __unsafe_forge_bidi_indexable(void *, ret, size);
}
#else
void *__kmalloc_cache_noprof(struct kmem_cache *s, gfp_t gfpflags, size_t size)
{
	void *ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_DEFAULT, NULL);

	ret = slab_alloc_node(s, gfpflags, NUMA_NO_NODE, &ac);

	trace_kmalloc(_RET_IP_, ret, size, s->size, gfpflags, NUMA_NO_NODE);

	if (unlikely(!ret))
		return NULL;

	ret = kasan_kmalloc(s, ret, size, gfpflags);
	return ret;
}
#endif
EXPORT_SYMBOL(__kmalloc_cache_noprof);

#ifdef __SAFE_C__
__unsafe void *_Owned __kmalloc_cache_node_noprof(struct kmem_cache *s, gfp_t gfpflags,
						  int node, size_t size)
{
	void *__slub_single __safec_nullable ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_DEFAULT, NULL);

	ret = slab_alloc_node(s, gfpflags, node, &ac);

	trace_kmalloc(_RET_IP_, ret, size, s->size, gfpflags, node);

	if (unlikely(!ret))
		return NULL;

	ret = kasan_kmalloc(s, ret, size, gfpflags);
	if (unlikely(!ret))
		return NULL;
	return __unsafe_forge_bidi_indexable(void *, ret, size);
}
#else
void *__kmalloc_cache_node_noprof(struct kmem_cache *s, gfp_t gfpflags,
				  int node, size_t size)
{
	void *ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_DEFAULT, NULL);

	ret = slab_alloc_node(s, gfpflags, node, &ac);

	trace_kmalloc(_RET_IP_, ret, size, s->size, gfpflags, node);

	if (unlikely(!ret))
		return NULL;

	ret = kasan_kmalloc(s, ret, size, gfpflags);
	return ret;
}
#endif
EXPORT_SYMBOL(__kmalloc_cache_node_noprof);

/*
 * The only version of kmalloc_node() that takes alloc_flags and thus can
 * determine on its own whether to handle the allocation via kmalloc_nolock() or
 * normally
 */
#ifdef __SAFE_C__
__unsafe
#endif
void *_Owned __safec_nullable
__kmalloc_flags_noprof(DECL_TOKEN_PARAMS(size, token), gfp_t flags,
		       unsigned int alloc_flags, int node)
{
	void *__slub_single __safec_nullable ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, __slub_ret_ip(), size, alloc_flags, NULL);

	if (alloc_flags_allow_spinning(alloc_flags)) {
		ret = __do_kmalloc_node(NULL, flags, node,
					PASS_TOKEN_PARAM(token), &ac);
	} else {
		ret = __kmalloc_nolock_noprof(PASS_TOKEN_PARAMS(size, token),
					      flags, node, &ac);
	}
	if (unlikely(!ret))
		return NULL;
#ifdef __SAFE_C__
	return __unsafe_forge_bidi_indexable(void *, ret, size);
#else
	return ret;
#endif
}


static noinline void free_to_partial_list(
	struct kmem_cache *s, struct slab *slab,
	void *head, void *tail, int bulk_cnt,
	unsigned long addr)
{
	int __node_tok = 0;
	struct kmem_cache_node *n = __slub_get_node_tok(&__node_tok, s, __slub_slab_nid(slab));
	struct slab *__safec_nullable slab_free = NULL;
	bool do_free = false;
	int cnt = bulk_cnt;
	unsigned long flags;
	depot_stack_handle_t handle = 0;

	/*
	 * We cannot use GFP_NOWAIT as there are callsites where waking up
	 * kswapd could deadlock
	 */
	if (s->flags & SLAB_STORE_USER)
		handle = set_track_prepare(__GFP_NOWARN);

	spin_lock_irqsave(&n->list_lock, flags);

	if (free_debug_processing(s, slab, head, tail, &cnt, addr, handle)) {
		void *__slub_single __safec_nullable prior = __slab_freelist(slab);

		/* Perform the actual freeing while we still hold the locks */
		bool had_prior = !!prior;

		set_freepointer(s, tail, prior);
		__slab_add_inuse(slab, -cnt);
		__slab_set_freelist(slab, head);

		/*
		 * If the slab is empty, and node's partial list is full,
		 * it should be discarded anyway no matter it's on full or
		 * partial list.
		 */
		if (__slab_inuse(slab) == 0 && n->nr_partial >= s->min_partial)
			slab_free = slab;
		do_free = !!slab_free;

		if (!had_prior) {
			/* was on full list */
			remove_full(s, n, slab);
			if (!do_free) {
				add_partial(n, slab, ADD_TO_TAIL);
				stat(s, FREE_ADD_PARTIAL);
			}
		} else if (do_free) {
			remove_partial(n, slab);
			stat(s, FREE_REMOVE_PARTIAL);
		}
	}

	if (do_free) {
		/*
		 * Update the counters while still holding n->list_lock to
		 * prevent spurious validation warnings
		 */
		dec_slabs_node(s, __slub_slab_nid(slab), __slab_objects(slab));
	}

	spin_unlock_irqrestore(&n->list_lock, flags);

	if (do_free) {
		stat(s, FREE_SLAB);
		free_slab(s, slab);
	}
}

/*
 * Try returning (remainder of) the freelist that we just detached from the
 * slab.  Optimistically assume the slab is still full, so we don't need to find
 * the tail of the detached freelist.
 *
 * Fail if the slab isn't full anymore due to a concurrent free.
 */
static bool __slab_try_return_freelist(struct kmem_cache *s,
				       struct kmem_cache_node *n,
				       struct slab *slab, void *head, int cnt)
{
	struct freelist_counters old, new;
	unsigned long flags;

	__fc_set_freelist(&old, __slab_freelist(slab));
	__fc_set_counters(&old, __slab_counters(slab));

	if (__fc_freelist(&old))
		return false;

	__fc_set_freelist(&new, head);
	__fc_set_counters(&new, __fc_counters(&old));
	__fc_add_inuse(&new, -cnt);

	spin_lock_irqsave(&n->list_lock, flags);

	if (!slab_update_freelist(s, slab, &old, &new, "__slab_try_return_freelist")) {
		spin_unlock_irqrestore(&n->list_lock, flags);
		return false;
	}

	add_partial(n, slab, ADD_TO_TAIL);
	spin_unlock_irqrestore(&n->list_lock, flags);
	return true;
}

/*
 * Slow path handling. This may still be called frequently since objects
 * have a longer lifetime than the cpu slabs in most processing loads.
 *
 * So we still attempt to reduce cache line usage. Just take the slab
 * lock and free the item. If there is no additional partial slab
 * handling required then we can return immediately.
 */
#ifdef __SAFE_C__
static void __slab_free(struct kmem_cache *s, struct slab *slab,
			void *head, void *tail, int cnt,
			unsigned long addr);
__unsafe static __always_inline void
__slub_free_one(void *x, unsigned long addr)
{
	struct slab *slab = virt_to_slab(x);

	__slab_free(__slab_cache(slab), slab, x, x, 1, addr);
}
#endif

static void __slab_free(struct kmem_cache *s, struct slab *slab,
			void *head, void *tail, int cnt,
			unsigned long addr)

{
	bool was_full;
	struct freelist_counters old, new;
	struct kmem_cache_node *__safec_nullable n = NULL;
	unsigned long flags;
	bool on_node_partial;

	if (IS_ENABLED(CONFIG_SLUB_TINY) || kmem_cache_debug(s)) {
		free_to_partial_list(s, slab, head, tail, cnt, addr);
		return;
	}

	do {
		if (unlikely(n)) {
			spin_unlock_irqrestore(&n->list_lock, flags);
			n = NULL;
		}

		__fc_set_freelist(&old, __slab_freelist(slab));
		__fc_set_counters(&old, __slab_counters(slab));

		was_full = (__fc_freelist(&old) == NULL);

		set_freepointer(s, tail, __fc_freelist(&old));

		__fc_set_freelist(&new, head);
		__fc_set_counters(&new, __fc_counters(&old));
		__fc_add_inuse(&new, -cnt);

		/*
		 * partial->partial: if the slab was on the node partial list,
		 * it stays there, and if it was off, it stays off, so we need
		 * no list handling and no list_lock.
		 *
		 * Note that "continue;" in a do-while goes on to evaluate the
		 * condition below, so we do perform the freelist update.
		 */
		if (!was_full && __fc_inuse(&new))
			continue;

		/*
		 * The slab might need to be taken off (due to becoming empty)
		 * or added to (due to not being full anymore) the partial
		 * list.
		 *
		 * Speculatively acquire list_lock prior to cmpxchg(), as
		 * performing cmpxchg() before lock acquisition races with
		 * concurrent partial list operations.
		 *
		 * If the cmpxchg does not succeed then we will retry.
		 */
		n = get_node(s, __slub_slab_nid(slab));
		spin_lock_irqsave(&n->list_lock, flags);

	} while (!slab_update_freelist(s, slab, &old, &new, "__slab_free"));

	/* partial->partial: we didn't take the list_lock. */
	if (likely(!n))
		return;

	on_node_partial = slab_test_node_partial(slab);

	if (!was_full && !on_node_partial) {
		/*
		 * partial->empty, offlist: a bulk refill has taken the slab
		 * off the partial list and will put it back, so its list
		 * handling is not ours to do.
		 */
		spin_unlock_irqrestore(&n->list_lock, flags);
		return;
	}

	/*
	 * full/partial->empty, exceed: we have enough partial slabs already.
	 */
	if (unlikely(!__fc_inuse(&new) && n->nr_partial >= s->min_partial)) {
		/* partial->empty, onlist, exceed */
		if (likely(!was_full)) {
			remove_partial(n, slab);
			stat(s, FREE_REMOVE_PARTIAL);
		}
		/* else, full->empty, exceed: it is on no list to remove from */

		spin_unlock_irqrestore(&n->list_lock, flags);
		stat(s, FREE_SLAB);
		discard_slab(s, slab);
		return;
	}

	/*
	 * At this point, only three cases remain:
	 *   full->partial
	 *   full->empty, not exceed
	 *   partial->empty, onlist, not exceed
	 */

	/* full->partial; full->empty, not exceed */
	if (unlikely(was_full)) {
		add_partial(n, slab, ADD_TO_TAIL);
		stat(s, FREE_ADD_PARTIAL);
	}
	/* else, partial->empty, onlist, not exceed: it stays on partial list */

	spin_unlock_irqrestore(&n->list_lock, flags);
}

/*
 * pcs is locked. We should have get rid of the spare sheaf and obtained an
 * empty sheaf, while the main sheaf is full. We want to install the empty sheaf
 * as a main sheaf, and make the current main sheaf a spare sheaf.
 *
 * However due to having relinquished the cpu_sheaves lock when obtaining
 * the empty sheaf, we need to handle some unlikely but possible cases.
 *
 * If we put any sheaf to barn here, it's because we were interrupted or have
 * been migrated to a different cpu, which should be rare enough so just ignore
 * the barn's limits to simplify the handling.
 *
 * An alternative scenario that gets us here is when we fail
 * barn_replace_full_sheaf(), because there's no empty sheaf available in the
 * barn, so we had to allocate it by alloc_empty_sheaf(). But because we saw the
 * limit on full sheaves was not exceeded, we assume it didn't change and just
 * put the full sheaf there.
 */
static void __pcs_install_empty_sheaf(struct kmem_cache *s,
		struct slub_percpu_sheaves *pcs, struct slab_sheaf *empty,
		struct node_barn *barn)
{
	__slub_pcs_lockdep_assert_held(s);

	/* This is what we expect to find if nobody interrupted us. */
	if (likely(!pcs->spare)) {
		pcs->spare = pcs->main;
		pcs->main = empty;
		return;
	}

	/*
	 * Unlikely because if the main sheaf had space, we would have just
	 * freed to it. Get rid of our empty sheaf.
	 */
	if (__pcs_main(pcs)->size < s->sheaf_capacity) {
		barn_put_empty_sheaf(barn, empty);
		return;
	}

	/* Also unlikely for the same reason */
	{
		struct slab_sheaf *__safec_nullable spare = __pcs_spare(pcs);

		if (spare && spare->size < s->sheaf_capacity) {
			__pcs_swap_main_spare(pcs);
			barn_put_empty_sheaf(barn, empty);
			return;
		}
	}

	/*
	 * We probably failed barn_replace_full_sheaf() due to no empty sheaf
	 * available there, but we allocated one, so finish the job.
	 */
	barn_put_full_sheaf(barn, __pcs_main(pcs));
	stat(s, BARN_PUT);
	pcs->main = empty;
}

/*
 * Replace the full main sheaf with a (at least partially) empty sheaf.
 *
 * Must be called with the cpu_sheaves local lock locked. If successful, returns
 * the pcs pointer and the local lock locked (possibly on a different cpu than
 * initially called). If not successful, returns NULL and the local lock
 * unlocked.
 */
static struct slub_percpu_sheaves *__safec_nullable
__pcs_replace_full_main(int *pcs_tok, struct kmem_cache *s, bool allow_spin)
{
	int __sh_tok = 0;
	int __barn_tok = 0;
	struct slub_percpu_sheaves *pcs;
	struct slab_sheaf *__slub_single __safec_nullable empty;
	struct slab_sheaf *__slub_single rep;
	struct slab_sheaf *__safec_nullable spare;
	struct node_barn *__safec_nullable barn;
	bool put_fail;

restart:
	pcs = __slub_pcs_this_cpu(pcs_tok, s);
	__slub_pcs_lockdep_assert_held(s);

	/* Bootstrap or debug cache, back off */
	if (unlikely(!cache_has_sheaves(s))) {
		__slub_pcs_unlock(s);
		return NULL;
	}

	barn = __slub_get_barn(&__barn_tok, s);
	if (!barn) {
		__slub_pcs_unlock(s);
		return NULL;
	}

	put_fail = false;

	if (!pcs->spare) {
		empty = __slub_reborrow_sheaf_tok(&__sh_tok,
			barn_get_empty_sheaf(barn, allow_spin));
		if (empty) {
			struct slab_sheaf *__slub_single found = empty;

			pcs->spare = pcs->main;
			pcs->main = found;
			return pcs;
		}
		goto alloc_empty;
	}

	spare = __pcs_spare(pcs);
	if (spare && spare->size < s->sheaf_capacity) {
		__pcs_swap_main_spare(pcs);
		return pcs;
	}

	rep = barn_replace_full_sheaf(barn, __pcs_main(pcs), allow_spin);

	if (!IS_ERR(rep)) {
		stat(s, BARN_PUT);
		pcs->main = rep;
		return pcs;
	}

	/* sheaf_flush_unused() doesn't support !allow_spin */
	if (PTR_ERR(rep) == -E2BIG && allow_spin) {
		/* Since we got here, spare exists and is full */
		struct slab_sheaf *__safec_nullable to_flush = __slub_pcs_spare_tok(&__sh_tok, pcs);

		stat(s, BARN_PUT_FAIL);

		pcs->spare = NULL;
		__slub_pcs_unlock(s);

		if (likely(to_flush)) {
			sheaf_flush_unused(s, to_flush);
			empty = to_flush;
			goto got_empty;
		}
		return NULL;
	}

	/*
	 * We could not replace full sheaf because barn had no empty
	 * sheaves. We can still allocate it and put the full sheaf in
	 * __pcs_install_empty_sheaf(), but if we fail to allocate it,
	 * make sure to count the fail.
	 */
	put_fail = true;

alloc_empty:
	__slub_pcs_unlock(s);

	/*
	 * alloc_empty_sheaf() doesn't support !allow_spin and it's
	 * easier to fall back to freeing directly without sheaves
	 * than add the support (and to sheaf_flush_unused() above)
	 */
	if (!allow_spin)
		return NULL;

	/* Don't wake up kswapd, it will cause deadlock under pi_lock */
	empty = alloc_empty_sheaf(&__sh_tok, s, __GFP_NOWARN, SLAB_ALLOC_DEFAULT);
	if (empty)
		goto got_empty;

	if (put_fail)
		 stat(s, BARN_PUT_FAIL);

	if (!sheaf_try_flush_main(s))
		return NULL;

	if (!__slub_pcs_trylock(s))
		return NULL;

	pcs = __slub_pcs_this_cpu(pcs_tok, s);

	/*
	 * we flushed the main sheaf so it should be empty now,
	 * but in case we got preempted or migrated, we need to
	 * check again
	 */
	if (__pcs_main(pcs)->size == s->sheaf_capacity)
		goto restart;

	return pcs;

got_empty:
	if (unlikely(!empty))
		return NULL;
	if (!__slub_pcs_trylock(s)) {
		barn_put_empty_sheaf(barn, empty);
		return NULL;
	}

	pcs = __slub_pcs_this_cpu(pcs_tok, s);
	__pcs_install_empty_sheaf(s, pcs, empty, barn);

	return pcs;
}

/*
 * Free an object to the percpu sheaves.
 * The object is expected to have passed slab_free_hook() already.
 */
static __fastpath_inline
bool free_to_pcs(struct kmem_cache *s, void *object, bool allow_spin)
{
	int __pcs_tok = 0;
	struct slub_percpu_sheaves *pcs;
	struct slab_sheaf *main;

	if (!__slub_pcs_trylock(s))
		return false;

	pcs = __slub_pcs_this_cpu(&__pcs_tok, s);

	if (unlikely(__pcs_main(pcs)->size == s->sheaf_capacity)) {
		pcs = __pcs_replace_full_main(&__pcs_tok, s, allow_spin);
		if (unlikely(!pcs))
			return false;
	}

	main = __pcs_main(pcs);
	__slub_slot_set(&__sheaf_objs(main, s->sheaf_capacity)[main->size++], object);

	__slub_pcs_unlock(s);

	stat(s, FREE_FASTPATH);

	return true;
}

static void rcu_free_sheaf(struct rcu_head *head)
{
	struct slab_sheaf *sheaf;
	struct node_barn *__safec_nullable barn = NULL;
	struct kmem_cache *s;

	sheaf = __sheaf_from_rcu(head);

	s = __sheaf_cache(sheaf);

	/*
	 * This may remove some objects due to slab_free_hook() returning false,
	 * so that the sheaf might no longer be completely full. But it's easier
	 * to handle it as full (unless it became completely empty), as the code
	 * handles it fine. The only downside is that sheaf will serve fewer
	 * allocations when reused. It only happens due to debugging, which is a
	 * performance hit anyway.
	 *
	 * If it returns true, there was at least one object from pfmemalloc
	 * slab so simply flush everything.
	 */
	if (__rcu_free_sheaf_prepare(s, sheaf))
		goto flush;

	barn = get_barn_node(s, sheaf->node);
	if (!barn)
		goto flush;

	/* due to slab_free_hook() */
	if (unlikely(sheaf->size == 0))
		goto empty;

	/*
	 * Checking nr_full/nr_empty outside lock avoids contention in case the
	 * barn is at the respective limit. Due to the race we might go over the
	 * limit but that should be rare and harmless.
	 */

	if (data_race(barn->nr_full) < MAX_FULL_SHEAVES) {
		stat(s, BARN_PUT);
		barn_put_full_sheaf(barn, sheaf);
		return;
	}

flush:
	stat(s, BARN_PUT_FAIL);
	sheaf_flush_unused(s, sheaf);

empty:
	if (barn && data_race(barn->nr_empty) < MAX_EMPTY_SHEAVES) {
		barn_put_empty_sheaf(barn, sheaf);
		return;
	}

	free_empty_sheaf(s, sheaf);
}

/*
 * kvfree_call_rcu() can be called while holding a raw_spinlock_t. Since
 * __kfree_rcu_sheaf() may acquire a spinlock_t (sleeping lock on PREEMPT_RT),
 * this would violate lock nesting rules. Therefore, kfree_call_rcu_nolock()
 * avoids this problem by passing SLAB_FREE_NOLOCK. kvfree_call_rcu() is
 * bypassing the sheaves layer completely on PREEMPT_RT.
 *
 * However, lockdep still complains that it is invalid to acquire spinlock_t
 * while holding raw_spinlock_t, even on !PREEMPT_RT where spinlock_t is a
 * spinning lock. Tell lockdep that acquiring spinlock_t is valid here
 * by temporarily raising the wait-type to LD_WAIT_CONFIG. Skip the lockdep map
 * on PREEMPT_RT to avoid suppressing valid lockdep warnings.
 */
__unsafe static DEFINE_WAIT_OVERRIDE_MAP(kfree_rcu_sheaf_map, LD_WAIT_CONFIG);

bool __kfree_rcu_sheaf(struct kmem_cache *s, void *obj, unsigned int free_flags)
{
	int __pcs_tok = 0;
	int __sh_tok = 0;
	struct slub_percpu_sheaves *pcs;
	struct slab_sheaf *__safec_nullable rcu_sheaf;
	bool allow_spin = free_flags_allow_spinning(free_flags);

	VM_WARN_ON_ONCE(IS_ENABLED(CONFIG_PREEMPT_RT) && allow_spin);

	if (!IS_ENABLED(CONFIG_PREEMPT_RT))
		lock_map_acquire_try(&kfree_rcu_sheaf_map);

	if (!__slub_pcs_trylock(s))
		goto fail;

	pcs = __slub_pcs_this_cpu(&__pcs_tok, s);

	if (unlikely(!pcs->rcu_free)) {
		struct slab_sheaf *__safec_nullable empty;
		struct slab_sheaf *__safec_nullable spare;
		struct node_barn *__safec_nullable barn;
		unsigned int alloc_flags = to_alloc_flags(free_flags);

		/* Bootstrap or debug cache, fall back */
		if (unlikely(!cache_has_sheaves(s))) {
			__slub_pcs_unlock(s);
			goto fail;
		}

		spare = __pcs_spare(pcs);
		if (spare && spare->size == 0) {
			pcs->rcu_free = spare;
			pcs->spare = NULL;
			goto do_free;
		}

		barn = get_barn(s);
		if (!barn) {
			__slub_pcs_unlock(s);
			goto fail;
		}

		empty = barn_get_empty_sheaf(barn, allow_spin);

		if (empty) {
			pcs->rcu_free = empty;
			goto do_free;
		}

		__slub_pcs_unlock(s);

		/* Don't wake up kswapd, it will cause deadlock under pi_lock */
		empty = alloc_empty_sheaf(&__sh_tok, s, __GFP_NOWARN, alloc_flags);

		if (!empty)
			goto fail;

		if (!__slub_pcs_trylock(s)) {
			__free_empty_sheaf(s, empty, free_flags);
			goto fail;
		}

		pcs = __slub_pcs_this_cpu(&__pcs_tok, s);

		if (unlikely(pcs->rcu_free))
			__free_empty_sheaf(s, empty, free_flags);
		else
			pcs->rcu_free = empty;
	}

do_free:
	if (unlikely(kasan_slab_pre_free(s, obj, false))) {
		__slub_pcs_unlock(s);
		goto out;
	}

	kasan_mark_rcu_free_pending(obj);

	rcu_sheaf = __pcs_rcu_free(pcs);
	if (unlikely(!rcu_sheaf)) {
		__slub_pcs_unlock(s);
		goto fail;
	}

	/*
	 * Since we flush immediately when size reaches capacity, we never reach
	 * this with size already at capacity, so no OOB write is possible.
	 */
	__slub_slot_set(&__sheaf_objs(rcu_sheaf, s->sheaf_capacity)[rcu_sheaf->size++], obj);

	if (likely(rcu_sheaf->size < s->sheaf_capacity)) {
		rcu_sheaf = NULL;
	} else {
		pcs->rcu_free = NULL;
		rcu_sheaf->node = numa_node_id();
	}

	/*
	 * we flush before local_unlock to make sure a racing
	 * flush_all_rcu_sheaves() doesn't miss this sheaf
	 */
	if (rcu_sheaf) {
		/*
		 * With !allow_spin, we might have interrupted call_rcu()'s
		 * IRQ-disabled critical section. If IRQs are not disabled,
		 * we know that's not the case.
		 */
		if (unlikely(!allow_spin && irqs_disabled())) {
			struct deferred_percpu_work *dpw;

			dpw = __slub_dpw_this_cpu();
			if (llist_add(__sheaf_llnode(rcu_sheaf), &dpw->rcu_sheaves))
				irq_work_queue(&dpw->work);
		} else {
			call_rcu(__sheaf_rcu(rcu_sheaf), rcu_free_sheaf);
		}
	}

	__slub_pcs_unlock(s);

	stat(s, FREE_RCU_SHEAF);
out:
	if (!IS_ENABLED(CONFIG_PREEMPT_RT))
		lock_map_release(&kfree_rcu_sheaf_map);
	return true;

fail:
	stat(s, FREE_RCU_SHEAF_FAIL);
	if (!IS_ENABLED(CONFIG_PREEMPT_RT))
		lock_map_release(&kfree_rcu_sheaf_map);
	return false;
}

static __always_inline bool can_free_to_pcs(struct slab *slab)
{
	int slab_node;
	int numa_node;

	if (!IS_ENABLED(CONFIG_NUMA))
		goto check_pfmemalloc;

	slab_node = slab_nid(slab);

#ifdef CONFIG_HAVE_MEMORYLESS_NODES
	/*
	 * numa_mem_id() points to the closest node with memory so only allow
	 * objects from that node to the percpu sheaves
	 */
	numa_node = numa_mem_id();

	if (likely(slab_node == numa_node))
		goto check_pfmemalloc;
#else

	/*
	 * numa_mem_id() is only a wrapper to numa_node_id() which is where this
	 * cpu belongs to, but it might be a memoryless node anyway. We don't
	 * know what the closest node is.
	 */
	numa_node = numa_node_id();

	/* freed object is from this cpu's node, proceed */
	if (likely(slab_node == numa_node))
		goto check_pfmemalloc;

	/*
	 * Freed object isn't from this cpu's node, but that node is memoryless
	 * or only has ZONE_MOVABLE memory, which slab cannot allocate from.
	 * Proceed as it's better to cache remote objects than falling back to
	 * the slowpath for everything. The allocation side can never obtain
	 * a local object anyway, if none exist. We don't have numa_mem_id() to
	 * point to the closest node as we would on a proper memoryless node
	 * setup.
	 */
	if (unlikely(!node_state(numa_node, N_NORMAL_MEMORY)))
		goto check_pfmemalloc;
#endif

	return false;

check_pfmemalloc:
	return likely(!slab_test_pfmemalloc(slab));
}

/*
 * Try to free as many objects (already processed by free hooks) as possible to
 * a single per-cpu sheaf.
 *
 * Returns how many objects were freed. Zero means failure and the caller should
 * fall back to __kmem_cache_free_bulk().
 */
static unsigned int __free_to_pcs_batch(struct kmem_cache *s, size_t size,
					__slub_slot_arr_t p)
{
	int __pcs_tok = 0;
	struct slub_percpu_sheaves *pcs;
	struct slab_sheaf *main;
	struct slab_sheaf *__safec_nullable empty;
	struct slab_sheaf *__safec_nullable spare;
	struct slab_sheaf *rep;
	struct node_barn *__safec_nullable barn;
	unsigned int batch;

	if (!__slub_pcs_trylock(s))
		return 0;

	pcs = __slub_pcs_this_cpu(&__pcs_tok, s);

	if (likely(__pcs_main(pcs)->size < s->sheaf_capacity))
		goto do_free;

	barn = get_barn(s);
	if (!barn)
		goto no_empty;

	if (!pcs->spare) {
		struct slab_sheaf *found;

		empty = barn_get_empty_sheaf(barn, true);
		if (!empty)
			goto no_empty;

		found = empty;
		pcs->spare = pcs->main;
		pcs->main = found;
		goto do_free;
	}

	spare = __pcs_spare(pcs);
	if (spare && spare->size < s->sheaf_capacity) {
		__pcs_swap_main_spare(pcs);
		goto do_free;
	}

	rep = barn_replace_full_sheaf(barn, __pcs_main(pcs), true);
	if (IS_ERR(rep)) {
		stat(s, BARN_PUT_FAIL);
		goto no_empty;
	}

	stat(s, BARN_PUT);
	pcs->main = rep;

do_free:
	main = __pcs_main(pcs);
	batch = min(size, s->sheaf_capacity - main->size);

	__slub_copy_slots(__sheaf_objs(main, s->sheaf_capacity) + main->size, p, batch);
	main->size += batch;

	__slub_pcs_unlock(s);

	stat_add(s, FREE_FASTPATH, batch);

	return batch;

no_empty:
	__slub_pcs_unlock(s);

	return 0;
}

/*
 * Bulk free objects to the percpu sheaves.
 * Unlike free_to_pcs() this includes the calls to all necessary hooks
 * and the fallback to freeing to slab pages.
 */
static void free_to_pcs_bulk(struct kmem_cache *s, size_t size,
			     __slub_slot_arr_t p)
{
	bool init = slab_want_init_on_free(s);
	unsigned int remote_nr = 0;
	unsigned int offset;

	/*
	 * Process the free hooks and separate out remote objects by
	 * partitioning the 'p' array in place:
	 *
	 * [0, remote_nr) - processed remote objects
	 * [remote_nr, i) - processed local objects
	 * [i, size)      - unprocessed objects
	 */
	for (unsigned int i = 0; i < size;) {
		void *__slub_single obj = __slub_slot_get(&p[i]);
		struct slab *__slub_single __safec_nullable slab = virt_to_slab(obj);

		if (unlikely(!slab))
			__slub_bug();

		memcg_slab_free_hook(s, slab, p + i, 1);
		alloc_tagging_slab_free_hook(s, slab, p + i, 1);

		if (unlikely(!slab_free_hook(s, obj, init, false))) {
			size--;
			__slub_slot_copy_at(p, i, size);
			continue;
		}

		if (unlikely(!can_free_to_pcs(slab))) {
			if (i != remote_nr)
				__slub_slot_swap_at(p, remote_nr, i);
			remote_nr++;
		}

		i++;
	}

	offset = remote_nr;
	size -= remote_nr;

	while (size) {
		unsigned int batch_freed = __free_to_pcs_batch(s, size, p + offset);

		if (!batch_freed) {
			__kmem_cache_free_bulk(s, size, p + offset);
			stat_add(s, FREE_SLOWPATH, size);
			break;
		}

		offset += batch_freed;
		size -= batch_freed;
	}

	/*
	 * Processing remote objects last decreases the chances of cpu migration
	 * while freeing to sheaves and compromising object locality
	 */
	if (remote_nr) {
		__kmem_cache_free_bulk(s, remote_nr, p);
		stat_add(s, FREE_SLOWPATH, remote_nr);
	}
}

/*
 * In PREEMPT_RT irq_work runs in per-cpu kthread, so it's safe
 * to take sleeping spin_locks from __slab_free().
 * In !PREEMPT_RT irq_work will run after local_unlock_irqrestore().
 */
static void deferred_percpu_work_fn(struct irq_work *work)
{
	struct deferred_percpu_work *dpw;
	struct llist_head *objs, *objs_by_rcu, *rcu_sheaves;
	struct llist_node *__safec_nullable llnode, *pos, *t;
	struct slab_sheaf *sheaf;

	dpw = __slub_dpw_from_work(work);
	rcu_sheaves = &dpw->rcu_sheaves;
	objs = &dpw->objects;
	objs_by_rcu = &dpw->objects_by_rcu;

	llnode = llist_del_all(objs);
	__slub_llist_for_each_safe(pos, t, llnode) {
		struct kmem_cache *s;
		struct slab *__slub_single __safec_nullable slab;
		void *__slub_single x;

		x = __slub_llist_pos_to_obj(pos);
		slab = virt_to_slab(x);
		if (unlikely(!slab))
			continue;
		s = __slab_cache(slab);

		/* Point 'x' back to the beginning of allocated object */
		x = __slub_void_sub(x, s->offset);

		/*
		 * We used freepointer in 'x' to link 'x' into df->objects.
		 * Clear it to NULL to avoid false positive detection
		 * of "Freepointer corruption".
		 */
		set_freepointer(s, x, NULL);

		__slub_free_one(x, __slub_this_ip());
		stat(s, FREE_SLOWPATH);
	}

	llnode = llist_del_all(objs_by_rcu);
	__slub_llist_for_each_safe(pos, t, llnode)
		__slub_kvfree_call_rcu_pos(pos);

	llnode = llist_del_all(rcu_sheaves);
	__slub_llist_for_each_safe(pos, t, llnode) {
		sheaf = __sheaf_from_llnode(pos);
		call_rcu(__sheaf_rcu(sheaf), rcu_free_sheaf);
	}
}

static void defer_free(struct kmem_cache *s, void *head)
{
	struct deferred_percpu_work *dpw;
	void *__slub_single base;

	preempt_disable();

	base = kasan_reset_tag(head);

	dpw = __slub_dpw_this_cpu();
	if (__slub_llist_add_off(base, s->offset, &dpw->objects))
		irq_work_queue(&dpw->work);

	__slub_preempt_enable();
}

void defer_kfree_rcu(struct kvfree_rcu_head *head)
{
	struct deferred_percpu_work *dpw;

	preempt_disable();

	dpw = __slub_dpw_this_cpu();
	if (__slub_llist_add_kvfree(head, &dpw->objects_by_rcu))
		irq_work_queue(&dpw->work);

	__slub_preempt_enable();
}

/* Must be called before flush_rcu_sheaves_on_cache() */
void deferred_work_barrier(void)
{
	int cpu;

	for_each_possible_cpu(cpu)
		irq_work_sync(__slub_dpw_work_percpu(cpu));
}

#ifdef __SAFE_C__
static __fastpath_inline void slab_free(struct kmem_cache *s, struct slab *slab,
					void *object, unsigned long addr);
__unsafe static __always_inline void
__slub_slab_free_wrap(struct kmem_cache *s, void *x, unsigned long addr)
{
	slab_free(s, virt_to_slab(x), x, addr);
}
#endif

static __fastpath_inline
void slab_free(struct kmem_cache *s, struct slab *slab, void *object,
	       unsigned long addr)
{
	__slub_slot_t slot = __slub_slot_init(object);

	memcg_slab_free_hook(s, slab, &slot, 1);
	alloc_tagging_slab_free_hook(s, slab, &slot, 1);

	if (unlikely(!slab_free_hook(s, object, slab_want_init_on_free(s), false)))
		return;

	if (likely(can_free_to_pcs(slab)) && likely(free_to_pcs(s, object, true)))
		return;

	__slab_free(s, slab, object, object, 1, addr);
	stat(s, FREE_SLOWPATH);
}

#ifdef CONFIG_MEMCG
/* Do not inline the rare memcg charging failed path into the allocation path */
static noinline
void memcg_alloc_abort_single(struct kmem_cache *s, void *object)
{
	struct slab *slab = virt_to_slab(object);
	__slub_slot_t slot = __slub_slot_init(object);

	alloc_tagging_slab_free_hook(s, slab, &slot, 1);

	if (likely(slab_free_hook(s, object, slab_want_init_on_free(s), false)))
		__slab_free(s, slab, object, object, 1, __slub_ret_ip());
}
#endif

static __fastpath_inline
void slab_free_bulk(struct kmem_cache *s, struct slab *slab, void *head,
		    void *tail, __slub_slot_arr_t p,
		    int cnt, unsigned long addr)
{
	__slub_slot_t h = __slub_slot_init(head);
	__slub_slot_t t = __slub_slot_init(tail);

	memcg_slab_free_hook(s, slab, p, cnt);
	alloc_tagging_slab_free_hook(s, slab, p, cnt);
	/*
	 * With KASAN enabled slab_free_freelist_hook modifies the freelist
	 * to remove objects, whose reuse must be delayed.
	 */
	if (likely(slab_free_freelist_hook(s, &h, &t, &cnt)) &&
	    __slub_slot_get_nullable(&h) && __slub_slot_get_nullable(&t)) {
		__slab_free(s, slab, __slub_slot_get(&h), __slub_slot_get(&t),
			    cnt, addr);
		stat_add(s, FREE_SLOWPATH, cnt);
	}
}

#ifdef CONFIG_SLUB_RCU_DEBUG
static void slab_free_after_rcu_debug(struct rcu_head *rcu_head)
{
	struct rcu_delayed_free *delayed_free =
			container_of(rcu_head, struct rcu_delayed_free, head);
	void *object = delayed_free->object;
	struct slab *slab = virt_to_slab(object);
	struct kmem_cache *s;

	kfree(delayed_free);

	if (WARN_ON(is_kfence_address(object)))
		return;

	/* find the object and the cache again */
	if (WARN_ON(!slab))
		return;
	s = __slab_cache(slab);
	if (WARN_ON(!(s->flags & SLAB_TYPESAFE_BY_RCU)))
		return;

	/* resume freeing */
	if (slab_free_hook(s, object, slab_want_init_on_free(s), true)) {
		__slab_free(s, slab, object, object, 1, __slub_this_ip());
		stat(s, FREE_SLOWPATH);
	}
}
#endif /* CONFIG_SLUB_RCU_DEBUG */

#ifdef CONFIG_KASAN_GENERIC
void ___cache_free(struct kmem_cache *cache, void *x, unsigned long addr)
{
	__slab_free(cache, virt_to_slab(x), x, x, 1, addr);
	stat(cache, FREE_SLOWPATH);
}
#endif

static noinline void warn_free_bad_obj(struct kmem_cache *s, void *obj)
{
	struct kmem_cache *__safec_nullable cachep;
	struct slab *__slub_single __safec_nullable slab;

	slab = virt_to_slab(obj);
	if (unlikely(!slab)) {
		WARN_ONCE(1, "kmem_cache_free(%s, %p): object is not in a slab page\n",
			  s->name, obj);
		return;
	}

	cachep = __slab_cache(slab);

	if (WARN_ONCE(cachep != s,
			"kmem_cache_free(%s, %p): object belongs to different cache %s\n",
			s->name, obj, cachep ? cachep->name : "(NULL)")) {
		if (cachep)
			print_tracking(cachep, obj);
		return;
	}
}

/**
 * kmem_cache_free - Deallocate an object
 * @s: The cache the allocation was from.
 * @x: The previously allocated object.
 *
 * Free an object which was previously allocated from this
 * cache.
 */
void kmem_cache_free(struct kmem_cache *s, void *x)
{
	struct slab *__slub_single __safec_nullable slab;

	slab = virt_to_slab(x);

	if (IS_ENABLED(CONFIG_SLAB_FREELIST_HARDENED) ||
	    kmem_cache_debug_flags(s, SLAB_CONSISTENCY_CHECKS)) {

		/*
		 * Intentionally leak the object in these cases, because it
		 * would be too dangerous to continue.
		 */
		if (unlikely(!slab || (__slab_cache(slab) != s))) {
			warn_free_bad_obj(s, x);
			return;
		}
	}

	if (unlikely(!slab))
		return;

	trace_kmem_cache_free(__slub_ret_ip(), x, s);
	__slub_slab_free_wrap(s, x, __slub_ret_ip());
}
EXPORT_SYMBOL(kmem_cache_free);

static inline size_t slab_ksize(struct slab *slab)
{
	struct kmem_cache *s = __slab_cache(slab);

#ifdef CONFIG_SLUB_DEBUG
	/*
	 * Debugging requires use of the padding between object
	 * and whatever may come after it.
	 */
	if (s->flags & (SLAB_RED_ZONE | SLAB_POISON))
		return s->object_size;
#endif
	if (s->flags & SLAB_KASAN)
		return s->object_size;
	/*
	 * If we have the need to store the freelist pointer
	 * or any other metadata back there then we can
	 * only use the space before that information.
	 */
	if (s->flags & (SLAB_TYPESAFE_BY_RCU | SLAB_STORE_USER))
		return s->inuse;
	else if (__slub_obj_exts_in_object(slab))
		return s->inuse;
	/*
	 * Else we can use all the padding etc for the allocation
	 */
	return s->size;
}

static size_t __ksize(const void *object)
{
	struct page *page;
	struct slab *__slub_single __safec_nullable slab;

	if (unlikely(__slub_is_zero_ptr(object)))
		return 0;

	page = __slub_virt_to_page(object);

	if (unlikely(PageLargeKmalloc(page)))
		return large_kmalloc_size(page);

	slab = page_slab(page);
	/* Delete this after we're sure there are no users */
	if (unlikely(!slab)) {
		WARN_ON(1);
		return page_size(page);
	}

#ifdef CONFIG_SLUB_DEBUG
	skip_orig_size_check(__slab_cache(slab), object);
#endif

	return slab_ksize(slab);
}

/**
 * ksize -- Report full size of underlying allocation
 * @objp: pointer to the object
 *
 * This should only be used internally to query the true size of allocations.
 * It is not meant to be a way to discover the usable size of an allocation
 * after the fact. Instead, use kmalloc_size_roundup(). Using memory beyond
 * the originally requested allocation size may trigger KASAN, UBSAN_BOUNDS,
 * and/or FORTIFY_SOURCE.
 *
 * Return: size of the actual memory used by @objp in bytes
 */
size_t ksize(const void *objp)
{
	/*
	 * We need to first check that the pointer to the object is valid.
	 * The KASAN report printed from ksize() is more useful, then when
	 * it's printed later when the behaviour could be undefined due to
	 * a potential use-after-free or double-free.
	 *
	 * We use kasan_check_byte(), which is supported for the hardware
	 * tag-based KASAN mode, unlike kasan_check_read/write().
	 *
	 * If the pointed to memory is invalid, we return 0 to avoid users of
	 * ksize() writing to and potentially corrupting the memory region.
	 *
	 * We want to perform the check before __ksize(), to avoid potentially
	 * crashing in __ksize() due to accessing invalid metadata.
	 */
	if (unlikely(__slub_zero_or_null(objp)) || !kasan_check_byte(objp))
		return 0;

	return kfence_ksize(objp) ?: __ksize(objp);
}
EXPORT_SYMBOL(ksize);

static void free_large_kmalloc(struct page *page, void *object)
{
	unsigned int order = compound_order(page);

	if (WARN_ON_ONCE(!PageLargeKmalloc(page))) {
		dump_page(page, "Not a kmalloc allocation");
		return;
	}

	if (WARN_ON_ONCE(order == 0))
		pr_warn_once("object pointer: 0x%p\n", object);

	kmemleak_free(object);
	kasan_kfree_large(object);
	kmsan_kfree_large(object);

	mod_lruvec_page_state(page, NR_SLAB_UNRECLAIMABLE_B,
			      -(PAGE_SIZE << order));
	__ClearPageLargeKmalloc(page);
	free_frozen_pages(page, order);
}

/*
 * Given an rcu_head embedded within an object obtained from kvmalloc at an
 * offset < 4k, free the object in question.
 */
void kvfree_rcu_cb(struct rcu_head *head)
{
	void *__slub_single obj = __slub_kvmalloc_obj_start_rcu(head);

	if (is_vmalloc_addr(obj)) {
		vfree(obj);
	} else {
		struct page *page = __slub_virt_to_page(obj);
		struct slab *__slub_single __safec_nullable slab = page_slab(page);

		if (slab)
			slab_free(__slab_cache(slab), slab, obj, __slub_ret_ip());
		else
			free_large_kmalloc(page, obj);
	}
}

/**
 * kfree - free previously allocated memory
 * @object: pointer returned by kmalloc(), kmalloc_nolock(), or kmem_cache_alloc()
 *
 * If @object is NULL, no operation is performed.
 */
void kfree(const void *__safec_nullable object)
{
	struct page *page;
	struct slab *__slub_single __safec_nullable slab;
	struct kmem_cache *s;
	void *__slub_single x;

	trace_kfree(__slub_ret_ip(), object);

	if (unlikely(!object))
		return;
	if (unlikely(__slub_zero_or_null(object)))
		return;

	x = __slub_unconst_obj(object);
	page = __slub_virt_to_page(object);
	slab = page_slab(page);
	if (!slab) {
		/* kmalloc_nolock() doesn't support large kmalloc */
		free_large_kmalloc(page, x);
		return;
	}

	s = __slab_cache(slab);
	__slub_slab_free_wrap(s, x, __slub_ret_ip());
}
EXPORT_SYMBOL(kfree);

/*
 * Can be called while holding raw_spinlock_t or from IRQ and NMI,
 * but ONLY for objects allocated by kmalloc_nolock().
 * Debug checks (like kmemleak and kfence) were skipped on allocation,
 * hence
 * obj = kmalloc(); kfree_nolock(obj);
 * will miss kmemleak/kfence book keeping and will cause false positives.
 * large_kmalloc is not supported either.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
__slub_kfree_nolock_impl(const void *__safec_nullable object)
{
	struct slab *__slub_single __safec_nullable slab;
	struct kmem_cache *s;
	void *__slub_single x;

	if (unlikely(!object))
		return;
	if (unlikely(__slub_zero_or_null(object)))
		return;

	x = __slub_unconst_obj(object);
	slab = virt_to_slab(x);
	if (unlikely(!slab)) {
		WARN_ONCE(1, "large_kmalloc is not supported by kfree_nolock()");
		return;
	}

	s = __slab_cache(slab);
	__slub_free_hooks_nolock(x);
	if (kasan_slab_pre_free(s, x, false))
		return;
	kasan_slab_free(s, x, false, false, /* skip quarantine */true);
	if (likely(can_free_to_pcs(slab)) && likely(free_to_pcs(s, x, false)))
		return;
	defer_free(s, x);
}
#endif

void kfree_nolock(const void *__safec_nullable object)
{
#ifdef __SAFE_C__
	__slub_kfree_nolock_impl(object);
}
#else
	struct slab *__slub_single __safec_nullable slab;
	struct kmem_cache *s;
	void *__slub_single x;

	if (unlikely(!object))
		return;
	if (unlikely(__slub_zero_or_null(object)))
		return;

	x = __slub_unconst_obj(object);
	slab = virt_to_slab(x);
	if (unlikely(!slab)) {
		WARN_ONCE(1, "large_kmalloc is not supported by kfree_nolock()");
		return;
	}

	s = __slab_cache(slab);

#ifdef __SAFE_C__
	__slub_free_hooks_nolock(x);
#else
	{
		__slub_slot_t slot = __slub_slot_init(x);

		memcg_slab_free_hook(s, slab, &slot, 1);
		alloc_tagging_slab_free_hook(s, slab, &slot, 1);
	}
#endif
	/*
	 * Unlike slab_free() do NOT call the following:
	 * kmemleak_free_recursive(x, s->flags);
	 * debug_check_no_locks_freed(x, s->object_size);
	 * debug_check_no_obj_freed(x, s->object_size);
	 * __kcsan_check_access(x, s->object_size, ..);
	 * kfence_free(x);
	 * since they take spinlocks or not safe from any context.
	 */
	kmsan_slab_free(s, x);
	/*
	 * If KASAN finds a kernel bug it will do kasan_report_invalid_free()
	 * which will call raw_spin_lock_irqsave() which is technically
	 * unsafe from NMI, but take chance and report kernel bug.
	 * The sequence of
	 * kasan_report_invalid_free() -> raw_spin_lock_irqsave() -> NMI
	 *  -> kfree_nolock() -> kasan_report_invalid_free() on the same CPU
	 * is double buggy and deserves to deadlock.
	 */
	if (kasan_slab_pre_free(s, x, false))
		return;
	/*
	 * memcg, kasan_slab_pre_free are done for 'x'.
	 * The only thing left is kasan_poison without quarantine,
	 * since kasan quarantine takes locks and not supported from NMI.
	 */
	kasan_slab_free(s, x, false, false, /* skip quarantine */true);

	if (likely(can_free_to_pcs(slab)) && likely(free_to_pcs(s, x, false)))
		return;

	/*
	 * __slab_free() can locklessly cmpxchg16 into a slab, but then it might
	 * need to take spin_lock for further processing.
	 * Avoid the complexity and simply add to a deferred list.
	 */
	defer_free(s, x);
}
#endif
EXPORT_SYMBOL_GPL(kfree_nolock);

#ifdef __SAFE_C__
__unsafe static inline void *__slub_single __safec_nullable
__slub_kmalloc_track_borrow(int *tok, DECL_KMALLOC_PARAMS(size, b, token), gfp_t flags,
			    int node, unsigned long caller)
{
	(void)tok;
	return __kmalloc_node_track_caller_noprof(PASS_KMALLOC_PARAMS(size, b, token),
						  flags, node, caller);
}
#else
static inline void *__slub_kmalloc_track_borrow(int *tok, DECL_KMALLOC_PARAMS(size, b, token),
						gfp_t flags, int node, unsigned long caller)
{
	(void)tok;
	return __kmalloc_node_track_caller_noprof(PASS_KMALLOC_PARAMS(size, b, token),
						  flags, node, caller);
}
#endif

static __always_inline void *__safec_nullable
__do_krealloc(int *tok, const void *__safec_nullable p, size_t new_size,
	      unsigned long align, gfp_t flags, int nid, kmalloc_token_t token)
{
	void *__slub_single __safec_nullable ret;
	size_t ks = 0;
	int orig_size = 0;
	struct kmem_cache *__safec_nullable s = NULL;

	if (unlikely(!p))
		goto alloc_new;
	if (unlikely(__slub_zero_or_null(p)))
		goto alloc_new;

	/* Check for double-free. */
	if (!kasan_check_byte(p))
		return NULL;

	if (is_kfence_address(p)) {
		ks = orig_size = kfence_ksize(p);
	} else {
		struct page *page = __slub_virt_to_page(p);
		struct slab *__slub_single __safec_nullable slab = page_slab(page);

		if (!slab) {
			/* Big kmalloc object */
			ks = page_size(page);
			WARN_ON(ks <= KMALLOC_MAX_CACHE_SIZE);
			WARN_ON(p != page_address(page));
		} else {
			struct kmem_cache *sc = __slab_cache(slab);

			s = sc;
			orig_size = get_orig_size(sc, __slub_unconst_obj(p));
			ks = sc->object_size;
		}
	}

	/*
	 * If reallocation is not necessary (e. g. the new size is less
	 * than the current allocated size), the current allocation will be
	 * preserved unless __GFP_THISNODE is set. In the latter case a new
	 * allocation on the requested node will be attempted.
	 */
	if (unlikely(flags & __GFP_THISNODE) && nid != NUMA_NO_NODE &&
		     nid != page_to_nid(__slub_virt_to_page(p)))
		goto alloc_new;

	/* If the old object doesn't fit, allocate a bigger one */
	if (new_size > ks)
		goto alloc_new;

	/* If the old object doesn't satisfy the new alignment, allocate a new one */
	if (!IS_ALIGNED((unsigned long)p, align))
		goto alloc_new;

	/* Zero out spare memory. */
	if (want_init_on_alloc(flags)) {
		kasan_disable_current();
		if (orig_size && orig_size < new_size)
			__slub_memset_off(kasan_reset_tag(p), orig_size, 0,
					  new_size - orig_size);
		else
			__slub_memset_off(kasan_reset_tag(p), new_size, 0,
					  ks - new_size);
		kasan_enable_current();
	}

	/* Setup kmalloc redzone when needed */
	if (s && slub_debug_orig_size(s)) {
		set_orig_size(s, __slub_unconst_obj(p), new_size);
		if (s->flags & SLAB_RED_ZONE && new_size < ks)
			__slub_memset_no_sanitize_off(kasan_reset_tag(p),
						      new_size, SLUB_RED_ACTIVE,
						      ks - new_size);
	}

	p = kasan_krealloc(p, new_size, flags);
	if (unlikely(!p))
		return NULL;
	return __slub_reborrow_obj_tok(tok, p);

alloc_new:
	ret = __slub_kmalloc_track_borrow(tok, PASS_KMALLOC_PARAMS(new_size, NULL, token),
					  flags, nid, __slub_ret_ip());
	if (unlikely(!ret))
		return NULL;
	if (p) {
		size_t copy_sz = min(new_size, (size_t)(orig_size ?: ks));

		/* Disable KASAN checks as the object's redzone is accessed. */
		kasan_disable_current();
		__slub_memcpy_raw(ret, kasan_reset_tag(p), copy_sz);
		kasan_enable_current();
	}

	return ret;
}

#ifdef __SAFE_C__
__unsafe
#endif
void *krealloc_node_align_noprof(const void *p, DECL_TOKEN_PARAMS(new_size, token), unsigned long align,
				 gfp_t flags, int nid)
{
	int __tok = 0;
	void *__slub_single __safec_nullable ret;

	if (unlikely(!new_size)) {
		kfree(p);
#ifdef __SAFE_C__
		return __unsafe_forge_bidi_indexable(void *, ZERO_SIZE_PTR, new_size);
#else
		return ZERO_SIZE_PTR;
#endif
	}

	ret = __do_krealloc(&__tok, p, new_size, align, flags, nid, PASS_TOKEN_PARAM(token));
	if (ret && kasan_reset_tag(p) != kasan_reset_tag(ret))
		kfree(p);

	if (unlikely(!ret))
		return NULL;
#ifdef __SAFE_C__
	return __unsafe_forge_bidi_indexable(void *, ret, new_size);
#else
	return ret;
#endif
}
EXPORT_SYMBOL(krealloc_node_align_noprof);

static gfp_t kmalloc_gfp_adjust(gfp_t flags, size_t size)
{
	/*
	 * We want to attempt a large physically contiguous block first because
	 * it is less likely to fragment multiple larger blocks and therefore
	 * contribute to a long term fragmentation less than vmalloc fallback.
	 * However make sure that larger requests are not too disruptive - i.e.
	 * do not direct reclaim unless physically continuous memory is preferred
	 * (__GFP_RETRY_MAYFAIL mode). We still kick in kswapd/kcompactd to
	 * start working in the background
	 */
	if (size > PAGE_SIZE) {
		flags |= __GFP_NOWARN;

		if (!(flags & __GFP_RETRY_MAYFAIL))
			flags &= ~__GFP_DIRECT_RECLAIM;

		/* nofail semantic is implemented by the vmalloc fallback */
		flags &= ~__GFP_NOFAIL;
	}

	return flags;
}

#ifdef __SAFE_C__
static __always_inline void *__slub_single __safec_nullable
__do_kvmalloc_node(DECL_KMALLOC_PARAMS(size, b, token), unsigned long align,
		   gfp_t flags, int node, unsigned long caller)
{
	bool allow_block;
	void *__slub_single __safec_nullable ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, caller, size, SLAB_ALLOC_DEFAULT, NULL);

	ret = __do_kmalloc_node(PASS_BUCKET_PARAM(b),
				kmalloc_gfp_adjust(flags, size),
				node, PASS_TOKEN_PARAM(token), &ac);
	if (ret)
		return ret;
	if (size <= PAGE_SIZE)
		return NULL;

	if (unlikely(size > INT_MAX)) {
		WARN_ON_ONCE(!(flags & __GFP_NOWARN));
		return NULL;
	}

	allow_block = gfpflags_allow_blocking(flags);

	return __vmalloc_node_range_noprof(size, align, VMALLOC_START,
			VMALLOC_END, flags, PAGE_KERNEL,
			allow_block ? VM_ALLOW_HUGE_VMAP : 0,
			node, __slub_ret_addr0());
}

__unsafe void *_Owned __kvmalloc_node_noprof(DECL_KMALLOC_PARAMS(size, b, token), unsigned long align,
					     gfp_t flags, int node)
{
	void *__slub_single __safec_nullable ret = __do_kvmalloc_node(
		PASS_KMALLOC_PARAMS(size, b, token), align, flags, node, _RET_IP_);

	if (unlikely(!ret))
		return NULL;
	return __unsafe_forge_bidi_indexable(void *, ret, size);
}
#else
void *__kvmalloc_node_noprof(DECL_KMALLOC_PARAMS(size, b, token), unsigned long align,
			     gfp_t flags, int node)
{
	bool allow_block;
	void *ret;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, _RET_IP_, size, SLAB_ALLOC_DEFAULT, NULL);

	/*
	 * It doesn't really make sense to fallback to vmalloc for sub page
	 * requests
	 */
	ret = __do_kmalloc_node(PASS_BUCKET_PARAM(b),
				kmalloc_gfp_adjust(flags, size),
				node, PASS_TOKEN_PARAM(token), &ac);
	if (ret)
		return ret;
	if (size <= PAGE_SIZE)
		return NULL;

	/* Don't even allow crazy sizes */
	if (unlikely(size > INT_MAX)) {
		WARN_ON_ONCE(!(flags & __GFP_NOWARN));
		return NULL;
	}

	/*
	 * For non-blocking the VM_ALLOW_HUGE_VMAP is not used
	 * because the huge-mapping path in vmalloc contains at
	 * least one might_sleep() call.
	 *
	 * TODO: Revise huge-mapping path to support non-blocking
	 * flags.
	 */
	allow_block = gfpflags_allow_blocking(flags);

	/*
	 * kvmalloc() can always use VM_ALLOW_HUGE_VMAP,
	 * since the callers already cannot assume anything
	 * about the resulting pointer, and cannot play
	 * protection games.
	 */
	return __vmalloc_node_range_noprof(size, align, VMALLOC_START, VMALLOC_END,
			flags, PAGE_KERNEL, allow_block ? VM_ALLOW_HUGE_VMAP:0,
			node, __builtin_return_address(0));
}
#endif
EXPORT_SYMBOL(__kvmalloc_node_noprof);

#ifdef __SAFE_C__
__unsafe static inline void *__slub_single __safec_nullable
__slub_kvmalloc_node_borrow(int *tok, DECL_TOKEN_PARAMS(size, token), unsigned long align,
			    gfp_t flags, int node)
{
	(void)tok;
	return __kvmalloc_node_noprof(PASS_KMALLOC_PARAMS(size, NULL, token),
				      align, flags, node);
}

__unsafe static inline void *__slub_single __safec_nullable
__slub_vrealloc_borrow(int *tok, const void *p, size_t size, unsigned long align,
		       gfp_t flags, int nid)
{
	(void)tok;
	return vrealloc_node_align_noprof(p, size, align, flags, nid);
}

__unsafe static inline void *__slub_single __safec_nullable
__slub_krealloc_borrow(int *tok, const void *p, DECL_TOKEN_PARAMS(size, token),
		       unsigned long align, gfp_t flags, int nid)
{
	(void)tok;
	return krealloc_node_align_noprof(p, PASS_TOKEN_PARAMS(size, token), align,
					  flags, nid);
}
#else
static inline void *__slub_kvmalloc_node_borrow(int *tok, DECL_TOKEN_PARAMS(size, token),
						unsigned long align,
						gfp_t flags, int node)
{
	(void)tok;
	return __kvmalloc_node_noprof(PASS_KMALLOC_PARAMS(size, NULL, token),
				      align, flags, node);
}
#define __slub_vrealloc_borrow(tok, p, sz, al, fl, nid) \
	vrealloc_node_align_noprof((p), (sz), (al), (fl), (nid))
#define __slub_krealloc_borrow(tok, p, sz_tok_args...) \
	krealloc_node_align_noprof((p), sz_tok_args)
#endif

/**
 * kvfree() - Free memory.
 * @addr: Pointer to allocated memory.
 *
 * kvfree frees memory allocated by any of vmalloc(), kmalloc() or kvmalloc().
 * It is slightly more efficient to use kfree() or vfree() if you are certain
 * that you know which one to use.
 *
 * Context: Either preemptible task context or not-NMI interrupt.
 */
void kvfree(const void *__safec_nullable addr)
{
	if (!addr)
		return;
	if (is_vmalloc_addr(addr))
		vfree(addr);
	else
		kfree(addr);
}
EXPORT_SYMBOL(kvfree);

/**
 * kvfree_atomic() - Free memory.
 * @addr: Pointer to allocated memory.
 *
 * Same as kvfree(), but uses vfree_atomic() for vmalloc
 * backed memory. Must not be called from NMI context.
 */
void kvfree_atomic(const void *addr)
{
	if (is_vmalloc_addr(addr))
		vfree_atomic(addr);
	else
		kfree(addr);
}
EXPORT_SYMBOL(kvfree_atomic);

/**
 * kvfree_sensitive - Free a data object containing sensitive information.
 * @addr: address of the data object to be freed.
 * @len: length of the data object.
 *
 * Use the special memzero_explicit() function to clear the content of a
 * kvmalloc'ed object containing sensitive data to make sure that the
 * compiler won't optimize out the data clearing.
 */
void kvfree_sensitive(const void *addr, size_t len)
{
	if (likely(!__slub_zero_or_null(addr))) {
		__slub_memzero_explicit(addr, len);
		kvfree(addr);
	}
}
EXPORT_SYMBOL(kvfree_sensitive);

static __always_inline void *__slub_single __safec_nullable
__do_kvrealloc(int *tok, const void *p, DECL_TOKEN_PARAMS(size, token), unsigned long align,
	       gfp_t flags, int nid)
{
	void *__slub_single __safec_nullable n;

	if (is_vmalloc_addr(p))
		return __slub_vrealloc_borrow(tok, p, size, align, flags, nid);

	n = __slub_krealloc_borrow(tok, p, PASS_TOKEN_PARAMS(size, token), align,
				   kmalloc_gfp_adjust(flags, size), nid);
	if (!n) {
		/* We failed to krealloc(), fall back to kvmalloc(). */
		n = __slub_kvmalloc_node_borrow(tok, PASS_TOKEN_PARAMS(size, token), align, flags, nid);
		if (!n)
			return NULL;

		if (p) {
			size_t copy_sz = min(size, ksize(p));

			/* We already know that `p` is not a vmalloc address. */
			kasan_disable_current();
			__slub_memcpy_raw(n, kasan_reset_tag(p), copy_sz);
			kasan_enable_current();

			kfree(p);
		}
	}

	return n;
}

#ifdef __SAFE_C__
__unsafe
#endif
void *kvrealloc_node_align_noprof(const void *p, DECL_TOKEN_PARAMS(size, token), unsigned long align,
				  gfp_t flags, int nid)
{
	int __tok = 0;
	void *__slub_single __safec_nullable n =
		__do_kvrealloc(&__tok, p, PASS_TOKEN_PARAMS(size, token), align, flags, nid);

	if (unlikely(!n))
		return NULL;
#ifdef __SAFE_C__
	return __unsafe_forge_bidi_indexable(void *, n, size);
#else
	return n;
#endif
}
EXPORT_SYMBOL(kvrealloc_node_align_noprof);

struct detached_freelist {
	struct slab *_Unchecked __safec_nullable slab;
	void *_Unchecked tail;
	void *_Unchecked freelist;
	int cnt;
	struct kmem_cache *_Unchecked s;
};

static inline struct slab *__safec_nullable __df_slab(const struct detached_freelist *df)
{
	__unsafe { return df->slab; }
}

static inline struct kmem_cache *__df_cache(int *tok, const struct detached_freelist *df)
{
	(void)tok;
	__unsafe { return df->s; }
}

static inline void *__df_tail(int *tok, const struct detached_freelist *df)
{
	(void)tok;
	__unsafe { return df->tail; }
}

static inline void *__df_freelist(int *tok, const struct detached_freelist *df)
{
	(void)tok;
	__unsafe { return df->freelist; }
}

/*
 * This function progressively scans the array with free objects (with
 * a limited look ahead) and extract objects belonging to the same
 * slab.  It builds a detached freelist directly within the given
 * slab/objects.  This can happen without any need for
 * synchronization, because the objects are owned by running process.
 * The freelist is build up as a single linked list in the objects.
 * The idea is, that this detached freelist can then be bulk
 * transferred to the real freelist(s), but only requiring a single
 * synchronization primitive.  Look ahead in the array is limited due
 * to performance reasons.
 */
static inline
int build_detached_freelist(struct kmem_cache *__safec_nullable s, size_t size,
			    __slub_slot_arr_t p,
			    struct detached_freelist *df)
{
	int lookahead = 3;
	void *__slub_single object;
	struct page *page;
	struct slab *__slub_single __safec_nullable slab;
	struct kmem_cache *df_s;
	size_t same;

	object = __slub_slot_get(&p[--size]);
	page = __slub_virt_to_page(object);
	slab = page_slab(page);
	if (!s) {
		/* Handle kalloc'ed objects */
		if (!slab) {
			free_large_kmalloc(page, object);
			df->slab = NULL;
			return size;
		}
		/* Derive kmem_cache from object */
		df->slab = slab;
		df_s = __slab_cache(slab);
		df->s = df_s;
	} else {
		df->slab = slab;
		df_s = s;
		df->s = s;
	}

	/* Start new detached freelist */
	df->tail = object;
	df->freelist = object;
	df->cnt = 1;

	if (is_kfence_address(object))
		return size;

	set_freepointer(df_s, object, NULL);

	same = size;
	while (size) {
		int __df_tok = 0;

		object = __slub_slot_get(&p[--size]);
		/* df->slab is always set at this point */
		if (__df_slab(df) == virt_to_slab(object)) {
			/* Opportunity build freelist */
			set_freepointer(df_s, object, __df_freelist(&__df_tok, df));
			df->freelist = object;
			df->cnt++;
			same--;
			if (size != same)
				__slub_slot_swap_at(p, size, same);
			continue;
		}

		/* Limit look ahead search */
		if (!--lookahead)
			break;
	}

	return same;
}

/*
 * Internal bulk free of objects that were not initialised by the post alloc
 * hooks and thus should not be processed by the free hooks
 */
static void __kmem_cache_free_bulk(struct kmem_cache *__safec_nullable s,
				   size_t size, __slub_slot_arr_t p)
{
	if (!size)
		return;

	do {
		int __df_tok_s = 0, __df_tok_fl = 0, __df_tok_tl = 0;
		struct detached_freelist df;
		struct slab *__safec_nullable df_slab;

		size = build_detached_freelist(s, size, p, &df);
		df_slab = __df_slab(&df);
		if (!df_slab)
			continue;

		if (kfence_free(__df_freelist(&__df_tok_fl, &df)))
			continue;

		__slab_free(__df_cache(&__df_tok_s, &df), df_slab,
			    __df_freelist(&__df_tok_fl, &df),
			    __df_tail(&__df_tok_tl, &df), df.cnt, __slub_ret_ip());
	} while (likely(size));
}

/* Note that interrupts must be enabled when calling this function. */
void kmem_cache_free_bulk(struct kmem_cache *__safec_nullable s, size_t size,
			  void *_Unchecked __safec_nullable *p)
{
	__slub_slot_arr_t arr;

	if (!size)
		return;

	arr = __slub_obj_array(p, size);

	/*
	 * freeing to sheaves is so incompatible with the detached freelist so
	 * once we go that way, we have to do everything differently
	 */
	if (s && cache_has_sheaves(s)) {
		free_to_pcs_bulk(s, size, arr);
		return;
	}

	do {
		int __df_tok_s = 0, __df_tok_fl = 0, __df_tok_tl = 0;
		struct detached_freelist df;
		struct slab *__safec_nullable df_slab;

		size = build_detached_freelist(s, size, arr, &df);
		df_slab = __df_slab(&df);
		if (!df_slab)
			continue;

		slab_free_bulk(__df_cache(&__df_tok_s, &df), df_slab,
			       __df_freelist(&__df_tok_fl, &df),
			       __df_tail(&__df_tok_tl, &df), &arr[size], df.cnt,
			       __slub_ret_ip());
	} while (likely(size));
}
EXPORT_SYMBOL(kmem_cache_free_bulk);

static unsigned int
__refill_objects_node(struct kmem_cache *s, __slub_slot_arr_t p,
		      gfp_t gfp, unsigned int min, unsigned int max,
		      struct kmem_cache_node *__safec_nullable n, bool allow_spin)
{
	struct partial_bulk_context pc;
	struct slab *slab, *slab2;
	unsigned int refilled = 0;
	unsigned long flags;
	void *__slub_single __safec_nullable object;

	pc.flags = gfp;
	pc.min_objects = min;
	pc.max_objects = max;

	if (!n)
		return 0;

	if (!get_partial_node_bulk(s, n, &pc, allow_spin))
		return 0;

	__slub_for_each_slab_safe(slab, slab2, &pc.slabs) {

		unsigned int count;

		list_del(__slab_list(slab));

		object = get_freelist_nofreeze(s, slab, &count);

		while (count && object && refilled < max) {
			__slub_slot_set(&p[refilled], object);
			object = get_freepointer(s, __slub_slot_get(&p[refilled]));
			maybe_wipe_obj_freeptr(s, __slub_slot_get(&p[refilled]));

			refilled++;
			count--;
		}

		/*
		 * Freelist had more objects than we can accommodate, we need to
		 * free them back. First we try to be optimistic and assume the
		 * slab is still full since we just detached its freelist.
		 * Otherwise we must find the tail object.
		 */
		if (unlikely(count)) {
			if (object) {
				__slub_slot_t head_slot = __slub_slot_init(object);
				__slub_slot_t tail_slot = __slub_slot_init(object);
				void *__slub_single cur = __slub_slot_get(&head_slot);
				void *__slub_single __safec_nullable next_obj;

				if (__slab_try_return_freelist(s, n, slab,
							       __slub_slot_get(&head_slot),
							       count))
					break;

				while ((next_obj = get_freepointer(s, cur))) {
					__slub_slot_set(&tail_slot, next_obj);
					cur = __slub_slot_get(&tail_slot);
				}
				__slab_free(s, slab, __slub_slot_get(&head_slot),
					    __slub_slot_get(&tail_slot), count, __slub_ret_ip());
			}
		}

		if (refilled >= max)
			break;
	}

	if (unlikely(!list_empty(&pc.slabs))) {
		spin_lock_irqsave(&n->list_lock, flags);

		__slub_for_each_slab(slab, &pc.slabs)
			set_node_partial_state(n, slab);

		list_splice_tail(&pc.slabs, &n->partial);

		spin_unlock_irqrestore(&n->list_lock, flags);
	}

	return refilled;
}

#ifdef CONFIG_NUMA
static unsigned int
__refill_objects_any(struct kmem_cache *s, __slub_slot_arr_t p,
		     gfp_t gfp, unsigned int min, unsigned int max)
{
	struct zonelist *zonelist;
	struct zoneref *z;
	struct zone *zone;
	enum zone_type highest_zoneidx = gfp_zone(gfp);
	unsigned int cpuset_mems_cookie;
	unsigned int refilled = 0;

	/* see get_from_any_partial() for the defrag ratio description */
	if (!s->remote_node_defrag_ratio ||
			get_cycles() % 1024 > s->remote_node_defrag_ratio)
		return 0;

	do {
		cpuset_mems_cookie = read_mems_allowed_begin();
		zonelist = node_zonelist(mempolicy_slab_node(), gfp);
		for_each_zone_zonelist(zone, z, zonelist, highest_zoneidx) {
			int __node_tok = 0;
			struct kmem_cache_node *n;
			unsigned int r;

			n = __slub_get_node_tok(&__node_tok, s, zone_to_nid(zone));

			if (!n || !cpuset_zone_allowed(zone, gfp) ||
					n->nr_partial <= s->min_partial)
				continue;

			r = __refill_objects_node(s, p, gfp, min, max, n,
						  /* allow_spin = */ false);
			refilled += r;

			if (r >= min) {
				/*
				 * Don't check read_mems_allowed_retry() here -
				 * if mems_allowed was updated in parallel, that
				 * was a harmless race between allocation and
				 * the cpuset update
				 */
				return refilled;
			}
			p += r;
			min -= r;
			max -= r;
		}
	} while (read_mems_allowed_retry(cpuset_mems_cookie));

	return refilled;
}
#else
static inline unsigned int
__refill_objects_any(struct kmem_cache *s, __slub_slot_arr_t p,
		     gfp_t gfp, unsigned int min, unsigned int max)
{
	return 0;
}
#endif

static unsigned int
refill_objects(struct kmem_cache *s, __slub_slot_arr_t p,
	       gfp_t gfp, unsigned int min, unsigned int max)
{
	int __node_tok = 0;
	int __slab_tok = 0;
	int local_node = numa_mem_id();
	unsigned int refilled;
	struct slab *__safec_nullable slab;

	refilled = __refill_objects_node(s, p, gfp, min, max,
					 __slub_get_node_tok(&__node_tok, s, local_node),
					 /* allow_spin = */ true);
	if (refilled >= min)
		return refilled;

	refilled += __refill_objects_any(s, p + refilled, gfp, min - refilled,
					 max - refilled);
	if (refilled >= min)
		return refilled;

new_slab:

	slab = new_slab(&__slab_tok, s, gfp, SLAB_ALLOC_DEFAULT, local_node);
	if (!slab)
		goto out;

	stat(s, ALLOC_SLAB);

	refilled += alloc_from_new_slab(s, slab, p + refilled, max - refilled,
					/* allow_spin = */ true);

	if (refilled < min)
		goto new_slab;

out:
	return refilled;
}

static bool __kmem_cache_alloc_bulk(struct kmem_cache *s, gfp_t flags,
		size_t size, __slub_slot_arr_t p)
{
	int i;

	if (IS_ENABLED(CONFIG_SLUB_TINY) || kmem_cache_debug(s)) {
		struct slab_alloc_context ac;

		__slub_init_ac(&ac, __slub_ret_ip(), s->object_size,
			       SLAB_ALLOC_DEFAULT, NULL);
		for (i = 0; i < size; i++) {
			void *__slub_single __safec_nullable obj =
				___slab_alloc(s, flags, NUMA_NO_NODE, &ac);

			if (unlikely(!obj))
				goto error;

			__slub_slot_set(&p[i], obj);
			maybe_wipe_obj_freeptr(s, obj);
		}
	} else {
		i = refill_objects(s, p, flags, size, size);
		if (i < size)
			goto error;
		stat_add(s, ALLOC_SLOWPATH, i);
	}

	return true;

error:
	__kmem_cache_free_bulk(s, i, p);
	return false;
}

/**
 * kmem_cache_alloc_bulk - Allocate multiple objects
 * @s:		The cache to allocate from
 * @flags:	GFP_* flags. See kmalloc().
 * @size:	Number of objects to allocate
 * @p:		Array of allocated objects
 *
 * Allocate @size objects from @s and places them into @p.  @size must be larger
 * than 0.
 *
 * Interrupts must be enabled when calling this function.
 *
 * Unlike alloc_pages_bulk(), this function does not check for already allocated
 * objects in @p, and thus the caller does not need to zero it.
 *
 * Return: %true if the allocation succeeded, or %false if it failed.
 */
bool kmem_cache_alloc_bulk_noprof(struct kmem_cache *s, gfp_t flags,
		size_t size, void *_Unchecked __safec_nullable *p)
{
	unsigned int i = 0;
	void *__slub_single __safec_nullable kfence_obj;
	__slub_slot_arr_t arr;
	struct kmem_cache *__safec_nullable pre;
	struct slab_alloc_context ac;

	__slub_init_ac(&ac, 0, s->object_size, SLAB_ALLOC_DEFAULT, NULL);

	if (!size)
		return false;

	arr = __slub_obj_array(p, size);

	pre = slab_pre_alloc_hook(s, flags);
	if (unlikely(!pre))
		return false;
	s = pre;

	__slub_slot_t kfence_slot;

	/*
	 * to make things simpler, only assume at most once kfence allocated
	 * object per bulk allocation and choose its index randomly
	 */
	kfence_obj = kfence_alloc(s, s->object_size, flags);
	__slub_slot_set(&kfence_slot, kfence_obj);

	if (unlikely(kfence_obj)) {
		if (unlikely(size == 1)) {
			__slub_slot_set(&arr[0], kfence_obj);
			goto out;
		}
		size--;
	}

	i = alloc_from_pcs_bulk(s, size, arr);
	if (i < size) {
		/*
		 * If we ran out of memory, don't bother with freeing back to
		 * the percpu sheaves, we have bigger problems.
		 */
		if (unlikely(!__kmem_cache_alloc_bulk(s, flags, size - i,
				arr + i))) {
			if (i > 0)
				__kmem_cache_free_bulk(s, i, arr);
			kfence_obj = __slub_slot_get_nullable(&kfence_slot);
			if (kfence_obj)
				__kfence_free(kfence_obj);
			return false;
		}
	}

	kfence_obj = __slub_slot_get_nullable(&kfence_slot);
	if (unlikely(kfence_obj)) {
		int idx = get_random_u32_below(size + 1);

		if (idx != size)
			__slub_slot_copy_at(arr, size, idx);
		__slub_slot_set(&arr[idx], kfence_obj);

		size++;
	}

out:
	/* memcg and kmem_cache debug support and memory initialization */
	return likely(slab_post_alloc_hook(s, flags, size, arr, &ac));
}
EXPORT_SYMBOL(kmem_cache_alloc_bulk_noprof);

/*
 * Object placement in a slab is made very easy because we always start at
 * offset 0. If we tune the size of the object to the alignment then we can
 * get the required alignment by putting one properly sized object after
 * another.
 *
 * Notice that the allocation order determines the sizes of the per cpu
 * caches. Each processor has always one slab available for allocations.
 * Increasing the allocation order reduces the number of times that slabs
 * must be moved on and off the partial lists and is therefore a factor in
 * locking overhead.
 */

/*
 * Minimum / Maximum order of slab pages. This influences locking overhead
 * and slab fragmentation. A higher order reduces the number of partial slabs
 * and increases the number of allocations possible without having to
 * take the list_lock.
 */
__unsafe static unsigned int slub_min_order;
__unsafe static unsigned int slub_max_order =
	IS_ENABLED(CONFIG_SLUB_TINY) ? 1 : PAGE_ALLOC_COSTLY_ORDER;
__unsafe static unsigned int slub_min_objects;

/*
 * Calculate the order of allocation given an slab object size.
 *
 * The order of allocation has significant impact on performance and other
 * system components. Generally order 0 allocations should be preferred since
 * order 0 does not cause fragmentation in the page allocator. Larger objects
 * be problematic to put into order 0 slabs because there may be too much
 * unused space left. We go to a higher order if more than 1/16th of the slab
 * would be wasted.
 *
 * In order to reach satisfactory performance we must ensure that a minimum
 * number of objects is in one slab. Otherwise we may generate too much
 * activity on the partial lists which requires taking the list_lock. This is
 * less a concern for large slabs though which are rarely used.
 *
 * slab_max_order specifies the order where we begin to stop considering the
 * number of objects in a slab as critical. If we reach slab_max_order then
 * we try to keep the page order as low as possible. So we accept more waste
 * of space in favor of a small page order.
 *
 * Higher order allocations also allow the placement of more objects in a
 * slab and thereby reduce object handling overhead. If the user has
 * requested a higher minimum order then we start with that one instead of
 * the smallest order which will fit the object.
 */
static inline unsigned int calc_slab_order(unsigned int size,
		unsigned int min_order, unsigned int max_order,
		unsigned int fract_leftover)
{
	unsigned int order;

	for (order = min_order; order <= max_order; order++) {

		unsigned int slab_size = (unsigned int)PAGE_SIZE << order;
		unsigned int rem;

		rem = slab_size % size;

		if (rem <= slab_size / fract_leftover)
			break;
	}

	return order;
}

static inline int calculate_order(unsigned int size)
{
	unsigned int order;
	unsigned int min_objects;
	unsigned int max_objects;
	unsigned int min_order;

	min_objects = slub_min_objects;
	if (!min_objects) {
		/*
		 * Some architectures will only update present cpus when
		 * onlining them, so don't trust the number if it's just 1. But
		 * we also don't want to use nr_cpu_ids always, as on some other
		 * architectures, there can be many possible cpus, but never
		 * onlined. Here we compromise between trying to avoid too high
		 * order on systems that appear larger than they are, and too
		 * low order on systems that appear smaller than they are.
		 */
		unsigned int nr_cpus = num_present_cpus();
		if (nr_cpus <= 1)
			nr_cpus = nr_cpu_ids;
		min_objects = 4 * (fls(nr_cpus) + 1);
	}
	/* min_objects can't be 0 because get_order(0) is undefined */
	max_objects = max(order_objects(slub_max_order, size), 1U);
	min_objects = min(min_objects, max_objects);

	min_order = max_t(unsigned int, slub_min_order,
			  get_order(min_objects * size));
	if (order_objects(min_order, size) > MAX_OBJS_PER_PAGE)
		return get_order(size * MAX_OBJS_PER_PAGE) - 1;

	/*
	 * Attempt to find best configuration for a slab. This works by first
	 * attempting to generate a layout with the best possible configuration
	 * and backing off gradually.
	 *
	 * We start with accepting at most 1/16 waste and try to find the
	 * smallest order from min_objects-derived/slab_min_order up to
	 * slab_max_order that will satisfy the constraint. Note that increasing
	 * the order can only result in same or less fractional waste, not more.
	 *
	 * If that fails, we increase the acceptable fraction of waste and try
	 * again. The last iteration with fraction of 1/2 would effectively
	 * accept any waste and give us the order determined by min_objects, as
	 * long as at least single object fits within slab_max_order.
	 */
	for (unsigned int fraction = 16; fraction > 1; fraction /= 2) {
		order = calc_slab_order(size, min_order, slub_max_order,
					fraction);
		if (order <= slub_max_order)
			return order;
	}

	/*
	 * Doh this slab cannot be placed using slab_max_order.
	 */
	order = get_order(size);
	if (order <= MAX_PAGE_ORDER)
		return order;
	return -ENOSYS;
}

static void
init_kmem_cache_node(struct kmem_cache_node *n)
{
	n->nr_partial = 0;
	spin_lock_init(&n->list_lock);
	INIT_LIST_HEAD(&n->partial);
#ifdef CONFIG_SLUB_DEBUG
	atomic_long_set(&n->nr_slabs, 0);
	atomic_long_set(&n->total_objects, 0);
	INIT_LIST_HEAD(&n->full);
#endif
}

#ifdef CONFIG_SLUB_STATS
static inline int alloc_kmem_cache_stats(struct kmem_cache *s)
{
	BUILD_BUG_ON(PERCPU_DYNAMIC_EARLY_SIZE <
			NR_KMALLOC_TYPES * KMALLOC_SHIFT_HIGH *
			sizeof(struct kmem_cache_stats));

	s->cpu_stats = alloc_percpu(struct kmem_cache_stats);

	if (!s->cpu_stats)
		return 0;

	return 1;
}
#endif

static int init_percpu_sheaves(struct kmem_cache *s)
{
	__unsafe
	static struct slab_sheaf bootstrap_sheaf = {};
	int cpu;

	for_each_possible_cpu(cpu) {
		struct slub_percpu_sheaves *pcs;

		pcs = __slub_pcs_per_cpu(s, cpu);

		__slub_pcs_trylock_init(pcs);

		/*
		 * Bootstrap sheaf has zero size so fast-path allocation fails.
		 * It has also size == s->sheaf_capacity, so fast-path free
		 * fails. In the slow paths we recognize the situation by
		 * checking s->sheaf_capacity. This allows fast paths to assume
		 * s->cpu_sheaves and pcs->main always exists and are valid.
		 * It's also safe to share the single static bootstrap_sheaf
		 * with zero-sized objects array as it's never modified.
		 *
		 * Bootstrap_sheaf also has NULL pointer to kmem_cache so we
		 * recognize it and not attempt to free it when destroying the
		 * cache.
		 *
		 * We keep bootstrap_sheaf for kmem_cache and kmem_cache_node,
		 * caches with debug enabled, and all caches with SLUB_TINY.
		 * For kmalloc caches it's used temporarily during the initial
		 * bootstrap.
		 */
		if (!s->sheaf_capacity) {
			pcs->main = &bootstrap_sheaf;
		} else {
			int __sh_tok = 0;
			struct slab_sheaf *__safec_nullable s_main;

			s_main = alloc_empty_sheaf(&__sh_tok, s, GFP_KERNEL,
						   SLAB_ALLOC_DEFAULT);
			if (!s_main)
				return -ENOMEM;
			pcs->main = s_main;
		}
	}

	return 0;
}

static void early_kmem_cache_node_alloc(int node)
{
	int __slab_tok = 0;
	struct kmem_cache *kcn = __slub_kcn_get();
	struct slab *__safec_nullable slab_alloc;
	struct slab *slab;
	void *__slub_single __safec_nullable n_raw;
	void *__slub_single n_obj;
	struct kmem_cache_node *n;
	struct slab_obj_iter iter;

	if (unlikely(!kcn))
		__slub_bug();

	__slub_bug_on(kcn->size < sizeof(struct kmem_cache_node));

	slab_alloc = new_slab(&__slab_tok, kcn, GFP_NOWAIT, SLAB_ALLOC_DEFAULT, node);

	if (unlikely(!slab_alloc))
		__slub_bug();
	slab = slab_alloc;
	if (__slub_slab_nid(slab) != node) {
		pr_err("SLUB: Unable to allocate memory from node %d\n", node);
		pr_err("SLUB: Allocating a useless per node structure in order to be able to continue\n");
	}

	init_slab_obj_iter(kcn, slab, &iter, true);

	n_raw = next_slab_obj(kcn, &iter);
	if (unlikely(!n_raw))
		__slub_bug();
	n_obj = n_raw;
	set_freepointer(kcn, n_obj, NULL);

	__slab_set_inuse(slab, 1);
	build_slab_freelist(kcn, slab, &iter);

#ifdef CONFIG_SLUB_DEBUG
	init_object(kcn, n_obj, SLUB_RED_ACTIVE);
#endif
	n_obj = kasan_slab_alloc(kcn, n_obj, GFP_KERNEL, false);
	n = __slub_obj_to_kcn(n_obj);
	__slub_set_per_node_node(kcn, node, n);
	init_kmem_cache_node(n);
	inc_slabs_node(kcn, node, __slab_objects(slab));

	/*
	 * No locks need to be taken here as it has just been
	 * initialized and there is no concurrent access.
	 */
	__add_partial(n, slab, ADD_TO_HEAD);
}

static void free_kmem_cache_nodes(struct kmem_cache *s)
{
	int node;
	int __node_tok = 0;
	struct kmem_cache_node *n;
	struct kmem_cache *kcn = __slub_kcn_get();

	for_each_node(node) {
		struct node_barn *__safec_nullable barn = get_barn_node(s, node);

		if (!barn)
			continue;

		WARN_ON(barn->nr_full);
		WARN_ON(barn->nr_empty);
		__slub_kfree_barn(barn);
		__slub_set_per_node_barn(s, node, NULL);
	}

	for (node = 0; node < nr_node_ids; node++) {
		n = __slub_get_node_tok(&__node_tok, s, node);
		if (!n)
			continue;
		__slub_clear_per_node_node(s, node);
		if (unlikely(!kcn))
			__slub_bug();
		__slub_kmem_cache_free_node(kcn, n);
	}
}

void __kmem_cache_release(struct kmem_cache *s)
{
	cache_random_seq_destroy(s);
	pcs_destroy(s);
#ifdef CONFIG_SLUB_STATS
	free_percpu(s->cpu_stats);
#endif
	free_kmem_cache_nodes(s);
}

static int init_kmem_cache_nodes(struct kmem_cache *s)
{
	int node;

	for_each_node_mask(node, slab_nodes) {
		struct kmem_cache *kcn;
		struct kmem_cache_node *__slub_single __safec_nullable n;

		if (slab_state == DOWN) {
			early_kmem_cache_node_alloc(node);
			continue;
		}

		kcn = __slub_kcn_get();
		if (!kcn)
			return 0;

		n = __slub_alloc_node_cast(kcn, GFP_KERNEL, node);
		if (!n)
			return 0;

		init_kmem_cache_node(n);
		__slub_set_per_node_node(s, node, n);
	}

	if (slab_state == DOWN || !cache_has_sheaves(s))
		return 1;

	for_each_node_mask(node, slab_barn_nodes) {
		int __barn_tok = 0;
		struct node_barn *__safec_nullable barn;

		barn = __slub_alloc_barn_node(&__barn_tok, node);

		if (!barn)
			return 0;

		barn_init(barn);
		__slub_set_per_node_barn(s, node, barn);
	}

	return 1;
}

static unsigned int calculate_sheaf_capacity(struct kmem_cache *s,
					     struct kmem_cache_args *args)

{
	unsigned int capacity;
	size_t size;


	if (IS_ENABLED(CONFIG_SLUB_TINY) || s->flags & SLAB_DEBUG_FLAGS)
		return 0;

	/*
	 * Bootstrap caches can't have sheaves for now (SLAB_NO_SHEAVES).
	 * SLAB_NOLEAKTRACE caches (e.g., kmemleak's object_cache) must not
	 * have sheaves to avoid recursion when sheaf allocation triggers
	 * kmemleak tracking.
	 */
	if (s->flags & (SLAB_NO_SHEAVES | SLAB_NOLEAKTRACE))
		return 0;

	/*
	 * For now we use roughly similar formula (divided by two as there are
	 * two percpu sheaves) as what was used for percpu partial slabs, which
	 * should result in similar lock contention (barn or list_lock)
	 */
	if (s->size >= PAGE_SIZE)
		capacity = 4;
	else if (s->size >= 1024)
		capacity = 12;
	else if (s->size >= 256)
		capacity = 26;
	else
		capacity = 60;

	/* Increment capacity to make sheaf exactly a kmalloc size bucket */
	size = __sheaf_size_bytes(capacity);
	size = kmalloc_size_roundup(size);
	capacity = (size - __sheaf_size_bytes(0)) / sizeof(void *);

	/*
	 * Respect an explicit request for capacity that's typically motivated by
	 * expected maximum size of kmem_cache_prefill_sheaf() to not end up
	 * using low-performance oversize sheaves
	 */
	return max(capacity, args->sheaf_capacity);
}

/*
 * calculate_sizes() determines the order and the distribution of data within
 * a slab object.
 */
static int calculate_sizes(struct kmem_cache_args *args, struct kmem_cache *s)
{
	slab_flags_t flags = s->flags;
	unsigned int size = s->object_size;
	unsigned int aligned_size;
	unsigned int order;

	/*
	 * Round up object size to the next word boundary. We can only
	 * place the free pointer at word boundaries and this determines
	 * the possible location of the free pointer.
	 */
	size = ALIGN(size, sizeof(void *));

#ifdef CONFIG_SLUB_DEBUG
	/*
	 * Determine if we can poison the object itself. If the user of
	 * the slab may touch the object after free or before allocation
	 * then we should never poison the object itself.
	 */
	if ((flags & SLAB_POISON) && !(flags & SLAB_TYPESAFE_BY_RCU) &&
			!s->ctor)
		s->flags |= __OBJECT_POISON;
	else
		s->flags &= ~__OBJECT_POISON;


	/*
	 * If we are Redzoning and there is no space between the end of the
	 * object and the following fields, add one word so the right Redzone
	 * is non-empty.
	 */
	if ((flags & SLAB_RED_ZONE) && size == s->object_size)
		size += sizeof(void *);
#endif

	/*
	 * With that we have determined the number of bytes in actual use
	 * by the object and redzoning.
	 */
	s->inuse = size;

	if (((flags & SLAB_TYPESAFE_BY_RCU) && !args->use_freeptr_offset) ||
	    (flags & SLAB_POISON) ||
	    (s->ctor && !args->use_freeptr_offset) ||
	    ((flags & SLAB_RED_ZONE) &&
	     (s->object_size < sizeof(void *) || slub_debug_orig_size(s)))) {
		/*
		 * Relocate free pointer after the object if it is not
		 * permitted to overwrite the first word of the object on
		 * kmem_cache_free.
		 *
		 * This is the case if we do RCU, have a constructor, are
		 * poisoning the objects, or are redzoning an object smaller
		 * than sizeof(void *) or are redzoning an object with
		 * slub_debug_orig_size() enabled, in which case the right
		 * redzone may be extended.
		 *
		 * The assumption that s->offset >= s->inuse means free
		 * pointer is outside of the object is used in the
		 * freeptr_outside_object() function. If that is no
		 * longer true, the function needs to be modified.
		 */
		s->offset = size;
		size += sizeof(void *);
	} else if (((flags & SLAB_TYPESAFE_BY_RCU) || s->ctor) &&
			args->use_freeptr_offset) {
		s->offset = args->freeptr_offset;
	} else {
		/*
		 * Store freelist pointer near middle of object to keep
		 * it away from the edges of the object to avoid small
		 * sized over/underflows from neighboring allocations.
		 */
		s->offset = ALIGN_DOWN(s->object_size / 2, sizeof(void *));
	}

#ifdef CONFIG_SLUB_DEBUG
	if (flags & SLAB_STORE_USER) {
		/*
		 * Need to store information about allocs and frees after
		 * the object.
		 */
		size += 2 * sizeof(struct track);

		/* Save the original kmalloc request size */
		if (flags & SLAB_KMALLOC)
			size += sizeof(unsigned long);
	}
#endif

	{
		slab_flags_t kasan_flags = s->flags;

		kasan_cache_create(s, &size, &kasan_flags);
		s->flags = kasan_flags;
	}
#ifdef CONFIG_SLUB_DEBUG
	if (flags & SLAB_RED_ZONE) {
		/*
		 * Add some empty padding so that we can catch
		 * overwrites from earlier objects rather than let
		 * tracking information or the free pointer be
		 * corrupted if a user writes before the start
		 * of the object.
		 */
		size += sizeof(void *);

		s->red_left_pad = sizeof(void *);
		s->red_left_pad = ALIGN(s->red_left_pad, s->align);
		size += s->red_left_pad;
	}
#endif

	/*
	 * SLUB stores one object immediately after another beginning from
	 * offset 0. In order to align the objects we have to simply size
	 * each object to conform to the alignment.
	 */
	aligned_size = ALIGN(size, s->align);
#if defined(CONFIG_SLAB_OBJ_EXT) && defined(CONFIG_64BIT)
	if (slab_args_unmergeable(args, s->flags) &&
			(aligned_size - size >= cache_obj_ext_size(s)))
		s->flags |= SLAB_OBJ_EXT_IN_OBJ;
#endif
	size = aligned_size;

	s->size = size;
	s->reciprocal_size = reciprocal_value(size);
	order = calculate_order(size);

	if ((int)order < 0)
		return 0;

	s->allocflags = __GFP_COMP;

	if (s->flags & SLAB_CACHE_DMA)
		s->allocflags |= GFP_DMA;

	if (s->flags & SLAB_CACHE_DMA32)
		s->allocflags |= GFP_DMA32;

	if (s->flags & SLAB_RECLAIM_ACCOUNT)
		s->allocflags |= __GFP_RECLAIMABLE;

	/*
	 * For kmalloc caches we enable sheaves later by
	 * bootstrap_kmalloc_sheaves() to avoid recursion.
	 */
	if (!is_kmalloc_cache(s))
		s->sheaf_capacity = calculate_sheaf_capacity(s, args);

	/*
	 * Determine the number of objects per slab
	 */
	s->oo = oo_make(order, size);
	s->min = oo_make(get_order(size), size);

	return !!oo_objects(s->oo);
}

static void list_slab_objects(struct kmem_cache *s, struct slab *slab)
{
#ifdef CONFIG_SLUB_DEBUG
	void *addr = slab_address(slab);
	void *p;

	if (!slab_add_kunit_errors())
		slab_bug(s, "Objects remaining on __kmem_cache_shutdown()");

	spin_lock(&object_map_lock);
	__fill_map(object_map, s, slab);

	for_each_object(p, s, addr, slab->objects) {

		if (!test_bit(__obj_to_index(s, addr, p), object_map)) {
			if (slab_add_kunit_errors())
				continue;
			pr_err("Object 0x%p @offset=%tu\n", p, p - addr);
			print_tracking(s, p);
		}
	}
	spin_unlock(&object_map_lock);

	__slab_err(slab);
#endif
}

/*
 * Attempt to free all partial slabs on a node.
 * This is called from __kmem_cache_shutdown(). We must take list_lock
 * because sysfs file might still access partial list after the shutdowning.
 */
static void free_partial(struct kmem_cache *s, struct kmem_cache_node *n)
{
	LIST_HEAD(discard);
	struct slab *slab, *h;

	__slub_bug_on(irqs_disabled());
	spin_lock_irq(&n->list_lock);
	__slub_for_each_slab_safe(slab, h, &n->partial) {
		if (!__slab_inuse(slab)) {
			remove_partial(n, slab);
			list_add(__slab_list(slab), &discard);
		} else {
			list_slab_objects(s, slab);
		}
	}
	spin_unlock_irq(&n->list_lock);

	__slub_for_each_slab_safe(slab, h, &discard)
		discard_slab(s, slab);
}

bool __kmem_cache_empty(struct kmem_cache *s)
{
	int node;
	struct kmem_cache_node *n;

	for_each_kmem_cache_node(s, node, n)
		if (n->nr_partial || node_nr_slabs(n))
			return false;
	return true;
}

/*
 * Release all resources used by a slab cache.
 */
int __kmem_cache_shutdown(struct kmem_cache *s)
{
	int node;
	int __node_tok = 0;
	struct kmem_cache_node *n;

	flush_all_cpus_locked(s);

	/* we might have rcu sheaves in flight */
	if (cache_has_sheaves(s))
		rcu_barrier();

	for_each_node(node) {
		struct node_barn *barn = get_barn_node(s, node);

		if (barn)
			barn_shrink(s, barn);
	}

	/* Attempt to free all objects */
	for (node = 0; node < nr_node_ids; node++) {
		n = __slub_get_node_tok(&__node_tok, s, node);
		if (!n)
			continue;
		free_partial(s, n);
		if (n->nr_partial || node_nr_slabs(n))
			return 1;
	}
	return 0;
}

#ifdef CONFIG_PRINTK
void __kmem_obj_info(struct kmem_obj_info *kpp, void *object, struct slab *slab)
{
	void *__slub_single base;
	int __maybe_unused i;
	unsigned int objnr;
	void *__slub_single objp;
	void *__slub_single objp0;
	struct kmem_cache *s = __slab_cache(slab);
	struct track __maybe_unused *trackp;
	bool bad_objp;

	kpp->kp_ptr = object;
	kpp->kp_slab = slab;
	kpp->kp_slab_cache = s;
	base = slab_address(slab);
	objp0 = kasan_reset_tag(object);
#ifdef CONFIG_SLUB_DEBUG
	objp = restore_red_left(s, objp0);
#else
	objp = objp0;
#endif
	objnr = __slub_obj_to_index(s, slab, objp);
	kpp->kp_data_offset = __slub_ptr_diff(objp0, objp);
	objp = __slub_void_add(base, s->size * objnr);
	kpp->kp_objp = objp;
#ifdef __SAFE_C__
	__unsafe {
		bad_objp = objp < base ||
			   objp >= __slub_void_add(base, __slab_objects(slab) * s->size) ||
			   ((unsigned long)objp - (unsigned long)base) % s->size;
	}
#else
	bad_objp = objp < base || objp >= base + __slab_objects(slab) * s->size ||
		   (objp - base) % s->size;
#endif
	if (WARN_ON_ONCE(bad_objp) ||
	    !(s->flags & SLAB_STORE_USER))
		return;
#ifdef CONFIG_SLUB_DEBUG
	objp = fixup_red_left(s, objp);
	trackp = get_track(s, objp, TRACK_ALLOC);
	kpp->kp_ret = (void *)trackp->addr;
#ifdef CONFIG_STACKDEPOT
	{
		depot_stack_handle_t handle;
		unsigned long *entries;
		unsigned int nr_entries;

		handle = READ_ONCE(trackp->handle);
		if (handle) {
			nr_entries = stack_depot_fetch(handle, &entries);
			for (i = 0; i < KS_ADDRS_COUNT && i < nr_entries; i++)
				kpp->kp_stack[i] = (void *)entries[i];
		}

		trackp = get_track(s, objp, TRACK_FREE);
		handle = READ_ONCE(trackp->handle);
		if (handle) {
			nr_entries = stack_depot_fetch(handle, &entries);
			for (i = 0; i < KS_ADDRS_COUNT && i < nr_entries; i++)
				kpp->kp_free_stack[i] = (void *)entries[i];
		}
	}
#endif
#endif
}
#endif

/********************************************************************
 *		Kmalloc subsystem
 *******************************************************************/

static int __init setup_slub_min_order(const char *str, const struct kernel_param *kp)
{
	int ret;

	ret = kstrtouint(str, 0, &slub_min_order);
	if (ret)
		return ret;

	if (slub_min_order > slub_max_order)
		slub_max_order = slub_min_order;

	return 0;
}

static const struct kernel_param_ops param_ops_slab_min_order __initconst = {
	.set = setup_slub_min_order,
};
__core_param_cb(slab_min_order, &param_ops_slab_min_order, &slub_min_order, 0);
__core_param_cb(slub_min_order, &param_ops_slab_min_order, &slub_min_order, 0);

static int __init setup_slub_max_order(const char *str, const struct kernel_param *kp)
{
	int ret;

	ret = kstrtouint(str, 0, &slub_max_order);
	if (ret)
		return ret;

	slub_max_order = min_t(unsigned int, slub_max_order, MAX_PAGE_ORDER);

	if (slub_min_order > slub_max_order)
		slub_min_order = slub_max_order;

	return 0;
}

static const struct kernel_param_ops param_ops_slab_max_order __initconst = {
	.set = setup_slub_max_order,
};
__core_param_cb(slab_max_order, &param_ops_slab_max_order, &slub_max_order, 0);
__core_param_cb(slub_max_order, &param_ops_slab_max_order, &slub_max_order, 0);

core_param(slab_min_objects, slub_min_objects, uint, 0);
core_param(slub_min_objects, slub_min_objects, uint, 0);

#ifdef CONFIG_NUMA
static int __init setup_slab_strict_numa(const char *str, const struct kernel_param *kp)
{
	if (nr_node_ids > 1) {
		static_branch_enable(&strict_numa);
		pr_info("SLUB: Strict NUMA enabled.\n");
	} else {
		pr_warn("slab_strict_numa parameter set on non NUMA system.\n");
	}

	return 0;
}

static const struct kernel_param_ops param_ops_slab_strict_numa __initconst = {
	.flags = KERNEL_PARAM_OPS_FL_NOARG,
	.set = setup_slab_strict_numa,
};
__core_param_cb(slab_strict_numa, &param_ops_slab_strict_numa, NULL, 0);
#endif


#ifdef CONFIG_HARDENED_USERCOPY
/*
 * Rejects incorrectly sized objects and objects that are to be copied
 * to/from userspace but do not fall entirely within the containing slab
 * cache's usercopy region.
 *
 * Returns NULL if check passes, otherwise const char * to name of cache
 * to indicate an error.
 */
void __check_heap_object(const void *ptr, unsigned long n,
			 const struct slab *slab, bool to_user)
{
	struct kmem_cache *s;
	unsigned int offset;
	bool is_kfence = is_kfence_address(ptr);

	ptr = kasan_reset_tag(ptr);

	/* Find object and usable object size. */
	s = __slab_cache(slab);

	/* Reject impossible pointers. */
	if (ptr < slab_address(slab))
		usercopy_abort("SLUB object not in SLUB page?!", NULL,
			       to_user, 0, n);

	/* Find offset within object. */
	if (is_kfence)
		offset = ptr - kfence_object_start(ptr);
	else
		offset = (ptr - slab_address(slab)) % s->size;

	/* Adjust for redzone and reject if within the redzone. */
	if (!is_kfence && kmem_cache_debug_flags(s, SLAB_RED_ZONE)) {
		if (offset < s->red_left_pad)
			usercopy_abort("SLUB object in left red zone",
				       s->name, to_user, offset, n);
		offset -= s->red_left_pad;
	}

	/* Allow address range falling entirely within usercopy region. */
	if (offset >= s->useroffset &&
	    offset - s->useroffset <= s->usersize &&
	    n <= s->useroffset - offset + s->usersize)
		return;

	usercopy_abort("SLUB object", s->name, to_user, offset, n);
}
#endif /* CONFIG_HARDENED_USERCOPY */

#define SHRINK_PROMOTE_MAX 32

/*
 * kmem_cache_shrink discards empty slabs and promotes the slabs filled
 * up most to the head of the partial lists. New allocations will then
 * fill those up and thus they can be removed from the partial lists.
 *
 * The slabs with the least items are placed last. This results in them
 * being allocated from last increasing the chance that the last objects
 * are freed in them.
 */
static int __kmem_cache_do_shrink(struct kmem_cache *s)
{
	int node;
	int __node_tok = 0;
	int i;
	struct kmem_cache_node *n;
	struct slab *slab;
	struct slab *t;
	struct list_head discard;
	struct list_head promote[SHRINK_PROMOTE_MAX];
	unsigned long flags;
	int ret = 0;

	for_each_node(node) {
		struct node_barn *barn = get_barn_node(s, node);

		if (barn)
			barn_shrink(s, barn);
	}

	for (node = 0; node < nr_node_ids; node++) {
		n = __slub_get_node_tok(&__node_tok, s, node);
		if (!n)
			continue;
		INIT_LIST_HEAD(&discard);
		for (i = 0; i < SHRINK_PROMOTE_MAX; i++)
			INIT_LIST_HEAD(promote + i);

		spin_lock_irqsave(&n->list_lock, flags);

		/*
		 * Build lists of slabs to discard or promote.
		 *
		 * Note that concurrent frees may occur while we hold the
		 * list_lock. slab->inuse here is the upper limit.
		 */
		__slub_for_each_slab_safe(slab, t, &n->partial) {
			unsigned int objs = __slab_objects(slab);
			int free = objs - __slab_inuse(slab);

			/* Do not reread slab->inuse */
			barrier();

			/* We do not keep full slabs on the list */
			__slub_bug_on(free <= 0);

			if (free == objs) {
				list_move(__slab_list(slab), &discard);
				clear_node_partial_state(n, slab);
				dec_slabs_node(s, node, objs);
			} else if (free <= SHRINK_PROMOTE_MAX)
				list_move(__slab_list(slab), promote + free - 1);
		}

		/*
		 * Promote the slabs filled up most to the head of the
		 * partial list.
		 */
		for (i = SHRINK_PROMOTE_MAX - 1; i >= 0; i--)
			list_splice(promote + i, &n->partial);

		spin_unlock_irqrestore(&n->list_lock, flags);

		/* Release empty slabs */
		__slub_for_each_slab_safe(slab, t, &discard)
			free_slab(s, slab);

		if (node_nr_slabs(n))
			ret = 1;
	}

	return ret;
}

int __kmem_cache_shrink(struct kmem_cache *s)
{
	flush_all(s);
	return __kmem_cache_do_shrink(s);
}

static int slab_mem_going_offline_callback(void)
{
	struct kmem_cache *s;

	mutex_lock(&slab_mutex);
	__slub_for_each_cache(s) {
		flush_all_cpus_locked(s);
		__kmem_cache_do_shrink(s);
	}
	mutex_unlock(&slab_mutex);

	return 0;
}

static int slab_mem_going_online_callback(int nid)
{
	struct kmem_cache_node *__slub_single __safec_nullable n;
	struct kmem_cache *s;
	int ret = 0;

	/*
	 * We are bringing a node online. No memory is available yet. We must
	 * allocate a kmem_cache_node structure in order to bring the node
	 * online.
	 */
	mutex_lock(&slab_mutex);
	__slub_for_each_cache(s) {
		int __barn_tok = 0;
		struct node_barn *barn = NULL;

		/*
		 * The structure may already exist if the node was previously
		 * onlined and offlined.
		 */
		if (get_node(s, nid))
			continue;

		if (cache_has_sheaves(s) && !get_barn_node(s, nid)) {

			barn = __slub_alloc_barn_node(&__barn_tok, nid);

			if (!barn) {
				ret = -ENOMEM;
				goto out;
			}
		}

		/*
		 * XXX: kmem_cache_alloc_node will fallback to other nodes
		 *      since memory is not yet available from the node that
		 *      is brought up.
		 */
		struct kmem_cache *kcn = __slub_kcn_get();

		if (unlikely(!kcn)) {
			__slub_kfree_barn(barn);
			ret = -ENOMEM;
			goto out;
		}
		n = __slub_alloc_kcn_cast(kcn, GFP_KERNEL);
		if (!n) {
			__slub_kfree_barn(barn);
			ret = -ENOMEM;
			goto out;
		}

		init_kmem_cache_node(n);
		__slub_set_per_node_node(s, nid, n);

		if (barn) {
			barn_init(barn);
			__slub_set_per_node_barn(s, nid, barn);
		}
	}
	/*
	 * Any cache created after this point will also have kmem_cache_node
	 * and barn initialized for the new node.
	 */
	node_set(nid, slab_nodes);
	node_set(nid, slab_barn_nodes);
out:
	mutex_unlock(&slab_mutex);
	return ret;
}

static int slab_memory_callback(struct notifier_block *self,
				unsigned long action, void *arg)
{
	struct node_notify *__slub_single nn = __slub_nn_from_arg(arg);
	int nid = nn->nid;
	int ret = 0;

	switch (action) {
	case NODE_ADDING_FIRST_MEMORY:
		ret = slab_mem_going_online_callback(nid);
		break;
	case NODE_REMOVING_LAST_MEMORY:
		ret = slab_mem_going_offline_callback();
		break;
	}
	if (ret)
		ret = notifier_from_errno(ret);
	else
		ret = NOTIFY_OK;
	return ret;
}

/********************************************************************
 *			Basic setup of slabs
 *******************************************************************/

/*
 * Used for early kmem_cache structures that were allocated using
 * the page allocator. Allocate them properly then fix up the pointers
 * that may be pointing to the wrong kmem_cache structure.
 */

static struct kmem_cache * __init bootstrap(struct kmem_cache *static_cache)
{
	struct kmem_cache *kc;
	int node;
	struct kmem_cache *__slub_single __safec_nullable s_alloc;
	struct kmem_cache *__slub_single s;
	struct kmem_cache_node *n;

	kc = __slub_kmem_cache_get();

	if (unlikely(!kc))
		__slub_bug();
	s_alloc = __slub_zalloc_cache_cast(kc, GFP_NOWAIT);
	if (unlikely(!s_alloc))
		__slub_bug();
	s = s_alloc;

	__slub_copy_kmem_cache(s, static_cache, kc->object_size);

	for_each_kmem_cache_node(s, node, n) {
		struct slab *p;

		__slub_for_each_slab(p, &n->partial)
			__slab_set_cache(p, s);

#ifdef CONFIG_SLUB_DEBUG
		__slub_for_each_slab(p, &n->full)
			__slab_set_cache(p, s);
#endif
	}
	__slub_add_cache(s);
	return s;
}

/*
 * Finish the sheaves initialization done normally by init_percpu_sheaves() and
 * init_kmem_cache_nodes(). For normal kmalloc caches we have to bootstrap it
 * since sheaves and barns are allocated by kmalloc.
 */
static void __init bootstrap_cache_sheaves(struct kmem_cache *s)
{
	struct kmem_cache_args empty_args = {};
	unsigned int capacity;
	bool failed = false;
	int node, cpu;

	VM_WARN_ON_ONCE(cache_has_sheaves(s));

	capacity = calculate_sheaf_capacity(s, &empty_args);

	/* capacity can be 0 due to debugging or SLUB_TINY */
	if (!capacity)
		return;

	for_each_node_mask(node, slab_barn_nodes) {
		int __barn_tok = 0;
		struct node_barn *__safec_nullable barn;

		barn = __slub_alloc_barn_node(&__barn_tok, node);

		if (!barn) {
			failed = true;
			goto out;
		}

		barn_init(barn);
		__slub_set_per_node_barn(s, node, barn);
	}

	for_each_possible_cpu(cpu) {
		int __sh_tok = 0;
		struct slub_percpu_sheaves *pcs;
		struct slab_sheaf *__safec_nullable s_main;

		pcs = __slub_pcs_per_cpu(s, cpu);

		s_main = __alloc_empty_sheaf(&__sh_tok, s, GFP_KERNEL,
					     SLAB_ALLOC_DEFAULT, capacity);

		if (!s_main) {
			failed = true;
			break;
		}
		pcs->main = s_main;
	}

out:
	/*
	 * It's still early in boot so treat this like same as a failure to
	 * create the kmalloc cache in the first place
	 */
	if (failed)
		panic("Out of memory when creating kmem_cache %s\n", s->name);

	s->sheaf_capacity = capacity;
}

static void __init bootstrap_kmalloc_sheaves(void)
{
	enum kmalloc_cache_type type;

	for (type = KMALLOC_NORMAL; type < NR_KMALLOC_TYPES; type++) {
		for (int idx = 0; idx < KMALLOC_SHIFT_HIGH + 1; idx++) {
			struct kmem_cache *__safec_nullable s;

			s = __slub_kmalloc_cache_get(type, idx);

			/* Do not bootstrap twice when caches are aliased */
			if (s && !cache_has_sheaves(s))
				bootstrap_cache_sheaves(s);
		}
	}
}

void __init kmem_cache_init(void)
{
	__unsafe
	static __initdata struct kmem_cache boot_kmem_cache,
		boot_kmem_cache_node;
	struct kmem_cache *boot_kc = &boot_kmem_cache;
	struct kmem_cache *boot_kcn = &boot_kmem_cache_node;
	int node;

	slab_obj_ext_has_codetag_init();

	if (debug_guardpage_minorder())
		slub_max_order = 0;

	/* Inform pointer hashing choice about slub debugging state. */
	hash_pointers_finalize(__slub_debug_enabled());

	slub_globals.kmem_cache_node = boot_kcn;
	__slub_kmem_cache_set(boot_kc);

	/*
	 * Initialize the nodemask for which we will allocate per node
	 * structures. Here we don't need taking slab_mutex yet.
	 */
	for_each_node_state(node, N_MEMORY)
		node_set(node, slab_nodes);

	for_each_online_node(node)
		node_set(node, slab_barn_nodes);

	create_boot_cache(boot_kcn, "kmem_cache_node",
			sizeof(struct kmem_cache_node),
			SLAB_HWCACHE_ALIGN | SLAB_NO_SHEAVES | SLAB_NO_OBJ_EXT,
			0, 0);

	hotplug_node_notifier(slab_memory_callback, SLAB_CALLBACK_PRI);

	/* Able to allocate the per node structures */
	slab_state = PARTIAL;

	create_boot_cache(boot_kc, "kmem_cache",
			offsetof(struct kmem_cache, per_node) +
				nr_node_ids * sizeof(struct kmem_cache_per_node_ptrs),
			SLAB_HWCACHE_ALIGN | SLAB_NO_SHEAVES | SLAB_NO_OBJ_EXT,
			0, 0);

	__slub_kmem_cache_set(bootstrap(boot_kc));
	slub_globals.kmem_cache_node = bootstrap(boot_kcn);

	/* Now we can use the kmem_cache to allocate kmalloc slabs */
	setup_kmalloc_cache_index_table();
	create_kmalloc_caches();

	bootstrap_kmalloc_sheaves();

	/* Setup random freelists for each cache */
	init_freelist_randomization();

	cpuhp_setup_state_nocalls(CPUHP_SLUB_DEAD, "slub:dead", slub_cpu_setup,
				  slub_cpu_dead);

	pr_info("SLUB: HWalign=%d, Order=%u-%u, MinObjects=%u, CPUs=%u, Nodes=%u\n",
		cache_line_size(),
		slub_min_order, slub_max_order, slub_min_objects,
		nr_cpu_ids, nr_node_ids);
}

void __init kmem_cache_init_late(void)
{
	__slub_flushwq_set(alloc_workqueue("slub_flushwq",
					   WQ_MEM_RECLAIM | WQ_PERCPU, 0));
	WARN_ON(!__slub_flushwq_get());
#ifdef CONFIG_SLAB_FREELIST_RANDOM
	prandom_init_once(&slab_rnd_state);
#endif
}

int do_kmem_cache_create(struct kmem_cache *s, const char *name,
			 unsigned int size, struct kmem_cache_args *args,
			 slab_flags_t flags)
{
	int err = -EINVAL;

	__slub_set_cache_name(s, name);
	s->size = s->object_size = size;

	s->flags = kmem_cache_flags(flags, s->name);
#ifdef CONFIG_SLAB_FREELIST_HARDENED
	s->random = get_random_long();
#endif
	s->align = args->align;
	s->ctor = args->ctor;
#ifdef CONFIG_HARDENED_USERCOPY
	s->useroffset = args->useroffset;
	s->usersize = args->usersize;
#endif

	if (!calculate_sizes(args, s))
		goto out;
	if (disable_higher_order_debug) {
		/*
		 * Disable debugging flags that store metadata if the min slab
		 * order increased.
		 */
		if (get_order(s->size) > get_order(s->object_size)) {
			s->flags &= ~DEBUG_METADATA_FLAGS;
			s->offset = 0;
			if (!calculate_sizes(args, s))
				goto out;
		}
	}

#ifdef system_has_freelist_aba
	if (system_has_freelist_aba() && !(s->flags & SLAB_NO_CMPXCHG)) {
		/* Enable fast mode */
		s->flags |= __CMPXCHG_DOUBLE;
	}
#endif

	/*
	 * The larger the object size is, the more slabs we want on the partial
	 * list to avoid pounding the page allocator excessively.
	 */
	s->min_partial = min_t(unsigned long, MAX_PARTIAL, ilog2(s->size) / 2);
	s->min_partial = max_t(unsigned long, MIN_PARTIAL, s->min_partial);

	{
		int __pcs_tok = 0;
		struct slub_percpu_sheaves __percpu *__safec_nullable sheaves;

		sheaves = __slub_alloc_cpu_sheaves(&__pcs_tok);
		if (!sheaves) {
			err = -ENOMEM;
			goto out;
		}
		__slub_set_cpu_sheaves(s, sheaves);
	}

#ifdef CONFIG_NUMA
	s->remote_node_defrag_ratio = 1000;
#endif

	/* Initialize the pre-computed randomized freelist if slab is up */
	if (slab_state >= UP) {
		if (init_cache_random_seq(s))
			goto out;
	}

	if (!init_kmem_cache_nodes(s))
		goto out;

#ifdef CONFIG_SLUB_STATS
	if (!alloc_kmem_cache_stats(s))
		goto out;
#endif

	err = init_percpu_sheaves(s);
	if (err)
		goto out;

	err = 0;

	/* Mutex is not taken during early boot */
	if (slab_state <= UP)
		goto out;

	/*
	 * Failing to create sysfs files is not critical to SLUB functionality.
	 * If it fails, proceed with cache creation without these files.
	 */
	if (sysfs_slab_add(s))
		pr_err("SLUB: Unable to add cache %s to sysfs\n", s->name);

	if (s->flags & SLAB_STORE_USER)
		debugfs_slab_add(s);

out:
	if (err)
		__kmem_cache_release(s);
	return err;
}

#ifdef SLAB_SUPPORTS_SYSFS
static int count_inuse(struct slab *slab)
{
	return slab->inuse;
}

static int count_total(struct slab *slab)
{
	return slab->objects;
}
#endif

#ifdef CONFIG_SLUB_DEBUG
static void validate_slab(struct kmem_cache *s, struct slab *slab,
			  unsigned long *obj_map)
{
	void *p;
	void *addr = slab_address(slab);

	if (!validate_slab_ptr(slab)) {
		slab_err(s, slab, "Not a valid slab page");
		return;
	}

	if (!check_slab(s, slab) || !on_freelist(s, slab, NULL))
		return;

	/* Now we know that a valid freelist exists */
	__fill_map(obj_map, s, slab);
	for_each_object(p, s, addr, slab->objects) {
		u8 val = test_bit(__obj_to_index(s, addr, p), obj_map) ?
			 SLUB_RED_INACTIVE : SLUB_RED_ACTIVE;

		if (!check_object(s, slab, p, val))
			break;
	}
}

static int validate_slab_node(struct kmem_cache *s,
		struct kmem_cache_node *n, unsigned long *obj_map)
{
	unsigned long count = 0;
	struct slab *slab;
	unsigned long flags;

	spin_lock_irqsave(&n->list_lock, flags);

	list_for_each_entry(slab, &n->partial, slab_list) {
		validate_slab(s, slab, obj_map);
		count++;
	}
	if (count != n->nr_partial) {
		pr_err("SLUB %s: %ld partial slabs counted but counter=%ld\n",
		       s->name, count, n->nr_partial);
		slab_add_kunit_errors();
	}

	if (!(s->flags & SLAB_STORE_USER))
		goto out;

	list_for_each_entry(slab, &n->full, slab_list) {
		validate_slab(s, slab, obj_map);
		count++;
	}
	if (count != node_nr_slabs(n)) {
		pr_err("SLUB: %s %ld slabs counted but counter=%ld\n",
		       s->name, count, node_nr_slabs(n));
		slab_add_kunit_errors();
	}

out:
	spin_unlock_irqrestore(&n->list_lock, flags);
	return count;
}

long validate_slab_cache(struct kmem_cache *s)
{
	int node;
	unsigned long count = 0;
	struct kmem_cache_node *n;
	unsigned long *obj_map;

	obj_map = bitmap_alloc(oo_objects(s->oo), GFP_KERNEL);
	if (!obj_map)
		return -ENOMEM;

	flush_all(s);
	for_each_kmem_cache_node(s, node, n)
		count += validate_slab_node(s, n, obj_map);

	bitmap_free(obj_map);

	return count;
}
EXPORT_SYMBOL(validate_slab_cache);

#ifdef CONFIG_DEBUG_FS
/*
 * Generate lists of code addresses where slabcache objects are allocated
 * and freed.
 */

struct location {
	depot_stack_handle_t handle;
	unsigned long count;
	unsigned long addr;
	unsigned long waste;
	long long sum_time;
	long min_time;
	long max_time;
	long min_pid;
	long max_pid;
	DECLARE_BITMAP(cpus, NR_CPUS);
	nodemask_t nodes;
};

struct loc_track {
	unsigned long max;
	unsigned long count;
	struct location *loc;
	loff_t idx;
};

static struct dentry *slab_debugfs_root;

static void free_loc_track(struct loc_track *t)
{
	if (t->max)
		free_pages((unsigned long)t->loc,
			get_order(sizeof(struct location) * t->max));
}

static int alloc_loc_track(struct loc_track *t, unsigned long max, gfp_t flags)
{
	struct location *l;
	int order;

	order = get_order(sizeof(struct location) * max);

	l = (void *)__get_free_pages(flags, order);
	if (!l)
		return 0;

	if (t->count) {
		memcpy(l, t->loc, sizeof(struct location) * t->count);
		free_loc_track(t);
	}
	t->max = max;
	t->loc = l;
	return 1;
}

static int add_location(struct loc_track *t, struct kmem_cache *s,
				const struct track *track,
				unsigned int orig_size)
{
	long start, end, pos;
	struct location *l;
	unsigned long caddr, chandle, cwaste;
	unsigned long age = jiffies - track->when;
	depot_stack_handle_t handle = 0;
	unsigned int waste = s->object_size - orig_size;

#ifdef CONFIG_STACKDEPOT
	handle = READ_ONCE(track->handle);
#endif
	start = -1;
	end = t->count;

	for ( ; ; ) {
		pos = start + (end - start + 1) / 2;

		/*
		 * There is nothing at "end". If we end up there
		 * we need to add something to before end.
		 */
		if (pos == end)
			break;

		l = &t->loc[pos];
		caddr = l->addr;
		chandle = l->handle;
		cwaste = l->waste;
		if ((track->addr == caddr) && (handle == chandle) &&
			(waste == cwaste)) {

			l->count++;
			if (track->when) {
				l->sum_time += age;
				if (age < l->min_time)
					l->min_time = age;
				if (age > l->max_time)
					l->max_time = age;

				if (track->pid < l->min_pid)
					l->min_pid = track->pid;
				if (track->pid > l->max_pid)
					l->max_pid = track->pid;

				cpumask_set_cpu(track->cpu,
						to_cpumask(l->cpus));
			}
			node_set(page_to_nid(virt_to_page(track)), l->nodes);
			return 1;
		}

		if (track->addr < caddr)
			end = pos;
		else if (track->addr == caddr && handle < chandle)
			end = pos;
		else if (track->addr == caddr && handle == chandle &&
				waste < cwaste)
			end = pos;
		else
			start = pos;
	}

	/*
	 * Not found. Insert new tracking element.
	 */
	if (t->count >= t->max && !alloc_loc_track(t, 2 * t->max, GFP_ATOMIC))
		return 0;

	l = t->loc + pos;
	if (pos < t->count)
		memmove(l + 1, l,
			(t->count - pos) * sizeof(struct location));
	t->count++;
	l->count = 1;
	l->addr = track->addr;
	l->sum_time = age;
	l->min_time = age;
	l->max_time = age;
	l->min_pid = track->pid;
	l->max_pid = track->pid;
	l->handle = handle;
	l->waste = waste;
	cpumask_clear(to_cpumask(l->cpus));
	cpumask_set_cpu(track->cpu, to_cpumask(l->cpus));
	nodes_clear(l->nodes);
	node_set(page_to_nid(virt_to_page(track)), l->nodes);
	return 1;
}

static void process_slab(struct loc_track *t, struct kmem_cache *s,
		struct slab *slab, enum track_item alloc,
		unsigned long *obj_map)
{
	void *addr = slab_address(slab);
	bool is_alloc = (alloc == TRACK_ALLOC);
	void *p;

	__fill_map(obj_map, s, slab);

	for_each_object(p, s, addr, slab->objects)
		if (!test_bit(__obj_to_index(s, addr, p), obj_map))
			add_location(t, s, get_track(s, p, alloc),
				     is_alloc ? get_orig_size(s, p) :
						s->object_size);
}
#endif  /* CONFIG_DEBUG_FS   */
#endif	/* CONFIG_SLUB_DEBUG */

#ifdef SLAB_SUPPORTS_SYSFS
enum slab_stat_type {
	SL_ALL,			/* All slabs */
	SL_PARTIAL,		/* Only partially allocated slabs */
	SL_OBJECTS,		/* Determine allocated objects not slabs */
	SL_TOTAL		/* Determine object capacity not slabs */
};

#define SO_ALL		(1 << SL_ALL)
#define SO_PARTIAL	(1 << SL_PARTIAL)
#define SO_OBJECTS	(1 << SL_OBJECTS)
#define SO_TOTAL	(1 << SL_TOTAL)

static ssize_t show_slab_objects(struct kmem_cache *s,
				 char *buf, unsigned long flags)
{
	unsigned long total = 0;
	int node;
	int x;
	unsigned long *nodes;
	int len = 0;

	nodes = kzalloc_objs(unsigned long, nr_node_ids);
	if (!nodes)
		return -ENOMEM;

	/*
	 * It is impossible to take "mem_hotplug_lock" here with "kernfs_mutex"
	 * already held which will conflict with an existing lock order:
	 *
	 * mem_hotplug_lock->slab_mutex->kernfs_mutex
	 *
	 * We don't really need mem_hotplug_lock (to hold off
	 * slab_mem_going_offline_callback) here because slab's memory hot
	 * unplug code doesn't destroy the kmem_cache->node[] data.
	 */

#ifdef CONFIG_SLUB_DEBUG
	if (flags & SO_ALL) {
		struct kmem_cache_node *n;

		for_each_kmem_cache_node(s, node, n) {

			if (flags & SO_TOTAL)
				x = node_nr_objs(n);
			else if (flags & SO_OBJECTS)
				x = node_nr_objs(n) - count_partial(n, count_free);
			else
				x = node_nr_slabs(n);
			total += x;
			nodes[node] += x;
		}

	} else
#endif
	if (flags & SO_PARTIAL) {
		struct kmem_cache_node *n;

		for_each_kmem_cache_node(s, node, n) {
			if (flags & SO_TOTAL)
				x = count_partial(n, count_total);
			else if (flags & SO_OBJECTS)
				x = count_partial(n, count_inuse);
			else
				x = n->nr_partial;
			total += x;
			nodes[node] += x;
		}
	}

	len += sysfs_emit_at(buf, len, "%lu", total);
#ifdef CONFIG_NUMA
	for (node = 0; node < nr_node_ids; node++) {
		if (nodes[node])
			len += sysfs_emit_at(buf, len, " N%d=%lu",
					     node, nodes[node]);
	}
#endif
	len += sysfs_emit_at(buf, len, "\n");
	kfree(nodes);

	return len;
}

#define to_slab_attr(n) container_of_const(n, struct slab_attribute, attr)
#define to_slab(n) container_of(n, struct kmem_cache, kobj)

struct slab_attribute {
	struct attribute attr;
	ssize_t (*show)(struct kmem_cache *s, char *buf);
	ssize_t (*store)(struct kmem_cache *s, const char *x, size_t count);
};

#define SLAB_ATTR_RO(_name) \
	static const struct slab_attribute _name##_attr = __ATTR_RO_MODE(_name, 0400)

#define SLAB_ATTR(_name) \
	static const struct slab_attribute _name##_attr = __ATTR_RW_MODE(_name, 0600)

static ssize_t slab_size_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%u\n", s->size);
}
SLAB_ATTR_RO(slab_size);

static ssize_t align_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%u\n", s->align);
}
SLAB_ATTR_RO(align);

static ssize_t object_size_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%u\n", s->object_size);
}
SLAB_ATTR_RO(object_size);

static ssize_t objs_per_slab_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%u\n", oo_objects(s->oo));
}
SLAB_ATTR_RO(objs_per_slab);

static ssize_t order_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%u\n", oo_order(s->oo));
}
SLAB_ATTR_RO(order);

static ssize_t sheaf_capacity_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%u\n", s->sheaf_capacity);
}
SLAB_ATTR_RO(sheaf_capacity);

static ssize_t min_partial_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%lu\n", s->min_partial);
}

static ssize_t min_partial_store(struct kmem_cache *s, const char *buf,
				 size_t length)
{
	unsigned long min;
	int err;

	err = kstrtoul(buf, 10, &min);
	if (err)
		return err;

	s->min_partial = min;
	return length;
}
SLAB_ATTR(min_partial);

static ssize_t cpu_partial_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "0\n");
}

static ssize_t cpu_partial_store(struct kmem_cache *s, const char *buf,
				 size_t length)
{
	unsigned int objects;
	int err;

	err = kstrtouint(buf, 10, &objects);
	if (err)
		return err;
	if (objects)
		return -EINVAL;

	return length;
}
SLAB_ATTR(cpu_partial);

static ssize_t ctor_show(struct kmem_cache *s, char *buf)
{
	if (!s->ctor)
		return 0;
	return sysfs_emit(buf, "%pS\n", s->ctor);
}
SLAB_ATTR_RO(ctor);

static ssize_t aliases_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", s->refcount < 0 ? 0 : s->refcount - 1);
}
SLAB_ATTR_RO(aliases);

static ssize_t partial_show(struct kmem_cache *s, char *buf)
{
	return show_slab_objects(s, buf, SO_PARTIAL);
}
SLAB_ATTR_RO(partial);

static ssize_t cpu_slabs_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "0\n");
}
SLAB_ATTR_RO(cpu_slabs);

static ssize_t objects_partial_show(struct kmem_cache *s, char *buf)
{
	return show_slab_objects(s, buf, SO_PARTIAL|SO_OBJECTS);
}
SLAB_ATTR_RO(objects_partial);

static ssize_t slabs_cpu_partial_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "0(0)\n");
}
SLAB_ATTR_RO(slabs_cpu_partial);

static ssize_t reclaim_account_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_RECLAIM_ACCOUNT));
}
SLAB_ATTR_RO(reclaim_account);

static ssize_t hwcache_align_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_HWCACHE_ALIGN));
}
SLAB_ATTR_RO(hwcache_align);

#ifdef CONFIG_ZONE_DMA
static ssize_t cache_dma_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_CACHE_DMA));
}
SLAB_ATTR_RO(cache_dma);
#endif

#ifdef CONFIG_HARDENED_USERCOPY
static ssize_t usersize_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%u\n", s->usersize);
}
SLAB_ATTR_RO(usersize);
#endif

static ssize_t destroy_by_rcu_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_TYPESAFE_BY_RCU));
}
SLAB_ATTR_RO(destroy_by_rcu);

#ifdef CONFIG_SLUB_DEBUG
static ssize_t slabs_show(struct kmem_cache *s, char *buf)
{
	return show_slab_objects(s, buf, SO_ALL);
}
SLAB_ATTR_RO(slabs);

static ssize_t total_objects_show(struct kmem_cache *s, char *buf)
{
	return show_slab_objects(s, buf, SO_ALL|SO_TOTAL);
}
SLAB_ATTR_RO(total_objects);

static ssize_t objects_show(struct kmem_cache *s, char *buf)
{
	return show_slab_objects(s, buf, SO_ALL|SO_OBJECTS);
}
SLAB_ATTR_RO(objects);

static ssize_t sanity_checks_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_CONSISTENCY_CHECKS));
}
SLAB_ATTR_RO(sanity_checks);

static ssize_t trace_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_TRACE));
}
SLAB_ATTR_RO(trace);

static ssize_t red_zone_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_RED_ZONE));
}

SLAB_ATTR_RO(red_zone);

static ssize_t poison_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_POISON));
}

SLAB_ATTR_RO(poison);

static ssize_t store_user_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_STORE_USER));
}

SLAB_ATTR_RO(store_user);

static ssize_t validate_show(struct kmem_cache *s, char *buf)
{
	return 0;
}

static ssize_t validate_store(struct kmem_cache *s,
			const char *buf, size_t length)
{
	int ret = -EINVAL;

	if (buf[0] == '1' && kmem_cache_debug(s)) {
		ret = validate_slab_cache(s);
		if (ret >= 0)
			ret = length;
	}
	return ret;
}
SLAB_ATTR(validate);

#endif /* CONFIG_SLUB_DEBUG */

#ifdef CONFIG_FAILSLAB
static ssize_t failslab_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_FAILSLAB));
}

static ssize_t failslab_store(struct kmem_cache *s, const char *buf,
				size_t length)
{
	if (s->refcount > 1)
		return -EINVAL;

	if (buf[0] == '1')
		WRITE_ONCE(s->flags, s->flags | SLAB_FAILSLAB);
	else
		WRITE_ONCE(s->flags, s->flags & ~SLAB_FAILSLAB);

	return length;
}
SLAB_ATTR(failslab);
#endif

static ssize_t shrink_show(struct kmem_cache *s, char *buf)
{
	return 0;
}

static ssize_t shrink_store(struct kmem_cache *s,
			const char *buf, size_t length)
{
	if (buf[0] == '1')
		kmem_cache_shrink(s);
	else
		return -EINVAL;
	return length;
}
SLAB_ATTR(shrink);

#ifdef CONFIG_NUMA
static ssize_t remote_node_defrag_ratio_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%u\n", s->remote_node_defrag_ratio / 10);
}

static ssize_t remote_node_defrag_ratio_store(struct kmem_cache *s,
				const char *buf, size_t length)
{
	unsigned int ratio;
	int err;

	err = kstrtouint(buf, 10, &ratio);
	if (err)
		return err;
	if (ratio > 100)
		return -ERANGE;

	s->remote_node_defrag_ratio = ratio * 10;

	return length;
}
SLAB_ATTR(remote_node_defrag_ratio);
#endif

#ifdef CONFIG_SLUB_STATS
static int show_stat(struct kmem_cache *s, char *buf, enum stat_item si)
{
	unsigned long sum  = 0;
	int cpu;
	int len = 0;
	int *data = kmalloc_objs(int, nr_cpu_ids);

	if (!data)
		return -ENOMEM;

	for_each_online_cpu(cpu) {
		unsigned int x = per_cpu_ptr(s->cpu_stats, cpu)->stat[si];

		data[cpu] = x;
		sum += x;
	}

	len += sysfs_emit_at(buf, len, "%lu", sum);

#ifdef CONFIG_SMP
	for_each_online_cpu(cpu) {
		if (data[cpu])
			len += sysfs_emit_at(buf, len, " C%d=%u",
					     cpu, data[cpu]);
	}
#endif
	kfree(data);
	len += sysfs_emit_at(buf, len, "\n");

	return len;
}

static void clear_stat(struct kmem_cache *s, enum stat_item si)
{
	int cpu;

	for_each_online_cpu(cpu)
		per_cpu_ptr(s->cpu_stats, cpu)->stat[si] = 0;
}

#define STAT_ATTR(si, text) 					\
static ssize_t text##_show(struct kmem_cache *s, char *buf)	\
{								\
	return show_stat(s, buf, si);				\
}								\
static ssize_t text##_store(struct kmem_cache *s,		\
				const char *buf, size_t length)	\
{								\
	if (buf[0] != '0')					\
		return -EINVAL;					\
	clear_stat(s, si);					\
	return length;						\
}								\
SLAB_ATTR(text);

#define ITEM_EXP(name, text) STAT_ATTR(name, text)
STAT_ITEMS
#undef ITEM_EXP

#endif	/* CONFIG_SLUB_STATS */

#ifdef CONFIG_KFENCE
static ssize_t skip_kfence_show(struct kmem_cache *s, char *buf)
{
	return sysfs_emit(buf, "%d\n", !!(s->flags & SLAB_SKIP_KFENCE));
}

static ssize_t skip_kfence_store(struct kmem_cache *s,
			const char *buf, size_t length)
{
	int ret = length;

	if (buf[0] == '0')
		s->flags &= ~SLAB_SKIP_KFENCE;
	else if (buf[0] == '1')
		s->flags |= SLAB_SKIP_KFENCE;
	else
		ret = -EINVAL;

	return ret;
}
SLAB_ATTR(skip_kfence);
#endif

static const struct attribute *const slab_attrs[] = {
	&slab_size_attr.attr,
	&object_size_attr.attr,
	&objs_per_slab_attr.attr,
	&order_attr.attr,
	&sheaf_capacity_attr.attr,
	&min_partial_attr.attr,
	&cpu_partial_attr.attr,
	&objects_partial_attr.attr,
	&partial_attr.attr,
	&cpu_slabs_attr.attr,
	&ctor_attr.attr,
	&aliases_attr.attr,
	&align_attr.attr,
	&hwcache_align_attr.attr,
	&reclaim_account_attr.attr,
	&destroy_by_rcu_attr.attr,
	&shrink_attr.attr,
	&slabs_cpu_partial_attr.attr,
#ifdef CONFIG_SLUB_DEBUG
	&total_objects_attr.attr,
	&objects_attr.attr,
	&slabs_attr.attr,
	&sanity_checks_attr.attr,
	&trace_attr.attr,
	&red_zone_attr.attr,
	&poison_attr.attr,
	&store_user_attr.attr,
	&validate_attr.attr,
#endif
#ifdef CONFIG_ZONE_DMA
	&cache_dma_attr.attr,
#endif
#ifdef CONFIG_NUMA
	&remote_node_defrag_ratio_attr.attr,
#endif
#ifdef CONFIG_SLUB_STATS
#define ITEM_EXP(unused, text) &text##_attr.attr,
	STAT_ITEMS
#undef ITEM_EXP
#endif
#ifdef CONFIG_FAILSLAB
	&failslab_attr.attr,
#endif
#ifdef CONFIG_HARDENED_USERCOPY
	&usersize_attr.attr,
#endif
#ifdef CONFIG_KFENCE
	&skip_kfence_attr.attr,
#endif

	NULL
};

ATTRIBUTE_GROUPS(slab);

static ssize_t slab_attr_show(struct kobject *kobj,
				struct attribute *attr,
				char *buf)
{
	const struct slab_attribute *attribute;
	struct kmem_cache *s;

	attribute = to_slab_attr(attr);
	s = to_slab(kobj);

	if (!attribute->show)
		return -EIO;

	return attribute->show(s, buf);
}

static ssize_t slab_attr_store(struct kobject *kobj,
				struct attribute *attr,
				const char *buf, size_t len)
{
	const struct slab_attribute *attribute;
	struct kmem_cache *s;

	attribute = to_slab_attr(attr);
	s = to_slab(kobj);

	if (!attribute->store)
		return -EIO;

	return attribute->store(s, buf, len);
}

static void kmem_cache_release(struct kobject *k)
{
	slab_kmem_cache_release(to_slab(k));
}

static const struct sysfs_ops slab_sysfs_ops = {
	.show = slab_attr_show,
	.store = slab_attr_store,
};

static const struct kobj_type slab_ktype = {
	.sysfs_ops = &slab_sysfs_ops,
	.release = kmem_cache_release,
	.default_groups = slab_groups,
};

static struct kset *slab_kset;

static inline struct kset *cache_kset(struct kmem_cache *s)
{
	return slab_kset;
}

#define ID_STR_LENGTH 32

/* Create a unique string id for a slab cache:
 *
 * Format	:[flags-]size
 */
static char *create_unique_id(struct kmem_cache *s)
{
	char *name = kmalloc(ID_STR_LENGTH, GFP_KERNEL);
	char *p = name;

	if (!name)
		return ERR_PTR(-ENOMEM);

	*p++ = ':';
	/*
	 * First flags affecting slabcache operations. We will only
	 * get here for aliasable slabs so we do not need to support
	 * too many flags. The flags here must cover all flags that
	 * are matched during merging to guarantee that the id is
	 * unique.
	 */
	if (s->flags & SLAB_CACHE_DMA)
		*p++ = 'd';
	if (s->flags & SLAB_CACHE_DMA32)
		*p++ = 'D';
	if (s->flags & SLAB_RECLAIM_ACCOUNT)
		*p++ = 'a';
	if (s->flags & SLAB_CONSISTENCY_CHECKS)
		*p++ = 'F';
	if (s->flags & SLAB_ACCOUNT)
		*p++ = 'A';
	if (p != name + 1)
		*p++ = '-';
	p += snprintf(p, ID_STR_LENGTH - (p - name), "%07u", s->size);

	if (WARN_ON(p > name + ID_STR_LENGTH - 1)) {
		kfree(name);
		return ERR_PTR(-EINVAL);
	}
	kmsan_unpoison_memory(name, p - name);
	return name;
}

static int sysfs_slab_add(struct kmem_cache *s)
{
	int err;
	const char *name;
	struct kset *kset = cache_kset(s);
	int unmergeable = slab_unmergeable(s);

	if (!unmergeable && disable_higher_order_debug &&
			(slub_debug & DEBUG_METADATA_FLAGS))
		unmergeable = 1;

	if (unmergeable) {
		/*
		 * Slabcache can never be merged so we can use the name proper.
		 * This is typically the case for debug situations. In that
		 * case we can catch duplicate names easily.
		 */
		sysfs_remove_link(&slab_kset->kobj, s->name);
		name = s->name;
	} else {
		/*
		 * Create a unique name for the slab as a target
		 * for the symlinks.
		 */
		name = create_unique_id(s);
		if (IS_ERR(name))
			return PTR_ERR(name);
	}

	s->kobj.kset = kset;
	err = kobject_init_and_add(&s->kobj, &slab_ktype, NULL, "%s", name);
	/*
	 * Intentionally skip kobject_put(). See commit 2420baa8e046
	 * ("mm/slab: Allow cache creation to proceed even if sysfs
	 * registration fails")
	 */
	if (err)
		goto out;

	if (!unmergeable) {
		/* Setup first alias */
		sysfs_slab_alias(s, s->name);
	}
out:
	if (!unmergeable)
		kfree(name);
	return err;
}

void sysfs_slab_unlink(struct kmem_cache *s)
{
	if (s->kobj.state_in_sysfs)
		kobject_del(&s->kobj);
}

void sysfs_slab_release(struct kmem_cache *s)
{
	kobject_put(&s->kobj);
}

/*
 * Need to buffer aliases during bootup until sysfs becomes
 * available lest we lose that information.
 */
struct saved_alias {
	struct kmem_cache *s;
	const char *name;
	struct saved_alias *next;
};

static struct saved_alias *alias_list;

int sysfs_slab_alias(struct kmem_cache *s, const char *name)
{
	struct saved_alias *al;

	if (slab_state == FULL) {
		/*
		 * If we have a leftover link then remove it.
		 */
		sysfs_remove_link(&slab_kset->kobj, name);
		/*
		 * The original cache may have failed to generate sysfs file.
		 * In that case, sysfs_create_link() returns -ENOENT and
		 * symbolic link creation is skipped.
		 */
		return sysfs_create_link(&slab_kset->kobj, &s->kobj, name);
	}

	al = kmalloc_obj(struct saved_alias);
	if (!al)
		return -ENOMEM;

	al->s = s;
	al->name = name;
	al->next = alias_list;
	alias_list = al;
	kmsan_unpoison_memory(al, sizeof(*al));
	return 0;
}

static int __init slab_kset_init(void)
{
	slab_kset = kset_create_and_add("slab", NULL, kernel_kobj);
	if (!slab_kset) {
		pr_err("Cannot register slab subsystem.\n");
		return -ENOMEM;
	}

	return 0;
}

static void __init slab_sysfs_process_aliases(void)
{
	int err;

	while (alias_list) {
		struct saved_alias *al = alias_list;

		alias_list = alias_list->next;
		err = sysfs_slab_alias(al->s, al->name);
		if (err)
			pr_err("SLUB: Unable to add boot slab alias %s to sysfs\n",
			       al->name);
		kfree(al);
	}
}
#endif /* SLAB_SUPPORTS_SYSFS */

#if defined(SLAB_SUPPORTS_SYSFS) || \
	(defined(CONFIG_SLUB_DEBUG) && defined(CONFIG_DEBUG_FS))
static int __init slab_late_init(void)
{
	struct kmem_cache *s;
	int err;

	mutex_lock(&slab_mutex);

	err = slab_kset_init();
	if (err)
		goto out;

	slab_debugfs_root_init();
	slab_state = FULL;

	__slub_for_each_cache(s) {
		if (sysfs_slab_add(s))
			pr_err("SLUB: Unable to add boot slab %s to sysfs\n",
			       s->name);

		if (s->flags & SLAB_STORE_USER)
			debugfs_slab_add(s);
	}

	slab_sysfs_process_aliases();
out:
	mutex_unlock(&slab_mutex);
	return err;
}
late_initcall(slab_late_init);
#endif

#if defined(CONFIG_SLUB_DEBUG) && defined(CONFIG_DEBUG_FS)
static int slab_debugfs_show(struct seq_file *seq, void *v)
{
	struct loc_track *t = seq->private;
	struct location *l;
	unsigned long idx;

	idx = (unsigned long) t->idx;
	if (idx < t->count) {
		l = &t->loc[idx];

		seq_printf(seq, "%7ld ", l->count);

		if (l->addr)
			seq_printf(seq, "%pS", (void *)l->addr);
		else
			seq_puts(seq, "<not-available>");

		if (l->waste)
			seq_printf(seq, " waste=%lu/%lu",
				l->count * l->waste, l->waste);

		if (l->sum_time != l->min_time) {
			seq_printf(seq, " age=%ld/%llu/%ld",
				l->min_time, div_u64(l->sum_time, l->count),
				l->max_time);
		} else
			seq_printf(seq, " age=%ld", l->min_time);

		if (l->min_pid != l->max_pid)
			seq_printf(seq, " pid=%ld-%ld", l->min_pid, l->max_pid);
		else
			seq_printf(seq, " pid=%ld",
				l->min_pid);

		if (num_online_cpus() > 1 && !cpumask_empty(to_cpumask(l->cpus)))
			seq_printf(seq, " cpus=%*pbl",
				 cpumask_pr_args(to_cpumask(l->cpus)));

		if (nr_online_nodes > 1 && !nodes_empty(l->nodes))
			seq_printf(seq, " nodes=%*pbl",
				 nodemask_pr_args(&l->nodes));

#ifdef CONFIG_STACKDEPOT
		{
			depot_stack_handle_t handle;
			unsigned long *entries;
			unsigned int nr_entries, j;

			handle = READ_ONCE(l->handle);
			if (handle) {
				nr_entries = stack_depot_fetch(handle, &entries);
				seq_puts(seq, "\n");
				for (j = 0; j < nr_entries; j++)
					seq_printf(seq, "        %pS\n", (void *)entries[j]);
			}
		}
#endif
		seq_puts(seq, "\n");
	}

	if (!idx && !t->count)
		seq_puts(seq, "No data\n");

	return 0;
}

static void slab_debugfs_stop(struct seq_file *seq, void *v)
{
}

static void *slab_debugfs_next(struct seq_file *seq, void *v, loff_t *ppos)
{
	struct loc_track *t = seq->private;

	t->idx = ++(*ppos);
	if (*ppos <= t->count)
		return ppos;

	return NULL;
}

static int cmp_loc_by_count(const void *a, const void *b)
{
	struct location *loc1 = (struct location *)a;
	struct location *loc2 = (struct location *)b;

	return cmp_int(loc2->count, loc1->count);
}

static void *slab_debugfs_start(struct seq_file *seq, loff_t *ppos)
{
	struct loc_track *t = seq->private;

	t->idx = *ppos;
	return ppos;
}

static const struct seq_operations slab_debugfs_sops = {
	.start  = slab_debugfs_start,
	.next   = slab_debugfs_next,
	.stop   = slab_debugfs_stop,
	.show   = slab_debugfs_show,
};

static int slab_debug_trace_open(struct inode *inode, struct file *filep)
{

	struct kmem_cache_node *n;
	enum track_item alloc;
	int node;
	struct loc_track *t = __seq_open_private(filep, &slab_debugfs_sops,
						sizeof(struct loc_track));
	struct kmem_cache *s = file_inode(filep)->i_private;
	unsigned long *obj_map;

	if (!t)
		return -ENOMEM;

	obj_map = bitmap_alloc(oo_objects(s->oo), GFP_KERNEL);
	if (!obj_map) {
		seq_release_private(inode, filep);
		return -ENOMEM;
	}

	alloc = debugfs_get_aux_num(filep);

	if (!alloc_loc_track(t, PAGE_SIZE / sizeof(struct location), GFP_KERNEL)) {
		bitmap_free(obj_map);
		seq_release_private(inode, filep);
		return -ENOMEM;
	}

	for_each_kmem_cache_node(s, node, n) {
		unsigned long flags;
		struct slab *slab;

		if (!node_nr_slabs(n))
			continue;

		spin_lock_irqsave(&n->list_lock, flags);
		list_for_each_entry(slab, &n->partial, slab_list)
			process_slab(t, s, slab, alloc, obj_map);
		list_for_each_entry(slab, &n->full, slab_list)
			process_slab(t, s, slab, alloc, obj_map);
		spin_unlock_irqrestore(&n->list_lock, flags);
	}

	/* Sort locations by count */
	sort(t->loc, t->count, sizeof(struct location),
	     cmp_loc_by_count, NULL);

	bitmap_free(obj_map);
	return 0;
}

static int slab_debug_trace_release(struct inode *inode, struct file *file)
{
	struct seq_file *seq = file->private_data;
	struct loc_track *t = seq->private;

	free_loc_track(t);
	return seq_release_private(inode, file);
}

static const struct file_operations slab_debugfs_fops = {
	.open    = slab_debug_trace_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = slab_debug_trace_release,
};

static void debugfs_slab_add(struct kmem_cache *s)
{
	struct dentry *slab_cache_dir;

	if (unlikely(!slab_debugfs_root))
		return;

	slab_cache_dir = debugfs_create_dir(s->name, slab_debugfs_root);

	debugfs_create_file_aux_num("alloc_traces", 0400, slab_cache_dir, s,
					TRACK_ALLOC, &slab_debugfs_fops);

	debugfs_create_file_aux_num("free_traces", 0400, slab_cache_dir, s,
					TRACK_FREE, &slab_debugfs_fops);
}

void debugfs_slab_release(struct kmem_cache *s)
{
	if (unlikely(!slab_debugfs_root))
		return;

	debugfs_lookup_and_remove(s->name, slab_debugfs_root);
}

static void __init slab_debugfs_root_init(void)
{
	slab_debugfs_root = debugfs_create_dir("slab", NULL);
}
#endif
/*
 * The /proc/slabinfo ABI
 */
#ifdef CONFIG_SLUB_DEBUG
void get_slabinfo(struct kmem_cache *s, struct slabinfo *sinfo)
{
	unsigned long nr_slabs = 0;
	unsigned long nr_objs = 0;
	unsigned long nr_free = 0;
	int node;
	struct kmem_cache_node *n;

	for_each_kmem_cache_node(s, node, n) {
		nr_slabs += node_nr_slabs(n);
		nr_objs += node_nr_objs(n);
		nr_free += count_partial_free_approx(n);
	}

	sinfo->active_objs = nr_objs - nr_free;
	sinfo->num_objs = nr_objs;
	sinfo->active_slabs = nr_slabs;
	sinfo->num_slabs = nr_slabs;
	sinfo->objects_per_slab = oo_objects(s->oo);
	sinfo->cache_order = oo_order(s->oo);
}
#endif /* CONFIG_SLUB_DEBUG */

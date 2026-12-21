/* SPDX-License-Identifier: GPL-2.0 */
#ifndef MM_SLAB_H
#define MM_SLAB_H

#include <linux/reciprocal_div.h>
#include <linux/list_lru.h>
#include <linux/local_lock.h>
#include <linux/random.h>
#include <linux/kobject.h>
#include <linux/sched/mm.h>
#include <linux/memcontrol.h>
#include <linux/kfence.h>
#include <linux/kasan.h>
#include <linux/slab.h>

/*
 * Internal slab definitions
 */

/* slab's alloc_flags definitions */
#define SLAB_ALLOC_DEFAULT	0x00 /* no flags */
#define SLAB_ALLOC_NOLOCK	0x01 /* a kmalloc_nolock() allocation */
#define SLAB_ALLOC_NEW_SLAB	0x02 /* a flag for alloc_slab_obj_exts() */
#define SLAB_ALLOC_NO_RECURSE	0x04 /* prevent kmalloc() recursion */
#define SLAB_ALLOC_NO_OBJ_EXT	0x08 /* prevent obj_exts array allocation */

#define SLAB_FREE_DEFAULT	0x00 /* no flags */
#define SLAB_FREE_NOLOCK	0x01 /* spinning not allowed */

static inline unsigned int to_alloc_flags(unsigned int free_flags)
{
	if (free_flags & SLAB_FREE_NOLOCK)
		return SLAB_ALLOC_NOLOCK;
	else
		return SLAB_ALLOC_DEFAULT;
}

static inline bool alloc_flags_allow_spinning(const unsigned int alloc_flags)
{
	return !(alloc_flags & SLAB_ALLOC_NOLOCK);
}

static inline bool free_flags_allow_spinning(const unsigned int free_flags)
{
	return !(free_flags & SLAB_FREE_NOLOCK);
}

void *_Owned __safec_nullable __kmalloc_flags_noprof(DECL_TOKEN_PARAMS(size, token), gfp_t flags,
				  unsigned int alloc_flags, int node)
				  __assume_kmalloc_alignment __alloc_size(1);

static __always_inline __alloc_size(1) void *_Owned __safec_nullable _kmalloc_flags_noprof(size_t size,
		gfp_t flags, unsigned int alloc_flags, int node, kmalloc_token_t token)
{
	return __kmalloc_flags_noprof(PASS_TOKEN_PARAMS(size, token), flags, alloc_flags, node);
}
#define kmalloc_flags_noprof(...)	_kmalloc_flags_noprof(__VA_ARGS__, __kmalloc_token(__VA_ARGS__))
#define kmalloc_flags(...)		alloc_hooks(kmalloc_flags_noprof(__VA_ARGS__))

#ifdef CONFIG_64BIT
# ifdef system_has_cmpxchg128
# define system_has_freelist_aba()	system_has_cmpxchg128()
# define try_cmpxchg_freelist		try_cmpxchg128
# endif
typedef u128 freelist_full_t;
#else /* CONFIG_64BIT */
# ifdef system_has_cmpxchg64
# define system_has_freelist_aba()	system_has_cmpxchg64()
# define try_cmpxchg_freelist		try_cmpxchg64
# endif
typedef u64 freelist_full_t;
#endif /* CONFIG_64BIT */

#if defined(system_has_freelist_aba) && !defined(CONFIG_HAVE_ALIGNED_STRUCT_PAGE)
#undef system_has_freelist_aba
#endif

struct slab;
struct kmem_obj_info;

/* struct freelist_counters, struct slab, and their inline helpers moved below under safe_c legacy mode. */

/*
 * Word size structure that can be atomically updated or read and that
 * contains both the order and the number of objects that a slab of the
 * given order would contain.
 */
struct kmem_cache_order_objects {
	unsigned int x;
};

struct kmem_cache_per_node_ptrs {
	struct node_barn *_Unchecked __safec_nullable barn;
	struct kmem_cache_node *_Unchecked node;
};

/*
 * Slab cache management.
 */
struct kmem_cache {
	struct slub_percpu_sheaves __percpu *_Unchecked cpu_sheaves;
	/* Used for retrieving partial slabs, etc. */
	slab_flags_t flags;
	unsigned long min_partial;
	unsigned int size;		/* Object size including metadata */
	unsigned int object_size;	/* Object size without metadata */
	struct reciprocal_value reciprocal_size;
	unsigned int offset;		/* Free pointer offset */
	unsigned int sheaf_capacity;
	struct kmem_cache_order_objects oo;

	/* Allocation and freeing of slabs */
	struct kmem_cache_order_objects min;
	gfp_t allocflags;		/* gfp flags to use on each alloc */
	int refcount;			/* Refcount for slab cache destroy */
	void (*__safec_nullable ctor)(void *object);	/* Object constructor */
	unsigned int inuse;		/* Offset to metadata */
	unsigned int align;		/* Alignment */
	unsigned int red_left_pad;	/* Left redzone padding size */
	const char *_Static name;	/* Name (only for display!) */
	struct list_head list;		/* List of slab caches */
#ifdef CONFIG_SYSFS
	struct kobject kobj;		/* For sysfs */
#endif
#ifdef CONFIG_SLAB_FREELIST_HARDENED
	unsigned long random;
#endif

#ifdef CONFIG_NUMA
	/*
	 * Defragmentation by allocating from a remote node.
	 */
	unsigned int remote_node_defrag_ratio;
#endif

#ifdef CONFIG_SLAB_FREELIST_RANDOM
	unsigned int *_Unchecked random_seq;
#endif

#ifdef CONFIG_KASAN_GENERIC
	struct kasan_cache kasan_info;
#endif

#ifdef CONFIG_HARDENED_USERCOPY
	unsigned int useroffset;	/* Usercopy region offset */
	unsigned int usersize;		/* Usercopy region size */
#endif

#ifdef CONFIG_SLUB_STATS
	struct kmem_cache_stats __percpu *_Unchecked cpu_stats;
#endif

	struct kmem_cache_per_node_ptrs per_node[MAX_NUMNODES];
};

/*
 * Every cache has !NULL s->cpu_sheaves but they may point to the
 * bootstrap_sheaf temporarily during init, or permanently for the boot caches
 * and caches with debugging enabled, or all caches with CONFIG_SLUB_TINY. This
 * helper distinguishes whether cache has real non-bootstrap sheaves.
 */
static inline bool cache_has_sheaves(struct kmem_cache *s)
{
	/* Test CONFIG_SLUB_TINY for code elimination purposes */
	return !IS_ENABLED(CONFIG_SLUB_TINY) && s->sheaf_capacity;
}

#if defined(CONFIG_SYSFS) && !defined(CONFIG_SLUB_TINY)
#define SLAB_SUPPORTS_SYSFS 1
void sysfs_slab_unlink(struct kmem_cache *s);
void sysfs_slab_release(struct kmem_cache *s);
int sysfs_slab_alias(struct kmem_cache *s, const char *name);
#else
static inline void sysfs_slab_unlink(struct kmem_cache *s) { }
static inline void sysfs_slab_release(struct kmem_cache *s) { }
static inline int sysfs_slab_alias(struct kmem_cache *s, const char *name)
							{ return 0; }
#endif

void *fixup_red_left(struct kmem_cache *s, void *p);

/* nearest_obj, __obj_to_index, obj_to_index, kvmalloc_obj_start_addr moved below under safe_c legacy mode. */

/*
 * State of the slab allocator.
 *
 * This is used to describe the states of the allocator during bootup.
 * Allocators use this to gradually bootstrap themselves. Most allocators
 * have the problem that the structures used for managing slab caches are
 * allocated from slab caches themselves.
 */
enum slab_state {
	DOWN,			/* No slab functionality yet */
	PARTIAL,		/* SLUB: kmem_cache_node available */
	UP,			/* Slab caches usable but not all extras yet */
	FULL			/* Everything is working */
};

__unsafe extern enum slab_state slab_state;

/* The slab cache mutex protects the management structures during changes */
__unsafe extern struct mutex slab_mutex;

/* The list of all slab caches on the system */
__unsafe extern struct list_head slab_caches;

/* kmem_cache and kmalloc_info moved below under safe_c legacy mode. */

/* Kmalloc array related functions */
void setup_kmalloc_cache_index_table(void);
void create_kmalloc_caches(void);

__unsafe extern u8 kmalloc_size_index[24];

#ifdef __SAFE_C__
static inline struct slab *__safec_nullable __safec_virt_to_slab_legacy(const void *addr);
__unsafe static inline struct slab *__safec_nullable virt_to_slab(const void *addr)
{
	return __safec_virt_to_slab_legacy(addr);
}
static inline void *__safec_slab_address_legacy(const struct slab *slab);
__unsafe static inline void *slab_address(const struct slab *slab)
{
	return __safec_slab_address_legacy(slab);
}
static inline struct slab *__safec_nullable __safec_page_slab_legacy(const struct page *page);
__unsafe static inline struct slab *__safec_nullable page_slab(const struct page *page)
{
	return __safec_page_slab_legacy(page);
}
static inline size_t __safec_slab_size_legacy(const struct slab *slab);
__unsafe static inline size_t slab_size(const struct slab *slab)
{
	return __safec_slab_size_legacy(slab);
}
static inline void *__safec_kvmalloc_obj_start_addr_legacy(void *head);
__unsafe static inline void *kvmalloc_obj_start_addr(void *head)
{
	return __safec_kvmalloc_obj_start_addr_legacy(head);
}
#endif /* __SAFE_C__ */

static inline unsigned int size_index_elem(unsigned int bytes)
{
	return (bytes - 1) / 8;
}

/*
 * Find the kmem_cache structure that serves a given size of
 * allocation
 *
 * This assumes size is larger than zero and not larger than
 * KMALLOC_MAX_CACHE_SIZE and the caller must check that.
 */
static inline struct kmem_cache *__safec_nullable
kmalloc_slab(size_t size, kmem_buckets *__safec_nullable b, gfp_t flags,
	     kmalloc_token_t token, unsigned int alloc_flags)
{
	unsigned int index;
	enum kmalloc_cache_type type = kmalloc_type(flags, token);

	if (alloc_flags & SLAB_ALLOC_NO_OBJ_EXT)
		type = KMALLOC_NO_OBJ_EXT;

	if (!b)
		__unsafe { b = &kmalloc_caches[type]; }
	if (size <= 192)
		index = kmalloc_size_index[size_index_elem(size)];
	else
		index = fls(size - 1);

	return (*b)[index];
}

gfp_t kmalloc_fix_flags(gfp_t flags);

/* Functions provided by the slab allocators */
int do_kmem_cache_create(struct kmem_cache *s, const char *name,
			 unsigned int size, struct kmem_cache_args *args,
			 slab_flags_t flags);

void __init kmem_cache_init(void);
extern void create_boot_cache(struct kmem_cache *, const char *name,
			unsigned int size, slab_flags_t flags,
			unsigned int useroffset, unsigned int usersize);

int slab_unmergeable(struct kmem_cache *s);
bool slab_args_unmergeable(struct kmem_cache_args *args, slab_flags_t flags);

slab_flags_t kmem_cache_flags(slab_flags_t flags, const char *name);

static inline bool is_kmalloc_cache(struct kmem_cache *s)
{
	return (s->flags & SLAB_KMALLOC);
}

static inline bool is_kmalloc_normal(struct kmem_cache *s)
{
	if (!is_kmalloc_cache(s))
		return false;

	return !(s->flags & (SLAB_CACHE_DMA|SLAB_ACCOUNT|SLAB_RECLAIM_ACCOUNT|SLAB_NO_OBJ_EXT));
}

bool __kfree_rcu_sheaf(struct kmem_cache *s, void *obj, unsigned int free_flags);
void flush_all_rcu_sheaves(void);
void flush_rcu_sheaves_on_cache(struct kmem_cache *s);

#define SLAB_CORE_FLAGS (SLAB_HWCACHE_ALIGN | SLAB_CACHE_DMA | \
			 SLAB_CACHE_DMA32 | SLAB_PANIC | \
			 SLAB_TYPESAFE_BY_RCU | SLAB_DEBUG_OBJECTS | \
			 SLAB_NOLEAKTRACE | SLAB_RECLAIM_ACCOUNT | \
			 SLAB_TEMPORARY | SLAB_ACCOUNT | \
			 SLAB_NO_USER_FLAGS | SLAB_KMALLOC | SLAB_NO_MERGE)

#define SLAB_DEBUG_FLAGS (SLAB_RED_ZONE | SLAB_POISON | SLAB_STORE_USER | \
			  SLAB_TRACE | SLAB_CONSISTENCY_CHECKS)

#define SLAB_FLAGS_PERMITTED (SLAB_CORE_FLAGS | SLAB_DEBUG_FLAGS)

bool __kmem_cache_empty(struct kmem_cache *);
int __kmem_cache_shutdown(struct kmem_cache *);
void __kmem_cache_release(struct kmem_cache *);
int __kmem_cache_shrink(struct kmem_cache *);
void slab_kmem_cache_release(struct kmem_cache *);

struct seq_file;
struct file;

struct slabinfo {
	unsigned long active_objs;
	unsigned long num_objs;
	unsigned long active_slabs;
	unsigned long num_slabs;
	unsigned long shared_avail;
	unsigned int limit;
	unsigned int batchcount;
	unsigned int shared;
	unsigned int objects_per_slab;
	unsigned int cache_order;
};

void get_slabinfo(struct kmem_cache *s, struct slabinfo *sinfo);

#ifdef CONFIG_SLUB_DEBUG
#ifdef CONFIG_SLUB_DEBUG_ON
DECLARE_STATIC_KEY_TRUE(slub_debug_enabled);
#else
DECLARE_STATIC_KEY_FALSE(slub_debug_enabled);
#endif
extern void print_tracking(struct kmem_cache *s, void *object);
long validate_slab_cache(struct kmem_cache *s);
static inline bool __slub_debug_enabled(void)
{
	return static_branch_unlikely(&slub_debug_enabled);
}
#else
static inline void print_tracking(struct kmem_cache *s, void *object)
{
}
static inline bool __slub_debug_enabled(void)
{
	return false;
}
#endif

/*
 * Returns true if any of the specified slab_debug flags is enabled for the
 * cache. Use only for flags parsed by setup_slub_debug() as it also enables
 * the static key.
 */
static inline bool kmem_cache_debug_flags(struct kmem_cache *s, slab_flags_t flags)
{
	if (IS_ENABLED(CONFIG_SLUB_DEBUG))
		VM_WARN_ON_ONCE(!(flags & SLAB_DEBUG_FLAGS));
	if (__slub_debug_enabled())
		return s->flags & flags;
	return false;
}

#if IS_ENABLED(CONFIG_SLUB_DEBUG) && IS_ENABLED(CONFIG_KUNIT)
bool slab_in_kunit_test(void);
#else
static inline bool slab_in_kunit_test(void) { return false; }
#endif

/*
 * slub is about to manipulate internal object metadata.  This memory lies
 * outside the range of the allocated object, so accessing it would normally
 * be reported by kasan as a bounds error.  metadata_access_enable() is used
 * to tell kasan that these accesses are OK.
 */
static inline void metadata_access_enable(void)
{
	kasan_disable_current();
	kmsan_disable_current();
}

static inline void metadata_access_disable(void)
{
	kmsan_enable_current();
	kasan_enable_current();
}

/*
 * Return true if KMALLOC_NORMAL caches may need obj_exts arrays.
 *
 * Memory allocation profiling requires obj_exts for all caches.
 * Memcg usually doesn't need them for normal kmalloc caches, but kmalloc types
 * with a priority higher than KMALLOC_CGROUP can be aliased with KMALLOC_NORMAL.
 */
static inline bool need_kmalloc_no_objext(void)
{
	if (!mem_alloc_profiling_permanently_disabled())
		return true;

	if (!mem_cgroup_kmem_disabled() &&
			(KMALLOC_NORMAL == KMALLOC_RECLAIM))
		return true;

	return false;
}

/*
 * Extended information for slab objects stored as a pointer to an array in
 * slab->obj_exts (aliasing page->memcg_data) if MEMCG_DATA_OBJEXTS is set.
 */
struct slabobj_ext {
	/*
	 * All elements of the union should be pointer-sized to avoid memory
	 * waste
	 */
	union {
#ifdef CONFIG_MEMCG
		struct obj_cgroup *_objcg;
#endif
#ifdef CONFIG_MEM_ALLOC_PROFILING
		union codetag_ref _ctref;
#endif
	};
} __aligned(8);

#ifdef CONFIG_MEM_ALLOC_PROFILING
DECLARE_STATIC_KEY_MAYBE(CONFIG_MEM_ALLOC_PROFILING_ENABLED_BY_DEFAULT,
			 slab_obj_ext_has_codetag_key);

static inline bool slab_obj_ext_has_codetag(void)
{
	return static_branch_maybe(CONFIG_MEM_ALLOC_PROFILING_ENABLED_BY_DEFAULT,
				   &slab_obj_ext_has_codetag_key);
}
#else
static inline bool slab_obj_ext_has_codetag(void)
{
	return false;
}
#endif

/* slab_needs_objcg, slab_obj_ext_size, and CONFIG_SLAB_OBJ_EXT helpers moved below under safe_c legacy mode. */

static inline enum node_stat_item cache_vmstat_idx(struct kmem_cache *s)
{
	return (s->flags & SLAB_RECLAIM_ACCOUNT) ?
		NR_SLAB_RECLAIMABLE_B : NR_SLAB_UNRECLAIMABLE_B;
}

#ifdef CONFIG_MEMCG
bool __memcg_slab_post_alloc_hook(struct kmem_cache *s, struct list_lru *__safec_nullable lru,
				  gfp_t flags, unsigned int slab_alloc_flags,
				  size_t size, void **p);
void __memcg_slab_free_hook(struct kmem_cache *s, struct slab *slab,
			    void **p, int objects, unsigned long obj_exts);
#endif

void kvfree_rcu_cb(struct rcu_head *head);

__unsafe static inline unsigned int large_kmalloc_order(const struct page *page)
{
#ifdef __SAFE_C__
	const struct page *__bidi_indexable __p =
		__unsafe_forge_bidi_indexable(const struct page *, page,
					      2 * sizeof(struct page));
	return __p[1].flags.f & 0xff;
#else
	return page[1].flags.f & 0xff;
#endif
}

static inline size_t large_kmalloc_size(const struct page *page)
{
	return PAGE_SIZE << large_kmalloc_order(page);
}

#ifdef CONFIG_SLUB_DEBUG
void dump_unreclaimable_slab(void);
#else
static inline void dump_unreclaimable_slab(void)
{
}
#endif

void ___cache_free(struct kmem_cache *cache, void *x, unsigned long addr);

#ifdef CONFIG_SLAB_FREELIST_RANDOM
int cache_random_seq_create(struct kmem_cache *cachep, unsigned int count,
			gfp_t gfp);
void cache_random_seq_destroy(struct kmem_cache *cachep);
#else
static inline int cache_random_seq_create(struct kmem_cache *cachep,
					unsigned int count, gfp_t gfp)
{
	return 0;
}
static inline void cache_random_seq_destroy(struct kmem_cache *cachep) { }
#endif /* CONFIG_SLAB_FREELIST_RANDOM */

static inline bool slab_want_init_on_alloc(gfp_t flags, struct kmem_cache *c)
{
	if (static_branch_maybe(CONFIG_INIT_ON_ALLOC_DEFAULT_ON,
				&init_on_alloc)) {
		if (c->ctor)
			return false;
		if (c->flags & (SLAB_TYPESAFE_BY_RCU | SLAB_POISON))
			return flags & __GFP_ZERO;
		return true;
	}
	return flags & __GFP_ZERO;
}

static inline bool slab_want_init_on_free(struct kmem_cache *c)
{
	if (static_branch_maybe(CONFIG_INIT_ON_FREE_DEFAULT_ON,
				&init_on_free))
		return !(c->ctor ||
			 (c->flags & (SLAB_TYPESAFE_BY_RCU | SLAB_POISON)));
	return false;
}

#if defined(CONFIG_DEBUG_FS) && defined(CONFIG_SLUB_DEBUG)
void debugfs_slab_release(struct kmem_cache *);
#else
static inline void debugfs_slab_release(struct kmem_cache *s) { }
#endif

#ifdef CONFIG_PRINTK
#define KS_ADDRS_COUNT 16
struct kmem_obj_info {
	void *_Unchecked __safec_nullable kp_ptr;
	struct slab *_Unchecked __safec_nullable kp_slab;
	void *_Unchecked __safec_nullable kp_objp;
	unsigned long kp_data_offset;
	struct kmem_cache *_Unchecked __safec_nullable kp_slab_cache;
	void *_Unchecked __safec_nullable kp_ret;
	void *_Unchecked __safec_nullable kp_stack[KS_ADDRS_COUNT];
	void *_Unchecked __safec_nullable kp_free_stack[KS_ADDRS_COUNT];
};
void __kmem_obj_info(struct kmem_obj_info *kpp, void *object, struct slab *slab);
#endif

void __check_heap_object(const void *ptr, unsigned long n,
			 const struct slab *slab, bool to_user);

void deferred_work_barrier(void);
void defer_kfree_rcu(struct kvfree_rcu_head *head);

static inline bool slub_debug_orig_size(struct kmem_cache *s)
{
	return (kmem_cache_debug_flags(s, SLAB_STORE_USER) &&
			(s->flags & SLAB_KMALLOC));
}

#ifdef CONFIG_SLUB_DEBUG
void skip_orig_size_check(struct kmem_cache *s, const void *object);
#endif

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

extern struct kmem_cache *__safec_nullable kmem_cache;

extern const struct kmalloc_info_struct {
	const char *name[NR_KMALLOC_TYPES];
	unsigned int size;
} kmalloc_info[];

struct freelist_counters {
	union {
		struct {
			void *__safec_nullable freelist;
			union {
				unsigned long counters;
				struct {
					unsigned inuse:16;
					unsigned objects:15;
					unsigned frozen:1;
#ifdef CONFIG_64BIT
					unsigned obj_exts_in_object:1;
					unsigned obj_exts_needs_objcg:1;
#endif
				};
			};
		};
#ifdef system_has_freelist_aba
		freelist_full_t freelist_counters;
#endif
	};
};

struct slab {
	memdesc_flags_t flags;

	struct kmem_cache *slab_cache;
	union {
		struct {
			struct list_head slab_list;
			struct freelist_counters;
		};
		struct rcu_head rcu_head;
	};

	unsigned int __page_type;
	atomic_t __page_refcount;
#ifdef CONFIG_SLAB_OBJ_EXT
	unsigned long obj_exts;
#endif
};

#define SLAB_MATCH(pg, sl)						\
	static_assert(offsetof(struct page, pg) == offsetof(struct slab, sl))
SLAB_MATCH(flags, flags);
SLAB_MATCH(compound_info, slab_cache);
SLAB_MATCH(_refcount, __page_refcount);
#ifdef CONFIG_MEMCG
SLAB_MATCH(memcg_data, obj_exts);
#elif defined(CONFIG_SLAB_OBJ_EXT)
SLAB_MATCH(_unused_slab_obj_exts, obj_exts);
#endif
#undef SLAB_MATCH
static_assert(sizeof(struct slab) <= sizeof(struct page));
#if defined(system_has_freelist_aba)
static_assert(IS_ALIGNED(offsetof(struct slab, freelist), sizeof(struct freelist_counters)));
#endif

static inline struct slab *__safec_nullable __safec_page_slab_legacy(const struct page *page)
{
	page = compound_head(page);
	if (data_race(page->page_type >> 24) != PGTY_slab)
		return 0;

#ifdef __SAFE_C__
	{
		struct slab *__single __ret;

		__unsafe {
			__ret = __unsafe_forge_single(struct slab *,
						      (unsigned long)page);
		}
		return __ret;
	}
#else
	return (struct slab *)page;
#endif
}

#ifndef __SAFE_C__
static inline struct slab *__safec_nullable page_slab(const struct page *page)
{
	return __safec_page_slab_legacy(page);
}
#endif

#ifdef __SAFE_C__
#define slab_page(s) ({							\
	const typeof(s) __safec_s = (s);				\
	_Generic((typeof(*(__safec_s)) *)0,				\
		const struct slab *: ({					\
			const struct page *__safec_p;			\
			__unsafe {					\
				__safec_p = __unsafe_forge_single(const struct page *, \
					(unsigned long)__safec_s);	\
			}						\
			__safec_p;					\
		}),							\
		struct slab *: ({					\
			struct page *__safec_p;				\
			__unsafe {					\
				__safec_p = __unsafe_forge_single(struct page *, \
					(unsigned long)__safec_s);	\
			}						\
			__safec_p;					\
		}));							\
})
#else
#define slab_page(s) 		(_Generic((s),				\
	const struct slab *:	(const struct page *)s,			\
	struct slab *:		(struct page *)s))
#endif

static inline void *__safec_slab_address_legacy(const struct slab *slab)
{
	return page_address(slab_page(slab));
}

#ifndef __SAFE_C__
static inline void *slab_address(const struct slab *slab)
{
	return __safec_slab_address_legacy(slab);
}
#endif

static inline int slab_nid(const struct slab *slab)
{
	return memdesc_nid(&slab->flags);
}

static inline pg_data_t *slab_pgdat(const struct slab *slab)
{
	return NODE_DATA(slab_nid(slab));
}

static inline struct slab *__safec_nullable __safec_virt_to_slab_legacy(const void *addr)
{
	return page_slab(virt_to_page(addr));
}

#ifndef __SAFE_C__
static inline struct slab *__safec_nullable virt_to_slab(const void *addr)
{
	return __safec_virt_to_slab_legacy(addr);
}
#endif

static inline int slab_order(const struct slab *slab)
{
	return compound_order(slab_page(slab));
}

static inline size_t __safec_slab_size_legacy(const struct slab *slab)
{
	return PAGE_SIZE << slab_order(slab);
}

#ifndef __SAFE_C__
static inline size_t slab_size(const struct slab *slab)
{
	return __safec_slab_size_legacy(slab);
}
#endif

static inline void *nearest_obj(struct kmem_cache *cache,
				const struct slab *slab, void *x)
{
#ifdef __SAFE_C__
	void *__single result;

	__unsafe {
		unsigned long addr = (unsigned long)x;
		unsigned long start = (unsigned long)slab_address(slab);
		unsigned long obj = addr - (addr - start) % cache->size;
		unsigned long last = start + (slab->objects - 1) * cache->size;

		result = __unsafe_forge_single(void *,
					       unlikely(obj > last) ? last : obj);
	}
	result = fixup_red_left(cache, result);
	return result;
#else
	void *object = x - (x - slab_address(slab)) % cache->size;
	void *last_object = slab_address(slab) +
		(slab->objects - 1) * cache->size;
	void *result = (unlikely(object > last_object)) ? last_object : object;

	result = fixup_red_left(cache, result);
	return result;
#endif
}

static inline unsigned int __obj_to_index(const struct kmem_cache *cache,
					  void *addr, const void *obj)
{
	return reciprocal_divide(kasan_reset_tag(obj) - addr,
				 cache->reciprocal_size);
}

static inline unsigned int obj_to_index(const struct kmem_cache *cache,
					const struct slab *slab, const void *obj)
{
	if (is_kfence_address(obj))
		return 0;
	return __obj_to_index(cache, slab_address(slab), obj);
}

static inline void *__safec_kvmalloc_obj_start_addr_legacy(void *head)
{
	unsigned long offset;

	if (unlikely(is_vmalloc_addr(head))) {
		offset = offset_in_page(head);
	} else {
		struct slab *slab = virt_to_slab(head);

		if (!slab) {
			offset = offset_in_page(head);
		} else if (is_kfence_address(head)) {
			offset = head - kfence_object_start(head);
		} else {
			struct kmem_cache *s = slab->slab_cache;
			unsigned int idx = __obj_to_index(s, slab_address(slab), head);
#ifdef __SAFE_C__
			void *__single obj;

			__unsafe {
				obj = __unsafe_forge_single(void *,
					(unsigned long)slab_address(slab) + s->size * idx);
			}
#else
			void *obj = slab_address(slab) + s->size * idx;
#endif

			obj = fixup_red_left(s, obj);
			obj = kasan_reset_tag(obj);
			offset = kasan_reset_tag(head) - obj;
		}
	}

#ifdef __SAFE_C__
	{
		void *__single __ret;

		__unsafe {
			__ret = __unsafe_forge_single(void *,
						      (unsigned long)head - offset);
		}
		return __ret;
	}
#else
	return head - offset;
#endif
}

#ifndef __SAFE_C__
static inline void *kvmalloc_obj_start_addr(void *head)
{
	return __safec_kvmalloc_obj_start_addr_legacy(head);
}
#endif

#ifdef CONFIG_MEMCG
static inline bool cache_needs_objcg(struct kmem_cache *cache)
{
	return (cache->flags & SLAB_MAY_ACCOUNT);
}

static inline bool slab_needs_objcg(struct slab *slab)
{
#ifdef CONFIG_64BIT
#ifdef __SAFE_C__
	bool __ret;

	__unsafe { __ret = slab->obj_exts_needs_objcg; }
	return __ret;
#else
	return slab->obj_exts_needs_objcg;
#endif
#else
	return cache_needs_objcg(slab->slab_cache);
#endif
}
#else
static inline bool cache_needs_objcg(struct kmem_cache *cache)
{
	return false;
}

static inline bool slab_needs_objcg(struct slab *slab)
{
	return false;
}
#endif

static inline size_t cache_obj_ext_size(struct kmem_cache *s)
{
	size_t sz = 0;

	if (cache_needs_objcg(s))
		sz += 1;

	if (slab_obj_ext_has_codetag())
		sz += 1;

	return sizeof(struct slabobj_ext) * sz;
}

static inline size_t slab_obj_ext_size(struct slab *slab)
{
	size_t sz = 0;

	if (slab_needs_objcg(slab))
		sz += 1;

	if (slab_obj_ext_has_codetag())
		sz += 1;

	return sizeof(struct slabobj_ext) * sz;
}

#ifdef CONFIG_SLAB_OBJ_EXT
static inline unsigned long slab_obj_exts(struct slab *slab)
{
	unsigned long obj_exts = READ_ONCE(slab->obj_exts);

#ifdef CONFIG_MEMCG
	VM_BUG_ON_PAGE(obj_exts && !(obj_exts & MEMCG_DATA_OBJEXTS) &&
		       obj_exts != OBJEXTS_ALLOC_FAIL, slab_page(slab));
	VM_BUG_ON_PAGE(obj_exts & MEMCG_DATA_KMEM, slab_page(slab));
#endif

	return obj_exts & ~OBJEXTS_FLAGS_MASK;
}

static inline void get_slab_obj_exts(unsigned long obj_exts)
{
	VM_WARN_ON_ONCE(!obj_exts);
	metadata_access_enable();
}

static inline void put_slab_obj_exts(unsigned long obj_exts)
{
	metadata_access_disable();
}

#ifdef CONFIG_64BIT
static inline bool obj_exts_in_object(struct slab *slab)
{
#ifdef __SAFE_C__
	bool __ret;

	__unsafe { __ret = slab->obj_exts_in_object; }
	return __ret;
#else
	return slab->obj_exts_in_object;
#endif
}
#else
static inline bool obj_exts_in_object(struct slab *slab)
{
	return false;
}
#endif

static inline struct slabobj_ext *__safec_nullable
slab_obj_ext(struct kmem_cache *s, struct slab *slab, unsigned long obj_exts,
	     const void *obj)
{
	struct slabobj_ext *obj_ext;
	unsigned int index;
	unsigned int stride;

	VM_WARN_ON_ONCE(obj_exts != slab_obj_exts(slab));

	index = __obj_to_index(s, slab_address(slab), obj);

	if (!obj_exts_in_object(slab))
		stride = slab_obj_ext_size(slab);
	else
		stride = s->size;

#ifdef __SAFE_C__
	__unsafe {
		obj_ext = __unsafe_forge_single(struct slabobj_ext *,
			(unsigned long)kasan_reset_tag(__unsafe_forge_single(struct slabobj_ext *,
				obj_exts + index * stride)));
	}
	return obj_ext;
#else
	obj_ext = (struct slabobj_ext *)(obj_exts + index * stride);

	return kasan_reset_tag(obj_ext);
#endif
}

#ifdef CONFIG_MEMCG
static inline struct obj_cgroup *
slab_obj_ext_objcg(struct slab *slab, struct slabobj_ext *obj_ext)
{
	VM_WARN_ON_ONCE(!slab_needs_objcg(slab));

#ifdef __SAFE_C__
	{
		struct obj_cgroup *__ret;

		__unsafe { __ret = obj_ext->_objcg; }
		return __ret;
	}
#else
	return obj_ext->_objcg;
#endif
}

static inline void
slab_obj_ext_set_objcg(struct slab *slab, struct slabobj_ext *obj_ext,
		       struct obj_cgroup *objcg)
{
	VM_WARN_ON_ONCE(!slab_needs_objcg(slab));

	__unsafe { obj_ext->_objcg = objcg; }
}
#endif

#ifdef CONFIG_MEM_ALLOC_PROFILING
static inline union codetag_ref *
slab_obj_ext_codetag_ref(struct slab *slab, struct slabobj_ext *obj_ext)
{
	VM_WARN_ON_ONCE(!slab_obj_ext_has_codetag());

#ifdef __SAFE_C__
	{
		union codetag_ref *__ret;

		__unsafe {
			if (slab_needs_objcg(slab))
				obj_ext = __unsafe_forge_single(struct slabobj_ext *,
					(unsigned long)obj_ext + sizeof(*obj_ext));
			__ret = &obj_ext->_ctref;
		}
		return __ret;
	}
#else
	if (slab_needs_objcg(slab))
		obj_ext += 1;

	return &obj_ext->_ctref;
#endif
}
#endif

int alloc_slab_obj_exts(struct slab *slab, struct kmem_cache *s,
			gfp_t gfp, unsigned int alloc_flags);

#else /* CONFIG_SLAB_OBJ_EXT */

static inline unsigned long slab_obj_exts(struct slab *slab)
{
	return 0;
}

static inline struct slabobj_ext *__safec_nullable
slab_obj_ext(struct kmem_cache *s, struct slab *slab, unsigned long obj_exts,
	     const void *obj)
{
	return NULL;
}

static inline bool obj_exts_in_object(struct slab *slab)
{
	return false;
}

#endif /* CONFIG_SLAB_OBJ_EXT */

#endif /* MM_SLAB_H */

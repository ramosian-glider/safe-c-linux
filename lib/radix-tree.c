// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2001 Momchil Velikov
 * Portions Copyright (C) 2001 Christoph Hellwig
 * Copyright (C) 2005 SGI, Christoph Lameter
 * Copyright (C) 2006 Nick Piggin
 * Copyright (C) 2012 Konstantin Khlebnikov
 * Copyright (C) 2016 Intel, Matthew Wilcox
 * Copyright (C) 2016 Intel, Ross Zwisler
 */

#include <linux/bitmap.h>
#include <linux/bitops.h>
#include <linux/bug.h>
#include <linux/cpu.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/idr.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kmemleak.h>
#include <linux/percpu.h>
#include <linux/preempt.h>		/* in_interrupt() */
#include <linux/radix-tree.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/xarray.h>

#include "radix-tree.h"

#ifdef __SAFE_C__
typedef void *__single rt_entry_t;
typedef void *__single __safec_nullable rt_entry_null_t;
typedef struct radix_tree_node *__single rt_node_t;
typedef struct radix_tree_node *__single __safec_nullable rt_node_null_t;
typedef void __rcu **__single rt_slot_ptr_t;
typedef void __rcu **__single __safec_nullable rt_slot_null_ptr_t;
typedef void __rcu *_Unchecked *__safec_nullable rt_iter_slot_t;

__unsafe static __always_inline void *rt_ret_void(rt_entry_null_t p)
{
	return __unsafe_forge_single(void *, p);
}

__unsafe static __always_inline rt_node_t rt_entry_to_node_ul(unsigned long addr)
{
	return __unsafe_forge_single(struct radix_tree_node *,
				     addr & ~RADIX_TREE_INTERNAL_NODE);
}

__unsafe static __always_inline void *rt_node_to_entry_ul(unsigned long addr)
{
	return __unsafe_forge_single(void *, addr | RADIX_TREE_INTERNAL_NODE);
}

static __always_inline bool rt_is_internal_ul(unsigned long addr)
{
	return (addr & RADIX_TREE_ENTRY_MASK) == RADIX_TREE_INTERNAL_NODE;
}

__unsafe static __always_inline void *rt_node_to_void(rt_node_null_t n)
{
	return __unsafe_forge_single(void *, n);
}

__unsafe static __always_inline rt_node_null_t rt_kmem_alloc(gfp_t gfp)
{
	if (unlikely(!radix_tree_node_cachep))
		return NULL;
	return __unsafe_forge_single(
		struct radix_tree_node *,
		kmem_cache_alloc(radix_tree_node_cachep, gfp));
}

__unsafe static __always_inline void rt_kmem_free(struct radix_tree_node *node)
{
	if (unlikely(!radix_tree_node_cachep))
		return;
	kmem_cache_free(radix_tree_node_cachep, node);
}

__unsafe static __always_inline struct rcu_head *
rt_rcu_head(struct radix_tree_node *node)
{
	return &node->rcu_head;
}

__unsafe static __always_inline struct radix_tree_node *
rt_node_from_rcu(struct rcu_head *head)
{
	return container_of(head, struct radix_tree_node, rcu_head);
}

__unsafe static __always_inline struct list_head *
rt_private_list(struct radix_tree_node *node)
{
	return &node->private_list;
}

__unsafe static __always_inline rt_node_null_t
rt_slot_as_node(const struct radix_tree_node *parent, unsigned int offset)
{
	return __unsafe_forge_single(
		struct radix_tree_node *,
		rcu_dereference_raw(parent->slots[offset]));
}

__unsafe static __always_inline rt_node_null_t
rt_head_as_node(const struct radix_tree_root *root)
{
	return __unsafe_forge_single(
		struct radix_tree_node *,
		rcu_dereference_raw(root->xa_head));
}

__unsafe static __always_inline void rt_set_parent(struct radix_tree_node *node,
						   rt_node_null_t parent)
{
	node->parent = __unsafe_forge_single(struct radix_tree_node *, parent);
}

__unsafe static __always_inline void rt_set_root_head(struct radix_tree_root *root,
						      rt_node_null_t child)
{
	root->xa_head = __unsafe_forge_single(void __rcu *, child);
}

__unsafe static __always_inline void rt_clear_slot(struct radix_tree_node *node,
						   unsigned int offset)
{
	node->slots[offset] = NULL;
}

__unsafe static __always_inline void __rcu **
rt_root_slot(const struct radix_tree_root *root)
{
	return __unsafe_forge_single(
		void __rcu **, &((struct radix_tree_root *)root)->xa_head);
}

__unsafe static __always_inline void __rcu **rt_ret_slot(void __rcu **__safec_nullable s)
{
	return __unsafe_forge_single(void __rcu **, s);
}

__unsafe static __always_inline void __rcu *_Unchecked *__safec_nullable
rt_ret_unchecked_slot(void __rcu **__safec_nullable s)
{
	return __unsafe_forge_single(void __rcu *_Unchecked *, s);
}

__unsafe static __always_inline void __rcu **
rt_slot_checked(void __rcu *_Unchecked *__safec_nullable s)
{
	return __unsafe_forge_single(void __rcu **, s);
}

__unsafe static __always_inline void __rcu **rt_err_slot(long err)
{
	return __unsafe_forge_single(void __rcu **, ERR_PTR(err));
}

__unsafe static __always_inline void
rt_store_nodep(struct radix_tree_node **nodep, rt_node_null_t node)
{
	*nodep = __unsafe_forge_single(struct radix_tree_node *, node);
}

__unsafe static __always_inline void
rt_iter_set_node(struct radix_tree_iter *iter, rt_node_null_t node)
{
	iter->node = __unsafe_forge_single(struct radix_tree_node *, node);
}

__unsafe static __always_inline rt_node_t rt_ctor_node(void *arg)
{
	return __unsafe_forge_single(struct radix_tree_node *, arg);
}
#else
typedef void *rt_entry_t;
typedef void *rt_entry_null_t;
typedef struct radix_tree_node *rt_node_t;
typedef struct radix_tree_node *rt_node_null_t;
typedef void __rcu **rt_slot_ptr_t;
typedef void __rcu **rt_slot_null_ptr_t;
typedef void __rcu **rt_iter_slot_t;
#define rt_ret_void(p) (p)
#define rt_entry_to_node_ul(addr) \
	((struct radix_tree_node *)((addr) & ~RADIX_TREE_INTERNAL_NODE))
#define rt_node_to_entry_ul(addr) ((void *)((addr) | RADIX_TREE_INTERNAL_NODE))
#define rt_is_internal_ul(addr) radix_tree_is_internal_node((void *)(addr))
#define rt_node_to_void(n) ((void *)(n))
#define rt_kmem_alloc(gfp) kmem_cache_alloc(radix_tree_node_cachep, (gfp))
#define rt_kmem_free(node) kmem_cache_free(radix_tree_node_cachep, (node))
#define rt_rcu_head(node) (&(node)->rcu_head)
#define rt_node_from_rcu(head) \
	container_of((head), struct radix_tree_node, rcu_head)
#define rt_private_list(node) (&(node)->private_list)
#define rt_slot_as_node(p, off) \
	((struct radix_tree_node *)rcu_dereference_raw((p)->slots[off]))
#define rt_head_as_node(r) \
	((struct radix_tree_node *)rcu_dereference_raw((r)->xa_head))
#define rt_set_parent(n, p) ((n)->parent = (p))
#define rt_set_root_head(r, c) ((r)->xa_head = (void __rcu *)(c))
#define rt_clear_slot(n, off) ((n)->slots[off] = NULL)
#define rt_root_slot(r) ((void __rcu **)&(r)->xa_head)
#define rt_ret_slot(s) (s)
#define rt_ret_unchecked_slot(s) (s)
#define rt_slot_checked(s) (s)
#define rt_err_slot(err) ERR_PTR(err)
#define rt_store_nodep(np, n) (*(np) = (n))
#define rt_iter_set_node(it, n) ((it)->node = (n))
#define rt_ctor_node(arg) ((struct radix_tree_node *)(arg))
#endif

#define rt_is_internal(ptr) rt_is_internal_ul((unsigned long)(ptr))
#define rt_is_retry(ptr) ((unsigned long)(ptr) == (unsigned long)RADIX_TREE_RETRY)

/*
 * Radix tree node cache.
 */
__unsafe struct kmem_cache *__safec_nullable radix_tree_node_cachep;

/*
 * The radix tree is variable-height, so an insert operation not only has
 * to build the branch to its corresponding item, it also has to build the
 * branch to existing items if the size has to be increased (by
 * radix_tree_extend).
 *
 * The worst case is a zero height tree with just a single item at index 0,
 * and then inserting an item at index ULONG_MAX. This requires 2 new branches
 * of RADIX_TREE_MAX_PATH size to be created, with only the root node shared.
 * Hence:
 */
#define RADIX_TREE_PRELOAD_SIZE (RADIX_TREE_MAX_PATH * 2 - 1)

/*
 * The IDR does not have to be as high as the radix tree since it uses
 * signed integers, not unsigned longs.
 */
#define IDR_INDEX_BITS		(8 /* CHAR_BIT */ * sizeof(int) - 1)
#define IDR_MAX_PATH		(DIV_ROUND_UP(IDR_INDEX_BITS, \
						RADIX_TREE_MAP_SHIFT))
#define IDR_PRELOAD_SIZE	(IDR_MAX_PATH * 2 - 1)

/*
 * Per-cpu pool of preloaded nodes
 */
DEFINE_PER_CPU(struct radix_tree_preload, radix_tree_preloads) = {
	.lock = INIT_LOCAL_LOCK(lock),
};
EXPORT_PER_CPU_SYMBOL_GPL(radix_tree_preloads);

#define entry_to_node(ptr) rt_entry_to_node_ul((unsigned long)(ptr))
#define node_to_entry(ptr) rt_node_to_entry_ul((unsigned long)(ptr))

#define RADIX_TREE_RETRY	XA_RETRY_ENTRY

__unsafe static inline unsigned long
get_slot_offset(rt_node_null_t parent, void __rcu **slot)
{
	return parent ? slot - parent->slots : 0;
}

__unsafe static unsigned int radix_tree_descend(const struct radix_tree_node *parent,
			rt_node_null_t *nodep, unsigned long index)
{
	unsigned int offset = (index >> parent->shift) & RADIX_TREE_MAP_MASK;
	rt_node_null_t entry = rt_slot_as_node(parent, offset);

	*nodep = entry;
	return offset;
}

static inline gfp_t root_gfp_mask(const struct radix_tree_root *root)
{
	return root->xa_flags & (__GFP_BITS_MASK & ~GFP_ZONEMASK);
}

static inline void tag_set(struct radix_tree_node *node, unsigned int tag,
		int offset)
{
	__set_bit(offset, node->tags[tag]);
}

static inline void tag_clear(struct radix_tree_node *node, unsigned int tag,
		int offset)
{
	__clear_bit(offset, node->tags[tag]);
}

static inline int tag_get(const struct radix_tree_node *node, unsigned int tag,
		int offset)
{
	return test_bit(offset, node->tags[tag]);
}

static inline void root_tag_set(struct radix_tree_root *root, unsigned tag)
{
	root->xa_flags |= (__force gfp_t)(1 << (tag + ROOT_TAG_SHIFT));
}

static inline void root_tag_clear(struct radix_tree_root *root, unsigned tag)
{
	root->xa_flags &= (__force gfp_t)~(1 << (tag + ROOT_TAG_SHIFT));
}

static inline void root_tag_clear_all(struct radix_tree_root *root)
{
	root->xa_flags &= (__force gfp_t)((1 << ROOT_TAG_SHIFT) - 1);
}

static inline int root_tag_get(const struct radix_tree_root *root, unsigned tag)
{
	return (__force int)root->xa_flags & (1 << (tag + ROOT_TAG_SHIFT));
}

static inline unsigned root_tags_get(const struct radix_tree_root *root)
{
	return (__force unsigned)root->xa_flags >> ROOT_TAG_SHIFT;
}

static inline bool is_idr(const struct radix_tree_root *root)
{
	return !!(root->xa_flags & ROOT_IS_IDR);
}

/*
 * Returns 1 if any slot in the node has this tag set.
 * Otherwise returns 0.
 */
static inline int any_tag_set(const struct radix_tree_node *node,
							unsigned int tag)
{
	unsigned idx;
	for (idx = 0; idx < RADIX_TREE_TAG_LONGS; idx++) {
		if (node->tags[tag][idx])
			return 1;
	}
	return 0;
}

static inline void all_tag_set(struct radix_tree_node *node, unsigned int tag)
{
	bitmap_fill(node->tags[tag], RADIX_TREE_MAP_SIZE);
}

/**
 * radix_tree_find_next_bit - find the next set bit in a memory region
 *
 * @node: where to begin the search
 * @tag: the tag index
 * @offset: the bitnumber to start searching at
 *
 * Unrollable variant of find_next_bit() for constant size arrays.
 * Tail bits starting from size to roundup(size, BITS_PER_LONG) must be zero.
 * Returns next bit offset, or size if nothing found.
 */
static __always_inline unsigned long
radix_tree_find_next_bit(struct radix_tree_node *node, unsigned int tag,
			 unsigned long offset)
{
	const unsigned long *addr = node->tags[tag];

	if (offset < RADIX_TREE_MAP_SIZE) {
		unsigned long tmp;

		addr += offset / BITS_PER_LONG;
		tmp = *addr >> (offset % BITS_PER_LONG);
		if (tmp)
			return __ffs(tmp) + offset;
		offset = (offset + BITS_PER_LONG) & ~(BITS_PER_LONG - 1);
		while (offset < RADIX_TREE_MAP_SIZE) {
			tmp = *++addr;
			if (tmp)
				return __ffs(tmp) + offset;
			offset += BITS_PER_LONG;
		}
	}
	return RADIX_TREE_MAP_SIZE;
}

static unsigned int iter_offset(const struct radix_tree_iter *iter)
{
	return iter->index & RADIX_TREE_MAP_MASK;
}

/*
 * The maximum index which can be stored in a radix tree
 */
static inline unsigned long shift_maxindex(unsigned int shift)
{
	return (RADIX_TREE_MAP_SIZE << shift) - 1;
}

static inline unsigned long node_maxindex(const struct radix_tree_node *node)
{
	return shift_maxindex(node->shift);
}

static unsigned long next_index(unsigned long index,
				const struct radix_tree_node *node,
				unsigned long offset)
{
	return (index & ~node_maxindex(node)) + (offset << node->shift);
}

/*
 * This assumes that the caller has performed appropriate preallocation, and
 * that the caller has pinned this thread of control to the current CPU.
 */
__unsafe static rt_node_null_t
radix_tree_node_alloc(gfp_t gfp_mask, rt_node_null_t parent,
			struct radix_tree_root *root,
			unsigned int shift, unsigned int offset,
			unsigned int count, unsigned int nr_values)
{
	rt_node_null_t ret = NULL;

	/*
	 * Preload code isn't irq safe and it doesn't make sense to use
	 * preloading during an interrupt anyway as all the allocations have
	 * to be atomic. So just do normal allocation when in interrupt.
	 */
	if (!gfpflags_allow_blocking(gfp_mask) && !in_interrupt()) {
		struct radix_tree_preload *rtp;

		/*
		 * Even if the caller has preloaded, try to allocate from the
		 * cache first for the new node to get accounted to the memory
		 * cgroup.
		 */
		ret = rt_kmem_alloc(gfp_mask | __GFP_NOWARN);
		if (ret)
			goto out;

		/*
		 * Provided the caller has preloaded here, we will always
		 * succeed in getting a node here (and never reach
		 * kmem_cache_alloc)
		 */
		rtp = this_cpu_ptr(&radix_tree_preloads);
		if (rtp->nr && rtp->nodes) {
			rt_node_t pre = rtp->nodes;

			ret = pre;
			rtp->nodes = pre->parent;
			rtp->nr--;
		}
		/*
		 * Update the allocation stack trace as this is more useful
		 * for debugging.
		 */
		if (ret)
			kmemleak_update_trace(ret);
		goto out;
	}
	ret = rt_kmem_alloc(gfp_mask);
out:
	BUG_ON(rt_is_internal(ret));
	if (ret) {
		ret->shift = shift;
		ret->offset = offset;
		ret->count = count;
		ret->nr_values = nr_values;
		rt_set_parent(ret, parent);
		ret->array = root;
	}
	return ret;
}

__unsafe void radix_tree_node_rcu_free(struct rcu_head *head)
{
	struct radix_tree_node *node = rt_node_from_rcu(head);

	/*
	 * Must only free zeroed nodes into the slab.  We can be left with
	 * non-NULL entries by radix_tree_free_nodes, so clear the entries
	 * and tags here.
	 */
	memset(node->slots, 0, sizeof(node->slots));
	memset(node->tags, 0, sizeof(node->tags));
	INIT_LIST_HEAD(rt_private_list(node));

	rt_kmem_free(node);
}

static inline void
radix_tree_node_free(struct radix_tree_node *node)
{
	call_rcu(rt_rcu_head(node), radix_tree_node_rcu_free);
}

/*
 * Load up this CPU's radix_tree_node buffer with sufficient objects to
 * ensure that the addition of a single element in the tree cannot fail.  On
 * success, return zero, with preemption disabled.  On error, return -ENOMEM
 * with preemption not disabled.
 *
 * To make use of this facility, the radix tree must be initialised without
 * __GFP_DIRECT_RECLAIM being passed to INIT_RADIX_TREE().
 */
__unsafe static __must_check int __radix_tree_preload(gfp_t gfp_mask, unsigned nr)
{
	struct radix_tree_preload *rtp;
	rt_node_null_t node;
	int ret = -ENOMEM;

	/*
	 * Nodes preloaded by one cgroup can be used by another cgroup, so
	 * they should never be accounted to any particular memory cgroup.
	 */
	gfp_mask &= ~__GFP_ACCOUNT;

	local_lock(&radix_tree_preloads.lock);
	rtp = this_cpu_ptr(&radix_tree_preloads);
	while (rtp->nr < nr) {
		local_unlock(&radix_tree_preloads.lock);
		node = rt_kmem_alloc(gfp_mask);
		if (node == NULL)
			goto out;
		local_lock(&radix_tree_preloads.lock);
		rtp = this_cpu_ptr(&radix_tree_preloads);
		if (rtp->nr < nr) {
			node->parent = rtp->nodes;
			rtp->nodes = node;
			rtp->nr++;
		} else {
			rt_kmem_free(node);
		}
	}
	ret = 0;
out:
	return ret;
}

/*
 * Load up this CPU's radix_tree_node buffer with sufficient objects to
 * ensure that the addition of a single element in the tree cannot fail.  On
 * success, return zero, with preemption disabled.  On error, return -ENOMEM
 * with preemption not disabled.
 *
 * To make use of this facility, the radix tree must be initialised without
 * __GFP_DIRECT_RECLAIM being passed to INIT_RADIX_TREE().
 */
int radix_tree_preload(gfp_t gfp_mask)
{
	/* Warn on non-sensical use... */
	WARN_ON_ONCE(!gfpflags_allow_blocking(gfp_mask));
	return __radix_tree_preload(gfp_mask, RADIX_TREE_PRELOAD_SIZE);
}
EXPORT_SYMBOL(radix_tree_preload);

/*
 * The same as above function, except we don't guarantee preloading happens.
 * We do it, if we decide it helps. On success, return zero with preemption
 * disabled. On error, return -ENOMEM with preemption not disabled.
 */
int radix_tree_maybe_preload(gfp_t gfp_mask)
{
	if (gfpflags_allow_blocking(gfp_mask))
		return __radix_tree_preload(gfp_mask, RADIX_TREE_PRELOAD_SIZE);
	/* Preloading doesn't help anything with this gfp mask, skip it */
	local_lock(&radix_tree_preloads.lock);
	return 0;
}
EXPORT_SYMBOL(radix_tree_maybe_preload);

__unsafe static unsigned radix_tree_load_root(const struct radix_tree_root *root,
		rt_node_null_t *nodep, unsigned long *maxindex)
{
	rt_node_null_t node = rt_head_as_node(root);

	*nodep = node;

	if (likely(rt_is_internal(node))) {
		rt_node_t real = entry_to_node(node);
		*maxindex = node_maxindex(real);
		return real->shift + RADIX_TREE_MAP_SHIFT;
	}

	*maxindex = 0;
	return 0;
}

/*
 *	Extend a radix tree so it can store key @index.
 */
__unsafe static int radix_tree_extend(struct radix_tree_root *root, gfp_t gfp,
				unsigned long index, unsigned int shift)
{
	rt_entry_null_t entry;
	unsigned int maxshift;
	int tag;

	/* Figure out what the shift should be.  */
	maxshift = shift;
	while (index > shift_maxindex(maxshift))
		maxshift += RADIX_TREE_MAP_SHIFT;

	entry = rcu_dereference_raw(root->xa_head);
	if (!entry && (!is_idr(root) || root_tag_get(root, IDR_FREE)))
		goto out;

	do {
		rt_node_null_t node = radix_tree_node_alloc(gfp, NULL,
							root, shift, 0, 1, 0);
		if (!node)
			return -ENOMEM;

		if (is_idr(root)) {
			all_tag_set(node, IDR_FREE);
			if (!root_tag_get(root, IDR_FREE)) {
				tag_clear(node, IDR_FREE, 0);
				root_tag_set(root, IDR_FREE);
			}
		} else {
			/* Propagate the aggregated tag info to the new child */
			for (tag = 0; tag < RADIX_TREE_MAX_TAGS; tag++) {
				if (root_tag_get(root, tag))
					tag_set(node, tag, 0);
			}
		}

		BUG_ON(shift > BITS_PER_LONG);
		if (entry && radix_tree_is_internal_node(entry)) {
			entry_to_node(entry)->parent = node;
		} else if (entry && xa_is_value(entry)) {
			/* Moving a value entry root->xa_head to a node */
			node->nr_values = 1;
		}
		/*
		 * entry was already in the radix tree, so we do not need
		 * rcu_assign_pointer here
		 */
		node->slots[0] = (void __rcu *)rt_ret_void(entry);
		entry = node_to_entry(node);
		rcu_assign_pointer(root->xa_head, rt_ret_void(entry));
		shift += RADIX_TREE_MAP_SHIFT;
	} while (shift <= maxshift);
out:
	return maxshift + RADIX_TREE_MAP_SHIFT;
}

/**
 *	radix_tree_shrink    -    shrink radix tree to minimum height
 *	@root:		radix tree root
 */
__unsafe static inline bool radix_tree_shrink(struct radix_tree_root *root)
{
	bool shrunk = false;

	for (;;) {
		rt_node_null_t raw_node = rt_head_as_node(root);
		rt_node_t node;
		rt_node_null_t child;

		if (!rt_is_internal(raw_node))
			break;
		node = entry_to_node(raw_node);

		/*
		 * The candidate node has more than one child, or its child
		 * is not at the leftmost slot, we cannot shrink.
		 */
		if (node->count != 1)
			break;
		child = rt_slot_as_node(node, 0);
		if (!child)
			break;

		/*
		 * For an IDR, we must not shrink entry 0 into the root in
		 * case somebody calls idr_replace() with a pointer that
		 * appears to be an internal entry
		 */
		if (!node->shift && is_idr(root))
			break;

		if (rt_is_internal(child))
			rt_set_parent(entry_to_node(child), NULL);

		/*
		 * We don't need rcu_assign_pointer(), since we are simply
		 * moving the node from one part of the tree to another: if it
		 * was safe to dereference the old pointer to it
		 * (node->slots[0]), it will be safe to dereference the new
		 * one (root->xa_head) as far as dependent read barriers go.
		 */
		rt_set_root_head(root, child);
		if (is_idr(root) && !tag_get(node, IDR_FREE, 0))
			root_tag_clear(root, IDR_FREE);

		/*
		 * We have a dilemma here. The node's slot[0] must not be
		 * NULLed in case there are concurrent lookups expecting to
		 * find the item. However if this was a bottom-level node,
		 * then it may be subject to the slot pointer being visible
		 * to callers dereferencing it. If item corresponding to
		 * slot[0] is subsequently deleted, these callers would expect
		 * their slot to become empty sooner or later.
		 *
		 * For example, lockless pagecache will look up a slot, deref
		 * the page pointer, and if the page has 0 refcount it means it
		 * was concurrently deleted from pagecache so try the deref
		 * again. Fortunately there is already a requirement for logic
		 * to retry the entire slot lookup -- the indirect pointer
		 * problem (replacing direct root node with an indirect pointer
		 * also results in a stale slot). So tag the slot as indirect
		 * to force callers to retry.
		 */
		node->count = 0;
		if (!rt_is_internal(child)) {
			node->slots[0] = (void __rcu *)RADIX_TREE_RETRY;
		}

		WARN_ON_ONCE(!list_empty(rt_private_list(node)));
		radix_tree_node_free(node);
		shrunk = true;
	}

	return shrunk;
}

__unsafe static bool delete_node(struct radix_tree_root *root,
			rt_node_t node)
{
	bool deleted = false;

	do {
		rt_node_null_t parent;

		if (node->count) {
			if (node_to_entry(node) ==
					rcu_dereference_raw(root->xa_head))
				deleted |= radix_tree_shrink(root);
			return deleted;
		}

		parent = node->parent;
		if (parent) {
			rt_clear_slot(parent, node->offset);
			parent->count--;
		} else {
			/*
			 * Shouldn't the tags already have all been cleared
			 * by the caller?
			 */
			if (!is_idr(root))
				root_tag_clear_all(root);
			rt_set_root_head(root, NULL);
		}

		WARN_ON_ONCE(!list_empty(rt_private_list(node)));
		radix_tree_node_free(node);
		deleted = true;

		if (!parent)
			break;
		node = parent;
	} while (true);

	return deleted;
}

/**
 *	__radix_tree_create	-	create a slot in a radix tree
 *	@root:		radix tree root
 *	@index:		index key
 *	@nodep:		returns node
 *	@slotp:		returns slot
 *
 *	Create, if necessary, and return the node and slot for an item
 *	at position @index in the radix tree @root.
 *
 *	Until there is more than one item in the tree, no nodes are
 *	allocated and @root->xa_head is used as a direct slot instead of
 *	pointing to a node, in which case *@nodep will be NULL.
 *
 *	Returns -ENOMEM, or 0 for success.
 */
__unsafe static int __radix_tree_create(struct radix_tree_root *root,
		unsigned long index, rt_node_null_t *nodep,
		rt_slot_ptr_t *slotp)
{
	rt_node_null_t node = NULL, child;
	rt_slot_ptr_t slot = rt_root_slot(root);
	unsigned long maxindex;
	unsigned int shift, offset = 0;
	unsigned long max = index;
	gfp_t gfp = root_gfp_mask(root);

	shift = radix_tree_load_root(root, &child, &maxindex);

	/* Make sure the tree is high enough.  */
	if (max > maxindex) {
		int error = radix_tree_extend(root, gfp, max, shift);
		if (error < 0)
			return error;
		shift = error;
		child = rt_head_as_node(root);
	}

	while (shift > 0) {
		rt_node_t cur;

		shift -= RADIX_TREE_MAP_SHIFT;
		if (child == NULL) {
			/* Have to add a child node.  */
			rt_node_null_t alloc = radix_tree_node_alloc(
				gfp, node, root, shift, offset, 0, 0);
			if (!alloc)
				return -ENOMEM;
			rcu_assign_pointer(*slot, node_to_entry(alloc));
			if (node)
				node->count++;
			cur = alloc;
		} else if (!rt_is_internal(child)) {
			break;
		} else {
			cur = entry_to_node(child);
		}

		/* Go a level down */
		node = cur;
		offset = radix_tree_descend(cur, &child, index);
		slot = &cur->slots[offset];
	}

	if (nodep)
		rt_store_nodep(nodep, node);
	if (slotp)
		*slotp = slot;
	return 0;
}

/*
 * Free any nodes below this node.  The tree is presumed to not need
 * shrinking, and any user data in the tree is presumed to not need a
 * destructor called on it.  If we need to add a destructor, we can
 * add that functionality later.  Note that we may not clear tags or
 * slots from the tree as an RCU walker may still have a pointer into
 * this subtree.  We could replace the entries with RADIX_TREE_RETRY,
 * but we'll still have to clear those in rcu_free.
 */
__unsafe static void radix_tree_free_nodes(struct radix_tree_node *node)
{
	unsigned offset = 0;
	rt_node_t top = entry_to_node(node);
	rt_node_null_t child = top;

	for (;;) {
		rt_entry_null_t entry;

		if (!child)
			break;
		entry = rcu_dereference_raw(child->slots[offset]);
		if (entry && xa_is_node(entry) && child->shift) {
			child = entry_to_node(entry);
			offset = 0;
			continue;
		}
		offset++;
		while (child && offset == RADIX_TREE_MAP_SIZE) {
			rt_node_t old = child;
			offset = old->offset + 1;
			child = old->parent;
			WARN_ON_ONCE(!list_empty(rt_private_list(old)));
			radix_tree_node_free(old);
			if (old == top)
				return;
		}
	}
}

__unsafe static inline int insert_entries(rt_node_null_t node,
		void __rcu **slot, rt_entry_t item)
{
	if (*slot)
		return -EEXIST;
	rcu_assign_pointer(*slot, item);
	if (node) {
		node->count++;
		if (xa_is_value(item))
			node->nr_values++;
	}
	return 1;
}

/**
 *	radix_tree_insert    -    insert into a radix tree
 *	@root:		radix tree root
 *	@index:		index key
 *	@item:		item to insert
 *
 *	Insert an item into the radix tree at position @index.
 */
__unsafe int radix_tree_insert(struct radix_tree_root *root, unsigned long index,
			void *item)
{
	rt_node_null_t node;
	rt_slot_ptr_t slot;
	int error;

	BUG_ON(radix_tree_is_internal_node(item));

	error = __radix_tree_create(root, index, &node, &slot);
	if (error)
		return error;

	error = insert_entries(node, slot, item);
	if (error < 0)
		return error;

	if (node) {
		unsigned offset = get_slot_offset(node, slot);
		BUG_ON(tag_get(node, 0, offset));
		BUG_ON(tag_get(node, 1, offset));
		BUG_ON(tag_get(node, 2, offset));
	} else {
		BUG_ON(root_tags_get(root));
	}

	return 0;
}
EXPORT_SYMBOL(radix_tree_insert);

__unsafe static rt_entry_null_t rt_radix_tree_lookup(const struct radix_tree_root *root,
			  unsigned long index,
			  rt_node_null_t *__safec_nullable nodep,
			  rt_slot_null_ptr_t *__safec_nullable slotp,
			  bool *__safec_nullable valid)
{
	rt_node_null_t node, parent;
	unsigned long maxindex;
	rt_slot_ptr_t slot;

 restart:
	parent = NULL;
	slot = rt_root_slot(root);
	radix_tree_load_root(root, &node, &maxindex);
	if (index > maxindex)
		return NULL;

	while (rt_is_internal(node)) {
		rt_node_t cur = entry_to_node(node);
		unsigned offset;

		parent = cur;
		offset = radix_tree_descend(cur, &node, index);
		slot = cur->slots + offset;
		if (rt_is_retry(node))
			goto restart;
		if (cur->shift == 0)
			break;
	}

	if (valid)
		*valid = true;
	if (nodep)
		*nodep = parent;
	if (slotp)
		*slotp = slot;
	return rt_node_to_void(node);
}

/**
 *	__radix_tree_lookup	-	lookup an item in a radix tree
 *	@root:		radix tree root
 *	@index:		index key
 *	@nodep:		returns node
 *	@slotp:		returns slot
 *
 *	Lookup and return the item at position @index in the radix
 *	tree @root.
 *
 *	Until there is more than one item in the tree, no nodes are
 *	allocated and @root->xa_head is used as a direct slot instead of
 *	pointing to a node, in which case *@nodep will be NULL.
 */
__unsafe void *__radix_tree_lookup(const struct radix_tree_root *root,
			  unsigned long index, struct radix_tree_node **nodep,
			  void __rcu ***slotp)
{
	rt_node_null_t parent = NULL;
	rt_slot_null_ptr_t slot = NULL;
	bool valid = false;
	rt_entry_null_t res;

	res = rt_radix_tree_lookup(root, index, &parent, &slot, &valid);
	if (valid) {
		if (nodep)
			rt_store_nodep(nodep, parent);
		if (slotp)
			*slotp = rt_ret_slot(slot);
	}
	return rt_ret_void(res);
}

/**
 *	radix_tree_lookup_slot    -    lookup a slot in a radix tree
 *	@root:		radix tree root
 *	@index:		index key
 *
 *	Returns:  the slot corresponding to the position @index in the
 *	radix tree @root. This is useful for update-if-exists operations.
 *
 *	This function can be called under rcu_read_lock iff the slot is not
 *	modified by radix_tree_replace_slot, otherwise it must be called
 *	exclusive from other writers. Any dereference of the slot must be done
 *	using radix_tree_deref_slot.
 */
__unsafe void __rcu **radix_tree_lookup_slot(const struct radix_tree_root *root,
				unsigned long index)
{
	rt_slot_ptr_t slot;

	if (!__radix_tree_lookup(root, index, NULL, &slot))
		return rt_ret_slot(NULL);
	return slot;
}
EXPORT_SYMBOL(radix_tree_lookup_slot);

/**
 *	radix_tree_lookup    -    perform lookup operation on a radix tree
 *	@root:		radix tree root
 *	@index:		index key
 *
 *	Lookup the item at the position @index in the radix tree @root.
 *
 *	This function can be called under rcu_read_lock, however the caller
 *	must manage lifetimes of leaf nodes (eg. RCU may also be used to free
 *	them safely). No RCU barriers are required to access or modify the
 *	returned item, however.
 */
__unsafe void *radix_tree_lookup(const struct radix_tree_root *root, unsigned long index)
{
	return __radix_tree_lookup(root, index, NULL, NULL);
}
EXPORT_SYMBOL(radix_tree_lookup);

static bool node_tag_get(const struct radix_tree_root *root,
				rt_node_null_t node,
				unsigned int tag, unsigned int offset)
{
	if (node)
		return tag_get(node, tag, offset);
	return root_tag_get(root, tag);
}

/*
 * IDR users want to be able to store NULL in the tree, so if the slot isn't
 * free, don't adjust the count, even if it's transitioning between NULL and
 * non-NULL.  For the IDA, we mark slots as being IDR_FREE while they still
 * have empty bits, but it only stores NULL in slots when they're being
 * deleted.
 */
__unsafe static int calculate_count(struct radix_tree_root *root,
				rt_node_null_t node, void __rcu **slot,
				rt_entry_null_t item, rt_entry_null_t old)
{
	if (is_idr(root)) {
		unsigned offset = get_slot_offset(node, slot);
		bool free = node_tag_get(root, node, IDR_FREE, offset);
		if (!free)
			return 0;
		if (!old)
			return 1;
	}
	return !!item - !!old;
}

__unsafe static void rt_replace_slot(void __rcu **slot, rt_entry_null_t item,
		rt_node_null_t node, int count, int values)
{
	if (node && (count || values)) {
		node->count += count;
		node->nr_values += values;
	}

	rcu_assign_pointer(*slot, rt_ret_void(item));
}

__unsafe static void rt_radix_tree_replace(struct radix_tree_root *root,
			  rt_node_null_t node,
			  void __rcu **slot, rt_entry_null_t item)
{
	rt_entry_null_t old = rcu_dereference_raw(*slot);
	int values = !!(item && xa_is_value(item)) - !!(old && xa_is_value(old));
	int count = calculate_count(root, node, slot, item, old);

	/*
	 * This function supports replacing value entries and
	 * deleting entries, but that needs accounting against the
	 * node unless the slot is root->xa_head.
	 */
	WARN_ON_ONCE(!node && (slot != rt_root_slot(root)) &&
			(count || values));
	rt_replace_slot(slot, item, node, count, values);

	if (!node)
		return;

	delete_node(root, node);
}

/**
 * __radix_tree_replace		- replace item in a slot
 * @root:		radix tree root
 * @node:		pointer to tree node
 * @slot:		pointer to slot in @node
 * @item:		new item to store in the slot.
 *
 * For use with __radix_tree_lookup().  Caller must hold tree write locked
 * across slot lookup and replacement.
 */
__unsafe void __radix_tree_replace(struct radix_tree_root *root,
			  struct radix_tree_node *node,
			  void __rcu **slot, void *__safec_nullable item)
{
	rt_radix_tree_replace(root, node, slot, item);
}

/**
 * radix_tree_replace_slot	- replace item in a slot
 * @root:	radix tree root
 * @slot:	pointer to slot
 * @item:	new item to store in the slot.
 *
 * For use with radix_tree_lookup_slot() and
 * radix_tree_gang_lookup_tag_slot().  Caller must hold tree write locked
 * across slot lookup and replacement.
 *
 * NOTE: This cannot be used to switch between non-entries (empty slots),
 * regular entries, and value entries, as that requires accounting
 * inside the radix tree node. When switching from one type of entry or
 * deleting, use __radix_tree_lookup() and __radix_tree_replace() or
 * radix_tree_iter_replace().
 */
__unsafe void radix_tree_replace_slot(struct radix_tree_root *root,
			     void __rcu **slot, void *__safec_nullable item)
{
	rt_radix_tree_replace(root, NULL, slot, item);
}
EXPORT_SYMBOL(radix_tree_replace_slot);

/**
 * radix_tree_iter_replace - replace item in a slot
 * @root:	radix tree root
 * @iter:	iterator state
 * @slot:	pointer to slot
 * @item:	new item to store in the slot.
 *
 * For use with radix_tree_for_each_slot().
 * Caller must hold tree write locked.
 */
__unsafe void radix_tree_iter_replace(struct radix_tree_root *root,
				const struct radix_tree_iter *iter,
				void __rcu **slot, void *__safec_nullable item)
{
	rt_radix_tree_replace(root, iter->node, slot, item);
}

__unsafe static void node_tag_set(struct radix_tree_root *root,
				rt_node_null_t node,
				unsigned int tag, unsigned int offset)
{
	while (node) {
		if (tag_get(node, tag, offset))
			return;
		tag_set(node, tag, offset);
		offset = node->offset;
		node = node->parent;
	}

	if (!root_tag_get(root, tag))
		root_tag_set(root, tag);
}

/**
 *	radix_tree_tag_set - set a tag on a radix tree node
 *	@root:		radix tree root
 *	@index:		index key
 *	@tag:		tag index
 *
 *	Set the search tag (which must be < RADIX_TREE_MAX_TAGS)
 *	corresponding to @index in the radix tree.  From
 *	the root all the way down to the leaf node.
 *
 *	Returns the address of the tagged item.  Setting a tag on a not-present
 *	item is a bug.
 */
__unsafe void *radix_tree_tag_set(struct radix_tree_root *root,
			unsigned long index, unsigned int tag)
{
	rt_node_null_t node, parent;
	unsigned long maxindex;

	radix_tree_load_root(root, &node, &maxindex);
	BUG_ON(index > maxindex);

	while (rt_is_internal(node)) {
		rt_node_t cur = entry_to_node(node);
		unsigned offset;

		parent = cur;
		offset = radix_tree_descend(cur, &node, index);
		BUG_ON(!node);

		if (!tag_get(cur, tag, offset))
			tag_set(cur, tag, offset);
	}

	/* set the root's tag bit */
	if (!root_tag_get(root, tag))
		root_tag_set(root, tag);

	return rt_node_to_void(node);
}
EXPORT_SYMBOL(radix_tree_tag_set);

__unsafe static void node_tag_clear(struct radix_tree_root *root,
				rt_node_null_t node,
				unsigned int tag, unsigned int offset)
{
	while (node) {
		if (!tag_get(node, tag, offset))
			return;
		tag_clear(node, tag, offset);
		if (any_tag_set(node, tag))
			return;

		offset = node->offset;
		node = node->parent;
	}

	/* clear the root's tag bit */
	if (root_tag_get(root, tag))
		root_tag_clear(root, tag);
}

/**
 *	radix_tree_tag_clear - clear a tag on a radix tree node
 *	@root:		radix tree root
 *	@index:		index key
 *	@tag:		tag index
 *
 *	Clear the search tag (which must be < RADIX_TREE_MAX_TAGS)
 *	corresponding to @index in the radix tree.  If this causes
 *	the leaf node to have no tags set then clear the tag in the
 *	next-to-leaf node, etc.
 *
 *	Returns the address of the tagged item on success, else NULL.  ie:
 *	has the same return value and semantics as radix_tree_lookup().
 */
__unsafe void *radix_tree_tag_clear(struct radix_tree_root *root,
			unsigned long index, unsigned int tag)
{
	rt_node_null_t node, parent;
	unsigned long maxindex;
	int offset = 0;

	radix_tree_load_root(root, &node, &maxindex);
	if (index > maxindex)
		return rt_node_to_void(NULL);

	parent = NULL;

	while (rt_is_internal(node)) {
		rt_node_t cur = entry_to_node(node);

		parent = cur;
		offset = radix_tree_descend(cur, &node, index);
	}

	if (node)
		node_tag_clear(root, parent, tag, offset);

	return rt_node_to_void(node);
}
EXPORT_SYMBOL(radix_tree_tag_clear);

/**
  * radix_tree_iter_tag_clear - clear a tag on the current iterator entry
  * @root: radix tree root
  * @iter: iterator state
  * @tag: tag to clear
  */
__unsafe void radix_tree_iter_tag_clear(struct radix_tree_root *root,
			const struct radix_tree_iter *iter, unsigned int tag)
{
	node_tag_clear(root, iter->node, tag, iter_offset(iter));
}

/**
 * radix_tree_tag_get - get a tag on a radix tree node
 * @root:		radix tree root
 * @index:		index key
 * @tag:		tag index (< RADIX_TREE_MAX_TAGS)
 *
 * Return values:
 *
 *  0: tag not present or not set
 *  1: tag set
 *
 * Note that the return value of this function may not be relied on, even if
 * the RCU lock is held, unless tag modification and node deletion are excluded
 * from concurrency.
 */
__unsafe int radix_tree_tag_get(const struct radix_tree_root *root,
			unsigned long index, unsigned int tag)
{
	rt_node_null_t node, parent;
	unsigned long maxindex;

	if (!root_tag_get(root, tag))
		return 0;

	radix_tree_load_root(root, &node, &maxindex);
	if (index > maxindex)
		return 0;

	while (rt_is_internal(node)) {
		rt_node_t cur = entry_to_node(node);
		unsigned offset;

		parent = cur;
		offset = radix_tree_descend(cur, &node, index);

		if (!tag_get(cur, tag, offset))
			return 0;
		if (rt_is_retry(node))
			break;
	}

	return 1;
}
EXPORT_SYMBOL(radix_tree_tag_get);

/* Construct iter->tags bit-mask from node->tags[tag] array */
__unsafe static void set_iter_tags(struct radix_tree_iter *iter,
				rt_node_null_t node, unsigned offset,
				unsigned tag)
{
	unsigned tag_long = offset / BITS_PER_LONG;
	unsigned tag_bit  = offset % BITS_PER_LONG;

	if (!node) {
		iter->tags = 1;
		return;
	}

	iter->tags = node->tags[tag][tag_long] >> tag_bit;

	/* This never happens if RADIX_TREE_TAG_LONGS == 1 */
	if (tag_long < RADIX_TREE_TAG_LONGS - 1) {
		/* Pick tags from next element */
		if (tag_bit)
			iter->tags |= node->tags[tag][tag_long + 1] <<
						(BITS_PER_LONG - tag_bit);
		/* Clip chunk size, here only BITS_PER_LONG tags */
		iter->next_index = __radix_tree_iter_add(iter, BITS_PER_LONG);
	}
}

__unsafe void __rcu *_Unchecked *__safec_nullable radix_tree_iter_resume(
					void __rcu **slot,
					struct radix_tree_iter *iter)
{
	iter->index = __radix_tree_iter_add(iter, 1);
	iter->next_index = iter->index;
	iter->tags = 0;
	return NULL;
}
EXPORT_SYMBOL(radix_tree_iter_resume);

/**
 * radix_tree_next_chunk - find next chunk of slots for iteration
 *
 * @root:	radix tree root
 * @iter:	iterator state
 * @flags:	RADIX_TREE_ITER_* flags and tag index
 * Returns:	pointer to chunk first slot, or NULL if iteration is over
 */
__unsafe void __rcu *_Unchecked *__safec_nullable radix_tree_next_chunk(
			     const struct radix_tree_root *root,
			     struct radix_tree_iter *iter, unsigned flags)
{
	unsigned tag = flags & RADIX_TREE_ITER_TAG_MASK;
	rt_node_null_t node, child;
	rt_node_t cur;
	unsigned long index, offset, maxindex;

	if ((flags & RADIX_TREE_ITER_TAGGED) && !root_tag_get(root, tag))
		return NULL;

	/*
	 * Catch next_index overflow after ~0UL. iter->index never overflows
	 * during iterating; it can be zero only at the beginning.
	 * And we cannot overflow iter->next_index in a single step,
	 * because RADIX_TREE_MAP_SHIFT < BITS_PER_LONG.
	 *
	 * This condition also used by radix_tree_next_slot() to stop
	 * contiguous iterating, and forbid switching to the next chunk.
	 */
	index = iter->next_index;
	if (!index && iter->index)
		return NULL;

 restart:
	radix_tree_load_root(root, &child, &maxindex);
	if (index > maxindex)
		return NULL;
	if (!child)
		return NULL;

	if (!rt_is_internal(child)) {
		/* Single-slot tree */
		iter->index = index;
		iter->next_index = maxindex + 1;
		iter->tags = 1;
		rt_iter_set_node(iter, NULL);
		return rt_ret_unchecked_slot(rt_root_slot(root));
	}

	do {
		cur = entry_to_node(child);
		node = cur;
		offset = radix_tree_descend(cur, &child, index);

		if ((flags & RADIX_TREE_ITER_TAGGED) ?
				!tag_get(cur, tag, offset) : !child) {
			/* Hole detected */
			if (flags & RADIX_TREE_ITER_CONTIG)
				return NULL;

			if (flags & RADIX_TREE_ITER_TAGGED)
				offset = radix_tree_find_next_bit(cur, tag,
						offset + 1);
			else
				while (++offset	< RADIX_TREE_MAP_SIZE) {
					rt_entry_null_t slot = rcu_dereference_raw(
							cur->slots[offset]);
					if (slot)
						break;
				}
			index &= ~node_maxindex(cur);
			index += offset << cur->shift;
			/* Overflow after ~0UL */
			if (!index)
				return NULL;
			if (offset == RADIX_TREE_MAP_SIZE)
				goto restart;
			child = rt_slot_as_node(cur, offset);
		}

		if (!child)
			goto restart;
		if (rt_is_retry(child))
			break;
	} while (cur->shift && rt_is_internal(child));

	/* Update the iterator state */
	iter->index = (index &~ node_maxindex(cur)) | offset;
	iter->next_index = (index | node_maxindex(cur)) + 1;
	iter->node = cur;

	if (flags & RADIX_TREE_ITER_TAGGED)
		set_iter_tags(iter, cur, offset, tag);

	return rt_ret_unchecked_slot(cur->slots + offset);
}
EXPORT_SYMBOL(radix_tree_next_chunk);

/**
 *	radix_tree_gang_lookup - perform multiple lookup on a radix tree
 *	@root:		radix tree root
 *	@results:	where the results of the lookup are placed
 *	@first_index:	start the lookup from this key
 *	@max_items:	place up to this many items at *results
 *
 *	Performs an index-ascending scan of the tree for present items.  Places
 *	them at *@results and returns the number of items which were placed at
 *	*@results.
 *
 *	The implementation is naive.
 *
 *	Like radix_tree_lookup, radix_tree_gang_lookup may be called under
 *	rcu_read_lock. In this case, rather than the returned results being
 *	an atomic snapshot of the tree at a single point in time, the
 *	semantics of an RCU protected gang lookup are as though multiple
 *	radix_tree_lookups have been issued in individual locks, and results
 *	stored in 'results'.
 */
__unsafe unsigned int
radix_tree_gang_lookup(const struct radix_tree_root *root, void **results,
			unsigned long first_index, unsigned int max_items)
{
	struct radix_tree_iter iter;
	rt_iter_slot_t slot;
#ifdef __SAFE_C__
	void *__single *__bidi_indexable safe_results;
#else
	void **safe_results = results;
#endif
	unsigned int ret = 0;

	if (unlikely(!max_items))
		return 0;

#ifdef __SAFE_C__
	safe_results = __unsafe_forge_bidi_indexable(
		void *__single *, results,
		(size_t)max_items * sizeof(void *));
#endif
	radix_tree_for_each_slot(slot, root, &iter, first_index) {
		rt_entry_null_t item;

		if (!slot)
			continue;
		item = rcu_dereference_raw(*slot);
		if (!item)
			continue;
		if (radix_tree_is_internal_node(item)) {
			slot = radix_tree_iter_retry(&iter);
			continue;
		}
		safe_results[ret] = item;
		if (++ret == max_items)
			break;
	}

	return ret;
}
EXPORT_SYMBOL(radix_tree_gang_lookup);

/**
 *	radix_tree_gang_lookup_tag - perform multiple lookup on a radix tree
 *	                             based on a tag
 *	@root:		radix tree root
 *	@results:	where the results of the lookup are placed
 *	@first_index:	start the lookup from this key
 *	@max_items:	place up to this many items at *results
 *	@tag:		the tag index (< RADIX_TREE_MAX_TAGS)
 *
 *	Performs an index-ascending scan of the tree for present items which
 *	have the tag indexed by @tag set.  Places the items at *@results and
 *	returns the number of items which were placed at *@results.
 */
__unsafe unsigned int
radix_tree_gang_lookup_tag(const struct radix_tree_root *root, void **results,
		unsigned long first_index, unsigned int max_items,
		unsigned int tag)
{
	struct radix_tree_iter iter;
	rt_iter_slot_t slot;
#ifdef __SAFE_C__
	void *__single *__bidi_indexable safe_results;
#else
	void **safe_results = results;
#endif
	unsigned int ret = 0;

	if (unlikely(!max_items))
		return 0;

#ifdef __SAFE_C__
	safe_results = __unsafe_forge_bidi_indexable(
		void *__single *, results,
		(size_t)max_items * sizeof(void *));
#endif
	radix_tree_for_each_tagged(slot, root, &iter, first_index, tag) {
		rt_entry_null_t item;

		if (!slot)
			continue;
		item = rcu_dereference_raw(*slot);
		if (!item)
			continue;
		if (radix_tree_is_internal_node(item)) {
			slot = radix_tree_iter_retry(&iter);
			continue;
		}
		safe_results[ret] = item;
		if (++ret == max_items)
			break;
	}

	return ret;
}
EXPORT_SYMBOL(radix_tree_gang_lookup_tag);

/**
 *	radix_tree_gang_lookup_tag_slot - perform multiple slot lookup on a
 *					  radix tree based on a tag
 *	@root:		radix tree root
 *	@results:	where the results of the lookup are placed
 *	@first_index:	start the lookup from this key
 *	@max_items:	place up to this many items at *results
 *	@tag:		the tag index (< RADIX_TREE_MAX_TAGS)
 *
 *	Performs an index-ascending scan of the tree for present items which
 *	have the tag indexed by @tag set.  Places the slots at *@results and
 *	returns the number of slots which were placed at *@results.
 */
__unsafe unsigned int
radix_tree_gang_lookup_tag_slot(const struct radix_tree_root *root,
		void __rcu ***results, unsigned long first_index,
		unsigned int max_items, unsigned int tag)
{
	struct radix_tree_iter iter;
	rt_iter_slot_t slot;
#ifdef __SAFE_C__
	void __rcu **__single *__bidi_indexable safe_results;
#else
	void __rcu ***safe_results = results;
#endif
	unsigned int ret = 0;

	if (unlikely(!max_items))
		return 0;

#ifdef __SAFE_C__
	safe_results = __unsafe_forge_bidi_indexable(
		void __rcu **__single *, results,
		(size_t)max_items * sizeof(void __rcu **));
#endif
	radix_tree_for_each_tagged(slot, root, &iter, first_index, tag) {
		safe_results[ret] = rt_slot_checked(slot);
		if (++ret == max_items)
			break;
	}

	return ret;
}
EXPORT_SYMBOL(radix_tree_gang_lookup_tag_slot);

__unsafe static bool __radix_tree_delete(struct radix_tree_root *root,
				rt_node_null_t node, void __rcu **slot)
{
	rt_entry_null_t old = rcu_dereference_raw(*slot);
	int values = (old && xa_is_value(old)) ? -1 : 0;
	unsigned offset = get_slot_offset(node, slot);
	int tag;

	if (is_idr(root))
		node_tag_set(root, node, IDR_FREE, offset);
	else
		for (tag = 0; tag < RADIX_TREE_MAX_TAGS; tag++)
			node_tag_clear(root, node, tag, offset);

	rt_replace_slot(slot, NULL, node, -1, values);
	return node && delete_node(root, node);
}

/**
 * radix_tree_iter_delete - delete the entry at this iterator position
 * @root: radix tree root
 * @iter: iterator state
 * @slot: pointer to slot
 *
 * Delete the entry at the position currently pointed to by the iterator.
 * This may result in the current node being freed; if it is, the iterator
 * is advanced so that it will not reference the freed memory.  This
 * function may be called without any locking if there are no other threads
 * which can access this tree.
 */
__unsafe void radix_tree_iter_delete(struct radix_tree_root *root,
				struct radix_tree_iter *iter, void __rcu **slot)
{
	if (__radix_tree_delete(root, iter->node, slot))
		iter->index = iter->next_index;
}
EXPORT_SYMBOL(radix_tree_iter_delete);

__unsafe static rt_entry_null_t rt_delete_item(struct radix_tree_root *root,
			     unsigned long index, rt_entry_null_t item)
{
	rt_node_null_t node = NULL;
	rt_slot_null_ptr_t slot = NULL;
	rt_entry_null_t entry;

	entry = rt_radix_tree_lookup(root, index, &node, &slot, NULL);
	if (!slot)
		return NULL;
	if (!entry && (!is_idr(root) || node_tag_get(root, node, IDR_FREE,
						get_slot_offset(node, slot))))
		return NULL;

	if (item && entry != item)
		return NULL;

	__radix_tree_delete(root, node, slot);

	return entry;
}

/**
 * radix_tree_delete_item - delete an item from a radix tree
 * @root: radix tree root
 * @index: index key
 * @item: expected item
 *
 * Remove @item at @index from the radix tree rooted at @root.
 *
 * Return: the deleted entry, or %NULL if it was not present
 * or the entry at the given @index was not @item.
 */
__unsafe void *radix_tree_delete_item(struct radix_tree_root *root,
			     unsigned long index, void *item)
{
	return rt_ret_void(rt_delete_item(root, index, item));
}
EXPORT_SYMBOL(radix_tree_delete_item);

/**
 * radix_tree_delete - delete an entry from a radix tree
 * @root: radix tree root
 * @index: index key
 *
 * Remove the entry at @index from the radix tree rooted at @root.
 *
 * Return: The deleted entry, or %NULL if it was not present.
 */
__unsafe void *radix_tree_delete(struct radix_tree_root *root, unsigned long index)
{
	return rt_ret_void(rt_delete_item(root, index, NULL));
}
EXPORT_SYMBOL(radix_tree_delete);

/**
 *	radix_tree_tagged - test whether any items in the tree are tagged
 *	@root:		radix tree root
 *	@tag:		tag to test
 */
int radix_tree_tagged(const struct radix_tree_root *root, unsigned int tag)
{
	return root_tag_get(root, tag);
}
EXPORT_SYMBOL(radix_tree_tagged);

/**
 * idr_preload - preload for idr_alloc()
 * @gfp_mask: allocation mask to use for preloading
 *
 * Preallocate memory to use for the next call to idr_alloc().  This function
 * returns with preemption disabled.  It will be enabled by idr_preload_end().
 */
void idr_preload(gfp_t gfp_mask)
{
	if (__radix_tree_preload(gfp_mask, IDR_PRELOAD_SIZE))
		local_lock(&radix_tree_preloads.lock);
}
EXPORT_SYMBOL(idr_preload);

__unsafe void __rcu **idr_get_free(struct radix_tree_root *root,
			      struct radix_tree_iter *iter, gfp_t gfp,
			      unsigned long max)
{
	rt_node_null_t node = NULL, child;
	rt_slot_ptr_t slot = rt_root_slot(root);
	unsigned long maxindex, start = iter->next_index;
	unsigned int shift, offset = 0;

 grow:
	shift = radix_tree_load_root(root, &child, &maxindex);
	if (!radix_tree_tagged(root, IDR_FREE))
		start = max(start, maxindex + 1);
	if (start > max)
		return rt_err_slot(-ENOSPC);

	if (start > maxindex) {
		int error = radix_tree_extend(root, gfp, start, shift);
		if (error < 0)
			return rt_err_slot(error);
		shift = error;
		child = rt_head_as_node(root);
	}
	if (start == 0 && shift == 0)
		shift = RADIX_TREE_MAP_SHIFT;

	while (shift) {
		rt_node_t cur;

		shift -= RADIX_TREE_MAP_SHIFT;
		if (child == NULL) {
			/* Have to add a child node.  */
			rt_node_null_t alloc = radix_tree_node_alloc(
				gfp, node, root, shift, offset, 0, 0);
			if (!alloc)
				return rt_err_slot(-ENOMEM);
			all_tag_set(alloc, IDR_FREE);
			rcu_assign_pointer(*slot, node_to_entry(alloc));
			if (node)
				node->count++;
			cur = alloc;
		} else if (!rt_is_internal(child)) {
			break;
		} else {
			cur = entry_to_node(child);
		}

		node = cur;
		offset = radix_tree_descend(cur, &child, start);
		if (!tag_get(cur, IDR_FREE, offset)) {
			rt_node_t p = cur;

			offset = radix_tree_find_next_bit(cur, IDR_FREE,
							offset + 1);
			start = next_index(start, cur, offset);
			if (start > max || start == 0)
				return rt_err_slot(-ENOSPC);
			while (offset == RADIX_TREE_MAP_SIZE) {
				rt_node_null_t pp = p->parent;

				offset = p->offset + 1;
				if (!pp)
					goto grow;
				p = pp;
				shift = p->shift;
			}
			node = p;
			child = rt_slot_as_node(p, offset);
			slot = &p->slots[offset];
		} else {
			slot = &cur->slots[offset];
		}
	}

	iter->index = start;
	if (node)
		iter->next_index = 1 + min(max, (start | node_maxindex(node)));
	else
		iter->next_index = 1;
	rt_iter_set_node(iter, node);
	set_iter_tags(iter, node, offset, IDR_FREE);

	return slot;
}

/**
 * idr_destroy - release all internal memory from an IDR
 * @idr: idr handle
 *
 * After this function is called, the IDR is empty, and may be reused or
 * the data structure containing it may be freed.
 *
 * A typical clean-up sequence for objects stored in an idr tree will use
 * idr_for_each() to free all objects, if necessary, then idr_destroy() to
 * free the memory used to keep track of those objects.
 */
__unsafe void idr_destroy(struct idr *idr)
{
	rt_node_null_t node = rt_head_as_node(&idr->idr_rt);
	if (rt_is_internal(node))
		radix_tree_free_nodes(entry_to_node(node));
	rt_set_root_head(&idr->idr_rt, NULL);
	root_tag_set(&idr->idr_rt, IDR_FREE);
}
EXPORT_SYMBOL(idr_destroy);

__unsafe static void
radix_tree_node_ctor(void *arg)
{
	rt_node_t node = rt_ctor_node(arg);

	memset(node, 0, sizeof(*node));
	INIT_LIST_HEAD(rt_private_list(node));
}

__unsafe static int radix_tree_cpu_dead(unsigned int cpu)
{
	struct radix_tree_preload *rtp;

	/* Free per-cpu pool of preloaded nodes */
	rtp = &per_cpu(radix_tree_preloads, cpu);
	while (rtp->nr && rtp->nodes) {
		rt_node_t node = rtp->nodes;

		rtp->nodes = node->parent;
		rt_kmem_free(node);
		rtp->nr--;
	}
	return 0;
}

__unsafe static __always_inline void rt_radix_tree_init_impl(void)
{
	int ret;

	BUILD_BUG_ON(RADIX_TREE_MAX_TAGS + __GFP_BITS_SHIFT > 32);
	BUILD_BUG_ON(ROOT_IS_IDR & ~GFP_ZONEMASK);
	BUILD_BUG_ON(XA_CHUNK_SIZE > 255);
	radix_tree_node_cachep = kmem_cache_create("radix_tree_node",
			sizeof(struct radix_tree_node), 0,
			SLAB_PANIC | SLAB_RECLAIM_ACCOUNT,
			radix_tree_node_ctor);
	ret = cpuhp_setup_state_nocalls(CPUHP_RADIX_DEAD, "lib/radix:dead",
					NULL, radix_tree_cpu_dead);
	WARN_ON(ret < 0);
}

void __init radix_tree_init(void)
{
	rt_radix_tree_init_impl();
}

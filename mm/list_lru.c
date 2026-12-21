// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2013 Red Hat, Inc. and Parallels Inc. All rights reserved.
 * Authors: David Chinner and Glauber Costa
 *
 * Generic LRU infrastructure
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/list_lru.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/memcontrol.h>
#include "slab.h"
#include "internal.h"

struct safec_memcg_slot {
	struct mem_cgroup *_Unchecked p;
};

__unsafe static inline struct list_lru_node *
__list_lru_node(struct list_lru *lru, int nid)
{
	struct list_lru_node *__bidi_indexable nodes;

	nodes = __unsafe_forge_bidi_indexable(struct list_lru_node *,
		lru->node, (size_t)nr_node_ids * sizeof(*lru->node));
	return &nodes[nid];
}

__unsafe static inline int __safec_virt_to_nid(struct list_head *p)
{
	return page_to_nid(virt_to_page(p));
}

__unsafe static inline void __safec_bug(void)
{
	BUG();
}

__unsafe static inline bool
__safec_list_lru_add_virt(struct list_lru *lru, struct list_head *item, int nid)
{
	return list_lru_add(lru, item, nid, mem_cgroup_from_virt(item));
}

__unsafe static inline bool
__safec_list_lru_del_virt(struct list_lru *lru, struct list_head *item, int nid)
{
	return list_lru_del(lru, item, nid, mem_cgroup_from_virt(item));
}

struct safec_lru_one_box {
	struct list_lru_one *_Unchecked __safec_nullable l;
};

static inline void
__safec_lru_box_set(struct safec_lru_one_box *box, struct list_lru_one *l)
{
	box->l = l;
}

static inline bool
__safec_list_lru_add_box(struct list_lru *lru, struct safec_lru_one_box *box,
			 struct list_head *item, int nid,
			 struct mem_cgroup *memcg)
{
	__unsafe { return __list_lru_add(lru, box->l, item, nid, memcg); }
}

static inline bool
__safec_list_lru_del_box(struct list_lru *lru, struct safec_lru_one_box *box,
			 struct list_head *item, int nid)
{
	__unsafe { return __list_lru_del(lru, box->l, item, nid); }
}

static inline void
__safec_list_lru_unlock_box(struct safec_lru_one_box *box, bool irq)
{
	__unsafe {
		if (irq)
			list_lru_unlock_irq(box->l);
		else
			list_lru_unlock(box->l);
	}
}

struct safec_lru_walk_iter {
	struct list_head *_Unchecked head;
	struct list_head *_Unchecked cur;
	struct list_head *_Unchecked next;
};

static inline struct list_head *__safec_nullable
__safec_walk_start(struct safec_lru_walk_iter *it, struct list_lru_one *l)
{
	__unsafe {
		it->head = &l->list;
		it->cur = l->list.next;
		it->next = it->cur->next;
		if (it->cur == it->head)
			return NULL;
		return it->cur;
	}
}

static inline struct list_head *__safec_nullable
__safec_walk_next(struct safec_lru_walk_iter *it)
{
	__unsafe {
		it->cur = it->next;
		it->next = it->cur->next;
		if (it->cur == it->head)
			return NULL;
		return it->cur;
	}
}

static inline struct list_lru_node *_Unchecked
__safec_lru_node_unchecked(struct list_lru *lru, int nid)
{
	return __list_lru_node(lru, nid);
}

static inline void
__safec_lru_move_tail(struct list_head *item, struct list_lru_one *l)
{
	list_move_tail(item, &l->list);
}

static inline void lock_list_lru(struct list_lru_one *l, bool irq,
				 unsigned long *__safec_nullable irq_flags)
{
	if (irq_flags)
		spin_lock_irqsave(&l->lock, *irq_flags);
	else if (irq)
		spin_lock_irq(&l->lock);
	else
		spin_lock(&l->lock);
}

static inline void unlock_list_lru(struct list_lru_one *l, bool irq_off,
				   unsigned long *__safec_nullable irq_flags)
{
	if (irq_flags)
		spin_unlock_irqrestore(&l->lock, *irq_flags);
	else if (irq_off)
		spin_unlock_irq(&l->lock);
	else
		spin_unlock(&l->lock);
}

#ifdef CONFIG_MEMCG
static LIST_HEAD(memcg_list_lrus);
static DEFINE_MUTEX(list_lrus_mutex);

static inline bool list_lru_memcg_aware(struct list_lru *lru)
{
	return lru->memcg_aware;
}

static void list_lru_register(struct list_lru *lru)
{
	if (!list_lru_memcg_aware(lru))
		return;

	mutex_lock(&list_lrus_mutex);
	list_add(&lru->list, &memcg_list_lrus);
	mutex_unlock(&list_lrus_mutex);
}

static void list_lru_unregister(struct list_lru *lru)
{
	if (!list_lru_memcg_aware(lru))
		return;

	mutex_lock(&list_lrus_mutex);
	list_del(&lru->list);
	mutex_unlock(&list_lrus_mutex);
}

static int lru_shrinker_id(struct list_lru *lru)
{
	return lru->shrinker_id;
}

static inline struct list_lru_one *
list_lru_from_memcg(struct list_lru *lru, int nid, struct mem_cgroup *memcg)
{
	int idx = memcg_kmem_id(memcg);

	if (list_lru_memcg_aware(lru) && idx >= 0) {
		struct list_lru_memcg *mlru = xa_load(&lru->xa, idx);

		/* Lists at a reused index belong to another memcg. */
		return mlru && mlru->memcg == memcg ? &mlru->node[nid] : NULL;
	}
	return &lru->node[nid].lru;
}

static inline struct list_lru_one *
lock_list_lru_of_memcg_slot(struct list_lru *lru, int nid,
			    struct safec_memcg_slot *slot, bool irq,
			    unsigned long *irq_flags, bool skip_empty)
{
	struct list_lru_one *l;
	struct mem_cgroup *memcg;

	rcu_read_lock();
again:
	__unsafe { memcg = slot->p; }
	l = list_lru_from_memcg(lru, nid, memcg);
	if (likely(l)) {
		lock_list_lru(l, irq, irq_flags);
		if (likely(READ_ONCE(l->nr_items) != LONG_MIN)) {
			rcu_read_unlock();
			return l;
		}
		unlock_list_lru(l, irq, irq_flags);
	}
	/*
	 * Caller may simply bail out if raced with reparenting or
	 * may iterate through the list_lru and expect empty slots.
	 */
	if (skip_empty) {
		rcu_read_unlock();
		return NULL;
	}
	VM_WARN_ON(!css_is_dying(&memcg->css));
	__unsafe { slot->p = parent_mem_cgroup(memcg); }
	goto again;
}

static inline struct list_lru_one *
lock_list_lru_of_memcg(struct list_lru *lru, int nid,
		       struct mem_cgroup *_Unchecked *memcg, bool irq,
		       unsigned long *irq_flags, bool skip_empty)
{
	struct safec_memcg_slot slot;
	struct list_lru_one *l;

	__unsafe { slot.p = *memcg; }
	l = lock_list_lru_of_memcg_slot(lru, nid, &slot, irq, irq_flags, skip_empty);
	__unsafe { *memcg = slot.p; }
	return l;
}
#else
static void list_lru_register(struct list_lru *lru)
{
}

static void list_lru_unregister(struct list_lru *lru)
{
}

static int lru_shrinker_id(struct list_lru *lru)
{
	return -1;
}

static inline bool list_lru_memcg_aware(struct list_lru *lru)
{
	return false;
}

static inline struct list_lru_one *
list_lru_from_memcg(struct list_lru *lru, int nid, struct mem_cgroup *memcg)
{
	return &__list_lru_node(lru, nid)->lru;
}

static inline struct list_lru_one *
lock_list_lru_of_memcg_slot(struct list_lru *lru, int nid,
			    struct safec_memcg_slot *slot, bool irq,
			    unsigned long *__safec_nullable irq_flags,
			    bool skip_empty)
{
	struct list_lru_one *l = &__list_lru_node(lru, nid)->lru;

	lock_list_lru(l, irq, irq_flags);

	return l;
}

static inline struct list_lru_one *
lock_list_lru_of_memcg(struct list_lru *lru, int nid,
		       struct mem_cgroup *_Unchecked *memcg, bool irq,
		       unsigned long *__safec_nullable irq_flags,
		       bool skip_empty)
{
	struct list_lru_one *l = &__list_lru_node(lru, nid)->lru;

	lock_list_lru(l, irq, irq_flags);

	return l;
}
#endif /* CONFIG_MEMCG */

struct list_lru_one *list_lru_lock(struct list_lru *lru, int nid,
				   struct mem_cgroup *_Unchecked *memcg)
{
	return lock_list_lru_of_memcg(lru, nid, memcg, /*irq=*/false,
				      /*irq_flags=*/NULL, /*skip_empty=*/false);
}

void list_lru_unlock(struct list_lru_one *l)
{
	unlock_list_lru(l, /*irq_off=*/false, /*irq_flags=*/NULL);
}

struct list_lru_one *list_lru_lock_irq(struct list_lru *lru, int nid,
				       struct mem_cgroup *_Unchecked *memcg)
{
	return lock_list_lru_of_memcg(lru, nid, memcg, /*irq=*/true,
				      /*irq_flags=*/NULL, /*skip_empty=*/false);
}

void list_lru_unlock_irq(struct list_lru_one *l)
{
	unlock_list_lru(l, /*irq_off=*/true, /*irq_flags=*/NULL);
}

struct list_lru_one *list_lru_lock_irqsave(struct list_lru *lru, int nid,
					   struct mem_cgroup *_Unchecked *memcg,
					   unsigned long *flags)
{
	return lock_list_lru_of_memcg(lru, nid, memcg, /*irq=*/true,
				      /*irq_flags=*/flags, /*skip_empty=*/false);
}

void list_lru_unlock_irqrestore(struct list_lru_one *l, unsigned long *flags)
{
	unlock_list_lru(l, /*irq_off=*/true, /*irq_flags=*/flags);
}

bool __list_lru_add(struct list_lru *lru, struct list_lru_one *l,
		    struct list_head *item, int nid,
		    struct mem_cgroup *memcg)
{
	if (list_empty(item)) {
		list_add_tail(item, &l->list);
		/*
		 * Set shrinker bit on the memcg that owns the locked
		 * sublist - lock_list_lru_of_memcg() may have walked up
		 * past a dying memcg, and the bit must be set there.
		 */
		if (!l->nr_items++)
			set_shrinker_bit(memcg, nid, lru_shrinker_id(lru));
		atomic_long_inc(&__list_lru_node(lru, nid)->nr_items);
		return true;
	}
	return false;
}
EXPORT_SYMBOL_GPL(list_lru_add);

bool __list_lru_del(struct list_lru *lru, struct list_lru_one *l,
		    struct list_head *item, int nid)
{
	if (!list_empty(item)) {
		list_del_init(item);
		l->nr_items--;
		atomic_long_dec(&__list_lru_node(lru, nid)->nr_items);
		return true;
	}
	return false;
}

/* The caller must ensure the memcg lifetime. */
bool list_lru_add(struct list_lru *lru, struct list_head *item, int nid,
		  struct mem_cgroup *memcg)
{
	struct safec_memcg_slot slot = { .p = memcg };
	struct safec_lru_one_box box = {};
	bool ret;

	__safec_lru_box_set(&box, lock_list_lru_of_memcg_slot(lru, nid, &slot,
				/*irq=*/false, /*irq_flags=*/NULL,
				/*skip_empty=*/false));
	__unsafe { memcg = slot.p; }
	ret = __safec_list_lru_add_box(lru, &box, item, nid, memcg);
	__safec_list_lru_unlock_box(&box, false);
	return ret;
}

bool list_lru_add_irq(struct list_lru *lru, struct list_head *item,
		      int nid, struct mem_cgroup *memcg)
{
	struct safec_memcg_slot slot = { .p = memcg };
	struct safec_lru_one_box box = {};
	bool ret;

	__safec_lru_box_set(&box, lock_list_lru_of_memcg_slot(lru, nid, &slot,
				/*irq=*/true, /*irq_flags=*/NULL,
				/*skip_empty=*/false));
	__unsafe { memcg = slot.p; }
	ret = __safec_list_lru_add_box(lru, &box, item, nid, memcg);
	__safec_list_lru_unlock_box(&box, true);
	return ret;
}

bool list_lru_add_obj(struct list_lru *lru, struct list_head *item)
{
	bool ret;
	int nid = __safec_virt_to_nid(item);

	if (list_lru_memcg_aware(lru)) {
		rcu_read_lock();
		ret = __safec_list_lru_add_virt(lru, item, nid);
		rcu_read_unlock();
	} else {
#ifdef __SAFE_C__
		__unsafe { ret = list_lru_add(lru, item, nid, 0); }
#else
		ret = list_lru_add(lru, item, nid, NULL);
#endif
	}

	return ret;
}
EXPORT_SYMBOL_GPL(list_lru_add_obj);

/* The caller must ensure the memcg lifetime. */
bool list_lru_del(struct list_lru *lru, struct list_head *item, int nid,
		  struct mem_cgroup *memcg)
{
	struct safec_memcg_slot slot = { .p = memcg };
	struct safec_lru_one_box box = {};
	bool ret;

	__safec_lru_box_set(&box, lock_list_lru_of_memcg_slot(lru, nid, &slot,
				/*irq=*/false, /*irq_flags=*/NULL,
				/*skip_empty=*/false));
	ret = __safec_list_lru_del_box(lru, &box, item, nid);
	__safec_list_lru_unlock_box(&box, false);
	return ret;
}

bool list_lru_del_obj(struct list_lru *lru, struct list_head *item)
{
	bool ret;
	int nid = __safec_virt_to_nid(item);

	if (list_lru_memcg_aware(lru)) {
		rcu_read_lock();
		ret = __safec_list_lru_del_virt(lru, item, nid);
		rcu_read_unlock();
	} else {
#ifdef __SAFE_C__
		__unsafe { ret = list_lru_del(lru, item, nid, 0); }
#else
		ret = list_lru_del(lru, item, nid, NULL);
#endif
	}

	return ret;
}
EXPORT_SYMBOL_GPL(list_lru_del_obj);

void list_lru_isolate(struct list_lru_one *list, struct list_head *item)
{
	list_del_init(item);
	list->nr_items--;
}
EXPORT_SYMBOL_GPL(list_lru_isolate);

void list_lru_isolate_move(struct list_lru_one *list, struct list_head *item,
			   struct list_head *head)
{
	list_move(item, head);
	list->nr_items--;
}
EXPORT_SYMBOL_GPL(list_lru_isolate_move);

unsigned long list_lru_count_one(struct list_lru *lru,
				 int nid, struct mem_cgroup *memcg)
{
	struct list_lru_one *l;
	long count;

	rcu_read_lock();
	l = list_lru_from_memcg(lru, nid, memcg);
	count = l ? READ_ONCE(l->nr_items) : 0;
	rcu_read_unlock();

	if (unlikely(count < 0))
		count = 0;

	return count;
}
EXPORT_SYMBOL_GPL(list_lru_count_one);

unsigned long list_lru_count_node(struct list_lru *lru, int nid)
{
	struct list_lru_node *nlru;

	nlru = __list_lru_node(lru, nid);
	return atomic_long_read(&nlru->nr_items);
}
EXPORT_SYMBOL_GPL(list_lru_count_node);

static unsigned long
__list_lru_walk_one(struct list_lru *lru, int nid, struct mem_cgroup *memcg,
		    list_lru_walk_cb isolate, void *cb_arg,
		    unsigned long *nr_to_walk, bool irq_off)
{
	struct list_lru_node *_Unchecked nlru = __safec_lru_node_unchecked(lru, nid);
	struct safec_memcg_slot slot = { .p = memcg };
	struct safec_lru_walk_iter walk;
	struct list_lru_one *l = NULL;
	struct list_head *item;
	unsigned long isolated = 0;

restart:
	l = lock_list_lru_of_memcg_slot(lru, nid, &slot, /*irq=*/irq_off,
					/*irq_flags=*/NULL, /*skip_empty=*/true);
	if (!l)
		return isolated;
	for (item = __safec_walk_start(&walk, l); item;
	     item = __safec_walk_next(&walk)) {
		enum lru_status ret;

		/*
		 * decrement nr_to_walk first so that we don't livelock if we
		 * get stuck on large numbers of LRU_RETRY items
		 */
		if (!*nr_to_walk)
			break;
		--*nr_to_walk;

		ret = isolate(item, l, cb_arg);
		switch (ret) {
		/*
		 * LRU_RETRY, LRU_REMOVED_RETRY and LRU_STOP will drop the lru
		 * lock. List traversal will have to restart from scratch.
		 */
		case LRU_RETRY:
			goto restart;
		case LRU_REMOVED_RETRY:
			fallthrough;
		case LRU_REMOVED:
			isolated++;
			__unsafe { atomic_long_dec(&nlru->nr_items); }
			if (ret == LRU_REMOVED_RETRY)
				goto restart;
			break;
		case LRU_ROTATE:
			__safec_lru_move_tail(item, l);
			break;
		case LRU_SKIP:
			break;
		case LRU_STOP:
			goto out;
		default:
			__safec_bug();
		}
	}
	unlock_list_lru(l, irq_off, NULL);
out:
	return isolated;
}

unsigned long
list_lru_walk_one(struct list_lru *lru, int nid, struct mem_cgroup *memcg,
		  list_lru_walk_cb isolate, void *cb_arg,
		  unsigned long *nr_to_walk)
{
	return __list_lru_walk_one(lru, nid, memcg, isolate,
				   cb_arg, nr_to_walk, false);
}
EXPORT_SYMBOL_GPL(list_lru_walk_one);

unsigned long
list_lru_walk_one_irq(struct list_lru *lru, int nid, struct mem_cgroup *memcg,
		      list_lru_walk_cb isolate, void *cb_arg,
		      unsigned long *nr_to_walk)
{
	return __list_lru_walk_one(lru, nid, memcg, isolate,
				   cb_arg, nr_to_walk, true);
}

unsigned long list_lru_walk_node(struct list_lru *lru, int nid,
				 list_lru_walk_cb isolate, void *cb_arg,
				 unsigned long *nr_to_walk)
{
	long isolated = 0;

#ifdef __SAFE_C__
	__unsafe {
		isolated += list_lru_walk_one(lru, nid, 0, isolate, cb_arg,
					      nr_to_walk);
	}
#else
	isolated += list_lru_walk_one(lru, nid, NULL, isolate, cb_arg,
				      nr_to_walk);
#endif

#ifdef CONFIG_MEMCG
	if (*nr_to_walk > 0 && list_lru_memcg_aware(lru)) {
		struct list_lru_memcg *mlru;
		struct mem_cgroup *memcg;
		unsigned long index;

		xa_for_each(&lru->xa, index, mlru) {
			rcu_read_lock();
			memcg = mem_cgroup_from_private_id(index);
			if (!memcg || !mem_cgroup_tryget(memcg)) {
				rcu_read_unlock();
				continue;
			}
			rcu_read_unlock();
			isolated += __list_lru_walk_one(lru, nid, memcg,
							isolate, cb_arg,
							nr_to_walk, false);
			mem_cgroup_put(memcg);

			if (*nr_to_walk <= 0)
				break;
		}
	}
#endif

	return isolated;
}
EXPORT_SYMBOL_GPL(list_lru_walk_node);

static inline struct lock_class_key *_Unchecked __safec_nullable
__safec_lru_key(struct list_lru *lru)
{
#ifdef CONFIG_LOCKDEP
	__unsafe { return lru->key; }
#else
	return NULL;
#endif
}

static void init_one_lru(struct lock_class_key *_Unchecked __safec_nullable key,
			 struct list_lru_one *l)
{
	INIT_LIST_HEAD(&l->list);
	spin_lock_init(&l->lock);
	l->nr_items = 0;
#ifdef CONFIG_LOCKDEP
	if (key)
		__unsafe { lockdep_set_class(&l->lock, key); }
#endif
}

#ifdef CONFIG_MEMCG
static struct list_lru_memcg *memcg_init_list_lru_one(struct list_lru *lru, gfp_t gfp)
{
	struct lock_class_key *_Unchecked __safec_nullable key = __safec_lru_key(lru);
	int nid;
	struct list_lru_memcg *mlru;

	mlru = kmalloc_flex(*mlru, node, nr_node_ids, gfp);
	if (!mlru)
		return NULL;

	for_each_node(nid)
		init_one_lru(key, &mlru->node[nid]);

	return mlru;
}

static inline void memcg_init_list_lru(struct list_lru *lru, bool memcg_aware)
{
	if (memcg_aware)
		xa_init_flags(&lru->xa, XA_FLAGS_LOCK_IRQ);
	lru->memcg_aware = memcg_aware;
}

static void memcg_destroy_list_lru(struct list_lru *lru)
{
	XA_STATE(xas, &lru->xa, 0);
	struct list_lru_memcg *mlru;

	if (!list_lru_memcg_aware(lru))
		return;

	xas_lock_irq(&xas);
	xas_for_each(&xas, mlru, ULONG_MAX) {
		kfree(mlru);
		xas_store(&xas, NULL);
	}
	xas_unlock_irq(&xas);
}

static void memcg_reparent_list_lru_one(struct list_lru *lru, int nid,
					struct list_lru_one *src,
					struct mem_cgroup *dst_memcg)
{
	struct list_lru_one *dst;

	spin_lock_irq(&src->lock);
	dst = list_lru_from_memcg(lru, nid, dst_memcg);
	spin_lock_nested(&dst->lock, SINGLE_DEPTH_NESTING);

	list_splice_init(&src->list, &dst->list);
	if (src->nr_items) {
		WARN_ON(src->nr_items < 0);
		dst->nr_items += src->nr_items;
		set_shrinker_bit(dst_memcg, nid, lru_shrinker_id(lru));
	}
	/* Mark the list_lru_one dead */
	src->nr_items = LONG_MIN;

	spin_unlock(&dst->lock);
	spin_unlock_irq(&src->lock);
}

void memcg_reparent_list_lrus(struct mem_cgroup *memcg, struct mem_cgroup *parent)
{
	struct list_lru *lru;
	int i;

	mutex_lock(&list_lrus_mutex);
	list_for_each_entry(lru, &memcg_list_lrus, list) {
		struct list_lru_memcg *mlru;

		/*
		 * css_is_dying() check in memcg_list_lru_alloc() avoids
		 * allocating a new mlru since CSS_DYING is already set for this
		 * memcg a rcu grace period ago.
		 */
		mlru = xa_load(&lru->xa, memcg->kmemcg_id);
		if (!mlru)
			continue;

		/*
		 * Reparent each per-node list and mark the child dead
		 * (LONG_MIN) before clearing xarray entry otherwise a
		 * concurrent list_lru_del() may corrupt the list if it arrives
		 * after xarray clear but before reparenting as
		 * lock_list_lru_of_memcg will acquire parent's lock while the
		 * item is still on child's list.
		 */
		for_each_node(i)
			memcg_reparent_list_lru_one(lru, i, &mlru->node[i], parent);

		xa_erase_irq(&lru->xa, memcg->kmemcg_id);

		/*
		 * Here all list_lrus corresponding to the cgroup are guaranteed
		 * to remain empty, we can safely free this lru, any further
		 * memcg_list_lru_alloc() call will simply bail out.
		 */
		kvfree_rcu(mlru, rcu);
	}
	mutex_unlock(&list_lrus_mutex);
}

static inline bool memcg_list_lru_allocated(struct mem_cgroup *memcg,
					    struct list_lru *lru)
{
	struct list_lru_memcg *mlru;
	bool allocated;
	int idx = memcg->kmemcg_id;

	if (idx < 0)
		return true;

	rcu_read_lock();
	mlru = xa_load(&lru->xa, idx);
	allocated = mlru && mlru->memcg == memcg;
	rcu_read_unlock();

	return allocated;
}

static int __memcg_list_lru_alloc(struct mem_cgroup *memcg,
				  struct list_lru *lru, gfp_t gfp)
{
	unsigned long flags;
	struct list_lru_memcg *mlru = NULL;
	struct mem_cgroup *pos, *parent;
	XA_STATE(xas, &lru->xa, 0);

	gfp &= GFP_RECLAIM_MASK;
	/*
	 * Because the list_lru can be reparented to the parent cgroup's
	 * list_lru, we should make sure that this cgroup and all its
	 * ancestors have allocated list_lru_memcg.
	 */
	do {
		/*
		 * Keep finding the farthest parent that wasn't populated
		 * until found memcg itself.
		 */
		pos = memcg;
		parent = parent_mem_cgroup(pos);
		while (!memcg_list_lru_allocated(parent, lru)) {
			pos = parent;
			parent = parent_mem_cgroup(pos);
		}

		if (!mlru) {
			mlru = memcg_init_list_lru_one(lru, gfp);
			if (!mlru)
				return -ENOMEM;
		}
		/* Set before the lists are published, and never changed after. */
		mlru->memcg = pos;
		xas_set(&xas, pos->kmemcg_id);
		do {
			xas_lock_irqsave(&xas, flags);
			if (!xas_load(&xas) && !css_is_dying(&pos->css)) {
				xas_store(&xas, mlru);
				if (!xas_error(&xas))
					mlru = NULL;
			}
			xas_unlock_irqrestore(&xas, flags);
		} while (xas_nomem(&xas, gfp));
	} while (pos != memcg && !css_is_dying(&pos->css));

	if (unlikely(mlru))
		kfree(mlru);

	return xas_error(&xas);
}

int memcg_list_lru_alloc(struct mem_cgroup *memcg, struct list_lru *lru,
			 gfp_t gfp)
{
	if (!list_lru_memcg_aware(lru) || memcg_list_lru_allocated(memcg, lru))
		return 0;
	return __memcg_list_lru_alloc(memcg, lru, gfp);
}

int folio_memcg_list_lru_alloc(struct folio *folio, struct list_lru *lru,
			       gfp_t gfp)
{
	struct mem_cgroup *memcg;
	int res;

	if (!list_lru_memcg_aware(lru))
		return 0;

	/* Fast path when list_lru heads already exist */
	rcu_read_lock();
	memcg = folio_memcg(folio);
	res = memcg_list_lru_allocated(memcg, lru);
	rcu_read_unlock();
	if (likely(res))
		return 0;

	/*
	 * Allocation may block, so pin the memcg. If the folio's cgroup
	 * was removed after the check above, the folio has moved up to a
	 * parent memcg. That memcg may already have its lists, or may be
	 * the root, which uses the global lists and has no parent. So
	 * check again before allocating.
	 */
	memcg = get_mem_cgroup_from_folio(folio);
	if (!memcg_list_lru_allocated(memcg, lru))
		res = __memcg_list_lru_alloc(memcg, lru, gfp);
	mem_cgroup_put(memcg);
	return res;
}
#else
static inline void memcg_init_list_lru(struct list_lru *lru, bool memcg_aware)
{
}

static void memcg_destroy_list_lru(struct list_lru *lru)
{
}
#endif /* CONFIG_MEMCG */

__unsafe static inline int __safec_list_lru_alloc_nodes(struct list_lru *lru)
{
	lru->node = kzalloc_objs(*lru->node, nr_node_ids);
	return lru->node ? 0 : -ENOMEM;
}

__unsafe static inline void __safec_list_lru_free_nodes(struct list_lru *lru)
{
	kfree(lru->node);
	lru->node = NULL;
}

int __list_lru_init(struct list_lru *lru, bool memcg_aware, struct shrinker *shrinker)
{
	int i;

#ifdef CONFIG_MEMCG
	/*
	 * If the shrinker fell back to being non-memcg-aware (e.g. with
	 * cgroup.memory=nokmem), its id was never assigned and holds a
	 * stale 0. Don't let set_shrinker_bit() act on it.
	 */
	if (shrinker && (shrinker->flags & SHRINKER_MEMCG_AWARE))
		lru->shrinker_id = shrinker->id;
	else
		lru->shrinker_id = -1;

	if (mem_cgroup_disabled() || mem_cgroup_kmem_disabled())
		memcg_aware = false;
#endif

	if (__safec_list_lru_alloc_nodes(lru))
		return -ENOMEM;

	{
		struct lock_class_key *_Unchecked __safec_nullable key = __safec_lru_key(lru);

		for_each_node(i)
			init_one_lru(key, &__list_lru_node(lru, i)->lru);
	}

	memcg_init_list_lru(lru, memcg_aware);
	list_lru_register(lru);

	return 0;
}
EXPORT_SYMBOL_GPL(__list_lru_init);

void list_lru_destroy(struct list_lru *lru)
{
	/* Already destroyed or not yet initialized? */
	if (!lru->node)
		return;

	list_lru_unregister(lru);

	memcg_destroy_list_lru(lru);
	__safec_list_lru_free_nodes(lru);

#ifdef CONFIG_MEMCG
	lru->shrinker_id = -1;
#endif
}
EXPORT_SYMBOL_GPL(list_lru_destroy);

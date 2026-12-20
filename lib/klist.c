// SPDX-License-Identifier: GPL-2.0-only
/*
 * klist.c - Routines for manipulating klists.
 *
 * Copyright (C) 2005 Patrick Mochel
 *
 * This klist interface provides a couple of structures that wrap around
 * struct list_head to provide explicit list "head" (struct klist) and list
 * "node" (struct klist_node) objects. For struct klist, a spinlock is
 * included that protects access to the actual list itself. struct
 * klist_node provides a pointer to the klist that owns it and a kref
 * reference count that indicates the number of current users of that node
 * in the list.
 *
 * The entire point is to provide an interface for iterating over a list
 * that is safe and allows for modification of the list during the
 * iteration (e.g. insertion and removal), including modification of the
 * current node on the list.
 *
 * It works using a 3rd object type - struct klist_iter - that is declared
 * and initialized before an iteration. klist_next() is used to acquire the
 * next element in the list. It returns NULL if there are no more items.
 * Internally, that routine takes the klist's lock, decrements the
 * reference count of the previous klist_node and increments the count of
 * the next klist_node. It then drops the lock and returns.
 *
 * There are primitives for adding and removing nodes to/from a klist.
 * When deleting, klist_del() will simply decrement the reference count.
 * Only when the count goes to 0 is the node removed from the list.
 * klist_remove() will try to delete the node from the list and block until
 * it is actually removed. This is useful for objects (like devices) that
 * have been removed from the system and must be freed (but must wait until
 * all accessors have finished).
 */

#include <linux/klist.h>
#include <linux/export.h>
#include <linux/sched.h>
#include <linux/sched/task.h>

/*
 * Use the lowest bit of n_klist to mark deleted nodes and exclude
 * dead ones from iteration.
 */
#define KNODE_DEAD		1LU
#define KNODE_KLIST_MASK	~KNODE_DEAD

__unsafe static struct klist *knode_klist(struct klist_node *knode)
{
	return __unsafe_forge_single(struct klist *,
		(unsigned long)knode->n_klist & KNODE_KLIST_MASK);
}

static bool knode_dead(struct klist_node *knode)
{
	return (unsigned long)knode->n_klist & KNODE_DEAD;
}

#ifdef __SAFE_C__
__unsafe static inline void knode_write_klist(struct klist_node *knode,
					      struct klist *__safec_nullable klist)
{
	knode->n_klist = klist ? __unsafe_forge_single(void *, klist) : NULL;
}

__unsafe static inline void knode_mark_dead(struct klist_node *knode)
{
	knode->n_klist = __unsafe_forge_single(
		void *, (unsigned long)knode->n_klist | KNODE_DEAD);
}

static void knode_set_klist(struct klist_node *knode,
			    struct klist *__safec_nullable klist)
{
	__unsafe {
		knode_write_klist(knode, klist);
	}
#else
static void knode_set_klist(struct klist_node *knode, struct klist *klist)
{
	knode->n_klist = klist;
#endif
	/* no knode deserves to start its life dead */
	WARN_ON(knode_dead(knode));
}

static void knode_kill(struct klist_node *knode)
{
	/* and no knode should die twice ever either, see we're very humane */
	WARN_ON(knode_dead(knode));
#ifdef __SAFE_C__
	__unsafe {
		knode_mark_dead(knode);
	}
#else
	*(unsigned long *)&knode->n_klist |= KNODE_DEAD;
#endif
}

/**
 * klist_init - Initialize a klist structure.
 * @k: The klist we're initializing.
 * @get: The get function for the embedding object (NULL if none)
 * @put: The put function for the embedding object (NULL if none)
 *
 * Initialises the klist structure.  If the klist_node structures are
 * going to be embedded in refcounted objects (necessary for safe
 * deletion) then the get/put arguments are used to initialise
 * functions that take and release references on the embedding
 * objects.
 */
void klist_init(struct klist *k,
		void (*__safec_nullable get)(struct klist_node *),
		void (*__safec_nullable put)(struct klist_node *))
{
	INIT_LIST_HEAD(&k->k_list);
	spin_lock_init(&k->k_lock);
	k->get = get;
	k->put = put;
}
EXPORT_SYMBOL_GPL(klist_init);

static void add_head(struct klist *k, struct klist_node *n)
{
	spin_lock(&k->k_lock);
	list_add(&n->n_node, &k->k_list);
	spin_unlock(&k->k_lock);
}

static void add_tail(struct klist *k, struct klist_node *n)
{
	spin_lock(&k->k_lock);
	list_add_tail(&n->n_node, &k->k_list);
	spin_unlock(&k->k_lock);
}

static void klist_node_init(struct klist *k, struct klist_node *n)
{
#ifdef __SAFE_C__
	void (*__safec_nullable get)(struct klist_node *) = k->get;
#endif

	INIT_LIST_HEAD(&n->n_node);
	kref_init(&n->n_ref);
	knode_set_klist(n, k);
#ifdef __SAFE_C__
	if (get)
		get(n);
#else
	if (k->get)
		k->get(n);
#endif
}

/**
 * klist_add_head - Initialize a klist_node and add it to front.
 * @n: node we're adding.
 * @k: klist it's going on.
 */
void klist_add_head(struct klist_node *n, struct klist *k)
{
	klist_node_init(k, n);
	add_head(k, n);
}
EXPORT_SYMBOL_GPL(klist_add_head);

/**
 * klist_add_tail - Initialize a klist_node and add it to back.
 * @n: node we're adding.
 * @k: klist it's going on.
 */
void klist_add_tail(struct klist_node *n, struct klist *k)
{
	klist_node_init(k, n);
	add_tail(k, n);
}
EXPORT_SYMBOL_GPL(klist_add_tail);

/**
 * klist_add_behind - Init a klist_node and add it after an existing node
 * @n: node we're adding.
 * @pos: node to put @n after
 */
static inline void klist_unlock_unchecked(struct klist *_Unchecked k)
{
	__unsafe {
		spin_unlock(&k->k_lock);
	}
}

static inline void
klist_unlock_irqrestore_unchecked(struct klist *_Unchecked k, unsigned long flags)
{
	__unsafe {
		spin_unlock_irqrestore(&k->k_lock, flags);
	}
}

static inline struct klist *_Unchecked
klist_iter_klist(const struct klist_iter *i)
{
	__unsafe {
		return i->i_klist;
	}
}

static inline struct klist_node *__safec_nullable
klist_iter_cur(const struct klist_iter *i)
{
	__unsafe {
		return i->i_cur;
	}
}

__unsafe static struct klist_node *to_klist_node(const struct list_head *n)
{
	return container_of(n, struct klist_node, n_node);
}

static inline struct klist_node *_Unchecked
klist_node_prev(const struct klist_node *_Unchecked n)
{
	__unsafe {
		return to_klist_node(n->n_node.prev);
	}
}

static inline struct klist_node *_Unchecked
klist_node_next(const struct klist_node *_Unchecked n)
{
	__unsafe {
		return to_klist_node(n->n_node.next);
	}
}

static inline struct klist_node *_Unchecked
klist_head_prev(const struct klist *_Unchecked k)
{
	__unsafe {
		return to_klist_node(k->k_list.prev);
	}
}

static inline struct klist_node *_Unchecked
klist_head_next(const struct klist *_Unchecked k)
{
	__unsafe {
		return to_klist_node(k->k_list.next);
	}
}

static inline bool
klist_node_is_head(const struct klist_node *_Unchecked n,
		   const struct klist *_Unchecked k)
{
	__unsafe {
		return &n->n_node == &k->k_list;
	}
}

static inline bool
klist_node_try_get(struct klist_node *_Unchecked n)
{
	__unsafe {
		if (likely(!knode_dead(n))) {
			kref_get(&n->n_ref);
			return true;
		}
	}
	return false;
}

static inline void klist_call_put(const struct klist *_Unchecked k,
				  struct klist_node *n)
{
	__unsafe {
		if (k->put)
			k->put(n);
	}
}

static inline unsigned long
klist_lock_irqsave_unchecked(struct klist *_Unchecked k)
{
	unsigned long flags;

	__unsafe {
		spin_lock_irqsave(&k->k_lock, flags);
	}
	return flags;
}

static inline struct list_head *
klist_head_unchecked(struct klist *_Unchecked k)
{
	__unsafe {
		return &k->k_list;
	}
}

void klist_add_behind(struct klist_node *n, struct klist_node *pos)
{
	struct klist *k = knode_klist(pos);
	struct klist *_Unchecked uk = k;

	klist_node_init(k, n);
	spin_lock(&k->k_lock);
	list_add(&n->n_node, &pos->n_node);
	klist_unlock_unchecked(uk);
}
EXPORT_SYMBOL_GPL(klist_add_behind);

/**
 * klist_add_before - Init a klist_node and add it before an existing node
 * @n: node we're adding.
 * @pos: node to put @n after
 */
void klist_add_before(struct klist_node *n, struct klist_node *pos)
{
	struct klist *k = knode_klist(pos);
	struct klist *_Unchecked uk = k;

	klist_node_init(k, n);
	spin_lock(&k->k_lock);
	list_add_tail(&n->n_node, &pos->n_node);
	klist_unlock_unchecked(uk);
}
EXPORT_SYMBOL_GPL(klist_add_before);

struct klist_waiter {
	struct list_head list;
	struct klist_node *_Unchecked node;
	struct task_struct *_Unchecked process;
	int woken;
};

#ifndef CONFIG_PREEMPT_RT
__unsafe static spinlock_t klist_remove_lock = __SPIN_LOCK_INITIALIZER(klist_remove_lock);
#else
__unsafe static DEFINE_SPINLOCK(klist_remove_lock);
#endif
__unsafe static LIST_HEAD(klist_remove_waiters);

static inline bool klist_waiter_match(const struct klist_waiter *w,
				      const struct klist_node *n)
{
	__unsafe {
		return w->node == n;
	}
}

static inline struct task_struct *_Unchecked
klist_waiter_grab_task(struct klist_waiter *w)
{
	__unsafe {
		struct task_struct *p = w->process;

		get_task_struct(p);
		return p;
	}
}

static inline void klist_waiter_wake_and_put(struct task_struct *_Unchecked p)
{
	__unsafe {
		wake_up_process(p);
		put_task_struct(p);
	}
}

__unsafe static inline void klist_waiter_init(struct klist_waiter *w,
					      struct klist_node *n)
{
	w->node = n;
	w->process = current;
	w->woken = 0;
}

__unsafe static inline void klist_set_current_uninterruptible(void)
{
	set_current_state(TASK_UNINTERRUPTIBLE);
}

__unsafe static inline void klist_set_current_running(void)
{
	__set_current_state(TASK_RUNNING);
}

__unsafe static struct klist_node *kref_to_klist_node(struct kref *kref)
{
	return container_of(kref, struct klist_node, n_ref);
}

__unsafe static void klist_release_waiters(struct klist_node *n)
{
	struct klist_waiter *waiter, *tmp;

	spin_lock(&klist_remove_lock);
	list_for_each_entry_safe(waiter, tmp, &klist_remove_waiters, list) {
		struct task_struct *_Unchecked p;

		if (!klist_waiter_match(waiter, n))
			continue;

		p = klist_waiter_grab_task(waiter);
		list_del(&waiter->list);
		/* Publish only after the final waiter and n accesses */
		smp_store_release(&waiter->woken, 1);
		mb();
		klist_waiter_wake_and_put(p);
	}
	spin_unlock(&klist_remove_lock);
}

static void klist_release(struct kref *kref)
{
	struct klist_node *n;

	__unsafe {
		n = kref_to_klist_node(kref);
	}

	WARN_ON(!knode_dead(n));
	list_del(&n->n_node);
	knode_set_klist(n, NULL);
	__unsafe {
		klist_release_waiters(n);
	}
}

static int klist_dec_and_del(struct klist_node *n)
{
	return kref_put(&n->n_ref, klist_release);
}

static void klist_put(struct klist_node *n, bool kill)
{
	struct klist *k = knode_klist(n);
	struct klist *_Unchecked uk = k;
	void (*__safec_nullable put)(struct klist_node *) = k->put;

	spin_lock(&k->k_lock);
	if (kill)
		knode_kill(n);
	if (!klist_dec_and_del(n))
		put = NULL;
	klist_unlock_unchecked(uk);
	if (put)
		put(n);
}

/**
 * klist_del - Decrement the reference count of node and try to remove.
 * @n: node we're deleting.
 */
void klist_del(struct klist_node *n)
{
	klist_put(n, true);
}
EXPORT_SYMBOL_GPL(klist_del);

/**
 * klist_remove - Decrement the refcount of node and wait for it to go away.
 * @n: node we're removing.
 */
void klist_remove(struct klist_node *n)
{
	struct klist_waiter waiter;

	klist_waiter_init(&waiter, n);
	spin_lock(&klist_remove_lock);
	list_add(&waiter.list, &klist_remove_waiters);
	spin_unlock(&klist_remove_lock);

	klist_del(n);

	for (;;) {
		klist_set_current_uninterruptible();
		/* Pairs with the release store in klist_release() */
		if (smp_load_acquire(&waiter.woken))
			break;
		schedule();
	}
	klist_set_current_running();
}
EXPORT_SYMBOL_GPL(klist_remove);

/**
 * klist_node_attached - Say whether a node is bound to a list or not.
 * @n: Node that we're testing.
 */
int klist_node_attached(struct klist_node *n)
{
	return (n->n_klist != NULL);
}
EXPORT_SYMBOL_GPL(klist_node_attached);

/**
 * klist_iter_init_node - Initialize a klist_iter structure.
 * @k: klist we're iterating.
 * @i: klist_iter we're filling.
 * @n: node to start with.
 *
 * Similar to klist_iter_init(), but starts the action off with @n,
 * instead of with the list head.
 */
void klist_iter_init_node(struct klist *k, struct klist_iter *i,
			  struct klist_node *__safec_nullable n)
{
	i->i_klist = k;
	i->i_cur = NULL;
	if (n && kref_get_unless_zero(&n->n_ref))
		i->i_cur = n;
}
EXPORT_SYMBOL_GPL(klist_iter_init_node);

/**
 * klist_iter_init - Iniitalize a klist_iter structure.
 * @k: klist we're iterating.
 * @i: klist_iter structure we're filling.
 *
 * Similar to klist_iter_init_node(), but start with the list head.
 */
void klist_iter_init(struct klist *k, struct klist_iter *i)
{
	klist_iter_init_node(k, i, NULL);
}
EXPORT_SYMBOL_GPL(klist_iter_init);

/**
 * klist_iter_exit - Finish a list iteration.
 * @i: Iterator structure.
 *
 * Must be called when done iterating over list, as it decrements the
 * refcount of the current node. Necessary in case iteration exited before
 * the end of the list was reached, and always good form.
 */
void klist_iter_exit(struct klist_iter *i)
{
#ifdef __SAFE_C__
	struct klist_node *__safec_nullable cur = klist_iter_cur(i);

	if (cur) {
		klist_put(cur, false);
		i->i_cur = NULL;
	}
#else
	if (i->i_cur) {
		klist_put(i->i_cur, false);
		i->i_cur = NULL;
	}
#endif
}
EXPORT_SYMBOL_GPL(klist_iter_exit);

/**
 * klist_prev - Ante up prev node in list.
 * @i: Iterator structure.
 *
 * First grab list lock. Decrement the reference count of the previous
 * node, if there was one. Grab the prev node, increment its reference
 * count, drop the lock, and return that prev node.
 */
struct klist_node *__safec_nullable klist_prev(struct klist_iter *i)
{
	struct klist *_Unchecked k = klist_iter_klist(i);
	struct klist_node *__safec_nullable last = klist_iter_cur(i);
	struct klist_node *_Unchecked prev;
	unsigned long flags;
	bool put = true;

	flags = klist_lock_irqsave_unchecked(k);

	if (last) {
		prev = klist_node_prev(last);
		if (!klist_dec_and_del(last))
			put = false;
	} else
		prev = klist_head_prev(k);

	i->i_cur = NULL;
	while (!klist_node_is_head(prev, k)) {
		if (klist_node_try_get(prev)) {
			i->i_cur = prev;
			break;
		}
		prev = klist_node_prev(prev);
	}

	klist_unlock_irqrestore_unchecked(k, flags);

	if (put && last)
		klist_call_put(k, last);
	return klist_iter_cur(i);
}
EXPORT_SYMBOL_GPL(klist_prev);

/**
 * klist_next - Ante up next node in list.
 * @i: Iterator structure.
 *
 * First grab list lock. Decrement the reference count of the previous
 * node, if there was one. Grab the next node, increment its reference
 * count, drop the lock, and return that next node.
 */
struct klist_node *__safec_nullable klist_next(struct klist_iter *i)
{
	struct klist *_Unchecked k = klist_iter_klist(i);
	struct klist_node *__safec_nullable last = klist_iter_cur(i);
	struct klist_node *_Unchecked next;
	unsigned long flags;
	bool put = true;

	flags = klist_lock_irqsave_unchecked(k);

	if (last) {
		next = klist_node_next(last);
		if (!klist_dec_and_del(last))
			put = false;
	} else
		next = klist_head_next(k);

	i->i_cur = NULL;
	while (!klist_node_is_head(next, k)) {
		if (klist_node_try_get(next)) {
			i->i_cur = next;
			break;
		}
		next = klist_node_next(next);
	}

	klist_unlock_irqrestore_unchecked(k, flags);

	if (put && last)
		klist_call_put(k, last);
	return klist_iter_cur(i);
}
EXPORT_SYMBOL_GPL(klist_next);

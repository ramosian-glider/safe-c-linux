// SPDX-License-Identifier: GPL-2.0-only
/*
 * Lock-less NULL terminated single linked list
 *
 * The basic atomic operation of this list is cmpxchg on long.  On
 * architectures that don't have NMI-safe cmpxchg implementation, the
 * list can NOT be used in NMI handlers.  So code that uses the list in
 * an NMI handler should depend on CONFIG_ARCH_HAVE_NMI_SAFE_CMPXCHG.
 *
 * Copyright 2010,2011 Intel Corp.
 *   Author: Huang Ying <ying.huang@intel.com>
 */
#include <linux/kernel.h>
#include <linux/export.h>
#include <linux/llist.h>

struct llist_cursor {
	struct llist_node *_Unchecked __safec_nullable node;
	struct llist_node *_Unchecked __safec_nullable next;
};

__unsafe static __always_inline struct llist_node *__safec_nullable
llist_load_first(struct llist_head *head)
{
	return __unsafe_forge_single(struct llist_node *__safec_nullable,
				     smp_load_acquire(&head->first));
}

__unsafe static __always_inline struct llist_node *__safec_nullable
llist_read_next(const struct llist_node *node)
{
	return __unsafe_forge_single(struct llist_node *__safec_nullable,
				     READ_ONCE(node->next));
}

__unsafe static __always_inline bool
llist_try_cmpxchg_first(struct llist_head *head,
			struct llist_cursor *cur)
{
	return try_cmpxchg(&head->first, &cur->node, cur->next);
}

__unsafe static __always_inline struct llist_node *__safec_nullable
llist_cursor_get(const struct llist_cursor *cur)
{
	return __unsafe_forge_single(struct llist_node *__safec_nullable,
				     cur->node);
}

__unsafe static __always_inline struct llist_node *__safec_nullable
llist_cursor_take(const struct llist_head *head,
		  const struct llist_cursor *cur)
{
	(void)head;
	return __unsafe_forge_single(struct llist_node *__safec_nullable,
				     cur->node);
}

__unsafe static __always_inline struct llist_node *__safec_nullable
llist_node_next(const struct llist_node *node)
{
	return __unsafe_forge_single(struct llist_node *__safec_nullable,
				     node->next);
}

/**
 * llist_del_first - delete the first entry of lock-less list
 * @head:	the head for your lock-less list
 *
 * If list is empty, return NULL, otherwise, return the first entry
 * deleted, this is the newest added one.
 *
 * Only one llist_del_first user can be used simultaneously with
 * multiple llist_add users without lock.  Because otherwise
 * llist_del_first, llist_add, llist_add (or llist_del_all, llist_add,
 * llist_add) sequence in another user may change @head->first->next,
 * but keep @head->first.  If multiple consumers are needed, please
 * use llist_del_all or use lock between consumers.
 */
struct llist_node *llist_del_first(struct llist_head *head)
{
	struct llist_cursor cur;
	struct llist_node *__safec_nullable entry;

	cur.node = llist_load_first(head);
	for (;;) {
		entry = llist_cursor_get(&cur);
		if (entry == NULL)
			return NULL;
		cur.next = llist_read_next(entry);
		if (llist_try_cmpxchg_first(head, &cur))
			return llist_cursor_take(head, &cur);
	}
}
EXPORT_SYMBOL_GPL(llist_del_first);

/**
 * llist_del_first_this - delete given entry of lock-less list if it is first
 * @head:	the head for your lock-less list
 * @this:	a list entry.
 *
 * If head of the list is given entry, delete and return %true else
 * return %false.
 *
 * Multiple callers can safely call this concurrently with multiple
 * llist_add() callers, providing all the callers offer a different @this.
 */
bool llist_del_first_this(struct llist_head *head,
			  struct llist_node *this)
{
	struct llist_cursor cur;
	struct llist_node *__safec_nullable entry;

	/* acquire ensures orderig wrt try_cmpxchg() is llist_del_first() */
	cur.node = llist_load_first(head);
	for (;;) {
		entry = llist_cursor_get(&cur);
		if (!entry || entry != this)
			return false;
		cur.next = llist_read_next(entry);
		if (llist_try_cmpxchg_first(head, &cur))
			return true;
	}
}
EXPORT_SYMBOL_GPL(llist_del_first_this);

/**
 * llist_reverse_order - reverse order of a llist chain
 * @head:	first item of the list to be reversed
 *
 * Reverse the order of a chain of llist entries and return the
 * new first entry.
 */
struct llist_node *llist_reverse_order(struct llist_node *head)
{
	struct llist_node *__safec_nullable cur = head;
	struct llist_node *__safec_nullable new_head = NULL;

	while (cur) {
		struct llist_node *tmp = cur;

		cur = llist_node_next(cur);
		tmp->next = new_head;
		new_head = tmp;
	}

	if (!new_head)
		return head;
	return new_head;
}
EXPORT_SYMBOL_GPL(llist_reverse_order);

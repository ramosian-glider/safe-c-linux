/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _LINUX_RBTREE_LEGACY_H
#define _LINUX_RBTREE_LEGACY_H

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

static inline void rb_link_node(struct rb_node *node,
				struct rb_node *__safec_nullable parent,
				struct rb_node *__safec_nullable *rb_link)
{
	node->__rb_parent_color = (unsigned long)parent;
	node->rb_left = node->rb_right = NULL;

	*rb_link = node;
}

static inline void rb_link_node_rcu(struct rb_node *node,
				    struct rb_node *__safec_nullable parent,
				    struct rb_node *__safec_nullable *rb_link)
{
	node->__rb_parent_color = (unsigned long)parent;
	node->rb_left = node->rb_right = NULL;

	rcu_assign_pointer(*rb_link, node);
}

#endif	/* _LINUX_RBTREE_LEGACY_H */

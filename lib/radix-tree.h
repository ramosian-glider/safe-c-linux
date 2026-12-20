// SPDX-License-Identifier: GPL-2.0+
/* radix-tree helpers that are only shared with xarray */

struct kmem_cache;
struct rcu_head;

extern void radix_tree_node_rcu_free(struct rcu_head *head);

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

extern struct kmem_cache *__safec_nullable radix_tree_node_cachep;

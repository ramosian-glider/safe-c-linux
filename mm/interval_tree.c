// SPDX-License-Identifier: GPL-2.0-only
/*
 * mm/interval_tree.c - interval tree for address_space->i_mmap and
 * anon_vma->rb_root
 *
 * Copyright (C) 2012, Michel Lespinasse <walken@google.com>
 */

#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/rmap.h>
#include <linux/interval_tree_generic.h>

#ifdef __SAFE_C__
#undef rb_parent
__unsafe static inline struct rb_node *__safec_nullable
__safec_rb_parent(const struct rb_node *r)
{
	return __unsafe_forge_single(struct rb_node *__safec_nullable,
				     r->__rb_parent_color & ~3);
}
#define rb_parent(r) __safec_rb_parent(r)

#undef __RB_INST
#define __RB_INST(n, RBNAME, RBSTRUCT, RBFIELD, val, aug, fold)		\
static inline void							\
RBNAME ## _copy_ ## n(RBSTRUCT *old, RBSTRUCT *new)			\
{									\
	new->aug = old->aug;						\
}									\
__unsafe static inline bool						\
RBNAME ## _compute_ ## n(RBSTRUCT *s, bool exit)			\
{									\
	TYPEOF_UNQUAL(s->aug) _old_aug = s->aug;			\
	TYPEOF_UNQUAL(s->aug) _val = val;				\
	struct rb_node *_node = &s->RBFIELD;				\
	if (_node->rb_right) {						\
		RBSTRUCT *_cr = container_of(_node->rb_right, typeof(*s), RBFIELD); \
		_val = fold(_val, _cr->aug);				\
	}								\
	if (_node->rb_left) {						\
		RBSTRUCT *_cl = container_of(_node->rb_left, typeof(*s), RBFIELD); \
		_val = fold(_val, _cl->aug);				\
	}								\
	if (exit && _old_aug == _val)					\
		return true;						\
	s->aug = _val;							\
	return false;							\
}

#undef RB_DECLARE_CALLBACKS
#define RB_DECLARE_CALLBACKS(RBSTATIC, RBNAME,				\
			     RBSTRUCT, RBFIELD, RBAUG...)		\
RB_FOR_EACH(RB_INST, RBNAME, RBSTRUCT, RBFIELD, RBAUG)			\
static inline void							\
RBNAME ## __copy(RBSTRUCT *old, RBSTRUCT *new)				\
{									\
	RB_FOR_EACH(RB_COPY, RBNAME, RBSTRUCT, RBFIELD, RBAUG);		\
}									\
static inline bool							\
RBNAME ## __compute(RBSTRUCT *node, bool exit)				\
{									\
	bool ret = true;						\
	RB_FOR_EACH(RB_COMPUTE, RBNAME, RBSTRUCT, RBFIELD, RBAUG);	\
	return ret;							\
}									\
__unsafe static inline void						\
RBNAME ## _propagate(struct rb_node *__safec_nullable rb,		\
		     struct rb_node *__safec_nullable stop)		\
{									\
	while (rb && rb != stop) {					\
		RBSTRUCT *node = rb_entry(rb, RBSTRUCT, RBFIELD);	\
		if (RBNAME ## __compute(node, true))			\
			break;						\
		rb = __rb_parent((&node->RBFIELD)->__rb_parent_color);	\
	}								\
}									\
__unsafe static inline void						\
RBNAME ## _copy(struct rb_node *rb_old, struct rb_node *rb_new)		\
{									\
	RBSTRUCT *old = rb_entry(rb_old, RBSTRUCT, RBFIELD);		\
	RBSTRUCT *new = rb_entry(rb_new, RBSTRUCT, RBFIELD);		\
	RBNAME ## __copy(old, new);					\
}									\
__unsafe static void							\
RBNAME ## _rotate(struct rb_node *rb_old, struct rb_node *rb_new)	\
{									\
	RBSTRUCT *old = rb_entry(rb_old, RBSTRUCT, RBFIELD);		\
	RBSTRUCT *new = rb_entry(rb_new, RBSTRUCT, RBFIELD);		\
	RBNAME ## __copy(old, new);					\
	RBNAME ## __compute(old, false);				\
}									\
__unsafe static inline void						\
RBNAME ## _merge(struct rb_node *rb, struct rb_node *rb_new)		\
{									\
	RBSTRUCT *node = rb_entry(rb, RBSTRUCT, RBFIELD);		\
	RBSTRUCT *new = rb_entry(rb_new, RBSTRUCT, RBFIELD);		\
	RB_FOR_EACH(RB_MERGE, RBNAME, RBSTRUCT, RBFIELD, RBAUG);	\
}									\
RBSTATIC const struct rb_augment_callbacks RBNAME = {			\
	.propagate = RBNAME ## _propagate,				\
	.copy = RBNAME ## _copy,					\
	.rotate = RBNAME ## _rotate,					\
	.merge = RBNAME ## _merge					\
};

#undef INTERVAL_TREE_DEFINE
#define INTERVAL_TREE_DEFINE(ITSTRUCT, ITRB, ITTYPE, ITSUBTREE,		      \
			     ITSTART, ITLAST, ITSTATIC, ITPREFIX)	      \
									      \
RB_DECLARE_CALLBACKS_MAX(static, ITPREFIX ## _augment,			      \
			 ITSTRUCT, ITRB, ITTYPE, ITSUBTREE, ITLAST)	      \
									      \
__unsafe ITSTATIC void ITPREFIX ## _insert(ITSTRUCT *node,		      \
					   struct rb_root_cached *root)	      \
{									      \
	struct rb_node **link = &root->rb_root.rb_node, *rb_parent = NULL;    \
	ITTYPE start = ITSTART(node), last = ITLAST(node);		      \
	ITSTRUCT *parent;						      \
	bool leftmost = true;						      \
									      \
	while (*link) {							      \
		rb_parent = *link;					      \
		parent = rb_entry(rb_parent, ITSTRUCT, ITRB);		      \
		if (parent->ITSUBTREE < last)				      \
			parent->ITSUBTREE = last;			      \
		if (start < ITSTART(parent))				      \
			link = &parent->ITRB.rb_left;			      \
		else {							      \
			link = &parent->ITRB.rb_right;			      \
			leftmost = false;				      \
		}							      \
	}								      \
									      \
	node->ITSUBTREE = last;						      \
	rb_link_node(&node->ITRB, rb_parent, link);			      \
	rb_insert_augmented_cached(&node->ITRB, root,			      \
				   leftmost, &ITPREFIX ## _augment);	      \
}									      \
									      \
ITSTATIC void ITPREFIX ## _remove(ITSTRUCT *node,			      \
				  struct rb_root_cached *root)		      \
{									      \
	rb_erase_augmented_cached(&node->ITRB, root, &ITPREFIX ## _augment);  \
}									      \
									      \
__unsafe ITSTATIC ITSTRUCT *						      \
ITPREFIX ## _subtree_search(ITSTRUCT *node, ITTYPE start, ITTYPE last)	      \
{									      \
	while (true) {							      \
		if (node->ITRB.rb_left) {				      \
			ITSTRUCT *left = rb_entry(node->ITRB.rb_left,	      \
						  ITSTRUCT, ITRB);	      \
			if (start <= left->ITSUBTREE) {			      \
				node = left;				      \
				continue;				      \
			}						      \
		}							      \
		if (ITSTART(node) <= last) {				      \
			if (start <= ITLAST(node))			      \
				return node;				      \
			node = rb_entry(node->ITRB.rb_right, ITSTRUCT, ITRB); \
			continue;					      \
		}							      \
		return NULL;						      \
	}								      \
}									      \
									      \
__unsafe ITSTATIC ITSTRUCT *					      \
ITPREFIX ## _iter_first(struct rb_root_cached *root,			      \
			ITTYPE start, ITTYPE last)			      \
{									      \
	ITSTRUCT *node, *leftmost;					      \
									      \
	if (!root->rb_root.rb_node)					      \
		return NULL;						      \
									      \
	node = rb_entry(root->rb_root.rb_node, ITSTRUCT, ITRB);		      \
	if (node->ITSUBTREE < start)					      \
		return NULL;						      \
									      \
	leftmost = rb_entry(root->rb_leftmost, ITSTRUCT, ITRB);		      \
	if (ITSTART(leftmost) > last)					      \
		return NULL;						      \
									      \
	return ITPREFIX ## _subtree_search(node, start, last);		      \
}									      \
									      \
__unsafe ITSTATIC ITSTRUCT *						      \
ITPREFIX ## _iter_next(ITSTRUCT *node, ITTYPE start, ITTYPE last)	      \
{									      \
	struct rb_node *rb = node->ITRB.rb_right, *prev;		      \
									      \
	while (true) {							      \
		if (rb) {						      \
			ITSTRUCT *right = rb_entry(rb, ITSTRUCT, ITRB);	      \
			if (start <= right->ITSUBTREE)			      \
				return ITPREFIX ## _subtree_search(right,     \
								start, last); \
		}							      \
									      \
		do {							      \
			rb = rb_parent(&node->ITRB);			      \
			if (!rb)					      \
				return NULL;				      \
			prev = &node->ITRB;				      \
			node = rb_entry(rb, ITSTRUCT, ITRB);		      \
			rb = node->ITRB.rb_right;			      \
		} while (prev == rb);					      \
									      \
		if (last < ITSTART(node))				      \
			return NULL;					      \
		else if (start <= ITLAST(node))				      \
			return node;					      \
	}								      \
}
#endif

/* File-backed interval tree (address_space->i_mmap) */

INTERVAL_TREE_DEFINE(struct vm_area_struct, shared.rb,
		     pgoff_t, shared.rb_subtree_last,
		     vma_start_pgoff, vma_last_pgoff, static,
		     __mapping_rmap_tree)

void mapping_rmap_tree_insert(struct vm_area_struct *vma,
			      struct address_space *mapping)
{
	__mapping_rmap_tree_insert(vma, &mapping->i_mmap);
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
__mapping_rmap_tree_insert_after(struct vm_area_struct *vma,
				 struct vm_area_struct *prev,
				 struct address_space *mapping)
{
	struct rb_node **link;
	struct vm_area_struct *parent;
	const pgoff_t pgoff_last = vma_last_pgoff(vma);

	if (!prev->shared.rb.rb_right) {
		parent = prev;
		link = &prev->shared.rb.rb_right;
	} else {
		parent = rb_entry(prev->shared.rb.rb_right,
				  struct vm_area_struct, shared.rb);
		if (parent->shared.rb_subtree_last < pgoff_last)
			parent->shared.rb_subtree_last = pgoff_last;
		while (parent->shared.rb.rb_left) {
			parent = rb_entry(parent->shared.rb.rb_left,
				struct vm_area_struct, shared.rb);
			if (parent->shared.rb_subtree_last < pgoff_last)
				parent->shared.rb_subtree_last = pgoff_last;
		}
		link = &parent->shared.rb.rb_left;
	}

	vma->shared.rb_subtree_last = pgoff_last;
	rb_link_node(&vma->shared.rb, &parent->shared.rb, link);
	rb_insert_augmented(&vma->shared.rb, &mapping->i_mmap.rb_root,
			    &__mapping_rmap_tree_augment);
}
#endif

/* Insert vma immediately after prev in the interval tree */
void mapping_rmap_tree_insert_after(struct vm_area_struct *vma,
				    struct vm_area_struct *prev,
				    struct address_space *mapping)
{
#ifdef __SAFE_C__
	VM_WARN_ON_ONCE_VMA(vma_start_pgoff(vma) != vma_start_pgoff(prev), vma);
	__mapping_rmap_tree_insert_after(vma, prev, mapping);
#else
	struct rb_node **link;
	struct vm_area_struct *parent;
	const pgoff_t pgoff_last = vma_last_pgoff(vma);

	VM_WARN_ON_ONCE_VMA(vma_start_pgoff(vma) != vma_start_pgoff(prev), vma);

	if (!prev->shared.rb.rb_right) {
		parent = prev;
		link = &prev->shared.rb.rb_right;
	} else {
		parent = rb_entry(prev->shared.rb.rb_right,
				  struct vm_area_struct, shared.rb);
		if (parent->shared.rb_subtree_last < pgoff_last)
			parent->shared.rb_subtree_last = pgoff_last;
		while (parent->shared.rb.rb_left) {
			parent = rb_entry(parent->shared.rb.rb_left,
				struct vm_area_struct, shared.rb);
			if (parent->shared.rb_subtree_last < pgoff_last)
				parent->shared.rb_subtree_last = pgoff_last;
		}
		link = &parent->shared.rb.rb_left;
	}

	vma->shared.rb_subtree_last = pgoff_last;
	rb_link_node(&vma->shared.rb, &parent->shared.rb, link);
	rb_insert_augmented(&vma->shared.rb, &mapping->i_mmap.rb_root,
			    &__mapping_rmap_tree_augment);
#endif
}

void mapping_rmap_tree_remove(struct vm_area_struct *vma,
			      struct address_space *mapping)
{
	__mapping_rmap_tree_remove(vma, &mapping->i_mmap);
}

static void mapping_rmap_tree_update_inplace(struct vm_area_struct *vma)
{
	/* Propagate all the way up the tree. */
	__mapping_rmap_tree_augment.propagate(&vma->shared.rb, NULL);
}

/**
 * mapping_rmap_tree_pre_update() - Prepare the file rmap tree for a change to
 * be made to @vma.
 * @vma: The VMA about to be updated.
 * @mapping: The file rmap to which @vma belongs.
 * @pgoff_unchanged: Whether @vma's page offset will remain unchanged.
 *
 * The file rmap lock must be held across the entire update.
 */
void mapping_rmap_tree_pre_update(struct vm_area_struct *vma,
				  struct address_space *mapping,
				  bool pgoff_unchanged)
{
	/* If the pgoff has changed, then remove and reinsert afterwards. */
	if (!pgoff_unchanged)
		mapping_rmap_tree_remove(vma, mapping);
}

/**
 * mapping_rmap_tree_post_update() - Update the file rmap tree to reflect a
 * change that has been made to @vma.
 * @vma: The VMA that has been updated.
 * @mapping: The file rmap to which @vma belongs.
 * @pgoff_unchanged: Whether @vma's page offset remained unchanged.
 *
 * mapping_rmap_tree_pre_update() must have been called prior to this.
 *
 * The file rmap lock must be held across the entire update.
 */
void mapping_rmap_tree_post_update(struct vm_area_struct *vma,
				   struct address_space *mapping,
				   bool pgoff_unchanged)
{
	if (pgoff_unchanged)
		mapping_rmap_tree_update_inplace(vma);
	else
		mapping_rmap_tree_insert(vma, mapping);
}

struct vm_area_struct *
mapping_rmap_tree_iter_first(struct address_space *mapping,
			     pgoff_t pgoff_start, pgoff_t pgoff_last)
{
	return __mapping_rmap_tree_iter_first(&mapping->i_mmap,
					      pgoff_start, pgoff_last);
}

struct vm_area_struct *
mapping_rmap_tree_iter_next(struct vm_area_struct *vma,
			    pgoff_t pgoff_start, pgoff_t pgoff_last)
{
	return __mapping_rmap_tree_iter_next(vma, pgoff_start, pgoff_last);
}

/* Anonymous interval tree (anon_vma->rb_root) */

static pgoff_t avc_start_pgoff(struct anon_vma_chain *avc)
{
	__unsafe {
		return vma_start_anon_pgoff(avc->vma);
	}
}

static pgoff_t avc_last_pgoff(struct anon_vma_chain *avc)
{
	__unsafe {
		return vma_last_anon_pgoff(avc->vma);
	}
}

INTERVAL_TREE_DEFINE(struct anon_vma_chain, rb, pgoff_t, rb_subtree_last,
		     avc_start_pgoff, avc_last_pgoff,
		     static, __anon_rmap_tree)

void anon_rmap_tree_insert(struct anon_vma_chain *avc,
			   struct anon_vma *anon_vma)
{
#ifdef CONFIG_DEBUG_VM_RB
	avc->cached_vma_start = avc_start_pgoff(avc);
	avc->cached_vma_last = avc_last_pgoff(avc);
#endif
	__anon_rmap_tree_insert(avc, &anon_vma->rb_root);
}

void anon_rmap_tree_remove(struct anon_vma_chain *avc,
			   struct anon_vma *anon_vma)
{
	__anon_rmap_tree_remove(avc, &anon_vma->rb_root);
}

static void anon_rmap_tree_update_inplace(struct anon_vma_chain *avc)
{
#ifdef CONFIG_DEBUG_VM_RB
	avc->cached_vma_last = avc_last_pgoff(avc);
#endif
	/* Propagate all the way up the tree. */
	__anon_rmap_tree_augment.propagate(&avc->rb, NULL);
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
__anon_rmap_tree_pre_update_vma(struct vm_area_struct *vma)
{
	struct anon_vma_chain *avc;

	list_for_each_entry(avc, &vma->anon_vma_chain, same_vma)
		anon_rmap_tree_remove(avc, avc->anon_vma);
}

__unsafe static __always_inline void
__anon_rmap_tree_post_update_vma(struct vm_area_struct *vma,
				 bool anon_pgoff_unchanged)
{
	struct anon_vma_chain *avc;

	list_for_each_entry(avc, &vma->anon_vma_chain, same_vma) {
		if (anon_pgoff_unchanged)
			anon_rmap_tree_update_inplace(avc);
		else
			anon_rmap_tree_insert(avc, avc->anon_vma);
	}
}
#endif

/**
 * anon_rmap_tree_pre_update_vma() - Prepare the anon rmap trees for a change
 * to be made to @vma.
 * @vma: The VMA about to be updated, which has an anon rmap assigned and is
 *       already inserted on its interval trees.
 * @anon_pgoff_unchanged: Whether @vma's anonymous page offset will remain
 *                        unchanged.
 *
 * The anon rmap lock must be held across the entire update.
 */
void anon_rmap_tree_pre_update_vma(struct vm_area_struct *vma,
				   bool anon_pgoff_unchanged)
{
	if (anon_pgoff_unchanged)
		return;

#ifdef __SAFE_C__
	__anon_rmap_tree_pre_update_vma(vma);
#else
	{
		struct anon_vma_chain *avc;

		/* If the pgoff has changed, then remove and reinsert afterwards. */
		list_for_each_entry(avc, &vma->anon_vma_chain, same_vma)
			anon_rmap_tree_remove(avc, avc->anon_vma);
	}
#endif
}

/**
 * anon_rmap_tree_post_update_vma() - Update the anon rmap trees to reflect a
 * change that has been made to @vma.
 * @vma: The VMA that has been updated.
 * @anon_pgoff_unchanged: Whether @vma's anonymous page offset remained
 *                        unchanged.
 *
 * anon_rmap_tree_pre_update_vma() must have been called prior to this.
 *
 * The anon rmap lock must be held across the entire update.
 */
void anon_rmap_tree_post_update_vma(struct vm_area_struct *vma,
				    bool anon_pgoff_unchanged)
{
#ifdef __SAFE_C__
	__anon_rmap_tree_post_update_vma(vma, anon_pgoff_unchanged);
#else
	struct anon_vma_chain *avc;

	list_for_each_entry(avc, &vma->anon_vma_chain, same_vma) {
		if (anon_pgoff_unchanged)
			anon_rmap_tree_update_inplace(avc);
		else
			anon_rmap_tree_insert(avc, avc->anon_vma);
	}
#endif
}

struct anon_vma_chain *
anon_rmap_tree_iter_first(struct anon_vma *anon_vma,
			  pgoff_t pgoff_start, pgoff_t pgoff_last)
{
	return __anon_rmap_tree_iter_first(&anon_vma->rb_root,
					   pgoff_start, pgoff_last);
}

struct anon_vma_chain *
anon_rmap_tree_iter_next(struct anon_vma_chain *avc,
			 pgoff_t pgoff_start, pgoff_t pgoff_last)
{
	return __anon_rmap_tree_iter_next(avc, pgoff_start, pgoff_last);
}

#ifdef CONFIG_DEBUG_VM_RB
void anon_rmap_tree_verify(struct anon_vma_chain *avc)
{
	WARN_ON_ONCE(avc->cached_vma_start != avc_start_pgoff(avc));
	WARN_ON_ONCE(avc->cached_vma_last != avc_last_pgoff(avc));
}
#endif

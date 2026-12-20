
#include <linux/atomic.h>
#include <linux/export.h>
#include <linux/generic-radix-tree.h>
#include <linux/gfp.h>
#include <linux/kmemleak.h>

__unsafe static inline void *_Unchecked genradix_null_ptr(void)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(void *_Unchecked, 0);
#else
	return NULL;
#endif
}

__unsafe static inline struct genradix_root *_Unchecked __safec_nullable
genradix_read_root(const struct __genradix *radix)
{
	return READ_ONCE(radix->root);
}

static inline struct genradix_node *_Unchecked __safec_nullable
genradix_take_prealloc(struct genradix_node *_Unchecked __safec_nullable *preallocated)
{
	struct genradix_node *_Unchecked __safec_nullable n = *preallocated;

	*preallocated = NULL;
	return n;
}

__unsafe static inline struct genradix_node *_Unchecked __safec_nullable
genradix_get_child(const struct genradix_node *_Unchecked n, unsigned int idx)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct genradix_node *_Unchecked __safec_nullable,
				     n->children[idx]);
#else
	return n->children[idx];
#endif
}

__unsafe static inline void *
genradix_data_ptr(struct __genradix *radix, struct genradix_node *_Unchecked n,
		  size_t offset)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(void *, &n->data[offset]);
#else
	return &n->data[offset];
#endif
}

/*
 * Returns pointer to the specified byte @offset within @radix, or NULL if not
 * allocated
 */
void *__genradix_ptr(struct __genradix *radix, size_t offset)
{
	return __genradix_ptr_inlined(radix, offset);
}
EXPORT_SYMBOL(__genradix_ptr);

/*
 * Returns pointer to the specified byte @offset within @radix, allocating it if
 * necessary - newly allocated slots are always zeroed out:
 */
__unsafe void *__genradix_ptr_alloc(struct __genradix *radix, size_t offset,
			   struct genradix_node *_Unchecked __safec_nullable *__safec_nullable preallocated,
			   gfp_t gfp_mask)
{
	struct genradix_root *_Unchecked __safec_nullable v = READ_ONCE(radix->root);
	struct genradix_node *_Unchecked __safec_nullable n, *_Unchecked __safec_nullable new_node = NULL;
	unsigned level;

	if (preallocated)
		new_node = genradix_take_prealloc(preallocated);

	/* Increase tree depth if necessary: */
	while (1) {
		struct genradix_root *_Unchecked __safec_nullable r = v, *_Unchecked new_root;

		n	= genradix_root_to_node(r);
		level	= genradix_root_to_depth(r);

		if (n && ilog2(offset) < genradix_depth_shift(level))
			break;

		if (!new_node) {
			new_node = genradix_alloc_node(gfp_mask);
			if (!new_node)
				return genradix_null_ptr();
		}

#ifdef __SAFE_C__
		new_node->children[0] = (uintptr_t)n;
		new_root = __unsafe_forge_single(struct genradix_root *_Unchecked,
			(unsigned long) new_node | (n ? level + 1 : 0));

		if ((v = cmpxchg_release(&radix->root, r, new_root)) == r) {
			v = new_root;
			new_node = NULL;
		} else {
			new_node->children[0] = 0;
		}
#else
		new_node->children[0] = n;
		new_root = ((struct genradix_root *)
			    ((unsigned long) new_node | (n ? level + 1 : 0)));

		if ((v = cmpxchg_release(&radix->root, r, new_root)) == r) {
			v = new_root;
			new_node = NULL;
		} else {
			new_node->children[0] = NULL;
		}
#endif
	}

	while (level--) {
#ifdef __SAFE_C__
		uintptr_t *p;
		uintptr_t child_val;

		if (!n)
			return genradix_null_ptr();
		p = &n->children[offset >> genradix_depth_shift(level)];
		offset &= genradix_depth_size(level) - 1;

		child_val = READ_ONCE(*p);
		if (!child_val) {
			if (!new_node) {
				new_node = genradix_alloc_node(gfp_mask);
				if (!new_node)
					return genradix_null_ptr();
			}

			child_val = cmpxchg_release(p, 0, (uintptr_t)new_node);
			if (!child_val) {
				child_val = (uintptr_t)new_node;
				new_node = NULL;
			}
		}
		n = __unsafe_forge_single(struct genradix_node *_Unchecked __safec_nullable,
					  child_val);
#else
		struct genradix_node **p =
			&n->children[offset >> genradix_depth_shift(level)];
		offset &= genradix_depth_size(level) - 1;

		n = READ_ONCE(*p);
		if (!n) {
			if (!new_node) {
				new_node = genradix_alloc_node(gfp_mask);
				if (!new_node)
					return NULL;
			}

			if (!(n = cmpxchg_release(p, NULL, new_node)))
				swap(n, new_node);
		}
#endif
	}

	if (new_node)
		genradix_free_node(new_node);

	if (!n)
		return genradix_null_ptr();
	return genradix_data_ptr(radix, n, offset);
}
EXPORT_SYMBOL(__genradix_ptr_alloc);

__unsafe void *__genradix_iter_peek(struct genradix_iter *iter,
			   struct __genradix *radix,
			   size_t objs_per_page)
{
	struct genradix_root *_Unchecked __safec_nullable r;
	struct genradix_node *_Unchecked __safec_nullable n;
	unsigned level, i;

	if (iter->offset == SIZE_MAX)
		return genradix_null_ptr();

restart:
	r = genradix_read_root(radix);
	if (!r)
		return genradix_null_ptr();

	n	= genradix_root_to_node(r);
	level	= genradix_root_to_depth(r);

	if (!n || ilog2(iter->offset) >= genradix_depth_shift(level))
		return genradix_null_ptr();

	while (level) {
		level--;

		i = (iter->offset >> genradix_depth_shift(level)) &
			(GENRADIX_ARY - 1);

		while (!genradix_get_child(n, i)) {
			size_t objs_per_ptr = genradix_depth_size(level);

			if (iter->offset + objs_per_ptr < iter->offset) {
				iter->offset	= SIZE_MAX;
				iter->pos	= SIZE_MAX;
				return genradix_null_ptr();
			}

			i++;
			iter->offset = round_down(iter->offset + objs_per_ptr,
						  objs_per_ptr);
			iter->pos = (iter->offset >> GENRADIX_NODE_SHIFT) *
				objs_per_page;
			if (i == GENRADIX_ARY)
				goto restart;
		}

		n = genradix_get_child(n, i);
		if (!n)
			return genradix_null_ptr();
	}

	return genradix_data_ptr(radix, n, iter->offset & (GENRADIX_NODE_SIZE - 1));
}
EXPORT_SYMBOL(__genradix_iter_peek);

__unsafe void *__genradix_iter_peek_prev(struct genradix_iter *iter,
				struct __genradix *radix,
				size_t objs_per_page,
				size_t obj_size_plus_page_remainder)
{
	struct genradix_root *_Unchecked __safec_nullable r;
	struct genradix_node *_Unchecked __safec_nullable n;
	unsigned level, i;

	if (iter->offset == SIZE_MAX)
		return genradix_null_ptr();

restart:
	r = genradix_read_root(radix);
	if (!r)
		return genradix_null_ptr();

	n	= genradix_root_to_node(r);
	level	= genradix_root_to_depth(r);

	if (!n)
		return genradix_null_ptr();

	if (ilog2(iter->offset) >= genradix_depth_shift(level)) {
		iter->offset = genradix_depth_size(level);
		iter->pos = (iter->offset >> GENRADIX_NODE_SHIFT) * objs_per_page;

		iter->offset -= obj_size_plus_page_remainder;
		iter->pos--;
	}

	while (level) {
		level--;

		i = (iter->offset >> genradix_depth_shift(level)) &
			(GENRADIX_ARY - 1);

		while (!genradix_get_child(n, i)) {
			size_t objs_per_ptr = genradix_depth_size(level);

			iter->offset = round_down(iter->offset, objs_per_ptr);
			iter->pos = (iter->offset >> GENRADIX_NODE_SHIFT) * objs_per_page;

			if (!iter->offset)
				return genradix_null_ptr();

			iter->offset -= obj_size_plus_page_remainder;
			iter->pos--;

			if (!i)
				goto restart;
			--i;
		}

		n = genradix_get_child(n, i);
		if (!n)
			return genradix_null_ptr();
	}

	return genradix_data_ptr(radix, n, iter->offset & (GENRADIX_NODE_SIZE - 1));
}
EXPORT_SYMBOL(__genradix_iter_peek_prev);

static void genradix_free_recurse(
				  struct genradix_node *_Unchecked __safec_nullable n,
				  unsigned level)
{
	if (!n)
		return;

	if (level) {
		unsigned i;

		for (i = 0; i < GENRADIX_ARY; i++) {
			struct genradix_node *_Unchecked __safec_nullable child =
				genradix_get_child(n, i);
			if (child)
				genradix_free_recurse(child, level - 1);
		}
	}

	genradix_free_node(n);
}

int __genradix_prealloc(struct __genradix *radix, size_t size,
			gfp_t gfp_mask)
{
	size_t offset;

	for (offset = 0; offset < size; offset += GENRADIX_NODE_SIZE)
		if (!__genradix_ptr_alloc(radix, offset, NULL, gfp_mask))
			return -ENOMEM;

	return 0;
}
EXPORT_SYMBOL(__genradix_prealloc);

__unsafe void __genradix_free(struct __genradix *radix)
{
	struct genradix_root *_Unchecked __safec_nullable r = xchg(&radix->root, NULL);

	genradix_free_recurse(genradix_root_to_node(r),
			      genradix_root_to_depth(r));
}
EXPORT_SYMBOL(__genradix_free);


#include <linux/atomic.h>
#include <linux/export.h>
#include <linux/generic-radix-tree.h>
#include <linux/gfp.h>
#include <linux/kmemleak.h>

static inline void *genradix_null_ptr(void)
{
#ifdef __SAFE_C__
	__unsafe {
		return __unsafe_forge_single(void *, 0);
	}
#else
	return NULL;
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
void *__genradix_ptr_alloc(struct __genradix *radix, size_t offset,
			   struct genradix_node **preallocated,
			   gfp_t gfp_mask)
{
	struct genradix_root *__safec_nullable v = READ_ONCE(radix->root);
	struct genradix_node *__safec_nullable n, *__safec_nullable new_node = NULL;
	unsigned level;

	if (preallocated) {
#ifdef __SAFE_C__
		__unsafe {
			new_node = *preallocated;
			*preallocated = __unsafe_forge_single(struct genradix_node *, 0);
		}
#else
		swap(new_node, *preallocated);
#endif
	}

	/* Increase tree depth if necessary: */
	while (1) {
		struct genradix_root *__safec_nullable r = v, *new_root;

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
		__unsafe {
			new_node->children[0] = n ? n : __unsafe_forge_single(struct genradix_node *, 0);
			new_root = __unsafe_forge_single(struct genradix_root *,
				(unsigned long) new_node | (n ? level + 1 : 0));

			if ((v = cmpxchg_release(&radix->root, r, new_root)) == r) {
				v = new_root;
				new_node = NULL;
			} else {
				new_node->children[0] = __unsafe_forge_single(struct genradix_node *, 0);
			}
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
		struct genradix_node *__single *p;

		if (!n)
			return genradix_null_ptr();
		__unsafe {
			p = &n->children[offset >> genradix_depth_shift(level)];
			offset &= genradix_depth_size(level) - 1;

			n = READ_ONCE(*p);
			if (!n) {
				if (!new_node) {
					new_node = genradix_alloc_node(gfp_mask);
					if (!new_node)
						return genradix_null_ptr();
				}

				if (!(n = cmpxchg_release(p,
						__unsafe_forge_single(struct genradix_node *, 0),
						new_node)))
					swap(n, new_node);
			}
		}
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
	__unsafe {
		return __unsafe_forge_single(void *, &n->data[offset]);
	}
}
EXPORT_SYMBOL(__genradix_ptr_alloc);

void *__genradix_iter_peek(struct genradix_iter *iter,
			   struct __genradix *radix,
			   size_t objs_per_page)
{
	struct genradix_root *__safec_nullable r;
	struct genradix_node *__safec_nullable n;
	unsigned level, i;

	if (iter->offset == SIZE_MAX)
		return genradix_null_ptr();

restart:
	r = READ_ONCE(radix->root);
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

#ifdef __SAFE_C__
		__unsafe {
			while (!n->children[i]) {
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

			n = n->children[i];
			if (!n)
				return genradix_null_ptr();
		}
#else
		while (!n->children[i]) {
			size_t objs_per_ptr = genradix_depth_size(level);

			if (iter->offset + objs_per_ptr < iter->offset) {
				iter->offset	= SIZE_MAX;
				iter->pos	= SIZE_MAX;
				return NULL;
			}

			i++;
			iter->offset = round_down(iter->offset + objs_per_ptr,
						  objs_per_ptr);
			iter->pos = (iter->offset >> GENRADIX_NODE_SHIFT) *
				objs_per_page;
			if (i == GENRADIX_ARY)
				goto restart;
		}

		n = n->children[i];
#endif
	}

	__unsafe {
		return __unsafe_forge_single(void *,
			&n->data[iter->offset & (GENRADIX_NODE_SIZE - 1)]);
	}
}
EXPORT_SYMBOL(__genradix_iter_peek);

void *__genradix_iter_peek_prev(struct genradix_iter *iter,
				struct __genradix *radix,
				size_t objs_per_page,
				size_t obj_size_plus_page_remainder)
{
	struct genradix_root *__safec_nullable r;
	struct genradix_node *__safec_nullable n;
	unsigned level, i;

	if (iter->offset == SIZE_MAX)
		return genradix_null_ptr();

restart:
	r = READ_ONCE(radix->root);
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

#ifdef __SAFE_C__
		__unsafe {
			while (!n->children[i]) {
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

			n = n->children[i];
			if (!n)
				return genradix_null_ptr();
		}
#else
		while (!n->children[i]) {
			size_t objs_per_ptr = genradix_depth_size(level);

			iter->offset = round_down(iter->offset, objs_per_ptr);
			iter->pos = (iter->offset >> GENRADIX_NODE_SHIFT) * objs_per_page;

			if (!iter->offset)
				return NULL;

			iter->offset -= obj_size_plus_page_remainder;
			iter->pos--;

			if (!i)
				goto restart;
			--i;
		}

		n = n->children[i];
#endif
	}

	__unsafe {
		return __unsafe_forge_single(void *,
			&n->data[iter->offset & (GENRADIX_NODE_SIZE - 1)]);
	}
}
EXPORT_SYMBOL(__genradix_iter_peek_prev);

static void genradix_free_recurse(
				  struct genradix_node *__safec_nullable n,
				  unsigned level)
{
	if (!n)
		return;

	if (level) {
		unsigned i;

		__unsafe {
			for (i = 0; i < GENRADIX_ARY; i++)
				if (n->children[i])
					genradix_free_recurse(n->children[i], level - 1);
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

void __genradix_free(struct __genradix *radix)
{
	struct genradix_root *r = xchg(&radix->root, NULL);

	genradix_free_recurse(genradix_root_to_node(r),
			      genradix_root_to_depth(r));
}
EXPORT_SYMBOL(__genradix_free);

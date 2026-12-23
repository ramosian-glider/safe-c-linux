/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_MIN_HEAP_H
#define _LINUX_MIN_HEAP_H

#include <linux/bug.h>
#include <linux/string.h>
#include <linux/types.h>

/*
 * The Min Heap API provides utilities for managing min-heaps, a binary tree
 * structure where each node's value is less than or equal to its children's
 * values, ensuring the smallest element is at the root.
 *
 * Users should avoid directly calling functions prefixed with __min_heap_*().
 * Instead, use the provided macro wrappers.
 *
 * For further details and examples, refer to Documentation/core-api/min_heap.rst.
 */

/**
 * Data structure to hold a min-heap.
 * @nr: Number of elements currently in the heap.
 * @size: Maximum number of elements that can be held in current storage.
 * @data: Pointer to the start of array holding the heap elements.
 * @preallocated: Start of the static preallocated array holding the heap elements.
 */
#define MIN_HEAP_PREALLOCATED(_type, _name, _nr)	\
struct _name {	\
	size_t nr;	\
	size_t size;	\
	_type *_Unchecked data;	\
	_type preallocated[_nr];	\
}

#define DEFINE_MIN_HEAP(_type, _name) MIN_HEAP_PREALLOCATED(_type, _name, 0)

typedef DEFINE_MIN_HEAP(char, min_heap_char) min_heap_char;

#define __minheap_cast(_heap)		(typeof((_heap)->data[0]) *)
#define __minheap_obj_size(_heap)	sizeof((_heap)->data[0])

/**
 * struct min_heap_callbacks - Data/functions to customise the min_heap.
 * @less: Partial order function for this heap.
 * @swp: Swap elements function.
 */
struct min_heap_callbacks {
	bool (*less)(const void *lhs, const void *rhs, void *__safec_nullable args);
	void (*__safec_nullable swp)(void *lhs, void *rhs, void *__safec_nullable args);
};

/**
 * is_aligned - is this pointer & size okay for word-wide copying?
 * @base: pointer to data
 * @size: size of each element
 * @align: required alignment (typically 4 or 8)
 *
 * Returns true if elements can be copied using word loads and stores.
 * The size must be a multiple of the alignment, and the base address must
 * be if we do not have CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS.
 *
 * For some reason, gcc doesn't know to optimize "if (a & mask || b & mask)"
 * to "if ((a | b) & mask)", so we do that by hand.
 */
__attribute_const__ __always_inline
static bool is_aligned(const void *base, size_t size, unsigned char align)
{
	unsigned char lsbits = (unsigned char)size;

	(void)base;
#ifndef CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS
	lsbits |= (unsigned char)(uintptr_t)base;
#endif
	return (lsbits & (align - 1)) == 0;
}

/**
 * swap_words_32 - swap two elements in 32-bit chunks
 * @a: pointer to the first element to swap
 * @b: pointer to the second element to swap
 * @n: element size (must be a multiple of 4)
 *
 * Exchange the two objects in memory.  This exploits base+index addressing,
 * which basically all CPUs have, to minimize loop overhead computations.
 *
 * For some reason, on x86 gcc 7.3.0 adds a redundant test of n at the
 * bottom of the loop, even though the zero flag is still valid from the
 * subtract (since the intervening mov instructions don't alter the flags).
 * Gcc 8.1.0 doesn't have that problem.
 */
static __always_inline
void swap_words_32(void *a, void *b, size_t n)
{
#ifdef __SAFE_C__
	__unsafe {
		u8 *__unsafe_indexable pa = __unsafe_forge_single(u8 *, a);
		u8 *__unsafe_indexable pb = __unsafe_forge_single(u8 *, b);
		do {
			u32 t = *(u32 *)(pa + (n -= 4));
			*(u32 *)(pa + n) = *(u32 *)(pb + n);
			*(u32 *)(pb + n) = t;
		} while (n);
	}
#else
	do {
		u32 t = *(u32 *)(a + (n -= 4));
		*(u32 *)(a + n) = *(u32 *)(b + n);
		*(u32 *)(b + n) = t;
	} while (n);
#endif
}

/**
 * swap_words_64 - swap two elements in 64-bit chunks
 * @a: pointer to the first element to swap
 * @b: pointer to the second element to swap
 * @n: element size (must be a multiple of 8)
 *
 * Exchange the two objects in memory.  This exploits base+index
 * addressing, which basically all CPUs have, to minimize loop overhead
 * computations.
 *
 * We'd like to use 64-bit loads if possible.  If they're not, emulating
 * one requires base+index+4 addressing which x86 has but most other
 * processors do not.  If CONFIG_64BIT, we definitely have 64-bit loads,
 * but it's possible to have 64-bit loads without 64-bit pointers (e.g.
 * x32 ABI).  Are there any cases the kernel needs to worry about?
 */
static __always_inline
void swap_words_64(void *a, void *b, size_t n)
{
#ifdef __SAFE_C__
	__unsafe {
		u8 *__unsafe_indexable pa = __unsafe_forge_single(u8 *, a);
		u8 *__unsafe_indexable pb = __unsafe_forge_single(u8 *, b);
		do {
#ifdef CONFIG_64BIT
			u64 t = *(u64 *)(pa + (n -= 8));
			*(u64 *)(pa + n) = *(u64 *)(pb + n);
			*(u64 *)(pb + n) = t;
#else
			/* Use two 32-bit transfers to avoid base+index+4 addressing */
			u32 t = *(u32 *)(pa + (n -= 4));
			*(u32 *)(pa + n) = *(u32 *)(pb + n);
			*(u32 *)(pb + n) = t;

			t = *(u32 *)(pa + (n -= 4));
			*(u32 *)(pa + n) = *(u32 *)(pb + n);
			*(u32 *)(pb + n) = t;
#endif
		} while (n);
	}
#else
	do {
#ifdef CONFIG_64BIT
		u64 t = *(u64 *)(a + (n -= 8));
		*(u64 *)(a + n) = *(u64 *)(b + n);
		*(u64 *)(b + n) = t;
#else
		/* Use two 32-bit transfers to avoid base+index+4 addressing */
		u32 t = *(u32 *)(a + (n -= 4));
		*(u32 *)(a + n) = *(u32 *)(b + n);
		*(u32 *)(b + n) = t;

		t = *(u32 *)(a + (n -= 4));
		*(u32 *)(a + n) = *(u32 *)(b + n);
		*(u32 *)(b + n) = t;
#endif
	} while (n);
#endif
}

/**
 * swap_bytes - swap two elements a byte at a time
 * @a: pointer to the first element to swap
 * @b: pointer to the second element to swap
 * @n: element size
 *
 * This is the fallback if alignment doesn't allow using larger chunks.
 */
static __always_inline
void swap_bytes(void *a, void *b, size_t n)
{
#ifdef __SAFE_C__
	__unsafe {
		char *__unsafe_indexable pa = __unsafe_forge_single(char *, a);
		char *__unsafe_indexable pb = __unsafe_forge_single(char *, b);
		do {
			char t = pa[--n];
			pa[n] = pb[n];
			pb[n] = t;
		} while (n);
	}
#else
	do {
		char t = ((char *)a)[--n];
		((char *)a)[n] = ((char *)b)[n];
		((char *)b)[n] = t;
	} while (n);
#endif
}

/*
 * The values are arbitrary as long as they can't be confused with
 * a pointer, but small integers make for the smallest compare
 * instructions.
 */
#ifdef __SAFE_C__
typedef void (*__safec_min_heap_swp_t)(void *lhs, void *rhs, void *__safec_nullable args);

__unsafe static inline __safec_min_heap_swp_t __safec_nullable
__safec_swap_sentinel(uintptr_t v)
{
	return __unsafe_forge_single(__safec_min_heap_swp_t __safec_nullable, v);
}
#define SWAP_WORDS_64 ((__safec_min_heap_swp_t __safec_nullable)NULL)
#define SWAP_WORDS_32 __safec_swap_sentinel(1)
#define SWAP_BYTES    __safec_swap_sentinel(2)
#else
#define SWAP_WORDS_64 ((void (*)(void *, void *, void *))0)
#define SWAP_WORDS_32 ((void (*)(void *, void *, void *))1)
#define SWAP_BYTES    ((void (*)(void *, void *, void *))2)
#endif

/*
 * Selects the appropriate swap function based on the element size.
 */
static __always_inline
void *__safec_nullable select_swap_func(const void *base, size_t size)
{
	__unsafe {
		if (is_aligned(base, size, 8))
			return __unsafe_forge_single(void *__safec_nullable, SWAP_WORDS_64);
		else if (is_aligned(base, size, 4))
			return __unsafe_forge_single(void *__safec_nullable, SWAP_WORDS_32);
		else
			return __unsafe_forge_single(void *__safec_nullable, SWAP_BYTES);
	}
}

#ifdef __SAFE_C__
__unsafe static inline __safec_min_heap_swp_t __safec_nullable
__safec_select_swap_fn(const void *base, size_t size)
{
	return __unsafe_forge_single(__safec_min_heap_swp_t __safec_nullable,
				     select_swap_func(base, size));
}
#else
#define __safec_select_swap_fn(base, size) select_swap_func(base, size)
#endif

static __always_inline
void do_swap(void *a, void *b, size_t size,
	     void (*__safec_nullable swap_func)(void *lhs, void *rhs, void *__safec_nullable args),
	     void *__safec_nullable priv)
{
	if (swap_func == SWAP_WORDS_64)
		swap_words_64(a, b, size);
	else if (swap_func == SWAP_WORDS_32)
		swap_words_32(a, b, size);
	else if (swap_func == SWAP_BYTES)
		swap_bytes(a, b, size);
	else
		swap_func(a, b, priv);
}

/**
 * parent - given the offset of the child, find the offset of the parent.
 * @i: the offset of the heap element whose parent is sought.  Non-zero.
 * @lsbit: a precomputed 1-bit mask, equal to "size & -size"
 * @size: size of each element
 *
 * In terms of array indexes, the parent of element j = @i/@size is simply
 * (j-1)/2.  But when working in byte offsets, we can't use implicit
 * truncation of integer divides.
 *
 * Fortunately, we only need one bit of the quotient, not the full divide.
 * @size has a least significant bit.  That bit will be clear if @i is
 * an even multiple of @size, and set if it's an odd multiple.
 *
 * Logically, we're doing "if (i & lsbit) i -= size;", but since the
 * branch is unpredictable, it's done with a bit of clever branch-free
 * code instead.
 */
__attribute_const__ __always_inline
static size_t parent(size_t i, unsigned int lsbit, size_t size)
{
	i -= size;
	i -= size & -(i & lsbit);
	return i / 2;
}

/* Initialize a min-heap. */
static __always_inline
void __min_heap_init_inline(min_heap_char *heap, void *__safec_nullable data, size_t size)
{
	heap->nr = 0;
	heap->size = size;
	if (data) {
		__unsafe { heap->data = __unsafe_forge_single(char *, data); }
	} else
		heap->data = heap->preallocated;
}

#define min_heap_init_inline(_heap, _data, _size)	\
	__min_heap_init_inline(container_of(&(_heap)->nr, min_heap_char, nr), _data, _size)

/* Get the minimum element from the heap. */
static __always_inline
void *__safec_nullable __min_heap_peek_inline(struct min_heap_char *heap)
{
	return heap->nr ? heap->data : NULL;
}

#ifdef __SAFE_C__
#define min_heap_peek_inline(_heap) ({					\
	typeof(_heap) __mh = (_heap);					\
	void *__single __safec_nullable __p =				\
		__min_heap_peek_inline(container_of(&__mh->nr, min_heap_char, nr)); \
	typeof((__mh)->data[0]) *__single __safec_nullable __res = NULL; \
	__unsafe {							\
		__res = __unsafe_forge_single(typeof((__mh)->data[0]) *__safec_nullable, __p); \
	}								\
	__res;								\
})
#else
#define min_heap_peek_inline(_heap)	\
	(__minheap_cast(_heap)	\
	 __min_heap_peek_inline(container_of(&(_heap)->nr, min_heap_char, nr)))
#endif

/* Check if the heap is full. */
static __always_inline
bool __min_heap_full_inline(min_heap_char *heap)
{
	return heap->nr == heap->size;
}

#define min_heap_full_inline(_heap)	\
	__min_heap_full_inline(container_of(&(_heap)->nr, min_heap_char, nr))

/* Sift the element at pos down the heap. */
static __always_inline
void __min_heap_sift_down_inline(min_heap_char *heap, size_t pos, size_t elem_size,
				 const struct min_heap_callbacks *func,
				 void *__safec_nullable args)
{
	const unsigned long lsbit = elem_size & -elem_size;
#ifdef __SAFE_C__
	char *data;
#else
	void *data = heap->data;
#endif
	void (*__safec_nullable swp)(void *lhs, void *rhs, void *__safec_nullable args) = func->swp;
	/* pre-scale counters for performance */
	size_t a = pos * elem_size;
	size_t b, c, d;
	size_t n = heap->nr * elem_size;

#ifdef __SAFE_C__
	__unsafe {
		data = __unsafe_forge_bidi_indexable(char *, heap->data, heap->size * elem_size);
	}
#endif
	if (!swp)
		swp = __safec_select_swap_fn(data, elem_size);

	/* Find the sift-down path all the way to the leaves. */
	for (b = a; c = 2 * b + elem_size, (d = c + elem_size) < n;)
		b = func->less(data + c, data + d, args) ? c : d;

	/* Special case for the last leaf with no sibling. */
	if (d == n)
		b = c;

	/* Backtrack to the correct location. */
	while (b != a && func->less(data + a, data + b, args))
		b = parent(b, lsbit, elem_size);

	/* Shift the element into its correct place. */
	c = b;
	while (b != a) {
		b = parent(b, lsbit, elem_size);
		do_swap(data + b, data + c, elem_size, swp, args);
	}
}

#define min_heap_sift_down_inline(_heap, _pos, _func, _args)	\
	__min_heap_sift_down_inline(container_of(&(_heap)->nr, min_heap_char, nr), _pos,	\
				    __minheap_obj_size(_heap), _func, _args)

/* Sift up ith element from the heap, O(log2(nr)). */
static __always_inline
void __min_heap_sift_up_inline(min_heap_char *heap, size_t elem_size, size_t idx,
			       const struct min_heap_callbacks *func,
			       void *__safec_nullable args)
{
	const unsigned long lsbit = elem_size & -elem_size;
#ifdef __SAFE_C__
	char *data;
#else
	void *data = heap->data;
#endif
	void (*__safec_nullable swp)(void *lhs, void *rhs, void *__safec_nullable args) = func->swp;
	/* pre-scale counters for performance */
	size_t a = idx * elem_size, b;

#ifdef __SAFE_C__
	__unsafe {
		data = __unsafe_forge_bidi_indexable(char *, heap->data, heap->size * elem_size);
	}
#endif
	if (!swp)
		swp = __safec_select_swap_fn(data, elem_size);

	while (a) {
		b = parent(a, lsbit, elem_size);
		if (func->less(data + b, data + a, args))
			break;
		do_swap(data + a, data + b, elem_size, swp, args);
		a = b;
	}
}

#define min_heap_sift_up_inline(_heap, _idx, _func, _args)	\
	__min_heap_sift_up_inline(container_of(&(_heap)->nr, min_heap_char, nr),	\
				  __minheap_obj_size(_heap), _idx, _func, _args)

/* Floyd's approach to heapification that is O(nr). */
static __always_inline
void __min_heapify_all_inline(min_heap_char *heap, size_t elem_size,
			      const struct min_heap_callbacks *func,
			      void *__safec_nullable args)
{
	ssize_t i;

	for (i = heap->nr / 2 - 1; i >= 0; i--)
		__min_heap_sift_down_inline(heap, i, elem_size, func, args);
}

#define min_heapify_all_inline(_heap, _func, _args)	\
	__min_heapify_all_inline(container_of(&(_heap)->nr, min_heap_char, nr),	\
				 __minheap_obj_size(_heap), _func, _args)

/* Remove minimum element from the heap, O(log2(nr)). */
static __always_inline
bool __min_heap_pop_inline(min_heap_char *heap, size_t elem_size,
			   const struct min_heap_callbacks *func,
			   void *__safec_nullable args)
{
#ifdef __SAFE_C__
	char *data;
#else
	void *data = heap->data;
#endif

	if (WARN_ONCE(heap->nr <= 0, "Popping an empty heap"))
		return false;

#ifdef __SAFE_C__
	__unsafe {
		data = __unsafe_forge_bidi_indexable(char *, heap->data, heap->size * elem_size);
	}
#endif
	/* Place last element at the root (position 0) and then sift down. */
	heap->nr--;
	memcpy(data, data + (heap->nr * elem_size), elem_size);
	__min_heap_sift_down_inline(heap, 0, elem_size, func, args);

	return true;
}

#define min_heap_pop_inline(_heap, _func, _args)	\
	__min_heap_pop_inline(container_of(&(_heap)->nr, min_heap_char, nr),	\
			      __minheap_obj_size(_heap), _func, _args)

/*
 * Remove the minimum element and then push the given element. The
 * implementation performs 1 sift (O(log2(nr))) and is therefore more
 * efficient than a pop followed by a push that does 2.
 */
static __always_inline
void __min_heap_pop_push_inline(min_heap_char *heap, const void *element, size_t elem_size,
				const struct min_heap_callbacks *func,
				void *__safec_nullable args)
{
#ifdef __SAFE_C__
	char *data;
	const char *elem_buf;
	__unsafe {
		data = __unsafe_forge_bidi_indexable(char *, heap->data, heap->size * elem_size);
		elem_buf = __unsafe_forge_bidi_indexable(const char *, element, elem_size);
	}
	memcpy(data, elem_buf, elem_size);
#else
	memcpy(heap->data, element, elem_size);
#endif
	__min_heap_sift_down_inline(heap, 0, elem_size, func, args);
}

#define min_heap_pop_push_inline(_heap, _element, _func, _args)	\
	__min_heap_pop_push_inline(container_of(&(_heap)->nr, min_heap_char, nr), _element,	\
				   __minheap_obj_size(_heap), _func, _args)

/* Push an element on to the heap, O(log2(nr)). */
static __always_inline
bool __min_heap_push_inline(min_heap_char *heap, const void *element, size_t elem_size,
			    const struct min_heap_callbacks *func,
			    void *__safec_nullable args)
{
#ifdef __SAFE_C__
	char *data;
	const char *elem_buf;
#else
	void *data = heap->data;
#endif
	size_t pos;

	if (WARN_ONCE(heap->nr >= heap->size, "Pushing on a full heap"))
		return false;

	/* Place at the end of data. */
	pos = heap->nr;
#ifdef __SAFE_C__
	__unsafe {
		data = __unsafe_forge_bidi_indexable(char *, heap->data, heap->size * elem_size);
		elem_buf = __unsafe_forge_bidi_indexable(const char *, element, elem_size);
	}
	memcpy(data + (pos * elem_size), elem_buf, elem_size);
#else
	memcpy(data + (pos * elem_size), element, elem_size);
#endif
	heap->nr++;

	/* Sift child at pos up. */
	__min_heap_sift_up_inline(heap, elem_size, pos, func, args);

	return true;
}

#define min_heap_push_inline(_heap, _element, _func, _args)	\
	__min_heap_push_inline(container_of(&(_heap)->nr, min_heap_char, nr), _element,	\
					    __minheap_obj_size(_heap), _func, _args)

/* Remove ith element from the heap, O(log2(nr)). */
static __always_inline
bool __min_heap_del_inline(min_heap_char *heap, size_t elem_size, size_t idx,
			   const struct min_heap_callbacks *func,
			   void *__safec_nullable args)
{
#ifdef __SAFE_C__
	char *data;
#else
	void *data = heap->data;
#endif
	void (*__safec_nullable swp)(void *lhs, void *rhs, void *__safec_nullable args) = func->swp;

	if (WARN_ONCE(heap->nr <= 0, "Popping an empty heap"))
		return false;

#ifdef __SAFE_C__
	__unsafe {
		data = __unsafe_forge_bidi_indexable(char *, heap->data, heap->size * elem_size);
	}
#endif
	if (!swp)
		swp = __safec_select_swap_fn(data, elem_size);

	/* Place last element at the root (position 0) and then sift down. */
	heap->nr--;
	if (idx == heap->nr)
		return true;
	do_swap(data + (idx * elem_size), data + (heap->nr * elem_size), elem_size, swp, args);
	__min_heap_sift_up_inline(heap, elem_size, idx, func, args);
	__min_heap_sift_down_inline(heap, idx, elem_size, func, args);

	return true;
}

#define min_heap_del_inline(_heap, _idx, _func, _args)	\
	__min_heap_del_inline(container_of(&(_heap)->nr, min_heap_char, nr),	\
			      __minheap_obj_size(_heap), _idx, _func, _args)

void __min_heap_init(min_heap_char *heap, void *__safec_nullable data, size_t size);
void *__safec_nullable __min_heap_peek(struct min_heap_char *heap);
bool __min_heap_full(min_heap_char *heap);
void __min_heap_sift_down(min_heap_char *heap, size_t pos, size_t elem_size,
			  const struct min_heap_callbacks *func,
			  void *__safec_nullable args);
void __min_heap_sift_up(min_heap_char *heap, size_t elem_size, size_t idx,
			const struct min_heap_callbacks *func,
			void *__safec_nullable args);
void __min_heapify_all(min_heap_char *heap, size_t elem_size,
		       const struct min_heap_callbacks *func,
		       void *__safec_nullable args);
bool __min_heap_pop(min_heap_char *heap, size_t elem_size,
		    const struct min_heap_callbacks *func,
		    void *__safec_nullable args);
void __min_heap_pop_push(min_heap_char *heap, const void *element, size_t elem_size,
			 const struct min_heap_callbacks *func,
			 void *__safec_nullable args);
bool __min_heap_push(min_heap_char *heap, const void *element, size_t elem_size,
		     const struct min_heap_callbacks *func,
		     void *__safec_nullable args);
bool __min_heap_del(min_heap_char *heap, size_t elem_size, size_t idx,
		    const struct min_heap_callbacks *func,
		    void *__safec_nullable args);

#define min_heap_init(_heap, _data, _size)	\
	__min_heap_init(container_of(&(_heap)->nr, min_heap_char, nr), _data, _size)
#ifdef __SAFE_C__
#define min_heap_peek(_heap) ({						\
	typeof(_heap) __mh = (_heap);					\
	void *__single __safec_nullable __p =				\
		__min_heap_peek(container_of(&__mh->nr, min_heap_char, nr)); \
	typeof((__mh)->data[0]) *__single __safec_nullable __res = NULL; \
	__unsafe {							\
		__res = __unsafe_forge_single(typeof((__mh)->data[0]) *__safec_nullable, __p); \
	}								\
	__res;								\
})
#else
#define min_heap_peek(_heap)	\
	(__minheap_cast(_heap) __min_heap_peek(container_of(&(_heap)->nr, min_heap_char, nr)))
#endif
#define min_heap_full(_heap)	\
	__min_heap_full(container_of(&(_heap)->nr, min_heap_char, nr))
#define min_heap_sift_down(_heap, _pos, _func, _args)	\
	__min_heap_sift_down(container_of(&(_heap)->nr, min_heap_char, nr), _pos,	\
			     __minheap_obj_size(_heap), _func, _args)
#define min_heap_sift_up(_heap, _idx, _func, _args)	\
	__min_heap_sift_up(container_of(&(_heap)->nr, min_heap_char, nr),	\
			   __minheap_obj_size(_heap), _idx, _func, _args)
#define min_heapify_all(_heap, _func, _args)	\
	__min_heapify_all(container_of(&(_heap)->nr, min_heap_char, nr),	\
			  __minheap_obj_size(_heap), _func, _args)
#define min_heap_pop(_heap, _func, _args)	\
	__min_heap_pop(container_of(&(_heap)->nr, min_heap_char, nr),	\
		       __minheap_obj_size(_heap), _func, _args)
#define min_heap_pop_push(_heap, _element, _func, _args)	\
	__min_heap_pop_push(container_of(&(_heap)->nr, min_heap_char, nr), _element,	\
			    __minheap_obj_size(_heap), _func, _args)
#define min_heap_push(_heap, _element, _func, _args)	\
	__min_heap_push(container_of(&(_heap)->nr, min_heap_char, nr), _element,	\
			__minheap_obj_size(_heap), _func, _args)
#define min_heap_del(_heap, _idx, _func, _args)	\
	__min_heap_del(container_of(&(_heap)->nr, min_heap_char, nr),	\
		       __minheap_obj_size(_heap), _idx, _func, _args)

#endif /* _LINUX_MIN_HEAP_H */

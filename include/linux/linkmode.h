#ifndef __LINKMODE_H
#define __LINKMODE_H

#include <linux/bitmap.h>
#include <linux/ethtool.h>
#include <uapi/linux/ethtool.h>

#ifdef __SAFE_C__
static inline unsigned long *
__counted_by(BITS_TO_LONGS(__ETHTOOL_LINK_MODE_MASK_NBITS))
__safec_linkmode_ptr(unsigned long *p)
{
	__unsafe {
		return __unsafe_forge_bidi_indexable(
			unsigned long *, p,
			BITS_TO_LONGS(__ETHTOOL_LINK_MODE_MASK_NBITS) *
			sizeof(unsigned long));
	}
}

static inline const unsigned long *
__counted_by(BITS_TO_LONGS(__ETHTOOL_LINK_MODE_MASK_NBITS))
__safec_linkmode_cptr(const unsigned long *p)
{
	__unsafe {
		return __unsafe_forge_bidi_indexable(
			const unsigned long *, p,
			BITS_TO_LONGS(__ETHTOOL_LINK_MODE_MASK_NBITS) *
			sizeof(unsigned long));
	}
}

__unsafe static __always_inline const int *__bidi_indexable
__safec_linkmode_int_arr(const int *p, int array_size)
{
	return __unsafe_forge_bidi_indexable(
		const int *, p, (size_t)array_size * sizeof(*p));
}
#endif

static inline void linkmode_zero(unsigned long *dst)
{
#ifdef __SAFE_C__
	bitmap_zero(__safec_linkmode_ptr(dst), __ETHTOOL_LINK_MODE_MASK_NBITS);
#else
	bitmap_zero(dst, __ETHTOOL_LINK_MODE_MASK_NBITS);
#endif
}

static inline void linkmode_fill(unsigned long *dst)
{
#ifdef __SAFE_C__
	bitmap_fill(__safec_linkmode_ptr(dst), __ETHTOOL_LINK_MODE_MASK_NBITS);
#else
	bitmap_fill(dst, __ETHTOOL_LINK_MODE_MASK_NBITS);
#endif
}

static inline void linkmode_copy(unsigned long *dst, const unsigned long *src)
{
#ifdef __SAFE_C__
	bitmap_copy(__safec_linkmode_ptr(dst), __safec_linkmode_cptr(src),
		    __ETHTOOL_LINK_MODE_MASK_NBITS);
#else
	bitmap_copy(dst, src, __ETHTOOL_LINK_MODE_MASK_NBITS);
#endif
}

static inline void linkmode_and(unsigned long *dst, const unsigned long *a,
				const unsigned long *b)
{
#ifdef __SAFE_C__
	bitmap_and(__safec_linkmode_ptr(dst), __safec_linkmode_cptr(a),
		   __safec_linkmode_cptr(b), __ETHTOOL_LINK_MODE_MASK_NBITS);
#else
	bitmap_and(dst, a, b, __ETHTOOL_LINK_MODE_MASK_NBITS);
#endif
}

static inline void linkmode_or(unsigned long *dst, const unsigned long *a,
				const unsigned long *b)
{
#ifdef __SAFE_C__
	bitmap_or(__safec_linkmode_ptr(dst), __safec_linkmode_cptr(a),
		  __safec_linkmode_cptr(b), __ETHTOOL_LINK_MODE_MASK_NBITS);
#else
	bitmap_or(dst, a, b, __ETHTOOL_LINK_MODE_MASK_NBITS);
#endif
}

static inline bool linkmode_empty(const unsigned long *src)
{
#ifdef __SAFE_C__
	return bitmap_empty(__safec_linkmode_cptr(src),
			    __ETHTOOL_LINK_MODE_MASK_NBITS);
#else
	return bitmap_empty(src, __ETHTOOL_LINK_MODE_MASK_NBITS);
#endif
}

static inline bool linkmode_andnot(unsigned long *dst,
				   const unsigned long *src1,
				   const unsigned long *src2)
{
#ifdef __SAFE_C__
	return bitmap_andnot(__safec_linkmode_ptr(dst),
			     __safec_linkmode_cptr(src1),
			     __safec_linkmode_cptr(src2),
			     __ETHTOOL_LINK_MODE_MASK_NBITS);
#else
	return bitmap_andnot(dst, src1, src2,  __ETHTOOL_LINK_MODE_MASK_NBITS);
#endif
}

#define linkmode_test_bit	test_bit
#define linkmode_set_bit	__set_bit
#define linkmode_clear_bit	__clear_bit
#define linkmode_mod_bit	__assign_bit

static inline void linkmode_set_bit_array(const int *array, int array_size,
					  unsigned long *addr)
{
	int i;
#ifdef __SAFE_C__
	if (array_size <= 0)
		return;
	{
		const int *__bidi_indexable arr =
			__safec_linkmode_int_arr(array, array_size);
		unsigned long *__counted_by(BITS_TO_LONGS(__ETHTOOL_LINK_MODE_MASK_NBITS)) bm =
			__safec_linkmode_ptr(addr);

		for (i = 0; i < array_size; i++)
			linkmode_set_bit(arr[i], bm);
	}
#else
	for (i = 0; i < array_size; i++)
		linkmode_set_bit(array[i], addr);
#endif
}

static inline int linkmode_equal(const unsigned long *src1,
				 const unsigned long *src2)
{
#ifdef __SAFE_C__
	return bitmap_equal(__safec_linkmode_cptr(src1),
			    __safec_linkmode_cptr(src2),
			    __ETHTOOL_LINK_MODE_MASK_NBITS);
#else
	return bitmap_equal(src1, src2, __ETHTOOL_LINK_MODE_MASK_NBITS);
#endif
}

static inline int linkmode_intersects(const unsigned long *src1,
				      const unsigned long *src2)
{
#ifdef __SAFE_C__
	return bitmap_intersects(__safec_linkmode_cptr(src1),
				 __safec_linkmode_cptr(src2),
				 __ETHTOOL_LINK_MODE_MASK_NBITS);
#else
	return bitmap_intersects(src1, src2, __ETHTOOL_LINK_MODE_MASK_NBITS);
#endif
}

static inline int linkmode_subset(const unsigned long *src1,
				  const unsigned long *src2)
{
#ifdef __SAFE_C__
	return bitmap_subset(__safec_linkmode_cptr(src1),
			     __safec_linkmode_cptr(src2),
			     __ETHTOOL_LINK_MODE_MASK_NBITS);
#else
	return bitmap_subset(src1, src2, __ETHTOOL_LINK_MODE_MASK_NBITS);
#endif
}

void linkmode_resolve_pause(const unsigned long *local_adv,
			    const unsigned long *partner_adv,
			    bool *tx_pause, bool *rx_pause);

void linkmode_set_pause(unsigned long *advertisement, bool tx, bool rx);

#endif /* __LINKMODE_H */

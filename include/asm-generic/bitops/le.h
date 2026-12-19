/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_GENERIC_BITOPS_LE_H_
#define _ASM_GENERIC_BITOPS_LE_H_

#include <asm/types.h>
#include <asm/byteorder.h>

#if defined(__LITTLE_ENDIAN)

#define BITOP_LE_SWIZZLE	0

#elif defined(__BIG_ENDIAN)

#define BITOP_LE_SWIZZLE	((BITS_PER_LONG-1) & ~0x7)

#endif


#ifdef __SAFE_C__
#define __safec_le_sb(nr) __sized_by((BIT_WORD(nr) + 1) * sizeof(unsigned long))
#define __safec_le_cptr(nr, a) \
	__unsafe_forge_bidi_indexable(const volatile unsigned long *, (a), \
		(BIT_WORD((nr) ^ BITOP_LE_SWIZZLE) + 1) * sizeof(unsigned long))
#define __safec_le_ptr(nr, a) \
	__unsafe_forge_bidi_indexable(volatile unsigned long *, (a), \
		(BIT_WORD((nr) ^ BITOP_LE_SWIZZLE) + 1) * sizeof(unsigned long))
#define __safec_le_unsafe __unsafe
#else
#define __safec_le_sb(nr)
#define __safec_le_cptr(nr, a) (a)
#define __safec_le_ptr(nr, a) (a)
#define __safec_le_unsafe
#endif

__safec_le_unsafe static inline int test_bit_le(unsigned long nr, const void *__safec_le_sb(nr) addr)
{
	return test_bit(nr ^ BITOP_LE_SWIZZLE, __safec_le_cptr(nr, addr));
}

__safec_le_unsafe static inline void set_bit_le(unsigned long nr, void *__safec_le_sb(nr) addr)
{
	set_bit(nr ^ BITOP_LE_SWIZZLE, __safec_le_ptr(nr, addr));
}

__safec_le_unsafe static inline void clear_bit_le(unsigned long nr, void *__safec_le_sb(nr) addr)
{
	clear_bit(nr ^ BITOP_LE_SWIZZLE, __safec_le_ptr(nr, addr));
}

__safec_le_unsafe static inline void __set_bit_le(unsigned long nr, void *__safec_le_sb(nr) addr)
{
	__set_bit(nr ^ BITOP_LE_SWIZZLE, __safec_le_ptr(nr, addr));
}

__safec_le_unsafe static inline void __clear_bit_le(unsigned long nr, void *__safec_le_sb(nr) addr)
{
	__clear_bit(nr ^ BITOP_LE_SWIZZLE, __safec_le_ptr(nr, addr));
}

__safec_le_unsafe static inline int test_and_set_bit_le(unsigned long nr, void *__safec_le_sb(nr) addr)
{
	return test_and_set_bit(nr ^ BITOP_LE_SWIZZLE, __safec_le_ptr(nr, addr));
}

__safec_le_unsafe static inline int test_and_clear_bit_le(unsigned long nr, void *__safec_le_sb(nr) addr)
{
	return test_and_clear_bit(nr ^ BITOP_LE_SWIZZLE, __safec_le_ptr(nr, addr));
}

__safec_le_unsafe static inline int __test_and_set_bit_le(unsigned long nr, void *__safec_le_sb(nr) addr)
{
	return __test_and_set_bit(nr ^ BITOP_LE_SWIZZLE, __safec_le_ptr(nr, addr));
}

__safec_le_unsafe static inline int __test_and_clear_bit_le(unsigned long nr, void *__safec_le_sb(nr) addr)
{
	return __test_and_clear_bit(nr ^ BITOP_LE_SWIZZLE, __safec_le_ptr(nr, addr));
}

#undef __safec_le_sb
#undef __safec_le_cptr
#undef __safec_le_ptr
#undef __safec_le_unsafe

#endif /* _ASM_GENERIC_BITOPS_LE_H_ */

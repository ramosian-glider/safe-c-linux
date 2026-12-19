/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Cryptographic utilities
 *
 * Copyright (c) 2023 Herbert Xu <herbert@gondor.apana.org.au>
 */
#ifndef _CRYPTO_UTILS_H
#define _CRYPTO_UTILS_H

#include <linux/unaligned.h>
#include <linux/compiler_attributes.h>
#include <linux/types.h>

void __crypto_xor(u8 *dst, const u8 *src1, const u8 *src2, unsigned int size);

#ifdef __SAFE_C__
__unsafe static inline void __crypto_xor_words(u8 *__counted_by(size) dst,
					       const u8 *__counted_by(size) src,
					       unsigned int size)
{
	unsigned long *d = __unsafe_forge_bidi_indexable(
		unsigned long *, dst, size);
	const unsigned long *s = __unsafe_forge_bidi_indexable(
		const unsigned long *, src, size);
	unsigned int n = size;
	unsigned long l;

	while (n > 0) {
		l = get_unaligned(d) ^ get_unaligned(s++);
		put_unaligned(l, d++);
		n -= sizeof(unsigned long);
	}
}

static inline void crypto_xor(u8 *__counted_by(size) dst,
			      const u8 *__counted_by(size) src,
			      unsigned int size)
#else
static inline void crypto_xor(u8 *dst, const u8 *src, unsigned int size)
#endif
{
	if (IS_ENABLED(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS) &&
	    __builtin_constant_p(size) &&
	    (size % sizeof(unsigned long)) == 0) {
#ifdef __SAFE_C__
		__crypto_xor_words(dst, src, size);
#else
		unsigned long *d = (unsigned long *)dst;
		unsigned long *s = (unsigned long *)src;
		unsigned long l;

		while (size > 0) {
			l = get_unaligned(d) ^ get_unaligned(s++);
			put_unaligned(l, d++);
			size -= sizeof(unsigned long);
		}
#endif
	} else {
		__crypto_xor(dst, dst, src, size);
	}
}

#ifdef __SAFE_C__
__unsafe static inline void __crypto_xor_cpy_words(
	u8 *__counted_by(size) dst, const u8 *__counted_by(size) src1,
	const u8 *__counted_by(size) src2, unsigned int size)
{
	unsigned long *d = __unsafe_forge_bidi_indexable(
		unsigned long *, dst, size);
	const unsigned long *s1 = __unsafe_forge_bidi_indexable(
		const unsigned long *, src1, size);
	const unsigned long *s2 = __unsafe_forge_bidi_indexable(
		const unsigned long *, src2, size);
	unsigned int n = size;
	unsigned long l;

	while (n > 0) {
		l = get_unaligned(s1++) ^ get_unaligned(s2++);
		put_unaligned(l, d++);
		n -= sizeof(unsigned long);
	}
}

static inline void crypto_xor_cpy(u8 *__counted_by(size) dst,
				  const u8 *__counted_by(size) src1,
				  const u8 *__counted_by(size) src2,
				  unsigned int size)
#else
static inline void crypto_xor_cpy(u8 *dst, const u8 *src1, const u8 *src2,
				  unsigned int size)
#endif
{
	if (IS_ENABLED(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS) &&
	    __builtin_constant_p(size) &&
	    (size % sizeof(unsigned long)) == 0) {
#ifdef __SAFE_C__
		__crypto_xor_cpy_words(dst, src1, src2, size);
#else
		unsigned long *d = (unsigned long *)dst;
		unsigned long *s1 = (unsigned long *)src1;
		unsigned long *s2 = (unsigned long *)src2;
		unsigned long l;

		while (size > 0) {
			l = get_unaligned(s1++) ^ get_unaligned(s2++);
			put_unaligned(l, d++);
			size -= sizeof(unsigned long);
		}
#endif
	} else {
		__crypto_xor(dst, src1, src2, size);
	}
}

noinline unsigned long __crypto_memneq(const void *a, const void *b, size_t size);

/**
 * crypto_memneq - Compare two areas of memory without leaking
 *		   timing information.
 *
 * @a: One area of memory
 * @b: Another area of memory
 * @size: The size of the area.
 *
 * Returns 0 when data is equal, 1 otherwise.
 */
static inline int crypto_memneq(const void *a, const void *b, size_t size)
{
	return __crypto_memneq(a, b, size) != 0UL ? 1 : 0;
}

#endif	/* _CRYPTO_UTILS_H */

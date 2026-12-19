// SPDX-License-Identifier: GPL-2.0
/*
 * This provides an optimized implementation of memcpy, and a simplified
 * implementation of memset and memmove. These are used here because the
 * standard kernel runtime versions are not yet available and we don't
 * trust the gcc built-in implementations as they may do unexpected things
 * (e.g. FPU ops) in the minimal decompression stub execution environment.
 */
#include "error.h"

#include "../string.c"

#ifdef CONFIG_X86_32
#ifdef __SAFE_C__
__unsafe
static void *__safec_sized_by(n) ____memcpy(void *__safec_sized_by(n) dest, const void *__safec_sized_by(n) src, size_t n)
{
	int d0, d1, d2;
	void *__unsafe_indexable d = dest;
	const void *__unsafe_indexable s = src;

	asm volatile(
		"rep movsl\n\t"
		"movl %4,%%ecx\n\t"
		"rep movsb"
		: "=&c" (d0), "=&D" (d1), "=&S" (d2)
		: "0" (n >> 2), "g" (n & 3), "1" (d), "2" (s)
		: "memory");

	return __unsafe_forge_bidi_indexable(void *, dest, n);
}
#else
static void *____memcpy(void *dest, const void *src, size_t n)
{
	int d0, d1, d2;
	asm volatile(
		"rep movsl\n\t"
		"movl %4,%%ecx\n\t"
		"rep movsb"
		: "=&c" (d0), "=&D" (d1), "=&S" (d2)
		: "0" (n >> 2), "g" (n & 3), "1" (dest), "2" (src)
		: "memory");

	return dest;
}
#endif
#else
#ifdef __SAFE_C__
__unsafe
static void *__safec_sized_by(n) ____memcpy(void *__safec_sized_by(n) dest, const void *__safec_sized_by(n) src, size_t n)
{
	long d0, d1, d2;
	void *__unsafe_indexable d = dest;
	const void *__unsafe_indexable s = src;

	asm volatile(
		"rep movsq\n\t"
		"movq %4,%%rcx\n\t"
		"rep movsb"
		: "=&c" (d0), "=&D" (d1), "=&S" (d2)
		: "0" (n >> 3), "g" (n & 7), "1" (d), "2" (s)
		: "memory");

	return __unsafe_forge_bidi_indexable(void *, dest, n);
}
#else
static void *____memcpy(void *dest, const void *src, size_t n)
{
	long d0, d1, d2;
	asm volatile(
		"rep movsq\n\t"
		"movq %4,%%rcx\n\t"
		"rep movsb"
		: "=&c" (d0), "=&D" (d1), "=&S" (d2)
		: "0" (n >> 3), "g" (n & 7), "1" (dest), "2" (src)
		: "memory");

	return dest;
}
#endif
#endif

__unsafe
void *__safec_sized_by(n) memset(void *__safec_sized_by(n) s, int c, size_t n)
{
	int i;
	char *ss = s;

	for (i = 0; i < n; i++)
		ss[i] = c;
	return s;
}

__unsafe
void *__safec_sized_by(n) memmove(void *__safec_sized_by(n) dest, const void *__safec_sized_by(n) src, size_t n)
{
	unsigned char *d = dest;
	const unsigned char *s = src;
	size_t rem = n;

	if (d <= s || d - s >= n)
		return ____memcpy(dest, src, n);

	while (rem-- > 0)
		d[rem] = s[rem];

	return dest;
}

/* Detect and warn about potential overlaps, but handle them with memmove. */
__unsafe
void *__safec_sized_by(n) memcpy(void *__safec_sized_by(n) dest, const void *__safec_sized_by(n) src, size_t n)
{
	if (dest > src && dest - src < n) {
		warn("Avoiding potentially unsafe overlapping memcpy()!");
		return memmove(dest, src, n);
	}
	return ____memcpy(dest, src, n);
}

#ifdef CONFIG_KASAN
extern void *__memset(void *s, int c, size_t n) __alias(memset);
extern void *__memmove(void *dest, const void *src, size_t n) __alias(memmove);
extern void *__memcpy(void *dest, const void *src, size_t n) __alias(memcpy);
#endif

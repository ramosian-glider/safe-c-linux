/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_STRING_64_H
#define _ASM_X86_STRING_64_H

#ifdef __KERNEL__

/* Written 2002 by Andi Kleen */

/* Even with __builtin_ the compiler may decide to use the out of line
   function. */

#if defined(__SANITIZE_MEMORY__) && defined(__NO_FORTIFY)
#include <linux/kmsan_string.h>
#endif

#include <asm/string_64_libc.h>

#define __HAVE_ARCH_MEMCPY 1
extern void *__memcpy(void *to, const void *from, size_t len);

#define __HAVE_ARCH_MEMSET
void *__memset(void *s, int c, size_t n);
KCFI_REFERENCE(__memset);

/*
 * KMSAN needs to instrument as much code as possible. Use C versions of
 * memsetXX() from lib/string.c under KMSAN.
 */
#if !defined(CONFIG_KMSAN)

#define __HAVE_ARCH_MEMSET16
__unsafe static inline void *memset16(uint16_t *__safec_counted_by(n) s, uint16_t v, size_t n)
{
#ifdef __SAFE_C__
	uint16_t *__unsafe_indexable dst = s;
	size_t count = n;
	asm volatile (
		"rep stosw"
		: "+D" (dst), "+c" (count)
		: "a" (v)
		: "memory"
	);
	return __unsafe_forge_single(void *, s);
#else
	const auto s0 = s;
	asm volatile (
		"rep stosw"
		: "+D" (s), "+c" (n)
		: "a" (v)
		: "memory"
	);
	return s0;
#endif
}

#define __HAVE_ARCH_MEMSET32
__unsafe static inline void *memset32(uint32_t *__safec_counted_by(n) s, uint32_t v, size_t n)
{
#ifdef __SAFE_C__
	uint32_t *__unsafe_indexable dst = s;
	size_t count = n;
	asm volatile (
		"rep stosl"
		: "+D" (dst), "+c" (count)
		: "a" (v)
		: "memory"
	);
	return __unsafe_forge_single(void *, s);
#else
	const auto s0 = s;
	asm volatile (
		"rep stosl"
		: "+D" (s), "+c" (n)
		: "a" (v)
		: "memory"
	);
	return s0;
#endif
}

#define __HAVE_ARCH_MEMSET64
__unsafe static inline void *memset64(uint64_t *__safec_counted_by(n) s, uint64_t v, size_t n)
{
#ifdef __SAFE_C__
	uint64_t *__unsafe_indexable dst = s;
	size_t count = n;
	asm volatile (
		"rep stosq"
		: "+D" (dst), "+c" (count)
		: "a" (v)
		: "memory"
	);
	return __unsafe_forge_single(void *, s);
#else
	const auto s0 = s;
	asm volatile (
		"rep stosq"
		: "+D" (s), "+c" (n)
		: "a" (v)
		: "memory"
	);
	return s0;
#endif
}
#endif

#define __HAVE_ARCH_MEMMOVE
void *__memmove(void *dest, const void *src, size_t count);
KCFI_REFERENCE(__memmove);

#ifdef CONFIG_ARCH_HAS_UACCESS_FLUSHCACHE
#define __HAVE_ARCH_MEMCPY_FLUSHCACHE 1
void __memcpy_flushcache(void *__safec_sized_by(cnt) dst, const void *__safec_sized_by(cnt) src, size_t cnt);

__unsafe static __always_inline void movnti_4(void *__safec_sized_by(4) dst, const void *__safec_sized_by(4) src)
{
	asm volatile("movntil %1, %0"
		     : "=m"(*__unsafe_forge_single(u32 *, dst))
		     : "r"(*__unsafe_forge_single(const u32 *, src))
		     : "memory");
}

__unsafe static __always_inline void movnti_8(void *__safec_sized_by(8) dst, const void *__safec_sized_by(8) src)
{
	asm volatile("movntiq %1, %0"
		     : "=m"(*__unsafe_forge_single(u64 *, dst))
		     : "r"(*__unsafe_forge_single(const u64 *, src))
		     : "memory");
}

__unsafe static __always_inline void movnti_16(void *__safec_sized_by(16) dst, const void *__safec_sized_by(16) src)
{
	movnti_8(dst, src);
	movnti_8((u8 *)dst + 8, (const u8 *)src + 8);
}

__unsafe static __always_inline void movnti_32(void *__safec_sized_by(32) dst, const void *__safec_sized_by(32) src)
{
	movnti_16(dst, src);
	movnti_16((u8 *)dst + 16, (const u8 *)src + 16);
}

__unsafe static __always_inline void movnti_64(void *__safec_sized_by(64) dst, const void *__safec_sized_by(64) src)
{
	movnti_32(dst, src);
	movnti_32((u8 *)dst + 32, (const u8 *)src + 32);
}

__unsafe static __always_inline void memcpy_flushcache(void *__safec_sized_by(cnt) dst, const void *__safec_sized_by(cnt) src,
					      size_t cnt)
{
	if (!__builtin_constant_p(cnt))
		return __memcpy_flushcache(dst, src, cnt);

	/*
	 * The relevant fixed-size copies here are the x86_64 struct page sizes:
	 * 64, 80, and 96 bytes. Keep 32-byte and 48-byte copies inline as well
	 * instead of sending those nearby fixed-size cases back to
	 * __memcpy_flushcache().
	 */
	switch (cnt) {
	case 4:  movnti_4(dst, src); break;
	case 8:  movnti_8(dst, src); break;
	case 16: movnti_16(dst, src); break;
	case 32: movnti_32(dst, src); break;
	case 48: movnti_32(dst, src); movnti_16((u8 *)dst + 32, (const u8 *)src + 32); break;
	case 64: movnti_64(dst, src); break;
	case 80: movnti_64(dst, src); movnti_16((u8 *)dst + 64, (const u8 *)src + 64); break;
	case 96: movnti_64(dst, src); movnti_32((u8 *)dst + 64, (const u8 *)src + 64); break;
	default: __memcpy_flushcache(dst, src, cnt); break;
	}
}

#define memcpy_nontemporal memcpy_nontemporal
/*
 * Reuse the existing x86 flushcache backend as the non-temporal copy
 * primitive.
 */
static __always_inline void memcpy_nontemporal(void *__safec_sized_by(cnt) dst, const void *__safec_sized_by(cnt) src,
		size_t cnt)
{
	memcpy_flushcache(dst, src, cnt);
}

#endif


#endif /* __KERNEL__ */

#endif /* _ASM_X86_STRING_64_H */

// SPDX-License-Identifier: GPL-2.0
/*
 *  linux/lib/string.c
 *
 *  Copyright (C) 1991, 1992  Linus Torvalds
 */

/*
 * This file should be used only for "library" routines that may have
 * alternative implementations on specific architectures (generally
 * found in <asm-xx/string.h>), or get overloaded by FORTIFY_SOURCE.
 * (Specifically, this file is built with __NO_FORTIFY.)
 *
 * Other helper functions should live in string_helpers.c.
 */

#define __NO_FORTIFY
#include <linux/bits.h>
#include <linux/bug.h>
#include <linux/ctype.h>
#include <linux/errno.h>
#include <linux/limits.h>
#include <linux/linkage.h>
#include <linux/minmax.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>

#include <asm/page.h>
#include <asm/rwonce.h>
#include <linux/unaligned.h>
#include <asm/word-at-a-time.h>

#ifdef __SAFE_C__
__unsafe static __always_inline char *
__str_forge_char(const char *__safec_nullable p)
{
	return __unsafe_forge_single(char *, p);
}

__unsafe static __always_inline void *
__str_forge_void(const void *__safec_nullable p)
{
	return __unsafe_forge_single(void *, p);
}

__unsafe static __always_inline __pure const char *__bidi_indexable
__str_forge_bidi_cchar(const char *__null_terminated p, size_t n)
{
	return __unsafe_forge_bidi_indexable(const char *, p, n);
}

__unsafe static __always_inline const char *__bidi_indexable
__str_forge_bidi_cvoid(const void *p, size_t n)
{
	return __unsafe_forge_bidi_indexable(const char *, p, n);
}

__unsafe static __always_inline unsigned char *__bidi_indexable
__str_forge_bidi_uchar(void *p, size_t n)
{
	return __unsafe_forge_bidi_indexable(unsigned char *, p, n);
}

__unsafe static __always_inline const unsigned char *__bidi_indexable
__str_forge_bidi_cuchar(const void *p, size_t n)
{
	return __unsafe_forge_bidi_indexable(const unsigned char *, p, n);
}

__unsafe static __always_inline const u8 *__bidi_indexable
__str_forge_bidi_cu8(const void *p, size_t n)
{
	return __unsafe_forge_bidi_indexable(const u8 *, p, n);
}
#endif

#ifndef __HAVE_ARCH_STRNCASECMP
/**
 * strncasecmp - Case insensitive, length-limited string comparison
 * @s1: One string
 * @s2: The other string
 * @len: the maximum number of characters to compare
 */
#ifdef __SAFE_C__
__unsafe
#endif
int strncasecmp(const char *s1, const char *s2, size_t len)
{
	/* Yes, Virginia, it had better be unsigned */
	unsigned char c1, c2;

	if (!len)
		return 0;

	do {
		c1 = *s1;
		c2 = *s2;
		if (!c1 || !c2)
			break;
		s1++;
		s2++;
		if (c1 == c2)
			continue;
		c1 = tolower(c1);
		c2 = tolower(c2);
		if (c1 != c2)
			break;
	} while (--len);
	return (int)c1 - (int)c2;
}
EXPORT_SYMBOL(strncasecmp);
#endif

#ifndef __HAVE_ARCH_STRCASECMP
#ifdef __SAFE_C__
__unsafe
#endif
int strcasecmp(const char *s1, const char *s2)
{
	int c1, c2;

	while (1) {
		unsigned char u1 = *s1;
		unsigned char u2 = *s2;

		c1 = tolower(u1);
		c2 = tolower(u2);
		if (!u1 || !u2 || c1 != c2)
			break;
		s1++;
		s2++;
	}
	return c1 - c2;
}
EXPORT_SYMBOL(strcasecmp);
#endif

#ifndef __HAVE_ARCH_STRCPY
#ifdef __SAFE_C__
__unsafe
#endif
char *strcpy(char *dest, const char *src)
{
#ifdef __SAFE_C__
	__unsafe {
		char *__unsafe_indexable d = (char *__unsafe_indexable)dest;

		while (1) {
			char c = *src;

			*d = c;
			if (!c)
				break;
			d++;
			src++;
		}
		return dest;
	}
#else
	char *tmp = dest;

	while ((*dest++ = *src++) != '\0')
		/* nothing */;
	return tmp;
#endif
}
EXPORT_SYMBOL(strcpy);
#endif

#ifdef __BIG_ENDIAN
# define ALLBUTLAST_BYTE_MASK (~255ul)
#else
# define ALLBUTLAST_BYTE_MASK (~0ul >> 8)
#endif

#ifdef __SAFE_C__
__unsafe
#endif
ssize_t sized_strscpy(char *dest, const char *src, size_t count)
{
	const struct word_at_a_time constants = WORD_AT_A_TIME_CONSTANTS;
	size_t max = count;
	long res = 0;
#ifdef __SAFE_C__
	char *__bidi_indexable d;
	const char *__unsafe_indexable s;
#else
	char *d = dest;
	const char *s = src;
#endif

	if (count == 0 || WARN_ON_ONCE(count > INT_MAX))
		return -E2BIG;

#ifdef __SAFE_C__
	d = __unsafe_forge_bidi_indexable(char *, dest, count);
	s = (const char *__unsafe_indexable)src;
#endif

#ifndef CONFIG_DCACHE_WORD_ACCESS
#ifdef CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS
	/*
	 * If src is unaligned, don't cross a page boundary,
	 * since we don't know if the next page is mapped.
	 */
	if ((long)src & (sizeof(long) - 1))
		max = min(PAGE_SIZE - ((long)src & (PAGE_SIZE - 1)), max);
#else
	/* If src or dest is unaligned, don't do word-at-a-time. */
	if (((long) dest | (long) src) & (sizeof(long) - 1))
		max = 0;
#endif
#endif

	/*
	 * load_unaligned_zeropad() or read_word_at_a_time() below may read
	 * uninitialized bytes after the trailing zero and use them in
	 * comparisons. Disable this optimization under KMSAN to prevent
	 * false positive reports.
	 */
	if (IS_ENABLED(CONFIG_KMSAN))
		max = 0;

	while (max >= sizeof(unsigned long)) {
		unsigned long c, data;

#ifdef __SAFE_C__
#ifdef CONFIG_DCACHE_WORD_ACCESS
		c = load_unaligned_zeropad(
			__unsafe_forge_single(const void *, s + res));
#else
		c = read_word_at_a_time(
			__unsafe_forge_single(const void *, s + res));
#endif
#else
#ifdef CONFIG_DCACHE_WORD_ACCESS
		c = load_unaligned_zeropad(s + res);
#else
		c = read_word_at_a_time(s + res);
#endif
#endif
		if (has_zero(c, &data, &constants)) {
			data = prep_zero_mask(c, data, &constants);
			data = create_zero_mask(data);
			*(unsigned long *)(d + res) = c & zero_bytemask(data);
			return res + find_zero(data);
		}
		count -= sizeof(unsigned long);
		if (unlikely(!count)) {
			c &= ALLBUTLAST_BYTE_MASK;
			*(unsigned long *)(d + res) = c;
			return -E2BIG;
		}
		*(unsigned long *)(d + res) = c;
		res += sizeof(unsigned long);
		max -= sizeof(unsigned long);
	}

	while (count > 1) {
		char c = s[res];

		d[res] = c;
		if (!c)
			return res;
		res++;
		count--;
	}

	/* Force NUL-termination. */
	d[res] = '\0';

	/* Return E2BIG if the source didn't stop */
	return s[res] ? -E2BIG : res;
}
EXPORT_SYMBOL(sized_strscpy);

/**
 * stpcpy - copy a string from src to dest returning a pointer to the new end
 *          of dest, including src's %NUL-terminator. May overrun dest.
 * @dest: pointer to end of string being copied into. Must be large enough
 *        to receive copy.
 * @src: pointer to the beginning of string being copied from. Must not overlap
 *       dest.
 *
 * stpcpy differs from strcpy in a key way: the return value is a pointer
 * to the new %NUL-terminating character in @dest. (For strcpy, the return
 * value is a pointer to the start of @dest). This interface is considered
 * unsafe as it doesn't perform bounds checking of the inputs. As such it's
 * not recommended for usage. Instead, its definition is provided in case
 * the compiler lowers other libcalls to stpcpy.
 */
#ifdef __SAFE_C__
char *stpcpy(char *dest, const char *src);
__unsafe char *stpcpy(char *dest, const char *src)
{
	char *__unsafe_indexable d = (char *__unsafe_indexable)dest;

	while (1) {
		char c = *src;

		*d = c;
		if (!c)
			break;
		d++;
		src++;
	}
	return __unsafe_forge_single(char *, d);
}
#else
char *stpcpy(char *__restrict__ dest, const char *__restrict__ src);
char *stpcpy(char *__restrict__ dest, const char *__restrict__ src)
{
	while ((*dest++ = *src++) != '\0')
		/* nothing */;
	return --dest;
}
#endif
EXPORT_SYMBOL(stpcpy);

#ifndef __HAVE_ARCH_STRCAT
#ifdef __SAFE_C__
__unsafe
#endif
char *strcat(char *dest, const char *src)
{
#ifdef __SAFE_C__
	__unsafe {
		char *__unsafe_indexable d = (char *__unsafe_indexable)dest;

		while (*d)
			d++;
		while (1) {
			char c = *src;

			*d = c;
			if (!c)
				break;
			d++;
			src++;
		}
		return dest;
	}
#else
	char *tmp = dest;

	while (*dest)
		dest++;
	while ((*dest++ = *src++) != '\0')
		;
	return tmp;
#endif
}
EXPORT_SYMBOL(strcat);
#endif

#ifndef __HAVE_ARCH_STRNCAT
#ifdef __SAFE_C__
__unsafe
#endif
char *strncat(char *dest, const char *src, size_t count)
{
#ifdef __SAFE_C__
	__unsafe {
		char *__unsafe_indexable d = (char *__unsafe_indexable)dest;

		if (count) {
			while (*d)
				d++;
			while (1) {
				char c = *src;

				*d = c;
				if (!c)
					break;
				d++;
				if (--count == 0) {
					*d = '\0';
					break;
				}
				src++;
			}
		}
		return dest;
	}
#else
	char *tmp = dest;

	if (count) {
		while (*dest)
			dest++;
		while ((*dest++ = *src++) != 0) {
			if (--count == 0) {
				*dest = '\0';
				break;
			}
		}
	}
	return tmp;
#endif
}
EXPORT_SYMBOL(strncat);
#endif

#ifndef __HAVE_ARCH_STRLCAT
#ifdef __SAFE_C__
__unsafe
#endif
size_t strlcat(char *dest, const char *src, size_t count)
{
#ifdef __SAFE_C__
	size_t dsize;
	size_t len = strlen(src);
	size_t res;
	char *__bidi_indexable d;

	dsize = strlen(__unsafe_forge_null_terminated(const char *, dest));
	res = dsize + len;

	/* This would be a bug */
	BUG_ON(dsize >= count);

	d = __unsafe_forge_bidi_indexable(char *, dest, count);
	d += dsize;
	count -= dsize;
	if (len >= count)
		len = count - 1;
	__builtin_memcpy(d,
			 __unsafe_forge_bidi_indexable(const char *, src, len),
			 len);
	d[len] = 0;
	return res;
#else
	size_t dsize = strlen(dest);
	size_t len = strlen(src);
	size_t res = dsize + len;

	/* This would be a bug */
	BUG_ON(dsize >= count);

	dest += dsize;
	count -= dsize;
	if (len >= count)
		len = count-1;
	__builtin_memcpy(dest, src, len);
	dest[len] = 0;
	return res;
#endif
}
EXPORT_SYMBOL(strlcat);
#endif

#ifndef __HAVE_ARCH_STRCMP
/**
 * strcmp - Compare two strings
 * @cs: One string
 * @ct: Another string
 */
#ifdef __SAFE_C__
__unsafe
#endif
int strcmp(const char *cs, const char *ct)
{
	unsigned char c1, c2;

	while (1) {
		c1 = *cs;
		c2 = *ct;
		if (c1 != c2)
			return c1 < c2 ? -1 : 1;
		if (!c1)
			break;
		cs++;
		ct++;
	}
	return 0;
}
EXPORT_SYMBOL(strcmp);
#endif

#ifndef __HAVE_ARCH_STRNCMP
/**
 * strncmp - Compare two length-limited strings
 * @cs: One string
 * @ct: Another string
 * @count: The maximum number of bytes to compare
 */
#ifdef __SAFE_C__
__unsafe
#endif
int strncmp(const char *cs, const char *ct, size_t count)
{
	unsigned char c1, c2;

	while (count) {
		c1 = *cs;
		c2 = *ct;
		if (c1 != c2)
			return c1 < c2 ? -1 : 1;
		if (!c1)
			break;
		cs++;
		ct++;
		count--;
	}
	return 0;
}
EXPORT_SYMBOL(strncmp);
#endif

#ifndef __HAVE_ARCH_STRCHR
/**
 * strchr - Find the first occurrence of a character in a string
 * @s: The string to be searched
 * @c: The character to search for
 *
 * Note that the %NUL-terminator is considered part of the string, and can
 * be searched for.
 */
#ifdef __SAFE_C__
__unsafe char *strchr(const char *s, int c)
{
	for (; *s != (char)c; ++s)
		if (*s == '\0')
			return __str_forge_char(NULL);
	return __str_forge_char(s);
}
#else
char *strchr(const char *s, int c)
{
	for (; *s != (char)c; ++s)
		if (*s == '\0')
			return NULL;
	return (char *)s;
}
#endif
EXPORT_SYMBOL(strchr);
#endif

#ifndef __HAVE_ARCH_STRCHRNUL
/**
 * strchrnul - Find and return a character in a string, or end of string
 * @s: The string to be searched
 * @c: The character to search for
 *
 * Returns pointer to first occurrence of 'c' in s. If c is not found, then
 * return a pointer to the null byte at the end of s.
 */
char *strchrnul(const char *s, int c)
{
	while (*s && *s != (char)c)
		s++;
#ifdef __SAFE_C__
	return __str_forge_char(s);
#else
	return (char *)s;
#endif
}
EXPORT_SYMBOL(strchrnul);
#endif

/**
 * strnchrnul - Find and return a character in a length limited string,
 * or end of string
 * @s: The string to be searched
 * @count: The number of characters to be searched
 * @c: The character to search for
 *
 * Returns pointer to the first occurrence of 'c' in s. If c is not found,
 * then return a pointer to the last character of the string.
 */
char *strnchrnul(const char *s, size_t count, int c)
{
	while (count-- && *s && *s != (char)c)
		s++;
#ifdef __SAFE_C__
	return __str_forge_char(s);
#else
	return (char *)s;
#endif
}

#ifndef __HAVE_ARCH_STRRCHR
/**
 * strrchr - Find the last occurrence of a character in a string
 * @s: The string to be searched
 * @c: The character to search for
 */
#ifdef __SAFE_C__
__unsafe char *strrchr(const char *s, int c)
{
	const char *__null_terminated __safec_nullable last = NULL;

	while (1) {
		char ch = *s;

		if (ch == (char)c)
			last = s;
		if (!ch)
			break;
		s++;
	}
	return __str_forge_char(last);
}
#else
char *strrchr(const char *s, int c)
{
	const char *last = NULL;
	do {
		if (*s == (char)c)
			last = s;
	} while (*s++);
	return (char *)last;
}
#endif
EXPORT_SYMBOL(strrchr);
#endif

#ifndef __HAVE_ARCH_STRNCHR
/**
 * strnchr - Find a character in a length limited string
 * @s: The string to be searched
 * @count: The number of characters to be searched
 * @c: The character to search for
 *
 * Note that the %NUL-terminator is considered part of the string, and can
 * be searched for.
 */
char *strnchr(const char *s, size_t count, int c)
{
	while (count--) {
		char ch = *s;

		if (ch == (char)c) {
#ifdef __SAFE_C__
			return __str_forge_char(s);
#else
			return (char *)s;
#endif
		}
		if (ch == '\0')
			break;
		s++;
	}
#ifdef __SAFE_C__
	return __str_forge_char(NULL);
#else
	return NULL;
#endif
}
EXPORT_SYMBOL(strnchr);
#endif

#ifndef __HAVE_ARCH_STRLEN
#ifdef __SAFE_C__
__unsafe
#endif
size_t strlen(const char *s)
{
#ifdef __SAFE_C__
	size_t len = 0;

	for (; *s != '\0'; ++s)
		len++;
	return len;
#else
	const char *sc;

	for (sc = s; *sc != '\0'; ++sc)
		/* nothing */;
	return sc - s;
#endif
}
EXPORT_SYMBOL(strlen);
#endif

#ifndef __HAVE_ARCH_STRNLEN
#ifdef __SAFE_C__
__unsafe
#endif
size_t strnlen(const char *s, size_t count)
{
#ifdef __SAFE_C__
	size_t len = 0;

	for (; count-- && *s != '\0'; ++s)
		len++;
	return len;
#else
	const char *sc;

	for (sc = s; count-- && *sc != '\0'; ++sc)
		/* nothing */;
	return sc - s;
#endif
}
EXPORT_SYMBOL(strnlen);
#endif

#ifndef __HAVE_ARCH_STRSPN
/**
 * strspn - Calculate the length of the initial substring of @s which only contain letters in @accept
 * @s: The string to be searched
 * @accept: The string to search for
 */
#ifdef __SAFE_C__
__unsafe
#endif
size_t strspn(const char *s, const char *accept)
{
#ifdef __SAFE_C__
	size_t len = 0;

	for (; *s != '\0'; ++s, len++) {
		if (!strchr(accept, *s))
			break;
	}
	return len;
#else
	const char *p;

	for (p = s; *p != '\0'; ++p) {
		if (!strchr(accept, *p))
			break;
	}
	return p - s;
#endif
}
EXPORT_SYMBOL(strspn);
#endif

#ifndef __HAVE_ARCH_STRCSPN
/**
 * strcspn - Calculate the length of the initial substring of @s which does not contain letters in @reject
 * @s: The string to be searched
 * @reject: The string to avoid
 */
#ifdef __SAFE_C__
__unsafe
#endif
size_t strcspn(const char *s, const char *reject)
{
#ifdef __SAFE_C__
	size_t len = 0;

	for (; *s != '\0'; ++s, len++) {
		if (strchr(reject, *s))
			break;
	}
	return len;
#else
	const char *p;

	for (p = s; *p != '\0'; ++p) {
		if (strchr(reject, *p))
			break;
	}
	return p - s;
#endif
}
EXPORT_SYMBOL(strcspn);
#endif

#ifndef __HAVE_ARCH_STRPBRK
/**
 * strpbrk - Find the first occurrence of a set of characters
 * @cs: The string to be searched
 * @ct: The characters to search for
 */
#ifdef __SAFE_C__
__unsafe
#endif
char *strpbrk(const char *cs, const char *ct)
{
#ifdef __SAFE_C__
	for (; *cs != '\0'; ++cs) {
		if (strchr(ct, *cs))
			return __str_forge_char(cs);
	}
	return __str_forge_char(NULL);
#else
	const char *sc;

	for (sc = cs; *sc != '\0'; ++sc) {
		if (strchr(ct, *sc))
			return (char *)sc;
	}
	return NULL;
#endif
}
EXPORT_SYMBOL(strpbrk);
#endif

#ifndef __HAVE_ARCH_STRSEP
/**
 * strsep - Split a string into tokens
 * @s: The string to be searched
 * @ct: The characters to search for
 *
 * strsep() updates @s to point after the token, ready for the next call.
 *
 * It returns empty tokens, too, behaving exactly like the libc function
 * of that name. In fact, it was stolen from glibc2 and de-fancy-fied.
 * Same semantics, slimmer shape. ;)
 */
#ifdef __SAFE_C__
__unsafe char *strsep(char *_Unchecked *s, const char *ct)
{
	char *__single __safec_nullable sbegin = *s;
	char *__single __safec_nullable end;

	if (sbegin == NULL)
		return __unsafe_forge_single(char *, NULL);

	end = strpbrk(__unsafe_forge_null_terminated(const char *, sbegin), ct);
	if (end) {
		*end = '\0';
		end = __unsafe_forge_single(
			char *, (char *__unsafe_indexable)end + 1);
	}
	*s = __unsafe_forge_single(char *, end);
	return sbegin;
}
#else
char *strsep(char **s, const char *ct)
{
	char *sbegin = *s;
	char *end;

	if (sbegin == NULL)
		return NULL;

	end = strpbrk(sbegin, ct);
	if (end)
		*end++ = '\0';
	*s = end;
	return sbegin;
}
#endif
EXPORT_SYMBOL(strsep);
#endif

#ifndef __HAVE_ARCH_MEMSET
/**
 * memset - Fill a region of memory with the given value
 * @s: Pointer to the start of the area.
 * @c: The byte to fill the area with
 * @count: The size of the area.
 *
 * Do not use memset() to access IO space, use memset_io() instead.
 */
void *memset(void *s, int c, size_t count)
{
	char *xs = s;

	while (count--)
		*xs++ = c;
	return s;
}
EXPORT_SYMBOL(memset);
#endif

#ifndef __HAVE_ARCH_MEMSET16
/**
 * memset16() - Fill a memory area with a uint16_t
 * @s: Pointer to the start of the area.
 * @v: The value to fill the area with
 * @count: The number of values to store
 *
 * Differs from memset() in that it fills with a uint16_t instead
 * of a byte.  Remember that @count is the number of uint16_ts to
 * store, not the number of bytes.
 */
void *memset16(uint16_t *s, uint16_t v, size_t count)
{
	uint16_t *xs = s;

	while (count--)
		*xs++ = v;
	return s;
}
EXPORT_SYMBOL(memset16);
#endif

#ifndef __HAVE_ARCH_MEMSET32
/**
 * memset32() - Fill a memory area with a uint32_t
 * @s: Pointer to the start of the area.
 * @v: The value to fill the area with
 * @count: The number of values to store
 *
 * Differs from memset() in that it fills with a uint32_t instead
 * of a byte.  Remember that @count is the number of uint32_ts to
 * store, not the number of bytes.
 */
void *memset32(uint32_t *s, uint32_t v, size_t count)
{
	uint32_t *xs = s;

	while (count--)
		*xs++ = v;
	return s;
}
EXPORT_SYMBOL(memset32);
#endif

#ifndef __HAVE_ARCH_MEMSET64
/**
 * memset64() - Fill a memory area with a uint64_t
 * @s: Pointer to the start of the area.
 * @v: The value to fill the area with
 * @count: The number of values to store
 *
 * Differs from memset() in that it fills with a uint64_t instead
 * of a byte.  Remember that @count is the number of uint64_ts to
 * store, not the number of bytes.
 */
void *memset64(uint64_t *s, uint64_t v, size_t count)
{
	uint64_t *xs = s;

	while (count--)
		*xs++ = v;
	return s;
}
EXPORT_SYMBOL(memset64);
#endif

#ifndef __HAVE_ARCH_MEMCPY
/**
 * memcpy - Copy one area of memory to another
 * @dest: Where to copy to
 * @src: Where to copy from
 * @count: The size of the area.
 *
 * You should not use this function to access IO space, use memcpy_toio()
 * or memcpy_fromio() instead.
 */
void *memcpy(void *dest, const void *src, size_t count)
{
	char *tmp = dest;
	const char *s = src;

	while (count--)
		*tmp++ = *s++;
	return dest;
}
EXPORT_SYMBOL(memcpy);
#endif

#ifndef __HAVE_ARCH_MEMMOVE
/**
 * memmove - Copy one area of memory to another
 * @dest: Where to copy to
 * @src: Where to copy from
 * @count: The size of the area.
 *
 * Unlike memcpy(), memmove() copes with overlapping areas.
 */
void *memmove(void *dest, const void *src, size_t count)
{
	char *tmp;
	const char *s;

	if (dest <= src) {
		tmp = dest;
		s = src;
		while (count--)
			*tmp++ = *s++;
	} else {
		tmp = dest;
		tmp += count;
		s = src;
		s += count;
		while (count--)
			*--tmp = *--s;
	}
	return dest;
}
EXPORT_SYMBOL(memmove);
#endif

#ifndef __HAVE_ARCH_MEMCMP
/**
 * memcmp - Compare two areas of memory
 * @cs: One area of memory
 * @ct: Another area of memory
 * @count: The size of the area.
 */
#undef memcmp
#ifdef __SAFE_C__
__unsafe
#endif
__visible int memcmp(const void *cs, const void *ct, size_t count)
{
#ifdef __SAFE_C__
	const unsigned char *__bidi_indexable su1 =
		__str_forge_bidi_cuchar(cs, count);
	const unsigned char *__bidi_indexable su2 =
		__str_forge_bidi_cuchar(ct, count);
	size_t rem = count;
	int res = 0;

#ifdef CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS
	while (rem >= sizeof(unsigned long)) {
		if (__get_unaligned_t(unsigned long, su1) !=
		    __get_unaligned_t(unsigned long, su2))
			break;
		su1 += sizeof(unsigned long);
		su2 += sizeof(unsigned long);
		rem -= sizeof(unsigned long);
	}
#endif
	for (; 0 < rem; ++su1, ++su2, rem--)
		if ((res = *su1 - *su2) != 0)
			break;
	return res;
#else
	const unsigned char *su1, *su2;
	int res = 0;

#ifdef CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS
	if (count >= sizeof(unsigned long)) {
		const unsigned long *u1 = cs;
		const unsigned long *u2 = ct;
		do {
			if (get_unaligned(u1) != get_unaligned(u2))
				break;
			u1++;
			u2++;
			count -= sizeof(unsigned long);
		} while (count >= sizeof(unsigned long));
		cs = u1;
		ct = u2;
	}
#endif
	for (su1 = cs, su2 = ct; 0 < count; ++su1, ++su2, count--)
		if ((res = *su1 - *su2) != 0)
			break;
	return res;
#endif
}
EXPORT_SYMBOL(memcmp);
#endif

#ifndef __HAVE_ARCH_BCMP
/**
 * bcmp - returns 0 if and only if the buffers have identical contents.
 * @a: pointer to first buffer.
 * @b: pointer to second buffer.
 * @len: size of buffers.
 *
 * The sign or magnitude of a non-zero return value has no particular
 * meaning, and architectures may implement their own more efficient bcmp(). So
 * while this particular implementation is a simple (tail) call to memcmp, do
 * not rely on anything but whether the return value is zero or non-zero.
 */
#ifdef __SAFE_C__
__unsafe
#endif
int bcmp(const void *a, const void *b, size_t len)
{
#ifdef __SAFE_C__
	return memcmp(__str_forge_bidi_cvoid(a, len),
		      __str_forge_bidi_cvoid(b, len), len);
#else
	return memcmp(a, b, len);
#endif
}
EXPORT_SYMBOL(bcmp);
#endif

#ifndef __HAVE_ARCH_MEMSCAN
/**
 * memscan - Find a character in an area of memory.
 * @addr: The memory area
 * @c: The byte to search for
 * @size: The size of the area.
 *
 * returns the address of the first occurrence of @c, or 1 byte past
 * the area if @c is not found
 */
void *memscan(void *addr, int c, size_t size)
{
#ifdef __SAFE_C__
	unsigned char *__bidi_indexable p = __str_forge_bidi_uchar(addr, size);

	while (size) {
		if (*p == (unsigned char)c)
			return __str_forge_void(p);
		p++;
		size--;
	}
	return __str_forge_void(p);
#else
	unsigned char *p = addr;

	while (size) {
		if (*p == (unsigned char)c)
			return (void *)p;
		p++;
		size--;
	}
  	return (void *)p;
#endif
}
EXPORT_SYMBOL(memscan);
#endif

#ifndef __HAVE_ARCH_STRSTR
/**
 * strstr - Find the first substring in a %NUL terminated string
 * @s1: The string to be searched
 * @s2: The string to search for
 */
#ifdef __SAFE_C__
__unsafe char *strstr(const char *s1, const char *s2)
{
	size_t l1, l2;

	l2 = strlen(s2);
	if (!l2)
		return __str_forge_char(s1);
	l1 = strlen(s1);
	while (l1 >= l2) {
		int eq;

		l1--;
		eq = !memcmp(__str_forge_bidi_cchar(s1, l2),
			     __str_forge_bidi_cchar(s2, l2), l2);
		if (eq)
			return __str_forge_char(s1);
		if (l1 < l2 || !*s1)
			break;
		s1++;
	}
	return __str_forge_char(NULL);
}
#else
char *strstr(const char *s1, const char *s2)
{
	size_t l1, l2;

	l2 = strlen(s2);
	if (!l2)
		return (char *)s1;
	l1 = strlen(s1);
	while (l1 >= l2) {
		l1--;
		if (!memcmp(s1, s2, l2))
			return (char *)s1;
		s1++;
	}
	return NULL;
}
#endif
EXPORT_SYMBOL(strstr);
#endif

#ifndef __HAVE_ARCH_STRNSTR
/**
 * strnstr - Find the first substring in a length-limited string
 * @s1: The string to be searched
 * @s2: The string to search for
 * @len: the maximum number of characters to search
 */
char *strnstr(const char *s1, const char *s2, size_t len)
{
	size_t l1, l2;

	l2 = strlen(s2);
	if (!l2) {
#ifdef __SAFE_C__
		return __str_forge_char(s1);
#else
		return (char *)s1;
#endif
	}
	l1 = strnlen(s1, len);
	while (l1 >= l2) {
		int eq;

		l1--;
#ifdef __SAFE_C__
		eq = !memcmp(__str_forge_bidi_cchar(s1, l2),
			     __str_forge_bidi_cchar(s2, l2), l2);
#else
		eq = !memcmp(s1, s2, l2);
#endif
		if (eq) {
#ifdef __SAFE_C__
			return __str_forge_char(s1);
#else
			return (char *)s1;
#endif
		}
		if (l1 < l2 || !*s1)
			break;
		s1++;
	}
#ifdef __SAFE_C__
	return __str_forge_char(NULL);
#else
	return NULL;
#endif
}
EXPORT_SYMBOL(strnstr);
#endif

#ifndef __HAVE_ARCH_MEMCHR
/**
 * memchr - Find a character in an area of memory.
 * @s: The memory area
 * @c: The byte to search for
 * @n: The size of the area.
 *
 * returns the address of the first occurrence of @c, or %NULL
 * if @c is not found
 */
#ifdef __SAFE_C__
__unsafe
#endif
void *memchr(const void *s, int c, size_t n)
{
#ifdef __SAFE_C__
	size_t rem = n;
	const unsigned char *__bidi_indexable p = __str_forge_bidi_cuchar(s, rem);

	while (rem-- != 0) {
		if ((unsigned char)c == *p++)
			return __str_forge_void(p - 1);
	}
	return __str_forge_void(NULL);
#else
	const unsigned char *p = s;
	while (n-- != 0) {
        	if ((unsigned char)c == *p++) {
			return (void *)(p - 1);
		}
	}
	return NULL;
#endif
}
EXPORT_SYMBOL(memchr);
#endif

#ifdef __SAFE_C__
static void *__safec_nullable check_bytes8(const u8 *__bidi_indexable start,
					   u8 value, unsigned int bytes)
{
	while (bytes) {
		if (*start != value)
			return __str_forge_void(start);
		start++;
		bytes--;
	}
	return NULL;
}
#else
static void *check_bytes8(const u8 *start, u8 value, unsigned int bytes)
{
	while (bytes) {
		if (*start != value)
			return (void *)start;
		start++;
		bytes--;
	}
	return NULL;
}
#endif

/**
 * memchr_inv - Find an unmatching character in an area of memory.
 * @start: The memory area
 * @c: Find a character other than c
 * @bytes: The size of the area.
 *
 * returns the address of the first character other than @c, or %NULL
 * if the whole buffer contains just @c.
 */
void *memchr_inv(const void *start, int c, size_t bytes)
{
	u8 value = c;
	u64 value64;
	size_t words;
	unsigned int prefix;
#ifdef __SAFE_C__
	const u8 *__bidi_indexable s = __str_forge_bidi_cu8(start, bytes);
#else
	const u8 *s = start;
#endif

	if (bytes <= 16) {
#ifdef __SAFE_C__
		return __str_forge_void(check_bytes8(s, value, bytes));
#else
		return check_bytes8(s, value, bytes);
#endif
	}

	value64 = value;
#if defined(CONFIG_ARCH_HAS_FAST_MULTIPLIER) && BITS_PER_LONG == 64
	value64 *= 0x0101010101010101ULL;
#elif defined(CONFIG_ARCH_HAS_FAST_MULTIPLIER)
	value64 *= 0x01010101;
	value64 |= value64 << 32;
#else
	value64 |= value64 << 8;
	value64 |= value64 << 16;
	value64 |= value64 << 32;
#endif

	prefix = (unsigned long)start % 8;
	if (prefix) {
#ifdef __SAFE_C__
		void *__single __safec_nullable r;
#else
		u8 *r;
#endif

		prefix = 8 - prefix;
		r = check_bytes8(s, value, prefix);
		if (r)
			return r;
		s += prefix;
		bytes -= prefix;
	}

	words = bytes / 8;

	while (words) {
		u64 w;

#ifdef __SAFE_C__
		__unsafe {
			w = *(const u64 *)s;
		}
#else
		w = *(const u64 *)s;
#endif
		if (w != value64) {
#ifdef __SAFE_C__
			return __str_forge_void(check_bytes8(s, value, 8));
#else
			return check_bytes8(s, value, 8);
#endif
		}
		s += 8;
		words--;
	}

#ifdef __SAFE_C__
	return __str_forge_void(check_bytes8(s, value, bytes % 8));
#else
	return check_bytes8(s, value, bytes % 8);
#endif
}
EXPORT_SYMBOL(memchr_inv);

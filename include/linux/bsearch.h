/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_BSEARCH_H
#define _LINUX_BSEARCH_H

#ifdef __SAFE_C__
#pragma clang safe_c types
#endif

#include <linux/types.h>

#ifdef __SAFE_C__
static __always_inline
void *__safec_nullable __inline_bsearch(const void *key, const void *__sized_by(num * size) base, size_t num, size_t size, cmp_func_t cmp)
{
	const char *cur;
	size_t n = num;
	const char *pivot;
	int result;

	__unsafe { cur = (const char *)base; }
	while (n > 0) {
		pivot = cur + (n >> 1) * size;
		result = cmp(key, pivot);

		if (result == 0) {
			void *ret;
			__unsafe { ret = (void *)pivot; }
			return ret;
		}

		if (result > 0) {
			cur = pivot + size;
			n--;
		}
		n >>= 1;
	}

	return NULL;
}

extern void *__safec_nullable bsearch(const void *key, const void *__sized_by(num * size) base, size_t num, size_t size, cmp_func_t cmp);
#else
static __always_inline
void *__inline_bsearch(const void *key, const void *base, size_t num, size_t size, cmp_func_t cmp)
{
	const char *pivot;
	int result;

	while (num > 0) {
		pivot = base + (num >> 1) * size;
		result = cmp(key, pivot);

		if (result == 0)
			return (void *)pivot;

		if (result > 0) {
			base = pivot + size;
			num--;
		}
		num >>= 1;
	}

	return NULL;
}

extern void *bsearch(const void *key, const void *base, size_t num, size_t size, cmp_func_t cmp);
#endif

#endif /* _LINUX_BSEARCH_H */

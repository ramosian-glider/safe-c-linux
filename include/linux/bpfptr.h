/* SPDX-License-Identifier: GPL-2.0-only */
/* A pointer that can point to either kernel or userspace memory. */
#ifndef _LINUX_BPFPTR_H
#define _LINUX_BPFPTR_H

#include <linux/mm.h>
#include <linux/sockptr.h>

typedef sockptr_t bpfptr_t;

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

static inline bool bpfptr_is_kernel(bpfptr_t bpfptr)
{
	return bpfptr.is_kernel;
}

static inline bpfptr_t KERNEL_BPFPTR(void *__safec_nullable p)
{
	return (bpfptr_t) { .kernel = p, .is_kernel = true };
}

static inline bpfptr_t USER_BPFPTR(void __user *__safec_nullable p)
{
	return (bpfptr_t) { .user = p };
}

static inline bpfptr_t make_bpfptr(u64 addr, bool is_kernel)
{
	if (is_kernel) {
		__unsafe {
			return KERNEL_BPFPTR(__unsafe_forge_single(void *,
								   (uintptr_t)addr));
		}
	} else {
		__unsafe {
			return USER_BPFPTR(__unsafe_forge_single(void __user *,
								 u64_to_user_ptr(addr)));
		}
	}
}

static inline bool bpfptr_is_null(bpfptr_t bpfptr)
{
	if (bpfptr_is_kernel(bpfptr))
		return !bpfptr.kernel;
	return !bpfptr.user;
}

static inline void bpfptr_add(bpfptr_t *bpfptr, size_t val)
{
#ifdef __SAFE_C__
	__unsafe {
		if (bpfptr_is_kernel(*bpfptr))
			bpfptr->kernel = __unsafe_forge_single(void *,
							       (unsigned long)bpfptr->kernel + val);
		else
			bpfptr->user = __unsafe_forge_single(void __user *,
							     (unsigned long)bpfptr->user + val);
	}
#else
	if (bpfptr_is_kernel(*bpfptr))
		bpfptr->kernel += val;
	else
		bpfptr->user += val;
#endif
}

static inline int copy_from_bpfptr_offset(void *dst, bpfptr_t src,
					  size_t offset, size_t size)
{
#ifdef __SAFE_C__
	__unsafe {
		if (!bpfptr_is_kernel(src))
			return copy_from_user(dst,
					      __unsafe_forge_single(const void __user *,
								    (unsigned long)src.user + offset),
					      size);
		return copy_from_kernel_nofault(dst,
						__unsafe_forge_single(const void *,
								      (unsigned long)src.kernel + offset),
						size);
	}
#else
	if (!bpfptr_is_kernel(src))
		return copy_from_user(dst, src.user + offset, size);
	return copy_from_kernel_nofault(dst, src.kernel + offset, size);
#endif
}

static inline int copy_from_bpfptr(void *dst, bpfptr_t src, size_t size)
{
	return copy_from_bpfptr_offset(dst, src, 0, size);
}

static inline int copy_to_bpfptr_offset(bpfptr_t dst, size_t offset,
					const void *src, size_t size)
{
	return copy_to_sockptr_offset((sockptr_t) dst, offset, src, size);
}

static inline void *kvmemdup_bpfptr_noprof(bpfptr_t src, size_t len)
{
	void *p = kvmalloc_node_align_noprof(len, 1, GFP_USER | __GFP_NOWARN, NUMA_NO_NODE);

	if (!p)
		return ERR_PTR(-ENOMEM);
	if (copy_from_bpfptr(p, src, len)) {
		kvfree(p);
		return ERR_PTR(-EFAULT);
	}
	return p;
}
#define kvmemdup_bpfptr(...)	alloc_hooks(kvmemdup_bpfptr_noprof(__VA_ARGS__))

static inline long strncpy_from_bpfptr(char *dst, bpfptr_t src, size_t count)
{
	__unsafe {
		if (bpfptr_is_kernel(src))
			return strncpy_from_kernel_nofault(dst,
							   __unsafe_forge_single(const void *,
										 src.kernel),
							   count);
		return strncpy_from_user(dst,
					 __unsafe_forge_null_terminated(const char __user *,
									src.user),
					 count);
	}
}

#endif /* _LINUX_BPFPTR_H */

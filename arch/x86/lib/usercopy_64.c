// SPDX-License-Identifier: GPL-2.0-only
/* 
 * User address space access functions.
 *
 * Copyright 1997 Andi Kleen <ak@muc.de>
 * Copyright 1997 Linus Torvalds
 * Copyright 2002 Andi Kleen <ak@suse.de>
 */
#include <linux/export.h>
#include <linux/uaccess.h>
#include <linux/highmem.h>
#include <linux/libnvdimm.h>

/*
 * Zero Userspace
 */

#ifdef CONFIG_ARCH_HAS_UACCESS_FLUSHCACHE
/**
 * clean_cache_range - write back a cache range with CLWB
 * @addr:	virtual start address
 * @size:	number of bytes to write back
 *
 * Write back a cache range using the CLWB (cache line write back)
 * instruction. Note that @size is internally rounded up to be cache
 * line size aligned.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void __safec_clwb_addr(unsigned long p)
{
	clwb(__unsafe_forge_single(volatile void *, p));
}

__unsafe static __always_inline unsigned long
__safec_copy_to_nontemp(void *dst, const void __user *src, size_t size)
{
	unsigned long rc;

	src = masked_user_access_begin(src);
	rc = copy_to_nontemporal(dst, (__force const void *)src, size);
	user_access_end();
	return rc;
}

__unsafe static __always_inline void
__safec_memcpy_ul(unsigned long dest, unsigned long source, size_t len)
{
	memcpy(__unsafe_forge_bidi_indexable(void *, dest, len),
	       __unsafe_forge_bidi_indexable(const void *, source, len),
	       len);
}

__unsafe static __always_inline void
__safec_movnti_32(unsigned long dest, unsigned long source)
{
	asm("movq    (%0), %%r8\n"
	    "movq   8(%0), %%r9\n"
	    "movq  16(%0), %%r10\n"
	    "movq  24(%0), %%r11\n"
	    "movnti  %%r8,   (%1)\n"
	    "movnti  %%r9,  8(%1)\n"
	    "movnti %%r10, 16(%1)\n"
	    "movnti %%r11, 24(%1)\n"
	    :: "r" (source), "r" (dest)
	    : "memory", "r8", "r9", "r10", "r11");
}

__unsafe static __always_inline void
__safec_movnti_8(unsigned long dest, unsigned long source)
{
	asm("movq    (%0), %%r8\n"
	    "movnti  %%r8,   (%1)\n"
	    :: "r" (source), "r" (dest)
	    : "memory", "r8");
}

__unsafe static __always_inline void
__safec_movnti_4(unsigned long dest, unsigned long source)
{
	asm("movl    (%0), %%r8d\n"
	    "movnti  %%r8d,   (%1)\n"
	    :: "r" (source), "r" (dest)
	    : "memory", "r8");
}
#endif

static void clean_cache_range(unsigned long start, size_t size)
{
	u16 x86_clflush_size = boot_cpu_data.x86_clflush_size;
	unsigned long clflush_mask = x86_clflush_size - 1;
	unsigned long vend = start + size;
	unsigned long p;

	for (p = start & ~clflush_mask;
	     p < vend; p += x86_clflush_size)
#ifdef __SAFE_C__
		__safec_clwb_addr(p);
#else
		clwb((void *)p);
#endif
}

void arch_wb_cache_pmem(void *addr, size_t size)
{
	clean_cache_range((unsigned long)addr, size);
}
EXPORT_SYMBOL_GPL(arch_wb_cache_pmem);

size_t copy_user_flushcache(void *dst, const void __user *src, size_t size)
{
	unsigned long flushed, dest = (unsigned long) dst;
	unsigned long rc;

#ifdef __SAFE_C__
	rc = __safec_copy_to_nontemp(dst, src, size);
#else
	src = masked_user_access_begin(src);
	rc = copy_to_nontemporal(dst, (__force const void *)src, size);
	user_access_end();
#endif

	/*
	 * copy_to_nontemporal() uses non-temporal stores for the bulk
	 * of the transfer, but we need to manually flush if the
	 * transfer is unaligned. A cached memory copy is used when
	 * destination or size is not naturally aligned. That is:
	 *   - Require 8-byte alignment when size is 8 bytes or larger.
	 *   - Require 4-byte alignment when size is 4 bytes.
	 */
	if (size < 8) {
		if (!IS_ALIGNED(dest, 4) || size != 4)
			clean_cache_range((unsigned long)dst, size);
	} else {
		if (!IS_ALIGNED(dest, 8)) {
			dest = ALIGN(dest, boot_cpu_data.x86_clflush_size);
			clean_cache_range((unsigned long)dst, 1);
		}

		flushed = dest - (unsigned long) dst;
		if (size > flushed && !IS_ALIGNED(size - flushed, 8))
			clean_cache_range((unsigned long)dst + size - 1, 1);
	}

	return rc;
}

void __memcpy_flushcache(void *__safec_sized_by(size) _dst, const void *__safec_sized_by(size) _src, size_t size)
{
	unsigned long dest = (unsigned long) _dst;
	unsigned long source = (unsigned long) _src;
	size_t rem = size;

	/* cache copy and flush to align dest */
	if (!IS_ALIGNED(dest, 8)) {
		size_t len = min_t(size_t, rem, ALIGN(dest, 8) - dest);

#ifdef __SAFE_C__
		__safec_memcpy_ul(dest, source, len);
#else
		memcpy((void *) dest, (void *) source, len);
#endif
		clean_cache_range(dest, len);
		dest += len;
		source += len;
		rem -= len;
		if (!rem)
			return;
	}

	/* 4x8 movnti loop */
	while (rem >= 32) {
#ifdef __SAFE_C__
		__safec_movnti_32(dest, source);
#else
		__unsafe {
			asm("movq    (%0), %%r8\n"
			    "movq   8(%0), %%r9\n"
			    "movq  16(%0), %%r10\n"
			    "movq  24(%0), %%r11\n"
			    "movnti  %%r8,   (%1)\n"
			    "movnti  %%r9,  8(%1)\n"
			    "movnti %%r10, 16(%1)\n"
			    "movnti %%r11, 24(%1)\n"
			    :: "r" (source), "r" (dest)
			    : "memory", "r8", "r9", "r10", "r11");
		}
#endif
		dest += 32;
		source += 32;
		rem -= 32;
	}

	/* 1x8 movnti loop */
	while (rem >= 8) {
#ifdef __SAFE_C__
		__safec_movnti_8(dest, source);
#else
		__unsafe {
			asm("movq    (%0), %%r8\n"
			    "movnti  %%r8,   (%1)\n"
			    :: "r" (source), "r" (dest)
			    : "memory", "r8");
		}
#endif
		dest += 8;
		source += 8;
		rem -= 8;
	}

	/* 1x4 movnti loop */
	while (rem >= 4) {
#ifdef __SAFE_C__
		__safec_movnti_4(dest, source);
#else
		__unsafe {
			asm("movl    (%0), %%r8d\n"
			    "movnti  %%r8d,   (%1)\n"
			    :: "r" (source), "r" (dest)
			    : "memory", "r8");
		}
#endif
		dest += 4;
		source += 4;
		rem -= 4;
	}

	/* cache copy for remaining bytes */
	if (rem) {
#ifdef __SAFE_C__
		__safec_memcpy_ul(dest, source, rem);
#else
		memcpy((void *) dest, (void *) source, rem);
#endif
		clean_cache_range(dest, rem);
	}
}
EXPORT_SYMBOL_GPL(__memcpy_flushcache);
#endif

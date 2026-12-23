// SPDX-License-Identifier: GPL-2.0
/*
 * Provide common bits of early_ioremap() support for architectures needing
 * temporary mappings during boot before ioremap() is available.
 *
 * This is mostly a direct copy of the x86 early_ioremap implementation.
 *
 * (C) Copyright 1995 1996, 2014 Linus Torvalds
 *
 */
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <asm/fixmap.h>
#include <asm/early_ioremap.h>
#include "internal.h"

#ifdef CONFIG_MMU
__unsafe static int early_ioremap_debug __initdata;

static int __init early_ioremap_debug_setup(char *str)
{
	early_ioremap_debug = 1;

	return 0;
}
early_param("early_ioremap_debug", early_ioremap_debug_setup);

#define early_ioremap_dbg(fmt, args...)			\
	do {						\
		bool __dbg;				\
		__unsafe { __dbg = early_ioremap_debug; } \
		if (unlikely(__dbg)) {			\
			pr_warn(fmt, ##args);		\
			dump_stack();			\
		}					\
	} while (0)

__unsafe static int after_paging_init __initdata;

#if !defined(__SAFE_C__) || !defined(CONFIG_AMD_MEM_ENCRYPT)
pgprot_t __init
#ifndef __SAFE_C__
__weak
#endif
early_memremap_pgprot_adjust(resource_size_t phys_addr,
						    unsigned long size,
						    pgprot_t prot)
{
	return prot;
}
#endif

/*
 * Only architectures whose early_ioremap() must stop using __early_set_fixmap()
 * after paging_init() need to call this.
 */
void __init early_ioremap_reset(void)
{
	after_paging_init = 1;
}

/*
 * Only architectures that call early_ioremap_reset() need to define
 * __late_set_fixmap() and __late_clear_fixmap(), which early_ioremap() uses
 * instead of __early_set_fixmap() after the reset.
 */
#ifndef __late_set_fixmap
static inline void __init __late_set_fixmap(enum fixed_addresses idx,
					    phys_addr_t phys, pgprot_t prot)
{
	BUG();
}
#endif

#ifndef __late_clear_fixmap
static inline void __init __late_clear_fixmap(enum fixed_addresses idx)
{
	BUG();
}
#endif

struct early_ioremap_slot {
	void __iomem *_Unchecked __safec_nullable ptr;
};
__unsafe static struct early_ioremap_slot prev_map[FIX_BTMAPS_SLOTS] __initdata;
__unsafe static unsigned long prev_size[FIX_BTMAPS_SLOTS] __initdata;
__unsafe static unsigned long slot_virt[FIX_BTMAPS_SLOTS] __initdata;

void __init early_ioremap_setup(void)
{
	int i;

	for (i = 0; i < FIX_BTMAPS_SLOTS; i++) {
		bool used;
		used = !!prev_map[i].ptr;
		WARN_ON_ONCE(used);
		slot_virt[i] = __fix_to_virt(FIX_BTMAP_BEGIN - NR_FIX_BTMAPS*i);
	}
}

static int __init check_early_ioremap_leak(void)
{
	int count = 0;
	int i;

	for (i = 0; i < FIX_BTMAPS_SLOTS; i++) {
		if (prev_map[i].ptr)
			count++;
	}

	if (WARN(count, KERN_WARNING
		 "Debug warning: early ioremap leak of %d areas detected.\n"
		 "please boot with early_ioremap_debug and report the dmesg.\n",
		 count))
		return 1;
	return 0;
}
late_initcall(check_early_ioremap_leak);

__unsafe static __always_inline void __iomem *_Static __safec_nullable
__early_ioremap_impl(resource_size_t phys_addr, unsigned long size, pgprot_t prot)
{
	unsigned long offset;
	resource_size_t last_addr;
	unsigned int nrpages;
	enum fixed_addresses idx;
	int i, slot;

	WARN_ON(system_state >= SYSTEM_RUNNING);

	slot = -1;
	for (i = 0; i < FIX_BTMAPS_SLOTS; i++) {
		bool empty;
		empty = !prev_map[i].ptr;
		if (empty) {
			slot = i;
			break;
		}
	}

	if (WARN(slot < 0, "%s(%pa, %08lx) not found slot\n",
		 (const char *__null_terminated)__func__, &phys_addr, size))
		return NULL;

	/* Don't allow wraparound or zero size */
	last_addr = phys_addr + size - 1;
	if (WARN_ON(!size || last_addr < phys_addr))
		return NULL;

	prev_size[slot] = size;
	/*
	 * Mappings have to be page-aligned
	 */
	offset = offset_in_page(phys_addr);
	phys_addr &= PAGE_MASK;
	size = PAGE_ALIGN(last_addr + 1) - phys_addr;

	/*
	 * Mappings have to fit in the FIX_BTMAP area.
	 */
	nrpages = size >> PAGE_SHIFT;
	if (WARN_ON(nrpages > NR_FIX_BTMAPS))
		return NULL;

	early_ioremap_dbg("%s(%pa, %08lx) [%d] => %08lx + %08lx\n",
			  (const char *__null_terminated)__func__, &phys_addr,
			  size, slot, slot_virt[slot], offset);

	/*
	 * Ok, go for it..
	 */
	idx = FIX_BTMAP_BEGIN - NR_FIX_BTMAPS*slot;
	while (nrpages > 0) {
		bool post_paging;
		post_paging = after_paging_init;
		if (post_paging)
			__late_set_fixmap(idx, phys_addr, prot);
		else
			__early_set_fixmap(idx, phys_addr, prot);
		phys_addr += PAGE_SIZE;
		--idx;
		--nrpages;
	}

#ifdef __SAFE_C__
	__unsafe {
		prev_map[slot].ptr = __unsafe_forge_single(void __iomem *,
						       offset + slot_virt[slot]);
		return __unsafe_forge_single(void __iomem *,
					     (unsigned long)prev_map[slot].ptr);
	}
#else
	prev_map[slot].ptr = (void __iomem *)(offset + slot_virt[slot]);
	return prev_map[slot].ptr;
#endif
}

static void __init __iomem *__safec_nullable
__early_ioremap(resource_size_t phys_addr, unsigned long size, pgprot_t prot)
{
	return __early_ioremap_impl(phys_addr, size, prot);
}

void __init early_iounmap(void __iomem *addr, unsigned long size)
{
	unsigned long virt_addr;
	unsigned long offset;
	unsigned int nrpages;
	enum fixed_addresses idx;
	int i, slot;

	slot = -1;
	for (i = 0; i < FIX_BTMAPS_SLOTS; i++) {
		bool match;
		match = (prev_map[i].ptr == addr);
		if (match) {
			slot = i;
			break;
		}
	}

	if (WARN(slot < 0, "%s(%p, %08lx) not found slot\n",
		  (const char *__null_terminated)__func__, addr, size))
		return;

	{
		unsigned long psize;
		psize = prev_size[slot];
		if (WARN(psize != size,
			 "%s(%p, %08lx) [%d] size not consistent %08lx\n",
			  (const char *__null_terminated)__func__, addr, size, slot,
			  psize))
			return;
	}

	early_ioremap_dbg("%s(%p, %08lx) [%d]\n",
			  (const char *__null_terminated)__func__, addr, size,
			  slot);

	virt_addr = (unsigned long)addr;
	if (WARN_ON(virt_addr < fix_to_virt(FIX_BTMAP_BEGIN)))
		return;

	offset = offset_in_page(virt_addr);
	nrpages = PAGE_ALIGN(offset + size) >> PAGE_SHIFT;

	idx = FIX_BTMAP_BEGIN - NR_FIX_BTMAPS*slot;
	while (nrpages > 0) {
		bool post_paging;
		post_paging = after_paging_init;
		if (post_paging)
			__late_clear_fixmap(idx);
		else
			__early_set_fixmap(idx, 0, FIXMAP_PAGE_CLEAR);
		--idx;
		--nrpages;
	}
	prev_map[slot].ptr = NULL;
}

#ifdef __SAFE_C__
__unsafe static __always_inline void __iomem *_Static
__safec_early_ioremap_wrap(resource_size_t phys_addr, unsigned long size)
{
	void __iomem *__single __safec_nullable ret =
		__early_ioremap_impl(phys_addr, size, FIXMAP_PAGE_IO);

	return __unsafe_forge_single(void __iomem *, (unsigned long)ret);
}

__unsafe static __always_inline void *_Static
__safec_early_memremap_wrap(resource_size_t phys_addr, unsigned long size,
			    pgprot_t prot)
{
	void __iomem *__single __safec_nullable ret =
		__early_ioremap_impl(phys_addr, size, prot);

	return __unsafe_forge_single(void *, (unsigned long)(__force void *)ret);
}
#endif

/* Remap an IO device */
void __init __iomem *
early_ioremap(resource_size_t phys_addr, unsigned long size)
{
#ifdef __SAFE_C__
	return __safec_early_ioremap_wrap(phys_addr, size);
#else
	return __early_ioremap(phys_addr, size, FIXMAP_PAGE_IO);
#endif
}

/* Remap memory */
void __init *
early_memremap(resource_size_t phys_addr, unsigned long size)
{
	pgprot_t prot = early_memremap_pgprot_adjust(phys_addr, size,
						     FIXMAP_PAGE_NORMAL);
#ifdef __SAFE_C__
	return __safec_early_memremap_wrap(phys_addr, size, prot);
#else
	return (__force void *)__early_ioremap(phys_addr, size, prot);
#endif
}
#ifdef FIXMAP_PAGE_RO
void __init *
early_memremap_ro(resource_size_t phys_addr, unsigned long size)
{
	pgprot_t prot = early_memremap_pgprot_adjust(phys_addr, size,
						     FIXMAP_PAGE_RO);
#ifdef __SAFE_C__
	return __safec_early_memremap_wrap(phys_addr, size, prot);
#else
	return (__force void *)__early_ioremap(phys_addr, size, prot);
#endif
}
#endif

#ifdef CONFIG_ARCH_USE_MEMREMAP_PROT
__unsafe void __init *
early_memremap_prot(resource_size_t phys_addr, unsigned long size,
		    unsigned long prot_val)
{
#ifdef __SAFE_C__
	void __iomem *__single __safec_nullable ret =
		__early_ioremap(phys_addr, size, __pgprot(prot_val));

	return __unsafe_forge_single(void *, (__force void *)ret);
#else
	return (__force void *)__early_ioremap(phys_addr, size, __pgprot(prot_val));
#endif
}
#endif

#define MAX_MAP_CHUNK	(NR_FIX_BTMAPS << PAGE_SHIFT)

#ifdef __SAFE_C__
__unsafe static __always_inline int
__safec_early_copy_chunk(void *dest, unsigned long dst_off, phys_addr_t src,
			 unsigned long slop, unsigned long clen)
{
	void *__single __safec_nullable p;
	const void *__bidi_indexable __src;
	void *__bidi_indexable __dst;

	p = early_memremap(src & PAGE_MASK, clen + slop);
	if (!p)
		return -ENOMEM;

	__src = __unsafe_forge_bidi_indexable(const void *,
					      (unsigned long)p + slop, clen);
	__dst = __unsafe_forge_bidi_indexable(void *,
					      (unsigned long)dest + dst_off,
					      clen);
	memcpy(__dst, __src, clen);
	early_memunmap(p, clen + slop);
	return 0;
}
#endif

/*
 * If no empty slot, handle that and return -ENOMEM.
 */
int __init copy_from_early_mem(void *dest, phys_addr_t src, unsigned long size)
{
	unsigned long slop, clen;
#ifdef __SAFE_C__
	unsigned long dst_off = 0;
#else
	char *p;
#endif

	while (size) {
		slop = offset_in_page(src);
		clen = size;
		if (clen > MAX_MAP_CHUNK - slop)
			clen = MAX_MAP_CHUNK - slop;
#ifdef __SAFE_C__
		if (__safec_early_copy_chunk(dest, dst_off, src, slop, clen))
			return -ENOMEM;
		dst_off += clen;
#else
		p = early_memremap(src & PAGE_MASK, clen + slop);
		if (!p)
			return -ENOMEM;
		memcpy(dest, p + slop, clen);
		early_memunmap(p, clen + slop);
		dest += clen;
#endif
		src += clen;
		size -= clen;
	}
	return 0;
}

#else /* CONFIG_MMU */

void __init __iomem *
early_ioremap(resource_size_t phys_addr, unsigned long size)
{
	return (__force void __iomem *)phys_addr;
}

/* Remap memory */
void __init *
early_memremap(resource_size_t phys_addr, unsigned long size)
{
	return (void *)phys_addr;
}
void __init *
early_memremap_ro(resource_size_t phys_addr, unsigned long size)
{
	return (void *)phys_addr;
}

void __init early_iounmap(void __iomem *addr, unsigned long size)
{
}

#endif /* CONFIG_MMU */


#ifdef __SAFE_C__
__unsafe static __always_inline void
__safec_early_memunmap_wrap(void *addr, unsigned long size)
{
	early_iounmap((__force void __iomem *)addr, size);
}
#endif

void __init early_memunmap(void *addr, unsigned long size)
{
#ifdef __SAFE_C__
	__safec_early_memunmap_wrap(addr, size);
#else
	early_iounmap((__force void __iomem *)addr, size);
#endif
}

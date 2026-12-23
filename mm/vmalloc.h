/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * mm-internal APIs for vmalloc
 */
#ifndef __MM_VMALLOC_H
#define __MM_VMALLOC_H

#include <linux/vmalloc.h>

#ifdef CONFIG_MMU
struct page *__safec_nullable __vmalloc_to_page(const void *vmalloc_addr);
void __init vmalloc_init(void);
unsigned int get_vm_area_page_order(const struct vm_struct *vm);
#else
static inline void vmalloc_init(void) {}

static inline void vunmap_range_noflush(unsigned long start, unsigned long end)
{
}
#endif

struct vm_struct *__safec_nullable __get_vm_area_node(unsigned long size,
		unsigned long align, unsigned long shift,
		unsigned long vm_flags, unsigned long start,
		unsigned long end, int node, gfp_t gfp_mask,
		const void *caller);

void clear_vm_uninitialized_flag(struct vm_struct *vm);

void vunmap_range_noflush(unsigned long start, unsigned long end);

void __vunmap_range_noflush(unsigned long start, unsigned long end);

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif
#ifdef CONFIG_MMU
int __must_check vmap_pages_range_noflush(unsigned long addr, unsigned long end,
		pgprot_t prot, struct page **pages,
		unsigned int page_shift, gfp_t gfp_mask);
#else
static inline
int __must_check vmap_pages_range_noflush(unsigned long addr, unsigned long end,
		pgprot_t prot, struct page **pages,
		unsigned int page_shift, gfp_t gfp_mask)
{
	return -EINVAL;
}
#endif

int __must_check __vmap_pages_range_noflush(unsigned long addr,
		unsigned long end, pgprot_t prot,
		struct page **pages, unsigned int page_shift);

#endif /* __MM_VMALLOC_H */

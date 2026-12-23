// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2014 The Linux Foundation
 */
#include <linux/dma-map-ops.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

__unsafe struct page **__safec_nullable dma_common_find_pages(void *cpu_addr)
{
	struct vm_struct *area = find_vm_area(cpu_addr);

	if (!area || !(area->flags & VM_DMA_COHERENT))
		return NULL;
	WARN(area->flags != VM_DMA_COHERENT,
	     "unexpected flags in area: %p\n", cpu_addr);
	return area->pages;
}

/*
 * Remaps an array of PAGE_SIZE pages into another vm_area.
 * Cannot be used in non-sleeping contexts
 */
void *__safec_nullable dma_common_pages_remap(struct page *_Unchecked *pages, size_t size,
			 pgprot_t prot, const void *caller)
{
	void *__single vaddr;

	vaddr = vmap(pages, PAGE_ALIGN(size) >> PAGE_SHIFT,
		     VM_DMA_COHERENT, prot);
	if (vaddr) {
		struct vm_struct *area = find_vm_area(vaddr);

		if (area)
			__unsafe { area->pages = pages; }
	}
	return vaddr;
}

/*
 * Remaps an allocated contiguous region into another vm_area.
 * Cannot be used in non-sleeping contexts
 */
__unsafe static __always_inline void *__safec_nullable
__dma_common_contiguous_remap_impl(struct page *page, size_t size,
				   pgprot_t prot)
{
	int count = PAGE_ALIGN(size) >> PAGE_SHIFT;
	struct page **pages;
#ifdef __SAFE_C__
	struct page *__bidi_indexable p;
	void *__single vaddr;
#else
	struct page *p = page;
	void *vaddr;
#endif
	int i;

	pages = kvmalloc_objs(struct page *, count);
	if (!pages)
		return NULL;
#ifdef __SAFE_C__
	p = __unsafe_forge_bidi_indexable(struct page *, page,
					  (size_t)count * sizeof(*page));
#endif
	for (i = 0; i < count; i++)
		pages[i] = &p[i];
	vaddr = vmap(pages, count, VM_DMA_COHERENT, prot);
	kvfree(pages);

	return vaddr;
}

void *__safec_nullable dma_common_contiguous_remap(struct page *page, size_t size,
			pgprot_t prot, const void *caller)
{
	return __dma_common_contiguous_remap_impl(page, size, prot);
}

/*
 * Unmaps a range previously mapped by dma_common_*_remap
 */
void dma_common_free_remap(void *cpu_addr, size_t size)
{
	struct vm_struct *area = find_vm_area(cpu_addr);

	if (!area || !(area->flags & VM_DMA_COHERENT)) {
		WARN(1, "trying to free invalid coherent area: %p\n", cpu_addr);
		return;
	}

	vunmap(cpu_addr);
}

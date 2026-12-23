/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/device.h>
#include <linux/types.h>
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/ioremap.h>

#ifndef arch_memremap_wb
static void *arch_memremap_wb(resource_size_t offset, unsigned long size,
			      unsigned long flags)
{
#ifdef ioremap_cache
	return (__force void *)ioremap_cache(offset, size);
#else
	return (__force void *)ioremap(offset, size);
#endif
}
#endif

#ifndef arch_memremap_can_ram_remap
static bool arch_memremap_can_ram_remap(resource_size_t offset, size_t size,
					unsigned long flags)
{
	return true;
}
#endif

__unsafe static __always_inline bool __safec_pfn_ram_ok(unsigned long pfn)
{
	return pfn_valid(pfn) && !PageHighMem(pfn_to_page(pfn));
}

__unsafe static __always_inline void *__safec_nullable _Static
__safec_iomem_va(resource_size_t offset)
{
	return __va(offset);
}

static void *__safec_nullable _Static try_ram_remap(resource_size_t offset,
						    size_t size, unsigned long flags)
{
	unsigned long pfn = PHYS_PFN(offset);

	/* In the simple case just return the existing linear address */
	if (__safec_pfn_ram_ok(pfn) &&
	    arch_memremap_can_ram_remap(offset, size, flags))
		return __safec_iomem_va(offset);

	return NULL; /* fallback to arch_memremap_wb */
}

/**
 * memremap() - remap an iomem_resource as cacheable memory
 * @offset: iomem resource start address
 * @size: size of remap
 * @flags: any of MEMREMAP_WB, MEMREMAP_WT, MEMREMAP_WC,
 *		  MEMREMAP_ENC, MEMREMAP_DEC
 *
 * memremap() is "ioremap" for cases where it is known that the resource
 * being mapped does not have i/o side effects and the __iomem
 * annotation is not applicable. In the case of multiple flags, the different
 * mapping types will be attempted in the order listed below until one of
 * them succeeds.
 *
 * MEMREMAP_WB - matches the default mapping for System RAM on
 * the architecture.  This is usually a read-allocate write-back cache.
 * Moreover, if MEMREMAP_WB is specified and the requested remap region is RAM
 * memremap() will bypass establishing a new mapping and instead return
 * a pointer into the direct map.
 *
 * MEMREMAP_WT - establish a mapping whereby writes either bypass the
 * cache or are written through to memory and never exist in a
 * cache-dirty state with respect to program visibility.  Attempts to
 * map System RAM with this mapping type will fail.
 *
 * MEMREMAP_WC - establish a writecombine mapping, whereby writes may
 * be coalesced together (e.g. in the CPU's write buffers), but is otherwise
 * uncached. Attempts to map System RAM with this mapping type will fail.
 */
__unsafe static __always_inline void *__safec_nullable _Static
__safec_arch_memremap_wb(resource_size_t offset, size_t size, unsigned long flags)
{
	return arch_memremap_wb(offset, size, flags);
}

__unsafe static __always_inline void *__safec_nullable _Static
__safec_ioremap_wt(resource_size_t offset, size_t size)
{
	return ioremap_wt(offset, size);
}

__unsafe static __always_inline void *__safec_nullable _Static
__safec_ioremap_wc(resource_size_t offset, size_t size)
{
	return ioremap_wc(offset, size);
}

void *memremap(resource_size_t offset, size_t size, unsigned long flags)
{
	int is_ram = region_intersects(offset, size,
				       IORESOURCE_SYSTEM_RAM, IORES_DESC_NONE);
#ifdef __SAFE_C__
	void *__safec_nullable __single addr = 0;
#else
	void *addr = NULL;
#endif

	if (!flags)
		return NULL;

	if (is_ram == REGION_MIXED) {
		WARN_ONCE(1, "memremap attempted on mixed range %pa size: %#lx\n",
				&offset, (unsigned long) size);
		return NULL;
	}

	/* Try all mapping types requested until one returns non-NULL */
	if (flags & MEMREMAP_WB) {
		/*
		 * MEMREMAP_WB is special in that it can be satisfied
		 * from the direct map.  Some archs depend on the
		 * capability of memremap() to autodetect cases where
		 * the requested range is potentially in System RAM.
		 */
		if (is_ram == REGION_INTERSECTS)
			addr = try_ram_remap(offset, size, flags);
		if (!addr)
			addr = __safec_arch_memremap_wb(offset, size, flags);
	}

	/*
	 * If we don't have a mapping yet and other request flags are
	 * present then we will be attempting to establish a new virtual
	 * address mapping.  Enforce that this mapping is not aliasing
	 * System RAM.
	 */
	if (!addr && is_ram == REGION_INTERSECTS && flags != MEMREMAP_WB) {
		WARN_ONCE(1, "memremap attempted on ram %pa size: %#lx\n",
				&offset, (unsigned long) size);
		return NULL;
	}

	if (!addr && (flags & MEMREMAP_WT))
		addr = __safec_ioremap_wt(offset, size);

	if (!addr && (flags & MEMREMAP_WC))
		addr = __safec_ioremap_wc(offset, size);

	return addr;
}
EXPORT_SYMBOL(memremap);

__unsafe static __always_inline void __safec_iounmap(void *addr)
{
	iounmap((void __iomem *) addr);
}

void memunmap(void *addr)
{
	if (is_ioremap_addr(addr))
		__safec_iounmap(addr);
}
EXPORT_SYMBOL(memunmap);

static void devm_memremap_release(struct device *dev, void *res);

#ifdef __SAFE_C__
__unsafe static __always_inline void __safec_memunmap_res(void *res)
{
	memunmap(*(void **)res);
}
__unsafe static __always_inline int __safec_memremap_match(void *res, void *match_data)
{
	return *(void **)res == match_data;
}
__unsafe static __always_inline int __safec_iomem_dev_to_node(const struct device *dev)
{
	return dev_to_node(dev);
}

__unsafe static __always_inline void *__safec_nullable
__safec_devm_memremap_alloc(int node, gfp_t gfp)
{
	return devres_alloc_node(devm_memremap_release, sizeof(void *), gfp,
				 node);
}
__unsafe static __always_inline void
__safec_devm_memremap_commit(struct device *dev, void *res, void *addr)
{
	*(void **)res = addr;
	devres_add(dev, res);
}
#else
#define __safec_memunmap_res(res) memunmap(*(void **)(res))
#define __safec_memremap_match(res, match_data) (*(void **)(res) == (match_data))
#define __safec_iomem_dev_to_node(dev) dev_to_node(dev)
#define __safec_devm_memremap_alloc(node, gfp) \
	devres_alloc_node(devm_memremap_release, sizeof(void *), (gfp), (node))
#define __safec_devm_memremap_commit(dev, res, addr) \
	do { *(void **)(res) = (addr); devres_add((dev), (res)); } while (0)
#endif

static void devm_memremap_release(struct device *dev, void *res)
{
	__safec_memunmap_res(res);
}

static int devm_memremap_match(struct device *dev, void *res, void *match_data)
{
	return __safec_memremap_match(res, match_data);
}

__unsafe static __always_inline void *_Static __safec_iomem_err_ptr(long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline void *__safec_nullable _Static
__safec_call_memremap(resource_size_t offset, size_t size, unsigned long flags)
{
	return memremap(offset, size, flags);
}

__unsafe static __always_inline void *
__safec_devm_memremap_impl(struct device *dev, resource_size_t offset,
			   size_t size, unsigned long flags)
{
	void *__safec_nullable __single ptr;
	void *__safec_nullable __single addr;

	ptr = __safec_devm_memremap_alloc(__safec_iomem_dev_to_node(dev), GFP_KERNEL);
	if (!ptr)
		return __safec_iomem_err_ptr(-ENOMEM);

	addr = __safec_call_memremap(offset, size, flags);
	if (addr) {
		__safec_devm_memremap_commit(dev, ptr, addr);
	} else {
		devres_free(ptr);
		return __safec_iomem_err_ptr(-ENXIO);
	}

	return addr;
}

void *devm_memremap(struct device *dev, resource_size_t offset,
		size_t size, unsigned long flags)
{
	return __safec_devm_memremap_impl(dev, offset, size, flags);
}
EXPORT_SYMBOL(devm_memremap);

void devm_memunmap(struct device *dev, void *addr)
{
	WARN_ON(devres_release(dev, devm_memremap_release,
				devm_memremap_match, addr));
}
EXPORT_SYMBOL(devm_memunmap);

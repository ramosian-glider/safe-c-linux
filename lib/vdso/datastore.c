// SPDX-License-Identifier: GPL-2.0-only

#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/time_namespace.h>
#include <linux/types.h>
#include <linux/vdso_datastore.h>
#include <vdso/datapage.h>

#ifdef __SAFE_C__
#ifdef CONFIG_GENERIC_GETTIMEOFDAY
__unsafe static struct vdso_time_data vdso_init_time_data __aligned(PAGE_SIZE) __initdata;
__unsafe struct safec_vdso_time_data_box __safec_vdso_k_time_data __ro_after_init = {
	.ptr = &vdso_init_time_data,
};

static_assert(sizeof(struct vdso_time_data) <= PAGE_SIZE);
#endif /* CONFIG_GENERIC_GETTIMEOFDAY */

#ifdef CONFIG_VDSO_GETRANDOM
__unsafe static struct vdso_rng_data vdso_init_rng_data __aligned(PAGE_SIZE) __initdata;
__unsafe struct safec_vdso_rng_data_box __safec_vdso_k_rng_data __ro_after_init = {
	.ptr = &vdso_init_rng_data,
};

static_assert(sizeof(struct vdso_rng_data) <= PAGE_SIZE);
#endif /* CONFIG_VDSO_GETRANDOM */

#ifdef CONFIG_ARCH_HAS_VDSO_ARCH_DATA
__unsafe static struct vdso_arch_data vdso_init_arch_data __aligned(PAGE_SIZE) __initdata;
__unsafe struct safec_vdso_arch_data_box __safec_vdso_k_arch_data __ro_after_init = {
	.ptr = &vdso_init_arch_data,
};
#endif /* CONFIG_ARCH_HAS_VDSO_ARCH_DATA */

struct safec_vdso_pages_box {
	struct page *_Unchecked __safec_nullable ptr;
};
__unsafe static struct safec_vdso_pages_box vdso_data_pages_box __ro_after_init;
#define vdso_data_pages (vdso_data_pages_box.ptr)

__unsafe static inline struct page *_Unchecked vdso_page_at(unsigned long pgoff)
{
	struct page *__bidi_indexable pages =
		__unsafe_forge_bidi_indexable(struct page *,
			vdso_data_pages,
			VDSO_NR_PAGES * sizeof(struct page));
	return &pages[pgoff];
}

__unsafe static inline void vdso_zero_pages(struct page *_Owned pages)
{
	void *__bidi_indexable dst = __unsafe_forge_bidi_indexable(void *,
		page_address(pages),
		VDSO_NR_PAGES * PAGE_SIZE);
	memset(dst, 0, VDSO_NR_PAGES * PAGE_SIZE);
	vdso_data_pages = pages;
}

__unsafe static inline void vdso_init_time_slot(void)
{
#ifdef CONFIG_GENERIC_GETTIMEOFDAY
	struct vdso_time_data *__single kdata =
		page_address((struct page *)vdso_page_at(VDSO_TIME_PAGE_OFFSET));
	*kdata = vdso_init_time_data;
	vdso_k_time_data = kdata;
#endif
}

__unsafe static inline void vdso_init_rng_slot(void)
{
#ifdef CONFIG_VDSO_GETRANDOM
	struct vdso_rng_data *__single kdata =
		page_address((struct page *)vdso_page_at(VDSO_RNG_PAGE_OFFSET));
	*kdata = vdso_init_rng_data;
	vdso_k_rng_data = kdata;
#endif
}

static inline void vdso_init_arch_slot(void)
{
#ifdef CONFIG_ARCH_HAS_VDSO_ARCH_DATA
	__unsafe {
		struct vdso_arch_data *__single kdata =
			page_address((struct page *)vdso_page_at(VDSO_ARCH_PAGES_START));
		*kdata = vdso_init_arch_data;
		vdso_k_arch_data = kdata;
	}
#endif
}

__unsafe static inline vm_fault_t vdso_insert_vvar_page(struct vm_area_struct *vma,
							  unsigned long addr,
							  struct page *_Unchecked page)
{
	return vmf_insert_page(vma, addr, (struct page *)page);
}

__unsafe static inline void vdso_finish_fault_page(struct vm_fault *vmf,
						   struct page *_Unchecked page)
{
	struct page *p = (struct page *)page;

	get_page(p);
	vmf->page = p;
}
#else
static u8 vdso_initdata[VDSO_NR_PAGES * PAGE_SIZE] __aligned(PAGE_SIZE) __initdata = {};

#ifdef CONFIG_GENERIC_GETTIMEOFDAY
struct vdso_time_data *vdso_k_time_data __ro_after_init =
	(void *)&vdso_initdata[VDSO_TIME_PAGE_OFFSET * PAGE_SIZE];

static_assert(sizeof(struct vdso_time_data) <= PAGE_SIZE);
#endif /* CONFIG_GENERIC_GETTIMEOFDAY */

#ifdef CONFIG_VDSO_GETRANDOM
struct vdso_rng_data *vdso_k_rng_data __ro_after_init =
	(void *)&vdso_initdata[VDSO_RNG_PAGE_OFFSET * PAGE_SIZE];

static_assert(sizeof(struct vdso_rng_data) <= PAGE_SIZE);
#endif /* CONFIG_VDSO_GETRANDOM */

#ifdef CONFIG_ARCH_HAS_VDSO_ARCH_DATA
struct vdso_arch_data *vdso_k_arch_data __ro_after_init =
	(void *)&vdso_initdata[VDSO_ARCH_PAGES_START * PAGE_SIZE];
#endif /* CONFIG_ARCH_HAS_VDSO_ARCH_DATA */

static struct page *vdso_data_pages __ro_after_init;
#endif

void __init vdso_setup_data_pages(void)
{
#ifdef __SAFE_C__
	struct page *_Owned __safec_nullable pages;
#endif
	unsigned int order = get_order(VDSO_NR_PAGES * PAGE_SIZE);

	/*
	 * Allocate the data pages dynamically. SPARC does not support mapping
	 * static pages to be mapped into userspace.
	 * It is also a requirement for mlockall() support.
	 *
	 * Do not use folios. In time namespaces the pages are mapped in a different order
	 * to userspace, which is not handled by the folio optimizations in finish_fault().
	 */
#ifdef __SAFE_C__
	pages = alloc_pages(GFP_KERNEL, order);
	if (!pages)
		panic("Unable to allocate VDSO storage pages");

	/* The pages are mapped one-by-one into userspace and each one needs to be refcounted. */
	split_page(pages, order);
	vdso_zero_pages(pages);

#ifdef CONFIG_GENERIC_GETTIMEOFDAY
	if (IS_ENABLED(CONFIG_GENERIC_GETTIMEOFDAY))
		vdso_init_time_slot();
#endif

#ifdef CONFIG_VDSO_GETRANDOM
	if (IS_ENABLED(CONFIG_VDSO_GETRANDOM))
		vdso_init_rng_slot();
#endif

#ifdef CONFIG_ARCH_HAS_VDSO_ARCH_DATA
	if (IS_ENABLED(CONFIG_ARCH_HAS_VDSO_ARCH_DATA))
		vdso_init_arch_slot();
#endif
#else
	vdso_data_pages = alloc_pages(GFP_KERNEL, order);
	if (!vdso_data_pages)
		panic("Unable to allocate VDSO storage pages");

	/* The pages are mapped one-by-one into userspace and each one needs to be refcounted. */
	split_page(vdso_data_pages, order);
	/* Move the data already written by other subsystems to the new pages */
	memcpy(page_address(vdso_data_pages), vdso_initdata, VDSO_NR_PAGES * PAGE_SIZE);

	if (IS_ENABLED(CONFIG_GENERIC_GETTIMEOFDAY))
		vdso_k_time_data = page_address(vdso_data_pages + VDSO_TIME_PAGE_OFFSET);

	if (IS_ENABLED(CONFIG_VDSO_GETRANDOM))
		vdso_k_rng_data = page_address(vdso_data_pages + VDSO_RNG_PAGE_OFFSET);

	if (IS_ENABLED(CONFIG_ARCH_HAS_VDSO_ARCH_DATA))
		vdso_k_arch_data = page_address(vdso_data_pages + VDSO_ARCH_PAGES_START);
#endif
}

static vm_fault_t vvar_fault(const struct vm_special_mapping *sm,
			     struct vm_area_struct *vma, struct vm_fault *vmf)
{
#ifdef __SAFE_C__
	struct page *_Unchecked __safec_nullable page;
	struct page *_Unchecked __safec_nullable timens_page;
#else
	struct page *page, *timens_page;
#endif

	if (unlikely(vmf->flags & FAULT_FLAG_REMOTE))
		return VM_FAULT_SIGBUS;

#ifdef __SAFE_C__
	if (vmf->pgoff >= VDSO_NR_PAGES)
		return VM_FAULT_SIGBUS;
	page = vdso_page_at(vmf->pgoff);
#else
	page = vdso_data_pages + vmf->pgoff;
#endif
	timens_page = find_timens_vvar_page(vma);

	switch (vmf->pgoff) {
	case VDSO_TIME_PAGE_OFFSET:
		if (!IS_ENABLED(CONFIG_GENERIC_GETTIMEOFDAY) || !timens_page)
			break;
		/*
		 * Fault in VVAR page too, since it will be accessed
		 * to get clock data anyway.
		 */
		unsigned long addr;
		vm_fault_t err;

		addr = vmf->address + VDSO_TIMENS_PAGE_OFFSET * PAGE_SIZE;
#ifdef __SAFE_C__
		err = vdso_insert_vvar_page(vma, addr, page);
#else
		err = vmf_insert_page(vma, addr, page);
#endif
		if (unlikely(err & VM_FAULT_ERROR))
			return err;
		page = timens_page;
		break;
	case VDSO_TIMENS_PAGE_OFFSET:
		/*
		 * If a task belongs to a time namespace then a namespace
		 * specific VVAR is mapped with the VVAR_DATA_PAGE_OFFSET and
		 * the real VVAR page is mapped with the VVAR_TIMENS_PAGE_OFFSET
		 * offset.
		 * See also the comment near timens_setup_vdso_data().
		 */
		if (!IS_ENABLED(CONFIG_TIME_NS) || !timens_page)
			break;
#ifdef __SAFE_C__
		page = vdso_page_at(VDSO_TIME_PAGE_OFFSET);
#else
		page = vdso_data_pages + VDSO_TIME_PAGE_OFFSET;
#endif
		break;
	case VDSO_RNG_PAGE_OFFSET:
	case VDSO_ARCH_PAGES_START ... VDSO_ARCH_PAGES_END:
		break;
	default:
		return VM_FAULT_SIGBUS;
	}

#ifdef __SAFE_C__
	if (!page)
		return VM_FAULT_SIGBUS;
	vdso_finish_fault_page(vmf, page);
#else
	get_page(page);
	vmf->page = page;
#endif
	return 0;
}

const struct vm_special_mapping vdso_vvar_mapping = {
	.name	= "[vvar]",
	.fault	= vvar_fault,
};

struct vm_area_struct *vdso_install_vvar_mapping(struct mm_struct *mm, unsigned long addr)
{
	return _install_special_mapping(mm, addr, VDSO_NR_PAGES * PAGE_SIZE,
					VM_READ | VM_MAYREAD | VM_DONTDUMP |
					VM_MIXEDMAP | VM_SEALED_SYSMAP,
					&vdso_vvar_mapping);
}

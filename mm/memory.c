// SPDX-License-Identifier: GPL-2.0-only
/*
 *  linux/mm/memory.c
 *
 *  Copyright (C) 1991, 1992, 1993, 1994  Linus Torvalds
 */

/*
 * demand-loading started 01.12.91 - seems it is high on the list of
 * things wanted, and it should be easy to implement. - Linus
 */

/*
 * Ok, demand-loading was easy, shared pages a little bit tricker. Shared
 * pages started 02.12.91, seems to work. - Linus.
 *
 * Tested sharing by executing about 30 /bin/sh: under the old kernel it
 * would have taken more than the 6M I have free, but it worked well as
 * far as I could see.
 *
 * Also corrected some "invalidate()"s - I wasn't doing enough of them.
 */

/*
 * Real VM (paging to/from disk) started 18.12.91. Much more work and
 * thought has to go into this. Oh, well..
 * 19.12.91  -  works, somewhat. Sometimes I get faults, don't know why.
 *		Found it. Everything seems to work now.
 * 20.12.91  -  Ok, making the swap-device changeable like the root.
 */

/*
 * 05.04.94  -  Multi-page memory management added for v1.1.
 *              Idea by Alex Bligh (alex@cconcepts.co.uk)
 *
 * 16.07.99  -  Support of BIGMEM added by Gerhard Wichert, Siemens AG
 *		(Gerhard.Wichert@pdb.siemens.de)
 *
 * Aug/Sep 2004 Changed to four level page tables (Andi Kleen)
 */

#include <linux/kernel_stat.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/sched/mm.h>
#include <linux/sched/numa_balancing.h>
#include <linux/sched/task.h>
#include <linux/hugetlb.h>
#include <linux/mman.h>
#include <linux/swap.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/memremap.h>
#include <linux/kmsan.h>
#include <linux/ksm.h>
#include <linux/rmap.h>
#include <linux/export.h>
#include <linux/delayacct.h>
#include <linux/init.h>
#include <linux/writeback.h>
#include <linux/memcontrol.h>
#include <linux/mmu_notifier.h>
#include <linux/leafops.h>
#include <linux/elf.h>
#include <linux/gfp.h>
#include <linux/migrate.h>
#include <linux/string.h>
#include <linux/shmem_fs.h>
#include <linux/memory-tiers.h>
#include <linux/debugfs.h>
#include <linux/userfaultfd_k.h>
#include <linux/oom.h>
#include <linux/numa.h>
#include <linux/perf_event.h>
#include <linux/ptrace.h>
#include <linux/vmalloc.h>
#include <linux/sched/sysctl.h>
#include <linux/pgalloc.h>
#include <linux/uaccess.h>

#include <trace/events/kmem.h>

#include <asm/io.h>
#include <asm/mmu_context.h>
#include <asm/tlb.h>
#include <asm/tlbflush.h>

#include "pgalloc-track.h"
#include "internal.h"
#include "swap.h"

#ifdef __SAFE_C__
#define __mm_single __single
#else
#define __mm_single
#endif

static __always_inline struct page *_Static
__mm_mem_pfn_to_page(unsigned long pfn)
{
#ifdef __SAFE_C__
	return __mm_pfn_to_page(pfn);
#else
	return pfn_to_page(pfn);
#endif
}

__unsafe static __always_inline pgtable_t __mm_pmd_pgtable(const pmd_t *pmd)
{
	return pmd_pgtable(*pmd);
}

__unsafe static __always_inline struct page *_Static __safec_nullable
__mm_pfn_to_online_page(unsigned long pfn)
{
	return pfn_to_online_page(pfn);
}

__unsafe static __always_inline struct page *
__mm_folio_page(struct folio *folio, unsigned long n)
{
	return folio_page(folio, n);
}

__unsafe static __always_inline void __mm_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline struct pfnmap_track_ctx *
__mm_pfnmap_ctx_from_kref(struct kref *ref)
{
	return container_of(ref, struct pfnmap_track_ctx, kref);
}

__unsafe static __always_inline void
__mm_i_mmap_lock_read(struct address_space *mapping)
{
	i_mmap_lock_read(mapping);
}

__unsafe static __always_inline void
__mm_i_mmap_unlock_read(struct address_space *mapping)
{
	i_mmap_unlock_read(mapping);
}

__unsafe static __always_inline void __mm_account_current_fault(bool major)
{
	if (major)
		current->maj_flt++;
	else
		current->min_flt++;
}

static __always_inline struct mm_struct *
__mm_tlb_mm(const struct mmu_gather *tlb)
{
	__unsafe { return tlb->mm; }
}

static __always_inline struct ma_state *
__mm_unmap_mas(const struct unmap_desc *unmap)
{
	__unsafe { return unmap->mas; }
}

static __always_inline struct vm_area_struct *
__mm_unmap_first(const struct unmap_desc *unmap)
{
	__unsafe { return unmap->first; }
}

__unsafe static __always_inline struct mm_struct *
__mm_desc_mm(const struct vm_area_desc *desc)
{
	return desc->mm;
}

__unsafe static __always_inline bool
__mm_discontig_ops_has_get(const struct discontig_kernel_page_ops *__safec_nullable ops)
{
	return ops && ops->get;
}

__unsafe static __always_inline void
__mm_discontig_init_state(struct discontig_kernel_page_state *state,
			  struct vm_area_struct *vma,
			  const struct mmap_action *action)
{
	state->vm_private_data = vma->vm_private_data;
	state->private = action->map_kernel_discontig.init_private;
}

__unsafe static __always_inline int
__mm_discontig_ops_init(const struct discontig_kernel_page_ops *ops,
			struct vm_area_struct *vma,
			struct discontig_kernel_page_state *state)
{
	if (ops->init)
		return ops->init(vma->vm_private_data, &state->private);
	return 0;
}

__unsafe static __always_inline int
__mm_discontig_ops_get(const struct discontig_kernel_page_ops *ops,
		       struct discontig_kernel_page_state *state)
{
	return ops->get(state);
}

__unsafe static __always_inline void
__mm_zap_details_set_folio(struct zap_details *details, struct folio *folio)
{
	details->single_folio = folio;
}

__unsafe static __always_inline pgtable_t __safec_nullable
__mm_read_unchecked_pgtable(pgtable_t _Unchecked __safec_nullable *pte)
{
	return __unsafe_forge_single(pgtable_t, *pte);
}

static __always_inline spinlock_t *_Unchecked
__mm_pmd_lock_unchecked(struct mm_struct *mm, pmd_t *pmd)
{
	return pmd_lock(mm, pmd);
}

static __always_inline void
__mm_spin_unlock_unchecked(spinlock_t *_Unchecked lock)
{
	__unsafe { spin_unlock(lock); }
}

static __always_inline void
__mm_pte_unmap_unlock_unchecked(pte_t *_Unchecked pte,
				spinlock_t *_Unchecked __safec_nullable lock)
{
	__unsafe { pte_unmap_unlock(pte, lock); }
}

static __always_inline pte_t *__safec_nullable
__mm_pte_offset_map_lock_unchecked(struct mm_struct *_Unchecked mm, pmd_t *pmd,
				   unsigned long addr,
				   spinlock_t *_Unchecked __safec_nullable *ptl)
{
	__unsafe { return pte_offset_map_lock(mm, pmd, addr, ptl); }
}

static __always_inline pte_t *__safec_nullable
__mm_pte_offset_map_rw_nolock_unchecked(struct mm_struct *_Unchecked mm, pmd_t *pmd,
					unsigned long addr, pmd_t *pmdvalp,
					spinlock_t *_Unchecked __safec_nullable *ptl)
{
	__unsafe { return pte_offset_map_rw_nolock(mm, pmd, addr, pmdvalp, ptl); }
}

static __always_inline int
__mm_pte_alloc_unchecked(struct mm_struct *_Unchecked mm, pmd_t *pmd)
{
	__unsafe { return pte_alloc(mm, pmd); }
}

static __always_inline pte_t *__safec_nullable
__mm_pte_alloc_map_lock(struct mm_struct *_Unchecked mm, pmd_t *pmd,
			unsigned long addr, spinlock_t *_Unchecked *ptl)
{
	__unsafe { return pte_alloc_map_lock(mm, pmd, addr, ptl); }
}

struct __mm_remote_vma {
	struct vm_area_struct *_Unchecked __safec_nullable vma;
};

static __always_inline struct page *
__mm_get_user_page_vma_remote(struct mm_struct *mm, unsigned long addr,
			      int gup_flags, struct __mm_remote_vma *out)
{
	struct vm_area_struct *_Unchecked __single vma_raw = NULL;
	struct page *page;
	__unsafe {
		page = get_user_page_vma_remote(mm, addr, gup_flags, &vma_raw);
	}

	out->vma = vma_raw;
	return page;
}

__unsafe static __always_inline struct vm_area_struct *__safec_nullable
__mm_remote_vma_get(const struct __mm_remote_vma *out)
{
	return __unsafe_forge_single(struct vm_area_struct *, out->vma);
}

__unsafe static __always_inline void
__mm_vmf_set_vma(struct vm_fault *vmf, struct vm_area_struct *vma)
{
	memcpy((void *)&vmf->vma, &vma, sizeof(vma));
}

__unsafe static __always_inline struct vm_area_struct *
__mm_vmf_vma(const struct vm_fault *vmf)
{
	return vmf->vma;
}

__unsafe static __always_inline pmd_t *__safec_nullable
__mm_vmf_pmd(const struct vm_fault *vmf)
{
	return vmf->pmd;
}

__unsafe static __always_inline pte_t *__safec_nullable
__mm_vmf_pte(const struct vm_fault *vmf)
{
	return vmf->pte;
}

__unsafe static __always_inline spinlock_t *
__mm_vmf_ptl(const struct vm_fault *vmf)
{
	return vmf->ptl;
}

__unsafe static __always_inline struct page *__safec_nullable
__mm_vmf_page(const struct vm_fault *vmf)
{
	return vmf->page;
}

__unsafe static __always_inline struct page *__safec_nullable
__mm_vmf_cow_page(const struct vm_fault *vmf)
{
	return vmf->cow_page;
}

__unsafe static __always_inline pgtable_t __safec_nullable
__mm_vmf_prealloc_pte(const struct vm_fault *vmf)
{
	return vmf->prealloc_pte;
}

__unsafe static __always_inline void
__mm_vmf_set_pte(struct vm_fault *vmf, pte_t *__safec_nullable pte)
{
	vmf->pte = pte;
}

__unsafe static __always_inline void
__mm_vmf_set_page(struct vm_fault *vmf, struct page *__safec_nullable page)
{
	vmf->page = page;
}

__unsafe static __always_inline void
__mm_vmf_set_cow_page(struct vm_fault *vmf, struct page *__safec_nullable page)
{
	vmf->cow_page = page;
}

__unsafe static __always_inline void
__mm_vmf_set_prealloc_pte(struct vm_fault *vmf,
			  pgtable_t __safec_nullable pte)
{
	vmf->prealloc_pte = pte;
}

__unsafe static __always_inline pte_t *__safec_nullable
__mm_vmf_pte_map_lock(struct vm_fault *vmf, struct mm_struct *_Unchecked mm,
		      pmd_t *_Unchecked pmd, unsigned long addr)
{
	vmf->pte = pte_offset_map_lock(mm, pmd, addr, &vmf->ptl);
	return vmf->pte;
}

__unsafe static __always_inline void
__mm_vmf_pte_unmap_unlock(struct vm_fault *vmf, pte_t *_Unchecked pte)
{
	pte_unmap_unlock(pte, vmf->ptl);
}

__unsafe static __always_inline spinlock_t *
__mm_vmf_pmd_lock(struct vm_fault *vmf, struct mm_struct *_Unchecked mm,
		  pmd_t *_Unchecked pmd)
{
	vmf->ptl = pmd_lock(mm, pmd);
	return vmf->ptl;
}

__unsafe static __always_inline void
__mm_vmf_prealloc_install(struct vm_fault *vmf)
{
	pmd_install(vmf->vma->vm_mm, vmf->pmd, &vmf->prealloc_pte);
}

__unsafe static __always_inline void
__mm_vmf_prealloc_deposit(struct vm_fault *vmf)
{
	struct mm_struct *mm = vmf->vma->vm_mm;

	pgtable_trans_huge_deposit(mm, vmf->pmd, vmf->prealloc_pte);
	mm_inc_nr_ptes(mm);
	vmf->prealloc_pte = NULL;
}

__unsafe static __always_inline bool
__mm_vma_vm_file_is_swapfile(const struct vm_area_struct *vma)
{
	return vma->vm_file && IS_SWAPFILE(vma->vm_file->f_mapping->host);
}

static __always_inline struct file *__safec_nullable
__mm_vma_vm_file(const struct vm_area_struct *vma)
{
	__unsafe { return vma->vm_file; }
}

__unsafe static __always_inline struct address_space *_Unchecked __safec_nullable
__mm_vma_vm_file_mapping(const struct vm_area_struct *vma)
{
	return vma->vm_file ? vma->vm_file->f_mapping : NULL;
}

__unsafe static __always_inline loff_t
__mm_mapping_i_size_read(const struct address_space *_Unchecked mapping)
{
	return i_size_read(mapping->host);
}

static __always_inline bool
__mm_shmem_mapping_unchecked(struct address_space *_Unchecked mapping)
{
	__unsafe { return shmem_mapping(mapping); }
}

__unsafe static __always_inline bool
__mm_mapping_mapped(const struct address_space *mapping)
{
	return mapping_mapped(mapping);
}

__unsafe static __always_inline gfp_t
__mm_vma_fault_gfp_mask(const struct vm_area_struct *vma)
{
	struct file *vm_file = vma->vm_file;

	if (vm_file)
		return mapping_gfp_mask(vm_file->f_mapping) |
		       __GFP_FS | __GFP_IO;
	return GFP_KERNEL;
}

__unsafe static __always_inline bool
__mm_vma_has_page_mkwrite(const struct vm_area_struct *vma)
{
	return vma->vm_ops && vma->vm_ops->page_mkwrite;
}

__unsafe static __always_inline vm_fault_t
__mm_vma_call_page_mkwrite(const struct vm_area_struct *vma, struct vm_fault *vmf)
{
	return vma->vm_ops->page_mkwrite(vmf);
}

__unsafe static __always_inline vm_fault_t
__mm_vma_call_pfn_mkwrite(const struct vm_area_struct *vma, struct vm_fault *vmf)
{
	return vma->vm_ops->pfn_mkwrite(vmf);
}

__unsafe static __always_inline bool
__mm_vma_has_map_pages(const struct vm_area_struct *vma)
{
	return vma->vm_ops && vma->vm_ops->map_pages;
}

__unsafe static __always_inline vm_fault_t
__mm_vma_call_map_pages(const struct vm_area_struct *vma, struct vm_fault *vmf,
			pgoff_t start_pgoff, pgoff_t end_pgoff)
{
	return vma->vm_ops->map_pages(vmf, start_pgoff, end_pgoff);
}

__unsafe static __always_inline bool
__mm_vma_has_fault(const struct vm_area_struct *vma)
{
	return vma->vm_ops && vma->vm_ops->fault;
}

__unsafe static __always_inline vm_fault_t
__mm_vma_call_fault(const struct vm_area_struct *vma, struct vm_fault *vmf)
{
	return vma->vm_ops->fault(vmf);
}

__unsafe static __always_inline bool
__mm_vma_has_huge_fault(const struct vm_area_struct *vma)
{
	return vma->vm_ops && vma->vm_ops->huge_fault;
}

__unsafe static __always_inline vm_fault_t
__mm_vma_call_huge_fault(const struct vm_area_struct *vma, struct vm_fault *vmf,
			 unsigned int order)
{
	return vma->vm_ops->huge_fault(vmf, order);
}

__unsafe static __always_inline pud_t *__safec_nullable
__mm_vmf_pud(const struct vm_fault *vmf)
{
	return vmf->pud;
}

__unsafe static __always_inline void
__mm_vmf_set_pud(struct vm_fault *vmf, pud_t *__safec_nullable pud)
{
	vmf->pud = pud;
}

__unsafe static __always_inline pte_t *__safec_nullable
__mm_vmf_pte_map_rw_nolock(struct vm_fault *vmf, struct mm_struct *_Unchecked mm,
			   pmd_t *_Unchecked pmd, unsigned long addr,
			   pmd_t *pmdvalp)
{
	vmf->pte = pte_offset_map_rw_nolock(mm, pmd, addr, pmdvalp, &vmf->ptl);
	return vmf->pte;
}

__unsafe static __always_inline void
__mm_vmf_pte_unmap_self(struct vm_fault *vmf)
{
	pte_unmap(vmf->pte);
}

__unsafe static __always_inline void
__mm_vmf_pte_unmap_clear(struct vm_fault *vmf)
{
	pte_unmap(vmf->pte);
	vmf->pte = NULL;
}

__unsafe static __always_inline void __mm_vmf_spin_lock(struct vm_fault *vmf)
{
	spin_lock(vmf->ptl);
}

__unsafe static __always_inline void __mm_vmf_pte_unmap_unlock_self(struct vm_fault *vmf)
{
	pte_unmap_unlock(vmf->pte, vmf->ptl);
}

__unsafe static __always_inline bool __mm_is_current_mm(const struct mm_struct *mm)
{
	return mm == current->mm;
}

__unsafe static __always_inline bool
__mm_zap_details_has_single_folio(const struct zap_details *__safec_nullable details)
{
	return details && details->single_folio;
}

__unsafe static __always_inline bool __mm_vma_is_fsdax(struct vm_area_struct *vma)
{
	return vma_is_fsdax(vma);
}

__unsafe static __always_inline void
__mm_pfnmap_args_init(struct follow_pfnmap_args *args,
		      struct vm_area_struct *vma, unsigned long addr)
{
	memset(args, 0, sizeof(*args));
	args->vma = vma;
	args->address = addr;
}

__unsafe static __always_inline bool
__mm_vma_has_access(const struct vm_area_struct *vma)
{
	return vma->vm_ops && vma->vm_ops->access;
}

__unsafe static __always_inline int
__mm_vma_call_access(struct vm_area_struct *vma, unsigned long addr,
		     void *buf, int len, int write)
{
	return vma->vm_ops->access(vma, addr, buf, len, write);
}

__unsafe static __always_inline void
__mm_set_current_running(void)
{
	__set_current_state(TASK_RUNNING);
}

__unsafe static __always_inline bool
__mm_current_in_memcg_oom(void)
{
	return task_in_memcg_oom(current);
}

__unsafe static __always_inline void
__mm_update_mmu_tlb(const struct vm_area_struct *vma, unsigned long addr,
		    pte_t *_Unchecked ptep)
{
	update_mmu_tlb((struct vm_area_struct *)vma, addr, ptep);
}

static __always_inline void
__mm_update_mmu_cache_range(struct vm_fault *vmf,
			    struct vm_area_struct *_Unchecked vma,
			    unsigned long addr, pte_t *_Unchecked ptep,
			    unsigned int nr)
{
	__unsafe { update_mmu_cache_range(vmf, vma, addr, ptep, nr); }
}

__unsafe static __always_inline void
__mm_update_mmu_tlb_range(const struct vm_area_struct *vma, unsigned long addr,
			  pte_t *_Unchecked ptep, unsigned int nr)
{
	update_mmu_tlb_range((struct vm_area_struct *)vma, addr, ptep, nr);
}

__unsafe static __always_inline void
__mm_add_mm_counter_vma_const(const struct vm_area_struct *vma, int member,
			      long val)
{
	add_mm_counter(((struct vm_area_struct *)vma)->vm_mm, member, val);
}

static __always_inline int
__mm_check_stable_address_space(struct mm_struct *_Unchecked mm)
{
	__unsafe { return check_stable_address_space(mm); }
}

static __always_inline int
__mm_ptep_set_access_flags(struct vm_area_struct *vma, unsigned long addr,
			   pte_t *_Unchecked pte, pte_t entry, int dirty)
{
	__unsafe { return ptep_set_access_flags(vma, addr, pte, entry, dirty); }
}

static __always_inline void
__mm_write_seqcount_begin_wp(struct mm_struct *mm)
{
	__unsafe { raw_write_seqcount_begin(&mm->write_protect_seq); }
}

__unsafe static __always_inline void
__mm_write_seqcount_end_wp(struct mm_struct *mm)
{
	raw_write_seqcount_end(&mm->write_protect_seq);
}

static __always_inline vm_fault_t
__mm_hugetlb_fault(struct vm_area_struct *vma, unsigned long addr,
		   unsigned int flags)
{
	__unsafe { return hugetlb_fault(vma->vm_mm, vma, addr, flags); }
}

static __always_inline void
__mm_split_huge_pmd(struct vm_area_struct *vma, pmd_t *_Unchecked pmd,
		    unsigned long addr, bool freeze)
{
	__unsafe { __split_huge_pmd(vma, pmd, addr, freeze); }
}

__unsafe static __always_inline bool
__mm_pgmap_has_migrate_to_ram(const struct dev_pagemap *__safec_nullable pgmap)
{
	return pgmap && pgmap->ops && pgmap->ops->migrate_to_ram;
}

__unsafe static __always_inline vm_fault_t
__mm_pgmap_migrate_to_ram(struct vm_fault *vmf,
			  struct dev_pagemap *__safec_nullable pgmap)
{
	return pgmap->ops->migrate_to_ram(vmf);
}

static __always_inline void
__mm_pte_unmap(pte_t *_Unchecked ptep)
{
	__unsafe { pte_unmap(ptep); }
}

__unsafe static __always_inline void
__mm_vmf_softleaf_wait(struct vm_fault *vmf, softleaf_t entry)
{
	softleaf_entry_wait_on_locked(entry, vmf->ptl);
}

static __always_inline int
__mm_folio_try_dup_anon_rmap_pte(struct folio *folio,
				 struct page *_Unchecked page,
				 struct vm_area_struct *_Unchecked dst_vma,
				 struct vm_area_struct *_Unchecked src_vma)
{
	__unsafe {
		return folio_try_dup_anon_rmap_pte(folio, page, dst_vma,
						   src_vma);
	}
}

__unsafe static __always_inline unsigned long
__mm_folio_pfn_unchecked(const struct folio *_Unchecked folio)
{
	return folio_pfn((struct folio *)folio);
}

static __always_inline bool
__mm_folio_eq_unchecked(const struct folio *a, const struct folio *_Unchecked b)
{
	__unsafe { return a == b; }
}

__unsafe static __always_inline int
__mm_vmf_set_access_flags_and_update(struct vm_fault *vmf, unsigned long addr,
				     pte_t entry, int dirty)
{
	int changed = ptep_set_access_flags(vmf->vma, addr, vmf->pte, entry,
					    dirty);

	if (changed)
		update_mmu_cache_range(vmf, vmf->vma, addr, vmf->pte, 1);
	return changed;
}

static __always_inline void
__mm_update_mmu_cache(struct vm_area_struct *vma, unsigned long addr,
		      pte_t *_Unchecked ptep)
{
	__unsafe { update_mmu_cache(vma, addr, ptep); }
}

__unsafe static __always_inline bool
__mm_userfaultfd_armed(const struct vm_area_struct *vma)
{
	return userfaultfd_armed((struct vm_area_struct *)vma);
}

__unsafe static __always_inline void
__mm_vmf_remove_old_rmap_pte(struct vm_fault *vmf)
{
	if (vmf->page)
		folio_remove_rmap_pte(page_folio(vmf->page), vmf->page,
				      vmf->vma);
}

__unsafe static __always_inline void __iomem *_Static __safec_nullable
__mm_ioremap_prot(resource_size_t phys_addr, unsigned long size, pgprot_t prot)
{
	return __unsafe_forge_single(void __iomem *,
				     ioremap_prot(phys_addr, size, prot));
}

static bool wp_can_reuse_anon_folio(struct folio *folio,
				    struct vm_area_struct *vma);

__unsafe static __always_inline bool
__mm_wp_can_reuse_anon_folio(struct folio *_Unchecked folio,
			     const struct vm_area_struct *vma)
{
	return wp_can_reuse_anon_folio(folio, (struct vm_area_struct *)vma);
}

static __always_inline void
__mm_ksm_might_unmap_zero_page(struct mm_struct *_Unchecked mm, pte_t pte)
{
	__unsafe { ksm_might_unmap_zero_page(mm, pte); }
}

__unsafe static __always_inline struct swap_info_struct *_Static __safec_nullable
__mm_get_swap_device(softleaf_t entry)
{
#ifdef CONFIG_SWAP
	return __unsafe_forge_single(struct swap_info_struct *,
				     get_swap_device(entry));
#else
	(void)entry;
	return NULL;
#endif
}

__unsafe static __always_inline void
__mm_put_swap_device(struct swap_info_struct *si)
{
#ifdef CONFIG_SWAP
	put_swap_device(si);
#else
	(void)si;
#endif
}

__unsafe static __always_inline struct folio *_Static __safec_nullable
__mm_swap_cache_get_folio(softleaf_t entry)
{
#ifdef CONFIG_SWAP
	return __unsafe_forge_single(struct folio *,
				     swap_cache_get_folio(entry));
#else
	(void)entry;
	return NULL;
#endif
}

static __always_inline void
__mm_folio_mark_uptodate_unchecked(struct folio *_Unchecked folio)
{
	__unsafe { __folio_mark_uptodate(folio); }
}

static __always_inline pte_t
__mm_folio_mk_pte_unchecked(struct folio *_Unchecked folio, pgprot_t prot)
{
	__unsafe { return folio_mk_pte(folio, prot); }
}

static __always_inline void
__mm_folio_add_new_anon_rmap_unchecked(struct folio *_Unchecked folio,
				       struct vm_area_struct *vma,
				       unsigned long addr)
{
	__unsafe { folio_add_new_anon_rmap(folio, vma, addr, RMAP_EXCLUSIVE); }
}

static __always_inline void
__mm_folio_add_lru_vma_unchecked(struct folio *_Unchecked folio,
				 struct vm_area_struct *vma)
{
	__unsafe { folio_add_lru_vma(folio, vma); }
}

__unsafe static __always_inline int
__mm_vmf_alloc_pmd_check_pud(struct vm_fault *vmf, unsigned long address)
{
	vmf->pmd = pmd_alloc(vmf->vma->vm_mm, vmf->pud, address);
	if (!vmf->pmd)
		return -ENOMEM;
	if (pud_trans_unstable(vmf->pud))
		return -EAGAIN;
	return 0;
}

static __always_inline void
__mm_set_pte_at_unchecked(struct mm_struct *_Unchecked mm, unsigned long addr,
			  pte_t *_Unchecked ptep, pte_t entry)
{
	__unsafe { set_pte_at(mm, addr, ptep, entry); }
}

static __always_inline void
__mm_set_ptes_unchecked(struct mm_struct *_Unchecked mm, unsigned long addr,
			pte_t *_Unchecked ptep, pte_t entry, int nr)
{
	__unsafe { set_ptes(mm, addr, ptep, entry, nr); }
}

static __always_inline int
__mm_folio_try_dup_anon_rmap_ptes(struct folio *folio,
				  struct page *_Unchecked page, int nr,
				  struct vm_area_struct *_Unchecked dst_vma,
				  struct vm_area_struct *_Unchecked src_vma)
{
	__unsafe {
		return folio_try_dup_anon_rmap_ptes(folio, page, nr,
						    dst_vma, src_vma);
	}
}

static __always_inline int
__mm_copy_huge_pmd(struct mm_struct *_Unchecked dst_mm,
		   struct mm_struct *_Unchecked src_mm,
		   pmd_t *dst_pmd, pmd_t *src_pmd, unsigned long addr,
		   struct vm_area_struct *dst_vma,
		   struct vm_area_struct *src_vma)
{
	__unsafe {
		return copy_huge_pmd(dst_mm, src_mm, dst_pmd, src_pmd, addr,
				     dst_vma, src_vma);
	}
}

static __always_inline void
__mm_migration_entry_wait(struct mm_struct *_Unchecked mm, pmd_t *pmd,
			  unsigned long addr)
{
	__unsafe { migration_entry_wait(mm, pmd, addr); }
}

__unsafe static __always_inline void
__mm_print_bad_page_map_alert(unsigned long addr,
			      const struct vm_area_struct *vma,
			      struct address_space *_Unchecked __safec_nullable mapping)
{
	pr_alert("addr:%px vm_flags:%08lx anon_vma:%px mapping:%px",
		 (void *)addr, vma->vm_flags, vma->anon_vma, mapping);
}

static __always_inline void
__mm_spin_lock_nested_if_diff(spinlock_t *_Unchecked ptl, spinlock_t *pml)
{
	__unsafe {
		if (ptl != pml)
			spin_lock_nested(ptl, SINGLE_DEPTH_NESTING);
	}
}

static __always_inline void
__mm_spin_unlock_if_diff(spinlock_t *_Unchecked ptl, spinlock_t *pml)
{
	__unsafe {
		if (ptl != pml)
			spin_unlock(ptl);
	}
}

static __always_inline void
__mm_spin_lock_nested_unchecked(spinlock_t *_Unchecked lock)
{
	__unsafe { spin_lock_nested(lock, SINGLE_DEPTH_NESTING); }
}

__unsafe static __always_inline void
__mm_pfnmap_args_setup(struct follow_pfnmap_args *args,
		       spinlock_t *lock,
		       pte_t *__safec_nullable ptep,
		       pgprot_t pgprot, unsigned long pfn_base,
		       unsigned long addr_mask, bool writable,
		       bool special)
{
	args->lock = lock;
	args->ptep = ptep;
	args->pfn = pfn_base + ((args->address & ~addr_mask) >> PAGE_SHIFT);
	args->addr_mask = addr_mask;
	args->pgprot = pgprot;
	args->writable = writable;
	args->special = special;
}

__unsafe static __always_inline struct vm_area_struct *
__mm_pfnmap_args_vma(const struct follow_pfnmap_args *args)
{
	return args->vma;
}

__unsafe static __always_inline void
__mm_pfnmap_args_end(struct follow_pfnmap_args *args)
{
	if (args->lock)
		spin_unlock(args->lock);
	if (args->ptep)
		pte_unmap(args->ptep);
}

__unsafe static __always_inline int
__mm_insert_action_kernel_pages(struct vm_area_struct *vma,
				const struct mmap_action *a,
				unsigned long *nr_pages);

__unsafe static __always_inline int
__mm_insert_discontig_page_arr(struct vm_area_struct *vma,
			       struct discontig_kernel_page_state *s,
			       unsigned long *nr_pages);

__unsafe static __always_inline struct page *
__mm_page_arr_get(struct page *_Unchecked *pages, unsigned long nr,
		  unsigned long idx)
{
	struct page *_Unchecked *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(struct page *_Unchecked *,
					      pages,
					      nr * sizeof(struct page *));
	return __unsafe_forge_single(struct page *, arr[idx]);
}

__unsafe static __always_inline struct page *__bidi_indexable
__mm_discontig_state_pages(struct discontig_kernel_page_state *s,
			   unsigned long nr)
{
	return __unsafe_forge_bidi_indexable(struct page *, s->__page,
					     nr * sizeof(struct page));
}

__unsafe static __always_inline const struct discontig_kernel_page_ops *
__mm_action_discontig_ops(const struct mmap_action *a)
{
	return a->map_kernel_discontig.ops;
}

__unsafe static __always_inline void *__single
__mm_action_discontig_init_priv(const struct mmap_action *a)
{
	return a->map_kernel_discontig.init_private;
}

#ifdef __SAFE_C__
__unsafe static __always_inline pgd_t *__bidi_indexable
__mm_forge_pgd_bidi(pgd_t *pgd, unsigned long addr)
{
	return __unsafe_forge_bidi_indexable(pgd_t *, pgd,
					     (PTRS_PER_PGD - pgd_index(addr)) * sizeof(pgd_t));
}

__unsafe static __always_inline p4d_t *__bidi_indexable
__mm_forge_p4d_bidi(p4d_t *p4d, unsigned long addr)
{
	return __unsafe_forge_bidi_indexable(p4d_t *, p4d,
					     (PTRS_PER_P4D - p4d_index(addr)) * sizeof(p4d_t));
}

__unsafe static __always_inline pud_t *__bidi_indexable
__mm_forge_pud_bidi(pud_t *pud, unsigned long addr)
{
	return __unsafe_forge_bidi_indexable(pud_t *, pud,
					     (PTRS_PER_PUD - pud_index(addr)) * sizeof(pud_t));
}

__unsafe static __always_inline pmd_t *__bidi_indexable
__mm_forge_pmd_bidi(pmd_t *pmd, unsigned long addr)
{
	return __unsafe_forge_bidi_indexable(pmd_t *, pmd,
					     (PTRS_PER_PMD - pmd_index(addr)) * sizeof(pmd_t));
}

__unsafe static __always_inline pte_t *__bidi_indexable
__mm_forge_pte_bidi(pte_t *pte, unsigned long addr)
{
	return __unsafe_forge_bidi_indexable(pte_t *, pte,
					     (PTRS_PER_PTE - pte_index(addr)) * sizeof(pte_t));
}

__unsafe static __always_inline pte_t *__mm_pte_add(pte_t *pte, long delta)
{
	return __unsafe_forge_single(pte_t *,
				     (unsigned long)pte + delta * (long)sizeof(pte_t));
}

static inline pte_t *__mm_pte_sub(pte_t *pte, unsigned long delta)
{
	return __mm_pte_add(pte, -(long)delta);
}

__unsafe static __always_inline u32 __mm_read_u32(const void *p)
{
	return *(const u32 *)p;
}

__unsafe static __always_inline u64 __mm_read_u64(const void *p)
{
	return *(const u64 *)p;
}

#if defined(__SIZEOF_INT128__)
__unsafe static __always_inline u128 __mm_read_u128(const void *p)
{
	return *(const u128 *)p;
}
#endif

static inline swp_entry_t __mm_folio_swap(const struct folio *folio)
{
	swp_entry_t ret;

	__unsafe { ret = folio->swap; }
	return ret;
}

__unsafe static __always_inline struct folio *__mm_err_folio(long err)
{
	return __unsafe_forge_single(struct folio *,
				     (unsigned long)ERR_PTR(err));
}

__unsafe static __always_inline struct address_space *__safec_nullable
__mm_raw_mapping(void *__safec_nullable p)
{
	if (!p)
		return 0;
	return __unsafe_forge_single(struct address_space *,
				     (unsigned long)p);
}

static inline unsigned long __mm_action_map_kernel_start(const struct mmap_action *a)
{
	unsigned long ret;

	__unsafe { ret = a->map_kernel.start; }
	return ret;
}

static inline unsigned long __mm_action_map_kernel_nr_pages(const struct mmap_action *a)
{
	unsigned long ret;

	__unsafe { ret = a->map_kernel.nr_pages; }
	return ret;
}

__unsafe static __always_inline struct vm_area_struct *
__mm_mas_find_vma(struct ma_state *mas, unsigned long max)
{
	return (struct vm_area_struct *)mas_find(mas, max);
}

__unsafe static __always_inline void __iomem *__bidi_indexable
__mm_forge_iomem_page(void __iomem *p)
{
	return __unsafe_forge_bidi_indexable(void __iomem *, p, PAGE_SIZE);
}

__unsafe static __always_inline struct page *__mm_folio_page_0(struct folio *folio)
{
	return folio_page(folio, 0);
}

__unsafe static __always_inline void __user *_Static __mm_forge_user_page(unsigned long addr)
{
	return __unsafe_forge_bidi_indexable(void __user *,
					     (void __user *)addr,
					     PAGE_SIZE);
}

__unsafe static __always_inline char *__bidi_indexable
__mm_forge_buf_bidi(void *buf, int len)
{
	return __unsafe_forge_bidi_indexable(char *, buf, len);
}

__unsafe static __always_inline char *__bidi_indexable
__mm_forge_kmap_page(void *p)
{
	return __unsafe_forge_bidi_indexable(char *, p, PAGE_SIZE);
}

static inline int __mm_copy_str_chunk(char *__bidi_indexable dst,
				      const char *__bidi_indexable src,
				      int count)
{
	int k;

	for (k = 0; k < count; k++) {
		char c = src[k];

		dst[k] = c;
		if (!c)
			return k;
	}
	dst[count - 1] = '\0';
	return -E2BIG;
}
#else
#define __mm_forge_pgd_bidi(p, addr)		(p)
#define __mm_forge_p4d_bidi(p, addr)		(p)
#define __mm_forge_pud_bidi(p, addr)		(p)
#define __mm_forge_pmd_bidi(p, addr)		(p)
#define __mm_forge_pte_bidi(p, addr)		(p)
#define __mm_pte_add(pte, delta)		((pte) + (delta))
#define __mm_pte_sub(pte, delta)		((pte) - (delta))
#define __mm_read_u32(p)			(*(const u32 *)(p))
#define __mm_read_u64(p)			(*(const u64 *)(p))
#define __mm_read_u128(p)			(*(const u128 *)(p))
#define __mm_folio_swap(f)			((f)->swap)
#define __mm_err_folio(err)			((struct folio *)ERR_PTR(err))
#define __mm_err_pfnmap_ctx(err)		((struct pfnmap_track_ctx *)ERR_PTR(err))
#define __mm_raw_mapping(p)			((struct address_space *)(p))
#define __mm_action_map_kernel_start(a)		((a)->map_kernel.start)
#define __mm_action_map_kernel_nr_pages(a)	((a)->map_kernel.nr_pages)
#define __mm_mas_find_vma(mas, max)		mas_find((mas), (max))
#define __mm_folio_page_0(f)			folio_page((f), 0)
#define __mm_forge_user_page(a)			((void __user *)(a))
#define __mm_forge_iomem_page(p)		(p)
#define __mm_forge_buf_bidi(b, l)		((char *)(b))
#define __mm_forge_kmap_page(p)			((char *)(p))
#endif

#if defined(LAST_CPUPID_NOT_IN_PAGE_FLAGS) && !defined(CONFIG_COMPILE_TEST)
#warning Unfortunate NUMA and NUMA Balancing config, growing page-frame for last_cpupid.
#endif

static vm_fault_t do_fault(struct vm_fault *vmf);
static vm_fault_t do_anonymous_page(struct vm_fault *vmf);
static bool vmf_pte_changed(struct vm_fault *vmf);

/*
 * Return true if the original pte was a uffd-wp pte marker (so the pte was
 * wr-protected).
 */
static __always_inline bool vmf_orig_pte_uffd_wp(struct vm_fault *vmf)
{
	if (!userfaultfd_wp(__mm_vmf_vma(vmf)))
		return false;
	if (!(vmf->flags & FAULT_FLAG_ORIG_PTE_VALID))
		return false;

	return pte_is_uffd_wp_marker(vmf->orig_pte);
}

/*
 * Randomize the address space (stacks, mmaps, brk, etc.).
 *
 * ( When CONFIG_COMPAT_BRK=y we exclude brk from randomization,
 *   as ancient (libc5 based) binaries can segfault. )
 */
int randomize_va_space __read_mostly =
#ifdef CONFIG_COMPAT_BRK
					1;
#else
					2;
#endif

static const struct ctl_table mmu_sysctl_table[] = {
	{
		.procname	= "randomize_va_space",
		.data		= &randomize_va_space,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec,
	},
};

static int __init init_mm_sysctl(void)
{
	register_sysctl_init("kernel", mmu_sysctl_table);
	return 0;
}

subsys_initcall(init_mm_sysctl);

#ifndef arch_wants_old_prefaulted_pte
static inline bool arch_wants_old_prefaulted_pte(void)
{
	/*
	 * Transitioning a PTE from 'old' to 'young' can be expensive on
	 * some architectures, even if it's performed in hardware. By
	 * default, "false" means prefaulted entries will be 'young'.
	 */
	return false;
}
#endif

static int __init disable_randmaps(char *s)
{
	randomize_va_space = 0;
	return 1;
}
__setup("norandmaps", disable_randmaps);

unsigned long highest_memmap_pfn __read_mostly;

void mm_trace_rss_stat(struct mm_struct *mm, int member)
{
	trace_rss_stat(mm, member);
}

/*
 * Note: this doesn't free the actual pages themselves. That
 * has been handled earlier when unmapping all the memory regions.
 */
static void free_pte_range(struct mmu_gather *tlb, pmd_t *pmd,
			   unsigned long addr)
{
	pgtable_t token = __mm_pmd_pgtable(pmd);
	pmd_clear(pmd);
	pte_free_tlb(tlb, token, addr);
	mm_dec_nr_ptes(__mm_tlb_mm(tlb));
}

static inline void free_pmd_range(struct mmu_gather *tlb, pud_t *pud,
				unsigned long addr, unsigned long end,
				unsigned long floor, unsigned long ceiling)
{
	pmd_t *pmd;
	unsigned long next;
	unsigned long start;

	start = addr;
	pmd = __mm_forge_pmd_bidi(pmd_offset(pud, addr), addr);
	do {
		next = pmd_addr_end(addr, end);
		if (pmd_none_or_clear_bad(pmd))
			continue;
		free_pte_range(tlb, pmd, addr);
	} while (pmd++, addr = next, addr != end);

	start &= PUD_MASK;
	if (start < floor)
		return;
	if (ceiling) {
		ceiling &= PUD_MASK;
		if (!ceiling)
			return;
	}
	if (end - 1 > ceiling - 1)
		return;

	pmd = pmd_offset(pud, start);
	pud_clear(pud);
	pmd_free_tlb(tlb, pmd, start);
	mm_dec_nr_pmds(__mm_tlb_mm(tlb));
}

static inline void free_pud_range(struct mmu_gather *tlb, p4d_t *p4d,
				unsigned long addr, unsigned long end,
				unsigned long floor, unsigned long ceiling)
{
	pud_t *pud;
	unsigned long next;
	unsigned long start;

	start = addr;
	pud = __mm_forge_pud_bidi(pud_offset(p4d, addr), addr);
	do {
		next = pud_addr_end(addr, end);
		if (pud_none_or_clear_bad(pud))
			continue;
		free_pmd_range(tlb, pud, addr, next, floor, ceiling);
	} while (pud++, addr = next, addr != end);

	start &= P4D_MASK;
	if (start < floor)
		return;
	if (ceiling) {
		ceiling &= P4D_MASK;
		if (!ceiling)
			return;
	}
	if (end - 1 > ceiling - 1)
		return;

	pud = pud_offset(p4d, start);
	p4d_clear(p4d);
	pud_free_tlb(tlb, pud, start);
	mm_dec_nr_puds(__mm_tlb_mm(tlb));
}

static inline void free_p4d_range(struct mmu_gather *tlb, pgd_t *pgd,
				unsigned long addr, unsigned long end,
				unsigned long floor, unsigned long ceiling)
{
	p4d_t *p4d;
	unsigned long next;
	unsigned long start;

	start = addr;
	p4d = __mm_forge_p4d_bidi(p4d_offset(pgd, addr), addr);
	do {
		next = p4d_addr_end(addr, end);
		if (p4d_none_or_clear_bad(p4d))
			continue;
		free_pud_range(tlb, p4d, addr, next, floor, ceiling);
	} while (p4d++, addr = next, addr != end);

	start &= PGDIR_MASK;
	if (start < floor)
		return;
	if (ceiling) {
		ceiling &= PGDIR_MASK;
		if (!ceiling)
			return;
	}
	if (end - 1 > ceiling - 1)
		return;

	p4d = p4d_offset(pgd, start);
	pgd_clear(pgd);
	p4d_free_tlb(tlb, p4d, start);
}

/**
 * free_pgd_range - Unmap and free page tables in the range
 * @tlb: the mmu_gather containing pending TLB flush info
 * @addr: virtual address start
 * @end: virtual address end
 * @floor: lowest address boundary
 * @ceiling: highest address boundary
 *
 * This function tears down all user-level page tables in the
 * specified virtual address range [@addr..@end). It is part of
 * the memory unmap flow.
 */
void free_pgd_range(struct mmu_gather *tlb,
			unsigned long addr, unsigned long end,
			unsigned long floor, unsigned long ceiling)
{
	pgd_t *pgd;
	unsigned long next;

	/*
	 * The next few lines have given us lots of grief...
	 *
	 * Why are we testing PMD* at this top level?  Because often
	 * there will be no work to do at all, and we'd prefer not to
	 * go all the way down to the bottom just to discover that.
	 *
	 * Why all these "- 1"s?  Because 0 represents both the bottom
	 * of the address space and the top of it (using -1 for the
	 * top wouldn't help much: the masks would do the wrong thing).
	 * The rule is that addr 0 and floor 0 refer to the bottom of
	 * the address space, but end 0 and ceiling 0 refer to the top
	 * Comparisons need to use "end - 1" and "ceiling - 1" (though
	 * that end 0 case should be mythical).
	 *
	 * Wherever addr is brought up or ceiling brought down, we must
	 * be careful to reject "the opposite 0" before it confuses the
	 * subsequent tests.  But what about where end is brought down
	 * by PMD_SIZE below? no, end can't go down to 0 there.
	 *
	 * Whereas we round start (addr) and ceiling down, by different
	 * masks at different levels, in order to test whether a table
	 * now has no other vmas using it, so can be freed, we don't
	 * bother to round floor or end up - the tests don't need that.
	 */

	addr &= PMD_MASK;
	if (addr < floor) {
		addr += PMD_SIZE;
		if (!addr)
			return;
	}
	if (ceiling) {
		ceiling &= PMD_MASK;
		if (!ceiling)
			return;
	}
	if (end - 1 > ceiling - 1)
		end -= PMD_SIZE;
	if (addr > end - 1)
		return;
	/*
	 * We add page table cache pages with PAGE_SIZE,
	 * (see pte_free_tlb()), flush the tlb if we need
	 */
	tlb_change_page_size(tlb, PAGE_SIZE);
	pgd = __mm_forge_pgd_bidi(pgd_offset(__mm_tlb_mm(tlb), addr), addr);
	do {
		next = pgd_addr_end(addr, end);
		if (pgd_none_or_clear_bad(pgd))
			continue;
		free_p4d_range(tlb, pgd, addr, next, floor, ceiling);
	} while (pgd++, addr = next, addr != end);
}

/**
 * free_pgtables() - Free a range of page tables
 * @tlb: The mmu gather
 * @unmap: The unmap_desc
 *
 * Note: pg_start and pg_end are provided to indicate the absolute range of the
 * page tables that should be removed.  This can differ from the vma mappings on
 * some archs that may have mappings that need to be removed outside the vmas.
 * Note that the prev->vm_end and next->vm_start are often used.
 *
 * The vma_end differs from the pg_end when a dup_mmap() failed and the tree has
 * unrelated data to the mm_struct being torn down.
 */
__unsafe static __always_inline struct vm_area_struct *__safec_nullable
__mm_free_pgtables_unlink_group(struct vm_area_struct *vma,
				const struct unmap_desc *_Unchecked unmap,
				unsigned long *vma_end_out)
{
	struct ma_state *mas = unmap->mas;
	struct unlink_vma_file_batch vb;
	struct vm_area_struct *__single next;

	next = mas_find(mas, unmap->tree_end - 1);
	if (unmap->mm_wr_locked)
		vma_start_write(vma);
	unlink_anon_vmas(vma);

	unlink_file_vma_batch_init(&vb);
	unlink_file_vma_batch_add(&vb, vma);

	while (next && next->vm_start <= vma->vm_end + PMD_SIZE) {
		vma = next;
		next = mas_find(mas, unmap->tree_end - 1);
		if (unmap->mm_wr_locked)
			vma_start_write(vma);
		unlink_anon_vmas(vma);
		unlink_file_vma_batch_add(&vb, vma);
	}
	unlink_file_vma_batch_final(&vb);
	*vma_end_out = vma->vm_end;
	return next;
}

void free_pgtables(struct mmu_gather *tlb, struct unmap_desc *unmap)
{
	struct vm_area_struct *vma = __mm_unmap_first(unmap);

	/*
	 * Note: USER_PGTABLES_CEILING may be passed as the value of pg_end and
	 * may be 0.  Underflow is expected in this case.  Otherwise the
	 * pagetable end is exclusive.  vma_end is exclusive.  The last vma
	 * address should never be larger than the pagetable end.
	 */
	WARN_ON_ONCE(unmap->vma_end - 1 > unmap->pg_end - 1);

	tlb_free_vmas(tlb);

	do {
		unsigned long addr = vma->vm_start;
		unsigned long vma_end;
		struct vm_area_struct *__single next;

		next = __mm_free_pgtables_unlink_group(vma, unmap, &vma_end);
		free_pgd_range(tlb, addr, vma_end, unmap->pg_start,
			       next ? next->vm_start : unmap->pg_end);
		vma = next;
	} while (vma);
}

void pmd_install(struct mm_struct *mm, pmd_t *pmd,
		 pgtable_t _Unchecked __safec_nullable *pte)
{
	spinlock_t *_Unchecked __single ptl = __mm_pmd_lock_unchecked(mm, pmd);
	pgtable_t __mm_single __safec_nullable pt;

	pt = __mm_read_unchecked_pgtable(pte);

	if (pt) {
		if (likely(pmd_none(*pmd))) {	/* Has another populated it ? */
			mm_inc_nr_ptes(mm);
			/*
			 * Ensure all pte setup (eg. pte page lock and page clearing) are
			 * visible before the pte is made visible to other CPUs by being
			 * put into page tables.
			 *
			 * The other side of the story is the pointer chasing in the page
			 * table walking code (when walking the page table without locking;
			 * ie. most of the time). Fortunately, these data accesses consist
			 * of a chain of data-dependent loads, meaning most CPUs (alpha
			 * being the notable exception) will already guarantee loads are
			 * seen in-order. See the alpha page table accessors for the
			 * smp_rmb() barriers in page table walking code.
			 */
			smp_wmb(); /* Could be smp_wmb__xxx(before|after)_spin_lock */
			pmd_populate(mm, pmd, pt);
			*pte = 0;
		}
	}
	__mm_spin_unlock_unchecked(ptl);
}

__unsafe static __always_inline void
__mm_pmd_install_and_free(struct mm_struct *mm, pmd_t *pmd,
			  pgtable_t _Unchecked new)
{
	pgtable_t _Unchecked __safec_nullable __single tmp =
		__unsafe_forge_single(pgtable_t _Unchecked __safec_nullable,
				      new);

	pmd_install(mm, pmd, &tmp);
	if (tmp)
		pte_free(mm, __unsafe_forge_single(pgtable_t, tmp));
}

int __pte_alloc(struct mm_struct *mm, pmd_t *pmd)
{
	pgtable_t __mm_single __safec_nullable new = pte_alloc_one(mm);
	if (!new)
		return -ENOMEM;

	__mm_pmd_install_and_free(mm, pmd, new);
	return 0;
}

int __pte_alloc_kernel(pmd_t *pmd)
{
	pte_t *new = pte_alloc_one_kernel(&init_mm);
	if (!new)
		return -ENOMEM;

	spin_lock(&init_mm.page_table_lock);
	if (likely(pmd_none(*pmd))) {	/* Has another populated it ? */
		smp_wmb(); /* See comment in pmd_install() */
		pmd_populate_kernel(&init_mm, pmd, new);
		new = NULL;
	}
	spin_unlock(&init_mm.page_table_lock);
	if (new)
		pte_free_kernel(&init_mm, new);
	return 0;
}

static inline void init_rss_vec(int *__safec_counted_by(NR_MM_COUNTERS) rss)
{
	memset(rss, 0, sizeof(int) * NR_MM_COUNTERS);
}

static inline void add_mm_rss_vec(struct mm_struct *mm,
				  int *__safec_counted_by(NR_MM_COUNTERS) rss)
{
	int i;

	for (i = 0; i < NR_MM_COUNTERS; i++)
		if (rss[i])
			add_mm_counter(mm, i, rss[i]);
}

/* Allow a burst of 60 bad page map reports per minute. */
__unsafe static DEFINE_RATELIMIT_STATE(bad_page_map_ratelimit, 60 * HZ, 60);

void ptval_bytes_to_hex_str(char *buf, size_t buf_size, const void *entry, size_t entry_size)
{
	if (WARN_ON_ONCE(buf_size < entry_size * 2 + 1)) {
		snprintf(buf, buf_size, "overflow");
		return;
	}

	switch (entry_size) {
	case sizeof(u32):
		snprintf(buf, buf_size, "%08x", __mm_read_u32(entry));
		break;
	case sizeof(u64):
		snprintf(buf, buf_size, "%016llx", __mm_read_u64(entry));
		break;
#if defined(__SIZEOF_INT128__)
	case sizeof(u128):
		snprintf(buf, buf_size, "%016llx%016llx",
			 (unsigned long long)(__mm_read_u128(entry) >> 64),
			 (unsigned long long)__mm_read_u128(entry));
		break;
#endif
	default:
		snprintf(buf, buf_size, "unsupported");
		break;
	}
}

static void __print_bad_page_map_pgtable(struct mm_struct *mm, unsigned long addr)
{
	char pgd_str[PTVAL_STR_MAX];
	char p4d_str[PTVAL_STR_MAX];
	char pud_str[PTVAL_STR_MAX];
	char pmd_str[PTVAL_STR_MAX];
	p4d_t p4d, *p4dp;
	pud_t pud, *pudp;
	pmd_t pmd, *pmdp;
	pgd_t *pgdp;

	/*
	 * Although this looks like a fully lockless pgtable walk, it is not:
	 * see locking requirements for print_bad_page_map().
	 */
	pgdp = pgd_offset(mm, addr);
	ptval_to_str(pgd_str, pgd_val(*pgdp));

	if (!pgd_present(*pgdp) || pgd_leaf(*pgdp)) {
		pr_alert("pgd:%s\n", pgd_str);
		return;
	}

	p4dp = p4d_offset(pgdp, addr);
	p4d = p4dp_get(p4dp);
	ptval_to_str(p4d_str, p4d_val(p4d));

	if (!p4d_present(p4d) || p4d_leaf(p4d)) {
		pr_alert("pgd:%s p4d:%s\n", pgd_str, p4d_str);
		return;
	}

	pudp = pud_offset(p4dp, addr);
	pud = pudp_get(pudp);
	ptval_to_str(pud_str, pud_val(pud));

	if (!pud_present(pud) || pud_leaf(pud)) {
		pr_alert("pgd:%s p4d:%s pud:%s\n", pgd_str, p4d_str, pud_str);
		return;
	}

	pmdp = pmd_offset(pudp, addr);
	pmd = pmdp_get(pmdp);
	ptval_to_str(pmd_str, pmd_val(pmd));

	/*
	 * Dumping the PTE would be nice, but it's tricky with CONFIG_HIGHPTE,
	 * because the table should already be mapped by the caller and
	 * doing another map would be bad. print_bad_page_map() should
	 * already take care of printing the PTE.
	 */
	pr_alert("pgd:%s p4d:%s pud:%s pmd:%s\n", pgd_str, p4d_str, pud_str, pmd_str);
}

/*
 * This function is called to print an error when a bad page table entry (e.g.,
 * corrupted page table entry) is found. For example, we might have a
 * PFN-mapped pte in a region that doesn't allow it.
 *
 * The calling function must still handle the error.
 *
 * This function must be called during a proper page table walk, as it will
 * re-walk the page table to dump information: the caller MUST prevent page
 * table teardown (by holding mmap, vma or rmap lock) and MUST hold the leaf
 * page table lock.
 */
__unsafe static __always_inline struct address_space *_Unchecked __safec_nullable
__mm_vma_file_mapping(const struct vm_area_struct *vma)
{
	return vma->vm_file ? vma->vm_file->f_mapping : NULL;
}

__unsafe static __always_inline void
__mm_print_bad_page_map_header(const void *entry, size_t entry_size,
			       enum pgtable_level level)
{
	char entry_str[PTVAL_STR_MAX];
	const char *__null_terminated comm =
		__unsafe_forge_null_terminated(const char *, current->comm);

	ptval_bytes_to_hex_str(entry_str, sizeof(entry_str), entry, entry_size);
	pr_alert("BUG: Bad page map in process %s  %s:%s", comm,
		 pgtable_level_to_str(level), entry_str);
}

__unsafe static __always_inline void
__mm_print_bad_page_map_file_ops(const struct vm_area_struct *vma,
				 struct address_space *_Unchecked __safec_nullable mapping)
{
	pr_alert("file:%pD fault:%ps mmap:%ps mmap_prepare: %ps read_folio:%ps\n",
		 vma->vm_file,
		 vma->vm_ops ? vma->vm_ops->fault : NULL,
		 vma->vm_file ? vma->vm_file->f_op->mmap : NULL,
		 vma->vm_file ? vma->vm_file->f_op->mmap_prepare : NULL,
		 mapping ? mapping->a_ops->read_folio : NULL);
}

static void print_bad_page_map(struct vm_area_struct *vma,
		unsigned long addr, const void *entry, size_t entry_size,
		struct page *page, enum pgtable_level level)
{
	struct address_space *_Unchecked __safec_nullable mapping;
	pgoff_t index, anon_index;

	if (!__ratelimit(&bad_page_map_ratelimit))
		return;

	mapping = __mm_vma_file_mapping(vma);
	index = linear_page_index(vma, addr);
	anon_index = __linear_anon_page_index(vma, addr);

	__mm_print_bad_page_map_header(entry, entry_size, level);
	__print_bad_page_map_pgtable(__safec_vma_mm(vma), addr);
	if (page)
		dump_page(page, "bad page map");
	__mm_print_bad_page_map_alert(addr, vma, mapping);
	if (!vma_is_cow_mapping(vma) || index == anon_index) {
		pr_cont(" index:%lx\n", index);
	} else {
		pr_cont(" index:%lx (file) %lx (anon)\n", index, anon_index);
	}

	__mm_print_bad_page_map_file_ops(vma, mapping);
	dump_stack();
	add_taint(TAINT_BAD_PAGE, LOCKDEP_NOW_UNRELIABLE);
}

static inline bool pgtable_level_has_pxx_special(enum pgtable_level level)
{
	switch (level) {
	case PGTABLE_LEVEL_PTE:
		return IS_ENABLED(CONFIG_ARCH_HAS_PTE_SPECIAL);
	case PGTABLE_LEVEL_PMD:
		return IS_ENABLED(CONFIG_ARCH_SUPPORTS_PMD_PFNMAP);
	case PGTABLE_LEVEL_PUD:
		return IS_ENABLED(CONFIG_ARCH_SUPPORTS_PUD_PFNMAP);
	default:
		return false;
	}
}

static void print_bad_pte(struct vm_area_struct *vma, unsigned long addr,
			  pte_t pte, struct page *__safec_nullable page)
{
	auto entry = pte_val(pte);

	print_bad_page_map(vma, addr, &entry, sizeof(entry), page, PGTABLE_LEVEL_PTE);
}

/**
 * __vm_normal_page() - Get the "struct page" associated with a page table entry.
 * @vma: The VMA mapping the page table entry.
 * @addr: The address where the page table entry is mapped.
 * @pfn: The PFN stored in the page table entry.
 * @special: Whether the page table entry is marked "special".
 * @entry: The page table entry value for error reporting purposes only.
 * @entry_size: The size of @entry.
 * @level: The page table level for error reporting purposes only.
 *
 * "Special" mappings do not wish to be associated with a "struct page" (either
 * it doesn't exist, or it exists but they don't want to touch it). In this
 * case, NULL is returned here. "Normal" mappings do have a struct page and
 * are ordinarily refcounted.
 *
 * Page mappings of the shared zero folios are always considered "special", as
 * they are not ordinarily refcounted: neither the refcount nor the mapcount
 * of these folios is adjusted when mapping them into user page tables.
 * Selected page table walkers (such as GUP) can still identify mappings of the
 * shared zero folios and work with the underlying "struct page".
 *
 * There are 2 broad cases. Firstly, an architecture may define a "special"
 * page table entry bit, such as pte_special(), in which case this function is
 * trivial. Secondly, an architecture may not have a spare page table
 * entry bit, which requires a more complicated scheme, described below.
 *
 * With CONFIG_FIND_NORMAL_PAGE, we might have the "special" bit set on
 * page table entries that actually map "normal" pages: however, that page
 * cannot be looked up through the PFN stored in the page table entry, but
 * instead will be looked up through vm_ops->find_normal_page(). So far, this
 * only applies to PTEs.
 *
 * A raw VM_PFNMAP mapping (ie. one that is not COWed) is always considered a
 * special mapping (even if there are underlying and valid "struct pages").
 * COWed pages of a VM_PFNMAP are always normal.
 *
 * The way we recognize COWed pages within VM_PFNMAP mappings is through the
 * rules set up by "remap_pfn_range()": the vma will have the VM_PFNMAP bit
 * set, and the vm_pgoff will point to the first PFN mapped: thus every special
 * mapping will always honor the rule
 *
 *	pfn_of_page == vma->vm_pgoff + ((addr - vma->vm_start) >> PAGE_SHIFT)
 *
 * And for normal mappings this is false.
 *
 * This restricts such mappings to be a linear translation from virtual address
 * to pfn. To get around this restriction, we allow arbitrary mappings so long
 * as the vma is not a COW mapping; in that case, we know that all ptes are
 * special (because none can have been COWed).
 *
 *
 * In order to support COW of arbitrary special mappings, we have VM_MIXEDMAP.
 *
 * VM_MIXEDMAP mappings can likewise contain memory with or without "struct
 * page" backing, however the difference is that _all_ pages with a struct
 * page (that is, those where pfn_valid is true, except the shared zero
 * folios) are refcounted and considered normal pages by the VM.
 *
 * The disadvantage is that pages are refcounted (which can be slower and
 * simply not an option for some PFNMAP users). The advantage is that we
 * don't have to follow the strict linearity rule of PFNMAP mappings in
 * order to support COWable mappings.
 *
 * Return: Returns the "struct page" if this is a "normal" mapping. Returns
 *	   NULL if this is a "special" mapping.
 */
static inline struct page *__safec_nullable
__vm_normal_page(struct vm_area_struct *vma,
		unsigned long addr, unsigned long pfn, bool special,
		const void *entry, size_t entry_size, enum pgtable_level level)
{
	if (pgtable_level_has_pxx_special(level)) {
		if (unlikely(special)) {
#ifdef CONFIG_FIND_NORMAL_PAGE
			if (vma->vm_ops && vma->vm_ops->find_normal_page)
				return vma->vm_ops->find_normal_page(vma, addr);
#endif /* CONFIG_FIND_NORMAL_PAGE */
			if (vma->vm_flags & (VM_PFNMAP | VM_MIXEDMAP))
				return NULL;
			if (is_zero_pfn(pfn) || is_huge_zero_pfn(pfn))
				return NULL;

			print_bad_page_map(vma, addr, entry, entry_size, NULL, level);
			return NULL;
		}
		/*
		 * With working pte_special()/pmd_special()..., any special page
		 * table mappings (incl. shared zero folios) are marked
		 * accordingly.
		 */
	} else {
		if (unlikely(vma->vm_flags & (VM_PFNMAP | VM_MIXEDMAP))) {
			if (vma->vm_flags & VM_MIXEDMAP) {
				/* If it has a "struct page", it's "normal". */
				if (!pfn_valid(pfn))
					return NULL;
			} else {
				const pgoff_t index = linear_page_index(vma, addr);

				/* Only CoW'ed anon folios are "normal". */
				if (pfn == index)
					return NULL;
				if (!vma_is_cow_mapping(vma))
					return NULL;
			}
		}

		if (is_zero_pfn(pfn) || is_huge_zero_pfn(pfn))
			return NULL;
	}

	if (unlikely(pfn > highest_memmap_pfn)) {
		/* Corrupted page table entry. */
		print_bad_page_map(vma, addr, entry, entry_size, NULL, level);
		return NULL;
	}
	/*
	 * NOTE! We still have PageReserved() pages in the page tables.
	 * For example, VDSO mappings can cause them to exist.
	 */
	VM_WARN_ON_ONCE(is_zero_pfn(pfn) || is_huge_zero_pfn(pfn));
	return __mm_mem_pfn_to_page(pfn);
}

/**
 * vm_normal_page() - Get the "struct page" associated with a PTE
 * @vma: The VMA mapping the @pte.
 * @addr: The address where the @pte is mapped.
 * @pte: The PTE.
 *
 * Get the "struct page" associated with a PTE. See __vm_normal_page()
 * for details on "normal" and "special" mappings.
 *
 * Return: Returns the "struct page" if this is a "normal" mapping. Returns
 *	   NULL if this is a "special" mapping.
 */
struct page *vm_normal_page(struct vm_area_struct *vma, unsigned long addr,
			    pte_t pte)
{
	auto entry = pte_val(pte);

	return __vm_normal_page(vma, addr, pte_pfn(pte), pte_special(pte),
				&entry, sizeof(entry), PGTABLE_LEVEL_PTE);
}

/**
 * vm_normal_folio() - Get the "struct folio" associated with a PTE
 * @vma: The VMA mapping the @pte.
 * @addr: The address where the @pte is mapped.
 * @pte: The PTE.
 *
 * Get the "struct folio" associated with a PTE. See __vm_normal_page()
 * for details on "normal" and "special" mappings.
 *
 * Return: Returns the "struct folio" if this is a "normal" mapping. Returns
 *	   NULL if this is a "special" mapping.
 */
struct folio *vm_normal_folio(struct vm_area_struct *vma, unsigned long addr,
			    pte_t pte)
{
	struct page *page = vm_normal_page(vma, addr, pte);

	if (page)
		return page_folio(page);
	return NULL;
}

#ifdef CONFIG_PGTABLE_HAS_HUGE_LEAVES
/**
 * vm_normal_page_pmd() - Get the "struct page" associated with a PMD
 * @vma: The VMA mapping the @pmd.
 * @addr: The address where the @pmd is mapped.
 * @pmd: The PMD.
 *
 * Get the "struct page" associated with a PTE. See __vm_normal_page()
 * for details on "normal" and "special" mappings.
 *
 * Return: Returns the "struct page" if this is a "normal" mapping. Returns
 *	   NULL if this is a "special" mapping.
 */
struct page *vm_normal_page_pmd(struct vm_area_struct *vma, unsigned long addr,
				pmd_t pmd)
{
	auto entry = pmd_val(pmd);

	return __vm_normal_page(vma, addr, pmd_pfn(pmd), pmd_special(pmd),
				&entry, sizeof(entry), PGTABLE_LEVEL_PMD);
}

/**
 * vm_normal_folio_pmd() - Get the "struct folio" associated with a PMD
 * @vma: The VMA mapping the @pmd.
 * @addr: The address where the @pmd is mapped.
 * @pmd: The PMD.
 *
 * Get the "struct folio" associated with a PTE. See __vm_normal_page()
 * for details on "normal" and "special" mappings.
 *
 * Return: Returns the "struct folio" if this is a "normal" mapping. Returns
 *	   NULL if this is a "special" mapping.
 */
struct folio *vm_normal_folio_pmd(struct vm_area_struct *vma,
				  unsigned long addr, pmd_t pmd)
{
	struct page *page = vm_normal_page_pmd(vma, addr, pmd);

	if (page)
		return page_folio(page);
	return NULL;
}

/**
 * vm_normal_page_pud() - Get the "struct page" associated with a PUD
 * @vma: The VMA mapping the @pud.
 * @addr: The address where the @pud is mapped.
 * @pud: The PUD.
 *
 * Get the "struct page" associated with a PUD. See __vm_normal_page()
 * for details on "normal" and "special" mappings.
 *
 * Return: Returns the "struct page" if this is a "normal" mapping. Returns
 *	   NULL if this is a "special" mapping.
 */
struct page *vm_normal_page_pud(struct vm_area_struct *vma,
		unsigned long addr, pud_t pud)
{
	auto entry = pud_val(pud);

	return __vm_normal_page(vma, addr, pud_pfn(pud), pud_special(pud),
				&entry, sizeof(entry), PGTABLE_LEVEL_PUD);
}
#endif

/**
 * restore_exclusive_pte - Restore a device-exclusive entry
 * @vma: VMA covering @address
 * @folio: the mapped folio
 * @page: the mapped folio page
 * @address: the virtual address
 * @ptep: pte pointer into the locked page table mapping the folio page
 * @orig_pte: pte value at @ptep
 *
 * Restore a device-exclusive non-swap entry to an ordinary present pte.
 *
 * The folio and the page table must be locked, and MMU notifiers must have
 * been called to invalidate any (exclusive) device mappings.
 *
 * Locking the folio makes sure that anybody who just converted the pte to
 * a device-exclusive entry can map it into the device to make forward
 * progress without others converting it back until the folio was unlocked.
 *
 * If the folio lock ever becomes an issue, we can stop relying on the folio
 * lock; it might make some scenarios with heavy thrashing less likely to
 * make forward progress, but these scenarios might not be valid use cases.
 *
 * Note that the folio lock does not protect against all cases of concurrent
 * page table modifications (e.g., MADV_DONTNEED, mprotect), so device drivers
 * must use MMU notifiers to sync against any concurrent changes.
 */
static void restore_exclusive_pte(struct vm_area_struct *vma,
		struct folio *folio, struct page *page, unsigned long address,
		pte_t *ptep, pte_t orig_pte)
{
	pte_t pte;

	VM_WARN_ON_FOLIO(!folio_test_locked(folio), folio);

	pte = pte_mkold(mk_pte(page, __pgprot(READ_ONCE(pgprot_val(vma->vm_page_prot)))));
	if (pte_swp_soft_dirty(orig_pte))
		pte = pte_mksoft_dirty(pte);

	if (pte_swp_uffd(orig_pte))
		pte = pte_mkuffd(pte);

	/* See do_swap_page(): restore PAGE_NONE for RWP */
	if (pte_swp_uffd(orig_pte) && userfaultfd_rwp(vma))
		pte = pte_modify(pte, PAGE_NONE);

	if ((vma->vm_flags & VM_WRITE) &&
	    can_change_pte_writable(vma, address, pte)) {
		if (folio_test_dirty(folio))
			pte = pte_mkdirty(pte);
		pte = pte_mkwrite(pte, vma);
	}
	set_pte_at(__safec_vma_mm(vma), address, ptep, pte);

	/*
	 * No need to invalidate - it was non-present before. However
	 * secondary CPUs may have mappings that need invalidating.
	 */
	update_mmu_cache(vma, address, ptep);
}

/*
 * Tries to restore an exclusive pte if the page lock can be acquired without
 * sleeping.
 */
static int try_restore_exclusive_pte(struct vm_area_struct *vma,
		unsigned long addr, pte_t *ptep, pte_t orig_pte)
{
	const softleaf_t entry = softleaf_from_pte(orig_pte);
	struct page *page = softleaf_to_page(entry);
	struct folio *folio = page_folio(page);

	if (folio_trylock(folio)) {
		restore_exclusive_pte(vma, folio, page, addr, ptep, orig_pte);
		folio_unlock(folio);
		return 0;
	}

	return -EBUSY;
}

static __always_inline void
__mm_restore_exclusive_pte(struct vm_area_struct *_Unchecked vma,
			   struct folio *folio,
			   struct page *_Unchecked page, unsigned long addr,
			   pte_t *_Unchecked ptep, pte_t orig_pte)
{
	__unsafe {
		restore_exclusive_pte(vma, folio, page, addr, ptep, orig_pte);
	}
}

static __always_inline void
__mm_pte_clear_unchecked(struct mm_struct *_Unchecked mm, unsigned long addr,
			 pte_t *ptep)
{
	__unsafe { pte_clear(mm, addr, ptep); }
}

static __always_inline int
__mm_copy_mc_user_highpage(struct page *dst, struct page *_Unchecked src,
			   unsigned long addr,
			   struct vm_area_struct *_Unchecked vma)
{
	__unsafe { return copy_mc_user_highpage(dst, src, addr, vma); }
}

static __always_inline void
__mm_pte_free_unchecked(struct mm_struct *_Unchecked mm, pgtable_t pte)
{
	__unsafe { pte_free(mm, pte); }
}

static __always_inline int
__mm_migrate_misplaced_folio_prepare(struct folio *folio,
				     struct vm_area_struct *_Unchecked vma,
				     int node)
{
	__unsafe { return migrate_misplaced_folio_prepare(folio, vma, node); }
}

/*
 * copy one vm_area from one task to the other. Assumes the page tables
 * already present in the new task to be cleared in the whole range
 * covered by this vma.
 */

static unsigned long
copy_nonpresent_pte(struct mm_struct *dst_mm, struct mm_struct *src_mm,
		pte_t *dst_pte, pte_t *src_pte, struct vm_area_struct *dst_vma,
		struct vm_area_struct *src_vma, unsigned long addr,
		int *__safec_counted_by(NR_MM_COUNTERS) rss)
{
	pte_t orig_pte = ptep_get(src_pte);
	softleaf_t entry = softleaf_from_pte(orig_pte);
	pte_t pte = orig_pte;
	struct folio *folio;
	struct page *page;

	if (likely(softleaf_is_swap(entry))) {
		if (swap_dup_entry_direct(entry) < 0)
			return -EIO;

		mm_prepare_for_swap_entries(dst_mm);
		/* Mark the swap entry as shared. */
		if (pte_swp_exclusive(orig_pte)) {
			pte = pte_swp_clear_exclusive(orig_pte);
			set_pte_at(src_mm, addr, src_pte, pte);
		}
		rss[MM_SWAPENTS]++;
	} else if (softleaf_is_migration(entry)) {
		folio = softleaf_to_folio(entry);

		rss[mm_counter(folio)]++;

		if (!softleaf_is_migration_read(entry) &&
				vma_is_cow_mapping(dst_vma)) {
			/*
			 * COW mappings require pages in both parent and child
			 * to be set to read. A previously exclusive entry is
			 * now shared.
			 */
			entry = make_readable_migration_entry(
							swp_offset(entry));
			pte = softleaf_to_pte(entry);
			if (pte_swp_soft_dirty(orig_pte))
				pte = pte_swp_mksoft_dirty(pte);
			if (pte_swp_uffd(orig_pte))
				pte = pte_swp_mkuffd(pte);
			set_pte_at(src_mm, addr, src_pte, pte);
		}
	} else if (softleaf_is_device_private(entry)) {
		page = softleaf_to_page(entry);
		folio = page_folio(page);

		/*
		 * Update rss count even for unaddressable pages, as
		 * they should treated just like normal pages in this
		 * respect.
		 *
		 * We will likely want to have some new rss counters
		 * for unaddressable pages, at some point. But for now
		 * keep things as they are.
		 */
		folio_get(folio);
		rss[mm_counter(folio)]++;
		/* Cannot fail as these pages cannot get pinned. */
		folio_try_dup_anon_rmap_pte(folio, page, dst_vma, src_vma);

		/*
		 * We do not preserve soft-dirty information, because so
		 * far, checkpoint/restore is the only feature that
		 * requires that. And checkpoint/restore does not work
		 * when a device driver is involved (you cannot easily
		 * save and restore device driver state).
		 */
		if (softleaf_is_device_private_write(entry) &&
		    vma_is_cow_mapping(dst_vma)) {
			entry = make_readable_device_private_entry(
							swp_offset(entry));
			pte = swp_entry_to_pte(entry);
			if (pte_swp_uffd(orig_pte))
				pte = pte_swp_mkuffd(pte);
			set_pte_at(src_mm, addr, src_pte, pte);
		}
	} else if (softleaf_is_device_exclusive(entry)) {
		/*
		 * Make device exclusive entries present by restoring the
		 * original entry then copying as for a present pte. Device
		 * exclusive entries currently only support private writable
		 * (ie. COW) mappings.
		 */
		VM_BUG_ON(!vma_is_cow_mapping(src_vma));
		if (try_restore_exclusive_pte(src_vma, addr, src_pte, orig_pte))
			return -EBUSY;
		return -ENOENT;
	} else if (softleaf_is_marker(entry)) {
		pte_marker marker = copy_pte_marker(entry, dst_vma);

		if (marker)
			set_pte_at(dst_mm, addr, dst_pte,
				   make_pte_marker(marker));
		return 0;
	}
	if (!userfaultfd_protected(dst_vma))
		pte = pte_swp_clear_uffd(pte);
	set_pte_at(dst_mm, addr, dst_pte, pte);
	return 0;
}

/*
 * Copy a present and normal page.
 *
 * NOTE! The usual case is that this isn't required;
 * instead, the caller can just increase the page refcount
 * and re-use the pte the traditional way.
 *
 * And if we need a pre-allocated page but don't yet have
 * one, return a negative error to let the preallocation
 * code know so that it can do so outside the page table
 * lock.
 */
__unsafe static __always_inline void
__mm_folio_put_unchecked(struct folio *_Unchecked __safec_nullable f)
{
	if (f)
		folio_put(__unsafe_forge_single(struct folio *, f));
}

__unsafe static __always_inline int
__mm_copy_present_page_prealloc(struct vm_area_struct *dst_vma,
				struct vm_area_struct *src_vma,
				pte_t *dst_pte, unsigned long addr,
				int *__safec_counted_by(NR_MM_COUNTERS) rss,
				struct folio *_Unchecked __safec_nullable *prealloc,
				struct page *_Unchecked page)
{
	struct folio *__single __safec_nullable new_folio =
		__unsafe_forge_single(struct folio *, *prealloc);
	pte_t pte;

	if (!new_folio)
		return -EAGAIN;

	if (copy_mc_user_highpage(__mm_folio_page_0(new_folio), page, addr, src_vma))
		return -EHWPOISON;

	*prealloc = NULL;
	__mm_folio_mark_uptodate_unchecked(new_folio);
	folio_add_new_anon_rmap(new_folio, dst_vma, addr, RMAP_EXCLUSIVE);
	folio_add_lru_vma(new_folio, dst_vma);
	rss[MM_ANONPAGES]++;

	pte = folio_mk_pte(new_folio, dst_vma->vm_page_prot);
	pte = maybe_mkwrite(pte_mkdirty(pte), dst_vma);
	if (userfaultfd_protected(dst_vma) && pte_uffd(ptep_get(dst_pte))) {
		pte = pte_mkuffd(pte);
		if (userfaultfd_rwp(dst_vma))
			pte = pte_modify(pte, PAGE_NONE);
	}
	set_pte_at(__safec_vma_mm(dst_vma), addr, dst_pte, pte);
	return 0;
}

static inline int
copy_present_page(struct vm_area_struct *dst_vma, struct vm_area_struct *src_vma,
		  pte_t *dst_pte, pte_t *src_pte, unsigned long addr,
		  int *__safec_counted_by(NR_MM_COUNTERS) rss,
		  struct folio *_Unchecked __safec_nullable *prealloc,
		  struct page *_Unchecked page)
{
	struct folio *__single __safec_nullable new_folio = NULL;
	pte_t pte = ptep_get(src_pte);

	if (!*prealloc)
		return -EAGAIN;
	return __mm_copy_present_page_prealloc(dst_vma, src_vma, dst_pte, addr,
					       rss, prealloc, page);
	(void)new_folio;
	(void)pte;
}

static __always_inline void __copy_present_ptes(struct vm_area_struct *dst_vma,
		struct vm_area_struct *src_vma, pte_t *dst_pte, pte_t *src_pte,
		pte_t pte, unsigned long addr, int nr)
{
	bool writable;

	/*
	 * Snapshot writability before the RWP-disarm rewrite below: when the
	 * child is not RWP-armed, pte_modify(pte, dst_vma->vm_page_prot) can
	 * silently drop _PAGE_RW from a resolved (no-marker) writable PTE,
	 * so a later pte_write(pte) check would skip the COW wrprotect and
	 * leave the parent writable over a folio shared with the child.
	 */
	writable = pte_write(pte);

	/*
	 * Child is not RWP-armed: restore accessible protection so the
	 * inherited PAGE_NONE does not cost a fault on first read. Gate on
	 * pte_uffd(pte) so unrelated PAGE_NONE markers (e.g. NUMA balancing)
	 * are not normalised away.
	 */
	if (!userfaultfd_protected(dst_vma)) {
		if (userfaultfd_rwp(src_vma) && pte_uffd(pte))
			pte = pte_modify(pte, dst_vma->vm_page_prot);
		pte = pte_clear_uffd(pte);
	}

	/* If it's a COW mapping, write protect it both processes. */
	if (vma_is_cow_mapping(src_vma) && writable) {
		wrprotect_ptes(__safec_vma_mm(src_vma), addr, src_pte, nr);
		pte = pte_wrprotect(pte);
	}

	/* If it's a shared mapping, mark it clean in the child. */
	if (src_vma->vm_flags & VM_SHARED)
		pte = pte_mkclean(pte);
	pte = pte_mkold(pte);

	set_ptes(__safec_vma_mm(dst_vma), addr, dst_pte, pte, nr);
}

/*
 * Copy one present PTE, trying to batch-process subsequent PTEs that map
 * consecutive pages of the same folio by copying them as well.
 *
 * Returns -EAGAIN if one preallocated page is required to copy the next PTE.
 * Returns -ENOMEM if the file folio refcount is too high and the PTE must
 * be copied.
 * Returns -EHWPOISON if copying a page fails.
 * Otherwise, returns the number of processed PTEs (at least 1).
 */
static __always_inline int
__mm_folio_pte_batch_flags(struct folio *folio,
			   struct vm_area_struct *_Unchecked vma,
			   pte_t *ptep, pte_t *ptentp, int max_nr, fpb_t flags)
{
	__unsafe {
		return folio_pte_batch_flags(folio, vma, ptep, ptentp, max_nr,
					     flags);
	}
}

#ifdef __SAFE_C__
#ifdef __SAFE_C__
__unsafe static __always_inline void
__mm_folio_dup_file_rmap_pte_wrap(struct folio *folio, unsigned long page_off,
				  struct vm_area_struct *dst_vma)
{
	folio_dup_file_rmap_pte(folio, __mm_folio_page(folio, page_off),
				dst_vma);
}
#endif

__unsafe static __always_inline void
__mm_folio_dup_file_rmap_ptes_wrap(struct folio *folio, unsigned long page_off,
				   int nr, struct vm_area_struct *dst_vma)
{
	folio_dup_file_rmap_ptes(folio, __mm_folio_page(folio, page_off), nr,
				 dst_vma);
}
#else
#define __mm_folio_dup_file_rmap_ptes_wrap(folio, off, nr, dst_vma) \
	folio_dup_file_rmap_ptes((folio), folio_page((folio), (off)), (nr), \
				 (dst_vma))
#endif

static inline int
copy_present_ptes(struct vm_area_struct *dst_vma, struct vm_area_struct *src_vma,
		 pte_t *dst_pte, pte_t *src_pte, pte_t pte, unsigned long addr,
		 int max_nr, int *__safec_counted_by(NR_MM_COUNTERS) rss,
		 struct folio *_Unchecked __safec_nullable *prealloc)
{
	fpb_t flags = FPB_MERGE_WRITE;
	bool soft_dirty = vma_soft_dirty_enabled(src_vma);
	struct page *page;
	struct folio *folio;
	int err, nr;

	page = vm_normal_page(src_vma, addr, pte);
	if (unlikely(!page))
		goto copy_pte;

	folio = page_folio(page);

	if (!folio_test_anon(folio) && unlikely(folio_ref_count_over_limit(folio))) {
		/*
		 * VM_MIXEDMAP may contain pages inserted by a driver at mmap
		 * time, with no fault handler to restore a missing PTE.
		 */
		if (dst_vma->vm_flags & VM_MIXEDMAP)
			return -ENOMEM;
		if (userfaultfd_pte_rwp(dst_vma, pte))
			return -ENOMEM;
		/* Preserve uffd-wp protection when faulting the page back in. */
		cond_install_uffd_wp_ptes(dst_vma, addr, dst_pte, pte, 1);
		return 1;
	}

	/*
	 * If we likely have to copy, just don't bother with batching. Make
	 * sure that the common "small folio" case is as fast as possible
	 * by keeping the batching logic separate.
	 */
	if (unlikely(!*prealloc && folio_test_large(folio) && max_nr != 1)) {
		if (!(src_vma->vm_flags & VM_SHARED))
			flags |= FPB_RESPECT_DIRTY;
		if (soft_dirty)
			flags |= FPB_RESPECT_SOFT_DIRTY;

		nr = __mm_folio_pte_batch_flags(folio, src_vma, src_pte, &pte,
						max_nr, flags);
		folio_ref_add(folio, nr);
		if (folio_test_anon(folio)) {
			if (unlikely(__mm_folio_try_dup_anon_rmap_ptes(folio,
					page, nr, dst_vma, src_vma))) {
				folio_ref_sub(folio, nr);
				return -EAGAIN;
			}
			rss[MM_ANONPAGES] += nr;
			VM_WARN_ON_FOLIO(PageAnonExclusive(page), folio);
		} else {
			__mm_folio_dup_file_rmap_ptes_wrap(folio,
				page_to_pfn(page) - folio_pfn(folio),
				nr, dst_vma);
			rss[mm_counter_file(folio)] += nr;
		}
		__copy_present_ptes(dst_vma, src_vma, dst_pte, src_pte, pte,
				    addr, nr);
		return nr;
	}

	folio_get(folio);
	if (folio_test_anon(folio)) {
		/*
		 * If this page may have been pinned by the parent process,
		 * copy the page immediately for the child so that we'll always
		 * guarantee the pinned page won't be randomly replaced in the
		 * future.
		 */
		if (unlikely(__mm_folio_try_dup_anon_rmap_pte(folio, page,
				dst_vma, src_vma))) {
			/* Page may be pinned, we have to copy. */
			folio_put(folio);
			err = copy_present_page(dst_vma, src_vma, dst_pte, src_pte,
						addr, rss, prealloc, page);
			return err ? err : 1;
		}
		rss[MM_ANONPAGES]++;
		VM_WARN_ON_FOLIO(PageAnonExclusive(page), folio);
	} else {
#ifdef __SAFE_C__
		__mm_folio_dup_file_rmap_pte_wrap(folio,
			page_to_pfn(page) - folio_pfn(folio), dst_vma);
#else
		folio_dup_file_rmap_pte(folio, page, dst_vma);
#endif
		rss[mm_counter_file(folio)]++;
	}

copy_pte:
	__copy_present_ptes(dst_vma, src_vma, dst_pte, src_pte, pte, addr, 1);
	return 1;
}

__unsafe static __always_inline struct folio *__safec_nullable
folio_prealloc(struct mm_struct *_Unchecked src_mm,
	       struct vm_area_struct *vma, unsigned long addr, bool need_zero)
{
	struct folio *__single __safec_nullable new_folio;

	if (need_zero)
		new_folio = vma_alloc_zeroed_movable_folio(vma, addr);
	else
		new_folio = vma_alloc_folio(GFP_HIGHUSER_MOVABLE, 0, vma, addr);

	if (!new_folio)
		return NULL;

	if (mem_cgroup_charge(new_folio, src_mm, GFP_KERNEL)) {
		folio_put(new_folio);
		return NULL;
	}
	folio_throttle_swaprate(new_folio, GFP_KERNEL);

	return new_folio;
}

static __always_inline int
__mm_copy_nonpresent_pte(struct vm_area_struct *dst_vma,
			 struct vm_area_struct *src_vma,
			 pte_t *_Unchecked dst_pte, pte_t *_Unchecked src_pte,
			 unsigned long addr,
			 int *__safec_counted_by(NR_MM_COUNTERS) rss)
{
	__unsafe {
		return copy_nonpresent_pte(dst_vma->vm_mm, src_vma->vm_mm,
					   dst_pte, src_pte, dst_vma, src_vma,
					   addr, rss);
	}
}

static int
copy_pte_range(struct vm_area_struct *dst_vma, struct vm_area_struct *src_vma,
	       pmd_t *dst_pmd, pmd_t *src_pmd, unsigned long addr,
	       unsigned long end)
{
	struct mm_struct *dst_mm = __safec_vma_mm(dst_vma);
	struct mm_struct *src_mm = __safec_vma_mm(src_vma);
	pte_t *orig_src_pte, *orig_dst_pte;
	pte_t *src_pte, *dst_pte;
	pmd_t dummy_pmdval;
	pte_t ptent;
	spinlock_t *_Unchecked __single src_ptl = NULL, *_Unchecked __single dst_ptl = NULL;
	int progress, max_nr, ret = 0;
	int rss[NR_MM_COUNTERS];
	softleaf_t entry = softleaf_mk_none();
#ifdef __SAFE_C__
	struct folio *_Unchecked __single __safec_nullable prealloc = 0;
#else
	struct folio *prealloc = NULL;
#endif
	int nr;

again:
	progress = 0;
	init_rss_vec(rss);
	dst_mm = __safec_vma_mm(dst_vma);
	src_mm = __safec_vma_mm(src_vma);

	/*
	 * copy_pmd_range()'s prior pmd_none_or_clear_bad(src_pmd), and the
	 * error handling here, assume that exclusive mmap_lock on dst and src
	 * protects anon from unexpected THP transitions; with shmem and file
	 * protected by mmap_lock-less collapse skipping areas with an anon rmap
	 * (whereas vma_needs_copy() skips areas without one).  A rework
	 * can remove such assumptions later, but this is good enough for now.
	 */
	if (pte_alloc(dst_mm, dst_pmd)) {
		ret = -ENOMEM;
		goto out;
	}
	orig_dst_pte = __mm_pte_offset_map_lock_unchecked(dst_mm, dst_pmd,
							  addr, &dst_ptl);
	if (!orig_dst_pte) {
		ret = -ENOMEM;
		goto out;
	}
	dst_pte = __mm_forge_pte_bidi(orig_dst_pte, addr);

	/*
	 * We already hold the exclusive mmap_lock, the copy_pte_range() and
	 * retract_page_tables() are using vma->anon_vma to be exclusive, so
	 * the PTE page is stable, and there is no need to get pmdval and do
	 * pmd_same() check.
	 */
	orig_src_pte = __mm_pte_offset_map_rw_nolock_unchecked(src_mm, src_pmd,
							       addr, &dummy_pmdval,
							       &src_ptl);
	if (!orig_src_pte) {
		__mm_pte_unmap_unlock_unchecked(orig_dst_pte, dst_ptl);
		/* ret == 0 */
		goto out;
	}
	src_pte = __mm_forge_pte_bidi(orig_src_pte, addr);
	__mm_spin_lock_nested_unchecked(src_ptl);
	lazy_mmu_mode_enable();

	do {
		nr = 1;

		/*
		 * We are holding two locks at this point - either of them
		 * could generate latencies in another task on another CPU.
		 */
		if (progress >= 32) {
			progress = 0;
			if (need_resched() || ({
				bool brk;

				__unsafe {
					brk = spin_needbreak(src_ptl) ||
					      spin_needbreak(dst_ptl);
				}
				brk;
			}))
				break;
		}
		ptent = ptep_get(src_pte);
		if (pte_none(ptent)) {
			progress++;
			continue;
		}
		if (unlikely(!pte_present(ptent))) {
			ret = __mm_copy_nonpresent_pte(dst_vma, src_vma,
						       dst_pte, src_pte,
						       addr, rss);
			if (ret == -EIO) {
				entry = softleaf_from_pte(ptep_get(src_pte));
				break;
			} else if (ret == -EBUSY) {
				break;
			} else if (!ret) {
				progress += 8;
				continue;
			}
			ptent = ptep_get(src_pte);
			VM_WARN_ON_ONCE(!pte_present(ptent));

			/*
			 * Device exclusive entry restored, continue by copying
			 * the now present pte.
			 */
			WARN_ON_ONCE(ret != -ENOENT);
		}
		/* copy_present_ptes() will clear `*prealloc' if consumed */
		max_nr = (end - addr) / PAGE_SIZE;
		ret = copy_present_ptes(dst_vma, src_vma, dst_pte, src_pte,
					ptent, addr, max_nr, rss, &prealloc);
		/*
		 * If we need a pre-allocated page for this pte, drop the
		 * locks, allocate, and try again.
		 * Other errors abort the copy after releasing the page table locks.
		 */
		if (unlikely(ret < 0))
			break;
		if (unlikely(prealloc)) {
			/*
			 * pre-alloc page cannot be reused by next time so as
			 * to strictly follow mempolicy (e.g., alloc_page_vma()
			 * will allocate page according to address).  This
			 * could only happen if one pinned pte changed.
			 */
			__mm_folio_put_unchecked(prealloc);
			prealloc = 0;
		}
		nr = ret;
		progress += 8 * nr;
	} while (dst_pte += nr, src_pte += nr, addr += PAGE_SIZE * nr,
		 addr != end);

	lazy_mmu_mode_disable();
	__mm_pte_unmap_unlock_unchecked(orig_src_pte, src_ptl);
	add_mm_rss_vec(__safec_vma_mm(dst_vma), rss);
	__mm_pte_unmap_unlock_unchecked(orig_dst_pte, dst_ptl);
	cond_resched();

	if (ret == -EIO) {
		VM_WARN_ON_ONCE(!entry.val);
		if (swap_retry_table_alloc(entry, GFP_KERNEL) < 0) {
			ret = -ENOMEM;
			goto out;
		}
		entry.val = 0;
	} else if (ret == -EBUSY || ret == -ENOMEM || unlikely(ret == -EHWPOISON)) {
		goto out;
	} else if (ret ==  -EAGAIN) {
		prealloc = folio_prealloc(__safec_vma_mm(src_vma), src_vma,
					  addr, false);
		if (!prealloc)
			return -ENOMEM;
	} else if (ret < 0) {
		VM_WARN_ON_ONCE(1);
	}

	/* We've captured and resolved the error. Reset, try again. */
	ret = 0;

	if (addr != end)
		goto again;
out:
	if (unlikely(prealloc)) {
		__unsafe {
			folio_put(prealloc);
		}
	}
	return ret;
}

static inline int
copy_pmd_range(struct vm_area_struct *dst_vma, struct vm_area_struct *src_vma,
	       pud_t *dst_pud, pud_t *src_pud, unsigned long addr,
	       unsigned long end)
{
	pmd_t *src_pmd, *dst_pmd;
	unsigned long next;

	dst_pmd = pmd_alloc(__safec_vma_mm(dst_vma), dst_pud, addr);
	if (!dst_pmd)
		return -ENOMEM;
	dst_pmd = __mm_forge_pmd_bidi(dst_pmd, addr);
	src_pmd = __mm_forge_pmd_bidi(pmd_offset(src_pud, addr), addr);
	do {
		next = pmd_addr_end(addr, end);
		if (pmd_is_huge(*src_pmd)) {
			int err;

			VM_BUG_ON_VMA(next-addr != HPAGE_PMD_SIZE, src_vma);
			err = __mm_copy_huge_pmd(__safec_vma_mm(dst_vma),
						 __safec_vma_mm(src_vma),
						 dst_pmd, src_pmd, addr,
						 dst_vma, src_vma);
			if (err == -ENOMEM)
				return -ENOMEM;
			if (!err)
				continue;
			/* fall through */
		}
		if (pmd_none_or_clear_bad(src_pmd))
			continue;
		if (copy_pte_range(dst_vma, src_vma, dst_pmd, src_pmd,
				   addr, next))
			return -ENOMEM;
	} while (dst_pmd++, src_pmd++, addr = next, addr != end);
	return 0;
}

static inline int
copy_pud_range(struct vm_area_struct *dst_vma, struct vm_area_struct *src_vma,
	       p4d_t *dst_p4d, p4d_t *src_p4d, unsigned long addr,
	       unsigned long end)
{
	struct mm_struct *dst_mm = __safec_vma_mm(dst_vma);
	pud_t *src_pud, *dst_pud;
	unsigned long next;

	dst_pud = pud_alloc(dst_mm, dst_p4d, addr);
	if (!dst_pud)
		return -ENOMEM;
	dst_pud = __mm_forge_pud_bidi(dst_pud, addr);
	src_pud = __mm_forge_pud_bidi(pud_offset(src_p4d, addr), addr);
	do {
		next = pud_addr_end(addr, end);
		if (pud_trans_huge(*src_pud)) {
			int err;

			VM_BUG_ON_VMA(next-addr != HPAGE_PUD_SIZE, src_vma);
			err = copy_huge_pud(dst_vma, src_vma, dst_pud, src_pud, addr);
			if (err == -ENOMEM)
				return -ENOMEM;
			if (!err)
				continue;
			/* fall through */
		}
		if (pud_none_or_clear_bad(src_pud))
			continue;
		if (copy_pmd_range(dst_vma, src_vma, dst_pud, src_pud,
				   addr, next))
			return -ENOMEM;
	} while (dst_pud++, src_pud++, addr = next, addr != end);
	return 0;
}

static inline int
copy_p4d_range(struct vm_area_struct *dst_vma, struct vm_area_struct *src_vma,
	       pgd_t *dst_pgd, pgd_t *src_pgd, unsigned long addr,
	       unsigned long end)
{
	struct mm_struct *dst_mm = __safec_vma_mm(dst_vma);
	p4d_t *src_p4d, *dst_p4d;
	unsigned long next;

	dst_p4d = p4d_alloc(dst_mm, dst_pgd, addr);
	if (!dst_p4d)
		return -ENOMEM;
	dst_p4d = __mm_forge_p4d_bidi(dst_p4d, addr);
	src_p4d = __mm_forge_p4d_bidi(p4d_offset(src_pgd, addr), addr);
	do {
		next = p4d_addr_end(addr, end);
		if (p4d_none_or_clear_bad(src_p4d))
			continue;
		if (copy_pud_range(dst_vma, src_vma, dst_p4d, src_p4d,
				   addr, next))
			return -ENOMEM;
	} while (dst_p4d++, src_p4d++, addr = next, addr != end);
	return 0;
}

/*
 * Return true if the vma needs to copy the pgtable during this fork().  Return
 * false when we can speed up fork() by allowing lazy page faults later until
 * when the child accesses the memory range.
 */
static bool
vma_needs_copy(struct vm_area_struct *dst_vma, struct vm_area_struct *src_vma)
{
	/*
	 * We check against dst_vma as while sane VMA flags will have been
	 * copied, VM_UFFD_WP may be set only on dst_vma.
	 */
	if (dst_vma->vm_flags & VM_COPY_ON_FORK)
		return true;
	/*
	 * The presence of an anon rmap indicates the VMA may map anonymous
	 * folios which naturally cannot be reconstituted on page fault.
	 */
	if (vma_has_anon_rmap(src_vma))
		return true;

	/*
	 * Don't copy ptes where a page fault will fill them correctly.  Fork
	 * becomes much lighter when there are big shared or private readonly
	 * mappings. The tradeoff is that copy_page_range is more efficient
	 * than faulting.
	 */
	return false;
}

static __always_inline int
__mm_copy_hugetlb_page_range(struct vm_area_struct *dst_vma,
			     struct vm_area_struct *src_vma)
{
	__unsafe {
		return copy_hugetlb_page_range(dst_vma->vm_mm, src_vma->vm_mm,
					       dst_vma, src_vma);
	}
}

int
copy_page_range(struct vm_area_struct *dst_vma, struct vm_area_struct *src_vma)
{
	pgd_t *src_pgd, *dst_pgd;
	unsigned long addr = src_vma->vm_start;
	unsigned long end = src_vma->vm_end;
	struct mm_struct *dst_mm = __safec_vma_mm(dst_vma);
	struct mm_struct *src_mm = __safec_vma_mm(src_vma);
	struct mmu_notifier_range range;
	unsigned long next;
	bool is_cow;
	int ret;

	if (!vma_needs_copy(dst_vma, src_vma))
		return 0;

	if (vma_is_hugetlb(src_vma))
		return __mm_copy_hugetlb_page_range(dst_vma, src_vma);

	/*
	 * We need to invalidate the secondary MMU mappings only when
	 * there could be a permission downgrade on the ptes of the
	 * parent mm. And a permission downgrade will only happen if
	 * vma_is_cow_mapping() returns true.
	 */
	is_cow = vma_is_cow_mapping(src_vma);

	if (is_cow) {
		mmu_notifier_range_init(&range, MMU_NOTIFY_PROTECTION_PAGE,
					0, src_mm, addr, end);
		mmu_notifier_invalidate_range_start(&range);
		/*
		 * Disabling preemption is not needed for the write side, as
		 * the read side doesn't spin, but goes to the mmap_lock.
		 *
		 * Use the raw variant of the seqcount_t write API to avoid
		 * lockdep complaining about preemptibility.
		 */
		vma_assert_write_locked(src_vma);
		src_mm = __safec_vma_mm(src_vma);
		__mm_write_seqcount_begin_wp(src_mm);
	}

	ret = 0;
	dst_mm = __safec_vma_mm(dst_vma);
	src_mm = __safec_vma_mm(src_vma);
	dst_pgd = __mm_forge_pgd_bidi(pgd_offset(dst_mm, addr), addr);
	src_pgd = __mm_forge_pgd_bidi(pgd_offset(src_mm, addr), addr);
	do {
		next = pgd_addr_end(addr, end);
		if (pgd_none_or_clear_bad(src_pgd))
			continue;
		if (unlikely(copy_p4d_range(dst_vma, src_vma, dst_pgd, src_pgd,
					    addr, next))) {
			ret = -ENOMEM;
			break;
		}
	} while (dst_pgd++, src_pgd++, addr = next, addr != end);

	if (is_cow) {
		__mm_write_seqcount_end_wp(__safec_vma_mm(src_vma));
		mmu_notifier_invalidate_range_end(&range);
	}
	return ret;
}

/* Whether we should zap all COWed (private) pages too */
static inline bool should_zap_cows(struct zap_details *__safec_nullable details)
{
	/* By default, zap all pages */
	if (!details)
		return true;

	VM_WARN_ON_ONCE(details->skip_cows && details->reclaim_pt);

	/* Or, we zap COWed pages only if the caller wants to */
	return !details->skip_cows;
}

/* Decides whether we should zap this folio with the folio pointer specified */
static inline bool should_zap_folio(struct zap_details *__safec_nullable details,
				    struct folio *folio)
{
	/* If we can make a decision without *folio.. */
	if (should_zap_cows(details))
		return true;

	/* Otherwise we should only zap non-anon folios */
	return !folio_test_anon(folio);
}

static inline bool zap_drop_markers(struct zap_details *__safec_nullable details)
{
	if (!details)
		return false;

	return details->zap_flags & ZAP_FLAG_DROP_MARKER;
}

/**
 * cond_install_uffd_wp_ptes - install uffd-wp markers after clearing PTEs
 * @vma: The VMA the pages are mapped into.
 * @addr: Address the first page of this batch is mapped at.
 * @ptep: Page table pointer for the first entry of this batch.
 * @pte: Old value of the entry pointed to by @ptep.
 * @nr_ptes: Number of entries to install.
 *
 * If the PTEs were write-protected by uffd-wp in any form, arm special PTEs
 * to replace none PTEs. NOTE! This should only be called when the PTEs are
 * already cleared so we will never accidentally replace something valuable.
 * Meanwhile none PTEs also mean we are not demoting the PTEs so a TLB flush is
 * not needed. E.g., when the PTEs were cleared, the caller should have taken
 * care of the TLB flush.
 *
 * Must be called with the page table lock held so that no thread will see the
 * none PTEs, and if they see them, they'll fault and serialize at the page table
 * lock.
 *
 * Returns true if uffd-wp PTEs were installed, false otherwise.
 */
bool cond_install_uffd_wp_ptes(struct vm_area_struct *vma,
		unsigned long addr, pte_t *ptep, pte_t pte,
		unsigned long nr_ptes)
{
	bool arm_uffd_pte = false;

	if (!uffd_supports_wp_marker())
		return false;

	/* The current status of the pte should be "cleared" before calling */
	WARN_ON_ONCE(!pte_none(ptep_get(ptep)));

	/*
	 * NOTE: userfaultfd_wp_unpopulated() doesn't need this whole
	 * thing, because when zapping either it means it's dropping the
	 * page, or in TTU where the present pte will be quickly replaced
	 * with a swap pte.  There's no way of leaking the bit.
	 */
	if (vma_is_anonymous(vma) || !userfaultfd_wp(vma))
		return false;

	/* A uffd-wp wr-protected normal pte */
	if (unlikely(pte_present(pte) && pte_uffd(pte)))
		arm_uffd_pte = true;

	/*
	 * A uffd-wp wr-protected swap pte.  Note: this should even cover an
	 * existing pte marker with uffd-wp bit set.
	 */
	if (unlikely(pte_swp_uffd_any(pte)))
		arm_uffd_pte = true;

	if (likely(!arm_uffd_pte))
		return false;

	for (;;) {
		set_pte_at(__safec_vma_mm(vma), addr, ptep,
			   make_pte_marker(PTE_MARKER_UFFD_WP));
		if (--nr_ptes == 0)
			break;
		ptep = __mm_pte_add(ptep, 1);
		addr += PAGE_SIZE;
	}

	return true;
}

/*
 * This function makes sure that we'll replace the none pte with an uffd-wp
 * swap special pte marker when necessary. Must be with the pgtable lock held.
 *
 * Returns true if uffd-wp ptes was installed, false otherwise.
 */
static inline bool
zap_install_uffd_wp_if_needed(struct vm_area_struct *vma,
			      unsigned long addr, pte_t *pte, int nr,
			      struct zap_details *__safec_nullable details,
			      pte_t pteval)
{
	if (zap_drop_markers(details))
		return false;

	return cond_install_uffd_wp_ptes(vma, addr, pte, pteval, nr);
}

static __always_inline void zap_present_folio_ptes(struct mmu_gather *tlb,
		struct vm_area_struct *vma, struct folio *folio,
		struct page *page, pte_t *pte, pte_t ptent, unsigned int nr,
		unsigned long addr,
		struct zap_details *__safec_nullable details,
		int *__safec_counted_by(NR_MM_COUNTERS) rss,
		bool *force_flush, bool *force_break, bool *any_skipped)
{
	struct mm_struct *mm = __mm_tlb_mm(tlb);
	bool delay_rmap = false;

	if (!folio_test_anon(folio)) {
		ptent = get_and_clear_full_ptes(mm, addr, pte, nr, tlb->fullmm);
		if (pte_dirty(ptent)) {
			folio_mark_dirty(folio);
			if (tlb_can_delay_rmap()) {
				delay_rmap = true;
				*force_flush = true;
			}
		}
		if (pte_young(ptent) && likely(vma_has_recency(vma)))
			folio_mark_accessed(folio);
		rss[mm_counter(folio)] -= nr;
	} else {
		/* We don't need up-to-date accessed/dirty bits. */
		clear_full_ptes(mm, addr, pte, nr, tlb->fullmm);
		rss[MM_ANONPAGES] -= nr;
	}
	/* Checking a single PTE in a batch is sufficient. */
	arch_check_zapped_pte(vma, ptent);
	tlb_remove_tlb_entries(tlb, pte, nr, addr);
	if (unlikely(userfaultfd_pte_wp(vma, ptent)))
		*any_skipped = zap_install_uffd_wp_if_needed(vma, addr, pte,
							     nr, details, ptent);

	if (!delay_rmap) {
		folio_remove_rmap_ptes(folio, page, nr, vma);

		if (unlikely(folio_mapcount(folio) < 0))
			print_bad_pte(vma, addr, ptent, page);
	}
	if (unlikely(__tlb_remove_folio_pages(tlb, page, nr, delay_rmap))) {
		*force_flush = true;
		*force_break = true;
	}
}

/*
 * Zap or skip at least one present PTE, trying to batch-process subsequent
 * PTEs that map consecutive pages of the same folio.
 *
 * Returns the number of processed (skipped or zapped) PTEs (at least 1).
 */
static __always_inline void
__mm_zap_present_folio_ptes(struct mmu_gather *tlb,
			    struct vm_area_struct *vma,
			    struct folio *_Unchecked folio,
			    struct page *_Unchecked page, pte_t *_Unchecked pte,
			    pte_t ptent, int nr, unsigned long addr,
			    struct zap_details *__safec_nullable details,
			    int *__safec_counted_by(NR_MM_COUNTERS) rss,
			    bool *force_flush, bool *force_break,
			    bool *any_skipped)
{
	__unsafe {
		zap_present_folio_ptes(tlb, vma, folio, page, pte, ptent, nr,
				       addr, details, rss, force_flush,
				       force_break, any_skipped);
	}
}

static inline int zap_present_ptes(struct mmu_gather *tlb,
		struct vm_area_struct *vma, pte_t *pte, pte_t ptent,
		unsigned int max_nr, unsigned long addr,
		struct zap_details *__safec_nullable details,
		int *__safec_counted_by(NR_MM_COUNTERS) rss,
		bool *force_flush, bool *force_break, bool *any_skipped)
{
	struct mm_struct *mm = __mm_tlb_mm(tlb);
	struct folio *folio;
	struct page *page;
	int nr;

	page = vm_normal_page(vma, addr, ptent);
	if (!page) {
		/* We don't need up-to-date accessed/dirty bits. */
		ptep_get_and_clear_full(mm, addr, pte, tlb->fullmm);
		arch_check_zapped_pte(vma, ptent);
		tlb_remove_tlb_entry(tlb, pte, addr);
		if (userfaultfd_pte_wp(vma, ptent))
			*any_skipped = zap_install_uffd_wp_if_needed(vma, addr,
						pte, 1, details, ptent);
		ksm_might_unmap_zero_page(__mm_tlb_mm(tlb), ptent);
		return 1;
	}

	folio = page_folio(page);
	if (unlikely(!should_zap_folio(details, folio))) {
		*any_skipped = true;
		return 1;
	}

	/*
	 * Make sure that the common "small folio" case is as fast as possible
	 * by keeping the batching logic separate.
	 */
	if (unlikely(folio_test_large(folio) && max_nr != 1)) {
		nr = folio_pte_batch(folio, pte, ptent, max_nr);
		__mm_zap_present_folio_ptes(tlb, vma, folio, page, pte, ptent,
					    nr, addr, details, rss, force_flush,
					    force_break, any_skipped);
		return nr;
	}
	__mm_zap_present_folio_ptes(tlb, vma, folio, page, pte, ptent, 1, addr,
				    details, rss, force_flush, force_break,
				    any_skipped);
	return 1;
}

static inline int zap_nonpresent_ptes(struct mmu_gather *tlb,
		struct vm_area_struct *vma, pte_t *pte, pte_t ptent,
		unsigned int max_nr, unsigned long addr,
		struct zap_details *__safec_nullable details,
		int *__safec_counted_by(NR_MM_COUNTERS) rss,
		bool *any_skipped)
{
	softleaf_t entry;
	int nr = 1;

	*any_skipped = true;
	entry = softleaf_from_pte(ptent);
	if (softleaf_is_device_private(entry) ||
	    softleaf_is_device_exclusive(entry)) {
		struct page *page = softleaf_to_page(entry);
		struct folio *folio = page_folio(page);

		if (unlikely(!should_zap_folio(details, folio)))
			return 1;
		/*
		 * Both device private/exclusive mappings should only
		 * work with anonymous page so far, so we don't need to
		 * consider uffd-wp bit when zap. For more information,
		 * see zap_install_uffd_wp_if_needed().
		 */
		WARN_ON_ONCE(!folio_test_anon(folio));
		rss[mm_counter(folio)]--;
		folio_remove_rmap_pte(folio, page, vma);
		folio_put(folio);
	} else if (softleaf_is_swap(entry)) {
		/* Genuine swap entries, hence a private anon pages */
		if (!should_zap_cows(details))
			return 1;

		nr = swap_pte_batch(pte, max_nr, ptent);
		rss[MM_SWAPENTS] -= nr;
		swap_put_entries_direct(entry, nr);
	} else if (softleaf_is_migration(entry)) {
		struct folio *folio = softleaf_to_folio(entry);

		if (!should_zap_folio(details, folio))
			return 1;
		rss[mm_counter(folio)]--;
	} else if (softleaf_is_uffd_wp_marker(entry)) {
		/*
		 * For anon: always drop the marker; for file: only
		 * drop the marker if explicitly requested.
		 */
		if (!vma_is_anonymous(vma) && !zap_drop_markers(details))
			return 1;
	} else if (softleaf_is_guard_marker(entry)) {
		/*
		 * Ordinary zapping should not remove guard PTE
		 * markers. Only do so if we should remove PTE markers
		 * in general.
		 */
		if (!zap_drop_markers(details))
			return 1;
	} else if (softleaf_is_hwpoison(entry) ||
		   softleaf_is_poison_marker(entry)) {
		if (!should_zap_cows(details))
			return 1;
	} else {
		/* We should have covered all the swap entry types */
		pr_alert("unrecognized swap entry 0x%lx\n", entry.val);
		WARN_ON_ONCE(1);
	}
	clear_nonpresent_ptes(__safec_vma_mm(vma), addr, pte, nr);
	*any_skipped = zap_install_uffd_wp_if_needed(vma, addr, pte, nr, details, ptent);

	return nr;
}

static inline int do_zap_pte_range(struct mmu_gather *tlb,
				   struct vm_area_struct *vma, pte_t *pte,
				   unsigned long addr, unsigned long end,
				   struct zap_details *__safec_nullable details,
				   int *__safec_counted_by(NR_MM_COUNTERS) rss,
				   bool *force_flush, bool *force_break,
				   bool *any_skipped)
{
	pte_t ptent = ptep_get(pte);
	int max_nr = (end - addr) / PAGE_SIZE;
	int nr = 0;

	/* Skip all consecutive none ptes */
	if (pte_none(ptent)) {
		for (nr = 1; nr < max_nr; nr++) {
			ptent = ptep_get(__mm_pte_add(pte, nr));
			if (!pte_none(ptent))
				break;
		}
		max_nr -= nr;
		if (!max_nr)
			return nr;
		pte = __mm_pte_add(pte, nr);
		addr += nr * PAGE_SIZE;
	}

	if (pte_present(ptent))
		nr += zap_present_ptes(tlb, vma, pte, ptent, max_nr, addr,
				       details, rss, force_flush, force_break,
				       any_skipped);
	else
		nr += zap_nonpresent_ptes(tlb, vma, pte, ptent, max_nr, addr,
					  details, rss, any_skipped);

	return nr;
}

static bool pte_table_reclaim_possible(unsigned long start, unsigned long end,
		struct zap_details *__safec_nullable details)
{
	if (!IS_ENABLED(CONFIG_PT_RECLAIM))
		return false;
	/* Only zap if we are allowed to and cover the full page table. */
	return details && details->reclaim_pt && (end - start >= PMD_SIZE);
}

static bool zap_empty_pte_table(struct mm_struct *mm, pmd_t *pmd,
		spinlock_t *ptl, pmd_t *pmdval)
{
	spinlock_t *pml = pmd_lockptr(mm, pmd);

	if (ptl != pml && !spin_trylock(pml))
		return false;

	*pmdval = pmdp_get(pmd);
	pmd_clear(pmd);
	if (ptl != pml)
		spin_unlock(pml);
	return true;
}

static __always_inline bool
__mm_zap_empty_pte_table_unchecked(struct mm_struct *mm, pmd_t *pmd,
				   spinlock_t *_Unchecked ptl, pmd_t *pmdval)
{
	__unsafe {
		return zap_empty_pte_table(mm, pmd, ptl, pmdval);
	}
}

static bool zap_pte_table_if_empty(struct mm_struct *mm, pmd_t *pmd,
		unsigned long addr, pmd_t *pmdval)
{
	spinlock_t *pml;
	spinlock_t *_Unchecked __single ptl = NULL;
	pte_t *start_pte, *pte;
	int i;

	pml = pmd_lock(mm, pmd);
	start_pte = __mm_pte_offset_map_rw_nolock_unchecked(mm, pmd, addr,
							    pmdval, &ptl);
	if (!start_pte) {
		spin_unlock(pml);
		return false;
	}
	__mm_spin_lock_nested_if_diff(ptl, pml);

	for (i = 0, pte = __mm_forge_pte_bidi(start_pte, addr);
	     i < PTRS_PER_PTE; i++, pte++) {
		if (!pte_none(ptep_get(pte)))
			goto out_ptl;
	}
	pte_unmap(start_pte);

	pmd_clear(pmd);

	__mm_spin_unlock_if_diff(ptl, pml);
	spin_unlock(pml);
	return true;
out_ptl:
	__mm_pte_unmap_unlock_unchecked(start_pte, ptl);
	__mm_spin_unlock_if_diff(ptl, pml);
	return false;
}

static unsigned long zap_pte_range(struct mmu_gather *tlb,
				struct vm_area_struct *vma, pmd_t *pmd,
				unsigned long addr, unsigned long end,
				struct zap_details *__safec_nullable details)
{
	bool can_reclaim_pt = pte_table_reclaim_possible(addr, end, details);
	bool force_flush = false, force_break = false;
	struct mm_struct *mm;
	int rss[NR_MM_COUNTERS];
	spinlock_t *_Unchecked __single ptl = NULL;
	pte_t *start_pte;
	pte_t *pte;
	pmd_t pmdval = {};
	unsigned long start = addr;
	bool direct_reclaim = true;
	int nr;

retry:
	tlb_change_page_size(tlb, PAGE_SIZE);
	mm = __mm_tlb_mm(tlb);
	init_rss_vec(rss);
	start_pte = __mm_pte_offset_map_lock_unchecked(mm, pmd, addr, &ptl);
	if (!start_pte)
		return addr;
	pte = __mm_forge_pte_bidi(start_pte, addr);

	flush_tlb_batched_pending(mm);
	lazy_mmu_mode_enable();
	do {
		bool any_skipped = false;

		if (need_resched()) {
			direct_reclaim = false;
			break;
		}

		nr = do_zap_pte_range(tlb, vma, pte, addr, end, details, rss,
				      &force_flush, &force_break, &any_skipped);
		if (any_skipped)
			can_reclaim_pt = false;
		if (unlikely(force_break)) {
			addr += nr * PAGE_SIZE;
			direct_reclaim = false;
			break;
		}
	} while (pte += nr, addr += PAGE_SIZE * nr, addr != end);

	add_mm_rss_vec(__mm_tlb_mm(tlb), rss);
	lazy_mmu_mode_disable();

	/* Do the actual TLB flush before dropping ptl */
	if (force_flush) {
		tlb_flush_mmu_tlbonly(tlb);
		tlb_flush_rmaps(tlb, vma);
	}

	/*
	 * Fast path: try to hold the pmd lock and unmap the PTE page.
	 *
	 * If the pte lock was released midway (retry case), or if the attempt
	 * to hold the pmd lock failed, then we need to recheck all pte entries
	 * to ensure they are still none, thereby preventing the pte entries
	 * from being repopulated by another thread.
	 *
	 * Clear the PMD after the rmaps for the table have been removed, in case
	 * an incorrect mapcount is observed after unmapping the folio.
	 */
	if (can_reclaim_pt && direct_reclaim && addr == end)
		direct_reclaim = __mm_zap_empty_pte_table_unchecked(
			__mm_tlb_mm(tlb), pmd, ptl, &pmdval);
	__mm_pte_unmap_unlock_unchecked(start_pte, ptl);

	/*
	 * If we forced a TLB flush (either to release batched
	 * references or because we needed to flush dirty TLB
	 * entries before releasing the ptl), free the batched
	 * memory too. Come back again if we didn't do everything.
	 */
	if (force_flush)
		tlb_flush_mmu(tlb);

	if (addr != end) {
		cond_resched();
		force_flush = false;
		force_break = false;
		goto retry;
	}

	if (can_reclaim_pt) {
		mm = __mm_tlb_mm(tlb);
		if (direct_reclaim || zap_pte_table_if_empty(mm, pmd, start, &pmdval)) {
			pte_free_tlb(tlb, __mm_pmd_pgtable(&pmdval), start);
			mm_dec_nr_ptes(__mm_tlb_mm(tlb));
		}
	}

	return addr;
}

static inline unsigned long zap_pmd_range(struct mmu_gather *tlb,
				struct vm_area_struct *vma, pud_t *pud,
				unsigned long addr, unsigned long end,
				struct zap_details *__safec_nullable details)
{
	pmd_t *pmd;
	unsigned long next;

	pmd = __mm_forge_pmd_bidi(pmd_offset(pud, addr), addr);
	do {
		next = pmd_addr_end(addr, end);
		if (pmd_is_huge(*pmd)) {
			if (next - addr != HPAGE_PMD_SIZE)
				__split_huge_pmd(vma, pmd, addr, false);
			else if (zap_huge_pmd(tlb, vma, pmd, addr)) {
				addr = next;
				continue;
			}
			/* We already synchronized with concurrent zapping. */
			if (pmd_none(*pmd)) {
				addr = next;
				continue;
			}
			/* fall through */
		} else if (pmd_none(*pmd)) {
			if (__mm_zap_details_has_single_folio(details))
				sync_with_folio_pmd_zap(__mm_tlb_mm(tlb), pmd);
			addr = next;
			continue;
		}
		addr = zap_pte_range(tlb, vma, pmd, addr, next, details);
		if (addr != next)
			pmd--;
	} while (pmd++, cond_resched(), addr != end);

	return addr;
}

static inline unsigned long zap_pud_range(struct mmu_gather *tlb,
				struct vm_area_struct *vma, p4d_t *p4d,
				unsigned long addr, unsigned long end,
				struct zap_details *__safec_nullable details)
{
	pud_t *pud;
	unsigned long next;

	pud = __mm_forge_pud_bidi(pud_offset(p4d, addr), addr);
	do {
		next = pud_addr_end(addr, end);
		if (pud_trans_huge(*pud)) {
			if (next - addr != HPAGE_PUD_SIZE)
				split_huge_pud(vma, pud, addr);
			else if (zap_huge_pud(tlb, vma, pud, addr))
				goto next;
			/* fall through */
		}
		if (pud_none_or_clear_bad(pud))
			continue;
		next = zap_pmd_range(tlb, vma, pud, addr, next, details);
next:
		cond_resched();
	} while (pud++, addr = next, addr != end);

	return addr;
}

static inline unsigned long zap_p4d_range(struct mmu_gather *tlb,
				struct vm_area_struct *vma, pgd_t *pgd,
				unsigned long addr, unsigned long end,
				struct zap_details *__safec_nullable details)
{
	p4d_t *p4d;
	unsigned long next;

	p4d = __mm_forge_p4d_bidi(p4d_offset(pgd, addr), addr);
	do {
		next = p4d_addr_end(addr, end);
		if (p4d_none_or_clear_bad(p4d))
			continue;
		next = zap_pud_range(tlb, vma, p4d, addr, next, details);
	} while (p4d++, addr = next, addr != end);

	return addr;
}

static void __zap_vma_range(struct mmu_gather *tlb, struct vm_area_struct *vma,
		unsigned long start, unsigned long end,
		struct zap_details *__safec_nullable details)
{
	const bool reaping = details && details->reaping;

	VM_WARN_ON_ONCE(start >= end || !range_in_vma(vma, start, end));

	/* uprobe_munmap() might sleep, so skip it when reaping. */
	if (vma->vm_file && !reaping)
		uprobe_munmap(vma, start, end);

	if (unlikely(vma_is_hugetlb(vma))) {
		zap_flags_t zap_flags = details ? details->zap_flags : 0;

		VM_WARN_ON_ONCE(reaping);
		/*
		 * vm_file will be NULL when we fail early while instantiating
		 * a new mapping. In this case, no pages were mapped yet and
		 * there is nothing to do.
		 */
		if (!vma->vm_file)
			return;
		__unmap_hugepage_range(tlb, vma, start, end, NULL, zap_flags);
	} else {
		unsigned long next, addr = start;
		pgd_t *pgd;

		tlb_start_vma(tlb, vma);
		pgd = __mm_forge_pgd_bidi(pgd_offset(__safec_vma_mm(vma), addr), addr);
		do {
			next = pgd_addr_end(addr, end);
			if (pgd_none_or_clear_bad(pgd))
				continue;
			next = zap_p4d_range(tlb, vma, pgd, addr, next, details);
		} while (pgd++, addr = next, addr != end);
		tlb_end_vma(tlb, vma);
	}
}

/**
 * zap_vma_for_reaping - zap all page table entries in the vma without blocking
 * @vma: The vma to zap.
 *
 * Zap all page table entries in the vma without blocking for use by the oom
 * killer. Hugetlb vmas are not supported.
 *
 * Returns: 0 on success, -EBUSY if we would have to block.
 */
int zap_vma_for_reaping(struct vm_area_struct *vma)
{
	struct zap_details details = {
		.reaping = true,
	};
	struct mmu_notifier_range range;
	struct mmu_gather tlb;

	mmu_notifier_range_init(&range, MMU_NOTIFY_CLEAR, 0, __safec_vma_mm(vma),
				vma->vm_start, vma->vm_end);
	tlb_gather_mmu(&tlb, __safec_vma_mm(vma));
	if (mmu_notifier_invalidate_range_start_nonblock(&range)) {
		tlb_finish_mmu(&tlb);
		return -EBUSY;
	}
	__zap_vma_range(&tlb, vma, range.start, range.end, &details);
	mmu_notifier_invalidate_range_end(&range);
	tlb_finish_mmu(&tlb);
	return 0;
}

/**
 * unmap_vmas - unmap a range of memory covered by a list of vma's
 * @tlb: address of the caller's struct mmu_gather
 * @unmap: The unmap_desc
 *
 * Unmap all pages in the vma list.
 *
 * Only addresses between `start' and `end' will be unmapped.
 *
 * The VMA list must be sorted in ascending virtual address order.
 *
 * unmap_vmas() assumes that the caller will flush the whole unmapped address
 * range after unmap_vmas() returns.  So the only responsibility here is to
 * ensure that any thus-far unmapped pages are flushed before unmap_vmas()
 * drops the lock and schedules.
 */
void unmap_vmas(struct mmu_gather *tlb, struct unmap_desc *unmap)
{
	struct vm_area_struct *vma;
	struct mmu_notifier_range range;
	struct zap_details details = {
		.zap_flags = ZAP_FLAG_DROP_MARKER | ZAP_FLAG_UNMAP,
	};

	vma = __mm_unmap_first(unmap);
	mmu_notifier_range_init(&range, MMU_NOTIFY_UNMAP, 0, __safec_vma_mm(vma),
				unmap->vma_start, unmap->vma_end);
	mmu_notifier_invalidate_range_start(&range);
	do {
		unsigned long start = max(vma->vm_start, unmap->vma_start);
		unsigned long end = min(vma->vm_end, unmap->vma_end);

		hugetlb_zap_begin(vma, &start, &end);
		__zap_vma_range(tlb, vma, start, end, &details);
		hugetlb_zap_end(vma, &details);
		vma = __mm_mas_find_vma(__mm_unmap_mas(unmap), unmap->tree_end - 1);
	} while (vma);
	mmu_notifier_invalidate_range_end(&range);
}

/**
 * zap_vma_range_batched - zap page table entries in a vma range
 * @tlb: pointer to the caller's struct mmu_gather
 * @vma: the vma covering the range to zap
 * @address: starting address of the range to zap
 * @size: number of bytes to zap
 * @details: details specifying zapping behavior
 *
 * @tlb must not be NULL. The provided address range must be fully
 * contained within @vma. If @vma is for hugetlb, @tlb is flushed and
 * re-initialized by this function.
 *
 * If @details is NULL, this function will zap all page table entries.
 */
void zap_vma_range_batched(struct mmu_gather *tlb,
		struct vm_area_struct *vma, unsigned long address,
		unsigned long size,
		struct zap_details *__safec_nullable details)
{
	const unsigned long end = address + size;
	struct mmu_notifier_range range;

	VM_WARN_ON_ONCE(!tlb || __mm_tlb_mm(tlb) != __safec_vma_mm(vma));

	if (unlikely(!size))
		return;

	mmu_notifier_range_init(&range, MMU_NOTIFY_CLEAR, 0, __safec_vma_mm(vma),
				address, end);
	hugetlb_zap_begin(vma, &range.start, &range.end);
	update_hiwater_rss(__safec_vma_mm(vma));
	mmu_notifier_invalidate_range_start(&range);
	/*
	 * unmap 'address-end' not 'range.start-range.end' as range
	 * could have been expanded for hugetlb pmd sharing.
	 */
	__zap_vma_range(tlb, vma, address, end, details);
	mmu_notifier_invalidate_range_end(&range);
	if (vma_is_hugetlb(vma)) {
		/*
		 * flush tlb and free resources before hugetlb_zap_end(), to
		 * avoid concurrent page faults' allocation failure.
		 */
		tlb_finish_mmu(tlb);
#ifdef CONFIG_HUGETLB_PAGE
		hugetlb_zap_end(vma, details);
#endif
		tlb_gather_mmu(tlb, __safec_vma_mm(vma));
	}
}

/**
 * zap_vma_range - zap all page table entries in a vma range
 * @vma: the vma covering the range to zap
 * @address: starting address of the range to zap
 * @size: number of bytes to zap
 *
 * The provided address range must be fully contained within @vma.
 */
void zap_vma_range(struct vm_area_struct *vma, unsigned long address,
		unsigned long size)
{
	struct mmu_gather tlb;

	tlb_gather_mmu(&tlb, __safec_vma_mm(vma));
	zap_vma_range_batched(&tlb, vma, address, size, NULL);
	tlb_finish_mmu(&tlb);
}

/**
 * zap_special_vma_range - zap all page table entries in a VMA which is not
 * mm-managed
 * @vma: the vma covering the range to zap
 * @address: starting address of the range to zap
 * @size: number of bytes to zap
 *
 * This function does nothing when the provided address range is not fully
 * contained in @vma, or when @vma is mm-managed.
 */
void zap_special_vma_range(struct vm_area_struct *vma, unsigned long address,
		unsigned long size)
{
	if (!range_in_vma(vma, address, address + size) ||
	   vma_is_mm_managed(vma))
		return;

	zap_vma_range(vma, address, size);
}
EXPORT_SYMBOL_GPL(zap_special_vma_range);

static pmd_t *__safec_nullable walk_to_pmd(struct mm_struct *mm, unsigned long addr)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	pgd = pgd_offset(mm, addr);
	p4d = p4d_alloc(mm, pgd, addr);
	if (!p4d)
		return NULL;
	pud = pud_alloc(mm, p4d, addr);
	if (!pud)
		return NULL;
	pmd = pmd_alloc(mm, pud, addr);
	if (!pmd)
		return NULL;

	VM_BUG_ON(pmd_trans_huge(*pmd));
	return pmd;
}

pte_t *__safec_nullable get_locked_pte(struct mm_struct *mm, unsigned long addr,
		      spinlock_t *_Unchecked *ptl)
{
	pmd_t *pmd = walk_to_pmd(mm, addr);

	if (!pmd)
		return NULL;
	return __mm_pte_alloc_map_lock(mm, pmd, addr, ptl);
}

__unsafe static __always_inline bool
__mm_vma_has_pfn_mkwrite(const struct vm_area_struct *vma)
{
	return vma->vm_ops && vma->vm_ops->pfn_mkwrite;
}

static bool vm_mixed_zeropage_allowed(struct vm_area_struct *vma)
{
	VM_WARN_ON_ONCE(vma->vm_flags & VM_PFNMAP);
	/*
	 * Whoever wants to forbid the zeropage after some zeropages
	 * might already have been mapped has to scan the page tables and
	 * bail out on any zeropages. Zeropages in COW mappings can
	 * be unshared using FAULT_FLAG_UNSHARE faults.
	 */
	if (mm_forbids_zeropage(__safec_vma_mm(vma)))
		return false;
	/* zeropages in COW mappings are common and unproblematic. */
	if (vma_is_cow_mapping(vma))
		return true;
	/* Mappings that do not allow for writable PTEs are unproblematic. */
	if (!(vma->vm_flags & (VM_WRITE | VM_MAYWRITE)))
		return true;
	/*
	 * Why not allow any VMA that has vm_ops->pfn_mkwrite? GUP could
	 * find the shared zeropage and longterm-pin it, which would
	 * be problematic as soon as the zeropage gets replaced by a different
	 * page due to vma->vm_ops->pfn_mkwrite, because what's mapped would
	 * now differ to what GUP looked up. FSDAX is incompatible to
	 * FOLL_LONGTERM and VM_IO is incompatible to GUP completely (see
	 * check_vma_flags).
	 */
	return __mm_vma_has_pfn_mkwrite(vma) &&
	       (__mm_vma_is_fsdax(vma) || vma->vm_flags & VM_IO);
}

static int validate_page_before_insert(struct vm_area_struct *vma,
				       struct page *page)
{
	struct folio *folio = page_folio(page);

	if (!folio_ref_count(folio))
		return -EINVAL;
	if (unlikely(is_zero_folio(folio))) {
		if (!vm_mixed_zeropage_allowed(vma))
			return -EINVAL;
		return 0;
	}
	if (folio_test_anon(folio) || page_has_type(page))
		return -EINVAL;
	flush_dcache_folio(folio);
	return 0;
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
__mm_folio_add_file_rmap_pte_wrap(struct folio *folio, unsigned long page_off,
				  struct vm_area_struct *vma)
{
	folio_add_file_rmap_pte(folio, __mm_folio_page(folio, page_off), vma);
}
#else
#define __mm_folio_add_file_rmap_pte_wrap(folio, off, vma) \
	folio_add_file_rmap_pte((folio), folio_page((folio), (off)), (vma))
#endif

static int insert_page_into_pte_locked(struct vm_area_struct *vma, pte_t *pte,
				unsigned long addr, struct page *page,
				pgprot_t prot, bool mkwrite)
{
	struct folio *folio = page_folio(page);
	pte_t pteval = ptep_get(pte);

	if (!pte_none(pteval)) {
		if (!mkwrite)
			return -EBUSY;

		/* see insert_pfn(). */
		if (pte_pfn(pteval) != page_to_pfn(page)) {
			WARN_ON_ONCE(!is_zero_pfn(pte_pfn(pteval)));
			return -EFAULT;
		}
		pteval = maybe_mkwrite(pteval, vma);
		pteval = pte_mkyoung(pteval);
		if (ptep_set_access_flags(vma, addr, pte, pteval, 1))
			update_mmu_cache(vma, addr, pte);
		return 0;
	}

	/* Ok, finally just insert the thing.. */
	pteval = mk_pte(page, prot);
	if (unlikely(is_zero_folio(folio))) {
		pteval = pte_mkspecial(pteval);
	} else {
		if (unlikely(folio_ref_count_over_limit(folio)))
			return -EOVERFLOW;
		folio_get(folio);
		pteval = mk_pte(page, prot);
		if (mkwrite) {
			pteval = pte_mkyoung(pteval);
			pteval = maybe_mkwrite(pte_mkdirty(pteval), vma);
		}
		inc_mm_counter(__safec_vma_mm(vma), mm_counter_file(folio));
		__mm_folio_add_file_rmap_pte_wrap(folio,
			page_to_pfn(page) - folio_pfn(folio), vma);
	}
	set_pte_at(__safec_vma_mm(vma), addr, pte, pteval);
	return 0;
}

__unsafe static __always_inline spinlock_t *
__mm_spinlock_checked(spinlock_t *_Unchecked ptl)
{
	return __unsafe_forge_single(spinlock_t *, ptl);
}

static __always_inline pte_t *__safec_nullable
__mm_get_locked_pte(struct mm_struct *_Unchecked mm, unsigned long addr,
		    spinlock_t *_Unchecked __safec_nullable *ptl)
{
	__unsafe {
		return get_locked_pte(mm, addr, ptl);
	}
}

__unsafe static __always_inline int
__mm_validate_page_before_insert(const struct vm_area_struct *_Unchecked vma,
				 struct page *page)
{
	return validate_page_before_insert((struct vm_area_struct *)vma, page);
}

__unsafe static __always_inline int
__mm_insert_page_pte_locked(const struct vm_area_struct *_Unchecked vma,
			    pte_t *_Unchecked pte,
			    unsigned long addr, struct page *page,
			    pgprot_t prot, bool mkwrite)
{
	return insert_page_into_pte_locked((struct vm_area_struct *)vma, pte,
					   addr, page, prot, mkwrite);
}

static int insert_page(struct vm_area_struct *vma, unsigned long addr,
			struct page *page, pgprot_t prot, bool mkwrite)
{
	int retval;
	pte_t *pte;
	spinlock_t *_Unchecked __single ptl = NULL;

	retval = validate_page_before_insert(vma, page);
	if (retval)
		goto out;
	retval = -ENOMEM;
	pte = __mm_get_locked_pte(__safec_vma_mm(vma), addr, &ptl);
	if (!pte)
		goto out;
	retval = __mm_insert_page_pte_locked(vma, pte, addr, page, prot,
					     mkwrite);
	__mm_pte_unmap_unlock_unchecked(pte, ptl);
out:
	return retval;
}

static int insert_page_in_batch_locked(const struct vm_area_struct *vma,
					 pte_t *_Unchecked pte,
					 unsigned long addr, struct page *page,
					 pgprot_t prot)
{
	int err;

	err = __mm_validate_page_before_insert(vma, page);
	if (err)
		return err;
	return __mm_insert_page_pte_locked(vma, pte, addr, page, prot, false);
}

/* insert_pages() amortizes the cost of spinlock operations
 * when inserting pages in a loop.
 */
static int insert_pages(struct vm_area_struct *vma, unsigned long addr,
			struct page *_Unchecked *pages, unsigned long *num, pgprot_t prot)
{
	pmd_t *pmd = NULL;
	pte_t *start_pte, *pte;
	spinlock_t *_Unchecked __single pte_lock = NULL;
	struct mm_struct *const mm = __safec_vma_mm(vma);
	unsigned long curr_page_idx = 0;
	unsigned long remaining_pages_total = *num;
	unsigned long total_pages = remaining_pages_total;
	unsigned long pages_to_write_in_pmd;
	int err = 0;
more:
	pmd = walk_to_pmd(mm, addr);
	if (!pmd) {
		err = -ENOMEM;
		goto out;
	}

	pages_to_write_in_pmd = min_t(unsigned long,
		remaining_pages_total, PTRS_PER_PTE - pte_index(addr));

	/* Allocate the PTE if necessary; takes PMD lock once only. */
	if (__mm_pte_alloc_unchecked(mm, pmd)) {
		err = -ENOMEM;
		goto out;
	}

	while (pages_to_write_in_pmd) {
		int pte_idx = 0;
		const int batch_size = min_t(int, pages_to_write_in_pmd, 8);

		start_pte = __mm_pte_offset_map_lock_unchecked(mm, pmd, addr,
							       &pte_lock);
		if (!start_pte) {
			err = -EFAULT;
			goto out;
		}
		for (pte = __mm_forge_pte_bidi(start_pte, addr);
		     pte_idx < batch_size; ++pte, ++pte_idx) {
			err = insert_page_in_batch_locked(vma, pte, addr,
					__mm_page_arr_get(pages, total_pages, curr_page_idx),
					prot);
			if (unlikely(err)) {
				__mm_pte_unmap_unlock_unchecked(start_pte,
								pte_lock);
				remaining_pages_total -= pte_idx;
				goto out;
			}
			addr += PAGE_SIZE;
			++curr_page_idx;
		}
		__mm_pte_unmap_unlock_unchecked(start_pte, pte_lock);
		pages_to_write_in_pmd -= batch_size;
		remaining_pages_total -= batch_size;
	}
	if (remaining_pages_total)
		goto more;
out:
	*num = remaining_pages_total;
	return err;
}

int vm_insert_pages(struct vm_area_struct *vma, unsigned long addr,
			struct page *_Unchecked *pages, unsigned long *num)
{
	const unsigned long nr_pages = *num;
	const unsigned long end = addr + PAGE_SIZE * nr_pages;

	if (!range_in_vma(vma, addr, end))
		return -EFAULT;
	if (!vma_test(vma, VMA_MIXEDMAP_BIT)) {
		mmap_assert_write_locked(__safec_vma_mm(vma));
		VM_WARN_ON_ONCE(vma_test(vma, VMA_PFNMAP_BIT));
		vma_start_write(vma);
		vma_set_flags(vma, VMA_MIXEDMAP_BIT);
	}
	/* Defer page refcount checking till we're about to map that page. */
	return insert_pages(vma, addr, pages, num, vma->vm_page_prot);
}
EXPORT_SYMBOL(vm_insert_pages);

static void __map_kernel_pages_prepare(struct vm_area_desc *desc)
{
	if (vma_desc_test(desc, VMA_MIXEDMAP_BIT))
		return;

	mmap_assert_write_locked(__mm_desc_mm(desc));
	VM_WARN_ON_ONCE(vma_desc_test(desc, VMA_PFNMAP_BIT));
	vma_desc_set_flags(desc, VMA_MIXEDMAP_BIT);
}

int map_kernel_pages_prepare(struct vm_area_desc *desc)
{
	const struct mmap_action *action = &desc->action;
	const unsigned long addr = __mm_action_map_kernel_start(action);
	unsigned long nr_pages, end;

	__map_kernel_pages_prepare(desc);

	nr_pages = __mm_action_map_kernel_nr_pages(&desc->action);
	end = addr + PAGE_SIZE * nr_pages;
	if (!range_in_vma_desc(desc, addr, end))
		return -EFAULT;

	return 0;
}

__unsafe static __always_inline int
__mm_insert_action_kernel_pages(struct vm_area_struct *vma,
				const struct mmap_action *a,
				unsigned long *nr_pages)
{
	return insert_pages(vma, a->map_kernel.start,
			    (struct page *_Unchecked *)a->map_kernel.pages,
			    nr_pages, vma->vm_page_prot);
}

__unsafe static __always_inline int
__mm_insert_discontig_page_arr(struct vm_area_struct *vma,
			       struct discontig_kernel_page_state *s,
			       unsigned long *nr_pages)
{
	return insert_pages(vma, s->addr,
			    (struct page *_Unchecked *)s->__page_arr,
			    nr_pages, vma->vm_page_prot);
}

int map_kernel_pages_complete(struct vm_area_struct *vma,
			      struct mmap_action *action)
{
	unsigned long nr_pages;

	nr_pages = __mm_action_map_kernel_nr_pages(action);
	return __mm_insert_action_kernel_pages(vma, action, &nr_pages);
}

int map_discontig_kernel_pages_prepare(struct vm_area_desc *desc)
{
	const struct mmap_action *action = &desc->action;
	const struct discontig_kernel_page_ops *ops =
		__mm_action_discontig_ops(action);

	/* At minimum need to be able to get pages. */
	if (WARN_ON_ONCE(!__mm_discontig_ops_has_get(ops)))
		return -EINVAL;

	__map_kernel_pages_prepare(desc);
	return 0;
}

static int apply_discontig_action(struct vm_area_struct *vma,
		struct discontig_kernel_page_state *state)
{
	unsigned long nr_pages = state->__nr_pages;
	unsigned long addr = state->addr;
	unsigned long i;

	if (state->action == DISCONTIG_KERNEL_PAGE_MAP_PAGES)
		return __mm_insert_discontig_page_arr(vma, state, &nr_pages);

	VM_WARN_ON_ONCE(state->action != DISCONTIG_KERNEL_PAGE_MAP_CONTIG_PAGES);
	/* Contiguous pages - have to iterate through each one. */
	{
		struct page *__bidi_indexable base =
			__mm_discontig_state_pages(state, nr_pages);
		for (i = 0; i < nr_pages; i++, addr += PAGE_SIZE) {
			struct page *page = &base[i];
			int err;

			err = insert_page(vma, addr, page, vma->vm_page_prot,
					/*mkwrite=*/false);
			if (err)
				return err;
		}
	}
	return 0;
}

int map_discontig_kernel_pages_complete(struct vm_area_struct *vma,
					struct mmap_action *action)
{
	const struct discontig_kernel_page_ops *ops =
		__mm_action_discontig_ops(action);
	struct discontig_kernel_page_state state = {
		.start = vma->vm_start,
		.end = vma->vm_end,
		.addr = vma->vm_start,
		.pgoff = vma->vm_pgoff,
		.nr_pages_mapped = 0,
		.nr_pages_remain = vma_pages(vma),
	};
	int err = 0;

	if (!__mm_discontig_ops_has_get(ops))
		return -EINVAL;
	__mm_discontig_init_state(&state, vma, action);
	err = __mm_discontig_ops_init(ops, vma, &state);
	if (err)
		return err;

	do {
		unsigned long end, pgoff_end;
		unsigned long nr_pages;

		/* Default to abort. */
		state.action = DISCONTIG_KERNEL_PAGE_ABORT;
		err = __mm_discontig_ops_get(ops, &state);
		if (err || state.action == DISCONTIG_KERNEL_PAGE_ABORT)
			return err;
		nr_pages = state.__nr_pages;

		if (!nr_pages || nr_pages > state.nr_pages_remain)
			return -EINVAL;
		end = state.addr + PAGE_SIZE * nr_pages;
		pgoff_end = state.pgoff + nr_pages;

		err = apply_discontig_action(vma, &state);
		if (err)
			return err;

		state.addr = end;
		state.pgoff = pgoff_end;
		state.nr_pages_mapped += nr_pages;
		state.nr_pages_remain -= nr_pages;
	} while (state.addr < vma->vm_end);

	return 0;
}

/**
 * vm_insert_page - insert single page into user vma
 * @vma: user vma to map to
 * @addr: target user address of this page
 * @page: source kernel page
 *
 * This allows drivers to insert individual pages they've allocated
 * into a user vma. The zeropage is supported in some VMAs,
 * see vm_mixed_zeropage_allowed().
 *
 * The page has to be a nice clean _individual_ kernel allocation.
 * If you allocate a compound page, you need to have marked it as
 * such (__GFP_COMP), or manually just split the page up yourself
 * (see split_page()).
 *
 * NOTE! Traditionally this was done with "remap_pfn_range()" which
 * took an arbitrary page protection parameter. This doesn't allow
 * that. Your vma protection will have to be set up correctly, which
 * means that if you want a shared writable mapping, you'd better
 * ask for a shared writable mapping!
 *
 * The page does not need to be reserved.
 *
 * Usually this function is called from f_op->mmap() handler
 * under mm->mmap_lock write-lock, so it can change vma->vm_flags.
 * Caller must set VM_MIXEDMAP on vma if it wants to call this
 * function from other places, for example from page-fault handler.
 *
 * Return: %0 on success, negative error code otherwise.
 */
int vm_insert_page(struct vm_area_struct *vma, unsigned long addr,
			struct page *page)
{
	if (addr < vma->vm_start || addr >= vma->vm_end)
		return -EFAULT;
	if (!vma_test(vma, VMA_MIXEDMAP_BIT)) {
		mmap_assert_write_locked(__safec_vma_mm(vma));
		VM_WARN_ON_ONCE(vma_test(vma, VMA_PFNMAP_BIT));
		vma_start_write(vma);
		vma_set_flags(vma, VMA_MIXEDMAP_BIT);
	}
	return insert_page(vma, addr, page, vma->vm_page_prot, false);
}
EXPORT_SYMBOL(vm_insert_page);

/*
 * __vm_map_pages - maps range of kernel pages into user vma
 * @vma: user vma to map to
 * @pages: pointer to array of source kernel pages
 * @num: number of pages in page array
 * @offset: user's requested vm_pgoff
 *
 * This allows drivers to map range of kernel pages into a user vma.
 * The zeropage is supported in some VMAs, see
 * vm_mixed_zeropage_allowed().
 *
 * Return: 0 on success and error code otherwise.
 */
__unsafe static __always_inline int
__mm_vm_insert_pages_offset(struct vm_area_struct *vma, unsigned long uaddr,
			    struct page *_Unchecked *pages, unsigned long num,
			    unsigned long offset, unsigned long *count)
{
	struct page *_Unchecked *__bidi_indexable page_arr =
		__unsafe_forge_bidi_indexable(struct page *_Unchecked *,
					      pages,
					      num * sizeof(struct page *));
	return vm_insert_pages(vma, uaddr, page_arr + offset, count);
}

static int __vm_map_pages(struct vm_area_struct *vma, struct page *_Unchecked *pages,
				unsigned long num, unsigned long offset)
{
	unsigned long count = vma_pages(vma);
	unsigned long uaddr = vma->vm_start;

	/* Fail if the user requested offset is beyond the end of the object */
	if (offset >= num)
		return -ENXIO;

	/* Fail if the user requested size exceeds available object size */
	if (count > num - offset)
		return -ENXIO;

	return __mm_vm_insert_pages_offset(vma, uaddr, pages, num, offset, &count);
}

/**
 * vm_map_pages - maps range of kernel pages starts with non zero offset
 * @vma: user vma to map to
 * @pages: pointer to array of source kernel pages
 * @num: number of pages in page array
 *
 * Maps an object consisting of @num pages, catering for the user's
 * requested vm_pgoff
 *
 * If we fail to insert any page into the vma, the function will return
 * immediately leaving any previously inserted pages present.  Callers
 * from the mmap handler may immediately return the error as their caller
 * will destroy the vma, removing any successfully inserted pages. Other
 * callers should make their own arrangements for calling unmap_region().
 *
 * Context: Process context. Called by mmap handlers.
 * Return: 0 on success and error code otherwise.
 */
int vm_map_pages(struct vm_area_struct *vma, struct page *_Unchecked *pages,
				unsigned long num)
{
	return __vm_map_pages(vma, pages, num, vma_start_pgoff(vma));
}
EXPORT_SYMBOL(vm_map_pages);

/**
 * vm_map_pages_zero - map range of kernel pages starts with zero offset
 * @vma: user vma to map to
 * @pages: pointer to array of source kernel pages
 * @num: number of pages in page array
 *
 * Similar to vm_map_pages(), except that it explicitly sets the offset
 * to 0. This function is intended for the drivers that did not consider
 * vm_pgoff.
 *
 * Context: Process context. Called by mmap handlers.
 * Return: 0 on success and error code otherwise.
 */
int vm_map_pages_zero(struct vm_area_struct *vma, struct page *_Unchecked *pages,
				unsigned long num)
{
	return __vm_map_pages(vma, pages, num, 0);
}
EXPORT_SYMBOL(vm_map_pages_zero);

static __always_inline void
__mm_ptep_mkwrite_and_update(struct vm_area_struct *vma, unsigned long addr,
			     pte_t *_Unchecked pte, pte_t entry)
{
	__unsafe {
		entry = maybe_mkwrite(pte_mkdirty(entry), vma);
		if (ptep_set_access_flags(vma, addr, pte, entry, 1))
			update_mmu_cache(vma, addr, pte);
	}
}

static vm_fault_t insert_pfn(struct vm_area_struct *vma, unsigned long addr,
			unsigned long pfn, pgprot_t prot, bool mkwrite)
{
	struct mm_struct *mm = __safec_vma_mm(vma);
	pte_t *pte, entry;
	spinlock_t *_Unchecked __single ptl = NULL;

	pte = __mm_get_locked_pte(mm, addr, &ptl);
	if (!pte)
		return VM_FAULT_OOM;
	entry = ptep_get(pte);
	if (!pte_none(entry)) {
		if (mkwrite) {
			/*
			 * For read faults on private mappings the PFN passed
			 * in may not match the PFN we have mapped if the
			 * mapped PFN is a writeable COW page.  In the mkwrite
			 * case we are creating a writable PTE for a shared
			 * mapping and we expect the PFNs to match. If they
			 * don't match, we are likely racing with block
			 * allocation and mapping invalidation so just skip the
			 * update.
			 */
			if (pte_pfn(entry) != pfn) {
				WARN_ON_ONCE(!is_zero_pfn(pte_pfn(entry)));
				goto out_unlock;
			}
			entry = pte_mkyoung(entry);
			__mm_ptep_mkwrite_and_update(vma, addr, pte, entry);
		}
		goto out_unlock;
	}

	/* Ok, finally just insert the thing.. */
	entry = pte_mkspecial(pfn_pte(pfn, prot));

	if (mkwrite) {
		entry = pte_mkyoung(entry);
		entry = maybe_mkwrite(pte_mkdirty(entry), vma);
	}

	set_pte_at(__safec_vma_mm(vma), addr, pte, entry);
	update_mmu_cache(vma, addr, pte); /* XXX: why not for insert_page? */

out_unlock:
	__mm_pte_unmap_unlock_unchecked(pte, ptl);
	return VM_FAULT_NOPAGE;
}

/**
 * vmf_insert_pfn_prot - insert single pfn into user vma with specified pgprot
 * @vma: user vma to map to
 * @addr: target user address of this page
 * @pfn: source kernel pfn
 * @pgprot: pgprot flags for the inserted page
 *
 * This is exactly like vmf_insert_pfn(), except that it allows drivers
 * to override pgprot on a per-page basis.
 *
 * This only makes sense for IO mappings, and it makes no sense for
 * COW mappings.  In general, using multiple vmas is preferable;
 * vmf_insert_pfn_prot should only be used if using multiple VMAs is
 * impractical.
 *
 * pgprot typically only differs from @vma->vm_page_prot when drivers set
 * caching- and encryption bits different than those of @vma->vm_page_prot,
 * because the caching- or encryption mode may not be known at mmap() time.
 *
 * This is ok as long as @vma->vm_page_prot is not used by the core vm
 * to set caching and encryption bits for those vmas (except for COW pages).
 * This is ensured by core vm only modifying these page table entries using
 * functions that don't touch caching- or encryption bits, using pte_modify()
 * if needed. (See for example mprotect()).
 *
 * Also when new page-table entries are created, this is only done using the
 * fault() callback, and never using the value of vma->vm_page_prot,
 * except for page-table entries that point to anonymous pages as the result
 * of COW.
 *
 * Context: Process context.  May allocate using %GFP_KERNEL.
 * Return: vm_fault_t value.
 */
vm_fault_t vmf_insert_pfn_prot(struct vm_area_struct *vma, unsigned long addr,
			unsigned long pfn, pgprot_t pgprot)
{
	/*
	 * Technically, architectures with pte_special can avoid all these
	 * restrictions (same for remap_pfn_range).  However we would like
	 * consistency in testing and feature parity among all, so we should
	 * try to keep these invariants in place for everybody.
	 */
	__mm_bug_on(!(vma->vm_flags & (VM_PFNMAP|VM_MIXEDMAP)));
	__mm_bug_on((vma->vm_flags & (VM_PFNMAP|VM_MIXEDMAP)) ==
						(VM_PFNMAP|VM_MIXEDMAP));
	__mm_bug_on((vma->vm_flags & VM_PFNMAP) && vma_is_cow_mapping(vma));
	__mm_bug_on((vma->vm_flags & VM_MIXEDMAP) && pfn_valid(pfn));

	if (unlikely(is_zero_pfn(pfn)))
		return VM_FAULT_SIGBUS;

	if (addr < vma->vm_start || addr >= vma->vm_end)
		return VM_FAULT_SIGBUS;

	if (!pfn_modify_allowed(pfn, pgprot))
		return VM_FAULT_SIGBUS;

	pfnmap_setup_cachemode_pfn(pfn, &pgprot);

	return insert_pfn(vma, addr, pfn, pgprot, false);
}
EXPORT_SYMBOL(vmf_insert_pfn_prot);

/**
 * vmf_insert_pfn - insert single pfn into user vma
 * @vma: user vma to map to
 * @addr: target user address of this page
 * @pfn: source kernel pfn
 *
 * Similar to vm_insert_page, this allows drivers to insert individual pages
 * they've allocated into a user vma. Same comments apply.
 *
 * This function should only be called from a vm_ops->fault handler, and
 * in that case the handler should return the result of this function.
 *
 * vma cannot be a COW mapping.
 *
 * As this is called only for pages that do not currently exist, we
 * do not need to flush old virtual caches or the TLB.
 *
 * Context: Process context.  May allocate using %GFP_KERNEL.
 * Return: vm_fault_t value.
 */
vm_fault_t vmf_insert_pfn(struct vm_area_struct *vma, unsigned long addr,
			unsigned long pfn)
{
	return vmf_insert_pfn_prot(vma, addr, pfn, vma->vm_page_prot);
}
EXPORT_SYMBOL(vmf_insert_pfn);

static bool vm_mixed_ok(struct vm_area_struct *vma, unsigned long pfn,
			bool mkwrite)
{
	if (unlikely(is_zero_pfn(pfn)) &&
	    (mkwrite || !vm_mixed_zeropage_allowed(vma)))
		return false;
	/* these checks mirror the abort conditions in vm_normal_page */
	if (vma->vm_flags & VM_MIXEDMAP)
		return true;
	if (is_zero_pfn(pfn))
		return true;
	return false;
}

static vm_fault_t __vm_insert_mixed(struct vm_area_struct *vma,
		unsigned long addr, unsigned long pfn, bool mkwrite)
{
	pgprot_t pgprot = vma->vm_page_prot;
	int err;

	if (!vm_mixed_ok(vma, pfn, mkwrite))
		return VM_FAULT_SIGBUS;

	if (addr < vma->vm_start || addr >= vma->vm_end)
		return VM_FAULT_SIGBUS;

	pfnmap_setup_cachemode_pfn(pfn, &pgprot);

	if (!pfn_modify_allowed(pfn, pgprot))
		return VM_FAULT_SIGBUS;

	/*
	 * If we don't have pte special, then we have to use the pfn_valid()
	 * based VM_MIXEDMAP scheme (see vm_normal_page), and thus we *must*
	 * refcount the page if pfn_valid is true (hence insert_page rather
	 * than insert_pfn).  If a zero_pfn were inserted into a VM_MIXEDMAP
	 * without pte special, it would there be refcounted as a normal page.
	 */
	if (!IS_ENABLED(CONFIG_ARCH_HAS_PTE_SPECIAL) && pfn_valid(pfn)) {
		struct page *page;

		/*
		 * At this point we are committed to insert_page()
		 * regardless of whether the caller specified flags that
		 * result in pfn_t_has_page() == false.
		 */
		page = __mm_mem_pfn_to_page(pfn);
		err = insert_page(vma, addr, page, pgprot, mkwrite);
	} else {
		return insert_pfn(vma, addr, pfn, pgprot, mkwrite);
	}

	if (err == -ENOMEM)
		return VM_FAULT_OOM;
	if (err < 0 && err != -EBUSY)
		return VM_FAULT_SIGBUS;

	return VM_FAULT_NOPAGE;
}

vm_fault_t vmf_insert_page_mkwrite(struct vm_fault *vmf, struct page *page,
			bool write)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	pgprot_t pgprot = vma->vm_page_prot;
	unsigned long addr = vmf->address;
	int err;

	if (addr < vma->vm_start || addr >= vma->vm_end)
		return VM_FAULT_SIGBUS;

	err = insert_page(vma, addr, page, pgprot, write);
	if (err == -ENOMEM)
		return VM_FAULT_OOM;
	if (err < 0 && err != -EBUSY)
		return VM_FAULT_SIGBUS;

	return VM_FAULT_NOPAGE;
}
EXPORT_SYMBOL_GPL(vmf_insert_page_mkwrite);

vm_fault_t vmf_insert_mixed(struct vm_area_struct *vma, unsigned long addr,
		unsigned long pfn)
{
	return __vm_insert_mixed(vma, addr, pfn, false);
}
EXPORT_SYMBOL(vmf_insert_mixed);

/*
 *  If the insertion of PTE failed because someone else already added a
 *  different entry in the mean time, we treat that as success as we assume
 *  the same entry was actually inserted.
 */
vm_fault_t vmf_insert_mixed_mkwrite(struct vm_area_struct *vma,
		unsigned long addr, unsigned long pfn)
{
	return __vm_insert_mixed(vma, addr, pfn, true);
}

/*
 * maps a range of physical memory into the requested pages. the old
 * mappings are removed. any references to nonexistent pages results
 * in null mappings (currently treated as "copy-on-access")
 */
static int remap_pte_range(struct mm_struct *mm, pmd_t *pmd,
			unsigned long addr, unsigned long end,
			unsigned long pfn, pgprot_t prot)
{
	pte_t *pte, *mapped_pte;
	spinlock_t *_Unchecked __single ptl = NULL;
	int err = 0;

	if (__mm_pte_alloc_unchecked(mm, pmd))
		return -ENOMEM;
	mapped_pte = __mm_pte_offset_map_lock_unchecked(mm, pmd, addr, &ptl);
	if (!mapped_pte)
		return -ENOMEM;
	pte = __mm_forge_pte_bidi(mapped_pte, addr);
	lazy_mmu_mode_enable();
	do {
		__mm_bug_on(!pte_none(ptep_get(pte)));
		if (!pfn_modify_allowed(pfn, prot)) {
			err = -EACCES;
			break;
		}
		__mm_set_pte_at_unchecked(mm, addr, pte,
					  pte_mkspecial(pfn_pte(pfn, prot)));
		pfn++;
	} while (pte++, addr += PAGE_SIZE, addr != end);
	lazy_mmu_mode_disable();
	__mm_pte_unmap_unlock_unchecked(mapped_pte, ptl);
	return err;
}

static inline int remap_pmd_range(struct mm_struct *mm, pud_t *pud,
			unsigned long addr, unsigned long end,
			unsigned long pfn, pgprot_t prot)
{
	pmd_t *pmd;
	unsigned long next;
	int err;

	pfn -= addr >> PAGE_SHIFT;
	pmd = pmd_alloc(mm, pud, addr);
	if (!pmd)
		return -ENOMEM;
	pmd = __mm_forge_pmd_bidi(pmd, addr);
	VM_BUG_ON(pmd_trans_huge(*pmd));
	do {
		next = pmd_addr_end(addr, end);
		err = remap_pte_range(mm, pmd, addr, next,
				pfn + (addr >> PAGE_SHIFT), prot);
		if (err)
			return err;
	} while (pmd++, addr = next, addr != end);
	return 0;
}

static inline int remap_pud_range(struct mm_struct *mm, p4d_t *p4d,
			unsigned long addr, unsigned long end,
			unsigned long pfn, pgprot_t prot)
{
	pud_t *pud;
	unsigned long next;
	int err;

	pfn -= addr >> PAGE_SHIFT;
	pud = pud_alloc(mm, p4d, addr);
	if (!pud)
		return -ENOMEM;
	pud = __mm_forge_pud_bidi(pud, addr);
	do {
		next = pud_addr_end(addr, end);
		err = remap_pmd_range(mm, pud, addr, next,
				pfn + (addr >> PAGE_SHIFT), prot);
		if (err)
			return err;
	} while (pud++, addr = next, addr != end);
	return 0;
}

static inline int remap_p4d_range(struct mm_struct *mm, pgd_t *pgd,
			unsigned long addr, unsigned long end,
			unsigned long pfn, pgprot_t prot)
{
	p4d_t *p4d;
	unsigned long next;
	int err;

	pfn -= addr >> PAGE_SHIFT;
	p4d = p4d_alloc(mm, pgd, addr);
	if (!p4d)
		return -ENOMEM;
	p4d = __mm_forge_p4d_bidi(p4d, addr);
	do {
		next = p4d_addr_end(addr, end);
		err = remap_pud_range(mm, p4d, addr, next,
				pfn + (addr >> PAGE_SHIFT), prot);
		if (err)
			return err;
	} while (p4d++, addr = next, addr != end);
	return 0;
}

static int get_remap_pgoff(bool is_cow, unsigned long addr,
		unsigned long end, unsigned long vm_start, unsigned long vm_end,
		unsigned long pfn, pgoff_t *vm_pgoff_p)
{
	/*
	 * There's a horrible special case to handle copy-on-write
	 * behaviour that some programs depend on. We mark the "original"
	 * un-COW'ed pages by matching them up with "vma->vm_pgoff".
	 * See vm_normal_page() for details.
	 */
	if (is_cow) {
		if (addr != vm_start || end != vm_end)
			return -EINVAL;
		*vm_pgoff_p = pfn;
	}

	return 0;
}

static int remap_pfn_range_internal(struct vm_area_struct *vma, unsigned long addr,
		unsigned long pfn, unsigned long size, pgprot_t prot)
{
	pgd_t *pgd;
	unsigned long next;
	unsigned long end = addr + PAGE_ALIGN(size);
	struct mm_struct *mm = __safec_vma_mm(vma);
	int err;

	if (WARN_ON_ONCE(!PAGE_ALIGNED(addr)))
		return -EINVAL;

	VM_WARN_ON_ONCE(!vma_test_all_mask(vma, VMA_REMAP_FLAGS));

	__mm_bug_on(addr >= end);
	pfn -= addr >> PAGE_SHIFT;
	flush_cache_range(vma, addr, end);
	mm = __safec_vma_mm(vma);
	pgd = __mm_forge_pgd_bidi(pgd_offset(mm, addr), addr);
	do {
		next = pgd_addr_end(addr, end);
		err = remap_p4d_range(mm, pgd, addr, next,
				pfn + (addr >> PAGE_SHIFT), prot);
		if (err)
			return err;
	} while (pgd++, addr = next, addr != end);

	return 0;
}

/*
 * Variant of remap_pfn_range that does not call track_pfn_remap.  The caller
 * must have pre-validated the caching bits of the pgprot_t.
 */
static int remap_pfn_range_notrack(struct vm_area_struct *vma, unsigned long addr,
		unsigned long pfn, unsigned long size, pgprot_t prot)
{
	int error = remap_pfn_range_internal(vma, addr, pfn, size, prot);

	if (!error)
		return 0;

	/*
	 * A partial pfn range mapping is dangerous: it does not
	 * maintain page reference counts, and callers may free
	 * pages due to the error. So zap it early.
	 */
	zap_vma_range(vma, addr, size);
	return error;
}

#ifdef __HAVE_PFNMAP_TRACKING
__unsafe static __always_inline struct pfnmap_track_ctx *_Owned __safec_nullable
__mm_pfnmap_ctx_kmalloc(unsigned long pfn, unsigned long size)
{
	struct pfnmap_track_ctx *_Owned __safec_nullable ctx = kmalloc_obj(*ctx);

	if (unlikely(!ctx)) {
		pfnmap_untrack(pfn, size);
		return NULL;
	}
	return ctx;
}

static __always_inline bool
__mm_vma_has_pfnmap_track_ctx(const struct vm_area_struct *vma)
{
	__unsafe { return vma->pfnmap_track_ctx != NULL; }
}

__unsafe static __always_inline void
__mm_vma_set_pfnmap_track_ctx(struct vm_area_struct *vma,
			      struct pfnmap_track_ctx *_Owned ctx)
{
	vma->pfnmap_track_ctx = ctx;
}

static inline struct pfnmap_track_ctx *_Owned __safec_nullable
pfnmap_track_ctx_alloc(unsigned long pfn, unsigned long size,
		       pgprot_t *prot, int *err)
{
	struct pfnmap_track_ctx *_Owned __safec_nullable ctx;

	if (pfnmap_track(pfn, size, prot)) {
		*err = -EINVAL;
		return NULL;
	}

	ctx = __mm_pfnmap_ctx_kmalloc(pfn, size);
	if (!ctx) {
		*err = -ENOMEM;
		return NULL;
	}

	ctx->pfn = pfn;
	ctx->size = size;
	kref_init(&ctx->kref);
	return ctx;
}

void pfnmap_track_ctx_release(struct kref *ref)
{
	struct pfnmap_track_ctx *ctx = __mm_pfnmap_ctx_from_kref(ref);

	pfnmap_untrack(ctx->pfn, ctx->size);
	kfree(ctx);
}

__unsafe static __always_inline void
__mm_pfnmap_ctx_put(struct pfnmap_track_ctx *_Owned ctx)
{
	kref_put(&ctx->kref, pfnmap_track_ctx_release);
}

static int remap_pfn_range_track(struct vm_area_struct *vma, unsigned long addr,
		unsigned long pfn, unsigned long size, pgprot_t prot)
{
	struct pfnmap_track_ctx *_Owned __safec_nullable ctx = NULL;
	int err;

	size = PAGE_ALIGN(size);

	/*
	 * If we cover the full VMA, we'll perform actual tracking, and
	 * remember to untrack when the last reference to our tracking
	 * context from a VMA goes away. We'll keep tracking the whole pfn
	 * range even during VMA splits and partial unmapping.
	 *
	 * If we only cover parts of the VMA, we'll only setup the cachemode
	 * in the pgprot for the pfn range.
	 */
	if (addr == vma->vm_start && addr + size == vma->vm_end) {
		if (__mm_vma_has_pfnmap_track_ctx(vma))
			return -EINVAL;
		ctx = pfnmap_track_ctx_alloc(pfn, size, &prot, &err);
		if (!ctx)
			return err;
	} else if (pfnmap_setup_cachemode(pfn, size, &prot)) {
		return -EINVAL;
	}

	err = remap_pfn_range_notrack(vma, addr, pfn, size, prot);
	if (ctx) {
		if (err)
			__mm_pfnmap_ctx_put(ctx);
		else
			__mm_vma_set_pfnmap_track_ctx(vma, ctx);
	}
	return err;
}

static int do_remap_pfn_range(struct vm_area_struct *vma, unsigned long addr,
		unsigned long pfn, unsigned long size, pgprot_t prot)
{
	return remap_pfn_range_track(vma, addr, pfn, size, prot);
}
#else
static int do_remap_pfn_range(struct vm_area_struct *vma, unsigned long addr,
		unsigned long pfn, unsigned long size, pgprot_t prot)
{
	return remap_pfn_range_notrack(vma, addr, pfn, size, prot);
}
#endif

int remap_pfn_range_prepare(struct vm_area_desc *desc)
{
	const struct mmap_action *action = &desc->action;
	const unsigned long start = action->remap.start;
	const unsigned long end = start + action->remap.size;
	const unsigned long pfn = action->remap.start_pfn;
	const bool is_cow = vma_desc_is_cow_mapping(desc);
	int err;

	if (!range_in_vma_desc(desc, start, end))
		return -EFAULT;

	err = get_remap_pgoff(is_cow, start, end, desc->start, desc->end, pfn,
			      &desc->pgoff);
	if (err)
		return err;

	vma_desc_set_flags_mask(desc, VMA_REMAP_FLAGS);
	return 0;
}

static int remap_pfn_range_prepare_vma(struct vm_area_struct *vma,
				       unsigned long addr, unsigned long pfn,
				       unsigned long size)
{
	const unsigned long end = addr + PAGE_ALIGN(size);
	const bool is_cow = vma_is_cow_mapping(vma);
	int err;

	err = get_remap_pgoff(is_cow, addr, end, vma->vm_start, vma->vm_end,
			      pfn, &vma->vm_pgoff);
	if (err)
		return err;

	vma_set_flags_mask(vma, VMA_REMAP_FLAGS);
	return 0;
}

/**
 * remap_pfn_range - remap kernel memory to userspace
 * @vma: user vma to map to
 * @addr: target page aligned user address to start at
 * @pfn: page frame number of kernel physical memory address
 * @size: size of mapping area
 * @prot: page protection flags for this mapping
 *
 * Note: this is only safe if the mm semaphore is held when called.
 *
 * Return: %0 on success, negative error code otherwise.
 */
int remap_pfn_range(struct vm_area_struct *vma, unsigned long addr,
		    unsigned long pfn, unsigned long size, pgprot_t prot)
{
	int err;

	err = remap_pfn_range_prepare_vma(vma, addr, pfn, size);
	if (err)
		return err;

	return do_remap_pfn_range(vma, addr, pfn, size, prot);
}
EXPORT_SYMBOL(remap_pfn_range);

int remap_pfn_range_complete(struct vm_area_struct *vma,
			     struct mmap_action *action)
{
	const unsigned long start = action->remap.start;
	const unsigned long pfn = action->remap.start_pfn;
	const unsigned long size = action->remap.size;
	const pgprot_t prot = action->remap.pgprot;

	return do_remap_pfn_range(vma, start, pfn, size, prot);
}

static int __simple_ioremap_prep(unsigned long vm_len, pgoff_t vm_pgoff,
				 phys_addr_t start_phys, unsigned long size,
				 unsigned long *pfnp)
{
	unsigned long pfn, pages;

	/* Check that the physical memory area passed in looks valid */
	if (start_phys + size < start_phys)
		return -EINVAL;
	/*
	 * You *really* shouldn't map things that aren't page-aligned,
	 * but we've historically allowed it because IO memory might
	 * just have smaller alignment.
	 */
	size += start_phys & ~PAGE_MASK;
	pfn = start_phys >> PAGE_SHIFT;
	pages = (size + ~PAGE_MASK) >> PAGE_SHIFT;
	if (pfn + pages < pfn)
		return -EINVAL;

	/* We start the mapping 'vm_pgoff' pages into the area */
	if (vm_pgoff > pages)
		return -EINVAL;
	pfn += vm_pgoff;
	pages -= vm_pgoff;

	/* Can we fit all of the mapping? */
	if ((vm_len >> PAGE_SHIFT) > pages)
		return -EINVAL;

	*pfnp = pfn;
	return 0;
}

int simple_ioremap_prepare(struct vm_area_desc *desc)
{
	struct mmap_action *action = &desc->action;
	const phys_addr_t start = action->simple_ioremap.start_phys_addr;
	const unsigned long size = action->simple_ioremap.size;
	unsigned long pfn;
	int err;

	err = __simple_ioremap_prep(vma_desc_size(desc), desc->pgoff,
				    start, size, &pfn);
	if (err)
		return err;

	/* The I/O remap logic does the heavy lifting. */
	mmap_action_ioremap_full(desc, pfn);
	return io_remap_pfn_range_prepare(desc);
}

/**
 * vm_iomap_memory - remap memory to userspace
 * @vma: user vma to map to
 * @start: start of the physical memory to be mapped
 * @len: size of area
 *
 * This is a simplified io_remap_pfn_range() for common driver use. The
 * driver just needs to give us the physical memory range to be mapped,
 * we'll figure out the rest from the vma information.
 *
 * NOTE! Some drivers might want to tweak vma->vm_page_prot first to get
 * whatever write-combining details or similar.
 *
 * Return: %0 on success, negative error code otherwise.
 */
int vm_iomap_memory(struct vm_area_struct *vma, phys_addr_t start, unsigned long len)
{
	const unsigned long vm_start = vma->vm_start;
	const unsigned long vm_end = vma->vm_end;
	const unsigned long vm_len = vm_end - vm_start;
	unsigned long pfn;
	int err;

	err = __simple_ioremap_prep(vm_len, vma_start_pgoff(vma), start, len,
				    &pfn);
	if (err)
		return err;

	/* Ok, let it rip */
	return io_remap_pfn_range(vma, vma->vm_start, pfn, vm_len, vma->vm_page_prot);
}
EXPORT_SYMBOL(vm_iomap_memory);

static int __apply_to_pte_range_locked(pte_t *mapped_pte, unsigned long addr,
				       unsigned long end, pte_fn_t fn,
				       void *data, bool create,
				       pgtbl_mod_mask *mask)
{
	pte_t *pte = __mm_forge_pte_bidi(mapped_pte, addr);
	int err = 0;

	lazy_mmu_mode_enable();
	if (fn) {
		do {
			if (create || !pte_none(ptep_get(pte))) {
				err = fn(pte, addr, data);
				if (err)
					break;
			}
		} while (pte++, addr += PAGE_SIZE, addr != end);
	}
	*mask |= PGTBL_PTE_MODIFIED;
	lazy_mmu_mode_disable();

	return err;
}

static int apply_to_pte_range(struct mm_struct *mm, pmd_t *pmd,
				     unsigned long addr, unsigned long end,
				     pte_fn_t fn, void *data, bool create,
				     pgtbl_mod_mask *mask)
{
	pte_t *mapped_pte;
	spinlock_t *_Unchecked __single ptl = NULL;
	int err;

	if (mm == &init_mm) {
		mapped_pte = create ? pte_alloc_kernel_track(pmd, addr, mask)
				    : pte_offset_kernel(pmd, addr);
		if (!mapped_pte)
			return create ? -ENOMEM : -EINVAL;
		return __apply_to_pte_range_locked(mapped_pte, addr, end, fn,
						   data, create, mask);
	}

	if (create && __mm_pte_alloc_unchecked(mm, pmd))
		return -ENOMEM;
	mapped_pte = __mm_pte_offset_map_lock_unchecked(mm, pmd, addr, &ptl);
	if (!mapped_pte)
		return create ? -ENOMEM : -EINVAL;

	err = __apply_to_pte_range_locked(mapped_pte, addr, end, fn, data,
					  create, mask);
	__mm_pte_unmap_unlock_unchecked(mapped_pte, ptl);
	return err;
}

static __always_inline pmd_t *__safec_nullable
__mm_apply_get_pmd(pud_t *pud, struct mm_struct *_Unchecked mm,
		   unsigned long addr, bool create, pgtbl_mod_mask *mask)
{
	__unsafe {
		return create ? pmd_alloc_track(mm, pud, addr, mask)
			      : pmd_offset(pud, addr);
	}
}

static __always_inline pud_t *__safec_nullable
__mm_apply_get_pud(p4d_t *p4d, struct mm_struct *_Unchecked mm,
		   unsigned long addr, bool create, pgtbl_mod_mask *mask)
{
	__unsafe {
		return create ? pud_alloc_track(mm, p4d, addr, mask)
			      : pud_offset(p4d, addr);
	}
}

static __always_inline p4d_t *__safec_nullable
__mm_apply_get_p4d(pgd_t *pgd, struct mm_struct *_Unchecked mm,
		   unsigned long addr, bool create, pgtbl_mod_mask *mask)
{
	__unsafe {
		return create ? p4d_alloc_track(mm, pgd, addr, mask)
			      : p4d_offset(pgd, addr);
	}
}

static int apply_to_pmd_range(struct mm_struct *mm, pud_t *pud,
				     unsigned long addr, unsigned long end,
				     pte_fn_t fn, void *data, bool create,
				     pgtbl_mod_mask *mask)
{
	pmd_t *__safec_nullable raw_pmd;
	pmd_t *pmd;
	unsigned long next;
	int err = 0;

	__mm_bug_on(pud_leaf(*pud));

	raw_pmd = __mm_apply_get_pmd(pud, mm, addr, create, mask);
	if (!raw_pmd)
		return -ENOMEM;
	pmd = __mm_forge_pmd_bidi(raw_pmd, addr);
	do {
		next = pmd_addr_end(addr, end);
		if (pmd_none(*pmd) && !create)
			continue;
		if (WARN_ON_ONCE(pmd_leaf(*pmd)))
			return -EINVAL;
		if (!pmd_none(*pmd) && WARN_ON_ONCE(pmd_bad(*pmd))) {
			if (!create)
				continue;
			pmd_clear_bad(pmd);
		}
		err = apply_to_pte_range(mm, pmd, addr, next,
					 fn, data, create, mask);
		if (err)
			break;
	} while (pmd++, addr = next, addr != end);

	return err;
}

static int apply_to_pud_range(struct mm_struct *mm, p4d_t *p4d,
				     unsigned long addr, unsigned long end,
				     pte_fn_t fn, void *data, bool create,
				     pgtbl_mod_mask *mask)
{
	pud_t *__safec_nullable raw_pud;
	pud_t *pud;
	unsigned long next;
	int err = 0;

	raw_pud = __mm_apply_get_pud(p4d, mm, addr, create, mask);
	if (!raw_pud)
		return -ENOMEM;
	pud = __mm_forge_pud_bidi(raw_pud, addr);
	do {
		next = pud_addr_end(addr, end);
		if (pud_none(*pud) && !create)
			continue;
		if (WARN_ON_ONCE(pud_leaf(*pud)))
			return -EINVAL;
		if (!pud_none(*pud) && WARN_ON_ONCE(pud_bad(*pud))) {
			if (!create)
				continue;
			pud_clear_bad(pud);
		}
		err = apply_to_pmd_range(mm, pud, addr, next,
					 fn, data, create, mask);
		if (err)
			break;
	} while (pud++, addr = next, addr != end);

	return err;
}

static int apply_to_p4d_range(struct mm_struct *mm, pgd_t *pgd,
				     unsigned long addr, unsigned long end,
				     pte_fn_t fn, void *data, bool create,
				     pgtbl_mod_mask *mask)
{
	p4d_t *__safec_nullable raw_p4d;
	p4d_t *p4d;
	unsigned long next;
	int err = 0;

	raw_p4d = __mm_apply_get_p4d(pgd, mm, addr, create, mask);
	if (!raw_p4d)
		return -ENOMEM;
	p4d = __mm_forge_p4d_bidi(raw_p4d, addr);
	do {
		next = p4d_addr_end(addr, end);
		if (p4d_none(*p4d) && !create)
			continue;
		if (WARN_ON_ONCE(p4d_leaf(*p4d)))
			return -EINVAL;
		if (!p4d_none(*p4d) && WARN_ON_ONCE(p4d_bad(*p4d))) {
			if (!create)
				continue;
			p4d_clear_bad(p4d);
		}
		err = apply_to_pud_range(mm, p4d, addr, next,
					 fn, data, create, mask);
		if (err)
			break;
	} while (p4d++, addr = next, addr != end);

	return err;
}

static int __apply_to_page_range(struct mm_struct *mm, unsigned long addr,
				 unsigned long size, pte_fn_t fn,
				 void *data, bool create)
{
	pgd_t *pgd;
	unsigned long start = addr, next;
	unsigned long end = addr + size;
	pgtbl_mod_mask mask = 0;
	int err = 0;

	if (WARN_ON(addr >= end))
		return -EINVAL;

	pgd = __mm_forge_pgd_bidi(pgd_offset(mm, addr), addr);
	do {
		next = pgd_addr_end(addr, end);
		if (pgd_none(*pgd) && !create)
			continue;
		if (WARN_ON_ONCE(pgd_leaf(*pgd))) {
			err = -EINVAL;
			break;
		}
		if (!pgd_none(*pgd) && WARN_ON_ONCE(pgd_bad(*pgd))) {
			if (!create)
				continue;
			pgd_clear_bad(pgd);
		}
		err = apply_to_p4d_range(mm, pgd, addr, next,
					 fn, data, create, &mask);
		if (err)
			break;
	} while (pgd++, addr = next, addr != end);

	if (mask & ARCH_PAGE_TABLE_SYNC_MASK)
		arch_sync_kernel_mappings(start, start + size);

	return err;
}

/*
 * Scan a region of virtual memory, filling in page tables as necessary
 * and calling a provided function on each leaf page table.
 */
int apply_to_page_range(struct mm_struct *mm, unsigned long addr,
			unsigned long size, pte_fn_t fn, void *data)
{
	return __apply_to_page_range(mm, addr, size, fn, data, true);
}
EXPORT_SYMBOL_GPL(apply_to_page_range);

/*
 * Scan a region of virtual memory, calling a provided function on
 * each leaf page table where it exists.
 *
 * Unlike apply_to_page_range, this does _not_ fill in page tables
 * where they are absent.
 */
int apply_to_existing_page_range(struct mm_struct *mm, unsigned long addr,
				 unsigned long size, pte_fn_t fn, void *data)
{
	return __apply_to_page_range(mm, addr, size, fn, data, false);
}

/*
 * handle_pte_fault chooses page fault handler according to an entry which was
 * read non-atomically.  Before making any commitment, on those architectures
 * or configurations (e.g. i386 with PAE) which might give a mix of unmatched
 * parts, do_swap_page must check under lock before unmapping the pte and
 * proceeding (but do_wp_page is only called after already making such a check;
 * and do_anonymous_page can safely check later on).
 */
static inline int pte_unmap_same(struct vm_fault *vmf)
{
	int same = 1;
	pte_t *__mm_single __safec_nullable pte = __mm_vmf_pte(vmf);

	if (unlikely(!pte))
		return same;
#if defined(CONFIG_SMP) || defined(CONFIG_PREEMPTION)
	if (sizeof(pte_t) > sizeof(unsigned long)) {
		spin_lock(__mm_vmf_ptl(vmf));
		same = pte_same(ptep_get(pte), vmf->orig_pte);
		spin_unlock(__mm_vmf_ptl(vmf));
	}
#endif
	pte_unmap(pte);
	__mm_vmf_set_pte(vmf, NULL);
	return same;
}

/*
 * Return:
 *	0:		copied succeeded
 *	-EHWPOISON:	copy failed due to hwpoison in source page
 *	-EAGAIN:	copied failed (some other reason)
 */
static inline int __wp_page_copy_user(struct page *dst,
				      struct page *__safec_nullable src,
				      struct vm_fault *vmf)
{
	int ret;
	void *kaddr;
	void __user *__mm_single uaddr;
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct mm_struct *mm = __safec_vma_mm(vma);
	unsigned long addr = vmf->address;
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
	pte_t *__mm_single __safec_nullable pte = NULL;

	if (likely(src)) {
		if (copy_mc_user_highpage(dst, src, addr, vma))
			return -EHWPOISON;
		return 0;
	}

	if (unlikely(!pmd))
		return -EAGAIN;

	/*
	 * __copy_from_user_inatomic() only works as expected for local faults.
	 * Reject remote faults.
	 */
	if (unlikely(!__mm_is_current_mm(mm)))
		return -EFAULT;

	/*
	 * If the source page was a PFN mapping, we don't have
	 * a "struct page" for it. We do a best-effort copy by
	 * just copying from the original user address. If that
	 * fails, we just zero-fill it. Live with it.
	 */
	kaddr = kmap_local_page(dst);
	pagefault_disable();
	uaddr = __mm_forge_user_page(addr & PAGE_MASK);

	/*
	 * On architectures with software "accessed" bits, we would
	 * take a double page fault, so mark it accessed here.
	 */
	__mm_vmf_set_pte(vmf, NULL);
	if (!arch_has_hw_pte_young() && !pte_young(vmf->orig_pte)) {
		pte_t entry;

		mm = __safec_vma_mm(__mm_vmf_vma(vmf));
		pmd = __mm_vmf_pmd(vmf);
		if (unlikely(!pmd)) {
			ret = -EAGAIN;
			goto pte_unlock;
		}
		pte = __mm_vmf_pte_map_lock(vmf, mm, pmd, addr);
		if (unlikely(!pte)) {
			ret = -EAGAIN;
			goto pte_unlock;
		}
		vma = __mm_vmf_vma(vmf);
		if (unlikely(!pte_same(ptep_get(pte), vmf->orig_pte))) {
			/*
			 * Other thread has already handled the fault
			 * and update local tlb only
			 */
			__mm_update_mmu_tlb(vma, addr, pte);
			ret = -EAGAIN;
			goto pte_unlock;
		}

		entry = pte_mkyoung(vmf->orig_pte);
		__mm_vmf_set_access_flags_and_update(vmf, addr, entry, 0);
	}

	/*
	 * This really shouldn't fail, because the page is there
	 * in the page tables. But it might just be unreadable,
	 * in which case we just give up and fill the result with
	 * zeroes.
	 */
	if (__copy_from_user_inatomic(kaddr, uaddr, PAGE_SIZE)) {
		if (__mm_vmf_pte(vmf))
			goto warn;

		/* Re-validate under PTL if the page is still mapped */
		pmd = __mm_vmf_pmd(vmf);
		if (unlikely(!pmd)) {
			ret = -EAGAIN;
			goto pte_unlock;
		}
		pte = __mm_vmf_pte_map_lock(vmf, __safec_vma_mm(__mm_vmf_vma(vmf)),
					    pmd, addr);
		if (unlikely(!pte)) {
			ret = -EAGAIN;
			goto pte_unlock;
		}
		vma = __mm_vmf_vma(vmf);
		if (unlikely(!pte_same(ptep_get(pte), vmf->orig_pte))) {
			/* The PTE changed under us, update local tlb */
			__mm_update_mmu_tlb(vma, addr, pte);
			ret = -EAGAIN;
			goto pte_unlock;
		}

		/*
		 * The same page can be mapped back since last copy attempt.
		 * Try to copy again under PTL.
		 */
		if (__copy_from_user_inatomic(kaddr, uaddr, PAGE_SIZE)) {
			/*
			 * Give a warn in case there can be some obscure
			 * use-case
			 */
warn:
			WARN_ON_ONCE(1);
			clear_page(kaddr);
		}
	}

	ret = 0;

pte_unlock:
	if (__mm_vmf_pte(vmf))
		__mm_vmf_pte_unmap_unlock_self(vmf);
	pagefault_enable();
	kunmap_local(kaddr);
	flush_dcache_page(dst);

	return ret;
}

static gfp_t __get_fault_gfp_mask(struct vm_area_struct *vma)
{
	return __mm_vma_fault_gfp_mask(vma);
}

/*
 * Notify the address space that the page is about to become writable so that
 * it can prohibit this or wait for the page to get into an appropriate state.
 *
 * We do this without the lock held, so that it can sleep if it needs to.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__mm_vma_call_page_mkwrite_wrap(struct vm_fault *vmf)
{
	return __mm_vma_call_page_mkwrite(__mm_vmf_vma(vmf), vmf);
}
#else
#define __mm_vma_call_page_mkwrite_wrap(vmf) \
	__mm_vma_call_page_mkwrite((vmf)->vma, (vmf))
#endif

static vm_fault_t do_page_mkwrite(struct vm_fault *vmf, struct folio *folio)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	vm_fault_t ret;
	unsigned int old_flags = vmf->flags;

	vmf->flags = FAULT_FLAG_WRITE|FAULT_FLAG_MKWRITE;

	if (__mm_vma_vm_file_is_swapfile(vma))
		return VM_FAULT_SIGBUS;

	if (!__mm_vma_has_page_mkwrite(vma))
		return VM_FAULT_SIGBUS;
	ret = __mm_vma_call_page_mkwrite_wrap(vmf);
	/* Restore original flags so that caller is not surprised */
	vmf->flags = old_flags;
	if (unlikely(ret & (VM_FAULT_ERROR | VM_FAULT_NOPAGE)))
		return ret;
	if (unlikely(!(ret & VM_FAULT_LOCKED))) {
		folio_lock(folio);
		if (!__mm_folio_mapping(folio)) {
			folio_unlock(folio);
			return 0; /* retry */
		}
		ret |= VM_FAULT_LOCKED;
	} else
		VM_BUG_ON_FOLIO(!folio_test_locked(folio), folio);
	return ret;
}

/*
 * Handle dirtying of a page in shared file mapping on a write fault.
 *
 * The function expects the page to be locked and unlocks it.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline struct address_space *__safec_nullable
__mm_vmf_file_mapping(struct vm_fault *vmf)
{
	struct file *__safec_nullable file = __mm_vma_vm_file(__mm_vmf_vma(vmf));

	return file ? file->f_mapping : NULL;
}

__unsafe static __always_inline bool
__mm_fault_dirty_balance(struct vm_fault *vmf)
{
	struct address_space *__safec_nullable mapping =
		__mm_vmf_file_mapping(vmf);
	struct file *__safec_nullable fpin;

	if (!mapping)
		return false;
	fpin = maybe_unlock_mmap_for_io(vmf, NULL);
	balance_dirty_pages_ratelimited(mapping);
	if (fpin) {
		fput(fpin);
		return true;
	}
	return false;
}
#endif

static vm_fault_t fault_dirty_shared_page(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct address_space *__single __safec_nullable mapping;
	struct folio *folio = page_folio(__mm_vmf_page(vmf));
	bool dirtied;
	bool page_mkwrite = __mm_vma_has_page_mkwrite(vma);
	bool has_mapping;

	dirtied = folio_mark_dirty(folio);
	VM_BUG_ON_FOLIO(folio_test_anon(folio), folio);
	/*
	 * Take a local copy of the address_space - folio.mapping may be zeroed
	 * by truncate after folio_unlock().   The address_space itself remains
	 * pinned by vma->vm_file's reference.  We rely on folio_unlock()'s
	 * release semantics to prevent the compiler from undoing this copying.
	 */
	mapping = __mm_raw_mapping(folio_raw_mapping(folio));
	has_mapping = !!mapping;
	folio_unlock(folio);

	if (!page_mkwrite) {
		struct file *__safec_nullable file =
			__mm_vma_vm_file(__mm_vmf_vma(vmf));

		if (file)
			file_update_time(file);
	}

	/*
	 * Throttle page dirtying rate down to writeback speed.
	 *
	 * mapping may be NULL here because some device drivers do not
	 * set page.mapping but still dirty their pages
	 *
	 * Drop the mmap_lock before waiting on IO, if we can. The file
	 * is pinning the mapping, as per above.
	 */
#ifdef __SAFE_C__
	if ((dirtied || page_mkwrite) && has_mapping &&
	    __mm_fault_dirty_balance(vmf))
		return VM_FAULT_COMPLETED;
#else
	if ((dirtied || page_mkwrite) && mapping) {
		struct file *fpin;

		fpin = maybe_unlock_mmap_for_io(vmf, NULL);
		balance_dirty_pages_ratelimited(mapping);
		if (fpin) {
			fput(fpin);
			return VM_FAULT_COMPLETED;
		}
	}
#endif

	return 0;
}

/*
 * Handle write page faults for pages that can be reused in the current vma
 *
 * This can happen either due to the mapping being with the VM_SHARED flag,
 * or due to us being the last reference standing to the page. In either
 * case, all we need to do here is to mark the page as writable and update
 * any related book-keeping.
 */
static inline void wp_page_reuse(struct vm_fault *vmf,
				 struct folio *__safec_nullable folio)
	__releases(vmf->ptl)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	pte_t *__mm_single __safec_nullable pte = __mm_vmf_pte(vmf);
	pte_t entry;

	if (unlikely(!pte)) {
		WARN_ON_ONCE(1);
		return;
	}

	VM_BUG_ON(!(vmf->flags & FAULT_FLAG_WRITE));
	VM_WARN_ON(is_zero_pfn(pte_pfn(vmf->orig_pte)));

	if (folio) {
		VM_BUG_ON(folio_test_anon(folio) &&
			  !PageAnonExclusive(__mm_vmf_page(vmf)));
		/*
		 * Clear the folio's cpupid information as the existing
		 * information potentially belongs to a now completely
		 * unrelated process.
		 */
		folio_xchg_last_cpupid(folio, (1 << LAST_CPUPID_SHIFT) - 1);
	}

	flush_cache_page(vma, vmf->address, pte_pfn(vmf->orig_pte));
	vma = __mm_vmf_vma(vmf);
	pte = __mm_vmf_pte(vmf);
	if (unlikely(!pte)) {
		WARN_ON_ONCE(1);
		return;
	}
	entry = pte_mkyoung(vmf->orig_pte);
	entry = maybe_mkwrite(pte_mkdirty(entry), vma);
	__mm_vmf_set_access_flags_and_update(vmf, vmf->address, entry, 1);
	__mm_vmf_pte_unmap_unlock_self(vmf);
	count_vm_event(PGREUSE);
}

/*
 * We could add a bitflag somewhere, but for now, we know that all
 * vm_ops that have a ->map_pages have been audited and don't need
 * the mmap_lock to be held.
 */
static inline vm_fault_t vmf_can_call_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);

	if (__mm_vma_has_map_pages(vma) ||
	    !(vmf->flags & FAULT_FLAG_VMA_LOCK))
		return 0;
	vma_end_read(vma);
	return VM_FAULT_RETRY;
}

/**
 * __vmf_anon_prepare - Prepare to handle an anonymous fault.
 * @vmf: The vm_fault descriptor passed from the fault handler.
 *
 * When preparing to insert an anonymous page into a VMA from a
 * fault handler, call this function rather than anon_vma_prepare().
 * If this vma does not already have an anon rmap and we are
 * only protected by the per-VMA lock, the caller must retry with the
 * mmap_lock held.  __anon_vma_prepare() will look at adjacent VMAs to
 * determine if this VMA can share its anon rmap, and that's not safe to
 * do with only the per-VMA lock held for this VMA.
 *
 * Return: 0 if fault handling can proceed.  Any other value should be
 * returned to the caller.
 */
vm_fault_t __vmf_anon_prepare(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	vm_fault_t ret = 0;

	if (likely(vma_has_anon_rmap(vma)))
		return 0;
	if (vmf->flags & FAULT_FLAG_VMA_LOCK) {
		if (!mmap_read_trylock(__safec_vma_mm(vma)))
			return VM_FAULT_RETRY;
	}
	if (__anon_vma_prepare(vma))
		ret = VM_FAULT_OOM;
	if (vmf->flags & FAULT_FLAG_VMA_LOCK)
		mmap_read_unlock(__safec_vma_mm(vma));
	return ret;
}

/*
 * Handle the case of a page which we actually need to copy to a new page,
 * either due to COW or unsharing.
 *
 * Called with either the VMA lock or the mmap_lock held (see FAULT_FLAG_VMA_LOCK)
 * and the old page referenced, but without the ptl held.
 *
 * High level logic flow:
 *
 * - Allocate a page, copy the content of the old page to the new one.
 * - Handle book keeping and accounting - cgroups, mmu-notifiers, etc.
 * - Take the PTL. If the pte changed, bail out and release the allocated page
 * - If the pte is still the way we remember it, update the page table and all
 *   relevant references. This includes dropping the reference the page-table
 *   held to the old page, as well as updating the rmap.
 * - In any case, unlock the PTL and drop the reference we took to the old page.
 */
__unsafe static __always_inline int
__mm_wp_copy_user_folio(struct folio *_Unchecked dst_folio,
			struct page *_Unchecked __safec_nullable src,
			struct vm_fault *vmf)
{
	return __wp_page_copy_user(folio_page(dst_folio, 0), src, vmf);
}

__unsafe static __always_inline void
__mm_kmsan_copy_folio_meta(struct folio *_Unchecked dst_folio,
			   struct page *_Unchecked __safec_nullable src)
{
	kmsan_copy_page_meta(folio_page(dst_folio, 0), src);
}

__unsafe static __always_inline void
__mm_vmf_replace_anon_pte(struct vm_fault *vmf,
			  struct folio *_Unchecked new_folio, pte_t entry)
{
	struct vm_area_struct *vma = vmf->vma;
	pte_t *pte = vmf->pte;

	ptep_clear_flush(vma, vmf->address, pte);
	folio_add_new_anon_rmap(new_folio, vma, vmf->address, RMAP_EXCLUSIVE);
	folio_add_lru_vma(new_folio, vma);
	set_pte_at(vma->vm_mm, vmf->address, pte, entry);
	update_mmu_cache_range(vmf, vma, vmf->address, pte, 1);
}

__unsafe static __always_inline int
__mm_check_stable_address_space_const(const struct vm_area_struct *vma)
{
	return check_stable_address_space(
		((struct vm_area_struct *)vma)->vm_mm);
}

__unsafe static __always_inline bool
__mm_userfaultfd_missing_const(const struct vm_area_struct *vma)
{
	return userfaultfd_missing((struct vm_area_struct *)vma);
}

__unsafe static __always_inline void
__mm_count_memcg_pgmajfault(const struct vm_area_struct *vma)
{
	count_memcg_event_mm(((struct vm_area_struct *)vma)->vm_mm, PGMAJFAULT);
}

struct __mm_folio_box {
	struct folio *_Unchecked __safec_nullable folio;
};

static __always_inline void
__mm_fbox_set(struct __mm_folio_box *box, struct folio *folio)
{
	__unsafe { box->folio = folio; }
}

__unsafe static __always_inline struct folio *
__mm_fbox_get(const struct __mm_folio_box *box)
{
	return __unsafe_forge_single(struct folio *, (unsigned long)box->folio);
}

__unsafe static __always_inline unsigned long
__mm_fbox_addr(const struct __mm_folio_box *box)
{
	return (unsigned long)box->folio;
}

__unsafe static __always_inline vm_fault_t
__mm_folio_lock_or_retry_box(struct __mm_folio_box *box, struct vm_fault *vmf)
{
	return folio_lock_or_retry(box->folio, vmf);
}

static __always_inline struct folio *
__mm_ksm_might_need_to_copy(struct folio *folio, struct page *_Unchecked page,
			    struct vm_area_struct *_Unchecked vma,
			    unsigned long addr)
{
	__unsafe { return ksm_might_need_to_copy(folio, page, vma, addr); }
}

static __always_inline void
__mm_arch_swap_restore(swp_entry_t entry, struct folio *_Unchecked folio)
{
	__unsafe { arch_swap_restore(folio_swap(entry, folio), folio); }
}

static __always_inline void
__mm_arch_do_swap_page_nr(struct mm_struct *_Unchecked mm,
			  struct vm_area_struct *_Unchecked vma,
			  unsigned long addr, pte_t oldpte, pte_t pte, int nr)
{
	__unsafe { arch_do_swap_page_nr(mm, vma, addr, oldpte, pte, nr); }
}

static vm_fault_t wp_page_copy(struct vm_fault *vmf)
{
	const bool unshare = vmf->flags & FAULT_FLAG_UNSHARE;
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct mm_struct *mm;
	struct page *__mm_single __safec_nullable src_page = __mm_vmf_page(vmf);
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
#ifdef __SAFE_C__
	struct folio *__single __safec_nullable old_folio = 0;
	struct folio *_Unchecked __single __safec_nullable new_folio = 0;
#else
	struct folio *old_folio = NULL;
	struct folio *new_folio = NULL;
#endif
	pte_t entry;
	int page_copied = 0;
	struct mmu_notifier_range range;
	vm_fault_t ret;
	bool pfn_is_zero;

	if (unlikely(!pmd))
		return VM_FAULT_SIGBUS;

	delayacct_wpcopy_start();

	ret = vmf_anon_prepare(vmf);
	if (unlikely(ret))
		goto out;

	vma = __mm_vmf_vma(vmf);
	mm = __safec_vma_mm(vma);
	pfn_is_zero = is_zero_pfn(pte_pfn(vmf->orig_pte));
	new_folio = folio_prealloc(mm, vma, vmf->address, pfn_is_zero);
	if (!new_folio)
		goto oom;

	if (!pfn_is_zero) {
		int err;

		err = __mm_wp_copy_user_folio(new_folio, __mm_vmf_page(vmf),
					      vmf);
		if (err) {
			/*
			 * COW failed, if the fault was solved by other,
			 * it's fine. If not, userspace would re-fault on
			 * the same address and we will handle the fault
			 * from the second attempt.
			 * The -EHWPOISON case will not be retried.
			 */
			__mm_folio_put_unchecked(new_folio);
			src_page = __mm_vmf_page(vmf);
			if (src_page)
				folio_put(page_folio(src_page));

			delayacct_wpcopy_end();
			if (err == -EFAULT)
				return VM_FAULT_SIGBUS;
			return err == -EHWPOISON ? VM_FAULT_HWPOISON : 0;
		}
		__mm_kmsan_copy_folio_meta(new_folio, __mm_vmf_page(vmf));
	}

	__mm_folio_mark_uptodate_unchecked(new_folio);

	vma = __mm_vmf_vma(vmf);
	mm = __safec_vma_mm(vma);
	pmd = __mm_vmf_pmd(vmf);
	if (unlikely(!pmd))
		goto out;
	src_page = __mm_vmf_page(vmf);
	mmu_notifier_range_init(&range, MMU_NOTIFY_CLEAR, 0, mm,
				vmf->address & PAGE_MASK,
				(vmf->address & PAGE_MASK) + PAGE_SIZE);
	mmu_notifier_invalidate_range_start(&range);

	/*
	 * Re-check the pte - we dropped the lock
	 */
	{
		pte_t *__mm_single __safec_nullable raw_pte =
			__mm_vmf_pte_map_lock(vmf, mm, pmd, vmf->address);

		if (likely(raw_pte)) {
			pte_t *__mm_single pte = raw_pte;

			vma = __mm_vmf_vma(vmf);
			mm = __safec_vma_mm(vma);
			if (likely(pte_same(ptep_get(pte), vmf->orig_pte))) {
				src_page = __mm_vmf_page(vmf);
				old_folio = src_page ? page_folio(src_page) : NULL;
				if (old_folio) {
					if (!folio_test_anon(old_folio)) {
						int cf = mm_counter_file(old_folio);

						mm = __safec_vma_mm(__mm_vmf_vma(vmf));
						dec_mm_counter(mm, cf);
						inc_mm_counter(mm, MM_ANONPAGES);
					}
				} else {
					__mm_ksm_might_unmap_zero_page(mm,
									vmf->orig_pte);
					inc_mm_counter(mm, MM_ANONPAGES);
				}
				vma = __mm_vmf_vma(vmf);
				flush_cache_page(vma, vmf->address, pte_pfn(vmf->orig_pte));
				entry = __mm_folio_mk_pte_unchecked(new_folio,
								    vma->vm_page_prot);
				entry = pte_sw_mkyoung(entry);
				if (unlikely(unshare)) {
					entry = pte_mkdirty(entry);
					if (pte_soft_dirty(vmf->orig_pte))
						entry = pte_mksoft_dirty(entry);
					else
						entry = pte_clear_soft_dirty(entry);
					if (pte_uffd(vmf->orig_pte)) {
						entry = pte_mkuffd(entry);
						if (userfaultfd_rwp(vma))
							entry = pte_modify(entry, PAGE_NONE);
					}
				} else {
					entry = maybe_mkwrite(pte_mkdirty(entry), vma);
				}

				/*
				 * Clear the pte entry and flush it first, before updating the
				 * pte with the new entry, to keep TLBs on different CPUs in
				 * sync. This code used to set the new PTE then flush TLBs, but
				 * that left a window where the new PTE could be loaded into
				 * some TLBs while the old PTE remains in others.
				 */
				__mm_bug_on(unshare && pte_write(entry));
				__mm_vmf_replace_anon_pte(vmf, new_folio, entry);
				__mm_vmf_remove_old_rmap_pte(vmf);

				/* Free the old page.. */
				page_copied = 1;
				__mm_vmf_pte_unmap_unlock_self(vmf);
			} else {
				__mm_update_mmu_tlb(vma, vmf->address, pte);
				__mm_vmf_pte_unmap_unlock_self(vmf);
			}
		}
	}

	mmu_notifier_invalidate_range_end(&range);

	if (!page_copied && new_folio)
		__mm_folio_put_unchecked(new_folio);
	src_page = __mm_vmf_page(vmf);
	old_folio = src_page ? page_folio(src_page) : NULL;
	if (old_folio) {
		if (page_copied) {
			folio_put(old_folio);
			free_swap_cache(old_folio);
		}
		folio_put(old_folio);
	}

	delayacct_wpcopy_end();
	return 0;
oom:
	ret = VM_FAULT_OOM;
out:
	src_page = __mm_vmf_page(vmf);
	old_folio = src_page ? page_folio(src_page) : NULL;
	if (old_folio)
		folio_put(old_folio);

	delayacct_wpcopy_end();
	return ret;
}

/**
 * finish_mkwrite_fault - finish page fault for a shared mapping, making PTE
 *			  writeable once the page is prepared
 *
 * @vmf: structure describing the fault
 * @folio: the folio of vmf->page
 *
 * This function handles all that is needed to finish a write page fault in a
 * shared mapping due to PTE being read-only once the mapped page is prepared.
 * It handles locking of PTE and modifying it.
 *
 * The function expects the page to be locked or other protection against
 * concurrent faults / writeback (such as DAX radix tree locks).
 *
 * Return: %0 on success, %VM_FAULT_NOPAGE when PTE got changed before
 * we acquired PTE lock.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
__mm_wp_page_reuse_vmf(struct vm_fault *vmf)
{
	wp_page_reuse(vmf, page_folio(__mm_vmf_page(vmf)));
}
#endif

static vm_fault_t finish_mkwrite_fault(struct vm_fault *vmf,
				       struct folio *__safec_nullable folio)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
	pte_t *__mm_single __safec_nullable pte;

	WARN_ON_ONCE(!(vma->vm_flags & VM_SHARED));
	if (unlikely(!pmd))
		return VM_FAULT_NOPAGE;
	pte = __mm_vmf_pte_map_lock(vmf, __safec_vma_mm(vma), pmd,
				    vmf->address);
	if (!pte)
		return VM_FAULT_NOPAGE;
	vma = __mm_vmf_vma(vmf);
	/*
	 * We might have raced with another page fault while we released the
	 * pte_offset_map_lock.
	 */
	if (!pte_same(ptep_get(pte), vmf->orig_pte)) {
		__mm_update_mmu_tlb(vma, vmf->address, pte);
		__mm_vmf_pte_unmap_unlock_self(vmf);
		return VM_FAULT_NOPAGE;
	}
	wp_page_reuse(vmf, folio);
	return 0;
}

/*
 * Handle write page faults for VM_MIXEDMAP or VM_PFNMAP for a VM_SHARED
 * mapping
 */
#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__mm_vma_call_pfn_mkwrite_wrap(struct vm_fault *vmf)
{
	return __mm_vma_call_pfn_mkwrite(__mm_vmf_vma(vmf), vmf);
}
#else
#define __mm_vma_call_pfn_mkwrite_wrap(vmf) \
	__mm_vma_call_pfn_mkwrite((vmf)->vma, (vmf))
#endif

static vm_fault_t wp_pfn_shared(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);

	if (__mm_vma_has_pfn_mkwrite(vma)) {
		pte_t *__mm_single __safec_nullable pte = __mm_vmf_pte(vmf);
		vm_fault_t ret;

		if (pte)
			__mm_vmf_pte_unmap_unlock(vmf, pte);
		ret = vmf_can_call_fault(vmf);
		if (ret)
			return ret;

		vmf->flags |= FAULT_FLAG_MKWRITE;
		ret = __mm_vma_call_pfn_mkwrite_wrap(vmf);
		if (ret & (VM_FAULT_ERROR | VM_FAULT_NOPAGE))
			return ret;
		return finish_mkwrite_fault(vmf, NULL);
	}
	wp_page_reuse(vmf, NULL);
	return 0;
}

static vm_fault_t wp_page_shared(struct vm_fault *vmf, struct folio *folio)
	__releases(vmf->ptl)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	vm_fault_t ret = 0;

	folio_get(folio);

	if (__mm_vma_has_page_mkwrite(vma)) {
		pte_t *__mm_single __safec_nullable pte = __mm_vmf_pte(vmf);
		vm_fault_t tmp;

		if (pte)
			__mm_vmf_pte_unmap_unlock(vmf, pte);
		tmp = vmf_can_call_fault(vmf);
		if (tmp) {
			folio_put(folio);
			return tmp;
		}

		tmp = do_page_mkwrite(vmf, folio);
		if (unlikely(!tmp || (tmp &
				      (VM_FAULT_ERROR | VM_FAULT_NOPAGE)))) {
			folio_put(folio);
			return tmp;
		}
		tmp = finish_mkwrite_fault(vmf, folio);
		if (unlikely(tmp & (VM_FAULT_ERROR | VM_FAULT_NOPAGE))) {
			folio_unlock(folio);
			folio_put(folio);
			return tmp;
		}
	} else {
#ifdef __SAFE_C__
		__mm_wp_page_reuse_vmf(vmf);
#else
		wp_page_reuse(vmf, folio);
#endif
		folio_lock(folio);
	}
	ret |= fault_dirty_shared_page(vmf);
	folio_put(folio);

	return ret;
}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
static bool __wp_can_reuse_large_anon_folio(struct folio *folio,
		struct vm_area_struct *vma)
{
	bool exclusive = false;

	/* Let's just free up a large folio if only a single page is mapped. */
	if (folio_large_mapcount(folio) <= 1)
		return false;

	/*
	 * The assumption for anonymous folios is that each page can only get
	 * mapped once into each MM. The only exception are KSM folios, which
	 * are always small.
	 *
	 * Each taken mapcount must be paired with exactly one taken reference,
	 * whereby the refcount must be incremented before the mapcount when
	 * mapping a page, and the refcount must be decremented after the
	 * mapcount when unmapping a page.
	 *
	 * If all folio references are from mappings, and all mappings are in
	 * the page tables of this MM, then this folio is exclusive to this MM.
	 */
	if (test_bit(FOLIO_MM_IDS_SHARED_BITNUM, &folio->_mm_ids))
		return false;

	VM_WARN_ON_ONCE(folio_test_ksm(folio));

	if (unlikely(folio_test_swapcache(folio))) {
		/*
		 * Note: freeing up the swapcache will fail if some PTEs are
		 * still swap entries.
		 */
		if (!folio_trylock(folio))
			return false;
		folio_free_swap(folio);
		folio_unlock(folio);
	}

	if (folio_large_mapcount(folio) != folio_ref_count(folio))
		return false;

	/* Stabilize the mapcount vs. refcount and recheck. */
	folio_lock_large_mapcount(folio);
	VM_WARN_ON_ONCE_FOLIO(folio_large_mapcount(folio) > folio_ref_count(folio), folio);

	if (test_bit(FOLIO_MM_IDS_SHARED_BITNUM, &folio->_mm_ids))
		goto unlock;
	if (folio_large_mapcount(folio) != folio_ref_count(folio))
		goto unlock;

	VM_WARN_ON_ONCE_FOLIO(folio_large_mapcount(folio) > folio_nr_pages(folio), folio);
	VM_WARN_ON_ONCE_FOLIO(folio_entire_mapcount(folio), folio);
	VM_WARN_ON_ONCE(folio_mm_id(folio, 0) != __safec_vma_mm(vma)->mm_id &&
			folio_mm_id(folio, 1) != __safec_vma_mm(vma)->mm_id);

	/*
	 * Do we need the folio lock? Likely not. If there would have been
	 * references from page migration/swapout, we would have detected
	 * an additional folio reference and never ended up here.
	 */
	exclusive = true;
unlock:
	folio_unlock_large_mapcount(folio);
	return exclusive;
}
#else /* !CONFIG_TRANSPARENT_HUGEPAGE */
static bool __wp_can_reuse_large_anon_folio(struct folio *folio,
		struct vm_area_struct *vma)
{
	BUILD_BUG();
}
#endif /* CONFIG_TRANSPARENT_HUGEPAGE */

static bool wp_can_reuse_anon_folio(struct folio *folio,
				    struct vm_area_struct *vma)
{
	const bool maybe_in_lru_cache = !folio_test_lru(folio);
	const bool in_swapcache = folio_test_swapcache(folio);

	if (IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE) && folio_test_large(folio))
		return __wp_can_reuse_large_anon_folio(folio, vma);

	/*
	 * We have to verify under folio lock: these early checks are
	 * just an optimization to avoid locking the folio and freeing
	 * the swapcache if there is little hope that we can reuse.
	 *
	 * KSM doesn't necessarily raise the folio refcount.
	 */
	if (folio_test_ksm(folio) ||
	    folio_ref_count(folio) > 1 + maybe_in_lru_cache + in_swapcache)
		return false;
	if (maybe_in_lru_cache)
		/*
		 * We cannot easily detect+handle references from
		 * remote LRU caches or references to LRU folios.
		 */
		lru_add_drain();
	if (folio_ref_count(folio) > 1 + in_swapcache)
		return false;
	if (!folio_trylock(folio))
		return false;
	if (folio_test_swapcache(folio))
		folio_free_swap(folio);
	if (folio_test_ksm(folio) || folio_ref_count(folio) != 1) {
		folio_unlock(folio);
		return false;
	}
	/*
	 * Ok, we've got the only folio reference from our mapping
	 * and the folio is locked, it's dark out, and we're wearing
	 * sunglasses. Hit it.
	 */
	folio_move_anon_rmap(folio, vma);
	folio_unlock(folio);
	return true;
}

/*
 * This routine handles present pages, when
 * * users try to write to a shared page (FAULT_FLAG_WRITE)
 * * GUP wants to take a R/O pin on a possibly shared anonymous page
 *   (FAULT_FLAG_UNSHARE)
 *
 * It is done by copying the page to a new address and decrementing the
 * shared-page counter for the old page.
 *
 * Note that this routine assumes that the protection checks have been
 * done by the caller (the low-level page fault routine in most cases).
 * Thus, with FAULT_FLAG_WRITE, we can safely just mark it writable once we've
 * done any necessary COW.
 *
 * In case of FAULT_FLAG_WRITE, we also mark the page dirty at this point even
 * though the page will change only once the write actually happens. This
 * avoids a few races, and potentially makes it more efficient.
 *
 * We enter with either the VMA lock or the mmap_lock held (see
 * FAULT_FLAG_VMA_LOCK) and pte both mapped and locked. We return with
 * the same lock still held, but pte unmapped and unlocked.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline struct page *__safec_nullable
__mm_vmf_set_normal_page(struct vm_fault *vmf)
{
	struct page *__safec_nullable page =
		vm_normal_page(__mm_vmf_vma(vmf), vmf->address, vmf->orig_pte);

	__mm_vmf_set_page(vmf, page);
	return page;
}
#else
#define __mm_vmf_set_normal_page(vmf) ({				\
	struct page *__p = vm_normal_page((vmf)->vma, (vmf)->address,	\
					  (vmf)->orig_pte);		\
	__mm_vmf_set_page((vmf), __p);					\
	__p;								\
})
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__mm_wp_page_shared_vmf(struct vm_fault *vmf)
{
	return wp_page_shared(vmf, page_folio(__mm_vmf_page(vmf)));
}
#endif

static vm_fault_t do_wp_page(struct vm_fault *vmf)
	__releases(vmf->ptl)
{
	const bool unshare = vmf->flags & FAULT_FLAG_UNSHARE;
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct folio *folio = NULL;
	pte_t *__mm_single __safec_nullable ptep = __mm_vmf_pte(vmf);
	struct page *__mm_single __safec_nullable page;
	pte_t pte;

	if (unlikely(!ptep))
		return VM_FAULT_SIGBUS;

	if (likely(!unshare)) {
		pte_t orig_ptent = ptep_get(ptep);

		if (userfaultfd_pte_wp(vma, orig_ptent)) {
			if (!userfaultfd_wp_async(vma)) {
				__mm_vmf_pte_unmap_unlock_self(vmf);
				return handle_userfault(vmf, VM_UFFD_WP);
			}

			/*
			 * Nothing needed (cache flush, TLB invalidations,
			 * etc.) because we're only removing the uffd-wp bit,
			 * which is completely invisible to the user.
			 */
			pte = pte_clear_uffd(orig_ptent);
			ptep = __mm_vmf_pte(vmf);
			if (unlikely(!ptep))
				return VM_FAULT_SIGBUS;

			__mm_set_pte_at_unchecked(__safec_vma_mm(__mm_vmf_vma(vmf)),
						  vmf->address, ptep, pte);
			/*
			 * Update this to be prepared for following up CoW
			 * handling
			 */
			vmf->orig_pte = pte;
		}

		/*
		 * Userfaultfd write-protect can defer flushes. Ensure the TLB
		 * is flushed in this case before copying.
		 */
		if (unlikely(userfaultfd_wp(vma) &&
			     mm_tlb_flush_pending(__safec_vma_mm(vma))))
			flush_tlb_page(vma, vmf->address);
	}

	page = __mm_vmf_set_normal_page(vmf);

	if (page)
		folio = page_folio(page);

	/*
	 * Shared mapping: we are guaranteed to have VM_WRITE and
	 * FAULT_FLAG_WRITE set at this point.
	 */
	vma = __mm_vmf_vma(vmf);
	if (vma->vm_flags & (VM_SHARED | VM_MAYSHARE)) {
		/*
		 * VM_MIXEDMAP !pfn_valid() case, or VM_SOFTDIRTY clear on a
		 * VM_PFNMAP VMA. FS DAX also wants ops->pfn_mkwrite called.
		 *
		 * We should not cow pages in a shared writeable mapping.
		 * Just mark the pages writable and/or call ops->pfn_mkwrite.
		 */
		if (!page || is_fsdax_page(page)) {
			__mm_vmf_set_page(vmf, NULL);
			return wp_pfn_shared(vmf);
		}
		if (unlikely(!folio)) {
			__mm_vmf_set_page(vmf, NULL);
			return wp_pfn_shared(vmf);
		}
#ifdef __SAFE_C__
		return __mm_wp_page_shared_vmf(vmf);
#else
		return wp_page_shared(vmf, folio);
#endif
	}

	/*
	 * Private mapping: create an exclusive anonymous page copy if reuse
	 * is impossible. We might miss VM_WRITE for FOLL_FORCE handling.
	 *
	 * If we encounter a page that is marked exclusive, we must reuse
	 * the page without further checks.
	 */
	if (page && folio && folio_test_anon(folio) &&
	    (PageAnonExclusive(page) ||
	     __mm_wp_can_reuse_anon_folio(folio, vma))) {
		if (!PageAnonExclusive(page))
			SetPageAnonExclusive(page);
		if (unlikely(unshare)) {
			__mm_vmf_pte_unmap_unlock_self(vmf);
			return 0;
		}
		folio = page_folio(__mm_vmf_page(vmf));
#ifdef __SAFE_C__
		__mm_wp_page_reuse_vmf(vmf);
#else
		wp_page_reuse(vmf, folio);
#endif
		return 0;
	}
	/*
	 * Ok, we need to copy. Oh, well..
	 */
	if (folio)
		folio_get(folio);

	__mm_vmf_pte_unmap_unlock_self(vmf);
#ifdef CONFIG_KSM
	if (folio && folio_test_ksm(folio))
		count_vm_event(COW_KSM);
#endif
	return wp_page_copy(vmf);
}

static inline void unmap_mapping_range_tree(struct address_space *mapping,
					    pgoff_t first_index,
					    pgoff_t last_index,
					    struct zap_details *details)
{
	struct vm_area_struct *vma;
	struct mmu_gather tlb;

	mapping_rmap_tree_foreach(vma, mapping, first_index, last_index) {
		const pgoff_t start_idx = max(first_index, vma_start_pgoff(vma));
		const pgoff_t end_idx = min(last_index, vma_last_pgoff(vma)) + 1;
		const pgoff_t offset = start_idx - vma_start_pgoff(vma);
		const unsigned long offset_bytes = offset << PAGE_SHIFT;
		const unsigned long start = vma->vm_start + offset_bytes;
		const unsigned long size = (end_idx - start_idx) << PAGE_SHIFT;

		tlb_gather_mmu(&tlb, __safec_vma_mm(vma));
		zap_vma_range_batched(&tlb, vma, start, size, details);
		tlb_finish_mmu(&tlb);
	}
}

/**
 * unmap_mapping_folio() - Unmap single folio from processes.
 * @folio: The locked folio to be unmapped.
 *
 * Unmap this folio from any userspace process which still has it mmaped.
 * Typically, for efficiency, the range of nearby pages has already been
 * unmapped by unmap_mapping_pages() or unmap_mapping_range().  But once
 * truncation or invalidation holds the lock on a folio, it may find that
 * the page has been remapped again: and then uses unmap_mapping_folio()
 * to unmap it finally.
 */
void unmap_mapping_folio(struct folio *folio)
{
	struct address_space *mapping = __mm_folio_mapping(folio);
	struct zap_details details = { };
	pgoff_t	first_index;
	pgoff_t	last_index;

	if (unlikely(!mapping))
		return;
	VM_BUG_ON(!folio_test_locked(folio));

	first_index = __mm_folio_index(folio);
	last_index = folio_next_index(folio) - 1;

	details.skip_cows = true;
	__mm_zap_details_set_folio(&details, folio);
	details.zap_flags = ZAP_FLAG_DROP_MARKER;

	mapping = __mm_folio_mapping(folio);
	if (!mapping)
		return;
	__mm_i_mmap_lock_read(mapping);
	if (unlikely(__mm_mapping_mapped(mapping)))
		unmap_mapping_range_tree(mapping, first_index,
					 last_index, &details);
	__mm_i_mmap_unlock_read(mapping);
}

/**
 * unmap_mapping_pages() - Unmap pages from processes.
 * @mapping: The address space containing pages to be unmapped.
 * @start: Index of first page to be unmapped.
 * @nr: Number of pages to be unmapped.  0 to unmap to end of file.
 * @even_cows: Whether to unmap even private COWed pages.
 *
 * Unmap the pages in this address space from any userspace process which
 * has them mmaped.  Generally, you want to remove COWed pages as well when
 * a file is being truncated, but not when invalidating pages from the page
 * cache.
 */
void unmap_mapping_pages(struct address_space *mapping, pgoff_t start,
		pgoff_t nr, bool even_cows)
{
	struct zap_details details = { };
	pgoff_t	first_index = start;
	pgoff_t	last_index = start + nr - 1;

	details.skip_cows = !even_cows;
	if (last_index < first_index)
		last_index = ULONG_MAX;

	__mm_i_mmap_lock_read(mapping);
	if (unlikely(__mm_mapping_mapped(mapping)))
		unmap_mapping_range_tree(mapping, first_index,
					 last_index, &details);
	__mm_i_mmap_unlock_read(mapping);
}
EXPORT_SYMBOL_GPL(unmap_mapping_pages);

/**
 * unmap_mapping_range - unmap the portion of all mmaps in the specified
 * address_space corresponding to the specified byte range in the underlying
 * file.
 *
 * @mapping: the address space containing mmaps to be unmapped.
 * @holebegin: byte in first page to unmap, relative to the start of
 * the underlying file.  This will be rounded down to a PAGE_SIZE
 * boundary.  Note that this is different from truncate_pagecache(), which
 * must keep the partial page.  In contrast, we must get rid of
 * partial pages.
 * @holelen: size of prospective hole in bytes.  This will be rounded
 * up to a PAGE_SIZE boundary.  A holelen of zero truncates to the
 * end of the file.
 * @even_cows: 1 when truncating a file, unmap even private COWed pages;
 * but 0 when invalidating pagecache, don't throw away private data.
 */
void unmap_mapping_range(struct address_space *mapping,
		loff_t const holebegin, loff_t const holelen, int even_cows)
{
	pgoff_t hba = (u64)holebegin >> PAGE_SHIFT;
	pgoff_t hlen = ((u64)holelen + PAGE_SIZE - 1) >> PAGE_SHIFT;

	/* Check for overflow. */
	if (sizeof(holelen) > sizeof(hlen)) {
		long long holeend =
			(holebegin + holelen + PAGE_SIZE - 1) >> PAGE_SHIFT;
		if (holeend & ~(long long)ULONG_MAX)
			hlen = ULONG_MAX - hba + 1;
	}

	unmap_mapping_pages(mapping, hba, hlen, even_cows);
}
EXPORT_SYMBOL(unmap_mapping_range);

/*
 * Restore a potential device exclusive pte to a working pte entry
 */
#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__mm_folio_lock_or_retry_wrap(struct vm_fault *vmf)
{
	return folio_lock_or_retry(page_folio(__mm_vmf_page(vmf)), vmf);
}
#else
#define __mm_folio_lock_or_retry_wrap(vmf) \
	folio_lock_or_retry(page_folio((vmf)->page), (vmf))
#endif

static vm_fault_t remove_device_exclusive_entry(struct vm_fault *vmf)
{
	struct page *__mm_single __safec_nullable raw_page = __mm_vmf_page(vmf);
	pmd_t *__mm_single __safec_nullable raw_pmd = __mm_vmf_pmd(vmf);
	struct page *__mm_single page;
	pmd_t *__mm_single pmd;
	struct folio *folio;
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct mmu_notifier_range range;
	pte_t *__mm_single __safec_nullable raw_ptep;
	vm_fault_t ret;

	if (unlikely(!raw_page))
		return 0;
	if (unlikely(!raw_pmd))
		return 0;
	page = raw_page;
	pmd = raw_pmd;

	folio = page_folio(page);

	/*
	 * We need a reference to lock the folio because we don't hold
	 * the PTL so a racing thread can remove the device-exclusive
	 * entry and unmap it. If the folio is free the entry must
	 * have been removed already. If it happens to have already
	 * been re-allocated after being freed all we do is lock and
	 * unlock it.
	 */
	if (!folio_try_get(folio))
		return 0;

	ret = __mm_folio_lock_or_retry_wrap(vmf);
	if (ret) {
#ifdef __SAFE_C__
		{
			struct page *__mm_single __safec_nullable p = __mm_vmf_page(vmf);

			if (p)
				folio_put(page_folio(p));
		}
#else
		folio_put(folio);
#endif
		return ret;
	}
	mmu_notifier_range_init_owner(&range, MMU_NOTIFY_CLEAR, 0,
				__safec_vma_mm(vma), vmf->address & PAGE_MASK,
				(vmf->address & PAGE_MASK) + PAGE_SIZE, NULL);
	mmu_notifier_invalidate_range_start(&range);

	vma = __mm_vmf_vma(vmf);
	pmd = __mm_vmf_pmd(vmf);
	if (unlikely(!pmd))
		return 0;
	raw_ptep = __mm_vmf_pte_map_lock(vmf, __safec_vma_mm(vma), pmd,
					 vmf->address);
	if (raw_ptep) {
		pte_t *__mm_single ptep = raw_ptep;

		vma = __mm_vmf_vma(vmf);
		if (likely(pte_same(ptep_get(ptep), vmf->orig_pte))) {
			struct page *__mm_single __safec_nullable p = __mm_vmf_page(vmf);

			if (likely(p))
				__mm_restore_exclusive_pte(vma, page_folio(p), p,
							   vmf->address, ptep,
							   vmf->orig_pte);
		}
		ptep = __mm_vmf_pte(vmf);
		if (likely(ptep))
			__mm_vmf_pte_unmap_unlock(vmf, ptep);
	}
#ifdef __SAFE_C__
	{
		struct page *__mm_single __safec_nullable p = __mm_vmf_page(vmf);

		if (likely(p)) {
			folio = page_folio(p);
			folio_unlock(folio);
			folio_put(folio);
		}
	}
#else
	folio_unlock(folio);
	folio_put(folio);
#endif

	mmu_notifier_invalidate_range_end(&range);
	return 0;
}

/*
 * Check if we should call folio_free_swap to free the swap cache.
 * folio_free_swap only frees the swap cache to release the slot if swap
 * count is zero, so we don't need to check the swap count here.
 */
static inline bool should_try_to_free_swap(struct swap_info_struct *si,
					   struct folio *folio,
					   struct vm_area_struct *vma,
					   bool exclusive,
					   unsigned int fault_flags)
{
	if (!folio_test_swapcache(folio))
		return false;
	/*
	 * Always try to free swap cache for SWP_SYNCHRONOUS_IO devices. Swap
	 * cache can help save some IO or memory overhead, but these devices
	 * are fast, and meanwhile, swap cache pinning the slot deferring the
	 * release of metadata or fragmentation is a more critical issue.
	 */
	if (data_race(si->flags & SWP_SYNCHRONOUS_IO))
		return true;
	if (mem_cgroup_swap_full(folio) || (vma->vm_flags & VM_LOCKED) ||
	    folio_test_mlocked(folio))
		return true;

	/*
	 * Free the swapcache only if we are the exclusive user and
	 * this is a write fault.
	 */
	return (fault_flags & FAULT_FLAG_WRITE) && exclusive;
}

static vm_fault_t pte_marker_clear(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
	pte_t *__mm_single __safec_nullable pte;

	if (unlikely(!pmd))
		return 0;
	pte = __mm_vmf_pte_map_lock(vmf, __safec_vma_mm(vma), pmd,
				    vmf->address);
	if (!pte)
		return 0;
	/*
	 * Be careful so that we will only recover a special uffd-wp pte into a
	 * none pte.  Otherwise it means the pte could have changed, so retry.
	 *
	 * This should also cover the case where e.g. the pte changed
	 * quickly from a PTE_MARKER_UFFD_WP into PTE_MARKER_POISONED.
	 * So pte_is_marker() check is not enough to safely drop the pte.
	 */
	if (pte_same(vmf->orig_pte, ptep_get(pte)))
		__mm_pte_clear_unchecked(__safec_vma_mm(__mm_vmf_vma(vmf)),
					 vmf->address, pte);
	__mm_vmf_pte_unmap_unlock(vmf, pte);
	return 0;
}

static vm_fault_t do_pte_missing(struct vm_fault *vmf)
{
	if (vma_is_anonymous(__mm_vmf_vma(vmf)))
		return do_anonymous_page(vmf);
	else
		return do_fault(vmf);
}

/*
 * This is actually a page-missing access, but with uffd-wp special pte
 * installed.  It means this pte was wr-protected before being unmapped.
 */
static vm_fault_t pte_marker_handle_uffd_wp(struct vm_fault *vmf)
{
	/*
	 * Just in case there're leftover special ptes even after the region
	 * got unregistered - we can simply clear them.
	 */
	if (unlikely(!userfaultfd_wp(__mm_vmf_vma(vmf))))
		return pte_marker_clear(vmf);

	return do_pte_missing(vmf);
}

static vm_fault_t handle_pte_marker(struct vm_fault *vmf)
{
	const softleaf_t entry = softleaf_from_pte(vmf->orig_pte);
	const pte_marker marker = softleaf_to_marker(entry);

	/*
	 * PTE markers should never be empty.  If anything weird happened,
	 * the best thing to do is to kill the process along with its mm.
	 */
	if (WARN_ON_ONCE(!marker))
		return VM_FAULT_SIGBUS;

	/* Higher priority than uffd-wp when data corrupted */
	if (marker & PTE_MARKER_POISONED)
		return VM_FAULT_HWPOISON;

	/* Hitting a guard page is always a fatal condition. */
	if (marker & PTE_MARKER_GUARD)
		return VM_FAULT_SIGSEGV;

	if (softleaf_is_uffd_wp_marker(entry))
		return pte_marker_handle_uffd_wp(vmf);

	/* This is an unknown pte marker */
	return VM_FAULT_SIGBUS;
}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
/*
 * Check if the PTEs within a range are contiguous swap entries.
 */
static bool can_swapin_thp(struct vm_fault *vmf, pte_t *ptep, int nr_pages)
{
	unsigned long addr;
	int idx;
	pte_t pte;

	addr = ALIGN_DOWN(vmf->address, nr_pages * PAGE_SIZE);
	idx = (vmf->address - addr) / PAGE_SIZE;
	pte = ptep_get(ptep);

	if (!pte_same(pte, pte_move_swp_offset(vmf->orig_pte, -idx)))
		return false;
	/*
	 * swap_read_folio() can't handle the case a large folio is hybridly
	 * from different backends. And they are likely corner cases. Similar
	 * things might be added once zswap support large folios.
	 */
	if (swap_pte_batch(ptep, nr_pages, pte) != nr_pages)
		return false;
	return true;
}

static inline unsigned long thp_swap_suitable_orders(pgoff_t swp_offset,
						     unsigned long addr,
						     unsigned long orders)
{
	int order, nr;

	order = highest_order(orders);

	/*
	 * To swap in a THP with nr pages, we require that its first swap_offset
	 * is aligned with that number, as it was when the THP was swapped out.
	 * This helps filter out most invalid entries.
	 */
	while (orders) {
		nr = 1 << order;
		if ((addr >> PAGE_SHIFT) % nr == swp_offset % nr)
			break;
		order = next_order(&orders, order);
	}

	return orders;
}

static unsigned long thp_swapin_suitable_orders(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	unsigned long orders;
	unsigned long addr;
	softleaf_t entry;
	spinlock_t *ptl;
	pte_t *pte;
	int order;

	/*
	 * If uffd is active for the vma we need per-page fault fidelity to
	 * maintain the uffd semantics.
	 */
	if (unlikely(userfaultfd_armed(vma)))
		return 0;

	/*
	 * A large swapped out folio could be partially or fully in zswap. We
	 * lack handling for such cases, so fallback to swapping in order-0
	 * folio.
	 */
	if (!zswap_never_enabled())
		return 0;

	entry = softleaf_from_pte(vmf->orig_pte);
	/*
	 * Get a list of all the (large) orders below PMD_ORDER that are enabled
	 * and suitable for swapping THP.
	 */
	orders = thp_vma_allowable_orders(vma, vma->vm_flags, TVA_PAGEFAULT,
					  BIT(PMD_ORDER) - 1);
	orders = thp_vma_suitable_orders(vma, vmf->address, orders);
	orders = thp_swap_suitable_orders(swp_offset(entry),
					  vmf->address, orders);

	if (!orders)
		return 0;

	pte = pte_offset_map_lock(vmf->vma->vm_mm, vmf->pmd,
				  vmf->address & PMD_MASK, &ptl);
	if (unlikely(!pte))
		return 0;

	/*
	 * For do_swap_page, find the highest order where the aligned range is
	 * completely swap entries with contiguous swap offsets.
	 */
	order = highest_order(orders);
	while (orders) {
		addr = ALIGN_DOWN(vmf->address, PAGE_SIZE << order);
		if (can_swapin_thp(vmf, pte + pte_index(addr), 1 << order))
			break;
		order = next_order(&orders, order);
	}

	pte_unmap_unlock(pte, ptl);

	return orders;
}
#else /* !CONFIG_TRANSPARENT_HUGEPAGE */
static unsigned long thp_swapin_suitable_orders(struct vm_fault *vmf)
{
	return 0;
}
#endif /* CONFIG_TRANSPARENT_HUGEPAGE */

/* Sanity check that a folio is fully exclusive */
static void check_swap_exclusive(struct folio *folio, swp_entry_t entry,
				 unsigned int nr_pages)
{
	/* Called under PT locked and folio locked, the swap count is stable */
	do {
		VM_WARN_ON_ONCE_FOLIO(__swap_count(entry) != 1, folio);
		entry.val++;
	} while (--nr_pages);
}

/*
 * Get the address range in which a folio might be mapped, assuming its pages
 * are mapped consecutively and the folio page at the given idx is mapped at
 * the given address.
 */
static void folio_pte_range(const struct folio *folio,
		const struct vm_area_struct *vma, unsigned long addr,
		unsigned long idx, unsigned long *start, unsigned long *end)
{
	/* Stay within the page table and VMA boundaries. */
	const unsigned long pmd_start = addr & PMD_MASK;
	const unsigned long lower = max(pmd_start, vma->vm_start);
	const unsigned long upper = pte_table_clamped_end(addr, vma->vm_end);
	const unsigned long offset = idx << PAGE_SHIFT;

	/*
	 * Avoid start/end addresses wrapping by not adding/subtracting more
	 * than the lower/upper limits would allow.
	 */
	*start = addr - min(addr - lower, offset);
	*end = addr + min(upper - addr, folio_size(folio) - offset);
}

/*
 * We enter with either the VMA lock or the mmap_lock held (see
 * FAULT_FLAG_VMA_LOCK), and pte mapped but not yet locked.
 * We return with pte unmapped and unlocked.
 *
 * When returning, the lock may have been released in the same cases
 * as done by filemap_fault().
 */
__unsafe static __always_inline void
__mm_folio_pte_range_unchecked(struct folio *_Unchecked folio,
			       const struct vm_area_struct *vma,
			       unsigned long addr, unsigned long idx,
			       unsigned long *start, unsigned long *end)
{
	folio_pte_range(folio, (struct vm_area_struct *)vma, addr, idx, start,
			end);
}

__unsafe static __always_inline pte_t
__mm_pte_mkwrite_const(pte_t pte, const struct vm_area_struct *vma)
{
	return pte_mkwrite(pte, (struct vm_area_struct *)vma);
}

__unsafe static __always_inline bool
__mm_pte_needs_soft_dirty_wp_const(const struct vm_area_struct *vma, pte_t pte)
{
	return pte_needs_soft_dirty_wp((struct vm_area_struct *)vma, pte);
}

__unsafe static __always_inline bool
__mm_userfaultfd_pte_wp_const(const struct vm_area_struct *vma, pte_t pte)
{
	return userfaultfd_pte_wp((struct vm_area_struct *)vma, pte);
}

__unsafe static __always_inline bool
__mm_userfaultfd_rwp_const(const struct vm_area_struct *vma)
{
	return userfaultfd_rwp((struct vm_area_struct *)vma);
}

__unsafe static __always_inline void
__mm_flush_icache_pages_const(const struct vm_area_struct *vma,
			      struct page *_Unchecked page,
			      unsigned int nr)
{
	flush_icache_pages((struct vm_area_struct *)vma, page, nr);
}

static __always_inline void
__mm_folio_add_new_anon_rmap(struct folio *folio,
			     struct vm_area_struct *_Unchecked vma,
			     unsigned long address, rmap_t flags)
{
	__unsafe { folio_add_new_anon_rmap(folio, vma, address, flags); }
}

static __always_inline void
__mm_folio_add_lru_vma(struct folio *folio,
		       struct vm_area_struct *_Unchecked vma)
{
	__unsafe { folio_add_lru_vma(folio, vma); }
}

static __always_inline void
__mm_folio_add_anon_rmap_ptes(struct folio *folio,
			      struct page *_Unchecked page, int nr_pages,
			      struct vm_area_struct *_Unchecked vma,
			      unsigned long address, rmap_t flags)
{
	__unsafe {
		folio_add_anon_rmap_ptes(folio, page, nr_pages, vma, address,
					 flags);
	}
}

__unsafe static __always_inline void
__mm_folio_put_swap_file(struct folio *folio, swp_entry_t entry)
{
	folio_put_swap(folio, folio_file_page(folio, swp_offset(entry)));
}

static __always_inline void
__mm_folio_put_swap_page(struct folio *folio,
			 struct page *_Unchecked __safec_nullable page)
{
	__unsafe { folio_put_swap(folio, page); }
}

__unsafe static __always_inline bool
__mm_should_try_to_free_swap(struct swap_info_struct *_Unchecked si,
			     struct folio *_Unchecked folio,
			     const struct vm_area_struct *vma, bool exclusive,
			     unsigned int flags)
{
	return should_try_to_free_swap(si, folio,
				       (struct vm_area_struct *)vma, exclusive,
				       flags);
}

vm_fault_t do_swap_page(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct folio *swapcache = NULL, *folio;
	struct page *page;
	struct swap_info_struct *si = NULL;
	rmap_t rmap_flags = RMAP_NONE;
	bool exclusive = false;
	bool rwp_restore = false;
	softleaf_t entry;
	pte_t pte;
	vm_fault_t ret = 0;
	int nr_pages;
	unsigned long page_idx;
	unsigned long address;
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
	pte_t *__mm_single ptep;
#ifdef __SAFE_C__
	struct __mm_folio_box fbox = { };
	struct __mm_folio_box ksm_fbox = { };
	unsigned long saved_page_idx = 0;
#endif

	if (!pte_unmap_same(vmf))
		goto out;
	pmd = __mm_vmf_pmd(vmf);
	if (unlikely(!pmd)) {
		ret = VM_FAULT_SIGBUS;
		goto out;
	}

	entry = softleaf_from_pte(vmf->orig_pte);
	if (unlikely(!softleaf_is_swap(entry))) {
		if (softleaf_is_migration(entry)) {
			vma = __mm_vmf_vma(vmf);
			__mm_migration_entry_wait(__safec_vma_mm(vma), pmd,
						  vmf->address);
		} else if (softleaf_is_device_exclusive(entry)) {
			__mm_vmf_set_page(vmf, softleaf_to_page(entry));
			ret = remove_device_exclusive_entry(vmf);
		} else if (softleaf_is_device_private(entry)) {
			struct page *__mm_single devpage;
			pte_t *__mm_single __safec_nullable raw_dev_ptep;
			pte_t *__mm_single dev_ptep;

			if (vmf->flags & FAULT_FLAG_VMA_LOCK) {
				/*
				 * migrate_to_ram is not yet ready to operate
				 * under VMA lock.
				 */
				vma = __mm_vmf_vma(vmf);
				vma_end_read(vma);
				ret = VM_FAULT_RETRY;
				goto out;
			}

			devpage = softleaf_to_page(entry);
			__mm_vmf_set_page(vmf, devpage);
			pmd = __mm_vmf_pmd(vmf);
			if (unlikely(!pmd)) {
				ret = VM_FAULT_SIGBUS;
				goto out;
			}
			raw_dev_ptep = __mm_vmf_pte_map_lock(
				vmf, __safec_vma_mm(__mm_vmf_vma(vmf)), pmd,
				vmf->address);
			if (unlikely(!raw_dev_ptep))
				goto unlock;
			dev_ptep = raw_dev_ptep;
			if (unlikely(!pte_same(ptep_get(dev_ptep),
							vmf->orig_pte)))
				goto unlock;

			/*
			 * Get a folio reference while we know the folio can't
			 * be freed.
			 */
			folio = page_folio(devpage);
			if (folio_trylock(folio)) {
				struct dev_pagemap *pgmap;

				folio_get(folio);
				__mm_vmf_pte_unmap_unlock(vmf, dev_ptep);
				pgmap = page_pgmap(devpage);
				if (!__mm_pgmap_has_migrate_to_ram(pgmap)) {
					WARN_ON_ONCE(1);
					ret = VM_FAULT_SIGBUS;
				} else {
					ret = __mm_pgmap_migrate_to_ram(vmf,
									pgmap);
				}
				/* migrate_to_ram() might have split the folio. */
				folio = page_folio(__mm_vmf_page(vmf));
				folio_unlock(folio);
				folio_put(folio);
			} else {
				__mm_pte_unmap(dev_ptep);
				__mm_vmf_softleaf_wait(vmf, entry);
			}
		} else if (softleaf_is_hwpoison(entry)) {
			ret = VM_FAULT_HWPOISON;
		} else if (softleaf_is_marker(entry)) {
			ret = handle_pte_marker(vmf);
		} else {
			vma = __mm_vmf_vma(vmf);
			print_bad_pte(vma, vmf->address, vmf->orig_pte, NULL);
			ret = VM_FAULT_SIGBUS;
		}
		goto out;
	}

	/* Prevent swapoff from happening to us, and reject a bad entry. */
	si = __mm_get_swap_device(entry);
	if (!si || IS_ERR(si)) {
		if (si && IS_ERR(si))
			ret = VM_FAULT_SIGBUS;
		goto out;
	}

	folio = __mm_swap_cache_get_folio(entry);
	if (folio) {
		vma = __mm_vmf_vma(vmf);
		swap_update_readahead(folio, vma, vmf->address);
	}
	if (!folio) {
		/* Swapin bypasses readahead for SWP_SYNCHRONOUS_IO devices */
		if (data_race(si->flags & SWP_SYNCHRONOUS_IO))
			folio = swapin_sync(entry, GFP_HIGHUSER_MOVABLE,
					    thp_swapin_suitable_orders(vmf) | BIT(0),
					    vmf, NULL, 0);
		else
			folio = swapin_readahead(entry, GFP_HIGHUSER_MOVABLE, vmf);

		if (!folio || IS_ERR(folio)) {
			/*
			 * Back out if somebody else faulted in this pte
			 * while we released the pte lock.
			 */
			pmd_t *__mm_single __safec_nullable bpmd =
				__mm_vmf_pmd(vmf);
			pte_t *__mm_single __safec_nullable back_ptep = NULL;

			if (bpmd)
				back_ptep = __mm_vmf_pte_map_lock(vmf,
					__safec_vma_mm(__mm_vmf_vma(vmf)),
					bpmd, vmf->address);
			if (likely(back_ptep &&
				   pte_same(ptep_get(back_ptep), vmf->orig_pte)))
				ret = VM_FAULT_OOM;
			folio = 0;
			goto unlock;
		}

		/* Had to read the page from swap area: Major fault */
		ret = VM_FAULT_MAJOR;
		count_vm_event(PGMAJFAULT);
		vma = __mm_vmf_vma(vmf);
		__mm_count_memcg_pgmajfault(vma);
	}

	swapcache = folio;
#ifdef __SAFE_C__
	__mm_fbox_set(&fbox, folio);
	ret |= __mm_folio_lock_or_retry_box(&fbox, vmf);
	folio = __mm_fbox_get(&fbox);
	swapcache = folio;
#else
	ret |= folio_lock_or_retry(folio, vmf);
#endif
	if (ret & VM_FAULT_RETRY)
		goto out_release;

	page = folio_file_page(folio, swp_offset(entry));
	/*
	 * Make sure folio_free_swap() or swapoff did not release the
	 * swapcache from under us.  The page pin, and pte_same test
	 * below, are not enough to exclude that.  Even if it is still
	 * swapcache, we need to check that the page's swap has not
	 * changed.
	 */
	if (unlikely(!folio_matches_swap_entry(folio, entry)))
		goto out_page;

	if (unlikely(PageHWPoison(page))) {
		/*
		 * hwpoisoned dirty swapcache pages are kept for killing
		 * owner processes (which may be unknown at hwpoison time)
		 */
		ret = VM_FAULT_HWPOISON;
		goto out_page;
	}

	/*
	 * KSM sometimes has to copy on read faults, for example, if
	 * folio->index of non-ksm folios would be nonlinear inside the
	 * anon VMA -- the ksm flag is lost on actual swapout.
	 */
	vma = __mm_vmf_vma(vmf);
#ifdef __SAFE_C__
	saved_page_idx = folio_page_idx(folio, page);
	folio = __mm_ksm_might_need_to_copy(folio, page, vma, vmf->address);
	if (unlikely(!folio)) {
		ret = VM_FAULT_OOM;
		folio = __mm_fbox_get(&fbox);
		goto out_page;
	} else if (unlikely(IS_ERR(folio))) {
		ret = VM_FAULT_HWPOISON;
		folio = __mm_fbox_get(&fbox);
		goto out_page;
	} else if ((unsigned long)folio != __mm_fbox_addr(&fbox)) {
		saved_page_idx = 0;
		page = __mm_folio_page(folio, 0);
	}
	__mm_fbox_set(&ksm_fbox, folio);
#else
	folio = __mm_ksm_might_need_to_copy(folio, page, vma, vmf->address);
	if (unlikely(!folio)) {
		ret = VM_FAULT_OOM;
		folio = swapcache;
		goto out_page;
	} else if (unlikely(IS_ERR(folio))) {
		ret = VM_FAULT_HWPOISON;
		folio = swapcache;
		goto out_page;
	} else if (folio != swapcache)
		page = __mm_folio_page(folio, 0);
#endif

	folio_throttle_swaprate(folio, GFP_KERNEL);

	/*
	 * Back out if somebody else already faulted in this pte.
	 */
	vma = __mm_vmf_vma(vmf);
	pmd = __mm_vmf_pmd(vmf);
	if (unlikely(!pmd))
		goto out_nomap;
	{
		pte_t *__mm_single __safec_nullable raw_ptep =
			__mm_vmf_pte_map_lock(vmf, __safec_vma_mm(vma), pmd,
					      vmf->address);

		if (unlikely(!raw_ptep))
			goto out_nomap;
		ptep = raw_ptep;
		if (unlikely(!pte_same(ptep_get(ptep), vmf->orig_pte)))
			goto out_nomap;
	}

	if (unlikely(!folio_test_uptodate(folio))) {
		ret = VM_FAULT_SIGBUS;
		goto out_nomap;
	}

	nr_pages = 1;
	page_idx = 0;
	address = vmf->address;
	if (folio_test_large(folio) && folio_test_swapcache(folio)) {
		const int nr = folio_nr_pages(folio);
#ifdef __SAFE_C__
		const unsigned long idx = saved_page_idx;
#else
		const unsigned long idx = folio_page_idx(folio, page);
#endif
		unsigned long folio_start, folio_end;
		pte_t *folio_ptep;
		pte_t folio_pte;

		vma = __mm_vmf_vma(vmf);
		__mm_folio_pte_range_unchecked(folio, vma, address, idx,
					       &folio_start, &folio_end);
		if (unlikely((folio_end - folio_start) >> PAGE_SHIFT != nr))
			goto check_folio;

		folio_ptep = __mm_pte_sub(ptep, idx);
		folio_pte = ptep_get(folio_ptep);
		if (!pte_same(folio_pte, pte_move_swp_offset(vmf->orig_pte, -idx)) ||
		    swap_pte_batch(folio_ptep, nr, folio_pte) != nr)
			goto check_folio;

		page_idx = idx;
		address = folio_start;
		ptep = folio_ptep;
		nr_pages = nr;
		entry = __mm_folio_swap(folio);
		page = __mm_folio_page(folio, 0);
	}

check_folio:
	/*
	 * PG_anon_exclusive reuses PG_mappedtodisk for anon pages. A swap pte
	 * must never point at an anonymous page in the swapcache that is
	 * PG_anon_exclusive. Sanity check that this holds and especially, that
	 * no filesystem set PG_mappedtodisk on a page in the swapcache. Sanity
	 * check after taking the PT lock and making sure that nobody
	 * concurrently faulted in this page and set PG_anon_exclusive.
	 */
	__mm_bug_on(!folio_test_anon(folio) && folio_test_mappedtodisk(folio));
#ifdef __SAFE_C__
	page = __mm_folio_page(folio, saved_page_idx);
#endif
	__mm_bug_on(folio_test_anon(folio) && PageAnonExclusive(page));

	/*
	 * If a large folio already belongs to anon mapping, then we
	 * can just go on and map it partially.
	 * If not, with the large swapin check above failing, the page table
	 * have changed, so sub pages might got charged to the wrong cgroup,
	 * or even should be shmem. So we have to free it and fallback.
	 * Nothing should have touched it, both anon and shmem checks if a
	 * large folio is fully applicable before use.
	 *
	 * This will be removed once we unify folio allocation in the swap cache
	 * layer, where allocation of a folio stabilizes the swap entries.
	 */
	if (!folio_test_anon(folio) && folio_test_large(folio) &&
	    nr_pages != folio_nr_pages(folio)) {
		if (!WARN_ON_ONCE(folio_test_dirty(folio)))
			swap_cache_del_folio(folio);
		goto out_nomap;
	}

	/*
	 * Check under PT lock (to protect against concurrent fork() sharing
	 * the swap entry concurrently) for certainly exclusive pages.
	 */
	if (!folio_test_ksm(folio)) {
		/*
		 * The can_swapin_thp check above ensures all PTE have
		 * same exclusiveness. Checking just one PTE is fine.
		 */
		exclusive = pte_swp_exclusive(vmf->orig_pte);
		if (exclusive)
			check_swap_exclusive(folio, entry, nr_pages);
#ifdef __SAFE_C__
		if ((unsigned long)folio != __mm_fbox_addr(&fbox)) {
#else
		if (folio != swapcache) {
#endif
			/*
			 * We have a fresh page that is not exposed to the
			 * swapcache -> certainly exclusive.
			 */
			exclusive = true;
		} else if (exclusive && folio_test_writeback(folio) &&
			  data_race(si->flags & SWP_STABLE_WRITES)) {
			/*
			 * This is tricky: not all swap backends support
			 * concurrent page modifications while under writeback.
			 *
			 * So if we stumble over such a page in the swapcache
			 * we must not set the page exclusive, otherwise we can
			 * map it writable without further checks and modify it
			 * while still under writeback.
			 *
			 * For these problematic swap backends, simply drop the
			 * exclusive marker: this is perfectly fine as we start
			 * writeback only if we fully unmapped the page and
			 * there are no unexpected references on the page after
			 * unmapping succeeded. After fully unmapped, no
			 * further GUP references (FOLL_GET and FOLL_PIN) can
			 * appear, so dropping the exclusive marker and mapping
			 * it only R/O is fine.
			 */
			exclusive = false;
		}
	}

	/*
	 * Some architectures may have to restore extra metadata to the page
	 * when reading from swap. This metadata may be indexed by swap entry
	 * so this must be called before folio_put_swap().
	 */
	__mm_arch_swap_restore(entry, folio);

	vma = __mm_vmf_vma(vmf);
	__mm_add_mm_counter_vma_const(vma, MM_ANONPAGES, nr_pages);
	__mm_add_mm_counter_vma_const(vma, MM_SWAPENTS, -nr_pages);
#ifdef __SAFE_C__
	page = __mm_folio_page(folio, saved_page_idx);
#endif
	pte = mk_pte(page, vma->vm_page_prot);
	if (pte_swp_soft_dirty(vmf->orig_pte))
		pte = pte_mksoft_dirty(pte);
	if (pte_swp_uffd(vmf->orig_pte))
		pte = pte_mkuffd(pte);

	/*
	 * A page reclaimed while RWP-protected carries the uffd bit on
	 * its swap entry. Re-apply PAGE_NONE on swap-in so the first access
	 * still traps as an RWP fault. pte_modify() preserves _PAGE_UFFD.
	 */
	if (pte_swp_uffd(vmf->orig_pte) && __mm_userfaultfd_rwp_const(vma)) {
		pte = pte_modify(pte, PAGE_NONE);
		rwp_restore = true;
	}

	/*
	 * Similar logic as in do_wp_page(); however, optimize for pages that
	 * are certainly exclusive.
	 *
	 * Skip the write upgrade for an RWP-restored pte: it must stay
	 * PROT_NONE so the access retries through the RWP fault path
	 * (do_uffd_rwp()) rather than being made writable here.
	 */
	if (exclusive) {
		if (!rwp_restore &&
		    (vma->vm_flags & VM_WRITE) &&
		    !__mm_userfaultfd_pte_wp_const(vma, pte) &&
		    !__mm_pte_needs_soft_dirty_wp_const(vma, pte)) {
			pte = __mm_pte_mkwrite_const(pte, vma);
			if (vmf->flags & FAULT_FLAG_WRITE)
				pte = pte_mkdirty(pte);
		}
		rmap_flags |= RMAP_EXCLUSIVE;
	}
	folio_ref_add(folio, nr_pages - 1);
#ifdef __SAFE_C__
	page = __mm_folio_page(folio, saved_page_idx);
#endif
	__mm_flush_icache_pages_const(vma, page, nr_pages);
	vmf->orig_pte = pte_advance_pfn(pte, page_idx);

	/* ksm created a completely new copy */
#ifdef __SAFE_C__
	if (unlikely((unsigned long)folio != __mm_fbox_addr(&fbox))) {
		__mm_folio_add_new_anon_rmap(folio, vma, address,
					     RMAP_EXCLUSIVE);
		__mm_folio_add_lru_vma(folio, vma);
		__mm_folio_put_swap_file(__mm_fbox_get(&fbox), entry);
		folio = __mm_fbox_get(&ksm_fbox);
#else
	if (unlikely(folio != swapcache)) {
		__mm_folio_add_new_anon_rmap(folio, vma, address,
					     RMAP_EXCLUSIVE);
		__mm_folio_add_lru_vma(folio, vma);
		__mm_folio_put_swap_file(swapcache, entry);
#endif
	} else if (!folio_test_anon(folio)) {
		/*
		 * We currently only expect !anon folios that are fully
		 * mappable. See the comment after can_swapin_thp above.
		 */
		VM_WARN_ON_ONCE_FOLIO(folio_nr_pages(folio) != nr_pages, folio);
		VM_WARN_ON_ONCE_FOLIO(folio_mapped(folio), folio);
		__mm_folio_add_new_anon_rmap(folio, vma, address, rmap_flags);
		folio_put_swap(folio, NULL);
	} else {
		VM_WARN_ON_ONCE(nr_pages != 1 && nr_pages != folio_nr_pages(folio));
		__mm_folio_add_anon_rmap_ptes(folio, page, nr_pages, vma,
					      address, rmap_flags);
#ifdef __SAFE_C__
		page = __mm_folio_page(folio, saved_page_idx);
#endif
		__mm_folio_put_swap_page(folio, nr_pages == 1 ? page : NULL);
	}

	VM_BUG_ON(!folio_test_anon(folio) ||
			(pte_write(pte) && !PageAnonExclusive(page)));
	__mm_set_ptes_unchecked(__safec_vma_mm(vma), address, ptep, pte,
				nr_pages);
	__mm_arch_do_swap_page_nr(__safec_vma_mm(vma), vma, address,
				  pte, pte, nr_pages);

	/*
	 * Remove the swap entry and conditionally try to free up the swapcache.
	 * Do it after mapping, so raced page faults will likely see the folio
	 * in swap cache and wait on the folio lock.
	 */
#ifdef __SAFE_C__
	folio = __mm_fbox_get(&ksm_fbox);
#endif
	if (__mm_should_try_to_free_swap(si, folio, vma, exclusive, vmf->flags))
		folio_free_swap(folio);

	folio_unlock(folio);
#ifdef __SAFE_C__
	if (unlikely((unsigned long)folio != __mm_fbox_addr(&fbox))) {
#else
	if (unlikely(folio != swapcache)) {
#endif
		/*
		 * Hold the lock to avoid the swap entry to be reused
		 * until we take the PT lock for the pte_same() check
		 * (to avoid false positives from pte_same). For
		 * further safety release the lock after the folio_put_swap
		 * so that the swap count won't change under a
		 * parallel locked swapcache.
		 */
#ifdef __SAFE_C__
		{
			struct folio *__mm_single sc = __mm_fbox_get(&fbox);

			folio_unlock(sc);
			folio_put(sc);
		}
#else
		folio_unlock(swapcache);
		folio_put(swapcache);
#endif
	}

	/*
	 * For an RWP-restored pte, leave it PROT_NONE and let the write
	 * retry through the RWP fault path; do not COW it here, which would
	 * drop the marker for a non-exclusive page.
	 */
	if ((vmf->flags & FAULT_FLAG_WRITE) && !pte_write(pte) && !rwp_restore) {
		ret |= do_wp_page(vmf);
		if (ret & VM_FAULT_ERROR)
			ret &= VM_FAULT_ERROR;
		goto out;
	}

	/* No need to invalidate - it was non-present before */
	__mm_update_mmu_cache_range(vmf, vma, address, ptep, nr_pages);
unlock:
	if (__mm_vmf_pte(vmf))
		__mm_vmf_pte_unmap_unlock_self(vmf);
out:
	if (si && !IS_ERR(si))
		__mm_put_swap_device(si);
	return ret;
out_nomap:
	if (__mm_vmf_pte(vmf))
		__mm_vmf_pte_unmap_unlock_self(vmf);
out_page:
	if (folio_test_swapcache(folio))
		folio_free_swap(folio);
	folio_unlock(folio);
out_release:
	folio_put(folio);
#ifdef __SAFE_C__
	if ((unsigned long)folio != __mm_fbox_addr(&fbox)) {
#else
	if (folio != swapcache) {
#endif
#ifdef __SAFE_C__
		{
			struct folio *__mm_single sc = __mm_fbox_get(&fbox);

			folio_unlock(sc);
			folio_put(sc);
		}
#else
		folio_unlock(swapcache);
		folio_put(swapcache);
#endif
	}
	if (si)
		__mm_put_swap_device(si);
	return ret;
}

static bool pte_range_none(pte_t *pte, int nr_pages)
{
	int i;

	for (i = 0; i < nr_pages; i++) {
		if (!pte_none(ptep_get_lockless(__mm_pte_add(pte, i))))
			return false;
	}

	return true;
}

static struct folio *__safec_nullable alloc_anon_folio(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	unsigned long orders;
	struct folio *__single __safec_nullable folio;
	unsigned long addr;
	pte_t *pte;
	gfp_t gfp;
	int order;
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);

	/*
	 * If uffd is active for the vma we need per-page fault fidelity to
	 * maintain the uffd semantics.
	 */
	if (unlikely(userfaultfd_armed(vma)))
		goto fallback;

	/*
	 * Get a list of all the (large) orders below PMD_ORDER that are enabled
	 * for this vma. Then filter out the orders that can't be allocated over
	 * the faulting address and still be fully contained in the vma.
	 */
	orders = thp_vma_allowable_orders(vma, vma->vm_flags, TVA_PAGEFAULT,
					  BIT(PMD_ORDER) - 1);
	orders = thp_vma_suitable_orders(vma, vmf->address, orders);

	if (!orders || !pmd)
		goto fallback;

	pte = pte_offset_map(pmd, vmf->address & PMD_MASK);
	if (!pte)
		return __mm_err_folio(-EAGAIN);

	/*
	 * Find the highest order where the aligned range is completely
	 * pte_none(). Note that all remaining orders will be completely
	 * pte_none().
	 */
	order = highest_order(orders);
	while (orders) {
		addr = ALIGN_DOWN(vmf->address, PAGE_SIZE << order);
		if (pte_range_none(pte + pte_index(addr), 1 << order))
			break;
		order = next_order(&orders, order);
	}

	pte_unmap(pte);

	if (!orders)
		goto fallback;

	/* Try allocating the highest of the remaining orders. */
	gfp = vma_thp_gfp_mask(vma);
	while (orders) {
		addr = ALIGN_DOWN(vmf->address, PAGE_SIZE << order);
		folio = vma_alloc_folio(gfp, order, vma, addr);
		if (!folio)
			goto next;
		if (mem_cgroup_charge(folio, __safec_vma_mm(vma), gfp)) {
			count_mthp_stat(order, MTHP_STAT_ANON_FAULT_FALLBACK_CHARGE);
			folio_put(folio);
			goto next;
		}
		if (order > 1 && folio_memcg_alloc_deferred(folio)) {
			folio_put(folio);
			goto fallback;
		}
		folio_throttle_swaprate(folio, gfp);
		/*
		 * When a folio is not zeroed during allocation
		 * (__GFP_ZERO not used) or user folios require special
		 * handling, folio_zero_user() is used to make sure
		 * that the page corresponding to the faulting address
		 * will be hot in the cache after zeroing.
		 */
		if (user_alloc_needs_zeroing())
			folio_zero_user(folio, vmf->address);
		return folio;
next:
		count_mthp_stat(order, MTHP_STAT_ANON_FAULT_FALLBACK);
		order = next_order(&orders, order);
	}

fallback:
#endif
	return folio_prealloc(__safec_vma_mm(vma), vma, vmf->address, true);
}

void map_anon_folio_pte_nopf(struct folio *folio, pte_t *pte,
		struct vm_area_struct *vma, unsigned long addr,
		bool uffd_wp)
{
	const unsigned int nr_pages = folio_nr_pages(folio);
	pte_t entry = folio_mk_pte(folio, vma->vm_page_prot);

	entry = pte_sw_mkyoung(entry);

	entry = maybe_mkwrite(pte_mkdirty(entry), vma);
	if (uffd_wp)
		entry = pte_mkuffd(entry);

	folio_ref_add(folio, nr_pages - 1);
	folio_add_new_anon_rmap(folio, vma, addr, RMAP_EXCLUSIVE);
	folio_add_lru_vma(folio, vma);
	set_ptes(__safec_vma_mm(vma), addr, pte, entry, nr_pages);
	update_mmu_cache_range(NULL, vma, addr, pte, nr_pages);
}

static void map_anon_folio_pte_pf(struct folio *folio, pte_t *pte,
		struct vm_area_struct *vma, unsigned long addr, bool uffd_wp)
{
	const unsigned int order = folio_order(folio);

	map_anon_folio_pte_nopf(folio, pte, vma, addr, uffd_wp);
	add_mm_counter(__safec_vma_mm(vma), MM_ANONPAGES, 1L << order);
	count_mthp_stat(order, MTHP_STAT_ANON_FAULT_ALLOC);
}

static __always_inline void
__mm_map_anon_folio_pte_pf(struct folio *_Unchecked folio,
			   pte_t *_Unchecked pte,
			   struct vm_area_struct *_Unchecked vma,
			   unsigned long addr, bool uffd_wp)
{
	__unsafe { map_anon_folio_pte_pf(folio, pte, vma, addr, uffd_wp); }
}

/*
 * We enter with either the VMA lock or the mmap_lock held (see
 * FAULT_FLAG_VMA_LOCK), and pte unmapped and unlocked.
 * We return with the lock still held, but pte unmapped and unlocked.
 * If VM_FAULT_RETRY is returned, the lock may have been released.
 */
static vm_fault_t do_anonymous_page(struct vm_fault *vmf)
{
#ifdef __SAFE_C__
	struct __mm_folio_box anon_fbox = { };
#endif
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	unsigned long addr = vmf->address;
	struct folio *__single __safec_nullable folio;
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
	vm_fault_t ret = 0;
	int nr_pages;
	pte_t entry;

	/* File mapping without ->vm_ops ? */
	if (vma->vm_flags & VM_SHARED)
		return VM_FAULT_SIGBUS;
	if (unlikely(!pmd))
		return VM_FAULT_SIGBUS;

	/*
	 * Use pte_alloc() instead of pte_alloc_map(), so that OOM can
	 * be distinguished from a transient failure of pte_offset_map().
	 */
	if (__mm_pte_alloc_unchecked(__safec_vma_mm(vma), pmd))
		return VM_FAULT_OOM;

	/* Use the zero-page for reads */
	if (!(vmf->flags & FAULT_FLAG_WRITE) &&
			!mm_forbids_zeropage(__safec_vma_mm(vma))) {
		pte_t *__mm_single __safec_nullable ptep;

		entry = pte_mkspecial(pfn_pte(zero_pfn(vmf->address),
						vma->vm_page_prot));
		ptep = __mm_vmf_pte_map_lock(vmf, __safec_vma_mm(vma), pmd,
					     vmf->address);
		if (!ptep)
			goto unlock;
		if (vmf_pte_changed(vmf)) {
			pte_t *__mm_single __safec_nullable ptep_cur = __mm_vmf_pte(vmf);

			if (ptep_cur)
				__mm_update_mmu_tlb(__mm_vmf_vma(vmf),
						    vmf->address, ptep_cur);
			goto unlock;
		}
		vma = __mm_vmf_vma(vmf);
		ret = check_stable_address_space(__safec_vma_mm(vma));
		if (ret)
			goto unlock;
		/* Deliver the page fault to userland, check inside PT lock */
		if (userfaultfd_missing(vma)) {
			__mm_vmf_pte_unmap_unlock_self(vmf);
			return handle_userfault(vmf, VM_UFFD_MISSING);
		}
		vma = __mm_vmf_vma(vmf);
		ptep = __mm_vmf_pte(vmf);
		if (unlikely(!ptep)) {
			__mm_vmf_pte_unmap_unlock_self(vmf);
			return VM_FAULT_SIGBUS;
		}
		if (vmf_orig_pte_uffd_wp(vmf))
			entry = pte_mkuffd(entry);
		vma = __mm_vmf_vma(vmf);
		ptep = __mm_vmf_pte(vmf);
		if (unlikely(!ptep)) {
			__mm_vmf_pte_unmap_unlock_self(vmf);
			return VM_FAULT_SIGBUS;
		}
		vma = __mm_vmf_vma(vmf);
		pmd = __mm_vmf_pmd(vmf);
		if (unlikely(!pmd)) {
			__mm_vmf_pte_unmap_unlock_self(vmf);
			return VM_FAULT_SIGBUS;
		}
		__mm_set_pte_at_unchecked(__safec_vma_mm(vma), addr, ptep,
					  entry);

		/* No need to invalidate - it was non-present before */
		__mm_update_mmu_cache(vma, addr, ptep);
		goto unlock;
	}

	/* Allocate our own private page. */
	ret = vmf_anon_prepare(vmf);
	if (ret)
		return ret;
	/* Returns NULL on OOM or ERR_PTR(-EAGAIN) if we must retry the fault */
	folio = alloc_anon_folio(vmf);
	if (IS_ERR(folio))
		return 0;
	if (!folio)
		goto oom;
#ifdef __SAFE_C__
	__mm_fbox_set(&anon_fbox, folio);
#endif

	nr_pages = folio_nr_pages(folio);
	addr = ALIGN_DOWN(vmf->address, nr_pages * PAGE_SIZE);

	/*
	 * The memory barrier inside __folio_mark_uptodate makes sure that
	 * preceding stores to the page contents become visible before
	 * the set_pte_at() write.
	 */
	__folio_mark_uptodate(folio);

	{
		pte_t *__mm_single __safec_nullable ptep;

		vma = __mm_vmf_vma(vmf);
		pmd = __mm_vmf_pmd(vmf);
		if (unlikely(!pmd))
			goto release;
		ptep = __mm_vmf_pte_map_lock(vmf, __safec_vma_mm(vma), pmd, addr);

		if (!ptep)
			goto release;
		vma = __mm_vmf_vma(vmf);
		if (nr_pages == 1) {
			if (vmf_pte_changed(vmf)) {
				vma = __mm_vmf_vma(vmf);
				ptep = __mm_vmf_pte(vmf);
				if (likely(ptep))
					__mm_update_mmu_tlb(vma, addr, ptep);
				goto release;
			}
		} else if (!pte_range_none(ptep, nr_pages)) {
			__mm_update_mmu_tlb_range(vma, addr, ptep, nr_pages);
			goto release;
		}

		vma = __mm_vmf_vma(vmf);
		ret = __mm_check_stable_address_space_const(vma);
		if (ret)
			goto release;

		/* Deliver the page fault to userland, check inside PT lock */
		if (__mm_userfaultfd_missing_const(vma)) {
#ifdef __SAFE_C__
			struct folio *__mm_single af = __mm_fbox_get(&anon_fbox);

			__mm_vmf_pte_unmap_unlock_self(vmf);
			folio_put(af);
#else
			__mm_vmf_pte_unmap_unlock_self(vmf);
			folio_put(folio);
#endif
			return handle_userfault(vmf, VM_UFFD_MISSING);
		}
#ifdef __SAFE_C__
		{
			struct folio *__mm_single af = __mm_fbox_get(&anon_fbox);
			bool uffd_wp = vmf_orig_pte_uffd_wp(vmf);

			vma = __mm_vmf_vma(vmf);
			ptep = __mm_vmf_pte(vmf);
			if (likely(ptep))
				__mm_map_anon_folio_pte_pf(af, ptep, vma, addr,
							   uffd_wp);
		}
#else
		__mm_map_anon_folio_pte_pf(folio, ptep, vma, addr,
					   vmf_orig_pte_uffd_wp(vmf));
#endif
	}
unlock:
	{
		pte_t *__mm_single __safec_nullable ptep = __mm_vmf_pte(vmf);

		if (ptep)
			__mm_vmf_pte_unmap_unlock(vmf, ptep);
	}
	return ret;
release:
#ifdef __SAFE_C__
	{
		struct folio *__mm_single af = __mm_fbox_get(&anon_fbox);

		folio_put(af);
	}
#else
	folio_put(folio);
#endif
	goto unlock;
oom:
	return VM_FAULT_OOM;
}

/*
 * Either the VMA lock or the mmap_lock must have been held on entry
 * (see FAULT_FLAG_VMA_LOCK) and may have been released depending on
 * flags and vma->vm_ops->fault() return value.
 * See filemap_fault() and __folio_lock_or_retry().
 */
#ifdef __SAFE_C__
__unsafe static __always_inline bool
__mm_vmf_alloc_prealloc_pte(struct vm_fault *vmf)
{
	pgtable_t pre = pte_alloc_one(__safec_vma_mm(__mm_vmf_vma(vmf)));

	if (!pre)
		return false;
	__mm_vmf_set_prealloc_pte(vmf, pre);
	return true;
}
#else
#define __mm_vmf_alloc_prealloc_pte(vmf) ({				\
	pgtable_t __pre = pte_alloc_one(__safec_vma_mm((vmf)->vma));	\
	if (__pre)							\
		__mm_vmf_set_prealloc_pte((vmf), __pre);		\
	!!__pre;							\
})
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__mm_vmf_call_fault(struct vm_fault *vmf)
{
	return __mm_vma_call_fault(__mm_vmf_vma(vmf), vmf);
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline bool
__mm_mapping_evict_folio(struct folio *folio)
{
	struct address_space *__safec_nullable mapping =
		__mm_folio_mapping(folio);

	return mapping && mapping_evict_folio(mapping, folio);
}
#endif

static vm_fault_t __do_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
	struct page *__mm_single __safec_nullable page;
	struct folio *folio;
	vm_fault_t ret;

	if (unlikely(!pmd))
		return VM_FAULT_SIGBUS;

	/*
	 * Preallocate pte before we take folio lock because this might lead to
	 * deadlocks for memcg reclaim which waits for folios under writeback:
	 *				folio_lock(A)
	 *				folio_set_writeback(A)
	 *				folio_unlock(A)
	 * folio_lock(B)
	 *				folio_lock(B)
	 * pte_alloc_one
	 *   shrink_folio_list
	 *     folio_wait_writeback(A)
	 *				folio_set_writeback(B)
	 *				folio_unlock(B)
	 *				# flush A, B to clear the writeback
	 */
	if (pmd_none(*pmd) && !__mm_vmf_prealloc_pte(vmf)) {
		if (!__mm_vmf_alloc_prealloc_pte(vmf))
			return VM_FAULT_OOM;
	}

	vma = __mm_vmf_vma(vmf);
	if (!__mm_vma_has_fault(vma))
		return VM_FAULT_SIGBUS;
#ifdef __SAFE_C__
	ret = __mm_vmf_call_fault(vmf);
#else
	ret = __mm_vma_call_fault(vma, vmf);
#endif
	if (unlikely(ret & (VM_FAULT_ERROR | VM_FAULT_NOPAGE | VM_FAULT_RETRY |
			    VM_FAULT_DONE_COW)))
		return ret;

	page = __mm_vmf_page(vmf);
	if (unlikely(!page))
		return VM_FAULT_SIGBUS;
	folio = page_folio(page);
	if (unlikely(PageHWPoison(page))) {
		vm_fault_t poisonret = VM_FAULT_HWPOISON;
		if (ret & VM_FAULT_LOCKED) {
			struct address_space *__safec_nullable mapping =
				__mm_folio_mapping(folio);

			if (folio_mapped(folio)) {
				unmap_mapping_folio(folio);
				mapping = __mm_folio_mapping(folio);
			}
			/* Retry if a clean folio was removed from the cache. */
#ifdef __SAFE_C__
			if (__mm_mapping_evict_folio(folio))
#else
			if (mapping && mapping_evict_folio(mapping, folio))
#endif
				poisonret = VM_FAULT_NOPAGE;
			folio_unlock(folio);
		}
		folio_put(folio);
		__mm_vmf_set_page(vmf, NULL);
		return poisonret;
	}

	if (unlikely(!(ret & VM_FAULT_LOCKED)))
		folio_lock(folio);
	else
		VM_BUG_ON_PAGE(!folio_test_locked(folio), page);

	return ret;
}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
static void deposit_prealloc_pte(struct vm_fault *vmf)
{
	__mm_vmf_prealloc_deposit(vmf);
}

vm_fault_t do_set_pmd(struct vm_fault *vmf, struct folio *folio, struct page *page)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
	bool write = vmf->flags & FAULT_FLAG_WRITE;
	unsigned long haddr = vmf->address & HPAGE_PMD_MASK;
	pmd_t entry;
	vm_fault_t ret = VM_FAULT_FALLBACK;

	/*
	 * It is too late to allocate a small folio, we already have a large
	 * folio in the pagecache: especially s390 KVM cannot tolerate any
	 * PMD mappings, but PTE-mapped THP are fine. So let's simply refuse any
	 * PMD mappings if THPs are disabled. As we already have a THP,
	 * behave as if we are forcing a collapse.
	 */
	if (thp_disabled_by_hw() || vma_thp_disabled(vma, vma->vm_flags,
						     /* forced_collapse=*/ true))
		return ret;

	if (!thp_vma_suitable_order(vma, haddr, PMD_ORDER))
		return ret;

	if (!is_pmd_order(folio_order(folio)))
		return ret;
	page = &folio->page;

	/*
	 * Just backoff if any subpage of a THP is corrupted otherwise
	 * the corrupted page may mapped by PMD silently to escape the
	 * check.  This kind of THP just can be PTE mapped.  Access to
	 * the corrupted subpage should trigger SIGBUS as expected.
	 */
	if (unlikely(folio_test_has_hwpoisoned(folio)))
		return ret;

	if (unlikely(folio_ref_count_over_limit(folio)))
		return VM_FAULT_SIGBUS;

	/*
	 * Archs like ppc64 need additional space to store information
	 * related to pte entry. Use the preallocated table for that.
	 */
	if (arch_needs_pgtable_deposit() && !__mm_vmf_prealloc_pte(vmf)) {
		pgtable_t pre = pte_alloc_one(__safec_vma_mm(vma));
		if (!pre)
			return VM_FAULT_OOM;
		__mm_vmf_set_prealloc_pte(vmf, pre);
	}

	spinlock_t *ptl = __mm_vmf_pmd_lock(vmf, __safec_vma_mm(vma), pmd);
	if (unlikely(!pmd_none(*pmd)))
		goto out;

	flush_icache_pages(vma, page, HPAGE_PMD_NR);

	entry = folio_mk_pmd(folio, vma->vm_page_prot);
	if (write)
		entry = maybe_pmd_mkwrite(pmd_mkdirty(entry), vma);

	add_mm_counter(__safec_vma_mm(vma), mm_counter_file(folio), HPAGE_PMD_NR);
	folio_add_file_rmap_pmd(folio, page, vma);

	/*
	 * deposit and withdraw with pmd lock held
	 */
	if (arch_needs_pgtable_deposit())
		deposit_prealloc_pte(vmf);

	set_pmd_at(__safec_vma_mm(vma), haddr, pmd, entry);

	update_mmu_cache_pmd(vma, haddr, pmd);

	/* fault is handled */
	ret = 0;
	count_vm_event(THP_FILE_MAPPED);
out:
	spin_unlock(ptl);
	return ret;
}
#else
vm_fault_t do_set_pmd(struct vm_fault *vmf, struct folio *folio, struct page *page)
{
	return VM_FAULT_FALLBACK;
}
#endif

/**
 * set_pte_range - Set a range of PTEs to point to pages in a folio.
 * @vmf: Fault description.
 * @folio: The folio that contains @page.
 * @page: The first page to create a PTE for.
 * @nr: The number of PTEs to create.
 * @addr: The first address to create a PTE for.
 *
 * For file mappings, the caller must check folio_ref_count_over_limit()
 * before installing PTEs.
 */
void set_pte_range(struct vm_fault *vmf, struct folio *folio,
		struct page *page, unsigned int nr, unsigned long addr)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	pte_t *__mm_single __safec_nullable ptep = __mm_vmf_pte(vmf);
	bool write = vmf->flags & FAULT_FLAG_WRITE;
	bool prefault = !in_range(vmf->address, addr, nr * PAGE_SIZE);
	pte_t entry;

	if (unlikely(!ptep))
		return;

	flush_icache_pages(vma, page, nr);
	entry = mk_pte(page, vma->vm_page_prot);

	if (prefault && arch_wants_old_prefaulted_pte())
		entry = pte_mkold(entry);
	else
		entry = pte_sw_mkyoung(entry);

	if (write)
		entry = maybe_mkwrite(pte_mkdirty(entry), vma);
	else if (pte_write(entry) && folio_test_dirty(folio))
		entry = pte_mkdirty(entry);
	if (unlikely(vmf_orig_pte_uffd_wp(vmf)))
		entry = pte_mkuffd(entry);
	vma = __mm_vmf_vma(vmf);
	/* copy-on-write page */
	if (write && !(vma->vm_flags & VM_SHARED)) {
		VM_BUG_ON_FOLIO(nr != 1, folio);
		/*
		 * Concurrent zapping might have dropped the PTL but not flushed
		 * the TLB yet. Flush before installing a new folio.
		 */
		if (mm_tlb_flush_pending(__safec_vma_mm(vma)))
			flush_tlb_page(vma, addr);
		folio_add_new_anon_rmap(folio, vma, addr, RMAP_EXCLUSIVE);
		folio_add_lru_vma(folio, vma);
	} else {
		folio_add_file_rmap_ptes(folio, page, nr, vma);
	}
	ptep = __mm_vmf_pte(vmf);
	if (unlikely(!ptep))
		return;

	__mm_set_ptes_unchecked(__safec_vma_mm(__mm_vmf_vma(vmf)), addr, ptep,
				entry, nr);

	/* no need to invalidate: a not-present page won't be cached */
	__mm_update_mmu_cache_range(vmf, __mm_vmf_vma(vmf), addr, ptep, nr);
}

static bool vmf_pte_changed(struct vm_fault *vmf)
{
	pte_t *__mm_single __safec_nullable ptep = __mm_vmf_pte(vmf);

	if (unlikely(!ptep))
		return true;
	if (vmf->flags & FAULT_FLAG_ORIG_PTE_VALID)
		return !pte_same(ptep_get(ptep), vmf->orig_pte);

	return !pte_none(ptep_get(ptep));
}

/**
 * finish_fault - finish page fault once we have prepared the page to fault
 *
 * @vmf: structure describing the fault
 *
 * This function handles all that is needed to finish a page fault once the
 * page to fault in is prepared. It handles locking of PTEs, inserts PTE for
 * given page, adds reverse page mapping, handles memcg charges and LRU
 * addition.
 *
 * The function expects the page to be locked and on success it consumes a
 * reference of a page being mapped (for the PTE which maps it).
 *
 * Return: %0 on success, %VM_FAULT_ code in case of error.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__mm_do_set_pmd_off(struct vm_fault *vmf, unsigned long page_off, bool is_cow)
{
	struct page *__safec_nullable p =
		is_cow ? __mm_vmf_cow_page(vmf) : __mm_vmf_page(vmf);
	struct folio *folio;

	if (unlikely(!p))
		return VM_FAULT_FALLBACK;
	folio = page_folio(p);
	return do_set_pmd(vmf, folio, __mm_folio_page(folio, page_off));
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__mm_finish_fault_set_pte_range(struct vm_fault *vmf, unsigned long nr_pages,
				unsigned long addr, bool is_cow)
{
	struct page *__safec_nullable p =
		is_cow ? __mm_vmf_cow_page(vmf) : __mm_vmf_page(vmf);
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct folio *folio;
	struct page *target_page;
	int type;

	if (unlikely(!p))
		return VM_FAULT_SIGBUS;
	folio = page_folio(p);
	target_page = nr_pages > 1 ? folio_page(folio, 0) : p;
	if (!is_cow && unlikely(folio_ref_count_over_limit(folio)))
		return VM_FAULT_SIGBUS;
	folio_ref_add(folio, nr_pages - 1);
	set_pte_range(vmf, folio, target_page, nr_pages, addr);
	type = is_cow ? MM_ANONPAGES : mm_counter_file(folio);
	add_mm_counter(__safec_vma_mm(vma), type, nr_pages);
	return 0;
}
#endif

vm_fault_t finish_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
	struct page *__mm_single __safec_nullable raw_page;
	struct page *__mm_single page;
	struct folio *folio;
	vm_fault_t ret;
	bool is_cow = (vmf->flags & FAULT_FLAG_WRITE) &&
		      !(vma->vm_flags & VM_SHARED);
	int type, nr_pages;
	unsigned long addr;
	bool needs_fallback = false;

	if (unlikely(!pmd))
		return VM_FAULT_SIGBUS;

fallback:
	addr = vmf->address;

	/* Did we COW the page? */
	if (is_cow)
		raw_page = __mm_vmf_cow_page(vmf);
	else
		raw_page = __mm_vmf_page(vmf);
	if (unlikely(!raw_page))
		return VM_FAULT_SIGBUS;
	page = raw_page;

	folio = page_folio(page);
	vma = __mm_vmf_vma(vmf);
	/*
	 * check even for read faults because we might have lost our CoWed
	 * page
	 */
	if (!(vma->vm_flags & VM_SHARED)) {
		ret = __mm_check_stable_address_space(__safec_vma_mm(vma));
		if (ret)
			return ret;
	}

	if (!needs_fallback) {
		struct address_space *_Unchecked __safec_nullable mapping =
			__mm_vma_vm_file_mapping(vma);

		if (mapping) {
			pgoff_t file_end;

			file_end = DIV_ROUND_UP(__mm_mapping_i_size_read(mapping),
						PAGE_SIZE);

			/*
			 * Do not allow to map with PTEs beyond i_size and with PMD
			 * across i_size to preserve SIGBUS semantics.
			 *
			 * Make an exception for shmem/tmpfs that for long time
			 * intentionally mapped with PMDs across i_size.
			 */
			needs_fallback = !__mm_shmem_mapping_unchecked(mapping) &&
				file_end < folio_next_index(folio);
		}
	}

	pmd = __mm_vmf_pmd(vmf);
	if (unlikely(!pmd))
		return VM_FAULT_SIGBUS;
	if (pmd_none(*pmd)) {
		if (!needs_fallback && folio_test_pmd_mappable(folio)) {
#ifdef __SAFE_C__
			ret = __mm_do_set_pmd_off(vmf,
						  page_to_pfn(page) - folio_pfn(folio),
						  is_cow);
#else
			ret = do_set_pmd(vmf, folio, page);
#endif
			if (ret != VM_FAULT_FALLBACK)
				return ret;
			vma = __mm_vmf_vma(vmf);
			pmd = __mm_vmf_pmd(vmf);
			if (unlikely(!pmd))
				return VM_FAULT_SIGBUS;
		}

		if (__mm_vmf_prealloc_pte(vmf))
			__mm_vmf_prealloc_install(vmf);
		else {
			pmd_t *__safec_nullable pmd_cur = __mm_vmf_pmd(vmf);

			if (unlikely(!pmd_cur ||
				     __mm_pte_alloc_unchecked(__safec_vma_mm(__mm_vmf_vma(vmf)),
							      pmd_cur)))
				return VM_FAULT_OOM;
		}
	}

#ifdef __SAFE_C__
	{
		struct page *__mm_single __safec_nullable p =
			is_cow ? __mm_vmf_cow_page(vmf) : __mm_vmf_page(vmf);

		if (unlikely(!p))
			return VM_FAULT_SIGBUS;
		nr_pages = folio_nr_pages(page_folio(p));
	}
#else
	nr_pages = folio_nr_pages(folio);
#endif

	/* Using per-page fault to maintain the uffd semantics */
	vma = __mm_vmf_vma(vmf);
	if (unlikely(__mm_userfaultfd_armed(vma)) || unlikely(needs_fallback)) {
		nr_pages = 1;
	} else if (nr_pages > 1) {
#ifdef __SAFE_C__
		{
			struct page *__mm_single __safec_nullable p =
				is_cow ? __mm_vmf_cow_page(vmf) : __mm_vmf_page(vmf);

			if (unlikely(!p))
				return VM_FAULT_SIGBUS;
			page = p;
			folio = page_folio(p);
		}
#endif
		pgoff_t idx = folio_page_idx(folio, page);
		/* The page offset of vmf->address within the VMA. */
		pgoff_t vma_off = vmf->pgoff - vma_start_pgoff(vma);
		/* The index of the entry in the pagetable for fault page. */
		pgoff_t pte_off = pte_index(vmf->address);

		/*
		 * Fallback to per-page fault in case the folio size in page
		 * cache beyond the VMA limits and PMD pagetable limits.
		 */
		if (unlikely(vma_off < idx ||
			    vma_off + (nr_pages - idx) > vma_pages(vma) ||
			    pte_off < idx ||
			    pte_off + (nr_pages - idx)  > PTRS_PER_PTE)) {
			nr_pages = 1;
		} else {
			/* Now we can set mappings for the whole large folio. */
			addr = vmf->address - idx * PAGE_SIZE;
			page = __mm_folio_page(folio, 0);
		}
	}

	{
		pte_t *__mm_single __safec_nullable raw_ptep;
		pte_t *__mm_single ptep;

		vma = __mm_vmf_vma(vmf);
		pmd = __mm_vmf_pmd(vmf);
		if (unlikely(!pmd))
			return VM_FAULT_SIGBUS;
		raw_ptep = __mm_vmf_pte_map_lock(vmf, __safec_vma_mm(vma), pmd, addr);

		if (!raw_ptep)
			return VM_FAULT_NOPAGE;
		ptep = raw_ptep;

		/* Re-check under ptl */
		if (nr_pages == 1) {
			if (unlikely(vmf_pte_changed(vmf))) {
				vma = __mm_vmf_vma(vmf);
				ptep = __mm_vmf_pte(vmf);
				if (likely(ptep))
					__mm_update_mmu_tlb(vma, addr, ptep);
				ret = VM_FAULT_NOPAGE;
				goto unlock;
			}
		} else if (!pte_range_none(ptep, nr_pages)) {
			needs_fallback = true;
			__mm_vmf_pte_unmap_unlock(vmf, ptep);
			goto fallback;
		}

#ifdef __SAFE_C__
		ret = __mm_finish_fault_set_pte_range(vmf, nr_pages, addr,
						      is_cow);
#else
		if (!is_cow && unlikely(folio_ref_count_over_limit(folio))) {
			ret = VM_FAULT_SIGBUS;
			goto unlock;
		}
		folio_ref_add(folio, nr_pages - 1);
		set_pte_range(vmf, folio, page, nr_pages, addr);
		type = is_cow ? MM_ANONPAGES : mm_counter_file(folio);
		add_mm_counter(__safec_vma_mm(vma), type, nr_pages);
		ret = 0;
#endif

unlock:
		__mm_vmf_pte_unmap_unlock_self(vmf);
		return ret;
	}
}

__unsafe static unsigned long fault_around_pages __read_mostly =
	65536 >> PAGE_SHIFT;

#ifdef CONFIG_DEBUG_FS
static int fault_around_bytes_get(void *data, u64 *val)
{
	*val = fault_around_pages << PAGE_SHIFT;
	return 0;
}

/*
 * fault_around_bytes must be rounded down to the nearest page order as it's
 * what do_fault_around() expects to see.
 */
static int fault_around_bytes_set(void *data, u64 val)
{
	if (val / PAGE_SIZE > PTRS_PER_PTE)
		return -EINVAL;

	/*
	 * The minimum value is 1 page, however this results in no fault-around
	 * at all. See should_fault_around().
	 */
	val = max(val, PAGE_SIZE);
	fault_around_pages = rounddown_pow_of_two(val) >> PAGE_SHIFT;

	return 0;
}
DEFINE_DEBUGFS_ATTRIBUTE(fault_around_bytes_fops,
		fault_around_bytes_get, fault_around_bytes_set, "%llu\n");

static int __init fault_around_debugfs(void)
{
	debugfs_create_file_unsafe("fault_around_bytes", 0644, NULL, NULL,
				   &fault_around_bytes_fops);
	return 0;
}
late_initcall(fault_around_debugfs);
#endif

/*
 * do_fault_around() tries to map few pages around the fault address. The hope
 * is that the pages will be needed soon and this will lower the number of
 * faults to handle.
 *
 * It uses vm_ops->map_pages() to map the pages, which skips the page if it's
 * not ready to be mapped: not up-to-date, locked, etc.
 *
 * This function doesn't cross VMA or page table boundaries, in order to call
 * map_pages() and acquire a PTE lock only once.
 *
 * fault_around_pages defines how many pages we'll try to map.
 * do_fault_around() expects it to be set to a power of two less than or equal
 * to PTRS_PER_PTE.
 *
 * The virtual address of the area that we map is naturally aligned to
 * fault_around_pages * PAGE_SIZE rounded down to the machine page size
 * (and therefore to page order).  This way it's easier to guarantee
 * that we don't cross page table boundaries.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__mm_vmf_call_map_pages(struct vm_fault *vmf, pgoff_t start_pgoff,
			pgoff_t end_pgoff)
{
	return __mm_vma_call_map_pages(__mm_vmf_vma(vmf), vmf, start_pgoff,
				       end_pgoff);
}
#endif

static vm_fault_t do_fault_around(struct vm_fault *vmf)
{
	pgoff_t nr_pages = READ_ONCE(fault_around_pages);
	pgoff_t pte_off = pte_index(vmf->address);
	/* The page offset of vmf->address within the VMA. */
	pgoff_t vma_off = vmf->pgoff - vma_start_pgoff(__mm_vmf_vma(vmf));
	pgoff_t from_pte, to_pte;
	vm_fault_t ret;

	/* The PTE offset of the start address, clamped to the VMA. */
	from_pte = max(ALIGN_DOWN(pte_off, nr_pages),
		       pte_off - min(pte_off, vma_off));

	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);

	if (unlikely(!pmd))
		return VM_FAULT_SIGBUS;

	/* The PTE offset of the end address, clamped to the VMA and PTE. */
	{
		struct vm_area_struct *vma = __mm_vmf_vma(vmf);

		to_pte = min3(from_pte + nr_pages, (pgoff_t)PTRS_PER_PTE,
			      pte_off + vma_pages(vma) - vma_off) - 1;

		pmd = __mm_vmf_pmd(vmf);
	if (unlikely(!pmd))
		return VM_FAULT_SIGBUS;
	if (pmd_none(*pmd)) {
			if (!__mm_vmf_alloc_prealloc_pte(vmf))
				return VM_FAULT_OOM;
			vma = __mm_vmf_vma(vmf);
		}

		if (!__mm_vma_has_map_pages(vma))
			return 0;
		rcu_read_lock();
#ifdef __SAFE_C__
		ret = __mm_vmf_call_map_pages(vmf,
				vmf->pgoff + from_pte - pte_off,
				vmf->pgoff + to_pte - pte_off);
#else
		ret = __mm_vma_call_map_pages(vma, vmf,
				vmf->pgoff + from_pte - pte_off,
				vmf->pgoff + to_pte - pte_off);
#endif
		rcu_read_unlock();
	}

	return ret;
}

/* Return true if we should do read fault-around, false otherwise */
static inline bool should_fault_around(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);

	/* No ->map_pages?  No way to fault around... */
	if (!__mm_vma_has_map_pages(vma))
		return false;

	if (uffd_disable_fault_around(vma))
		return false;

	/* A single page implies no faulting 'around' at all. */
	return fault_around_pages > 1;
}

static vm_fault_t do_read_fault(struct vm_fault *vmf)
{
	vm_fault_t ret = 0;
	struct folio *folio;

	/*
	 * Let's call ->map_pages() first and use ->fault() as fallback
	 * if page by the offset is not ready to be mapped (cold cache or
	 * something).
	 */
	if (should_fault_around(vmf)) {
		ret = do_fault_around(vmf);
		if (ret)
			return ret;
	}

	ret = vmf_can_call_fault(vmf);
	if (ret)
		return ret;

	ret = __do_fault(vmf);
	if (unlikely(ret & (VM_FAULT_ERROR | VM_FAULT_NOPAGE | VM_FAULT_RETRY)))
		return ret;

	ret |= finish_fault(vmf);
	folio = page_folio(__mm_vmf_page(vmf));
	folio_unlock(folio);
	if (unlikely(ret & (VM_FAULT_ERROR | VM_FAULT_NOPAGE | VM_FAULT_RETRY)))
		folio_put(folio);
	return ret;
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct folio *__safec_nullable
__mm_vmf_alloc_cow_folio(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct folio *__safec_nullable folio =
		folio_prealloc(__safec_vma_mm(vma), vma, vmf->address, false);

	if (folio)
		__mm_vmf_set_cow_page(vmf, __mm_folio_page(folio, 0));
	return folio;
}
#endif

static vm_fault_t do_cow_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct page *__mm_single __safec_nullable page;
	struct folio *folio;
	vm_fault_t ret;

	ret = vmf_can_call_fault(vmf);
	if (!ret)
		ret = vmf_anon_prepare(vmf);
	if (ret)
		return ret;

#ifdef __SAFE_C__
	folio = __mm_vmf_alloc_cow_folio(vmf);
	if (!folio)
		return VM_FAULT_OOM;
#else
	vma = __mm_vmf_vma(vmf);
	folio = folio_prealloc(__safec_vma_mm(vma), vma, vmf->address, false);
	if (!folio)
		return VM_FAULT_OOM;

	__mm_vmf_set_cow_page(vmf, __mm_folio_page(folio, 0));
#endif

	ret = __do_fault(vmf);
	if (unlikely(ret & (VM_FAULT_ERROR | VM_FAULT_NOPAGE | VM_FAULT_RETRY)))
		goto uncharge_out;
	if (ret & VM_FAULT_DONE_COW)
		return ret;

	page = __mm_vmf_page(vmf);
	if (unlikely(!page)) {
		ret = VM_FAULT_SIGBUS;
		goto uncharge_out;
	}

	{
		struct page *__mm_single __safec_nullable cow_page =
			__mm_vmf_cow_page(vmf);

		vma = __mm_vmf_vma(vmf);
		if (unlikely(!cow_page) ||
		    __mm_copy_mc_user_highpage(cow_page, page, vmf->address,
					       vma)) {
			ret = unlikely(!cow_page) ? VM_FAULT_SIGBUS
						  : VM_FAULT_HWPOISON;
			goto unlock;
		}
	}
#ifdef __SAFE_C__
	{
		struct page *__mm_single __safec_nullable p =
			__mm_vmf_cow_page(vmf);

		if (unlikely(!p)) {
			ret = VM_FAULT_SIGBUS;
			goto unlock;
		}
		folio = page_folio(p);
	}
#endif
	__folio_mark_uptodate(folio);

	ret |= finish_fault(vmf);
unlock:
#ifdef __SAFE_C__
	{
		struct page *__mm_single __safec_nullable p = __mm_vmf_page(vmf);

		if (p) {
			unlock_page(p);
			put_page(p);
		}
	}
#else
	unlock_page(page);
	put_page(page);
#endif
	if (unlikely(ret & (VM_FAULT_ERROR | VM_FAULT_NOPAGE | VM_FAULT_RETRY)))
		goto uncharge_out;
	return ret;
uncharge_out:
#ifdef __SAFE_C__
	{
		struct page *__mm_single __safec_nullable p = __mm_vmf_cow_page(vmf);

		if (p)
			folio_put(page_folio(p));
	}
#else
	folio_put(folio);
#endif
	return ret;
}

#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__mm_do_page_mkwrite_vmf(struct vm_fault *vmf)
{
	return do_page_mkwrite(vmf, page_folio(__mm_vmf_page(vmf)));
}
#endif

static vm_fault_t do_shared_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	vm_fault_t ret, tmp;
	struct folio *folio;
	bool page_mkwrite;

	ret = vmf_can_call_fault(vmf);
	if (ret)
		return ret;

	page_mkwrite = __mm_vma_has_page_mkwrite(__mm_vmf_vma(vmf));
	ret = __do_fault(vmf);
	if (unlikely(ret & (VM_FAULT_ERROR | VM_FAULT_NOPAGE | VM_FAULT_RETRY)))
		return ret;

	{
		struct page *__mm_single __safec_nullable page = __mm_vmf_page(vmf);

		if (unlikely(!page))
			return VM_FAULT_SIGBUS;
		folio = page_folio(page);
	}

	/*
	 * Check if the backing address space wants to know that the page is
	 * about to become writable
	 */
	if (page_mkwrite) {
		folio_unlock(folio);
#ifdef __SAFE_C__
		tmp = __mm_do_page_mkwrite_vmf(vmf);
#else
		tmp = do_page_mkwrite(vmf, folio);
#endif
		if (unlikely(!tmp ||
				(tmp & (VM_FAULT_ERROR | VM_FAULT_NOPAGE)))) {
#ifdef __SAFE_C__
			{
				struct page *__mm_single __safec_nullable p = __mm_vmf_page(vmf);

				if (p)
					folio_put(page_folio(p));
			}
#else
			folio_put(folio);
#endif
			return tmp;
		}
	}

	ret |= finish_fault(vmf);
	if (unlikely(ret & (VM_FAULT_ERROR | VM_FAULT_NOPAGE |
					VM_FAULT_RETRY))) {
#ifdef __SAFE_C__
		{
			struct page *__mm_single __safec_nullable p = __mm_vmf_page(vmf);

			if (p) {
				folio = page_folio(p);
				folio_unlock(folio);
				folio_put(folio);
			}
		}
#else
		folio_unlock(folio);
		folio_put(folio);
#endif
		return ret;
	}

	ret |= fault_dirty_shared_page(vmf);
	return ret;
}

/*
 * We enter with either the VMA lock or the mmap_lock held (see
 * FAULT_FLAG_VMA_LOCK).
 * The lock may have been released depending on flags and our
 * return value.  See filemap_fault() and __folio_lock_or_retry().
 * If the lock is released, vma may become invalid (for example
 * by other thread calling munmap()).
 */
static vm_fault_t do_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct mm_struct *vm_mm = __safec_vma_mm(vma);
	vm_fault_t ret;

	/*
	 * The VMA was not fully populated on mmap() or missing VM_DONTEXPAND
	 */
	if (!__mm_vma_has_fault(vma)) {
		pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
		pte_t *__mm_single __safec_nullable ptep;

		if (unlikely(!pmd))
			return VM_FAULT_SIGBUS;
		ptep = __mm_vmf_pte_map_lock(vmf, vm_mm, pmd, vmf->address);
		if (unlikely(!ptep))
			ret = VM_FAULT_SIGBUS;
		else {
			/*
			 * Make sure this is not a temporary clearing of pte
			 * by holding ptl and checking again. A R/M/W update
			 * of pte involves: take ptl, clearing the pte so that
			 * we don't have concurrent modification by hardware
			 * followed by an update.
			 */
			if (unlikely(pte_none(ptep_get(ptep))))
				ret = VM_FAULT_SIGBUS;
			else
				ret = VM_FAULT_NOPAGE;

			__mm_vmf_pte_unmap_unlock(vmf, ptep);
		}
	} else if (!(vmf->flags & FAULT_FLAG_WRITE))
		ret = do_read_fault(vmf);
	else if (!(vma->vm_flags & VM_SHARED))
		ret = do_cow_fault(vmf);
	else
		ret = do_shared_fault(vmf);

	/* preallocated pagetable is unused: free it */
	{
		pgtable_t __safec_nullable pre = __mm_vmf_prealloc_pte(vmf);

		if (pre) {
			__mm_pte_free_unchecked(__safec_vma_mm(__mm_vmf_vma(vmf)), pre);
			__mm_vmf_set_prealloc_pte(vmf, NULL);
		}
	}
	return ret;
}

int numa_migrate_check(struct folio *folio, struct vm_fault *vmf,
		      unsigned long addr, int *flags,
		      bool writable, int *last_cpupid)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);

	/*
	 * Avoid grouping on RO pages in general. RO pages shouldn't hurt as
	 * much anyway since they can be in shared cache state. This misses
	 * the case where a mapping is writable but the process never writes
	 * to it but pte_write gets cleared during protection updates and
	 * pte_dirty has unpredictable behaviour between PTE scan updates,
	 * background writeback, dirty balancing and application behaviour.
	 */
	if (!writable)
		*flags |= TNF_NO_GROUP;

	/*
	 * Flag if the folio is shared between multiple address spaces. This
	 * is later used when determining whether to group tasks together
	 */
	if (folio_maybe_mapped_shared(folio) && (vma->vm_flags & VM_SHARED))
		*flags |= TNF_SHARED;
	/*
	 * For memory tiering mode, cpupid of slow memory page is used
	 * to record page access time.  So use default value.
	 */
	if (folio_use_access_time(folio))
		*last_cpupid = (-1 & LAST_CPUPID_MASK);
	else
		*last_cpupid = folio_last_cpupid(folio);

	/* Record the current PID accessing VMA */
	vma_set_access_pid_bit(vma);

	count_vm_numa_event(NUMA_HINT_FAULTS);
#ifdef CONFIG_NUMA_BALANCING
	count_memcg_folio_events(folio, NUMA_HINT_FAULTS, 1);
#endif
	if (folio_nid(folio) == numa_node_id()) {
		count_vm_numa_event(NUMA_HINT_FAULTS_LOCAL);
		*flags |= TNF_FAULT_LOCAL;
	}

	return mpol_misplaced(folio, vmf, addr);
}

static void numa_rebuild_single_mapping(struct vm_fault *vmf, struct vm_area_struct *vma,
					unsigned long fault_addr, pte_t *fault_pte,
					bool writable)
{
	pte_t pte, old_pte;

	old_pte = ptep_modify_prot_start(vma, fault_addr, fault_pte);
	pte = pte_modify(old_pte, vma->vm_page_prot);
	pte = pte_mkyoung(pte);
	if (writable)
		pte = pte_mkwrite(pte, vma);
	ptep_modify_prot_commit(vma, fault_addr, fault_pte, old_pte, pte);
	update_mmu_cache_range(vmf, vma, fault_addr, fault_pte, 1);
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
__mm_numa_rebuild_single_wrap(struct vm_fault *vmf, unsigned long addr,
			      pte_t *ptep, bool writable)
{
	numa_rebuild_single_mapping(vmf, __mm_vmf_vma(vmf), addr, ptep,
				    writable);
}
#else
#define __mm_numa_rebuild_single_wrap(vmf, addr, ptep, writable) \
	numa_rebuild_single_mapping((vmf), (vmf)->vma, (addr), (ptep), (writable))
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline void
__mm_numa_rebuild_single_addr(struct vm_fault *vmf, unsigned long addr,
			      unsigned long pte_off, bool writable);
#endif

static void numa_rebuild_large_mapping(struct vm_fault *vmf, struct vm_area_struct *vma,
				       struct folio *_Unchecked folio, pte_t fault_pte,
				       bool ignore_writable, bool pte_write_upgrade)
{
	const unsigned long idx = pte_pfn(fault_pte) - __mm_folio_pfn_unchecked(folio);
	unsigned long start, end, addr = vmf->address;
	pte_t *__mm_single __safec_nullable ptep = __mm_vmf_pte(vmf);
	pte_t *start_ptep;

	if (unlikely(!ptep))
		return;
	__mm_folio_pte_range_unchecked(folio, vma, addr, idx, &start, &end);
	start_ptep = __mm_pte_sub(ptep, (addr - start) >> PAGE_SHIFT);

	/* Restore all PTEs' mapping of the large folio */
	{
		unsigned long pte_idx = 0;

		for (addr = start; addr != end; pte_idx++, addr += PAGE_SIZE) {
			pte_t ptent;
			bool writable = false;

#ifdef __SAFE_C__
			pte_t *__safec_nullable base_ptep = __mm_vmf_pte(vmf);

			if (!base_ptep)
				break;
			ptent = ptep_get(__mm_pte_add(base_ptep, pte_idx));
#else
			ptent = ptep_get(__mm_pte_add(start_ptep, pte_idx));
#endif

		if (!pte_present(ptent) || !pte_protnone(ptent))
			continue;

		/*
		 * RWP-armed PTEs are also protnone but carry _PAGE_UFFD as a
		 * marker. Leave them alone -- rewriting to vm_page_prot would
		 * stop the RWP trap. Gate on userfaultfd_rwp(vma) too:
		 * NUMA balancing preserves _PAGE_UFFD on UFFD_WP-marked PTEs
		 * when applying PROT_NONE, and those still need rebuilding.
		 */
		if (userfaultfd_rwp(vma) && pte_uffd(ptent))
			continue;

		if (!__mm_folio_eq_unchecked(pfn_folio(pte_pfn(ptent)), folio))
			continue;

		if (!ignore_writable) {
			ptent = pte_modify(ptent, vma->vm_page_prot);
			writable = pte_write(ptent);
			if (!writable && pte_write_upgrade &&
			    can_change_pte_writable(vma, addr, ptent))
				writable = true;
		}

#ifdef __SAFE_C__
		__mm_numa_rebuild_single_addr(vmf, addr, pte_idx, writable);
#else
		numa_rebuild_single_mapping(vmf, vma, addr,
					    __mm_pte_add(start_ptep, pte_idx),
					    writable);
#endif
	}
	}
}

static vm_fault_t do_uffd_rwp(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	pte_t *__mm_single __safec_nullable ptep = __mm_vmf_pte(vmf);
	pte_t pte;

	if (unlikely(!ptep))
		return 0;

	if (!userfaultfd_rwp_async(vma)) {
		/* Sync mode: unmap PTE and deliver to userfaultfd handler */
		__mm_vmf_pte_unmap_self(vmf);
		return handle_userfault(vmf, VM_UFFD_RWP);
	}

	__mm_vmf_spin_lock(vmf);
	vma = __mm_vmf_vma(vmf);
	ptep = __mm_vmf_pte(vmf);
	if (unlikely(!ptep))
		return 0;
	if (unlikely(!pte_same(ptep_get(ptep), vmf->orig_pte))) {
		__mm_vmf_pte_unmap_unlock(vmf, ptep);
		return 0;
	}
	pte = pte_modify(vmf->orig_pte, vma->vm_page_prot);
	/* pte_modify() preserves _PAGE_UFFD; drop it on resolution */
	pte = pte_clear_uffd(pte);
	pte = pte_mkyoung(pte);
	if (!pte_write(pte) &&
	    vma_wants_manual_pte_write_upgrade(vma) &&
	    can_change_pte_writable(vma, vmf->address, pte))
		pte = pte_mkwrite(pte, vma);
	ptep = __mm_vmf_pte(vmf);
	if (unlikely(!ptep)) {
		__mm_vmf_pte_unmap_unlock_self(vmf);
		return 0;
	}
	__mm_set_pte_at_unchecked(__safec_vma_mm(vma), vmf->address, ptep, pte);
	__mm_update_mmu_cache(vma, vmf->address, ptep);
	__mm_vmf_pte_unmap_unlock_self(vmf);
	return 0;
}

static __always_inline void
__mm_numa_rebuild_large_mapping(struct vm_fault *vmf,
				struct vm_area_struct *_Unchecked vma,
				struct folio *_Unchecked folio, pte_t fault_pte,
				bool ignore_writable, bool pte_write_upgrade)
{
	__unsafe {
		numa_rebuild_large_mapping(vmf, vma, folio, fault_pte,
					   ignore_writable, pte_write_upgrade);
	}
}

static __always_inline void
__mm_numa_rebuild_single_mapping(struct vm_fault *vmf,
				 struct vm_area_struct *_Unchecked vma,
				 unsigned long fault_addr,
				 pte_t *_Unchecked fault_pte, bool writable)
{
	__unsafe {
		numa_rebuild_single_mapping(vmf, vma, fault_addr, fault_pte,
					    writable);
	}
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
__mm_numa_migrate_check_pte(struct vm_fault *vmf, pte_t pte, int *flags,
			    bool writable, int *last_cpupid)
{
	struct folio *folio = vm_normal_folio(__mm_vmf_vma(vmf), vmf->address, pte);

	return numa_migrate_check(folio, vmf, vmf->address, flags, writable,
				  last_cpupid);
}
#else
#define __mm_numa_migrate_check_pte(vmf, pte, flags, writable, last_cpupid) \
	numa_migrate_check(vm_normal_folio((vmf)->vma, (vmf)->address, (pte)), \
			   (vmf), (vmf)->address, (flags), (writable), (last_cpupid))
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline void
__mm_numa_rebuild_single_addr(struct vm_fault *vmf, unsigned long addr,
			      unsigned long pte_off, bool writable)
{
	pte_t *__safec_nullable p = __mm_vmf_pte(vmf);

	if (p)
		numa_rebuild_single_mapping(vmf, __mm_vmf_vma(vmf), addr,
					    __mm_pte_add(p, pte_off), writable);
}

__unsafe static __always_inline int
__mm_migrate_misplaced_pte_prepare(struct vm_fault *vmf, pte_t pte,
				   int target_nid)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct folio *folio = vm_normal_folio(vma, vmf->address, pte);

	return __mm_migrate_misplaced_folio_prepare(folio, vma, target_nid);
}
#endif

static vm_fault_t do_numa_page(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	struct folio *folio = NULL;
	int nid = NUMA_NO_NODE;
	bool writable = false, ignore_writable = false;
	bool pte_write_upgrade = vma_wants_manual_pte_write_upgrade(vma);
	int last_cpupid = 0;
	int target_nid;
	pte_t pte, old_pte;
	pmd_t *__mm_single __safec_nullable raw_pmd = __mm_vmf_pmd(vmf);
	pte_t *__mm_single __safec_nullable raw_ptep = __mm_vmf_pte(vmf);
	pmd_t *__mm_single pmd;
	pte_t *__mm_single ptep;
	int flags = 0, nr_pages = 0;

	if (unlikely(!raw_pmd))
		return 0;
	if (unlikely(!raw_ptep))
		return 0;
	pmd = raw_pmd;
	ptep = raw_ptep;

	/*
	 * The pte cannot be used safely until we verify, while holding the page
	 * table lock, that its contents have not changed during fault handling.
	 */
	__mm_vmf_spin_lock(vmf);
	/* Read the live PTE from the page tables: */
	vma = __mm_vmf_vma(vmf);
	pmd = __mm_vmf_pmd(vmf);
	ptep = __mm_vmf_pte(vmf);
	if (unlikely(!pmd))
		return 0;
	if (unlikely(!ptep))
		return 0;
	old_pte = ptep_get(ptep);

	if (unlikely(!pte_same(old_pte, vmf->orig_pte))) {
		__mm_vmf_pte_unmap_unlock(vmf, ptep);
		return 0;
	}

	pte = pte_modify(old_pte, vma->vm_page_prot);

	/*
	 * Detect now whether the PTE could be writable; this information
	 * is only valid while holding the PT lock.
	 */
	writable = pte_write(pte);
	if (!writable && pte_write_upgrade &&
	    can_change_pte_writable(vma, vmf->address, pte))
		writable = true;

	folio = vm_normal_folio(vma, vmf->address, pte);
	if (!folio || folio_is_zone_device(folio))
		goto out_map;

	nid = folio_nid(folio);
	nr_pages = folio_nr_pages(folio);

	target_nid = __mm_numa_migrate_check_pte(vmf, pte, &flags,
						 writable, &last_cpupid);
	if (target_nid == NUMA_NO_NODE) {
		vma = __mm_vmf_vma(vmf);
		ptep = __mm_vmf_pte(vmf);
		if (unlikely(!ptep))
			return 0;
		goto out_map;
	}
#ifdef __SAFE_C__
	if (__mm_migrate_misplaced_pte_prepare(vmf, pte, target_nid)) {
#else
	vma = __mm_vmf_vma(vmf);
	if (__mm_migrate_misplaced_folio_prepare(folio, vma, target_nid)) {
#endif
		flags |= TNF_MIGRATE_FAIL;
		ptep = __mm_vmf_pte(vmf);
		if (unlikely(!ptep))
			return 0;
		goto out_map;
	}
	/* The folio is isolated and isolation code holds a folio reference. */
	__mm_vmf_pte_unmap_unlock_self(vmf);
	writable = false;
	ignore_writable = true;

	/* Migrate to the requested node */
#ifdef __SAFE_C__
	{
		struct vm_area_struct *vma_cur = __mm_vmf_vma(vmf);
		struct folio *__safec_nullable f_cur =
			vm_normal_folio(vma_cur, vmf->address, pte);

		if (!f_cur || !migrate_misplaced_folio(f_cur, target_nid)) {
			nid = target_nid;
			flags |= TNF_MIGRATED;
			task_numa_fault(last_cpupid, nid, nr_pages, flags);
			return 0;
		}
	}
#else
	if (!migrate_misplaced_folio(folio, target_nid)) {
		nid = target_nid;
		flags |= TNF_MIGRATED;
		task_numa_fault(last_cpupid, nid, nr_pages, flags);
		return 0;
	}
#endif

	flags |= TNF_MIGRATE_FAIL;
	vma = __mm_vmf_vma(vmf);
	pmd = __mm_vmf_pmd(vmf);
	if (unlikely(!pmd))
		return 0;
	vma = __mm_vmf_vma(vmf);
	pmd = __mm_vmf_pmd(vmf);
	if (unlikely(!pmd))
		return 0;
	raw_ptep = __mm_vmf_pte_map_lock(vmf, __safec_vma_mm(vma), pmd,
					 vmf->address);
	if (unlikely(!raw_ptep))
		return 0;
	vma = __mm_vmf_vma(vmf);
	ptep = raw_ptep;
	if (unlikely(!pte_same(ptep_get(ptep), vmf->orig_pte))) {
		__mm_vmf_pte_unmap_unlock(vmf, ptep);
		return 0;
	}
out_map:
	vma = __mm_vmf_vma(vmf);
	ptep = __mm_vmf_pte(vmf);
	if (unlikely(!ptep))
		return 0;
	/*
	 * Make it present again, depending on how arch implements
	 * non-accessible ptes, some can allow access by kernel mode.
	 */
	folio = vm_normal_folio(vma, vmf->address, pte);
	if (folio && folio_test_large(folio))
		__mm_numa_rebuild_large_mapping(vmf, vma, folio, pte,
						ignore_writable,
						pte_write_upgrade);
	else {
		ptep = __mm_vmf_pte(vmf);
		if (unlikely(!ptep))
			return 0;
		__mm_numa_rebuild_single_mapping(vmf, vma, vmf->address, ptep,
						 writable);
	}
	__mm_vmf_pte_unmap_unlock_self(vmf);

	if (nid != NUMA_NO_NODE)
		task_numa_fault(last_cpupid, nid, nr_pages, flags);
	return 0;
}

#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__mm_vma_call_huge_fault_wrap(struct vm_fault *vmf, int order)
{
	return __mm_vma_call_huge_fault(__mm_vmf_vma(vmf), vmf, order);
}
#else
#define __mm_vma_call_huge_fault_wrap(vmf, order) \
	__mm_vma_call_huge_fault((vmf)->vma, (vmf), (order))
#endif

static inline vm_fault_t create_huge_pmd(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	if (vma_is_anonymous(vma))
		return do_huge_pmd_anonymous_page(vmf);
	if (__mm_vma_has_huge_fault(vma))
		return __mm_vma_call_huge_fault_wrap(vmf, PMD_ORDER);
	return VM_FAULT_FALLBACK;
}

/* `inline' is required to avoid gcc 4.1.2 build error */
static inline vm_fault_t wp_huge_pmd(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	const bool unshare = vmf->flags & FAULT_FLAG_UNSHARE;
	vm_fault_t ret;

	if (vma_is_anonymous(vma)) {
		if (likely(!unshare) &&
		    userfaultfd_huge_pmd_wp(vma, vmf->orig_pmd)) {
			if (userfaultfd_wp_async(__mm_vmf_vma(vmf)))
				goto split;
			return handle_userfault(vmf, VM_UFFD_WP);
		}
		return do_huge_pmd_wp_page(vmf);
	}

	vma = __mm_vmf_vma(vmf);
	if (vma->vm_flags & (VM_SHARED | VM_MAYSHARE)) {
		if (__mm_vma_has_huge_fault(vma)) {
			ret = __mm_vma_call_huge_fault_wrap(vmf, PMD_ORDER);
			if (!(ret & VM_FAULT_FALLBACK))
				return ret;
			vma = __mm_vmf_vma(vmf);
		}
	}

split:
	/* COW or write-notify handled on pte level: split pmd. */
	vma = __mm_vmf_vma(vmf);
	{
		pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);

		if (unlikely(!pmd))
			return VM_FAULT_FALLBACK;
		__mm_split_huge_pmd(vma, pmd, vmf->address, false);
	}

	return VM_FAULT_FALLBACK;
}

static vm_fault_t create_huge_pud(struct vm_fault *vmf)
{
#if defined(CONFIG_TRANSPARENT_HUGEPAGE) &&			\
	defined(CONFIG_HAVE_ARCH_TRANSPARENT_HUGEPAGE_PUD)
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	/* No support for anonymous transparent PUD pages yet */
	if (vma_is_anonymous(vma))
		return VM_FAULT_FALLBACK;
	if (__mm_vma_has_huge_fault(vma))
		return __mm_vma_call_huge_fault(vma, vmf, PUD_ORDER);
#endif /* CONFIG_TRANSPARENT_HUGEPAGE */
	return VM_FAULT_FALLBACK;
}

static vm_fault_t wp_huge_pud(struct vm_fault *vmf, pud_t orig_pud)
{
#if defined(CONFIG_TRANSPARENT_HUGEPAGE) &&			\
	defined(CONFIG_HAVE_ARCH_TRANSPARENT_HUGEPAGE_PUD)
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	vm_fault_t ret;

	/* No support for anonymous transparent PUD pages yet */
	if (vma_is_anonymous(vma))
		goto split;
	vma = __mm_vmf_vma(vmf);
	if (vma->vm_flags & (VM_SHARED | VM_MAYSHARE)) {
		if (__mm_vma_has_huge_fault(vma)) {
			ret = __mm_vma_call_huge_fault(vma, vmf, PUD_ORDER);
			if (!(ret & VM_FAULT_FALLBACK))
				return ret;
			vma = __mm_vmf_vma(vmf);
		}
	}
split:
	/* COW or write-notify not handled on PUD level: split pud.*/
	{
		pud_t *__safec_nullable pud = __mm_vmf_pud(vmf);

		if (pud)
			__split_huge_pud(vma, pud, vmf->address);
	}
#endif /* CONFIG_TRANSPARENT_HUGEPAGE && CONFIG_HAVE_ARCH_TRANSPARENT_HUGEPAGE_PUD */
	return VM_FAULT_FALLBACK;
}

/*
 * The page faults may be spurious because of the racy access to the
 * page table.  For example, a non-populated virtual page is accessed
 * on 2 CPUs simultaneously, thus the page faults are triggered on
 * both CPUs.  However, it's possible that one CPU (say CPU A) cannot
 * find the reason for the page fault if the other CPU (say CPU B) has
 * changed the page table before the PTE is checked on CPU A.  Most of
 * the time, the spurious page faults can be ignored safely.  However,
 * if the page fault is for the write access, it's possible that a
 * stale read-only TLB entry exists in the local CPU and needs to be
 * flushed on some architectures.  This is called the spurious page
 * fault fixing.
 *
 * Note: flush_tlb_fix_spurious_fault() is defined as flush_tlb_page()
 * by default and used as such on most architectures, while
 * flush_tlb_fix_spurious_fault_pmd() is defined as NOP by default and
 * used as such on most architectures.
 */
static void fix_spurious_fault(struct vm_fault *vmf,
			       enum pgtable_level ptlevel)
{
	/* Skip spurious TLB flush for retried page fault */
	if (vmf->flags & FAULT_FLAG_TRIED)
		return;
	/*
	 * This is needed only for protection faults but the arch code
	 * is not yet telling us if this is a protection fault or not.
	 * This still avoids useless tlb flushes for .text page faults
	 * with threads.
	 */
	if (vmf->flags & FAULT_FLAG_WRITE) {
		if (ptlevel == PGTABLE_LEVEL_PTE)
			flush_tlb_fix_spurious_fault(__mm_vmf_vma(vmf),
						     vmf->address,
						     __mm_vmf_pte(vmf));
		else
			flush_tlb_fix_spurious_fault_pmd(__mm_vmf_vma(vmf),
							 vmf->address,
							 __mm_vmf_pmd(vmf));
	}
}
/*
 * These routines also need to handle stuff like marking pages dirty
 * and/or accessed for architectures that don't do it in hardware (most
 * RISC architectures).  The early dirtying is also good on the i386.
 *
 * There is also a hook called "update_mmu_cache()" that architectures
 * with external mmu caches can use to update those (ie the Sparc or
 * PowerPC hashed page tables that act as extended TLBs).
 *
 * On entry, we hold either the VMA lock or the mmap_lock
 * (see FAULT_FLAG_VMA_LOCK).
 *
 * The mmap_lock or VMA lock may have been released depending on flags
 * and our return value.
 * See filemap_fault() and __folio_lock_or_retry().
 */
__unsafe static __always_inline void
__mm_vmf_huge_pmd_accessed(struct vm_fault *vmf)
{
	vmf->ptl = pmd_lock(vmf->vma->vm_mm, vmf->pmd);
	if (!huge_pmd_set_accessed(vmf))
		fix_spurious_fault(vmf, PGTABLE_LEVEL_PMD);
	spin_unlock(vmf->ptl);
}

static vm_fault_t handle_pte_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __mm_vmf_vma(vmf);
	pmd_t *__mm_single __safec_nullable pmd = __mm_vmf_pmd(vmf);
	pte_t *__mm_single __safec_nullable ptep;
	pte_t entry;

	if (unlikely(!pmd))
		return VM_FAULT_SIGBUS;

	if (unlikely(pmd_none(*pmd))) {
		/*
		 * Leave __pte_alloc() until later: because vm_ops->fault may
		 * want to allocate huge page, and if we expose page table
		 * for an instant, it will be difficult to retract from
		 * concurrent faults and from rmap lookups.
		 */
		__mm_vmf_set_pte(vmf, NULL);
		vmf->flags &= ~FAULT_FLAG_ORIG_PTE_VALID;
	} else {
		pmd_t dummy_pmdval;

		/*
		 * A regular pmd is established and it can't morph into a huge
		 * pmd by anon khugepaged, since that takes mmap_lock in write
		 * mode; but shmem or file collapse to THP could still morph
		 * it into a huge pmd: just retry later if so.
		 *
		 * Use the maywrite version to indicate that vmf->pte may be
		 * modified, but since we will use pte_same() to detect the
		 * change of the !pte_none() entry, there is no need to recheck
		 * the pmdval. Here we choose to pass a dummy variable instead
		 * of NULL, which helps new user think about why this place is
		 * special.
		 */
		ptep = __mm_vmf_pte_map_rw_nolock(vmf, __safec_vma_mm(vma),
						  pmd, vmf->address,
						  &dummy_pmdval);
		if (unlikely(!ptep))
			return 0;
		vmf->orig_pte = ptep_get_lockless(ptep);
		vmf->flags |= FAULT_FLAG_ORIG_PTE_VALID;

		if (pte_none(vmf->orig_pte))
			__mm_vmf_pte_unmap_clear(vmf);
	}

	if (!__mm_vmf_pte(vmf))
		return do_pte_missing(vmf);

	if (!pte_present(vmf->orig_pte))
		return do_swap_page(vmf);

	if (pte_protnone(vmf->orig_pte) && vma_is_accessible(__mm_vmf_vma(vmf))) {
		/*
		 * RWP-protected PTEs are protnone plus the uffd bit. On a
		 * VM_UFFD_RWP VMA, a protnone PTE without the uffd bit is
		 * NUMA hinting and must still fall through to do_numa_page().
		 */
		if (userfaultfd_pte_rwp(__mm_vmf_vma(vmf), vmf->orig_pte)) {
			if (!(vmf->flags & FAULT_FLAG_UNSHARE))
				return do_uffd_rwp(vmf);
		} else {
			return do_numa_page(vmf);
		}
	}

	__mm_vmf_spin_lock(vmf);
	entry = vmf->orig_pte;
	vma = __mm_vmf_vma(vmf);
	ptep = __mm_vmf_pte(vmf);
	if (unlikely(!ptep))
		return 0;
	if (unlikely(!pte_same(ptep_get(ptep), entry))) {
		__mm_update_mmu_tlb(vma, vmf->address, ptep);
		goto unlock;
	}
	if (vmf->flags & (FAULT_FLAG_WRITE|FAULT_FLAG_UNSHARE)) {
		if (!pte_write(entry))
			return do_wp_page(vmf);
		else if (likely(vmf->flags & FAULT_FLAG_WRITE))
			entry = pte_mkdirty(entry);
	}
	entry = pte_mkyoung(entry);
	if (!__mm_vmf_set_access_flags_and_update(vmf, vmf->address, entry,
						  vmf->flags & FAULT_FLAG_WRITE))
		fix_spurious_fault(vmf, PGTABLE_LEVEL_PTE);
unlock:
	__mm_vmf_pte_unmap_unlock_self(vmf);
	return 0;
}

/*
 * On entry, we hold either the VMA lock or the mmap_lock
 * (see FAULT_FLAG_VMA_LOCK).  If VM_FAULT_RETRY is set in
 * the result, the lock is not held on exit.  See filemap_fault()
 * and __folio_lock_or_retry().
 */
static vm_fault_t __handle_mm_fault(struct vm_area_struct *vma,
		unsigned long address, unsigned int flags)
{
	struct vm_fault vmf = {
		.address = address & PAGE_MASK,
		.real_address = address,
		.flags = flags,
		.pgoff = linear_page_index(vma, address),
		.gfp_mask = __get_fault_gfp_mask(vma),
	};
	struct mm_struct *mm;
	vm_flags_t vm_flags = vma->vm_flags;
	pgd_t *pgd;
	p4d_t *p4d;
	vm_fault_t ret;

	__mm_vmf_set_vma(&vmf, vma);
	mm = __safec_vma_mm(__mm_vmf_vma(&vmf));

	pgd = pgd_offset(mm, address);
	p4d = p4d_alloc(mm, pgd, address);
	if (!p4d)
		return VM_FAULT_OOM;

	{
		pud_t *__safec_nullable pud = pud_alloc(mm, p4d, address);

		if (!pud)
			return VM_FAULT_OOM;
		__mm_vmf_set_pud(&vmf, pud);
	}
retry_pud:
	{
		pud_t *__safec_nullable pud = __mm_vmf_pud(&vmf);

		if (unlikely(!pud))
			return VM_FAULT_SIGBUS;
		if (pud_none(*pud) &&
		    thp_vma_allowable_order(__mm_vmf_vma(&vmf), vm_flags,
					    TVA_PAGEFAULT, PUD_ORDER)) {
			ret = create_huge_pud(&vmf);
			if (!(ret & VM_FAULT_FALLBACK))
				return ret;
		} else {
			pud_t *__safec_nullable p2 = __mm_vmf_pud(&vmf);
			pud_t orig_pud;

			if (unlikely(!p2))
				return VM_FAULT_SIGBUS;
			orig_pud = *p2;

			barrier();
			if (pud_trans_huge(orig_pud)) {

				/*
				 * TODO once we support anonymous PUDs: NUMA case and
				 * FAULT_FLAG_UNSHARE handling.
				 */
				if ((flags & FAULT_FLAG_WRITE) && !pud_write(orig_pud)) {
					ret = wp_huge_pud(&vmf, orig_pud);
					if (!(ret & VM_FAULT_FALLBACK))
						return ret;
				} else {
					huge_pud_set_accessed(&vmf, orig_pud);
					return 0;
				}
			}
		}
	}

	pmd_t *__safec_nullable pmd_cur;

	mm = __safec_vma_mm(vma);
	{
		pud_t *__safec_nullable pud = __mm_vmf_pud(&vmf);
		int pmd_err;

		if (unlikely(!pud))
			return VM_FAULT_SIGBUS;
		pmd_err = __mm_vmf_alloc_pmd_check_pud(&vmf, address);
		if (pmd_err == -ENOMEM)
			return VM_FAULT_OOM;
		if (pmd_err == -EAGAIN)
			goto retry_pud;
		pmd_cur = __mm_vmf_pmd(&vmf);
		if (unlikely(!pmd_cur))
			return VM_FAULT_OOM;
	}

	if (pmd_none(*pmd_cur) &&
	    thp_vma_allowable_order(vma, vm_flags, TVA_PAGEFAULT, PMD_ORDER)) {
		ret = create_huge_pmd(&vmf);
		if (ret & VM_FAULT_FALLBACK)
			goto fallback;
		else
			return ret;
	}

	vmf.orig_pmd = pmdp_get_lockless(pmd_cur);
	if (pmd_none(vmf.orig_pmd))
		goto fallback;

	if (unlikely(!pmd_present(vmf.orig_pmd))) {
		if (pmd_is_device_private_entry(vmf.orig_pmd))
			return do_huge_pmd_device_private(&vmf);

		if (pmd_is_migration_entry(vmf.orig_pmd))
			pmd_migration_entry_wait(__safec_vma_mm(vma), pmd_cur);
		return 0;
	}
	if (pmd_trans_huge(vmf.orig_pmd)) {
		if (pmd_protnone(vmf.orig_pmd) && vma_is_accessible(vma)) {
			if (userfaultfd_huge_pmd_rwp(vma, vmf.orig_pmd))
				return do_huge_pmd_uffd_rwp(&vmf);
			return do_huge_pmd_numa_page(&vmf);
		}

		if ((flags & (FAULT_FLAG_WRITE|FAULT_FLAG_UNSHARE)) &&
		    !pmd_write(vmf.orig_pmd)) {
			ret = wp_huge_pmd(&vmf);
			if (!(ret & VM_FAULT_FALLBACK))
				return ret;
		} else {
			__mm_vmf_huge_pmd_accessed(&vmf);
			return 0;
		}
	}

fallback:
	return handle_pte_fault(&vmf);
}

/**
 * mm_account_fault - Do page fault accounting
 * @mm: mm from which memcg should be extracted. It can be NULL.
 * @regs: the pt_regs struct pointer.  When set to NULL, will skip accounting
 *        of perf event counters, but we'll still do the per-task accounting to
 *        the task who triggered this page fault.
 * @address: the faulted address.
 * @flags: the fault flags.
 * @ret: the fault retcode.
 *
 * This will take care of most of the page fault accounting.  Meanwhile, it
 * will also include the PERF_COUNT_SW_PAGE_FAULTS_[MAJ|MIN] perf counter
 * updates.  However, note that the handling of PERF_COUNT_SW_PAGE_FAULTS should
 * still be in per-arch page fault handlers at the entry of page fault.
 */
static inline void mm_account_fault(struct mm_struct *mm, struct pt_regs *regs,
				    unsigned long address, unsigned int flags,
				    vm_fault_t ret)
{
	bool major;

	/* Incomplete faults will be accounted upon completion. */
	if (ret & VM_FAULT_RETRY)
		return;

	/*
	 * To preserve the behavior of older kernels, PGFAULT counters record
	 * both successful and failed faults, as opposed to perf counters,
	 * which ignore failed cases.
	 */
	count_vm_event(PGFAULT);
	count_memcg_event_mm(mm, PGFAULT);

	/*
	 * Do not account for unsuccessful faults (e.g. when the address wasn't
	 * valid).  That includes arch_vma_access_permitted() failing before
	 * reaching here. So this is not a "this many hardware page faults"
	 * counter.  We should use the hw profiling for that.
	 */
	if (ret & VM_FAULT_ERROR)
		return;

	/*
	 * We define the fault as a major fault when the final successful fault
	 * is VM_FAULT_MAJOR, or if it retried (which implies that we couldn't
	 * handle it immediately previously).
	 */
	major = (ret & VM_FAULT_MAJOR) || (flags & FAULT_FLAG_TRIED);

	__mm_account_current_fault(major);

	/*
	 * If the fault is done for GUP, regs will be NULL.  We only do the
	 * accounting for the per thread fault counters who triggered the
	 * fault, and we skip the perf event updates.
	 */
	if (!regs)
		return;

	if (major)
		perf_sw_event(PERF_COUNT_SW_PAGE_FAULTS_MAJ, 1, regs, address);
	else
		perf_sw_event(PERF_COUNT_SW_PAGE_FAULTS_MIN, 1, regs, address);
}

#ifdef CONFIG_LRU_GEN
static void lru_gen_enter_fault(struct vm_area_struct *vma)
{
	/* the LRU algorithm only applies to accesses with recency */
	current->in_lru_fault = vma_has_recency(vma);
}

static void lru_gen_exit_fault(void)
{
	current->in_lru_fault = false;
}
#else
static void lru_gen_enter_fault(struct vm_area_struct *vma)
{
}

static void lru_gen_exit_fault(void)
{
}
#endif /* CONFIG_LRU_GEN */

static vm_fault_t sanitize_fault_flags(struct vm_area_struct *vma,
				       unsigned int *flags)
{
	if (unlikely(*flags & FAULT_FLAG_UNSHARE)) {
		if (WARN_ON_ONCE(*flags & FAULT_FLAG_WRITE))
			return VM_FAULT_SIGSEGV;
		/*
		 * FAULT_FLAG_UNSHARE only applies to COW mappings. Let's
		 * just treat it like an ordinary read-fault otherwise.
		 */
		if (!vma_is_cow_mapping(vma))
			*flags &= ~FAULT_FLAG_UNSHARE;
	} else if (*flags & FAULT_FLAG_WRITE) {
		/* Write faults on read-only mappings are impossible ... */
		if (WARN_ON_ONCE(!(vma->vm_flags & VM_MAYWRITE)))
			return VM_FAULT_SIGSEGV;
		/* ... and FOLL_FORCE only applies to COW mappings. */
		if (WARN_ON_ONCE(!(vma->vm_flags & VM_WRITE) &&
				 !vma_is_cow_mapping(vma)))
			return VM_FAULT_SIGSEGV;
	}
	/*
	 * Per-VMA locks can't be used with FAULT_FLAG_RETRY_NOWAIT because of
	 * the assumption that lock is dropped on VM_FAULT_RETRY.
	 */
	if (WARN_ON_ONCE((*flags &
			(FAULT_FLAG_VMA_LOCK | FAULT_FLAG_RETRY_NOWAIT)) ==
			(FAULT_FLAG_VMA_LOCK | FAULT_FLAG_RETRY_NOWAIT)))
		return VM_FAULT_SIGSEGV;

	return 0;
}

/*
 * By the time we get here, we already hold either the VMA lock or the
 * mmap_lock (see FAULT_FLAG_VMA_LOCK).
 *
 * The lock may have been released depending on flags and our
 * return value.  See filemap_fault() and __folio_lock_or_retry().
 */
static __always_inline void
__mm_account_fault_unchecked(struct mm_struct *_Unchecked mm,
			     struct pt_regs *__safec_nullable regs,
			     unsigned long address, unsigned int flags,
			     vm_fault_t ret)
{
	__unsafe { mm_account_fault(mm, regs, address, flags, ret); }
}

vm_fault_t handle_mm_fault(struct vm_area_struct *vma, unsigned long address,
			   unsigned int flags, struct pt_regs *regs)
{
	/* If the fault handler drops the mmap_lock, vma may be freed */
	struct mm_struct *_Unchecked mm = __safec_vma_mm(vma);
	vm_fault_t ret;
	bool is_droppable;

	__mm_set_current_running();

	ret = sanitize_fault_flags(vma, &flags);
	if (ret)
		goto out;

	if (!arch_vma_access_permitted(vma, flags & FAULT_FLAG_WRITE,
					    flags & FAULT_FLAG_INSTRUCTION,
					    flags & FAULT_FLAG_REMOTE)) {
		ret = VM_FAULT_SIGSEGV;
		goto out;
	}

	is_droppable = !!(vma->vm_flags & VM_DROPPABLE);

	/*
	 * Enable the memcg OOM handling for faults triggered in user
	 * space.  Kernel faults are handled more gracefully.
	 */
	if (flags & FAULT_FLAG_USER)
		mem_cgroup_enter_user_fault();

	lru_gen_enter_fault(vma);

	if (unlikely(vma_is_hugetlb(vma)))
		ret = __mm_hugetlb_fault(vma, address, flags);
	else
		ret = __handle_mm_fault(vma, address, flags);

	/*
	 * Warning: It is no longer safe to dereference vma-> after this point,
	 * because mmap_lock might have been dropped by __handle_mm_fault(), so
	 * vma might be destroyed from underneath us.
	 */

	lru_gen_exit_fault();

	/*
	 * If the mapping is droppable, then errors due to OOM aren't fatal: the
	 * task returns to user mode, handles its signals and tries again. A
	 * fault from kernel mode has no such return, so it must see the error.
	 */
	if (is_droppable && (flags & FAULT_FLAG_USER))
		ret &= ~VM_FAULT_OOM;

	if (flags & FAULT_FLAG_USER) {
		mem_cgroup_exit_user_fault();
		/*
		 * The task may have entered a memcg OOM situation but
		 * if the allocation error was handled gracefully (no
		 * VM_FAULT_OOM), there is no need to kill anything.
		 * Just clean up the OOM state peacefully.
		 */
		if (__mm_current_in_memcg_oom() && !(ret & VM_FAULT_OOM))
			mem_cgroup_oom_synchronize(false);
	}
out:
	__mm_account_fault_unchecked(mm, regs, address, flags, ret);

	return ret;
}
EXPORT_SYMBOL_GPL(handle_mm_fault);

#ifndef __PAGETABLE_P4D_FOLDED
/*
 * Allocate p4d page table.
 * We've already handled the fast-path in-line.
 */
__unsafe static __always_inline int
__mm_p4d_alloc_locked(struct mm_struct *mm, pgd_t *pgd, unsigned long address)
{
	p4d_t *new = p4d_alloc_one(mm, address);
	if (!new)
		return -ENOMEM;

	spin_lock(&mm->page_table_lock);
	if (pgd_present(*pgd)) {	/* Another has populated it */
		p4d_free(mm, new);
	} else {
		smp_wmb(); /* See comment in pmd_install() */
		pgd_populate(mm, pgd, new);
	}
	spin_unlock(&mm->page_table_lock);
	return 0;
}

int __p4d_alloc(struct mm_struct *mm, pgd_t *pgd, unsigned long address)
{
	return __mm_p4d_alloc_locked(mm, pgd, address);
}
#endif /* __PAGETABLE_P4D_FOLDED */

#ifndef __PAGETABLE_PUD_FOLDED
/*
 * Allocate page upper directory.
 * We've already handled the fast-path in-line.
 */
__unsafe static __always_inline int
__mm_pud_alloc_locked(struct mm_struct *mm, p4d_t *p4d, unsigned long address)
{
	pud_t *new = pud_alloc_one(mm, address);
	if (!new)
		return -ENOMEM;

	spin_lock(&mm->page_table_lock);
	if (!p4d_present(*p4d)) {
		mm_inc_nr_puds(mm);
		smp_wmb(); /* See comment in pmd_install() */
		p4d_populate(mm, p4d, new);
	} else	/* Another has populated it */
		pud_free(mm, new);
	spin_unlock(&mm->page_table_lock);
	return 0;
}

int __pud_alloc(struct mm_struct *mm, p4d_t *p4d, unsigned long address)
{
	return __mm_pud_alloc_locked(mm, p4d, address);
}
#endif /* __PAGETABLE_PUD_FOLDED */

#ifndef __PAGETABLE_PMD_FOLDED
/*
 * Allocate page middle directory.
 * We've already handled the fast-path in-line.
 */
__unsafe static __always_inline int
__mm_pmd_alloc_locked(struct mm_struct *mm, pud_t *pud, unsigned long address)
{
	spinlock_t *ptl;
	pmd_t *new = pmd_alloc_one(mm, address);
	if (!new)
		return -ENOMEM;

	ptl = pud_lock(mm, pud);
	if (!pud_present(*pud)) {
		mm_inc_nr_pmds(mm);
		smp_wmb(); /* See comment in pmd_install() */
		pud_populate(mm, pud, new);
	} else {	/* Another has populated it */
		pmd_free(mm, new);
	}
	spin_unlock(ptl);
	return 0;
}

int __pmd_alloc(struct mm_struct *mm, pud_t *pud, unsigned long address)
{
	return __mm_pmd_alloc_locked(mm, pud, address);
}
#endif /* __PAGETABLE_PMD_FOLDED */

static inline void pfnmap_args_setup(struct follow_pfnmap_args *args,
				     spinlock_t *lock,
				     pte_t *__safec_nullable ptep,
				     pgprot_t pgprot, unsigned long pfn_base,
				     unsigned long addr_mask, bool writable,
				     bool special)
{
	__mm_pfnmap_args_setup(args, lock, ptep, pgprot, pfn_base, addr_mask,
			       writable, special);
}

static __always_inline void
__mm_pfnmap_args_setup_unchecked(struct follow_pfnmap_args *args,
				 spinlock_t *_Unchecked ptl,
				 pte_t *_Unchecked __safec_nullable ptep,
				 pgprot_t pgprot, unsigned long pfn,
				 unsigned long addr_mask, bool writable,
				 bool special)
{
	__unsafe {
		pfnmap_args_setup(args, ptl, ptep, pgprot, pfn, addr_mask,
				  writable, special);
	}
}

static inline void pfnmap_lockdep_assert(struct vm_area_struct *vma)
{
#ifdef CONFIG_LOCKDEP
	struct file *file = vma->vm_file;
	struct address_space *mapping = file ? file->f_mapping : NULL;

	if (mapping)
		lockdep_assert(lockdep_is_held(&mapping->i_mmap_rwsem) ||
			       lockdep_is_held(&__safec_vma_mm(vma)->mmap_lock));
	else
		lockdep_assert(lockdep_is_held(&__safec_vma_mm(vma)->mmap_lock));
#endif
}

/**
 * follow_pfnmap_start() - Look up a pfn mapping at a user virtual address
 * @args: Pointer to struct @follow_pfnmap_args
 *
 * The caller needs to setup args->vma and args->address to point to the
 * virtual address as the target of such lookup.  On a successful return,
 * the results will be put into other output fields.
 *
 * After the caller finished using the fields, the caller must invoke
 * another follow_pfnmap_end() to proper releases the locks and resources
 * of such look up request.
 *
 * During the start() and end() calls, the results in @args will be valid
 * as proper locks will be held.  After the end() is called, all the fields
 * in @follow_pfnmap_args will be invalid to be further accessed.  Further
 * use of such information after end() may require proper synchronizations
 * by the caller with page table updates, otherwise it can create a
 * security bug.
 *
 * If the PTE maps a refcounted page, callers are responsible to protect
 * against invalidation with MMU notifiers; otherwise access to the PFN at
 * a later point in time can trigger use-after-free.
 *
 * Only IO mappings and raw PFN mappings are allowed.  The mmap semaphore
 * should be taken for read, and the mmap semaphore cannot be released
 * before the end() is invoked.
 *
 * This function must not be used to modify PTE content.
 *
 * Return: zero on success, negative otherwise.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline int
__mm_follow_pfnmap_pud_leaf(struct follow_pfnmap_args *args,
			    unsigned long address)
{
	struct vm_area_struct *vma = __mm_pfnmap_args_vma(args);
	struct mm_struct *mm = __safec_vma_mm(vma);
	pgd_t *pgdp = pgd_offset(mm, address);
	p4d_t *p4dp;
	pud_t *pudp, pud;
	spinlock_t *lock;

	if (pgd_none(*pgdp) || unlikely(pgd_bad(*pgdp)))
		return -EINVAL;
	p4dp = p4d_offset(pgdp, address);
	if (p4d_none(*p4dp) || unlikely(p4d_bad(*p4dp)))
		return -EINVAL;
	pudp = pud_offset(p4dp, address);
	lock = pud_lock(mm, pudp);
	pud = pudp_get(pudp);
	if (unlikely(!pud_present(pud))) {
		spin_unlock(lock);
		return -EINVAL;
	}
	if (unlikely(!pud_leaf(pud))) {
		spin_unlock(lock);
		return -EAGAIN;
	}
	pfnmap_args_setup(args, lock, NULL, pud_pgprot(pud), pud_pfn(pud),
			  PUD_MASK, pud_write(pud), pud_special(pud));
	return 0;
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline int
__mm_follow_pfnmap_pmd_leaf(struct follow_pfnmap_args *args,
			    unsigned long address)
{
	struct vm_area_struct *vma = __mm_pfnmap_args_vma(args);
	struct mm_struct *mm = __safec_vma_mm(vma);
	pgd_t *pgdp = pgd_offset(mm, address);
	p4d_t *p4dp;
	pud_t *pudp;
	pmd_t *pmdp, pmd;
	spinlock_t *lock;

	if (pgd_none(*pgdp) || unlikely(pgd_bad(*pgdp)))
		return -EINVAL;
	p4dp = p4d_offset(pgdp, address);
	if (p4d_none(*p4dp) || unlikely(p4d_bad(*p4dp)))
		return -EINVAL;
	pudp = pud_offset(p4dp, address);
	if (pud_none(*pudp) || unlikely(pud_bad(*pudp)))
		return -EINVAL;
	pmdp = pmd_offset(pudp, address);
	lock = pmd_lock(mm, pmdp);
	pmd = pmdp_get(pmdp);
	if (unlikely(!pmd_present(pmd))) {
		spin_unlock(lock);
		return -EINVAL;
	}
	if (unlikely(!pmd_leaf(pmd))) {
		spin_unlock(lock);
		return -EAGAIN;
	}
	pfnmap_args_setup(args, lock, NULL, pmd_pgprot(pmd), pmd_pfn(pmd),
			  PMD_MASK, pmd_write(pmd), pmd_special(pmd));
	return 0;
}
#endif

int follow_pfnmap_start(struct follow_pfnmap_args *args)
{
	struct vm_area_struct *vma = __mm_pfnmap_args_vma(args);
	unsigned long address = args->address;
	struct mm_struct *mm;
	spinlock_t *__single lock;
	pgd_t *pgdp;
	p4d_t *p4dp, p4d;
	pud_t *pudp, pud;
	pmd_t *pmdp, pmd;
	pte_t *ptep, pte;

	pfnmap_lockdep_assert(vma);
	mm = __safec_vma_mm(vma);

	if (unlikely(address < vma->vm_start || address >= vma->vm_end))
		goto out;

	if (!(vma->vm_flags & (VM_IO | VM_PFNMAP)))
		goto out;
retry:
	mm = __safec_vma_mm(__mm_pfnmap_args_vma(args));
	pgdp = pgd_offset(mm, address);
	if (pgd_none(*pgdp) || unlikely(pgd_bad(*pgdp)))
		goto out;

	p4dp = p4d_offset(pgdp, address);
	p4d = p4dp_get(p4dp);
	if (p4d_none(p4d) || unlikely(p4d_bad(p4d)))
		goto out;

	pudp = pud_offset(p4dp, address);
	pud = pudp_get(pudp);
	if (!pud_present(pud))
		goto out;
	if (pud_leaf(pud)) {
#ifdef __SAFE_C__
		int pud_ret = __mm_follow_pfnmap_pud_leaf(args, address);

		if (pud_ret == -EAGAIN)
			goto retry;
		if (pud_ret < 0)
			goto out;
		return 0;
#else
		lock = pud_lock(mm, pudp);
		pud = pudp_get(pudp);

		if (unlikely(!pud_present(pud))) {
			spin_unlock(lock);
			goto out;
		} else if (unlikely(!pud_leaf(pud))) {
			spin_unlock(lock);
			goto retry;
		}
		pfnmap_args_setup(args, lock, NULL, pud_pgprot(pud),
				  pud_pfn(pud), PUD_MASK, pud_write(pud),
				  pud_special(pud));
		return 0;
#endif
	}

	pmdp = pmd_offset(pudp, address);
	pmd = pmdp_get_lockless(pmdp);
	if (!pmd_present(pmd))
		goto out;
	if (pmd_leaf(pmd)) {
#ifdef __SAFE_C__
		int pmd_ret = __mm_follow_pfnmap_pmd_leaf(args, address);

		if (pmd_ret == -EAGAIN)
			goto retry;
		if (pmd_ret < 0)
			goto out;
		return 0;
#else
		lock = pmd_lock(mm, pmdp);
		pmd = pmdp_get(pmdp);

		if (unlikely(!pmd_present(pmd))) {
			spin_unlock(lock);
			goto out;
		} else if (unlikely(!pmd_leaf(pmd))) {
			spin_unlock(lock);
			goto retry;
		}
		pfnmap_args_setup(args, lock, NULL, pmd_pgprot(pmd),
				  pmd_pfn(pmd), PMD_MASK, pmd_write(pmd),
				  pmd_special(pmd));
		return 0;
#endif
	}

	{
		spinlock_t *_Unchecked __single pte_lock = NULL;

		ptep = __mm_pte_offset_map_lock_unchecked(mm, pmdp, address,
							  &pte_lock);
		if (!ptep)
			goto out;
		pte = ptep_get(ptep);
		if (!pte_present(pte))
			goto unlock;
		__mm_pfnmap_args_setup_unchecked(args, pte_lock, ptep,
						 pte_pgprot(pte), pte_pfn(pte),
						 PAGE_MASK, pte_write(pte),
						 pte_special(pte));
		return 0;
unlock:
		__mm_pte_unmap_unlock_unchecked(ptep, pte_lock);
	}
out:
	return -EINVAL;
}
EXPORT_SYMBOL_GPL(follow_pfnmap_start);

/**
 * follow_pfnmap_end(): End a follow_pfnmap_start() process
 * @args: Pointer to struct @follow_pfnmap_args
 *
 * Must be used in pair of follow_pfnmap_start().  See the start() function
 * above for more information.
 */
void follow_pfnmap_end(struct follow_pfnmap_args *args)
{
	__mm_pfnmap_args_end(args);
}
EXPORT_SYMBOL_GPL(follow_pfnmap_end);

#ifdef CONFIG_HAVE_IOREMAP_PROT
/**
 * generic_access_phys - generic implementation for iomem mmap access
 * @vma: the vma to access
 * @addr: userspace address, not relative offset within @vma
 * @buf: buffer to read/write
 * @len: length of transfer
 * @write: set to FOLL_WRITE when writing, otherwise reading
 *
 * This is a generic implementation for &vm_operations_struct.access for an
 * iomem mapping. This callback is used by access_process_vm() when the @vma is
 * not page based.
 */
int generic_access_phys(struct vm_area_struct *vma, unsigned long addr,
			void *buf, int len, int write)
{
	resource_size_t phys_addr;
	pgprot_t prot = __pgprot(0);
#ifdef __SAFE_C__
	void __iomem *__single maddr_raw;
	void __iomem *__bidi_indexable maddr;
#else
	void __iomem *maddr;
#endif
	struct page *page;
	int offset = offset_in_page(addr);
	int ret = -EINVAL;
	bool writable;
	struct follow_pfnmap_args args;

	__mm_pfnmap_args_init(&args, vma, addr);

	/*
	 * Limit access to one page at a time, as that's what follow_pfnmap_start()
	 * guarantees; expect the caller to retry to read larger ranges.
	 */
	len = min_t(int, len, PAGE_SIZE - offset);

retry:
	if (follow_pfnmap_start(&args))
		return -EINVAL;

	/*
	 * Reject anything that looks like ordinary RAM, including anonymous
	 * folios in CoW mappings or allocated kernel memory. Note that we
	 * cannot distinguish memblock allocations from non-RAM reliably, so
	 * we cannot easily reject them here.
	 */
	page = __mm_pfn_to_online_page(args.pfn);
	if (page && !PageReserved(page)) {
		follow_pfnmap_end(&args);
		return -EINVAL;
	}

	prot = args.pgprot;
	phys_addr = (resource_size_t)args.pfn << PAGE_SHIFT;
	writable = args.writable;
	follow_pfnmap_end(&args);

	if ((write & FOLL_WRITE) && !writable)
		return -EINVAL;

#ifdef __SAFE_C__
	maddr_raw = __mm_ioremap_prot(phys_addr, PAGE_SIZE, prot);
	if (!maddr_raw)
		return -ENOMEM;
	maddr = __mm_forge_iomem_page(maddr_raw);
#else
	maddr = ioremap_prot(phys_addr, PAGE_SIZE, prot);
	if (!maddr)
		return -ENOMEM;
#endif

	if (follow_pfnmap_start(&args))
		goto out_unmap;

	if ((pgprot_val(prot) != pgprot_val(args.pgprot)) ||
	    (phys_addr != ((resource_size_t)args.pfn << PAGE_SHIFT)) ||
	    (writable != args.writable)) {
		follow_pfnmap_end(&args);
#ifdef __SAFE_C__
		iounmap(maddr_raw);
#else
		iounmap(maddr);
#endif
		goto retry;
	}

	if (write)
		memcpy_toio(maddr + offset, buf, len);
	else
		memcpy_fromio(buf, maddr + offset, len);
	ret = len;
	follow_pfnmap_end(&args);
out_unmap:
#ifdef __SAFE_C__
	iounmap(maddr_raw);
#else
	iounmap(maddr);
#endif

	return ret;
}
EXPORT_SYMBOL_GPL(generic_access_phys);
#endif

/*
 * Access another process' address space as given in mm.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
__mm_access_remote_page(struct vm_area_struct *vma, struct page *page,
			unsigned long addr, unsigned long offset,
			void *__safec_sized_by(bytes) cur, unsigned int bytes,
			int write)
{
	struct folio *folio = page_folio(page);
	void *__single maddr_raw = kmap_local_folio(folio,
					   folio_page_idx(folio, page) * PAGE_SIZE);
	char *maddr = __mm_forge_kmap_page(maddr_raw);

	if (write) {
		copy_to_user_page(vma, page, addr, maddr + offset, cur, bytes);
		folio_mark_dirty_lock(page_folio(page));
	} else {
		copy_from_user_page(vma, page, addr, cur, maddr + offset, bytes);
	}
	folio_release_kmap(folio, maddr_raw);
}
#endif

static int __access_remote_vm(struct mm_struct *mm, unsigned long addr,
			      void *buf, int len, unsigned int gup_flags)
{
#ifdef __SAFE_C__
	char *__bidi_indexable cur = __mm_forge_buf_bidi(buf, len > 0 ? len : 0);
	char *__bidi_indexable old_cur = cur;
#else
	void *old_buf = buf;
#endif
	int write = gup_flags & FOLL_WRITE;

	if (mmap_read_lock_killable(mm))
		return 0;

	/* Untag the address before looking up the VMA */
	addr = untagged_addr_remote(mm, addr);

	/* Avoid triggering the temporary warning in __get_user_pages */
	if (!vma_lookup(mm, addr) && !expand_stack(mm, addr))
		return 0;

	/* ignore errors, just check how much was successfully transferred */
	while (len) {
		int bytes, offset;
#ifdef __SAFE_C__
		void *__single maddr_raw;
		char *__bidi_indexable maddr;
		struct folio *folio;
		struct __mm_remote_vma rvma = { };
		struct vm_area_struct *__single __safec_nullable vma;
		struct page *__single page =
			__mm_get_user_page_vma_remote(mm, addr, gup_flags, &rvma);
#else
		void *maddr;
		struct folio *folio;
		struct __mm_remote_vma rvma = { };
		struct vm_area_struct *vma;
		struct page *page =
			__mm_get_user_page_vma_remote(mm, addr, gup_flags, &rvma);
#endif

		vma = __mm_remote_vma_get(&rvma);

		if (IS_ERR(page)) {
			/* We might need to expand the stack to access it */
			vma = vma_lookup(mm, addr);
			if (!vma) {
				vma = expand_stack(mm, addr);

				/* mmap_lock was dropped on failure */
				if (!vma)
#ifdef __SAFE_C__
					return cur - old_cur;
#else
					return buf - old_buf;
#endif

				/* Try again if stack expansion worked */
				continue;
			}

			/*
			 * Check if this is a VM_IO | VM_PFNMAP VMA, which
			 * we can access using slightly different code.
			 */
			bytes = 0;
#ifdef CONFIG_HAVE_IOREMAP_PROT
			if (__mm_vma_has_access(vma))
#ifdef __SAFE_C__
				bytes = __mm_vma_call_access(vma, addr, cur,
							     len, write);
#else
				bytes = __mm_vma_call_access(vma, addr, buf,
							     len, write);
#endif
#endif
			if (bytes <= 0)
				break;
		} else {
			if (unlikely(!vma)) {
				put_page(page);
				break;
			}
			folio = page_folio(page);
			bytes = len;
			offset = addr & (PAGE_SIZE-1);
			if (bytes > PAGE_SIZE-offset)
				bytes = PAGE_SIZE-offset;

#ifdef __SAFE_C__
			__mm_access_remote_page(vma, page, addr, offset, cur,
						bytes, write);
#else
			maddr = kmap_local_folio(folio, folio_page_idx(folio, page) * PAGE_SIZE);
			if (write) {
				copy_to_user_page(vma, page, addr,
						  maddr + offset, buf, bytes);
				folio_mark_dirty_lock(folio);
			} else {
				copy_from_user_page(vma, page, addr,
						    buf, maddr + offset, bytes);
			}
			folio_release_kmap(folio, maddr);
#endif
		}
		len -= bytes;
#ifdef __SAFE_C__
		cur += bytes;
#else
		buf += bytes;
#endif
		addr += bytes;
	}
	mmap_read_unlock(mm);

#ifdef __SAFE_C__
	return cur - old_cur;
#else
	return buf - old_buf;
#endif
}

/**
 * access_remote_vm - access another process' address space
 * @mm:		the mm_struct of the target address space
 * @addr:	start address to access
 * @buf:	source or destination buffer
 * @len:	number of bytes to transfer
 * @gup_flags:	flags modifying lookup behaviour
 *
 * The caller must hold a reference on @mm.
 *
 * Return: number of bytes copied from source to destination.
 */
int access_remote_vm(struct mm_struct *mm, unsigned long addr,
		void *buf, int len, unsigned int gup_flags)
{
	return __access_remote_vm(mm, addr, buf, len, gup_flags);
}

/*
 * Access another process' address space.
 * Source/target buffer must be kernel space,
 * Do not walk the page table directly, use get_user_pages
 */
int access_process_vm(struct task_struct *tsk, unsigned long addr,
		void *buf, int len, unsigned int gup_flags)
{
	struct mm_struct *mm;
	int ret;

	mm = get_task_mm(tsk);
	if (!mm)
		return 0;

	ret = __access_remote_vm(mm, addr, buf, len, gup_flags);

	mmput(mm);

	return ret;
}
EXPORT_SYMBOL_GPL(access_process_vm);

/*
 * Copy a string from another process's address space as given in mm.
 * If there is any error return -EFAULT.
 */
int __copy_remote_mm_str(struct mm_struct *mm, unsigned long addr,
		void *buf, int len, unsigned int gup_flags)
{
#ifdef __SAFE_C__
	char *__bidi_indexable cur;
	char *__bidi_indexable old_cur;
#else
	void *old_buf = buf;
#endif
	int err = 0;

#ifdef __SAFE_C__
	if (len <= 0)
		return -EFAULT;
	cur = __mm_forge_buf_bidi(buf, len);
	old_cur = cur;
	*cur = '\0';
#else
	*(char *)buf = '\0';
#endif

	if (mmap_read_lock_killable(mm))
		return -EFAULT;

	addr = untagged_addr_remote(mm, addr);

	/* Avoid triggering the temporary warning in __get_user_pages */
	if (!vma_lookup(mm, addr)) {
		err = -EFAULT;
		goto out;
	}

	while (len) {
		int bytes, offset, retval;
#ifdef __SAFE_C__
		void *__single maddr_raw;
		char *__bidi_indexable maddr;
		struct folio *folio;
		struct page *__single page;
		struct __mm_remote_vma rvma = { };
		struct vm_area_struct *__single __safec_nullable vma;
#else
		void *maddr;
		struct folio *folio;
		struct page *page;
		struct __mm_remote_vma rvma = { };
		struct vm_area_struct *vma;
#endif

		page = __mm_get_user_page_vma_remote(mm, addr, gup_flags, &rvma);
		vma = __mm_remote_vma_get(&rvma);
		if (IS_ERR(page)) {
			/*
			 * Treat as a total failure for now until we decide how
			 * to handle the CONFIG_HAVE_IOREMAP_PROT case and
			 * stack expansion.
			 */
#ifdef __SAFE_C__
			*cur = '\0';
#else
			*(char *)buf = '\0';
#endif
			err = -EFAULT;
			goto out;
		}

		folio = page_folio(page);
		bytes = len;
		offset = addr & (PAGE_SIZE - 1);
		if (bytes > PAGE_SIZE - offset)
			bytes = PAGE_SIZE - offset;

#ifdef __SAFE_C__
		maddr_raw = kmap_local_folio(folio, folio_page_idx(folio, page) * PAGE_SIZE);
		maddr = __mm_forge_kmap_page(maddr_raw);
		retval = __mm_copy_str_chunk(cur, maddr + offset, bytes);
		if (retval >= 0) {
			/* Found the end of the string */
			cur += retval;
			folio_release_kmap(folio, maddr_raw);
			break;
		}

		cur += bytes - 1;
		/*
		 * Because strscpy always NUL terminates we need to
		 * copy the last byte in the page if we are going to
		 * load more pages
		 */
		if (bytes != len) {
			addr += bytes - 1;
			copy_from_user_page(vma, page, addr, cur, maddr + (PAGE_SIZE - 1), 1);
			cur += 1;
			addr += 1;
		}
		len -= bytes;

		folio_release_kmap(folio, maddr_raw);
#else
		maddr = kmap_local_folio(folio, folio_page_idx(folio, page) * PAGE_SIZE);
		retval = strscpy(buf, maddr + offset, bytes);
		if (retval >= 0) {
			/* Found the end of the string */
			buf += retval;
			folio_release_kmap(folio, maddr);
			break;
		}

		buf += bytes - 1;
		/*
		 * Because strscpy always NUL terminates we need to
		 * copy the last byte in the page if we are going to
		 * load more pages
		 */
		if (bytes != len) {
			addr += bytes - 1;
			copy_from_user_page(vma, page, addr, buf, maddr + (PAGE_SIZE - 1), 1);
			buf += 1;
			addr += 1;
		}
		len -= bytes;

		folio_release_kmap(folio, maddr);
#endif
	}

out:
	mmap_read_unlock(mm);
	if (err)
		return err;
#ifdef __SAFE_C__
	return cur - old_cur;
#else
	return buf - old_buf;
#endif
}

/*
 * Print the name of a VMA.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
__mm_print_vma_addr(const char *prefix, unsigned long ip)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;

	if (!mm)
		return;

	/*
	 * we might be running from an atomic context so we cannot sleep
	 */
	if (!mmap_read_trylock(mm))
		return;

	vma = vma_lookup(mm, ip);
	if (vma && vma->vm_file) {
		struct file *f = vma->vm_file;
		const char *__null_terminated nt_prefix =
			__unsafe_forge_null_terminated(const char *, prefix);

		ip -= vma->vm_start;
		ip += vma_start_pgoff(vma) << PAGE_SHIFT;
		printk("%s%pD[%lx,%lx+%lx]", nt_prefix, f, ip,
				vma->vm_start,
				vma->vm_end - vma->vm_start);
	}
	mmap_read_unlock(mm);
}

void print_vma_addr(const char *prefix, unsigned long ip)
{
	__mm_print_vma_addr(prefix, ip);
}
#else
void print_vma_addr(char *prefix, unsigned long ip)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;

	if (!mm)
		return;

	/*
	 * we might be running from an atomic context so we cannot sleep
	 */
	if (!mmap_read_trylock(mm))
		return;

	vma = vma_lookup(mm, ip);
	if (vma && vma->vm_file) {
		struct file *f = vma->vm_file;

		ip -= vma->vm_start;
		ip += vma_start_pgoff(vma) << PAGE_SHIFT;
		printk("%s%pD[%lx,%lx+%lx]", prefix, f, ip,
				vma->vm_start,
				vma->vm_end - vma->vm_start);
	}
	mmap_read_unlock(mm);
}
#endif

#if defined(CONFIG_PROVE_LOCKING) || defined(CONFIG_DEBUG_ATOMIC_SLEEP)
void __might_fault(const char *file, int line)
{
	struct mm_struct *mm;

	if (pagefault_disabled())
		return;
	__might_sleep(file, line);
	mm = current->mm;
	if (mm)
		might_lock_read(&mm->mmap_lock);
}
EXPORT_SYMBOL(__might_fault);
#endif

#if defined(CONFIG_TRANSPARENT_HUGEPAGE) || defined(CONFIG_HUGETLBFS)
/*
 * Process all subpages of the specified huge page with the specified
 * operation.  The target subpage will be processed last to keep its
 * cache lines hot.
 */
static inline int process_huge_page(
	unsigned long addr_hint, unsigned int nr_pages,
	int (*process_subpage)(unsigned long addr, int idx, void *arg),
	void *arg)
{
	int i, n, base, l, ret;
	unsigned long addr = addr_hint &
		~(((unsigned long)nr_pages << PAGE_SHIFT) - 1);

	/* Process target subpage last to keep its cache lines hot */
	might_sleep();
	n = (addr_hint - addr) / PAGE_SIZE;
	if (2 * n <= nr_pages) {
		/* If target subpage in first half of huge page */
		base = 0;
		l = n;
		/* Process subpages at the end of huge page */
		for (i = nr_pages - 1; i >= 2 * n; i--) {
			cond_resched();
			ret = process_subpage(addr + i * PAGE_SIZE, i, arg);
			if (ret)
				return ret;
		}
	} else {
		/* If target subpage in second half of huge page */
		base = nr_pages - 2 * (nr_pages - n);
		l = nr_pages - n;
		/* Process subpages at the begin of huge page */
		for (i = 0; i < base; i++) {
			cond_resched();
			ret = process_subpage(addr + i * PAGE_SIZE, i, arg);
			if (ret)
				return ret;
		}
	}
	/*
	 * Process remaining subpages in left-right-left-right pattern
	 * towards the target subpage
	 */
	for (i = 0; i < l; i++) {
		int left_idx = base + i;
		int right_idx = base + 2 * l - 1 - i;

		cond_resched();
		ret = process_subpage(addr + left_idx * PAGE_SIZE, left_idx, arg);
		if (ret)
			return ret;
		cond_resched();
		ret = process_subpage(addr + right_idx * PAGE_SIZE, right_idx, arg);
		if (ret)
			return ret;
	}
	return 0;
}

static void clear_contig_highpages(struct page *page, unsigned long addr,
				   unsigned int nr_pages)
{
	unsigned int i, count;
	/*
	 * When clearing we want to operate on the largest extent possible to
	 * allow for architecture specific extent based optimizations.
	 *
	 * However, since clear_user_highpages() (and primitives clear_user_pages(),
	 * clear_pages()), do not call cond_resched(), limit the unit size when
	 * running under non-preemptible scheduling models.
	 */
	const unsigned int unit = preempt_model_preemptible() ?
				   nr_pages : PROCESS_PAGES_NON_PREEMPT_BATCH;

	might_sleep();

	for (i = 0; i < nr_pages; i += count) {
		cond_resched();

		count = min(unit, nr_pages - i);
		clear_user_highpages(page + i, addr + i * PAGE_SIZE, count);
	}
}

/*
 * When zeroing a folio, we want to differentiate between pages in the
 * vicinity of the faulting address where we have spatial and temporal
 * locality, and those far away where we don't.
 *
 * Use a radius of 2 for determining the local neighbourhood.
 */
#define FOLIO_ZERO_LOCALITY_RADIUS	2

/**
 * folio_zero_user - Zero a folio which will be mapped to userspace.
 * @folio: The folio to zero.
 * @addr_hint: The address accessed by the user or the base address.
 */
void folio_zero_user(struct folio *folio, unsigned long addr_hint)
{
	const unsigned long base_addr = ALIGN_DOWN(addr_hint, folio_size(folio));
	const long fault_idx = (addr_hint - base_addr) / PAGE_SIZE;
	const struct range pg = DEFINE_RANGE(0, folio_nr_pages(folio) - 1);
	const long radius = FOLIO_ZERO_LOCALITY_RADIUS;
	struct range r[3];
	int i;

	/*
	 * Faulting page and its immediate neighbourhood. Will be cleared at the
	 * end to keep its cachelines hot.
	 */
	r[2] = DEFINE_RANGE(fault_idx - radius < (long)pg.start ? pg.start : fault_idx - radius,
			    fault_idx + radius > (long)pg.end   ? pg.end   : fault_idx + radius);


	/* Region to the left of the fault */
	r[1] = DEFINE_RANGE(pg.start, r[2].start - 1);

	/* Region to the right of the fault: always valid for the common fault_idx=0 case. */
	r[0] = DEFINE_RANGE(r[2].end + 1, pg.end);

	for (i = 0; i < ARRAY_SIZE(r); i++) {
		const unsigned long addr = base_addr + r[i].start * PAGE_SIZE;
		const long nr_pages = (long)range_len(&r[i]);
		struct page *page = folio_page(folio, r[i].start);

		if (nr_pages > 0)
			clear_contig_highpages(page, addr, nr_pages);
	}
}

static int copy_user_gigantic_page(struct folio *dst, struct folio *src,
				   unsigned long addr_hint,
				   struct vm_area_struct *vma,
				   unsigned int nr_pages)
{
	unsigned long addr = ALIGN_DOWN(addr_hint, folio_size(dst));
	struct page *dst_page;
	struct page *src_page;
	int i;

	for (i = 0; i < nr_pages; i++) {
		dst_page = folio_page(dst, i);
		src_page = folio_page(src, i);

		cond_resched();
		if (copy_mc_user_highpage(dst_page, src_page,
					  addr + i*PAGE_SIZE, vma))
			return -EHWPOISON;
	}
	return 0;
}

struct copy_subpage_arg {
	struct folio *dst;
	struct folio *src;
	struct vm_area_struct *vma;
};

static int copy_subpage(unsigned long addr, int idx, void *arg)
{
	struct copy_subpage_arg *copy_arg = arg;
	struct page *dst = folio_page(copy_arg->dst, idx);
	struct page *src = folio_page(copy_arg->src, idx);

	if (copy_mc_user_highpage(dst, src, addr, copy_arg->vma))
		return -EHWPOISON;
	return 0;
}

int copy_user_large_folio(struct folio *dst, struct folio *src,
			  unsigned long addr_hint, struct vm_area_struct *vma)
{
	unsigned int nr_pages = folio_nr_pages(dst);
	struct copy_subpage_arg arg = {
		.dst = dst,
		.src = src,
		.vma = vma,
	};

	if (unlikely(nr_pages > MAX_ORDER_NR_PAGES))
		return copy_user_gigantic_page(dst, src, addr_hint, vma, nr_pages);

	return process_huge_page(addr_hint, nr_pages, copy_subpage, &arg);
}

long copy_folio_from_user(struct folio *dst_folio,
			   const void __user *usr_src,
			   bool allow_pagefault)
{
	void *kaddr;
	unsigned long i, rc = 0;
	unsigned int nr_pages = folio_nr_pages(dst_folio);
	unsigned long ret_val = nr_pages * PAGE_SIZE;
	struct page *subpage;

	for (i = 0; i < nr_pages; i++) {
		subpage = folio_page(dst_folio, i);
		kaddr = kmap_local_page(subpage);
		if (!allow_pagefault)
			pagefault_disable();
		rc = copy_from_user(kaddr, usr_src + i * PAGE_SIZE, PAGE_SIZE);
		if (!allow_pagefault)
			pagefault_enable();
		kunmap_local(kaddr);

		ret_val -= (PAGE_SIZE - rc);
		if (rc)
			break;

		flush_dcache_page(subpage);

		cond_resched();
	}
	return ret_val;
}
#endif /* CONFIG_TRANSPARENT_HUGEPAGE || CONFIG_HUGETLBFS */

#if defined(CONFIG_SPLIT_PTE_PTLOCKS) && ALLOC_SPLIT_PTLOCKS

static struct kmem_cache *page_ptl_cachep;

void __init ptlock_cache_init(void)
{
	page_ptl_cachep = kmem_cache_create("page->ptl", sizeof(spinlock_t), 0,
			SLAB_PANIC, NULL);
}

bool ptlock_alloc(struct ptdesc *ptdesc)
{
	spinlock_t *ptl;

	ptl = kmem_cache_alloc(page_ptl_cachep, GFP_KERNEL);
	if (!ptl)
		return false;
	ptdesc->ptl = ptl;
	return true;
}

void ptlock_free(struct ptdesc *ptdesc)
{
	if (ptdesc->ptl)
		kmem_cache_free(page_ptl_cachep, ptdesc->ptl);
}
#endif

void vma_pgtable_walk_begin(struct vm_area_struct *vma)
{
	if (vma_is_hugetlb(vma))
		hugetlb_vma_lock_read(vma);
}

void vma_pgtable_walk_end(struct vm_area_struct *vma)
{
	if (vma_is_hugetlb(vma))
		hugetlb_vma_unlock_read(vma);
}

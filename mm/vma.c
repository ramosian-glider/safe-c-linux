// SPDX-License-Identifier: GPL-2.0-or-later

/*
 * VMA-specific functions.
 */

/*
 * To allow for userland testing we place internal dependencies in
 * vma_internal.h and external VMA API declarations in vma.h.
 */
#include "vma_internal.h"
#include "vma.h"

struct mmap_state {
	struct mm_struct *_Unchecked mm;
	struct vma_iterator *_Unchecked vmi;

	unsigned long addr;
	unsigned long end;
	pgoff_t pgoff;
	pgoff_t anon_pgoff;
	unsigned long pglen;
	union {
		vm_flags_t vm_flags;
		vma_flags_t vma_flags;
	};
	struct file *_Unchecked __safec_nullable file;	/* mmap()-specified file. */
	struct file *_Unchecked __safec_nullable vm_file;	/* May be updated by mmap_prepare. */
	pgprot_t page_prot;

	/* User-defined fields, perhaps updated by .mmap_prepare(). */
	const struct vm_operations_struct *_Unchecked __safec_nullable vm_ops;
	void *_Unchecked __safec_nullable vm_private_data;

	unsigned long charged;

	struct vm_area_struct *_Unchecked __safec_nullable prev;
	struct vm_area_struct *_Unchecked __safec_nullable next;

	/* Unmapping state. */
	struct vma_munmap_struct vms;
	struct ma_state mas_detach;
	struct maple_tree mt_detach;

	/* Determine if we can check KSM flags early in mmap() logic. */
	bool check_ksm_early :1;
};

struct safec_vma_slot {
	struct vm_area_struct *_Unchecked __safec_nullable vma;
};

#define MMAP_STATE(name, mm_, vmi_, addr_, len_, pgoff_, anon_pgoff_, vma_flags_, file_) \
	struct mmap_state name = {					\
		.mm = mm_,						\
		.vmi = vmi_,						\
		.addr = addr_,						\
		.end = (addr_) + (len_),				\
		.pgoff = pgoff_,					\
		.anon_pgoff = anon_pgoff_,				\
		.pglen = PHYS_PFN(len_),				\
		.vma_flags = vma_flags_,				\
		.file = file_,						\
		.vm_file = file_,					\
		.page_prot = vma_flags_to_page_prot(vma_flags_),	\
	}

#define VMG_MMAP_STATE(name, map_, vma_)				\
	struct vma_merge_struct name = {				\
		.mm = (map_)->mm,					\
		.vmi = (map_)->vmi,					\
		.start = (map_)->addr,					\
		.end = (map_)->end,					\
		.vma_flags = (map_)->vma_flags,				\
		.pgoff = (map_)->pgoff,					\
		.anon_pgoff = (map_)->anon_pgoff,			\
		.file = (map_)->vm_file,				\
		.prev = (map_)->prev,					\
		.middle = vma_,						\
		.next = (vma_) ? NULL : (map_)->next,			\
		.state = VMA_MERGE_START,				\
	}

__unsafe static inline void
__safec_vma_iter_init(struct vma_iterator *vmi, const struct mm_struct *mm,
		      unsigned long addr)
{
	vmi->mas.tree = (struct maple_tree *)&mm->mm_mt;
	vmi->mas.index = addr;
	vmi->mas.node = NULL;
	vmi->mas.status = ma_start;
}

__unsafe static inline void
__safec_vmg_state_init(struct vma_merge_struct *vmg, struct vma_iterator *vmi,
		       struct vm_area_struct *__safec_nullable prev,
		       struct vm_area_struct *vma, unsigned long start,
		       unsigned long end)
{
	VMG_VMA_STATE(init, vmi, prev, vma, start, end);

	*vmg = init;
}

__unsafe static inline unsigned long __safec_task_size(void)
{
	return TASK_SIZE;
}

__unsafe static inline void
__safec_mapping_allow_writable(struct address_space *mapping)
{
	mapping_allow_writable(mapping);
}

__unsafe static inline void
__safec_mapping_unmap_writable(struct address_space *mapping)
{
	mapping_unmap_writable(mapping);
}

__unsafe static inline void
__safec_i_mmap_unlock_write(struct address_space *mapping)
{
	i_mmap_unlock_write(mapping);
}

__unsafe static inline unsigned long
__safec_vma_kernel_pagesize(struct vm_area_struct *vma)
{
	return vma_kernel_pagesize(vma);
}

__unsafe static inline void __safec_bug(void)
{
	BUG();
}

__unsafe static inline void __safec_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static inline int
__safec_vma_dup_policy(const struct vm_area_struct *src,
		       struct vm_area_struct *dst)
{
	return vma_dup_policy((struct vm_area_struct *)src, dst);
}

__unsafe static inline struct anon_vma *__safec_nullable
__safec_read_once_anon_vma(struct vm_area_struct *vma)
{
	return READ_ONCE(vma->anon_vma);
}

__unsafe static inline bool
__safec_vma_needs_writenotify(struct vm_area_struct *vma)
{
	const struct vm_operations_struct *vm_ops = vma->vm_ops;

	return vm_ops && (vm_ops->page_mkwrite || vm_ops->pfn_mkwrite);
}

__unsafe static inline struct vm_area_struct *
__safec_vma_err_from_vma(struct vm_area_struct *__safec_nullable vma, int err)
{
	return ERR_PTR(err);
}

__unsafe static inline struct vm_area_struct *
__safec_vma_err_from_mm(struct mm_struct *mm, int err)
{
	return ERR_PTR(err);
}

__unsafe static inline bool
__safec_is_err(const struct vm_area_struct *p)
{
	return IS_ERR(p);
}

__unsafe static inline void
__safec_vmg_state_init_self(struct vma_merge_struct *vmg,
			    struct vma_iterator *vmi,
			    struct vm_area_struct *vma,
			    unsigned long start, unsigned long end)
{
	VMG_VMA_STATE(init, vmi, vma, vma, start, end);

	*vmg = init;
}

__unsafe static inline struct address_space *__safec_nullable
__safec_file_mapping(struct file *file)
{
	return file->f_mapping;
}

__unsafe static inline bool
__safec_file_has_mmap_prepare(struct file *__safec_nullable file)
{
	return file && file->f_op->mmap_prepare;
}

__unsafe static inline int
__safec_file_map_writable(struct file *file)
{
	return mapping_map_writable(file->f_mapping);
}

__unsafe static inline void
__safec_file_unmap_writable(struct file *file)
{
	mapping_unmap_writable(file->f_mapping);
}

__unsafe static inline struct vm_area_struct *__safec_nullable
__safec_vma_iter_next_rewind(struct vma_iterator *vmi,
			     struct vm_area_struct *_Unchecked __safec_nullable *pprev)
{
	return vma_iter_next_rewind(vmi, pprev);
}

__unsafe static inline void
__safec_get_file(struct file *file)
{
	get_file(file);
}

__unsafe static inline void
__safec_vma_get_file(struct vm_area_struct *vma)
{
	if (vma->vm_file)
		get_file(vma->vm_file);
}

__unsafe static inline void
__safec_vma_open(struct vm_area_struct *vma)
{
	if (vma->vm_ops && vma->vm_ops->open)
		vma->vm_ops->open(vma);
}

__unsafe static inline int
__safec_mas_store_vma(struct ma_state *mas, const struct vm_area_struct *vma,
		      gfp_t gfp)
{
	return mas_store_gfp(mas, (void *)vma, gfp);
}

__unsafe static inline struct vm_area_struct *__safec_nullable
__safec_vma_reborrow_vmap_slot(struct vm_area_struct *_Unchecked *vmap,
			       const struct safec_vma_slot *slot)
{
	return __unsafe_forge_single(struct vm_area_struct *__safec_nullable,
				     slot->vma);
}

__unsafe static inline int
__safec_vfs_mmap_prepare(struct file *file, struct vm_area_desc *desc)
{
	return vfs_mmap_prepare(file, desc);
}

__unsafe static inline bool __safec_signal_pending_current(void)
{
	return signal_pending(current);
}

__unsafe static inline vma_flags_t __safec_vma_data_default_flags(void)
{
	vma_flags_t flags = {};

	vma_flags_set_mask(&flags, VMA_DATA_DEFAULT_FLAGS);
	return flags;
}

__unsafe static inline void
__safec_desc_set_file(struct vm_area_desc *desc, const struct mmap_state *map)
{
	desc->vm_file = map->vm_file;
}

__unsafe static inline bool
__safec_is_mergeable_uffd(struct vm_area_struct *vma,
			  struct vma_merge_struct *vmg)
{
	return is_mergeable_vm_userfaultfd_ctx(vma, vmg->uffd_ctx);
}

__unsafe static inline int
__safec_vma_dup_policy_slot(const struct vm_area_struct *src,
			    const struct safec_vma_slot *dst)
{
	return vma_dup_policy((struct vm_area_struct *)src, dst->vma);
}

__unsafe static inline int
__safec_anon_vma_clone_slot(const struct safec_vma_slot *dst,
			      const struct vm_area_struct *src,
			      enum vma_operation op)
{
	return anon_vma_clone(dst->vma, (struct vm_area_struct *)src, op);
}

__unsafe static inline void
__safec_vmg_mmap_state_init(struct vma_merge_struct *vmg,
			    const struct mmap_state *map,
			    struct vm_area_struct *__safec_nullable vma)
{
	VMG_MMAP_STATE(init, (struct mmap_state *)map, vma);

	*vmg = init;
}

static inline void
__safec_mm_add_locked_vm(struct mm_struct *mm, unsigned long pages)
{
	mm->locked_vm += pages;
}

__unsafe static inline struct vm_area_struct *
__safec_vma_reborrow_vmi(struct vma_iterator *vmi,
			 const struct vm_area_struct *vma)
{
	return __unsafe_forge_single(struct vm_area_struct *, vma);
}

__unsafe static inline struct vm_area_struct *__safec_nullable
__safec_vma_reborrow_vmi_nullable(struct vma_iterator *vmi,
				  const struct vm_area_struct *__safec_nullable vma)
{
	return __unsafe_forge_single(struct vm_area_struct *__safec_nullable,
				     vma);
}

__unsafe static inline struct vm_area_struct *
__safec_vma_err_from_vmg(struct vma_merge_struct *vmg, int err)
{
	return ERR_PTR(err);
}

__unsafe static inline void
__safec_zap_and_close_vma(struct vm_area_struct *vma)
{
	if (vma->vm_ops && vma->vm_ops->close) {
		zap_vma(vma);
		/* Safe, because VMA zapped. */
		vma_close(vma);
	}
}

__unsafe static inline bool
__safec_desc_has_vm_ops(const struct vm_area_desc *desc)
{
	return desc->vm_ops != NULL;
}

__unsafe static inline void
__safec_sync_desc_ops(struct mmap_state *map, const struct vm_area_desc *desc)
{
	map->vm_ops = desc->vm_ops;
	map->vm_private_data = desc->private_data;
}

__unsafe static inline void
__safec_vm_area_desc_init(struct vm_area_desc *desc,
			  const struct mm_struct *mm,
			  const struct file *__safec_nullable file)
{
	*desc = (struct vm_area_desc){
		.mm = (struct mm_struct *)mm,
		.file = (struct file *__safec_nullable)file,
		.action = {
			.type = MMAP_NOTHING, /* Default to no further action. */
		},
		.vm_ops = &vma_dummy_vm_ops,
	};
}

__unsafe static inline void
__safec_i_mmap_lock_write(struct address_space *mapping)
{
	i_mmap_lock_write(mapping);
}

__unsafe static inline void
__safec_vmg_set_uffd(struct vma_merge_struct *vmg,
		     struct vm_userfaultfd_ctx new_ctx)
{
	vmg->uffd_ctx = new_ctx;
}

__unsafe static inline struct vm_area_struct *_Unchecked __safec_nullable
__safec_vma_iter_next_rewind_null(struct vma_iterator *vmi)
{
	return vma_iter_next_rewind(vmi, NULL);
}

__unsafe static inline struct vm_area_struct *__safec_nullable
__safec_find_vma_prev_vmg(struct mm_struct *mm, unsigned long addr,
			  struct vma_merge_struct *vmg)
{
	return find_vma_prev(mm, addr, &vmg->prev);
}

__unsafe static inline void
__safec_vma_iter_next_rewind_map(struct vma_iterator *vmi,
				 struct mmap_state *map)
{
	map->next = vma_iter_next_rewind(vmi, &map->prev);
}

__unsafe static inline bool
__safec_file_has_mmap(struct file *file)
{
	return file->f_op->mmap != NULL;
}

__unsafe static inline void
__safec_map_inc_map_count(struct mmap_state *map)
{
	map->mm->map_count++;
}

__unsafe static inline void
__safec_sync_desc_vm_file(struct mmap_state *map,
			  const struct vm_area_desc *desc)
{
	if (desc->vm_file != map->vm_file)
		map->vm_file = desc->vm_file;
}

__unsafe static inline void
__safec_mmap_state_init(struct mmap_state *map, struct mm_struct *mm,
			struct vma_iterator *vmi, unsigned long addr,
			unsigned long len, pgoff_t pgoff, pgoff_t anon_pgoff,
			vma_flags_t vma_flags, struct file *__safec_nullable file)
{
	MMAP_STATE(init, mm, vmi, addr, len, pgoff, anon_pgoff, vma_flags, file);

	*map = init;
}

__unsafe static inline void
__safec_vmg_brk_init(struct vma_merge_struct *vmg, struct mm_struct *mm,
		     struct vma_iterator *vmi, unsigned long start,
		     unsigned long end, vma_flags_t vma_flags, pgoff_t pgoff,
		     pgoff_t anon_pgoff, struct vm_area_struct *vma)
{
	VMG_STATE(init, mm, vmi, start, end, vma_flags, pgoff, anon_pgoff);

	init.prev = vma;
	init.just_expand = true;
	*vmg = init;
}

__unsafe static inline struct vm_area_struct *
__safec_vma_slot_reborrow(struct mm_struct *mm,
			  const struct safec_vma_slot *slot)
{
	return __unsafe_forge_single(struct vm_area_struct *, slot->vma);
}

static void __vma_set_range(struct vm_area_struct *vma, unsigned long start,
			    unsigned long end)
{
	vma->vm_start = start;
	vma->vm_end = end;
}

static void vma_set_range(struct vm_area_struct *vma, unsigned long start,
			  unsigned long end, pgoff_t pgoff, pgoff_t anon_pgoff)
{
	__vma_set_range(vma, start, end);
	vma_set_pgoff(vma, pgoff);
	vma_set_anon_pgoff(vma, anon_pgoff);
}

/* Was this VMA ever forked from a parent, i.e. maybe contains CoW mappings? */
static bool vma_is_fork_child(struct vm_area_struct *__safec_nullable vma)
{
	/*
	 * The list_is_singular() test is to avoid merging VMA cloned from
	 * parents. This can improve scalability caused by the anon rmap root
	 * lock.
	 */
	return vma && vma_has_anon_rmap(vma) &&
		!list_is_singular(&vma->anon_vma_chain);
}

static inline bool is_mergeable_vma(struct vma_merge_struct *vmg, bool merge_next)
{
	struct vm_area_struct *__safec_nullable vma;
	vma_flags_t diff;

	__unsafe { vma = merge_next ? vmg->next : vmg->prev; }
	if (!vma)
		return false;

	__unsafe {
		if (!mpol_equal(vmg->policy, vma_policy(vma)))
			return false;
	}

	diff = vma_flags_diff_pair(&vma->flags, &vmg->vma_flags);
	vma_flags_clear_mask(&diff, VMA_IGNORE_MERGE_FLAGS);

	if (!vma_flags_empty(&diff))
		return false;
	if (vma->vm_file != vmg->file)
		return false;
	if (!__safec_is_mergeable_uffd(vma, vmg))
		return false;
	__unsafe {
		if (!anon_vma_name_eq(anon_vma_name(vma), vmg->anon_name))
			return false;
	}
	return true;
}

static bool is_mergeable_anon_vma(struct vma_merge_struct *vmg, bool merge_next)
{
	struct vm_area_struct *__safec_nullable tgt;
	struct vm_area_struct *__safec_nullable src; /* existing merge case. */
	struct anon_vma *__safec_nullable tgt_anon;
	struct anon_vma *__safec_nullable src_anon;

	__unsafe {
		tgt = merge_next ? vmg->next : vmg->prev;
		src = vmg->middle;
		src_anon = vmg->anon_vma;
	}
	if (!tgt)
		return false;
	__unsafe { tgt_anon = tgt->anon_vma; }

	/*
	 * We _can_ have !src, vmg->anon_vma via copy_vma(). In this instance we
	 * will remove the existing VMA's anon rmap so there's no scalability
	 * concerns.
	 */
	VM_WARN_ON(src && src_anon != src->anon_vma);

	/* Case 1 - we will dup_anon_vma() from src into tgt. */
	if (!vma_has_anon_rmap(tgt) && src_anon) {
		struct vm_area_struct *__safec_nullable copied_from;

		__unsafe { copied_from = vmg->copied_from; }

		if (vma_is_fork_child(src))
			return false;
		if (vma_is_fork_child(copied_from))
			return false;

		return true;
	}
	/* Case 2 - we will simply use tgt's anon rmap. */
	if (vma_has_anon_rmap(tgt) && !src_anon)
		return !vma_is_fork_child(tgt);
	/* Case 3 - src and tgt already share an anon rmap. */
	return src_anon == tgt_anon;
}

/*
 * init_multi_vma_prep() - Initializer for struct vma_prepare
 * @vp: The vma_prepare struct
 * @vma: The vma that will be altered once locked
 * @vmg: The merge state that will be used to determine adjustment and VMA
 *       removal.
 */
__unsafe static inline void
__safec_clear_vma_prepare(struct vma_prepare *vp)
{
	memset(vp, 0, sizeof(*vp));
}

static void init_multi_vma_prep(struct vma_prepare *vp,
				struct vm_area_struct *vma,
				struct vma_merge_struct *__safec_nullable vmg)
{
	struct vm_area_struct *__safec_nullable adjust;

	__safec_clear_vma_prepare(vp);
	vp->vma = vma;
	vp->anon_vma = vma->anon_vma;

	if (vmg && vmg->__remove_middle)
		vp->remove = vmg->middle;
	if (vmg && vmg->__remove_next) {
		if (!vp->remove)
			vp->remove = vmg->next;
		else
			vp->remove2 = vmg->next;
	}

	__unsafe {
		if (vmg && vmg->__adjust_middle_start)
			adjust = vmg->middle;
		else if (vmg && vmg->__adjust_next_start)
			adjust = vmg->next;
		else
			adjust = NULL;
	}

	vp->adj_next = adjust;
	if (!vma_has_anon_rmap(vma) && adjust)
		vp->anon_vma = adjust->anon_vma;

	VM_WARN_ON(vma_has_anon_rmap(vma) && adjust && vma_has_anon_rmap(adjust) &&
		   vp->anon_vma != adjust->anon_vma);

	{
		struct file *__safec_nullable file;

		__unsafe { file = vma->vm_file; }
		vp->file = file;
		if (file)
			vp->mapping = __safec_file_mapping(file);
	}

	if (!vmg)
		return;

	if (vmg->skip_vma_uprobe)
		vp->skip_vma_uprobe = true;
	if (vma_start_pgoff(vma) == vmg_start_pgoff(vmg))
		vp->file_pgoff_unchanged = true;
	if (vma_start_anon_pgoff(vma) == vmg_start_anon_pgoff(vmg))
		vp->anon_pgoff_unchanged = true;
}

/*
 * Does this merge require that adjacent VMAs must have adjacent anonymous page
 * offsets in addition to having adjacent vma->vm_pgoff?
 *
 * This is only required for MAP_PRIVATE-file backed mappings as the page offset
 * for pure anonymous VMAs is equal to the anonymous page offset.
 *
 * Read-only shared mappings (with VMA_SHARED_BIT cleared) are always unfaulted
 * so automatically have correct anonymous page offset (as it is always updated
 * on remap).
 *
 * 'Special' mappings in the sense of VDSO, VVAR etc. have !file but would in
 * any case not be candidates for merge nor be mergeable.
 */
static bool needs_adjacent_anon_pgoff(const struct vma_merge_struct *vmg)
{
	return vmg->file && vma_flags_is_cow_mapping(&vmg->vma_flags);
}

/*
 * Return true if we can merge this (vma_flags,anon_vma,file,vm_pgoff)
 * in front of (at a lower virtual address and file offset than) the vma.
 *
 * We cannot merge two vmas if they have differently assigned anon rmaps,
 * nor if the same anon rmap is assigned but offsets incompatible.
 *
 * We don't check here for the merged mmap wrapping around the end of pagecache
 * indices (16TB on ia32) because do_mmap() does not permit mmap's which
 * wrap, nor mmaps which cover the final page at index -1UL.
 *
 * We assume the vma may be removed as part of the merge.
 */
static bool can_vma_merge_before(struct vma_merge_struct *vmg)
{
	struct vm_area_struct *__safec_nullable next;

	__unsafe { next = vmg->next; }
	if (!next)
		return false;
	if (!is_mergeable_vma(vmg, /* merge_next = */ true))
		return false;
	if (!is_mergeable_anon_vma(vmg, /* merge_next = */ true))
		return false;
	if (vmg_end_pgoff(vmg) != vma_start_pgoff(next))
		return false;
	if (needs_adjacent_anon_pgoff(vmg) &&
	    vmg_end_anon_pgoff(vmg) != vma_start_anon_pgoff(next))
		return false;
	return true;
}

/*
 * Return true if we can merge this (vma_flags,anon_vma,file,vm_pgoff)
 * beyond (at a higher virtual address and file offset than) the vma.
 *
 * We cannot merge two vmas if they have differently assigned anon rmaps,
 * nor if the same anon rmap is assigned but offsets incompatible.
 *
 * We assume that vma is not removed as part of the merge.
 */
static bool can_vma_merge_after(struct vma_merge_struct *vmg)
{
	struct vm_area_struct *__safec_nullable prev;

	__unsafe { prev = vmg->prev; }
	if (!prev)
		return false;
	if (!is_mergeable_vma(vmg, /* merge_next = */ false))
		return false;
	if (!is_mergeable_anon_vma(vmg, /* merge_next = */ false))
		return false;
	if (vma_end_pgoff(prev) != vmg_start_pgoff(vmg))
		return false;
	if (needs_adjacent_anon_pgoff(vmg) &&
	    vma_end_anon_pgoff(prev) != vmg_start_anon_pgoff(vmg))
		return false;
	return true;
}

static void __vma_link_file(struct vm_area_struct *vma,
			    struct address_space *mapping)
{
	if (vma_is_shared_maywrite(vma))
		__safec_mapping_allow_writable(mapping);

	flush_dcache_mmap_lock(mapping);
	mapping_rmap_tree_insert(vma, mapping);
	flush_dcache_mmap_unlock(mapping);
}

/*
 * Requires inode->i_mapping->i_mmap_rwsem
 */
static void __remove_shared_vm_struct(struct vm_area_struct *vma,
				      struct address_space *mapping)
{
	if (vma_is_shared_maywrite(vma))
		__safec_mapping_unmap_writable(mapping);

	flush_dcache_mmap_lock(mapping);
	mapping_rmap_tree_remove(vma, mapping);
	flush_dcache_mmap_unlock(mapping);
}

/*
 * vma_prepare() - Helper function for handling locking VMAs prior to altering
 * @vp: The initialized vma_prepare struct
 */
static void vma_prepare(struct vma_prepare *vp)
{
	struct vm_area_struct *vp_vma;
	struct vm_area_struct *__safec_nullable adj_next;
	struct vm_area_struct *__safec_nullable insert;
	struct address_space *__safec_nullable mapping;
	struct anon_vma *__safec_nullable anon_vma;
	struct file *__safec_nullable file;

	__unsafe {
		vp_vma = vp->vma;
		adj_next = vp->adj_next;
		insert = vp->insert;
		mapping = vp->mapping;
		anon_vma = vp->anon_vma;
		file = vp->file;
	}
	if (file && mapping) {
		uprobe_munmap(vp_vma, vp_vma->vm_start, vp_vma->vm_end);

		if (adj_next)
			uprobe_munmap(adj_next, adj_next->vm_start,
				      adj_next->vm_end);

		__safec_i_mmap_lock_write(mapping);
		if (insert) {
			struct file *__safec_nullable insert_file;

			__unsafe { insert_file = insert->vm_file; }
			if (insert_file) {
				struct address_space *__safec_nullable insert_mapping;

				insert_mapping = __safec_file_mapping(insert_file);
				if (insert_mapping)
					/*
					 * Put into interval tree now, so instantiated pages
					 * are visible to arm/parisc __flush_dcache_page
					 * throughout; but we cannot insert into address
					 * space until vma start or end is updated.
					 */
					__vma_link_file(insert, insert_mapping);
			}
		}
	}

	if (anon_vma) {
		anon_vma_lock_write(anon_vma);
		anon_rmap_tree_pre_update_vma(vp_vma, vp->anon_pgoff_unchanged);
		/* The adjacent VMA's start is moved, so its page offset changes. */
		if (adj_next)
			anon_rmap_tree_pre_update_vma(adj_next, false);
	}

	if (file && mapping) {
		flush_dcache_mmap_lock(mapping);
		mapping_rmap_tree_pre_update(vp_vma, mapping,
					     vp->file_pgoff_unchanged);
		if (adj_next)
			mapping_rmap_tree_pre_update(adj_next, mapping,
						     false);
	}

}

/*
 * vma_complete- Helper function for handling the unlocking after altering VMAs,
 * or for inserting a VMA.
 *
 * @vp: The vma_prepare struct
 * @vmi: The vma iterator
 * @mm: The mm_struct
 */
static void vma_complete(struct vma_prepare *vp, struct vma_iterator *vmi,
			 struct mm_struct *mm)
{
	struct vm_area_struct *__safec_nullable adj_next;
	struct vm_area_struct *__safec_nullable insert;
	struct address_space *__safec_nullable mapping;
	struct anon_vma *__safec_nullable anon_vma;
	struct file *__safec_nullable file;
	struct vm_area_struct *__safec_nullable remove;
	struct vm_area_struct *__safec_nullable remove2;
	struct vm_area_struct *vp_vma;

	__unsafe {
		adj_next = vp->adj_next;
		insert = vp->insert;
		mapping = vp->mapping;
		anon_vma = vp->anon_vma;
		file = vp->file;
		remove = vp->remove;
		remove2 = vp->remove2;
		vp_vma = vp->vma;
	}

	if (file && mapping) {
		if (adj_next)
			mapping_rmap_tree_post_update(adj_next, mapping,
						      false);
		mapping_rmap_tree_post_update(vp_vma, mapping,
					      vp->file_pgoff_unchanged);
		flush_dcache_mmap_unlock(mapping);
	}

	if (remove && file && mapping) {
		__remove_shared_vm_struct(remove, mapping);
		if (remove2)
			__remove_shared_vm_struct(remove2, mapping);
	} else if (insert) {
		/*
		 * split_vma has split insert from vma, and needs
		 * us to insert it before dropping the locks
		 * (it may either follow vma or precede it).
		 */
		vma_iter_store_new(vmi, insert);
		mm->map_count++;
	}

	if (anon_vma) {
		anon_rmap_tree_post_update_vma(vp_vma, vp->anon_pgoff_unchanged);
		if (adj_next)
			anon_rmap_tree_post_update_vma(adj_next, false);
		anon_vma_unlock_write(anon_vma);
	}

	if (file && mapping) {
		__safec_i_mmap_unlock_write(mapping);

		if (!vp->skip_vma_uprobe) {
			uprobe_mmap(vp_vma);

			if (adj_next)
				uprobe_mmap(adj_next);
		}
	}

	for (;;) {
		__unsafe {
			remove = vp->remove;
			remove2 = vp->remove2;
		}
		if (!remove)
			break;
		vma_mark_detached(remove);
		if (file) {
			uprobe_munmap(remove, remove->vm_start,
				      remove->vm_end);
			fput(file);
		}
		if (vma_has_anon_rmap(remove))
			unlink_anon_vmas(remove);
		mm->map_count--;
		mpol_put(vma_policy(remove));
		if (!remove2)
			WARN_ON_ONCE(vp_vma->vm_end < remove->vm_end);
		vm_area_free(remove);

		/*
		 * In mprotect's case 6 (see comments on vma_merge),
		 * we are removing both mid and next vmas
		 */
		vp->remove = vp->remove2;
		vp->remove2 = NULL;
	}
	if (insert && file)
		uprobe_mmap(insert);
}

/*
 * init_vma_prep() - Initializer wrapper for vma_prepare struct
 * @vp: The vma_prepare struct
 * @vma: The vma that will be altered once locked
 */
static void init_vma_prep(struct vma_prepare *vp, struct vm_area_struct *vma)
{
	init_multi_vma_prep(vp, vma, NULL);
}

/*
 * Can the proposed VMA be merged with the left (previous) VMA taking into
 * account the start position of the proposed range.
 */
static bool can_vma_merge_left(struct vma_merge_struct *vmg)

{
	__unsafe {
		return vmg->prev && vmg->prev->vm_end == vmg->start &&
			can_vma_merge_after(vmg);
	}
}

/*
 * Can the proposed VMA be merged with the right (next) VMA taking into
 * account the end position of the proposed range.
 *
 * In addition, if we can merge with the left VMA, ensure that left and right
 * anon rmaps are also compatible.
 */
static bool can_vma_merge_right(struct vma_merge_struct *vmg,
				bool can_merge_left)
{
	struct vm_area_struct *__safec_nullable next;
	struct vm_area_struct *__safec_nullable prev;

	__unsafe { next = vmg->next; }
	if (!next || vmg->end != next->vm_start || !can_vma_merge_before(vmg))
		return false;

	if (!can_merge_left)
		return true;

	/*
	 * If we can merge with prev (left) and next (right), indicating that
	 * each VMA's anon rmap is compatible with the proposed anon rmap, this
	 * does not mean prev and next are compatible with EACH OTHER.
	 *
	 * We therefore check this in addition to mergeability to either side.
	 */
	__unsafe { prev = vmg->prev; }
	if (!prev)
		return false;
	return !vma_has_anon_rmap(prev) || !vma_has_anon_rmap(next) ||
		prev->anon_vma == next->anon_vma;
}

/*
 * Close a vm structure and free it.
 */
void remove_vma(struct vm_area_struct *vma)
{
	might_sleep();
	vma_close(vma);
	__unsafe {
		if (vma->vm_file)
			fput(vma->vm_file);
	}
	mpol_put(vma_policy(vma));
	vm_area_free(vma);
}

/*
 * Get rid of page table information in the indicated region.
 *
 * Called with the mm semaphore held.
 */
void unmap_region(struct unmap_desc *unmap)
{
	struct mm_struct *mm;
	struct mmu_gather tlb;

	__unsafe {
		mm = unmap->first->vm_mm;
		mas_set(unmap->mas, unmap->tree_reset);
	}
	tlb_gather_mmu(&tlb, mm);
	update_hiwater_rss(mm);
	unmap_vmas(&tlb, unmap);
	free_pgtables(&tlb, unmap);
	tlb_finish_mmu(&tlb);
}

__unsafe static inline int
__safec_check_split(struct vm_area_struct *vma, unsigned long addr)
{
	if (!vma->vm_ops || !vma->vm_ops->may_split)
		return 0;
	return vma->vm_ops->may_split(vma, addr);
}

static int check_split(struct vm_area_struct *vma, unsigned long addr)
{
	return __safec_check_split(vma, addr);
}

/*
 * __split_vma() bypasses sysctl_max_map_count checking.  We use this where it
 * has already been checked or doesn't make sense to fail.
 * VMA Iterator will point to the original VMA.
 */
static __must_check int
__split_vma(struct vma_iterator *vmi, struct vm_area_struct *vma,
	    unsigned long addr, int new_below)
{
	struct vma_prepare vp;
	struct vm_area_struct *new;
	struct safec_vma_slot new_slot = {};
	int err;

	WARN_ON(vma->vm_start >= addr);
	WARN_ON(vma->vm_end <= addr);

	err = check_split(vma, addr);
	if (err)
		return err;

	vma_start_write(vma);
	new = vm_area_dup(vma);
	if (!new)
		return -ENOMEM;

	if (new_below) {
		new->vm_end = addr;
	} else {
		new->vm_start = addr;
		vma_add_pgoff(new, linear_page_delta(vma, addr));
	}

	err = -ENOMEM;
	vma_iter_config(vmi, new->vm_start, new->vm_end);
	if (vma_iter_prealloc(vmi, new))
		goto out_free_vma;

	new_slot.vma = new;
	err = __safec_vma_dup_policy_slot(vma, &new_slot);
	if (err)
		goto out_free_vmi;

	err = __safec_anon_vma_clone_slot(&new_slot, vma, VMA_OP_SPLIT);
	if (err)
		goto out_free_mpol;

	__safec_vma_get_file(new);

	__safec_vma_open(new);

	vma_start_write(new);

	init_vma_prep(&vp, vma);
	vp.insert = new_slot.vma;
	vp.file_pgoff_unchanged = !new_below;
	vp.anon_pgoff_unchanged = !new_below;
	vma_prepare(&vp);

	/*
	 * Get rid of huge pages and shared page tables straddling the split
	 * boundary.
	 */
	vma_adjust_trans_huge(vma, vma->vm_start, addr, NULL);
	if (vma_is_hugetlb(vma))
		hugetlb_split(vma, addr);

	if (new_below) {
		unsigned long pgoff_delta;

		vma->vm_start = addr;
		__unsafe { pgoff_delta = linear_page_delta(new_slot.vma, addr); }
		vma_add_pgoff(vma, pgoff_delta);
	} else {
		vma->vm_end = addr;
	}

	/* vma_complete stores the new vma */
	{
		struct mm_struct *mm;

		__unsafe { mm = vma->vm_mm; }
		vma_complete(&vp, vmi, mm);
		validate_mm(mm);
	}

	/* Success. */
	if (new_below)
		vma_next(vmi);
	else
		vma_prev(vmi);

	return 0;

out_free_mpol:
	mpol_put(vma_policy(new));
out_free_vmi:
	vma_iter_free(vmi);
out_free_vma:
	vm_area_free(new);
	return err;
}

/*
 * Split a vma into two pieces at address 'addr', a new vma is allocated
 * either for the first part or the tail.
 */
int split_vma(struct vma_iterator *vmi, struct vm_area_struct *vma,
	      unsigned long addr, int new_below)
{
	__unsafe {
		if (vma->vm_mm->map_count >= get_sysctl_max_map_count())
			return -ENOMEM;
	}

	return __split_vma(vmi, vma, addr, new_below);
}

static inline void
__safec_unlink_anon_slot(struct safec_vma_slot *slot)
{
	__unsafe {
		if (slot->vma)
			unlink_anon_vmas(slot->vma);
	}
}

/*
 * dup_anon_vma() - Helper function to duplicate the anon rmap on VMA merge in
 * the instance that the destination VMA has no anon rmap but the source does.
 *
 * @dst: The destination VMA
 * @src: The source VMA
 * @dup: Pointer to the destination VMA when successful.
 *
 * Returns: 0 on success.
 */
static int dup_anon_vma(struct vm_area_struct *dst,
			struct vm_area_struct *src,
			struct safec_vma_slot *dup)
{
	/*
	 * There are three cases to consider for correctly propagating
	 * anon rmaps on merge.
	 *
	 * The first is trivial - neither VMA has an anon rmap, we need not do
	 * anything.
	 *
	 * The second where both have an anon rmap is also a no-op, as they must
	 * then be the same, so there is simply nothing to copy.
	 *
	 * Here we cover the third - if the destination VMA has no anon rmap,
	 * that is it is unfaulted, we need to ensure that the newly merged
	 * range is referenced by the anon rmap of the source.
	 */
	if (vma_has_anon_rmap(src) && !vma_has_anon_rmap(dst)) {
		int ret;

		vma_assert_write_locked(dst);
		dst->anon_vma = src->anon_vma;
		ret = anon_vma_clone(dst, src, VMA_OP_MERGE_UNFAULTED);
		if (ret)
			return ret;

		dup->vma = dst;
	}

	return 0;
}

#ifdef CONFIG_DEBUG_VM_MAPLE_TREE
static void validate_mm_anon_rmap(struct vm_area_struct *vma)
{
	struct anon_vma *anon_vma;
	struct anon_vma_chain *avc;

	if (!IS_ENABLED(CONFIG_DEBUG_VM_RB))
		return;

	vma_assert_stabilised(vma);

	anon_vma = READ_ONCE(vma->anon_vma);
	if (!anon_vma)
		return;

	anon_vma_lock_read(anon_vma);
	list_for_each_entry(avc, &vma->anon_vma_chain, same_vma)
		anon_rmap_tree_verify(avc);
	anon_vma_unlock_read(anon_vma);
}

void validate_mm(struct mm_struct *mm)
{
	int bug = 0;
	int i = 0;
	struct vm_area_struct *vma;
	VMA_ITERATOR(vmi, mm, 0);

	mt_validate(&mm->mm_mt);
	for_each_vma(vmi, vma) {
		unsigned long vmi_start, vmi_end;
		bool warn = 0;

		vmi_start = vma_iter_addr(&vmi);
		vmi_end = vma_iter_end(&vmi);
		if (VM_WARN_ON_ONCE_MM(vma->vm_end != vmi_end, mm))
			warn = 1;

		if (VM_WARN_ON_ONCE_MM(vma->vm_start != vmi_start, mm))
			warn = 1;

		if (warn) {
			pr_emerg("issue in %s\n", current->comm);
			dump_stack();
			dump_vma(vma);
			pr_emerg("tree range: %px start %lx end %lx\n", vma,
				 vmi_start, vmi_end - 1);
			vma_iter_dump_tree(&vmi);
		}

		validate_mm_anon_rmap(vma);

		/* Check for a infinite loop */
		if (++i > mm->map_count + 10) {
			i = -1;
			break;
		}
	}
	if (i != mm->map_count) {
		pr_emerg("map_count %d vma iterator %d\n", mm->map_count, i);
		bug = 1;
	}
	VM_BUG_ON_MM(bug, mm);
}
#endif /* CONFIG_DEBUG_VM_MAPLE_TREE */

/*
 * Based on the vmg flag indicating whether we need to adjust the vm_start field
 * for the middle or next VMA, we calculate what the range of the newly adjusted
 * VMA ought to be, and set the VMA's range accordingly.
 */
static void vmg_adjust_set_range(struct vma_merge_struct *vmg)
{
	if (vmg->__adjust_middle_start) {
		/*
		 * vmg->start    vmg->end
		 * |             |
		 * v    merge    v
		 * <------------->
		 *         delta
		 *        <------>
		 * |------|----------------|
		 * | prev |    middle      |
		 * |------|----------------|
		 *        ^
		 *        |
		 *        middle->vm_start
		 */
		struct vm_area_struct *__safec_nullable middle;

		__unsafe { middle = vmg->middle; }
		if (middle) {
			const unsigned long delta = vmg->end - middle->vm_start;

			__vma_set_range(middle, vmg->end, middle->vm_end);
			vma_add_pgoff(middle, delta >> PAGE_SHIFT);
		}
	} else if (vmg->__adjust_next_start) {
		/*
		 *                Originally:
		 *
		 *            vmg->start   vmg->end
		 *            |            |
		 *            v    merge   v
		 *            <------------>
		 *            .            .
		 * merge_existing_range() updates to:
		 *            .            .
		 * vmg->start vmg->end     .
		 * |          |            .
		 * v  retain  v            .
		 * <---------->            .
		 *             delta       .
		 *            <----->      .
		 * |----------------|------|
		 * |    middle      | next |
		 * |----------------|------|
		 *                  ^
		 *                  |
		 *                  next->vm_start
		 */
		struct vm_area_struct *__safec_nullable next;

		__unsafe { next = vmg->next; }
		if (next) {
			const unsigned long delta = next->vm_start - vmg->end;

			__vma_set_range(next, vmg->end, next->vm_end);
			vma_sub_pgoff(next, delta >> PAGE_SHIFT);
		}
	}
}

static void propagate_sticky_flags(struct vma_merge_struct *vmg,
		const struct vm_area_struct *vma)
{
	const vma_flags_t sticky =
		vma_flags_and_mask(&vma->flags, VMA_STICKY_FLAGS);

	/* Write lock prevents concurrent atomic VMA flag updates. */
	vma_assert_write_locked(vma);
	vma_flags_set_mask(&vmg->vma_flags, sticky);
}

static void commit_sticky_flags(struct vma_merge_struct *vmg)
{
	const vma_flags_t sticky =
		vma_flags_and_mask(&vmg->vma_flags, VMA_STICKY_FLAGS);
	struct vm_area_struct *__safec_nullable target;

	__unsafe { target = vmg->target; }
	if (!target)
		return;
	vma_assert_write_locked(target);
	vma_set_flags_mask(target, sticky);
}

/*
 * Actually perform the VMA merge operation.
 *
 * IMPORTANT: We guarantee that, should vmg->give_up_on_oom is set, to not
 * modify any VMAs or cause inconsistent state should an OOM condition arise.
 *
 * Returns 0 on success, or an error value on failure.
 */
static int commit_merge(struct vma_merge_struct *vmg)
{
	struct vm_area_struct *__safec_nullable vma;
	struct vm_area_struct *__safec_nullable store_vma;
	struct vma_prepare vp;

	if (vmg->__adjust_next_start) {
		struct vm_area_struct *__safec_nullable next;

		__unsafe {
			next = vmg->next;
			vma = vmg->middle;
		}
		if (!vma || !next)
			return -EINVAL;
		__unsafe { vma_iter_config(vmg->vmi, vmg->end, next->vm_end); }
	} else {
		__unsafe { vma = vmg->target; }
		if (!vma)
			return -EINVAL;
		 /* Note: vma iterator must be pointing to 'start'. */
		__unsafe { vma_iter_config(vmg->vmi, vmg->start, vmg->end); }
	}

	init_multi_vma_prep(&vp, vma, vmg);

	/*
	 * If vmg->give_up_on_oom is set, we're safe, because we don't actually
	 * manipulate any VMAs until we succeed at preallocation.
	 *
	 * Past this point, we will not return an error.
	 */
	{
		int prealloc_err;

		__unsafe { prealloc_err = vma_iter_prealloc(vmg->vmi, vma); }
		if (prealloc_err)
			return -ENOMEM;
	}

	vma_prepare(&vp);
	/* Must be made visible before vma_complete() for rmap walkers. */
	commit_sticky_flags(vmg);
	/*
	 * THP pages may need to do additional splits if we increase
	 * middle->vm_start.
	 */
	__unsafe {
		vma_adjust_trans_huge(vma, vmg->start, vmg->end,
				      vmg->__adjust_middle_start ? vmg->middle : NULL);
	}
	vma_set_range(vma, vmg->start, vmg->end, vmg_start_pgoff(vmg),
		      vmg_start_anon_pgoff(vmg));
	vmg_adjust_set_range(vmg);
	__unsafe { store_vma = vmg->target; }
	if (store_vma)
		__unsafe { vma_iter_store_overwrite(vmg->vmi, store_vma); }

	__unsafe { vma_complete(&vp, vmg->vmi, vma->vm_mm); }

	return 0;
}

__unsafe static inline bool
__safec_can_merge_remove_vma(struct vm_area_struct *vma)
{
	return !vma->vm_ops || !vma->vm_ops->close;
}

/* We can only remove VMAs when merging if they do not have a close hook. */
static bool can_merge_remove_vma(struct vm_area_struct *vma)
{
	return __safec_can_merge_remove_vma(vma);
}

/*
 * vma_merge_existing_range - Attempt to merge VMAs based on a VMA having its
 * attributes modified.
 *
 * @vmg: Describes the modifications being made to a VMA and associated
 *       metadata.
 *
 * When the attributes of a range within a VMA change, then it might be possible
 * for immediately adjacent VMAs to be merged into that VMA due to having
 * identical properties.
 *
 * This function checks for the existence of any such mergeable VMAs and updates
 * the maple tree describing the @vmg->middle->vm_mm address space to account
 * for this, as well as any VMAs shrunk/expanded/deleted as a result of this
 * merge.
 *
 * As part of this operation, if a merge occurs, the @vmg object will have its
 * vma, start, end, pgoff and vma_flags fields modified to execute the merge.
 * Subsequent calls to this function should reset these fields.
 *
 * Returns: The merged VMA if merge succeeds, or NULL otherwise.
 *
 * ASSUMPTIONS:
 * - The caller must assign the VMA to be modified to @vmg->middle.
 * - The caller must have set @vmg->prev to the previous VMA, if there is one.
 * - The caller must not set @vmg->next, as we determine this.
 * - The caller must hold a WRITE lock on the mm_struct->mmap_lock.
 * - vmi must be positioned within [@vmg->middle->vm_start, @vmg->middle->vm_end).
 */
static __must_check struct vm_area_struct *__safec_nullable vma_merge_existing_range(
		struct vma_merge_struct *vmg)
{
	struct vm_area_struct *__safec_nullable middle;
	struct vm_area_struct *__safec_nullable prev;
	struct vm_area_struct *__safec_nullable next = NULL;
	struct vm_area_struct *__safec_nullable target = NULL;
	struct safec_vma_slot anon_dup = {};
	unsigned long start = vmg->start;
	unsigned long end = vmg->end;
	bool left_side;
	bool right_side;
	int err = 0;
	bool merge_left, merge_right, merge_both;

	__unsafe {
		middle = vmg->middle;
		prev = vmg->prev;
	}
	left_side = middle && start == middle->vm_start;
	right_side = middle && end == middle->vm_end;

	__unsafe { mmap_assert_write_locked(vmg->mm); }
	VM_WARN_ON_VMG(!middle, vmg); /* We are modifying a VMA, so caller must specify. */
	if (!middle)
		return NULL;
	VM_WARN_ON_VMG(vmg->next, vmg); /* We set this. */
	VM_WARN_ON_VMG(prev && start <= prev->vm_start, vmg);
	VM_WARN_ON_VMG(start >= end, vmg);

	/*
	 * If middle == prev, then we are offset into a VMA. Otherwise, if we are
	 * not, we must span a portion of the VMA.
	 */
	VM_WARN_ON_VMG(middle &&
		       ((middle != prev && vmg->start != middle->vm_start) ||
			vmg->end > middle->vm_end), vmg);
	/* The vmi must be positioned within vmg->middle. */
	VM_WARN_ON_VMG(middle &&
		       !(vma_iter_addr(vmg->vmi) >= middle->vm_start &&
			 vma_iter_addr(vmg->vmi) < middle->vm_end), vmg);
	/* An existing merge can never be used by the mremap() logic. */
	VM_WARN_ON_VMG(vmg->copied_from, vmg);

	vmg->state = VMA_MERGE_NOMERGE;

	if (!vma_flags_can_merge(&vmg->vma_flags))
		return NULL;
	/*
	 * If the range being modified is neither at the furthermost left or
	 * right side of the VMA, then we have no chance of merging and should
	 * abort.
	 */
	if (!left_side && !right_side)
		return NULL;

	if (left_side)
		merge_left = can_vma_merge_left(vmg);
	else
		merge_left = false;

	if (right_side) {
		__unsafe {
			next = vmg->next = vma_iter_next_range(vmg->vmi);
			vma_iter_prev_range(vmg->vmi);
		}

		merge_right = can_vma_merge_right(vmg, merge_left);
	} else {
		merge_right = false;
		next = NULL;
	}

	if (merge_left)		/* If merging prev, position iterator there. */
		__unsafe { vma_prev(vmg->vmi); }
	else if (!merge_right)	/* If we have nothing to merge, abort. */
		return NULL;

	merge_both = merge_left && merge_right;
	/* If we span the entire VMA, a merge implies it will be deleted. */
	vmg->__remove_middle = left_side && right_side;

	/*
	 * If we need to remove middle in its entirety but are unable to do so,
	 * we have no sensible recourse but to abort the merge.
	 */
	if (vmg->__remove_middle && !can_merge_remove_vma(middle))
		return NULL;

	/* If middle isn't removed then it's resized, i.e. splits. */
	if (!vmg->__remove_middle && check_split(middle, left_side ? end : start))
		return NULL;

	/*
	 * If we merge both VMAs, then next is also deleted. This implies
	 * merge_will_delete_vma also.
	 */
	vmg->__remove_next = merge_both;

	/*
	 * If we cannot delete next, then we can reduce the operation to merging
	 * prev and middle (thereby deleting middle).
	 */
	if (vmg->__remove_next && (!next || !can_merge_remove_vma(next))) {
		vmg->__remove_next = false;
		merge_right = false;
		merge_both = false;
	}

	/* No matter what happens, we will be adjusting middle. */
	vma_start_write(middle);
	propagate_sticky_flags(vmg, middle);

	if (merge_right && next) {
		vma_start_write(next);
		target = vmg->target = next;
		propagate_sticky_flags(vmg, next);
	}

	if (merge_left && prev) {
		vma_start_write(prev);
		target = vmg->target = prev;
		propagate_sticky_flags(vmg, prev);
	}

	if (merge_both && prev && next) {
		/*
		 * |<-------------------->|
		 * |-------********-------|
		 *   prev   middle   next
		 *  extend  delete  delete
		 */
		vmg->start = prev->vm_start;
		vmg->end = next->vm_end;
		vmg->pgoff = vma_start_pgoff(prev);
		vmg->anon_pgoff = vma_start_anon_pgoff(prev);

		/*
		 * We already ensured anon rmap compatibility above, so now it's
		 * simply a case of, if prev has no anon rmap, which of next or
		 * middle contains the anon rmap we must duplicate.
		 */
		err = dup_anon_vma(prev, vma_has_anon_rmap(next) ? next : middle,
				   &anon_dup);
	} else if (merge_left && prev) {
		/*
		 * |<------------>|      OR
		 * |<----------------->|
		 * |-------*************
		 *   prev     middle
		 *  extend shrink/delete
		 */
		vmg->start = prev->vm_start;
		vmg->pgoff = vma_start_pgoff(prev);
		vmg->anon_pgoff = vma_start_anon_pgoff(prev);

		if (!vmg->__remove_middle)
			vmg->__adjust_middle_start = true;

		err = dup_anon_vma(prev, middle, &anon_dup);
	} else if (next) { /* merge_right */
		/*
		 *     |<------------->| OR
		 * |<----------------->|
		 * *************-------|
		 *    middle     next
		 * shrink/delete extend
		 */
		const pgoff_t pglen = vmg_pages(vmg);

		VM_WARN_ON_VMG(!merge_right, vmg);
		/* If we are offset into a VMA, then prev must be middle. */
		VM_WARN_ON_VMG(vmg->start > middle->vm_start && prev && middle != prev, vmg);

		if (vmg->__remove_middle) {
			vmg->end = next->vm_end;
			vmg->pgoff = vma_start_pgoff(next) - pglen;
			vmg->anon_pgoff = vma_start_anon_pgoff(next) - pglen;
		} else {
			/* We shrink middle and expand next. */
			vmg->__adjust_next_start = true;
			vmg->start = middle->vm_start;
			vmg->end = start;
			vmg->pgoff = vma_start_pgoff(middle);
			vmg->anon_pgoff = vma_start_anon_pgoff(middle);
		}

		err = dup_anon_vma(next, middle, &anon_dup);
	}

	if (err || !target || commit_merge(vmg))
		goto abort;

	khugepaged_enter_vma(target, vmg->vm_flags);
	vmg->state = VMA_MERGE_SUCCESS;
	return target;

abort:
	__unsafe {
		vma_iter_set(vmg->vmi, start);
		vma_iter_load(vmg->vmi);
	}

	__safec_unlink_anon_slot(&anon_dup);

	/*
	 * This means we have failed to clone the anon rmap correctly, but no
	 * actual changes to VMAs have occurred, so no harm no foul - if the
	 * user doesn't want this reported and instead just wants to give up on
	 * the merge, allow it.
	 */
	if (!vmg->give_up_on_oom)
		vmg->state = VMA_MERGE_ERROR_NOMEM;
	return NULL;
}

/*
 * vma_merge_new_range - Attempt to merge a new VMA into address space
 *
 * @vmg: Describes the VMA we are adding, in the range @vmg->start to @vmg->end
 *       (exclusive), which we try to merge with any adjacent VMAs if possible.
 *
 * We are about to add a VMA to the address space starting at @vmg->start and
 * ending at @vmg->end. There are three different possible scenarios:
 *
 * 1. There is a VMA with identical properties immediately adjacent to the
 *    proposed new VMA [@vmg->start, @vmg->end) either before or after it -
 *    EXPAND that VMA:
 *
 * Proposed:       |-----|  or  |-----|
 * Existing:  |----|                  |----|
 *
 * 2. There are VMAs with identical properties immediately adjacent to the
 *    proposed new VMA [@vmg->start, @vmg->end) both before AND after it -
 *    EXPAND the former and REMOVE the latter:
 *
 * Proposed:       |-----|
 * Existing:  |----|     |----|
 *
 * 3. There are no VMAs immediately adjacent to the proposed new VMA or those
 *    VMAs do not have identical attributes - NO MERGE POSSIBLE.
 *
 * In instances where we can merge, this function returns the expanded VMA which
 * will have its range adjusted accordingly and the underlying maple tree also
 * adjusted.
 *
 * Returns: In instances where no merge was possible, NULL. Otherwise, a pointer
 *          to the VMA we expanded.
 *
 * This function adjusts @vmg to provide @vmg->next if not already specified,
 * and adjusts [@vmg->start, @vmg->end) to span the expanded range.
 *
 * ASSUMPTIONS:
 * - The caller must hold a WRITE lock on the mm_struct->mmap_lock.
 * - The caller must have determined that [@vmg->start, @vmg->end) is empty,
     other than VMAs that will be unmapped should the operation succeed.
 * - The caller must have specified the previous vma in @vmg->prev.
 * - The caller must have specified the next vma in @vmg->next.
 * - The caller must have positioned the vmi at or before the gap.
 */
struct vm_area_struct *__safec_nullable vma_merge_new_range(struct vma_merge_struct *vmg)
{
	struct vm_area_struct *__safec_nullable prev;
	struct vm_area_struct *__safec_nullable next;
	struct vm_area_struct *__safec_nullable target = NULL;
	unsigned long end = vmg->end;
	bool can_merge_left, can_merge_right;
	bool move_iter_back = false;

	__unsafe {
		prev = vmg->prev;
		next = vmg->next;
	}

	__unsafe { mmap_assert_write_locked(vmg->mm); }
	VM_WARN_ON_VMG(vmg->middle, vmg);
	VM_WARN_ON_VMG(vmg->target, vmg);
	/* vmi must point at or before the gap. */
	VM_WARN_ON_VMG(vma_iter_addr(vmg->vmi) > end, vmg);

	vmg->state = VMA_MERGE_NOMERGE;

	if (!vma_flags_can_merge(&vmg->vma_flags))
		return NULL;

	/* VMAs with no prev/next are unmergeable. */
	if (!prev && !next)
		return NULL;

	can_merge_left = can_vma_merge_left(vmg);
	can_merge_right = !vmg->just_expand && can_vma_merge_right(vmg, can_merge_left);

	/* If we can merge with the next VMA, adjust vmg accordingly. */
	if (can_merge_right && next) {
		vmg->end = next->vm_end;
		target = vmg->target = next;
	}

	/* If we can merge with the previous VMA, adjust vmg accordingly. */
	if (can_merge_left && prev) {
		vmg->start = prev->vm_start;
		target = vmg->target = prev;
		vmg->pgoff = vma_start_pgoff(prev);
		vmg->anon_pgoff = vma_start_anon_pgoff(prev);

		/*
		 * If this merge would result in removal of the next VMA but we
		 * are not permitted to do so, reduce the operation to merging
		 * prev and vma.
		 */
		if (can_merge_right && next && !can_merge_remove_vma(next))
			vmg->end = end;

		/* In expand-only case we are already positioned at prev. */
		if (!vmg->just_expand)
			move_iter_back = true;
	}

	if (!target || (!can_merge_left && !can_merge_right))
		return NULL;

	if (move_iter_back)
		__unsafe { vma_prev(vmg->vmi); }

	/*
	 * Now try to expand adjacent VMA(s). This takes care of removing the
	 * following VMA if we have VMAs on both sides.
	 */
	if (vma_expand(vmg)) {
		/* Error occurred, restore iterator. */
		if (move_iter_back)
			__unsafe { vma_iter_next_range(vmg->vmi); }
		return NULL;
	}

	khugepaged_enter_vma(target, vmg->vm_flags);
	vmg->state = VMA_MERGE_SUCCESS;
	return target;
}

/*
 * vma_merge_copied_range - Attempt to merge a VMA that is being copied by
 * mremap()
 *
 * @vmg: Describes the VMA we are adding, in the copied-to range @vmg->start to
 *       @vmg->end (exclusive), which we try to merge with any adjacent VMAs if
 *       possible.
 *
 * vmg->prev, next, start, end, pgoff should all be relative to the COPIED TO
 * range, i.e. the target range for the VMA.
 *
 * Returns: In instances where no merge was possible, NULL. Otherwise, a pointer
 *          to the VMA we expanded.
 *
 * ASSUMPTIONS: Same as vma_merge_new_range(), except vmg->middle must contain
 *              the copied-from VMA.
 */
static struct vm_area_struct *__safec_nullable vma_merge_copied_range(struct vma_merge_struct *vmg)
{
	struct vm_area_struct *__safec_nullable copied_from;

	__unsafe { copied_from = vmg->middle; }

	/* We must have a copied-from VMA. */
	VM_WARN_ON_VMG(!copied_from, vmg);

	vmg->copied_from = copied_from;
	vmg->middle = NULL;

	/* If not registered for remap, uffd context will be cleared. */
	if (copied_from && vma_has_uffd_without_event_remap(copied_from))
		return NULL;

	return vma_merge_new_range(vmg);
}

/*
 * vma_expand - Expand an existing VMA
 *
 * @vmg: Describes a VMA expansion operation.
 *
 * Expand @vma to vmg->start and vmg->end.  Can expand off the start and end.
 * Will expand over vmg->next if it's different from vmg->target and vmg->end ==
 * vmg->next->vm_end.  Checking if the vmg->target can expand and merge with
 * vmg->next needs to be handled by the caller.
 *
 * Returns: 0 on success.
 *
 * ASSUMPTIONS:
 * - The caller must hold a WRITE lock on the mm_struct->mmap_lock.
 * - The caller must have set @vmg->target and @vmg->next.
 */
int vma_expand(struct vma_merge_struct *vmg)
{
	struct safec_vma_slot anon_dup = {};
	struct vm_area_struct *__safec_nullable target;
	struct vm_area_struct *__safec_nullable next;
	bool remove_next = false;
	int ret = 0;

	__unsafe {
		target = vmg->target;
		next = vmg->next;
	}

	__unsafe { mmap_assert_write_locked(vmg->mm); }
	/* We must have a target. */
	VM_WARN_ON_VMG(!target, vmg);
	if (!target)
		return -EINVAL;
	vma_start_write(target);

	if (next && target != next && vmg->end == next->vm_end)
		remove_next = true;

	/* This should have already been checked by this point. */
	VM_WARN_ON_VMG(remove_next && (!next || !can_merge_remove_vma(next)), vmg);
	/* Not merging but overwriting any part of next is not handled. */
	VM_WARN_ON_VMG(next && !remove_next &&
		       next != target && vmg->end > next->vm_start, vmg);
	/* Only handles expanding. */
	VM_WARN_ON_VMG(target->vm_start < vmg->start ||
		       target->vm_end > vmg->end, vmg);

	propagate_sticky_flags(vmg, target);

	/*
	 * If we are removing the next VMA or copying from a VMA
	 * (e.g. mremap()'ing), we must propagate anon rmap state.
	 *
	 * Note that, by convention, callers ignore OOM for this case, so
	 * we don't need to account for vmg->give_up_on_mm here.
	 */
	if (remove_next && next)
		ret = dup_anon_vma(target, next, &anon_dup);
	if (!ret && vmg->copied_from)
		__unsafe { ret = dup_anon_vma(target, vmg->copied_from, &anon_dup); }
	if (ret)
		goto nomem;

	if (remove_next && next) {
		vma_start_write(next);
		vmg->__remove_next = true;

		propagate_sticky_flags(vmg, next);
	}
	if (commit_merge(vmg))
		goto nomem;

	return 0;

nomem:
	__safec_unlink_anon_slot(&anon_dup);
	/*
	 * If the user requests that we just give upon OOM, we are safe to do so
	 * here, as commit merge provides this contract to us. Nothing has been
	 * changed - no harm no foul, just don't report it.
	 */
	if (!vmg->give_up_on_oom)
		vmg->state = VMA_MERGE_ERROR_NOMEM;
	return -ENOMEM;
}

/**
 * vma_shrink() - Shrink the end of a VMA
 * @vmi: The vma iterator
 * @vma: The VMA to modify
 * @end: The new end
 *
 * Note that the caller may only shrink the end of the VMA.
 *
 * Returns: 0 on success, -ENOMEM otherwise
 */
int vma_shrink(struct vma_iterator *vmi, struct vm_area_struct *vma,
	       unsigned long end)
{
	struct vma_prepare vp;

	VM_WARN_ON_ONCE(end > vma->vm_end);

	vma_iter_config(vmi, end, vma->vm_end);
	if (vma_iter_prealloc(vmi, NULL))
		return -ENOMEM;

	vma_start_write(vma);

	init_vma_prep(&vp, vma);
	vp.file_pgoff_unchanged = true;
	vp.anon_pgoff_unchanged = true;
	vma_prepare(&vp);
	vma_adjust_trans_huge(vma, vma->vm_start, end, NULL);

	vma_iter_clear(vmi);
	__vma_set_range(vma, vma->vm_start, end);
	__unsafe {
		vma_complete(&vp, vmi, vma->vm_mm);
		validate_mm(vma->vm_mm);
	}
	return 0;
}

static inline void vms_clear_ptes(struct vma_munmap_struct *vms,
		    struct ma_state *mas_detach, bool mm_wr_locked)
{
	struct unmap_desc unmap = {
		.mas = mas_detach,
		.first = vms->vma,
		/* start and end may be different if there is no prev or next vma. */
		.pg_start = vms->unmap_start,
		.pg_end = vms->unmap_end,
		.vma_start = vms->start,
		.vma_end = vms->end,
		/*
		 * The tree limits and reset differ from the normal case since it's a
		 * side-tree
		 */
		.tree_reset = 1,
		.tree_end = vms->vma_count,
		/*
		 * We can free page tables without write-locking mmap_lock because VMAs
		 * were isolated before we downgraded mmap_lock.
		 */
		.mm_wr_locked = mm_wr_locked,
	};

	if (!vms->clear_ptes) /* Nothing to do */
		return;

	mas_set(mas_detach, 1);
	unmap_region(&unmap);
	vms->clear_ptes = false;
}

#ifdef __SAFE_C__
__unsafe static inline struct vm_area_struct *__safec_nullable __vma_mas_find_next(struct ma_state *mas)
{
	return __unsafe_forge_single(struct vm_area_struct *, mas_find(mas, ULONG_MAX));
}
#endif

static void vms_clean_up_area(struct vma_munmap_struct *vms,
		struct ma_state *mas_detach)
{
	struct vm_area_struct *vma;

	if (!vms->nr_pages)
		return;

	vms_clear_ptes(vms, mas_detach, true);
	mas_set(mas_detach, 0);
#ifdef __SAFE_C__
	while ((vma = __vma_mas_find_next(mas_detach)) != NULL)
		vma_close(vma);
#else
	mas_for_each(mas_detach, vma, ULONG_MAX)
		vma_close(vma);
#endif
}

/*
 * vms_complete_munmap_vmas() - Finish the munmap() operation
 * @vms: The vma munmap struct
 * @mas_detach: The maple state of the detached vmas
 *
 * This updates the mm_struct, unmaps the region, frees the resources
 * used for the munmap() and may downgrade the lock - if requested.  Everything
 * needed to be done once the vma maple tree is updated.
 */
static void vms_complete_munmap_vmas_mm(struct mm_struct *mm,
		struct vma_munmap_struct *vms, struct ma_state *mas_detach)
{
	struct vm_area_struct *vma;

	mm->map_count -= vms->vma_count;
	mm->locked_vm -= vms->locked_vm;
	if (vms->unlock)
		mmap_write_downgrade(mm);

	if (!vms->nr_pages)
		return;

	vms_clear_ptes(vms, mas_detach, !vms->unlock);
	/* Update high watermark before we lower total_vm */
	update_hiwater_vm(mm);
	/* Stat accounting */
	WRITE_ONCE(mm->total_vm, READ_ONCE(mm->total_vm) - vms->nr_pages);
	/* Paranoid bookkeeping */
	VM_WARN_ON(vms->exec_vm > mm->exec_vm);
	VM_WARN_ON(vms->stack_vm > mm->stack_vm);
	VM_WARN_ON(vms->data_vm > mm->data_vm);
	mm->exec_vm -= vms->exec_vm;
	mm->stack_vm -= vms->stack_vm;
	mm->data_vm -= vms->data_vm;

	/* Remove and clean up vmas */
	mas_set(mas_detach, 0);
#ifdef __SAFE_C__
	while ((vma = __vma_mas_find_next(mas_detach)) != NULL)
		remove_vma(vma);
#else
	mas_for_each(mas_detach, vma, ULONG_MAX)
		remove_vma(vma);
#endif

	vm_unacct_memory(vms->nr_accounted);
	validate_mm(mm);
	if (vms->unlock)
		mmap_read_unlock(mm);

	__unsafe { __mt_destroy(mas_detach->tree); }
}

/*
 * reattach_vmas() - Undo any munmap work and free resources
 * @mas_detach: The maple state with the detached maple tree
 *
 * Reattach any detached vmas and free up the maple tree used to track the vmas.
 */
static void reattach_vmas(struct ma_state *mas_detach)
{
	struct vm_area_struct *vma;

	mas_set(mas_detach, 0);
#ifdef __SAFE_C__
	while ((vma = __vma_mas_find_next(mas_detach)) != NULL)
		vma_mark_attached(vma);
#else
	mas_for_each(mas_detach, vma, ULONG_MAX)
		vma_mark_attached(vma);
#endif

	__unsafe { __mt_destroy(mas_detach->tree); }
}

__unsafe static inline void
__safec_vms_complete_munmap_vmas(struct vma_munmap_struct *vms,
				 struct ma_state *mas_detach)
{
	vms_complete_munmap_vmas_mm(__safec_current_mm(), vms, mas_detach);
}

static void vms_complete_munmap_vmas(struct vma_munmap_struct *vms,
		struct ma_state *mas_detach)
{
	__safec_vms_complete_munmap_vmas(vms, mas_detach);
}

/*
 * vms_gather_munmap_vmas() - Put all VMAs within a range into a maple tree
 * for removal at a later date.  Handles splitting first and last if necessary
 * and marking the vmas as isolated.
 *
 * @vms: The vma munmap struct
 * @mas_detach: The maple state tracking the detached tree
 *
 * Return: 0 on success, error otherwise
 */
static int vms_gather_munmap_vmas(struct vma_munmap_struct *vms,
		struct ma_state *mas_detach)
{
	struct vm_area_struct *__safec_nullable first_vma;
	struct vm_area_struct *next = NULL;
	struct vma_iterator *vmi;
	int error;

	__unsafe {
		first_vma = vms->vma;
		vmi = vms->vmi;
	}

	/*
	 * If we need to split any vma, do it now to save pain later.
	 * Does it split the first one?
	 */
	if (first_vma && vms->start > first_vma->vm_start) {

		/*
		 * Make sure that map_count on return from munmap() will
		 * not exceed its limit; but let map_count go just above
		 * its limit temporarily, to help free resources as expected.
		 */
		__unsafe {
			if (vms->end < first_vma->vm_end &&
			    first_vma->vm_mm->map_count >= get_sysctl_max_map_count()) {
				error = -ENOMEM;
				goto map_count_exceeded;
			}
		}

		/* Don't bother splitting the VMA if we can't unmap it anyway */
		if (vma_is_sealed(first_vma)) {
			error = -EPERM;
			goto start_split_failed;
		}

		__unsafe { error = __split_vma(vms->vmi, first_vma, vms->start, 1); }
		if (error)
			goto start_split_failed;
	}
	__unsafe { vms->prev = vma_prev(vms->vmi); }
	if (vms->prev)
		__unsafe { vms->unmap_start = vms->prev->vm_end; }

	/*
	 * Detach a range of VMAs from the mm. Using next as a temp variable as
	 * it is always overwritten.
	 */
	for_each_vma_range(*vmi, next, vms->end) {
		long nrpages;

		if (vma_is_sealed(next)) {
			error = -EPERM;
			goto modify_vma_failed;
		}
		/* Does it split the end? */
		if (next->vm_end > vms->end) {
			__unsafe { error = __split_vma(vms->vmi, next, vms->end, 0); }
			if (error)
				goto end_split_failed;
		}
		vma_start_write(next);
		mas_set(mas_detach, vms->vma_count++);
		error = __safec_mas_store_vma(mas_detach, next, GFP_KERNEL);
		if (error)
			goto munmap_gather_failed;

		vma_mark_detached(next);
		nrpages = vma_pages(next);

		vms->nr_pages += nrpages;
		if (vma_test(next, VMA_LOCKED_BIT))
			vms->locked_vm += nrpages;

		if (vma_test(next, VMA_ACCOUNT_BIT))
			vms->nr_accounted += nrpages;

		if (is_exec_mapping(next->vm_flags))
			vms->exec_vm += nrpages;
		else if (is_stack_mapping(next->vm_flags))
			vms->stack_vm += nrpages;
		else if (is_data_mapping_vma_flags(&next->flags))
			vms->data_vm += nrpages;

		if (vms->uf) {
			/*
			 * If userfaultfd_unmap_prep returns an error the vmas
			 * will remain split, but userland will get a
			 * highly unexpected error anyway. This is no
			 * different than the case where the first of the two
			 * __split_vma fails, but we don't undo the first
			 * split, despite we could. This is unlikely enough
			 * failure that it's not worth optimizing it for.
			 */
			__unsafe {
				error = userfaultfd_unmap_prep(next, vms->start,
							       vms->end, vms->uf);
			}
			if (error)
				goto userfaultfd_error;
		}
#ifdef CONFIG_DEBUG_VM_MAPLE_TREE
		BUG_ON(next->vm_start < vms->start);
		BUG_ON(next->vm_start > vms->end);
#endif
	}

	vms->next = vma_next(vmi);
	if (vms->next)
		__unsafe { vms->unmap_end = vms->next->vm_start; }

#if defined(CONFIG_DEBUG_VM_MAPLE_TREE)
	/* Make sure no VMAs are about to be lost. */
	{
		MA_STATE(test, mas_detach->tree, 0, 0);
		struct vm_area_struct *vma_mas, *vma_test;
		int test_count = 0;

		vma_iter_set(vmi, vms->start);
		rcu_read_lock();
		vma_test = mas_find(&test, vms->vma_count - 1);
		for_each_vma_range(*vmi, vma_mas, vms->end) {
			BUG_ON(vma_mas != vma_test);
			test_count++;
			vma_test = mas_next(&test, vms->vma_count - 1);
		}
		rcu_read_unlock();
		BUG_ON(vms->vma_count != test_count);
	}
#endif

	while (vma_iter_addr(vmi) > vms->start)
		vma_iter_prev_range(vmi);

	vms->clear_ptes = true;
	return 0;

userfaultfd_error:
munmap_gather_failed:
end_split_failed:
modify_vma_failed:
	reattach_vmas(mas_detach);
start_split_failed:
map_count_exceeded:
	return error;
}

/*
 * init_vma_munmap() - Initializer wrapper for vma_munmap_struct
 * @vms: The vma munmap struct
 * @vmi: The vma iterator
 * @vma: The first vm_area_struct to munmap
 * @start: The aligned start address to munmap
 * @end: The aligned end address to munmap
 * @uf: The userfaultfd list_head
 * @unlock: Unlock after the operation.  Only unlocked on success
 */
static void init_vma_munmap(struct vma_munmap_struct *vms,
		struct vma_iterator *vmi, struct vm_area_struct *__safec_nullable vma,
		unsigned long start, unsigned long end, struct list_head *__safec_nullable uf,
		bool unlock)
{
	vms->vmi = vmi;
	vms->vma = vma;
	if (vma) {
		vms->start = start;
		vms->end = end;
	} else {
		vms->start = vms->end = 0;
	}
	vms->unlock = unlock;
	vms->uf = uf;
	vms->vma_count = 0;
	vms->nr_pages = vms->locked_vm = vms->nr_accounted = 0;
	vms->exec_vm = vms->stack_vm = vms->data_vm = 0;
	vms->unmap_start = FIRST_USER_ADDRESS;
	vms->unmap_end = USER_PGTABLES_CEILING;
	vms->clear_ptes = false;
}

/*
 * do_vmi_align_munmap() - munmap the aligned region from @start to @end.
 * @vmi: The vma iterator
 * @vma: The starting vm_area_struct
 * @mm: The mm_struct
 * @start: The aligned start address to munmap.
 * @end: The aligned end address to munmap.
 * @uf: The userfaultfd list_head
 * @unlock: Set to true to drop the mmap_lock.  unlocking only happens on
 * success.
 *
 * Return: 0 on success and drops the lock if so directed, error and leaves the
 * lock held otherwise.
 */
int do_vmi_align_munmap(struct vma_iterator *vmi, struct vm_area_struct *vma,
		struct mm_struct *mm, unsigned long start, unsigned long end,
		struct list_head *uf, bool unlock)
{
	struct maple_tree mt_detach;
	MA_STATE(mas_detach, &mt_detach, 0, 0);
	__unsafe { mt_init_flags(&mt_detach, vmi->mas.tree->ma_flags & MT_FLAGS_LOCK_MASK); }
	mt_on_stack(mt_detach);
	struct vma_munmap_struct vms;
	struct list_head *uf_unmaps;
	LIST_HEAD(uf_new_unmaps);
	int error;

	/*
	 * @uf may already hold events of earlier successful unmaps, e.g. in
	 * mremap().
	 * Collect new events on a separate list so they can be dropped if this
	 * unmap fails, and splice them into @uf on success.
	 */
	uf_unmaps = NULL;
	if (uf)
		uf_unmaps = &uf_new_unmaps;
	init_vma_munmap(&vms, vmi, vma, start, end, uf_unmaps, unlock);
	error = vms_gather_munmap_vmas(&vms, &mas_detach);
	if (error)
		goto gather_failed;

	error = vma_iter_clear_gfp(vmi, start, end, GFP_KERNEL);
	if (error)
		goto clear_tree_failed;

	/* Point of no return */
	if (uf)
		list_splice_tail(&uf_new_unmaps, uf);
	vms_complete_munmap_vmas(&vms, &mas_detach);
	return 0;

clear_tree_failed:
	reattach_vmas(&mas_detach);
gather_failed:
	userfaultfd_unmap_abort(&uf_new_unmaps);
	validate_mm(mm);
	return error;
}

/*
 * do_vmi_munmap() - munmap a given range.
 * @vmi: The vma iterator
 * @mm: The mm_struct
 * @start: The start address to munmap
 * @len: The length of the range to munmap
 * @uf: The userfaultfd list_head
 * @unlock: set to true if the user wants to drop the mmap_lock on success
 *
 * This function takes a @mas that is either pointing to the previous VMA or set
 * to MA_START and sets it up to remove the mapping(s).  The @len will be
 * aligned.
 *
 * Return: 0 on success and drops the lock if so directed, error and leaves the
 * lock held otherwise.
 */
static inline int
__safec_do_vmi_align_munmap_slot(struct vma_iterator *vmi,
				 const struct safec_vma_slot *slot,
				 struct mm_struct *mm, unsigned long start,
				 unsigned long end, struct list_head *uf,
				 bool unlock)
{
	__unsafe {
		return do_vmi_align_munmap(vmi, slot->vma, mm, start, end, uf,
					   unlock);
	}
}

int do_vmi_munmap(struct vma_iterator *vmi, struct mm_struct *mm,
		  unsigned long start, size_t len, struct list_head *uf,
		  bool unlock)
{
	unsigned long end;
	struct safec_vma_slot vma_slot = {};
	struct vm_area_struct *vma;
	unsigned long task_size = __safec_task_size();

	if ((offset_in_page(start)) || start > task_size || len > task_size - start)
		return -EINVAL;

	end = start + PAGE_ALIGN(len);
	if (end == start)
		return -EINVAL;

	/* Find the first overlapping VMA */
	vma = vma_find(vmi, end);
	if (!vma) {
		if (unlock)
			mmap_write_unlock(mm);
		return 0;
	}

	vma_slot.vma = vma;
	return __safec_do_vmi_align_munmap_slot(vmi, &vma_slot, mm, start, end,
						uf, unlock);
}

/*
 * We are about to modify one or multiple of a VMA's flags, policy, userfaultfd
 * context and anonymous VMA name within the range [start, end).
 *
 * As a result, we might be able to merge the newly modified VMA range with an
 * adjacent VMA with identical properties.
 *
 * If no merge is possible and the range does not span the entirety of the VMA,
 * we then need to split the VMA to accommodate the change.
 *
 * The function returns either the merged VMA, the original VMA if a split was
 * required instead, or an error if the split failed.
 */
static struct vm_area_struct *vma_modify(struct vma_merge_struct *vmg)
{
	struct vm_area_struct *__safec_nullable vma;
	unsigned long start = vmg->start;
	unsigned long end = vmg->end;
	struct vm_area_struct *__safec_nullable merged;

	__unsafe { vma = vmg->middle; }
	if (!vma)
		return __safec_vma_err_from_vmg(vmg, -EINVAL);

	/* First, try to merge. */
	merged = vma_merge_existing_range(vmg);
	if (merged)
		return merged;
	if (vmg_nomem(vmg))
		return __safec_vma_err_from_vmg(vmg, -ENOMEM);

	/*
	 * Split can fail for reasons other than OOM, so if the user requests
	 * this it's probably a mistake.
	 */
	VM_WARN_ON(vmg->give_up_on_oom &&
		   (vma->vm_start != start || vma->vm_end != end));

	/* Split any preceding portion of the VMA. */
	if (vma->vm_start < start) {
		int err;

		__unsafe { err = split_vma(vmg->vmi, vma, start, 1); }
		if (err)
			return __safec_vma_err_from_vmg(vmg, err);
	}

	/* Split any trailing portion of the VMA. */
	if (vma->vm_end > end) {
		int err;

		__unsafe { err = split_vma(vmg->vmi, vma, end, 0); }
		if (err)
			return __safec_vma_err_from_vmg(vmg, err);
	}

	return vma;
}

struct vm_area_struct *vma_modify_flags(struct vma_iterator *vmi,
		struct vm_area_struct *__safec_nullable prev,
		struct vm_area_struct *vma,
		unsigned long start, unsigned long end,
		vma_flags_t *vma_flags_ptr)
{
	struct vma_merge_struct vmg;
	const vma_flags_t vma_flags = *vma_flags_ptr;
	struct vm_area_struct *ret;

	__safec_vmg_state_init(&vmg, vmi, prev, vma, start, end);
	vmg.vma_flags = vma_flags;

	ret = __safec_vma_reborrow_vmi(vmi, vma_modify(&vmg));
	if (__safec_is_err(ret))
		return ret;

	/*
	 * For a merge to succeed, the flags must match those
	 * requested. However, sticky flags may have been retained, so propagate
	 * them to the caller.
	 */
	if (vmg.state == VMA_MERGE_SUCCESS)
		*vma_flags_ptr = ret->flags;
	return ret;
}

struct vm_area_struct *vma_modify_name(struct vma_iterator *vmi,
		struct vm_area_struct *__safec_nullable prev, struct vm_area_struct *vma,
		unsigned long start, unsigned long end,
		struct anon_vma_name *__safec_nullable new_name)
{
	struct vma_merge_struct vmg;

	__safec_vmg_state_init(&vmg, vmi, prev, vma, start, end);
	vmg.anon_name = new_name;

	return __safec_vma_reborrow_vmi(vmi, vma_modify(&vmg));
}

struct vm_area_struct *vma_modify_policy(struct vma_iterator *vmi,
		struct vm_area_struct *__safec_nullable prev, struct vm_area_struct *vma,
		unsigned long start, unsigned long end,
		struct mempolicy *__safec_nullable new_pol)
{
	struct vma_merge_struct vmg;

	__safec_vmg_state_init(&vmg, vmi, prev, vma, start, end);
	vmg.policy = new_pol;

	return __safec_vma_reborrow_vmi(vmi, vma_modify(&vmg));
}

struct vm_area_struct *vma_modify_flags_uffd(struct vma_iterator *vmi,
		struct vm_area_struct *__safec_nullable prev, struct vm_area_struct *vma,
		unsigned long start, unsigned long end,
		const vma_flags_t *vma_flags, struct vm_userfaultfd_ctx new_ctx,
		bool give_up_on_oom)
{
	struct vma_merge_struct vmg;

	__safec_vmg_state_init(&vmg, vmi, prev, vma, start, end);
	vmg.vma_flags = *vma_flags;
	__safec_vmg_set_uffd(&vmg, new_ctx);
	if (give_up_on_oom)
		vmg.give_up_on_oom = true;

	return __safec_vma_reborrow_vmi(vmi, vma_modify(&vmg));
}

/*
 * Expand vma by delta bytes, potentially merging with an immediately adjacent
 * VMA with identical properties.
 */
struct vm_area_struct *__safec_nullable vma_merge_extend(struct vma_iterator *vmi,
					struct vm_area_struct *vma,
					unsigned long delta)
{
	const unsigned long start =
		vma_can_merge(vma) ? vma->vm_end : vma->vm_start;
	struct vma_merge_struct vmg;

	__safec_vmg_state_init_self(&vmg, vmi, vma, start, vma->vm_end + delta);

	vmg.middle = NULL; /* We use the VMA to populate VMG fields only. */

	if (vma_can_merge(vma)) {
		vmg.next = __safec_vma_iter_next_rewind_null(vmi);
		return __safec_vma_reborrow_vmi_nullable(vmi,
							 vma_merge_new_range(&vmg));
	}

	/* Mixed mappings are permitted to be expanded, not merged. */
	VM_WARN_ON_ONCE(vma_is_fixed_mapping(vma));
	VM_WARN_ON_ONCE(!vma_test(vma, VMA_MIXEDMAP_BIT));
	vma_prev(vmi); /* Reposition to start of VMA. */
	vmg.target = vma;
	if (vma_expand(&vmg))
		return NULL;
	return __safec_vma_reborrow_vmi(vmi, vma);
}

void unlink_file_vma_batch_init(struct unlink_vma_file_batch *vb)
{
	vb->count = 0;
}

static void unlink_file_vma_batch_process(struct unlink_vma_file_batch *vb)
{
	struct file *__safec_nullable file;
	struct address_space *mapping;
	int i;

	__unsafe { file = vb->vmas[0]->vm_file; }
	if (unlikely(!file)) {
		WARN_ON_ONCE(1);
		return;
	}

	mapping = __safec_file_mapping(file);
	if (unlikely(!mapping))
		return;
	__safec_i_mmap_lock_write(mapping);
	for (i = 0; i < vb->count; i++) {
		struct file *__safec_nullable vfile;

		__unsafe { vfile = vb->vmas[i]->vm_file; }
		if (unlikely(!vfile)) {
			VM_WARN_ON_ONCE(1);
			continue;
		}
		VM_WARN_ON_ONCE(vfile->f_mapping != mapping);
		__unsafe { __remove_shared_vm_struct(vb->vmas[i], mapping); }
	}
	__safec_i_mmap_unlock_write(mapping);

	unlink_file_vma_batch_init(vb);
}

void unlink_file_vma_batch_add(struct unlink_vma_file_batch *vb,
			       struct vm_area_struct *vma)
{
	if (vma->vm_file == NULL)
		return;

	__unsafe {
		if ((vb->count > 0 && vb->vmas[0]->vm_file != vma->vm_file) ||
		    vb->count == ARRAY_SIZE(vb->vmas))
			unlink_file_vma_batch_process(vb);
	}

	vb->vmas[vb->count] = vma;
	vb->count++;
}

void unlink_file_vma_batch_final(struct unlink_vma_file_batch *vb)
{
	if (vb->count > 0)
		unlink_file_vma_batch_process(vb);
}

static void vma_link_file(struct vm_area_struct *vma, bool hold_rmap_lock)
{
	struct file *__safec_nullable file;
	struct address_space *mapping;

	__unsafe { file = vma->vm_file; }
	if (file) {
		mapping = __safec_file_mapping(file);
		if (unlikely(!mapping))
			return;
		__safec_i_mmap_lock_write(mapping);
		__vma_link_file(vma, mapping);
		if (!hold_rmap_lock)
			__safec_i_mmap_unlock_write(mapping);
	}
}

static int vma_link(struct mm_struct *mm, struct vm_area_struct *vma)
{
	struct vma_iterator vmi;

	__safec_vma_iter_init(&vmi, mm, 0);

	vma_iter_config(&vmi, vma->vm_start, vma->vm_end);
	if (vma_iter_prealloc(&vmi, vma))
		return -ENOMEM;

	vma_start_write(vma);
	vma_iter_store_new(&vmi, vma);
	vma_link_file(vma, /* hold_rmap_lock= */false);
	mm->map_count++;
	validate_mm(mm);
	return 0;
}

/*
 * Copy the vma structure to a new location in the same mm,
 * prior to moving page table entries, to effect an mremap move.
 */
struct vm_area_struct *__safec_nullable copy_vma(struct vm_area_struct *_Unchecked *vmap,
	unsigned long addr, unsigned long len, pgoff_t pgoff,
	pgoff_t anon_pgoff, bool *need_rmap_locks, bool keep_source)
{
	struct vm_area_struct *vma;
	unsigned long old_vma_start;
	struct mm_struct *mm;
	struct vm_area_struct *__safec_nullable new_vma;
	bool can_self_merge = false;
	struct vma_iterator vmi;
	struct vma_merge_struct vmg;
	struct safec_vma_slot out_slot = {};

	__unsafe {
		vma = *vmap;
		old_vma_start = vma->vm_start;
		mm = vma->vm_mm;
	}
	__safec_vma_iter_init(&vmi, mm, addr);
	__safec_vmg_state_init(&vmg, &vmi, NULL, vma, addr, addr + len);

	/*
	 * If a vma has not yet been faulted, update its anonymous pgoff to
	 * match the new location to increase its chance of merging.
	 */
	if (!vma_has_anon_rmap(vma)) {
		anon_pgoff = addr >> PAGE_SHIFT;

		if (vma_is_anonymous(vma)) {
			pgoff = anon_pgoff;
			can_self_merge = true;
		}
	}

	/*
	 * If the VMA we are copying might contain a uprobe PTE, ensure
	 * that we do not establish one upon merge. Otherwise, when mremap()
	 * moves page tables, it will orphan the newly created PTE.
	 */
	if (vma->vm_file)
		vmg.skip_vma_uprobe = true;

	new_vma = __safec_find_vma_prev_vmg(mm, addr, &vmg);
	if (new_vma && new_vma->vm_start < addr + len)
		return NULL;	/* should never get here */

	vmg.pgoff = pgoff;
	vmg.anon_pgoff = anon_pgoff;
	vmg.next = __safec_vma_iter_next_rewind_null(&vmi);

	/*
	 * If the original VMA is kept (MREMAP_DONTUNMAP), the source and
	 * destination VMA must be treated distinctly.
	 *
	 * A merge violates this, so in this case disallow a self-merge.
	 */
	if (can_self_merge && keep_source) {
		if (vmg.prev == vma)
			vmg.prev = NULL;
		if (vmg.next == vma)
			vmg.next = NULL;
		can_self_merge = false;
	}

	new_vma = vma_merge_copied_range(&vmg);

	if (new_vma) {
		/* Self-merged and VMA replaced. */
		if (unlikely(new_vma->vm_start < old_vma_start &&
			     new_vma->vm_end > old_vma_start)) {
			/*
			 * The only way a VMA can both self-merge and be
			 * replaced is if the remap places the new VMA
			 * immediately prior to its old self ('next') and
			 * immediately after another VMA ('prev') causing the
			 * next to be removed and prev to be expanded to cover
			 * the entire range.
			 *
			 * This should only be possible if the anonymous page
			 * offset was updated, i.e. the VMA is unfaulted.
			 */
			VM_WARN_ON_ONCE_VMA(!can_self_merge, new_vma);
			*vmap = vma = new_vma;
		}
		*need_rmap_locks =
			(vma_start_pgoff(new_vma) <= vma_start_pgoff(vma));
		out_slot.vma = new_vma;
	} else {
		new_vma = vm_area_dup(vma);
		if (!new_vma)
			goto out;
		vma_set_range(new_vma, addr, addr + len, pgoff, anon_pgoff);
		if (vma_dup_policy(vma, new_vma))
			goto out_free_vma;
		if (anon_vma_clone(new_vma, vma, VMA_OP_REMAP))
			goto out_free_mempol;
		__safec_vma_get_file(new_vma);
		__safec_vma_open(new_vma);
		if (vma_link(mm, new_vma))
			goto out_vma_link;
		*need_rmap_locks = false;
		out_slot.vma = new_vma;
	}
	return __safec_vma_reborrow_vmap_slot(vmap, &out_slot);

out_vma_link:
	fixup_hugetlb_reservations(new_vma);
	vma_close(new_vma);

	if (new_vma->vm_file)
		__unsafe { fput(new_vma->vm_file); }

	unlink_anon_vmas(new_vma);
out_free_mempol:
	mpol_put(vma_policy(new_vma));
out_free_vma:
	vm_area_free(new_vma);
out:
	return NULL;
}

/*
 * Rough compatibility check to quickly see if it's even worth looking
 * at sharing an anon rmap.
 *
 * They need to have the same vm_file, and the flags can only differ
 * in things that mprotect may change.
 *
 * NOTE! The fact that we share an anon rmap doesn't _have_ to mean that
 * we can merge the two vma's. For example, we refuse to merge a vma if
 * there is a vm_ops->close() function, because that indicates that the
 * driver is doing some kind of reference counting. But that doesn't
 * really matter for the anon rmap sharing case.
 */
static int anon_vma_compatible(struct vm_area_struct *a, struct vm_area_struct *b)
{
	vma_flags_t diff = vma_flags_diff_pair(&a->flags, &b->flags);

	/* Ignore flags that mprotect() can change. */
	vma_flags_clear_mask(&diff, VMA_ACCESS_FLAGS);
	/* Ignore flags that do not impact merging. */
	vma_flags_clear_mask(&diff, VMA_IGNORE_MERGE_FLAGS);

	/* Must be adjacent. */
	if (a->vm_end != b->vm_start)
		return false;
	/* Must have matching policy. */
	if (!mpol_equal(vma_policy(a), vma_policy(b)))
		return false;
	/* Must both be anon or map the same file (MAP_PRIVATE case). */
	if (a->vm_file != b->vm_file)
		return false;
	/* Flags must be equivalent modulo mprotect(). */
	if (!vma_flags_empty(&diff))
		return false;
	/* Page offset must align. */
	if (vma_end_pgoff(a) != vma_start_pgoff(b))
		return false;
	/* Only reached from anon path, so either MAP_PRIVATE file or anon. */
	if (vma_end_anon_pgoff(a) != vma_start_anon_pgoff(b))
		return false;
	return true;
}

/*
 * Do some basic sanity checking to see if we can re-use the anon rmap
 * from 'old'. The 'a'/'b' vma's are in VM order - one of them will be
 * the same as 'old', the other will be the new one that is trying
 * to share the anon rmap.
 *
 * NOTE! This runs with mmap_lock held for reading, so it is possible that
 * the anon rmap of 'old' is concurrently in the process of being set up
 * by another page fault trying to merge _that_. But that's ok: if it
 * is being set up, that automatically means that it will be a singleton
 * acceptable for merging, so we can do all of this optimistically. But
 * we do that READ_ONCE() to make sure that we never re-load the pointer.
 *
 * The READ_ONCE() establishes an address dependency between anon_vma and
 * any access to its fields, which pairs with the assignment to
 * vma->anon_vma performed with release semantics in __anon_vma_prepare().
 *
 * This is especially important as anon_vma's are SLAB_TYPESAFE_BY_RCU so
 * accessing an uninitialised anon_vma's fields may result in a UAF.
 *
 * IOW: that the "list_is_singular()" test on the anon_vma_chain only
 * matters for the 'stable anon rmap' case (ie the thing we want to avoid
 * is to return an anon rmap that is "complex" due to having gone through
 * a fork).
 *
 * We also make sure that the two vma's are compatible (adjacent,
 * and with the same memory policies). That's all stable, even with just
 * a read lock on the mmap_lock.
 */
__unsafe static inline struct anon_vma *__safec_nullable
__safec_reusable_anon_vma(struct vm_area_struct *vma,
			  const struct vm_area_struct *old)
{
	if (anon_vma_compatible(vma, (struct vm_area_struct *)old)) {
		/* Paired with a memory barrier in __anon_vma_prepare(). */
		struct anon_vma *__safec_nullable anon_vma =
			__safec_read_once_anon_vma((struct vm_area_struct *)old);

		if (anon_vma && list_is_singular(&old->anon_vma_chain))
			return anon_vma;
	}
	return NULL;
}

static struct anon_vma *__safec_nullable reusable_anon_vma(struct vm_area_struct *vma,
					  const struct vm_area_struct *old)
{
	return __safec_reusable_anon_vma(vma, old);
}

/*
 * find_mergeable_anon_vma is used by anon_vma_prepare, to check
 * neighbouring vmas for a suitable anon rmap, before it goes off
 * to allocate a new anon rmap.  It checks because a repetitive
 * sequence of mprotects and faults may otherwise lead to distinct
 * anon rmaps being allocated, preventing vma merge in subsequent
 * mprotect.
 */
struct anon_vma *__safec_nullable find_mergeable_anon_vma(struct vm_area_struct *vma)
{
	struct anon_vma *__safec_nullable anon_vma = NULL;
	struct vm_area_struct *__safec_nullable prev, *__safec_nullable next;
	struct vma_iterator vmi;

	__unsafe { __safec_vma_iter_init(&vmi, vma->vm_mm, vma->vm_end); }

	/* Try next first. */
	next = vma_iter_load(&vmi);
	if (next) {
		anon_vma = reusable_anon_vma(vma, next);
		if (anon_vma)
			return anon_vma;
	}

	prev = vma_prev(&vmi);
	VM_BUG_ON_VMA(prev != vma, vma);
	prev = vma_prev(&vmi);
	/* Try prev next. */
	if (prev)
		anon_vma = reusable_anon_vma(vma, prev);

	/*
	 * We might reach here with anon_vma == NULL if we can't find
	 * any reusable anon rmap.
	 * There's no absolute need to look only at touching neighbours:
	 * we could search further afield for "compatible" anon rmaps.
	 * But it would probably just be a waste of time searching,
	 * or lead to too many vmas hanging off the same anon rmap.
	 * We're trying to allow mprotect remerging later on,
	 * not trying to minimize memory used for anon rmaps.
	 */
	return anon_vma;
}

static bool vma_is_shared_writable(struct vm_area_struct *vma)
{
	return vma_test_all(vma, VMA_WRITE_BIT, VMA_SHARED_BIT);
}

static bool vma_fs_can_writeback(struct vm_area_struct *vma)
{
	/* No managed pages to writeback. */
	if (vma_test(vma, VMA_PFNMAP_BIT))
		return false;

	__unsafe {
		return vma->vm_file && __safec_file_mapping(vma->vm_file) &&
			mapping_can_writeback(__safec_file_mapping(vma->vm_file));
	}
}

/*
 * Does this VMA require the underlying folios to have their dirty state
 * tracked?
 */
bool vma_needs_dirty_tracking(struct vm_area_struct *vma)
{
	/* Only shared, writable VMAs require dirty tracking. */
	if (!vma_is_shared_writable(vma))
		return false;

	/* Does the filesystem need to be notified? */
	if (__safec_vma_needs_writenotify(vma))
		return true;

	/*
	 * Even if the filesystem doesn't indicate a need for writenotify, if it
	 * can writeback, dirty tracking is still required.
	 */
	return vma_fs_can_writeback(vma);
}

/*
 * Some shared mappings will want the pages marked read-only
 * to track write events. If so, we'll downgrade vm_page_prot
 * to the private version (using protection_map[] without the
 * VM_SHARED bit).
 */
bool vma_wants_writenotify(struct vm_area_struct *vma, pgprot_t vm_page_prot)
{
	/* If it was private or non-writable, the write bit is already clear */
	if (!vma_is_shared_writable(vma))
		return false;

	/* The backer wishes to know when pages are first written to? */
	if (__safec_vma_needs_writenotify(vma))
		return true;

	/* The open routine did something to the protections that pgprot_modify
	 * won't preserve? */
	if (pgprot_val(vm_page_prot) !=
	    pgprot_val(vma_pgprot_modify(vm_page_prot, vma->flags)))
		return false;

	/*
	 * Do we need to track softdirty? hugetlb does not support softdirty
	 * tracking yet.
	 */
	if (vma_soft_dirty_enabled(vma) && !vma_is_hugetlb(vma))
		return true;

	/* Do we need write faults for uffd-wp tracking? */
	if (userfaultfd_wp(vma))
		return true;

	/* Can the mapping track the dirty pages? */
	return vma_fs_can_writeback(vma);
}

#ifdef __SAFE_C__
__unsafe static inline unsigned long *__vma_anon_rb_root_bits(struct anon_vma *anon_vma)
{
	return (unsigned long *)&anon_vma->root->rb_root.rb_root.rb_node;
}
#else
#define __vma_anon_rb_root_bits(anon_vma) \
	((unsigned long *)&(anon_vma)->root->rb_root.rb_root.rb_node)
#endif

__unsafe static DEFINE_MUTEX(mm_all_locks_mutex);

static void vm_lock_anon_vma(struct mm_struct *mm, struct anon_vma *anon_vma)
{
	if (!test_bit(0, __vma_anon_rb_root_bits(anon_vma))) {
		/*
		 * The LSB of head.next can't change from under us
		 * because we hold the mm_all_locks_mutex.
		 */
		__unsafe { down_write_nest_lock(&anon_vma->root->rwsem, &mm->mmap_lock); }
		/*
		 * We can safely modify head.next after taking the
		 * anon_vma->root->rwsem. If some other vma in this mm shares
		 * the same anon rmap we won't take it again.
		 *
		 * No need of atomic instructions here, head.next
		 * can't change from under us thanks to the
		 * anon_vma->root->rwsem.
		 */
		if (__test_and_set_bit(0, __vma_anon_rb_root_bits(anon_vma)))
			__safec_bug();
	}
}

static void vm_lock_mapping(struct mm_struct *mm, struct address_space *mapping)
{
	if (!test_bit(AS_MM_ALL_LOCKS, &mapping->flags)) {
		/*
		 * AS_MM_ALL_LOCKS can't change from under us because
		 * we hold the mm_all_locks_mutex.
		 *
		 * Operations on ->flags have to be atomic because
		 * even if AS_MM_ALL_LOCKS is stable thanks to the
		 * mm_all_locks_mutex, there may be other cpus
		 * changing other bitflags in parallel to us.
		 */
		if (test_and_set_bit(AS_MM_ALL_LOCKS, &mapping->flags))
			__safec_bug();
		down_write_nest_lock(&mapping->i_mmap_rwsem, &mm->mmap_lock);
	}
}

__unsafe static inline int
__safec_lock_vma_anon_vmas(struct mm_struct *mm, struct vm_area_struct *vma)
{
	struct anon_vma_chain *avc;

	list_for_each_entry(avc, &vma->anon_vma_chain, same_vma) {
		if (signal_pending(current))
			return -EINTR;
		vm_lock_anon_vma(mm, avc->anon_vma);
	}
	return 0;
}

/*
 * This operation locks against the VM for all pte/vma/mm related
 * operations that could ever happen on a certain mm. This includes
 * vmtruncate, try_to_unmap, and all page faults.
 *
 * The caller must take the mmap_lock in write mode before calling
 * mm_take_all_locks(). The caller isn't allowed to release the
 * mmap_lock until mm_drop_all_locks() returns.
 *
 * mmap_lock in write mode is required in order to block all operations
 * that could modify pagetables and free pages without need of
 * altering the vma layout. It's also needed in write mode to avoid new
 * anon rmaps being associated with existing vmas.
 *
 * A single task can't take more than one mm_take_all_locks() in a row
 * or it would deadlock.
 *
 * The LSB in anon_vma->rb_root.rb_node and the AS_MM_ALL_LOCKS bitflag in
 * mapping->flags avoid to take the same lock twice, if more than one
 * vma in this mm is backed by the same anon rmap or address_space.
 *
 * We take locks in following order, accordingly to comment at beginning
 * of mm/rmap.c:
 *   - all hugetlbfs_i_mmap_rwsem_key locks (aka mapping->i_mmap_rwsem for
 *     hugetlb mapping);
 *   - all vmas marked locked
 *   - all i_mmap_rwsem locks;
 *   - all anon_vma->rwseml
 *
 * We can take all locks within these types randomly because the VM code
 * doesn't nest them and we protected from parallel mm_take_all_locks() by
 * mm_all_locks_mutex.
 *
 * mm_take_all_locks() and mm_drop_all_locks are expensive operations
 * that may have to take thousand of locks.
 *
 * mm_take_all_locks() can fail if it's interrupted by signals.
 */
int mm_take_all_locks(struct mm_struct *mm)
{
	struct vm_area_struct *vma;
	struct vma_iterator vmi;

	__safec_vma_iter_init(&vmi, mm, 0);

	mmap_assert_write_locked(mm);

	mutex_lock(&mm_all_locks_mutex);

	/*
	 * vma_start_write() does not have a complement in mm_drop_all_locks()
	 * because vma_start_write() is always asymmetrical; it marks a VMA as
	 * being written to until mmap_write_unlock() or mmap_write_downgrade()
	 * is reached.
	 */
	for_each_vma(vmi, vma) {
		if (__safec_signal_pending_current())
			goto out_unlock;
		vma_start_write(vma);
	}

	vma_iter_init(&vmi, mm, 0);
	for_each_vma(vmi, vma) {
		if (__safec_signal_pending_current())
			goto out_unlock;
		__unsafe {
			if (vma->vm_file && __safec_file_mapping(vma->vm_file) &&
					vma_is_hugetlb(vma))
				vm_lock_mapping(mm, __safec_file_mapping(vma->vm_file));
		}
	}

	vma_iter_init(&vmi, mm, 0);
	for_each_vma(vmi, vma) {
		if (__safec_signal_pending_current())
			goto out_unlock;
		__unsafe {
			if (vma->vm_file && __safec_file_mapping(vma->vm_file) &&
					!vma_is_hugetlb(vma))
				vm_lock_mapping(mm, __safec_file_mapping(vma->vm_file));
		}
	}

	vma_iter_init(&vmi, mm, 0);
	for_each_vma(vmi, vma) {
		if (__safec_signal_pending_current())
			goto out_unlock;
		if (vma_has_anon_rmap(vma) &&
		    __safec_lock_vma_anon_vmas(mm, vma))
			goto out_unlock;
	}

	return 0;

out_unlock:
	mm_drop_all_locks(mm);
	return -EINTR;
}

static void vm_unlock_anon_vma(struct anon_vma *anon_vma)
{
	if (test_bit(0, __vma_anon_rb_root_bits(anon_vma))) {
		/*
		 * The LSB of head.next can't change to 0 from under
		 * us because we hold the mm_all_locks_mutex.
		 *
		 * We must however clear the bitflag before unlocking
		 * the vma so the users using the anon_vma->rb_root will
		 * never see our bitflag.
		 *
		 * No need of atomic instructions here, head.next
		 * can't change from under us until we release the
		 * anon_vma->root->rwsem.
		 */
		if (!__test_and_clear_bit(0, __vma_anon_rb_root_bits(anon_vma)))
			__safec_bug();
		anon_vma_unlock_write(anon_vma);
	}
}

__unsafe static inline void
__safec_unlock_vma_anon_vmas(struct vm_area_struct *vma)
{
	struct anon_vma_chain *avc;

	list_for_each_entry(avc, &vma->anon_vma_chain, same_vma)
		vm_unlock_anon_vma(avc->anon_vma);
}

static void vm_unlock_mapping(struct address_space *mapping)
{
	if (test_bit(AS_MM_ALL_LOCKS, &mapping->flags)) {
		/*
		 * AS_MM_ALL_LOCKS can't change to 0 from under us
		 * because we hold the mm_all_locks_mutex.
		 */
		__safec_i_mmap_unlock_write(mapping);
		if (!test_and_clear_bit(AS_MM_ALL_LOCKS,
					&mapping->flags))
			__safec_bug();
	}
}

/*
 * The mmap_lock cannot be released by the caller until
 * mm_drop_all_locks() returns.
 */
void mm_drop_all_locks(struct mm_struct *mm)
{
	struct vm_area_struct *vma;
	struct vma_iterator vmi;

	__safec_vma_iter_init(&vmi, mm, 0);

	mmap_assert_write_locked(mm);
	__safec_bug_on(!mutex_is_locked(&mm_all_locks_mutex));

	for_each_vma(vmi, vma) {
		if (vma_has_anon_rmap(vma))
			__safec_unlock_vma_anon_vmas(vma);
		__unsafe {
			if (vma->vm_file && __safec_file_mapping(vma->vm_file))
				vm_unlock_mapping(__safec_file_mapping(vma->vm_file));
		}
	}

	mutex_unlock(&mm_all_locks_mutex);
}

/*
 * We account for memory if it's a private writeable mapping,
 * not hugepages and VM_NORESERVE wasn't set.
 */
static bool accountable_mapping(const struct mmap_state *map)
{
	const struct file *file;

	__unsafe { file = map->vm_file; }

	/*
	 * hugetlb has its own accounting separate from the core VM
	 * VM_HUGETLB may not be set yet so we cannot check for that flag.
	 */
	if (file && is_file_hugepages(file))
		return false;

	return vma_flags_test(&map->vma_flags, VMA_WRITE_BIT) &&
		!vma_flags_test_any(&map->vma_flags, VMA_NORESERVE_BIT,
				    VMA_SHARED_BIT);
}

/*
 * vms_abort_munmap_vmas() - Undo as much as possible from an aborted munmap()
 * operation.
 * @vms: The vma unmap structure
 * @mas_detach: The maple state with the detached maple tree
 *
 * Reattach any detached vmas, free up the maple tree used to track the vmas.
 * If that's not possible because the ptes are cleared (and vm_ops->closed() may
 * have been called), then a NULL is written over the vmas and the vmas are
 * removed (munmap() completed).
 */
static void vms_abort_munmap_vmas(struct vma_munmap_struct *vms,
		struct ma_state *mas_detach)
{
	struct ma_state *mas;

	__unsafe { mas = &vms->vmi->mas; }
	if (!vms->nr_pages)
		return;

	if (vms->clear_ptes)
		return reattach_vmas(mas_detach);

	/*
	 * Aborting cannot just call the vm_ops open() because they are often
	 * not symmetrical and state data has been lost.  Resort to the old
	 * failure method of leaving a gap where the MAP_FIXED mapping failed.
	 */
	mas_set_range(mas, vms->start, vms->end - 1);
	mas_store_gfp(mas, NULL, GFP_KERNEL|__GFP_NOFAIL);
	/* Clean up the insertion of the unfortunate gap */
	vms_complete_munmap_vmas(vms, mas_detach);
}

static void update_ksm_flags(struct mmap_state *map)
{
	__unsafe { map->vma_flags = ksm_vma_flags(map->mm, map->vm_file, map->vma_flags); }
}

static void set_desc_from_map(struct vm_area_desc *desc,
		const struct mmap_state *map)
{
	desc->start = map->addr;
	desc->end = map->end;

	desc->pgoff = map->pgoff;
	__safec_desc_set_file(desc, map);
	desc->vma_flags = map->vma_flags;
	desc->page_prot = map->page_prot;
}

/*
 * __mmap_setup() - Prepare to gather any overlapping VMAs that need to be
 * unmapped once the map operation is completed, check limits, account mapping
 * and clean up any pre-existing VMAs.
 *
 * As a result it sets up the @map and @desc objects.
 *
 * @map: Mapping state.
 * @desc: VMA descriptor
 * @uf:  Userfaultfd context list.
 *
 * Returns: 0 on success, error code otherwise.
 */
static int __mmap_setup(struct mmap_state *map, struct vm_area_desc *desc,
			struct list_head *__safec_nullable uf)
{
	int error;
	struct vma_iterator *vmi;
	struct vma_munmap_struct *vms = &map->vms;

	__unsafe {
		vmi = map->vmi;
		/* Find the first overlapping VMA and initialise unmap state. */
		vms->vma = vma_find(vmi, map->end);
		init_vma_munmap(vms, vmi, vms->vma, map->addr, map->end, uf,
				/* unlock = */ false);
	}

	/* OK, we have overlapping VMAs - prepare to unmap them. */
	if (vms->vma) {
		__unsafe {
			mt_init_flags(&map->mt_detach,
				      vmi->mas.tree->ma_flags & MT_FLAGS_LOCK_MASK);
		}
		mt_on_stack(map->mt_detach);
		mas_init(&map->mas_detach, &map->mt_detach, /* addr = */ 0);
		/* Prepare to unmap any existing mapping in the area */
		error = vms_gather_munmap_vmas(vms, &map->mas_detach);
		if (error) {
			/* On error VMAs will already have been reattached. */
			vms->nr_pages = 0;
			goto abort_unmaps;
		}

		map->next = vms->next;
		map->prev = vms->prev;
	} else {
		__safec_vma_iter_next_rewind_map(vmi, map);
	}
	vms = &map->vms;

	/* Check against address space limit. */
	__unsafe {
		if (!may_expand_vm(map->mm, &map->vma_flags, map->pglen - vms->nr_pages)) {
			error = -ENOMEM;
			goto abort_unmaps;
		}
	}

	/* Private writable mapping: check memory availability. */
	if (accountable_mapping(map)) {
		const unsigned long uncharged = map->pglen - vms->nr_accounted;

		/* Charge only what's not already charged by mappings we replace. */
		if (uncharged) {
			__unsafe { error = security_vm_enough_memory_mm(map->mm, uncharged); }
			if (error)
				goto abort_unmaps;
		}

		/* Our new mapping owns the entire charge now. */
		map->charged = map->pglen;
		vms->nr_accounted = 0;
		vma_flags_set(&map->vma_flags, VMA_ACCOUNT_BIT);
	}

	/*
	 * Clear PTEs while the vma is still in the tree so that rmap
	 * cannot race with the freeing later in the truncate scenario.
	 * This is also needed for mmap_file(), which is why vm_ops
	 * close function is called.
	 */
	vms_clean_up_area(vms, &map->mas_detach);

	set_desc_from_map(desc, map);
	return 0;

abort_unmaps:
	if (uf)
		userfaultfd_unmap_abort(uf);
	return error;
}

static bool map_same_file(struct mmap_state *map)
{
	return map->vm_file == map->file;
}

static int __mmap_new_file_vma(struct mmap_state *map,
			       struct vm_area_struct *vma)
{
	struct vma_iterator *vmi;
	struct file *__safec_nullable file;
	int error;

	__unsafe {
		vmi = map->vmi;
		file = map->vm_file;
	}
	if (!file)
		return -EINVAL;

	vma->vm_file = file;
	if (map_same_file(map))
		__safec_get_file(file);

	if (!__safec_file_has_mmap(file))
		return 0;

	/*
	 * Driver-specified flags may make the lock flags invalid, so clear
	 * VMA_LOCKED_MASK and reinstate it afterwards if appropriate.
	 */
	vma_clear_flags_mask(vma, VMA_LOCKED_MASK);
	error = mmap_file(file, vma);
	map->vm_file = vma->vm_file;

	if (error) {
		__unsafe {
			UNMAP_STATE(unmap, vmi, vma, vma->vm_start, vma->vm_end,
				    map->prev, map->next);

			__safec_zap_and_close_vma(vma);
			if (map_same_file(map) && map->vm_file)
				fput(map->vm_file);

			vma->vm_file = NULL;
			vma_iter_set(vmi, vma->vm_end);
			/* Undo any partial mapping done by a device driver. */
			unmap_region(&unmap);
		}
		return error;
	}

	/*
	 * If the VMA is still eligible for mlock(), reinstate any original
	 * VMA_LOCKED_BIT and/or VMA_LOCKONFAULT_BIT flags.
	 */
	if (vma_supports_mlock(vma)) {
		const vma_flags_t mask = vma_flags_and_mask(&map->vma_flags, VMA_LOCKED_MASK);

		vma_set_flags_mask(vma, mask);
	}

	map->vma_flags = vma->flags;

	return 0;
}

static void map_set_anon(struct mmap_state *map)
{
	map->vm_file = NULL;
	map->vm_ops = NULL;
	map->pgoff = map->addr >> PAGE_SHIFT;
}

static bool map_is_private(const struct mmap_state *map)
{
	return !vma_flags_test(&map->vma_flags, VMA_SHARED_BIT);
}

static bool map_is_anon(const struct mmap_state *map)
{
	return map_is_private(map) && !map->vm_file;
}

/*
 * __mmap_new_vma() - Allocate a new VMA for the region, as merging was not
 * possible.
 *
 * @map:  Mapping state.
 * @vmap: Output pointer for the new VMA.
 * @action: Any mmap_prepare action that is still to complete.
 *
 * Returns: Zero on success, or an error.
 */
static int __mmap_new_vma(struct mmap_state *map, struct safec_vma_slot *vmap,
	struct mmap_action *action)
{
	const bool is_anon = map_is_anon(map);
	struct vma_iterator *vmi;
	int error = 0;
	struct vm_area_struct *vma;

	__unsafe {
		vmi = map->vmi;
		vma = vm_area_alloc(map->mm);
	}
	if (!vma)
		return -ENOMEM;

	vma_iter_config(vmi, map->addr, map->end);

	if (is_anon)
		vma_set_anonymous(vma);

	vma_set_range(vma, map->addr, map->end, map->pgoff, map->anon_pgoff);
	vma->flags = map->vma_flags;
	vma->vm_page_prot = map->page_prot;

	if (vma_iter_prealloc(vmi, vma)) {
		error = -ENOMEM;
		goto free_vma;
	}

	/* Invoke callbacks. */
	if (map->vm_file)
		error = __mmap_new_file_vma(map, vma);
	else if (!is_anon)
		error = shmem_zero_setup(vma);

	if (error)
		goto free_iter_vma;

	if (!map->check_ksm_early) {
		update_ksm_flags(map);
		vma->flags = map->vma_flags;
	}

	/* Lock the VMA since it is modified after insertion into VMA tree */
	vma_start_write(vma);
	vma_iter_store_new(vmi, vma);
	__safec_map_inc_map_count(map);
	vma_link_file(vma, action->hide_from_rmap_until_complete);

	/*
	 * vma_merge_new_range() calls khugepaged_enter_vma() too, the below
	 * call covers the non-merge case.
	 */
	if (!vma_is_anonymous(vma))
		khugepaged_enter_vma(vma, map->vm_flags);
	vmap->vma = vma;
	return 0;

free_iter_vma:
	vma_iter_free(vmi);
free_vma:
	vm_area_free(vma);
	return error;
}

/*
 * __mmap_complete() - Unmap any VMAs we overlap, account memory mapping
 *                     statistics, handle locking and finalise the VMA.
 *
 * @map: Mapping state.
 * @vma: Merged or newly allocated VMA for the mmap()'d region.
 */
static void __mmap_complete(struct mmap_state *map, struct vm_area_struct *vma)
{
	struct mm_struct *mm;

	__unsafe { mm = map->mm; }

	perf_event_mmap(vma);

	/* Unmap any existing mapping in the area. */
	vms_complete_munmap_vmas(&map->vms, &map->mas_detach);

	vm_stat_account(mm, vma->vm_flags, map->pglen);
	if (vma_test(vma, VMA_LOCKED_BIT)) {
		if (!vma_supports_mlock(vma))
			vma_clear_flags_mask(vma, VMA_LOCKED_MASK);
		else
			__safec_mm_add_locked_vm(mm, map->pglen);
	}

	if (vma->vm_file)
		uprobe_mmap(vma);

	/*
	 * New (or expanded) vma always get soft dirty status.
	 * Otherwise user-space soft-dirty page tracker won't
	 * be able to distinguish situation when vma area unmapped,
	 * then new mapped in-place (which must be aimed as
	 * a completely new data area).
	 */
	if (pgtable_supports_soft_dirty())
		vma_set_flags(vma, VMA_SOFTDIRTY_BIT);

	vma_set_page_prot(vma);
}

/* Check to ensure that the VMA flags of a newly mapped VMA are sane. */
static int mmap_validate_vma_flags(const vma_flags_t *flags)
{
#ifdef CONFIG_SPARC64
	const vm_flags_t legacy_flags = vma_flags_to_legacy(*flags);

	/* TODO: Fix SPARC ADI! */
	if (WARN_ON_ONCE(!arch_validate_flags(legacy_flags)))
		return -EINVAL;
#endif

	if (vma_flags_is_mm_managed(flags)) {
		/* mm-managed mappings may not set VMA_IO_BIT. */
		if (WARN_ON_ONCE(vma_flags_test(flags, VMA_IO_BIT)))
			return -EINVAL;
	}

	return 0;
}

/* Check to ensure a driver hasn't done something crazy. */
static int mmap_validate(unsigned long orig_start, unsigned long orig_end,
			 unsigned long curr_start, unsigned long curr_end,
			 const vma_flags_t *orig_flags,
			 const vma_flags_t *curr_flags)
{
	bool was_maywrite, is_maywrite;

	/* Drivers cannot alter the range of the VMA. */
	if (WARN_ON_ONCE(orig_start != curr_start || orig_end != curr_end))
		return -EINVAL;

	was_maywrite = vma_flags_test(orig_flags, VMA_MAYWRITE_BIT);
	is_maywrite = vma_flags_test(curr_flags, VMA_MAYWRITE_BIT);

	/* A driver may not make a previously unwritable mapping writable. */
	if (WARN_ON_ONCE(!was_maywrite && is_maywrite))
		return -EINVAL;

	/* mm-managed mappings may not clear VMA_MAYWRITE_BIT. */
	if (vma_flags_is_mm_managed(curr_flags) &&
	    WARN_ON_ONCE(was_maywrite && !is_maywrite))
		return -EINVAL;

	return mmap_validate_vma_flags(curr_flags);
}

/**
 * mmap_prepare_validate() - Ensure the driver hasn't violated invariants in its
 * f_op->mmap_prepare hook.
 * @orig_desc: The VMA descriptor prior to the mmap_prepare hook being called.
 * @desc: The VMA descriptor after the mmap_prepare hook has been called.
 *
 * Returns: 0 on success, otherwise an error.
 */
int mmap_prepare_validate(const struct vm_area_desc *orig_desc,
			  const struct vm_area_desc *desc)
{
	/*
	 * It is not valid to execute mmap actions for VMAs which can be merged,
	 * as any such merge would leave portions of the mapping incorrectly
	 * unmapped.
	 *
	 * This is checked after mmap_action_prepare(), as it may update the VMA
	 * flags and therefore whether the VMA can be merged.
	 */
	if (vma_flags_can_merge(&desc->vma_flags) &&
	    WARN_ON_ONCE(desc->action.type != MMAP_NOTHING))
		return -EINVAL;

	return mmap_validate(orig_desc->start, orig_desc->end,
			     desc->start, desc->end,
			     &orig_desc->vma_flags, &desc->vma_flags);
}

/**
 * mmap_hook_validate() - Ensure the driver hasn't violated invariants in
 * its f_op->mmap hook.
 * @orig_start: The start of the mapping prior to the mmap hook.
 * @orig_end: The end of the mapping prior to the mmap hook.
 * @orig_flags: The VMA flags set for the VMA prior to the mmap hook.
 * @vma: The VMA after the hook has been applied.
 *
 * Returns: 0 on success, otherwise an error.
 */
int mmap_hook_validate(unsigned long orig_start, unsigned long orig_end,
		       const vma_flags_t *orig_flags,
		       const struct vm_area_struct *vma)
{
	const unsigned long start = vma->vm_start;
	const unsigned long end = vma->vm_end;
	const vma_flags_t *flags = &vma->flags;

	return mmap_validate(orig_start, orig_end, start, end, orig_flags,
			     flags);
}

static int call_action_prepare(struct mmap_state *map,
			       struct vm_area_desc *desc)
{
	int err;

	err = mmap_action_prepare(desc);
	if (err)
		return err;

	return 0;
}

/*
 * Invoke the f_op->mmap_prepare() callback for a file-backed mapping that
 * specifies it.
 *
 * This is called prior to any merge attempt, and updates whitelisted fields
 * that are permitted to be updated by the caller.
 *
 * All but user-defined fields will be pre-populated with original values.
 *
 * Returns 0 on success, or an error code otherwise.
 */
static int call_mmap_prepare(struct mmap_state *map,
		struct vm_area_desc *desc)
{
	const struct vm_area_desc orig_desc = *desc;
	struct file *__safec_nullable file;
	int err;

	__unsafe { file = map->vm_file; }
	if (!file)
		return -EINVAL;

	/* Invoke the hook. */
	err = __safec_vfs_mmap_prepare(file, desc);
	if (err)
		return err;

	/* Update first so file refcount tracked correctly. */
	__safec_sync_desc_vm_file(map, desc);

	/* It's invalid for mmap_prepare hooks to clear vm_ops. */
	if (!__safec_desc_has_vm_ops(desc))
		return -EINVAL;

	err = call_action_prepare(map, desc);
	if (err)
		return err;

	/* Check the caller did nothing crazy. */
	err = mmap_prepare_validate(&orig_desc, desc);
	if (err)
		return err;

	/* Update fields permitted to be changed. */
	map->pgoff = desc->pgoff;
	map->vma_flags = desc->vma_flags;
	map->page_prot = desc->page_prot;
	/* User-defined fields. */
	__safec_sync_desc_ops(map, desc);

	/*
	 * MAP_PRIVATE-/dev/zero mappings are an ancient way of getting
	 * anonymous mappings. Rather than allowing these mappings to be odd
	 * outliers, simply make them truly anonymous.
	 */
	__unsafe { file = map->vm_file; }
	if (file && map_is_private(map) && file_is_dev_zero(file))
		map_set_anon(map);

	return 0;
}

static void set_vma_user_defined_fields(struct vm_area_struct *vma,
		struct mmap_state *map)
{
	vma->vm_ops = map->vm_ops;
	vma->vm_private_data = map->vm_private_data;
}

/*
 * Are we guaranteed no driver can change state such as to preclude KSM merging?
 * If so, let's set the KSM mergeable flag early so we don't break VMA merging.
 */
static bool can_set_ksm_flags_early(struct mmap_state *map)
{
	struct file *file;

	__unsafe { file = map->vm_file; }
	/* Anonymous mappings have no driver which can change them. */
	if (!file)
		return true;

	/*
	 * If .mmap_prepare() is specified, then the driver will have already
	 * manipulated state prior to updating KSM flags. So no need to worry
	 * about mmap callbacks modifying VMA flags after the KSM flag has been
	 * updated here, which could otherwise affect KSM eligibility.
	 */
	if (__safec_file_has_mmap_prepare(file))
		return true;

	/* shmem is safe. */
	if (shmem_file(file))
		return true;

	/* Any other .mmap callback is not safe. */
	return false;
}

static void map_put_vm_file(struct mmap_state *map)
{
	/*
	 * An error occurred or the VMA was merged.
	 *
	 * If the file was changed by the driver (which is required to increment
	 * the replacement file's reference count), drop its reference count.
	 *
	 * On error, the caller always drops the original file regardless.
	 */
	__unsafe {
		if (map->vm_file && !map_same_file(map))
			fput(map->vm_file);
	}
}

__unsafe static inline struct vm_area_struct *__safec_nullable
__safec_vma_slot_get(const struct safec_vma_slot *slot)
{
	return __unsafe_forge_single(struct vm_area_struct *__safec_nullable,
				     slot->vma);
}

static unsigned long __mmap_region_mm(struct mm_struct *mm,
		struct file *__safec_nullable file, unsigned long addr,
		unsigned long len, vma_flags_t vma_flags,
		unsigned long pgoff, struct list_head *__safec_nullable uf)
{
	struct safec_vma_slot new_vma = {};
	const bool have_mmap_prepare = __safec_file_has_mmap_prepare(file);
	struct vma_iterator vmi;
	const pgoff_t anon_pgoff = addr >> PAGE_SHIFT;
	struct mmap_state map;
	struct vma_merge_struct vmg;
	struct vm_area_desc desc;
	struct vm_area_struct *__single __safec_nullable vma = NULL;
	bool allocated_new = false;
	int error;

	__safec_vm_area_desc_init(&desc, mm, file);

	__safec_vma_iter_init(&vmi, mm, addr);
	__safec_mmap_state_init(&map, mm, &vmi, addr, len, pgoff, anon_pgoff,
				vma_flags, file);
	map.check_ksm_early = can_set_ksm_flags_early(&map);

	error = __mmap_setup(&map, &desc, uf);
	if (error)
		goto abort_munmap;
	if (have_mmap_prepare)
		error = call_mmap_prepare(&map, &desc);
	if (error)
		goto unacct_error;

	if (map.check_ksm_early)
		update_ksm_flags(&map);

	/* Attempt to merge with adjacent VMAs... */
	if (map.prev || map.next) {
		struct vm_area_struct *__safec_nullable merged;

		__safec_vmg_mmap_state_init(&vmg, &map, /* vma = */ NULL);
		merged = vma_merge_new_range(&vmg);
		if (merged) {
			new_vma.vma = merged;
			goto got_vma;
		}
	}

	/* ...but if we can't, allocate a new VMA. */
	error = __mmap_new_vma(&map, &new_vma, &desc.action);
	if (error)
		goto unacct_error;
	allocated_new = true;

got_vma:
	vma = __safec_vma_slot_get(&new_vma);
	if (!vma)
		return -ENOMEM;

	if (have_mmap_prepare && !map_is_anon(&map) && allocated_new)
		set_vma_user_defined_fields(vma, &map);

	__mmap_complete(&map, vma);

	if (!allocated_new) {
		/* Merged, so need to drop refcount. */
		map_put_vm_file(&map);
	} else if (have_mmap_prepare) {
		error = mmap_action_complete(vma, &desc.action,
					     /*is_compat=*/false);
		if (error)
			return error;
	}

	return addr;

	/* Accounting was done by __mmap_setup(). */
unacct_error:
	if (map.charged)
		vm_unacct_memory(map.charged);
abort_munmap:
	map_put_vm_file(&map);
	vms_abort_munmap_vmas(&map.vms, &map.mas_detach);
	return error;
}

__unsafe static inline unsigned long
__safec_mmap_region_entry(struct file *__safec_nullable file, unsigned long addr,
			  unsigned long len, vma_flags_t vma_flags,
			  unsigned long pgoff, struct list_head *__safec_nullable uf)
{
	return __mmap_region_mm(__safec_current_mm(), file, addr, len,
				vma_flags, pgoff, uf);
}

static unsigned long __mmap_region(struct file *__safec_nullable file, unsigned long addr,
		unsigned long len, vma_flags_t vma_flags,
		unsigned long pgoff, struct list_head *__safec_nullable uf)
{
	return __safec_mmap_region_entry(file, addr, len, vma_flags, pgoff, uf);
}

/**
 * mmap_region() - Actually perform the userland mapping of a VMA into
 * current->mm with known, aligned and overflow-checked @addr and @len, and
 * correctly determined VMA flags @vm_flags and page offset @pgoff.
 *
 * This is an internal memory management function, and should not be used
 * directly.
 *
 * The caller must write-lock current->mm->mmap_lock.
 *
 * @file: If a file-backed mapping, a pointer to the struct file describing the
 * file to be mapped, otherwise NULL.
 * @addr: The page-aligned address at which to perform the mapping.
 * @len: The page-aligned, non-zero, length of the mapping.
 * @vma_flags: The VMA flags which should be applied to the mapping.
 * @pgoff: If @file is specified, the page offset into the file, if not then
 * the virtual page offset in memory of the anonymous mapping.
 * @uf: Optionally, a pointer to a list head used for tracking userfaultfd unmap
 * events.
 *
 * Returns: Either an error, or the address at which the requested mapping has
 * been performed.
 */
static unsigned long mmap_region_mm(struct mm_struct *mm, struct file *file,
			  unsigned long addr, unsigned long len,
			  vma_flags_t vma_flags, unsigned long pgoff,
			  struct list_head *__safec_nullable uf)
{
	unsigned long ret;
	bool writable_file_mapping = false;

	mmap_assert_write_locked(mm);

	/* Check to see if MDWE is applicable. */
	if (map_deny_write_exec(&vma_flags, &vma_flags))
		return -EACCES;

	/* Allow architectures to sanity-check the vm_flags. */
	if (!arch_validate_flags(vma_flags_to_legacy(vma_flags)))
		return -EINVAL;

	/* Map writable and ensure this isn't a sealed memfd. */
	if (file && is_shared_maywrite(&vma_flags)) {
		int error = __safec_file_map_writable(file);

		if (error)
			return error;
		writable_file_mapping = true;
	}

	ret = __mmap_region_mm(mm, file, addr, len, vma_flags, pgoff, uf);

	/* Clear our write mapping regardless of error. */
	if (writable_file_mapping)
		__safec_file_unmap_writable(file);

	validate_mm(mm);
	return ret;
}

__unsafe static inline unsigned long
__safec_mmap_region_pub(struct file *file, unsigned long addr,
			unsigned long len, vma_flags_t vma_flags,
			unsigned long pgoff, struct list_head *__safec_nullable uf)
{
	return mmap_region_mm(__safec_current_mm(), file, addr, len,
			      vma_flags, pgoff, uf);
}

unsigned long mmap_region(struct file *file, unsigned long addr,
			  unsigned long len, vma_flags_t vma_flags,
			  unsigned long pgoff,
			  struct list_head *__safec_nullable uf)
{
	return __safec_mmap_region_pub(file, addr, len, vma_flags, pgoff, uf);
}

/**
 * do_brk_flags() - Increase the brk vma if the flags match.
 * @vmi: The vma iterator
 * @addr: The start address
 * @len: The length of the increase
 * @vma: The vma,
 * @vma_flags: The VMA Flags
 *
 * Extend the brk VMA from addr to addr + len.  If the VMA is NULL or the flags
 * do not match then create a new anonymous VMA.  Eventually we may be able to
 * do some brk-specific accounting here.
 *
 * Returns: %0 on success, or otherwise an error.
 */
static int do_brk_finish(struct mm_struct *mm,
			 const struct safec_vma_slot *slot,
			 unsigned long len, vma_flags_t vma_flags)
{
	struct vm_area_struct *vma = __safec_vma_slot_reborrow(mm, slot);

	perf_event_mmap(vma);
	mm->total_vm += len >> PAGE_SHIFT;
	mm->data_vm += len >> PAGE_SHIFT;
	if (vma_flags_test(&vma_flags, VMA_LOCKED_BIT))
		__safec_mm_add_locked_vm(mm, len >> PAGE_SHIFT);
	if (pgtable_supports_soft_dirty()) {
		vma = __safec_vma_slot_reborrow(mm, slot);
		vma_set_flags(vma, VMA_SOFTDIRTY_BIT);
	}
	return 0;
}

static int do_brk_flags_mm(struct mm_struct *mm, struct vma_iterator *vmi,
		 struct vm_area_struct *__safec_nullable vma,
		 unsigned long addr, unsigned long len, vma_flags_t vma_flags)
{
	const pgoff_t pgoff = addr >> PAGE_SHIFT;
	struct safec_vma_slot out_slot = {};

	/*
	 * Check against address space limits by the changed size
	 * Note: This happens *after* clearing old mappings in some code paths.
	 */
	vma_flags_set_mask(&vma_flags, __safec_vma_data_default_flags());
	vma_flags_set(&vma_flags, VMA_ACCOUNT_BIT);
	vma_flags_set_mask(&vma_flags, mm->def_vma_flags);

	vma_flags = ksm_vma_flags(mm, NULL, vma_flags);
	if (!may_expand_vm(mm, &vma_flags, len >> PAGE_SHIFT))
		return -ENOMEM;

	if (mm->map_count > get_sysctl_max_map_count())
		return -ENOMEM;

	if (security_vm_enough_memory_mm(mm, len >> PAGE_SHIFT))
		return -ENOMEM;

	/*
	 * Expand the existing vma if possible; Note that singular lists do not
	 * occur after forking, so the expand will only happen on new VMAs.
	 */
	if (vma && vma->vm_end == addr) {
		struct vma_merge_struct vmg;

		__safec_vmg_brk_init(&vmg, mm, vmi, addr, addr + len, vma_flags,
				     pgoff, pgoff, vma);

		if (vma_merge_new_range(&vmg)) {
			out_slot.vma = vma;
			return do_brk_finish(mm, &out_slot, len, vma_flags);
		} else if (vmg_nomem(&vmg)) {
			goto unacct_fail;
		}
	}

	if (vma)
		vma_iter_next_range(vmi);
	/* create a vma struct for an anonymous mapping */
	vma = vm_area_alloc(mm);
	if (!vma)
		goto unacct_fail;

	vma_set_anonymous(vma);
	vma_set_range(vma, addr, addr + len, pgoff, pgoff);
	vma->flags = vma_flags;
	vma->vm_page_prot = vm_get_page_prot(vma_flags_to_legacy(vma_flags));
	vma_start_write(vma);
	if (vma_iter_store_gfp(vmi, vma, GFP_KERNEL))
		goto mas_store_fail;

	mm->map_count++;
	validate_mm(mm);
	out_slot.vma = vma;
	return do_brk_finish(mm, &out_slot, len, vma_flags);

mas_store_fail:
	vm_area_free(vma);
unacct_fail:
	vm_unacct_memory(len >> PAGE_SHIFT);
	return -ENOMEM;
}

__unsafe static inline int
__safec_do_brk_flags_entry(struct vma_iterator *vmi,
			   struct vm_area_struct *__safec_nullable vma,
			   unsigned long addr, unsigned long len,
			   vma_flags_t vma_flags)
{
	return do_brk_flags_mm(__safec_current_mm(), vmi, vma, addr, len,
			       vma_flags);
}

int do_brk_flags(struct vma_iterator *vmi, struct vm_area_struct *__safec_nullable vma,
		 unsigned long addr, unsigned long len, vma_flags_t vma_flags)
{
	return __safec_do_brk_flags_entry(vmi, vma, addr, len, vma_flags);
}

/**
 * unmapped_area() - Find an area between the low_limit and the high_limit with
 * the correct alignment and offset, all from @info. Note: current->mm is used
 * for the search.
 *
 * @info: The unmapped area information including the range [low_limit -
 * high_limit), the alignment offset and mask.
 *
 * Return: A memory address or -ENOMEM.
 */
static unsigned long unmapped_area_mm(struct mm_struct *mm,
				      struct vm_unmapped_area_info *info)
{
	unsigned long length, gap;
	unsigned long low_limit, high_limit;
	struct vm_area_struct *tmp;
	struct vma_iterator vmi;

	__safec_vma_iter_init(&vmi, mm, 0);

	/* Adjust search length to account for worst case alignment overhead */
	length = info->length + info->align_mask + info->start_gap;
	if (length < info->length)
		return -ENOMEM;

	low_limit = info->low_limit;
	if (low_limit < mmap_min_addr)
		low_limit = mmap_min_addr;
	high_limit = info->high_limit;
retry:
	if (vma_iter_area_lowest(&vmi, low_limit, high_limit, length))
		return -ENOMEM;

	/*
	 * Adjust for the gap first so it doesn't interfere with the later
	 * alignment. The first step is the minimum needed to fulfill the start
	 * gap, the next step is the minimum to align that. It is the minimum
	 * needed to fulfill both.
	 */
	gap = vma_iter_addr(&vmi) + info->start_gap;
	gap += (info->align_offset - gap) & info->align_mask;
	tmp = vma_next(&vmi);
	/* Avoid prev check if possible */
	if (tmp && vma_test_any_mask(tmp, VMA_STARTGAP_FLAGS)) {
		if (vm_start_gap(tmp) < gap + length - 1) {
			low_limit = tmp->vm_end;
			vma_iter_reset(&vmi);
			goto retry;
		}
	} else {
		tmp = vma_prev(&vmi);
		if (tmp && vm_end_gap(tmp) > gap) {
			low_limit = vm_end_gap(tmp);
			vma_iter_reset(&vmi);
			goto retry;
		}
	}

	return gap;
}

__unsafe static inline unsigned long
__safec_unmapped_area_entry(struct vm_unmapped_area_info *info)
{
	return unmapped_area_mm(__safec_current_mm(), info);
}

unsigned long unmapped_area(struct vm_unmapped_area_info *info)
{
	return __safec_unmapped_area_entry(info);
}

/**
 * unmapped_area_topdown() - Find an area between the low_limit and the
 * high_limit with the correct alignment and offset at the highest available
 * address, all from @info. Note: current->mm is used for the search.
 *
 * @info: The unmapped area information including the range [low_limit -
 * high_limit), the alignment offset and mask.
 *
 * Return: A memory address or -ENOMEM.
 */
static unsigned long unmapped_area_topdown_mm(struct mm_struct *mm,
					      struct vm_unmapped_area_info *info)
{
	unsigned long length, gap, gap_end;
	unsigned long low_limit, high_limit;
	struct vm_area_struct *tmp;
	struct vma_iterator vmi;

	__safec_vma_iter_init(&vmi, mm, 0);

	/* Adjust search length to account for worst case alignment overhead */
	length = info->length + info->align_mask + info->start_gap;
	if (length < info->length)
		return -ENOMEM;

	low_limit = info->low_limit;
	if (low_limit < mmap_min_addr)
		low_limit = mmap_min_addr;
	high_limit = info->high_limit;
retry:
	if (vma_iter_area_highest(&vmi, low_limit, high_limit, length))
		return -ENOMEM;

	gap = vma_iter_end(&vmi) - info->length;
	gap -= (gap - info->align_offset) & info->align_mask;
	gap_end = vma_iter_end(&vmi);
	tmp = vma_next(&vmi);
	 /* Avoid prev check if possible */
	if (tmp && vma_test_any_mask(tmp, VMA_STARTGAP_FLAGS)) {
		if (vm_start_gap(tmp) < gap_end) {
			high_limit = vm_start_gap(tmp);
			vma_iter_reset(&vmi);
			goto retry;
		}
	} else {
		tmp = vma_prev(&vmi);
		if (tmp && vm_end_gap(tmp) > gap) {
			high_limit = tmp->vm_start;
			vma_iter_reset(&vmi);
			goto retry;
		}
	}

	return gap;
}

__unsafe static inline unsigned long
__safec_unmapped_area_topdown_entry(struct vm_unmapped_area_info *info)
{
	return unmapped_area_topdown_mm(__safec_current_mm(), info);
}

unsigned long unmapped_area_topdown(struct vm_unmapped_area_info *info)
{
	return __safec_unmapped_area_topdown_entry(info);
}

/*
 * Verify that the stack growth is acceptable and
 * update accounting. This is shared with both the
 * grow-up and grow-down cases.
 */
static int acct_stack_growth(struct vm_area_struct *vma,
			     unsigned long size, unsigned long grow)
{
	struct mm_struct *mm;
	unsigned long new_start;

	__unsafe { mm = vma->vm_mm; }

	/* address space limit tests */
	if (!may_expand_vm(mm, &vma->flags, grow))
		return -ENOMEM;

	/* Stack limit test */
	if (size > rlimit(RLIMIT_STACK))
		return -ENOMEM;

	/* mlock limit tests */
	if (!mlock_future_ok(mm, vma_test(vma, VMA_LOCKED_BIT),
			     grow << PAGE_SHIFT))
		return -ENOMEM;

	/* Check to ensure the stack will not grow into a hugetlb-only region */
	new_start = vma->vm_end - size;
#ifdef CONFIG_STACK_GROWSUP
	if (vma_test(vma, VMA_GROWSUP_BIT))
		new_start = vma->vm_start;
#endif
	__unsafe {
		if (is_hugepage_only_range(vma->vm_mm, new_start, size))
			return -EFAULT;
	}

	/*
	 * Overcommit..  This must be the final test, as it will
	 * update security statistics.
	 */
	if (vma_test(vma, VMA_ACCOUNT_BIT) &&
	    security_vm_enough_memory_mm(mm, grow))
		return -ENOMEM;

	return 0;
}

#ifdef CONFIG_STACK_GROWSUP
/*
 * PA-RISC uses this for its stack.
 * vma is the last one with address > vma->vm_end.  Have to extend vma.
 */
int expand_upwards(struct vm_area_struct *vma, unsigned long address)
{
	struct mm_struct *mm = vma->vm_mm;
	struct vm_area_struct *next;
	unsigned long gap_addr;
	int error = 0;
	VMA_ITERATOR(vmi, mm, vma->vm_start);

	if (!vma_test(vma, VMA_GROWSUP_BIT))
		return -EFAULT;

	mmap_assert_write_locked(mm);

	/* Guard against exceeding limits of the address space. */
	address &= PAGE_MASK;
	if (address >= (TASK_SIZE & PAGE_MASK))
		return -ENOMEM;
	address += PAGE_SIZE;

	/* Enforce stack_guard_gap */
	gap_addr = address + stack_guard_gap;

	/* Guard against overflow */
	if (gap_addr < address || gap_addr > TASK_SIZE)
		gap_addr = TASK_SIZE;

	next = find_vma_intersection(mm, vma->vm_end, gap_addr);
	if (next && vma_is_accessible(next)) {
		if (!vma_test(next, VMA_GROWSUP_BIT))
			return -ENOMEM;
		/* Check that both stack segments have the same anon rmap? */
	}

	if (next)
		vma_iter_prev_range_limit(&vmi, address);

	vma_iter_config(&vmi, vma->vm_start, address);
	if (vma_iter_prealloc(&vmi, vma))
		return -ENOMEM;

	/* We must make sure the anon rmap is allocated. */
	if (unlikely(anon_vma_prepare(vma))) {
		vma_iter_free(&vmi);
		return -ENOMEM;
	}

	/* Lock the VMA before expanding to prevent concurrent page faults */
	vma_start_write(vma);
	/* We update the anon VMA tree. */
	anon_vma_lock_write(vma->anon_vma);

	/* Somebody else might have raced and expanded it already */
	if (address > vma->vm_end) {
		const unsigned long size = address - vma->vm_start;
		const unsigned long grow = (address - vma->vm_end) >> PAGE_SHIFT;
		const pgoff_t pgoff = vma_start_pgoff(vma);

		error = -ENOMEM;
		if (pgoff + (size >> PAGE_SHIFT) >= pgoff) {
			error = acct_stack_growth(vma, size, grow);
			if (!error) {
				if (vma_test(vma, VMA_LOCKED_BIT))
					mm->locked_vm += grow;
				vm_stat_account(mm, vma->vm_flags, grow);
				anon_rmap_tree_pre_update_vma(vma, true);
				vma->vm_end = address;
				/* Overwrite old entry in mtree. */
				vma_iter_store_overwrite(&vmi, vma);
				anon_rmap_tree_post_update_vma(vma, true);

				perf_event_mmap(vma);
			}
		}
	}
	anon_vma_unlock_write(vma->anon_vma);
	vma_iter_free(&vmi);
	validate_mm(mm);
	return error;
}
#endif /* CONFIG_STACK_GROWSUP */

/*
 * vma is the first one with address < vma->vm_start.  Have to extend vma.
 * mmap_lock held for writing.
 */
int expand_downwards(struct vm_area_struct *vma, unsigned long address)
{
	struct mm_struct *mm;
	struct vm_area_struct *prev;
	int error = 0;
	struct vma_iterator vmi;

	__unsafe { mm = vma->vm_mm; }
	__safec_vma_iter_init(&vmi, mm, vma->vm_start);

	if (!vma_test(vma, VMA_GROWSDOWN_BIT))
		return -EFAULT;

	mmap_assert_write_locked(mm);

	address &= PAGE_MASK;
	if (address < mmap_min_addr || address < FIRST_USER_ADDRESS)
		return -EPERM;

	/* Enforce stack_guard_gap */
	prev = vma_prev(&vmi);
	/* Check that both stack segments have the same anon rmap? */
	if (prev) {
		if (!vma_test(prev, VMA_GROWSDOWN_BIT) &&
		    vma_is_accessible(prev) &&
		    (address - prev->vm_end < stack_guard_gap))
			return -ENOMEM;
	}

	if (prev)
		vma_iter_next_range_limit(&vmi, vma->vm_start);

	vma_iter_config(&vmi, address, vma->vm_end);
	if (vma_iter_prealloc(&vmi, vma))
		return -ENOMEM;

	{
		struct anon_vma *__safec_nullable av_maybe;
		struct anon_vma *av;

		/* We must make sure the anon rmap is allocated. */
		if (unlikely(anon_vma_prepare(vma))) {
			vma_iter_free(&vmi);
			return -ENOMEM;
		}
		__unsafe { av_maybe = vma->anon_vma; }
		if (unlikely(!av_maybe)) {
			vma_iter_free(&vmi);
			return -ENOMEM;
		}
		av = av_maybe;

		/* Lock the VMA before expanding to prevent concurrent page faults */
		vma_start_write(vma);
		/* We update the anon VMA tree. */
		anon_vma_lock_write(av);

		/* Somebody else might have raced and expanded it already */
		if (address < vma->vm_start) {
			const unsigned long size = vma->vm_end - address;
			const unsigned long grow = (vma->vm_start - address) >> PAGE_SHIFT;

			error = -ENOMEM;
			if (grow <= vma_start_pgoff(vma)) {
				error = acct_stack_growth(vma, size, grow);
				if (!error) {
					if (vma_test(vma, VMA_LOCKED_BIT))
						__safec_mm_add_locked_vm(mm, grow);
					vm_stat_account(mm, vma->vm_flags, grow);
					anon_rmap_tree_pre_update_vma(vma, false);
					vma->vm_start = address;
					vma_sub_pgoff(vma, grow);
					/* Overwrite old entry in mtree. */
					vma_iter_store_overwrite(&vmi, vma);
					anon_rmap_tree_post_update_vma(vma, false);

					perf_event_mmap(vma);
				}
			}
		}
		anon_vma_unlock_write(av);
	}
	vma_iter_free(&vmi);
	validate_mm(mm);
	return error;
}

static int __vm_munmap_mm(struct mm_struct *mm, unsigned long start,
			  size_t len, bool unlock)
{
	int ret;
	LIST_HEAD(uf);
	struct vma_iterator vmi;

	__safec_vma_iter_init(&vmi, mm, start);

	if (mmap_write_lock_killable(mm))
		return -EINTR;

	ret = do_vmi_munmap(&vmi, mm, start, len, &uf, unlock);
	if (ret || !unlock)
		mmap_write_unlock(mm);

	userfaultfd_unmap_complete(mm, &uf);
	return ret;
}

__unsafe static inline int
__safec_vm_munmap_entry(unsigned long start, size_t len, bool unlock)
{
	return __vm_munmap_mm(__safec_current_mm(), start, len, unlock);
}

int __vm_munmap(unsigned long start, size_t len, bool unlock)
{
	return __safec_vm_munmap_entry(start, len, unlock);
}

/*
 * Insert vm structure into process list sorted by address
 * and into the inode's i_mmap tree if file-backed.
 */
int insert_vm_struct(struct mm_struct *mm, struct vm_area_struct *vma)
{
	unsigned long charged = vma_pages(vma);
	int err;

	if (find_vma_intersection(mm, vma->vm_start, vma->vm_end))
		return -ENOMEM;

	err = mmap_validate_vma_flags(&vma->flags);
	if (err)
		return err;

	if (vma_test(vma, VMA_ACCOUNT_BIT) &&
	     security_vm_enough_memory_mm(mm, charged))
		return -ENOMEM;

	/*
	 * The vm_pgoff of a purely anonymous vma should be irrelevant
	 * until its first write fault, when page's anon rmap and index
	 * are set.  But now set the vm_pgoff it will almost certainly
	 * end up with (unless mremap moves it elsewhere before that
	 * first wfault), so /proc/pid/maps tells a consistent story.
	 *
	 * By setting it to reflect the virtual start address of the
	 * vma, merges and splits can happen in a seamless way, just
	 * using the existing file pgoff checks and manipulations.
	 * Similarly in do_mmap and in do_brk_flags.
	 */
	if (vma_is_anonymous(vma)) {
		WARN_ON_ONCE(vma_has_anon_rmap(vma));
		vma_set_pgoff(vma, vma->vm_start >> PAGE_SHIFT);
	}
	vma_set_anon_pgoff(vma, vma->vm_start >> PAGE_SHIFT);

	if (vma_link(mm, vma)) {
		if (vma_test(vma, VMA_ACCOUNT_BIT))
			vm_unacct_memory(charged);
		return -ENOMEM;
	}

	return 0;
}

/**
 * vma_mmu_pagesize - Default MMU page size granularity for this VMA.
 * @vma: The user mapping.
 *
 * In the common case, the default page size used by the MMU matches the
 * default page size used by the kernel (see vma_kernel_pagesize()). On
 * architectures where it differs, an architecture-specific 'strong' version
 * of this symbol is required.
 *
 * The default MMU page size is not affected by Transparent Huge Pages
 * being in effect, or any usage of larger MMU page sizes (either through
 * architectural huge-page mappings or other explicit/implicit coalescing of
 * virtual ranges performed by the MMU).
 *
 * Return: The default MMU page size granularity for this VMA.
 */
#if !defined(__SAFE_C__) || !defined(CONFIG_X86)
__weak
#endif
unsigned long vma_mmu_pagesize(struct vm_area_struct *vma)
{
	return __safec_vma_kernel_pagesize(vma);
}

static inline int
__safec_insert_vm_struct_slot(struct mm_struct *mm,
			      const struct safec_vma_slot *slot)
{
	__unsafe { return insert_vm_struct(mm, slot->vma); }
}

struct vm_area_struct *__install_special_mapping(
	struct mm_struct *mm,
	unsigned long addr, unsigned long len,
	vm_flags_t vm_flags, void *priv,
	const struct vm_operations_struct *ops)
{
	struct safec_vma_slot slot = {};
	vma_flags_t vma_flags = legacy_to_vma_flags(vm_flags);
	struct vm_area_struct *vma;
	int ret;

	vma = vm_area_alloc(mm);
	if (unlikely(!vma))
		return __safec_vma_err_from_mm(mm, -ENOMEM);

	vma_flags_set_mask(&vma_flags, mm->def_vma_flags);
	vma_flags_set(&vma_flags, VMA_DONTEXPAND_BIT);
	if (pgtable_supports_soft_dirty())
		vma_flags_set(&vma_flags, VMA_SOFTDIRTY_BIT);
	vma_flags_clear_mask(&vma_flags, VMA_LOCKED_MASK);
	vma->flags = vma_flags;
	vma->vm_page_prot = vma_get_page_prot(vma);

	vma->vm_ops = ops;
	vma->vm_private_data = priv;
	vma_set_range(vma, addr, addr + len, 0, addr >> PAGE_SHIFT);

	slot.vma = vma;
	ret = __safec_insert_vm_struct_slot(mm, &slot);
	vma = __safec_vma_slot_reborrow(mm, &slot);
	if (ret)
		goto out;

	vm_stat_account(mm, vma->vm_flags, len >> PAGE_SHIFT);
	vma = __safec_vma_slot_reborrow(mm, &slot);

	perf_event_mmap(vma);

	return vma;

out:
	vm_area_free(vma);
	return __safec_vma_err_from_mm(mm, ret);
}

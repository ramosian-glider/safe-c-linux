// SPDX-License-Identifier: GPL-2.0
/*
 *  Implement mseal() syscall.
 *
 *  Copyright (c) 2023,2024 Google, Inc.
 *
 *  Author: Jeff Xu <jeffxu@chromium.org>
 */

#include <linux/mempolicy.h>
#include <linux/minmax.h>
#include <linux/mman.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/syscalls.h>
#include <linux/sched.h>
#include "internal.h"

#ifdef __SAFE_C__
static __always_inline void
__mseal_vma_iter_init(struct vma_iterator *vmi, struct mm_struct *mm,
		      unsigned long addr)
{
	__unsafe {
		vmi->mas.tree = &mm->mm_mt;
		vmi->mas.index = addr;
		vmi->mas.node = NULL;
		vmi->mas.status = ma_start;
	}
}

__unsafe static __always_inline bool __mseal_current_has_mmap_page_zero(void)
{
	return !!(current->personality & MMAP_PAGE_ZERO);
}

__unsafe static __always_inline void __mseal_warn_seal_zero(int err)
{
	pr_warn_ratelimited("pid=%d, couldn't seal address 0, ret=%d.\n",
			    task_pid_nr(current), err);
}

static __always_inline struct vm_area_struct *__safec_nullable
__mseal_get_prev(struct vm_area_struct *_Unchecked __safec_nullable *pprev)
{
	struct vm_area_struct *__safec_nullable p;

	__unsafe { p = *pprev; }
	return p;
}

static __always_inline void
__mseal_set_prev(struct vm_area_struct *_Unchecked __safec_nullable *pprev,
		 struct vm_area_struct *__safec_nullable vma)
{
	__unsafe { *pprev = vma; }
}

__unsafe static __always_inline bool
__mseal_is_err_vma(const struct vm_area_struct *vma)
{
	return IS_ERR(vma);
}

__unsafe static __always_inline long
__mseal_ptr_err_vma(const struct vm_area_struct *vma)
{
	return PTR_ERR(vma);
}

static __always_inline struct vm_area_struct *
__mseal_vma_modify_flags(struct vm_area_struct *vma,
			 struct vma_iterator *_Unchecked vmi,
			 struct vm_area_struct *__safec_nullable prev,
			 unsigned long start, unsigned long end,
			 vma_flags_t *new_vma_flags)
{
	struct vm_area_struct *res;

	__unsafe {
		res = vma_modify_flags(vmi, prev, vma, start, end,
				       new_vma_flags);
	}
	return res;
}
#endif

static bool range_contains_unmapped(struct mm_struct *mm,
				    unsigned long start, unsigned long end)
{
#ifdef __SAFE_C__
	struct vma_iterator vmi;

	__mseal_vma_iter_init(&vmi, mm, start);
#else
	VMA_ITERATOR(vmi, mm, start);
#endif
	unsigned long prev_end = start;
	struct vm_area_struct *vma;

	for_each_vma_range(vmi, vma, end) {
		if (vma->vm_start > prev_end)
			return true;

		prev_end = vma->vm_end;
	}

	return prev_end < end;
}

static int __mseal_range(struct mm_struct *mm,
			 unsigned long start, unsigned long end)
{
#ifdef __SAFE_C__
	struct vma_iterator vmi;
	struct vm_area_struct *vma;
	struct vm_area_struct *__single _Unchecked __safec_nullable prev = NULL;

	__mseal_vma_iter_init(&vmi, mm, start);
#else
	VMA_ITERATOR(vmi, mm, start);
	struct vm_area_struct *vma, *prev;
#endif

	/* We know there are no gaps so this will be non-NULL. */
	vma = vma_iter_load(&vmi);
	if (unlikely(!vma))
		return -ENOMEM;
#ifdef __SAFE_C__
	if (start > vma->vm_start) {
		__mseal_set_prev(&prev, vma);
		(void)vma_prev(&vmi);
	} else {
		__mseal_set_prev(&prev, vma_prev(&vmi));
	}
#else
	prev = vma_prev(&vmi);
	if (start > vma->vm_start)
		prev = vma;
#endif

	for_each_vma_range(vmi, vma, end) {
		const unsigned long curr_start = max(vma->vm_start, start);
		const unsigned long curr_end = min(vma->vm_end, end);

		if (!vma_test(vma, VMA_SEALED_BIT)) {
			vma_flags_t vma_flags = vma->flags;

			vma_flags_set(&vma_flags, VMA_SEALED_BIT);

#ifdef __SAFE_C__
			vma = __mseal_vma_modify_flags(vma, &vmi,
					       __mseal_get_prev(&prev),
					       curr_start, curr_end,
					       &vma_flags);
			if (__mseal_is_err_vma(vma))
				return __mseal_ptr_err_vma(vma);
#else
			vma = vma_modify_flags(&vmi, prev, vma, curr_start,
					       curr_end, &vma_flags);
			if (IS_ERR(vma))
				return PTR_ERR(vma);
#endif
			vma_start_write(vma);
			vma_set_flags(vma, VMA_SEALED_BIT);
		}

#ifdef __SAFE_C__
		__mseal_set_prev(&prev, vma);
#else
		prev = vma;
#endif
	}

	return 0;
}

static int mseal_range_mm(struct mm_struct *mm,
			  unsigned long start, unsigned long end)
{
	int err;

	err = mmap_write_lock_killable(mm);
	if (err)
		return err;
	if (range_contains_unmapped(mm, start, end))
		err = -ENOMEM;
	else
		err = __mseal_range(mm, start, end);
	mmap_write_unlock(mm);
	return err;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
__mseal_enter(unsigned long start, unsigned long end)
{
	return mseal_range_mm(__safec_current_mm(), start, end);
}
#endif

static int mseal_range(unsigned long start, unsigned long end)
{
#ifdef __SAFE_C__
	return __mseal_enter(start, end);
#else
	return mseal_range_mm(__safec_current_mm(), start, end);
#endif
}

/**
 * mseal_mmap_page_zero() - If the MMAP_PAGE_ZERO personality is set, mseal()
 * the page mapped at address zero.
 */
void mseal_mmap_page_zero(void)
{
	int err;

#ifdef __SAFE_C__
	if (WARN_ON_ONCE(!__mseal_current_has_mmap_page_zero()))
#else
	if (WARN_ON_ONCE(!(current->personality & MMAP_PAGE_ZERO)))
#endif
		return;

	err = mseal_range(0, PAGE_SIZE);
	if (err) {
#ifdef __SAFE_C__
		__mseal_warn_seal_zero(err);
#else
		pr_warn_ratelimited("pid=%d, couldn't seal address 0, ret=%d.\n",
				    task_pid_nr(current), err);
#endif
	}
}

/*
 * Seal VMAs in the specified input range to prevent an attacker replacing what
 * is mapped in the range with something else.
 *
 * Disallows:
 * - VMA unmapping, remapping or shrinking.
 * - Overwriting the VMA with another one via mmap(), mremap() or similar.
 * - Alteration of properties via mprotect()/pkey_mprotect().
 * - Destructive madvise() behaviours (like MADV_DONTNEED) on anonymous read-only
 *   ranges.
 *
 * Since unmapped ranges can be mapped at any time, the input range must span
 * mapped ranges only.
 *
 * The flags parameter is currently reserved.
 */
SYSCALL_DEFINE3(mseal, unsigned long, start, size_t, len, unsigned long, flags)
{
	size_t len_aligned;
	unsigned long end;

	/* Verify flags not set. */
	if (flags)
		return -EINVAL;

	start = untagged_addr(start);
	if (!PAGE_ALIGNED(start))
		return -EINVAL;

	len_aligned = PAGE_ALIGN(len);
	/* Check to see whether len was rounded up from small -ve to zero. */
	if (len && !len_aligned)
		return -EINVAL;

	end = start + len_aligned;
	if (end < start)
		return -EINVAL;

	if (end == start)
		return 0;

	return mseal_range(start, end);
}

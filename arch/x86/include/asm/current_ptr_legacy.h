/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_CURRENT_PTR_LEGACY_H
#define _ASM_X86_CURRENT_PTR_LEGACY_H
#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif
DECLARE_PER_CPU_CACHE_HOT(struct task_struct *, current_task);
DECLARE_PER_CPU_CACHE_HOT(struct task_struct * const __percpu_seg_override,
			  const_current_task);
#endif /* _ASM_X86_CURRENT_PTR_LEGACY_H */

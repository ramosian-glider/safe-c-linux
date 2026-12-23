/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_SECTIONS_H
#define _ASM_X86_SECTIONS_H

#include <asm-generic/sections.h>
#include <asm/extable.h>

__unsafe extern char __relocate_kernel_start[], __relocate_kernel_end[];
__unsafe extern char __brk_base[], __brk_limit[];
__unsafe extern char __end_rodata_aligned[];

#if defined(CONFIG_X86_64)
__unsafe extern char __end_rodata_hpage_align[];
#endif

__unsafe extern char __end_of_kernel_reserve[];

__unsafe extern unsigned long _brk_start, _brk_end;

#endif	/* _ASM_X86_SECTIONS_H */

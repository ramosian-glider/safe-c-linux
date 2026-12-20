/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_IRQ_STACK_LEGACY_H
#define _ASM_X86_IRQ_STACK_LEGACY_H
#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif
DECLARE_PER_CPU_CACHE_HOT(struct irq_stack *__safec_nullable, hardirq_stack_ptr);
#endif /* _ASM_X86_IRQ_STACK_LEGACY_H */

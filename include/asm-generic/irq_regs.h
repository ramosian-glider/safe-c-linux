/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Fallback per-CPU frame pointer holder
 *
 * Copyright (C) 2006 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 */

#ifndef _ASM_GENERIC_IRQ_REGS_H
#define _ASM_GENERIC_IRQ_REGS_H

#include <linux/percpu.h>

/*
 * Per-cpu current frame pointer - the location of the last exception frame on
 * the stack
 */
#ifdef __SAFE_C__
DECLARE_PER_CPU(unsigned long, __irq_regs);

__unsafe static inline struct pt_regs *_Static __safec_nullable get_irq_regs(void)
{
	return __unsafe_forge_single(struct pt_regs *__safec_nullable,
				     __this_cpu_read(__irq_regs));
}

__unsafe static inline struct pt_regs *_Static __safec_nullable
set_irq_regs(struct pt_regs *__safec_nullable new_regs)
{
	struct pt_regs *_Static __safec_nullable old_regs;

	old_regs = __unsafe_forge_single(struct pt_regs *__safec_nullable,
					 __this_cpu_read(__irq_regs));
	__this_cpu_write(__irq_regs, (unsigned long)new_regs);
	return old_regs;
}
#else
DECLARE_PER_CPU(struct pt_regs *__safec_nullable, __irq_regs);

static inline struct pt_regs *__safec_nullable get_irq_regs(void)
{
	return __this_cpu_read(__irq_regs);
}

static inline struct pt_regs *__safec_nullable set_irq_regs(struct pt_regs *__safec_nullable new_regs)
{
	struct pt_regs *__safec_nullable old_regs;

	old_regs = __this_cpu_read(__irq_regs);
	__this_cpu_write(__irq_regs, new_regs);
	return old_regs;
}
#endif

#endif /* _ASM_GENERIC_IRQ_REGS_H */

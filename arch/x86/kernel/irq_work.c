// SPDX-License-Identifier: GPL-2.0
/*
 * x86 specific code for irq_work
 *
 * Copyright (C) 2010 Red Hat, Inc., Peter Zijlstra
 */

#include <linux/kernel.h>
#include <linux/irq_work.h>
#include <linux/hardirq.h>
#include <asm/apic.h>
#include <asm/idtentry.h>
#include <asm/trace/irq_vectors.h>
#include <linux/interrupt.h>

#ifdef CONFIG_X86_LOCAL_APIC
#ifdef __SAFE_C__
static void __sysvec_irq_work(struct pt_regs *regs);

__unsafe static __always_inline void instr_sysvec_irq_work(struct pt_regs *regs)
{
	run_sysvec_on_irqstack_cond(__sysvec_irq_work, regs);
}

__visible noinstr void sysvec_irq_work(struct pt_regs *regs)
{
	irqentry_state_t state = irqentry_enter(regs);

	kvm_set_cpu_l1tf_flush_l1d();
	instrumentation_begin();
	instr_sysvec_irq_work(regs);
	instrumentation_end();
	irqentry_exit(regs, state);
}

void fred_sysvec_irq_work(struct pt_regs *regs)
{
	instr_sysvec_irq_work(regs);
}

__unsafe static __always_inline void __safec_inc_irq_work_stat(void)
{
	inc_irq_stat(IRQ_WORK);
}

static noinline void __sysvec_irq_work(struct pt_regs *regs)
#else
DEFINE_IDTENTRY_SYSVEC(sysvec_irq_work)
#endif
{
	apic_eoi();
	trace_irq_work_entry(IRQ_WORK_VECTOR);
#ifdef __SAFE_C__
	__safec_inc_irq_work_stat();
#else
	inc_irq_stat(IRQ_WORK);
#endif
	irq_work_run();
	trace_irq_work_exit(IRQ_WORK_VECTOR);
}

void arch_irq_work_raise(void)
{
	if (!arch_irq_work_has_interrupt())
		return;

	__apic_send_IPI_self(IRQ_WORK_VECTOR);
	apic_wait_icr_idle();
}
#endif

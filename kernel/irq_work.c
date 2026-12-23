// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2010 Red Hat, Inc., Peter Zijlstra
 *
 * Provides a framework for enqueueing and running callbacks from hardirq
 * context. The enqueueing is NMI-safe.
 */

#include <linux/bug.h>
#include <linux/kernel.h>
#include <linux/export.h>
#include <linux/irq_work.h>
#include <linux/percpu.h>
#include <linux/hardirq.h>
#include <linux/irqflags.h>
#include <linux/sched.h>
#include <linux/tick.h>
#include <linux/cpu.h>
#include <linux/notifier.h>
#include <linux/smp.h>
#include <linux/smpboot.h>
#include <asm/processor.h>
#include <linux/kasan.h>

#include <trace/events/ipi.h>

static DEFINE_PER_CPU(struct llist_head, raised_list);
static DEFINE_PER_CPU(struct llist_head, lazy_list);
#ifdef __SAFE_C__
struct safec_irq_workd_box {
	struct task_struct *_Unchecked __safec_nullable tsk;
};
static DEFINE_PER_CPU(struct safec_irq_workd_box, irq_workd);

__unsafe static __always_inline void __safec_wake_irq_workd(void)
{
	struct task_struct *__safec_nullable tsk = __this_cpu_read(irq_workd.tsk);

	if (!llist_empty(this_cpu_ptr(&lazy_list)) && tsk)
		wake_up_process(tsk);
}

__unsafe static __always_inline bool __safec_irq_work_llist_empty(bool lazy)
{
	return llist_empty(lazy ? this_cpu_ptr(&lazy_list) : this_cpu_ptr(&raised_list));
}

__unsafe static __always_inline bool
__safec_irq_work_llist_add(struct irq_work *work, bool lazy)
{
	struct llist_head *list = lazy ? this_cpu_ptr(&lazy_list) : this_cpu_ptr(&raised_list);

	return llist_add(&work->node.llist, list);
}
#else
typedef struct task_struct *__safec_nullable __irq_workd_t;
static DEFINE_PER_CPU(__irq_workd_t, irq_workd);

static inline void __safec_wake_irq_workd(void)
{
	struct task_struct *__safec_nullable tsk = __this_cpu_read(irq_workd);

	if (!llist_empty(this_cpu_ptr(&lazy_list)) && tsk)
		wake_up_process(tsk);
}

#define __safec_irq_work_llist_empty(lazy) \
	llist_empty((lazy) ? this_cpu_ptr(&lazy_list) : this_cpu_ptr(&raised_list))
#define __safec_irq_work_llist_add(work, lazy) \
	llist_add(&(work)->node.llist, (lazy) ? this_cpu_ptr(&lazy_list) : this_cpu_ptr(&raised_list))
#endif

static void wake_irq_workd(void)
{
	__safec_wake_irq_workd();
}

#ifdef CONFIG_SMP
static void irq_work_wake(struct irq_work *entry)
{
	wake_irq_workd();
}

static DEFINE_PER_CPU(struct irq_work, irq_work_wakeup) = {
	.node = { .u_flags = IRQ_WORK_HARD_IRQ },
	.func = irq_work_wake,
	.irqwait = __RCUWAIT_INITIALIZER(irq_work_wakeup.irqwait),
};
#endif

static int irq_workd_should_run(unsigned int cpu)
{
	return !__safec_irq_work_llist_empty(true);
}

/*
 * Claim the entry so that no one else will poke at it.
 */
static bool irq_work_claim(struct irq_work *work)
{
	int oflags;

	oflags = atomic_fetch_or(IRQ_WORK_CLAIMED | CSD_TYPE_IRQ_WORK, &work->node.a_flags);
	/*
	 * If the work is already pending, no need to raise the IPI.
	 * The pairing smp_mb() in irq_work_single() makes sure
	 * everything we did before is visible.
	 */
	if (oflags & IRQ_WORK_PENDING)
		return false;
	return true;
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct irq_work *__safec_arg_to_irq_work(void *arg)
{
	return (struct irq_work *)arg;
}
__unsafe static __always_inline void *__safec_irq_work_to_arg(struct irq_work *work)
{
	return work;
}
#else
#define __safec_arg_to_irq_work(arg) ((struct irq_work *)(arg))
#define __safec_irq_work_to_arg(work) ((void *)(work))
#endif

#if !defined(__SAFE_C__) || !defined(CONFIG_X86_LOCAL_APIC)
void __weak arch_irq_work_raise(void)
{
	/*
	 * Lame architectures will get the timer tick callback
	 */
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline void __safec_trace_ipi_send_cpu(struct irq_work *work)
{
	trace_call__ipi_send_cpu(smp_processor_id(), _RET_IP_, work->func);
}
#else
#define __safec_trace_ipi_send_cpu(work) \
	trace_call__ipi_send_cpu(smp_processor_id(), _RET_IP_, (work)->func)
#endif

static __always_inline void irq_work_raise(struct irq_work *work)
{
	if (trace_ipi_send_cpu_enabled() && arch_irq_work_has_interrupt())
		__safec_trace_ipi_send_cpu(work);

	arch_irq_work_raise();
}

/* Enqueue on current CPU, work must already be claimed and preempt disabled */
static void __irq_work_queue_local(struct irq_work *work)
{
	bool rt_lazy_work = false;
	bool lazy_work = false;
	int work_flags;

	work_flags = atomic_read(&work->node.a_flags);
	if (work_flags & IRQ_WORK_LAZY)
		lazy_work = true;
	else if (IS_ENABLED(CONFIG_PREEMPT_RT) &&
		 !(work_flags & IRQ_WORK_HARD_IRQ))
		rt_lazy_work = true;

	if (!__safec_irq_work_llist_add(work, lazy_work || rt_lazy_work))
		return;

	/* If the work is "lazy", handle it from next tick if any */
	if (!lazy_work || tick_nohz_tick_stopped())
		irq_work_raise(work);
}

/* Enqueue the irq work @work on the current CPU */
bool irq_work_queue(struct irq_work *work)
{
	/* Only queue if not already pending */
	if (!irq_work_claim(work))
		return false;

	/* Queue the entry and raise the IPI if needed. */
	preempt_disable();
	__irq_work_queue_local(work);
#ifdef __SAFE_C__
	__safec_preempt_enable();
#else
	preempt_enable();
#endif

	return true;
}
EXPORT_SYMBOL_GPL(irq_work_queue);

#ifdef CONFIG_SMP
__unsafe static __always_inline struct irq_work *
safec_irq_work_queue_rt_prepare(struct irq_work *work, int cpu)
{
	if (!llist_add(&work->node.llist, &per_cpu(lazy_list, cpu)))
		return NULL;
	return &per_cpu(irq_work_wakeup, cpu);
}
#endif

__unsafe static __always_inline void
safec_kasan_record_aux_stack_work(struct irq_work *work)
{
	kasan_record_aux_stack(work);
}

/*
 * Enqueue the irq_work @work on @cpu unless it's already pending
 * somewhere.
 *
 * Can be re-enqueued while the callback is still in progress.
 */
bool irq_work_queue_on(struct irq_work *work, int cpu)
{
#ifndef CONFIG_SMP
	return irq_work_queue(work);

#else /* CONFIG_SMP: */
	/* All work should have been flushed before going offline */
	WARN_ON_ONCE(cpu_is_offline(cpu));

	/* Only queue if not already pending */
	if (!irq_work_claim(work))
		return false;

	safec_kasan_record_aux_stack_work(work);

	preempt_disable();
	if (cpu != smp_processor_id()) {
		/* Arch remote IPI send/receive backend aren't NMI safe */
		WARN_ON_ONCE(in_nmi());

		/*
		 * On PREEMPT_RT the items which are not marked as
		 * IRQ_WORK_HARD_IRQ are added to the lazy list and a HARD work
		 * item is used on the remote CPU to wake the thread.
		 */
		if (IS_ENABLED(CONFIG_PREEMPT_RT) &&
		    !(atomic_read(&work->node.a_flags) & IRQ_WORK_HARD_IRQ)) {
			work = safec_irq_work_queue_rt_prepare(work, cpu);
			if (!work || !irq_work_claim(work))
				goto out;
		}

		__smp_call_single_queue(cpu, &work->node.llist);
	} else {
		__irq_work_queue_local(work);
	}
out:
	preempt_enable();

	return true;
#endif /* CONFIG_SMP */
}

bool irq_work_needs_cpu(void)
{
	if (__safec_irq_work_llist_empty(false) || arch_irq_work_has_interrupt())
		if (__safec_irq_work_llist_empty(true))
			return false;

	/* All work should have been flushed before going offline */
	WARN_ON_ONCE(cpu_is_offline(smp_processor_id()));

	return true;
}

void irq_work_single(void *arg)
{
	struct irq_work *work = __safec_arg_to_irq_work(arg);
	int flags;

	/*
	 * Clear the PENDING bit, after this point the @work can be re-used.
	 * The PENDING bit acts as a lock, and we own it, so we can clear it
	 * without atomic ops.
	 */
	flags = atomic_read(&work->node.a_flags);
	flags &= ~IRQ_WORK_PENDING;
	atomic_set(&work->node.a_flags, flags);

	/*
	 * See irq_work_claim().
	 */
	smp_mb();

	lockdep_irq_work_enter(flags);
	work->func(work);
	lockdep_irq_work_exit(flags);

	/*
	 * Clear the BUSY bit, if set, and return to the free state if no-one
	 * else claimed it meanwhile.
	 */
	(void)atomic_cmpxchg(&work->node.a_flags, flags, flags & ~IRQ_WORK_BUSY);

	if ((IS_ENABLED(CONFIG_PREEMPT_RT) && !irq_work_is_hard(work)) ||
	    !arch_irq_work_has_interrupt())
		rcuwait_wake_up(&work->irqwait);
}

__unsafe static void irq_work_run_list(struct llist_head *list)
{
	struct irq_work *work, *tmp;
	struct llist_node *llnode;

	/*
	 * On PREEMPT_RT IRQ-work which is not marked as HARD will be processed
	 * in a per-CPU thread in preemptible context. Only the items which are
	 * marked as IRQ_WORK_HARD_IRQ will be processed in hardirq context.
	 */
	BUG_ON(!irqs_disabled() && !IS_ENABLED(CONFIG_PREEMPT_RT));

	if (llist_empty(list))
		return;

	llnode = llist_del_all(list);
	llist_for_each_entry_safe(work, tmp, llnode, node.llist)
		irq_work_single(__safec_irq_work_to_arg(work));
}

#ifdef __SAFE_C__
__unsafe static __always_inline void __safec_run_this_cpu_list(bool lazy)
{
	irq_work_run_list(lazy ? this_cpu_ptr(&lazy_list) : this_cpu_ptr(&raised_list));
}

__unsafe static __always_inline void __safec_run_cpu_lazy_list(unsigned int cpu)
{
	irq_work_run_list(per_cpu_ptr(&lazy_list, cpu));
}

__unsafe static __always_inline void __safec_irq_workd_sched_fifo_low(void)
{
	sched_set_fifo_low(current);
}
#else
#define __safec_run_this_cpu_list(lazy) \
	irq_work_run_list((lazy) ? this_cpu_ptr(&lazy_list) : this_cpu_ptr(&raised_list))
#define __safec_run_cpu_lazy_list(cpu) \
	irq_work_run_list(per_cpu_ptr(&lazy_list, (cpu)))
#define __safec_irq_workd_sched_fifo_low() sched_set_fifo_low(current)
#endif

/* CPU hotplug calls this through smpcfd_dying_cpu() */
void irq_work_run(void)
{
	__safec_run_this_cpu_list(false);
	if (!IS_ENABLED(CONFIG_PREEMPT_RT))
		__safec_run_this_cpu_list(true);
	else
		wake_irq_workd();
}
EXPORT_SYMBOL_GPL(irq_work_run);

void irq_work_run_cpu(unsigned int cpu)
{
	if (WARN_ON_ONCE(!cpumask_test_cpu(cpu, cpu_dying_mask)))
		return;

	if (!IS_ENABLED(CONFIG_PREEMPT_RT))
		return;

	__safec_run_cpu_lazy_list(cpu);
}

void irq_work_tick(void)
{
	if (!__safec_irq_work_llist_empty(false) && !arch_irq_work_has_interrupt())
		__safec_run_this_cpu_list(false);

	if (!IS_ENABLED(CONFIG_PREEMPT_RT))
		__safec_run_this_cpu_list(true);
	else
		wake_irq_workd();
}

/*
 * Synchronize against the irq_work @entry, ensures the entry is not
 * currently in use.
 */
void irq_work_sync(struct irq_work *work)
{
	lockdep_assert_irqs_enabled();
	might_sleep();

	if ((IS_ENABLED(CONFIG_PREEMPT_RT) && !irq_work_is_hard(work)) ||
	    !arch_irq_work_has_interrupt()) {
		rcuwait_wait_event(&work->irqwait, !irq_work_is_busy(work),
				   TASK_UNINTERRUPTIBLE);
		/*
		 * Ensure irq_work_single() does not access @work
		 * after removing IRQ_WORK_BUSY. It is always
		 * accessed within a RCU-read section.
		 */
		synchronize_rcu();
		return;
	}

	while (irq_work_is_busy(work))
		cpu_relax();
}
EXPORT_SYMBOL_GPL(irq_work_sync);

static void run_irq_workd(unsigned int cpu)
{
	rcu_read_lock();
	__safec_run_this_cpu_list(true);
	rcu_read_unlock();
}

static void irq_workd_setup(unsigned int cpu)
{
	__safec_irq_workd_sched_fifo_low();
}

__unsafe static struct smp_hotplug_thread irqwork_threads = {
#ifdef __SAFE_C__
	.store                  = NULL,
#else
	.store                  = &irq_workd,
#endif
	.setup			= irq_workd_setup,
	.thread_should_run      = irq_workd_should_run,
	.thread_fn              = run_irq_workd,
	.thread_comm            = "irq_work/%u",
};

#ifdef __SAFE_C__
__unsafe static __always_inline void __safec_register_irqwork_threads(void)
{
	irqwork_threads.store =
		(struct task_struct *__safec_nullable __percpu *)&irq_workd;
	BUG_ON(smpboot_register_percpu_thread(&irqwork_threads));
}
#else
#define __safec_register_irqwork_threads() \
	BUG_ON(smpboot_register_percpu_thread(&irqwork_threads))
#endif

static __init int irq_work_init_threads(void)
{
	if (IS_ENABLED(CONFIG_PREEMPT_RT))
		__safec_register_irqwork_threads();
	return 0;
}
early_initcall(irq_work_init_threads);

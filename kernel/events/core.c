// SPDX-License-Identifier: GPL-2.0
/*
 * Performance events core code:
 *
 *  Copyright (C) 2008 Linutronix GmbH, Thomas Gleixner <tglx@kernel.org>
 *  Copyright (C) 2008-2011 Red Hat, Inc., Ingo Molnar
 *  Copyright (C) 2008-2011 Red Hat, Inc., Peter Zijlstra
 *  Copyright  ©  2009 Paul Mackerras, IBM Corp. <paulus@au1.ibm.com>
 */

#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/cpu.h>
#include <linux/smp.h>
#include <linux/idr.h>
#include <linux/file.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/hash.h>
#include <linux/tick.h>
#include <linux/sysfs.h>
#include <linux/dcache.h>
#include <linux/percpu.h>
#include <linux/ptrace.h>
#include <linux/reboot.h>
#include <linux/vmstat.h>
#include <linux/device.h>
#include <linux/export.h>
#include <linux/vmalloc.h>
#include <linux/hardirq.h>
#include <linux/hugetlb.h>
#include <linux/rculist.h>
#include <linux/uaccess.h>
#include <linux/syscalls.h>
#include <linux/anon_inodes.h>
#include <linux/kernel_stat.h>
#include <linux/cgroup.h>
#include <linux/perf_event.h>
#include <linux/trace_events.h>
#include <linux/hw_breakpoint.h>
#include <linux/mm_types.h>
#include <linux/module.h>
#include <linux/mman.h>
#include <linux/compat.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/namei.h>
#include <linux/parser.h>
#include <linux/sched/clock.h>
#include <linux/sched/mm.h>
#include <linux/proc_ns.h>
#include <linux/mount.h>
#include <linux/highmem.h>
#include <linux/pgtable.h>
#include <linux/buildid.h>
#include <linux/task_work.h>
#include <linux/percpu-rwsem.h>
#include <linux/unwind_deferred.h>
#include <linux/kvm_types.h>
#include <linux/seq_file.h>

#include "internal.h"

#include <asm/irq_regs.h>

#ifndef __SAFE_C__
#ifndef _View
#define _View
#endif
#ifndef _Capability
#define _Capability(x)
#define _Guarded_by(x)
#define _Requires(x)
#define _Acquires(x)
#define _Releases(x)
#endif
#endif

#ifdef __SAFE_C__
static __always_inline int safec_srcu_read_lock(struct srcu_struct *sp)
{
	return srcu_read_lock(sp);
}

static __always_inline void safec_srcu_read_unlock(struct srcu_struct *sp, int idx)
{
	srcu_read_unlock(sp, idx);
}

__unsafe static __always_inline int
safec_perf_ctl_dointvec(const struct ctl_table *table, int write,
			void *buffer, size_t *lenp, loff_t *ppos, int *valp)
{
	struct ctl_table t = *table;

	t.data = valp;
	return proc_dointvec(&t, write, buffer, lenp, ppos);
}

__unsafe static __always_inline int
safec_perf_ctl_dointvec_minmax(const struct ctl_table *table, int write,
			       void *buffer, size_t *lenp, loff_t *ppos,
			       int *valp)
{
	struct ctl_table t = *table;

	t.data = valp;
	return proc_dointvec_minmax(&t, write, buffer, lenp, ppos);
}
#else
static inline int safec_srcu_read_lock(struct srcu_struct *sp)
{
	return srcu_read_lock(sp);
}

static inline void safec_srcu_read_unlock(struct srcu_struct *sp, int idx)
{
	srcu_read_unlock(sp, idx);
}

static inline int
safec_perf_ctl_dointvec(const struct ctl_table *table, int write,
			void *buffer, size_t *lenp, loff_t *ppos, int *valp)
{
	struct ctl_table t = *table;

	t.data = valp;
	return proc_dointvec(&t, write, buffer, lenp, ppos);
}

static inline int
safec_perf_ctl_dointvec_minmax(const struct ctl_table *table, int write,
			       void *buffer, size_t *lenp, loff_t *ppos,
			       int *valp)
{
	struct ctl_table t = *table;

	t.data = valp;
	return proc_dointvec_minmax(&t, write, buffer, lenp, ppos);
}
#endif

static inline int safec_atomic_read(const _Atomic int *p)
{
	return __c11_atomic_load(p, __ATOMIC_RELAXED);
}

static inline void safec_atomic_inc(_Atomic int *p)
{
	(void)__c11_atomic_fetch_add(p, 1, __ATOMIC_RELAXED);
}

static inline void safec_atomic_dec(_Atomic int *p)
{
	(void)__c11_atomic_fetch_sub(p, 1, __ATOMIC_RELAXED);
}

static inline bool safec_atomic_dec_and_test(_Atomic int *p)
{
	return __c11_atomic_fetch_sub(p, 1, __ATOMIC_SEQ_CST) == 1;
}

static inline int safec_atomic_inc_return(_Atomic int *p)
{
	return __c11_atomic_fetch_add(p, 1, __ATOMIC_SEQ_CST) + 1;
}

static inline bool safec_atomic_inc_not_zero(_Atomic int *p)
{
	int c = __c11_atomic_load(p, __ATOMIC_RELAXED);

	do {
		if (unlikely(c == 0))
			return false;
	} while (!__c11_atomic_compare_exchange_weak(p, &c, c + 1,
						     __ATOMIC_SEQ_CST,
						     __ATOMIC_RELAXED));
	return true;
}

static inline bool safec_atomic_add_unless(_Atomic int *p, int a, int u)
{
	int c = __c11_atomic_load(p, __ATOMIC_RELAXED);

	do {
		if (unlikely(c == u))
			return false;
	} while (!__c11_atomic_compare_exchange_weak(p, &c, c + a,
						     __ATOMIC_SEQ_CST,
						     __ATOMIC_RELAXED));
	return true;
}

static inline s64 safec_atomic64_inc_return(_Atomic s64 *p)
{
	return __c11_atomic_fetch_add(p, 1, __ATOMIC_SEQ_CST) + 1;
}

static inline unsigned int safec_ref_read(const _Atomic unsigned int *p)
{
	return __c11_atomic_load(p, __ATOMIC_RELAXED);
}

static inline void safec_ref_set(_Atomic unsigned int *p, unsigned int v)
{
	__c11_atomic_store(p, v, __ATOMIC_RELEASE);
}

static inline bool safec_ref_inc_not_zero(_Atomic unsigned int *p)
{
	unsigned int c = __c11_atomic_load(p, __ATOMIC_RELAXED);

	do {
		if (unlikely(c == 0))
			return false;
	} while (!__c11_atomic_compare_exchange_weak(p, &c, c + 1,
						     __ATOMIC_ACQ_REL,
						     __ATOMIC_RELAXED));
	return true;
}

static inline bool safec_ref_dec_not_one(_Atomic unsigned int *p)
{
	unsigned int c = __c11_atomic_load(p, __ATOMIC_RELAXED);

	do {
		if (unlikely(c <= 1))
			return false;
	} while (!__c11_atomic_compare_exchange_weak(p, &c, c - 1,
						     __ATOMIC_RELEASE,
						     __ATOMIC_RELAXED));
	return true;
}

static inline bool safec_ref_dec_and_test(_Atomic unsigned int *p)
{
	return __c11_atomic_fetch_sub(p, 1, __ATOMIC_ACQ_REL) == 1;
}

typedef int (*remote_function_f)(void *);

struct remote_function_call {
	struct task_struct	*_Unchecked __safec_nullable p;
	remote_function_f	func;
	void			*_Unchecked info;
	int			ret;
};

#ifdef __SAFE_C__
__unsafe static __always_inline struct perf_event_pmu_context *
__safec_event_pmu_ctx(const struct perf_event *event)
{
	return __unsafe_forge_single(struct perf_event_pmu_context *,
				     (unsigned long)event->pmu_ctx);
}

static void remote_function(void *data);

__unsafe static __always_inline struct remote_function_call *
__safec_perf_forge_tfc(void *p)
{
	return __unsafe_forge_single(struct remote_function_call *, p);
}

__unsafe static __always_inline int
__safec_perf_smp_call_tfc(int cpu, struct remote_function_call *data)
{
	return smp_call_function_single(
		cpu, remote_function,
		__unsafe_forge_single(void *, data), 1);
}

static inline bool __safec_perf_is_tombstone(const void *__safec_nullable p)
{
	return (unsigned long)p == (unsigned long)(-1L);
}

static inline bool __safec_perf_is_task_tombstone(const struct task_struct *__safec_nullable p)
{
	return (unsigned long)p == (unsigned long)(-1L);
}

__unsafe static __always_inline void
__safec_perf_set_owner_tombstone(struct perf_event *event)
{
	WRITE_ONCE(event->owner,
		   __unsafe_forge_single(struct task_struct *, (unsigned long)-1L));
}

__unsafe static __always_inline void
__safec_perf_set_ctx_task_tombstone(struct perf_event_context *ctx)
{
	WRITE_ONCE(ctx->task,
		   __unsafe_forge_single(struct task_struct *, (unsigned long)-1L));
}

__unsafe static __always_inline void *
__safec_perf_forge_ptr(const void *__safec_nullable p)
{
	return __unsafe_forge_single(void *, (unsigned long)p);
}

__unsafe static __always_inline void *
__safec_perf_forge_ulong(unsigned long val)
{
	return __unsafe_forge_single(void *, val);
}
#else
#define __safec_perf_is_tombstone(p)	((p) == TASK_TOMBSTONE)
#define __safec_perf_is_task_tombstone(p) ((p) == TASK_TOMBSTONE)
#define __safec_perf_set_owner_tombstone(e) WRITE_ONCE((e)->owner, TASK_TOMBSTONE)
#define __safec_perf_set_ctx_task_tombstone(c) WRITE_ONCE((c)->task, TASK_TOMBSTONE)
#endif

__unsafe static __always_inline void safec_perf_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline ssize_t
safec_sysfs_emit_int(char *buf, int val)
{
	return sysfs_emit(buf, "%d\n", val);
}

__unsafe static __always_inline struct perf_event_context *
safec_event_ctx(const struct perf_event *event)
{
	return event->ctx;
}

__unsafe static __always_inline struct perf_event_context *__safec_nullable
safec_event_ctx_opt(const struct perf_event *event)
{
	return event->ctx;
}

__unsafe static __always_inline struct perf_event_context *
safec_event_ctx_read(const struct perf_event *event)
{
	return READ_ONCE(event->ctx);
}

__unsafe static __always_inline void
safec_event_set_ctx(struct perf_event *event,
		    struct perf_event_context *__safec_nullable ctx)
{
	event->ctx = ctx;
}

__unsafe static __always_inline struct perf_event *__safec_nullable
safec_event_parent(const struct perf_event *event)
{
	return event->parent;
}

__unsafe static __always_inline struct perf_event *
safec_event_leader(const struct perf_event *event)
{
	return event->group_leader;
}

__unsafe static __always_inline void
safec_event_set_leader(struct perf_event *event, struct perf_event *leader)
{
	event->group_leader = leader;
}

__unsafe static __always_inline struct perf_event_pmu_context *__safec_nullable
safec_event_epc(const struct perf_event *event)
{
	return event->pmu_ctx;
}

__unsafe static __always_inline void
safec_event_set_epc(struct perf_event *event,
		    struct perf_event_pmu_context *__safec_nullable epc)
{
	event->pmu_ctx = epc;
}

__unsafe static __always_inline struct pmu *__safec_nullable
safec_event_pmu(const struct perf_event *event)
{
	return event->pmu;
}

__unsafe static __always_inline struct pmu *__safec_nullable
safec_event_pmu_read(const struct perf_event *event)
{
	return READ_ONCE(event->pmu);
}

__unsafe static __always_inline void
safec_event_set_pmu(struct perf_event *event, struct pmu *__safec_nullable pmu)
{
	event->pmu = pmu;
}

__unsafe static __always_inline struct perf_event *__safec_nullable
safec_event_aux(const struct perf_event *event)
{
	return event->aux_event;
}

__unsafe static __always_inline struct perf_buffer *__safec_nullable
safec_event_rb(const struct perf_event *event)
{
	return event->rb;
}

__unsafe static __always_inline struct perf_buffer *__safec_nullable
safec_event_rcu_rb(const struct perf_event *event)
{
	return rcu_dereference(event->rb);
}

__unsafe static __always_inline struct task_struct *__safec_nullable
safec_event_target(const struct perf_event *event)
{
	return event->hw.target;
}

__unsafe static __always_inline void
safec_event_set_target(struct perf_event *event,
		       struct task_struct *__safec_nullable task)
{
	event->hw.target = task;
}

__unsafe static __always_inline struct task_struct *__safec_nullable
safec_event_owner_read(const struct perf_event *event)
{
	return READ_ONCE(event->owner);
}

__unsafe static __always_inline void
safec_event_clear_owner_rel(struct perf_event *event)
{
	smp_store_release(&event->owner, NULL);
}

__unsafe static __always_inline void
safec_event_set_owner_curr(struct perf_event *event)
{
	event->owner = current;
}

__unsafe static __always_inline void
safec_event_copy_clock(struct perf_event *dst, const struct perf_event *src)
{
	dst->clock = src->clock;
}

__unsafe static __always_inline bool
safec_event_same_clock(const struct perf_event *a, const struct perf_event *b)
{
	return a->clock == b->clock;
}

__unsafe static __always_inline void
safec_event_set_clock_fn(struct perf_event *event, u64 (*fn)(void))
{
	event->clock = fn;
}

__unsafe static __always_inline struct perf_addr_filters_head *
safec_event_filters(struct perf_event *event)
{
	return perf_event_addr_filters(event);
}

__unsafe static __always_inline bool
safec_is_sampling_event(const struct perf_event *event)
{
	return is_sampling_event((struct perf_event *)event);
}

__unsafe static __always_inline bool safec_has_aux(const struct perf_event *event)
{
	return has_aux((struct perf_event *)event);
}

__unsafe static __always_inline bool
safec_has_aux_action(const struct perf_event *event)
{
	return has_aux_action((struct perf_event *)event);
}

__unsafe static __always_inline bool
safec_has_addr_filter(const struct perf_event *event)
{
	return has_addr_filter((struct perf_event *)event);
}

__unsafe static __always_inline bool
safec_has_branch_stack(const struct perf_event *event)
{
	return has_branch_stack((struct perf_event *)event);
}

__unsafe static __always_inline void
safec_event_kill_fasync(struct perf_event *event)
{
	kill_fasync(perf_event_fasync(event), SIGIO, event->pending_kill);
}

__unsafe static __always_inline void
safec_sample_save_callchain(struct perf_sample_data *data,
			    struct perf_event *event, struct pt_regs *regs)
{
	perf_sample_save_callchain(data, event, regs);
}

__unsafe static __always_inline u16
safec_sample_data_size(struct perf_sample_data *data, struct perf_event *event)
{
	return perf_sample_data_size(data, event);
}

__unsafe static __always_inline struct task_struct *__safec_nullable
safec_ctx_task(const struct perf_event_context *ctx)
{
	return ctx->task;
}

__unsafe static __always_inline struct task_struct *__safec_nullable
safec_ctx_task_read(const struct perf_event_context *ctx)
{
	return READ_ONCE(ctx->task);
}

__unsafe static __always_inline void
safec_ctx_set_task(struct perf_event_context *ctx,
		   struct task_struct *__safec_nullable task)
{
	WRITE_ONCE(ctx->task, task);
}

__unsafe static __always_inline struct perf_event_context *__safec_nullable
safec_ctx_parent(const struct perf_event_context *ctx)
{
	return ctx->parent_ctx;
}

__unsafe static __always_inline struct perf_event_context *__safec_nullable
safec_ctx_rcu_parent(const struct perf_event_context *ctx)
{
	return rcu_dereference(ctx->parent_ctx);
}

__unsafe static __always_inline void
safec_ctx_set_parent(struct perf_event_context *ctx,
		     struct perf_event_context *__safec_nullable parent)
{
	ctx->parent_ctx = parent;
}

__unsafe static __always_inline struct perf_event_context *__safec_nullable
safec_epc_ctx(const struct perf_event_pmu_context *epc)
{
	return epc->ctx;
}

__unsafe static __always_inline struct pmu *
safec_epc_pmu(const struct perf_event_pmu_context *epc)
{
	return epc->pmu;
}

__unsafe static __always_inline void
safec_perf_output_wakeup(struct perf_output_handle *handle, int wakeup_events)
{
	struct perf_buffer *rb = handle->rb;
	int events = local_inc_return(&rb->events);

	if (events >= wakeup_events) {
		local_sub(wakeup_events, &rb->events);
		local_inc(&rb->wakeup);
	}
}

__unsafe static __always_inline void
safec_event_pmu_list_add(struct perf_event *event)
{
	struct pmu *__safec_nullable cur_pmu = safec_event_pmu(event);

	if (cur_pmu) {
		spin_lock(&cur_pmu->events_lock);
		list_add(&event->pmu_list, &cur_pmu->events);
		spin_unlock(&cur_pmu->events_lock);
	}
}

__unsafe static __always_inline struct file *
safec_perf_event_getfile(struct perf_event *event,
			 const struct file_operations *fops, int f_flags)
{
	return anon_inode_getfile("[perf_event]", fops,
				  __unsafe_forge_single(void *,
							(unsigned long)event),
				  f_flags);
}

__unsafe static __always_inline struct pmu *_Static __safec_nullable
safec_pmu_static(struct pmu *__safec_nullable pmu)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct pmu *_Static, (unsigned long)pmu);
#else
	return pmu;
#endif
}

__unsafe static __always_inline void
safec_pmu_disable_op(struct pmu *pmu)
{
	if (pmu->pmu_disable)
		pmu->pmu_disable(pmu);
}

__unsafe static __always_inline void
safec_pmu_enable_op(struct pmu *pmu)
{
	if (pmu->pmu_enable)
		pmu->pmu_enable(pmu);
}

__unsafe static __always_inline void
safec_pmu_start_op(struct pmu *pmu, struct perf_event *event, int flags)
{
	pmu->start(event, flags);
}

__unsafe static __always_inline void
safec_pmu_stop_op(struct pmu *pmu, struct perf_event *event, int flags)
{
	pmu->stop(event, flags);
}

__unsafe static __always_inline void
safec_pmu_read_op(struct pmu *pmu, struct perf_event *event)
{
	pmu->read(event);
}

__unsafe static __always_inline int
safec_pmu_check_period_op(struct pmu *pmu, struct perf_event *event, u64 val)
{
	return pmu->check_period ? pmu->check_period(event, val) : 0;
}

__unsafe static __always_inline int
safec_pmu_event_idx_op(struct pmu *pmu, struct perf_event *event)
{
	return pmu->event_idx ? pmu->event_idx(event) : 0;
}

__unsafe static __always_inline u64
safec_pmu_snapshot_aux_op(struct pmu *pmu, struct perf_event *event,
			  struct perf_output_handle *handle, unsigned long size)
{
	return pmu->snapshot_aux ? pmu->snapshot_aux(event, handle, size) : 0;
}

__unsafe static __always_inline int
safec_pmu_event_init_op(struct pmu *pmu, struct perf_event *event)
{
	return pmu->event_init(event);
}

__unsafe static __always_inline void
safec_event_destroy_op(struct perf_event *event)
{
	if (event->destroy) {
		event->destroy(event);
		event->destroy = NULL;
	}
}

__unsafe static __always_inline bool safec_pmu_has_unmapped(const struct pmu *pmu)
{
	return pmu->event_unmapped != NULL;
}

__unsafe static __always_inline struct module *__safec_nullable
safec_pmu_module(const struct pmu *pmu)
{
	return pmu->module;
}

__unsafe static __always_inline struct device *__safec_nullable
safec_pmu_dev(const struct pmu *pmu)
{
	return pmu->dev;
}

__unsafe static __always_inline void
safec_pmu_set_null_dev(struct pmu *pmu)
{
	pmu->dev = PMU_NULL_DEV;
}

__unsafe static __always_inline void
safec_event_store_ctx_rel(struct perf_event *event,
			  struct perf_event_context *ctx)
{
	smp_store_release(&event->ctx, ctx);
}

__unsafe static __always_inline void
safec_event_pmu_read_op(struct perf_event *event)
{
	event->pmu->read(event);
}

__unsafe static __always_inline void
safec_event_pmu_start_op(struct perf_event *event, int flags)
{
	event->pmu->start(event, flags);
}

__unsafe static __always_inline void
safec_event_pmu_stop_op(struct perf_event *event, int flags)
{
	event->pmu->stop(event, flags);
}

__unsafe static __always_inline void
safec_event_pmu_del_op(struct perf_event *event, int flags)
{
	event->pmu->del(event, flags);
}

__unsafe static __always_inline void
safec_event_pmu_filters_sync_op(struct perf_event *event)
{
	if (event->pmu->addr_filters_sync)
		event->pmu->addr_filters_sync(event);
}

__unsafe static __always_inline struct pid_namespace *__safec_nullable
safec_event_ns(const struct perf_event *event)
{
	return event->ns;
}

__unsafe static __always_inline bool
safec_event_pmu_aux_match_op(struct perf_event *event,
			     struct perf_event *aux_event)
{
	return event->pmu->aux_output_match &&
	       event->pmu->aux_output_match(aux_event);
}

__unsafe static __always_inline bool
safec_event_target_is_current(const struct perf_event *event)
{
	return event->hw.target == current;
}

__unsafe static __always_inline bool
safec_is_software_event(struct perf_event *event)
{
	return is_software_event(event);
}

__unsafe static __always_inline bool
safec_event_has_fasync(struct perf_event *event)
{
	return *perf_event_fasync(event) != NULL;
}

__unsafe static __always_inline bool
safec_epc_is_active(struct perf_event_pmu_context *epc)
{
	return perf_pmu_ctx_is_active(epc);
}

__unsafe static __always_inline bool
safec_pmu_has_sched_task(const struct pmu *pmu)
{
	return pmu->sched_task != NULL;
}

__unsafe static __always_inline struct pmu *
safec_cpc_pmu(const struct perf_cpu_pmu_context *cpc)
{
	return cpc->epc.pmu;
}

__unsafe static __always_inline struct perf_event_pmu_context *__safec_nullable
safec_cpc_task_epc(const struct perf_cpu_pmu_context *cpc)
{
	return cpc->task_epc;
}

__unsafe static __always_inline void
safec_cpc_set_task_epc(struct perf_cpu_pmu_context *cpc,
		       struct perf_event_pmu_context *__safec_nullable epc)
{
	cpc->task_epc = epc;
}

__unsafe static __always_inline bool
safec_pmu_filter_match(struct pmu *pmu, int cpu)
{
	return pmu->filter && pmu->filter(pmu, cpu);
}

__unsafe static __always_inline void
safec_pmu_txn_start(struct pmu *pmu, unsigned int txn)
{
	if (pmu->start_txn)
		pmu->start_txn(pmu, txn);
}

__unsafe static __always_inline int
safec_pmu_txn_commit(struct pmu *pmu)
{
	return pmu->commit_txn ? pmu->commit_txn(pmu) : 0;
}

__unsafe static __always_inline void
safec_pmu_txn_cancel(struct pmu *pmu)
{
	if (pmu->cancel_txn)
		pmu->cancel_txn(pmu);
}

__unsafe static __always_inline void
safec_cpc_epc_sched_task(struct perf_cpu_pmu_context *cpc,
			 struct task_struct *task, bool sched_in)
{
	cpc->epc.pmu->sched_task(&cpc->epc, task, sched_in);
}

__unsafe static __always_inline void
safec_cpc_sched_task_cb(struct perf_cpu_pmu_context *cpc,
			struct perf_event_pmu_context *epc,
			struct task_struct *task, bool sched_in)
{
	if (cpc->task_epc == epc && cpc->sched_cb_usage &&
	    epc->pmu->sched_task)
		epc->pmu->sched_task(epc, task, sched_in);
}

__unsafe static __always_inline struct perf_cpu_pmu_context *
safec_hrtimer_to_cpc(struct hrtimer *hr)
{
	return container_of(hr, struct perf_cpu_pmu_context, hrtimer);
}

__unsafe static __always_inline struct perf_event_context *
safec_rcu_to_ctx(struct rcu_head *head)
{
	return container_of(head, struct perf_event_context, rcu_head);
}

__unsafe static __always_inline int safec_pkg_id(int cpu)
{
	return topology_physical_package_id(cpu);
}

__unsafe static __always_inline int
safec_event_pmu_add_op(struct perf_event *event, int flags)
{
	return event->pmu->add(event, flags);
}

__unsafe static __always_inline void
safec_event_set_aux(struct perf_event *event,
		    struct perf_event *__safec_nullable aux)
{
	event->aux_event = aux;
}

__unsafe static __always_inline bool
safec_pmu_has_snapshot_aux(const struct pmu *pmu)
{
	return pmu->snapshot_aux != NULL;
}

__unsafe static __always_inline bool
safec_current_ctxp_eq(const struct perf_event_context *ctx)
{
	return current->perf_event_ctxp == ctx;
}

static __always_inline struct perf_event_context *__safec_nullable
safec_task_ctxp(const struct task_struct *task)
{
	__unsafe {
		return task->perf_event_ctxp;
	}
}

__unsafe static __always_inline struct kmem_cache *__safec_nullable
safec_pmu_task_ctx_cache(const struct pmu *pmu)
{
	return pmu->task_ctx_cache;
}

__unsafe static __always_inline void
safec_event_set_owner_null_rel(struct perf_event *event)
{
	smp_store_release(&event->owner, 0);
}

__unsafe static __always_inline void
safec_event_link_to_leader(struct perf_event *event)
{
	struct perf_event *group_leader = event->group_leader;

	group_leader->group_caps &= event->event_caps;
	list_add_tail(&event->sibling_list, &group_leader->sibling_list);
	group_leader->nr_siblings++;
	group_leader->group_generation++;
}

__unsafe static __always_inline void
safec_event_unlink_from_leader(struct perf_event *event)
{
	struct perf_event *leader = event->group_leader;

	list_del_init(&event->sibling_list);
	leader->nr_siblings--;
	leader->group_generation++;
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct perf_event *
safec_perf_forge_event(void *info)
{
	return __unsafe_forge_single(struct perf_event *, info);
}

struct stop_event_data;
__unsafe static __always_inline struct stop_event_data *
safec_perf_forge_stop_data(void *info)
{
	return __unsafe_forge_single(struct stop_event_data *, info);
}

struct perf_read_data;
__unsafe static __always_inline struct perf_read_data *
safec_perf_forge_read_data(void *info)
{
	return __unsafe_forge_single(struct perf_read_data *, info);
}

struct merge_sched_data;
__unsafe static __always_inline struct merge_sched_data *
safec_perf_forge_msd(void *data)
{
	return __unsafe_forge_single(struct merge_sched_data *, data);
}
#endif

__unsafe static __always_inline bool safec_pmu_is_null_dev(const struct pmu *pmu)
{
	return (unsigned long)pmu->dev == (unsigned long)PMU_NULL_DEV;
}

__unsafe static __always_inline struct perf_event_context *__safec_nullable
safec_task_rcu_ctxp(const struct task_struct *task)
{
	return rcu_dereference(task->perf_event_ctxp);
}

__unsafe static __always_inline bool
safec_task_has_ctxp(const struct task_struct *task)
{
	return READ_ONCE(task->perf_event_ctxp) != NULL;
}

__unsafe static __always_inline void
safec_task_init_ctxp(struct task_struct *task,
		     struct perf_event_context *__safec_nullable ctx)
{
	RCU_INIT_POINTER(task->perf_event_ctxp, ctx);
}

__unsafe static __always_inline void
safec_task_assign_ctxp(struct task_struct *task,
		       struct perf_event_context *__safec_nullable ctx)
{
	rcu_assign_pointer(task->perf_event_ctxp, ctx);
}

__unsafe static __always_inline bool
safec_file_has_fops(const struct file *file, const struct file_operations *fops)
{
	return file->f_op == fops;
}

__unsafe static __always_inline struct inode *
safec_file_inode(const struct file *file)
{
	return file_inode(file);
}

__unsafe static __always_inline int
safec_perf_fasync_inode(struct file *filp, struct perf_event *event, int fd, int on)
{
	struct inode *inode = safec_file_inode(filp);
	int retval;

	inode_lock(inode);
	retval = fasync_helper(fd, filp, on, &event->fasync);
	inode_unlock(inode);
	return retval < 0 ? retval : 0;
}

__unsafe static __always_inline void
safec_regs_set(struct perf_regs *pr, struct pt_regs *__safec_nullable regs)
{
	pr->regs = regs;
}

__unsafe static __always_inline void
safec_epc_set_ctx(struct perf_event_pmu_context *epc,
		  struct perf_event_context *__safec_nullable ctx)
{
	epc->ctx = ctx;
}

__unsafe static __always_inline void
safec_epc_set_pmu(struct perf_event_pmu_context *epc, struct pmu *__safec_nullable pmu)
{
	epc->pmu = pmu;
}

__unsafe static __always_inline void
safec_pmu_set_name(struct pmu *pmu, const char *name)
{
	pmu->name = name;
}

static __always_inline struct file *__safec_nullable
safec_vma_file(const struct vm_area_struct *vma)
{
	__unsafe {
		return vma->vm_file;
	}
}

__unsafe static __always_inline bool safec_perf_is_fd_event(const struct fd *f,
							    const struct file_operations *fops)
{
	return !fd_empty(*f) && fd_file(*f)->f_op == fops;
}

__unsafe static __always_inline struct perf_event *__safec_nullable
safec_perf_fd_event(const struct fd *f)
{
	return (struct perf_event *)fd_file(*f)->private_data;
}

static __always_inline void
safec_task_set_ctxp(struct task_struct *task,
		    struct perf_event_context *__safec_nullable ctx)
{
	__unsafe {
		task->perf_event_ctxp = ctx;
	}
}

__unsafe static __always_inline void
safec_perf_mmap_account_mm(struct vm_area_struct *vma, long user_extra, long extra)
{
	struct user_struct *user = current_user();

	atomic_long_add(user_extra, &user->perf_mlock);
	atomic64_add(extra, &vma->vm_mm->pinned_vm);
}

static __always_inline void
safec_perf_mmap_unaccount_mm(struct vm_area_struct *vma, struct perf_buffer *rb)
{
	__unsafe {
		struct user_struct *user = rb->mmap_user;

		atomic_long_sub((perf_data_size(rb) >> PAGE_SHIFT) + 1 - rb->mmap_locked,
				&user->perf_mlock);
		atomic64_sub(rb->mmap_locked, &vma->vm_mm->pinned_vm);
	}
}

__unsafe static __always_inline unsigned long
safec_output_copy_user_uaddr(struct perf_output_handle *handle,
			     unsigned long sp, unsigned long size)
{
	return __output_copy_user(handle, __unsafe_forge_single(const void *, sp), size);
}

__unsafe static __always_inline int
safec_perf_copy_from_user_u64(u64 *val, unsigned long arg)
{
	return copy_from_user(val, __unsafe_forge_single(u64 __user *, arg),
			      sizeof(*val));
}

__unsafe static __always_inline int
safec_perf_copy_to_user_u64(unsigned long arg, const u64 *val)
{
	return copy_to_user(__unsafe_forge_single(void __user *, arg), val,
			    sizeof(*val));
}

static int perf_event_set_filter(struct perf_event *event, void __user *arg);

__unsafe static __always_inline int
safec_perf_ioctl_set_filter(struct perf_event *event, unsigned long arg)
{
	return perf_event_set_filter(event, __unsafe_forge_single(void __user *, arg));
}

__unsafe static __always_inline struct perf_event *__safec_nullable
safec_perf_event_cache_alloc_node(struct kmem_cache *cache, int node)
{
	return __unsafe_forge_single(
		struct perf_event *,
		(unsigned long)kmem_cache_alloc_node(cache, GFP_KERNEL | __GFP_ZERO, node));
}

__unsafe static __always_inline void safec_substring_zero_end(substring_t *s)
{
	*s->to = 0;
}

__unsafe static __always_inline int safec_substring_kstrtoul(const substring_t *s,
							     unsigned long *val)
{
	return kstrtoul(__unsafe_forge_null_terminated(const char *, s->from), 0, val);
}

__unsafe static __always_inline char *_Owned __safec_nullable
safec_match_strdup_owned(const substring_t *s)
{
	return match_strdup(s);
}

static __always_inline void
safec_perf_poll_wait(struct file *file, struct perf_event *event,
		     poll_table *wait)
{
	poll_wait(file, &event->waitq, wait);
}

__unsafe static __always_inline struct perf_event_context *_Static __safec_nullable
safec_curr_task_ctx(void)
{
	return rcu_dereference(current->perf_event_ctxp);
}

__unsafe static __always_inline bool
safec_is_current(const struct task_struct *__safec_nullable p)
{
	return p == current;
}

__unsafe static __always_inline bool safec_current_has_mm(void)
{
	return current->mm != NULL;
}

__unsafe static __always_inline bool safec_current_is_user(void)
{
	return is_user_task(current);
}

__unsafe static __always_inline bool safec_current_is_idle(void)
{
	return is_idle_task(current);
}

__unsafe static __always_inline enum perf_sample_regs_abi safec_current_reg_abi(void)
{
	return perf_reg_abi(current);
}

static u32 perf_event_pid(struct perf_event *event, const struct task_struct *p);
static u32 perf_event_tid(struct perf_event *event, const struct task_struct *p);

__unsafe static __always_inline u32
safec_current_event_pid(struct perf_event *event)
{
	return perf_event_pid(event, current);
}

__unsafe static __always_inline u32
safec_current_event_tid(struct perf_event *event)
{
	return perf_event_tid(event, current);
}

__unsafe static __always_inline void
safec_event_init_ns_from_current(struct perf_event *event)
{
	event->ns = get_pid_ns(task_active_pid_ns(current));
}

#ifdef CONFIG_CGROUP_PERF
__unsafe static __always_inline struct perf_cgroup *_Static __safec_nullable
safec_current_cgroup(struct perf_event_context *ctx)
{
	return perf_cgroup_from_task(current, ctx);
}
#endif

__unsafe static __always_inline void safec_current_perf_mutex_lock(void)
{
	mutex_lock(&current->perf_event_mutex);
}

__unsafe static __always_inline void safec_current_perf_mutex_unlock(void)
{
	mutex_unlock(&current->perf_event_mutex);
}

__unsafe static __always_inline void
safec_current_add_owner_entry(struct perf_event *event)
{
	list_add_tail(&event->owner_entry, &current->perf_event_list);
}

__unsafe static __always_inline int safec_current_get_recursion_context(void)
{
	return get_recursion_context(current->perf_recursion);
}

__unsafe static __always_inline void safec_current_put_recursion_context(int rctx)
{
	put_recursion_context(current->perf_recursion, rctx);
}

__unsafe static __always_inline u32
safec_task_pid_nr(const struct task_struct *p, enum pid_type type,
		  struct pid_namespace *__safec_nullable ns)
{
	u32 nr = __task_pid_nr_ns((struct task_struct *)p, type, ns);

	if (!nr && !pid_alive((struct task_struct *)p))
		nr = -1;
	return nr;
}

__unsafe static __always_inline int
safec_event_pmu_check_period(struct perf_event *event, u64 value)
{
	return event->pmu->check_period ?
		event->pmu->check_period(event, value) : 0;
}

__unsafe static __always_inline void
safec_event_rcu_assign_rb(struct perf_event *event,
			  struct perf_buffer *__safec_nullable rb)
{
	rcu_assign_pointer(event->rb, rb);
}

__unsafe static __always_inline unsigned long
safec_current_perf_mlock(void)
{
	return atomic_long_read(&current_user()->perf_mlock);
}

__unsafe static __always_inline void
safec_perf_send_sig(struct perf_event *event)
{
#ifdef __SAFE_C__
	send_sig_perf(__unsafe_forge_single(void __user *,
					    (unsigned long)event->pending_addr),
		      event->orig_type, event->attr.sig_data);
#else
	send_sig_perf((void __user *)event->pending_addr,
		      event->orig_type, event->attr.sig_data);
#endif
}

__unsafe static __always_inline struct perf_event *
safec_irq_work_to_event(struct irq_work *entry, bool disable)
{
	return disable ?
		container_of(entry, struct perf_event, pending_disable_irq) :
		container_of(entry, struct perf_event, pending_irq);
}

__unsafe static __always_inline struct perf_event *
safec_task_work_to_event(struct callback_head *head)
{
	return container_of(head, struct perf_event, pending_task);
}

__unsafe static __always_inline void
safec_perf_event_put_user_rb_cap(struct perf_buffer *rb, unsigned long size)
{
	struct perf_event_mmap_page *userpg = rb->user_page;

	userpg->cap_bit0_is_deprecated = 1;
	userpg->size = offsetof(struct perf_event_mmap_page, __reserved);
	userpg->data_offset = PAGE_SIZE;
	userpg->data_size = size;
}

static __always_inline void
safec_rb_read_aux_info(const struct perf_buffer *rb, u64 *off, u64 *sz)
{
	__unsafe {
		*off = READ_ONCE(rb->user_page->aux_offset);
		*sz = READ_ONCE(rb->user_page->aux_size);
	}
}

static __always_inline s64
safec_vma_pinned_vm(const struct vm_area_struct *vma)
{
	__unsafe {
		return atomic64_read(&vma->vm_mm->pinned_vm);
	}
}

static __always_inline unsigned long
safec_rb_unaccount_aux_user(const struct perf_buffer *rb)
{
	__unsafe {
		struct user_struct *mmap_user = rb->mmap_user;

		atomic_long_sub(rb->aux_nr_pages - rb->aux_mmap_locked,
				&mmap_user->perf_mlock);
		return rb->aux_mmap_locked;
	}
}

static __always_inline void
safec_vma_unpin_vm(const struct vm_area_struct *vma, unsigned long pages)
{
	__unsafe {
		atomic64_sub(pages, &vma->vm_mm->pinned_vm);
	}
}

__unsafe static __always_inline void safec_preempt_enable(void)
{
	preempt_enable();
}

__unsafe static __always_inline void safec_preempt_enable_notrace(void)
{
	preempt_enable_notrace();
}

__unsafe static __always_inline void
safec_kfree_u64(u64 *_Owned __safec_nullable p)
{
	kfree(p);
}

__unsafe static __always_inline void
safec_kfree_cstr(char *_Owned __safec_nullable p)
{
	kfree(p);
}

__unsafe static __always_inline struct bpf_prog *__safec_nullable
safec_event_prog(const struct perf_event *event)
{
	return event->prog;
}

__unsafe static __always_inline struct pt_regs *
safec_forge_pt_regs(void *data)
{
	return __unsafe_forge_single(struct pt_regs *, data);
}

__unsafe static __always_inline char *_Owned __safec_nullable
safec_kstrdup_unchecked(char *src)
{
	return kstrdup(__unsafe_forge_null_terminated(const char *, src),
		       GFP_KERNEL);
}

__unsafe static __always_inline char *__bidi_indexable
safec_cstr_to_bidi(char *s)
{
	return __unsafe_forge_bidi_indexable(
		char *, s, strlen(__unsafe_forge_null_terminated(const char *, s)) + 1);
}

__unsafe static __always_inline int
safec_match_token(char *s,
#ifdef __SAFE_C__
		  const struct match_token *__indexable table,
		  substring_t *__indexable args
#else
		  const match_table_t table, substring_t args[]
#endif
		 )
{
	return match_token(__unsafe_forge_null_terminated(char *, s), table,
			   args);
}

__unsafe static __always_inline int
safec_kern_path(char *name, unsigned int flags, struct path *path)
{
	return kern_path(__unsafe_forge_null_terminated(const char *, name),
			 flags, path);
}

__unsafe static __always_inline char *
safec_strndup_user(const void __user *arg, long n)
{
	return strndup_user(
		__unsafe_forge_null_terminated(const char __user *, arg), n);
}

__unsafe static __always_inline int
safec_event_pmu_addr_filters_validate(const struct perf_event *event,
				      struct list_head *filters)
{
	return event->pmu->addr_filters_validate ?
		event->pmu->addr_filters_validate(filters) : -EOPNOTSUPP;
}

__unsafe static __always_inline struct perf_event *
safec_hrtimer_to_event(struct hrtimer *hrtimer)
{
	return container_of(hrtimer, struct perf_event, hw.hrtimer);
}

__unsafe static __always_inline struct device *
safec_kobj_to_dev(struct kobject *kobj)
{
	return kobj_to_dev(kobj);
}

__unsafe static __always_inline int
safec_get_uattr_size(const struct perf_event_attr __user *uattr, u32 *size)
{
	return get_user(*size, &uattr->size);
}

__unsafe static __always_inline void
safec_put_uattr_size(struct perf_event_attr __user *uattr, u32 size)
{
	put_user(size, &uattr->size);
}

__unsafe static __always_inline bool
safec_task_ns_capable(struct task_struct *task, int cap)
{
	bool ok;

	rcu_read_lock();
	ok = ns_capable(__task_cred(task)->user_ns, cap);
	rcu_read_unlock();
	return ok;
}

__unsafe static __always_inline unsigned int
safec_hash_regs_ip(struct pt_regs *regs)
{
	return hash32_ptr(__unsafe_forge_single(const void *,
						instruction_pointer(regs))) ?: 1;
}

__unsafe static __always_inline void
safec_perf_sample_data_init(struct perf_sample_data *data, u64 addr, u64 period)
{
	perf_sample_data_init(data, addr, period);
}

__unsafe static __always_inline void
safec_event_set_destroy(struct perf_event *event, void (*fn)(struct perf_event *))
{
	event->destroy = fn;
}

__unsafe static __always_inline bool
safec_filter_is_reg_file(const struct perf_addr_filter *filter)
{
	return filter->path.dentry &&
	       S_ISREG(d_inode(filter->path.dentry)->i_mode);
}

static __always_inline bool
safec_event_has_file_filters(const struct perf_event *event)
{
	return event->addr_filters.nr_file_filters != 0;
}

__unsafe static __always_inline struct perf_addr_filter *__safec_nullable
safec_filter_list_pop(struct list_head *filters)
{
	struct perf_addr_filter *filter;

	filter = list_first_entry_or_null(filters, struct perf_addr_filter,
					   entry);
	if (filter)
		list_del(&filter->entry);
	return filter;
}

__unsafe static __always_inline struct mm_struct *_Owned __safec_nullable
safec_get_task_mm(struct task_struct *task)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct mm_struct *_Owned,
				     (unsigned long)get_task_mm(task));
#else
	return get_task_mm(task);
#endif
}

__unsafe static __always_inline void
safec_mmput(struct mm_struct *_Owned mm)
{
	mmput(mm);
}

__unsafe static __always_inline struct perf_buffer *_Owned
safec_rb_get_owned(struct perf_event *event)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct perf_buffer *_Owned,
				     (unsigned long)ring_buffer_get(event));
#else
	return ring_buffer_get(event);
#endif
}

__unsafe static __always_inline void
safec_rb_put_owned(struct perf_buffer *_Owned rb)
{
	ring_buffer_put(rb);
}

__unsafe static __always_inline bool
safec_event_has_extended_regs(const struct perf_event *event)
{
	return event_has_extended_regs((struct perf_event *)event);
}

__unsafe static __always_inline bool
safec_event_has_any_exclude_flag(const struct perf_event *event)
{
	return event_has_any_exclude_flag((struct perf_event *)event);
}

__unsafe static __always_inline int
safec_in_software_context(const struct perf_event *event)
{
	return in_software_context((struct perf_event *)event);
}

__unsafe static __always_inline void
safec_kfree_filter(struct perf_addr_filter *filter)
{
	kfree(filter);
}

__unsafe static __always_inline void
safec_kfree_cpc(struct perf_cpu_pmu_context *cpc)
{
	kfree(cpc);
}

__unsafe static __always_inline bool
safec_is_write_backward(const struct perf_event *event)
{
	return is_write_backward((struct perf_event *)event);
}

static __always_inline int
safec_down_read_exec_update(struct task_struct *task)
{
	__unsafe {
		return down_read_interruptible(&task->signal->exec_update_lock);
	}
}

static __always_inline void
safec_up_read_exec_update(struct task_struct *task)
{
	__unsafe {
		up_read(&task->signal->exec_update_lock);
	}
}

static __always_inline void
safec_ctx_set_rotate_disable(struct perf_event_context *ctx, int val)
{
	ctx->rotate_disable = val;
}

__unsafe static __always_inline int
safec_alloc_copy_addr_filters(struct perf_event *event,
			      const struct perf_event *__safec_nullable parent,
			      unsigned int nr_filters)
{
	event->addr_filter_ranges = kzalloc_objs(struct perf_addr_filter_range,
						 nr_filters);
	if (!event->addr_filter_ranges)
		return -ENOMEM;

	if (parent) {
		struct perf_addr_filters_head *ifh = perf_event_addr_filters(event);
		size_t bytes = nr_filters * sizeof(struct perf_addr_filter_range);

		raw_spin_lock_irq(&ifh->lock);
		memcpy(__unsafe_forge_bidi_indexable(void *,
						     event->addr_filter_ranges,
						     bytes),
		       __unsafe_forge_bidi_indexable(const void *,
						     parent->addr_filter_ranges,
						     bytes),
		       bytes);
		raw_spin_unlock_irq(&ifh->lock);
	}
	return 0;
}

__unsafe static __always_inline void
safec_output_copy_raw(struct perf_output_handle *handle,
		      struct perf_sample_data *data)
{
	struct perf_raw_record *raw = data->raw;

	if (raw) {
		struct perf_raw_frag *frag = &raw->frag;

		perf_output_put(handle, raw->size);
		do {
			if (frag->copy)
				__output_custom(handle, frag->copy,
						frag->data, frag->size);
			else
				__output_copy(handle, frag->data, frag->size);
			if (perf_raw_frag_last(frag))
				break;
			frag = frag->next;
		} while (1);
		if (frag->pad)
			__output_skip(handle, NULL, frag->pad);
	} else {
		struct {
			u32	size;
			u32	data;
		} raw_empty = {
			.size = sizeof(u32),
			.data = 0,
		};
		perf_output_put(handle, raw_empty);
	}
}

__unsafe static __always_inline bool
safec_event_has_simd_regs(const struct perf_event *event)
{
	return event_has_simd_regs((struct perf_event *)event);
}

__unsafe static __always_inline bool
safec_filter_has_dentry(const struct perf_addr_filter *f)
{
	return f->path.dentry != NULL;
}

__unsafe static __always_inline bool
safec_filter_dentry_inode_eq(const struct perf_addr_filter *f,
			     struct file *file)
{
	return d_inode(f->path.dentry) == file_user_inode(file);
}

__unsafe static __always_inline bool
safec_is_exclusive_pmu(const struct pmu *pmu)
{
	return is_exclusive_pmu((struct pmu *)pmu);
}

__unsafe static __always_inline void
safec_output_copy_callchain(struct perf_output_handle *handle,
			    const struct perf_sample_data *data)
{
	int size = 1;

	size += data->callchain->nr;
	size *= sizeof(u64);
	__output_copy(handle, data->callchain, size);
}

__unsafe static __always_inline bool
safec_perf_regs_has_regs(const struct perf_regs *r)
{
	return r->regs != NULL;
}

__unsafe static __always_inline u64
safec_user_virt_to_phys(u64 virt)
{
	u64 phys_addr = 0;
#ifdef __SAFE_C__
	struct page *__single p;
#else
	struct page *p;
#endif

	pagefault_disable();
	if (get_user_page_fast_only(virt, 0, &p) && p) {
		phys_addr = page_to_phys(p) + virt % PAGE_SIZE;
		put_page(p);
	}
	pagefault_enable();
	return phys_addr;
}

__unsafe static __always_inline u64
safec_ustack_task_size(struct pt_regs *regs)
{
	unsigned long addr = perf_user_stack_pointer(regs);

	if (!addr || addr >= TASK_SIZE)
		return 0;

	return TASK_SIZE - addr;
}

__unsafe static __always_inline u64
safec_kernel_virt_to_phys(u64 virt)
{
	if (virt < TASK_SIZE)
		return 0;

#ifdef __SAFE_C__
	{
		const void *__single vptr = __unsafe_forge_single(const void *, virt);

		if (virt_addr_valid(vptr) &&
		    !(virt >= VMALLOC_START && virt < VMALLOC_END))
			return (u64)virt_to_phys(vptr);
	}
#else
	if (virt_addr_valid((void *)(uintptr_t)virt) &&
	    !(virt >= VMALLOC_START && virt < VMALLOC_END))
		return (u64)virt_to_phys((void *)(uintptr_t)virt);
#endif
	return 0;
}

__unsafe static __always_inline bool
safec_virt_is_user(u64 virt)
{
	return virt < TASK_SIZE;
}

__unsafe static __always_inline u64
safec_read_u64_ptr(const void *p)
{
#ifdef __SAFE_C__
	return *__unsafe_forge_single(const u64 *, p);
#else
	return *((const u64 *)p);
#endif
}

__unsafe static __always_inline void
safec_output_copy_branch_entries(struct perf_output_handle *handle,
				 struct perf_branch_stack *br_stack,
				 size_t size)
{
#ifdef __SAFE_C__
	if (size)
		perf_output_copy(handle,
				 __unsafe_forge_bidi_indexable(
					 struct perf_branch_entry *,
					 br_stack->entries, size),
				 size);
#else
	perf_output_copy(handle, br_stack->entries, size);
#endif
}

#ifdef __SAFE_C__
__unsafe static __always_inline u64 *__bidi_indexable
safec_perf_forge_u64_arr(u64 *p, size_t bytes)
{
	return __unsafe_forge_bidi_indexable(u64 *, p, bytes);
}
#else
#define safec_perf_forge_u64_arr(p, bytes) (p)
#endif

#define DEFINE_SAFEC_LIST_ITER(_name, _type, _member)			\
__unsafe static __always_inline _type *__safec_nullable			\
_name##_first(const struct list_head *head)				\
{									\
	return list_first_entry_or_null((struct list_head *)head, _type, _member); \
}									\
__unsafe static __always_inline _type *__safec_nullable			\
_name##_next(const struct list_head *head, const _type *pos)		\
{									\
	return list_is_last(&pos->_member, head) ?			\
		NULL : list_entry(pos->_member.next, _type, _member);	\
}

#define DEFINE_SAFEC_LIST_ITER_RCU(_name, _type, _member)		\
__unsafe static __always_inline _type *__safec_nullable			\
_name##_rcu_first(const struct list_head *head)				\
{									\
	struct list_head *__single __n = rcu_dereference(list_next_rcu((struct list_head *)head)); \
	return __n == head ? NULL : list_entry(__n, _type, _member);	\
}									\
__unsafe static __always_inline _type *__safec_nullable			\
_name##_rcu_next(const struct list_head *head, const _type *pos)	\
{									\
	struct list_head *__single __n = rcu_dereference(pos->_member.next); \
	return __n == head ? NULL : list_entry(__n, _type, _member);	\
}

#define safec_for_each_entry(_name, _pos, _head)			\
	for ((_pos) = _name##_first(_head); (_pos);			\
	     (_pos) = _name##_next((_head), (_pos)))

#define safec_for_each_entry_safe(_name, _pos, _tmp, _head)		\
	for ((_pos) = _name##_first(_head);				\
	     (_pos) && (((_tmp) = _name##_next((_head), (_pos))), 1);	\
	     (_pos) = (_tmp))

#define safec_for_each_entry_rcu(_name, _pos, _head)			\
	for ((_pos) = _name##_rcu_first(_head); (_pos);			\
	     (_pos) = _name##_rcu_next((_head), (_pos)))

DEFINE_SAFEC_LIST_ITER(safec_evt_list, struct perf_event, event_entry)
DEFINE_SAFEC_LIST_ITER_RCU(safec_evt_list, struct perf_event, event_entry)
DEFINE_SAFEC_LIST_ITER(safec_sib_list, struct perf_event, sibling_list)
DEFINE_SAFEC_LIST_ITER(safec_child_list, struct perf_event, child_list)
DEFINE_SAFEC_LIST_ITER(safec_active_list, struct perf_event, active_list)
DEFINE_SAFEC_LIST_ITER(safec_owner_list, struct perf_event, owner_entry)
DEFINE_SAFEC_LIST_ITER(safec_pmu_ev_list, struct perf_event, pmu_list)
DEFINE_SAFEC_LIST_ITER(safec_mig_list, struct perf_event, migrate_entry)
DEFINE_SAFEC_LIST_ITER_RCU(safec_rb_ev_list, struct perf_event, rb_entry)
DEFINE_SAFEC_LIST_ITER_RCU(safec_sb_ev_list, struct perf_event, sb_list)
DEFINE_SAFEC_LIST_ITER(safec_epc_list, struct perf_event_pmu_context, pmu_ctx_entry)
DEFINE_SAFEC_LIST_ITER(safec_cpc_sched_list, struct perf_cpu_pmu_context, sched_cb_entry)
DEFINE_SAFEC_LIST_ITER(safec_pmu_list, struct pmu, entry)
DEFINE_SAFEC_LIST_ITER_RCU(safec_pmu_list, struct pmu, entry)
DEFINE_SAFEC_LIST_ITER(safec_filter_list, struct perf_addr_filter, entry)

__unsafe static __always_inline struct perf_event *__safec_nullable
safec_sibling_first(struct perf_event *leader)
{
	if (leader->group_leader != leader)
		return NULL;
	return safec_sib_list_first(&leader->sibling_list);
}

static __always_inline struct perf_event *__safec_nullable
safec_sibling_next(const struct perf_event *leader,
		   const struct perf_event *pos)
{
	return safec_sib_list_next(&leader->sibling_list, pos);
}

#define safec_for_each_sibling(_pos, _leader)				\
	for ((_pos) = safec_sibling_first(_leader); (_pos);		\
	     (_pos) = safec_sibling_next((_leader), (_pos)))

__unsafe static __always_inline bool safec_rb_empty(const struct rb_root *root)
{
	return RB_EMPTY_ROOT(root);
}

static __always_inline struct task_struct *__safec_nullable
safec_tfc_task(const struct remote_function_call *tfc)
{
	__unsafe {
		return tfc->p;
	}
}

static __always_inline int
safec_tfc_run(const struct remote_function_call *tfc)
{
	__unsafe {
		return tfc->func(tfc->info);
	}
}

static void remote_function(void *data)
{
#ifdef __SAFE_C__
	struct remote_function_call *__single tfc = __safec_perf_forge_tfc(data);
#else
	struct remote_function_call *tfc = data;
#endif
	struct task_struct *p = safec_tfc_task(tfc);

	if (p) {
		/* -EAGAIN */
		if (task_cpu(p) != smp_processor_id())
			return;

		/*
		 * Now that we're on right CPU with IRQs disabled, we can test
		 * if we hit the right task without races.
		 */

		tfc->ret = -ESRCH; /* No such (running) process */
		if (!safec_is_current(p))
			return;
	}

	tfc->ret = safec_tfc_run(tfc);
}

/**
 * task_function_call - call a function on the cpu on which a task runs
 * @p:		the task to evaluate
 * @func:	the function to be called
 * @info:	the function call argument
 *
 * Calls the function @func when the task is currently running. This might
 * be on the current CPU, which just calls the function directly.  This will
 * retry due to any failures in smp_call_function_single(), such as if the
 * task_cpu() goes offline concurrently.
 *
 * returns @func return value or -ESRCH or -ENXIO when the process isn't running
 */
static int
task_function_call(struct task_struct *p, remote_function_f func, void *info)
{
	struct remote_function_call data = {
		.p	= p,
		.func	= func,
		.info	= info,
		.ret	= -EAGAIN,
	};
	int ret;

	for (;;) {
#ifdef __SAFE_C__
		ret = __safec_perf_smp_call_tfc(task_cpu(p), &data);
#else
		ret = smp_call_function_single(task_cpu(p), remote_function,
					       &data, 1);
#endif
		if (!ret)
			ret = data.ret;

		if (ret != -EAGAIN)
			break;

		cond_resched();
	}

	return ret;
}

/**
 * cpu_function_call - call a function on the cpu
 * @cpu:	target cpu to queue this function
 * @func:	the function to be called
 * @info:	the function call argument
 *
 * Calls the function @func on the remote cpu.
 *
 * returns: @func return value or -ENXIO when the cpu is offline
 */
static int cpu_function_call(int cpu, remote_function_f func, void *info)
{
	struct remote_function_call data = {
		.p	= 0,
		.func	= func,
		.info	= info,
		.ret	= -ENXIO, /* No such CPU */
	};

#ifdef __SAFE_C__
	__safec_perf_smp_call_tfc(cpu, &data);
#else
	smp_call_function_single(cpu, remote_function, &data, 1);
#endif

	return data.ret;
}

enum event_type_t {
	EVENT_FLEXIBLE	= 0x01,
	EVENT_PINNED	= 0x02,
	EVENT_TIME	= 0x04,
	EVENT_FROZEN	= 0x08,
	/* see ctx_resched() for details */
	EVENT_CPU	= 0x10,
	EVENT_CGROUP	= 0x20,

	/*
	 * EVENT_GUEST is set when scheduling in/out events between the host
	 * and a guest with a mediated vPMU.  Among other things, EVENT_GUEST
	 * is used:
	 *
	 * - In for_each_epc() to skip PMUs that don't support events in a
	 *   MEDIATED_VPMU guest, i.e. don't need to be context switched.
	 * - To indicate the start/end point of the events in a guest.  Guest
	 *   running time is deducted for host-only (exclude_guest) events.
	 */
	EVENT_GUEST	= 0x40,
	EVENT_FLAGS	= EVENT_CGROUP | EVENT_GUEST,
	/* compound helpers */
	EVENT_ALL         = EVENT_FLEXIBLE | EVENT_PINNED,
	EVENT_TIME_FROZEN = EVENT_TIME | EVENT_FROZEN,
};

static inline void __perf_ctx_lock(struct perf_event_context *ctx)
{
	raw_spin_lock(&ctx->lock);
	WARN_ON_ONCE(ctx->is_active & EVENT_FROZEN);
}

static void perf_ctx_lock(struct perf_cpu_context *cpuctx,
			  struct perf_event_context *ctx)
{
	__perf_ctx_lock(&cpuctx->ctx);
	if (ctx)
		__perf_ctx_lock(ctx);
}

static inline void __perf_ctx_unlock(struct perf_event_context *ctx)
{
	/*
	 * If ctx_sched_in() didn't again set any ALL flags, clean up
	 * after ctx_sched_out() by clearing is_active.
	 */
	if (ctx->is_active & EVENT_FROZEN) {
		if (!(ctx->is_active & EVENT_ALL))
			ctx->is_active = 0;
		else
			ctx->is_active &= ~EVENT_FROZEN;
	}
	raw_spin_unlock(&ctx->lock);
}

static void perf_ctx_unlock(struct perf_cpu_context *cpuctx,
			    struct perf_event_context *ctx)
{
	if (ctx)
		__perf_ctx_unlock(ctx);
	__perf_ctx_unlock(&cpuctx->ctx);
}

#define TASK_TOMBSTONE ((void *)-1L)

static bool is_kernel_event(struct perf_event *event)
{
	return __safec_perf_is_task_tombstone(safec_event_owner_read(event));
}

static DEFINE_PER_CPU(struct perf_cpu_context, perf_cpu_context);

#ifdef __SAFE_C__
__unsafe static __always_inline struct perf_cpu_context *_Static
perf_this_cpuctx(void)
{
	return this_cpu_ptr(&perf_cpu_context);
}

__unsafe static __always_inline struct perf_cpu_context *_Static
perf_cpu_cpuctx(int cpu)
{
	return per_cpu_ptr(&perf_cpu_context, cpu);
}

__unsafe static __always_inline struct perf_event_context *_Static
__safec_cpuctx_task_ctx(const struct perf_cpu_context *cpuctx)
{
	return __unsafe_forge_single(struct perf_event_context *,
				     (unsigned long)cpuctx->task_ctx);
}

static __always_inline void
safec_cpuctx_set_online(struct perf_cpu_context *cpuctx, int online)
{
	cpuctx->online = online;
}

__unsafe static __always_inline void
safec_cpuctx_set_task_ctx(struct perf_cpu_context *cpuctx,
			  struct perf_event_context *__safec_nullable ctx)
{
	cpuctx->task_ctx = ctx;
}
#else
#define perf_this_cpuctx()	this_cpu_ptr(&perf_cpu_context)
#define perf_cpu_cpuctx(cpu)	per_cpu_ptr(&perf_cpu_context, (cpu))
#define __safec_cpuctx_task_ctx(cpuctx) ((cpuctx)->task_ctx)
#define safec_cpuctx_set_online(cpuctx, val) ((cpuctx)->online = (val))
#define safec_cpuctx_set_task_ctx(cpuctx, val) ((cpuctx)->task_ctx = (val))
#endif

struct perf_event_context *perf_cpu_task_ctx(void)
{
	lockdep_assert_irqs_disabled();
	return __safec_cpuctx_task_ctx(perf_this_cpuctx());
}

/*
 * On task ctx scheduling...
 *
 * When !ctx->nr_events a task context will not be scheduled. This means
 * we can disable the scheduler hooks (for performance) without leaving
 * pending task ctx state.
 *
 * This however results in two special cases:
 *
 *  - removing the last event from a task ctx; this is relatively straight
 *    forward and is done in __perf_remove_from_context.
 *
 *  - adding the first event to a task ctx; this is tricky because we cannot
 *    rely on ctx->is_active and therefore cannot use event_function_call().
 *    See perf_install_in_context().
 *
 * If ctx->nr_events, then ctx->is_active and cpuctx->task_ctx are set.
 */

typedef void (*event_f)(struct perf_event *,
			struct perf_cpu_context *__safec_nullable,
			struct perf_event_context *,
			void *__safec_nullable);

struct event_function_struct {
	struct perf_event *_Unchecked event;
	event_f func;
	void *_Unchecked __safec_nullable data;
};

#ifdef __SAFE_C__
__unsafe static __always_inline struct event_function_struct *
__safec_perf_forge_efs(void *p)
{
	return __unsafe_forge_single(struct event_function_struct *, p);
}

__unsafe static __always_inline int
__safec_perf_cpu_call_ptr(int cpu, remote_function_f func, const void *p)
{
	return cpu_function_call(cpu, func,
				 __unsafe_forge_single(void *, (unsigned long)p));
}

__unsafe static __always_inline int
__safec_perf_cpu_call_pmu(int cpu, remote_function_f func, struct pmu *pmu)
{
	return cpu_function_call(cpu, func,
				 __unsafe_forge_single(void *, (unsigned long)pmu));
}

__unsafe static __always_inline int
__safec_perf_task_call_ptr(struct task_struct *task, remote_function_f func,
			   const void *p)
{
	return task_function_call(task, func,
				  __unsafe_forge_single(void *, (unsigned long)p));
}

__unsafe static __always_inline int
__safec_perf_task_call_event(struct task_struct *task, remote_function_f func,
			     struct perf_event *event)
{
	return task_function_call(task, func,
				  __unsafe_forge_single(void *, (unsigned long)event));
}

__unsafe static __always_inline int
__safec_perf_cpu_call_event(int cpu, remote_function_f func,
			    struct perf_event *event)
{
	return cpu_function_call(cpu, func,
				 __unsafe_forge_single(void *, (unsigned long)event));
}

__unsafe static __always_inline int
__safec_perf_cpu_call_efs(int cpu, remote_function_f func,
			  struct event_function_struct *efs)
{
	return cpu_function_call(cpu, func, efs);
}

__unsafe static __always_inline int
__safec_perf_task_call_efs(struct task_struct *task, remote_function_f func,
			   struct event_function_struct *efs)
{
	return task_function_call(task, func, efs);
}
#endif

static int event_function(void *info)
{
#ifdef __SAFE_C__
	struct event_function_struct *__single efs = __safec_perf_forge_efs(info);
	struct perf_event *event;

	__unsafe {
		event = efs->event;
	}
#else
	struct event_function_struct *efs = info;
	struct perf_event *event = efs->event;
#endif
	struct perf_event_context *ctx = safec_event_ctx(event);
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct perf_event_context *task_ctx = __safec_cpuctx_task_ctx(cpuctx);
	struct task_struct *__safec_nullable ctx_task = safec_ctx_task(ctx);
	int ret = 0;

	lockdep_assert_irqs_disabled();

	perf_ctx_lock(cpuctx, task_ctx);
	/*
	 * Since we do the IPI call without holding ctx->lock things can have
	 * changed, double check we hit the task we set out to hit.
	 */
	if (ctx_task) {
		if (!safec_is_current(ctx_task)) {
			ret = -ESRCH;
			goto unlock;
		}

		/*
		 * We only use event_function_call() on established contexts,
		 * and event_function() is only ever called when active (or
		 * rather, we'll have bailed in task_function_call() or the
		 * above ctx->task != current test), therefore we must have
		 * ctx->is_active here.
		 */
		WARN_ON_ONCE(!ctx->is_active);
		/*
		 * And since we have ctx->is_active, cpuctx->task_ctx must
		 * match.
		 */
		WARN_ON_ONCE(task_ctx != ctx);
	} else {
		WARN_ON_ONCE(&cpuctx->ctx != ctx);
	}

	__unsafe {
		efs->func(event, cpuctx, ctx, efs->data);
	}
unlock:
	perf_ctx_unlock(cpuctx, task_ctx);

	return ret;
}

__unsafe static __always_inline void
safec_call_event_f(event_f func, struct perf_event *event,
		   struct perf_cpu_context *__safec_nullable cpuctx,
		   void *__safec_nullable data)
{
	func(event, cpuctx, safec_event_ctx(event), data);
}

static void event_function_call(struct perf_event *event, event_f func,
				void *__safec_nullable data)
{
	struct perf_event_context *ctx = safec_event_ctx(event);
	struct task_struct *__safec_nullable task = safec_ctx_task_read(ctx); /* verified in event_function */
	struct perf_cpu_context *cpuctx;
	struct event_function_struct efs = {
		.event = event,
		.func = func,
		.data = data,
	};

	if (!safec_event_parent(event)) {
		/*
		 * If this is a !child event, we must hold ctx::mutex to
		 * stabilize the event->ctx relation. See
		 * perf_event_ctx_lock().
		 */
		lockdep_assert_held(&ctx->mutex);
	}

	if (!task) {
#ifdef __SAFE_C__
		__safec_perf_cpu_call_efs(event->cpu, event_function, &efs);
#else
		cpu_function_call(event->cpu, event_function, &efs);
#endif
		return;
	}

	if (__safec_perf_is_task_tombstone(task))
		return;

again:
	task = safec_ctx_task_read(ctx);
	if (!task || __safec_perf_is_task_tombstone(task))
		return;
#ifdef __SAFE_C__
	if (!__safec_perf_task_call_efs(task, event_function, &efs))
#else
	if (!task_function_call(task, event_function, &efs))
#endif
		return;

	local_irq_disable();
	cpuctx = perf_this_cpuctx();
	perf_ctx_lock(cpuctx, ctx);
	/*
	 * Reload the task pointer, it might have been changed by
	 * a concurrent perf_event_context_sched_out().
	 */
	task = safec_ctx_task(ctx);
	if (!task || __safec_perf_is_task_tombstone(task))
		goto unlock;
	if (ctx->is_active) {
		perf_ctx_unlock(cpuctx, ctx);
		local_irq_enable();
		goto again;
	}
	safec_call_event_f(func, event, NULL, data);
unlock:
	ctx = safec_event_ctx(event);
	perf_ctx_unlock(cpuctx, ctx);
	local_irq_enable();
}

/*
 * Similar to event_function_call() + event_function(), but hard assumes IRQs
 * are already disabled and we're on the right CPU.
 */

static void event_function_local(struct perf_event *event, event_f func,
				 void *__safec_nullable data)
{
	struct perf_event_context *ctx = safec_event_ctx(event);
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct task_struct *__safec_nullable task = safec_ctx_task_read(ctx);
#ifdef __SAFE_C__
	bool has_task = false;
#else
	struct perf_event_context *task_ctx = NULL;
#endif

	lockdep_assert_irqs_disabled();

	if (task) {
		if (__safec_perf_is_task_tombstone(task))
			return;

#ifdef __SAFE_C__
		has_task = true;
#else
		task_ctx = ctx;
#endif
	}

#ifdef __SAFE_C__
	perf_ctx_lock(cpuctx, has_task ? ctx : NULL);
#else
	perf_ctx_lock(cpuctx, task_ctx);
#endif

	task = safec_ctx_task(ctx);
	if (__safec_perf_is_task_tombstone(task))
		goto unlock;

	if (task) {
		/*
		 * We must be either inactive or active and the right task,
		 * otherwise we're screwed, since we cannot IPI to somewhere
		 * else.
		 */
		if (ctx->is_active) {
			if (WARN_ON_ONCE(!safec_is_current(task)))
				goto unlock;

			if (WARN_ON_ONCE(__safec_cpuctx_task_ctx(cpuctx) != ctx))
				goto unlock;
		}
	} else {
		WARN_ON_ONCE(&cpuctx->ctx != ctx);
	}

	safec_call_event_f(func, event, cpuctx, data);
unlock:
#ifdef __SAFE_C__
	perf_ctx_unlock(cpuctx, has_task ? safec_event_ctx(event) : NULL);
#else
	perf_ctx_unlock(cpuctx, task_ctx);
#endif
}

#define PERF_FLAG_ALL (PERF_FLAG_FD_NO_GROUP |\
		       PERF_FLAG_FD_OUTPUT  |\
		       PERF_FLAG_PID_CGROUP |\
		       PERF_FLAG_FD_CLOEXEC)

/*
 * branch priv levels that need permission checks
 */
#define PERF_SAMPLE_BRANCH_PERM_PLM \
	(PERF_SAMPLE_BRANCH_KERNEL |\
	 PERF_SAMPLE_BRANCH_HV)

/*
 * perf_sched_events : >0 events exist
 */

struct _Capability("mutex") safec_perf_mutex_cap {
	struct mutex lock;
};

static void perf_sched_delayed(struct work_struct *work);
DEFINE_STATIC_KEY_FALSE(perf_sched_events);
__unsafe static DECLARE_DELAYED_WORK(perf_sched_work, perf_sched_delayed);
static struct safec_perf_mutex_cap perf_sched_mutex = {
	.lock = __MUTEX_INITIALIZER(perf_sched_mutex.lock),
};
__unsafe static __always_inline void perf_sched_mutex_lock(void)
{
	mutex_lock(&perf_sched_mutex.lock);
}
__unsafe static __always_inline void perf_sched_mutex_unlock(void)
{
	mutex_unlock(&perf_sched_mutex.lock);
}
static _Atomic int perf_sched_count;

static DEFINE_PER_CPU(struct pmu_event_list, pmu_sb_events);

static _Atomic int nr_mmap_events __read_mostly;
static _Atomic int nr_comm_events __read_mostly;
static _Atomic int nr_namespaces_events __read_mostly;
static _Atomic int nr_task_events __read_mostly;
static _Atomic int nr_freq_events __read_mostly;
static _Atomic int nr_switch_events __read_mostly;
static _Atomic int nr_ksymbol_events __read_mostly;
static _Atomic int nr_bpf_events __read_mostly;
static _Atomic int nr_cgroup_events __read_mostly;
static _Atomic int nr_text_poke_events __read_mostly;
static _Atomic int nr_build_id_events __read_mostly;

__unsafe static LIST_HEAD(pmus);
static struct safec_perf_mutex_cap pmus_lock = {
	.lock = __MUTEX_INITIALIZER(pmus_lock.lock),
};
__unsafe static __always_inline void pmus_lock_acquire(void)
{
	mutex_lock(&pmus_lock.lock);
}
__unsafe static __always_inline void pmus_lock_release(void)
{
	mutex_unlock(&pmus_lock.lock);
}
__unsafe static struct srcu_struct pmus_srcu;
__unsafe static __always_inline int pmus_srcu_read_lock(void)
{
	return safec_srcu_read_lock(&pmus_srcu);
}
__unsafe static __always_inline void pmus_srcu_read_unlock(int idx)
{
	safec_srcu_read_unlock(&pmus_srcu, idx);
}
__unsafe static __always_inline void safec_pmus_srcu_sync(void)
{
	synchronize_srcu(&pmus_srcu);
}
__unsafe static __always_inline void safec_pmus_srcu_init(void)
{
	init_srcu_struct(&pmus_srcu);
}
struct _Capability("mutex") safec_perf_online_cap {
	struct mutex lock;
};
static struct safec_perf_online_cap perf_online_lock = {
	.lock = __MUTEX_INITIALIZER(perf_online_lock.lock),
};
__unsafe static inline void perf_online_lock_acquire(void)
	_Acquires(&perf_online_lock)
{
	mutex_lock(&perf_online_lock.lock);
}
__unsafe static inline void perf_online_lock_release(void)
	_Releases(&perf_online_lock)
{
	mutex_unlock(&perf_online_lock.lock);
}
static cpumask_var_t perf_online_mask _Guarded_by(perf_online_lock);
static cpumask_var_t perf_online_core_mask _Guarded_by(perf_online_lock);
static cpumask_var_t perf_online_die_mask _Guarded_by(perf_online_lock);
static cpumask_var_t perf_online_cluster_mask _Guarded_by(perf_online_lock);
static cpumask_var_t perf_online_pkg_mask _Guarded_by(perf_online_lock);
static cpumask_var_t perf_online_sys_mask _Guarded_by(perf_online_lock);
#ifdef __SAFE_C__
struct safec_perf_event_cache_box {
	struct kmem_cache *_Unchecked __safec_nullable ptr;
};
__unsafe static struct safec_perf_event_cache_box __safec_perf_event_cache __ro_after_init;

static __always_inline bool safec_has_perf_event_cache(void)
{
	__unsafe {
		return __safec_perf_event_cache.ptr != NULL;
	}
}

__unsafe static __always_inline void safec_init_perf_event_cache(void)
{
	__safec_perf_event_cache.ptr = KMEM_CACHE(perf_event, SLAB_PANIC);
}

__unsafe static __always_inline struct perf_event *_Owned __safec_nullable
safec_alloc_perf_event(int node)
{
	if (!__safec_perf_event_cache.ptr)
		return NULL;
	return __unsafe_forge_single(
		struct perf_event *_Owned,
		(unsigned long)kmem_cache_alloc_node(__safec_perf_event_cache.ptr,
						     GFP_KERNEL | __GFP_ZERO, node));
}

__unsafe static __always_inline void
safec_free_perf_event(struct perf_event *event)
{
	if (__safec_perf_event_cache.ptr)
		kmem_cache_free(__safec_perf_event_cache.ptr, event);
}
#else
static struct kmem_cache *__safec_nullable perf_event_cache __ro_after_init;

static __always_inline bool safec_has_perf_event_cache(void)
{
	return perf_event_cache != NULL;
}

static __always_inline void safec_init_perf_event_cache(void)
{
	perf_event_cache = KMEM_CACHE(perf_event, SLAB_PANIC);
}

static __always_inline struct perf_event *__safec_nullable
safec_alloc_perf_event(int node)
{
	return kmem_cache_alloc_node(perf_event_cache, GFP_KERNEL | __GFP_ZERO, node);
}

static __always_inline void safec_free_perf_event(struct perf_event *event)
{
	kmem_cache_free(perf_event_cache, event);
}
#endif

#ifdef CONFIG_PERF_GUEST_MEDIATED_PMU
static DEFINE_PER_CPU(bool, guest_ctx_loaded);

__unsafe static __always_inline bool is_guest_mediated_pmu_loaded(void)
{
	return __this_cpu_read(guest_ctx_loaded);
}

__unsafe static __always_inline void set_guest_ctx_loaded(bool loaded)
{
	__this_cpu_write(guest_ctx_loaded, loaded);
}
#else
static __always_inline bool is_guest_mediated_pmu_loaded(void)
{
	return false;
}
#endif

/*
 * perf event paranoia level:
 *  -1 - not paranoid at all
 *   0 - disallow raw tracepoint access for unpriv
 *   1 - disallow cpu events for unpriv
 *   2 - disallow kernel profiling for unpriv
 */
int sysctl_perf_event_paranoid __read_mostly = 2;

/* Minimum for 512 kiB + 1 user control page. 'free' kiB per user. */
static _Atomic int sysctl_perf_event_mlock __read_mostly = 512 + (PAGE_SIZE / 1024);

/*
 * max perf event sample rate
 */
#define DEFAULT_MAX_SAMPLE_RATE		100000
#define DEFAULT_SAMPLE_PERIOD_NS	(NSEC_PER_SEC / DEFAULT_MAX_SAMPLE_RATE)
#define DEFAULT_CPU_TIME_MAX_PERCENT	25

int sysctl_perf_event_sample_rate __read_mostly	= DEFAULT_MAX_SAMPLE_RATE;
static _Atomic int sysctl_perf_cpu_time_max_percent __read_mostly = DEFAULT_CPU_TIME_MAX_PERCENT;

static _Atomic int max_samples_per_tick __read_mostly	= DIV_ROUND_UP(DEFAULT_MAX_SAMPLE_RATE, HZ);
static _Atomic int perf_sample_period_ns __read_mostly	= DEFAULT_SAMPLE_PERIOD_NS;

static _Atomic int perf_sample_allowed_ns __read_mostly =
	DEFAULT_SAMPLE_PERIOD_NS * DEFAULT_CPU_TIME_MAX_PERCENT / 100;

static void update_perf_cpu_limits(void)
{
	u64 tmp = perf_sample_period_ns;

	tmp *= sysctl_perf_cpu_time_max_percent;
	tmp = div_u64(tmp, 100);
	if (!tmp)
		tmp = 1;

	__c11_atomic_store(&perf_sample_allowed_ns, (int)tmp, __ATOMIC_RELAXED);
}

static bool perf_rotate_context(struct perf_cpu_pmu_context *cpc);

static int perf_event_mlock_handler(const struct ctl_table *table, int write,
				    void *buffer, size_t *lenp, loff_t *ppos)
{
	int val = sysctl_perf_event_mlock;
	int ret;

	ret = safec_perf_ctl_dointvec(table, write, buffer, lenp, ppos, &val);
	if (!ret && write)
		sysctl_perf_event_mlock = val;

	return ret;
}

static int perf_event_max_sample_rate_handler(const struct ctl_table *table, int write,
				       void *buffer, size_t *lenp, loff_t *ppos)
{
	int ret;
	int perf_cpu = sysctl_perf_cpu_time_max_percent;
	/*
	 * If throttling is disabled don't allow the write:
	 */
	if (write && (perf_cpu == 100 || perf_cpu == 0))
		return -EINVAL;

	ret = proc_dointvec_minmax(table, write, buffer, lenp, ppos);
	if (ret || !write)
		return ret;

	max_samples_per_tick = DIV_ROUND_UP(sysctl_perf_event_sample_rate, HZ);
	perf_sample_period_ns = NSEC_PER_SEC / sysctl_perf_event_sample_rate;
	update_perf_cpu_limits();

	return 0;
}

static int perf_cpu_time_max_percent_handler(const struct ctl_table *table, int write,
		void *buffer, size_t *lenp, loff_t *ppos)
{
	int val = sysctl_perf_cpu_time_max_percent;
	int ret;

	ret = safec_perf_ctl_dointvec_minmax(table, write, buffer, lenp, ppos, &val);

	if (ret || !write)
		return ret;

	sysctl_perf_cpu_time_max_percent = val;
	if (val == 100 || val == 0) {
		printk(KERN_WARNING
		       "perf: Dynamic interrupt throttling disabled, can hang your system!\n");
		__c11_atomic_store(&perf_sample_allowed_ns, 0, __ATOMIC_RELAXED);
	} else {
		update_perf_cpu_limits();
	}

	return 0;
}

static const struct ctl_table events_core_sysctl_table[] = {
	/*
	 * User-space relies on this file as a feature check for
	 * perf_events being enabled. It's an ABI, do not remove!
	 */
	{
		.procname	= "perf_event_paranoid",
		.data		= &sysctl_perf_event_paranoid,
		.maxlen		= sizeof(sysctl_perf_event_paranoid),
		.mode		= 0644,
		.proc_handler	= proc_dointvec,
	},
	{
		.procname	= "perf_event_mlock_kb",
		.data		= NULL,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= perf_event_mlock_handler,
	},
	{
		.procname	= "perf_event_max_sample_rate",
		.data		= &sysctl_perf_event_sample_rate,
		.maxlen		= sizeof(sysctl_perf_event_sample_rate),
		.mode		= 0644,
		.proc_handler	= perf_event_max_sample_rate_handler,
		.extra1		= SYSCTL_ONE,
	},
	{
		.procname	= "perf_cpu_time_max_percent",
		.data		= NULL,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= perf_cpu_time_max_percent_handler,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_ONE_HUNDRED,
	},
};

static int __init init_events_core_sysctls(void)
{
	register_sysctl_init("kernel", events_core_sysctl_table);
	return 0;
}
core_initcall(init_events_core_sysctls);


/*
 * perf samples are done in some very critical code paths (NMIs).
 * If they take too much CPU time, the system can lock up and not
 * get any real work done.  This will drop the sample rate when
 * we detect that events are taking too long.
 */
#define NR_ACCUMULATED_SAMPLES 128
static DEFINE_PER_CPU(u64, running_sample_length);

__unsafe static __always_inline u64 safec_running_sample_read(void)
{
	return __this_cpu_read(running_sample_length);
}

__unsafe static __always_inline void safec_running_sample_write(u64 val)
{
	__this_cpu_write(running_sample_length, val);
}

static _Atomic u64 __report_avg;
static _Atomic u64 __report_allowed;

static void perf_duration_warn(struct irq_work *w)
{
	u64 avg = __report_avg;
	u64 allowed = __report_allowed;

	printk_ratelimited(KERN_INFO
		"perf: interrupt took too long (%lld > %lld), lowering "
		"kernel.perf_event_max_sample_rate to %d\n",
		avg, allowed,
		sysctl_perf_event_sample_rate);
}

#ifdef __SAFE_C__
__unsafe static struct irq_work perf_duration_work = {
	.node = { .u_flags = 0 },
	.func = perf_duration_warn,
	.irqwait = __RCUWAIT_INITIALIZER(perf_duration_work.irqwait),
};
#else
static DEFINE_IRQ_WORK(perf_duration_work, perf_duration_warn);
#endif

void perf_sample_event_took(u64 sample_len_ns)
{
	u64 max_len = __c11_atomic_load(&perf_sample_allowed_ns, __ATOMIC_RELAXED);
	u64 running_len;
	u64 avg_len;
	u32 max;

	if (max_len == 0)
		return;

	/* Decay the counter by 1 average sample. */
	running_len = safec_running_sample_read();
	running_len -= running_len/NR_ACCUMULATED_SAMPLES;
	running_len += sample_len_ns;
	safec_running_sample_write(running_len);

	/*
	 * Note: this will be biased artificially low until we have
	 * seen NR_ACCUMULATED_SAMPLES. Doing it this way keeps us
	 * from having to maintain a count.
	 */
	avg_len = running_len/NR_ACCUMULATED_SAMPLES;
	if (avg_len <= max_len)
		return;

	__report_avg = avg_len;
	__report_allowed = max_len;

	/*
	 * Compute a throttle threshold 25% below the current duration.
	 */
	avg_len += avg_len / 4;
	max = (TICK_NSEC / 100) * sysctl_perf_cpu_time_max_percent;
	if (avg_len < max)
		max /= (u32)avg_len;
	else
		max = 1;

	__c11_atomic_store(&perf_sample_allowed_ns, (int)avg_len, __ATOMIC_RELAXED);
	__c11_atomic_store(&max_samples_per_tick, (int)max, __ATOMIC_RELAXED);

	sysctl_perf_event_sample_rate = max * HZ;
	perf_sample_period_ns = NSEC_PER_SEC / sysctl_perf_event_sample_rate;

	if (!irq_work_queue(&perf_duration_work)) {
		u64 report_avg = __report_avg;
		u64 report_allowed = __report_allowed;

		early_printk("perf: interrupt took too long (%lld > %lld), lowering "
			     "kernel.perf_event_max_sample_rate to %d\n",
			     report_avg, report_allowed,
			     sysctl_perf_event_sample_rate);
	}
}

static _Atomic s64 perf_event_id;

static void update_context_time(struct perf_event_context *ctx);
static u64 perf_event_time(struct perf_event *event);

#if !defined(__SAFE_C__) || !defined(CONFIG_X86)
void __weak perf_event_print_debug(void)	{ }
#endif

static inline u64 perf_clock(void)
{
	return local_clock();
}

__unsafe static inline u64 perf_event_clock(struct perf_event *event)
{
	return event->clock();
}

/*
 * State based event timekeeping...
 *
 * The basic idea is to use event->state to determine which (if any) time
 * fields to increment with the current delta. This means we only need to
 * update timestamps when we change state or when they are explicitly requested
 * (read).
 *
 * Event groups make things a little more complicated, but not terribly so. The
 * rules for a group are that if the group leader is OFF the entire group is
 * OFF, irrespective of what the group member states are. This results in
 * __perf_effective_state().
 *
 * A further ramification is that when a group leader flips between OFF and
 * !OFF, we need to update all group member times.
 *
 *
 * NOTE: perf_event_time() is based on the (cgroup) context time, and thus we
 * need to make sure the relevant context time is updated before we try and
 * update our timestamps.
 */

static __always_inline enum perf_event_state
__perf_effective_state(struct perf_event *event)
{
	struct perf_event *leader = safec_event_leader(event);

	if (leader->state <= PERF_EVENT_STATE_OFF)
		return leader->state;

	return event->state;
}

static __always_inline void
__perf_update_times(struct perf_event *event, u64 now, u64 *enabled, u64 *running)
{
	enum perf_event_state state = __perf_effective_state(event);
	u64 delta = now - event->tstamp;

	*enabled = event->total_time_enabled;
	if (state >= PERF_EVENT_STATE_INACTIVE)
		*enabled += delta;

	*running = event->total_time_running;
	if (state >= PERF_EVENT_STATE_ACTIVE)
		*running += delta;
}

__unsafe static __always_inline void
safec_perf_update_times(struct perf_event *event, u64 now)
{
	__perf_update_times(event, now, &event->total_time_enabled,
			    &event->total_time_running);
}

static void perf_event_update_time(struct perf_event *event)
{
	u64 now = perf_event_time(event);

	safec_perf_update_times(event, now);
	event->tstamp = now;
}

static void perf_event_update_sibling_time(struct perf_event *leader)
{
	struct perf_event *sibling;

	safec_for_each_sibling(sibling, leader)
		perf_event_update_time(sibling);
}

static void
perf_event_set_state(struct perf_event *event, enum perf_event_state state)
{
	if (event->state == state)
		return;

	perf_event_update_time(event);
	/*
	 * If a group leader gets enabled/disabled all its siblings
	 * are affected too.
	 */
	if ((event->state < 0) ^ (state < 0))
		perf_event_update_sibling_time(event);

	WRITE_ONCE(event->state, state);
}

/*
 * UP store-release, load-acquire
 */

#define __store_release(ptr, val)					\
do {									\
	barrier();							\
	WRITE_ONCE(*(ptr), (val));					\
} while (0)

#define __load_acquire(ptr)						\
({									\
	__unqual_scalar_typeof(*(ptr)) ___p = READ_ONCE(*(ptr));	\
	barrier();							\
	___p;								\
})

static bool perf_skip_pmu_ctx(struct perf_event_pmu_context *pmu_ctx,
			      enum event_type_t event_type)
{
	if ((event_type & EVENT_CGROUP) && !pmu_ctx->nr_cgroups)
		return true;
	if ((event_type & EVENT_GUEST) &&
	    !(safec_epc_pmu(pmu_ctx)->capabilities & PERF_PMU_CAP_MEDIATED_VPMU))
		return true;
	return false;
}

#define for_each_epc(_epc, _ctx, _pmu, _event_type)			\
	safec_for_each_entry(safec_epc_list, _epc, &((_ctx)->pmu_ctx_list)) \
		if (perf_skip_pmu_ctx(_epc, _event_type))		\
			continue;					\
		else if (_pmu && safec_epc_pmu(_epc) != (_pmu))		\
			continue;					\
		else

static void perf_ctx_disable(struct perf_event_context *ctx,
			     enum event_type_t event_type)
{
	struct perf_event_pmu_context *pmu_ctx;

	for_each_epc(pmu_ctx, ctx, NULL, event_type)
		perf_pmu_disable(safec_epc_pmu(pmu_ctx));
}

static void perf_ctx_enable(struct perf_event_context *ctx,
			    enum event_type_t event_type)
{
	struct perf_event_pmu_context *pmu_ctx;

	for_each_epc(pmu_ctx, ctx, NULL, event_type)
		perf_pmu_enable(safec_epc_pmu(pmu_ctx));
}

static void ctx_sched_out(struct perf_event_context *ctx,
			  struct pmu *__safec_nullable pmu,
			  enum event_type_t event_type);
static void ctx_sched_in(struct perf_event_context *ctx,
			 struct pmu *__safec_nullable pmu,
			 enum event_type_t event_type);

static inline void update_perf_time_ctx(struct perf_time_ctx *time, u64 now, bool adv)
{
	if (adv)
		time->time += now - time->stamp;
	time->stamp = now;

	/*
	 * The above: time' = time + (now - timestamp), can be re-arranged
	 * into: time` = now + (time - timestamp), which gives a single value
	 * offset to compute future time without locks on.
	 *
	 * See perf_event_time_now(), which can be used from NMI context where
	 * it's (obviously) not possible to acquire ctx->lock in order to read
	 * both the above values in a consistent manner.
	 */
	WRITE_ONCE(time->offset, time->time - time->stamp);
}

static_assert(offsetof(struct perf_event_context, timeguest) -
	      offsetof(struct perf_event_context, time) ==
	      sizeof(struct perf_time_ctx));

#define T_TOTAL		0
#define T_GUEST		1

#ifdef __SAFE_C__
__unsafe static __always_inline struct perf_time_ctx *__bidi_indexable
__safec_time_ctx_span(struct perf_time_ctx *times)
{
	return __unsafe_forge_bidi_indexable(struct perf_time_ctx *,
					     times, 2 * sizeof(*times));
}

static inline u64 __perf_event_time_ctx(struct perf_event *event,
					struct perf_time_ctx *times)
{
	struct perf_time_ctx *__bidi_indexable t = __safec_time_ctx_span(times);
	u64 time = t[T_TOTAL].time;

	if (event->attr.exclude_guest)
		time -= t[T_GUEST].time;

	return time;
}

static inline u64 __perf_event_time_ctx_now(struct perf_event *event,
					    struct perf_time_ctx *times,
					    u64 now)
{
	struct perf_time_ctx *__bidi_indexable t = __safec_time_ctx_span(times);

	if (is_guest_mediated_pmu_loaded() && event->attr.exclude_guest)
		return READ_ONCE(t[T_TOTAL].offset) - READ_ONCE(t[T_GUEST].offset);

	return now + READ_ONCE(t[T_TOTAL].offset);
}
#else
static inline u64 __perf_event_time_ctx(struct perf_event *event,
					struct perf_time_ctx *times)
{
	u64 time = times[T_TOTAL].time;

	if (event->attr.exclude_guest)
		time -= times[T_GUEST].time;

	return time;
}

static inline u64 __perf_event_time_ctx_now(struct perf_event *event,
					    struct perf_time_ctx *times,
					    u64 now)
{
	if (is_guest_mediated_pmu_loaded() && event->attr.exclude_guest) {
		/*
		 * (now + times[total].offset) - (now + times[guest].offset) :=
		 * times[total].offset - times[guest].offset
		 */
		return READ_ONCE(times[T_TOTAL].offset) - READ_ONCE(times[T_GUEST].offset);
	}

	return now + READ_ONCE(times[T_TOTAL].offset);
}
#endif

#ifdef CONFIG_CGROUP_PERF

static inline bool
perf_cgroup_match(struct perf_event *event)
{
	struct perf_cpu_context *cpuctx = this_cpu_ptr(&perf_cpu_context);

	/* @event doesn't care about cgroup */
	if (!event->cgrp)
		return true;

	/* wants specific cgroup scope but @cpuctx isn't associated with any */
	if (!cpuctx->cgrp)
		return false;

	/*
	 * Cgroup scoping is recursive.  An event enabled for a cgroup is
	 * also enabled for all its descendant cgroups.  If @cpuctx's
	 * cgroup is a descendant of @event's (the test covers identity
	 * case), it's a match.
	 */
	return cgroup_is_descendant(cpuctx->cgrp->css.cgroup,
				    event->cgrp->css.cgroup);
}

static inline void perf_detach_cgroup(struct perf_event *event)
{
	css_put(&event->cgrp->css);
	event->cgrp = NULL;
}

static inline int is_cgroup_event(const struct perf_event *event)
{
	return event->cgrp != NULL;
}

static_assert(offsetof(struct perf_cgroup_info, timeguest) -
	      offsetof(struct perf_cgroup_info, time) ==
	      sizeof(struct perf_time_ctx));

static inline u64 perf_cgroup_event_time(struct perf_event *event)
{
	struct perf_cgroup_info *t;

	t = per_cpu_ptr(event->cgrp->info, event->cpu);
	return __perf_event_time_ctx(event, &t->time);
}

static inline u64 perf_cgroup_event_time_now(struct perf_event *event, u64 now)
{
	struct perf_cgroup_info *t;

	t = per_cpu_ptr(event->cgrp->info, event->cpu);
	if (!__load_acquire(&t->active))
		return __perf_event_time_ctx(event, &t->time);

	return __perf_event_time_ctx_now(event, &t->time, now);
}

static inline void __update_cgrp_guest_time(struct perf_cgroup_info *info, u64 now, bool adv)
{
	update_perf_time_ctx(&info->timeguest, now, adv);
}

static inline void update_cgrp_time(struct perf_cgroup_info *info, u64 now)
{
	update_perf_time_ctx(&info->time, now, true);
	if (is_guest_mediated_pmu_loaded())
		__update_cgrp_guest_time(info, now, true);
}

static inline void update_cgrp_time_from_cpuctx(struct perf_cpu_context *cpuctx, bool final)
{
	struct perf_cgroup *cgrp = cpuctx->cgrp;
	struct cgroup_subsys_state *css;
	struct perf_cgroup_info *info;

	if (cgrp) {
		u64 now = perf_clock();

		for (css = &cgrp->css; css; css = css->parent) {
			cgrp = container_of(css, struct perf_cgroup, css);
			info = this_cpu_ptr(cgrp->info);

			update_cgrp_time(info, now);
			if (final)
				__store_release(&info->active, 0);
		}
	}
}

static inline void update_cgrp_time_from_event(struct perf_event *event)
{
	struct perf_cgroup_info *info;

	/*
	 * ensure we access cgroup data only when needed and
	 * when we know the cgroup is pinned (css_get)
	 */
	if (!is_cgroup_event(event))
		return;

	info = this_cpu_ptr(event->cgrp->info);
	/*
	 * Do not update time when cgroup is not active
	 */
	if (info->active)
		update_cgrp_time(info, perf_clock());
}

static inline void
perf_cgroup_set_timestamp(struct perf_cpu_context *cpuctx, bool guest)
{
	struct perf_event_context *ctx = &cpuctx->ctx;
	struct perf_cgroup *cgrp = cpuctx->cgrp;
	struct perf_cgroup_info *info;
	struct cgroup_subsys_state *css;

	/*
	 * ctx->lock held by caller
	 * ensure we do not access cgroup data
	 * unless we have the cgroup pinned (css_get)
	 */
	if (!cgrp)
		return;

	WARN_ON_ONCE(!ctx->nr_cgroups);

	for (css = &cgrp->css; css; css = css->parent) {
		cgrp = container_of(css, struct perf_cgroup, css);
		info = this_cpu_ptr(cgrp->info);
		if (guest) {
			__update_cgrp_guest_time(info, ctx->time.stamp, false);
		} else {
			update_perf_time_ctx(&info->time, ctx->time.stamp, false);
			__store_release(&info->active, 1);
		}
	}
}

/*
 * reschedule events based on the cgroup constraint of task.
 */
static void perf_cgroup_switch(struct task_struct *task)
{
	struct perf_cpu_context *cpuctx = this_cpu_ptr(&perf_cpu_context);
	struct perf_event_context *task_ctx;
	struct perf_cgroup *cgrp;

	/*
	 * cpuctx->cgrp is set when the first cgroup event enabled,
	 * and is cleared when the last cgroup event disabled.
	 */
	if (READ_ONCE(cpuctx->cgrp) == NULL)
		return;

	cgrp = perf_cgroup_from_task(task, NULL);
	if (READ_ONCE(cpuctx->cgrp) == cgrp)
		return;

	task_ctx = cpuctx->task_ctx;
	perf_ctx_lock(cpuctx, task_ctx);
	/*
	 * Re-check, could've raced vs perf_remove_from_context().
	 */
	if (READ_ONCE(cpuctx->cgrp) == NULL)
		goto unlock;

	WARN_ON_ONCE(cpuctx->ctx.nr_cgroups == 0);
	perf_ctx_disable(&cpuctx->ctx, EVENT_CGROUP);

	ctx_sched_out(&cpuctx->ctx, NULL, EVENT_ALL|EVENT_CGROUP);
	/*
	 * must not be done before ctxswout due
	 * to update_cgrp_time_from_cpuctx() in
	 * ctx_sched_out()
	 *
	 * ctx_sched_out() can consume a pending disable and drop the last cgroup
	 * event, which clear the cpuctx->cgrp. Cgroup tracking follow active cgroup
	 * event, so do not resurrect it
	 */
	if (cpuctx->ctx.nr_cgroups)
		cpuctx->cgrp = cgrp;
	/*
	 * set cgrp before ctxsw in to allow
	 * perf_cgroup_set_timestamp() in ctx_sched_in()
	 * to not have to pass task around
	 */
	ctx_sched_in(&cpuctx->ctx, NULL, EVENT_ALL|EVENT_CGROUP);

	perf_ctx_enable(&cpuctx->ctx, EVENT_CGROUP);
unlock:
	perf_ctx_unlock(cpuctx, task_ctx);
}

__unsafe static __always_inline int
safec_perf_cgroup_grow_heap(int cpu, int heap_size)
{
	struct perf_cpu_context *cpuctx = per_cpu_ptr(&perf_cpu_context, cpu);
	struct perf_event **storage;

	if (heap_size <= cpuctx->heap_size)
		return 0;

	storage = kmalloc_node(heap_size * sizeof(struct perf_event *),
			       GFP_KERNEL, cpu_to_node(cpu));
	if (!storage)
		return -ENOMEM;

	raw_spin_lock_irq(&cpuctx->ctx.lock);
	if (cpuctx->heap_size < heap_size) {
		swap(cpuctx->heap, storage);
		if (storage == cpuctx->heap_default)
			storage = NULL;
		cpuctx->heap_size = heap_size;
	}
	raw_spin_unlock_irq(&cpuctx->ctx.lock);

	kfree(storage);
	return 0;
}

static int perf_cgroup_ensure_storage(struct perf_event *event,
				struct cgroup_subsys_state *css)
{
	int cpu, heap_size, ret = 0;

	/*
	 * Allow storage to have sufficient space for an iterator for each
	 * possibly nested cgroup plus an iterator for events with no cgroup.
	 */
	for (heap_size = 1; css; css = css->parent)
		heap_size++;

	for_each_possible_cpu(cpu) {
		ret = safec_perf_cgroup_grow_heap(cpu, heap_size);
		if (ret)
			break;
	}

	return ret;
}

static inline int perf_cgroup_connect(int fd, struct perf_event *event,
				      struct perf_event_attr *attr,
				      struct perf_event *group_leader)
{
	struct perf_cgroup *cgrp;
	struct cgroup_subsys_state *css;
	struct fd f = fdget(fd);
	int ret = 0;

	if (fd_empty(f))
		return -EBADF;

	css = css_tryget_online_from_dir(fd_file(f)->f_path.dentry,
					 &perf_event_cgrp_subsys);
	if (IS_ERR(css)) {
		ret = PTR_ERR(css);
		goto out_fd;
	}

	ret = perf_cgroup_ensure_storage(event, css);
	if (ret)
		goto out_fd;

	cgrp = container_of(css, struct perf_cgroup, css);
	event->cgrp = cgrp;

	/*
	 * all events in a group must monitor
	 * the same cgroup because a task belongs
	 * to only one perf cgroup at a time
	 */
	if (group_leader && group_leader->cgrp != cgrp) {
		perf_detach_cgroup(event);
		ret = -EINVAL;
	}
out_fd:
	fdput(f);
	return ret;
}

static inline void
perf_cgroup_event_enable(struct perf_event *event, struct perf_event_context *ctx)
{
	struct perf_cpu_context *cpuctx;

	if (!is_cgroup_event(event))
		return;

	event->pmu_ctx->nr_cgroups++;

	/*
	 * Because cgroup events are always per-cpu events,
	 * @ctx == &cpuctx->ctx.
	 */
	cpuctx = container_of(ctx, struct perf_cpu_context, ctx);

	if (ctx->nr_cgroups++)
		return;

	cpuctx->cgrp = perf_cgroup_from_task(current, ctx);
}

static inline void
perf_cgroup_event_disable(struct perf_event *event, struct perf_event_context *ctx)
{
	struct perf_cpu_context *cpuctx;

	if (!is_cgroup_event(event))
		return;

	event->pmu_ctx->nr_cgroups--;

	/*
	 * Because cgroup events are always per-cpu events,
	 * @ctx == &cpuctx->ctx.
	 */
	cpuctx = container_of(ctx, struct perf_cpu_context, ctx);

	if (--ctx->nr_cgroups)
		return;

	cpuctx->cgrp = NULL;
}

#else /* !CONFIG_CGROUP_PERF */

static inline bool
perf_cgroup_match(struct perf_event *event)
{
	return true;
}

static inline void perf_detach_cgroup(struct perf_event *event)
{}

static inline int is_cgroup_event(const struct perf_event *event)
{
	return 0;
}

static inline void update_cgrp_time_from_event(struct perf_event *event)
{
}

static inline void update_cgrp_time_from_cpuctx(struct perf_cpu_context *cpuctx,
						bool final)
{
}

static inline int perf_cgroup_connect(pid_t pid, struct perf_event *event,
				      struct perf_event_attr *attr,
				      struct perf_event *group_leader)
{
	return -EINVAL;
}

static inline void
perf_cgroup_set_timestamp(struct perf_cpu_context *cpuctx, bool guest)
{
}

static inline u64 perf_cgroup_event_time(struct perf_event *event)
{
	return 0;
}

static inline u64 perf_cgroup_event_time_now(struct perf_event *event, u64 now)
{
	return 0;
}

static inline void
perf_cgroup_event_enable(struct perf_event *event, struct perf_event_context *ctx)
{
}

static inline void
perf_cgroup_event_disable(struct perf_event *event, struct perf_event_context *ctx)
{
}

static void perf_cgroup_switch(struct task_struct *task)
{
}
#endif

/*
 * set default to be dependent on timer tick just
 * like original code
 */
#define PERF_CPU_HRTIMER (1000 / HZ)
/*
 * function must be called with interrupts disabled
 */
__unsafe static enum hrtimer_restart perf_mux_hrtimer_handler(struct hrtimer *hr)
{
	struct perf_cpu_pmu_context *cpc;
	bool rotations;

	lockdep_assert_irqs_disabled();

	cpc = safec_hrtimer_to_cpc(hr);
	rotations = perf_rotate_context(cpc);

	raw_spin_lock(&cpc->hrtimer_lock);
	if (rotations)
		hrtimer_forward_now(hr, cpc->hrtimer_interval);
	else
		cpc->hrtimer_active = 0;
	raw_spin_unlock(&cpc->hrtimer_lock);

	return rotations ? HRTIMER_RESTART : HRTIMER_NORESTART;
}

static void __perf_mux_hrtimer_init(struct perf_cpu_pmu_context *cpc, int cpu)
{
	struct hrtimer *timer = &cpc->hrtimer;
	struct pmu *pmu = safec_cpc_pmu(cpc);
	u64 interval;

	/*
	 * check default is sane, if not set then force to
	 * default interval (1/tick)
	 */
	interval = pmu->hrtimer_interval_ms;
	if (interval < 1)
		interval = pmu->hrtimer_interval_ms = PERF_CPU_HRTIMER;

	cpc->hrtimer_interval = ns_to_ktime(NSEC_PER_MSEC * interval);

	raw_spin_lock_init(&cpc->hrtimer_lock);
	hrtimer_setup(timer, perf_mux_hrtimer_handler, CLOCK_MONOTONIC,
		      HRTIMER_MODE_ABS_PINNED_HARD);
}

static int perf_mux_hrtimer_restart(struct perf_cpu_pmu_context *cpc)
{
	struct hrtimer *timer = &cpc->hrtimer;
	unsigned long flags;

	raw_spin_lock_irqsave(&cpc->hrtimer_lock, flags);
	if (!cpc->hrtimer_active) {
		cpc->hrtimer_active = 1;
		hrtimer_forward_now(timer, cpc->hrtimer_interval);
		hrtimer_start_expires(timer, HRTIMER_MODE_ABS_PINNED_HARD);
	}
	raw_spin_unlock_irqrestore(&cpc->hrtimer_lock, flags);

	return 0;
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct perf_cpu_pmu_context *
this_cpc(struct pmu *pmu)
{
	return __unsafe_forge_single(struct perf_cpu_pmu_context *,
				     (unsigned long)*this_cpu_ptr(pmu->cpu_pmu_context));
}

__unsafe static __always_inline struct perf_cpu_pmu_context *__safec_nullable
pmu_cpc(struct pmu *pmu, int cpu)
{
	return *per_cpu_ptr(pmu->cpu_pmu_context, cpu);
}

__unsafe static __always_inline void
pmu_set_cpc(struct pmu *pmu, int cpu,
	    struct perf_cpu_pmu_context *__safec_nullable cpc)
{
	*per_cpu_ptr(pmu->cpu_pmu_context, cpu) = cpc;
}

__unsafe static __always_inline int pmu_alloc_cpu_pmu_context(struct pmu *pmu)
{
	pmu->cpu_pmu_context = alloc_percpu(struct perf_cpu_pmu_context *);
	return pmu->cpu_pmu_context ? 0 : -ENOMEM;
}

__unsafe static __always_inline void pmu_free_cpu_pmu_context(struct pmu *pmu)
{
	free_percpu(pmu->cpu_pmu_context);
}

__unsafe static __always_inline bool pmu_has_cpuctx(const struct pmu *pmu)
{
	return pmu->cpu_pmu_context != NULL;
}
#else
static __always_inline struct perf_cpu_pmu_context *this_cpc(struct pmu *pmu)
{
	return *this_cpu_ptr(pmu->cpu_pmu_context);
}
#define pmu_cpc(pmu, cpu)	(*per_cpu_ptr((pmu)->cpu_pmu_context, (cpu)))
#define pmu_set_cpc(pmu, cpu, cpc) \
	(*per_cpu_ptr((pmu)->cpu_pmu_context, (cpu)) = (cpc))
#define pmu_alloc_cpu_pmu_context(pmu) \
	(((pmu)->cpu_pmu_context = alloc_percpu(struct perf_cpu_pmu_context *)) ? 0 : -ENOMEM)
#define pmu_free_cpu_pmu_context(pmu) free_percpu((pmu)->cpu_pmu_context)
#define pmu_has_cpuctx(pmu) ((pmu)->cpu_pmu_context != NULL)
#endif

__unsafe static int perf_mux_hrtimer_interval_ipi(void *arg)
{
#ifdef __SAFE_C__
	struct pmu *__single pmu;

	__unsafe {
		pmu = __unsafe_forge_single(struct pmu *, arg);
	}
#else
	struct pmu *pmu = arg;
#endif
	struct perf_cpu_pmu_context *cpc = this_cpc(pmu);
	int ms = pmu->hrtimer_interval_ms;

	cpc->hrtimer_interval = ns_to_ktime(NSEC_PER_MSEC * ms);
	return perf_mux_hrtimer_restart(cpc);
}

void perf_pmu_disable(struct pmu *pmu)
{
	int *count = &this_cpc(pmu)->pmu_disable_count;
	if (!(*count)++)
		safec_pmu_disable_op(pmu);
}

void perf_pmu_enable(struct pmu *pmu)
{
	int *count = &this_cpc(pmu)->pmu_disable_count;
	if (!--(*count))
		safec_pmu_enable_op(pmu);
}

bool perf_pmu_enabled(struct pmu *pmu)
{
	int *count = &this_cpc(pmu)->pmu_disable_count;
	return *count == 0;
}

static void perf_assert_pmu_disabled(struct pmu *pmu)
{
	int *count = &this_cpc(pmu)->pmu_disable_count;
	WARN_ON_ONCE(*count == 0);
}

static inline void perf_pmu_read(struct perf_event *event)
{
	if (event->state == PERF_EVENT_STATE_ACTIVE)
		safec_event_pmu_read_op(event);
}

static void get_ctx(struct perf_event_context *ctx)
{
	refcount_inc(&ctx->refcount);
}

__unsafe static void free_ctx(struct rcu_head *head)
{
	struct perf_event_context *ctx;

	ctx = safec_rcu_to_ctx(head);
	kfree(ctx);
}

static void put_ctx(struct perf_event_context *ctx)
{
	if (refcount_dec_and_test(&ctx->refcount)) {
		struct perf_event_context *__safec_nullable parent_ctx =
			safec_ctx_parent(ctx);
		struct task_struct *__safec_nullable task = safec_ctx_task(ctx);

		if (parent_ctx)
			put_ctx(parent_ctx);
		task = safec_ctx_task(ctx);
		if (task && !__safec_perf_is_task_tombstone(task))
			put_task_struct(task);
		call_rcu(&ctx->rcu_head, free_ctx);
	} else {
		smp_mb__after_atomic(); /* pairs with wait_var_event() */
		if (__safec_perf_is_task_tombstone(safec_ctx_task(ctx)))
			wake_up_var(&ctx->refcount);
	}
}

/*
 * Because of perf_event::ctx migration in sys_perf_event_open::move_group and
 * perf_pmu_migrate_context() we need some magic.
 *
 * Those places that change perf_event::ctx will hold both
 * perf_event_ctx::mutex of the 'old' and 'new' ctx value.
 *
 * Lock ordering is by mutex address. There are two other sites where
 * perf_event_context::mutex nests and those are:
 *
 *  - perf_event_exit_task_context()	[ child , 0 ]
 *      perf_event_exit_event()
 *        put_event()			[ parent, 1 ]
 *
 *  - perf_event_init_context()		[ parent, 0 ]
 *      inherit_task_group()
 *        inherit_group()
 *          inherit_event()
 *            perf_event_alloc()
 *              perf_init_event()
 *                perf_try_init_event()	[ child , 1 ]
 *
 * While it appears there is an obvious deadlock here -- the parent and child
 * nesting levels are inverted between the two. This is in fact safe because
 * life-time rules separate them. That is an exiting task cannot fork, and a
 * spawning task cannot (yet) exit.
 *
 * But remember that these are parent<->child context relations, and
 * migration does not affect children, therefore these two orderings should not
 * interact.
 *
 * The change in perf_event::ctx does not affect children (as claimed above)
 * because the sys_perf_event_open() case will install a new event and break
 * the ctx parent<->child relation, and perf_pmu_migrate_context() is only
 * concerned with cpuctx and that doesn't have children.
 *
 * The places that change perf_event::ctx will issue:
 *
 *   perf_remove_from_context();
 *   synchronize_rcu();
 *   perf_install_in_context();
 *
 * to affect the change. The remove_from_context() + synchronize_rcu() should
 * quiesce the event, after which we can install it in the new location. This
 * means that only external vectors (perf_fops, prctl) can perturb the event
 * while in transit. Therefore all such accessors should also acquire
 * perf_event_context::mutex to serialize against this.
 *
 * However; because event->ctx can change while we're waiting to acquire
 * ctx->mutex we must be careful and use the below perf_event_ctx_lock()
 * function.
 *
 * Lock order:
 *    exec_update_lock
 *	task_struct::perf_event_mutex
 *	  perf_event_context::mutex
 *	    perf_event::child_mutex;
 *	      perf_event_context::lock
 *	    mmap_lock
 *	      perf_event::mmap_mutex
 *	        perf_buffer::aux_mutex
 *	      perf_addr_filters_head::lock
 *
 *    cpu_hotplug_lock
 *      pmus_lock
 *	  cpuctx->mutex / perf_event_context::mutex
 */
static struct perf_event_context *
perf_event_ctx_lock_nested(struct perf_event *event, int nesting)
{
	struct perf_event_context *ctx;

again:
	rcu_read_lock();
	ctx = safec_event_ctx_read(event);
	if (!refcount_inc_not_zero(&ctx->refcount)) {
		rcu_read_unlock();
		goto again;
	}
	rcu_read_unlock();

	mutex_lock_nested(&ctx->mutex, nesting);
	if (safec_event_ctx(event) != ctx) {
		mutex_unlock(&ctx->mutex);
		put_ctx(ctx);
		goto again;
	}

	return ctx;
}

static inline struct perf_event_context *
perf_event_ctx_lock(struct perf_event *event)
{
	return perf_event_ctx_lock_nested(event, 0);
}

static void perf_event_ctx_unlock(struct perf_event *event,
				  struct perf_event_context *ctx)
{
	mutex_unlock(&ctx->mutex);
	put_ctx(ctx);
}

static __always_inline void safec_event_ctx_unlock(struct perf_event *event)
{
	struct perf_event_context *ctx = safec_event_ctx(event);

	mutex_unlock(&ctx->mutex);
	put_ctx(ctx);
}

/*
 * This must be done under the ctx->lock, such as to serialize against
 * context_equiv(), therefore we cannot call put_ctx() since that might end up
 * calling scheduler related locks and ctx->lock nests inside those.
 */
__unsafe static __must_check struct perf_event_context *__safec_nullable
unclone_ctx(struct perf_event_context *ctx)
{
	struct perf_event_context *__safec_nullable parent_ctx = safec_ctx_parent(ctx);

	lockdep_assert_held(&ctx->lock);

	if (parent_ctx)
		safec_ctx_set_parent(ctx, NULL);
	ctx->generation++;

	return parent_ctx;
}

static u32 perf_event_pid_type(struct perf_event *event,
				const struct task_struct *p,
				enum pid_type type)
{
	struct perf_event *__safec_nullable parent = safec_event_parent(event);
	/*
	 * only top level events have the pid namespace they were created in
	 */
	if (parent)
		event = parent;

	return safec_task_pid_nr(p, type, safec_event_ns(event));
}

static u32 perf_event_pid(struct perf_event *event, const struct task_struct *p)
{
	return perf_event_pid_type(event, p, PIDTYPE_TGID);
}

static u32 perf_event_tid(struct perf_event *event, const struct task_struct *p)
{
	return perf_event_pid_type(event, p, PIDTYPE_PID);
}

/*
 * If we inherit events we want to return the parent event id
 * to userspace.
 */
static u64 primary_event_id(struct perf_event *event)
{
	struct perf_event *__safec_nullable parent = safec_event_parent(event);
	u64 id = event->id;

	if (parent)
		id = parent->id;

	return id;
}

/*
 * Get the perf_event_context for a task and lock it.
 *
 * This has to cope with the fact that until it is locked,
 * the context could get moved to another task.
 */
static struct perf_event_context *__safec_nullable
perf_lock_task_context(struct task_struct *task, unsigned long *flags)
{
	struct perf_event_context *__safec_nullable ctx;

retry:
	/*
	 * One of the few rules of preemptible RCU is that one cannot do
	 * rcu_read_unlock() while holding a scheduler (or nested) lock when
	 * part of the read side critical section was irqs-enabled -- see
	 * rcu_read_unlock_special().
	 *
	 * Since ctx->lock nests under rq->lock we must ensure the entire read
	 * side critical section has interrupts disabled.
	 */
	local_irq_save(*flags);
	rcu_read_lock();
	ctx = safec_task_rcu_ctxp(task);
	if (ctx) {
		/*
		 * If this context is a clone of another, it might
		 * get swapped for another underneath us by
		 * perf_event_task_sched_out, though the
		 * rcu_read_lock() protects us from any context
		 * getting freed.  Lock the context and check if it
		 * got swapped before we could get the lock, and retry
		 * if so.  If we locked the right context, then it
		 * can't get swapped on us any more.
		 */
		raw_spin_lock(&ctx->lock);
		if (ctx != safec_task_rcu_ctxp(task)) {
			raw_spin_unlock(&ctx->lock);
			rcu_read_unlock();
			local_irq_restore(*flags);
			goto retry;
		}

		if (__safec_perf_is_task_tombstone(safec_ctx_task(ctx)) ||
		    !refcount_inc_not_zero(&ctx->refcount)) {
			raw_spin_unlock(&ctx->lock);
			ctx = NULL;
		} else {
			WARN_ON_ONCE(safec_ctx_task(ctx) != task);
		}
	}
	rcu_read_unlock();
	if (!ctx)
		local_irq_restore(*flags);
	return ctx;
}

/*
 * Get the context for a task and increment its pin_count so it
 * can't get swapped to another task.  This also increments its
 * reference count so that the context can't get freed.
 */
static struct perf_event_context *__safec_nullable
perf_pin_task_context(struct task_struct *task)
{
	struct perf_event_context *__safec_nullable ctx;
	unsigned long flags;

	ctx = perf_lock_task_context(task, &flags);
	if (ctx) {
		++ctx->pin_count;
		raw_spin_unlock_irqrestore(&ctx->lock, flags);
	}
	return ctx;
}

static void perf_unpin_context(struct perf_event_context *ctx)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&ctx->lock, flags);
	--ctx->pin_count;
	raw_spin_unlock_irqrestore(&ctx->lock, flags);
}

/*
 * Update the record of the current time in a context.
 */
static void __update_context_time(struct perf_event_context *ctx, bool adv)
{
	lockdep_assert_held(&ctx->lock);

	update_perf_time_ctx(&ctx->time, perf_clock(), adv);
}

static void __update_context_guest_time(struct perf_event_context *ctx, bool adv)
{
	lockdep_assert_held(&ctx->lock);

	/* must be called after __update_context_time(); */
	update_perf_time_ctx(&ctx->timeguest, ctx->time.stamp, adv);
}

static void update_context_time(struct perf_event_context *ctx)
{
	__update_context_time(ctx, true);
	if (is_guest_mediated_pmu_loaded())
		__update_context_guest_time(ctx, true);
}

__unsafe static __always_inline u64
safec_perf_event_time_ctx(struct perf_event *event)
{
	struct perf_event_context *ctx = safec_event_ctx_opt(event);

	return __perf_event_time_ctx(event, &ctx->time);
}

static u64 perf_event_time(struct perf_event *event)
{
	struct perf_event_context *__safec_nullable ctx = safec_event_ctx_opt(event);

	if (unlikely(!ctx))
		return 0;

	if (is_cgroup_event(event))
		return perf_cgroup_event_time(event);

	return safec_perf_event_time_ctx(event);
}

__unsafe static __always_inline u64
safec_perf_event_time_ctx_now(struct perf_event *event, u64 now)
{
	struct perf_event_context *ctx = safec_event_ctx_opt(event);

	return __perf_event_time_ctx_now(event, &ctx->time, now);
}

static u64 perf_event_time_now(struct perf_event *event, u64 now)
{
	struct perf_event_context *__safec_nullable ctx = safec_event_ctx_opt(event);

	if (unlikely(!ctx))
		return 0;

	if (is_cgroup_event(event))
		return perf_cgroup_event_time_now(event, now);

	if (!(__load_acquire(&ctx->is_active) & EVENT_TIME))
		return safec_perf_event_time_ctx(event);

	return safec_perf_event_time_ctx_now(event, now);
}

static enum event_type_t get_event_type(struct perf_event *event)
{
	struct perf_event_context *ctx = safec_event_ctx(event);
	struct perf_event *leader = safec_event_leader(event);
	enum event_type_t event_type;

	lockdep_assert_held(&ctx->lock);

	/*
	 * It's 'group type', really, because if our group leader is
	 * pinned, so are we.
	 */
	if (leader != event)
		event = leader;

	event_type = event->attr.pinned ? EVENT_PINNED : EVENT_FLEXIBLE;
	if (!safec_ctx_task(ctx))
		event_type |= EVENT_CPU;

	return event_type;
}

/*
 * Helper function to initialize event group nodes.
 */
static void init_event_group(struct perf_event *event)
{
	RB_CLEAR_NODE(&event->group_node);
	event->group_index = 0;
}

/*
 * Extract pinned or flexible groups from the context
 * based on event attrs bits.
 */
static struct perf_event_groups *
get_event_groups(struct perf_event_context *ctx, const struct perf_event *event)
{
	if (event->attr.pinned)
		return &ctx->pinned_groups;
	else
		return &ctx->flexible_groups;
}

/*
 * Helper function to initializes perf_event_group trees.
 */
static void perf_event_groups_init(struct perf_event_groups *groups)
{
	groups->tree.rb_node = NULL;
	groups->index = 0;
}

static inline struct cgroup *__safec_nullable event_cgroup(const struct perf_event *event)
{
	struct cgroup *__safec_nullable cgroup = NULL;

#ifdef CONFIG_CGROUP_PERF
	if (event->cgrp)
		cgroup = event->cgrp->css.cgroup;
#endif

	return cgroup;
}

/*
 * Compare function for event groups;
 *
 * Implements complex key that first sorts by CPU and then by virtual index
 * which provides ordering when rotating groups for the same CPU.
 */
static __always_inline int
perf_event_groups_cmp(const int left_cpu, const struct pmu *left_pmu,
		      const struct cgroup *__safec_nullable left_cgroup,
		      const u64 left_group_index,
		      const struct perf_event *right)
{
	if (left_cpu < right->cpu)
		return -1;
	if (left_cpu > right->cpu)
		return 1;

	if (left_pmu) {
		struct perf_event_pmu_context *__safec_nullable right_epc =
			safec_event_epc(right);
		struct pmu *__safec_nullable right_pmu;

		if (!right_epc)
			return 1;
		right_pmu = safec_epc_pmu(right_epc);
		if (left_pmu < right_pmu)
			return -1;
		if (left_pmu > right_pmu)
			return 1;
	}

#ifdef CONFIG_CGROUP_PERF
	{
		const struct cgroup *right_cgroup = event_cgroup(right);

		if (left_cgroup != right_cgroup) {
			if (!left_cgroup) {
				/*
				 * Left has no cgroup but right does, no
				 * cgroups come first.
				 */
				return -1;
			}
			if (!right_cgroup) {
				/*
				 * Right has no cgroup but left does, no
				 * cgroups come first.
				 */
				return 1;
			}
			/* Two dissimilar cgroups, order by id. */
			if (cgroup_id(left_cgroup) < cgroup_id(right_cgroup))
				return -1;

			return 1;
		}
	}
#endif

	if (left_group_index < right->group_index)
		return -1;
	if (left_group_index > right->group_index)
		return 1;

	return 0;
}

#define __node_2_pe(node) \
	rb_entry((node), struct perf_event, group_node)

__unsafe static __always_inline struct perf_event *
safec_rb_to_pe(const struct rb_node *node)
{
	return __node_2_pe(node);
}

__unsafe static inline bool __group_less(struct rb_node *a, const struct rb_node *b)
{
	struct perf_event *e = __node_2_pe(a);
	struct perf_event_pmu_context *__safec_nullable epc = e->pmu_ctx;

	return perf_event_groups_cmp(e->cpu, epc ? epc->pmu : NULL, event_cgroup(e),
				     e->group_index, __node_2_pe(b)) < 0;
}

struct __group_key {
	int cpu;
	struct pmu *_Unchecked pmu;
	struct cgroup *_Unchecked cgroup;
};

__unsafe static inline int __group_cmp(const void *key, const struct rb_node *node)
{
#ifdef __SAFE_C__
	const struct __group_key *__single a =
		__unsafe_forge_single(const struct __group_key *, key);
#else
	const struct __group_key *a = key;
#endif
	const struct perf_event *b = __node_2_pe(node);

	/* partial/subtree match: @cpu, @pmu, @cgroup; ignore: @group_index */
	return perf_event_groups_cmp(a->cpu, a->pmu, a->cgroup, b->group_index, b);
}

__unsafe static inline int
__group_cmp_ignore_cgroup(const void *key, const struct rb_node *node)
{
#ifdef __SAFE_C__
	const struct __group_key *__single a =
		__unsafe_forge_single(const struct __group_key *, key);
#else
	const struct __group_key *a = key;
#endif
	const struct perf_event *b = __node_2_pe(node);

	/* partial/subtree match: @cpu, @pmu, ignore: @cgroup, @group_index */
	return perf_event_groups_cmp(a->cpu, a->pmu, event_cgroup(b),
				     b->group_index, b);
}

/*
 * Insert @event into @groups' tree; using
 *   {@event->cpu, @event->pmu_ctx->pmu, event_cgroup(@event), ++@groups->index}
 * as key. This places it last inside the {cpu,pmu,cgroup} subtree.
 */
static __always_inline void
safec_rb_add_group(struct rb_node *node, struct rb_root *tree)
{
	rb_add(node, tree, __group_less);
}

static void
perf_event_groups_insert(struct perf_event_groups *groups,
			 struct perf_event *event)
{
	event->group_index = ++groups->index;

	safec_rb_add_group(&event->group_node, &groups->tree);
}

/*
 * Helper function to insert event into the pinned or flexible groups.
 */
static void
add_event_to_groups(struct perf_event *event, struct perf_event_context *ctx)
{
	struct perf_event_groups *groups;

	groups = get_event_groups(ctx, event);
	perf_event_groups_insert(groups, event);
}

/*
 * Delete a group from a tree.
 */
static void
perf_event_groups_delete(struct perf_event_groups *groups,
			 struct perf_event *event)
{
	WARN_ON_ONCE(RB_EMPTY_NODE(&event->group_node) ||
		     safec_rb_empty(&groups->tree));

	rb_erase(&event->group_node, &groups->tree);
	init_event_group(event);
}

/*
 * Helper function to delete event from its groups.
 */
static void
del_event_from_groups(struct perf_event *event, struct perf_event_context *ctx)
{
	struct perf_event_groups *groups;

	groups = get_event_groups(ctx, event);
	perf_event_groups_delete(groups, event);
}

/*
 * Get the leftmost event in the {cpu,pmu,cgroup} subtree.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline struct rb_node *__safec_nullable
safec_rb_find_group(const struct rb_root *tree,
		    const struct __group_key *key)
{
	return rb_find_first(key, tree, __group_cmp);
}

__unsafe static __always_inline struct rb_node *__safec_nullable
safec_rb_find_group_ignore_cgroup(const struct rb_root *tree,
				  const struct __group_key *key)
{
	return rb_find_first(key, tree, __group_cmp_ignore_cgroup);
}

__unsafe static __always_inline struct rb_node *__safec_nullable
safec_rb_next_group(const struct rb_node *node, const struct __group_key *key)
{
	return rb_next_match(key, node, __group_cmp);
}

__unsafe static __always_inline struct perf_event *__safec_nullable
safec_perf_groups_tree_first(struct perf_event_groups *groups)
{
	return rb_entry_safe(rb_first(&groups->tree), struct perf_event, group_node);
}

__unsafe static __always_inline struct perf_event *__safec_nullable
safec_perf_groups_tree_next(const struct perf_event *pos)
{
	return rb_entry_safe(rb_next(&pos->group_node), struct perf_event, group_node);
}
#else
#define safec_rb_find_group(t, k)	rb_find_first((k), (t), __group_cmp)
#define safec_rb_find_group_ignore_cgroup(t, k) \
	rb_find_first((k), (t), __group_cmp_ignore_cgroup)
#define safec_rb_next_group(n, k)	rb_next_match((k), (n), __group_cmp)
static __always_inline struct perf_event *__safec_nullable
safec_perf_groups_tree_first(struct perf_event_groups *groups)
{
	return rb_entry_safe(rb_first(&groups->tree), struct perf_event, group_node);
}
static __always_inline struct perf_event *__safec_nullable
safec_perf_groups_tree_next(const struct perf_event *pos)
{
	return rb_entry_safe(rb_next(&pos->group_node), struct perf_event, group_node);
}
#endif

static struct perf_event *__safec_nullable
perf_event_groups_first(struct perf_event_groups *groups, int cpu,
			struct pmu *pmu, struct cgroup *__safec_nullable cgrp)
{
	struct __group_key key = {
		.cpu = cpu,
		.pmu = pmu,
		.cgroup = cgrp,
	};
	struct rb_node *node;

	node = safec_rb_find_group(&groups->tree, &key);
	if (node)
		return safec_rb_to_pe(node);

	return NULL;
}

static struct perf_event *__safec_nullable
perf_event_groups_next(struct perf_event *event, struct pmu *pmu)
{
	struct __group_key key = {
		.cpu = event->cpu,
		.pmu = pmu,
		.cgroup = event_cgroup(event),
	};
	struct rb_node *next;

	next = safec_rb_next_group(&event->group_node, &key);
	if (next)
		return safec_rb_to_pe(next);

	return NULL;
}

#define perf_event_groups_for_cpu_pmu(event, groups, cpu, pmu)		\
	for (event = perf_event_groups_first(groups, cpu, pmu, NULL);	\
	     event; event = perf_event_groups_next(event, pmu))

/*
 * Iterate through the whole groups tree.
 */
#define perf_event_groups_for_each(event, groups)			\
	for (event = safec_perf_groups_tree_first(groups); event;	\
	     event = safec_perf_groups_tree_next(event))

/*
 * Does the event attribute request inherit with PERF_SAMPLE_READ
 */
static inline bool has_inherit_and_sample_read(struct perf_event_attr *attr)
{
	return attr->inherit && (attr->sample_type & PERF_SAMPLE_READ);
}

/*
 * Add an event from the lists for its context.
 * Must be called with ctx->mutex and ctx->lock held.
 */
static void
list_add_event(struct perf_event *event, struct perf_event_context *ctx)
{
	lockdep_assert_held(&ctx->lock);

	WARN_ON_ONCE(event->attach_state & PERF_ATTACH_CONTEXT);
	event->attach_state |= PERF_ATTACH_CONTEXT;

	event->tstamp = perf_event_time(event);

	/*
	 * If we're a stand alone event or group leader, we go to the context
	 * list, group events are kept attached to the group so that
	 * perf_group_detach can, at all times, locate all siblings.
	 */
	if (safec_event_leader(event) == event) {
		event->group_caps = event->event_caps;
		add_event_to_groups(event, ctx);
	}

	list_add_rcu(&event->event_entry, &ctx->event_list);
	ctx->nr_events++;
	if (event->hw.flags & PERF_EVENT_FLAG_USER_READ_CNT)
		ctx->nr_user++;
	if (event->attr.inherit_stat)
		ctx->nr_stat++;
	if (has_inherit_and_sample_read(&event->attr))
		local_inc(&ctx->nr_no_switch_fast);

	if (event->state > PERF_EVENT_STATE_OFF)
		perf_cgroup_event_enable(event, ctx);

	ctx->generation++;
	if (safec_event_epc(event)) {
		struct perf_event_pmu_context *epc = safec_event_epc(event);

		if (epc)
			epc->nr_events++;
	}
}

/*
 * Initialize event state based on the perf_event_attr::disabled.
 */
static inline void perf_event__state_init(struct perf_event *event)
{
	event->state = event->attr.disabled ? PERF_EVENT_STATE_OFF :
					      PERF_EVENT_STATE_INACTIVE;
}

static int __perf_event_read_size(u64 read_format, int nr_siblings)
{
	int entry = sizeof(u64); /* value */
	int size = 0;
	int nr = 1;

	if (read_format & PERF_FORMAT_TOTAL_TIME_ENABLED)
		size += sizeof(u64);

	if (read_format & PERF_FORMAT_TOTAL_TIME_RUNNING)
		size += sizeof(u64);

	if (read_format & PERF_FORMAT_ID)
		entry += sizeof(u64);

	if (read_format & PERF_FORMAT_LOST)
		entry += sizeof(u64);

	if (read_format & PERF_FORMAT_GROUP) {
		nr += nr_siblings;
		size += sizeof(u64);
	}

	/*
	 * Since perf_event_validate_size() limits this to 16k and inhibits
	 * adding more siblings, this will never overflow.
	 */
	return size + nr * entry;
}

static void __perf_event_header_size(struct perf_event *event, u64 sample_type)
{
	struct perf_sample_data *data;
	u16 size = 0;

	if (sample_type & PERF_SAMPLE_IP)
		size += sizeof(data->ip);

	if (sample_type & PERF_SAMPLE_ADDR)
		size += sizeof(data->addr);

	if (sample_type & PERF_SAMPLE_PERIOD)
		size += sizeof(data->period);

	if (sample_type & PERF_SAMPLE_WEIGHT_TYPE)
		size += sizeof(data->weight.full);

	if (sample_type & PERF_SAMPLE_READ)
		size += event->read_size;

	if (sample_type & PERF_SAMPLE_DATA_SRC)
		size += sizeof(data->data_src.val);

	if (sample_type & PERF_SAMPLE_TRANSACTION)
		size += sizeof(data->txn);

	if (sample_type & PERF_SAMPLE_PHYS_ADDR)
		size += sizeof(data->phys_addr);

	if (sample_type & PERF_SAMPLE_CGROUP)
		size += sizeof(data->cgroup);

	if (sample_type & PERF_SAMPLE_DATA_PAGE_SIZE)
		size += sizeof(data->data_page_size);

	if (sample_type & PERF_SAMPLE_CODE_PAGE_SIZE)
		size += sizeof(data->code_page_size);

	event->header_size = size;
}

/*
 * Called at perf_event creation and when events are attached/detached from a
 * group.
 */
static void perf_event__header_size(struct perf_event *event)
{
	event->read_size =
		__perf_event_read_size(event->attr.read_format,
				       safec_event_leader(event)->nr_siblings);
	__perf_event_header_size(event, event->attr.sample_type);
}

static void perf_event__id_header_size(struct perf_event *event)
{
	struct perf_sample_data *data;
	u64 sample_type = event->attr.sample_type;
	u16 size = 0;

	if (sample_type & PERF_SAMPLE_TID)
		size += sizeof(data->tid_entry);

	if (sample_type & PERF_SAMPLE_TIME)
		size += sizeof(data->time);

	if (sample_type & PERF_SAMPLE_IDENTIFIER)
		size += sizeof(data->id);

	if (sample_type & PERF_SAMPLE_ID)
		size += sizeof(data->id);

	if (sample_type & PERF_SAMPLE_STREAM_ID)
		size += sizeof(data->stream_id);

	if (sample_type & PERF_SAMPLE_CPU)
		size += sizeof(data->cpu_entry);

	event->id_header_size = size;
}

/*
 * Check that adding an event to the group does not result in anybody
 * overflowing the 64k event limit imposed by the output buffer.
 *
 * Specifically, check that the read_size for the event does not exceed 16k,
 * read_size being the one term that grows with groups size. Since read_size
 * depends on per-event read_format, also (re)check the existing events.
 *
 * This leaves 48k for the constant size fields and things like callchains,
 * branch stacks and register sets.
 */
static bool perf_event_validate_size(struct perf_event *event)
{
	struct perf_event *sibling, *group_leader = safec_event_leader(event);

	if (__perf_event_read_size(event->attr.read_format,
				   group_leader->nr_siblings + 1) > 16*1024)
		return false;

	if (__perf_event_read_size(group_leader->attr.read_format,
				   group_leader->nr_siblings + 1) > 16*1024)
		return false;

	/*
	 * When creating a new group leader, group_leader->ctx is initialized
	 * after the size has been validated, but we cannot safely use
	 * for_each_sibling_event() until group_leader->ctx is set. A new group
	 * leader cannot have any siblings yet, so we can safely skip checking
	 * the non-existent siblings.
	 */
	if (event == group_leader)
		return true;

	safec_for_each_sibling(sibling, group_leader) {
		if (__perf_event_read_size(sibling->attr.read_format,
					   group_leader->nr_siblings + 1) > 16*1024)
			return false;
	}

	return true;
}

static void perf_group_attach(struct perf_event *event)
{
	struct perf_event_context *__safec_nullable ctx = safec_event_ctx(event);
	struct perf_event *group_leader = safec_event_leader(event), *pos;

	if (WARN_ON_ONCE(!ctx))
		return;
	lockdep_assert_held(&ctx->lock);

	/*
	 * We can have double attach due to group movement (move_group) in
	 * perf_event_open().
	 */
	if (event->attach_state & PERF_ATTACH_GROUP)
		return;

	event->attach_state |= PERF_ATTACH_GROUP;

	if (group_leader == event)
		return;

	WARN_ON_ONCE(safec_event_ctx(group_leader) != safec_event_ctx(event));

	safec_event_link_to_leader(event);

	perf_event__header_size(safec_event_leader(event));

	safec_for_each_sibling(pos, safec_event_leader(event))
		perf_event__header_size(pos);
}

/*
 * Remove an event from the lists for its context.
 * Must be called with ctx->mutex and ctx->lock held.
 */
static void
list_del_event(struct perf_event *event, struct perf_event_context *ctx)
{
	WARN_ON_ONCE(safec_event_ctx(event) != ctx);
	lockdep_assert_held(&ctx->lock);

	/*
	 * We can have double detach due to exit/hot-unplug + close.
	 */
	if (!(event->attach_state & PERF_ATTACH_CONTEXT))
		return;

	event->attach_state &= ~PERF_ATTACH_CONTEXT;

	ctx->nr_events--;
	if (event->hw.flags & PERF_EVENT_FLAG_USER_READ_CNT)
		ctx->nr_user--;
	if (event->attr.inherit_stat)
		ctx->nr_stat--;
	if (has_inherit_and_sample_read(&event->attr))
		local_dec(&ctx->nr_no_switch_fast);

	list_del_rcu(&event->event_entry);

	if (safec_event_leader(event) == event)
		del_event_from_groups(event, ctx);

	ctx->generation++;
	if (safec_event_epc(event)) {
		struct perf_event_pmu_context *epc = safec_event_epc(event);

		if (epc)
			epc->nr_events--;
	}
}

static int
perf_aux_output_match(struct perf_event *event, struct perf_event *aux_event)
{
	if (!safec_has_aux(aux_event))
		return 0;

	return safec_event_pmu_aux_match_op(event, aux_event);
}

static void put_event(struct perf_event *event);
static void __event_disable(struct perf_event *event,
			    struct perf_event_context *ctx,
			    enum perf_event_state state);

__unsafe static void perf_put_aux_event(struct perf_event *event)
{
	struct perf_event_context *ctx = event->ctx;
	struct perf_event *iter;

	/*
	 * If event uses aux_event tear down the link
	 */
	if (event->aux_event) {
		iter = event->aux_event;
		event->aux_event = NULL;
		put_event(iter);
		return;
	}

	/*
	 * If the event is an aux_event, tear down all links to
	 * it from other events.
	 */
	for_each_sibling_event(iter, event) {
		if (iter->aux_event != event)
			continue;

		iter->aux_event = NULL;
		put_event(event);

		/*
		 * If it's ACTIVE, schedule it out and put it into ERROR
		 * state so that we don't try to schedule it again. Note
		 * that perf_event_enable() will clear the ERROR status.
		 */
		__event_disable(iter, ctx, PERF_EVENT_STATE_ERROR);
	}
}

static bool perf_need_aux_event(struct perf_event *event)
{
	return event->attr.aux_output || safec_has_aux_action(event);
}

static int perf_get_aux_event(struct perf_event *event,
			      struct perf_event *group_leader)
{
	struct pmu *__safec_nullable leader_pmu;

	/*
	 * Our group leader must be an aux event if we want to be
	 * an aux_output. This way, the aux event will precede its
	 * aux_output events in the group, and therefore will always
	 * schedule first.
	 */
	if (!group_leader)
		return 0;

	/*
	 * aux_output and aux_sample_size are mutually exclusive.
	 */
	if (event->attr.aux_output && event->attr.aux_sample_size)
		return 0;

	if (event->attr.aux_output &&
	    !perf_aux_output_match(event, group_leader))
		return 0;

	leader_pmu = safec_event_pmu(group_leader);
	if (!leader_pmu)
		return 0;
	if ((event->attr.aux_pause || event->attr.aux_resume) &&
	    !(leader_pmu->capabilities & PERF_PMU_CAP_AUX_PAUSE))
		return 0;

	if (event->attr.aux_sample_size && !safec_pmu_has_snapshot_aux(leader_pmu))
		return 0;

	if (!atomic_long_inc_not_zero(&group_leader->refcount))
		return 0;

	/*
	 * Link aux_outputs to their aux event; this is undone in
	 * perf_group_detach() by perf_put_aux_event(). When the
	 * group in torn down, the aux_output events loose their
	 * link to the aux_event and can't schedule any more.
	 */
	safec_event_set_aux(event, group_leader);

	return 1;
}

static inline struct list_head *get_event_list(struct perf_event *event)
{
#ifdef __SAFE_C__
	struct perf_event_pmu_context *epc = __safec_event_pmu_ctx(event);

	return event->attr.pinned ? &epc->pinned_active :
				    &epc->flexible_active;
#else
	return event->attr.pinned ? &event->pmu_ctx->pinned_active :
				    &event->pmu_ctx->flexible_active;
#endif
}

__unsafe static __always_inline void
safec_event_add_active_tail(struct perf_event *event)
{
	list_add_tail(&event->active_list, get_event_list(event));
}

/* @sibling must already be unlinked from its old leader's sibling_list. */
__unsafe static __always_inline void
safec_promote_self_leader(struct perf_event *sibling)
{
	safec_event_set_leader(sibling, sibling);
}

static void perf_promote_sibling_to_leader(struct perf_event *sibling,
					   struct perf_event_context *ctx,
					   int group_caps)
{
	/*
	 * Events that have PERF_EV_CAP_SIBLING require being part of
	 * a group and cannot exist on their own, schedule them out
	 * and move them into the ERROR state. Also see
	 * _perf_event_enable(), it will not be able to recover this
	 * ERROR state.
	 */
	if (sibling->event_caps & PERF_EV_CAP_SIBLING)
		__event_disable(sibling, ctx, PERF_EVENT_STATE_ERROR);

	safec_promote_self_leader(sibling);
	sibling->group_caps = group_caps;

	if (sibling->attach_state & PERF_ATTACH_CONTEXT) {
		add_event_to_groups(sibling, ctx);

		if (sibling->state == PERF_EVENT_STATE_ACTIVE)
			safec_event_add_active_tail(sibling);
	}

	perf_event__header_size(sibling);
}

__unsafe static __always_inline void
safec_promote_sibling_own_ctx(struct perf_event *event, int group_caps)
{
	perf_promote_sibling_to_leader(event, safec_event_ctx(event),
				       group_caps);
}

static void perf_group_detach(struct perf_event *event)
{
	struct perf_event *leader = safec_event_leader(event);
	struct perf_event *sibling, *tmp;
	struct perf_event_context *ctx = safec_event_ctx(event);

	lockdep_assert_held(&ctx->lock);

	/*
	 * We can have double detach due to exit/hot-unplug + close.
	 */
	if (!(event->attach_state & PERF_ATTACH_GROUP))
		return;

	event->attach_state &= ~PERF_ATTACH_GROUP;

	perf_put_aux_event(event);

	leader = safec_event_leader(event);
	/*
	 * If this is a sibling, remove it from its group.
	 */
	if (leader != event) {
		safec_event_unlink_from_leader(event);
		safec_promote_sibling_own_ctx(event, event->event_caps);
		goto out;
	}

	/*
	 * If this was a group event with sibling events then
	 * upgrade the siblings to singleton events by adding them
	 * to whatever list we are on.
	 */
	while ((sibling = safec_sib_list_first(&event->sibling_list)) != NULL) {
		int group_caps = event->group_caps;

		list_del_init(&sibling->sibling_list);

		/* Inherit group flags from the previous leader */
		safec_promote_sibling_own_ctx(sibling, group_caps);

		WARN_ON_ONCE(safec_event_ctx(sibling) != safec_event_ctx(event));
	}
	event->nr_siblings = 0;

out:
	leader = safec_event_leader(event);
	safec_for_each_sibling(tmp, leader)
		perf_event__header_size(tmp);

	perf_event__header_size(leader);
}

static void perf_child_detach(struct perf_event *event)
{
	struct perf_event *__safec_nullable parent_event = safec_event_parent(event);

	if (!(event->attach_state & PERF_ATTACH_CHILD))
		return;

	event->attach_state &= ~PERF_ATTACH_CHILD;

	if (WARN_ON_ONCE(!parent_event))
		return;

	/*
	 * Can't check this from an IPI, the holder is likey another CPU.
	 *
	lockdep_assert_held(&parent_event->child_mutex);
	 */

	list_del_init(&event->child_list);
}

static bool is_orphaned_event(struct perf_event *event)
{
	return event->state == PERF_EVENT_STATE_DEAD;
}

static inline int
event_filter_match(struct perf_event *event)
{
	return (event->cpu == -1 || event->cpu == smp_processor_id()) &&
	       perf_cgroup_match(event);
}

static inline bool is_event_in_freq_mode(const struct perf_event *event)
{
	return event->attr.freq && event->attr.sample_freq;
}

__unsafe static __always_inline struct perf_cpu_pmu_context *
safec_event_cpc(struct perf_event *event)
{
	return this_cpc(safec_epc_pmu(safec_event_epc(event)));
}

__unsafe static __always_inline struct pmu *
safec_event_epc_pmu(struct perf_event *event)
{
	return safec_epc_pmu(safec_event_epc(event));
}

__unsafe static __always_inline void
safec_event_sched_out_finish(struct perf_event *event)
{
	struct perf_event_context *ctx = safec_event_ctx(event);
	struct perf_event_pmu_context *epc = safec_event_epc(event);
	struct pmu *pmu = safec_epc_pmu(epc);
	struct perf_cpu_pmu_context *cpc = this_cpc(pmu);

	if (!safec_is_software_event(event))
		cpc->active_oncpu--;
	if (is_event_in_freq_mode(event)) {
		ctx->nr_freq--;
		epc->nr_freq--;
	}
	if (event->attr.exclusive || !cpc->active_oncpu)
		cpc->exclusive = 0;

	perf_pmu_enable(pmu);
}

__unsafe static __always_inline void
safec_event_pmu_enable(struct perf_event *event)
{
	struct perf_event_pmu_context *__safec_nullable epc = safec_event_epc(event);

	if (epc)
		perf_pmu_enable(safec_epc_pmu(epc));
}

static void
event_sched_out(struct perf_event *event, struct perf_event_context *ctx)
{
	struct perf_event_pmu_context *__safec_nullable epc;
	struct perf_cpu_pmu_context *cpc;
	struct pmu *pmu;
	enum perf_event_state state = PERF_EVENT_STATE_INACTIVE;

	if (!safec_event_epc(event))
		return;

	// XXX cpc serialization, probably per-cpu IRQ disabled

	WARN_ON_ONCE(safec_event_ctx(event) != ctx);
	lockdep_assert_held(&ctx->lock);

	if (event->state != PERF_EVENT_STATE_ACTIVE)
		return;

	/*
	 * Asymmetry; we only schedule events _IN_ through ctx_sched_in(), but
	 * we can schedule events _OUT_ individually through things like
	 * __perf_remove_from_context().
	 */
	list_del_init(&event->active_list);

	epc = safec_event_epc(event);
	if (!epc)
		return;
	pmu = safec_epc_pmu(epc);
	cpc = this_cpc(pmu);

	perf_pmu_disable(pmu);

	safec_event_pmu_del_op(event, 0);
	event->oncpu = -1;

	if (event->pending_disable) {
		event->pending_disable = 0;
		perf_cgroup_event_disable(event, ctx);
		state = PERF_EVENT_STATE_OFF;
	}

	perf_event_set_state(event, state);

	safec_event_sched_out_finish(event);
}

static void
group_sched_out(struct perf_event *group_event, struct perf_event_context *ctx)
{
	struct perf_event_pmu_context *__safec_nullable epc = safec_event_epc(group_event);
	struct perf_event *event;

	if (group_event->state != PERF_EVENT_STATE_ACTIVE || !epc)
		return;

	perf_assert_pmu_disabled(safec_epc_pmu(epc));

	event_sched_out(group_event, ctx);

	/*
	 * Schedule out siblings (if any):
	 */
	safec_for_each_sibling(event, group_event)
		event_sched_out(event, ctx);
}

static inline void
__ctx_time_update(struct perf_cpu_context *__safec_nullable cpuctx,
		  struct perf_event_context *ctx,
		  bool final, enum event_type_t event_type)
{
	if (ctx->is_active & EVENT_TIME) {
		if (ctx->is_active & EVENT_FROZEN)
			return;

		update_context_time(ctx);
		/* vPMU should not stop time */
		if (cpuctx)
			update_cgrp_time_from_cpuctx(cpuctx, !(event_type & EVENT_GUEST) && final);
	}
}

static inline void
ctx_time_update(struct perf_cpu_context *__safec_nullable cpuctx,
		struct perf_event_context *ctx)
{
	__ctx_time_update(cpuctx, ctx, false, 0);
}

/*
 * To be used inside perf_ctx_lock() / perf_ctx_unlock(). Lasts until perf_ctx_unlock().
 */
static inline void
ctx_time_freeze(struct perf_cpu_context *__safec_nullable cpuctx,
		struct perf_event_context *ctx)
{
	ctx_time_update(cpuctx, ctx);
	if (ctx->is_active & EVENT_TIME)
		ctx->is_active |= EVENT_FROZEN;
}

static inline void
ctx_time_update_event(struct perf_event_context *ctx, struct perf_event *event)
{
	if (ctx->is_active & EVENT_TIME) {
		if (ctx->is_active & EVENT_FROZEN)
			return;
		update_context_time(ctx);
		update_cgrp_time_from_event(event);
	}
}

__unsafe static __always_inline void
safec_ctx_time_update_own_event(struct perf_event *event)
{
	ctx_time_update_event(safec_event_ctx(event), event);
}

#define DETACH_GROUP	0x01UL
#define DETACH_CHILD	0x02UL
#define DETACH_EXIT	0x04UL
#define DETACH_REVOKE	0x08UL
#define DETACH_DEAD	0x10UL

/*
 * Cross CPU call to remove a performance event
 *
 * We disable the event on the hardware level first. After that we
 * remove it from the context list.
 */
static void
__perf_remove_from_context(struct perf_event *event,
			   struct perf_cpu_context *__safec_nullable cpuctx,
			   struct perf_event_context *ctx,
			   void *__safec_nullable info)
{
	struct perf_event_pmu_context *__safec_nullable pmu_ctx = safec_event_epc(event);
	struct pmu *pmu;
	enum perf_event_state state = PERF_EVENT_STATE_OFF;
	unsigned long flags = (unsigned long)info;

	if (!pmu_ctx)
		return;
	pmu = safec_epc_pmu(pmu_ctx);
	perf_pmu_disable(pmu);
	ctx_time_update(cpuctx, ctx);

	/*
	 * Ensure event_sched_out() switches to OFF, at the very least
	 * this avoids raising perf_pending_task() at this time.
	 */
	if (flags & DETACH_EXIT)
		state = PERF_EVENT_STATE_EXIT;
	if (flags & DETACH_REVOKE)
		state = PERF_EVENT_STATE_REVOKED;
	if (flags & DETACH_DEAD)
		state = PERF_EVENT_STATE_DEAD;

	/*
	 * When disabling a group leader, the whole group becomes ineligible
	 * to run, so schedule out the full group.
	 */
	if (!(flags & DETACH_GROUP) && event == safec_event_leader(event))
		group_sched_out(event, ctx);

	__event_disable(event, ctx, state);

	if (flags & DETACH_GROUP)
		perf_group_detach(event);
	if (flags & DETACH_CHILD)
		perf_child_detach(event);
	list_del_event(event, ctx);

	pmu_ctx = safec_event_epc(event);
	if (pmu_ctx && !pmu_ctx->nr_events) {
		pmu_ctx->rotate_necessary = 0;

		if (safec_ctx_task(ctx) && ctx->is_active) {
			struct perf_cpu_pmu_context *cpc = this_cpc(safec_epc_pmu(pmu_ctx));

			WARN_ON_ONCE(safec_cpc_task_epc(cpc) &&
				     safec_cpc_task_epc(cpc) != pmu_ctx);
			safec_cpc_set_task_epc(cpc, NULL);
		}
	}

	if (!ctx->nr_events && ctx->is_active && cpuctx) {
		if (ctx == &cpuctx->ctx)
			update_cgrp_time_from_cpuctx(cpuctx, true);

		ctx->is_active = 0;
		if (safec_ctx_task(ctx)) {
			WARN_ON_ONCE(__safec_cpuctx_task_ctx(cpuctx) != ctx);
			safec_cpuctx_set_task_ctx(cpuctx, NULL);
		}
	}
	safec_event_pmu_enable(event);
}

/*
 * Remove the event from a task's (or a CPU's) list of events.
 *
 * If event->ctx is a cloned context, callers must make sure that
 * every task struct that event->ctx->task could possibly point to
 * remains valid.  This is OK when called from perf_release since
 * that only calls us on the top-level context, which can't be a clone.
 * When called from perf_event_exit_task, it's OK because the
 * context has been detached from its task.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
safec_perf_remove_local_ctx(struct perf_event *event,
			    struct perf_cpu_context *cpuctx,
			    struct perf_event_context *ctx,
			    unsigned long flags)
{
	__perf_remove_from_context(event, cpuctx, ctx,
				   __safec_perf_forge_ulong(flags));
}

__unsafe static __always_inline void
safec_perf_remove_ipi_ctx(struct perf_event *event, unsigned long flags)
{
	event_function_call(event, __perf_remove_from_context,
			    __safec_perf_forge_ulong(flags));
}
#else
#define safec_perf_remove_local_ctx(event, cpuctx, ctx, flags) \
	__perf_remove_from_context((event), (cpuctx), (ctx), (void *)(flags))
#define safec_perf_remove_ipi_ctx(event, flags) \
	event_function_call((event), __perf_remove_from_context, (void *)(flags))
#endif

__unsafe static __always_inline void
safec_perf_remove_local_own_ctx(struct perf_event *event, unsigned long flags)
{
	safec_perf_remove_local_ctx(event, perf_this_cpuctx(),
				    safec_event_ctx(event), flags);
}

static void perf_remove_from_context(struct perf_event *event, unsigned long flags)
{
	struct perf_event_context *ctx = safec_event_ctx(event);

	lockdep_assert_held(&ctx->mutex);

	/*
	 * Because of perf_event_exit_task(), perf_remove_from_context() ought
	 * to work in the face of TASK_TOMBSTONE, unlike every other
	 * event_function_call() user.
	 */
	raw_spin_lock_irq(&ctx->lock);
	if (!ctx->is_active) {
		safec_perf_remove_local_own_ctx(event, flags);
		ctx = safec_event_ctx(event);
		raw_spin_unlock_irq(&ctx->lock);
		return;
	}
	raw_spin_unlock_irq(&ctx->lock);

	safec_perf_remove_ipi_ctx(event, flags);
}

static void __event_disable(struct perf_event *event,
			    struct perf_event_context *ctx,
			    enum perf_event_state state)
{
	event_sched_out(event, ctx);
	if (event->state > PERF_EVENT_STATE_OFF)
		perf_cgroup_event_disable(event, ctx);
	perf_event_set_state(event, min(event->state, state));
}

/*
 * Cross CPU call to disable a performance event
 */
static void __perf_event_disable(struct perf_event *event,
				 struct perf_cpu_context *__safec_nullable cpuctx,
				 struct perf_event_context *ctx,
				 void *__safec_nullable info)
{
	struct perf_event_pmu_context *__safec_nullable epc = safec_event_epc(event);
	struct pmu *pmu;

	if (event->state < PERF_EVENT_STATE_INACTIVE || !epc)
		return;

	pmu = safec_epc_pmu(epc);
	perf_pmu_disable(pmu);
	ctx_time_update_event(ctx, event);

	/*
	 * When disabling a group leader, the whole group becomes ineligible
	 * to run, so schedule out the full group.
	 */
	if (event == safec_event_leader(event))
		group_sched_out(event, ctx);

	/*
	 * But only mark the leader OFF; the siblings will remain
	 * INACTIVE.
	 */
	__event_disable(event, ctx, PERF_EVENT_STATE_OFF);

	epc = safec_event_epc(event);
	if (epc)
		perf_pmu_enable(safec_epc_pmu(epc));
}

/*
 * Disable an event.
 *
 * If event->ctx is a cloned context, callers must make sure that
 * every task struct that event->ctx->task could possibly point to
 * remains valid.  This condition is satisfied when called through
 * perf_event_for_each_child or perf_event_for_each because they
 * hold the top-level event's child_mutex, so any descendant that
 * goes to exit will block in perf_event_exit_event().
 *
 * When called from perf_pending_disable it's OK because event->ctx
 * is the current context on this CPU and preemption is disabled,
 * hence we can't get into perf_event_task_sched_out for this context.
 */
static void _perf_event_disable(struct perf_event *event)
{
	struct perf_event_context *ctx = safec_event_ctx(event);

	raw_spin_lock_irq(&ctx->lock);
	if (event->state <= PERF_EVENT_STATE_OFF) {
		raw_spin_unlock_irq(&ctx->lock);
		return;
	}
	raw_spin_unlock_irq(&ctx->lock);

	event_function_call(event, __perf_event_disable, NULL);
}

void perf_event_disable_local(struct perf_event *event)
{
	event_function_local(event, __perf_event_disable, NULL);
}

/*
 * Strictly speaking kernel users cannot create groups and therefore this
 * interface does not need the perf_event_ctx_lock() magic.
 */
void perf_event_disable(struct perf_event *event)
{
	struct perf_event_context *ctx;

	ctx = perf_event_ctx_lock(event);
	_perf_event_disable(event);
	safec_event_ctx_unlock(event);
}
EXPORT_SYMBOL_GPL(perf_event_disable);

void perf_event_disable_inatomic(struct perf_event *event)
{
	event->pending_disable = 1;
	irq_work_queue(&event->pending_disable_irq);
}

#define MAX_INTERRUPTS (~0ULL)

static void perf_log_throttle(struct perf_event *event, int enable);
static void perf_log_itrace_start(struct perf_event *event);

static void perf_event_unthrottle(struct perf_event *event, bool start)
{
	if (event->state != PERF_EVENT_STATE_ACTIVE)
		return;

	event->hw.interrupts = 0;
	if (start)
		safec_event_pmu_start_op(event, 0);
	if (event == safec_event_leader(event))
		perf_log_throttle(event, 1);
}

static void perf_event_throttle(struct perf_event *event)
{
	if (event->state != PERF_EVENT_STATE_ACTIVE)
		return;

	event->hw.interrupts = MAX_INTERRUPTS;
	safec_event_pmu_stop_op(event, 0);
	if (event == safec_event_leader(event))
		perf_log_throttle(event, 0);
}

static void perf_event_unthrottle_group(struct perf_event *event, bool skip_start_event)
{
	struct perf_event *sibling, *leader = safec_event_leader(event);

	perf_event_unthrottle(leader, skip_start_event ? leader != event : true);
	safec_for_each_sibling(sibling, leader)
		perf_event_unthrottle(sibling, skip_start_event ? sibling != event : true);
}

static void perf_event_throttle_group(struct perf_event *event)
{
	struct perf_event *sibling, *leader = safec_event_leader(event);

	perf_event_throttle(leader);
	safec_for_each_sibling(sibling, leader)
		perf_event_throttle(sibling);
}

__unsafe static __always_inline void
safec_event_sched_in_acct(struct perf_event *event)
{
	struct perf_event_context *ctx = safec_event_ctx(event);
	struct perf_event_pmu_context *epc = safec_event_epc(event);
	struct perf_cpu_pmu_context *cpc = this_cpc(safec_epc_pmu(epc));

	if (!safec_is_software_event(event))
		cpc->active_oncpu++;
	if (is_event_in_freq_mode(event)) {
		ctx->nr_freq++;
		epc->nr_freq++;
	}
	if (event->attr.exclusive)
		cpc->exclusive = 1;
}

static int
event_sched_in(struct perf_event *event, struct perf_event_context *ctx)
{
	struct perf_event_pmu_context *__safec_nullable epc = safec_event_epc(event);
	struct perf_cpu_pmu_context *cpc;
	struct pmu *pmu;
	int ret = 0;

	if (!epc)
		return -EINVAL;
	pmu = safec_epc_pmu(epc);
	cpc = this_cpc(pmu);

	WARN_ON_ONCE(safec_event_ctx(event) != ctx);

	lockdep_assert_held(&ctx->lock);

	if (event->state <= PERF_EVENT_STATE_OFF)
		return 0;

	WRITE_ONCE(event->oncpu, smp_processor_id());
	/*
	 * Order event::oncpu write to happen before the ACTIVE state is
	 * visible. This allows perf_event_{stop,read}() to observe the correct
	 * ->oncpu if it sees ACTIVE.
	 */
	smp_wmb();
	perf_event_set_state(event, PERF_EVENT_STATE_ACTIVE);

	epc = safec_event_epc(event);
	if (!epc)
		return -EINVAL;
	pmu = safec_epc_pmu(epc);
	cpc = this_cpc(pmu);

	/*
	 * Unthrottle events, since we scheduled we might have missed several
	 * ticks already, also for a heavily scheduling task there is little
	 * guarantee it'll get a tick in a timely manner.
	 */
	if (unlikely(event->hw.interrupts == MAX_INTERRUPTS))
		perf_event_unthrottle(event, false);

	pmu = safec_event_epc_pmu(event);
	perf_pmu_disable(pmu);

	perf_log_itrace_start(event);

	if (safec_event_pmu_add_op(event, PERF_EF_START)) {
		perf_event_set_state(event, PERF_EVENT_STATE_INACTIVE);
		event->oncpu = -1;
		ret = -EAGAIN;
		goto out;
	}

	safec_event_sched_in_acct(event);

out:
	safec_event_pmu_enable(event);

	return ret;
}

__unsafe static __always_inline int
group_sched_in_impl(struct perf_event *group_event, struct perf_event_context *ctx)
{
	struct perf_event_pmu_context *__safec_nullable epc = safec_event_epc(group_event);
	struct perf_event *event, *partial_group = NULL;
	struct pmu *pmu;

	if (group_event->state == PERF_EVENT_STATE_OFF || !epc)
		return 0;

	pmu = safec_epc_pmu(epc);

	safec_pmu_txn_start(pmu, PERF_PMU_TXN_ADD);

	if (event_sched_in(group_event, ctx))
		goto error;

	/*
	 * Schedule in siblings as one group (if any):
	 */
	safec_for_each_sibling(event, group_event) {
		if (event_sched_in(event, ctx)) {
			partial_group = event;
			goto group_error;
		}
	}

	epc = safec_event_epc(group_event);
	if (epc && !safec_pmu_txn_commit(safec_epc_pmu(epc)))
		return 0;

	safec_for_each_sibling(event, group_event)
		event_sched_out(event, ctx);
	event_sched_out(group_event, ctx);
	goto error;

group_error:
	/*
	 * Groups can be scheduled in as one unit only, so undo any
	 * partial group before returning:
	 * The events up to the failed event are scheduled out normally.
	 */
	safec_for_each_sibling(event, group_event) {
		if (event == partial_group)
			break;

		event_sched_out(event, ctx);
	}
	event_sched_out(group_event, ctx);

error:
	safec_pmu_txn_cancel(pmu);
	return -EAGAIN;
}

static int
group_sched_in(struct perf_event *group_event, struct perf_event_context *ctx)
{
	return group_sched_in_impl(group_event, ctx);
}

/*
 * Work out whether we can put this event group on the CPU now.
 */
static int group_can_go_on(struct perf_event *event, int can_add_hw)
{
	struct perf_event_pmu_context *__safec_nullable epc = safec_event_epc(event);
	struct perf_cpu_pmu_context *cpc;

	if (!epc)
		return 0;
	cpc = this_cpc(safec_epc_pmu(epc));

	/*
	 * Groups consisting entirely of software events can always go on.
	 */
	if (event->group_caps & PERF_EV_CAP_SOFTWARE)
		return 1;
	/*
	 * If an exclusive group is already on, no other hardware
	 * events can go on.
	 */
	if (cpc->exclusive)
		return 0;
	/*
	 * If this group is exclusive and there are already
	 * events on the CPU, it can't go on.
	 */
	if (event->attr.exclusive && !list_empty(get_event_list(event)))
		return 0;
	/*
	 * Otherwise, try to add it if all previous groups were able
	 * to go on.
	 */
	return can_add_hw;
}

static void add_event_to_ctx(struct perf_event *event,
			       struct perf_event_context *ctx)
{
	list_add_event(event, ctx);
	perf_group_attach(event);
}

static void task_ctx_sched_out(struct perf_event_context *ctx,
			       struct pmu *__safec_nullable pmu,
			       enum event_type_t event_type)
{
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct perf_event_context *__safec_nullable task_ctx = __safec_cpuctx_task_ctx(cpuctx);

	if (!task_ctx)
		return;

	if (WARN_ON_ONCE(ctx != task_ctx))
		return;

	ctx_sched_out(ctx, pmu, event_type);
}

static void perf_event_sched_in(struct perf_cpu_context *cpuctx,
				struct perf_event_context *__safec_nullable ctx,
				struct pmu *__safec_nullable pmu,
				enum event_type_t event_type)
{
	ctx_sched_in(&cpuctx->ctx, pmu, EVENT_PINNED | event_type);
	if (ctx)
		ctx_sched_in(ctx, pmu, EVENT_PINNED | event_type);
	ctx_sched_in(&cpuctx->ctx, pmu, EVENT_FLEXIBLE | event_type);
	if (ctx)
		ctx_sched_in(ctx, pmu, EVENT_FLEXIBLE | event_type);
}

/*
 * We want to maintain the following priority of scheduling:
 *  - CPU pinned (EVENT_CPU | EVENT_PINNED)
 *  - task pinned (EVENT_PINNED)
 *  - CPU flexible (EVENT_CPU | EVENT_FLEXIBLE)
 *  - task flexible (EVENT_FLEXIBLE).
 *
 * In order to avoid unscheduling and scheduling back in everything every
 * time an event is added, only do it for the groups of equal priority and
 * below.
 *
 * This can be called after a batch operation on task events, in which case
 * event_type is a bit mask of the types of events involved. For CPU events,
 * event_type is only either EVENT_PINNED or EVENT_FLEXIBLE.
 */
static void ctx_resched(struct perf_cpu_context *cpuctx,
			struct perf_event_context *task_ctx,
			struct pmu *pmu, enum event_type_t event_type)
{
	bool cpu_event = !!(event_type & EVENT_CPU);
	struct perf_event_pmu_context *epc;

	/*
	 * If pinned groups are involved, flexible groups also need to be
	 * scheduled out.
	 */
	if (event_type & EVENT_PINNED)
		event_type |= EVENT_FLEXIBLE;

	event_type &= EVENT_ALL;

	for_each_epc(epc, &cpuctx->ctx, pmu, 0)
		perf_pmu_disable(safec_epc_pmu(epc));

	if (task_ctx) {
		for_each_epc(epc, task_ctx, pmu, 0)
			perf_pmu_disable(safec_epc_pmu(epc));

		task_ctx_sched_out(task_ctx, pmu, event_type);
	}

	/*
	 * Decide which cpu ctx groups to schedule out based on the types
	 * of events that caused rescheduling:
	 *  - EVENT_CPU: schedule out corresponding groups;
	 *  - EVENT_PINNED task events: schedule out EVENT_FLEXIBLE groups;
	 *  - otherwise, do nothing more.
	 */
	if (cpu_event)
		ctx_sched_out(&cpuctx->ctx, pmu, event_type);
	else if (event_type & EVENT_PINNED)
		ctx_sched_out(&cpuctx->ctx, pmu, EVENT_FLEXIBLE);

	perf_event_sched_in(cpuctx, task_ctx, pmu, 0);

	for_each_epc(epc, &cpuctx->ctx, pmu, 0)
		perf_pmu_enable(safec_epc_pmu(epc));

	if (task_ctx) {
		for_each_epc(epc, task_ctx, pmu, 0)
			perf_pmu_enable(safec_epc_pmu(epc));
	}
}

void perf_pmu_resched(struct pmu *pmu)
{
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct perf_event_context *task_ctx = __safec_cpuctx_task_ctx(cpuctx);

	perf_ctx_lock(cpuctx, task_ctx);
	ctx_resched(cpuctx, task_ctx, pmu, EVENT_ALL|EVENT_CPU);
	perf_ctx_unlock(cpuctx, task_ctx);
}

static void add_event_to_ctx(struct perf_event *event,
			     struct perf_event_context *ctx);
__unsafe static __always_inline void
safec_add_event_to_own_ctx(struct perf_event *event)
{
	add_event_to_ctx(event, safec_event_ctx(event));
}

/*
 * Cross CPU call to install and enable a performance event
 *
 * Very similar to remote_function() + event_function() but cannot assume that
 * things like ctx->is_active and cpuctx->task_ctx are set.
 */
__unsafe static __always_inline int __perf_install_in_context_impl(void *info)
{
#ifdef __SAFE_C__
	struct perf_event *__single event = safec_perf_forge_event(info);
#else
	struct perf_event *event = info;
#endif
	struct perf_event_context *ctx = safec_event_ctx(event);
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct perf_event_context *task_ctx = __safec_cpuctx_task_ctx(cpuctx);
	struct task_struct *__safec_nullable ctx_task = safec_ctx_task(ctx);
	struct perf_event_pmu_context *__safec_nullable epc;
	bool reprogram = true;
	int ret = 0;

	raw_spin_lock(&cpuctx->ctx.lock);
	if (ctx_task) {
		raw_spin_lock(&ctx->lock);
		task_ctx = ctx;

		reprogram = safec_is_current(ctx_task);

		/*
		 * If the task is running, it must be running on this CPU,
		 * otherwise we cannot reprogram things.
		 *
		 * If its not running, we don't care, ctx->lock will
		 * serialize against it becoming runnable.
		 */
		if (task_curr(ctx_task) && !reprogram) {
			ret = -ESRCH;
			goto unlock;
		}

		WARN_ON_ONCE(reprogram && __safec_cpuctx_task_ctx(cpuctx) &&
			     __safec_cpuctx_task_ctx(cpuctx) != ctx);
	} else if (task_ctx) {
		raw_spin_lock(&task_ctx->lock);
	}

#ifdef CONFIG_CGROUP_PERF
	if (event->state > PERF_EVENT_STATE_OFF && is_cgroup_event(event)) {
		/*
		 * If the current cgroup doesn't match the event's
		 * cgroup, we should not try to schedule it.
		 */
		struct perf_cgroup *cgrp = safec_current_cgroup(ctx);
		reprogram = cgroup_is_descendant(cgrp->css.cgroup,
					event->cgrp->css.cgroup);
	}
#endif

	epc = safec_event_epc(event);
	if (reprogram && epc) {
		ctx_time_freeze(cpuctx, ctx);
		safec_add_event_to_own_ctx(event);
		epc = safec_event_epc(event);
		if (epc)
			ctx_resched(cpuctx, task_ctx, safec_epc_pmu(epc),
				    get_event_type(event));
	} else {
		safec_add_event_to_own_ctx(event);
	}

unlock:
	perf_ctx_unlock(cpuctx, task_ctx);

	return ret;
}

static int  __perf_install_in_context(void *info)
{
	return __perf_install_in_context_impl(info);
}

static bool exclusive_event_installable(struct perf_event *event,
					struct perf_event_context *ctx);

/*
 * Attach a performance event to a context.
 *
 * Very similar to event_function_call, see comment there.
 */

static void
perf_install_in_context(struct perf_event_context *ctx,
			struct perf_event *event,
			int cpu)
{
	struct task_struct *__safec_nullable task = safec_ctx_task_read(ctx);

	lockdep_assert_held(&ctx->mutex);

	WARN_ON_ONCE(!exclusive_event_installable(event, ctx));

	if (event->cpu != -1)
		WARN_ON_ONCE(event->cpu != cpu);

	/*
	 * Ensures that if we can observe event->ctx, both the event and ctx
	 * will be 'complete'. See perf_iterate_sb_cpu().
	 */
	safec_event_store_ctx_rel(event, ctx);

	/*
	 * perf_event_attr::disabled events will not run and can be initialized
	 * without IPI. Except when this is the first event for the context, in
	 * that case we need the magic of the IPI to set ctx->is_active.
	 *
	 * The IOC_ENABLE that is sure to follow the creation of a disabled
	 * event will issue the IPI and reprogram the hardware.
	 */
	if (__perf_effective_state(event) == PERF_EVENT_STATE_OFF &&
	    ctx->nr_events && !is_cgroup_event(event)) {
		raw_spin_lock_irq(&ctx->lock);
		if (__safec_perf_is_task_tombstone(safec_ctx_task(ctx))) {
			raw_spin_unlock_irq(&ctx->lock);
			return;
		}
		add_event_to_ctx(event, ctx);
		raw_spin_unlock_irq(&ctx->lock);
		return;
	}

	task = safec_ctx_task_read(ctx);
	if (!task) {
#ifdef __SAFE_C__
		__safec_perf_cpu_call_event(cpu, __perf_install_in_context, event);
#else
		cpu_function_call(cpu, __perf_install_in_context, event);
#endif
		return;
	}

	/*
	 * Should not happen, we validate the ctx is still alive before calling.
	 */
	if (__safec_perf_is_task_tombstone(task)) {
		WARN_ON_ONCE(1);
		return;
	}

	/*
	 * Installing events is tricky because we cannot rely on ctx->is_active
	 * to be set in case this is the nr_events 0 -> 1 transition.
	 *
	 * Instead we use task_curr(), which tells us if the task is running.
	 * However, since we use task_curr() outside of rq::lock, we can race
	 * against the actual state. This means the result can be wrong.
	 *
	 * If we get a false positive, we retry, this is harmless.
	 *
	 * If we get a false negative, things are complicated. If we are after
	 * perf_event_context_sched_in() ctx::lock will serialize us, and the
	 * value must be correct. If we're before, it doesn't matter since
	 * perf_event_context_sched_in() will program the counter.
	 *
	 * However, this hinges on the remote context switch having observed
	 * our task->perf_event_ctxp[] store, such that it will in fact take
	 * ctx::lock in perf_event_context_sched_in().
	 *
	 * We do this by task_function_call(), if the IPI fails to hit the task
	 * we know any future context switch of task must see the
	 * perf_event_ctpx[] store.
	 */

	/*
	 * This smp_mb() orders the task->perf_event_ctxp[] store with the
	 * task_cpu() load, such that if the IPI then does not find the task
	 * running, a future context switch of that task must observe the
	 * store.
	 */
	smp_mb();
again:
#ifdef __SAFE_C__
	if (!__safec_perf_task_call_event(task, __perf_install_in_context, event))
#else
	if (!task_function_call(task, __perf_install_in_context, event))
#endif
		return;

	raw_spin_lock_irq(&ctx->lock);
	task = safec_ctx_task(ctx);
	if (!task || WARN_ON_ONCE(__safec_perf_is_task_tombstone(task))) {
		/*
		 * Cannot happen because we already checked above (which also
		 * cannot happen), and we hold ctx->mutex, which serializes us
		 * against perf_event_exit_task_context().
		 */
		raw_spin_unlock_irq(&ctx->lock);
		return;
	}
	/*
	 * If the task is not running, ctx->lock will avoid it becoming so,
	 * thus we can safely install the event.
	 */
	if (task_curr(task)) {
		raw_spin_unlock_irq(&ctx->lock);
		goto again;
	}
	add_event_to_ctx(event, ctx);
	raw_spin_unlock_irq(&ctx->lock);
}

/*
 * Cross CPU call to enable a performance event
 */
static void __perf_event_enable(struct perf_event *event,
				struct perf_cpu_context *__safec_nullable cpuctx,
				struct perf_event_context *ctx,
				void *__safec_nullable info)
{
	struct perf_event *leader = safec_event_leader(event);
	struct perf_event_context *__safec_nullable task_ctx;
	struct perf_event_pmu_context *__safec_nullable epc;

	if (event->state >= PERF_EVENT_STATE_INACTIVE ||
	    event->state <= PERF_EVENT_STATE_ERROR)
		return;

	ctx_time_freeze(cpuctx, ctx);

	perf_event_set_state(event, PERF_EVENT_STATE_INACTIVE);
	perf_cgroup_event_enable(event, ctx);

	if (!ctx->is_active || !cpuctx)
		return;

	if (!event_filter_match(event))
		return;

	/*
	 * If the event is in a group and isn't the group leader,
	 * then don't put it on unless the group is on.
	 */
	leader = safec_event_leader(event);
	if (leader != event && leader->state != PERF_EVENT_STATE_ACTIVE)
		return;

	task_ctx = __safec_cpuctx_task_ctx(cpuctx);
	if (safec_ctx_task(ctx))
		WARN_ON_ONCE(task_ctx != ctx);

	enum event_type_t type = get_event_type(event);

	epc = safec_event_epc(event);
	if (epc)
		ctx_resched(cpuctx, task_ctx, safec_epc_pmu(epc), type);
}

/*
 * Enable an event.
 *
 * If event->ctx is a cloned context, callers must make sure that
 * every task struct that event->ctx->task could possibly point to
 * remains valid.  This condition is satisfied when called through
 * perf_event_for_each_child or perf_event_for_each as described
 * for perf_event_disable.
 */
static void _perf_event_enable(struct perf_event *event)
{
	struct perf_event_context *ctx = safec_event_ctx(event);

	raw_spin_lock_irq(&ctx->lock);
	if (event->state >= PERF_EVENT_STATE_INACTIVE ||
	    event->state <  PERF_EVENT_STATE_ERROR) {
out:
		raw_spin_unlock_irq(&ctx->lock);
		return;
	}

	/*
	 * If the event is in error state, clear that first.
	 *
	 * That way, if we see the event in error state below, we know that it
	 * has gone back into error state, as distinct from the task having
	 * been scheduled away before the cross-call arrived.
	 */
	if (event->state == PERF_EVENT_STATE_ERROR) {
		/*
		 * Detached SIBLING events cannot leave ERROR state.
		 */
		if (event->event_caps & PERF_EV_CAP_SIBLING &&
		    safec_event_leader(event) == event)
			goto out;

		event->state = PERF_EVENT_STATE_OFF;
	}
	raw_spin_unlock_irq(&ctx->lock);

	event_function_call(event, __perf_event_enable, NULL);
}

/*
 * See perf_event_disable();
 */
void perf_event_enable(struct perf_event *event)
{
	struct perf_event_context *ctx;

	ctx = perf_event_ctx_lock(event);
	_perf_event_enable(event);
	safec_event_ctx_unlock(event);
}
EXPORT_SYMBOL_GPL(perf_event_enable);

struct stop_event_data {
	struct perf_event	*_Unchecked event;
	unsigned int		restart;
};

static int __perf_event_stop(void *info)
{
#ifdef __SAFE_C__
	struct stop_event_data *__single sd = safec_perf_forge_stop_data(info);
	struct perf_event *event;

	__unsafe {
		event = sd->event;
	}
#else
	struct stop_event_data *sd = info;
	struct perf_event *event = sd->event;
#endif

	/* if it's already INACTIVE, do nothing */
	if (READ_ONCE(event->state) != PERF_EVENT_STATE_ACTIVE)
		return 0;

	/* matches smp_wmb() in event_sched_in() */
	smp_rmb();

	/*
	 * There is a window with interrupts enabled before we get here,
	 * so we need to check again lest we try to stop another CPU's event.
	 */
	if (READ_ONCE(event->oncpu) != smp_processor_id())
		return -EAGAIN;

	safec_event_pmu_stop_op(event, PERF_EF_UPDATE);

	/*
	 * May race with the actual stop (through perf_pmu_output_stop()),
	 * but it is only used for events with AUX ring buffer, and such
	 * events will refuse to restart because of rb::aux_mmap_count==0,
	 * see comments in perf_aux_output_begin().
	 *
	 * Since this is happening on an event-local CPU, no trace is lost
	 * while restarting.
	 */
	if (sd->restart)
		safec_event_pmu_start_op(event, 0);

	return 0;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
safec_perf_stop_ipi(int cpu, struct stop_event_data *sd)
{
	return cpu_function_call(cpu, __perf_event_stop, sd);
}
#else
#define safec_perf_stop_ipi(cpu, sd) cpu_function_call((cpu), __perf_event_stop, (sd))
#endif

static int perf_event_stop(struct perf_event *event, int restart)
{
	struct stop_event_data sd = {
		.event		= event,
		.restart	= restart,
	};
	int ret = 0;

	do {
		if (READ_ONCE(event->state) != PERF_EVENT_STATE_ACTIVE)
			return 0;

		/* matches smp_wmb() in event_sched_in() */
		smp_rmb();

		/*
		 * We only want to restart ACTIVE events, so if the event goes
		 * inactive here (event->oncpu==-1), there's nothing more to do;
		 * fall through with ret==-ENXIO.
		 */
		ret = safec_perf_stop_ipi(READ_ONCE(event->oncpu), &sd);
	} while (ret == -EAGAIN);

	return ret;
}

/*
 * In order to contain the amount of racy and tricky in the address filter
 * configuration management, it is a two part process:
 *
 * (p1) when userspace mappings change as a result of (1) or (2) or (3) below,
 *      we update the addresses of corresponding vmas in
 *	event::addr_filter_ranges array and bump the event::addr_filters_gen;
 * (p2) when an event is scheduled in (pmu::add), it calls
 *      perf_event_addr_filters_sync() which calls pmu::addr_filters_sync()
 *      if the generation has changed since the previous call.
 *
 * If (p1) happens while the event is active, we restart it to force (p2).
 *
 * (1) perf_addr_filters_apply(): adjusting filters' offsets based on
 *     pre-existing mappings, called once when new filters arrive via SET_FILTER
 *     ioctl;
 * (2) perf_addr_filters_adjust(): adjusting filters' offsets based on newly
 *     registered mapping, called for every new mmap(), with mm::mmap_lock down
 *     for reading;
 * (3) perf_event_addr_filters_exec(): clearing filters' offsets in the process
 *     of exec.
 */
void perf_event_addr_filters_sync(struct perf_event *event)
{
	struct perf_addr_filters_head *ifh = safec_event_filters(event);

	if (!safec_has_addr_filter(event))
		return;

	raw_spin_lock(&ifh->lock);
	if (event->addr_filters_gen != event->hw.addr_filters_gen) {
		safec_event_pmu_filters_sync_op(event);
		event->hw.addr_filters_gen = event->addr_filters_gen;
	}
	ifh = safec_event_filters(event);
	raw_spin_unlock(&ifh->lock);
}
EXPORT_SYMBOL_GPL(perf_event_addr_filters_sync);

static int _perf_event_refresh(struct perf_event *event, int refresh)
{
	/*
	 * not supported on inherited events
	 */
	if (event->attr.inherit || !safec_is_sampling_event(event))
		return -EINVAL;

	atomic_add(refresh, &event->event_limit);
	_perf_event_enable(event);

	return 0;
}

/*
 * See perf_event_disable()
 */
int perf_event_refresh(struct perf_event *event, int refresh)
{
	struct perf_event_context *ctx;
	int ret;

	ctx = perf_event_ctx_lock(event);
	ret = _perf_event_refresh(event, refresh);
	safec_event_ctx_unlock(event);

	return ret;
}
EXPORT_SYMBOL_GPL(perf_event_refresh);

static int perf_event_modify_breakpoint(struct perf_event *bp,
					 struct perf_event_attr *attr)
{
	int err;

	_perf_event_disable(bp);

	err = modify_user_hw_breakpoint_check(bp, attr, true);

	if (!bp->attr.disabled)
		_perf_event_enable(bp);

	return err;
}

/*
 * Copy event-type-independent attributes that may be modified.
 */
static void perf_event_modify_copy_attr(struct perf_event_attr *to,
					const struct perf_event_attr *from)
{
	to->sig_data = from->sig_data;
}

static int perf_event_modify_attr(struct perf_event *event,
				  struct perf_event_attr *attr)
{
	int (*func)(struct perf_event *, struct perf_event_attr *);
	struct perf_event *child;
	int err;

	if (event->attr.type != attr->type)
		return -EINVAL;

	switch (event->attr.type) {
	case PERF_TYPE_BREAKPOINT:
		func = perf_event_modify_breakpoint;
		break;
	default:
		/* Place holder for future additions. */
		return -EOPNOTSUPP;
	}

	WARN_ON_ONCE(safec_ctx_parent(safec_event_ctx(event)));

	mutex_lock(&event->child_mutex);
	/*
	 * Event-type-independent attributes must be copied before event-type
	 * modification, which will validate that final attributes match the
	 * source attributes after all relevant attributes have been copied.
	 */
	perf_event_modify_copy_attr(&event->attr, attr);
	err = func(event, attr);
	if (err)
		goto out;
	safec_for_each_entry(safec_child_list, child, &event->child_list) {
		perf_event_modify_copy_attr(&child->attr, attr);
		err = func(child, attr);
		if (err)
			goto out;
	}
out:
	mutex_unlock(&event->child_mutex);
	return err;
}

static void group_sched_out(struct perf_event *group_event,
			    struct perf_event_context *ctx);
__unsafe static __always_inline void
safec_group_sched_out_event(struct perf_event *event)
{
	group_sched_out(event, safec_event_ctx(event));
}

__unsafe static __always_inline void
safec_pmu_ctx_sched_out_pinned(struct perf_event_pmu_context *pmu_ctx)
{
	struct perf_event *event, *tmp = NULL;

	safec_for_each_entry_safe(safec_active_list, event, tmp,
				  &pmu_ctx->pinned_active)
		safec_group_sched_out_event(event);
}

__unsafe static __always_inline void
safec_pmu_ctx_sched_out_flexible(struct perf_event_pmu_context *pmu_ctx)
{
	struct perf_event *event, *tmp = NULL;

	safec_for_each_entry_safe(safec_active_list, event, tmp,
				  &pmu_ctx->flexible_active)
		safec_group_sched_out_event(event);
}

static void __pmu_ctx_sched_out(struct perf_event_pmu_context *pmu_ctx,
				enum event_type_t event_type)
{
	struct perf_event_context *__safec_nullable ctx = safec_epc_ctx(pmu_ctx);
	struct perf_event *event, *tmp = NULL;
	struct pmu *pmu = safec_epc_pmu(pmu_ctx);

	if (!ctx)
		return;

	if (safec_ctx_task(ctx) && !(ctx->is_active & EVENT_ALL)) {
		struct perf_cpu_pmu_context *cpc = this_cpc(pmu);

		WARN_ON_ONCE(safec_cpc_task_epc(cpc) &&
			     safec_cpc_task_epc(cpc) != pmu_ctx);
		safec_cpc_set_task_epc(cpc, NULL);
	}

	if (!(event_type & EVENT_ALL))
		return;

	perf_pmu_disable(pmu);
	if (event_type & EVENT_PINNED)
		safec_pmu_ctx_sched_out_pinned(pmu_ctx);

	if (event_type & EVENT_FLEXIBLE) {
		safec_pmu_ctx_sched_out_flexible(pmu_ctx);
		/*
		 * Since we cleared EVENT_FLEXIBLE, also clear
		 * rotate_necessary, is will be reset by
		 * ctx_flexible_sched_in() when needed.
		 */
		pmu_ctx->rotate_necessary = 0;
	}
	pmu = safec_epc_pmu(pmu_ctx);
	perf_pmu_enable(pmu);
}

/*
 * Be very careful with the @pmu argument since this will change ctx state.
 * The @pmu argument works for ctx_resched(), because that is symmetric in
 * ctx_sched_out() / ctx_sched_in() usage and the ctx state ends up invariant.
 *
 * However, if you were to be asymmetrical, you could end up with messed up
 * state, eg. ctx->is_active cleared even though most EPCs would still actually
 * be active.
 */

static void
ctx_sched_out(struct perf_event_context *ctx, struct pmu *__safec_nullable pmu, enum event_type_t event_type)
{
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	enum event_type_t active_type = event_type & ~EVENT_FLAGS;
	struct perf_event_pmu_context *pmu_ctx;
	int is_active = ctx->is_active;


	lockdep_assert_held(&ctx->lock);

	if (likely(!ctx->nr_events)) {
		/*
		 * See __perf_remove_from_context().
		 */
		WARN_ON_ONCE(ctx->is_active);
		if (safec_ctx_task(ctx))
			WARN_ON_ONCE(__safec_cpuctx_task_ctx(cpuctx));
		return;
	}

	/*
	 * Always update time if it was set; not only when it changes.
	 * Otherwise we can 'forget' to update time for any but the last
	 * context we sched out. For example:
	 *
	 *   ctx_sched_out(.event_type = EVENT_FLEXIBLE)
	 *   ctx_sched_out(.event_type = EVENT_PINNED)
	 *
	 * would only update time for the pinned events.
	 */
	__ctx_time_update(cpuctx, ctx, ctx == &cpuctx->ctx, event_type);

	/*
	 * CPU-release for the below ->is_active store,
	 * see __load_acquire() in perf_event_time_now()
	 */
	barrier();
	ctx->is_active &= ~active_type;

	if (!(ctx->is_active & EVENT_ALL)) {
		/*
		 * For FROZEN, preserve TIME|FROZEN such that perf_event_time_now()
		 * does not observe a hole. perf_ctx_unlock() will clean up.
		 */
		if (ctx->is_active & EVENT_FROZEN)
			ctx->is_active &= EVENT_TIME_FROZEN;
		else
			ctx->is_active = 0;
	}

	if (safec_ctx_task(ctx)) {
		WARN_ON_ONCE(__safec_cpuctx_task_ctx(cpuctx) != ctx);
		if (!(ctx->is_active & EVENT_ALL))
			safec_cpuctx_set_task_ctx(cpuctx, NULL);
	}

	if (event_type & EVENT_GUEST) {
		/*
		 * Schedule out all exclude_guest events of PMU
		 * with PERF_PMU_CAP_MEDIATED_VPMU.
		 */
		is_active = EVENT_ALL;
		__update_context_guest_time(ctx, false);
		perf_cgroup_set_timestamp(cpuctx, true);
		barrier();
	} else {
		is_active ^= ctx->is_active; /* changed bits */
	}

	for_each_epc(pmu_ctx, ctx, pmu, event_type)
		__pmu_ctx_sched_out(pmu_ctx, is_active);
}

/*
 * Test whether two contexts are equivalent, i.e. whether they have both been
 * cloned from the same version of the same context.
 *
 * Equivalence is measured using a generation number in the context that is
 * incremented on each modification to it; see unclone_ctx(), list_add_event()
 * and list_del_event().
 */
static int context_equiv(struct perf_event_context *ctx1,
			 struct perf_event_context *ctx2)
{
	lockdep_assert_held(&ctx1->lock);
	lockdep_assert_held(&ctx2->lock);

	/* Pinning disables the swap optimization */
	if (ctx1->pin_count || ctx2->pin_count)
		return 0;

	/* If ctx1 is the parent of ctx2 */
	if (ctx1 == safec_ctx_parent(ctx2) && ctx1->generation == ctx2->parent_gen)
		return 1;

	/* If ctx2 is the parent of ctx1 */
	if (safec_ctx_parent(ctx1) == ctx2 && ctx1->parent_gen == ctx2->generation)
		return 1;

	/*
	 * If ctx1 and ctx2 have the same parent; we flatten the parent
	 * hierarchy, see perf_event_init_context().
	 */
	if (safec_ctx_parent(ctx1) &&
	    safec_ctx_parent(ctx1) == safec_ctx_parent(ctx2) &&
	    ctx1->parent_gen == ctx2->parent_gen)
		return 1;

	/* Unmatched */
	return 0;
}

static void __perf_event_sync_stat(struct perf_event *event,
				     struct perf_event *next_event)
{
	u64 value;

	if (!event->attr.inherit_stat)
		return;

	/*
	 * Update the event value, we cannot use perf_event_read()
	 * because we're in the middle of a context switch and have IRQs
	 * disabled, which upsets smp_call_function_single(), however
	 * we know the event must be on the current CPU, therefore we
	 * don't need to use it.
	 */
	perf_pmu_read(event);

	perf_event_update_time(event);

	/*
	 * In order to keep per-task stats reliable we need to flip the event
	 * values when we flip the contexts.
	 */
	value = local64_read(&next_event->count);
	value = local64_xchg(&event->count, value);
	local64_set(&next_event->count, value);

	swap(event->total_time_enabled, next_event->total_time_enabled);
	swap(event->total_time_running, next_event->total_time_running);

	/*
	 * Since we swizzled the values, update the user visible data too.
	 */
	perf_event_update_userpage(event);
	perf_event_update_userpage(next_event);
}

static void perf_event_sync_stat(struct perf_event_context *ctx,
				   struct perf_event_context *next_ctx)
{
	struct perf_event *event, *next_event;

	if (!ctx->nr_stat)
		return;

	update_context_time(ctx);

	event = safec_evt_list_first(&ctx->event_list);
	next_event = safec_evt_list_first(&next_ctx->event_list);

	while (event && next_event) {

		__perf_event_sync_stat(event, next_event);

		event = safec_evt_list_next(&ctx->event_list, event);
		next_event = safec_evt_list_next(&next_ctx->event_list, next_event);
	}
}

__unsafe static __always_inline void
safec_epc_sched_task_cb(struct perf_event_pmu_context *pmu_ctx,
			struct task_struct *task, bool sched_in)
{
	safec_cpc_sched_task_cb(this_cpc(safec_epc_pmu(pmu_ctx)),
				pmu_ctx, task, sched_in);
}

static void perf_ctx_sched_task_cb_task(struct perf_event_context *ctx,
					struct task_struct *task, bool sched_in)
{
	struct perf_event_pmu_context *pmu_ctx;
	struct perf_cpu_pmu_context *cpc;

	safec_for_each_entry(safec_epc_list, pmu_ctx, &ctx->pmu_ctx_list) {
		safec_epc_sched_task_cb(pmu_ctx, task, sched_in);
	}
}

__unsafe static inline void
safec_ctx_sched_task_cb(struct perf_event_context *ctx, bool sched_in)
{
	perf_ctx_sched_task_cb_task(ctx, ctx->task, sched_in);
}

__unsafe static inline void
safec_perf_swap_ctx_ptrs(struct perf_event_context *ctx,
			 struct perf_event_context *next_ctx)
{
	struct task_struct *task = ctx->task;
	struct task_struct *next = next_ctx->task;

	WRITE_ONCE(ctx->task, next);
	WRITE_ONCE(next_ctx->task, task);

	perf_ctx_sched_task_cb_task(ctx, task, false);

	perf_ctx_enable(ctx, 0);

	/*
	 * RCU_INIT_POINTER here is safe because we've not modified the ctx and
	 * the above modification of ctx->task is immaterial since this value is
	 * always verified under ctx->lock which we're now holding.
	 */
	RCU_INIT_POINTER(task->perf_event_ctxp, next_ctx);
	RCU_INIT_POINTER(next->perf_event_ctxp, ctx);
}

static void
perf_event_context_sched_out(struct task_struct *task, struct task_struct *next)
{
	struct perf_event_context *__safec_nullable ctx = safec_task_ctxp(task);
	struct perf_event_context *__safec_nullable next_ctx;
	struct perf_event_context *__safec_nullable parent, *__safec_nullable next_parent;
	int do_switch = 1;

	if (likely(!ctx))
		return;

	rcu_read_lock();
	next_ctx = safec_task_rcu_ctxp(next);
	if (!next_ctx)
		goto unlock;

	parent = safec_ctx_rcu_parent(ctx);
	next_parent = safec_ctx_rcu_parent(next_ctx);

	/* If neither context have a parent context; they cannot be clones. */
	if (!parent && !next_parent)
		goto unlock;

	if (next_parent == ctx || next_ctx == parent || next_parent == parent) {
		/*
		 * Looks like the two contexts are clones, so we might be
		 * able to optimize the context switch.  We lock both
		 * contexts and check that they are clones under the
		 * lock (including re-checking that neither has been
		 * uncloned in the meantime).  It doesn't matter which
		 * order we take the locks because no other cpu could
		 * be trying to lock both of these tasks.
		 */
		raw_spin_lock(&ctx->lock);
		raw_spin_lock_nested(&next_ctx->lock, SINGLE_DEPTH_NESTING);
		if (context_equiv(ctx, next_ctx)) {

			perf_ctx_disable(ctx, 0);

			/* PMIs are disabled; ctx->nr_no_switch_fast is stable. */
			if (local_read(&ctx->nr_no_switch_fast) ||
			    local_read(&next_ctx->nr_no_switch_fast)) {
				/*
				 * Must not swap out ctx when there's pending
				 * events that rely on the ctx->task relation.
				 *
				 * Likewise, when a context contains inherit +
				 * SAMPLE_READ events they should be switched
				 * out using the slow path so that they are
				 * treated as if they were distinct contexts.
				 */
				raw_spin_unlock(&next_ctx->lock);
				rcu_read_unlock();
				goto inside_switch;
			}

			safec_perf_swap_ctx_ptrs(ctx, next_ctx);

			do_switch = 0;

			perf_event_sync_stat(ctx, next_ctx);
		}
		raw_spin_unlock(&next_ctx->lock);
		raw_spin_unlock(&ctx->lock);
	}
unlock:
	rcu_read_unlock();

	if (do_switch) {
		raw_spin_lock(&ctx->lock);
		perf_ctx_disable(ctx, 0);

inside_switch:
		safec_ctx_sched_task_cb(ctx, false);
		task_ctx_sched_out(ctx, NULL, EVENT_ALL);

		perf_ctx_enable(ctx, 0);
		raw_spin_unlock(&ctx->lock);
	}
}

static DEFINE_PER_CPU(struct list_head, sched_cb_list);
static DEFINE_PER_CPU(int, perf_sched_cb_usages);

#ifdef __SAFE_C__
__unsafe static __always_inline int safec_sched_cb_usages_read(void)
{
	return __this_cpu_read(perf_sched_cb_usages);
}

__unsafe static __always_inline void safec_sched_cb_usages_inc(void)
{
	this_cpu_inc(perf_sched_cb_usages);
}

__unsafe static __always_inline void safec_sched_cb_usages_dec(void)
{
	this_cpu_dec(perf_sched_cb_usages);
}

__unsafe static __always_inline void safec_sched_cb_list_add(struct perf_cpu_pmu_context *cpc)
{
	list_add(&cpc->sched_cb_entry, this_cpu_ptr(&sched_cb_list));
}
#else
#define safec_sched_cb_usages_read() __this_cpu_read(perf_sched_cb_usages)
#define safec_sched_cb_usages_inc() this_cpu_inc(perf_sched_cb_usages)
#define safec_sched_cb_usages_dec() this_cpu_dec(perf_sched_cb_usages)
#define safec_sched_cb_list_add(cpc) \
	list_add(&(cpc)->sched_cb_entry, this_cpu_ptr(&sched_cb_list))
#endif

void perf_sched_cb_dec(struct pmu *pmu)
{
	struct perf_cpu_pmu_context *cpc = this_cpc(pmu);

	safec_sched_cb_usages_dec();
	barrier();

	if (!--cpc->sched_cb_usage)
		list_del(&cpc->sched_cb_entry);
}


void perf_sched_cb_inc(struct pmu *pmu)
{
	struct perf_cpu_pmu_context *cpc = this_cpc(pmu);

	if (!cpc->sched_cb_usage++)
		safec_sched_cb_list_add(cpc);

	barrier();
	safec_sched_cb_usages_inc();
}

/*
 * This function provides the context switch callback to the lower code
 * layer. It is invoked ONLY when the context switch callback is enabled.
 *
 * This callback is relevant even to per-cpu events; for example multi event
 * PEBS requires this to provide PID/TID information. This requires we flush
 * all queued PEBS records before we context switch to a new task.
 */
__unsafe static __always_inline void
safec_cpc_epc_sched_task(struct perf_cpu_pmu_context *cpc,
			 struct task_struct *task, bool sched_in);
__unsafe static __always_inline void
safec_cpc_sched_task_locked(struct perf_cpu_pmu_context *cpc,
			    struct task_struct *task, bool sched_in)
{
	struct pmu *pmu = safec_epc_pmu(&cpc->epc);

	perf_pmu_disable(pmu);
	safec_cpc_epc_sched_task(cpc, task, sched_in);
	perf_pmu_enable(pmu);
}

static void __perf_pmu_sched_task(struct perf_cpu_pmu_context *cpc,
				  struct task_struct *task, bool sched_in)
{
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct perf_event_context *__safec_nullable task_ctx = __safec_cpuctx_task_ctx(cpuctx);
	struct pmu *pmu;

	pmu = safec_cpc_pmu(cpc);

	/* software PMUs will not have sched_task */
	if (!safec_pmu_has_sched_task(pmu)) {
		WARN_ON_ONCE(1);
		return;
	}

	perf_ctx_lock(cpuctx, task_ctx);
	safec_cpc_sched_task_locked(cpc, task, sched_in);
	perf_ctx_unlock(cpuctx, task_ctx);
}

__unsafe static void perf_pmu_sched_task(struct task_struct *prev,
					 struct task_struct *next,
					 bool sched_in)
{
	struct perf_cpu_pmu_context *cpc, *cpc2;

	if (prev == next)
		return;

	list_for_each_entry_safe(cpc, cpc2, this_cpu_ptr(&sched_cb_list), sched_cb_entry) {
		if (cpc->task_epc)
			continue;

		__perf_pmu_sched_task(cpc, sched_in ? next : prev, sched_in);
	}
}

static void perf_event_switch(struct task_struct *task,
			      struct task_struct *next_prev, bool sched_in);

/*
 * Called from scheduler to remove the events of the current task,
 * with interrupts disabled.
 *
 * We stop each event and update the event value in event->count.
 *
 * This does not protect us against NMI, but disable()
 * sets the disabled bit in the control field of event _before_
 * accessing the event control register. If a NMI hits, then it will
 * not restart the event.
 */
void __perf_event_task_sched_out(struct task_struct *task,
				 struct task_struct *next)
{
	if (safec_sched_cb_usages_read())
		perf_pmu_sched_task(task, next, false);

	if (safec_atomic_read(&nr_switch_events))
		perf_event_switch(task, next, false);

	perf_event_context_sched_out(task, next);

	/*
	 * if cgroup events exist on this CPU, then we need
	 * to check if we have to switch out PMU state.
	 * cgroup event are system-wide mode only
	 */
	perf_cgroup_switch(next);
}

struct safec_perf_event_ptr {
	struct perf_event *_Unchecked evt;
};

__unsafe static __always_inline struct safec_perf_event_ptr *__bidi_indexable
safec_perf_cpuctx_heap(struct perf_cpu_context *cpuctx)
{
	return __unsafe_forge_bidi_indexable(struct safec_perf_event_ptr *, cpuctx->heap,
					     cpuctx->heap_size * sizeof(struct safec_perf_event_ptr));
}

static __always_inline struct perf_event *
safec_heap_evt(const struct safec_perf_event_ptr *p)
{
	__unsafe {
		return p->evt;
	}
}

__unsafe static __always_inline void
safec_heap_set_evt(struct safec_perf_event_ptr *p,
		   const struct perf_event *event)
{
	p->evt = (struct perf_event *)event;
}

static __always_inline void
safec_heap_swap_slots(struct safec_perf_event_ptr *__bidi_indexable data,
		      size_t a, size_t b)
{
	__unsafe {
		struct perf_event *tmp = data[a].evt;

		data[a].evt = data[b].evt;
		data[b].evt = tmp;
	}
}

static inline void
safec_perf_heap_sift_down(struct safec_perf_event_ptr *__bidi_indexable data,
			  size_t n, size_t pos)
{
	size_t a = pos;

	if (n == 0)
		return;

	for (;;) {
		size_t left = 2 * a + 1;
		size_t right = left + 1;
		size_t b = a;

		if (left < n &&
		    safec_heap_evt(&data[left])->group_index <
		    safec_heap_evt(&data[b])->group_index)
			b = left;
		if (right < n &&
		    safec_heap_evt(&data[right])->group_index <
		    safec_heap_evt(&data[b])->group_index)
			b = right;
		if (b == a)
			break;
		safec_heap_swap_slots(data, a, b);
		a = b;
	}
}

static inline void
safec_perf_heapify_all(struct safec_perf_event_ptr *__bidi_indexable data,
		       size_t n)
{
	size_t i;

	if (n < 2)
		return;

	for (i = n / 2; i > 0; i--)
		safec_perf_heap_sift_down(data, n, i - 1);
}

static inline void
safec_perf_heap_pop(struct safec_perf_event_ptr *__bidi_indexable data,
		    size_t *nr)
{
	if (unlikely(*nr == 0)) {
		WARN_ONCE(1, "Popping an empty heap");
		return;
	}

	(*nr)--;
	if (*nr > 0) {
		safec_heap_swap_slots(data, 0, *nr);
		safec_perf_heap_sift_down(data, *nr, 0);
	}
}

static void __heap_add(struct safec_perf_event_ptr *__bidi_indexable itrs,
		       size_t *nr, size_t size,
		       struct perf_event *__safec_nullable event)
{
	if (event && *nr < size) {
		safec_heap_set_evt(&itrs[*nr], event);
		(*nr)++;
	}
}

__unsafe static __always_inline void
safec_epc_link_cpc(struct perf_event_pmu_context *pmu_ctx)
{
	struct perf_cpu_pmu_context *cpc = this_cpc(safec_epc_pmu(pmu_ctx));

	WARN_ON_ONCE(safec_cpc_task_epc(cpc) && safec_cpc_task_epc(cpc) != pmu_ctx);
	safec_cpc_set_task_epc(cpc, pmu_ctx);
}

static void __link_epc(struct perf_event_pmu_context *pmu_ctx)
{
	struct perf_event_context *__safec_nullable ctx = safec_epc_ctx(pmu_ctx);

	if (!ctx || !safec_ctx_task(ctx))
		return;

	safec_epc_link_cpc(pmu_ctx);
}

static noinline int visit_groups_merge(struct perf_event_context *ctx,
				bool pinned, int cpu,
				struct pmu *pmu,
				int (*func)(struct perf_event *, void *),
				void *data)
{
	struct perf_event_groups *groups =
		pinned ? &ctx->pinned_groups : &ctx->flexible_groups;
#ifdef CONFIG_CGROUP_PERF
	struct cgroup_subsys_state *css = NULL;
#endif
	struct perf_cpu_context *cpuctx = NULL;
	/* Space for per CPU and/or any CPU event iterators. */
	struct safec_perf_event_ptr itrs[2];
	struct safec_perf_event_ptr *__bidi_indexable heap_data;
	size_t heap_nr = 0, heap_size;
	int ret;

	BUILD_BUG_ON(sizeof(struct safec_perf_event_ptr) != sizeof(struct perf_event *));

	if (safec_pmu_filter_match(pmu, cpu))
		return 0;

	if (!safec_ctx_task(ctx)) {
		cpuctx = perf_this_cpuctx();
		heap_data = safec_perf_cpuctx_heap(cpuctx);
		heap_size = cpuctx->heap_size;

		lockdep_assert_held(&cpuctx->ctx.lock);

#ifdef CONFIG_CGROUP_PERF
		if (cpuctx->cgrp)
			css = &cpuctx->cgrp->css;
#endif
	} else {
		heap_data = itrs;
		heap_size = ARRAY_SIZE(itrs);
		/* Events not within a CPU context may be on any CPU. */
		__heap_add(heap_data, &heap_nr, heap_size,
			   perf_event_groups_first(groups, -1, pmu, NULL));
	}

	__heap_add(heap_data, &heap_nr, heap_size,
		   perf_event_groups_first(groups, cpu, pmu, NULL));

#ifdef CONFIG_CGROUP_PERF
	for (; css; css = css->parent)
		__heap_add(heap_data, &heap_nr, heap_size,
			   perf_event_groups_first(groups, cpu, pmu, css->cgroup));
#endif

	if (heap_nr) {
		struct perf_event *top = safec_heap_evt(&heap_data[0]);
		struct perf_event_pmu_context *top_epc = safec_event_epc(top);

		if (top_epc) {
			struct pmu *top_pmu = safec_epc_pmu(top_epc);

			if (top_pmu)
				perf_assert_pmu_disabled(top_pmu);
			__link_epc(top_epc);
		}
	}

	safec_perf_heapify_all(heap_data, heap_nr);

	while (heap_nr) {
		struct perf_event *top = safec_heap_evt(&heap_data[0]);
		struct perf_event *__single __safec_nullable next_evt;

		ret = func(top, data);
		if (ret)
			return ret;

		next_evt = perf_event_groups_next(top, pmu);
		if (next_evt) {
			__unsafe {
				heap_data[0].evt = next_evt;
			}
			safec_perf_heap_sift_down(heap_data, heap_nr, 0);
		} else {
			safec_perf_heap_pop(heap_data, &heap_nr);
		}
	}

	return 0;
}

/*
 * Because the userpage is strictly per-event (there is no concept of context,
 * so there cannot be a context indirection), every userpage must be updated
 * when context time starts :-(
 *
 * IOW, we must not miss EVENT_TIME edges.
 */
static inline bool event_update_userpage(struct perf_event *event)
{
	if (likely(!refcount_read(&event->mmap_count)))
		return false;

	perf_event_update_time(event);
	perf_event_update_userpage(event);

	return true;
}

static inline void group_update_userpage(struct perf_event *group_event)
{
	struct perf_event *event;

	if (!event_update_userpage(group_event))
		return;

	safec_for_each_sibling(event, group_event)
		event_update_userpage(event);
}

struct merge_sched_data {
	int can_add_hw;
	enum event_type_t event_type;
};

__unsafe static __always_inline int
safec_group_sched_in_event(struct perf_event *event)
{
	return group_sched_in(event, safec_event_ctx(event));
}

static void pmu_groups_sched_in(struct perf_event_pmu_context *pmu_ctx,
				struct perf_event_context *ctx,
				bool pinned,
				enum event_type_t event_type);
__unsafe static __always_inline void
safec_pmu_ctx_groups_sched_in(struct perf_event_pmu_context *pmu_ctx,
			      bool pinned, enum event_type_t event_type)
{
	struct perf_event_context *__safec_nullable ctx = safec_epc_ctx(pmu_ctx);

	if (ctx)
		pmu_groups_sched_in(pmu_ctx, ctx, pinned, event_type);
}

__unsafe static __always_inline void
safec_cgroup_event_disable_own_ctx(struct perf_event *event)
{
	perf_cgroup_event_disable(event, safec_event_ctx(event));
}

static int merge_sched_in(struct perf_event *event, void *data)
{
	struct perf_event_context *ctx = safec_event_ctx(event);
	struct perf_event_pmu_context *__safec_nullable epc;
#ifdef __SAFE_C__
	struct merge_sched_data *__single msd = safec_perf_forge_msd(data);
#else
	struct merge_sched_data *msd = data;
#endif

	if (event->state <= PERF_EVENT_STATE_OFF)
		return 0;

	if (!event_filter_match(event))
		return 0;

	epc = safec_event_epc(event);
	if (!epc)
		return 0;

	/*
	 * Don't schedule in any host events from PMU with
	 * PERF_PMU_CAP_MEDIATED_VPMU, while a guest is running.
	 */
	if (is_guest_mediated_pmu_loaded() &&
	    safec_epc_pmu(epc)->capabilities & PERF_PMU_CAP_MEDIATED_VPMU &&
	    !(msd->event_type & EVENT_GUEST))
		return 0;

	if (group_can_go_on(event, msd->can_add_hw)) {
		if (!safec_group_sched_in_event(event))
			safec_event_add_active_tail(event);
	}

	if (event->state == PERF_EVENT_STATE_INACTIVE) {
		msd->can_add_hw = 0;
		if (event->attr.pinned) {
			safec_cgroup_event_disable_own_ctx(event);
			perf_event_set_state(event, PERF_EVENT_STATE_ERROR);

			if (safec_event_has_fasync(event))
				event->pending_kill = POLL_ERR;

			event->pending_wakeup = 1;
			irq_work_queue(&event->pending_irq);
		} else {
			epc = safec_event_epc(event);
			if (epc) {
				struct perf_cpu_pmu_context *cpc =
					this_cpc(safec_epc_pmu(epc));

				epc->rotate_necessary = 1;
				perf_mux_hrtimer_restart(cpc);
			}
			group_update_userpage(event);
		}
	}

	return 0;
}

static void pmu_groups_sched_in(struct perf_event_pmu_context *pmu_ctx,
				struct perf_event_context *ctx,
				bool pinned,
				enum event_type_t event_type)
{
	struct pmu *pmu = safec_epc_pmu(pmu_ctx);
	struct merge_sched_data msd = {
		.can_add_hw = 1,
		.event_type = event_type,
	};
	visit_groups_merge(ctx, pinned, smp_processor_id(), pmu,
			   merge_sched_in, &msd);
}

static void __pmu_ctx_sched_in(struct perf_event_pmu_context *pmu_ctx,
			       enum event_type_t event_type)
{
	struct perf_event_context *__safec_nullable ctx = safec_epc_ctx(pmu_ctx);

	if (!ctx)
		return;
	if (event_type & EVENT_PINNED)
		safec_pmu_ctx_groups_sched_in(pmu_ctx, true, event_type);
	if (event_type & EVENT_FLEXIBLE)
		safec_pmu_ctx_groups_sched_in(pmu_ctx, false, event_type);
}

static void
ctx_sched_in(struct perf_event_context *ctx, struct pmu *__safec_nullable pmu, enum event_type_t event_type)
{
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	enum event_type_t active_type = event_type & ~EVENT_FLAGS;
	struct perf_event_pmu_context *pmu_ctx;
	int is_active = ctx->is_active;

	lockdep_assert_held(&ctx->lock);

	if (likely(!ctx->nr_events))
		return;

	if (!(is_active & EVENT_TIME)) {
		/* EVENT_TIME should be active while the guest runs */
		WARN_ON_ONCE(event_type & EVENT_GUEST);
		/* start ctx time */
		__update_context_time(ctx, false);
		perf_cgroup_set_timestamp(cpuctx, false);
		/*
		 * CPU-release for the below ->is_active store,
		 * see __load_acquire() in perf_event_time_now()
		 */
		barrier();
	}

	ctx->is_active |= active_type | EVENT_TIME;
	if (safec_ctx_task(ctx)) {
		if (!(is_active & EVENT_ALL))
			safec_cpuctx_set_task_ctx(cpuctx, ctx);
		else
			WARN_ON_ONCE(__safec_cpuctx_task_ctx(cpuctx) != ctx);
	}

	if (event_type & EVENT_GUEST) {
		/*
		 * Schedule in the required exclude_guest events of PMU
		 * with PERF_PMU_CAP_MEDIATED_VPMU.
		 */
		is_active = event_type & EVENT_ALL;

		/*
		 * Update ctx time to set the new start time for
		 * the exclude_guest events.
		 */
		update_context_time(ctx);
		update_cgrp_time_from_cpuctx(cpuctx, false);
		barrier();
	} else {
		is_active ^= ctx->is_active; /* changed bits */
	}

	/*
	 * First go through the list and put on any pinned groups
	 * in order to give them the best chance of going on.
	 */
	if (is_active & EVENT_PINNED) {
		for_each_epc(pmu_ctx, ctx, pmu, event_type)
			__pmu_ctx_sched_in(pmu_ctx, EVENT_PINNED | (event_type & EVENT_GUEST));
	}

	/* Then walk through the lower prio flexible groups */
	if (is_active & EVENT_FLEXIBLE) {
		for_each_epc(pmu_ctx, ctx, pmu, event_type)
			__pmu_ctx_sched_in(pmu_ctx, EVENT_FLEXIBLE | (event_type & EVENT_GUEST));
	}
}

static void perf_ctx_disable(struct perf_event_context *ctx,
			     enum event_type_t event_type);
__unsafe static __always_inline void
safec_cpuctx_disable(struct perf_cpu_context *cpuctx, enum event_type_t type)
{
	perf_ctx_disable(&cpuctx->ctx, type);
}

__unsafe static __always_inline void
safec_cpuctx_sched_out(struct perf_cpu_context *cpuctx, enum event_type_t type)
{
	ctx_sched_out(&cpuctx->ctx, NULL, type);
}

__unsafe static __always_inline void
safec_cpuctx_enable(struct perf_cpu_context *cpuctx, enum event_type_t type)
{
	perf_ctx_enable(&cpuctx->ctx, type);
}

static void perf_event_context_sched_in(struct task_struct *task)
{
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct perf_event_context *__safec_nullable ctx;
	struct perf_event_context *__safec_nullable task_ctx;

	rcu_read_lock();
	ctx = safec_task_rcu_ctxp(task);
	if (!ctx)
		goto rcu_unlock;

	if (__safec_cpuctx_task_ctx(cpuctx) == ctx) {
		perf_ctx_lock(cpuctx, ctx);
		perf_ctx_disable(ctx, 0);

		safec_ctx_sched_task_cb(ctx, true);

		perf_ctx_enable(ctx, 0);
		perf_ctx_unlock(cpuctx, ctx);
		goto rcu_unlock;
	}

	perf_ctx_lock(cpuctx, ctx);
	/*
	 * We must check ctx->nr_events while holding ctx->lock, such
	 * that we serialize against perf_install_in_context().
	 */
	if (!ctx->nr_events)
		goto unlock;

	perf_ctx_disable(ctx, 0);
	/*
	 * We want to keep the following priority order:
	 * cpu pinned (that don't need to move), task pinned,
	 * cpu flexible, task flexible.
	 *
	 * However, if task's ctx is not carrying any pinned
	 * events, no need to flip the cpuctx's events around.
	 */
	if (!safec_rb_empty(&ctx->pinned_groups.tree)) {
		safec_cpuctx_disable(cpuctx, 0);
		safec_cpuctx_sched_out(cpuctx, EVENT_FLEXIBLE);
	}

	perf_event_sched_in(cpuctx, ctx, NULL, 0);

	task_ctx = __safec_cpuctx_task_ctx(cpuctx);
	if (task_ctx)
		safec_ctx_sched_task_cb(task_ctx, true);

	if (!safec_rb_empty(&ctx->pinned_groups.tree))
		safec_cpuctx_enable(cpuctx, 0);

	perf_ctx_enable(ctx, 0);

unlock:
	perf_ctx_unlock(cpuctx, ctx);
rcu_unlock:
	rcu_read_unlock();
}

/*
 * Called from scheduler to add the events of the current task
 * with interrupts disabled.
 *
 * We restore the event value and then enable it.
 *
 * This does not protect us against NMI, but enable()
 * sets the enabled bit in the control field of event _before_
 * accessing the event control register. If a NMI hits, then it will
 * keep the event running.
 */
static void perf_adjust_freq_unthr_context(struct perf_event_context *ctx,
					   bool unthrottle);

__unsafe static __always_inline void
safec_cpuctx_adjust_freq(struct perf_cpu_context *cpuctx, bool unthrottle)
{
	perf_adjust_freq_unthr_context(&cpuctx->ctx, unthrottle);
}

void __perf_event_task_sched_in(struct task_struct *prev,
				struct task_struct *task)
{
	perf_event_context_sched_in(task);

	if (safec_atomic_read(&nr_switch_events))
		perf_event_switch(task, prev, true);

	if (safec_sched_cb_usages_read())
		perf_pmu_sched_task(prev, task, true);
}

static u64 perf_calculate_period(struct perf_event *event, u64 nsec, u64 count)
{
	u64 frequency = event->attr.sample_freq;
	u64 sec = NSEC_PER_SEC;
	u64 divisor, dividend;

	int count_fls, nsec_fls, frequency_fls, sec_fls;

	count_fls = fls64(count);
	nsec_fls = fls64(nsec);
	frequency_fls = fls64(frequency);
	sec_fls = 30;

	/*
	 * We got @count in @nsec, with a target of sample_freq HZ
	 * the target period becomes:
	 *
	 *             @count * 10^9
	 * period = -------------------
	 *          @nsec * sample_freq
	 *
	 */

	/*
	 * Reduce accuracy by one bit such that @a and @b converge
	 * to a similar magnitude.
	 */
#define REDUCE_FLS(a, b)		\
do {					\
	if (a##_fls > b##_fls) {	\
		a >>= 1;		\
		a##_fls--;		\
	} else {			\
		b >>= 1;		\
		b##_fls--;		\
	}				\
} while (0)

	/*
	 * Reduce accuracy until either term fits in a u64, then proceed with
	 * the other, so that finally we can do a u64/u64 division.
	 */
	while (count_fls + sec_fls > 64 && nsec_fls + frequency_fls > 64) {
		REDUCE_FLS(nsec, frequency);
		REDUCE_FLS(sec, count);
	}

	if (count_fls + sec_fls > 64) {
		divisor = nsec * frequency;

		while (count_fls + sec_fls > 64) {
			REDUCE_FLS(count, sec);
			divisor >>= 1;
		}

		dividend = count * sec;
	} else {
		dividend = count * sec;

		while (nsec_fls + frequency_fls > 64) {
			REDUCE_FLS(nsec, frequency);
			dividend >>= 1;
		}

		divisor = nsec * frequency;
	}

	if (!divisor)
		return dividend;

	return div64_u64(dividend, divisor);
}

static DEFINE_PER_CPU(int, perf_throttled_count);
static DEFINE_PER_CPU(u64, perf_throttled_seq);

#ifdef __SAFE_C__
__unsafe static __always_inline int safec_xchg_throttled_count(void)
{
	return __this_cpu_xchg(perf_throttled_count, 0);
}

__unsafe static __always_inline u64 safec_read_throttled_seq(void)
{
	return __this_cpu_read(perf_throttled_seq);
}

__unsafe static __always_inline void safec_inc_throttled_seq(void)
{
	__this_cpu_inc(perf_throttled_seq);
}

__unsafe static __always_inline void safec_inc_throttled_count(void)
{
	__this_cpu_inc(perf_throttled_count);
}
#else
#define safec_xchg_throttled_count() __this_cpu_xchg(perf_throttled_count, 0)
#define safec_read_throttled_seq() __this_cpu_read(perf_throttled_seq)
#define safec_inc_throttled_seq() __this_cpu_inc(perf_throttled_seq)
#define safec_inc_throttled_count() __this_cpu_inc(perf_throttled_count)
#endif

static void perf_adjust_period(struct perf_event *event, u64 nsec, u64 count, bool disable)
{
	struct hw_perf_event *hwc = &event->hw;
	s64 period, sample_period;
	s64 delta;

	period = perf_calculate_period(event, nsec, count);

	hwc = &event->hw;
	delta = (s64)(period - hwc->sample_period);
	if (delta >= 0)
		delta += 7;
	else
		delta -= 7;
	delta /= 8; /* low pass filter */

	sample_period = hwc->sample_period + delta;

	if (!sample_period)
		sample_period = 1;

	hwc->sample_period = sample_period;

	s64 __period_left;

	__unsafe {
		__period_left = local64_read(&hwc->period_left);
	}
	if (__period_left > 8*sample_period) {
		if (disable)
			safec_event_pmu_stop_op(event, PERF_EF_UPDATE);

		__unsafe {
			local64_set(&event->hw.period_left, 0);
		}

		if (disable)
			safec_event_pmu_start_op(event, PERF_EF_RELOAD);
	}
}

static void perf_adjust_freq_unthr_events(struct list_head *event_list)
{
	struct perf_event *event;
	struct hw_perf_event *hwc;
	u64 now, period = TICK_NSEC;
	s64 delta;

	safec_for_each_entry(safec_active_list, event, event_list) {
		if (event->state != PERF_EVENT_STATE_ACTIVE)
			continue;

		// XXX use visit thingy to avoid the -1,cpu match
		if (!event_filter_match(event))
			continue;

		hwc = &event->hw;

		if (hwc->interrupts == MAX_INTERRUPTS)
			perf_event_unthrottle_group(event, is_event_in_freq_mode(event));

		if (!is_event_in_freq_mode(event))
			continue;

		/*
		 * stop the event and update event->count
		 */
		safec_event_pmu_stop_op(event, PERF_EF_UPDATE);

		hwc = &event->hw;
		now = local64_read(&event->count);
		delta = now - hwc->freq_count_stamp;
		hwc->freq_count_stamp = now;

		/*
		 * restart the event
		 * reload only if value has changed
		 * we have stopped the event so tell that
		 * to perf_adjust_period() to avoid stopping it
		 * twice.
		 */
		if (delta > 0)
			perf_adjust_period(event, period, delta, false);

		safec_event_pmu_start_op(event, delta > 0 ? PERF_EF_RELOAD : 0);
	}
}

/*
 * combine freq adjustment with unthrottling to avoid two passes over the
 * events. At the same time, make sure, having freq events does not change
 * the rate of unthrottling as that would introduce bias.
 */
static void
perf_adjust_freq_unthr_context(struct perf_event_context *ctx, bool unthrottle)
{
	struct perf_event_pmu_context *pmu_ctx;

	/*
	 * only need to iterate over all events iff:
	 * - context have events in frequency mode (needs freq adjust)
	 * - there are events to unthrottle on this cpu
	 */
	if (!(ctx->nr_freq || unthrottle))
		return;

	raw_spin_lock(&ctx->lock);

	safec_for_each_entry(safec_epc_list, pmu_ctx, &ctx->pmu_ctx_list) {
		struct pmu *pmu;

		if (!(pmu_ctx->nr_freq || unthrottle))
			continue;
		if (!safec_epc_is_active(pmu_ctx))
			continue;
		pmu = safec_epc_pmu(pmu_ctx);
		if (pmu->capabilities & PERF_PMU_CAP_NO_INTERRUPT)
			continue;

		perf_pmu_disable(pmu);
		perf_adjust_freq_unthr_events(&pmu_ctx->pinned_active);
		perf_adjust_freq_unthr_events(&pmu_ctx->flexible_active);
		perf_pmu_enable(safec_epc_pmu(pmu_ctx));
	}

	raw_spin_unlock(&ctx->lock);
}

/*
 * Move @event to the tail of the @ctx's elegible events.
 */
static void rotate_ctx(struct perf_event_context *ctx, struct perf_event *event)
{
	/*
	 * Rotate the first entry last of non-pinned groups. Rotation might be
	 * disabled by the inheritance code.
	 */
	if (ctx->rotate_disable)
		return;

	perf_event_groups_delete(&ctx->flexible_groups, event);
	perf_event_groups_insert(&ctx->flexible_groups, event);
}

/* pick an event from the flexible_groups to rotate */
static inline struct perf_event *__safec_nullable
ctx_event_to_rotate(struct perf_event_pmu_context *pmu_ctx)
{
	struct perf_event_context *__safec_nullable ctx;
	struct perf_event *__safec_nullable event;
	struct rb_node *__safec_nullable node;
	struct rb_root *tree;
	struct __group_key key = {
		.pmu = safec_epc_pmu(pmu_ctx),
	};

	/*
	 * Unconditionally clear rotate_necessary; if ctx_flexible_sched_in()
	 * finds there are unschedulable events, it will set it again.
	 */
	pmu_ctx->rotate_necessary = 0;

	/* pick the first active flexible event */
	event = safec_active_list_first(&pmu_ctx->flexible_active);
	if (event)
		return event;

	/* if no active flexible event, pick the first event */
	ctx = safec_epc_ctx(pmu_ctx);
	if (!ctx)
		return NULL;
	tree = &ctx->flexible_groups.tree;

	if (!safec_ctx_task(ctx)) {
		key.cpu = smp_processor_id();

		node = safec_rb_find_group_ignore_cgroup(tree, &key);
		return node ? safec_rb_to_pe(node) : NULL;
	}

	key.cpu = -1;
	node = safec_rb_find_group_ignore_cgroup(tree, &key);
	if (node)
		return safec_rb_to_pe(node);

	key.cpu = smp_processor_id();
	node = safec_rb_find_group_ignore_cgroup(tree, &key);
	return node ? safec_rb_to_pe(node) : NULL;
}

__unsafe static __always_inline void
safec_rotate_context_locked(struct perf_cpu_pmu_context *cpc,
			    bool cpu_rotate, bool task_rotate)
{
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct perf_event_context *__safec_nullable orig_task_ctx;
	struct perf_event_pmu_context *__safec_nullable task_epc;
	struct perf_event_pmu_context *cpu_epc = &cpc->epc;
	struct pmu *pmu = safec_epc_pmu(cpu_epc);
	struct perf_event *__safec_nullable task_event = NULL;
	struct perf_event *__safec_nullable cpu_event = NULL;

	orig_task_ctx = __safec_cpuctx_task_ctx(cpuctx);
	perf_ctx_lock(cpuctx, orig_task_ctx);
	perf_pmu_disable(pmu);

	task_epc = safec_cpc_task_epc(cpc);
	if (task_rotate && task_epc)
		task_event = ctx_event_to_rotate(task_epc);
	if (cpu_rotate)
		cpu_event = ctx_event_to_rotate(cpu_epc);

	if (task_epc && (task_event || cpu_event)) {
		struct perf_event_context *__safec_nullable tctx = safec_epc_ctx(task_epc);

		if (tctx)
			update_context_time(tctx);
		__pmu_ctx_sched_out(task_epc, EVENT_FLEXIBLE);
	}

	if (cpu_event) {
		update_context_time(&cpuctx->ctx);
		update_cgrp_time_from_cpuctx(cpuctx, false);
		__pmu_ctx_sched_out(cpu_epc, EVENT_FLEXIBLE);
		rotate_ctx(&cpuctx->ctx, cpu_event);
		__pmu_ctx_sched_in(cpu_epc, EVENT_FLEXIBLE);
	}

	if (task_epc && task_event) {
		struct perf_event_context *__safec_nullable tctx = safec_epc_ctx(task_epc);

		if (tctx)
			rotate_ctx(tctx, task_event);
	}

	if (task_epc && (task_event || cpu_event))
		__pmu_ctx_sched_in(task_epc, EVENT_FLEXIBLE);

	perf_pmu_enable(pmu);
	perf_ctx_unlock(cpuctx, orig_task_ctx);
}

static bool perf_rotate_context(struct perf_cpu_pmu_context *cpc)
{
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct perf_event_context *__safec_nullable orig_task_ctx;
	struct perf_event_pmu_context *cpu_epc, *__safec_nullable task_epc = NULL;
	struct perf_event *__safec_nullable cpu_event = NULL, *__safec_nullable task_event = NULL;
	int cpu_rotate, task_rotate;
	struct pmu *pmu;

	/*
	 * Since we run this from IRQ context, nobody can install new
	 * events, thus the event count values are stable.
	 */

	cpu_epc = &cpc->epc;
	pmu = safec_epc_pmu(cpu_epc);
	task_epc = safec_cpc_task_epc(cpc);

	cpu_rotate = cpu_epc->rotate_necessary;
	task_rotate = task_epc ? task_epc->rotate_necessary : 0;

	if (!(cpu_rotate || task_rotate))
		return false;

	safec_rotate_context_locked(cpc, cpu_rotate, task_rotate);

	return true;
}

void perf_event_task_tick(void)
{
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct perf_event_context *__safec_nullable ctx;
	int throttled;

	lockdep_assert_irqs_disabled();

	safec_inc_throttled_seq();
	throttled = safec_xchg_throttled_count();
	tick_dep_clear_cpu(smp_processor_id(), TICK_DEP_BIT_PERF_EVENTS);

	safec_cpuctx_adjust_freq(cpuctx, !!throttled);

	rcu_read_lock();
	ctx = safec_curr_task_ctx();
	if (ctx)
		perf_adjust_freq_unthr_context(ctx, !!throttled);
	rcu_read_unlock();
}

static int event_enable_on_exec(struct perf_event *event)
{
	if (!event->attr.enable_on_exec)
		return 0;

	event->attr.enable_on_exec = 0;
	if (event->state >= PERF_EVENT_STATE_INACTIVE)
		return 0;

	perf_event_set_state(event, PERF_EVENT_STATE_INACTIVE);

	return 1;
}

/*
 * Enable all of a task's events that have been marked enable-on-exec.
 * This expects task == current.
 */
__unsafe static __always_inline void
safec_enable_on_exec_finish(struct perf_cpu_context *cpuctx,
			    struct perf_event_context *ctx,
			    enum event_type_t event_type, unsigned long flags)
{
	struct perf_event_context *clone_ctx = unclone_ctx(ctx);

	ctx_resched(cpuctx, ctx, NULL, event_type);
	perf_ctx_unlock(cpuctx, ctx);
	local_irq_restore(flags);
	if (clone_ctx)
		put_ctx(clone_ctx);
}

static void perf_event_enable_on_exec(struct perf_event_context *ctx)
{
	enum event_type_t event_type = 0;
	struct perf_cpu_context *cpuctx;
	struct perf_event *event;
	unsigned long flags;
	int enabled = 0;

	local_irq_save(flags);
	if (WARN_ON_ONCE(!safec_current_ctxp_eq(ctx)))
		goto out;

	if (!ctx->nr_events)
		goto out;

	cpuctx = perf_this_cpuctx();
	perf_ctx_lock(cpuctx, ctx);
	ctx_time_freeze(cpuctx, ctx);

	safec_for_each_entry(safec_evt_list, event, &ctx->event_list) {
		enabled |= event_enable_on_exec(event);
		event_type |= get_event_type(event);
	}

	/*
	 * Unclone and reschedule this context if we enabled any event.
	 */
	if (enabled) {
		safec_enable_on_exec_finish(cpuctx, ctx, event_type, flags);
		return;
	}
	perf_ctx_unlock(cpuctx, ctx);

out:
	local_irq_restore(flags);
}

static void perf_remove_from_owner(struct perf_event *event);
static void perf_event_exit_event(struct perf_event *event,
				  const struct task_struct *__safec_nullable task,
				  unsigned long detach_flags);

__unsafe static __always_inline void
safec_perf_event_exit_own_ctx(struct perf_event *event,
			      unsigned long detach_flags)
{
	perf_event_exit_event(event, safec_ctx_task(safec_event_ctx(event)),
			      detach_flags);
}

__unsafe static __always_inline bool
safec_remove_on_exec_loop(struct perf_event_context *ctx)
{
	struct perf_event *event, *next = NULL;
	bool modified = false;

	safec_for_each_entry_safe(safec_evt_list, event, next, &ctx->event_list) {
		if (!event->attr.remove_on_exec)
			continue;

		if (!is_kernel_event(event))
			perf_remove_from_owner(event);

		modified = true;

		safec_perf_event_exit_own_ctx(event, DETACH_GROUP);
	}
	return modified;
}

__unsafe static __always_inline void
safec_remove_on_exec_finish(struct perf_event_context *ctx, bool modified)
{
	struct perf_event_context *clone_ctx = NULL;
	unsigned long flags;

	raw_spin_lock_irqsave(&ctx->lock, flags);
	if (modified)
		clone_ctx = unclone_ctx(ctx);
	raw_spin_unlock_irqrestore(&ctx->lock, flags);

	mutex_unlock(&ctx->mutex);

	if (clone_ctx)
		put_ctx(clone_ctx);
}

/*
 * Removes all events from the current task that have been marked
 * remove-on-exec, and feeds their values back to parent events.
 */
static void perf_event_remove_on_exec(struct perf_event_context *ctx)
{
	struct perf_event *event, *next = NULL;
	bool modified = false;

	mutex_lock(&ctx->mutex);

	if (WARN_ON_ONCE(!safec_is_current(safec_ctx_task(ctx))))
		goto unlock;

	modified = safec_remove_on_exec_loop(ctx);

	safec_remove_on_exec_finish(ctx, modified);
	return;

unlock:
	mutex_unlock(&ctx->mutex);
}

struct perf_read_data {
	struct perf_event *_Unchecked event;
	bool group;
	int ret;
};

__unsafe static __always_inline const struct cpumask *_Static __safec_nullable
perf_scope_cpu_topology_cpumask(unsigned int scope, int cpu);

static int __perf_event_read_cpu(struct perf_event *event, int event_cpu)
{
	int local_cpu = smp_processor_id();
	u16 local_pkg, event_pkg;

	if ((unsigned)event_cpu >= nr_cpu_ids)
		return event_cpu;

	if (event->group_caps & PERF_EV_CAP_READ_SCOPE) {
		struct pmu *__safec_nullable pmu = safec_event_pmu(event);

		if (pmu) {
			const struct cpumask *cpumask =
				perf_scope_cpu_topology_cpumask(pmu->scope, event_cpu);

			if (cpumask && cpumask_test_cpu(local_cpu, cpumask))
				return local_cpu;
		}
	}

	if (event->group_caps & PERF_EV_CAP_READ_ACTIVE_PKG) {
		event_pkg = safec_pkg_id(event_cpu);
		local_pkg = safec_pkg_id(local_cpu);

		if (event_pkg == local_pkg)
			return local_cpu;
	}

	return event_cpu;
}

/*
 * Cross CPU call to read the hardware event
 */
static void __perf_event_read(void *info)
{
#ifdef __SAFE_C__
	struct perf_read_data *__single data = safec_perf_forge_read_data(info);
	struct perf_event *sub, *event;

	__unsafe {
		event = data->event;
	}
#else
	struct perf_read_data *data = info;
	struct perf_event *sub, *event = data->event;
#endif
	struct perf_event_context *ctx = safec_event_ctx(event);
	struct perf_event_pmu_context *__safec_nullable epc;
	struct perf_cpu_context *cpuctx = perf_this_cpuctx();
	struct pmu *pmu;

	/*
	 * If this is a task context, we need to check whether it is
	 * the current task context of this cpu.  If not it has been
	 * scheduled out before the smp call arrived.  In that case
	 * event->count would have been updated to a recent sample
	 * when the event was scheduled out.
	 */
	if (safec_ctx_task(ctx) && __safec_cpuctx_task_ctx(cpuctx) != ctx)
		return;

	raw_spin_lock(&ctx->lock);
	ctx_time_update_event(ctx, event);

	perf_event_update_time(event);
	if (data->group)
		perf_event_update_sibling_time(event);

	if (event->state != PERF_EVENT_STATE_ACTIVE)
		goto out_unlock;

	if (!data->group) {
		perf_pmu_read(event);
		data->ret = 0;
		goto out_unlock;
	}

	epc = safec_event_epc(event);
	if (!epc)
		goto out_unlock;
	pmu = safec_epc_pmu(epc);
	safec_pmu_txn_start(pmu, PERF_PMU_TXN_READ);

	perf_pmu_read(event);
	safec_for_each_sibling(sub, event)
		perf_pmu_read(sub);

	data->ret = safec_pmu_txn_commit(pmu);
out_unlock:
	raw_spin_unlock(&ctx->lock);
}

static inline u64 perf_event_count(struct perf_event *event, bool self)
{
	if (self)
		return local64_read(&event->count);

	return local64_read(&event->count) + atomic64_read(&event->child_count);
}

static void calc_timer_values(struct perf_event *event,
				u64 *now,
				u64 *enabled,
				u64 *running)
{
	u64 ctx_time;

	*now = perf_clock();
	ctx_time = perf_event_time_now(event, *now);
	__perf_update_times(event, ctx_time, enabled, running);
}

/*
 * NMI-safe method to read a local event, that is an event that
 * is:
 *   - either for the current task, or for this CPU
 *   - does not have inherit set, for inherited task events
 *     will not be local and we cannot read them atomically
 *   - must not have a pmu::count method
 */
int perf_event_read_local(struct perf_event *event, u64 *value,
			  u64 *enabled, u64 *running)
{
	unsigned long flags;
	int event_oncpu;
	int event_cpu;
	int ret = 0;

	/*
	 * Disabling interrupts avoids all counter scheduling (context
	 * switches, timer based rotation and IPIs).
	 */
	local_irq_save(flags);

	/*
	 * It must not be an event with inherit set, we cannot read
	 * all child counters from atomic context.
	 */
	if (event->attr.inherit) {
		ret = -EOPNOTSUPP;
		goto out;
	}

	/* If this is a per-task event, it must be for current */
	if ((event->attach_state & PERF_ATTACH_TASK) &&
	    !safec_event_target_is_current(event)) {
		ret = -EINVAL;
		goto out;
	}

	/*
	 * Get the event CPU numbers, and adjust them to local if the event is
	 * a per-package event that can be read locally
	 */
	event_oncpu = __perf_event_read_cpu(event, event->oncpu);
	event_cpu = __perf_event_read_cpu(event, event->cpu);

	/* If this is a per-CPU event, it must be for this CPU */
	if (!(event->attach_state & PERF_ATTACH_TASK) &&
	    event_cpu != smp_processor_id()) {
		ret = -EINVAL;
		goto out;
	}

	/* If this is a pinned event it must be running on this CPU */
	if (event->attr.pinned && event_oncpu != smp_processor_id()) {
		ret = -EBUSY;
		goto out;
	}

	/*
	 * If the event is currently on this CPU, its either a per-task event,
	 * or local to this CPU. Furthermore it means its ACTIVE (otherwise
	 * oncpu == -1).
	 */
	if (event_oncpu == smp_processor_id())
		safec_event_pmu_read_op(event);

	*value = local64_read(&event->count);
	if (enabled || running) {
		u64 __enabled, __running, __now;

		calc_timer_values(event, &__now, &__enabled, &__running);
		if (enabled)
			*enabled = __enabled;
		if (running)
			*running = __running;
	}
out:
	local_irq_restore(flags);

	return ret;
}

__unsafe static __always_inline int
safec_perf_read_active_cpu(struct perf_event *event, int event_cpu, bool group)
{
	struct perf_read_data data = {
		.event = event,
		.group = group,
		.ret = 0,
	};

	preempt_disable();
	event_cpu = __perf_event_read_cpu(event, event_cpu);

	/*
	 * Purposely ignore the smp_call_function_single() return
	 * value.
	 *
	 * If event_cpu isn't a valid CPU it means the event got
	 * scheduled out and that will have updated the event count.
	 *
	 * Therefore, either way, we'll have an up-to-date event count
	 * after this.
	 */
#ifdef __SAFE_C__
	(void)smp_call_function_single(
		event_cpu, __perf_event_read,
		__unsafe_forge_single(void *, &data), 1);
#else
	(void)smp_call_function_single(event_cpu, __perf_event_read, &data, 1);
#endif
	preempt_enable();
	return data.ret;
}

static int perf_event_read(struct perf_event *event, bool group)
{
	enum perf_event_state state = READ_ONCE(event->state);
	int event_cpu, ret = 0;

	/*
	 * If event is enabled and currently active on a CPU, update the
	 * value in the event structure:
	 */
again:
	if (state == PERF_EVENT_STATE_ACTIVE) {
		/*
		 * Orders the ->state and ->oncpu loads such that if we see
		 * ACTIVE we must also see the right ->oncpu.
		 *
		 * Matches the smp_wmb() from event_sched_in().
		 */
		smp_rmb();

		event_cpu = READ_ONCE(event->oncpu);
		if ((unsigned)event_cpu >= nr_cpu_ids)
			return 0;

		ret = safec_perf_read_active_cpu(event, event_cpu, group);

	} else if (state == PERF_EVENT_STATE_INACTIVE) {
		struct perf_event_context *ctx = safec_event_ctx(event);
		unsigned long flags;

		raw_spin_lock_irqsave(&ctx->lock, flags);
		state = event->state;
		if (state != PERF_EVENT_STATE_INACTIVE) {
			raw_spin_unlock_irqrestore(&ctx->lock, flags);
			goto again;
		}

		/*
		 * May read while context is not active (e.g., thread is
		 * blocked), in that case we cannot update context time
		 */
		safec_ctx_time_update_own_event(event);

		perf_event_update_time(event);
		if (group)
			perf_event_update_sibling_time(event);
		ctx = safec_event_ctx(event);
		raw_spin_unlock_irqrestore(&ctx->lock, flags);
	}

	return ret;
}

/*
 * Initialize the perf_event context in a task_struct:
 */
static void __perf_event_init_context(struct perf_event_context *ctx)
{
	raw_spin_lock_init(&ctx->lock);
	__unsafe {
		mutex_init(&ctx->mutex);
	}
	INIT_LIST_HEAD(&ctx->pmu_ctx_list);
	perf_event_groups_init(&ctx->pinned_groups);
	perf_event_groups_init(&ctx->flexible_groups);
	INIT_LIST_HEAD(&ctx->event_list);
	refcount_set(&ctx->refcount, 1);
}

static void
__perf_init_event_pmu_context(struct perf_event_pmu_context *epc, struct pmu *pmu)
{
	safec_epc_set_pmu(epc, pmu);
	INIT_LIST_HEAD(&epc->pmu_ctx_entry);
	INIT_LIST_HEAD(&epc->pinned_active);
	INIT_LIST_HEAD(&epc->flexible_active);
	atomic_set(&epc->refcount, 1);
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct perf_event_context *_Static __safec_perf_err_ctx(long err)
{
	return __unsafe_forge_single(struct perf_event_context *_Static, ERR_PTR(err));
}

__unsafe static __always_inline struct perf_event_pmu_context *_Static __safec_perf_err_epc(long err)
{
	return __unsafe_forge_single(struct perf_event_pmu_context *_Static, ERR_PTR(err));
}

__unsafe static __always_inline struct perf_event *_Static __safec_perf_err_event(long err)
{
	return __unsafe_forge_single(struct perf_event *_Static, ERR_PTR(err));
}

__unsafe static __always_inline struct pmu *_Static __safec_perf_err_pmu(long err)
{
	return __unsafe_forge_single(struct pmu *_Static, ERR_PTR(err));
}

__unsafe static __always_inline struct file *_Static __safec_perf_err_file(long err)
{
	return __unsafe_forge_single(struct file *_Static, ERR_PTR(err));
}

__unsafe static __always_inline const struct perf_event *_Static __safec_perf_err_cevent(long err)
{
	return __unsafe_forge_single(const struct perf_event *_Static, ERR_PTR(err));
}

__unsafe static __always_inline const struct perf_event_attr *_Static __safec_perf_err_cattr(long err)
{
	return __unsafe_forge_single(const struct perf_event_attr *_Static, ERR_PTR(err));
}
#else
#define __safec_perf_err_ctx(e)		ERR_PTR(e)
#define __safec_perf_err_epc(e)		ERR_PTR(e)
#define __safec_perf_err_event(e)	ERR_PTR(e)
#define __safec_perf_err_pmu(e)		ERR_PTR(e)
#define __safec_perf_err_file(e)	ERR_PTR(e)
#define __safec_perf_err_cevent(e)	ERR_PTR(e)
#define __safec_perf_err_cattr(e)	ERR_PTR(e)
#endif

__unsafe static __always_inline struct perf_event_context *_Owned __safec_nullable
safec_kzalloc_perf_context(struct task_struct *__safec_nullable task)
{
	struct perf_event_context *_Owned __safec_nullable ctx =
		kzalloc_obj(struct perf_event_context);

	if (ctx && task)
		ctx->task = get_task_struct(task);
	return ctx;
}

__unsafe static __always_inline struct perf_event_context *_Static
safec_publish_ctx(struct perf_event_context *_Owned ctx)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct perf_event_context *_Static,
				     (unsigned long)ctx);
#else
	return ctx;
#endif
}

static __always_inline void
safec_ctx_pin(struct perf_event_context *ctx)
{
	get_ctx(ctx);
	++ctx->pin_count;
}

static struct perf_event_context *_Static __safec_nullable
alloc_perf_context(struct task_struct *__safec_nullable task)
{
	struct perf_event_context *_Owned __safec_nullable ctx;

	ctx = safec_kzalloc_perf_context(task);
	if (!ctx)
		return NULL;

	__perf_event_init_context(ctx);
	return safec_publish_ctx(ctx);
}

struct safec_task_box {
	struct task_struct *_Unchecked __safec_nullable task;
};

static __always_inline struct task_struct *__safec_nullable
safec_task_box_get(struct safec_task_box *box)
{
	__unsafe {
		return box->task;
	}
}

static __always_inline void
safec_task_box_set(struct safec_task_box *box, struct task_struct *__safec_nullable t)
{
	box->task = t;
}

static __always_inline void
safec_task_box_clear(struct safec_task_box *box)
{
	box->task = 0;
}

__unsafe static __always_inline void
safec_find_get_task_vpid_box(pid_t vpid, struct safec_task_box *out)
{
	struct task_struct *task;

	rcu_read_lock();
	if (!vpid)
		task = current;
	else
		task = find_task_by_vpid(vpid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	out->task = task;
}

static int find_lively_task_by_vpid_box(pid_t vpid, struct safec_task_box *out)
{
	safec_find_get_task_vpid_box(vpid, out);
	if (!safec_task_box_get(out))
		return -ESRCH;

	return 0;
}

__unsafe static __always_inline struct perf_event_context *_Static
safec_find_get_cpu_context(const struct perf_event *event)
{
	struct perf_cpu_context *cpuctx = perf_cpu_cpuctx(event->cpu);
	struct perf_event_context *ctx = &cpuctx->ctx;
	unsigned long flags;

	get_ctx(ctx);
	raw_spin_lock_irqsave(&ctx->lock, flags);
	++ctx->pin_count;
	raw_spin_unlock_irqrestore(&ctx->lock, flags);

	return ctx;
}

/*
 * Returns a matching context with refcount and pincount.
 */
static struct perf_event_context *
find_get_context(struct task_struct *__safec_nullable task, struct perf_event *event)
{
	struct perf_event_context *ctx, *clone_ctx = NULL;
	unsigned long flags;
	int err;

	if (!task) {
		/* Must be root to operate on a CPU event: */
		err = perf_allow_cpu();
		if (err)
			return __safec_perf_err_ctx(err);

		return safec_find_get_cpu_context(event);
	}

	err = -EINVAL;
retry:
	ctx = perf_lock_task_context(task, &flags);
	if (ctx) {
		clone_ctx = unclone_ctx(ctx);
		++ctx->pin_count;

		raw_spin_unlock_irqrestore(&ctx->lock, flags);

		if (clone_ctx)
			put_ctx(clone_ctx);
	} else {
		ctx = alloc_perf_context(task);
		err = -ENOMEM;
		if (!ctx)
			goto errout;

		err = 0;
		mutex_lock(&task->perf_event_mutex);
		/*
		 * If it has already passed perf_event_exit_task().
		 * we must see PF_EXITING, it takes this mutex too.
		 */
		if (task->flags & PF_EXITING)
			err = -ESRCH;
		else if (safec_task_has_ctxp(task))
			err = -EAGAIN;
		else {
			safec_ctx_pin(ctx);
			safec_task_assign_ctxp(task, ctx);
		}
		mutex_unlock(&task->perf_event_mutex);

		if (unlikely(err)) {
			put_ctx(ctx);

			if (err == -EAGAIN)
				goto retry;
			goto errout;
		}
	}

	return ctx;

errout:
	return __safec_perf_err_ctx(err);
}

__unsafe static struct perf_event_pmu_context *
safec_task_find_get_pmu_context(struct pmu *pmu, struct perf_event_context *ctx)
{
	struct perf_event_pmu_context *new = NULL, *pos = NULL, *epc;

	new = kzalloc_obj(*epc);
	if (!new)
		return __safec_perf_err_epc(-ENOMEM);

	__perf_init_event_pmu_context(new, pmu);

	/*
	 * XXX
	 *
	 * lockdep_assert_held(&ctx->mutex);
	 *
	 * can't because perf_event_init_task() doesn't actually hold the
	 * child_ctx->mutex.
	 */

	raw_spin_lock_irq(&ctx->lock);
	list_for_each_entry(epc, &ctx->pmu_ctx_list, pmu_ctx_entry) {
		if (epc->pmu == pmu) {
			WARN_ON_ONCE(epc->ctx != ctx);
			atomic_inc(&epc->refcount);
			goto found_epc;
		}
		/* Make sure the pmu_ctx_list is sorted by PMU type: */
		if (!pos && epc->pmu->type > pmu->type)
			pos = epc;
	}

	epc = new;
	new = NULL;

	if (!pos)
		list_add_tail(&epc->pmu_ctx_entry, &ctx->pmu_ctx_list);
	else
		list_add(&epc->pmu_ctx_entry, pos->pmu_ctx_entry.prev);

	epc->ctx = ctx;

found_epc:
	raw_spin_unlock_irq(&ctx->lock);
	kfree(new);

	return epc;
}

static struct perf_event_pmu_context *
find_get_pmu_context(struct pmu *pmu, struct perf_event_context *ctx,
		     struct perf_event *event)
{
	struct perf_event_pmu_context *epc;

	if (!safec_ctx_task(ctx)) {
		/*
		 * perf_pmu_migrate_context() / __perf_pmu_install_event()
		 * relies on the fact that find_get_pmu_context() cannot fail
		 * for CPU contexts.
		 */
		struct perf_cpu_pmu_context *cpc = pmu_cpc(pmu, event->cpu);

		if (!cpc)
			return __safec_perf_err_epc(-EINVAL);
		epc = &cpc->epc;
		raw_spin_lock_irq(&ctx->lock);
		if (!safec_epc_ctx(epc)) {
			/*
			 * One extra reference for the pmu; see perf_pmu_free().
			 */
			atomic_set(&epc->refcount, 2);
			epc->embedded = 1;
			list_add(&epc->pmu_ctx_entry, &ctx->pmu_ctx_list);
			safec_epc_set_ctx(epc, ctx);
		} else {
			WARN_ON_ONCE(safec_epc_ctx(epc) != ctx);
			atomic_inc(&epc->refcount);
		}
		raw_spin_unlock_irq(&ctx->lock);
		return epc;
	}

	return safec_task_find_get_pmu_context(pmu, ctx);
}

static void get_pmu_ctx(struct perf_event_pmu_context *epc)
{
	WARN_ON_ONCE(!atomic_inc_not_zero(&epc->refcount));
}

__unsafe static void free_cpc_rcu(struct rcu_head *head)
{
	struct perf_cpu_pmu_context *cpc =
		container_of(head, typeof(*cpc), epc.rcu_head);

	kfree(cpc);
}

__unsafe static void free_epc_rcu(struct rcu_head *head)
{
	struct perf_event_pmu_context *epc = container_of(head, typeof(*epc), rcu_head);

	kfree(epc);
}

static __always_inline void
safec_epc_call_rcu_free(struct perf_event_pmu_context *epc)
{
	if (epc->embedded) {
		call_rcu(&epc->rcu_head, free_cpc_rcu);
		return;
	}

	call_rcu(&epc->rcu_head, free_epc_rcu);
}

__unsafe static __always_inline void
safec_epc_detach_and_unlock(struct perf_event_pmu_context *epc,
			    unsigned long flags)
{
	struct perf_event_context *ctx = epc->ctx;

	WARN_ON_ONCE(list_empty(&epc->pmu_ctx_entry));

	list_del_init(&epc->pmu_ctx_entry);
	epc->ctx = NULL;

	WARN_ON_ONCE(!list_empty(&epc->pinned_active));
	WARN_ON_ONCE(!list_empty(&epc->flexible_active));

	raw_spin_unlock_irqrestore(&ctx->lock, flags);
}

static void put_pmu_ctx(struct perf_event_pmu_context *__safec_nullable epc)
{
	struct perf_event_context *__safec_nullable ctx;
	unsigned long flags;

	if (!epc)
		return;
	ctx = safec_epc_ctx(epc);
	if (!ctx) {
		WARN_ON_ONCE(1);
		return;
	}

	/*
	 * XXX
	 *
	 * lockdep_assert_held(&ctx->mutex);
	 *
	 * can't because of the call-site in _free_event()/put_event()
	 * which isn't always called under ctx->mutex.
	 */
	if (!atomic_dec_and_raw_lock_irqsave(&epc->refcount, &ctx->lock, flags))
		return;

	safec_epc_detach_and_unlock(epc, flags);

	safec_epc_call_rcu_free(epc);
}

static void perf_event_free_filter(struct perf_event *event);

__unsafe static void free_event_rcu(struct rcu_head *head)
{
	struct perf_event *event = container_of(head, typeof(*event), rcu_head);

	if (event->ns)
		put_pid_ns(event->ns);
	perf_event_free_filter(event);
	kfree(event->addr_filter_ranges);
	safec_free_perf_event(event);
}

static void ring_buffer_attach(struct perf_event *event,
			       struct perf_buffer *rb);

__unsafe static __always_inline void
safec_pmu_sb_event_del_rcu(struct perf_event *event)
{
	struct pmu_event_list *pel = per_cpu_ptr(&pmu_sb_events, event->cpu);

	raw_spin_lock(&pel->lock);
	list_del_rcu(&event->sb_list);
	raw_spin_unlock(&pel->lock);
}

static void detach_sb_event(struct perf_event *event)
{
	safec_pmu_sb_event_del_rcu(event);
}

static bool is_sb_event(struct perf_event *event)
{
	struct perf_event_attr *attr = &event->attr;

	if (safec_event_parent(event))
		return false;

	if (event->attach_state & PERF_ATTACH_TASK)
		return false;

	if (attr->mmap || attr->mmap_data || attr->mmap2 ||
	    attr->comm || attr->comm_exec ||
	    attr->task || attr->ksymbol ||
	    attr->context_switch || attr->text_poke ||
	    attr->bpf_event || attr->defer_output)
		return true;

	return false;
}

static void unaccount_pmu_sb_event(struct perf_event *event)
{
	if (is_sb_event(event))
		detach_sb_event(event);
}

#ifdef CONFIG_NO_HZ_FULL
static DEFINE_SPINLOCK(nr_freq_lock);
#endif

static void unaccount_freq_event_nohz(void)
{
#ifdef CONFIG_NO_HZ_FULL
	spin_lock(&nr_freq_lock);
	if (safec_atomic_dec_and_test(&nr_freq_events))
		tick_nohz_dep_clear(TICK_DEP_BIT_PERF_EVENTS);
	spin_unlock(&nr_freq_lock);
#endif
}

static void unaccount_freq_event(void)
{
	if (tick_nohz_full_enabled())
		unaccount_freq_event_nohz();
	else
		safec_atomic_dec(&nr_freq_events);
}


__unsafe static struct perf_ctx_data *__safec_nullable
alloc_perf_ctx_data(struct kmem_cache *ctx_cache, bool global, gfp_t gfp_flags)
{
	struct perf_ctx_data *__safec_nullable cd;

	cd = kzalloc_obj(*cd, gfp_flags);
	if (!cd)
		return NULL;

	cd->data = kmem_cache_zalloc(ctx_cache, gfp_flags);
	if (!cd->data) {
		kfree(cd);
		return NULL;
	}

	cd->global = global;
	cd->ctx_cache = ctx_cache;
	refcount_set(&cd->refcount, 1);

	return cd;
}

__unsafe static void free_perf_ctx_data(struct perf_ctx_data *cd)
{
	kmem_cache_free(cd->ctx_cache, cd->data);
	kfree(cd);
}

__unsafe static void __free_perf_ctx_data_rcu(struct rcu_head *rcu_head)
{
	struct perf_ctx_data *cd;

	cd = container_of(rcu_head, struct perf_ctx_data, rcu_head);
	free_perf_ctx_data(cd);
}

static inline void perf_free_ctx_data_rcu(struct perf_ctx_data *cd)
{
	call_rcu(&cd->rcu_head, __free_perf_ctx_data_rcu);
}

__unsafe static int
safec_attach_task_ctx_data_loop(struct task_struct *task,
				struct perf_ctx_data *cd, bool global)
{
	struct perf_ctx_data *__single __safec_nullable old = NULL;

	for (;;) {
		/* Protect @old until inc_not_zero(&old->refcount) */
		bool installed;

		rcu_read_lock();
#ifdef __SAFE_C__
		installed = try_cmpxchg(&task->perf_ctx_data, &old, cd);
		if (installed && (task->flags & PF_EXITING)) {
			/* detach_task_ctx_data() may free it already */
			if (try_cmpxchg(&task->perf_ctx_data, &cd, 0) && cd)
				perf_free_ctx_data_rcu(cd);
		}
#else
		installed = try_cmpxchg(&task->perf_ctx_data, &old, cd);
		if (installed && (task->flags & PF_EXITING)) {
			/* detach_task_ctx_data() may free it already */
			if (try_cmpxchg(&task->perf_ctx_data, &cd, NULL) && cd)
				perf_free_ctx_data_rcu(cd);
		}
#endif
		if (installed) {
			rcu_read_unlock();
			if (old)
				perf_free_ctx_data_rcu(old);
			return 0;
		}

		if (!old) {
			/*
			 * After seeing a dead @old, we raced with
			 * removal and lost, try again to install @cd.
			 */
			rcu_read_unlock();
			continue;
		}

		if (refcount_inc_not_zero(&old->refcount)) {
			if (global)
				old->global = true;
			rcu_read_unlock();
			free_perf_ctx_data(cd); /* unused */
			return 0;
		}
		rcu_read_unlock();

		/*
		 * @old is a dead object, refcount==0 is stable, try and
		 * replace it with @cd.
		 */
	}
}

static int
attach_task_ctx_data(struct task_struct *task, struct kmem_cache *ctx_cache,
		     bool global, gfp_t gfp_flags)
{
	struct perf_ctx_data *__safec_nullable cd;

	cd = alloc_perf_ctx_data(ctx_cache, global, gfp_flags);
	if (!cd)
		return -ENOMEM;

	return safec_attach_task_ctx_data_loop(task, cd, global);
}

static void __detach_global_ctx_data(void);
#ifdef __SAFE_C__
__unsafe static DEFINE_PER_CPU(unsigned int, __percpu_rwsem_rc_global_ctx_data_rwsem);
__unsafe static struct percpu_rw_semaphore global_ctx_data_rwsem = {
	.rss = __RCU_SYNC_INITIALIZER(global_ctx_data_rwsem.rss),
	.read_count = &__percpu_rwsem_rc_global_ctx_data_rwsem,
	.writer = __RCUWAIT_INITIALIZER(global_ctx_data_rwsem.writer),
	.waiters = __WAIT_QUEUE_HEAD_INITIALIZER(global_ctx_data_rwsem.waiters),
	.block = ATOMIC_INIT(0),
	__PERCPU_RWSEM_DEP_MAP_INIT(global_ctx_data_rwsem)
};
#else
DEFINE_STATIC_PERCPU_RWSEM(global_ctx_data_rwsem);
#endif
static _Atomic unsigned int global_ctx_data_ref;

static __always_inline void global_ctx_data_read_lock(void)
{
	percpu_down_read(&global_ctx_data_rwsem);
}

static __always_inline void global_ctx_data_read_unlock(void)
{
	percpu_up_read(&global_ctx_data_rwsem);
}

static __always_inline void global_ctx_data_write_lock(void)
{
	percpu_down_write(&global_ctx_data_rwsem);
}

static __always_inline void global_ctx_data_write_unlock(void)
{
	percpu_up_write(&global_ctx_data_rwsem);
}

__unsafe static bool
safec_attach_global_ctx_data_scan(struct kmem_cache *ctx_cache,
				  struct safec_task_box *out)
{
	struct task_struct *g, *p;
	struct perf_ctx_data *cd;

	rcu_read_lock();
	for_each_process_thread(g, p) {
		if (p->flags & PF_EXITING)
			continue;
		cd = rcu_dereference(p->perf_ctx_data);
		if (cd && !cd->global) {
			cd->global = 1;
			if (!refcount_inc_not_zero(&cd->refcount))
				cd = NULL;
		}
		if (!cd) {
			/*
			 * Try to allocate context quickly before
			 * traversing the whole thread list again.
			 */
			if (!attach_task_ctx_data(p, ctx_cache, true, GFP_NOWAIT))
				continue;
			get_task_struct(p);
			out->task = p;
			rcu_read_unlock();
			return true;
		}
	}
	rcu_read_unlock();
	return false;
}

static int
attach_global_ctx_data(struct kmem_cache *ctx_cache)
{
	struct safec_task_box box = {};
	int ret;

	if (safec_ref_inc_not_zero(&global_ctx_data_ref))
		return 0;

	global_ctx_data_write_lock();
	if (safec_ref_inc_not_zero(&global_ctx_data_ref)) {
		ret = 0;
		goto unlock;
	}
again:
	/* Allocate everything */
	if (safec_attach_global_ctx_data_scan(ctx_cache, &box))
		goto alloc;

	safec_ref_set(&global_ctx_data_ref, 1);
	ret = 0;
unlock:
	global_ctx_data_write_unlock();
	return ret;
alloc:
	{
		struct task_struct *p = safec_task_box_get(&box);

		ret = p ? attach_task_ctx_data(p, ctx_cache, true, GFP_KERNEL) : -EINVAL;
		if (p)
			put_task_struct(p);
		safec_task_box_clear(&box);
	}
	if (ret) {
		__detach_global_ctx_data();
		goto unlock;
	}
	goto again;
}

__unsafe static int
safec_attach_perf_task_ctx_data(struct perf_event *event)
{
	struct task_struct *__safec_nullable task = event->hw.target;
	struct pmu *__safec_nullable pmu = event->pmu;
	struct kmem_cache *__safec_nullable ctx_cache =
		pmu ? pmu->task_ctx_cache : NULL;

	if (!ctx_cache)
		return -ENOMEM;

	return attach_task_ctx_data(task, ctx_cache, false, GFP_KERNEL);
}

static int
attach_perf_ctx_data(struct perf_event *event)
{
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);
	struct kmem_cache *__safec_nullable ctx_cache =
		pmu ? safec_pmu_task_ctx_cache(pmu) : NULL;
	int ret;

	if (!ctx_cache)
		return -ENOMEM;

	if (safec_event_target(event))
		return safec_attach_perf_task_ctx_data(event);

	ret = attach_global_ctx_data(ctx_cache);
	if (ret)
		return ret;

	event->attach_state |= PERF_ATTACH_GLOBAL_DATA;
	return 0;
}

__unsafe static void
detach_task_ctx_data(struct task_struct *p)
{
	struct perf_ctx_data *__single __safec_nullable cd;

	rcu_read_lock();
	cd = rcu_dereference(p->perf_ctx_data);
	if (!cd || !refcount_dec_and_test(&cd->refcount)) {
		rcu_read_unlock();
		return;
	}
	rcu_read_unlock();

	/*
	 * The old ctx_data may be lost because of the race.
	 * Nothing is required to do for the case.
	 * See attach_task_ctx_data().
	 */
#ifdef __SAFE_C__
	if (try_cmpxchg(&p->perf_ctx_data, &cd, 0) && cd)
		perf_free_ctx_data_rcu(cd);
#else
	if (try_cmpxchg((struct perf_ctx_data **)&p->perf_ctx_data, &cd, NULL))
		perf_free_ctx_data_rcu(cd);
#endif
}

__unsafe static void __detach_global_ctx_data(void)
{
	struct task_struct *g, *p;
	struct perf_ctx_data *cd;

	rcu_read_lock();
	for_each_process_thread(g, p) {
		cd = rcu_dereference(p->perf_ctx_data);
		if (cd && cd->global) {
			cd->global = 0;
			detach_task_ctx_data(p);
		}
	}
	rcu_read_unlock();
}

static void detach_global_ctx_data(void)
{
	if (safec_ref_dec_not_one(&global_ctx_data_ref))
		return;

	global_ctx_data_write_lock();
	if (safec_ref_dec_and_test(&global_ctx_data_ref))
		__detach_global_ctx_data();
	global_ctx_data_write_unlock();
}

static void detach_perf_ctx_data(struct perf_event *event)
{
	struct task_struct *__safec_nullable task = safec_event_target(event);

	event->attach_state &= ~PERF_ATTACH_TASK_DATA;

	if (task)
		return detach_task_ctx_data(task);

	if (event->attach_state & PERF_ATTACH_GLOBAL_DATA) {
		detach_global_ctx_data();
		event->attach_state &= ~PERF_ATTACH_GLOBAL_DATA;
	}
}

static void unaccount_event(struct perf_event *event)
{
	bool dec = false;

	if (safec_event_parent(event))
		return;

	if (event->attach_state & (PERF_ATTACH_TASK | PERF_ATTACH_SCHED_CB))
		dec = true;
	if (event->attr.mmap || event->attr.mmap_data)
		safec_atomic_dec(&nr_mmap_events);
	if (event->attr.build_id)
		safec_atomic_dec(&nr_build_id_events);
	if (event->attr.comm)
		safec_atomic_dec(&nr_comm_events);
	if (event->attr.namespaces)
		safec_atomic_dec(&nr_namespaces_events);
	if (event->attr.cgroup)
		safec_atomic_dec(&nr_cgroup_events);
	if (event->attr.task)
		safec_atomic_dec(&nr_task_events);
	if (event->attr.freq)
		unaccount_freq_event();
	if (event->attr.context_switch) {
		dec = true;
		safec_atomic_dec(&nr_switch_events);
	}
	if (is_cgroup_event(event))
		dec = true;
	if (safec_has_branch_stack(event))
		dec = true;
	if (event->attr.ksymbol)
		safec_atomic_dec(&nr_ksymbol_events);
	if (event->attr.bpf_event)
		safec_atomic_dec(&nr_bpf_events);
	if (event->attr.text_poke)
		safec_atomic_dec(&nr_text_poke_events);

	if (dec) {
		if (!safec_atomic_add_unless(&perf_sched_count, -1, 1))
			schedule_delayed_work(&perf_sched_work, HZ);
	}

	unaccount_pmu_sb_event(event);
}

static void perf_sched_delayed(struct work_struct *work)
{
	perf_sched_mutex_lock();
	if (safec_atomic_dec_and_test(&perf_sched_count))
		static_branch_disable(&perf_sched_events);
	perf_sched_mutex_unlock();
}

/*
 * The following implement mutual exclusion of events on "exclusive" pmus
 * (PERF_PMU_CAP_EXCLUSIVE). Such pmus can only have one event scheduled
 * at a time, so we disallow creating events that might conflict, namely:
 *
 *  1) cpu-wide events in the presence of per-task events,
 *  2) per-task events in the presence of cpu-wide events,
 *  3) two matching events on the same perf_event_context.
 *
 * The former two cases are handled in the allocation path (perf_event_alloc(),
 * _free_event()), the latter -- before the first perf_install_in_context().
 */
static int exclusive_event_init(struct perf_event *event)
{
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);

	if (!pmu || !safec_is_exclusive_pmu(pmu))
		return 0;

	/*
	 * Prevent co-existence of per-task and cpu-wide events on the
	 * same exclusive pmu.
	 *
	 * Negative pmu::exclusive_cnt means there are cpu-wide
	 * events on this "exclusive" pmu, positive means there are
	 * per-task events.
	 *
	 * Since this is called in perf_event_alloc() path, event::ctx
	 * doesn't exist yet; it is, however, safe to use PERF_ATTACH_TASK
	 * to mean "per-task event", because unlike other attach states it
	 * never gets cleared.
	 */
	if (event->attach_state & PERF_ATTACH_TASK) {
		if (!atomic_inc_unless_negative(&pmu->exclusive_cnt))
			return -EBUSY;
	} else {
		if (!atomic_dec_unless_positive(&pmu->exclusive_cnt))
			return -EBUSY;
	}

	event->attach_state |= PERF_ATTACH_EXCLUSIVE;

	return 0;
}

static void exclusive_event_destroy(struct perf_event *event)
{
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);

	if (!pmu)
		return;

	/* see comment in exclusive_event_init() */
	if (event->attach_state & PERF_ATTACH_TASK)
		atomic_dec(&pmu->exclusive_cnt);
	else
		atomic_inc(&pmu->exclusive_cnt);

	event->attach_state &= ~PERF_ATTACH_EXCLUSIVE;
}

static bool exclusive_event_match(struct perf_event *e1, struct perf_event *e2)
{
	if ((safec_event_pmu(e1) == safec_event_pmu(e2)) &&
	    (e1->cpu == e2->cpu ||
	     e1->cpu == -1 ||
	     e2->cpu == -1))
		return true;
	return false;
}

static bool exclusive_event_installable(struct perf_event *event,
					struct perf_event_context *ctx)
{
	struct perf_event *iter_event;
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);

	lockdep_assert_held(&ctx->mutex);

	if (!pmu || !safec_is_exclusive_pmu(pmu))
		return true;

	safec_for_each_entry(safec_evt_list, iter_event, &ctx->event_list) {
		if (exclusive_event_match(iter_event, event))
			return false;
	}

	return true;
}

static void perf_free_addr_filters(struct perf_event *event);

__unsafe static inline void
safec_finish_free_event(struct perf_event *event)
{
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);

	if (event->destroy)
		event->destroy(event);

	/*
	 * Must be after ->destroy(), due to uprobe_perf_close() using
	 * hw.target.
	 */
	if (event->hw.target)
		put_task_struct(event->hw.target);

	if (event->pmu_ctx) {
		/*
		 * put_pmu_ctx() needs an event->ctx reference, because of
		 * epc->ctx.
		 */
		WARN_ON_ONCE(!pmu);
		WARN_ON_ONCE(!event->ctx);
		WARN_ON_ONCE(event->pmu_ctx->ctx != event->ctx);
		put_pmu_ctx(event->pmu_ctx);
	}

	/*
	 * perf_event_free_task() relies on put_ctx() being 'last', in
	 * particular all task references must be cleaned up.
	 */
	if (event->ctx)
		put_ctx(event->ctx);

	if (pmu) {
		if (pmu->module)
			module_put(pmu->module);
		spin_lock(&pmu->events_lock);
		list_del(&event->pmu_list);
#ifdef __SAFE_C__
		wake_up_var(__safec_perf_forge_ptr(pmu));
#else
		wake_up_var(pmu);
#endif
		spin_unlock(&pmu->events_lock);
	}

	call_rcu(&event->rcu_head, free_event_rcu);
}

/* vs perf_event_alloc() error */
static void __free_event(struct perf_event *event)
{
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);

	security_perf_event_free(event);

	if (event->attach_state & PERF_ATTACH_CALLCHAIN)
		put_callchain_buffers();

	if (event->attach_state & PERF_ATTACH_EXCLUSIVE)
		exclusive_event_destroy(event);

	if (is_cgroup_event(event))
		perf_detach_cgroup(event);

	if (event->attach_state & PERF_ATTACH_TASK_DATA)
		detach_perf_ctx_data(event);

	pmu = safec_event_pmu(event);
	safec_finish_free_event(event);
}

static void mediated_pmu_unaccount_event(struct perf_event *event);

DEFINE_FREE(__free_event, struct perf_event *, if (_T) __free_event(_T))

/* vs perf_event_alloc() success */
static void _free_event(struct perf_event *event)
{
	irq_work_sync(&event->pending_irq);
	irq_work_sync(&event->pending_disable_irq);

	unaccount_event(event);
	mediated_pmu_unaccount_event(event);

	if (safec_event_rb(event)) {
		/*
		 * Can happen when we close an event with re-directed output.
		 *
		 * Since we have a 0 refcount, perf_mmap_close() will skip
		 * over us; possibly making our ring_buffer_put() the last.
		 */
		mutex_lock(&event->mmap_mutex);
		ring_buffer_attach(event, NULL);
		mutex_unlock(&event->mmap_mutex);
	}

	perf_event_free_bpf_prog(event);
	perf_free_addr_filters(event);

	__free_event(event);
}

/*
 * Used to free events which have a known refcount of 1, such as in error paths
 * of inherited events.
 */
static void free_event(struct perf_event *event)
{
	if (WARN(atomic_long_cmpxchg(&event->refcount, 1, 0) != 1,
				     "unexpected event refcount: %ld; ptr=%p\n",
				     atomic_long_read(&event->refcount), event)) {
		/* leak to avoid use-after-free */
		return;
	}

	_free_event(event);
}

/*
 * Remove user event from the owner task.
 */
__unsafe static void perf_remove_from_owner(struct perf_event *event)
{
	struct task_struct *owner;

	rcu_read_lock();
	/*
	 * Matches the smp_store_release() in perf_event_exit_task(). If we
	 * observe !owner it means the list deletion is complete and we can
	 * indeed free this event, otherwise we need to serialize on
	 * owner->perf_event_mutex.
	 */
	owner = READ_ONCE(event->owner);
	if (owner) {
		/*
		 * Since delayed_put_task_struct() also drops the last
		 * task reference we can safely take a new reference
		 * while holding the rcu_read_lock().
		 */
		get_task_struct(owner);
	}
	rcu_read_unlock();

	if (owner) {
		/*
		 * If we're here through perf_event_exit_task() we're already
		 * holding ctx->mutex which would be an inversion wrt. the
		 * normal lock order.
		 *
		 * However we can safely take this lock because its the child
		 * ctx->mutex.
		 */
		mutex_lock_nested(&owner->perf_event_mutex, SINGLE_DEPTH_NESTING);

		/*
		 * We have to re-check the event->owner field, if it is cleared
		 * we raced with perf_event_exit_task(), acquiring the mutex
		 * ensured they're done, and we can proceed with freeing the
		 * event.
		 */
		if (event->owner) {
			list_del_init(&event->owner_entry);
			smp_store_release(&event->owner, 0);
		}
		mutex_unlock(&owner->perf_event_mutex);
		put_task_struct(owner);
	}
}

__unsafe static __always_inline void
safec_free_event_and_put_parent(struct perf_event *event)
{
	struct perf_event *__safec_nullable parent = safec_event_parent(event);

	_free_event(event);

	/* Matches the refcount bump in inherit_event() */
	if (parent)
		put_event(parent);
}

static void put_event(struct perf_event *event)
{
	if (!atomic_long_dec_and_test(&event->refcount))
		return;

	safec_free_event_and_put_parent(event);
}

__unsafe static void safec_release_child_events(struct perf_event *event)
{
	struct perf_event_context *ctx;
	struct perf_event *child, *tmp;

again:
	mutex_lock(&event->child_mutex);
	list_for_each_entry(child, &event->child_list, child_list) {
		/*
		 * Cannot change, child events are not migrated, see the
		 * comment with perf_event_ctx_lock_nested().
		 */
		ctx = READ_ONCE(child->ctx);
		/*
		 * Since child_mutex nests inside ctx::mutex, we must jump
		 * through hoops. We start by grabbing a reference on the ctx.
		 *
		 * Since the event cannot get freed while we hold the
		 * child_mutex, the context must also exist and have a !0
		 * reference count.
		 */
		get_ctx(ctx);

		/*
		 * Now that we have a ctx ref, we can drop child_mutex, and
		 * acquire ctx::mutex without fear of it going away. Then we
		 * can re-acquire child_mutex.
		 */
		mutex_unlock(&event->child_mutex);
		mutex_lock(&ctx->mutex);
		mutex_lock(&event->child_mutex);

		/*
		 * Now that we hold ctx::mutex and child_mutex, revalidate our
		 * state, if child is still the first entry, it didn't get freed
		 * and we can continue doing so.
		 */
		tmp = list_first_entry_or_null(&event->child_list,
					       struct perf_event, child_list);
		if (tmp == child) {
			perf_remove_from_context(child, DETACH_GROUP | DETACH_CHILD);
		} else {
			child = NULL;
		}

		mutex_unlock(&event->child_mutex);
		mutex_unlock(&ctx->mutex);

		if (child) {
			/* Last reference unless ->pending_task work is pending */
			put_event(child);
		}
		put_ctx(ctx);

		goto again;
	}
	mutex_unlock(&event->child_mutex);
}

/*
 * Kill an event dead; while event:refcount will preserve the event
 * object, it will not preserve its functionality. Once the last 'user'
 * gives up the object, we'll destroy the thing.
 */
int perf_event_release_kernel(struct perf_event *event)
{
	struct perf_event_context *ctx;

	/*
	 * If we got here through err_alloc: free_event(event); we will not
	 * have attached to a context yet.
	 */
	if (!safec_event_ctx_opt(event)) {
		WARN_ON_ONCE(event->attach_state &
				(PERF_ATTACH_CONTEXT|PERF_ATTACH_GROUP));
		goto no_ctx;
	}

	if (!is_kernel_event(event))
		perf_remove_from_owner(event);

	ctx = perf_event_ctx_lock(event);
	WARN_ON_ONCE(safec_ctx_parent(ctx));

	/*
	 * Mark this event as STATE_DEAD, there is no external reference to it
	 * anymore.
	 *
	 * Anybody acquiring event->child_mutex after the below loop _must_
	 * also see this, most importantly inherit_event() which will avoid
	 * placing more children on the list.
	 *
	 * Thus this guarantees that we will in fact observe and kill _ALL_
	 * child events.
	 */
	if (event->state > PERF_EVENT_STATE_REVOKED) {
		perf_remove_from_context(event, DETACH_GROUP|DETACH_DEAD);
	} else {
		event->state = PERF_EVENT_STATE_DEAD;
	}

	safec_event_ctx_unlock(event);

	safec_release_child_events(event);

no_ctx:
	/*
	 * Last reference unless ->pending_task work is pending on this event
	 * or any of its children.
	 */
	put_event(event);
	return 0;
}
EXPORT_SYMBOL_GPL(perf_event_release_kernel);

/*
 * Called when the last reference to the file is gone.
 */
#ifdef __SAFE_C__
__unsafe static inline struct perf_event *__safec_perf_file_event(const struct file *file)
{
	return __unsafe_forge_single(struct perf_event *,
				     file->private_data);
}
#else
#define __safec_perf_file_event(f) ((struct perf_event *)(f)->private_data)
#endif

static int perf_release(struct inode *inode, struct file *file)
{
	perf_event_release_kernel(__safec_perf_file_event(file));
	return 0;
}

static u64 __perf_event_read_value(struct perf_event *event, u64 *enabled, u64 *running)
{
	struct perf_event *child;
	u64 total = 0;

	*enabled = 0;
	*running = 0;

	mutex_lock(&event->child_mutex);

	(void)perf_event_read(event, false);
	total += perf_event_count(event, false);

	*enabled += event->total_time_enabled +
			atomic64_read(&event->child_total_time_enabled);
	*running += event->total_time_running +
			atomic64_read(&event->child_total_time_running);

	safec_for_each_entry(safec_child_list, child, &event->child_list) {
		(void)perf_event_read(child, false);
		total += perf_event_count(child, false);
		*enabled += child->total_time_enabled;
		*running += child->total_time_running;
	}
	mutex_unlock(&event->child_mutex);

	return total;
}

u64 perf_event_read_value(struct perf_event *event, u64 *enabled, u64 *running)
{
	struct perf_event_context *ctx;
	u64 count;

	ctx = perf_event_ctx_lock(event);
	count = __perf_event_read_value(event, enabled, running);
	safec_event_ctx_unlock(event);

	return count;
}
EXPORT_SYMBOL_GPL(perf_event_read_value);

static int __perf_read_group_add(struct perf_event *leader,
					u64 read_format, u64 *values,
					size_t val_bytes)
{
	struct perf_event_context *ctx = safec_event_ctx(leader);
	struct perf_event *sub, *__safec_nullable parent;
	unsigned long flags;
	int n = 1; /* skip @nr */
	int ret;
#ifdef __SAFE_C__
	u64 *__bidi_indexable vals = safec_perf_forge_u64_arr(values, val_bytes);
#else
	u64 *vals = values;
#endif

	ret = perf_event_read(leader, true);
	if (ret)
		return ret;

	ctx = safec_event_ctx(leader);
	raw_spin_lock_irqsave(&ctx->lock, flags);
	/*
	 * Verify the grouping between the parent and child (inherited)
	 * events is still in tact.
	 *
	 * Specifically:
	 *  - leader->ctx->lock pins leader->sibling_list
	 *  - parent->child_mutex pins parent->child_list
	 *  - parent->ctx->mutex pins parent->sibling_list
	 *
	 * Because parent->ctx != leader->ctx (and child_list nests inside
	 * ctx->mutex), group destruction is not atomic between children, also
	 * see perf_event_release_kernel(). Additionally, parent can grow the
	 * group.
	 *
	 * Therefore it is possible to have parent and child groups in a
	 * different configuration and summing over such a beast makes no sense
	 * what so ever.
	 *
	 * Reject this.
	 */
	parent = safec_event_parent(leader);
	if (parent &&
	    (parent->group_generation != leader->group_generation ||
	     parent->nr_siblings != leader->nr_siblings)) {
		ret = -ECHILD;
		goto unlock;
	}

	/*
	 * Since we co-schedule groups, {enabled,running} times of siblings
	 * will be identical to those of the leader, so we only publish one
	 * set.
	 */
	if (read_format & PERF_FORMAT_TOTAL_TIME_ENABLED) {
		vals[n++] += leader->total_time_enabled +
			atomic64_read(&leader->child_total_time_enabled);
	}

	if (read_format & PERF_FORMAT_TOTAL_TIME_RUNNING) {
		vals[n++] += leader->total_time_running +
			atomic64_read(&leader->child_total_time_running);
	}

	/*
	 * Write {count,id} tuples for every sibling.
	 */
	vals[n++] += perf_event_count(leader, false);
	if (read_format & PERF_FORMAT_ID)
		vals[n++] = primary_event_id(leader);
	if (read_format & PERF_FORMAT_LOST)
		vals[n++] = atomic64_read(&leader->lost_samples);

	safec_for_each_sibling(sub, leader) {
		vals[n++] += perf_event_count(sub, false);
		if (read_format & PERF_FORMAT_ID)
			vals[n++] = primary_event_id(sub);
		if (read_format & PERF_FORMAT_LOST)
			vals[n++] = atomic64_read(&sub->lost_samples);
	}

unlock:
	ctx = safec_event_ctx(leader);
	raw_spin_unlock_irqrestore(&ctx->lock, flags);
	return ret;
}

static int perf_read_group(struct perf_event *event,
				   u64 read_format, char __user *buf)
{
	struct perf_event *leader = safec_event_leader(event), *child;
	struct perf_event_context *ctx = safec_event_ctx(leader);
	int ret;
	u64 *_Owned __safec_nullable values;

	lockdep_assert_held(&ctx->mutex);

	values = kzalloc(event->read_size, GFP_KERNEL);
	if (!values)
		return -ENOMEM;

	values[0] = 1 + leader->nr_siblings;

	mutex_lock(&leader->child_mutex);

	ret = __perf_read_group_add(leader, read_format, values, event->read_size);
	if (ret)
		goto unlock;

	safec_for_each_entry(safec_child_list, child, &leader->child_list) {
		ret = __perf_read_group_add(child, read_format, values, event->read_size);
		if (ret)
			goto unlock;
	}

	mutex_unlock(&leader->child_mutex);

	ret = event->read_size;
	if (copy_to_user(buf, values, event->read_size))
		ret = -EFAULT;
	goto out;

unlock:
	mutex_unlock(&leader->child_mutex);
out:
	safec_kfree_u64(values);
	return ret;
}

static int perf_read_one(struct perf_event *event,
				 u64 read_format, char __user *buf)
{
	u64 enabled, running;
	u64 values[5];
	int n = 0;

	values[n++] = __perf_event_read_value(event, &enabled, &running);
	if (read_format & PERF_FORMAT_TOTAL_TIME_ENABLED)
		values[n++] = enabled;
	if (read_format & PERF_FORMAT_TOTAL_TIME_RUNNING)
		values[n++] = running;
	if (read_format & PERF_FORMAT_ID)
		values[n++] = primary_event_id(event);
	if (read_format & PERF_FORMAT_LOST)
		values[n++] = atomic64_read(&event->lost_samples);

	if (copy_to_user(buf, values, n * sizeof(u64)))
		return -EFAULT;

	return n * sizeof(u64);
}

static bool is_event_hup(struct perf_event *event)
{
	bool no_children;

	if (event->state > PERF_EVENT_STATE_EXIT)
		return false;

	mutex_lock(&event->child_mutex);
	no_children = list_empty(&event->child_list);
	mutex_unlock(&event->child_mutex);
	return no_children;
}

/*
 * Read the performance event - simple non blocking version for now
 */
static ssize_t
__perf_read(struct perf_event *event, char __user *buf, size_t count)
{
	u64 read_format = event->attr.read_format;
	int ret;

	/*
	 * Return end-of-file for a read on an event that is in
	 * error state (i.e. because it was pinned but it couldn't be
	 * scheduled on to the CPU at some point).
	 */
	if (event->state == PERF_EVENT_STATE_ERROR)
		return 0;

	if (count < event->read_size)
		return -ENOSPC;

	WARN_ON_ONCE(safec_ctx_parent(safec_event_ctx(event)));
	if (read_format & PERF_FORMAT_GROUP)
		ret = perf_read_group(event, read_format, buf);
	else
		ret = perf_read_one(event, read_format, buf);

	return ret;
}

static ssize_t
perf_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	struct perf_event *event = __safec_perf_file_event(file);
	struct perf_event_context *ctx;
	int ret;

	ret = security_perf_event_read(event);
	if (ret)
		return ret;

	ctx = perf_event_ctx_lock(event);
	ret = __perf_read(event, buf, count);
	safec_event_ctx_unlock(event);

	return ret;
}

__unsafe static __always_inline void
safec_perf_file_poll_wait(struct file *file, poll_table *wait)
{
	safec_perf_poll_wait(file, __safec_perf_file_event(file), wait);
}

static __poll_t perf_poll(struct file *file, poll_table *wait)
{
	struct perf_event *event = __safec_perf_file_event(file);
	struct perf_buffer *rb;
	__poll_t events = EPOLLHUP;

	if (event->state <= PERF_EVENT_STATE_REVOKED)
		return EPOLLERR;

	safec_perf_file_poll_wait(file, wait);
	event = __safec_perf_file_event(file);

	if (event->state <= PERF_EVENT_STATE_REVOKED)
		return EPOLLERR;

	if (is_event_hup(event))
		return events;

	if (unlikely(READ_ONCE(event->state) == PERF_EVENT_STATE_ERROR &&
		     event->attr.pinned))
		return EPOLLERR;

	/*
	 * Pin the event->rb by taking event->mmap_mutex; otherwise
	 * perf_event_set_output() can swizzle our rb and make us miss wakeups.
	 */
	mutex_lock(&event->mmap_mutex);
	rb = safec_event_rb(event);
	if (rb)
		events = atomic_xchg(&rb->poll, 0);
	mutex_unlock(&event->mmap_mutex);
	return events;
}

static void _perf_event_reset(struct perf_event *event)
{
	(void)perf_event_read(event, false);
	local64_set(&event->count, 0);
	perf_event_update_userpage(event);
}

/* Assume it's not an event with inherit set. */
u64 perf_event_pause(struct perf_event *event, bool reset)
{
	struct perf_event_context *ctx;
	u64 count;

	ctx = perf_event_ctx_lock(event);
	WARN_ON_ONCE(event->attr.inherit);
	_perf_event_disable(event);
	count = local64_read(&event->count);
	if (reset)
		local64_set(&event->count, 0);
	safec_event_ctx_unlock(event);

	return count;
}
EXPORT_SYMBOL_GPL(perf_event_pause);

#ifdef CONFIG_PERF_GUEST_MEDIATED_PMU
static atomic_t nr_include_guest_events __read_mostly;

static atomic_t nr_mediated_pmu_vms __read_mostly;
static struct safec_perf_mutex_cap perf_mediated_pmu_mutex = {
	.lock = __MUTEX_INITIALIZER(perf_mediated_pmu_mutex.lock),
};

/* !exclude_guest event of PMU with PERF_PMU_CAP_MEDIATED_VPMU */
static inline bool is_include_guest_event(struct perf_event *event)
{
	if (!event->pmu)
		return false;

	if ((event->pmu->capabilities & PERF_PMU_CAP_MEDIATED_VPMU) &&
	    !event->attr.exclude_guest)
		return true;

	return false;
}

__unsafe static __always_inline void perf_mediated_pmu_lock(void)
{
	mutex_lock(&perf_mediated_pmu_mutex.lock);
}

__unsafe static __always_inline void perf_mediated_pmu_unlock(void)
{
	mutex_unlock(&perf_mediated_pmu_mutex.lock);
}

static int mediated_pmu_account_event(struct perf_event *event)
{
	if (!is_include_guest_event(event))
		return 0;

	if (atomic_inc_not_zero(&nr_include_guest_events))
		return 0;

	perf_mediated_pmu_lock();
	if (atomic_read(&nr_mediated_pmu_vms)) {
		perf_mediated_pmu_unlock();
		return -EOPNOTSUPP;
	}

	atomic_inc(&nr_include_guest_events);
	perf_mediated_pmu_unlock();
	return 0;
}

static void mediated_pmu_unaccount_event(struct perf_event *event)
{
	if (!is_include_guest_event(event))
		return;

	if (WARN_ON_ONCE(!atomic_read(&nr_include_guest_events)))
		return;

	atomic_dec(&nr_include_guest_events);
}

/*
 * Currently invoked at VM creation to
 * - Check whether there are existing !exclude_guest events of PMU with
 *   PERF_PMU_CAP_MEDIATED_VPMU
 * - Set nr_mediated_pmu_vms to prevent !exclude_guest event creation on
 *   PMUs with PERF_PMU_CAP_MEDIATED_VPMU
 *
 * No impact for the PMU without PERF_PMU_CAP_MEDIATED_VPMU. The perf
 * still owns all the PMU resources.
 */
int perf_create_mediated_pmu(void)
{
	if (atomic_inc_not_zero(&nr_mediated_pmu_vms))
		return 0;

	perf_mediated_pmu_lock();
	if (atomic_read(&nr_include_guest_events)) {
		perf_mediated_pmu_unlock();
		return -EBUSY;
	}

	atomic_inc(&nr_mediated_pmu_vms);
	perf_mediated_pmu_unlock();
	return 0;
}
EXPORT_SYMBOL_FOR_KVM(perf_create_mediated_pmu);

void perf_release_mediated_pmu(void)
{
	if (WARN_ON_ONCE(!atomic_read(&nr_mediated_pmu_vms)))
		return;

	atomic_dec(&nr_mediated_pmu_vms);
}
EXPORT_SYMBOL_FOR_KVM(perf_release_mediated_pmu);

/* When loading a guest's mediated PMU, schedule out all exclude_guest events. */
void perf_load_guest_context(void)
{
	struct perf_cpu_context *cpuctx = this_cpu_ptr(&perf_cpu_context);
	struct perf_event_context *task_ctx = cpuctx->task_ctx;

	lockdep_assert_irqs_disabled();

	perf_ctx_lock(cpuctx, task_ctx);

	if (WARN_ON_ONCE(__this_cpu_read(guest_ctx_loaded)))
		goto unlock;

	perf_ctx_disable(&cpuctx->ctx, EVENT_GUEST);
	ctx_sched_out(&cpuctx->ctx, NULL, EVENT_GUEST);
	if (cpuctx->task_ctx) {
		perf_ctx_disable(cpuctx->task_ctx, EVENT_GUEST);
		task_ctx_sched_out(cpuctx->task_ctx, NULL, EVENT_GUEST);
	}

	perf_ctx_enable(&cpuctx->ctx, EVENT_GUEST);
	if (cpuctx->task_ctx)
		perf_ctx_enable(cpuctx->task_ctx, EVENT_GUEST);

	__this_cpu_write(guest_ctx_loaded, true);
unlock:
	perf_ctx_unlock(cpuctx, task_ctx);
}
EXPORT_SYMBOL_GPL(perf_load_guest_context);

void perf_put_guest_context(void)
{
	struct perf_cpu_context *cpuctx = this_cpu_ptr(&perf_cpu_context);
	struct perf_event_context *task_ctx = cpuctx->task_ctx;

	lockdep_assert_irqs_disabled();

	perf_ctx_lock(cpuctx, task_ctx);

	if (WARN_ON_ONCE(!__this_cpu_read(guest_ctx_loaded)))
		goto unlock;

	perf_ctx_disable(&cpuctx->ctx, EVENT_GUEST);
	if (cpuctx->task_ctx)
		perf_ctx_disable(cpuctx->task_ctx, EVENT_GUEST);

	perf_event_sched_in(cpuctx, cpuctx->task_ctx, NULL, EVENT_GUEST);

	if (cpuctx->task_ctx)
		perf_ctx_enable(cpuctx->task_ctx, EVENT_GUEST);
	perf_ctx_enable(&cpuctx->ctx, EVENT_GUEST);

	__this_cpu_write(guest_ctx_loaded, false);
unlock:
	perf_ctx_unlock(cpuctx, task_ctx);
}
EXPORT_SYMBOL_GPL(perf_put_guest_context);
#else
static int mediated_pmu_account_event(struct perf_event *event) { return 0; }
static void mediated_pmu_unaccount_event(struct perf_event *event) {}
#endif

/*
 * Holding the top-level event's child_mutex means that any
 * descendant process that has inherited this event will block
 * in perf_event_exit_event() if it goes to exit, thus satisfying the
 * task existence requirements of perf_event_enable/disable.
 */
static void perf_event_for_each_child(struct perf_event *event,
					void (*func)(struct perf_event *))
{
	struct perf_event *child;

	WARN_ON_ONCE(safec_ctx_parent(safec_event_ctx(event)));

	mutex_lock(&event->child_mutex);
	func(event);
	safec_for_each_entry(safec_child_list, child, &event->child_list)
		func(child);
	mutex_unlock(&event->child_mutex);
}

static void perf_event_for_each(struct perf_event *event,
				  void (*func)(struct perf_event *))
{
	struct perf_event_context *ctx = safec_event_ctx(event);
	struct perf_event *sibling;

	lockdep_assert_held(&ctx->mutex);

	event = safec_event_leader(event);

	perf_event_for_each_child(event, func);
	safec_for_each_sibling(sibling, event)
		perf_event_for_each_child(sibling, func);
}

static void __perf_event_period(struct perf_event *event,
				struct perf_cpu_context *__safec_nullable cpuctx,
				struct perf_event_context *ctx,
				void *__safec_nullable info)
{
	u64 value;
	bool active;
	struct pmu *pmu;

	if (!info)
		return;
	value = safec_read_u64_ptr(info);

	if (event->attr.freq) {
		event->attr.sample_freq = value;
	} else {
		event->attr.sample_period = value;
		event->hw.sample_period = value;
	}

	active = (event->state == PERF_EVENT_STATE_ACTIVE);
	if (active) {
		pmu = safec_event_pmu(event);
		if (pmu) {
			perf_pmu_disable(pmu);
			safec_event_pmu_stop_op(event, PERF_EF_UPDATE);
		}
	}

	__unsafe {
		local64_set(&event->hw.period_left, 0);
	}

	if (active) {
		pmu = safec_event_pmu(event);
		if (pmu) {
			safec_event_pmu_start_op(event, PERF_EF_RELOAD);
			/*
			 * Once the period is force-reset, the event starts immediately.
			 * But the event/group could be throttled. Unthrottle the
			 * event/group now to avoid the next tick trying to unthrottle
			 * while we already re-started the event/group.
			 */
			if (event->hw.interrupts == MAX_INTERRUPTS)
				perf_event_unthrottle_group(event, true);
			pmu = safec_event_pmu(event);
			if (pmu)
				perf_pmu_enable(pmu);
		}
	}
}

static int perf_event_check_period(struct perf_event *event, u64 value)
{
	return safec_event_pmu_check_period(event, value);
}

static int _perf_event_period(struct perf_event *event, u64 value)
{
	if (!safec_is_sampling_event(event))
		return -EINVAL;

	if (!value)
		return -EINVAL;

	if (event->attr.freq) {
		if (value > sysctl_perf_event_sample_rate)
			return -EINVAL;
	} else {
		if (perf_event_check_period(event, value))
			return -EINVAL;
		if (value & (1ULL << 63))
			return -EINVAL;
	}

	event_function_call(event, __perf_event_period, &value);

	return 0;
}

int perf_event_period(struct perf_event *event, u64 value)
{
	struct perf_event_context *ctx;
	int ret;

	ctx = perf_event_ctx_lock(event);
	ret = _perf_event_period(event, value);
	safec_event_ctx_unlock(event);

	return ret;
}
EXPORT_SYMBOL_GPL(perf_event_period);

static const struct file_operations perf_fops;

static int perf_event_set_output(struct perf_event *event,
				 struct perf_event *output_event);
static int perf_event_set_filter(struct perf_event *event, void __user *arg);
static int perf_copy_attr(struct perf_event_attr __user *uattr,
			  struct perf_event_attr *attr);
static int __perf_event_set_bpf_prog(struct perf_event *event,
				     struct bpf_prog *prog,
				     u64 bpf_cookie);

__unsafe static inline int
safec_perf_ioctl_set_bpf(struct perf_event *event, unsigned long arg)
{
	struct bpf_prog *prog;
	int err;

	prog = bpf_prog_get(arg);
	if (IS_ERR(prog))
		return PTR_ERR(prog);

	err = __perf_event_set_bpf_prog(event, prog, 0);
	if (err) {
		bpf_prog_put(prog);
		return err;
	}

	return 0;
}

__unsafe static inline int
safec_perf_ioctl_query_bpf(struct perf_event *event, unsigned long arg)
{
#ifdef __SAFE_C__
	return perf_event_query_prog_array(
		event, __unsafe_forge_single(void __user *, arg));
#else
	return perf_event_query_prog_array(event, (void __user *)arg);
#endif
}

__unsafe static inline int
safec_perf_ioctl_modify_attr(struct perf_event *event, unsigned long arg)
{
	struct perf_event_attr new_attr;
	int err;

#ifdef __SAFE_C__
	err = perf_copy_attr(
		__unsafe_forge_single(struct perf_event_attr __user *, arg),
		&new_attr);
#else
	err = perf_copy_attr((struct perf_event_attr __user *)arg, &new_attr);
#endif
	if (err)
		return err;

	return perf_event_modify_attr(event, &new_attr);
}

static long _perf_ioctl(struct perf_event *event, unsigned int cmd, unsigned long arg)
{
	void (*func)(struct perf_event *);
	u32 flags = arg;

	if (event->state <= PERF_EVENT_STATE_REVOKED)
		return -ENODEV;

	switch (cmd) {
	case PERF_EVENT_IOC_ENABLE:
		func = _perf_event_enable;
		break;
	case PERF_EVENT_IOC_DISABLE:
		func = _perf_event_disable;
		break;
	case PERF_EVENT_IOC_RESET:
		func = _perf_event_reset;
		break;

	case PERF_EVENT_IOC_REFRESH:
		return _perf_event_refresh(event, arg);

	case PERF_EVENT_IOC_PERIOD:
	{
		u64 value;

		if (safec_perf_copy_from_user_u64(&value, arg))
			return -EFAULT;

		return _perf_event_period(event, value);
	}
	case PERF_EVENT_IOC_ID:
	{
		u64 id = primary_event_id(event);

		if (safec_perf_copy_to_user_u64(arg, &id))
			return -EFAULT;
		return 0;
	}

	case PERF_EVENT_IOC_SET_OUTPUT:
	{
		struct fd output = fdget(arg); // arg == -1 => empty
		struct perf_event *__single __safec_nullable output_event = NULL;
		int ret;

		if (arg != -1) {
			if (!safec_perf_is_fd_event(&output, &perf_fops)) {
				fdput(output);
				return -EBADF;
			}
			output_event = safec_perf_fd_event(&output);
		}
		ret = perf_event_set_output(event, output_event);
		fdput(output);
		return ret;
	}

	case PERF_EVENT_IOC_SET_FILTER:
		return safec_perf_ioctl_set_filter(event, arg);

	case PERF_EVENT_IOC_SET_BPF:
		return safec_perf_ioctl_set_bpf(event, arg);

	case PERF_EVENT_IOC_PAUSE_OUTPUT: {
		struct perf_buffer *rb;

		rcu_read_lock();
		rb = safec_event_rcu_rb(event);
		if (!rb || !rb->nr_pages) {
			rcu_read_unlock();
			return -EINVAL;
		}
		rb_toggle_paused(rb, !!arg);
		rcu_read_unlock();
		return 0;
	}

	case PERF_EVENT_IOC_QUERY_BPF:
		return safec_perf_ioctl_query_bpf(event, arg);

	case PERF_EVENT_IOC_MODIFY_ATTRIBUTES:
		return safec_perf_ioctl_modify_attr(event, arg);
	default:
		return -ENOTTY;
	}

	if (flags & PERF_IOC_FLAG_GROUP)
		perf_event_for_each(event, func);
	else
		perf_event_for_each_child(event, func);

	return 0;
}

static long perf_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct perf_event *event = __safec_perf_file_event(file);
	struct perf_event_context *ctx;
	long ret;

	/* Treat ioctl like writes as it is likely a mutating operation. */
	ret = security_perf_event_write(event);
	if (ret)
		return ret;

	ctx = perf_event_ctx_lock(event);
	ret = _perf_ioctl(event, cmd, arg);
	safec_event_ctx_unlock(event);

	return ret;
}

#ifdef CONFIG_COMPAT
static long perf_compat_ioctl(struct file *file, unsigned int cmd,
				unsigned long arg)
{
	switch (_IOC_NR(cmd)) {
	case _IOC_NR(PERF_EVENT_IOC_SET_FILTER):
	case _IOC_NR(PERF_EVENT_IOC_ID):
	case _IOC_NR(PERF_EVENT_IOC_QUERY_BPF):
	case _IOC_NR(PERF_EVENT_IOC_MODIFY_ATTRIBUTES):
		/* Fix up pointer size (usually 4 -> 8 in 32-on-64-bit case */
		if (_IOC_SIZE(cmd) == sizeof(compat_uptr_t)) {
			cmd &= ~IOCSIZE_MASK;
			cmd |= sizeof(void *) << IOCSIZE_SHIFT;
		}
		break;
	}
	return perf_ioctl(file, cmd, arg);
}
#else
# define perf_compat_ioctl NULL
#endif

__unsafe static inline int
safec_perf_event_task_toggle(void (*func)(struct perf_event *))
{
	struct perf_event_context *ctx;
	struct perf_event *event;

	mutex_lock(&current->perf_event_mutex);
	safec_for_each_entry(safec_owner_list, event, &current->perf_event_list) {
		ctx = perf_event_ctx_lock(event);
		perf_event_for_each_child(event, func);
		perf_event_ctx_unlock(event, ctx);
	}
	mutex_unlock(&current->perf_event_mutex);

	return 0;
}

int perf_event_task_enable(void)
{
	return safec_perf_event_task_toggle(_perf_event_enable);
}

int perf_event_task_disable(void)
{
	return safec_perf_event_task_toggle(_perf_event_disable);
}

__unsafe static __always_inline int
safec_event_pmu_idx(struct perf_event *event)
{
	return event->pmu->event_idx ? event->pmu->event_idx(event) : 0;
}

static int perf_event_index(struct perf_event *event)
{
	if (event->hw.state & PERF_HES_STOPPED)
		return 0;

	if (event->state != PERF_EVENT_STATE_ACTIVE)
		return 0;

	return safec_event_pmu_idx(event);
}

static void perf_event_init_userpage(struct perf_event *event)
{
	struct perf_buffer *rb;

	rcu_read_lock();
	rb = safec_event_rcu_rb(event);
	if (!rb)
		goto unlock;

	/* Allow new userspace to detect that bit 0 is deprecated */
	safec_perf_event_put_user_rb_cap(rb, perf_data_size(rb));

unlock:
	rcu_read_unlock();
}

#if !defined(__SAFE_C__) || !defined(CONFIG_X86)
void __weak arch_perf_update_userpage(
	struct perf_event *event, struct perf_event_mmap_page *userpg, u64 now)
{
}
#endif

/*
 * Callers need to ensure there can be no nesting of this function, otherwise
 * the seqlock logic goes bad. We can not serialize this because the arch
 * code calls this from NMI context.
 */
__unsafe static __always_inline void
safec_perf_event_update_user_rb(struct perf_event *event,
				u64 enabled, u64 running, u64 now, int index)
{
	struct perf_buffer *rb = rcu_dereference(event->rb);
	struct perf_event_mmap_page *userpg = rb->user_page;

	++userpg->lock;
	barrier();
	userpg->index = index;
	userpg->offset = perf_event_count(event, false);
	if (userpg->index)
		userpg->offset -= local64_read(&event->hw.prev_count);

	userpg->time_enabled = enabled +
			atomic64_read(&event->child_total_time_enabled);

	userpg->time_running = running +
			atomic64_read(&event->child_total_time_running);

	arch_perf_update_userpage(event, userpg, now);

	barrier();
	++userpg->lock;
}

void perf_event_update_userpage(struct perf_event *event)
{
	struct perf_buffer *rb;
	u64 enabled, running, now;

	rcu_read_lock();
	rb = safec_event_rcu_rb(event);
	if (!rb)
		goto unlock;

	/*
	 * Disable preemption to guarantee consistent time stamps are stored to
	 * the user page.
	 */
	preempt_disable();

	/*
	 * Compute total_time_enabled, total_time_running based on snapshot
	 * values taken when the event was last scheduled in.
	 *
	 * We cannot simply call update_context_time() because doing so would
	 * lead to deadlock when called from NMI context.
	 */
	calc_timer_values(event, &now, &enabled, &running);

	safec_perf_event_update_user_rb(event, enabled, running, now,
					perf_event_index(event));
	safec_preempt_enable();
unlock:
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(perf_event_update_userpage);

__unsafe static void ring_buffer_attach(struct perf_event *event,
					struct perf_buffer *__safec_nullable rb)
{
	struct perf_buffer *old_rb = safec_event_rb(event);
	unsigned long flags;

	WARN_ON_ONCE(safec_event_parent(event));

	if (old_rb) {
		/*
		 * Should be impossible, we set this when removing
		 * event->rb_entry and wait/clear when adding event->rb_entry.
		 */
		WARN_ON_ONCE(event->rcu_pending);

		spin_lock_irqsave(&old_rb->event_lock, flags);
		list_del_rcu(&event->rb_entry);
		spin_unlock_irqrestore(&old_rb->event_lock, flags);

		event->rcu_batches = get_state_synchronize_rcu();
		event->rcu_pending = 1;
	}

	if (rb) {
		if (event->rcu_pending) {
			cond_synchronize_rcu(event->rcu_batches);
			event->rcu_pending = 0;
		}

		spin_lock_irqsave(&rb->event_lock, flags);
		list_add_rcu(&event->rb_entry, &rb->event_list);
		spin_unlock_irqrestore(&rb->event_lock, flags);
	}

	/*
	 * Avoid racing with perf_mmap_close(AUX): stop the event
	 * before swizzling the event::rb pointer; if it's getting
	 * unmapped, its aux_mmap_count will be 0 and it won't
	 * restart. See the comment in __perf_pmu_output_stop().
	 *
	 * Data will inevitably be lost when set_output is done in
	 * mid-air, but then again, whoever does it like this is
	 * not in for the data anyway.
	 */
	if (safec_has_aux(event))
		perf_event_stop(event, 0);

	safec_event_rcu_assign_rb(event, rb);

	if (old_rb) {
		ring_buffer_put(old_rb);
		/*
		 * Since we detached before setting the new rb, so that we
		 * could attach the new rb, we could have missed a wakeup.
		 * Provide it now.
		 */
		wake_up_all(&event->waitq);
	}
}

static void ring_buffer_wakeup(struct perf_event *event)
{
	struct perf_event *__safec_nullable parent = safec_event_parent(event);
	struct perf_buffer *__safec_nullable rb;

	if (parent)
		event = parent;

	rcu_read_lock();
	rb = safec_event_rcu_rb(event);
	if (rb) {
		struct perf_event *rb_event;

		safec_for_each_entry_rcu(safec_rb_ev_list, rb_event, &rb->event_list)
			wake_up_all(&rb_event->waitq);
	}
	rcu_read_unlock();
}

__unsafe static struct perf_buffer *
safec_nullable_rb_to_ret(struct perf_buffer *__safec_nullable rb)
{
	return (struct perf_buffer *)rb;
}

struct perf_buffer *ring_buffer_get(struct perf_event *event)
{
	struct perf_event *__safec_nullable parent = safec_event_parent(event);
	struct perf_buffer *__safec_nullable rb;

	if (parent)
		event = parent;

	rcu_read_lock();
	rb = safec_event_rcu_rb(event);
	if (rb) {
		if (!refcount_inc_not_zero(&rb->refcount))
			rb = NULL;
	}
	rcu_read_unlock();

	return safec_nullable_rb_to_ret(rb);
}

void ring_buffer_put(struct perf_buffer *rb)
{
	if (!refcount_dec_and_test(&rb->refcount))
		return;

	WARN_ON_ONCE(!list_empty(&rb->event_list));

	call_rcu(&rb->rcu_head, rb_free_rcu);
}

typedef void (*mapped_f)(struct perf_event *event, struct mm_struct *mm);

__unsafe static __always_inline void
safec_vma_call_mapped(const struct vm_area_struct *vma, bool unmap)
{
	struct file *file = vma->vm_file;
	struct perf_event *event;
	struct pmu *__safec_nullable pmu;
	mapped_f __safec_nullable f = NULL;

	if (!file)
		return;

	event = __safec_perf_file_event(file);
	rcu_read_lock();
	pmu = READ_ONCE(event->pmu);
	if (pmu)
		f = unmap ? pmu->event_unmapped : pmu->event_mapped;
	rcu_read_unlock();
	if (f)
		f(event, vma->vm_mm);
}

static void perf_mmap_open(struct vm_area_struct *vma)
{
	struct file *__safec_nullable file = safec_vma_file(vma);
	struct perf_event *event;
	struct perf_buffer *__safec_nullable rb;

	if (unlikely(!file)) {
		WARN_ON_ONCE(1);
		return;
	}

	event = __safec_perf_file_event(file);

	refcount_inc(&event->mmap_count);
	rb = safec_event_rb(event);
	if (rb) {
		refcount_inc(&rb->mmap_count);
		if (vma_start_pgoff(vma))
			refcount_inc(&rb->aux_mmap_count);
	}

	safec_vma_call_mapped(vma, false);
}

__unsafe static void perf_pmu_output_stop(struct perf_event *event);
static void perf_mmap_unaccount(struct vm_area_struct *vma, struct perf_buffer *rb);

/*
 * A buffer can be mmap()ed multiple times; either directly through the same
 * event, or through other events by use of perf_event_set_output().
 *
 * In order to undo the VM accounting done by perf_mmap() we need to destroy
 * the buffer here, where we still have a VM context. This means we need
 * to detach all events redirecting to us.
 */
static void perf_mmap_close(struct vm_area_struct *vma)
{
	struct file *__safec_nullable file = safec_vma_file(vma);
	struct perf_event *event;
	struct perf_buffer *_Owned rb;

	if (unlikely(!file)) {
		WARN_ON_ONCE(1);
		return;
	}

	event = __safec_perf_file_event(file);
	rb = safec_rb_get_owned(event);

	/* FIXIES vs perf_pmu_unregister() */
	safec_vma_call_mapped(vma, true);

	/*
	 * The AUX buffer is strictly a sub-buffer, serialize using aux_mutex
	 * to avoid complications.
	 */
	if (rb_has_aux(rb) && vma_start_pgoff(vma) == rb->aux_pgoff &&
	    refcount_dec_and_mutex_lock(&rb->aux_mmap_count, &rb->aux_mutex)) {
		/*
		 * Stop all AUX events that are writing to this buffer,
		 * so that we can free its AUX pages and corresponding PMU
		 * data. Note that after rb::aux_mmap_count dropped to zero,
		 * they won't start any more (see perf_aux_output_begin()).
		 */
		perf_pmu_output_stop(event);

		/* now it's safe to free the pages */
		{
			unsigned long aux_locked = safec_rb_unaccount_aux_user(rb);

			safec_vma_unpin_vm(vma, aux_locked);
		}

		/* this has to be the last one */
		rb_free_aux(rb);
		WARN_ON_ONCE(refcount_read(&rb->aux_refcount));

		mutex_unlock(&rb->aux_mutex);
	}

	/*
	 * Drop references in reverse order of perf_mmap() to prevent
	 * rb revival after rb->mmap_count reaches zero.
	 */
	if (refcount_dec_and_mutex_lock(&event->mmap_count,
					&event->mmap_mutex)) {
		ring_buffer_attach(event, NULL);
		mutex_unlock(&event->mmap_mutex);
	}

	/* If there's still other mmap()s of this buffer, we're done. */
	if (!refcount_dec_and_test(&rb->mmap_count))
		goto out_put;

	/*
	 * No other mmap()s, detach from all other events that might redirect
	 * into the now unreachable buffer. Somewhat complicated by the
	 * fact that rb::event_lock otherwise nests inside mmap_mutex.
	 */
again:
	rcu_read_lock();
	safec_for_each_entry_rcu(safec_rb_ev_list, event, &rb->event_list) {
		if (!atomic_long_inc_not_zero(&event->refcount)) {
			/*
			 * This event is en-route to free_event() which will
			 * detach it and remove it from the list.
			 */
			continue;
		}
		rcu_read_unlock();

		mutex_lock(&event->mmap_mutex);
		/*
		 * Check we didn't race with perf_event_set_output() which can
		 * swizzle the rb from under us while we were waiting to
		 * acquire mmap_mutex.
		 *
		 * If we find a different rb; ignore this event, a next
		 * iteration will no longer find it on the list. We have to
		 * still restart the iteration to make sure we're not now
		 * iterating the wrong list.
		 */
		if (safec_event_rb(event) == rb)
			ring_buffer_attach(event, NULL);

		mutex_unlock(&event->mmap_mutex);
		put_event(event);

		/*
		 * Restart the iteration; either we're on the wrong list or
		 * destroyed its integrity by doing a deletion.
		 */
		goto again;
	}
	rcu_read_unlock();

	/*
	 * It could be there's still a few 0-ref events on the list; they'll
	 * get cleaned up by free_event() -- they'll also still have their
	 * ref on the rb and will free it whenever they are done with it.
	 *
	 * Aside from that, this buffer is 'fully' detached and unmapped,
	 * undo the VM accounting.
	 */
	perf_mmap_unaccount(vma, rb);

out_put:
	safec_rb_put_owned(rb); /* could be last */
}

static vm_fault_t perf_mmap_pfn_mkwrite(struct vm_fault *vmf)
{
	/* The first page is the user control page, others are read-only. */
	return vmf->pgoff == 0 ? 0 : VM_FAULT_SIGBUS;
}

static int perf_mmap_may_split(struct vm_area_struct *vma, unsigned long addr)
{
	/*
	 * Forbid splitting perf mappings to prevent refcount leaks due to
	 * the resulting non-matching offsets and sizes. See open()/close().
	 */
	return -EINVAL;
}

static const struct vm_operations_struct perf_mmap_vmops = {
	.open		= perf_mmap_open,
	.close		= perf_mmap_close, /* non mergeable */
	.pfn_mkwrite	= perf_mmap_pfn_mkwrite,
	.may_split	= perf_mmap_may_split,
};

static int map_range(struct perf_buffer *rb, struct vm_area_struct *vma)
{
	unsigned long nr_pages = vma_pages(vma);
	int err = 0;
	unsigned long pagenum;

	mutex_lock(&rb->aux_mutex);

	/*
	 * We map this as a VM_PFNMAP VMA.
	 *
	 * This is not ideal as this is designed broadly for mappings of PFNs
	 * referencing memory-mapped I/O ranges or non-system RAM i.e. for which
	 * !pfn_valid(pfn).
	 *
	 * We are mapping kernel-allocated memory (memory we manage ourselves)
	 * which would more ideally be mapped using vm_insert_page() or a
	 * similar mechanism, that is as a VM_MIXEDMAP mapping.
	 *
	 * However this won't work here, because:
	 *
	 * 1. It uses vma->vm_page_prot, but this field has not been completely
	 *    setup at the point of the f_op->mmp() hook, so we are unable to
	 *    indicate that this should be mapped CoW in order that the
	 *    mkwrite() hook can be invoked to make the first page R/W and the
	 *    rest R/O as desired.
	 *
	 * 2. Anything other than a VM_PFNMAP of valid PFNs will result in
	 *    vm_normal_page() returning a struct page * pointer, which means
	 *    vm_ops->page_mkwrite() will be invoked rather than
	 *    vm_ops->pfn_mkwrite(), and this means we have to set page->mapping
	 *    to work around retry logic in the fault handler, however this
	 *    field is no longer allowed to be used within struct page.
	 *
	 * 3. Having a struct page * made available in the fault logic also
	 *    means that the page gets put on the rmap and becomes
	 *    inappropriately accessible and subject to map and ref counting.
	 *
	 * Ideally we would have a mechanism that could explicitly express our
	 * desires, but this is not currently the case, so we instead use
	 * VM_PFNMAP.
	 *
	 * We manage the lifetime of these mappings with internal refcounts (see
	 * perf_mmap_open() and perf_mmap_close()) so we ensure the lifetime of
	 * this mapping is maintained correctly.
	 */
	for (pagenum = 0; pagenum < nr_pages; pagenum++) {
		unsigned long va = vma->vm_start + PAGE_SIZE * pagenum;
		struct page *page = perf_mmap_to_page(rb,
				vma_start_pgoff(vma) + pagenum);

		if (page == NULL) {
			err = -EINVAL;
			break;
		}

		/* Map readonly, perf_mmap_pfn_mkwrite() called on write fault. */
		err = remap_pfn_range(vma, va, page_to_pfn(page), PAGE_SIZE,
				      vm_get_page_prot(vma->vm_flags & ~VM_SHARED));
		if (err)
			break;
	}

#ifdef CONFIG_MMU
	/* Clear any partial mappings on error. */
	if (err)
		zap_vma_range(vma, vma->vm_start, nr_pages * PAGE_SIZE);
#endif

	mutex_unlock(&rb->aux_mutex);
	return err;
}

static bool perf_mmap_calc_limits(struct vm_area_struct *vma, long *user_extra, long *extra)
{
	unsigned long user_locked, user_lock_limit, locked, lock_limit;

	user_lock_limit = sysctl_perf_event_mlock >> (PAGE_SHIFT - 10);
	/* Increase the limit linearly with more CPUs */
	user_lock_limit *= num_online_cpus();

	user_locked = safec_current_perf_mlock();

	/*
	 * sysctl_perf_event_mlock may have changed, so that
	 *     user->perf_mlock > user_lock_limit
	 */
	if (user_locked > user_lock_limit)
		user_locked = user_lock_limit;
	user_locked += *user_extra;

	if (user_locked > user_lock_limit) {
		/*
		 * charge perf_mlock until it hits user_lock_limit;
		 * charge the rest from pinned_vm
		 */
		*extra = user_locked - user_lock_limit;
		*user_extra -= *extra;
	}

	lock_limit = rlimit(RLIMIT_MEMLOCK);
	lock_limit >>= PAGE_SHIFT;
	locked = safec_vma_pinned_vm(vma) + *extra;

	return locked <= lock_limit || !perf_is_paranoid() || capable(CAP_IPC_LOCK);
}

static void perf_mmap_account(struct vm_area_struct *vma, long user_extra, long extra)
{
	safec_perf_mmap_account_mm(vma, user_extra, extra);
}

static void perf_mmap_unaccount(struct vm_area_struct *vma, struct perf_buffer *rb)
{
	safec_perf_mmap_unaccount_mm(vma, rb);
}

__unsafe static inline int
safec_perf_mmap_alloc_rb(struct perf_event *event, unsigned long nr_pages,
			 int rb_flags, long extra)
{
	struct perf_buffer *rb;

	rb = rb_alloc(nr_pages,
		      event->attr.watermark ? event->attr.wakeup_watermark : 0,
		      event->cpu, rb_flags);
	if (!rb)
		return -ENOMEM;

	rb->mmap_locked = extra;
	ring_buffer_attach(event, rb);
	return 0;
}

static int perf_mmap_rb(struct vm_area_struct *vma, struct perf_event *event,
			unsigned long nr_pages)
{
	long extra = 0, user_extra = nr_pages;
	struct perf_buffer *rb;
	int rb_flags = 0;

	nr_pages -= 1;

	/*
	 * If we have rb pages ensure they're a power-of-two number, so we
	 * can do bitmasks instead of modulo.
	 */
	if (nr_pages != 0 && !is_power_of_2(nr_pages))
		return -EINVAL;

	WARN_ON_ONCE(safec_ctx_parent(safec_event_ctx(event)));

	rb = safec_event_rb(event);
	if (rb) {
		if (data_page_nr(rb) != nr_pages)
			return -EINVAL;

		/*
		 * If this event doesn't have mmap_count, we're attempting to
		 * create an alias of another event's mmap(); this would mean
		 * both events will end up scribbling the same user_page;
		 * which makes no sense.
		 */
		if (!refcount_read(&event->mmap_count))
			return -EBUSY;

		if (refcount_inc_not_zero(&rb->mmap_count)) {
			/*
			 * Success -- managed to mmap() the same buffer
			 * multiple times.
			 */
			perf_mmap_account(vma, user_extra, extra);
			refcount_inc(&event->mmap_count);
			return 0;
		}

		/*
		 * Raced against perf_mmap_close()'s
		 * refcount_dec_and_mutex_lock() remove the
		 * event and continue as if !event->rb
		 */
		ring_buffer_attach(event, NULL);
	}

	if (!perf_mmap_calc_limits(vma, &user_extra, &extra))
		return -EPERM;

	if (vma->vm_flags & VM_WRITE)
		rb_flags |= RING_BUFFER_WRITABLE;

	{
		int ret = safec_perf_mmap_alloc_rb(event, nr_pages, rb_flags, extra);

		if (ret)
			return ret;
	}

	perf_event_update_time(event);
	perf_event_init_userpage(event);
	perf_event_update_userpage(event);

	perf_mmap_account(vma, user_extra, extra);
	refcount_set(&event->mmap_count, 1);

	return 0;
}

__unsafe static __always_inline struct perf_buffer *
safec_event_rb_alloc_aux(struct perf_event *event, pgoff_t pgoff,
			 int nr_pages, long watermark, int flags, int *err)
{
	struct perf_buffer *rb = event->rb;

	*err = rb_alloc_aux(rb, event, pgoff, nr_pages, watermark, flags);
	return rb;
}

static int perf_mmap_aux(struct vm_area_struct *vma, struct perf_event *event,
			 unsigned long nr_pages)
{
	const pgoff_t pgoff_start = vma_start_pgoff(vma);
	long extra = 0, user_extra = nr_pages;
	u64 aux_offset, aux_size;
	struct perf_buffer *rb;
	int ret, rb_flags = 0;

	rb = safec_event_rb(event);
	if (!rb)
		return -EINVAL;

	mutex_lock(&rb->aux_mutex);

	/*
	 * AUX area mapping: if rb->aux_nr_pages != 0, it's already
	 * mapped, all subsequent mappings should have the same size
	 * and offset. Must be above the normal perf buffer.
	 */
	safec_rb_read_aux_info(rb, &aux_offset, &aux_size);

	if (aux_offset < perf_data_size(rb) + PAGE_SIZE ||
	    aux_offset != pgoff_start << PAGE_SHIFT ||
	    (rb_has_aux(rb) && rb->aux_pgoff != pgoff_start) ||
	    aux_size != nr_pages * PAGE_SIZE ||
	    (rb_has_aux(rb) && rb->aux_nr_pages != nr_pages) ||
	    !is_power_of_2(nr_pages)) {
		ret = -EINVAL;
		goto out_unlock;
	}

	if (!refcount_inc_not_zero(&rb->mmap_count)) {
		ret = -EINVAL;
		goto out_unlock;
	}

	if (rb_has_aux(rb)) {
		refcount_inc(&rb->aux_mmap_count);

	} else {
		if (!perf_mmap_calc_limits(vma, &user_extra, &extra)) {
			refcount_dec(&rb->mmap_count);
			ret = -EPERM;
			goto out_unlock;
		}

		WARN_ON(!rb && safec_event_rb(event));

		if (vma->vm_flags & VM_WRITE)
			rb_flags |= RING_BUFFER_WRITABLE;

		rb = safec_event_rb_alloc_aux(event, pgoff_start, nr_pages,
					      event->attr.aux_watermark,
					      rb_flags, &ret);
		if (ret) {
			refcount_dec(&rb->mmap_count);
			goto out_unlock;
		}

		refcount_set(&rb->aux_mmap_count, 1);
		rb->aux_mmap_locked = extra;
	}

	perf_mmap_account(vma, user_extra, extra);
	refcount_inc(&event->mmap_count);
	ret = 0;

out_unlock:
	mutex_unlock(&rb->aux_mutex);
	return ret;
}

static int perf_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct perf_event *event = __safec_perf_file_event(file);
	unsigned long vma_size, nr_pages;
	mapped_f __safec_nullable mapped;
	int ret;

	/*
	 * Don't allow mmap() of inherited per-task counters. This would
	 * create a performance issue due to all children writing to the
	 * same rb.
	 */
	if (event->cpu == -1 && event->attr.inherit)
		return -EINVAL;

	if (!(vma->vm_flags & VM_SHARED))
		return -EINVAL;

	ret = security_perf_event_read(event);
	if (ret)
		return ret;

	vma_size = vma->vm_end - vma->vm_start;
	nr_pages = vma_size / PAGE_SIZE;

	if (nr_pages > INT_MAX)
		return -ENOMEM;

	if (vma_size != PAGE_SIZE * nr_pages)
		return -EINVAL;

	mutex_lock(&event->mmap_mutex);
	/*
	 * This relies on __pmu_detach_event() taking mmap_mutex after marking
	 * the event REVOKED. Either we observe the state, or __pmu_detach_event()
	 * will detach the rb created here.
	 */
	if (event->state <= PERF_EVENT_STATE_REVOKED) {
		ret = -ENODEV;
		goto out_unlock;
	}

	if (!vma_start_pgoff(vma))
		ret = perf_mmap_rb(vma, event, nr_pages);
	else
		ret = perf_mmap_aux(vma, event, nr_pages);
	if (ret)
		goto out_unlock;

	/*
	 * Since pinned accounting is per vm we cannot allow fork() to copy our
	 * vma.
	 */
	vm_flags_set(vma, VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP);
	vma->vm_ops = &perf_mmap_vmops;

	safec_vma_call_mapped(vma, false);

	/*
	 * Try to map it into the page table. On fail undo the above,
	 * as the callsite expects full cleanup in this case and
	 * therefore does not invoke vmops::close().
	 */
	ret = map_range(safec_event_rb(event), vma);
	if (likely(!ret)) {
		ret = 0;
		goto out_unlock;
	}

	/* Error path */

	/*
	 * If this is the first mmap(), then event->mmap_count should
	 * be stable at 1. It is only modified by:
	 * perf_mmap_{open,close}() and perf_mmap().
	 *
	 * The former are not possible because this mmap() hasn't been
	 * successful yet, and the latter is serialized by
	 * event->mmap_mutex which we still hold (note that mmap_lock
	 * is not strictly sufficient here, because the event fd can
	 * be passed to another process through trivial means like
	 * fork(), leading to concurrent mmap() from different mm).
	 *
	 * Make sure to remove event->rb before releasing
	 * event->mmap_mutex, such that any concurrent mmap() will not
	 * attempt use this failed buffer.
	 */
	if (refcount_read(&event->mmap_count) == 1) {
		/*
		 * Minimal perf_mmap_close(); there can't be AUX or
		 * other events on account of this being the first.
		 */
		safec_vma_call_mapped(vma, true);
		perf_mmap_unaccount(vma, safec_event_rb(event));
		ring_buffer_attach(event, NULL);	/* drops last rb->refcount */
		refcount_set(&event->mmap_count, 0);
		goto out_unlock;
	}

	/*
	 * Otherwise this is an already existing buffer, and there is
	 * no race vs first exposure, so fall-through and call
	 * perf_mmap_close().
	 */
	mutex_unlock(&event->mmap_mutex);

	perf_mmap_close(vma);
	return ret;

out_unlock:
	mutex_unlock(&event->mmap_mutex);
	return ret;
}

__unsafe static __always_inline int
safec_perf_file_fasync(struct file *filp, int fd, int on)
{
	return safec_perf_fasync_inode(filp, __safec_perf_file_event(filp), fd, on);
}

static int perf_fasync(int fd, struct file *filp, int on)
{
	struct perf_event *event = __safec_perf_file_event(filp);

	if (event->state <= PERF_EVENT_STATE_REVOKED)
		return -ENODEV;

	return safec_perf_file_fasync(filp, fd, on);
}

__unsafe static inline void
safec_perf_show_fdinfo_emit(struct seq_file *m, struct perf_event *event)
{
	struct perf_event *__safec_nullable parent = event->parent;
	struct mutex *child_mutex = parent ? &parent->child_mutex : &event->child_mutex;
	struct pmu *__safec_nullable pmu = event->pmu;

	mutex_lock(child_mutex);
	seq_printf(m, "perf_event_attr.type:\t%u\n", event->orig_type);
	if (pmu)
		seq_printf(m, "pmu_type:\t%u\n", pmu->type);
	seq_printf(m, "perf_event_attr.config:\t0x%llx\n", (unsigned long long)event->attr.config);
	seq_printf(m, "perf_event_attr.config1:\t0x%llx\n",
		   (unsigned long long)event->attr.config1);
	seq_printf(m, "perf_event_attr.config2:\t0x%llx\n",
		   (unsigned long long)event->attr.config2);
	seq_printf(m, "perf_event_attr.config3:\t0x%llx\n",
		   (unsigned long long)event->attr.config3);
	seq_printf(m, "perf_event_attr.config4:\t0x%llx\n",
		   (unsigned long long)event->attr.config4);
	mutex_unlock(child_mutex);
}

static void perf_show_fdinfo(struct seq_file *m, struct file *f)
{
	struct perf_event *event = __safec_perf_file_event(f);
	struct perf_event_context *ctx;

	ctx = perf_event_ctx_lock(event);
	safec_perf_show_fdinfo_emit(m, event);
	safec_event_ctx_unlock(event);
}

static const struct file_operations perf_fops = {
	.release		= perf_release,
	.read			= perf_read,
	.poll			= perf_poll,
	.unlocked_ioctl		= perf_ioctl,
	.compat_ioctl		= perf_compat_ioctl,
	.mmap			= perf_mmap,
	.fasync			= perf_fasync,
	.show_fdinfo		= perf_show_fdinfo,
};

/*
 * Perf event wakeup
 *
 * If there's data, ensure we set the poll() state and publish everything
 * to user-space before waking everybody up.
 */

void perf_event_wakeup(struct perf_event *event)
{
	ring_buffer_wakeup(event);

	if (event->pending_kill) {
		safec_event_kill_fasync(event);
		event->pending_kill = 0;
	}
}

static void perf_sigtrap(struct perf_event *event)
{
	struct task_struct *__safec_nullable task = safec_ctx_task(safec_event_ctx(event));

	/*
	 * Both perf_pending_task() and perf_pending_irq() can race with the
	 * task exiting or exec-ing. We can determine if such a race has
	 * occurred by checking if perf_event_exit_task(), which will set
	 * ctx->task to TASK_TOMBSTONE, has already been called.
	 */
	if (__safec_perf_is_task_tombstone(task))
		return;

	/*
	 * The event was removed after this signal was queued, e.g. by exec()
	 * (remove_on_exec), which may also have closed its fd (close-on-exec).
	 * The new program has default signal handlers, so a SIGTRAP would
	 * kill it.
	 */
	if (READ_ONCE(event->state) <= PERF_EVENT_STATE_EXIT)
		return;

	/*
	 * We'd expect this to only occur if the irq_work is delayed and either
	 * ctx->task or current has changed in the meantime. This can be the
	 * case on architectures that do not implement arch_irq_work_raise().
	 */
	if (WARN_ON_ONCE(!safec_is_current(task)))
		return;

	safec_perf_send_sig(event);
}

/*
 * Deliver the pending work in-event-context or follow the context.
 */
static void __perf_pending_disable(struct perf_event *event)
{
	int cpu = READ_ONCE(event->oncpu);

	/*
	 * If the event isn't running; we done. event_sched_out() will have
	 * taken care of things.
	 */
	if (cpu < 0)
		return;

	/*
	 * Yay, we hit home and are in the context of the event.
	 */
	if (cpu == smp_processor_id()) {
		if (event->pending_disable) {
			event->pending_disable = 0;
			perf_event_disable_local(event);
		}
		return;
	}

	/*
	 *  CPU-A			CPU-B
	 *
	 *  perf_event_disable_inatomic()
	 *    @pending_disable = 1;
	 *    irq_work_queue();
	 *
	 *  sched-out
	 *    @pending_disable = 0;
	 *
	 *				sched-in
	 *				perf_event_disable_inatomic()
	 *				  @pending_disable = 1;
	 *				  irq_work_queue(); // FAILS
	 *
	 *  irq_work_run()
	 *    perf_pending_disable()
	 *
	 * But the event runs on CPU-B and wants disabling there.
	 */
	irq_work_queue_on(&event->pending_disable_irq, cpu);
}

static void perf_pending_disable(struct irq_work *entry)
{
	struct perf_event *event = safec_irq_work_to_event(entry, true);
	int rctx;

	/*
	 * If we 'fail' here, that's OK, it means recursion is already disabled
	 * and we won't recurse 'further'.
	 */
	rctx = perf_swevent_get_recursion_context();
	__perf_pending_disable(event);
	if (rctx >= 0)
		perf_swevent_put_recursion_context(rctx);
}

static void perf_pending_irq(struct irq_work *entry)
{
	struct perf_event *event = safec_irq_work_to_event(entry, false);
	int rctx;

	/*
	 * If we 'fail' here, that's OK, it means recursion is already disabled
	 * and we won't recurse 'further'.
	 */
	rctx = perf_swevent_get_recursion_context();

	/*
	 * The wakeup isn't bound to the context of the event -- it can happen
	 * irrespective of where the event is.
	 */
	if (event->pending_wakeup) {
		event->pending_wakeup = 0;
		perf_event_wakeup(event);
	}

	if (rctx >= 0)
		perf_swevent_put_recursion_context(rctx);
}

static void perf_pending_task(struct callback_head *head)
{
	struct perf_event *event = safec_task_work_to_event(head);
	int rctx;

	/*
	 * If we 'fail' here, that's OK, it means recursion is already disabled
	 * and we won't recurse 'further'.
	 */
	rctx = perf_swevent_get_recursion_context();

	if (event->pending_work) {
		perf_sigtrap(event);
		local_dec(&safec_event_ctx(event)->nr_no_switch_fast);
		/*
		 * event->pending_work also acts as a 'lock' for
		 * event->{pending_addr, orig_type, attr.sig_data}. As such we
		 * must clear after perf_sigtrap is complete.
		 */
		barrier();
		event->pending_work = 0;
	}
	put_event(event);

	if (rctx >= 0)
		perf_swevent_put_recursion_context(rctx);
}

#ifdef CONFIG_GUEST_PERF_EVENTS
struct perf_guest_info_callbacks __rcu *perf_guest_cbs;

DEFINE_STATIC_CALL_RET0(__perf_guest_state, *perf_guest_cbs->state);
DEFINE_STATIC_CALL_RET0(__perf_guest_get_ip, *perf_guest_cbs->get_ip);
DEFINE_STATIC_CALL_RET0(__perf_guest_handle_intel_pt_intr, *perf_guest_cbs->handle_intel_pt_intr);
DEFINE_STATIC_CALL_RET0(__perf_guest_handle_mediated_pmi, *perf_guest_cbs->handle_mediated_pmi);

void perf_register_guest_info_callbacks(struct perf_guest_info_callbacks *cbs)
{
	if (WARN_ON_ONCE(rcu_access_pointer(perf_guest_cbs)))
		return;

	rcu_assign_pointer(perf_guest_cbs, cbs);
	static_call_update(__perf_guest_state, cbs->state);
	static_call_update(__perf_guest_get_ip, cbs->get_ip);

	/* Implementing ->handle_intel_pt_intr is optional. */
	if (cbs->handle_intel_pt_intr)
		static_call_update(__perf_guest_handle_intel_pt_intr,
				   cbs->handle_intel_pt_intr);

	if (cbs->handle_mediated_pmi)
		static_call_update(__perf_guest_handle_mediated_pmi,
				   cbs->handle_mediated_pmi);
}
EXPORT_SYMBOL_GPL(perf_register_guest_info_callbacks);

void perf_unregister_guest_info_callbacks(struct perf_guest_info_callbacks *cbs)
{
	if (WARN_ON_ONCE(rcu_access_pointer(perf_guest_cbs) != cbs))
		return;

	rcu_assign_pointer(perf_guest_cbs, NULL);
	static_call_update(__perf_guest_state, (void *)&__static_call_return0);
	static_call_update(__perf_guest_get_ip, (void *)&__static_call_return0);
	static_call_update(__perf_guest_handle_intel_pt_intr, (void *)&__static_call_return0);
	static_call_update(__perf_guest_handle_mediated_pmi, (void *)&__static_call_return0);
	synchronize_rcu();
}
EXPORT_SYMBOL_GPL(perf_unregister_guest_info_callbacks);
#endif

static bool should_sample_guest(struct perf_event *event)
{
	return !event->attr.exclude_guest && perf_guest_state();
}

unsigned long perf_misc_flags(struct perf_event *event,
			      struct pt_regs *regs)
{
	if (should_sample_guest(event))
		return perf_arch_guest_misc_flags(regs);

	return perf_arch_misc_flags(regs);
}

unsigned long perf_instruction_pointer(struct perf_event *event,
				       struct pt_regs *regs)
{
	/*
	 * Hardware skid can lead to a scenario where a PMI is
	 * delivered after the CPU has already entered kernel mode.
	 * In that case, user-space sampling must not expose kernel
	 * register state.
	 */
	if (should_sample_guest(event)) {
		return event->attr.exclude_kernel &&
		       !(perf_guest_state() & PERF_GUEST_USER) ?
			0 : perf_guest_get_ip();
	}

	return event->attr.exclude_kernel && !user_mode(regs) ?
		0 : perf_arch_instruction_pointer(regs);
}

#if !defined(__SAFE_C__) || !(defined(CONFIG_X86) && defined(CONFIG_PERF_EVENTS))
u64 __weak perf_reg_value(struct pt_regs *regs, int idx)
{
	return 0;
}

int __weak perf_reg_validate(u64 mask, bool simd_enabled)
{
	return mask ? -ENOSYS : 0;
}

u64 __weak perf_reg_abi(struct task_struct *task)
{
	return PERF_SAMPLE_REGS_ABI_NONE;
}
#endif

#if !defined(__SAFE_C__) || !(defined(CONFIG_X86_64) && defined(CONFIG_PERF_EVENTS))
void __weak perf_get_regs_user(struct perf_regs *regs_user,
			       struct pt_regs *regs)
{
	regs_user->regs = task_pt_regs(current);
	regs_user->abi = perf_reg_abi(current);
}
#endif

#define word_for_each_set_bit(bit, val)			\
	for (unsigned long long __v = (val);		\
	     __v && ((bit = __builtin_ctzll(__v)), 1);	\
	     __v &= __v - 1)

static void
perf_output_sample_regs(struct perf_output_handle *handle,
			struct pt_regs *regs, u64 mask)
{
	int bit;

	word_for_each_set_bit(bit, mask) {
		u64 val = perf_reg_value(regs, bit);
		perf_output_put(handle, val);
	}
}

static void
perf_output_sample_simd_regs(struct perf_output_handle *handle,
			     struct perf_event *event,
			     struct pt_regs *regs,
			     u64 mask, u32 pred_mask)
{
	u64 pred_qwords = event->attr.sample_simd_pred_reg_qwords;
	u64 vec_qwords = event->attr.sample_simd_vec_reg_qwords;
	u64 nr_vectors = hweight64(mask);
	u64 nr_pred = hweight32(pred_mask);
	int bit;

	perf_output_put(handle, nr_vectors);
	perf_output_put(handle, vec_qwords);
	perf_output_put(handle, nr_pred);
	perf_output_put(handle, pred_qwords);

	if (nr_vectors) {
		word_for_each_set_bit(bit, mask) {
			for (int i = 0; i < vec_qwords; i++) {
				u64 val = perf_simd_reg_value(regs, bit,
							      i, false);
				perf_output_put(handle, val);
			}
		}
	}
	if (nr_pred) {
		word_for_each_set_bit(bit, pred_mask) {
			for (int i = 0; i < pred_qwords; i++) {
				u64 val = perf_simd_reg_value(regs, bit,
							      i, true);
				perf_output_put(handle, val);
			}
		}
	}
}

void perf_sample_regs_user(struct perf_regs *regs_user,
			   struct pt_regs *regs)
{
	if (user_mode(regs)) {
		regs_user->abi = safec_current_reg_abi();
		safec_regs_set(regs_user, regs);
	} else if (safec_current_is_user()) {
		perf_get_regs_user(regs_user, regs);
	} else {
		regs_user->abi = PERF_SAMPLE_REGS_ABI_NONE;
		safec_regs_set(regs_user, NULL);
	}
}

void perf_sample_regs_intr(struct perf_regs *regs_intr,
			   struct pt_regs *regs,
			   bool exclude_kernel)
{
	/*
	 * Hardware skid can lead to a scenario where a PMI is
	 * delivered after the CPU has already entered kernel mode.
	 * In that case, user-space sampling must not expose kernel
	 * register state.
	 */
	if (exclude_kernel && !user_mode(regs)) {
		regs_intr->abi = PERF_SAMPLE_REGS_ABI_NONE;
		safec_regs_set(regs_intr, NULL);
	} else {
		safec_regs_set(regs_intr, regs);
		regs_intr->abi = safec_current_reg_abi();
	}
}

#if !defined(__SAFE_C__) || !(defined(CONFIG_X86) && defined(CONFIG_PERF_EVENTS))
int __weak perf_simd_reg_validate(u16 vec_qwords, u64 vec_mask,
				  u16 pred_qwords, u32 pred_mask)
{
	return -EINVAL;
}

u64 __weak perf_simd_reg_value(struct pt_regs *regs, int idx,
			       u16 qwords_idx, bool pred)
{
	return 0;
}
#endif

/*
 * Get remaining task size from user stack pointer.
 *
 * It'd be better to take stack vma map and limit this more
 * precisely, but there's no way to get it safely under interrupt,
 * so using TASK_SIZE as limit.
 */
static u64 perf_ustack_task_size(struct pt_regs *regs)
{
	return safec_ustack_task_size(regs);
}

static u16
perf_sample_ustack_size(u16 stack_size, u16 header_size,
			struct pt_regs *regs)
{
	u64 task_size;

	/* No regs, no stack pointer, no dump. */
	if (!regs)
		return 0;

	/* No mm, no stack, no dump. */
	if (!safec_current_has_mm())
		return 0;

	/*
	 * Check if we fit in with the requested stack size into the:
	 * - TASK_SIZE
	 *   If we don't, we limit the size to the TASK_SIZE.
	 *
	 * - remaining sample size
	 *   If we don't, we customize the stack size to
	 *   fit in to the remaining sample size.
	 */

	task_size  = min((u64) USHRT_MAX, perf_ustack_task_size(regs));
	stack_size = min(stack_size, (u16) task_size);

	/* Current header size plus static size and dynamic size. */
	header_size += 2 * sizeof(u64);

	/* Do we fit in with the current stack dump size? */
	if ((u16) (header_size + stack_size) < header_size) {
		/*
		 * If we overflow the maximum size for the sample,
		 * we customize the stack dump size to fit in.
		 */
		stack_size = USHRT_MAX - header_size - sizeof(u64);
		stack_size = round_up(stack_size, sizeof(u64));
	}

	return stack_size;
}

static void
perf_output_sample_ustack(struct perf_output_handle *handle, u64 dump_size,
			  struct pt_regs *regs)
{
	/* Case of a kernel thread, nothing to dump */
	if (!regs) {
		u64 size = 0;
		perf_output_put(handle, size);
	} else {
		unsigned long sp;
		unsigned int rem;
		u64 dyn_size;

		/*
		 * We dump:
		 * static size
		 *   - the size requested by user or the best one we can fit
		 *     in to the sample max size
		 * data
		 *   - user stack dump data
		 * dynamic size
		 *   - the actual dumped size
		 */

		/* Static size. */
		perf_output_put(handle, dump_size);

		/* Data. */
		sp = perf_user_stack_pointer(regs);
		rem = safec_output_copy_user_uaddr(handle, sp, dump_size);
		dyn_size = dump_size - rem;

		perf_output_skip(handle, rem);

		/* Dynamic size. */
		perf_output_put(handle, dyn_size);
	}
}

static unsigned long perf_prepare_sample_aux(struct perf_event *event,
					  struct perf_sample_data *data,
					  size_t size)
{
	struct perf_event *__safec_nullable sampler = safec_event_aux(event);
	struct perf_buffer *rb;

	data->aux_size = 0;

	if (!sampler)
		goto out;

	if (WARN_ON_ONCE(READ_ONCE(sampler->state) != PERF_EVENT_STATE_ACTIVE))
		goto out;

	if (WARN_ON_ONCE(READ_ONCE(sampler->oncpu) != smp_processor_id()))
		goto out;

	rb = ring_buffer_get(sampler);
	if (!rb)
		goto out;

	/*
	 * If this is an NMI hit inside sampling code, don't take
	 * the sample. See also perf_aux_sample_output().
	 */
	if (READ_ONCE(rb->aux_in_sampling)) {
		data->aux_size = 0;
	} else {
		size = min_t(size_t, size, perf_aux_size(rb));
		data->aux_size = ALIGN(size, sizeof(u64));
	}
	ring_buffer_put(rb);

out:
	return data->aux_size;
}

__unsafe static __always_inline int
safec_event_snapshot_aux(struct perf_event *event,
			 struct perf_output_handle *handle, unsigned long size)
{
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);

	return (pmu && safec_pmu_has_snapshot_aux(pmu)) ?
		safec_pmu_snapshot_aux_op(pmu, event, handle, size) : 0;
}

__unsafe static __always_inline long
safec_snapshot_aux_guarded(struct perf_event *event,
			   struct perf_output_handle *handle,
			   unsigned long size, bool *has_rb)
{
	struct perf_buffer *rb;
	unsigned long flags;
	long ret;

	*has_rb = false;
	rb = ring_buffer_get(event);
	if (!rb)
		return 0;
	*has_rb = true;

	local_irq_save(flags);
	WRITE_ONCE(rb->aux_in_sampling, 1);
	barrier();

	ret = safec_event_snapshot_aux(event, handle, size);

	barrier();
	WRITE_ONCE(rb->aux_in_sampling, 0);
	local_irq_restore(flags);
	ring_buffer_put(rb);

	return ret;
}

static long perf_pmu_snapshot_aux_event(struct perf_event *event,
					struct perf_output_handle *handle,
					unsigned long size, bool *has_rb)
{
	return safec_snapshot_aux_guarded(event, handle, size, has_rb);
}

static void perf_aux_sample_output(struct perf_event *event,
				   struct perf_output_handle *handle,
				   struct perf_sample_data *data)
{
	struct perf_event *__safec_nullable sampler = safec_event_aux(event);
	unsigned long pad;
	bool has_rb;
	long size;

	if (!sampler || !data->aux_size) {
		WARN_ON_ONCE(1);
		return;
	}

	size = perf_pmu_snapshot_aux_event(sampler, handle, data->aux_size, &has_rb);
	if (!has_rb)
		return;

	/*
	 * An error here means that perf_output_copy() failed (returned a
	 * non-zero surplus that it didn't copy), which in its current
	 * enlightened implementation is not possible. If that changes, we'd
	 * like to know.
	 */
	if (WARN_ON_ONCE(size < 0))
		return;

	/*
	 * The pad comes from ALIGN()ing data->aux_size up to u64 in
	 * perf_prepare_sample_aux(), so should not be more than that.
	 */
	pad = data->aux_size - size;
	if (WARN_ON_ONCE(pad >= sizeof(u64)))
		pad = 8;

	if (pad) {
		u64 zero = 0;
		perf_output_copy(handle, &zero, pad);
	}
}

/*
 * A set of common sample data types saved even for non-sample records
 * when event->attr.sample_id_all is set.
 */
#define PERF_SAMPLE_ID_ALL  (PERF_SAMPLE_TID | PERF_SAMPLE_TIME |	\
			     PERF_SAMPLE_ID | PERF_SAMPLE_STREAM_ID |	\
			     PERF_SAMPLE_CPU | PERF_SAMPLE_IDENTIFIER)

static void __perf_event_header__init_id(struct perf_sample_data *data,
					 struct perf_event *event,
					 u64 sample_type)
{
	data->type = event->attr.sample_type;
	data->sample_flags |= data->type & PERF_SAMPLE_ID_ALL;

	if (sample_type & PERF_SAMPLE_TID) {
		/* namespace issues */
		data->tid_entry.pid = safec_current_event_pid(event);
		data->tid_entry.tid = safec_current_event_tid(event);
	}

	if (sample_type & PERF_SAMPLE_TIME)
		data->time = perf_event_clock(event);

	if (sample_type & (PERF_SAMPLE_ID | PERF_SAMPLE_IDENTIFIER))
		data->id = primary_event_id(event);

	if (sample_type & PERF_SAMPLE_STREAM_ID)
		data->stream_id = event->id;

	if (sample_type & PERF_SAMPLE_CPU) {
		data->cpu_entry.cpu	 = raw_smp_processor_id();
		data->cpu_entry.reserved = 0;
	}
}

void perf_event_header__init(struct perf_event_header *header,
			     struct perf_sample_data *data,
			     u32 type, u16 misc, u16 size,
			     struct perf_event *event)
{
	header->type = type;
	header->misc = misc;
	header->size = size;

	if (event->attr.sample_id_all) {
		header->size += event->id_header_size;
		__perf_event_header__init_id(data, event, event->attr.sample_type);
	}
}

__unsafe static __always_inline void
perf_output_put_tid(struct perf_output_handle *handle,
		    const struct perf_sample_data *data)
{
	perf_output_put(handle, data->tid_entry);
}

__unsafe static __always_inline void
perf_output_put_cpu_entry(struct perf_output_handle *handle,
			  const struct perf_sample_data *data)
{
	perf_output_put(handle, data->cpu_entry);
}

static void __perf_event__output_id_sample(struct perf_output_handle *handle,
					   struct perf_sample_data *data)
{
	u64 sample_type = data->type;

	if (sample_type & PERF_SAMPLE_TID)
		perf_output_put_tid(handle, data);

	if (sample_type & PERF_SAMPLE_TIME)
		perf_output_put(handle, data->time);

	if (sample_type & PERF_SAMPLE_ID)
		perf_output_put(handle, data->id);

	if (sample_type & PERF_SAMPLE_STREAM_ID)
		perf_output_put(handle, data->stream_id);

	if (sample_type & PERF_SAMPLE_CPU)
		perf_output_put_cpu_entry(handle, data);

	if (sample_type & PERF_SAMPLE_IDENTIFIER)
		perf_output_put(handle, data->id);
}

void perf_event__output_id_sample(struct perf_event *event,
				  struct perf_output_handle *handle,
				  struct perf_sample_data *sample)
{
	if (event->attr.sample_id_all)
		__perf_event__output_id_sample(handle, sample);
}

static void perf_output_read_one(struct perf_output_handle *handle,
				 struct perf_event *event,
				 u64 enabled, u64 running)
{
	u64 read_format = event->attr.read_format;
	u64 values[5];
	int n = 0;

	values[n++] = perf_event_count(event, has_inherit_and_sample_read(&event->attr));
	if (read_format & PERF_FORMAT_TOTAL_TIME_ENABLED) {
		values[n++] = enabled +
			atomic64_read(&event->child_total_time_enabled);
	}
	if (read_format & PERF_FORMAT_TOTAL_TIME_RUNNING) {
		values[n++] = running +
			atomic64_read(&event->child_total_time_running);
	}
	if (read_format & PERF_FORMAT_ID)
		values[n++] = primary_event_id(event);
	if (read_format & PERF_FORMAT_LOST)
		values[n++] = atomic64_read(&event->lost_samples);

	__output_copy(handle, values, n * sizeof(u64));
}

static void perf_output_read_group(struct perf_output_handle *handle,
				   struct perf_event *event,
				   u64 enabled, u64 running)
{
	struct perf_event *leader = safec_event_leader(event), *sub;
	u64 read_format = event->attr.read_format;
	unsigned long flags;
	u64 values[6];
	int n = 0;
	bool self = has_inherit_and_sample_read(&event->attr);

	/*
	 * Disabling interrupts avoids all counter scheduling
	 * (context switches, timer based rotation and IPIs).
	 */
	local_irq_save(flags);

	values[n++] = 1 + leader->nr_siblings;

	if (read_format & PERF_FORMAT_TOTAL_TIME_ENABLED)
		values[n++] = enabled;

	if (read_format & PERF_FORMAT_TOTAL_TIME_RUNNING)
		values[n++] = running;

	if ((leader != event) && !handle->skip_read)
		perf_pmu_read(leader);

	values[n++] = perf_event_count(leader, self);
	if (read_format & PERF_FORMAT_ID)
		values[n++] = primary_event_id(leader);
	if (read_format & PERF_FORMAT_LOST)
		values[n++] = atomic64_read(&leader->lost_samples);

	__output_copy(handle, values, n * sizeof(u64));

	safec_for_each_sibling(sub, leader) {
		n = 0;

		if ((sub != event) && !handle->skip_read)
			perf_pmu_read(sub);

		values[n++] = perf_event_count(sub, self);
		if (read_format & PERF_FORMAT_ID)
			values[n++] = primary_event_id(sub);
		if (read_format & PERF_FORMAT_LOST)
			values[n++] = atomic64_read(&sub->lost_samples);

		__output_copy(handle, values, n * sizeof(u64));
	}

	local_irq_restore(flags);
}

#define PERF_FORMAT_TOTAL_TIMES (PERF_FORMAT_TOTAL_TIME_ENABLED|\
				 PERF_FORMAT_TOTAL_TIME_RUNNING)

/*
 * XXX PERF_SAMPLE_READ vs inherited events seems difficult.
 *
 * The problem is that its both hard and excessively expensive to iterate the
 * child list, not to mention that its impossible to IPI the children running
 * on another CPU, from interrupt/NMI context.
 *
 * Instead the combination of PERF_SAMPLE_READ and inherit will track per-thread
 * counts rather than attempting to accumulate some value across all children on
 * all cores.
 */
static void perf_output_read(struct perf_output_handle *handle,
			     struct perf_event *event)
{
	u64 enabled = 0, running = 0, now;
	u64 read_format = event->attr.read_format;

	/*
	 * Compute total_time_enabled, total_time_running based on snapshot
	 * values taken when the event was last scheduled in.
	 *
	 * We cannot simply call update_context_time() because doing so would
	 * lead to deadlock when called from NMI context.
	 */
	if (read_format & PERF_FORMAT_TOTAL_TIMES)
		calc_timer_values(event, &now, &enabled, &running);

	if (event->attr.read_format & PERF_FORMAT_GROUP)
		perf_output_read_group(handle, event, enabled, running);
	else
		perf_output_read_one(handle, event, enabled, running);
}

__unsafe static __always_inline void
safec_output_sample_br_stack(struct perf_output_handle *handle,
			     struct perf_sample_data *data,
			     const struct perf_event *event)
{
	if (data->br_stack) {
		size_t size = data->br_stack->nr * sizeof(struct perf_branch_entry);

		perf_output_put(handle, data->br_stack->nr);
		if (branch_sample_hw_index((struct perf_event *)event))
			perf_output_put(handle, data->br_stack->hw_idx);
		safec_output_copy_branch_entries(handle, data->br_stack, size);
		if (data->br_stack_cntr) {
			size = data->br_stack->nr * sizeof(u64);
			perf_output_copy(handle, data->br_stack_cntr, size);
		}
	} else {
		u64 nr = 0;

		perf_output_put(handle, nr);
	}
}

__unsafe static __always_inline void
safec_output_sample_regs_user(struct perf_output_handle *handle,
			      const struct perf_sample_data *data,
			      struct perf_event *event, u64 abi)
{
	if (abi && data->regs_user.regs) {
		struct perf_event_attr *attr = &event->attr;
		u64 mask = attr->sample_regs_user;

		perf_output_sample_regs(handle, data->regs_user.regs, mask);
		if (abi & PERF_SAMPLE_REGS_ABI_SIMD) {
			perf_output_sample_simd_regs(handle, event,
						     data->regs_user.regs,
						     attr->sample_simd_vec_reg_user,
						     attr->sample_simd_pred_reg_user);
		}
	}
}

__unsafe static __always_inline void
safec_output_sample_ustack(struct perf_output_handle *handle,
			   const struct perf_sample_data *data)
{
	perf_output_sample_ustack(handle, data->stack_user_size,
				  data->regs_user.regs);
}

__unsafe static __always_inline void
safec_output_sample_regs_intr(struct perf_output_handle *handle,
			      const struct perf_sample_data *data,
			      struct perf_event *event, u64 abi)
{
	if (abi && data->regs_intr.regs) {
		struct perf_event_attr *attr = &event->attr;
		u64 mask = attr->sample_regs_intr;

		perf_output_sample_regs(handle, data->regs_intr.regs, mask);
		if (abi & PERF_SAMPLE_REGS_ABI_SIMD) {
			perf_output_sample_simd_regs(handle, event,
						     data->regs_intr.regs,
						     attr->sample_simd_vec_reg_intr,
						     attr->sample_simd_pred_reg_intr);
		}
	}
}

void perf_output_sample(struct perf_output_handle *handle,
			struct perf_event_header *header,
			struct perf_sample_data *data,
			struct perf_event *event)
{
	u64 sample_type = data->type;

	if (data->sample_flags & PERF_SAMPLE_READ)
		handle->skip_read = 1;

	perf_output_put(handle, *header);

	if (sample_type & PERF_SAMPLE_IDENTIFIER)
		perf_output_put(handle, data->id);

	if (sample_type & PERF_SAMPLE_IP)
		perf_output_put(handle, data->ip);

	if (sample_type & PERF_SAMPLE_TID)
		perf_output_put_tid(handle, data);

	if (sample_type & PERF_SAMPLE_TIME)
		perf_output_put(handle, data->time);

	if (sample_type & PERF_SAMPLE_ADDR)
		perf_output_put(handle, data->addr);

	if (sample_type & PERF_SAMPLE_ID)
		perf_output_put(handle, data->id);

	if (sample_type & PERF_SAMPLE_STREAM_ID)
		perf_output_put(handle, data->stream_id);

	if (sample_type & PERF_SAMPLE_CPU)
		perf_output_put_cpu_entry(handle, data);

	if (sample_type & PERF_SAMPLE_PERIOD)
		perf_output_put(handle, data->period);

	if (sample_type & PERF_SAMPLE_READ)
		perf_output_read(handle, event);

	if (sample_type & PERF_SAMPLE_CALLCHAIN)
		safec_output_copy_callchain(handle, data);

	if (sample_type & PERF_SAMPLE_RAW)
		safec_output_copy_raw(handle, data);

	if (sample_type & PERF_SAMPLE_BRANCH_STACK)
		safec_output_sample_br_stack(handle, data, event);

	if (sample_type & PERF_SAMPLE_REGS_USER) {
		u64 abi = data->regs_user.abi;

		/*
		 * If there are no regs to dump, notice it through
		 * first u64 being zero (PERF_SAMPLE_REGS_ABI_NONE).
		 */
		perf_output_put(handle, abi);

		safec_output_sample_regs_user(handle, data, event, abi);
	}

	if (sample_type & PERF_SAMPLE_STACK_USER)
		safec_output_sample_ustack(handle, data);

	if (sample_type & PERF_SAMPLE_WEIGHT_TYPE) {
		u64 weight_full = data->weight.full;

		perf_output_put(handle, weight_full);
	}

	if (sample_type & PERF_SAMPLE_DATA_SRC)
		perf_output_put(handle, data->data_src.val);

	if (sample_type & PERF_SAMPLE_TRANSACTION)
		perf_output_put(handle, data->txn);

	if (sample_type & PERF_SAMPLE_REGS_INTR) {
		u64 abi = data->regs_intr.abi;
		/*
		 * If there are no regs to dump, notice it through
		 * first u64 being zero (PERF_SAMPLE_REGS_ABI_NONE).
		 */
		perf_output_put(handle, abi);

		safec_output_sample_regs_intr(handle, data, event, abi);
	}

	if (sample_type & PERF_SAMPLE_PHYS_ADDR)
		perf_output_put(handle, data->phys_addr);

	if (sample_type & PERF_SAMPLE_CGROUP)
		perf_output_put(handle, data->cgroup);

	if (sample_type & PERF_SAMPLE_DATA_PAGE_SIZE)
		perf_output_put(handle, data->data_page_size);

	if (sample_type & PERF_SAMPLE_CODE_PAGE_SIZE)
		perf_output_put(handle, data->code_page_size);

	if (sample_type & PERF_SAMPLE_AUX) {
		perf_output_put(handle, data->aux_size);

		if (data->aux_size)
			perf_aux_sample_output(event, handle, data);
	}

	if (!event->attr.watermark) {
		int wakeup_events = event->attr.wakeup_events;

		if (wakeup_events)
			safec_perf_output_wakeup(handle, wakeup_events);
	}
}

static u64 perf_virt_to_phys(u64 virt)
{
	u64 phys_addr = 0;

	if (!virt)
		return 0;

	if (!safec_virt_is_user(virt)) {
		/* If it's vmalloc()d memory, leave phys_addr as 0 */
		phys_addr = safec_kernel_virt_to_phys(virt);
	} else {
		/*
		 * Walking the pages tables for user address.
		 * Interrupts are disabled, so it prevents any tear down
		 * of the page tables.
		 * Try IRQ-safe get_user_page_fast_only first.
		 * If failed, leave phys_addr as 0.
		 */
		if (safec_current_is_user())
			phys_addr = safec_user_virt_to_phys(virt);
	}

	return phys_addr;
}

/*
 * Return the pagetable size of a given virtual address.
 */
static u64 perf_get_pgtable_size(struct mm_struct *mm, unsigned long addr)
{
	u64 size = 0;

#ifdef CONFIG_HAVE_GUP_FAST
	pgd_t *pgdp, pgd;
	p4d_t *p4dp, p4d;
	pud_t *pudp, pud;
	pmd_t *pmdp, pmd;
	pte_t *ptep, pte;

	pgdp = pgd_offset(mm, addr);
	pgd = pgdp_get(pgdp);
	if (pgd_none(pgd))
		return 0;

	if (pgd_leaf(pgd))
		return pgd_leaf_size(pgd);

	p4dp = p4d_offset_lockless(pgdp, pgd, addr);
	p4d = p4dp_get(p4dp);
	if (!p4d_present(p4d))
		return 0;

	if (p4d_leaf(p4d))
		return p4d_leaf_size(p4d);

	pudp = pud_offset_lockless(p4dp, p4d, addr);
	pud = pudp_get(pudp);
	if (!pud_present(pud))
		return 0;

	if (pud_leaf(pud))
		return pud_leaf_size(pud);

	pmdp = pmd_offset_lockless(pudp, pud, addr);
again:
	pmd = pmdp_get_lockless(pmdp);
	if (!pmd_present(pmd))
		return 0;

	if (pmd_leaf(pmd))
		return pmd_leaf_size(pmd);

	ptep = pte_offset_map(&pmd, addr);
	if (!ptep)
		goto again;

	pte = ptep_get_lockless(ptep);
	if (pte_present(pte))
		size = __pte_leaf_size(pmd, pte);
	pte_unmap(ptep);
#endif /* CONFIG_HAVE_GUP_FAST */

	return size;
}

__unsafe static u64 perf_get_page_size(unsigned long addr)
{
	struct mm_struct *mm;
	unsigned long flags;
	u64 size;

	if (!addr)
		return 0;

	/*
	 * Software page-table walkers must disable IRQs,
	 * which prevents any tear down of the page tables.
	 */
	local_irq_save(flags);

	mm = current->mm;
	if (!mm) {
		/*
		 * For kernel threads and the like, use init_mm so that
		 * we can find kernel memory.
		 */
		mm = &init_mm;
	}

	size = perf_get_pgtable_size(mm, addr);

	local_irq_restore(flags);

	return size;
}

static const struct perf_callchain_entry __empty_callchain = { .nr = 0, };

__unsafe static inline struct perf_callchain_entry *_Static
perf_empty_callchain(void)
{
	return (struct perf_callchain_entry *_Static)&__empty_callchain;
}

__unsafe static struct unwind_work perf_unwind_work;

__unsafe static inline struct perf_callchain_entry *_Static __safec_nullable
safec_get_perf_callchain(struct pt_regs *regs, bool kernel, bool user,
			 u32 max_stack, bool crosstask, u64 defer_cookie)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(
		struct perf_callchain_entry *_Static __safec_nullable,
		get_perf_callchain(regs, kernel, user, max_stack,
				   crosstask, true, defer_cookie));
#else
	return get_perf_callchain(regs, kernel, user, max_stack,
				  crosstask, true, defer_cookie);
#endif
}

struct perf_callchain_entry *
perf_callchain(struct perf_event *event, struct pt_regs *regs)
{
	struct task_struct *__safec_nullable task = safec_ctx_task(safec_event_ctx(event));
	bool kernel = !event->attr.exclude_callchain_kernel;
	bool user   = !event->attr.exclude_callchain_user &&
		safec_current_is_user();
	/* Disallow cross-task user callchains. */
	bool crosstask = task && !safec_is_current(task);
	bool defer_user = IS_ENABLED(CONFIG_UNWIND_USER) && user &&
			  event->attr.defer_callchain;
	const u32 max_stack = event->attr.sample_max_stack;
	struct perf_callchain_entry *callchain;
	u64 defer_cookie = 0;

	if (!safec_current_has_mm())
		user = false;

	if (!kernel && !user)
		return perf_empty_callchain();

	if (!(user && defer_user && !crosstask &&
	      unwind_deferred_request(&perf_unwind_work, &defer_cookie) >= 0))
		defer_cookie = 0;

	callchain = safec_get_perf_callchain(regs, kernel, user, max_stack,
					     crosstask, defer_cookie);

	return callchain ?: perf_empty_callchain();
}

static __always_inline u64 __cond_set(u64 flags, u64 s, u64 d)
{
	return d * !!(flags & s);
}

u64 perf_update_xregs_size(struct perf_event *event, bool intr)
{
	u16 pred_qwords = event->attr.sample_simd_pred_reg_qwords;
	u16 vec_qwords = event->attr.sample_simd_vec_reg_qwords;
	u64 pred_mask;
	u64 mask;
	int size;

	if (intr) {
		mask = event->attr.sample_simd_vec_reg_intr;
		pred_mask = event->attr.sample_simd_pred_reg_intr;
	} else {
		mask = event->attr.sample_simd_vec_reg_user;
		pred_mask = event->attr.sample_simd_pred_reg_user;
	}

	size = sizeof(u64) * 4;
	size += (hweight64(mask) * vec_qwords +
		 hweight64(pred_mask) * pred_qwords) * sizeof(u64);

	return size;
}

__unsafe static __always_inline u16
safec_sample_ustack_size(u16 stack_size, u16 header_size,
			 const struct perf_sample_data *data)
{
	return perf_sample_ustack_size(stack_size, header_size,
				       data->regs_user.regs);
}

void perf_prepare_sample(struct perf_sample_data *data,
			 struct perf_event *event,
			 struct pt_regs *regs)
{
	u64 sample_type = event->attr.sample_type;
	u64 filtered_sample_type;

	/*
	 * Add the sample flags that are dependent to others.  And clear the
	 * sample flags that have already been done by the PMU driver.
	 */
	filtered_sample_type = sample_type;
	filtered_sample_type |= __cond_set(sample_type, PERF_SAMPLE_CODE_PAGE_SIZE,
					   PERF_SAMPLE_IP);
	filtered_sample_type |= __cond_set(sample_type, PERF_SAMPLE_DATA_PAGE_SIZE |
					   PERF_SAMPLE_PHYS_ADDR, PERF_SAMPLE_ADDR);
	filtered_sample_type |= __cond_set(sample_type, PERF_SAMPLE_STACK_USER,
					   PERF_SAMPLE_REGS_USER);
	filtered_sample_type &= ~data->sample_flags;

	if (filtered_sample_type == 0) {
		/* Make sure it has the correct data->type for output */
		data->type = event->attr.sample_type;
		return;
	}

	__perf_event_header__init_id(data, event, filtered_sample_type);

	if (filtered_sample_type & PERF_SAMPLE_IP) {
		data->ip = perf_instruction_pointer(event, regs);
		data->sample_flags |= PERF_SAMPLE_IP;
	}

	if (filtered_sample_type & PERF_SAMPLE_CALLCHAIN)
		safec_sample_save_callchain(data, event, regs);

	if (filtered_sample_type & PERF_SAMPLE_RAW) {
		data->raw = NULL;
		data->dyn_size += sizeof(u64);
		data->sample_flags |= PERF_SAMPLE_RAW;
	}

	if (filtered_sample_type & PERF_SAMPLE_BRANCH_STACK) {
		data->br_stack = NULL;
		data->dyn_size += sizeof(u64);
		data->sample_flags |= PERF_SAMPLE_BRANCH_STACK;
	}

	if (filtered_sample_type & PERF_SAMPLE_REGS_USER)
		perf_sample_regs_user(&data->regs_user, regs);

	/*
	 * It cannot use the filtered_sample_type here as REGS_USER can be set
	 * by STACK_USER (using __cond_set() above) and we don't want to update
	 * the dyn_size if it's not requested by users.
	 */
	if ((sample_type & ~data->sample_flags) & PERF_SAMPLE_REGS_USER) {
		/* regs dump ABI info */
		int size = sizeof(u64);

		if (safec_perf_regs_has_regs(&data->regs_user)) {
			u64 mask = event->attr.sample_regs_user;

			size += hweight64(mask) * sizeof(u64);
			if (safec_event_has_simd_regs(event)) {
				size += perf_update_xregs_size(event, false);
				data->regs_user.abi |= PERF_SAMPLE_REGS_ABI_SIMD;
			}
		}

		data->dyn_size += size;
		data->sample_flags |= PERF_SAMPLE_REGS_USER;
	}

	if (filtered_sample_type & PERF_SAMPLE_STACK_USER) {
		/*
		 * Either we need PERF_SAMPLE_STACK_USER bit to be always
		 * processed as the last one or have additional check added
		 * in case new sample type is added, because we could eat
		 * up the rest of the sample size.
		 */
		u16 stack_size = event->attr.sample_stack_user;
		u16 header_size = safec_sample_data_size(data, event);
		u16 size = sizeof(u64);

		stack_size = safec_sample_ustack_size(stack_size, header_size,
						      data);

		/*
		 * If there is something to dump, add space for the dump
		 * itself and for the field that tells the dynamic size,
		 * which is how many have been actually dumped.
		 */
		if (stack_size)
			size += sizeof(u64) + stack_size;

		data->stack_user_size = stack_size;
		data->dyn_size += size;
		data->sample_flags |= PERF_SAMPLE_STACK_USER;
	}

	if (filtered_sample_type & PERF_SAMPLE_WEIGHT_TYPE) {
		data->weight.full = 0;
		data->sample_flags |= PERF_SAMPLE_WEIGHT_TYPE;
	}

	if (filtered_sample_type & PERF_SAMPLE_DATA_SRC) {
		data->data_src.val = PERF_MEM_NA;
		data->sample_flags |= PERF_SAMPLE_DATA_SRC;
	}

	if (filtered_sample_type & PERF_SAMPLE_TRANSACTION) {
		data->txn = 0;
		data->sample_flags |= PERF_SAMPLE_TRANSACTION;
	}

	if (filtered_sample_type & PERF_SAMPLE_ADDR) {
		data->addr = 0;
		data->sample_flags |= PERF_SAMPLE_ADDR;
	}

	if (filtered_sample_type & PERF_SAMPLE_REGS_INTR) {
		/* regs dump ABI info */
		int size = sizeof(u64);

		perf_sample_regs_intr(&data->regs_intr, regs,
				      event->attr.exclude_kernel);

		if (safec_perf_regs_has_regs(&data->regs_intr)) {
			u64 mask = event->attr.sample_regs_intr;

			size += hweight64(mask) * sizeof(u64);
			if (safec_event_has_simd_regs(event)) {
				size += perf_update_xregs_size(event, true);
				data->regs_intr.abi |= PERF_SAMPLE_REGS_ABI_SIMD;
			}
		}

		data->dyn_size += size;
		data->sample_flags |= PERF_SAMPLE_REGS_INTR;
	}

	if (filtered_sample_type & PERF_SAMPLE_PHYS_ADDR) {
		data->phys_addr = perf_virt_to_phys(data->addr);
		data->sample_flags |= PERF_SAMPLE_PHYS_ADDR;
	}

#ifdef CONFIG_CGROUP_PERF
	if (filtered_sample_type & PERF_SAMPLE_CGROUP) {
		struct cgroup *cgrp;

		/* protected by RCU */
		cgrp = task_css_check(current, perf_event_cgrp_id, 1)->cgroup;
		data->cgroup = cgroup_id(cgrp);
		data->sample_flags |= PERF_SAMPLE_CGROUP;
	}
#endif

	/*
	 * PERF_DATA_PAGE_SIZE requires PERF_SAMPLE_ADDR. If the user doesn't
	 * require PERF_SAMPLE_ADDR, kernel implicitly retrieve the data->addr,
	 * but the value will not dump to the userspace.
	 */
	if (filtered_sample_type & PERF_SAMPLE_DATA_PAGE_SIZE) {
		data->data_page_size = perf_get_page_size(data->addr);
		data->sample_flags |= PERF_SAMPLE_DATA_PAGE_SIZE;
	}

	if (filtered_sample_type & PERF_SAMPLE_CODE_PAGE_SIZE) {
		data->code_page_size = perf_get_page_size(data->ip);
		data->sample_flags |= PERF_SAMPLE_CODE_PAGE_SIZE;
	}

	if (filtered_sample_type & PERF_SAMPLE_AUX) {
		u64 size;
		u16 header_size = safec_sample_data_size(data, event);

		header_size += sizeof(u64); /* size */

		/*
		 * Given the 16bit nature of header::size, an AUX sample can
		 * easily overflow it, what with all the preceding sample bits.
		 * Make sure this doesn't happen by using up to U16_MAX bytes
		 * per sample in total (rounded down to 8 byte boundary).
		 */
		size = min_t(size_t, U16_MAX - header_size,
			     event->attr.aux_sample_size);
		size = rounddown(size, 8);
		size = perf_prepare_sample_aux(event, data, size);

		WARN_ON_ONCE(size + header_size > U16_MAX);
		data->dyn_size += size + sizeof(u64); /* size above */
		data->sample_flags |= PERF_SAMPLE_AUX;
	}
}

void perf_prepare_header(struct perf_event_header *header,
			 struct perf_sample_data *data,
			 struct perf_event *event,
			 struct pt_regs *regs)
{
	header->type = PERF_RECORD_SAMPLE;
	header->size = safec_sample_data_size(data, event);
	header->misc = perf_misc_flags(event, regs);

	/*
	 * If you're adding more sample types here, you likely need to do
	 * something about the overflowing header::size, like repurpose the
	 * lowest 3 bits of size, which should be always zero at the moment.
	 * This raises a more important question, do we really need 512k sized
	 * samples and why, so good argumentation is in order for whatever you
	 * do here next.
	 */
	WARN_ON_ONCE(header->size & 7);
}

static void __perf_event_aux_pause(struct perf_event *event, bool pause)
{
	if (pause) {
		if (!event->hw.aux_paused) {
			event->hw.aux_paused = 1;
			safec_event_pmu_stop_op(event, PERF_EF_PAUSE);
		}
	} else {
		if (event->hw.aux_paused) {
			event->hw.aux_paused = 0;
			safec_event_pmu_start_op(event, PERF_EF_RESUME);
		}
	}
}

__unsafe static __always_inline void
safec_aux_pause_impl(struct perf_event *event, bool pause)
{
	struct perf_buffer *rb;
	unsigned long flags;

	rb = ring_buffer_get(event);
	if (!rb)
		return;

	local_irq_save(flags);
	if (!READ_ONCE(rb->aux_in_pause_resume)) {
		WRITE_ONCE(rb->aux_in_pause_resume, 1);
		barrier();
		__perf_event_aux_pause(event, pause);
		barrier();
		WRITE_ONCE(rb->aux_in_pause_resume, 0);
	}
	local_irq_restore(flags);
	ring_buffer_put(rb);
}

static void perf_event_aux_pause(struct perf_event *event, bool pause)
{
	if (WARN_ON_ONCE(!event))
		return;

	safec_aux_pause_impl(event, pause);
}

static __always_inline int
__perf_event_output(struct perf_event *event,
		    struct perf_sample_data *data,
		    struct pt_regs *regs,
		    int (*output_begin)(struct perf_output_handle *,
					struct perf_sample_data *,
					struct perf_event *,
					unsigned int))
{
	struct perf_output_handle handle;
	struct perf_event_header header;
	int err;

	/* protect the callchain buffers */
	rcu_read_lock();

	perf_prepare_sample(data, event, regs);
	perf_prepare_header(&header, data, event, regs);

	err = output_begin(&handle, data, event, header.size);
	if (err)
		goto exit;

	perf_output_sample(&handle, &header, data, event);

	perf_output_end(&handle);

exit:
	rcu_read_unlock();
	return err;
}

void
perf_event_output_forward(struct perf_event *event,
			 struct perf_sample_data *data,
			 struct pt_regs *regs)
{
	__perf_event_output(event, data, regs, perf_output_begin_forward);
}

void
perf_event_output_backward(struct perf_event *event,
			   struct perf_sample_data *data,
			   struct pt_regs *regs)
{
	__perf_event_output(event, data, regs, perf_output_begin_backward);
}

int
perf_event_output(struct perf_event *event,
		  struct perf_sample_data *data,
		  struct pt_regs *regs)
{
	return __perf_event_output(event, data, regs, perf_output_begin);
}

__unsafe static __always_inline void
safec_perf_sigtrap_queue_work(struct perf_event *event, unsigned int pending_id,
			      enum task_work_notify_mode notify_mode,
			      bool valid_sample,
			      const struct perf_sample_data *data)
{
	if (!task_work_add(event->ctx->task, &event->pending_task, notify_mode)) {
		event->pending_work = pending_id;
		local_inc(&event->ctx->nr_no_switch_fast);
		WARN_ON_ONCE(!atomic_long_inc_not_zero(&event->refcount));

		event->pending_addr = 0;
		if (valid_sample && (data->sample_flags & PERF_SAMPLE_ADDR))
			event->pending_addr = data->addr;
	} else {
		event->pending_work = 0;
	}
}

__unsafe static __always_inline void
safec_call_overflow_handler(struct perf_event *event,
			    struct perf_sample_data *data,
			    struct pt_regs *regs)
{
	READ_ONCE(event->overflow_handler)(event, data, regs);
}

__unsafe static __always_inline bool
safec_has_fasync(struct perf_event *event)
{
	return *perf_event_fasync(event) != NULL;
}

__unsafe static __always_inline void
safec_event_aux_pause(const struct perf_event *event, bool pause)
{
	perf_event_aux_pause(event->aux_event, pause);
}

__unsafe static __always_inline void
safec_event_init_overflow(struct perf_event *event,
			  const struct perf_event *__safec_nullable parent_event,
			  perf_overflow_handler_t __safec_nullable overflow_handler,
			  void *__safec_nullable context)
{
	if (!overflow_handler && parent_event) {
		overflow_handler = parent_event->overflow_handler;
		context = parent_event->overflow_handler_context;
#if defined(CONFIG_BPF_SYSCALL) && defined(CONFIG_EVENT_TRACING)
		if (parent_event->prog) {
			struct bpf_prog *prog = parent_event->prog;

			bpf_prog_inc(prog);
			event->prog = prog;
		}
#endif
	}

	if (overflow_handler) {
		event->overflow_handler = overflow_handler;
		event->overflow_handler_context = context;
	} else if (is_write_backward(event)) {
		event->overflow_handler = perf_event_output_backward;
		event->overflow_handler_context = NULL;
	} else {
		event->overflow_handler = perf_event_output_forward;
		event->overflow_handler_context = NULL;
	}
}

__unsafe static __always_inline void
safec_event_copy_overflow(struct perf_event *dst, const struct perf_event *src)
{
	dst->overflow_handler = src->overflow_handler;
	dst->overflow_handler_context = src->overflow_handler_context;
}

/*
 * read event_id
 */

struct perf_read_event {
	struct perf_event_header	header;

	u32				pid;
	u32				tid;
};

static void
perf_event_read_event(struct perf_event *event,
			struct task_struct *task)
{
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	struct perf_read_event read_event = {
		.pid = perf_event_pid(event, task),
		.tid = perf_event_tid(event, task),
	};
	int ret;

	perf_event_header__init(&read_event.header, &sample,
				PERF_RECORD_READ,
				/* misc= */ 0,
				sizeof(read_event) + event->read_size,
				event);
	ret = perf_output_begin(&handle, &sample, event, read_event.header.size);
	if (ret)
		return;

	perf_output_put(&handle, read_event);
	perf_output_read(&handle, event);
	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

typedef void (perf_iterate_f)(struct perf_event *event, void *__safec_nullable data);

static void
perf_iterate_ctx(struct perf_event_context *ctx,
		   perf_iterate_f output,
		   void *__safec_nullable data, bool all)
{
	struct perf_event *event;

	safec_for_each_entry_rcu(safec_evt_list, event, &ctx->event_list) {
		if (!all) {
			if (event->state < PERF_EVENT_STATE_INACTIVE)
				continue;
			if (!event_filter_match(event))
				continue;
		}

		output(event, data);
	}
}

__unsafe static void
perf_iterate_sb_cpu(perf_iterate_f output, void *__safec_nullable data)
{
	struct pmu_event_list *pel = this_cpu_ptr(&pmu_sb_events);
	struct perf_event *event;

	list_for_each_entry_rcu(event, &pel->list, sb_list) {
		/*
		 * Skip events that are not fully formed yet; ensure that
		 * if we observe event->ctx, both event and ctx will be
		 * complete enough. See perf_install_in_context().
		 */
		if (!smp_load_acquire(&event->ctx))
			continue;

		if (event->state < PERF_EVENT_STATE_INACTIVE)
			continue;
		if (!event_filter_match(event))
			continue;
		output(event, data);
	}
}

/*
 * Iterate all events that need to receive side-band events.
 *
 * For new callers; ensure that account_pmu_sb_event() includes
 * your event, otherwise it might not get delivered.
 */
static void
perf_iterate_sb(perf_iterate_f output, void *__safec_nullable data,
	       struct perf_event_context *__safec_nullable task_ctx)
{
	struct perf_event_context *__safec_nullable ctx;

	rcu_read_lock();
	preempt_disable();

	/*
	 * If we have task_ctx != NULL we only notify the task context itself.
	 * The task_ctx is set only for EXIT events before releasing task
	 * context.
	 */
	if (task_ctx) {
		perf_iterate_ctx(task_ctx, output, data, false);
		goto done;
	}

	perf_iterate_sb_cpu(output, data);

	ctx = safec_curr_task_ctx();
	if (ctx)
		perf_iterate_ctx(ctx, output, data, false);
done:
	safec_preempt_enable();
	rcu_read_unlock();
}

#define DEFINE_SAFEC_SB_CALL(_name, _type)				\
__unsafe static __always_inline void					\
_name(perf_iterate_f output, _type *ev,					\
      struct perf_event_context *__safec_nullable task_ctx)		\
{									\
	perf_iterate_sb(output, ev, task_ctx);				\
}									\
__unsafe static __always_inline _type *__safec_nullable			\
_name##_arg(void *__safec_nullable data)				\
{									\
	return __unsafe_forge_single(_type *, data);			\
}

/*
 * Clear all file-based filters at exec, they'll have to be
 * re-instated when/if these objects are mmapped again.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline struct perf_addr_filter_range *
__safec_perf_addr_filter_range(const struct perf_event *event, unsigned int count)
{
	struct perf_addr_filter_range *__bidi_indexable r;

	r = __unsafe_forge_bidi_indexable(
		struct perf_addr_filter_range *,
		event->addr_filter_ranges,
		(size_t)(count + 1) * sizeof(*r));
	return &r[count];
}

static void perf_event_addr_filters_exec(struct perf_event *event,
					 void *__safec_nullable data)
#else
#define __safec_perf_addr_filter_range(event, count) (&(event)->addr_filter_ranges[(count)])

static void perf_event_addr_filters_exec(struct perf_event *event, void *data)
#endif
{
	struct perf_addr_filters_head *ifh = safec_event_filters(event);
	struct perf_addr_filter *filter;
	unsigned int restart = 0, count = 0;
	unsigned long flags;

	if (!safec_has_addr_filter(event))
		return;

	raw_spin_lock_irqsave(&ifh->lock, flags);
	safec_for_each_entry(safec_filter_list, filter, &ifh->list) {
		if (safec_filter_has_dentry(filter)) {
			struct perf_addr_filter_range *fr =
				__safec_perf_addr_filter_range(event, count);

			fr->start = 0;
			fr->size = 0;
			restart++;
		}

		count++;
	}

	if (restart)
		event->addr_filters_gen++;
	raw_spin_unlock_irqrestore(&ifh->lock, flags);

	if (restart)
		perf_event_stop(event, 1);
}

__unsafe static inline struct perf_event_context *_Static __safec_nullable
safec_pin_curr_task_context(void)
{
	return perf_pin_task_context(current);
}

__unsafe static inline struct perf_event_context *_Static __safec_nullable
safec_pin_curr_task_ctx_if_set(void)
{
	if (likely(!current->perf_event_ctxp))
		return NULL;
	return perf_pin_task_context(current);
}

void perf_event_exec(void)
{
	struct perf_event_context *ctx;

	ctx = safec_pin_curr_task_context();
	if (!ctx)
		return;

	perf_event_enable_on_exec(ctx);
	perf_event_remove_on_exec(ctx);
	rcu_read_lock();
	perf_iterate_ctx(ctx, perf_event_addr_filters_exec, NULL, true);
	rcu_read_unlock();

	perf_unpin_context(ctx);
	put_ctx(ctx);
}

struct remote_output {
	struct perf_buffer	*_Unchecked rb;
	int			err;
};

__unsafe static __always_inline void
safec_perf_stop_ro_if_match(struct perf_event *event,
			    struct perf_event *parent,
			    struct remote_output *ro)
{
	struct perf_buffer *rb = ro->rb;
	struct stop_event_data sd = {
		.event	= event,
	};

	if (rcu_dereference(parent->rb) == rb)
		ro->err = __perf_event_stop(&sd);
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct remote_output *__safec_nullable
safec_perf_forge_ro(void *__safec_nullable data)
{
	return __unsafe_forge_single(struct remote_output *, data);
}

__unsafe static __always_inline void
safec_iterate_output_stop(struct perf_event_context *ctx,
			  struct remote_output *ro,
			  perf_iterate_f fn)
{
	perf_iterate_ctx(ctx, fn, ro, false);
}

__unsafe static __always_inline void
safec_perf_stop_event_ro(struct perf_event *event, struct remote_output *ro)
{
	struct perf_event *__safec_nullable parent = safec_event_parent(event);

	if (!parent)
		parent = event;
	safec_perf_stop_ro_if_match(event, parent, ro);
}

static void __perf_event_output_stop(struct perf_event *event,
				     void *__safec_nullable data)
{
	struct remote_output *__safec_nullable ro = safec_perf_forge_ro(data);

	if (!ro || !safec_has_aux(event))
		return;

	/*
	 * In case of inheritance, it will be the parent that links to the
	 * ring-buffer, but it will be the child that's actually using it.
	 *
	 * We are using event::rb to determine if the event should be stopped,
	 * however this may race with ring_buffer_attach() (through set_output),
	 * which will make us skip the event that actually needs to be stopped.
	 * So ring_buffer_attach() has to stop an aux event before re-assigning
	 * its rb pointer.
	 */
	safec_perf_stop_event_ro(event, ro);
}

__unsafe static int __perf_pmu_output_stop(void *info)
{
	struct perf_event *event = __unsafe_forge_single(struct perf_event *, info);
	struct perf_cpu_context *cpuctx = this_cpu_ptr(&perf_cpu_context);
	struct remote_output ro = {
		.rb	= event->rb,
	};

	rcu_read_lock();
	safec_iterate_output_stop(&cpuctx->ctx, &ro, __perf_event_output_stop);
	if (cpuctx->task_ctx)
		safec_iterate_output_stop(cpuctx->task_ctx, &ro,
					  __perf_event_output_stop);
	rcu_read_unlock();

	return ro.err;
}
#else
static void __perf_event_output_stop(struct perf_event *event, void *data)
{
	struct perf_event *parent = event->parent;
	struct remote_output *ro = data;

	if (!has_aux(event))
		return;

	if (!parent)
		parent = event;

	safec_perf_stop_ro_if_match(event, parent, ro);
}

static int __perf_pmu_output_stop(void *info)
{
	struct perf_event *event = info;
	struct perf_cpu_context *cpuctx = this_cpu_ptr(&perf_cpu_context);
	struct remote_output ro = {
		.rb	= event->rb,
	};

	rcu_read_lock();
	perf_iterate_ctx(&cpuctx->ctx, __perf_event_output_stop, &ro, false);
	if (cpuctx->task_ctx)
		perf_iterate_ctx(cpuctx->task_ctx, __perf_event_output_stop,
				   &ro, false);
	rcu_read_unlock();

	return ro.err;
}
#endif

__unsafe static void perf_pmu_output_stop(struct perf_event *event)
{
	struct perf_event *iter;
	struct perf_buffer *rb;
	int err, cpu;

restart:
	rcu_read_lock();
	rb = safec_event_rb(event);
	if (!rb) {
		rcu_read_unlock();
		return;
	}
	safec_for_each_entry_rcu(safec_rb_ev_list, iter, &rb->event_list) {
		/*
		 * For per-CPU events, we need to make sure that neither they
		 * nor their children are running; for cpu==-1 events it's
		 * sufficient to stop the event itself if it's active, since
		 * it can't have children.
		 */
		cpu = iter->cpu;
		if (cpu == -1)
			cpu = READ_ONCE(iter->oncpu);

		if (cpu == -1)
			continue;

#ifdef __SAFE_C__
		err = __safec_perf_cpu_call_event(cpu, __perf_pmu_output_stop, event);
#else
		err = cpu_function_call(cpu, __perf_pmu_output_stop, event);
#endif
		if (err == -EAGAIN) {
			rcu_read_unlock();
			goto restart;
		}
	}
	rcu_read_unlock();
}

/*
 * task tracking -- fork/exit
 *
 * enabled by: attr.comm | attr.mmap | attr.mmap2 | attr.mmap_data | attr.task
 */

struct perf_task_event {
	struct task_struct		*_Unchecked task;
	struct perf_event_context	*_Unchecked __safec_nullable task_ctx;

	struct {
		struct perf_event_header	header;

		u32				pid;
		u32				ppid;
		u32				tid;
		u32				ptid;
		u64				time;
	} event_id;
	int new;
};

static int perf_event_task_match(struct perf_event *event)
{
	return event->attr.comm  || event->attr.mmap ||
	       event->attr.mmap2 || event->attr.mmap_data ||
	       event->attr.task;
}

DEFINE_SAFEC_SB_CALL(safec_sb_task, struct perf_task_event)

__unsafe static __always_inline void
safec_task_event_fill_ids(struct perf_event *event,
			  struct perf_task_event *task_event)
{
	struct task_struct *task = task_event->task;

	task_event->event_id.pid = perf_event_pid(event, task);
	task_event->event_id.tid = perf_event_tid(event, task);

	if (task_event->event_id.header.type == PERF_RECORD_EXIT) {
		task_event->event_id.ppid = perf_event_pid(event,
							task->real_parent);
		task_event->event_id.ptid = perf_event_pid(event,
							task->real_parent);
	} else {  /* PERF_RECORD_FORK */
		task_event->event_id.ppid = perf_event_pid(event, current);
		task_event->event_id.ptid = perf_event_tid(event, current);
	}
}

static void perf_event_task_output(struct perf_event *event,
				   void *__safec_nullable data)
{
	struct perf_task_event *task_event = safec_sb_task_arg(data);
	struct perf_output_handle handle;
	struct perf_sample_data	sample;
	int ret;

	if (!task_event || !perf_event_task_match(event))
		return;

	perf_event_header__init(&task_event->event_id.header, &sample,
				task_event->new ? PERF_RECORD_FORK : PERF_RECORD_EXIT,
				/* misc= */ 0,
				sizeof(task_event->event_id),
				event);

	ret = perf_output_begin(&handle, &sample, event,
				task_event->event_id.header.size);
	if (ret)
		return;

	safec_task_event_fill_ids(event, task_event);

	task_event->event_id.time = perf_event_clock(event);

	perf_output_put(&handle, task_event->event_id);

	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

__unsafe static __always_inline void
safec_task_event_init(struct perf_task_event *task_event,
		      const struct task_struct *task,
		      struct perf_event_context *__safec_nullable task_ctx,
		      int new)
{
	task_event->task = (struct task_struct *)task;
	task_event->task_ctx = task_ctx;
	task_event->new = new;
}

static void perf_event_task(const struct task_struct *task,
			      struct perf_event_context *__safec_nullable task_ctx,
			      int new)
{
	struct perf_task_event task_event = {};

	if (!safec_atomic_read(&nr_comm_events) &&
	    !safec_atomic_read(&nr_mmap_events) &&
	    !safec_atomic_read(&nr_task_events))
		return;

	safec_task_event_init(&task_event, task, task_ctx, new);

	safec_sb_task(perf_event_task_output, &task_event, task_ctx);
}

/*
 * Allocate data for a new task when profiling system-wide
 * events which require PMU specific data
 */
__unsafe static void
perf_event_alloc_task_data(struct task_struct *child,
			   struct task_struct *parent)
{
	struct kmem_cache *ctx_cache = NULL;
	struct perf_ctx_data *cd;

	if (!safec_ref_read(&global_ctx_data_ref))
		return;

	rcu_read_lock();
	cd = rcu_dereference(parent->perf_ctx_data);
	if (cd)
		ctx_cache = cd->ctx_cache;
	rcu_read_unlock();

	if (!ctx_cache)
		return;

	global_ctx_data_read_lock();
	rcu_read_lock();
	cd = rcu_dereference(child->perf_ctx_data);
	if (!cd) {
		/*
		 * A system-wide event may be unaccount,
		 * when attaching the perf_ctx_data.
		 */
		if (!safec_ref_read(&global_ctx_data_ref)) {
			rcu_read_unlock();
			global_ctx_data_read_unlock();
			return;
		}
		rcu_read_unlock();
		goto attach;
	}

	if (!cd->global) {
		cd->global = 1;
		refcount_inc(&cd->refcount);
	}
	rcu_read_unlock();
	global_ctx_data_read_unlock();

	return;
attach:
	attach_task_ctx_data(child, ctx_cache, true, GFP_KERNEL);
	global_ctx_data_read_unlock();
}

__unsafe static inline void safec_perf_event_alloc_curr_task_data(struct task_struct *task)
{
	perf_event_alloc_task_data(task, current);
}

void perf_event_fork(struct task_struct *task)
{
	perf_event_task(task, NULL, 1);
	perf_event_namespaces(task);
	safec_perf_event_alloc_curr_task_data(task);
}

/*
 * comm tracking
 */

struct perf_comm_event {
	struct task_struct	*_Unchecked task;
	char			comm_buf[TASK_COMM_LEN];
	int			comm_size;

	struct {
		struct perf_event_header	header;

		u32				pid;
		u32				tid;
	} event_id;
	bool			exec;
};

static int perf_event_comm_match(struct perf_event *event)
{
	return event->attr.comm;
}

DEFINE_SAFEC_SB_CALL(safec_sb_comm, struct perf_comm_event)

static __always_inline void
safec_comm_event_fill_ids(struct perf_event *event,
			  struct perf_comm_event *comm_event)
{
	__unsafe {
		comm_event->event_id.pid = perf_event_pid(event, comm_event->task);
		comm_event->event_id.tid = perf_event_tid(event, comm_event->task);
	}
}

static void perf_event_comm_output(struct perf_event *event,
				   void *__safec_nullable data)
{
	struct perf_comm_event *comm_event = safec_sb_comm_arg(data);
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	int ret;

	if (!comm_event || !perf_event_comm_match(event))
		return;

	perf_event_header__init(&comm_event->event_id.header, &sample,
				PERF_RECORD_COMM,
				comm_event->exec ? PERF_RECORD_MISC_COMM_EXEC : 0,
				sizeof(comm_event->event_id) + comm_event->comm_size,
				event);
	ret = perf_output_begin(&handle, &sample, event,
				comm_event->event_id.header.size);

	if (ret)
		return;

	safec_comm_event_fill_ids(event, comm_event);

	perf_output_put(&handle, comm_event->event_id);
	__output_copy(&handle, comm_event->comm_buf,
				   comm_event->comm_size);

	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

__unsafe static void perf_event_comm_event(struct perf_comm_event *comm_event)
{
	unsigned int size;

	memset(comm_event->comm_buf, 0, sizeof(comm_event->comm_buf));
#ifdef __SAFE_C__
	strscpy(comm_event->comm_buf,
		__unsafe_forge_null_terminated(const char *,
					       comm_event->task->comm),
		sizeof(comm_event->comm_buf));
	size = ALIGN(strlen(__unsafe_forge_null_terminated(const char *,
							   comm_event->comm_buf)) + 1,
		     sizeof(u64));
#else
	strscpy(comm_event->comm_buf, comm_event->task->comm);
	size = ALIGN(strlen(comm_event->comm_buf) + 1, sizeof(u64));
#endif

	comm_event->comm_size = size;

	safec_sb_comm(perf_event_comm_output, comm_event, NULL);
}

void perf_event_comm(struct task_struct *task, bool exec)
{
	struct perf_comm_event comm_event = {};

	if (!safec_atomic_read(&nr_comm_events))
		return;

	comm_event.task = task;
	/* .comm      */
	/* .comm_size */
	/* .event_id */
	comm_event.exec = exec;

	perf_event_comm_event(&comm_event);
}

/*
 * namespaces tracking
 */

struct perf_namespaces_event {
	struct task_struct		*_Unchecked task;

	struct {
		struct perf_event_header	header;

		u32				pid;
		u32				tid;
		u64				nr_namespaces;
		struct perf_ns_link_info	link_info[NR_NAMESPACES];
	} event_id;
};

static int perf_event_namespaces_match(struct perf_event *event)
{
	return event->attr.namespaces;
}

DEFINE_SAFEC_SB_CALL(safec_sb_ns, struct perf_namespaces_event)

static __always_inline void
safec_ns_event_fill_ids(struct perf_event *event,
			struct perf_namespaces_event *namespaces_event)
{
	__unsafe {
		namespaces_event->event_id.pid = perf_event_pid(event,
								namespaces_event->task);
		namespaces_event->event_id.tid = perf_event_tid(event,
								namespaces_event->task);
	}
}

static void perf_event_namespaces_output(struct perf_event *event,
					 void *__safec_nullable data)
{
	struct perf_namespaces_event *namespaces_event = safec_sb_ns_arg(data);
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	int ret;

	if (!namespaces_event || !perf_event_namespaces_match(event))
		return;

	perf_event_header__init(&namespaces_event->event_id.header, &sample,
				PERF_RECORD_NAMESPACES,
				/* misc= */ 0,
				sizeof(namespaces_event->event_id),
				event);
	ret = perf_output_begin(&handle, &sample, event,
				namespaces_event->event_id.header.size);
	if (ret)
		return;

	safec_ns_event_fill_ids(event, namespaces_event);

	perf_output_put(&handle, namespaces_event->event_id);

	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

__unsafe static void perf_fill_ns_link_info(struct perf_ns_link_info *ns_link_info,
					    struct task_struct *task,
					    const struct proc_ns_operations *ns_ops)
{
	struct path ns_path;
	struct inode *ns_inode;
	int error;

	error = ns_get_path(&ns_path, task, ns_ops);
	if (!error) {
		struct dentry *__safec_nullable dentry = ns_path.dentry;

		if (dentry) {
			ns_inode = d_inode(dentry);
			ns_link_info->dev = new_encode_dev(ns_inode->i_sb->s_dev);
			ns_link_info->ino = ns_inode->i_ino;
		}
		path_put(&ns_path);
	}
}

void perf_event_namespaces(struct task_struct *task)
{
	struct perf_namespaces_event namespaces_event = {};
	struct perf_ns_link_info *ns_link_info;

	if (!safec_atomic_read(&nr_namespaces_events))
		return;

	namespaces_event.task = task;
	namespaces_event.event_id.nr_namespaces = NR_NAMESPACES;

	ns_link_info = namespaces_event.event_id.link_info;

	perf_fill_ns_link_info(&ns_link_info[MNT_NS_INDEX],
			       task, &mntns_operations);

#ifdef CONFIG_USER_NS
	perf_fill_ns_link_info(&ns_link_info[USER_NS_INDEX],
			       task, &userns_operations);
#endif
#ifdef CONFIG_NET_NS
	perf_fill_ns_link_info(&ns_link_info[NET_NS_INDEX],
			       task, &netns_operations);
#endif
#ifdef CONFIG_UTS_NS
	perf_fill_ns_link_info(&ns_link_info[UTS_NS_INDEX],
			       task, &utsns_operations);
#endif
#ifdef CONFIG_IPC_NS
	perf_fill_ns_link_info(&ns_link_info[IPC_NS_INDEX],
			       task, &ipcns_operations);
#endif
#ifdef CONFIG_PID_NS
	perf_fill_ns_link_info(&ns_link_info[PID_NS_INDEX],
			       task, &pidns_operations);
#endif
#ifdef CONFIG_CGROUPS
	perf_fill_ns_link_info(&ns_link_info[CGROUP_NS_INDEX],
			       task, &cgroupns_operations);
#endif

	safec_sb_ns(perf_event_namespaces_output, &namespaces_event, NULL);
}

/*
 * cgroup tracking
 */
#ifdef CONFIG_CGROUP_PERF

struct perf_cgroup_event {
	char				*path;
	int				path_size;
	struct {
		struct perf_event_header	header;
		u64				id;
		char				path[];
	} event_id;
};

static int perf_event_cgroup_match(struct perf_event *event)
{
	return event->attr.cgroup;
}

static void perf_event_cgroup_output(struct perf_event *event, void *data)
{
	struct perf_cgroup_event *cgroup_event = data;
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	int ret;
	u16 size = sizeof(cgroup_event->event_id) + cgroup_event->path_size;

	if (!perf_event_cgroup_match(event))
		return;

	perf_event_header__init(&cgroup_event->event_id.header, &sample,
				PERF_RECORD_CGROUP, /* misc= */ 0, size,
				event);
	ret = perf_output_begin(&handle, &sample, event,
				cgroup_event->event_id.header.size);
	if (ret)
		return;

	perf_output_put(&handle, cgroup_event->event_id);
	__output_copy(&handle, cgroup_event->path, cgroup_event->path_size);

	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

static void perf_event_cgroup(struct cgroup *cgrp)
{
	struct perf_cgroup_event cgroup_event;
	char path_enomem[16] = "//enomem";
	char *pathname;
	size_t size;

	if (!safec_atomic_read(&nr_cgroup_events))
		return;

	cgroup_event = (struct perf_cgroup_event){
		.event_id  = {
			.id = cgroup_id(cgrp),
		},
	};

	pathname = kmalloc(PATH_MAX, GFP_KERNEL);
	if (pathname == NULL) {
		cgroup_event.path = path_enomem;
	} else {
		/* just to be sure to have enough space for alignment */
		cgroup_path(cgrp, pathname, PATH_MAX - sizeof(u64));
		cgroup_event.path = pathname;
	}

	/*
	 * Since our buffer works in 8 byte units we need to align our string
	 * size to a multiple of 8. However, we must guarantee the tail end is
	 * zero'd out to avoid leaking random bits to userspace.
	 */
	size = strlen(cgroup_event.path) + 1;
	while (!IS_ALIGNED(size, sizeof(u64)))
		cgroup_event.path[size++] = '\0';

	cgroup_event.path_size = size;

	perf_iterate_sb(perf_event_cgroup_output,
			&cgroup_event,
			NULL);

	kfree(pathname);
}

#endif

/*
 * mmap tracking
 */

struct perf_mmap_event {
	struct vm_area_struct	*_Unchecked vma;

	const char		*_Unchecked file_name;
	int			file_size;
	int			maj, min;
	u64			ino;
	u64			ino_generation;
	u32			prot, flags;
	u8			build_id[BUILD_ID_SIZE_MAX];
	u32			build_id_size;

	struct {
		struct perf_event_header	header;

		u32				pid;
		u32				tid;
		u64				start;
		u64				len;
		u64				pgoff;
	} event_id;
};

DEFINE_SAFEC_SB_CALL(safec_sb_mmap, struct perf_mmap_event)

static int perf_event_mmap_match(struct perf_event *event,
				 void *__safec_nullable data)
{
	struct perf_mmap_event *__safec_nullable mmap_event = safec_sb_mmap_arg(data);
	struct vm_area_struct *vma;
	int executable;

	if (!mmap_event)
		return 0;
	__unsafe {
		vma = mmap_event->vma;
	}
	executable = vma->vm_flags & VM_EXEC;

	return (!executable && event->attr.mmap_data) ||
	       (executable && (event->attr.mmap || event->attr.mmap2));
}

__unsafe static void perf_event_mmap_output(struct perf_event *event,
					    void *__safec_nullable data)
{
	struct perf_mmap_event *__safec_nullable mmap_event = safec_sb_mmap_arg(data);
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	int size;
	u32 type = PERF_RECORD_MMAP;
	u16 misc = PERF_RECORD_MISC_USER;
	bool use_build_id = false;
	int ret;

	if (!mmap_event)
		return;
	size = sizeof(mmap_event->event_id) + mmap_event->file_size;

	if (!perf_event_mmap_match(event, data))
		return;

	if (event->attr.mmap2) {
		type = PERF_RECORD_MMAP2;
		size += sizeof(mmap_event->maj);
		size += sizeof(mmap_event->min);
		size += sizeof(mmap_event->ino);
		size += sizeof(mmap_event->ino_generation);
		size += sizeof(mmap_event->prot);
		size += sizeof(mmap_event->flags);
		use_build_id = event->attr.build_id && mmap_event->build_id_size;
		if (use_build_id)
			misc |= PERF_RECORD_MISC_MMAP_BUILD_ID;
	}
	if (!(mmap_event->vma->vm_flags & VM_EXEC))
		misc |= PERF_RECORD_MISC_MMAP_DATA;

	perf_event_header__init(&mmap_event->event_id.header, &sample,
				type, misc, size, event);
	ret = perf_output_begin(&handle, &sample, event,
				mmap_event->event_id.header.size);
	if (ret)
		return;

	mmap_event->event_id.pid = perf_event_pid(event, current);
	mmap_event->event_id.tid = perf_event_tid(event, current);

	perf_output_put(&handle, mmap_event->event_id);

	if (event->attr.mmap2) {
		if (use_build_id) {
			u8 size[4] = { (u8) mmap_event->build_id_size, 0, 0, 0 };

			__output_copy(&handle, size, 4);
			__output_copy(&handle, mmap_event->build_id, BUILD_ID_SIZE_MAX);
		} else {
			perf_output_put(&handle, mmap_event->maj);
			perf_output_put(&handle, mmap_event->min);
			perf_output_put(&handle, mmap_event->ino);
			perf_output_put(&handle, mmap_event->ino_generation);
		}
		perf_output_put(&handle, mmap_event->prot);
		perf_output_put(&handle, mmap_event->flags);
	}

#ifdef __SAFE_C__
	__output_copy(&handle,
		      __unsafe_forge_bidi_indexable(const void *,
			mmap_event->file_name, mmap_event->file_size),
		      mmap_event->file_size);
#else
	__output_copy(&handle, mmap_event->file_name, mmap_event->file_size);
#endif

	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

__unsafe static void perf_event_mmap_event(struct perf_mmap_event *mmap_event)
{
	struct vm_area_struct *vma = mmap_event->vma;
	struct file *__safec_nullable file = safec_vma_file(vma);
	int maj = 0, min = 0;
	u64 ino = 0, gen = 0;
	u32 prot = 0, flags = 0;
	unsigned int size;
	char tmp[16];
	char *buf = NULL;
	char *name = NULL;
	const char *__safec_nullable cname = NULL;

	if (vma->vm_flags & VM_READ)
		prot |= PROT_READ;
	if (vma->vm_flags & VM_WRITE)
		prot |= PROT_WRITE;
	if (vma->vm_flags & VM_EXEC)
		prot |= PROT_EXEC;

	if (vma->vm_flags & VM_MAYSHARE)
		flags = MAP_SHARED;
	else
		flags = MAP_PRIVATE;

	if (vma->vm_flags & VM_LOCKED)
		flags |= MAP_LOCKED;
	if (vma_is_hugetlb(vma))
		flags |= MAP_HUGETLB;

	if (file) {
		const struct inode *inode;
		dev_t dev;

		buf = kmalloc(PATH_MAX, GFP_KERNEL);
		if (!buf) {
			cname = "//enomem";
			goto cpy_name;
		}
		/*
		 * d_path() works from the end of the rb backwards, so we
		 * need to add enough zero bytes after the string to handle
		 * the 64bit alignment we do later.
		 */
		name = d_path(file_user_path(file), buf, PATH_MAX - sizeof(u64));
		if (IS_ERR(name)) {
			cname = "//toolong";
			goto cpy_name;
		}
		inode = file_user_inode(vma->vm_file);
		dev = inode->i_sb->s_dev;
		ino = inode->i_ino;
		gen = inode->i_generation;
		maj = MAJOR(dev);
		min = MINOR(dev);

		goto got_name;
	} else {
		if (vma->vm_ops && vma->vm_ops->name)
#ifdef __SAFE_C__
		{
			const char *n = vma->vm_ops->name(vma);

			cname = n ? __null_terminated_to_indexable(n) : NULL;
		}
#else
			cname = vma->vm_ops->name(vma);
#endif
		if (!cname)
#ifdef __SAFE_C__
		{
			const char *n = arch_vma_name(vma);

			cname = n ? __null_terminated_to_indexable(n) : NULL;
		}
#else
			cname = arch_vma_name(vma);
#endif
		if (!cname) {
			if (vma_is_initial_heap(vma))
				cname = "[heap]";
			else if (vma_is_initial_stack(vma))
				cname = "[stack]";
			else
				cname = "//anon";
		}
	}

cpy_name:
#ifdef __SAFE_C__
	strscpy(tmp, __unsafe_forge_null_terminated(const char *, cname));
#else
	strscpy(tmp, cname);
#endif
	name = tmp;
got_name:
	/*
	 * Since our buffer works in 8 byte units we need to align our string
	 * size to a multiple of 8. However, we must guarantee the tail end is
	 * zero'd out to avoid leaking random bits to userspace.
	 */
#ifdef __SAFE_C__
	size = strlen(__unsafe_forge_null_terminated(const char *, name)) + 1;
#else
	size = strlen(name) + 1;
#endif
	while (!IS_ALIGNED(size, sizeof(u64)))
		name[size++] = '\0';

#ifdef __SAFE_C__
	mmap_event->file_name = __unsafe_forge_null_terminated(const char *, name);
#else
	mmap_event->file_name = name;
#endif
	mmap_event->file_size = size;
	mmap_event->maj = maj;
	mmap_event->min = min;
	mmap_event->ino = ino;
	mmap_event->ino_generation = gen;
	mmap_event->prot = prot;
	mmap_event->flags = flags;

	if (safec_atomic_read(&nr_build_id_events))
		build_id_parse_nofault(vma, mmap_event->build_id, &mmap_event->build_id_size);

	safec_sb_mmap(perf_event_mmap_output, mmap_event, NULL);

	kfree(buf);
}

/*
 * Check whether inode and address range match filter criteria.
 */
static bool perf_addr_filter_match(struct perf_addr_filter *filter,
				     struct file *file, unsigned long offset,
				     unsigned long size)
{
	/* d_inode(NULL) won't be equal to any mapped user-space file */
	if (!safec_filter_has_dentry(filter))
		return false;

	if (!safec_filter_dentry_inode_eq(filter, file))
		return false;

	if (filter->offset > offset + size)
		return false;

	if (filter->offset + filter->size < offset)
		return false;

	return true;
}

static bool perf_addr_filter_vma_adjust(struct perf_addr_filter *filter,
					struct vm_area_struct *vma,
					struct perf_addr_filter_range *fr)
{
	unsigned long vma_size = vma->vm_end - vma->vm_start;
	unsigned long off = vma_start_pgoff(vma) << PAGE_SHIFT;
	struct file *__safec_nullable file = safec_vma_file(vma);

	if (!file || !perf_addr_filter_match(filter, file, off, vma_size))
		return false;

	if (filter->offset < off) {
		fr->start = vma->vm_start;
		fr->size = min(vma_size, filter->size - (off - filter->offset));
	} else {
		fr->start = vma->vm_start + filter->offset - off;
		fr->size = min(vma->vm_end - fr->start, filter->size);
	}

	return true;
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct vm_area_struct *__safec_nullable
safec_perf_forge_vma(void *__safec_nullable data)
{
	return __unsafe_forge_single(struct vm_area_struct *, data);
}

__unsafe static __always_inline void
safec_perf_iterate_vma_adjust(struct perf_event_context *ctx,
			      struct vm_area_struct *vma,
			      perf_iterate_f fn)
{
	perf_iterate_ctx(ctx, fn, vma, true);
}

static void __perf_addr_filters_adjust(struct perf_event *event,
				       void *__safec_nullable data)
{
	struct perf_addr_filters_head *ifh = safec_event_filters(event);
	struct vm_area_struct *__safec_nullable vma = safec_perf_forge_vma(data);
	struct perf_addr_filter *filter;
	unsigned int restart = 0, count = 0;
	unsigned long flags;

	if (!vma || !safec_has_addr_filter(event))
		return;
#else
#define safec_perf_iterate_vma_adjust(ctx, vma, fn) perf_iterate_ctx(ctx, fn, vma, true)
static void __perf_addr_filters_adjust(struct perf_event *event, void *data)
{
	struct perf_addr_filters_head *ifh = safec_event_filters(event);
	struct vm_area_struct *vma = data;
	struct perf_addr_filter *filter;
	unsigned int restart = 0, count = 0;
	unsigned long flags;

	if (!safec_has_addr_filter(event))
		return;
#endif

	if (!safec_vma_file(vma))
		return;

	raw_spin_lock_irqsave(&ifh->lock, flags);
	safec_for_each_entry(safec_filter_list, filter, &ifh->list) {
		struct perf_addr_filter_range tmp = {};

		if (perf_addr_filter_vma_adjust(filter, vma, &tmp)) {
			*__safec_perf_addr_filter_range(event, count) = tmp;
			restart++;
		}

		count++;
	}

	if (restart)
		event->addr_filters_gen++;
	raw_spin_unlock_irqrestore(&ifh->lock, flags);

	if (restart)
		perf_event_stop(event, 1);
}

/*
 * Adjust all task's events' filters to the new vma
 */
static void perf_addr_filters_adjust(struct vm_area_struct *vma)
{
	struct perf_event_context *__safec_nullable ctx;

	/*
	 * Data tracing isn't supported yet and as such there is no need
	 * to keep track of anything that isn't related to executable code:
	 */
	if (!(vma->vm_flags & VM_EXEC))
		return;

	rcu_read_lock();
	ctx = safec_curr_task_ctx();
	if (ctx)
		safec_perf_iterate_vma_adjust(ctx, vma, __perf_addr_filters_adjust);
	rcu_read_unlock();
}

void perf_event_mmap(struct vm_area_struct *vma)
{
	struct perf_mmap_event mmap_event = {};

	if (!safec_atomic_read(&nr_mmap_events))
		return;

	mmap_event.vma = vma;
	mmap_event.event_id.start = vma->vm_start;
	mmap_event.event_id.len = vma->vm_end - vma->vm_start;
	mmap_event.event_id.pgoff = (u64)vma_start_pgoff(vma) << PAGE_SHIFT;

	perf_addr_filters_adjust(vma);
	perf_event_mmap_event(&mmap_event);
}

void perf_event_aux_event(struct perf_event *event, unsigned long head,
			  unsigned long size, u64 flags)
{
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	struct perf_aux_event {
		struct perf_event_header	header;
		u64				offset;
		u64				size;
		u64				flags;
	} rec = {
		.offset		= head,
		.size		= size,
		.flags		= flags,
	};
	int ret;

	perf_event_header__init(&rec.header, &sample,
				PERF_RECORD_AUX, /* misc= */ 0, sizeof(rec),
				event);
	ret = perf_output_begin(&handle, &sample, event, rec.header.size);

	if (ret)
		return;

	perf_output_put(&handle, rec);
	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

/*
 * Lost/dropped samples logging
 */
void perf_log_lost_samples(struct perf_event *event, u64 lost)
{
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	int ret;

	struct {
		struct perf_event_header	header;
		u64				lost;
	} lost_samples_event = {
		.lost		= lost,
	};

	perf_event_header__init(&lost_samples_event.header, &sample,
				PERF_RECORD_LOST_SAMPLES,
				/* misc= */ 0,
				sizeof(lost_samples_event),
				event);

	ret = perf_output_begin(&handle, &sample, event,
				lost_samples_event.header.size);
	if (ret)
		return;

	perf_output_put(&handle, lost_samples_event);
	perf_event__output_id_sample(event, &handle, &sample);
	perf_output_end(&handle);
}

/*
 * context_switch tracking
 */

struct perf_switch_event {
	struct task_struct	*_Unchecked task;
	struct task_struct	*_Unchecked next_prev;

	struct {
		struct perf_event_header	header;
		u32				next_prev_pid;
		u32				next_prev_tid;
	} event_id;
	bool			sched_in;
	bool			preempt;
};

static int perf_event_switch_match(struct perf_event *event)
{
	return event->attr.context_switch;
}

DEFINE_SAFEC_SB_CALL(safec_sb_switch, struct perf_switch_event)

static __always_inline void
safec_switch_event_fill_ids(struct perf_event *event,
			    struct perf_switch_event *se)
{
	__unsafe {
		se->event_id.next_prev_pid = perf_event_pid(event, se->next_prev);
		se->event_id.next_prev_tid = perf_event_tid(event, se->next_prev);
	}
}

static void perf_event_switch_output(struct perf_event *event,
				     void *__safec_nullable data)
{
	struct perf_switch_event *se = safec_sb_switch_arg(data);
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	u32 type;
	u16 misc;
	u16 size;
	int ret;

	if (!se || !perf_event_switch_match(event))
		return;

	/* Only CPU-wide events are allowed to see next/prev pid/tid */
	if (safec_ctx_task(safec_event_ctx(event))) {
		type = PERF_RECORD_SWITCH;
		size = sizeof(se->event_id.header);
	} else {
		type = PERF_RECORD_SWITCH_CPU_WIDE;
		size = sizeof(se->event_id);
		safec_switch_event_fill_ids(event, se);
	}
	misc = se->sched_in ? 0 : PERF_RECORD_MISC_SWITCH_OUT;
	if (se->preempt)
		misc |= PERF_RECORD_MISC_SWITCH_OUT_PREEMPT;

	perf_event_header__init(&se->event_id.header, &sample,
				type, misc, size, event);

	ret = perf_output_begin(&handle, &sample, event, se->event_id.header.size);
	if (ret)
		return;

	if (safec_ctx_task(safec_event_ctx(event)))
		perf_output_put(&handle, se->event_id.header);
	else
		perf_output_put(&handle, se->event_id);

	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

static void perf_event_switch(struct task_struct *task,
			      struct task_struct *next_prev, bool sched_in)
{
	struct perf_switch_event switch_event = {};

	/* N.B. caller checks nr_switch_events != 0 */

	switch_event.task      = task;
	switch_event.next_prev = next_prev;
	switch_event.sched_in  = sched_in;
	switch_event.preempt   = !sched_in && task_is_runnable(task);

	safec_sb_switch(perf_event_switch_output, &switch_event, NULL);
}

/*
 * IRQ throttle logging
 */

static void perf_log_throttle(struct perf_event *event, int enable)
{
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	int ret;

	struct {
		struct perf_event_header	header;
		u64				time;
		u64				id;
		u64				stream_id;
	} throttle_event = {
		.time		= perf_event_clock(event),
		.id		= primary_event_id(event),
		.stream_id	= event->id,
	};

	perf_event_header__init(&throttle_event.header, &sample,
				enable ? PERF_RECORD_UNTHROTTLE
				: PERF_RECORD_THROTTLE,
				/* misc= */ 0,
				sizeof(throttle_event),
				event);

	ret = perf_output_begin(&handle, &sample, event,
				throttle_event.header.size);
	if (ret)
		return;

	perf_output_put(&handle, throttle_event);
	perf_event__output_id_sample(event, &handle, &sample);
	perf_output_end(&handle);
}

/*
 * ksymbol register/unregister tracking
 */

struct perf_ksymbol_event {
	const char	*_Unchecked name;
	int		name_len;
	struct {
		struct perf_event_header        header;
		u64				addr;
		u32				len;
		u16				ksym_type;
		u16				flags;
	} event_id;
};

static int perf_event_ksymbol_match(struct perf_event *event)
{
	return event->attr.ksymbol;
}

DEFINE_SAFEC_SB_CALL(safec_sb_ksymbol, struct perf_ksymbol_event)

__unsafe static __always_inline void
safec_output_copy_ksymbol_name(struct perf_output_handle *handle,
			       struct perf_ksymbol_event *ksymbol_event)
{
#ifdef __SAFE_C__
	__output_copy(handle,
		      __unsafe_forge_bidi_indexable(const void *,
			ksymbol_event->name, ksymbol_event->name_len),
		      ksymbol_event->name_len);
#else
	__output_copy(handle, ksymbol_event->name, ksymbol_event->name_len);
#endif
}

__unsafe static __always_inline void
safec_ksymbol_set_name(struct perf_ksymbol_event *ksymbol_event, char *name)
{
#ifdef __SAFE_C__
	ksymbol_event->name = __unsafe_forge_null_terminated(const char *, name);
#else
	ksymbol_event->name = name;
#endif
}

static void perf_event_ksymbol_output(struct perf_event *event,
				      void *__safec_nullable data)
{
	struct perf_ksymbol_event *ksymbol_event = safec_sb_ksymbol_arg(data);
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	int ret;
	u16 size;

	if (!ksymbol_event || !perf_event_ksymbol_match(event))
		return;
	size = sizeof(ksymbol_event->event_id) + ksymbol_event->name_len;

	perf_event_header__init(&ksymbol_event->event_id.header, &sample,
				PERF_RECORD_KSYMBOL, /* misc= */ 0, size,
				event);
	ret = perf_output_begin(&handle, &sample, event,
				ksymbol_event->event_id.header.size);
	if (ret)
		return;

	perf_output_put(&handle, ksymbol_event->event_id);
	safec_output_copy_ksymbol_name(&handle, ksymbol_event);
	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

void perf_event_ksymbol(u16 ksym_type, u64 addr, u32 len, bool unregister,
			const char *sym)
{
	struct perf_ksymbol_event ksymbol_event;
	char name[KSYM_NAME_LEN];
	u16 flags = 0;
	int name_len;

	if (!safec_atomic_read(&nr_ksymbol_events))
		return;

	if (ksym_type >= PERF_RECORD_KSYMBOL_TYPE_MAX ||
	    ksym_type == PERF_RECORD_KSYMBOL_TYPE_UNKNOWN)
		goto err;

	strscpy(name, sym);
	name_len = strlen(name) + 1;
	while (!IS_ALIGNED(name_len, sizeof(u64)))
		name[name_len++] = '\0';
	BUILD_BUG_ON(KSYM_NAME_LEN % sizeof(u64));

	if (unregister)
		flags |= PERF_RECORD_KSYMBOL_FLAGS_UNREGISTER;

	ksymbol_event.name_len = name_len;
	ksymbol_event.event_id.addr = addr;
	ksymbol_event.event_id.len = len;
	ksymbol_event.event_id.ksym_type = ksym_type;
	ksymbol_event.event_id.flags = flags;
	safec_ksymbol_set_name(&ksymbol_event, name);

	safec_sb_ksymbol(perf_event_ksymbol_output, &ksymbol_event, NULL);
	return;
err:
	WARN_ONCE(1, "%s: Invalid KSYMBOL type 0x%x\n",
		  (const char *__safec_null_terminated)__func__, ksym_type);
}

/*
 * bpf program load/unload tracking
 */

struct perf_bpf_event {
	struct bpf_prog	*_Unchecked prog;
	struct {
		struct perf_event_header        header;
		u16				type;
		u16				flags;
		u32				id;
		u8				tag[BPF_TAG_SIZE];
	} event_id;
};

static int perf_event_bpf_match(struct perf_event *event)
{
	return event->attr.bpf_event;
}

DEFINE_SAFEC_SB_CALL(safec_sb_bpf, struct perf_bpf_event)

static void perf_event_bpf_output(struct perf_event *event,
				  void *__safec_nullable data)
{
	struct perf_bpf_event *bpf_event = safec_sb_bpf_arg(data);
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	int ret;

	if (!bpf_event || !perf_event_bpf_match(event))
		return;

	perf_event_header__init(&bpf_event->event_id.header, &sample,
				PERF_RECORD_BPF_EVENT,
				/* misc= */ 0,
				sizeof(bpf_event->event_id),
				event);
	ret = perf_output_begin(&handle, &sample, event,
				bpf_event->event_id.header.size);
	if (ret)
		return;

	perf_output_put(&handle, bpf_event->event_id);
	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

__unsafe static __always_inline u32 safec_bpf_prog_id(const struct bpf_prog *prog)
{
	return prog->aux->id;
}

__unsafe static void perf_event_bpf_emit_ksymbols(struct bpf_prog *prog,
						 enum perf_bpf_event_type type)
{
	bool unregister = type == PERF_BPF_EVENT_PROG_UNLOAD;
	int i;

#ifdef __SAFE_C__
	struct bpf_prog *__single *__bidi_indexable funcs;

	perf_event_ksymbol(PERF_RECORD_KSYMBOL_TYPE_BPF,
			   (u64)(unsigned long)prog->bpf_func,
			   prog->jited_len, unregister,
			   __unsafe_forge_null_terminated(const char *,
							  prog->aux->ksym.name));

	funcs = __unsafe_forge_bidi_indexable(
		struct bpf_prog *__single *, prog->aux->func,
		(size_t)prog->aux->func_cnt * sizeof(*funcs));
	for (i = 1; i < prog->aux->func_cnt; i++) {
		struct bpf_prog *subprog = funcs[i];

		perf_event_ksymbol(
			PERF_RECORD_KSYMBOL_TYPE_BPF,
			(u64)(unsigned long)subprog->bpf_func,
			subprog->jited_len, unregister,
			__unsafe_forge_null_terminated(const char *,
						       subprog->aux->ksym.name));
	}
#else
	perf_event_ksymbol(PERF_RECORD_KSYMBOL_TYPE_BPF,
			   (u64)(unsigned long)prog->bpf_func,
			   prog->jited_len, unregister,
			   prog->aux->ksym.name);

	for (i = 1; i < prog->aux->func_cnt; i++) {
		struct bpf_prog *subprog = prog->aux->func[i];

		perf_event_ksymbol(
			PERF_RECORD_KSYMBOL_TYPE_BPF,
			(u64)(unsigned long)subprog->bpf_func,
			subprog->jited_len, unregister,
			subprog->aux->ksym.name);
	}
#endif
}

void perf_event_bpf_event(struct bpf_prog *prog,
			  enum perf_bpf_event_type type,
			  u16 flags)
{
	struct perf_bpf_event bpf_event = {};

	switch (type) {
	case PERF_BPF_EVENT_PROG_LOAD:
	case PERF_BPF_EVENT_PROG_UNLOAD:
		if (safec_atomic_read(&nr_ksymbol_events))
			perf_event_bpf_emit_ksymbols(prog, type);
		break;
	default:
		return;
	}

	if (!safec_atomic_read(&nr_bpf_events))
		return;

	bpf_event.prog = prog;
	bpf_event.event_id.type = type;
	bpf_event.event_id.flags = flags;
	bpf_event.event_id.id = safec_bpf_prog_id(prog);

	BUILD_BUG_ON(BPF_TAG_SIZE % sizeof(u64));

	memcpy(bpf_event.event_id.tag, prog->tag, BPF_TAG_SIZE);
	safec_sb_bpf(perf_event_bpf_output, &bpf_event, NULL);
}

struct perf_callchain_deferred_event {
	struct unwind_stacktrace *_Unchecked trace;
	struct {
		struct perf_event_header	header;
		u64				cookie;
	} event;
};

DEFINE_SAFEC_SB_CALL(safec_sb_deferred, struct perf_callchain_deferred_event)

static __always_inline u64
safec_deferred_trace_nr(const struct perf_callchain_deferred_event *ev)
{
	__unsafe {
		return ev->trace->nr;
	}
}

__unsafe static __always_inline void
safec_output_deferred_entries(struct perf_output_handle *handle,
			      struct perf_callchain_deferred_event *ev, u64 nr)
{
#ifdef __SAFE_C__
	unsigned long *__bidi_indexable entries = __unsafe_forge_bidi_indexable(
		unsigned long *, ev->trace->entries, nr * sizeof(unsigned long));

	for (u64 i = 0; i < nr; i++) {
		u64 entry = entries[i];

		perf_output_put(handle, entry);
	}
#else
	for (u64 i = 0; i < nr; i++) {
		u64 entry = ev->trace->entries[i];

		perf_output_put(handle, entry);
	}
#endif
}

static void perf_callchain_deferred_output(struct perf_event *event,
					   void *__safec_nullable data)
{
	struct perf_callchain_deferred_event *deferred_event = safec_sb_deferred_arg(data);
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	u64 nr;
	u16 size, id_size, max_payload;
	int ret;

	if (!deferred_event || !event->attr.defer_output)
		return;
	nr = safec_deferred_trace_nr(deferred_event);

	id_size = event->attr.sample_id_all ? event->id_header_size : 0;
	max_payload = round_down(U16_MAX - sizeof(deferred_event->event) -
				 sizeof(u64) - id_size, sizeof(u64));
	nr = min_t(u64, nr, max_payload / sizeof(u64));
	size = sizeof(deferred_event->event) + sizeof(u64) + nr * sizeof(u64);

	/* XXX do we really need sample_id_all for this ??? */
	perf_event_header__init(&deferred_event->event.header, &sample,
				PERF_RECORD_CALLCHAIN_DEFERRED,
				PERF_RECORD_MISC_USER,
				size,
				event);

	ret = perf_output_begin(&handle, &sample, event,
				deferred_event->event.header.size);
	if (ret)
		return;

	perf_output_put(&handle, deferred_event->event);
	perf_output_put(&handle, nr);
	safec_output_deferred_entries(&handle, deferred_event, nr);
	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

static void perf_unwind_deferred_callback(struct unwind_work *work,
					 struct unwind_stacktrace *trace, u64 cookie)
{
	struct perf_callchain_deferred_event deferred_event = {
		.trace = trace,
		.event = {
			.cookie = cookie,
		},
	};

	safec_sb_deferred(perf_callchain_deferred_output, &deferred_event, NULL);
}

struct perf_text_poke_event {
	const void		*_Unchecked old_bytes;
	const void		*_Unchecked new_bytes;
	u16			tot;
	u16			pad;
	u16			old_len;
	u16			new_len;

	struct {
		struct perf_event_header	header;

		u64				addr;
	} event_id;
};

static int perf_event_text_poke_match(struct perf_event *event)
{
	return event->attr.text_poke;
}

DEFINE_SAFEC_SB_CALL(safec_sb_text_poke, struct perf_text_poke_event)

static void perf_event_text_poke_output(struct perf_event *event,
					void *__safec_nullable data)
{
	struct perf_text_poke_event *text_poke_event = safec_sb_text_poke_arg(data);
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	u16 size;
	u64 padding = 0;
	int ret;

	if (!text_poke_event || !perf_event_text_poke_match(event))
		return;
	size = sizeof(text_poke_event->event_id) + text_poke_event->tot + text_poke_event->pad;

	perf_event_header__init(&text_poke_event->event_id.header, &sample,
				PERF_RECORD_TEXT_POKE,
				PERF_RECORD_MISC_KERNEL,
				size,
				event);

	ret = perf_output_begin(&handle, &sample, event,
				text_poke_event->event_id.header.size);
	if (ret)
		return;

	perf_output_put(&handle, text_poke_event->event_id);
	perf_output_put(&handle, text_poke_event->old_len);
	perf_output_put(&handle, text_poke_event->new_len);

	__unsafe {
		__output_copy(&handle, text_poke_event->old_bytes,
			      text_poke_event->old_len);
		__output_copy(&handle, text_poke_event->new_bytes,
			      text_poke_event->new_len);
	}

	if (text_poke_event->pad)
		__output_copy(&handle, &padding, text_poke_event->pad);

	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

void perf_event_text_poke(const void *addr, const void *old_bytes,
			  size_t old_len, const void *new_bytes, size_t new_len)
{
	struct perf_text_poke_event text_poke_event = {};
	size_t tot, pad;

	if (!safec_atomic_read(&nr_text_poke_events))
		return;

	tot  = sizeof(text_poke_event.old_len) + old_len;
	tot += sizeof(text_poke_event.new_len) + new_len;
	pad  = ALIGN(tot, sizeof(u64)) - tot;

	text_poke_event.old_bytes = old_bytes;
	text_poke_event.new_bytes = new_bytes;
	text_poke_event.tot = tot;
	text_poke_event.pad = pad;
	text_poke_event.old_len = old_len;
	text_poke_event.new_len = new_len;
	text_poke_event.event_id.addr = (unsigned long)addr;

	safec_sb_text_poke(perf_event_text_poke_output, &text_poke_event, NULL);
}

void perf_event_itrace_started(struct perf_event *event)
{
	WRITE_ONCE(event->attach_state, event->attach_state | PERF_ATTACH_ITRACE);
}
EXPORT_SYMBOL_GPL(perf_event_itrace_started);

static void perf_log_itrace_start(struct perf_event *event)
{
	struct perf_event *__safec_nullable parent;
	struct pmu *__safec_nullable pmu;
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	struct perf_aux_event {
		struct perf_event_header        header;
		u32				pid;
		u32				tid;
	} rec;
	int ret;

	parent = safec_event_parent(event);
	if (parent)
		event = parent;

	pmu = safec_event_pmu(event);
	if (!pmu || !(pmu->capabilities & PERF_PMU_CAP_ITRACE) ||
	    event->attach_state & PERF_ATTACH_ITRACE)
		return;

	rec.pid	= safec_current_event_pid(event);
	rec.tid	= safec_current_event_tid(event);

	perf_event_header__init(&rec.header, &sample,
				PERF_RECORD_ITRACE_START, /* misc= */ 0, sizeof(rec),
				event);
	ret = perf_output_begin(&handle, &sample, event, rec.header.size);

	if (ret)
		return;

	perf_output_put(&handle, rec);
	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}

void perf_report_aux_output_id(struct perf_event *event, u64 hw_id)
{
	struct perf_event *__safec_nullable parent;
	struct perf_output_handle handle;
	struct perf_sample_data sample;
	struct perf_aux_event {
		struct perf_event_header        header;
		u64				hw_id;
	} rec;
	int ret;

	parent = safec_event_parent(event);
	if (parent)
		event = parent;

	rec.hw_id = hw_id;
	perf_event_header__init(&rec.header, &sample,
				PERF_RECORD_AUX_OUTPUT_HW_ID, /* misc= */ 0,
				sizeof(rec), event);
	ret = perf_output_begin(&handle, &sample, event, rec.header.size);

	if (ret)
		return;

	perf_output_put(&handle, rec);
	perf_event__output_id_sample(event, &handle, &sample);

	perf_output_end(&handle);
}
EXPORT_SYMBOL_GPL(perf_report_aux_output_id);

/*
 * @period is the period of the interval that just ended. PMU drivers
 * re-arm the counter before calling perf_event_overflow(), which sets
 * hwc->last_period to the period of the next interval, so the overflow
 * path passes the sample's period instead.
 */
static int
__perf_event_account_interrupt(struct perf_event *event, int throttle,
			       u64 period)
{
	struct hw_perf_event *hwc = &event->hw;
	int ret = 0;
	u64 seq;

	seq = safec_read_throttled_seq();
	if (seq != hwc->interrupts_seq) {
		hwc->interrupts_seq = seq;
		hwc->interrupts = 1;
	} else {
		hwc->interrupts++;
	}

	if (unlikely(throttle && hwc->interrupts >= max_samples_per_tick)) {
		safec_inc_throttled_count();
		tick_dep_set_cpu(smp_processor_id(), TICK_DEP_BIT_PERF_EVENTS);
		perf_event_throttle_group(event);
		ret = 1;
	}

	if (event->attr.freq) {
		u64 now = perf_clock();
		hwc = &event->hw;
		s64 delta = now - hwc->freq_time_stamp;

		hwc->freq_time_stamp = now;

		if (delta > 0 && delta < 2*TICK_NSEC)
			perf_adjust_period(event, delta, period, true);
	}

	return ret;
}

int perf_event_account_interrupt(struct perf_event *event)
{
	return __perf_event_account_interrupt(event, 1, event->hw.last_period);
}

static inline bool sample_is_allowed(struct perf_event *event, struct pt_regs *regs)
{
	/*
	 * Due to interrupt latency (AKA "skid"), we may enter the
	 * kernel before taking an overflow, even if the PMU is only
	 * counting user events.
	 */
	if (event->attr.exclude_kernel && !user_mode(regs))
		return false;

	return true;
}

#ifdef CONFIG_BPF_SYSCALL
static int bpf_overflow_handler(struct perf_event *event,
				struct perf_sample_data *data,
				struct pt_regs *regs)
{
	struct bpf_perf_event_data_kern ctx = {
		.data = data,
		.event = event,
	};
	struct bpf_prog *prog;
	int ret = 0;

	ctx.regs = perf_arch_bpf_user_pt_regs(regs);
	if (unlikely(__this_cpu_inc_return(bpf_prog_active) != 1))
		goto out;
	rcu_read_lock();
	prog = READ_ONCE(event->prog);
	if (prog) {
		perf_prepare_sample(data, event, regs);
		/* bpf_perf_event_data::addr is readable without PERF_SAMPLE_ADDR */
		if (!(data->sample_flags & PERF_SAMPLE_ADDR))
			data->addr = 0;
		ret = bpf_prog_run(prog, &ctx);
	}
	rcu_read_unlock();
out:
	__this_cpu_dec(bpf_prog_active);

	return ret;
}

static inline int perf_event_set_bpf_handler(struct perf_event *event,
					     struct bpf_prog *prog,
					     u64 bpf_cookie)
{
	if (event->overflow_handler_context)
		/* hw breakpoint or kernel counter */
		return -EINVAL;

	if (event->prog)
		return -EEXIST;

	if (prog->type != BPF_PROG_TYPE_PERF_EVENT)
		return -EINVAL;

	if (event->attr.precise_ip &&
	    prog->call_get_stack &&
	    (!(event->attr.sample_type & PERF_SAMPLE_CALLCHAIN) ||
	     event->attr.exclude_callchain_kernel ||
	     event->attr.exclude_callchain_user)) {
		/*
		 * On perf_event with precise_ip, calling bpf_get_stack()
		 * may trigger unwinder warnings and occasional crashes.
		 * bpf_get_[stack|stackid] works around this issue by using
		 * callchain attached to perf_sample_data. If the
		 * perf_event does not full (kernel and user) callchain
		 * attached to perf_sample_data, do not allow attaching BPF
		 * program that calls bpf_get_[stack|stackid].
		 */
		return -EPROTO;
	}

	event->prog = prog;
	event->bpf_cookie = bpf_cookie;
	return 0;
}

static inline void perf_event_free_bpf_handler(struct perf_event *event)
{
	struct bpf_prog *prog = event->prog;

	if (!prog)
		return;

	event->prog = NULL;
	bpf_prog_put(prog);
}
#else
static inline int bpf_overflow_handler(struct perf_event *event,
				       struct perf_sample_data *data,
				       struct pt_regs *regs)
{
	return 1;
}

static inline int perf_event_set_bpf_handler(struct perf_event *event,
					     struct bpf_prog *prog,
					     u64 bpf_cookie)
{
	return -EOPNOTSUPP;
}

static inline void perf_event_free_bpf_handler(struct perf_event *event)
{
}
#endif

/*
 * Generic event overflow handling, sampling.
 */

static int __perf_event_overflow(struct perf_event *event,
				 int throttle, struct perf_sample_data *data,
				 struct pt_regs *regs)
{
	struct bpf_prog *__safec_nullable prog;
	int events = atomic_read(&event->event_limit);
	int ret = 0;

	/*
	 * Non-sampling counters might still use the PMI to fold short
	 * hardware counters, ignore those.
	 */
	if (unlikely(!safec_is_sampling_event(event)))
		return 0;

	ret = __perf_event_account_interrupt(event, throttle, data->period);

	if (event->attr.aux_pause)
		safec_event_aux_pause(event, true);

	prog = safec_event_prog(event);
	if (prog && prog->type == BPF_PROG_TYPE_PERF_EVENT &&
	    !bpf_overflow_handler(event, data, regs))
		goto out;

	/*
	 * XXX event_limit might not quite work as expected on inherited
	 * events
	 */

	event->pending_kill = POLL_IN;
	if (events && atomic_dec_and_test(&event->event_limit)) {
		ret = 1;
		event->pending_kill = POLL_HUP;
		perf_event_disable_inatomic(event);
		safec_event_pmu_stop_op(event, 0);
	}

	if (event->attr.sigtrap) {
		/*
		 * The desired behaviour of sigtrap vs invalid samples is a bit
		 * tricky; on the one hand, one should not loose the SIGTRAP if
		 * it is the first event, on the other hand, we should also not
		 * trigger the WARN or override the data address.
		 */
		bool valid_sample = sample_is_allowed(event, regs);
		unsigned int pending_id = 1;
		enum task_work_notify_mode notify_mode;

		if (regs)
			pending_id = safec_hash_regs_ip(regs);

		notify_mode = in_nmi() ? TWA_NMI_CURRENT : TWA_RESUME;

		/*
		 * Software events can nest and attempt this recursively;
		 * claim the pending_work before task_work_add() recurses.
		 */
		if (cmpxchg_local(&event->pending_work, 0, 1) == 0) {
			safec_perf_sigtrap_queue_work(event, pending_id,
						      notify_mode, valid_sample,
						      data);
		} else if (event->attr.exclude_kernel && valid_sample) {
			/*
			 * Should not be able to return to user space without
			 * consuming pending_work; with exceptions:
			 *
			 *  1. Where !exclude_kernel, events can overflow again
			 *     in the kernel without returning to user space.
			 *
			 *  2. Events that can overflow again before the IRQ-
			 *     work without user space progress (e.g. hrtimer).
			 *     To approximate progress (with false negatives),
			 *     check 32-bit hash of the current IP.
			 */
			WARN_ON_ONCE(event->pending_work != pending_id);
		}
	}

	safec_call_overflow_handler(event, data, regs);

	if (safec_has_fasync(event) && event->pending_kill) {
		event->pending_wakeup = 1;
		irq_work_queue(&event->pending_irq);
	}
out:
	if (event->attr.aux_resume)
		safec_event_aux_pause(event, false);

	return ret;
}

int perf_event_overflow(struct perf_event *event,
			struct perf_sample_data *data,
			struct pt_regs *regs)
{
	/*
	 * Entry point from hardware PMI, interrupts should be disabled here.
	 * This serializes us against perf_event_remove_from_context() in
	 * things like perf_event_release_kernel().
	 */
	lockdep_assert_irqs_disabled();

	return __perf_event_overflow(event, 1, data, regs);
}

/*
 * Generic software event infrastructure
 */

struct swevent_htable {
	struct swevent_hlist		*_Unchecked __safec_nullable swevent_hlist;
	struct mutex			hlist_mutex;
	int				hlist_refcount;
};
static DEFINE_PER_CPU(struct swevent_htable, swevent_htable);

/*
 * We directly increment event->count and keep a second value in
 * event->hw.period_left to count intervals. This period event
 * is kept in the range [-sample_period, 0] so that we can use the
 * sign as trigger.
 */

u64 perf_swevent_set_period(struct perf_event *event)
{
	struct hw_perf_event *hwc = &event->hw;
	u64 period = hwc->last_period;
	u64 nr, offset;
	s64 old, val;

	hwc->last_period = hwc->sample_period;

	__unsafe {
		old = local64_read(&hwc->period_left);
	}
	do {
		bool updated;

		val = old;
		if (val < 0)
			return 0;

		nr = div64_u64(period + val, period);
		offset = nr * period;
		val -= offset;
		__unsafe {
			updated = local64_try_cmpxchg(&hwc->period_left, &old, val);
		}
		if (updated)
			break;
	} while (1);

	return nr;
}

static void perf_swevent_overflow(struct perf_event *event, u64 overflow,
				    struct perf_sample_data *data,
				    struct pt_regs *regs)
{
	struct hw_perf_event *hwc = &event->hw;
	int throttle = 0;

	if (!overflow)
		overflow = perf_swevent_set_period(event);

	hwc = &event->hw;
	if (hwc->interrupts == MAX_INTERRUPTS)
		return;

	for (; overflow; overflow--) {
		if (__perf_event_overflow(event, throttle,
					    data, regs)) {
			/*
			 * We inhibit the overflow from happening when
			 * hwc->interrupts == MAX_INTERRUPTS.
			 */
			break;
		}
		throttle = 1;
	}
}

static void perf_swevent_event(struct perf_event *event, u64 nr,
			       struct perf_sample_data *data,
			       struct pt_regs *regs)
{
	struct hw_perf_event *hwc = &event->hw;

	/*
	 * This is:
	 *   - software		preempt
	 *   - tracepoint	preempt
	 *   -   tp_target_task	irq (ctx->lock)
	 *   - uprobes		preempt/irq
	 *   - kprobes		preempt/irq
	 *   - hw_breakpoint	irq
	 *
	 * Any of these are sufficient to hold off RCU and thus ensure @event
	 * exists.
	 */
	lockdep_assert_preemption_disabled();
	local64_add(nr, &event->count);

	if (!regs)
		return;

	if (!safec_is_sampling_event(event))
		return;

	unsigned long flags;

	/*
	 * Serialize against event_function_call() IPIs like normal overflow
	 * event handling. Specifically, must not allow
	 * perf_event_release_kernel() -> perf_remove_from_context() to make
	 * progress and 'release' the event from under us.
	 */
	local_irq_save(flags);
	if (event->state != PERF_EVENT_STATE_ACTIVE)
		goto out_unlock;

	if ((event->attr.sample_type & PERF_SAMPLE_PERIOD) && !event->attr.freq) {
		data->period = nr;
		perf_swevent_overflow(event, 1, data, regs);
		goto out_unlock;
	} else
		data->period = event->hw.last_period;

	if (nr == 1 && hwc->sample_period == 1 && !event->attr.freq) {
		perf_swevent_overflow(event, 1, data, regs);
		goto out_unlock;
	}

	bool is_neg;

	__unsafe {
		is_neg = local64_add_negative(nr, &hwc->period_left);
	}
	if (is_neg)
		goto out_unlock;

	perf_swevent_overflow(event, 0, data, regs);
out_unlock:
	local_irq_restore(flags);
}

int perf_exclude_event(struct perf_event *event, struct pt_regs *regs)
{
	if (event->hw.state & PERF_HES_STOPPED)
		return 1;

	if (regs) {
		if (event->attr.exclude_user && user_mode(regs))
			return 1;

		if (event->attr.exclude_kernel && !user_mode(regs))
			return 1;
	}

	return 0;
}

static int perf_swevent_match(struct perf_event *event,
				enum perf_type_id type,
				u32 event_id,
				struct pt_regs *regs)
{
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);

	if (!pmu || !perf_pmu_enabled(pmu))
		return 0;

	if (event->attr.type != type)
		return 0;

	if (event->attr.config != event_id)
		return 0;

	if (perf_exclude_event(event, regs))
		return 0;

	return 1;
}

static inline u64 swevent_hash(u64 type, u32 event_id)
{
	u64 val = event_id | (type << 32);

	return hash_64(val, SWEVENT_HLIST_BITS);
}

static inline struct hlist_head *
__find_swevent_head(struct swevent_hlist *hlist, u64 type, u32 event_id)
{
	u64 hash = swevent_hash(type, event_id);

	return &hlist->heads[hash];
}

/* For the read side: events when they trigger */
__unsafe static inline struct hlist_head *__safec_nullable
find_swevent_head_rcu(struct swevent_htable *swhash, u64 type, u32 event_id)
{
	struct swevent_hlist *hlist;

	hlist = rcu_dereference(swhash->swevent_hlist);
	if (!hlist)
		return NULL;

	return __find_swevent_head(hlist, type, event_id);
}

/* For the event head insertion and removal in the hlist */
__unsafe static inline struct hlist_head *__safec_nullable
find_swevent_head(struct swevent_htable *swhash, struct perf_event *event)
{
	struct swevent_hlist *hlist;
	u32 event_id = event->attr.config;
	u64 type = event->attr.type;

	/*
	 * Event scheduling is always serialized against hlist allocation
	 * and release. Which makes the protected version suitable here.
	 * The context lock guarantees that.
	 */
	hlist = rcu_dereference_protected(swhash->swevent_hlist,
					  lockdep_is_held(&event->ctx->lock));
	if (!hlist)
		return NULL;

	return __find_swevent_head(hlist, type, event_id);
}

__unsafe static void
safec_do_perf_sw_event_rcu(enum perf_type_id type, u32 event_id,
			   u64 nr, struct pt_regs *regs, u64 addr)
{
	struct swevent_htable *swhash = this_cpu_ptr(&swevent_htable);
	struct perf_sample_data data;
	struct perf_event *event;
	struct hlist_head *head;

	rcu_read_lock();
	head = find_swevent_head_rcu(swhash, type, event_id);
	if (!head)
		goto end;

	hlist_for_each_entry_rcu(event, head, hlist_entry) {
		if (perf_swevent_match(event, type, event_id, regs)) {
			perf_sample_data_init(&data, addr, 0);
			perf_swevent_event(event, nr, &data, regs);
		}
	}
end:
	rcu_read_unlock();
}

static void do_perf_sw_event(enum perf_type_id type, u32 event_id,
				    u64 nr, struct pt_regs *regs, u64 addr)
{
	safec_do_perf_sw_event_rcu(type, event_id, nr, regs, addr);
}

DEFINE_PER_CPU(struct pt_regs, __perf_regs[4]);

int perf_swevent_get_recursion_context(void)
{
	return safec_current_get_recursion_context();
}
EXPORT_SYMBOL_GPL(perf_swevent_get_recursion_context);

void perf_swevent_put_recursion_context(int rctx)
{
	safec_current_put_recursion_context(rctx);
}

void ___perf_sw_event(u32 event_id, u64 nr, struct pt_regs *regs, u64 addr)
{
	if (WARN_ON_ONCE(!regs))
		return;

	do_perf_sw_event(PERF_TYPE_SOFTWARE, event_id, nr, regs, addr);
}

void __perf_sw_event(u32 event_id, u64 nr, struct pt_regs *regs, u64 addr)
{
	int rctx;

	preempt_disable_notrace();
	rctx = perf_swevent_get_recursion_context();
	if (unlikely(rctx < 0))
		goto fail;

	___perf_sw_event(event_id, nr, regs, addr);

	perf_swevent_put_recursion_context(rctx);
fail:
	safec_preempt_enable_notrace();
}

static void perf_swevent_read(struct perf_event *event)
{
}

__unsafe static int safec_swevent_add_to_hlist(struct perf_event *event)
{
	struct swevent_htable *swhash = this_cpu_ptr(&swevent_htable);
	struct hlist_head *head = find_swevent_head(swhash, event);

	if (!head) {
		WARN_ON_ONCE(1);
		return -EINVAL;
	}

	hlist_add_head_rcu(&event->hlist_entry, head);
	return 0;
}

static int perf_swevent_add(struct perf_event *event, int flags)
{
	struct hw_perf_event *hwc = &event->hw;

	if (safec_is_sampling_event(event)) {
		hwc->last_period = hwc->sample_period;
		perf_swevent_set_period(event);
	}

	hwc = &event->hw;
	hwc->state = !(flags & PERF_EF_START);

	if (safec_swevent_add_to_hlist(event))
		return -EINVAL;

	perf_event_update_userpage(event);

	return 0;
}

static void perf_swevent_del(struct perf_event *event, int flags)
{
	hlist_del_rcu(&event->hlist_entry);
}

static void perf_swevent_start(struct perf_event *event, int flags)
{
	event->hw.state = 0;
}

static void perf_swevent_stop(struct perf_event *event, int flags)
{
	event->hw.state = PERF_HES_STOPPED;
}

/* Deref the hlist from the update side */
__unsafe static inline struct swevent_hlist *__safec_nullable
swevent_hlist_deref(struct swevent_htable *swhash)
{
	return rcu_dereference_protected(swhash->swevent_hlist,
					 lockdep_is_held(&swhash->hlist_mutex));
}

__unsafe static int
safec_swevent_hlist_alloc(struct swevent_htable *swhash, int node)
{
	struct swevent_hlist *hlist;

	if (swevent_hlist_deref(swhash))
		return 0;

	hlist = (node == NUMA_NO_NODE) ?
		kzalloc_obj(*hlist) :
		kzalloc_node(sizeof(*hlist), GFP_KERNEL, node);
	if (!hlist)
		return -ENOMEM;

	rcu_assign_pointer(swhash->swevent_hlist, hlist);
	return 0;
}

__unsafe static void swevent_hlist_release(struct swevent_htable *swhash)
{
	struct swevent_hlist *__safec_nullable hlist = swevent_hlist_deref(swhash);

	if (!hlist)
		return;

	RCU_INIT_POINTER(swhash->swevent_hlist, NULL);
	kfree_rcu(hlist, rcu_head);
}

__unsafe static void swevent_hlist_put_cpu(int cpu)
{
	struct swevent_htable *swhash = &per_cpu(swevent_htable, cpu);

	mutex_lock(&swhash->hlist_mutex);

	if (!--swhash->hlist_refcount)
		swevent_hlist_release(swhash);

	mutex_unlock(&swhash->hlist_mutex);
}

static void swevent_hlist_put(void)
{
	int cpu;

	for_each_possible_cpu(cpu)
		swevent_hlist_put_cpu(cpu);
}

__unsafe static int safec_swevent_hlist_get_cpu(int cpu, bool online)
{
	struct swevent_htable *swhash = &per_cpu(swevent_htable, cpu);
	int err = 0;

	mutex_lock(&swhash->hlist_mutex);
	if (online) {
		err = safec_swevent_hlist_alloc(swhash, NUMA_NO_NODE);
		if (err)
			goto exit;
	}
	swhash->hlist_refcount++;
exit:
	mutex_unlock(&swhash->hlist_mutex);

	return err;
}

static int swevent_hlist_get_cpu(int cpu)
{
	bool online;

	perf_online_lock_acquire();
	online = cpumask_test_cpu(cpu, perf_online_mask);
	perf_online_lock_release();

	return safec_swevent_hlist_get_cpu(cpu, online);
}

static int swevent_hlist_get(void)
{
	int err, cpu, failed_cpu;

	pmus_lock_acquire();
	for_each_possible_cpu(cpu) {
		err = swevent_hlist_get_cpu(cpu);
		if (err) {
			failed_cpu = cpu;
			goto fail;
		}
	}
	pmus_lock_release();
	return 0;
fail:
	for_each_possible_cpu(cpu) {
		if (cpu == failed_cpu)
			break;
		swevent_hlist_put_cpu(cpu);
	}
	pmus_lock_release();
	return err;
}

struct static_key perf_swevent_enabled[PERF_COUNT_SW_MAX];

static void sw_perf_event_destroy(struct perf_event *event)
{
	u64 event_id = event->attr.config;

	WARN_ON(safec_event_parent(event));

	static_key_slow_dec(&perf_swevent_enabled[event_id]);
	swevent_hlist_put();
}

__unsafe static struct pmu perf_cpu_clock; /* fwd declaration */
__unsafe static struct pmu perf_task_clock;

static int perf_swevent_init(struct perf_event *event)
{
	u64 event_id = event->attr.config;

	if (event->attr.type != PERF_TYPE_SOFTWARE)
		return -ENOENT;

	/*
	 * no branch sampling for software events
	 */
	if (safec_has_branch_stack(event))
		return -EOPNOTSUPP;

	switch (event_id) {
	case PERF_COUNT_SW_CPU_CLOCK:
		event->attr.type = perf_cpu_clock.type;
		return -ENOENT;
	case PERF_COUNT_SW_TASK_CLOCK:
		event->attr.type = perf_task_clock.type;
		return -ENOENT;

	default:
		break;
	}

	if (event_id >= PERF_COUNT_SW_MAX)
		return -ENOENT;

	if (!safec_event_parent(event)) {
		int err;

		err = swevent_hlist_get();
		if (err)
			return err;

		static_key_slow_inc(&perf_swevent_enabled[event_id]);
		safec_event_set_destroy(event, sw_perf_event_destroy);
	}

	return 0;
}

__unsafe static struct pmu perf_swevent = {
	.task_ctx_nr	= perf_sw_context,

	.capabilities	= PERF_PMU_CAP_NO_NMI,

	.event_init	= perf_swevent_init,
	.add		= perf_swevent_add,
	.del		= perf_swevent_del,
	.start		= perf_swevent_start,
	.stop		= perf_swevent_stop,
	.read		= perf_swevent_read,
};

#ifdef CONFIG_EVENT_TRACING

static void tp_perf_event_destroy(struct perf_event *event)
{
	perf_trace_destroy(event);
}

static int perf_tp_event_init(struct perf_event *event)
{
	int err;

	if (event->attr.type != PERF_TYPE_TRACEPOINT)
		return -ENOENT;

	/*
	 * no branch sampling for tracepoint events
	 */
	if (has_branch_stack(event))
		return -EOPNOTSUPP;

	err = perf_trace_init(event);
	if (err)
		return err;

	event->destroy = tp_perf_event_destroy;

	return 0;
}

static struct pmu perf_tracepoint = {
	.task_ctx_nr	= perf_sw_context,

	.event_init	= perf_tp_event_init,
	.add		= perf_trace_add,
	.del		= perf_trace_del,
	.start		= perf_swevent_start,
	.stop		= perf_swevent_stop,
	.read		= perf_swevent_read,
};

static int perf_tp_filter_match(struct perf_event *event,
				struct perf_raw_record *raw)
{
	void *record = raw->frag.data;

	/* only top level events have filters set */
	if (event->parent)
		event = event->parent;

	if (likely(!event->filter) || filter_match_preds(event->filter, record))
		return 1;
	return 0;
}

static int perf_tp_event_match(struct perf_event *event,
				struct perf_raw_record *raw,
				struct pt_regs *regs)
{
	if (!perf_pmu_enabled(event->pmu))
		return 0;

	if (event->hw.state & PERF_HES_STOPPED)
		return 0;
	/*
	 * If exclude_kernel, only trace user-space tracepoints (uprobes)
	 */
	if (event->attr.exclude_kernel && !user_mode(regs))
		return 0;

	if (!perf_tp_filter_match(event, raw))
		return 0;

	return 1;
}

void perf_trace_run_bpf_submit(void *raw_data, int size, int rctx,
			       struct trace_event_call *call, u64 count,
			       struct pt_regs *regs, struct hlist_head *head,
			       struct task_struct *task)
{
	if (bpf_prog_array_valid(call)) {
		*(struct pt_regs **)raw_data = regs;
		if (!trace_call_bpf(call, raw_data) || hlist_empty(head)) {
			perf_swevent_put_recursion_context(rctx);
			return;
		}
	}
	perf_tp_event(call->event.type, count, raw_data, size, regs, head,
		      rctx, task);
}
EXPORT_SYMBOL_GPL(perf_trace_run_bpf_submit);

static void __perf_tp_event_target_task(u64 count, void *record,
					struct pt_regs *regs,
					struct perf_sample_data *data,
					struct perf_raw_record *raw,
					struct perf_event *event)
{
	struct trace_entry *entry = record;

	if (event->attr.config != entry->type)
		return;
	/* Cannot deliver synchronous signal to other task. */
	if (event->attr.sigtrap)
		return;
	if (perf_tp_event_match(event, raw, regs)) {
		perf_sample_data_init(data, 0, 0);
		perf_sample_save_raw_data(data, event, raw);
		perf_swevent_event(event, count, data, regs);
	}
}

static void perf_tp_event_target_task(u64 count, void *record,
				      struct pt_regs *regs,
				      struct perf_sample_data *data,
				      struct perf_raw_record *raw,
				      struct perf_event_context *ctx)
{
	unsigned int cpu = smp_processor_id();
	struct pmu *pmu = &perf_tracepoint;
	struct perf_event *event, *sibling;

	perf_event_groups_for_cpu_pmu(event, &ctx->pinned_groups, cpu, pmu) {
		__perf_tp_event_target_task(count, record, regs, data, raw, event);
		for_each_sibling_event(sibling, event)
			__perf_tp_event_target_task(count, record, regs, data, raw, sibling);
	}

	perf_event_groups_for_cpu_pmu(event, &ctx->flexible_groups, cpu, pmu) {
		__perf_tp_event_target_task(count, record, regs, data, raw, event);
		for_each_sibling_event(sibling, event)
			__perf_tp_event_target_task(count, record, regs, data, raw, sibling);
	}
}

void perf_tp_event(u16 event_type, u64 count, void *record, int entry_size,
		   struct pt_regs *regs, struct hlist_head *head, int rctx,
		   struct task_struct *task)
{
	struct perf_sample_data data;
	struct perf_event *event;

	/*
	 * Per being a tracepoint, this runs with preemption disabled.
	 */
	lockdep_assert_preemption_disabled();

	struct perf_raw_record raw = {
		.frag = {
			.size = entry_size,
			.data = record,
		},
	};

	perf_trace_buf_update(record, event_type);

	hlist_for_each_entry_rcu(event, head, hlist_entry) {
		if (perf_tp_event_match(event, &raw, regs)) {
			/*
			 * Here use the same on-stack perf_sample_data,
			 * some members in data are event-specific and
			 * need to be re-computed for different sweveents.
			 * Re-initialize data->sample_flags safely to avoid
			 * the problem that next event skips preparing data
			 * because data->sample_flags is set.
			 */
			perf_sample_data_init(&data, 0, 0);
			perf_sample_save_raw_data(&data, event, &raw);
			perf_swevent_event(event, count, &data, regs);
		}
	}

	/*
	 * If we got specified a target task, also iterate its context and
	 * deliver this event there too.
	 */
	if (task && task != current) {
		struct perf_event_context *ctx;

		rcu_read_lock();
		ctx = rcu_dereference(task->perf_event_ctxp);
		if (!ctx)
			goto unlock;

		raw_spin_lock(&ctx->lock);
		perf_tp_event_target_task(count, record, regs, &data, &raw, ctx);
		raw_spin_unlock(&ctx->lock);
unlock:
		rcu_read_unlock();
	}

	perf_swevent_put_recursion_context(rctx);
}
EXPORT_SYMBOL_GPL(perf_tp_event);

#if defined(CONFIG_KPROBE_EVENTS) || defined(CONFIG_UPROBE_EVENTS)
/*
 * Flags in config, used by dynamic PMU kprobe and uprobe
 * The flags should match following PMU_FORMAT_ATTR().
 *
 * PERF_PROBE_CONFIG_IS_RETPROBE if set, create kretprobe/uretprobe
 *                               if not set, create kprobe/uprobe
 *
 * The following values specify a reference counter (or semaphore in the
 * terminology of tools like dtrace, systemtap, etc.) Userspace Statically
 * Defined Tracepoints (USDT). Currently, we use 40 bit for the offset.
 *
 * PERF_UPROBE_REF_CTR_OFFSET_BITS	# of bits in config as th offset
 * PERF_UPROBE_REF_CTR_OFFSET_SHIFT	# of bits to shift left
 */
enum perf_probe_config {
	PERF_PROBE_CONFIG_IS_RETPROBE = 1U << 0,  /* [k,u]retprobe */
	PERF_UPROBE_REF_CTR_OFFSET_BITS = 32,
	PERF_UPROBE_REF_CTR_OFFSET_SHIFT = 64 - PERF_UPROBE_REF_CTR_OFFSET_BITS,
};

PMU_FORMAT_ATTR(retprobe, "config:0");
#endif

#ifdef CONFIG_KPROBE_EVENTS
static struct attribute *kprobe_attrs[] = {
	&format_attr_retprobe.attr,
	NULL,
};

static struct attribute_group kprobe_format_group = {
	.name = "format",
	.attrs = kprobe_attrs,
};

static const struct attribute_group *kprobe_attr_groups[] = {
	&kprobe_format_group,
	NULL,
};

static int perf_kprobe_event_init(struct perf_event *event);
static struct pmu perf_kprobe = {
	.task_ctx_nr	= perf_sw_context,
	.event_init	= perf_kprobe_event_init,
	.add		= perf_trace_add,
	.del		= perf_trace_del,
	.start		= perf_swevent_start,
	.stop		= perf_swevent_stop,
	.read		= perf_swevent_read,
	.attr_groups	= kprobe_attr_groups,
};

static int perf_kprobe_event_init(struct perf_event *event)
{
	int err;
	bool is_retprobe;

	if (event->attr.type != perf_kprobe.type)
		return -ENOENT;

	if (!perfmon_capable())
		return -EACCES;

	/*
	 * no branch sampling for probe events
	 */
	if (has_branch_stack(event))
		return -EOPNOTSUPP;

	is_retprobe = event->attr.config & PERF_PROBE_CONFIG_IS_RETPROBE;
	err = perf_kprobe_init(event, is_retprobe);
	if (err)
		return err;

	event->destroy = perf_kprobe_destroy;

	return 0;
}
#endif /* CONFIG_KPROBE_EVENTS */

#ifdef CONFIG_UPROBE_EVENTS
PMU_FORMAT_ATTR(ref_ctr_offset, "config:32-63");

static struct attribute *uprobe_attrs[] = {
	&format_attr_retprobe.attr,
	&format_attr_ref_ctr_offset.attr,
	NULL,
};

static struct attribute_group uprobe_format_group = {
	.name = "format",
	.attrs = uprobe_attrs,
};

static const struct attribute_group *uprobe_attr_groups[] = {
	&uprobe_format_group,
	NULL,
};

static int perf_uprobe_event_init(struct perf_event *event);
static struct pmu perf_uprobe = {
	.task_ctx_nr	= perf_sw_context,
	.event_init	= perf_uprobe_event_init,
	.add		= perf_trace_add,
	.del		= perf_trace_del,
	.start		= perf_swevent_start,
	.stop		= perf_swevent_stop,
	.read		= perf_swevent_read,
	.attr_groups	= uprobe_attr_groups,
};

static int perf_uprobe_event_init(struct perf_event *event)
{
	int err;
	unsigned long ref_ctr_offset;
	bool is_retprobe;

	if (event->attr.type != perf_uprobe.type)
		return -ENOENT;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;

	/*
	 * no branch sampling for probe events
	 */
	if (has_branch_stack(event))
		return -EOPNOTSUPP;

	is_retprobe = event->attr.config & PERF_PROBE_CONFIG_IS_RETPROBE;
	ref_ctr_offset = event->attr.config >> PERF_UPROBE_REF_CTR_OFFSET_SHIFT;
	err = perf_uprobe_init(event, ref_ctr_offset, is_retprobe);
	if (err)
		return err;

	event->destroy = perf_uprobe_destroy;

	return 0;
}
#endif /* CONFIG_UPROBE_EVENTS */

static inline void perf_tp_register(void)
{
	perf_pmu_register(&perf_tracepoint, "tracepoint", PERF_TYPE_TRACEPOINT);
#ifdef CONFIG_KPROBE_EVENTS
	perf_pmu_register(&perf_kprobe, "kprobe", -1);
#endif
#ifdef CONFIG_UPROBE_EVENTS
	perf_pmu_register(&perf_uprobe, "uprobe", -1);
#endif
}

static void perf_event_free_filter(struct perf_event *event)
{
	ftrace_profile_free_filter(event);
}

/*
 * returns true if the event is a tracepoint, or a kprobe/upprobe created
 * with perf_event_open()
 */
static inline bool perf_event_is_tracing(struct perf_event *event)
{
	if (event->pmu == &perf_tracepoint)
		return true;
#ifdef CONFIG_KPROBE_EVENTS
	if (event->pmu == &perf_kprobe)
		return true;
#endif
#ifdef CONFIG_UPROBE_EVENTS
	if (event->pmu == &perf_uprobe)
		return true;
#endif
	return false;
}

static int __perf_event_set_bpf_prog(struct perf_event *event,
				     struct bpf_prog *prog,
				     u64 bpf_cookie)
{
	bool is_kprobe, is_uprobe, is_tracepoint, is_syscall_tp;

	if (event->state <= PERF_EVENT_STATE_REVOKED)
		return -ENODEV;

	if (!perf_event_is_tracing(event))
		return perf_event_set_bpf_handler(event, prog, bpf_cookie);

	is_kprobe = event->tp_event->flags & TRACE_EVENT_FL_KPROBE;
	is_uprobe = event->tp_event->flags & TRACE_EVENT_FL_UPROBE;
	is_tracepoint = event->tp_event->flags & TRACE_EVENT_FL_TRACEPOINT;
	is_syscall_tp = is_syscall_trace_event(event->tp_event);
	if (!is_kprobe && !is_uprobe && !is_tracepoint && !is_syscall_tp)
		/* bpf programs can only be attached to u/kprobe or tracepoint */
		return -EINVAL;

	if (((is_kprobe || is_uprobe) && prog->type != BPF_PROG_TYPE_KPROBE) ||
	    (is_tracepoint && prog->type != BPF_PROG_TYPE_TRACEPOINT) ||
	    (is_syscall_tp && prog->type != BPF_PROG_TYPE_TRACEPOINT))
		return -EINVAL;

	if (prog->type == BPF_PROG_TYPE_KPROBE && prog->sleepable && !is_uprobe)
		/* only uprobe programs are allowed to be sleepable */
		return -EINVAL;

	if (prog->type == BPF_PROG_TYPE_TRACEPOINT && prog->sleepable) {
		/*
		 * Sleepable tracepoint programs can only attach to faultable
		 * tracepoints. Currently only syscall tracepoints are faultable.
		 */
		if (!is_syscall_tp)
			return -EINVAL;
	}

	/* Kprobe override only works for kprobes, not uprobes. */
	if (prog->kprobe_override && !is_kprobe)
		return -EINVAL;

	/* Writing to context allowed only for uprobes. */
	if (prog->aux->kprobe_write_ctx && !is_uprobe)
		return -EINVAL;

	if (is_tracepoint || is_syscall_tp) {
		int off = trace_event_get_offsets(event->tp_event);

		if (prog->aux->max_ctx_offset > off)
			return -EACCES;
	}

	return perf_event_attach_bpf_prog(event, prog, bpf_cookie);
}

int perf_event_set_bpf_prog(struct perf_event *event,
			    struct bpf_prog *prog,
			    u64 bpf_cookie)
{
	struct perf_event_context *ctx;
	int ret;

	ctx = perf_event_ctx_lock(event);
	ret = __perf_event_set_bpf_prog(event, prog, bpf_cookie);
	perf_event_ctx_unlock(event, ctx);

	return ret;
}

void perf_event_free_bpf_prog(struct perf_event *event)
{
	if (!event->prog)
		return;

	if (!perf_event_is_tracing(event)) {
		perf_event_free_bpf_handler(event);
		return;
	}
	perf_event_detach_bpf_prog(event);
}

#else

static inline void perf_tp_register(void)
{
}

static void perf_event_free_filter(struct perf_event *event)
{
}

static int __perf_event_set_bpf_prog(struct perf_event *event,
				     struct bpf_prog *prog,
				     u64 bpf_cookie)
{
	return -ENOENT;
}

int perf_event_set_bpf_prog(struct perf_event *event,
			    struct bpf_prog *prog,
			    u64 bpf_cookie)
{
	return -ENOENT;
}

void perf_event_free_bpf_prog(struct perf_event *event)
{
}
#endif /* CONFIG_EVENT_TRACING */

#ifdef CONFIG_HAVE_HW_BREAKPOINT
void perf_bp_event(struct perf_event *bp, void *data)
{
	struct perf_sample_data sample;
	struct pt_regs *__single regs = safec_forge_pt_regs(data);

	/*
	 * Exception context, will have interrupts disabled.
	 */
	lockdep_assert_irqs_disabled();

	safec_perf_sample_data_init(&sample, bp->attr.bp_addr, 0);

	if (!bp->hw.state && !perf_exclude_event(bp, regs))
		perf_swevent_event(bp, 1, &sample, regs);
}
#endif

/*
 * Allocate a new address filter
 */
__unsafe static __always_inline struct perf_addr_filter *__safec_nullable
safec_add_new_addr_filter(struct list_head *filters, int node)
{
	struct perf_addr_filter *filter;

	filter = kzalloc_node(sizeof(*filter), GFP_KERNEL, node);
	if (!filter)
		return NULL;

	INIT_LIST_HEAD(&filter->entry);
	list_add_tail(&filter->entry, filters);

	return filter;
}

static struct perf_addr_filter *__safec_nullable
perf_addr_filter_new(struct list_head *filters, struct perf_event *event)
{
	int node = cpu_to_node(event->cpu == -1 ? 0 : event->cpu);

	return safec_add_new_addr_filter(filters, node);
}

static void free_filters_list(struct list_head *filters)
{
	struct perf_addr_filter *filter;

	while ((filter = safec_filter_list_pop(filters))) {
		path_put(&filter->path);
		safec_kfree_filter(filter);
	}
}

/*
 * Free existing address filters and optionally install new ones
 */
static void perf_addr_filters_splice(struct perf_event *event,
				     struct list_head *head)
{
	unsigned long flags;
	LIST_HEAD(list);

	if (!safec_has_addr_filter(event))
		return;

	/* don't bother with children, they don't have their own filters */
	if (safec_event_parent(event))
		return;

	raw_spin_lock_irqsave(&event->addr_filters.lock, flags);

	list_splice_init(&event->addr_filters.list, &list);
	if (head)
		list_splice(head, &event->addr_filters.list);

	raw_spin_unlock_irqrestore(&event->addr_filters.lock, flags);

	free_filters_list(&list);
}

static void perf_free_addr_filters(struct perf_event *event)
{
	/*
	 * Used during free paths, there is no concurrency.
	 */
	if (list_empty(&event->addr_filters.list))
		return;

	perf_addr_filters_splice(event, NULL);
}

/*
 * Scan through mm's vmas and see if one of them matches the
 * @filter; if so, adjust filter's address range.
 * Called with mm::mmap_lock down for reading.
 */
__unsafe static void perf_addr_filter_apply(struct perf_addr_filter *filter,
					    struct mm_struct *mm,
					    struct perf_addr_filter_range *fr)
{
	struct vm_area_struct *vma;
	VMA_ITERATOR(vmi, mm, 0);

	for_each_vma(vmi, vma) {
		if (!vma->vm_file)
			continue;

		if (perf_addr_filter_vma_adjust(filter, vma, fr))
			return;
	}
}

/*
 * Update event's address range filters based on the
 * task's existing mappings, if any.
 */
static void perf_event_addr_filters_apply(struct perf_event *event)
{
	struct perf_addr_filters_head *ifh;
	struct task_struct *__safec_nullable task = safec_ctx_task_read(safec_event_ctx(event));
	struct perf_addr_filter *filter;
#ifdef __SAFE_C__
	struct mm_struct *_Owned __safec_nullable mm = 0;
#else
	struct mm_struct *_Owned mm = NULL;
#endif
	unsigned int count = 0;
	unsigned long flags;

	/*
	 * We may observe TASK_TOMBSTONE, which means that the event tear-down
	 * will stop on the parent's child_mutex that our caller is also holding
	 */
	if (__safec_perf_is_task_tombstone(task))
		return;

	if (safec_event_has_file_filters(event)) {
		if (task)
			mm = safec_get_task_mm(task);
		if (!mm)
			goto restart;

		mmap_read_lock(mm);
	}

	ifh = safec_event_filters(event);
	raw_spin_lock_irqsave(&ifh->lock, flags);
	safec_for_each_entry(safec_filter_list, filter, &ifh->list) {
		if (safec_filter_has_dentry(filter) && mm) {
			/*
			 * Adjust base offset if the filter is associated to a
			 * binary that needs to be mapped:
			 */
			struct perf_addr_filter_range tmp = {};

			perf_addr_filter_apply(filter, mm, &tmp);
			*__safec_perf_addr_filter_range(event, count) = tmp;
		} else {
			u64 foff = filter->offset, fsize = filter->size;
			struct perf_addr_filter_range *fr =
				__safec_perf_addr_filter_range(event, count);

			fr->start = foff;
			fr->size  = fsize;
		}

		count++;
	}

	event->addr_filters_gen++;
	raw_spin_unlock_irqrestore(&ifh->lock, flags);

	if (mm) {
		mmap_read_unlock(mm);

		safec_mmput(mm);
	}

restart:
	perf_event_stop(event, 1);
}

/*
 * Address range filtering: limiting the data to certain
 * instruction address ranges. Filters are ioctl()ed to us from
 * userspace as ascii strings.
 *
 * Filter string format:
 *
 * ACTION RANGE_SPEC
 * where ACTION is one of the
 *  * "filter": limit the trace to this region
 *  * "start": start tracing from this address
 *  * "stop": stop tracing at this address/region;
 * RANGE_SPEC is
 *  * for kernel addresses: <start address>[/<size>]
 *  * for object files:     <start address>[/<size>]@</path/to/object/file>
 *
 * if <size> is not specified or is zero, the range is treated as a single
 * address; not valid for ACTION=="filter".
 */
enum {
	IF_ACT_NONE = -1,
	IF_ACT_FILTER,
	IF_ACT_START,
	IF_ACT_STOP,
	IF_SRC_FILE,
	IF_SRC_KERNEL,
	IF_SRC_FILEADDR,
	IF_SRC_KERNELADDR,
};

enum {
	IF_STATE_ACTION = 0,
	IF_STATE_SOURCE,
	IF_STATE_END,
};

static const match_table_t if_tokens = {
	{ IF_ACT_FILTER,	"filter" },
	{ IF_ACT_START,		"start" },
	{ IF_ACT_STOP,		"stop" },
	{ IF_SRC_FILE,		"%u/%u@%s" },
	{ IF_SRC_KERNEL,	"%u/%u" },
	{ IF_SRC_FILEADDR,	"%u@%s" },
	{ IF_SRC_KERNELADDR,	"%u" },
	{ IF_ACT_NONE,		NULL },
};

/*
 * Address filter string parser
 */
static int
perf_event_parse_addr_filter(struct perf_event *event, char *fstr,
			     struct list_head *filters)
{
	struct perf_addr_filter *__safec_nullable filter = NULL;
	char *_Owned __safec_nullable orig = NULL;
	char *_Owned __safec_nullable filename = NULL;
	char *__bidi_indexable cursor;
	char *start;
	substring_t args[MAX_OPT_ARGS];
	int state = IF_STATE_ACTION, token;
	unsigned int kernel = 0;
	int ret = -EINVAL;

	orig = safec_kstrdup_unchecked(fstr);
	if (!orig)
		return -ENOMEM;
	cursor = safec_cstr_to_bidi(orig);

	while (cursor) {
		static const enum perf_addr_filter_action_t actions[] = {
			[IF_ACT_FILTER]	= PERF_ADDR_FILTER_ACTION_FILTER,
			[IF_ACT_START]	= PERF_ADDR_FILTER_ACTION_START,
			[IF_ACT_STOP]	= PERF_ADDR_FILTER_ACTION_STOP,
		};
		char *end = cursor;

		start = cursor;
		while (*end && *end != ' ' && *end != ',' && *end != '\n')
			end++;
		if (*end) {
			*end++ = '\0';
			cursor = end;
		} else {
			cursor = NULL;
		}
		ret = -EINVAL;

		if (!*start)
			continue;

		/* filter definition begins */
		if (state == IF_STATE_ACTION) {
			filter = perf_addr_filter_new(filters, event);
			if (!filter)
				goto fail;
		}
		if (!filter)
			goto fail;

		token = safec_match_token(start, if_tokens, args);
		switch (token) {
		case IF_ACT_FILTER:
		case IF_ACT_START:
		case IF_ACT_STOP:
			if (state != IF_STATE_ACTION)
				goto fail;

			filter->action = actions[token];
			state = IF_STATE_SOURCE;
			break;

		case IF_SRC_KERNELADDR:
		case IF_SRC_KERNEL:
			kernel = 1;
			fallthrough;

		case IF_SRC_FILEADDR:
		case IF_SRC_FILE:
			if (state != IF_STATE_SOURCE)
				goto fail;

			safec_substring_zero_end(&args[0]);
			ret = safec_substring_kstrtoul(&args[0], &filter->offset);
			if (ret)
				goto fail;

			if (token == IF_SRC_KERNEL || token == IF_SRC_FILE) {
				safec_substring_zero_end(&args[1]);
				ret = safec_substring_kstrtoul(&args[1], &filter->size);
				if (ret)
					goto fail;
			}

			if (token == IF_SRC_FILE || token == IF_SRC_FILEADDR) {
				int fpos = token == IF_SRC_FILE ? 2 : 1;

				safec_kfree_cstr(filename);
				filename = safec_match_strdup_owned(&args[fpos]);
				if (!filename) {
					ret = -ENOMEM;
					goto fail;
				}
			}

			state = IF_STATE_END;
			break;

		default:
			goto fail;
		}

		/*
		 * Filter definition is fully parsed, validate and install it.
		 * Make sure that it doesn't contradict itself or the event's
		 * attribute.
		 */
		if (state == IF_STATE_END) {
			ret = -EINVAL;

			/*
			 * ACTION "filter" must have a non-zero length region
			 * specified.
			 */
			if (filter->action == PERF_ADDR_FILTER_ACTION_FILTER &&
			    !filter->size)
				goto fail;

			if (!kernel) {
				if (!filename)
					goto fail;

				/*
				 * For now, we only support file-based filters
				 * in per-task events; doing so for CPU-wide
				 * events requires additional context switching
				 * trickery, since same object code will be
				 * mapped at different virtual addresses in
				 * different processes.
				 */
				ret = -EOPNOTSUPP;
				if (!safec_ctx_task(safec_event_ctx(event)))
					goto fail;

				/* look up the path and grab its inode */
				ret = safec_kern_path(filename, LOOKUP_FOLLOW,
						      &filter->path);
				if (ret)
					goto fail;

				ret = -EINVAL;
				if (!safec_filter_is_reg_file(filter))
					goto fail;

				event->addr_filters.nr_file_filters++;
			}

			/* ready to consume more filters */
			safec_kfree_cstr(filename);
			filename = NULL;
			state = IF_STATE_ACTION;
			filter = NULL;
			kernel = 0;
		}
	}

	if (state != IF_STATE_ACTION)
		goto fail;

	safec_kfree_cstr(filename);
	safec_kfree_cstr(orig);

	return 0;

fail:
	safec_kfree_cstr(filename);
	free_filters_list(filters);
	safec_kfree_cstr(orig);

	return ret;
}

static int
perf_event_set_addr_filter(struct perf_event *event, char *filter_str)
{
	LIST_HEAD(filters);
	int ret;

	/*
	 * Since this is called in perf_ioctl() path, we're already holding
	 * ctx::mutex.
	 */
	lockdep_assert_held(&safec_event_ctx(event)->mutex);

	if (WARN_ON_ONCE(safec_event_parent(event)))
		return -EINVAL;

	ret = perf_event_parse_addr_filter(event, filter_str, &filters);
	if (ret)
		goto fail_clear_files;

	ret = safec_event_pmu_addr_filters_validate(event, &filters);
	if (ret)
		goto fail_free_filters;

	/* remove existing filters, if any */
	perf_addr_filters_splice(event, &filters);

	/* install new filters */
	perf_event_for_each_child(event, perf_event_addr_filters_apply);

	return ret;

fail_free_filters:
	free_filters_list(&filters);

fail_clear_files:
	event->addr_filters.nr_file_filters = 0;

	return ret;
}

static int perf_event_set_filter(struct perf_event *event, void __user *arg)
{
	int ret = -EINVAL;
	char *filter_str;

	filter_str = safec_strndup_user(arg, PAGE_SIZE);
	if (IS_ERR(filter_str))
		return PTR_ERR(filter_str);

#ifdef CONFIG_EVENT_TRACING
	if (perf_event_is_tracing(event)) {
		struct perf_event_context *ctx = safec_event_ctx(event);

		/*
		 * Beware, here be dragons!!
		 *
		 * the tracepoint muck will deadlock against ctx->mutex, but
		 * the tracepoint stuff does not actually need it. So
		 * temporarily drop ctx->mutex. As per perf_event_ctx_lock() we
		 * already have a reference on ctx.
		 *
		 * This can result in event getting moved to a different ctx,
		 * but that does not affect the tracepoint state.
		 */
		mutex_unlock(&ctx->mutex);
		ret = ftrace_profile_set_filter(event, event->attr.config, filter_str);
		mutex_lock(&ctx->mutex);
	} else
#endif
	if (safec_has_addr_filter(event))
		ret = perf_event_set_addr_filter(event, filter_str);

	kfree(filter_str);
	return ret;
}

/*
 * hrtimer based swevent callback
 */

static enum hrtimer_restart perf_swevent_hrtimer(struct hrtimer *hrtimer)
{
	enum hrtimer_restart ret = HRTIMER_RESTART;
	struct perf_sample_data data;
	struct pt_regs *regs;
	struct perf_event *event;
	u64 period;

	event = safec_hrtimer_to_event(hrtimer);

	if (event->state != PERF_EVENT_STATE_ACTIVE ||
	    event->hw.state & PERF_HES_STOPPED)
		return HRTIMER_NORESTART;

	safec_event_pmu_read_op(event);

	safec_perf_sample_data_init(&data, 0, event->hw.last_period);
	regs = get_irq_regs();

	if (regs && !perf_exclude_event(event, regs)) {
		if (!(event->attr.exclude_idle && safec_current_is_idle()))
			if (perf_event_overflow(event, &data, regs))
				ret = HRTIMER_NORESTART;
	}

	period = max_t(u64, 10000, event->hw.sample_period);
	hrtimer_forward_now(hrtimer, ns_to_ktime(period));

	return ret;
}

static void perf_swevent_start_hrtimer(struct perf_event *event)
{
	struct hw_perf_event *hwc = &event->hw;
	s64 period;

	if (!safec_is_sampling_event(event))
		return;

	__unsafe {
		period = local64_read(&hwc->period_left);
	}
	if (period) {
		if (period < 0)
			period = 10000;

		__unsafe {
			local64_set(&event->hw.period_left, 0);
		}
	} else {
		period = max_t(u64, 10000, hwc->sample_period);
	}
	__unsafe {
		hrtimer_start(&hwc->hrtimer, ns_to_ktime(period),
			      HRTIMER_MODE_REL_PINNED_HARD);
	}
}

static void perf_swevent_cancel_hrtimer(struct perf_event *event)
{
	struct hw_perf_event *hwc = &event->hw;

	/*
	 * Careful: this function can be triggered in the hrtimer handler,
	 * for cpu-clock events, so hrtimer_cancel() would cause a
	 * deadlock.
	 *
	 * So use hrtimer_try_to_cancel() to try to stop the hrtimer,
	 * and the cpu-clock handler also sets the PERF_HES_STOPPED flag,
	 * which guarantees that perf_swevent_hrtimer() will stop the
	 * hrtimer once it sees the PERF_HES_STOPPED flag.
	 */
	if (safec_is_sampling_event(event) && (hwc->interrupts != MAX_INTERRUPTS)) {
#ifdef __SAFE_C__
		ktime_t remaining;

		__unsafe {
			remaining = hrtimer_get_remaining(&hwc->hrtimer);
			local64_set(&hwc->period_left, ktime_to_ns(remaining));

			hrtimer_try_to_cancel(&hwc->hrtimer);
		}
#else
		ktime_t remaining = hrtimer_get_remaining(&hwc->hrtimer);
		local64_set(&hwc->period_left, ktime_to_ns(remaining));

		hrtimer_try_to_cancel(&hwc->hrtimer);
#endif
	}
}

static void perf_swevent_destroy_hrtimer(struct perf_event *event)
{
	__unsafe {
		hrtimer_cancel(&event->hw.hrtimer);
	}
}

static void perf_swevent_init_hrtimer(struct perf_event *event)
{
	struct hw_perf_event *hwc = &event->hw;

	if (!safec_is_sampling_event(event))
		return;

	__unsafe {
		hrtimer_setup(&hwc->hrtimer, perf_swevent_hrtimer, CLOCK_MONOTONIC,
			      HRTIMER_MODE_REL_HARD);
	}
	safec_event_set_destroy(event, perf_swevent_destroy_hrtimer);

	hwc = &event->hw;
	/*
	 * Since hrtimers have a fixed rate, we can do a static freq->period
	 * mapping and avoid the whole period adjust feedback stuff.
	 */
	if (event->attr.freq) {
		long freq = event->attr.sample_freq;

		event->attr.sample_period = NSEC_PER_SEC / freq;
		hwc->sample_period = event->attr.sample_period;
		__unsafe {
			local64_set(&hwc->period_left, hwc->sample_period);
		}
		hwc->last_period = hwc->sample_period;
		event->attr.freq = 0;
	}
}

/*
 * Software event: cpu wall time clock
 */

static void cpu_clock_event_update(struct perf_event *event)
{
	s64 prev;
	u64 now;

	now = local_clock();
	prev = local64_xchg(&event->hw.prev_count, now);
	local64_add(now - prev, &event->count);
}

static void cpu_clock_event_start(struct perf_event *event, int flags)
{
	event->hw.state = 0;
	local64_set(&event->hw.prev_count, local_clock());
	perf_swevent_start_hrtimer(event);
}

static void cpu_clock_event_stop(struct perf_event *event, int flags)
{
	event->hw.state = PERF_HES_STOPPED;
	perf_swevent_cancel_hrtimer(event);
	if (flags & PERF_EF_UPDATE)
		cpu_clock_event_update(event);
}

static int cpu_clock_event_add(struct perf_event *event, int flags)
{
	if (flags & PERF_EF_START)
		cpu_clock_event_start(event, flags);
	perf_event_update_userpage(event);

	return 0;
}

static void cpu_clock_event_del(struct perf_event *event, int flags)
{
	cpu_clock_event_stop(event, PERF_EF_UPDATE);
}

static void cpu_clock_event_read(struct perf_event *event)
{
	cpu_clock_event_update(event);
}

static int cpu_clock_event_init(struct perf_event *event)
{
	if (event->attr.type != perf_cpu_clock.type)
		return -ENOENT;

	if (event->attr.config != PERF_COUNT_SW_CPU_CLOCK)
		return -ENOENT;

	/*
	 * no branch sampling for software events
	 */
	if (safec_has_branch_stack(event))
		return -EOPNOTSUPP;

	perf_swevent_init_hrtimer(event);

	return 0;
}

__unsafe static struct pmu perf_cpu_clock = {
	.task_ctx_nr	= perf_sw_context,

	.capabilities	= PERF_PMU_CAP_NO_NMI,
#ifndef __SAFE_C__
	.dev		= PMU_NULL_DEV,
#endif

	.event_init	= cpu_clock_event_init,
	.add		= cpu_clock_event_add,
	.del		= cpu_clock_event_del,
	.start		= cpu_clock_event_start,
	.stop		= cpu_clock_event_stop,
	.read		= cpu_clock_event_read,
};

/*
 * Software event: task time clock
 */

static void task_clock_event_update(struct perf_event *event, u64 now)
{
	u64 prev;
	s64 delta;

	prev = local64_xchg(&event->hw.prev_count, now);
	delta = now - prev;
	local64_add(delta, &event->count);
}

static void task_clock_event_start(struct perf_event *event, int flags)
{
	event->hw.state = 0;
	local64_set(&event->hw.prev_count, safec_event_ctx(event)->time.time);
	perf_swevent_start_hrtimer(event);
}

static void task_clock_event_stop(struct perf_event *event, int flags)
{
	event->hw.state = PERF_HES_STOPPED;
	perf_swevent_cancel_hrtimer(event);
	if (flags & PERF_EF_UPDATE)
		task_clock_event_update(event,
					safec_event_ctx(event)->time.time);
}

static int task_clock_event_add(struct perf_event *event, int flags)
{
	if (flags & PERF_EF_START)
		task_clock_event_start(event, flags);
	perf_event_update_userpage(event);

	return 0;
}

static void task_clock_event_del(struct perf_event *event, int flags)
{
	task_clock_event_stop(event, PERF_EF_UPDATE);
}

static void task_clock_event_read(struct perf_event *event)
{
	u64 now = perf_clock();
	u64 delta = now - safec_event_ctx(event)->time.stamp;
	u64 time = safec_event_ctx(event)->time.time + delta;

	task_clock_event_update(event, time);
}

static int task_clock_event_init(struct perf_event *event)
{
	if (event->attr.type != perf_task_clock.type)
		return -ENOENT;

	if (event->attr.config != PERF_COUNT_SW_TASK_CLOCK)
		return -ENOENT;

	/*
	 * no branch sampling for software events
	 */
	if (safec_has_branch_stack(event))
		return -EOPNOTSUPP;

	perf_swevent_init_hrtimer(event);

	return 0;
}

__unsafe static struct pmu perf_task_clock = {
	.task_ctx_nr	= perf_sw_context,

	.capabilities	= PERF_PMU_CAP_NO_NMI,
#ifndef __SAFE_C__
	.dev		= PMU_NULL_DEV,
#endif

	.event_init	= task_clock_event_init,
	.add		= task_clock_event_add,
	.del		= task_clock_event_del,
	.start		= task_clock_event_start,
	.stop		= task_clock_event_stop,
	.read		= task_clock_event_read,
};

static void perf_pmu_nop_void(struct pmu *pmu)
{
}

static void perf_pmu_nop_txn(struct pmu *pmu, unsigned int flags)
{
}

static int perf_pmu_nop_int(struct pmu *pmu)
{
	return 0;
}

static int perf_event_nop_int(struct perf_event *event, u64 value)
{
	return 0;
}

static DEFINE_PER_CPU(unsigned int, nop_txn_flags);

__unsafe static __always_inline void
safec_write_nop_txn_flags(unsigned int flags)
{
	__this_cpu_write(nop_txn_flags, flags);
}

__unsafe static __always_inline unsigned int
safec_read_nop_txn_flags(void)
{
	return __this_cpu_read(nop_txn_flags);
}

static void perf_pmu_start_txn(struct pmu *pmu, unsigned int flags)
{
	safec_write_nop_txn_flags(flags);

	if (flags & ~PERF_PMU_TXN_ADD)
		return;

	perf_pmu_disable(pmu);
}

static int perf_pmu_commit_txn(struct pmu *pmu)
{
	unsigned int flags = safec_read_nop_txn_flags();

	safec_write_nop_txn_flags(0);

	if (flags & ~PERF_PMU_TXN_ADD)
		return 0;

	perf_pmu_enable(pmu);
	return 0;
}

static void perf_pmu_cancel_txn(struct pmu *pmu)
{
	unsigned int flags = safec_read_nop_txn_flags();

	safec_write_nop_txn_flags(0);

	if (flags & ~PERF_PMU_TXN_ADD)
		return;

	perf_pmu_enable(pmu);
}

static int perf_event_idx_default(struct perf_event *event)
{
	return 0;
}

/*
 * Let userspace know that this PMU supports address range filtering:
 */
#ifdef __SAFE_C__
__unsafe static __always_inline struct pmu *__safec_perf_dev_pmu(const struct device *dev)
{
	return __unsafe_forge_single(struct pmu *, dev_get_drvdata(dev));
}
#else
#define __safec_perf_dev_pmu(dev) ((struct pmu *)dev_get_drvdata(dev))
#endif

static ssize_t nr_addr_filters_show(struct device *dev,
				    struct device_attribute *attr,
				    char *page)
{
	struct pmu *pmu = __safec_perf_dev_pmu(dev);

	return safec_sysfs_emit_int(page, pmu->nr_addr_filters);
}
__unsafe static DEVICE_ATTR_RO(nr_addr_filters);

__unsafe static struct idr pmu_idr;

static ssize_t
type_show(struct device *dev, struct device_attribute *attr, char *page)
{
	struct pmu *pmu = __safec_perf_dev_pmu(dev);

	return safec_sysfs_emit_int(page, pmu->type);
}
__unsafe static DEVICE_ATTR_RO(type);

static ssize_t
perf_event_mux_interval_ms_show(struct device *dev,
				struct device_attribute *attr,
				char *page)
{
	struct pmu *pmu = __safec_perf_dev_pmu(dev);

	return safec_sysfs_emit_int(page, pmu->hrtimer_interval_ms);
}

static struct safec_perf_mutex_cap mux_interval_mutex = {
	.lock = __MUTEX_INITIALIZER(mux_interval_mutex.lock),
};

__unsafe static __always_inline void mux_interval_mutex_lock(void)
{
	mutex_lock(&mux_interval_mutex.lock);
}

__unsafe static __always_inline void mux_interval_mutex_unlock(void)
{
	mutex_unlock(&mux_interval_mutex.lock);
}

static ssize_t
perf_event_mux_interval_ms_store(struct device *dev,
				 struct device_attribute *attr,
				 const char *buf, size_t count)
{
	struct pmu *pmu = __safec_perf_dev_pmu(dev);
	int timer, cpu, ret;

	ret = kstrtoint(buf, 0, &timer);
	if (ret)
		return ret;

	if (timer < 1)
		return -EINVAL;

	/* same value, noting to do */
	if (timer == pmu->hrtimer_interval_ms)
		return count;

	mux_interval_mutex_lock();
	pmu->hrtimer_interval_ms = timer;

	/* update all cpuctx for this PMU */
	cpus_read_lock();
	for_each_online_cpu(cpu)
#ifdef __SAFE_C__
		__safec_perf_cpu_call_pmu(cpu, perf_mux_hrtimer_interval_ipi, pmu);
#else
		cpu_function_call(cpu, perf_mux_hrtimer_interval_ipi, pmu);
#endif
	cpus_read_unlock();
	mux_interval_mutex_unlock();

	return count;
}
__unsafe static DEVICE_ATTR_RW(perf_event_mux_interval_ms);

__unsafe static __always_inline const struct cpumask *_Static __safec_nullable
perf_scope_cpu_topology_cpumask(unsigned int scope, int cpu)
{
	switch (scope) {
	case PERF_PMU_SCOPE_CORE:
		return topology_sibling_cpumask(cpu);
	case PERF_PMU_SCOPE_DIE:
		return topology_die_cpumask(cpu);
	case PERF_PMU_SCOPE_CLUSTER:
		return topology_cluster_cpumask(cpu);
	case PERF_PMU_SCOPE_PKG:
		return topology_core_cpumask(cpu);
	case PERF_PMU_SCOPE_SYS_WIDE:
		return cpu_online_mask;
	}

	return NULL;
}

#define PERF_SWITCH_SCOPE_CPUMASK(_scope, _op, ...)			\
	do {								\
		switch (_scope) {					\
		case PERF_PMU_SCOPE_CORE:				\
			_op(perf_online_core_mask, ##__VA_ARGS__);	\
			break;						\
		case PERF_PMU_SCOPE_DIE:				\
			_op(perf_online_die_mask, ##__VA_ARGS__);	\
			break;						\
		case PERF_PMU_SCOPE_CLUSTER:				\
			_op(perf_online_cluster_mask, ##__VA_ARGS__);	\
			break;						\
		case PERF_PMU_SCOPE_PKG:				\
			_op(perf_online_pkg_mask, ##__VA_ARGS__);	\
			break;						\
		case PERF_PMU_SCOPE_SYS_WIDE:				\
			_op(perf_online_sys_mask, ##__VA_ARGS__);	\
			break;						\
		default:						\
			break;						\
		}							\
	} while (0)

__unsafe static __always_inline ssize_t perf_cpumask_emit(char *buf, const struct cpumask *mask)
{
	return sysfs_emit(buf, "%*pbl\n", cpumask_pr_args(mask));
}

#define PERF_SCOPE_EMIT(_m, _ret, _buf)					\
	do {								\
		(_ret) = perf_cpumask_emit((_buf), (_m));		\
	} while (0)

static ssize_t cpumask_show(struct device *dev, struct device_attribute *attr,
			    char *buf)
{
	struct pmu *pmu = __safec_perf_dev_pmu(dev);
	ssize_t ret = 0;

	perf_online_lock_acquire();
	PERF_SWITCH_SCOPE_CPUMASK(pmu->scope, PERF_SCOPE_EMIT, ret, buf);
	perf_online_lock_release();
	return ret;
}

__unsafe static DEVICE_ATTR_RO(cpumask);

static const struct {
	struct attribute *_Unchecked __safec_nullable attrs[5];
} pmu_dev_attrs_box = {
	{
		&dev_attr_type.attr,
		&dev_attr_perf_event_mux_interval_ms.attr,
		&dev_attr_nr_addr_filters.attr,
		&dev_attr_cpumask.attr,
		NULL,
	}
};

static umode_t pmu_dev_is_visible(struct kobject *kobj, struct attribute *a, int n)
{
	struct device *dev = safec_kobj_to_dev(kobj);
	struct pmu *pmu = __safec_perf_dev_pmu(dev);

	if (n == 2 && !pmu->nr_addr_filters)
		return 0;

	/* cpumask */
	if (n == 3 && pmu->scope == PERF_PMU_SCOPE_NONE)
		return 0;

	return a->mode;
}

__unsafe static struct attribute_group pmu_dev_attr_group __ro_after_init = {
	.is_visible = pmu_dev_is_visible,
};

__unsafe static inline void pmu_dev_bind_attrs(void)
{
	pmu_dev_attr_group.attrs = (struct attribute **)pmu_dev_attrs_box.attrs;
}

static const struct attribute_group *__safec_nullable const pmu_dev_groups[] = {
	&pmu_dev_attr_group,
	NULL,
};

static _Atomic int pmu_bus_running;
static const struct bus_type pmu_bus = {
	.name		= "event_source",
	.dev_groups	= pmu_dev_groups,
};

__unsafe static void pmu_dev_release(struct device *dev)
{
	kfree(dev);
}

__unsafe static int pmu_dev_alloc(struct pmu *pmu)
{
	int ret = -ENOMEM;

	pmu->dev = kzalloc_obj(struct device);
	if (!pmu->dev)
		goto out;

	pmu->dev->groups = pmu->attr_groups;
	device_initialize(pmu->dev);

#ifdef __SAFE_C__
	dev_set_drvdata(pmu->dev, __safec_perf_forge_ptr(pmu));
#else
	dev_set_drvdata(pmu->dev, pmu);
#endif
	pmu->dev->bus = &pmu_bus;
	pmu->dev->parent = pmu->parent;
	pmu->dev->release = pmu_dev_release;

	ret = dev_set_name(pmu->dev, "%s", pmu->name);
	if (ret)
		goto free_dev;

	ret = device_add(pmu->dev);
	if (ret)
		goto free_dev;

	if (pmu->attr_update) {
		ret = sysfs_update_groups(&pmu->dev->kobj, pmu->attr_update);
		if (ret)
			goto del_dev;
	}

out:
	return ret;

del_dev:
	device_del(pmu->dev);

free_dev:
	put_device(pmu->dev);
	pmu->dev = NULL;
	goto out;
}

__unsafe static struct lock_class_key cpuctx_mutex;
__unsafe static struct lock_class_key cpuctx_lock;

#ifdef __SAFE_C__
__unsafe static bool idr_cmpxchg(struct idr *idr, unsigned long id,
				 void *__single __safec_nullable old,
				 void *__single __safec_nullable new)
{
	void *__single __safec_nullable tmp;
	void *__single __safec_nullable val = idr_find(idr, id);
#else
static bool idr_cmpxchg(struct idr *idr, unsigned long id, void *old, void *new)
{
	void *tmp, *val = idr_find(idr, id);
#endif

	if (val != old)
		return false;

#ifdef __SAFE_C__
	tmp = idr_replace(idr,
			  __unsafe_forge_single(void *, (unsigned long)new),
			  id);
#else
	tmp = idr_replace(idr, new, id);
#endif
	if (IS_ERR(tmp))
		return false;

	WARN_ON_ONCE(tmp != val);
	return true;
}

static void perf_pmu_free(struct pmu *pmu)
{
	struct device *__safec_nullable dev = safec_pmu_dev(pmu);

	if (pmu_bus_running && dev && !safec_pmu_is_null_dev(pmu)) {
		if (pmu->nr_addr_filters)
			device_remove_file(dev, &dev_attr_nr_addr_filters);
		device_del(dev);
		put_device(dev);
	}

	if (pmu_has_cpuctx(pmu)) {
		int cpu;

		for_each_possible_cpu(cpu) {
			struct perf_cpu_pmu_context *cpc = pmu_cpc(pmu, cpu);

			if (!cpc)
				continue;
			hrtimer_cancel(&cpc->hrtimer);
			if (cpc->epc.embedded) {
				/* refcount managed */
				put_pmu_ctx(&cpc->epc);
				continue;
			}
			safec_kfree_cpc(cpc);
		}
		pmu_free_cpu_pmu_context(pmu);
	}
}

#ifdef __SAFE_C__
__unsafe static __always_inline bool
perf_idr_cmpxchg_pmu(int id, struct pmu *__safec_nullable old,
		     struct pmu *__safec_nullable new)
{
	return idr_cmpxchg(&pmu_idr, id, old, new);
}

static __always_inline int perf_pmu_idr_alloc(int max)
{
	return idr_alloc(&pmu_idr, NULL, max, 0, GFP_KERNEL);
}

static __always_inline void perf_pmu_idr_remove(int id)
{
	idr_remove(&pmu_idr, id);
}

static bool pmu_empty(struct pmu *pmu);

__unsafe static __always_inline void perf_wait_var_pmu_empty(struct pmu *pmu)
{
	wait_var_event(__safec_perf_forge_ptr(pmu), pmu_empty(pmu));
}

__unsafe static __always_inline struct pmu *_Static __safec_nullable
perf_pmu_idr_find(int type)
{
	return __unsafe_forge_single(struct pmu *_Static,
				     (unsigned long)idr_find(&pmu_idr, type));
}
#else
#define perf_idr_cmpxchg_pmu(id, o, n) idr_cmpxchg(&pmu_idr, (id), (o), (n))
#define perf_pmu_idr_alloc(max) idr_alloc(&pmu_idr, NULL, (max), 0, GFP_KERNEL)
#define perf_pmu_idr_remove(id) idr_remove(&pmu_idr, (id))
#define perf_wait_var_pmu_empty(pmu) wait_var_event((pmu), pmu_empty(pmu))
#define perf_pmu_idr_find(type) idr_find(&pmu_idr, (type))
#endif

__unsafe static inline int pmu_alloc_init_cpcs(struct pmu *pmu)
{
	int cpu;

	for_each_possible_cpu(cpu) {
		struct perf_cpu_pmu_context *cpc =
			kmalloc_node(sizeof(struct perf_cpu_pmu_context),
				     GFP_KERNEL | __GFP_ZERO,
				     cpu_to_node(cpu));

		if (!cpc)
			return -ENOMEM;

		pmu_set_cpc(pmu, cpu, cpc);
		__perf_init_event_pmu_context(&cpc->epc, pmu);
		__perf_mux_hrtimer_init(cpc, cpu);
	}
	return 0;
}

__unsafe static __always_inline void
safec_pmu_init_default_ops(struct pmu *pmu)
{
	if (!pmu->start_txn) {
		if (pmu->pmu_enable) {
			/*
			 * If we have pmu_enable/pmu_disable calls, install
			 * transaction stubs that use that to try and batch
			 * hardware accesses.
			 */
			pmu->start_txn  = perf_pmu_start_txn;
			pmu->commit_txn = perf_pmu_commit_txn;
			pmu->cancel_txn = perf_pmu_cancel_txn;
		} else {
			pmu->start_txn  = perf_pmu_nop_txn;
			pmu->commit_txn = perf_pmu_nop_int;
			pmu->cancel_txn = perf_pmu_nop_void;
		}
	}

	if (!pmu->pmu_enable) {
		pmu->pmu_enable  = perf_pmu_nop_void;
		pmu->pmu_disable = perf_pmu_nop_void;
	}

	if (!pmu->check_period)
		pmu->check_period = perf_event_nop_int;

	if (!pmu->event_idx)
		pmu->event_idx = perf_event_idx_default;
}

int perf_pmu_register(struct pmu *pmu, const char *name, int type)
{
	int max = PERF_TYPE_MAX;
	int pmu_id, ret;

	pmus_lock_acquire();

	if (WARN_ONCE(!name, "Can not register anonymous pmu.\n")) {
		ret = -EINVAL;
		goto err_unlock;
	}

	if (WARN_ONCE(pmu->scope >= PERF_PMU_MAX_SCOPE,
		      "Can not register a pmu with an invalid scope.\n")) {
		ret = -EINVAL;
		goto err_unlock;
	}

	safec_pmu_set_name(pmu, name);

	if (type >= 0)
		max = type;

	pmu_id = perf_pmu_idr_alloc(max);
	if (pmu_id < 0) {
		ret = pmu_id;
		goto err_unlock;
	}

	WARN_ON(type >= 0 && pmu_id != type);

	pmu->type = pmu_id;
	atomic_set(&pmu->exclusive_cnt, 0);

	if (pmu_alloc_cpu_pmu_context(pmu)) {
		ret = -ENOMEM;
		goto err_idr;
	}

	ret = pmu_alloc_init_cpcs(pmu);
	if (ret)
		goto err_idr;

	if (pmu_bus_running && !safec_pmu_dev(pmu)) {
		ret = pmu_dev_alloc(pmu);
		if (ret)
			goto err_idr;
	}

	safec_pmu_init_default_ops(pmu);

	INIT_LIST_HEAD(&pmu->events);
	spin_lock_init(&pmu->events_lock);

	/*
	 * Now that the PMU is complete, make it visible to perf_try_init_event().
	 */
	if (!perf_idr_cmpxchg_pmu(pmu->type, NULL, pmu)) {
		ret = -EINVAL;
		goto err_idr;
	}
	list_add_rcu(&pmu->entry, &pmus);

	pmus_lock_release();
	return 0;

err_idr:
	perf_pmu_idr_remove(pmu_id);
err_unlock:
	pmus_lock_release();
	perf_pmu_free(pmu);
	return ret;
}
EXPORT_SYMBOL_GPL(perf_pmu_register);

static void __pmu_detach_event(struct pmu *pmu, struct perf_event *event)
{
	struct perf_event_pmu_context *__safec_nullable epc;
	struct module *__safec_nullable mod;

	/*
	 * De-schedule the event and mark it REVOKED.
	 */
	safec_perf_event_exit_own_ctx(event, DETACH_REVOKE);

	/*
	 * All _free_event() bits that rely on event->pmu:
	 *
	 * Notably, perf_mmap() relies on the ordering here.
	 */
	mutex_lock(&event->mmap_mutex);
	WARN_ON_ONCE(safec_pmu_has_unmapped(pmu));
	/*
	 * Mostly an empty lock sequence, such that perf_mmap(), which
	 * relies on mmap_mutex, is sure to observe the state change.
	 */
	mutex_unlock(&event->mmap_mutex);

	perf_event_free_bpf_prog(event);
	perf_free_addr_filters(event);

	safec_event_destroy_op(event);

	epc = safec_event_epc(event);
	if (epc) {
		put_pmu_ctx(epc);
		safec_event_set_epc(event, NULL);
	}

	exclusive_event_destroy(event);
	mod = safec_pmu_module(pmu);
	if (mod)
		module_put(mod);

	mediated_pmu_unaccount_event(event);
	safec_event_set_pmu(event, NULL); /* force fault instead of UAF */
}

__unsafe static __always_inline void
safec_pmu_detach_event_ctx(struct perf_event *event,
			   struct perf_event_context *ctx)
{
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);

	if (pmu)
		__pmu_detach_event(pmu, event);
}

static void pmu_detach_event(struct pmu *pmu, struct perf_event *event);
__unsafe static __always_inline void
safec_pmu_detach_from_own_pmu(struct perf_event *event)
{
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);

	if (pmu)
		pmu_detach_event(pmu, event);
}

static void pmu_detach_event(struct pmu *pmu, struct perf_event *event)
{
	struct perf_event_context *ctx;

	ctx = perf_event_ctx_lock(event);
	__pmu_detach_event(pmu, event);
	safec_event_ctx_unlock(event);

	spin_lock(&pmu->events_lock);
	list_del(&event->pmu_list);
	spin_unlock(&pmu->events_lock);
}

static struct perf_event *__safec_nullable pmu_get_event(struct pmu *pmu)
{
	struct perf_event *event, *ret = NULL;

	spin_lock(&pmu->events_lock);
	safec_for_each_entry(safec_pmu_ev_list, event, &pmu->events) {
		if (atomic_long_inc_not_zero(&event->refcount)) {
			ret = event;
			break;
		}
	}
	spin_unlock(&pmu->events_lock);

	return ret;
}

static bool pmu_empty(struct pmu *pmu)
{
	bool empty;

	spin_lock(&pmu->events_lock);
	empty = list_empty(&pmu->events);
	spin_unlock(&pmu->events_lock);
	return empty;
}

static void pmu_detach_events(struct pmu *pmu)
{
	struct perf_event *event;

	for (;;) {
		event = pmu_get_event(pmu);
		if (!event)
			break;

		safec_pmu_detach_from_own_pmu(event);
		put_event(event);
	}

	/*
	 * wait for pending _free_event()s
	 */
	perf_wait_var_pmu_empty(pmu);
}

int perf_pmu_unregister(struct pmu *pmu)
{
	pmus_lock_acquire();
	if (!perf_idr_cmpxchg_pmu(pmu->type, pmu, NULL)) {
		pmus_lock_release();
		return -EINVAL;
	}

	list_del_rcu(&pmu->entry);
	pmus_lock_release();

	/*
	 * We dereference the pmu list under both SRCU and regular RCU, so
	 * synchronize against both of those.
	 *
	 * Notably, the entirety of event creation, from perf_init_event()
	 * (which will now fail, because of the above) until
	 * perf_install_in_context() should be under SRCU such that
	 * this synchronizes against event creation. This avoids trying to
	 * detach events that are not fully formed.
	 */
	safec_pmus_srcu_sync();
	synchronize_rcu();

	if (safec_pmu_has_unmapped(pmu) && !pmu_empty(pmu)) {
		/*
		 * Can't force remove events when pmu::event_unmapped()
		 * is used in perf_mmap_close().
		 */
		pmus_lock_acquire();
		perf_idr_cmpxchg_pmu(pmu->type, NULL, pmu);
		list_add_rcu(&pmu->entry, &pmus);
		pmus_lock_release();
		return -EBUSY;
	}

	pmus_lock_acquire();
	perf_pmu_idr_remove(pmu->type);
	pmus_lock_release();

	/*
	 * PMU is removed from the pmus list, so no new events will
	 * be created, now take care of the existing ones.
	 */
	pmu_detach_events(pmu);

	/*
	 * PMU is unused, make it go away.
	 */
	perf_pmu_free(pmu);
	return 0;
}
EXPORT_SYMBOL_GPL(perf_pmu_unregister);

static int perf_try_init_event(struct pmu *pmu, struct perf_event *event)
{
	struct perf_event_context *ctx = NULL;
	struct module *__safec_nullable mod = safec_pmu_module(pmu);
	int ret;

	if (mod && !try_module_get(mod))
		return -ENODEV;

	/*
	 * A number of pmu->event_init() methods iterate the sibling_list to,
	 * for example, validate if the group fits on the PMU. Therefore,
	 * if this is a sibling event, acquire the ctx->mutex to protect
	 * the sibling_list.
	 */
	bool has_ctx = false;

	if (safec_event_leader(event) != event && pmu->task_ctx_nr != perf_sw_context) {
		/*
		 * This ctx->mutex can nest when we're called through
		 * inheritance. See the perf_event_ctx_lock_nested() comment.
		 */
		ctx = perf_event_ctx_lock_nested(safec_event_leader(event),
						 SINGLE_DEPTH_NESTING);
		safec_perf_bug_on(!ctx);
		has_ctx = true;
	}

	safec_event_set_pmu(event, pmu);
	ret = safec_pmu_event_init_op(pmu, event);

	if (has_ctx)
		safec_event_ctx_unlock(safec_event_leader(event));

	if (ret)
		goto err_pmu;

	if (!(pmu->capabilities & PERF_PMU_CAP_SIMD_REGS) &&
	    safec_event_has_simd_regs(event)) {
		ret = -EOPNOTSUPP;
		goto err_destroy;
	}

	if (!(pmu->capabilities & PERF_PMU_CAP_EXTENDED_REGS) &&
	    safec_event_has_extended_regs(event)) {
		ret = -EOPNOTSUPP;
		goto err_destroy;
	}

	if (pmu->capabilities & PERF_PMU_CAP_NO_EXCLUDE &&
	    safec_event_has_any_exclude_flag(event)) {
		ret = -EINVAL;
		goto err_destroy;
	}

#define PERF_SCOPE_ANY_AND(_m, _found, _cpu, _cpumask)			\
	do {								\
		(_found) = true;					\
		(_cpu) = cpumask_any_and((_m), (_cpumask));		\
	} while (0)

	if (pmu->scope != PERF_PMU_SCOPE_NONE && event->cpu >= 0) {
		const struct cpumask *cpumask;
		bool found = false;
		int cpu = nr_cpu_ids;

		cpumask = perf_scope_cpu_topology_cpumask(pmu->scope, event->cpu);
		ret = -ENODEV;
		if (!cpumask)
			goto err_destroy;

		perf_online_lock_acquire();
		PERF_SWITCH_SCOPE_CPUMASK(pmu->scope, PERF_SCOPE_ANY_AND,
					  found, cpu, cpumask);
		perf_online_lock_release();

		if (!found || cpu >= nr_cpu_ids)
			goto err_destroy;

		event->event_caps |= PERF_EV_CAP_READ_SCOPE;
	}

	return 0;

err_destroy:
	safec_event_destroy_op(event);

err_pmu:
	safec_event_set_pmu(event, NULL);
	mod = safec_pmu_module(pmu);
	if (mod)
		module_put(mod);
	return ret;
}

__unsafe static struct pmu *__safec_nullable
safec_find_pmu_for_event(struct perf_event *event, int *err)
{
	struct pmu *pmu_iter;

	list_for_each_entry_rcu(pmu_iter, &pmus, entry, lockdep_is_held(&pmus_srcu)) {
		int ret = perf_try_init_event(pmu_iter, event);

		if (!ret)
			return pmu_iter;

		if (ret != -ENOENT) {
			*err = ret;
			return NULL;
		}
	}

	*err = -ENOENT;
	return NULL;
}

__unsafe static __always_inline int
safec_event_nr_addr_filters(struct perf_event *event)
{
	struct pmu *__safec_nullable pmu = safec_event_pmu(event);

	return pmu ? pmu->nr_addr_filters : 0;
}

__unsafe static __always_inline struct perf_event_pmu_context *
safec_find_get_pmu_ctx_own(struct perf_event_context *ctx,
			   struct perf_event *event)
{
	return find_get_pmu_context(safec_event_pmu(event), ctx, event);
}

__unsafe static __always_inline int
safec_get_aux_event_own_leader(struct perf_event *event, bool has_leader)
{
	return perf_get_aux_event(event,
				  has_leader ? safec_event_leader(event) : NULL);
}

__unsafe static __always_inline struct pmu *__safec_nullable
safec_try_init_parent_pmu(struct perf_event *event)
{
	struct perf_event *__safec_nullable parent = safec_event_parent(event);
	struct pmu *__safec_nullable pmu_p;

	if (!parent)
		return NULL;
	pmu_p = safec_event_pmu(parent);
	if (!pmu_p)
		return NULL;
	return !perf_try_init_event(pmu_p, event) ? pmu_p : NULL;
}

static struct pmu *perf_init_event(struct perf_event *event)
{
	bool extended_type = false;
	struct pmu *__single __safec_nullable pmu;
	struct pmu *__single ret_pmu;
	int type, ret, srcu_idx;

	srcu_idx = pmus_srcu_read_lock(); /* pmu idr/list access */

	/*
	 * Save original type before calling pmu->event_init() since certain
	 * pmus overwrites event->attr.type to forward event to another pmu.
	 */
	event->orig_type = event->attr.type;

	/* Try parent's PMU first: */
	{
		struct pmu *__safec_nullable pp = safec_try_init_parent_pmu(event);

		if (pp) {
			ret_pmu = pp;
			goto out_unlock;
		}
	}

	/*
	 * PERF_TYPE_HARDWARE and PERF_TYPE_HW_CACHE
	 * are often aliases for PERF_TYPE_RAW.
	 */
	type = event->attr.type;
	if (type == PERF_TYPE_HARDWARE || type == PERF_TYPE_HW_CACHE) {
		type = event->attr.config >> PERF_PMU_TYPE_SHIFT;
		if (!type) {
			type = PERF_TYPE_RAW;
		} else {
			extended_type = true;
			event->attr.config &= PERF_HW_EVENT_MASK;
		}
	}

again:
	rcu_read_lock();
	pmu = perf_pmu_idr_find(type);
	rcu_read_unlock();
	if (pmu) {
		if (event->attr.type != type && type != PERF_TYPE_RAW &&
		    !(pmu->capabilities & PERF_PMU_CAP_EXTENDED_HW_TYPE)) {
			ret_pmu = __safec_perf_err_pmu(-ENOENT);
			goto out_unlock;
		}

		ret = perf_try_init_event(pmu, event);
		if (ret == -ENOENT && event->attr.type != type && !extended_type) {
			type = event->attr.type;
			goto again;
		}

		ret_pmu = ret ? __safec_perf_err_pmu(ret) : pmu;
		goto out_unlock;
	}

	pmu = safec_find_pmu_for_event(event, &ret);
	ret_pmu = pmu ? pmu : __safec_perf_err_pmu(ret);
out_unlock:
	pmus_srcu_read_unlock(srcu_idx);
	return ret_pmu;
}

__unsafe static void attach_sb_event(struct perf_event *event)
{
	struct pmu_event_list *pel = per_cpu_ptr(&pmu_sb_events, event->cpu);

	raw_spin_lock(&pel->lock);
	list_add_rcu(&event->sb_list, &pel->list);
	raw_spin_unlock(&pel->lock);
}

/*
 * We keep a list of all !task (and therefore per-cpu) events
 * that need to receive side-band records.
 *
 * This avoids having to scan all the various PMU per-cpu contexts
 * looking for them.
 */
static void account_pmu_sb_event(struct perf_event *event)
{
	if (is_sb_event(event))
		attach_sb_event(event);
}

/* Freq events need the tick to stay alive (see perf_event_task_tick). */
static void account_freq_event_nohz(void)
{
#ifdef CONFIG_NO_HZ_FULL
	/* Lock so we don't race with concurrent unaccount */
	spin_lock(&nr_freq_lock);
	if (safec_atomic_inc_return(&nr_freq_events) == 1)
		tick_nohz_dep_set(TICK_DEP_BIT_PERF_EVENTS);
	spin_unlock(&nr_freq_lock);
#endif
}

static void account_freq_event(void)
{
	if (tick_nohz_full_enabled())
		account_freq_event_nohz();
	else
		safec_atomic_inc(&nr_freq_events);
}


static void account_event(struct perf_event *event)
{
	bool inc = false;

	if (safec_event_parent(event))
		return;

	if (event->attach_state & (PERF_ATTACH_TASK | PERF_ATTACH_SCHED_CB))
		inc = true;
	if (event->attr.mmap || event->attr.mmap_data)
		safec_atomic_inc(&nr_mmap_events);
	if (event->attr.build_id)
		safec_atomic_inc(&nr_build_id_events);
	if (event->attr.comm)
		safec_atomic_inc(&nr_comm_events);
	if (event->attr.namespaces)
		safec_atomic_inc(&nr_namespaces_events);
	if (event->attr.cgroup)
		safec_atomic_inc(&nr_cgroup_events);
	if (event->attr.task)
		safec_atomic_inc(&nr_task_events);
	if (event->attr.freq)
		account_freq_event();
	if (event->attr.context_switch) {
		safec_atomic_inc(&nr_switch_events);
		inc = true;
	}
	if (safec_has_branch_stack(event))
		inc = true;
	if (is_cgroup_event(event))
		inc = true;
	if (event->attr.ksymbol)
		safec_atomic_inc(&nr_ksymbol_events);
	if (event->attr.bpf_event)
		safec_atomic_inc(&nr_bpf_events);
	if (event->attr.text_poke)
		safec_atomic_inc(&nr_text_poke_events);

	if (inc) {
		/*
		 * We need the mutex here because static_branch_enable()
		 * must complete *before* the perf_sched_count increment
		 * becomes visible.
		 */
		if (safec_atomic_inc_not_zero(&perf_sched_count))
			goto enabled;

		perf_sched_mutex_lock();
		if (!safec_atomic_read(&perf_sched_count)) {
			static_branch_enable(&perf_sched_events);
			/*
			 * Guarantee that all CPUs observe they key change and
			 * call the perf scheduling hooks before proceeding to
			 * install events that need them.
			 */
			synchronize_rcu();
		}
		/*
		 * Now that we have waited for the sync_sched(), allow further
		 * increments to by-pass the mutex.
		 */
		safec_atomic_inc(&perf_sched_count);
		perf_sched_mutex_unlock();
	}
enabled:

	account_pmu_sb_event(event);
}

/*
 * Allocate and initialize an event structure
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
safec_event_set_self_leader(struct perf_event *event)
{
	event->group_leader = event;
}

static __always_inline void
safec_init_event_pending_disable(struct perf_event *event)
{
	init_irq_work(&event->pending_disable_irq, perf_pending_disable);
	event->pending_disable_irq.node.u_flags = IRQ_WORK_HARD_IRQ;
}

__unsafe static __always_inline void
safec_free_owned_event(struct perf_event *_Owned event)
{
	__free_event(event);
}

__unsafe static __always_inline struct perf_event *_Static
safec_publish_event(struct perf_event *_Owned event)
{
	return __unsafe_forge_single(struct perf_event *_Static,
				     (unsigned long)event);
}
#else
#define safec_event_set_self_leader(e) ((e)->group_leader = (e))
#define safec_init_event_pending_disable(e) \
	((e)->pending_disable_irq = IRQ_WORK_INIT_HARD(perf_pending_disable))
#define safec_free_owned_event(e) __free_event(e)
#define safec_publish_event(e) (e)
#endif

__unsafe static __always_inline void
safec_event_set_parent(struct perf_event *event,
		       struct perf_event *__safec_nullable parent)
{
	event->parent = parent;
}

__unsafe static __always_inline int
safec_perf_cgroup_connect(int cgroup_fd, struct perf_event *event,
			  struct perf_event_attr *attr,
			  struct perf_event *__safec_nullable orig_leader)
{
	return perf_cgroup_connect(cgroup_fd, event, attr,
				   orig_leader ? orig_leader : event);
}

static struct perf_event *
perf_event_alloc(struct perf_event_attr *attr, int cpu,
		 struct task_struct *__safec_nullable task,
		 struct perf_event *__safec_nullable group_leader,
		 struct perf_event *__safec_nullable parent_event,
		 perf_overflow_handler_t __safec_nullable overflow_handler,
		 void *__safec_nullable context, int cgroup_fd)
{
	struct perf_event *__safec_nullable orig_leader = group_leader;
	struct pmu *pmu;
	struct hw_perf_event *hwc;
	long err = -EINVAL;
	int node;

	if ((unsigned)cpu >= nr_cpu_ids) {
		if (!task || cpu != -1)
			return __safec_perf_err_event(-EINVAL);
	}
	if (attr->sigtrap && !task) {
		/* Requires a task: avoid signalling random tasks. */
		return __safec_perf_err_event(-EINVAL);
	}

	if (!safec_has_perf_event_cache())
		return __safec_perf_err_event(-ENOMEM);

	node = (cpu >= 0) ? cpu_to_node(cpu) : -1;
	struct perf_event *_Owned __safec_nullable event =
		safec_alloc_perf_event(node);
	if (!event)
		return __safec_perf_err_event(-ENOMEM);

	__unsafe {
		mutex_init(&event->child_mutex);
	}
	INIT_LIST_HEAD(&event->child_list);

	INIT_LIST_HEAD(&event->event_entry);
	INIT_LIST_HEAD(&event->sibling_list);
	INIT_LIST_HEAD(&event->active_list);
	init_event_group(event);
	INIT_LIST_HEAD(&event->rb_entry);
	INIT_LIST_HEAD(&event->active_entry);
	INIT_LIST_HEAD(&event->addr_filters.list);
	INIT_HLIST_NODE(&event->hlist_entry);
	INIT_LIST_HEAD(&event->pmu_list);


	init_waitqueue_head(&event->waitq);
	init_irq_work(&event->pending_irq, perf_pending_irq);
	safec_init_event_pending_disable(event);
	init_task_work(&event->pending_task, perf_pending_task);

	__unsafe {
		mutex_init(&event->mmap_mutex);
	}
	raw_spin_lock_init(&event->addr_filters.lock);

	atomic_long_set(&event->refcount, 1);
	event->cpu		= cpu;
	event->attr		= *attr;
	/*
	 * Single events are their own group leaders, with an
	 * empty sibling list:
	 */
	if (orig_leader)
		safec_event_set_leader(event, orig_leader);
	else
		safec_event_set_self_leader(event);
	safec_event_set_pmu(event, NULL);
	event->oncpu		= -1;

	safec_event_set_parent(event, parent_event);

	safec_event_init_ns_from_current(event);
	event->id		= safec_atomic64_inc_return(&perf_event_id);

	event->state		= PERF_EVENT_STATE_INACTIVE;

	if (parent_event)
		event->event_caps = parent_event->event_caps;

	if (task) {
		event->attach_state = PERF_ATTACH_TASK;
		/*
		 * XXX pmu::event_init needs to know what task to account to
		 * and we cannot use the ctx information because we need the
		 * pmu before we get a ctx.
		 */
		safec_event_set_target(event, get_task_struct(task));
	}

	safec_event_set_clock_fn(event, &local_clock);
	if (parent_event)
		safec_event_copy_clock(event, parent_event);

	safec_event_init_overflow(event, parent_event, overflow_handler, context);

	perf_event__state_init(event);

	pmu = NULL;

	hwc = &event->hw;
	hwc->sample_period = attr->sample_period;
	if (is_event_in_freq_mode(event))
		hwc->sample_period = 1;
	hwc->last_period = hwc->sample_period;

	__unsafe {
		local64_set(&hwc->period_left, hwc->sample_period);
	}

	/*
	 * We do not support PERF_SAMPLE_READ on inherited events unless
	 * PERF_SAMPLE_TID is also selected, which allows inherited events to
	 * collect per-thread samples.
	 * See perf_output_read().
	 */
	if (has_inherit_and_sample_read(attr) && !(attr->sample_type & PERF_SAMPLE_TID)) {
		err = -EINVAL;
		goto err_free;
	}

	if (!safec_has_branch_stack(event))
		event->attr.branch_sample_type = 0;

	pmu = perf_init_event(event);
	if (IS_ERR(pmu)) {
		err = PTR_ERR(pmu);
		goto err_free;
	}

	/*
	 * The PERF_ATTACH_TASK_DATA is set in the event_init()->hw_config().
	 * The attach should be right after the perf_init_event().
	 * Otherwise, the __free_event() would mistakenly detach the non-exist
	 * perf_ctx_data because of the other errors between them.
	 */
	if (event->attach_state & PERF_ATTACH_TASK_DATA) {
		err = attach_perf_ctx_data(event);
		if (err)
			goto err_free;
	}

	pmu = safec_event_pmu(event);
	if (!pmu) {
		err = -EINVAL;
		goto err_free;
	}

	/*
	 * Disallow uncore-task events. Similarly, disallow uncore-cgroup
	 * events (they don't make sense as the cgroup will be different
	 * on other CPUs in the uncore mask).
	 */
	if (pmu->task_ctx_nr == perf_invalid_context && (task || cgroup_fd != -1)) {
		err = -EINVAL;
		goto err_free;
	}

	if (event->attr.aux_output &&
	    (!(pmu->capabilities & PERF_PMU_CAP_AUX_OUTPUT) ||
	     event->attr.aux_pause || event->attr.aux_resume)) {
		err = -EOPNOTSUPP;
		goto err_free;
	}

	if (event->attr.aux_pause && event->attr.aux_resume) {
		err = -EINVAL;
		goto err_free;
	}

	if (event->attr.aux_start_paused) {
		if (!(pmu->capabilities & PERF_PMU_CAP_AUX_PAUSE)) {
			err = -EOPNOTSUPP;
			goto err_free;
		}
		event->hw.aux_paused = 1;
	}

	if (cgroup_fd != -1) {
		err = safec_perf_cgroup_connect(cgroup_fd, event, attr,
						orig_leader);
		if (err)
			goto err_free;
	}

	err = exclusive_event_init(event);
	if (err)
		goto err_free;

	if (safec_has_addr_filter(event)) {
		int nr_filters = safec_event_nr_addr_filters(event);

		err = safec_alloc_copy_addr_filters(event, parent_event,
						    nr_filters);
		if (err)
			goto err_free;

		/* force hw sync on the address filters */
		event->addr_filters_gen = 1;
	}

	if (!parent_event) {
		if (event->attr.sample_type & PERF_SAMPLE_CALLCHAIN) {
			err = get_callchain_buffers(attr->sample_max_stack);
			if (err)
				goto err_free;
			event->attach_state |= PERF_ATTACH_CALLCHAIN;
		}
	}

	err = security_perf_event_alloc(event);
	if (err)
		goto err_free;

	err = mediated_pmu_account_event(event);
	if (err)
		goto err_free;

	/* symmetric to unaccount_event() in _free_event() */
	account_event(event);

	/*
	 * Event creation should be under SRCU, see perf_pmu_unregister().
	 */
	lockdep_assert_held(&pmus_srcu);
	safec_event_pmu_list_add(event);

	return safec_publish_event(event);

err_free:
	safec_free_owned_event(event);
	return __safec_perf_err_event(err);
}

static int perf_copy_attr(struct perf_event_attr __user *uattr,
			  struct perf_event_attr *attr)
{
	u32 size;
	int ret;

	/* Zero the full structure, so that a short copy will be nice. */
	memset(attr, 0, sizeof(*attr));

	ret = safec_get_uattr_size(uattr, &size);
	if (ret)
		return ret;

	/* ABI compatibility quirk: */
	if (!size)
		size = PERF_ATTR_SIZE_VER0;
	if (size < PERF_ATTR_SIZE_VER0 || size > PAGE_SIZE)
		goto err_size;

	ret = copy_struct_from_user(attr, sizeof(*attr), uattr, size);
	if (ret) {
		if (ret == -E2BIG)
			goto err_size;
		return ret;
	}

	attr->size = size;

	if (attr->__reserved_1 || attr->__reserved_2 ||
	    attr->__reserved_3 || attr->__reserved_4)
		return -EINVAL;

	if (attr->sample_type & ~(PERF_SAMPLE_MAX-1))
		return -EINVAL;

	if (attr->read_format & ~(PERF_FORMAT_MAX-1))
		return -EINVAL;

	if (attr->sample_type & PERF_SAMPLE_BRANCH_STACK) {
		u64 mask = attr->branch_sample_type;

		/* only using defined bits */
		if (mask & ~(PERF_SAMPLE_BRANCH_MAX-1))
			return -EINVAL;

		/* at least one branch bit must be set */
		if (!(mask & ~PERF_SAMPLE_BRANCH_PLM_ALL))
			return -EINVAL;

		/* propagate priv level, when not set for branch */
		if (!(mask & PERF_SAMPLE_BRANCH_PLM_ALL)) {

			/* exclude_kernel checked on syscall entry */
			if (!attr->exclude_kernel)
				mask |= PERF_SAMPLE_BRANCH_KERNEL;

			if (!attr->exclude_user)
				mask |= PERF_SAMPLE_BRANCH_USER;

			if (!attr->exclude_hv)
				mask |= PERF_SAMPLE_BRANCH_HV;
			/*
			 * adjust user setting (for HW filter setup)
			 */
			attr->branch_sample_type = mask;
		}
		/* privileged levels capture (kernel, hv): check permissions */
		if (mask & PERF_SAMPLE_BRANCH_PERM_PLM) {
			ret = perf_allow_kernel();
			if (ret)
				return ret;
		}
	}

	if (attr->sample_type & PERF_SAMPLE_REGS_USER) {
		ret = perf_reg_validate(attr->sample_regs_user,
					attr->sample_simd_regs_enabled);
		if (ret)
			return ret;
		if (attr->sample_simd_regs_enabled) {
			ret = perf_simd_reg_validate(attr->sample_simd_vec_reg_qwords,
						     attr->sample_simd_vec_reg_user,
						     attr->sample_simd_pred_reg_qwords,
						     attr->sample_simd_pred_reg_user);
			if (ret)
				return ret;
		}
	}

	if (attr->sample_type & PERF_SAMPLE_STACK_USER) {
		if (!arch_perf_have_user_stack_dump())
			return -ENOSYS;

		/*
		 * We have __u32 type for the size, but so far
		 * we can only use __u16 as maximum due to the
		 * __u16 sample size limit.
		 */
		if (attr->sample_stack_user >= USHRT_MAX)
			return -EINVAL;
		else if (!IS_ALIGNED(attr->sample_stack_user, sizeof(u64)))
			return -EINVAL;
	}

	if (!attr->sample_max_stack)
		attr->sample_max_stack = sysctl_perf_event_max_stack;

	if (attr->sample_type & PERF_SAMPLE_REGS_INTR) {
		ret = perf_reg_validate(attr->sample_regs_intr,
					attr->sample_simd_regs_enabled);
		if (ret)
			return ret;
		if (attr->sample_simd_regs_enabled) {
			ret = perf_simd_reg_validate(attr->sample_simd_vec_reg_qwords,
						     attr->sample_simd_vec_reg_intr,
						     attr->sample_simd_pred_reg_qwords,
						     attr->sample_simd_pred_reg_intr);
			if (ret)
				return ret;
		}
	}

#ifndef CONFIG_CGROUP_PERF
	if (attr->sample_type & PERF_SAMPLE_CGROUP)
		return -EINVAL;
#endif
	if ((attr->sample_type & PERF_SAMPLE_WEIGHT) &&
	    (attr->sample_type & PERF_SAMPLE_WEIGHT_STRUCT))
		return -EINVAL;

	if (!attr->inherit && attr->inherit_thread)
		return -EINVAL;

	if (attr->remove_on_exec && attr->enable_on_exec)
		return -EINVAL;

	if (attr->sigtrap && !attr->remove_on_exec)
		return -EINVAL;

out:
	return ret;

err_size:
	safec_put_uattr_size(uattr, sizeof(*attr));
	ret = -E2BIG;
	goto out;
}

__unsafe static void mutex_lock_double(struct mutex *a, struct mutex *b)
{
	if (b < a)
		swap(a, b);

	mutex_lock(a);
	mutex_lock_nested(b, SINGLE_DEPTH_NESTING);
}

static int
perf_event_set_output(struct perf_event *event, struct perf_event *output_event)
{
	struct perf_buffer *rb = NULL;
	int ret = -EINVAL;

	if (!output_event) {
		mutex_lock(&event->mmap_mutex);
		goto set;
	}

	/* don't allow circular references */
	if (event == output_event)
		goto out;

	/*
	 * Don't allow cross-cpu buffers
	 */
	if (output_event->cpu != event->cpu)
		goto out;

	/*
	 * If its not a per-cpu rb, it must be the same task.
	 */
	if (output_event->cpu == -1 &&
	    safec_event_target(output_event) != safec_event_target(event))
		goto out;

	/*
	 * Mixing clocks in the same buffer is trouble you don't need.
	 */
	if (!safec_event_same_clock(output_event, event))
		goto out;

	/*
	 * Either writing ring buffer from beginning or from end.
	 * Mixing is not allowed.
	 */
	if (safec_is_write_backward(output_event) != safec_is_write_backward(event))
		goto out;

	/*
	 * If both events generate aux data, they must be on the same PMU
	 */
	if (safec_has_aux(event) && safec_has_aux(output_event) &&
	    safec_event_pmu(event) != safec_event_pmu(output_event))
		goto out;

	/*
	 * Hold both mmap_mutex to serialize against perf_mmap_close().  Since
	 * output_event is already on rb->event_list, and the list iteration
	 * restarts after every removal, it is guaranteed this new event is
	 * observed *OR* if output_event is already removed, it's guaranteed we
	 * observe !rb->mmap_count.
	 */
	mutex_lock_double(&event->mmap_mutex, &output_event->mmap_mutex);
set:
	/* Can't redirect output if we've got an active mmap() */
	if (refcount_read(&event->mmap_count))
		goto unlock;

	if (output_event) {
		if (output_event->state <= PERF_EVENT_STATE_REVOKED)
			goto unlock;

		/* get the rb we want to redirect to */
		rb = ring_buffer_get(output_event);
		if (!rb)
			goto unlock;

		/* did we race against perf_mmap_close() */
		if (!refcount_read(&rb->mmap_count)) {
			ring_buffer_put(rb);
			goto unlock;
		}
	}

	ring_buffer_attach(event, rb);

	ret = 0;
unlock:
	mutex_unlock(&event->mmap_mutex);
	if (output_event)
		mutex_unlock(&output_event->mmap_mutex);

out:
	return ret;
}

static int perf_event_set_clock(struct perf_event *event, clockid_t clk_id)
{
	struct pmu *__safec_nullable pmu;
	bool nmi_safe = false;

	switch (clk_id) {
	case CLOCK_MONOTONIC:
		safec_event_set_clock_fn(event, &ktime_get_mono_fast_ns);
		nmi_safe = true;
		break;

	case CLOCK_MONOTONIC_RAW:
		safec_event_set_clock_fn(event, &ktime_get_raw_fast_ns);
		nmi_safe = true;
		break;

	case CLOCK_REALTIME:
		safec_event_set_clock_fn(event, &ktime_get_real_ns);
		break;

	case CLOCK_BOOTTIME:
		safec_event_set_clock_fn(event, &ktime_get_boottime_ns);
		break;

	case CLOCK_TAI:
		safec_event_set_clock_fn(event, &ktime_get_clocktai_ns);
		break;

	default:
		return -EINVAL;
	}

	pmu = safec_event_pmu(event);
	if (!nmi_safe && (!pmu || !(pmu->capabilities & PERF_PMU_CAP_NO_NMI)))
		return -EINVAL;

	return 0;
}

static bool
perf_check_permission(struct perf_event_attr *attr, struct task_struct *task)
{
	unsigned int ptrace_mode = PTRACE_MODE_READ_REALCREDS;
	bool is_capable = perfmon_capable();

	if (attr->sigtrap) {
		/*
		 * perf_event_attr::sigtrap sends signals to the other task.
		 * Require the current task to also have CAP_KILL.
		 */
		is_capable &= safec_task_ns_capable(task, CAP_KILL);

		/*
		 * If the required capabilities aren't available, checks for
		 * ptrace permissions: upgrade to ATTACH, since sending signals
		 * can effectively change the target task.
		 */
		ptrace_mode = PTRACE_MODE_ATTACH_REALCREDS;
	}

	/*
	 * Preserve ptrace permission check for backwards compatibility. The
	 * ptrace check also includes checks that the current task and other
	 * task have matching uids, and is therefore not done here explicitly.
	 */
	return is_capable || ptrace_may_access(task, ptrace_mode);
}

/**
 * sys_perf_event_open - open a performance event, associate it to a task/cpu
 *
 * @attr_uptr:	event_id type attributes for monitoring/sampling
 * @pid:		target pid
 * @cpu:		target cpu
 * @group_fd:		group leader event fd
 * @flags:		perf event open flags
 */
__unsafe static __always_inline struct perf_cpu_context *
safec_ctx_to_cpuctx(struct perf_event_context *ctx)
{
	return container_of(ctx, struct perf_cpu_context, ctx);
}

__unsafe static __always_inline bool safec_perf_cpu_is_online(int cpu)
{
	return per_cpu_ptr(&perf_cpu_context, cpu)->online;
}

__unsafe static __always_inline void
safec_move_group_into_ctx(struct perf_event_context *ctx,
			  struct perf_event *event)
{
	struct perf_event *ml = safec_event_leader(event);
	struct perf_event *sibling;
	struct perf_event_pmu_context *ev_epc;

	perf_remove_from_context(ml, 0);
	put_pmu_ctx(safec_event_epc(ml));

	safec_for_each_entry(safec_sib_list, sibling, &ml->sibling_list) {
		perf_remove_from_context(sibling, 0);
		put_pmu_ctx(safec_event_epc(sibling));
	}

	ev_epc = safec_event_epc(event);
	safec_for_each_entry(safec_sib_list, sibling, &ml->sibling_list) {
		safec_event_set_epc(sibling, ev_epc);
		get_pmu_ctx(ev_epc);
		perf_event__state_init(sibling);
		perf_install_in_context(ctx, sibling, sibling->cpu);
	}

	safec_event_set_epc(ml, ev_epc);
	get_pmu_ctx(ev_epc);
	perf_event__state_init(ml);
	perf_install_in_context(ctx, ml, ml->cpu);
}

__unsafe static __always_inline int
safec_perf_event_open_install(struct perf_event_context *ctx,
			      struct perf_event *event,
			      int event_fd, int f_flags, int move_group)
{
	struct task_struct *__safec_nullable task = safec_ctx_task(ctx);
	struct file *event_file;

	event_file = safec_perf_event_getfile(event, &perf_fops, f_flags);
	if (IS_ERR(event_file))
		return PTR_ERR(event_file);

	if (move_group)
		safec_move_group_into_ctx(ctx, event);

	perf_event__header_size(event);
	perf_event__id_header_size(event);

	safec_event_set_owner_curr(event);

	perf_install_in_context(ctx, event, event->cpu);
	perf_unpin_context(ctx);

	mutex_unlock(&ctx->mutex);

	safec_current_perf_mutex_lock();
	safec_current_add_owner_entry(event);
	safec_current_perf_mutex_unlock();

	if (task) {
		safec_up_read_exec_update(task);
		put_task_struct(task);
	}

	fd_install(event_fd, event_file);
	return 0;
}

SYSCALL_DEFINE5(perf_event_open,
		struct perf_event_attr __user *, attr_uptr,
		pid_t, pid, int, cpu, int, group_fd, unsigned long, flags)
{
#ifdef __SAFE_C__
	struct perf_event *__single __safec_nullable group_leader = NULL;
	struct perf_event *__single __safec_nullable output_event = NULL;
	struct perf_event_pmu_context *pmu_ctx;
	struct perf_event *event, *sibling;
	struct perf_event_attr attr;
	struct perf_event_context *ctx;
	struct file *event_file = NULL;
	struct task_struct *__safec_nullable task = 0;
	struct safec_task_box task_box = {};
#else
	struct perf_event *group_leader = NULL, *output_event = NULL;
	struct perf_event_pmu_context *pmu_ctx;
	struct perf_event *event, *sibling;
	struct perf_event_attr attr;
	struct perf_event_context *ctx;
	struct file *event_file = NULL;
	struct task_struct *task = NULL;
	struct safec_task_box task_box = {};
#endif
	struct pmu *_Static __safec_nullable pmu;
	int event_fd;
	int move_group = 0;
	int err, srcu_idx;
	int f_flags = O_RDWR;
	int cgroup_fd = -1;
	struct fd group = EMPTY_FD;

	/* for future expandability... */
	if (flags & ~PERF_FLAG_ALL)
		return -EINVAL;

	err = perf_copy_attr(attr_uptr, &attr);
	if (err)
		return err;

	/* Do we allow access to perf_event_open(2) ? */
	err = security_perf_event_open(PERF_SECURITY_OPEN);
	if (err)
		return err;

	if (!attr.exclude_kernel || attr.text_poke ||
	    ((attr.sample_type & PERF_SAMPLE_CALLCHAIN) &&
	     !attr.exclude_callchain_kernel)) {
		err = perf_allow_kernel();
		if (err)
			return err;
	}

	if (attr.namespaces) {
		if (!perfmon_capable())
			return -EACCES;
	}

	if (attr.freq) {
		if (attr.sample_freq > sysctl_perf_event_sample_rate)
			return -EINVAL;
	} else {
		if (attr.sample_period & (1ULL << 63))
			return -EINVAL;
	}

	/* Only privileged users can get physical addresses */
	if ((attr.sample_type & PERF_SAMPLE_PHYS_ADDR)) {
		err = perf_allow_kernel();
		if (err)
			return err;
	}

	/* REGS_INTR can leak data, lockdown must prevent this */
	if (attr.sample_type & PERF_SAMPLE_REGS_INTR) {
		err = security_locked_down(LOCKDOWN_PERF);
		if (err)
			return err;
	}

	/*
	 * In cgroup mode, the pid argument is used to pass the fd
	 * opened to the cgroup directory in cgroupfs. The cpu argument
	 * designates the cpu on which to monitor threads from that
	 * cgroup.
	 */
	if ((flags & PERF_FLAG_PID_CGROUP) && (pid == -1 || cpu == -1))
		return -EINVAL;

	if (flags & PERF_FLAG_FD_CLOEXEC)
		f_flags |= O_CLOEXEC;

	event_fd = get_unused_fd_flags(f_flags);
	if (event_fd < 0)
		return event_fd;

	/*
	 * Event creation should be under SRCU, see perf_pmu_unregister().
	 */
	srcu_idx = pmus_srcu_read_lock();

	group = fdget(group_fd);     // group_fd == -1 => empty
	if (group_fd != -1) {
		if (!safec_perf_is_fd_event(&group, &perf_fops)) {
			err = -EBADF;
			goto err_fd;
		}
		group_leader = safec_perf_fd_event(&group);
		if (!group_leader || group_leader->state <= PERF_EVENT_STATE_EXIT) {
			err = -ENODEV;
			goto err_fd;
		}
		if (flags & PERF_FLAG_FD_OUTPUT)
			output_event = group_leader;
		if (flags & PERF_FLAG_FD_NO_GROUP)
			group_leader = NULL;
	}

	if (pid != -1 && !(flags & PERF_FLAG_PID_CGROUP)) {
		err = find_lively_task_by_vpid_box(pid, &task_box);
		if (err)
			goto err_fd;
		task = safec_task_box_get(&task_box);
	}

	if (task && group_leader &&
	    group_leader->attr.inherit != attr.inherit) {
		err = -EINVAL;
		goto err_task;
	}

	if (flags & PERF_FLAG_PID_CGROUP)
		cgroup_fd = pid;

	event = perf_event_alloc(&attr, cpu, task, group_leader, NULL,
				 NULL, NULL, cgroup_fd);
	if (IS_ERR(event)) {
		err = PTR_ERR(event);
		goto err_task;
	}

	pmu = safec_pmu_static(safec_event_pmu(event));
	if (!pmu) {
		WARN_ON_ONCE(1);
		err = -EINVAL;
		goto err_alloc;
	}

	if (safec_is_sampling_event(event)) {
		if (pmu->capabilities & PERF_PMU_CAP_NO_INTERRUPT) {
			err = -EOPNOTSUPP;
			goto err_alloc;
		}
	}

	/*
	 * Special case software events and allow them to be part of
	 * any hardware group.
	 */
	if (attr.use_clockid) {
		err = perf_event_set_clock(event, attr.clockid);
		if (err)
			goto err_alloc;
	}

	if (pmu->task_ctx_nr == perf_sw_context)
		event->event_caps |= PERF_EV_CAP_SOFTWARE;

	if (task) {
		err = safec_down_read_exec_update(task);
		if (err)
			goto err_alloc;

		/*
		 * We must hold exec_update_lock across this and any potential
		 * perf_install_in_context() call for this new event to
		 * serialize against exec() altering our credentials (and the
		 * perf_event_exit_task() that could imply).
		 */
		err = -EACCES;
		if (!perf_check_permission(&attr, task))
			goto err_cred;
	}

	/*
	 * Get the target context (task or percpu):
	 */
	ctx = find_get_context(task, event);
	if (IS_ERR(ctx)) {
		err = PTR_ERR(ctx);
		goto err_cred;
	}

	mutex_lock(&ctx->mutex);

	if (__safec_perf_is_task_tombstone(safec_ctx_task(ctx))) {
		err = -ESRCH;
		goto err_locked;
	}

	if (!task) {
		/*
		 * Check if the @cpu we're creating an event for is online.
		 *
		 * We use the perf_cpu_context::ctx::mutex to serialize against
		 * the hotplug notifiers. See perf_event_{init,exit}_cpu().
		 */
		if (!safec_perf_cpu_is_online(event->cpu)) {
			err = -ENODEV;
			goto err_locked;
		}
	}

	if (group_leader) {
		err = -EINVAL;

		/*
		 * Do not allow a recursive hierarchy (this new sibling
		 * becoming part of another group-sibling):
		 */
		if (safec_event_leader(group_leader) != group_leader)
			goto err_locked;

		/* All events in a group should have the same clock */
		if (!safec_event_same_clock(group_leader, event))
			goto err_locked;

		/*
		 * Make sure we're both events for the same CPU;
		 * grouping events for different CPUs is broken; since
		 * you can never concurrently schedule them anyhow.
		 */
		if (group_leader->cpu != event->cpu)
			goto err_locked;

		/*
		 * Make sure we're both on the same context; either task or cpu.
		 */
		if (safec_event_ctx(group_leader) != ctx)
			goto err_locked;

		/* Recheck under ctx::mutex to serialize against remove-on-exec. */
		if (group_leader->state <= PERF_EVENT_STATE_EXIT) {
			err = -ENODEV;
			goto err_locked;
		}

		/*
		 * Only a group leader can be exclusive or pinned
		 */
		if (attr.exclusive || attr.pinned)
			goto err_locked;

		if (safec_is_software_event(event) &&
		    !safec_in_software_context(group_leader)) {
			struct perf_event_pmu_context *__safec_nullable leader_epc;

			/*
			 * If the event is a sw event, but the group_leader
			 * is on hw context.
			 *
			 * Allow the addition of software events to hw
			 * groups, this is safe because software events
			 * never fail to schedule.
			 *
			 * Note the comment that goes with struct
			 * perf_event_pmu_context.
			 */
			leader_epc = safec_event_epc(group_leader);
			if (!leader_epc)
				goto err_locked;
			pmu = safec_pmu_static(safec_epc_pmu(leader_epc));
			if (!pmu)
				goto err_locked;
		} else if (!safec_is_software_event(event)) {
			struct perf_event_pmu_context *__safec_nullable leader_epc;

			if (safec_is_software_event(group_leader) &&
			    (group_leader->group_caps & PERF_EV_CAP_SOFTWARE)) {
				/*
				 * In case the group is a pure software group, and we
				 * try to add a hardware event, move the whole group to
				 * the hardware context.
				 */
				move_group = 1;
			}

			/* Don't allow group of multiple hw events from different pmus */
			leader_epc = safec_event_epc(group_leader);
			if (!safec_in_software_context(group_leader) &&
			    (!leader_epc || safec_epc_pmu(leader_epc) != pmu))
				goto err_locked;
		}
	}

	/*
	 * Now that we're certain of the pmu; find the pmu_ctx.
	 */
	pmu = safec_event_pmu(event);
	if (!pmu) {
		WARN_ON_ONCE(1);
		err = -EINVAL;
		goto err_locked;
	}
	pmu_ctx = safec_find_get_pmu_ctx_own(ctx, event);
	if (IS_ERR(pmu_ctx)) {
		err = PTR_ERR(pmu_ctx);
		goto err_locked;
	}
	safec_event_set_epc(event, pmu_ctx);

	if ((flags & PERF_FLAG_FD_OUTPUT) && group_fd != -1) {
		struct perf_event *__safec_nullable oe = safec_perf_fd_event(&group);

		if (oe) {
			err = perf_event_set_output(event, oe);
			if (err)
				goto err_context;
		}
	}

	if (!perf_event_validate_size(event)) {
		err = -E2BIG;
		goto err_context;
	}

	if (perf_need_aux_event(event) &&
	    !safec_get_aux_event_own_leader(event, group_fd != -1)) {
		err = -EINVAL;
		goto err_context;
	}

	/*
	 * Must be under the same ctx::mutex as perf_install_in_context(),
	 * because we need to serialize with concurrent event creation.
	 */
	if (!exclusive_event_installable(event, ctx)) {
		err = -EBUSY;
		goto err_context;
	}

	WARN_ON_ONCE(safec_ctx_parent(ctx));

	err = safec_perf_event_open_install(ctx, event, event_fd,
					    f_flags, move_group);
	if (err)
		goto err_context;

	fdput(group);
	pmus_srcu_read_unlock(srcu_idx);
	return event_fd;

err_context:
	if (safec_event_epc(event)) {
		put_pmu_ctx(safec_event_epc(event));
		safec_event_set_epc(event, NULL); /* _free_event() */
	}
err_locked:
	mutex_unlock(&ctx->mutex);
	perf_unpin_context(ctx);
	put_ctx(ctx);
err_cred:
	if (task)
		safec_up_read_exec_update(task);
err_alloc:
	put_event(event);
err_task:
	if (task)
		put_task_struct(task);
err_fd:
	fdput(group);
	pmus_srcu_read_unlock(srcu_idx);
	put_unused_fd(event_fd);
	return err;
}

/**
 * perf_event_create_kernel_counter
 *
 * @attr: attributes of the counter to create
 * @cpu: cpu in which the counter is bound
 * @task: task to profile (NULL for percpu)
 * @overflow_handler: callback to trigger when we hit the event
 * @context: context data could be used in overflow_handler callback
 */
struct perf_event *
perf_event_create_kernel_counter(struct perf_event_attr *attr, int cpu,
				 struct task_struct *__safec_nullable task,
				 perf_overflow_handler_t overflow_handler,
				 void *__safec_nullable context)
{
	struct perf_event_pmu_context *pmu_ctx;
	struct perf_event_context *ctx;
	struct perf_event *event;
	struct pmu *pmu;
	int err, srcu_idx;

	/*
	 * Grouping is not supported for kernel events, neither is 'AUX',
	 * make sure the caller's intentions are adjusted.
	 */
	if (attr->aux_output || attr->aux_action)
		return __safec_perf_err_event(-EINVAL);

	/*
	 * Event creation should be under SRCU, see perf_pmu_unregister().
	 */
	srcu_idx = pmus_srcu_read_lock();

	event = perf_event_alloc(attr, cpu, task, NULL, NULL,
				 overflow_handler, context, -1);
	if (IS_ERR(event)) {
		err = PTR_ERR(event);
		goto err;
	}

	/* Mark owner so we could distinguish it from user events. */
	__safec_perf_set_owner_tombstone(event);
	pmu = safec_event_pmu(event);
	if (!pmu) {
		WARN_ON_ONCE(1);
		err = -EINVAL;
		goto err_alloc;
	}

	if (pmu->task_ctx_nr == perf_sw_context)
		event->event_caps |= PERF_EV_CAP_SOFTWARE;

	/*
	 * Get the target context (task or percpu):
	 */
	ctx = find_get_context(task, event);
	if (IS_ERR(ctx)) {
		err = PTR_ERR(ctx);
		goto err_alloc;
	}

	WARN_ON_ONCE(safec_ctx_parent(ctx));
	mutex_lock(&ctx->mutex);
	if (__safec_perf_is_task_tombstone(safec_ctx_task(ctx))) {
		err = -ESRCH;
		goto err_unlock;
	}

	pmu = safec_event_pmu(event);
	if (!pmu) {
		WARN_ON_ONCE(1);
		err = -EINVAL;
		goto err_unlock;
	}
	pmu_ctx = safec_find_get_pmu_ctx_own(ctx, event);
	if (IS_ERR(pmu_ctx)) {
		err = PTR_ERR(pmu_ctx);
		goto err_unlock;
	}
	safec_event_set_epc(event, pmu_ctx);

	if (!task) {
		/*
		 * Check if the @cpu we're creating an event for is online.
		 *
		 * We use the perf_cpu_context::ctx::mutex to serialize against
		 * the hotplug notifiers. See perf_event_{init,exit}_cpu().
		 */
		struct perf_cpu_context *cpuctx = safec_ctx_to_cpuctx(ctx);

		if (!cpuctx->online) {
			err = -ENODEV;
			goto err_pmu_ctx;
		}
	}

	if (!exclusive_event_installable(event, ctx)) {
		err = -EBUSY;
		goto err_pmu_ctx;
	}

	perf_install_in_context(ctx, event, event->cpu);
	perf_unpin_context(ctx);
	mutex_unlock(&ctx->mutex);

	pmus_srcu_read_unlock(srcu_idx);
	return event;

err_pmu_ctx:
	pmu_ctx = safec_event_epc(event);
	if (pmu_ctx)
		put_pmu_ctx(pmu_ctx);
	event->pmu_ctx = NULL; /* _free_event() */
err_unlock:
	mutex_unlock(&ctx->mutex);
	perf_unpin_context(ctx);
	put_ctx(ctx);
err_alloc:
	put_event(event);
err:
	pmus_srcu_read_unlock(srcu_idx);
	return __safec_perf_err_event(err);
}
EXPORT_SYMBOL_GPL(perf_event_create_kernel_counter);

__unsafe static bool
safec_pmu_detach_one(struct perf_event_context *ctx, struct pmu *pmu,
		     struct list_head *events)
{
	struct perf_event *event;

	list_for_each_entry(event, &ctx->event_list, event_entry) {
		if (!event->pmu_ctx || event->pmu_ctx->pmu != pmu)
			continue;

		perf_remove_from_context(event, 0);
		put_pmu_ctx(event->pmu_ctx);
		list_add(&event->migrate_entry, events);
		return true;
	}
	return false;
}

static void __perf_pmu_remove(struct perf_event_context *ctx, struct pmu *pmu,
			      struct list_head *events)
{
	while (safec_pmu_detach_one(ctx, pmu, events))
		;
}

__unsafe static __always_inline void
safec_pmu_install_event_impl(struct pmu *pmu, struct perf_event_context *ctx,
			     int cpu, struct perf_event *event)
{
	struct perf_event_pmu_context *epc;
	struct perf_event_context *old_ctx = safec_event_ctx(event);

	get_ctx(ctx); /* normally find_get_context() */

	event->cpu = cpu;
	epc = find_get_pmu_context(pmu, ctx, event);
	safec_event_set_epc(event, epc);

	if (event->state >= PERF_EVENT_STATE_OFF)
		event->state = PERF_EVENT_STATE_INACTIVE;
	perf_install_in_context(ctx, event, cpu);

	/*
	 * Now that event->ctx is updated and visible, put the old ctx.
	 */
	put_ctx(old_ctx);
}

static void __perf_pmu_install_event(struct pmu *pmu,
				     struct perf_event_context *ctx,
				     int cpu, struct perf_event *event)
{
	safec_pmu_install_event_impl(pmu, ctx, cpu, event);
}

__unsafe static struct perf_event *__safec_nullable
safec_mig_pop(struct list_head *events, bool nonleader_only)
{
	struct perf_event *event;

	list_for_each_entry(event, events, migrate_entry) {
		if (nonleader_only && event->group_leader == event)
			continue;
		list_del(&event->migrate_entry);
		return event;
	}
	return NULL;
}

static void __perf_pmu_install(struct perf_event_context *ctx,
			       int cpu, struct pmu *pmu, struct list_head *events)
{
	struct perf_event *event;

	/*
	 * Re-instate events in 2 passes.
	 *
	 * Skip over group leaders and only install siblings on this first
	 * pass, siblings will not get enabled without a leader, however a
	 * leader will enable its siblings, even if those are still on the old
	 * context.
	 */
	while ((event = safec_mig_pop(events, true)))
		__perf_pmu_install_event(pmu, ctx, cpu, event);

	/*
	 * Once all the siblings are setup properly, install the group leaders
	 * to make it go.
	 */
	while ((event = safec_mig_pop(events, false)))
		__perf_pmu_install_event(pmu, ctx, cpu, event);
}

void perf_pmu_migrate_context(struct pmu *pmu, int src_cpu, int dst_cpu)
{
	struct perf_event_context *src_ctx, *dst_ctx;
	LIST_HEAD(events);

	/*
	 * Since per-cpu context is persistent, no need to grab an extra
	 * reference.
	 */
	src_ctx = &perf_cpu_cpuctx(src_cpu)->ctx;
	dst_ctx = &perf_cpu_cpuctx(dst_cpu)->ctx;

	/*
	 * See perf_event_ctx_lock() for comments on the details
	 * of swizzling perf_event::ctx.
	 */
	mutex_lock_double(&src_ctx->mutex, &dst_ctx->mutex);

	__perf_pmu_remove(src_ctx, pmu, &events);

	if (!list_empty(&events)) {
		/*
		 * Wait for the events to quiesce before re-instating them.
		 */
		synchronize_rcu();

		__perf_pmu_install(dst_ctx, dst_cpu, pmu, &events);
	}

	mutex_unlock(&dst_ctx->mutex);
	mutex_unlock(&src_ctx->mutex);
}
EXPORT_SYMBOL_GPL(perf_pmu_migrate_context);

__unsafe static __always_inline void
safec_perf_event_read_event(struct perf_event *child_event,
			    const struct task_struct *task)
{
	perf_event_read_event(child_event, (struct task_struct *)task);
}

static void sync_child_event(struct perf_event *child_event,
			     const struct task_struct *task)
{
	struct perf_event *__safec_nullable parent_event = safec_event_parent(child_event);
	u64 child_val;

	if (!parent_event)
		return;

	if (child_event->attr.inherit_stat) {
		if (task && !__safec_perf_is_task_tombstone(task))
			safec_perf_event_read_event(child_event, task);
	}

	child_val = perf_event_count(child_event, false);

	parent_event = safec_event_parent(child_event);
	if (!parent_event)
		return;
	/*
	 * Add back the child's count to the parent's count:
	 */
	atomic64_add(child_val, &parent_event->child_count);
	atomic64_add(child_event->total_time_enabled,
		     &parent_event->child_total_time_enabled);
	atomic64_add(child_event->total_time_running,
		     &parent_event->child_total_time_running);
}

static void
perf_event_exit_event(struct perf_event *event,
		      const struct task_struct *__safec_nullable task,
		      unsigned long detach_flags)
{
	struct perf_event *__safec_nullable parent_event = safec_event_parent(event);
	unsigned int attach_state = 0;

	detach_flags |= DETACH_EXIT;

	if (parent_event) {
		/*
		 * Do not destroy the 'original' grouping; because of the
		 * context switch optimization the original events could've
		 * ended up in a random child task.
		 *
		 * If we were to destroy the original group, all group related
		 * operations would cease to function properly after this
		 * random child dies.
		 *
		 * Do destroy all inherited groups, we don't care about those
		 * and being thorough is better.
		 */
		detach_flags |= DETACH_GROUP | DETACH_CHILD;
		mutex_lock(&parent_event->child_mutex);
		/* PERF_ATTACH_ITRACE might be set concurrently */
		attach_state = READ_ONCE(event->attach_state);

		if (attach_state & PERF_ATTACH_CHILD)
			sync_child_event(event, task);
	}

	if (detach_flags & DETACH_REVOKE)
		detach_flags |= DETACH_GROUP;

	perf_remove_from_context(event, detach_flags);
	parent_event = safec_event_parent(event);
	/*
	 * Child events can be freed.
	 */
	if (parent_event) {
		mutex_unlock(&parent_event->child_mutex);

		/*
		 * Match the refcount initialization. Make sure it doesn't happen
		 * twice if pmu_detach_event() calls it on an already exited task.
		 */
		if (attach_state & PERF_ATTACH_CHILD) {
			/*
			 * Kick perf_poll() for is_event_hup();
			 */
			perf_event_wakeup(parent_event);
			/*
			 * pmu_detach_event() will have an extra refcount.
			 * perf_pending_task() might have one too.
			 */
			put_event(event);
		}

		return;
	}

	/*
	 * Parent events are governed by their filedesc, retain them.
	 */
	perf_event_wakeup(event);
}

__unsafe static inline struct perf_event_context *__safec_nullable
safec_perf_exit_detach_ctx(struct perf_event_context *ctx)
{
	struct task_struct *task = ctx->task;
	struct perf_event_context *clone_ctx;

	RCU_INIT_POINTER(task->perf_event_ctxp, NULL);
	put_ctx(ctx); /* cannot be last */
	__safec_perf_set_ctx_task_tombstone(ctx);
	clone_ctx = unclone_ctx(ctx);
	put_task_struct(task); /* cannot be last */
	return clone_ctx;
}

__unsafe static __always_inline void
safec_perf_exit_task_report(struct task_struct *task,
			    struct perf_event_context *ctx, bool exit)
{
	struct perf_event *child_event, *next = NULL;

	if (exit)
		perf_event_task(task, ctx, 0);

	safec_for_each_entry_safe(safec_evt_list, child_event, next,
				  &ctx->event_list)
		perf_event_exit_event(child_event, exit ? task : 0, 0);
}

__unsafe static __always_inline long
safec_inherit_set_pmu_ctx(struct perf_event *child_event)
{
	struct perf_event *parent_event = safec_event_parent(child_event);
	struct perf_event_pmu_context *parent_epc = safec_event_epc(parent_event);
	struct pmu *parent_pmu = safec_epc_pmu(parent_epc);
	struct perf_event_pmu_context *pmu_ctx;

	if (!parent_pmu)
		return -EINVAL;
	pmu_ctx = find_get_pmu_context(parent_pmu, safec_event_ctx(child_event),
				       child_event);
	if (IS_ERR(pmu_ctx))
		return PTR_ERR(pmu_ctx);
	safec_event_set_epc(child_event, pmu_ctx);
	return 0;
}

__unsafe static __always_inline void
perf_event_exit_task_context_impl(struct task_struct *task, bool exit)
{
	struct perf_event_context *ctx, *clone_ctx = NULL;

	ctx = perf_pin_task_context(task);
	if (!ctx)
		return;

	mutex_lock(&ctx->mutex);
	raw_spin_lock_irq(&ctx->lock);
	if (exit)
		task_ctx_sched_out(ctx, NULL, EVENT_ALL);

	clone_ctx = safec_perf_exit_detach_ctx(ctx);
	raw_spin_unlock_irq(&ctx->lock);

	if (clone_ctx)
		put_ctx(clone_ctx);

	safec_perf_exit_task_report(task, ctx, exit);
	mutex_unlock(&ctx->mutex);

	if (!exit) {
		wait_var_event(&ctx->refcount,
			       refcount_read(&ctx->refcount) == 1);
	}
	put_ctx(ctx);
}

__unsafe static __always_inline struct perf_event *__safec_nullable
safec_inherit_attach_child(struct perf_event *child_event, int srcu_idx,
			   enum perf_event_state parent_state)
{
	struct perf_event *parent_event = safec_event_parent(child_event);
	struct perf_event_context *child_ctx = safec_event_ctx(child_event);
	unsigned long flags;

	mutex_lock(&parent_event->child_mutex);
	if (is_orphaned_event(parent_event) ||
	    !atomic_long_inc_not_zero(&parent_event->refcount)) {
		mutex_unlock(&parent_event->child_mutex);
		pmus_srcu_read_unlock(srcu_idx);
		free_event(child_event);
		return NULL;
	}
	pmus_srcu_read_unlock(srcu_idx);

	if (parent_state >= PERF_EVENT_STATE_INACTIVE)
		child_event->state = PERF_EVENT_STATE_INACTIVE;
	else
		child_event->state = PERF_EVENT_STATE_OFF;

	if (parent_event->attr.freq) {
		u64 sample_period = parent_event->hw.sample_period;
		struct hw_perf_event *hwc = &child_event->hw;

		hwc->sample_period = sample_period;
		hwc->last_period = sample_period;
		local64_set(&hwc->period_left, sample_period);
	}

	safec_event_copy_overflow(child_event, parent_event);
	perf_event__header_size(child_event);
	perf_event__id_header_size(child_event);

	raw_spin_lock_irqsave(&child_ctx->lock, flags);
	add_event_to_ctx(child_event, child_ctx);
	child_event->attach_state |= PERF_ATTACH_CHILD;
	raw_spin_unlock_irqrestore(&child_ctx->lock, flags);

	list_add_tail(&child_event->child_list, &parent_event->child_list);
	mutex_unlock(&parent_event->child_mutex);

	return child_event;
}

static void perf_event_exit_task_context(struct task_struct *task, bool exit)
{
	perf_event_exit_task_context_impl(task, exit);
}

/*
 * When a task exits, feed back event values to parent events.
 *
 * Can be called with exec_update_lock held when called from
 * setup_new_exec().
 */
__unsafe static struct perf_event *__safec_nullable
safec_owner_list_pop(struct task_struct *task)
{
	struct perf_event *event;

	event = list_first_entry_or_null(&task->perf_event_list,
					 struct perf_event, owner_entry);
	if (event)
		list_del_init(&event->owner_entry);
	return event;
}

void perf_event_exit_task(struct task_struct *task)
{
	struct perf_event *event;

	WARN_ON_ONCE(!safec_is_current(task));

	mutex_lock(&task->perf_event_mutex);
	while ((event = safec_owner_list_pop(task))) {
		/*
		 * Ensure the list deletion is visible before we clear
		 * the owner, closes a race against perf_release() where
		 * we need to serialize on the owner->perf_event_mutex.
		 */
		safec_event_clear_owner_rel(event);
	}
	mutex_unlock(&task->perf_event_mutex);

	perf_event_exit_task_context(task, true);

	/*
	 * The perf_event_exit_task_context calls perf_event_task
	 * with task's task_ctx, which generates EXIT events for
	 * task contexts and sets task->perf_event_ctxp[] to NULL.
	 * At this point we need to send EXIT events to cpu contexts.
	 */
	perf_event_task(task, NULL, 0);

	/*
	 * Detach the perf_ctx_data for the system-wide event.
	 *
	 * Done without holding global_ctx_data_rwsem; typically
	 * attach_global_ctx_data() will skip over this task, but otherwise
	 * attach_task_ctx_data() will observe PF_EXITING.
	 */
	detach_task_ctx_data(task);
}

/*
 * Free a context as created by inheritance by perf_event_init_task() below,
 * used by fork() in case of fail.
 *
 * Even though the task has never lived, the context and events have been
 * exposed through the child_list, so we must take care tearing it all down.
 */
void perf_event_free_task(struct task_struct *task)
{
	perf_event_exit_task_context(task, false);
}

void perf_event_delayed_put(struct task_struct *task)
{
	WARN_ON_ONCE(task->perf_event_ctxp);
}

__unsafe struct file *perf_event_get(unsigned int fd)
{
	struct file *file = fget(fd);
	if (!file)
		return __safec_perf_err_file(-EBADF);

	if (file->f_op != &perf_fops) {
		fput(file);
		return __safec_perf_err_file(-EBADF);
	}

	return file;
}

const struct perf_event *perf_get_event(struct file *file)
{
	if (!safec_file_has_fops(file, &perf_fops))
		return __safec_perf_err_cevent(-EINVAL);

	return __safec_perf_file_event(file);
}

const struct perf_event_attr *perf_event_attrs(struct perf_event *event)
{
	if (!event)
		return __safec_perf_err_cattr(-EINVAL);

	return &event->attr;
}

int perf_allow_kernel(void)
{
	if (sysctl_perf_event_paranoid > 1 && !perfmon_capable())
		return -EACCES;

	return security_perf_event_open(PERF_SECURITY_KERNEL);
}
EXPORT_SYMBOL_GPL(perf_allow_kernel);

int perf_allow_cpu(void)
{
	if (sysctl_perf_event_paranoid > 0 && !perfmon_capable())
		return -EACCES;

	return security_perf_event_open(PERF_SECURITY_CPU);
}
EXPORT_SYMBOL_GPL(perf_allow_cpu);

int perf_allow_tracepoint(void)
{
	if (sysctl_perf_event_paranoid > -1 && !perfmon_capable())
		return -EPERM;

	return security_perf_event_open(PERF_SECURITY_TRACEPOINT);
}
EXPORT_SYMBOL_GPL(perf_allow_tracepoint);

/*
 * Inherit an event from parent task to child task.
 *
 * Returns:
 *  - valid pointer on success
 *  - NULL for orphaned events
 *  - IS_ERR() on error
 */
__unsafe static __always_inline struct perf_event *
safec_inherit_alloc_event(struct perf_event *parent_event,
			  struct task_struct *child,
			  struct perf_event *__safec_nullable group_leader)
{
	return perf_event_alloc(&parent_event->attr, parent_event->cpu, child,
				group_leader, parent_event, NULL, NULL, -1);
}

static struct perf_event *__safec_nullable
inherit_event(struct perf_event *parent_event,
	      struct task_struct *child,
	      struct perf_event *__safec_nullable group_leader)
{
	enum perf_event_state parent_state = parent_event->state;
	struct perf_event *__safec_nullable grandparent;
	struct perf_event_pmu_context *__safec_nullable parent_epc;
	struct perf_event_pmu_context *pmu_ctx;
	struct perf_event_context *__safec_nullable child_ctx;
	struct perf_event *child_event;
	unsigned long flags;
	int srcu_idx;

	/*
	 * Instead of creating recursive hierarchies of events,
	 * we link inherited events back to the original parent,
	 * which has a filp for sure, which we use as the reference
	 * count:
	 */
	grandparent = safec_event_parent(parent_event);
	if (grandparent)
		parent_event = grandparent;

	if (parent_event->state <= PERF_EVENT_STATE_REVOKED)
		return NULL;

	/*
	 * Event creation should be under SRCU, see perf_pmu_unregister().
	 */
	srcu_idx = pmus_srcu_read_lock();

	child_event = safec_inherit_alloc_event(parent_event, child,
						group_leader);
	if (IS_ERR(child_event)) {
		pmus_srcu_read_unlock(srcu_idx);
		return child_event;
	}

	parent_epc = safec_event_epc(parent_event);
	if (!parent_epc) {
		pmus_srcu_read_unlock(srcu_idx);
		free_event(child_event);
		return __safec_perf_err_event(-EINVAL);
	}

	child_ctx = safec_task_rcu_ctxp(child);
	if (!child_ctx) {
		pmus_srcu_read_unlock(srcu_idx);
		free_event(child_event);
		return __safec_perf_err_event(-EINVAL);
	}

	get_ctx(child_ctx);
	safec_event_set_ctx(child_event, child_ctx);

	parent_epc = safec_event_epc(parent_event);
	if (!parent_epc) {
		pmus_srcu_read_unlock(srcu_idx);
		free_event(child_event);
		return __safec_perf_err_event(-EINVAL);
	}
	{
		long err = safec_inherit_set_pmu_ctx(child_event);

		if (err) {
			pmus_srcu_read_unlock(srcu_idx);
			free_event(child_event);
			return __safec_perf_err_event(err);
		}
	}

	/*
	 * is_orphaned_event() and list_add_tail(&parent_event->child_list)
	 * must be under the same lock in order to serialize against
	 * perf_event_release_kernel(), such that either we must observe
	 * is_orphaned_event() or they will observe us on the child_list.
	 */
	return safec_inherit_attach_child(child_event, srcu_idx, parent_state);
}

/*
 * Inherits an event group.
 *
 * This will quietly suppress orphaned events; !inherit_event() is not an error.
 * This matches with perf_event_release_kernel() removing all child events.
 *
 * Returns:
 *  - 0 on success
 *  - <0 on error
 */
__unsafe static __always_inline int
inherit_group_impl(struct perf_event *parent_event,
		   struct perf_event_context *parent_ctx,
		   struct task_struct *child)
{
	struct perf_event *__safec_nullable leader;
	struct perf_event *sub;
	struct perf_event *__safec_nullable child_ctr;

	leader = inherit_event(parent_event, child, NULL);
	if (IS_ERR(leader))
		return PTR_ERR(leader);
	safec_for_each_entry(safec_sib_list, sub, &parent_event->sibling_list) {
		child_ctr = inherit_event(sub, child, leader);
		if (IS_ERR(child_ctr))
			return PTR_ERR(child_ctr);

		if (safec_event_aux(sub) == parent_event && child_ctr &&
		    leader && !perf_get_aux_event(child_ctr, leader))
			return -EINVAL;
	}
	if (leader)
		leader->group_generation = parent_event->group_generation;
	return 0;
}

static int inherit_group(struct perf_event *parent_event,
			 struct perf_event_context *parent_ctx,
			 struct task_struct *child)
{
	return inherit_group_impl(parent_event, parent_ctx, child);
}

static __always_inline struct perf_event_context *__safec_nullable
safec_alloc_init_task_ctx(struct task_struct *child)
{
	struct perf_event_context *child_ctx = alloc_perf_context(child);

	if (child_ctx)
		child->perf_event_ctxp = child_ctx;
	return child_ctx;
}

__unsafe static __always_inline void
safec_ctx_init_parent(struct perf_event_context *child_ctx,
		      struct perf_event_context *parent_ctx)
{
	struct perf_event_context *cloned_ctx = parent_ctx->parent_ctx;

	if (cloned_ctx) {
		child_ctx->parent_ctx = cloned_ctx;
		child_ctx->parent_gen = parent_ctx->parent_gen;
	} else {
		child_ctx->parent_ctx = parent_ctx;
		child_ctx->parent_gen = parent_ctx->generation;
	}
	get_ctx(child_ctx->parent_ctx);
}

/*
 * Creates the child task context and tries to inherit the event-group.
 *
 * Clears @inherited_all on !attr.inherited or error. Note that we'll leave
 * inherited_all set when we 'fail' to inherit an orphaned event; this is
 * consistent with perf_event_release_kernel() removing all child events.
 *
 * Returns:
 *  - 0 on success
 *  - <0 on error
 */
static int
inherit_task_group(struct perf_event *event,
		   struct perf_event_context *parent_ctx,
		   struct task_struct *child,
		   u64 clone_flags, int *inherited_all)
{
	struct perf_event_context *child_ctx;
	int ret;

	if (!event->attr.inherit ||
	    (event->attr.inherit_thread && !(clone_flags & CLONE_THREAD)) ||
	    /* Do not inherit if sigtrap and signal handlers were cleared. */
	    (event->attr.sigtrap && (clone_flags & CLONE_CLEAR_SIGHAND))) {
		*inherited_all = 0;
		return 0;
	}

	child_ctx = safec_task_rcu_ctxp(child);
	if (!child_ctx) {
		/*
		 * This is executed from the parent task context, so
		 * inherit events that have been marked for cloning.
		 * First allocate and initialize a context for the
		 * child.
		 */
		child_ctx = safec_alloc_init_task_ctx(child);
		if (!child_ctx)
			return -ENOMEM;
	}

	ret = inherit_group(event, parent_ctx, child);
	if (ret)
		*inherited_all = 0;

	return ret;
}

/*
 * Initialize the perf_event context in task_struct
 */
static int perf_event_init_context(struct task_struct *child, u64 clone_flags)
{
	struct perf_event_context *__safec_nullable child_ctx;
	struct perf_event_context *__safec_nullable parent_ctx;
	struct perf_event *event;
	int inherited_all = 1;
	unsigned long flags;
	int ret = 0;

	/*
	 * If the parent's context is a clone, pin it so it won't get
	 * swapped under us.
	 */
	parent_ctx = safec_pin_curr_task_ctx_if_set();
	if (!parent_ctx)
		return 0;

	/*
	 * No need to check if parent_ctx != NULL here; since we saw
	 * it non-NULL earlier, the only reason for it to become NULL
	 * is if we exit, and since we're currently in the middle of
	 * a fork we can't be exiting at the same time.
	 */

	/*
	 * Lock the parent list. No need to lock the child - not PID
	 * hashed yet and not running, so nobody can access it.
	 */
	mutex_lock(&parent_ctx->mutex);

	/*
	 * We dont have to disable NMIs - we are only looking at
	 * the list, not manipulating it:
	 */
	perf_event_groups_for_each(event, &parent_ctx->pinned_groups) {
		ret = inherit_task_group(event, parent_ctx, child, clone_flags,
					 &inherited_all);
		if (ret)
			goto out_unlock;
	}

	/*
	 * We can't hold ctx->lock when iterating the ->flexible_group list due
	 * to allocations, but we need to prevent rotation because
	 * rotate_ctx() will change the list from interrupt context.
	 */
	raw_spin_lock_irqsave(&parent_ctx->lock, flags);
	safec_ctx_set_rotate_disable(parent_ctx, 1);
	raw_spin_unlock_irqrestore(&parent_ctx->lock, flags);

	perf_event_groups_for_each(event, &parent_ctx->flexible_groups) {
		ret = inherit_task_group(event, parent_ctx, child, clone_flags,
					 &inherited_all);
		if (ret)
			goto out_unlock;
	}

	raw_spin_lock_irqsave(&parent_ctx->lock, flags);
	safec_ctx_set_rotate_disable(parent_ctx, 0);

	child_ctx = safec_task_rcu_ctxp(child);

	if (child_ctx && inherited_all)
		safec_ctx_init_parent(child_ctx, parent_ctx);

	raw_spin_unlock_irqrestore(&parent_ctx->lock, flags);
out_unlock:
	mutex_unlock(&parent_ctx->mutex);

	perf_unpin_context(parent_ctx);
	put_ctx(parent_ctx);

	return ret;
}

/*
 * Initialize the perf_event context in task_struct
 */
int perf_event_init_task(struct task_struct *child, u64 clone_flags)
{
	int ret;

	memset(child->perf_recursion, 0, sizeof(child->perf_recursion));
	child->perf_event_ctxp = NULL;
	__unsafe {
		mutex_init(&child->perf_event_mutex);
	}
	INIT_LIST_HEAD(&child->perf_event_list);
	child->perf_ctx_data = NULL;

	ret = perf_event_init_context(child, clone_flags);
	if (ret) {
		perf_event_free_task(child);
		return ret;
	}

	return 0;
}

__unsafe static void __safec_init_cpu_state_impl(int cpu)
{
	struct swevent_htable *swhash = &per_cpu(swevent_htable, cpu);
	struct perf_cpu_context *cpuctx;

	mutex_init(&swhash->hlist_mutex);

	INIT_LIST_HEAD(&per_cpu(pmu_sb_events.list, cpu));
	raw_spin_lock_init(&per_cpu(pmu_sb_events.lock, cpu));

	INIT_LIST_HEAD(&per_cpu(sched_cb_list, cpu));

	cpuctx = per_cpu_ptr(&perf_cpu_context, cpu);
	__perf_event_init_context(&cpuctx->ctx);
	lockdep_set_class(&cpuctx->ctx.mutex, &cpuctx_mutex);
	lockdep_set_class(&cpuctx->ctx.lock, &cpuctx_lock);
	safec_cpuctx_set_online(cpuctx, cpumask_test_cpu(cpu, perf_online_mask));
	cpuctx->heap_size = ARRAY_SIZE(cpuctx->heap_default);
	cpuctx->heap = cpuctx->heap_default;
}

__unsafe static void __init safec_init_cpu_state(int cpu)
{
	__safec_init_cpu_state_impl(cpu);
}

static void __init perf_event_init_all_cpus(void)
{
	int cpu;

	perf_online_lock_acquire();
	zalloc_cpumask_var(&perf_online_mask, GFP_KERNEL);
	zalloc_cpumask_var(&perf_online_core_mask, GFP_KERNEL);
	zalloc_cpumask_var(&perf_online_die_mask, GFP_KERNEL);
	zalloc_cpumask_var(&perf_online_cluster_mask, GFP_KERNEL);
	zalloc_cpumask_var(&perf_online_pkg_mask, GFP_KERNEL);
	zalloc_cpumask_var(&perf_online_sys_mask, GFP_KERNEL);

	for_each_possible_cpu(cpu)
		safec_init_cpu_state(cpu);
	perf_online_lock_release();
}

__unsafe static void perf_swevent_init_cpu(unsigned int cpu)
{
	struct swevent_htable *swhash = &per_cpu(swevent_htable, cpu);

	mutex_lock(&swhash->hlist_mutex);
	if (swhash->hlist_refcount > 0)
		WARN_ON(safec_swevent_hlist_alloc(swhash, cpu_to_node(cpu)));
	mutex_unlock(&swhash->hlist_mutex);
}

#if defined CONFIG_HOTPLUG_CPU || defined CONFIG_KEXEC_CORE
__unsafe static __always_inline struct perf_event_context *
safec_void_to_perf_ctx(void *p)
{
	return p;
}

__unsafe static __always_inline void *
safec_ulong_to_void(unsigned long v)
{
	return __unsafe_forge_single(void *, v);
}

__unsafe static void __perf_event_exit_context(void *__info)
{
	struct perf_cpu_context *cpuctx = this_cpu_ptr(&perf_cpu_context);
	struct perf_event_context *ctx = safec_void_to_perf_ctx(__info);
	struct perf_event *event;

	raw_spin_lock(&ctx->lock);
	ctx_sched_out(ctx, NULL, EVENT_TIME);
	list_for_each_entry(event, &ctx->event_list, event_entry)
#ifdef __SAFE_C__
		__perf_remove_from_context(event, cpuctx, ctx,
					   safec_ulong_to_void(DETACH_GROUP));
#else
		__perf_remove_from_context(event, cpuctx, ctx, (void *)DETACH_GROUP);
#endif
	raw_spin_unlock(&ctx->lock);
}

#define PERF_SCOPE_CLEAR(_m, _found, _target, _cpu, _cpumask)		\
	do {								\
		(_found) = true;					\
		if (cpumask_test_and_clear_cpu((_cpu), (_m))) {		\
			(_target) = cpumask_any_but((_cpumask), (_cpu)); \
			if ((_target) < nr_cpu_ids)			\
				cpumask_set_cpu((_target), (_m));	\
		}							\
	} while (0)

__unsafe static void perf_event_clear_cpumask(unsigned int cpu)
{
	int target[PERF_PMU_MAX_SCOPE];
	unsigned int scope;
	struct pmu *pmu;

	perf_online_lock_acquire();
	cpumask_clear_cpu(cpu, perf_online_mask);

	for (scope = PERF_PMU_SCOPE_NONE + 1; scope < PERF_PMU_MAX_SCOPE; scope++) {
		const struct cpumask *cpumask = perf_scope_cpu_topology_cpumask(scope, cpu);
		bool found = false;

		target[scope] = -1;
		if (!cpumask) {
			WARN_ON_ONCE(1);
			continue;
		}

		PERF_SWITCH_SCOPE_CPUMASK(scope, PERF_SCOPE_CLEAR,
					  found, target[scope], cpu, cpumask);
		if (!found)
			WARN_ON_ONCE(1);
	}
	perf_online_lock_release();

	/* migrate */
	list_for_each_entry(pmu, &pmus, entry) {
		if (pmu->scope == PERF_PMU_SCOPE_NONE ||
		    WARN_ON_ONCE(pmu->scope >= PERF_PMU_MAX_SCOPE))
			continue;

		if (target[pmu->scope] >= 0 && target[pmu->scope] < nr_cpu_ids)
			perf_pmu_migrate_context(pmu, cpu, target[pmu->scope]);
	}
}

__unsafe static __always_inline void
safec_perf_exit_cpu_ctx(int cpu, struct perf_event_context *ctx)
{
	smp_call_function_single(cpu, __perf_event_exit_context, ctx, 1);
}

static void perf_event_exit_cpu_context(int cpu)
{
	struct perf_cpu_context *cpuctx;
	struct perf_event_context *ctx;

	// XXX simplify cpuctx->online
	pmus_lock_acquire();
	/*
	 * Clear the cpumasks, and migrate to other CPUs if possible.
	 * Must be invoked before the __perf_event_exit_context.
	 */
	perf_event_clear_cpumask(cpu);
	cpuctx = perf_cpu_cpuctx(cpu);
	ctx = &cpuctx->ctx;

	mutex_lock(&ctx->mutex);
	if (ctx->nr_events)
#ifdef __SAFE_C__
		safec_perf_exit_cpu_ctx(cpu, ctx);
#else
		smp_call_function_single(cpu, __perf_event_exit_context, ctx, 1);
#endif
	safec_cpuctx_set_online(cpuctx, 0);
	mutex_unlock(&ctx->mutex);
	pmus_lock_release();
}
#else
static void perf_event_exit_cpu_context(int cpu) { }

#endif

#define PERF_SCOPE_SET(_m, _found, _cpu)				\
	do {								\
		(_found) = true;					\
		cpumask_set_cpu((_cpu), (_m));				\
	} while (0)

#define PERF_SCOPE_SETUP(_m, _found, _cpu, _cpumask)			\
	do {								\
		(_found) = true;					\
		if (!cpumask_empty(_cpumask) &&				\
		    cpumask_any_and((_m), (_cpumask)) >= nr_cpu_ids)	\
			cpumask_set_cpu((_cpu), (_m));			\
	} while (0)

static void perf_event_setup_cpumask(unsigned int cpu)
{
	unsigned int scope;

	perf_online_lock_acquire();
	/*
	 * Early boot stage, the cpumask hasn't been set yet.
	 * The perf_online_<domain>_masks includes the first CPU of each domain.
	 * Always unconditionally set the boot CPU for the perf_online_<domain>_masks.
	 */
	if (cpumask_empty(perf_online_mask)) {
		for (scope = PERF_PMU_SCOPE_NONE + 1; scope < PERF_PMU_MAX_SCOPE; scope++) {
			bool found = false;

			PERF_SWITCH_SCOPE_CPUMASK(scope, PERF_SCOPE_SET, found, cpu);
			if (!found)
				WARN_ON_ONCE(1);
		}
		goto end;
	}

	for (scope = PERF_PMU_SCOPE_NONE + 1; scope < PERF_PMU_MAX_SCOPE; scope++) {
		const struct cpumask *cpumask = perf_scope_cpu_topology_cpumask(scope, cpu);
		bool found = false;

		if (!cpumask) {
			WARN_ON_ONCE(1);
			continue;
		}

		PERF_SWITCH_SCOPE_CPUMASK(scope, PERF_SCOPE_SETUP,
					  found, cpu, cpumask);
		if (!found)
			WARN_ON_ONCE(1);
	}
end:
	cpumask_set_cpu(cpu, perf_online_mask);
	perf_online_lock_release();
}

int perf_event_init_cpu(unsigned int cpu)
{
	struct perf_cpu_context *cpuctx;
	struct perf_event_context *ctx;

	perf_swevent_init_cpu(cpu);

	pmus_lock_acquire();
	perf_event_setup_cpumask(cpu);
	cpuctx = perf_cpu_cpuctx(cpu);
	ctx = &cpuctx->ctx;

	mutex_lock(&ctx->mutex);
	safec_cpuctx_set_online(cpuctx, 1);
	mutex_unlock(&ctx->mutex);
	pmus_lock_release();

	return 0;
}

int perf_event_exit_cpu(unsigned int cpu)
{
	perf_event_exit_cpu_context(cpu);
	return 0;
}

static int
perf_reboot(struct notifier_block *notifier, unsigned long val, void *v)
{
	int cpu;

	for_each_online_cpu(cpu)
		perf_event_exit_cpu(cpu);

	return NOTIFY_OK;
}

/*
 * Run the perf reboot notifier at the very last possible moment so that
 * the generic watchdog code runs as long as possible.
 */
__unsafe static struct notifier_block perf_reboot_notifier = {
	.notifier_call = perf_reboot,
	.priority = INT_MIN,
};

__unsafe static __always_inline void safec_register_builtin_pmus(void)
{
	perf_pmu_register(&perf_swevent, "software", PERF_TYPE_SOFTWARE);
	safec_pmu_set_null_dev(&perf_cpu_clock);
	safec_pmu_set_null_dev(&perf_task_clock);
	perf_pmu_register(&perf_cpu_clock, "cpu_clock", -1);
	perf_pmu_register(&perf_task_clock, "task_clock", -1);
}

void __init perf_event_init(void)
{
	int ret;

	idr_init(&pmu_idr);

	unwind_deferred_init(&perf_unwind_work,
			     perf_unwind_deferred_callback);

	perf_event_init_all_cpus();
	safec_pmus_srcu_init();
	safec_register_builtin_pmus();
	perf_tp_register();
	perf_event_init_cpu(smp_processor_id());
	register_reboot_notifier(&perf_reboot_notifier);

	ret = init_hw_breakpoint();
	WARN(ret, "hw_breakpoint initialization failed with: %d", ret);

	safec_init_perf_event_cache();

	/*
	 * Build time assertion that we keep the data_head at the intended
	 * location.  IOW, validation we got the __reserved[] size right.
	 */
	BUILD_BUG_ON((offsetof(struct perf_event_mmap_page, data_head))
		     != 1024);
}

__unsafe static ssize_t perf_event_sysfs_show_attr(struct device_attribute *attr,
						   char *page)
{
	struct perf_pmu_events_attr *pmu_attr =
		container_of(attr, struct perf_pmu_events_attr, attr);

	if (pmu_attr->event_str)
		return sprintf(page, "%s\n", pmu_attr->event_str);

	return 0;
}

ssize_t perf_event_sysfs_show(struct device *dev, struct device_attribute *attr,
			      char *page)
{
	return perf_event_sysfs_show_attr(attr, page);
}
EXPORT_SYMBOL_GPL(perf_event_sysfs_show);

static int __init perf_event_sysfs_init(void)
{
	struct pmu *pmu;
	int ret;

	pmu_dev_bind_attrs();

	pmus_lock_acquire();

	ret = bus_register(&pmu_bus);
	if (ret)
		goto unlock;

	safec_for_each_entry(safec_pmu_list, pmu, &pmus) {
		if (safec_pmu_dev(pmu))
			continue;

		ret = pmu_dev_alloc(pmu);
		WARN(ret, "Failed to register pmu: %s, reason %d\n", pmu->name, ret);
	}
	pmu_bus_running = 1;
	ret = 0;

unlock:
	pmus_lock_release();

	return ret;
}
device_initcall(perf_event_sysfs_init);

#ifdef CONFIG_CGROUP_PERF
static struct cgroup_subsys_state *
perf_cgroup_css_alloc(struct cgroup_subsys_state *parent_css)
{
	struct perf_cgroup *jc;

	jc = kzalloc_obj(*jc);
	if (!jc)
		return ERR_PTR(-ENOMEM);

	jc->info = alloc_percpu(struct perf_cgroup_info);
	if (!jc->info) {
		kfree(jc);
		return ERR_PTR(-ENOMEM);
	}

	return &jc->css;
}

static void perf_cgroup_css_free(struct cgroup_subsys_state *css)
{
	struct perf_cgroup *jc = container_of(css, struct perf_cgroup, css);

	free_percpu(jc->info);
	kfree(jc);
}

static int perf_cgroup_css_online(struct cgroup_subsys_state *css)
{
	perf_event_cgroup(css->cgroup);
	return 0;
}

static int __perf_cgroup_move(void *info)
{
	struct task_struct *task = info;

	preempt_disable();
	perf_cgroup_switch(task);
	preempt_enable();

	return 0;
}

static void perf_cgroup_attach(struct cgroup_taskset *tset)
{
	struct task_struct *task;
	struct cgroup_subsys_state *css;

	cgroup_taskset_for_each(task, css, tset)
		task_function_call(task, __perf_cgroup_move, task);
}

struct cgroup_subsys perf_event_cgrp_subsys = {
	.css_alloc	= perf_cgroup_css_alloc,
	.css_free	= perf_cgroup_css_free,
	.css_online	= perf_cgroup_css_online,
	.attach		= perf_cgroup_attach,
	/*
	 * Implicitly enable on dfl hierarchy so that perf events can
	 * always be filtered by cgroup2 path as long as perf_event
	 * controller is not mounted on a legacy hierarchy.
	 */
	.implicit_on_dfl = true,
	.threaded	= true,
};
#endif /* CONFIG_CGROUP_PERF */

DEFINE_STATIC_CALL_RET0(perf_snapshot_branch_stack, perf_snapshot_branch_stack_t);

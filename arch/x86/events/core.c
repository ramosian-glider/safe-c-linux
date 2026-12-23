/*
 * Performance events x86 architecture code
 *
 *  Copyright (C) 2008 Linutronix GmbH, Thomas Gleixner <tglx@kernel.org>
 *  Copyright (C) 2008-2009 Red Hat, Inc., Ingo Molnar
 *  Copyright (C) 2009 Jaswinder Singh Rajput
 *  Copyright (C) 2009 Advanced Micro Devices, Inc., Robert Richter
 *  Copyright (C) 2008-2009 Red Hat, Inc., Peter Zijlstra
 *  Copyright (C) 2009 Intel Corporation, <markus.t.metzger@intel.com>
 *  Copyright (C) 2009 Google, Inc., Stephane Eranian
 *
 *  For licencing details see kernel-base/COPYING
 */

#include <linux/perf_event.h>
#include <linux/capability.h>
#include <linux/notifier.h>
#include <linux/hardirq.h>
#include <linux/kprobes.h>
#include <linux/export.h>
#include <linux/init.h>
#include <linux/kdebug.h>
#include <linux/kvm_types.h>
#include <linux/sched/mm.h>
#include <linux/sched/clock.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/cpu.h>
#include <linux/bitops.h>
#include <linux/device.h>
#include <linux/nospec.h>
#include <linux/static_call.h>
#include <linux/kvm_types.h>

#include <asm/apic.h>
#include <asm/stacktrace.h>
#include <asm/msr.h>
#include <asm/nmi.h>
#include <asm/smp.h>
#include <asm/alternative.h>
#include <asm/mmu_context.h>
#include <asm/tlbflush.h>
#include <asm/timer.h>
#include <asm/desc.h>
#include <asm/ldt.h>
#include <asm/unwind.h>
#include <asm/uprobes.h>
#include <asm/ibt.h>

#include "perf_event.h"

struct x86_pmu x86_pmu __read_mostly;
__unsafe static struct pmu pmu;

DEFINE_PER_CPU(struct cpu_hw_events, cpu_hw_events) = {
	.enabled = 1,
	.pmu = &pmu,
};

static DEFINE_PER_CPU(bool, guest_lvtpc_loaded);

DEFINE_STATIC_KEY_FALSE(rdpmc_never_available_key);
DEFINE_STATIC_KEY_FALSE(rdpmc_always_available_key);
DEFINE_STATIC_KEY_FALSE(perf_is_hybrid);

/*
 * This here uses DEFINE_STATIC_CALL_NULL() to get a static_call defined
 * from just a typename, as opposed to an actual function.
 */
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_handle_irq);
DEFINE_STATIC_CALL_NULL(x86_pmu_handle_irq,  *x86_pmu.handle_irq);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_disable_all);
DEFINE_STATIC_CALL_NULL(x86_pmu_disable_all, *x86_pmu.disable_all);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_enable_all);
DEFINE_STATIC_CALL_NULL(x86_pmu_enable_all,  *x86_pmu.enable_all);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_enable);
DEFINE_STATIC_CALL_NULL(x86_pmu_enable,	     *x86_pmu.enable);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_disable);
DEFINE_STATIC_CALL_NULL(x86_pmu_disable,     *x86_pmu.disable);

__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_assign);
DEFINE_STATIC_CALL_NULL(x86_pmu_assign, *x86_pmu.assign);

__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_add);
DEFINE_STATIC_CALL_NULL(x86_pmu_add,  *x86_pmu.add);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_del);
DEFINE_STATIC_CALL_NULL(x86_pmu_del,  *x86_pmu.del);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_read);
DEFINE_STATIC_CALL_NULL(x86_pmu_read, *x86_pmu.read);

DEFINE_STATIC_CALL_NULL(x86_pmu_set_period,   *x86_pmu.set_period);
DEFINE_STATIC_CALL_NULL(x86_pmu_update,       *x86_pmu.update);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_limit_period);
DEFINE_STATIC_CALL_NULL(x86_pmu_limit_period, *x86_pmu.limit_period);

__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_schedule_events);
DEFINE_STATIC_CALL_NULL(x86_pmu_schedule_events,       *x86_pmu.schedule_events);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_get_event_constraints);
DEFINE_STATIC_CALL_NULL(x86_pmu_get_event_constraints, *x86_pmu.get_event_constraints);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_put_event_constraints);
DEFINE_STATIC_CALL_NULL(x86_pmu_put_event_constraints, *x86_pmu.put_event_constraints);

__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_start_scheduling);
DEFINE_STATIC_CALL_NULL(x86_pmu_start_scheduling,  *x86_pmu.start_scheduling);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_commit_scheduling);
DEFINE_STATIC_CALL_NULL(x86_pmu_commit_scheduling, *x86_pmu.commit_scheduling);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_stop_scheduling);
DEFINE_STATIC_CALL_NULL(x86_pmu_stop_scheduling,   *x86_pmu.stop_scheduling);

__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_sched_task);
DEFINE_STATIC_CALL_NULL(x86_pmu_sched_task,    *x86_pmu.sched_task);

DEFINE_STATIC_CALL_RET0(x86_pmu_drain_pebs,   *x86_pmu.drain_pebs);
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_pebs_aliases);
DEFINE_STATIC_CALL_NULL(x86_pmu_pebs_aliases, *x86_pmu.pebs_aliases);

__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_filter);
DEFINE_STATIC_CALL_NULL(x86_pmu_filter, *x86_pmu.filter);

DEFINE_STATIC_CALL_NULL(x86_pmu_late_setup, *x86_pmu.late_setup);

DEFINE_STATIC_CALL_NULL(x86_pmu_pebs_enable, *x86_pmu.pebs_enable);
DEFINE_STATIC_CALL_NULL(x86_pmu_pebs_disable, *x86_pmu.pebs_disable);
DEFINE_STATIC_CALL_NULL(x86_pmu_pebs_enable_all, *x86_pmu.pebs_enable_all);
DEFINE_STATIC_CALL_NULL(x86_pmu_pebs_disable_all, *x86_pmu.pebs_disable_all);

/*
 * This one is magic, it will get called even when PMU init fails (because
 * there is no PMU), in which case it should simply return NULL.
 */
__unsafe extern struct static_call_key STATIC_CALL_KEY(x86_pmu_guest_get_msrs);
DEFINE_STATIC_CALL_RET0(x86_pmu_guest_get_msrs, *x86_pmu.guest_get_msrs);

__unsafe static __always_inline bool core_guest_lvtpc_loaded(void)
{
	return this_cpu_read(guest_lvtpc_loaded);
}

__unsafe static __always_inline void core_set_guest_lvtpc(bool v)
{
	this_cpu_write(guest_lvtpc_loaded, v);
}

__unsafe static __always_inline unsigned long
core_array_index_nospec(unsigned long idx, unsigned long sz)
{
	return array_index_nospec(idx, sz);
}

__unsafe static __always_inline bool
core_branch_sample_call_stack(const struct perf_event *event)
{
	return branch_sample_call_stack(event);
}

__unsafe static __always_inline bool
core_event_has_simd_regs(struct perf_event *event)
{
	return event_has_simd_regs(event);
}

__unsafe static __always_inline bool
core_event_has_extended_regs(struct perf_event *event)
{
	return event_has_extended_regs(event);
}

__unsafe static __always_inline u64 core_perf_reg_abi(void)
{
	return perf_reg_abi(current);
}

__unsafe static __always_inline bool core_current_is_user_task(void)
{
	return is_user_task(current);
}

__unsafe static __always_inline int
core_perf_callchain_store(struct perf_callchain_entry_ctx *entry, u64 addr)
{
	return perf_callchain_store(entry, addr);
}

__unsafe static __always_inline struct perf_guest_switch_msr *_Static
core_call_guest_get_msrs(int *nr, struct x86_guest_pebs *guest_pebs)
{
	return static_call(x86_pmu_guest_get_msrs)(nr, guest_pebs);
}

__unsafe static __always_inline void core_call_disable_all(void)
{
	static_call(x86_pmu_disable_all)();
}

__unsafe static __always_inline void core_call_enable_all(int added)
{
	static_call(x86_pmu_enable_all)(added);
}

__unsafe static __always_inline void core_call_enable(struct perf_event *event)
{
	static_call(x86_pmu_enable)(event);
}

__unsafe static __always_inline void core_call_disable(struct perf_event *event)
{
	static_call(x86_pmu_disable)(event);
}

__unsafe static __always_inline void core_call_update(struct perf_event *event)
{
	static_call(x86_pmu_update)(event);
}

__unsafe static __always_inline u64 core_call_update_val(struct perf_event *event)
{
	return static_call(x86_pmu_update)(event);
}

__unsafe static __always_inline void core_call_read(struct perf_event *event)
{
	static_call(x86_pmu_read)(event);
}

__unsafe static __always_inline void core_call_assign(struct perf_event *event, int idx)
{
	static_call_cond(x86_pmu_assign)(event, idx);
}

__unsafe static __always_inline void core_call_add(struct perf_event *event)
{
	static_call_cond(x86_pmu_add)(event);
}

__unsafe static __always_inline void core_call_del(struct perf_event *event)
{
	static_call_cond(x86_pmu_del)(event);
}

__unsafe static __always_inline void core_call_late_setup(void)
{
	static_call_cond(x86_pmu_late_setup)();
}

__unsafe static __always_inline void core_call_limit_period(struct perf_event *event, s64 *left)
{
	static_call_cond(x86_pmu_limit_period)(event, left);
}

static __always_inline void core_pmu_limit_period(struct perf_event *event, s64 *left)
{
	__unsafe { x86_pmu.limit_period(event, left); }
}

__unsafe static __always_inline int
core_call_schedule_events(struct cpu_hw_events *_Unchecked cpuc, int n,
			  int *__safec_counted_by_or_null(n) __safec_nullable assign)
{
	return static_call(x86_pmu_schedule_events)(cpuc, n, assign);
}

__unsafe static __always_inline struct event_constraint *_Static
core_call_get_event_constraints(struct cpu_hw_events *cpuc, int idx, struct perf_event *event)
{
	return static_call(x86_pmu_get_event_constraints)(cpuc, idx, event);
}

__unsafe static __always_inline void
core_call_put_event_constraints(struct cpu_hw_events *_Unchecked cpuc, struct perf_event *event)
{
	static_call_cond(x86_pmu_put_event_constraints)(cpuc, event);
}

__unsafe static __always_inline void core_call_start_scheduling(struct cpu_hw_events *cpuc)
{
	static_call_cond(x86_pmu_start_scheduling)(cpuc);
}

__unsafe static __always_inline void core_call_commit_scheduling(struct cpu_hw_events *cpuc, int i, int idx)
{
	static_call_cond(x86_pmu_commit_scheduling)(cpuc, i, idx);
}

__unsafe static __always_inline void core_call_stop_scheduling(struct cpu_hw_events *cpuc)
{
	static_call_cond(x86_pmu_stop_scheduling)(cpuc);
}

__unsafe static __always_inline int core_call_handle_irq(struct pt_regs *regs)
{
	return static_call(x86_pmu_handle_irq)(regs);
}

__unsafe static __always_inline void
core_call_sched_task(struct perf_event_pmu_context *pmu_ctx, struct task_struct *task, bool sched_in)
{
	static_call_cond(x86_pmu_sched_task)(pmu_ctx, task, sched_in);
}

__unsafe static __always_inline void core_call_filter(struct pmu *pmu, int cpu, bool *ret)
{
	static_call_cond(x86_pmu_filter)(pmu, cpu, ret);
}

static __always_inline struct pmu *_Static __safec_nullable
core_cpuc_pmu(struct cpu_hw_events *_Unchecked cpuc)
{
	struct pmu *_Static __safec_nullable ret;

	__unsafe { ret = cpuc->pmu; }
	return ret;
}

__unsafe static __always_inline void
core_cpuc_save_brstack(struct perf_sample_data *data, struct perf_event *event,
		       struct cpu_hw_events *_Unchecked cpuc)
{
	perf_sample_save_brstack(data, event, &cpuc->lbr_stack, NULL);
}

static __always_inline void
core_cpuc_set_kfree(struct cpu_hw_events *_Unchecked cpuc, int i, void *_Unchecked __safec_nullable val)
{
	__unsafe { cpuc->kfree_on_online[i] = val; }
}

static __always_inline void core_cpuc_free_online(struct cpu_hw_events *_Unchecked cpuc)
{
	int i;

	__unsafe {
		for (i = 0; i < X86_PERF_KFREE_MAX; i++) {
			kfree(cpuc->kfree_on_online[i]);
			cpuc->kfree_on_online[i] = NULL;
		}
	}
}

u64 __read_mostly hw_cache_event_ids
				[PERF_COUNT_HW_CACHE_MAX]
				[PERF_COUNT_HW_CACHE_OP_MAX]
				[PERF_COUNT_HW_CACHE_RESULT_MAX];
u64 __read_mostly hw_cache_extra_regs
				[PERF_COUNT_HW_CACHE_MAX]
				[PERF_COUNT_HW_CACHE_OP_MAX]
				[PERF_COUNT_HW_CACHE_RESULT_MAX];

/*
 * Propagate event elapsed time into the generic event.
 * Can only be executed on the CPU where the event is active.
 * Returns the delta events processed.
 */
u64 x86_perf_event_update(struct perf_event *event)
{
	struct hw_perf_event *hwc = &event->hw;
	int shift = 64 - x86_pmu.cntval_bits;
	u64 prev_raw_count, new_raw_count;
	u64 delta;

	if (unlikely(!hwc->event_base))
		return 0;

	/*
	 * Careful: an NMI might modify the previous event value.
	 *
	 * Our tactic to handle this is to first atomically read and
	 * exchange a new raw count - then add that new-prev delta
	 * count to the generic event atomically:
	 */
	prev_raw_count = local64_read(&hwc->prev_count);
	do {
		new_raw_count = rdpmc(hwc->event_base_rdpmc);
	} while (!local64_try_cmpxchg(&hwc->prev_count,
				      &prev_raw_count, new_raw_count));

	/*
	 * Now we have the new raw value and have updated the prev
	 * timestamp already. We can now calculate the elapsed delta
	 * (event-)time and add that to the generic event.
	 *
	 * Careful, not all hw sign-extends above the physical width
	 * of the count.
	 */
	delta = (new_raw_count << shift) - (prev_raw_count << shift);
	delta >>= shift;

	local64_add(delta, &event->count);
	__unsafe { local64_sub(delta, &hwc->period_left); }

	return new_raw_count;
}

/*
 * Find and validate any extra registers to set up.
 */
static int x86_pmu_extra_regs(u64 config, struct perf_event *event)
{
	struct extra_reg *_Unchecked __safec_nullable extra_regs =
		x86_pmu_extra_regs_ptr(x86_event_pmu(event));
	struct hw_perf_event_extra *reg;
	struct extra_reg *_Unchecked er;

	__unsafe { reg = &event->hw.extra_reg; }

	if (!extra_regs)
		return 0;

	__unsafe {
		for (er = extra_regs; er->msr; er++) {
			if (er->event != (config & er->config_mask))
				continue;
			if (event->attr.config1 & ~er->valid_mask)
				return -EINVAL;
			/* Check if the extra msrs can be safely accessed*/
			if (!er->extra_msr_access)
				return -ENXIO;

			reg->idx = er->idx;
			reg->config = event->attr.config1;
			reg->reg = er->msr;
			break;
		}
	}
	return 0;
}

__unsafe static atomic_t active_events;
__unsafe static atomic_t pmc_refcount;
__unsafe static DEFINE_MUTEX(pmc_reserve_mutex);

#ifdef CONFIG_X86_LOCAL_APIC

static inline u64 get_possible_counter_mask(void)
{
	u64 cntr_mask = x86_pmu.cntr_mask64;
	int i;

	if (!is_hybrid() || !x86_pmu.hybrid_pmu)
		return cntr_mask;

	__unsafe {
		for (i = 0; i < x86_pmu.num_hybrid_pmus; i++)
			cntr_mask |= x86_pmu.hybrid_pmu[i].cntr_mask64;
	}

	return cntr_mask;
}

static bool reserve_pmc_hardware(void)
{
	unsigned long cntr_mask = get_possible_counter_mask();
	int i, end;

	for_each_set_bit(i, &cntr_mask, X86_PMC_IDX_MAX) {
		if (!reserve_perfctr_nmi(x86_pmu_event_addr(i)))
			goto perfctr_fail;
	}

	for_each_set_bit(i, &cntr_mask, X86_PMC_IDX_MAX) {
		if (!reserve_evntsel_nmi(x86_pmu_config_addr(i)))
			goto eventsel_fail;
	}

	return true;

eventsel_fail:
	end = i;
	for_each_set_bit(i, &cntr_mask, end)
		release_evntsel_nmi(x86_pmu_config_addr(i));
	i = X86_PMC_IDX_MAX;

perfctr_fail:
	end = i;
	for_each_set_bit(i, &cntr_mask, end)
		release_perfctr_nmi(x86_pmu_event_addr(i));

	return false;
}

static void release_pmc_hardware(void)
{
	unsigned long cntr_mask = get_possible_counter_mask();
	int i;

	for_each_set_bit(i, &cntr_mask, X86_PMC_IDX_MAX) {
		release_perfctr_nmi(x86_pmu_event_addr(i));
		release_evntsel_nmi(x86_pmu_config_addr(i));
	}
}

#else

static bool reserve_pmc_hardware(void) { return true; }
static void release_pmc_hardware(void) {}

#endif

bool check_hw_exists(unsigned long *cntr_mask,
		     unsigned long *fixed_cntr_mask)
{
	u64 val, val_fail = -1, val_new= ~0;
	int i, reg, reg_fail = -1, ret = 0;
	int bios_fail = 0;
	int reg_safe = -1;

	/*
	 * Check to see if the BIOS enabled any of the counters, if so
	 * complain and bail.
	 */
	for_each_set_bit(i, cntr_mask, X86_PMC_IDX_MAX) {
		reg = x86_pmu_config_addr(i);
		ret = rdmsrq_safe(reg, &val);
		if (ret)
			goto msr_fail;
		if (val & ARCH_PERFMON_EVENTSEL_ENABLE) {
			bios_fail = 1;
			val_fail = val;
			reg_fail = reg;
		} else {
			reg_safe = i;
		}
	}

	{
		u64 fixed_mask;

		memcpy(&fixed_mask, fixed_cntr_mask, sizeof(fixed_mask));
		if (fixed_mask) {
			reg = MSR_ARCH_PERFMON_FIXED_CTR_CTRL;
			ret = rdmsrq_safe(reg, &val);
			if (ret)
				goto msr_fail;
			for_each_set_bit(i, fixed_cntr_mask, X86_PMC_IDX_MAX) {
				if (val & (0x03ULL << i*4)) {
					bios_fail = 1;
					val_fail = val;
					reg_fail = reg;
				}
			}
		}
	}

	/*
	 * If all the counters are enabled, the below test will always
	 * fail.  The tools will also become useless in this scenario.
	 * Just fail and disable the hardware counters.
	 */

	if (reg_safe == -1) {
		reg = reg_safe;
		goto msr_fail;
	}

	/*
	 * Read the current value, change it and read it back to see if it
	 * matches, this is needed to detect certain hardware emulators
	 * (qemu/kvm) that don't trap on the MSR access and always return 0s.
	 */
	reg = x86_pmu_event_addr(reg_safe);
	if (rdmsrq_safe(reg, &val))
		goto msr_fail;
	val ^= 0xffffUL;
	ret = wrmsrq_safe(reg, val);
	ret |= rdmsrq_safe(reg, &val_new);
	if (ret || val != val_new)
		goto msr_fail;

	/*
	 * We still allow the PMU driver to operate:
	 */
	if (bios_fail) {
		pr_cont("Broken BIOS detected, complain to your hardware vendor.\n");
		pr_err(FW_BUG "the BIOS has corrupted hw-PMU resources (MSR %x is %Lx)\n",
			      reg_fail, val_fail);
	}

	return true;

msr_fail:
	if (boot_cpu_has(X86_FEATURE_HYPERVISOR)) {
		pr_cont("PMU not available due to virtualization, using software events only.\n");
	} else {
		pr_cont("Broken PMU hardware detected, using software events only.\n");
		pr_err("Failed to access perfctr msr (MSR %x is %Lx)\n",
		       reg, val_new);
	}

	return false;
}

static void hw_perf_event_destroy(struct perf_event *event)
{
	x86_release_hardware();
	atomic_dec(&active_events);
}

void hw_perf_lbr_event_destroy(struct perf_event *event)
{
	hw_perf_event_destroy(event);

	/* undo the lbr/bts event accounting */
	x86_del_exclusive(x86_lbr_exclusive_lbr);
}

static inline int x86_pmu_initialized(void)
{
	return x86_pmu.handle_irq != NULL;
}

static inline int
set_ext_hw_attr(struct hw_perf_event *hwc, struct perf_event *event)
{
	struct perf_event_attr *attr = &event->attr;
	unsigned int cache_type, cache_op, cache_result;
	u64 config, val;

	config = attr->config;

	cache_type = (config >> 0) & 0xff;
	if (cache_type >= PERF_COUNT_HW_CACHE_MAX)
		return -EINVAL;
	cache_type = core_array_index_nospec(cache_type, PERF_COUNT_HW_CACHE_MAX);

	cache_op = (config >>  8) & 0xff;
	if (cache_op >= PERF_COUNT_HW_CACHE_OP_MAX)
		return -EINVAL;
	cache_op = core_array_index_nospec(cache_op, PERF_COUNT_HW_CACHE_OP_MAX);

	cache_result = (config >> 16) & 0xff;
	if (cache_result >= PERF_COUNT_HW_CACHE_RESULT_MAX)
		return -EINVAL;
	cache_result = core_array_index_nospec(cache_result, PERF_COUNT_HW_CACHE_RESULT_MAX);

	val = x86_hw_cache_event_id(x86_event_pmu(event), cache_type, cache_op, cache_result);
	if (val == 0)
		return -ENOENT;

	if (val == -1)
		return -EINVAL;

	hwc->config |= val;
	attr->config1 = x86_hw_cache_extra_reg(x86_event_pmu(event), cache_type, cache_op, cache_result);
	return x86_pmu_extra_regs(val, event);
}

#ifdef __SAFE_C__
struct safec_ext_regs_buf {
	void *__single _Unchecked __safec_nullable ptr;
};

__unsafe static DEFINE_PER_CPU(struct safec_ext_regs_buf, ext_regs_buf);

__unsafe static __always_inline void free_ext_regs_buf(int cpu)
{
	kfree(per_cpu(ext_regs_buf, cpu).ptr);
	per_cpu(ext_regs_buf, cpu).ptr = NULL;
}

__unsafe static __always_inline bool alloc_ext_regs_buf(int cpu, unsigned int size)
{
	per_cpu(ext_regs_buf, cpu).ptr = kzalloc_node(size, GFP_KERNEL,
						      cpu_to_node(cpu));
	return !!per_cpu(ext_regs_buf, cpu).ptr;
}

static void release_ext_regs_buffers(void)
{
	int cpu;

	if (!x86_pmu.ext_regs_mask)
		return;

	for_each_possible_cpu(cpu)
		free_ext_regs_buf(cpu);
}

static void reserve_ext_regs_buffers(void)
{
	bool compacted = cpu_feature_enabled(X86_FEATURE_XCOMPACTED);
	unsigned int size;
	int cpu;

	if (!x86_pmu.ext_regs_mask)
		return;

	/* Add 64 bytes to satisfy the XSAVE area's 64-byte alignment. */
	size = xstate_calculate_size(x86_pmu.ext_regs_mask, compacted) + 64;

	for_each_possible_cpu(cpu) {
		if (!alloc_ext_regs_buf(cpu, size))
			goto err;
	}

	return;

err:
	release_ext_regs_buffers();
}

__unsafe static inline struct xregs_state *_Static __safec_nullable get_ext_regs_buf(int cpu)
{
	void *__single _Unchecked buf = per_cpu(ext_regs_buf, cpu).ptr;

	return buf ? __unsafe_forge_single(struct xregs_state *, ALIGN((unsigned long)buf, 64)) : NULL;
}
#else
static DEFINE_PER_CPU(struct xregs_state *, ext_regs_buf);

static void release_ext_regs_buffers(void)
{
	int cpu;

	if (!x86_pmu.ext_regs_mask)
		return;

	for_each_possible_cpu(cpu) {
		kfree(per_cpu(ext_regs_buf, cpu));
		per_cpu(ext_regs_buf, cpu) = NULL;
	}
}

static void reserve_ext_regs_buffers(void)
{
	bool compacted = cpu_feature_enabled(X86_FEATURE_XCOMPACTED);
	unsigned int size;
	int cpu;

	if (!x86_pmu.ext_regs_mask)
		return;

	/* Add 64 bytes to satisfy the XSAVE area's 64-byte alignment. */
	size = xstate_calculate_size(x86_pmu.ext_regs_mask, compacted) + 64;

	for_each_possible_cpu(cpu) {
		per_cpu(ext_regs_buf, cpu) = kzalloc_node(size, GFP_KERNEL,
							  cpu_to_node(cpu));
		if (!per_cpu(ext_regs_buf, cpu))
			goto err;
	}

	return;

err:
	release_ext_regs_buffers();
}

static inline struct xregs_state *get_ext_regs_buf(int cpu)
{
	void *buf = per_cpu(ext_regs_buf, cpu);

	return buf ? PTR_ALIGN(buf, 64) : NULL;
}
#endif

int x86_reserve_hardware(void)
{
	int err = 0;

	if (!atomic_inc_not_zero(&pmc_refcount)) {
		mutex_lock(&pmc_reserve_mutex);
		if (atomic_read(&pmc_refcount) == 0) {
			if (!reserve_pmc_hardware()) {
				err = -EBUSY;
			} else {
				reserve_ds_buffers();
				reserve_lbr_buffers();
				reserve_ext_regs_buffers();
			}
		}
		if (!err)
			atomic_inc(&pmc_refcount);
		mutex_unlock(&pmc_reserve_mutex);
	}

	return err;
}

void x86_release_hardware(void)
{
	if (atomic_dec_and_mutex_lock(&pmc_refcount, &pmc_reserve_mutex)) {
		release_pmc_hardware();
		release_ds_buffers();
		release_lbr_buffers();
		release_ext_regs_buffers();
		mutex_unlock(&pmc_reserve_mutex);
	}
}

/*
 * Check if we can create event of a certain type (that no conflicting events
 * are present).
 */
int x86_add_exclusive(unsigned int what)
{
	int i;

	/*
	 * When lbr_pt_coexist we allow PT to coexist with either LBR or BTS.
	 * LBR and BTS are still mutually exclusive.
	 */
	if (x86_pmu.lbr_pt_coexist && what == x86_lbr_exclusive_pt)
		goto out;

	if (!atomic_inc_not_zero(&x86_pmu.lbr_exclusive[what])) {
		mutex_lock(&pmc_reserve_mutex);
		for (i = 0; i < ARRAY_SIZE(x86_pmu.lbr_exclusive); i++) {
			if (i != what && atomic_read(&x86_pmu.lbr_exclusive[i]))
				goto fail_unlock;
		}
		atomic_inc(&x86_pmu.lbr_exclusive[what]);
		mutex_unlock(&pmc_reserve_mutex);
	}

out:
	atomic_inc(&active_events);
	return 0;

fail_unlock:
	mutex_unlock(&pmc_reserve_mutex);
	return -EBUSY;
}

void x86_del_exclusive(unsigned int what)
{
	atomic_dec(&active_events);

	/*
	 * See the comment in x86_add_exclusive().
	 */
	if (x86_pmu.lbr_pt_coexist && what == x86_lbr_exclusive_pt)
		return;

	atomic_dec(&x86_pmu.lbr_exclusive[what]);
}

__unsafe static __always_inline int
__safec_set_ext_hw_attr(struct perf_event *event)
{
	return set_ext_hw_attr(&event->hw, event);
}

int x86_setup_perfctr(struct perf_event *event)
{
	u64 config;

	if (!x86_is_sampling_event(event)) {
		event->hw.sample_period = x86_pmu.max_period;
		event->hw.last_period = event->hw.sample_period;
		__unsafe { local64_set(&event->hw.period_left, event->hw.sample_period); }
	}

	if (event->attr.type == x86_event_pmu_type(event))
		return x86_pmu_extra_regs(event->attr.config, event);

	if (event->attr.type == PERF_TYPE_HW_CACHE)
		return __safec_set_ext_hw_attr(event);

	if (event->attr.config >= x86_pmu.max_events)
		return -EINVAL;

	event->attr.config = core_array_index_nospec((unsigned long)event->attr.config, x86_pmu.max_events);

	/*
	 * The generic map:
	 */
	config = x86_pmu.event_map(event->attr.config);

	if (config == 0)
		return -ENOENT;

	if (config == -1LL)
		return -EINVAL;

	event->hw.config |= config;

	return 0;
}

/*
 * check that branch_sample_type is compatible with
 * settings needed for precise_ip > 1 which implies
 * using the LBR to capture ALL taken branches at the
 * priv levels of the measurement
 */
static inline int precise_br_compat(struct perf_event *event)
{
	u64 m = event->attr.branch_sample_type;
	u64 b = 0;

	/* must capture all branches */
	if (!(m & PERF_SAMPLE_BRANCH_ANY))
		return 0;

	m &= PERF_SAMPLE_BRANCH_KERNEL | PERF_SAMPLE_BRANCH_USER;

	if (!event->attr.exclude_user)
		b |= PERF_SAMPLE_BRANCH_USER;

	if (!event->attr.exclude_kernel)
		b |= PERF_SAMPLE_BRANCH_KERNEL;

	/*
	 * ignore PERF_SAMPLE_BRANCH_HV, not supported on x86
	 */

	return m == b;
}

int x86_pmu_max_precise(struct pmu *pmu)
{
	int precise = 0;

	if (x86_pmu.pebs_active && !x86_pmu.pebs_broken) {
		/* arch PEBS */
		if (x86_pmu.arch_pebs) {
			precise = 2;
			if (hybrid_val(pmu, arch_pebs_cap).pdists)
				precise++;

			return precise;
		}

		/* legacy PEBS - support for constant skid */
		precise++;
		/* Support for IP fixup */
		if (x86_pmu.lbr_nr || x86_pmu.intel_cap.pebs_format >= 2)
			precise++;

		if (x86_pmu.pebs_prec_dist)
			precise++;
	}

	return precise;
}

static int pebs_simd_regs_validate(struct perf_event *event)
{
	u64 caps = hybrid_val(x86_event_pmu(event), arch_pebs_cap).caps;

	if (event_needs_xmm(event) &&
	    !x86_pmu.arch_pebs && !x86_pmu.intel_cap.pebs_baseline)
		return -EINVAL;
	if (event_needs_xmm(event) &&
	    x86_pmu.arch_pebs && !(caps & ARCH_PEBS_VECR_XMM))
		return -EINVAL;

	if (event_needs_ssp(event) &&
	    !(x86_pmu.arch_pebs && (caps & ARCH_PEBS_GPR)))
		return -EINVAL;
	if (event_needs_ymm(event) &&
	    !(x86_pmu.arch_pebs && (caps & ARCH_PEBS_VECR_YMMH)))
		return -EINVAL;
	if (event_needs_egprs(event) &&
	    !(x86_pmu.arch_pebs && (caps & ARCH_PEBS_VECR_EGPRS)))
		return -EINVAL;
	if (event_needs_opmask(event) &&
	    !(x86_pmu.arch_pebs && (caps & ARCH_PEBS_VECR_OPMASK)))
		return -EINVAL;
	if (event_needs_low16_zmm(event) &&
	    !(x86_pmu.arch_pebs && (caps & ARCH_PEBS_VECR_ZMMH)))
		return -EINVAL;
	if (event_needs_high16_zmm(event) &&
	    !(x86_pmu.arch_pebs && (caps & ARCH_PEBS_VECR_H16ZMM)))
		return -EINVAL;

	return 0;
}

static int event_simd_regs_validate(struct perf_event *event)
{
	u64 reserved = ~GENMASK_ULL(PERF_REG_MISC_MAX - 1, 0);

	if (!get_ext_regs_buf(raw_smp_processor_id()))
		return -ENOMEM;
	/*
	 * The XMM space in the perf_event_x86_regs is reclaimed
	 * for eGPRs and other general registers.
	 */
	if (((event->attr.sample_type & PERF_SAMPLE_REGS_INTR) &&
	     (event->attr.sample_regs_intr & reserved)) ||
	    ((event->attr.sample_type & PERF_SAMPLE_REGS_USER) &&
	     (event->attr.sample_regs_user & reserved)))
		return -EINVAL;
	if (event_needs_egprs(event) &&
	    !(x86_pmu.ext_regs_mask & XFEATURE_MASK_APX))
		return -EINVAL;
	if (event_needs_ssp(event) &&
	    !(x86_pmu.ext_regs_mask & XFEATURE_MASK_CET_USER))
		return -EINVAL;
	if (event_needs_xmm(event) &&
	    !(x86_pmu.ext_regs_mask & XFEATURE_MASK_SSE))
		return -EINVAL;
	if (event_needs_ymm(event) &&
	   !(x86_pmu.ext_regs_mask & XFEATURE_MASK_YMM))
		return -EINVAL;
	if (event_needs_low16_zmm(event) &&
	    !(x86_pmu.ext_regs_mask & XFEATURE_MASK_ZMM_Hi256))
		return -EINVAL;
	if (event_needs_high16_zmm(event) &&
	    !(x86_pmu.ext_regs_mask & XFEATURE_MASK_Hi16_ZMM))
		return -EINVAL;
	if (event_needs_opmask(event) &&
	    !(x86_pmu.ext_regs_mask & XFEATURE_MASK_OPMASK))
		return -EINVAL;

	return 0;
}

__unsafe static __always_inline int x86_event_max_precise(const struct perf_event *event)
{
	return x86_pmu_max_precise(event->pmu);
}

int x86_pmu_hw_config(struct perf_event *event)
{
	if (event->attr.precise_ip) {
		int precise = x86_event_max_precise(event);

		if (event->attr.precise_ip > precise)
			return -EOPNOTSUPP;

		/* There's no sense in having PEBS for non sampling events: */
		if (!x86_is_sampling_event(event))
			return -EINVAL;
	}
	/*
	 * check that PEBS LBR correction does not conflict with
	 * whatever the user is asking with attr->branch_sample_type
	 */
	if (event->attr.precise_ip > 1 && x86_pmu.intel_cap.pebs_format < 2) {
		if (x86_has_branch_stack(event)) {
			if (!precise_br_compat(event))
				return -EOPNOTSUPP;

			/* branch_sample_type is compatible */

		} else {
			/*
			 * user did not specify  branch_sample_type
			 *
			 * For PEBS fixups, we capture all
			 * the branches at the priv level of the
			 * event.
			 */
			event->attr.branch_sample_type = PERF_SAMPLE_BRANCH_ANY;

			if (!event->attr.exclude_user)
				event->attr.branch_sample_type |= PERF_SAMPLE_BRANCH_USER;

			if (!event->attr.exclude_kernel)
				event->attr.branch_sample_type |= PERF_SAMPLE_BRANCH_KERNEL;
		}
	}

	if (core_branch_sample_call_stack(event))
		event->attach_state |= PERF_ATTACH_TASK_DATA;

	/*
	 * Generate PMC IRQs:
	 * (keep 'enabled' bit clear for now)
	 */
	event->hw.config = ARCH_PERFMON_EVENTSEL_INT;

	/*
	 * Count user and OS events unless requested not to
	 */
	if (!event->attr.exclude_user)
		event->hw.config |= ARCH_PERFMON_EVENTSEL_USR;
	if (!event->attr.exclude_kernel)
		event->hw.config |= ARCH_PERFMON_EVENTSEL_OS;

	if (event->attr.type == x86_event_pmu_type(event))
		event->hw.config |= x86_pmu_get_event_config(event);

	if (x86_is_sampling_event(event) && !event->attr.freq && x86_pmu.limit_period) {
		s64 left = event->attr.sample_period;
		core_pmu_limit_period(event, &left);
		if (left > event->attr.sample_period)
			return -EINVAL;
	}

	if (event->attr.sample_type & (PERF_SAMPLE_REGS_INTR | PERF_SAMPLE_REGS_USER)) {
		int ret;

		if (event->attr.sample_simd_regs_enabled) {
			if (!(x86_event_pmu_caps(event) & PERF_PMU_CAP_SIMD_REGS))
				return -EINVAL;

			if (event->attr.precise_ip) {
				ret = pebs_simd_regs_validate(event);
				if (ret)
					return ret;
			}
			ret = event_simd_regs_validate(event);
			if (ret)
				return ret;
		} else if (core_event_has_extended_regs(event)) {
			if (!(x86_event_pmu_caps(event) & PERF_PMU_CAP_EXTENDED_REGS))
				return -EINVAL;

			if (event->attr.precise_ip) {
				u64 caps = hybrid_val(x86_event_pmu(event), arch_pebs_cap).caps;

				if (x86_pmu.arch_pebs && !(caps & ARCH_PEBS_VECR_XMM))
					return -EINVAL;
				if (!x86_pmu.arch_pebs && !x86_pmu.intel_cap.pebs_baseline)
					return -EINVAL;
			}
			if (!get_ext_regs_buf(raw_smp_processor_id()))
				return -ENOMEM;
			if (!(x86_pmu.ext_regs_mask & XFEATURE_MASK_SSE))
				return -EINVAL;
		}
	}

	return x86_setup_perfctr(event);
}

/*
 * Setup the hardware configuration for a given attr_type
 */
__unsafe static __always_inline void
core_set_hw_event_destroy(struct perf_event *event)
{
	event->destroy = hw_perf_event_destroy;
}

static int __x86_pmu_event_init(struct perf_event *event)
{
	int err;

	if (!x86_pmu_initialized())
		return -ENODEV;

	err = x86_reserve_hardware();
	if (err)
		return err;

	atomic_inc(&active_events);
	core_set_hw_event_destroy(event);

	event->hw.idx = -1;
	event->hw.last_cpu = -1;
	event->hw.last_tag = ~0ULL;
	event->hw.dyn_constraint = ~0ULL;

	/* mark unused */
	event->hw.extra_reg.idx = EXTRA_REG_NONE;
	event->hw.branch_reg.idx = EXTRA_REG_NONE;

	return x86_pmu.hw_config(event);
}

void x86_pmu_disable_all(void)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	unsigned long cntr_mask = x86_pmu.cntr_mask64;
	int idx;

	for_each_set_bit(idx, &cntr_mask, X86_PMC_IDX_MAX) {
		struct perf_event *event;
		struct hw_perf_event *hwc;
		u64 val;

		__unsafe {
			if (!test_bit(idx, cpuc->active_mask))
				continue;
			event = cpuc->events[idx];
		}
		if (!event)
			continue;
		hwc = &event->hw;
		rdmsrq(x86_pmu_config_addr(idx), val);
		if (!(val & ARCH_PERFMON_EVENTSEL_ENABLE))
			continue;
		val &= ~ARCH_PERFMON_EVENTSEL_ENABLE;
		wrmsrq(x86_pmu_config_addr(idx), val);
		if (is_counter_pair(hwc))
			wrmsrq(x86_pmu_config_addr(idx + 1), 0);
	}
}

struct perf_guest_switch_msr *perf_guest_get_msrs(int *nr,
						  struct x86_guest_pebs *guest_pebs)
{
	return core_call_guest_get_msrs(nr, guest_pebs);
}
EXPORT_SYMBOL_FOR_KVM(perf_guest_get_msrs);

__unsafe static __always_inline bool core_cpuc_try_disable(struct cpu_hw_events *_Unchecked cpuc)
{
	if (!cpuc->enabled)
		return false;

	cpuc->n_added = 0;
	cpuc->enabled = 0;
	return true;
}

/*
 * There may be PMI landing after enabled=0. The PMI hitting could be before or
 * after disable_all.
 *
 * If PMI hits before disable_all, the PMU will be disabled in the NMI handler.
 * It will not be re-enabled in the NMI handler again, because enabled=0. After
 * handling the NMI, disable_all will be called, which will not change the
 * state either. If PMI hits after disable_all, the PMU is already disabled
 * before entering NMI handler. The NMI handler will not change the state
 * either.
 *
 * So either situation is harmless.
 */
static void x86_pmu_disable(struct pmu *pmu)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();

	if (!x86_pmu_initialized())
		return;

	if (!core_cpuc_try_disable(cpuc))
		return;

	barrier();

	core_call_disable_all();
}

__unsafe static __always_inline void
__safec_core_enable_all(int added)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	unsigned long cntr_mask = x86_pmu.cntr_mask64;
	int idx;

	for_each_set_bit(idx, &cntr_mask, X86_PMC_IDX_MAX) {
		struct perf_event *event;

		if (!test_bit(idx, cpuc->active_mask))
			continue;
		event = cpuc->events[idx];
		if (!event)
			continue;

		__x86_pmu_enable_event(&event->hw, ARCH_PERFMON_EVENTSEL_ENABLE);
	}
}

void x86_pmu_enable_all(int added)
{
	__safec_core_enable_all(added);
}

int is_x86_event(struct perf_event *event)
{
	/*
	 * For a non-hybrid platforms, the type of X86 pmu is
	 * always PERF_TYPE_RAW.
	 * For a hybrid platform, the PERF_PMU_CAP_EXTENDED_HW_TYPE
	 * is a unique capability for the X86 PMU.
	 * Use them to detect a X86 event.
	 */
	if (x86_event_pmu_type(event) == PERF_TYPE_RAW ||
	    x86_event_pmu_caps(event) & PERF_PMU_CAP_EXTENDED_HW_TYPE)
		return true;

	return false;
}

inline struct pmu *_Static x86_get_static_pmu(void)
{
	return &pmu;
}

struct pmu *_Static x86_get_pmu(unsigned int cpu)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_per_cpu_hw_events(cpu);
	struct pmu *_Static __safec_nullable pmu_ptr = core_cpuc_pmu(cpuc);

	/*
	 * All CPUs of the hybrid type have been offline.
	 * The x86_get_pmu() should not be invoked.
	 */
	if (!pmu_ptr) {
		WARN_ON_ONCE(1);
		return &pmu;
	}

	return pmu_ptr;
}
/*
 * Event scheduler state:
 *
 * Assign events iterating over all events and counters, beginning
 * with events with least weights first. Keep the current iterator
 * state in struct sched_state.
 */
struct sched_state {
	int	weight;
	int	event;		/* event index */
	int	counter;	/* counter index */
	int	unassigned;	/* number of events to be assigned left */
	int	nr_gp;		/* number of GP counters used */
	u64	used;
};

/* Total max is X86_PMC_IDX_MAX, but we are O(n!) limited */
#define	SCHED_STATES_MAX	2

struct perf_sched {
	int			max_weight;
	int			max_events;
	int			max_gp;
	int			saved_states;
	void			*_Unchecked __safec_nullable constraints;
	struct sched_state	state;
	struct sched_state	saved[SCHED_STATES_MAX];
};

__unsafe static __always_inline void
perf_sched_set_constraints(struct perf_sched *sched,
			   struct event_constraint *_Unchecked *constraints)
{
	sched->constraints = (void *_Unchecked)constraints;
}

__unsafe static __always_inline void
perf_sched_read_constraint(const struct perf_sched *sched, int idx,
			   struct event_constraint *out)
{
#ifdef __SAFE_C__
	struct event_constraint *_Unchecked *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(struct event_constraint *_Unchecked *,
					      sched->constraints,
					      (size_t)sched->max_events * sizeof(*arr));
	*out = *arr[idx];
#else
	*out = *((struct event_constraint **)sched->constraints)[idx];
#endif
}

static __always_inline int
perf_sched_constraint_weight(const struct perf_sched *sched, int idx)
{
	struct event_constraint c;

	perf_sched_read_constraint(sched, idx, &c);
	return c.weight;
}

__unsafe static __always_inline void perf_sched_zero(struct perf_sched *sched)
{
	memset(sched, 0, sizeof(*sched));
}

/*
 * Initialize iterator that runs through all events and counters.
 */
static void perf_sched_init(struct perf_sched *sched,
			    struct event_constraint *_Unchecked *constraints,
			    int num, int wmin, int wmax, int gpmax)
{
	int idx;

	perf_sched_zero(sched);
	sched->max_weight	= wmax;
	sched->max_gp		= gpmax;
	sched->max_events	= num;
	perf_sched_set_constraints(sched, constraints);

	for (idx = 0; idx < num; idx++) {
		if (perf_sched_constraint_weight(sched, idx) == wmin)
			break;
	}

	sched->state.event	= idx;		/* start with min weight */
	sched->state.weight	= wmin;
	sched->state.unassigned	= num;
}

static void perf_sched_save_state(struct perf_sched *sched)
{
	if (WARN_ON_ONCE(sched->saved_states >= SCHED_STATES_MAX))
		return;

	sched->saved[sched->saved_states] = sched->state;
	sched->saved_states++;
}

static bool perf_sched_restore_state(struct perf_sched *sched)
{
	if (!sched->saved_states)
		return false;

	sched->saved_states--;
	sched->state = sched->saved[sched->saved_states];

	/* this assignment didn't work out */
	/* XXX broken vs EVENT_PAIR */
	sched->state.used &= ~BIT_ULL(sched->state.counter);

	/* try the next one */
	sched->state.counter++;

	return true;
}

/*
 * Select a counter for the current event to schedule. Return true on
 * success.
 */
static bool __perf_sched_find_counter(struct perf_sched *sched)
{
	struct event_constraint c;
	int idx;

	if (!sched->state.unassigned)
		return false;

	if (sched->state.event >= sched->max_events)
		return false;

	perf_sched_read_constraint(sched, sched->state.event, &c);
	/* Prefer fixed purpose counters */
	if (c.idxmsk64 & (~0ULL << INTEL_PMC_IDX_FIXED)) {
		unsigned long idxmsk = c.idxmsk64;

		idx = INTEL_PMC_IDX_FIXED;
		for_each_set_bit_from(idx, &idxmsk, X86_PMC_IDX_MAX) {
			u64 mask = BIT_ULL(idx);

			if (sched->state.used & mask)
				continue;

			sched->state.used |= mask;
			goto done;
		}
	}

	/* Grab the first unused counter starting with idx */
	{
		unsigned long idxmsk = c.idxmsk64;

		idx = sched->state.counter;
		for_each_set_bit_from(idx, &idxmsk, INTEL_PMC_IDX_FIXED) {
			u64 mask = BIT_ULL(idx);

			if (c.flags & PERF_X86_EVENT_PAIR)
				mask |= mask << 1;

			if (sched->state.used & mask)
				continue;

			if (sched->state.nr_gp++ >= sched->max_gp)
				return false;

			sched->state.used |= mask;
			goto done;
		}
	}

	return false;

done:
	sched->state.counter = idx;

	if (c.overlap)
		perf_sched_save_state(sched);

	return true;
}

static bool perf_sched_find_counter(struct perf_sched *sched)
{
	while (!__perf_sched_find_counter(sched)) {
		if (!perf_sched_restore_state(sched))
			return false;
	}

	return true;
}

/*
 * Go through all unassigned events and find the next one to schedule.
 * Take events with the least weight first. Return true on success.
 */
static bool perf_sched_next_event(struct perf_sched *sched)
{
	if (!sched->state.unassigned || !--sched->state.unassigned)
		return false;

	do {
		/* next event */
		sched->state.event++;
		if (sched->state.event >= sched->max_events) {
			/* next weight */
			sched->state.event = 0;
			sched->state.weight++;
			if (sched->state.weight > sched->max_weight)
				return false;
		}
	} while (perf_sched_constraint_weight(sched, sched->state.event) != sched->state.weight);

	sched->state.counter = 0;	/* start with first counter */

	return true;
}

/*
 * Assign a counter for each event.
 */
int perf_assign_events(struct event_constraint *_Unchecked *constraints, int n,
			int wmin, int wmax, int gpmax,
			int *__safec_counted_by_or_null(n) __safec_nullable assign)
{
	struct perf_sched sched;

	perf_sched_init(&sched, constraints, n, wmin, wmax, gpmax);

	do {
		if (!perf_sched_find_counter(&sched))
			break;	/* failed */
		if (assign)
			assign[sched.state.event] = sched.state.counter;
	} while (perf_sched_next_event(&sched));

	return sched.state.unassigned;
}
EXPORT_SYMBOL_GPL(perf_assign_events);

__unsafe static __always_inline int
core_assign_events(struct cpu_hw_events *_Unchecked cpuc, int n,
		   int wmin, int wmax, int gpmax,
		   int *__safec_counted_by_or_null(n) __safec_nullable assign)
{
	return perf_assign_events(cpuc->event_constraint, n, wmin,
				  wmax, gpmax, assign);
}

int x86_schedule_events(struct cpu_hw_events *cpuc, int n, int *__safec_counted_by_or_null(n) __safec_nullable assign)
{
	struct event_constraint *c;
	struct perf_event *e;
	int n0, i, wmin, wmax, unsched = 0;
	struct hw_perf_event *hwc;
	u64 used_mask = 0;

	/*
	 * Compute the number of events already present; see x86_pmu_add(),
	 * validate_group() and x86_pmu_commit_txn(). For the former two
	 * cpuc->n_events hasn't been updated yet, while for the latter
	 * cpuc->n_txn contains the number of events added in the current
	 * transaction.
	 */
	n0 = cpuc->n_events;
	if (cpuc->txn_flags & PERF_PMU_TXN_ADD)
		n0 -= cpuc->n_txn;

	core_call_start_scheduling(cpuc);

	for (i = 0, wmin = X86_PMC_IDX_MAX, wmax = 0; i < n; i++) {
		__unsafe { c = cpuc->event_constraint[i]; }

		/*
		 * Previously scheduled events should have a cached constraint,
		 * while new events should not have one.
		 */
		WARN_ON_ONCE((c && i >= n0) || (!c && i < n0));

		/*
		 * Request constraints for new events; or for those events that
		 * have a dynamic constraint -- for those the constraint can
		 * change due to external factors (sibling state, allow_tfa).
		 */
		if (!c || (c->flags & PERF_X86_EVENT_DYNAMIC)) {
			__unsafe { e = cpuc->event_list[i]; }
			c = core_call_get_event_constraints(cpuc, i, e);
			cpuc->event_constraint[i] = c;
		}

		wmin = min(wmin, c->weight);
		wmax = max(wmax, c->weight);
	}

	/*
	 * fastpath, try to reuse previous register
	 */
	for (i = 0; i < n; i++) {
		u64 mask;

		__unsafe {
			hwc = &cpuc->event_list[i]->hw;
			c = cpuc->event_constraint[i];
		}
		if (!c)
			break;

		/* never assigned */
		if (hwc->idx == -1)
			break;

		/* constraint still honored */
		{
			unsigned long idxmsk = c->idxmsk64;

			if (!test_bit(hwc->idx, &idxmsk))
				break;
		}

		mask = BIT_ULL(hwc->idx);
		if (is_counter_pair(hwc))
			mask |= mask << 1;

		/* not already used */
		if (used_mask & mask)
			break;

		used_mask |= mask;

		if (assign)
			assign[i] = hwc->idx;
	}

	/* slow path */
	if (i != n) {
		int gpmax = x86_pmu_max_num_counters(core_cpuc_pmu(cpuc));
		bool excl_present = false;
		int n_pair = 0;

		__unsafe {
			if (!cpuc->is_fake && cpuc->excl_cntrs &&
			    READ_ONCE(cpuc->excl_cntrs->exclusive_present))
				excl_present = true;
			n_pair = cpuc->n_pair;
		}

		/*
		 * Do not allow scheduling of more than half the available
		 * generic counters.
		 *
		 * This helps avoid counter starvation of sibling thread by
		 * ensuring at most half the counters cannot be in exclusive
		 * mode. There is no designated counters for the limits. Any
		 * N/2 counters can be used. This helps with events with
		 * specific counter constraints.
		 */
		if (is_ht_workaround_enabled() && excl_present)
			gpmax /= 2;

		/*
		 * Reduce the amount of available counters to allow fitting
		 * the extra Merge events needed by large increment events.
		 */
		if (x86_pmu.flags & PMU_FL_PAIR) {
			gpmax -= n_pair;
			WARN_ON(gpmax <= 0);
		}

		if (WARN_ON_ONCE(n < 0 || n > X86_PMC_IDX_MAX))
			unsched = n;
		else
			unsched = core_assign_events(cpuc, n, wmin,
						     wmax, gpmax, assign);
	}

	/*
	 * In case of success (unsched = 0), mark events as committed,
	 * so we do not put_constraint() in case new events are added
	 * and fail to be scheduled
	 *
	 * We invoke the lower level commit callback to lock the resource
	 *
	 * We do not need to do all of this in case we are called to
	 * validate an event group (assign == NULL)
	 */
	if (!unsched && assign) {
		for (i = 0; i < n; i++)
			core_call_commit_scheduling(cpuc, i, assign[i]);
	} else {
		for (i = n0; i < n; i++) {
			__unsafe { e = cpuc->event_list[i]; }

			/*
			 * release events that failed scheduling
			 */
			core_call_put_event_constraints(cpuc, e);

			cpuc->event_constraint[i] = NULL;
		}
	}

	core_call_stop_scheduling(cpuc);

	return unsched ? -EINVAL : 0;
}

static int add_nr_metric_event(struct cpu_hw_events *cpuc,
			       struct perf_event *event)
{
	if (is_metric_event(event)) {
		if (cpuc->n_metric == INTEL_TD_METRIC_NUM)
			return -EINVAL;
		cpuc->n_metric++;
		cpuc->n_txn_metric++;
	}

	return 0;
}

static void del_nr_metric_event(struct cpu_hw_events *cpuc,
				struct perf_event *event)
{
	if (is_metric_event(event))
		cpuc->n_metric--;
}

static int collect_event(struct cpu_hw_events *cpuc, struct perf_event *event,
			 int max_count, int n)
{
	union perf_capabilities intel_cap = hybrid_val(core_cpuc_pmu(cpuc), intel_cap);

	if (intel_cap.perf_metrics && add_nr_metric_event(cpuc, event))
		return -EINVAL;

	if (n >= max_count + cpuc->n_metric)
		return -EINVAL;

	cpuc->event_list[n] = event;
	if (is_counter_pair(&event->hw)) {
		cpuc->n_pair++;
		cpuc->n_txn_pair++;
	}

	return 0;
}

__unsafe static __always_inline bool
core_pebs_pt_missing_aux(struct perf_event *leader)
{
	return is_pebs_pt(leader) && !leader->aux_event;
}

__unsafe static __always_inline int
core_collect_siblings(struct cpu_hw_events *cpuc, struct perf_event *leader,
		      int max_count, int n)
{
	struct perf_event *event;

	for_each_sibling_event(event, leader) {
		if (!is_x86_event(event) || event->state <= PERF_EVENT_STATE_OFF)
			continue;

		if (collect_event(cpuc, event, max_count, n))
			return -EINVAL;

		n++;
	}
	return n;
}

/*
 * dogrp: true if must collect siblings events (group)
 * returns total number of events and error code
 */
static int collect_events(struct cpu_hw_events *cpuc, struct perf_event *leader, bool dogrp)
{
	int n, max_count;

	max_count = x86_pmu_num_counters(core_cpuc_pmu(cpuc)) +
		    x86_pmu_num_counters_fixed(core_cpuc_pmu(cpuc));

	/* current number of events already accepted */
	n = cpuc->n_events;
	if (!cpuc->n_events)
		cpuc->pebs_output = 0;

	if (!cpuc->is_fake && leader->attr.precise_ip) {
		/*
		 * For PEBS->PT, if !aux_event, the group leader (PT) went
		 * away, the group was broken down and this singleton event
		 * can't schedule any more.
		 */
		if (core_pebs_pt_missing_aux(leader))
			return -EINVAL;

		/*
		 * pebs_output: 0: no PEBS so far, 1: PT, 2: DS
		 */
		if (cpuc->pebs_output &&
		    cpuc->pebs_output != is_pebs_pt(leader) + 1)
			return -EINVAL;

		cpuc->pebs_output = is_pebs_pt(leader) + 1;
	}

	if (is_x86_event(leader)) {
		if (collect_event(cpuc, leader, max_count, n))
			return -EINVAL;
		n++;
	}

	if (!dogrp)
		return n;

	return core_collect_siblings(cpuc, leader, max_count, n);
}

static inline void x86_assign_hw_event(struct perf_event *event,
				struct cpu_hw_events *cpuc, int i)
{
	struct hw_perf_event *hwc = &event->hw;
	int idx;

	idx = hwc->idx = cpuc->assign[i];
	hwc->last_cpu = smp_processor_id();
	hwc->last_tag = ++cpuc->tags[i];

	core_call_assign(event, idx);

	switch (event->hw.idx) {
	case INTEL_PMC_IDX_FIXED_BTS:
	case INTEL_PMC_IDX_FIXED_VLBR:
		event->hw.config_base = 0;
		event->hw.event_base	= 0;
		break;

	case INTEL_PMC_IDX_METRIC_BASE ... INTEL_PMC_IDX_METRIC_END:
		/* All the metric events are mapped onto the fixed counter 3. */
		idx = INTEL_PMC_IDX_FIXED_SLOTS;
		fallthrough;
	case INTEL_PMC_IDX_FIXED ... INTEL_PMC_IDX_FIXED_BTS-1:
		event->hw.config_base = MSR_ARCH_PERFMON_FIXED_CTR_CTRL;
		event->hw.event_base = x86_pmu_fixed_ctr_addr(idx - INTEL_PMC_IDX_FIXED);
		event->hw.event_base_rdpmc = (idx - INTEL_PMC_IDX_FIXED) |
					INTEL_PMC_FIXED_RDPMC_BASE;
		break;

	default:
		event->hw.config_base = x86_pmu_config_addr(event->hw.idx);
		event->hw.event_base  = x86_pmu_event_addr(event->hw.idx);
		event->hw.event_base_rdpmc = x86_pmu_rdpmc_index(event->hw.idx);
		break;
	}
}

/**
 * x86_perf_rdpmc_index - Return PMC counter used for event
 * @event: the perf_event to which the PMC counter was assigned
 *
 * The counter assigned to this performance event may change if interrupts
 * are enabled. This counter should thus never be used while interrupts are
 * enabled. Before this function is used to obtain the assigned counter the
 * event should be checked for validity using, for example,
 * perf_event_read_local(), within the same interrupt disabled section in
 * which this counter is planned to be used.
 *
 * Return: The index of the performance monitoring counter assigned to
 * @perf_event.
 */
int x86_perf_rdpmc_index(struct perf_event *event)
{
	lockdep_assert_irqs_disabled();

	return event->hw.event_base_rdpmc;
}

static inline bool acr_match_prev_indices(struct perf_event *event,
					  struct cpu_hw_events *cpuc)
{
	int idx = event->hw.idx;

	if (!is_acr_event_group(event))
		return true;
	/* ACR counter indices don't change. */
	return event->hw.config1 == cpuc->acr_cfg_b[idx];
}

static inline int match_prev_assignment(struct perf_event *event,
					struct cpu_hw_events *cpuc,
					int i)
{
	struct hw_perf_event *hwc = &event->hw;

	return hwc->idx == cpuc->assign[i] &&
	       hwc->last_cpu == smp_processor_id() &&
	       hwc->last_tag == cpuc->tags[i] &&
	       acr_match_prev_indices(event, cpuc);
}

static void x86_pmu_start(struct perf_event *event, int flags);

static __always_inline void
core_cpuc_set_event(struct cpu_hw_events *_Unchecked cpuc, int idx,
		    struct perf_event *__safec_nullable event)
{
	__unsafe { cpuc->events[idx] = event; }
}

__unsafe static __always_inline void
core_cpuc_finish_enable(struct cpu_hw_events *_Unchecked cpuc)
{
	cpuc->n_added = 0;
}

__unsafe static __always_inline void
core_cpuc_set_enabled(struct cpu_hw_events *_Unchecked cpuc, int val)
{
	cpuc->enabled = val;
}

__unsafe static __always_inline void
core_cpuc_add_commit(struct cpu_hw_events *_Unchecked cpuc, int n, int n0,
		     const int *__safec_counted_by(n) assign, bool copy)
{
	if (copy)
		memcpy(cpuc->assign, assign, n * sizeof(int));
	cpuc->n_events = n;
	cpuc->n_added += n - n0;
	cpuc->n_txn += n - n0;
}

static __always_inline void
core_cpuc_set_active_bit(struct cpu_hw_events *_Unchecked cpuc, int idx, bool on)
{
	__unsafe {
		if (on)
			__set_bit(idx, cpuc->active_mask);
		else
			__clear_bit(idx, cpuc->active_mask);
	}
}

static __always_inline void
core_cpuc_set_dirty_bit(struct cpu_hw_events *_Unchecked cpuc, int idx)
{
	__unsafe { __set_bit(idx, cpuc->dirty); }
}

__unsafe static __always_inline void
core_cpuc_del_entry(struct cpu_hw_events *_Unchecked cpuc, int idx, int i)
{
	cpuc->events[idx] = NULL;
	if (i >= cpuc->n_events - cpuc->n_added)
		--cpuc->n_added;
}

__unsafe static __always_inline void
core_cpuc_shift_entries(struct cpu_hw_events *_Unchecked cpuc, int i)
{
	while (++i < cpuc->n_events) {
		cpuc->event_list[i - 1] = cpuc->event_list[i];
		cpuc->event_constraint[i - 1] = cpuc->event_constraint[i];
		cpuc->assign[i - 1] = cpuc->assign[i];
	}
	cpuc->event_constraint[i - 1] = NULL;
	--cpuc->n_events;
}

static __always_inline void core_mark_stopped_arch(struct hw_perf_event *hwc)
{
	if (hwc->state & PERF_HES_STOPPED)
		hwc->state |= PERF_HES_ARCH;
}

void x86_pmu_enable(struct pmu *pmu)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	struct perf_event *event;
	struct hw_perf_event *hwc;
	int i, added, n_events, enabled;

	if (!x86_pmu_initialized())
		return;

	__unsafe {
		enabled = cpuc->enabled;
		added = cpuc->n_added;
		n_events = cpuc->n_events;
	}
	if (enabled)
		return;

	if (added) {
		int n_running = n_events - added;

		/*
		 * The late setup (after counters are scheduled)
		 * is required for some cases, e.g., PEBS counters
		 * snapshotting. Because an accurate counter index
		 * is needed.
		 */
		core_call_late_setup();

		/*
		 * apply assignment obtained either from
		 * hw_perf_group_sched_in() or x86_pmu_enable()
		 *
		 * step1: save events moving to new counters
		 */
		for (i = 0; i < n_running; i++) {
			bool matched;

			__unsafe {
				event = cpuc->event_list[i];
				matched = match_prev_assignment(event, cpuc, i);
			}
			hwc = &event->hw;

			/*
			 * we can avoid reprogramming counter if:
			 * - assigned same counter as last time
			 * - running on same CPU as last time
			 * - no other event has used the counter since
			 */
			if (hwc->idx == -1 || matched)
				continue;

			/*
			 * Ensure we don't accidentally enable a stopped
			 * counter simply because we rescheduled.
			 */
			core_mark_stopped_arch(hwc);

			x86_pmu_stop(event, PERF_EF_UPDATE);
			core_cpuc_set_event(cpuc, hwc->idx, NULL);
		}

		/*
		 * step2: reprogram moved events into new counters
		 */
		for (i = 0; i < n_events; i++) {
			bool matched;

			__unsafe {
				event = cpuc->event_list[i];
				matched = match_prev_assignment(event, cpuc, i);
			}
			hwc = &event->hw;

			if (!matched) {
				__unsafe { x86_assign_hw_event(event, cpuc, i); }
			} else if (i < n_running) {
				continue;
			}

			core_cpuc_set_event(cpuc, hwc->idx, event);

			if (hwc->state & PERF_HES_ARCH) {
				x86_call_pmu_set_period(event);
				continue;
			}

			/*
			 * if cpuc->enabled = 0, then no wrmsr as
			 * per x86_pmu_enable_event()
			 */
			x86_pmu_start(event, PERF_EF_RELOAD);
		}
		core_cpuc_finish_enable(cpuc);
		perf_events_lapic_init();
	}

	core_cpuc_set_enabled(cpuc, 1);
	barrier();

	core_call_enable_all(added);
}

DEFINE_PER_CPU(u64 [X86_PMC_IDX_MAX], pmc_prev_left);

__unsafe static __always_inline void core_write_pmc_prev_left(int idx, u64 val)
{
	this_cpu_write(pmc_prev_left[idx], val);
}

__unsafe static __always_inline u64 core_read_pmc_prev_left(int idx, int cpu)
{
	return per_cpu(pmc_prev_left[idx], cpu);
}

__unsafe static __always_inline bool core_this_cpu_enabled(void)
{
	return __this_cpu_read(cpu_hw_events.enabled);
}

/*
 * Set the next IRQ period, based on the hwc->period_left value.
 * To be called with the event disabled in hw:
 */
int x86_perf_event_set_period(struct perf_event *event)
{
	struct hw_perf_event *hwc = &event->hw;
	s64 left;
	s64 period = hwc->sample_period;
	int ret = 0, idx = hwc->idx;

	__unsafe { left = local64_read(&hwc->period_left); }

	if (unlikely(!hwc->event_base))
		return 0;

	/*
	 * If we are way outside a reasonable range then just skip forward:
	 */
	if (unlikely(left <= -period)) {
		left = period;
		__unsafe { local64_set(&hwc->period_left, left); }
		hwc->last_period = period;
		ret = 1;
	}

	if (unlikely(left <= 0)) {
		left += period;
		__unsafe { local64_set(&hwc->period_left, left); }
		hwc->last_period = period;
		ret = 1;
	}
	/*
	 * Quirk: certain CPUs dont like it if just 1 hw_event is left:
	 */
	if (unlikely(left < 2))
		left = 2;

	if (left > x86_pmu.max_period)
		left = x86_pmu.max_period;

	core_call_limit_period(event, &left);

	core_write_pmc_prev_left(idx, left);

	/*
	 * The hw event starts counting from this event offset,
	 * mark it to be able to extra future deltas:
	 */
	local64_set(&event->hw.prev_count, (u64)-left);

	wrmsrq(event->hw.event_base, (u64)(-left) & x86_pmu.cntval_mask);

	/*
	 * Sign extend the Merge event counter's upper 16 bits since
	 * we currently declare a 48-bit counter width
	 */
	if (is_counter_pair(&event->hw))
		wrmsrq(x86_pmu_event_addr(idx + 1), 0xffff);

	perf_event_update_userpage(event);

	return ret;
}

void x86_pmu_enable_event(struct perf_event *event)
{
	if (core_this_cpu_enabled())
		__x86_pmu_enable_event(&event->hw,
				       ARCH_PERFMON_EVENTSEL_ENABLE);
}

/*
 * Add a single event to the PMU.
 *
 * The event is added to the group of enabled events
 * but only if it can be scheduled with existing events.
 */
static int x86_pmu_add(struct perf_event *event, int flags)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	struct hw_perf_event *hwc;
	int assign[X86_PMC_IDX_MAX];
	int n, n0, ret;
	unsigned int txn_flags;

	hwc = &event->hw;

	__unsafe {
		n0 = cpuc->n_events;
		txn_flags = cpuc->txn_flags;
		ret = n = collect_events(cpuc, event, false);
	}
	if (ret < 0)
		goto out;

	event->hw.state = PERF_HES_UPTODATE | PERF_HES_STOPPED;
	if (!(flags & PERF_EF_START))
		event->hw.state |= PERF_HES_ARCH;

	/*
	 * If group events scheduling transaction was started,
	 * skip the schedulability test here, it will be performed
	 * at commit time (->commit_txn) as a whole.
	 *
	 * If commit fails, we'll call ->del() on all events
	 * for which ->add() was called.
	 */
	if (txn_flags & PERF_PMU_TXN_ADD) {
		core_cpuc_add_commit(cpuc, n, n0, assign, false);
		goto done_collect;
	}

	ret = core_call_schedule_events(cpuc, n, assign);
	if (ret)
		goto out;
	/*
	 * copy new assignment, now we know it is possible
	 * will be used by hw_perf_enable()
	 */
	core_cpuc_add_commit(cpuc, n, n0, assign, true);

done_collect:
	/*
	 * This is before x86_pmu_enable() will call x86_pmu_start(),
	 * so we enable LBRs before an event needs them etc..
	 */
	core_call_add(event);

	ret = 0;
out:
	return ret;
}

static void x86_pmu_start(struct perf_event *event, int flags)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	int idx = event->hw.idx;

	if (WARN_ON_ONCE(!(event->hw.state & PERF_HES_STOPPED)))
		return;

	if (WARN_ON_ONCE(idx == -1))
		return;

	if (flags & PERF_EF_RELOAD) {
		WARN_ON_ONCE(!(event->hw.state & PERF_HES_UPTODATE));
		x86_call_pmu_set_period(event);
	}

	event->hw.state = 0;

	core_cpuc_set_active_bit(cpuc, idx, true);
	core_call_enable(event);
	perf_event_update_userpage(event);
}

void perf_event_print_debug(void)
{
	u64 ctrl, status, overflow, pmc_ctrl, pmc_count, prev_left, fixed;
	unsigned long *_Unchecked cntr_mask;
	unsigned long *_Unchecked fixed_cntr_mask;
	struct event_constraint *_Unchecked __safec_nullable pebs_constraints;
	struct cpu_hw_events *_Unchecked cpuc;
	u64 pebs, debugctl, mask_val, active_val;
	unsigned long flags;
	int cpu, idx;

	local_irq_save(flags);

	cpu = smp_processor_id();
	cpuc = x86_per_cpu_hw_events(cpu);
	cntr_mask = x86_pmu_cntr_mask(core_cpuc_pmu(cpuc));
	fixed_cntr_mask = x86_pmu_fixed_cntr_mask(core_cpuc_pmu(cpuc));
	pebs_constraints = x86_pmu_pebs_constraints(core_cpuc_pmu(cpuc));

	__unsafe {
		mask_val = *(u64 *)cntr_mask;
		active_val = *(u64 *)cpuc->active_mask;
	}
	if (!mask_val) {
		local_irq_restore(flags);
		return;
	}

	if (x86_pmu.version >= 2) {
		rdmsrq(MSR_CORE_PERF_GLOBAL_CTRL, ctrl);
		rdmsrq(MSR_CORE_PERF_GLOBAL_STATUS, status);
		rdmsrq(MSR_CORE_PERF_GLOBAL_OVF_CTRL, overflow);
		rdmsrq(MSR_ARCH_PERFMON_FIXED_CTR_CTRL, fixed);

		pr_info("\n");
		pr_info("CPU#%d: ctrl:       %016llx\n", cpu, ctrl);
		pr_info("CPU#%d: status:     %016llx\n", cpu, status);
		pr_info("CPU#%d: overflow:   %016llx\n", cpu, overflow);
		pr_info("CPU#%d: fixed:      %016llx\n", cpu, fixed);
		if (pebs_constraints) {
			rdmsrq(MSR_IA32_PEBS_ENABLE, pebs);
			pr_info("CPU#%d: pebs:       %016llx\n", cpu, pebs);
		}
		if (x86_pmu.lbr_nr) {
			rdmsrq(MSR_IA32_DEBUGCTLMSR, debugctl);
			pr_info("CPU#%d: debugctl:   %016llx\n", cpu, debugctl);
		}
	}
	pr_info("CPU#%d: active:     %016llx\n", cpu, active_val);

	{
		unsigned long mask = mask_val;

		for_each_set_bit(idx, &mask, X86_PMC_IDX_MAX) {
			rdmsrq(x86_pmu_config_addr(idx), pmc_ctrl);
			rdmsrq(x86_pmu_event_addr(idx), pmc_count);

			prev_left = core_read_pmc_prev_left(idx, cpu);

			pr_info("CPU#%d:   gen-PMC%d ctrl:  %016llx\n",
				cpu, idx, pmc_ctrl);
			pr_info("CPU#%d:   gen-PMC%d count: %016llx\n",
				cpu, idx, pmc_count);
			pr_info("CPU#%d:   gen-PMC%d left:  %016llx\n",
				cpu, idx, prev_left);
		}
	}
	__unsafe { mask_val = *(u64 *)fixed_cntr_mask; }
	{
		unsigned long mask = mask_val;

		for_each_set_bit(idx, &mask, X86_PMC_IDX_MAX) {
			rdmsrq(x86_pmu_fixed_ctr_addr(idx), pmc_count);

			pr_info("CPU#%d: fixed-PMC%d count: %016llx\n",
				cpu, idx, pmc_count);
		}
	}
	local_irq_restore(flags);
}

void x86_pmu_stop(struct perf_event *event, int flags)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	struct hw_perf_event *hwc = &event->hw;
	int idx = hwc->idx;
	bool active;

	__unsafe { active = test_bit(idx, cpuc->active_mask); }
	if (active) {
		core_call_disable(event);
		core_cpuc_set_active_bit(cpuc, idx, false);
		WARN_ON_ONCE(event->hw.state & PERF_HES_STOPPED);
		event->hw.state |= PERF_HES_STOPPED;
	}

	if ((flags & PERF_EF_UPDATE) && !(event->hw.state & PERF_HES_UPTODATE)) {
		/*
		 * Drain the remaining delta count out of a event
		 * that we are disabling:
		 */
		core_call_update(event);
		event->hw.state |= PERF_HES_UPTODATE;
	}
}

static void x86_pmu_del(struct perf_event *event, int flags)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	union perf_capabilities intel_cap = hybrid_val(core_cpuc_pmu(cpuc), intel_cap);
	unsigned int txn_flags;
	int i, n_events;

	__unsafe {
		txn_flags = cpuc->txn_flags;
		n_events = cpuc->n_events;
	}

	/*
	 * If we're called during a txn, we only need to undo x86_pmu.add.
	 * The events never got scheduled and ->cancel_txn will truncate
	 * the event_list.
	 *
	 * XXX assumes any ->del() called during a TXN will only be on
	 * an event added during that same TXN.
	 */
	if (txn_flags & PERF_PMU_TXN_ADD)
		goto do_del;

	core_cpuc_set_dirty_bit(cpuc, event->hw.idx);

	/*
	 * Not a TXN, therefore cleanup properly.
	 */
	x86_pmu_stop(event, PERF_EF_UPDATE);

	for (i = 0; i < n_events; i++) {
		struct perf_event *listed;

		__unsafe { listed = cpuc->event_list[i]; }
		if (event == listed)
			break;
	}

	if (WARN_ON_ONCE(i == n_events)) { /* called ->del() without ->add() ? */
		core_cpuc_set_event(cpuc, event->hw.idx, NULL);
		return;
	}

	core_cpuc_del_entry(cpuc, event->hw.idx, i);

	core_call_put_event_constraints(cpuc, event);

	/* Delete the array entry. */
	core_cpuc_shift_entries(cpuc, i);
	if (intel_cap.perf_metrics)
		__unsafe { del_nr_metric_event(cpuc, event); }

	perf_event_update_userpage(event);

do_del:

	/*
	 * This is after x86_pmu_stop(); so we disable LBRs after any
	 * event can need them etc..
	 */
	core_call_del(event);
}

__unsafe static __always_inline void core_clear_perf_regs(struct pt_regs *regs)
{
	struct x86_perf_regs *perf_regs = container_of(regs, struct x86_perf_regs, regs);

	perf_regs->abi = PERF_SAMPLE_REGS_ABI_NONE;
	perf_regs->xmm_regs = NULL;
	perf_regs->ymmh_regs = NULL;
	perf_regs->zmmh_regs = NULL;
	perf_regs->h16zmm_regs = NULL;
	perf_regs->opmask_regs = NULL;
	perf_regs->egpr_regs = NULL;
	perf_regs->ssp = NULL;
}

void x86_pmu_clear_perf_regs(struct pt_regs *regs)
{
	core_clear_perf_regs(regs);
}

__unsafe static void update_perf_regs(struct x86_perf_regs *perf_regs,
					    struct xregs_state *xsave, u64 bitmap)
{
	struct cet_user_state *__single cet;
	u64 mask;

	if (!xsave)
		return;

	/* Restrict to features actually saved by XSAVES */
	mask = bitmap & xsave->header.xfeatures;

	if (mask & XFEATURE_MASK_SSE)
		perf_regs->xmm_space = xsave->i387.xmm_space;
	if (mask & XFEATURE_MASK_YMM)
		perf_regs->ymmh = get_xsave_addr(xsave, XFEATURE_YMM);
	if (mask & XFEATURE_MASK_ZMM_Hi256)
		perf_regs->zmmh = get_xsave_addr(xsave, XFEATURE_ZMM_Hi256);
	if (mask & XFEATURE_MASK_Hi16_ZMM)
		perf_regs->h16zmm = get_xsave_addr(xsave, XFEATURE_Hi16_ZMM);
	if (mask & XFEATURE_MASK_OPMASK)
		perf_regs->opmask = get_xsave_addr(xsave, XFEATURE_OPMASK);
	if (mask & XFEATURE_MASK_APX)
		perf_regs->egpr = get_xsave_addr(xsave, XFEATURE_APX);
	if (mask & XFEATURE_MASK_CET_USER) {
		cet = get_xsave_addr(xsave, XFEATURE_CET_USER);
		perf_regs->ssp = cet ? &cet->user_ssp : NULL;
	}
}

__unsafe static __always_inline void
core_set_intr_regs(struct perf_sample_data *data,
		   struct pt_regs *_Unchecked __safec_nullable regs)
{
	data->regs_intr.regs = regs;
}

__unsafe static __always_inline bool
core_has_intr_regs(const struct perf_sample_data *data)
{
	return data->regs_intr.regs != NULL;
}

__unsafe static __always_inline void
core_set_intr_regs_abi(struct perf_sample_data *data, u64 abi)
{
	struct x86_perf_regs *perf_regs =
		container_of(data->regs_intr.regs, struct x86_perf_regs, regs);

	perf_regs->abi = abi;
}

__unsafe static __always_inline void
core_set_user_regs(struct perf_sample_data *data,
		   struct pt_regs *_Unchecked __safec_nullable regs)
{
	data->regs_user.regs = regs;
}

__unsafe static __always_inline bool
core_has_user_regs(const struct perf_sample_data *data)
{
	return data->regs_user.regs != NULL;
}

__unsafe static __always_inline void
core_copy_user_perf_regs(struct x86_perf_regs *_Static dst, struct pt_regs *src)
{
	struct x86_perf_regs *perf_regs =
		container_of(src, struct x86_perf_regs, regs);

	*dst = *perf_regs;
}

__unsafe static __always_inline void
core_update_intr_xregs(struct perf_sample_data *data,
		       struct xregs_state *xsave, u64 mask)
{
	update_perf_regs(container_of(data->regs_intr.regs,
				      struct x86_perf_regs, regs),
			 xsave, mask);
}

__unsafe static __always_inline void
core_update_user_xregs(struct perf_sample_data *data,
		       struct xregs_state *xsave, u64 mask)
{
	update_perf_regs(container_of(data->regs_user.regs,
				      struct x86_perf_regs, regs),
			 xsave, mask);
}

/*
 * The x86 specific variant of perf_sample_regs_intr().
 * Update data->regs_intr fields for extended registers (e.g., SIMD).
 */
static void x86_pmu_update_regs_intr(struct perf_event *event,
				     struct perf_sample_data *data,
				     struct pt_regs *regs,
				     bool exclude_kernel)
{
	if (exclude_kernel && !user_mode(regs)) {
		core_set_intr_regs(data, NULL);
		data->regs_intr.abi = PERF_SAMPLE_REGS_ABI_NONE;
	} else {
		core_set_intr_regs(data, regs);
		data->regs_intr.abi = core_perf_reg_abi();
	}

	data->dyn_size += sizeof(u64);
	if (core_has_intr_regs(data)) {
		data->dyn_size += hweight64(event->attr.sample_regs_intr) *
				  sizeof(u64);
		if (core_event_has_simd_regs(event)) {
			data->dyn_size += perf_update_xregs_size(event, true);
			data->regs_intr.abi |= PERF_SAMPLE_REGS_ABI_SIMD;
		}

		core_set_intr_regs_abi(data, data->regs_intr.abi);
	}

	/*
	 * Set PERF_SAMPLE_REGS_INTR to bypass perf_sample_regs_intr() call
	 * in perf_prepare_sample() function.
	 */
	data->sample_flags |= PERF_SAMPLE_REGS_INTR;
}

static DEFINE_PER_CPU(struct x86_perf_regs, x86_user_regs);

__unsafe static __always_inline struct x86_perf_regs *_Static core_this_cpu_user_regs(void)
{
	return this_cpu_ptr(&x86_user_regs);
}

__unsafe static __always_inline void
core_set_user_perf_regs_abi(struct x86_perf_regs *_Static regs, u64 abi)
{
	regs->abi = abi;
}

__unsafe static __always_inline void
core_get_regs_user(struct perf_sample_data *data, struct pt_regs *regs,
		   struct x86_perf_regs *_Static x86_regs_user)
{
	struct perf_regs regs_user;

	x86_pmu_clear_perf_regs(&x86_regs_user->regs);
	perf_get_regs_user(&regs_user, regs);
	data->regs_user.abi = regs_user.abi;
	if (regs_user.regs) {
		x86_regs_user->regs = *regs_user.regs;
		data->regs_user.regs = &x86_regs_user->regs;
	} else {
		data->regs_user.regs = NULL;
	}
}

static void x86_pmu_get_regs_user(struct perf_sample_data *data,
				  struct pt_regs *regs)
{
	core_get_regs_user(data, regs, core_this_cpu_user_regs());
}

/*
 * The x86 specific variant of perf_sample_regs_user().
 * Update data->regs_user fields for extended registers (e.g., SIMD).
 */
static void x86_pmu_update_regs_user(struct perf_event *event,
				     struct perf_sample_data *data,
				     struct pt_regs *regs)
{
	struct x86_perf_regs *_Static x86_regs_user = core_this_cpu_user_regs();
	struct perf_event_attr *attr = &event->attr;

	/*
	 * PERF_SAMPLE_REGS_INTR and PERF_SAMPLE_REGS_USER can both be
	 * requested for one event. Keep user regs in a separate x86_perf_regs
	 * instance, so intr-reg collection does not overwrite user-reg data.
	 */
	if (user_mode(regs)) {
		x86_pmu_clear_perf_regs(&x86_regs_user->regs);
		/* Copy all sampled regs data to x86_regs_user. */
		core_copy_user_perf_regs(x86_regs_user, regs);
		core_set_user_regs(data, &x86_regs_user->regs);
		data->regs_user.abi = core_perf_reg_abi();
	} else if (core_current_is_user_task()) {
		x86_pmu_get_regs_user(data, regs);
	} else {
		data->regs_user.abi = PERF_SAMPLE_REGS_ABI_NONE;
		core_set_user_regs(data, NULL);
	}

	data->dyn_size += sizeof(u64);
	if (core_has_user_regs(data)) {
		data->dyn_size += hweight64(attr->sample_regs_user) * sizeof(u64);
		if (core_event_has_simd_regs(event)) {
			data->dyn_size += perf_update_xregs_size(event, false);
			data->regs_user.abi |= PERF_SAMPLE_REGS_ABI_SIMD;
		}

		core_set_user_perf_regs_abi(x86_regs_user, data->regs_user.abi);
	}

	/*
	 * Set PERF_SAMPLE_REGS_USER to bypass perf_sample_regs_user() call
	 * in perf_prepare_sample() function.
	 */
	data->sample_flags |= PERF_SAMPLE_REGS_USER;
}

__unsafe static __always_inline bool
core_update_user_cached_xregs(struct perf_sample_data *data, u64 user_mask)
{
	struct fpu *fpu = x86_task_fpu(current);
	struct fpstate *fps = READ_ONCE(fpu->__task_fpstate);
	struct xregs_state *xsave;

	if (!test_thread_flag(TIF_NEED_FPU_LOAD) && !fps)
		return false;

	if (!fps)
		fps = fpu->fpstate;
	xsave = &fps->regs.xsave;
	core_update_user_xregs(data, xsave, user_mask);
	return true;
}

/*
 * This function retrieves cached user-space fpu registers (XMM/YMM/ZMM).
 * If TIF_NEED_FPU_LOAD is set or PMI hits into guest, it indicates that
 * the user-space FPU state is cached. Otherwise, the data should be read
 * directly from the hardware registers.
 */
static inline u64 x86_pmu_update_user_xregs(struct perf_sample_data *data,
					    struct pt_regs *regs,
					    u64 mask, bool from_pebs)
{
	u64 user_mask = mask;

	if (!core_current_is_user_task())
		return 0;

	if (data->regs_user.abi == PERF_SAMPLE_REGS_ABI_NONE)
		return 0;

	/*
	 * If PEBS hits kernel space, need to re-sample extended
	 * registers for user space.
	 */
	if (user_mode(regs))
		user_mask = from_pebs ? 0 : mask;

	/*
	 * If fpu->__task_fpstate is set, it points to the cached user
	 * FPU state (e.g. with KVM guest-state swapping). Otherwise,
	 * when TIF_NEED_FPU_LOAD is set, fpu->fpstate holds the cached
	 * user state. If neither is true, the user state is live in hardware.
	 */
	if (user_mask && core_update_user_cached_xregs(data, user_mask))
		return 0;

	return user_mask;
}

static u64 get_simd_sample_mask(struct perf_event *event, u64 sample_type)
{
	u64 mask = 0;

	if (__event_needs_xmm(event, sample_type))
		mask |= XFEATURE_MASK_SSE;
	if (__event_needs_ymm(event, sample_type))
		mask |= XFEATURE_MASK_YMM;
	if (__event_needs_low16_zmm(event, sample_type))
		mask |= XFEATURE_MASK_ZMM_Hi256;
	if (__event_needs_high16_zmm(event, sample_type))
		mask |= XFEATURE_MASK_Hi16_ZMM;
	if (__event_needs_opmask(event, sample_type))
		mask |= XFEATURE_MASK_OPMASK;
	if (__event_needs_egprs(event, sample_type))
		mask |= XFEATURE_MASK_APX;
	if (__event_needs_ssp(event, sample_type))
		mask |= XFEATURE_MASK_CET_USER;

	return mask;
}

static __always_inline void
core_xsaves_nmi(struct xregs_state *xsave, u64 mask)
{
	xsave->header.xfeatures = 0;
	xsaves_nmi(xsave, mask);
}

static void x86_pmu_sample_xregs(struct perf_event *event,
				 struct perf_sample_data *data,
				 struct pt_regs *regs,
				 bool from_pebs)
{
	struct xregs_state *__safec_nullable xsave = get_ext_regs_buf(smp_processor_id());
	u64 sample_type = event->attr.sample_type;
	u64 intr_mask = 0;
	u64 user_mask = 0;

	if (!xsave || !in_nmi()) {
		if (!xsave)
			WARN_ON_ONCE(1);
		return;
	}

	if ((sample_type & PERF_SAMPLE_REGS_INTR) && core_has_intr_regs(data)) {
		intr_mask |= get_simd_sample_mask(event, PERF_SAMPLE_REGS_INTR);
		intr_mask &= x86_pmu.ext_regs_mask;
		intr_mask = from_pebs ? 0 : intr_mask;
	}

	if ((sample_type & PERF_SAMPLE_REGS_USER) && core_has_user_regs(data)) {
		user_mask |= get_simd_sample_mask(event, PERF_SAMPLE_REGS_USER);
		user_mask &= x86_pmu.ext_regs_mask;
		user_mask = x86_pmu_update_user_xregs(data, regs,
						      user_mask, from_pebs);
	}

	if (user_mask | intr_mask)
		core_xsaves_nmi(xsave, user_mask | intr_mask);

	if (intr_mask)
		core_update_intr_xregs(data, xsave, intr_mask);

	if (user_mask)
		core_update_user_xregs(data, xsave, user_mask);
}

void x86_pmu_update_perf_regs(struct perf_event *event,
			      struct perf_sample_data *data,
			      struct pt_regs *regs,
			      bool from_pebs)
{
	u64 sample_type = event->attr.sample_type;

	if (!(sample_type &
	      (PERF_SAMPLE_REGS_INTR | PERF_SAMPLE_REGS_USER)))
		return;

	if (!event_needs_xmm(event) &&
	    !core_event_has_simd_regs(event))
		return;

	if (sample_type & PERF_SAMPLE_REGS_INTR) {
		x86_pmu_update_regs_intr(event, data, regs,
					 event->attr.exclude_kernel);
	}
	if (sample_type & PERF_SAMPLE_REGS_USER)
		x86_pmu_update_regs_user(event, data, regs);

	x86_pmu_sample_xregs(event, data, regs, from_pebs);
}

int x86_pmu_handle_irq(struct pt_regs *regs)
{
	struct perf_sample_data data;
	struct cpu_hw_events *_Unchecked cpuc;
	struct perf_event *event;
	int idx, handled = 0;
	u64 last_period;
	u64 val;

	cpuc = x86_this_cpu_hw_events();

	/*
	 * Some chipsets need to unmask the LVTPC in a particular spot
	 * inside the nmi handler.  As a result, the unmasking was pushed
	 * into all the nmi handlers.
	 *
	 * This generic handler doesn't seem to have any issues where the
	 * unmasking occurs so it was left at the top.
	 */
	apic_write(APIC_LVTPC, APIC_DM_NMI);

	{
		unsigned long cntr_mask = x86_pmu.cntr_mask64;

		for_each_set_bit(idx, &cntr_mask, X86_PMC_IDX_MAX) {
			__unsafe {
				if (!test_bit(idx, cpuc->active_mask))
					continue;
				event = cpuc->events[idx];
			}
			if (!event)
				continue;
			last_period = event->hw.last_period;

			val = core_call_update_val(event);
			if (val & (1ULL << (x86_pmu.cntval_bits - 1)))
				continue;

			/*
			 * event overflow
			 */
			handled++;

			if (!x86_call_pmu_set_period(event))
				continue;

			x86_perf_sample_data_init(&data, 0, last_period);

			core_cpuc_save_brstack(&data, event, cpuc);

			perf_event_overflow(event, &data, regs);
		}
	}

	if (handled)
		x86_inc_perf_irq_stat();

	return handled;
}

void perf_events_lapic_init(void)
{
	if (!x86_pmu.apic || !x86_pmu_initialized())
		return;

	/*
	 * Always use NMI for PMU
	 */
	apic_write(APIC_LVTPC, APIC_DM_NMI);
}

#ifdef CONFIG_PERF_GUEST_MEDIATED_PMU
void perf_load_guest_lvtpc(u32 guest_lvtpc)
{
	u32 masked = guest_lvtpc & APIC_LVT_MASKED;

	apic_write(APIC_LVTPC,
		   APIC_DM_FIXED | PERF_GUEST_MEDIATED_PMI_VECTOR | masked);
	core_set_guest_lvtpc(true);
}
EXPORT_SYMBOL_FOR_KVM(perf_load_guest_lvtpc);

void perf_put_guest_lvtpc(void)
{
	core_set_guest_lvtpc(false);
	apic_write(APIC_LVTPC, APIC_DM_NMI);
}
EXPORT_SYMBOL_FOR_KVM(perf_put_guest_lvtpc);
#endif /* CONFIG_PERF_GUEST_MEDIATED_PMU */

static DEFINE_PER_CPU(struct x86_perf_regs, x86_intr_regs);

__unsafe static __always_inline struct x86_perf_regs *_Static core_this_cpu_intr_regs(void)
{
	return this_cpu_ptr(&x86_intr_regs);
}

static int
perf_event_nmi_handler(unsigned int cmd, struct pt_regs *regs)
{
	struct x86_perf_regs *_Static x86_regs = core_this_cpu_intr_regs();
	u64 start_clock;
	u64 finish_clock;
	int ret;

	/*
	 * Ignore all NMIs when the CPU's LVTPC is configured to route PMIs to
	 * PERF_GUEST_MEDIATED_PMI_VECTOR, i.e. when an NMI time can't be due
	 * to a PMI.  Attempting to handle a PMI while the guest's context is
	 * loaded will generate false positives and clobber guest state.  Note,
	 * the LVTPC is switched to/from the dedicated mediated PMI IRQ vector
	 * while host events are quiesced.
	 */
	if (core_guest_lvtpc_loaded())
		return NMI_DONE;

	/*
	 * All PMUs/events that share this PMI handler should make sure to
	 * increment active_events for their events.
	 */
	if (!atomic_read(&active_events))
		return NMI_DONE;

	start_clock = sched_clock();
	x86_regs->regs = *regs;
	ret = core_call_handle_irq(&x86_regs->regs);
	finish_clock = sched_clock();

	perf_sample_event_took(finish_clock - start_clock);

	return ret;
}
NOKPROBE_SYMBOL(perf_event_nmi_handler);

__unsafe struct event_constraint emptyconstraint;
__unsafe struct event_constraint unconstrained;

static int x86_pmu_prepare_cpu(unsigned int cpu)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_per_cpu_hw_events(cpu);
	int i;

	for (i = 0 ; i < X86_PERF_KFREE_MAX; i++)
		core_cpuc_set_kfree(cpuc, i, NULL);
	if (x86_pmu.cpu_prepare)
		return x86_pmu.cpu_prepare(cpu);
	return 0;
}

static int x86_pmu_dead_cpu(unsigned int cpu)
{
	if (x86_pmu.cpu_dead)
		x86_pmu.cpu_dead(cpu);
	return 0;
}

static int x86_pmu_online_cpu(unsigned int cpu)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_per_cpu_hw_events(cpu);

	core_cpuc_free_online(cpuc);
	return 0;
}

static int x86_pmu_starting_cpu(unsigned int cpu)
{
	if (x86_pmu.cpu_starting)
		x86_pmu.cpu_starting(cpu);
	return 0;
}

static int x86_pmu_dying_cpu(unsigned int cpu)
{
	if (x86_pmu.cpu_dying)
		x86_pmu.cpu_dying(cpu);
	return 0;
}

static void __init pmu_check_apic(void)
{
	if (boot_cpu_has(X86_FEATURE_APIC))
		return;

	x86_pmu.apic = 0;
	pr_info("no APIC, boot with the \"lapic\" boot parameter to force-enable it.\n");
	pr_info("no hardware sampling interrupt available.\n");

	/*
	 * If we have a PMU initialized but no APIC
	 * interrupts, we cannot sample hardware
	 * events (user-space has to fall back and
	 * sample via a hrtimer based software event):
	 */
	pmu.capabilities |= PERF_PMU_CAP_NO_INTERRUPT;

}

__unsafe static struct attribute_group x86_pmu_format_group __ro_after_init = {
	.name = "format",
	.attrs = NULL,
};

__unsafe static __always_inline struct perf_pmu_events_attr *_Unchecked
core_dev_events_attr(struct device_attribute *attr)
{
	return container_of(attr, struct perf_pmu_events_attr, attr);
}

__unsafe static __always_inline struct perf_pmu_events_ht_attr *_Unchecked
core_dev_events_ht_attr(struct device_attribute *attr)
{
	return container_of(attr, struct perf_pmu_events_ht_attr, attr);
}

__unsafe static __always_inline struct perf_pmu_events_hybrid_attr *_Unchecked
core_dev_events_hybrid_attr(struct device_attribute *attr)
{
	return container_of(attr, struct perf_pmu_events_hybrid_attr, attr);
}

__unsafe static __always_inline struct perf_pmu_events_attr *_Unchecked
core_events_attr_from_attr(struct attribute *attr)
{
	return container_of(attr, struct perf_pmu_events_attr, attr.attr);
}

ssize_t events_sysfs_show(struct device *dev, struct device_attribute *attr, char *page)
{
	struct perf_pmu_events_attr *_Unchecked pmu_attr = core_dev_events_attr(attr);
	const char *__null_terminated _Static __safec_nullable event_str;
	u64 pmu_id, config = 0;

	__unsafe {
		pmu_id = pmu_attr->id;
		event_str = pmu_attr->event_str;
	}

	if (pmu_id < x86_pmu.max_events)
		config = x86_pmu.event_map(pmu_id);

	/* string trumps id */
	if (event_str)
		return sprintf(page, "%s\n", event_str);

	if (!x86_pmu.events_sysfs_show)
		return 0;

	return x86_pmu.events_sysfs_show(page, config);
}
EXPORT_SYMBOL_GPL(events_sysfs_show);

ssize_t events_ht_sysfs_show(struct device *dev, struct device_attribute *attr,
			  char *page)
{
	struct perf_pmu_events_ht_attr *_Unchecked pmu_attr =
		core_dev_events_ht_attr(attr);
	const char *__null_terminated _Static event_str_ht;
	const char *__null_terminated _Static event_str_noht;

	__unsafe {
		event_str_ht = pmu_attr->event_str_ht;
		event_str_noht = pmu_attr->event_str_noht;
	}

	/*
	 * Report conditional events depending on Hyper-Threading.
	 *
	 * This is overly conservative as usually the HT special
	 * handling is not needed if the other CPU thread is idle.
	 *
	 * Note this does not (and cannot) handle the case when thread
	 * siblings are invisible, for example with virtualization
	 * if they are owned by some other guest.  The user tool
	 * has to re-read when a thread sibling gets onlined later.
	 */
	return sprintf(page, "%s",
			topology_max_smt_threads() > 1 ?
			event_str_ht :
			event_str_noht);
}

static __always_inline ssize_t
core_events_hybrid_emit(char *page, const char *__null_terminated event_str,
			u64 attr_pmu_type, u64 pmu_type)
{
	const char *__null_terminated str = event_str;
	const char *__null_terminated next_str;
	int i;

	for (i = 0; i < x86_pmu.num_hybrid_pmus; i++) {
		u64 h_type;

		__unsafe { h_type = x86_pmu.hybrid_pmu[i].pmu_type; }
		if (!(h_type & attr_pmu_type))
			continue;
		if (h_type & pmu_type) {
			next_str = strchr(str, ';');
			if (next_str) {
#ifdef __SAFE_C__
				size_t len = (const char *_Unchecked)next_str - (const char *_Unchecked)str + 1;
				return snprintf(page, len, "%s", str);
#else
				return snprintf(page, next_str - str + 1, "%s", str);
#endif
			} else {
				return sprintf(page, "%s", str);
			}
		}
		str = strchr(str, ';');
		if (!str)
			break;
		str++;
	}

	return 0;
}

ssize_t events_hybrid_sysfs_show(struct device *dev,
				 struct device_attribute *attr,
				 char *page)
{
	struct perf_pmu_events_hybrid_attr *_Unchecked pmu_attr =
		core_dev_events_hybrid_attr(attr);
	struct x86_hybrid_pmu *_Unchecked pmu;
	const char *__null_terminated _Static event_str;
	u64 attr_pmu_type, pmu_type;

	__unsafe {
		attr_pmu_type = pmu_attr->pmu_type;
		event_str = pmu_attr->event_str;
	}

	if (hweight64(attr_pmu_type) == 1)
		return sprintf(page, "%s", event_str);

	if (!x86_pmu.hybrid_pmu)
		return 0;

	/*
	 * Hybrid PMUs may support the same event name, but with different
	 * event encoding, e.g., the mem-loads event on an Atom PMU has
	 * different event encoding from a Core PMU.
	 *
	 * The event_str includes all event encodings. Each event encoding
	 * is divided by ";". The order of the event encodings must follow
	 * the order of the hybrid PMU index.
	 */
	pmu = x86_dev_hybrid_pmu(dev);
	__unsafe { pmu_type = pmu->pmu_type; }

	return core_events_hybrid_emit(page, event_str, attr_pmu_type, pmu_type);
}
EXPORT_SYMBOL_GPL(events_hybrid_sysfs_show);

EVENT_ATTR(cpu-cycles,			CPU_CYCLES		);
EVENT_ATTR(instructions,		INSTRUCTIONS		);
EVENT_ATTR(cache-references,		CACHE_REFERENCES	);
EVENT_ATTR(cache-misses, 		CACHE_MISSES		);
EVENT_ATTR(branch-instructions,		BRANCH_INSTRUCTIONS	);
EVENT_ATTR(branch-misses,		BRANCH_MISSES		);
EVENT_ATTR(bus-cycles,			BUS_CYCLES		);
EVENT_ATTR(stalled-cycles-frontend,	STALLED_CYCLES_FRONTEND	);
EVENT_ATTR(stalled-cycles-backend,	STALLED_CYCLES_BACKEND	);
EVENT_ATTR(ref-cycles,			REF_CPU_CYCLES		);

__unsafe static struct {
	struct attribute *_Unchecked __safec_nullable attrs[1];
} empty_attrs;

__unsafe static struct {
	struct attribute *_Unchecked __safec_nullable attrs[11];
} events_attr = {
	.attrs = {
		EVENT_PTR(CPU_CYCLES),
		EVENT_PTR(INSTRUCTIONS),
		EVENT_PTR(CACHE_REFERENCES),
		EVENT_PTR(CACHE_MISSES),
		EVENT_PTR(BRANCH_INSTRUCTIONS),
		EVENT_PTR(BRANCH_MISSES),
		EVENT_PTR(BUS_CYCLES),
		EVENT_PTR(STALLED_CYCLES_FRONTEND),
		EVENT_PTR(STALLED_CYCLES_BACKEND),
		EVENT_PTR(REF_CPU_CYCLES),
		NULL,
	},
};

/*
 * Remove all undefined events (x86_pmu.event_map(id) == 0)
 * out of events_attr attributes.
 */
static umode_t
is_visible(struct kobject *kobj, struct attribute *attr, int idx)
{
	struct perf_pmu_events_attr *_Unchecked pmu_attr;
	bool has_str;

	if (idx >= x86_pmu.max_events)
		return 0;

	pmu_attr = core_events_attr_from_attr(attr);
	__unsafe { has_str = pmu_attr->event_str != NULL; }
	/* str trumps id */
	return has_str || x86_pmu.event_map(idx) ? attr->mode : 0;
}

__unsafe static struct attribute_group x86_pmu_events_group __ro_after_init = {
	.name = "events",
	.attrs = events_attr.attrs,
	.is_visible = is_visible,
};

__unsafe static __always_inline ssize_t
core_x86_event_sysfs_show(char *page, u64 event, u64 umask, bool edge,
			  bool pc, bool any, bool inv, u64 cmask)
{
#ifdef __SAFE_C__
	char *buf = __unsafe_forge_bidi_indexable(char *, page, PAGE_SIZE);
#else
	char *buf = page;
#endif
	ssize_t ret;

	/*
	 * We have whole page size to spend and just little data
	 * to write, so we can safely use sprintf.
	 */
	ret = sprintf(buf, "event=0x%02llx", event);

	if (umask)
		ret += sprintf(buf + ret, ",umask=0x%02llx", umask);

	if (edge)
		ret += sprintf(buf + ret, ",edge");

	if (pc)
		ret += sprintf(buf + ret, ",pc");

	if (any)
		ret += sprintf(buf + ret, ",any");

	if (inv)
		ret += sprintf(buf + ret, ",inv");

	if (cmask)
		ret += sprintf(buf + ret, ",cmask=0x%02llx", cmask);

	ret += sprintf(buf + ret, "\n");

	return ret;
}

ssize_t x86_event_sysfs_show(char *page, u64 config, u64 event)
{
	u64 umask  = (config & ARCH_PERFMON_EVENTSEL_UMASK) >> 8;
	u64 cmask  = (config & ARCH_PERFMON_EVENTSEL_CMASK) >> 24;
	bool edge  = (config & ARCH_PERFMON_EVENTSEL_EDGE);
	bool pc    = (config & ARCH_PERFMON_EVENTSEL_PIN_CONTROL);
	bool any   = (config & ARCH_PERFMON_EVENTSEL_ANY);
	bool inv   = (config & ARCH_PERFMON_EVENTSEL_INV);

	return core_x86_event_sysfs_show(page, event, umask, edge, pc, any,
					 inv, cmask);
}

__unsafe static struct attribute_group x86_pmu_attr_group;
__unsafe static struct attribute_group x86_pmu_caps_group;

__unsafe static void x86_pmu_static_call_update(void)
{
	static_call_update(x86_pmu_handle_irq, x86_pmu.handle_irq);
	static_call_update(x86_pmu_disable_all, x86_pmu.disable_all);
	static_call_update(x86_pmu_enable_all, x86_pmu.enable_all);
	static_call_update(x86_pmu_enable, x86_pmu.enable);
	static_call_update(x86_pmu_disable, x86_pmu.disable);

	static_call_update(x86_pmu_assign, x86_pmu.assign);

	static_call_update(x86_pmu_add, x86_pmu.add);
	static_call_update(x86_pmu_del, x86_pmu.del);
	static_call_update(x86_pmu_read, x86_pmu.read);

	static_call_update(x86_pmu_set_period, x86_pmu.set_period);
	static_call_update(x86_pmu_update, x86_pmu.update);
	static_call_update(x86_pmu_limit_period, x86_pmu.limit_period);

	static_call_update(x86_pmu_schedule_events, x86_pmu.schedule_events);
	static_call_update(x86_pmu_get_event_constraints, x86_pmu.get_event_constraints);
	static_call_update(x86_pmu_put_event_constraints, x86_pmu.put_event_constraints);

	static_call_update(x86_pmu_start_scheduling, x86_pmu.start_scheduling);
	static_call_update(x86_pmu_commit_scheduling, x86_pmu.commit_scheduling);
	static_call_update(x86_pmu_stop_scheduling, x86_pmu.stop_scheduling);

	static_call_update(x86_pmu_sched_task, x86_pmu.sched_task);

	static_call_update(x86_pmu_drain_pebs, x86_pmu.drain_pebs);
	static_call_update(x86_pmu_pebs_aliases, x86_pmu.pebs_aliases);

	static_call_update(x86_pmu_guest_get_msrs, x86_pmu.guest_get_msrs);
	static_call_update(x86_pmu_filter, x86_pmu.filter);

	static_call_update(x86_pmu_late_setup, x86_pmu.late_setup);

	static_call_update(x86_pmu_pebs_enable, x86_pmu.pebs_enable);
	static_call_update(x86_pmu_pebs_disable, x86_pmu.pebs_disable);
	static_call_update(x86_pmu_pebs_enable_all, x86_pmu.pebs_enable_all);
	static_call_update(x86_pmu_pebs_disable_all, x86_pmu.pebs_disable_all);
}

static void _x86_pmu_read(struct perf_event *event)
{
	core_call_update(event);
}

void x86_pmu_show_pmu_cap(struct pmu *pmu)
{
	pr_info("... version:                   %d\n", x86_pmu.version);
	pr_info("... bit width:                 %d\n", x86_pmu.cntval_bits);
	pr_info("... generic counters:          %d\n", x86_pmu_num_counters(pmu));
	pr_info("... generic bitmap:            %016llx\n", hybrid_val(pmu, cntr_mask64));
	pr_info("... fixed-purpose counters:    %d\n", x86_pmu_num_counters_fixed(pmu));
	pr_info("... fixed-purpose bitmap:      %016llx\n", hybrid_val(pmu, fixed_cntr_mask64));
	pr_info("... value mask:                %016llx\n", x86_pmu.cntval_mask);
	pr_info("... max period:                %016llx\n", x86_pmu.max_period);
	pr_info("... global_ctrl mask:          %016llx\n", hybrid_val(pmu, intel_ctrl));
}

__unsafe static void x86_pmu_free_hybrid(void)
{
	if (!x86_pmu.hybrid_pmu)
		return;

	static_branch_disable(&perf_is_hybrid);
	kfree(x86_pmu.hybrid_pmu);
	x86_pmu.hybrid_pmu = NULL;
	x86_pmu.num_hybrid_pmus = 0;
}

static __always_inline void core_run_pmu_quirks(void)
{
	struct x86_pmu_quirk *_Unchecked quirk;

	__unsafe {
		for (quirk = x86_pmu.quirks; quirk; quirk = quirk->next)
			quirk->func();
	}
}

__unsafe static __always_inline void core_init_pmu_attrs(void)
{
	x86_pmu_format_group.attrs = (struct attribute **)x86_pmu.format_attrs;

	if (!x86_pmu.events_sysfs_show)
		x86_pmu_events_group.attrs = (struct attribute **)empty_attrs.attrs;

	if (x86_pmu.attr_update)
		pmu.attr_update = x86_pmu.attr_update;
}

static __always_inline void core_init_hybrid_pmus(void)
{
	int i;

	__unsafe {
		for (i = 0; i < x86_pmu.num_hybrid_pmus; i++)
			x86_pmu.hybrid_pmu[i].pmu = pmu;
	}
}

__unsafe static __always_inline void core_zero_x86_pmu(void)
{
	memset(&x86_pmu, 0, sizeof(x86_pmu));
}

__unsafe static __always_inline void core_set_default_guest_get_msrs(void)
{
	if (!x86_pmu.guest_get_msrs)
		x86_pmu.guest_get_msrs = (void *)&__static_call_return0;
}

__unsafe static __always_inline int core_register_hybrid_pmus(void)
{
	struct x86_hybrid_pmu *hybrid_pmu;
	int i, j, err = 0;

	for (i = 0; i < x86_pmu.num_hybrid_pmus; i++) {
		hybrid_pmu = &x86_pmu.hybrid_pmu[i];

		hybrid_pmu->pmu.type = -1;
		if (x86_pmu.attr_update)
			hybrid_pmu->pmu.attr_update = x86_pmu.attr_update;
		hybrid_pmu->pmu.capabilities |= PERF_PMU_CAP_EXTENDED_HW_TYPE;

		err = perf_pmu_register(&hybrid_pmu->pmu, hybrid_pmu->name,
					(hybrid_pmu->pmu_type == hybrid_big) ? PERF_TYPE_RAW : -1);
		if (err)
			break;
	}

	if (i < x86_pmu.num_hybrid_pmus) {
		for (j = 0; j < i; j++)
			perf_pmu_unregister(&x86_pmu.hybrid_pmu[j].pmu);
		return err;
	}

	return 0;
}

__unsafe static __always_inline int __safec_register_x86_pmu(void)
{
	return perf_pmu_register(&pmu, "cpu", PERF_TYPE_RAW);
}

static int __init init_hw_perf_events(void)
{
	int err;

	pr_info("Performance Events: ");

	switch (boot_cpu_data.x86_vendor) {
	case X86_VENDOR_INTEL:
		err = intel_pmu_init();
		break;
	case X86_VENDOR_AMD:
		err = amd_pmu_init();
		break;
	case X86_VENDOR_HYGON:
		err = amd_pmu_init();
		x86_pmu.name = "HYGON";
		break;
	case X86_VENDOR_ZHAOXIN:
	case X86_VENDOR_CENTAUR:
		err = zhaoxin_pmu_init();
		break;
	default:
		err = -ENOTSUPP;
	}
	if (err != 0) {
		pr_cont("no PMU driver, software events only.\n");
		err = 0;
		goto out_bad_pmu;
	}

	pmu_check_apic();

	/* sanity check that the hardware exists or is emulated */
	{
		unsigned long cntr_mask = x86_pmu.cntr_mask64;
		unsigned long fixed_cntr_mask = x86_pmu.fixed_cntr_mask64;

		if (!check_hw_exists(&cntr_mask, &fixed_cntr_mask))
			goto out_bad_pmu;
	}

	pr_cont("%s PMU driver.\n", x86_pmu.name);

	/* enable userspace RDPMC usage by default */
	x86_pmu.attr_rdpmc = X86_USER_RDPMC_CONDITIONAL_ENABLE;

	core_run_pmu_quirks();

	if (!x86_pmu.intel_ctrl)
		x86_pmu.intel_ctrl = x86_pmu.cntr_mask64;

	if (!x86_pmu.config_mask)
		x86_pmu.config_mask = X86_RAW_EVENT_MASK;

	perf_events_lapic_init();
	register_nmi_handler(NMI_LOCAL, perf_event_nmi_handler, 0, "PMI");

	unconstrained = (struct event_constraint)
		__EVENT_CONSTRAINT(0, x86_pmu.cntr_mask64,
				   0, x86_pmu_num_counters(NULL), 0, 0);

	core_init_pmu_attrs();

	if (!is_hybrid()) {
		x86_pmu_show_pmu_cap(NULL);
	} else if (x86_pmu.hybrid_pmu) {
		/*
		 * Init default ops.
		 * Must be called before registering x86_pmu_starting_cpu(),
		 * otherwise some key PMU fields, e.g., capabilities
		 * initialized in x86_pmu_starting_cpu(), would be overwritten.
		 */
		core_init_hybrid_pmus();
	}

	if (!x86_pmu.read)
		x86_pmu.read = _x86_pmu_read;

	core_set_default_guest_get_msrs();

	if (!x86_pmu.set_period)
		x86_pmu.set_period = x86_perf_event_set_period;

	if (!x86_pmu.update)
		x86_pmu.update = x86_perf_event_update;

	x86_pmu_static_call_update();

	/*
	 * Install callbacks. Core will call them for each online
	 * cpu.
	 */
	err = cpuhp_setup_state(CPUHP_PERF_X86_PREPARE, "perf/x86:prepare",
				x86_pmu_prepare_cpu, x86_pmu_dead_cpu);
	if (err)
		goto pmi_unregister;

	err = cpuhp_setup_state(CPUHP_AP_PERF_X86_STARTING,
				"perf/x86:starting", x86_pmu_starting_cpu,
				x86_pmu_dying_cpu);
	if (err)
		goto out;

	err = cpuhp_setup_state(CPUHP_AP_PERF_X86_ONLINE, "perf/x86:online",
				x86_pmu_online_cpu, NULL);
	if (err)
		goto out1;

	if (!is_hybrid()) {
		err = __safec_register_x86_pmu();
		if (err)
			goto out2;
	} else if (x86_pmu.hybrid_pmu) {
		err = core_register_hybrid_pmus();
		if (err) {
			pr_warn("Failed to register hybrid PMUs\n");
			goto out2;
		}
	}

	return 0;

out2:
	cpuhp_remove_state(CPUHP_AP_PERF_X86_ONLINE);
out1:
	cpuhp_remove_state(CPUHP_AP_PERF_X86_STARTING);
out:
	cpuhp_remove_state(CPUHP_PERF_X86_PREPARE);
pmi_unregister:
	unregister_nmi_handler(NMI_LOCAL, "PMI");
out_bad_pmu:
	x86_pmu_free_hybrid();
	core_zero_x86_pmu();
	return err;
}
early_initcall(init_hw_perf_events);

static void x86_pmu_read(struct perf_event *event)
{
	core_call_read(event);
}

__unsafe static __always_inline void
core_cpuc_start_txn(struct cpu_hw_events *_Unchecked cpuc, unsigned int txn_flags)
{
	cpuc->txn_flags = txn_flags;
	if (txn_flags & ~PERF_PMU_TXN_ADD)
		return;
	__this_cpu_write(cpu_hw_events.n_txn, 0);
	__this_cpu_write(cpu_hw_events.n_txn_pair, 0);
	__this_cpu_write(cpu_hw_events.n_txn_metric, 0);
}

__unsafe static __always_inline void
core_cpuc_cancel_txn(struct cpu_hw_events *_Unchecked cpuc, unsigned int txn_flags)
{
	cpuc->txn_flags = 0;
	if (txn_flags & ~PERF_PMU_TXN_ADD)
		return;
	__this_cpu_sub(cpu_hw_events.n_added, __this_cpu_read(cpu_hw_events.n_txn));
	__this_cpu_sub(cpu_hw_events.n_events, __this_cpu_read(cpu_hw_events.n_txn));
	__this_cpu_sub(cpu_hw_events.n_pair, __this_cpu_read(cpu_hw_events.n_txn_pair));
	__this_cpu_sub(cpu_hw_events.n_metric, __this_cpu_read(cpu_hw_events.n_txn_metric));
}

__unsafe static __always_inline void
core_cpuc_commit_txn(struct cpu_hw_events *_Unchecked cpuc, int n,
		     const int *__safec_counted_by(n) assign, bool copy)
{
	if (copy)
		memcpy(cpuc->assign, assign, n * sizeof(int));
	cpuc->txn_flags = 0;
}

static __always_inline void
core_cpuc_clear_dirty(struct cpu_hw_events *_Unchecked cpuc, int n_events)
{
	int i;

	__unsafe {
		for (i = 0; i < n_events; i++)
			__clear_bit(cpuc->assign[i], cpuc->dirty);
	}
}

static __always_inline void
core_cpuc_reset_dirty(struct cpu_hw_events *_Unchecked cpuc)
{
	__unsafe { bitmap_zero(cpuc->dirty, X86_PMC_IDX_MAX); }
}

/*
 * Start group events scheduling transaction
 * Set the flag to make pmu::enable() not perform the
 * schedulability test, it will be performed at commit time
 *
 * We only support PERF_PMU_TXN_ADD transactions. Save the
 * transaction flags but otherwise ignore non-PERF_PMU_TXN_ADD
 * transactions.
 */
static void x86_pmu_start_txn(struct pmu *pmu, unsigned int txn_flags)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	unsigned int cur_flags;

	__unsafe { cur_flags = cpuc->txn_flags; }
	WARN_ON_ONCE(cur_flags);		/* txn already in flight */

	core_cpuc_start_txn(cpuc, txn_flags);
	if (txn_flags & ~PERF_PMU_TXN_ADD)
		return;

	perf_pmu_disable(pmu);
}

/*
 * Stop group events scheduling transaction
 * Clear the flag and pmu::enable() will perform the
 * schedulability test.
 */
static void x86_pmu_cancel_txn(struct pmu *pmu)
{
	unsigned int txn_flags;
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();

	__unsafe { txn_flags = cpuc->txn_flags; }
	WARN_ON_ONCE(!txn_flags);	/* no txn in flight */

	core_cpuc_cancel_txn(cpuc, txn_flags);
	if (txn_flags & ~PERF_PMU_TXN_ADD)
		return;

	perf_pmu_enable(pmu);
}

/*
 * Commit group events scheduling transaction
 * Perform the group schedulability test as a whole
 * Return 0 if success
 *
 * Does not cancel the transaction on failure; expects the caller to do this.
 */
static int x86_pmu_commit_txn(struct pmu *pmu)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	int assign[X86_PMC_IDX_MAX];
	unsigned int txn_flags;
	int n, ret;

	__unsafe {
		txn_flags = cpuc->txn_flags;
		n = cpuc->n_events;
	}
	WARN_ON_ONCE(!txn_flags);	/* no txn in flight */

	if (txn_flags & ~PERF_PMU_TXN_ADD) {
		core_cpuc_commit_txn(cpuc, 0, assign, false);
		return 0;
	}

	if (!x86_pmu_initialized())
		return -EAGAIN;

	ret = core_call_schedule_events(cpuc, n, assign);
	if (ret)
		return ret;

	/*
	 * copy new assignment, now we know it is possible
	 * will be used by hw_perf_enable()
	 */
	core_cpuc_commit_txn(cpuc, n, assign, true);
	perf_pmu_enable(pmu);
	return 0;
}
/*
 * a fake_cpuc is used to validate event groups. Due to
 * the extra reg logic, we need to also allocate a fake
 * per_core and per_cpu structure. Otherwise, group events
 * using extra reg may conflict without the kernel being
 * able to catch this when the last event gets added to
 * the group.
 */
__unsafe static __always_inline void
core_kfree_fake_cpuc(struct cpu_hw_events *_Owned __safec_nullable cpuc)
{
	kfree(cpuc);
}

__unsafe static struct cpu_hw_events *_Owned __safec_nullable
core_kzalloc_fake_cpuc(void)
{
	struct cpu_hw_events *cpuc = kzalloc_obj(*cpuc);

	return cpuc;
}

static void free_fake_cpuc(struct cpu_hw_events *_Owned cpuc)
{
	intel_cpuc_finish(cpuc);
	core_kfree_fake_cpuc(cpuc);
}

static struct cpu_hw_events *_Owned __safec_nullable
allocate_fake_cpuc(struct pmu *_Unchecked event_pmu)
{
	struct cpu_hw_events *_Owned cpuc;
	int cpu;

	cpuc = core_kzalloc_fake_cpuc();
	if (!cpuc)
		return NULL;
	cpuc->is_fake = 1;

	if (is_hybrid()) {
		struct x86_hybrid_pmu *_Unchecked h_pmu;

		h_pmu = hybrid_pmu(event_pmu);
		__unsafe {
			if (cpumask_empty(&h_pmu->supported_cpus))
				goto error;
			cpu = cpumask_first(&h_pmu->supported_cpus);
		}
	} else
		cpu = raw_smp_processor_id();
	cpuc->pmu = event_pmu;

	if (intel_cpuc_prepare(cpuc, cpu))
		goto error;

	return cpuc;
error:
	free_fake_cpuc(cpuc);
	return NULL;
}

/*
 * validate that we can schedule this event
 */
static int validate_event(struct perf_event *event)
{
	struct cpu_hw_events *_Owned __safec_nullable fake_cpuc;
	struct event_constraint *_Static __safec_nullable c;
	int ret = 0;

	fake_cpuc = allocate_fake_cpuc(x86_event_pmu(event));
	if (!fake_cpuc)
		return -ENOMEM;

	c = core_call_get_event_constraints(fake_cpuc, 0, event);

	if (!c || !c->weight)
		ret = -EINVAL;

	core_call_put_event_constraints(fake_cpuc, event);

	free_fake_cpuc(fake_cpuc);

	return ret;
}

/*
 * validate a single event group
 *
 * validation include:
 *	- check events are compatible which each other
 *	- events do not compete for the same counter
 *	- number of events <= number of counters
 *
 * validation ensures the group can be loaded onto the
 * PMU if it was the only group available.
 */
__unsafe static __always_inline bool
core_hybrid_group_mismatch(struct perf_event *event)
{
	struct perf_event *leader = event->group_leader;
	struct perf_event *sibling;
	struct pmu *pmu = NULL;

	if (is_x86_event(leader))
		pmu = x86_event_pmu(leader);

	for_each_sibling_event(sibling, leader) {
		if (!is_x86_event(sibling))
			continue;
		if (!pmu)
			pmu = x86_event_pmu(sibling);
		else if (pmu != x86_event_pmu(sibling))
			return true;
	}
	return false;
}

__unsafe static __always_inline int
core_collect_leader_events(struct cpu_hw_events *cpuc, struct perf_event *event)
{
	return collect_events(cpuc, event->group_leader, true);
}

__unsafe static __always_inline bool
core_is_group_leader(struct perf_event *event)
{
	return event->group_leader == event;
}

static int validate_group(struct perf_event *event)
{
	struct cpu_hw_events *_Owned __safec_nullable fake_cpuc;
	int ret = -EINVAL, n;

	/*
	 * Reject events from different hybrid PMUs.
	 */
	if (is_hybrid() && core_hybrid_group_mismatch(event))
		return ret;

	fake_cpuc = allocate_fake_cpuc(x86_event_pmu(event));
	if (!fake_cpuc)
		return -ENOMEM;
	/*
	 * the event is not yet connected with its
	 * siblings therefore we must first collect
	 * existing siblings, then add the new event
	 * before we can simulate the scheduling
	 */
	n = core_collect_leader_events(fake_cpuc, event);
	if (n < 0)
		goto out;

	fake_cpuc->n_events = n;
	n = collect_events(fake_cpuc, event, false);
	if (n < 0)
		goto out;

	fake_cpuc->n_events = 0;
	ret = core_call_schedule_events(fake_cpuc, n, NULL);

out:
	free_fake_cpuc(fake_cpuc);
	return ret;
}

static int x86_pmu_event_init(struct perf_event *event)
{
	struct x86_hybrid_pmu *_Unchecked __safec_nullable pmu = NULL;
	int err;

	if ((event->attr.type != x86_event_pmu_type(event)) &&
	    (event->attr.type != PERF_TYPE_HARDWARE) &&
	    (event->attr.type != PERF_TYPE_HW_CACHE))
		return -ENOENT;

	if (is_hybrid() && (event->cpu != -1)) {
		bool ok;

		pmu = hybrid_pmu(x86_event_pmu(event));
		__unsafe { ok = cpumask_test_cpu(event->cpu, &pmu->supported_cpus); }
		if (!ok)
			return -ENOENT;
	}

	err = __x86_pmu_event_init(event);
	if (!err) {
		if (!core_is_group_leader(event))
			err = validate_group(event);
		else
			err = validate_event(event);
	}
	if (err)
		x86_cleanup_event_destroy(event);

	if (READ_ONCE(x86_pmu.attr_rdpmc) &&
	    !(event->hw.flags & PERF_X86_EVENT_LARGE_PEBS) &&
	    !(event->hw.config & ARCH_PERFMON_EVENTSEL_RDPMC_USER_DISABLE))
		event->hw.flags |= PERF_EVENT_FLAG_USER_READ_CNT;

	return err;
}

void perf_clear_dirty_counters(void)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	unsigned long *_Unchecked fixed_mask;
	unsigned long dirty_bits[BITS_TO_LONGS(X86_PMC_IDX_MAX)];
	int i, n_events;

	__unsafe { n_events = cpuc->n_events; }

	 /* Don't need to clear the assigned counter. */
	core_cpuc_clear_dirty(cpuc, n_events);

	__unsafe {
		if (bitmap_empty(cpuc->dirty, X86_PMC_IDX_MAX))
			return;
		memcpy(dirty_bits, cpuc->dirty, sizeof(dirty_bits));
	}

	fixed_mask = x86_pmu_fixed_cntr_mask(core_cpuc_pmu(cpuc));
	for_each_set_bit(i, dirty_bits, X86_PMC_IDX_MAX) {
		if (i >= INTEL_PMC_IDX_FIXED) {
			bool has_fixed;

			__unsafe { has_fixed = test_bit(i - INTEL_PMC_IDX_FIXED, fixed_mask); }
			/* Metrics and fake events don't have corresponding HW counters. */
			if (!has_fixed)
				continue;

			wrmsrq(x86_pmu_fixed_ctr_addr(i - INTEL_PMC_IDX_FIXED), 0);
		} else {
			wrmsrq(x86_pmu_event_addr(i), 0);
		}
	}

	core_cpuc_reset_dirty(cpuc);
}

static void x86_pmu_event_mapped(struct perf_event *event, struct mm_struct *mm)
{
	if (!(event->hw.flags & PERF_EVENT_FLAG_USER_READ_CNT))
		return;

	/*
	 * This function relies on not being called concurrently in two
	 * tasks in the same mm.  Otherwise one task could observe
	 * perf_rdpmc_allowed > 1 and return all the way back to
	 * userspace with CR4.PCE clear while another task is still
	 * doing on_each_cpu_mask() to propagate CR4.PCE.
	 *
	 * For now, this can't happen because all callers hold mmap_lock
	 * for write.  If this changes, we'll need a different solution.
	 */
	mmap_assert_write_locked(mm);

	if (atomic_inc_return(&mm->context.perf_rdpmc_allowed) == 1)
		on_each_cpu_mask(mm_cpumask(mm), cr4_update_pce, NULL, 1);
}

static void x86_pmu_event_unmapped(struct perf_event *event, struct mm_struct *mm)
{
	if (!(event->hw.flags & PERF_EVENT_FLAG_USER_READ_CNT))
		return;

	if (atomic_dec_and_test(&mm->context.perf_rdpmc_allowed))
		on_each_cpu_mask(mm_cpumask(mm), cr4_update_pce, NULL, 1);
}

static int x86_pmu_event_idx(struct perf_event *event)
{
	struct hw_perf_event *hwc = &event->hw;

	if (!(hwc->flags & PERF_EVENT_FLAG_USER_READ_CNT))
		return 0;

	if (is_metric_idx(hwc->idx))
		return INTEL_PMC_FIXED_RDPMC_METRICS + 1;
	else
		return hwc->event_base_rdpmc + 1;
}

static ssize_t get_attr_rdpmc(struct device *cdev,
			      struct device_attribute *attr,
			      char *buf)
{
	return snprintf(buf, 40, "%d\n", x86_pmu.attr_rdpmc);
}

/*
 * Behaviors of rdpmc value:
 * - rdpmc = 0
 *    global user space rdpmc and counter level's user space rdpmc of all
 *    counters are both disabled.
 * - rdpmc = 1
 *    global user space rdpmc is enabled in mmap enabled time window and
 *    counter level's user space rdpmc is enabled for only non system-wide
 *    events. Counter level's user space rdpmc of system-wide events is
 *    still disabled by default. This won't introduce counter data leak for
 *    non system-wide events since their count data would be cleared when
 *    context switches.
 * - rdpmc = 2
 *    global user space rdpmc and counter level's user space rdpmc of all
 *    counters are enabled unconditionally.
 *
 * Suppose the rdpmc value won't be changed frequently, don't dynamically
 * reschedule events to make the new rpdmc value take effect on active perf
 * events immediately, the new rdpmc value would only impact the new
 * activated perf events. This makes code simpler and cleaner.
 */
__unsafe static DEFINE_MUTEX(rdpmc_mutex);

static ssize_t set_attr_rdpmc(struct device *cdev,
			      struct device_attribute *attr,
			      const char *buf, size_t count)
{
	unsigned long val;
	ssize_t ret;

	ret = kstrtoul(buf, 0, &val);
	if (ret)
		return ret;

	if (val > 2)
		return -EINVAL;

	if (x86_pmu.attr_rdpmc_broken)
		return -ENOTSUPP;

	mutex_lock(&rdpmc_mutex);

	if (val != x86_pmu.attr_rdpmc) {
		/*
		 * Changing into or out of never available or always available,
		 * aka perf-event-bypassing mode. This path is extremely slow,
		 * but only root can trigger it, so it's okay.
		 */
		if (val == 0)
			static_branch_inc(&rdpmc_never_available_key);
		else if (x86_pmu.attr_rdpmc == X86_USER_RDPMC_NEVER_ENABLE)
			static_branch_dec(&rdpmc_never_available_key);

		if (val == 2)
			static_branch_inc(&rdpmc_always_available_key);
		else if (x86_pmu.attr_rdpmc == X86_USER_RDPMC_ALWAYS_ENABLE)
			static_branch_dec(&rdpmc_always_available_key);

		on_each_cpu(cr4_update_pce, NULL, 1);
		x86_pmu.attr_rdpmc = val;
	}

	mutex_unlock(&rdpmc_mutex);
	return count;
}

__unsafe static DEVICE_ATTR(rdpmc, S_IRUSR | S_IWUSR, get_attr_rdpmc, set_attr_rdpmc);

__unsafe static struct {
	struct attribute *_Unchecked __safec_nullable attrs[2];
} x86_pmu_attrs = {
	.attrs = {
		&dev_attr_rdpmc.attr,
		NULL,
	},
};

__unsafe static struct attribute_group x86_pmu_attr_group __ro_after_init = {
	.attrs = x86_pmu_attrs.attrs,
};

__unsafe static __always_inline int core_dev_max_precise(struct device *cdev)
{
	struct pmu *__single pmu = dev_get_drvdata(cdev);

	return x86_pmu_max_precise(pmu);
}

static ssize_t max_precise_show(struct device *cdev,
				  struct device_attribute *attr,
				  char *buf)
{
	return snprintf(buf, PAGE_SIZE, "%d\n", core_dev_max_precise(cdev));
}

__unsafe static DEVICE_ATTR_RO(max_precise);

__unsafe static struct {
	struct attribute *_Unchecked __safec_nullable attrs[2];
} x86_pmu_caps_attrs = {
	.attrs = {
		&dev_attr_max_precise.attr,
		NULL,
	},
};

__unsafe static struct attribute_group x86_pmu_caps_group __ro_after_init = {
	.name = "caps",
	.attrs = x86_pmu_caps_attrs.attrs,
};

__unsafe static struct {
	const struct attribute_group *_Unchecked __safec_nullable groups[5];
} x86_pmu_attr_groups = {
	.groups = {
		&x86_pmu_attr_group,
		&x86_pmu_format_group,
		&x86_pmu_events_group,
		&x86_pmu_caps_group,
		NULL,
	},
};

static void x86_pmu_sched_task(struct perf_event_pmu_context *pmu_ctx,
			       struct task_struct *task, bool sched_in)
{
	core_call_sched_task(pmu_ctx, task, sched_in);
}

void perf_check_microcode(void)
{
	if (x86_pmu.check_microcode)
		x86_pmu.check_microcode();
}

static int x86_pmu_check_period(struct perf_event *event, u64 value)
{
	if (x86_pmu.check_period && x86_pmu.check_period(event, value))
		return -EINVAL;

	if (value && x86_pmu.limit_period) {
		s64 left = value;
		core_pmu_limit_period(event, &left);
		if (left > value)
			return -EINVAL;
	}

	return 0;
}

static int x86_pmu_aux_output_match(struct perf_event *event)
{
	if (!(pmu.capabilities & PERF_PMU_CAP_AUX_OUTPUT))
		return 0;

	if (x86_pmu.aux_output_match)
		return x86_pmu.aux_output_match(event);

	return 0;
}

static bool x86_pmu_filter(struct pmu *pmu, int cpu)
{
	bool ret = false;

	core_call_filter(pmu, cpu, &ret);

	return ret;
}

static struct pmu pmu = {
	.pmu_enable		= x86_pmu_enable,
	.pmu_disable		= x86_pmu_disable,

	.attr_groups		= x86_pmu_attr_groups.groups,

	.event_init		= x86_pmu_event_init,

	.event_mapped		= x86_pmu_event_mapped,
	.event_unmapped		= x86_pmu_event_unmapped,

	.add			= x86_pmu_add,
	.del			= x86_pmu_del,
	.start			= x86_pmu_start,
	.stop			= x86_pmu_stop,
	.read			= x86_pmu_read,

	.start_txn		= x86_pmu_start_txn,
	.cancel_txn		= x86_pmu_cancel_txn,
	.commit_txn		= x86_pmu_commit_txn,

	.event_idx		= x86_pmu_event_idx,
	.sched_task		= x86_pmu_sched_task,
	.check_period		= x86_pmu_check_period,

	.aux_output_match	= x86_pmu_aux_output_match,

	.filter			= x86_pmu_filter,
};

void arch_perf_update_userpage(struct perf_event *event,
			       struct perf_event_mmap_page *userpg, u64 now)
{
	struct cyc2ns_data data;
	u64 offset;

	userpg->cap_user_time = 0;
	userpg->cap_user_time_zero = 0;
	userpg->cap_user_rdpmc =
		!!(event->hw.flags & PERF_EVENT_FLAG_USER_READ_CNT);
	userpg->pmc_width = x86_pmu.cntval_bits;

	if (!using_native_sched_clock() || !sched_clock_stable())
		return;

	cyc2ns_read_begin(&data);

	offset = data.cyc2ns_offset + __sched_clock_offset;

	/*
	 * Internal timekeeping for enabled/running/stopped times
	 * is always in the local_clock domain.
	 */
	userpg->cap_user_time = 1;
	userpg->time_mult = data.cyc2ns_mul;
	userpg->time_shift = data.cyc2ns_shift;
	userpg->time_offset = offset - now;

	/*
	 * cap_user_time_zero doesn't make sense when we're using a different
	 * time base for the records.
	 */
	if (!event->attr.use_clockid) {
		userpg->cap_user_time_zero = 1;
		userpg->time_zero = offset;
	}

	cyc2ns_read_end();
}

/*
 * Determine whether the regs were taken from an irq/exception handler rather
 * than from perf_arch_fetch_caller_regs().
 */
static bool perf_hw_regs(struct pt_regs *regs)
{
	return regs->flags & X86_EFLAGS_FIXED;
}

__unsafe static __always_inline void
core_unwind_kernel(struct perf_callchain_entry_ctx *entry, struct pt_regs *regs)
{
	struct unwind_state state;
	unsigned long addr;

	if (perf_hw_regs(regs)) {
		if (perf_callchain_store(entry, regs->ip))
			return;
		unwind_start(&state, current, regs, NULL);
	} else {
#ifdef __SAFE_C__
		unwind_start(&state, current, NULL,
			     __unsafe_forge_single(unsigned long *, regs->sp));
#else
		unwind_start(&state, current, NULL, (void *)regs->sp);
#endif
	}

	for (; !unwind_done(&state); unwind_next_frame(&state)) {
		addr = unwind_get_return_address(&state);
		if (!addr || perf_callchain_store(entry, addr))
			return;
	}
}

void
perf_callchain_kernel(struct perf_callchain_entry_ctx *entry, struct pt_regs *regs)
{
	if (perf_guest_state()) {
		/* TODO: We don't support guest os callchain now */
		return;
	}

	core_unwind_kernel(entry, regs);
}

__unsafe static unsigned long get_segment_base(unsigned int segment)
{
	struct desc_struct *desc;
	unsigned int idx = segment >> 3;

	if ((segment & SEGMENT_TI_MASK) == SEGMENT_LDT) {
#ifdef CONFIG_MODIFY_LDT_SYSCALL
		struct ldt_struct *ldt;

		/*
		 * If we're not in a valid context with a real (not just lazy)
		 * user mm, then don't even try.
		 */
		if (!nmi_uaccess_okay())
			return 0;

		/* IRQs are off, so this synchronizes with smp_store_release */
		ldt = smp_load_acquire(&current->mm->context.ldt);
		if (!ldt || idx >= ldt->nr_entries)
			return 0;

		desc = &ldt->entries[idx];
#else
		return 0;
#endif
	} else {
		if (idx >= GDT_ENTRIES)
			return 0;

		desc = raw_cpu_ptr(&gdt_page)->gdt + idx;
	}

	return get_desc_base(desc);
}

#ifdef CONFIG_IA32_EMULATION

#include <linux/compat.h>

__unsafe static inline int
perf_callchain_user32(struct pt_regs *regs, struct perf_callchain_entry_ctx *entry)
{
	/* 32-bit process in 64-bit kernel. */
	unsigned long ss_base, cs_base;
	struct stack_frame_ia32 frame;
	const struct stack_frame_ia32 __user *fp;
	u32 ret_addr;

	if (user_64bit_mode(regs))
		return 0;

	cs_base = get_segment_base(regs->cs);
	ss_base = get_segment_base(regs->ss);

	fp = compat_ptr(ss_base + regs->bp);
	pagefault_disable();

	/* see perf_callchain_user() below for why we do this */
	if (is_uprobe_at_func_entry(regs) &&
	    !get_user(ret_addr, (const u32 __user *)regs->sp))
		perf_callchain_store(entry, ret_addr);

	while (entry->nr < entry->max_stack) {
		scoped_user_read_access(fp, out) {
			unsafe_get_user(frame.next_frame, &fp->next_frame, out);
			unsafe_get_user(frame.return_address, &fp->return_address, out);
		}

		perf_callchain_store(entry, cs_base + frame.return_address);
		fp = compat_ptr(ss_base + frame.next_frame);
	}
out:
	pagefault_enable();
	return 1;
}
#else
static inline int
perf_callchain_user32(struct pt_regs *regs, struct perf_callchain_entry_ctx *entry)
{
    return 0;
}
#endif

__unsafe static __always_inline bool
perf_read_user_frame(const struct stack_frame __user *__single fp,
		     unsigned long *next_fp, unsigned long *ret_addr)
{
	unsigned long next_frame = 0, ra = 0;

	scoped_user_read_access(fp, out) {
		unsafe_get_user(next_frame, (const unsigned long __user *)&fp->next_frame, out);
		unsafe_get_user(ra, &fp->return_address, out);
	}
	*next_fp = next_frame;
	*ret_addr = ra;
	return true;
out:
	return false;
}

__unsafe static __always_inline bool
core_read_user_frame_bp(unsigned long bp, unsigned long *next_fp, unsigned long *ret_addr)
{
#ifdef __SAFE_C__
	const struct stack_frame __user *__single fp =
		__unsafe_forge_single(const struct stack_frame __user *, bp);
#else
	const struct stack_frame __user *__single fp =
		(const struct stack_frame __user *)bp;
#endif

	return perf_read_user_frame(fp, next_fp, ret_addr);
}

__unsafe static __always_inline int
core_read_user_uprobe_ret(unsigned long sp, unsigned long *ret_addr)
{
	return get_user(*ret_addr, (const unsigned long __user *)sp);
}

void
perf_callchain_user(struct perf_callchain_entry_ctx *entry, struct pt_regs *regs)
{
	unsigned long next_fp, ret_addr_frame;
	unsigned long ret_addr;
	unsigned long bp;

	if (perf_guest_state()) {
		/* TODO: We don't support guest os callchain now */
		return;
	}

	/*
	 * We don't know what to do with VM86 stacks.. ignore them for now.
	 */
	if (regs->flags & (X86_VM_MASK | PERF_EFLAGS_VM))
		return;

	bp = regs->bp;

	core_perf_callchain_store(entry, regs->ip);

	if (!nmi_uaccess_okay())
		return;

	if (perf_callchain_user32(regs, entry))
		return;

	pagefault_disable();

	/*
	 * If we are called from uprobe handler, and we are indeed at the very
	 * entry to user function (which is normally a `push %rbp` instruction,
	 * under assumption of application being compiled with frame pointers),
	 * we should read return address from *regs->sp before proceeding
	 * to follow frame pointers, otherwise we'll skip immediate caller
	 * as %rbp is not yet setup.
	 */
	if (is_uprobe_at_func_entry(regs) &&
	    !core_read_user_uprobe_ret(regs->sp, &ret_addr))
		core_perf_callchain_store(entry, ret_addr);

	while (entry->nr < entry->max_stack) {
		if (!core_read_user_frame_bp(bp, &next_fp, &ret_addr_frame))
			goto out;

		core_perf_callchain_store(entry, ret_addr_frame);
		bp = next_fp;
	}
out:
	pagefault_enable();
}

/*
 * Deal with code segment offsets for the various execution modes:
 *
 *   VM86 - the good olde 16 bit days, where the linear address is
 *          20 bits and we use regs->ip + 0x10 * regs->cs.
 *
 *   IA32 - Where we need to look at GDT/LDT segment descriptor tables
 *          to figure out what the 32bit base address is.
 *
 *    X32 - has TIF_X32 set, but is running in x86_64
 *
 * X86_64 - CS,DS,SS,ES are all zero based.
 */
static unsigned long code_segment_base(struct pt_regs *regs)
{
	/*
	 * For IA32 we look at the GDT/LDT segment base to convert the
	 * effective IP to a linear address.
	 */

#ifdef CONFIG_X86_32
	/*
	 * If we are in VM86 mode, add the segment offset to convert to a
	 * linear address.
	 */
	if (regs->flags & X86_VM_MASK)
		return 0x10 * regs->cs;

	if (user_mode(regs) && regs->cs != __USER_CS)
		return get_segment_base(regs->cs);
#else
	if (user_mode(regs) && !user_64bit_mode(regs) &&
	    regs->cs != __USER32_CS)
		return get_segment_base(regs->cs);
#endif
	return 0;
}

unsigned long perf_arch_instruction_pointer(struct pt_regs *regs)
{
	return regs->ip + code_segment_base(regs);
}

static unsigned long common_misc_flags(struct pt_regs *regs)
{
	if (regs->flags & PERF_EFLAGS_EXACT)
		return PERF_RECORD_MISC_EXACT_IP;

	return 0;
}

static unsigned long guest_misc_flags(struct pt_regs *regs)
{
	unsigned long guest_state = perf_guest_state();

	if (!(guest_state & PERF_GUEST_ACTIVE))
		return 0;

	if (guest_state & PERF_GUEST_USER)
		return PERF_RECORD_MISC_GUEST_USER;
	else
		return PERF_RECORD_MISC_GUEST_KERNEL;

}

static unsigned long host_misc_flags(struct pt_regs *regs)
{
	if (user_mode(regs))
		return PERF_RECORD_MISC_USER;
	else
		return PERF_RECORD_MISC_KERNEL;
}

unsigned long perf_arch_guest_misc_flags(struct pt_regs *regs)
{
	unsigned long flags = common_misc_flags(regs);

	flags |= guest_misc_flags(regs);

	return flags;
}

unsigned long perf_arch_misc_flags(struct pt_regs *regs)
{
	unsigned long flags = common_misc_flags(regs);

	flags |= host_misc_flags(regs);

	return flags;
}

void perf_get_x86_pmu_capability(struct x86_pmu_capability *cap)
{
	/* This API doesn't currently support enumerating hybrid PMUs. */
	if (WARN_ON_ONCE(cpu_feature_enabled(X86_FEATURE_HYBRID_CPU)) ||
	    !x86_pmu_initialized()) {
		memset(cap, 0, sizeof(*cap));
		return;
	}

	/*
	 * Note, hybrid CPU models get tracked as having hybrid PMUs even when
	 * all E-cores are disabled via BIOS.  When E-cores are disabled, the
	 * base PMU holds the correct number of counters for P-cores.
	 */
	cap->version		= x86_pmu.version;
	cap->num_counters_gp	= x86_pmu_num_counters(NULL);
	cap->num_counters_fixed	= x86_pmu_num_counters_fixed(NULL);
	cap->bit_width_gp	= cap->num_counters_gp ? x86_pmu.cntval_bits : 0;
	cap->bit_width_fixed	= cap->num_counters_fixed ? x86_pmu.cntval_bits : 0;
	cap->events_mask	= (unsigned int)x86_pmu.events_maskl;
	cap->events_mask_len	= x86_pmu.events_mask_len;
	cap->pebs_ept		= x86_pmu.pebs_ept;
	cap->mediated		= !!(pmu.capabilities & PERF_PMU_CAP_MEDIATED_VPMU);
}
EXPORT_SYMBOL_FOR_KVM(perf_get_x86_pmu_capability);

u64 perf_get_hw_event_config(int hw_event)
{
	int max = x86_pmu.max_events;

	if (hw_event < max)
		return x86_pmu.event_map(core_array_index_nospec(hw_event, max));

	return 0;
}
EXPORT_SYMBOL_FOR_KVM(perf_get_hw_event_config);

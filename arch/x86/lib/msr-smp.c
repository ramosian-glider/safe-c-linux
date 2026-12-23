// SPDX-License-Identifier: GPL-2.0
#include <linux/export.h>
#include <linux/preempt.h>
#include <linux/smp.h>
#include <linux/completion.h>
#include <asm/msr.h>

static void __rdmsr_on_cpu(void *info)
{
	struct msr_info *__single rv;
	struct msr *reg;

	__unsafe { rv = (struct msr_info *__single)info; }

	if (rv->msrs)
		reg = this_cpu_ptr(rv->msrs);
	else
		reg = &rv->reg;

	rdmsrq(rv->msr_no, reg->q);
}

static void __wrmsr_on_cpu(void *info)
{
	struct msr_info *__single rv;
	struct msr *reg;

	__unsafe { rv = (struct msr_info *__single)info; }

	if (rv->msrs)
		reg = this_cpu_ptr(rv->msrs);
	else
		reg = &rv->reg;

	wrmsrq(rv->msr_no, reg->q);
}

int rdmsrq_on_cpu(unsigned int cpu, u32 msr_no, u64 *q)
{
	int err;
	struct msr_info rv;

	memset(&rv, 0, sizeof(rv));

	rv.msr_no = msr_no;
	__unsafe { err = smp_call_function_single(cpu, __rdmsr_on_cpu, &rv, 1); }
	*q = rv.reg.q;

	return err;
}
EXPORT_SYMBOL(rdmsrq_on_cpu);

int wrmsrq_on_cpu(unsigned int cpu, u32 msr_no, u64 q)
{
	int err;
	struct msr_info rv;

	memset(&rv, 0, sizeof(rv));

	rv.msr_no = msr_no;
	rv.reg.q = q;

	__unsafe { err = smp_call_function_single(cpu, __wrmsr_on_cpu, &rv, 1); }

	return err;
}
EXPORT_SYMBOL(wrmsrq_on_cpu);

static void __rwmsr_on_cpus(const struct cpumask *mask, u32 msr_no,
			    struct msr __percpu *msrs,
			    void (*msr_func) (void *info))
{
	struct msr_info rv;
	int this_cpu;

	memset(&rv, 0, sizeof(rv));

	rv.msrs	  = msrs;
	rv.msr_no = msr_no;

	this_cpu = get_cpu();

	if (cpumask_test_cpu(this_cpu, mask))
		__unsafe { msr_func(&rv); }

	__unsafe { smp_call_function_many(mask, msr_func, &rv, 1); }
	put_cpu();
}

/* rdmsr on a bunch of CPUs
 *
 * @mask:       which CPUs
 * @msr_no:     which MSR
 * @msrs:       array of MSR values
 *
 */
void rdmsr_on_cpus(const struct cpumask *mask, u32 msr_no, struct msr __percpu *msrs)
{
	__rwmsr_on_cpus(mask, msr_no, msrs, __rdmsr_on_cpu);
}
EXPORT_SYMBOL(rdmsr_on_cpus);

/*
 * wrmsr on a bunch of CPUs
 *
 * @mask:       which CPUs
 * @msr_no:     which MSR
 * @msrs:       array of MSR values
 *
 */
void wrmsr_on_cpus(const struct cpumask *mask, u32 msr_no, struct msr __percpu *msrs)
{
	__rwmsr_on_cpus(mask, msr_no, msrs, __wrmsr_on_cpu);
}
EXPORT_SYMBOL(wrmsr_on_cpus);

struct msr_info_completion {
	struct msr_info		msr;
	struct completion	done;
};

/* These "safe" variants are slower and should be used when the target MSR
   may not actually exist. */
static void __rdmsr_safe_on_cpu(void *info)
{
	struct msr_info_completion *__single rv;

	__unsafe { rv = (struct msr_info_completion *__single)info; }

	__unsafe { rv->msr.err = rdmsrq_safe(rv->msr.msr_no, &rv->msr.reg.q); }
	complete(&rv->done);
}

static void __wrmsr_safe_on_cpu(void *info)
{
	struct msr_info *__single rv;

	__unsafe { rv = (struct msr_info *__single)info; }

	rv->err = wrmsrq_safe(rv->msr_no, rv->reg.q);
}

int wrmsrq_safe_on_cpu(unsigned int cpu, u32 msr_no, u64 q)
{
	int err;
	struct msr_info rv;

	memset(&rv, 0, sizeof(rv));

	rv.msr_no = msr_no;
	rv.reg.q = q;

	__unsafe { err = smp_call_function_single(cpu, __wrmsr_safe_on_cpu, &rv, 1); }

	return err ? err : rv.err;
}
EXPORT_SYMBOL(wrmsrq_safe_on_cpu);

int rdmsrq_safe_on_cpu(unsigned int cpu, u32 msr_no, u64 *q)
{
	struct msr_info_completion rv;
	call_single_data_t csd;
	int err;

	__unsafe { INIT_CSD(&csd, __rdmsr_safe_on_cpu, &rv); }

	memset(&rv, 0, sizeof(rv));
	init_completion(&rv.done);
	rv.msr.msr_no = msr_no;

	err = smp_call_function_single_async(cpu, &csd);
	if (!err) {
		wait_for_completion(&rv.done);
		err = rv.msr.err;
	}
	*q = rv.msr.reg.q;

	return err;
}
EXPORT_SYMBOL(rdmsrq_safe_on_cpu);

/*
 * These variants are significantly slower, but allows control over
 * the entire 32-bit GPR set.
 */
static void __rdmsr_safe_regs_on_cpu(void *info)
{
	struct msr_regs_info *__single rv;

	__unsafe {
		rv = (struct msr_regs_info *__single)info;
		rv->err = rdmsr_safe_regs(__unsafe_forge_bidi_indexable(u32 *, rv->regs, 8 * sizeof(u32)));
	}
}

static void __wrmsr_safe_regs_on_cpu(void *info)
{
	struct msr_regs_info *__single rv;

	__unsafe {
		rv = (struct msr_regs_info *__single)info;
		rv->err = wrmsr_safe_regs(__unsafe_forge_bidi_indexable(u32 *, rv->regs, 8 * sizeof(u32)));
	}
}

int rdmsr_safe_regs_on_cpu(unsigned int cpu, u32 regs[8])
{
	int err;
	struct msr_regs_info rv;

	rv.regs   = regs;
	rv.err    = -EIO;
	__unsafe { err = smp_call_function_single(cpu, __rdmsr_safe_regs_on_cpu, &rv, 1); }

	return err ? err : rv.err;
}
EXPORT_SYMBOL(rdmsr_safe_regs_on_cpu);

int wrmsr_safe_regs_on_cpu(unsigned int cpu, u32 regs[8])
{
	int err;
	struct msr_regs_info rv;

	rv.regs = regs;
	rv.err  = -EIO;
	__unsafe { err = smp_call_function_single(cpu, __wrmsr_safe_regs_on_cpu, &rv, 1); }

	return err ? err : rv.err;
}
EXPORT_SYMBOL(wrmsr_safe_regs_on_cpu);

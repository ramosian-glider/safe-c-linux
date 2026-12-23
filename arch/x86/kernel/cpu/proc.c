// SPDX-License-Identifier: GPL-2.0
#include <linux/smp.h>
#include <linux/timex.h>
#include <linux/string.h>
#include <linux/seq_file.h>
#include <linux/cpufreq.h>
#include <asm/prctl.h>
#include <linux/proc_fs.h>

#include "cpu.h"

#ifdef CONFIG_X86_VMX_FEATURE_NAMES
extern const char *__safec_nullable const x86_vmx_flags[NVMXINTS*32];
#endif

/*
 *	Get CPU information for use by the procfs.
 */
__unsafe static __always_inline void proc_seq_printf_d(struct seq_file *m,
							 const char *_Static fmt,
							 int val)
{
	seq_printf(m, fmt, val);
}

static void show_cpuinfo_core(struct seq_file *m, struct cpuinfo_x86 *c,
			      unsigned int cpu)
{
#ifdef CONFIG_SMP
	proc_seq_printf_d(m, "physical id\t: %d\n", c->topo.pkg_id);
	proc_seq_printf_d(m, "siblings\t: %d\n",
			  cpumask_weight(topology_core_cpumask(cpu)));
	proc_seq_printf_d(m, "core id\t\t: %d\n", c->topo.core_id);
	proc_seq_printf_d(m, "cpu cores\t: %d\n", c->booted_cores);
	proc_seq_printf_d(m, "apicid\t\t: %d\n", c->topo.apicid);
	proc_seq_printf_d(m, "initial apicid\t: %d\n", c->topo.initial_apicid);
#endif
}

#ifdef CONFIG_X86_32
__unsafe static void show_cpuinfo_misc(struct seq_file *m, struct cpuinfo_x86 *c)
{
	seq_printf(m,
		   "fdiv_bug\t: %s\n"
		   "f00f_bug\t: %s\n"
		   "coma_bug\t: %s\n"
		   "fpu\t\t: %s\n"
		   "fpu_exception\t: %s\n"
		   "cpuid level\t: %d\n"
		   "wp\t\t: yes\n",
		   str_yes_no(boot_cpu_has_bug(X86_BUG_FDIV)),
		   str_yes_no(boot_cpu_has_bug(X86_BUG_F00F)),
		   str_yes_no(boot_cpu_has_bug(X86_BUG_COMA)),
		   str_yes_no(boot_cpu_has(X86_FEATURE_FPU)),
		   str_yes_no(boot_cpu_has(X86_FEATURE_FPU)),
		   c->cpuid_level);
}
#else
__unsafe static void show_cpuinfo_misc(struct seq_file *m, struct cpuinfo_x86 *c)
{
	seq_printf(m,
		   "fpu\t\t: yes\n"
		   "fpu_exception\t: yes\n"
		   "cpuid level\t: %d\n"
		   "wp\t\t: yes\n",
		   c->cpuid_level);
}
#endif

__unsafe static __always_inline struct cpuinfo_x86 *
proc_cpuinfo_from_ptr(void *v)
{
	return __unsafe_forge_single(struct cpuinfo_x86 *, v);
}

__unsafe static __always_inline void *__safec_nullable
proc_cpu_start(struct seq_file *m, loff_t pos)
{
	(void)m;
	if (pos < nr_cpu_ids)
		return &cpu_data(pos);
	return NULL;
}

__unsafe static __always_inline void
proc_seq_printf_header(struct seq_file *m, unsigned int cpu, const struct cpuinfo_x86 *c)
{
	seq_printf(m, "processor\t: %u\n"
		   "vendor_id\t: %s\n"
		   "cpu family\t: %d\n"
		   "model\t\t: %u\n"
		   "model name\t: %s\n",
		   cpu,
		   c->x86_vendor_id[0] ? c->x86_vendor_id : "unknown",
		   c->x86,
		   c->x86_model,
		   c->x86_model_id[0] ? c->x86_model_id : "unknown");
}

__unsafe static __always_inline void proc_seq_printf_x(struct seq_file *m,
							 const char *_Static fmt,
							 unsigned int val)
{
	seq_printf(m, fmt, val);
}

__unsafe static __always_inline void proc_seq_printf_u(struct seq_file *m,
							 const char *_Static fmt,
							 unsigned int val)
{
	seq_printf(m, fmt, val);
}

__unsafe static __always_inline void proc_seq_printf_mhz(struct seq_file *m,
							   int freq)
{
	seq_printf(m, "cpu MHz\t\t: %u.%03u\n", freq / 1000, (freq % 1000));
}

__unsafe static __always_inline void proc_seq_printf_flag(struct seq_file *m,
							    const char *_Static s)
{
	seq_printf(m, " %s", s);
}

__unsafe static __always_inline void proc_seq_printf_bogomips(struct seq_file *m,
								unsigned long lpj)
{
	seq_printf(m, "\nbogomips\t: %lu.%02lu\n",
		   lpj/(500000/HZ), (lpj/(5000/HZ)) % 100);
}

__unsafe static __always_inline void proc_seq_printf_addr_sizes(struct seq_file *m,
								  unsigned int phys,
								  unsigned int virt)
{
	seq_printf(m, "address sizes\t: %u bits physical, %u bits virtual\n",
		   phys, virt);
}

static int show_cpuinfo(struct seq_file *m, void *v)
{
	struct cpuinfo_x86 *c = proc_cpuinfo_from_ptr(v);
	unsigned int cpu;
	int i;

	cpu = c->cpu_index;
	proc_seq_printf_header(m, cpu, c);

	if (c->x86_stepping || c->cpuid_level >= 0)
		proc_seq_printf_d(m, "stepping\t: %d\n", c->x86_stepping);
	else
		seq_puts(m, "stepping\t: unknown\n");
	if (c->microcode)
		proc_seq_printf_x(m, "microcode\t: 0x%x\n", c->microcode);

	if (cpu_has(c, X86_FEATURE_TSC)) {
		int freq = arch_freq_get_on_cpu(cpu);

		if (freq < 0)
			seq_puts(m, "cpu MHz\t\t: Unknown\n");
		else
			proc_seq_printf_mhz(m, freq);
	}

	/* Cache size */
	if (c->x86_cache_size)
		proc_seq_printf_u(m, "cache size\t: %u KB\n", c->x86_cache_size);

	show_cpuinfo_core(m, c, cpu);
	show_cpuinfo_misc(m, c);

	seq_puts(m, "flags\t\t:");
	for (i = 0; i < 32*NCAPINTS; i++) {
		const char *__safec_nullable flag = x86_cap_flags[i];

		if (cpu_has(c, i) && flag != NULL)
			proc_seq_printf_flag(m, flag);
	}

#ifdef CONFIG_X86_VMX_FEATURE_NAMES
	if (cpu_has(c, X86_FEATURE_VMX) && c->vmx_capability[0]) {
		seq_puts(m, "\nvmx flags\t:");
		for (i = 0; i < 32*NVMXINTS; i++) {
			const char *__safec_nullable vflag = x86_vmx_flags[i];
#ifdef __SAFE_C__
			bool has_vmx_cap;

			__unsafe { has_vmx_cap = test_bit(i, (unsigned long *)c->vmx_capability); }
			if (has_vmx_cap && vflag != NULL)
#else
			if (test_bit(i, (unsigned long *)c->vmx_capability) &&
			    vflag != NULL)
#endif
				proc_seq_printf_flag(m, vflag);
		}
	}
#endif

	seq_puts(m, "\nbugs\t\t:");
	for (i = 0; i < 32*NBUGINTS; i++) {
		unsigned int bug_bit = 32*NCAPINTS + i;
		const char *__safec_nullable bflag = x86_bug_flags[i];

		if (cpu_has_bug(c, bug_bit) && bflag)
			proc_seq_printf_flag(m, bflag);
	}

	proc_seq_printf_bogomips(m, c->loops_per_jiffy);

#ifdef CONFIG_X86_64
	if (c->x86_tlbsize > 0)
		proc_seq_printf_d(m, "TLB size\t: %d 4K pages\n", c->x86_tlbsize);
#endif
	proc_seq_printf_u(m, "clflush size\t: %u\n", c->x86_clflush_size);
	proc_seq_printf_d(m, "cache_alignment\t: %d\n", c->x86_cache_alignment);
	proc_seq_printf_addr_sizes(m, c->x86_phys_bits, c->x86_virt_bits);

	seq_puts(m, "power management:");
	for (i = 0; i < 32; i++) {
		if (c->x86_power & (1 << i)) {
			if (i < ARRAY_SIZE(x86_power_flags)) {
				const char *__null_terminated __safec_nullable pflag =
					x86_power_flags[i];

				if (pflag) {
#ifdef __SAFE_C__
					if (pflag[0])
						seq_putc(m, ' ');
					seq_puts(m, pflag);
#else
					seq_printf(m, "%s%s",
						   pflag[0] ? " " : "",
						   pflag);
#endif
				} else {
					proc_seq_printf_d(m, " [%d]", i);
				}
			} else {
				proc_seq_printf_d(m, " [%d]", i);
			}
		}
	}

	seq_puts(m, "\n\n");

	return 0;
}

static void *__safec_nullable c_start(struct seq_file *m, loff_t *pos)
{
	*pos = cpumask_next(*pos - 1, cpu_online_mask);
	return proc_cpu_start(m, *pos);
}

static void *__safec_nullable c_next(struct seq_file *m, void *v, loff_t *pos)
{
	(*pos)++;
	return c_start(m, pos);
}

static void c_stop(struct seq_file *m, void *v)
{
}

const struct seq_operations cpuinfo_op = {
	.start	= c_start,
	.next	= c_next,
	.stop	= c_stop,
	.show	= show_cpuinfo,
};

#ifdef CONFIG_X86_USER_SHADOW_STACK
static void dump_x86_features(struct seq_file *m, unsigned long features)
{
	if (features & ARCH_SHSTK_SHSTK)
		seq_puts(m, "shstk ");
	if (features & ARCH_SHSTK_WRSS)
		seq_puts(m, "wrss ");
}

void arch_proc_pid_thread_features(struct seq_file *m, struct task_struct *task)
{
	seq_puts(m, "x86_Thread_features:\t");
	dump_x86_features(m, task->thread.features);
	seq_putc(m, '\n');

	seq_puts(m, "x86_Thread_features_locked:\t");
	dump_x86_features(m, task->thread.features_locked);
	seq_putc(m, '\n');
}
#endif /* CONFIG_X86_USER_SHADOW_STACK */

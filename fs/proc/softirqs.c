// SPDX-License-Identifier: GPL-2.0
#include <linux/init.h>
#include <linux/kernel_stat.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include "internal.h"

__unsafe static __always_inline void
softirqs_seq_printf_cpu(struct seq_file *p, int cpu)
{
	seq_printf(p, "CPU%-8d", cpu);
}

__unsafe static __always_inline void
softirqs_seq_printf_name(struct seq_file *p, int irq)
{
	seq_printf(p, "%12s:", softirq_to_name[irq]);
}

/*
 * /proc/softirqs  ... display the number of softirqs
 */
static int show_softirqs(struct seq_file *p, void *v)
{
	int i, j;

	seq_puts(p, "                    ");
	for_each_possible_cpu(i)
		softirqs_seq_printf_cpu(p, i);
	seq_putc(p, '\n');

	for (i = 0; i < NR_SOFTIRQS; i++) {
		softirqs_seq_printf_name(p, i);
		for_each_possible_cpu(j)
			seq_put_decimal_ull_width(p, " ", kstat_softirqs_cpu(i, j), 10);
		seq_putc(p, '\n');
	}
	return 0;
}

__unsafe static __always_inline void
softirqs_pde_make_permanent(struct proc_dir_entry *pde)
{
	pde_make_permanent(pde);
}

static int __init proc_softirqs_init(void)
{
	struct proc_dir_entry *pde;

	pde = proc_create_single("softirqs", 0, NULL, show_softirqs);
	softirqs_pde_make_permanent(pde);
	return 0;
}
fs_initcall(proc_softirqs_init);

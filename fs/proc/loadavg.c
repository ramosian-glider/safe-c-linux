// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/pid_namespace.h>
#include <linux/proc_fs.h>
#include <linux/sched.h>
#include <linux/sched/loadavg.h>
#include <linux/sched/stat.h>
#include <linux/seq_file.h>
#include <linux/seqlock.h>
#include <linux/time.h>
#include "internal.h"

__unsafe static __always_inline void
loadavg_seq_printf(struct seq_file *m, unsigned long a0, unsigned long a1,
		   unsigned long a2)
{
	seq_printf(m, "%lu.%02lu %lu.%02lu %lu.%02lu %u/%d %d\n",
		LOAD_INT(a0), LOAD_FRAC(a0),
		LOAD_INT(a1), LOAD_FRAC(a1),
		LOAD_INT(a2), LOAD_FRAC(a2),
		nr_running(), nr_threads,
		idr_get_cursor(&task_active_pid_ns(current)->idr) - 1);
}

static int loadavg_proc_show(struct seq_file *m, void *v)
{
	unsigned long avnrun[3];

	get_avenrun(avnrun, FIXED_1/200, 0);

	loadavg_seq_printf(m, avnrun[0], avnrun[1], avnrun[2]);
	return 0;
}

__unsafe static __always_inline void
loadavg_pde_make_permanent(struct proc_dir_entry *pde)
{
	pde_make_permanent(pde);
}

static int __init proc_loadavg_init(void)
{
	struct proc_dir_entry *pde;

	pde = proc_create_single("loadavg", 0, NULL, loadavg_proc_show);
	loadavg_pde_make_permanent(pde);
	return 0;
}
fs_initcall(proc_loadavg_init);

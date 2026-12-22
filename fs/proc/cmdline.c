// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include "internal.h"

static int cmdline_proc_show(struct seq_file *m, void *v)
{
	if (saved_command_line)
		seq_puts(m, saved_command_line);
	seq_putc(m, '\n');
	return 0;
}

__unsafe static __always_inline void
cmdline_pde_setup(struct proc_dir_entry *pde, loff_t size)
{
	pde_make_permanent(pde);
	pde->size = size;
}

static int __init proc_cmdline_init(void)
{
	struct proc_dir_entry *pde;

	pde = proc_create_single("cmdline", 0, NULL, cmdline_proc_show);
	cmdline_pde_setup(pde, saved_command_line_len + 1);
	return 0;
}
fs_initcall(proc_cmdline_init);

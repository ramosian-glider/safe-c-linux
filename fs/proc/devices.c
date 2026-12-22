// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/blkdev.h>
#include "internal.h"

__unsafe static __always_inline loff_t devinfo_pos(const void *v)
{
	return *(const loff_t *)v;
}

__unsafe static __always_inline void *_Static devinfo_pos_void(loff_t *pos)
{
	return pos;
}

static __always_inline void *_Static devinfo_null_void(void)
{
	__unsafe { return NULL; }
}

static int devinfo_show(struct seq_file *f, void *v)
{
	int i = devinfo_pos(v);

	if (i < CHRDEV_MAJOR_MAX) {
		if (i == 0)
			seq_puts(f, "Character devices:\n");
		chrdev_show(f, i);
	}
#ifdef CONFIG_BLOCK
	else {
		i -= CHRDEV_MAJOR_MAX;
		if (i == 0)
			seq_puts(f, "\nBlock devices:\n");
		blkdev_show(f, i);
	}
#endif
	return 0;
}

static void *devinfo_start(struct seq_file *f, loff_t *pos)
{
	if (*pos < (BLKDEV_MAJOR_MAX + CHRDEV_MAJOR_MAX))
		return devinfo_pos_void(pos);
	return devinfo_null_void();
}

static void *devinfo_next(struct seq_file *f, void *v, loff_t *pos)
{
	(*pos)++;
	if (*pos >= (BLKDEV_MAJOR_MAX + CHRDEV_MAJOR_MAX))
		return devinfo_null_void();
	return devinfo_pos_void(pos);
}

static void devinfo_stop(struct seq_file *f, void *v)
{
	/* Nothing to do */
}

static const struct seq_operations devinfo_ops = {
	.start = devinfo_start,
	.next  = devinfo_next,
	.stop  = devinfo_stop,
	.show  = devinfo_show
};

__unsafe static __always_inline void
devices_pde_make_permanent(struct proc_dir_entry *pde)
{
	pde_make_permanent(pde);
}

static int __init proc_devices_init(void)
{
	struct proc_dir_entry *pde;

	pde = proc_create_seq("devices", 0, NULL, &devinfo_ops);
	devices_pde_make_permanent(pde);
	return 0;
}
fs_initcall(proc_devices_init);

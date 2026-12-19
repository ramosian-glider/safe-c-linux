// SPDX-License-Identifier: GPL-2.0-only
/*
 * sysctl.c: General linux system control interface
 */

#include <linux/printk.h>
#include <linux/capability.h>
#include <linux/ratelimit.h>
#include "internal.h"

static const int ten_thousand = 10000;

#ifdef __SAFE_C__
__unsafe extern int console_printk[4];
__unsafe static int __safec_sysctl_zero = 0;
__unsafe static int __safec_sysctl_one = 1;
__unsafe static int __safec_sysctl_two = 2;
__unsafe static int __safec_ten_thousand = 10000;
#define __PK_SYSCTL_ZERO	(&__safec_sysctl_zero)
#define __PK_SYSCTL_ONE		(&__safec_sysctl_one)
#define __PK_SYSCTL_TWO		(&__safec_sysctl_two)
#define __PK_SYSCTL_10K		(&__safec_ten_thousand)
#else
#define __PK_SYSCTL_ZERO	SYSCTL_ZERO
#define __PK_SYSCTL_ONE		SYSCTL_ONE
#define __PK_SYSCTL_TWO		SYSCTL_TWO
#define __PK_SYSCTL_10K		((void *)&ten_thousand)
#endif

static int proc_dointvec_minmax_sysadmin(const struct ctl_table *table, int write,
				void *buffer, size_t *lenp, loff_t *ppos)
{
	if (write && !capable(CAP_SYS_ADMIN))
		return -EPERM;

	return proc_dointvec_minmax(table, write, buffer, lenp, ppos);
}

static const struct ctl_table printk_sysctls[] = {
	{
		.procname	= "printk",
		.data		= &console_loglevel,
		.maxlen		= 4*sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec,
	},
	{
		.procname	= "printk_ratelimit",
		.data		= &printk_ratelimit_state.interval,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_jiffies,
	},
	{
		.procname	= "printk_ratelimit_burst",
		.data		= &printk_ratelimit_state.burst,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec,
	},
	{
		.procname	= "printk_delay",
		.data		= &printk_delay_msec,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= __PK_SYSCTL_ZERO,
		.extra2		= __PK_SYSCTL_10K,
	},
	{
		.procname	= "printk_devkmsg",
		.data		= devkmsg_log_str,
		.maxlen		= DEVKMSG_STR_MAX_SIZE,
		.mode		= 0644,
		.proc_handler	= devkmsg_sysctl_set_loglvl,
	},
	{
		.procname	= "dmesg_restrict",
		.data		= &dmesg_restrict,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax_sysadmin,
		.extra1		= __PK_SYSCTL_ZERO,
		.extra2		= __PK_SYSCTL_ONE,
	},
	{
		.procname	= "kptr_restrict",
		.data		= &kptr_restrict,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax_sysadmin,
		.extra1		= __PK_SYSCTL_ZERO,
		.extra2		= __PK_SYSCTL_TWO,
	},
};

void __init printk_sysctl_init(void)
{
	register_sysctl_init("kernel", printk_sysctls);
}

// SPDX-License-Identifier: GPL-2.0
/*
 * Implement the manual drop-all-pagecache function
 */

#include <linux/pagemap.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/writeback.h>
#include <linux/sysctl.h>
#include <linux/gfp.h>
#include <linux/swap.h>
#include "internal.h"

/* A global variable is a bit ugly, but it keeps the code simple */
__unsafe static int sysctl_drop_caches;

__unsafe static void drop_pagecache_sb(struct super_block *sb, void *unused)
{
	struct inode *inode, *toput_inode = NULL;

	spin_lock(&sb->s_inode_list_lock);
	list_for_each_entry(inode, &sb->s_inodes, i_sb_list) {
		spin_lock(&inode->i_lock);
		/*
		 * We must skip inodes in unusual state. We may also skip
		 * inodes without pages but we deliberately won't in case
		 * we need to reschedule to avoid softlockups.
		 */
		if ((inode_state_read(inode) & (I_FREEING | I_WILL_FREE | I_NEW)) ||
		    (mapping_empty(inode->i_mapping) && !need_resched())) {
			spin_unlock(&inode->i_lock);
			continue;
		}
		__iget(inode);
		spin_unlock(&inode->i_lock);
		spin_unlock(&sb->s_inode_list_lock);

		invalidate_mapping_pages(inode->i_mapping, 0, -1);
		if (toput_inode)
			iput(toput_inode);
		toput_inode = inode;

		cond_resched();
		spin_lock(&sb->s_inode_list_lock);
	}
	spin_unlock(&sb->s_inode_list_lock);
	if (toput_inode)
		iput(toput_inode);
}

__unsafe static __always_inline void
__safec_drop_caches_log(int val)
{
	pr_info("%s (%d): drop_caches: %d\n",
		__unsafe_forge_null_terminated(const char *, current->comm),
		task_pid_nr(current), val);
}

static int drop_caches_sysctl_handler(const struct ctl_table *table, int write,
		void *buffer, size_t *length, loff_t *ppos)
{
	int ret;

	ret = proc_dointvec_minmax(table, write, buffer, length, ppos);
	if (ret)
		return ret;
	if (write) {
#ifdef __SAFE_C__
		static _Atomic int stfu;
#else
		static int stfu;
#endif

		if (sysctl_drop_caches & 1) {
			lru_add_drain_all();
#ifdef __SAFE_C__
			__unsafe { iterate_supers(drop_pagecache_sb, 0); }
#else
			iterate_supers(drop_pagecache_sb, NULL);
#endif
			count_vm_event(DROP_PAGECACHE);
		}
		if (sysctl_drop_caches & 2) {
			drop_slab();
			count_vm_event(DROP_SLAB);
		}
		if (!stfu)
			__safec_drop_caches_log(sysctl_drop_caches);
		if (sysctl_drop_caches & 4)
			stfu = 1;
	}
	return 0;
}

#ifdef __SAFE_C__
__unsafe static int drop_caches_sysctl_one = 1;
__unsafe static int drop_caches_sysctl_four = 4;
#define DC_SYSCTL_ONE	(&drop_caches_sysctl_one)
#define DC_SYSCTL_FOUR	(&drop_caches_sysctl_four)
#else
#define DC_SYSCTL_ONE	SYSCTL_ONE
#define DC_SYSCTL_FOUR	SYSCTL_FOUR
#endif

static const struct ctl_table drop_caches_table[] = {
	{
		.procname	= "drop_caches",
		.data		= &sysctl_drop_caches,
		.maxlen		= sizeof(int),
		.mode		= 0200,
		.proc_handler	= drop_caches_sysctl_handler,
		.extra1		= DC_SYSCTL_ONE,
		.extra2		= DC_SYSCTL_FOUR,
	},
};

static int __init init_vm_drop_caches_sysctls(void)
{
	register_sysctl_init("vm", drop_caches_table);
	return 0;
}
fs_initcall(init_vm_drop_caches_sysctls);

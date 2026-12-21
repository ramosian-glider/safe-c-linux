/* SPDX-License-Identifier: GPL-2.0 */
/*
 * can in net namespaces
 */

#ifndef __NETNS_CAN_H__
#define __NETNS_CAN_H__

#include <linux/spinlock.h>
#include <linux/timer.h>

struct can_dev_rcv_lists;
struct can_pkg_stats;
struct can_rcv_lists_stats;

struct netns_can {
#if IS_ENABLED(CONFIG_PROC_FS)
	struct proc_dir_entry *_Unchecked proc_dir;
	struct proc_dir_entry *_Unchecked pde_stats;
	struct proc_dir_entry *_Unchecked pde_reset_stats;
	struct proc_dir_entry *_Unchecked pde_rcvlist_all;
	struct proc_dir_entry *_Unchecked pde_rcvlist_fil;
	struct proc_dir_entry *_Unchecked pde_rcvlist_inv;
	struct proc_dir_entry *_Unchecked pde_rcvlist_sff;
	struct proc_dir_entry *_Unchecked pde_rcvlist_eff;
	struct proc_dir_entry *_Unchecked pde_rcvlist_err;
	struct proc_dir_entry *_Unchecked bcmproc_dir;
#endif

	/* receive filters subscribed for 'all' CAN devices */
	struct can_dev_rcv_lists *_Unchecked rx_alldev_list;
	spinlock_t rcvlists_lock; /* protects the rcv_entries(_max) stats */
	struct timer_list stattimer; /* timer for statistics update */
	struct can_pkg_stats *_Unchecked pkg_stats;
	struct can_rcv_lists_stats *_Unchecked rcv_lists_stats;

	/* CAN GW per-net gateway jobs */
	struct hlist_head cgw_list;
};

#endif /* __NETNS_CAN_H__ */

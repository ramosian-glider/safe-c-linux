/* SPDX-License-Identifier: GPL-2.0 */
/*
 * mpls in net namespaces
 */

#ifndef __NETNS_MPLS_H__
#define __NETNS_MPLS_H__

#include <linux/types.h>

struct mpls_route;
struct ctl_table_header;

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

struct netns_mpls {
	int ip_ttl_propagate;
	int default_ttl;
	size_t platform_labels;
	struct mpls_route __rcu * __rcu *platform_label;
	struct mutex platform_mutex;
	seqcount_mutex_t platform_label_seq;

	struct ctl_table_header *ctl;
};

#endif /* __NETNS_MPLS_H__ */

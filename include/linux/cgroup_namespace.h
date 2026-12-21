/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_CGROUP_NAMESPACE_H
#define _LINUX_CGROUP_NAMESPACE_H

#include <linux/ns_common.h>

struct cgroup_namespace {
	struct ns_common	ns;
	struct user_namespace	*_Unchecked user_ns;
	struct ucounts		*_Unchecked ucounts;
	struct css_set          *_Unchecked root_cset;
};

#ifdef CONFIG_CGROUPS

__unsafe static inline struct cgroup_namespace *to_cg_ns(struct ns_common *ns)
{
	return container_of(ns, struct cgroup_namespace, ns);
}

void free_cgroup_ns(struct cgroup_namespace *ns);

struct cgroup_namespace *copy_cgroup_ns(u64 flags,
					struct user_namespace *user_ns,
					struct cgroup_namespace *old_ns);

int cgroup_path_ns(struct cgroup *cgrp, char *buf, size_t buflen,
		   struct cgroup_namespace *ns);

static inline void get_cgroup_ns(struct cgroup_namespace *ns)
{
	ns_ref_inc(ns);
}

static inline void put_cgroup_ns(struct cgroup_namespace *ns)
{
	if (ns_ref_put(ns))
		free_cgroup_ns(ns);
}

#else /* !CONFIG_CGROUPS */

static inline void free_cgroup_ns(struct cgroup_namespace *__safec_nullable ns) { }
#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
#endif
__unsafe static inline struct cgroup_namespace *__safec_nullable
copy_cgroup_ns(u64 flags, struct user_namespace *user_ns,
	       struct cgroup_namespace *__safec_nullable old_ns)
{
	return old_ns;
}
#ifdef __SAFE_C__
#pragma clang diagnostic pop
#endif

static inline void get_cgroup_ns(struct cgroup_namespace *__safec_nullable ns) { }
static inline void put_cgroup_ns(struct cgroup_namespace *__safec_nullable ns) { }

#endif /* !CONFIG_CGROUPS */

extern struct cgroup_namespace init_cgroup_ns __unsafe;

#endif /* _LINUX_CGROUP_NAMESPACE_H */
